"""Durable state store: rules and the still-valid answer cache on a data volume.

A single JSON document (``state.json`` inside the configured state directory)
holds the last effective rule set and every cache entry that was live at the
last successful write. Writes are atomic (temp file + ``os.replace``) and
``fsync``'ed, so a process killed at any instant - including ``SIGKILL`` - can
only ever observe the previous complete document or the new one, never a
truncated mix.

Expiry is stored as a wall-clock deadline (``time.time()``), which is exactly
what makes downtime count against the TTL: on restart every entry whose
deadline passed while the process was gone is simply discarded during load.

The store deliberately performs *synchronous* file I/O. All callers run inside
the single asyncio event loop and serialise on the rule-store lock, so a
management call returns success only once the rules and the cache change have
both reached disk together.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass

from .cache import DNSCache
from .models import Rule, RuleSet

log = logging.getLogger("dns_forwarder")

STATE_FILENAME = "state.json"
STATE_FORMAT_VERSION = 1


class PersistenceError(Exception):
    """Raised when the durable state cannot be written.

    Callers treat this as a failed management operation: the in-memory rule
    set and cache must remain exactly as they were before the call.
    """


@dataclass
class LoadedState:
    rules: RuleSet | None
    cache: DNSCache
    source: str  # "state-file" | "initial-rules" | "empty"


class StateStore:
    """Reads and writes the durable rules + cache document."""

    def __init__(self, state_dir: str, *, clock=time.time) -> None:
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, STATE_FILENAME)
        self._clock = clock

    # ----------------------------------------------------------------- write
    def write(
        self,
        rules: RuleSet,
        cache: DNSCache,
        exclude_keys: set[tuple[str, int]] | None = None,
    ) -> None:
        """Atomically persist the current rules and all cache entries.

        ``exclude_keys`` lets a caller persist a post-change view without
        mutating the live cache first (used by cache flush). Raises
        :class:`PersistenceError` on any I/O failure; the previous state file
        is left untouched in that case.
        """
        excluded = exclude_keys or set()
        entries = [e for e in cache.all_entries()
                   if (e.qname, e.qtype) not in excluded]
        document = {
            "format_version": STATE_FORMAT_VERSION,
            "saved_at": self._clock(),
            "rules": rules.model_dump(),
            "cache": [self._entry_to_dict(entry) for entry in entries],
        }
        directory = self.state_dir
        tmp_fd = None
        tmp_path: str | None = None
        try:
            os.makedirs(directory, exist_ok=True)
            tmp_fd, tmp_path = tempfile.mkstemp(
                prefix=".state-", suffix=".tmp", dir=directory
            )
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                json.dump(document, fh, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.path)
            tmp_path = None
            self._fsync_dir(directory)
        except OSError as exc:
            raise PersistenceError(f"failed to persist state to {self.path}: {exc}") from exc
        finally:
            if tmp_path is not None:
                # mkstemp succeeded but the replace did not: remove the temp.
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    @staticmethod
    def _fsync_dir(directory: str) -> None:
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            # Some filesystems do not support fsync on directories; the
            # atomic replace itself is still durable on process restart.
            pass
        finally:
            os.close(dir_fd)

    # ------------------------------------------------------------------ read
    def load(self) -> LoadedState:
        """Load the last persisted state.

        Expired entries (deadline <= now, which includes time spent down) are
        dropped here. Rules and cache are always written in one document, so
        their mutual consistency is guaranteed by the atomic write.
        """
        if not os.path.exists(self.path):
            return LoadedState(rules=None, cache=DNSCache(), source="empty")
        try:
            with open(self.path, encoding="utf-8") as fh:
                document = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            log.error("cannot read state file %s, starting from initial rules: %r",
                      self.path, exc)
            return LoadedState(rules=None, cache=DNSCache(), source="empty")

        rules = self._rules_from_dict(document.get("rules"))
        cache = DNSCache()
        now = self._clock()
        kept = expired = dropped = 0
        for item in document.get("cache", []):
            entry = self._entry_from_dict(item)
            if entry is None:
                dropped += 1
                continue
            if entry.expires_at <= now:
                expired += 1
                continue
            cache.restore_entry(entry)
            kept += 1
        log.info("restored state from %s: %d cache entries kept, %d expired "
                 "during downtime, %d discarded", self.path, kept, expired, dropped)
        return LoadedState(rules=rules, cache=cache, source="state-file")

    # ------------------------------------------------------------- ser/deser
    @staticmethod
    def _entry_to_dict(entry) -> dict:
        return {
            "qname": entry.qname,
            "qtype": entry.qtype,
            "upstream": entry.upstream,
            "raw": base64.b64encode(entry.raw).decode("ascii"),
            "rcode": entry.rcode,
            "negative": entry.negative,
            "stored_at": entry.stored_at,
            "ttl": entry.ttl,
            "expires_at": entry.expires_at,
        }

    @staticmethod
    def _entry_from_dict(item: dict):
        try:
            from .cache import CacheEntry

            raw = base64.b64decode(item["raw"], validate=True)
            entry = CacheEntry(
                qname=str(item["qname"]).lower(),
                qtype=int(item["qtype"]),
                upstream=str(item["upstream"]),
                raw=raw,
                rcode=int(item["rcode"]),
                negative=bool(item["negative"]),
                stored_at=float(item["stored_at"]),
                ttl=int(item["ttl"]),
                expires_at=float(item["expires_at"]),
            )
        except (KeyError, TypeError, ValueError):
            return None
        # A corrupt wire payload would crash every later cache hit; reject it.
        try:
            from dnslib import DNSRecord

            DNSRecord.parse(entry.raw)
        except Exception:
            return None
        return entry

    @staticmethod
    def _rules_from_dict(payload) -> RuleSet | None:
        if not isinstance(payload, dict):
            return None
        try:
            return RuleSet(
                default_upstream=payload["default_upstream"],
                rules=[Rule(**r) for r in payload.get("rules", [])],
            )
        except (KeyError, TypeError, ValueError):
            log.warning("persisted rules are invalid; falling back to initial rules")
            return None
