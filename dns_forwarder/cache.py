"""DNS answer cache keyed by (qname, qtype).

Caching policy (deliberately narrow, per the service specification):

* Positive ``A`` answers (NOERROR with at least one A record) are cached for
  the minimum TTL found in the answer section.
* Negative ``NXDOMAIN`` replies are cached only when the authority section
  carries an SOA; per RFC 2308 the negative TTL is
  ``min(SOA record TTL, SOA MINIMUM field)``.
* Everything else (NODATA, SERVFAIL, malformed, TTL 0) is not cached.

Each entry remembers the upstream that produced it. A rule change only evicts
entries whose upstream *changed*; entries still served by the same upstream
keep their original expiry.

Timekeeping uses the wall clock (``time.time``) rather than a monotonic clock
on purpose: ``stored_at`` / ``expires_at`` are persisted to the data volume,
and time while the process or container is down must count against the TTL.
On restart an entry whose wall-clock deadline has passed is simply dead.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from dnslib import DNSRecord, RCODE, RR, SOA
from dnslib.dns import QTYPE


@dataclass
class CacheEntry:
    qname: str
    qtype: int
    upstream: str
    raw: bytes
    rcode: int
    negative: bool
    stored_at: float          # wall-clock reference (time.time())
    ttl: int                  # effective caching TTL in seconds
    expires_at: float         # wall-clock deadline (time.time())

    def alive(self, now: float) -> bool:
        return now < self.expires_at


class DNSCache:
    def __init__(self, *, clock=time.time) -> None:
        self._entries: dict[tuple[str, int], CacheEntry] = {}
        self._clock = clock

    @staticmethod
    def _key(record: DNSRecord) -> tuple[str, int]:
        q = record.questions[0]
        return str(q.qname).lower(), getattr(q.qtype, "qtype", q.qtype)

    def get(self, qname: str, qtype: int, now: float | None = None) -> CacheEntry | None:
        now = self._clock() if now is None else now
        key = (qname.lower(), qtype)
        entry = self._entries.get(key)
        if entry is None:
            return None
        if not entry.alive(now):
            self._entries.pop(key, None)
            return None
        return entry

    # ------------------------------------------------------------- building
    def build_entry(
        self, reply: DNSRecord, upstream: str, now: float | None = None
    ) -> CacheEntry | None:
        """Build a cache entry from a reply per the caching policy.

        Does not mutate the cache: the caller persists the new state first and
        only then calls :meth:`put`, so a failed write keeps the old cache.
        """
        now = self._clock() if now is None else now
        if not reply.questions:
            return None
        qname, qtype = self._key(reply)
        rcode = reply.header.rcode
        ttl: int | None = None
        negative = False

        if rcode == RCODE.NOERROR and qtype == QTYPE.A and reply.rr:
            ttl = min(int(rr.ttl) for rr in reply.rr)
        elif rcode == RCODE.NXDOMAIN:
            soa = self._find_soa(reply)
            if soa is None:
                return None
            minimum = int(soa.rdata.times[-1])
            ttl = min(int(soa.ttl), minimum)
            negative = True
        else:
            return None

        if ttl <= 0:
            return None

        return CacheEntry(
            qname=qname,
            qtype=qtype,
            upstream=upstream,
            raw=reply.pack(),
            rcode=rcode,
            negative=negative,
            stored_at=now,
            ttl=ttl,
            expires_at=now + ttl,
        )

    def put(self, entry: CacheEntry) -> None:
        """Commit an entry previously built with :meth:`build_entry`."""
        self._entries[(entry.qname, entry.qtype)] = entry

    def store(self, reply: DNSRecord, upstream: str, now: float | None = None) -> CacheEntry | None:
        entry = self.build_entry(reply, upstream, now=now)
        if entry is not None:
            self.put(entry)
        return entry

    def restore_entry(self, entry: CacheEntry) -> None:
        """Insert an entry loaded from durable state (already validated)."""
        self._entries[(entry.qname, entry.qtype)] = entry

    @staticmethod
    def _find_soa(reply: DNSRecord) -> RR | None:
        for rr in reply.auth:
            if getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.SOA or isinstance(rr.rdata, SOA):
                return rr
        return None

    # --------------------------------------------------------- invalidation
    def moved_keys(self, old_upstream: dict[tuple[str, int], str], new_match) -> list[tuple[str, int]]:
        """Keys whose producing upstream differs from the new rule match."""
        moved: list[tuple[str, int]] = []
        for key in list(self._entries):
            qname, _qtype = key
            if old_upstream.get(key) != new_match(qname):
                moved.append(key)
        return moved

    def evict(self, keys) -> int:
        removed = 0
        for key in keys:
            if self._entries.pop(key, None) is not None:
                removed += 1
        return removed

    def invalidate_moved(self, old_upstream: dict[tuple[str, int], str], new_match) -> int:
        """Evict entries whose matched upstream differs under the new rules."""
        return self.evict(self.moved_keys(old_upstream, new_match))

    def snapshot_upstreams(self) -> dict[tuple[str, int], str]:
        return {key: entry.upstream for key, entry in self._entries.items()}

    def flush(self) -> int:
        count = len(self._entries)
        self._entries.clear()
        return count

    def entries(self) -> list[CacheEntry]:
        now = self._clock()
        return [e for e in self._entries.values() if e.alive(now)]

    def all_entries(self, now: float | None = None) -> list[CacheEntry]:
        """All currently alive entries, used when persisting state."""
        now = self._clock() if now is None else now
        return [e for e in self._entries.values() if e.alive(now)]

    def __len__(self) -> int:
        now = self._clock()
        return sum(1 for e in self._entries.values() if e.alive(now))
