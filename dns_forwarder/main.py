"""Entry point: one asyncio loop running the UDP listener and the HTTP API.

Boot sequence:

1. Load the bundled initial rules (used only on the very first start, when
   the data volume has no state document yet).
2. Open the durable state directory. If a state document exists, restore the
   last effective rule set and every cache entry whose wall-clock TTL has not
   expired - downtime counts against the TTL, so entries that died while the
   container was gone are simply missing.
3. Start UDP + HTTP with the restored state.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import signal

import uvicorn

from .api import create_app
from .cache import DNSCache
from .models import Rule, RuleSet
from .persistence import StateStore
from .rules import RuleStore
from .service import DNSForwarder

log = logging.getLogger("dns_forwarder")


def _load_initial_rules() -> RuleSet:
    default_upstream = os.environ.get("DEFAULT_UPSTREAM", "127.0.0.1:5301")
    rules_path = os.environ.get("RULES_FILE")
    rules: list[Rule] = []
    if rules_path and os.path.exists(rules_path):
        with open(rules_path, encoding="utf-8") as fh:
            payload = json.load(fh)
        rules = [Rule(**item) for item in payload.get("rules", [])]
    return RuleSet(default_upstream=default_upstream, rules=rules)


def _restore_state(
    state_store: StateStore, initial: RuleSet
) -> tuple[RuleSet, DNSCache, str]:
    """Return the rule set and cache to boot with."""
    loaded = state_store.load()
    if loaded.rules is not None:
        return loaded.rules, loaded.cache, loaded.source
    # First start (or an unreadable/corrupt document): ship with the bundled
    # initial rules. The first successful management/reply write creates the
    # state document on the volume.
    return initial, loaded.cache, "initial-rules"


async def amain() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    listen_host = os.environ.get("DNS_LISTEN_HOST", "0.0.0.0")
    listen_port = int(os.environ.get("DNS_LISTEN_PORT", "53"))
    http_host = os.environ.get("HTTP_HOST", "0.0.0.0")
    http_port = int(os.environ.get("HTTP_PORT", "8080"))
    upstream_timeout = float(os.environ.get("UPSTREAM_TIMEOUT", "2.0"))
    state_dir = os.environ.get("STATE_DIR", "/data")

    initial = _load_initial_rules()
    state_store = StateStore(state_dir)
    boot_ruleset, cache, source = _restore_state(state_store, initial)

    rules = RuleStore(default_upstream=boot_ruleset.default_upstream)
    rules.replace(boot_ruleset)
    forwarder = DNSForwarder(rules, state_store, cache=cache,
                             upstream_timeout=upstream_timeout)
    log.info("state source: %s (%d live cache entries, %d suffix rules)",
             source, len(cache), len(boot_ruleset.rules))

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: forwarder,
        local_addr=(listen_host, listen_port),
    )
    log.info("DNS forwarder listening on %s:%d/udp, default upstream %s",
             listen_host, listen_port, rules.default_upstream)

    app = create_app(rules, forwarder)
    config = uvicorn.Config(
        app, host=http_host, port=http_port, log_level="warning", lifespan="off"
    )
    server = uvicorn.Server(config)
    server_task = asyncio.ensure_future(server.serve())

    stop_event = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stop_event.set)
    loop.add_signal_handler(signal.SIGINT, stop_event.set)
    try:
        await stop_event.wait()
    finally:
        log.info("shutting down")
        server.should_exit = True
        await server_task
        await forwarder.shutdown()
        transport.close()


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
