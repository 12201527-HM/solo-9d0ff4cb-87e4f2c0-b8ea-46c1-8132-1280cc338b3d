#!/usr/bin/env python3
"""Durability end-to-end tests for the DNS forwarder.

These tests exercise the behaviour the plain integration suite cannot:

* P1  SIGKILL + restart restores rules and still-valid A / NXDOMAIN cache;
* P2  downtime counts against the TTL (short-TTL entry dies while down);
* P3  a rule change that moves a name evicts its entry durably, so even a
      SIGKILL + restart cannot bring the stale entry back;
* P4  cache flush is durable across SIGKILL + restart;
* P5  a management write failure returns HTTP 500 and leaves rules, cache and
      in-flight forwarding untouched;
* P6  an upstream-reply write failure still returns the answer to the client,
      but the answer is never cached (not in memory, not on disk);
* P7  first boot on an empty state directory uses the bundled initial rules.

Real subprocesses are used (same layout as integration_test.py); the
"disk failure" is injected by pointing STATE_DIR at a read-only directory and,
for the reply path, by swapping the state file for a read-only regular file
(os.replace / mkstemp then fail with EACCES/ENOTDIR).
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from dnslib import DNSRecord, QTYPE, RCODE

ROOT = Path(__file__).resolve().parents[1]

DNS_PORT = 15400
HTTP_PORT = 18180
A_DNS, A_HTTP = 15401, 18190
B_DNS, B_HTTP = 15402, 18191
UPSTREAM_TIMEOUT = 1.5

# Fresh durable-state directory per run, so the suite starts from the bundled
# initial rules exactly like a first boot on an empty volume.
STATE_DIR = tempfile.mkdtemp(prefix="dns-persist-state-")
# The checked-in local rules target the integration-test ports; generate a
# matching file for this suite's port layout.
_RULES_DIR = tempfile.mkdtemp(prefix="dns-persist-rules-")
RULES_FILE = os.path.join(_RULES_DIR, "initial-rules.json")
with open(RULES_FILE, "w", encoding="utf-8") as _fh:
    json.dump({"rules": [{"suffix": "lab.example.com",
                          "upstream": f"127.0.0.1:{A_DNS}"}]}, _fh)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append(f"{name} {detail}")
        print(f"  FAIL  {name} {detail}")


# -------------------------------------------------------------------- helpers
def dns_query(qname: str, port: int = DNS_PORT, timeout: float = 4.0) -> DNSRecord:
    query = DNSRecord.question(qname, qtype="A")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query.pack(), ("127.0.0.1", port))
        data, _ = sock.recvfrom(65535)
    finally:
        sock.close()
    return DNSRecord.parse(data)


def http(method: str, url: str, body: dict | None = None) -> tuple[int, dict | str]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = resp.read()
            ctype = resp.headers.get_content_type()
            if ctype == "application/json":
                return resp.status, json.loads(payload) if payload else {}
            return resp.status, payload.decode(errors="replace")
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode()
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, payload


def wait_http(url: str, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except OSError:
            time.sleep(0.2)
    return False


def answer_addresses(reply: DNSRecord) -> list[str]:
    return [str(rr.rdata) for rr in reply.rr
            if getattr(rr.rtype, "qtype", rr.rtype) == QTYPE.A]


def upstream_count(port: int, qname: str) -> int:
    _, body = http("GET", f"http://127.0.0.1:{port}/counters")
    return body["by_name"].get(qname, 0)


def rules_replace(default: str, rules: list[dict]) -> tuple[int, dict]:
    return http("PUT", f"http://127.0.0.1:{HTTP_PORT}/rules",
                {"default_upstream": default, "rules": rules})


def cache_list() -> list[dict]:
    _, body = http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")
    return body


def state_file(state_dir: str) -> str:
    return os.path.join(state_dir, "state.json")


def read_state(state_dir: str) -> dict:
    with open(state_file(state_dir), encoding="utf-8") as fh:
        return json.load(fh)


# ----------------------------------------------------------------- processes
def _popen(module: str, env_extra: dict, log_name: str) -> subprocess.Popen:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    env.update(env_extra)
    # Append: a respawned process keeps the earlier boot's diagnostics.
    return subprocess.Popen(
        [sys.executable, "-m", module],
        cwd=ROOT, env=env,
        stdout=open(f"/tmp/{log_name}.log", "a"),
        stderr=subprocess.STDOUT,
    )


def _port_in_use(port: int) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(("127.0.0.1", port))
    except OSError:
        return True
    else:
        return False
    finally:
        probe.close()


def wait_port_free(port: int, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _port_in_use(port):
            return True
        time.sleep(0.2)
    return False


def start_upstreams() -> list[subprocess.Popen]:
    procs = [
        _popen("mock_upstream.server", {
            "UPSTREAM_ID": "upstream-a", "DNS_LISTEN_PORT": str(A_DNS),
            "HTTP_PORT": str(A_HTTP),
            "ZONES_FILE": str(ROOT / "mock_upstream/zones-a.json")},
            "p-upstream-a"),
        _popen("mock_upstream.server", {
            "UPSTREAM_ID": "upstream-b", "DNS_LISTEN_PORT": str(B_DNS),
            "HTTP_PORT": str(B_HTTP),
            "ZONES_FILE": str(ROOT / "mock_upstream/zones-b.json")},
            "p-upstream-b"),
    ]
    return procs


def start_forwarder(state_dir: str) -> subprocess.Popen:
    return _popen("dns_forwarder.main", {
        "DNS_LISTEN_PORT": str(DNS_PORT),
        "HTTP_PORT": str(HTTP_PORT),
        "UPSTREAM_TIMEOUT": str(UPSTREAM_TIMEOUT),
        "DEFAULT_UPSTREAM": f"127.0.0.1:{A_DNS}",
        "RULES_FILE": RULES_FILE,
        "STATE_DIR": state_dir,
    }, "p-forwarder")


def restart_forwarder(state_dir: str, attempts: int = 8) -> subprocess.Popen:
    """Start a fresh forwarder after a SIGKILL, retrying through socket teardown.

    A killed UDP endpoint can take a moment to free the port. Each attempt
    verifies that the *new* process itself is alive before trusting the health
    endpoint (an old listener would answer it too), and waits for the port to
    be released before spawning the next attempt.
    """
    wait_forwarder_down()
    for attempt in range(attempts):
        if not wait_port_free(DNS_PORT):
            raise RuntimeError(f"UDP port {DNS_PORT} never freed; a stale "
                               "forwarder from a previous run is likely holding it")
        proc = start_forwarder(state_dir)
        healthy = wait_http(f"http://127.0.0.1:{HTTP_PORT}/health", timeout=4)
        if healthy and proc.poll() is None:
            return proc
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
        time.sleep(0.4)
    raise RuntimeError("forwarder failed to restart; see /tmp/p-forwarder.log")


def kill_forwarder(proc: subprocess.Popen) -> None:
    """SIGKILL: no graceful shutdown, emulates a forced container stop."""
    if proc.poll() is None:
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=10)


def wait_forwarder_down() -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{HTTP_PORT}/health", timeout=1
            ):
                pass
        except OSError:
            break
        time.sleep(0.1)
    # The HTTP socket can close before the kernel releases the UDP socket.
    wait_port_free(DNS_PORT, timeout=8.0)


def wait_forwarder_up() -> None:
    assert wait_http(f"http://127.0.0.1:{HTTP_PORT}/health"), \
        "forwarder did not come back; see /tmp/p-forwarder.log"


def stop_all(procs: list[subprocess.Popen]) -> None:
    for proc in procs:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
    deadline = time.monotonic() + 5
    for proc in procs:
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()


# --------------------------------------------------------------------- tests
def test_p1_p2_restore_and_downtime_ttl(state_dir: str, fwd) -> None:
    print("\n[P1/P2] SIGKILL + restart: rules, A and NXDOMAIN cache restored; "
          "downtime counts against TTL")
    # A answer (TTL 30) and an NXDOMAIN-with-SOA (negative TTL 20) cached.
    r1 = dns_query("host2.lab.example.com.")
    check("A query answered", r1.header.rcode == RCODE.NOERROR)
    r2 = dns_query("gone.lab.example.com.")
    check("NXDOMAIN with SOA answered", r2.header.rcode == RCODE.NXDOMAIN)
    # A short-TTL (2s) entry that must die while the process is down.
    r3 = dns_query("short.lab.example.com.")
    check("short-TTL entry cached", r3.header.rcode == RCODE.NOERROR)

    names = {e["qname"]: e for e in cache_list()}
    check("three entries live before kill",
          {"host2.lab.example.com.", "gone.lab.example.com.",
           "short.lab.example.com."} <= set(names), json.dumps(names))

    a_before = upstream_count(A_HTTP, "host2.lab.example.com.")
    gone_before = upstream_count(A_HTTP, "gone.lab.example.com.")
    short_before = upstream_count(A_HTTP, "short.lab.example.com.")

    kill_forwarder(fwd)
    wait_forwarder_down()
    print("  ... forwarder SIGKILLed; sleeping 3s (downtime) ...")
    time.sleep(3.0)
    fwd = restart_forwarder(state_dir)

    _, rules = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
    check("rules restored from volume",
          any(r["suffix"] == "lab.example.com." for r in rules["rules"])
          and rules["default_upstream"] == f"127.0.0.1:{A_DNS}",
          json.dumps(rules))

    restored = {e["qname"]: e for e in cache_list()}
    check("A entry restored", "host2.lab.example.com." in restored)
    check("NXDOMAIN entry restored", "gone.lab.example.com." in restored)
    check("short-TTL entry expired during downtime and dropped",
          "short.lab.example.com." not in restored, json.dumps(restored))

    # Restored entries are actually served from cache: upstream counters must
    # not move for the still-valid names.
    hit = dns_query("host2.lab.example.com.")
    check("restored A entry answers from cache",
          answer_addresses(hit) == ["10.10.0.12"]
          and upstream_count(A_HTTP, "host2.lab.example.com.") == a_before)
    neg = dns_query("gone.lab.example.com.")
    check("restored NXDOMAIN answers from cache",
          neg.header.rcode == RCODE.NXDOMAIN
          and upstream_count(A_HTTP, "gone.lab.example.com.") == gone_before)

    # TTL was decremented by wall-clock downtime (~3s + runtime).
    ttl_remaining = restored["host2.lab.example.com."]["ttl_remaining"]
    check("restored TTL counts wall-clock elapsed time",
          ttl_remaining < 45 - 2, f"remaining={ttl_remaining}")

    # The expired entry is re-queried upstream after restart.
    dns_query("short.lab.example.com.")
    check("expired entry re-queried upstream after restart",
          upstream_count(A_HTTP, "short.lab.example.com.") == short_before + 1)
    return fwd


def test_p3_rule_change_eviction_is_durable(state_dir: str, fwd) -> None:
    print("\n[P3] rule-change eviction is durable across SIGKILL + restart")
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    dns_query("host1.lab.example.com.")
    before = {e["qname"] for e in cache_list()}
    check("entry cached on A", "host1.lab.example.com." in before)

    code, effect = rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
    ])
    check("rule move returns 200", code == 200, str(effect))
    check("moved entry evicted in memory",
          "host1.lab.example.com." not in {e["qname"] for e in cache_list()})

    on_disk = read_state(state_dir)
    check("moved entry already absent from disk",
          all(e["qname"] != "host1.lab.example.com." for e in on_disk["cache"])
          and on_disk["rules"]["rules"][0]["upstream"].endswith(str(B_DNS)))

    kill_forwarder(fwd)
    wait_forwarder_down()
    fwd = restart_forwarder(state_dir)

    _, rules = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
    check("new rule survived restart",
          any(r["suffix"] == "lab.example.com."
              and r["upstream"].endswith(str(B_DNS)) for r in rules["rules"]))
    check("stale entry cannot be resurrected by restart",
          "host1.lab.example.com." not in {e["qname"] for e in cache_list()})

    reply = dns_query("host1.lab.example.com.")
    check("post-restart query goes to new upstream B",
          answer_addresses(reply) == ["10.20.0.11"], str(answer_addresses(reply)))
    return fwd


def test_p4_flush_is_durable(state_dir: str, fwd) -> None:
    print("\n[P4] cache flush is durable across SIGKILL + restart")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    dns_query("host2.lab.example.com.")
    check("cache populated", len(cache_list()) >= 1)
    code, body = http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    check("flush returns 200", code == 200 and body.get("flushed", 0) >= 1, str(body))
    check("in-memory cache empty", len(cache_list()) == 0)
    on_disk = read_state(state_dir)
    check("flushed cache already empty on disk", on_disk["cache"] == [])

    kill_forwarder(fwd)
    wait_forwarder_down()
    fwd = restart_forwarder(state_dir)
    check("cache stays empty after restart", len(cache_list()) == 0)
    before = upstream_count(A_HTTP, "host2.lab.example.com.")
    dns_query("host2.lab.example.com.")
    check("first post-restart query hits the upstream",
          upstream_count(A_HTTP, "host2.lab.example.com.") == before + 1)
    return fwd


def test_p5_management_write_failure(state_dir: str, fwd) -> None:
    print("\n[P5] management write failure -> 500, rules/cache/inflight preserved")
    # Populate a fresh entry so the read-only window has something to protect.
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    dns_query("host2.lab.example.com.")
    _, rules_before = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
    cache_before = cache_list()
    check("cache populated before failure window", len(cache_before) >= 1)

    # Put the volume into a read-only state: the directory cannot host the
    # temp file every durable write needs.
    os.chmod(state_dir, stat.S_IRUSR | stat.S_IXUSR)
    try:
        code, body = rules_replace(f"127.0.0.1:{A_DNS}", [
            {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
        ])
        check("failed rule write returns 500", code == 500, f"code={code} {body}")

        code2, body2 = http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
        check("failed flush returns 500", code2 == 500, f"code={code2}")

        _, rules_after = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
        check("old rules preserved after failed write",
              rules_after == rules_before,
              f"{json.dumps(rules_before)} != {json.dumps(rules_after)}")
        # Compare entry identity (same keys and fixed expiry deadlines), not
        # the ttl_remaining view, which counts down between the two calls.
        identity = lambda view: sorted(
            (e["qname"], e["expires_at"]) for e in view)
        check("cache preserved after failed write",
              identity(cache_list()) == identity(cache_before),
              f"{json.dumps(cache_before)} != {json.dumps(cache_list())}")
        _, stats = http("GET", f"http://127.0.0.1:{HTTP_PORT}/stats")
        check("persistence_failures counter incremented",
              stats["persistence_failures"] >= 2, json.dumps(stats))

        # Nothing was committed to disk either.
        os.chmod(state_dir, stat.S_IRWXU)
        on_disk = read_state(state_dir)
        check("disk still holds the old rule",
              all(r["upstream"].endswith(str(A_DNS))
                  for r in on_disk["rules"]["rules"]))
        check("disk still holds the protected entry",
              any(e["qname"] == "host2.lab.example.com." for e in on_disk["cache"]))
        os.chmod(state_dir, stat.S_IRUSR | stat.S_IXUSR)
    finally:
        os.chmod(state_dir, stat.S_IRWXU)

    # In-flight forwarding is preserved: hold a slow query, then issue a
    # failing management call. The failed call must not touch the query, and
    # A's delayed answer still reaches the client. The delay stays below the
    # 1.5s upstream timeout so the answer (not a SERVFAIL timeout) is observed.
    http("POST", f"http://127.0.0.1:{A_HTTP}/delay",
         {"qnames": {"slow.lab.example.com.": 1.0}})
    import threading
    result: dict = {}

    def issue() -> None:
        try:
            result["reply"] = dns_query("slow.lab.example.com.", timeout=5)
        except OSError as exc:
            result["error"] = str(exc)

    worker = threading.Thread(target=issue)
    worker.start()
    time.sleep(0.5)
    _, inflight = http("GET", f"http://127.0.0.1:{HTTP_PORT}/inflight")
    check("query in flight before failed update",
          any(q["qname"] == "slow.lab.example.com." for q in inflight),
          json.dumps(inflight))

    # Fail the management call by making the directory read-only mid-flight.
    os.chmod(state_dir, stat.S_IRUSR | stat.S_IXUSR)
    try:
        code, _ = rules_replace(f"127.0.0.1:{A_DNS}", [
            {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
        ])
        check("in-flight rule update attempt fails with 500", code == 500)
    finally:
        os.chmod(state_dir, stat.S_IRWXU)

    worker.join(timeout=7)
    check("in-flight query still answered by original upstream A",
          "reply" in result and result["reply"].header.rcode == RCODE.NOERROR
          and answer_addresses(result["reply"]) == ["10.10.0.99"],
          str(result))
    http("POST", f"http://127.0.0.1:{A_HTTP}/delay",
         {"qnames": {"slow.lab.example.com.": 0.0}})

    # After restoring writability, management operations succeed again and
    # land on disk.
    code, body = rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
    ])
    check("writes succeed again once the volume is writable",
          code == 200, str(body))
    on_disk = read_state(state_dir)
    check("successful update is durable",
          on_disk["rules"]["rules"][0]["upstream"].endswith(str(B_DNS)))
    return fwd


def test_p6_reply_write_failure(state_dir: str, fwd) -> None:
    print("\n[P6] upstream-reply write failure: answer returned, nothing cached")
    # Restore a known rule set and flush, then make every write fail by
    # pointing STATE_DIR at a regular file: mkstemp inside it raises ENOTDIR.
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    check("cache empty before failure boot", len(cache_list()) == 0)

    file_target = state_dir + "-file"
    with open(file_target, "wb") as fh:
        fh.write(b"not a directory")
    os.chmod(file_target, stat.S_IRUSR)
    kill_forwarder(fwd)
    wait_forwarder_down()
    fwd = restart_forwarder(file_target)
    try:
        # No state document readable (path is a file) -> initial rules apply.
        _, rules = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
        check("boots with initial rules when state is unreadable",
              any(r["suffix"] == "lab.example.com." for r in rules["rules"]))

        before = upstream_count(A_HTTP, "host1.lab.example.com.")
        reply = dns_query("host1.lab.example.com.")
        check("client still gets the upstream answer on write failure",
              reply.header.rcode == RCODE.NOERROR
              and answer_addresses(reply) == ["10.10.0.11"],
              str(answer_addresses(reply)))
        check("answer is not held in memory",
              all(e["qname"] != "host1.lab.example.com." for e in cache_list()))
        _, stats = http("GET", f"http://127.0.0.1:{HTTP_PORT}/stats")
        check("persistence_failures counted for the reply path",
              stats["persistence_failures"] >= 1, json.dumps(stats))

        # A second query must go all the way upstream again (nothing cached).
        dns_query("host1.lab.example.com.")
        check("repeat query re-hits upstream (no cache)",
              upstream_count(A_HTTP, "host1.lab.example.com.") == before + 2)

        # Management writes fail the same way and leave state untouched.
        code, _ = http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
        check("management call also reports the write failure", code == 500)
    finally:
        kill_forwarder(fwd)
        wait_forwarder_down()
        os.chmod(file_target, stat.S_IWUSR | stat.S_IRUSR)
        os.unlink(file_target)
        fwd = restart_forwarder(state_dir)

    # Back on the good volume: the failed answer must never appear, while a
    # fresh answer is cached normally again.
    check("failed-path answer absent after restoring volume",
          all(e["qname"] != "host1.lab.example.com." for e in cache_list()))
    reply = dns_query("host1.lab.example.com.")
    check("caching works again on the healthy volume",
          reply.header.rcode == RCODE.NOERROR
          and any(e["qname"] == "host1.lab.example.com." for e in cache_list()))
    return fwd


def test_p7_first_boot_initial_rules(fresh_dir: str) -> None:
    print("\n[P7] first boot on an empty volume uses the bundled initial rules")
    assert not os.path.exists(state_file(fresh_dir))
    fwd = start_forwarder(fresh_dir)
    try:
        wait_forwarder_up()
        _, rules = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
        check("initial suffix rule loaded",
              any(r["suffix"] == "lab.example.com."
                  and r["upstream"].endswith(str(A_DNS)) for r in rules["rules"]))
        check("initial default upstream loaded",
              rules["default_upstream"].endswith(str(A_DNS)))
        reply = dns_query("host1.lab.example.com.")
        check("initial rules actually forward to A",
              answer_addresses(reply) == ["10.10.0.11"])
    finally:
        kill_forwarder(fwd)
        wait_forwarder_down()


def main() -> int:
    # Refuse to start with a leftover listener: a stale forwarder from an
    # aborted run would answer /health and silently serve another state dir.
    busy = [p for p in (DNS_PORT, A_DNS, B_DNS) if _port_in_use(p)]
    if busy:
        print(f"ports already in use: {busy}; aborting so results cannot be "
              "attributed to a stale process")
        return 3
    for log_name in ("p-forwarder", "p-upstream-a", "p-upstream-b"):
        try:
            os.unlink(f"/tmp/{log_name}.log")
        except FileNotFoundError:
            pass

    state_dir = tempfile.mkdtemp(prefix="dns-persist-")
    fresh_dir = tempfile.mkdtemp(prefix="dns-persist-fresh-")
    procs = start_upstreams()
    fwd = None
    try:
        healthy = all([
            wait_http(f"http://127.0.0.1:{A_HTTP}/health"),
            wait_http(f"http://127.0.0.1:{B_HTTP}/health"),
        ])
        if not healthy:
            print("upstreams failed to start; see /tmp/p-upstream-*.log")
            return 2
        fwd = restart_forwarder(state_dir)

        fwd = test_p1_p2_restore_and_downtime_ttl(state_dir, fwd)
        fwd = test_p3_rule_change_eviction_is_durable(state_dir, fwd)
        fwd = test_p4_flush_is_durable(state_dir, fwd)
        fwd = test_p5_management_write_failure(state_dir, fwd)
        fwd = test_p6_reply_write_failure(state_dir, fwd)
        test_p7_first_boot_initial_rules(fresh_dir)
    finally:
        if fwd is not None and fwd.poll() is None:
            kill_forwarder(fwd)
        stop_all(procs)
        shutil.rmtree(state_dir, ignore_errors=True)
        shutil.rmtree(fresh_dir, ignore_errors=True)

    print(f"\n=== {len(PASSED)} passed, {len(FAILED)} failed ===")
    for failure in FAILED:
        print(f"  - {failure}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
