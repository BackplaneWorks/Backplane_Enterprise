#!/usr/bin/env python3
"""Defensive & live Cloud Hub E2E verification script.

Verifies against a deployed Backplane Enterprise server (https://enterprise.backplaneworks.com):
  1. mTLS :8443 enforcement:
     - TLS 1.3 handshake without a client cert is refused (TLSV13_ALERT_CERTIFICATE_REQUIRED / EOF).
     - TLS 1.2 handshake is refused (TLS 1.3 minimum).
     - Plain HTTP on :8443 is refused.
  2. Managed Cloud Hub defensive controls on a disposable test VM (`e2e-mtls-*`):
     - Legacy `POST /v1/vms/{id}/cert` and `POST /v1/vms/{id}/enroll` are refused (409 / 403).
     - Unauthenticated & invalid bearer tokens return 401.
     - Phone-path hub-to-hub endpoints (`/far/rpc`, `/bots/link`, `/bots/pair/request`, traversal) return 403/404.
  3. Cold-boot benchmarking & `/hello` busy-turn hook inspection:
     - Measures Wake -> `connected_mtls` and Wake -> `/hello` 200 timings.
     - Flags whether cold boot exceeded 60s for warm-standby / AMI pre-warming decisions.
     - Decodes `/hello` (JSON or CBOR) to verify `backplane-hub` health and `busy` field presence.
  4. Restart persistence on the disposable test VM only:
     - Stops test VM, verifies `/hello` returns 409, wakes it, and measures Stop -> Wake timing.
  5. Clean teardown:
     - Deletes the disposable test VM in `finally:` so zero test EC2 instances remain.

Never prints tokens or secrets.

Usage:
  # Safe read-only mTLS :8443 check only (creates no VMs):
  python3 e2e/live-cloud-hub/mtls_and_tools.py --api https://enterprise.backplaneworks.com --mtls-only

  # Full live defensive + boot benchmark + restart persistence check:
  python3 e2e/live-cloud-hub/mtls_and_tools.py \\
    --api https://enterprise.backplaneworks.com \\
    --token-file ~/.backplane-enterprise-prod/user.token
"""
import argparse
import json
import os
import secrets as rnd
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

FAILED = []
STARTED = time.time()


def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    suffix = f"  ({detail})" if detail and not ok else ""
    print(f"{tag} [{int(time.time() - STARTED):4d}s] {name}{suffix}", flush=True)
    if not ok:
        FAILED.append(name)
    return ok


def note(text):
    print(f"     [{int(time.time() - STARTED):4d}s] {text}", flush=True)


def req(method, url, token=None, body=None, timeout=30):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()
    except (urllib.error.URLError, OSError) as e:
        return 0, {}, str(e).encode()


def jbody(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return {}


def until(fn, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        try:
            v = fn()
        except Exception:
            v = None
        if v:
            return v
        time.sleep(every)
    return None


def parse_hello_busy(raw):
    """Extract `busy` integer from a hub `/hello` body (JSON or CBOR). Returns (found, value, fmt)."""
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict) and "busy" in obj and isinstance(obj["busy"], int):
            return True, obj["busy"], "json"
        if isinstance(obj, dict):
            return False, None, "json"
    except (ValueError, UnicodeDecodeError):
        pass
    # Minimal CBOR scan matching crates/bp-ent-relay/src/hub_client.rs::busy_of
    key = b"\x64busy"
    idx = raw.find(key)
    if idx != -1 and idx + len(key) < len(raw):
        b0 = raw[idx + len(key)]
        pos = idx + len(key) + 1
        if b0 <= 23:
            return True, b0, "cbor"
        if b0 == 24 and pos < len(raw):
            return True, raw[pos], "cbor"
        if b0 == 25 and pos + 2 <= len(raw):
            return True, struct.unpack(">H", raw[pos:pos + 2])[0], "cbor"
        if b0 == 26 and pos + 4 <= len(raw):
            return True, struct.unpack(">I", raw[pos:pos + 4])[0], "cbor"
        if b0 == 27 and pos + 8 <= len(raw):
            return True, struct.unpack(">Q", raw[pos:pos + 8])[0], "cbor"
    return False, None, "cbor-or-unknown"


def check_mtls_port(host, port):
    """Verify :8443 enforces TLS 1.3 + client certificate and rejects plaintext."""
    # 1. TLS 1.3 without client certificate must be refused.
    ctx13 = ssl.create_default_context()
    ctx13.check_hostname = False
    ctx13.verify_mode = ssl.CERT_NONE
    ctx13.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx13.maximum_version = ssl.TLSVersion.TLSv1_3
    refused_no_cert = False
    detail_no_cert = ""
    try:
        with socket.create_connection((host, port), timeout=10) as raw:
            with ctx13.wrap_socket(raw, server_hostname=host) as tls:
                tls.settimeout(5)
                tls.sendall(f"GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                data = tls.recv(1024)
                if not data:
                    refused_no_cert = True
                    detail_no_cert = "EOF without response"
                else:
                    detail_no_cert = f"unexpected HTTP response: {data[:120]!r}"
    except ssl.SSLError as e:
        refused_no_cert = True
        detail_no_cert = f"SSLError: {e}"
    except OSError as e:
        refused_no_cert = True
        detail_no_cert = f"OSError: {e}"
    check(f"mTLS {host}:{port} refuses TLS 1.3 connection without a client certificate", refused_no_cert, detail_no_cert)
    if refused_no_cert:
        note(f"no-client-cert refusal: {detail_no_cert}")

    # 2. TLS 1.2 downgrade attempt must be refused.
    ctx12 = ssl.create_default_context()
    ctx12.check_hostname = False
    ctx12.verify_mode = ssl.CERT_NONE
    ctx12.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
    refused_tls12 = False
    detail_tls12 = ""
    try:
        with socket.create_connection((host, port), timeout=10) as raw:
            with ctx12.wrap_socket(raw, server_hostname=host) as tls:
                detail_tls12 = f"unexpectedly negotiated {tls.version()}"
    except ssl.SSLError as e:
        refused_tls12 = True
        detail_tls12 = f"SSLError: {e}"
    except OSError as e:
        refused_tls12 = True
        detail_tls12 = f"OSError: {e}"
    check(f"mTLS {host}:{port} refuses TLS 1.2 downgrade (TLS 1.3 only)", refused_tls12, detail_tls12)
    if refused_tls12:
        note(f"TLS 1.2 refusal: {detail_tls12}")

    # 3. Plain HTTP on :8443 must be refused.
    refused_plain = False
    detail_plain = ""
    try:
        with socket.create_connection((host, port), timeout=10) as raw:
            raw.settimeout(5)
            raw.sendall(f"GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            data = raw.recv(1024)
            if not data or not data.startswith(b"HTTP/"):
                refused_plain = True
                detail_plain = f"non-HTTP/closed ({len(data)} bytes)"
            else:
                detail_plain = f"unexpected cleartext HTTP: {data[:120]!r}"
    except OSError as e:
        refused_plain = True
        detail_plain = f"OSError: {e}"
    check(f"mTLS {host}:{port} refuses plain HTTP", refused_plain, detail_plain)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--api", required=True)
    p.add_argument("--mtls-host", default="")
    p.add_argument("--mtls-port", type=int, default=8443)
    p.add_argument("--mtls-only", action="store_true", help="only run read-only :8443 mTLS refusal checks")
    p.add_argument("--token-file", default="")
    p.add_argument("--boot-seconds", type=int, default=420)
    p.add_argument("--keep", action="store_true")
    p.add_argument("--keep-running", action="store_true", help="leave disposable test VM running (e.g. for follow-on checks / handoff)")
    p.add_argument("--json-out", default="", help="optional path to write non-secret timing/evidence JSON")
    o = p.parse_args()

    api = o.api.rstrip("/")
    parsed = urllib.parse.urlsplit(api)
    mtls_host = o.mtls_host or parsed.hostname
    evidence = {
        "api": api,
        "mtls_endpoint": f"{mtls_host}:{o.mtls_port}",
        "timings": {},
        "hello": {},
    }

    # Part 1: mTLS :8443 checks
    check_mtls_port(mtls_host, o.mtls_port)
    if o.mtls_only:
        if o.json_out:
            with open(o.json_out, "w") as f:
                json.dump(evidence, f, indent=2)
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)
        return

    if not o.token_file:
        print("FAIL --token-file is required unless --mtls-only is set", flush=True)
        FAILED.append("missing --token-file")
        return

    token = open(os.path.expanduser(o.token_file)).read().strip()
    tag = rnd.token_hex(3)
    vm = ""
    row = lambda: jbody(req("GET", f"{api}/v1/vms/{vm}", token)[2])  # noqa: E731

    try:
        s, _, b = req("GET", f"{api}/v1/me", token)
        me = jbody(b)
        if not check("account token is valid", s == 200 and bool(me.get("userId")), str(s)):
            return

        # Part 2: Create disposable managed Cloud Hub & check defensive controls
        s, _, b = req("POST", f"{api}/v1/vms", token, {
            "name": f"e2e-mtls-{tag}",
            "assignedUserId": me["userId"],
            "alwaysOn": False,
        })
        made = jbody(b)
        vm = made.get("id", "")
        if not check("created disposable managed Cloud Hub", s == 200 and bool(vm) and made.get("managed") is True, f"{s} {b[:200]!r}"):
            return
        evidence["vm_id"] = vm
        evidence["kicad_version"] = made.get("kicadVersion")
        evidence["region"] = made.get("region")
        note(f"vm={vm} managed={made.get('managed')} kicadVersion={made.get('kicadVersion')} region={made.get('region')}")

        s_cert, _, b_cert = req("POST", f"{api}/v1/vms/{vm}/cert", token, {})
        check("legacy POST /v1/vms/{id}/cert refused on managed Cloud Hub", s_cert in (403, 409), f"{s_cert} {b_cert[:120]!r}")

        s_enroll, _, b_enroll = req("POST", f"{api}/v1/vms/{vm}/enroll", token, {})
        check("POST /v1/vms/{id}/enroll refused on managed Cloud Hub", s_enroll in (403, 409), f"{s_enroll} {b_enroll[:120]!r}")

        s_noauth, _, _ = req("GET", f"{api}/v1/vms/{vm}")
        s_badauth, _, _ = req("GET", f"{api}/v1/vms/{vm}", "bpe_u_" + "0" * 40)
        check("unauthenticated and invalid bearer token refused (401)", (s_noauth, s_badauth) == (401, 401), str((s_noauth, s_badauth)))

        hub_base = f"{api}/v1/relay/hub/{vm}"
        s_stopped, _, _ = req("GET", f"{hub_base}/hello", token)
        check("stopped Cloud Hub /hello returns 409", s_stopped == 409, str(s_stopped))

        # Part 3: Cold boot benchmark
        t_wake = time.time()
        s_wake, _, b_wake = req("POST", f"{api}/v1/vms/{vm}/wake", token)
        if not check("Wake accepted", s_wake == 200 and jbody(b_wake).get("state") == "running", f"{s_wake} {b_wake[:200]!r}"):
            return

        ready = until(lambda: (lambda r: r if str(r.get("tunnelState", "")).startswith("connected") else None)(row()), o.boot_seconds, 2)
        t_conn = round(time.time() - t_wake, 1)
        if not check("Cloud Hub boots, enrolls, and connects mTLS tunnel", bool(ready), json.dumps(row())[:200]):
            return
        evidence["timings"]["cold_wake_to_mtls_s"] = t_conn
        note(f"cold start Wake -> connected_mtls: {t_conn}s")

        up = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, 120, 2)
        t_hello = round(time.time() - t_wake, 1)
        s_h, h_h, b_h = req("GET", f"{hub_base}/hello", token)
        if not check("backplane-hub answers /hello through relay (200)", bool(up) and s_h == 200 and h_h.get("x-backplane-relay") == "hub", f"{s_h} {b_h[:120]!r}"):
            return
        evidence["timings"]["cold_wake_to_hello_s"] = t_hello
        evidence["timings"]["cold_boot_gt_60s"] = t_hello > 60.0
        note(f"cold start Wake -> /hello 200: {t_hello}s (gt_60s={t_hello > 60.0})")

        # Inspect /hello busy field
        has_busy, busy_val, fmt = parse_hello_busy(b_h)
        evidence["hello"] = {"format": fmt, "has_busy": has_busy, "busy": busy_val, "bytes": len(b_h)}
        check("/hello exposes numeric busy field for idle-reap protection", has_busy and isinstance(busy_val, int) and busy_val >= 0, f"fmt={fmt} has_busy={has_busy} busy={busy_val}")
        note(f"/hello format={fmt} bytes={len(b_h)} busy={busy_val}")

        # Verify phone-path hub-to-hub surface blocked while running
        peer_codes = [req("POST", f"{hub_base}{path}", token, body={})[0] for path in ("/far/rpc", "/bots/link", "/bots/pair/request", "/x/%2e%2e/far/rpc")]
        check("phone-path hub-to-hub endpoints blocked (403/404)", all(c in (403, 404) for c in peer_codes), str(peer_codes))

        # Part 4: Restart persistence on disposable test VM only
        s_stop, _, _ = req("POST", f"{api}/v1/vms/{vm}/stop", token)
        check("Stop accepted on disposable test VM", s_stop == 200, str(s_stop))
        s_after_stop, _, _ = req("GET", f"{hub_base}/hello", token)
        check("after Stop /hello returns 409", s_after_stop == 409, str(s_after_stop))

        t_rewake = time.time()
        woke2 = until(lambda: req("POST", f"{api}/v1/vms/{vm}/wake", token)[0] == 200, 300, 5)
        hello2 = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, o.boot_seconds, 2) if woke2 else None
        t_rewake_hello = round(time.time() - t_rewake, 1)
        evidence["timings"]["stop_wake_to_hello_s"] = t_rewake_hello
        check("Stop -> Wake restores test VM and /hello answers 200", bool(hello2), f"{t_rewake_hello}s")
        if hello2:
            note(f"Stop -> Wake -> /hello 200: {t_rewake_hello}s")
    finally:
        if vm and not o.keep and not o.keep_running:
            gone = until(lambda: req("DELETE", f"{api}/v1/vms/{vm}", token)[0] in (200, 204, 404), 300, 5)
            check("disposable test Cloud Hub deleted (instance terminated)", bool(gone))
        elif vm and o.keep_running:
            note(f"kept test VM {vm} (running)")
        elif vm and o.keep:
            req("POST", f"{api}/v1/vms/{vm}/stop", token)
            note(f"kept test VM {vm} (stopped)")
        if o.json_out:
            with open(o.json_out, "w") as f:
                json.dump(evidence, f, indent=2)
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)


if __name__ == "__main__":
    main()
    sys.exit(1 if FAILED else 0)
