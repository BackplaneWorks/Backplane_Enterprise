#!/usr/bin/env python3
"""Credentials on a live Cloud Hub, against a deployed server: what run.py leaves out.

With the person's account token it makes a Cloud Hub, wakes it, and then follows two vault secrets through their
whole life on the machine: given, delivered, rotated, taken back, deleted. One is an ordinary variable (it lands in
api.env, read live, and must not restart the hub); the other is an agent sign-in variable (it lands in provider.env
and the hub restarts to take it). Then the machine's certificates are revoked: the tunnel must drop, nothing more be
delivered, and a Stop and Wake bring the machine back with a new certificate and its credentials. Everything it made
is removed. Each line is one check; exit 1 when any failed.

  python3 e2e/live-cloud-hub/creds.py --api https://enterprise.example.com --token-file ~/.../user.token [--vm <id>] [--keep]

The values are random and made here: no real credential is used, and none is printed. `--vm` uses a Cloud Hub that
already exists (it is left as it was found, apart from being started); without it one is made and deleted.
"""
import argparse, base64, json, os, secrets as rnd, socket, ssl, sys, time, urllib.parse, urllib.request, urllib.error

FAILED = []; STARTED = time.time()

def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} [{int(time.time() - STARTED):4d}s] {name}" + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok: FAILED.append(name)
    return ok

def note(text): print(f"     [{int(time.time() - STARTED):4d}s] {text}", flush=True)

def req(method, url, token=None, body=None, timeout=30):
    h = {"Accept": "application/json"}
    if token: h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp: return resp.status, resp.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
    except (urllib.error.URLError, OSError) as e: return 0, str(e).encode()

def jbody(raw):
    try: return json.loads(raw)
    except ValueError: return {}

def until(f, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        try: v = f()
        except Exception: v = None
        if v: return v
        time.sleep(every)
    return None

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--api", required=True); a.add_argument("--token-file", required=True)
    a.add_argument("--vm", default="", help="an existing Cloud Hub's id; without it one is made and deleted")
    a.add_argument("--name", default=f"e2e-creds-{int(time.time())}")
    a.add_argument("--keep", action="store_true", help="leave a Cloud Hub made here in place, stopped")
    a.add_argument("--boot-seconds", type=int, default=420)
    a.add_argument("--sync-seconds", type=int, default=150, help="how long one change may take to reach the machine (it syncs every 60s)")
    o = a.parse_args()
    api = o.api.rstrip("/"); token = open(os.path.expanduser(o.token_file)).read().strip()
    vm = o.vm; made_vm = False; made = {}  # name -> secret id
    tag = rnd.token_hex(3)
    plain_name, provider_name = f"e2e-creds-{tag}-plain", "gemini-api-key"  # GEMINI_API_KEY: a sign-in variable no agent here runs on
    row = lambda: jbody(req("GET", f"{api}/v1/vms/{vm}", token)[1])  # noqa: E731
    connected = lambda: str(row().get("tunnelState", "")).startswith("connected")  # noqa: E731
    hello = lambda: req("GET", f"{api}/v1/relay/hub/{vm}/hello", token)[0]  # noqa: E731
    def grants():
        s, b = req("GET", f"{api}/v1/vms/{vm}/secrets", token); v = jbody(b)
        return [g for g in v if isinstance(g, dict)] if s == 200 and isinstance(v, list) else None
    def grant_of(sid): return next((g for g in (grants() or []) if g.get("secretId") == sid), None)
    def delivered(sid, version): return (lambda g: g if g and g.get("status") == "delivered" and g.get("syncedVersion") == version else None)(grant_of(sid))
    def store(name, scope="user"):
        s, b = req("POST", f"{api}/v1/vault/secrets", token, {"scope": scope, "name": name, "value": "e2e-" + rnd.token_urlsafe(24), "description": "live credential check (temporary)"})
        sid = jbody(b).get("id", "")
        if sid: made[name] = sid
        return s, b, sid
    def hub_socket():
        """A socket to the hub through the control plane, as a phone opens one (None when the hub does not take it)."""
        u = urllib.parse.urlsplit(api); port = u.port or (443 if u.scheme == "https" else 80)
        try:
            k = socket.create_connection((u.hostname, port), timeout=10)
            if u.scheme == "https": k = ssl.create_default_context().wrap_socket(k, server_hostname=u.hostname)
            k.sendall((f"GET /v1/relay/hub/{vm}/ws?data=1&enc=json&token={urllib.parse.quote(token)} HTTP/1.1\r\nHost: {u.hostname}\r\n"
                       f"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n").encode())
            head = b""
            while b"\r\n\r\n" not in head:
                d = k.recv(4096)
                if not d: break
                head += d
            if head.split(b" ", 2)[1:2] == [b"101"]: return k
            k.close()
        except (OSError, IndexError): pass
        return None

    def hub_restarted(seconds):
        """The hub goes away and answers again. Known by a socket held open to it, which a restart must end: a
        restart can be over between two requests, so asking again and again misses some (seen live: 1 run in 7)."""
        k = hub_socket(); gap = k is None  # not taking a socket right now: it is already on its way down or up
        end = time.time() + seconds; last = 0
        while k is not None and not gap and time.time() < end:
            try:
                if time.time() - last > 20: k.sendall(bytes([0x8A, 0x80]) + os.urandom(4)); last = time.time()  # a pong: we are here
                k.settimeout(0.5)
                d = k.recv(65536)
                gap = d == b"" or d[:1] == b"\x88"  # ended, or the close frame
            except TimeoutError: pass
            except OSError as e: gap = "timed out" not in str(e)
        if k is not None:
            try: k.close()
            except OSError: pass
        back = until(lambda: hello() == 200, 180, 2)
        return bool(gap), bool(back)

    try:
        s, b = req("GET", f"{api}/v1/me", token); me = jbody(b)
        if not check("1 the account token is good", s == 200 and bool(me.get("userId")), str(s)): return
        if not vm:
            s, b = req("POST", f"{api}/v1/vms", token, {"name": o.name, "assignedUserId": me["userId"], "alwaysOn": True}); vm = jbody(b).get("id", ""); made_vm = bool(vm)
            if not check("1 a Cloud Hub is made for this person", s == 200 and bool(vm), f"{s} {b[:200]!r}"): return
        if not connected():
            t0 = time.time()
            woke = until(lambda: req("POST", f"{api}/v1/vms/{vm}/wake", token)[0] == 200, 300, 10)
            if not check("1 Wake is accepted", bool(woke), json.dumps(row())[:200]): return
            if not check("1 the machine boots and its tunnel connects", bool(until(connected, o.boot_seconds, 5)), json.dumps(row())[:200]): return
            note(f"wake to connected: {int(time.time() - t0)}s")
        if not check("1 the hub on it answers through the control plane", bool(until(lambda: hello() == 200, 180, 3))): return
        leftover = [g.get("name") for g in (grants() or []) if g.get("name") == provider_name]
        if leftover:
            check("1 this Cloud Hub holds no secret named " + provider_name + " already", False, "pick another hub, or take it back first"); return

        # ---- 2: an ordinary variable: delivered, and the hub keeps running
        s, b, plain = store(plain_name)
        if not check("2 an ordinary secret is stored in the vault", s in (200, 201) and bool(plain), f"{s} {b[:160]!r}"): return
        s, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/{plain}", token)
        check("2 and given to the Cloud Hub", s in (200, 204), f"{s} {b[:160]!r}")
        g0 = grant_of(plain) or {}
        check("2 it shows as pending until the machine has fetched it", g0.get("status") in ("pending", "delivered") and g0.get("envName") == f"E2E_CREDS_{tag.upper()}_PLAIN", json.dumps(g0)[:200])
        t0 = time.time(); outage = [0]
        def plain_delivered():
            if hello() != 200: outage[0] += 1
            return delivered(plain, 1)
        got = until(plain_delivered, o.sync_seconds, 2)
        if check("2 the machine fetches it over its own certificate (delivered, version 1)", bool(got), json.dumps(grant_of(plain))[:200]): note(f"given to delivered: {int(time.time() - t0)}s")
        check("2 the hub was not restarted for an ordinary variable", outage[0] == 0, f"{outage[0]} failed hellos")
        s, b = req("GET", f"{api}/v1/vault/secrets/{plain}", token)
        check("2 the vault never returns the value in a listing", "value" not in jbody(b) and "e2e-" not in b.decode(errors="replace").replace(plain_name, ""), b[:200].decode(errors="replace"))

        # ---- 3: rotation reaches the machine by itself
        s, b = req("PATCH", f"{api}/v1/vault/secrets/{plain}", token, {"value": "e2e-" + rnd.token_urlsafe(24)})
        v2 = jbody(b).get("version")
        check("3 the secret is rotated in the vault (version 2)", s == 200 and v2 == 2, f"{s} {b[:160]!r}")
        g1 = grant_of(plain) or {}
        check("3 the Cloud Hub shows as behind (pending, still on version 1)", g1.get("status") == "pending" and g1.get("syncedVersion") == 1, json.dumps(g1)[:200])
        t0 = time.time()
        if check("3 the new value reaches the machine without anyone asking (delivered, version 2)", bool(until(lambda: delivered(plain, 2), o.sync_seconds, 2)), json.dumps(grant_of(plain))[:200]): note(f"rotated to delivered: {int(time.time() - t0)}s")

        # ---- 4: a sign-in variable: the hub restarts to take it, and again when it is rotated
        s, b, prov = store(provider_name)
        if check("4 a sign-in secret is stored in the vault", s in (200, 201) and bool(prov), f"{s} {b[:160]!r}"):
            s, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/{prov}", token)
            check("4 and given to the Cloud Hub", s in (200, 204), f"{s} {b[:160]!r}")
            gap, back = hub_restarted(o.sync_seconds)
            check("4 the hub restarts to start its agents with the sign-in", gap, "no gap in /hello seen")
            check("4 and is back", back)
            check("4 the sign-in is delivered (version 1)", bool(until(lambda: delivered(prov, 1), 60, 2)), json.dumps(grant_of(prov))[:200])
            check("4 the tunnel stayed up or came back", bool(until(connected, 60, 2)), json.dumps(row())[:200])
            s, b = req("PATCH", f"{api}/v1/vault/secrets/{prov}", token, {"value": "e2e-" + rnd.token_urlsafe(24)})
            check("4 the sign-in is rotated in the vault", s == 200 and jbody(b).get("version") == 2, f"{s} {b[:160]!r}")
            gap, back = hub_restarted(o.sync_seconds)
            check("4 the hub restarts again for the rotated sign-in and is back", gap and back, f"gap={gap} back={back}")
            check("4 the rotated sign-in is delivered (version 2)", bool(until(lambda: delivered(prov, 2), 60, 2)), json.dumps(grant_of(prov))[:200])
            time.sleep(75)
            quiet = all(hello() == 200 for _ in range(5))
            check("4 one sync later the hub is still up (it does not restart in a loop)", quiet)

            # ---- 5: taking it back
            s, b = req("DELETE", f"{api}/v1/vms/{vm}/secrets/{prov}", token)
            check("5 the sign-in is taken back from the Cloud Hub", s in (200, 204), f"{s} {b[:160]!r}")
            check("5 it is gone from what the Cloud Hub was given, at once", grant_of(prov) is None)
            gap, back = hub_restarted(o.sync_seconds)
            check("5 the machine drops it and the hub restarts without it", gap and back, f"gap={gap} back={back}")
            s, b = req("GET", f"{api}/v1/vault/secrets/{prov}", token)
            check("5 the secret itself is still in the vault", s == 200, str(s))
        s, b = req("DELETE", f"{api}/v1/vault/secrets/{plain}", token)
        check("5 deleting a secret from the vault that a Cloud Hub holds is allowed", s in (200, 204), f"{s} {b[:160]!r}")
        if s in (200, 204): made.pop(plain_name, None)
        check("5 and it leaves the Cloud Hub's credentials with it", grant_of(plain) is None, json.dumps(grant_of(plain))[:200])
        check("5 the hub keeps running", all(hello() == 200 for _ in range(3)))

        # ---- 6: who may not
        s1 = req("GET", f"{api}/v1/vms/{vm}/secrets")[0]; s2 = req("GET", f"{api}/v1/vms/{vm}/secrets", "bpe_u_" + "0" * 40)[0]
        check("6 no token and a wrong token cannot see a Cloud Hub's credentials", (s1, s2) == (401, 401), str((s1, s2)))
        s, b = req("POST", f"{api}/v1/relay/vm/secrets", token, {"have": {}})
        check("6 the machine's own sync is not reachable with a person's token", s in (401, 403, 404, 405), f"{s} {b[:120]!r}")
        s, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/00000000-0000-4000-8000-000000000000", token)
        check("6 a secret that does not exist cannot be given", s in (403, 404), f"{s} {b[:120]!r}")

        # ---- 7: revoking the machine's certificates
        s, b, late = store(f"e2e-creds-{tag}-late")
        req("PUT", f"{api}/v1/vms/{vm}/secrets/{late}", token)
        check("7 a third secret is delivered before the revocation", bool(until(lambda: delivered(late, 1), o.sync_seconds, 2)), json.dumps(grant_of(late))[:200])
        s, b = req("POST", f"{api}/v1/vms/{vm}/cert/revoke", token)
        check("7 the machine's certificates are revoked", s == 200 and (jbody(b).get("revoked") or 0) >= 1, f"{s} {b[:160]!r}")
        check("7 its tunnel is cut at once", bool(until(lambda: not connected(), 20, 1)), json.dumps(row())[:200])
        check("7 and the phone's path says so", hello() != 200)
        req("PATCH", f"{api}/v1/vault/secrets/{late}", token, {"value": "e2e-" + rnd.token_urlsafe(24)})
        time.sleep(90)
        g = grant_of(late) or {}
        check("7 a rotation after the revocation does not reach the revoked machine", g.get("syncedVersion") == 1 and not connected(), json.dumps(g)[:200])
        s, b = req("POST", f"{api}/v1/vms/{vm}/stop", token)
        check("7 Stop is accepted", s == 200, f"{s} {b[:160]!r}")
        t0 = time.time()
        woke = until(lambda: req("POST", f"{api}/v1/vms/{vm}/wake", token)[0] == 200, 300, 10)
        again = until(lambda: connected() and hello() == 200, o.boot_seconds, 5) if woke else None
        if check("7 Wake brings it back with a new certificate", bool(again), json.dumps(row())[:200]):
            note(f"stop to answering again: {int(time.time() - t0)}s")
            check("7 and the rotation it missed now reaches it (delivered, version 2)", bool(until(lambda: delivered(late, 2), o.sync_seconds, 2)), json.dumps(grant_of(late))[:200])
    finally:
        for name, sid in list(made.items()):
            if vm: req("DELETE", f"{api}/v1/vms/{vm}/secrets/{sid}", token)
            s = req("DELETE", f"{api}/v1/vault/secrets/{sid}", token)[0]
            check(f"8 the temporary secret {name} is removed from the vault", s in (200, 204, 404), str(s))
        if vm and made_vm:
            if o.keep:
                req("POST", f"{api}/v1/vms/{vm}/stop", token); print(f"kept: Cloud Hub {vm} (stopped)", flush=True)
            else:
                gone = until(lambda: req("DELETE", f"{api}/v1/vms/{vm}", token)[0] in (200, 204, 404), 300, 10)
                check("8 the Cloud Hub is deleted (its machine terminated)", bool(gone))
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)

if __name__ == "__main__":
    main(); sys.exit(1 if FAILED else 0)
