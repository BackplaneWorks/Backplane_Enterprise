#!/usr/bin/env python3
"""A live Cloud Hub, end to end, against a deployed server (not a rig).

It is the person's phone: with their account token it makes a Cloud Hub, wakes it (the server launches the machine),
hands it a credential from the vault, talks to a bot on it through /v1/relay/hub/<id>, stops and wakes it again, and
removes everything it made. Each line of output is one check; exit 1 when any failed.

  E2E_PROVIDER_VALUE=<an agent sign-in value> \\
  python3 e2e/live-cloud-hub/run.py --api https://enterprise.example.com --token-file ~/.../user.token \\
      --backplane-repo /path/to/Backplane [--secret-name claude-code-oauth-token] [--keep]

The account token is read from a file and the credential from the environment; neither is printed.
"""
import argparse, json, os, sys, time, urllib.parse, urllib.request, urllib.error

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
        with urllib.request.urlopen(r, timeout=timeout) as resp: return resp.status, dict((k.lower(), v) for k, v in resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e: return e.code, dict((k.lower(), v) for k, v in e.headers.items()), e.read()
    except (urllib.error.URLError, OSError) as e: return 0, {}, str(e).encode()

def jbody(raw):
    try: return json.loads(raw)
    except ValueError: return {}

def until(f, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        try: v = f()
        except Exception: v = None  # a socket that dropped mid-wait is retried by the caller's own f
        if v: return v
        time.sleep(every)
    return None

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--api", required=True); a.add_argument("--token-file", required=True); a.add_argument("--backplane-repo", required=True)
    a.add_argument("--secret-name", default="claude-code-oauth-token"); a.add_argument("--name", default=f"e2e-cloud-hub-{int(time.time())}")
    a.add_argument("--keep", action="store_true", help="leave the Cloud Hub (stopped) and the secret in place")
    a.add_argument("--boot-seconds", type=int, default=420)
    o = a.parse_args()
    api = o.api.rstrip("/"); token = open(os.path.expanduser(o.token_file)).read().strip(); value = os.environ.get("E2E_PROVIDER_VALUE", "")
    sys.path.insert(0, os.path.join(o.backplane_repo, "test/e2e/pairing"))
    from proto import Hub, Socket  # noqa: E402
    from phone_machines import Data  # noqa: E402

    class Phone(Data):
        def __init__(self, hub, path):
            Socket.__init__(self, hub, "", path)
            self.s.settimeout(30); self.next = 0; self.pushes = []; self.bins = []
            self.hello_frame = self.hello() if self.status == 101 else None

    E = Hub(api, ""); vm = ""; secret = ""
    row = lambda: jbody(req("GET", f"{api}/v1/vms/{vm}", token)[2])  # noqa: E731
    phone = lambda: Phone(E, f"/v1/relay/hub/{vm}/ws?data=1&enc=json&token=" + urllib.parse.quote(token))  # noqa: E731
    try:
        s, _, b = req("GET", f"{api}/v1/me", token); me = jbody(b)
        if not check("1 the account token is good", s == 200 and bool(me.get("userId")), str(s)): return
        s, _, b = req("POST", f"{api}/v1/vms", token, {"name": o.name, "assignedUserId": me["userId"], "alwaysOn": True}); made = jbody(b)
        vm = made.get("id", "")
        if not check("1 a Cloud Hub is made for this person, always on, launched by the server", s == 200 and bool(vm) and made.get("alwaysOn") is True and made.get("managed") is True, f"{s} {b[:200]!r}"): return
        hub_base = f"{api}/v1/relay/hub/{vm}"
        s, _, b = req("GET", f"{hub_base}/hello", token)
        check("1 before it is woken the phone is told it is not running", s == 409, f"{s} {b[:120]!r}")

        # ---- 2: Wake launches the machine; it boots, enrolls and dials in on its own
        s, _, b = req("POST", f"{api}/v1/vms/{vm}/wake", token); t0 = time.time()
        if not check("2 Wake is accepted", s == 200 and jbody(b).get("state") == "running", f"{s} {b[:200]!r}"): return
        ready = until(lambda: (lambda r: r if str(r.get("tunnelState", "")).startswith("connected") else None)(row()), o.boot_seconds, 5)
        if not check("2 the machine boots, enrolls and its mTLS tunnel connects", bool(ready), json.dumps(row())[:200]): return
        note(f"cold start to connected: {int(time.time() - t0)}s; certificate to {ready.get('certExpiresAt')}")
        up = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, 120)
        s, h, b = req("GET", f"{hub_base}/hello", token)
        if not check("2 the hub on it answers through the control plane", bool(up) and s == 200 and h.get("x-backplane-relay") == "hub", f"{s} {b[:120]!r}"): return

        # ---- 3: a credential from the vault reaches the VM
        if value:
            s, _, b = req("POST", f"{api}/v1/vault/secrets", token, {"scope": "user", "name": o.secret_name, "value": value, "description": "live Cloud Hub check (temporary)"})
            secret = jbody(b).get("id", "")
            if not check("3 the credential is stored in the vault", s in (200, 201) and bool(secret), f"{s} {b[:160]!r}"): return
            s, _, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/{secret}", token)
            check("3 and given to the Cloud Hub", s in (200, 204), f"{s} {b[:160]!r}")
            creds = lambda: [c for c in (jbody(req("GET", f"{api}/v1/vms/{vm}/secrets", token)[2]) or []) if isinstance(c, dict)]  # noqa: E731
            got = until(lambda: next((c for c in creds() if c.get("secretId") == secret and c.get("status") == "delivered"), None), 180, 5)
            check("3 the VM fetched it over its own certificate (delivered)", bool(got), json.dumps([{k: c.get(k) for k in ("envName", "status")} for c in creds()]))
            if got: note(f"delivered as {got.get('envName')}, version {got.get('syncedVersion')}")
            # A sign-in variable restarts the hub so its agents start with it.
            time.sleep(8)
            back = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, 120)
            check("3 the hub is back after taking the sign-in", bool(back))
        else:
            note("no E2E_PROVIDER_VALUE: credential delivery and the bot's answer are not checked")

        # ---- 4: the phone's socket, a bot on the Cloud Hub, a message and its answer
        d = until(lambda: (lambda p: p if p.status == 101 and p.hello_frame else None)(phone()), 60)
        if not check("4 the phone's data socket opens through /v1/relay/hub and the hub greets it", bool(d)): return
        # A phone cannot make a bot: the Cloud Hub's image makes its Uberbot at the first start (bp-vm-uberbot.service).
        listed = until(lambda: next((x for x in (d.ok("bots.list").get("bots") or []) if x.get("uber")), None), 90)
        if not check("4 the Cloud Hub has its Uberbot, and the phone lists it", bool(listed), json.dumps(d.ok("bots.list"))[:300]): return
        bub = listed.get("id", "")
        thb = (listed or {}).get("thread", "")
        if not thb:
            tl = d.ok("threads.list", {}); note("threads: " + json.dumps(tl)[:300])
            thb = next((t.get("id") for t in tl.get("threads", []) if t.get("bot") == bub), "")
        if not check("4 the bot has its thread", bool(thb), json.dumps(listed)[:300]): return
        word = f"pelican{int(time.time()) % 100000}"; text = f"Reply with exactly this one word and nothing else: {word}"
        sub = d.ok("subscribe", {"topic": "thread", "thread": thb})  # as the app does with a thread on screen: what moves in it is pushed
        check("4 the phone follows the bot's thread", "_error" not in sub, json.dumps(sub)[:200])
        before = len(d.pushes)
        r = d.ok("message.send", {"thread": thb, "text": text, "clientId": f"live-{word}"})
        check("4 a message written on the phone is taken by the Cloud Hub", (r.get("entry") or {}).get("text") == text, json.dumps(r)[:300])
        if value:
            def answered():
                d.pump(4)
                es = d.ok("thread.entries", {"thread": thb}).get("entries") or []
                i = next((k for k, e in enumerate(es) if e.get("text") == text), None)
                return None if i is None else next((e for e in es[i + 1:] if (e.get("kind") or e.get("role")) == "assistant" and word in (e.get("text") or "")), None)
            ans = until(answered, 240, 2)
            check("4 the agent runs on the VM and answers that message", bool(ans), json.dumps([[e.get("kind") or e.get("role"), (e.get("text") or "")[:90]] for e in (d.ok("thread.entries", {"thread": thb}).get("entries") or [])])[:1800])
            check("4 and the answer streamed to the phone as it was written", len(d.pushes) > before, f"{len(d.pushes) - before} pushes")
            note(f"{len(d.pushes) - before} pushes while the answer was written")
        d2 = phone()
        check("4 a second device of the same person connects at the same time", d2.status == 101 and bool(d2.hello_frame) and "bots" in d2.ok("bots.list"))
        try: d2.s.close()
        except OSError: pass

        # ---- 5: who and what is refused
        s1 = req("GET", f"{hub_base}/hello")[0]; s3 = req("GET", f"{hub_base}/hello", "bpe_u_" + "0" * 40)[0]
        check("5 no token and a wrong token are refused", (s1, s3) == (401, 401), str((s1, s3)))
        peer = [req("POST", f"{hub_base}{p}", token, body={})[0] for p in ("/far/rpc", "/bots/link", "/bots/pair/request", "/x/%2e%2e/far/rpc")]
        check("5 the hub-to-hub surface is not reachable from a phone's path", all(c in (403, 404) for c in peer), str(peer))

        # ---- 6: always-on, then Stop and Wake: the same machine, the conversation still there
        check("6 it is marked always on (the idle stop leaves it)", row().get("alwaysOn") is True)
        s, _, _ = req("POST", f"{api}/v1/vms/{vm}/stop", token)
        check("6 Stop is accepted and the phone's socket ends by itself", s == 200 and d.closed_within(20), str(s))
        s, _, b = req("GET", f"{hub_base}/hello", token)
        check("6 the phone is told it is not running", s == 409, f"{s} {b[:120]!r}")
        # The machine has to finish stopping before it can be started again.
        t0 = time.time()
        woke = until(lambda: req("POST", f"{api}/v1/vms/{vm}/wake", token)[0] == 200, 300, 10)
        again = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, o.boot_seconds, 5) if woke else None
        if check("6 Wake brings the same machine back (re-enrolled or renewed at boot)", bool(again), json.dumps(row())[:200]):
            note(f"stop to answering again: {int(time.time() - t0)}s")
            d = until(lambda: (lambda p: p if p.status == 101 and p.hello_frame else None)(phone()), 60)
            es = (d.ok("thread.entries", {"thread": thb}).get("entries") or []) if d else []
            check("6 the bot and the conversation are still there", any(e.get("text") == text for e in es) and any(x.get("id") == bub for x in (d.ok("bots.list").get("bots") or [])))
            if value:
                check("6 and the credential is still delivered", any(c.get("secretId") == secret and c.get("status") == "delivered" for c in creds()))
    finally:
        if o.keep:
            if vm: req("POST", f"{api}/v1/vms/{vm}/stop", token); print(f"kept: Cloud Hub {vm} (stopped)" + (f", secret {o.secret_name}" if secret else ""), flush=True)
        else:
            if vm and secret: req("DELETE", f"{api}/v1/vms/{vm}/secrets/{secret}", token)
            if secret:
                s = req("DELETE", f"{api}/v1/vault/secrets/{secret}", token)[0]; check("7 the temporary secret is removed from the vault", s in (200, 204), str(s))
            if vm:
                gone = until(lambda: req("DELETE", f"{api}/v1/vms/{vm}", token)[0] in (200, 204, 404), 300, 10)
                check("7 the Cloud Hub is deleted (its machine terminated)", bool(gone))
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)

if __name__ == "__main__":
    main(); sys.exit(1 if FAILED else 0)
