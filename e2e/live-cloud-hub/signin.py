#!/usr/bin/env python3
"""Sign in there, on a live Cloud Hub, from a desktop: the agents' own sign-ins through the Enterprise relay.

A Cloud Hub has no screen and no browser. A person signs its agents in from the desktop they are sitting at:
the desktop's hub asks the Cloud Hub (`signin.state`, `signin.act` over /far/rpc, through `bp-ent-relay connect`)
what is installed there, starts the agent's own sign-in there, and shows its link and code here. This check does
that against a deployed server with a real machine: it makes a Cloud Hub, wakes it, starts a desktop hub on a
temporary home, pairs the two with `connect --pair`, opens the desktop's "Sign in there" panel for the Cloud Hub,
starts a sign-in for each installed agent, expects its link (and code) to arrive at the desktop, and stops it.
No account is signed in: every sign-in is stopped before anyone approves it. Everything it made is removed.

  python3 e2e/live-cloud-hub/signin.py --api https://enterprise.example.com --token-file ~/.../user.token \\
      --backplane-repo ~/Documents/Backplane/Backplane --hub-bin .../backplane-hub --backplane-bin .../backplane \\
      --relay-bin .../bp-ent-relay [--vm <id>] [--keep] [--urls-out FILE]

`--urls-out` writes the sign-in links that were seen, one a line, for a search of the server's logs afterwards
(they must not be there). The links are not printed.
"""
import argparse, json, os, shutil, signal, socket, subprocess, sys, tempfile, time, urllib.request, urllib.error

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

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def kill(proc):
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try: proc.wait(10)
        except subprocess.TimeoutExpired: proc.kill()

def rows_of(page):
    """Every row (a thing with a label and buttons) anywhere in a page."""
    out = []
    def walk(v):
        if isinstance(v, dict):
            if isinstance(v.get("label"), str) and isinstance(v.get("buttons"), list): out.append(v)
            for x in v.values(): walk(x)
        elif isinstance(v, list):
            for x in v: walk(x)
    walk(page); return out

def button(rows, action, value_starts=""):
    for r in rows:
        for b in r.get("buttons") or []:
            if b.get("action") == action and str(b.get("value", "")).startswith(value_starts): return r, b
    return None, None

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--api", required=True); a.add_argument("--token-file", required=True)
    a.add_argument("--backplane-repo", required=True); a.add_argument("--hub-bin", required=True)
    a.add_argument("--backplane-bin", required=True); a.add_argument("--relay-bin", required=True)
    a.add_argument("--vm", default=""); a.add_argument("--name", default=f"e2e-signin-{int(time.time())}")
    a.add_argument("--keep", action="store_true"); a.add_argument("--boot-seconds", type=int, default=420)
    a.add_argument("--urls-out", default="")
    o = a.parse_args()
    api = o.api.rstrip("/"); token = open(os.path.expanduser(o.token_file)).read().strip()
    sys.path.insert(0, os.path.join(os.path.expanduser(o.backplane_repo), "test/e2e/pairing"))
    from proto import Hub  # noqa: E402
    from phone_machines import Data  # noqa: E402

    tmp = tempfile.mkdtemp(prefix="bpe-signin-e2e-"); home = os.path.join(tmp, "desk-home")
    os.makedirs(os.path.join(home, "secrets"), mode=0o700)
    with open(os.path.join(home, "secrets", "enterprise.json"), "w") as f: json.dump({"url": api, "token": token}, f)
    os.chmod(os.path.join(home, "secrets", "enterprise.json"), 0o600)
    vm = o.vm; made_vm = False; hub_proc = bridge = ws = None; urls = []
    row = lambda: next((v for v in (jbody(req("GET", f"{api}/v1/vms", token)[1]) or []) if v.get("id") == vm), {})
    connected = lambda: row().get("tunnelState") == "connected_mtls"
    try:
        s, b = req("GET", f"{api}/v1/me", token); me = jbody(b)
        if not check("1 the account token is good", s == 200 and bool(me.get("userId")), str(s)): return
        if not vm:
            s, b = req("POST", f"{api}/v1/vms", token, {"name": o.name, "assignedUserId": me["userId"], "alwaysOn": True}); vm = jbody(b).get("id", ""); made_vm = bool(vm)
            if not check("1 a Cloud Hub is made for this person", s == 200 and bool(vm), f"{s} {b[:200]!r}"): return
        if not connected():
            check("1 Wake is accepted", bool(until(lambda: req("POST", f"{api}/v1/vms/{vm}/wake", token)[0] == 200, 300, 10)))
        if not check("1 the machine boots and its tunnel connects", bool(until(connected, o.boot_seconds, 3)), json.dumps(row())[:200]): return
        check("1 the hub on it answers", bool(until(lambda: req("GET", f"{api}/v1/relay/hub/{vm}/hello", token)[0] == 200, 120, 2)))

        # ---- 2: a desktop, paired with it through the relay
        port, door = free_port(), free_port(); env = dict(os.environ, BACKPLANE_HOME=home)
        hub_proc = subprocess.Popen([o.hub_bin, "--home", home, "--port", str(port)], env=env, stdout=open(os.path.join(tmp, "hub.log"), "w"), stderr=subprocess.STDOUT)
        base = f"http://127.0.0.1:{port}"
        if not check("2 a desktop hub starts on a temporary home", bool(until(lambda: req("GET", f"{base}/healthz")[0] == 200, 30, 1))): return
        blog = os.path.join(tmp, "connect.log")
        bridge = subprocess.Popen([o.relay_bin, "connect", "--home", home, "--vm", vm, "--local-hub", base, "--peer-listen", f"127.0.0.1:{door}", "--backplane-bin", o.backplane_bin, "--pair"],
                                  env=env, stdout=open(blog, "a"), stderr=subprocess.STDOUT)
        paired = until(lambda: "share projects, threads and bots" in open(blog).read(), 240, 2)
        if not check("2 `connect --pair` pairs the desktop with the Cloud Hub", bool(paired), open(blog).read()[-400:]): return
        H = Hub(base, open(os.path.join(home, "token")).read().strip()); ws = Data(H, H.root)

        # ---- 3: the panel
        page = lambda: ws.ok("machines.page") or {}
        act = lambda action, value="", fields=None: ws.ok("machines.page.act", {"action": action, "value": value, "fields": fields or {}}, wait=90)
        r0, b0 = until(lambda: (lambda x: x if x[1] else None)(button(rows_of(page()), "machine-signin-open")), 60, 2) or (None, None)
        if not check("3 the desktop's Machines page offers Sign in there for the Cloud Hub", bool(b0), json.dumps([r.get("label") for r in rows_of(page())])[:300]): return
        link = b0["value"]
        # (the page lists a link as soon as it is paired; its machine answers once the two hubs have met over it)
        t0 = time.time(); r = until(lambda: (lambda x: x if "_error" not in x else None)(act("machine-signin-open", link) or {"_": 1}), 90, 3)
        check("3 opening the panel is accepted", bool(r), json.dumps(act("machine-signin-open", link))[:200])
        note(f"paired to panel open: {int(time.time() - t0)}s")
        def panel():
            rs = rows_of(page()); i = next((k for k, x in enumerate(rs) if x["label"].startswith("Sign in on ")), None)
            return None if i is None else rs[i:]
        def providers():
            p = panel() or []
            # a provider's row carries a machine-signin* button whose value is <link>\x1f<provider>
            out = {}
            for x in p:
                for bt in x.get("buttons") or []:
                    v = str(bt.get("value", "")).split("\x1f")
                    if v and v[0].startswith("@"): v = v[1:]  # a masked box's Send: @signin, then the same
                    if str(bt.get("action", "")).startswith(("machine-signin", "secret-save")) and len(v) >= 2 and v[0] == link: out.setdefault(v[1], x)
            return out
        got = until(lambda: providers() or None, 60, 2) or {}
        p = panel() or []
        unreachable = next((x for x in p if x["label"] == "Could not reach it"), None)
        if not check("3 the Cloud Hub answers what is installed there (signin.state over the relay)", bool(got) and not unreachable, json.dumps([(x["label"], x.get("note", "")[:120]) for x in p])[:500]): return
        for pid, x in got.items(): note(f"{pid}: {x['label']}: {x.get('note', '')[:110]!r}")
        installed = [pid for pid, x in got.items() if any(bt.get("action") == "machine-signin" for bt in x.get("buttons") or [])]
        check("3 Claude is installed on the Cloud Hub's image", "claude" in installed, json.dumps(sorted(got)))

        # ---- 4: a sign-in there, shown here
        for pid in installed:
            v = f"{link}\x1f{pid}"
            r = act("machine-signin", v)
            if not check(f"4 {pid}: starting its sign-in there is accepted", "_error" not in (r or {}), json.dumps(r)[:200]): continue
            def running():
                x = providers().get(pid)
                return x if x and "signing in on" in x["label"] else None
            x = until(running, 30, 1)
            if not check(f"4 {pid}: the desktop shows it signing in on the Cloud Hub", bool(x), json.dumps((providers().get(pid) or {}).get("label"))): continue
            def linked():
                x = running() or {}
                u = next((bt["value"] for bt in x.get("buttons") or [] if bt.get("action") == "open-url"), "")
                return (u, x.get("note", "")) if u.startswith("https://") else None
            lk = until(linked, 45, 1)
            if check(f"4 {pid}: its sign-in link reaches the desktop", bool(lk), json.dumps((running() or {}).get("note", ""))[:300]):
                urls.append(lk[0]); note(f"{pid}: link to {lk[0].split('/')[2]}" + (", with a code" if "Code: " in lk[1] else ""))
            r = act("machine-signin-stop", v)
            check(f"4 {pid}: Stop is accepted", "_error" not in (r or {}), json.dumps(r)[:200])
            check(f"4 {pid}: the sign-in there ends", bool(until(lambda: not running(), 30, 1)))
        check("4 the Cloud Hub is still connected", connected(), json.dumps(row())[:200])
        r = act("machine-signin-close", link)
        check("4 closing the panel is accepted", "_error" not in (r or {}) and not panel(), json.dumps(r)[:200])
        if o.urls_out:
            with open(o.urls_out, "w") as f: f.write("".join(u + "\n" for u in urls))
    finally:
        if ws:
            try: ws.s.close()
            except OSError: pass
        kill(bridge); kill(hub_proc)
        if made_vm and not o.keep:
            check("5 the Cloud Hub is deleted (its machine terminated)", bool(until(lambda: req("DELETE", f"{api}/v1/vms/{vm}", token)[0] in (200, 204, 404), 300, 10)))
        if o.keep: note(f"kept {tmp}" + (f" and Cloud Hub {vm}" if made_vm else ""))
        else: shutil.rmtree(tmp, ignore_errors=True)
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)

if __name__ == "__main__":
    main(); sys.exit(1 if FAILED else 0)
