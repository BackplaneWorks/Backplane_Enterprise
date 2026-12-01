#!/usr/bin/env python3
"""Real loop: a desktop hub talks to a bot on a remote hub (a VM) through the Enterprise relay only.

Everything is the real thing except the model: bp-ent-api with its mTLS relay listener (on a throwaway database),
the VM's device certificate enrolled by infra/boat/agent/boat-relay-agent.sh, `bp-ent-relay boat-agent` on the VM
side, `bp-ent-relay desktop-bridge` on the desktop side, and two real `backplane-hub` processes on temp homes whose
agents are the Backplane repo's stand-in (test/tools/claude_standin.ts). The hubs never reach each other directly:
each one's only address for the other is its bridge's loopback door.

Checked:
  1  the tunnel answers in both directions and refuses what is not on the allowlist
  2  the hubs pair through the tunnel (code, check code, approval)
  3  a message from the desktop reaches the remote hub's uberbot, the agent runs there, and the answer is back
     on the desktop
  4  a message written while the desktop bridge is down arrives once, by itself, after the bridge is back
  5  a message written while the control plane (relay) is down arrives once after it is back; both bridge ends
     reconnect by themselves
  6  a message written while the remote hub is restarting arrives once after it is back
  7  a message written while the VM's agent is down arrives once after it is back
  8  the VM renews its device certificate; the agent takes the new one by itself and messages keep arriving
  9  a desktop whose old connection went silent (open, answering nothing) is let back in within seconds
 10  a room on the remote hub is listed on the desktop; posts from the desktop and from a phone client land in it once
     each, and its posts read back on the desktop

  run.py --hub PATH/backplane-hub --backplane-repo PATH/Backplane [--api-bin ..] [--relay-bin ..] [--psql ..]
         [--base-port 18080] [--keep] [--over-link]
  The throwaway database's superuser URL comes from the environment only: BP_TEST_ADMIN_DATABASE_URL.

Needs bun (the stand-in's runtime), openssl, jq and curl (the enrollment script), psql. Exit 1 when a check failed, 2 when it could not run at all.
"""
import argparse, json, os, re, shutil, signal, subprocess, sys, tempfile, time, urllib.parse, urllib.request, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../.."))
PROCS = {}


class Done(Exception):
    pass


SECRETS = []  # every secret value this run holds: scrubbed from anything it prints


def scrub(text):
    for v in SECRETS:
        if v: text = text.replace(v, "[secret]")
    text = re.sub(r"bpe_[a-z]+_[A-Za-z0-9_\-]+", "[token]", text)
    return re.sub(r"(postgres(?:ql)?://[^:/@\s]+):[^@\s]+@", r"\1:[password]@", text)


def sh(cmd, env=None, check=True, **kw):
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:  # the program by name (never its arguments or input), and what it said with every secret taken out
        raise RuntimeError(f"{os.path.basename(cmd[0])}: exit {r.returncode}: {scrub(r.stderr or r.stdout)[-600:]}")  # (scrubbed whole, then cut: a cut first could leave part of a secret)
    return r.stdout


def spawn(name, cmd, env, log):
    PROCS[name] = subprocess.Popen(cmd, env=env, stdout=open(log, "a"), stderr=subprocess.STDOUT, start_new_session=True)
    return PROCS[name]


def stop(name, sig=signal.SIGTERM):
    p = PROCS.pop(name, None)
    if not p:
        return
    try:
        os.killpg(p.pid, sig)
    except ProcessLookupError:
        pass
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL); p.wait(5)


def http(method, url, token=None, body=None, timeout=10):
    req = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode())
    if token: req.add_header("Authorization", f"Bearer {token}")
    if body is not None: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:  # refused, timed out
        return 0, str(e).encode()


def until(f, seconds=45, every=0.25):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v: return v
        time.sleep(every)
    return None


def _stopped(signum, _frame):
    # A timeout or a cut-off run ends Python on SIGTERM/SIGHUP without `finally`, leaving the control plane, both hubs,
    # the bridges, the database and the role behind. Raised as an exit instead, the cleanup below runs. `timeout` signals
    # twice (the child, then its group), and the second must not cut that cleanup short.
    for s_ in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s_, signal.SIG_IGN)
    raise SystemExit(128 + signum)


def main():
    for s_ in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s_, _stopped)
    a = argparse.ArgumentParser()
    a.add_argument("--hub", required=True); a.add_argument("--backplane-repo", required=True)
    a.add_argument("--api-bin", default=os.path.join(REPO, "target/debug/bp-ent-api"))
    a.add_argument("--relay-bin", default=os.path.join(REPO, "target/debug/bp-ent-relay"))
    a.add_argument("--psql", default=os.environ.get("BP_E2E_PSQL") or shutil.which("psql") or "psql")
    a.add_argument("--base-port", type=int, default=18080); a.add_argument("--keep", action="store_true")
    # an existing control plane instead of a throwaway one (the relay restart, check 5, is then not run: it is not ours to restart)
    a.add_argument("--api-url", default=""); a.add_argument("--token-file", default=""); a.add_argument("--mtls-url", default="")
    # the remote hub with a real agent: FILE holds KEY=VALUE lines (what `bp-ent-relay vm-secrets-sync --provider-env` writes);
    # the stand-in is then not installed on the remote hub and the answer is whatever the model says
    a.add_argument("--vm-hub-env-file", default="")
    # the desktop hub as a person's really is: it has no address the remote hub could call (no BACKPLANE_URL naming the VM-side door),
    # and pairs over its reverse link (machines.pair overLink), so the remote hub reaches it over the desktop's own requests
    a.add_argument("--over-link", action="store_true")
    o = a.parse_args()
    sys.path.insert(0, os.path.join(o.backplane_repo, "test/e2e/pairing"))
    from proto import Hub, check, report, finish  # noqa: E402
    from link import rpc, peers  # noqa: E402
    from phone_machines import Data  # noqa: E402
    import bots  # noqa: E402

    bun = shutil.which("bun")
    ext = bool(o.api_url); pg_admin = os.environ.get("BP_TEST_ADMIN_DATABASE_URL", "")  # (never an argument: a URL with a password in it)
    if not bun or not (pg_admin or ext) or (ext and not (o.token_file and o.mtls_url)):
        report("relay loop", "not run", "needs bun, and BP_TEST_ADMIN_DATABASE_URL or --api-url with --token-file and --mtls-url"); finish(); return 2  # (nothing ran: never a pass)
    P_API, P_MTLS, P_DHUB, P_VHUB, P_DDOOR, P_VDOOR = (o.base_port + i for i in range(6))  # (+6: a second desktop bridge, check 9)
    api = o.api_url.rstrip("/") if ext else f"http://127.0.0.1:{P_API}"
    mtls = o.mtls_url.rstrip("/") if ext else f"https://localhost:{P_MTLS}"
    root = tempfile.mkdtemp(prefix="bpe-relay-loop-")
    vm = token = enroll = ""; psql = None; db = role = ""
    try:
        os.makedirs(f"{root}/certs/vm"); os.makedirs(f"{root}/bin"); os.makedirs(f"{root}/tools")
        log = lambda n: f"{root}/{n}.log"  # noqa: E731

        # ---- the control plane on a throwaway database
        if ext:
            token = open(o.token_file).read().strip(); SECRETS.append(token)
            fd = os.open(f"{root}/user.token", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, token.encode()); os.close(fd)
            start_api = lambda: None  # noqa: E731
        else:
            # (its own login role per run, a member of bp_app: the cluster's shared bp_app role and its password are never touched;
            #  no password is ever on a command line: psql reads SQL on stdin and its password from the environment)
            pg = urllib.parse.urlsplit(pg_admin); run_id = uuid.uuid4().hex[:10]; db = "bpe_loop_" + run_id; role = "bpe_loop_app_" + run_id
            role_pw = uuid.uuid4().hex + uuid.uuid4().hex; SECRETS.extend([role_pw, urllib.parse.unquote(pg.password or ""), pg.password or ""])
            pgenv = {"PATH": os.environ["PATH"], "PGPASSWORD": urllib.parse.unquote(pg.password or ""), "PGHOST": pg.hostname, "PGPORT": str(pg.port or 5432),
                     "PGUSER": pg.username, "PGDATABASE": pg.path.lstrip("/") or "postgres"}
            psql = lambda sql: sh([o.psql, "-v", "ON_ERROR_STOP=1", "-q"], env=pgenv, input=sql)  # noqa: E731
            psql("SELECT pg_advisory_lock(7265001); DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='bp_app') THEN "
                 "CREATE ROLE bp_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF; END $$; SELECT pg_advisory_unlock(7265001);")
            psql(f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT IN ROLE bp_app PASSWORD '{role_pw}'; CREATE DATABASE {db};")
            sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{root}/certs/ca.ec"])
            sh(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", f"{root}/certs/ca.ec", "-out", f"{root}/certs/ca.key"])
            sh(["openssl", "req", "-x509", "-new", "-key", f"{root}/certs/ca.key", "-subj", "/CN=relay-loop VM CA", "-days", "2", "-out", f"{root}/certs/ca.crt",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
            host = f"{pg.hostname}:{pg.port or 5432}"
            cp_env = {"PATH": os.environ["PATH"], "HOME": root, "RUST_LOG": "info", "BP_LOG_FORMAT": "text",
                      "DATABASE_URL": f"postgres://{role}:{role_pw}@{host}/{db}",
                      "BP_KEK": "v1:" + sh(["openssl", "rand", "-base64", "32"]).strip(),
                      "BP_PUBLIC_ORIGIN": f"http://localhost:{P_API}", "BP_API_BASE_URL": f"http://localhost:{P_API}", "BP_INSECURE_COOKIES": "1",
                      "BP_BIND": f"127.0.0.1:{P_API}", "BP_RELAY_MTLS_ADDR": f"127.0.0.1:{P_MTLS}", "BP_RELAY_MTLS_HOST": "localhost",
                      "BP_BOAT_CA_CERT_FILE": f"{root}/certs/ca.crt", "BP_BOAT_CA_KEY_FILE": f"{root}/certs/ca.key"}
            sh([o.api_bin, "migrate"], env={**cp_env, "DATABASE_ADMIN_URL": f"postgres://{pg.username}:{pg.password}@{host}/{db}"})  # the server itself never gets the admin URL
            sh([o.api_bin, "tenant", "create", "--name", "Loop Org", "--slug", "loop", "--admin-email", "admin@loop.test"], env=cp_env)
            token = sh([o.api_bin, "token", "issue", "--slug", "loop", "--email", "admin@loop.test", "--name", "desktop-hub", "--ttl-days", "1", "--activate"], env=cp_env).strip(); SECRETS.append(token)
            fd = os.open(f"{root}/user.token", os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, token.encode()); os.close(fd)
            start_api = lambda: spawn("api", [o.api_bin, "serve"], cp_env, log("api"))  # noqa: E731
        api_up = lambda: http("GET", f"{api}/readyz")[0] == 200  # noqa: E731

        # ---- hubs: stand-in agents only; each hub's own address, as the other is to use it, is the far bridge's door
        with open(f"{root}/bin/claude", "w") as f: f.write(f'#!/bin/sh\nexec {bun} {o.backplane_repo}/test/tools/claude_standin.ts "$@"\n')
        for n in ("codex", "grok", "muse", "opencode"):
            with open(f"{root}/bin/{n}", "w") as f: f.write("#!/bin/sh\nexit 1\n")
        for n in os.listdir(f"{root}/bin"): os.chmod(f"{root}/bin/{n}", 0o755)
        os.symlink(o.relay_bin, f"{root}/tools/bp-ent-relay")

        def start_hub(name, port, seen_at, peer_door):
            home = f"{root}/{name}/home"; proj = f"{root}/{name}/proj"; os.makedirs(home, exist_ok=True); os.makedirs(proj, exist_ok=True)
            if not os.path.exists(f"{home}/events.jsonl"):
                subprocess.run(["git", "init", "-q"], cwd=proj, check=True)
                with open(f"{home}/events.jsonl", "w") as f:
                    f.write(json.dumps({"$": "ProjectCreated", "id": "p1", "title": "loop-" + name, "root": proj, "at": 1}) + "\n")
                    for k, v in (("onboard.done", "1"), ("onboard.uber", "1"), ("restart.continue", "off")):
                        f.write(json.dumps({"$": "SettingSet", "key": k, "value": v, "at": int(time.time()) - 90}) + "\n")
            env = {"PATH": f"{root}/bin:/usr/bin:/bin", "HOME": f"{root}/{name}", "BACKPLANE_NO_UPDATE": "1", "BACKPLANE_AGENTS": f"{root}/bin",
                   "BACKPLANE_ORDER_SERVER": "http://127.0.0.1:9", "BACKPLANE_KEYRING_LOCKED": "0", "BACKPLANE_PEERS": f"http://127.0.0.1:{peer_door}",
                   "BACKPLANE_URL": f"http://127.0.0.1:{seen_at}", "BACKPLANE_NAME": name, "FAKE_LOG": f"{root}/{name}/standin.log",
                   "BP_STANDIN_MODE": "stream", "BP_STREAM_N": "6", "BP_STREAM_MS": "300"}
            if o.over_link and name == "desktop": del env["BACKPLANE_URL"]; env["BACKPLANE_PEERS"] = ""
            if name == "vm" and o.vm_hub_env_file:  # a real agent on the remote hub, signed in by nothing but what that file hands it
                env["PATH"] = os.environ["PATH"]; del env["BACKPLANE_AGENTS"]
                for line in open(o.vm_hub_env_file):
                    k, eq, v = line.strip().partition("=")
                    if eq and k and not k.startswith("#"): env[k.removeprefix("export ").strip()] = v.strip().strip("'\"")
            spawn(name, [o.hub, "--home", home, "--port", str(port), "--no-tailscale", "--foreground"], env, log(name))
            return home

        vm_env = {"PATH": f"{root}/tools:" + os.environ["PATH"], "HOME": root, "RUST_LOG": "info", "BOAT_CONFIG_FILE": "/nonexistent",
                  "RELAY_API_URL": api, "RELAY_MTLS_API_URL": mtls, "RELAY_MTLS_URL": mtls.replace("https://", "wss://", 1) + "/v1/relay/boat/connect",
                  "CERT_DIR": f"{root}/certs/vm", "LOCAL_HUB_URL": f"http://127.0.0.1:{P_VHUB}", "PEER_LISTEN_ADDR": f"127.0.0.1:{P_VDOOR}"}
        agent_sh = os.path.join(REPO, "infra/boat/agent/boat-relay-agent.sh")
        start_agent = lambda: spawn("vm-agent", ["bash", agent_sh, "run"], vm_env, log("vm-agent"))  # noqa: E731

        def start_bridge():
            return spawn("desktop-bridge", [o.relay_bin, "desktop-bridge", "--api-url", api, "--vm-id", vm, "--token-file", f"{root}/user.token",
                                            "--local-hub", f"http://127.0.0.1:{P_DHUB}", "--peer-listen", f"127.0.0.1:{P_DDOOR}"],
                         {"PATH": os.environ["PATH"], "HOME": root, "RUST_LOG": "info"}, log("desktop-bridge"))

        door_d, door_v = f"http://127.0.0.1:{P_DDOOR}", f"http://127.0.0.1:{P_VDOOR}"  # desktop's door reaches the VM hub; the VM's reaches the desktop hub
        tunnel = lambda: http("GET", door_d + "/hello", timeout=5)[0] == 200 and http("GET", door_v + "/hello", timeout=5)[0] == 200  # noqa: E731

        start_api()
        if not check("control plane is ready", bool(until(api_up, 60))): raise Done()
        s, b = http("POST", f"{api}/v1/vms", token, {"name": "relay-loop-e2e-" + uuid.uuid4().hex[:6]}); vm = json.loads(b)["id"] if s in (200, 201) else ""
        if not check("a VM is created", bool(vm), b[:200].decode("utf-8", "replace")): raise Done()
        s, b = http("POST", f"{api}/v1/vms/{vm}/wake", token)
        if not check("the VM is woken", s == 200, f"{s} {b[:200].decode('utf-8', 'replace')}"): raise Done()
        s, b = http("POST", f"{api}/v1/vms/{vm}/enroll", token); enroll = json.loads(b).get("enrollmentToken", "") if s == 200 else ""; SECRETS.append(enroll)
        vm_env["VM_ID"] = vm
        sh(["bash", agent_sh, "enroll"], env={**vm_env, "ENROLLMENT_TOKEN": enroll})
        check("the VM enrols its device certificate with a local key and CSR", os.path.exists(f"{root}/certs/vm/device.crt"))

        dhome = start_hub("desktop", P_DHUB, P_VDOOR, P_DDOOR)
        vhome = start_hub("vm", P_VHUB, P_DDOOR, P_VDOOR)
        A, B = Hub(f"http://127.0.0.1:{P_DHUB}", ""), Hub(f"http://127.0.0.1:{P_VHUB}", "")
        if not check("both hubs are up", bool(A.wait_up(90) and B.wait_up(90))): raise Done()
        A.root, B.root = (open(f"{h}/token").read().strip() for h in (dhome, vhome)); SECRETS.extend([A.root, B.root])
        start_agent(); start_bridge()

        # 1 ---- the tunnel
        check("1 the tunnel answers in both directions", bool(until(tunnel, 45)))
        s, b = http("GET", f"{api}/v1/vms/{vm}", token)
        check("1 the control plane shows the VM connected over mTLS", s == 200 and json.loads(b).get("tunnelState") == "connected_mtls", b[:200].decode())
        refused = [http(m, door_d + p, body=({} if m == "POST" else None))[0] for m, p in (("GET", "/v1/vms"), ("GET", "/token"), ("POST", "/far/rpc?x=1"), ("GET", "/hello?x=1"), ("POST", "/hello"))]
        check("1 the door refuses every path, method and query that is not on the allowlist", all(c in (403, 405) for c in refused), str(refused))

        # 2 ---- pairing through the tunnel (the VM hub makes the code; the desktop asks at its own bridge door)
        code = rpc(B, "machines.code")
        p = rpc(A, "machines.pair", {"address": door_d, "code": code.get("code", ""), **({"overLink": True} if o.over_link else {})})
        req = until(lambda: (rpc(B, "machines.requests") or {}).get("requests"), 30)
        check("2 the desktop's request waits on the remote hub with the same check code", bool(req) and req[0].get("check") == p.get("check"), json.dumps(req)[:300] + json.dumps(p)[:200])
        if not req: raise Done()
        rpc(B, "machines.approve", {"request": req[0]["id"]})
        st = until(lambda: (lambda r: r if isinstance(r, dict) and r.get("state") in ("linked", "refused") else None)(rpc(A, "machines.attempt", {"attempt": p["attempt"]})), 40)
        if not check("2 linked by the approved pairing, through the relay only", bool(st) and st.get("state") == "linked", json.dumps(st)[:300]): raise Done()
        link = next(iter(peers(dhome)))
        back = "https://over-its-reverse-link.invalid" if o.over_link else door_v
        check("2 the desktop reaches the remote hub at its bridge door, the remote hub reaches the desktop " + ("over the desktop's own requests (no address)" if o.over_link else "at its own door"),
              peers(dhome)[link].get("url") == door_d and next(iter(peers(vhome).values())).get("url") == back,
              json.dumps([peers(dhome), peers(vhome)])[:300])

        # 3 ---- a message to the remote uberbot: it runs there, the answer is back here
        bub = rpc(B, "bots.create", {"name": "bub"})["bot"]
        check("3 the remote hub has an uberbot", rpc(B, "bots.uber", {"bot": bub}).get("ok") is True)
        thb = next(e["thread"] for e in bots.log_of(vhome) if e.get("$") == "BotSet" and e.get("id") == bub and e.get("thread"))
        fth = f"{link}~{thb}"
        d = Data(A, A.root)
        seen = until(lambda: any(b.get("id") == f"{link}~{bub}" and b.get("uber") for b in d.ok("bots.list").get("bots", [])), 90)
        check("3 the desktop lists the remote hub's uberbot", bool(seen), json.dumps(d.ok("bots.list"))[:300])

        def count(text, role="user"):
            return sum(1 for e in bots.log_of(vhome) if e.get("$") == "MessagePosted" and e.get("thread") == thb and e.get("role", "user") == role and e.get("text") == text)

        # The stand-in agent answers with the last word of what it was asked ("... relay0 relay1 ..."), and every message here
        # ends in a word of its own: an answer counts only when it is the answer to THIS message, on the remote hub and on
        # the desktop (after the message there too). A real model's words cannot be told apart that way; order alone counts.
        def own(text, answer):
            return bool(o.vm_hub_env_file) or (answer or "").startswith(text.split()[-1] + "0")

        def answer_after(text):
            lg = bots.log_of(vhome); i = next((k for k, e in enumerate(lg) if e.get("$") == "MessagePosted" and e.get("text") == text), None)
            return None if i is None else next((e for e in lg[i + 1:] if e.get("$") == "MessagePosted" and e.get("thread") == thb and e.get("role") == "assistant" and own(text, e.get("text"))), None)

        def mirrored(answer, text):
            try: es = d.ok("thread.entries", {"thread": fth}).get("entries") or []
            except Exception: return False
            i = next((k for k, e in enumerate(es) if e.get("text") == text), None)
            return i is not None and any(e.get("text") == answer for e in es[i + 1:])

        def say(n, text, msg, wait=240 if o.vm_hub_env_file else 90):
            """Write `text` on the desktop to the remote uberbot; True when it ran there once and the answer came back."""
            r = rpc(A, "turn.start", {"thread": fth, "text": text, "msg": msg})
            took = isinstance(r, dict) and r.get("ok") is True
            arrived = until(lambda: count(text) >= 1, wait)
            ans = until(lambda: answer_after(text), wait) if arrived else None
            back = until(lambda: mirrored(ans["text"], text), wait) if ans else None
            time.sleep(3)  # a second delivery, if one were coming, would be here by now
            check(f"{n} the desktop takes the message", took, json.dumps(r)[:200])
            check(f"{n} it reaches the remote uberbot exactly once", count(text) == 1, f"seen {count(text)} times")
            check(f"{n} the agent on the remote hub ran and answered", bool(ans), (ans or {}).get("text", "")[:80])
            check(f"{n} the answer is back on the desktop", bool(back))
            return bool(back)

        def live_sockets():
            """The hub-to-hub sockets (/far/ws, what live text streams over) the bridges hold open now, from their logs."""
            ids = {}
            for n in ("vm-agent", "desktop-bridge"):
                for line in open(log(n), errors="replace"):
                    if "/far/ws" not in line or not line.startswith("{"): continue
                    try: f = json.loads(line)["fields"]
                    except ValueError: continue
                    if f.get("message", "").endswith("established"): ids[f.get("stream_id")] = True
                    elif f.get("message", "").endswith("closed"): ids.pop(f.get("stream_id"), None)
            return set(ids)

        def held_socket(n, seconds=60):
            """One socket that is still the same one eight seconds later: the hubs did not keep closing each other's."""
            def steady():
                a = live_sockets()
                if not a: return None
                time.sleep(8)
                return a & live_sockets()
            ok = until(steady, seconds)
            check(f"{n} the hubs hold one live socket through the relay (replies stream over it)", bool(ok), f"open now: {len(live_sockets())}")

        held_socket("3")
        t0 = time.time(); say("3", "hello bub from the desktop", "m-loop-1"); print(f"         (3 round trip {time.time() - t0:.1f}s incl. 3s settle)")

        # the other way in: what a phone or web client of the desktop hub sends (data/1 message.send)
        r = d.ok("message.send", {"thread": fth, "text": "hello bub from the phone", "clientId": "loop-phone-1"})
        got = until(lambda: count("hello bub from the phone") >= 1, 90); ans = until(lambda: answer_after("hello bub from the phone"), 90) if got else None
        time.sleep(3)
        check("3 a phone or web client's message (data/1 message.send) reaches the remote uberbot once and is answered", "_error" not in r and count("hello bub from the phone") == 1 and bool(ans), json.dumps(r)[:160])

        # the reply streams: the desktop's client is sent the text piece by piece while the agent on the remote hub is still writing
        live = Data(A, A.root)
        try:
            live.ok("subscribe", {"topic": "thread", "thread": fth})
            rpc(A, "turn.start", {"thread": fth, "text": "now watch this stream", "msg": "m-loop-live"})
            pieces, t_end = [], None; end = time.time() + (240 if o.vm_hub_env_file else 60)
            while time.time() < end and not (t_end and time.time() > t_end + 1):
                n = len(live.pushes); live.pump(0.2)
                for q in live.pushes[n:]:
                    if q.get("k") == "text" and q.get("thread") == fth and q.get("append"): pieces.append((time.time(), q["append"]))
                if not t_end and answer_after("now watch this stream"): t_end = time.time()
            spread = (pieces[-1][0] - pieces[0][0]) if pieces else 0
            check("3 the reply streams to the desktop piece by piece while the remote agent is still writing", len(pieces) >= 2 and (o.vm_hub_env_file or spread >= 0.6),
                  f"{len(pieces)} pieces over {spread:.1f}s" + (f", first {t_end - pieces[0][0]:.1f}s before the answer was whole" if pieces and t_end else ""))
        finally:
            live.close()

        if o.vm_hub_env_file:  # a real model answers: one turn proves the sign-in; the outages below are the transport's, proven with the stand-in
            report("4-7 messages written during outages", "not run", "not repeated with a real agent")
            raise Done()

        # 4 ---- the desktop bridge goes away and comes back
        stop("desktop-bridge", signal.SIGKILL)
        check("4 the door is closed while the bridge is down", http("GET", door_d + "/hello", timeout=3)[0] == 0)
        r = rpc(A, "turn.start", {"thread": fth, "text": "written with the bridge stopped", "msg": "m-loop-2"})
        check("4 the desktop still takes the message (held)", isinstance(r, dict) and r.get("ok") is True, json.dumps(r)[:200])
        time.sleep(4); check("4 nothing reached the remote hub yet", count("written with the bridge stopped") == 0)
        start_bridge()
        got = until(lambda: count("written with the bridge stopped") >= 1, 90)
        ans = until(lambda: answer_after("written with the bridge stopped"), 90)
        time.sleep(3)
        check("4 it arrives by itself once the bridge is back, exactly once", bool(got) and count("written with the bridge stopped") == 1, f"seen {count('written with the bridge stopped')}")
        check("4 and it is answered, and the answer is back", bool(ans) and bool(until(lambda: mirrored(ans["text"], "written with the bridge stopped"), 90)))

        # 5 ---- the control plane (the relay itself) restarts under both bridge ends
        if ext:
            report("5 a message written while the relay is down", "not run", "an existing control plane is not ours to restart")
        else:
            stop("api")
            check("5 the tunnel is down with the relay", bool(until(lambda: http("GET", door_d + "/hello", timeout=3)[0] in (0, 502, 503, 504), 20)))
            r = rpc(A, "turn.start", {"thread": fth, "text": "written without the relay", "msg": "m-loop-3"})
            check("5 the desktop still takes the message (held)", isinstance(r, dict) and r.get("ok") is True, json.dumps(r)[:200])
            time.sleep(5); start_api()
            t0 = time.time(); back = until(tunnel, 120)
            check("5 both bridge ends reconnect by themselves", bool(back), f"{time.time() - t0:.1f}s after the relay came back")
            got = until(lambda: count("written without the relay") >= 1, 120)
            ans = until(lambda: answer_after("written without the relay"), 90)
            time.sleep(3)
            check("5 the held message arrives exactly once", bool(got) and count("written without the relay") == 1, f"seen {count('written without the relay')}; {time.time() - t0:.1f}s after the relay came back")
            check("5 and it is answered, and the answer is back", bool(ans) and bool(until(lambda: mirrored(ans["text"], "written without the relay"), 90)))

            held_socket("5")

        # 6 ---- the remote hub restarts
        stop("vm")
        r = rpc(A, "turn.start", {"thread": fth, "text": "written while the remote hub restarted", "msg": "m-loop-4"})
        check("6 the desktop still takes the message (held)", isinstance(r, dict) and r.get("ok") is True, json.dumps(r)[:200])
        time.sleep(3); start_hub("vm", P_VHUB, P_DDOOR, P_VDOOR)
        check("6 the remote hub is back", bool(B.wait_up(90)))
        got = until(lambda: count("written while the remote hub restarted") >= 1, 120)
        ans = until(lambda: answer_after("written while the remote hub restarted"), 90)
        time.sleep(3)
        check("6 the held message arrives exactly once", bool(got) and count("written while the remote hub restarted") == 1, f"seen {count('written while the remote hub restarted')}")
        check("6 nothing said before the restart was lost", all(count(t) == 1 for t in ("hello bub from the desktop", "written with the bridge stopped") + (() if ext else ("written without the relay",))))
        check("6 and it is answered, and the answer is back", bool(ans) and bool(until(lambda: mirrored(ans["text"], "written while the remote hub restarted"), 90)))

        # 7 ---- the VM's agent restarts
        stop("vm-agent", signal.SIGKILL)
        r = rpc(A, "turn.start", {"thread": fth, "text": "written without the VM agent", "msg": "m-loop-5"})
        check("7 the desktop still takes the message (held)", isinstance(r, dict) and r.get("ok") is True, json.dumps(r)[:200])
        time.sleep(4); start_agent()
        t0 = time.time(); back = until(tunnel, 120)
        check("7 the tunnel is back by itself", bool(back), f"{time.time() - t0:.1f}s after the agent came back")
        got = until(lambda: count("written without the VM agent") >= 1, 120)
        ans = until(lambda: answer_after("written without the VM agent"), 90)
        time.sleep(3)
        check("7 the held message arrives exactly once", bool(got) and count("written without the VM agent") == 1, f"seen {count('written without the VM agent')}; {time.time() - t0:.1f}s after the agent came back")
        check("7 and it is answered, and the answer is back", bool(ans) and bool(until(lambda: mirrored(ans["text"], "written without the VM agent"), 90)))

        held_socket("7")

        # 8 ---- the VM renews its device certificate (a new key, a CSR over mTLS): the agent takes the new one by itself
        before = open(f"{root}/certs/vm/device.crt").read()
        sh(["bash", agent_sh, "renew"], env=vm_env)
        after = open(f"{root}/certs/vm/device.crt").read()
        check("8 the VM renews its certificate over mTLS with a new key", after != before and "BEGIN CERTIFICATE" in after)
        took = until(lambda: "detected rotated client cert" in open(log("vm-agent"), errors="replace").read(), 40)
        check("8 the agent notices the new certificate and reconnects with it", bool(took) and bool(until(tunnel, 60)))
        r = rpc(A, "turn.start", {"thread": fth, "text": "written after the certificate changed", "msg": "m-loop-6"})
        got = until(lambda: count("written after the certificate changed") >= 1, 120)
        ans = until(lambda: answer_after("written after the certificate changed"), 90)
        time.sleep(3)
        check("8 a message after the change arrives exactly once and is answered", isinstance(r, dict) and r.get("ok") is True and bool(got) and count("written after the certificate changed") == 1 and bool(ans))
        s2, b2 = http("GET", f"{api}/v1/vms/{vm}", token)
        check("8 the control plane still shows the VM connected over mTLS", s2 == 200 and json.loads(b2).get("tunnelState") == "connected_mtls", b2[:160].decode("utf-8", "replace"))

        # 9 ---- the desktop's connection goes dead without closing (its network changed, it slept): the socket stays open on the
        #        relay's side and nothing answers. A bridge that connects then is let in within seconds, not after the idle timeout.
        if ext:
            report("9 a desktop whose old connection went silent gets back in", "not run", "needs the relay build under test (the one that already runs may be older)")
        else:
            door2 = f"http://127.0.0.1:{o.base_port + 6}"
            os.killpg(PROCS["desktop-bridge"].pid, signal.SIGSTOP)  # open sockets, a process that answers nothing
            try:
                spawn("desktop-bridge-2", [o.relay_bin, "desktop-bridge", "--api-url", api, "--vm-id", vm, "--token-file", f"{root}/user.token",
                                           "--local-hub", f"http://127.0.0.1:{P_DHUB}", "--peer-listen", f"127.0.0.1:{o.base_port + 6}"],
                      {"PATH": os.environ["PATH"], "HOME": root, "RUST_LOG": "info"}, log("desktop-bridge-2"))
                t0 = time.time(); inside = until(lambda: http("GET", door2 + "/hello", timeout=3)[0] == 200, 40)
                check("9 a desktop whose old connection went silent gets back in within seconds", bool(inside) and time.time() - t0 < 20, f"{time.time() - t0:.1f}s")
            finally:
                os.killpg(PROCS["desktop-bridge"].pid, signal.SIGCONT)
            # the old one, awake again, finds itself closed and asks again: the one that answers keeps the VM (no taking turns)
            time.sleep(8)
            check("9 the connection that answers keeps the VM when the old one wakes up", http("GET", door2 + "/hello", timeout=3)[0] == 200)
            stop("desktop-bridge-2")
            check("9 and the first bridge is back in once the other is gone", bool(until(lambda: http("GET", door_d + "/hello", timeout=3)[0] == 200, 60)))

        # 10 ---- a room on the remote hub, used from the desktop and from a phone client. Last on purpose: each post to a room the
        # uberbot sits in opens a mailroom lane for it, which the stand-in agent never closes; a hub restart after that hands the
        # lanes back to the uberbot mid-turn and the stand-in never ends that turn (seen: steps 6-8 then get no answer).
        rr = rpc(B, "bots.room", {"room": "rloop", "name": "loop", "members": bub}); rpc(B, "bots.post", {"room": "rloop", "text": "hello from the remote hub"})
        froom = f"{link}~rloop"
        listed = until(lambda: any(x.get("id") == froom for x in d.ok("bots.list").get("rooms", [])), 90)
        r1 = rpc(A, "bots.post", {"room": froom, "text": "hello room from the desktop"}) if listed else {}
        r2 = d.ok("room.post", {"room": froom, "text": "hello room from the phone", "clientId": "loop-room-1"}) if listed else {"_error": "room not listed"}
        landed = lambda t: sum(1 for e in bots.log_of(vhome) if e.get("$") == "RoomPosted" and e.get("room") == "rloop" and e.get("text") == t)  # noqa: E731
        both = until(lambda: landed("hello room from the desktop") >= 1 and landed("hello room from the phone") >= 1, 90)
        time.sleep(2)
        check("10 the desktop sees the remote hub's room, and posts from the desktop and from a phone client land in it once each",
              rr.get("ok") is True and bool(listed) and bool(both) and landed("hello room from the desktop") == 1 and landed("hello room from the phone") == 1 and r1.get("ok") is True and "_error" not in r2,
              json.dumps([bool(listed), r1, r2])[:200])
        back = until(lambda: any(x.get("text") == "hello from the remote hub" for x in (d.ok("room.posts", {"room": froom}).get("posts") or [])), 60) if listed else None
        check("10 and the room's posts made on the remote hub read back on the desktop", bool(back))

        # ---- nothing secret in what the pieces logged
        logs = "".join(open(log(n), errors="replace").read() for n in ("api", "vm-agent", "desktop-bridge", "desktop-bridge-2") if os.path.exists(log(n)))
        check("no user token, enrollment token or hub token in the control plane and bridge logs", not any(s and s in logs for s in (token, enroll, A.root, B.root)))
        check("the bridges say when they connect (an operator can see what the tunnel is doing)", "connected to enterprise relay" in logs)
    except Done: pass  # a check that the rest depends on failed, or there was nothing more to run
    except Exception as e:  # a step that could not be done at all: said (scrubbed), counted as a failure, and everything below still runs
        check("the run completed", False, scrub(f"{type(e).__name__}: {e}")[:400])
    finally:
        for s_ in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):  # a signal arriving during a normal end must not cut the cleanup short either
            signal.signal(s_, signal.SIG_IGN)
        def each(what, f):  # every piece of cleanup runs whatever the others did
            try: f()
            except Exception as e: check(f"cleanup: {what}", False, type(e).__name__); return False
            return True
        for n in list(PROCS): each("stop " + n, lambda n=n: stop(n))
        if ext and vm:  # leave nothing behind on a control plane that is not ours
            def gone():
                http("POST", f"{api}/v1/vms/{vm}/stop", token); st = http("DELETE", f"{api}/v1/vms/{vm}", token)[0]
                left = [v for v in json.loads(http("GET", f"{api}/v1/vms", token)[1] or b"[]") if v.get("id") == vm and v.get("state") != "terminated"]
                check("the VM is stopped and deleted again", st in (200, 204) and not left, f"delete answered {st}")
            each("delete the VM", gone)
        if psql and db: each("drop the database", lambda: psql(f"DROP DATABASE IF EXISTS {db} WITH (FORCE);"))
        if psql and role: each("drop the role", lambda: psql(f"DROP ROLE IF EXISTS {role};"))
        if o.keep:  # what is kept is for reading: logs and the hubs' event logs, never a token, a key or a home's secrets
            def keep_clean():
                for d, _, files in os.walk(root):
                    for f in files:
                        full = os.path.join(d, f)
                        if not (f.endswith(".log") or f == "events.jsonl"): os.remove(full)
                for f in [os.path.join(d, x) for d, _, fs in os.walk(root) for x in fs]:
                    t = open(f, errors="replace").read(); c = scrub(t)
                    if c != t: open(f, "w").write(c)
            if each("strip what is kept", keep_clean): print("kept (logs only)", root)
            else: each("remove the run's folder (it could not be stripped)", lambda: shutil.rmtree(root))
        else: each("remove the run's folder", lambda: shutil.rmtree(root))
    return finish()


if __name__ == "__main__":
    sys.exit(main())
