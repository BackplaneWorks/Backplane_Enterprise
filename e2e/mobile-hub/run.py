#!/usr/bin/env python3
"""A phone, start to finish: sign in with the organization's SSO, see the Cloud Hub, wake it, connect to it.

Everything is the real thing except the model and the phone's screen: bp-ent-api with its mTLS relay listener (on a
throwaway database), the local OIDC identity provider (infra/docker/local/local_oidc.py, over TLS with its own CA),
the VM's device certificate enrolled by infra/boat/agent/boat-relay-agent.sh and `bp-ent-relay boat-agent` started by
that same script (so with the hub's token file, as on a real VM), and a real `backplane-hub` on a temp home whose agent
is the Backplane repo's stand-in. The phone is this script: it does exactly what the iOS and Android apps do, with the
same requests in the same order, and nothing a phone could not do (no hub token, no desktop, no relay binary).

Checked:
  1  sign in: the provider list, the browser leg (start -> identity provider -> callback, one cookie jar, as an
     in-app browser session has), the code on `backplane://enterprise/callback`, and the trade for an account token;
     a redirect that is not the app's, a wrong verifier and a used code are refused
  2  the account: /v1/me, and the Cloud Hub in /v1/vms, stopped
  3  connect before it runs is refused with `vm_not_running`; Wake starts it; it shows running and connected
  4  the phone's data socket through the control plane reaches the hub on the VM: hello, the hub's lists, a message
     to the hub's bot, the agent running THERE, the answer back on the phone
  5  plain HTTP through the same path; the hub never sees the account token, and the hub's token never leaves the VM
  6  someone else in the organization, no token, and the hub-to-hub surface are refused
  7  Stop ends the phone's socket and connect is refused again; Wake brings it back with no step on the VM
  8  sign out revokes the token: nothing answers it any more, and a socket still open is closed
  9  no account token, code, hub token or enrollment token in what the control plane and the VM's agent logged

  run.py --hub PATH/backplane-hub --backplane-repo PATH/Backplane [--api-bin ..] [--relay-bin ..] [--psql ..]
         [--base-port 18180] [--keep] [--hold DIR]
  --hold DIR: after checks 1-7, write DIR/rig.json ({api, org, persona, vm, idp, idpCa, tokenFile, ports}) and keep
              everything up until DIR/stop exists, so a phone or a simulator can be pointed at it: sign in as the persona
              in the browser, or paste DIR/token (a token of the throwaway account, mode 0600, revoked and removed after).
  The throwaway database's superuser URL comes from the environment only: BP_TEST_ADMIN_DATABASE_URL.

Needs bun (the stand-in's runtime), openssl, jq and curl (the enrollment script), psql. Exit 1 when a check failed, 2 when it could not run at all.
"""
import argparse, base64, hashlib, http.client, json, os, re, shutil, signal, ssl, subprocess, sys, tempfile, time, urllib.parse, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../.."))
PROCS = {}
SECRETS = []  # every secret value this run holds: scrubbed from anything it prints
MOBILE_REDIRECT = "backplane://enterprise/callback"


class Done(Exception):
    pass


def scrub(text):
    for v in SECRETS:
        if v: text = text.replace(v, "[secret]")
    text = re.sub(r"bpe_[a-z]+_[A-Za-z0-9_\-]+", "[token]", text)
    return re.sub(r"(postgres(?:ql)?://[^:/@\s]+):[^@\s]+@", r"\1:[password]@", text)


def sh(cmd, env=None, check=True, **kw):
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{os.path.basename(cmd[0])}: exit {r.returncode}: {scrub(r.stderr or r.stdout)[-600:]}")
    return r.stdout


def spawn(name, cmd, env, log):
    PROCS[name] = subprocess.Popen(cmd, env=env, stdout=open(log, "a"), stderr=subprocess.STDOUT, start_new_session=True)
    return PROCS[name]


def stop(name, sig=signal.SIGTERM):
    p = PROCS.pop(name, None)
    if not p: return
    try: os.killpg(p.pid, sig)
    except ProcessLookupError: pass
    try: p.wait(10)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL); p.wait(5)


def req(method, url, token=None, body=None, headers=None, cafile=None, timeout=15):
    """One request, never following a redirect (the phone's browser leg is walked by hand). -> (status, headers, body)"""
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https":
        c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ssl.create_default_context(cafile=cafile))
    else:
        c = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    h = dict(headers or {})
    if token: h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    try:
        c.request(method, (u.path or "/") + (("?" + u.query) if u.query else ""), body=data, headers=h)
        r = c.getresponse(); raw = r.read()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, raw
    except Exception as e:  # refused, timed out
        return 0, {}, str(e).encode()
    finally:
        c.close()


def jbody(raw):
    try: return json.loads(raw)
    except ValueError: return {}


def until(f, seconds=45, every=0.25):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v: return v
        time.sleep(every)
    return None


def _stopped(signum, _frame):
    for s_ in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s_, signal.SIG_IGN)
    raise SystemExit(128 + signum)


def pkce():
    verifier = base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def main():
    for s_ in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s_, _stopped)
    a = argparse.ArgumentParser()
    a.add_argument("--hub", required=True); a.add_argument("--backplane-repo", required=True)
    a.add_argument("--api-bin", default=os.path.join(REPO, "target/debug/bp-ent-api"))
    a.add_argument("--relay-bin", default=os.path.join(REPO, "target/debug/bp-ent-relay"))
    a.add_argument("--psql", default=os.environ.get("BP_E2E_PSQL") or shutil.which("psql") or "psql")
    a.add_argument("--base-port", type=int, default=18180); a.add_argument("--keep", action="store_true"); a.add_argument("--hold", default="")
    # the address a phone on the network reaches this machine at, for --hold (the control plane then listens on every interface)
    a.add_argument("--public-host", default="")
    o = a.parse_args()
    sys.path.insert(0, os.path.join(o.backplane_repo, "test/e2e/pairing"))
    from proto import Hub, Socket, check, report, finish  # noqa: E402
    from link import rpc  # noqa: E402
    from phone_machines import Data  # noqa: E402
    import bots  # noqa: E402

    class Phone(Data):
        """The phone's data socket, opened where the app opens it: under the control plane's path for this Cloud Hub."""
        def __init__(self, hub, path):
            Socket.__init__(self, hub, "", path)
            self.s.settimeout(30); self.next = 0; self.pushes = []; self.bins = []
            self.hello_frame = self.hello() if self.status == 101 else None

    bun = shutil.which("bun"); pg_admin = os.environ.get("BP_TEST_ADMIN_DATABASE_URL", "")
    if not bun or not pg_admin:
        report("mobile hub", "not run", "needs bun and BP_TEST_ADMIN_DATABASE_URL"); finish(); return 2
    P_API, P_MTLS, P_OIDC, P_VHUB, P_VDOOR = (o.base_port + i for i in range(5))
    host = o.public_host or "127.0.0.1"
    api = f"http://{host}:{P_API}"; mtls = f"https://localhost:{P_MTLS}"; idp = f"https://localhost:{P_OIDC}"
    root = tempfile.mkdtemp(prefix="bpe-mobile-hub-")
    psql = None; db = role = ""; vm = ""; token = admin = enroll = ""
    try:
        os.makedirs(f"{root}/certs/vm"); os.makedirs(f"{root}/bin"); os.makedirs(f"{root}/tools"); os.makedirs(f"{root}/oidc")
        log = lambda n: f"{root}/{n}.log"  # noqa: E731

        # ---- the identity provider (TLS, its own CA)
        oidc_secret = uuid.uuid4().hex; SECRETS.append(oidc_secret)
        spawn("oidc", [sys.executable, os.path.join(REPO, "infra/docker/local/local_oidc.py")],
              {"PATH": os.environ["PATH"], "HOME": f"{root}/oidc", "OIDC_CA_DIR": f"{root}/oidc/ca", "OIDC_PORT": str(P_OIDC), "OIDC_ISSUER": idp,
               "OIDC_BROWSER_ORIGIN": idp, "OIDC_CLIENT_ID": "bp-local-client", "OIDC_CLIENT_SECRET": oidc_secret}, log("oidc"))
        ca = f"{root}/oidc/ca/ca.crt"
        if not check("the identity provider is up", bool(until(lambda: os.path.isfile(ca) and req("GET", idp + "/healthz", cafile=ca)[0] == 200, 60))): raise Done()

        # ---- the control plane on a throwaway database (its own login role; no password on a command line)
        pg = urllib.parse.urlsplit(pg_admin); run_id = uuid.uuid4().hex[:10]; db = "bpe_mobile_" + run_id; role = "bpe_mobile_app_" + run_id
        role_pw = uuid.uuid4().hex + uuid.uuid4().hex; SECRETS.extend([role_pw, urllib.parse.unquote(pg.password or ""), pg.password or ""])
        pgenv = {"PATH": os.environ["PATH"], "PGPASSWORD": urllib.parse.unquote(pg.password or ""), "PGHOST": pg.hostname, "PGPORT": str(pg.port or 5432),
                 "PGUSER": pg.username, "PGDATABASE": pg.path.lstrip("/") or "postgres"}
        psql = lambda sql, database=None: sh([o.psql, "-v", "ON_ERROR_STOP=1", "-q"], env={**pgenv, **({"PGDATABASE": database} if database else {})}, input=sql)  # noqa: E731
        psql("SELECT pg_advisory_lock(7265001); DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='bp_app') THEN "
             "CREATE ROLE bp_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF; END $$; SELECT pg_advisory_unlock(7265001);")
        psql(f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT IN ROLE bp_app PASSWORD '{role_pw}'; CREATE DATABASE {db};")
        sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{root}/certs/ca.ec"])
        sh(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", f"{root}/certs/ca.ec", "-out", f"{root}/certs/ca.key"])
        sh(["openssl", "req", "-x509", "-new", "-key", f"{root}/certs/ca.key", "-subj", "/CN=mobile-hub VM CA", "-days", "2", "-out", f"{root}/certs/ca.crt",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        pghost = f"{pg.hostname}:{pg.port or 5432}"
        cp_env = {"PATH": os.environ["PATH"], "HOME": root, "RUST_LOG": "info", "BP_LOG_FORMAT": "text",
                  "DATABASE_URL": f"postgres://{role}:{role_pw}@{pghost}/{db}",
                  "BP_KEK": "v1:" + sh(["openssl", "rand", "-base64", "32"]).strip(),
                  "BP_PUBLIC_ORIGIN": api, "BP_API_BASE_URL": api, "BP_INSECURE_COOKIES": "1",
                  "BP_EXTRA_CA_CERT_FILE": ca, "BP_HTTP_ALLOW_PRIVATE": "1", "LOCAL_OIDC_SECRET": oidc_secret,
                  "BP_BIND": f"{'0.0.0.0' if o.public_host else '127.0.0.1'}:{P_API}", "BP_RELAY_MTLS_ADDR": f"127.0.0.1:{P_MTLS}", "BP_RELAY_MTLS_HOST": "localhost",
                  "BP_BOAT_CA_CERT_FILE": f"{root}/certs/ca.crt", "BP_BOAT_CA_KEY_FILE": f"{root}/certs/ca.key"}
        sh([o.api_bin, "migrate"], env={**cp_env, "DATABASE_ADMIN_URL": f"postgres://{pg.username}:{pg.password}@{pghost}/{db}"})
        sh([o.api_bin, "tenant", "create", "--name", "Acme Hardware", "--slug", "acme", "--admin-email", "admin@acme.test"], env=cp_env)
        sh([o.api_bin, "idp", "add", "--slug", "acme", "--provider", "oidc", "--name", "Acme SSO", "--issuer", idp, "--client-id", "bp-local-client",
            "--client-secret-env", "LOCAL_OIDC_SECRET", "--domain", "acme.test"], env=cp_env)
        # the person with the phone: an engineer, known to the organization, who has never signed in anywhere
        psql("INSERT INTO users (id, tenant_id, email, name, role, status) SELECT gen_random_uuid(), id, 'eng@acme.test', 'Acme Engineer', 'engineer', 'active' FROM tenants WHERE slug = 'acme';", db)
        admin = sh([o.api_bin, "token", "issue", "--slug", "acme", "--email", "admin@acme.test", "--name", "it-admin", "--ttl-days", "1", "--activate"], env=cp_env).strip(); SECRETS.append(admin)
        spawn("api", [o.api_bin, "serve"], cp_env, log("api"))
        if not check("the control plane is ready", bool(until(lambda: req("GET", f"{api}/readyz")[0] == 200, 60))): raise Done()

        # ================================================================ 1: sign in, as the phone does it
        s, _, b = req("GET", f"{api}/v1/auth/providers?org=acme"); provs = jbody(b) if s == 200 else []
        check("1 the phone lists the organization's sign-in providers", s == 200 and len(provs) == 1 and provs[0].get("provider") == "oidc", scrub(b[:200].decode("utf-8", "replace")))
        s, _, b = req("GET", f"{api}/v1/auth/providers?org=nobody-here")
        check("1 an unknown organization shows no providers (and no error that says it does not exist)", s == 200 and jbody(b) == [])
        idp_id = provs[0]["id"] if provs else ""

        def browser_leg(redirect, challenge, persona="eng@acme.test"):
            """start -> identity provider -> callback, in one cookie jar; answers where the browser is sent last."""
            q = urllib.parse.urlencode({"org": "acme", "idpId": idp_id, "desktopRedirect": redirect, "desktopChallenge": challenge})
            s, h, b = req("GET", f"{api}/v1/auth/oauth/start?{q}")
            if s not in (302, 303, 307): return s, jbody(b).get("error", {}).get("code", ""), ""
            jar = h.get("set-cookie", "").split(";")[0]
            s, h, _ = req("GET", h["location"] + "&persona=" + urllib.parse.quote(persona), cafile=ca)
            if s not in (302, 303): return s, "identity provider", ""
            s, h, _ = req("GET", h["location"], headers={"Cookie": jar})
            return s, h.get("location", ""), jar

        verifier, challenge = pkce()
        s, where, _ = browser_leg(MOBILE_REDIRECT, challenge)
        code = where[len(MOBILE_REDIRECT) + len("?code="):] if where.startswith(MOBILE_REDIRECT + "?code=") else ""; SECRETS.append(code)
        check("1 the browser ends on the app's own address with a code, and nothing else", s in (302, 303) and bool(code) and "&" not in code, f"{s} {scrub(where)[:80]}")
        s, _, _ = req("POST", f"{api}/v1/auth/desktop/token", body={"code": code, "codeVerifier": pkce()[0], "deviceName": "another app"})
        check("1 a code without the verifier is worth nothing (another app that took the address)", s == 401, str(s))
        s, _, _ = req("POST", f"{api}/v1/auth/desktop/token", body={"code": code, "codeVerifier": verifier})
        check("1 and that attempt used the code up", s == 401, str(s))
        refused = []
        for bad in ("backplane://enterprise/other", "backplane://evil/callback", "bpgpui://enterprise/callback", "https://evil.example/cb", MOBILE_REDIRECT + "?x=1", MOBILE_REDIRECT + "/"):
            refused.append(browser_leg(bad, challenge)[0])
        check("1 any redirect that is not exactly the app's (or a loopback listener) is refused before the browser leaves", all(c == 422 for c in refused), str(refused))
        verifier, challenge = pkce()
        s, where, _ = browser_leg(MOBILE_REDIRECT, challenge)
        code = where[len(MOBILE_REDIRECT) + len("?code="):] if where.startswith(MOBILE_REDIRECT + "?code=") else ""; SECRETS.append(code)
        s, _, b = req("POST", f"{api}/v1/auth/desktop/token", body={"code": code, "codeVerifier": verifier, "deviceName": "Acme Engineer's phone"})
        token = jbody(b).get("token", "") if s == 200 else ""; SECRETS.append(token)
        if not check("1 the code and its verifier are traded for an account token", s == 200 and token.startswith("bpe_u_") and bool(jbody(b).get("expiresAt")), f"{s}"): raise Done()
        s, where, _ = browser_leg(MOBILE_REDIRECT, pkce()[1], persona="stranger@elsewhere.test")
        check("1 someone the organization does not know gets no code", not where.startswith(MOBILE_REDIRECT), f"{s} {scrub(where)[:60]}")

        # ================================================================ 2: the account and its Cloud Hub
        s, _, b = req("GET", f"{api}/v1/me", token); me = jbody(b)
        me_id = me.get("userId", "")
        check("2 the phone reads its account", s == 200 and "eng@acme.test" in json.dumps(me) and bool(me_id), scrub(json.dumps(me))[:200])
        s, _, b = req("GET", f"{api}/v1/vms", token)
        check("2 no Cloud Hub yet: an empty list, not an error", s == 200 and jbody(b) == [], f"{s}")
        s, _, b = req("POST", f"{api}/v1/vms", admin, {"name": "cloud-hub-eng", "assignedUserId": me_id}); vm = jbody(b).get("id", "") if s in (200, 201) else ""
        if not check("2 the organization gives the person a Cloud Hub", bool(vm), scrub(b[:200].decode("utf-8", "replace"))): raise Done()
        s, _, b = req("POST", f"{api}/v1/vms", admin, {"name": "someone-elses"}); other_vm = jbody(b).get("id", "")
        mine = lambda: [v for v in jbody(req("GET", f"{api}/v1/vms", token)[2]) if isinstance(v, dict)]  # noqa: E731
        row = lambda: next((v for v in mine() if v.get("id") == vm), {})  # noqa: E731
        first = row()
        check("2 the phone lists its Cloud Hub, and only its own", [v.get("id") for v in mine()] == [vm] and first.get("name") == "cloud-hub-eng", json.dumps(mine())[:300])
        hub_base = f"{api}/v1/relay/hub/{vm}"

        # ---- the VM itself: a real hub and the agent script as the image runs it (nobody at the VM)
        with open(f"{root}/bin/claude", "w") as f: f.write(f'#!/bin/sh\nexec {bun} {o.backplane_repo}/test/tools/claude_standin.ts "$@"\n')
        for n in ("codex", "grok", "muse", "opencode"):
            with open(f"{root}/bin/{n}", "w") as f: f.write("#!/bin/sh\nexit 1\n")
        for n in os.listdir(f"{root}/bin"): os.chmod(f"{root}/bin/{n}", 0o755)
        os.symlink(o.relay_bin, f"{root}/tools/bp-ent-relay")
        vhome = f"{root}/vm/home"; proj = f"{root}/vm/proj"; os.makedirs(vhome); os.makedirs(proj)
        subprocess.run(["git", "init", "-q"], cwd=proj, check=True)
        with open(f"{vhome}/events.jsonl", "w") as f:
            f.write(json.dumps({"$": "ProjectCreated", "id": "p1", "title": "cloud-project", "root": proj, "at": 1}) + "\n")
            for k, v in (("onboard.done", "1"), ("onboard.uber", "1"), ("restart.continue", "off")):
                f.write(json.dumps({"$": "SettingSet", "key": k, "value": v, "at": int(time.time()) - 90}) + "\n")
        spawn("vm-hub", [o.hub, "--home", vhome, "--port", str(P_VHUB), "--no-tailscale", "--foreground"],
              {"PATH": f"{root}/bin:/usr/bin:/bin", "HOME": f"{root}/vm", "BACKPLANE_NO_UPDATE": "1", "BACKPLANE_AGENTS": f"{root}/bin", "BACKPLANE_ORDER_SERVER": "http://127.0.0.1:9",
               "BACKPLANE_KEYRING_LOCKED": "0", "BACKPLANE_PEERS": "", "BACKPLANE_NAME": "cloud-hub-eng", "FAKE_LOG": f"{root}/vm/standin.log",
               "BP_STANDIN_MODE": "stream", "BP_STREAM_N": "4", "BP_STREAM_MS": "150"}, log("vm-hub"))
        B = Hub(f"http://127.0.0.1:{P_VHUB}", "")
        if not check("the hub on the VM is up", bool(B.wait_up(90))): raise Done()
        B.root = open(f"{vhome}/token").read().strip(); SECRETS.append(B.root)
        vm_env = {"PATH": f"{root}/tools:" + os.environ["PATH"], "HOME": root, "RUST_LOG": "info", "BOAT_CONFIG_FILE": "/nonexistent",
                  "RELAY_API_URL": f"http://127.0.0.1:{P_API}", "RELAY_MTLS_API_URL": mtls, "RELAY_MTLS_URL": mtls.replace("https://", "wss://", 1) + "/v1/relay/boat/connect",
                  "CERT_DIR": f"{root}/certs/vm", "LOCAL_HUB_URL": f"http://127.0.0.1:{P_VHUB}", "PEER_LISTEN_ADDR": f"127.0.0.1:{P_VDOOR}",
                  "BOAT_HOME": vhome, "VM_ID": vm}
        agent_sh = os.path.join(REPO, "infra/boat/agent/boat-relay-agent.sh")

        # ================================================================ 3: not running -> Wake -> connected
        check("3 it shows as not running", first.get("state") not in ("running", None, ""), json.dumps(first)[:200])
        s, h, b = req("GET", f"{hub_base}/hello", token)
        check("3 connecting to a Cloud Hub that is not running says so (the phone offers Wake)", s == 409 and jbody(b).get("error", {}).get("code") == "vm_not_running" and h.get("x-backplane-relay") == "relay", f"{s} {b[:120]!r}")
        s, _, b = req("POST", f"{api}/v1/vms/{vm}/wake", token)
        check("3 the person wakes their own Cloud Hub from the phone", s == 200, f"{s} {scrub(b[:160].decode('utf-8', 'replace'))}")
        check("3 and cannot wake one that is not theirs", req("POST", f"{api}/v1/vms/{other_vm}/wake", token)[0] in (403, 404))
        check("3 it shows running, its hub not connected yet", row().get("state") == "running" and not str(row().get("tunnelState", "")).startswith("connected"), json.dumps(row())[:200])
        s, _, b = req("GET", f"{hub_base}/hello", token)
        check("3 connecting before the hub is there says 'not connected yet' (the phone keeps waiting)", s == 503 and jbody(b).get("error", {}).get("code") == "tunnel_down", f"{s}")
        # (the VM boots: it enrols its certificate with a one-time token the control plane made for it, then dials out)
        check("3 the admin who made the Cloud Hub is not handed its identity", req("POST", f"{api}/v1/vms/{vm}/enroll", admin)[0] == 403)
        s, _, b = req("POST", f"{api}/v1/vms/{vm}/enroll", token); enroll = jbody(b).get("enrollmentToken", "") if s == 200 else ""; SECRETS.append(enroll)
        sh(["bash", agent_sh, "enroll"], env={**vm_env, "ENROLLMENT_TOKEN": enroll})
        spawn("vm-agent", ["bash", agent_sh, "run"], vm_env, log("vm-agent"))
        ready = until(lambda: (lambda r: r if r.get("state") == "running" and str(r.get("tunnelState", "")).startswith("connected") else None)(row()), 60)
        if not check("3 the phone sees it running and connected", bool(ready), json.dumps(row())[:200]): raise Done()

        # ================================================================ 4: the phone's data socket on the Cloud Hub
        E = Hub(api, "")
        d = Phone(E, f"/v1/relay/hub/{vm}/ws?data=1&enc=json&token=" + urllib.parse.quote(token))
        if not check("4 the phone's data socket opens through the control plane and the hub greets it", d.status == 101 and bool(d.hello_frame), f"status {d.status}"): raise Done()
        bub = rpc(B, "bots.create", {"name": "bub"})["bot"]; rpc(B, "bots.uber", {"bot": bub})
        thb = next(e["thread"] for e in bots.log_of(vhome) if e.get("$") == "BotSet" and e.get("id") == bub and e.get("thread"))
        seen = until(lambda: any(x.get("id") == bub for x in (d.ok("bots.list").get("bots") or [])), 60)
        check("4 the phone lists the Cloud Hub's bot", bool(seen), json.dumps(d.ok("bots.list"))[:300])
        tl = d.ok("threads.list", {})
        check("4 and its threads", any(t.get("id") == thb for t in tl.get("threads", [])), json.dumps(tl)[:300])
        text = "written on the phone cloudword"
        r = d.ok("message.send", {"thread": thb, "text": text, "clientId": "mobile-hub-1"})
        check("4 a message written on the phone is taken by the Cloud Hub", r.get("entry", {}).get("text") == text, json.dumps(r)[:300])

        def answered():
            lg = bots.log_of(vhome); i = next((k for k, e in enumerate(lg) if e.get("$") == "MessagePosted" and e.get("text") == text), None)
            return None if i is None else next((e for e in lg[i + 1:] if e.get("$") == "MessagePosted" and e.get("thread") == thb and e.get("role") == "assistant" and (e.get("text") or "").startswith("cloudword0")), None)
        ans = until(answered, 90)
        check("4 the agent runs on the VM and answers that message", bool(ans), (ans or {}).get("text", "")[:80])
        back = until(lambda: any(e.get("text") == ans["text"] for e in (d.ok("thread.entries", {"thread": thb}).get("entries") or [])), 60) if ans else None
        check("4 and the answer is on the phone", bool(back))
        d2 = Phone(E, f"/v1/relay/hub/{vm}/ws?data=1&enc=json&token=" + urllib.parse.quote(token))
        check("4 a second device of the same person connects at the same time", d2.status == 101 and bool(d2.hello_frame) and "bots" in d2.ok("bots.list"))
        try: d2.s.close()
        except OSError: pass

        # ================================================================ 5: plain HTTP on the same path
        s, h, b = req("GET", f"{hub_base}/hello", token)
        direct = req("GET", f"http://127.0.0.1:{P_VHUB}/hello", B.root)
        check("5 the hub's own answer comes back through the control plane", s == 200 and h.get("x-backplane-relay") == "hub" and b[:24] == direct[2][:24] and len(b) > 8 and direct[0] == 200, f"{s} {len(b)} bytes")
        s, _, _ = req("GET", f"{hub_base}/healthz?token=" + urllib.parse.quote(token))
        check("5 the account token works in the address too (a phone names pictures by address)", s == 200, str(s))
        hublog = open(log("vm-hub"), errors="replace").read() + "".join(json.dumps(e) for e in bots.log_of(vhome))
        check("5 the hub on the VM never saw the account token", token not in hublog)
        everything = b"".join(req("GET", f"{hub_base}{p}", token)[2] for p in ("/hello", "/healthz", "/client/capabilities"))
        check("5 and the hub's own token never left the VM", B.root.encode() not in everything and B.root not in json.dumps(d.hello_frame))

        # ================================================================ 6: who and what is refused
        s1 = req("GET", f"{hub_base}/hello")[0]; s2 = req("GET", f"{hub_base}/hello", admin)[0]; s3 = req("GET", f"{hub_base}/hello", "bpe_u_" + "0" * 40)[0]
        s4 = req("GET", f"{api}/v1/relay/hub/{other_vm}/hello", token)[0]
        check("6 no token, a wrong token, the organization's admin and someone else's Cloud Hub are all refused", (s1, s2, s3) == (401, 404, 401) and s4 in (403, 404), str((s1, s2, s3, s4)))
        peer = [req("POST", f"{hub_base}{p}", token, body={})[0] for p in ("/far/rpc", "/bots/link", "/bots/pair/request", "/x/%2e%2e/far/rpc")]
        check("6 the hub-to-hub surface is not reachable from a phone's path", all(c in (403, 404) for c in peer), str(peer))
        nope = Phone(E, f"/v1/relay/hub/{vm}/ws?data=1&enc=json&token=" + urllib.parse.quote(admin))
        check("6 a socket with someone else's token is refused before it opens", nope.status == 404, str(nope.status))

        # ================================================================ 7: Stop, then Wake again
        s, _, _ = req("POST", f"{api}/v1/vms/{vm}/stop", admin)
        check("7 the Cloud Hub is stopped, and the phone's socket ends by itself", s == 200 and d.closed_within(15), str(s))
        s, _, b = req("GET", f"{hub_base}/hello", token)
        check("7 the phone is told it is not running again", s == 409 and row().get("state") != "running", f"{s} {json.dumps(row())[:120]}")
        s, _, _ = req("POST", f"{api}/v1/vms/{vm}/wake", token)
        again = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, 90)
        check("7 Wake from the phone brings it back with nothing done on the VM", s == 200 and bool(again), str(s))
        d = Phone(E, f"/v1/relay/hub/{vm}/ws?data=1&enc=json&token=" + urllib.parse.quote(token))
        check("7 and the conversation is there when the phone reconnects", d.status == 101 and any(e.get("text") == text for e in (d.ok("thread.entries", {"thread": thb}).get("entries") or [])))

        if o.hold:  # a phone or a simulator to look at it with: sign in as the persona, or paste the persona's token
            os.makedirs(o.hold, exist_ok=True)
            # (a second token of the throwaway account in the throwaway database, for the apps' token sign-in; mode 0600, gone with the run)
            pasted = sh([o.api_bin, "token", "issue", "--slug", "acme", "--email", "eng@acme.test", "--name", "held-rig", "--ttl-days", "1"], env=cp_env).strip(); SECRETS.append(pasted)
            fd = os.open(os.path.join(o.hold, "token"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, pasted.encode()); os.close(fd)
            shutil.copy(ca, os.path.join(o.hold, "idp-ca.crt"))
            with open(os.path.join(o.hold, "rig.json"), "w") as f:
                json.dump({"api": api, "org": "acme", "persona": "eng@acme.test", "vm": vm, "idp": idp, "idpCa": os.path.join(o.hold, "idp-ca.crt"),
                           "tokenFile": os.path.join(o.hold, "token"), "ports": [P_API, P_OIDC]}, f)
            print(f"held: {o.hold}/rig.json (touch {o.hold}/stop to go on)", flush=True)
            while not os.path.exists(os.path.join(o.hold, "stop")): time.sleep(1)
            for n in ("token", "idp-ca.crt", "rig.json"):
                try: os.remove(os.path.join(o.hold, n))
                except OSError: pass
            req("POST", f"{api}/v1/auth/logout", pasted)

        # ================================================================ 8: sign out
        s, _, _ = req("POST", f"{api}/v1/auth/logout", token)
        s1 = req("GET", f"{api}/v1/vms", token)[0]; s2 = req("GET", f"{hub_base}/hello", token)[0]
        check("8 signing out revokes the token: the account and the Cloud Hub no longer answer it", s == 204 and (s1, s2) == (401, 401), str((s, s1, s2)))
        check("8 and a socket the phone still held is closed", d.closed_within(45))

        # ================================================================ 9: nothing secret in the logs
        logs = "".join(open(log(n), errors="replace").read() for n in ("api", "vm-agent") if os.path.exists(log(n)))
        check("9 no account token, code, enrollment token or hub token in the control plane and VM agent logs", not any(s_ and s_ in logs for s_ in (token, admin, code, enroll, B.root)))
        check("9 the VM's agent says it serves phones (an operator can see why a phone can or cannot connect)", "serves view clients" in logs)
    except Done: pass
    except Exception as e:
        check("the run completed", False, scrub(f"{type(e).__name__}: {e}")[:400])
    finally:
        for s_ in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(s_, signal.SIG_IGN)
        def each(what, f):
            try: f()
            except Exception as e: check(f"cleanup: {what}", False, type(e).__name__); return False
            return True
        for n in list(PROCS): each("stop " + n, lambda n=n: stop(n))
        if psql and db: each("drop the database", lambda: psql(f"DROP DATABASE IF EXISTS {db} WITH (FORCE);"))
        if psql and role: each("drop the role", lambda: psql(f"DROP ROLE IF EXISTS {role};"))
        if o.keep:  # what is kept is for reading: logs and the hub's event log, never a token, a key or a home's secrets
            def keep_clean():
                for dd, _, files in os.walk(root):
                    for f in files:
                        if not (f.endswith(".log") or f == "events.jsonl"): os.remove(os.path.join(dd, f))
                for f in [os.path.join(dd, x) for dd, _, fs in os.walk(root) for x in fs]:
                    t = open(f, errors="replace").read(); c = scrub(t)
                    if c != t: open(f, "w").write(c)
            if each("strip what is kept", keep_clean): print("kept (logs only)", root)
            else: each("remove the run's folder (it could not be stripped)", lambda: shutil.rmtree(root))
        else: each("remove the run's folder", lambda: shutil.rmtree(root))
    return finish()


if __name__ == "__main__":
    sys.exit(main())
