#!/usr/bin/env python3
"""Real end-to-end run of sign-in and credential handoff to a remote hub (VM).

No Docker, nothing mocked on the path under test: a native bp-ent-api (API +
mTLS listener) on a throwaway Postgres database, the real VM agent script for
certificate enrollment, and the real `bp-ent-relay` binary for
`login` / `status` / `logout` and `vm-secrets-sync`.

  1. `bp-ent-relay login`: the PKCE loopback sign-in writes
     <home>/secrets/enterprise.json (0600); `status` and `logout` work from it.
     The browser's part is walked redirect by redirect against a real
     OpenID Connect identity provider (the repo's local one, over https).
  2. The person stores a secret, grants it to their VM, and the VM fetches it
     over its own mTLS certificate into <home>/secrets/api.env + provider env.
  3. Rotation reaches the VM; revocation removes it; another VM's certificate
     gets nothing; a revoked certificate is refused.
  4. No secret value appears in the API log, the audit log, any argv, or the
     command's output.
  5. Optional (BP_E2E_AGENT_TOKEN set): the handed-off credential runs a real
     agent turn on the "VM" (`claude -p`), proving it authenticates.

Needs BP_TEST_ADMIN_DATABASE_URL (a Postgres superuser URL). Prints only
PASS/FAIL lines; never a token or secret value.
"""
import hashlib, json, os, re, secrets, shutil, signal, socket, ssl, stat, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ADMIN_PG = os.environ.get("BP_TEST_ADMIN_DATABASE_URL", "postgres://postgres:sup3r@127.0.0.1:55432/postgres")


def find(name, *cands):
    for c in cands:
        if c and os.access(c, os.X_OK):
            return c
    p = shutil.which(name)
    if p:
        return p
    sys.exit(f"error: {name} not found")


API = find("bp-ent-api", os.environ.get("BP_API_BIN"), f"{ROOT}/target/debug/bp-ent-api")
RELAY = find("bp-ent-relay", os.environ.get("BP_RELAY_BIN"), f"{ROOT}/target/debug/bp-ent-relay")
PSQL = find("psql", os.environ.get("PSQL_BIN"), "/tmp/bpe-pg/venv/lib/python3.12/site-packages/pgserver/pginstall/bin/psql")
AGENT = f"{ROOT}/infra/boat/agent/boat-relay-agent.sh"

TMP = tempfile.mkdtemp(prefix="bp-creds-e2e.")
os.chmod(TMP, 0o700)
DB = "bp_creds_e2e_" + uuid.uuid4().hex[:10]
# The cluster-wide `bp_app` role is shared with every other suite on this
# Postgres (the Rust testkit sets this same password): never change it.
APP_PW = os.environ.get("BP_TEST_APP_PASSWORD", "bp_app_test")
CANARIES = []  # every secret value used; none may leak
OIDC_SECRET = "oidc-" + secrets.token_hex(16)
TLS = None  # trusts the local identity provider's CA
procs = []
passed = 0


def ok(msg):
    global passed
    passed += 1
    print(f"PASS {msg}", flush=True)


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    ok(msg)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def psql(url, sql):
    # Connection details go through the environment, not argv.
    pu = urllib.parse.urlparse(url)
    env = {"PATH": os.environ.get("PATH", ""), "PGHOST": pu.hostname or "127.0.0.1", "PGPORT": str(pu.port or 5432), "PGUSER": urllib.parse.unquote(pu.username or "postgres"),
           "PGPASSWORD": urllib.parse.unquote(pu.password or ""), "PGDATABASE": pu.path.lstrip("/") or "postgres"}
    r = subprocess.run([PSQL, "-v", "ON_ERROR_STOP=1", "-qAt"], input=sql, text=True, capture_output=True, env=env)
    if r.returncode != 0:
        raise RuntimeError("psql failed: " + r.stderr[-400:])
    return r.stdout.strip()


u = urllib.parse.urlparse(ADMIN_PG)
hostport = f"{u.hostname}:{u.port}" if u.port else u.hostname
ADMIN_DB = urllib.parse.urlunparse(u._replace(path=f"/{DB}"))
APP_DB = urllib.parse.urlunparse(u._replace(netloc=f"bp_app:{APP_PW}@{hostport}", path=f"/{DB}"))
API_PORT, MTLS_PORT = free_port(), free_port()
ORIGIN = f"http://127.0.0.1:{API_PORT}"
MTLS_API = f"https://127.0.0.1:{MTLS_PORT}"

# Only the control plane gets the database, the KEK and its settings. The
# desktop- and VM-side commands run with CLIENT_ENV: nothing of the server's.
CLIENT_ENV = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
CLIENT_ENV["DISPLAY"] = ""
ENV = dict(CLIENT_ENV)
ENV.update({
    "DATABASE_ADMIN_URL": ADMIN_DB, "DATABASE_URL": APP_DB, "BP_APP_DB_PASSWORD": APP_PW,
    "BP_PUBLIC_ORIGIN": ORIGIN, "BP_API_BASE_URL": ORIGIN, "BP_INSECURE_COOKIES": "1",
    "BP_KEK": "v1:" + __import__("base64").b64encode(secrets.token_bytes(32)).decode(),
    "BP_BOAT_CA_EPHEMERAL": "1", "BP_RELAY_MTLS_ADDR": f"127.0.0.1:{MTLS_PORT}", "BP_RELAY_MTLS_HOST": "localhost,127.0.0.1",
    "BP_BIND": f"127.0.0.1:{API_PORT}", "BP_HTTP_ALLOW_PRIVATE": "1", "BP_LOG_FORMAT": "text", "RUST_LOG": "debug", "DISPLAY": "",
})


def api(method, path, token=None, body=None):
    req = urllib.request.Request(ORIGIN + path, method=method, data=None if body is None else json.dumps(body).encode())
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, None


def run(cmd, env=None, timeout=60, **kw):
    """A desktop- or VM-side command (client environment unless told otherwise)."""
    return subprocess.run(cmd, env=env or CLIENT_ENV, capture_output=True, text=True, timeout=timeout, **kw)


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def cleanup():
    for s_ in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s_, signal.SIG_IGN)   # nothing may cut the cleanup short, however this run ended (a second Ctrl-C included)
    # Ask all, then wait for each to be really gone (killed if it must be): a hub still
    # writing would put the folder back after it is removed below.
    live = [p for p in reversed(procs) if p.poll() is None]
    for p in live:
        p.send_signal(signal.SIGTERM)
    deadline = time.time() + 5
    for p in live:
        try:
            p.wait(timeout=max(0.1, deadline - time.time()))
        except Exception:
            p.kill()
            try:
                p.wait(timeout=5)
            except Exception:
                pass
    try:
        psql(ADMIN_PG, f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{DB}' AND pid <> pg_backend_pid();")
        psql(ADMIN_PG, f'DROP DATABASE IF EXISTS "{DB}";')
    except Exception:
        pass
    shutil.rmtree(TMP, ignore_errors=True)


def enroll(vm_id, admin_tok, name, owner_tok):
    """A real certificate for the VM, through the VM agent script's CSR enrollment. The enrollment token is asked
    for by the person the VM is assigned to: the admin who made it is refused (a machine's identity is its person's)."""
    st, r = api("POST", f"/v1/vms/{vm_id}/wake", admin_tok)
    assert st == 200, f"wake {st}"
    st, r = api("POST", f"/v1/vms/{vm_id}/enroll", admin_tok, {})
    assert st == 403 and "enrollmentToken" not in (r or {}), f"the admin is not handed another person's VM identity: {st}"
    st, r = api("POST", f"/v1/vms/{vm_id}/enroll", owner_tok, {})
    assert st == 200, f"enroll token {st} {r}"
    certs = os.path.join(TMP, name, "certs")
    os.makedirs(certs, mode=0o700)
    e = dict(CLIENT_ENV, BOAT_CONFIG_FILE="/nonexistent", ENROLLMENT_TOKEN=r["enrollmentToken"], RELAY_API_URL=ORIGIN, VM_ID=vm_id,
             CERT_DIR=certs, RELAY_MTLS_URL=f"wss://127.0.0.1:{MTLS_PORT}/v1/relay/boat/connect")
    out = run(["bash", AGENT, "enroll"], env=e)
    assert out.returncode == 0, "agent enroll failed: " + out.stderr[-300:]
    return certs


def sync(home, certs, provider_env=None, expect=0):
    cmd = [RELAY, "vm-secrets-sync", "--api-url", MTLS_API, "--ca-cert", f"{certs}/ca.pem", "--client-cert", f"{certs}/device.crt",
           "--client-key", f"{certs}/device.key", "--home", home, "--exit-on-provider-change"]
    if provider_env:
        cmd += ["--provider-env", provider_env]
    out = run(cmd)
    OUTPUTS.append(out.stdout + out.stderr)
    assert out.returncode == expect, f"vm-secrets-sync exit {out.returncode} (wanted {expect}): {out.stderr[-300:]}"
    return out


OUTPUTS = []


def main():
    psql(ADMIN_PG, f"""SELECT pg_advisory_lock(7262696573656374);
DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bp_app') THEN CREATE ROLE bp_app LOGIN PASSWORD '{APP_PW}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF; END $$;
SELECT pg_advisory_unlock(7262696573656374);
CREATE DATABASE "{DB}";""")
    # A real OpenID Connect identity provider (the repo's local one, run natively over https with its own CA).
    oidc_port = free_port()
    issuer = f"https://localhost:{oidc_port}"
    ca_dir = os.path.join(TMP, "oidc-ca")
    oidc_env = dict(CLIENT_ENV, OIDC_CA_DIR=ca_dir, OIDC_ISSUER=issuer, OIDC_BROWSER_ORIGIN=issuer, OIDC_PORT=str(oidc_port),
                    OIDC_CLIENT_ID="bp-e2e-client", OIDC_CLIENT_SECRET=OIDC_SECRET, PYTHONDONTWRITEBYTECODE="1")
    oidc_log = open(os.path.join(TMP, "oidc.log"), "w")
    procs.append(subprocess.Popen([sys.executable, os.path.join(ROOT, "infra/docker/local/local_oidc.py")], env=oidc_env, stdout=oidc_log, stderr=subprocess.STDOUT))
    ca_crt = os.path.join(ca_dir, "ca.crt")
    global TLS
    for _ in range(120):
        try:
            TLS = ssl.create_default_context(cafile=ca_crt)
            if urllib.request.urlopen(issuer + "/healthz", timeout=2, context=TLS).status == 200:
                break
        except Exception:
            time.sleep(0.25)
    else:
        raise RuntimeError("the local identity provider did not come up")
    ENV["BP_EXTRA_CA_CERT_FILE"] = ca_crt
    ENV["LOCAL_OIDC_SECRET"] = OIDC_SECRET
    CANARIES.append(OIDC_SECRET)

    for args in (["migrate"], ["tenant", "create", "--name", "Acme Hardware", "--slug", "acme", "--admin-email", "admin@acme.test"]):
        r = run([API] + args, env=ENV)
        assert r.returncode == 0, f"bp-ent-api {args[0]} failed: {r.stderr[-300:]}"
    r = run([API, "idp", "add", "--slug", "acme", "--provider", "oidc", "--name", "Acme SSO", "--issuer", issuer, "--client-id", "bp-e2e-client",
             "--client-secret-env", "LOCAL_OIDC_SECRET", "--domain", "acme.test"], env=ENV)
    assert r.returncode == 0, f"idp add failed: {r.stderr[-300:]}"
    psql(ADMIN_DB, """INSERT INTO users (id, tenant_id, email, name, role, status)
SELECT gen_random_uuid(), id, e, e, 'engineer', 'active' FROM tenants, (VALUES ('ann@acme.test'), ('bob@acme.test')) v(e) WHERE slug = 'acme';""")
    tok = {}
    for who in ("admin", "ann", "bob"):
        r = run([API, "token", "issue", "--slug", "acme", "--email", f"{who}@acme.test", "--name", "e2e", "--ttl-days", "1", "--activate"], env=ENV)
        assert r.returncode == 0, "token issue failed"
        tok[who] = r.stdout.strip()
    log = open(os.path.join(TMP, "api.log"), "w")
    procs.append(subprocess.Popen([API, "serve"], env=ENV, stdout=log, stderr=subprocess.STDOUT))
    for _ in range(120):
        try:
            if urllib.request.urlopen(ORIGIN + "/readyz", timeout=2).status == 200:
                break
        except Exception:
            time.sleep(0.25)
    else:
        raise RuntimeError("bp-ent-api did not come up")
    st, me = api("GET", "/v1/me", tok["ann"])
    ann_id, tenant_id = me["userId"], me["tenantId"]
    st, bob_me = api("GET", "/v1/me", tok["bob"])

    # ---------------------------------------------------------- 1. sign-in
    r = run([RELAY, "login", "--url", ORIGIN, "--org", "no-such-org", "--home", os.path.join(TMP, "nohome"), "--no-browser"], timeout=20)
    check(r.returncode != 0 and "no single sign-on" in r.stderr and not os.path.exists(os.path.join(TMP, "nohome", "secrets")), "an unknown workspace is said plainly, at once")
    desk = os.path.join(TMP, "desktop-home")
    os.makedirs(desk)
    p = subprocess.Popen([RELAY, "login", "--url", ORIGIN, "--org", "acme", "--home", desk, "--no-browser", "--device-name", "E2E laptop"],
                         env=CLIENT_ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    procs.append(p)
    link = None
    deadline = time.time() + 20
    err_seen = ""
    while time.time() < deadline and not link:
        line = p.stderr.readline()
        err_seen += line
        m = re.search(r"(http://127\.0\.0\.1:\d+/v1/auth/oauth/start\?\S+)", line)
        if m:
            link = m.group(1)
    assert link, "login printed no sign-in link"
    q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
    check(q["org"] == ["acme"] and "idpId" in q and re.fullmatch(r"http://127\.0\.0\.1:\d+/callback", q["desktopRedirect"][0]) and len(q["desktopChallenge"][0]) == 43,
          "login prints a sign-in link carrying a loopback redirect and an S256 challenge")
    # What the browser does, step by step, following every redirect for real:
    # control plane -> identity provider (ann signs in) -> control plane callback -> the loopback listener.
    def hop(url, cookie=None, context=None):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        handlers = [NoRedirect]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        req = urllib.request.Request(url)
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            resp = urllib.request.build_opener(*handlers).open(req, timeout=15)
            return resp.status, "", resp.headers, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location", ""), e.headers, e.read().decode(errors="replace")
    st, to_idp, hdrs, _ = hop(link)
    login_cookie = next((c.split(";")[0] for c in hdrs.get_all("Set-Cookie", []) if "bpe_login=" in c), None)
    check(st in (302, 303, 307) and to_idp.startswith(issuer + "/authorize?") and login_cookie,
          "the control plane accepts the printed link and sends the browser to the org's identity provider")
    st, to_cb, _, _ = hop(to_idp + "&persona=" + urllib.parse.quote("ann@acme.test"), context=TLS)
    check(st in (302, 303, 307) and to_cb.startswith(ORIGIN + "/v1/auth/callback?"), "ann signs in at the identity provider, which sends the browser back")
    st, to_loop, _, body = hop(to_cb, cookie=login_cookie)
    check(st in (302, 303) and to_loop.startswith(q["desktopRedirect"][0] + "?code="),
          "the control plane verifies the sign-in (code exchange, ID token, PKCE) and redirects to the desktop's loopback listener with a one-time code")
    code = urllib.parse.parse_qs(urllib.parse.urlparse(to_loop).query)["code"][0]
    # Without the browser that started it (no binding cookie) the same callback is refused.
    st, loc2, _, _ = hop(to_cb)
    check(loc2.startswith(ORIGIN + "/login?error=") and "code=" not in loc2, "the callback replayed (state already spent, no binding cookie) yields no code, only the sign-in page with an error")
    page = urllib.request.urlopen(to_loop, timeout=10).read().decode()
    out, err = p.communicate(timeout=30)
    OUTPUTS.append(out + err_seen + err)
    check(p.returncode == 0 and "Signed in to Acme Hardware as ann@acme.test" in out, "login finishes and says who signed in")
    check("signed in" in page and code not in page, "the browser lands on a plain 'signed in' page")
    ent = os.path.join(desk, "secrets", "enterprise.json")
    doc = json.load(open(ent))
    CANARIES.append(doc["token"])
    check(doc["url"] == ORIGIN and doc["token"].startswith("bpe_") and mode(ent) == 0o600 and mode(os.path.dirname(ent)) == 0o700,
          "enterprise.json holds the server and a token, owner-only (0600 in 0700)")
    st, me2 = api("GET", "/v1/me", doc["token"])
    check(st == 200 and me2["email"] == "ann@acme.test" and me2["authKind"] != "session", "the stored token is ann's desktop token and works")
    st, _ = api("POST", "/v1/auth/desktop/token", None, {"code": code, "codeVerifier": "x" * 43})
    check(st == 401, "the one-time code is spent")

    # ------------------------------------------------- 2. the VM and its certificate
    st, vm = api("POST", "/v1/vms", tok["admin"], {"name": "ann-hub", "assignedUserId": ann_id})
    assert st in (200, 201), f"create vm {st} {vm}"
    st, vm_b = api("POST", "/v1/vms", tok["admin"], {"name": "bob-hub", "assignedUserId": bob_me["userId"]})
    assert st in (200, 201)
    r = run([RELAY, "status", "--home", desk])
    OUTPUTS.append(r.stdout + r.stderr)
    check(r.returncode == 0 and "ann@acme.test" in r.stdout and "Remote hub ann-hub" in r.stdout and "bob-hub" not in r.stdout,
          "status shows the account and only ann's remote hub")
    desk_tok_early = doc["token"]
    certs = enroll(vm["id"], tok["admin"], "vm-a", tok["ann"])
    certs_b = enroll(vm_b["id"], tok["admin"], "vm-b", tok["bob"])
    ok("both VMs enrolled real mTLS certificates through the agent script")
    home = os.path.join(TMP, "vm-a", "home")
    home_b = os.path.join(TMP, "vm-b", "home")
    prov = os.path.join(TMP, "vm-a", "provider.env")
    os.makedirs(os.path.join(home, "secrets"), mode=0o700)
    with open(os.path.join(home, "secrets", "api.env"), "w") as f:
        f.write("MY_OWN='typed-on-the-vm'\n")

    out = sync(home, certs, prov)
    check("0 credential(s)" in out.stdout and not os.path.exists(prov), "before any grant the VM gets nothing")

    # ------------------------------------------- connect: the desktop reaches its remote hub
    # A stand-in for the hub on the VM (the other suites run real hubs; this
    # checks `connect` finds the VM and carries a request there and back).
    # No --peer-listen below: connect gives each remote hub its own local port, derived from the VM's id.
    hub_port, peer_port = free_port(), 41000 + uuid.UUID(vm["id"]).int % 9000
    stub = os.path.join(TMP, "stub_hub.py")
    with open(stub, "w") as f:
        f.write("import http.server,sys\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        b=b'{\"ok\":true,\"hub\":\"ann-hub\"}' if self.path=='/healthz' else b'{}'\n"
                "        self.send_response(200 if self.path=='/healthz' else 404); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)\n"
                "    def log_message(self,*a): pass\n"
                "http.server.HTTPServer(('127.0.0.1',int(sys.argv[1])),H).serve_forever()\n")
    procs.append(subprocess.Popen([sys.executable, stub, str(hub_port)], env=CLIENT_ENV))
    agent_log = open(os.path.join(TMP, "agent.log"), "w")
    stub_agent = subprocess.Popen([RELAY, "boat-agent", "--relay-url", f"wss://127.0.0.1:{MTLS_PORT}/v1/relay/boat/connect", "--ca-cert", f"{certs}/ca.pem",
                                   "--client-cert", f"{certs}/device.crt", "--client-key", f"{certs}/device.key", "--local-hub", f"http://127.0.0.1:{hub_port}",
                                   "--peer-listen", f"127.0.0.1:{free_port()}"], env=CLIENT_ENV, stdout=agent_log, stderr=subprocess.STDOUT)
    procs.append(stub_agent)
    conn_log = open(os.path.join(TMP, "connect.log"), "w")
    conn = subprocess.Popen([RELAY, "connect", "--home", desk, "--local-hub", f"http://127.0.0.1:{free_port()}"],
                            env=CLIENT_ENV, stdout=conn_log, stderr=subprocess.STDOUT)
    procs.append(conn)
    reached = None
    for _ in range(80):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{peer_port}/healthz", timeout=3) as r:
                reached = json.loads(r.read())
                break
        except Exception:
            time.sleep(0.25)
    conn_log.flush()
    said = open(os.path.join(TMP, "connect.log")).read()
    OUTPUTS.append(said)
    check(reached == {"ok": True, "hub": "ann-hub"} and "Connecting to remote hub ann-hub" in said and f"http://127.0.0.1:{peer_port} " in said,
          "connect (no flags but the home) finds ann's remote hub on that hub's own local port, and a request reaches it through the relay and back")
    st, vms_now = api("GET", "/v1/vms", desk_tok_early)
    check(any(v["id"] == vm["id"] and v["tunnelState"] == "connected_mtls" for v in vms_now), "the server shows the remote hub online")
    r = run([RELAY, "status", "--home", desk])
    check("Remote hub ann-hub: running, online" in r.stdout, "status says it is running and online")
    conn.send_signal(signal.SIGTERM)
    conn.wait(timeout=10)
    stub_agent.send_signal(signal.SIGTERM)
    stub_agent.wait(timeout=10)

    # ------------------------- pairing with a headless VM: two real hubs, nobody at the VM
    hub_bin = os.environ.get("BP_HUB_BIN") or next((c for c in ("/home/h/.backplane-gpui-dev/builds/20261130-150842-8c170f684d/backplane-hub",) if os.access(c, os.X_OK)), "")
    cli_bin = os.environ.get("BP_BACKPLANE_BIN") or (os.path.join(os.path.dirname(hub_bin), "backplane") if hub_bin else "")
    if hub_bin and os.access(cli_bin, os.X_OK):
        vm_hub_home = os.path.join(TMP, "vm-a", "hubhome")
        os.makedirs(vm_hub_home)
        p_vm, p_desk, vm_door, desk_door = free_port(), free_port(), free_port(), free_port()

        # BP_E2E_OVER_LINK=1 (needs a hub + CLI with reverse-link pairing, Backplane #1878): the desktop hub is
        # told NO address for itself; the remote hub reaches it over the desktop's own outbound requests.
        over_link = os.environ.get("BP_E2E_OVER_LINK") == "1"
        door_of = lambda v: 41000 + uuid.UUID(v["id"]).int % 9000  # noqa: E731  (connect's own port for that remote hub)
        if over_link:
            desk_door = door_of(vm)   # and connect --pair below is given no --peer-listen

        def start_hub(name, home_dir, port, seen_at, logname):
            # `seen_at`: the address the OTHER hub is to use for this one (its bridge door on the other machine); None = say nothing.
            env = {"PATH": "/usr/bin:/bin", "HOME": os.path.dirname(home_dir), "BACKPLANE_NO_UPDATE": "1", "BACKPLANE_ORDER_SERVER": "http://127.0.0.1:9",
                   "BACKPLANE_NAME": name}
            if seen_at:
                env["BACKPLANE_URL"] = f"http://127.0.0.1:{seen_at}"
            f = open(os.path.join(TMP, logname), "w")
            hp = subprocess.Popen([hub_bin, "--home", home_dir, "--port", str(port), "--host", "127.0.0.1", "--no-tailscale", "--foreground"],
                                  env=env, cwd=os.path.dirname(home_dir), stdout=f, stderr=subprocess.STDOUT)
            procs.append(hp)
            for _ in range(80):
                try:
                    if urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2).status == 200:
                        return hp
                except Exception:
                    time.sleep(0.25)
            raise RuntimeError(f"hub {name} did not come up")

        start_hub("vmhub", vm_hub_home, p_vm, desk_door, "vm-hub.log")
        start_hub("deskhub", desk, p_desk, None if over_link else vm_door, "desk-hub.log")   # the desktop hub lives in the home that holds the sign-in
        vm_side = dict(CLIENT_ENV, HOME=os.path.join(TMP, "vm-a"))
        procs.append(subprocess.Popen([RELAY, "boat-agent", "--relay-url", f"wss://127.0.0.1:{MTLS_PORT}/v1/relay/boat/connect", "--ca-cert", f"{certs}/ca.pem",
                                       "--client-cert", f"{certs}/device.crt", "--client-key", f"{certs}/device.key", "--local-hub", f"http://127.0.0.1:{p_vm}",
                                       "--peer-listen", f"127.0.0.1:{vm_door}"], env=vm_side, stdout=open(os.path.join(TMP, "agent2.log"), "w"), stderr=subprocess.STDOUT))
        # The VM's pairing agent: the only thing "at" the VM.
        procs.append(subprocess.Popen([RELAY, "vm-pairing", "--api-url", MTLS_API, "--ca-cert", f"{certs}/ca.pem", "--client-cert", f"{certs}/device.crt",
                                       "--client-key", f"{certs}/device.key", "--home", vm_hub_home, "--backplane-bin", cli_bin, "--watch", "2"],
                                      env=vm_side, stdout=open(os.path.join(TMP, "vm-pairing.log"), "w"), stderr=subprocess.STDOUT))
        pair_log = os.path.join(TMP, "connect-pair.log")
        # (--no-over-link: this hub build predates the reverse link; each hub is told the other's bridge door instead.)
        cp = subprocess.Popen([RELAY, "connect", "--home", desk, "--pair", *([] if over_link else ["--no-over-link"]), "--backplane-bin", cli_bin,
                               "--local-hub", f"http://127.0.0.1:{p_desk}", *([] if over_link else ["--peer-listen", f"127.0.0.1:{desk_door}"])],
                              env=dict(CLIENT_ENV, HOME=TMP), stdout=open(pair_log, "w"), stderr=subprocess.STDOUT)
        procs.append(cp)
        said = ""
        for _ in range(240):
            said = open(pair_log).read()
            if "Paired with" in said or "not paired" in said or cp.poll() is not None:
                break
            time.sleep(0.5)
        OUTPUTS.append(said)
        check("Paired with vmhub." in said and "not paired" not in said,
              "connect --pair pairs the desktop hub with the remote hub: the code and the approval happened on the VM with nobody there")

        def peer_names(home_dir):
            names = set()
            for line in open(os.path.join(home_dir, "events.jsonl"), errors="replace"):
                if "PeerSet" in line:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    e = e.get("e", e)
                    if e.get("$") == "PeerSet" and not e.get("revoked"):
                        names.add(e.get("name"))
            return names
        linked = False
        for _ in range(40):
            if "vmhub" in peer_names(desk) and "deskhub" in peer_names(vm_hub_home):
                linked = True
                break
            time.sleep(0.5)
        check(linked, "both real hubs now record each other as a linked machine")
        if over_link:
            vm_events = open(os.path.join(vm_hub_home, "events.jsonl"), errors="replace").read()
            check("over-its-reverse-link" in vm_events and f"127.0.0.1:{p_desk}" not in vm_events,
                  "over the reverse link: the remote hub holds no address for the desktop")
        exchange = psql(ADMIN_DB, "SELECT id FROM vm_pairings;")
        st, r = api("GET", f"/v1/vms/{vm['id']}/pairing?id={exchange}", desk_tok_early)
        check(st == 200 and r["state"] == "done" and "code" not in r, "the control plane's exchange is finished and holds no code")
        pairing_rows = psql(ADMIN_DB, "SELECT coalesce(string_agg(state || ':' || (code_enc IS NULL)::text || ':' || (check_code IS NULL)::text, ','), '') FROM vm_pairings;")
        check(pairing_rows == "done:true:true", "nothing of the pairing is left in the database but its outcome")
        vm_said = open(os.path.join(TMP, "vm-pairing.log")).read()
        OUTPUTS.append(vm_said)
        check("gave the control plane a pairing code" in vm_said and "approved the desktop's pairing request" in vm_said, "the VM's pairing agent made the code and approved exactly that request")
        # (That the VM approves ONLY the request showing the deposited check code is covered by the
        # relay crate's parser tests and the workspace crate's database test: a second join from this
        # already-paired desktop is refused by the hub outright, so it cannot be shown here.)
        cp.send_signal(signal.SIGTERM)
        cp.wait(timeout=10)

        if over_link:
            # A second remote hub of the same person, paired from the same desktop. Each gets its own local
            # port from connect; forced onto the first one's port, this second pairing does not complete.
            st, vm2 = api("POST", "/v1/vms", tok["admin"], {"name": "ann-hub-2", "assignedUserId": ann_id})
            assert st in (200, 201), f"create second vm {st} {vm2}"
            certs2 = enroll(vm2["id"], tok["admin"], "vm-c", tok["ann"])
            vm2_hub_home = os.path.join(TMP, "vm-c", "hubhome")
            os.makedirs(vm2_hub_home)
            p_vm2 = free_port()
            two = [start_hub("vmhub2", vm2_hub_home, p_vm2, door_of(vm2), "vm2-hub.log")]
            vm2_side = dict(CLIENT_ENV, HOME=os.path.join(TMP, "vm-c"))
            mtls2 = ["--ca-cert", f"{certs2}/ca.pem", "--client-cert", f"{certs2}/device.crt", "--client-key", f"{certs2}/device.key"]
            def started(pr):   # registered at once, so the cleanup at the end of the run has it whatever happens next
                procs.append(pr)
                two.append(pr)
                return pr
            started(subprocess.Popen([RELAY, "boat-agent", "--relay-url", f"wss://127.0.0.1:{MTLS_PORT}/v1/relay/boat/connect", *mtls2, "--local-hub", f"http://127.0.0.1:{p_vm2}",
                                         "--peer-listen", f"127.0.0.1:{free_port()}"], env=vm2_side, stdout=open(os.path.join(TMP, "agent3.log"), "w"), stderr=subprocess.STDOUT))
            started(subprocess.Popen([RELAY, "vm-pairing", "--api-url", MTLS_API, *mtls2, "--home", vm2_hub_home, "--backplane-bin", cli_bin, "--watch", "2"],
                                        env=vm2_side, stdout=open(os.path.join(TMP, "vm2-pairing.log"), "w"), stderr=subprocess.STDOUT))
            pair2_log = os.path.join(TMP, "connect-pair2.log")
            cp2 = started(subprocess.Popen([RELAY, "connect", "--home", desk, "--vm", "ann-hub-2", "--pair", "--backplane-bin", cli_bin, "--local-hub", f"http://127.0.0.1:{p_desk}"],
                                   env=dict(CLIENT_ENV, HOME=TMP), stdout=open(pair2_log, "w"), stderr=subprocess.STDOUT))
            said2 = ""
            for _ in range(240):
                said2 = open(pair2_log).read()
                if "Paired with" in said2 or "not paired" in said2 or cp2.poll() is not None:
                    break
                time.sleep(0.5)
            OUTPUTS.append(said2)
            check(door_of(vm2) != door_of(vm) and f"http://127.0.0.1:{door_of(vm2)} " in said2 and "Paired with vmhub2." in said2 and "not paired" not in said2,
                  "a second remote hub of the same person pairs from the same desktop, on its own local port")
            both = False
            for _ in range(40):
                if {"vmhub", "vmhub2"} <= peer_names(desk) and "deskhub" in peer_names(vm2_hub_home):
                    both = True
                    break
                time.sleep(0.5)
            check(both, "the desktop hub now records both remote hubs, and the second records the desktop")
            for pr in reversed(two):
                pr.send_signal(signal.SIGTERM)
            for pr in two:
                pr.wait(timeout=10)
            st, _ = api("DELETE", f"/v1/vms/{vm2['id']}", tok["admin"])
            assert st in (200, 204), f"delete second vm {st}"
    else:
        print("SKIP headless pairing: backplane-hub / backplane not found (set BP_HUB_BIN, BP_BACKPLANE_BIN)", flush=True)

    # ---------------------------------------------------- 3. hand over, with the desktop's token
    desk_tok = doc["token"]
    agent_token = os.environ.get("BP_E2E_AGENT_TOKEN", "")
    v_claude = agent_token or ("sk-ant-oat01-e2e-" + secrets.token_hex(12))
    v_dk1, v_dk2, v_bob = "dk-e2e-" + secrets.token_hex(12), "dk-e2e-rotated-" + secrets.token_hex(12), "ghp-bob-" + secrets.token_hex(12)
    CANARIES.extend([v_claude, v_dk1, v_dk2, v_bob])
    ids = {}
    for name, val in (("claude-code-oauth-token", v_claude), ("digikey-api-key", v_dk1)):
        st, r = api("POST", "/v1/vault/secrets", desk_tok, {"scope": "user", "name": name, "value": val})
        assert st == 201, f"create secret {st}"
        ids[name] = r["id"]
        st, _ = api("PUT", f"/v1/vms/{vm['id']}/secrets/{r['id']}", desk_tok)
        assert st == 204, f"grant {st}"
    st, r = api("POST", "/v1/vault/secrets", tok["bob"], {"scope": "user", "name": "gh-token", "value": v_bob})
    st2, _ = api("PUT", f"/v1/vms/{vm_b['id']}/secrets/{r['id']}", tok["bob"])
    assert st == 201 and st2 == 204
    st, _ = api("PUT", f"/v1/vms/{vm['id']}/secrets/{r['id']}", tok["bob"])
    check(st == 404, "bob cannot hand anything to ann's VM")
    st, _ = api("PUT", f"/v1/vms/{vm['id']}/secrets/{r['id']}", desk_tok)
    check(st == 404, "ann cannot hand over bob's secret")
    st, grants = api("GET", f"/v1/vms/{vm['id']}/secrets", desk_tok)
    check(st == 200 and sorted((g["envName"], g["status"]) for g in grants) == [("CLAUDE_CODE_OAUTH_TOKEN", "pending"), ("DIGIKEY_API_KEY", "pending")] and all(c not in json.dumps(grants) for c in CANARIES),
          "grants list as pending, with no value")

    out = sync(home, certs, prov, expect=10)
    api_env = open(os.path.join(home, "secrets", "api.env")).read()
    check(f"CLAUDE_CODE_OAUTH_TOKEN='{v_claude}'" in api_env and f"DIGIKEY_API_KEY='{v_dk1}'" in api_env and "MY_OWN='typed-on-the-vm'" in api_env,
          "the VM's api.env holds both credentials and keeps the key typed on the VM")
    check(open(prov).read() == f"CLAUDE_CODE_OAUTH_TOKEN='{v_claude}'\n" and mode(prov) == 0o600 and mode(os.path.join(home, "secrets", "api.env")) == 0o600,
          "the agent sign-in variable (only) is in the provider env, owner-only; exit code 10 asks for a hub restart")
    st, grants = api("GET", f"/v1/vms/{vm['id']}/secrets", desk_tok)
    check(all(g["status"] == "delivered" for g in grants), "the grants now show as delivered")
    out = sync(home, certs, prov)
    check("0 new, 0 updated, 0 removed" in out.stdout, "a second sync changes nothing")

    # ------------------------------------------- the VM's own push credential
    vm_ent = json.load(open(os.path.join(home, "secrets", "enterprise.json")))
    vm_tok = vm_ent["token"]
    CANARIES.append(vm_tok)
    check(vm_tok.startswith("bpe_v_") and vm_ent["url"] == ORIGIN and mode(os.path.join(home, "secrets", "enterprise.json")) == 0o600,
          "the same sync wrote the VM's enterprise.json with a push-only credential (not the person's token), owner-only")
    alert = {"pushType": "alert", "payload": {"aps": {"alert": "build finished"}}}
    st, r = api("POST", "/v1/push/send", vm_tok, alert)
    check(st == 200 and r["sent"] == 0 and r["failed"] == 0, "the hub's push call is accepted with it (ann has no phone registered here, so nothing is sent)")
    refused = [api(m, path, vm_tok, body)[0] for m, path, body in (("GET", "/v1/me", None), ("POST", "/v1/vault/resolve", {"names": ["digikey-api-key"]}), ("GET", "/v1/vault/secrets", None),
                                                                    ("GET", "/v1/vms", None), ("GET", "/v1/push/devices", None), ("GET", "/v1/me/settings-backup", None), ("GET", "/v1/me/tokens", None))]
    check(refused == [401] * 7, "that credential opens nothing else: not the account, the vault, the VMs, the devices or the settings backup")
    # The request exactly as the Backplane hub makes it (push/enterprise.rs).
    st, r = api("POST", "/v1/push/send", vm_tok, {"pushType": "alert", "priority": 10, "collapseId": "k1", "payload": {"aps": {"badge": 1}}, "through": False})
    check(st == 200, "the hub's own request shape is accepted")
    # A real backplane-hub started on what the sync wrote takes it as its push gateway.
    hub_bin = os.environ.get("BP_HUB_BIN") or next((c for c in ("/home/h/.backplane-gpui-dev/builds/20261130-150842-8c170f684d/backplane-hub",) if os.access(c, os.X_OK)), "")
    if hub_bin:
        hub_root = os.path.join(TMP, "real-hub")
        shutil.copytree(os.path.join(home, "secrets"), os.path.join(hub_root, "home", "secrets"))
        os.chmod(os.path.join(hub_root, "home", "secrets"), 0o700)
        hub_out = os.path.join(hub_root, "out.log")
        hub_env = {"PATH": "/usr/bin:/bin", "HOME": hub_root, "BACKPLANE_NO_UPDATE": "1", "BACKPLANE_ORDER_SERVER": "http://127.0.0.1:9"}
        with open(hub_out, "w") as f:
            hp = subprocess.Popen([hub_bin, "--home", os.path.join(hub_root, "home"), "--port", str(free_port()), "--host", "127.0.0.1", "--no-tailscale", "--foreground"],
                                  env=hub_env, cwd=hub_root, stdout=f, stderr=subprocess.STDOUT)
        procs.append(hp)
        line = f"push: Enterprise push gateway configured ({ORIGIN})"
        seen_it = False
        for _ in range(60):
            if line in open(hub_out).read():
                seen_it = True
                break
            time.sleep(0.25)
        hp.send_signal(signal.SIGTERM)
        try:
            hp.wait(timeout=10)
        except Exception:
            hp.kill()
        hub_said = open(hub_out).read()
        OUTPUTS.append(hub_said)
        check(seen_it, "a real backplane-hub started on the VM's synced home reports the Enterprise push gateway configured")
    else:
        print("SKIP real hub start: backplane-hub not found (set BP_HUB_BIN)", flush=True)

    out = sync(home_b, certs_b)
    b_env = open(os.path.join(home_b, "secrets", "api.env")).read()
    check(b_env == f"GH_TOKEN='{v_bob}'\n", "bob's VM gets bob's credential and none of ann's")
    # ann's certificate, asked at the wrong home: still only ann's.
    cross = os.path.join(TMP, "cross-home")
    sync(cross, certs)
    check(v_bob not in open(os.path.join(cross, "secrets", "api.env")).read(), "ann's certificate never yields bob's credential")

    # ---------------------------------------------------------------- rotate
    st, _ = api("PATCH", f"/v1/vault/secrets/{ids['digikey-api-key']}", desk_tok, {"value": v_dk2})
    assert st == 200, f"rotate {st}"
    out = sync(home, certs, prov)
    api_env = open(os.path.join(home, "secrets", "api.env")).read()
    check(f"DIGIKEY_API_KEY='{v_dk2}'" in api_env and v_dk1 not in api_env and "1 updated" in out.stdout, "a rotated value reaches the VM (no hub restart asked: not a sign-in variable)")

    # For joining this run to e2e/relay-loop (`--vm-hub-env-file`): keep a copy of
    # exactly what the sync wrote for the hub's environment. The path must not exist yet
    # (put it in a private folder); it is created owner-only and the caller removes it.
    keep = os.environ.get("BP_E2E_KEEP_PROVIDER_ENV", "")
    if keep and agent_token:
        # A new file only, never through a link: an existing path would keep its
        # own (maybe wider) permissions, so it is refused rather than reused.
        fd = os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(open(prov).read())

    # ------------------------------------------------- 5. a real agent turn (optional)
    if agent_token:
        if shutil.which("claude"):
            agent_home = os.path.join(TMP, "agent-home")
            os.makedirs(agent_home)
            e = {"PATH": os.environ["PATH"], "HOME": agent_home, "CLAUDE_CONFIG_DIR": os.path.join(agent_home, ".claude")}
            r = subprocess.run(["bash", "-c", f"set -a; . '{prov}'; set +a; exec claude -p 'Reply with exactly: HANDOFF-OK' --model haiku"],
                               env=e, capture_output=True, text=True, timeout=180, cwd=agent_home)
            OUTPUTS.append(r.stdout + r.stderr)
            check(r.returncode == 0 and "HANDOFF-OK" in r.stdout, "a real agent turn runs on the VM with only the handed-off credential")
        else:
            print("SKIP real agent turn: claude CLI not installed", flush=True)
    else:
        print("SKIP real agent turn: BP_E2E_AGENT_TOKEN not set", flush=True)

    # A restart owed is asked for until the supervisor says the hub has the new sign-in.
    stamp = prov + ".applied"
    def sync_stamped(expect):
        out = run([RELAY, "vm-secrets-sync", "--api-url", MTLS_API, "--ca-cert", f"{certs}/ca.pem", "--client-cert", f"{certs}/device.crt", "--client-key", f"{certs}/device.key",
                   "--home", home, "--provider-env", prov, "--applied-stamp", stamp, "--exit-on-provider-change"])
        OUTPUTS.append(out.stdout + out.stderr)
        assert out.returncode == expect, f"stamped sync exit {out.returncode}, wanted {expect}: {out.stderr[-200:]}"
    sync_stamped(10)
    sync_stamped(10)
    r = run([RELAY, "vm-secrets-applied", "--provider-env", prov, "--applied-stamp", stamp])
    assert r.returncode == 0, r.stderr[-200:]
    sync_stamped(0)
    check(all(c not in open(stamp).read() for c in CANARIES) and mode(stamp) == 0o600,
          "with a stamp, the hub restart is asked for (exit 10) on every sync until it is acknowledged; the stamp is a digest")

    # ---------------------------------------------------------------- revoke
    st, _ = api("DELETE", f"/v1/vms/{vm['id']}/secrets/{ids['claude-code-oauth-token']}", desk_tok)
    assert st == 204
    out = sync(home, certs, prov, expect=10)
    api_env = open(os.path.join(home, "secrets", "api.env")).read()
    check("CLAUDE_CODE_OAUTH_TOKEN" not in api_env and not os.path.exists(prov) and "DIGIKEY_API_KEY" in api_env and "MY_OWN" in api_env,
          "a revoked credential is removed from the VM at the next sync")
    st, r = api("POST", f"/v1/vms/{vm['id']}/cert/revoke", tok["admin"], {})
    assert st == 200, f"cert revoke {st}"
    out = sync(home, certs, prov, expect=1)
    check("certificate" in out.stderr and "DIGIKEY_API_KEY" in open(os.path.join(home, "secrets", "api.env")).read(),
          "a VM whose certificate was revoked is refused, and says why")
    st, _ = api("POST", "/v1/push/send", vm_tok, alert)
    check(st == 401, "and its push credential died with the certificate")

    # ---------------------------------------------------------------- logout
    r = run([RELAY, "logout", "--home", desk])
    OUTPUTS.append(r.stdout + r.stderr)
    st, _ = api("GET", "/v1/me", desk_tok)
    check(r.returncode == 0 and "revoked" in r.stdout and st == 401 and "token" not in json.load(open(ent)), "logout revokes the token on the server and forgets it")
    r = run([RELAY, "connect", "--home", desk])
    check(r.returncode != 0 and "login" in r.stderr, "connect without a sign-in says to log in")

    # ------------------------------------------------------------ 4. no leaks
    log.flush()
    api_log = open(os.path.join(TMP, "api.log")).read()
    audit = psql(ADMIN_DB, "SELECT coalesce(string_agg(action || ' ' || details::text, E'\\n'), '') FROM audit_log;")
    stored = psql(ADMIN_DB, "SELECT coalesce(string_agg(encode(value_enc, 'escape'), ''), '') FROM vault_secrets;")
    grants_tbl = psql(ADMIN_DB, "SELECT coalesce(string_agg(g::text, ''), '') FROM vm_secret_grants g;")
    everything = api_log + audit + stored + grants_tbl + "".join(OUTPUTS)
    leaked = [i for i, c in enumerate(CANARIES) if c and c in everything]
    check(not leaked, "no token or secret value in the API log (debug level), the audit log, the database at rest, or any command output")
    check(audit.count("vault.secret_revealed") >= 4 and "vm_sync" in audit and "vault.secret_granted_to_vm" in audit and "vault.secret_revoked_from_vm" in audit,
          "every handoff, disclosure and revocation is in the audit log")


def _stopped(signum, _frame):
    # A timeout or a cut-off run sends SIGTERM/SIGHUP, which would otherwise end Python without `finally`:
    # the API, hubs, agents and the database would be left behind.
    for s_ in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s_, signal.SIG_IGN)   # `timeout` signals twice (the child, then its group): the second must not cut the cleanup short
    raise SystemExit(128 + signum)


for _sig in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(_sig, _stopped)

try:
    main()
    print(f"\nALL {passed} CHECKS PASSED", flush=True)
    code = 0
except Exception as e:  # noqa: BLE001
    msg = str(e)
    for c in CANARIES:
        if c:
            msg = msg.replace(c, "[redacted]")
    print(f"FAIL {type(e).__name__}: {msg}", flush=True)
    try:
        tail = open(os.path.join(TMP, "api.log")).read()[-3000:]
        for c in CANARIES:
            if c:
                tail = tail.replace(c, "[redacted]")
        print("--- api log tail ---\n" + tail, flush=True)
    except Exception:
        pass
    code = 1
finally:
    cleanup()
sys.exit(code)
