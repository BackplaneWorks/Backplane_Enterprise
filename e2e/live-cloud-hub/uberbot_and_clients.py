#!/usr/bin/env python3
"""Live E2E suite for Scope 2 (Uberbot on Cloud Hub VM + relay/mobile streaming + reconnects)
and Scope 4 (Desktop `connect --pair`, Desktop auto-link/unlink, Mobile PR #1894 contract).

Runs against a live deployed Backplane Enterprise server (e.g. https://enterprise.backplaneworks.com).
Zero tokens or secrets are printed. Every temporary VM, desktop link, and secret is cleaned up on exit.

Usage:
  E2E_PROVIDER_VALUE=<optional-provider-key-or-token> \\
  python3 e2e/live-cloud-hub/uberbot_and_clients.py \\
    --api https://enterprise.backplaneworks.com \\
    --mtls https://enterprise.backplaneworks.com:8443 \\
    --token-file ~/.backplane-enterprise-prod/user.token \\
    --backplane-repo /home/h/Documents/Backplane/Backplane \\
    --hub-bin /home/h/.backplane-gpui-dev/builds/20261202-014041-3ffac6d288/backplane-hub \\
    --backplane-bin /home/h/.local/bin/backplane \\
    --relay-bin target/debug/bp-ent-relay
"""
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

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


def req(method, url, token=None, body=None, timeout=30, follow_redirects=True):
    h = {"Accept": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    if not follow_redirects:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(NoRedirect)
    else:
        opener = urllib.request.build_opener()
    try:
        with opener.open(r, timeout=timeout) as resp:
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


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def kill_proc(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--api", required=True)
    a.add_argument("--mtls", default="")
    a.add_argument("--token-file", required=True)
    a.add_argument("--backplane-repo", required=True)
    a.add_argument("--hub-bin", required=True)
    a.add_argument("--backplane-bin", default=shutil.which("backplane") or "backplane")
    a.add_argument("--relay-bin", default="target/debug/bp-ent-relay")
    a.add_argument("--org", default="backplane-works")
    a.add_argument("--secret-name", default="claude-code-oauth-token")
    a.add_argument("--name", default=f"e2e-neon-{int(time.time()) % 100000}")
    a.add_argument("--vm-id", default="", help="reuse an existing Cloud Hub VM id instead of creating/deleting one")
    a.add_argument("--boot-seconds", type=int, default=420)
    a.add_argument("--skip-desktop-autolink", action="store_true")
    a.add_argument("--keep", action="store_true")
    o = a.parse_args()

    api = o.api.rstrip("/")
    mtls = (o.mtls or (api + ":8443")).rstrip("/")
    token = open(os.path.expanduser(o.token_file)).read().strip()
    provider_val = os.environ.get("E2E_PROVIDER_VALUE", "").strip()

    sys.path.insert(0, os.path.join(o.backplane_repo, "test/e2e/pairing"))
    from proto import Hub, Socket  # noqa: E402
    from phone_machines import Data  # noqa: E402

    class Phone(Data):
        def __init__(self, hub, path):
            Socket.__init__(self, hub, "", path)
            self.s.settimeout(30)
            self.next = 0
            self.pushes = []
            self.bins = []
            self.hello_frame = self.hello() if self.status == 101 else None

    tmp = tempfile.mkdtemp(prefix="bpe-neon-e2e-")
    desk_home = os.path.join(tmp, "desk-home")
    os.makedirs(os.path.join(desk_home, "secrets"), mode=0o700, exist_ok=True)
    ent_json = os.path.join(desk_home, "secrets", "enterprise.json")
    with open(ent_json, "w") as f:
        json.dump({"url": api, "token": token}, f)
    os.chmod(ent_json, 0o600)

    desk_hub_proc = None
    bridge_proc = None
    autolink_proc = None
    autolink_state = os.path.join(tmp, "autolink-state")
    autolink_linked = False
    created_vm = ""
    created_secret = ""
    phone_ws = None
    desk_ws = None

    E = Hub(api, "")

    try:
        # ------------------------------------------------------------------
        # Phase 1: PR #1894 Mobile Enterprise API contract
        # ------------------------------------------------------------------
        s, _, b = req("GET", f"{api}/v1/signup/config")
        sc = jbody(b)
        check("1.1 /v1/signup/config matches mobile SocialConfig schema",
              s == 200 and isinstance(sc.get("enabled"), bool) and isinstance(sc.get("providers"), list),
              f"{s} {b[:160]!r}")

        s, _, b = req("GET", f"{api}/v1/auth/providers?org={urllib.parse.quote(o.org)}")
        provs = jbody(b)
        idp_id = provs[0]["id"] if isinstance(provs, list) and provs and isinstance(provs[0], dict) else ""
        check("1.2 /v1/auth/providers returns org IdP list for mobile",
              s == 200 and bool(idp_id) and bool(provs[0].get("displayName")),
              f"{s} {b[:160]!r}")

        challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        start_q = urllib.parse.urlencode({
            "org": o.org,
            "desktopRedirect": "backplane://enterprise/callback",
            "desktopChallenge": challenge,
            "idpId": idp_id,
        })
        s, h, b = req("GET", f"{api}/v1/auth/oauth/start?{start_q}", follow_redirects=False)
        loc = h.get("location", "")
        check("1.3 /v1/auth/oauth/start accepts backplane://enterprise/callback + PKCE S256",
              s in (302, 303) and loc.startswith("https://"),
              f"{s} loc={loc[:100]!r}")

        s, _, b = req("GET", f"{api}/v1/me", token)
        me = jbody(b)
        check("1.4 /v1/me matches mobile EnterpriseProfile schema",
              s == 200 and all(bool(me.get(k)) for k in ("userId", "email", "tenantName", "tenantSlug", "role")),
              f"{s} {b[:200]!r}")

        s, _, _ = req("POST", f"{api}/v1/push/devices", None, {})
        check("1.5 /v1/push/devices requires auth (401)", s == 401, str(s))
        s, _, _ = req("POST", f"{api}/v1/push/devices", token, {})
        check("1.6 /v1/push/devices validates payload (400/422, not 404/405)", s in (400, 422), str(s))

        # ------------------------------------------------------------------
        # Phase 2: Real Cloud Hub VM boot + /v1/relay/hub/{vm} contract
        # ------------------------------------------------------------------
        if o.vm_id:
            vm = o.vm_id
            note(f"reusing existing Cloud Hub {vm}")
        else:
            s, _, b = req("POST", f"{api}/v1/vms", token, {
                "name": o.name,
                "assignedUserId": me["userId"],
                "alwaysOn": True,
            })
            made = jbody(b)
            vm = made.get("id", "")
            created_vm = vm
            if not check("2.1 Cloud Hub created (alwaysOn, managed, us-east-2)",
                         s == 200 and bool(vm) and made.get("alwaysOn") is True and made.get("managed") is True and made.get("region") == "us-east-2",
                         f"{s} {b[:240]!r}"):
                return

        row = lambda: jbody(req("GET", f"{api}/v1/vms/{vm}", token)[2])  # noqa: E731
        hub_base = f"{api}/v1/relay/hub/{vm}"

        if row().get("state") != "running":
            s, h, b = req("GET", f"{hub_base}/hello", token)
            check("2.2 stopped Cloud Hub returns 409 vm_not_running + x-backplane-relay: relay",
                  s == 409 and jbody(b).get("error", {}).get("code") == "vm_not_running" and h.get("x-backplane-relay") == "relay",
                  f"{s} {b[:160]!r}")

            s, _, b = req("POST", f"{api}/v1/vms/{vm}/wake", token)
            t0 = time.time()
            if not check("2.3 Wake accepted (200)", s == 200 and jbody(b).get("state") == "running", f"{s} {b[:200]!r}"):
                return
        else:
            t0 = time.time()

        ready = until(lambda: (lambda r: r if str(r.get("tunnelState", "")).startswith("connected") else None)(row()), o.boot_seconds, 5)
        if not check("2.4 Cloud Hub boots, enrolls, and connects mTLS (tunnelState=connected_mtls)",
                     bool(ready) and ready.get("tunnelState") == "connected_mtls",
                     json.dumps(row())[:200]):
            return
        note(f"boot-to-connected: {int(time.time() - t0)}s")

        up = until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, 120, 3)
        s_b, h_b, _ = req("GET", f"{hub_base}/hello", token)
        s_q, h_q, _ = req("GET", f"{hub_base}/hello?token={urllib.parse.quote(token)}")
        check("2.5 /v1/relay/hub/{vm}/hello works with Bearer AND ?token= (x-backplane-relay: hub)",
              bool(up) and s_b == 200 and s_q == 200 and h_b.get("x-backplane-relay") == "hub" and h_q.get("x-backplane-relay") == "hub",
              f"bearer={s_b} query={s_q}")

        s_no = req("GET", f"{hub_base}/hello")[0]
        s_unk = req("GET", f"{api}/v1/relay/hub/{uuid.uuid4()}/hello", token)[0]
        s_far = req("POST", f"{hub_base}/far/rpc", token, {})[0]
        s_pair = req("POST", f"{hub_base}/bots/pair/request", token, {})[0]
        check("2.6 /v1/relay/hub enforces 401 unauth, 404 unknown VM, 403 peer surface",
              s_no == 401 and s_unk == 404 and s_far == 403 and s_pair == 403,
              f"unauth={s_no} unk={s_unk} far={s_far} pair={s_pair}")

        # Optional: deliver provider credential via Vault so Uberbot replies come from a real model
        if provider_val:
            s, _, b = req("POST", f"{api}/v1/vault/secrets", token, {
                "scope": "user",
                "name": o.secret_name,
                "value": provider_val,
                "description": "neon e2e temporary",
            })
            created_secret = jbody(b).get("id", "")
            check("2.7 temporary provider credential stored in Vault", s in (200, 201) and bool(created_secret), f"{s} {b[:160]!r}")
            if created_secret:
                s, _, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/{created_secret}", token)
                check("2.8 provider credential granted to Cloud Hub", s in (200, 204), f"{s} {b[:160]!r}")
                creds = lambda: [c for c in (jbody(req("GET", f"{api}/v1/vms/{vm}/secrets", token)[2]) or []) if isinstance(c, dict)]  # noqa: E731
                got = until(lambda: next((c for c in creds() if c.get("secretId") == created_secret and c.get("status") == "delivered"), None), 180, 5)
                check("2.9 Cloud Hub fetched provider credential (delivered)", bool(got), json.dumps(creds())[:240])
                time.sleep(8)
                until(lambda: req("GET", f"{hub_base}/hello", token)[0] == 200, 120, 3)

        # ------------------------------------------------------------------
        # Phase 3: Scope 2 — Uberbot on Cloud Hub + Mobile WS streaming
        # ------------------------------------------------------------------
        open_phone = lambda: Phone(E, f"/v1/relay/hub/{vm}/ws?data=1&enc=json&token={urllib.parse.quote(token)}")  # noqa: E731
        phone_ws = until(lambda: (lambda p: p if p.status == 101 and p.hello_frame else None)(open_phone()), 60, 3)
        if not check("3.1 Phone WS opens over /v1/relay/hub/{vm}/ws and receives hub hello", bool(phone_ws)):
            return

        # Reuse existing Uberbot if present, else create one
        existing_bots = phone_ws.ok("bots.list").get("bots") or []
        uber = next((b for b in existing_bots if b.get("uber")), None)
        if uber:
            bub = uber["id"]
            thb = uber.get("thread", "")
            check("3.2 Cloud Hub already has persistent Uberbot", bool(bub), json.dumps(uber)[:200])
        else:
            mb = phone_ws.ok("bots.create", {"name": "bub"})
            bub = (mb.get("bot") if isinstance(mb.get("bot"), str) else (mb.get("bot") or {}).get("id")) or mb.get("id", "")
            check("3.2 persistent bot created on Cloud Hub", bool(bub), json.dumps(mb)[:240])
            u = phone_ws.ok("bots.uber", {"bot": bub})
            check("3.3 bot promoted to persistent Uberbot", "_error" not in u, json.dumps(u)[:200])
            listed = until(lambda: next((x for x in (phone_ws.ok("bots.list").get("bots") or []) if x.get("id") == bub), None), 60, 2)
            thb = (listed or {}).get("thread", "")

        if not thb:
            tl = phone_ws.ok("threads.list", {})
            thb = next((t.get("id") for t in tl.get("threads", []) if t.get("bot") == bub), "")
        if not check("3.4 Uberbot has its persistent thread", bool(thb)):
            return

        w1 = f"neonphone{int(time.time()) % 100000}"
        t1 = f"Reply with exactly this one word and nothing else: {w1}"
        # Subscribe the phone WS to this thread (as the mobile UI does when opening a thread)
        sub1 = phone_ws.ok("subscribe", {"topic": "thread", "thread": thb})
        check("3.4b Phone WS subscribes to Uberbot thread deltas", "_error" not in sub1, json.dumps(sub1)[:160])
        before_p = len(phone_ws.pushes)
        t_send1 = time.time()
        r1 = phone_ws.ok("message.send", {"thread": thb, "text": t1, "clientId": f"e2e-{w1}"})
        check("3.5 Phone sends message to Cloud Hub Uberbot", (r1.get("entry") or {}).get("text") == t1, json.dumps(r1)[:240])

        if provider_val:
            def phone_answered(ws, prompt_text, expected_word):
                ws.pump(3)
                es = ws.ok("thread.entries", {"thread": thb}).get("entries") or []
                idx = next((k for k, e in enumerate(es) if e.get("text") == prompt_text), None)
                return None if idx is None else next((e for e in es[idx + 1:] if (e.get("kind") == "assistant" or e.get("role") == "assistant") and expected_word in (e.get("text") or "")), None)

            ans1 = until(lambda: phone_answered(phone_ws, t1, w1), 120, 1)
            check("3.6 Uberbot answers Phone message via real model on Cloud Hub", bool(ans1))
            if ans1:
                note(f"phone->Uberbot answer in {time.time() - t_send1:.1f}s, {len(phone_ws.pushes) - before_p} streamed deltas")
            check("3.7 Uberbot reply streamed to Phone WS while writing", len(phone_ws.pushes) > before_p, f"{len(phone_ws.pushes) - before_p} pushes")
        else:
            note("E2E_PROVIDER_VALUE unset: skipping LLM answer assertion on phone message")

        # ------------------------------------------------------------------
        # Phase 4: Scope 4 — Desktop `bp-ent-relay connect --pair` + Cross-Hub Uberbot + Reconnects
        # ------------------------------------------------------------------
        desk_port = free_port()
        door_port = free_port()
        desk_log = open(os.path.join(tmp, "desk-hub.log"), "w")
        desk_env = dict(os.environ)
        desk_env["BACKPLANE_HOME"] = desk_home
        desk_hub_proc = subprocess.Popen(
            [o.hub_bin, "--home", desk_home, "--port", str(desk_port)],
            env=desk_env,
            stdout=desk_log,
            stderr=subprocess.STDOUT,
        )
        desk_base = f"http://127.0.0.1:{desk_port}"
        if not check("4.1 Local desktop backplane-hub starts on temp home",
                     bool(until(lambda: req("GET", f"{desk_base}/healthz")[0] == 200, 30, 1))):
            return

        # Verify `bp-ent-relay status` works with our sign-in
        st_out = subprocess.run([o.relay_bin, "status", "--home", desk_home], capture_output=True, text=True, timeout=20)
        check("4.2 `bp-ent-relay status` reports signed-in workspace & Cloud Hub",
              st_out.returncode == 0 and o.org.replace("-", " ").split()[0].lower() in st_out.stdout.lower() and "running, online" in st_out.stdout.lower(),
              st_out.stdout[:240] + " | " + st_out.stderr[:160])

        bridge_log_path = os.path.join(tmp, "connect-pair.log")

        def start_connect(pair=False):
            cmd = [
                o.relay_bin, "connect",
                "--home", desk_home,
                "--vm", vm,
                "--local-hub", desk_base,
                "--peer-listen", f"127.0.0.1:{door_port}",
                "--backplane-bin", o.backplane_bin,
            ]
            if pair:
                cmd.append("--pair")
            lf = open(bridge_log_path, "a")
            return subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, env=desk_env)

        bridge_proc = start_connect(pair=True)
        paired_ok = until(
            lambda: os.path.exists(bridge_log_path) and "share projects, threads and bots" in open(bridge_log_path).read(),
            180, 2,
        )
        log_tail = open(bridge_log_path).read()[-400:] if os.path.exists(bridge_log_path) else ""
        if not check("4.3 `bp-ent-relay connect --pair` pairs desktop hub with headless Cloud Hub", bool(paired_ok), log_tail):
            return

        desk_token = open(os.path.join(desk_home, "token")).read().strip()
        D = Hub(desk_base, desk_token)
        desk_ws = Data(D, D.root)

        # Desktop should discover the Cloud Hub's Uberbot over the relay!
        remote_bot = until(
            lambda: next((b for b in (desk_ws.ok("bots.list").get("bots") or []) if "~" in str(b.get("id", "")) and b.get("uber")), None),
            90, 2,
        )
        if not check("4.4 Desktop `bots.list` discovers Cloud Hub's persistent Uberbot over relay",
                     bool(remote_bot),
                     json.dumps(desk_ws.ok("bots.list"))[:300]):
            return
        remote_thb = remote_bot.get("thread", "")
        if not remote_thb:
            link_id = remote_bot["id"].split("~", 1)[0]
            remote_thb = f"{link_id}~{thb}"
        note(f"desktop sees remote Uberbot {remote_bot['id']} (thread {remote_thb})")

        w2 = f"neondesk{int(time.time()) % 100000}"
        t2 = f"Reply with exactly this one word and nothing else: {w2}"
        desk_ws.ok("subscribe", {"topic": "thread", "thread": remote_thb})
        phone_ws.ok("subscribe", {"topic": "thread", "thread": thb})
        before_d = len(desk_ws.pushes)
        before_p2 = len(phone_ws.pushes)
        t_send2 = time.time()
        r2 = desk_ws.ok("message.send", {"thread": remote_thb, "text": t2, "clientId": f"e2e-{w2}"})
        check("4.5 Desktop sends message to Cloud Hub Uberbot over Enterprise relay",
              (r2.get("entry") or {}).get("text") == t2,
              json.dumps(r2)[:240])

        # Verify phone sees the desktop's message on the Cloud Hub thread
        seen_on_phone = until(
            lambda: any(e.get("text") == t2 for e in (phone_ws.ok("thread.entries", {"thread": thb}).get("entries") or [])),
            45, 2,
        )
        check("4.6 Desktop message arrives on Cloud Hub & is visible on Phone WS", bool(seen_on_phone))

        if provider_val:
            def desk_answered(prompt_text, expected_word):
                desk_ws.pump(2)
                phone_ws.pump(1)
                es = desk_ws.ok("thread.entries", {"thread": remote_thb}).get("entries") or []
                idx = next((k for k, e in enumerate(es) if e.get("text") == prompt_text), None)
                return None if idx is None else next((e for e in es[idx + 1:] if (e.get("kind") == "assistant" or e.get("role") == "assistant") and expected_word in (e.get("text") or "")), None)

            ans2 = until(lambda: desk_answered(t2, w2), 120, 1)
            check("4.7 Uberbot reply returns to Desktop over Enterprise relay", bool(ans2))
            if ans2:
                note(f"desktop->Uberbot answer in {time.time() - t_send2:.1f}s, desk_deltas={len(desk_ws.pushes) - before_d} phone_deltas={len(phone_ws.pushes) - before_p2}")
            check("4.8 Uberbot reply streamed live to Desktop AND Phone simultaneously",
                  len(desk_ws.pushes) > before_d and len(phone_ws.pushes) > before_p2,
                  f"desk_pushes={len(desk_ws.pushes) - before_d} phone_pushes={len(phone_ws.pushes) - before_p2}")

        # ------------------------------------------------------------------
        # Phase 5: Reconnect survival (desktop bridge drop + phone WS drop)
        # ------------------------------------------------------------------
        kill_proc(bridge_proc)
        bridge_proc = None
        try:
            phone_ws.s.close()
        except OSError:
            pass
        time.sleep(2)

        # Restart bridge WITHOUT --pair: persisted pairing must resume automatically
        bridge_proc = start_connect(pair=False)
        door_back = until(lambda: req("GET", f"http://127.0.0.1:{door_port}/healthz", timeout=5)[0] == 200, 60, 2)
        check("5.1 Desktop bridge reconnects cleanly without re-pairing", bool(door_back))

        phone_ws = until(lambda: (lambda p: p if p.status == 101 and p.hello_frame else None)(open_phone()), 60, 2)
        check("5.2 Phone WS reconnects cleanly over /v1/relay/hub/{vm}/ws", bool(phone_ws))

        w3 = f"neonreconn{int(time.time()) % 100000}"
        t3 = f"Reply with exactly this one word and nothing else: {w3}"
        r3 = desk_ws.ok("message.send", {"thread": remote_thb, "text": t3, "clientId": f"e2e-{w3}"})
        check("5.3 Post-reconnect Desktop message reaches Cloud Hub Uberbot", (r3.get("entry") or {}).get("text") == t3, json.dumps(r3)[:240])
        seen_p3 = until(
            lambda: any(e.get("text") == t3 for e in (phone_ws.ok("thread.entries", {"thread": thb}).get("entries") or [])),
            45, 2,
        )
        check("5.4 Post-reconnect message visible on reconnected Phone WS (no duplicates)",
              bool(seen_p3) and sum(1 for e in (phone_ws.ok("thread.entries", {"thread": thb}).get("entries") or []) if e.get("text") == t3) == 1)

        # ------------------------------------------------------------------
        # Phase 6: Scope 4 — Desktop Auto-Link (`desktop-link` / `desktop-unlink`) on live prod
        # ------------------------------------------------------------------
        if not o.skip_desktop_autolink:
            dev_id = f"e2e-neon-desk-{uuid.uuid4().hex[:12]}"
            os.makedirs(autolink_state, mode=0o700, exist_ok=True)
            autolink_log = open(os.path.join(tmp, "desktop-link.log"), "w")
            autolink_proc = subprocess.Popen(
                [
                    o.relay_bin, "desktop-link",
                    "--api-url", api,
                    "--mtls-url", mtls.replace("https://", "wss://", 1) + "/v1/relay/boat/connect",
                    "--token-file", ent_json,
                    "--state-dir", autolink_state,
                    "--device-id", dev_id,
                    "--name", f"e2e-neon-desk-{int(time.time()) % 10000}",
                    "--local-hub", desk_base,
                    "--hub-token-file", os.path.join(desk_home, "token"),
                    "--peer-listen", f"127.0.0.1:{free_port()}",
                ],
                stdout=autolink_log,
                stderr=subprocess.STDOUT,
                env=desk_env,
            )
            autolink_linked = True

            def find_linked_desktop():
                vms = jbody(req("GET", f"{api}/v1/vms", token)[2])
                if not isinstance(vms, list):
                    return None
                return next((v for v in vms if v.get("kind") == "desktop" and str(v.get("name", "")).startswith("e2e-neon-desk-") and v.get("tunnelState") == "connected_mtls"), None)

            desk_rec = until(find_linked_desktop, 60, 2)
            if check("6.1 Desktop auto-link connects over mTLS (kind=desktop, tunnelState=connected_mtls)", bool(desk_rec)):
                d_id = desk_rec["id"]
                s_dh, h_dh, _ = req("GET", f"{api}/v1/relay/hub/{d_id}/hello", token)
                check("6.2 Linked desktop hub is reachable via /v1/relay/hub/{id}/hello",
                      s_dh == 200 and h_dh.get("x-backplane-relay") == "hub",
                      f"{s_dh} relay={h_dh.get('x-backplane-relay')}")
                # Verify our login.rs status fix labels it "Desktop hub ...: online"
                st2 = subprocess.run([o.relay_bin, "status", "--home", desk_home], capture_output=True, text=True, timeout=20)
                check("6.3 `bp-ent-relay status` distinguishes Desktop hub (online) from Cloud Hub",
                      st2.returncode == 0 and f"Desktop hub {desk_rec['name']}: online" in st2.stdout,
                      st2.stdout[:300])

            kill_proc(autolink_proc)
            autolink_proc = None
            un = subprocess.run(
                [o.relay_bin, "desktop-unlink", "--api-url", api, "--token-file", ent_json, "--state-dir", autolink_state],
                capture_output=True, text=True, timeout=30,
            )
            autolink_linked = False
            check("6.4 `bp-ent-relay desktop-unlink` cleanly retires linked desktop hub", un.returncode == 0, un.stderr[:200])

    finally:
        if autolink_proc:
            kill_proc(autolink_proc)
        if autolink_linked and os.path.isdir(autolink_state):
            subprocess.run(
                [o.relay_bin, "desktop-unlink", "--api-url", api, "--token-file", ent_json, "--state-dir", autolink_state],
                capture_output=True, timeout=20,
            )
        kill_proc(bridge_proc)
        kill_proc(desk_hub_proc)
        if phone_ws:
            try:
                phone_ws.s.close()
            except OSError:
                pass
        if desk_ws:
            try:
                desk_ws.s.close()
            except OSError:
                pass
        if not o.keep:
            if created_vm and created_secret:
                req("DELETE", f"{api}/v1/vms/{created_vm}/secrets/{created_secret}", token)
            if created_secret:
                req("DELETE", f"{api}/v1/vault/secrets/{created_secret}", token)
            if created_vm:
                gone = until(lambda: req("DELETE", f"{api}/v1/vms/{created_vm}", token)[0] in (200, 204, 404), 300, 10)
                check("7.1 Scratch Cloud Hub terminated and deleted", bool(gone))
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            note(f"kept temp dir {tmp}" + (f" and VM {created_vm}" if created_vm else ""))

        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "ALL CHECKS PASSED", flush=True)


if __name__ == "__main__":
    main()
    sys.exit(1 if FAILED else 0)
