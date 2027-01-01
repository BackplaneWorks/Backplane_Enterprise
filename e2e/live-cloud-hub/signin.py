#!/usr/bin/env python3
"""Sign in there, on a live Cloud Hub, from a desktop: the agents' own sign-ins through the Enterprise relay.

A Cloud Hub has no screen and no browser. A person signs its agents in from the desktop they are sitting at:
the desktop's hub asks the Cloud Hub (`signin.state`, `signin.act` over /far/rpc, through `bp-ent-relay connect`)
what is installed there, starts the agent's own sign-in there, and shows its link/code or interactive sign-in PTY
here. This check does that against a deployed server with a real machine: it makes a Cloud Hub (or uses `--vm`),
wakes it, starts a desktop hub on a temporary home, pairs the two with `connect --pair`, opens the desktop's
Machines sign-in panel for the Cloud Hub, verifies installed providers via Backplane 0.17.3 (`db348cb726`) UI
action IDs, starts and stops each installed provider's sign-in without approving any account, and cleans up.

Security / redaction: never prints or logs login URLs, device codes, tokens, or raw sign-in payloads.

  python3 e2e/live-cloud-hub/signin.py --api https://enterprise.example.com --token-file ~/.../user.token \\
      --backplane-repo ~/Documents/Backplane/Backplane --hub-bin .../backplane-hub --backplane-bin .../backplane \\
      --relay-bin .../bp-ent-relay [--vm <id>] [--keep] [--expect-providers claude,codex,agy]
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

FAILED = []
STARTED = time.time()

PROVIDER_BUTTON_ACTIONS = frozenset({
    "machine-signin",
    "machine-signin-stop",
    "machine-signin-install",
    "machine-signin-term",
    "machine-signin-key",
    "machine-signin-keymode",
    "secret-save",
})
RUNNING_PHASES = frozenset({"oauth", "device-code", "signing-in"})


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} [{int(time.time() - STARTED):4d}s] {name}" + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok:
        FAILED.append(name)
    return ok


def note(text):
    print(f"     [{int(time.time() - STARTED):4d}s] {text}", flush=True)


def req(method, url, token=None, body=None, timeout=30):
    h = {"Accept": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e).encode()


def jbody(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return {}


def until(f, seconds, every=3):
    end = time.time() + seconds
    while time.time() < end:
        try:
            v = f()
        except Exception:
            v = None
        if v:
            return v
        time.sleep(every)
    return None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def kill(proc):
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


def rows_of(page):
    """Every row (dict with string label and list buttons) anywhere in a page."""
    out = []

    def walk(v):
        if isinstance(v, dict):
            if isinstance(v.get("label"), str) and isinstance(v.get("buttons"), list):
                out.append(v)
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    walk(page)
    return out


def button(rows, action, value_starts=""):
    for r in rows:
        for b in r.get("buttons") or []:
            if b.get("action") == action and str(b.get("value", "")).startswith(value_starts):
                return r, b
    return None, None


def _has_btn(row, action, value=None):
    for b in row.get("buttons") or []:
        if b.get("action") != action:
            continue
        if value is None or b.get("value") == value:
            return True
    return False


def redacted_row_summary(row):
    """Safe structural summary of a row: never includes URLs, codes, tokens, labels, notes, or button values."""
    if not isinstance(row, dict):
        return {}
    return {
        "provider": row.get("provider"),
        "scope": row.get("scope"),
        "phase": row.get("phase"),
        "tone": row.get("tone"),
        "actions": [b.get("action") for b in (row.get("buttons") or []) if isinstance(b, dict)],
    }


def panel_rows(page, link):
    """Locate the open sign-in panel for `link` using Backplane 0.17.3 (`db348cb726`) action IDs.

    Supports both:
      1. `machinespage.rs:124-125` layout: machine row carries `machine-signin-close` for `link`,
         followed by the panel header row carrying `machine-signin-open` for `link` (close stripped).
      2. Standalone `signin_there::rows` layout: panel header row carries both `machine-signin-open`
         and `machine-signin-close` for `link`.

    Fails closed (returns None) if neither pattern matches `link`.
    """
    if not link:
        return None
    rs = rows_of(page)
    start = None
    saw_close_for_link = False
    for idx, r in enumerate(rs):
        has_open = _has_btn(r, "machine-signin-open", link)
        has_close = _has_btn(r, "machine-signin-close", link)
        if has_open and has_close:
            start = idx
            break
        if has_close:
            saw_close_for_link = True
            continue
        if saw_close_for_link and has_open and r.get("tone") != "bad":
            start = idx
            break
    if start is None:
        return None
    # Stop if another machine's panel header or sibling machine row appears later in the page.
    end = len(rs)
    for idx in range(start + 1, len(rs)):
        r = rs[idx]
        if _has_btn(r, "machine-remove") or _has_btn(r, "machine-signin-close"):
            end = idx
            break
        if _has_btn(r, "machine-signin-open") and not _has_btn(r, "machine-signin-open", link):
            end = idx
            break
    return rs[start:end]


def is_panel_unreachable(p_rows, link):
    """Return True if the open panel reports a remote reachability failure."""
    if not p_rows:
        return True
    for r in p_rows[1:]:
        if r.get("tone") == "bad" and _has_btn(r, "machine-signin-open", link) and not _has_btn(r, "machine-signin-close"):
            return True
        if r.get("label") == "Could not reach it":
            return True
    return False


def extract_machine_providers(p_rows, link):
    """Return `{provider_id: row}` for machine-scoped provider rows in `p_rows` (skips `scope == "synced"`)."""
    if not p_rows or not link:
        return {}
    out = {}
    for r in p_rows[1:]:
        scope = r.get("scope")
        if scope == "synced":
            continue
        pid = r.get("provider")
        if scope == "machine" and isinstance(pid, str) and pid:
            out.setdefault(pid, r)
            continue
        # Fallback for pre-0.17.3 payloads without explicit `scope`/`provider` fields.
        if scope is None:
            for bt in r.get("buttons") or []:
                act = str(bt.get("action", ""))
                if act not in PROVIDER_BUTTON_ACTIONS:
                    continue
                parts = str(bt.get("value", "")).split("\x1f")
                if parts and parts[0].startswith("@"):
                    parts = parts[1:]
                if len(parts) >= 2 and parts[0] == link and parts[1]:
                    out.setdefault(parts[1], r)
                    break
    return out


def is_provider_installed(row, link, pid):
    """True if the provider is installed on the remote Cloud Hub and offers `machine-signin`."""
    if not isinstance(row, dict):
        return False
    expected_val = f"{link}\x1f{pid}"
    if _has_btn(row, "machine-signin", expected_val):
        return True
    return row.get("phase") in ("installed", "signed-in") and not _has_btn(row, "machine-signin-install", expected_val)


def is_signin_running(row, link, pid):
    """True if a sign-in session is actively running for `(link, pid)` (verified by `machine-signin-stop`)."""
    if not isinstance(row, dict):
        return False
    expected_val = f"{link}\x1f{pid}"
    if not _has_btn(row, "machine-signin-stop", expected_val):
        return False
    phase = row.get("phase")
    if phase is not None and phase not in RUNNING_PHASES:
        return False
    return True


def signin_mechanism(row, link, pid):
    """Inspect a running sign-in row without returning or logging any secret URL or code.

    Returns:
      - `("oauth", {"host": <hostname>, "has_code": <bool>})` when an https `open-url` action is present
      - `("pty", {"has_term": True})` when an interactive sign-in PTY (`machine-signin-term`) is offered
      - `(None, {})` when neither mechanism is ready yet
    """
    if not is_signin_running(row, link, pid):
        return None, {}
    expected_val = f"{link}\x1f{pid}"
    for bt in row.get("buttons") or []:
        if bt.get("action") == "open-url":
            raw_url = str(bt.get("value", ""))
            parsed = urllib.parse.urlsplit(raw_url)
            if parsed.scheme == "https" and parsed.hostname:
                has_code = bool(row.get("deviceCode")) or any(
                    b.get("action") == "copy" and b.get("value") != raw_url
                    for b in (row.get("buttons") or [])
                )
                return "oauth", {"host": parsed.hostname, "has_code": has_code}
    if _has_btn(row, "machine-signin-term", expected_val):
        term = row.get("signinTerm")
        if isinstance(term, dict) and term.get("link") == link and term.get("provider") == pid:
            return "pty", {"has_term": True}
    return None, {}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--api", required=True)
    a.add_argument("--token-file", required=True)
    a.add_argument("--backplane-repo", required=True)
    a.add_argument("--hub-bin", required=True)
    a.add_argument("--backplane-bin", required=True)
    a.add_argument("--relay-bin", required=True)
    a.add_argument("--vm", default="")
    a.add_argument("--name", default=f"e2e-signin-{int(time.time())}")
    a.add_argument("--keep", action="store_true")
    a.add_argument("--boot-seconds", type=int, default=420)
    a.add_argument("--expect-providers", default="claude", help="comma-separated provider ids expected to be installed (e.g. claude,codex,agy)")
    o = a.parse_args()

    api = o.api.rstrip("/")
    token = open(os.path.expanduser(o.token_file)).read().strip()
    sys.path.insert(0, os.path.join(os.path.expanduser(o.backplane_repo), "test/e2e/pairing"))
    from proto import Hub  # noqa: E402
    from phone_machines import Data  # noqa: E402

    tmp = tempfile.mkdtemp(prefix="bpe-signin-e2e-")
    home = os.path.join(tmp, "desk-home")
    os.makedirs(os.path.join(home, "secrets"), mode=0o700)
    with open(os.path.join(home, "secrets", "enterprise.json"), "w") as f:
        json.dump({"url": api, "token": token}, f)
    os.chmod(os.path.join(home, "secrets", "enterprise.json"), 0o600)

    vm = o.vm
    made_vm = False
    hub_proc = bridge = ws = None
    row = lambda: next((v for v in (jbody(req("GET", f"{api}/v1/vms", token)[1]) or []) if v.get("id") == vm), {})  # noqa: E731
    connected = lambda: row().get("tunnelState") == "connected_mtls"  # noqa: E731

    try:
        s, b = req("GET", f"{api}/v1/me", token)
        me = jbody(b)
        if not check("1 the account token is good", s == 200 and bool(me.get("userId")), f"http={s}"):
            return
        if not vm:
            s, b = req("POST", f"{api}/v1/vms", token, {"name": o.name, "assignedUserId": me["userId"], "alwaysOn": True})
            vm = jbody(b).get("id", "")
            made_vm = bool(vm)
            if not check("1 a Cloud Hub is made for this person", s == 200 and bool(vm), f"http={s}"):
                return
        if not connected():
            check("1 Wake is accepted", bool(until(lambda: req("POST", f"{api}/v1/vms/{vm}/wake", token)[0] == 200, 300, 10)))
        if not check("1 the machine boots and its tunnel connects", bool(until(connected, o.boot_seconds, 3)), f"state={row().get('state')} tunnel={row().get('tunnelState')}"):
            return
        check("1 the hub on it answers", bool(until(lambda: req("GET", f"{api}/v1/relay/hub/{vm}/hello", token)[0] == 200, 120, 2)))

        # ---- 2: a desktop, paired with it through the relay
        port, door = free_port(), free_port()
        env = dict(os.environ, BACKPLANE_HOME=home)
        hub_proc = subprocess.Popen(
            [o.hub_bin, "--home", home, "--port", str(port)],
            env=env,
            stdout=open(os.path.join(tmp, "hub.log"), "w"),
            stderr=subprocess.STDOUT,
        )
        base = f"http://127.0.0.1:{port}"
        if not check("2 a desktop hub starts on a temporary home", bool(until(lambda: req("GET", f"{base}/healthz")[0] == 200, 30, 1))):
            return
        blog = os.path.join(tmp, "connect.log")
        bridge = subprocess.Popen(
            [o.relay_bin, "connect", "--home", home, "--vm", vm, "--local-hub", base, "--peer-listen", f"127.0.0.1:{door}", "--backplane-bin", o.backplane_bin, "--pair"],
            env=env,
            stdout=open(blog, "a"),
            stderr=subprocess.STDOUT,
        )
        paired = until(lambda: "share projects, threads and bots" in open(blog).read(), 240, 2)
        if not check("2 `connect --pair` pairs the desktop with the Cloud Hub", bool(paired), "connect --pair timed out"):
            return
        H = Hub(base, open(os.path.join(home, "token")).read().strip())
        ws = Data(H, H.root)

        # ---- 3: the panel (matched strictly by db348cb726 action IDs, fail-closed)
        page = lambda: ws.ok("machines.page") or {}  # noqa: E731
        act = lambda action, value="", fields=None: ws.ok("machines.page.act", {"action": action, "value": value, "fields": fields or {}}, wait=90)  # noqa: E731
        _, b0 = until(lambda: (lambda x: x if x[1] else None)(button(rows_of(page()), "machine-signin-open")), 60, 2) or (None, None)
        if not check("3 the desktop's Machines page offers machine-signin-open for the Cloud Hub", bool(b0), "missing machine-signin-open action"):
            return
        link = b0["value"]

        t0 = time.time()
        opened = until(lambda: (lambda x: {"ok": True} if isinstance(x, dict) and "_error" not in x else None)(act("machine-signin-open", link)), 90, 3)
        if not check("3 opening the panel (machine-signin-open) is accepted", bool(opened), "rpc_error"):
            return
        note(f"paired to panel open: {int(time.time() - t0)}s")

        cur_panel = lambda: panel_rows(page(), link)  # noqa: E731
        cur_providers = lambda: extract_machine_providers(cur_panel(), link)  # noqa: E731

        got = until(lambda: cur_providers() or None, 60, 2) or {}
        p = cur_panel()
        unreachable = is_panel_unreachable(p, link)
        if not check(
            "3 the Cloud Hub answers what is installed there (signin.state over the relay)",
            bool(p) and bool(got) and not unreachable,
            json.dumps([redacted_row_summary(x) for x in (p or [])]),
        ):
            return
        for pid, x in sorted(got.items()):
            note(f"provider {pid}: {json.dumps(redacted_row_summary(x))}")

        installed = [pid for pid, x in got.items() if is_provider_installed(x, link, pid)]
        expected = [p_id.strip() for p_id in o.expect_providers.split(",") if p_id.strip()]
        for pid in expected:
            check(f"3 {pid} is installed on the Cloud Hub's image", pid in installed, f"installed={sorted(installed)} all={sorted(got)}")

        # ---- 4: start & stop sign-in there (verify mechanism without printing URLs, codes, or raw payloads)
        for pid in sorted(p_id for p_id in installed if p_id in expected or p_id == "claude"):
            v = f"{link}\x1f{pid}"
            r = act("machine-signin", v)
            if not check(f"4 {pid}: starting its sign-in (machine-signin) is accepted", isinstance(r, dict) and "_error" not in r, "rpc_error"):
                continue
            running_row = until(lambda: (lambda x: x if is_signin_running(x, link, pid) else None)(cur_providers().get(pid)), 30, 1)
            if not check(
                f"4 {pid}: the desktop shows it signing in on the Cloud Hub",
                bool(running_row),
                json.dumps(redacted_row_summary(cur_providers().get(pid))),
            ):
                continue
            mech = until(lambda: (lambda m: m if m[0] else None)(signin_mechanism(cur_providers().get(pid), link, pid)), 45, 1)
            if check(
                f"4 {pid}: sign-in mechanism reaches the desktop (oauth link or interactive PTY)",
                bool(mech),
                json.dumps(redacted_row_summary(cur_providers().get(pid))),
            ):
                kind, info = mech
                if kind == "oauth":
                    note(f"{pid}: oauth ready (host={info['host']}, has_code={info['has_code']})")
                else:
                    note(f"{pid}: interactive PTY ready (machine-signin-term)")
            r = act("machine-signin-stop", v)
            check(f"4 {pid}: Stop (machine-signin-stop) is accepted", isinstance(r, dict) and "_error" not in r, "rpc_error")
            check(f"4 {pid}: the sign-in there ends", bool(until(lambda: not is_signin_running(cur_providers().get(pid), link, pid), 30, 1)))

        check("4 the Cloud Hub is still connected", connected(), f"tunnel={row().get('tunnelState')}")
        r = act("machine-signin-close", link)
        check("4 closing the panel (machine-signin-close) is accepted", isinstance(r, dict) and "_error" not in r and not cur_panel(), "panel still open or rpc_error")
    finally:
        if ws:
            try:
                ws.s.close()
            except OSError:
                pass
        kill(bridge)
        kill(hub_proc)
        if made_vm and not o.keep:
            check("5 the Cloud Hub is deleted (its machine terminated)", bool(until(lambda: req("DELETE", f"{api}/v1/vms/{vm}", token)[0] in (200, 204, 404), 300, 10)))
        if o.keep:
            note(f"kept {tmp}" + (f" and Cloud Hub {vm}" if made_vm else ""))
        else:
            shutil.rmtree(tmp, ignore_errors=True)
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)


if __name__ == "__main__":
    main()
    sys.exit(1 if FAILED else 0)
