#!/usr/bin/env python3
"""One person's Cloud Hub and vault secrets are not another's, against a deployed server.

Two tokens of the same workspace: an admin's (`--admin-token-file`) and an ordinary member's
(`--member-token-file`, a role without vm_manage). The admin makes a Cloud Hub assigned to themselves and a
personal vault secret; the member then tries everything on them. No machine is launched (the hub is never woken),
so this costs nothing and takes seconds. Everything it made is removed. Each line is one check; exit 1 when any failed.

  python3 e2e/live-cloud-hub/cross_user.py --api https://enterprise.example.com \\
      --admin-token-file ~/.../user.token --member-token-file ~/.../member.token
"""
import argparse, json, os, secrets as rnd, sys, time, urllib.request, urllib.error

FAILED = []

def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok: FAILED.append(name)
    return ok

def req(method, url, token=None, body=None, timeout=30):
    h = {"Accept": "application/json"}
    if token: h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, method=method, headers=h), timeout=timeout) as r: return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e: return e.code, e.read().decode(errors="replace")
    except (urllib.error.URLError, OSError) as e: return 0, str(e)

def j(text):
    try: return json.loads(text)
    except ValueError: return {}

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--api", required=True); a.add_argument("--admin-token-file", required=True); a.add_argument("--member-token-file", required=True)
    o = a.parse_args()
    api = o.api.rstrip("/"); read = lambda p: open(os.path.expanduser(p)).read().strip()
    adm, mem = read(o.admin_token_file), read(o.member_token_file)
    tag = rnd.token_hex(3); vm = sec = msec = mvm = ""
    refused = lambda s: s in (403, 404)  # not found for what is not theirs, forbidden for what their role may not do
    try:
        s, b = req("GET", f"{api}/v1/me", adm); A = j(b)
        s2, b2 = req("GET", f"{api}/v1/me", mem); M = j(b2)
        if not check("the two tokens are two people of one workspace, and the second cannot manage machines",
                     s == 200 and s2 == 200 and A.get("userId") != M.get("userId") and A.get("tenantSlug") == M.get("tenantSlug")
                     and "vm_manage" in (A.get("permissions") or []) and "vm_manage" not in (M.get("permissions") or []),
                     f"{s} {s2} roles {A.get('role')}/{M.get('role')}"): return

        s, b = req("POST", f"{api}/v1/vms", adm, {"name": f"e2e-cross-{tag}", "assignedUserId": A["userId"]}); vm = j(b).get("id", "")
        if not check("the admin makes a Cloud Hub assigned to themselves", s == 200 and bool(vm), f"{s} {b[:160]}"): return
        s, b = req("POST", f"{api}/v1/vault/secrets", adm, {"scope": "user", "name": f"e2e-cross-{tag}", "value": "e2e-" + rnd.token_urlsafe(24)}); sec = j(b).get("id", "")
        check("and a personal vault secret", s in (200, 201) and bool(sec), f"{s} {b[:160]}")

        # ---- the member and the admin's Cloud Hub
        s, b = req("GET", f"{api}/v1/vms", mem)
        check("the member's list of machines does not show it", s == 200 and vm not in b, f"{s}")
        for name, method, path, body in [
            ("read", "GET", f"/v1/vms/{vm}", None), ("wake", "POST", f"/v1/vms/{vm}/wake", None), ("start", "POST", f"/v1/vms/{vm}/start", None),
            ("stop", "POST", f"/v1/vms/{vm}/stop", None), ("rename or set always-on", "PATCH", f"/v1/vms/{vm}", {"alwaysOn": True}),
            ("delete", "DELETE", f"/v1/vms/{vm}", None), ("get a certificate for", "POST", f"/v1/vms/{vm}/cert", {}),
            ("revoke the certificates of", "POST", f"/v1/vms/{vm}/cert/revoke", None), ("get an enrollment token for", "POST", f"/v1/vms/{vm}/enroll", None),
            ("list the credentials of", "GET", f"/v1/vms/{vm}/secrets", None),
            ("reach the hub of", "GET", f"/v1/relay/hub/{vm}/hello", None), ("open a socket to the hub of", "GET", f"/v1/relay/hub/{vm}/ws", None),
            ("open a desktop tunnel to", "GET", f"/v1/relay/desktop/connect/{vm}", None),
        ]:
            s, b = req(method, api + path, mem, body)
            check(f"the member cannot {name} the admin's Cloud Hub", refused(s), f"{s} {b[:120]}")
        s, b = req("GET", f"{api}/v1/vms/{vm}", adm)
        check("after all that it is still there, unchanged", s == 200 and j(b).get("state") == "stopped" and j(b).get("alwaysOn") is False, f"{s} {b[:200]}")

        # ---- the member and the machines of the workspace
        s, b = req("POST", f"{api}/v1/vms", mem, {"name": f"e2e-cross-m-{tag}", "assignedUserId": A["userId"]}); mvm = j(b).get("id", "") if s == 200 else ""
        check("the member cannot make a Cloud Hub for someone else", refused(s), f"{s} {b[:160]}")
        s, b = req("GET", f"{api}/v1/vms/usage", mem)
        check("the member does not see the admin's hub in the usage records", s in (200, 403) and vm not in b, f"{s}")

        # ---- vault
        s, b = req("GET", f"{api}/v1/vault/secrets", mem)
        check("the member's vault does not list the admin's personal secret", s == 200 and sec not in b and f"e2e-cross-{tag}" not in b, f"{s}")
        for name, method, path, body in [("read", "GET", f"/v1/vault/secrets/{sec}", None), ("reveal", "POST", f"/v1/vault/secrets/{sec}/reveal", None),
                                         ("change", "PATCH", f"/v1/vault/secrets/{sec}", {"value": "e2e-taken-over"}), ("delete", "DELETE", f"/v1/vault/secrets/{sec}", None)]:
            s, b = req(method, api + path, mem, body)
            check(f"the member cannot {name} the admin's personal secret", refused(s), f"{s} {b[:120]}")
        s, b = req("POST", f"{api}/v1/vault/resolve", mem, {"names": [f"e2e-cross-{tag}"]})
        check("nor resolve it by name", s != 200 or "e2e-" not in b.replace(f"e2e-cross-{tag}", ""), f"{s} {b[:120]}")
        s, b = req("POST", f"{api}/v1/vault/secrets", mem, {"scope": "user", "name": f"e2e-cross-m-{tag}", "value": "e2e-" + rnd.token_urlsafe(24)}); msec = j(b).get("id", "")
        if check("the member stores a personal secret of their own", s in (200, 201) and bool(msec), f"{s} {b[:160]}"):
            s, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/{msec}", mem)
            check("the member cannot give their secret to the admin's Cloud Hub", refused(s), f"{s} {b[:120]}")
            s, b = req("GET", f"{api}/v1/vault/secrets", adm)
            check("the admin's vault does not list the member's personal secret", s == 200 and msec not in b, f"{s}")
            s, b = req("PUT", f"{api}/v1/vms/{vm}/secrets/{msec}", adm)
            check("and the admin cannot give the member's personal secret to a Cloud Hub", refused(s), f"{s} {b[:120]}")
        s, b = req("POST", f"{api}/v1/vault/secrets", mem, {"scope": "org", "name": f"e2e-cross-o-{tag}", "value": "e2e-" + rnd.token_urlsafe(24)})
        if s in (200, 201): req("DELETE", f"{api}/v1/vault/secrets/{j(b).get('id', '')}", adm)
        check("the member cannot store a workspace secret", refused(s), f"{s} {b[:120]}")
        s, b = req("GET", f"{api}/v1/vault/secrets/{sec}", adm)
        check("the admin's secret is still there, at version 1", s == 200 and j(b).get("version") == 1, f"{s} {b[:160]}")
    finally:
        if msec: req("DELETE", f"{api}/v1/vault/secrets/{msec}", mem)
        if sec: req("DELETE", f"{api}/v1/vault/secrets/{sec}", adm)
        for v in (vm, mvm):
            if v: req("DELETE", f"{api}/v1/vms/{v}", adm)
        print(("FAILED: " + "; ".join(FAILED)) if FAILED else "all checks passed", flush=True)

if __name__ == "__main__":
    main(); sys.exit(1 if FAILED else 0)
