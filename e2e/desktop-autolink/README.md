# Desktop auto-link E2E + security suite

Zero-Docker, cross-repo. Real `backplane-hub` (Backplane repo), `bp-ent-api`, `bp-ent-relay`, Postgres (per-run database and
unprivileged `IN ROLE bp_app` role) and HTTPS OIDC (`local_oidc.py`). The hub reaches Enterprise through a recording reverse
proxy, so "the hub made no auto-link request" is observed on the wire.

## Run

```bash
cargo build --bin bp-ent-api --bin bp-ent-relay
# in the Backplane checkout, native/host:
#   cargo build --bin backplane-hub                                   -> BP_HUB_BIN (what release/nightly build)
#   cargo build --bin backplane-hub --features enterprise-autolink    -> BP_HUB_BIN_AUTOLINK (separate target dir)
BP_TEST_ADMIN_DATABASE_URL=postgres://postgres:...@127.0.0.1:55432/postgres \
BP_HUB_BIN=/path/default/backplane-hub \
BP_HUB_BIN_AUTOLINK=/path/feature/backplane-hub \
  node e2e/desktop-autolink/run.mjs            # --off-only runs just the flag-OFF phase (needs only BP_HUB_BIN)
```

`BP_KEEP_TMP=1` keeps the run's logs; `BP_AUTOLINK_SETTLE_MS` (default 8000) is how long an "inert" hub is watched.

## Flag OFF (release / nightly behaviour)

1. The default hub build carries neither the auto-link mark nor the `desktop-link` / `desktop-unlink` strings; the feature build
   carries the mark.
2. Server without `BP_ENT_DESKTOP_AUTOLINK`: link and unlink are 404 for every role and tenant; `GET /v1/vms` has no `kind`.
3. Default build with `BACKPLANE_ENTERPRISE_AUTOLINK=1` set, signed in, then restarted: zero requests to
   `/v1/machines/desktop*` or the machine enroll/renew API, no link process, no key material, no `autolink` in
   `hub.info["enterprise"]`, no auto-link row in `machines.page`, `enterprise-autolink-*` actions refused, no machine row.
4. Feature build without the run-time switch: the same.
5. Feature build + switch against a server with the flag off: `disabled_on_server`, at most one more request in 15 s, no row.
6. No secret in any log, process argument or recorded path.

## Flag ON

1. Signed out: nothing links.
2. Sign-in alone, as an `engineer` (no VmManage): machine linked, `connected_mtls`, assigned to that user; no enrollment token
   minted, no enroll/wake/cert call; audited.
3. Key material 0600 in a 0700 directory; no token, device id or key in argv, `hub.info`, `machines.page` or pushes.
4. Another member, an org admin and another tenant get 404 on the relay; nobody can rebind the device id; cloud-VM operations
   and malformed bodies are 4xx; unauthenticated is 401.
4a. The relay carries bytes only: over the link the owner reaches the hub's `/hello`, but its sockets refuse a missing or
    wrong token and the Enterprise bearer opens nothing.
5. Hub restart: same machine row, no duplicate.
6. API restart (each start has a new CA, so this is also a CA rollover): the link returns by itself.
7. Certificate revoked: replaced through the signed-in session, same machine.
8. Sign-out: certificates revoked, row terminated, link process stopped, key and credentials deleted, bearer 401.
9. Sign-in again: linked again as a new machine, one live row.
10. Two people, two desktops: separate rows, each unreachable to the other.
10a. Owner Unlink from the web sticks: no link-back in 15 s, a hub restart stays `unlinked` with zero link calls, and only the
     owner's Reconnect links again.
10b. Org admin Unlink of a member's desktop blocks that member (`unlinked_by_admin`): any device id, `relink`, Reconnect and
     sign-out + sign-in all stay blocked until an admin calls `POST /v1/machines/desktop/allow`; only VmManage may; both audited.
11. Sign-in revoked on the server: `auth_expired`, link stopped, no retry storm.
12. No bearer, private key or secret in any log, argv or recorded path.
