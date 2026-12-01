# Native Desktop ↔ Enterprise ↔ Multi-VM E2E

Zero-Docker cross-repo end-to-end suite driving a real Backplane Desktop `backplane-hub` over `/ws?data=1&enc=json` (`machines.page` / `machines.page.act`) against real `bp-ent-api`, `bp-ent-relay`, Postgres (per-run database + unprivileged `IN ROLE bp_app`), HTTPS OIDC (`local_oidc.py`), CSR-enrolled mTLS VM tunnels, `vm-secrets-sync`, and `vm-pairing`.

## Prerequisites

- Disposable Postgres superuser URL in `BP_TEST_ADMIN_DATABASE_URL`
- Built Enterprise binaries (`bp-ent-api`, `bp-ent-relay`) and `web/dist`
- Built Backplane Desktop `backplane-hub` (≥ PR #1880 / `a21d9c621a`) and `backplane` CLI (≥ `8e2fc1226d`)
- Backplane repo checkout containing `test/tools/claude_standin.ts` (`BP_BACKPLANE_REPO`, optional, defaults to `../Backplane`; runs directly under Node without requiring `bun`)

## Run

```bash
cargo build --bin bp-ent-api --bin bp-ent-relay
BP_TEST_ADMIN_DATABASE_URL=postgres://postgres:sup3r@127.0.0.1:55432/postgres \
BP_HUB_BIN=/path/to/backplane-hub \
BP_CLI_BIN=/path/to/backplane \
  node e2e/desktop-remote-hub/run.mjs
```

## What It Proves (16 Checks)

1. HTTPS `local_oidc.py` IdP ready (`PASS [1]`).
2. `bp-ent-api serve` ready (`mTLS + REST` on unprivileged `IN ROLE bp_app` DB role) (`PASS [2]`).
3. Real remote VM 1 (`vmhub1`) + CSR-enrolled mTLS `boat-relay-agent` + `bp-ent-relay vm-pairing` online (`PASS [3]`).
4. Landed Desktop `backplane-hub` started and `/ws?data=1&enc=json` authenticated (`PASS [4]`).
5. Desktop OIDC+PKCE sign-in (`enterprise-login`) writes `0600` `enterprise.json` (`bpe_u_`) and sanitized `machines.page` (`PASS [5]`).
6. Vault secret grant -> `vm-secrets-sync` -> `0600` `api.env` / `provider.env` / `bpe_v_` + `"delivered"` status in `machines.page` (`PASS [6]`; `vm-secrets-sync` runs without `--exit-on-provider-change` here — the hub-restart path is covered by `e2e/creds-handoff`).
7. 1-click `enterprise-vm-connect` (VM 1) spawns supervised `desktop-bridge` (`--token-file`, zero token in argv) on deterministic port `41000 + (uuid % 9000)` -> `GET /hello` `200` (`PASS [7]`).
8. 1-click automatic reverse-link pairing Desktop ↔ VM 1 (`peer.overlink.*` disabled desktop address exposure, VM records `https://over-its-reverse-link.invalid`) (`PASS [8]`).
9. Live Desktop `bots.list` discovers `vmhub1`'s persistent uberbot over the 1-click auto-paired reverse link, `message.send` streams live chunks (`t === 'd'`), and the remote reply is mirrored in `thread.entries` (`PASS [9]`).
10. Second VM (`vmhub2`) enrolled and auto-paired from the same Desktop hub onto its own distinct port while preserving VM 1's pairing (`PASS [10]`).
11. Live Desktop `bots.list` discovers `vmhub2`'s persistent uberbot and completes a live `message.send` + mirrored reply round-trip on the second VM (`PASS [11]`).
12. Already-paired fast-path reconnect to VM 1 reuses its persisted port and skips creating a new `vm_pairings` exchange row (`PASS [12]`).
13. Fast-path reconnect to VM 1 resumes live persistent-bot messaging (`bots.list` + `message.send` + mirrored answer) over the persisted port without re-pairing (`PASS [13]`).
14. Secret revocation removes the value from VM disk (`PASS [14]`).
15. `enterprise-vm-disconnect` terminates the bridge, `enterprise-logout` deletes `enterprise.json` and revokes the bearer token (`401`) (`PASS [15]`).
16. All child logs (including stand-in agent logs) remain free of bearer tokens, KEK, passwords, and secret values (`PASS [16]`).
