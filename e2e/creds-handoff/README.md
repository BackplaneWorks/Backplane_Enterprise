# Sign-in and credential handoff: real end-to-end run

`run.py` starts a native `bp-ent-api` (API + mTLS listener) on a throwaway
Postgres database and drives the real `bp-ent-relay` binary and the real VM
agent script. No Docker; nothing on the path under test is mocked.

```bash
cargo build -p bp-ent-api -p bp-ent-relay --bins
BP_TEST_ADMIN_DATABASE_URL=postgres://… python3 e2e/creds-handoff/run.py
```

What it proves (45 checks; 48 in reverse-link mode, which also pairs a second remote hub from the same desktop, `BP_E2E_OVER_LINK=1` with a hub and CLI that have it; one more with a real agent turn):

| Step | Proof |
| --- | --- |
| `bp-ent-relay login` | PKCE loopback sign-in; the printed link is accepted by the server; `<home>/secrets/enterprise.json` is written 0600 in a 0700 folder; the one-time code cannot be replayed |
| `status`, `connect` | only the person's own remote hub is shown; `connect` (no flags but the home) carries a request to the hub through the relay and back |
| headless pairing | two real `backplane-hub`s, the VM's reached only through the relay: `connect --pair` on the desktop and `vm-pairing` on the VM pair them with nobody at the VM (the code is made and the request approved there by the VM's agent, bound by the check code); both hubs record each other; nothing of the exchange is left in the database |
| grant → `vm-secrets-sync` | a vault secret granted to the VM arrives in `<home>/secrets/api.env`; agent sign-in variables also in the provider env file; nothing arrives before a grant |
| isolation | another person cannot grant to the VM; a person cannot grant a secret they cannot read; another VM's certificate never yields it |
| the VM's push credential | the same sync writes `<vm-home>/secrets/enterprise.json` with a push-only credential; `/v1/push/send` accepts it (also in the hub's own request shape); the account, vault, VMs, devices and settings backup all refuse it; a real `backplane-hub` started on that home reports the push gateway configured; it dies with the certificate |
| rotate / revoke | a rotated value replaces the old one; a revoked credential is removed; a VM with a revoked certificate is refused and says why |
| `logout` | the token is revoked on the server and forgotten locally |
| leaks | no token or secret value in the API log (debug level), the audit log, the database at rest, any argv or any command output |

The sign-in is real end to end: the run starts the repo's local OpenID
Connect identity provider (`infra/docker/local/local_oidc.py`, https with its
own CA) natively, registers it for the org, and walks the browser's redirects
one by one: control plane → identity provider → control plane callback →
the desktop's loopback listener.

Set `BP_E2E_AGENT_TOKEN` to a Claude Code OAuth token to also run a real
agent turn (`claude -p`) on the "VM" with nothing but the handed-off
credential. The value is stored in the throwaway vault only and is never
printed; pass it through a secret store, not the command line.

The run never changes the shared `bp_app` role, passes no password in argv,
and gives the desktop- and VM-side commands none of the server's environment.
