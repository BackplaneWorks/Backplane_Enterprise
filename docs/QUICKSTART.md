# Backplane Enterprise Quickstart

Run the Enterprise control plane, enroll a remote hub container (with zero inbound ports or Tailscale), link your Desktop hub through the Enterprise relay, and enable account-based mobile push.

## 0. Local Zero-AWS Full-Stack Evaluation

To run and test the complete Enterprise stack 100% locally (with local HTTPS OIDC, mock APNs, and local HTTPS mock Stripe — zero AWS resources required):

```bash
./infra/docker/local/bootstrap-local.sh
```

This starts `postgres`, `minio`, `local-oidc` (`https://localhost:8444`), `mock-apns` (`http://127.0.0.1:8099`), `mock-stripe` (`https://localhost:8445`), and `app` (`http://localhost:8080`), seeds orgs `acme` (all 5 RBAC roles) and `beta`, and writes test credentials (`0600`) to `/tmp/bp-ent-local/tokens.json` and `/tmp/bp-ent-local/e2e.env` plus the local CA cert to `/tmp/bp-ent-local/local-oidc-ca.crt`. Run the Playwright + API + Security suite against it with:

```bash
./e2e/scripts/run-live.sh live
```

## 1. Start the Control Plane

```bash
cd infra/docker
cp .env.example .env
# Edit .env and set strong passwords plus:
#   BP_KEK="v1:$(openssl rand -base64 32)"
#   BP_PUBLIC_ORIGIN=https://enterprise.example.com
#   BP_API_BASE_URL=https://enterprise.example.com
#   BP_INSECURE_COOKIES=0
#   BP_TRUSTED_PROXY_HOPS=1
#   BP_RELAY_MTLS_HOST=app,localhost
# Optional APNs (or BP_APNS_MOCK_URL for local testing):
#   BP_APNS_KEY_FILE=/etc/backplane-apns/AuthKey.p8
#   BP_APNS_KEY_ID=YOURKEYID1
#   BP_APNS_TEAM_ID=YOURTEAMID
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/readyz
```

If exposing locally over HTTPS (for example via a tailnet or reverse proxy on port `8480`), proxy `127.0.0.1:8080` over HTTPS and set `BP_PUBLIC_ORIGIN` / `BP_API_BASE_URL` to that `https://` origin.

## 2. Create Your Organization, SSO, and User Token

```bash
# 1. Create the org and invite your org_admin email:
docker compose exec app bp-service tenant create \
  --name "My Hardware Org" --slug my-org --admin-email person@example.com

# 2. Configure Google OIDC (set GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in env):
docker compose exec app bp-service idp add \
  --slug my-org --provider oidc --name "Google" \
  --issuer https://accounts.google.com \
  --client-id "$GOOGLE_CLIENT_ID" \
  --client-secret-env GOOGLE_CLIENT_SECRET \
  --domain example.com

# 3. Issue a user API token (activates an invited user with --activate):
mkdir -p ~/.backplane-enterprise-local
chmod 0700 ~/.backplane-enterprise-local
(
  umask 077
  docker compose exec app bp-service token issue \
    --slug my-org --email person@example.com --name "desktop-hub" --ttl-days 90 --activate \
    > ~/.backplane-enterprise-local/user.token
)
```

Register `https://<your-origin>/v1/auth/callback` as an authorized redirect URI on your Google Cloud OAuth client.

## 3. Create, Wake, and Enroll a Remote Hub VM

```bash
TOKEN=$(cat ~/.backplane-enterprise-local/user.token)
API=https://enterprise.example.com

# Create and wake the VM:
VM_ID=$(curl -fsS -X POST "$API/v1/vms" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"my-remote-hub"}' | jq -r '.id')
curl -fsS -X POST "$API/v1/vms/$VM_ID/wake" -H "Authorization: Bearer $TOKEN" >/dev/null

# Mint a single-use enrollment token (valid 15m). This VM is assigned to nobody, so an
# admin's token may ask; for a VM made with "assignedUserId", only that person may:
ENROLL_TOKEN=$(curl -fsS -X POST "$API/v1/vms/$VM_ID/enroll" \
  -H "Authorization: Bearer $TOKEN" | jq -r '.enrollmentToken')
```

Stage `backplane-hub`, `bp-ent-relay`, `infra/boat/agent/boat-relay-agent.sh`, and `infra/boat/entrypoint.sh` into a Docker build context, build `infra/boat/Dockerfile`, and run it on the `docker_bp_internal` network with **no published ports**:

```bash
docker run -d --name my-remote-hub \
  --network docker_bp_internal \
  -e VM_ID="$VM_ID" \
  -e ENROLLMENT_TOKEN="$ENROLL_TOKEN" \
  -e RELAY_API_URL=http://app:8080 \
  -e RELAY_MTLS_API_URL=https://app:8443 \
  -e RELAY_MTLS_URL=wss://app:8443/v1/relay/boat/connect \
  backplane-vm:latest
```

Confirm `"tunnelState": "connected_mtls"` via `GET $API/v1/vms/$VM_ID`.

## 4. Sign In and Connect Your Desktop to Your Remote Hub

On your workstation, sign in once with `backplane`, the command Backplane installs (a Backplane that has `backplane cloud`; there is nothing else to install). Your browser opens on your org's sign-in; there is no token to copy and no file to edit:

```bash
backplane cloud login --url "$API" --org my-org
```

This stores the server address and a desktop token in `<home>/secrets/enterprise.json` (owner-only), the file the Backplane hub already reads for push and settings backup. `backplane cloud status` shows who is signed in and your remote hubs; `backplane cloud logout` revokes the token on the server and forgets it. Without `--org`, `login` uses social sign-in (`--provider google|github`) where the server has it enabled.

Then connect. It finds your remote hub (pass `--vm <name or id>` if you have several), wakes it, and keeps a relay bridge open through the control plane: no VPN, no open ports.

```bash
backplane cloud connect
```

The first time, add `--pair`:

```bash
backplane cloud connect --pair
```

It pairs your desktop's Backplane with the remote hub while it connects. Nobody has to be at the VM: the remote hub makes its pairing code and approves your desktop's request by itself (the VM's `bp-vm-pairing.service`), and only the request that shows the check code your own desktop produced. You see `Paired with <hub>.`; from then on both hubs sync projects, threads, and bots over the Enterprise mTLS/WSS relay, and plain `connect` is enough. Each command acts on your default hub; pass `--home <your Backplane home>` for another. With a remote hub older than the reverse-link pairing, add `--no-over-link`. The VM side is not optional: its image must include the `backplane` command and run `bp-vm-pairing.service`; a VM without them never answers the pairing request (`connect --pair` says so after 90 seconds), whatever flags the desktop uses.

While `connect` runs, the remote hub is reachable on your workstation at the address `connect` prints (a port of its own for each remote hub, the same every time; `--peer-listen 127.0.0.1:<port>` picks another). The bridge re-reads the sign-in at every reconnect, so signing in again does not need a restart.

The older explicit form still works, for scripts: `backplane cloud connect --api-url "$API" --vm "$VM_ID" --token-file <token file or enterprise.json> --local-hub http://127.0.0.1:3797 --peer-listen 127.0.0.1:3796` (`bp-ent-relay desktop-bridge` with `--vm-id` is the same bridge).

### Give Your Remote Hub Credentials

Agents on the remote hub need your model-provider sign-in and API keys. You hand them over from the vault; they are never pasted into the VM, a URL, or an environment dump.

1. **Store it** under **Workspace → Vault** (or `POST /v1/vault/secrets`): for example a personal secret `anthropic-api-key`, `claude-code-oauth-token`, `openai-api-key` or `gh-token`. Values are envelope-encrypted under the tenant key.
2. **Give it** under **Workspace → Machines → Credentials** on your remote hub (or `PUT /v1/vms/$VM_ID/secrets/$SECRET_ID`). You can only give a secret you can read yourself, and only to a remote hub that is yours.
3. **It arrives by itself.** The VM runs `bp-ent-relay vm-secrets-sync` (the image's `bp-vm-secrets-sync.service`, or the container entrypoint), which fetches what was granted over the VM's own mTLS certificate. The status on the Machines page goes from *pending* to *delivered*.

On the VM each secret becomes an environment variable named after it (`anthropic-api-key` → `ANTHROPIC_API_KEY`):

| Where | What | Applies |
| --- | --- | --- |
| `<vm-home>/secrets/api.env` | every granted secret | at once: agents load this file |
| `<vm-home>/secrets/provider.env` | only the agent CLIs' own sign-in variables (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `OPENAI_API_KEY`, `CODEX_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GH_TOKEN`, `GITHUB_TOKEN`) | after the hub restarts, which the sync unit does for you |

- **Rotate:** change the value in the vault; the VM picks it up at its next sync (within a minute).
- **Revoke:** *Take back* on the Machines page (or `DELETE /v1/vms/$VM_ID/secrets/$SECRET_ID`), or delete the secret. It is removed from the VM at its next sync. Revoking the VM's certificates (`POST /v1/vms/$VM_ID/cert/revoke`) stops all delivery at once.
- **It stops by itself** when you are suspended, the remote hub is assigned to someone else, or an org secret is no longer shared with your role (shown as *not delivered*).
- A value with a line break (a PEM key) or leading/trailing spaces cannot be an environment variable: the sync reports it by name and does not load it.
- Every handoff, every value the VM fetches, and every revocation is in the audit log (`vault.secret_granted_to_vm`, `vault.secret_revealed` with `via: vm_sync`, `vault.secret_revoked_from_vm`), never with the value.

## 5. Enable Account-Based Mobile Push

Any authenticated Enterprise account (no subscription required) can send pushes to its own registered devices:

1. **Nothing to set up on either hub.** Your desktop hub uses the sign-in from `backplane cloud login` (section 4). Your remote hub gets its own credential from the same sync that brings its other credentials: `<vm-home>/secrets/enterprise.json` is written for it with a push-only credential (`bpe_v_…`). That credential can alert the phones of the person the VM is assigned to and nothing else: it is not an API token, and it ends when the VM is stopped, reassigned, its certificate is revoked, or you are suspended. Never put your own API token on the remote hub: it could read your whole vault. When no local APNs `.p8` key is configured, the hub delivers alerts through `POST /v1/push/send`.
2. **On iPhone:** open **Settings → Notifications**, enter your Enterprise URL and user token under **Enterprise Push**, and tap **Sign in**. Your APNs device token is registered under your Enterprise account only (`GET /v1/push/devices`, strictly isolated per user).

## 6. Shared Settings Backup

With `<home>/secrets/enterprise.json` on your desktop hub (written by `backplane cloud login`), the hub backs up its **shared settings** to your Enterprise account automatically: theme, language, quiet hours, notifications, default and favorite models, and project pins, icons, colors, groups and sidebar folders. Local filesystem paths, ports, KiCad/SolidCraft pane state, builds, accounts and secrets never leave the machine; the server refuses any other key.

- The hub sends a backup a few seconds after you change a shared setting, at start, and every six hours (`PUT /v1/me/settings-backup`, merged per key, last write wins).
- A new or reinstalled machine restores from it at start: a newer setting on the machine is never overwritten.
- A remote hub does not back settings up: its credential is push-only, by design (see section 5).
- `GET /v1/me/settings-backup` shows the stored copy; `DELETE` forgets it. Needs a full-scope user token (a device token is refused).
