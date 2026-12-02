# Backplane Enterprise Local E2E & Security QA (`e2e/`)

100% local Playwright + API + Security + Restart-Persistence suite using system headless Chrome (`/usr/bin/google-chrome-stable`) with `DISPLAY=""` (never touches live `DISPLAY :0`, zero AWS).

## Setup

```bash
cd e2e
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install
```

## Suites (`e2e/tests/`)

- `api-security.spec.mjs`: Auth/CSRF, token-kind isolation, multi-tenant isolation, 5-role RBAC & `canViewApprovals` matrix, normalized Axum `4xx` (`422`/`400`/`415`/`405`) JSON envelopes, CSP/security headers.
- `security-pentest.spec.mjs`: SVG/document XSS sandboxing, Order document upload traversal sanitization & CSP/attachment download headers, HttpLib `/artifacts/*` + `.kicad_httplib` security headers (`Vary: Authorization, Cookie`, CSP, `no-store`, `nosniff`), SSRF & IPv6 metadata/Teredo/LlmPolicy `baseUrl` blocks, duplicate `Origin` & `Sec-WebSocket-Key` CSRF rejection, path traversal & `413` body-limit checks, forged tenant-swap, intra-tenant privacy, four-eyes & last-admin lockout, HMAC/Stripe webhook forgery, SAML SP metadata/bad-cert `422`/XXE.
- `api-functional.spec.mjs`: Core board/revision/ECO lifecycle, KiCad `kicad_httplib` v1 + scoped tokens, orders, BOM swap, Remote VMs + live `bp-boat-acme-1` mTLS check, `mock-apns` push & `410` retirement, DEK rotation + audit chain.
- `api-workspace.spec.mjs`: `bp-ent-workspace` settings snapshots/baseline (`304`/`409`/`422`), secrets vault write-only/reveal/audit redaction, shared org bots governance.
- `api-billing.spec.mjs`: Live HTTPS `mock-stripe` (`:8445`) seat checkout, billing portal, signed webhook + idempotent replay + stale timestamp `400`, usage flush, RBAC.
- `api-desktop-auth.spec.mjs`: Desktop OAuth+PKCE loopback flow + single-use verifier burn + suspended-user desktop code burn/reactivation `401`, audit `?before=&limit=` cursor pagination + hash continuity, cross-role approval queue scoping, settings `baseSha` `409` conflict.
- `api-bridges-orders.spec.mjs`: Bidirectional HTTPS webhook bridge (`X-BP-Signature` HMAC + `/rotate-secret` + replay), paid order four-eyes → Stripe Checkout → signed webhook → auto-placed, `demo-controller` CAD artifacts.
- `api-mailbox.spec.mjs`: Live Gmail & Microsoft Graph OAuth+PKCE (`mock-mail:8446`), DMARC auto-apply (`shipped`), spoof quarantine, RBAC, human apply, customer notification.
- `api-governance.spec.mjs`: Released board `modify_released_board` payload-bound four-eyes gate & `GET /v1/boards/where-used` RBAC, `/v1/admin/tokens` inventory + forced revocation + `/v1/me/tokens` scope-escalation guard + `GET /v1/vms/usage`, and `PATCH /v1/admin/approval-gates/{gate}` validation.
- `vm-remote-hub-e2e.spec.mjs`: Zero-Docker native full-stack E2E across remote VM mTLS enrollment & renewal, `bp-ent-relay` bridge & `backplane-hub`, `vm-secrets-sync` credential handoff & revocation, agent/hub restart resilience, cross-tenant/cross-VM isolation, and authenticated headless Chromium UI (`Admin → Remote VMs`, `Workspace → Machines → Credentials`, `KMS & Audit Log`).
- `browser-e2e.spec.mjs`, `browser-workspace.spec.mjs`, `browser-workflows.spec.mjs`, `browser-rbac-matrix.spec.mjs`: Headless Chromium E2E across sandbox & local HTTPS OIDC (`admin`, `buyer`, `eng`, `lib`, `ext`), light/dark 6-tab visual sweep, Admin sub-tab audit (`SSO & RBAC` Live credentials revocation, `Remote VMs`, `Approval Gates` edit/restore, `External Bridges`, `Mail & Stripe Billing`), 1440/768/390px viewports, Workspace 5 tabs, Board CAD/SVG + sharing switch + ECO four-eyes + 8-char commit SHA, Library clone/delete & released-part `202` gate rejection on Overview, Overview approvals/deep-links, Admin LLM policy/Audit filter, Purchasing ledger, and offline probe / session-ended / load-error recovery.
- `restart-persistence.spec.mjs`: Seeds encrypted boards, orders, settings snapshots, and vault secrets before container restarts and verifies full decryption afterwards.

## Modes

### 1. Sandbox Browser E2E (no backend needed)
Builds `web/` in sandbox mode to `/tmp/bp-e2e-sandbox-dist` and runs Playwright on `127.0.0.1:4179` (never hits `:8080` or overwrites `web/dist/`):
```bash
./e2e/scripts/run-sandbox.sh
```

### 2. Zero-Docker Native Remote Hub, OIDC Browser & Credential Handoff E2E (disposable Postgres)
Runs native processes against a disposable Postgres database (`BP_TEST_ADMIN_DATABASE_URL`):
- `run-native-vm-e2e.sh`: `bp-ent-api` + mTLS relay + real `bp-ent-relay` (`boat-agent`, `desktop-bridge`, `vm-secrets-sync`, `login`) + real `backplane-hub` + headless Chromium (`vm-remote-hub-e2e.spec.mjs`).
- `run-native-oidc-e2e.sh`: native HTTPS `local_oidc.py` (per-run CA) + `bp-ent-api` + headless Chromium live OIDC PKCE login, RBAC matrix, ECO four-eyes, approvals/library/reliability workflows, workspace/board viewer, and dark-theme sweep (`browser-e2e.spec.mjs`, `browser-rbac-matrix.spec.mjs`, `browser-workflows.spec.mjs`, `browser-workspace.spec.mjs`). Pass `--security` to run `api-security`, `security-pentest`, `api-desktop-auth`, `api-workspace`, and `api-governance`, or `--all` for all ten suites (adding `api-functional.spec.mjs`).
```bash
BP_TEST_ADMIN_DATABASE_URL="postgres://..." ./e2e/scripts/run-native-vm-e2e.sh
BP_TEST_ADMIN_DATABASE_URL="postgres://..." ./e2e/scripts/run-native-oidc-e2e.sh
BP_TEST_ADMIN_DATABASE_URL="postgres://..." ./e2e/scripts/run-native-oidc-e2e.sh --security
python3 ./e2e/creds-handoff/run.py
python3 ./e2e/mobile-hub/run.py --hub /path/to/backplane-hub --backplane-repo /path/to/Backplane   # a phone: SSO sign-in, wake, connect (see mobile-hub/README.md)
```

### 3. Live Zero-AWS Compose Stack E2E (API + Security + Workspace + Mocks + Browser OIDC)
After `infra/docker/local/bootstrap-local.sh` is running, execute the full live suite (loads `/tmp/bp-ent-local/{tokens.json,boat-vm-id.txt}`, exports `BP_MOCK_*` URLs, and mints a fresh OIDC session cookie without printing secrets):
```bash
./e2e/scripts/run-live.sh live     # or: api | security | browser
```

### 4. Container Restart Persistence Check
```bash
./e2e/scripts/run-live.sh seed
docker compose -f infra/docker/docker-compose.yml -f infra/docker/docker-compose.local.yml --env-file infra/docker/.env restart app postgres minio
./e2e/scripts/run-live.sh verify
```
