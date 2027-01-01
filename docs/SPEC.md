# Backplane Enterprise — Architecture, Product & Security Specification (v1.0)

**Backplane Enterprise** is an open-source (MIT), self-hostable and AWS-managed enterprise control plane for hardware and firmware engineering teams using [Backplane](https://github.com/BackplaneWorks/Backplane).

---

## 1. Core Design Principles

1. **Zero-VPN / Zero-Tailscale Customer Experience:** Customers never install Tailscale or open inbound firewall ports. Managed remote VMs dial outbound mTLS to the Enterprise Relay, and local Backplane desktop clients connect automatically over HTTPS/WSS (TLS 1.3) authenticated with org OAuth/SSO.
2. **Strict Multi-Tenant Isolation by Construction:** PostgreSQL Row-Level Security (`tenant_id` enforced on every table), per-tenant S3 prefixes, per-tenant KMS envelope encryption keys (DEK wrapped by AWS KMS or local master key for self-host), and strictly tenant-scoped HTTP Library caching so zero customer parts, schematics, or BOMs can ever leak across tenants.
3. **Self-Hostable & AWS-Native:** Identical Rust + TypeScript/Vite containers deployable via Terraform/OpenTofu on AWS (ECS Fargate / RDS Postgres / S3 / KMS / SES / ALB+WAF) or via Docker Compose / Helm on-prem or in a customer's own VPC.
4. **Role-First Web Experience:** Engineers, Librarians, Purchasing/Supply-Chain, Org Admins, and External CMs/Reviewers each get purpose-built web workflows without requiring KiCad installed locally.
5. **MIT Licensed:** Frictionless enterprise legal adoption, full security auditability, and self-host freedom.

---

## 2. Technology Stack

- **Backend & Control Plane:** Rust workspace (`crates/`):
  - `bp-ent-core`: domain models, RBAC/policy engine, KMS envelope crypto (`aes-256-gcm` + AWS KMS / local KEK provider), audit log hash-chain.
  - `bp-ent-api`: Axum HTTP/WebSocket API server, SQLx PostgreSQL migrations & RLS middleware, OAuth/OIDC/SAML auth, Stripe webhooks.
  - `bp-ent-relay`: Zero-Tailscale mTLS/WSS relay connecting local Backplane clients to upstream managed remote VMs (preloaded with Backplane, `Backplane_KiCad`, and SolidCraft 0.50 CLI + `SolidcraftIpc` channel).
  - `bp-ent-httplib`: Private per-tenant KiCad HTTP Library (`kicad_httplib` v1 API) + Librarian service (symbol/footprint generation via KiCad headless/IPC + parametric lifecycle + where-used).
  - `bp-ent-orders`: Encrypted ordering & status ledger, Google (Gmail API) & Microsoft 365 (Graph API) email ingestion/dispatch, status parser, and Stripe billing integration.
  - `bp-ent-codev`: Board co-development revisions, KiCad SVG/STEP/SolidCraft `.sc` artifact sealing, diffs, pin-drop review comments, and ECOs.
  - `bp-ent-bridges`: Inbound/outbound chat & agent adapters (Webhook HMAC, Slack, Teams, Discord, A2A) with quarantined inbound ingestion.
  - `bp-ent-push`: APNs device registration, encrypted token storage, and rate-limited push notifications.
  - `bp-ent-workspace`: Encrypted Org Secrets Vault, Settings Sync snapshots (optimistic CAS), and Shared Bot configurations.
  - `bp-ent-sectest`: Automated PostgreSQL RLS catalog/behavior & tenant-boundary attack suite covering all migrations.
- **Web Portal (`web/`):** TypeScript + Vite + clean modular SPA:
  - Co-Development & Board/Schematic/3D Review portal (pin-drop comments, git revisions, ECOs)
  - Workspace hub (Machines wake/stop, Org Vault, Settings Sync history, Shared Bots)
  - Purchasing & BOM workspace (live stock/pricing, alternates, RFQ export, order approvals & tracking)
  - Web Librarian (part table, parametric editor, lifecycle transitions, symbol/footprint preview, 1-click "Open in KiCad")
  - Admin Console (SSO/RBAC, remote VM fleet, LLM provider/model allowlists & optional ZDR toggle, approval gates, audit logs, Stripe billing)
- **Infrastructure (`infra/`):**
  - `infra/terraform/aws/`: Modular AWS deployment (VPC, ECS Fargate with `readonlyRootFilesystem` & `drop: ALL`, RDS Postgres + KMS, S3 + KMS, Secrets Manager, SES, ALB + WAF, CloudWatch).
  - `infra/docker/`: Turnkey `docker-compose.yml` + `docker-compose.local.yml` (`local-oidc`, `mock-apns`, `mock-stripe`, `mock-mail`, `bp-ent-boat`) + Postgres + MinIO for 1-command zero-AWS self-hosting & E2E verification.
  - `infra/helm/`: Kubernetes Helm chart for enterprise VPC / on-prem deployments.
  - `infra/boat/`: Remote VM image/provisioning spec preloaded with latest `backplane-hub`, `Backplane_KiCad`, and outbound relay agent.

---

## 3. Feature Specifications

### 3.1 AWS & Self-Hosted Infrastructure
- Single-command local/self-host boot via `docker compose up` (Postgres 16, Rust API/Relay/HTTP-Lib, Vite web bundle, MinIO S3-compatible object store).
- Production AWS Terraform modules with private subnets, KMS CMK option, automated encrypted RDS snapshots, WAF rate-limiting, and zero public DB/VM ports.

### 3.2 Managed Remote VMs & Zero-Tailscale Remote Control
- Control plane manages per-org / per-seat remote VMs preloaded with latest Backplane hub + pinned `Backplane_KiCad`.
- **Automatic tunnel (no Tailscale):** Each remote VM maintains an outbound mTLS WebSocket/HTTP2 tunnel to `bp-ent-relay` using a short-lived signed device certificate.
- Local Backplane desktop app signs in via org OAuth/SSO and automatically discovers & controls the user's assigned remote hub (chat, file sync, remote KiCad IPC, builds) over TLS 1.3 through the relay.
- Idle auto-stop and automatic wake-on-connect with VM-hour metering fed to Stripe.
- Always-on: a hub marked always-on (`alwaysOn` on create, `PATCH /v1/vms/{id}`; `VmManage`) is skipped by the idle auto-stop, so what it hosts (an Uberbot, schedules, phone alerts) keeps running with nobody connected. The monthly minute cap and the billing gate still stop it.
- A stopped hub that is woken gets a fresh single-use enrollment token in its user data; at boot the VM renews its certificate, or enrolls again with that token when the certificate ran out while it was stopped.
- **Sign-in without files to edit:** `backplane cloud login` (Backplane's own CLI; `bp-ent-relay login` is the same client, kept for the VM image and tests) runs the org sign-in in the browser (PKCE loopback) and writes `<home>/secrets/enterprise.json`; `connect` finds the person's remote hub and bridges to it with that sign-in.
- **Credential handoff:** the person grants their remote hub vault secrets (`PUT /v1/vms/{vm}/secrets/{secret}`; portal: Workspace → Machines → Credentials). The VM fetches them over its mTLS identity (`POST /v1/relay/vm/secrets`, `bp-ent-relay vm-secrets-sync`) into `<vm-home>/secrets/api.env` and, for agent sign-in variables, a provider environment file the hub starts with. Rotation propagates; revocation removes; a grant delivers only while its granter is active, is the hub's person in the same assignment, and can still read the secret.
- **Pairing with a headless remote hub:** `backplane cloud connect --pair` on the desktop and `bp-ent-relay vm-pairing` on the VM exchange the hub pairing code and check code through the control plane (`/v1/vms/{vm}/pairing`, `POST /v1/relay/vm/pairing`); the VM approves only the request showing the check code its person's desktop deposited.
- **Phones (iOS, Android):** the apps sign in with the same org sign-in in an in-app browser session. The redirect is the apps' own address, exactly `backplane://enterprise/callback` (the only non-loopback value `desktopRedirect` accepts); the one-time code that lands there is traded with the PKCE verifier at `POST /v1/auth/desktop/token`, so a code another app intercepts on that address is worthless. The phone lists its remote hubs (`GET /v1/vms`), wakes one (`POST /v1/vms/{id}/wake`) and connects when it shows `running` with a `connected…` tunnel.
- **A phone reaches its remote hub through the control plane:** `https://<host>/v1/relay/hub/{vm}/<hub path>` and `wss://<host>/v1/relay/hub/{vm}/ws` carry the hub's own client surface. The credential is the person's API token (`Authorization: Bearer`, or `?token=`; never a browser session), under the same rule as a desktop connecting to that VM, re-checked every 30 s on an open socket. The token is removed before anything is sent on; the VM's agent adds the hub's own credential (`--hub-token-file`, `<vm-home>/token`), forwards to the loopback hub only, and refuses the hub-to-hub surface (`/far/*`, `/bots/link`, `/bots/pair/*`). It travels on a relay channel of its own, originated by the control plane only, next to the desktop session (a phone never takes the desktop's slot). A stopped VM answers `409 vm_not_running`, a hub not connected yet `503 tunnel_down`; `X-Backplane-Relay: hub|relay` says who answered. No pairing step and nobody at the VM. Bodies and socket messages are split across relay frames (request bodies to 32 MiB, socket messages to 16 MiB); the agent paces what it sends for phones so a large download cannot trip the tunnel's rate limit.
- **Push from a remote hub** uses a push-only credential issued by that same sync (`bpe_v_…`), never the person's API token.

#### Desktop hub auto-link (off by default)

With `BP_ENT_DESKTOP_AUTOLINK=1` on the server, a signed-in person's own desktop hub registers itself as a machine: no admin, no enrollment token, nothing to copy.

- `POST /v1/machines/desktop/link` `{deviceId, name, csrPem}` with the person's own sign-in (never a device token). The machine is always assigned to the caller; the request cannot name an owner or a workspace. The same `deviceId` lands on the same machine, and a device id owned by one person is never rebound to another (`409`). At most five per person. The answer carries the signed certificate (24 h), the CA and `relayUrl` (`BP_RELAY_MTLS_PUBLIC_URL`); the private key never leaves the desktop.
- `POST /v1/machines/desktop/{id}/unlink` by its owner or an admin revokes its certificates, drops its tunnel and retires the machine.
- When an owner unlinks a desktop in the portal, it stays unlinked until they reconnect on that computer (`link` with `"relink": true`). Signing out on the desktop sends `{"signOut": true}` and leaves no block.
- When an admin unlinks another person's desktop, Enterprise retires all of that person's desktop hubs and blocks new links. The admin can select **Allow again** above the Machines list to lift the block. The portal only remembers blocks created in the current view. After a reload, an admin can still lift the block with `POST /v1/machines/desktop/allow` and a JSON body containing `userId`. The person can then link their desktop again.
- A refused link returns `409` with `error.reason` set to `unlinked` or `unlinked_by_admin`.
- Only the owner may open the relay to a desktop hub; an admin can see and unlink it, not reach it. It is never started, stopped, metered or idle-reaped, and gets no enrollment token or server-made key.
- Its tunnel lives only while the sign-in that linked it does: a revoked or expired sign-in, or a suspended person, ends the tunnel and refuses renewal.
- The desktop side is `bp-ent-relay desktop-link` / `desktop-unlink` (state in an owner-only folder, sign-in read from the hub's `enterprise.json`, progress as JSON lines on stdout).
- With the flag off (the default) both routes answer `404`, desktop machines are not listed, their tunnels are refused, and `/v1/vms` carries no `kind` field.

### 3.3 Altium 365 Parity — Private HTTP Library, Web Librarian & Co-Development
- **Private KiCad HTTP Library (`GET /v1/httplib/{tenant}/...`):**
  - Implements KiCad's `kicad_httplib` JSON protocol (`/categories.json`, `/parts/category/{id}.json`, `/parts/{id}.json`) plus signed, tenant-scoped symbol/footprint/3D-model fetches.
  - Authenticated via per-user/per-device scoped bearer tokens (or mTLS client certs); strictly tenant-isolated (zero shared cache across tenants).
  - Auto-generates ready-to-import `<org>.kicad_httplib` config files from the Web UI or Backplane desktop app.
- **Web Librarian:**
  - Create, clone, and edit parts in the browser: MPN, manufacturer, parametric attributes, datasheet link, preferred/approved/EOL lifecycle states (`Draft → In Review → Released → Obsolete`), and **Where-Used** impact lookup across all org boards.
  - Symbol & footprint generation/editing outside KiCad (parametric IPC-7351 footprint & symbol generator + SVG/2D preview) with **1-click "Open in KiCad"** (deep-linking to local KiCad or the user's remote VM).
- **Web Co-Development & Purchasing Portal (OAuth/SSO):**
  - **Board Co-Dev:** View board/schematic/3D snapshots in browser, pin spatial review comments to `(layer, x, y)` or component refdes, inspect BOM/schematic/PCB diffs across revisions, and manage ECOs.
  - **Purchasing View:** Dedicated non-engineer role view showing live BOM, part lifecycle/EOL flags, supplier pricing/stock/alternates, RFQ export, and 1-click PO approval & order tracking.

### 3.4 Admin Governance & Production Controls
- **Identity & Access:** Google Workspace OAuth, Microsoft Entra ID / Outlook OAuth, generic OIDC/SAML 2.0, and RBAC roles (`org_admin`, `engineer`, `librarian`, `purchasing`, `external_reviewer`).
- **LLM Policy Engine:**
  - Org admins configure allowed providers/models (Anthropic, OpenAI, Google, AWS Bedrock, Azure OpenAI, self-hosted).
  - **Optional ZDR (Zero-Data-Retention) policy:** Toggleable per org based on the customer's own LLM account/contract.
  - **Approval gates:** Configurable mandatory human/admin approval before agents execute high-impact actions (placing orders, modifying released boards/parts, enabling external MCP servers, spending above budget thresholds).
  - **Immutable Audit Log:** Append-only, hash-chained audit trail of auth events, part releases, board changes, LLM policy changes, VM launches, and orders.

### 3.5 Google Workspace & Microsoft 365 (Outlook) Integration
- OAuth 2.0 connectors for **Google (Gmail API)** and **Microsoft 365 (Graph API)** with encrypted refresh-token storage (KMS envelope encrypted).
- Syncs customer & vendor order emails (quotes, fab confirmations, shipping/tracking notices) into the order pipeline and sends branded order status updates from the org's connected mailbox or AWS SES.

### 3.6 Encrypted Ordering, Status Tracking & Stripe Billing
- **Order Lifecycle:** `draft → quote_requested → pending_approval → ordered → in_fabrication → shipped → delivered` (plus `on_hold` / `cancelled`).
- **Encryption at Rest:** Sensitive order payloads (quotes, PO documents, vendor/customer email bodies, shipping addresses, tracking metadata) are **envelope-encrypted per tenant** (`AES-256-GCM` with per-tenant DEKs wrapped by AWS KMS or self-host KEK) before hitting PostgreSQL or S3.
- **Stripe Billing:** Subscription seat billing, remote VM compute-hour metered usage, and order payment processing via Stripe Checkout / Billing Portal / signed webhooks.

### 3.7 Cybersecurity Infrastructure Review (`docs/SECURITY.md`)
- Full STRIDE threat model covering:
  1. Multi-tenant HTTP Library & S3 artifact isolation (preventing cross-tenant part/IP leakage)
  2. Zero-Tailscale Remote VM Relay (mTLS cert pinning, SSRF prevention, session isolation)
  3. OAuth/SAML/SSO & RBAC privilege boundaries
  4. Inbound email ingestion & parser hardening (HTML sanitization, attachment sandboxing, prompt-injection isolation)
  5. Encryption at rest (KMS envelope design, key rotation, zero plaintext secrets in logs)
  6. Supply-chain & CI security (Cargo audit/deny, npm audit, SBOM, strict CSP/HSTS/CORS headers, SOC 2 Type II control mapping).
