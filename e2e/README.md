# Backplane Enterprise Local E2E & Security QA (`e2e/`)

100% local Playwright + API + Security + Restart-Persistence suite using system headless Chrome (`/usr/bin/google-chrome-stable`) with `DISPLAY=""` (never touches live `DISPLAY :0`, zero AWS).

## Setup

```bash
cd e2e
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install
```

## Modes

### 1. Sandbox Browser E2E (no backend needed)
Start Vite in sandbox mode from `web/` (or point `BP_BASE_URL` at a sandbox preview):
```bash
BP_BASE_URL=http://127.0.0.1:4179 npm run test:sandbox
```

### 2. Live Compose Stack E2E (API + Security + Browser)
Set the base URL and credentials minted against your local Docker Compose stack:
```bash
export BP_BASE_URL=http://127.0.0.1:8080
export BP_ADMIN_TOKEN="bpe_u_..."          # from `bp-service token issue`
export BP_SESSION_COOKIE="..."             # optional session cookie for interactive/CSRF/browser checks
export BP_TENANT_B_TOKEN="bpe_u_..."       # optional second tenant for cross-tenant isolation checks
# Optional non-admin role tokens for RBAC matrix:
# BP_ENGINEER_TOKEN, BP_LIBRARIAN_TOKEN, BP_PURCHASING_TOKEN, BP_REVIEWER_TOKEN

npm run test:live
```

### 3. Container Restart Persistence Check
```bash
npm run test:persistence:seed
docker compose -f ../infra/docker/docker-compose.yml restart app postgres
npm run test:persistence:verify
```
