# Backplane Enterprise Local E2E & Security QA (`e2e/`)

100% local Playwright + API + Security + Restart-Persistence suite using system headless Chrome (`/usr/bin/google-chrome-stable`) with `DISPLAY=""` (never touches live `DISPLAY :0`, zero AWS).

## Setup

```bash
cd e2e
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install
```

## Modes

### 1. Sandbox Browser E2E (no backend needed)
Builds `web/` in sandbox mode to `/tmp/bp-e2e-sandbox-dist` and runs Playwright on `127.0.0.1:4179` (never hits `:8080` or overwrites `web/dist/`):
```bash
./e2e/scripts/run-sandbox.sh
```

### 2. Live Zero-AWS Compose Stack E2E (API + Security + Workspace + Browser OIDC)
After `infra/docker/local/bootstrap-local.sh` is running, execute the full live suite (loads `/tmp/bp-ent-local/{tokens.json,boat-vm-id.txt}` and mints a fresh OIDC session cookie without printing secrets):
```bash
./e2e/scripts/run-live.sh live     # or: api | browser
```

### 3. Container Restart Persistence Check
```bash
./e2e/scripts/run-live.sh seed
docker compose -f infra/docker/docker-compose.yml -f infra/docker/docker-compose.local.yml --env-file infra/docker/.env restart app postgres minio
./e2e/scripts/run-live.sh verify
```
