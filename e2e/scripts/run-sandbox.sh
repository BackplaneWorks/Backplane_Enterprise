#!/usr/bin/env bash
set -euo pipefail

# Build web/ in sandbox mode to /tmp and run Playwright sandbox E2E without touching web/dist/.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
E2E_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
REPO_DIR="$(cd -- "${E2E_DIR}/.." && pwd)"
OUT_DIR="${BP_SANDBOX_DIST:-/tmp/bp-e2e-sandbox-dist}"
PORT="${BP_SANDBOX_PORT:-4179}"

VITE_ENABLE_SANDBOX=1 npx --prefix "${REPO_DIR}/web" vite --config "${REPO_DIR}/web/vite.config.ts" build "${REPO_DIR}/web" --outDir "${OUT_DIR}" --emptyOutDir >/dev/null
python3 -m http.server "${PORT}" --bind 127.0.0.1 --directory "${OUT_DIR}" >/tmp/bp-e2e-sandbox-http.log 2>&1 &
SRV_PID=$!
trap 'kill "${SRV_PID}" 2>/dev/null || true; wait "${SRV_PID}" 2>/dev/null || true; rm -rf "${OUT_DIR}" /tmp/bp-e2e-sandbox-http.log' EXIT

for _ in $(seq 1 20); do
  if curl -fsS "http://127.0.0.1:${PORT}/" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

cd "${E2E_DIR}"
DISPLAY= BP_SANDBOX_MODE=1 BP_BASE_URL="http://127.0.0.1:${PORT}" npm run test:sandbox
