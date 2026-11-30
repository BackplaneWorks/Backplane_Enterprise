#!/usr/bin/env bash
set -euo pipefail

# Run E2E tests against the live local Docker Compose stack without printing secrets.
# Usage: ./scripts/run-live.sh [live|api|browser|seed|verify]

MODE="${1:-live}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
E2E_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
LOCAL_DIR="${BP_LOCAL_DIR:-/tmp/bp-ent-local}"
TOKENS_FILE="${LOCAL_DIR}/tokens.json"

if [[ ! -f "${TOKENS_FILE}" ]]; then
  echo "error: ${TOKENS_FILE} not found. Run infra/docker/local/bootstrap-local.sh first." >&2
  exit 1
fi

export BP_BASE_URL="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["apiUrl"])' "${TOKENS_FILE}")"
export BP_MOCK_APNS_URL="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mockApnsUrl",""))' "${TOKENS_FILE}")"
export BP_MOCK_STRIPE_URL="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mockStripeUrl","https://localhost:8445"))' "${TOKENS_FILE}")"
export BP_MOCK_MAIL_URL="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mockMailUrl","https://localhost:8446"))' "${TOKENS_FILE}")"
export BP_STRIPE_WEBHOOK_SECRET="${BP_STRIPE_WEBHOOK_SECRET:-whsec_bp_local_test_secret}"
export BP_LOCAL_OIDC=1
export BP_IGNORE_HTTPS_ERRORS=1
if [[ -f "${LOCAL_DIR}/local-oidc-ca.crt" ]]; then
  export NODE_EXTRA_CA_CERTS="${LOCAL_DIR}/local-oidc-ca.crt"
fi

if [[ -f "${LOCAL_DIR}/boat-vm-id.txt" ]]; then
  export BP_BOAT_VM_ID="$(tr -d '[:space:]' < "${LOCAL_DIR}/boat-vm-id.txt")"
fi

export BP_ADMIN_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["acme"]["org_admin"])' "${TOKENS_FILE}")"
export BP_ENGINEER_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["acme"]["engineer"])' "${TOKENS_FILE}")"
export BP_LIBRARIAN_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["acme"]["librarian"])' "${TOKENS_FILE}")"
export BP_PURCHASING_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["acme"]["purchasing"])' "${TOKENS_FILE}")"
export BP_REVIEWER_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["acme"]["external_reviewer"])' "${TOKENS_FILE}")"
export BP_TENANT_B_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["beta"]["org_admin"])' "${TOKENS_FILE}")"

# Reuse or mint a browser session cookie via local HTTPS OIDC + PKCE without printing secrets
SESSION_CACHE_FILE="${LOCAL_DIR}/session-cache.json"
export BP_SESSION_CACHE_FILE="${SESSION_CACHE_FILE}"

COOKIE_NAME="bpe_session"
if [[ "${BP_BASE_URL}" == https://* ]]; then
  COOKIE_NAME="__Host-bpe_session"
fi
ADMIN_CACHE_KEY="${BP_BASE_URL%/}|acme|admin@acme.test"

CACHED_SESSION="$(python3 -c '
import json, os, sys
path, key = sys.argv[1], sys.argv[2]
if os.path.isfile(path):
    try:
        data = json.load(open(path))
        v = data.get(key, "")
        if isinstance(v, str):
            print(v, end="")
    except Exception:
        pass
' "${SESSION_CACHE_FILE}" "${ADMIN_CACHE_KEY}")"

SESSION_VAL=""
if [[ -n "${CACHED_SESSION}" ]]; then
  if curl -fsS -H "Cookie: ${COOKIE_NAME}=${CACHED_SESSION}" "${BP_BASE_URL}/v1/me" >/dev/null 2>&1; then
    SESSION_VAL="${CACHED_SESSION}"
  fi
fi

if [[ -z "${SESSION_VAL}" ]]; then
  COOKIE_JAR="$(mktemp)"
  trap 'rm -f "${COOKIE_JAR}"' EXIT

  CA_CERT="${LOCAL_DIR}/local-oidc-ca.crt"
  CURL_TLS_ARGS=(-k)
  if [[ -f "${CA_CERT}" ]]; then
    CURL_TLS_ARGS=(--cacert "${CA_CERT}")
  fi

  AUTH_URL="$(curl -fsS -c "${COOKIE_JAR}" -X POST "${BP_BASE_URL}/v1/auth/oauth/start" \
    -H 'Content-Type: application/json' \
    -d '{"orgSlug":"acme","provider":"oidc"}' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["authorizeUrl"])')"

  # Follow local-oidc authorize -> callback into cookie jar
  CB_URL="$(curl -fsS "${CURL_TLS_ARGS[@]}" -D - -o /dev/null "${AUTH_URL}&persona=admin@acme.test" \
    | awk 'tolower($1)=="location:" {sub(/\r$/,"",$2); print $2; exit}')"

  if [[ -n "${CB_URL}" ]]; then
    curl -fsS -b "${COOKIE_JAR}" -c "${COOKIE_JAR}" -o /dev/null "${CB_URL}"
  fi

  SESSION_VAL="$(awk '$6=="bpe_session" || $6=="__Host-bpe_session" {print $7; exit}' "${COOKIE_JAR}")"
  if [[ -n "${SESSION_VAL}" ]]; then
    python3 -c '
import json, os, sys
path, key, val = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
data = {}
if os.path.isfile(path):
    try:
        data = json.load(open(path))
    except Exception:
        data = {}
data[key] = val
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(data, f, indent=2)
os.chmod(path, 0o600)
' "${SESSION_CACHE_FILE}" "${ADMIN_CACHE_KEY}" "${SESSION_VAL}"
  fi
fi

if [[ -n "${SESSION_VAL}" ]]; then
  export BP_SESSION_COOKIE="${SESSION_VAL}"
fi

cd "${E2E_DIR}"
case "${MODE}" in
  live)
    DISPLAY= npm run test:live
    ;;
  api)
    DISPLAY= npm run test:api
    ;;
  security)
    DISPLAY= npm run test:security
    ;;
  browser)
    DISPLAY= npm run test:browser
    ;;
  seed)
    DISPLAY= npm run test:persistence:seed
    ;;
  verify)
    DISPLAY= npm run test:persistence:verify
    ;;
  *)
    echo "Unknown mode: ${MODE} (expected live|api|browser|seed|verify)" >&2
    exit 2
    ;;
esac
