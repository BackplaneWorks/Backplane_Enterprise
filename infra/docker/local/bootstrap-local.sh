#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
DOCKER_DIR="${ROOT_DIR}/infra/docker"
ENV_FILE="${DOCKER_DIR}/.env"
LOCAL_DIR="/tmp/bp-ent-local"
COMPOSE_ARGS=(
  -f "${DOCKER_DIR}/docker-compose.yml"
  -f "${DOCKER_DIR}/docker-compose.local.yml"
  --env-file "${ENV_FILE}"
)

if [[ ! -f "${ENV_FILE}" ]]; then
  umask 077
  cp "${DOCKER_DIR}/.env.example" "${ENV_FILE}"
  rand_hex() { openssl rand -hex 24; }
  kek="v1:$(openssl rand -base64 32)"
  python3 - "${ENV_FILE}" "$(rand_hex)" "$(rand_hex)" "$(rand_hex)" "$(rand_hex)" "${kek}" <<'PY'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
admin_pw, app_pw, minio_pw, s3_pw, kek = sys.argv[2:7]
txt = env_path.read_text(encoding="utf-8")
replacements = {
    "POSTGRES_ADMIN_PASSWORD=replace-with-strong-admin-password": f"POSTGRES_ADMIN_PASSWORD={admin_pw}",
    "BP_APP_DB_PASSWORD=replace-with-strong-app-password": f"BP_APP_DB_PASSWORD={app_pw}",
    "BP_KEK=v1:replace-with-32-byte-base64-key": f"BP_KEK={kek}",
    "MINIO_ROOT_PASSWORD=replace-with-strong-minio-root-password": f"MINIO_ROOT_PASSWORD={minio_pw}",
    "S3_SECRET_KEY=replace-with-strong-s3-app-secret": f"S3_SECRET_KEY={s3_pw}",
}
for old, new in replacements.items():
    txt = txt.replace(old, new)
env_path.write_text(txt, encoding="utf-8")
PY
  chmod 0600 "${ENV_FILE}"
fi

mkdir -p "${LOCAL_DIR}"
chmod 0700 "${LOCAL_DIR}"

docker compose "${COMPOSE_ARGS[@]}" up -d --build

echo "Waiting for local control plane (/readyz)..."
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8080/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS http://127.0.0.1:8080/readyz >/dev/null

echo "Waiting for mock-apns, local-oidc, mock-stripe, and mock-mail..."
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8099/healthz >/dev/null 2>&1 \
     && curl -fsSk https://127.0.0.1:8444/healthz >/dev/null 2>&1 \
     && curl -fsSk https://127.0.0.1:8445/healthz >/dev/null 2>&1 \
     && curl -fsSk https://127.0.0.1:8446/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

CA_CERT="${LOCAL_DIR}/local-oidc-ca.crt"
docker compose "${COMPOSE_ARGS[@]}" exec -T local-oidc cat /etc/local-oidc-ca/ca.crt > "${CA_CERT}"
chmod 0644 "${CA_CERT}"

LOCAL_OIDC_SECRET="${LOCAL_OIDC_SECRET:-bp-local-oidc-secret-change-me}"

ensure_org() {
  local name="$1" slug="$2" admin_email="$3" domain="$4"
  if ! docker compose "${COMPOSE_ARGS[@]}" exec -T app bp-service tenant create \
    --name "${name}" --slug "${slug}" --admin-email "${admin_email}" >/dev/null 2>&1; then
    true
  fi
  if ! docker compose "${COMPOSE_ARGS[@]}" run --rm --no-deps -T migrate tenant add-domain \
    --slug "${slug}" --domain "${domain}" >/dev/null 2>&1; then
    true
  fi
  local existing_providers
  existing_providers="$(curl -fsS "http://127.0.0.1:8080/v1/auth/providers?org=${slug}")"
  if [[ "${existing_providers}" == "[]" ]]; then
    docker compose "${COMPOSE_ARGS[@]}" exec -T -e LOCAL_OIDC_SECRET="${LOCAL_OIDC_SECRET}" app \
      bp-service idp add \
      --slug "${slug}" \
      --provider oidc \
      --name "Local OIDC" \
      --issuer https://local-oidc:8444 \
      --client-id bp-local-client \
      --client-secret-env LOCAL_OIDC_SECRET \
      --domain "${domain}" \
      --auto-provision >/dev/null
  fi
}

ensure_org "Acme Hardware" "acme" "admin@acme.test" "acme.test"
ensure_org "Beta Robotics" "beta" "admin@beta.test" "beta.test"

COOKIE_JAR="${LOCAL_DIR}/admin-cookies.txt"
rm -f "${COOKIE_JAR}"
umask 077
touch "${COOKIE_JAR}"

# Perform a real OIDC + PKCE browser login as admin@acme.test to get an interactive session cookie.
AUTH_URL="$(
  curl -fsS -c "${COOKIE_JAR}" -X POST http://localhost:8080/v1/auth/oauth/start \
    -H "Content-Type: application/json" \
    -H "Origin: http://localhost:8080" \
    -d '{"org":"acme","provider":"oidc","returnTo":"/"}' \
  | jq -er '.authorizeUrl'
)"

CALLBACK_URL="$(
  curl -fsS -D - -o /dev/null --cacert "${CA_CERT}" "${AUTH_URL}&persona=admin%40acme.test" \
  | tr -d '\r' | awk '/^[Ll]ocation:/ {print $2; exit}'
)"
if [[ -z "${CALLBACK_URL}" ]]; then
  echo "error: local-oidc did not return a redirect Location" >&2
  exit 1
fi
curl -fsS -b "${COOKIE_JAR}" -c "${COOKIE_JAR}" -o /dev/null "${CALLBACK_URL}"

ME_EMAIL="$(curl -fsS -b "${COOKIE_JAR}" http://localhost:8080/v1/me | jq -er '.email')"
if [[ "${ME_EMAIL}" != "admin@acme.test" ]]; then
  echo "error: expected OIDC session for admin@acme.test, got ${ME_EMAIL}" >&2
  exit 1
fi

invite_user() {
  local email="$1" name="$2" role="$3"
  local status
  status="$(
    curl -sS -o /dev/null -w '%{http_code}' \
      -b "${COOKIE_JAR}" \
      -X POST http://localhost:8080/v1/admin/users \
      -H "Content-Type: application/json" \
      -H "Origin: http://localhost:8080" \
      -H "x-bp-csrf: 1" \
      -d "{\"email\":\"${email}\",\"displayName\":\"${name}\",\"role\":\"${role}\"}"
  )"
  if [[ "${status}" != "201" && "${status}" != "409" ]]; then
    echo "error: inviting ${email} failed with HTTP ${status}" >&2
    exit 1
  fi
}

invite_user "eng@acme.test" "Acme Engineer" "engineer"
invite_user "lib@acme.test" "Acme Librarian" "librarian"
invite_user "buyer@acme.test" "Acme Purchasing" "purchasing"
invite_user "ext@acme.test" "Acme Reviewer" "external_reviewer"

issue_tok() {
  local slug="$1" email="$2" label="$3"
  docker compose "${COMPOSE_ARGS[@]}" exec -T app bp-service token issue \
    --slug "${slug}" --email "${email}" --name "${label}" --ttl-days 30 --activate
}

tok_acme_admin="$(issue_tok acme admin@acme.test local-qa-admin)"
tok_acme_eng="$(issue_tok acme eng@acme.test local-qa-eng)"
tok_acme_lib="$(issue_tok acme lib@acme.test local-qa-lib)"
tok_acme_buyer="$(issue_tok acme buyer@acme.test local-qa-buyer)"
tok_acme_ext="$(issue_tok acme ext@acme.test local-qa-ext)"
tok_beta_admin="$(issue_tok beta admin@beta.test local-qa-beta-admin)"

TOKENS_FILE="${LOCAL_DIR}/tokens.json"
ENV_OUT_FILE="${LOCAL_DIR}/e2e.env"
ADMIN_SESSION_COOKIE="$(awk '$6=="bpe_session" {print $7; exit}' "${COOKIE_JAR}")"
STRIPE_WHSEC="${STRIPE_WEBHOOK_SECRET:-whsec_bp_local_test_secret}"
(
  umask 077
  jq -n \
    --arg apiUrl "http://localhost:8080" \
    --arg oidcUrl "https://localhost:8444" \
    --arg oidcCaCert "${CA_CERT}" \
    --arg mockApnsUrl "http://127.0.0.1:8099" \
    --arg mockStripeUrl "https://localhost:8445" \
    --arg mockMailUrl "https://localhost:8446" \
    --arg acme_admin "${tok_acme_admin}" \
    --arg acme_eng "${tok_acme_eng}" \
    --arg acme_lib "${tok_acme_lib}" \
    --arg acme_buyer "${tok_acme_buyer}" \
    --arg acme_ext "${tok_acme_ext}" \
    --arg beta_admin "${tok_beta_admin}" \
    '{
      apiUrl: $apiUrl,
      oidcUrl: $oidcUrl,
      oidcCaCert: $oidcCaCert,
      mockApnsUrl: $mockApnsUrl,
      mockStripeUrl: $mockStripeUrl,
      mockMailUrl: $mockMailUrl,
      acme: {
        org_admin: $acme_admin,
        engineer: $acme_eng,
        librarian: $acme_lib,
        purchasing: $acme_buyer,
        external_reviewer: $acme_ext
      },
      beta: {
        org_admin: $beta_admin
      }
    }' > "${TOKENS_FILE}"

  {
    printf 'export BP_BASE_URL=%q\n' "http://127.0.0.1:8080"
    printf 'export BP_ADMIN_TOKEN=%q\n' "${tok_acme_admin}"
    printf 'export BP_ENGINEER_TOKEN=%q\n' "${tok_acme_eng}"
    printf 'export BP_LIBRARIAN_TOKEN=%q\n' "${tok_acme_lib}"
    printf 'export BP_PURCHASING_TOKEN=%q\n' "${tok_acme_buyer}"
    printf 'export BP_REVIEWER_TOKEN=%q\n' "${tok_acme_ext}"
    printf 'export BP_TENANT_B_TOKEN=%q\n' "${tok_beta_admin}"
    printf 'export BP_SESSION_COOKIE=%q\n' "${ADMIN_SESSION_COOKIE}"
    printf 'export BP_OIDC_CA_CERT=%q\n' "${CA_CERT}"
    printf 'export BP_STRIPE_WEBHOOK_SECRET=%q\n' "${STRIPE_WHSEC}"
    printf 'export BP_MOCK_MAIL_URL=%q\n' "https://localhost:8446"
  } > "${ENV_OUT_FILE}"
)
chmod 0600 "${TOKENS_FILE}" "${ENV_OUT_FILE}"

echo "Local Backplane Enterprise stack ready:"
echo "  Portal/API:   http://localhost:8080"
echo "  Local OIDC:   https://localhost:8444 (CA: ${CA_CERT})"
echo "  Mock APNs:    http://127.0.0.1:8099"
echo "  Mock Stripe:  https://localhost:8445 (CA: ${CA_CERT})"
echo "  Mock Mail:    https://localhost:8446 (CA: ${CA_CERT})"
echo "  Tokens file:  ${TOKENS_FILE} (mode 0600)"
echo "  E2E env file: ${ENV_OUT_FILE} (mode 0600)"

if [[ "${1:-}" == "--seed-demo" ]]; then
  python3 "${DOCKER_DIR}/local/seed-demo.py"
fi
