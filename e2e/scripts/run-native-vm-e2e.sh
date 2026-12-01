#!/usr/bin/env bash
set -euo pipefail

# Zero-Docker native full-stack E2E runner for Backplane Enterprise + Remote Hub (VM).
# Requires BP_TEST_ADMIN_DATABASE_URL, built candidate binaries, and built web/dist.
# Uses a per-run throwaway database + per-run unprivileged app role (never mutates shared bp_app).
# Never touches DISPLAY :0, never passes passwords/URLs on CLI argv, never prints tokens/secrets.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
E2E_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd -- "${E2E_DIR}/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

ADMIN_PG_URL="${BP_TEST_ADMIN_DATABASE_URL:-}"
if [[ -z "${ADMIN_PG_URL}" ]]; then
  echo "error: BP_TEST_ADMIN_DATABASE_URL must be set to a disposable Postgres superuser URL" >&2
  exit 1
fi

find_psql() {
  if command -v psql >/dev/null 2>&1; then
    command -v psql
    return 0
  fi
  local candidate="/tmp/bpe-pg/venv/lib/python3.12/site-packages/pgserver/pginstall/bin/psql"
  if [[ -x "${candidate}" ]]; then
    echo "${candidate}"
    return 0
  fi
  return 1
}

PSQL_BIN="$(find_psql)" || {
  echo "error: psql not found on PATH or at /tmp/bpe-pg/.../psql" >&2
  exit 1
}

BP_API_BIN="${BP_API_BIN:-${TARGET_DIR}/debug/bp-ent-api}"
BP_RELAY_BIN="${BP_RELAY_BIN:-${TARGET_DIR}/debug/bp-ent-relay}"
BP_HUB_BIN="${BP_HUB_BIN:-$(command -v backplane-hub 2>/dev/null || true)}"
WEB_DIST_DIR="${BP_WEB_DIR:-${ROOT_DIR}/web/dist}"

if [[ ! -x "${BP_API_BIN}" ]]; then
  echo "error: candidate bp-ent-api binary missing or not executable: ${BP_API_BIN}" >&2
  exit 1
fi
if [[ ! -x "${BP_RELAY_BIN}" ]]; then
  echo "error: candidate bp-ent-relay binary missing or not executable: ${BP_RELAY_BIN}" >&2
  exit 1
fi
if [[ -z "${BP_HUB_BIN}" || ! -x "${BP_HUB_BIN}" ]]; then
  echo "error: backplane-hub binary missing (set BP_HUB_BIN or add to PATH)" >&2
  exit 1
fi
if [[ ! -f "${WEB_DIST_DIR}/index.html" ]]; then
  echo "error: candidate web assets missing (${WEB_DIST_DIR}/index.html); build web/dist or set BP_WEB_DIR" >&2
  exit 1
fi
if [[ ! -d "${E2E_DIR}/node_modules/@playwright/test" ]]; then
  echo "error: ${E2E_DIR}/node_modules/@playwright/test missing" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/bp-vm-e2e.XXXXXX)"
chmod 0700 "${TMP_DIR}"

RAND_ID="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"
DB_NAME="bp_vm_e2e_${RAND_ID}"
APP_ROLE_NAME="bp_e2e_app_${RAND_ID}"
APP_PW="$(openssl rand -hex 24)"
KEK_VAL="v1:$(openssl rand -base64 32)"

# Parse connection details strictly from environment variables (never argv) into a 0600 env file.
umask 077
BP_E2E_DB_NAME="${DB_NAME}" \
BP_E2E_APP_ROLE="${APP_ROLE_NAME}" \
BP_E2E_APP_PW="${APP_PW}" \
BP_E2E_ENV_OUT="${TMP_DIR}/db.env" \
python3 - <<'PY'
import os, shlex
from urllib.parse import urlparse, urlunparse, quote, unquote

u = urlparse(os.environ["BP_TEST_ADMIN_DATABASE_URL"])
db = os.environ["BP_E2E_DB_NAME"]
role = os.environ["BP_E2E_APP_ROLE"]
pw = os.environ["BP_E2E_APP_PW"]

host = u.hostname or "127.0.0.1"
port = str(u.port or 5432)
admin_user = unquote(u.username or "postgres")
admin_pw = unquote(u.password or "")
admin_db = (u.path or "/postgres").lstrip("/") or "postgres"

host_port = f"{host}:{port}"
admin_db_url = urlunparse(u._replace(path=f"/{db}"))
app_db_url = urlunparse(u._replace(netloc=f"{quote(role, safe='')}:{quote(pw, safe='')}@{host_port}", path=f"/{db}"))

lines = [
    f"PGHOST={shlex.quote(host)}",
    f"PGPORT={shlex.quote(port)}",
    f"PGUSER={shlex.quote(admin_user)}",
    f"PGPASSWORD={shlex.quote(admin_pw)}",
    f"PGDATABASE={shlex.quote(admin_db)}",
    f"DATABASE_ADMIN_URL={shlex.quote(admin_db_url)}",
    f"DATABASE_URL={shlex.quote(app_db_url)}",
]
out_path = os.environ["BP_E2E_ENV_OUT"]
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
PY
# shellcheck disable=SC1091
source "${TMP_DIR}/db.env"
export PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE DATABASE_ADMIN_URL DATABASE_URL

API_PID=""
cleanup() {
  local rc=$?
  set +e
  if [[ -n "${API_PID}" ]] && kill -0 "${API_PID}" 2>/dev/null; then
    kill "${API_PID}" 2>/dev/null
    wait "${API_PID}" 2>/dev/null || true
  fi
  "${PSQL_BIN}" -v ON_ERROR_STOP=0 -q >/dev/null 2>&1 <<SQL
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${DB_NAME}' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "${DB_NAME}";
DROP ROLE IF EXISTS "${APP_ROLE_NAME}";
SQL
  if [[ $rc -ne 0 && -f "${TMP_DIR}/bp-ent-api.log" ]]; then
    echo "=== bp-ent-api log tail (on failure) ===" >&2
    tail -n 80 "${TMP_DIR}/bp-ent-api.log" >&2 || true
  fi
  rm -rf "${TMP_DIR}"
  exit "${rc}"
}
trap cleanup EXIT INT TERM

# Create throwaway DB + per-run unprivileged login role inheriting bp_app (shared bp_app untouched).
"${PSQL_BIN}" -v ON_ERROR_STOP=1 -q <<SQL
SELECT pg_advisory_lock(7262696573656374);
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bp_app') THEN
    CREATE ROLE bp_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END \$\$;
SELECT pg_advisory_unlock(7262696573656374);
CREATE ROLE "${APP_ROLE_NAME}" LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '${APP_PW}';
GRANT bp_app TO "${APP_ROLE_NAME}";
CREATE DATABASE "${DB_NAME}";
SQL

read -r API_PORT MTLS_PORT < <(python3 - <<'PY'
import socket
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
print(free_port(), free_port())
PY
)

API_ORIGIN="http://127.0.0.1:${API_PORT}"

export BP_PUBLIC_ORIGIN="${API_ORIGIN}"
export BP_API_BASE_URL="${API_ORIGIN}"
export BP_INSECURE_COOKIES=1
export BP_KEK="${KEK_VAL}"
export BP_BOAT_CA_EPHEMERAL=1
export BP_RELAY_MTLS_ADDR="127.0.0.1:${MTLS_PORT}"
export BP_RELAY_MTLS_HOST="localhost,127.0.0.1"
export BP_BIND="127.0.0.1:${API_PORT}"
export BP_HTTP_ALLOW_PRIVATE=1
export BP_LOG_FORMAT=text
export BP_WEB_DIR="${WEB_DIST_DIR}"
export RUST_LOG="${RUST_LOG:-info}"

"${BP_API_BIN}" migrate >/dev/null
"${BP_API_BIN}" tenant create --name "Acme Hardware" --slug acme --admin-email admin@acme.test >/dev/null
"${BP_API_BIN}" tenant create --name "Beta Robotics" --slug beta --admin-email admin@beta.test >/dev/null

# Seed an active engineer user in acme in the throwaway DB.
PGDATABASE="${DB_NAME}" "${PSQL_BIN}" -v ON_ERROR_STOP=1 -q <<'SQL'
INSERT INTO users (id, tenant_id, email, name, role, status)
SELECT gen_random_uuid(), id, 'eng@acme.test', 'Acme Engineer', 'engineer', 'active'
FROM tenants WHERE slug = 'acme';
SQL

ADMIN_TOK="$("${BP_API_BIN}" token issue --slug acme --email admin@acme.test --name e2e-admin --ttl-days 1 --activate)"
ENG_TOK="$("${BP_API_BIN}" token issue --slug acme --email eng@acme.test --name e2e-eng --ttl-days 1 --activate)"
BETA_TOK="$("${BP_API_BIN}" token issue --slug beta --email admin@beta.test --name e2e-beta --ttl-days 1 --activate)"

printf '%s\n' "${ADMIN_TOK}" > "${TMP_DIR}/admin.token"
chmod 0600 "${TMP_DIR}/admin.token"

# Mint a real interactive browser session cookie (`bpe_s_...`) in the throwaway DB
# without exposing tokens on CLI argv or stdout.
BP_E2E_SESSION_OUT="${TMP_DIR}/admin.session" \
PGDATABASE="${DB_NAME}" \
python3 - "${PSQL_BIN}" <<'PY'
import base64, hashlib, os, secrets, subprocess, uuid

psql_bin = os.sys.argv[1]
tenant_id = subprocess.check_output(
    [psql_bin, "-At", "-v", "ON_ERROR_STOP=1"],
    input="SELECT id FROM tenants WHERE slug = 'acme';\n",
    text=True,
).strip()
user_id = subprocess.check_output(
    [psql_bin, "-At", "-v", "ON_ERROR_STOP=1"],
    input="SELECT id FROM users WHERE tenant_id = (SELECT id FROM tenants WHERE slug = 'acme') AND email = 'admin@acme.test';\n",
    text=True,
).strip()

tenant_hex = uuid.UUID(tenant_id).hex
secret = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
session_tok = f"bpe_s_{tenant_hex}_{secret}"
tok_hash_hex = hashlib.sha256(session_tok.encode("utf-8")).hexdigest()
tok_id = str(uuid.uuid4())

sql = (
    f"INSERT INTO auth_tokens (id, tenant_id, user_id, kind, name, token_hash, scopes, expires_at) "
    f"VALUES ('{tok_id}', '{tenant_id}', '{user_id}', 's', 'e2e-browser-session', "
    f"decode('{tok_hash_hex}', 'hex'), '{{*}}', now() + interval '12 hours');\n"
)
subprocess.run([psql_bin, "-v", "ON_ERROR_STOP=1", "-q"], input=sql, text=True, check=True)

out_path = os.environ["BP_E2E_SESSION_OUT"]
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(session_tok + "\n")
PY
chmod 0600 "${TMP_DIR}/admin.session"
SESSION_TOK="$(<"${TMP_DIR}/admin.session")"

"${BP_API_BIN}" serve >"${TMP_DIR}/bp-ent-api.log" 2>&1 &
API_PID=$!

for _ in $(seq 1 60); do
  if curl -fsS "${API_ORIGIN}/readyz" >/dev/null 2>&1 && curl -fsS "${API_ORIGIN}/v1/relay/health" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${API_PID}" 2>/dev/null; then
    echo "error: bp-ent-api exited early" >&2
    exit 1
  fi
  sleep 0.25
done

curl -fsS "${API_ORIGIN}/readyz" >/dev/null
curl -fsS "${API_ORIGIN}/v1/relay/health" >/dev/null

export BP_BASE_URL="${API_ORIGIN}"
export BP_MTLS_URL="wss://127.0.0.1:${MTLS_PORT}/v1/relay/boat/connect"
export BP_MTLS_API_URL="https://127.0.0.1:${MTLS_PORT}"
export BP_ADMIN_TOKEN="${ADMIN_TOK}"
export BP_ENGINEER_TOKEN="${ENG_TOK}"
export BP_TENANT_B_TOKEN="${BETA_TOK}"
export BP_SESSION_COOKIE="${SESSION_TOK}"
export BP_ADMIN_TOKEN_FILE="${TMP_DIR}/admin.token"
export BP_RELAY_BIN
export BP_HUB_BIN
export BP_VM_AGENT_SCRIPT="${ROOT_DIR}/infra/boat/agent/boat-relay-agent.sh"
export BP_E2E_TMP="${TMP_DIR}"
export DISPLAY=""

cd "${E2E_DIR}"
if [[ "$#" -gt 0 ]]; then
  DISPLAY= npx playwright test "$@"
else
  DISPLAY= npx playwright test tests/vm-remote-hub-e2e.spec.mjs
fi
