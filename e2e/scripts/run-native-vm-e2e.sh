#!/usr/bin/env bash
set -euo pipefail

# Zero-Docker native full-stack E2E runner for Backplane Enterprise + Remote Hub (VM).
# Requires BP_TEST_ADMIN_DATABASE_URL, built candidate binaries, and built web/dist.
# Uses a per-run throwaway database + per-run unprivileged app role (never mutates shared bp_app)
# and strict execvpe env allowlists (values passed via envp only, never env(1)/process argv).
# Never touches DISPLAY :0, never passes passwords/URLs on CLI argv, never prints tokens/secrets.

# npm run test:native-compute uses only the API, its local mock VM
# provisioner and Postgres. Keep this fixture out of normal hub runs.
COMPUTE_ONLY=0
COMPUTE_BROWSER=0
if [[ "${1:-}" == --compute-only || "${1:-}" == --compute-browser ]]; then
  if [[ "$1" == --compute-browser ]]; then COMPUTE_BROWSER=1; fi
  COMPUTE_ONLY=1
  shift
  set -- tests/api-cloud-compute.spec.mjs "$@"
fi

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
CUSTOM_CHROME_PATH="${CHROME_PATH:-}"
CUSTOM_RUST_LOG="${RUST_LOG:-}"
RUST_LOG_LEVEL="${RUST_LOG:-info}"

if [[ ! -x "${BP_API_BIN}" ]]; then
  echo "error: candidate bp-ent-api binary missing or not executable: ${BP_API_BIN}" >&2
  exit 1
fi
if [[ "$COMPUTE_ONLY" == 0 ]] && [[ ! -x "${BP_RELAY_BIN}" ]]; then
  echo "error: candidate bp-ent-relay binary missing or not executable: ${BP_RELAY_BIN}" >&2
  exit 1
fi
if [[ "$COMPUTE_ONLY" == 0 ]] && [[ -z "${BP_HUB_BIN}" || ! -x "${BP_HUB_BIN}" ]]; then
  echo "error: backplane-hub binary missing (set BP_HUB_BIN or add to PATH)" >&2
  exit 1
fi
if [[ "$COMPUTE_ONLY" == 0 || "$COMPUTE_BROWSER" == 1 ]] && [[ ! -f "${WEB_DIST_DIR}/index.html" ]]; then
  echo "error: candidate web assets missing (${WEB_DIST_DIR}/index.html); build web/dist or set BP_WEB_DIR" >&2
  exit 1
fi
if [[ ! -d "${E2E_DIR}/node_modules/@playwright/test" ]]; then
  echo "error: ${E2E_DIR}/node_modules/@playwright/test missing" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/bp-vm-e2e.XXXXXX)"
chmod 0700 "${TMP_DIR}"
for sub in api-home pw-home; do
  mkdir -p "${TMP_DIR}/${sub}"
  chmod 0700 "${TMP_DIR}/${sub}"
done

# Launcher that builds an allowlisted envp from variable names only and execs in place,
# avoiding any NAME=value exposure in /usr/bin/env argv.
umask 077
ISOLATE_LAUNCHER="${TMP_DIR}/run_isolated.py"
cat > "${ISOLATE_LAUNCHER}" <<'PY'
import os
import sys

args = sys.argv[1:]
new_pgroup = False
if args and args[0] == "--new-pgroup":
    new_pgroup = True
    args = args[1:]

sep = args.index("--")
allow = set(args[:sep])
cmd = args[sep + 1 :]
clean_env = {k: os.environ[k] for k in allow if k in os.environ}
if new_pgroup:
    os.setpgrp()
os.execvpe(cmd[0], cmd, clean_env)
PY
chmod 0600 "${ISOLATE_LAUNCHER}"

RAND_ID="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"
DB_NAME="bp_vm_e2e_${RAND_ID}"
APP_ROLE_NAME="bp_e2e_app_${RAND_ID}"
APP_PW="$(openssl rand -hex 24)"
KEK_VAL="v1:$(openssl rand -base64 32)"

# Parse connection details strictly from environment variables (never argv) into a 0600 env file,
# then unset BP_TEST_ADMIN_DATABASE_URL so no subprocess can inherit it.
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
unset BP_TEST_ADMIN_DATABASE_URL ADMIN_PG_URL

# Load DB settings as unexported shell variables (never exported globally).
# shellcheck disable=SC1091
source "${TMP_DIR}/db.env"

psql_admin() {
  local target_db="${1}"
  shift
  PATH="${PATH}" \
  HOME="${TMP_DIR}" \
  TMPDIR="${TMP_DIR}" \
  PGHOST="${PGHOST}" \
  PGPORT="${PGPORT}" \
  PGUSER="${PGUSER}" \
  PGPASSWORD="${PGPASSWORD}" \
  PGDATABASE="${target_db}" \
  python3 "${ISOLATE_LAUNCHER}" \
    PATH HOME TMPDIR PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE -- \
    "${PSQL_BIN}" "$@"
}

API_PID=""
PW_PID=""
CLEANED_UP=0

kill_pgroups() {
  local pids=()
  local pid
  for pid in "$@"; do
    if [[ -n "${pid}" ]]; then
      pids+=("${pid}")
    fi
  done
  if [[ "${#pids[@]}" -eq 0 ]]; then
    return 0
  fi

  for pid in "${pids[@]}"; do
    kill -TERM -- -"${pid}" 2>/dev/null || true
    kill -TERM "${pid}" 2>/dev/null || true
  done

  local still_alive=0
  for _ in $(seq 1 50); do
    still_alive=0
    for pid in "${pids[@]}"; do
      if kill -0 -- -"${pid}" 2>/dev/null || kill -0 "${pid}" 2>/dev/null; then
        still_alive=1
        break
      fi
    done
    if [[ "${still_alive}" -eq 0 ]]; then
      break
    fi
    sleep 0.1
  done

  if [[ "${still_alive}" -eq 1 ]]; then
    for pid in "${pids[@]}"; do
      kill -KILL -- -"${pid}" 2>/dev/null || true
      kill -KILL "${pid}" 2>/dev/null || true
    done
  fi

  for pid in "${pids[@]}"; do
    wait "${pid}" 2>/dev/null || true
  done
}

cleanup() {
  local rc=$?
  trap '' INT TERM HUP
  trap - EXIT
  if [[ "${CLEANED_UP}" -eq 1 ]]; then
    return
  fi
  CLEANED_UP=1
  set +e

  kill_pgroups "${PW_PID}" "${API_PID}"

  psql_admin "${PGDATABASE}" -v ON_ERROR_STOP=1 -q >/dev/null 2>&1 <<SQL
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${DB_NAME}' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "${DB_NAME}";
DROP ROLE IF EXISTS "${APP_ROLE_NAME}";
SQL
  local db_rc=$?
  if [[ "${db_rc}" -ne 0 ]]; then
    echo "error: failed to drop throwaway database ${DB_NAME} or role ${APP_ROLE_NAME}" >&2
    if [[ "${rc}" -eq 0 ]]; then
      rc=1
    fi
  fi

  if [[ $rc -ne 0 && -f "${TMP_DIR}/bp-ent-api.log" ]]; then
    echo "=== bp-ent-api log tail (on failure) ===" >&2
    sed -E 's/bpe_[a-z]_[A-Za-z0-9_=-]+/[REDACTED]/g' "${TMP_DIR}/bp-ent-api.log" | tail -n 80 >&2 || true
  fi
  rm -rf "${TMP_DIR}"
  exit "${rc}"
}

on_signal() {
  trap '' INT TERM HUP
  exit "$((128 + $1))"
}

trap 'on_signal 2' INT
trap 'on_signal 15' TERM
trap 'on_signal 1' HUP
trap cleanup EXIT

# Create throwaway DB + per-run unprivileged login role inheriting bp_app (shared bp_app untouched).
psql_admin "${PGDATABASE}" -v ON_ERROR_STOP=1 -q <<SQL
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

api_setup() {
  PATH="${PATH}" \
  HOME="${TMP_DIR}/api-home" \
  TMPDIR="${TMP_DIR}" \
  DATABASE_ADMIN_URL="${DATABASE_ADMIN_URL}" \
  DATABASE_URL="${DATABASE_URL}" \
  BP_KEK="${KEK_VAL}" \
  BP_PUBLIC_ORIGIN="${API_ORIGIN}" \
  BP_API_BASE_URL="${API_ORIGIN}" \
  BP_INSECURE_COOKIES=1 \
  BP_HTTP_ALLOW_PRIVATE=1 \
  RUST_LOG="${RUST_LOG_LEVEL}" \
  python3 "${ISOLATE_LAUNCHER}" \
    PATH HOME TMPDIR DATABASE_ADMIN_URL DATABASE_URL BP_KEK BP_PUBLIC_ORIGIN BP_API_BASE_URL \
    BP_INSECURE_COOKIES BP_HTTP_ALLOW_PRIVATE RUST_LOG -- \
    "${BP_API_BIN}" "$@"
}

api_setup migrate >/dev/null
api_setup tenant create --name "Acme Hardware" --slug acme --admin-email admin@acme.test >/dev/null
api_setup tenant create --name "Beta Robotics" --slug beta --admin-email admin@beta.test >/dev/null

# Seed an active engineer user in acme in the throwaway DB.
psql_admin "${DB_NAME}" -v ON_ERROR_STOP=1 -q <<'SQL'
INSERT INTO users (id, tenant_id, email, name, role, status)
SELECT gen_random_uuid(), id, 'eng@acme.test', 'Acme Engineer', 'engineer', 'active'
FROM tenants WHERE slug = 'acme';
SQL

REVIEWER_TOK=""
if [[ "$COMPUTE_ONLY" == 1 ]]; then
  psql_admin "${DB_NAME}" -v ON_ERROR_STOP=1 -q <<'SQL'
INSERT INTO users (id, tenant_id, email, name, role, status)
SELECT gen_random_uuid(), id, 'review@acme.test', 'Reviewer', 'external_reviewer', 'active'
FROM tenants WHERE slug = 'acme';

INSERT INTO boat_vms (id, tenant_id, assigned_user_id, name, vm_tier, arch)
SELECT gen_random_uuid(), tenant_id, id, tier, tier, arch
FROM users CROSS JOIN (VALUES ('bot_home', 'arm64'), ('cloud_workspace', 'x86_64')) AS vm(tier, arch)
WHERE email = 'admin@acme.test';

-- Compute status syncs the account cap from governance before each wake.
UPDATE tenant_settings
SET governance_policy = governance_policy || '{"monthlyComputeCreditCap":50}'::jsonb
WHERE tenant_id = (SELECT id FROM tenants WHERE slug = 'acme');

INSERT INTO workspace_credit_accounts (tenant_id, user_id, balance_microcredits)
SELECT tenant_id, id, 100000000 FROM users WHERE email = 'admin@acme.test';
SQL
  REVIEWER_TOK="$(api_setup token issue --slug acme --email review@acme.test --name e2e-review --ttl-days 1 --activate)"
fi

ADMIN_TOK="$(api_setup token issue --slug acme --email admin@acme.test --name e2e-admin --ttl-days 1 --activate)"
ENG_TOK="$(api_setup token issue --slug acme --email eng@acme.test --name e2e-eng --ttl-days 1 --activate)"
BETA_TOK="$(api_setup token issue --slug beta --email admin@beta.test --name e2e-beta --ttl-days 1 --activate)"

printf '%s\n' "${ADMIN_TOK}" > "${TMP_DIR}/admin.token"
chmod 0600 "${TMP_DIR}/admin.token"

# Mint a real interactive browser session cookie (`bpe_s_...`) in the throwaway DB
# without exposing tokens on CLI argv or stdout.
PATH="${PATH}" \
HOME="${TMP_DIR}" \
TMPDIR="${TMP_DIR}" \
PGHOST="${PGHOST}" \
PGPORT="${PGPORT}" \
PGUSER="${PGUSER}" \
PGPASSWORD="${PGPASSWORD}" \
PGDATABASE="${DB_NAME}" \
BP_E2E_SESSION_OUT="${TMP_DIR}/admin.session" \
python3 "${ISOLATE_LAUNCHER}" \
  PATH HOME TMPDIR PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE BP_E2E_SESSION_OUT -- \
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

# Launch bp-ent-api serve with unprivileged DATABASE_URL only (no DATABASE_ADMIN_URL, no PGPASSWORD).
PATH="${PATH}" \
HOME="${TMP_DIR}/api-home" \
TMPDIR="${TMP_DIR}" \
DATABASE_URL="${DATABASE_URL}" \
BP_PUBLIC_ORIGIN="${API_ORIGIN}" \
BP_API_BASE_URL="${API_ORIGIN}" \
BP_INSECURE_COOKIES=1 \
BP_KEK="${KEK_VAL}" \
BP_VM_PROVISIONER=mock \
BP_BOAT_CA_EPHEMERAL=1 \
BP_RELAY_MTLS_ADDR="127.0.0.1:${MTLS_PORT}" \
BP_RELAY_MTLS_HOST="localhost,127.0.0.1" \
BP_BIND="127.0.0.1:${API_PORT}" \
BP_HTTP_ALLOW_PRIVATE=1 \
BP_LOG_FORMAT=text \
BP_WEB_DIR="${WEB_DIST_DIR}" \
RUST_LOG="${RUST_LOG_LEVEL}" \
python3 "${ISOLATE_LAUNCHER}" \
  --new-pgroup \
  PATH HOME TMPDIR DATABASE_URL BP_PUBLIC_ORIGIN BP_API_BASE_URL BP_INSECURE_COOKIES \
  BP_KEK BP_VM_PROVISIONER BP_BOAT_CA_EPHEMERAL BP_RELAY_MTLS_ADDR BP_RELAY_MTLS_HOST BP_BIND \
  BP_HTTP_ALLOW_PRIVATE BP_LOG_FORMAT BP_WEB_DIR RUST_LOG -- \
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

PW_ALLOW=(
  PATH HOME TMPDIR XDG_CONFIG_HOME XDG_CACHE_HOME DISPLAY
  BP_BASE_URL BP_MTLS_URL BP_MTLS_API_URL
  BP_COMPUTE_FIXTURE BP_COMPUTE_BROWSER BP_REVIEWER_TOKEN
  BP_ADMIN_TOKEN BP_ENGINEER_TOKEN BP_TENANT_B_TOKEN BP_SESSION_COOKIE BP_ADMIN_TOKEN_FILE
  BP_RELAY_BIN BP_HUB_BIN BP_VM_AGENT_SCRIPT BP_E2E_TMP
)
if [[ -n "${CUSTOM_CHROME_PATH}" ]]; then
  PW_ALLOW+=(CHROME_PATH)
fi
if [[ -n "${CUSTOM_RUST_LOG}" ]]; then
  PW_ALLOW+=(RUST_LOG)
fi

PW_ARGS=("$@")
if [[ "${#PW_ARGS[@]}" -eq 0 ]]; then
  PW_ARGS=(tests/vm-remote-hub-e2e.spec.mjs)
fi

cd "${E2E_DIR}"
PATH="${PATH}" \
HOME="${TMP_DIR}/pw-home" \
TMPDIR="${TMP_DIR}" \
XDG_CONFIG_HOME="${TMP_DIR}/pw-home/.config" \
XDG_CACHE_HOME="${TMP_DIR}/pw-home/.cache" \
DISPLAY="" \
BP_BASE_URL="${API_ORIGIN}" \
BP_MTLS_URL="wss://127.0.0.1:${MTLS_PORT}/v1/relay/boat/connect" \
BP_MTLS_API_URL="https://127.0.0.1:${MTLS_PORT}" \
BP_COMPUTE_BROWSER="$COMPUTE_BROWSER" \
BP_COMPUTE_FIXTURE="$COMPUTE_ONLY" \
BP_REVIEWER_TOKEN="$REVIEWER_TOK" \
BP_ADMIN_TOKEN="${ADMIN_TOK}" \
BP_ENGINEER_TOKEN="${ENG_TOK}" \
BP_TENANT_B_TOKEN="${BETA_TOK}" \
BP_SESSION_COOKIE="${SESSION_TOK}" \
BP_ADMIN_TOKEN_FILE="${TMP_DIR}/admin.token" \
BP_RELAY_BIN="${BP_RELAY_BIN}" \
BP_HUB_BIN="${BP_HUB_BIN}" \
BP_VM_AGENT_SCRIPT="${ROOT_DIR}/infra/boat/agent/boat-relay-agent.sh" \
BP_E2E_TMP="${TMP_DIR}" \
CHROME_PATH="${CUSTOM_CHROME_PATH}" \
RUST_LOG="${CUSTOM_RUST_LOG}" \
python3 "${ISOLATE_LAUNCHER}" --new-pgroup "${PW_ALLOW[@]}" -- npx playwright test "${PW_ARGS[@]}" &
PW_PID=$!
set +e
wait "${PW_PID}"
PW_RC=$?
set -e
exit "${PW_RC}"
