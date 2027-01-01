#!/usr/bin/env bash
set -euo pipefail

# Zero-Docker native live-OIDC browser E2E & RBAC matrix runner for Backplane Enterprise.
# Requires BP_TEST_ADMIN_DATABASE_URL, built bp-ent-api, built web/dist, and python3 + openssl.
# Runs infra/docker/local/local_oidc.py natively with an ephemeral per-run CA, throwaway Postgres DB,
# per-run unprivileged app role (never mutates shared bp_app), and strict execvpe env allowlists
# (values are passed via envp only, never on env(1)/process argv).
# Never touches DISPLAY :0, never passes passwords/tokens on CLI argv, never prints secrets.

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
# API-only builds can omit the relay. An explicit CLI path must work.
if [[ -n "${BP_RELAY_BIN:-}" && ! -x "$BP_RELAY_BIN" ]]; then
  echo "error: BP_RELAY_BIN is not executable: $BP_RELAY_BIN" >&2
  exit 1
fi
BP_RELAY_BIN="${BP_RELAY_BIN:-${TARGET_DIR}/debug/bp-ent-relay}"
if [[ -x "$BP_RELAY_BIN" ]]; then
  BP_RELAY_BIN="$(realpath "$BP_RELAY_BIN")"
  export BP_RELAY_BIN
else
  unset BP_RELAY_BIN
fi
WEB_DIST_DIR="${BP_WEB_DIR:-${ROOT_DIR}/web/dist}"
OIDC_SCRIPT="${ROOT_DIR}/infra/docker/local/local_oidc.py"
CUSTOM_CHROME_PATH="${CHROME_PATH:-}"
RUST_LOG_LEVEL="${RUST_LOG:-info}"

if [[ ! -x "${BP_API_BIN}" ]]; then
  echo "error: candidate bp-ent-api binary missing or not executable: ${BP_API_BIN}" >&2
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
if [[ ! -f "${OIDC_SCRIPT}" ]]; then
  echo "error: local_oidc.py missing: ${OIDC_SCRIPT}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/bp-oidc-e2e.XXXXXX)"
chmod 0700 "${TMP_DIR}"
for sub in oidc-home api-home pw-home oidc-ca; do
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
DB_NAME="bp_oidc_e2e_${RAND_ID}"
APP_ROLE_NAME="bp_e2e_app_${RAND_ID}"
APP_PW="$(openssl rand -hex 24)"
KEK_VAL="v1:$(openssl rand -base64 32)"
OIDC_SECRET="$(openssl rand -hex 24)"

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
OIDC_PID=""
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

  kill_pgroups "${PW_PID}" "${API_PID}" "${OIDC_PID}"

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

  if [[ $rc -ne 0 ]]; then
    for logf in "${TMP_DIR}/bp-ent-api.log" "${TMP_DIR}/local-oidc.log"; do
      if [[ -f "${logf}" ]]; then
        echo "=== $(basename "${logf}") tail (on failure) ===" >&2
        sed -E 's/bpe_[a-z]_[A-Za-z0-9_=-]+/[REDACTED]/g' "${logf}" | tail -n 60 >&2 || true
      fi
    done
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

read -r API_PORT MTLS_PORT OIDC_PORT < <(python3 - <<'PY'
import socket
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
print(free_port(), free_port(), free_port())
PY
)

OIDC_CA_DIR="${TMP_DIR}/oidc-ca"
OIDC_ORIGIN="https://localhost:${OIDC_PORT}"
API_ORIGIN="http://127.0.0.1:${API_PORT}"

# Launch local_oidc.py with isolated env (no DB creds, no BP_KEK).
PATH="${PATH}" \
HOME="${TMP_DIR}/oidc-home" \
TMPDIR="${TMP_DIR}" \
OIDC_CA_DIR="${OIDC_CA_DIR}" \
OIDC_PORT="${OIDC_PORT}" \
OIDC_ISSUER="${OIDC_ORIGIN}" \
OIDC_BROWSER_ORIGIN="${OIDC_ORIGIN}" \
OIDC_CLIENT_ID="bp-local-client" \
OIDC_CLIENT_SECRET="${OIDC_SECRET}" \
python3 "${ISOLATE_LAUNCHER}" \
  --new-pgroup \
  PATH HOME TMPDIR OIDC_CA_DIR OIDC_PORT OIDC_ISSUER OIDC_BROWSER_ORIGIN OIDC_CLIENT_ID OIDC_CLIENT_SECRET -- \
  python3 "${OIDC_SCRIPT}" >"${TMP_DIR}/local-oidc.log" 2>&1 &
OIDC_PID=$!

PATH="${PATH}" \
HOME="${TMP_DIR}/oidc-home" \
BP_OIDC_HEALTHZ="${OIDC_ORIGIN}/healthz" \
BP_OIDC_CA_FILE="${OIDC_CA_DIR}/ca.crt" \
python3 "${ISOLATE_LAUNCHER}" \
  PATH HOME BP_OIDC_HEALTHZ BP_OIDC_CA_FILE -- \
  python3 - "${OIDC_PID}" <<'PY'
import os, ssl, sys, time, urllib.request

pid = int(sys.argv[1])
url = os.environ["BP_OIDC_HEALTHZ"]
ca = os.environ["BP_OIDC_CA_FILE"]
for _ in range(120):
    if os.path.isfile(ca):
        try:
            ctx = ssl.create_default_context(cafile=ca)
            with urllib.request.urlopen(url, timeout=2, context=ctx) as resp:
                if resp.status == 200:
                    sys.exit(0)
        except Exception:
            pass
    try:
        os.kill(pid, 0)
    except OSError:
        print("error: local_oidc.py exited early", file=sys.stderr)
        sys.exit(1)
    time.sleep(0.2)
print("error: local_oidc.py did not become healthy", file=sys.stderr)
sys.exit(1)
PY

api_setup() {
  PATH="${PATH}" \
  HOME="${TMP_DIR}/api-home" \
  TMPDIR="${TMP_DIR}" \
  DATABASE_ADMIN_URL="${DATABASE_ADMIN_URL}" \
  DATABASE_URL="${DATABASE_URL}" \
  BP_KEK="${KEK_VAL}" \
  BP_EXTRA_CA_CERT_FILE="${OIDC_CA_DIR}/ca.crt" \
  LOCAL_OIDC_SECRET="${OIDC_SECRET}" \
  BP_PUBLIC_ORIGIN="${API_ORIGIN}" \
  BP_API_BASE_URL="${API_ORIGIN}" \
  BP_INSECURE_COOKIES=1 \
  BP_HTTP_ALLOW_PRIVATE=1 \
  RUST_LOG="${RUST_LOG_LEVEL}" \
  python3 "${ISOLATE_LAUNCHER}" \
    PATH HOME TMPDIR DATABASE_ADMIN_URL DATABASE_URL BP_KEK BP_EXTRA_CA_CERT_FILE \
    LOCAL_OIDC_SECRET BP_PUBLIC_ORIGIN BP_API_BASE_URL BP_INSECURE_COOKIES BP_HTTP_ALLOW_PRIVATE RUST_LOG -- \
    "${BP_API_BIN}" "$@"
}

api_setup migrate >/dev/null
api_setup tenant create --name "Acme Hardware" --slug acme --admin-email admin@acme.test >/dev/null
api_setup tenant create --name "Beta Robotics" --slug beta --admin-email admin@beta.test >/dev/null
api_setup idp add \
  --slug acme \
  --provider oidc \
  --name "Acme SSO" \
  --issuer "${OIDC_ORIGIN}" \
  --client-id "bp-local-client" \
  --client-secret-env "LOCAL_OIDC_SECRET" \
  --domain acme.test >/dev/null

# Seed the remaining local_oidc.py acme.test personas in the throwaway DB.
psql_admin "${DB_NAME}" -v ON_ERROR_STOP=1 -q <<'SQL'
INSERT INTO users (id, tenant_id, email, name, role, status)
SELECT gen_random_uuid(), id, v.email, v.name, v.role, 'active'
FROM tenants, (VALUES
  ('eng@acme.test',   'Acme Engineer',          'engineer'),
  ('lib@acme.test',   'Acme Librarian',         'librarian'),
  ('buyer@acme.test', 'Acme Purchasing',        'purchasing'),
  ('ext@acme.test',   'Acme External Reviewer', 'external_reviewer')
) AS v(email, name, role)
WHERE slug = 'acme';
SQL

ADMIN_TOK=""
ENG_TOK=""
LIB_TOK=""
BUYER_TOK=""
REV_TOK=""
BETA_TOK=""
NEED_API_TOKENS=0
PW_MODE="default"
if [[ "${1:-}" == "--security" ]]; then
  PW_MODE="security"
  NEED_API_TOKENS=1
  shift
elif [[ "${1:-}" == "--all" ]]; then
  PW_MODE="all"
  NEED_API_TOKENS=1
  shift
elif [[ "$#" -gt 0 ]]; then
  PW_MODE="custom"
  NEED_API_TOKENS=1
fi

if [[ "${NEED_API_TOKENS}" -eq 1 ]]; then
  ADMIN_TOK="$(api_setup token issue --slug acme --email admin@acme.test --name e2e-admin --ttl-days 1 --activate)"
  ENG_TOK="$(api_setup token issue --slug acme --email eng@acme.test --name e2e-eng --ttl-days 1 --activate)"
  LIB_TOK="$(api_setup token issue --slug acme --email lib@acme.test --name e2e-lib --ttl-days 1 --activate)"
  BUYER_TOK="$(api_setup token issue --slug acme --email buyer@acme.test --name e2e-buyer --ttl-days 1 --activate)"
  REV_TOK="$(api_setup token issue --slug acme --email ext@acme.test --name e2e-ext --ttl-days 1 --activate)"
  BETA_TOK="$(api_setup token issue --slug beta --email admin@beta.test --name e2e-beta --ttl-days 1 --activate)"
fi

# Launch bp-ent-api serve with unprivileged DATABASE_URL only (no DATABASE_ADMIN_URL, no PGPASSWORD).
PATH="${PATH}" \
HOME="${TMP_DIR}/api-home" \
TMPDIR="${TMP_DIR}" \
DATABASE_URL="${DATABASE_URL}" \
BP_PUBLIC_ORIGIN="${API_ORIGIN}" \
BP_API_BASE_URL="${API_ORIGIN}" \
BP_INSECURE_COOKIES=1 \
BP_KEK="${KEK_VAL}" \
BP_BOAT_CA_EPHEMERAL=1 \
BP_RELAY_MTLS_ADDR="127.0.0.1:${MTLS_PORT}" \
BP_RELAY_MTLS_HOST="localhost,127.0.0.1" \
BP_BIND="127.0.0.1:${API_PORT}" \
BP_HTTP_ALLOW_PRIVATE=1 \
BP_EXTRA_CA_CERT_FILE="${OIDC_CA_DIR}/ca.crt" \
LOCAL_OIDC_SECRET="${OIDC_SECRET}" \
BP_LOG_FORMAT=text \
BP_WEB_DIR="${WEB_DIST_DIR}" \
RUST_LOG="${RUST_LOG_LEVEL}" \
python3 "${ISOLATE_LAUNCHER}" \
  --new-pgroup \
  PATH HOME TMPDIR DATABASE_URL BP_PUBLIC_ORIGIN BP_API_BASE_URL BP_INSECURE_COOKIES \
  BP_KEK BP_BOAT_CA_EPHEMERAL BP_RELAY_MTLS_ADDR BP_RELAY_MTLS_HOST BP_BIND \
  BP_HTTP_ALLOW_PRIVATE BP_EXTRA_CA_CERT_FILE LOCAL_OIDC_SECRET BP_LOG_FORMAT BP_WEB_DIR RUST_LOG -- \
  "${BP_API_BIN}" serve >"${TMP_DIR}/bp-ent-api.log" 2>&1 &
API_PID=$!

for _ in $(seq 1 60); do
  if curl -fsS "${API_ORIGIN}/readyz" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${API_PID}" 2>/dev/null; then
    echo "error: bp-ent-api exited early" >&2
    exit 1
  fi
  sleep 0.25
done
curl -fsS "${API_ORIGIN}/readyz" >/dev/null

# Mint a real interactive browser session cookie for admin@acme.test via OIDC + PKCE into a 0600 file.
PATH="${PATH}" \
HOME="${TMP_DIR}" \
BP_E2E_ORIGIN="${API_ORIGIN}" \
BP_E2E_CA_FILE="${OIDC_CA_DIR}/ca.crt" \
BP_E2E_SESSION_OUT="${TMP_DIR}/admin.session" \
python3 "${ISOLATE_LAUNCHER}" \
  PATH HOME BP_E2E_ORIGIN BP_E2E_CA_FILE BP_E2E_SESSION_OUT -- \
  python3 - <<'PY'
import http.cookiejar, json, os, ssl, urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

origin = os.environ["BP_E2E_ORIGIN"]
ca_file = os.environ["BP_E2E_CA_FILE"]
tls_ctx = ssl.create_default_context(cafile=ca_file)
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar),
    urllib.request.HTTPSHandler(context=tls_ctx),
    NoRedirect(),
)

start_req = urllib.request.Request(
    f"{origin}/v1/auth/oauth/start",
    data=json.dumps({"orgSlug": "acme", "provider": "oidc"}).encode("utf-8"),
    headers={"Content-Type": "application/json", "Accept": "application/json"},
    method="POST",
)
with opener.open(start_req, timeout=10) as resp:
    start_data = json.loads(resp.read().decode("utf-8"))

auth_url = start_data["authorizeUrl"]
sep = "&" if "?" in auth_url else "?"
try:
    with opener.open(f"{auth_url}{sep}persona=admin@acme.test", timeout=10) as resp:
        raise RuntimeError(f"expected redirect from local OIDC authorize, got {resp.status}")
except urllib.error.HTTPError as e:
    if e.code not in (302, 303, 307):
        raise RuntimeError(f"local OIDC authorize failed: HTTP {e.code}") from e
    cb_url = e.headers.get("Location")
    if not cb_url:
        raise RuntimeError("missing Location from local OIDC authorize") from e

try:
    with opener.open(cb_url, timeout=10) as resp:
        raise RuntimeError(f"expected redirect from oauth callback, got {resp.status}")
except urllib.error.HTTPError as e:
    if e.code not in (302, 303):
        raise RuntimeError(f"oauth callback failed: HTTP {e.code}") from e

session_tok = None
for c in jar:
    if c.name in ("bpe_session", "__Host-bpe_session"):
        session_tok = c.value
        break
if not session_tok:
    raise RuntimeError("missing bpe_session cookie after OIDC callback")

out_path = os.environ["BP_E2E_SESSION_OUT"]
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(session_tok + "\n")
PY
chmod 0600 "${TMP_DIR}/admin.session"
SESSION_TOK="$(<"${TMP_DIR}/admin.session")"

PW_ALLOW=(
  BP_RELAY_BIN
  PATH HOME TMPDIR XDG_CONFIG_HOME XDG_CACHE_HOME DISPLAY
  BP_BASE_URL BP_LOCAL_OIDC BP_IGNORE_HTTPS_ERRORS NODE_EXTRA_CA_CERTS
  BP_SESSION_COOKIE BP_SESSION_CACHE_FILE
)
if [[ "${NEED_API_TOKENS}" -eq 1 ]]; then
  PW_ALLOW+=(
    BP_ADMIN_TOKEN BP_ENGINEER_TOKEN BP_LIBRARIAN_TOKEN
    BP_PURCHASING_TOKEN BP_REVIEWER_TOKEN BP_TENANT_B_TOKEN
  )
fi
if [[ -n "${CUSTOM_CHROME_PATH}" ]]; then
  PW_ALLOW+=(CHROME_PATH)
fi

case "${PW_MODE}" in
  security)
    PW_ARGS=(
      tests/api-security.spec.mjs
      tests/security-pentest.spec.mjs
      tests/api-desktop-auth.spec.mjs
      tests/api-workspace.spec.mjs
      tests/api-governance.spec.mjs
      "$@"
    )
    ;;
  all)
    PW_ARGS=(
      tests/browser-e2e.spec.mjs
      tests/browser-rbac-matrix.spec.mjs
      tests/browser-remote.spec.mjs
      tests/browser-workflows.spec.mjs
      tests/browser-workspace.spec.mjs
      tests/api-functional.spec.mjs
      tests/api-security.spec.mjs
      tests/security-pentest.spec.mjs
      tests/api-desktop-auth.spec.mjs
      tests/api-workspace.spec.mjs
      tests/api-governance.spec.mjs
      "$@"
    )
    ;;
  custom)
    PW_ARGS=("$@")
    ;;
  *)
    PW_ARGS=(tests/browser-e2e.spec.mjs tests/browser-rbac-matrix.spec.mjs tests/browser-remote.spec.mjs tests/browser-workflows.spec.mjs)
    ;;
esac

cd "${E2E_DIR}"
PATH="${PATH}" \
HOME="${TMP_DIR}/pw-home" \
TMPDIR="${TMP_DIR}" \
XDG_CONFIG_HOME="${TMP_DIR}/pw-home/.config" \
XDG_CACHE_HOME="${TMP_DIR}/pw-home/.cache" \
DISPLAY="" \
BP_BASE_URL="${API_ORIGIN}" \
BP_LOCAL_OIDC=1 \
BP_IGNORE_HTTPS_ERRORS=1 \
NODE_EXTRA_CA_CERTS="${OIDC_CA_DIR}/ca.crt" \
BP_SESSION_COOKIE="${SESSION_TOK}" \
BP_SESSION_CACHE_FILE="${TMP_DIR}/session-cache.json" \
BP_ADMIN_TOKEN="${ADMIN_TOK}" \
BP_ENGINEER_TOKEN="${ENG_TOK}" \
BP_LIBRARIAN_TOKEN="${LIB_TOK}" \
BP_PURCHASING_TOKEN="${BUYER_TOK}" \
BP_REVIEWER_TOKEN="${REV_TOK}" \
BP_TENANT_B_TOKEN="${BETA_TOK}" \
CHROME_PATH="${CUSTOM_CHROME_PATH}" \
python3 "${ISOLATE_LAUNCHER}" --new-pgroup "${PW_ALLOW[@]}" -- npx playwright test "${PW_ARGS[@]}" &
PW_PID=$!
set +e
wait "${PW_PID}"
PW_RC=$?
set -e
exit "${PW_RC}"
