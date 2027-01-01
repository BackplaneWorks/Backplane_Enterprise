#!/usr/bin/env bash
# Backplane Enterprise: prove a backup restores. Never touches the live stack.
#
#   restore-verify.sh <backup file | s3://bucket/key> [--keep]
#
# 1. fetches the archive (aws s3 cp for s3:// URIs) and checks its .sha256
#    sidecar when there is one;
# 2. decrypts it (AGE_IDENTITY_FILE, or BACKUP_PASSPHRASE_FILE for .enc);
# 3. checks every file against manifest.json;
# 4. restores db.dump into a throwaway PostgreSQL with no network (a
#    postgres:16 container, or with RESTORE_PG_BIN=<dir of PostgreSQL 16
#    binaries> a private cluster on a Unix socket, no Docker needed) and
#    checks it: migrations applied, RLS forced on every tenant table, the
#    scheduler's grants back, row counts of tenants/users/audit_log;
# 5. checks the Boat CA: the certificate parses, is not expired, and the key
#    is its key;
# 6. lists objects.tar, if present.
# Prints a report; exit 0 only when everything passed. --keep leaves the
# scratch directory and container for inspection.

set -euo pipefail
umask 077

CONFIG="${BACKUP_CONFIG:-/etc/backplane/backup.env}"
if [[ -r "$CONFIG" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG"
fi
AGE_IDENTITY_FILE="${AGE_IDENTITY_FILE:-}"
BACKUP_PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"
BACKUP_S3_ENDPOINT="${BACKUP_S3_ENDPOINT:-}"
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
RESTORE_PG_BIN="${RESTORE_PG_BIN:-}"

SRC="${1:-}"
KEEP=0
[[ "${2:-}" == "--keep" ]] && KEEP=1
[[ -n "$SRC" ]] || { echo "usage: $0 <backup file | s3://bucket/key> [--keep]" >&2; exit 2; }

FAILS=0
ok() { printf '  ok    %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
die() { printf 'restore-verify: ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1"; }
if [[ -n "$RESTORE_PG_BIN" ]]; then
  for c in initdb pg_ctl pg_isready psql createdb pg_restore; do
    [[ -x "$RESTORE_PG_BIN/$c" ]] || die "RESTORE_PG_BIN has no $c"
  done
else
  need docker
fi
need tar
need sha256sum
need openssl
need jq

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/bp-restore.XXXXXX")"
PG_NAME="bp-restore-verify-${SCRATCH##*.}"
PG_STARTED=0
cleanup() {
  if [[ $KEEP -eq 1 ]]; then
    if [[ -n "$RESTORE_PG_BIN" ]]; then
      echo "kept: $SCRATCH (PostgreSQL socket in it; stop with pg_ctl -D $SCRATCH/pg stop)" >&2
    else
      echo "kept: $SCRATCH and container $PG_NAME" >&2
    fi
    return 0
  fi
  if (( PG_STARTED )) && [[ -n "$RESTORE_PG_BIN" ]]; then
    "$RESTORE_PG_BIN/pg_ctl" -D "$SCRATCH/pg" -m immediate -w stop >/dev/null 2>&1 || echo "WARNING: failed to stop the PostgreSQL in $SCRATCH" >&2
  elif (( PG_STARTED )); then
    docker rm -fv "$PG_NAME" >/dev/null 2>&1 || echo "WARNING: failed to remove $PG_NAME" >&2
  fi
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

echo "restore-verify: $SRC"

# --- fetch ---------------------------------------------------------------------------
ARCHIVE="$SCRATCH/$(basename "$SRC")"
if [[ "$SRC" == s3://* ]]; then
  need aws
  args=()
  [[ -n "$BACKUP_S3_ENDPOINT" ]] && args+=(--endpoint-url "$BACKUP_S3_ENDPOINT")
  aws "${args[@]}" s3 cp --only-show-errors "$SRC" "$ARCHIVE"
  aws "${args[@]}" s3 cp --only-show-errors "$SRC.sha256" "$ARCHIVE.sha256" 2>/dev/null || true
else
  [[ -r "$SRC" ]] || die "cannot read $SRC"
  cp "$SRC" "$ARCHIVE"
  [[ -r "$SRC.sha256" ]] && cp "$SRC.sha256" "$ARCHIVE.sha256"
fi
if [[ -f "$ARCHIVE.sha256" ]]; then
  expected="$(cut -d' ' -f1 <"$ARCHIVE.sha256")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ && "$expected" == "$(sha256sum <"$ARCHIVE" | cut -d' ' -f1)" ]] ||
    die "archive checksum mismatch"
  ok "archive checksum"
else
  printf '  note  no .sha256 sidecar; relying on the manifest\n'
fi

# --- decrypt ---------------------------------------------------------------------------
mkdir "$SCRATCH/x"
case "$ARCHIVE" in
  *.age)
    need age
    [[ -r "$AGE_IDENTITY_FILE" ]] || die "set AGE_IDENTITY_FILE to the age private key"
    age --decrypt -i "$AGE_IDENTITY_FILE" "$ARCHIVE" | tar -C "$SCRATCH/x" -xf - || die "decryption failed"
    ;;
  *.enc)
    [[ -r "$BACKUP_PASSPHRASE_FILE" ]] || die "set BACKUP_PASSPHRASE_FILE"
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -pass "file:$BACKUP_PASSPHRASE_FILE" -in "$ARCHIVE" | tar -C "$SCRATCH/x" -xf - || die "decryption failed (wrong passphrase?)"
    ;;
  *) die "unknown archive type (expected .tar.age or .tar.enc)" ;;
esac
ok "decrypted"
X="$SCRATCH/x"

# --- manifest ----------------------------------------------------------------------------
[[ -f "$X/manifest.json" && ! -L "$X/manifest.json" ]] || die "no regular manifest.json"
# Validate before starting Postgres. Process substitution would lose jq failures.
jq -ers '
  if length != 1 then error("expected one manifest") else .[0] end |
  select(.version == 1 and (.files | type == "array")) |
  (.files | map(.name)) as $names |
  select(($names | unique | length) == ($names | length) and
         ($names | contains(["db.dump", "env-meta.json"])) and
         ($names - ["db.dump", "env-meta.json", "env.full", "boat_ca.tar", "objects.tar"] == [])) |
  .files[] | [.name, .bytes, .sha256] | @tsv
' "$X/manifest.json" >"$SCRATCH/list" 2>/dev/null || die "invalid manifest"
while IFS=$'\t' read -r name bytes sum; do
  [[ -f "$X/$name" && ! -L "$X/$name" &&
     "$(stat -c %s "$X/$name")" == "$bytes" &&
     "$(sha256sum <"$X/$name" | cut -d' ' -f1)" == "$sum" ]] ||
    die "manifest mismatch for $name"
  ok "manifest $name"
done <"$SCRATCH/list"
[[ "$(find "$X" -mindepth 1 -maxdepth 1 -printf . | wc -c)" -eq $(($(wc -l <"$SCRATCH/list") + 1)) ]] ||
  die "unlisted archive content"

# --- database --------------------------------------------------------------------------
if [[ -s "$X/db.dump" ]]; then
  if [[ -n "$RESTORE_PG_BIN" ]]; then
    # The scratch directory is mode 0700, so only this user reaches the socket.
    "$RESTORE_PG_BIN/initdb" --no-sync --auth-local=trust --auth-host=reject -U postgres -D "$SCRATCH/pg" >/dev/null 2>&1 || die "initdb failed"
    PG_STARTED=1
    "$RESTORE_PG_BIN/pg_ctl" -D "$SCRATCH/pg" -l "$SCRATCH/pg.log" -o "-c listen_addresses='' -k $SCRATCH" -w start >/dev/null || die "isolated PostgreSQL did not start"
    pg_r() { local c="$1"; shift; env -u PGHOSTADDR -u PGSERVICE -u PGPORT -u PGOPTIONS PGHOST="$SCRATCH" "$RESTORE_PG_BIN/$c" "$@"; }
    pg_r createdb -U postgres restore
  else
    POSTGRES_PASSWORD="$(openssl rand -hex 16)"
    POSTGRES_PASSWORD="$POSTGRES_PASSWORD" docker run -d --name "$PG_NAME" --network none --log-driver none -e POSTGRES_PASSWORD -e POSTGRES_DB=restore "$PG_IMAGE" >/dev/null
    PG_STARTED=1
    unset POSTGRES_PASSWORD
    pg_r() { docker exec -i "$PG_NAME" "$@"; }
  fi
  ready=0
  for _ in $(seq 1 60); do
    if pg_r pg_isready $([[ -n "$RESTORE_PG_BIN" ]] || echo "-h 127.0.0.1") -U postgres -d restore >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  (( ready )) || die "isolated PostgreSQL startup timed out"
  psql_r() { pg_r psql -X -v ON_ERROR_STOP=1 -At -U postgres -d restore "$@"; }
  # pg_dump omits cluster roles. Migration 0207 also grants to bp_scheduler.
  psql_r -c "CREATE ROLE bp_app NOLOGIN NOSUPERUSER NOBYPASSRLS; CREATE ROLE bp_scheduler NOLOGIN NOSUPERUSER NOBYPASSRLS" >/dev/null
  if pg_r pg_restore --exit-on-error --no-owner -U postgres -d restore <"$X/db.dump" 2>/dev/null; then
    ok "pg_restore"
  else
    die "pg_restore failed (SQL diagnostics suppressed)"
  fi
  migs="$(psql_r -c "SELECT count(*) || ' (latest ' || max(version) || ')' FROM _sqlx_migrations WHERE success" 2>/dev/null || echo '')"
  [[ -n "$migs" ]] && ok "migrations applied: $migs" || bad "no _sqlx_migrations table"
  leaky="$(psql_r -c "SELECT string_agg(c.relname, ',') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> '_sqlx_migrations' AND NOT (c.relrowsecurity AND c.relforcerowsecurity)" 2>/dev/null || echo '?')"
  [[ -z "$leaky" ]] && ok "row-level security forced on every table" || bad "tables without forced RLS: $leaky"
  # Dumps carry grants but not roles: a restore onto a server without
  # bp_scheduler loses them, and the scheduler cannot place machines.
  if [[ "$(psql_r -c "SELECT to_regclass('public.microvm_hosts') IS NOT NULL")" == t ]]; then
    grants="$(psql_r -c "SELECT has_schema_privilege('bp_scheduler', 'public', 'USAGE') AND NOT has_schema_privilege('bp_scheduler', 'public', 'CREATE') AND bool_and(has_table_privilege('bp_scheduler', 'public.microvm_hosts', p)) AND NOT bool_or(has_table_privilege('bp_app', 'public.microvm_hosts', p)) FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE']) p" 2>/dev/null || echo '')"
    [[ "$grants" == t ]] && ok "scheduler grants restored, none for the app role" || bad "scheduler grants are wrong"
  fi
  # Superuser reads past RLS: counts across all tenants.
  for t in tenants users audit_log; do
    n="$(psql_r -c "SELECT count(*) FROM $t" 2>/dev/null || echo '')"
    [[ -n "$n" ]] && printf '  info  %-10s %s rows\n' "$t" "$n" || bad "cannot read $t"
  done
  n="$(psql_r -c "SELECT count(*) FROM tenants" 2>/dev/null || echo 0)"
  [[ "$n" -gt 0 ]] 2>/dev/null && ok "has tenants" || bad "no tenants restored"
else
  bad "db.dump missing or empty"
fi

# --- Boat CA ---------------------------------------------------------------------------
if [[ -f "$X/boat_ca.tar" ]]; then
  mkdir "$SCRATCH/ca"
  tar -C "$SCRATCH/ca" -xf "$X/boat_ca.tar"
  CRT="$SCRATCH/ca/ca.crt"; KEY="$SCRATCH/ca/ca.key"
  if [[ -f "$CRT" && -f "$KEY" ]]; then
    if openssl x509 -in "$CRT" -noout 2>/dev/null; then ok "CA certificate parses"; else bad "CA certificate unreadable"; fi
    if openssl x509 -in "$CRT" -noout -checkend 2592000 >/dev/null 2>&1; then ok "CA valid for 30+ days"; else bad "CA expires within 30 days (or has)"; fi
    if [[ "$(openssl x509 -in "$CRT" -noout -pubkey 2>/dev/null | sha256sum)" == "$(openssl pkey -in "$KEY" -pubout 2>/dev/null | sha256sum)" ]]; then
      ok "CA key matches certificate"
    else
      bad "CA key does not match the certificate"
    fi
  else
    bad "boat_ca.tar lacks ca.crt/ca.key"
  fi
else
  printf '  note  no Boat CA in this backup\n'
fi

# --- objects / env ----------------------------------------------------------------------
if [[ -f "$X/objects.tar" ]]; then
  if n="$(tar -tf "$X/objects.tar" | wc -l)"; then ok "object store archive lists ($n entries)"; else bad "object store archive unreadable"; fi
fi
if [[ -f "$X/env-meta.json" ]] && jq -e .env "$X/env-meta.json" >/dev/null 2>&1; then
  ok "env metadata ($(jq -r '.env | keys | length' "$X/env-meta.json") variables, revision $(jq -r .gitRevision "$X/env-meta.json"))"
  jq -e '.env.BP_KEK' "$X/env-meta.json" >/dev/null 2>&1 && echo "  info  restore needs the original BP_KEK"
else
  bad "env-meta.json missing or invalid"
fi

echo
if [[ $FAILS -eq 0 ]]; then
  echo "restore-verify: PASS"
else
  echo "restore-verify: FAIL ($FAILS checks)"
  exit 1
fi
