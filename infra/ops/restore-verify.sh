#!/usr/bin/env bash
# Backplane Enterprise: prove a backup restores. Never touches the live stack.
#
#   restore-verify.sh <backup file | s3://bucket/key> [--keep]
#
# 1. fetches the archive (aws s3 cp for s3:// URIs) and checks its .sha256
#    sidecar when there is one;
# 2. decrypts it (AGE_IDENTITY_FILE, or BACKUP_PASSPHRASE_FILE for .enc);
# 3. checks every file against manifest.json;
# 4. restores db.dump into a throwaway postgres:16 container with no network
#    and checks the schema: migrations applied, RLS forced on every tenant
#    table, row counts of tenants/users/audit_log;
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

SRC="${1:-}"
KEEP=0
[[ "${2:-}" == "--keep" ]] && KEEP=1
[[ -n "$SRC" ]] || { echo "usage: $0 <backup file | s3://bucket/key> [--keep]" >&2; exit 2; }

FAILS=0
ok() { printf '  ok    %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
die() { printf 'restore-verify: ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1"; }
need docker
need tar
need sha256sum
need openssl
need jq

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/bp-restore.XXXXXX")"
PG_NAME="bp-restore-verify-$$"
cleanup() {
  if [[ $KEEP -eq 1 ]]; then
    echo "kept: $SCRATCH and container $PG_NAME" >&2
    return 0
  fi
  docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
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
  if (cd "$SCRATCH" && sha256sum --quiet -c "$(basename "$ARCHIVE").sha256" >/dev/null 2>&1); then
    ok "archive checksum"
  else
    bad "archive checksum does not match its .sha256"
  fi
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
[[ -f "$X/manifest.json" ]] || die "no manifest.json in archive"
while IFS=$'\t' read -r name sum; do
  if [[ ! -f "$X/$name" ]]; then
    bad "manifest lists $name but it is missing"
  elif [[ "$(sha256sum "$X/$name" | cut -d' ' -f1)" == "$sum" ]]; then
    ok "manifest $name"
  else
    bad "manifest $name checksum mismatch"
  fi
done < <(jq -r '.files[] | [.name, .sha256] | @tsv' "$X/manifest.json")
printf '  info  created %s\n' "$(jq -r .createdAt "$X/manifest.json")"

# --- database --------------------------------------------------------------------------
if [[ -s "$X/db.dump" ]]; then
  PW="$(openssl rand -hex 16)"
  docker run -d --name "$PG_NAME" --network none -e POSTGRES_PASSWORD="$PW" -e POSTGRES_DB=restore "$PG_IMAGE" >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$PG_NAME" pg_isready -U postgres -d restore >/dev/null 2>&1 && break
    sleep 1
  done
  psql_r() { docker exec -i "$PG_NAME" psql -v ON_ERROR_STOP=1 -At -U postgres -d restore "$@"; }
  # The app role the dump grants to; never given a password here.
  psql_r -c "CREATE ROLE bp_app NOLOGIN NOSUPERUSER NOBYPASSRLS" >/dev/null
  if docker exec -i "$PG_NAME" pg_restore --exit-on-error --no-owner -U postgres -d restore <"$X/db.dump" 2>"$SCRATCH/restore.err"; then
    ok "pg_restore"
  else
    bad "pg_restore failed: $(head -c 400 "$SCRATCH/restore.err")"
  fi
  migs="$(psql_r -c "SELECT count(*) || ' (latest ' || max(version) || ')' FROM _sqlx_migrations WHERE success" 2>/dev/null || echo '')"
  [[ -n "$migs" ]] && ok "migrations applied: $migs" || bad "no _sqlx_migrations table"
  leaky="$(psql_r -c "SELECT string_agg(c.relname, ',') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> '_sqlx_migrations' AND NOT (c.relrowsecurity AND c.relforcerowsecurity)" 2>/dev/null || echo '?')"
  [[ -z "$leaky" ]] && ok "row-level security forced on every table" || bad "tables without forced RLS: $leaky"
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
  jq -e '.env.BP_KEK' "$X/env-meta.json" >/dev/null 2>&1 && printf '  info  BP_KEK fingerprint %s: restore needs that same key\n' "$(jq -r .env.BP_KEK "$X/env-meta.json")"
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
