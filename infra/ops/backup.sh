#!/usr/bin/env bash
# Backplane Enterprise: encrypted off-host backup.
#
# Makes one archive holding
#   db.dump        pg_dump -Fc of the whole database (as the schema owner)
#   boat_ca.tar    the Boat device CA (cert + key) from the boat_ca volume
#   objects.tar    the MinIO object store volume (tenant artifacts), unless BACKUP_OBJECTS=0
#   env-meta.json  what the deployment ran with: variable NAMES, SHA-256
#                  fingerprints of secret values, image ids, git revision
#                  (the full .env only with BACKUP_INCLUDE_ENV=1, see README)
#   manifest.json  SHA-256 and size of each of the above
# encrypts it (age to public recipients, or openssl AES-256 with a passphrase
# file), writes it under BACKUP_DIR, uploads it with the AWS CLI (S3, or B2 /
# any S3-compatible store via BACKUP_S3_ENDPOINT) and prunes local copies.
#
# Nothing secret is printed: no `set -x`, credentials only via files/env.
# Configuration: environment, or the file named by BACKUP_CONFIG
# (default /etc/backplane/backup.env). See infra/ops/README.md.
#
# Exit: 0 ok, 1 failed (a partial archive is never left behind).

set -euo pipefail
umask 077

CONFIG="${BACKUP_CONFIG:-/etc/backplane/backup.env}"
if [[ -r "$CONFIG" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG"
fi

COMPOSE_FILE="${COMPOSE_FILE:-/opt/backplane/infra/docker/docker-compose.yml}"
ENV_FILE="${ENV_FILE:-$(dirname "$COMPOSE_FILE")/.env}"
COMPOSE_PROJECT="${COMPOSE_PROJECT:-}"
PG_SERVICE="${PG_SERVICE:-postgres}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/backplane}"
BACKUP_KEEP_DAYS="${BACKUP_KEEP_DAYS:-7}"
BACKUP_OBJECTS="${BACKUP_OBJECTS:-1}"
BACKUP_INCLUDE_ENV="${BACKUP_INCLUDE_ENV:-0}"
# Encryption: age recipients file (preferred) or an openssl passphrase file.
AGE_RECIPIENTS_FILE="${AGE_RECIPIENTS_FILE:-}"
BACKUP_PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"
# Upload: s3://bucket/prefix (empty: keep local only, and say so loudly).
BACKUP_S3_URI="${BACKUP_S3_URI:-}"
BACKUP_S3_ENDPOINT="${BACKUP_S3_ENDPOINT:-}"
BACKUP_S3_STORAGE_CLASS="${BACKUP_S3_STORAGE_CLASS:-}"

log() { printf '%s backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1"; }
need docker
need sha256sum
need tar
need flock
need jq

dc() {
  local args=(-f "$COMPOSE_FILE")
  [[ -n "$COMPOSE_PROJECT" ]] && args+=(-p "$COMPOSE_PROJECT")
  [[ -r "$ENV_FILE" ]] && args+=(--env-file "$ENV_FILE")
  # Compose parse errors can repeat values from the environment file.
  docker compose "${args[@]}" "$@" 2>/dev/null || { log "compose $1 failed (diagnostics suppressed)"; return 1; }
}

# --- encryption choice -------------------------------------------------------
if [[ -n "$AGE_RECIPIENTS_FILE" ]]; then
  need age
  [[ -s "$AGE_RECIPIENTS_FILE" ]] || die "AGE_RECIPIENTS_FILE is empty or unreadable"
  ENC_EXT="age"
  encrypt() { age --encrypt -R "$AGE_RECIPIENTS_FILE"; }
elif [[ -n "$BACKUP_PASSPHRASE_FILE" ]]; then
  need openssl
  [[ -s "$BACKUP_PASSPHRASE_FILE" ]] || die "BACKUP_PASSPHRASE_FILE is empty or unreadable"
  ENC_EXT="enc"
  encrypt() { openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha256 -pass "file:$BACKUP_PASSPHRASE_FILE"; }
else
  die "set AGE_RECIPIENTS_FILE (preferred) or BACKUP_PASSPHRASE_FILE: backups are never written unencrypted"
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
exec 9>"$BACKUP_DIR/.lock"
flock -n 9 || die "another backup is running"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
HOST="$(hostname -s 2>/dev/null || hostname)"
NAME="bp-backup-${HOST}-${STAMP}.tar.${ENC_EXT}"
WORK="$(mktemp -d "$BACKUP_DIR/.work.XXXXXX")"
OUT="$BACKUP_DIR/$NAME"
cleanup() {
  rm -rf "$WORK"
  rm -f "$BACKUP_DIR/.manifest.tmp"
  [[ -f "$OUT.partial" ]] && rm -f "$OUT.partial"
  return 0
}
trap cleanup EXIT

# The compose project's named volume (`<project>_boat_ca`), found by label.
volume_of() {
  local project
  project="$(dc config --format json 2>/dev/null | jq -r '.name // empty' 2>/dev/null || true)"
  [[ -n "$project" ]] || project="${COMPOSE_PROJECT:-$(basename "$(dirname "$COMPOSE_FILE")")}"
  docker volume ls -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.volume=$1" | head -n1
}

# --- database ------------------------------------------------------------------
log "dumping database"
# Runs inside the postgres container with its own superuser env: no password on our command line.
dc exec -T "$PG_SERVICE" sh -ec 'pg_dump --format=custom --compress=6 --no-password -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >"$WORK/db.dump"
[[ -s "$WORK/db.dump" ]] || die "database dump is empty"
dc exec -T "$PG_SERVICE" sh -ec 'psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SHOW server_version"' >"$WORK/pg_version" || true

# --- Boat CA -------------------------------------------------------------------
CA_VOL="$(volume_of boat_ca)"
if [[ -n "$CA_VOL" ]]; then
  log "archiving Boat CA ($CA_VOL)"
  docker run --rm --network none -v "$CA_VOL:/src:ro" alpine:3.21 tar -C /src -cf - . >"$WORK/boat_ca.tar"
else
  log "WARNING: no boat_ca volume found; Boat CA not in this backup"
fi

# --- object store --------------------------------------------------------------
if [[ "$BACKUP_OBJECTS" == "1" ]]; then
  OBJ_VOL="$(volume_of minio_data)"
  if [[ -n "$OBJ_VOL" ]]; then
    log "archiving object store ($OBJ_VOL)"
    # The store keeps serving meanwhile, and tar fails when a file vanishes under
    # it. MinIO's scratch folder is the usual cause and is not needed for a
    # restore; for the rest, try again rather than lose the database backup too.
    # This only catches reads that tar reports as failed: see README.md, Limits.
    for try in 1 2 3 4 5; do
      docker run --rm --network none -v "$OBJ_VOL:/src:ro" alpine:3.21 \
        tar -C /src --exclude ./.minio.sys/tmp -cf - . >"$WORK/objects.tar" && break
      ((try < 5)) || die "could not read the whole object store"
      log "could not read the whole object store (files may have changed meanwhile); trying again"
      sleep 2
    done
  else
    log "WARNING: no minio_data volume found; object store not in this backup"
  fi
fi

# --- environment metadata ------------------------------------------------------
log "recording environment metadata"
{
  printf '{\n  "createdAt": "%s",\n  "host": "%s",\n' "$STAMP" "$HOST"
  rev="$(git -C "$(dirname "$COMPOSE_FILE")" rev-parse HEAD 2>/dev/null || echo unknown)"
  printf '  "gitRevision": "%s",\n' "$rev"
  printf '  "postgres": "%s",\n' "$(tr -d '\n"' <"$WORK/pg_version" 2>/dev/null || echo unknown)"
  printf '  "images": %s,\n' "$(dc images --format json 2>/dev/null | jq -sc '[.[] | (if type == "array" then .[] else . end) | {container: (.ContainerName // ""), repository: (.Repository // ""), tag: (.Tag // ""), id: (.ID // "")}]' 2>/dev/null || echo '[]')"
  printf '  "env": {'
  first=1
  if [[ -r "$ENV_FILE" ]]; then
    while IFS= read -r line; do
      [[ "$line" =~ ^[[:space:]]*# || ! "$line" =~ = ]] && continue
      key="${line%%=*}"; key="${key// /}"
      [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
      val="${line#*=}"
      fp="$(printf '%s' "$val" | sha256sum | cut -c1-16)"
      [[ $first -eq 1 ]] || printf ','
      first=0
      printf '\n    "%s": "sha256:%s"' "$key" "$fp"
    done <"$ENV_FILE"
  fi
  printf '\n  }\n}\n'
} >"$WORK/env-meta.json"
if [[ "$BACKUP_INCLUDE_ENV" == "1" && -r "$ENV_FILE" ]]; then
  cp "$ENV_FILE" "$WORK/env.full"
fi

# --- manifest, encrypt, write ----------------------------------------------------
(
  cd "$WORK"
  rm -f pg_version
  printf '{"version":1,"createdAt":"%s","files":[' "$STAMP"
  first=1
  for f in *; do
    [[ -f "$f" ]] || continue
    [[ $first -eq 1 ]] || printf ','
    first=0
    printf '{"name":"%s","bytes":%s,"sha256":"%s"}' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
  done
  printf ']}\n'
) >"$BACKUP_DIR/.manifest.tmp"
mv "$BACKUP_DIR/.manifest.tmp" "$WORK/manifest.json"

log "encrypting ($ENC_EXT)"
tar -C "$WORK" -cf - . | encrypt >"$OUT.partial"
[[ -s "$OUT.partial" ]] || die "encrypted archive is empty"
mv "$OUT.partial" "$OUT"
sha256sum "$OUT" | sed "s#  .*/#  #" >"$OUT.sha256"
log "wrote $OUT ($(stat -c %s "$OUT") bytes)"

# --- upload --------------------------------------------------------------------
if [[ -n "$BACKUP_S3_URI" ]]; then
  need aws
  args=()
  [[ -n "$BACKUP_S3_ENDPOINT" ]] && args+=(--endpoint-url "$BACKUP_S3_ENDPOINT")
  [[ -n "$BACKUP_S3_STORAGE_CLASS" ]] && args+=(--storage-class "$BACKUP_S3_STORAGE_CLASS")
  log "uploading to ${BACKUP_S3_URI%/}/"
  aws "${args[@]}" s3 cp --only-show-errors "$OUT" "${BACKUP_S3_URI%/}/$NAME"
  aws "${args[@]}" s3 cp --only-show-errors "$OUT.sha256" "${BACKUP_S3_URI%/}/$NAME.sha256"
  touch "$BACKUP_DIR/.last-upload-ok"
else
  log "WARNING: BACKUP_S3_URI is not set: this backup is on this host only (not off-host)"
fi

# --- prune local copies ------------------------------------------------------------
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'bp-backup-*' -mtime +"$BACKUP_KEEP_DAYS" -print -delete | sed 's/^/pruned /' >&2 || true
touch "$BACKUP_DIR/.last-backup-ok"
log "done: $NAME"
