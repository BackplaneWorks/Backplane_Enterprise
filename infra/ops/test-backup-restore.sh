#!/usr/bin/env bash
# Offline encrypted round trip. Needs PostgreSQL binaries on PATH (including
# initdb and btree_gist), age, jq and openssl. Run as an unprivileged user.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
# Never inherit a deployment configuration or contact a Docker daemon.
if [[ ${1:-} != --isolated ]]; then
  exec env -i PATH="$PATH" LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" HOME=/nonexistent \
    bash infra/ops/test-backup-restore.sh --isolated
fi
fixture="$(mktemp -d /tmp/bp-drill.XXXXXXXX)"
export BACKUP_S3_URI="" BACKUP_S3_ENDPOINT="" BACKUP_PASSPHRASE_FILE="" BACKUP_INCLUDE_ENV=0 BACKUP_OBJECTS=1
export fixture TMPDIR="$fixture" BACKUP_CONFIG=/dev/null BACKUP_DIR="$fixture/out" \
  ENV_FILE="$fixture/.env" COMPOSE_FILE="$fixture/compose.yml" PGUSER=postgres
cleanup() {
  for db in src dst; do
    if [[ -f "$fixture/$db/postmaster.pid" ]]; then
      pg_ctl -D "$fixture/$db" -m immediate -w stop >/dev/null || return 1
    fi
  done
  rm -rf "$fixture"
}
trap cleanup EXIT
start_cluster() {
  local dir="$fixture/$1"
  initdb --no-sync --auth-local=trust --auth-host=reject -U postgres -D "$dir" >/dev/null
  pg_ctl -D "$dir" -l "$dir/log" -o "-c listen_addresses='' -k $dir" -w start >/dev/null
}
# Replace only Docker transport. Both clusters use private Unix sockets.
docker() {
  case "$1" in
    compose)
      case "$*" in
        *pg_dump*) PGHOST="$fixture/src" pg_dump -Fc postgres ;;
        *server_version*) PGHOST="$fixture/src" psql -At -c 'SHOW server_version' ;;
        *config*) echo '{"name":"fixture"}' ;;
        *images*) echo '[]' ;;
        *) return 1 ;;
      esac ;;
    volume) local label="${!#}"; echo "${label##*=}" ;;
    run)
      case "$*" in
        *boat_ca:/src:ro*) tar -C "$fixture/ca" -cf - . ;;
        *minio_data:/src:ro*) tar -C "$fixture/objects" -cf - . ;;
        *'--network none'*)
          start_cluster dst
          PGHOST="$fixture/dst" createdb restore ;;
        *) return 1 ;;
      esac ;;
    exec)
      shift
      if [[ $1 == -i ]]; then shift; fi
      shift
      if [[ $1 == pg_isready ]]; then
        PGHOST="$fixture/dst" pg_isready -d restore
      else
        PGHOST="$fixture/dst" "$@"
      fi ;;
    rm) pg_ctl -D "$fixture/dst" -m fast -w stop && rm -rf "$fixture/dst" ;;
    *) return 1 ;;
  esac
}
export -f docker start_cluster
start_cluster src
export PGHOST="$fixture/src"
psql -Xq -v ON_ERROR_STOP=1 -c 'CREATE TABLE _sqlx_migrations(version bigint PRIMARY KEY, success boolean)'
while IFS= read -r sql; do
  version="${sql##*/}"
  psql -Xq -v ON_ERROR_STOP=1 -1 -f "$sql" -c "INSERT INTO _sqlx_migrations VALUES (${version%%_*}, true)" >/dev/null
done < <(printf '%s\n' crates/*/migrations/*.sql | sort -t / -k4)
psql -Xq -v ON_ERROR_STOP=1 -c "INSERT INTO tenants(id,name,slug) VALUES (gen_random_uuid(),'Drill','drill')"
mkdir "$fixture/ca" "$fixture/objects"
echo fixture >"$fixture/objects/example"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj /CN=fixture \
  -keyout "$fixture/ca/ca.key" -out "$fixture/ca/ca.crt" 2>/dev/null
printf 'BP_KEK=%s\n' "$(openssl rand -hex 32)" >"$ENV_FILE"
export AGE_IDENTITY_FILE="$fixture/key" AGE_RECIPIENTS_FILE="$fixture/recipients"
age-keygen -o "$AGE_IDENTITY_FILE" 2>/dev/null
age-keygen -y "$AGE_IDENTITY_FILE" >"$AGE_RECIPIENTS_FILE"
infra/ops/backup.sh
archive=("$BACKUP_DIR"/*.tar.age)
infra/ops/restore-verify.sh "${archive[0]}"
[[ ! -d "$fixture/dst" ]]
# The same archive without Docker, and nothing left running or on disk.
RESTORE_PG_BIN="$(dirname "$(command -v initdb)")" infra/ops/restore-verify.sh "${archive[0]}"
[[ -z "$(find "$fixture" -maxdepth 1 -name 'bp-restore.*')" ]]
expect_failure() {
  if infra/ops/restore-verify.sh "$1" >"$fixture/report" 2>&1 || ! grep -qF "$2" "$fixture/report"; then
    echo "expected rejection: $2" >&2
    exit 1
  fi
  echo "rejected: $2"
}
echo invalid >"${archive[0]}.sha256"
expect_failure "${archive[0]}" 'archive checksum mismatch'
mkdir "$fixture/x"
age -d -i "$AGE_IDENTITY_FILE" "${archive[0]}" | tar -C "$fixture/x" -xf -
[[ ! -e "$fixture/x/env.full" ]]
repack() { tar -C "$fixture/x" -cf - . | age -R "$AGE_RECIPIENTS_FILE" >"$fixture/bad.age"; }
echo altered >>"$fixture/x/db.dump"
repack
expect_failure "$fixture/bad.age" 'manifest mismatch for db.dump'
echo '{}' >"$fixture/x/manifest.json"
repack
expect_failure "$fixture/bad.age" 'invalid manifest'
unset AGE_RECIPIENTS_FILE
if infra/ops/backup.sh >"$fixture/report" 2>&1; then exit 1; fi
grep -q 'never written unencrypted' "$fixture/report"
echo 'rejected: missing encryption configuration'
export BACKUP_PASSPHRASE_FILE="$fixture/passphrase"
openssl rand -base64 48 >"$BACKUP_PASSPHRASE_FILE"
infra/ops/backup.sh
archive=("$BACKUP_DIR"/*.tar.enc)
infra/ops/restore-verify.sh "${archive[0]}"
[[ ! -d "$fixture/dst" ]]
