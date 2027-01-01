#!/usr/bin/env bash
# Deploy a committed staging release. See docs/STAGING.md.
set -euo pipefail
REF="${1:-main}"
mode="${2:-deploy}"
[[ "$mode" == deploy || "$mode" == prepare ]] || exit 2
HOST="${STAGING_HOST:?set STAGING_HOST}"
KEY="${STAGING_SSH_KEY:?set STAGING_SSH_KEY}"
USER_NAME="${STAGING_SSH_USER:?set STAGING_SSH_USER}"
[[ "$HOST" =~ ^staging[.][a-z0-9.-]+$ && "$USER_NAME" =~ ^[a-z_][a-z0-9_-]*$ &&
   "${STAGING_INSTANCE_ID:?}" =~ ^i-[0-9a-f]{17}$ ]] || exit 1
DIR=/opt/backplane-enterprise-staging
ENVF=/etc/backplane-enterprise-staging.env
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"

SHA="$(git -C "$REPO" rev-parse --verify --end-of-options "${REF}^{commit}")"
SSH=(ssh -F /dev/null -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes "$USER_NAME@$HOST")
actual="$("${SSH[@]}" 'bash -se' <<'VERIFY'
base=http://169.254.169.254/latest
token=$(curl -fsS --max-time 3 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 30" "$base/api/token")
curl -fsS --max-time 3 -H "X-aws-ec2-metadata-token: $token" "$base/meta-data/instance-id"
VERIFY
)"
[[ "$actual" == "$STAGING_INSTANCE_ID" ]] || { echo "Unexpected staging target" >&2; exit 1; }

SRC="$(mktemp -d)"; trap 'rm -rf "$SRC"' EXIT
git -C "$REPO" archive "$SHA" | tar -x -C "$SRC"
docker build -q -f "$SRC/infra/docker/Dockerfile.backend" --label "org.opencontainers.image.revision=$SHA" --build-arg BIN=bp-ent-api -t "backplane-enterprise-app:$SHA" "$SRC"
docker build -q -f "$SRC/infra/docker/Dockerfile.mc" -t "backplane-enterprise-mc:$SHA" "$SRC/infra/docker"

echo "==> sending the images"
docker save "backplane-enterprise-app:$SHA" "backplane-enterprise-mc:$SHA" | gzip | "${SSH[@]}" 'gunzip | sudo docker load'

if [[ "$mode" == prepare ]]; then
  echo "Staged images for $SHA without changing the running release"
  exit 0
fi
echo "==> files"
{
  printf 'bundle='
  tar -C "$SRC/infra/staging" -c docker-compose.yml Caddyfile -C "$SRC/infra/docker" init-roles.sh | base64 -w 0
  printf '\n'
  cat <<'REMOTE'
set -euo pipefail
umask 077
exec 9>/run/lock/bp-fast-deploy
flock -n 9
install -d -m 700 "$DIR" "$DIR/backups"
printf '%s' "$bundle" | base64 -d | tar -x -C "$DIR" --no-same-owner
chmod 755 "$DIR/init-roles.sh"
if [[ ! -f "$ENVF" ]]; then
  random_hex() { openssl rand -hex "$1"; }
  cat > "$ENVF" <<ENV
POSTGRES_DB=backplane_enterprise_staging
POSTGRES_ADMIN_USER=bp_admin
POSTGRES_ADMIN_PASSWORD=$(random_hex 24)
BP_APP_DB_USER=bp_app
BP_APP_DB_PASSWORD=$(random_hex 24)
BP_KEK=staging-v1:$(openssl rand -base64 32)
MINIO_ROOT_USER=bpminio_staging_root
MINIO_ROOT_PASSWORD=$(random_hex 24)
S3_BUCKET=bp-ent-staging-artifacts
S3_ACCESS_KEY=bpstg$(random_hex 8)
S3_SECRET_KEY=$(random_hex 24)
STAGING_HOST=$STAGING_HOST
BP_VM_PROVISIONER=
BP_BOT_HOME_PROVISIONER=
RUST_LOG=info
ENV
  chmod 600 "$ENVF"
  echo "    made $ENVF"
fi
grep -Fxq "STAGING_HOST=$STAGING_HOST" "$ENVF" || { echo "Set matching STAGING_HOST in staging env" >&2; exit 1; }
cd "$DIR"
compose() { APP_TAG="$1" docker compose --env-file "$ENVF" "${@:2}"; }
PREV="$(cat release 2>/dev/null || true)"
if [[ -n "$PREV" ]]; then
  compose "$PREV" ps --status running --services | grep -qx postgres
  STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  compose "$PREV" exec -T postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "backups/$STAMP-$PREV.dump"
  ls -1t backups/*.dump | tail -n +6 | xargs -r rm -f
  echo "    database backed up (backups/$STAMP-$PREV.dump, last 5 kept)"
fi
compose "$SHA" up -d --remove-orphans --quiet-pull

for _ in $(seq 1 60); do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' backplane-enterprise-staging-app-1 2>/dev/null)" == healthy ]] && break
  sleep 3
done
[[ "$(docker inspect -f '{{.State.Health.Status}}' backplane-enterprise-staging-app-1)" == healthy ]]
echo "$SHA" > release
printf '%s %s %s\n' "$(date -u +%FT%TZ)" "$SHA" "$STAGING_HOST" >> releases.log
compose "$SHA" ps --format 'table {{.Service}}\t{{.Image}}\t{{.Status}}'
# Keep this release and the one before it.
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^backplane-enterprise-(app|mc):' \
  | grep -v -e ":$SHA\$" -e ":${PREV:-none}\$" | xargs -r docker rmi >/dev/null 2>&1 || true
REMOTE
} | "${SSH[@]}" "sudo env DIR=$DIR ENVF=$ENVF SHA=$SHA STAGING_HOST=$HOST bash -s"

echo "==> checks"
# On a first deploy the web server still has to get its certificate.
for _ in $(seq 1 30); do
  curl -fsS -o /dev/null --max-time 10 "https://$HOST/readyz" 2>/dev/null && break
  sleep 4
done
for p in /healthz /readyz /v1/relay/health; do
  curl -fsS -o /dev/null --max-time 15 "https://$HOST$p"
done
curl -fsS --max-time 15 "https://$HOST/readyz" >/dev/null
echo "==> staging $SHA ready"
