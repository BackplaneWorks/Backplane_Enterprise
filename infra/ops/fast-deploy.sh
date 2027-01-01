#!/usr/bin/env bash
# Usage and prerequisites in fast-deploy.md
set -euo pipefail
umask 077
# shellcheck source=infra/ops/operator-env.sh
source "$(dirname "${BASH_SOURCE[0]}")/operator-env.sh"
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cloud() { aws --region "$BPE_AWS_REGION" "$@" --output text; }
[[ $(cloud sts get-caller-identity --query Account) == "$BPE_AWS_ACCOUNT" ]]
prod=$BPE_PROD_INSTANCE
[[ $(cloud ec2 describe-instances --instance-ids "$prod" --query 'Reservations[0].Instances[0].[PublicIpAddress,State.Name,Tags[?Key==`Name`].Value|[0],MetadataOptions.HttpTokens,BlockDeviceMappings[0].Ebs.VolumeId]') == "$BPE_PROD_IP"$'\trunning\t'"$BPE_PROD_NAME"$'\trequired\t'"$BPE_PROD_VOLUME" ]]
base=$BPE_BUILD_DIR
[[ ! -L $base && $(stat -c %u:%a "$base") == "$UID:700" ]]
builder() { ssh -F "$base/enterprise-builder/config" build "$@"; }
live() { ssh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes -i "$BPE_PROD_SSH_KEY" "ubuntu@$BPE_PROD_IP" "$@"; }
# Private VPC transfer. The operator sends only the temporary public key
# to EC2 Instance Connect. The private key stays in production tmpfs.
private_transfer() (
  set -euo pipefail
  tmp=
  state=$base/enterprise-builder
  id=$(cat "$state/id")
  sg=$(cat "$state/sg")
  name=$(cat "$state/name")
  [[ $name =~ ^bpe-build-[0-9]+$ && $id =~ ^i-[a-f0-9]{17}$ && $sg =~ ^sg-[a-f0-9]{17}$ ]]
  read -r az ip public tag group < <(cloud ec2 describe-instances --instance-ids "$id" --query 'Reservations[0].Instances[0].[Placement.AvailabilityZone,PrivateIpAddress,PublicIpAddress,Tags[?Key==`Name`].Value|[0],SecurityGroups[0].GroupId]')
  [[ $name == "$tag" && $sg == "$group" && $az == "${BPE_BUILDER_AZ:?}" && $ip =~ ^(10|172|192)\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
  read -r host kind pin < "$state/known_hosts"
  [[ $host == "$public" && $kind == ssh-ed25519 && $pin =~ ^[a-zA-Z0-9+/]+$ ]]
  [[ $(cloud ec2 describe-instances --instance-ids "$prod" --query 'Reservations[0].Instances[0].PrivateIpAddress') == "$BPE_PROD_PRIVATE_IP" ]]
  rule=$(cloud ec2 authorize-security-group-ingress --group-id "$sg" --protocol tcp --port 22 --cidr "$BPE_PROD_PRIVATE_IP/32" --query 'SecurityGroupRules[0].SecurityGroupRuleId')
  cleanup_transfer() {
    if [[ ${tmp:-} =~ ^/run/bpe-transfer\.[a-zA-Z0-9]+$ ]]; then live "sudo rm -rf -- $tmp" || echo 'Check production transfer tmpfs' >&2; fi
    cloud ec2 revoke-security-group-ingress --group-id "$sg" --security-group-rule-ids "$rule" >/dev/null || { echo 'Check builder security group' >&2; exit 1; }
  }
  trap cleanup_transfer EXIT
  tmp=$(live 'sudo mktemp -d /run/bpe-transfer.XXXXXXXX')
  [[ $tmp =~ ^/run/bpe-transfer\.[a-zA-Z0-9]+$ ]]
  live "sudo ssh-keygen -q -t ed25519 -N '' -f $tmp/identity && echo '$ip ssh-ed25519 $pin' | sudo tee $tmp/known_hosts >/dev/null"
  live "sudo cat $tmp/identity.pub" | cloud ec2-instance-connect send-ssh-public-key --instance-id "$id" --availability-zone "$az" --instance-os-user ubuntu --ssh-public-key file:///dev/stdin --query Success | grep -qx True
  live "set -eo pipefail; sudo ssh -F /dev/null -i $tmp/identity -o UserKnownHostsFile=$tmp/known_hosts -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes ubuntu@$ip 'set -o pipefail; sudo docker save $image | zstd -T4 -5' | zstd -d | $1"
)
action=${1:-}
sha=$(git rev-parse --verify --end-of-options "${2:?commit required}^{commit}")
image=backplane-enterprise-app:$sha
case "$action" in
 benchmark)
   private_transfer "wc -c"
   echo "transfer in ${SECONDS}s"
   exit 0
   ;;
 test)
   git archive --format=tar.gz "$sha" Cargo.toml Cargo.lock crates infra |
   builder "bash --norc -euo pipefail -c '$(cat <<'TEST'
umask 077
d=$(mktemp -d)
pg=relay-test-${d##*.}
cleanup() { sudo docker rm -f "$pg" >/dev/null 2>&1 || true; sudo rm -rf -- "$d"; }
trap cleanup EXIT
cd "$d"
tar -xz
find crates -type f -exec touch {} +
sudo docker run -d --name "$pg" --tmpfs /var/lib/postgresql/data -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16-alpine -c listen_addresses=127.0.0.1 >/dev/null
sudo docker run --rm --network "container:$pg" -v "$d:/app" -w /app -v test-registry:/usr/local/cargo/registry -v test-target:/app/target \
  -e BP_TEST_REQUIRE_DB=1 -e BP_TEST_ADMIN_DATABASE_URL=postgres://postgres@127.0.0.1/postgres \
  -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=14 -e RUST_TEST_THREADS=3 rust:1-bookworm \
  bash -ec "cargo test --locked -q -p bp-ent-relay --lib --tests --no-fail-fast && cargo test --locked -q -p bp-ent-workspace --test bot_vm_binding --test mcp_skills --no-fail-fast" 2>&1 |
  grep -E "^(error|running [0-9]+ tests|test result:|test [[:alnum:]_:]+ .*FAILED| *--> )"
TEST
)'"
   echo "tested $sha in ${SECONDS}s"
   exit 0
   ;;
 build|deploy)
   git archive --format=tar.gz "$sha" Cargo.toml Cargo.lock crates infra web |
   builder "SHA=$sha bash --norc -euo pipefail -c '$(cat <<'BUILD'
umask 077
d=$(mktemp -d)
trap "rm -rf -- $d" EXIT
cd "$d"
tar -xz
# Keep dependency artifacts between builds. Recompile local code even when
# returning to an older git archive with earlier mtimes.
sed -e "s@^RUN cargo build@RUN --mount=type=cache,target=/app/target,sharing=locked --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked find crates -type f -exec touch {} + \&\& CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_OPT_LEVEL=2 cargo build@" infra/docker/Dockerfile.backend > Dockerfile
grep -q CARGO_PROFILE_RELEASE_LTO Dockerfile
sudo docker build --build-arg CARGO_BUILD_JOBS=14 --label org.opencontainers.image.revision=$SHA -q -t backplane-enterprise-app:$SHA .
BUILD
)'"
   echo "built $sha in ${SECONDS}s"
   [[ $action == deploy ]] || exit 0
   ;;
 promote|ami|rollback) ;;
 *) exit 2 ;;
esac
# Only app-only updates with the same migrations are supported. SHA is the
# candidate being deployed, or the current release being rolled back.
if [[ $action != rollback ]]; then
  prev=${3:?expected running commit}
  backup=${4:?restore-verified backup filename}
  digest=${5:?verified backup digest}
  ami=${6:-keep}
  [[ $prev =~ ^[a-f0-9]{8,40}$ && $backup =~ ^bp-backup-[a-zA-Z0-9.-]+\.tar\.(enc|age)$ && $digest =~ ^[a-f0-9]{64}$ ]]
  git diff --quiet "$prev" "$sha" -- ':(top,glob)**/migrations/**' || { echo 'Schema changes require manual migration review'; exit 1; }
  if [[ $ami != keep ]]; then
    [[ $ami =~ ^ami-[0-9a-f]{17}$ ]]
    [[ $(cloud ec2 describe-images --owners self --image-ids "$ami" --query 'Images[0].[State,Public,Architecture,BlockDeviceMappings[0].Ebs.Encrypted]') == $'available\tFalse\tx86_64\tTrue' ]]
  fi
  live "sudo bash -ec 'cd /var/backups/backplane; echo $digest\ \ $backup | sha256sum -c -; test -n \"\$(find $backup -type f -user root -perm 0600 -mmin -1440)\"'"
  if [[ $action == ami ]]; then
    [[ $sha == "$prev" && $ami != keep ]]
    image_id=$(live "sudo docker inspect --type=image -f '{{.Id}}' $image")
  else
    image_id=$(builder "sudo docker inspect --type=image -f '{{.Id}}' $image")
    [[ $image_id =~ ^sha256:[a-f0-9]{64}$ ]]
    existing=$(live "sudo docker inspect --type=image -f '{{.Id}}' $image 2>/dev/null || true")
    if [[ -z $existing ]]; then
      private_transfer "sudo docker load -q"
    else
      [[ $existing == "$image_id" ]] || { echo 'Refusing to overwrite existing release tag'; exit 1; }
    fi
  fi
  [[ $image_id =~ ^sha256:[a-f0-9]{64}$ ]]
  echo "loaded $sha ($image_id) at ${SECONDS}s"
else
  prev=unused backup=unused digest=unused ami=keep image_id=unused
fi
# For a manual rollback the target is the saved image, not the running one.
target=$sha
if [[ $action == rollback ]]; then
  target=$(live "sudo sed -n 's/^    image: backplane-enterprise-app:\([a-f0-9]*\)$/\1/p' /opt/backplane-enterprise/fast-releases/$sha.before" | sort -u) || target=
fi
if ! manifest=$(bash infra/ops/release-settings.sh production "$target"); then
  [[ $action == rollback ]] || exit 1
  echo "WARNING: rollback settings manifest unavailable, verify BP_VM_ALWAYS_ON_RESTART" >&2
  manifest='settings_guard() { return 0; }'
fi
{
printf '%s\n' "$manifest"
cat <<'SWITCH'
umask 077
cd /opt/backplane-enterprise
exec 9>/run/lock/bp-fast-deploy
flock -n 9
action=$1 sha=$2 prev=$3 ami=$4 image_id=$5 host=$6 region=$7
app=backplane-enterprise-app-1
file=docker-compose.yml
dc() { docker compose --env-file /etc/backplane-enterprise.env "$@" >/dev/null 2>&1; }
running() { docker inspect -f '{{.Config.Image}}' "$app"; }
healthy() {
  for _ in {1..45}; do
    if [[ $(docker inspect -f '{{.State.Health.Status}}' "$app" 2>/dev/null) == healthy ]] &&
      curl -fsS --max-time 3 --resolve "$host:443:127.0.0.1" "https://$host/readyz" -o /dev/null 2>/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}
apply() { dc up -d --no-deps --pull never --force-recreate app && healthy; }
mkdir -m700 -p fast-releases
candidate=$(mktemp .candidate.XXXXXXXX)
trap 'rm -f "$candidate"' EXIT
old=$(running)
[[ $old =~ ^backplane-enterprise-app:[a-f0-9]{8,40}$ ]]
[[ $(docker inspect -f '{{.Image}}' "$app") == "$(docker image inspect -f '{{.Id}}' "$old")" ]]
if [[ $action == rollback ]]; then
  [[ $old == "backplane-enterprise-app:$sha" ]]
  cp "fast-releases/$sha.before" "$candidate"
else
  [[ $old == "backplane-enterprise-app:$prev" ]]
  image=backplane-enterprise-app:$sha
  [[ $(docker image inspect -f '{{.Id}}' "$image") == "$image_id" ]]
  [[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image") == "$sha" ]]
  [[ $(grep -c "^    image: $old$" "$file") == 2 ]]
  sed "s/^    image: $old$/    image: $image/" "$file" > "$candidate"
  if [[ $ami != keep ]]; then
    [[ $(grep -c '^      BP_VM_AMI_ID: ami-' "$candidate") == 1 ]]
    sed -i -e '/^      BP_VM_KICAD_VERSION:/d' -e "s/^      BP_VM_AMI_ID: ami-.*/      BP_VM_AMI_ID: $ami\n      BP_VM_KICAD_VERSION: 10.99.0-bp.17.4/" "$candidate"
  fi
  if ! grep -q '^      BP_VM_MONTHLY_MINUTES_PER_SEAT:' "$candidate"; then
    sed -i "/^      BP_VM_AWS_REGION: $region\$/a\\      BP_VM_MONTHLY_MINUTES_PER_SEAT: \"250000\"" "$candidate"
  fi
fi
dc -f "$candidate" config -q
target=$(sed -n 's/^    image: backplane-enterprise-app:\([a-f0-9]*\)$/\1/p' "$candidate" | sort -u)
settings_guard "$action" settings_before production "$target" "$app" "$candidate" /etc/backplane-enterprise.env
saved=$(mktemp fast-releases/previous.XXXXXXXX)
cp "$file" "$saved"
if [[ $action != rollback ]]; then ln -sf "${saved##*/}" "fast-releases/$sha.before"; fi
recover() {
  trap - EXIT HUP INT TERM
  cp "$saved" "$file"
  if apply; then echo "recovered $old"; else echo 'URGENT rollback failed' >&2; fi
  exit 1
}
trap recover EXIT HUP INT TERM
mv "$candidate" "$file"
apply
settings_guard "$action" settings_after "$app"
trap - EXIT HUP INT TERM
echo "healthy $(running) previous=$old saved=$saved"
SWITCH
} | live "sudo bash -seu -o pipefail -- $action $sha $prev $ami $image_id $BPE_PROD_HOST $BPE_AWS_REGION"
curl --fail --silent --show-error --max-time 10 "https://$BPE_PROD_HOST/readyz" -o /dev/null
echo "public readiness passed in ${SECONDS}s"
