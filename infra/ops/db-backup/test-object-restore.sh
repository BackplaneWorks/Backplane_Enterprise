#!/usr/bin/env bash
# Stored files survive a backup and a restore. Runs backup.sh against a scratch
# MinIO while it is serving and being written to, as in production, restores
# objects.tar into a second MinIO and compares contents, metadata, tags and the
# app's own login. Nothing but local scratch processes and throwaway keys.
# Needs MINIO_BIN and MC_BIN (the server version in use and its client), age, jq
# and BUSYBOX (default: busybox): the backup uses the tar of Alpine's build,
# which has --exclude where some others do not.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
export BUSYBOX
: "${MINIO_BIN:?path of the minio server binary}" "${MC_BIN:?path of the mc client binary}"
T="$(mktemp -d "${TMPDIR:-/tmp}/bp-objects.XXXXXXXX")"
pids=()
cleanup() {
  touch "$T/stop"
  if ((${#pids[@]})); then kill "${pids[@]}" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf -- "${T:?}"
}
trap cleanup EXIT
export HOME="$T" MC_CONFIG_DIR="$T/mc" T
export MINIO_ROOT_USER=scratch-root MINIO_ROOT_PASSWORD; MINIO_ROOT_PASSWORD="$(openssl rand -hex 16)"
app_secret="$(openssl rand -hex 16)"
mc() { "$MC_BIN" --quiet "$@"; }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
serve() { # alias, data folder
  local p; p="$(port)"
  MINIO_UPDATE=off "$MINIO_BIN" server "$2" --address "127.0.0.1:$p" --console-address "127.0.0.1:$(port)" >"$T/$1.log" 2>&1 &
  pids+=($!)
  for _ in {1..60}; do
    mc alias set "$1" "http://127.0.0.1:$p" "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null 2>&1 && break
    sleep 0.25
  done
  mc ls "$1" >/dev/null
  url="http://127.0.0.1:$p"
}
# One line per object: name, size, SHA-256 of the content, type, metadata, tags.
fingerprint() { # alias, prefix
  mc ls --recursive --json "$1/files/$2" | jq -r .key | LC_ALL=C sort | while IFS= read -r key; do
    sum="$(mc cat "$1/files/$2$key" | sha256sum | cut -d' ' -f1)"
    mc stat --json "$1/files/$2$key" | jq -cS --arg sum "$sum" '[.name, .size, $sum, .etag, .lastModified, .metadata]'
    mc tag list --json "$1/files/$2$key" 2>/dev/null | jq -cS '.tagset // {}'
  done
}

mkdir "$T/a" "$T/b" "$T/in" "$T/ca"
: >"$T/keys"; : >"$T/uploaded-x"; : >"$T/uploaded-y"; : >"$T/uploaded-z"
serve src "$T/a"
mc mb src/files >/dev/null
# The app's account and its key, made the way the Compose file makes them.
policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::files/tenants/*"]}]}'
echo "$policy" >"$T/policy.json"
mc admin user add src app_user "$app_secret" >/dev/null
mc admin policy create src app-bucket "$T/policy.json" >/dev/null
mc admin policy attach src app-bucket --user app_user >/dev/null
mc admin user svcacct add src app_user --access-key scratchappkey --secret-key "$app_secret" --policy "$T/policy.json" >/dev/null

printf 'hello\n' >"$T/in/small"; : >"$T/in/empty"
head -c 200000 /dev/urandom >"$T/in/medium"; head -c 40000000 /dev/urandom >"$T/in/large"
put() { mc cp --attr "$3" --tags "$4" "$T/in/$1" "src/files/tenants/$2" >/dev/null; }
put small  't1/notes/hello.txt'              'Content-Type=text/plain;X-Amz-Meta-Owner=ann' 'kind=note'
put empty  't1/empty.bin'                    'Content-Type=application/octet-stream;X-Amz-Meta-Owner=ann' 'kind=empty'
put medium 't1/böard fïle (v2) #1.kicad_pcb' 'Content-Type=application/x-kicad;X-Amz-Meta-Rev=2' 'kind=board&rev=2'
put large  't2/deep/er/path/large.step'      'Content-Type=model/step;X-Amz-Meta-Owner=bob' 'kind=model'
put small  't2/replaced.txt'                 'Content-Type=text/plain;X-Amz-Meta-Rev=1' 'rev=1'
put medium 't2/replaced.txt'                 'Content-Type=text/plain;X-Amz-Meta-Rev=2' 'rev=2'
put small  't2/deleted.txt'                  'Content-Type=text/plain;X-Amz-Meta-Rev=1' 'rev=1'
mc rm src/files/tenants/t2/deleted.txt >/dev/null
fingerprint src tenants/ >"$T/before"

# backup.sh with only Docker's transport replaced. The database part is a stand-in.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj /CN=scratch -keyout "$T/ca/ca.key" -out "$T/ca/ca.crt" 2>/dev/null
docker() {
  case "$*" in
    *pg_dump*) echo stand-in ;;
    *server_version*) echo 16 ;;
    compose*config*) echo '{"name":"scratch"}' ;;
    compose*images*) echo '[]' ;;
    volume*) local l="${!#}"; echo "${l##*=}" ;;
    run*boat_ca:/src:ro*) tar -C "$T/ca" -cf - . ;;
    run*minio_data:/src:ro*)
      # The first read breaks off, as when a file vanishes; the next must replace it.
      if [[ ! -e $T/failed-once ]]; then touch "$T/failed-once"; echo partial; return 1; fi
      while [[ $1 != tar ]]; do shift; done
      "${BUSYBOX:-busybox}" "${@/#\/src/$T/a}" ;;
    *) return 1 ;;
  esac
}
export -f docker
age-keygen -o "$T/key" 2>/dev/null; age-keygen -y "$T/key" >"$T/recipients"; echo X=1 >"$T/.env"
export BACKUP_CONFIG=/dev/null BACKUP_DIR="$T/out" COMPOSE_FILE="$T/compose.yml" ENV_FILE="$T/.env" \
  AGE_RECIPIENTS_FILE="$T/recipients" BACKUP_S3_URI="" BACKUP_PASSPHRASE_FILE="" BACKUP_OBJECTS=1
# Files arrive, are replaced and are deleted during the backup. Those may or may
# not make it; the others must.
churn() {
  local i=0
  while [[ ! -e $T/stop ]]; do
    i=$((i + 1))
    if mc cp "$T/in/medium" "src/files/during/$1-$i" && mc cp "$T/in/medium" "src/files/during/$1-replaced"; then
      date +%s%N >>"$T/uploaded-$1"
    fi
    ((i < 4)) || mc rm "src/files/during/$1-$((i - 3))" || true
  done >/dev/null 2>&1
}
churn x & churn y & churn z &
writers=$(jobs -p | grep -vx "${pids[0]}")
sleep 1
from="$(date +%s%N)"
infra/ops/backup.sh 2>"$T/backup.log" || { cat "$T/backup.log"; exit 1; }
to="$(date +%s%N)"
touch "$T/stop"
# shellcheck disable=SC2086
wait $writers

mkdir "$T/x"; archive=("$T"/out/*.tar.age)
age -d -i "$T/key" "${archive[0]}" | tar -xf - -C "$T/x"
[[ "$(jq -r '.files[] | select(.name == "objects.tar").sha256' "$T/x/manifest.json")" == "$(sha256sum <"$T/x/objects.tar" | cut -d' ' -f1)" ]]
tar -xf "$T/x/objects.tar" -C "$T/b"
kill "${pids[0]}"; wait "${pids[0]}" 2>/dev/null || true; pids=()
mv "$T/a" "$T/a.gone" # the original is out of reach

fails=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; fails=$((fails + 1)); fi; }
serve dst "$T/b"
fingerprint dst tenants/ >"$T/after"
check "all 5 files are there" '[[ "$(grep -c "^\[" "$T/after")" == 5 ]]'
check "the same content, size, type, metadata, tags and times" 'cmp "$T/before" "$T/after"'
check "a broken read was retried" 'grep -q "trying again" "$T/backup.log"'
check "a deleted file stays deleted" '! grep -q deleted.txt "$T/after"'
export MC_HOST_app="http://scratchappkey:$app_secret@${url#http://}"
check "the app's own key reads a restored file" '[[ "$(mc cat app/files/tenants/t1/notes/hello.txt)" == hello ]]'
check "the app's own key writes a new file" 'mc cp "$T/in/small" app/files/tenants/t1/new.txt >/dev/null'
check "the app's key is still refused outside tenants/" '! mc cp "$T/in/small" app/files/other.txt >/dev/null 2>&1'
check "no anonymous access" '[[ "$(curl -s -o /dev/null -w "%{http_code}" "$url/files/tenants/t1/notes/hello.txt")" == 403 ]]'
for w in x y z; do
  n="$(awk -v a="$from" -v b="$to" '$1 > a && $1 < b' "$T/uploaded-$w" 2>/dev/null | wc -l)"
  check "writer $w uploaded during the backup ($n rounds)" '((n > 0))'
done
want="$(sha256sum <"$T/in/medium")" whole=0 broken=0
check "the restored list of those files is readable" 'mc ls --recursive --json dst/files/during/ >"$T/listed" && jq -er .key "$T/listed" >"$T/keys"'
while IFS= read -r key; do
  if [[ "$(mc cat "dst/files/during/$key" 2>/dev/null | sha256sum)" == "$want" ]]; then whole=$((whole + 1)); else broken=$((broken + 1)); fi
done <"$T/keys"
check "files written during the backup came back whole ($whole), none damaged ($broken)" '((whole > 0 && broken == 0))'
((fails == 0)) && echo PASS || { echo "FAIL ($fails)"; exit 1; }
