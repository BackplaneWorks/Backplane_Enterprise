#!/usr/bin/env bash
# Run on the Compose host during a write freeze. See docs/MIGRATION-RELEASE.md.
set -Eeuo pipefail
umask 077

dc() { APP_TAG="$tag" docker compose --env-file "$envfile" -f "$compose" "$@"; }
pg() { dc exec -T postgres "$@"; }
query() { pg psql -XAtq -v ON_ERROR_STOP=1 -U "$owner" -d "$1" -c "$2"; }
ledger() { query "$1" "SELECT version, success, encode(checksum, 'hex') FROM _sqlx_migrations ORDER BY version"; }

expect_migrations() {
    local id version
    expected=()
    tables=()
    for id in "$@"; do
        [[ $id =~ ^[0-9]{4}$ && $id != 0000 ]] || { echo "Expected four-digit migration IDs" >&2; return 2; }
        version=$((10#$id))
        if [[ " ${expected[*]} " == *" $version "* ]]; then
            echo "Duplicate migration $id" >&2
            return 2
        fi
        expected+=("$version")
        case $id in
            0210) tables+=(workspace_credit_grants) ;;
            0401) tables+=(bridge_event_cursors) ;;
        esac
    done
    (( ${#expected[@]} > 0 )) || return 2
    local IFS='|'
    pattern="^(${expected[*]})[|]"
}

backup() {
    ledger "$db" > "$save/versions"
    grep -q '^705|t|' "$save/versions"
    printf '%s\n' "${expected[@]}" | sort -n > "$save/expected"
    if grep -Eq "$pattern|[|]f[|]" "$save/versions"; then
        echo "Failed or already applied migration in baseline" >&2
        return 1
    fi
    pg pg_dump -Fc -U "$owner" -d "$db" > "$save/before.dump"
    (cd "$save" && sha256sum before.dump > checksum)
    # A readable TOC alone doesn't prove that table data will restore.
    local probe="migration_probe_$$"
    pg createdb -U "$owner" -T template0 "$probe"
    pg pg_restore --exit-on-error -U "$owner" -d "$probe" < "$save/before.dump"
    ledger "$probe" > "$save/probe"
    cmp "$save/versions" "$save/probe"
    pg dropdb -U "$owner" "$probe"
}

restore() {
    (cd "$save" && sha256sum -c checksum)
    # FORCE disconnects sessions under the database lock, avoiding a race
    # between terminating a lingering client and dropping the database.
    pg dropdb --force --if-exists -U "$owner" "$db"
    pg pg_restore --exit-on-error --create -U "$owner" -d postgres < "$save/before.dump"
    ledger "$db" > "$save/restored"
    cmp "$save/versions" "$save/restored"
    local table
    for table in "${tables[@]}"; do
        [[ $(query "$db" "SELECT to_regclass('public.$table') IS NULL") == t ]]
    done
}

verify_upgrade() {
    ledger "$db" > "$save/after"
    if grep -Fq '|f|' "$save/after"; then return 1; fi
    grep -E "$pattern" "$save/after" | cut -d'|' -f1 > "$save/applied"
    diff -u "$save/expected" "$save/applied"
    grep -Ev "$pattern" "$save/after" > "$save/unchanged"
    diff -u "$save/versions" "$save/unchanged"
    local table
    for table in "${tables[@]}"; do
        [[ $(query "$db" "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='public.$table'::regclass") == t ]]
    done
    echo "Applied ${expected[*]} after 0705, previous checksums intact"
}

start_app() {
    dc up --no-deps --pull never -d --wait --wait-timeout 150 app
    dc exec -T app curl -fsS --max-time 10 http://127.0.0.1:8080/readyz >/dev/null
}

recover() {
    trap - EXIT HUP INT TERM
    trap 'echo "RECOVERY FAILED. Keep maintenance active. Backup: $save" >&2' ERR
    tag=$previous
    compose=docker-compose.yml
    if [[ $dirty == yes ]]; then
        dc stop app
        restore
        echo "Restored pre-migration database"
    fi
    cp "$save/compose" docker-compose.yml
    if [[ $environment == staging ]]; then printf '%s\n' "$previous" > release; fi
    start_app
    echo "Previous app $previous ready"
}

main() {
    [[ $# -ge 5 ]] || { echo "usage: $0 staging|production rehearse|apply PREVIOUS_SHA NEW_SHA MIGRATION_ID..." >&2; exit 2; }
    # Review git diff --name-status PREVIOUS NEXT -- ':(top,glob)**/migrations/**'
    # on the build machine. The host has no checkout, so require explicit IDs.
    expect_migrations "${@:5}"
    environment=$1 action=$2 previous=$3 next=$4
    [[ $previous =~ ^[a-f0-9]{8,40}$ && $next =~ ^[a-f0-9]{8,40}$ && $next != "$previous" ]]
    case "$environment/$action" in
        staging/rehearse|staging/apply) project=backplane-enterprise-staging ;;
        production/apply) project=backplane-enterprise ;;
        *) exit 2 ;;
    esac
    # The operator generates this fragment from the candidate commit.
    # shellcheck disable=SC1090
    source "$(dirname "$0")/settings-$next.sh"
    cd "/opt/$project"
    envfile="/etc/$project.env"
    exec 9>/run/lock/bp-fast-deploy
    flock -n 9
    tag=$previous compose=docker-compose.yml
    old="backplane-enterprise-app:$previous"
    new="backplane-enterprise-app:$next"
    app=$(dc ps -q app)
    [[ $(docker inspect -f '{{.Config.Image}}' "$app") == "$old" ]]
    [[ $(docker inspect -f '{{.Image}}' "$app") == "$(docker image inspect -f '{{.Id}}' "$old")" ]]
    [[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$new") == "$next" ]]
    db=$(pg printenv POSTGRES_DB)
    owner=$(pg printenv POSTGRES_USER)
    [[ $db == "${project//-/_}" && $owner == bp_admin ]]
    mkdir -p migration-releases
    save=$(mktemp -d "migration-releases/$next.XXXXXXXX")
    echo "Recovery directory: $PWD/$save"
    cp "$compose" "$save/compose"
    # Keep the candidate beside the original so relative mounts still resolve.
    candidate=$(mktemp .migration.XXXXXXXX)
    if [[ $environment == staging ]]; then
        [[ $(cat release) == "$previous" ]]
        cp "$compose" "$candidate"
    else
        [[ $(grep -c "^    image: $old$" "$compose") == 2 ]]
        sed "s/^    image: $old$/    image: $new/" "$compose" > "$candidate"
    fi
    tag=$next compose=$candidate
    settings_before "$environment" "$next" "$app" "$candidate" "$envfile"
    dc config --format json | python3 -c '
import json, sys
from urllib.parse import urlsplit
services = json.load(sys.stdin)["services"]
for service, key in (("app", "DATABASE_URL"), ("migrate", "DATABASE_ADMIN_URL")):
    entry = services[service]
    url = urlsplit(entry["environment"][key])
    if (entry["image"] != sys.argv[1] or url.hostname != "postgres"
            or url.port != 5432 or url.path != "/" + sys.argv[2] or url.query):
        sys.exit("unexpected image or database in " + service)
' "$new" "$db"
    tag=$previous compose=docker-compose.yml
    dirty=no
    trap 'recover; exit 1' EXIT
    trap 'exit 1' HUP INT TERM
    dc stop app
    backup
    dirty=yes
    tag=$next compose=$candidate
    dc run --no-deps --pull never --rm -T migrate
    verify_upgrade
    mv "$candidate" docker-compose.yml
    compose=docker-compose.yml
    if [[ $environment == staging ]]; then printf '%s\n' "$next" > release; fi
    start_app
    settings_after "$(dc ps -q app)"
    if [[ $action == rehearse ]]; then
        recover
        return
    fi
    trap - EXIT HUP INT TERM
    echo "Ready $next. Recovery directory: $PWD/$save"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
