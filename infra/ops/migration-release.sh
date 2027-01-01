#!/usr/bin/env bash
# Run on the Compose host during a write freeze. See docs/MIGRATION-RELEASE.md.
set -Eeuo pipefail
umask 077

dc() { APP_TAG="$tag" docker compose --env-file "$envfile" -f "$compose" "$@"; }
pg() { dc exec -T postgres "$@"; }
query() { pg psql -XAtq -v ON_ERROR_STOP=1 -U "$owner" -d "$1" -c "$2"; }
ledger() { query "$1" "SELECT version, success, encode(checksum, 'hex') FROM _sqlx_migrations ORDER BY version"; }

backup() {
    ledger "$db" > "$save/versions"
    grep -q '^705|t|' "$save/versions"
    if grep -Eq '^210\||\|f\|' "$save/versions"; then
        echo "Expected a successful pre-0210 database" >&2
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
    [[ $(query "$db" "SELECT to_regclass('public.workspace_credit_grants') IS NULL") == t ]]
}

verify_upgrade() {
    ledger "$db" > "$save/after"
    grep -q '^210|t|' "$save/after"
    grep -v '^210|' "$save/after" > "$save/unchanged"
    cmp "$save/versions" "$save/unchanged"
    [[ $(query "$db" "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='public.workspace_credit_grants'::regclass") == t ]]
    echo "0210 applied after 0705, previous checksums intact, grants RLS forced"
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
    [[ $# == 4 ]] || { echo "usage: $0 staging|production rehearse|apply PREVIOUS_SHA NEW_SHA" >&2; exit 2; }
    environment=$1 action=$2 previous=$3 next=$4
    [[ $previous =~ ^[a-f0-9]{8,40}$ && $next =~ ^[a-f0-9]{8,40}$ && $next != "$previous" ]]
    case "$environment/$action" in
        staging/rehearse|staging/apply) project=backplane-enterprise-staging ;;
        production/apply) project=backplane-enterprise ;;
        *) exit 2 ;;
    esac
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
    if [[ $action == rehearse ]]; then
        recover
        return
    fi
    trap - EXIT HUP INT TERM
    echo "Ready $next. Recovery directory: $PWD/$save"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
