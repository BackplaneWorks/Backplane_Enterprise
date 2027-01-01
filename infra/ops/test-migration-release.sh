#!/usr/bin/env bash
# Two real bp-ent-api executables, isolated socket-only throwaway Postgres.
set -euo pipefail
[[ $# -ge 3 ]] || { echo "usage: $0 PREVIOUS_BINARY CANDIDATE_BINARY MIGRATION_ID..." >&2; exit 2; }
# shellcheck source=infra/ops/migration-release.sh
source "$(dirname "$0")/migration-release.sh"
expect_migrations "${@:3}"
before=$(realpath "$1")
after=$(realpath "$2")
save=$(mktemp -d /tmp/bp-release.XXXXXXXX)
export PGHOST="$save" PGUSER=bp_admin PGPORT=5432
unset BP_APP_DB_PASSWORD PGSERVICE PGHOSTADDR
owner=$PGUSER db=backplane_enterprise_staging
export DATABASE_ADMIN_URL="postgres://$owner@localhost/$db?host=$save"
pg() { command "$@"; }
initdb -D "$save/data" -U "$owner" -A trust --no-locale -E UTF8 >/dev/null
trap 'pg_ctl -D "$save/data" -m immediate -w stop >/dev/null && rm -rf "$save"' EXIT
pg_ctl -D "$save/data" -l "$save/postgres.log" -o "-k $save -h '' -p $PGPORT" -w start
createdb "$db"
"$before" migrate
query "$db" "INSERT INTO tenants(id, name, slug) VALUES (gen_random_uuid(), 'Before', 'probe')"
[[ $(query "$db" 'SELECT max(version) FROM _sqlx_migrations') == 705 ]]
backup
# Exercise the candidate on a restored copy, including SQLx replay.
restore
"$after" migrate
"$after" migrate
verify_upgrade
[[ $(query "$db" "SELECT name FROM tenants WHERE slug='probe'") == Before ]]
query "$db" "UPDATE tenants SET name='After' WHERE slug='probe'"
# Hold one session in each database. Rollback must evict only the target.
for database in "$db" postgres; do
    PGAPPNAME=rollback_probe psql -X -U "$owner" -d "$database" -c 'SELECT pg_sleep(60)' >"$save/$database.log" 2>&1 &
    if [[ $database == postgres ]]; then control=$!; else blocker=$!; fi
done
sessions() {
    query postgres "SELECT count(*) FROM pg_stat_activity WHERE application_name='rollback_probe' AND datname='$1' AND state='active'"
}
for _ in {1..50}; do
    if [[ $(sessions "$db") == 1 && $(sessions postgres) == 1 ]]; then break; fi
    sleep 0.1
done
[[ $(sessions "$db") == 1 && $(sessions postgres) == 1 ]]
# Simulate a failure after cutover, with real restore and stubbed Compose.
(
    cd "$save"
    previous=11111111 environment=staging dirty=yes
    echo old > compose
    echo new > docker-compose.yml
    echo 22222222 > release
    dc() { [[ $* == "stop app" ]]; }
    start_app() { [[ $tag == "$previous" && $(cat release) == "$previous" && $(cat docker-compose.yml) == old ]]; }
    recover
)
if wait "$blocker"; then echo "Target session survived rollback" >&2; exit 1; fi
[[ $(sessions postgres) == 1 ]]
kill "$control"
wait "$control" || true
echo "Only target database sessions were evicted."
[[ $(query "$db" "SELECT name FROM tenants WHERE slug='probe'") == Before ]]
"$before" migrate
echo "Rollback restored data and schema. Previous release migrates cleanly."
