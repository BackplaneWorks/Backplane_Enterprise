# Database migration release

Pass every expected new SQLx migration as a separate four-digit argument.
Use `0210 0211 0401` when credit settlement, hub disks and the bridge event
feed are all pending. If the database already has 0210 and 0211 and only
the bridge feed is new, use `0401`. The script requires 0705, rejects failed or already applied
entries and rolls back on any missing, extra or modified ledger entry.
Use the regular deployment path for first installs. Never run another deploy during this procedure.

## Local rehearsal

Build the previous and candidate bp-ent-api executables separately with
`cargo build --locked -p bp-ent-api --bin bp-ent-api`. Keep copies outside
the build directory. As an unprivileged user with PostgreSQL server and
client tools on PATH (including btree_gist), run

```sh
infra/ops/test-migration-release.sh "$PREVIOUS_BINARY" "$CANDIDATE_BINARY" 0210 0211 0401
```

The test starts its own socket-only cluster, migrates with the old binary,
adds a tenant, restores a dump, runs the candidate twice and checks the
ledger and forced RLS on the new tables. It changes the tenant, restores again and verifies
the old row, schema and binary. It also checks that rollback disconnects a
session in the target database while a session in another database survives. Compose operations are simulated here.

## Host rehearsal and cutover

Use a dedicated maintenance window. Block ingress including direct relay
traffic and drain writers. Keep the freeze through verification. A database
restore discards later writes and cannot undo external side effects. Use a
quiescent staging dataset with no scheduled external jobs. Do not change
cluster roles, credentials, infrastructure, or object storage in this release.
Require a current independent backup and enough disk for a dump and a second
database. Ensure the app, object store and database are healthy, and the old
image is retained. The script requires Bash, flock, Python 3, Docker Compose
with --wait support, PostgreSQL 13 or newer and the existing host configuration.
Pause scheduled backups. Recovery forcibly disconnects clients in the target
database and aborts their transactions. Resolve any prepared transactions
or active logical replication slots before starting.

This release refuses cloud VMs unless the server names what runs them. Before
cutover, check that the app's environment sets `BP_VM_PROVISIONER` (`ec2`, or
`manual` when people enroll their own machines). Bot Homes stay refused until
`BP_BOT_HOME_PROVISIONER` is set.

Compare the server Compose app keys against the candidate template in
`infra/staging` for staging or `infra/docker` for production. Set
`BP_INSECURE_COOKIES=0` in production. Only if automatic restart is already
on there, set `BP_VM_ALWAYS_ON_RESTART=1` exactly once in the server settings
file and retain the Compose mapping. The check verifies this pin inside the
new container. It refuses mismatched names before stopping the old app and
rolls back if a running setting disappears or changes. To allow a reviewed
difference, give the manifest generator separate comma-separated lists of
names in `BPE_RELEASE_ALLOW_ONE_SIDED` for Compose keys and
`BPE_RELEASE_ALLOW_CHANGED` for running values or removals. It reports the
names waived in each phase. Never include values. Production checks and the restart
pin cannot be waived. Regenerate the fragment for each target and commit.

Build from a reviewed, clean commit on a build machine. Use the full candidate
commit for NEXT and the exact running tag for PREVIOUS. Load the app image on
the target without running the normal deployment script. Stage the matching
mc image too for subsequent full Compose deployments.

```sh
set -euo pipefail
NEXT=$(git rev-parse HEAD)
git diff --name-status "$PREVIOUS" "$NEXT" -- ':(top,glob)**/migrations/**'
# Review additions against the server ledger. Stop on modified or deleted SQL.
# Replace this example with exactly the pending IDs. An empty list is refused.
MIGRATIONS=(0210 0211 0401)
(( ${#MIGRATIONS[@]} > 0 )) || exit 1
fragment=$(mktemp)
trap 'rm -f "$fragment"' EXIT
bash infra/ops/release-settings.sh staging "$NEXT" > "$fragment"
scp "$fragment" "$TARGET:./settings-$NEXT.sh"
docker build -f infra/docker/Dockerfile.backend --build-arg BIN=bp-ent-api \
  --label "org.opencontainers.image.revision=$NEXT" -t "backplane-enterprise-app:$NEXT" .
docker build -f infra/docker/Dockerfile.mc -t "backplane-enterprise-mc:$NEXT" infra/docker
docker save "backplane-enterprise-app:$NEXT" "backplane-enterprise-mc:$NEXT" |
  ssh "$TARGET" 'sudo docker load'
scp infra/ops/migration-release.sh "$TARGET:./migration-release.sh"
ssh "$TARGET" "sudo bash ./migration-release.sh staging rehearse $PREVIOUS $NEXT ${MIGRATIONS[*]}"
```

The script locks against fast deploy, stops the app, saves Compose and a
checksummed custom-format dump, verifies a scratch restore, runs the new
migrator and starts the candidate. It checks internal readiness, then restores
the database and previous app on rehearsal or failure. Verify external
/readyz and /v1/relay/health and the recorded release before lifting the freeze.
Keep the printed recovery directory private. Remove it under the site's backup
retention policy once recovery is no longer needed.

For an approved cutover use `staging apply` in place of `staging rehearse`.
For a separately authorized production release generate the fragment with
`production` in place of `staging`, then use `production apply` with the
production Compose file containing two pinned app image references. Success
leaves the candidate running. Automatic rollback ends at internal readiness.

## Interrupted recovery

If recovery fails or the host loses power, keep traffic blocked. Check that
the saved dump belongs to this database and release, and verify its checksum
with `sha256sum -c checksum` in the recovery directory. Stop the app and all
other connections to the database. Use the same Compose project, environment
file and previous APP_TAG. Run the following from its deployment directory
only while the original write freeze is still in force, with SAVE set to the
absolute recovery directory and ENV_FILE set to that project's environment file.

```sh
set -eu
export APP_TAG="$PREVIOUS"
compose() { docker compose --env-file "$ENV_FILE" "$@"; }
compose stop app
(cd "$SAVE" && sha256sum -c checksum)
case "$ENVIRONMENT" in
  staging) expected=backplane_enterprise_staging ;;
  production) expected=backplane_enterprise ;;
  *) exit 1 ;;
esac
test "$(compose exec -T postgres printenv POSTGRES_DB)" = "$expected"
compose exec -T postgres sh -ec 'dropdb --force --if-exists -U "$POSTGRES_USER" "$POSTGRES_DB"'
compose exec -T postgres sh -ec 'pg_restore --exit-on-error --create -U "$POSTGRES_USER" -d postgres' < "$SAVE/before.dump"
cp "$SAVE/compose" docker-compose.yml
if [ "$ENVIRONMENT" = staging ]; then printf '%s\n' "$PREVIOUS" > release; fi
compose up -d --no-deps --pull never --wait --wait-timeout 150 app
```

Confirm the old migration ledger against the saved versions and repeat the
health checks. After writes resume, reconcile new data before any rollback.
