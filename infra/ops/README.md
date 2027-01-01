# Production ops: backups, restore checks, watchdog

Scripts for the single-host Docker Compose deployment (`infra/docker`). They
run on the host as root (or a user in the `docker` group), need `docker`,
`jq`, `flock`, `curl`, `openssl`, and `age` (preferred) and the AWS CLI for
off-host upload. None of them prints a secret, and none of them writes an
unencrypted backup.

| Script | What it does |
|---|---|
| `backup.sh` | `pg_dump` + VM CA + MinIO objects + environment metadata → one encrypted archive → S3 / B2 |
| `restore-verify.sh` | Fetches an archive, decrypts it, checks every file, restores the database into a throwaway Postgres with no network, checks the schema (migrations, forced RLS, row counts) and the VM CA |
| `db-backup/` | The schedule: a 6-hourly backup timer, a second machine that copies the newest archive, restores it and alerts, and the `BP_KEK` escrow commands ([README](db-backup/README.md)) |
| `watchdog.sh` | `/readyz`, disk and inode use, unhealthy containers, backup freshness → syslog + webhook |

## One-time setup

```bash
sudo install -d -m 700 /etc/backplane /var/backups/backplane

# Encryption key. Keep the identity (private key) OFF this host: password
# manager + a printed copy in the safe. Only the public recipient lives here.
age-keygen -o backplane-backup.key          # on your workstation
age-keygen -y backplane-backup.key | sudo tee /etc/backplane/backup.recipients
# (no age? use a passphrase file instead: openssl rand -base64 48 > /etc/backplane/backup.pass
#  — fallback only: openssl CBC has no MAC, so tampering is caught only by the manifest
#  inside the archive. Use age in production.)

sudo tee /etc/backplane/backup.env >/dev/null <<'EOF'
COMPOSE_FILE=/opt/backplane/infra/docker/docker-compose.yml
BACKUP_DIR=/var/backups/backplane
BACKUP_KEEP_DAYS=7
AGE_RECIPIENTS_FILE=/etc/backplane/backup.recipients
# Backblaze B2 (S3 API) or AWS S3. Credentials: a write-only application key,
# in /root/.aws/credentials or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY here.
BACKUP_S3_URI=s3://backplane-backups/prod
BACKUP_S3_ENDPOINT=https://s3.us-west-004.backblazeb2.com
EOF
sudo chmod 600 /etc/backplane/backup.env
```

Give the uploader a key that can **write but not delete or list** (B2:
`writeFiles` only; S3: `s3:PutObject` only), and turn on bucket object lock /
versioning with a lifecycle rule (e.g. keep 35 daily, 12 monthly). Then a
compromised host cannot erase its own backups.

### The KEK is not in the backup by default

Sealed columns (order payloads, mailbox tokens, IdP secrets) are encrypted
under per-tenant keys wrapped by `BP_KEK`. A restored database is useless
without that KEK, and a backup holding it would make the envelope encryption
moot. `env-meta.json` records every variable **name** and a SHA-256
fingerprint of its value, so a restore can confirm it has the right key. Escrow
`BP_KEK`, `POSTGRES_ADMIN_PASSWORD`, `BP_APP_DB_PASSWORD` and the Stripe /
OAuth secrets separately (password manager). `BACKUP_INCLUDE_ENV=1` puts the
whole `.env` in the encrypted archive for operators who accept that trade.

## Schedule

Backups and their restore checks run from the systemd timers in
[`db-backup/`](db-backup/README.md). The rest is cron:

```cron
# /etc/cron.d/backplane
*/5 * * * * root  /opt/backplane/infra/ops/watchdog.sh          >/dev/null 2>&1
# Daily: remove workspaces closed by account deletion more than 30 days ago (GDPR erasure).
30 4 * * *  root  cd /opt/backplane/infra/docker && docker compose exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT bp_purge_deleted_tenants(30)"' >>/var/log/backplane-purge.log 2>&1
```

Watchdog settings go in `/etc/backplane/watchdog.env` (`READYZ_URL`,
`WATCH_PATHS`, `DISK_WARN_PCT`, `DISK_CRIT_PCT`, `ALERT_WEBHOOK_URL`,
`BACKUP_MAX_AGE_HOURS`). It exits 0/1/2 (ok/warning/critical), alerts when a
problem starts, every `ALERT_REPEAT_MIN` minutes while it lasts, and once on
recovery.

## Limits

The object store is read while it serves, a moment after the database dump, so
an archive is not one point in time. A file uploaded, replaced or deleted during
those seconds may be missing, may be the older version, or may disagree with its
database row; one replaced at the instant it is read could be unreadable. The
retries cover only reads that fail. Files nobody is changing are not affected.

## Restoring for real

1. `restore-verify.sh <archive> --keep` – checks it and leaves the decrypted
   files in the printed scratch directory.
2. Stop `app`. A dump holds grants but not roles, so on a new database server
   first create both roles; without `bp_scheduler` the restore stops at its grants:
   `CREATE ROLE bp_scheduler NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;`
   (`init-roles.sh` makes `bp_app`.) Then restore into the live Postgres as the owner:
   `docker compose exec -T postgres sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < db.dump`
3. Put `ca.crt` / `ca.key` from `boat_ca.tar` back into the `boat_ca` volume
   (owner 10001, key mode 0640) and `objects.tar` into `minio_data`.
4. Set the escrowed `BP_KEK` (its fingerprint must match `env-meta.json`),
   start the stack, run `migrate`, and check `/readyz`.

## Cloud Hub AWS posture

`aws-cloud-hub-setup.sh <control-plane-instance-id>` makes the hub subnet, the
zero-inbound security group and the control plane's role. Its policy lets IAM
itself refuse a hub launch that is untagged, IMDSv1, hop limit above 1,
unencrypted, from an image another account owns, or outside that subnet and
group, so a bug in the server cannot launch a weaker machine. Rerunning it on a
live server replaces the role's inline policy in place (no restart needed).

`aws-cloud-hub-verify.sh [control-plane-instance-id]` checks all of that
read-only (set `BP_EXPECT_ACCOUNT` to refuse the wrong account): the group has
no inbound rule, every `backplane:managed=true` instance is IMDSv2 hop 1 with
no instance profile, encrypted disks and this account's private image, and the
role policy, run through the IAM policy simulator, refuses each weaker launch.
It reads no user data and prints no secret; it exits 1 on any failure.
