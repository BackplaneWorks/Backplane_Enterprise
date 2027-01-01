# Scheduled database backups

Two machines, two jobs:

- **The server** makes an encrypted archive every 6 hours (`bp-db-backup.timer`
  runs `../backup.sh`). It holds only the age public key, so it cannot open
  its own backups.
- **A second machine** holds the private key. Every 3 hours it copies the newest
  archive, checks its SHA-256 and restores it into a private PostgreSQL
  (`bp-db-backup-pull.timer` runs `pull-backup.sh`). It pulls, so the server has
  no credential for it and cannot change or delete a copy.

The second machine alerts when the backup job failed, the server cannot be
reached, an archive does not restore, or the newest copy that restored is 13
hours old (two missed backups). The alert is a desktop notification, a syslog
line, the file `ALERT` beside the copies, and `ALERT_COMMAND` if set. It repeats
each run until a run is clean, which sends one "Recovered". Nothing alerts while
that machine is off, so it does not replace an object store with its own alarm.

## Server

```bash
# /etc/backplane/backup.env and backup.recipients: see ../README.md
sudo install -m 644 bp-db-backup.service bp-db-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now bp-db-backup.timer
```

## Second machine

Needs `age`, `jq`, `openssl` and PostgreSQL 16 binaries (or Docker).

```bash
install -d -m 700 ~/.local/lib/backplane-enterprise-backup ~/.config/backplane-enterprise-backup
install -m 700 pull-backup.sh ../restore-verify.sh ~/.local/lib/backplane-enterprise-backup/
cat >~/.config/backplane-enterprise-backup/pull.env <<'EOF'
REMOTE="$HOME/bin/backup-server"     # runs its one argument as a command on the server
AGE_IDENTITY_FILE="$HOME/.config/backplane-enterprise-backup/backup.key"
RESTORE_PG_BIN=/usr/lib/postgresql/16/bin
EOF
install -m 644 bp-db-backup-pull.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now bp-db-backup-pull.timer
loginctl enable-linger               # run while nobody is logged in
```

Copies are kept 35 days, and the newest 20 always (`KEEP_DAYS`, `KEEP_MIN`).

## Object store

`s3.yaml` is the lasting off-server copy (not yet tried in an account). It makes
a bucket the server's role may write to but not read, list or delete from; each
archive is locked for 35 days and then expires; an e-mail goes out when nothing
has arrived for 13 hours. An administrator creates the stack with
`CAPABILITY_IAM`, confirms the e-mail subscription, installs AWS CLI v2 on the
server and sets `BACKUP_S3_URI` from the stack's output. The alarm
sends nothing until that subscription is confirmed, fires once when the stack is
new and empty, and can be an hour or so late. Before relying on it,
check from the server that an upload works and that reading, listing and deleting
are refused, and restore one archive fetched by the administrator.

## Keys

Keep a second copy of the age private key in a password manager: without it no
archive opens. `BP_KEK` is not in any archive, and without it the sealed columns
of a restored database cannot be read. Its owner escrows it from their own
terminal; `age` asks for the passphrase without echo:

```bash
./escrow-kek.sh save  ~/bin/backup-server bp-kek.age
./escrow-kek.sh check bp-kek.age env-meta.json     # "match" or "no match"
```

`env-meta.json` is inside every archive:
`age -d -i backup.key <archive> | tar -xOf - ./env-meta.json > env-meta.json`.

## Tests

`python3 test_db_backup.py` (alerts, refusals, pruning, escrow with a dummy key)
and `../test-backup-restore.sh` (a full encrypted round trip).
`test-object-restore.sh` backs up a scratch MinIO while it is being written to,
restores it into a second one and compares files, metadata and the app's login.
It needs the MinIO server and client binaries: `MINIO_BIN=... MC_BIN=...`,
and Alpine's `BUSYBOX=...` where the local one has no `tar --exclude`.
