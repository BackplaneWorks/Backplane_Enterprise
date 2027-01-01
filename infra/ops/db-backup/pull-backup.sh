#!/usr/bin/env bash
# Backplane Enterprise: copy the newest database backup to this machine and
# prove it restores. For a machine that is not the server and that holds the
# age private key.
#
# The copy is pulled, so the server has no credential for this machine and
# cannot change or delete a copy once it is here. Each run
#   1. asks the server for its newest archive and whether its last backup failed;
#   2. copies it (if it is new) and checks its SHA-256;
#   3. restores it with restore-verify.sh;
#   4. tells the server's watchdog that an off-host copy exists;
#   5. raises an alert if any of that failed or the newest copy that restored
#      is older than MAX_AGE_HOURS, and says so once when all is well again.
#
# Configuration: the file named by PULL_CONFIG
# (default ~/.config/backplane-enterprise-backup/pull.env). See README.md here.
# Exit: 0 a recent copy restored, 1 anything else.

set -uo pipefail
umask 077

CONFIG="${PULL_CONFIG:-$HOME/.config/backplane-enterprise-backup/pull.env}"
if [[ -r "$CONFIG" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG"
fi
# A command that runs its one argument as a shell command on the server.
REMOTE="${REMOTE:-}"
REMOTE_DIR="${REMOTE_DIR:-/var/backups/backplane}"
REMOTE_UNIT="${REMOTE_UNIT:-bp-db-backup.service}"
DEST="${DEST:-$HOME/.local/share/backplane-enterprise-backups}"
MAX_AGE_HOURS="${MAX_AGE_HOURS:-13}"
KEEP_DAYS="${KEEP_DAYS:-35}"
KEEP_MIN="${KEEP_MIN:-20}"
VERIFY="${VERIFY:-$(dirname "$(readlink -f "$0")")/restore-verify.sh}"
# Optional command given the alert text as its one argument.
ALERT_COMMAND="${ALERT_COMMAND:-}"
export AGE_IDENTITY_FILE="${AGE_IDENTITY_FILE:-}" RESTORE_PG_BIN="${RESTORE_PG_BIN:-}" BACKUP_CONFIG=/dev/null

NAME_RE='^bp-backup-[A-Za-z0-9.-]+-([0-9]{8})T([0-9]{2})([0-9]{2})([0-9]{2})Z\.tar\.age$'
PROBLEMS=()
log() { printf '%s pull-backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
problem() { log "ERROR: $*"; PROBLEMS+=("$*"); }
remote() { timeout 300 "$REMOTE" "$1" </dev/null; }
# Archive names on stdin, sorted by the time in the name, oldest first.
by_time() { grep -E "$NAME_RE" | awk -F- '{print $NF, $0}' | sort | cut -d' ' -f2-; }
taken_at() { # epoch seconds from the archive's name
  [[ "$1" =~ $NAME_RE ]] || return 1
  date -u -d "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}:${BASH_REMATCH[3]}:${BASH_REMATCH[4]}" +%s
}

say() { # text, urgency
  logger -t bp-db-backup -- "$1" 2>/dev/null || true
  if command -v notify-send >/dev/null 2>&1; then
    notify-send -u "$2" -a "Backplane Enterprise" "Database backup" "$1" 2>/dev/null || true
  fi
  if [[ -n "$ALERT_COMMAND" ]]; then "$ALERT_COMMAND" "$1" || true; fi
}

fetch() { # name
  local name="$1" want
  remote "sudo cat $REMOTE_DIR/$name.sha256" >"$WORK/sum" || { problem "could not copy the checksum"; return 1; }
  remote "sudo cat $REMOTE_DIR/$name" >"$WORK/$name" || { problem "could not copy the archive"; return 1; }
  want="$(cut -d' ' -f1 <"$WORK/sum")"
  [[ "$want" =~ ^[0-9a-f]{64}$ && "$want" == "$(sha256sum <"$WORK/$name" | cut -d' ' -f1)" ]] ||
    { problem "checksum mismatch on $name"; return 1; }
  printf '%s  %s\n' "$want" "$name" >"$WORK/$name.sha256"
  if ! "$VERIFY" "$WORK/$name" >"$WORK/report" 2>&1; then
    cp "$WORK/report" "$DEST/last-failed-restore.txt"
    problem "$name does not restore (see $DEST/last-failed-restore.txt)"
    return 1
  fi
  # The archive goes last: its presence means it was copied whole and restored.
  if ! { mv "$WORK/report" "$DEST/$name.verified" && mv "$WORK/$name.sha256" "$DEST/" && mv "$WORK/$name" "$DEST/"; }; then
    problem "could not store $name"
    return 1
  fi
  log "copied and restored $name"
}

run() {
  local name taken now newest age
  now="$(date +%s)"
  [[ -n "$REMOTE" ]] || { problem "REMOTE is not set"; return; }
  if [[ "$(remote "systemctl is-failed $REMOTE_UNIT" 2>/dev/null)" == failed ]]; then
    problem "the last backup on the server failed"
  fi
  name="$(remote "sudo ls -1 $REMOTE_DIR" 2>/dev/null | by_time | tail -n1)"
  if [[ -z "$name" ]]; then
    problem "could not reach the server, or it has no backup"
  elif ! taken="$(taken_at "$name")" || ((taken > now + 3600)); then
    problem "the newest backup on the server has an impossible date"
    name=""
  elif [[ ! -f "$DEST/$name" ]]; then
    fetch "$name"
  fi
  if [[ -n "$name" && -f "$DEST/$name" ]]; then
    remote "sudo touch $REMOTE_DIR/.last-upload-ok" || log "could not mark the copy on the server"
  fi
  newest="$(ls -1 "$DEST" | by_time | tail -n1)"
  if [[ -z "$newest" ]]; then
    problem "there is no restorable copy here"
  else
    age=$(((now - $(taken_at "$newest")) / 3600))
    ((age < MAX_AGE_HOURS)) || problem "the newest copy that restored is ${age}h old"
  fi
}

prune() { # this machine's own copies only, and never the newest KEEP_MIN
  local f t
  while IFS= read -r f; do
    t="$(taken_at "$f")" || continue
    ((now_s - t > KEEP_DAYS * 86400)) || continue
    rm -f -- "${DEST:?}/${f:?}" "${DEST:?}/${f:?}.sha256" "${DEST:?}/${f:?}.verified"
    log "pruned $f"
  done < <(ls -1 "${DEST:?}" | by_time | head -n -"$KEEP_MIN")
}

if ! { mkdir -p "$DEST" && chmod 700 "$DEST"; }; then
  say "FAILED: cannot use $DEST" critical
  exit 1
fi
exec 9>"$DEST/.lock"
flock -n 9 || { log "another run is in progress"; exit 0; }
WORK="$(mktemp -d "$DEST/.work.XXXXXX")" || { say "FAILED: cannot write to $DEST" critical; exit 1; }
trap 'rm -rf -- "${WORK:?}"' EXIT
now_s="$(date +%s)"

run
if ((${#PROBLEMS[@]})); then
  text="FAILED: $(printf '%s; ' "${PROBLEMS[@]}" | sed 's/; $//')"
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$text" >"$DEST/ALERT"
  say "$text" critical
  exit 1
fi
if [[ -e "$DEST/ALERT" ]]; then
  rm -f -- "${DEST:?}/ALERT"
  say "Recovered: a recent copy restored." normal
fi
prune
log "ok"
