#!/usr/bin/env bash
# Backplane Enterprise: health and disk watchdog. Run every few minutes from
# cron or a systemd timer (see README.md).
#
# Checks
#   - READYZ_URL answers 200 {"status":"ready"} within 10 s (twice, 5 s apart,
#     before calling it down)
#   - disk and inode use of each path in WATCH_PATHS (default "/ /var/lib/docker")
#     against DISK_WARN_PCT / DISK_CRIT_PCT (80 / 90)
#   - compose containers reported unhealthy or restarting (when COMPOSE_FILE exists)
#   - the newest successful backup is younger than BACKUP_MAX_AGE_HOURS (26),
#     and so is the newest off-host upload (unless BACKUP_REQUIRE_OFFHOST=0)
#
# Alerts go to syslog (logger) and, when ALERT_WEBHOOK_URL is set, as JSON
# {"text": ...} to that URL (Slack/Discord-compatible incoming webhook; the URL
# is read from the environment or config file, never printed). A problem
# alerts when it starts, again every ALERT_REPEAT_MIN minutes (60) while it
# lasts, and once when everything is clear again.
#
# Exit: 0 all ok, 1 warning, 2 critical.

set -uo pipefail
umask 077

CONFIG="${WATCHDOG_CONFIG:-/etc/backplane/watchdog.env}"
if [[ -r "$CONFIG" ]]; then
  # shellcheck disable=SC1090
  source "$CONFIG"
fi
READYZ_URL="${READYZ_URL:-http://127.0.0.1:8080/readyz}"
WATCH_PATHS="${WATCH_PATHS:-/ /var/lib/docker}"
DISK_WARN_PCT="${DISK_WARN_PCT:-80}"
DISK_CRIT_PCT="${DISK_CRIT_PCT:-90}"
COMPOSE_FILE="${COMPOSE_FILE:-/opt/backplane/infra/docker/docker-compose.yml}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/backplane}"
BACKUP_MAX_AGE_HOURS="${BACKUP_MAX_AGE_HOURS:-26}"
# 1 (default): a backup only counts once it is off-host (uploaded). Set 0 on
# a host that deliberately keeps backups local.
BACKUP_REQUIRE_OFFHOST="${BACKUP_REQUIRE_OFFHOST:-1}"
ALERT_WEBHOOK_URL="${ALERT_WEBHOOK_URL:-}"
ALERT_REPEAT_MIN="${ALERT_REPEAT_MIN:-60}"
STATE_DIR="${STATE_DIR:-/var/lib/backplane-watchdog}"
HOST="$(hostname -s 2>/dev/null || hostname)"

WARN=()
CRIT=()

# --- readiness -------------------------------------------------------------------------
ready() {
  local body
  body="$(curl -fsS --max-time 10 "$READYZ_URL" 2>/dev/null)" || return 1
  [[ "$body" == *'"ready"'* ]]
}
if ! ready; then
  sleep "${READY_RETRY_SECS:-5}"
  ready || CRIT+=("readyz failing at $READYZ_URL")
fi

# --- disk and inodes -------------------------------------------------------------------
for p in $WATCH_PATHS; do
  [[ -e "$p" ]] || continue
  use="$(df -P "$p" 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}')"
  iuse="$(df -Pi "$p" 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}')"
  for kind in disk inodes; do
    v="$use"; [[ $kind == inodes ]] && v="$iuse"
    [[ "$v" =~ ^[0-9]+$ ]] || continue
    if (( v >= DISK_CRIT_PCT )); then
      CRIT+=("$kind on $p at ${v}%")
    elif (( v >= DISK_WARN_PCT )); then
      WARN+=("$kind on $p at ${v}%")
    fi
  done
done

# --- containers ------------------------------------------------------------------------
if [[ -r "$COMPOSE_FILE" ]] && command -v docker >/dev/null 2>&1; then
  bad="$(docker compose -f "$COMPOSE_FILE" ps --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null |
    awk '$2 == "restarting" || $3 == "unhealthy" {print $1 "(" $2 ($3 ? "/" $3 : "") ")"}' | paste -sd' ' -)"
  [[ -n "$bad" ]] && CRIT+=("containers unhealthy: $bad")
fi

# --- backups ---------------------------------------------------------------------------
if [[ -d "$BACKUP_DIR" ]]; then
  marker="$BACKUP_DIR/.last-backup-ok"
  if [[ ! -f "$marker" ]]; then
    WARN+=("no successful backup recorded in $BACKUP_DIR")
  else
    age_h=$(( ($(date +%s) - $(stat -c %Y "$marker")) / 3600 ))
    (( age_h >= BACKUP_MAX_AGE_HOURS )) && WARN+=("last backup ${age_h}h ago")
  fi
  if [[ "$BACKUP_REQUIRE_OFFHOST" == "1" ]]; then
    upload="$BACKUP_DIR/.last-upload-ok"
    if [[ ! -f "$upload" ]]; then
      WARN+=("no off-host backup upload recorded (set BACKUP_S3_URI, or BACKUP_REQUIRE_OFFHOST=0)")
    else
      up_h=$(( ($(date +%s) - $(stat -c %Y "$upload")) / 3600 ))
      (( up_h >= BACKUP_MAX_AGE_HOURS )) && WARN+=("last off-host backup upload ${up_h}h ago")
    fi
  fi
fi

# --- report ----------------------------------------------------------------------------
level=0; label="ok"
(( ${#WARN[@]} )) && { level=1; label="WARNING"; }
(( ${#CRIT[@]} )) && { level=2; label="CRITICAL"; }
summary="$(printf '%s; ' "${CRIT[@]}" "${WARN[@]}" | sed 's/; $//; s/^; //')"

mkdir -p "$STATE_DIR" 2>/dev/null || STATE_DIR="${TMPDIR:-/tmp}"
state="$STATE_DIR/watchdog.state"
prev="$(cat "$state" 2>/dev/null || echo "0 0 ")"
prev_level="${prev%% *}"; rest="${prev#* }"; prev_at="${rest%% *}"; prev_sum="${rest#* }"
now="$(date +%s)"

send() {
  logger -t backplane-watchdog -p "user.$([[ $level -eq 2 ]] && echo crit || ([[ $level -eq 1 ]] && echo warning || echo notice))" -- "$1" 2>/dev/null || true
  if [[ -n "$ALERT_WEBHOOK_URL" ]] && command -v jq >/dev/null 2>&1; then
    jq -cn --arg t "$1" '{text: $t}' | curl -fsS --max-time 10 -H 'Content-Type: application/json' --data-binary @- "$ALERT_WEBHOOK_URL" >/dev/null 2>&1 || true
  fi
}

if (( level > 0 )); then
  if [[ "$level" != "$prev_level" || "$summary" != "$prev_sum" || $(( now - prev_at )) -ge $(( ALERT_REPEAT_MIN * 60 )) ]]; then
    send "Backplane Enterprise $HOST $label: $summary"
    prev_at="$now"
  fi
  printf '%s %s %s\n' "$level" "$prev_at" "$summary" >"$state"
elif [[ "$prev_level" != "0" ]]; then
  send "Backplane Enterprise $HOST recovered: all checks ok"
  printf '0 %s \n' "$now" >"$state"
fi

echo "$label${summary:+: $summary}"
exit "$level"
