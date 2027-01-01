#!/usr/bin/env bash
set -euo pipefail

# Containerized Boat VM entrypoint:
# 1. Enrolls a <=24h mTLS certificate via single-use ENROLLMENT_TOKEN on first boot.
# 2. Starts local backplane-hub (--no-tailscale, loopback only).
# 3. Starts outbound TLS 1.3 mTLS relay agent (bp-ent-relay boat-agent).
# 4. Renews the device certificate every 18 hours.
# 5. Keeps the credentials the person granted this remote hub in sync.

CERT_DIR="${CERT_DIR:-/etc/backplane-boat/certs}"
BOAT_HOME="${BOAT_HOME:-/var/lib/backplane-boat/home}"
BOAT_PORT="${BOAT_PORT:-3798}"
RENEW_INTERVAL_SECS="${RENEW_INTERVAL_SECS:-64800}"

mkdir -p "${BOAT_HOME}" "${CERT_DIR}"

if [[ ! -f "${CERT_DIR}/device.crt" || ! -f "${CERT_DIR}/device.key" || ! -f "${CERT_DIR}/ca.pem" ]]; then
  /usr/local/bin/boat-relay-agent.sh enroll
fi

# Credentials the person granted this remote hub (Workspace -> Machines):
# fetched over this VM's own mTLS certificate into ${BOAT_HOME}/secrets/api.env
# (agents load it; re-read live) and, for the agent CLIs' own sign-in
# variables, into PROVIDER_ENV_FILE, which the hub starts with.
PROVIDER_ENV_FILE="${PROVIDER_ENV_FILE:-/var/lib/backplane-boat/provider.env}"
SECRETS_SYNC_INTERVAL_SECS="${SECRETS_SYNC_INTERVAL_SECS:-60}"
CONFIG_SYNC_INTERVAL_SECS="${CONFIG_SYNC_INTERVAL_SECS:-60}"
RELAY_MTLS_API_URL="${RELAY_MTLS_API_URL:-}"
secrets_sync() {
  bp-ent-relay vm-secrets-sync \
    --api-url "${RELAY_MTLS_API_URL}" \
    --ca-cert "${CERT_DIR}/ca.pem" \
    --client-cert "${CERT_DIR}/device.crt" \
    --client-key "${CERT_DIR}/device.key" \
    --home "${BOAT_HOME}" \
    --provider-env "${PROVIDER_ENV_FILE}" \
    --applied-stamp "${PROVIDER_ENV_FILE}.applied" \
    --exit-on-provider-change "$@"
}
if [[ -n "${RELAY_MTLS_API_URL}" ]]; then
  # First boot must not hang on the control plane: a failed sync is retried below.
  secrets_sync || [[ $? -eq 10 ]] || echo "entrypoint: credential sync failed; will retry" >&2
  if [[ -r "${PROVIDER_ENV_FILE}" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${PROVIDER_ENV_FILE}"
    set +a
  fi
  # Record what the hub is about to start with. Until this matches the file,
  # every sync asks for a restart, so one owed to a killed sync is not lost.
  bp-ent-relay vm-secrets-applied \
    --provider-env "${PROVIDER_ENV_FILE}" \
    --applied-stamp "${PROVIDER_ENV_FILE}.applied"
fi

backplane-hub \
  --home "${BOAT_HOME}" \
  --port "${BOAT_PORT}" \
  --host 127.0.0.1 \
  --no-tailscale \
  --foreground &
HUB_PID=$!

SYNC_PID=""
CONFIG_SYNC_PID=""
if [[ -n "${RELAY_MTLS_API_URL}" ]]; then
  (
    # Exit code 10: an agent sign-in variable changed. The hub only reads its
    # environment at start, so stop it; the container's restart policy brings
    # it back with the new sign-in (threads and state live in BOAT_HOME).
    secrets_sync --watch "${SECRETS_SYNC_INTERVAL_SECS}"
    if [[ $? -eq 10 ]]; then
      echo "entrypoint: agent sign-in changed; restarting the hub to apply it" >&2
      kill "${HUB_PID}" 2>/dev/null || true
    fi
  ) &
  SYNC_PID=$!

  bp-ent-relay vm-config-sync \
    --api-url "${RELAY_MTLS_API_URL}" \
    --ca-cert "${CERT_DIR}/ca.pem" \
    --client-cert "${CERT_DIR}/device.crt" \
    --client-key "${CERT_DIR}/device.key" \
    --home "${BOAT_HOME}" \
    --watch "${CONFIG_SYNC_INTERVAL_SECS}" &
  CONFIG_SYNC_PID=$!
fi

/usr/local/bin/boat-relay-agent.sh run &
AGENT_PID=$!

(
  while true; do
    sleep "${RENEW_INTERVAL_SECS}"
    /usr/local/bin/boat-relay-agent.sh renew || true
  done
) &
RENEW_PID=$!

cleanup() {
  kill ${SYNC_PID:+"${SYNC_PID}"} ${CONFIG_SYNC_PID:+"${CONFIG_SYNC_PID}"} "${RENEW_PID}" "${AGENT_PID}" "${HUB_PID}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait -n "${HUB_PID}" "${AGENT_PID}"
