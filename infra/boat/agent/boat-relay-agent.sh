#!/usr/bin/env bash
set -euo pipefail

# Backplane Enterprise Managed VM Outbound mTLS Relay Agent
# Dials outbound TLS 1.3 + mutual TLS (client X.509 cert with SPIFFE SAN URI
# spiffe://backplane.enterprise/tenant/<tenant_id>/vm/<vm_id>, lifetime <=24h)
# to bp-ent-relay. Never opens inbound listening ports and never requires Tailscale.

CONFIG_FILE="${BOAT_CONFIG_FILE:-/etc/backplane-boat/config.env}"
if [[ -f "${CONFIG_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${CONFIG_FILE}"
fi

ENROLL_ENV_FILE="${ENROLL_ENV_FILE:-/etc/backplane-boat/enroll.env}"
RELAY_MTLS_URL="${RELAY_MTLS_URL:?RELAY_MTLS_URL must be set (e.g. wss://relay.example.com:8443/v1/relay/boat/connect)}"
CERT_DIR="${CERT_DIR:-/etc/backplane-boat/certs}"
CA_CERT="${CERT_DIR}/ca.pem"
DEVICE_CERT="${CERT_DIR}/device.crt"
DEVICE_KEY="${CERT_DIR}/device.key"
LOCAL_HUB_URL="${LOCAL_HUB_URL:-http://127.0.0.1:3798}"
PEER_LISTEN_ADDR="${PEER_LISTEN_ADDR:-127.0.0.1:3799}"
# The hub's own credential. With it the assigned person's phone reaches this hub
# through the control plane (/v1/relay/hub/<vm>/...); empty turns that off.
HUB_TOKEN_FILE="${HUB_TOKEN_FILE-${BOAT_HOME:-/var/lib/backplane/home}/token}"
MODE="${1:-run}"

derive_mtls_api_url() {
  local ws_url="$1"
  if [[ "${ws_url}" != wss://* ]]; then
    echo "vm-relay-agent: RELAY_MTLS_URL must use wss:// to derive RELAY_MTLS_API_URL" >&2
    exit 1
  fi
  local rest="${ws_url#wss://}"
  local authority="${rest%%/*}"
  if [[ -z "${authority}" ]]; then
    echo "vm-relay-agent: invalid RELAY_MTLS_URL authority" >&2
    exit 1
  fi
  printf 'https://%s' "${authority}"
}

require_certs() {
  for f in "${CA_CERT}" "${DEVICE_CERT}" "${DEVICE_KEY}"; do
    if [[ ! -r "${f}" ]]; then
      echo "vm-relay-agent: missing required mTLS credential file: ${f}" >&2
      exit 1
    fi
  done
}

enroll_cert() {
  if [[ -z "${ENROLLMENT_TOKEN:-}" && -r "${ENROLL_ENV_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${ENROLL_ENV_FILE}"
  fi
  local enroll_tok="${ENROLLMENT_TOKEN:?ENROLLMENT_TOKEN must be set for enrollment}"
  local api_url="${RELAY_API_URL:?RELAY_API_URL must be set for enrollment}"
  local vm_id="${VM_ID:?VM_ID must be set for enrollment}"

  mkdir -p "${CERT_DIR}"
  chmod 0700 "${CERT_DIR}"

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  local new_key="${tmp_dir}/device.key"
  local new_csr="${tmp_dir}/device.csr"
  local req_json="${tmp_dir}/enroll-req.json"
  local resp_json="${tmp_dir}/enroll-resp.json"

  openssl ecparam -name prime256v1 -genkey -noout -out "${new_key}"
  chmod 0600 "${new_key}"
  openssl req -new -key "${new_key}" -subj "/CN=vm-${vm_id}" -out "${new_csr}"

  ENROLLMENT_TOKEN="${enroll_tok}" jq -n --rawfile csr "${new_csr}" \
    '{enrollmentToken: $ENV.ENROLLMENT_TOKEN, csrPem: $csr, ttlSecs: 86400}' > "${req_json}"

  local curl_ca=()
  if [[ -n "${ENROLL_CA_CERT:-}" ]]; then
    if [[ ! -r "${ENROLL_CA_CERT}" ]]; then
      echo "vm-relay-agent: ENROLL_CA_CERT is not readable: ${ENROLL_CA_CERT}" >&2
      exit 1
    fi
    curl_ca=(--cacert "${ENROLL_CA_CERT}")
  fi

  local max_attempts="${ENROLL_MAX_ATTEMPTS:-5}"
  local retry_delay="${ENROLL_RETRY_DELAY_SECS:-5}"
  local attempt=1
  while true; do
    if curl --fail --silent --show-error \
      "${curl_ca[@]}" \
      -X POST "${api_url%/}/v1/relay/boat/enroll" \
      -H "Content-Type: application/json" \
      --data-binary "@${req_json}" \
      -o "${resp_json}"; then
      break
    fi
    if (( attempt >= max_attempts )); then
      echo "vm-relay-agent: enrollment failed after ${attempt} attempts; preserving ${ENROLL_ENV_FILE} for retry" >&2
      exit 1
    fi
    echo "vm-relay-agent: enrollment attempt ${attempt}/${max_attempts} failed; retrying in ${retry_delay}s" >&2
    attempt=$((attempt + 1))
    sleep "${retry_delay}"
  done

  jq -er '.caCertPem' "${resp_json}" > "${CA_CERT}"
  jq -er '.certPem' "${resp_json}" > "${DEVICE_CERT}"
  cp "${new_key}" "${DEVICE_KEY}"
  chmod 0644 "${CA_CERT}"
  chmod 0640 "${DEVICE_CERT}"
  chmod 0600 "${DEVICE_KEY}"
  # The token is spent: a power cut now must not lose what it bought.
  sync -f "${CERT_DIR}"
  if [[ -f "${ENROLL_ENV_FILE}" ]]; then
    rm -f "${ENROLL_ENV_FILE}" || true
  fi
  echo "vm-relay-agent: enrolled <=24h mTLS device certificate via local CSR"
}

renew_cert() {
  require_certs
  # mTLS renewal talks directly to the mTLS listener (POST /v1/relay/boat/renew)
  # using a locally generated ECDSA P-256 keypair + CSR so the private key
  # NEVER leaves the VM.
  if [[ -z "${RELAY_MTLS_API_URL:-}" ]]; then
    RELAY_MTLS_API_URL="$(derive_mtls_api_url "${RELAY_MTLS_URL}")"
  fi
  VM_ID="${VM_ID:?VM_ID must be set}"

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  local next_key="${tmp_dir}/device.key.next"
  local next_csr="${tmp_dir}/device.csr"
  local payload_json="${tmp_dir}/req.json"
  local resp_json="${tmp_dir}/resp.json"

  openssl ecparam -name prime256v1 -genkey -noout -out "${next_key}"
  chmod 0600 "${next_key}"
  openssl req -new -key "${next_key}" -subj "/CN=vm-${VM_ID}" -out "${next_csr}"

  jq -n --rawfile csr "${next_csr}" '{csrPem: $csr, ttlSecs: 86400}' > "${payload_json}"

  curl --fail --silent --show-error \
    --tlsv1.3 \
    --cacert "${CA_CERT}" \
    --cert "${DEVICE_CERT}" \
    --key "${DEVICE_KEY}" \
    -X POST "${RELAY_MTLS_API_URL%/}/v1/relay/boat/renew" \
    -H "Content-Type: application/json" \
    --data-binary "@${payload_json}" \
    -o "${resp_json}"

  local next_crt="${CERT_DIR}/device.crt.next"
  local installed_key="${CERT_DIR}/device.key.next"
  jq -er '.certPem' "${resp_json}" > "${next_crt}"
  cp "${next_key}" "${installed_key}"
  chmod 0640 "${next_crt}"
  chmod 0600 "${installed_key}"
  mv "${next_crt}" "${DEVICE_CERT}"
  mv "${installed_key}" "${DEVICE_KEY}"
  echo "vm-relay-agent: renewed <=24h mTLS device certificate via local CSR"
}

# At every boot after the first: make sure this VM holds a certificate it can
# dial in with. One that is still valid is renewed now (the timer may be hours
# away and the certificate nearly over). One that has run out, as after a stop
# of more than a day, cannot renew itself: the control plane put a single-use
# enrollment token into this instance's user data when it started it again,
# and that is traded for a new certificate. Runs as root (it reads the
# instance metadata and hands the token to the VM user); a first boot, with no
# certificate yet, is left to cloud-init.
ensure_cert() {
  if [[ ! -s "${DEVICE_CERT}" ]]; then
    echo "vm-relay-agent: no certificate yet; first boot enrolls from cloud-init"
    return 0
  fi
  local as_vm_user=()
  if [[ "$(id -u)" == 0 ]]; then
    as_vm_user=(runuser -u "${VM_USER:-boat}" --)
  fi
  if openssl x509 -in "${DEVICE_CERT}" -noout -checkend 300 >/dev/null 2>&1; then
    local attempt
    for attempt in 1 2 3; do
      if "${as_vm_user[@]}" "$0" renew; then
        return 0
      fi
      sleep 5
    done
    echo "vm-relay-agent: renewal failed; trying the enrollment token of this start" >&2
  else
    echo "vm-relay-agent: certificate has run out; enrolling with the token of this start"
  fi

  local imds="${IMDS_URL:-http://169.254.169.254}"
  local imds_token user_data enroll_tok
  imds_token="$(curl --fail --silent --show-error --max-time 5 -X PUT \
    -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' "${imds}/latest/api/token")"
  user_data="$(curl --fail --silent --show-error --max-time 5 \
    -H "X-aws-ec2-metadata-token: ${imds_token}" "${imds}/latest/user-data")"
  enroll_tok="$(printf '%s\n' "${user_data}" | sed -n 's/^[[:space:]]*ENROLLMENT_TOKEN=\([A-Za-z0-9_-]\{1,200\}\)[[:space:]]*$/\1/p' | head -n 1)"
  if [[ -z "${enroll_tok}" ]]; then
    echo "vm-relay-agent: this start carries no enrollment token; stop and wake the remote hub again" >&2
    exit 1
  fi
  # In the environment (runuser keeps it), never on a command line.
  ENROLLMENT_TOKEN="${enroll_tok}" "${as_vm_user[@]}" "$0" enroll
}

run_tunnel() {
  require_certs
  if [[ "${RELAY_MTLS_URL}" != wss://* ]]; then
    echo "vm-relay-agent: RELAY_MTLS_URL must use wss:// (TLS 1.3 + mTLS required)" >&2
    exit 1
  fi

  if command -v bp-ent-relay >/dev/null 2>&1; then
    echo "vm-relay-agent: dialing outbound TLS 1.3 mTLS tunnel to ${RELAY_MTLS_URL}"
    exec bp-ent-relay boat-agent \
      --relay-url "${RELAY_MTLS_URL}" \
      --ca-cert "${CA_CERT}" \
      --client-cert "${DEVICE_CERT}" \
      --client-key "${DEVICE_KEY}" \
      --local-hub "${LOCAL_HUB_URL}" \
      --peer-listen "${PEER_LISTEN_ADDR}" \
      --hub-token-file "${HUB_TOKEN_FILE}"
  fi

  echo "vm-relay-agent: bp-ent-relay binary is required for mTLS tunnel" >&2
  exit 127
}

case "${MODE}" in
  enroll)
    enroll_cert
    ;;
  run)
    run_tunnel
    ;;
  renew)
    renew_cert
    ;;
  ensure-cert)
    ensure_cert
    ;;
  *)
    echo "Usage: $0 {enroll|run|renew|ensure-cert}" >&2
    exit 2
    ;;
esac
