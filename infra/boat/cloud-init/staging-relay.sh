#!/bin/sh
# The staging AMI predates guest readiness receipts. Install the relay from
# this control-plane release only after device enrollment and hash verification.
set -eu
endpoint=$(sed -n 's/^RELAY_MTLS_API_URL=//p' /etc/backplane-boat/config.env)
cd /etc/backplane-boat/certs
tmp=$(mktemp /usr/local/bin/relay.XXXXXXXX)
trap 'unlink "$tmp" 2>/dev/null || true' EXIT
curl --fail --silent --show-error --retry 4 --max-time 90 --tlsv1.3 \
  --cert device.crt --key device.key --cacert ca.pem \
  "${endpoint:?}/v1/staging/relay" -o "$tmp"
printf '%s  %s\n' "$1" "$tmp" | sha256sum -c -
chmod 0755 "$tmp"
mv "$tmp" /usr/local/bin/bp-ent-relay
systemctl daemon-reload
systemctl try-restart bp-boat-relay-agent bp-vm-secrets-sync bp-vm-pairing
