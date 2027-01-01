#!/bin/bash
# Bake the Backplane KiCad runtime into a Cloud Hub image (run as root by Packer).
# Source: /tmp/bp-local-artifacts/backplane-kicad/<v>/backplane-kicad-linux-<arch>-<v>.tar.zst when present (operator-supplied,
# e.g. a runtime not yet published), else the GitHub release backplane-kicad-v<v> (.tar.gz). Either way the archive must match
# BACKPLANE_KICAD_SHA256 (fail closed). Installed root-owned and read-only to the VM user at <BOAT_HOME>/kicad/<v>, where the hub's
# ipc::runtime finds it, so the hub never downloads KiCad at first start.
set -euo pipefail
: "${BACKPLANE_KICAD_VERSION:?}" "${TARGET_ARCH:?}"
[[ "${BACKPLANE_KICAD_VERSION}" =~ ^[0-9][0-9A-Za-z.+-]*$ ]] || { echo "bad KiCad version" >&2; exit 1; }
[[ "${BACKPLANE_KICAD_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || { echo "backplane_kicad_sha256_<arch> must be pinned" >&2; exit 1; }
V="${BACKPLANE_KICAD_VERSION}"
HOME_KICAD=/var/lib/backplane/home/kicad
DEST="${HOME_KICAD}/${V}"
WORK="$(mktemp -d /var/tmp/bp-kicad.XXXXXX)"
trap 'rm -rf "${WORK}"' EXIT

LOCAL="/tmp/bp-local-artifacts/backplane-kicad/${V}/backplane-kicad-linux-${TARGET_ARCH}-${V}.tar.zst"
if [ -f "${LOCAL}" ]; then
  ARCHIVE="${LOCAL}"
else
  ARCHIVE="${WORK}/kicad.tar.gz"
  curl --fail --silent --show-error --location --proto '=https' \
    "https://github.com/BackplaneWorks/Backplane_KiCad/releases/download/backplane-kicad-v${V}/backplane-kicad-linux-${TARGET_ARCH}-${V}.tar.gz" -o "${ARCHIVE}"
fi
echo "${BACKPLANE_KICAD_SHA256}  ${ARCHIVE}" | sha256sum -c -

# Refuse absolute paths and parent links in the archive before unpacking.
case "${ARCHIVE}" in *.zst) LIST() { zstd -dc "${ARCHIVE}" | tar -t; }; UNPACK() { zstd -dc "${ARCHIVE}" | tar -x --no-same-owner --no-same-permissions -C "$1"; } ;;
                     *)     LIST() { tar -tzf "${ARCHIVE}"; };          UNPACK() { tar -xzf "${ARCHIVE}" --no-same-owner --no-same-permissions -C "$1"; } ;; esac
if LIST | grep -Eq '(^/|(^|/)\.\.(/|$))'; then echo "unsafe path in KiCad archive" >&2; exit 1; fi
mkdir -p "${WORK}/x"
UNPACK "${WORK}/x"
CLI="$(find "${WORK}/x" -maxdepth 4 -path '*/bin/kicad-cli' -type f | head -n 1)"
[ -n "${CLI}" ] || { echo "no bin/kicad-cli in KiCad archive" >&2; exit 1; }
ROOT="$(dirname "$(dirname "${CLI}")")"

install -d -o boat -g boat -m 0750 "${HOME_KICAD}"
rm -rf "${DEST}"
mv "${ROOT}" "${DEST}"
chown -R root:root "${DEST}"
chmod -R u+rwX,go+rX,go-w "${DEST}"
# Seal check: the VM user runs it from where the hub looks, headless.
runuser -u boat -- env HOME=/var/lib/backplane "${DEST}/bin/kicad-cli" version
echo "Backplane KiCad ${V} installed at ${DEST}"
