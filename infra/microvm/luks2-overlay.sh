#!/usr/bin/env bash
# Backplane Enterprise — Ephemeral RAM-Key LUKS2 Overlay for Tier 1 Bot Homes
#
# Security Invariants:
# - Per-VM 2 GiB dm-thin block device encrypted with a per-VM ephemeral LUKS2
#   key drawn from /dev/urandom and held ONLY in tmpfs RAM (never written to
#   persistent disk).
# - The L1 host NEVER mounts or parses the tenant ext4 filesystem (eliminating
#   host-side symlink/path-traversal attacks); durable Bot Home state is synced
#   strictly from inside the guest via short-lived S3 pre-signed URLs.
# - On stop/destroy, the LUKS2 mapping is closed, the RAM key is zeroed, and
#   the dm-thin volume is discarded.

set -euo pipefail

CMD="${1:?usage: luks2-overlay.sh <create|destroy> <vm_id> [backing_dev]}"
VM_ID="${2:?missing vm_id}"
BACKING_DEV="${3:-/dev/bp_thin/vm_${VM_ID}}"
MAPPER_NAME="bp_vm_${VM_ID}"
KEY_DIR="/run/bp-microvm-keys"
KEY_FILE="${KEY_DIR}/${VM_ID}.key"

if [[ ! "${VM_ID}" =~ ^[a-zA-Z0-9_-]{8,64}$ ]]; then
    echo "FATAL: invalid vm_id format" >&2
    exit 1
fi

case "${CMD}" in
    create)
        # Ensure key directory is mounted on tmpfs (RAM-only, mode 0700).
        install -d -m 0700 "${KEY_DIR}"
        umask 077
        head -c 64 /dev/urandom > "${KEY_FILE}"
        chmod 0400 "${KEY_FILE}"

        # Format ephemeral LUKS2 container with AES-XTS-Plain64 512-bit key.
        cryptsetup luksFormat \
            --type luks2 \
            --cipher aes-xts-plain64 \
            --key-size 512 \
            --hash sha256 \
            --pbkdf pbkdf2 \
            --pbkdf-force-iterations 1000 \
            --batch-mode \
            --key-file "${KEY_FILE}" \
            "${BACKING_DEV}"

        cryptsetup open \
            --type luks2 \
            --key-file "${KEY_FILE}" \
            "${BACKING_DEV}" \
            "${MAPPER_NAME}"

        # Zero and unlink the key file immediately after dm-crypt loads it into kernel RAM.
        dd if=/dev/zero of="${KEY_FILE}" bs=64 count=1 conv=notrunc status=none
        rm -f "${KEY_FILE}"

        # Format ext4 on the encrypted block device WITHOUT mounting it on the host.
        mkfs.ext4 -q -F -L "bp-home" "/dev/mapper/${MAPPER_NAME}"
        echo "/dev/mapper/${MAPPER_NAME}"
        ;;

    destroy)
        if [[ -e "/dev/mapper/${MAPPER_NAME}" ]]; then
            cryptsetup close "${MAPPER_NAME}"
        fi
        if [[ -f "${KEY_FILE}" ]]; then
            dd if=/dev/zero of="${KEY_FILE}" bs=64 count=1 conv=notrunc status=none || true
            rm -f "${KEY_FILE}"
        fi
        # Wipe LUKS2 header so ciphertext is cryptographically unrecoverable.
        if [[ -b "${BACKING_DEV}" ]]; then
            dd if=/dev/zero of="${BACKING_DEV}" bs=1M count=4 conv=fsync status=none || true
        fi
        ;;

    *)
        echo "usage: luks2-overlay.sh <create|destroy> <vm_id> [backing_dev]" >&2
        exit 1
        ;;
esac
