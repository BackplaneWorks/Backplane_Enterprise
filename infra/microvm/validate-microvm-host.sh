#!/usr/bin/env bash
# Automated security & syntax validation for Tier 1 Bot Home microVM host infra
# and Terraform module.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MICROVM_DIR="${ROOT_DIR}/infra/microvm"
TF_DIR="${ROOT_DIR}/infra/terraform/aws/modules/microvm-host"

echo "[1/6] Checking bash syntax on microVM host scripts..."
bash -n "${MICROVM_DIR}/firecracker-jailer.sh"
bash -n "${MICROVM_DIR}/luks2-overlay.sh"
bash -n "${MICROVM_DIR}/validate-microvm-host.sh"

echo "[2/6] Verifying nftables isolation invariants..."
NFT_FILE="${MICROVM_DIR}/nftables-microvm.nft"
grep -q 'iifname "tap\*" oifname "tap\*" counter drop' "${NFT_FILE}"
grep -q '10\.0\.0\.0/8' "${NFT_FILE}"
grep -q '172\.16\.0\.0/12' "${NFT_FILE}"
grep -q '192\.168\.0\.0/16' "${NFT_FILE}"
grep -q '169\.254\.169\.254/32' "${NFT_FILE}"
grep -q 'fd00:ec2::254/128' "${NFT_FILE}"
if command -v nft >/dev/null 2>&1; then
    if [[ "$(id -u)" -eq 0 ]]; then
        nft -c -f "${NFT_FILE}"
    else
        echo "  (skipping live 'nft -c' check: requires root/CAP_NET_ADMIN)"
    fi
fi

echo "[3/6] Verifying Firecracker jailer hardening invariants..."
JAILER_SH="${MICROVM_DIR}/firecracker-jailer.sh"
grep -q '\[a-zA-Z0-9_-\]{8,64}' "${JAILER_SH}"
grep -q '\^tap\[a-zA-Z0-9_-\]{1,12}' "${JAILER_SH}"
grep -q -- '--config-file /vm-config.json' "${JAILER_SH}"
grep -q 'ksm/run' "${JAILER_SH}"
grep -q -- '--seccomp-level 2' "${JAILER_SH}"
grep -q -- '--chroot-base-dir' "${JAILER_SH}"
grep -q '25000 100000' "${JAILER_SH}"
grep -q '296M' "${JAILER_SH}"
grep -q '128' "${JAILER_SH}"
grep -q '"mem_size_mib": 256' "${JAILER_SH}"
grep -q 'stage_file_ro "\${KERNEL_IMG}" "\${CHROOT_ROOT}/vmlinux"' "${JAILER_SH}"
grep -q 'stage_file_ro "\${ROOTFS_SQFS}" "\${CHROOT_ROOT}/rootfs.squashfs"' "${JAILER_SH}"
grep -q 'mknod "\${CHROOT_ROOT}/overlay.ext4" b' "${JAILER_SH}"

echo "[4/6] Verifying LUKS2 ephemeral overlay invariants (RAM-only key, zero host mount)..."
LUKS_SH="${MICROVM_DIR}/luks2-overlay.sh"
grep -q 'cryptsetup luksFormat' "${LUKS_SH}"
grep -q '/dev/urandom' "${LUKS_SH}"
grep -q 'dd if=/dev/zero' "${LUKS_SH}"
if grep -Eq '^[[:space:]]*mount[[:space:]]' "${LUKS_SH}"; then
    echo "FAIL: luks2-overlay.sh must never mount tenant filesystems on the host" >&2
    exit 1
fi

echo "[5/6] Verifying Terraform microvm-host module invariants..."
TF_MAIN="${TF_DIR}/main.tf"
grep -q 'nested_virtualization = "enabled"' "${TF_MAIN}"
grep -q 'r8g.metal-24xl' "${TF_MAIN}"
grep -q 'http_tokens                 = "required"' "${TF_MAIN}"
grep -q 'http_put_response_hop_limit = 1' "${TF_MAIN}"
grep -q 'encrypted             = true' "${TF_MAIN}"
if command -v terraform >/dev/null 2>&1; then
    (cd "${TF_DIR}" && terraform fmt -check && terraform init -backend=false >/dev/null && terraform validate)
fi

echo "[6/6] Verifying zero legacy branding in microVM infra & Terraform..."
if grep -Rni '\bboat\b' "${MICROVM_DIR}" "${TF_DIR}"; then
    echo "FAIL: legacy branding found in microVM infra or Terraform" >&2
    exit 1
fi

echo "PASS: All microVM host isolation and Terraform checks succeeded."
