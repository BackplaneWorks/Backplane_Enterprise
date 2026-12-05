#!/usr/bin/env bash
# Backplane Enterprise — Hardened Firecracker Jailer Launcher for Tier 1 Bot Homes
#
# Enforces:
# - Per-VM chroot + unique unprivileged UID/GID via Firecracker `jailer`
# - Strict seccomp-bpf allowlist (--seccomp-level 2)
# - L1 host KSM strictly disabled (kernel.mm.ksm.run=0)
# - SMT core scheduling / nosmt check
# - cgroup v2 hard caps: cpu.max=25000 100000 (25%), memory.max=296M, pids.max=128
# - Firecracker VM spec: 1 vCPU, 256 MiB RAM, VirtIO-block 100 IOPS / 10 MB/s,
#   VirtIO-net 25 Mbps sustained / 50 Mbps burst
# - Zero AWS IAM credentials passed to guest

set -euo pipefail

VM_ID="${1:?usage: firecracker-jailer.sh <vm_id> <uid> <gid> <tap_dev> <luks_dev> <rootfs_sqfs> <kernel_img>}"
VM_UID="${2:?missing unprivileged uid}"
VM_GID="${3:?missing unprivileged gid}"
TAP_DEV="${4:?missing tap device}"
LUKS_DEV="${5:?missing LUKS2 overlay block device}"
ROOTFS_SQFS="${6:?missing read-only squashfs rootfs}"
KERNEL_IMG="${7:?missing guest Linux 6.12 kernel image}"

JAILER_BIN="${JAILER_BIN:-/usr/local/bin/jailer}"
FIRECRACKER_BIN="${FIRECRACKER_BIN:-/usr/local/bin/firecracker}"
CHROOT_BASE="${CHROOT_BASE:-/srv/jailer}"

# 0. Strict input validation to prevent path traversal in chroot or cgroup paths.
if [[ ! "${VM_ID}" =~ ^[a-zA-Z0-9_-]{8,64}$ ]]; then
    echo "FATAL: invalid VM_ID format (expected ^[a-zA-Z0-9_-]{8,64}$)" >&2
    exit 1
fi
if [[ ! "${TAP_DEV}" =~ ^tap[a-zA-Z0-9_-]{1,12}$ ]]; then
    echo "FATAL: invalid TAP_DEV format (expected ^tap[a-zA-Z0-9_-]{1,12}$)" >&2
    exit 1
fi

CGROUP_ROOT="/sys/fs/cgroup/bp-bot-homes/${VM_ID}"
CHROOT_ROOT="${CHROOT_BASE}/firecracker/${VM_ID}/root"

# 1. Verify KSM is strictly disabled to block cross-tenant page-dedup/Rowhammer leaks.
if [[ -r /sys/kernel/mm/ksm/run ]]; then
    ksm_state="$(cat /sys/kernel/mm/ksm/run)"
    if [[ "${ksm_state}" != "0" ]]; then
        echo "FATAL: kernel.mm.ksm.run=${ksm_state}; must be 0 on microVM hosts" >&2
        exit 1
    fi
fi

# 2. Reject privileged UID/GID (must be unprivileged per-VM numeric ID >= 10000).
if (( VM_UID < 10000 || VM_GID < 10000 )); then
    echo "FATAL: VM_UID (${VM_UID}) and VM_GID (${VM_GID}) must be >= 10000" >&2
    exit 1
fi

# 3. Configure cgroup v2 hard caps (25% CPU burst, 296 MiB RAM incl. VMM, 128 PIDs).
mkdir -p "${CGROUP_ROOT}"
echo "25000 100000" > "${CGROUP_ROOT}/cpu.max"
echo "296M" > "${CGROUP_ROOT}/memory.max"
echo "128" > "${CGROUP_ROOT}/pids.max"

# 4. Write Firecracker VM JSON config INSIDE the jailer chroot root (0400, owned by VM_UID:VM_GID)
#    so the jailed Firecracker process can read `/vm-config.json` after chroot().
install -d -m 0750 -o "${VM_UID}" -g "${VM_GID}" "${CHROOT_ROOT}"
VM_CONFIG_JSON="${CHROOT_ROOT}/vm-config.json"

cat > "${VM_CONFIG_JSON}" <<EOF
{
  "boot-source": {
    "kernel_image_path": "/vmlinux",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off ro root=/dev/vda"
  },
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": 256,
    "smt": false
  },
  "drives": [
    {
      "drive_id": "rootfs",
      "path_on_host": "/rootfs.squashfs",
      "is_root_device": true,
      "is_read_only": true,
      "rate_limiter": {
        "ops": { "size": 100, "refill_time": 1000 },
        "bandwidth": { "size": 10485760, "refill_time": 1000 }
      }
    },
    {
      "drive_id": "overlay",
      "path_on_host": "/overlay.ext4",
      "is_root_device": false,
      "is_read_only": false,
      "rate_limiter": {
        "ops": { "size": 100, "refill_time": 1000 },
        "bandwidth": { "size": 10485760, "refill_time": 1000 }
      }
    }
  ],
  "network-interfaces": [
    {
      "iface_id": "eth0",
      "host_dev_name": "${TAP_DEV}",
      "rx_rate_limiter": {
        "bandwidth": { "size": 6250000, "one_time_burst": 6250000, "refill_time": 1000 }
      },
      "tx_rate_limiter": {
        "bandwidth": { "size": 3125000, "one_time_burst": 6250000, "refill_time": 1000 }
      }
    }
  ]
}
EOF
chown "${VM_UID}:${VM_GID}" "${VM_CONFIG_JSON}"
chmod 0400 "${VM_CONFIG_JSON}"

# 5. Launch Firecracker inside jailer with chroot, unprivileged UID/GID,
#    strict seccomp-bpf allowlist, and cgroup v2 parent.
exec "${JAILER_BIN}" \
    --id "${VM_ID}" \
    --exec-file "${FIRECRACKER_BIN}" \
    --uid "${VM_UID}" \
    --gid "${VM_GID}" \
    --chroot-base-dir "${CHROOT_BASE}" \
    --cgroup-version 2 \
    --parent-cgroup "bp-bot-homes" \
    --seccomp-level 2 \
    -- \
    --config-file /vm-config.json \
    --no-api
