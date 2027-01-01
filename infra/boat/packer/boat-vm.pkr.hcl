packer {
  required_version = ">= 1.10.0"
  required_plugins {
    amazon = {
      version = ">= 1.3.0"
      source  = "github.com/hashicorp/amazon"
    }
  }
}

variable "aws_region" {
  type    = string
  default = "us-east-2"
}

# Cloud Hubs run on x86_64 (t3.large), and the Backplane KiCad runtime is published for linux-x86_64 only.
variable "instance_type" {
  type    = string
  default = "c7i.large"
}

variable "architecture" {
  type    = string
  default = "amd64"
}

variable "backplane_hub_version" {
  type    = string
  default = "latest"
}

variable "backplane_hub_sha256_x86_64" {
  type    = string
  default = ""
}

variable "backplane_hub_sha256_aarch64" {
  type    = string
  default = ""
}

variable "bp_ent_relay_version" {
  type    = string
  default = "latest"
}

variable "bp_ent_relay_sha256_x86_64" {
  type    = string
  default = ""
}

variable "bp_ent_relay_sha256_aarch64" {
  type    = string
  default = ""
}

variable "backplane_cli_version" {
  type    = string
  default = "latest"
}

variable "backplane_cli_sha256_x86_64" {
  type    = string
  default = ""
}

variable "backplane_cli_sha256_aarch64" {
  type    = string
  default = ""
}

variable "backplane_kicad_version" {
  type    = string
  default = "10.99.0-bp.17.4"
}

# SHA-256 of the KiCad runtime archive actually used (fail closed when empty). It is taken from
# local_artifact_dir/backplane-kicad/<v>/backplane-kicad-linux-<arch>-<v>.tar.zst when that file exists, else
# downloaded from the GitHub release backplane-kicad-v<v> (.tar.gz). Installed by scripts/install-kicad.sh.
variable "backplane_kicad_sha256_x86_64" {
  type    = string
  default = ""
}

# Provenance written to the image manifest (free text, e.g. "local runtime build from source aa7c2c72"). No secrets.
variable "backplane_kicad_source" {
  type    = string
  default = ""
}

# Commits the hub/CLI (Backplane) and relay (Enterprise) binaries were built from: manifest and AMI tags.
variable "backplane_source_commit" {
  type    = string
  default = ""
}

variable "enterprise_source_commit" {
  type    = string
  default = ""
}

variable "solidcraft_version" {
  type    = string
  default = "0.67.0"
}

variable "solidcraft_sha256_x86_64" {
  type    = string
  default = "2ba532dc2e8a245bf36a0045bb0cc8d110143066a9a89509fdda2c2f0b7f1230"
}

variable "solidcraft_sha256_aarch64" {
  type    = string
  default = "3784a1ad8fdfd9e0641e7b06826ec3f25cd497b8891d2c33b7371651e69b6620"
}

variable "backplane_release_base_url" {
  type    = string
  default = "https://releases.backplane.works"
}

# A folder on the machine running Packer laid out like the release host
# (backplane-hub/<version>/backplane-hub-<version>-linux-<arch>, likewise
# backplane/ and bp-ent-relay/). When set, the binaries are uploaded from it
# instead of downloaded; the SHA-256 pins are checked either way.
variable "local_artifact_dir" {
  type    = string
  default = ""
}

# Claude Code, the agent CLI a hub's bots run. "" leaves it out of the image.
variable "claude_code_version" {
  type    = string
  default = "stable"
}

# Antigravity CLI (agy), installed via its official SHA-512-verified bootstrapper. "" leaves it out of the image.
variable "install_antigravity_cli" {
  type    = string
  default = "1"
}

# Codex CLI (+ codex-code-mode-host), pinned by release tag and SHA-256. "" leaves it out of the image.
variable "codex_version" {
  type    = string
  default = "rust-v0.170.0"
}

variable "codex_sha256_x86_64" {
  type    = string
  default = "d054916ccd28a53820376b8d2f7c875184ca8f40fcd44bbabeb8ee240ce247f5"
}

variable "codex_sha256_aarch64" {
  type    = string
  default = "0da6b061f6b5223901a5a73e841bd1466596e2ef620d68823360febed2ff7ebc"
}

variable "codex_host_sha256_x86_64" {
  type    = string
  default = "18ab29d970586890085c3eba1d55068fd66262154855e51a54f3708522fa4dc5"
}

variable "codex_host_sha256_aarch64" {
  type    = string
  default = "8ae871c5d494aa5842fff37adbbac9ca586b0c8af40d80d90feb8d1e10f86a59"
}

variable "root_volume_gb" {
  type    = number
  default = 60
}

locals {
  release_base_url = var.local_artifact_dir == "" ? var.backplane_release_base_url : "file:///tmp/bp-local-artifacts"
}

source "amazon-ebs" "boat_vm" {
  ami_name        = "backplane-enterprise-vm-{{timestamp}}"
  ami_description = "Managed Backplane Enterprise Remote Hub VM (backplane-hub + bp-ent-relay + SolidCraft + Zero-Tailscale Outbound mTLS Agent)"
  instance_type   = var.instance_type
  region          = var.aws_region
  ssh_username    = "ubuntu"
  ebs_optimized   = true
  # The root volume is launched encrypted (launch_block_device_mappings below), so the image is too:
  # no encrypt_boot, which would build a second, copied image.
  # The build instance takes SSH only from the machine running Packer.
  temporary_security_group_source_public_ip = true

  source_ami_filter {
    filters = {
      name                = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-${var.architecture}-server-*"
      root-device-type    = "ebs"
      virtualization-type = "hvm"
    }
    most_recent = true
    owners      = ["099720109477"] # Canonical
  }

  launch_block_device_mappings {
    device_name           = "/dev/sda1"
    volume_size           = var.root_volume_gb
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  tags = {
    Name                   = "backplane-enterprise-vm"
    BackplaneHubVersion    = var.backplane_hub_version
    BackplaneCliVersion    = var.backplane_cli_version
    BackplaneRelayVersion  = var.bp_ent_relay_version
    BackplaneKiCadVersion  = var.backplane_kicad_version
    SolidCraftVersion      = var.solidcraft_version
    BackplaneSourceCommit  = var.backplane_source_commit
    EnterpriseSourceCommit = var.enterprise_source_commit
    ZeroTailscaleMtlsRelay = "true"
  }
}

build {
  name    = "backplane-managed-vm"
  sources = ["source.amazon-ebs.boat_vm"]

  provisioner "shell" {
    inline = ["mkdir -p /tmp/bp-local-artifacts"]
  }

  provisioner "file" {
    source      = var.local_artifact_dir == "" ? "${path.root}/no-local-artifacts/" : "${trimsuffix(var.local_artifact_dir, "/")}/"
    destination = "/tmp/bp-local-artifacts"
  }

  provisioner "file" {
    source      = "${path.root}/../agent/boat-relay-agent.sh"
    destination = "/tmp/boat-relay-agent.sh"
  }

  provisioner "file" {
    source      = "${path.root}/../agent/ensure-uberbot.py"
    destination = "/tmp/ensure-uberbot.py"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-uberbot.service"
    destination = "/tmp/bp-vm-uberbot.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-boat-hub.service"
    destination = "/tmp/bp-boat-hub.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-boat-relay-agent.service"
    destination = "/tmp/bp-boat-relay-agent.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-boat-cert-renew.service"
    destination = "/tmp/bp-boat-cert-renew.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-boat-cert-renew.timer"
    destination = "/tmp/bp-boat-cert-renew.timer"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-secrets-sync.service"
    destination = "/tmp/bp-vm-secrets-sync.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-config-sync.service"
    destination = "/tmp/bp-vm-config-sync.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-pairing.service"
    destination = "/tmp/bp-vm-pairing.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-cert-ensure.service"
    destination = "/tmp/bp-vm-cert-ensure.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-imds-guard.service"
    destination = "/tmp/bp-vm-imds-guard.service"
  }

  provisioner "file" {
    source      = "${path.root}/../imds-guard.nft"
    destination = "/tmp/imds-guard.nft"
  }

  provisioner "file" {
    source      = "${path.root}/scripts/install-kicad.sh"
    destination = "/tmp/install-kicad.sh"
  }

  provisioner "file" {
    source      = "${path.root}/../agent/hub-update.py"
    destination = "/tmp/hub-update.py"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-hub-update.service"
    destination = "/tmp/bp-hub-update.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-hub-update.timer"
    destination = "/tmp/bp-hub-update.timer"
  }

  provisioner "shell" {
    inline_shebang = "/bin/bash -e"
    environment_vars = [
      "BACKPLANE_HUB_VERSION=${var.backplane_hub_version}",
      "BACKPLANE_HUB_SHA256=${var.architecture == "arm64" ? var.backplane_hub_sha256_aarch64 : var.backplane_hub_sha256_x86_64}",
      "BACKPLANE_CLI_VERSION=${var.backplane_cli_version}",
      "BACKPLANE_CLI_SHA256=${var.architecture == "arm64" ? var.backplane_cli_sha256_aarch64 : var.backplane_cli_sha256_x86_64}",
      "BP_ENT_RELAY_VERSION=${var.bp_ent_relay_version}",
      "BP_ENT_RELAY_SHA256=${var.architecture == "arm64" ? var.bp_ent_relay_sha256_aarch64 : var.bp_ent_relay_sha256_x86_64}",
      "BACKPLANE_KICAD_VERSION=${var.backplane_kicad_version}",
      "BACKPLANE_KICAD_SHA256=${var.architecture == "arm64" ? "" : var.backplane_kicad_sha256_x86_64}",
      "BACKPLANE_KICAD_SOURCE=${var.backplane_kicad_source}",
      "BACKPLANE_SOURCE_COMMIT=${var.backplane_source_commit}",
      "ENTERPRISE_SOURCE_COMMIT=${var.enterprise_source_commit}",
      "BACKPLANE_RELEASE_BASE_URL=${local.release_base_url}",
      "CLAUDE_CODE_VERSION=${var.claude_code_version}",
      "INSTALL_ANTIGRAVITY_CLI=${var.install_antigravity_cli}",
      "CODEX_VERSION=${var.codex_version}",
      "CODEX_SHA256=${var.architecture == "arm64" ? var.codex_sha256_aarch64 : var.codex_sha256_x86_64}",
      "CODEX_HOST_SHA256=${var.architecture == "arm64" ? var.codex_host_sha256_aarch64 : var.codex_host_sha256_x86_64}",
      "SOLIDCRAFT_VERSION=${var.solidcraft_version}",
      "TARGET_ARCH=${var.architecture == "arm64" ? "aarch64" : "x86_64"}",
      "SOLIDCRAFT_SHA256=${var.architecture == "arm64" ? var.solidcraft_sha256_aarch64 : var.solidcraft_sha256_x86_64}",
    ]
    inline = [
      "set -euo pipefail",
      "sudo apt-get update",
      "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl jq openssl git xvfb socat ufw unattended-upgrades zstd python3-cbor2",
      # Install SHA-256 verified backplane-hub binary (fail closed if pin is missing or mismatched).
      "test -n \"$${BACKPLANE_HUB_SHA256}\" || { echo 'backplane_hub_sha256_<arch> must be pinned' >&2; exit 1; }",
      "HUB_BIN=\"backplane-hub-$${BACKPLANE_HUB_VERSION}-linux-$${TARGET_ARCH}\"",
      "curl --fail --silent --show-error --location \"$${BACKPLANE_RELEASE_BASE_URL%/}/backplane-hub/$${BACKPLANE_HUB_VERSION}/$${HUB_BIN}\" -o /tmp/backplane-hub",
      "echo \"$${BACKPLANE_HUB_SHA256}  /tmp/backplane-hub\" | sha256sum -c -",
      "sudo install -o root -g root -m 0755 /tmp/backplane-hub /usr/local/bin/backplane-hub",
      "rm -f /tmp/backplane-hub",
      # Install SHA-256 verified backplane CLI binary (>= 8e2fc1226d for --over-link pairing; fail closed if pin is missing or mismatched).
      "test -n \"$${BACKPLANE_CLI_SHA256}\" || { echo 'backplane_cli_sha256_<arch> must be pinned' >&2; exit 1; }",
      "CLI_BIN=\"backplane-$${BACKPLANE_CLI_VERSION}-linux-$${TARGET_ARCH}\"",
      "curl --fail --silent --show-error --location \"$${BACKPLANE_RELEASE_BASE_URL%/}/backplane/$${BACKPLANE_CLI_VERSION}/$${CLI_BIN}\" -o /tmp/backplane",
      "echo \"$${BACKPLANE_CLI_SHA256}  /tmp/backplane\" | sha256sum -c -",
      "sudo install -o root -g root -m 0755 /tmp/backplane /usr/local/bin/backplane",
      "rm -f /tmp/backplane",
      # Install SHA-256 verified bp-ent-relay binary (fail closed if pin is missing or mismatched).
      "test -n \"$${BP_ENT_RELAY_SHA256}\" || { echo 'bp_ent_relay_sha256_<arch> must be pinned' >&2; exit 1; }",
      "RELAY_BIN=\"bp-ent-relay-$${BP_ENT_RELAY_VERSION}-linux-$${TARGET_ARCH}\"",
      "curl --fail --silent --show-error --location \"$${BACKPLANE_RELEASE_BASE_URL%/}/bp-ent-relay/$${BP_ENT_RELAY_VERSION}/$${RELAY_BIN}\" -o /tmp/bp-ent-relay",
      "echo \"$${BP_ENT_RELAY_SHA256}  /tmp/bp-ent-relay\" | sha256sum -c -",
      "sudo install -o root -g root -m 0755 /tmp/bp-ent-relay /usr/local/bin/bp-ent-relay",
      "rm -f /tmp/bp-ent-relay",
      # Install SHA-256 verified SolidCraft CLI.
      "SC_TGZ=\"solidcraft-$${SOLIDCRAFT_VERSION}-linux-$${TARGET_ARCH}.tar.gz\"",
      "curl --fail --silent --show-error --location \"https://github.com/tangency-labs/solidcraft/releases/download/v$${SOLIDCRAFT_VERSION}/$${SC_TGZ}\" -o \"/tmp/$${SC_TGZ}\"",
      "echo \"$${SOLIDCRAFT_SHA256}  /tmp/$${SC_TGZ}\" | sha256sum -c -",
      "tar -xzf \"/tmp/$${SC_TGZ}\" -C /tmp \"solidcraft-$${SOLIDCRAFT_VERSION}-linux-$${TARGET_ARCH}/bin/solidcraft-cli\"",
      "sudo install -o root -g root -m 0755 \"/tmp/solidcraft-$${SOLIDCRAFT_VERSION}-linux-$${TARGET_ARCH}/bin/solidcraft-cli\" /usr/local/bin/solidcraft-cli",
      "rm -rf \"/tmp/$${SC_TGZ}\" \"/tmp/solidcraft-$${SOLIDCRAFT_VERSION}-linux-$${TARGET_ARCH}\"",
      # Create unprivileged VM service account and directories.
      "sudo useradd --system --create-home --home-dir /var/lib/backplane --shell /usr/sbin/nologin boat",
      "sudo install -d -o boat -g boat -m 0750 /etc/backplane-boat /etc/backplane-boat/certs /var/lib/backplane/home /var/lib/backplane/workspace",
      "sudo install -d -o boat -g boat -m 0700 /var/lib/backplane/home/secrets",
      "sudo install -o root -g root -m 0755 /tmp/boat-relay-agent.sh /usr/local/bin/boat-relay-agent",
      "sudo install -o root -g root -m 0755 /tmp/ensure-uberbot.py /usr/local/bin/bp-vm-ensure-uberbot",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-uberbot.service /etc/systemd/system/bp-vm-uberbot.service",
      "python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'",
      "sudo install -o root -g root -m 0644 /tmp/bp-boat-hub.service /etc/systemd/system/bp-boat-hub.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-boat-relay-agent.service /etc/systemd/system/bp-boat-relay-agent.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-boat-cert-renew.service /etc/systemd/system/bp-boat-cert-renew.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-boat-cert-renew.timer /etc/systemd/system/bp-boat-cert-renew.timer",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-secrets-sync.service /etc/systemd/system/bp-vm-secrets-sync.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-config-sync.service /etc/systemd/system/bp-vm-config-sync.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-pairing.service /etc/systemd/system/bp-vm-pairing.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-cert-ensure.service /etc/systemd/system/bp-vm-cert-ensure.service",
      # Idle-only hub updater (root timer): installs only an operator-pinned, SHA-256-checked build fetched over the VM's own mTLS tunnel; no inbound port.
      "sudo install -o root -g root -m 0755 /tmp/hub-update.py /usr/local/bin/bp-hub-update",
      "sudo install -o root -g root -m 0644 /tmp/bp-hub-update.service /etc/systemd/system/bp-hub-update.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-hub-update.timer /etc/systemd/system/bp-hub-update.timer",
      # Backplane KiCad runtime, SHA-256 pinned (fail closed), root-owned and read-only to the VM user, in <BOAT_HOME>/kicad/<version>.
      "sudo env BACKPLANE_KICAD_VERSION=\"$${BACKPLANE_KICAD_VERSION}\" BACKPLANE_KICAD_SHA256=\"$${BACKPLANE_KICAD_SHA256}\" TARGET_ARCH=\"$${TARGET_ARCH}\" bash /tmp/install-kicad.sh",
      "sudo rm -rf /tmp/boat-relay-agent.sh /tmp/ensure-uberbot.py /tmp/bp-vm-uberbot.service /tmp/bp-boat-*.service /tmp/bp-boat-*.timer /tmp/bp-vm-secrets-sync.service /tmp/bp-vm-config-sync.service /tmp/bp-vm-pairing.service /tmp/bp-vm-cert-ensure.service /tmp/hub-update.py /tmp/bp-hub-update.service /tmp/bp-hub-update.timer /tmp/install-kicad.sh /tmp/bp-local-artifacts",
      # Claude Code for the hub's bots: its own installer (it checks the download against its release manifest), into a root-owned folder the VM user can run but not change.
      "[ -z \"$${CLAUDE_CODE_VERSION}\" ] || sudo install -d -m 0755 /opt/claude-code",
      "[ -z \"$${CLAUDE_CODE_VERSION}\" ] || curl --fail --silent --show-error --location https://claude.ai/install.sh -o /tmp/claude-install.sh",
      "[ -z \"$${CLAUDE_CODE_VERSION}\" ] || sudo env HOME=/opt/claude-code CLAUDE_INSTALL_ALLOW_SUDO=1 bash /tmp/claude-install.sh \"$${CLAUDE_CODE_VERSION}\"",
      "[ -z \"$${CLAUDE_CODE_VERSION}\" ] || { sudo chmod -R a+rX /opt/claude-code; sudo ln -sfn /opt/claude-code/.local/bin/claude /usr/local/bin/claude; }",
      # It must run as the VM user from where the hub looks for it, or the image is not sealed.
      "[ -z \"$${CLAUDE_CODE_VERSION}\" ] || sudo -u boat env HOME=/var/lib/backplane DISABLE_AUTOUPDATER=1 /usr/local/bin/claude --version",
      # Antigravity CLI (agy): official bootstrapper verifies SHA-512 against its release manifest; installed read-only to the VM user.
      "[ -z \"$${INSTALL_ANTIGRAVITY_CLI}\" ] || sudo install -d -m 0755 /opt/antigravity /opt/antigravity/bin",
      "[ -z \"$${INSTALL_ANTIGRAVITY_CLI}\" ] || curl --fail --silent --show-error --location https://antigravity.google/cli/install.sh -o /tmp/agy-install.sh",
      "[ -z \"$${INSTALL_ANTIGRAVITY_CLI}\" ] || sudo env HOME=/opt/antigravity AGY_CLI_DISABLE_AUTO_UPDATE=1 bash /tmp/agy-install.sh --dir /opt/antigravity/bin",
      "[ -z \"$${INSTALL_ANTIGRAVITY_CLI}\" ] || { sudo chmod -R a+rX /opt/antigravity; sudo ln -sfn /opt/antigravity/bin/agy /usr/local/bin/agy; rm -f /tmp/agy-install.sh; }",
      "[ -z \"$${INSTALL_ANTIGRAVITY_CLI}\" ] || sudo -u boat env HOME=/var/lib/backplane AGY_CLI_DISABLE_AUTO_UPDATE=1 /usr/local/bin/agy --version",
      # Codex CLI (+ codex-code-mode-host): standalone musl binaries checked against pinned SHA-256 digests.
      "[ -z \"$${CODEX_VERSION}\" ] || { curl --fail --silent --show-error --location \"https://github.com/openai/codex/releases/download/$${CODEX_VERSION}/codex-$${TARGET_ARCH}-unknown-linux-musl.tar.gz\" -o /tmp/codex.tar.gz && echo \"$${CODEX_SHA256}  /tmp/codex.tar.gz\" | sha256sum -c - && mkdir -p /tmp/codex-x && tar -xzf /tmp/codex.tar.gz -C /tmp/codex-x && sudo install -o root -g root -m 0755 \"$(find /tmp/codex-x -type f -name 'codex*' | head -n 1)\" /usr/local/bin/codex && rm -rf /tmp/codex.tar.gz /tmp/codex-x; }",
      "[ -z \"$${CODEX_VERSION}\" ] || { curl --fail --silent --show-error --location \"https://github.com/openai/codex/releases/download/$${CODEX_VERSION}/codex-code-mode-host-$${TARGET_ARCH}-unknown-linux-musl.tar.gz\" -o /tmp/codex-host.tar.gz && echo \"$${CODEX_HOST_SHA256}  /tmp/codex-host.tar.gz\" | sha256sum -c - && mkdir -p /tmp/codex-host-x && tar -xzf /tmp/codex-host.tar.gz -C /tmp/codex-host-x && sudo install -o root -g root -m 0755 \"$(find /tmp/codex-host-x -type f -name 'codex-code-mode-host*' | head -n 1)\" /usr/local/bin/codex-code-mode-host && rm -rf /tmp/codex-host.tar.gz /tmp/codex-host-x; }",
      "[ -z \"$${CODEX_VERSION}\" ] || sudo -u boat env HOME=/var/lib/backplane /usr/local/bin/codex --version",
      # Verify every required runtime binary is installed, executable, and compatible with Ubuntu 24.04 Noble (glibc <= 2.39) before sealing the AMI.
      "test -x /usr/local/bin/backplane-hub && test -x /usr/local/bin/backplane && test -x /usr/local/bin/bp-ent-relay && test -x /usr/local/bin/solidcraft-cli && test -x /usr/local/bin/boat-relay-agent",
      "for b in /usr/local/bin/backplane-hub /usr/local/bin/backplane /usr/local/bin/bp-ent-relay; do ldd_out=\"$(ldd \"$${b}\" 2>&1)\" || { echo \"ldd failed for $${b}: $${ldd_out}\" >&2; exit 1; }; if printf '%s\\n' \"$${ldd_out}\" | grep -Eq 'not found|GLIBC_2\\.(4[0-9]|[5-9][0-9])'; then echo \"incompatible shared library or glibc > 2.39 requirement in $${b}\" >&2; exit 1; fi; done",
      "pair_rc=0; pair_help=\"$(/usr/local/bin/backplane pair --help 2>&1)\" || pair_rc=$?; if [ \"$${pair_rc}\" -ne 0 ] && [ \"$${pair_rc}\" -ne 2 ]; then echo \"backplane pair --help failed (rc=$${pair_rc})\" >&2; exit 1; fi; printf '%s\\n' \"$${pair_help}\" | grep -q -- --over-link || { echo 'backplane CLI lacks --over-link support (need Backplane >= 8e2fc1226d)' >&2; exit 1; }",
      # Provenance: versions, SHA-256 pins and source commits of everything baked in (no secrets).
      "AGY_V=\"$(sudo -u boat env HOME=/var/lib/backplane AGY_CLI_DISABLE_AUTO_UPDATE=1 /usr/local/bin/agy --version 2>/dev/null | head -n 1 || true)\"; CLAUDE_V=\"$(sudo -u boat env HOME=/var/lib/backplane DISABLE_AUTOUPDATER=1 /usr/local/bin/claude --version 2>/dev/null | head -n 1 || true)\"; CODEX_V=\"$(/usr/local/bin/codex --version 2>/dev/null | head -n 1 || true)\"",
      "jq -n --arg hub \"$BACKPLANE_HUB_VERSION\" --arg hub_sha \"$BACKPLANE_HUB_SHA256\" --arg cli \"$BACKPLANE_CLI_VERSION\" --arg cli_sha \"$BACKPLANE_CLI_SHA256\" --arg relay \"$BP_ENT_RELAY_VERSION\" --arg relay_sha \"$BP_ENT_RELAY_SHA256\" --arg kicad \"$BACKPLANE_KICAD_VERSION\" --arg kicad_sha \"$BACKPLANE_KICAD_SHA256\" --arg kicad_src \"$BACKPLANE_KICAD_SOURCE\" --arg sc \"$SOLIDCRAFT_VERSION\" --arg sc_sha \"$SOLIDCRAFT_SHA256\" --arg bp \"$BACKPLANE_SOURCE_COMMIT\" --arg ent \"$ENTERPRISE_SOURCE_COMMIT\" --arg claude \"$CLAUDE_V\" --arg codex \"$CODEX_V\" --arg agy \"$AGY_V\" --arg base \"$BACKPLANE_RELEASE_BASE_URL\" '{backplane_hub:$hub,backplane_hub_sha256:$hub_sha,backplane_cli:$cli,backplane_cli_sha256:$cli_sha,bp_ent_relay:$relay,bp_ent_relay_sha256:$relay_sha,backplane_kicad:$kicad,backplane_kicad_sha256:$kicad_sha,backplane_kicad_source:$kicad_src,solidcraft:$sc,solidcraft_sha256:$sc_sha,backplane_source_commit:$bp,enterprise_source_commit:$ent,claude:$claude,codex:$codex,agy:$agy,release_base:$base}' | sudo tee /etc/backplane-boat/manifest.json",
      "sudo ufw --force reset",
      "sudo ufw default deny incoming",
      "sudo ufw default allow outgoing",
      "sudo ufw --force enable",
      # Instance metadata for root only (infra/boat/imds-guard.nft -> /etc/bp-imds-guard.nft), loaded at every boot
      # before the network; the hub and the Uberbot require it. The self-test fails the bake if root cannot reach
      # IMDS, if boat (the hub and its agents) or nobody can, or if the refusal is not the guard rule's (counter).
      # It runs after ufw is up and before ssh goes, then unloads the rule.
      "test -x /usr/sbin/nft || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nftables",
      "sudo install -o root -g root -m 0644 /tmp/imds-guard.nft /etc/bp-imds-guard.nft",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-imds-guard.service /etc/systemd/system/bp-vm-imds-guard.service",
      "sudo rm -f /tmp/imds-guard.nft /tmp/bp-vm-imds-guard.service",
      "for u in bp-boat-hub bp-vm-uberbot; do sudo install -d -m 0755 /etc/systemd/system/$${u}.service.d; printf '[Unit]\\nRequires=bp-vm-imds-guard.service\\nAfter=bp-vm-imds-guard.service\\n' | sudo tee /etc/systemd/system/$${u}.service.d/imds-guard.conf >/dev/null; done",
      "sudo systemctl daemon-reload",
      "sudo systemctl enable bp-vm-imds-guard.service",
      "for u in bp-boat-hub bp-vm-uberbot; do systemctl show -p Requires --value $${u}.service | grep -qw bp-vm-imds-guard.service || { echo \"$${u} does not require the IMDS guard\" >&2; exit 1; }; done",
      "sudo systemctl start bp-vm-imds-guard.service",
      "TOK_HDR='X-aws-ec2-metadata-token-ttl-seconds: 10'",
      "pkts() { sudo nft list chain inet bp_imds_guard output | grep \"comment \\\"$1\\\"\" | sed 's/.*counter packets \\([0-9]*\\) .*/\\1/'; }",
      "sudo curl --noproxy '*' --fail --silent --max-time 5 -X PUT -H \"$${TOK_HDR}\" http://169.254.169.254/latest/api/token -o /dev/null || { echo 'root cannot reach IMDS with the guard loaded' >&2; exit 1; }",
      "v4_before=\"$(pkts imds-v4)\"",
      "for u in boat nobody; do if sudo -u $${u} curl --noproxy '*' --fail --silent --max-time 5 -X PUT -H \"$${TOK_HDR}\" http://169.254.169.254/latest/api/token -o /dev/null; then echo \"$${u} reached IMDS with the guard loaded\" >&2; exit 1; fi; done",
      "v4_after=\"$(pkts imds-v4)\"",
      "[ -n \"$${v4_after}\" ] && [ \"$${v4_after}\" -gt \"$${v4_before:-0}\" ] || { echo \"IPv4 IMDS refusal not proven by the guard rule (counter $${v4_before} -> $${v4_after})\" >&2; exit 1; }",
      "v6_before=\"$(pkts imds-v6)\"",
      "if sudo -u boat curl --noproxy '*' --fail --silent --max-time 5 -g -X PUT -H \"$${TOK_HDR}\" 'http://[fd00:ec2::254]/latest/api/token' -o /dev/null; then echo 'boat reached IPv6 IMDS' >&2; exit 1; fi",
      "v6_after=\"$(pkts imds-v6)\"",
      "if [ \"$${v6_after:-0}\" -gt \"$${v6_before:-0}\" ]; then echo 'IMDS guard: IPv6 refused by the rule'; else echo 'IMDS guard: IPv6 IMDS not reachable from this build instance (hubs launch with it disabled); rule present, refusal not exercised'; fi",
      "echo \"IMDS guard: root allowed; boat and nobody refused by the rule on IPv4 ($${v4_before} -> $${v4_after} packets)\"",
      "sudo systemctl stop bp-vm-imds-guard.service",
      "sudo nft delete table inet bp_imds_guard",
      "sudo systemctl disable --now ssh.service ssh.socket || true",
      "sudo systemctl daemon-reload",
      "sudo systemctl enable bp-boat-hub.service bp-boat-relay-agent.service bp-boat-cert-renew.timer bp-vm-secrets-sync.service bp-vm-config-sync.service bp-vm-pairing.service bp-vm-cert-ensure.service bp-vm-uberbot.service bp-hub-update.timer",
      "sudo apt-get clean && sudo rm -rf /var/lib/apt/lists/*"
    ]
  }
}
