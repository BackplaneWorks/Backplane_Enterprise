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
  default = "us-east-1"
}

variable "instance_type" {
  type    = string
  default = "c7g.xlarge"
}

variable "architecture" {
  type    = string
  default = "arm64"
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
  default = "10.99.0-bp.13.5"
}

variable "solidcraft_version" {
  type    = string
  default = "0.50.0"
}

variable "solidcraft_sha256_x86_64" {
  type    = string
  default = "b0c63f45fe58ab13c40145132b21fdc309f45e294301f1ba525050aa99575920"
}

variable "solidcraft_sha256_aarch64" {
  type    = string
  default = "5a5c6e87533f70de2ad0fcc23c7b36f45144ccf9ded77ff0099cbbea39b4c337"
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
    source      = "${path.root}/../systemd/bp-vm-pairing.service"
    destination = "/tmp/bp-vm-pairing.service"
  }

  provisioner "file" {
    source      = "${path.root}/../systemd/bp-vm-cert-ensure.service"
    destination = "/tmp/bp-vm-cert-ensure.service"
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
      "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl jq openssl git xvfb socat ufw unattended-upgrades",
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
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-pairing.service /etc/systemd/system/bp-vm-pairing.service",
      "sudo install -o root -g root -m 0644 /tmp/bp-vm-cert-ensure.service /etc/systemd/system/bp-vm-cert-ensure.service",
      "sudo rm -rf /tmp/boat-relay-agent.sh /tmp/ensure-uberbot.py /tmp/bp-vm-uberbot.service /tmp/bp-boat-*.service /tmp/bp-boat-*.timer /tmp/bp-vm-secrets-sync.service /tmp/bp-vm-pairing.service /tmp/bp-vm-cert-ensure.service /tmp/bp-local-artifacts",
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
      "printf '{\"backplane_hub\":\"%s\",\"backplane_cli\":\"%s\",\"bp_ent_relay\":\"%s\",\"backplane_kicad\":\"%s\",\"solidcraft\":\"%s\",\"release_base\":\"%s\"}\\n' \"$BACKPLANE_HUB_VERSION\" \"$BACKPLANE_CLI_VERSION\" \"$BP_ENT_RELAY_VERSION\" \"$BACKPLANE_KICAD_VERSION\" \"$SOLIDCRAFT_VERSION\" \"$BACKPLANE_RELEASE_BASE_URL\" | sudo tee /etc/backplane-boat/manifest.json >/dev/null",
      "sudo ufw --force reset",
      "sudo ufw default deny incoming",
      "sudo ufw default allow outgoing",
      "sudo ufw --force enable",
      "sudo systemctl disable --now ssh.service ssh.socket || true",
      "sudo systemctl daemon-reload",
      "sudo systemctl enable bp-boat-hub.service bp-boat-relay-agent.service bp-boat-cert-renew.timer bp-vm-secrets-sync.service bp-vm-pairing.service bp-vm-cert-ensure.service bp-vm-uberbot.service",
      "sudo apt-get clean && sudo rm -rf /var/lib/apt/lists/*"
    ]
  }
}
