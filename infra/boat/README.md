# Managed Remote Hub VM Image & Zero-Tailscale Outbound mTLS Agent

Managed remote hub VMs run in private subnets with **zero inbound ports** (no SSH, no Tailscale, no public IP). Never run customer remote hub VMs on the Control Plane host kernel.

## Architecture

1. **Image (`packer/boat-vm.pkr.hcl`)**: Ubuntu 24.04 Noble AMI preloaded with SHA-256-verified `backplane-hub`, SHA-256-verified `backplane` CLI (built from Backplane ≥ `8e2fc1226d` for `--over-link` pairing), SHA-256-verified `bp-ent-relay`, pinned `Backplane_KiCad` (`10.99.0-bp.13.5`), pinned `SolidCraft` CLI (`0.50.0`, SHA-256 verified `/usr/local/bin/solidcraft-cli`), `openssl`, headless Xvfb, UFW default-deny inbound, and hardened systemd units (`bp-boat-hub.service`, `bp-boat-relay-agent.service`, `bp-boat-cert-renew.timer`, `bp-vm-secrets-sync.service`, `bp-vm-pairing.service`). Before sealing, Packer verifies every binary is executable and passes an Ubuntu 24.04 Noble shared-library / `GLIBC <= 2.39` compatibility check (pre-publish artifact gate: `objdump -T <bin> | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -n 1`).
2. **Bootstrap (`cloud-init/user-data.yaml.tmpl`)**: Writes a short-lived single-use `ENROLLMENT_TOKEN` to `/etc/backplane-boat/enroll.env` (`0600`), generates an ECDSA P-256 keypair locally inside the VM via `boat-relay-agent enroll`, exchanges the CSR for a `<= 24h` X.509 mTLS device certificate carrying SPIFFE SAN URI `spiffe://backplane.enterprise/tenant/<tenant_uuid>/vm/<vm_uuid>`, deletes `enroll.env`, and starts the local remote hub (`127.0.0.1:3798`), outbound mTLS relay agent, vault secrets sync (`bp-vm-secrets-sync.service`), and headless pairing agent (`bp-vm-pairing.service`).
3. **Outbound Tunnel (`agent/boat-relay-agent.sh` + `systemd/bp-boat-relay-agent.service`)**: Dials outbound TLS 1.3 + mTLS to `bp-ent-relay` (`:8443/v1/relay/boat/connect`). The relay extracts `(tenant_id, vm_id)` strictly from the verified client certificate SAN and bridges only allowlisted channels (`BackplaneChat`, `FileSync`, `KicadIpc`, `BuildLogs`, `HealthPing`, `SolidcraftIpc`).
4. **Automatic Rotation (`systemd/bp-boat-cert-renew.timer`, `systemd/bp-vm-cert-ensure.service`)**: At every boot after the first the certificate is renewed at once, or, when it ran out while the VM was stopped, enrolled again with the single-use token the control plane put into the instance's user data for that start. While running, the timer renews the device certificate every 6 hours against `RELAY_MTLS_API_URL` (`:8443/v1/relay/boat/renew`, derived from `RELAY_MTLS_URL` if unset) prior to the hard 24-hour expiration cap. The running relay agent watches the certificate mtime and reconnects seamlessly.
5. **EC2 Provisioner (`BP_VM_PROVISIONER=ec2`)**: Launches dedicated EC2 VMs in the configured private subnet (`AssociatePublicIpAddress=false`, IMDSv2 `HttpTokens=required`, encrypted EBS, zero inbound security group), stops/resumes existing instances to preserve persistent hub state, terminates on delete, and lists running managed instances for the guardrail reconciler.

## Building the image

```bash
cd infra/boat/packer && packer init . && packer build \
  -var aws_region=us-east-2 -var architecture=amd64 -var instance_type=c7i.large \
  -var backplane_hub_version=<v> -var backplane_hub_sha256_x86_64=<sha256> \
  -var backplane_cli_version=<v> -var backplane_cli_sha256_x86_64=<sha256> \
  -var bp_ent_relay_version=<v> -var bp_ent_relay_sha256_x86_64=<sha256> \
  -var local_artifact_dir=/path/to/artifacts .
```

`local_artifact_dir` is a folder laid out like the release host (`backplane-hub/<v>/backplane-hub-<v>-linux-x86_64`, likewise `backplane/` and `bp-ent-relay/`); leave it out to download from `backplane_release_base_url`. Build the binaries on Ubuntu 24.04 (or older) so they pass the glibc check. The image also carries Claude Code (`claude_code_version`), Antigravity CLI (`install_antigravity_cli`), and Codex CLI (`codex_version`, with SHA-256 pins; set any of them to `""` to leave it out) for the hub's bots; each agent signs in remotely via Settings → Machines or from the vault.
