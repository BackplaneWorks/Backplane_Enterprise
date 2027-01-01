# Managed Remote Hub VM Image & Zero-Tailscale Outbound mTLS Agent

Managed remote hubs initiate outbound mTLS connections. Their security group has **zero inbound rules**. The guest denies inbound traffic and disables SSH. Never run customer remote hub VMs on the control plane host kernel.

Set `BP_VM_ASSIGN_PUBLIC_IP=1` when the hub subnet reaches the internet through an internet gateway instead of a NAT: each launch then requests a public IPv4 address for its outbound connections, while the subnet's own automatic setting stays off. The environment-based provisioner defaults to false when the variable is absent. The separate `cloud_workspace` constructor sets it to true.

Before disabling public IPv4 assignment, provide and verify another outbound path to the relay, enrollment API and required services, such as a NAT gateway. Test first boot, certificate renewal and Stop → Wake on a disposable hub. Changing the setting affects future launches.

## Architecture

1. **Image (`packer/boat-vm.pkr.hcl`)**: Ubuntu 24.04 Noble AMI preloaded with SHA-256-verified `backplane-hub`, SHA-256-verified `backplane` CLI (built from Backplane ≥ `8e2fc1226d` for `--over-link` pairing), SHA-256-verified `bp-ent-relay`, SHA-256-pinned `Backplane_KiCad` runtime (`10.99.0-bp.17.4`, unpacked root-owned into `/var/lib/backplane/home/kicad/<version>` by `packer/scripts/install-kicad.sh`), pinned `SolidCraft` CLI (`0.67.0`, SHA-256 verified `/usr/local/bin/solidcraft-cli`), the idle-only `bp-hub-update.timer`, `openssl`, headless Xvfb, UFW default-deny inbound, and hardened systemd units (`bp-boat-hub.service`, `bp-boat-relay-agent.service`, `bp-boat-cert-renew.timer`, `bp-vm-secrets-sync.service`, `bp-vm-pairing.service`). Before sealing, Packer verifies every binary is executable and passes an Ubuntu 24.04 Noble shared-library / `GLIBC <= 2.39` compatibility check (pre-publish artifact gate: `objdump -T <bin> | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -Vu | tail -n 1`).
2. **Bootstrap (`cloud-init/user-data.yaml.tmpl`)**: Writes a short-lived single-use `ENROLLMENT_TOKEN` to `/etc/backplane-boat/enroll.env` (`0600`), generates an ECDSA P-256 keypair locally inside the VM via `boat-relay-agent enroll`, exchanges the CSR for a `<= 24h` X.509 mTLS device certificate carrying SPIFFE SAN URI `spiffe://backplane.enterprise/tenant/<tenant_uuid>/vm/<vm_uuid>`, deletes `enroll.env`, and starts the local remote hub (`127.0.0.1:3798`), outbound mTLS relay agent, vault secrets sync (`bp-vm-secrets-sync.service`), and headless pairing agent (`bp-vm-pairing.service`).
3. **Outbound Tunnel (`agent/boat-relay-agent.sh` + `systemd/bp-boat-relay-agent.service`)**: Dials outbound TLS 1.3 + mTLS to `bp-ent-relay` (`:8443/v1/relay/boat/connect`). The relay extracts `(tenant_id, vm_id)` strictly from the verified client certificate SAN and bridges only allowlisted channels (`BackplaneChat`, `FileSync`, `KicadIpc`, `BuildLogs`, `HealthPing`, `SolidcraftIpc`).
4. **Automatic Rotation (`systemd/bp-boat-cert-renew.timer`, `systemd/bp-vm-cert-ensure.service`)**: At every boot after the first the certificate is renewed at once, or, when it ran out while the VM was stopped, enrolled again with the single-use token the control plane put into the instance's user data for that start. While running, the timer renews the device certificate every 6 hours against `RELAY_MTLS_API_URL` (`:8443/v1/relay/boat/renew`, derived from `RELAY_MTLS_URL` if unset) prior to the hard 24-hour expiration cap. The running relay agent watches the certificate mtime and reconnects seamlessly.
5. **EC2 Provisioner (`BP_VM_PROVISIONER=ec2`)**: Launches dedicated EC2 VMs in the configured subnet (public address assignment as described above, IMDSv2 `HttpTokens=required`, encrypted EBS, zero inbound security group), stops/resumes existing instances to preserve persistent hub state, terminates on delete, and lists running managed instances for the guardrail reconciler.

## Building the image

```bash
cd infra/boat/packer && packer init . && packer build \
  -var aws_region=us-east-2 -var architecture=amd64 -var instance_type=c7i.large \
  -var backplane_hub_version=<v> -var backplane_hub_sha256_x86_64=<sha256> \
  -var backplane_cli_version=<v> -var backplane_cli_sha256_x86_64=<sha256> \
  -var bp_ent_relay_version=<v> -var bp_ent_relay_sha256_x86_64=<sha256> \
  -var local_artifact_dir=/path/to/artifacts .
```

Defaults are `us-east-2`, `amd64`, `c7i.large`. KiCad: set `backplane_kicad_sha256_x86_64` (fail closed); the archive comes from `local_artifact_dir/backplane-kicad/<v>/backplane-kicad-linux-x86_64-<v>.tar.zst` when present (a runtime not yet on GitHub), else from the `backplane-kicad-v<v>` GitHub release. Set `backplane_kicad_source`, `backplane_source_commit` and `enterprise_source_commit` so `/etc/backplane-boat/manifest.json` and the AMI tags record provenance. Build the binaries on an EC2 builder in us-east-2 (Noble), never on a desktop with a newer glibc (the hub release build takes about 8 minutes, Packer about 17).

`local_artifact_dir` is a folder laid out like the release host (`backplane-hub/<v>/backplane-hub-<v>-linux-x86_64`, likewise `backplane/` and `bp-ent-relay/`); leave it out to download from `backplane_release_base_url`. Build the binaries on Ubuntu 24.04 (or older) so they pass the glibc check. The image also carries Claude Code (`claude_code_version`), Antigravity CLI (`install_antigravity_cli`), and Codex CLI (`codex_version`, with SHA-256 pins; set any of them to `""` to leave it out) for the hub's bots; each agent signs in remotely via Settings → Machines or from the vault.

## Durable Linux workspace snapshots

Set `BP_VM_WORKSPACE_S3_BUCKET` on the **control plane** to enable guest snapshots. Set `BP_VM_WORKSPACE_S3_REGION` to the bucket region. The region defaults to `BP_VM_AWS_REGION`, then `AWS_REGION`. Use a private bucket with a DNS-compatible name without dots. Grant the control plane read and write access to the workspace object prefix and give the guest network access to the regional S3 endpoint. The guest receives short-lived, single-object URLs over the authenticated relay. Keep these URLs out of logs. Without a bucket the relay retains the existing hub checkpoint endpoint.

The Linux guest saves the contents of `/var/lib/backplane/workspace` under `<tenant UUID>/<VM UUID>/snapshots/<revision>.bpws`. Put workspace files in this directory. The snapshot excludes the hub home and credentials outside that tree. Only a tunnel that completed readiness for the current generation may save. The agent compares the tree again after upload. A failed or changed snapshot leaves the previous revision confirmed. Retain confirmed revisions when setting bucket lifecycle rules.

- The current full snapshot limit is 64 MiB including metadata, 16,384 entries and 64 path components. Names must be UTF-8. Only directories and regular files are supported. Symlinks, hard-linked files, special files and oversize trees fail the save. The snapshot preserves file contents and the owner execute bit. Ownership, timestamps, extended attributes and other permission bits are omitted.
- Restore requires an empty workspace directory or a tree identical to the confirmed snapshot. The agent checks the revision and SHA-256 checksum, writes files with exclusive creation, verifies the resulting tree, then atomically publishes `/run/backplane-boat/hydrated.json`. A conflict or interrupted restore leaves billing paused. Preserve any local edits before retrying on a fresh disk. The marker is boot-local and must match the current generation and revision.
- URLs expire after 120 seconds. A Linux guest and relay supporting this snapshot format must be deployed together. The agent does not import other snapshot formats.
