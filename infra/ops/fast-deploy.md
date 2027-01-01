# Production app updates

Run from an isolated Enterprise worktree with an authenticated AWS profile, an
existing pinned SSH host key for the production IP and access to its operator
key. Which account, server and network to act on comes from a private settings
file: copy `operator.env.example` outside the repository, fill it in, chmod 600
it and export `BPE_OPS_ENV`. Both scripts stop unless AWS reports exactly that
account, server, address and disk. The operator must review the full commit, all changes since the current release
and migration compatibility. Only use trusted source. This path deliberately
rejects SQL migration changes. It leaves Caddy, Postgres, MinIO, existing VM
disks, and the production environment file in place. Recreating the app
briefly disconnects clients. Schedule around active work.

## Preserve app settings

The build machine needs Docker Compose and Python 3. Use the candidate
commit's app environment keys as the checklist for the server Compose file.
The check reports names only. In production set `BP_INSECURE_COOKIES=0`,
select `BP_VM_PROVISIONER=ec2` with the required EC2 inputs or select
`manual` for operator enrollment. Only if automatic restart is already on in
production, put `BP_VM_ALWAYS_ON_RESTART=1` exactly once in the server's
`/etc/backplane-enterprise.env` and retain its app mapping in Compose.
Do not enable it as a side effect of deployment.

A name present on only one side stops the switch. A changed or missing
running setting triggers rollback. For intentional differences pass only
reviewed names as comma-separated lists. Use `BPE_RELEASE_ALLOW_ONE_SIDED`
for Compose key differences and `BPE_RELEASE_ALLOW_CHANGED` for changes or
losses in the running environment. A key waived before the switch still has
to survive it. The check prints the names of the exceptions used.
This cannot waive the production checks or an existing restart pin, which
is also verified inside the new container. Never print environment values.
During explicit rollback all settings checks are advisory, including the
restart pin. Investigate warnings immediately after recovery. Keep the
previous commit available locally for comparison. Fast deploy refuses changes
found by `git diff --name-status "$current" "$next" -- ':(top,glob)**/migrations/**'`.

## Prepare once per build session

    export BPE_OPS_ENV=/path/to/production.env
    (umask 077; mkdir -p "$(. "$BPE_OPS_ENV"; echo "$BPE_BUILD_DIR")")
    infra/ops/enterprise-builder.sh start
    infra/ops/enterprise-builder.sh connect

Wait for Ubuntu cloud-init to finish before connect. Retry connect if the
console host key or buildx is still unavailable. The temporary c7i.4xlarge
normally allows SSH only from the operator's current IPv4 /32. It has no IAM profile,
uses IMDSv2 and an encrypted disposable disk, and schedules shutdown with
termination after two hours. Always run stop to remove the security group
too. No builder credentials, app configuration, DB data or vault data are
included in the git archive. Docker builds the tracked backend Dockerfile
with BuildKit caches, release optimization level 2, LTO disabled and the
full revision label. The builder is trusted. Base image tags are mutable,
so record the image ID alongside the commit.

## Test and deploy

Set next to the reviewed commit and current to the exact running image
tag. Set archive to the basename in /var/backups/backplane and digest to
its SHA-256 after an isolated restore passes per infra/ops/README.md.
The script independently checks recency (24 hours), ownership, mode and
digest. These checks alone cannot establish that a restore succeeded.

    infra/ops/fast-deploy.sh test "$next"
    infra/ops/fast-deploy.sh deploy "$next" "$current" "$archive" "$digest"

Tests require a disposable PostgreSQL 16 Alpine instance on the test
namespace's loopback only, using tmpfs and no published ports. They run
all relay unit and integration tests plus workspace bot_vm_binding and
mcp_skills. For parallel review, build first with the build action and
replace deploy with promote to use that exact cached image. Image data
streams over pinned SSH between private VPC addresses. During transfer
only, a temporary rule admits the production private /32 to the builder.
EC2 Instance Connect receives an ephemeral public key. Its private half
stays under /run on production and is removed on exit. The operator
needs permission for SendSSHPublicKey and temporary security group rules.
Use the benchmark action with a built SHA to time the same transfer into
a byte counter without installing or switching the image. Production
compares the imported image ID and revision before switching. A lock and
expected current tag protect the app switch. No registry push is required.

Once the private, encrypted Cloud Hub AMI with verified KiCad
10.99.0-bp.17.4 manifest is ready, use the full current 40-character
revision twice. This config-only command needs no builder.

    BPE_RELEASE_ALLOW_CHANGED=BP_VM_AMI_ID,BP_VM_KICAD_VERSION infra/ops/fast-deploy.sh ami "$current" "$current" "$archive" "$digest" "$ami"

Confirm public /readyz, then validate provisioning on an owned scratch hub.
AMI selection only affects new machines.

## Rollback and cleanup

Container health and a host-local TLS /readyz request gate the switch.
Failure triggers restoration of the saved Compose file and app. A separate
external HTTPS check reports public failures for operator investigation.
To revert the latest switch for a running revision, including an AMI change,
run the following with that release's full SHA.

    infra/ops/fast-deploy.sh rollback "$current"
    infra/ops/enterprise-builder.sh stop

The .before link tracks the last switch to that SHA. Older Compose files
remain in /opt/backplane-enterprise/fast-releases, mode 0600. Keep the
previous image. Rollback never restores data or reverts tenant quota rows.
Use the separate recovery runbook for data loss. If the app container is
missing, recover under the host lock using the saved previous file printed
by the release, the existing /etc/backplane-enterprise.env and docker
compose up -d --no-deps --pull never app. Never print rendered config.
