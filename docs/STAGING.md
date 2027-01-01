# Enterprise staging

Keep each environment's SSH credentials, device CA, database, object store,
identity provider, DNS records and encryption keys separate. Use synthetic
data and a dedicated organization. Keep operator values, credentials, logs
and backups outside version control. Do not import production data.

## Host and release

Use a staging-only EC2 host with Docker Compose, a dedicated SSH key and
verified SSH host key. Tag the host with both `Env=staging` and `env=staging`
and record its Name tag as `STAGING_INSTANCE_NAME`. Limit SSH to the operator.
Point a DNS-only `staging.` hostname at this host. Expose HTTP for certificate
issuance, HTTPS for the portal and API, and TCP 8443 for device mTLS.
Postgres and MinIO have no published ports.

Export `STAGING_INSTANCE_NAME`, `STAGING_HOST`, `STAGING_SSH_KEY`, `STAGING_SSH_USER` and
`STAGING_INSTANCE_ID` from your private staging inventory. Before updating
an existing installation, set the same `STAGING_HOST` in the root-only
`/etc/backplane-enterprise-staging.env` on the host. Keep a protected copy
before changes and preserve the encryption key and other secrets.

For migration rehearsal before EC2 setup, set `BP_VM_PROVISIONER=` and
`BP_BOT_HOME_PROVISIONER=` exactly once each. Replace any existing values.
The older release rejects `manual` and the candidate rejects `mock` over
HTTPS. Empty settings let both start. The candidate refuses unbacked VM
requests. Only enable EC2 when every release that could run on staging,
including a rollback target, supports the separate staging fleet.

Run `infra/staging/deploy.sh <ref>` with a reviewed commit that contains the
staging files. The script checks the host's instance identity over SSH,
builds a clean Git export, transfers the images and Compose configuration,
and generates secrets on the host at first use. It keeps five database dumps
under `/opt/backplane-enterprise-staging/backups` and checks app health,
readiness and relay health. A release with schema changes needs a separate
migration and rollback rehearsal. Use `infra/staging/deploy.sh <ref> prepare`
to load labeled images without running migrations or replacing the existing
Compose file. Follow the [migration rehearsal](MIGRATION-RELEASE.md) with the
previous tag from the release file, the full candidate commit and the exact
new migration IDs in order. Use `0210 0211 0401` when only credit settlement,
hub disks and the bridge event feed are pending. Restore a compatible backup
before reverting the application across a schema change.

For access, create a staging tenant and issue short-lived account tokens
with the service CLI as described in [Quickstart](QUICKSTART.md). Use a
separate identity provider client with the staging origin and callback path
`/v1/auth/callback`. Keep tokens in mode 0600 files. Use a separate desktop
profile and verify the origin and organization before signing in.

## Enable isolated cloud VMs

The initial Compose configuration launches no machines. Before enabling EC2,
verify budget, record the expected spend, and confirm that the reviewed release
supports the staging fleet tag and the selected guest image. Use an account-owned
x86 image built from the matching release. Verify guest enrollment, configuration
sync and readiness on that image before running isolation suites.

1. Export `AWS_PROFILE`, `AWS_REGION`, `STAGING_ACCOUNT` and `STAGING_AMI`
   from the staging inventory. Check that the control plane has both tags and
   no unrelated profile. Run the offline checks below first.
2. On the running staging host's behalf, run `infra/staging/compute.sh` from
   the operator machine. This creates a dedicated VPC, subnet, internet route,
   zero-ingress guest security group, private snapshot bucket and control-plane
   instance profile. It associates the profile only with the specified host.
   The app uses IMDSv2 with a two-hop limit. Guests have no role and use a
   one-hop limit. Each VM receives a public IPv4 address for outbound access.
3. Replace the corresponding keys in the host's root-only environment file
   with the printed settings. Avoid duplicates. Deploy the reviewed release.
   Confirm a newly created guest carries `backplane:staging-managed=true` and
   both staging tags, resides in the new subnet with only its guest security
   group, and has no instance profile. Confirm distinct users receive distinct
   instances. Exercise stop, wake, snapshot restore and relay reconnection.
4. Delete test VMs through the staging API. Inspect the guest subnet for
   remaining instances and volumes, including stopped instances. Remove test
   snapshots and stop any host you started. To retire the stack, first disable
   new launches, clean up all guests, empty the staging bucket, disassociate the
   staging instance profile and delete the staging compute stack.

### Live isolation requirements

Guest egress on TCP 443 and 8443 can reach the control plane and any
routable guest address. The isolation report must cover both ports for
public and private addresses over IPv4 and IPv6. Record any unavailable
address family as untested.

- Other guests must refuse inbound connections on both ports, including
  between users in the same organization.
- The control plane exposes public HTTPS on 443 for the portal and API.
  Protected operations require authorization. Only an enrolled guest with
  a valid device identity may establish its own relay session on 8443.
  Guests must have no private access to the control plane on either port.

### Offline checks

Run these checks without cloud credentials from the repository root.

```sh
bash infra/staging/test-compute.sh
cfn-lint infra/staging/compute.yml
```

The stubbed AWS test verifies target selection, profile handling and Compose
settings. It cannot establish live IAM permissions, connectivity or isolation.
