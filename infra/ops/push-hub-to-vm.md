# Update one production Cloud Hub

Use a trusted, stripped Linux x86_64 release from a clean source tree, built with
`BACKPLANE_COMMIT` set to the full Git commit. Keep the previous binary and its
trusted build manifest. Confirm the assigned owner, target AMI and maintenance
window. Stop accepting new work until the update finishes. A busy check cannot
exclude a turn starting between the check and restart, and legacy builds report
zero even during work. Never use this on a legacy image.

The new AMI needs the root-owned updater, its timer and python3-cbor2. The
Enterprise app needs the mTLS update route and info logs, a writable /tmp tmpfs
with room for a compressed artifact up to 48 MiB, and the operator's pinned SSH
host key. The account and server come from `BPE_OPS_ENV` (see `fast-deploy.md`;
list images without the updater in `BPE_LEGACY_AMIS`). The operator needs EC2 describe,
tag and instance metadata option permissions, plus production Docker access.
Restrict these write permissions to operators. A tag alone cannot supply bytes.
Only the four standard managed VM tags may be present before activation, since
enabling IMDS tags exposes all instance tags locally.

Run a read-only target check by omitting `--apply`. Substitute the owner-verified
tenant and VM UUIDs and use the digest from the trusted build manifest.

```sh
infra/ops/push-hub-to-vm.sh "$INSTANCE" "$TENANT" "$VM" "$COMMIT" "$SHA256" "$BINARY" --apply
```

Run one update at a time per app. The command sends the compressed build over
pinned SSH to the control plane. The guest retrieves it via outbound mTLS and
checks both digests from a 180-second EC2 pin. No SSH or role on the guest.
The guest installs by atomic rename and checks the embedded commit twice at
/hello. A failed restart or wrong commit triggers immediate local restoration.
The command reports elapsed time including upload and cleanup. The receipt is
the VM's own report. Independently check the commit via the paired hub's /hello
and confirm the relay reconnects before resuming work.

- **busy** leaves the binary unchanged. Retry after draining.
- **restored** means the previous binary answered both checks.
- **failed** or **unknown** requires checking /hello and the timer before retrying.
  For a manual downgrade rerun the command with the previous trusted artifact,
  digest and commit. This requires a responding hub and compatible data formats.
- If the operator process was killed, inspect the instance's metadata options,
  remove only its expired `backplane:hub-update` tag, restore tag access to
  disabled with HttpTokens required and remove only the matching job's
  `/tmp/bp-update-<tenant>-<vm>-<job>` inside the app container. The route
  rejects files older than four minutes. Do not print environment or credentials.

Local checks use `python3 -B infra/ops/test_hub_update.py` and
`systemd-analyze verify infra/boat/systemd/bp-hub-update.{service,timer}`.

## Checking the busy guard

To exercise a synthetic active turn with the exact release binary, run
`infra/ops/test-hub-busy.sh "$BINARY" "$SHA256"` on Linux with bubblewrap, Bun
and Git. It needs no account and no network. The database-backed relay test
`the_idle_reaper_spares_a_hub_that_is_working` checks that the idle sweep leaves
a working hub running.
