# Connect Desktop to an Enterprise hub

Use the same Backplane home as your running desktop hub. Set `BACKPLANE_HOME` to that directory or pass `--home` on every command. For an organization with SSO, set `API` to its Enterprise origin and `ORG` to its slug.

```sh
backplane cloud login --url "$API" --org "$ORG"
backplane cloud status
backplane cloud connect --vm "$HUB_NAME" --pair
```

Complete sign-in in a browser on the same computer. With `--no-browser`, open the printed link there yourself. If the organization has several sign-in methods, select one with `--provider`. For a server offering social login, omit `--org` and use `--provider google` or `--provider github`.

**Wait for “Paired with …” before using the remote bot.** Keep the bridge running. On later connections omit `--pair`. Use the hub UUID if names collide. Desktop can also start the bridge and pair from Machines. Use one bridge per hub to avoid competing for the same local port.

| Symptom | What to check |
| --- | --- |
| No remote hub listed | Have an admin check assignment in Workspace → Machines. Signing in alone does not create a Cloud Hub. |
| Running, not connected yet | Check the VM's relay agent and wait for `tunnelState: connected_mtls`. A running VM can still be offline. |
| Connected, but not paired | The bridge stays open after a failed pairing. Check that the remote image runs `bp-vm-pairing.service` and both sides have the `backplane` CLI. Use `--backplane-bin` for a nonstandard desktop path. Stop the bridge and retry with `--pair`. |
| Paired, but no bot reply | Check that the remote hub has a running bot and its provider is configured. Pairing grants no model credentials. See [provider setup](QUICKSTART.md#give-your-remote-hub-credentials). |

To sign out, stop the bridge and run `backplane cloud logout`. If the CLI reports local sign-out only, revoke the token under Account → Tokens. Sign-out leaves the remote machine in place.

## Client and server contract

- **Sign-in.** The [CLI](../crates/bp-ent-relay/src/login.rs) discovers providers at `GET /v1/auth/providers?org=…` and opens `GET /v1/auth/oauth/start` with `org`, `idpId` or `provider`, `desktopRedirect`, and `desktopChallenge`. The JSON POST variant uses `orgSlug` and returns `authorizeUrl`. The browser carries the login cookie through the Enterprise callback. Enterprise redirects to the CLI's temporary loopback listener at `/callback`. The client submits `code`, `codeVerifier`, and `deviceName` to `POST /v1/auth/desktop/token`, checks `GET /v1/me`, then saves the sign-in under `secrets/enterprise.json` in the selected home. `POST /v1/auth/logout` revokes it.
- **Discovery.** `GET /v1/vms` returns an array. The CLI matches `assignedUserId` against `userId` from `/v1/me`, hides terminated rows, and treats missing `kind` as cloud. An assigned hub accepts only its owner for connection, even when an admin can list it. A linked desktop requires explicit selection, must already be online, and uses unlink instead of VM deletion. See [optional desktop auto-link](../e2e/desktop-autolink/README.md).
- **Connection.** The [bridge](../crates/bp-ent-relay/src/bridge.rs) opens a WebSocket at `/v1/relay/desktop/connect/{vmId}`. It exposes the remote hub locally and probes `/healthz` before automatic pairing. A working tunnel alone does not establish hub trust.
- **Pairing.** The [desktop client](../crates/bp-ent-relay/src/vm_pairing.rs) posts to `/v1/vms/{vmId}/pairing`, then polls that path with `?id={exchangeId}`. A stopped hub returns 409. The [server](../crates/bp-ent-workspace/src/vm_pairing.rs) hands out the pairing code once. The desktop runs the local join and sends `{id, check}` to `PUT /v1/vms/{vmId}/pairing/check`. The VM uses `POST /v1/relay/vm/pairing` on the mTLS listener. Restart, reassignment or expiry requires a fresh exchange.
- **Metered workspaces.** Use the portal's Cloud Compute controls for spending decisions. `GET /v1/cloud-compute` reports Bot Home and workspace status separately. Use the latest workspace revision and allowed actions for wake, sleep, sponsor handoff or export. A hub's tunnel status cannot establish billing or workspace readiness. See the [compute contract](../crates/bp-ent-api/src/routes/cloud_compute.rs).

## Verify locally

From the Enterprise root, set `BP_TEST_ADMIN_DATABASE_URL` to a disposable local PostgreSQL superuser database. Install Chrome, Python 3, OpenSSL and psql. Set `CHROME_PATH` if needed.

```sh
cargo build --locked --bin bp-ent-api --bin bp-ent-relay
(cd web && npm ci && npm run build)
(cd e2e && npm ci)
bash e2e/scripts/run-native-oidc-e2e.sh tests/api-desktop-auth.spec.mjs
BP_TEST_REQUIRE_DB=1 cargo test --locked -p bp-ent-workspace --test vm_pairing
```

Check that **Native Enterprise CLI** ran. The runner uses the debug relay under `CARGO_TARGET_DIR` or `target`, accepts an explicit `BP_RELAY_BIN`, and skips the CLI test in API-only builds. The test uses a temporary home, local OIDC, Chrome and a stopped VM record. The Rust suite exercises the pairing handlers. For a live bridge and remote bot round trip using local hub processes, follow the [multi-hub Desktop suite](../e2e/desktop-remote-hub/README.md).
