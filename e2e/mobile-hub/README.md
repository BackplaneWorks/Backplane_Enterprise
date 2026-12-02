# Mobile hub: a phone signs in, wakes its Cloud Hub and connects to it

`run.py` is the phone. It makes the requests the iOS and Android apps make, in the same order, against the real pieces:

| piece | what runs |
| --- | --- |
| control plane | `bp-ent-api serve` with its mTLS relay listener, on a throwaway database and its own login role |
| identity provider | `infra/docker/local/local_oidc.py` over TLS with a per-run CA |
| the VM's side | `infra/boat/agent/boat-relay-agent.sh enroll`, then `run` (`bp-ent-relay boat-agent` with the hub's token file, as the image starts it) |
| the hub on the VM | a real `backplane-hub` on a temp home; its agent is the Backplane repo's stand-in |

There is no desktop, no relay binary on the phone's side and no hub token in the phone's hands.

```bash
export BP_TEST_ADMIN_DATABASE_URL=...   # a throwaway Postgres superuser URL (environment only, never an argument)
python3 e2e/mobile-hub/run.py \
  --hub /path/to/backplane-hub --backplane-repo /path/to/Backplane   # api and relay default to target/debug
```

What it proves (each line of output is one check; exit 1 when any failed):

1. sign in: the provider list, the browser leg in one cookie jar, the code on `backplane://enterprise/callback`, the trade
   for an account token; a redirect that is not the app's, a wrong verifier, a used code and a stranger are refused
2. the account, and the Cloud Hub in the person's list (only their own)
3. connect while stopped says `vm_not_running`; Wake from the phone starts it; `tunnel_down` until the hub is there; then
   running and connected
4. the phone's data socket through `/v1/relay/hub/{vm}/ws` reaches the hub: its greeting, its lists, a message written
   on the phone, the agent running on the VM, the answer back on the phone; a second device at the same time
5. plain HTTP on the same path; the hub never sees the account token and the hub's token never leaves the VM
6. no token, a wrong token, the organization's admin, someone else's Cloud Hub and the hub-to-hub surface are refused
7. Stop ends the phone's socket; Wake brings it back with nothing done on the VM, the conversation still there
8. sign out revokes the token everywhere and closes a socket still open
9. no token or code in the control plane's and the VM agent's logs

## A phone or a simulator against it

```bash
python3 e2e/mobile-hub/run.py --hub ... --backplane-repo ... --hold /tmp/mobile-rig [--public-host <this machine's address>]
```

After checks 1 to 7 it writes `/tmp/mobile-rig/rig.json` (`api`, `org`, `persona`, `vm`, `idp`, `idpCa`, `tokenFile`, `ports`)
and keeps everything up until `/tmp/mobile-rig/stop` exists. In the app: server = `api`, organization = `acme`.

- Browser sign-in: the identity provider signs the persona in from its page (`eng@acme.test`). Its certificate is the
  per-run CA in `idpCa`, issued for `localhost`: forward the two `ports` to the device (`ssh -L` to a Mac running the
  simulator, `adb reverse` for an Android emulator) so both addresses stay `127.0.0.1` / `localhost`, and trust the CA
  there (`xcrun simctl keychain booted add-root-cert idp-ca.crt`).
- Token sign-in: paste the contents of `tokenFile` (a token of the throwaway account in the throwaway database; mode
  0600, revoked and removed when the run goes on).
