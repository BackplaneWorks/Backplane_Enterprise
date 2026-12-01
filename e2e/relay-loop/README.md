# Relay loop: a desktop hub talks to a bot on a remote hub through the Enterprise relay

`run.py` starts the real pieces and nothing else:

| piece | what runs |
| --- | --- |
| control plane | `bp-ent-api serve` with its mTLS relay listener, on a throwaway database and its own login role |
| the VM's side | `infra/boat/agent/boat-relay-agent.sh enroll` (local key + CSR), then `run` (`bp-ent-relay boat-agent`) |
| the desktop's side | `bp-ent-relay desktop-bridge` |
| the two hubs | real `backplane-hub` processes on temp homes; their agents are the Desktop repo's stand-in |

The hubs never reach each other directly: each one's only address for the other is its bridge's loopback door.

```bash
export BP_TEST_ADMIN_DATABASE_URL=...   # a throwaway Postgres superuser URL (environment only, never an argument)
python3 e2e/relay-loop/run.py \
  --hub /path/to/backplane-hub --backplane-repo /path/to/Backplane   # api and relay default to target/debug
```

What it proves (each line of output is one check; exit 1 when any failed):

1. the tunnel answers in both directions and its door refuses every path, method and query off the allowlist
2. the hubs pair through the tunnel (code, check code, approval)
3. a message from the desktop reaches the remote hub's uberbot, the agent runs **there**, the answer is back on the
   desktop, the hubs hold one live socket through the relay, and the reply reaches the desktop's client piece by
   piece while the remote agent is still writing
4. – 7. a message written while the desktop bridge / the relay itself / the remote hub / the VM's agent is down is
   held, arrives **exactly once** by itself afterwards, and is answered
8. the VM renews its device certificate over mTLS; the agent takes the new one by itself and messages keep arriving
9. a desktop whose old connection went silent (open, answering nothing) is let back in within seconds, and the
   connection that answers keeps the VM (local runs only)
10. a phone or web client's message (`message.send` on the desktop hub's data socket) takes the same road and is answered;
   a room on the remote hub is listed on the desktop; posts from the desktop and from a phone client land in it once each
   and its posts read back (run last: see the comment at step 10 in `run.py`).
11. no user token, enrollment token or hub token is in the control plane's or the bridges' logs

## Against a control plane that already runs

```bash
python3 e2e/relay-loop/run.py --hub ... --backplane-repo ... \
  --api-url https://enterprise.example.com --mtls-url https://enterprise.example.com:8443 --token-file ~/user.token
```

It creates one VM record named `relay-loop-e2e-…`, runs the "VM" side on this machine (outbound only), and stops and
deletes that VM at the end. The relay-restart check is not run there. Nothing else on the control plane is touched.

## The desktop as a person's really is: `--over-link`

Without it the desktop hub is started knowing the VM-side door as its own address (`BACKPLANE_URL`), which a real
desktop cannot do. With `--over-link` the desktop hub has no address the remote hub could call and pairs with
`machines.pair {overLink: true}` (CLI: `backplane pair --join http://127.0.0.1:3796 CODE --over-link`): the remote hub
records the desktop as "over its reverse link" and everything it sends comes over the desktop's own requests through
the relay. Needs a hub build with that option.

## A real agent on the remote hub

`--vm-hub-env-file FILE` (KEY=VALUE lines, what `bp-ent-relay vm-secrets-sync --provider-env` writes) starts the remote
hub with those variables and without the stand-in, so the answer comes from the real model, signed in by nothing but
what was handed to the VM.

## What it found

- `bp-ent-relay boat-agent | desktop-bridge` logged nothing without `RUST_LOG` (fixed: info by default).
- Desktop hub: two hubs that dial each other's `/far/ws` in the same instant kept closing each other's socket every
  3 s, so nothing streamed live and everything fell back to long-polling (fixed in the Desktop repo: jittered dial).
- Desktop hub: a hub that had just restarted answered `/far/rpc` with 404 for a moment; the sender took that as a
  refusal and gave the message up (fixed in the Desktop repo: 503 until the routes exist).

- Desktop hub: pairing through the bridge door recorded an address for the desktop that a real VM can never call
  (added in the Desktop repo: pairing over the reverse link, `--over-link` above).

Checks 3 (live socket) and 6 need a hub build with the two fixes.
