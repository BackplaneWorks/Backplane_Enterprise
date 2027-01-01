# Checks

These replace GitHub-hosted runners. `ci.py` runs on one of our own machines. For each commit it starts one
[Boat](https://boat.dev) VM per job (the four shortest jobs share one), with a finite lifetime and none of our stored credentials, runs
`jobs/<job>.sh` in it, and sets a commit status named `ci/<job>`.

| Job | Checks |
| --- | --- |
| `rust-supply-chain` | `cargo deny check`, `cargo audit` |
| `rust-lint` | clippy, warnings denied |
| `rust-tests` | workspace tests against PostgreSQL 16 |
| `rust-security` | security regression suite, ignored tests included, against PostgreSQL 16 |
| `web` | `npm audit`, typecheck, unit and contract tests, production build |
| `web-visual` | visual sweep of the portal in Chrome |
| `sbom` | CycloneDX files for the Rust crates and the portal |
| `iac-and-secrets` | gitleaks, trivy on `infra/` |
| `vm-image` | `packer validate` |
| `release-image` | the release image builds from the files `infra/ops/fast-deploy.sh` sends, and starts |

All jobs run on every new commit of a pull request from this repository, on every new main commit, and on main nightly
after 05:17 local time. A commit is tested as merged into main at that moment, and the status names that main commit.
When main moves, only the next pull request to merge is tested again: the one labelled `next-to-merge`, or the oldest
open one if none has the label. The others keep their results until it is their turn.

The number of new VMs is limited for the whole account. The checks leave some for other work and wait when there are
few left. They then show as pending, `waiting for a machine`, and go on by themselves.

```
infra/ci/ci.py try [REF] [--job web]   # a local commit, before pushing; sets no status
infra/ci/ci.py run SHA [--job web]     # a pushed commit; sets the statuses
infra/ci/install.sh                    # install or update the service (needs boat and gh signed in)
journalctl --user -u bpe-ci -f
```

Logs, screenshots and SBOMs are kept for 90 days in `~/.local/state/bpe-ci/runs/` on the machine that ran them, not on GitHub.
A failed nightly run also shows a desktop notification there. Pull requests from forks are not run by the
service: read the change, then use `run`.

A new check goes into a job script. A new job also needs a line in `JOBS` in `ci.py`, and `install.sh` run again after the merge.
