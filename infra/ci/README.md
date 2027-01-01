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

A commit is tested as merged into main at that moment, and the status names that main commit. What is tested when:

- **A new commit of a pull request** from this repository: once, by itself.
- **The pull request labelled `next-to-merge`:** again each time main moves. No label, no new run.
- **A new main commit.** If exactly the same files passed in the last 24 hours, as after merging a tested pull request,
  the results are copied and name that run.
- **Every night after 05:17 local time:** all jobs on main, nothing skipped or copied.

A job is skipped only if the change cannot reach it (`REACH` in `ci.py`) and its latest result on main is green. It then
gets a success status that names the run that last did the job. If main's result is red, missing or not in yet, the job
runs. A path that `REACH` does not know runs everything. `ci.py run SHA --all` skips and copies nothing: use it on the
commit that is to be released. A run that a newer commit or a newer main replaces is
cancelled, its machines are deleted, and its statuses stay pending.

The number of new VMs is limited for the whole account. The checks leave most of them for other work and wait when there
are few left. They then show as pending, `waiting for a machine`, and go on by themselves. `ci.py starts` counts the
machines started and the runs cancelled in each hour.

```
infra/ci/ci.py try [REF] [--job web]   # a local commit, before pushing; sets no status; --all for every job
infra/ci/ci.py run SHA [--job web]     # a pushed commit; sets the statuses
infra/ci/install.sh                    # install or update the service (needs boat and gh signed in)
journalctl --user -u bpe-ci -f
```

Logs, screenshots and SBOMs are kept for 90 days in `~/.local/state/bpe-ci/runs/` on the machine that ran them, not on GitHub.
A failed nightly run also shows a desktop notification there. Pull requests from forks are not run by the
service: read the change, then use `run`.

A new check goes into a job script. A new job also needs a line in `JOBS` in `ci.py`, and `install.sh` run again after the merge.
