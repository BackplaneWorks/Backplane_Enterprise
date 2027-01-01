#!/usr/bin/env python3
"""Checks for this repository, run on our own machines instead of hosted runners.

Each job in JOBS runs infra/ci/jobs/<job>.sh in a fresh Boat VM that has a finite
lifetime and none of our stored credentials; the jobs in SHARED use one VM together. The result is a commit status named
ci/<job>, so a pull request shows it. Logs and artifacts stay on this machine.

  ci.py try [REF]       test a local commit, pushed or not; reports nothing to GitHub
  ci.py run SHA         test a pushed commit and report commit statuses
  ci.py serve           watch main and open pull requests, and run main every night

A commit is tested as it would be after merging into main. A pull request from a
fork is never run by `serve`: read it first, then use `run`.
"""
import argparse, concurrent.futures as cf, contextlib, datetime as dt, fcntl, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from pathlib import Path

REPO = os.environ.get("BPE_CI_REPO", "BackplaneWorks/Backplane_Enterprise")
BOAT = os.environ.get("BPE_CI_BOAT") or shutil.which("boat") or str(Path.home() / ".ascii/bin/boat")
STATE = Path(os.environ.get("BPE_CI_STATE") or Path.home() / ".local/state/bpe-ci")
MIRROR = STATE / "repo.git"
NIGHTLY = dt.time(5, 17)  # local time; daily, so new advisories surface without a push
KEEP_DAYS = 90

# job: (machine size, most seconds the script may take). The VM outlives that by TTL_MARGIN at most.
JOBS = {
    "rust-supply-chain": ("default", 1200),
    "rust-lint": ("large", 1800),
    "rust-tests": ("xlarge", 3600),
    "rust-security": ("large", 2400),
    "web": ("default", 1800),
    "web-visual": ("default", 1800),
    "sbom": ("default", 1200),
    "iac-and-secrets": ("small", 900),
    "vm-image": ("small", 900),
    "release-image": ("xlarge", 2400),
}
TTL_MARGIN = 900
# Under a minute each: one after another in one VM, each in its own copy of the source.
SHARED = ("rust-supply-chain", "sbom", "iac-and-secrets", "vm-image")
# New VMs are limited per hour and per day for the whole account. Leave this many for everyone else.
KEEP_FREE = {"hour": 70, "day": 200}
NEXT_LABEL = "next-to-merge"
TURN = "waiting for its turn to merge"
ABSENT = set()  # (commit, main, job) found to have no script


class Infra(Exception):
    """The machine failed, not the check."""


class Busy(Infra):
    """No new machine may be started now."""


def sh(*cmd, cwd=None, timeout=300, ok=True):
    p = subprocess.run([str(c) for c in cmd], cwd=cwd, timeout=timeout, text=True, capture_output=True)
    if ok and p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd[:4]))}: exit {p.returncode}: {(p.stderr or p.stdout).strip()[-600:]}")
    return p


def boat(*args, timeout=300):
    try:
        return sh(BOAT, *args, timeout=timeout).stdout
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        raise (Busy if "rate_limited" in str(e) else Infra)(str(e)) from e


def say(text):
    print(f"{dt.datetime.now():%H:%M:%S} {text}", flush=True)


def fetch():
    STATE.mkdir(parents=True, exist_ok=True)
    if not MIRROR.exists():
        sh("git", "init", "-q", "--bare", MIRROR)
        sh("git", "remote", "add", "origin", f"https://github.com/{REPO}.git", cwd=MIRROR)
    sh("git", "fetch", "-q", "--prune", "origin", "+refs/heads/*:refs/remotes/origin/*", "+refs/pull/*/head:refs/pull/*", cwd=MIRROR, timeout=900)


def merged_tree(repo, sha):
    """The tree of `sha` merged into main, and main's commit. Tree None: it conflicts."""
    main = sh("git", "rev-parse", "refs/remotes/origin/main", cwd=repo).stdout.strip()
    p = sh("git", "merge-tree", "--write-tree", "--no-messages", main, sha, cwd=repo, ok=False)
    if p.returncode > 1:
        raise RuntimeError(f"git merge-tree: {p.stderr.strip()[-400:]}")
    return (p.stdout.split()[0] if p.returncode == 0 else None), main


def status(sha, job, state, text, report):
    say(f"{sha[:10]} {job}: {state}: {text}")
    if report:
        for attempt in range(4):
            p = sh("gh", "api", "-X", "POST", f"repos/{REPO}/statuses/{sha}", "-f", f"state={state}",
                   "-f", f"context=ci/{job}", "-f", f"description={text[:139]}", ok=False)
            if p.returncode == 0:
                return
            time.sleep(5 * (attempt + 1))
        raise RuntimeError(f"could not set the status ci/{job} on {sha}: {p.stderr.strip()[-300:]}")


def lines(stream):
    """Text lines of `boat exec`, which wraps its output in JSON frames when it is piped."""
    rest = ""
    for raw in stream:
        try:
            frame = json.loads(raw)
            rest += frame.get("data") or "" if isinstance(frame, dict) else raw
        except ValueError:
            rest += raw
        *whole, rest = rest.split("\n")
        yield from whole
    if rest:
        yield rest


def free_to_start():
    try:
        left = json.loads(boat("limits", "--json", timeout=60))["starts"]
        short = [w for w, keep in KEEP_FREE.items() if left[w]["remaining"] <= keep]
    except (Infra, ValueError, KeyError, TypeError):
        return  # unknown: let the start itself say so
    if short:
        raise Busy(f"few starts left this {' and '.join(short)}")


@contextlib.contextmanager
def machine(jobs, src, sha):
    free_to_start()
    size = JOBS[jobs[0]][0] if len(jobs) == 1 else "default"
    name = jobs[0] if len(jobs) == 1 else "small-jobs"
    box = None
    created = boat("new", "--json", "--no-update", "--no-env", "--no-snapshots", "--type", size, "--ttl", sum(JOBS[j][1] for j in jobs) + TTL_MARGIN,
                   "--name", f"bpe-ci-{name}-{sha[:8]}", "--label", "purpose=bpe-ci", timeout=600)
    try:
        for line in created.splitlines():
            box = json.loads(line).get("id") or box
        if not box:
            raise Infra("no machine id")
        boat("files", "--no-update", "put", box, src, "/home/user/src.tgz", timeout=600)
        yield box
    finally:
        if box:
            p = sh(BOAT, "delete", "--no-update", "--yes", box, ok=False)
            if p.returncode:
                say(f"could not delete {box}; its lifetime ends it: {p.stderr.strip()[-200:]}")


def on_machine(box, job, steps, log, out):
    """Run one job on the VM. Returns (exit code, name of the last step).

    `steps` are the names in the job's script: the step goes into a public status, and
    anything else the job prints must not."""
    limit, d = JOBS[job][1], f"/home/user/{job}"
    cmd = f"mkdir -p {d}/src && cd {d}/src && tar -xzf /home/user/src.tgz && CI_OUT={d}/out timeout {limit} bash infra/ci/jobs/{job}.sh 2>&1; echo \"::exit $?\""
    code, step = None, "setup"
    with open(log, "w") as f:
        p = subprocess.Popen([BOAT, "exec", "--no-update", "--timeout", "0", box, "--", "bash", "-c", cmd],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        killer = threading.Timer(limit + 300, p.kill)
        killer.start()
        for line in lines(p.stdout):
            f.write(line + "\n")
            f.flush()
            if line.startswith("::step ") and line[7:] in steps:
                step = line[7:]
            elif m := re.fullmatch(r"::exit (\d+)", line):
                code = int(m[1])
        p.wait()
        killer.cancel()
    if code is None or p.returncode:
        raise Infra("the connection to the machine ended before the job did")
    boat("exec", "--no-update", "--timeout", "300", box, "--", "bash", "-c", f"mkdir -p {d}/out && tar -czf {d}/out.tgz -C {d}/out .", timeout=400)
    boat("files", "--no-update", "get", box, f"{d}/out.tgz", out, timeout=600)
    return code, step


def run_jobs(jobs, src, sha, base, steps, folder, report, moved=lambda: False):
    """Run these jobs on one machine. {job: True passed, False did not, None still waiting for a machine}"""
    done, todo, attempt, began, told = {}, list(jobs), 1, time.time(), False
    on = f"on main {base[:8]}"
    while todo and attempt < 3:
        try:
            with machine(todo, src, sha) as box:
                for job in list(todo):
                    started = time.time()
                    status(sha, job, "pending", f"running {on}", report)
                    told = False
                    code, step = on_machine(box, job, steps[job], folder / f"{job}.log", folder / f"{job}.tgz")
                    took = f"{(time.time() - started) / 60:.1f} min, {on}"
                    if code:
                        status(sha, job, "failure", f"{'timed out in' if code == 124 else 'failed at'}: {step} ({took})", report)
                    else:
                        status(sha, job, "success", f"passed ({took})", report)
                    done[job] = code == 0
                    todo.remove(job)
        except Busy as e:
            if not told:  # once: GitHub keeps at most 1000 statuses per commit and name
                for job in todo:
                    status(sha, job, "pending", f"waiting for a machine, {on}", report)
                told = True
            if moved() or time.time() - began > 3600:  # still pending: `serve` starts it again, on the main of that moment
                return {**done, **dict.fromkeys(todo)}
            say(f"{sha[:10]} {', '.join(todo)}: {str(e)[-200:]}")
            time.sleep(120)
        except Infra as e:
            say(f"{sha[:10]} {', '.join(todo)}: machine trouble, attempt {attempt}: {e}")
            attempt += 1
    for job in todo:
        status(sha, job, "error", f"the machine failed twice; the check did not finish ({on})", report)
        done[job] = False
    return done


def run(repo, sha, jobs, report):
    """Run the jobs on one commit. True: all passed. None: not finished, or another run holds this commit."""
    STATE.mkdir(parents=True, exist_ok=True)
    with open(STATE / f"{sha}.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            say(f"{sha[:10]} is already being tested")
            return None
        tree, base = merged_tree(repo, sha)
        if not tree:
            for job in jobs:
                status(sha, job, "failure", f"conflicts with main {base[:8]}", report)
            return False
        scripts = {j: sh("git", "show", f"{tree}:infra/ci/jobs/{j}.sh", cwd=repo, ok=False).stdout for j in jobs}
        for job in [j for j in jobs if not scripts[j]]:
            say(f"{sha[:10]} {job}: this commit has no such job")
            ABSENT.add((sha, base, job))
        jobs = [j for j in jobs if scripts[j]]
        if not jobs:
            return None
        folder = STATE / "runs" / f"{dt.datetime.now():%Y%m%d-%H%M%S}-{sha[:10]}"
        folder.mkdir(parents=True)
        with tempfile.TemporaryDirectory(dir=STATE) as tmp:
            src = Path(tmp) / "src.tgz"
            sh("git", "archive", "-o", src, tree, cwd=repo)
            steps = {j: set(re.findall(r"^step ([a-z0-9 -]{1,60})$", scripts[j], re.M)) for j in jobs}
            groups = [g for g in [[j for j in jobs if j in SHARED], *([j] for j in jobs if j not in SHARED)] if g]
            # A result on an older main is no use, so it is not worth a machine.
            moved = lambda: report and sh("git", "rev-parse", "refs/remotes/origin/main", cwd=repo, ok=False).stdout.strip() != base
            with cf.ThreadPoolExecutor(len(groups)) as pool:
                results = [v for d in pool.map(lambda g: run_jobs(g, src, sha, base, steps, folder, report, moved), groups) for v in d.values()]
        say(f"{sha[:10]}: {results.count(True)}/{len(jobs)} passed, {results.count(None)} still waiting; logs in {folder}")
        return False if False in results else None if None in results else True


def being_tested(sha):
    """Whether a run on this machine holds the commit."""
    with open(STATE / f"{sha}.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True


def statuses(sha):
    """{job: (state, description)} as GitHub has them."""
    have = json.loads(sh("gh", "api", f"repos/{REPO}/commits/{sha}/status?per_page=100").stdout)["statuses"]
    return {s["context"][3:]: (s["state"], s["description"] or "") for s in have if s["context"].startswith("ci/")}


def unfinished(have, main, again):
    """Jobs to run now, given a commit's statuses. `again`: also those whose result is from an older main."""
    def open_(job):
        state, text = have.get(job, ("", ""))
        if not state:
            return again or not have  # a job newer than this commit's results waits for its turn too
        if state == "pending":
            return again or text != TURN  # its run was cut off or had no machine: the caller checks that none is going
        return again and f"on main {main[:8]}" not in text and f"with main {main[:8]}" not in text
    return [j for j in JOBS if open_(j)]


def next_to_merge(prs):
    """The one pull request that is tested again when main moves: the labelled one, else the oldest that is no draft."""
    labelled = [p for p in prs if NEXT_LABEL in [l["name"] for l in p["labels"]]]
    ready = labelled or [p for p in prs if not p["draft"]]
    return min(ready, key=lambda p: p["number"])["head"]["sha"] if ready else None


def notify(text):
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "-u", "critical", "Backplane Enterprise checks", text], check=False)


def serve(every):
    busy, nightly_file = {}, STATE / "nightly"
    def go(sha, jobs, nightly=False):
        try:
            if run(MIRROR, sha, jobs, True) is False and nightly:
                notify(f"The nightly run failed on main {sha[:8]}.")
        except Exception as e:
            say(f"{sha[:10]}: {e}")
            if nightly:
                notify(f"The nightly run did not finish: {e}"[:200])
    def start(sha, jobs, nightly=False):
        if jobs and not (sha in busy and busy[sha].is_alive()):
            busy[sha] = threading.Thread(target=go, args=(sha, jobs, nightly), daemon=True)
            busy[sha].start()
            return True
        return False
    while True:
        try:
            fetch()
            main = sh("git", "rev-parse", "refs/remotes/origin/main", cwd=MIRROR).stdout.strip()
            now = dt.datetime.now()
            last = nightly_file.read_text().strip() if nightly_file.exists() else ""
            if now.time() >= NIGHTLY and last != str(now.date()) and start(main, list(JOBS), True):
                nightly_file.write_text(str(now.date()))
            prs = [p for p in json.loads(sh("gh", "api", f"repos/{REPO}/pulls?state=open&per_page=100").stdout)
                   if (p["head"]["repo"] or {}).get("full_name") == REPO]
            turn = next_to_merge(prs)
            for sha in {main, *(p["head"]["sha"] for p in prs)}:
                if being_tested(sha):
                    continue
                have = statuses(sha)
                if sha not in (main, turn):
                    for job in [j for j, (state, _) in have.items() if state == "error"]:  # the machine's fault, not the commit's
                        status(sha, job, "pending", TURN, True)
                        have[job] = ("pending", TURN)
                todo = unfinished(have if sha != main else {j: (s, f"on main {main[:8]}") for j, (s, _) in have.items()}, main, sha in (main, turn))
                start(sha, [j for j in todo if (sha, main, j) not in ABSENT])
            for old in (STATE / "runs").glob("*"):
                if time.time() - old.stat().st_mtime > KEEP_DAYS * 86400:
                    shutil.rmtree(old, ignore_errors=True)
        except Exception as e:  # keep watching through a network fault
            say(f"watch: {e}")
        time.sleep(every)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = a.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("try"); t.add_argument("ref", nargs="?", default="HEAD")
    r = sub.add_parser("run"); r.add_argument("sha")
    for p in (t, r):
        p.add_argument("--job", action="append", choices=list(JOBS), help="only this job; repeat for more")
    s = sub.add_parser("serve"); s.add_argument("--every", type=int, default=60)
    o = a.parse_args()
    if o.cmd == "serve":
        STATE.mkdir(parents=True, exist_ok=True)
        serve(o.every)
    local = o.cmd == "try"
    repo = Path(sh("git", "rev-parse", "--show-toplevel").stdout.strip()) if local else MIRROR
    sh("git", "fetch", "-q", "origin", "main", cwd=repo) if local else fetch()
    sha = sh("git", "rev-parse", "--verify", f"{o.ref if local else o.sha}^{{commit}}", cwd=repo).stdout.strip()
    sys.exit(0 if run(repo, sha, o.job or list(JOBS), not local) else 1)


if __name__ == "__main__":
    main()
