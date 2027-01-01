#!/usr/bin/env python3
"""Checks for this repository, run on our own machines instead of hosted runners.

Each job in JOBS runs infra/ci/jobs/<job>.sh in a fresh Boat VM that has a finite
lifetime and none of our stored credentials; the jobs in SHARED use one VM together. The result is a commit status named
ci/<job>, so a pull request shows it. Logs and artifacts stay on this machine.

  ci.py try [REF]       test a local commit, pushed or not; reports nothing to GitHub
  ci.py run SHA         test a pushed commit and report commit statuses
  ci.py serve           watch main and open pull requests, and run main every night
  ci.py starts          machines started and runs cancelled, per hour

try and run leave out the jobs that the change does not reach, unless --all or --job says otherwise.

A commit is tested as it would be after merging into main. A pull request from a
fork is never run by `serve`: read it first, then use `run`.
"""
import argparse, collections, concurrent.futures as cf, contextlib, datetime as dt, fcntl, json, os, posixpath, re, shutil, subprocess, sys, tempfile, threading, time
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
KEEP_FREE = {"hour": 250, "day": 200}
NEXT_LABEL = "next-to-merge"
TURN = "waiting for its turn to merge"
REPLACED = "cancelled: a newer commit or a newer main replaced this run"
# Which jobs a changed path can affect: the first line that fits counts. A path that fits none, and
# one marked ALL, runs everything. The secret scan reads every file, so it always runs.
ALL, ALWAYS = tuple(JOBS), ("iac-and-secrets",)
RUST = ("rust-lint", "rust-tests", "rust-security", "release-image")
REACH = (
    (r"infra/ci/|Cargo\.|\.cargo/|deny\.toml$|crates/([^/]+/)*(Cargo\.toml|build\.rs)$", ALL),
    (r"crates/", RUST),
    (r"web/package(-lock)?\.json$", ("web", "web-visual", "sbom", "release-image")),
    (r"web/", ("web", "web-visual", "release-image")),
    (r"infra/(docker|ops)/", ("release-image",)),
    (r"infra/boat/", ("vm-image", "release-image")),
    (r"infra/(budget|helm|microvm|staging|terraform)/", ()),
    (r"(docs|e2e|scripts)/|(README\.md|LICENSE)$", ()),
)
SAME_FILES_HOURS = 24  # how long a pass counts for another commit with exactly the same files
KEEP_RESULTS_DAYS = 14
ABSENT = set()  # (commit, main, job) found to have no script


class Infra(Exception):
    """The machine failed, not the check."""


class Busy(Infra):
    """No new machine may be started now."""


class Cancelled(Exception):
    """A newer commit or a newer main replaced this run."""


class Control:
    """Lets `serve` stop a run: it ends the commands on its machines and keeps new ones from starting."""

    def __init__(self):
        self.stop, self.settled, self.procs, self.lock, self.base = threading.Event(), threading.Event(), set(), threading.Lock(), None

    def cancel(self):
        with self.lock:
            self.stop.set()
            for p in self.procs:
                p.kill()

    def check(self):
        if self.stop.is_set():
            raise Cancelled

    @contextlib.contextmanager
    def watching(self, p):
        with self.lock:
            self.procs.add(p)
            if self.stop.is_set():
                p.kill()
        try:
            yield
        finally:
            with self.lock:
                self.procs.discard(p)


STARTING, BOOKS = threading.Lock(), threading.Lock()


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


def log_event(event, **more):
    """One line per machine started, deleted or left over, and per cancelled run: see `ci.py starts`."""
    with BOOKS, open(STATE / "machines.jsonl", "a") as f:
        f.write(json.dumps({"at": f"{dt.datetime.now().astimezone():%Y-%m-%dT%H:%M:%S%z}", "event": event, **more}) + "\n")


def process_age(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def delete_machine(box, event="delete", **more):
    p = sh(BOAT, "delete", "--no-update", "--yes", box, ok=False)
    if p.returncode:
        say(f"could not delete {box}; its lifetime ends it: {p.stderr.strip()[-200:]}")
    log_event(event, box=box, ok=p.returncode == 0, **more)
    (STATE / "machines" / box).unlink(missing_ok=True)


def delete_leftovers():
    """Machines of a runner that was stopped or killed before it could delete them."""
    for f in (STATE / "machines").glob("*"):
        owner = json.loads(f.read_text())
        if process_age(owner["pid"]) != owner["age"]:
            delete_machine(f.name, "leftover", job=owner["job"], sha=owner["sha"])


def results_for(tree):
    """{job: the latest result} for exactly these files. `pass` names the run that really did the job, also for a skip."""
    try:
        return json.loads((STATE / "results" / tree).read_text())
    except (OSError, ValueError):
        return {}


def remember(tree, job, how, sha, real=None, base=None):
    """how: passed, failed or skipped. real: the run that passed. base: for a skip, the main it was compared with."""
    with BOOKS:
        f = STATE / "results" / tree
        f.parent.mkdir(exist_ok=True)
        have = results_for(tree)
        have[job] = {"how": how, "sha": sha, "pass": real, "base": base, "at": time.time()}
        new = f.with_suffix(".new")
        new.write_text(json.dumps(have))
        new.replace(f)


def main_passes(repo, main):
    """{job: the run that passed} for the jobs whose latest result on this main commit is green and leads back to a real pass."""
    kept = results_for(sh("git", "rev-parse", main + "^{tree}", cwd=repo).stdout.strip())
    green = {j for j, (state, _) in statuses(main).items() if state == "success"}
    return {j: k["pass"] for j, k in kept.items() if j in green and k["how"] != "failed" and k["pass"]}


def affected(repo, tree, base):
    """The jobs that a change from `base` to `tree` can reach."""
    paths = sh("git", "diff", "--no-renames", "--name-only", "-z", base, tree, cwd=repo).stdout.split("\0")[:-1]
    # Files outside crates/ that Rust code compiles in, by relative path, count as Rust.
    found = sh("git", "grep", "-noE", r'"(\.\./)+[^"]+"', tree, "--", "crates/*.rs", cwd=repo, ok=False)
    if found.returncode > 1:  # 1: nothing found
        return set(JOBS)
    compiled_in = set()
    for line in found.stdout.splitlines():
        _, source, _, text = line.split(":", 3)
        compiled_in.add(posixpath.normpath(posixpath.join(posixpath.dirname(source), text.strip('"'))))
    jobs = set(ALWAYS)
    for path in paths:
        if path in compiled_in:
            jobs.update(RUST)
        jobs.update(next((reach for pattern, reach in REACH if re.match(pattern, path)), ALL))
    return jobs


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
    except (Infra, ValueError, KeyError, TypeError) as e:
        raise Busy(f"cannot tell how many starts are left: {e}") from e
    if short:
        raise Busy(f"few starts left this {' and '.join(short)}")


@contextlib.contextmanager
def machine(jobs, src, sha, ctl):
    size = JOBS[jobs[0]][0] if len(jobs) == 1 else "default"
    name = jobs[0] if len(jobs) == 1 else "small-jobs"
    box = None
    with STARTING:  # one at a time, so that each sees what the one before it used
        ctl.check()
        free_to_start()
        created = boat("new", "--json", "--no-update", "--no-env", "--no-snapshots", "--type", size, "--ttl", sum(JOBS[j][1] for j in jobs) + TTL_MARGIN,
                       "--name", f"bpe-ci-{name}-{sha[:8]}", "--label", "purpose=bpe-ci", timeout=600)
        for line in created.splitlines():
            box = json.loads(line).get("id") or box
        log_event("start", job=name, sha=sha, box=box)
    if not box:
        raise Infra("no machine id")
    try:
        (STATE / "machines").mkdir(exist_ok=True)
        (STATE / "machines" / box).write_text(json.dumps({"pid": os.getpid(), "age": process_age(os.getpid()), "job": name, "sha": sha}))
        ctl.check()
        boat("files", "--no-update", "put", box, src, "/home/user/src.tgz", timeout=600)
        yield box
    finally:
        delete_machine(box, job=name, sha=sha)


def on_machine(box, job, steps, log, out, ctl):
    """Run one job on the VM. Returns (exit code, name of the last step).

    `steps` are the names in the job's script: the step goes into a public status, and
    anything else the job prints must not."""
    limit, d = JOBS[job][1], f"/home/user/{job}"
    cmd = f"mkdir -p {d}/src && cd {d}/src && tar -xzf /home/user/src.tgz && CI_OUT={d}/out timeout {limit} bash infra/ci/jobs/{job}.sh 2>&1; echo \"::exit $?\""
    code, step = None, "setup"
    ctl.check()
    with open(log, "w") as f:
        p = subprocess.Popen([BOAT, "exec", "--no-update", "--timeout", "0", box, "--", "bash", "-c", cmd],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        killer = threading.Timer(limit + 300, p.kill)
        killer.start()
        with ctl.watching(p):
            for line in lines(p.stdout):
                f.write(line + "\n")
                f.flush()
                if line.startswith("::step ") and line[7:] in steps:
                    step = line[7:]
                elif m := re.fullmatch(r"::exit (\d+)", line):
                    code = int(m[1])
            p.wait()
        killer.cancel()
        p.stdout.close()
    ctl.check()  # before anything is made of the exit code
    if code is None or p.returncode:
        raise Infra("the connection to the machine ended before the job did")
    boat("exec", "--no-update", "--timeout", "300", box, "--", "bash", "-c", f"mkdir -p {d}/out && tar -czf {d}/out.tgz -C {d}/out .", timeout=400)
    boat("files", "--no-update", "get", box, f"{d}/out.tgz", out, timeout=600)
    return code, step


def run_jobs(jobs, src, sha, base, steps, folder, report, ctl, keep=lambda job, ok: None):
    """Run these jobs on one machine. {job: True passed, False did not, None not finished}"""
    done, todo, attempt, told = {}, list(jobs), 1, False
    on = f"on main {base[:8]}"
    while todo and attempt < 3:
        try:
            with machine(todo, src, sha, ctl) as box:
                for job in list(todo):
                    started = time.time()
                    status(sha, job, "pending", f"running {on}", report)
                    told = False
                    code, step = on_machine(box, job, steps[job], folder / f"{job}.log", folder / f"{job}.tgz", ctl)
                    took = f"{(time.time() - started) / 60:.1f} min, {on}"
                    ctl.check()
                    if code:
                        status(sha, job, "failure", f"{'timed out in' if code == 124 else 'failed at'}: {step} ({took})", report)
                    else:
                        status(sha, job, "success", f"passed ({took})", report)
                    keep(job, code == 0)
                    done[job] = code == 0
                    todo.remove(job)
        except Cancelled:
            break
        except Busy as e:
            if not told:  # once: GitHub keeps at most 1000 statuses per commit and name
                for job in todo:
                    status(sha, job, "pending", f"waiting for a machine, {on}", report)
                told = True
            say(f"{sha[:10]} {', '.join(todo)}: {str(e)[-200:]}")
            ctl.stop.wait(120)
        except Infra as e:
            if ctl.stop.is_set():
                break
            say(f"{sha[:10]} {', '.join(todo)}: machine trouble, attempt {attempt}: {e}")
            attempt += 1
    for job in todo:
        if ctl.stop.is_set():
            status(sha, job, "pending", f"{REPLACED} ({on})", report)
            done[job] = None
        else:
            status(sha, job, "error", f"the machine failed twice; the check did not finish ({on})", report)
            done[job] = False
    return done


def settle_without_machine(repo, tree, base, sha, jobs):
    """Report the jobs that need no machine. Returns the jobs left to run.

    The same files passed lately, or the change does not reach the job and it is green on main. A skip always leads
    back to a run that did the job: without one, the job runs."""
    on, is_main, known = f"on main {base[:8]}", sha == base, results_for(tree)
    reach = set(jobs) if is_main else affected(repo, tree, base)
    on_main = {} if is_main else main_passes(repo, base)
    left = []
    for job in jobs:
        k = known.get(job) or {"how": None}
        if k["how"] == "passed" and time.time() - k["at"] < SAME_FILES_HOURS * 3600:
            status(sha, job, "success", f"passed in run {k['pass']}, which had the same files, {on}", True)
        elif is_main and k["how"] == "skipped" and main_passes(repo, k["base"]).get(job):  # still green on the main before the merge
            real = main_passes(repo, k["base"])[job]
            status(sha, job, "success", f"skipped: the merged change does not reach it, last passed in run {real}, {on}", True)
            remember(tree, job, "skipped", sha, real, k["base"])
        elif job not in reach and on_main.get(job):
            status(sha, job, "success", f"skipped: this change does not reach it, last passed in run {on_main[job]}, {on}", True)
            remember(tree, job, "skipped", sha, on_main[job], base)
        else:
            left.append(job)
    return left


def run(repo, sha, jobs, report, ctl=None, narrow=False):
    """Run the jobs on one commit. `narrow`: leave out what the change does not reach or what has passed with the same files.

    True: all passed. None: not finished, or another run holds this commit."""
    ctl = ctl or Control()
    STATE.mkdir(parents=True, exist_ok=True)
    with open(STATE / f"{sha}.lock", "w") as lock:
        for attempt in range(10):  # `being_tested` holds it for an instant
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                ctl.stop.wait(.1)
        else:
            say(f"{sha[:10]} is already being tested")
            return None
        tree, base = merged_tree(repo, sha)
        ctl.base = base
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
        name = f"{dt.datetime.now():%Y%m%d-%H%M%S}-{sha[:10]}"
        if narrow and report:
            jobs = settle_without_machine(repo, tree, base, sha, jobs)
            ctl.settled.set()
        elif narrow:
            reach, on_main = affected(repo, tree, base), main_passes(repo, base)
            left = [j for j in jobs if j in reach or j not in on_main]
            say(f"{sha[:10]}: not reached by this change, and green on main: {', '.join(j for j in jobs if j not in left) or 'none'}")
            jobs = left
        if not jobs:
            say(f"{sha[:10]}: no machine needed")
            return True
        folder = STATE / "runs" / name
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=STATE) as tmp:
            src = Path(tmp) / "src.tgz"
            sh("git", "archive", "-o", src, tree, cwd=repo)
            steps = {j: set(re.findall(r"^step ([a-z0-9 -]{1,60})$", scripts[j], re.M)) for j in jobs}
            keep = (lambda job, ok: remember(tree, job, "passed" if ok else "failed", sha, name if ok else None)) if report else (lambda job, ok: None)
            groups = [g for g in [[j for j in jobs if j in SHARED], *([j] for j in jobs if j not in SHARED)] if g]
            with cf.ThreadPoolExecutor(len(groups)) as pool:
                results = [v for d in pool.map(lambda g: run_jobs(g, src, sha, base, steps, folder, report, ctl, keep), groups) for v in d.values()]
        if ctl.stop.is_set():
            log_event("cancel", sha=sha, run=name, unfinished=results.count(None))
        say(f"{sha[:10]}: {results.count(True)}/{len(jobs)} passed, {results.count(None)} not finished{', cancelled' if ctl.stop.is_set() else ''}; logs in {folder}")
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
    """The one pull request that is tested again when main moves: the labelled one (the oldest, if several are)."""
    ready = [p for p in prs if NEXT_LABEL in [l["name"] for l in p["labels"]]]
    return min(ready, key=lambda p: p["number"])["head"]["sha"] if ready else None


def replaced(sha, base, main, turn, heads):
    """Whether nobody needs this run any more."""
    return sha not in heads or (sha == turn and base not in (None, main))


def notify(text):
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "-u", "critical", "Backplane Enterprise checks", text], check=False)


def serve(every):
    busy, nightly_file = {}, STATE / "nightly"  # busy: commit -> (thread, control)
    STATE.mkdir(parents=True, exist_ok=True)
    delete_leftovers()
    def go(sha, jobs, ctl, nightly):
        try:
            result = run(MIRROR, sha, jobs, True, ctl, narrow=not nightly)
            if nightly and result is not None:  # not when it was cancelled or cut off: then it is still due
                nightly_file.write_text(str(dt.date.today()))
                if not result:
                    notify(f"The nightly run failed on main {sha[:8]}.")
        except Exception as e:
            say(f"{sha[:10]}: {e}")
            if nightly:
                nightly_file.write_text(str(dt.date.today()))
                notify(f"The nightly run did not finish: {e}"[:200])
        finally:
            ctl.settled.set()
    def start(sha, jobs, nightly=False):
        if jobs and not (sha in busy and busy[sha][0].is_alive()):
            ctl = Control()
            t = threading.Thread(target=go, args=(sha, jobs, ctl, nightly), daemon=True)
            busy[sha] = (t, ctl)
            t.start()
            return True
        return False
    while True:
        try:
            fetch()
            main = sh("git", "rev-parse", "refs/remotes/origin/main", cwd=MIRROR).stdout.strip()
            prs = [p for p in json.loads(sh("gh", "api", f"repos/{REPO}/pulls?state=open&per_page=100").stdout)
                   if (p["head"]["repo"] or {}).get("full_name") == REPO]
            turn, heads = next_to_merge(prs), {main, *(p["head"]["sha"] for p in prs)}
            for sha, (thread, ctl) in list(busy.items()):
                if not thread.is_alive():
                    del busy[sha]
                elif not ctl.stop.is_set() and replaced(sha, ctl.base, main, turn, heads):
                    say(f"{sha[:10]}: cancelled, replaced")
                    ctl.cancel()
            now = dt.datetime.now()
            last = nightly_file.read_text().strip() if nightly_file.exists() else ""
            if now.time() >= NIGHTLY and last != str(now.date()):
                start(main, list(JOBS), True)
            for sha in sorted(heads, key=lambda x: x != main):  # main first: the others build on its results
                if sha in busy and busy[sha][0].is_alive() or being_tested(sha):
                    continue
                have = statuses(sha)
                if sha not in (main, turn):
                    # Neither the machine's fault nor a run replaced while it was this one's turn says anything about the commit.
                    for job in [j for j, (state, text) in have.items() if state == "error" or state == "pending" and text.startswith(REPLACED)]:
                        status(sha, job, "pending", TURN, True)
                        have[job] = ("pending", TURN)
                todo = unfinished(have if sha != main else {j: (s, f"on main {main[:8]}") for j, (s, _) in have.items()}, main, sha in (main, turn))
                if sha == turn and sha != main:  # a skip does not outlive a failure on main
                    red = {j for j, (state, _) in statuses(main).items() if state in ("failure", "error")}
                    todo += [j for j in red & set(have) if have[j][1].startswith("skipped") and j not in todo]
                if start(sha, [j for j in todo if (sha, main, j) not in ABSENT]) and sha == main:
                    busy[sha][1].settled.wait(120)  # copied results first, then the pull requests
            for old in (STATE / "results").glob("*"):
                if time.time() - old.stat().st_mtime > KEEP_RESULTS_DAYS * 86400:
                    old.unlink(missing_ok=True)
            for old in (STATE / "runs").glob("*"):
                if time.time() - old.stat().st_mtime > KEEP_DAYS * 86400:
                    shutil.rmtree(old, ignore_errors=True)
        except Exception as e:  # keep watching through a network fault
            say(f"watch: {e}")
        time.sleep(every)


def starts():
    """Per hour: machines started, and runs cancelled."""
    hours = collections.defaultdict(collections.Counter)
    for line in (STATE / "machines.jsonl").read_text().splitlines():
        e = json.loads(line)
        hours[e["at"][:13]][e["event"]] += 1
    for hour, n in sorted(hours.items()):
        print(f"{hour}:00  started {n['start']}  cancelled {n['cancel']}  leftovers deleted {n['leftover']}")


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = a.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("try"); t.add_argument("ref", nargs="?", default="HEAD")
    r = sub.add_parser("run"); r.add_argument("sha")
    for p in (t, r):
        p.add_argument("--job", action="append", choices=list(JOBS), help="only this job; repeat for more")
        p.add_argument("--all", action="store_true", help="also the jobs that the change does not reach")
    s = sub.add_parser("serve"); s.add_argument("--every", type=int, default=60)
    sub.add_parser("starts")
    o = a.parse_args()
    if o.cmd == "starts":
        return starts()
    if o.cmd == "serve":
        serve(o.every)
    local = o.cmd == "try"
    repo = Path(sh("git", "rev-parse", "--show-toplevel").stdout.strip()) if local else MIRROR
    sh("git", "fetch", "-q", "origin", "main", cwd=repo) if local else fetch()
    sha = sh("git", "rev-parse", "--verify", f"{o.ref if local else o.sha}^{{commit}}", cwd=repo).stdout.strip()
    sys.exit(0 if run(repo, sha, o.job or list(JOBS), not local, narrow=not (o.all or o.job)) else 1)


if __name__ == "__main__":
    main()
