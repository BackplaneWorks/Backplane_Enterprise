#!/usr/bin/env python3
"""Tests for ci.py: a real git repository, and stand-ins for Boat and GitHub."""
import datetime as dt, json, os, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path

ROOT = Path(tempfile.mkdtemp(prefix="bpe-ci-test-"))
os.environ.update(BPE_CI_STATE=str(ROOT / "state"), BPE_CI_BOAT=str(ROOT / "boat"), PATH=f"{ROOT}:{os.environ['PATH']}",
                  GIT_CONFIG_GLOBAL="/dev/null", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci  # noqa: E402

# The stand-in machine: `exec` prints what jobs/<job>.sh would end with, from $ROOT/exit-<job>, and holds while $ROOT/hold exists.
(ROOT / "boat").write_text(f'''#!/usr/bin/env python3
import json, os, re, sys, time, uuid
R, a = {str(ROOT)!r}, sys.argv[1:]
def note(*x): open(R + "/calls", "a").write(json.dumps(x) + "\\n")
if a[0] == "limits": print(json.dumps({{"starts": {{"hour": {{"remaining": int(open(R + "/left").read())}}, "day": {{"remaining": int(open(R + "/left-today").read())}}}}}}))
elif a[0] == "new":
    box = "bx_" + uuid.uuid4().hex[:8]; note("new", box, a[a.index("--name") + 1]); print(json.dumps({{"id": box}}))
elif a[0] == "delete": note("delete", a[-1])
elif a[0] == "exec" and (m := re.search(r"jobs/([a-z-]+)[.]sh", a[-1])):
    note("job", m[1]); print("::step setup", flush=True)
    if os.path.exists(R + "/loud"): print(("x" * 99 + "\\n") * 5000, flush=True)
    while os.path.exists(R + "/hold"): time.sleep(.05)
    f = R + "/exit-" + m[1]; print("::exit " + (open(f).read() if os.path.exists(f) else "0"), flush=True)
''')
(ROOT / "boat").chmod(0o755)


def git(*a):
    return subprocess.run(["git", *a], cwd=ROOT / "repo", check=True, capture_output=True, text=True).stdout.strip()


def commit(parent, files):
    """A commit with these files changed (None deletes)."""
    git("checkout", "-q", "--detach", parent)
    for path, text in files.items():
        f = ROOT / "repo" / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.unlink() if text is None else f.write_text(text)
    git("add", "-A")
    git("commit", "-q", "-m", "x")
    return git("rev-parse", "HEAD")


def merge(main, sha):
    git("checkout", "-q", "--detach", main)
    git("merge", "-q", "--no-ff", "-m", "merge", sha)
    return git("rev-parse", "HEAD")


def set_main(sha):
    git("update-ref", "refs/remotes/origin/main", sha)


class Case(unittest.TestCase):
    def setUp(self):
        subprocess.run(["rm", "-rf", ROOT / "state", ROOT / "repo", ROOT / "hold", ROOT / "loud", ROOT / "calls", *ROOT.glob("exit-*")], check=True)
        (ROOT / "repo").mkdir()
        (ROOT / "calls").touch()
        (ROOT / "left").write_text(str(ci.KEEP_FREE["hour"] + 50))
        (ROOT / "left-today").write_text(str(ci.KEEP_FREE["day"] + 50))
        git("init", "-q")
        files = {f"infra/ci/jobs/{j}.sh": "step setup\n" for j in ci.JOBS}
        files |= {"crates/a/src/lib.rs": 'const X: &str = include_str!("../../../infra/helm/x/map.yaml");\n', "infra/helm/x/map.yaml": "a", "infra/helm/x/other.yaml": "a",
                  "web/src/a.ts": "a", "web/package-lock.json": "a", "docs/a.md": "a", "Cargo.lock": "a"}
        git("checkout", "-q", "--orphan", "start")
        git("commit", "-q", "--allow-empty", "-m", "root")
        self.main = commit("HEAD", files)
        set_main(self.main)
        ci.MIRROR, ci.ABSENT = ROOT / "repo", set()
        self.posted = {}  # commit -> {job: (state, text)}
        self.history = []
        ci.say = lambda text: None
        ci.notify = lambda text: None
        ci.status = self.status
        ci.statuses = lambda sha: dict(self.posted.get(sha, {}))

    def status(self, sha, job, state, text, report):
        assert len(text) < 140, text
        if report:
            self.posted.setdefault(sha, {})[job] = (state, text)
            self.history.append((sha, job, state, text))

    def calls(self, kind):
        return [c[1:] for c in map(json.loads, (ROOT / "calls").read_text().splitlines()) if c[0] == kind]

    def ran(self):
        return sorted(c[0] for c in self.calls("job"))

    def green_main(self):
        self.assertTrue(self.go(self.main, narrow=False))
        (ROOT / "calls").write_text("")

    def go(self, sha, **kw):
        return ci.run(ci.MIRROR, sha, list(ci.JOBS), True, narrow=kw.pop("narrow", True), **kw)

    def wait(self, f, what="in time"):
        end = time.time() + 15
        while not f():
            self.assertLess(time.time(), end, f"not {what}")
            time.sleep(.02)


class Reach(Case):
    def reach(self, files):
        sha = commit(self.main, files)
        return ci.affected(ci.MIRROR, sha, self.main)

    def test_paths(self):
        everything, always = set(ci.JOBS), {"iac-and-secrets"}
        for path, want in {"docs/a.md": always, "infra/terraform/x.tf": always, "infra/helm/x/other.yaml": always,
                           "crates/a/src/lib.rs": always | set(ci.RUST), "infra/helm/x/map.yaml": always | set(ci.RUST),  # compiled into Rust code
                           "web/src/a.ts": always | {"web", "web-visual", "release-image"}, "web/package-lock.json": always | {"web", "web-visual", "sbom", "release-image"},
                           "infra/ops/fast-deploy.sh": always | {"release-image"}, "infra/boat/x": always | {"vm-image", "release-image"},
                           "Cargo.lock": everything, "crates/a/Cargo.toml": everything, "infra/ci/ci.py": everything, "deny.toml": everything,
                           "new-folder/x": everything, "infra/new/x": everything, "rust-toolchain.toml": everything}.items():
            self.assertEqual(self.reach({path: "changed"}), want, path)
        self.assertEqual(self.reach({"docs/a.md": "b", "unknown": "b"}), everything)
        self.assertEqual(self.reach({"web/src/a.ts": None, "docs/a.ts": "a"}), always | {"web", "web-visual", "release-image"})  # moved away

    def test_renamed_and_deleted_files_count_where_they_were(self):
        always = {"iac-and-secrets"}
        source = (ROOT / "repo/crates/a/src/lib.rs").read_text()
        self.assertEqual(self.reach({"crates/a/src/lib.rs": None, "docs/lib.rs": source}), always | set(ci.RUST))
        self.assertEqual(self.reach({"docs/a.md": None, "crates/a/src/a.md": "a"}), always | set(ci.RUST))
        self.assertEqual(self.reach({"Cargo.lock": None}), set(ci.JOBS))
        self.assertEqual(self.reach({"infra/helm/x/map.yaml": None}), always | set(ci.RUST))  # still named by the Rust code
        self.assertEqual(self.reach({"infra/helm/x/map.yaml": None, "infra/helm/x/map2.yaml": "a", "crates/a/src/lib.rs": source.replace("map.", "map2.")}), always | set(ci.RUST))

    def test_everything_runs_when_the_rust_code_cannot_be_searched(self):
        sha, real = commit(self.main, {"docs/a.md": "b"}), ci.sh
        ci.sh = lambda *a, **k: subprocess.CompletedProcess(a, 128, "", "fatal") if a[:2] == ("git", "grep") else real(*a, **k)
        try:
            self.assertEqual(ci.affected(ci.MIRROR, sha, self.main), set(ci.JOBS))
        finally:
            ci.sh = real

    def test_skipped_jobs_say_so_and_start_nothing(self):
        self.green_main()
        sha = commit(self.main, {"docs/a.md": "b"})
        self.assertTrue(self.go(sha))
        self.assertEqual(self.ran(), ["iac-and-secrets"])
        self.assertEqual(set(self.posted[sha]), set(ci.JOBS))  # every name is green
        state, text = self.posted[sha]["rust-tests"]
        self.assertEqual(state, "success")
        self.assertRegex(text, rf"^skipped: .* last passed in run \S+-{self.main[:10]}, on main {self.main[:8]}$")

    def test_skips_only_what_is_green_on_main(self):
        sha = commit(self.main, {"docs/a.md": "b"})
        self.assertTrue(self.go(sha))  # nothing known about main
        self.assertEqual(self.ran(), sorted(ci.JOBS))
        for state in ("failure", "error", "pending", None):
            with self.subTest(state):
                self.setUp()
                self.green_main()
                if state:
                    self.posted[self.main]["web"] = (state, "x")
                else:
                    del self.posted[self.main]["web"]
                self.assertTrue(self.go(commit(self.main, {"docs/a.md": "b"})))
                self.assertEqual(self.ran(), ["iac-and-secrets", "web"])

    def test_a_green_status_on_main_without_a_known_pass_does_not_count(self):
        self.posted[self.main] = {j: ("success", "skipped: x") for j in ci.JOBS}
        self.assertTrue(self.go(commit(self.main, {"docs/a.md": "b"})))
        self.assertEqual(self.ran(), sorted(ci.JOBS))

    def test_skips_lead_back_to_the_real_pass_through_merges(self):
        self.green_main()
        first, main = self.main, self.main
        for n in range(3):
            sha = commit(main, {"docs/a.md": f"change {n}"})
            self.assertTrue(self.go(sha))
            self.assertRegex(self.posted[sha]["rust-tests"][1], rf"^skipped: .* in run \S+-{first[:10]}, on main {main[:8]}$")
            main = merge(main, sha)
            set_main(main)
            self.assertTrue(self.go(main))
            self.assertRegex(self.posted[main]["rust-tests"][1], rf"^skipped: .* in run \S+-{first[:10]}, on main {main[:8]}$")
        self.assertEqual(self.ran(), ["iac-and-secrets"] * 3)

    def test_a_failure_on_main_is_not_hidden_by_merging_an_older_skip(self):
        self.green_main()
        sha = commit(self.main, {"docs/a.md": "b"})
        self.assertTrue(self.go(sha))
        (ROOT / "exit-web").write_text("1")
        self.assertFalse(self.go(self.main, narrow=False))  # the nightly run
        (ROOT / "calls").write_text("")
        merged = merge(self.main, sha)
        set_main(merged)
        self.assertFalse(self.go(merged))
        self.assertEqual(self.ran(), ["web"])
        self.assertEqual(self.posted[merged]["web"][0], "failure")

    def test_nightly_and_a_named_job_skip_nothing(self):
        sha = commit(self.main, {"docs/a.md": "b"})
        self.assertTrue(self.go(sha, narrow=False))
        self.assertEqual(self.ran(), sorted(ci.JOBS))


class Machines(Case):
    def test_small_jobs_share_one_and_all_are_counted_and_deleted(self):
        self.assertTrue(self.go(self.main))
        started = self.calls("new")
        self.assertEqual(len(started), len(ci.JOBS) - len(ci.SHARED) + 1)
        self.assertEqual(sorted(b for b, _ in started), sorted(b for b, in self.calls("delete")))
        events = [json.loads(line)["event"] for line in (ci.STATE / "machines.jsonl").read_text().splitlines()]
        self.assertEqual((events.count("start"), events.count("delete")), (len(started), len(started)))
        self.assertEqual(list((ci.STATE / "machines").glob("*")), [])

    def test_a_failed_job_is_red_and_its_neighbours_still_run(self):
        (ROOT / "exit-sbom").write_text("1")
        self.assertFalse(self.go(self.main))
        self.assertEqual(self.posted[self.main]["sbom"][0], "failure")
        self.assertEqual([j for j, (s, _) in self.posted[self.main].items() if s != "success"], ["sbom"])
        self.assertEqual(self.ran(), sorted(ci.JOBS))

    def test_waits_while_few_are_left(self):
        for window, name in (("hour", "left"), ("day", "left-today")):
            with self.subTest(window):
                self.setUp()
                (ROOT / name).write_text(str(ci.KEEP_FREE[window]))
                ctl = ci.Control()
                t = threading.Thread(target=self.go, args=(self.main,), kwargs={"ctl": ctl})
                t.start()
                self.wait(lambda: len(self.posted.get(self.main, {})) == len(ci.JOBS))
                self.assertEqual({s for s, _ in self.posted[self.main].values()}, {"pending"})
                self.assertEqual(self.calls("new"), [])
                ctl.cancel()
                t.join(15)

    def test_leftovers_of_a_killed_runner_are_deleted(self):
        d = ci.STATE / "machines"
        d.mkdir(parents=True)
        mine = {"pid": os.getpid(), "age": ci.process_age(os.getpid()), "job": "web", "sha": "a"}
        (d / "bx_live").write_text(json.dumps(mine))
        (d / "bx_dead").write_text(json.dumps({**mine, "age": "1"}))  # the same number, another process
        ci.delete_leftovers()
        self.assertEqual([p.name for p in d.glob("*")], ["bx_live"])
        self.assertEqual(self.calls("delete"), [["bx_dead"]])


class SameFiles(Case):
    def test_main_takes_the_results_of_the_merged_pull_request(self):
        self.green_main()
        sha = commit(self.main, {"web/src/a.ts": "b"})
        self.assertTrue(self.go(sha))
        n = len(self.calls("new"))
        merged = merge(self.main, sha)
        set_main(merged)
        self.assertTrue(self.go(merged))
        self.assertEqual(len(self.calls("new")), n)
        self.assertEqual({s for s, _ in self.posted[merged].values()}, {"success"})
        self.assertRegex(self.posted[merged]["web"][1], rf"^passed in run \S+-{sha[:10]}, .* on main {merged[:8]}$")
        self.assertRegex(self.posted[merged]["rust-tests"][1], "^skipped")

    def test_not_copied(self):
        self.green_main()
        (ROOT / "exit-web").write_text("1")
        sha = commit(self.main, {"web/src/a.ts": "b"})
        self.assertFalse(self.go(sha))
        merged = merge(self.main, sha)
        set_main(merged)
        (ROOT / "calls").write_text("")
        self.assertFalse(self.go(merged))
        self.assertEqual(self.ran(), ["web"])  # a failure is run again
        (ROOT / "calls").write_text("")
        self.go(merged, narrow=False)
        self.assertEqual(self.ran(), sorted(ci.JOBS))  # nightly
        other = commit(merged, {"docs/a.md": "other files"})
        set_main(other)
        (ROOT / "calls").write_text("")
        self.go(other)
        self.assertEqual(self.ran(), sorted(ci.JOBS))
        for f in (ci.STATE / "results").glob("*"):  # too old
            f.write_text(json.dumps({j: {**k, "at": k["at"] - 25 * 3600} for j, k in json.loads(f.read_text()).items()}))
        (ROOT / "calls").write_text("")
        self.go(other)
        self.assertEqual(self.ran(), sorted(ci.JOBS))

    def test_a_skip_is_not_reused_against_another_main(self):
        self.green_main()
        sha = commit(self.main, {"web/src/a.ts": "b"})
        self.assertTrue(self.go(sha))  # rust skipped for these files
        other = commit(self.main, {"web/src/a.ts": "b", "crates/a/src/lib.rs": "changed"})
        set_main(other)
        back = commit(other, {"crates/a/src/lib.rs": (ROOT / "repo/crates/a/src/lib.rs").read_text() and 'const X: &str = include_str!("../../../infra/helm/x/map.yaml");\n'})
        (ROOT / "calls").write_text("")
        self.assertTrue(self.go(back))  # the same files as `sha`, but now Rust changes
        self.assertIn("rust-tests", self.ran())


class Cancel(Case):
    def test_a_cancelled_run_is_never_a_pass(self):
        (ROOT / "hold").touch()
        ctl, result = ci.Control(), []
        t = threading.Thread(target=lambda: result.append(self.go(self.main, ctl=ctl)))
        t.start()
        self.wait(lambda: len(self.calls("job")) == len(ci.JOBS) - len(ci.SHARED) + 1)
        ctl.cancel()
        (ROOT / "hold").unlink()  # the jobs would now end with exit 0
        t.join(15)
        self.assertEqual(result, [None])
        self.assertEqual({(s, x.startswith(ci.REPLACED)) for s, x in self.posted[self.main].values()}, {("pending", True)})
        self.assertNotIn("success", [h[2] for h in self.history])
        self.assertEqual(ci.results_for(git("rev-parse", self.main + "^{tree}")), {})
        self.assertEqual(sorted(b for b, _ in self.calls("new")), sorted(b for b, in self.calls("delete")))
        self.assertIn('"event": "cancel"', (ci.STATE / "machines.jsonl").read_text())

    def test_a_job_that_prints_more_than_a_pipe_holds(self):
        (ROOT / "loud").touch()
        ctl, result = ci.Control(), []
        t = threading.Thread(target=lambda: result.append(ci.run(ci.MIRROR, self.main, ["web"], True, ctl)))
        t.start()
        try:
            self.wait(lambda: result, "finished: the output is not read")
        finally:
            ctl.cancel()
            t.join()
        self.assertEqual(result, [True])
        self.assertEqual(self.ran(), ["web"])

    def test_a_push_between_two_jobs_on_the_shared_machine(self):
        ctl, result, real = ci.Control(), [], ci.status
        def cancel_after_the_first(sha, job, state, text, report):
            real(sha, job, state, text, report)
            if job == ci.SHARED[0] and state == "success":
                ctl.cancel()
        ci.status = cancel_after_the_first
        result = ci.run(ci.MIRROR, self.main, list(ci.SHARED), True, ctl)
        self.assertIsNone(result)
        self.assertEqual(self.ran(), [ci.SHARED[0]])  # the next one never starts
        self.assertEqual({j: s for j, (s, _) in self.posted[self.main].items()}, {**dict.fromkeys(ci.SHARED, "pending"), ci.SHARED[0]: "success"})
        self.assertEqual(len(self.calls("new")), len(self.calls("delete")))

    def test_cancelled_after_the_job_ended_but_before_it_is_reported(self):
        real, ctl = ci.on_machine, ci.Control()
        def ends_then_cancelled(*a):
            out = real(*a)
            ctl.cancel()
            return out
        ci.on_machine = ends_then_cancelled
        try:
            self.assertIsNone(self.go(self.main, ctl=ctl))
        finally:
            ci.on_machine = real
        self.assertNotIn("success", [h[2] for h in self.history])


class Serve(Case):
    """The watcher itself, one pass at a time."""

    def setUp(self):
        super().setUp()
        self.prs, self.real_sh, self.real_sleep = {}, ci.sh, time.sleep
        ci.fetch = lambda: None
        ci.NIGHTLY = dt.time.max
        ci.sh = lambda *a, **k: type("P", (), {"stdout": json.dumps([
            {"number": n, "draft": False, "labels": [{"name": x} for x in labels], "head": {"sha": sha, "repo": {"full_name": ci.REPO}}}
            for n, (sha, labels) in self.prs.items()])}) if a[0] == "gh" else self.real_sh(*a, **k)
        self.turn, self.passed = threading.Semaphore(0), threading.Semaphore(0)
        self.over = False
        def between(_):
            self.passed.release()
            self.turn.acquire()
            if self.over:
                raise SystemExit
        ci.time = type("T", (), {"time": time.time, "sleep": staticmethod(between)})
        self.thread = threading.Thread(target=ci.serve, args=(60,), daemon=True)

    def tearDown(self):
        self.over = True
        self.turn.release()
        (ROOT / "hold").unlink(missing_ok=True)
        self.thread.join(15)
        ci.sh, ci.time = self.real_sh, time

    def look(self):
        """One pass of the watcher."""
        if self.thread.ident is None:
            self.thread.start()
        else:
            self.turn.release()
        self.assertTrue(self.passed.acquire(timeout=15))

    def idle(self, *shas):
        self.wait(lambda: not any(ci.being_tested(s) for s in shas) and all(self.posted.get(s) and {x for x, _ in self.posted[s].values()} == {"success"} for s in shas), f"green: {self.posted}")
        time.sleep(.1)

    def test_only_a_labelled_pull_request_runs_again_when_main_moves(self):
        a, b = commit(self.main, {"web/src/a.ts": "a2"}), commit(self.main, {"docs/a.md": "b2"})
        self.prs = {1: (a, []), 2: (b, [])}
        self.look()
        self.idle(self.main, a, b)
        moved = commit(self.main, {"infra/terraform/x": "x"})
        set_main(moved)
        self.look()
        self.idle(moved)
        for sha in (a, b):  # no label: nothing, not even for the oldest
            self.assertTrue(all(self.main[:8] in text for _, text in self.posted[sha].values()))
        self.prs[2] = (b, [ci.NEXT_LABEL])
        self.look()
        self.wait(lambda: all(moved[:8] in text and s == "success" for s, text in self.posted[b].values()))
        self.assertTrue(all(self.main[:8] in text for _, text in self.posted[a].values()))

    def test_a_new_push_and_a_new_main_cancel_what_they_replace(self):
        self.look()
        self.idle(self.main)
        (ROOT / "hold").touch()
        (ROOT / "calls").write_text("")
        old, next_ = commit(self.main, {"web/src/a.ts": "1"}), commit(self.main, {"docs/a.md": "n"})
        self.prs = {1: (old, []), 2: (next_, [ci.NEXT_LABEL])}
        self.look()
        self.wait(lambda: len(self.calls("job")) == 5)  # web, web-visual, release-image, and iac-and-secrets for each
        replaced = {box for box, _ in self.calls("new")}
        new = commit(self.main, {"web/src/a.ts": "2"})
        moved = commit(self.main, {"infra/terraform/x": "x"})
        self.prs[1] = (new, [])
        set_main(moved)
        self.look()
        # next_ may already run again, on the new main: what counts is that the machines of the replaced runs are gone.
        self.wait(lambda: not ci.being_tested(old) and replaced <= {box for box, in self.calls("delete")}, "cancelled")
        self.assertNotIn("success", [s for s, text in self.posted[old].values() if not text.startswith("skipped")])
        self.assertEqual(self.posted[next_]["iac-and-secrets"][0], "pending")
        (ROOT / "hold").unlink()
        self.look()
        self.idle(new, moved)
        self.look()
        self.wait(lambda: all(moved[:8] in text and s == "success" for s, text in self.posted[next_].values()), "tested on the new main")
        self.wait(lambda: sorted(b for b, _ in self.calls("new")) == sorted(b for b, in self.calls("delete")), "all deleted")  # just after the last status

    def test_after_a_merge_main_copies_first_and_the_next_one_skips(self):
        a, b = commit(self.main, {"web/src/a.ts": "a2"}), commit(self.main, {"docs/a.md": "b2"})
        self.look()
        self.idle(self.main)
        self.prs = {1: (a, [ci.NEXT_LABEL])}
        self.look()
        self.idle(a)
        merged = merge(self.main, a)
        set_main(merged)
        (ROOT / "calls").write_text("")
        self.prs = {2: (b, [ci.NEXT_LABEL])}
        self.look()
        self.idle(merged, b)
        self.assertEqual(self.ran(), ["iac-and-secrets"])

    def test_a_failure_on_main_ends_a_skip_that_waits_to_be_merged(self):
        sha = commit(self.main, {"docs/a.md": "x"})
        self.look()
        self.idle(self.main)
        self.prs = {1: (sha, [ci.NEXT_LABEL])}
        self.look()
        self.idle(sha)
        (ROOT / "calls").write_text("")
        self.posted[self.main]["web"] = ("failure", f"failed, on main {self.main[:8]}")
        self.look()
        self.wait(lambda: self.ran() == ["web"] and self.posted[sha]["web"][1].startswith("passed"))

    def test_main_is_cancelled_when_main_moves(self):
        (ROOT / "hold").touch()
        self.look()
        self.wait(lambda: self.calls("job"))
        moved = commit(self.main, {"docs/a.md": "x"})
        set_main(moved)
        self.look()
        self.wait(lambda: not ci.being_tested(self.main), "cancelled")
        self.assertEqual({s for s, _ in self.posted[self.main].values()}, {"pending"})
        (ROOT / "hold").unlink()
        self.look()
        self.idle(moved)

    def test_cancelled_while_labelled_then_unlabelled_waits_for_its_turn(self):
        sha = commit(self.main, {"docs/a.md": "x"})
        self.prs = {1: (sha, [])}
        self.posted[sha] = {j: ("pending", ci.REPLACED + " (on main 00000000)") for j in ci.JOBS}
        self.posted[self.main] = {j: ("success", f"passed, on main {self.main[:8]}") for j in ci.JOBS}
        self.look()
        self.look()
        self.assertEqual(self.posted[sha], {j: ("pending", ci.TURN) for j in ci.JOBS})
        self.assertEqual(self.calls("new"), [])

    def test_a_nightly_run_cut_off_is_still_due_and_does_every_job(self):
        self.look()
        self.idle(self.main)  # all passed for these files just now
        (ROOT / "calls").write_text("")
        (ROOT / "hold").touch()
        ci.NIGHTLY = dt.time.min
        self.look()
        self.wait(lambda: len(self.calls("job")) >= 1)
        self.assertFalse((ci.STATE / "nightly").exists())
        moved = commit(self.main, {"docs/a.md": "x"})
        set_main(moved)
        self.look()
        self.wait(lambda: not ci.being_tested(self.main), "cancelled")
        (ROOT / "hold").unlink()
        (ROOT / "calls").write_text("")
        self.look()
        self.wait(lambda: (ci.STATE / "nightly").exists(), "done")
        self.assertEqual(self.ran(), sorted(ci.JOBS))


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    subprocess.run(["rm", "-rf", ROOT], check=False)
    sys.exit(not result.wasSuccessful())
