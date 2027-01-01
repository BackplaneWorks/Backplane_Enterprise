#!/usr/bin/env python3
"""Offline tests for pull-backup.sh and escrow-kek.sh.

A local directory stands in for the server and every key is a throwaway.
Needs age, jq and bash. Run: python3 infra/ops/db-backup/test_db_backup.py
"""
import datetime as dt
import hashlib
import json
import os
import pathlib
import pty
import re
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent


def script(path, text):
    path.write_text("#!/usr/bin/env bash\n" + text)
    path.chmod(0o700)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        # The "server" runs here: sudo is a pass-through.
        script(self.bin / "sudo", 'exec "$@"\n')
        script(self.bin / "notify-send", "exit 0\n")
        script(self.bin / "logger", "exit 0\n")
        self.remote = script(self.dir / "remote", 'bash -c "$1"\n')
        self.env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.dir)}


class Pull(Base):
    def setUp(self):
        super().setUp()
        self.server, self.dest = self.dir / "server", self.dir / "dest"
        self.server.mkdir()
        self.unit_state = self.dir / "unit"
        self.unit_state.write_text("active")
        script(self.bin / "systemctl", f"cat {self.unit_state}\n")
        script(self.dir / "verify", f"[[ ! -e {self.dir}/unrestorable ]]\n")
        script(self.dir / "alert", f'printf "%s\\n" "$1" >>{self.dir}/alerts\n')
        self.env.update(PULL_CONFIG="/dev/null", REMOTE=str(self.remote), REMOTE_DIR=str(self.server), DEST=str(self.dest),
                        VERIFY=str(self.dir / "verify"), ALERT_COMMAND=str(self.dir / "alert"), KEEP_MIN="2", KEEP_DAYS="35")

    def backup(self, hours_ago, where=None, good=True):
        t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)
        name = f"bp-backup-host-{t:%Y%m%dT%H%M%SZ}.tar.age"
        body = os.urandom(64)
        where = where or self.server
        where.mkdir(exist_ok=True)
        (where / name).write_bytes(body)
        digest = hashlib.sha256(body if good else b"other").hexdigest()
        (where / f"{name}.sha256").write_text(f"{digest}  {name}\n")
        return name

    def pull(self):
        alerts = self.dir / "alerts"
        alerts.write_text("")
        code = subprocess.run([HERE / "pull-backup.sh"], env=self.env, capture_output=True).returncode
        self.assertEqual([], list(self.dest.glob(".work.*")))
        return code, alerts.read_text()

    def test_copies_and_marks_the_server(self):
        name = self.backup(1)
        self.assertEqual((0, ""), self.pull())
        self.assertEqual((self.server / name).read_bytes(), (self.dest / name).read_bytes())
        self.assertTrue((self.server / ".last-upload-ok").exists())

    def test_late_backup_alerts_then_recovers(self):
        self.backup(14)
        code, alert = self.pull()
        self.assertEqual(1, code)
        self.assertIn("14h old", alert)
        self.backup(1)
        code, alert = self.pull()
        self.assertEqual(0, code)
        self.assertIn("Recovered", alert)

    def test_failed_backup_on_the_server_alerts(self):
        self.backup(1)
        self.unit_state.write_text("failed")
        code, alert = self.pull()
        self.assertEqual(1, code)
        self.assertIn("last backup on the server failed", alert)

    def test_bad_archives_are_refused(self):
        for why, setup in {"checksum mismatch": lambda: self.backup(1, good=False),
                           "does not restore": lambda: (self.backup(0), (self.dir / "unrestorable").touch()),
                           "impossible date": lambda: self.backup(-5)}.items():
            with self.subTest(why):
                setup()
                code, alert = self.pull()
                self.assertEqual(1, code)
                self.assertIn(why, alert)
                self.assertEqual([], list(self.dest.glob("bp-backup-*")))
                self.assertFalse((self.server / ".last-upload-ok").exists())

    def test_unreachable_server_alerts(self):
        script(self.remote, "exit 255\n")
        code, alert = self.pull()
        self.assertEqual(1, code)
        self.assertIn("could not reach the server", alert)

    def test_server_cannot_remove_copies_and_prune_keeps_the_newest(self):
        old = [self.backup(24 * d, self.dest) for d in (90, 80, 70)]
        recent = self.backup(1)
        self.assertEqual(0, self.pull()[0])
        kept = {p.name for p in self.dest.glob("*.age")}
        self.assertEqual({old[2], recent}, kept)
        (self.server / recent).unlink()
        self.pull()
        self.assertTrue((self.dest / recent).exists())


class Escrow(Base):
    KEK = "k1:" + "QUJD" * 10 + "QUI="

    def setUp(self):
        super().setUp()
        self.settings = self.dir / "server.env"
        self.settings.write_text(f"OTHER=x\nBP_KEK={self.KEK}\n")
        self.meta = self.dir / "env-meta.json"
        self.meta.write_text(json.dumps({"env": {"BP_KEK": "sha256:" + hashlib.sha256(self.KEK.encode()).hexdigest()[:16]}}))
        self.out = self.dir / "kek.age"

    def terminal(self, args, *answers):
        """Run with a terminal of its own, answering each passphrase prompt."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(HERE / "escrow-kek.sh", ["escrow-kek.sh", *map(str, args)], self.env)
        seen, answers = b"", list(answers)
        prompts = 0
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
            if answers and seen.lower().count(b"passphrase") and seen.rstrip().endswith(b":") and seen.count(b":") > prompts:
                prompts = seen.count(b":")
                os.write(fd, answers.pop(0).encode() + b"\n")
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", seen.decode())

    def save(self):
        return self.terminal(["save", self.remote, self.out, self.settings], "correct horse", "correct horse")

    def test_round_trip_shows_neither_key_nor_passphrase(self):
        code, text = self.save()
        self.assertEqual(0, code, text)
        self.assertNotIn(self.KEK, text)
        self.assertNotIn("correct horse", text)
        self.assertNotIn(self.KEK.encode(), self.out.read_bytes())
        self.assertEqual(0o600, self.out.stat().st_mode & 0o777)
        code, text = self.terminal(["check", self.out, self.meta], "correct horse")
        self.assertEqual(0, code, text)
        self.assertEqual("match", text.strip().splitlines()[-1])
        self.assertNotIn(self.KEK, text)
        self.assertNotIn("correct horse", text)

    def test_wrong_passphrase_or_other_key_is_no_match(self):
        self.assertEqual(0, self.save()[0])
        code, text = self.terminal(["check", self.out, self.meta], "wrong")
        self.assertEqual((1, "no match"), (code, text.strip().splitlines()[-1]))
        self.meta.write_text(json.dumps({"env": {"BP_KEK": "sha256:" + "0" * 16}}))
        code, text = self.terminal(["check", self.out, self.meta], "correct horse")
        self.assertEqual((1, "no match"), (code, text.strip().splitlines()[-1]))

    def test_anything_but_one_valid_key_saves_nothing(self):
        for why, text in {"missing": "OTHER=x\n", "empty": "BP_KEK=\n", "malformed": "BP_KEK=k1:short\n",
                          "duplicate": f"BP_KEK={self.KEK}\nBP_KEK={self.KEK}\n",
                          "empty duplicate": f"BP_KEK={self.KEK}\nBP_KEK=\n", "bad padding": f"BP_KEK={self.KEK[:-2]}B=\n", "no file": None}.items():
            with self.subTest(why):
                self.settings.unlink(missing_ok=True)
                if text is not None:
                    self.settings.write_text(text)
                code, shown = self.save()
                self.assertEqual(1, code, shown)
                self.assertNotIn(self.KEK, shown)
                self.assertEqual([], list(self.dir.glob("kek.age*")) + list(self.dir.glob(".kek*")))

    def test_never_replaces_a_file(self):
        self.out.write_text("mine")
        self.assertEqual(1, self.save()[0])
        self.assertEqual("mine", self.out.read_text())
        # One that appears while the key is being read.
        self.out.unlink()
        script(self.remote, f'echo mine >{self.out}; bash -c "$1"\n')
        self.assertEqual(1, self.save()[0])
        self.assertEqual("mine\n", self.out.read_text())
        self.assertEqual([], list(self.dir.glob(".kek*")))

    def test_an_escrowed_value_that_is_not_a_key_never_matches(self):
        for why, held in {"empty": "", "newline": self.KEK + "\n", "bad padding": self.KEK[:-2] + "B=", "two": f"{self.KEK}\n{self.KEK}"}.items():
            with self.subTest(why):
                self.meta.write_text(json.dumps({"env": {"BP_KEK": "sha256:" + hashlib.sha256(held.encode()).hexdigest()[:16]}}))
                (self.dir / "held").write_text(held)
                script(self.bin / "age", f"cat {self.dir}/held\n")  # a file that opens to this
                code, text = self.terminal(["check", self.out, self.meta])
                self.assertEqual((1, "no match"), (code, text.strip().splitlines()[-1]))

    def test_any_extra_byte_never_matches(self):
        # Against the fingerprint of the key itself, not of the altered value.
        for extra in (b"\n", b"\x01", b"\x00", b"!", b" ", b"\r\n"):
            for held in (self.KEK.encode() + extra, extra + self.KEK.encode()):
                with self.subTest(held=held):
                    (self.dir / "held").write_bytes(held)
                    script(self.bin / "age", f"cat {self.dir}/held\n")
                    code, text = self.terminal(["check", self.out, self.meta])
                    self.assertEqual((1, "no match"), (code, text.strip().splitlines()[-1]))

    def test_tracing_does_not_print_the_key(self):
        self.env["SHELLOPTS"] = "xtrace"
        self.assertNotIn(self.KEK, self.save()[1])
        code, text = self.terminal(["check", self.out, self.meta], "correct horse")
        self.assertEqual(0, code, text)
        self.assertNotIn(self.KEK, text)

    def test_check_without_a_key_to_compare_never_matches(self):
        self.assertEqual(0, self.save()[0])
        self.assertEqual(1, self.terminal(["check", self.dir / "absent.age", self.meta])[0])
        for why, env in {"missing": {}, "empty": {"BP_KEK": ""}, "null": {"BP_KEK": None}}.items():
            with self.subTest(why):
                self.meta.write_text(json.dumps({"env": env}))
                code, text = self.terminal(["check", self.out, self.meta], "correct horse")
                self.assertEqual(1, code)
                self.assertIn("no BP_KEK fingerprint", text)
                self.assertNotIn("match", text)


if __name__ == "__main__":
    unittest.main()
