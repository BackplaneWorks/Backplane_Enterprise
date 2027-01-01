"""Synthetic guest tests. No network, AWS, user data or systemd changes."""
import gzip
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location("update", Path(__file__).resolve().parents[1] / "boat/agent/hub-update.py")
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class Update(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        u.STATE = Path(tmp.name)
        u.BIN = u.STATE / "hub"
        u.BIN.write_bytes(b"old")
        self.data = b"\x7fELFnew"
        blob = gzip.compress(self.data)
        self.fields = ["a"*32, "0", "b"*40, hashlib.sha256(self.data).hexdigest(),
                       hashlib.sha256(blob).hexdigest()]
        u.pin = Mock(return_value=self.fields)
        u.relay = Mock(return_value=blob)
        u.hello = Mock(return_value=[0, "old", False])
        u.restart = Mock()

    def test_apply_once(self):
        u.main()
        u.main()
        self.assertEqual(u.BIN.read_bytes(), self.data)
        self.assertEqual(u.BIN.stat().st_mode & 0o777, 0o755)
        self.assertEqual(u.BIN.with_suffix(".previous").read_bytes(), b"old")
        u.restart.assert_called_once_with("b"*40)
        u.relay.assert_called_with("a"*32, "ok")

    def test_busy(self):
        for count, migrating in [(1, False), (0, True), (False, False), (None, False)]:
            u.hello.return_value = [count, "old", migrating]
            self.assertEqual(u.apply(self.fields), "busy")
            self.assertEqual(u.BIN.read_bytes(), b"old")
        u.restart.assert_not_called()

    def test_bad_digest(self):
        self.fields[3] = "0"*64
        u.main()
        u.relay.assert_called_with("a"*32, "failed")
        u.restart.assert_not_called()

    def test_bad_archive(self):
        u.relay.return_value = b"garbage"
        u.main()
        u.relay.assert_called_with("a"*32, "failed")
        u.restart.assert_not_called()

    def test_withdrawn(self):
        u.pin.side_effect = [self.fields, None]
        u.main()
        u.restart.assert_not_called()

    def test_failed_restart(self):
        u.restart.side_effect = [RuntimeError(), None]
        u.main()
        u.relay.assert_called_with("a"*32, "restored")
        u.restart.assert_called_with("old")
        self.assertEqual(u.BIN.read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
