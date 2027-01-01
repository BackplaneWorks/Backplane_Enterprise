import unittest
from datetime import datetime, timedelta, timezone

import keeper

NOW = datetime(2027, 1, 10, 12, tzinfo=timezone.utc)
LATE = timedelta(hours=16)


def t(vm, **extra):
    d = {keeper.MANAGED: "true", keeper.VM: vm}
    d.update({f"backplane:{k}": v for k, v in extra.items()})
    return [{"Key": k, "Value": v} for k, v in d.items()]


def snap(sid, vm, hours=1, vol="vol-a", state="completed", **extra):
    return {"SnapshotId": sid, "VolumeId": vol, "State": state, "Encrypted": True, "StartTime": NOW - timedelta(hours=hours), "Tags": t(vm, **extra)}


def vol(vm, vid="vol-a", hours=500, encrypted=True, **extra):
    extra = extra or {"backup": "hub", "assignment_gen": "0"}
    return {"VolumeId": vid, "CreateTime": NOW - timedelta(hours=hours), "Encrypted": encrypted, "Tags": t(vm, **extra)}


def inst(vm, state="running"):
    return {"State": {"Name": state}, "Tags": t(vm)}


def run(snaps=(), vols=(), insts=(), images=()):
    return keeper.decide(NOW, LATE, snaps, vols, insts, images)


class Decide(unittest.TestCase):
    def test_healthy_hub_is_quiet(self):
        self.assertEqual(run([snap("s", "a")], [vol("a")], [inst("a", "stopped")]), ([], []))

    def test_late_missing_and_unscheduled(self):
        for snaps in ([snap("s", "a", 17)], [], [snap("s", "a", 1, state="pending")], [snap("s", "a", 1, vol="vol-old")]):
            self.assertIn("backup is late", run(snaps, [vol("a")], [inst("a")])[1][0])
        self.assertEqual(run([], [vol("a", hours=2)], [inst("a")]), ([], []))
        self.assertIn("not in the backup schedule", run([], [vol("a", other="x")], [inst("a")])[1][0])

    def test_unencrypted_or_unlabelled_disk_is_reported(self):
        good = [snap("s", "a")]
        self.assertIn("disk is not encrypted", run(good, [vol("a", encrypted=False)], [inst("a")])[1][0])
        self.assertIn("no assignment number", run(good, [vol("a", backup="hub")], [inst("a")])[1][0])
        self.assertIn("backups that are not encrypted", run([{**good[0], "Encrypted": False}], [vol("a")], [inst("a")])[1][0])

    def test_the_servers_mark_alone_deletes_nothing(self):
        delete, problems = run([snap("s", "a", retired="1")])
        self.assertEqual(delete, [])
        self.assertIn("approve or hold", problems[0])

    def test_approval_without_the_mark_deletes_nothing(self):
        self.assertEqual(run([snap("s", "a", delete_approved="true")])[0], [])

    def test_approved_deletion_is_per_hub_and_respects_hold(self):
        ok = dict(retired="1", delete_approved="true")
        delete, _ = run([snap("s1", "a", **ok), snap("s2", "a", 900, **ok), snap("s3", "b"), snap("s4", "c", hold="true", **ok)])
        self.assertEqual(delete, ["s1", "s2"])

    def test_machine_or_restore_image_blocks_deletion(self):
        s = [snap("s", "a", retired="1", delete_approved="true")]
        for kw in (dict(insts=[inst("a", "stopped")], vols=[vol("a")]), dict(images=[{"Tags": t("a")}])):
            delete, problems = run(s, **kw)
            self.assertEqual(delete, [])
            self.assertTrue(any("nothing deleted" in p for p in problems))

    def test_lost_machine_is_reported(self):
        self.assertIn("no machine", run([snap("s", "a")], [], [inst("a", "terminated")])[1][0])


if __name__ == "__main__":
    unittest.main()
