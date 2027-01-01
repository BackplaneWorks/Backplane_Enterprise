"""Watches the backups of Cloud Hub disks and deletes those an operator approved.

Runs as a Lambda twice a day under a role of its own (setup.sh). Snapshots are
taken and expired by Data Lifecycle Manager, not here. This job:

- mails when a hub's newest backup is late, its disk is not in the schedule, is
  not encrypted or cannot be restored, or a hub has backups but no machine;
- lists the hubs the server marked `backplane:retired` and waits. The server's
  mark is only a request: nothing is deleted until an operator adds
  `backplane:delete_approved`, a tag the server's role cannot set;
- deletes approved snapshots, unless the hub still has a machine or a restore
  image. Deleted snapshots stay in the Recycle Bin for 7 more days.

See docs/HUB_DISK_BACKUP.md.
"""
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone

MANAGED = "backplane:managed"
VM = "backplane:vm_id"
BACKUP = "backplane:backup"
RETIRED = "backplane:retired"
APPROVED = "backplane:delete_approved"
HOLD = "backplane:hold"
ASSIGNMENT = "backplane:assignment_gen"


def tags(item):
    return {t["Key"]: t["Value"] for t in item.get("Tags") or []}


def decide(now, late_after, snapshots, volumes, instances, images):
    """(snapshot ids to delete, problems to mail). Pure, so it can be tested."""
    snaps = defaultdict(list)
    for s in snapshots:
        if tags(s).get(VM):
            snaps[tags(s)[VM]].append(s)
    machines = {tags(i).get(VM) for i in instances if i["State"]["Name"] not in ("terminated", "shutting-down")}
    restoring = {tags(i).get(VM) for i in images}
    delete, problems = [], []

    scheduled = defaultdict(list)
    for v in volumes:
        if tags(v).get(BACKUP) == "hub" and tags(v).get(VM):
            scheduled[tags(v)[VM]].append(v)
    for vm in sorted(m for m in machines if m and m not in scheduled):
        problems.append(f"hub {vm}: its disk is not in the backup schedule")
    for vm, disks in sorted(scheduled.items()):
        for v in disks:
            if ASSIGNMENT not in tags(v):
                problems.append(f"hub {vm}: its disk has no assignment number, so its backups cannot be restored; run adopt")
            if not v.get("Encrypted"):
                problems.append(f"hub {vm}: its disk is not encrypted")
            # Snapshots of this very disk: an older disk's do not make it safe.
            done = [s["StartTime"] for s in snaps[vm] if s["VolumeId"] == v["VolumeId"] and s["State"] == "completed"]
            newest = max(done, default=None)
            if now - (newest or v["CreateTime"]) > late_after:
                when = f"newest is from {newest:%Y-%m-%d %H:%M} UTC" if newest else "there is none"
                problems.append(f"hub {vm}: backup is late, {when}")

    for vm, items in sorted(snaps.items()):
        if any(not s.get("Encrypted") for s in items):
            problems.append(f"hub {vm}: has backups that are not encrypted")
        retired = [s for s in items if RETIRED in tags(s)]
        approved = [s for s in retired if tags(s).get(APPROVED) == "true" and HOLD not in tags(s)]
        if approved and (vm in machines or vm in restoring):
            what = "a machine" if vm in machines else "a restore image"
            problems.append(f"hub {vm}: deletion is approved but it still has {what}; nothing deleted")
        else:
            delete += [s["SnapshotId"] for s in approved]
        waiting = [s for s in retired if APPROVED not in tags(s) and HOLD not in tags(s)]
        if waiting:
            problems.append(f"hub {vm}: deleted by its owner; approve or hold the deletion of {len(waiting)} backups")
        if not retired and vm not in machines and not any(HOLD in tags(s) for s in items):
            problems.append(f"hub {vm}: has {len(items)} backups but no machine; restore it, or approve their deletion")
    return sorted(delete), problems


def handler(event, context):
    import boto3

    ec2 = boto3.client("ec2")
    managed = [{"Name": f"tag:{MANAGED}", "Values": ["true"]}]

    def every(op, key, **kw):
        return [x for page in ec2.get_paginator(op).paginate(**kw) for x in page[key]]

    delete, problems = decide(
        datetime.now(timezone.utc),
        timedelta(hours=int(os.environ["LATE_AFTER_HOURS"])),
        every("describe_snapshots", "Snapshots", OwnerIds=["self"], Filters=managed),
        every("describe_volumes", "Volumes", Filters=managed),
        [i for r in every("describe_instances", "Reservations", Filters=managed) for i in r["Instances"]],
        every("describe_images", "Images", Owners=["self"], Filters=managed),
    )
    deleted = 0
    for snapshot in delete:
        try:
            ec2.delete_snapshot(SnapshotId=snapshot)
            deleted += 1
        except Exception as e:  # one refusal must not hide the rest
            problems.append(f"could not delete {snapshot}: {e}")
    print({"deleted": deleted, "problems": problems})
    if deleted:
        problems.append(f"deleted {deleted} approved backups; they can be recovered from the Recycle Bin for 7 days")
    if problems:
        boto3.client("sns").publish(
            TopicArn=os.environ["TOPIC_ARN"], Subject="Cloud VM backups need attention", Message="\n".join(problems)
        )
    return {"deleted": deleted, "problems": len(problems)}
