# Backups of Cloud Hub disks

A Cloud Hub keeps its person's home on the disk of its own machine. With disk
backups on, AWS takes an encrypted snapshot of every hub disk each 12 hours and
keeps it for 14 days. A hub whose machine is lost comes back from a snapshot
with the same id, name and home, and a new device certificate.

A snapshot is what the disk held at one instant, as after a power cut. Up to 12
hours of work can be lost. Snapshots live in the same AWS account and region as
the hubs, so they do not cover the loss of the account or the region.

## Who may do what

| | Take | Ask for deletion | Delete | Restore |
|---|---|---|---|---|
| Server role | no | yes | no | starts a prepared image |
| Data Lifecycle Manager role | yes | no | its own, after 14 days | no |
| Keeper job role | no | no | only approved ones | no |
| Operator | yes | yes | yes | prepares the image |

Deleted snapshots stay in the Recycle Bin for 7 days.

## Turn it on

1. With an operator's AWS login: `infra/ops/hub-snapshots/setup.sh <alert e-mail>`,
   then open the link in the confirmation mail. The script can be run again.
2. Step 1 also puts hubs that already run into the schedule, without a restart.
   Label each of their disks for the person who has the hub now, or its backups
   cannot be restored. The number is `assignment_gen` in the hub's `boat_vms` row:
   `infra/ops/hub-snapshots/hub-backup.sh adopt <hub id> <assignment_gen>`.
   Do the same after a hub is given to someone else.
3. Set `BP_VM_DISK_BACKUPS=1` for the server and restart it. Not before step 1:
   without its permission AWS refuses every launch of a new hub.

## Alerts

The keeper job runs at 06:00 and 18:00 UTC and sends a mail when

- a hub's newest backup is more than 16 hours old, or its disk is not scheduled;
- a disk or backup is not encrypted, or a disk has no assignment number;
- a hub has backups but no machine;
- the backups of a deleted hub wait for a decision;
- a deletion failed, was blocked or was done.

Two alarms watch the job itself: one when it fails, one when it has not run for a day.

## Restore a lost hub

With backups on, the server refuses to start a hub whose machine is gone, so it
never comes back with an empty home.

```bash
export AWS_REGION=...
infra/ops/hub-snapshots/hub-backup.sh list <hub id>
infra/ops/hub-snapshots/hub-backup.sh restore <hub id> [snapshot id]
```

`restore` refuses while the hub still has a machine, registers the snapshot as a
private image and prints one SQL statement for the database owner. Run it, then
wake the hub as usual. Once its home is checked:

```bash
infra/ops/hub-snapshots/hub-backup.sh finish <hub id>
```

The server starts an image only for the workspace, hub and assignment it is
tagged with. Every change of the person a hub is assigned to raises that number,
so a snapshot from before the change is never restored for the next person. There
is no override.

On its first start the restored machine drops the old device certificate and
enrolls with a new key.

## When a customer leaves

Deleting a hub, or closing a workspace, makes the server mark that hub's
snapshots `backplane:retired` within the hour, and terminates a machine that is
left with its disk, whether or not it has a snapshot. A hub that is merely missing from the
database is not marked: after a database loss that would retire the backups
just when they are needed.

The mark deletes nothing. The keeper job mails until an operator decides:

```bash
infra/ops/hub-snapshots/hub-backup.sh approve <hub id>   # delete at the next run
infra/ops/hub-snapshots/hub-backup.sh hold <hub id>      # decide against it; the mails stop
```

Without a decision the 14-day schedule still removes all but the last snapshot,
which AWS keeps until someone approves its deletion. `hold` does not change that.
To keep older ones too, for instance for a legal hold, lock them as well with
`aws ec2 lock-snapshot`. A later `approve` lifts the hold.
