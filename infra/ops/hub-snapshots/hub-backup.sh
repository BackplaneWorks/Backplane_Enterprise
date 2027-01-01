#!/usr/bin/env bash
# The operator's side of Cloud Hub disk backups (docs/HUB_DISK_BACKUP.md).
# Needs an operator's AWS login and AWS_REGION; <hub> is the hub's id.
#
#   hub-backup.sh list    <hub>              its snapshots, newest first
#   hub-backup.sh restore <hub> [snapshot]   make a restore image (newest snapshot by default)
#   hub-backup.sh finish  <hub>              drop the restore image once the hub runs again
#   hub-backup.sh approve <hub>              let the backups of a deleted hub be deleted
#   hub-backup.sh hold    <hub>              do not delete them; the 14-day expiry still applies
#   hub-backup.sh adopt   <hub> <assignment> label the disk of the hub's machine for its present person
#
# A snapshot is restored only for the assignment number its disk was labelled
# with. A launch does that itself; `adopt` is for a disk from before backups were
# on, and for a hub given to someone else since. It labels the disk the hub runs
# on now, which its person already has, so snapshots count from then on. Those
# taken before stay refused: they may hold an earlier person's home.
set -euo pipefail
export AWS_PAGER=""
: "${AWS_REGION:?set AWS_REGION}"
ACTION="${1:-}" HUB="${2:-}"
[[ "$HUB" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || { sed -n '2,18p' "$0" >&2; exit 2; }
die() { echo "hub-backup: $*" >&2; exit 1; }
is_number() { [[ "$1" =~ ^(0|[1-9][0-9]{0,17})$ ]]; } # as the database writes a bigint; safe in (( ))
MINE=("Name=tag:backplane:managed,Values=true" "Name=tag:backplane:vm_id,Values=$HUB")

snapshots() { aws ec2 describe-snapshots --owner-ids self --filters "${MINE[@]}" --output json | jq '.Snapshots | sort_by(.StartTime) | reverse'; }
images() { aws ec2 describe-images --owners self --filters "${MINE[@]}" --query 'Images[].ImageId' --output text; }
machines() {
  aws ec2 describe-instances --filters "${MINE[@]}" "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" \
    --query 'Reservations[].Instances[].[InstanceId,State.Name]' --output text
}
mark() { # tag=value, on all of the hub's snapshots
  local ids
  ids="$(snapshots | jq -r '.[].SnapshotId')"
  [[ -n "$ids" ]] || die "no snapshots of hub $HUB"
  xargs -n 200 aws ec2 create-tags --tags "Key=${1%%=*},Value=${1#*=}" --resources <<<"$ids"
  echo "$(wc -l <<<"$ids") snapshots of hub $HUB: $1"
}

case "$ACTION" in
list)
  snapshots | jq -r '.[] | [.StartTime, .SnapshotId, .State, (if .Encrypted then "encrypted" else "NOT ENCRYPTED" end), "\(.VolumeSize) GB"] | @tsv'
  ;;
restore)
  # Two machines with one identity would fight over the tunnel and split the home.
  [[ -z "$(machines)" ]] || die "hub $HUB still has a machine: $(machines)"
  [[ -z "$(images)" ]] || die "hub $HUB already has a restore image: $(images)"
  SNAP="$(snapshots | jq --arg id "${3:-}" '[.[] | select(.State == "completed" and ($id == "" or .SnapshotId == $id))][0]')"
  [[ "$SNAP" != null ]] || die "no completed snapshot ${3:-} of hub $HUB"
  ID="$(jq -r .SnapshotId <<<"$SNAP")"
  [[ "$(jq -r .Encrypted <<<"$SNAP")" == true ]] || die "$ID is not encrypted"
  TENANT="$(jq -r '.Tags | from_entries["backplane:tenant_id"] // empty' <<<"$SNAP")"
  [[ "$TENANT" =~ ^[0-9a-f-]{36}$ ]] || die "$ID does not say which workspace it belongs to"
  GEN="$(jq -r '.Tags | from_entries["backplane:assignment_gen"] // empty' <<<"$SNAP")"
  is_number "$GEN" || die "$ID does not say whose home it holds (no assignment number); not restored"
  # The disk boots the way the standard hub image does.
  LIKE="$(aws ec2 describe-images --owners self --filters "Name=name,Values=${BP_HUB_IMAGE_NAME:-backplane-enterprise-vm-*}" --output json |
    jq '.Images | sort_by(.CreationDate) | last')"
  [[ "$LIKE" != null ]] || die "found no standard hub image to take the boot settings from"
  ROOT="$(jq -r .RootDeviceName <<<"$LIKE")"
  BOOT=()
  MODE="$(jq -r '.BootMode // empty' <<<"$LIKE")"
  [[ -z "$MODE" ]] || BOOT=(--boot-mode "$MODE")
  IMAGE="$(aws ec2 register-image --name "backplane-hub-restore-$HUB-$(date -u +%Y%m%d%H%M%S)" \
    --description "Restore of one Cloud Hub from $ID" \
    --architecture "$(jq -r .Architecture <<<"$LIKE")" --virtualization-type hvm --ena-support --root-device-name "$ROOT" "${BOOT[@]}" \
    --block-device-mappings "[{\"DeviceName\":\"$ROOT\",\"Ebs\":{\"SnapshotId\":\"$ID\",\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=image,Tags=[{Key=backplane:managed,Value=true},{Key=backplane:tenant_id,Value=$TENANT},{Key=backplane:vm_id,Value=$HUB},{Key=backplane:assignment_gen,Value=$GEN}]" \
    --query ImageId --output text)"
  aws ec2 wait image-available --image-ids "$IMAGE"
  cat <<OUT
Snapshot $ID of $(jq -r .StartTime <<<"$SNAP") is ready to start as $IMAGE.
As the database owner, run the following; it must say INSERT 0 1. INSERT 0 0
means the hub is not stopped, or now belongs to another assignment than this home:

  BEGIN;
  SELECT set_config('app.tenant_id', '$TENANT', true);
  INSERT INTO boat_vm_disks (tenant_id, vm_id, restore_image_id)
  SELECT tenant_id, id, '$IMAGE' FROM boat_vms
   WHERE tenant_id = '$TENANT' AND id = '$HUB' AND state = 'stopped' AND assignment_gen = $GEN
  ON CONFLICT (tenant_id, vm_id) DO UPDATE SET restore_image_id = excluded.restore_image_id;
  COMMIT;

Then wake the hub as usual, check its home, and run: $0 finish $HUB
OUT
  ;;
finish)
  grep -qw running <<<"$(machines)" || die "hub $HUB is not running; keep the restore image until it is"
  for image in $(images); do
    aws ec2 deregister-image --image-id "$image" >/dev/null
    echo "dropped $image; its snapshot is kept"
  done
  ;;
approve)
  [[ -z "$(machines)" ]] || die "hub $HUB still has a machine: $(machines)"
  read -r -p "Delete every backup of hub $HUB? Type its first 8 characters: " typed
  [[ "$typed" == "${HUB:0:8}" ]] || die "not approved"
  snapshots | jq -e 'length > 0 and all(.[]; .Tags | from_entries | has("backplane:retired"))' >/dev/null ||
    mark "backplane:retired=operator"
  snapshots | jq -r '.[].SnapshotId' | xargs -n 200 aws ec2 delete-tags --tags Key=backplane:hold --resources
  mark "backplane:delete_approved=true"
  ;;
hold) mark "backplane:hold=true" ;;
adopt)
  is_number "${3:-}" || die "give the hub's present assignment number (boat_vms.assignment_gen)"
  VOLUMES="$(aws ec2 describe-instances --filters "${MINE[@]}" "Name=instance-state-name,Values=running,stopped" --output json |
    jq -r '.Reservations[].Instances[].BlockDeviceMappings[].Ebs.VolumeId')"
  [[ "$VOLUMES" =~ ^vol-[0-9a-f]+$ ]] || die "expected one disk on one machine of hub $HUB, found: ${VOLUMES:-none}"
  NOW="$(aws ec2 describe-volumes --volume-ids "$VOLUMES" --output json |
    jq -r '.Volumes[0].Tags // [] | from_entries["backplane:assignment_gen"] // empty')"
  [[ -z "$NOW" ]] || is_number "$NOW" || die "$VOLUMES has an assignment label that is not a number; look at it by hand"
  if [[ -n "$NOW" && "$NOW" != "$3" ]]; then
    # The number only goes up, each time the hub is given to someone else.
    ((NOW < $3)) || die "$VOLUMES is labelled for assignment $NOW, later than $3; check the number"
    read -r -p "$VOLUMES is labelled for assignment $NOW. Was the hub given to someone else since? Type yes: " typed
    [[ "$typed" == yes ]] || die "not labelled"
  fi
  aws ec2 create-tags --resources "$VOLUMES" --tags "Key=backplane:assignment_gen,Value=$3"
  echo "$VOLUMES of hub $HUB is labelled for assignment $3; snapshots from now on can be restored for it"
  ;;
*) sed -n '2,18p' "$0" >&2; exit 2 ;;
esac
