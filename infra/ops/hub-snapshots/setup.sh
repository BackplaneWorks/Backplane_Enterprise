#!/usr/bin/env bash
# One-time AWS setup for Cloud Hub disk backups. Safe to run again.
#
#   AWS_PROFILE=... AWS_REGION=us-east-2 infra/ops/hub-snapshots/setup.sh <alert e-mail>
#
# Run it with an operator's login, after infra/ops/aws-cloud-hub-setup.sh and
# before the server gets BP_VM_DISK_BACKUPS=1. It makes:
#   - a Data Lifecycle Manager policy: an encrypted snapshot of every hub disk
#     each 12 hours, kept 14 days
#   - a Recycle Bin rule that keeps deleted hub snapshots for 7 days
#   - the keeper Lambda, its role, its schedule and the mail topic it alerts
#   - one extra inline policy on the control plane's role. It can tag a disk at
#     launch, read snapshots and images, and set the one tag backplane:retired
#     on a hub snapshot. It cannot create or delete a snapshot.
# and puts the disks of hubs that already run into the schedule.
set -euo pipefail
export AWS_PAGER=""
EMAIL="${1:?e-mail address for backup alerts}"
REGION="${AWS_REGION:?set AWS_REGION}"
NAME="${BP_CLOUD_HUB_NAME:-backplane-cloud-hub}"
CONTROL_ROLE="${NAME}-control-plane"
KEEPER="${NAME}-backup-keeper"
DLM_ROLE="${NAME}-backup-schedule"
HERE="$(cd "$(dirname "$0")" && pwd)"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ensure_role() { # name service description
  aws iam get-role --role-name "$1" >/dev/null 2>&1 && return 0
  aws iam create-role --role-name "$1" --description "$3" --assume-role-policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"$2\"},\"Action\":\"sts:AssumeRole\"}]}" >/dev/null
  sleep 12 # a new role takes a moment to be usable
}

# --- the control plane: may ask, may not delete
SNAPSHOTS="arn:aws:ec2:$REGION::snapshot/*"
cat >"$WORK/control.json" <<JSON
{ "Version": "2012-10-17", "Statement": [
  { "Sid": "TagDiskAtLaunchOnly", "Effect": "Allow", "Action": "ec2:CreateTags",
    "Resource": "arn:aws:ec2:$REGION:$ACCOUNT:volume/*",
    "Condition": {
      "StringEquals": { "ec2:CreateAction": "RunInstances" },
      "ForAllValues:StringEquals": { "aws:TagKeys": ["backplane:managed", "backplane:tenant_id", "backplane:vm_id", "backplane:backup", "backplane:assignment_gen"] } } },
  { "Sid": "SeeBackups", "Effect": "Allow", "Action": ["ec2:DescribeSnapshots", "ec2:DescribeImages"], "Resource": "*" },
  { "Sid": "AskForDeletionOnly", "Effect": "Allow", "Action": "ec2:CreateTags", "Resource": "$SNAPSHOTS",
    "Condition": {
      "StringEquals": { "aws:ResourceTag/backplane:managed": "true" },
      "Null": { "aws:TagKeys": "false" },
      "ForAllValues:StringEquals": { "aws:TagKeys": ["backplane:retired"] } } }
] }
JSON
aws iam put-role-policy --role-name "$CONTROL_ROLE" --policy-name cloud-hub-disk-backups --policy-document "file://$WORK/control.json"

# --- hubs that already run: their disks get the tags a new launch sets itself
aws ec2 describe-instances --filters "Name=tag:backplane:managed,Values=true" \
  "Name=instance-state-name,Values=pending,running,stopping,stopped" --output json |
  jq -r '.Reservations[].Instances[] | (.Tags | from_entries) as $t
         | .BlockDeviceMappings[] | [.Ebs.VolumeId, $t["backplane:tenant_id"], $t["backplane:vm_id"]] | @tsv' |
  while IFS=$'\t' read -r volume tenant vm; do
    aws ec2 create-tags --resources "$volume" --tags Key=backplane:managed,Value=true \
      "Key=backplane:tenant_id,Value=$tenant" "Key=backplane:vm_id,Value=$vm" Key=backplane:backup,Value=hub
  done

# --- the schedule
ensure_role "$DLM_ROLE" dlm.amazonaws.com "Takes and expires snapshots of Cloud Hub disks"
aws iam attach-role-policy --role-name "$DLM_ROLE" --policy-arn arn:aws:iam::aws:policy/service-role/AWSDataLifecycleManagerServiceRole
cat >"$WORK/dlm.json" <<'JSON'
{ "PolicyType": "EBS_SNAPSHOT_MANAGEMENT", "ResourceTypes": ["VOLUME"],
  "TargetTags": [{ "Key": "backplane:backup", "Value": "hub" }],
  "Schedules": [{ "Name": "every-12-hours", "CopyTags": true,
    "CreateRule": { "Interval": 12, "IntervalUnit": "HOURS", "Times": ["03:00"] },
    "RetainRule": { "Interval": 14, "IntervalUnit": "DAYS" } }] }
JSON
POLICY="$(aws dlm get-lifecycle-policies --query "Policies[?Description=='$NAME disk backups']|[0].PolicyId" --output text)"
DLM_ARN="arn:aws:iam::$ACCOUNT:role/$DLM_ROLE"
if [[ "$POLICY" == None ]]; then
  aws dlm create-lifecycle-policy --description "$NAME disk backups" --state ENABLED \
    --execution-role-arn "$DLM_ARN" --policy-details "file://$WORK/dlm.json" >/dev/null
else
  aws dlm update-lifecycle-policy --policy-id "$POLICY" --state ENABLED \
    --execution-role-arn "$DLM_ARN" --policy-details "file://$WORK/dlm.json"
fi

# --- deleted snapshots can be taken back for 7 days
RULE="$(aws rbin list-rules --resource-type EBS_SNAPSHOT --query "Rules[?Description=='$NAME']|[0].Identifier" --output text)"
if [[ "$RULE" == None ]]; then
  aws rbin create-rule --resource-type EBS_SNAPSHOT --description "$NAME" \
    --retention-period RetentionPeriodValue=7,RetentionPeriodUnit=DAYS \
    --resource-tags ResourceTagKey=backplane:managed,ResourceTagValue=true >/dev/null
fi

# --- the keeper
TOPIC="$(aws sns create-topic --name "$KEEPER" --query TopicArn --output text)"
if [[ "$(aws sns list-subscriptions-by-topic --topic-arn "$TOPIC" --query "length(Subscriptions[?Endpoint=='$EMAIL'])" --output text)" == 0 ]]; then
  aws sns subscribe --topic-arn "$TOPIC" --protocol email --notification-endpoint "$EMAIL" >/dev/null
  echo "A confirmation mail is on its way; alerts arrive only after its link is opened."
fi
ensure_role "$KEEPER" lambda.amazonaws.com "Watches Cloud Hub backups; deletes those an operator approved"
cat >"$WORK/keeper.json" <<JSON
{ "Version": "2012-10-17", "Statement": [
  { "Effect": "Allow", "Action": ["ec2:DescribeSnapshots", "ec2:DescribeVolumes", "ec2:DescribeInstances", "ec2:DescribeImages"], "Resource": "*" },
  { "Sid": "DeleteApprovedOnly", "Effect": "Allow", "Action": "ec2:DeleteSnapshot", "Resource": "$SNAPSHOTS",
    "Condition": { "StringEquals": { "aws:ResourceTag/backplane:managed": "true", "aws:ResourceTag/backplane:delete_approved": "true" } } },
  { "Effect": "Allow", "Action": "sns:Publish", "Resource": "$TOPIC" },
  { "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
    "Resource": "arn:aws:logs:$REGION:$ACCOUNT:log-group:/aws/lambda/$KEEPER*" }
] }
JSON
aws iam put-role-policy --role-name "$KEEPER" --policy-name keeper --policy-document "file://$WORK/keeper.json"
python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[2],"w",zipfile.ZIP_DEFLATED).write(sys.argv[1],"keeper.py")' "$HERE/keeper.py" "$WORK/keeper.zip"
ENVIRONMENT="Variables={TOPIC_ARN=$TOPIC,LATE_AFTER_HOURS=16}"
if aws lambda get-function --function-name "$KEEPER" >/dev/null 2>&1; then
  aws lambda update-function-code --function-name "$KEEPER" --zip-file "fileb://$WORK/keeper.zip" >/dev/null
  aws lambda wait function-updated --function-name "$KEEPER"
  aws lambda update-function-configuration --function-name "$KEEPER" --environment "$ENVIRONMENT" >/dev/null
else
  aws lambda create-function --function-name "$KEEPER" --runtime python3.13 --handler keeper.handler --timeout 120 \
    --role "arn:aws:iam::$ACCOUNT:role/$KEEPER" --zip-file "fileb://$WORK/keeper.zip" --environment "$ENVIRONMENT" >/dev/null
fi
aws lambda wait function-active-v2 --function-name "$KEEPER"
RULE_ARN="$(aws events put-rule --name "$KEEPER" --schedule-expression "cron(0 6,18 * * ? *)" --query RuleArn --output text)"
aws lambda add-permission --function-name "$KEEPER" --statement-id schedule --action lambda:InvokeFunction \
  --principal events.amazonaws.com --source-arn "$RULE_ARN" >/dev/null 2>&1 || true # already there
aws events put-targets --rule "$KEEPER" --targets "Id=keeper,Arn=arn:aws:lambda:$REGION:$ACCOUNT:function:$KEEPER" >/dev/null
# The watcher is watched too: an alarm when it fails, and when it has not run for a day.
aws cloudwatch put-metric-alarm --alarm-name "$KEEPER-fails" --namespace AWS/Lambda --metric-name Errors \
  --dimensions "Name=FunctionName,Value=$KEEPER" --statistic Sum --period 3600 --evaluation-periods 1 \
  --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold --treat-missing-data notBreaching --alarm-actions "$TOPIC"
aws cloudwatch put-metric-alarm --alarm-name "$KEEPER-silent" --namespace AWS/Lambda --metric-name Invocations \
  --dimensions "Name=FunctionName,Value=$KEEPER" --statistic Sum --period 86400 --evaluation-periods 1 \
  --threshold 1 --comparison-operator LessThanThreshold --treat-missing-data breaching --alarm-actions "$TOPIC"

echo "Done. Label the disks of hubs that already run (docs/HUB_DISK_BACKUP.md, step 2),"
echo "then set BP_VM_DISK_BACKUPS=1 for the server."
