#!/usr/bin/env bash
# Read-only check of the AWS posture that infra/ops/aws-cloud-hub-setup.sh sets
# up for Cloud Hub VMs. Makes no change; reads no user data, no secret.
#
#   AWS_PROFILE=... AWS_REGION=us-east-2 \
#     infra/ops/aws-cloud-hub-verify.sh [control-plane-instance-id]
#
# Checks, failing (exit 1) on any of them:
#   - the VM security group has no inbound rule
#   - the VM subnet gives no public address by default
#   - every instance tagged backplane:managed=true (any state but terminated):
#     IMDSv2 required, hop limit 1, no instance profile, only the VM security
#     group, in the VM subnet, every attached volume encrypted, launched from a
#     private image this account owns
#   - the control plane's role policy refuses, at IAM, a launch that is
#     untagged, IMDSv1, hop limit > 1, unencrypted, from a foreign image, or in
#     another subnet or security group (IAM policy simulator, no launch made)
#   - the control plane instance (when given): IMDSv2 required, hop limit <= 2
# Warns on: instances not managed by the product sharing the VM subnet, and
# account-wide EBS encryption by default being off.
set -uo pipefail
export AWS_PAGER=""
REGION="${AWS_REGION:?set AWS_REGION}"
NAME="${BP_CLOUD_HUB_NAME:-backplane-cloud-hub}"
ROLE="${NAME}-control-plane"
CP_INSTANCE="${1:-}"
FAILS=0
ok()   { printf 'ok    %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
aws() { command aws --region "$REGION" "$@"; }

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)" || { echo "no AWS session" >&2; exit 2; }
if [[ -n "${BP_EXPECT_ACCOUNT:-}" && "$ACCOUNT" != "$BP_EXPECT_ACCOUNT" ]]; then
  echo "signed in to account $ACCOUNT, expected $BP_EXPECT_ACCOUNT" >&2; exit 2
fi
echo "account $ACCOUNT, region $REGION, name $NAME"

SG="$(aws ec2 describe-security-groups --filters "Name=group-name,Values=$NAME-vms" \
  --query 'SecurityGroups[0].GroupId' --output text)"
SUBNET="$(aws ec2 describe-subnets --filters "Name=tag:Name,Values=$NAME-vms" \
  --query 'Subnets[0].SubnetId' --output text)"
[[ "$SG" == None || -z "$SG" ]] && { fail "no security group named $NAME-vms"; SG=""; }
[[ "$SUBNET" == None || -z "$SUBNET" ]] && { fail "no subnet tagged Name=$NAME-vms"; SUBNET=""; }

if [[ -n "$SG" ]]; then
  n="$(aws ec2 describe-security-groups --group-ids "$SG" --query 'length(SecurityGroups[0].IpPermissions)' --output text)"
  [[ "$n" == 0 ]] && ok "security group $SG has no inbound rule" || fail "security group $SG has $n inbound rule(s)"
fi
if [[ -n "$SUBNET" ]]; then
  m="$(aws ec2 describe-subnets --subnet-ids "$SUBNET" --query 'Subnets[0].MapPublicIpOnLaunch' --output text)"
  [[ "$m" == False ]] && ok "subnet $SUBNET gives no public address by default" || fail "subnet $SUBNET maps public addresses on launch"
  others="$(aws ec2 describe-instances --filters "Name=subnet-id,Values=$SUBNET" \
      "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[].Instances[?!(Tags[?Key==`backplane:managed` && Value==`"true"`])].InstanceId' --output text)"
  [[ -z "$others" ]] && ok "only managed hubs in subnet $SUBNET" \
    || warn "instances not managed by the product share the hub subnet: $others"
fi

# One line per managed instance: id tokens hop profile sgs subnet image
while read -r id tokens hop profile sgs subnet image; do
  [[ -z "$id" ]] && continue
  bad=()
  [[ "$tokens" == required ]] || bad+=("IMDS tokens=$tokens")
  [[ "$hop" == 1 ]] || bad+=("hop limit=$hop")
  [[ "$profile" == None ]] || bad+=("has an instance profile")
  [[ -n "$SG" && "$sgs" == "$SG" ]] || bad+=("security groups=$sgs")
  [[ -n "$SUBNET" && "$subnet" == "$SUBNET" ]] || bad+=("subnet=$subnet")
  unenc="$(aws ec2 describe-volumes --filters "Name=attachment.instance-id,Values=$id" \
    --query 'Volumes[?Encrypted==`false`].VolumeId' --output text)"
  [[ -z "$unenc" ]] || bad+=("unencrypted volume(s) $unenc")
  read -r owner public < <(aws ec2 describe-images --image-ids "$image" \
    --query 'Images[0].[OwnerId,Public]' --output text 2>/dev/null || echo "? ?")
  [[ "$owner" == "$ACCOUNT" ]] || bad+=("image $image owner=$owner")
  [[ "$public" == False ]] || bad+=("image $image public=$public")
  if ((${#bad[@]})); then fail "managed instance $id: ${bad[*]}"; else ok "managed instance $id: IMDSv2 hop 1, no profile, hub SG/subnet, encrypted, own private image"; fi
done < <(aws ec2 describe-instances \
  --filters "Name=tag:backplane:managed,Values=true" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
  --query 'Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens,MetadataOptions.HttpPutResponseHopLimit,IamInstanceProfile.Arn||`None`,join(`,`,SecurityGroups[].GroupId),SubnetId,ImageId]' \
  --output text)

# The role's own policy, simulated: what IAM lets the control plane launch.
POLICY="$(aws iam get-role-policy --role-name "$ROLE" --policy-name cloud-hub-vms --query PolicyDocument --output json 2>/dev/null)"
if [[ -z "$POLICY" ]]; then
  fail "role $ROLE has no cloud-hub-vms policy (or it cannot be read)"
else
  sim() { # expect label resource [context...]
    local expect=$1 label=$2 res=$3; shift 3
    local got
    got="$(aws iam simulate-custom-policy --policy-input-list "$POLICY" --action-names ec2:RunInstances \
      --resource-arns "$res" ${1+--context-entries "$@"} --query 'EvaluationResults[0].EvalDecision' --output text 2>&1)"
    if [[ "$got" == "$expect" ]]; then ok "IAM: $label -> $got"; else fail "IAM: $label -> $got (want $expect; rerun aws-cloud-hub-setup.sh)"; fi
  }
  I="arn:aws:ec2:$REGION:$ACCOUNT:instance/*"
  TAG='ContextKeyName=aws:RequestTag/backplane:managed,ContextKeyValues=true,ContextKeyType=string'
  tok() { echo "ContextKeyName=ec2:MetadataHttpTokens,ContextKeyValues=$1,ContextKeyType=string"; }
  hop() { echo "ContextKeyName=ec2:MetadataHttpPutResponseHopLimit,ContextKeyValues=$1,ContextKeyType=numeric"; }
  sim allowed      "tagged IMDSv2 hop-1 launch"     "$I" "$TAG" "$(tok required)" "$(hop 1)"
  sim implicitDeny "untagged launch"                "$I" "$(tok required)" "$(hop 1)"
  sim implicitDeny "IMDSv1 launch"                  "$I" "$TAG" "$(tok optional)" "$(hop 1)"
  sim implicitDeny "hop limit 2 launch"             "$I" "$TAG" "$(tok required)" "$(hop 2)"
  sim implicitDeny "unencrypted volume"             "arn:aws:ec2:$REGION:$ACCOUNT:volume/*" 'ContextKeyName=ec2:Encrypted,ContextKeyValues=false,ContextKeyType=boolean'
  sim implicitDeny "image owned by someone else"    "arn:aws:ec2:$REGION::image/ami-00000000000000000" 'ContextKeyName=ec2:Owner,ContextKeyValues=amazon,ContextKeyType=string'
  sim implicitDeny "another subnet"                 "arn:aws:ec2:$REGION:$ACCOUNT:subnet/subnet-00000000000000000"
  sim implicitDeny "another security group"         "arn:aws:ec2:$REGION:$ACCOUNT:security-group/sg-00000000000000000"
  [[ -n "$SUBNET" ]] && sim allowed "the hub subnet"        "arn:aws:ec2:$REGION:$ACCOUNT:subnet/$SUBNET"
  [[ -n "$SG" ]]     && sim allowed "the hub security group" "arn:aws:ec2:$REGION:$ACCOUNT:security-group/$SG"
  if grep -q 'iam:PassRole' <<<"$POLICY"; then fail "role $ROLE may pass roles (iam:PassRole): a hub could get credentials"; else ok "role $ROLE cannot pass a role to a hub"; fi
  att="$(aws iam list-attached-role-policies --role-name "$ROLE" --query 'AttachedPolicies[].PolicyName' --output text)"
  [[ -z "$att" ]] && ok "role $ROLE has no attached managed policy" || warn "role $ROLE also has managed policies: $att"
fi

if [[ -n "$CP_INSTANCE" ]]; then
  read -r t h < <(aws ec2 describe-instances --instance-ids "$CP_INSTANCE" \
    --query 'Reservations[0].Instances[0].MetadataOptions.[HttpTokens,HttpPutResponseHopLimit]' --output text)
  if [[ "$t" == required && "$h" -le 2 ]]; then ok "control plane $CP_INSTANCE: IMDSv2 required, hop limit $h"
  else fail "control plane $CP_INSTANCE: tokens=$t hop=$h"; fi
fi

[[ "$(aws ec2 get-ebs-encryption-by-default --query EbsEncryptionByDefault --output text)" == True ]] \
  && ok "EBS encryption by default is on" \
  || warn "EBS encryption by default is off in $REGION (hubs ask for it per volume; turning it on is account-wide)"

echo "$FAILS failure(s)"
((FAILS == 0))
