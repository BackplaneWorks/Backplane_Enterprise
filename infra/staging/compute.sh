#!/usr/bin/env bash
# Prepare only the staging control plane. No guest or host starts here.
set -euo pipefail
export AWS_PAGER=""
cd "$(dirname "$0")"
: "${AWS_REGION:?}" "${STAGING_ACCOUNT:?}" "${STAGING_INSTANCE_ID:?}" "${STAGING_AMI:?}"
stack=enterprise-staging-compute
fail() { echo "$1" >&2; exit 1; }
[[ "$STAGING_INSTANCE_ID" =~ ^i-[a-f0-9]{17}$ && "$STAGING_AMI" =~ ^ami-[a-f0-9]{17}$ ]] || fail 'Invalid staging inputs'
[[ "$(aws sts get-caller-identity --query Account --output text)" == "$STAGING_ACCOUNT" ]] || fail 'Wrong AWS account'
host="$(aws ec2 describe-instances --instance-ids "$STAGING_INSTANCE_ID" --filters Name=tag:Env,Values=staging Name=tag:env,Values=staging --query 'Reservations[0].Instances[0]' --output json)"
jq -e --arg host_name "${STAGING_INSTANCE_NAME:?}" '.State.Name == "running" and (.Tags | any(.Key=="Name" and .Value==$host_name))' <<<"$host" >/dev/null || fail 'Expected running staging control plane'
[[ "$(aws ec2 describe-images --owners self --image-ids "$STAGING_AMI" --filters Name=state,Values=available Name=architecture,Values=x86_64 --query 'Images[0].ImageId' --output text)" == "$STAGING_AMI" ]] || fail 'Expected an available account-owned x86 guest image'
profile="$(jq -r '.IamInstanceProfile.Arn // empty' <<<"$host")"
if [[ -n "$profile" ]]; then
  [[ "$(aws cloudformation describe-stacks --stack-name "$stack" --query "Stacks[0].Outputs[?OutputKey=='ProfileArn'].OutputValue | [0]" --output text)" == "$profile" ]] || fail 'Unexpected instance profile'
fi
aws cloudformation deploy --stack-name "$stack" --template-file compute.yml \
  --parameter-overrides "Image=$STAGING_AMI" --tags Env=staging \
  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset >&2
outputs="$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].Outputs' --output json)"
output_value() { jq -er --arg key "$1" '.[] | select(.OutputKey==$key) | .OutputValue' <<<"$outputs"; }
arn="$(output_value ProfileArn)"
if [[ -z "$profile" ]]; then
  aws ec2 associate-iam-instance-profile --instance-id "$STAGING_INSTANCE_ID" --iam-instance-profile "Arn=$arn" >/dev/null
else
  [[ "$profile" == "$arn" ]] || fail 'Instance profile changed'
fi
# Allow the app container to use the host role. Guests still require hop limit one.
aws ec2 modify-instance-metadata-options --instance-id "$STAGING_INSTANCE_ID" \
  --http-tokens required --http-put-response-hop-limit 2 --http-endpoint enabled >/dev/null
subnet="$(output_value SubnetId)"
group="$(output_value GroupId)"
bucket="$(output_value BucketName)"
cat <<ENV
BP_VM_PROVISIONER=ec2
BP_BOT_HOME_PROVISIONER=ec2
BP_VM_AWS_REGION=$AWS_REGION
BP_VM_AMI_ID=$STAGING_AMI
BP_VM_SUBNET_ID=$subnet
BP_VM_SECURITY_GROUP_ID=$group
BP_VM_WORKSPACE_S3_BUCKET=$bucket
BP_VM_INSTANCE_TYPE=t3.large
BP_VM_ASSIGN_PUBLIC_IP=1
ENV
