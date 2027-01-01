#!/usr/bin/env bash
# Offline staging preflight. AWS calls are intercepted before the CLI.
set -euo pipefail
cd "$(dirname "$0")"
export AWS_REGION=us-east-2 STAGING_ACCOUNT=test STAGING_INSTANCE_NAME=fixture-controller STAGING_INSTANCE_ID STAGING_AMI
STAGING_INSTANCE_ID=i-$(printf '%017d' 1) STAGING_AMI=ami-$(printf '%017d' 2)
export trace_file
trace_file="$(mktemp)"
trap 'rm -f "$trace_file"' EXIT
aws() {
  printf '%s\n' "$1 $2" >> "$trace_file"
  case "$1 $2" in
    'sts get-caller-identity') echo test ;;
    'ec2 describe-instances')
      [[ "$*" == *Name=tag:Env,Values=staging* && "$*" == *Name=tag:env,Values=staging* ]] || return 1
      echo "${fixture:-null}" ;;
    'ec2 describe-images') echo "$STAGING_AMI" ;;
    'cloudformation deploy') [[ "$*" == *'--tags Env=staging'* ]] ;;
    'cloudformation describe-stacks')
      if [[ "$*" == *'OutputKey=='* ]]; then echo staging-profile; else
        echo '[{"OutputKey":"ProfileArn","OutputValue":"staging-profile"},{"OutputKey":"SubnetId","OutputValue":"test-subnet"},{"OutputKey":"GroupId","OutputValue":"test-sg"},{"OutputKey":"BucketName","OutputValue":"test-snapshots"}]'
      fi ;;
    'ec2 associate-iam-instance-profile') [[ "$*" == *Arn=staging-profile* ]] ;;
    'ec2 modify-instance-metadata-options') [[ "$*" == *'--http-tokens required'* ]] ;;
    *) return 1 ;;
  esac
}
export -f aws
refused() {
  : > "$trace_file"
  if bash compute.sh >/dev/null 2>&1; then echo 'Expected rejection' >&2; exit 1; fi
  if grep -Eq 'deploy|associate-|modify-' "$trace_file"; then exit 1; fi
}
export fixture='{"State":{"Name":"running"},"Tags":[{"Key":"Name","Value":"fixture-controller"}]}'
STAGING_ACCOUNT=other refused
STAGING_INSTANCE_NAME=other refused
fixture=null refused
fixture="$(jq '.State.Name="stopped"' <<<"$fixture")" refused
fixture="$(jq '.IamInstanceProfile.Arn="other"' <<<"$fixture")" refused
settings="$(bash compute.sh)"
grep -qx BP_VM_PROVISIONER=ec2 <<<"$settings"
grep -qx BP_VM_SUBNET_ID=test-subnet <<<"$settings"
grep -qx BP_VM_SECURITY_GROUP_ID=test-sg <<<"$settings"
grep -qx BP_VM_WORKSPACE_S3_BUCKET=test-snapshots <<<"$settings"
grep -qx 'ec2 associate-iam-instance-profile' "$trace_file"
: > "$trace_file"
fixture="$(jq '.IamInstanceProfile.Arn="staging-profile"' <<<"$fixture")" bash compute.sh >/dev/null
if grep -q associate- "$trace_file"; then exit 1; fi

export STAGING_HOST=staging.example.invalid APP_TAG=test
export POSTGRES_ADMIN_PASSWORD=test BP_APP_DB_PASSWORD=test MINIO_ROOT_PASSWORD=test BP_KEK=test S3_ACCESS_KEY=test S3_SECRET_KEY=test
# Check both missing and explicitly empty settings across the rollback boundary.
unset BP_VM_PROVISIONER BP_BOT_HOME_PROVISIONER
for key in BP_VM_PROVISIONER BP_BOT_HOME_PROVISIONER; do
  grep -Fxq "$key=" deploy.sh
done
for mode in absent empty; do
  if [[ "$mode" == empty ]]; then export BP_VM_PROVISIONER='' BP_BOT_HOME_PROVISIONER=''; fi
  docker compose --env-file /dev/null config --format json | jq -e '
    .services.app.environment |
    .BP_VM_PROVISIONER=="" and .BP_BOT_HOME_PROVISIONER=="" and .BP_INSECURE_COOKIES=="0"' >/dev/null
done
# Only fixture values from the stub are exported.
while IFS= read -r setting; do export "${setting?}"; done <<<"$settings"
docker compose config --format json | jq -e '
  .services.app.environment |
  .BP_VM_PROVISIONER=="ec2" and .BP_BOT_HOME_PROVISIONER=="ec2" and .BP_VM_SUBNET_ID=="test-subnet" and
  .BP_VM_SECURITY_GROUP_ID=="test-sg" and .BP_VM_WORKSPACE_S3_BUCKET=="test-snapshots" and
  .BP_PUBLIC_ORIGIN=="https://staging.example.invalid" and .BP_VM_ASSIGN_PUBLIC_IP=="1" and
  (.BP_VM_RELAY_MTLS_URL|startswith("wss://staging.example.invalid:8443/"))' >/dev/null
# Simulate a DNS mix-up. Deployment must stop before building or copying.
ssh() { echo wrong-instance; }
docker() { echo unexpected >> "$trace_file"; return 1; }
export -f ssh docker
export STAGING_SSH_KEY=unused STAGING_SSH_USER=test
if bash deploy.sh HEAD >/dev/null 2>&1; then exit 1; fi
if grep -q unexpected "$trace_file"; then exit 1; fi
echo 'Staging preflight passed'
