#!/usr/bin/env bash
# Build a Cloud Hub AMI in us-east-2 without a GitHub release: backplane-hub + backplane CLI from a Backplane commit,
# bp-ent-relay from an Enterprise commit, a pinned Backplane KiCad runtime archive, then infra/boat/packer.
# Heavy work runs on a temporary EC2 builder (SSM only, security group with no inbound rule, IMDSv2), never on this machine.
#
#   AWS_PROFILE=... BP_EXPECT_ACCOUNT=<account id> infra/ops/build-hub-ami.sh \
#     --backplane-repo ~/src/Backplane --backplane-commit <40hex> \
#     --enterprise-commit <sha> --kicad-archive /path/backplane-kicad-linux-x86_64-<v>.tar.zst --kicad-version <v> \
#     [--kicad-source "free text provenance"] [--builder i-...] [--keep-builder]
#
# Prerequisites (one-time, created by --setup, removed by --teardown): private SSE bucket bpe-hub-ami-build-<acct>-use2
# (7-day expiry), role/instance profile bpe-hub-ami-builder (SSM core + that bucket + region-scoped EC2 image actions),
# security group bpe-hub-ami-builder-noinbound. Nothing here reads or prints a secret.
set -euo pipefail
REGION=us-east-2
export AWS_REGION=$REGION AWS_DEFAULT_REGION=$REGION
ACCOUNT_EXPECTED=${BP_EXPECT_ACCOUNT:?set BP_EXPECT_ACCOUNT to the AWS account that owns the images}
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
BP_REPO="" BP_COMMIT="" ENT_COMMIT="" KI_ARCHIVE="" KI_VERSION="" KI_SOURCE="" BUILDER="" KEEP=0 MODE=build
while [ $# -gt 0 ]; do case "$1" in
  --backplane-repo) BP_REPO=$2; shift 2;; --backplane-commit) BP_COMMIT=$2; shift 2;;
  --enterprise-commit) ENT_COMMIT=$2; shift 2;; --kicad-archive) KI_ARCHIVE=$2; shift 2;;
  --kicad-version) KI_VERSION=$2; shift 2;; --kicad-source) KI_SOURCE=$2; shift 2;;
  --builder) BUILDER=$2; shift 2;; --keep-builder) KEEP=1; shift;;
  --setup) MODE=setup; shift;; --teardown) MODE=teardown; shift;;
  *) echo "unknown argument $1" >&2; exit 2;; esac; done

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
[ "$ACCOUNT" = "$ACCOUNT_EXPECTED" ] || { echo "refusing: account $ACCOUNT is not $ACCOUNT_EXPECTED" >&2; exit 1; }
BUCKET=bpe-hub-ami-build-$ACCOUNT-use2; ROLE=bpe-hub-ami-builder; SGNAME=bpe-hub-ami-builder-noinbound
VPC=${BPE_BUILDER_VPC:-$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)}
log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

if [ "$MODE" = setup ]; then
  aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration LocationConstraint=$REGION >/dev/null
  aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  aws s3api put-bucket-lifecycle-configuration --bucket "$BUCKET" --lifecycle-configuration '{"Rules":[{"ID":"expire","Status":"Enabled","Filter":{},"Expiration":{"Days":7}}]}'
  aws iam create-role --role-name $ROLE --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
  aws iam attach-role-policy --role-name $ROLE --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
  aws iam put-role-policy --role-name $ROLE --policy-name build --policy-document "$(sed "s/@BUCKET@/$BUCKET/g" "$HERE/hub-ami/builder-policy.json")"
  aws iam create-instance-profile --instance-profile-name $ROLE >/dev/null
  aws iam add-role-to-instance-profile --instance-profile-name $ROLE --role-name $ROLE
  aws ec2 create-security-group --group-name $SGNAME --description "Cloud Hub AMI builder, no inbound" --vpc-id "$VPC" --query GroupId --output text
  exit 0
fi
if [ "$MODE" = teardown ]; then
  for i in $(aws ec2 describe-instances --filters Name=tag:Purpose,Values=hub-ami-builder Name=instance-state-name,Values=pending,running,stopped --query 'Reservations[].Instances[].InstanceId' --output text); do
    log "terminating builder $i"; aws ec2 terminate-instances --instance-ids "$i" >/dev/null; aws ec2 wait instance-terminated --instance-ids "$i"; done
  SG=$(aws ec2 describe-security-groups --filters Name=group-name,Values=$SGNAME --query 'SecurityGroups[0].GroupId' --output text); [ "$SG" = None ] || aws ec2 delete-security-group --group-id "$SG"
  aws iam remove-role-from-instance-profile --instance-profile-name $ROLE --role-name $ROLE || true
  aws iam delete-instance-profile --instance-profile-name $ROLE || true
  aws iam delete-role-policy --role-name $ROLE --policy-name build || true
  aws iam detach-role-policy --role-name $ROLE --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore || true
  aws iam delete-role --role-name $ROLE || true
  aws s3 rb "s3://$BUCKET" --force || true
  exit 0
fi

[[ "$BP_COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "--backplane-commit must be a full 40-hex SHA" >&2; exit 2; }
[ -n "$BP_REPO" ] && [ -n "$ENT_COMMIT" ] && [ -f "$KI_ARCHIVE" ] && [ -n "$KI_VERSION" ] || { echo "missing arguments (see header)" >&2; exit 2; }
ENT_COMMIT=$(git -C "$ROOT" rev-parse --verify "$ENT_COMMIT^{commit}")
T0=$(date +%s); W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
log "archiving Backplane $BP_COMMIT and Enterprise $ENT_COMMIT (clean git archive, never the working tree)"
git -C "$BP_REPO" archive --format=tar "$BP_COMMIT" | zstd -T0 -q -o "$W/backplane-src.tar.zst"
git -C "$ROOT" archive --format=tar "$ENT_COMMIT" | zstd -T0 -q -o "$W/enterprise-src.tar.zst"
git -C "$ROOT" archive --format=tar.gz -o "$W/boat-infra.tgz" "$ENT_COMMIT" infra/boat
for f in backplane-src.tar.zst enterprise-src.tar.zst boat-infra.tgz; do aws s3 cp "$W/$f" "s3://$BUCKET/src/" --only-show-errors; done
aws s3 cp "$KI_ARCHIVE" "s3://$BUCKET/kicad/backplane-kicad-linux-x86_64-$KI_VERSION.tar.zst" --only-show-errors
for f in builder-setup.sh builder-build.sh packer-run.sh; do aws s3 cp "$HERE/hub-ami/$f" "s3://$BUCKET/src/" --only-show-errors; done

if [ -z "$BUILDER" ]; then
  AMI=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)
  SG=$(aws ec2 describe-security-groups --filters Name=group-name,Values=$SGNAME --query 'SecurityGroups[0].GroupId' --output text)
  SUBNET=$(aws ec2 describe-subnets --filters Name=vpc-id,Values="$VPC" Name=map-public-ip-on-launch,Values=true --query 'Subnets[0].SubnetId' --output text)
  BUILDER=$(aws ec2 run-instances --image-id "$AMI" --instance-type ${BPE_BUILDER_TYPE:-c7i.4xlarge} --subnet-id "$SUBNET" --security-group-ids "$SG" \
    --associate-public-ip-address --iam-instance-profile Name=$ROLE --metadata-options HttpTokens=required,HttpEndpoint=enabled \
    --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=150,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true,Throughput=500,Iops=6000}' \
    --instance-initiated-shutdown-behavior terminate \
    --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=bpe-hub-ami-builder},{Key=Purpose,Value=hub-ami-builder}]' \
    --query 'Instances[0].InstanceId' --output text)
  log "builder $BUILDER launched; waiting for SSM"
  until [ "$(aws ssm describe-instance-information --filters Key=InstanceIds,Values="$BUILDER" --query 'InstanceInformationList[0].PingStatus' --output text)" = Online ]; do sleep 10; done
fi

run() { # run a builder step through SSM and wait for it (no inbound connection, output stays in the builder's /var/log)
  local step=$1 id st
  id=$(aws ssm send-command --instance-ids "$BUILDER" --document-name AWS-RunShellScript --timeout-seconds 600 \
    --parameters "$(python3 -c 'import json,sys; print(json.dumps({"commands":[sys.argv[1]],"executionTimeout":["7200"]}))' \
      "export BPE_BUCKET=$BUCKET BP_COMMIT=$BP_COMMIT ENT_COMMIT=$ENT_COMMIT KICAD_VERSION=$KI_VERSION KICAD_SOURCE='${KI_SOURCE//\'/}'; command -v aws >/dev/null || snap install aws-cli --classic >/dev/null; PATH=/snap/bin:\$PATH aws s3 cp s3://$BUCKET/src/$step /root/$step --only-show-errors && bash /root/$step")" \
    --query Command.CommandId --output text)
  while :; do sleep 20
    st=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$BUILDER" --query Status --output text 2>/dev/null || echo Pending)
    case $st in Success) log "$step ok"; return 0;; Failed|Cancelled|TimedOut) log "$step $st"; aws ssm get-command-invocation --command-id "$id" --instance-id "$BUILDER" --query StandardOutputContent --output text | tail -n 30; return 1;; esac
  done
}
run builder-setup.sh; run builder-build.sh
aws s3 cp "s3://$BUCKET/artifacts/SHA256SUMS" - | sed 's/^/  /'
run packer-run.sh
NEW=$(aws ec2 describe-images --owners self --filters Name=tag:BackplaneSourceCommit,Values="$BP_COMMIT" --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text)
log "AMI $NEW sealed in $(( $(date +%s) - T0 ))s"
aws ec2 describe-images --image-ids "$NEW" --query 'Images[0].[ImageId,Name,Public,BlockDeviceMappings[0].Ebs.Encrypted]' --output text
[ "$KEEP" = 1 ] || { log "terminating builder $BUILDER"; aws ec2 terminate-instances --instance-ids "$BUILDER" >/dev/null; }
echo "next: set BP_VM_AMI_ID=$NEW and BP_VM_KICAD_VERSION=$KI_VERSION on the control plane (infra/ops/fast-deploy.sh), boot a scratch hub before any person's"
