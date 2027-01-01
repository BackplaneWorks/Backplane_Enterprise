#!/usr/bin/env bash
# One-time AWS setup for launching Cloud Hub VMs from a single-host control
# plane (the docker-compose deployment on one EC2 instance). Safe to run again:
# everything is looked up by name before it is created.
#
#   AWS_PROFILE=... AWS_REGION=us-east-2 \
#     infra/ops/aws-cloud-hub-setup.sh <control-plane-instance-id>
#
# It makes, in the control plane's VPC:
#   - a subnet for the VMs (no public address by default; the server asks for
#     one per VM with BP_VM_ASSIGN_PUBLIC_IP=1, since this VPC has no NAT)
#   - a security group for the VMs with no inbound rule at all
#   - an IAM role for the control plane instance that may launch, start, stop
#     and terminate instances ONLY in that subnet with that security group, and
#     only instances tagged backplane:managed=true; a launch is refused by IAM
#     itself unless IMDSv2 is required with hop limit 1, the disk is encrypted
#     and the image is this account's own (no instance profile can be passed:
#     the role has no iam:PassRole)
# and lets the control plane's containers reach the instance's role
# credentials (metadata hop limit 2; IMDSv2 stays required).
# Check the result at any time, read-only: infra/ops/aws-cloud-hub-verify.sh
# Prints the BP_VM_* settings for the server's environment.
set -euo pipefail
export AWS_PAGER=""
CP_INSTANCE="${1:?control plane instance id}"
REGION="${AWS_REGION:?set AWS_REGION}"
NAME="${BP_CLOUD_HUB_NAME:-backplane-cloud-hub}"
SUBNET_CIDR="${BP_CLOUD_HUB_SUBNET_CIDR:-172.31.48.0/20}"
ROLE="${NAME}-control-plane"

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
read -r VPC AZ < <(aws ec2 describe-instances --instance-ids "$CP_INSTANCE" \
  --query 'Reservations[0].Instances[0].[VpcId,Placement.AvailabilityZone]' --output text)

SUBNET="$(aws ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC" "Name=tag:Name,Values=$NAME-vms" \
  --query 'Subnets[0].SubnetId' --output text)"
if [[ "$SUBNET" == None ]]; then
  SUBNET="$(aws ec2 create-subnet --vpc-id "$VPC" --cidr-block "$SUBNET_CIDR" --availability-zone "$AZ" \
    --tag-specifications "ResourceType=subnet,Tags=[{Key=Name,Value=$NAME-vms}]" --query Subnet.SubnetId --output text)"
fi
aws ec2 modify-subnet-attribute --subnet-id "$SUBNET" --no-map-public-ip-on-launch

SG="$(aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$VPC" "Name=group-name,Values=$NAME-vms" \
  --query 'SecurityGroups[0].GroupId' --output text)"
if [[ "$SG" == None ]]; then
  SG="$(aws ec2 create-security-group --vpc-id "$VPC" --group-name "$NAME-vms" \
    --description "Backplane Cloud Hub VMs: no inbound, outbound only" \
    --tag-specifications "ResourceType=security-group,Tags=[{Key=Name,Value=$NAME-vms}]" --query GroupId --output text)"
fi
# A new group has no inbound rule and allows all outbound: exactly what a VM needs.
INBOUND="$(aws ec2 describe-security-groups --group-ids "$SG" --query 'length(SecurityGroups[0].IpPermissions)' --output text)"
[[ "$INBOUND" == 0 ]] || { echo "security group $SG has inbound rules; remove them" >&2; exit 1; }

POLICY="$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "See", "Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*" },
    { "Sid": "LaunchTaggedInstance", "Effect": "Allow", "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:$REGION:$ACCOUNT:instance/*",
      "Condition": {
        "StringEquals": { "aws:RequestTag/backplane:managed": "true", "ec2:MetadataHttpTokens": "required" },
        "NumericLessThanEquals": { "ec2:MetadataHttpPutResponseHopLimit": "1" } } },
    { "Sid": "LaunchOnlyThere", "Effect": "Allow", "Action": "ec2:RunInstances",
      "Resource": [
        "arn:aws:ec2:$REGION:$ACCOUNT:subnet/$SUBNET",
        "arn:aws:ec2:$REGION:$ACCOUNT:security-group/$SG",
        "arn:aws:ec2:$REGION:$ACCOUNT:network-interface/*",
        "arn:aws:ec2:$REGION::snapshot/*"
      ] },
    { "Sid": "LaunchEncryptedDiskOnly", "Effect": "Allow", "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:$REGION:$ACCOUNT:volume/*",
      "Condition": { "Bool": { "ec2:Encrypted": "true" } } },
    { "Sid": "LaunchOwnImagesOnly", "Effect": "Allow", "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:$REGION::image/*",
      "Condition": { "StringEquals": { "ec2:Owner": "$ACCOUNT" } } },
    { "Sid": "TagAtLaunchOnly", "Effect": "Allow", "Action": "ec2:CreateTags",
      "Resource": "arn:aws:ec2:$REGION:$ACCOUNT:instance/*",
      "Condition": { "StringEquals": { "ec2:CreateAction": "RunInstances" } } },
    { "Sid": "RunOnlyManaged", "Effect": "Allow",
      "Action": ["ec2:StartInstances", "ec2:StopInstances", "ec2:TerminateInstances", "ec2:ModifyInstanceAttribute"],
      "Resource": "arn:aws:ec2:$REGION:$ACCOUNT:instance/*",
      "Condition": { "StringEquals": { "aws:ResourceTag/backplane:managed": "true" } } }
  ]
}
JSON
)"
TRUST='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam get-role --role-name "$ROLE" >/dev/null 2>&1 || \
  aws iam create-role --role-name "$ROLE" --assume-role-policy-document "$TRUST" \
    --description "Backplane Enterprise control plane: launch and run Cloud Hub VMs" >/dev/null
aws iam put-role-policy --role-name "$ROLE" --policy-name cloud-hub-vms --policy-document "$POLICY"
aws iam get-instance-profile --instance-profile-name "$ROLE" >/dev/null 2>&1 || {
  aws iam create-instance-profile --instance-profile-name "$ROLE" >/dev/null
  aws iam add-role-to-instance-profile --instance-profile-name "$ROLE" --role-name "$ROLE"
  sleep 12   # a new profile takes a moment to be usable
}
ASSOC="$(aws ec2 describe-iam-instance-profile-associations --filters "Name=instance-id,Values=$CP_INSTANCE" \
  --query 'IamInstanceProfileAssociations[?State==`associated`]|[0].IamInstanceProfile.Arn' --output text)"
if [[ "$ASSOC" == None ]]; then
  aws ec2 associate-iam-instance-profile --instance-id "$CP_INSTANCE" --iam-instance-profile "Name=$ROLE" >/dev/null
elif [[ "$ASSOC" != *"/$ROLE" ]]; then
  echo "instance $CP_INSTANCE already has another profile ($ASSOC); add the cloud-hub-vms policy to its role instead" >&2
  exit 1
fi
aws ec2 modify-instance-metadata-options --instance-id "$CP_INSTANCE" \
  --http-tokens required --http-put-response-hop-limit 2 --http-endpoint enabled >/dev/null

cat <<OUT
BP_VM_PROVISIONER=ec2
BP_VM_AWS_REGION=$REGION
BP_VM_SUBNET_ID=$SUBNET
BP_VM_SECURITY_GROUP_ID=$SG
BP_VM_ASSIGN_PUBLIC_IP=1
# BP_VM_AMI_ID=<the image built with infra/boat/packer>
OUT
