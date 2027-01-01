#!/usr/bin/env bash
# A temporary x86 build host. No instance profile, no access keys, SSH restricted to operator address.
set -euo pipefail
umask 077
# shellcheck source=infra/ops/operator-env.sh
source "$(dirname "${BASH_SOURCE[0]}")/operator-env.sh"
for v in BPE_BUILDER_VPC BPE_BUILDER_SUBNET BPE_BUILDER_AMI BPE_BUILDER_AMI_OWNER BPE_BUILDER_KEY_NAME; do : "${!v:?operator setting $v is missing}"; done
cloud() { aws --region "$BPE_AWS_REGION" "$@"; }
ec() { cloud ec2 "$@" --output text; }
[[ $(cloud sts get-caller-identity --query Account --output text) == "$BPE_AWS_ACCOUNT" ]]
prod=$BPE_PROD_INSTANCE
[[ $(ec describe-instances --instance-ids "$prod" --query 'Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress,State.Name,Tags[?Key==`Name`].Value|[0],MetadataOptions.HttpTokens]') == "$BPE_PROD_IP"$'\t'"$BPE_PROD_PRIVATE_IP"$'\trunning\t'"$BPE_PROD_NAME"$'\trequired' ]]
base=$BPE_BUILD_DIR
[[ ! -L $base && $(stat -c %u:%a "$base") == "$UID:700" ]]
state=$base/enterprise-builder
key=$BPE_PROD_SSH_KEY
case ${1:-} in
 start)
   mkdir -m700 "$state"
   cd "$state"
   [[ $(ec describe-images --image-ids "$BPE_BUILDER_AMI" --query 'Images[0].OwnerId') == "$BPE_BUILDER_AMI_OWNER" ]]
   name=bpe-build-$(date +%s)
   echo "$name" > name
   sg=$(ec create-security-group --group-name "$name" --description 'Temporary Enterprise build from operator IP' --vpc-id "$BPE_BUILDER_VPC" --query GroupId)
   echo "$sg" > sg
   operator=$(ssh -i "$key" -o BatchMode=yes -o StrictHostKeyChecking=yes "ubuntu@$BPE_PROD_IP" 'echo "${SSH_CONNECTION%% *}"')
   [[ $operator =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
   ec authorize-security-group-ingress --group-id "$sg" --protocol tcp --port 22 --cidr "$operator/32" >/dev/null
   id=$(ec run-instances --image-id "$BPE_BUILDER_AMI" --instance-type c7i.4xlarge --key-name "$BPE_BUILDER_KEY_NAME" \
     --subnet-id "$BPE_BUILDER_SUBNET" --security-group-ids "$sg" --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1 \
     --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":60,"VolumeType":"gp3","Encrypted":true,"DeleteOnTermination":true}}]' \
     --instance-initiated-shutdown-behavior terminate --client-token "$name" \
     --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$name}]" --user-data '#!/bin/bash
set -e
shutdown -P +120
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y docker.io docker-buildx
systemctl enable --now docker' --query 'Instances[0].InstanceId')
   echo "$id" | tee id
   ;;
 connect)
   cd "$state"
   id=$(cat id)
   ip=$(ec describe-instances --instance-ids "$id" --query 'Reservations[0].Instances[0].PublicIpAddress')
   [[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
   # Trust only the ED25519 public host key emitted by Ubuntu cloud-init.
   hostkey=$(ec get-console-output --latest --instance-id "$id" --query Output | awk '{for(i=1;i<NF;i++) if ($i=="ssh-ed25519" && $(i+1) ~ /^AAAAC3NzaC1lZDI1NTE5AAAAI/) print $(i+1)}' | sort -u)
   [[ $hostkey =~ ^AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]+$ ]] || { echo 'Host key unavailable' >&2; exit 1; }
   printf '%s ssh-ed25519 %s\n' "$ip" "$hostkey" > known_hosts
   cat > config <<CONFIG
Host build
    HostName $ip
    User ubuntu
    IdentityFile "$key"
    IdentitiesOnly yes
    UserKnownHostsFile "$state/known_hosts"
    StrictHostKeyChecking yes
    BatchMode yes
CONFIG
   ssh -F config build 'sudo docker buildx version'
   ;;
 stop)
   cd "$state"
   sg=$(cat sg)
   name=$(cat name)
   [[ $name =~ ^bpe-build-[0-9]+$ && $(ec describe-security-groups --group-ids "$sg" --query 'SecurityGroups[0].GroupName') == "$name" ]]
   if [[ -s id ]]; then
     id=$(cat id)
     [[ $(ec describe-instances --instance-ids "$id" --query 'Reservations[0].Instances[0].Tags[?Key==`Name`].Value|[0]') == "$name" ]]
     ec terminate-instances --instance-ids "$id"
     ec wait instance-terminated --instance-ids "$id"
   fi
   ec delete-security-group --group-id "$sg"
   mv "$state" "$base/$name.retired"
   ;;
 *) echo 'Use start, connect or stop' >&2; exit 2 ;;
esac
