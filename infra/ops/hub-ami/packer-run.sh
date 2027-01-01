#!/bin/bash
set -euo pipefail
exec > >(tee -a /var/log/bpe-packer.log) 2>&1
export HOME=/root PATH=/root/.cargo/bin:/snap/bin:/usr/local/bin:$PATH AWS_REGION=us-east-2 AWS_DEFAULT_REGION=us-east-2
B=${BPE_BUCKET:?}
PV=1.11.2
if ! command -v packer >/dev/null; then
  cd /tmp && curl -fsSLO https://releases.hashicorp.com/packer/$PV/packer_${PV}_linux_amd64.zip && curl -fsSLO https://releases.hashicorp.com/packer/$PV/packer_${PV}_SHA256SUMS
  grep " packer_${PV}_linux_amd64.zip\$" packer_${PV}_SHA256SUMS | sha256sum -c - && unzip -o -q packer_${PV}_linux_amd64.zip -d /usr/local/bin
fi
packer version
KV=${KICAD_VERSION:?}; BV=${BP_COMMIT:?}; BV=${BV:0:10}
A=/build/artifacts; rm -rf $A /build/infra; mkdir -p $A/backplane-kicad/$KV /build/infra
aws s3 cp $B/artifacts/ $A/ --recursive --only-show-errors
aws s3 cp $B/kicad/backplane-kicad-linux-x86_64-$KV.tar.zst $A/backplane-kicad/$KV/ --only-show-errors
aws s3 cp $B/src/boat-infra.tgz /build/ --only-show-errors && tar -xzf /build/boat-infra.tgz -C /build/infra
rm -f $A/SHA256SUMS
s() { sha256sum "$1" | cut -d' ' -f1; }
HUB=$A/backplane-hub/$BV/backplane-hub-$BV-linux-x86_64
CLI=$A/backplane/$BV/backplane-$BV-linux-x86_64
REL=$(ls $A/bp-ent-relay/*/bp-ent-relay-*-linux-x86_64); RV=$(basename $(dirname $REL))
KI=$A/backplane-kicad/$KV/backplane-kicad-linux-x86_64-$KV.tar.zst
chmod 0755 $HUB $CLI $REL
cd /build/infra/infra/boat/packer && packer init . && time packer build -color=false \
  -var backplane_hub_version=$BV -var backplane_hub_sha256_x86_64=$(s $HUB) \
  -var backplane_cli_version=$BV -var backplane_cli_sha256_x86_64=$(s $CLI) \
  -var bp_ent_relay_version=$RV -var bp_ent_relay_sha256_x86_64=$(s $REL) \
  -var backplane_kicad_sha256_x86_64=$(s $KI) \
  -var backplane_kicad_version=$KV -var "backplane_kicad_source=${KICAD_SOURCE:-}" \
  -var backplane_source_commit=$BP_COMMIT -var enterprise_source_commit=${ENT_COMMIT:?} \
  -var local_artifact_dir=$A .
echo PACKER-DONE
