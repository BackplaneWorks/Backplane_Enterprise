#!/bin/bash
# Cloud Hub AMI builder step 1: toolchain and clean sources (run on the builder by infra/ops/build-hub-ami.sh).
set -euo pipefail
exec > >(tee -a /var/log/bpe-build.log) 2>&1
B=${BPE_BUCKET:?}
export DEBIAN_FRONTEND=noninteractive HOME=/root
if ! command -v cargo >/dev/null && [ ! -x /root/.cargo/bin/cargo ]; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends build-essential pkg-config libssl-dev clang mold cmake ninja-build zstd git curl unzip python3 protobuf-compiler \
    libxkbcommon-x11-dev libxcb1-dev libx11-xcb-dev libfontconfig-dev libfreetype-dev libasound2-dev libwayland-dev libvulkan-dev >/dev/null
  snap install aws-cli --classic >/dev/null 2>&1 || true
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null
fi
export PATH=/root/.cargo/bin:/snap/bin:$PATH
rustc --version
mkdir -p /build && cd /build
aws s3 cp $B/src/backplane-src.tar.zst . --only-show-errors
aws s3 cp $B/src/enterprise-src.tar.zst . --only-show-errors
rm -rf bp ent && mkdir bp ent
zstd -dc backplane-src.tar.zst | tar -x -C bp
zstd -dc enterprise-src.tar.zst | tar -x -C ent
