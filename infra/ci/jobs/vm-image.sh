#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
fetch_tool https://releases.hashicorp.com/packer/1.11.2/packer_1.11.2_linux_amd64.zip \
  ced13efc257d0255932d14b8ae8f38863265133739a007c430cae106afcfc45a packer
# Pinned like packer itself: `packer init` asks GitHub's API, which refuses busy days (403 rate limit).
fetch_tool https://releases.hashicorp.com/packer-plugin-amazon/1.8.4/packer-plugin-amazon_1.8.4_linux_amd64.zip \
  8c86e53023a436d7b3e1ee41f48e0ac7a563200ebc01d3c1dfae82500d1e4332 packer-plugin-amazon_v1.8.4_x5.0_linux_amd64
packer plugins install --path "$HOME/.local/bin/packer-plugin-amazon_v1.8.4_x5.0_linux_amd64" github.com/hashicorp/amazon
step packer validate
template=infra/boat/packer/boat-vm.pkr.hcl
packer validate "$template"
