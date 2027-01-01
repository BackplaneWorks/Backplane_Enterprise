#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
fetch_tool https://releases.hashicorp.com/packer/1.11.2/packer_1.11.2_linux_amd64.zip \
  ced13efc257d0255932d14b8ae8f38863265133739a007c430cae106afcfc45a packer
step packer validate
template=infra/boat/packer/boat-vm.pkr.hcl
packer init "$template"
packer validate "$template"
