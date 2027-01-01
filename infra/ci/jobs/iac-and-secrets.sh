#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
fetch_tool https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks
fetch_tool https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 trivy
step check runner tests
python3 infra/ci/test_ci.py
step secret scan
gitleaks dir . --config .gitleaks.toml --redact --no-banner --verbose
step infrastructure misconfiguration scan
trivy config --severity HIGH,CRITICAL --exit-code 1 infra
