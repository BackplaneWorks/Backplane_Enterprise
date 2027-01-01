#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
use_rust
use_node
fetch_tool https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-0.5.10/cargo-cyclonedx-x86_64-unknown-linux-musl.tar.xz \
  528be9dd99ae522c3ee14fb881fd0cbf51767e8f12b74248f437e6a66b1a3c1b cargo-cyclonedx
step rust sbom
cargo cyclonedx --format json --all
step web sbom
(cd web && npm ci --ignore-scripts && npx --yes @cyclonedx/cyclonedx-npm --output-file ../web.cdx.json)
step collect
find . -name '*.cdx.json' -not -path '*/node_modules/*' -exec cp --parents {} "$CI_OUT" \;
test -s "$CI_OUT/web.cdx.json"
test "$(find "$CI_OUT/crates" -name '*.cdx.json' | wc -l)" -gt 0
