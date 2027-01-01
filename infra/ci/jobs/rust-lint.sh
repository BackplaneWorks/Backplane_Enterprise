#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
use_rust -c clippy
step clippy
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
