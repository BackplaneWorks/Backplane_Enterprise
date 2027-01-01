#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
use_rust
use_postgres
step workspace tests
cargo test --workspace --all-features --locked
