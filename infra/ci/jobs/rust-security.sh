#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
use_rust
use_postgres
step security regression suite
cargo test -p bp-ent-sectest --locked -- --include-ignored
