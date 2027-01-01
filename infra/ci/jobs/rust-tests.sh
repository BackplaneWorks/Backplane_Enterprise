#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
use_rust -c clippy
docker run -d --name ci-postgres -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=bp_sectest \
  public.ecr.aws/docker/library/postgres:16 >/dev/null
for _ in $(seq 60); do
  docker exec ci-postgres pg_isready -h 127.0.0.1 -U postgres -d bp_sectest && break
  sleep 1
done
docker exec ci-postgres pg_isready -h 127.0.0.1 -U postgres -d bp_sectest
# Superuser URL: the tests create their own NOBYPASSRLS app role from it.
export BP_TEST_ADMIN_DATABASE_URL=postgres://postgres:postgres@localhost:5432/bp_sectest
export BP_TEST_REQUIRE_DB=1 # a missing database fails the job instead of skipping
step clippy
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
step workspace tests
cargo test --workspace --all-features --locked
step security regression suite
cargo test -p bp-ent-sectest --locked -- --include-ignored
