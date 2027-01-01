#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
# The release script sends the builder a list of paths, not the whole tree. Build
# from that same list, so a file the code needs cannot be missing only on release day.
mapfile -t lists < <(grep -oE 'git archive --format=tar\.gz "\$sha" [^|]+' infra/ops/fast-deploy.sh | sed 's/.*"\$sha" //')
[ "${#lists[@]}" -eq 2 ] # the test step and the build step
for list in "${lists[@]}"; do [[ $list =~ ^[A-Za-z0-9_./\ -]+$ ]]; done
send() { # <list> <dir>
  mkdir "$2"
  # shellcheck disable=SC2086
  tar -c $1 | tar -x -C "$2"
}
send "${lists[0]}" "$HOME/test-context"
send "${lists[1]}" "$HOME/build-context"
use_rust
step release test files
(cd "$HOME/test-context" && cargo check --locked -p bp-ent-relay -p bp-ent-workspace --lib --tests)
step release image
cd "$HOME/build-context"
# The same build settings as the release script.
sed -i 's@^RUN cargo build@RUN CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_OPT_LEVEL=2 cargo build@' infra/docker/Dockerfile.backend
grep -q CARGO_PROFILE_RELEASE_LTO infra/docker/Dockerfile.backend
docker build -q -f infra/docker/Dockerfile.backend --build-arg CARGO_BUILD_JOBS="$(nproc)" -t release-check .
step image starts
help=$(docker run --rm --network none release-check --help)
grep -q 'bp-ent-api' <<<"$help"
docker run --rm --network none --entrypoint test release-check -s /app/web/index.html
