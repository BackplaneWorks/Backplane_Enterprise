# Shared by the job scripts. Each job runs from the root of the source tree, in a
# fresh Linux machine that holds no credentials, and puts files to keep in $CI_OUT.
set -euo pipefail
export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export CARGO_TERM_COLOR=never CI=1
CI_OUT="${CI_OUT:-$HOME/ci-out}"
mkdir -p "$CI_OUT" "$HOME/.local/bin"

# Names the step that is running, so a failure can say which one it was.
step() { echo "::step $*"; }

# fetch_tool <url> <sha256> <file in the archive>: a pinned binary onto PATH.
fetch_tool() {
  local dir file
  dir=$(mktemp -d)
  curl -fsSL --retry 3 "$1" -o "$dir/archive"
  echo "$2  $dir/archive" | sha256sum --check --quiet -
  case "$1" in
    *.zip) unzip -q "$dir/archive" -d "$dir/x" ;;
    *) mkdir "$dir/x" && tar -xf "$dir/archive" -C "$dir/x" ;;
  esac
  file=$(find "$dir/x" -type f -name "$3" | head -1)
  install -m 0755 "$file" "$HOME/.local/bin/$3"
  rm -rf "$dir"
}

use_rust() { rustup toolchain install stable --profile minimal "$@" && rustup default stable && rustc --version; }

use_node() {
  export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  set +eu; . "$NVM_DIR/nvm.sh"; nvm install 22 >/dev/null && nvm use 22 >/dev/null; local rc=$?; set -eu
  [ $rc -eq 0 ] && node --version | grep '^v22\.'
}

# PostgreSQL 16 for the tests, and the settings that point them at it.
use_postgres() {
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
}
