#!/usr/bin/env bash
# Exit on the first unhealthy sample so a process watcher can alert the operator.
# Only status is safe here. Connecting can wake a deliberately stopped VM.
set -eu
: "${BACKPLANE_HOME:?set the signed-in desktop home}"
: "${1:?provide expected remote hub names as arguments}"
while true; do
    if ! report=$(timeout 20s bp-ent-relay status 2>/dev/null); then
        echo 'Cannot verify remote hubs' >&2
        exit 2
    fi
    for name in "$@"; do
        if [[ $(grep -Fxc -- "Remote hub $name: running, online" <<<"$report" || true) != 1 ]]; then
            echo "Remote hub unavailable or ambiguous: $name" >&2
            exit 1
        fi
    done
    sleep 60
done
