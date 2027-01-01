#!/usr/bin/env bash
# Install or update the check runner on this machine, as the current user.
# It runs a copy, so a merge to main never changes what runs here by itself.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
install -D -m 0755 "$here/ci.py" "$HOME/.local/share/bpe-ci/ci.py"
install -D -m 0644 "$here/bpe-ci.service" "$HOME/.config/systemd/user/bpe-ci.service"
systemctl --user daemon-reload
systemctl --user enable bpe-ci.service
systemctl --user restart bpe-ci.service
systemctl --user --no-pager status bpe-ci.service | head -5
