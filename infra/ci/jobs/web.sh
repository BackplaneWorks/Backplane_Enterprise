#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
step setup
use_node
cd web
npm ci --ignore-scripts
step npm audit
npm audit --omit=dev --audit-level=high
step typecheck
npm run typecheck
step unit and contract tests
npm test
step production build
npm run build
# Every route x role x theme x width in headless Chrome: fails on a console
# error or a page that scrolls sideways. No backend: the sandbox build.
step visual sweep
rc=0
CHROME_BIN=/usr/bin/google-chrome node visual/shoot.mjs || rc=$?
if [ -d visual/out ]; then cp -r visual/out "$CI_OUT/screenshots"; fi
exit $rc
