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
