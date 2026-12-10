#!/usr/bin/env bash
set -euo pipefail
archive=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
app=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/twinx-engine-app-XXXXXX")
echo '{ "private": true }' > "$app/package.json"
cp "$tests/smoke.mjs" "$tests/browser.mjs" "$app/"
cd "$app"
npm install --offline --ignore-scripts --no-audit --no-fund "$archive"
node smoke.mjs
node browser.mjs
