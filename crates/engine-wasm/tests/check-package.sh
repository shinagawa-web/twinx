#!/usr/bin/env bash
set -euo pipefail
archive=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
app=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/twinx-engine-app-XXXXXX")
echo '{ "private": true }' > "$app/package.json"
cp "$tests/smoke.mjs" "$tests/answers.mjs" "$tests/browser.mjs" "$tests/../../engine/tests/numbers.tsv" "$app/"
(cd "$tests/../../.." && cargo run -q -p twinx-engine-wasm --example answers --locked -- harness/nginx-tests/extra/*.t) > "$app/answers.jsonl"
cd "$app"
npm install --offline --ignore-scripts --no-audit --no-fund "$archive"
node smoke.mjs
node answers.mjs answers.jsonl
node browser.mjs
