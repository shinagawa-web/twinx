#!/usr/bin/env bash
set -euo pipefail
archive=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tar -tzf "$archive" | grep -x package/README.md >/dev/null || { echo "check-package: README.md is not in $archive" >&2; exit 1; }
app=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/twinx-engine-app-XXXXXX")
echo '{ "private": true }' > "$app/package.json"
cp "$tests/smoke.mjs" "$tests/answers.mjs" "$tests/browser.mjs" "$tests/../../engine/tests/numbers.tsv" "$app/"
(cd "$tests/../../.." && cargo run -q -p twinx-engine-wasm --example answers --locked -- harness/nginx-tests/extra/*.t) > "$app/answers.jsonl"
cd "$app"
npm install --offline --ignore-scripts --no-audit --no-fund "$archive"
awk '/^#/ { node = $0 == "### In Node" } /^```$/ { code = 0 } code; node && /^```js$/ { code = 1 }' node_modules/@shinagawa-web/twinx-engine/README.md > readme.mjs
printed=$(node readme.mjs)
grep -qxF "It prints \`$printed\`." node_modules/@shinagawa-web/twinx-engine/README.md || { echo "check-package: the README's Node example printed: $printed" >&2; exit 1; }
echo "readme: $printed"
node smoke.mjs
node answers.mjs answers.jsonl
node browser.mjs
