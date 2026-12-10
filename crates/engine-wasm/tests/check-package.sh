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
(node smoke.mjs && node answers.mjs answers.jsonl && node browser.mjs) && ok=1 || ok=0
set +e
root=$tests/../../..
cp "$tests/probe.mjs" "$app/"
variant() {
  (cd "$root" && cargo build -q -p twinx-engine-wasm --target wasm32-unknown-unknown --release && "$RUNNER_TEMP/wasm-bindgen/wasm-bindgen" --target web --out-dir "$app/v-$1" target/wasm32-unknown-unknown/release/twinx_engine_wasm.wasm) || { echo "TRIAL $1 does not build"; return; }
  f="$app/v-$1/twinx_engine_wasm_bg.wasm"
  echo "TRIAL $1 raw $(wc -c < "$f") gzip $(gzip -9 -c "$f" | wc -c)"
  cp "$f" "$app/v-$1/twinx_engine_wasm.js" "$app/node_modules/@shinagawa-web/twinx-engine/"
  node answers.mjs answers.jsonl 2>&1 | cut -c1-300 | grep -E "answers:|differently|fail" | sed "s/^/TRIAL $1 /" | head -8
}
variant noperf
CARGO_PROFILE_RELEASE_OPT_LEVEL=s variant noperf-s
CARGO_PROFILE_RELEASE_OPT_LEVEL=z variant noperf-z
sed -i 's/MAX_NESTED: usize = 32/MAX_NESTED: usize = 1000000/; s/MAX_TEXT: usize = 4 << 20/MAX_TEXT: usize = 64 << 20/' "$root/crates/engine-wasm/src/lib.rs"
variant probe > /dev/null
timeout 150 node probe.mjs "$app/v-probe"
sed -i 's/MAX_NESTED: usize = 1000000/MAX_NESTED: usize = 32/; s/MAX_TEXT: usize = 64 << 20/MAX_TEXT: usize = 4 << 20/' "$root/crates/engine-wasm/src/lib.rs"
sed -i 's/features = \["std"/features = ["perf", "std"/' "$root/crates/engine/Cargo.toml"
variant perf
sed -i 's/^regex = .*/regex = { package = "regex-lite", version = "0.1" }/' "$root/crates/engine/Cargo.toml"
sed -i 's/regex::bytes::Regex/regex::Regex/g; s/is_match(u.as_bytes())/is_match(u)/; s/is_match(uri.as_bytes())/is_match(\&uri)/' $(find "$root/crates/engine/src" -name '*.rs')
variant lite
[ "$ok" = 1 ]
