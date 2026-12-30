#!/usr/bin/env bash
set -euo pipefail

if [ $# != 3 ]; then
  echo "usage: packaging/pgo/build.sh <rust image> <source tree> <binary to write>" >&2
  exit 2
fi
rust_image=$1
tree=$(cd "$2" && pwd)
out=$3
here=$(cd "$(dirname "$0")" && pwd)
training_image=ghcr.io/shinagawa-web/twinx/perf@sha256:8088fbaa80e95cf0c7fe01967279ded68343b8093ee78ff0cc5d81ecc996d913
target=$(uname -m)-unknown-linux-gnu
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/pgo.XXXXXX")
mkdir -p "$work/cargo" "$work/target-generate" "$work/target-use" "$work/raw" "$work/profile"

fail() {
  echo "pgo: $*" >&2
  exit 1
}

confined=(docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges)

in_rust() {
  "${confined[@]}" -e HOME=/tmp -e CARGO_HOME=/cargo --tmpfs /tmp:rw,exec \
    -v "$work/cargo:/cargo" -v "$work/profile:/profile" -v "$tree:$tree" -w "$tree" "$@"
}

echo "pgo: building with -Cprofile-generate"
in_rust -v "$work/target-generate:/target" -e CARGO_TARGET_DIR=/target \
  -e "RUSTFLAGS=-Cprofile-generate=/raw -Ctarget-feature=+lse" -e LLVM_PROFILE_FILE=/tmp/build-%m_%p.profraw \
  "$rust_image" cargo build --release --locked --target "$target" ||
  fail "the build with -Cprofile-generate failed"

echo "pgo: training"
"${confined[@]}" --network none --ulimit nofile=65536:65536 --tmpfs /work:rw,exec,size=1g \
  -e LLVM_PROFILE_FILE=/raw/twinx-%m_%p.profraw \
  -v "$work/target-generate/$target/release/twinx:/twinx:ro" -v "$here:/pgo:ro" -v "$work/raw:/raw" \
  "$training_image" python3 /pgo/train.py /twinx ||
  fail "the training failed"
[ -n "$(find "$work/raw" -name '*.profraw' -size +0 -print -quit)" ] || fail "twinx wrote no profile"

echo "pgo: merging the profile"
in_rust -v "$work/raw:/raw:ro" "$rust_image" sh -euc '
  rustup component add llvm-tools
  tool=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/llvm-profdata)
  "$tool" merge -o /profile/merged.profdata /raw/*.profraw
  "$tool" show --topn=15 /profile/merged.profdata
  "$tool" show --all-functions --counts /profile/merged.profdata > /profile/functions.txt
' || fail "the profile could not be merged"
python3 "$here/check_profile.py" "$work/profile/functions.txt" || fail "the profile does not cover the worker"

echo "pgo: building with -Cprofile-use"
log=$work/use.log
in_rust -v "$work/target-use:/target" -e CARGO_TARGET_DIR=/target \
  -e "RUSTFLAGS=-Cprofile-use=/profile/merged.profdata -Ctarget-feature=+lse" \
  "$rust_image" cargo build --release --locked --target "$target" -vv > "$log" 2>&1 ||
  { tail -n 200 "$log" >&2; fail "the build with -Cprofile-use failed"; }
grep -q -- '-Cprofile-use=/profile/merged.profdata' "$log" || fail "the build did not use the profile"
if grep -iE '^(warning|error).*(hash mismatch|control flow change|profile data|profdata)' "$log" > "$work/warnings.txt"; then
  head -n 50 "$work/warnings.txt" >&2
  fail "the build with -Cprofile-use gave $(wc -l < "$work/warnings.txt") warnings about the profile"
fi
tail -n 1 "$log"

mkdir -p "$(dirname "$out")"
cp "$work/target-use/$target/release/twinx" "$out"
if grep -q __llvm_profile_runtime "$out"; then fail "the binary is still instrumented"; fi
echo "pgo: wrote $out, $(stat -c %s "$out") bytes"
