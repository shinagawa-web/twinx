#!/usr/bin/env bash
set -euo pipefail

if [ $# != 3 ]; then
  echo "usage: packaging/pgo/build.sh <rust image> <source tree> <binary to write>" >&2
  exit 2
fi
rust_image=$1
tree=$(cd "$2" && pwd)
out=$3
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/build.XXXXXX")
mkdir -p "$work/cargo" "$work/target"

docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target --tmpfs /tmp:rw,exec \
  -v "$work/cargo:/cargo" -v "$work/target:/target" -v "$tree:$tree" -w "$tree" \
  "$rust_image" cargo build --release --locked

mkdir -p "$(dirname "$out")"
cp "$work/target/release/twinx" "$out"
echo "build: wrote $out, $(stat -c %s "$out") bytes"
