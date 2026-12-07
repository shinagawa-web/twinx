#!/usr/bin/env bash
set -euo pipefail
HARNESS=$(cd "$(dirname "$0")" && pwd)

deps=$({ cat Cargo.lock Cargo.toml rust-toolchain.toml \
  && PYTHONPATH="$HARNESS" python3 -c 'import run_tests; print(run_tests.RUST_IMAGE)' \
  && grep '^TWINX_' "$HARNESS/judge.sh"; } | sha256sum | cut -d ' ' -f 1)
image=$(PYTHONPATH="$HARNESS" python3 -c 'import run_tests; print(run_tests.base_image("nginx").split(":")[1])')
files=$(cat "$HARNESS/stages.toml" status/stage.txt "$HARNESS/run_tests.py" | sha256sum | cut -c 1-12)

echo "build=judge-build-$deps-"
echo "unit=judge-unit-$deps-"
echo "reference=nginx-reference-$image-$files"
