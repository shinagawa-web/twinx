#!/usr/bin/env bash
set -euo pipefail
HARNESS=$(cd "$(dirname "$0")" && pwd)

deps=$({ cat Cargo.lock Cargo.toml rust-toolchain.toml \
  && PYTHONPATH="$HARNESS" python3 -c 'import run_tests; print(run_tests.RUST_IMAGE)' \
  && grep '^TWINX_' "$HARNESS/judge.sh"; } | sha256sum | cut -d ' ' -f 1)

echo "build=judge-build-$deps-"
echo "unit=judge-unit-$deps-"
