#!/usr/bin/env bash
set -euo pipefail
HARNESS=$(cd "$(dirname "$0")" && pwd)

deps=$({ cat Cargo.lock Cargo.toml rust-toolchain.toml \
  && PYTHONPATH="$HARNESS" python3 -c 'import run_tests; print(run_tests.RUST_IMAGE)' \
  && grep '^TWINX_' "$HARNESS/ci.sh" | grep -v '^TWINX_UNIT_THREADS='; } | sha256sum | cut -d ' ' -f 1)

echo "build=ci-build-$deps-"
echo "unit=ci-unit-$deps-"
