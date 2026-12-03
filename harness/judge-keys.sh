#!/usr/bin/env bash
# The Actions cache keys of the judge's two caches, from the checkout in the current
# directory, as lines for $GITHUB_OUTPUT. judge.yml restores under them and
# judge-caches.yml saves under them, so both name them here.
#
#   deps=       main's compiled dependencies: Cargo.lock, Cargo.toml, the toolchain, the
#               rust image and judge.sh's TWINX_PROFILE line
#   reference=  nginx 1.30.6's results: the tag of the image the tests run in (the hash
#               of harness/nginx-tests, as nginx-tests-image.yml names it), the files that
#               run (stages.toml, stage.txt) and run_tests.py
set -euo pipefail

deps=$({ cat Cargo.lock Cargo.toml rust-toolchain.toml \
  && PYTHONPATH=harness python3 -c 'import run_tests; print(run_tests.RUST_IMAGE)' \
  && grep '^TWINX_PROFILE=' harness/judge.sh; } | sha256sum | cut -d ' ' -f 1)
image=$(PYTHONPATH=harness python3 -c 'import run_tests; print(run_tests.image("nginx").split(":")[1])')
files=$(cat harness/stages.toml status/stage.txt harness/run_tests.py | sha256sum | cut -c 1-12)

echo "deps=deps-$deps"
echo "reference=nginx-reference-$image-$files"
