#!/usr/bin/env bash
# The Actions cache keys of the judge's two caches, from the checkout in the current
# directory and the harness this script is in, as lines for $GITHUB_OUTPUT. judge.yml
# restores under them and judge-caches.yml saves under them, so both name them here.
# The reference key names main's results only, also in judge.yml with the pull request's
# extra/*.t in $NGINX_TESTS_EXTRA: judge.sh pr measures nginx on those files again and lays
# their results over main's (#1097). With the files in the key, as from #1052, every pull
# request with an extra file missed the cache and measured nginx on every file.
#
#   deps=       main's compiled dependencies: Cargo.lock, Cargo.toml, the toolchain, the
#               rust image and judge.sh's TWINX_PROFILE line
#   reference=  nginx 1.30.6's results: the tag of main's image the tests run in (the
#               hash of harness/nginx-tests, as nginx-tests-image.yml names it), the
#               files that run (stages.toml, stage.txt) and run_tests.py
set -euo pipefail
HARNESS=$(cd "$(dirname "$0")" && pwd)

deps=$({ cat Cargo.lock Cargo.toml rust-toolchain.toml \
  && PYTHONPATH="$HARNESS" python3 -c 'import run_tests; print(run_tests.RUST_IMAGE)' \
  && grep '^TWINX_PROFILE=' "$HARNESS/judge.sh"; } | sha256sum | cut -d ' ' -f 1)
image=$(PYTHONPATH="$HARNESS" python3 -c 'import run_tests; print(run_tests.base_image("nginx").split(":")[1])')
files=$(cat "$HARNESS/stages.toml" status/stage.txt "$HARNESS/run_tests.py" | sha256sum | cut -c 1-12)

echo "deps=deps-$deps"
echo "reference=nginx-reference-$image-$files"
