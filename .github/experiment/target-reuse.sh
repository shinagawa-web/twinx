#!/usr/bin/env bash
# Experiment for #648 (not to be merged): time the judge's twinx build and unit tests'
# build cold, and with main's target directory in place, as harness/judge.sh builds them.
# Usage: target-reuse.sh <cold|reuse|reuse-incr|reuse-incr-samepath> <src|docs> <base sha>
set -euo pipefail
variant=$1 change=$2 base=$3
IMAGE=$(python3 -c "import sys; sys.path.insert(0, 'harness'); import run_tests; print(run_tests.RUST_IMAGE)")
FLAGS=$(sed -n 's/^RUSTFLAGS_COVERAGE="\(.*\)"$/\1/p' harness/judge.sh)
J="$RUNNER_TEMP/x"
incr=false
[[ $variant != *incr* ]] || incr=true
mkdir -p "$J/cargo"
docker pull -q "$IMAGE"

cargo_in() {
  local tree=$1 network=$2
  shift 2
  docker run --rm --user "$(id -u):$(id -g)" --network "$([ "$network" = net ] && echo bridge || echo none)" \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_PROFILE_RELEASE_LTO=false \
    -e CARGO_PROFILE_RELEASE_INCREMENTAL=$incr -e RUSTFLAGS="$FLAGS" --tmpfs /tmp:rw,exec \
    -v "$J/cargo:/cargo" -v "$tree:$tree" -w "$tree" "$IMAGE" cargo "$@"
}
timed() {
  local label=$1 log="$J/$1.log" s=$SECONDS
  shift
  "$@" 2>&1 | tee "$log"
  local t=$((SECONDS - s)) compiled
  compiled=$(grep -c '^ *Compiling' "$log" || true)
  echo "| $variant/$change | $label | ${t}s | $compiled |" >> "$GITHUB_STEP_SUMMARY"
  echo "TIME $variant/$change $label ${t}s compiled=$compiled"
}
build_all() {
  local tree=$1 label=$2
  timed "$label-fetch" cargo_in "$tree" net fetch
  timed "$label-build" cargo_in "$tree" none build --release --offline
  timed "$label-test-no-run" cargo_in "$tree" none test --release --offline --no-run
}
with_deps() {
  if [ -d "$RUNNER_TEMP/deps/target" ]; then
    mv -T "$RUNNER_TEMP/deps/target" "$1/target"
    mv -T "$RUNNER_TEMP/deps/cargo/registry" "$J/cargo/registry"
  else
    echo "no deps cache"
  fi
}

# main's tree, every file at one fixed time, as git would give if the times came from
# the commit; the pull request's tree is a copy with one change, whose file is newer.
mkdir -p "$J/main"
git archive "$base" | tar -x -C "$J/main"
find "$J/main" -exec touch -h -d @946684800 {} +
cp -a "$J/main" "$J/pr-src"
# The pull request's change, made after main's build, so its file is newer than main's
# artifacts, as it is when main's target comes from the cache.
apply_change() {
  case $change in
    src) sed -i '1i #[allow(dead_code)] const EXPERIMENT_648: u32 = 1;' "$J/pr-src/src/geo.rs" ;;
    docs) echo "experiment #648" >> "$J/pr-src/README.md" ;;
  esac
}
echo "| variant/change | step | time | crates compiled |" >> "$GITHUB_STEP_SUMMARY"
echo "|---|---|---|---|" >> "$GITHUB_STEP_SUMMARY"

if [ "$variant" = cold ]; then
  tree="$J/pr"
  apply_change
  mv "$J/pr-src" "$tree"
  with_deps "$tree"
  build_all "$tree" pr
else
  with_deps "$J/main"
  build_all "$J/main" main
  du -sh "$J/main/target" "$J/main/target/release"/* 2>/dev/null | tee -a "$J/sizes" || true
  find "$J/main/target" -type d -name 'incremental' -exec du -sh {} + | tee -a "$J/sizes" || true
  echo "sizes: $(tr '\n' ' ' < "$J/sizes")" >> "$GITHUB_STEP_SUMMARY"
  apply_change
  if [[ $variant == *-samepath ]]; then
    tree="$J/main"
    mv "$J/main/target" "$J/target"
    rm -rf "$J/main"
    mv "$J/pr-src" "$J/main"
    mv "$J/target" "$J/main/target"
  else
    tree="$J/pr"
    mv "$J/pr-src" "$tree"
    mv "$J/main/target" "$tree/target"
  fi
  build_all "$tree" pr
fi
timed pr-test-run cargo_in "$tree" none test --release --offline -q 2>/dev/null || true
