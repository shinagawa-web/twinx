#!/usr/bin/env bash
# Judge a pull request into main. Run by .github/workflows/judge.yml from a copy
# of main's harness, in a checkout of main ($TWINX_REPO), in phases:
#
#   judge.sh baseline   run nginx-tests against nginx (the reference) and
#                       against twinx built from main as it is; run by
#                       baseline.yml, which saves the results for judge.yml
#   judge.sh pr         merge the pull request without committing, build and test
#                       it, run nginx-tests against it and measure coverage
#   judge.sh verdict    compare the pull request's results with main's
#                       (reference.json, baseline.json, unit-main.json in
#                       $JUDGE_DIR/out) and write the verdict
#
# Everything that comes from the pull request (cargo build with its build
# scripts, cargo test, twinx) runs in a container that sees only a copy of the
# merged tree and a cargo directory, or, for twinx, its binary and the tests.
# The checkout with its .git, this harness and the results stay on the host,
# out of the containers' reach.
#
# Environment: TWINX_REPO, JUDGE_DIR (scratch space, outputs in $JUDGE_DIR/out),
# and for the pr phase BRANCH, PR_NUMBER, PR_HEAD and BASE (main's commit).
# PR_REF names a local ref to merge instead of fetching the pull request.
# DEPS, if set, has main's compiled dependencies; the pr phase moves them away.
# DURATIONS, if set, names earlier results of main whose seconds order the pr
# phase's files, longest first; without them the files keep their order.
# The verdict phase takes BRANCH, PR_HEAD and BASE, and BASELINE_COMMIT, the main
# commit main's results were measured on, when it is not BASE.
set -euo pipefail
export NGINX_TESTS_JOBS=12  # run_tests.py's --jobs: the files mostly sleep, so more than the 4 vCPU (#579)

HARNESS=$(cd "$(dirname "$0")" && pwd)
IMAGE=$(python3 -c "import sys; sys.path.insert(0, '$HARNESS'); import run_tests; print(run_tests.RUST_IMAGE)")
# codegen-units=16 overrides the release profile's 1 (later -C wins), so twinx builds
# on every core; on this line, since the dependencies' cache key hashes it.
RUSTFLAGS_COVERAGE="-C instrument-coverage -C llvm-args=-runtime-counter-relocation -C codegen-units=16"
OUT="$JUDGE_DIR/out"
# llvm-profdata and llvm-cov, installed once per run by install_llvm_tools.
LLVM_TOOLS="$JUDGE_DIR/llvm-tools"
mkdir -p "$OUT" "$JUDGE_DIR/cargo"
cd "$TWINX_REPO"

# Run a command in the background, its output in $JUDGE_DIR/<name>.log, so that pulls
# and installs overlap the build; await_job <name> waits for it and ends the run if it failed.
declare -A job_pids
start_job() {
  local name=$1
  shift
  "$@" > "$JUDGE_DIR/$name.log" 2>&1 &
  job_pids[$name]=$!
}
await_job() {
  local status=0
  wait "${job_pids[$1]}" || status=$?
  if [ "$status" -ne 0 ]; then
    cat "$JUDGE_DIR/$1.log" >&2
    echo "judge: $1 failed ($status)" >&2
    exit 1
  fi
}

# Pull the rust image, and make the nginx-tests images of the targets given ready
# as run_tests.py would (it then finds them here).
start_pulls() {
  start_job rust-image docker pull -q "$IMAGE"
  start_job tests-image python3 -c "import sys; sys.path.insert(0, sys.argv[1]); import run_tests
for target in sys.argv[2:]: run_tests.build_image(target)" "$HARNESS" "$@"
}

# Install llvm-tools-preview once, and keep llvm-profdata and llvm-cov in $LLVM_TOOLS;
# the coverage containers mount them where rustup puts them, in place of installing them again.
install_llvm_tools() {
  rm -rf "$LLVM_TOOLS" && mkdir -p "$LLVM_TOOLS" && chmod 0777 "$LLVM_TOOLS"
  docker run --rm --cap-drop ALL --security-opt no-new-privileges -v "$LLVM_TOOLS:/llvm-tools" "$IMAGE" sh -c '
    rustup component add llvm-tools-preview >/dev/null || exit 1
    bin=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n "s/^host: //p")/bin
    cp "$bin/llvm-profdata" "$bin/llvm-cov" /llvm-tools/ && echo "$bin"' > "$JUDGE_DIR/llvm-tools-bin"
}

# Wait for install_llvm_tools; then llvm_mount has the docker run options that give a
# container its tools.
await_llvm_tools() {
  await_job llvm-tools
  llvm_mount=(-v "$LLVM_TOOLS:$(cat "$JUDGE_DIR/llvm-tools-bin"):ro")
}

# Run a cargo command in the tree at $1, as this user, with the network only if $2 is "net".
cargo_in() {
  local tree=$1 network=$2 rustflags=$3
  shift 3
  local profiles=()
  # With UNIT_PROFILES set, the instrumented test binaries write their profiles there.
  if [ -n "${UNIT_PROFILES:-}" ]; then
    profiles=(-v "$UNIT_PROFILES:/unit-profiles" -e "LLVM_PROFILE_FILE=/unit-profiles/unit-%p-%m.profraw")
  fi
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
    --network "$([ "$network" = net ] && echo bridge || echo none)" \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_PROFILE_RELEASE_LTO=false -e RUSTFLAGS="$rustflags" --tmpfs /tmp:rw,exec "${profiles[@]}" \
    -v "$JUDGE_DIR/cargo:/cargo" -v "$tree:$tree" -w "$tree" "$IMAGE" cargo "$@"
}

# Build the unit tests in the tree at $1 and run them with coverage; succeeds only when
# both do. build leaves the test harness out, so that it compiles here while nginx-tests
# runs; same profile and RUSTFLAGS as build, so twinx itself is not built again.
# Writes the share of src/ the unit tests run and their time, without the build, to $2
# (recorded, not judged).
unit_tests() {
  local tree=$1 out=$2 profiles="$JUDGE_DIR/unit-profiles" seconds
  rm -rf "$profiles" && mkdir -p "$profiles" && chmod 0777 "$profiles"
  # -j 2: this compile overlaps nginx-tests on the 4 vCPU, so leave cores to its subtests.
  cargo_in "$tree" none "$RUSTFLAGS_COVERAGE" test --release --offline --no-run -j 2 || return 1
  seconds=$SECONDS
  UNIT_PROFILES="$profiles" cargo_in "$tree" none "$RUSTFLAGS_COVERAGE" test --release --offline || return 1
  seconds=$((SECONDS - seconds))
  local objects=()
  mapfile -t objects < <(cargo_in "$tree" none "$RUSTFLAGS_COVERAGE" test --release --offline --no-run \
    --message-format=json 2>/dev/null | python3 -I -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test"):
        print(m["executable"])')
  if ls "$profiles"/*.profraw >/dev/null 2>&1 && [ ${#objects[@]} -gt 0 ]; then
    docker run --rm --cap-drop ALL --security-opt no-new-privileges "${llvm_mount[@]}" \
      -v "$tree:$tree:ro" -v "$profiles:/profiles:ro" "$IMAGE" sh -c '
        bin=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n "s/^host: //p")/bin
        "$bin/llvm-profdata" merge -sparse /profiles/*.profraw -o /tmp/merged.profdata
        first=$1; shift
        "$bin/llvm-cov" export "$first" $(for o in "$@"; do printf -- "-object %s " "$o"; done) \
          -instr-profile=/tmp/merged.profdata -format=lcov --ignore-filename-regex="/registry/src/|/rustc/"' \
      sh "${objects[@]}" > "$out.lcov" \
      && python3 "$HARNESS/unit_coverage.py" --lcov "$out.lcov" --tree "$tree" \
        --seconds "$seconds" --out "$out" || true
  fi
}

# unit_tests beside nginx-tests: its output waits, so that the two do not mix.
start_unit_tests() {
  unit_tests "$@" > "$JUDGE_DIR/unit.log" 2>&1 &
  unit_tests_pid=$!
}

# The status of the unit tests started.
finish_unit_tests() {
  local status=0
  wait "$unit_tests_pid" || status=$?
  cat "$JUDGE_DIR/unit.log"
  return "$status"
}

# Build twinx in the tree at $1 on every core, without its unit tests (unit_tests builds
# them beside nginx-tests), and copy it to $3, apart from the tests' container;
# succeeds only when cargo build does.
build() {
  local tree=$1 rustflags=$2 binary=$3
  rm -f "$binary"
  cargo_in "$tree" net "$rustflags" fetch || return 1
  cargo_in "$tree" none "$rustflags" build --release --offline || return 1
  [ ! -f "$tree/target/release/twinx" ] || cp "$tree/target/release/twinx" "$binary"
}

baseline() {
  local tree="$JUDGE_DIR/main" binary="$JUDGE_DIR/main-twinx"
  start_pulls nginx twinx
  rm -rf "$tree" && mkdir -p "$tree"
  git archive HEAD | tar -x -C "$tree"
  await_job rust-image
  start_job llvm-tools install_llvm_tools
  if [ -f "$tree/Cargo.toml" ]; then
    build "$tree" "$RUSTFLAGS_COVERAGE" "$binary" || true
  fi
  await_job tests-image
  await_llvm_tools
  python3 "$HARNESS/run_tests.py" --nginx --out "$OUT/reference.json"
  # Nothing reads these profiles: main is built and run as a pull request is.
  local profiles="$JUDGE_DIR/main-profiles" status=0
  rm -rf "$profiles" && mkdir -p "$profiles" && chmod 0777 "$profiles"
  start_unit_tests "$tree" "$OUT/unit-main.json"
  # --check-configs: "twinx check" on each configuration, which judge.py compares with the pull request's.
  # --durations: longest first, by nginx's seconds, the only earlier ones here.
  python3 "$HARNESS/run_tests.py" --profiles "$profiles" --twinx "$binary" --check-configs \
    --durations "$OUT/reference.json" --out "$OUT/baseline.json" || status=$?
  finish_unit_tests || true
  return "$status"
}

fail_merge() {
  printf '## judge: fail\n\nThe pull request does not merge cleanly into main. Update the branch.\n' > "$OUT/comment.md"
  echo '{"passed": false, "problems": ["does not merge cleanly into main"]}' > "$OUT/verdict.json"
  exit 1
}

pr() {
  start_pulls twinx
  git config user.name "twinx-judge"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  if [ -n "${PR_REF:-}" ]; then
    git rev-parse -q --verify "$PR_REF" >/dev/null || fail_merge
    head=$(git rev-parse "$PR_REF")
  else
    git fetch -q origin "pull/$PR_NUMBER/head" || fail_merge
    head=$(git rev-parse FETCH_HEAD)
  fi
  [ "$head" = "$PR_HEAD" ] || fail_merge
  git merge -q --no-ff --no-commit "$head" || fail_merge

  # The containers get a copy of the merged tree, never the checkout and its .git.
  local tree="$JUDGE_DIR/pr" binary="$JUDGE_DIR/pr-twinx" build=skipped test=skipped
  rm -rf "$tree" && mkdir -p "$tree"
  tar -C "$TWINX_REPO" --exclude=./.git -cf - . | tar -C "$tree" -xf -
  # -T: whatever the pull request has at target is neither replaced nor followed.
  if [ -n "${DEPS:-}" ]; then
    mv -T "$DEPS/target" "$tree/target" || true
    mv -T "$DEPS/cargo/registry" "$JUDGE_DIR/cargo/registry" || true
  fi
  await_job rust-image
  start_job llvm-tools install_llvm_tools
  if [ -f "$tree/Cargo.toml" ]; then
    if build "$tree" "$RUSTFLAGS_COVERAGE" "$binary"; then
      build=success
    else
      build=failure
    fi
  fi

  local profiles="$JUDGE_DIR/profiles"
  rm -rf "$profiles" && mkdir -p "$profiles" && chmod 0777 "$profiles"
  await_job tests-image
  await_llvm_tools
  [ "$build" != success ] || start_unit_tests "$tree" "$OUT/unit.json"
  # --durations: longest first, by the seconds each file took against a main commit,
  # if any are at hand; main's results for BASE are only needed by the verdict.
  python3 "$HARNESS/run_tests.py" --profiles "$profiles" \
    --twinx "$binary" --check-configs --durations "${DURATIONS:-}" --out "$OUT/results.json" || true
  if [ "$build" = success ]; then
    finish_unit_tests && test=success || test=failure
  fi

  local lcov=()
  if ls "$profiles"/*.profraw >/dev/null 2>&1 && [ -x "$binary" ]; then
    docker run --rm --cap-drop ALL --security-opt no-new-privileges "${llvm_mount[@]}" \
      -v "$binary:$binary:ro" -v "$profiles:/profiles:ro" "$IMAGE" sh -c '
        bin=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n "s/^host: //p")/bin
        "$bin/llvm-profdata" merge -sparse /profiles/*.profraw -o /tmp/merged.profdata
        "$bin/llvm-cov" export "$0" -instr-profile=/tmp/merged.profdata -format=lcov \
          --ignore-filename-regex="/registry/src/|/rustc/"
        echo "=====REGIONS====="
        "$bin/llvm-cov" export "$0" -instr-profile=/tmp/merged.profdata -format=text -skip-functions \
          --ignore-filename-regex="/registry/src/|/rustc/"' "$binary" \
      > "$OUT/coverage.raw" \
      && sed '/^=====REGIONS=====$/,$d' "$OUT/coverage.raw" > "$OUT/tests.lcov" \
      && sed '1,/^=====REGIONS=====$/d' "$OUT/coverage.raw" > "$OUT/tests-regions.json" \
      && lcov=(--lcov "$OUT/tests.lcov" --regions "$OUT/tests-regions.json")
  fi
  python3 "$HARNESS/coverage.py" --base "$BASE" "${lcov[@]}" --out "$OUT/coverage.json" || true
  printf 'build=%s\ntest=%s\n' "$build" "$test" > "$OUT/pr-status"
}

verdict() {
  local build test
  if [ ! -f "$OUT/reference.json" ] || [ ! -f "$OUT/baseline.json" ]; then
    local message="main's results for \`$(printf %.7s "${BASELINE_COMMIT:-$BASE}")\` are not ready; re-run the judge."
    printf '## judge: fail\n\n%s\n' "$message" > "$OUT/comment.md"
    python3 -I -c 'import json, sys; print(json.dumps({"passed": False, "problems": [sys.argv[1]]}))' \
      "$message" > "$OUT/verdict.json"
    echo "$message" >&2
    exit 1
  fi
  build=$(sed -n 's/^build=//p' "$OUT/pr-status")
  test=$(sed -n 's/^test=//p' "$OUT/pr-status")
  local commit=()
  [ -z "${BASELINE_COMMIT:-}" ] || commit=(--baseline-commit "$BASELINE_COMMIT")
  python3 "$HARNESS/judge.py" \
    --branch "$BRANCH" --base "$BASE" --head "$PR_HEAD" --build "$build" --test "$test" "${commit[@]}" \
    --reference "$OUT/reference.json" --baseline "$OUT/baseline.json" \
    --results "$OUT/results.json" --coverage "$OUT/coverage.json" \
    --unit "$OUT/unit.json" --unit-main "$OUT/unit-main.json" \
    --verdict "$OUT/verdict.json" --comment "$OUT/comment.md"
}

"$1"
