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
# MAIN_RESULTS, if set, is the main commit whose results are in $OUT; when it is BASE
# and the pull request changes only paths in SAME_AS_MAIN, the pr phase lets them stand
# for the pull request's own (#648). With DEFER set and no MAIN_RESULTS, such a pull
# request is not measured: the pr phase writes deferred=true to $GITHUB_OUTPUT, so that
# the workflow runs it again once main's results are there.
# The verdict phase takes BRANCH, PR_HEAD and BASE, and BASELINE_COMMIT, the main
# commit main's results were measured on, when it is not BASE. The pr phase ends with
# the verdict phase unless VERDICT_STEP is set, by a workflow that runs it as a step.
set -euo pipefail
export NGINX_TESTS_JOBS=12  # run_tests.py's --jobs: the files mostly sleep, so more than the 4 vCPU (#579)

HARNESS=$(cd "$(dirname "$0")" && pwd)
IMAGE=$(python3 -c "import sys; sys.path.insert(0, '$HARNESS'); import run_tests; print(run_tests.RUST_IMAGE)")
# codegen-units=16 overrides the release profile's 1 (later -C wins), so twinx builds
# on every core; on this line, since the dependencies' cache key hashes it.
RUSTFLAGS_COVERAGE="-C instrument-coverage -C llvm-args=-runtime-counter-relocation -C codegen-units=16"
# The paths that nothing the judge builds, runs or reads comes from: a pull request that
# changes only these has main's binary and main's results (#648). Everything else, and
# any path not named here, is built and measured: src/, tests/ (the ocsp tests read
# tests/data), conf/ (include_str!), Cargo.*, rust-toolchain.toml, build.rs, .cargo/,
# .github/, harness/ (with the nginx-tests pin), status/ (run_tests.py reads the stage
# from the merged tree), .gitattributes. scripts/ only generates files committed under
# src/ and harness/, perf/ is perf.yml's and packaging/ release.yml's. When in doubt,
# leave a path out: it then only costs a full build.
SAME_AS_MAIN='^(docs/|scripts/|perf/|packaging/|[^/]+\.md$)'
OUT="$JUDGE_DIR/out"
mkdir -p "$OUT" "$JUDGE_DIR/cargo"
cd "$TWINX_REPO"

# Run a command in the background, its output in $JUDGE_DIR/<name>.log, so that pulls
# overlap the build; await_job <name> waits for it and ends the run if it failed.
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
  # Every core, though this compile overlaps nginx-tests: it is the longer of the two
  # (#579), and nginx-tests' files mostly sleep.
  cargo_in "$tree" none "$RUSTFLAGS_COVERAGE" test --release --offline --no-run || return 1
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
    # A failed export leaves $out absent (no unit coverage recorded), never a made-up share;
    # llvm's error is in this log.
    if docker run --rm --cap-drop ALL --security-opt no-new-privileges \
      -v "$tree:$tree:ro" -v "$profiles:/profiles:ro" "$IMAGE" sh -c '
        set -e
        rustup component add llvm-tools-preview >/dev/null
        bin=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n "s/^host: //p")/bin
        "$bin/llvm-profdata" merge -sparse /profiles/*.profraw -o /tmp/merged.profdata
        first=$1; shift
        "$bin/llvm-cov" export "$first" $(for o in "$@"; do printf -- "-object %s " "$o"; done) \
          -instr-profile=/tmp/merged.profdata -format=lcov --ignore-filename-regex="/registry/src/|/rustc/"' \
      sh "${objects[@]}" > "$out.lcov"; then
      python3 "$HARNESS/unit_coverage.py" --lcov "$out.lcov" --tree "$tree" \
        --seconds "$seconds" --out "$out" || true
    else
      echo "judge: the llvm export of the unit tests' coverage failed; no unit coverage recorded" >&2
    fi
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

# Export the coverage of nginx-tests' run of the twinx binary at $2 from the profiles
# in $1 into $OUT/tests.lcov and $OUT/tests-regions.json; succeeds only when every step
# does. pr runs it in the background while the unit tests still build and run (#579).
export_tests_coverage() {
  local raw=$1 twinx=$2
  docker run --rm --cap-drop ALL --security-opt no-new-privileges \
    -v "$twinx:$twinx:ro" -v "$raw:/profiles:ro" "$IMAGE" sh -c '
      set -e
      rustup component add llvm-tools-preview >/dev/null
      bin=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n "s/^host: //p")/bin
      "$bin/llvm-profdata" merge -sparse /profiles/*.profraw -o /tmp/merged.profdata
      "$bin/llvm-cov" export "$0" -instr-profile=/tmp/merged.profdata -format=lcov \
        --ignore-filename-regex="/registry/src/|/rustc/"
      echo "=====REGIONS====="
      "$bin/llvm-cov" export "$0" -instr-profile=/tmp/merged.profdata -format=text -skip-functions \
        --ignore-filename-regex="/registry/src/|/rustc/"' "$twinx" \
    > "$OUT/coverage.raw" \
    && sed '/^=====REGIONS=====$/,$d' "$OUT/coverage.raw" > "$OUT/tests.lcov" \
    && sed '1,/^=====REGIONS=====$/d' "$OUT/coverage.raw" > "$OUT/tests-regions.json"
}

baseline() {
  local tree="$JUDGE_DIR/main" binary="$JUDGE_DIR/main-twinx"
  start_pulls nginx twinx
  rm -rf "$tree" && mkdir -p "$tree"
  git archive HEAD | tar -x -C "$tree"
  await_job rust-image
  if [ -f "$tree/Cargo.toml" ]; then
    build "$tree" "$RUSTFLAGS_COVERAGE" "$binary" || true
  fi
  await_job tests-image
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

# Whether the merged tree differs from BASE only in paths SAME_AS_MAIN names.
same_as_main() {
  local changed
  changed=$(git diff --name-only --no-renames "$BASE") || return 1
  ! grep -qvE "$SAME_AS_MAIN" <<< "$changed"
}

# Let main's results for BASE stand for the pull request's: its binary and everything
# the tests read are BASE's. main's unit tests passed (unit-main.json is written only
# then), and coverage.py finds no line added under src/.
measured_by_main() {
  echo "judge: the pull request changes only paths that nothing builds or measures; main's results for $BASE stand for its own"
  cp "$OUT/baseline.json" "$OUT/results.json"
  cp "$OUT/unit-main.json" "$OUT/unit.json"
  rm -f "$OUT/coverage.json" "$OUT/tests.lcov" "$OUT/tests-regions.json"
  python3 "$HARNESS/coverage.py" --base "$BASE" --out "$OUT/coverage.json" || true
  printf 'build=success\ntest=success\nmeasured_by=%s\n' "$BASE" > "$OUT/pr-status"
}

pr() {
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

  if same_as_main; then
    if [ "${MAIN_RESULTS:-}" = "$BASE" ] && [ -f "$OUT/reference.json" ] \
      && [ -f "$OUT/baseline.json" ] && [ -f "$OUT/unit-main.json" ]; then
      measured_by_main
      # In an if's body, as at the end of this function, so that set -e holds in verdict.
      if [ -z "${VERDICT_STEP:-}" ]; then
        verdict
      fi
      return
    elif [ -n "${DEFER:-}" ] && [ -z "${MAIN_RESULTS:-}" ]; then
      echo "judge: the pull request changes only paths that nothing builds or measures; waiting for main's results for $BASE"
      git merge --abort
      echo "deferred=true" >> "${GITHUB_OUTPUT:-/dev/null}"
      return
    fi
  fi
  start_pulls twinx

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
  [ "$build" != success ] || start_unit_tests "$tree" "$OUT/unit.json"
  # --durations: longest first, by the seconds each file took against a main commit,
  # if any are at hand; main's results for BASE are only needed by the verdict.
  python3 "$HARNESS/run_tests.py" --profiles "$profiles" \
    --twinx "$binary" --check-configs --durations "${DURATIONS:-}" --out "$OUT/results.json" || true

  # Without profiles twinx never ran, and coverage.py counts every added line as missed.
  # With profiles but a failed llvm export, nothing was measured: coverage.json stays
  # absent, so that judge.py reports "no coverage was measured" and not a false 0%.
  # The export starts now, beside the unit tests, and is awaited after them.
  local lcov=() exported=yes export=none status
  rm -f "$OUT/coverage.json" "$OUT/tests.lcov" "$OUT/tests-regions.json"
  if ls "$profiles"/*.profraw >/dev/null 2>&1 && [ -x "$binary" ]; then
    exported=no
    start_job tests-coverage export_tests_coverage "$profiles" "$binary"
    export=started
  fi
  if [ "$build" = success ]; then
    finish_unit_tests && test=success || test=failure
  fi
  if [ "$export" = started ]; then
    # Not await_job: a failed export must not end the run, only leave coverage unmeasured.
    status=0
    wait "${job_pids[tests-coverage]}" || status=$?
    cat "$JUDGE_DIR/tests-coverage.log" >&2
    if [ "$status" -eq 0 ]; then
      lcov=(--lcov "$OUT/tests.lcov" --regions "$OUT/tests-regions.json")
      exported=yes
    fi
  fi
  if [ "$exported" = yes ]; then
    python3 "$HARNESS/coverage.py" --base "$BASE" "${lcov[@]}" --out "$OUT/coverage.json" || true
  else
    echo "judge: the llvm export of nginx-tests' coverage failed; no coverage measured" >&2
  fi
  printf 'build=%s\ntest=%s\n' "$build" "$test" > "$OUT/pr-status"
  # judge.yml runs verdict in a step of its own and says so with VERDICT_STEP. A
  # workflow without that step, such as a re-run of a run from before #614 (a re-run
  # takes its run's workflow but main's harness), would end here green with no
  # verdict (#634): give the verdict here, so that the step fails unless it passes.
  # (In an if's body, not after ||, so that set -e holds inside verdict.)
  if [ -z "${VERDICT_STEP:-}" ]; then
    verdict
  fi
}

verdict() {
  local build test measured_by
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
  measured_by=$(sed -n 's/^measured_by=//p' "$OUT/pr-status")
  local commit=() status=0
  [ -z "${BASELINE_COMMIT:-}" ] || commit=(--baseline-commit "$BASELINE_COMMIT")
  python3 "$HARNESS/judge.py" \
    --branch "$BRANCH" --base "$BASE" --head "$PR_HEAD" --build "$build" --test "$test" "${commit[@]}" \
    --reference "$OUT/reference.json" --baseline "$OUT/baseline.json" \
    --results "$OUT/results.json" --coverage "$OUT/coverage.json" \
    --unit "$OUT/unit.json" --unit-main "$OUT/unit-main.json" \
    --verdict "$OUT/verdict.json" --comment "$OUT/comment.md" || status=$?
  if [ -n "$measured_by" ] && [ -f "$OUT/comment.md" ]; then
    printf '\n%s\n' "Not built or measured: the pull request changes only paths that nothing the judge builds, runs or reads comes from (docs/, scripts/, perf/, packaging/, top-level *.md), so main's results for \`$(printf %.7s "$measured_by")\` stand for its own." >> "$OUT/comment.md"
  fi
  return "$status"
}

"$1"
