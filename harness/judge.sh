#!/usr/bin/env bash
# Judge a pull request into main. Run by .github/workflows/judge.yml from a copy
# of main's harness, in a checkout of main ($TWINX_REPO), in phases:
#
#   judge.sh pr         merge the pull request without committing, build and test
#                       the merged tree, run nginx-tests against it and measure
#                       coverage; nginx-tests against nginx (the reference) runs
#                       beside the build only when $OUT/reference.json is not there
#                       (judge.yml restores it, keyed on the nginx image's tag)
#   judge.sh verdict    judge the pull request's results by nginx's (reference.json
#                       in $JUDGE_DIR/out) on the completed stages, and write the verdict
#   judge.sh deps       build main (HEAD) and set its dependencies apart in $DEPS_OUT,
#                       for judge.yml to save; run with a JUDGE_DIR of its own, so that
#                       nothing the pull request's code could write gets in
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
# A pull request that changes only paths nothing the judge builds, runs or reads comes from
# (harness/same_as_main.py) is neither built nor measured: it passes as docs only.
# The verdict phase takes BRANCH, PR_HEAD and BASE; the completed stages are those below
# BASE's status/stage.txt. The pr phase ends with the verdict phase unless VERDICT_STEP
# is set, by a workflow that runs it as a step.
set -euo pipefail
export NGINX_TESTS_JOBS=12  # run_tests.py's --jobs: the files mostly sleep, so more than the 4 vCPU (#579)

HARNESS=$(cd "$(dirname "$0")" && pwd)
IMAGE=$(python3 -c "import sys; sys.path.insert(0, '$HARNESS'); import run_tests; print(run_tests.RUST_IMAGE)")
# codegen-units=16 overrides the release profile's 1 (later -C wins), so twinx builds
# on every core; on this line, since the dependencies' cache key hashes it.
RUSTFLAGS_COVERAGE="-C instrument-coverage -C llvm-args=-runtime-counter-relocation -C codegen-units=16"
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

fail_merge() {
  printf '## judge: fail\n\nThe pull request does not merge cleanly into main. Update the branch.\n' > "$OUT/comment.md"
  echo '{"passed": false, "problems": ["does not merge cleanly into main"]}' > "$OUT/verdict.json"
  exit 1
}

# Whether the merged tree differs from BASE only in paths that nothing the judge builds,
# runs or reads comes from (harness/same_as_main.py). Fails closed: only its exit 0, never
# an error, skips the build.
same_as_main() {
  local status=0
  python3 "$HARNESS/same_as_main.py" --base "$BASE" || status=$?
  [ "$status" -eq 0 ]
}

# As baseline.yml did: main built as a pull request is, its build scripts' outputs and the
# cargo registry moved (cargo compares the files' times) to $DEPS_OUT.
deps() {
  local tree="$JUDGE_DIR/main"
  docker pull -q "$IMAGE" >/dev/null
  rm -rf "$tree" "$DEPS_OUT" && mkdir -p "$tree" "$DEPS_OUT/target/release" "$DEPS_OUT/cargo"
  git archive HEAD | tar -x -C "$tree"
  build "$tree" "$RUSTFLAGS_COVERAGE" "$JUDGE_DIR/main-twinx"
  rm -rf "$tree/target/release/build"/twinx-*
  mv "$tree/target/release/build" "$DEPS_OUT/target/release/"
  mv "$JUDGE_DIR/cargo/registry" "$DEPS_OUT/cargo/"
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
    echo "judge: the pull request changes only paths that nothing builds or measures; not measured"
    printf 'build=skipped\ntest=skipped\ndocs_only=true\n' > "$OUT/pr-status"
    echo "docs_only=true" >> "${GITHUB_OUTPUT:-/dev/null}"
    # In an if's body, as at the end of this function, so that set -e holds in verdict.
    if [ -z "${VERDICT_STEP:-}" ]; then
      verdict
    fi
    return
  fi

  # nginx's results, the reference, unless judge.yml restored them: then beside the build,
  # on main's stage. run_tests.py makes the nginx image ready itself.
  local reference=restored
  if [ ! -f "$OUT/reference.json" ]; then
    reference=measured
    start_job reference python3 "$HARNESS/run_tests.py" --nginx \
      --stage "$(git show "$BASE:status/stage.txt")" --out "$OUT/reference.json"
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
  if [ "$reference" = measured ]; then
    await_job reference
    echo "reference=measured" >> "${GITHUB_OUTPUT:-/dev/null}"
  fi
  [ "$build" != success ] || start_unit_tests "$tree" "$OUT/unit.json"
  # --durations: longest first, by the seconds each file took against nginx just now.
  python3 "$HARNESS/run_tests.py" --profiles "$profiles" \
    --twinx "$binary" --durations "$OUT/reference.json" --out "$OUT/results.json" || true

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
  local build test stage extra=()
  build=$(sed -n 's/^build=//p' "$OUT/pr-status")
  test=$(sed -n 's/^test=//p' "$OUT/pr-status")
  [ -z "$(sed -n 's/^docs_only=//p' "$OUT/pr-status")" ] || extra=(--docs-only)
  # main's stage, not the pull request's: a pull request cannot shrink the completed stages.
  stage=$(git -C "$TWINX_REPO" show "$BASE:status/stage.txt")
  python3 "$HARNESS/judge.py" \
    --branch "$BRANCH" --base "$BASE" --head "$PR_HEAD" --build "$build" --test "$test" "${extra[@]}" \
    --stage "$stage" --reference "$OUT/reference.json" \
    --results "$OUT/results.json" --coverage "$OUT/coverage.json" --unit "$OUT/unit.json" \
    --verdict "$OUT/verdict.json" --comment "$OUT/comment.md"
}

"$1"
