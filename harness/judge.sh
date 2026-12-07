#!/usr/bin/env bash
# Judge a pull request into main. Run by .github/workflows/judge.yml from a copy
# of main's harness, in a checkout of main ($TWINX_REPO), in phases:
#
#   judge.sh pr         merge the pull request without committing, build and test
#                       the merged tree and run nginx-tests against it; nginx-tests
#                       against nginx (the reference) runs
#                       beside the build only when $OUT/reference.json is not there
#                       (judge.yml restores main's, keyed on main's nginx image's tag),
#                       and otherwise only on the pull request's extra files
#                       With SHARD=I/N (judge.yml's shard jobs, #1097) only the I-th of N
#                       parts of the files runs on twinx, split by main's seconds in
#                       $OUT/durations.json; only shard 1 measures nginx, and no shard runs
#                       the unit tests
#   judge.sh unit       merge as pr does, then build and run the unit tests (cargo test)
#                       only; the status in $OUT/unit-status (judge.yml's unit job)
#   judge.sh aggregate  put the shards' results ($PARTS/shard-<i>/) and the unit job's
#                       status ($PARTS/unit/) together in $OUT, then give the verdict
#   judge.sh verdict    judge the pull request's results by nginx's (reference.json
#                       in $JUDGE_DIR/out) on the completed stages, and write the verdict
#   judge.sh deps       build main (HEAD) and set its dependencies apart in $DEPS_OUT,
#                       for judge-caches.yml to save on a push to main (runs on
#                       pull_request_target may only read the cache)
#   judge.sh reference  nginx-tests against nginx on HEAD's stage, into
#                       $OUT/reference.json, for judge-caches.yml to save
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
# Cargo.toml's quick build for tests: no LTO, every core. On this line, since the
# dependencies' cache key hashes it; release builds stay for shipping and perf.
TWINX_PROFILE=fast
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
  local tree=$1 network=$2
  shift 2
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
    --network "$([ "$network" = net ] && echo bridge || echo none)" \
    -e HOME=/tmp -e CARGO_HOME=/cargo --tmpfs /tmp:rw,exec \
    -v "$JUDGE_DIR/cargo:/cargo" -v "$tree:$tree" -w "$tree" "$IMAGE" cargo "$@"
}

# Build the unit tests in the tree at $1 and run them; succeeds only when both do. build
# leaves the test harness out, so that it compiles here while nginx-tests runs; same
# profile as build, so twinx itself is not built again.
unit_tests() {
  # Every core, though this compile overlaps nginx-tests: it is the longer of the two
  # (#579), and nginx-tests' files mostly sleep.
  cargo_in "$1" none test --profile "$TWINX_PROFILE" --offline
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

# Build twinx in the tree at $1 with $TWINX_PROFILE, without its unit tests (unit_tests
# builds them beside nginx-tests), and copy it to $2, apart from the tests' container;
# succeeds only when cargo build does.
build() {
  local tree=$1 binary=$2
  rm -f "$binary"
  cargo_in "$tree" net fetch || return 1
  cargo_in "$tree" none build --profile "$TWINX_PROFILE" --offline || return 1
  [ ! -f "$tree/target/$TWINX_PROFILE/twinx" ] || cp "$tree/target/$TWINX_PROFILE/twinx" "$binary"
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
  rm -rf "$tree" "$DEPS_OUT" && mkdir -p "$tree" "$DEPS_OUT/target/$TWINX_PROFILE" "$DEPS_OUT/cargo"
  git archive HEAD | tar -x -C "$tree"
  build "$tree" "$JUDGE_DIR/main-twinx"
  rm -rf "$tree/target/$TWINX_PROFILE/build"/twinx-*
  mv "$tree/target/$TWINX_PROFILE/build" "$DEPS_OUT/target/$TWINX_PROFILE/"
  mv "$JUDGE_DIR/cargo/registry" "$DEPS_OUT/cargo/"
}

# nginx's results on HEAD's stage, as pr measures them where judge.yml restored none.
reference() {
  python3 "$HARNESS/run_tests.py" --nginx \
    --stage "$(git show HEAD:status/stage.txt)" --out "$OUT/reference.json"
}

# Merge the pull request into the checkout without committing, or fail it.
merge_pr() {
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
}

# A copy of the merged tree in $1 for the containers, never the checkout and its .git,
# with main's dependencies ($DEPS) moved in.
copy_tree() {
  local tree=$1
  rm -rf "$tree" && mkdir -p "$tree"
  tar -C "$TWINX_REPO" --exclude=./.git -cf - . | tar -C "$tree" -xf -
  # -T: whatever the pull request has at target is neither replaced nor followed.
  if [ -n "${DEPS:-}" ]; then
    mv -T "$DEPS/target" "$tree/target" || true
    mv -T "$DEPS/cargo/registry" "$JUDGE_DIR/cargo/registry" || true
  fi
}

pr() {
  merge_pr
  # With SHARD=I/N: this runner's part of the files; only shard 1 measures nginx.
  local shard_args=() first_shard=yes
  if [ -n "${SHARD:-}" ]; then
    shard_args=(--shard "$SHARD" --durations "$OUT/durations.json")
    [ "${SHARD%%/*}" = 1 ] || first_shard=no
  fi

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
  # on main's stage. run_tests.py makes the nginx image ready itself. judge.yml restores
  # main's results (#1097); the pull request's extra files ($NGINX_TESTS_EXTRA, those that
  # differ from main's) are then measured on nginx again and laid over them (--over).
  local reference=restored
  if [ "$first_shard" = no ]; then
    :
  elif [ ! -f "$OUT/reference.json" ]; then
    reference=measured
    start_job reference python3 "$HARNESS/run_tests.py" --nginx \
      --stage "$(git show "$BASE:status/stage.txt")" --out "$OUT/reference.json"
  elif [ -n "${NGINX_TESTS_EXTRA:-}" ]; then
    reference=extra
    mv "$OUT/reference.json" "$OUT/reference-main.json"
    start_job reference python3 "$HARNESS/run_tests.py" --nginx \
      --stage "$(git show "$BASE:status/stage.txt")" --over "$OUT/reference-main.json" --out "$OUT/reference.json"
  fi
  start_pulls twinx

  local tree="$JUDGE_DIR/pr" binary="$JUDGE_DIR/pr-twinx" build=skipped test=skipped
  copy_tree "$tree"
  await_job rust-image
  if [ -f "$tree/Cargo.toml" ]; then
    if build "$tree" "$binary"; then
      build=success
    else
      build=failure
    fi
  fi

  await_job tests-image
  if [ "$reference" != restored ]; then
    await_job reference
    echo "reference=$reference" >> "${GITHUB_OUTPUT:-/dev/null}"
  fi
  [ "$build" != success ] || [ -n "${SHARD:-}" ] || start_unit_tests "$tree"
  # --durations: longest first, by the seconds each file took against nginx just now; a
  # shard by main's restored seconds, the same on every shard, so the parts do not overlap.
  if [ -n "${SHARD:-}" ]; then
    python3 "$HARNESS/run_tests.py" \
      --twinx "$binary" "${shard_args[@]}" --out "$OUT/results.json" || true
  else
    python3 "$HARNESS/run_tests.py" \
      --twinx "$binary" --durations "$OUT/reference.json" --out "$OUT/results.json" || true
  fi

  if [ "$build" = success ] && [ -z "${SHARD:-}" ]; then
    finish_unit_tests && test=success || test=failure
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

# judge.yml's unit job: the unit tests of the merged tree, on a runner of their own.
unit() {
  merge_pr
  if same_as_main; then
    echo "test=skipped" > "$OUT/unit-status"
    return
  fi
  local tree="$JUDGE_DIR/pr" test=failure
  copy_tree "$tree"
  docker pull -q "$IMAGE" >/dev/null
  if [ -f "$tree/Cargo.toml" ]; then
    cargo_in "$tree" net fetch && unit_tests "$tree" && test=success || test=failure
  else
    test=skipped
  fi
  echo "test=$test" > "$OUT/unit-status"
}

# judge.yml's judge job: the shards' results in one, the build's status from the shards (it
# succeeded only if it did on every one), the unit tests' from the unit job, and the
# reference and the pull request's extra files from shard 1. Then the verdict.
aggregate() {
  local docs build test
  docs=$(sed -n 's/^docs_only=//p' "$PARTS/shard-1/pr-status")
  for f in reference.json pr-extra-tests pr-staged-tests; do
    [ ! -f "$PARTS/shard-1/$f" ] || cp "$PARTS/shard-1/$f" "$OUT/$f"
  done
  if [ -n "$docs" ]; then
    printf 'build=skipped\ntest=skipped\ndocs_only=true\n' > "$OUT/pr-status"
  else
    build=$(cat "$PARTS"/shard-*/pr-status | sed -n 's/^build=//p' | sort -u)
    case "$build" in success|skipped) ;; *) build=failure ;; esac
    test=$(sed -n 's/^test=//p' "$PARTS/unit/unit-status")
    [ -n "$test" ] || test=failure
    printf 'build=%s\ntest=%s\n' "$build" "$test" > "$OUT/pr-status"
    python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); import run_tests
parts = [json.load(open(p)) for p in sys.argv[3:]]
open(sys.argv[2], "w").write(json.dumps(run_tests.merge_shards(parts), indent=2))' \
      "$HARNESS" "$OUT/results.json" "$PARTS"/shard-*/results.json
  fi
  verdict
}

verdict() {
  local build test stage extra=()
  build=$(sed -n 's/^build=//p' "$OUT/pr-status")
  test=$(sed -n 's/^test=//p' "$OUT/pr-status")
  [ -z "$(sed -n 's/^docs_only=//p' "$OUT/pr-status")" ] || extra=(--docs-only)
  # The pull request's extra/*.t that judge.yml put in this harness, to name in the comment.
  [ ! -f "$OUT/pr-extra-tests" ] || extra+=(--pr-extra-tests "$OUT/pr-extra-tests")
  # And those its stages.toml adds to the open stage, counted in that stage's row (#1069).
  [ ! -f "$OUT/pr-staged-tests" ] || extra+=(--pr-staged-tests "$OUT/pr-staged-tests")
  # main's stage, not the pull request's: a pull request cannot shrink the completed stages.
  stage=$(git -C "$TWINX_REPO" show "$BASE:status/stage.txt")
  python3 "$HARNESS/judge.py" \
    --branch "$BRANCH" --base "$BASE" --head "$PR_HEAD" --build "$build" --test "$test" "${extra[@]}" \
    --stage "$stage" --reference "$OUT/reference.json" \
    --results "$OUT/results.json" \
    --verdict "$OUT/verdict.json" --comment "$OUT/comment.md"
}

"$1"
