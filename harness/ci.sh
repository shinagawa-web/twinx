#!/usr/bin/env bash
set -euo pipefail
export NGINX_TESTS_JOBS=32
export NGINX_TESTS_ROWS=ci

HARNESS=$(cd "$(dirname "$0")" && pwd)
IMAGE=$(python3 -c "import sys; sys.path.insert(0, '$HARNESS'); import run_tests; print(run_tests.RUST_IMAGE)")
CI_TESTS_IMAGE=buildpack-deps@sha256:f72a59dae9cb6862c944362ab93ec2d99cda8d2b8dbbabfb4b0b8a2ae832ebae
TWINX_PROFILE=ci
TWINX_UNIT_PROFILE=unit
TWINX_UNIT_THREADS=8
SERVER_TEST_THREADS=16
OWN_PROCESS=_in_its_own_process
OUT="$CI_DIR/out"
mkdir -p "$OUT" "$CI_DIR/cargo"
cd "$TWINX_REPO"

declare -A job_pids
start_job() {
  local name=$1
  shift
  "$@" > "$CI_DIR/$name.log" 2>&1 &
  job_pids[$name]=$!
}
await_job() {
  local status=0
  wait "${job_pids[$1]}" || status=$?
  if [ "$status" -ne 0 ]; then
    cat "$CI_DIR/$1.log" >&2
    echo "ci: $1 failed ($status)" >&2
    exit 1
  fi
}

start_pulls() {
  start_job rust-image docker pull -q "$IMAGE"
  start_job tests-image python3 -c "import sys; sys.path.insert(0, sys.argv[1]); import run_tests
for target in sys.argv[2:]: run_tests.build_base_image(target)" "$HARNESS" "$@"
}

rust_in() {
  local tree=$1 network=$2 dir=$3
  shift 3
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
    --network "$([ "$network" = net ] && echo bridge || echo none)" \
    -e HOME=/tmp -e CARGO_HOME=/cargo --tmpfs /tmp:rw,exec \
    -v "$CI_DIR/cargo:/cargo" -v "$tree:$tree" -w "$dir" "$IMAGE" "$@"
}

cargo_in() {
  local tree=$1 network=$2
  shift 2
  rust_in "$tree" "$network" "$tree" cargo "$@"
}

ci_tests() {
  local tree=$1
  local tests=harness/test_ci.py
  if [ ! -f "$tree/$tests" ]; then
    echo "ci: the pull request has no $tests" >&2
    return 1
  fi
  docker pull -q "$CI_TESTS_IMAGE" >/dev/null || return 1
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --network none \
    -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 --tmpfs /tmp:rw,exec \
    -v "$tree:$tree:ro" -w "$tree" "$CI_TESTS_IMAGE" python3 "$tests"
}

compile_unit_tests() {
  local tree=$1
  shift
  cargo_in "$tree" none test --workspace --profile "$TWINX_UNIT_PROFILE" --offline --no-run "$@"
}

unit_tests() {
  compile_unit_tests "$1" --message-format=json-render-diagnostics | test_binaries | run_test_binaries "$1"
}

test_binaries() {
  python3 -I -c '
import json, os, sys
for line in sys.stdin:
    if not line.startswith("{"):
        continue
    built = json.loads(line)
    if built.get("reason") == "compiler-artifact" and built["profile"]["test"] and built.get("executable"):
        print(built["target"]["name"], os.path.dirname(built["manifest_path"]), built["executable"], sep="\t", flush=True)'
}

start_tests() {
  local name=$1
  shift
  timed "$name" "$@" > "$CI_DIR/unit-$name.log" 2>&1 < /dev/null &
  pids+=($!) names+=("$name")
}

part_of_tests() {
  local tree=$1 dir=$2 binary=$3 listed names
  listed=$(rust_in "$tree" none "$dir" "$binary" --list --format terse --skip "$OWN_PROCESS") || return 1
  mapfile -t names < <(sed -n 's/: test$//p' <<< "$listed" | awk -v part="${UNIT_PART%/*}" -v of="${UNIT_PART#*/}" 'NR % of == part - 1')
  if [ "${#names[@]}" -eq 0 ]; then
    echo "ci: no test in part $UNIT_PART" >&2
    return 1
  fi
  rust_in "$tree" none "$dir" "$binary" --test-threads="$SERVER_TEST_THREADS" --exact "${names[@]}"
}

run_test_binaries() {
  local tree=$1 name dir binary status=0 names=() pids=() i
  while IFS=$'\t' read -r name dir binary; do
    if [ "$name" = twinx ] && [ -n "${UNIT_PART:-}" ]; then
      [ "$UNIT_PART" = 1/2 ] || start_tests twinx-own-process rust_in "$tree" none "$dir" "$binary" --test-threads=1 "$OWN_PROCESS"
      start_tests twinx part_of_tests "$tree" "$dir" "$binary"
    elif [ "$name" = twinx ]; then
      start_tests twinx-own-process rust_in "$tree" none "$dir" "$binary" --test-threads=1 "$OWN_PROCESS"
      start_tests twinx rust_in "$tree" none "$dir" "$binary" --test-threads="$SERVER_TEST_THREADS" --skip "$OWN_PROCESS"
    elif [ "${UNIT_PART:-2/2}" = 2/2 ]; then
      start_tests "$name" rust_in "$tree" none "$dir" "$binary" --test-threads="$TWINX_UNIT_THREADS"
    fi
  done
  echo "ci: the compiler ended at ${SECONDS} s"
  if [ "${#pids[@]}" -eq 0 ]; then
    echo "ci: cargo built no test binary" >&2
    return 1
  fi
  [ "${UNIT_PART:-1/2}" != 1/2 ] ||
    start_tests doc-tests cargo_in "$tree" none test --workspace --profile "$TWINX_UNIT_PROFILE" --offline --doc
  for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || { status=1; echo "ci: the tests of ${names[$i]} failed" >&2; }
    cat "$CI_DIR/unit-${names[$i]}.log"
  done
  return "$status"
}

timed() {
  local name=$1 from=$SECONDS status=0
  shift
  "$@" || status=$?
  echo "ci: $name ran from $from to $SECONDS s"
  return "$status"
}

start_unit_tests() {
  unit_tests "$@" > "$CI_DIR/unit.log" 2>&1 &
  unit_tests_pid=$!
}

finish_unit_tests() {
  local status=0
  wait "$unit_tests_pid" || status=$?
  cat "$CI_DIR/unit.log"
  return "$status"
}

build() {
  local tree=$1 binary=$2
  rm -f "$binary" "$CI_DIR/build.log"
  no_link_on "$tree" target "$TWINX_PROFILE" twinx || return 1
  rm -f "$tree/target/$TWINX_PROFILE/twinx"
  fetch "$tree" || return 1
  cargo_in "$tree" none build --profile "$TWINX_PROFILE" --offline --color never 2>&1 |
    tee "$CI_DIR/build.log" || return 1
  no_link_on "$tree" target "$TWINX_PROFILE" twinx || return 1
  [ ! -f "$tree/target/$TWINX_PROFILE/twinx" ] || cp "$tree/target/$TWINX_PROFILE/twinx" "$binary"
}

no_link_on() {
  local path=$1 name
  shift
  for name in "$@"; do
    path=$path/$name
    if [ -L "$path" ]; then
      echo "ci: ${path#"$CI_DIR"/} is a symbolic link; ci does not follow it (#1109)" >&2
      return 1
    fi
  done
}

build_errors() {
  awk '{ gsub(/\033\[[0-9;]*m/, "") }
       /^error(\[E[0-9]+\])?:/ { print; err = 1; next }
       /^[a-z]+(\[[A-Za-z0-9_-]+\])?:/ { err = 0 }
       err && /^ *--> / { print; err = 0 }' "$1" 2>/dev/null | cut -c1-300 | head -n 20 || true
}

fetch() {
  local tree=$1
  if [ -n "${DEPS_MANIFESTS:-}" ] && manifests "$tree" | cmp -s "$DEPS_MANIFESTS" -; then
    return 0
  fi
  cargo_in "$tree" net fetch
}

manifests() {
  (cd "$1" && for f in Cargo.lock Cargo.toml crates/*/Cargo.toml vendor/*/Cargo.toml; do
    if [ -L "$f" ] || { [ "$f" != "${f#vendor/}" ] && { [ -L vendor ] || [ -L "${f%/Cargo.toml}" ]; }; }; then
      echo "link $f"
    elif [ -f "$f" ]; then
      sha256sum "$f"
    fi
  done)
}

same_as_main() {
  local status=0
  python3 "$HARNESS/same_as_main.py" --base "$BASE" || status=$?
  [ "$status" -eq 0 ]
}

deps() {
  local tree="$CI_DIR/pr"
  docker pull -q "$IMAGE" >/dev/null
  rm -rf "$tree" "$DEPS_OUT" && mkdir -p "$tree" "$DEPS_OUT/cargo"
  git archive HEAD | tar -x -C "$tree"
  if [ -n "${DEPS_TESTS:-}" ]; then
    fetch "$tree"
    compile_unit_tests "$tree"
  else
    build "$tree" "$CI_DIR/main-twinx"
  fi
  mv "$tree/target" "$DEPS_OUT/target"
  mv "$CI_DIR/cargo/registry" "$DEPS_OUT/cargo/"
  git rev-parse HEAD > "$DEPS_OUT/built-from"
  manifests . > "$DEPS_OUT/manifests"
}

copy_tree() {
  local tree=$1
  rm -rf "$tree" && mkdir -p "$tree"
  tar -C "$TWINX_REPO" --exclude=./.git -cf - . | tar -C "$tree" -xf -
  [ -z "${DEPS:-}" ] || ! mv -T "$DEPS/cargo/registry" "$CI_DIR/cargo/registry" ||
    [ ! -s "$DEPS/manifests" ] || export DEPS_MANIFESTS="$DEPS/manifests"
  if [ -n "${DEPS:-}" ] && mv -T "$DEPS/target" "$tree/target"; then
    stamp_unchanged "$tree" "$(cat "$DEPS/built-from" 2>/dev/null || true)"
  fi
}

stamp_unchanged() {
  local tree=$1 built=$2
  [ -n "$built" ] && git -C "$TWINX_REPO" rev-parse -q --verify "$built^{commit}" >/dev/null || return 0
  local changed="$CI_DIR/changed-files"
  git -C "$TWINX_REPO" diff --no-renames --name-only -z "$built" -- > "$changed"
  git -C "$TWINX_REPO" ls-files -z --others --exclude-standard >> "$changed"
  git -C "$TWINX_REPO" ls-files -z |
    python3 -I -c '
import os, sys
tree, changed = sys.argv[1], set(open(sys.argv[2], "rb").read().split(b"\0"))
for top, dirs, files in os.walk(tree.encode()):
    if top == tree.encode():
        dirs[:] = [d for d in dirs if d != b"target"]
    if any(os.path.islink(os.path.join(top, n)) for n in dirs + files):
        print("ci: a symbolic link in the tree; nothing stamped, every crate built again")
        sys.exit(0)
for name in sys.stdin.buffer.read().split(b"\0"):
    path = os.path.join(tree.encode(), name)
    if not name or name.startswith(b"target/") or not os.path.lexists(path):
        continue
    if name in changed:
        os.utime(path, follow_symlinks=False)
    else:
        os.utime(path, (1, 1), follow_symlinks=False)' "$tree" "$changed"
}

pr() {
  local shard_args=() first_shard=yes
  if [ -n "${SHARD:-}" ]; then
    shard_args=(--shard "$SHARD" --split "$OUT/split.json" --durations "$OUT/durations.json")
    [ "${SHARD%%/*}" = 1 ] || first_shard=no
  fi

  if same_as_main; then
    echo "ci: the pull request changes only paths that nothing builds or measures; not measured"
    printf 'build=skipped\ntest=skipped\ndocs_only=true\n' > "$OUT/pr-status"
    echo "docs_only=true" >> "${GITHUB_OUTPUT:-/dev/null}"
    if [ -z "${VERDICT_STEP:-}" ]; then
      verdict
    fi
    return
  fi

  start_pulls twinx

  local tree="$CI_DIR/pr" binary="$CI_DIR/pr-twinx" build=skipped test=skipped
  copy_tree "$tree"
  await_job rust-image
  if [ -f "$tree/Cargo.toml" ]; then
    if build "$tree" "$binary"; then
      build=success
    else
      build=failure
      build_errors "$CI_DIR/build.log" > "$OUT/build-errors"
    fi
  fi

  await_job tests-image
  cat "$CI_DIR/tests-image.log"
  [ "$build" != success ] || [ -n "${SHARD:-}" ] || start_unit_tests "$tree"
  if [ -n "${SHARD:-}" ]; then
    python3 "$HARNESS/run_tests.py" \
      --twinx "$binary" "${shard_args[@]}" --keep "$OUT/failed" --out "$OUT/results.json" || true
    [ -z "$(ls -A "$OUT/failed" 2>/dev/null)" ] || echo "failed_testdirs=true" >> "${GITHUB_OUTPUT:-/dev/null}"
  else
    python3 "$HARNESS/run_tests.py" \
      --twinx "$binary" --durations "$OUT/durations.json" --out "$OUT/results.json" || true
  fi

  if [ "$build" = success ] && [ -z "${SHARD:-}" ]; then
    finish_unit_tests && test=success || test=failure
  fi
  printf 'build=%s\ntest=%s\n' "$build" "$test" > "$OUT/pr-status"
  if [ -z "${VERDICT_STEP:-}" ]; then
    verdict
  fi
}

unit() {
  if same_as_main; then
    printf 'test=skipped\nci_tests=skipped\n' > "$OUT/unit-status"
    return
  fi
  local tree="$CI_DIR/pr" test=skipped ci_tests=skipped ci_tests_pid=
  copy_tree "$tree"
  if [ "${UNIT_PART:-1/2}" = 1/2 ]; then
    timed test_ci.py ci_tests "$tree" > "$CI_DIR/ci-tests.log" 2>&1 &
    ci_tests_pid=$!
  fi
  timed rust-image docker pull -q "$IMAGE"
  if [ -f "$tree/Cargo.toml" ]; then
    fetch "$tree" && unit_tests "$tree" && test=success || test=failure
  fi
  if [ -n "$ci_tests_pid" ]; then
    wait "$ci_tests_pid" && ci_tests=success || ci_tests=failure
    cat "$CI_DIR/ci-tests.log"
  fi
  printf 'test=%s\nci_tests=%s\n' "$test" "$ci_tests" > "$OUT/unit-status"
}

aggregate() {
  rm -f "$OUT/comment.md"
  failed_command=
  set -o errtrace
  trap 'failed_command=$BASH_COMMAND' ERR
  trap 'aggregate_exit $?' EXIT
  aggregate_parts
}

aggregate_exit() {
  local status=$1 reason
  [ "$status" -ne 0 ] || return 0
  if [ -f "$OUT/comment.md" ]; then
    echo "ci: fail, the comment lists the problems" >&2
    return 0
  fi
  reason="aggregate stopped at \`${failed_command%%$'\n'*}\` (exit $status)"
  printf '## ci: fail\n\nCI did not finish: %s. See the workflow run.\n' "$reason" > "$OUT/comment.md"
  echo "ci: $reason" >&2
}

aggregate_parts() {
  local docs build test ci_tests
  docs=$(sed -n 's/^docs_only=//p' "$PARTS/shard-1/pr-status")
  for f in pr-extra-tests pr-states build-errors; do
    [ ! -f "$PARTS/shard-1/$f" ] || cp "$PARTS/shard-1/$f" "$OUT/$f"
  done
  if [ -n "$docs" ]; then
    printf 'build=skipped\ntest=skipped\ndocs_only=true\n' > "$OUT/pr-status"
  else
    build=$(cat "$PARTS"/shard-*/pr-status | sed -n 's/^build=//p' | sort -u)
    case "$build" in success|skipped) ;; *) build=failure ;; esac
    test=$(sed -n 's/^test=//p' "$PARTS/unit-1/unit-status")
    [ "$test" = "$(sed -n 's/^test=//p' "$PARTS/unit-2/unit-status")" ] || test=failure
    [ -n "$test" ] || test=failure
    ci_tests=$(sed -n 's/^ci_tests=//p' "$PARTS/unit-1/unit-status")
    [ -n "$ci_tests" ] || ci_tests=failure
    printf 'build=%s\ntest=%s\nci_tests=%s\n' "$build" "$test" "$ci_tests" > "$OUT/pr-status"
    python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); import run_tests
parts = [json.load(open(p)) for p in sys.argv[3:]]
open(sys.argv[2], "w").write(json.dumps(run_tests.merge_shards(parts), indent=2))' \
      "$HARNESS" "$OUT/results.json" "$PARTS"/shard-*/results.json
  fi
  verdict
}

verdict() {
  local build test ci_tests extra=()
  build=$(sed -n 's/^build=//p' "$OUT/pr-status")
  test=$(sed -n 's/^test=//p' "$OUT/pr-status")
  [ -z "$(sed -n 's/^docs_only=//p' "$OUT/pr-status")" ] || extra=(--docs-only)
  ci_tests=$(sed -n 's/^ci_tests=//p' "$OUT/pr-status")
  [ -z "$ci_tests" ] || extra+=(--ci-tests "$ci_tests")
  [ "$build" != failure ] || [ ! -f "$OUT/build-errors" ] || extra+=(--build-errors "$OUT/build-errors")
  [ ! -f "$OUT/pr-extra-tests" ] || extra+=(--pr-extra-tests "$OUT/pr-extra-tests")
  [ ! -f "$OUT/pr-states" ] || extra+=(--pr-states "$OUT/pr-states")
  python3 "$HARNESS/ci.py" \
    --branch "$BRANCH" --base "$BASE" --head "$PR_HEAD" --build "$build" --test "$test" "${extra[@]}" \
    --results "$OUT/results.json" \
    --verdict "$OUT/verdict.json" --comment "$OUT/comment.md"
}

merge_base() {
  local base
  base=$(git merge-base HEAD "refs/remotes/origin/${BASE_REF:-main}")
  [[ "$base" =~ ^[0-9a-f]{40}$ ]] || return 1
  echo "$base"
}

"$1"
