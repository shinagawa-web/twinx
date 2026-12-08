#!/usr/bin/env bash
set -euo pipefail
export NGINX_TESTS_JOBS=12

HARNESS=$(cd "$(dirname "$0")" && pwd)
IMAGE=$(python3 -c "import sys; sys.path.insert(0, '$HARNESS'); import run_tests; print(run_tests.RUST_IMAGE)")
JUDGE_TESTS_IMAGE=python@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7
TWINX_PROFILE=fast
TWINX_UNIT_CONFIG=profile.fast.package.twinx.opt-level=1
TWINX_UNIT_THREADS=8
OUT="$JUDGE_DIR/out"
mkdir -p "$OUT" "$JUDGE_DIR/cargo"
cd "$TWINX_REPO"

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

start_pulls() {
  start_job rust-image docker pull -q "$IMAGE"
  start_tests_image "$@"
}

start_tests_image() {
  start_job tests-image python3 -c "import sys; sys.path.insert(0, sys.argv[1]); import run_tests
for target in sys.argv[2:]: run_tests.build_image(target)" "$HARNESS" "$@"
}

cargo_in() {
  local tree=$1 network=$2
  shift 2
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
    --network "$([ "$network" = net ] && echo bridge || echo none)" \
    -e HOME=/tmp -e CARGO_HOME=/cargo --tmpfs /tmp:rw,exec \
    -v "$JUDGE_DIR/cargo:/cargo" -v "$tree:$tree" -w "$tree" "$IMAGE" cargo "$@"
}

judge_tests() {
  local tree=$1
  if [ ! -f "$tree/harness/test_judge.py" ]; then
    echo "judge: the pull request has no harness/test_judge.py" >&2
    return 1
  fi
  docker pull -q "$JUDGE_TESTS_IMAGE" >/dev/null || return 1
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --network none \
    -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 --tmpfs /tmp:rw,exec \
    -v "$tree:$tree:ro" -w "$tree" "$JUDGE_TESTS_IMAGE" python3 harness/test_judge.py
}

unit_tests() {
  cargo_in "$1" none test --profile "$TWINX_PROFILE" --offline --config "$TWINX_UNIT_CONFIG" \
    -- --test-threads="$TWINX_UNIT_THREADS"
}

start_unit_tests() {
  unit_tests "$@" > "$JUDGE_DIR/unit.log" 2>&1 &
  unit_tests_pid=$!
}

finish_unit_tests() {
  local status=0
  wait "$unit_tests_pid" || status=$?
  cat "$JUDGE_DIR/unit.log"
  return "$status"
}

build() {
  local tree=$1 binary=$2
  rm -f "$binary" "$JUDGE_DIR/build.log"
  no_link_on "$tree" target "$TWINX_PROFILE" twinx || return 1
  rm -f "$tree/target/$TWINX_PROFILE/twinx"
  fetch "$tree" || return 1
  cargo_in "$tree" none build --profile "$TWINX_PROFILE" --offline --color never 2>&1 |
    tee "$JUDGE_DIR/build.log" || return 1
  no_link_on "$tree" target "$TWINX_PROFILE" twinx || return 1
  [ ! -f "$tree/target/$TWINX_PROFILE/twinx" ] || cp "$tree/target/$TWINX_PROFILE/twinx" "$binary"
}

no_link_on() {
  local path=$1 name
  shift
  for name in "$@"; do
    path=$path/$name
    if [ -L "$path" ]; then
      echo "judge: ${path#"$JUDGE_DIR"/} is a symbolic link; the judge does not follow it (#1109)" >&2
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
  (cd "$1" && for f in Cargo.lock Cargo.toml vendor/*/Cargo.toml; do
    if [ -L "$f" ] || { [ "$f" != "${f#vendor/}" ] && { [ -L vendor ] || [ -L "${f%/Cargo.toml}" ]; }; }; then
      echo "link $f"
    elif [ -f "$f" ]; then
      sha256sum "$f"
    fi
  done)
}

fail_merge() {
  printf '## judge: fail\n\nThe pull request does not merge cleanly into main. Update the branch.\n' > "$OUT/comment.md"
  echo '{"passed": false, "problems": ["does not merge cleanly into main"]}' > "$OUT/verdict.json"
  exit 1
}

same_as_main() {
  local status=0
  python3 "$HARNESS/same_as_main.py" --base "$BASE" || status=$?
  [ "$status" -eq 0 ]
}

deps() {
  local tree="$JUDGE_DIR/pr"
  docker pull -q "$IMAGE" >/dev/null
  rm -rf "$tree" "$DEPS_OUT" && mkdir -p "$tree" "$DEPS_OUT/cargo"
  git archive HEAD | tar -x -C "$tree"
  build "$tree" "$JUDGE_DIR/main-twinx"
  if [ -n "${DEPS_TESTS:-}" ]; then
    cargo_in "$tree" none test --profile "$TWINX_PROFILE" --offline --config "$TWINX_UNIT_CONFIG" --no-run
  fi
  mv "$tree/target" "$DEPS_OUT/target"
  mv "$JUDGE_DIR/cargo/registry" "$DEPS_OUT/cargo/"
  git rev-parse HEAD > "$DEPS_OUT/built-from"
  manifests . > "$DEPS_OUT/manifests"
}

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

copy_tree() {
  local tree=$1
  rm -rf "$tree" && mkdir -p "$tree"
  tar -C "$TWINX_REPO" --exclude=./.git -cf - . | tar -C "$tree" -xf -
  [ -z "${DEPS:-}" ] || ! mv -T "$DEPS/cargo/registry" "$JUDGE_DIR/cargo/registry" ||
    [ ! -s "$DEPS/manifests" ] || export DEPS_MANIFESTS="$DEPS/manifests"
  if [ -n "${DEPS:-}" ] && mv -T "$DEPS/target" "$tree/target"; then
    stamp_unchanged "$tree" "$(cat "$DEPS/built-from" 2>/dev/null || true)"
  fi
}

stamp_unchanged() {
  local tree=$1 built=$2
  [ -n "$built" ] && git -C "$TWINX_REPO" rev-parse -q --verify "$built^{commit}" >/dev/null || return 0
  local changed="$JUDGE_DIR/changed-files"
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
        print("judge: a symbolic link in the tree; nothing stamped, every crate built again")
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
  merge_pr
  local shard_args=() first_shard=yes
  if [ -n "${SHARD:-}" ]; then
    shard_args=(--shard "$SHARD" --split "$OUT/split.json" --durations "$OUT/durations.json")
    [ "${SHARD%%/*}" = 1 ] || first_shard=no
  fi

  if same_as_main; then
    echo "judge: the pull request changes only paths that nothing builds or measures; not measured"
    printf 'build=skipped\ntest=skipped\ndocs_only=true\n' > "$OUT/pr-status"
    echo "docs_only=true" >> "${GITHUB_OUTPUT:-/dev/null}"
    if [ -z "${VERDICT_STEP:-}" ]; then
      verdict
    fi
    return
  fi

  local tree="$JUDGE_DIR/pr" binary="$JUDGE_DIR/pr-twinx" build=skipped test=skipped
  if [ -n "${BUILT:-}" ]; then
    start_tests_image twinx
    build=$(take_build "$BUILT" "$binary") || exit 1
  else
    start_pulls twinx
    copy_tree "$tree"
    await_job rust-image
  fi
  if [ -z "${BUILT:-}" ] && [ -f "$tree/Cargo.toml" ]; then
    if build "$tree" "$binary"; then
      build=success
    else
      build=failure
      build_errors "$JUDGE_DIR/build.log" > "$OUT/build-errors"
    fi
  fi

  await_job tests-image
  [ "$build" != success ] || [ -n "${SHARD:-}" ] || start_unit_tests "$tree"
  if [ -n "${SHARD:-}" ]; then
    python3 "$HARNESS/run_tests.py" \
      --twinx "$binary" "${shard_args[@]}" --out "$OUT/results.json" || true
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

build_once() {
  merge_pr
  rm -f "$OUT/twinx" "$OUT/twinx.sha256" "$OUT/build-errors" "$OUT/build-status"
  if same_as_main; then
    printf 'build=skipped\ndocs_only=true\n' > "$OUT/build-status"
    return
  fi
  local tree="$JUDGE_DIR/pr" build=skipped
  copy_tree "$tree"
  docker pull -q "$IMAGE" >/dev/null
  if [ -f "$tree/Cargo.toml" ]; then
    if build "$tree" "$OUT/twinx"; then
      build=success
    else
      build=failure
      build_errors "$JUDGE_DIR/build.log" > "$OUT/build-errors"
    fi
  fi
  [ ! -f "$OUT/twinx" ] || (cd "$OUT" && sha256sum twinx > twinx.sha256)
  printf 'build=%s\n' "$build" > "$OUT/build-status"
}

take_build() {
  local dir=$1 binary=$2 build
  rm -f "$binary"
  no_link_on "$dir" base || return 1
  no_link_on "$dir" build-status || return 1
  no_link_on "$dir" build-errors || return 1
  no_link_on "$dir" twinx || return 1
  no_link_on "$dir" twinx.sha256 || return 1
  if [ "$(cat "$dir/base" 2>/dev/null)" != "$BASE" ]; then
    echo "judge: the build was made on a commit of main other than $BASE" >&2
    return 1
  fi
  build=$(sed -n 's/^build=//p' "$dir/build-status" 2>/dev/null || true)
  case "$build" in
    success)
      [ -f "$dir/twinx" ] && [ -f "$dir/twinx.sha256" ] &&
        [ "$(cut -d ' ' -f 1 "$dir/twinx.sha256")" = "$(sha256sum "$dir/twinx" | cut -d ' ' -f 1)" ] || {
        echo "judge: the build's binary does not match the sha256 the build job recorded" >&2
        return 1
      }
      cp "$dir/twinx" "$binary" && chmod 755 "$binary" ;;
    failure)
      [ ! -f "$dir/build-errors" ] || cp "$dir/build-errors" "$OUT/build-errors" ;;
    skipped) ;;
    *)
      echo "judge: no build status from the build job" >&2
      return 1 ;;
  esac
  echo "$build"
}

unit() {
  merge_pr
  if same_as_main; then
    printf 'test=skipped\njudge_tests=skipped\n' > "$OUT/unit-status"
    return
  fi
  local tree="$JUDGE_DIR/pr" test=failure judge_tests=failure
  copy_tree "$tree"
  judge_tests "$tree" && judge_tests=success || judge_tests=failure
  docker pull -q "$IMAGE" >/dev/null
  if [ -f "$tree/Cargo.toml" ]; then
    fetch "$tree" && unit_tests "$tree" && test=success || test=failure
  else
    test=skipped
  fi
  printf 'test=%s\njudge_tests=%s\n' "$test" "$judge_tests" > "$OUT/unit-status"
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
    echo "judge: fail, the comment lists the problems" >&2
    return 0
  fi
  reason="aggregate stopped at \`${failed_command%%$'\n'*}\` (exit $status)"
  printf '## judge: fail\n\nThe judge did not finish: %s. See the workflow run.\n' "$reason" > "$OUT/comment.md"
  echo "judge: $reason" >&2
}

aggregate_parts() {
  local docs build test judge_tests
  docs=$(sed -n 's/^docs_only=//p' "$PARTS/shard-1/pr-status")
  for f in pr-extra-tests pr-states build-errors; do
    [ ! -f "$PARTS/shard-1/$f" ] || cp "$PARTS/shard-1/$f" "$OUT/$f"
  done
  if [ -n "$docs" ]; then
    printf 'build=skipped\ntest=skipped\ndocs_only=true\n' > "$OUT/pr-status"
  else
    build=$(cat "$PARTS"/shard-*/pr-status | sed -n 's/^build=//p' | sort -u)
    case "$build" in success|skipped) ;; *) build=failure ;; esac
    test=$(sed -n 's/^test=//p' "$PARTS/unit/unit-status")
    [ -n "$test" ] || test=failure
    judge_tests=$(sed -n 's/^judge_tests=//p' "$PARTS/unit/unit-status")
    [ -n "$judge_tests" ] || judge_tests=failure
    printf 'build=%s\ntest=%s\njudge_tests=%s\n' "$build" "$test" "$judge_tests" > "$OUT/pr-status"
    python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); import run_tests
parts = [json.load(open(p)) for p in sys.argv[3:]]
open(sys.argv[2], "w").write(json.dumps(run_tests.merge_shards(parts), indent=2))' \
      "$HARNESS" "$OUT/results.json" "$PARTS"/shard-*/results.json
  fi
  verdict
}

verdict() {
  local build test judge_tests extra=()
  build=$(sed -n 's/^build=//p' "$OUT/pr-status")
  test=$(sed -n 's/^test=//p' "$OUT/pr-status")
  [ -z "$(sed -n 's/^docs_only=//p' "$OUT/pr-status")" ] || extra=(--docs-only)
  judge_tests=$(sed -n 's/^judge_tests=//p' "$OUT/pr-status")
  [ -z "$judge_tests" ] || extra+=(--judge-tests "$judge_tests")
  [ "$build" != failure ] || [ ! -f "$OUT/build-errors" ] || extra+=(--build-errors "$OUT/build-errors")
  [ ! -f "$OUT/pr-extra-tests" ] || extra+=(--pr-extra-tests "$OUT/pr-extra-tests")
  [ ! -f "$OUT/pr-states" ] || extra+=(--pr-states "$OUT/pr-states")
  python3 "$HARNESS/judge.py" \
    --branch "$BRANCH" --base "$BASE" --head "$PR_HEAD" --build "$build" --test "$test" "${extra[@]}" \
    --results "$OUT/results.json" \
    --verdict "$OUT/verdict.json" --comment "$OUT/comment.md"
}

"$1"
