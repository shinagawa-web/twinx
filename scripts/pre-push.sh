#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)

if [ "${1:-}" = --in-vm ]; then
  shift
  slots=~/.pre-push-slots
  mkdir -p "$slots"
  waited=""
  while :; do
    for n in 1 2 3; do
      exec 9>"$slots/$n.lock"
      if flock -n 9; then break 2; fi
    done
    [ -n "$waited" ] || { echo "pre-push: all 3 build slots are taken, waiting"; waited=1; }
    sleep 2
  done
  export CARGO_TARGET_DIR=~/pre-push-target-$n
  if [ ! -e .git ]; then
    record=$CARGO_TARGET_DIR/pre-push-sources
    mkdir -p "$CARGO_TARGET_DIR"
    touch "$record"
    find . \( -path ./target -o -path ./results \) -prune -o -type f -printf '%P\0' |
      xargs -0 -r sha256sum |
      awk -v now="$(date +%s.%N)" -v rec="$record" '
        BEGIN {
          while ((getline l < rec) > 0) {
            rest = substr(l, 66); sp = index(rest, " ")
            hash[substr(rest, sp + 1)] = substr(l, 1, 64); time[substr(rest, sp + 1)] = substr(rest, 1, sp - 1)
          }
        }
        {
          h = substr($0, 1, 64); p = substr($0, 67)
          print h, (hash[p] == h ? time[p] : now), p
        }' >"$record.new"
    mv "$record.new" "$record"
    t="" files=()
    while IFS=' ' read -r _ mtime path; do
      if [ "$mtime" != "$t" ] && [ ${#files[@]} -gt 0 ]; then
        touch -d "@$t" -- "${files[@]}"
        files=()
      fi
      t=$mtime
      files+=("$path")
    done < <(sort -k2,2 "$record")
    [ ${#files[@]} -eq 0 ] || touch -d "@$t" -- "${files[@]}"
  fi
  summary=()
  status=0
  step() {
    local name=$1 start=$SECONDS
    shift
    echo "pre-push: $name"
    if "$@" 9>&-; then
      summary+=("PASS  $name ($((SECONDS - start)) s)")
    else
      summary+=("FAIL  $name ($((SECONDS - start)) s)")
      status=1
    fi
  }
  if [ "$1" = all ]; then
    step "cargo test --workspace --all-targets" cargo test --workspace --all-targets
  else
    step "cargo check --workspace --all-targets" cargo check --workspace --all-targets
    if [ "$status" -eq 0 ] && [ "$1" != none ]; then
      packages=()
      for p in "$@"; do packages+=(-p "$p"); done
      step "cargo test ${packages[*]}" cargo test "${packages[@]}"
    fi
  fi
  echo
  printf '%s\n' "${summary[@]}"
  [ "$status" -eq 0 ] && echo "pre-push: passed" || echo "pre-push: FAILED"
  exit "$status"
fi

dir=${VM_DIR:-pre-push-$(basename "$root" | tr -c 'A-Za-z0-9._\n-' '-')}

if [ "${1:-}" = --clean ]; then
  limactl shell "${VM:-twinx}" -- sh -c 'rm -rf ~/"$1"' sh "$dir"
  echo "pre-push: removed ~/$dir in the VM"
  exit 0
fi

cd "$root"
git fetch -q origin main 2>/dev/null || { sleep 1; git fetch -q origin main; } || echo "pre-push: git fetch failed; using the local origin/main"
base=$(git merge-base origin/main HEAD)
engine="" wasm="" rootpkg="" other=""
while IFS= read -r f; do
  case "$f" in
    crates/engine/*) engine=1 ;;
    crates/engine-wasm/*) wasm=1 ;;
    src/* | tests/* | benches/* | examples/* | build.rs) rootpkg=1 ;;
    Cargo.toml | Cargo.lock | vendor/* | crates/* | .cargo/*) other=1 ;;
  esac
done < <({ git diff --name-only "$base"; git ls-files -o --exclude-standard; } | sort -u)

if [ -z "$engine$wasm$rootpkg$other" ]; then
  echo "pre-push: no Rust changes against origin/main; nothing to check"
  exit 0
fi
if [ -n "$other$engine" ]; then
  tests=(all)
else
  tests=()
  [ -z "$rootpkg" ] || tests+=(twinx)
  [ -z "$wasm" ] || tests+=(twinx-engine-wasm)
fi

start=$SECONDS
set +e
if [ "$(uname -s)" = Linux ]; then
  bash "$root/scripts/pre-push.sh" --in-vm "${tests[@]}"
else
  VM_DIR=$dir "$root/scripts/run.sh" bash scripts/pre-push.sh --in-vm "${tests[@]}"
fi
rc=$?
set -e
echo "pre-push: $((SECONDS - start)) s in all"
exit "$rc"
