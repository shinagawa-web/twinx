#!/usr/bin/env bash
# Measures twinx against nginx: a tag,  perf/run.sh v0.4.0 [--quick]
# a twinx pull request,                perf/run.sh --pr 123 [--quick]
# or a twinx commit or branch          perf/run.sh --ref main [--quick]
#
# With --group tls, only the scenarios of that group (perf/lib/scenarios/) are measured;
# with --scenario <name>, given once for each, only the scenarios of those exact names.
# With --base <tag, commit or branch>, a second twinx, the same version or another, is
# measured in the same rounds.
# With --other <server>, given once for each, a server of perf/others/ is measured in the same
# rounds, and only the scenarios that one of them has a configuration for.
#
# A tag: fetches its binary for this architecture from its release or, when the
# release has none, builds it from the tag's source in twinx's pinned Rust image.
# A pull request: builds its head the same way; a ref, its commit. The base: as a tag or a ref.
# Then runs nginx, twinx, the base and perf/lib/bench.py in one container with no network.
# On macOS everything runs in the Lima VM named by $VM (default twinx), in the directory
# $VM_DIR of its home (default perf-run).
# Writes perf/results/<arch>/<tag>.json. With --pr, --ref, --base, --group, --scenario or --other, only
# perf/work/<what>/<arch>/<group, or scenarios, or what>.json, which is not committed.
set -euo pipefail
pr= ref= binary= label=
if [ "${1:-}" = --pr ]; then
  pr=${2:?usage: perf/run.sh --pr <number> [bench arguments]}
  [[ "$pr" =~ ^[0-9]+$ ]] || { echo "not a pull request number: $pr" >&2; exit 2; }
  name=pr-$pr
  shift 2
elif [ "${1:-}" = --ref ]; then
  ref=${2:?usage: perf/run.sh --ref <commit or branch> [bench arguments]}
  [[ "$ref" =~ ^[A-Za-z0-9._/-]+$ && "$ref" != *..* ]] || { echo "not a commit or branch: $ref" >&2; exit 2; }
  name=ref-${ref//\//-}
  shift 2
elif [ "${1:-}" = --binary ]; then
  binary=${2:?usage: perf/run.sh --binary <file> <label> [bench arguments]}
  label=${3:?usage: perf/run.sh --binary <file> <label> [bench arguments]}
  [ -f "$binary" ] || { echo "not a file: $binary" >&2; exit 2; }
  name=binary
  shift 3
else
  name=${1:?usage: perf/run.sh <tag> [--group <group>] [bench arguments], or perf/run.sh --pr <number>, or perf/run.sh --ref <commit or branch>, or perf/run.sh --binary <file> <label>}
  shift
fi
tag=$name group= named= base= rest=()
export PERF_MTU= PERF_PACKETS=
while [ $# -gt 0 ]; do
  case "$1" in
    --base)
      base=${2:?--base takes a tag, a commit or a branch}
      [[ "$base" =~ ^[A-Za-z0-9._/-]+$ && "$base" != *..* ]] || { echo "not a tag, commit or branch: $base" >&2; exit 2; }
      shift 2 ;;
    --group) group=${2:?--group takes a group}; rest+=(--group "$group"); shift 2 ;;
    --scenario) named=scenarios; rest+=(--scenario "${2:?--scenario takes the name of a scenario}"); shift 2 ;;
    --mtu)
      [[ "${2:?--mtu takes a number of bytes}" =~ ^[0-9]+$ ]] || { echo "not a number of bytes: $2" >&2; exit 2; }
      PERF_MTU=$2; shift 2 ;;
    --packets) PERF_PACKETS=1; shift ;;
    --other)
      [[ "${2:?--other takes a server of perf/others/}" =~ ^[a-z0-9-]+$ && -f "$(dirname "$0")/others/$2/server.json" ]] ||
        { echo "not a server of perf/others/: $2" >&2; exit 2; }
      named=${named:-others}; rest+=(--other "$2"); shift 2 ;;
    *) rest+=("$1"); shift ;;
  esac
done
set -- ${rest[@]+"${rest[@]}"}
root=$(cd "$(dirname "$0")" && pwd)
repo=shinagawa-web/twinx
reserved_ports=8053,8080-8199,8490-8499
rust_image=rust@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37

if [ "$(uname -s)" = Darwin ]; then
  vm=${VM:-twinx} vm_dir=${VM_DIR:-perf-run}
  # A plain name in the VM's home, so that emptying it can never reach outside it.
  if [[ ! "$vm_dir" =~ ^[A-Za-z0-9._-]+$ || "$vm_dir" == *..* || "$vm_dir" == . ]]; then
    echo "run.sh: VM_DIR must be a directory name in the VM's home, without / or ..: $vm_dir" >&2
    exit 2
  fi
  arch=$(limactl shell "$vm" uname -m)
else
  arch=$(uname -m)
fi
work=$root/work/$name/$arch
if [ -n "$pr$ref$binary$base$group$named" ]; then
  results=$work
else
  results=$root/results/$arch
fi
mkdir -p "$work" "$results"
out=${group:-${named:-$name}}.json

# Fetched with the local gh login; nothing inside the container reaches the network.
# Puts twinx at $2 (a tag or a commit): its release's binary in $work/$1, or its
# source in $work/$1.tar.gz. kind and at say which.
kind= at=
fetch() {
  local ref=$2 file=$work/$1
  kind=source at=$ref
  if [[ "$ref" == v* ]] && grep -qx "twinx-$ref-$arch-linux-gnu" <<<"$(gh release view "$ref" -R "$repo" --json assets -q '.assets[].name' 2>/dev/null)"; then
    kind=binary
  fi
  if [ "$(cat "$file.ref" 2>/dev/null)" != "$kind:$ref" ]; then
    rm -f "$file" "$file.ref"
    if [ "$kind" = binary ]; then
      gh release download "$ref" -R "$repo" -p "twinx-$ref-$arch-linux-gnu" -O "$file"
      chmod +x "$file"
    else
      gh api "repos/$repo/tarball/$ref" > "$file.tar.gz"
    fi
    echo "$kind:$ref" > "$file.ref"
  fi
}

if [ -n "$pr" ]; then
  head=$(gh pr view "$pr" -R "$repo" --json headRefOid -q .headRefOid)
  fetch twinx "$head"
  labels=(--twinx-label "#$pr ${head:0:7}")
elif [ -n "$ref" ]; then
  head=$(gh api "repos/$repo/commits/$ref" -q .sha)
  fetch twinx "$head"
  labels=(--twinx-label "$ref ${head:0:7}")
elif [ -n "$binary" ]; then
  install -m 755 "$binary" "$work/twinx"
  kind=binary at=$binary
  labels=(--twinx-label "$label")
else
  fetch twinx "$tag"
  labels=()
fi
twinx_kind=$kind twinx_at=$at base_kind=none base_at=none
if [[ "$base" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  fetch base "$base"
  base_kind=$kind base_at=$at labels+=(--base-label "$base")
elif [ -n "$base" ]; then
  head=$(gh api "repos/$repo/commits/$base" -q .sha)
  fetch base "$head"
  base_kind=$kind base_at=$at labels+=(--base-label "$base ${head:0:7}")
fi
set -- "$name" "$twinx_kind" "$twinx_at" "$base_kind" "$base_at" "$rust_image" "$reserved_ports" ${labels[@]+"${labels[@]}"} "$@"

inside='
set -euo pipefail
cd "$1"; name=$2; twinx_kind=$3; twinx_at=$4; base_kind=$5; base_at=$6; rust_image=$7; reserved_ports=$8; shift 8
work=work/$name/$(uname -m)
# Without fat LTO, twinx compiles in two thirds of the time, and its CPU per request is a
# few percent above that of a release build, which does not hide a scenario far above nginx.
# A tag is recorded, and a base is compared with, so with those it is built as it is released.
settings=release lto=()
case $base_kind:$name in
  none:pr-*|none:ref-*) settings=quick lto=(-e CARGO_PROFILE_RELEASE_LTO=false -e CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16) ;;
esac
# Builds the source in tarball $1 into binary $2, unless $2 was already built from it ($3, a commit)
# with the same settings.
# The registry and target/ are kept in perf/work/build, between runs and, by perf.yml, between
# jobs: only twinx itself is compiled again.
build() {
  [ -f "$2" ] && [ "$(cat "$2.built" 2>/dev/null)" = "$settings:$3" ] && return
  local src=$work/src-$(basename "$2") cache=work/build/$(uname -m)
  rm -rf "$src" && mkdir -p "$src" "$cache/cargo" "$cache/target"
  # Dated now (-m): cargo takes a source older than the last build in target/ as built.
  tar -xzmf "$1" -C "$src" --strip-components 1
  docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target "${lto[@]}" --tmpfs /tmp:rw,exec \
    -v "$PWD/$cache/cargo:/cargo" -v "$PWD/$cache/target:/target" -v "$PWD/$src:/src" -w /src \
    "$rust_image" cargo build --release --locked -q
  cp "$cache/target/release/twinx" "$2"
  echo "$settings:$3" > "$2.built"
}
binary=$work/twinx
[ "$twinx_kind" = binary ] || { build "$work/twinx.tar.gz" "$work/twinx-built" "$twinx_at"; binary=$work/twinx-built; }
mounts=(-v "$PWD/$binary:/twinx/twinx:ro") servers=(--twinx /twinx/twinx)
if [ "$base_kind" != none ]; then
  base=$work/base
  [ "$base_kind" = binary ] || { build "$work/base.tar.gz" "$work/base-built" "$base_at"; base=$work/base-built; }
  mounts+=(-v "$PWD/$base:/twinx/base:ro") servers+=(--base /twinx/base)
fi
rm -rf "$work/out" && mkdir -p "$work/out"
# Pushed by .github/workflows/perf-image.yml from main. Built here when it cannot be pulled:
# with no way to ghcr.io, or when perf/lib/Dockerfile or what it copies is not on main yet.
image=ghcr.io/shinagawa-web/twinx/perf:$(bash lib/image-tag.sh)
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null 2>&1 ||
  docker build -q -t "$image" lib >/dev/null
# Each other server adds its program to the image of the one before it.
before=
for a in "$@"; do
  if [ "$before" = --other ]; then
    docker build -q -t "twinx-perf-with-$a" --build-arg "PERF=$image" "others/$a" >/dev/null
    image=twinx-perf-with-$a
  fi
  before=$a
done
[ ! -d others ] || mounts+=(-v "$PWD/others:/others:ro")
caps=(); for a in "$@"; do [ "$a" != --profile ] || caps=(--cap-add PERFMON --cap-add SYS_PTRACE); done
# Loopback only. 1000 clients and their proxied connections need file
# descriptors, local ports and, up to v0.3.0, a thread per connection.
sysctls=(--sysctl net.ipv4.ip_local_port_range="1024 65535" --sysctl net.ipv4.ip_local_reserved_ports="$reserved_ports" --sysctl net.ipv4.tcp_tw_reuse=1)
network=(--network none "${sysctls[@]}")
if [ -n "$PERF_MTU" ]; then
  trap "docker rm -f twinx-perf-net twinx-perf-packets >/dev/null 2>&1 || true" EXIT
  docker run -d --name twinx-perf-net "${network[@]}" --cap-drop ALL "$image" sleep infinity >/dev/null
  network=(--network container:twinx-perf-net)
  docker run --rm "${network[@]}" --user 0 --cap-drop ALL --cap-add NET_ADMIN "$image" \
    sh -c "ip link set lo mtu $PERF_MTU && ip link show lo" | tee "$work/out/loopback.txt"
  grep -q " mtu $PERF_MTU " "$work/out/loopback.txt"
fi
if [ -n "$PERF_PACKETS" ]; then
  docker run -d --name twinx-perf-packets --stop-signal SIGTERM "${network[@]}" --user 0 --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW "$image" \
    taskset -c "$(($(nproc) - 1))" python3 /perf/packets.py nginx=8080 twinx=8082 h2o=8140 >/dev/null
  for _ in $(seq 50); do docker logs twinx-perf-packets 2>&1 | grep -q listening && break; sleep 0.1; done
fi
docker run --rm "${network[@]}" --user "$(id -u):$(id -g)" --cap-drop ALL "${caps[@]}" --security-opt no-new-privileges \
  --memory 4g --pids-limit 32768 --ulimit nofile=65536:65536 \
  --tmpfs /work:rw,exec,size=2g \
  "${mounts[@]}" -v "$PWD/$work/out:/results" \
  "$image" python3 /perf/bench.py "${servers[@]}" \
  --tag "$name" --out "/results/$name.json" "$@"
if [ -n "$PERF_PACKETS" ]; then
  docker stop -t 30 twinx-perf-packets >/dev/null
  docker logs twinx-perf-packets 2>"$work/out/packets.log" >"$work/out/packets.json"
  cat "$work/out/packets.log"; python3 -m json.tool "$work/out/packets.json" >/dev/null
fi
'

if [ "$(uname -s)" = Darwin ]; then
  limactl shell "$vm" -- bash -c 'rm -rf ~/"$0"/lib && mkdir -p ~/"$0"' "$vm_dir"
  (cd "$root" && { git ls-files -z -co --exclude-standard -- . ':!results' | while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done
                   for f in "work/$name/$arch/"{twinx,twinx.tar.gz,base,base.tar.gz}; do
                     [ -f "$f" ] && printf '%s\0' "$f"; done; true; } |
     COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf - 2>/dev/null) |
    limactl shell "$vm" -- bash -c 'tar -C ~/"$0" -xf -' "$vm_dir"
  set +e
  limactl shell "$vm" -- bash -c 'cd ~/"$1" && s=$0 && shift && bash -c "$s" bash "$PWD" "$@"' "$inside" "$vm_dir" "$@"
  rc=$?
  set -e
  limactl shell "$vm" -- bash -c 'cat ~/"$2"/work/"$0"/"$1"/out/"$0".json' "$name" "$arch" "$vm_dir" > "$results/$out"
else
  set +e
  bash -c "$inside" bash "$root" "$@"
  rc=$?
  set -e
  cp "$work/out/$name.json" "$results/$out"
fi
if [ "$results" = "$work" ]; then
  echo "wrote $results/$out"
fi
exit "$rc"
