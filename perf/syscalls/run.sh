#!/usr/bin/env bash
set -euo pipefail
twinx=$(realpath "${1:?usage: perf/syscalls/run.sh <twinx binary> <empty output directory> [part of a scenario name]...}")
out=$(realpath "${2:?an output directory}")
shift 2
chmod a+rwx "$out"
here=$(cd "$(dirname "$0")" && pwd)
image=ghcr.io/shinagawa-web/twinx/perf:$(bash "$here/../lib/image-tag.sh")
strace=$(command -v strace)
libs=()
while read -r name path; do libs+=(-v "$(realpath "$path"):$path:ro"); done < <(ldd "$strace" | awk '$1 ~ /unwind|lzma/ { print $1, $3 }')
exec docker run --rm --network none --user 1000:1000 --cap-drop ALL --cap-add SYS_PTRACE \
  --sysctl net.ipv4.tcp_tw_reuse=1 --tmpfs /work:rw,exec,size=1g,mode=777 \
  -v "$strace:/usr/bin/strace:ro" "${libs[@]}" -v "$twinx:/x/twinx:ro" -v "$here/calls.py:/x/calls.py:ro" -v "$out:/out" \
  "$image" python3 /x/calls.py "$@"
