#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
usage='usage: perf/soak.sh build <source directory> <binary>, or perf/soak.sh run <binary> <steady|churn|reload> <seconds> <output directory>'
common=(--rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges)
case "${1:-}" in
  build)
    src=$(realpath "${2:?$usage}") out=${3:?$usage}
    image=$(sed -n 's/^rust_image=//p' "$root/run.sh")
    cache=$root/work/build/$(uname -m)
    mkdir -p "$cache/cargo" "$cache/target"
    docker run "${common[@]}" -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target --tmpfs /tmp:rw,exec \
      -v "$cache/cargo:/cargo" -v "$cache/target:/target" -v "$src:/src" -w /src \
      "$image" cargo build --release --locked -q
    cp "$cache/target/release/twinx" "$out"
    ;;
  run)
    binary=$(realpath "${2:?$usage}") load=${3:?$usage} seconds=${4:?$usage}
    mkdir -p "${5:?$usage}" && out=$(realpath "$5")
    image=ghcr.io/shinagawa-web/twinx/perf:$(bash "$root/lib/image-tag.sh")
    docker pull -q "$image" || docker build -q -t "$image" "$root/lib"
    ports=$(sed -n 's/^reserved_ports=//p' "$root/run.sh")
    docker run "${common[@]}" --network none --memory 4g --pids-limit 32768 --ulimit nofile=65536:65536 \
      --sysctl net.ipv4.ip_local_port_range="1024 65535" --sysctl net.ipv4.ip_local_reserved_ports="$ports" \
      -e RELOAD_EVERY="${RELOAD_EVERY:-60}" --sysctl net.ipv4.tcp_tw_reuse=1 --tmpfs /work:rw,exec,size=2g \
      -v "$binary:/twinx/twinx:ro" -v "$root/lib/soak.py:/perf/soak.py:ro" -v "$out:/results" \
      "$image" python3 /perf/soak.py --twinx /twinx/twinx --load "$load" --seconds "$seconds" --out /results
    ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
