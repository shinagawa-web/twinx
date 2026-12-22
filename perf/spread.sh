#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
label=${1:?usage: perf/spread.sh <label>}
if ! docker info >/dev/null 2>&1; then
  rm -f /var/run/docker.pid /var/run/docker.sock /var/run/docker/containerd/containerd.pid /run/docker/containerd/containerd.pid \
    /var/run/docker/containerd/containerd.sock /var/run/docker/containerd/containerd.sock.ttrpc /var/run/docker/containerd/containerd-debug.sock
  nohup dockerd >/tmp/dockerd.log 2>&1 &
  for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
fi
out=perf/spread/$label
mkdir -p "$out"
ulimit -Hn > "$out/nofile.txt"
{ date -u +%FT%TZ; uname -r -m; nproc; lscpu; grep -m1 microcode /proc/cpuinfo || true; free -m; head -1 /proc/stat; } > "$out/machine.txt"
names=()
while IFS= read -r n; do names+=(--scenario "$n"); done < perf/spread.txt
perf/run.sh v0.15.0 "${names[@]}" 2>&1 | tee "$out/log.txt"
cp "perf/work/v0.15.0/$(uname -m)/scenarios.json" "$out/result.json"
{ date -u +%FT%TZ; head -1 /proc/stat; } >> "$out/machine.txt"
