#!/usr/bin/env bash
# usage: bench/run.sh <name>=<binary> <name>=<binary> [rounds] [seconds]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
a=${1:?usage: bench/run.sh <name>=<binary> <name>=<binary> [rounds] [seconds]}
b=${2:?usage: bench/run.sh <name>=<binary> <name>=<binary> [rounds] [seconds]}
rounds=${3:-3}
seconds=${4:-8}
work=${WORK:-$(mktemp -d)}
out=$work/results.jsonl
cpus=$(nproc)
server_cpu=0
upstream_cpu=1
load_cpus=2-$((cpus - 1))
[ "$cpus" -ge 4 ] || { server_cpu=0; upstream_cpu=0; load_cpus=1-$((cpus - 1)); }

mkdir -p "$work/html" "$work/logs" "$work/conf"
head -c 1024 /dev/urandom | base64 -w 0 | head -c 1024 > "$work/html/small.html"
head -c $((1024 * 1024)) /dev/urandom > "$work/html/1m.bin"
sed "s|@PREFIX@|$work|g" "$here/twinx.conf" > "$work/conf/twinx.conf"
sed "s|@PREFIX@|$work|g" "$here/upstream.conf" > "$work/conf/upstream.conf"
: > "$out"

wait_port() {
  for _ in $(seq 100); do
    curl -s -o /dev/null "http://127.0.0.1:$1/" && return 0
    sleep 0.1
  done
  echo "nothing answers on port $1" >&2
  return 1
}

taskset -c "$upstream_cpu" nginx -p "$work/" -c "$work/conf/upstream.conf" -e "$work/logs/upstream-error.log" &
upstream=$!
trap 'kill $upstream 2>/dev/null || true' EXIT
wait_port 8081

measure() {
  local name=$1 binary=$2 round=$3
  taskset -c "$server_cpu" "$binary" -p "$work/" -c "$work/conf/twinx.conf" -e "$work/logs/error.log" &
  local server=$!
  wait_port 8080
  curl -sf -o /dev/null http://127.0.0.1:8080/small.html
  curl -sf -o /dev/null http://127.0.0.1:8080/1m.bin
  curl -sf -o /dev/null http://127.0.0.1:8080/proxy/
  while IFS=$'\t' read -r scenario connections path header; do
    local threads=$((connections < 2 ? connections : 2))
    local args=(-t "$threads" -c "$connections" -d "${seconds}s" --timeout 5s -s "$here/../perf/lib/report.lua")
    [ -z "$header" ] || args+=(-H "$header")
    local line
    line=$(taskset -c "$load_cpus" wrk "${args[@]}" "http://127.0.0.1:8080$path" | grep '^{' | tail -1 || true)
    [ -n "$line" ] || line='{"error":"wrk printed no result"}'
    jq -c --arg s "$scenario" --arg n "$name" --argjson r "$round" '. + {scenario: $s, binary: $n, round: $r}' <<<"$line" >> "$out"
    echo "round $round, $name, $scenario: $(jq -r '.requests // .error' <<<"$line") requests"
  done < "$here/scenarios.tsv"
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8080/ || break; sleep 0.1; done
}

for round in $(seq "$rounds"); do
  if [ $((round % 2)) -eq 1 ]; then order=("$a" "$b"); else order=("$b" "$a"); fi
  for pair in "${order[@]}"; do
    measure "${pair%%=*}" "${pair#*=}" "$round"
  done
done

python3 "$here/summary.py" "$out" "${a%%=*}" "${b%%=*}" "$rounds" "$seconds" "$(nproc)"
