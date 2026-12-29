#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd) twinx=$(realpath "$1") out=$(realpath "$2") round=$3 what=$4
image=ghcr.io/shinagawa-web/twinx/perf:$(cd "$here/.." && bash lib/image-tag.sh)
servers=(--twinx /s/twinx)
[ "$what" = real ] || servers=(--twinx /s/ways --base /s/ways)
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \
  -e ROUND="$round" --memory 4g --tmpfs /work:rw,exec,size=2g \
  -v "$twinx:/s/twinx:ro" -v "$here/target/release/tls-ways:/s/ways:ro" -v "$here/scenarios.py:/perf/scenarios/ways.py:ro" -v "$out:/results" \
  "$image" python3 /perf/bench.py "${servers[@]}" --tag ways --out "/results/$what-$round.json" --quick --only "${5:-^$what,}"
