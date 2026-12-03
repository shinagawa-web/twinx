#!/usr/bin/env bash
# Wait until main's results for BASE (judge.sh baseline, as baseline.yml saves them in
# the cache under nginx-tests-unit-<commit>) are there, and write commit=<sha> to
# $GITHUB_OUTPUT: the main commit whose results the judge compares with. Run by
# judge.yml after the pull request's own measurement, when the cache had no results
# for BASE yet.
#
#   - Results for BASE in the cache: BASE.
#   - baseline.yml failed on BASE (main does not build or measure), so they never
#     come: the newest older main commit (first parent) that has results, so that a
#     pull request that fixes such a main can still pass. The comment names it.
#   - Nothing after WAIT_CAP seconds: a failed verdict, "re-run the judge".
#
# Environment: BASE, JUDGE_DIR, GH_TOKEN (actions: read), GH_REPO; WAIT_CAP and
# WAIT_INTERVAL in seconds. Run in a checkout of main with its history.
set -euo pipefail

OUT="$JUDGE_DIR/out"
CAP=${WAIT_CAP:-600}
INTERVAL=${WAIT_INTERVAL:-25}
PREFIX=nginx-tests-unit-

# The commits main's results are saved for; only main's caches, which the judge may restore.
saved_commits() {
  gh cache list --ref refs/heads/main --key "$PREFIX" --limit 1000 --json key --jq '.[].key' \
    | sed -n "s/^$PREFIX//p"
}

not_ready() {
  mkdir -p "$OUT"
  printf '## judge: fail\n\n%s\n' "$1" > "$OUT/comment.md"
  python3 -I -c 'import json, sys; print(json.dumps({"passed": False, "problems": [sys.argv[1]]}))' "$1" \
    > "$OUT/verdict.json"
  echo "$1" >&2
  exit 1
}

found() {
  echo "Comparing with main's results for $1"
  echo "commit=$1" >> "$GITHUB_OUTPUT"
  exit 0
}

deadline=$((SECONDS + CAP))
while :; do
  if saved_commits | grep -qxF "$BASE"; then
    found "$BASE"
  fi
  # One line per baseline.yml run on BASE: its status and conclusion.
  runs=$(gh run list --workflow baseline.yml --commit "$BASE" --limit 20 \
    --json status,conclusion --jq '.[] | "\(.status) \(.conclusion)"')
  echo "baseline.yml on $BASE: $(echo "${runs:-no run yet}" | tr '\n' ';')"
  # Every run on BASE finished, none succeeded and one failed: main at BASE does not
  # build or measure, and its results will never be saved.
  if [ -n "$runs" ] && ! grep -qv '^completed ' <<<"$runs" && ! grep -qx 'completed success' <<<"$runs" \
    && grep -qx 'completed failure' <<<"$runs"; then
    saved=$(saved_commits)
    while read -r commit; do
      if grep -qxF "$commit" <<<"$saved"; then
        found "$commit"
      fi
    done < <(git rev-list --first-parent --max-count 200 "$BASE^")
    not_ready "baseline.yml failed on main \`${BASE:0:7}\`, and no older main commit has saved results; re-run the judge once main's results are saved."
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    not_ready "main's results for \`${BASE:0:7}\` are not ready (baseline.yml did not save them within $((CAP / 60)) minutes); re-run the judge."
  fi
  sleep "$INTERVAL"
done
