#!/usr/bin/env bash
# Wait until main's results for BASE (judge.sh baseline, as baseline.yml saves them in
# the cache under nginx-tests-unit-<commit>) are there, and write commit=<sha> to
# $GITHUB_OUTPUT: the main commit whose results the judge compares with. Run by
# judge.yml after the pull request's own measurement, when the cache had no results
# for BASE yet.
#
#   - Results for BASE in the cache: BASE.
#   - Every baseline.yml run on BASE finished without saving them (one failed; or they
#     succeeded, were cancelled, timed out or did not start, and nothing is saved
#     GRACE_SECONDS later), so they never come: the newest older main commit (first
#     parent) that has results, so that a pull request that fixes such a main can
#     still pass. The comment names it.
#   - Nothing after WAIT_CAP seconds, or ERROR_SECONDS of failed calls to GitHub in a row:
#     a failed verdict, "re-run the judge".
#
# Environment: BASE, JUDGE_DIR, GH_TOKEN (actions: read), GH_REPO; WAIT_CAP and
# WAIT_INTERVAL in seconds. Run in a checkout of main with its history.
set -euo pipefail

OUT="$JUDGE_DIR/out"
CAP=${WAIT_CAP:-600}
INTERVAL=${WAIT_INTERVAL:-5}
PREFIX=nginx-tests-unit-
# In seconds, so that they hold whatever the interval; counted below in polls.
GRACE_SECONDS=50
ERROR_SECONDS=125
GRACE=$(((GRACE_SECONDS + INTERVAL - 1) / INTERVAL))
MAX_ERRORS=$(((ERROR_SECONDS + INTERVAL - 1) / INTERVAL))
SHORT=${BASE:0:7}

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
  echo "Comparing with main's results for ${1:0:7}"
  echo "commit=$1" >> "$GITHUB_OUTPUT"
  exit 0
}

# baseline.yml finished on BASE without saving its results ($1 says how): the newest
# older main commit in $saved stands in.
fall_back() {
  local commit
  while read -r commit; do
    if grep -qxF "$commit" <<<"$saved"; then
      found "$commit"
    fi
  done < <(git rev-list --first-parent --max-count 200 "$BASE^")
  not_ready "baseline.yml $1 on main \`$SHORT\`, and no older main commit has saved results; re-run the judge once main's results are saved."
}

deadline=$((SECONDS + CAP))
errors=0   # failed calls to GitHub in a row
finished=0 # polls in a row that saw every run on BASE finished and nothing saved
while :; do
  # Each list is captured before grep reads it: grep -q stops at the first match, and
  # under pipefail the writer's SIGPIPE would fail the pipeline and miss the match.
  if saved=$(saved_commits) \
    && runs=$(gh run list --workflow baseline.yml --commit "$BASE" --limit 20 \
      --json status,conclusion --jq '.[] | "\(.status) \(.conclusion)"'); then
    errors=0
  else
    errors=$((errors + 1))
    echo "Could not ask GitHub about main's results ($errors in a row)" >&2
    if [ "$errors" -ge "$MAX_ERRORS" ]; then
      not_ready "Could not ask GitHub for main's results for \`$SHORT\` ($MAX_ERRORS failures in a row); re-run the judge."
    fi
  fi
  if [ "$errors" -eq 0 ]; then
    if grep -qxF "$BASE" <<<"$saved"; then
      found "$BASE"
    fi
    # One line per baseline.yml run on BASE: its status and conclusion.
    echo "baseline.yml on $SHORT: $(echo "${runs:-no run yet}" | tr '\n' ';')"
    if [ -n "$runs" ] && ! grep -qv '^completed ' <<<"$runs"; then
      # Every run on BASE finished. One failed and none succeeded: main at BASE does
      # not build or measure, and its results will never be saved.
      if ! grep -qx 'completed success' <<<"$runs" && grep -qx 'completed failure' <<<"$runs"; then
        fall_back failed
      fi
      # Otherwise (success, cancelled, timed_out, startup_failure) the cache may lag
      # behind a run that saved them: GRACE more polls, then they are not coming.
      finished=$((finished + 1))
      if [ "$finished" -gt "$GRACE" ]; then
        fall_back "finished ($(sed 's/^completed //' <<<"$runs" | sort -u | paste -sd , -)) without saving results"
      fi
    else
      finished=0
    fi
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    if [ "$finished" -gt 0 ] && [ "$errors" -eq 0 ]; then
      fall_back "finished without saving results"
    fi
    not_ready "main's results for \`$SHORT\` are not ready (baseline.yml did not save them within $((CAP / 60)) minutes); re-run the judge."
  fi
  sleep "$INTERVAL"
done
