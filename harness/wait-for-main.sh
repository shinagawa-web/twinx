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
# The requests share the token's rate limit with every other judge waiting at the same
# time, so each poll asks only for BASE's own cache key (one short page), and for
# baseline.yml's runs only every RUNS_SECONDS: at most about 135 requests in a 600 s
# wait at a 5 s interval. A rate-limited answer is waited out, never counted as a
# failed call.
#
# Environment: BASE, JUDGE_DIR, GH_TOKEN (actions: read), GH_REPO; WAIT_CAP and
# WAIT_INTERVAL in seconds. Run in a checkout of main with its history.
set -euo pipefail

OUT="$JUDGE_DIR/out"
CAP=${WAIT_CAP:-600}
INTERVAL=${WAIT_INTERVAL:-5}
PREFIX=nginx-tests-unit-
# In seconds, so that they hold whatever the interval; errors are counted below in polls.
GRACE_SECONDS=50
ERROR_SECONDS=125
RUNS_SECONDS=60   # how often to ask for baseline.yml's runs on BASE
LIMITED_SECONDS=30 # the wait after a rate-limited answer
MAX_ERRORS=$(((ERROR_SECONDS + INTERVAL - 1) / INTERVAL))
SHORT=${BASE:0:7}
ERR=$(mktemp)
trap 'rm -f "$ERR"' EXIT

# Run "$@" and put its output in the variable $1 names. Returns 0 on success, 2 when
# GitHub refused for its rate limit (wait and ask again), 1 on any other failure.
ask() {
  local var=$1 out rc=0
  shift
  out=$("$@" 2>"$ERR") || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf -v "$var" '%s' "$out"
    return 0
  fi
  cat "$ERR" >&2
  if grep -qiE 'rate limit|HTTP 429' "$ERR"; then
    return 2
  fi
  return 1
}

# The cache key of main's results for BASE, if saved: one short page.
base_keys() {
  gh cache list --ref refs/heads/main --key "$PREFIX$BASE" --limit 100 --json key --jq '.[].key'
}

# The commits main's results are saved for; only main's caches, which the judge may
# restore. Several pages, so asked only to fall back.
saved_commits() {
  gh cache list --ref refs/heads/main --key "$PREFIX" --limit 1000 --json key --jq '.[].key' \
    | sed -n "s/^$PREFIX//p"
}

# One line per baseline.yml run on BASE: its status and conclusion.
base_runs() {
  gh run list --workflow baseline.yml --commit "$BASE" --limit 20 \
    --json status,conclusion --jq '.[] | "\(.status) \(.conclusion)"'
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
# older main commit with saved results stands in. When the list of saved results
# cannot be had, returns ask's status for the loop to ask again.
fall_back() {
  local commit saved
  ask saved saved_commits || return
  while read -r commit; do
    if grep -qxF "$commit" <<<"$saved"; then
      found "$commit"
    fi
  done < <(git rev-list --first-parent --max-count 200 "$BASE^")
  not_ready "baseline.yml $1 on main \`$SHORT\`, and no older main commit has saved results; re-run the judge once main's results are saved."
}

deadline=$((SECONDS + CAP))
errors=0       # polls in a row with a failed call to GitHub, rate limits aside
runs=""        # the last answer of base_runs
runs_at=""     # when base_runs last answered
finished_at="" # when every run on BASE was first seen finished, with nothing saved
while :; do
  status=0 # 0: every call of this poll answered; 1: one failed; 2: one was rate-limited
  # Each answer is captured before grep reads it: grep -q stops at the first match, and
  # under pipefail the writer's SIGPIPE would fail the pipeline and miss the match.
  ask keys base_keys || status=$?
  if [ "$status" -eq 0 ] && grep -qxF "$PREFIX$BASE" <<<"$keys"; then
    found "$BASE"
  fi
  if [ "$status" -eq 0 ] && { [ -z "$runs_at" ] || [ $((SECONDS - runs_at)) -ge "$RUNS_SECONDS" ]; }; then
    if ask runs base_runs; then
      runs_at=$SECONDS
      echo "baseline.yml on $SHORT: $(echo "${runs:-no run yet}" | tr '\n' ';')"
      if [ -n "$runs" ] && ! grep -qv '^completed ' <<<"$runs"; then
        # Every run on BASE finished. One failed and none succeeded: main at BASE does
        # not build or measure, and its results will never be saved.
        if ! grep -qx 'completed success' <<<"$runs" && grep -qx 'completed failure' <<<"$runs"; then
          fall_back failed || status=$?
        fi
        finished_at=${finished_at:-$SECONDS}
      else
        finished_at=""
      fi
    else
      status=$?
    fi
  fi
  # Otherwise (success, cancelled, timed_out, startup_failure) the cache may lag behind
  # a run that saved them: GRACE_SECONDS more of polls, then they are not coming.
  if [ "$status" -eq 0 ] && [ -n "$finished_at" ] && [ $((SECONDS - finished_at)) -ge "$GRACE_SECONDS" ]; then
    fall_back "finished ($(sed 's/^completed //' <<<"$runs" | sort -u | paste -sd , -)) without saving results" \
      || status=$?
  fi
  wait=$INTERVAL
  case $status in
    0) errors=0 ;;
    1)
      errors=$((errors + 1))
      echo "Could not ask GitHub about main's results ($errors in a row)" >&2
      if [ "$errors" -ge "$MAX_ERRORS" ]; then
        not_ready "Could not ask GitHub for main's results for \`$SHORT\` ($MAX_ERRORS failures in a row); re-run the judge."
      fi
      ;;
    2)
      echo "GitHub's rate limit; asking again in $LIMITED_SECONDS s" >&2
      wait=$LIMITED_SECONDS
      ;;
  esac
  if [ "$SECONDS" -ge "$deadline" ]; then
    if [ -n "$finished_at" ] && [ "$status" -eq 0 ]; then
      fall_back "finished without saving results" || true
    fi
    # The last answer was the rate limit: whether the results are saved is not known.
    if [ "$status" -eq 2 ]; then
      not_ready "GitHub's rate limit kept the judge from asking for main's results for \`$SHORT\` at the end of its $((CAP / 60))-minute wait; re-run the judge."
    fi
    not_ready "main's results for \`$SHORT\` are not ready (baseline.yml did not save them within $((CAP / 60)) minutes); re-run the judge."
  fi
  if [ "$wait" -gt $((deadline - SECONDS)) ]; then
    wait=$((deadline - SECONDS))
  fi
  sleep "$wait"
done
