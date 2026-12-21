#!/usr/bin/env bash
set -euo pipefail

REPO="shinagawa-web/twinx"
HOURS="${1:-3}"
case "$HOURS" in
  ''|*[!0-9]*) echo "usage: $0 [HOURS]" >&2; exit 2 ;;
esac

NOW_EPOCH=$(date -u +%s)
SINCE_EPOCH=$((NOW_EPOCH - HOURS * 3600))
SINCE=$(date -u -r "$SINCE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$SINCE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

export REPO WORK

pulls_since() {
  local sort="$1" out="$2" page=1
  : > "$WORK/$out.lines"
  while [ "$page" -le 20 ]; do
    gh api "repos/$REPO/pulls?state=all&sort=$sort&direction=desc&per_page=100&page=$page" > "$WORK/pulls_page.json"
    jq -c --arg since "$SINCE" --arg f "${sort}_at" \
      '.[] | select(.[$f] >= $since) | {number, headRefName: .head.ref, headRefOid: .head.sha}' \
      "$WORK/pulls_page.json" >> "$WORK/$out.lines"
    [ "$(jq 'length' "$WORK/pulls_page.json")" -lt 100 ] && break
    [[ "$(jq -r --arg f "${sort}_at" '.[-1][$f]' "$WORK/pulls_page.json")" < "$SINCE" ]] && break
    page=$((page + 1))
  done
  jq -s '.' "$WORK/$out.lines" > "$WORK/$out.json"
}

pulls_since created prs_opened
pulls_since updated pr_heads
gh api --paginate "repos/$REPO/pulls?state=open&per_page=100" \
  --jq '.[] | {number, title, url: .html_url, createdAt: .created_at}' \
  | jq -s '.' > "$WORK/open_prs.json"

gh api --paginate "repos/$REPO/actions/runs?event=pull_request&created=>=$SINCE&per_page=100" \
  --jq '.workflow_runs[] | {id, name, head_sha, head_branch, status, conclusion, created_at, run_started_at, updated_at, html_url, prs: [.pull_requests[].number]}' \
  | jq -s '.' > "$WORK/pr_runs.json"

gh api "repos/$REPO/actions/runs?branch=main&status=completed&per_page=100" \
  --jq '[.workflow_runs[] | {name, conclusion, html_url, updated_at, created_at}]' > "$WORK/main_runs.json"

python3 - "$WORK" "$SINCE_EPOCH" "$NOW_EPOCH" > "$WORK/slow_heads.json" <<'PY'
import json, sys
from datetime import datetime
work, since, now = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def ts(s):
    return int((datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ") - datetime(1970, 1, 1)).total_seconds())
runs = json.load(open(f"{work}/pr_runs.json"))
pr_heads = json.load(open(f"{work}/pr_heads.json"))
by_sha = {p["headRefOid"]: p["number"] for p in pr_heads}
by_branch = {}
for p in sorted(pr_heads, key=lambda p: p["number"]):
    by_branch[p["headRefName"]] = p["number"]
for r in runs:
    if not r["prs"]:
        n = by_sha.get(r["head_sha"]) or by_branch.get(r["head_branch"])
        if n:
            r["prs"] = [n]
json.dump(runs, open(f"{work}/pr_runs.json", "w"))
heads = {}
for r in runs:
    heads.setdefault(r["head_sha"], []).append(r)
out = []
for sha, rs in heads.items():
    if any(r["status"] != "completed" for r in rs):
        continue
    first = min(ts(r["created_at"]) for r in rs)
    last = max(ts(r["updated_at"]) for r in rs)
    if first < since or last > now:
        continue
    secs = last - first
    if secs <= 120:
        continue
    prs = sorted({p for r in rs for p in r["prs"]})
    out.append({
        "pr": prs[0] if len(prs) == 1 else (prs or None),
        "branch": rs[0]["head_branch"],
        "sha": sha,
        "seconds": secs,
        "runs": [{"id": r["id"], "workflow": r["name"], "url": r["html_url"], "conclusion": r["conclusion"],
                  "seconds": ts(r["updated_at"]) - ts(r["created_at"])} for r in rs],
    })
out.sort(key=lambda h: -h["seconds"])
json.dump(out, sys.stdout)
PY

for id in $(jq -r '.[].runs[].id' "$WORK/slow_heads.json"); do
  gh api "repos/$REPO/actions/runs/$id/jobs?per_page=100" \
    --jq "[.jobs[] | select(.started_at != null and .completed_at != null) | {run: $id, name, started_at, completed_at}]" \
    > "$WORK/jobs_$id.json" || echo '[]' > "$WORK/jobs_$id.json"
done

failed_jobs() {
  local out run job name
  [[ "$1" =~ ^[0-9]+$ ]] || return 0
  out=$(gh api "repos/$REPO/actions/runs/$1/jobs?filter=latest&per_page=100" \
    --jq '.jobs[] | select(.conclusion == "failure") | [.run_id, .id, .name] | @tsv' 2>/dev/null) || return 0
  while IFS=$'\t' read -r run job name; do
    [[ "$run" =~ ^[0-9]+$ && "$job" =~ ^[0-9]+$ ]] && printf '%s\t%s\t%s\n' "$run" "$job" "$name"
  done <<< "$out"
  return 0
}

job_log() {
  local run job name
  IFS=$'\t' read -r run job name <<< "$1"
  [[ "$run" =~ ^[0-9]+$ && "$job" =~ ^[0-9]+$ ]] || return 0
  if gh api "repos/$REPO/actions/jobs/$job/logs" > "$WORK/raw_${job}.txt" 2>/dev/null; then
    awk -v n="$name" '{print n "\t" n "\t" $0}' "$WORK/raw_${job}.txt" > "$WORK/joblog_${run}_${job}.txt"
  else
    printf '%s\t%s\t\n' "$name" "$name" > "$WORK/joblog_${run}_${job}.txt"
  fi
  rm -f "$WORK/raw_${job}.txt"
}

export -f failed_jobs job_log

jq -r '.[] | select(.status == "completed" and .conclusion == "failure") | .id' "$WORK/pr_runs.json" \
  | xargs -r -n 1 -P 4 bash -c 'failed_jobs "$1"' _ > "$WORK/failed_jobs.tsv"

tr '\n' '\0' < "$WORK/failed_jobs.tsv" | xargs -0 -r -n 1 -P 4 bash -c 'job_log "$1"' _

for run in $(cut -f 1 "$WORK/failed_jobs.tsv" | sort -u); do
  cat "$WORK"/joblog_"$run"_*.txt > "$WORK/log_$run.txt" 2>/dev/null || true
done

python3 - "$WORK" "$HOURS" <<'PY'
import json, os, re, sys
from datetime import datetime
work, hours = sys.argv[1], int(sys.argv[2])
def ts(s):
    return (datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ") - datetime(1970, 1, 1)).total_seconds()
load = lambda n: json.load(open(os.path.join(work, n)))

runs = load("pr_runs.json")
slow = load("slow_heads.json")
for h in slow:
    jobs = []
    for r in h["runs"]:
        p = os.path.join(work, f"jobs_{r['id']}.json")
        if os.path.exists(p):
            for j in json.load(open(p)):
                jobs.append({"name": f"{r['workflow']} / {j['name']}", "seconds": int(ts(j["completed_at"]) - ts(j["started_at"]))})
        del r["id"]
    h["slowest_jobs"] = sorted(jobs, key=lambda j: -j["seconds"])[:3]

bom = chr(0xFEFF)
ansi = re.compile(r"\x1b\[[0-9;]*m")
stamp = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ?")
cargo_fail = re.compile(r"^test (\S+) \.\.\. FAILED")
prove_fail = re.compile(r"^(\S+\.t)\s+\.+\s*(Failed|Dubious|failed)")
not_ok = re.compile(r"^(\S+\.t)\s+.*\bnot ok\b")
quoted = re.compile(r'^"([^"]+)",?$')

def parse(text):
    names, jobs = [], []
    in_failures = False
    in_failing = False
    for raw in text.splitlines():
        parts = raw.split("\t", 2)
        if len(parts) < 3:
            continue
        job = parts[1]
        line = stamp.sub("", ansi.sub("", parts[2]).lstrip(bom)).strip()
        if job not in jobs:
            jobs.append(job)
        m = cargo_fail.match(line)
        if m:
            names.append(m.group(1)); continue
        if line == "failures:":
            in_failures = True; continue
        if in_failures:
            if not line or line.startswith("test result:") or line.startswith("error:"):
                in_failures = False
            elif re.match(r"^[\w:]+$", line):
                names.append(line)
            continue
        m = prove_fail.match(line) or not_ok.match(line)
        if m:
            names.append(m.group(1)); continue
        if line == '"failing": [':
            in_failing = True; continue
        if in_failing:
            m = quoted.match(line)
            if m:
                names.append(m.group(1))
            else:
                in_failing = False
    return list(dict.fromkeys(names)), jobs

fails = {}
mass = []
for r in runs:
    if r["status"] != "completed" or r["conclusion"] != "failure":
        continue
    p = os.path.join(work, f"log_{r['id']}.txt")
    text = open(p, errors="replace").read() if os.path.exists(p) else ""
    names, jobs = parse(text)
    if not names:
        names = [f"job: {r['name']} / {j}" for j in jobs] or [f"workflow: {r['name']}"]
    if len(names) > 20:
        mass.append({"prs": r["prs"] or [r["head_branch"]], "run": r["html_url"], "failed_count": len(names), "first": names[:5]})
        continue
    for n in names:
        f = fails.setdefault(n, {"name": n, "prs": set(), "runs": []})
        f["prs"].update(r["prs"] or [r["head_branch"]])
        f["runs"].append(r["html_url"])
failures = []
for f in fails.values():
    prs = sorted(f["prs"], key=str)
    failures.append({"name": f["name"], "prs": prs, "runs": f["runs"], "flaky": len(prs) >= 2})
failures.sort(key=lambda f: (-len(f["prs"]), -len(f["runs"]), f["name"]))

latest = {}
for r in load("main_runs.json"):
    if r["conclusion"] in ("cancelled", "skipped"):
        continue
    cur = latest.get(r["name"])
    if cur is None or r["updated_at"] > cur["updated_at"]:
        latest[r["name"]] = r
main_list = [{"workflow": r["name"], "conclusion": r["conclusion"], "url": r["html_url"], "finishedAt": r["updated_at"]}
             for r in sorted(latest.values(), key=lambda r: r["name"])]

print(json.dumps({
    "window_hours": hours,
    "prs_opened": len(load("prs_opened.json")),
    "open_prs": sorted(load("open_prs.json"), key=lambda p: p["number"]),
    "ci_slow": slow,
    "failures": failures,
    "mass_failures": mass,
    "main": {"workflows": main_list, "red": any(r["conclusion"] == "failure" for r in main_list)},
}, indent=2))
PY
