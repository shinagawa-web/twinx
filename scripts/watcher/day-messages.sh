#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(dirname "$(git -C "$SCRIPT_DIR" rev-parse --path-format=absolute --git-common-dir)")"
TRANSCRIPTS="${WATCHER_TRANSCRIPTS:-$HOME/.claude/projects/$(printf '%s' "$REPO_ROOT" | tr '/' '-')}"
DAY=""
EXCLUDE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --exclude) EXCLUDE="${2:-}"; shift 2 ;;
    *) DAY="$1"; shift ;;
  esac
done
if [ -z "$DAY" ]; then
  DAY=$(TZ=Asia/Tokyo date -v-1d +%Y-%m-%d 2>/dev/null || TZ=Asia/Tokyo date -d yesterday +%Y-%m-%d)
fi
exec python3 -I - "$TRANSCRIPTS" "$DAY" "$EXCLUDE" <<'PY'
import sys, os, json, re, glob
from datetime import datetime, timedelta, timezone
d, day, exclude = sys.argv[1], sys.argv[2], sys.argv[3]
jst = timezone(timedelta(hours=9))
paste = re.compile(r"<pasted_content[^>]*>(.*?)</pasted_content[^>]*>", re.S)
def text_of(m):
    c = (m.get("message") or {}).get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") == "text")
    return ""
def when(m):
    t = m.get("timestamp")
    if not t:
        return None
    try:
        return datetime.fromisoformat(t.replace("Z", "+00:00")).astimezone(jst)
    except ValueError:
        return None
sessions = []
for path in glob.glob(os.path.join(d, "*.jsonl")):
    sid = os.path.basename(path)[:-6]
    if exclude and sid.startswith(exclude):
        continue
    blocks = []
    last = ""
    first = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            typ = m.get("type")
            if typ == "assistant":
                t = text_of(m).strip()
                if t and t != "No response requested.":
                    last = t
                continue
            if typ != "user" or m.get("isMeta") or m.get("isCompactSummary") or m.get("isVisibleInTranscriptOnly") or m.get("isSidechain"):
                continue
            t = text_of(m)
            if not t or t.startswith("<"):
                continue
            w = when(m)
            if not w or w.strftime("%Y-%m-%d") != day:
                continue
            t = paste.sub(lambda x: "[pasted %d chars]" % len(x.group(1)), t)
            before = last[-500:].replace("\n", " ")
            blocks.append("### %s\n> assistant before: %s\n%s" % (w.strftime("%H:%M"), before, t.rstrip()))
            first = first or w
    if blocks:
        sessions.append((first, sid, blocks))
sessions.sort()
out = []
for _, sid, blocks in sessions:
    out.append("## " + sid[:8])
    out.append("")
    for b in blocks:
        out.append(b)
        out.append("")
sys.stdout.write("\n".join(out))
PY
