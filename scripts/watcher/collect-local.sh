#!/usr/bin/env bash
set -euo pipefail

EXCLUDE=""
HOURS=3
while [ $# -gt 0 ]; do
  case "$1" in
    --exclude) EXCLUDE="$2"; shift 2 ;;
    --hours) HOURS="$2"; shift 2 ;;
    *) echo "usage: $0 [--exclude SESSION_ID] [--hours N]" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(dirname "$(git -C "$SCRIPT_DIR" rev-parse --path-format=absolute --git-common-dir)")"
TRANSCRIPTS="${WATCHER_TRANSCRIPTS:-$HOME/.claude/projects/$(printf '%s' "$REPO_ROOT" | tr '/' '-')}"

WORKTREES=$(git -C "$REPO_ROOT" worktree list --porcelain 2>/dev/null | awk '/^worktree /{print substr($0,10)}' | tail -n +2 || true)
LOADAVG=$(sysctl -n vm.loadavg 2>/dev/null || true)
DF=$(df -k / | tail -1)
if command -v limactl >/dev/null 2>&1; then
  LIMA=$(limactl list 2>&1 || true)
else
  LIMA=""
fi

export EXCLUDE HOURS TRANSCRIPTS WORKTREES LOADAVG DF LIMA
exec python3 -I - <<'PY'
import json, os, re, glob, time
from datetime import datetime, timezone, timedelta

JST = timezone(timedelta(hours=9))
now = time.time()
hours = float(os.environ["HOURS"])
cutoff = now - hours * 3600
exclude = os.environ.get("EXCLUDE", "")
pdir = os.environ["TRANSCRIPTS"]
pr_re = re.compile(r"github\.com/shinagawa-web/twinx/pull/(\d+)")
url_re = re.compile(r"https?://\S+")
q_re = re.compile(r"[?？]|(?:すか|しょうか|ませんか|ますか)(?=[。」』）)\s*_]|$)")


def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def jst(t):
    if t is None:
        return None
    return datetime.fromtimestamp(t, JST).strftime("%Y-%m-%d %H:%M:%S JST")


def mins(t):
    if t is None:
        return None
    return round((now - t) / 60, 1)


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def is_human(rec):
    if rec.get("type") == "user" and not rec.get("isMeta"):
        o = rec.get("origin") or {}
        if o.get("kind") == "human":
            return True
    if rec.get("type") == "attachment":
        a = rec.get("attachment") or {}
        if a.get("type") == "queued_command" and (a.get("origin") or {}).get("kind") == "human":
            return True
    return False


def asks_question(text):
    lines = [url_re.sub("", l).strip() for l in text.strip().splitlines()]
    lines = [l for l in lines if l]
    return any(q_re.search(l[-300:]) for l in lines[-4:])


def usage_entry(rec, ts):
    if rec.get("type") != "assistant":
        return None
    msg = rec.get("message") or {}
    u = msg.get("usage")
    mid = msg.get("id")
    model = msg.get("model")
    if not isinstance(u, dict) or not mid or model == "<synthetic>":
        return None
    return mid, (ts, model, int(u.get("input_tokens") or 0), int(u.get("output_tokens") or 0),
                 int(u.get("cache_creation_input_tokens") or 0), int(u.get("cache_read_input_tokens") or 0))


def scan_tokens(path):
    toks = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"usage"' not in line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            e = usage_entry(rec, parse_ts(rec.get("timestamp")))
            if e and e[0] not in toks:
                toks[e[0]] = e[1]
    return toks


token_cache = {}


def scan(path, window_cutoff):
    toks = {}
    first_ts = last_ts = first_user_ts = None
    last_text = None
    last_text_ts = None
    last_human_ts = None
    last_stop = None
    prs = set()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            ts = parse_ts(rec.get("timestamp"))
            if ts is not None:
                if first_ts is None:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                if ts >= window_cutoff and "shinagawa-web/twinx/pull/" in line:
                    prs.update(int(m) for m in pr_re.findall(line))
            e = usage_entry(rec, ts)
            if e and e[0] not in toks:
                toks[e[0]] = e[1]
            if rec.get("type") == "user" and first_user_ts is None:
                first_user_ts = ts
            if is_human(rec):
                last_human_ts = ts
            elif rec.get("type") == "assistant":
                msg = rec.get("message") or {}
                last_stop = msg.get("stop_reason")
                t = text_of(msg.get("content"))
                if t.strip():
                    last_text = t
                    last_text_ts = ts
    token_cache[path] = toks
    return {
        "first_ts": first_ts, "first_user_ts": first_user_ts, "last_ts": last_ts, "last_text": last_text,
        "last_text_ts": last_text_ts, "last_human_ts": last_human_ts,
        "last_stop": last_stop, "prs": prs,
    }


sessions = []
over15 = []
for main in sorted(glob.glob(os.path.join(pdir, "*.jsonl"))):
    sid = os.path.basename(main)[:-6]
    if sid == exclude:
        continue
    sdir = os.path.join(pdir, sid)
    sub_files = sorted(glob.glob(os.path.join(sdir, "subagents", "agent-*.jsonl")))
    mtimes = [os.path.getmtime(main)] + [os.path.getmtime(p) for p in sub_files]
    if max(mtimes) < cutoff:
        continue
    m = scan(main, cutoff)
    prs = set(m["prs"])
    subs = []
    for sp in sub_files:
        mt = os.path.getmtime(sp)
        if mt < cutoff:
            continue
        aid = os.path.basename(sp)[len("agent-"):-6]
        meta = {}
        mp = sp[:-6] + ".meta.json"
        if os.path.exists(mp):
            try:
                with open(mp) as f:
                    meta = json.load(f)
            except ValueError:
                meta = {}
        s = scan(sp, cutoff)
        prs |= s["prs"]
        finished = bool(meta.get("finished")) or s["last_stop"] == "end_turn"
        running = (now - mt) <= 180 and not finished
        st = os.stat(sp)
        started = getattr(st, "st_birthtime", None) or s["first_user_ts"] or s["first_ts"]
        last = max(t for t in (s["last_ts"], mt) if t is not None)
        entry = {
            "id": aid,
            "description": meta.get("description"),
            "started_at": jst(started),
            "last_activity": jst(last),
            "age_minutes": mins(started),
            "running": running,
        }
        subs.append(entry)
        if running and started is not None and (now - started) > 15 * 60:
            over15.append(dict(entry, session_id=sid))
    last_act = max(t for t in [m["last_ts"]] + mtimes if t is not None)
    lt = m["last_text"] or ""
    no_user_after = m["last_text_ts"] is not None and (m["last_human_ts"] is None or m["last_human_ts"] <= m["last_text_ts"])
    sessions.append({
        "id": sid,
        "last_activity": jst(last_act),
        "idle_minutes": mins(last_act),
        "last_user_message_at": jst(m["last_human_ts"]),
        "last_assistant_text": lt[-400:],
        "ends_with_question": bool(lt) and no_user_after and asks_question(lt),
        "prs": sorted(prs),
        "subagents": subs,
    })

sessions.sort(key=lambda s: s["idle_minutes"])

today_start = datetime.now(JST).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
token_cutoff = min(cutoff, today_start)


def zero():
    return {"input": 0, "output": 0, "cache_creation": 0, "cache_read": 0, "messages": 0}


def add(t, e):
    t["input"] += e[2]
    t["output"] += e[3]
    t["cache_creation"] += e[4]
    t["cache_read"] += e[5]
    t["messages"] += 1


seen_ids = set()
win_total, today_total = zero(), zero()
win_by_sid, today_by_sid, by_model = {}, {}, {}
for main in sorted(glob.glob(os.path.join(pdir, "*.jsonl"))):
    sid = os.path.basename(main)[:-6]
    files = [main] + sorted(glob.glob(os.path.join(pdir, sid, "subagents", "agent-*.jsonl")))
    for fp in files:
        try:
            if os.path.getmtime(fp) < token_cutoff:
                continue
        except OSError:
            continue
        toks = token_cache.get(fp)
        if toks is None:
            toks = scan_tokens(fp)
        for mid, e in toks.items():
            if mid in seen_ids or e[0] is None:
                continue
            seen_ids.add(mid)
            if e[0] >= cutoff:
                add(win_total, e)
                add(win_by_sid.setdefault(sid, zero()), e)
            if e[0] >= today_start:
                add(today_total, e)
                add(today_by_sid.setdefault(sid, zero()), e)
                add(by_model.setdefault(e[1] or "unknown", zero()), e)


def session_list(by_sid):
    rows = [dict({"id": k, "watcher": k == exclude}, **v) for k, v in by_sid.items()]
    rows.sort(key=lambda r: r["input"] + r["output"] + r["cache_creation"] + r["cache_read"], reverse=True)
    return rows


tokens = {
    "window": {"since": jst(cutoff), "total": win_total, "sessions": session_list(win_by_sid)},
    "today": {"since": jst(today_start), "total": today_total, "sessions": session_list(today_by_sid)},
    "by_model_today": dict(sorted(by_model.items(), key=lambda kv: kv[1]["output"], reverse=True)),
}
wt = [p for p in os.environ.get("WORKTREES", "").splitlines() if p.strip()]
df = os.environ.get("DF", "").split()
disk = {}
if len(df) >= 4:
    disk = {"filesystem": df[0], "size_gb": round(int(df[1]) / 1048576, 1), "used_gb": round(int(df[2]) / 1048576, 1), "free_gb": round(int(df[3]) / 1048576, 1)}
lima = os.environ.get("LIMA", "")
out = {
    "generated_at": jst(now),
    "window_hours": hours,
    "excluded_session": exclude or None,
    "sessions": sessions,
    "running_subagents_over_15min": over15,
    "tokens": tokens,
    "worktrees": {"count": len(wt), "paths": wt},
    "machine": {
        "loadavg": os.environ.get("LOADAVG", "").strip("{} \n"),
        "disk_root": disk,
        "limactl_list": lima.splitlines() if lima else None,
    },
}
print(json.dumps(out, ensure_ascii=False, indent=2))
PY
