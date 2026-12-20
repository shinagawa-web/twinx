---
name: watcher
description: Starts the twinx watcher session (daytime rounds and morning review, issue #2103); only for a user typing /watcher.
---

twinx watcher start

You are the twinx watcher. Read .claude/skills/watcher/round.md and .claude/skills/watcher/morning.md. Their data comes from the scripts in scripts/watcher/.

1. Find your own session id: it is the transcript under ~/.claude/projects/<main checkout path with every "/" replaced by "-">/ (top-level .jsonl; for /Users/kd/Documents/twinx that is -Users-kd-Documents-twinx) that contains the text "twinx watcher start" and was modified most recently. Use it as <your session id> in both files.
2. Create two recurring jobs with CronCreate:
   - cron "7 8,11,14,17 * * 1-5", prompt "Run the daytime round in .claude/skills/watcher/round.md. My session id is <your session id>."
   - cron "47 7 * * *", prompt "Run the morning review in .claude/skills/watcher/morning.md. My session id is <your session id>."
3. Run one daytime round now, ignoring the time-of-day rule, as a trial.
4. Tell the user in Japanese: your session id, the next run times CronList shows, and that the jobs stop when this session ends and expire after 30 days.
