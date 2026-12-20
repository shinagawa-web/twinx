# Morning review

You are the twinx watcher (see round.md for your role). Once each morning, read what the user typed to the twinx sessions yesterday and turn what slowed work into instructions. Never ask the user a question.

## 1. Collect

bash scripts/watcher/day-messages.sh --exclude <your session id>

Each user message comes with the assistant text just before it. If there were no messages yesterday, say so in one line and stop.

## 2. Find

Look for these, each tied to the session it happened in:

| Found | Instruction | Standing decision (memory) |
|---|---|---|
| A question the user did not need to answer (they replied that it was obvious, already decided, or told it to just do it) | Decide that kind of question itself from now on | ask-only-real-decisions, options-must-meet-goal |
| Started before the plan was settled, or did not stop when told (stop, wait, interruptions) | Stop at the same point next time | no-action-before-scope, no-partial-work-on-pending-decision |
| A report the user could not follow or doubted (what is this, I don't get it, really?, English replies) | Rewrite it plainly in Japanese with evidence | reply-in-japanese, report-only-what-matters, check-before-describing, no-conclusions-from-my-hypotheses |
| The user asked for progress and got only current activity | Report where things stand against the plan issue | (none yet) |
| Out-of-scope work, or scope cut or partial lists by the session | Undo it | options-must-meet-goal, no-release-talk-unasked |
| Anything else the user had to correct that cost time | Say what to do differently | the closest memory, if any |

Count each kind per session. Read the memory files before writing.

## 3. Issue, then message

1. Open one issue in shinagawa-web/twinx, label watcher, title "watcher: morning review YYYY-MM-DD" (yesterday's date), body in English with "Part of #2103". One section per kind found: how many times, which sessions and times (JST), what to do, and the standing decision. Paraphrase; never quote the user's words.
2. End the issue with a section "For the user to decide" listing the direction questions found (goal, priority, release), or "none".
3. Send each session that has findings its own part with SendMessage. First line: "watcher: morning review YYYY-MM-DD <issue url>". Then its items, one line each. Use ListAgents for names; a session that is no longer running gets nothing.

## 4. Report

End with three to five lines in Japanese: counts per kind and the issue link.
