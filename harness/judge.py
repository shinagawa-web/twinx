#!/usr/bin/env python3
"""Decide whether a pull request into main passes the judge.

Run from a checkout of main with the pull request merged but not
committed, after nginx-tests ran twice (harness/run_tests.py): against
nginx 1.30.6 (the reference) and against twinx built from the merged tree.
Only a subtest that passes on nginx is expected of twinx; a file passes when
twinx passes every subtest of it that nginx passes. The branch name says what
the pull request is for:

  claude/fix-<stage>-<file>   a Fixer change that makes <file>.t pass
  anything not under claude/  a change by a human

Every pull request must build, pass cargo test and pass every expected
subtest of the files of the completed stages: the stages of harness/stages.toml
below the current one (status/stage.txt on main). A Fixer pull request may only
touch twinx's code and must make the file it names pass. Files of the open stage
may fail: they are the Fixer's work queue. A pull request that changes only paths
same_as_main.py lets through is neither built nor measured: it passes as docs
only, unless its role may not touch them.

Exit status 0 means the pull request passes. The verdict is written as
JSON and as Markdown for the pull request comment.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import run_tests
import same_as_main

# The repository the scripts work on. The judge runs copies of these scripts taken from
# main before the pull request is merged, so a pull request cannot change how it is judged.
REPO = Path(os.environ.get("TWINX_REPO") or Path(__file__).resolve().parent.parent).resolve()

FIXER_MAY_TOUCH = ("src/", "tests/", "benches/", "Cargo.toml", "Cargo.lock")

# What judge.yml did with each harness/nginx-tests/extra/*.t the pull request changes, as
# the lines "<state>\t<name>" it writes: the label the comment gives each state.
PR_EXTRA_STATES = {
    "changed": "changed",
    "added": "added (run where main's stages list them, or under the open stage by the pull request's stages.toml or marker)",
    "deleted": "deleted (main's copy runs)",
    "ignored": "not a regular file (main's copy runs)",
}
PR_EXTRA_NAME = re.compile(r"[A-Za-z0-9_.-]+\.t")

# How much of a list the comment shows (#1120): at most MAX_FILES files and, of each,
# MAX_SUBTESTS subtest numbers, then how many more. verdict.json and results.json keep it all.
MAX_FILES = 20
MAX_SUBTESTS = 10
# The compiler's error lines the comment shows when twinx does not build, and the most of
# each line: judge.sh's build_errors picks them from the build log.
MAX_BUILD_ERROR_LINES = 20
MAX_BUILD_ERROR_WIDTH = 300


def changed_files(base, head):
    out = subprocess.run(
        ["git", "diff", "--name-status", "--no-renames", f"{base}...{head}"],
        cwd=REPO, capture_output=True, text=True, check=True,
    ).stdout
    return [line.split("\t", 1) for line in out.splitlines() if line]


def role_of(branch):
    match = re.fullmatch(r"claude/fix-(stage\d+)-(.+)", branch)
    if match:
        return "fix", f"{match.group(2)}.t"
    if branch.startswith("claude/"):
        return None, None
    return "human", None


def load(path):
    if not path or not Path(path).exists():
        return None
    return json.loads(Path(path).read_text())["files"]


def passing(results, name):
    file = (results or {}).get(name)
    return {n for n, s in file["tests"].items() if s == "ok"} if file else set()


def did_not_run(file):
    """Why a run of a file never got to its subtests, or None when it did.

    A file that dies before its plan (a compile error, a missing module) or times
    out leaves no subtests and a non-zero exit, unlike a file that skips itself
    whole (planned 0 with a reason). The reason is the first line it wrote to stderr.
    """
    if not file or file.get("skip_all") or file.get("tests") or file.get("exit") == 0:
        return None
    if file.get("exit") is None and "exit" in file:
        return "timed out or never finished"
    lines = [line.strip() for line in (file.get("stderr") or "").splitlines() if line.strip()]
    return lines[0] if lines else f"exit {file.get('exit')}, no output on stderr"


def capped(items, limit):
    """items, the first limit of them and then how many more when there are more."""
    items = list(items)
    if len(items) <= limit:
        return items
    return items[:limit] + [f"… and {len(items) - limit} more"]


ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def visible(char):
    """char, or an escape for it when it is not printable: a control or format character,
    a line or paragraph separator or any other that could start a new line or hide text."""
    if char.isprintable():
        return char
    if char == "\t":
        return " "
    return f"\\x{ord(char):02x}" if ord(char) < 0x100 else f"\\u{ord(char):04x}"


def build_errors(path):
    """The first compiler error lines judge.sh saved from a failed build, bounded.

    The pull request controls this text (a build script's stderr, compile_error!), so a
    line is only what ends in "\n", as awk read it, and every character that is not
    printable is escaped: no line can end the code block it is shown in (#1121).
    """
    if not path or not Path(path).is_file():
        return []
    text = Path(path).read_bytes().decode(errors="replace")
    lines = ("".join(map(visible, ANSI_ESCAPE.sub("", line))).rstrip() for line in text.split("\n"))
    return [line[:MAX_BUILD_ERROR_WIDTH] for line in lines if line.strip()][:MAX_BUILD_ERROR_LINES]


def fence(lines):
    """A code fence longer than every run of backticks in lines, so that none closes it."""
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    return "`" * max(3, longest + 1)


def stage_files():
    """Stage number -> its files, from this harness (main's): harness/stages.toml and the
    "# twinx-stage:" markers of its nginx-tests/extra/*.t (run_tests.stage_lists)."""
    return run_tests.stage_lists(Path(__file__).resolve().parent)


def completed_files(stage):
    """The files of the completed stages: those that main's stages.toml and extra-file markers
    (stage_files) put in a stage below stage."""
    files = stage_files()
    return {f for n in range(1, stage) for f in files.get(n, [])}


def counts(names, reference, results, expected):
    """What the run did with the files names, for the comment; it decides nothing.

    files and subtests are what is compared (nginx passes them), and how many of
    them twinx passes. The rest is what is not compared: subtests nginx skips,
    files nginx skips whole (their subtests are not counted), subtests nginx runs
    and does not pass (not ok, TODO included), and of those the ones twinx skips.
    A subtest nginx passes and twinx skips is not counted there: it fails.
    """
    c = {"files": 0, "files_passing": 0, "subtests": 0, "subtests_passing": 0,
         "skipped_on_nginx": 0, "files_skipped_whole": 0, "nginx_fails": 0, "skipped_on_twinx": 0}
    for name in names:
        ref = reference.get(name)
        if ref is None:
            continue
        run = results.get(name) or {}
        ran = run.get("tests", {})
        if ref.get("skip_all"):
            c["files_skipped_whole"] += 1
        for key, state in ref.get("tests", {}).items():
            if state == "skip":
                c["skipped_on_nginx"] += 1
            elif state != "ok":
                c["nginx_fails"] += 1
                if run.get("skip_all") or ran.get(key) == "skip":
                    c["skipped_on_twinx"] += 1
        if name in expected:
            got = expected[name] & passing(results, name)
            c["files"] += 1
            c["files_passing"] += got == expected[name]
            c["subtests"] += len(expected[name])
            c["subtests_passing"] += len(got)
    return c


def pr_extra_tests(path):
    """State -> the names of the extra tests judge.yml took from the pull request, or not."""
    found = {}
    for line in (Path(path).read_text().splitlines() if path else []):
        state, _, name = line.partition("\t")
        if state in PR_EXTRA_STATES and PR_EXTRA_NAME.fullmatch(name):
            found.setdefault(state, []).append(name)
    return {state: sorted(found[state]) for state in PR_EXTRA_STATES if state in found}


def pr_staged_tests(path, stage):
    """The extra files judge.yml added to the open stage from the pull request's stages.toml
    (run_tests.pr_staged_files' JSON), when that stage is this one; else none."""
    if not path:
        return []
    try:
        found = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(found, dict) or found.get("stage") != stage or not isinstance(found.get("files"), list):
        return []
    return [n for n in found["files"] if isinstance(n, str) and PR_EXTRA_NAME.fullmatch(n)]


def pr_extra_lines(verdict):
    found = verdict.get("pr_extra_tests")
    if not found:
        return []
    return ["- Extra tests from this pull request (`harness/nginx-tests/extra`), run on nginx and on twinx: "
            + "; ".join(f"{PR_EXTRA_STATES[state]} " + ", ".join(f"`{n}`" for n in names)
                        for state, names in found.items())]


def stage_range(stages):
    return f"{stages[0]}-{stages[-1]}" if len(stages) > 1 else (str(stages[0]) if stages else "none")


def markdown(verdict):
    lines = [f"## judge: {'pass' if verdict['passed'] else 'fail'}", ""]
    if verdict["problems"]:
        lines += ["Problems:", ""] + [f"- {p}" for p in verdict["problems"]] + [""]
    if verdict.get("build_errors"):
        # A fence no line of the compiler's can close (fence); build_errors left each line one line.
        mark = fence(verdict["build_errors"])
        lines += [f"The compiler's first errors (at most {MAX_BUILD_ERROR_LINES} lines):", "", mark,
                  *verdict["build_errors"], mark, ""]
    role = f"- Role: {verdict['role'] or 'unknown'}" + (f", target `{verdict['target']}`" if verdict["target"] else "")
    if verdict.get("docs_only"):
        lines += [role, *pr_extra_lines(verdict),
                  f"- Docs only, not measured: the pull request changes only {same_as_main.DESCRIPTION}",
                  "", f"main `{verdict['base'][:7]}`, pull request head `{verdict['head'][:7]}`"]
        return "\n".join(lines) + "\n"
    lines += [
        role,
        *pr_extra_lines(verdict),
        f"- nginx-tests files passing with this pull request: "
        f"{verdict['files_passing_after']} of {verdict['files']} "
        f"({verdict['subtests_passing_after']} of {verdict['subtests']} subtests)",
        f"- Judged: the files of the completed stages ({stage_range(verdict['completed_stages'])}); "
        "the open stage's are recorded, not judged",
    ]
    if verdict.get("build_failed"):
        lines.append("- Failing: not listed, since twinx did not build")
    else:
        lines.append("- Failing: " + (", ".join(capped((f"`{f}`" for f in verdict["failing"]), MAX_FILES))
                                      or "none"))
    if verdict.get("did_not_run"):
        lines.append("- Files that did not run on nginx, so nothing of them is compared: "
                     + "; ".join(capped((f"`{n}` ({why})" for n, why in verdict["did_not_run"].items()),
                                        MAX_FILES)))
    if verdict.get("stages"):
        lines += ["", *count_table(verdict)]
    lines += ["", f"main `{verdict['base'][:7]}`, pull request head `{verdict['head'][:7]}`"]
    return "\n".join(lines) + "\n"


COLUMNS = ("Files passing", "Subtests passing", "Skipped on nginx", "Files skipped whole",
           "nginx fails", "Skipped on twinx")


def count_row(label, c):
    return (f"| {label} | {c['files_passing']} of {c['files']} | {c['subtests_passing']} of {c['subtests']} "
            f"| {c['skipped_on_nginx']} | {c['files_skipped_whole']} | {c['nginx_fails']} | {c['skipped_on_twinx']} |")


def count_table(verdict):
    """The compared counts per stage and in total, beside what is not compared."""
    completed = set(verdict["completed_stages"])
    lines = ["| Stage | " + " | ".join(COLUMNS) + " |", "|---" * (len(COLUMNS) + 1) + "|"]
    for row in verdict["stages"]:
        label = row["stage"] if row["stage"] == "other" else (
            str(row["stage"]) if row["stage"] in completed else f"{row['stage']} (open)")
        if row.get("added_by_pr"):
            label += ", with this pull request's " + ", ".join(f"`{n}`" for n in row["added_by_pr"])
        lines.append(count_row(label, row))
    lines.append(count_row("Total", verdict["total"]))
    lines += ["", "Only subtests nginx passes are compared. Not compared: subtests nginx skips; "
              "files nginx skips whole, whose subtests are not counted; subtests nginx fails "
              "(not ok, TODO included); and of those, the ones twinx skips. "
              "A subtest nginx passes and twinx skips fails like any other."]
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--branch", required=True)
    parser.add_argument("--base", required=True, help="the main commit the pull request is judged against")
    parser.add_argument("--head", required=True, help="the pull request head commit")
    parser.add_argument("--build", required=True, choices=["success", "failure", "skipped"])
    parser.add_argument("--test", required=True, choices=["success", "failure", "skipped"])
    parser.add_argument("--build-errors",
                        help="the compiler's error lines judge.sh saved when the build failed")
    parser.add_argument("--reference", required=True, help="run_tests.py results for nginx")
    parser.add_argument("--stage", required=True, type=int,
                        help="the current stage (status/stage.txt on main); the stages below it are completed")
    parser.add_argument("--docs-only", action="store_true",
                        help="the pull request changes only paths same_as_main.py lets through: not built or measured")
    parser.add_argument("--results", help="run_tests.py results for twinx built from the merged tree")
    parser.add_argument("--pr-extra-tests",
                        help="the pull request's extra/*.t judge.yml took or kept main's copy of, as <state>\\t<name> lines")
    parser.add_argument("--pr-staged-tests",
                        help="the extra files the pull request's stages.toml adds to the open stage "
                        "(run_tests.pr_staged_files' JSON); counted in that stage, never judged")
    parser.add_argument("--verdict", required=True, help="where to write the verdict JSON")
    parser.add_argument("--comment", required=True, help="where to write the Markdown comment")
    args = parser.parse_args()

    role, target = role_of(args.branch)
    problems = []
    if role is None:
        problems.append(f"{args.branch} is neither claude/fix-<stage>-<file> nor a human branch")
    elif role == "fix":
        problems += [f"a Fixer pull request may not touch {path}"
                     for _, path in changed_files(args.base, args.head) if not path.startswith(FIXER_MAY_TOUCH)]
    build_failed = args.build == "failure"
    if build_failed:
        problems.append("cargo build failed")
    if args.test == "failure":
        problems.append("cargo test failed")
    extra_tests = pr_extra_tests(args.pr_extra_tests)
    if args.docs_only:
        verdict = {"branch": args.branch, "role": role, "target": target, "base": args.base, "head": args.head,
                   "docs_only": True, "passed": not problems, "problems": problems}
        if extra_tests:
            verdict["pr_extra_tests"] = extra_tests
        Path(args.verdict).write_text(json.dumps(verdict, indent=2))
        Path(args.comment).write_text(markdown(verdict))
        print(json.dumps(verdict, indent=2))
        return 0 if not problems else 1

    reference = load(args.reference)
    if reference is None:
        problems.append("nginx-tests did not run against nginx")
        reference = {}
    results = load(args.results)
    if results is None:
        problems.append("nginx-tests did not run")
        results = {}

    expected = {name: passing(reference, name) for name in reference}
    expected = {name: tests for name, tests in expected.items() if tests}
    completed = completed_files(args.stage)
    lost_completed = {}
    for name, tests in sorted(expected.items()):
        if name not in completed:
            continue
        lost = sorted(tests - passing(results, name), key=lambda k: int(k.split()[0]))
        if lost:
            lost_completed[name] = [k.split()[0] for k in lost]
    # When twinx did not build, every subtest fails for that one reason: the build failure
    # says it, and a list of them would only bury it (#1120).
    if lost_completed and not build_failed:
        problems.append("subtests of completed stages fail: " + "; ".join(capped(
            (f"{name} ({', '.join(capped(numbers, MAX_SUBTESTS))})" for name, numbers in lost_completed.items()),
            MAX_FILES)))
    # A file that never ran on nginx expects nothing of twinx, so it would pass unseen.
    not_run = {name: why for name in sorted(reference) if (why := did_not_run(reference[name]))}
    problems += capped((f"{name} did not run on nginx: {why}" for name, why in not_run.items() if name in completed),
                       MAX_FILES)

    def file_passes(run, name):
        return expected[name] <= passing(run, name)

    passing_after = [n for n in expected if file_passes(results, n)]
    if role == "fix" and not build_failed:
        if target not in expected:
            problems.append(f"{target} is not an nginx-tests file that nginx passes in the current stages")
        elif target not in passing_after:
            missing = sorted(expected[target] - passing(results, target), key=lambda k: int(k.split()[0]))
            problems.append(f"{target} still does not pass: subtests "
                            + ", ".join(capped((k.split()[0] for k in missing), MAX_SUBTESTS)))

    verdict = {
        "branch": args.branch,
        "role": role,
        "target": target,
        "base": args.base,
        "head": args.head,
        "completed_stages": list(range(1, args.stage)),
        "passed": not problems,
        "problems": problems,
        "files": len(expected),
        "files_passing_after": len(passing_after),
        "subtests": sum(len(t) for t in expected.values()),
        "subtests_passing_after": sum(len(t & passing(results, n)) for n, t in expected.items()),
        "failing": sorted(set(expected) - set(passing_after)),
    }
    if build_failed:
        verdict["build_failed"] = True
        if errors := build_errors(args.build_errors):
            verdict["build_errors"] = errors
    if lost_completed:
        verdict["lost_subtests"] = lost_completed
    if extra_tests:
        verdict["pr_extra_tests"] = extra_tests
    if not_run:
        verdict["did_not_run"] = not_run
    staged = stage_files()
    # Only the open stage takes the pull request's files; completed stages stay main's.
    added_by_pr = [n for n in pr_staged_tests(args.pr_staged_tests, args.stage) if n not in staged.get(args.stage, [])]
    staged[args.stage] = staged.get(args.stage, []) + added_by_pr
    verdict["stages"] = [{"stage": n, **counts(staged.get(n, []), reference, results, expected)}
                         for n in range(1, args.stage + 1)]
    if added_by_pr:
        verdict["stages"][-1]["added_by_pr"] = added_by_pr
    others = set(reference) - {f for n in range(1, args.stage + 1) for f in staged.get(n, [])}
    if others:
        verdict["stages"].append({"stage": "other", **counts(sorted(others), reference, results, expected)})
    verdict["total"] = counts(reference, reference, results, expected)
    Path(args.verdict).write_text(json.dumps(verdict, indent=2))
    Path(args.comment).write_text(markdown(verdict))
    print(json.dumps(verdict, indent=2))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
