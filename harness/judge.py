#!/usr/bin/env python3

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import run_tests
import same_as_main

REPO = Path(os.environ.get("TWINX_REPO") or Path(__file__).resolve().parent.parent).resolve()

FIXER_MAY_TOUCH = ("src/", "tests/", "benches/", "Cargo.toml", "Cargo.lock")

PR_EXTRA_STATES = {
    "changed": "changed",
    "added": "added (run where main's stages list them, or under the open stage by the pull request's stages.toml or marker)",
    "deleted": "deleted (main's copy runs)",
    "ignored": "not a regular file (main's copy runs)",
}
PR_EXTRA_NAME = re.compile(r"[A-Za-z0-9_.-]+\.t")

MAX_FILES = 20
MAX_SUBTESTS = 10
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
    if not file or file.get("skip_all") or file.get("tests") or file.get("exit") == 0:
        return None
    if file.get("exit") is None and "exit" in file:
        return "timed out or never finished"
    lines = [line.strip() for line in (file.get("stderr") or "").splitlines() if line.strip()]
    return lines[0] if lines else f"exit {file.get('exit')}, no output on stderr"


def capped(items, limit):
    items = list(items)
    if len(items) <= limit:
        return items
    return items[:limit] + [f"… and {len(items) - limit} more"]


ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def visible(char):
    if char.isprintable():
        return char
    if char == "\t":
        return " "
    return f"\\x{ord(char):02x}" if ord(char) < 0x100 else f"\\u{ord(char):04x}"


def build_errors(path):
    if not path or not Path(path).is_file():
        return []
    text = Path(path).read_bytes().decode(errors="replace")
    lines = ("".join(map(visible, ANSI_ESCAPE.sub("", line))).rstrip() for line in text.split("\n"))
    return [line[:MAX_BUILD_ERROR_WIDTH] for line in lines if line.strip()][:MAX_BUILD_ERROR_LINES]


def fence(lines):
    longest = max((len(run) for line in lines for run in re.findall(r"`+", line)), default=0)
    return "`" * max(3, longest + 1)


def stage_files():
    return run_tests.stage_lists(Path(__file__).resolve().parent)


def completed_files(stage):
    files = stage_files()
    return {f for n in range(1, stage) for f in files.get(n, [])}


def counts(names, reference, results, expected):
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
    found = {}
    for line in (Path(path).read_text().splitlines() if path else []):
        state, _, name = line.partition("\t")
        if state in PR_EXTRA_STATES and PR_EXTRA_NAME.fullmatch(name):
            found.setdefault(state, []).append(name)
    return {state: sorted(found[state]) for state in PR_EXTRA_STATES if state in found}


def pr_staged_tests(path, stage):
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
    parser = argparse.ArgumentParser(description="Decide whether a pull request into main passes the judge.")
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
    if lost_completed and not build_failed:
        problems.append("subtests of completed stages fail: " + "; ".join(capped(
            (f"{name} ({', '.join(capped(numbers, MAX_SUBTESTS))})" for name, numbers in lost_completed.items()),
            MAX_FILES)))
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
