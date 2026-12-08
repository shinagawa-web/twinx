#!/usr/bin/env python3

import argparse
import json
import re
import sys
from pathlib import Path

import run_tests
import same_as_main

PR_EXTRA_STATES = {
    "changed": "changed",
    "added": "added (run where the pull request places them: extra/ judged, extra/pending/ pending)",
    "deleted": "deleted (main's copy runs)",
    "ignored": "not a regular file (main's copy runs)",
}
PR_EXTRA_NAME = re.compile(r"[A-Za-z0-9_.-]+\.t")

MAX_FILES = 20
MAX_SUBTESTS = 10
MAX_BUILD_ERROR_LINES = 20
MAX_BUILD_ERROR_WIDTH = 300


def load(path):
    if not path or not Path(path).exists():
        return None
    return json.loads(Path(path).read_text())["files"]


def did_not_run(file):
    if not file or file.get("skip_all") or file.get("tests") or file.get("exit") == 0:
        return None
    if file.get("timed_out"):
        return "timed out"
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


def code(text):
    text = "".join(map(visible, text))
    mark = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{mark}{pad}{text}{pad}{mark}"


def number(key):
    return key.split()[0]


MAX_STDERR_LINES = 3


def unexplained_exit(run):
    if "exit" not in run or run["exit"] == 0:
        return False
    status = run["exit"]
    tests = run.get("tests") or {}
    planned = run.get("planned")
    counted = sum(1 for state in tests.values() if state == "not ok")
    if isinstance(planned, int):
        counted += max(planned - len(tests), 0)
    return not (isinstance(status, int) and 0 < status <= min(counted, 254))


def exit_failure(run, record):
    if not unexplained_exit(run) or ("exit" in record and run["exit"] == record["exit"]):
        return None
    if run["exit"] is None:
        return "timed out on twinx after its subtests"
    lines = [line.strip() for line in (run.get("stderr") or "").splitlines() if line.strip()]
    tail = " | ".join(lines[-MAX_STDERR_LINES:])[-MAX_BUILD_ERROR_WIDTH:] or "no output on stderr"
    return f"exit {run['exit']} on twinx after its subtests: {tail}"


def failures(run, record):
    if run and run.get("timed_out"):
        return f"timed out on twinx, {len(run.get('tests') or {})} subtests reported"
    if record["skip_all"] or record["did_not_run"]:
        return None
    if not run:
        return "not in twinx's results"
    if run.get("skip_all"):
        return f"skipped whole on twinx: {run['skip_all']}"
    tests = run.get("tests") or {}
    if not tests:
        return f"did not run on twinx: {did_not_run(run) or 'no subtests'}"
    excepted = {number(k) for k in record["subtests"]}
    failing = {number(k) for k, state in tests.items() if state != "ok"} - excepted
    seen = {number(k) for k in tests}
    planned = run.get("planned")
    if isinstance(planned, int):
        failing |= {str(n) for n in range(1, planned + 1)} - seen - excepted
    if not failing and (found := exit_failure(run, record)):
        return found
    return sorted(failing, key=lambda n: int(n) if n.isdigit() else 0)


def counts(names, records, results):
    c = {"files": 0, "files_passing": 0, "subtests": 0, "subtests_passing": 0,
         "excepted_subtests": 0, "files_skipped_on_nginx": 0}
    for name in names:
        record = records[name]
        if record["skip_all"] or record["did_not_run"]:
            c["files_skipped_on_nginx"] += 1
            continue
        tests = (results.get(name) or {}).get("tests") or {}
        c["files"] += 1
        c["files_passing"] += not failures(results.get(name), record)
        c["subtests"] += len(tests)
        c["subtests_passing"] += sum(1 for state in tests.values() if state == "ok")
        c["excepted_subtests"] += len(record["subtests"])
    return c


def pr_extra_tests(path):
    found = {}
    for line in (Path(path).read_text().splitlines() if path else []):
        state, _, name = line.partition("\t")
        if state in PR_EXTRA_STATES and PR_EXTRA_NAME.fullmatch(name):
            found.setdefault(state, []).append(name)
    return {state: sorted(found[state]) for state in PR_EXTRA_STATES if state in found}


STATES = ("judged", "pending", "out")


def pr_states(path):
    if not path:
        return None, "the pull request's tests.toml and extra/ were not read"
    try:
        found = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None, "the pull request's tests.toml and extra/ were not read"
    if not isinstance(found, dict):
        return None, "the pull request's tests.toml and extra/ were not read"
    if isinstance(found.get("problem"), str):
        return None, "".join(map(visible, found["problem"]))[:MAX_BUILD_ERROR_WIDTH]
    states = found.get("states")
    if not isinstance(states, dict) or not all(
            isinstance(n, str) and PR_EXTRA_NAME.fullmatch(n) and s in STATES for n, s in states.items()):
        return None, "the pull request's tests.toml and extra/ were not read"
    return states, None


def moved_off_judged(main, pr):
    problems = []
    for name in sorted(n for n, s in main.items() if s == "judged"):
        if name not in pr:
            problems.append(f"{name}: judged on main, removed by this pull request")
        elif pr[name] != "judged":
            problems.append(f"{name}: judged on main, moved to {pr[name]}")
    return problems


def pr_extra_lines(verdict):
    found = verdict.get("pr_extra_tests")
    if not found:
        return []
    return ["- Extra tests from this pull request (`harness/nginx-tests/extra`), run on twinx: "
            + "; ".join(f"{PR_EXTRA_STATES[state]} " + ", ".join(map(code, names))
                        for state, names in found.items())]


def markdown(verdict):
    lines = [f"## ci: {'pass' if verdict['passed'] else 'fail'}", ""]
    if verdict["problems"]:
        lines += ["Problems:", ""] + [f"- {code(p)}" for p in verdict["problems"]] + [""]
    if verdict.get("build_errors"):
        mark = fence(verdict["build_errors"])
        lines += [f"The compiler's first errors (at most {MAX_BUILD_ERROR_LINES} lines):", "", mark,
                  *verdict["build_errors"], mark, ""]
    if verdict.get("docs_only"):
        lines += [*pr_extra_lines(verdict),
                  f"- Docs only, not measured: the pull request changes only {same_as_main.DESCRIPTION}",
                  "", f"base `{verdict['base'][:7]}` (merge-base with main), pull request head `{verdict['head'][:7]}`"]
        return "\n".join(lines) + "\n"
    if verdict.get("main_states_invalid"):
        lines.append(f"- main's test states are invalid: {code(verdict['main_states_invalid'])}; "
                     "judged with this pull request's states")
    lines += [
        *pr_extra_lines(verdict),
        f"- {verdict['judged_passing']} of {len(verdict['judged'])} judged files pass",
        "- Pending (recorded, not judged): "
        + (", ".join(capped(map(code, verdict["pending"]), MAX_FILES)) or "none"),
    ]
    if verdict.get("build_failed"):
        lines.append("- Failing: not listed, since twinx did not build")
    else:
        lines.append("- Failing: " + (", ".join(capped(map(code, verdict["failing"]), MAX_FILES))
                                      or "none"))
    lines += ["", f"base `{verdict['base'][:7]}` (merge-base with main), pull request head `{verdict['head'][:7]}`"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Decide whether a pull request into main passes ci.")
    parser.add_argument("--branch", required=True)
    parser.add_argument("--base", required=True, help="the merge-base of the pull request head with main")
    parser.add_argument("--head", required=True, help="the pull request head commit")
    parser.add_argument("--build", required=True, choices=["success", "failure", "skipped"])
    parser.add_argument("--test", required=True, choices=["success", "failure", "skipped"])
    parser.add_argument("--ci-tests", default="skipped", choices=["success", "failure", "skipped"],
                        help="the pull request's harness/test_ci.py, run in a container by ci.sh unit")
    parser.add_argument("--build-errors",
                        help="the compiler's error lines ci.sh saved when the build failed")
    parser.add_argument("--harness", default=str(Path(__file__).resolve().parent),
                        help="main's harness, whose tests.toml and extra/ give main's states "
                             "and whose nginx-not-passing/ gives the subtests nginx does not pass")
    parser.add_argument("--docs-only", action="store_true",
                        help="the pull request changes only paths same_as_main.py lets through: not built or measured")
    parser.add_argument("--results", help="run_tests.py results for twinx built from the merged tree")
    parser.add_argument("--pr-extra-tests",
                        help="the pull request's extra/*.t ci.yml took or kept main's copy of, as <state>\\t<name> lines")
    parser.add_argument("--pr-states",
                        help="the pull request's states, read as data (run_tests.pr_states' JSON)")
    parser.add_argument("--verdict", required=True, help="where to write the verdict JSON")
    parser.add_argument("--comment", required=True, help="where to write the Markdown comment")
    args = parser.parse_args()

    problems = []
    build_failed = args.build == "failure"
    if build_failed:
        problems.append("cargo build failed")
    if args.test == "failure":
        problems.append("cargo test failed")
    if args.ci_tests == "failure":
        problems.append("harness/test_ci.py failed")
    extra_tests = pr_extra_tests(args.pr_extra_tests)
    if args.docs_only:
        verdict = {"branch": args.branch, "base": args.base, "head": args.head,
                   "docs_only": True, "passed": not problems, "problems": problems}
        if extra_tests:
            verdict["pr_extra_tests"] = extra_tests
        Path(args.verdict).write_text(json.dumps(verdict, indent=2))
        Path(args.comment).write_text(markdown(verdict))
        print(json.dumps(verdict, indent=2))
        return 0 if not problems else 1

    results = load(args.results)
    if results is None:
        problems.append("nginx-tests did not run")
        results = {}

    main_states, main_problem = run_tests.main_states(args.harness)
    pr, problem = pr_states(args.pr_states)
    if main_problem:
        main_problem = "".join(map(visible, main_problem))[:MAX_BUILD_ERROR_WIDTH]
        main_states = {}
    if problem:
        if main_problem:
            problems.append(f"main's test states are invalid: {main_problem}")
        problems.append(problem)
        pr = {}
    elif not main_problem:
        problems += capped(moved_off_judged(main_states, pr), MAX_FILES)
    judged = {n for n, s in main_states.items() if s == "judged"} | {n for n, s in pr.items() if s == "judged"}
    pending = ({n for n, s in main_states.items() if s == "pending"}
               | {n for n, s in pr.items() if s == "pending"}) - judged
    try:
        records = run_tests.nginx_not_passing(sorted(judged | pending),
                                              Path(args.harness) / "nginx-not-passing")
    except (OSError, ValueError, AttributeError, TypeError) as error:
        problems.append("main's record of what nginx does not pass is invalid: "
                        + "".join(map(visible, str(error)))[:MAX_BUILD_ERROR_WIDTH])
        records = run_tests.nginx_not_passing(sorted(judged | pending), Path(args.harness) / "absent")
    failed = {name: found for name in sorted(judged | pending)
              if (found := failures(results.get(name), records[name]))}
    lost = {name: found for name, found in failed.items() if name in judged}
    if lost and not build_failed:
        problems.append("subtests of judged files fail: " + "; ".join(capped(
            (f"{name} ({found if isinstance(found, str) else ', '.join(capped(found, MAX_SUBTESTS))})"
             for name, found in lost.items()), MAX_FILES)))

    verdict = {
        "branch": args.branch,
        "base": args.base,
        "head": args.head,
        "judged": sorted(judged),
        "judged_passing": sum(1 for n in judged if n not in lost),
        "pending": sorted(pending),
        "passed": not problems,
        "problems": problems,
        "failing": sorted(failed),
    }
    if build_failed:
        verdict["build_failed"] = True
        if errors := build_errors(args.build_errors):
            verdict["build_errors"] = errors
    if lost:
        verdict["lost_subtests"] = lost
    if extra_tests:
        verdict["pr_extra_tests"] = extra_tests
    if main_problem and not problem:
        verdict["main_states_invalid"] = main_problem
    verdict["states"] = [{"state": "judged", **counts(sorted(judged), records, results)},
                         {"state": "pending", **counts(sorted(pending), records, results)}]
    Path(args.verdict).write_text(json.dumps(verdict, indent=2))
    Path(args.comment).write_text(markdown(verdict))
    print(json.dumps(verdict, indent=2))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
