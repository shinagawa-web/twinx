#!/usr/bin/env python3

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import run_tests

NUMBER = re.compile(r"\d+(?: |$)")
SERVER_WAY = "-t, "
CHECK_WAYS = ("check, ", "check --offline, ")


def states_by_name(result):
    names = defaultdict(list)
    for key, state in sorted(result["tests"].items(), key=lambda item: int(item[0].split()[0])):
        names[NUMBER.sub("", key, count=1)].append(state)
    return names


def run_by_check_only(name, result, names):
    if not name.startswith(SERVER_WAY) or result["planned"] != len(result["tests"]):
        return False
    subject = name.removeprefix(SERVER_WAY)
    states = [state for way in CHECK_WAYS for state in names.get(way + subject, [])]
    return bool(states) and all(state == "ok" for state in states)


def passing(expected, got):
    if len(expected) == len(got):
        return sum(1 for want, state in zip(expected, got) if want == state == "ok")
    wanted, oks = expected.count("ok"), got.count("ok")
    return max(0, min(wanted, oks, wanted - (len(got) - oks)))


def compare(reference, result):
    names = states_by_name(result)
    wanted = passed = 0
    for name, expected in states_by_name(reference).items():
        oks = expected.count("ok")
        wanted += oks
        if name not in names and run_by_check_only(name, result, names):
            passed += oks
        else:
            passed += passing(expected, names.get(name, []))
    return wanted, passed


def count(reference, results):
    compared = {name: compare(result, results[name]) for name, result in reference.items()}
    expected = {name: pair for name, pair in compared.items() if pair[0]}
    return {
        "expected": len(expected),
        "failing": sorted(name for name, (wanted, passed) in expected.items() if passed < wanted),
        "ran": len(results),
        "subtests": sum(wanted for wanted, _ in expected.values()),
        "subtests_passing": sum(passed for _, passed in expected.values()),
    }


def files_of(dist, arch):
    return [json.loads((dist / f"nginx-tests-{target}-{arch}.json").read_text())["files"]
            for target in ("nginx", "twinx")]


def all_ok(result):
    states = result["tests"].values()
    return result["planned"] == len(states) > 0 and set(states) == {"ok"} and not result.get("exit")


def not_run(reference, names, records):
    def ran(result, record):
        if result.get("skip_all"):
            return bool(record["skip_all"])
        return bool(result.get("tests") and not result.get("timed_out") or record["did_not_run"])
    return [name for name in names if not ran(reference.get(name, {}), records[name])]


def check(dist, arch):
    reference, results = files_of(dist, arch)
    names = sorted(set(run_tests.run_files()) | set(reference) | set(results))
    missing = not_run(reference, names, run_tests.nginx_not_passing(names))
    if missing:
        sys.exit(f"release: {len(missing)} files did not run on nginx on {arch}: {', '.join(missing)}")
    failing = [name for name in count(reference, results)["failing"] if not all_ok(results[name])]
    if failing:
        sys.exit(f"release: {len(failing)} files fail on {arch}: {', '.join(failing)}")
    print(f"release: every file passes on {arch}")


def main():
    dist = Path(sys.argv[1])
    if len(sys.argv) > 2:
        return check(dist, sys.argv[2])
    for arch in ("x86_64", "aarch64"):
        c = count(*files_of(dist, arch))
        print(f"- {arch} Linux: {c['expected'] - len(c['failing'])} of {c['expected']} files pass "
              f"({c['ran']} files ran), {c['subtests_passing']} of {c['subtests']} subtests")
        print(f"{arch} failing: {', '.join(c['failing']) or 'none'}", file=sys.stderr)


if __name__ == "__main__":
    main()
