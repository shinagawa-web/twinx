#!/usr/bin/env python3

import argparse
import json
import sys
from pathlib import Path

import ci
import run_tests


def record(result):
    found = {}
    subtests = {key: state for key, state in sorted(result.get("tests", {}).items(), key=lambda kv: int(kv[0].split()[0]))
                if state != "ok"}
    if subtests:
        found["subtests"] = subtests
    if result.get("skip_all"):
        found["skip_all"] = result["skip_all"]
    why = ci.did_not_run(result)
    if why:
        found["did_not_run"] = why
    elif result.get("tests") and not result.get("skip_all") and isinstance(result.get("exit"), int) \
            and ci.unexplained_exit(result):
        found["exit"] = result["exit"]
    return found


def records(reference, names):
    missing = sorted(set(names) - set(reference))
    if missing:
        raise ValueError(f"not in the nginx results: {', '.join(missing)}")
    return {name: found for name in sorted(names) if (found := record(reference[name]))}


def write(found, directory):
    directory = Path(directory)
    directory.mkdir(exist_ok=True)
    for path in directory.glob("*.t.json"):
        if path.name.removesuffix(".json") not in found:
            path.unlink()
    for name, data in found.items():
        path = directory / f"{name}.json"
        why = {key: reason for key, reason in kept_why(path).items() if key in data.get("subtests", {})}
        if why:
            data = {**data, "why": why}
        path.write_text(json.dumps(data, indent=2) + "\n")


def kept_why(path):
    if not path.is_file():
        return {}
    why = json.loads(path.read_text()).get("why", {})
    return why if isinstance(why, dict) else {}


def main():
    parser = argparse.ArgumentParser(
        description="Write harness/nginx-not-passing/: per test file run, the subtests nginx does not pass, "
                    "from run_tests.py --nginx results (reference.json of a ci run). "
                    "Rebuild it only when nginx or nginx-tests is upgraded; the why of a subtest still recorded is kept.")
    parser.add_argument("reference", help="run_tests.py --nginx --out results")
    parser.add_argument("--out", default=str(run_tests.NOT_PASSING), help="the directory to write")
    args = parser.parse_args()
    reference = json.loads(Path(args.reference).read_text())["files"]
    try:
        found = records(reference, run_tests.main_run_files())
    except ValueError as error:
        print(f"nginx_not_passing: {error}", file=sys.stderr)
        return 2
    write(found, args.out)
    print(f"files: {len(found)} with records of {len(run_tests.main_run_files())}; "
          f"subtests: {sum(len(r.get('subtests', {})) for r in found.values())}; "
          f"skipped whole: {sum('skip_all' in r for r in found.values())}; "
          f"did not run: {sum('did_not_run' in r for r in found.values())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
