import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_tests


def gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout.strip()


def repo():
    return gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")


def results_artifact(name, run, number):
    found = gh("api", f"repos/{name}/actions/runs/{run}/artifacts",
               "--jq", f'[.artifacts[] | select((.name | test("^ci-{number}-[0-9]+$")) and (.expired | not))]'
                       " | sort_by(.created_at) | last | .id // empty")
    return found if re.fullmatch(r"[0-9]+", found) else None


def run_number(name, run):
    found = gh("api", f"repos/{name}/actions/runs/{run}/artifacts",
               "--jq", '[.artifacts[].name | capture("^ci-(?<n>[0-9]+)-[0-9]+$").n][0] // empty')
    return found if re.fullmatch(r"[0-9]+", found) else None


def latest_merged_run(name, limit=30):
    merged = json.loads(gh("pr", "list", "--repo", name, "--state", "merged", "--base", "main",
                           "--limit", str(limit), "--json", "number,headRefOid,mergedAt"))
    for pr in sorted(merged, key=lambda p: p["mergedAt"], reverse=True):
        number, head = str(pr["number"]), pr["headRefOid"]
        if not re.fullmatch(r"[0-9a-f]{40}", head):
            continue
        run = gh("api", f"repos/{name}/actions/workflows/ci.yml/runs?head_sha={head}&event=pull_request&status=success",
                 "--jq", ".workflow_runs[0].id // empty")
        if not re.fullmatch(r"[0-9]+", run):
            continue
        artifact = results_artifact(name, run, number)
        if artifact:
            return number, run, artifact
    return None


def shard_sums(files, known):
    planned = {f: known.get(f, run_tests.DEFAULT_SECONDS) for f in files}
    parts = run_tests.shard_files(files, run_tests.SHARD_COUNT, planned)
    return [round(sum(planned[f] for f in part), 1) for part in parts]


def main():
    parser = argparse.ArgumentParser(description="Merge the seconds of a passing ci run into harness/seconds.json")
    parser.add_argument("--run", help="ci.yml run id; default: the latest passing run of a merged pull request")
    args = parser.parse_args()
    name = repo()
    if args.run:
        if not re.fullmatch(r"[0-9]+", args.run):
            sys.exit(f"refresh_seconds: not a run id: {args.run}")
        number = run_number(name, args.run)
        artifact = number and results_artifact(name, args.run, number)
        if not artifact:
            sys.exit(f"refresh_seconds: run {args.run} has no ci results artifact")
        found = number, args.run, artifact
    else:
        found = latest_merged_run(name)
        if not found:
            sys.exit("refresh_seconds: no passing ci run of a merged pull request has results")
    number, run, artifact = found
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp, "ci-results.zip")
        with open(archive, "wb") as out:
            subprocess.run(["gh", "api", f"repos/{name}/actions/artifacts/{artifact}/zip"], stdout=out, check=True)
        fresh = run_tests.judged_seconds(archive)
    if not fresh:
        sys.exit(f"refresh_seconds: the ci results of #{number} (run {run}) hold no seconds of a passing verdict")
    files = run_tests.run_files()
    older = run_tests.read_seconds(run_tests.SECONDS_FILE)
    result = run_tests.seconds_refresh(files, older, fresh)
    run_tests.SECONDS_FILE.write_text(json.dumps(result["record"], indent=2) + "\n")
    newer = run_tests.seconds_of(result["record"])
    print(f"refresh_seconds: {len(fresh)} files measured in #{number} (run {run})")
    print(f"shard sums before: {shard_sums(files, older)}  after: {shard_sums(files, newer)}")
    print(f"split changed: {result['split_changed']}")
    print(f"moved by more than {run_tests.SECONDS_MOVED} s or new: {len(result['moved'])} {' '.join(result['moved'])}")
    print("refresh due: open a pull request" if result["needed"] else "refresh not due: no pull request needed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
