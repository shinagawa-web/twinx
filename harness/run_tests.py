#!/usr/bin/env python3
"""Run nginx-tests against twinx, or against nginx itself, and record every subtest.

Each test file runs in its own container from harness/nginx-tests/Dockerfile:
no network but loopback, an unprivileged user, a read-only filesystem except
/tmp, and twinx mounted read-only. The TAP comes back on the container's
standard output, which the server under test cannot write to (tap.pl).

  run_tests.py --twinx target/release/twinx --out results/all.json
  run_tests.py --nginx --out results/nginx.json
  run_tests.py --twinx target/release/twinx rewrite.t index.t
  run_tests.py --twinx target/release/twinx --reference results/nginx.json
  run_tests.py --twinx target/release/twinx --check-configs map.t

With --check-configs, TEST_NGINX_BINARY is harness/check-configs.sh, which runs
"twinx check" on each configuration the test starts twinx with, before it
starts twinx. Each file's results then have a "checks" list: for each start,
the check's notes, with the test directory written as %%TESTDIR%%, and its
exit status.

With --reference, each file is also reported as passing or failing: it fails
when a subtest that passes on nginx does not pass on twinx.

With $NGINX_TESTS_EXTRA set to a directory of .t files, those files are laid over
the published image as a thin layer, replacing twinx's own tests of the same name
(the judge sets it to a pull request's harness/nginx-tests/extra/*.t, #1051). The
image's tag then names both: the image below it and a hash of the files.

With $NGINX_TESTS_EXTRA_STAGED set to a file written by pr_staged_files (the judge:
the extra files a pull request adds to the open stage of its stages.toml, #1069),
those files are also run as files of that stage. Completed stages keep main's list.

An extra file can name its stage itself with a line "# twinx-stage: <n>" (stage_markers),
so a pull request that adds one need not edit stages.toml. stage_lists merges those into
stages.toml's lists; a file named twice counts only in the lowest stage. For the judge, a
pull request's marker counts only for the open stage (pr_staged_files); completed stages
come from main's files.

With --over and --nginx (the judge, #1097), nginx runs only the files of $NGINX_TESTS_EXTRA
that are in the stage's files, and --out gets the results at --over (main's, restored from
the cache) with those files' results laid over them (merge_results). main's results of
every other file hold, since the image differs from main's only in those files.

With --durations, the files start in the order of the seconds each took in
those earlier results, longest first, and files the results do not have start
before all of them, since a new file may be slow. A long file that starts late
otherwise decides when the run ends. The output keeps the order of the files.

With --shard I/N (the judge, #1097), only the I-th of N parts of the files runs, so N
runners share them (shard_files): longest first, each file to the part with the fewest
seconds so far, by the seconds in --durations; files it does not have are spread by a
hash of their name. Every runner must give the same files and durations, so that the
parts do not overlap. merge_shards puts the parts' results back together.

Exit status: 0 when it ran, 2 when it could not (no Docker, unknown file).
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
REPO = Path(os.environ.get("TWINX_REPO") or HARNESS.parent).resolve()
TESTS_DIR = HARNESS / "nginx-tests"

# The image twinx is built in by the judge (rust:1.100-slim-bookworm).
RUST_IMAGE = "rust@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37"

# Where the nginx-tests images are published, under the tag base_image() gives them.
REGISTRY = "ghcr.io/shinagawa-web"

NGINX_BINARY = "/usr/sbin/nginx"
TWINX_BINARY = "/usr/local/bin/twinx"
CHECK_WRAPPER = HARNESS / "check-configs.sh"
CHECK_BINARY = "/usr/local/bin/twinx-check-configs"
TIMEOUT = 300

PLAN = re.compile(r"^1\.\.(\d+)(?:\s*#\s*skip\S*\s*(.*))?$", re.IGNORECASE)
RESULT = re.compile(r"^(not )?ok (\d+)\b(.*)$")
# A skipped subtest: "# skip reason", or "# TODO & SKIP reason", which Test::More
# prints for todo_skip, a subtest that never ran, as "not ok".
SKIP = re.compile(r"#\s*(?:todo\s*&\s*)?skip", re.IGNORECASE)
DIRECTIVE = re.compile(r"\s#\s*(todo|skip)\b.*$", re.IGNORECASE)


def extra_files():
    """The .t files of $NGINX_TESTS_EXTRA to lay over the image, by name; none when it is unset."""
    directory = os.environ.get("NGINX_TESTS_EXTRA")
    if not directory:
        return []
    return sorted((p for p in Path(directory).glob("*.t") if p.is_file()), key=lambda p: p.name)


def base_image(target):
    """The tag of an nginx-tests image ("nginx" or "twinx") as built from harness/nginx-tests."""
    digest = hashlib.sha256()
    for path in sorted(p for p in TESTS_DIR.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(TESTS_DIR)).encode() + b"\0" + path.read_bytes())
    return f"twinx-nginx-tests:{digest.hexdigest()[:12]}-{target}"


def image(target):
    """The tag of the image the tests run in: base_image's, with the files of $NGINX_TESTS_EXTRA if any."""
    base = base_image(target)
    files = extra_files()
    if not files:
        return base
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    tests, built_for = base.split(":")[1].rsplit("-", 1)
    return f"twinx-nginx-tests:{tests}-extra-{digest.hexdigest()[:12]}-{built_for}"


def image_arch(tag):
    out = subprocess.run(["docker", "image", "inspect", "-f", "{{.Architecture}}", tag], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else None


def build_image(target):
    """Make the image available for this machine: base_image's, with the files of $NGINX_TESTS_EXTRA
    copied over it in a layer of their own (seconds, without the network) when there are any."""
    tag, files = image(target), extra_files()
    if not files:
        return build_base_image(target)
    base = build_base_image(target)
    # The same place as the Dockerfile's COPY extra/*.t; the files are only copied here.
    dockerfile = f"FROM {base}\nCOPY {' '.join(p.name for p in files)} /nginx-tests/\n"
    subprocess.run(["docker", "build", "-q", "--network", "none", "-t", tag, "-f", "-", str(files[0].parent)],
                   input=dockerfile.encode(), check=True, stdout=subprocess.DEVNULL)
    return tag


def build_base_image(target):
    """Make base_image's image available for this machine: already here, pulled from REGISTRY, or built."""
    tag = base_image(target)
    arch = subprocess.run(["docker", "version", "-f", "{{.Server.Arch}}"], capture_output=True, text=True).stdout.strip()
    if image_arch(tag) == arch:
        return tag
    # .github/workflows/nginx-tests-image.yml pushes every image main builds, so a machine
    # whose containers cannot reach apt or GitHub can still run the tests. Docker may pull
    # an image built for another architecture with only a warning, so check what came.
    published = f"{REGISTRY}/{tag}"
    if subprocess.run(["docker", "pull", "-q", "--platform", f"linux/{arch}", published], capture_output=True).returncode == 0:
        if image_arch(published) == arch:
            subprocess.run(["docker", "tag", published, tag], check=True)
            return tag
        subprocess.run(["docker", "rmi", "-f", published], capture_output=True)
    subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)
    subprocess.run(["docker", "build", "-q", "--target", target, "-t", tag, str(TESTS_DIR)],
                   check=True, stdout=subprocess.DEVNULL)
    return tag


EXTRA_NAME = re.compile(r"[A-Za-z0-9_.-]+\.t")
# The line by which an extra file names its stage, e.g. "# twinx-stage: 10".
STAGE_MARKER = re.compile(rb"^#[ \t]*twinx-stage:[ \t]*([1-9][0-9]{0,3})[ \t]*\r?$", re.MULTILINE)


def stage_markers(extra_dir):
    """Stage -> the .t files of extra_dir that name it with a "# twinx-stage: <n>" line (n from 1
    to 9999 without leading zeros; the first such line counts; files without one are left out)."""
    found = {}
    directory = Path(extra_dir)
    if not directory.is_dir():
        return found
    for path in sorted(directory.glob("*.t")):
        if not EXTRA_NAME.fullmatch(path.name) or not path.is_file():
            continue
        try:
            match = STAGE_MARKER.search(path.read_bytes())
        except OSError:
            continue
        if match:
            found.setdefault(int(match.group(1)), []).append(path.name)
    return found


def stage_lists(harness=HARNESS):
    """Stage number -> its files: the lists of harness/stages.toml, then the extra files whose
    marker (stage_markers) names that stage. A file named in two stages, by stages.toml or by
    a marker, counts only in the lower one. Stages left without files are left out."""
    stages = tomllib.loads((Path(harness) / "stages.toml").read_text())
    lists = {int(k[len("stage"):]): list(v.get("files", [])) for k, v in stages.items()
             if k.startswith("stage") and k[len("stage"):].isdigit()}
    for n, names in stage_markers(Path(harness) / "nginx-tests" / "extra").items():
        lists.setdefault(n, []).extend(names)
    seen = set()
    for n in sorted(lists):
        kept = []
        for name in lists[n]:
            if name not in seen:
                seen.add(name)
                kept.append(name)
        lists[n] = kept
    return {n: lists[n] for n in sorted(lists) if lists[n]}


def pr_staged_files(stages_text, stage, extra_dir):
    """The files a pull request's stages.toml (stages_text, untrusted) lists under the open stage,
    or whose "# twinx-stage:" marker names the open stage, that are extra files it brings (in
    extra_dir) and main's lists (main_stage_files) do not have.

    Only names are taken from it: each must look like an extra file and be one of extra_dir's.
    A marker naming another stage is ignored. Malformed text gives none from stages.toml.
    The result, as JSON, is what $NGINX_TESTS_EXTRA_STAGED names.
    """
    try:
        listed = tomllib.loads(stages_text).get(f"stage{stage}", {}).get("files", [])
    except (tomllib.TOMLDecodeError, AttributeError, TypeError):
        listed = []
    if not isinstance(listed, list):
        listed = []
    listed = listed + stage_markers(extra_dir).get(stage, [])
    mains = set(main_stage_files(stage))
    files = []
    for name in listed:
        if (isinstance(name, str) and EXTRA_NAME.fullmatch(name) and name not in mains
                and name not in files and (Path(extra_dir) / name).is_file()):
            files.append(name)
    return {"stage": stage, "files": files}


def staged_extra():
    """The open stage and its files from $NGINX_TESTS_EXTRA_STAGED, checked again against
    $NGINX_TESTS_EXTRA; (None, []) when either is unset."""
    path, directory = os.environ.get("NGINX_TESTS_EXTRA_STAGED"), os.environ.get("NGINX_TESTS_EXTRA")
    if not path or not directory:
        return None, []
    try:
        found = json.loads(Path(path).read_text())
        stage, names = found["stage"], found["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return None, []
    if not isinstance(stage, int) or not isinstance(names, list):
        return None, []
    return stage, [n for n in names if isinstance(n, str) and EXTRA_NAME.fullmatch(n)
                   and (Path(directory) / n).is_file()]


def main_stage_files(stage):
    """The files of stages 1 to stage in main's harness: stages.toml and the markers (stage_lists)."""
    lists = stage_lists()
    files = []
    for n in range(1, stage + 1):
        files += lists.get(n, [])
    return files


def stage_files(stage):
    """main_stage_files, with the files staged_extra adds to its stage when that is one of them."""
    files = main_stage_files(stage)
    open_stage, added = staged_extra()
    if open_stage is not None and open_stage <= stage:
        files += [f for f in added if f not in files]
    return files


def extra_rerun(stage):
    """The files of $NGINX_TESTS_EXTRA that run in stages 1 to stage, in the stages' order:
    the only files whose results on nginx can differ from main's."""
    names = {p.name for p in extra_files()}
    return [f for f in stage_files(stage) if f in names]


def merge_results(base, fresh, replaced):
    """base's results (from --out) with each file named in replaced taken out, and fresh's
    results laid over them: a file of replaced that fresh does not have keeps no result,
    so no result of a file that changed is left over. The summary is base's, with fresh's
    image and the files counted again."""
    files = {name: r for name, r in base["files"].items() if name not in set(replaced)}
    files.update(fresh["files"])
    summary = dict(base.get("summary", {}))
    summary.update({"image": fresh["summary"]["image"], "files": len(files),
                    "rerun": sorted(fresh["files"])})
    return {"summary": summary, "files": files}


def longest_first(files, path):
    """The positions of files, in the order to start them: unknown files first, then longest first.

    The seconds come from earlier results (from --out) at path. Without them, the
    files keep their order.
    """
    seconds = read_seconds(path)
    # sorted is stable, so files with the same seconds, and unknown files, keep their order.
    return sorted(range(len(files)), key=lambda i: (files[i] in seconds, -seconds.get(files[i], 0)))


def read_seconds(path):
    """Each file's seconds in earlier results (from --out) at path; {} without them."""
    try:
        known = json.loads(Path(path).read_text())["files"] if path else {}
        return {name: float(r["seconds"]) for name, r in known.items()
                if isinstance(r, dict) and isinstance(r.get("seconds"), (int, float))}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def parse_shard(text):
    """(I, N) from "I/N", 1 <= I <= N; ValueError otherwise."""
    index, _, count = text.partition("/")
    index, count = int(index), int(count)
    if not 1 <= index <= count:
        raise ValueError(f"not a shard: {text}")
    return index, count


def shard_files(files, count, seconds):
    """files in count parts (lists, in files' order) for count runners.

    Files without seconds go first, each to the part a hash of its name picks (stable
    across runners and runs). Then the files with seconds, longest first, each to the
    part with the fewest seconds so far (the lowest part on a tie); a file without
    seconds counts as the mean of the known ones.
    """
    parts = [[] for _ in range(count)]
    load = [0.0] * count
    mean = sum(seconds.values()) / len(seconds) if seconds else 0.0
    for name in files:
        if name not in seconds:
            part = int(hashlib.sha256(name.encode()).hexdigest(), 16) % count
            parts[part].append(name)
            load[part] += mean
    for name in sorted((f for f in files if f in seconds), key=lambda f: (-seconds[f], f)):
        part = min(range(count), key=lambda i: (load[i], i))
        parts[part].append(name)
        load[part] += seconds[name]
    position = {name: i for i, name in enumerate(files)}
    return [sorted(part, key=position.get) for part in parts]


def merge_shards(parts):
    """The results of the N runs of --shard I/N (from --out), as one run's results.

    Fails (ValueError) unless the parts are shards 1 to N of the same N, each once, no file
    is in two of them, every part split the same files (its summary's "split") and the parts
    together hold exactly those files: a missing part or file would otherwise read as not run.
    """
    shards = {}
    for part in parts:
        index, count = parse_shard(str(part["summary"].get("shard", "")))
        if index in shards or (shards and count != next(iter(shards.values()))["count"]):
            raise ValueError(f"shard {index}/{count} twice or of another count")
        shards[index] = {"count": count, "part": part}
    if not shards or sorted(shards) != list(range(1, next(iter(shards.values()))["count"] + 1)):
        raise ValueError(f"shards {sorted(shards)}: not all of them")
    files = {}
    for index in sorted(shards):
        for name, result in shards[index]["part"]["files"].items():
            if name in files:
                raise ValueError(f"{name} in two shards")
            files[name] = result
    splits = {json.dumps(s["part"]["summary"].get("split")) for s in shards.values()}
    if len(splits) != 1:
        raise ValueError("the shards split different lists of files; re-run the judge")
    split = shards[1]["part"]["summary"].get("split")
    if not isinstance(split, list):
        raise ValueError("a shard does not say which files were split")
    if set(files) != set(split):
        missing, extra = sorted(set(split) - set(files)), sorted(set(files) - set(split))
        raise ValueError(f"the shards do not cover the files split: missing {missing}, not split {extra}")
    first = shards[1]["part"]["summary"]
    summary = {key: first.get(key) for key in ("target", "image", "stage")}
    summary.update({
        "finished_at": max(s["part"]["summary"].get("finished_at", "") for s in shards.values()),
        "seconds": max(s["part"]["summary"].get("seconds", 0) for s in shards.values()),
        "files": len(files),
        "shards": {str(i): s["part"]["summary"].get("seconds") for i, s in sorted(shards.items())},
    })
    return {"summary": summary, "files": files}


def parse_tap(text):
    """Subtest number -> "ok", "not ok" or "skip", the plan, and a whole-file skip."""
    tests, planned, skip_all = {}, None, None
    for line in text.splitlines():
        if match := PLAN.match(line):
            planned = int(match.group(1))
            if planned == 0:
                skip_all = match.group(2) or "skipped"
        elif match := RESULT.match(line):
            # Keyed by number and name: when a server refuses its configuration, the
            # checks Test::Nginx runs at exit ("no alerts", ...) take numbers 1 and 2,
            # and must not count as the file's own subtests 1 and 2.
            name = DIRECTIVE.sub("", match.group(3)).strip().lstrip("-").strip()
            key = f"{match.group(2)} {name}".strip()
            if SKIP.search(match.group(3)):
                tests[key] = "skip"
            else:
                tests[key] = "not ok" if match.group(1) else "ok"
    return tests, planned, skip_all


def read_checks(directory):
    """The checks check-configs.sh left in directory, in the order the servers started."""
    checks = []
    for entry in sorted((p for p in directory.iterdir() if p.name.isdigit()), key=lambda p: int(p.name)):
        prefix = (entry / "prefix").read_text(errors="replace") if (entry / "prefix").exists() else ""
        notes = (entry / "notes").read_text(errors="replace") if (entry / "notes").exists() else ""
        status = (entry / "status").read_text().strip() if (entry / "status").exists() else ""
        testdir = prefix.rstrip("/")
        if testdir:
            notes = notes.replace(testdir, "%%TESTDIR%%")
        checks.append({"notes": notes.splitlines(), "exit": int(status) if status.isdigit() else None})
    return checks


def run_file(tag, name, binary, check_configs=False):
    container = f"twinx-test-{uuid.uuid4().hex[:12]}"
    command = [
        "docker", "run", "--rm", "--name", container, "--network", "none",
        "--user", "65534:65534", "--read-only", "--tmpfs", "/tmp:rw,exec,size=512m",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", "512", "--memory", "2g", "-e", "HOME=/tmp", "-w", "/nginx-tests",
    ]
    if binary is None:
        command += ["-e", f"TEST_NGINX_BINARY={NGINX_BINARY}"]
    elif check_configs:
        checks_dir = Path(tempfile.mkdtemp(prefix="twinx-checks-"))
        os.chmod(checks_dir, 0o777)
        command += ["-v", f"{binary}:{TWINX_BINARY}:ro", "-v", f"{CHECK_WRAPPER}:{CHECK_BINARY}:ro",
                    "-v", f"{checks_dir}:/checks", "-e", f"TEST_NGINX_BINARY={CHECK_BINARY}"]
    else:
        command += ["-v", f"{binary}:{TWINX_BINARY}:ro", "-e", f"TEST_NGINX_BINARY={TWINX_BINARY}"]
    command += [tag, "timeout", str(TIMEOUT), "perl", "tap.pl", name]
    started = time.monotonic()
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=TIMEOUT + 30)
        stdout, stderr, status = done.stdout, done.stderr, done.returncode
    except subprocess.TimeoutExpired as expired:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        stdout, stderr, status = expired.stdout or "", expired.stderr or "", None
        stdout = stdout if isinstance(stdout, str) else stdout.decode(errors="replace")
        stderr = stderr if isinstance(stderr, str) else stderr.decode(errors="replace")
    tests, planned, skip_all = parse_tap(stdout)
    result = {
        "file": name,
        "planned": planned,
        "skip_all": skip_all,
        "tests": tests,
        "exit": status,
        "seconds": round(time.monotonic() - started, 1),
        "stderr": stderr[-4000:],
    }
    if binary is not None and check_configs:
        result["checks"] = read_checks(checks_dir)
        shutil.rmtree(checks_dir, ignore_errors=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--twinx", help="the twinx binary to test")
    target.add_argument("--nginx", action="store_true", help="test the reference nginx instead")
    parser.add_argument("files", nargs="*", help="test files (default: every file up to the current stage)")
    parser.add_argument("--stage", type=int, help="the stage whose files to run (default: status/stage.txt)")
    parser.add_argument("--out", help="write the results as JSON to this file")
    parser.add_argument("--reference", help="results for nginx to compare with (from --nginx --out)")
    parser.add_argument("--durations", help="earlier results (from --out) whose seconds decide the order files start in")
    parser.add_argument("--check-configs", action="store_true",
                        help="run twinx check on each configuration a test starts twinx with (twinx only)")
    parser.add_argument("--over", help="with --nginx: run only the files of $NGINX_TESTS_EXTRA in the stage, "
                        "and write these results (from --out) with theirs laid over them to --out")
    parser.add_argument("--shard", help="I/N: run only the I-th of N parts of the files (shard_files), "
                        "split by the seconds in --durations")
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("NGINX_TESTS_JOBS", 8)))
    args = parser.parse_args()
    if args.check_configs and not args.twinx:
        parser.error("--check-configs needs --twinx")
    if args.over and (not args.nginx or args.files or not args.out):
        parser.error("--over needs --nginx and --out, and no files")
    shard = None
    if args.shard:
        try:
            shard = parse_shard(args.shard)
        except ValueError:
            parser.error("--shard needs I/N with 1 <= I <= N")
        if args.over:
            parser.error("--shard does not go with --over")

    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        print("harness: cannot reach the Docker daemon", file=sys.stderr)
        return 2
    stage = args.stage or int((REPO / "status" / "stage.txt").read_text().strip())
    known = stage_files(stage)
    files = extra_rerun(stage) if args.over else args.files or known
    unknown = [f for f in files if f not in known]
    if unknown:
        print(f"harness: not in stages 1-{stage}: {unknown}", file=sys.stderr)
        return 2
    split = None
    if shard:
        split = sorted(files)
        files = shard_files(files, shard[1], read_seconds(args.durations))[shard[0] - 1]

    binary = None
    if args.twinx:
        binary = Path(args.twinx).resolve()
    # With --over and no file to run, no image is needed: main's results hold as they are.
    tag = image("nginx") if args.over and not files else build_image("nginx" if binary is None else "twinx")
    started = time.monotonic()
    if binary is not None and not binary.is_file():
        results = [{"file": f, "planned": None, "skip_all": None, "tests": {}, "exit": None,
                    "seconds": 0, "stderr": f"twinx binary not found at {binary}"} for f in files]
    else:
        # The executor queues one file per task, in the order given, so a worker that
        # comes free starts the next file in that order.
        order = longest_first(files, args.durations)
        results = [None] * len(files)
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for i, result in zip(order, pool.map(
                    lambda i: run_file(tag, files[i], binary, args.check_configs), order)):
                results[i] = result

    reference = json.loads(Path(args.reference).read_text())["files"] if args.reference else None
    for r in results:
        oks = {n for n, s in r["tests"].items() if s == "ok"}
        state = f"skipped ({r['skip_all']})" if r["skip_all"] else f"{len(oks)} of {r['planned'] or len(r['tests'])} ok"
        if reference is not None and r["file"] in reference:
            expected = {n for n, s in reference[r["file"]]["tests"].items() if s == "ok"}
            if expected:
                missing = sorted(expected - oks, key=lambda k: int(k.split()[0]))
                state = "PASS" if not missing else f"FAIL, not ok: {', '.join(k.split()[0] for k in missing)}"
            else:
                state = "not expected (nginx passes no subtest here)"
        print(f"{r['file']}: {state}")
    summary = {
        "target": "nginx" if binary is None else "twinx",
        "image": tag,
        "stage": stage,
        "finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "seconds": round(time.monotonic() - started, 1),
        "files": len(results),
    }
    if shard:
        summary["shard"] = f"{shard[0]}/{shard[1]}"
        # Every file split over the shards, so merge_shards can check the parts cover exactly them.
        summary["split"] = split
    out = {"summary": summary, "files": {r["file"]: r for r in results}}
    if args.over:
        out = merge_results(json.loads(Path(args.over).read_text()), out, [p.name for p in extra_files()])
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
