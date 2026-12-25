#!/usr/bin/env python3

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
import zipfile
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
REPO = Path(os.environ.get("TWINX_REPO") or HARNESS.parent).resolve()
TESTS_DIR = HARNESS / "nginx-tests"
EXTRA_DIR = TESTS_DIR / "extra"

RUST_IMAGE = "rust@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37"

REGISTRY = "ghcr.io/shinagawa-web"

NGINX_BINARY = "/usr/sbin/nginx"
TWINX_BINARY = "/usr/local/bin/twinx"
CHECK_WRAPPER = HARNESS / "check-configs.sh"
SECONDS_FILE = HARNESS / "seconds.json"
DEFAULT_SECONDS = 5.0
SHARD_COUNT = 2
SECONDS_MOVED = 2.0
CHECK_BINARY = "/usr/local/bin/twinx-check-configs"
TIMEOUT = 300
TIMEOUT_STATUS = 124

PLAN = re.compile(r"^1\.\.(\d+)(?:\s*#\s*skip\S*\s*(.*))?$", re.IGNORECASE)
RESULT = re.compile(r"^(not )?ok (\d+)\b(.*)$")
SKIP = re.compile(r"#\s*(?:todo\s*&\s*)?skip", re.IGNORECASE)
DIRECTIVE = re.compile(r"\s#\s*(todo|skip)\b.*$", re.IGNORECASE)


def extra_files():
    directory = os.environ.get("NGINX_TESTS_EXTRA")
    if not directory:
        return []
    found = {}
    for path in [*Path(directory).glob("*.t"), *Path(directory).glob("pending/*.t")]:
        if not path.is_file():
            continue
        if path.name in found:
            raise ValueError(f"{path.name} is both in extra/ and in extra/pending/")
        found[path.name] = path
    return [found[name] for name in sorted(found)]


def base_image(target):
    digest = hashlib.sha256()
    for path in sorted(p for p in TESTS_DIR.rglob("*") if p.is_file()):
        relative = path.relative_to(TESTS_DIR)
        if relative.parts[0] == "extra":
            continue
        digest.update(str(relative).encode() + b"\0" + path.read_bytes())
    return f"twinx-nginx-tests:{digest.hexdigest()[:12]}-{target}"


def image_arch(tag):
    out = subprocess.run(["docker", "image", "inspect", "-f", "{{.Architecture}}", tag], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 else None


def regular_file(path):
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def extra_sources(extra_dir=EXTRA_DIR):
    found = {}
    linked = any(d.is_symlink() for d in (extra_dir.parent, extra_dir))
    for directory in [] if linked else [extra_dir, extra_dir / "pending"]:
        if directory.is_symlink() or not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.t")):
            if EXTRA_NAME.fullmatch(path.name) and regular_file(path):
                found[path.name] = Path(os.path.abspath(path))
    for path in extra_files():
        if EXTRA_NAME.fullmatch(path.name) and regular_file(path):
            found[path.name] = Path(os.path.abspath(path))
    return found


def build_base_image(target):
    tag = base_image(target)
    arch = subprocess.run(["docker", "version", "-f", "{{.Server.Arch}}"], capture_output=True, text=True).stdout.strip()
    if image_arch(tag) == arch:
        return tag
    published = f"{REGISTRY}/{tag}"
    if subprocess.run(["docker", "pull", "-q", "--platform", f"linux/{arch}", published], capture_output=True).returncode == 0:
        if image_arch(published) == arch:
            subprocess.run(["docker", "tag", published, tag], check=True)
            print(f"harness: pulled {published}", file=sys.stderr)
            return tag
        subprocess.run(["docker", "rmi", "-f", published], capture_output=True)
    subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)
    subprocess.run(["docker", "build", "-q", "--target", target, "-t", tag, str(TESTS_DIR)],
                   check=True, stdout=subprocess.DEVNULL)
    print(f"harness: built {tag}, {published} was not published", file=sys.stderr)
    return tag


EXTRA_NAME = re.compile(r"[A-Za-z0-9_.-]+\.t")


def place_states(data, extra):
    if not isinstance(data, dict):
        raise ValueError("tests.toml is not a table")
    unknown = sorted(repr(k) for k in set(data) - {"judged", "pending", "out", "root"})
    if unknown:
        raise ValueError(f"tests.toml: unknown keys {', '.join(unknown)}")
    found = {}

    def place(name, state):
        if not isinstance(name, str) or not EXTRA_NAME.fullmatch(name):
            raise ValueError(f"not a test file name: {name!r}")
        if name in found:
            raise ValueError(f"{name} is both {found[name]} and {state}")
        found[name] = state

    def upstream(name):
        if not isinstance(name, str) or not EXTRA_NAME.fullmatch(name):
            raise ValueError(f"tests.toml: not a test file name: {name!r}")
        if name.startswith("twinx_"):
            raise ValueError(f"tests.toml lists the extra file {name}; extra files live in extra/")
        return name

    for state in ("judged", "pending"):
        names = data.get(state, [])
        if not isinstance(names, list):
            raise ValueError(f"tests.toml: {state} is not a list")
        for name in names:
            place(upstream(name), state)
    root = data.get("root", [])
    if not isinstance(root, list):
        raise ValueError("tests.toml: root is not a list")
    for name in root:
        if not isinstance(name, str) or not EXTRA_NAME.fullmatch(name):
            raise ValueError(f"tests.toml: not a test file name: {name!r}")
    out = data.get("out", {})
    if not isinstance(out, dict):
        raise ValueError("tests.toml: out is not a table")
    for name, reason in out.items():
        upstream(name)
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{name}: out without a reason")
        place(name, "out")
    for name, state in extra:
        place(name, state)
    return found


EXTRA_SUBDIRS = {"pending": "pending", "out": "out"}


def extra_states(entries):
    found = []
    for path in sorted(entries):
        regular, text = entries[path]
        parts = path.split("/")
        if not regular:
            raise ValueError(f"extra/{path!r} is not a regular file")
        if not parts[-1].endswith((".t", ".reason")):
            continue
        if len(parts) > 2 or (len(parts) == 2 and parts[0] not in EXTRA_SUBDIRS):
            raise ValueError(f"extra/{path!r}: tests go in extra/, extra/pending/ or extra/out/")
        if parts[-1].endswith(".reason"):
            continue
        name = parts[-1]
        if not EXTRA_NAME.fullmatch(name) or not name.startswith("twinx_"):
            raise ValueError(f"extra/{path!r}: extra test names are twinx_<name>.t of A-Z a-z 0-9 _ . -")
        state = EXTRA_SUBDIRS[parts[0]] if len(parts) == 2 else "judged"
        if state == "out":
            reason = entries.get(path[:-2] + ".reason")
            if not reason or not reason[0] or not (reason[1] or "").strip():
                raise ValueError(f"{name}: out without a reason in extra/out/{name[:-2]}.reason")
        found.append((name, state))
    return found


def extra_entries(extra_dir):
    entries = {}
    root = Path(extra_dir)
    if not root.exists() and not root.is_symlink():
        return entries
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_dir() and not path.is_symlink():
            continue
        regular = path.is_file() and not path.is_symlink()
        text = path.read_bytes().decode("utf-8", "replace") if regular and path.name.endswith(".reason") else None
        entries[relative] = (regular, text)
    return entries


def read_tests_toml(regular, raw):
    if not regular or raw is None:
        raise ValueError("tests.toml is missing or not a regular file")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"tests.toml is not UTF-8: {error}") from None
    return tomllib.loads(text)


def file_entry(path):
    path = Path(path)
    regular = path.is_file() and not path.is_symlink()
    return regular, path.read_bytes() if regular else None


def states_of(tests_toml, entries):
    return place_states(read_tests_toml(*tests_toml), extra_states(entries))


def root_files(harness=HARNESS):
    try:
        data = read_tests_toml(*file_entry(Path(harness) / "tests.toml"))
    except (OSError, ValueError):
        return set()
    names = data.get("root", [])
    return {n for n in names if isinstance(n, str)} if isinstance(names, list) else set()


def states(harness=HARNESS):
    return states_of(file_entry(Path(harness) / "tests.toml"),
                     extra_entries(Path(harness) / "nginx-tests" / "extra"))


NOT_PASSING = HARNESS / "nginx-not-passing"
NOT_PASSING_KEYS = {"subtests", "skip_all", "did_not_run", "exit", "why"}
NOT_PASSING_STATES = {"not ok", "skip"}
SUBTEST_KEY = re.compile(r"\d+(?: .*)?")


def read_not_passing(path):
    path = Path(path)
    name = path.name.removesuffix(".json")
    where = f"{path.parent.name}/{path.name}"
    if path.name == name or not EXTRA_NAME.fullmatch(name):
        raise ValueError(f"{where}: not <test file>.json")
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"{where}: not a regular file")
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or not data:
        raise ValueError(f"{where}: not a non-empty object")
    unknown = sorted(set(data) - NOT_PASSING_KEYS)
    if unknown:
        raise ValueError(f"{where}: unknown keys {', '.join(unknown)}")
    subtests = data.get("subtests", {})
    if not isinstance(subtests, dict) or ("subtests" in data and not subtests):
        raise ValueError(f"{where}: subtests is not a non-empty object")
    for key, state in subtests.items():
        if not SUBTEST_KEY.fullmatch(key) or state not in NOT_PASSING_STATES:
            raise ValueError(f"{where}: not a subtest nginx does not pass: {key!r}: {state!r}")
    for key in ("skip_all", "did_not_run"):
        if key in data and (not isinstance(data[key], str) or not data[key].strip()):
            raise ValueError(f"{where}: {key} is not a non-empty string")
    if "exit" in data and (type(data["exit"]) is not int or not 0 < data["exit"] < 256):
        raise ValueError(f"{where}: exit is not an exit status from 1 to 255")
    why = data.get("why", {})
    if not isinstance(why, dict) or ("why" in data and not why):
        raise ValueError(f"{where}: why is not a non-empty object")
    for key, reason in why.items():
        if key not in subtests or not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{where}: why is not a reason for a recorded subtest: {key!r}: {reason!r}")
    found = {"subtests": dict(subtests), "skip_all": data.get("skip_all"), "did_not_run": data.get("did_not_run")}
    if "exit" in data:
        found["exit"] = data["exit"]
    if why:
        found["why"] = dict(why)
    return name, found


def nginx_records(directory=NOT_PASSING):
    directory = Path(directory)
    if not directory.is_dir():
        return {}
    return dict(read_not_passing(path) for path in sorted(directory.iterdir()))


def nginx_not_passing(names, directory=NOT_PASSING):
    records = nginx_records(directory)
    return {name: records.get(name, {"subtests": {}, "skip_all": None, "did_not_run": None}) for name in names}


EXTRA_PREFIX = "harness/nginx-tests/extra/"
REGULAR_MODES = {"100644", "100755"}


def tree_entries(tree, repo=REPO):
    listed = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-z", "--format=%(objectmode) %(path)",
                             tree, "--", EXTRA_PREFIX], capture_output=True, check=True).stdout
    entries = {}
    for line in listed.decode("utf-8", "surrogateescape").split("\0"):
        if not line:
            continue
        mode, _, path = line.partition(" ")
        if not path.startswith(EXTRA_PREFIX):
            continue
        relative = path[len(EXTRA_PREFIX):]
        regular = mode in REGULAR_MODES
        text = None
        if regular and relative.endswith(".reason"):
            text = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{tree}:{path}"],
                                  capture_output=True, check=True).stdout.decode("utf-8", "replace")
        entries[relative] = (regular, text)
    return entries


TESTS_TOML = "harness/tests.toml"


def tree_tests_toml(tree, repo=REPO):
    listed = subprocess.run(["git", "-C", str(repo), "ls-tree", "-z", "--format=%(objectmode) %(path)",
                             tree, "--", TESTS_TOML], capture_output=True, check=True).stdout
    for line in listed.decode("utf-8", "surrogateescape").split("\0"):
        mode, _, path = line.partition(" ")
        if path == TESTS_TOML:
            if mode not in REGULAR_MODES:
                return False, None
            return True, subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{tree}:{TESTS_TOML}"],
                                        capture_output=True, check=True).stdout
    return False, None


def pr_states(tests_toml, entries, harness=HARNESS):
    try:
        found = states_of(tests_toml, entries)
    except (ValueError, AttributeError, TypeError) as error:
        return {"problem": f"tests.toml or extra/ of this pull request: {error}"}
    mains = set(main_run_files(harness))
    files = sorted(n for n, s in found.items()
                   if s in ("judged", "pending") and n.startswith("twinx_") and n not in mains)
    return {"states": found, "files": files}


def pr_states_files():
    path = os.environ.get("NGINX_TESTS_PR_STATES")
    if not path or not os.environ.get("NGINX_TESTS_EXTRA"):
        return []
    try:
        names = json.loads(Path(path).read_text())["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    if not isinstance(names, list):
        return []
    present = {p.name for p in extra_files()}
    return [n for n in names if isinstance(n, str) and EXTRA_NAME.fullmatch(n) and n in present]


def main_states(harness=HARNESS):
    try:
        return states(harness), None
    except (ValueError, AttributeError, TypeError) as error:
        return None, str(error)


def running(found):
    return sorted(name for name, state in found.items() if state in ("judged", "pending"))


def main_run_files(harness=HARNESS):
    found, _ = main_states(harness)
    return running(found or {})


def pr_run_files():
    path = os.environ.get("NGINX_TESTS_PR_STATES")
    if not path:
        return []
    try:
        found = json.loads(Path(path).read_text())["states"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    if not isinstance(found, dict):
        return []
    return running({n: s for n, s in found.items() if isinstance(n, str) and EXTRA_NAME.fullmatch(n)})


def run_files(harness=HARNESS):
    found, problem = main_states(harness)
    if problem:
        return pr_run_files()
    files = running(found)
    return files + [f for f in pr_states_files() if f not in files]


def extra_run_files(harness=HARNESS):
    return [name for name in running(states(harness)) if name.startswith("twinx_")]


def nginx_failure(result, record):
    import ci
    if result.get("skip_all"):
        return None
    if result.get("exit") is None:
        return "timed out"
    tests = result.get("tests") or {}
    if not tests:
        return None if record.get("did_not_run") else f"no subtest ran, exit {result['exit']}"
    found = {int(key.split()[0]): state for key, state in tests.items()}
    bad = set(range(1, (result.get("planned") or 0) + 1)) - set(found)
    if result["exit"] != 0:
        bad |= {n for n, state in found.items() if state == "not ok"}
    bad -= {int(key.split()[0]) for key in record.get("subtests", {})}
    reasons = [f"not ok: {', '.join(map(str, sorted(bad)))}"] if bad else []
    if ci.unexplained_exit(result) and result["exit"] != record.get("exit"):
        reasons.append(f"exit {result['exit']}")
    return "; ".join(reasons) or None


def nginx_failures(out, records=None):
    records = nginx_records() if records is None else records
    return {name: why for name, result in sorted(out["files"].items())
            if (why := nginx_failure(result, records.get(name, {})))}


def nginx_summary(out, records=None):
    failing = nginx_failures(out, records)
    failed, others, whole = [], [], 0
    for name, result in sorted(out["files"].items()):
        states = [state for _, state in sorted((int(key.split()[0]), state)
                                               for key, state in (result.get("tests") or {}).items())]
        total = result.get("planned") or len(states)
        row = f"| {name} | {states.count('ok')} / {total} |"
        if name in failing:
            failed.append(f"{row} {failing[name]} |")
        elif result.get("skip_all"):
            others.append(f"{row} skipped whole: {result['skip_all']} |")
        elif not states:
            others.append(f"{row} known not to run on nginx |")
        elif result["exit"] == 0 and states.count("ok") == total:
            whole += 1
        else:
            kinds = [f"{states.count('skip')} skipped"] if "skip" in states else []
            if "not ok" in states:
                kinds.append(f"{states.count('not ok')} {'TODO' if result['exit'] == 0 else 'known not to pass'}")
            others.append(f"{row} {', '.join(kinds) or 'known not to pass'} |")
    lines = [f"## Extra tests on nginx\n\n{len(failed)} of {len(out['files'])} files fail on nginx; "
             f"{whole} pass every subtest."]
    if failed:
        lines.append("\nFiles that fail:\n\n| file | ok / total | why |\n|---|---|---|")
        lines.extend(failed)
    if others:
        lines.append("\nFiles that do not fail but do not pass every subtest:\n\n| file | ok / total | why |\n|---|---|---|")
        lines.extend(others)
    return "\n".join(lines) + "\n"


def extra_rerun(harness=HARNESS):
    names = {p.name for p in extra_files()}
    return [f for f in run_files(harness) if f in names]


def merge_results(base, fresh, replaced):
    files = {name: r for name, r in base["files"].items() if name not in set(replaced)}
    files.update(fresh["files"])
    summary = dict(base.get("summary", {}))
    summary.update({"image": fresh["summary"]["image"], "files": len(files),
                    "rerun": sorted(fresh["files"])})
    return {"summary": summary, "files": files}


def longest_first(files, path):
    seconds = read_seconds(path)
    return sorted(range(len(files)), key=lambda i: (files[i] in seconds, -seconds.get(files[i], 0)))


def seconds_of(data):
    known = data.get("files") if isinstance(data, dict) else None
    if not isinstance(known, dict):
        return {}
    return {name: float(r["seconds"]) for name, r in known.items()
            if re.fullmatch(r"[A-Za-z0-9_.-]+\.t", name) and isinstance(r, dict)
            and isinstance(r.get("seconds"), (int, float)) and not isinstance(r["seconds"], bool)
            and math.isfinite(r["seconds"]) and r["seconds"] > 0}


def read_seconds(path):
    try:
        return seconds_of(json.loads(Path(path).read_text())) if path else {}
    except Exception:
        return {}


def judged_seconds(archive):
    try:
        with zipfile.ZipFile(archive) as packed:
            if any(packed.getinfo(n).file_size > 64 << 20 for n in ("verdict.json", "results.json")):
                return {}
            verdict = json.loads(packed.read("verdict.json"))
            if not isinstance(verdict, dict) or verdict.get("passed") is not True:
                return {}
            return seconds_of(json.loads(packed.read("results.json")))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile):
        return {}


def record_seconds(older, fresh):
    seconds = dict(older)
    seconds.update(fresh)
    return {"files": {name: {"seconds": round(s, 1)} for name, s in sorted(seconds.items())}}


def parse_shard(text):
    index, _, count = text.partition("/")
    index, count = int(index), int(count)
    if not 1 <= index <= count:
        raise ValueError(f"not a shard: {text}")
    return index, count


def shard_files(files, count, seconds):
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


def planned_seconds(files, path=SECONDS_FILE):
    known = read_seconds(path)
    return {name: known.get(name, DEFAULT_SECONDS) for name in files}


def plan_split(files, count, seconds):
    parts = shard_files(files, count, seconds)
    return {"count": count, "files": {name: i + 1 for i, part in enumerate(parts) for name in part}}


def seconds_refresh(files, older, fresh, count=SHARD_COUNT, moved=SECONDS_MOVED):
    record = record_seconds(older, fresh)
    newer = seconds_of(record)

    def planned(known):
        return plan_split(files, count, {name: known.get(name, DEFAULT_SECONDS) for name in files})

    split_changed = planned(older) != planned(newer)
    moved_files = sorted(name for name in newer
                         if name not in older or abs(newer[name] - older[name]) > moved)
    return {"record": record, "split_changed": split_changed, "moved": moved_files,
            "needed": split_changed or bool(moved_files)}


def read_split(path):
    plan = json.loads(Path(path).read_text())
    count, placed = plan["count"], plan["files"]
    if not isinstance(count, int) or count < 1 or not isinstance(placed, dict):
        raise ValueError(f"not a split: {path}")
    return plan


def handed_shard(files, index, count, plan):
    if plan["count"] != count:
        raise ValueError(f"the split is for {plan['count']} shards, not {count}")

    def place(name):
        part = plan["files"].get(name)
        if isinstance(part, int) and 1 <= part <= count:
            return part
        return int(hashlib.sha256(name.encode()).hexdigest(), 16) % count + 1

    return [name for name in files if place(name) == index]


def merge_shards(parts):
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
        raise ValueError("the shards split different lists of files; re-run ci")
    split = shards[1]["part"]["summary"].get("split")
    if not isinstance(split, list):
        raise ValueError("a shard does not say which files were split")
    if set(files) != set(split):
        missing, extra = sorted(set(split) - set(files)), sorted(set(files) - set(split))
        raise ValueError(f"the shards do not cover the files split: missing {missing}, not split {extra}")
    first = shards[1]["part"]["summary"]
    summary = {key: first.get(key) for key in ("target", "image")}
    summary.update({
        "finished_at": max(s["part"]["summary"].get("finished_at", "") for s in shards.values()),
        "seconds": max(s["part"]["summary"].get("seconds", 0) for s in shards.values()),
        "files": len(files),
        "shards": {str(i): s["part"]["summary"].get("seconds") for i, s in sorted(shards.items())},
    })
    return {"summary": summary, "files": files}


def parse_tap(text):
    tests, planned, skip_all = {}, None, None
    for line in text.splitlines():
        if match := PLAN.match(line):
            planned = int(match.group(1))
            if planned == 0:
                skip_all = match.group(2) or "skipped"
        elif match := RESULT.match(line):
            name = DIRECTIVE.sub("", match.group(3)).strip().lstrip("-").strip()
            key = f"{match.group(2)} {name}".strip()
            if SKIP.search(match.group(3)):
                tests[key] = "skip"
            else:
                tests[key] = "not ok" if match.group(1) else "ok"
    return tests, planned, skip_all


def read_checks(directory):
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


def kept(result, record):
    import ci
    return bool(ci.failures(result, record))


def keep_testdir(workdir, dest):
    copied = 0
    for top, dirs, files in os.walk(workdir):
        rel = Path(top).relative_to(workdir)
        for d in dirs:
            if not os.path.islink(os.path.join(top, d)):
                (dest / rel / d).mkdir(parents=True, exist_ok=True)
        for f in files:
            path = os.path.join(top, f)
            if stat.S_ISREG(os.lstat(path).st_mode):
                (dest / rel).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, dest / rel / f)
                copied += 1
    return copied


OPEN_TESTDIR = ["find", "/testdir", "-mindepth", "1", "-maxdepth", "1", "-exec", "chmod", "-R", "a+rwX", "{}", "+"]


def open_testdir(tag, workdir):
    try:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "65534:65534",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                        "-v", f"{workdir}:/testdir", tag, *OPEN_TESTDIR],
                       capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        pass


def settle_testdir(tag, workdir, result, keep, timed_out):
    dest, record = keep
    if timed_out:
        open_testdir(tag, workdir)
    try:
        if any(workdir.iterdir()) and kept(result, record):
            if keep_testdir(workdir, dest / result["file"]):
                result["testdir_kept"] = True
    except OSError as error:
        result["testdir_error"] = str(error)
        shutil.rmtree(dest / result["file"], ignore_errors=True)
    shutil.rmtree(workdir, ignore_errors=True)
    if workdir.exists():
        open_testdir(tag, workdir)
        shutil.rmtree(workdir, ignore_errors=True)


def testdir_root():
    shm = Path("/dev/shm")
    return shm if shm.is_dir() and os.access(shm, os.W_OK) else None


UNPRIVILEGED = ["--user", "65534:65534", "--cap-drop", "ALL"]
ROOT = ["--user", "0:0", "--cap-drop", "ALL", *(a for c in ("BPF", "PERFMON", "NET_ADMIN", "NET_RAW", "CHOWN", "SETUID", "SETGID", "KILL")
                                                    for a in ("--cap-add", c))]


def run_file(tag, name, binary, check_configs=False, source=None, keep=None, root=False):
    container = f"twinx-test-{uuid.uuid4().hex[:12]}"
    command = [
        "docker", "run", "--rm", "--name", container, "--network", "none", "--sysctl", "net.ipv4.tcp_fastopen=3",
        *(a for n in (1, 2, 3) for a in ("--add-host", f"multi.test:127.0.0.{n}")),
        *(ROOT if root else UNPRIVILEGED), "--read-only", "--tmpfs", "/tmp:rw,exec,size=512m",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "512", "--memory", "2g", "-e", "HOME=/tmp", "-w", "/nginx-tests",
    ]
    if source is not None:
        command += ["-v", f"{source}:/nginx-tests/{name}:ro"]
        table = EXTRA_DIR / f"{name[:-2]}.tsv"
        if regular_file(table):
            command += ["-v", f"{table}:/nginx-tests/{table.name}:ro"]
    if binary is None:
        command += ["-e", f"TEST_NGINX_BINARY={NGINX_BINARY}"]
    elif check_configs:
        checks_dir = Path(tempfile.mkdtemp(prefix="twinx-checks-"))
        os.chmod(checks_dir, 0o777)
        command += ["-v", f"{binary}:{TWINX_BINARY}:ro", "-v", f"{CHECK_WRAPPER}:{CHECK_BINARY}:ro",
                    "-v", f"{checks_dir}:/checks", "-e", f"TEST_NGINX_BINARY={CHECK_BINARY}"]
    else:
        command += ["-v", f"{binary}:{TWINX_BINARY}:ro", "-e", f"TEST_NGINX_BINARY={TWINX_BINARY}"]
    if binary is not None and (rows := os.environ.get("NGINX_TESTS_ROWS")):
        command += ["-e", f"NGINX_TESTS_ROWS={rows}"]
    run = ["timeout", str(TIMEOUT), "perl", "tap.pl", name]
    if keep is not None:
        workdir = Path(tempfile.mkdtemp(prefix="twinx-testdir-", dir=testdir_root()))
        os.chmod(workdir, 0o777)
        command += ["-v", f"{workdir}:/testdir", "-e", "TMPDIR=/testdir", "-e", "TEST_NGINX_LEAVE=1"]
        run = ["sh", "-c", '"$@"; s=$?; if [ $s -eq 0 ]; then rm -rf /testdir/*; else ' + " ".join(OPEN_TESTDIR) + '; fi; '
               'exit $s', "sh"] + run
    command += [tag] + run
    started = time.monotonic()
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=TIMEOUT + 30)
        stdout, stderr, status = done.stdout, done.stderr, done.returncode
    except subprocess.TimeoutExpired as expired:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        stdout, stderr, status = expired.stdout or "", expired.stderr or "", None
        stdout = stdout if isinstance(stdout, str) else stdout.decode(errors="replace")
        stderr = stderr if isinstance(stderr, str) else stderr.decode(errors="replace")
    seconds = time.monotonic() - started
    timed_out = status is None or (status == TIMEOUT_STATUS and seconds >= TIMEOUT)
    tests, planned, skip_all = parse_tap(stdout)
    result = {
        "file": name,
        "planned": planned,
        "skip_all": skip_all,
        "tests": tests,
        "exit": None if timed_out else status,
        "seconds": round(seconds, 1),
        "stderr": stderr[-4000:],
    }
    if timed_out:
        result["timed_out"] = True
    if binary is not None and check_configs:
        result["checks"] = read_checks(checks_dir)
        shutil.rmtree(checks_dir, ignore_errors=True)
    if keep is not None:
        settle_testdir(tag, workdir, result, keep, status is None)
    return result


def keep_plan(files, dest, harness=HARNESS):
    found, _ = main_states(harness)
    judged = sorted(n for n in files if (found or {}).get(n) == "judged")
    try:
        records = nginx_not_passing(judged, Path(harness) / "nginx-not-passing")
    except (OSError, ValueError, AttributeError, TypeError):
        records = nginx_not_passing(judged, Path(harness) / "absent")
    dest.mkdir(parents=True, exist_ok=True)
    return {name: (dest, records[name]) for name in judged}


def main():
    parser = argparse.ArgumentParser(description="Run nginx-tests against twinx, or against nginx itself, and record every subtest.")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--twinx", help="the twinx binary to test")
    target.add_argument("--nginx", action="store_true", help="test the reference nginx instead")
    parser.add_argument("files", nargs="*", help="test files (default: the judged and pending files of tests.toml "
                        "and extra/, never the out ones)")
    parser.add_argument("--out", help="write the results as JSON to this file")
    parser.add_argument("--reference", help="results for nginx to compare with (from --nginx --out)")
    parser.add_argument("--durations", help="earlier results (from --out) whose seconds decide the order files start in")
    parser.add_argument("--check-configs", action="store_true",
                        help="run twinx check on each configuration a test starts twinx with (twinx only)")
    parser.add_argument("--over", help="with --nginx: run only the files of $NGINX_TESTS_EXTRA that run, "
                        "and write these results (from --out) with theirs laid over them to --out")
    parser.add_argument("--shard", help="I/N: run only the I-th of N parts of the files, as --split places them")
    parser.add_argument("--split", help="the split every shard is handed (from plan_split); "
                        "files it does not place go by the hash of their name")
    parser.add_argument("--keep", help="with --twinx: copy the test directory of each judged file that fails "
                        "into this directory, under the file's name")
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("NGINX_TESTS_JOBS", 8)))
    args = parser.parse_args()
    if args.check_configs and not args.twinx:
        parser.error("--check-configs needs --twinx")
    if args.keep and not args.twinx:
        parser.error("--keep needs --twinx")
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
        if not args.split:
            parser.error("--shard needs --split")
        try:
            plan = read_split(args.split)
        except (OSError, ValueError, KeyError, TypeError) as error:
            parser.error(f"--split: {error}")
    elif args.split:
        parser.error("--split needs --shard")

    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        print("harness: cannot reach the Docker daemon", file=sys.stderr)
        return 2
    known = run_files()
    files = extra_rerun() if args.over else args.files or known
    unknown = [f for f in files if f not in known]
    if unknown:
        print(f"harness: neither judged nor pending: {unknown}", file=sys.stderr)
        return 2
    split = None
    if shard:
        split = sorted(files)
        try:
            files = handed_shard(files, shard[0], shard[1], plan)
        except ValueError as error:
            print(f"harness: {error}", file=sys.stderr)
            return 2

    binary = None
    if args.twinx:
        binary = Path(args.twinx).resolve()
    tag = base_image("nginx") if args.over and not files else build_base_image("nginx" if binary is None else "twinx")
    sources = extra_sources()
    roots = root_files()
    started = time.monotonic()
    if binary is not None and not binary.is_file():
        results = [{"file": f, "planned": None, "skip_all": None, "tests": {}, "exit": None,
                    "seconds": 0, "stderr": f"twinx binary not found at {binary}"} for f in files]
    else:
        order = longest_first(files, args.durations)
        keeps = keep_plan(files, Path(args.keep)) if args.keep else {}
        results = [None] * len(files)
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            for i, result in zip(order, pool.map(
                    lambda i: run_file(tag, files[i], binary, args.check_configs, sources.get(files[i]),
                                       keeps.get(files[i]), files[i] in roots), order)):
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
        "finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "seconds": round(time.monotonic() - started, 1),
        "files": len(results),
    }
    if shard:
        summary["shard"] = f"{shard[0]}/{shard[1]}"
        summary["split"] = split
    out = {"summary": summary, "files": {r["file"]: r for r in results}}
    if args.over:
        out = merge_results(json.loads(Path(args.over).read_text()), out, [p.name for p in extra_files()])
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
