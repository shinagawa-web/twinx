#!/usr/bin/env python3

import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RUSTSEC = "https://github.com/RustSec/advisory-db"
ID = re.compile(r"(?:RUSTSEC|GHSA|CVE)-\w+(?:-\w+)*")
# "unsound" is informational for RustSec too, but it is a fault in the crate, so it counts here.
NO_FAULT = ("unmaintained", "notice")


def published(name, version):
    path = f"advisories?ecosystem=rust&affects={name}@{version}&per_page=100"
    done = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if done.returncode != 0:
        raise ValueError(done.stderr.strip() or f"gh exited with {done.returncode}")
    try:
        found = json.loads(done.stdout)
    except ValueError as error:
        raise ValueError(f"the answer is not JSON: {error}") from error
    if not isinstance(found, list):
        raise ValueError("the answer is not a list of advisories")
    return [({a["ghsa_id"], a.get("cve_id") or a["ghsa_id"]}, f"{a['ghsa_id']} {a['severity']} {a['summary']}") for a in found]


def order(version):
    numbers, _, pre = version.split("+")[0].partition("-")
    parts = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []
    return [int(n) for n in numbers.split(".")], not pre, parts


def matches(version, requirement):
    return all(compare(order(version), part.strip()) for part in requirement.split(","))


def compare(version, part):
    found = re.fullmatch(r"(>=|<=|>|<|=|\^|~|)\s*(\d+(?:\.\d+){0,2}(?:[-+][\w.+-]+)?)", part)
    if not found:
        raise ValueError(f"the version requirement {part!r} is not understood")
    op, (given, final, pre) = found[1] or "^", order(found[2])
    low = (given + [0, 0])[:3], final, pre

    def below_next(place):
        return version[0] < (given[:place] + [given[place] + 1, 0, 0])[:3]

    exact = len(given) == 3
    up_to = version <= low if exact else below_next(len(given) - 1)
    if op == "^":
        return version >= low and below_next(next((i for i, n in enumerate(given) if n), len(given) - 1))
    if op == "~":
        return version >= low and below_next(min(1, len(given) - 1))
    return {">=": version >= low, "<": version < low, "<=": up_to, ">": not up_to, "=": version >= low and up_to}[op]


def fetched(directory):
    done = subprocess.run(["git", "clone", "--quiet", "--depth", "1", RUSTSEC, directory], capture_output=True, text=True)
    if done.returncode != 0:
        raise ValueError(done.stderr.strip() or f"git exited with {done.returncode}")
    if not any(Path(directory).glob("crates/*/RUSTSEC-*.md")):
        raise ValueError("it holds no advisories")
    return Path(directory)


def rustsec(database, name, version):
    found = []
    for path in sorted((database / "crates" / name).glob("RUSTSEC-*.md")):
        try:
            front, text = re.fullmatch(r"```toml\n(.*?)\n```\n(.*)", path.read_text(), re.DOTALL).groups()
            advisory = tomllib.loads(front)
            about, versions = advisory["advisory"], advisory["versions"]
            safe = versions.get("patched", []) + versions.get("unaffected", [])
            counts = "withdrawn" not in about and about.get("informational") not in NO_FAULT
            title = next((line[2:] for line in text.splitlines() if line.startswith("# ")), "")
            found.append(({about["id"], *about.get("aliases", [])}, f"{about['id']} {title}".strip(),
                          counts and not any([matches(version, r) for r in safe])))
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path.name} cannot be read: {error}") from error
    return found


def check(crate, database):
    package = tomllib.loads((crate / "Cargo.toml").read_text())["package"]
    label = f"{package['name']} {package['version']}"
    try:
        listed = published(package["name"], package["version"])
        known = rustsec(database, package["name"], package["version"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"{label}: the request for its advisories failed: {error!s}", file=sys.stderr)
        return False
    found = [(ids.union(*[k[0] for k in known if k[0] & ids]), text) for ids, text in listed]
    found += [(ids, text) for ids, text, applies in known if applies and not any(ids & f[0] for f in found)]
    patch = crate / "PATCH.md"
    named = set(ID.findall(patch.read_text())) if patch.is_file() else set()
    unnamed = [text for ids, text in found if not ids & named]
    for text in unnamed:
        print(f"{label}: {text}")
    if unnamed:
        print(f"{label}: {len(unnamed)} of {len(found)} advisories are not named in PATCH.md", file=sys.stderr)
        return False
    print(f"{label}: {len(found)} advisories found, {len(found)} named in PATCH.md")
    return True


def check_lock(lock, database):
    packages = [p for p in tomllib.loads(lock.read_text())["package"] if "source" in p]
    try:
        found = [f"{p['name']} {p['version']}: {text}" for p in packages
                 for _, text, applies in rustsec(database, p["name"], p["version"]) if applies]
    except (OSError, ValueError) as error:
        print(f"Cargo.lock: the check of its crates failed: {error!s}", file=sys.stderr)
        return False
    for line in found:
        print(line)
    print(f"Cargo.lock: {len(packages)} crates from a registry, {len(found)} advisories found", file=sys.stderr if found else sys.stdout)
    return not found


def main(repo=REPO):
    with tempfile.TemporaryDirectory() as directory:
        try:
            database = fetched(directory)
        except (OSError, ValueError) as error:
            print(f"{RUSTSEC} cannot be fetched: {error!s}", file=sys.stderr)
            return 1
        passed = [check(manifest.parent, database) for manifest in sorted(repo.glob("vendor/*/Cargo.toml"))]
        return 0 if all([*passed, check_lock(repo / "Cargo.lock", database)]) else 1


if __name__ == "__main__":
    sys.exit(main())
