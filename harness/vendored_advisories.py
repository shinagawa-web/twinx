#!/usr/bin/env python3

import json
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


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
    return [(a["ghsa_id"], a["severity"], a["summary"]) for a in found]


def check(crate):
    package = tomllib.loads((crate / "Cargo.toml").read_text())["package"]
    label = f"{package['name']} {package['version']}"
    try:
        found = published(package["name"], package["version"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"{label}: the request for its advisories failed: {error!s}", file=sys.stderr)
        return False
    patch = crate / "PATCH.md"
    named = patch.read_text() if patch.is_file() else ""
    unnamed = [advisory for advisory in found if advisory[0] not in named]
    for advisory in unnamed:
        print(f"{label}: {' '.join(advisory)}")
    if unnamed:
        print(f"{label}: {len(unnamed)} of {len(found)} advisories are not named in PATCH.md", file=sys.stderr)
        return False
    print(f"{label}: {len(found)} advisories found, {len(found)} named in PATCH.md")
    return True


def main(repo=REPO):
    return 0 if all([check(manifest.parent) for manifest in sorted(repo.glob("vendor/*/Cargo.toml"))]) else 1


if __name__ == "__main__":
    sys.exit(main())
