#!/usr/bin/env python3

import hashlib
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PATCH = "twinx.patch"
OURS = {"PATCH.md", PATCH}


def run(*command, cwd=None):
    done = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if done.returncode != 0:
        raise ValueError(done.stderr.strip() or f"{command[0]} exited with {done.returncode}")


def published(name, version, sha256, directory):
    archive = directory / "crate"
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    run("curl", "-sSfL", "--retry", "3", "--max-time", "60", "-o", str(archive), url)
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != sha256:
        raise ValueError(f"the sha256 of {url} is {got}, not {sha256} as in PATCH.md")
    tree = directory / f"{name}-{version}"
    with tarfile.open(archive) as tar:
        for member in tar:
            path = directory / member.name
            if not member.isfile() or ".." in path.parts or not path.is_relative_to(tree):
                raise ValueError(f"{url} holds {member.name}, which is not a file of the crate")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(tar.extractfile(member).read())
    return tree


def files(root):
    return {str(p.relative_to(root)): "a link" if p.is_symlink() else p.read_bytes()
            for p in root.rglob("*") if p.is_symlink() or not p.is_dir()}


def check(crate):
    package = tomllib.loads((crate / "Cargo.toml").read_text())["package"]
    label = f"{package['name']} {package['version']}"
    try:
        sums = re.findall(r"sha256 `([0-9a-f]{64})`", (crate / "PATCH.md").read_text())
        if len(sums) != 1:
            raise ValueError(f"PATCH.md gives {len(sums)} sha256 sums, not 1")
        with tempfile.TemporaryDirectory() as directory:
            tree = published(package["name"], package["version"], sums[0], Path(directory))
            upstream = files(tree)
            if (crate / PATCH).is_file():
                run("git", "apply", "--whitespace=nowarn", str((crate / PATCH).resolve()), cwd=tree)
            expected = files(tree)
    except (OSError, ValueError, tarfile.TarError) as error:
        print(f"{label}: the comparison with the published crate failed: {error!s}", file=sys.stderr)
        return False
    here = {path: content for path, content in files(crate).items() if path not in OURS}
    wrong = sorted(path for path in here.keys() | expected.keys() if here.get(path) != expected.get(path))
    for path in wrong:
        print(f"{label}: {path} is not the published file with {PATCH} applied")
    if wrong:
        print(f"{label}: {len(wrong)} files differ from the published crate in a way {PATCH} does not hold", file=sys.stderr)
        return False
    changed = sum(upstream.get(path) != content for path, content in here.items())
    print(f"{label}: {len(here)} files compared with the published crate, {changed} changed by {PATCH}")
    return True


def main(repo=REPO):
    return 0 if all([check(manifest.parent) for manifest in sorted(repo.glob("vendor/*/Cargo.toml"))]) else 1


if __name__ == "__main__":
    sys.exit(main())
