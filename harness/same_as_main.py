#!/usr/bin/env python3

import argparse
import subprocess
import sys

PREFIXES = ("docs/", "scripts/", "perf/", "packaging/")
TOP_LEVEL_SUFFIX = ".md"
DESCRIPTION = ", ".join(PREFIXES) + f", top-level *{TOP_LEVEL_SUFFIX}"


def allowed(path):
    if path.startswith(PREFIXES):
        return True
    return "/" not in path and path.endswith(TOP_LEVEL_SUFFIX) and len(path) > len(TOP_LEVEL_SUFFIX)


def same_as_main(paths):
    return bool(paths) and all(allowed(p) for p in paths)


def changed(base, cwd=None):
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base],
        cwd=cwd, capture_output=True, check=True,
    ).stdout
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def main():
    parser = argparse.ArgumentParser(description="Tell whether a pull request changes only paths the judge need not measure (#648).")
    parser.add_argument("--base", required=True, help="the main commit the pull request is merged into")
    args = parser.parse_args()
    paths = changed(args.base)
    outside = [p for p in paths if not allowed(p)]
    if same_as_main(paths):
        print(f"same_as_main: {len(paths)} changed paths, all in {DESCRIPTION}")
        return 0
    print(f"same_as_main: {'nothing changed' if not paths else f'outside {DESCRIPTION}: ' + ', '.join(map(repr, outside[:10]))}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
