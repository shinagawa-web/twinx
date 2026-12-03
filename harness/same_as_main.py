#!/usr/bin/env python3
"""Tell whether a pull request changes only paths the judge need not measure (#648).

Run by harness/judge.sh in the checkout of main with the pull request merged but not
committed: exit status 0 when every path the merged tree changes against BASE is one
that nothing the judge builds, runs or reads comes from. The pull request's binary and
results would then be main's: it is neither built nor measured, and passes as docs only
(judge.py). Any other exit
status (a path outside the list, nothing changed, or an error) means it is built and
measured in full.

Everything not named below is built and measured: src/, tests/ (the ocsp tests read
tests/data), conf/ (include_str!), Cargo.*, rust-toolchain.toml, build.rs, .cargo/,
.github/, harness/ (with the nginx-tests pin), status/ (run_tests.py reads the stage
from the merged tree), .gitattributes, and any new path. scripts/ only generates files
committed under src/ and harness/, perf/ is perf.yml's and packaging/ release.yml's.
When in doubt, leave a path out: it then only costs a full build.
"""

import argparse
import subprocess
import sys

# Directories at the top of the tree whose files nothing the judge reads.
PREFIXES = ("docs/", "scripts/", "perf/", "packaging/")
# And Markdown files at the top of the tree (README.md, CLAUDE.md).
TOP_LEVEL_SUFFIX = ".md"
DESCRIPTION = ", ".join(PREFIXES) + f", top-level *{TOP_LEVEL_SUFFIX}"


def allowed(path):
    if path.startswith(PREFIXES):
        return True
    return "/" not in path and path.endswith(TOP_LEVEL_SUFFIX) and len(path) > len(TOP_LEVEL_SUFFIX)


def same_as_main(paths):
    """True when there are paths and every one is allowed; an empty diff is measured."""
    return bool(paths) and all(allowed(p) for p in paths)


def changed(base, cwd=None):
    """The paths the working tree changes against base, both sides of a rename, unquoted."""
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base],
        cwd=cwd, capture_output=True, check=True,
    ).stdout
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="the main commit the pull request is merged into")
    args = parser.parse_args()
    paths = changed(args.base)
    outside = [p for p in paths if not allowed(p)]
    if same_as_main(paths):
        print(f"same_as_main: {len(paths)} changed paths, all in {DESCRIPTION}")
        return 0
    # repr: the paths are the pull request's, and one may hold a newline that would start a
    # workflow command in the log.
    print(f"same_as_main: {'nothing changed' if not paths else f'outside {DESCRIPTION}: ' + ', '.join(map(repr, outside[:10]))}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
