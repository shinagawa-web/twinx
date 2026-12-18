#!/usr/bin/env python3

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

REPO = "https://github.com/nginx/nginx"
VERSIONS = "https://raw.githubusercontent.com/shinagawa-web/tested-nginx/main/data/versions.json"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "crates", "engine", "src", "nginx_versions")
DEFAULT_MINOR = "1.30"
TAG_RE = re.compile(r"refs/tags/release-(\d+)\.(\d+)\.(\d+)$")


def latest_tags():
    out = subprocess.run(["git", "ls-remote", "--tags", REPO, "release-*"], check=True, capture_output=True, text=True).stdout
    best = {}
    for line in out.splitlines():
        m = TAG_RE.search(line)
        if not m:
            continue
        major, minor, patch = map(int, m.groups())
        key = f"{major}.{minor}"
        if patch >= best.get(key, -1):
            best[key] = patch
    return {k: f"release-{k}.{p}" for k, p in best.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("minors", nargs="*")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args()
    minors = a.minors or json.load(urllib.request.urlopen(VERSIONS))
    tags = latest_tags()
    for minor in minors:
        if minor == DEFAULT_MINOR:
            continue
        if minor not in tags:
            sys.exit(f"nginx-version-tables: no release tag for {minor}")
        tag = tags[minor]
        out = os.path.join(a.out, minor)
        os.makedirs(out, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1", "--branch", tag, REPO, tmp], check=True)
            subprocess.run([sys.executable, os.path.join(HERE, "nginx-directives.py"), "--source", tmp, "--out", os.path.join(out, "directives.rs"), "--table-only"], check=True)
            subprocess.run([sys.executable, os.path.join(HERE, "nginx-variables.py"), "--source", tmp, "--out", os.path.join(out, "variables.rs"), "--table-only"], check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(out, "tag"), "w") as f:
            f.write(tag + "\n")
        print(f"{minor}: {tag}", file=sys.stderr)


if __name__ == "__main__":
    main()
