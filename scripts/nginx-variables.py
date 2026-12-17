#!/usr/bin/env python3

import argparse
import os
import re
import subprocess
import sys
import tempfile

TAG = "release-1.30.6"
REPO = "https://github.com/nginx/nginx"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates", "engine", "src", "nginx_variables.rs")

ARRAY = re.compile(r"ngx_(http|stream)_variable_t\s+\w+\[\]\s*=\s*\{")
ENTRY = re.compile(r'\{\s*ngx_string\("([^"]+)"\)(.*?)\}', re.S)
ADD = re.compile(r"ngx_(http|stream)_add_variable\(\s*cf\s*,\s*&(\w+)\s*,")
STATIC_NAME = re.compile(r'static\s+ngx_str_t\s+(\w+)\s*=\s*ngx_string\("([^"]+)"\)')
COND = re.compile(r"\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)")


def without_if0(text):
    out = []
    stack = []
    for line in text.splitlines(keepends=True):
        m = COND.match(line)
        if m:
            kind = m.group(1)
            if kind.startswith("if"):
                stack.append(kind == "if" and m.group(2).strip() == "0")
            elif kind in ("elif", "else") and stack:
                stack[-1] = False
            elif kind == "endif" and stack:
                stack.pop()
            continue
        if not any(stack):
            out.append(line)
    return "".join(out)


def module_of(path, protocol):
    stem = os.path.splitext(os.path.basename(path))[0]
    if stem == f"ngx_{protocol}_variables":
        return "core"
    stem = stem.removeprefix(f"ngx_{protocol}_")
    return stem.removesuffix("_module")


def array_body(text, start):
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    raise ValueError("unterminated array")


def variables(src):
    found = set()
    for root, _, files in os.walk(os.path.join(src, "src")):
        for f in files:
            if not f.endswith(".c"):
                continue
            path = os.path.join(root, f)
            with open(path, encoding="utf-8") as fh:
                text = without_if0(fh.read())
            for m in ARRAY.finditer(text):
                protocol = m.group(1)
                body = array_body(text, m.end() - 1)
                for e in ENTRY.finditer(body):
                    prefix = f"NGX_{protocol.upper()}_VAR_PREFIX" in e.group(2)
                    found.add((e.group(1), protocol, module_of(path, protocol), prefix))
            names = dict(STATIC_NAME.findall(text))
            for protocol, ident in ADD.findall(text):
                if ident in names:
                    found.add((names[ident], protocol, module_of(path, protocol), False))
    return sorted(found)


def render(vars, table_only=False):
    lines = ["&["] if table_only else [
        "pub struct NginxVariable {",
        "    pub name: &'static str,",
        "    pub protocol: &'static str,",
        "    pub module: &'static str,",
        "    pub prefix: bool,",
        "}",
        "",
        "pub const NGINX_VARIABLES: &[NginxVariable] = &[",
    ]
    for name, protocol, module, prefix in vars:
        lines.append(
            f'    NginxVariable {{ name: "{name}", protocol: "{protocol}", '
            f'module: "{module}", prefix: {"true" if prefix else "false"} }},'
        )
    lines.append("]" if table_only else "];")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("source", nargs="?")
    ap.add_argument("--source", dest="source_opt")
    ap.add_argument("--tag", default=TAG)
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--table-only", action="store_true")
    a = ap.parse_args()
    source = a.source_opt or a.source
    if source:
        vars = variables(source)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "nginx")
            subprocess.run(
                ["git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth", "1", "--branch", a.tag, REPO, src],
                check=True,
            )
            vars = variables(src)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(render(vars, a.table_only))
    counts = {}
    for _, protocol, module, _ in vars:
        counts[(protocol, module)] = counts.get((protocol, module), 0) + 1
    for (protocol, module), n in sorted(counts.items()):
        print(f"{protocol} {module}: {n}")
    print(f"total: {len(vars)}")


if __name__ == "__main__":
    main()
