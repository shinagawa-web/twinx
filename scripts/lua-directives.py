#!/usr/bin/env python3

import os
import re
import subprocess
import sys
import tempfile

TAG = "v0.10.31"
REPO = "https://github.com/openresty/lua-nginx-module"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates", "engine", "src", "lua_directives.rs")

ARRAY = re.compile(r"static\s+ngx_command_t\s+\w+\[\]\s*=\s*\{")
ENTRY = re.compile(r'\{\s*ngx_string\("([^"]+)"\),\s*([^,]+),', re.S)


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


def directives(src):
    with open(os.path.join(src, "src", "ngx_http_lua_module.c")) as f:
        text = f.read()
    m = ARRAY.search(text)
    body = array_body(text, m.end() - 1)
    return [(name, "NGX_CONF_BLOCK" in flags) for name, flags in ENTRY.findall(body)]


def main():
    if len(sys.argv) > 1:
        found = directives(sys.argv[1])
    else:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", TAG, REPO, tmp], check=True)
            found = directives(tmp)
    lines = [
        "pub const LUA_DIRECTIVES: &[(&str, bool)] = &[",
    ]
    lines += [f'    ("{name}", {"true" if block else "false"}),' for name, block in found]
    lines += ["];", ""]
    with open(OUT, "w") as f:
        f.write("\n".join(lines))
    print(f"{len(found)} directives, {sum(b for _, b in found)} blocks")


if __name__ == "__main__":
    main()
