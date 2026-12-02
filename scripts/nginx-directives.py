#!/usr/bin/env python3
"""Generate src/nginx_directives.rs: every directive nginx has.

It clones nginx's source at TAG shallowly into a temporary directory and
reads every module's ngx_command_t array under src/core, src/event,
src/http, src/stream and src/mail. For each directive it takes its name,
its module, its contexts, the number of arguments it takes and whether it
is a block. A flag it does not know stops it.

Usage: scripts/nginx-directives.py [--source DIR]

--source reads an nginx checkout already at TAG instead of cloning one.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

TAG = "release-1.30.6"
REPO = "https://github.com/nginx/nginx"
DIRS = ["core", "event", "http", "stream", "mail"]
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "nginx_directives.rs")

# Context flags, in the order the Rust enum lists them.
CONTEXTS = {
    "NGX_MAIN_CONF": "Main",
    "NGX_ANY_CONF": "Any",
    "NGX_EVENT_CONF": "Events",
    "NGX_HTTP_MAIN_CONF": "Http",
    "NGX_HTTP_SRV_CONF": "HttpServer",
    "NGX_HTTP_LOC_CONF": "HttpLocation",
    "NGX_HTTP_UPS_CONF": "HttpUpstream",
    "NGX_HTTP_SIF_CONF": "HttpServerIf",
    "NGX_HTTP_LIF_CONF": "HttpLocationIf",
    "NGX_HTTP_LMT_CONF": "HttpLimitExcept",
    "NGX_STREAM_MAIN_CONF": "Stream",
    "NGX_STREAM_SRV_CONF": "StreamServer",
    "NGX_STREAM_UPS_CONF": "StreamUpstream",
    "NGX_MAIL_MAIN_CONF": "Mail",
    "NGX_MAIL_SRV_CONF": "MailServer",
}
CONTEXT_ORDER = list(CONTEXTS.values())

# Argument counts each NGX_CONF_TAKE* flag allows.
TAKES = {
    "NGX_CONF_NOARGS": [0],
    "NGX_CONF_TAKE1": [1],
    "NGX_CONF_TAKE2": [2],
    "NGX_CONF_TAKE3": [3],
    "NGX_CONF_TAKE4": [4],
    "NGX_CONF_TAKE5": [5],
    "NGX_CONF_TAKE6": [6],
    "NGX_CONF_TAKE7": [7],
    "NGX_CONF_TAKE12": [1, 2],
    "NGX_CONF_TAKE13": [1, 3],
    "NGX_CONF_TAKE23": [2, 3],
    "NGX_CONF_TAKE123": [1, 2, 3],
    "NGX_CONF_TAKE1234": [1, 2, 3, 4],
}
ARG_KINDS = {
    "NGX_CONF_FLAG": "Flag",
    "NGX_CONF_1MORE": "OneOrMore",
    "NGX_CONF_2MORE": "TwoOrMore",
    "NGX_CONF_ANY": "Any",
}
# Flags that say nothing about where or how a directive is written.
IGNORED = {"NGX_DIRECT_CONF"}

COMMANDS_RE = re.compile(r"ngx_command_t\s+(\w+)\[\]\s*=\s*\{(.*?)\n\};", re.S)
ENTRY_RE = re.compile(r"\{\s*ngx_string\(\"([^\"]+)\"\),\s*([^,]+),", re.S)
MODULE_RE = re.compile(r"ngx_module_t\s+(\w+)\s*=\s*\{\s*NGX_MODULE_V1,\s*[^,]+,\s*(\w+),", re.S)
DEFINE_RE = re.compile(r"^#define\s+(\w+)\s+(.*?)(?<!\\)$", re.M | re.S)


def fail(msg):
    sys.exit(f"nginx-directives: {msg}")


def defines(root):
    """Every #define in the tree whose name could be a flag."""
    out = {}
    for d in DIRS:
        for dirpath, _, files in os.walk(os.path.join(root, "src", d)):
            for f in files:
                if not f.endswith((".c", ".h")):
                    continue
                text = open(os.path.join(dirpath, f), encoding="latin-1").read()
                for m in DEFINE_RE.finditer(text):
                    out.setdefault(m.group(1), m.group(2).replace("\\\n", " "))
    return out


def tokens(expr, macros, where, seen=()):
    """The flag names in expr, with macros expanded."""
    out = []
    for tok in re.split(r"[|()\s]+", expr):
        if not tok:
            continue
        if tok in CONTEXTS or tok in TAKES or tok in ARG_KINDS or tok in IGNORED or tok == "NGX_CONF_BLOCK":
            out.append(tok)
        elif tok in macros and tok not in seen:
            out += tokens(macros[tok], macros, where, seen + (tok,))
        else:
            fail(f"{where}: unknown flag {tok}")
    return out


def parse(root):
    macros = defines(root)
    entries = set()
    for d in DIRS:
        for dirpath, _, files in os.walk(os.path.join(root, "src", d)):
            for f in sorted(files):
                if not f.endswith(".c"):
                    continue
                path = os.path.join(dirpath, f)
                text = re.sub(r"/\*.*?\*/", " ", open(path, encoding="latin-1").read(), flags=re.S)
                arrays = COMMANDS_RE.findall(text)
                if not arrays:
                    continue
                modules = {arr: mod for mod, arr in MODULE_RE.findall(text)}
                for arr, body in arrays:
                    if arr not in modules:
                        fail(f"{path}: no module uses {arr}")
                    for name, flags in ENTRY_RE.findall(body):
                        where = f"{os.path.relpath(path, root)}: {name}"
                        entries.add((name, modules[arr]) + directive(tokens(flags, macros, where), where))
    return sorted(entries)


def directive(toks, where):
    contexts = sorted({CONTEXTS[t] for t in toks if t in CONTEXTS}, key=CONTEXT_ORDER.index)
    if not contexts:
        fail(f"{where}: no context")
    counts = sorted({n for t in toks if t in TAKES for n in TAKES[t]})
    kinds = {ARG_KINDS[t] for t in toks if t in ARG_KINDS}
    if counts and kinds or len(kinds) > 1:
        fail(f"{where}: arguments both {counts} and {sorted(kinds)}")
    if kinds:
        args = f"Args::{kinds.pop()}"
    elif counts:
        args = "Args::Counts(&[" + ", ".join(map(str, counts)) + "])"
    else:
        fail(f"{where}: no argument flag")
    block = "NGX_CONF_BLOCK" in toks
    return (tuple(contexts), args, block)


HEADER = """\
// Generated by scripts/nginx-directives.py from nginx {tag}. Do not edit.
//
// Every directive nginx has, one entry per (directive, module), as each
// module's ngx_command_t declares it under src/{{{dirs}}}.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {{
    /// The main level (NGX_MAIN_CONF).
    Main,
    /// Any level (NGX_ANY_CONF).
    Any,
    Events,
    Http,
    HttpServer,
    HttpLocation,
    HttpUpstream,
    /// `if` in `server`.
    HttpServerIf,
    /// `if` in `location`.
    HttpLocationIf,
    /// `limit_except`.
    HttpLimitExcept,
    Stream,
    StreamServer,
    StreamUpstream,
    Mail,
    MailServer,
}}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Args {{
    /// One of these numbers of arguments (NGX_CONF_NOARGS, NGX_CONF_TAKE*).
    Counts(&'static [u8]),
    /// `on` or `off` (NGX_CONF_FLAG).
    Flag,
    /// NGX_CONF_1MORE.
    OneOrMore,
    /// NGX_CONF_2MORE.
    TwoOrMore,
    /// NGX_CONF_ANY.
    Any,
}}

#[derive(Debug)]
pub struct Directive {{
    pub name: &'static str,
    pub module: &'static str,
    pub contexts: &'static [Context],
    pub args: Args,
    pub block: bool,
}}

pub const NGINX_DIRECTIVES: &[Directive] = &[
"""

TESTS = """\
];

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(name: &str, module: &str) -> &'a Directive {
        NGINX_DIRECTIVES
            .iter()
            .find(|d| d.name == name && d.module == module)
            .unwrap_or_else(|| panic!("{name} in {module}"))
    }

    #[test]
    fn known_entries() {
        let d = find("proxy_pass", "ngx_http_proxy_module");
        assert_eq!(
            d.contexts,
            &[Context::HttpLocation, Context::HttpLocationIf, Context::HttpLimitExcept]
        );
        assert_eq!(d.args, Args::Counts(&[1]));
        assert!(!d.block);

        assert!(find("server", "ngx_http_core_module").contexts.contains(&Context::Http));
        assert!(find("server", "ngx_http_upstream_module").contexts.contains(&Context::HttpUpstream));

        let d = find("map", "ngx_http_map_module");
        assert_eq!(d.contexts, &[Context::Http]);
        assert_eq!(d.args, Args::Counts(&[2]));
        assert!(d.block);
    }

    #[test]
    fn sorted_and_unique() {
        for w in NGINX_DIRECTIVES.windows(2) {
            assert!((w[0].name, w[0].module) < (w[1].name, w[1].module), "{}", w[1].name);
        }
    }
}
"""


def render(entries):
    out = [HEADER.format(tag=TAG, dirs=",".join(DIRS))]
    for name, module, contexts, args, block in entries:
        ctx = ", ".join(f"Context::{c}" for c in contexts)
        out.append(
            "    Directive {\n"
            f"        name: \"{name}\",\n"
            f"        module: \"{module}\",\n"
            f"        contexts: &[{ctx}],\n"
            f"        args: {args},\n"
            f"        block: {'true' if block else 'false'},\n"
            "    },\n"
        )
    out.append(TESTS)
    return "".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source")
    a = ap.parse_args()
    if a.source:
        entries = parse(a.source)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1", "--branch", TAG, REPO, tmp], check=True)
            entries = parse(tmp)
    with open(OUT, "w") as f:
        f.write(render(entries))
    modules = {e[1] for e in entries}
    names = {e[0] for e in entries}
    print(f"{len(entries)} entries, {len(names)} directives, {len(modules)} modules", file=sys.stderr)


if __name__ == "__main__":
    main()
