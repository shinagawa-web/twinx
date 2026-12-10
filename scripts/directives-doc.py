#!/usr/bin/env python3
"""Generate docs/directives.md: which nginx directives twinx accepts when serving.

It reads two tables from the source: NGINX_DIRECTIVES in
crates/engine/src/nginx_directives.rs, every directive nginx has with its module and
contexts, and DIRECTIVES, what twinx accepts when serving with the contexts
it accepts each in: the `<AREA>_DIRECTIVES` table of each area in
<area>.rs and MOD_DIRECTIVES, in src/conf/ or crates/engine/src/conf/. A directive of an nginx module is
accepted when twinx has a directive of that name in one of the module's
contexts for it, so "server" of ngx_stream_upstream_module is not
accepted although "server" of ngx_http_upstream_module is.

The doc holds nothing that changes from commit to commit (no hash or
date). Pull requests do not regenerate it, since every directive pull
request then edited the same file and they conflicted (#1092); it is
regenerated apart from them from time to time, so it may lag behind src/.

The no-op, validated and differing options are the rows of the `<AREA>_NOTES` table next
to each area's `<AREA>_DIRECTIVES` table: (kind, option, reason), so a
directive pull request writes its own entry in its own area and edits no list
here (#1092).

Usage: scripts/directives-doc.py
"""

import os
import re
from collections import defaultdict

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NGINX = os.path.join(ROOT, "crates", "engine", "src", "nginx_directives.rs")
CONF_DIRS = [os.path.join(ROOT, "src", "conf"), os.path.join(ROOT, "crates", "engine", "src", "conf")]
TABLE = re.compile(r"^(?:pub(?:\(\w+\))? )?const \w+_DIRECTIVES: &\[Spec\] = &\[\n(.*?)^\];", re.M | re.S)
NOTES = re.compile(r"^(?:pub(?:\(\w+\))? )?const \w+_NOTES: &\[\(&str, &str, &str\)\] = &\[\n(.*?)^\];", re.M | re.S)
OUT = os.path.join(ROOT, "docs", "directives.md")

# Directives the configuration parser reads itself (crates/engine/src/config.rs), wherever they are.
PARSER = {"include"}

# The nginx context of each single context flag of the conf files (a const of one number). The
# flags made of others (HSL, MSM, SSM, ...) are read from the same files.
FLAGS = {
    "MAIN": "Main",
    "EVENTS": "Events",
    "HTTP": "Http",
    "SRV": "HttpServer",
    "LOC": "HttpLocation",
    "UPS": "HttpUpstream",
    "LIF": "HttpLocationIf",
    "SIF": "HttpServerIf",
    "LMT": "HttpLimitExcept",
    "MAIL": "Mail",
    "MSRV": "MailServer",
    "STREAM": "Stream",
    "SSRV": "StreamServer",
    "SUPS": "StreamUpstream",
}


def nginx_directives():
    """(name, module, contexts) of each entry of NGINX_DIRECTIVES."""
    text = open(NGINX).read()
    entries = re.findall(
        r'name: "([^"]+)",\s*module: "([^"]+)",\s*contexts: &\[([^\]]*)\]', text)
    return [(n, m, set(re.findall(r"Context::(\w+)", c))) for n, m, c in entries]


def conf_texts():
    """The text of each Rust file below src/conf/ and crates/engine/src/conf/, without the folders named tests."""
    for folder in CONF_DIRS:
        for top, dirs, files in os.walk(folder):
            dirs[:] = sorted(d for d in dirs if d != "tests")
            for file in sorted(files):
                if file.endswith(".rs"):
                    with open(os.path.join(top, file)) as f:
                        yield f.read()


def found(what, entries):
    """The entries, or an error that stops the script when there are none."""
    if not entries:
        raise SystemExit(f"no {what} found below src/conf/ and crates/engine/src/conf/")
    return entries


def twinx_directives():
    """The nginx contexts twinx accepts each of its directives in."""
    consts = {}
    for text in conf_texts():
        consts.update(re.findall(r"^(?:pub(?:\(\w+\))? )?const (\w+): u16 = ([^;]+);", text, re.M))

    def mask(expr):
        """The bits of a flag expression such as `HSL | LIF`, by the consts of the conf files."""
        out = 0
        for term in (t.strip() for t in expr.split("|")):
            out |= int(term, 0) if term[0].isdigit() else mask(consts[term])
        return out

    single = found("context flags", {name: mask(expr) for name, expr in consts.items() if expr.strip()[0].isdigit()})
    unknown = sorted(set(single) - set(FLAGS))
    if unknown:
        raise SystemExit(f"the conf files have context flags with no nginx context here: {unknown}")

    def contexts(expr):
        bits = mask(expr)
        return {FLAGS[name] for name, bit in single.items() if bits & bit}

    accepted = defaultdict(set)
    for table in tables():
        for name, expr in re.findall(r'^\s*\("([^"]+)", ([A-Z_| ]+), ', table, re.M):
            accepted[name] |= contexts(expr)
    return accepted


def tables():
    """The text of each table of directive rows: MOD_DIRECTIVES and each area's."""
    return found("table of directives", [table for text in conf_texts() for table in TABLE.findall(text)])


def marked():
    """(option, reason) of each no-op, validated and differing option of the `<AREA>_NOTES` tables, by kind."""
    out = {"no-op": [], "validated": [], "differs": []}
    for notes in found("table of notes", [notes for text in conf_texts() for notes in NOTES.findall(text)]):
        strings = [re.sub(r"\\(.)", r"\1", s) for s in re.findall(r'"((?:[^"\\]|\\.)*)"', notes)]
        for kind, option, reason in zip(strings[0::3], strings[1::3], strings[2::3]):
            out[kind].append((option, reason))
    return {kind: sorted(entries) for kind, entries in out.items()}


def names(ns):
    return ", ".join(f"`{n}`" for n in sorted(ns)) or "none"


def main():
    twinx = twinx_directives()
    marks = marked()
    modules = defaultdict(lambda: ([], []))
    names_in, names_all = set(), set()
    for name, module, contexts in nginx_directives():
        names_all.add(name)
        ok = name in PARSER or name in twinx and ("Any" in contexts or contexts & twinx[name])
        modules[module][0 if ok else 1].append(name)
        if ok:
            names_in.add(name)
    unknown = sorted(set(twinx) - names_in)
    if unknown:
        raise SystemExit(f"twinx accepts directives nginx does not have there: {unknown}")

    some = sorted(m for m in modules if modules[m][0])
    none = sorted(m for m in modules if not modules[m][0])
    entries_in = sum(len(modules[m][0]) for m in modules)
    entries_out = sum(len(modules[m][1]) for m in modules)

    out = [
        "# nginx directives in twinx",
        "",
        "Generated by `scripts/directives-doc.py` from `NGINX_DIRECTIVES` in `crates/engine/src/nginx_directives.rs`"
        " (nginx 1.30.6) and the `*_DIRECTIVES` tables in `crates/engine/src/conf/`."
        " Do not edit it; run the script again."
        " It is regenerated by hand from time to time, so it may lag behind them.",
        "",
        "\"Accepted\" means that twinx reads the directive and uses it when serving. It does not mean that"
        " every argument and option of it is implemented. A configuration with a directive that is"
        " not accepted does not start: twinx stops with \"directive is not implemented by twinx\"; with"
        " \"directive is not supported by twinx\" and what it needs for one that needs a library or OpenSSL"
        " twinx has not (xslt, image_filter, `ssl_engine`, `ssl_ech_file`); and with nginx's own"
        " \"unknown directive\" for one whose module the reference nginx is not built with (perl,"
        " degradation, and the event modules of other systems than Linux). `load_module` is accepted and"
        " loads nothing, as twinx has its modules built in: the file must be there and be one dlopen() could"
        " open, as nginx checks it, and a directive of a module twinx lacks is still refused where it is used.",
        "",
        "A directive is counted once for each module that has it, in that module's contexts:"
        " `server` of `ngx_http_upstream_module` is accepted, `server` of `ngx_stream_upstream_module` is not."
        " `include` is read by the configuration parser itself and counts as accepted.",
        "",
        f"Of the {len(names_all)} directive names nginx has, twinx accepts {len(names_in)}"
        f" and does not accept {len(names_all) - len(names_in)}."
        f" Counted per module: {entries_in} accepted, {entries_out} not.",
        "",
        "| Module | Accepted | Not accepted |",
        "|---|---|---|",
    ]
    out += [f"| `{m}` | {len(modules[m][0])} | {len(modules[m][1])} |" for m in some]
    if marks["no-op"]:
        out += ["", "## Accepted but not carried out (no-op)", "",
                "twinx accepts these options and does nothing with them, because what they change is not"
                " seen by a client. Each has a case in `harness/nginx-tests/extra/twinx_noop.t` showing that"
                " nginx 1.30.6 and twinx give the same response with it set.", ""]
        out += [f"- `{option}`: {reason}" for option, reason in marks["no-op"]]
    out += ["", "## Validated: checked, no effect in twinx", "",
            "twinx reads these directives and checks their values exactly as nginx 1.30.6 does, refusing"
            " what nginx refuses, but they have no effect in twinx, for the reason given: nothing a client"
            " or an operator sees could change with them. They are not no-ops, which change nothing a"
            " client sees although twinx could carry them out.", ""]
    out += [f"- `{option}`: {reason}" for option, reason in marks["validated"]]
    out += ["", "## Accepted, with a difference from nginx", "",
            "twinx carries out these directives, but some clients or upstreams that nginx 1.30.6 reaches"
            " with them cannot be reached by twinx, for the reason given.", ""]
    out += [f"- `{option}`: {reason}" for option, reason in marks["differs"]]
    for m in some:
        acc, rest = modules[m]
        out += ["", f"## {m}", "",
                f"Accepted ({len(acc)}): {names(acc)}", "",
                f"Not accepted ({len(rest)}): {names(rest)}"]
    out += ["", "## Modules twinx accepts nothing of", ""]
    out += [f"- `{m}` ({len(modules[m][1])})" for m in none]
    with open(OUT, "w") as f:
        f.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
