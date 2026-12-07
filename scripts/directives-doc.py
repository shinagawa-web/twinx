#!/usr/bin/env python3
"""Generate docs/directives.md: which nginx directives twinx accepts when serving.

It reads two tables from the source: NGINX_DIRECTIVES in
src/nginx_directives.rs, every directive nginx has with its module and
contexts, and DIRECTIVES in src/conf.rs, what twinx accepts when serving
with the contexts it accepts each in. A directive of an nginx module is
accepted when twinx has a directive of that name in one of the module's
contexts for it, so "server" of ngx_stream_upstream_module is not
accepted although "server" of ngx_http_upstream_module is.

The doc holds nothing that changes from commit to commit (no hash or
date). Pull requests do not regenerate it, since every directive pull
request then edited the same file and they conflicted (#1092); it is
regenerated apart from them from time to time, so it may lag behind src/.

Usage: scripts/directives-doc.py
"""

import os
import re
from collections import defaultdict

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NGINX = os.path.join(ROOT, "src", "nginx_directives.rs")
CONF = os.path.join(ROOT, "src", "conf.rs")
OUT = os.path.join(ROOT, "docs", "directives.md")

# Directives the configuration parser reads itself (src/config.rs), wherever they are.
PARSER = {"include"}

# Options twinx accepts but does not carry out, with the reason each changes
# nothing a client sees. Each is a row of harness/nginx-tests/extra/twinx_noop.t
# (#651 2.1) or, for the tuning directives of #652 (#651 2.2), of
# harness/nginx-tests/extra/twinx_tuning.t, which show nginx and twinx give the
# same response with it set: add a row there and an entry here together.
NOOPS = [
    ("access_log ... buffer=` / `flush=",
     "twinx writes each line when its request ends, so lines appear earlier than with nginx, never later;"
     " the response is the same."),
    ("postpone_output",
     "only decides how a response is split into writes; the bytes the client gets are the same."),
    ("output_buffers",
     "only sets the buffers nginx reads a file from disk with; twinx reads in its own pieces, and the"
     " response is the same."),
    ("proxy_cache_path ... loader_files=` / `loader_sleep=` / `loader_threshold=",
     "only pace nginx's cache loader process, which twinx does not have; the answers, from the upstream"
     " and from the cache, are the same. twinx checks the values as nginx does."),
    ("ssl_conf_command Options KTLS",
     "only lets OpenSSL hand TLS to the kernel; twinx keeps TLS in its own process, and the answers are the"
     " same."),
    ("ssl_protocols SSLv2` / `SSLv3` / `TLSv1` / `TLSv1.1",
     "twinx has only TLS 1.2 and TLS 1.3. nginx's OpenSSL keeps the older protocols off at its default"
     " security level, so a TLS 1.0 client gets no answer from either."),
    ("client_body_in_single_buffer",
     "only decides how nginx holds a request body in memory; `$request_body` and the answers are the same."),
    ("connection_pool_size",
     "only sizes a connection's memory pool; the response is the same."),
    ("server_names_hash_bucket_size` / `server_names_hash_max_size",
     "only size the hash nginx finds a server name in; servers are found by the same names. nginx refuses"
     " to start when the names do not fit (two or more servers on one address, a name longer than the"
     " bucket), and twinx refuses them as nginx does."),
    ("types_hash_max_size` / `proxy_headers_hash_bucket_size` / `proxy_headers_hash_max_size` /"
     " `variables_hash_bucket_size` / `variables_hash_max_size` / `map_hash_bucket_size",
     "only size the hashes nginx finds MIME types, hidden proxy headers, variables and map keys in; the"
     " same are found. A maximum size too small only makes nginx warn. nginx refuses to start with a size"
     " of 0 or a map key longer than the bucket, and twinx refuses them as nginx does, for the sizes set"
     " in the http block."),
    ("listen ... reuseport",
     "only spreads connections over the workers, each with a socket of its own; twinx's workers share"
     " one socket, and the answers are the same."),
    ("listen ... rcvbuf=` / `sndbuf=",
     "only size the socket's kernel buffers; the answers are the same. twinx checks the values as nginx"
     " does."),
    ("listen ... multipath",
     "only opens the socket as Multipath TCP; a plain TCP socket gives the same answers."),
    ("listen ... bind",
     "only gives an address a socket of its own beside a wildcard listen on the port; twinx always"
     " does, and the server chosen is the same."),
    ("multi_accept",
     "only decides whether a worker accepts all new connections at once or one at a time; the answers are"
     " the same. twinx checks the value as nginx does."),
    ("accept_mutex",
     "only makes nginx's workers take turns accepting connections; the answers are the same. twinx checks"
     " the value as nginx does."),
    ("use",
     "only chooses nginx's connection processing method; twinx has its own, and the answers are the same."
     " twinx refuses every method but `epoll`, as the reference nginx does: it has not `kqueue`,"
     " `/dev/poll` or `eventport` on Linux, and is built without `poll` and `select`."),
    ("worker_cpu_affinity",
     "only binds worker processes to CPUs; the answers are the same. twinx checks the masks as nginx does."),
    ("gzip_buffers",
     "only sizes the buffers nginx compresses a response into; twinx compresses in its own, and the body"
     " after decoding is the same. twinx checks the values as nginx does."),
    ("reset_timedout_connection",
     "only makes nginx reset a timed-out connection instead of closing it; the answers are the same. twinx"
     " checks the value as nginx does."),
    ("ssl_buffer_size",
     "only sizes the TLS records nginx sends; the answers over TLS 1.2 and 1.3 are the same. twinx checks"
     " the value as nginx does."),
    ("ssl_dhparam",
     "nginx uses the DH parameters only for DHE suites, which rustls has not; with ECDHE the answers are"
     " the same. In a server that does TLS, twinx refuses what nginx refuses: a missing or unreadable"
     " file, a file of no DH parameters, and parameters below the 2048 bits OpenSSL's default security"
     " level asks for. A server whose `ssl_ciphers` allows only DHE suites with TLS 1.3 off would be"
     " left with none, so twinx refuses it as not implemented; with TLS 1.3 on it offers the TLS 1.3"
     " suites alone."),
    ("http2_max_field_size` / `http2_max_header_size` / `http2_max_requests",
     "obsolete in nginx, which only warns that `large_client_header_buffers` (`keepalive_requests` for"
     " `http2_max_requests`) is used instead, whatever the value; twinx gives the same warning, and the"
     " answers are the same."),
]

# Directives twinx reads and checks as nginx 1.30.6 checks them (refusing what nginx
# refuses) but that have no effect in twinx, with the recorded reason (#1017). They are
# not no-ops: nothing a client or operator sees could change with them, so there is no
# answer to compare, only the value check. #1017 asks a staged test for each check
# (twinx_conf_refused.t, twinx_events.t, twinx_directives.t); add an entry and its test together.
VALIDATED = [
    ("aio",
     "only makes nginx read files asynchronously or in a thread pool; no answer changes. twinx checks the"
     " value as nginx does: `on`, `off`, `threads`, or `threads=` and a pool that `thread_pool` defines"
     " or `default`, or a pool name with variables (`threads=$pool`), whose variables are checked and"
     " whose pool nginx looks up at run time."),
    ("aio_write",
     "only makes nginx write temporary files in a thread pool; no answer changes. twinx checks the value"
     " as nginx does."),
    ("thread_pool",
     "only sets the threads and queue of the pool nginx reads files in with `aio threads`; twinx's I/O"
     " threads are tokio's, so a thread count can never match, and no answer changes. twinx checks the"
     " name, `threads=` and `max_queue=` as nginx does."),
    ("read_ahead",
     "on Linux nginx only passes it to posix_fadvise(), which nothing outside the kernel sees; no answer"
     " changes. twinx checks the size as nginx does."),
]

# The nginx context of each single context flag of src/conf.rs (a const of one number). The
# flags made of others (HSL, MSM, SSM, ...) are read from conf.rs.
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


def twinx_directives():
    """The nginx contexts twinx accepts each of its directives in."""
    text = open(CONF).read()
    consts = dict(re.findall(r"^const (\w+): u16 = ([^;]+);", text, re.M))

    def mask(expr):
        """The bits of a flag expression such as `HSL | LIF`, by the consts of conf.rs."""
        out = 0
        for term in (t.strip() for t in expr.split("|")):
            out |= int(term, 0) if term[0].isdigit() else mask(consts[term])
        return out

    single = {name: mask(expr) for name, expr in consts.items() if expr.strip()[0].isdigit()}
    unknown = sorted(set(single) - set(FLAGS))
    if unknown:
        raise SystemExit(f"src/conf.rs has context flags with no nginx context here: {unknown}")

    def contexts(expr):
        bits = mask(expr)
        return {FLAGS[name] for name, bit in single.items() if bits & bit}

    table = re.search(r"^const DIRECTIVES: [^=]+= &\[\n(.*?)^\];", text, re.M | re.S).group(1)
    accepted = defaultdict(set)
    for name, expr in re.findall(r'\("([^"]+)", ([A-Z_| ]+), ', table):
        accepted[name] |= contexts(expr)
    return accepted


def names(ns):
    return ", ".join(f"`{n}`" for n in sorted(ns)) or "none"


def main():
    twinx = twinx_directives()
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
        "Generated by `scripts/directives-doc.py` from `NGINX_DIRECTIVES` in `src/nginx_directives.rs`"
        " (nginx 1.30.6) and `DIRECTIVES` in `src/conf.rs`."
        " Do not edit it; run the script again."
        " It is regenerated by hand from time to time, so it may lag behind `src/`.",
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
    out += ["", "## Accepted but not carried out (no-op)", "",
            "twinx accepts these options and does nothing with them, because what they change is not"
            " seen by a client. Each has a case in `harness/nginx-tests/extra/twinx_noop.t` showing that"
            " nginx 1.30.6 and twinx give the same response with it set.", ""]
    out += [f"- `{option}`: {reason}" for option, reason in NOOPS]
    out += ["", "## Validated: checked, no effect in twinx", "",
            "twinx reads these directives and checks their values exactly as nginx 1.30.6 does, refusing"
            " what nginx refuses, but they have no effect in twinx, for the reason given: nothing a client"
            " or an operator sees could change with them. They are not no-ops, which change nothing a"
            " client sees although twinx could carry them out.", ""]
    out += [f"- `{option}`: {reason}" for option, reason in VALIDATED]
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
