#!/usr/bin/env python3
"""Write harness/nginx-tests/extra/twinx_directives.t from src/nginx_directives.rs.

For each directive given sample arguments below, the test checks the verdict
of the server under test's -t on small configurations: the directive in a
context it is allowed in (accepted), in one where it is not (refused), with one
argument too few and with one too many (refused). The verdicts come from the
table, which scripts/nginx-directives.py generates from nginx's source.

Arguments must be valid for the directive, so only the directives in SAMPLES
are covered; LEFT_OUT lists those of the covered modules left out, and why.

  scripts/twinx-directives-t.py
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TABLE = REPO / "src" / "nginx_directives.rs"
OUT = REPO / "harness" / "nginx-tests" / "extra" / "twinx_directives.t"

# Every directive of these modules is covered or listed in LEFT_OUT.
MODULES = [
    "ngx_http_core_module",
    "ngx_http_proxy_module",
    "ngx_http_upstream_module",
]

# Sample arguments valid where the directive is allowed: (arguments, block body).
# A flag directive needs none: it gets "on".
SAMPLES = {
    # ngx_http_core_module
    "aio": ("off", None),
    "alias": ("html/", None),
    "auth_delay": ("1s", None),
    "client_body_buffer_size": ("8k", None),
    "client_body_in_file_only": ("off", None),
    "client_body_temp_path": ("client_temp2 1 2", None),
    "client_body_timeout": ("60s", None),
    "client_header_buffer_size": ("1k", None),
    "client_header_timeout": ("60s", None),
    "client_max_body_size": ("1m", None),
    "connection_pool_size": ("512", None),
    "default_type": ("text/plain", None),
    "directio": ("off", None),
    "directio_alignment": ("512", None),
    "disable_symlinks": ("off", None),
    "early_hints": ("$http2", None),
    "error_log": ("other.log", None),
    "error_page": ("404 /404.html", None),
    "gzip_disable": ("msie6", None),
    "gzip_http_version": ("1.1", None),
    "gzip_proxied": ("off", None),
    "if_modified_since": ("exact", None),
    "internal": ("", None),
    "keepalive_disable": ("msie6", None),
    "keepalive_min_timeout": ("0", None),
    "keepalive_requests": ("100", None),
    "keepalive_time": ("1h", None),
    "keepalive_timeout": ("75s", None),
    "large_client_header_buffers": ("4 8k", None),
    "limit_except": ("GET", "{ }"),
    "limit_rate": ("0", None),
    "limit_rate_after": ("0", None),
    "lingering_close": ("on", None),
    "lingering_time": ("30s", None),
    "lingering_timeout": ("5s", None),
    "listen": ("127.0.0.1:8081", None),
    "location": ("/a", "{ }"),
    "max_headers": ("1000", None),
    "max_ranges": ("1", None),
    "open_file_cache": ("off", None),
    "open_file_cache_min_uses": ("1", None),
    "open_file_cache_valid": ("60s", None),
    "post_action": ("/a", None),
    "postpone_output": ("1460", None),
    "read_ahead": ("0", None),
    "request_pool_size": ("4k", None),
    "resolver": ("127.0.0.1", None),
    "resolver_timeout": ("30s", None),
    "root": ("html", None),
    "satisfy": ("all", None),
    "send_lowat": ("0", None),
    "send_timeout": ("60s", None),
    "sendfile_max_chunk": ("2m", None),
    "server": ("127.0.0.1:8082", None),
    "server_name": ("example.com", None),
    "server_names_hash_bucket_size": ("64", None),
    "server_names_hash_max_size": ("512", None),
    "server_tokens": ("on", None),
    "subrequest_output_buffer_size": ("4k", None),
    "types": ("", "{ text/plain txt; }"),
    "types_hash_bucket_size": ("64", None),
    "types_hash_max_size": ("1024", None),
    "upstream": ("u2", "{ server 127.0.0.1:8082; }"),
    "variables_hash_bucket_size": ("64", None),
    "variables_hash_max_size": ("1024", None),
    # ngx_http_proxy_module
    "proxy_bind": ("127.0.0.1", None),
    "proxy_buffer_size": ("4k", None),
    "proxy_buffers": ("8 4k", None),
    "proxy_busy_buffers_size": ("8k", None),
    "proxy_cache": ("off", None),
    "proxy_cache_bypass": ("$cookie_nocache", None),
    "proxy_cache_key": ("$uri", None),
    "proxy_cache_lock_age": ("5s", None),
    "proxy_cache_lock_timeout": ("5s", None),
    "proxy_cache_max_range_offset": ("0", None),
    "proxy_cache_methods": ("GET HEAD", None),
    "proxy_cache_min_uses": ("1", None),
    "proxy_cache_path": ("cache keys_zone=one:1m", None),
    "proxy_cache_use_stale": ("off", None),
    "proxy_cache_valid": ("200 10m", None),
    "proxy_connect_timeout": ("60s", None),
    "proxy_cookie_domain": ("off", None),
    "proxy_cookie_flags": ("one secure", None),
    "proxy_cookie_path": ("off", None),
    "proxy_headers_hash_bucket_size": ("64", None),
    "proxy_headers_hash_max_size": ("512", None),
    "proxy_hide_header": ("X-A", None),
    "proxy_http_version": ("1.1", None),
    "proxy_ignore_headers": ("X-Accel-Expires", None),
    "proxy_limit_rate": ("0", None),
    "proxy_max_temp_file_size": ("1024m", None),
    "proxy_method": ("GET", None),
    "proxy_next_upstream": ("error", None),
    "proxy_next_upstream_timeout": ("0", None),
    "proxy_next_upstream_tries": ("0", None),
    "proxy_no_cache": ("$cookie_nocache", None),
    "proxy_pass": ("http://127.0.0.1:8081", None),
    "proxy_pass_header": ("X-A", None),
    "proxy_read_timeout": ("60s", None),
    "proxy_redirect": ("off", None),
    "proxy_send_lowat": ("0", None),
    "proxy_send_timeout": ("60s", None),
    "proxy_set_body": ("$request_body", None),
    "proxy_set_header": ("X-A $host", None),
    "proxy_ssl_certificate_cache": ("off", None),
    "proxy_ssl_ciphers": ("DEFAULT", None),
    "proxy_ssl_name": ("$host", None),
    "proxy_ssl_protocols": ("TLSv1.2", None),
    "proxy_ssl_verify_depth": ("1", None),
    "proxy_store": ("on", None),
    "proxy_store_access": ("user:rw", None),
    "proxy_temp_file_write_size": ("16k", None),
    "proxy_temp_path": ("proxy_temp2 1 2", None),
    # a sample of other modules
    "access_log": ("off", None),
    "add_header": ("X-A b", None),
    "add_trailer": ("X-A b", None),
    "break": ("", None),
    "expires": ("off", None),
    "gzip_buffers": ("32 4k", None),
    "gzip_comp_level": ("1", None),
    "gzip_min_length": ("20", None),
    "gzip_types": ("text/css", None),
    "index": ("index.html", None),
    "keepalive": ("16", None),
    "log_format": ("f $uri", None),
    "open_log_file_cache": ("off", None),
    "return": ("204", None),
    "rewrite": ("^ /a", None),
    "set": ("$a b", None),
    "worker_connections": ("512", None),
    "accept_mutex_delay": ("500ms", None),
    "env": ("A", None),
    "timer_resolution": ("100ms", None),
    "worker_processes": ("1", None),
    "worker_rlimit_nofile": ("1024", None),
    "worker_shutdown_timeout": ("10s", None),
}

# Flag directives of the sample of other modules that are covered.
OTHER_FLAGS = {"gzip", "rewrite_log", "uninitialized_variable_warn", "multi_accept", "accept_mutex"}

# Directives of MODULES left out: no sample argument that is valid without
# more set up than one directive.
LEFT_OUT = {
    "proxy_ssl_certificate": "needs a certificate file",
    "proxy_ssl_certificate_key": "needs a key file",
    "proxy_ssl_crl": "needs a CRL file",
    "proxy_ssl_trusted_certificate": "needs a certificate file",
    "proxy_ssl_password_file": "reads a password file while parsing",
    "proxy_ssl_conf_command": "valid commands depend on the OpenSSL build",
}

# Where a directive is put: each context's configuration, with X for it.
WRAP = {
    "Main": "X events { }",
    "Events": "events { X }",
    "Http": "events { } http { %%TEST_GLOBALS_HTTP%% X server { listen 127.0.0.1:8080; } }",
    "HttpServer": "events { } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; X } }",
    "HttpLocation": "events { } http { %%TEST_GLOBALS_HTTP%%"
    " server { listen 127.0.0.1:8080; location / { X } } }",
    "HttpUpstream": "events { } http { %%TEST_GLOBALS_HTTP%%"
    " upstream u { server 127.0.0.1:8081; X } server { listen 127.0.0.1:8080; } }",
    "HttpServerIf": "events { } http { %%TEST_GLOBALS_HTTP%%"
    " server { listen 127.0.0.1:8080; if ($uri) { X } } }",
    "HttpLocationIf": "events { } http { %%TEST_GLOBALS_HTTP%%"
    " server { listen 127.0.0.1:8080; location / { if ($uri) { X } } } }",
    "HttpLimitExcept": "events { } http { %%TEST_GLOBALS_HTTP%%"
    " server { listen 127.0.0.1:8080; location / { limit_except GET { X } } } }",
}

# The context a directive is tried in where it is allowed: the innermost first,
# for TEST_GLOBALS_HTTP sets some directives in http already.
ALLOWED_ORDER = ["HttpLocation", "HttpServer", "Http", "HttpUpstream", "Events", "Main",
                 "HttpLocationIf", "HttpServerIf", "HttpLimitExcept"]

# The context it is tried in where it is not: nearest to where it is allowed.
REFUSED_ORDER = ["Http", "HttpServer", "HttpLocation", "HttpUpstream", "Events", "Main"]

ENTRY = re.compile(
    r'name: "(\w+)",\s*module: "(\w+)",\s*contexts: &\[([^\]]*)\],\s*'
    r"args: (Args::Counts\(&\[([\d, ]*)\]\)|Args::\w+),\s*block: (true|false)"
)


def table():
    """name -> list of (module, contexts, args, counts, block)."""
    entries = {}
    for m in ENTRY.finditer(TABLE.read_text()):
        name, module, contexts, args, counts, block = m.groups()
        contexts = [c.strip().removeprefix("Context::") for c in contexts.split(",") if c.strip()]
        counts = [int(c) for c in counts.split(",")] if counts else None
        kind = "Counts" if counts else args.removeprefix("Args::")
        entries.setdefault(name, []).append((module, contexts, kind, counts, block == "true"))
    return entries


def directive(name, args, body):
    text = " ".join([name] + args)
    return f"{text} {body}" if body is not None else f"{text};"


def cases(name, entries):
    """(description, configuration, expected verdict) of one directive."""
    allowed = sorted({c for e in entries for c in e[1]})
    if "Any" in allowed:
        return []
    # The entry the sample is for: the first with a context in WRAP.
    module, contexts, kind, counts, block = entries[0]
    if name == "server":
        # the upstream module's server; the http block's server is not covered
        module, contexts, kind, counts, block = next(e for e in entries if "HttpUpstream" in e[1])
    if name in SAMPLES:
        sample, body = SAMPLES[name]
        args = sample.split()
    elif kind == "Flag":
        args, body = ["on"], None
    else:
        return []

    where = next(c for c in ALLOWED_ORDER if c in contexts)
    out = [(f"{name} in {where}", WRAP[where].replace("X", directive(name, args, body)), "accepted")]

    wrong = next((c for c in REFUSED_ORDER if c not in allowed), None)
    if wrong:
        out.append((f"{name} in {wrong}", WRAP[wrong].replace("X", directive(name, args, body)), "refused"))

    if kind == "Flag":
        few, many = [], args + ["off"]
    elif kind == "Counts":
        few = args[: min(counts) - 1] if min(counts) > 0 else None
        many = (args + [args[-1] if args else "a"] * (max(counts) + 1))[: max(counts) + 1]
    elif kind == "OneOrMore":
        few, many = [], None
    elif kind == "TwoOrMore":
        few, many = args[:1], None
    else:
        few, many = None, None
    if few is not None:
        out.append((f"{name} with too few arguments",
                    WRAP[where].replace("X", directive(name, few, body)), "refused"))
    if many is not None:
        out.append((f"{name} with too many arguments",
                    WRAP[where].replace("X", directive(name, many, body)), "refused"))
    return out


HEAD = """#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the verdict of -t on a
# directive in a context it is allowed in and in one it is not, and with too
# few and too many arguments.
# Generated by scripts/twinx-directives-t.py from src/nginx_directives.rs.
# Do not edit. Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite gzip upstream_keepalive/)
	->plan(%d);

###############################################################################

# each: a name, a configuration, and the verdict of -t

my @cases = (
"""

TAIL = """);

while (my ($name, $conf, $verdict) = splice @cases, 0, 3) {
	is(check($t, $conf), $verdict, $name);
}

###############################################################################

# whether -t accepts a configuration: "accepted" or "refused"

sub check {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', "%%%%TEST_GLOBALS%%%%\\ndaemon off;\\n$conf\\n");

	my $pid = fork();
	die "Unable to fork(): $!\\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', '/dev/null';
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log',
			'-t', '-q')
			or POSIX::_exit(127);
	}

	for (1 .. 1000) {
		return $? == 0 ? 'accepted' : 'refused' if waitpid($pid, WNOHANG) == $pid;
		select undef, undef, undef, 0.01;
	}

	kill 'KILL', $pid;
	waitpid($pid, 0);
	return 'timed out';
}

###############################################################################
"""


def perl_string(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def main():
    entries = table()
    names = sorted(n for n, es in entries.items() if any(e[0] in MODULES for e in es))
    names += sorted(n for n in set(SAMPLES) | OTHER_FLAGS if n in entries and n not in names)
    all_cases, covered, left = [], [], []
    for name in names:
        if name in LEFT_OUT:
            left.append(name)
            continue
        c = cases(name, entries[name])
        if c:
            covered.append(name)
            all_cases += c
        else:
            left.append(name)
    body = "".join(f"\t{perl_string(n)},\n\t\t{perl_string(c)},\n\t\t'{v}',\n" for n, c, v in all_cases)
    OUT.write_text(HEAD % len(all_cases) + body + TAIL % ())
    print(f"{OUT.relative_to(REPO)}: {len(covered)} directives, {len(all_cases)} cases;"
          f" left out: {', '.join(left) or 'none'}", file=sys.stderr)


if __name__ == "__main__":
    main()
