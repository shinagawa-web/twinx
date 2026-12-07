#!/usr/bin/env python3
"""Write harness/nginx-tests/extra/twinx_directives.t from src/nginx_directives.rs.

The test checks the verdict of the server under test's -t (for twinx, of
"twinx check") on small configurations. Every directive of the table is tried
in each context the table allows it in (accepted). Each directive with an
accepted case is also tried, on that case's skeleton and arguments, in a context
where it is not allowed and with one argument too few and one too many, where
its kind allows them (refused). On nginx a refused case must name nginx's
reason: NOT_ALLOWED or ARG_COUNT. The verdicts come from the table, which
scripts/nginx-directives.py generates from nginx's source. The test ends with
"accepted: N of M" and "refused: N of M".

An accepted case of a directive in LACKS of src/conf/mod.rs, one twinx refuses on
purpose as it lacks what the directive needs (libgd for image_filter, libxslt
for xslt), is a "twinx refuses" case instead: nginx must accept it, and twinx
must name its reason, "directive is not supported by twinx: it needs ...". The
test also ends with "twinx refuses: N of M".

With TWINX_DIRECTIVES_SERVING=1 in its environment, the test runs in serving
mode instead: twinx is measured with "twinx -t", as serving reads a
configuration, on the accepted cases and on UNKNOWN, directives nginx does not
have. An accepted case passes when -t accepts it or refuses it as "not
implemented by twinx", a directive of UNKNOWN when -t refuses it as an
"unknown directive". It ends with "accepted or not implemented: N of M", the
ways the accepted cases went, and "unknown: N of M".

The arguments of an accepted case come from CONTEXT_SAMPLES, else SAMPLES, else
the table's kind ("on" for a flag, "1" for each argument). PREREQS adds the
lines a directive needs first, such as the zone it names. LEFT_OUT and
LEFT_OUT_CASES list the (directive, context) pairs left out, and why; the
generator prints them with -v.

  scripts/twinx-directives-t.py
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TABLE = REPO / "src" / "nginx_directives.rs"
CONF = REPO / "src" / "conf" / "mod.rs"
OUT = REPO / "harness" / "nginx-tests" / "extra" / "twinx_directives.t"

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
    # values of a type the kind's default "1" is not
    "add_header_inherit": ("off", None),
    "add_trailer_inherit": ("off", None),
    "allow": ("127.0.0.1", None),
    "auth_request_set": ("$a $uri", None),
    "autoindex_format": ("html", None),
    "charset_map": ("koi8-r utf-8", "{ }"),
    "dav_access": ("user:rw", None),
    "dav_methods": ("off", None),
    "debug_points": ("abort", None),
    "deny": ("127.0.0.1", None),
    "fastcgi_bind": ("127.0.0.1", None),
    "fastcgi_buffers": ("8 4k", None),
    "fastcgi_busy_buffers_size": ("8k", None),
    "fastcgi_cache": ("fz", None),
    "fastcgi_cache_methods": ("GET HEAD", None),
    "fastcgi_cache_path": ("fcache keys_zone=fz2:1m", None),
    "fastcgi_cache_use_stale": ("off", None),
    "fastcgi_ignore_headers": ("X-Accel-Expires", None),
    "fastcgi_max_temp_file_size": ("1024m", None),
    "fastcgi_next_upstream": ("error", None),
    "fastcgi_pass": ("127.0.0.1:9000", None),
    "fastcgi_split_path_info": (r"^(.+\.php)(.*)$", None),
    "fastcgi_store_access": ("user:rw", None),
    "fastcgi_temp_file_write_size": ("16k", None),
    "geo": ("$g", "{ default 0; }"),
    "grpc_bind": ("127.0.0.1", None),
    "grpc_ignore_headers": ("X-Accel-Expires", None),
    "grpc_next_upstream": ("error", None),
    "grpc_pass": ("127.0.0.1:9000", None),
    "grpc_ssl_certificate_cache": ("off", None),
    "grpc_ssl_protocols": ("TLSv1.2", None),
    "gzip_hash": ("8k", None),
    "gzip_static": ("on", None),
    "gzip_window": ("8k", None),
    "http2_pool_size": ("4k", None),
    "http2_recv_buffer_size": ("256k", None),
    "if": ("($uri)", "{ }"),
    "image_filter": ("off", None),
    "limit_conn": ("cz 1", None),
    "limit_conn_log_level": ("error", None),
    "limit_conn_status": ("503", None),
    "limit_conn_zone": ("$remote_addr zone=cz2:1m", None),
    "limit_req_log_level": ("error", None),
    "limit_req_status": ("503", None),
    "limit_req_zone": ("$remote_addr zone=rz2:1m rate=1r/s", None),
    "map": ("$uri $m", "{ default 0; }"),
    "memcached_bind": ("127.0.0.1", None),
    "memcached_next_upstream": ("error", None),
    "memcached_pass": ("127.0.0.1:11211", None),
    "random": ("two", None),
    "scgi_bind": ("127.0.0.1", None),
    "scgi_buffers": ("8 4k", None),
    "scgi_busy_buffers_size": ("8k", None),
    "scgi_cache": ("sz", None),
    "scgi_cache_methods": ("GET HEAD", None),
    "scgi_cache_path": ("scache keys_zone=sz2:1m", None),
    "scgi_cache_use_stale": ("off", None),
    "scgi_ignore_headers": ("X-Accel-Expires", None),
    "scgi_max_temp_file_size": ("1024m", None),
    "scgi_next_upstream": ("error", None),
    "scgi_pass": ("127.0.0.1:9000", None),
    "scgi_store_access": ("user:rw", None),
    "scgi_temp_file_write_size": ("16k", None),
    "split_clients": ("$uri $s", "{ * a; }"),
    "ssl_certificate_cache": ("off", None),
    "ssl_ocsp": ("off", None),
    "ssl_ocsp_cache": ("off", None),
    "ssl_protocols": ("TLSv1.2", None),
    "ssl_session_cache": ("off", None),
    "ssl_verify_client": ("off", None),
    "use": ("epoll", None),
    "userid": ("off", None),
    "userid_flags": ("off", None),
    "uwsgi_bind": ("127.0.0.1", None),
    "uwsgi_buffers": ("8 4k", None),
    "uwsgi_busy_buffers_size": ("8k", None),
    "uwsgi_cache": ("uz", None),
    "uwsgi_cache_background_update": ("off", None),
    "uwsgi_cache_methods": ("GET HEAD", None),
    "uwsgi_cache_path": ("ucache keys_zone=uz2:1m", None),
    "uwsgi_cache_use_stale": ("off", None),
    "uwsgi_ignore_headers": ("X-Accel-Expires", None),
    "uwsgi_max_temp_file_size": ("1024m", None),
    "uwsgi_next_upstream": ("error", None),
    "uwsgi_pass": ("127.0.0.1:9000", None),
    "uwsgi_ssl_certificate_cache": ("off", None),
    "uwsgi_ssl_protocols": ("TLSv1.2", None),
    "uwsgi_store_access": ("user:rw", None),
    "uwsgi_temp_file_write_size": ("16k", None),
    "zone": ("z 64k", None),
    # directives that need a file of FILES or a prerequisite of PREREQS
    "grpc_ssl_password_file": ("password", None),
    "include": ("empty.conf", None),
    "limit_req": ("zone=rz", None),
    "load_module": ("/usr/lib/nginx/modules/ngx_http_image_filter_module.so", None),
    "modern_browser": ("gecko 1.0", None),
    "pass": ("127.0.0.1:8091", None),
    "pid": ("nginx.pid", None),
    "proxy_ssl_certificate": ("localhost.crt", None),
    "proxy_ssl_certificate_key": ("localhost.key", None),
    "proxy_ssl_conf_command": ("Ciphersuites TLS_AES_128_GCM_SHA256", None),
    "proxy_ssl_crl": ("localhost.crl", None),
    "proxy_ssl_password_file": ("password", None),
    "proxy_ssl_trusted_certificate": ("localhost.crt", None),
    "quic_host_key": ("quic.key", None),
    "ssl_certificate": ("localhost.crt", None),
    "ssl_password_file": ("password", None),
    "ssl_engine": ("dynamic", None),
    "sticky": ("cookie srv_id", None),
    "thread_pool": ("tp threads=2", None),
    "uwsgi_ssl_password_file": ("password", None),
    "xml_entities": ("entities.dtd", None),
    "xslt_stylesheet": ("test.xslt", None),
}

# Directives left out: no sample argument that is valid without
# more set up than one directive.
LEFT_OUT = {}

# (directive, context) left out of the accepted cases, and why; "*" for every context.
LEFT_OUT_CASES = {
}

# Arguments for a directive in one context: (arguments, block body).
CONTEXT_SAMPLES = {
    ("geoip_city", "Http"): ("city.dat", None),
    ("geoip_city", "Stream"): ("city.dat", None),
    ("geoip_country", "Http"): ("country.dat", None),
    ("geoip_country", "Stream"): ("country.dat", None),
    ("geoip_org", "Http"): ("org.dat", None),
    ("geoip_org", "Stream"): ("org.dat", None),
    ("geoip_proxy", "Http"): ("127.0.0.1", None),
    ("log_format", "Stream"): ("f $remote_addr", None),
    ("proxy_ssl_name", "Stream"): ("localhost", None),
    ("proxy_ssl_name", "StreamServer"): ("localhost", None),
    ("server", "Http"): ("", "{ listen 127.0.0.1:8082; }"),
    ("server", "Mail"): ("", "{ listen 127.0.0.1:8026; protocol imap; auth_http 127.0.0.1:8081; }"),
    ("server", "Stream"): ("", "{ listen 127.0.0.1:8092; return x; }"),
    ("imap_auth", "Mail"): ("plain", None),
    ("imap_auth", "MailServer"): ("plain", None),
    ("map", "Stream"): ("$remote_addr $m", "{ default 0; }"),
    ("pop3_auth", "Mail"): ("plain", None),
    ("pop3_auth", "MailServer"): ("plain", None),
    ("protocol", "MailServer"): ("imap", None),
    ("proxy_next_upstream", "Stream"): ("on", None),
    ("proxy_next_upstream", "StreamServer"): ("on", None),
    ("proxy_pass", "StreamServer"): ("127.0.0.1:8091", None),
    ("smtp_auth", "Mail"): ("login", None),
    ("smtp_auth", "MailServer"): ("login", None),
    ("split_clients", "Stream"): ("$remote_addr $s", "{ * a; }"),
    ("starttls", "Mail"): ("off", None),
    ("starttls", "MailServer"): ("off", None),
}

HTTP = "http { %%TEST_GLOBALS_HTTP%% "

# Lines a directive needs first: directive -> {(context or "*", the text they follow): lines}.
PREREQS = {
    "limit_conn": {("*", HTTP): "limit_conn_zone $remote_addr zone=cz:1m; ",
                   ("*", "stream { "): "limit_conn_zone $remote_addr zone=cz:1m; "},
    "fastcgi_cache": {("*", HTTP): "fastcgi_cache_path fcache keys_zone=fz:1m; "},
    "scgi_cache": {("*", HTTP): "scgi_cache_path scache keys_zone=sz:1m; "},
    "uwsgi_cache": {("*", HTTP): "uwsgi_cache_path ucache keys_zone=uz:1m; "},
    "memcached_pass": {("*", "location / { "): "set $memcached_key $uri; "},
    "limit_req": {("*", HTTP): "limit_req_zone $remote_addr zone=rz:1m rate=1r/s; "},
    "ssl_certificate": {("*", HTTP): "ssl_certificate_key localhost.key; ",
                        ("*", "stream { "): "ssl_certificate_key localhost.key; "},
    "proxy_ssl_certificate": {("*", HTTP): "proxy_ssl_certificate_key localhost.key; ",
                              ("*", "stream { "): "proxy_ssl_certificate_key localhost.key; "},
}

# Files written into the test directory first, for the directives that read one
# while parsing: name -> contents.
FILES = {
    "empty.conf": "",
    "password": "secret\n",
    "quic.key": "0123456789abcdef0123456789abcdef\n",
    "entities.dtd": '<!ENTITY nbsp "&#xa0;">\n',
    "test.xslt": '<xsl:stylesheet version="1.0"'
    ' xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>\n',
    # made once with openssl: a self-signed prime256v1 certificate valid for
    # 100 years, its key, and an empty CRL it signed
    "localhost.crt": """-----BEGIN CERTIFICATE-----
MIIBXTCCAQSgAwIBAgIUNng08szpRcQUArN6J35EuyTKmoYwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwMzAwNDAyNloYDzIxMjYxMTA5
MDA0MDI2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASoNBz0cVWZNvalm9nlDoUAB5Py8z4CZscZPex+ljdWuMf4J4jZcysO
f583wSPoh/BgoVaS1UQrm0RmsvFacx3PozIwMDAdBgNVHQ4EFgQUiTSSTAH/4TDK
deuqLWGRIG3rOKUwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiA+
WFZqOOyFlOloGlFoTtAywoqOxcl556SEXoDd60lsmgIgZhy7aoaA+u3N3uIVjy0P
0fR2HGMYR/77Bf9QKkXwxVo=
-----END CERTIFICATE-----
""",
    "localhost.key": """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKmLz4PiCxGGOHaYP
rOt8BPJTUeJPvWZ4OVrP38DqDS6hRANCAASoNBz0cVWZNvalm9nlDoUAB5Py8z4C
ZscZPex+ljdWuMf4J4jZcysOf583wSPoh/BgoVaS1UQrm0RmsvFacx3P
-----END PRIVATE KEY-----
""",
    "localhost.crl": """-----BEGIN X509 CRL-----
MIGsMFUCAQEwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0Fw0yNjEy
MDMwMDQwMjZaGA8yMTI2MTEwOTAwNDAyNlqgDjAMMAoGA1UdFAQDAgEBMAoGCCqG
SM49BAMCA0cAMEQCIHNd5bG/RIUtihqdZ3Qe5OAL2T0L2j4HU5y0upFf0DRlAiBh
OlbSjxDzIDvcooHV7j0oO/AUrpIYd2pqCX0Wt+C9CA==
-----END X509 CRL-----
""",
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
    "Stream": "events { } stream { X server { listen 127.0.0.1:8090; return x; } }",
    "StreamServer": "events { } stream { server { listen 127.0.0.1:8090; return x; X } }",
    "StreamUpstream": "events { } stream { upstream us { server 127.0.0.1:8091; X }"
    " server { listen 127.0.0.1:8090; proxy_pass us; } }",
    "Mail": "events { } mail { X server { listen 127.0.0.1:8025; protocol imap;"
    " auth_http 127.0.0.1:8081; } }",
    "MailServer": "events { } mail { server { listen 127.0.0.1:8025; protocol imap;"
    " auth_http 127.0.0.1:8081; X } }",
}
# include is allowed in every context: it is tried in http.
WRAP["Any"] = WRAP["Http"]

# A line of a skeleton that the directive under test replaces: a stream server
# has one handler, a mail server one protocol.
REPLACES = {
    "return": "return x; ", "proxy_pass": "return x; ", "pass": "return x; ",
    "protocol": "protocol imap; ", "events": "events { }",
}

# Modules the reference image has as dynamic modules, loaded first.
DYNAMIC = {
    "ngx_http_geoip_module", "ngx_http_image_filter_module",
    "ngx_http_xslt_filter_module", "ngx_stream_geoip_module",
}

# Modules the reference nginx is not built with: their directives are unknown to it.
NOT_BUILT = {
    "ngx_devpoll_module", "ngx_eventport_module", "ngx_iocp_module", "ngx_kqueue_module",
    "ngx_http_perl_module", "ngx_http_degradation_module",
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


def pack_node(n):
    return n.to_bytes(4, "little")[:3]


def geoip_files():
    """Legacy GeoIP databases, as nginx-tests' geoip.t makes them: a country
    (IPv6), a city and an organization database. name -> bytes."""
    country = b""
    for i in range(157):
        if i == 2:
            country += pack_node(i + 1) + pack_node(32)
        elif i == 31:
            country += pack_node(0xffffb9) + pack_node(0xffff00)
        elif i in (44, 49, 50, 52, 53, 55, 56, 57):
            country += pack_node(0xffff00) + pack_node(i + 1)
        elif i == 156:
            country += pack_node(0xffffe1) + pack_node(0xffff00)
        else:
            country += pack_node(i + 1) + pack_node(0xffff00)
    country += b"\0" * 3 + b"\xff" * 3 + bytes([12])

    def tree(pack):
        out = b""
        for i in range(32):
            if i in (4, 6):
                out += pack(32) + pack(i + 1)
            elif i == 31:
                out += pack(32) + pack(i + 2)
            else:
                out += pack(i + 1) + pack(32)
        return out

    city = tree(pack_node) + bytes([42, 185]) + b"48\0Moscow\0119034\0" \
        + pack_node(int((55.7543 + 180) * 10000)) + pack_node(int((37.6202 + 180) * 10000)) \
        + b"\0" * 3 + b"\xff" * 3 + bytes([2]) + pack_node(32)
    org = tree(lambda n: n.to_bytes(4, "little")) + bytes([42]) + b"Nginx\0" \
        + b"\xff" * 3 + bytes([5]) + pack_node(32)
    return {"country.dat": country, "city.dat": city, "org.dat": org}


def lacks():
    """(name or prefix ending in *, what twinx lacks) of LACKS in src/conf/mod.rs."""
    text = re.search(r"^const LACKS: [^=]+= &\[\n(.*?)^\];", CONF.read_text(), re.M | re.S).group(1)
    return [(n, needs) for names, needs in re.findall(r'\(&\[([^\]]*)\], "([^"]+)"\)', text)
            for n in re.findall(r'"([^"]+)"', names)]


def twinx_refusal(name, lacked):
    """twinx's text for a directive it refuses on purpose, or None."""
    for n, needs in lacked:
        if name == n or (n.endswith("*") and name.startswith(n[:-1])):
            return f'"{name}" directive is not supported by twinx: it needs {needs}'
    return None


def directive(name, args, body):
    text = " ".join([name] + args)
    return f"{text} {body}" if body is not None else f"{text};"


# Directives nginx does not have, as in the test of them in src/conf/tests/analysis.rs (task 1.1):
# (name, arguments, block body), tried in a location in serving mode only.
UNKNOWN = [
    ("more_set_headers", ['"X: y"'], None),
    ("vhost_traffic_status_zone", [], None),
    ("brotli", ["on"], None),
    ("modsecurity", ["on"], None),
    ("geoip2", ["/x.mmdb"], "{ $c country; }"),
]

NOT_ALLOWED = '"%s" directive is not allowed here'
ARG_COUNT = 'invalid number of arguments in "%s" directive'


def cases(name, entries, samples):
    """(description, configuration, "refused", nginx's text) of one directive:
    in a context it is not allowed in, and with too few and too many arguments,
    built on the accepted case of samples, {context: (module, kind, counts, args, body)}."""
    allowed = sorted({c for e in entries for c in e[1]})
    if not samples:
        return []
    # a sample with arguments first, so that server's refused cases are those of upstream's
    order = [c for c in ALLOWED_ORDER if c in samples] or list(samples)
    where = next((c for c in order if samples[c][3]), order[0])
    module, kind, counts, args, body = samples[where]
    out = []

    wrong = None if "Any" in allowed else next((c for c in REFUSED_ORDER if c not in allowed), None)
    if wrong:
        out.append((f"{name} in {wrong}", wrap(wrong, directive(name, args, body), name, module),
                    "refused", NOT_ALLOWED % name))

    if kind == "Flag":
        few, many = [], ["on", "off"]
    elif kind == "Counts":
        few = args[: min(counts) - 1] if min(counts) > 0 else None
        many = (args + [args[-1] if args else "1"] * (max(counts) + 1))[: max(counts) + 1] \
            if max(counts) < 7 else None
    elif kind == "OneOrMore":
        few, many = [], None
    elif kind == "TwoOrMore":
        few, many = args[:1], None
    else:
        few, many = None, None
    for what, a in (("few", few), ("many", many)):
        if a is not None:
            out.append((f"{name} with too {what} arguments",
                        wrap(where, directive(name, a, body), name, module), "refused", ARG_COUNT % name))
    return out


HEAD = """#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the verdict of -t on a
# directive in a context it is allowed in and in one it is not, and with too
# few and too many arguments. It ends with the number of each that passed.
# With TWINX_DIRECTIVES_SERVING=1, serving mode: the accepted cases and
# directives nginx does not have, through twinx -t instead of twinx check.
# Generated by scripts/twinx-directives-t.py from src/nginx_directives.rs.
# Do not edit. Checked against nginx 1.30.6.

# twinx-stage: 10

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

my $serving = $ENV{TWINX_DIRECTIVES_SERVING};

my $t = Test::Nginx->new()->has(qw/http proxy rewrite gzip upstream_keepalive/);

# the files the directives under test read
%s
###############################################################################

# each: a name, a configuration, the verdict of -t, and for a refused case
# the text nginx refuses it with, for a "twinx refuses" case the text twinx
# refuses it with; an "unknown" case is run in serving mode only

my @cases = (
"""

TAIL = """);

# one test for each case but the refused ones in serving mode and the unknown
# ones otherwise; the count follows the list, so adding a case leaves this
# line alone
$t->plan(scalar grep { $_ ne ($serving ? 'refused' : 'unknown') }
	@cases[map { 4 * $_ + 2 } 0 .. @cases / 4 - 1]);

# twinx is measured with "twinx check", not -t, but in serving mode; when it
# fails a case, the first line of what it wrote is noted under the case. On
# nginx a refused case must also be refused for its reason: the text it names
# is in what -t wrote. A "twinx refuses" case is one nginx accepts, with its
# module loaded, and twinx refuses on purpose, as it carries no such module:
# nginx must accept it, and twinx must say why it refuses it, the text the case
# names, as a note of twinx check or as the error of twinx -t.
my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my ($said, $wrote);
my (%%passed, %%total, %%went);

while (my ($name, $conf, $verdict, $text) = splice @cases, 0, 4) {
	if ($verdict eq 'twinx refuses') {
		$total{$verdict}++;
		my $got = check($t, $conf, '');
		$got = 'refused by twinx' if $twinx && index($wrote, $text) >= 0;
		if (is($got, $twinx ? 'refused by twinx' : 'accepted', $name)) {
			$passed{$verdict}++;
		} else {
			note(($twinx ? "twinx: " : "nginx: ") . ($said // "read to the end"));
		}
		next;
	}
	if ($serving) {
		next if $verdict eq 'refused';
		$total{$verdict}++;
		my $got = check($t, $conf, '');
		$got = $wrote =~ /not implemented by twinx/ ? 'not implemented'
			: $wrote =~ /unknown directive/ ? 'unknown' : 'refused otherwise'
			if $got eq 'refused';
		$went{$got}++ if $verdict eq 'accepted';
		my $want = $verdict eq 'unknown' ? qr/^unknown$/
			: qr/^(accepted|not implemented)$/;
		if (like($got, $want, $name)) {
			$passed{$verdict}++;
		} else {
			note(($twinx ? "twinx: " : "nginx: ") . ($said // "read to the end"));
		}
		next;
	}
	next if $verdict eq 'unknown';
	$total{$verdict}++;
	if (is(check($t, $conf, $text), $verdict, $name)) {
		$passed{$verdict}++;
	} else {
		note(($twinx ? "twinx: " : "nginx: ") . ($said // "read to the end"));
	}
}

if ($serving) {
	diag("accepted or not implemented: " . ($passed{accepted} // 0)
		. " of " . ($total{accepted} // 0));
	diag("  $_: " . ($went{$_} // 0)) for ('accepted', 'not implemented',
		'unknown', 'refused otherwise', 'timed out');
	diag("unknown: " . ($passed{unknown} // 0) . " of " . ($total{unknown} // 0));
} else {
	for my $verdict (qw/ accepted refused /) {
		diag("$verdict: " . ($passed{$verdict} // 0) . " of "
			. ($total{$verdict} // 0));
	}
}
diag("twinx refuses: " . ($passed{'twinx refuses'} // 0) . " of "
	. ($total{'twinx refuses'} // 0));

# Test::Nginx's own checks at exit (no alerts) read the log of a server it
# started: on twinx, start it once, on a plain configuration since the last
# case's may be refused

if ($twinx) {
	$t->write_file_expand('nginx.conf', <<'END');

%%%%TEST_GLOBALS%%%%

daemon off;

events {
}

http {
    %%%%TEST_GLOBALS_HTTP%%%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
    }
}

END
	eval { $t->run(); };
}

###############################################################################

# whether -t, or for twinx "twinx check" but in serving mode, accepts a
# configuration, with what it wrote in $wrote, to stderr and then stdout,
# where twinx check writes its notes:
# "accepted" or "refused"; on nginx, "refused for another reason" when what
# -t wrote lacks the text expected

sub check {
	my ($t, $conf, $text) = @_;
	my $d = $t->testdir();
	$said = undef;
	$wrote = '';

	# the case of pid sets it instead of TEST_GLOBALS, and a case setting a
	# directive of TEST_GLOBALS_HTTP in http instead of it; a daemon is never
	# started
	my $globals = $t->test_globals();
	$globals =~ s/^pid .*\\n//m if $conf =~ /^pid /;
	my $http = $t->test_globals_http();
	$http =~ s/^\\Q$1\\E .*\\n//mg if $conf =~ /%%%%TEST_GLOBALS_HTTP%%%% (\\w+) /;
	$conf =~ s/%%%%TEST_GLOBALS_HTTP%%%%/$http/;
	$t->write_file_expand('nginx.conf', "$globals\\n$conf\\n");

	my $pid = fork();
	die "Unable to fork(): $!\\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', "$d/check.out";
		open STDERR, '>', "$d/check.err";
		chdir $d;
		exec($Test::Nginx::NGINX, 'check', "$d/nginx.conf") if $twinx && !$serving;
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log',
			'-t', '-q')
			or POSIX::_exit(127);
	}

	# wait for it to exit, at most 10 seconds; a blocking wait, not a poll
	# every 10 ms, which made each of the thousands of cases take at least
	# 10 ms

	my $status;
	eval {
		local $SIG{ALRM} = sub { die "timed out\\n" };
		alarm(10);
		$status = $? if waitpid($pid, 0) == $pid;
		alarm(0);
	};
	alarm(0);

	unless (defined $status) {
		kill 'KILL', $pid;
		waitpid($pid, 0);
		return 'timed out';
	}

	my $err = $t->read_file('check.err');
	$wrote = $err . $t->read_file('check.out');
	if ($status != 0) {
		($said) = split /\\n/, $err;
		$said //= 'exit status ' . ($status >> 8);
		$said =~ s/\\Q$d\\E/<testdir>/g;
	}
	return 'accepted' if $status == 0;
	return 'refused for another reason'
		if !$twinx && $text ne '' && index($err, $text) < 0;
	return 'refused';
}

###############################################################################
"""


def perl_string(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def default_args(kind, counts):
    """Arguments from the table's kind alone: "on" for a flag, else n words."""
    if kind == "Flag":
        return ["on"]
    n = {"OneOrMore": 1, "TwoOrMore": 2, "Any": 0}.get(kind)
    if n is None:
        n = min(c for c in counts if c > 0) if any(counts) else 0
    return ["1"] * n


def wrap(context, text, name, module):
    conf = WRAP[context]
    if name in REPLACES and context in ("StreamServer", "Main"):
        conf = conf.replace(REPLACES[name], "", 1)
    if name == "protocol" and context == "MailServer":
        conf = conf.replace(REPLACES[name], "", 1)
    conf = conf.replace("X", text)
    for (ctx, outer), before in PREREQS.get(name, {}).items():
        if ctx in (context, "*"):
            conf = conf.replace(outer, outer + before, 1)
    if module in DYNAMIC:
        conf = f"load_module /usr/lib/nginx/modules/{module}.so; " + conf
    return conf


def accepted(name, entries, lacked):
    """(description, configuration, "accepted") in each context the table allows,
    and (context, reason) of those left out."""
    out, left, samples = [], [], {}
    seen = set()
    for module, contexts, kind, counts, block in entries:
        for context in contexts:
            if context in seen:
                continue
            seen.add(context)
            if context not in WRAP:
                left.append((context, f"no skeleton for context {context}"))
                continue
            if module in NOT_BUILT:
                left.append((context, f"{module} is not built into the reference nginx"))
                continue
            reason = LEFT_OUT_CASES.get((name, context)) or LEFT_OUT_CASES.get((name, "*")) \
                or LEFT_OUT.get(name)
            if reason:
                left.append((context, reason))
                continue
            if (name, context) in CONTEXT_SAMPLES:
                sample, body = CONTEXT_SAMPLES[(name, context)]
                args = sample.split()
            elif name in SAMPLES:
                sample, body = SAMPLES[name]
                args = sample.split()
            else:
                args = default_args(kind, counts)
                body = "{ }" if block else None
            text = directive(name, args, body)
            refusal = twinx_refusal(name, lacked)
            out.append((f"{name} in {context}", wrap(context, text, name, module),
                        "twinx refuses" if refusal else "accepted", refusal or ""))
            samples[context] = (module, kind, counts, args, body)
    return out, left, samples


def main():
    entries = table()
    lacked = lacks()
    accepted_cases, left, refused_cases = [], [], []
    for name in sorted(entries):
        c, l, samples = accepted(name, entries[name], lacked)
        accepted_cases += c
        left += [(name, ctx, why) for ctx, why in l]
        refused_cases += cases(name, entries[name], samples)
    unknown_cases = [(f"{name} in HttpLocation", wrap("HttpLocation", directive(name, args, body), name, None),
                      "unknown", "") for name, args, body in UNKNOWN]
    all_cases = accepted_cases + refused_cases + unknown_cases
    body = "".join(f"\t{perl_string(n)},\n\t\t{perl_string(c)},\n\t\t'{v}', {perl_string(t)},\n"
                   for n, c, v, t in all_cases)
    files = "".join(f"$t->write_file({perl_string(n)}, {perl_string(c)});\n" for n, c in FILES.items())
    files += "".join(f"$t->write_file({perl_string(n)}, pack('H*', '{c.hex()}'));\n"
                     for n, c in geoip_files().items())
    OUT.write_text(HEAD % (files,) + body + TAIL % ())
    reasons = {}
    for _, _, why in left:
        reasons[why] = reasons.get(why, 0) + 1
    known = sum(1 for c in accepted_cases if c[2] == "twinx refuses")
    print(f"{OUT.relative_to(REPO)}: {len(accepted_cases) - known} accepted cases, {known} twinx refuses cases,"
          f" {len(refused_cases)} refused cases, {len(unknown_cases)} unknown cases; {len(left)} (directive, context) left out:",
          file=sys.stderr)
    for why, n in sorted(reasons.items(), key=lambda x: -x[1]):
        print(f"  {n:4} {why}", file=sys.stderr)
    if "-v" in sys.argv:
        for name, ctx, why in left:
            print(f"  {name} in {ctx}: {why}", file=sys.stderr)


if __name__ == "__main__":
    main()
