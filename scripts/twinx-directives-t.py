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

# (directive, context) left out of the accepted cases, and why; "*" for every context.
# NO_SAMPLE: nginx 1.30.6 refuses the arguments the table's kind gives (or the
# skeleton lacks a prerequisite), and no hand-written sample is there yet.
NO_SAMPLE = "no valid sample yet"
LEFT_OUT_CASES = {
    ("add_header_inherit", "Http"): NO_SAMPLE,
    ("add_header_inherit", "HttpLocation"): NO_SAMPLE,
    ("add_header_inherit", "HttpLocationIf"): NO_SAMPLE,
    ("add_header_inherit", "HttpServer"): NO_SAMPLE,
    ("add_trailer_inherit", "Http"): NO_SAMPLE,
    ("add_trailer_inherit", "HttpLocation"): NO_SAMPLE,
    ("add_trailer_inherit", "HttpLocationIf"): NO_SAMPLE,
    ("add_trailer_inherit", "HttpServer"): NO_SAMPLE,
    ("allow", "Http"): NO_SAMPLE,
    ("allow", "HttpLimitExcept"): NO_SAMPLE,
    ("allow", "HttpLocation"): NO_SAMPLE,
    ("allow", "HttpServer"): NO_SAMPLE,
    ("allow", "Stream"): NO_SAMPLE,
    ("allow", "StreamServer"): NO_SAMPLE,
    ("auth_request_set", "Http"): NO_SAMPLE,
    ("auth_request_set", "HttpLocation"): NO_SAMPLE,
    ("auth_request_set", "HttpServer"): NO_SAMPLE,
    ("autoindex_format", "Http"): NO_SAMPLE,
    ("autoindex_format", "HttpLocation"): NO_SAMPLE,
    ("autoindex_format", "HttpServer"): NO_SAMPLE,
    ("charset_map", "Http"): NO_SAMPLE,
    ("client_body_temp_path", "Http"): NO_SAMPLE,
    ("daemon", "Main"): NO_SAMPLE,
    ("dav_access", "Http"): NO_SAMPLE,
    ("dav_access", "HttpLocation"): NO_SAMPLE,
    ("dav_access", "HttpServer"): NO_SAMPLE,
    ("dav_methods", "Http"): NO_SAMPLE,
    ("dav_methods", "HttpLocation"): NO_SAMPLE,
    ("dav_methods", "HttpServer"): NO_SAMPLE,
    ("debug_points", "Main"): NO_SAMPLE,
    ("deny", "Http"): NO_SAMPLE,
    ("deny", "HttpLimitExcept"): NO_SAMPLE,
    ("deny", "HttpLocation"): NO_SAMPLE,
    ("deny", "HttpServer"): NO_SAMPLE,
    ("deny", "Stream"): NO_SAMPLE,
    ("deny", "StreamServer"): NO_SAMPLE,
    ("events", "Main"): NO_SAMPLE,
    ("fastcgi_bind", "Http"): NO_SAMPLE,
    ("fastcgi_bind", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_bind", "HttpServer"): NO_SAMPLE,
    ("fastcgi_buffers", "Http"): NO_SAMPLE,
    ("fastcgi_buffers", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_buffers", "HttpServer"): NO_SAMPLE,
    ("fastcgi_busy_buffers_size", "Http"): NO_SAMPLE,
    ("fastcgi_busy_buffers_size", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_busy_buffers_size", "HttpServer"): NO_SAMPLE,
    ("fastcgi_cache", "Http"): NO_SAMPLE,
    ("fastcgi_cache", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_cache", "HttpServer"): NO_SAMPLE,
    ("fastcgi_cache_methods", "Http"): NO_SAMPLE,
    ("fastcgi_cache_methods", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_cache_methods", "HttpServer"): NO_SAMPLE,
    ("fastcgi_cache_path", "Http"): NO_SAMPLE,
    ("fastcgi_cache_use_stale", "Http"): NO_SAMPLE,
    ("fastcgi_cache_use_stale", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_cache_use_stale", "HttpServer"): NO_SAMPLE,
    ("fastcgi_ignore_headers", "Http"): NO_SAMPLE,
    ("fastcgi_ignore_headers", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_ignore_headers", "HttpServer"): NO_SAMPLE,
    ("fastcgi_max_temp_file_size", "Http"): NO_SAMPLE,
    ("fastcgi_max_temp_file_size", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_max_temp_file_size", "HttpServer"): NO_SAMPLE,
    ("fastcgi_next_upstream", "Http"): NO_SAMPLE,
    ("fastcgi_next_upstream", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_next_upstream", "HttpServer"): NO_SAMPLE,
    ("fastcgi_pass", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_pass", "HttpLocationIf"): NO_SAMPLE,
    ("fastcgi_split_path_info", "Http"): NO_SAMPLE,
    ("fastcgi_split_path_info", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_split_path_info", "HttpServer"): NO_SAMPLE,
    ("fastcgi_store_access", "Http"): NO_SAMPLE,
    ("fastcgi_store_access", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_store_access", "HttpServer"): NO_SAMPLE,
    ("fastcgi_temp_file_write_size", "Http"): NO_SAMPLE,
    ("fastcgi_temp_file_write_size", "HttpLocation"): NO_SAMPLE,
    ("fastcgi_temp_file_write_size", "HttpServer"): NO_SAMPLE,
    ("fastcgi_temp_path", "Http"): NO_SAMPLE,
    ("geo", "Http"): NO_SAMPLE,
    ("geo", "Stream"): NO_SAMPLE,
    ("geoip_city", "Http"): NO_SAMPLE,
    ("geoip_city", "Stream"): NO_SAMPLE,
    ("geoip_country", "Http"): NO_SAMPLE,
    ("geoip_country", "Stream"): NO_SAMPLE,
    ("geoip_org", "Http"): NO_SAMPLE,
    ("geoip_org", "Stream"): NO_SAMPLE,
    ("geoip_proxy", "Http"): NO_SAMPLE,
    ("grpc_bind", "Http"): NO_SAMPLE,
    ("grpc_bind", "HttpLocation"): NO_SAMPLE,
    ("grpc_bind", "HttpServer"): NO_SAMPLE,
    ("grpc_ignore_headers", "Http"): NO_SAMPLE,
    ("grpc_ignore_headers", "HttpLocation"): NO_SAMPLE,
    ("grpc_ignore_headers", "HttpServer"): NO_SAMPLE,
    ("grpc_next_upstream", "Http"): NO_SAMPLE,
    ("grpc_next_upstream", "HttpLocation"): NO_SAMPLE,
    ("grpc_next_upstream", "HttpServer"): NO_SAMPLE,
    ("grpc_pass", "HttpLocation"): NO_SAMPLE,
    ("grpc_pass", "HttpLocationIf"): NO_SAMPLE,
    ("grpc_ssl_certificate_cache", "Http"): NO_SAMPLE,
    ("grpc_ssl_certificate_cache", "HttpLocation"): NO_SAMPLE,
    ("grpc_ssl_certificate_cache", "HttpServer"): NO_SAMPLE,
    ("grpc_ssl_password_file", "Http"): NO_SAMPLE,
    ("grpc_ssl_password_file", "HttpLocation"): NO_SAMPLE,
    ("grpc_ssl_password_file", "HttpServer"): NO_SAMPLE,
    ("grpc_ssl_protocols", "Http"): NO_SAMPLE,
    ("grpc_ssl_protocols", "HttpLocation"): NO_SAMPLE,
    ("grpc_ssl_protocols", "HttpServer"): NO_SAMPLE,
    ("gzip_hash", "Http"): NO_SAMPLE,
    ("gzip_hash", "HttpLocation"): NO_SAMPLE,
    ("gzip_hash", "HttpServer"): NO_SAMPLE,
    ("gzip_static", "Http"): NO_SAMPLE,
    ("gzip_static", "HttpLocation"): NO_SAMPLE,
    ("gzip_static", "HttpServer"): NO_SAMPLE,
    ("gzip_window", "Http"): NO_SAMPLE,
    ("gzip_window", "HttpLocation"): NO_SAMPLE,
    ("gzip_window", "HttpServer"): NO_SAMPLE,
    ("http2_pool_size", "Http"): NO_SAMPLE,
    ("http2_pool_size", "HttpServer"): NO_SAMPLE,
    ("http2_recv_buffer_size", "Http"): NO_SAMPLE,
    ("if", "HttpLocation"): NO_SAMPLE,
    ("if", "HttpServer"): NO_SAMPLE,
    ("image_filter", "HttpLocation"): NO_SAMPLE,
    ("imap_auth", "Mail"): NO_SAMPLE,
    ("imap_auth", "MailServer"): NO_SAMPLE,
    ("limit_conn", "Http"): NO_SAMPLE,
    ("limit_conn", "HttpLocation"): NO_SAMPLE,
    ("limit_conn", "HttpServer"): NO_SAMPLE,
    ("limit_conn", "Stream"): NO_SAMPLE,
    ("limit_conn", "StreamServer"): NO_SAMPLE,
    ("limit_conn_log_level", "Http"): NO_SAMPLE,
    ("limit_conn_log_level", "HttpLocation"): NO_SAMPLE,
    ("limit_conn_log_level", "HttpServer"): NO_SAMPLE,
    ("limit_conn_log_level", "Stream"): NO_SAMPLE,
    ("limit_conn_log_level", "StreamServer"): NO_SAMPLE,
    ("limit_conn_status", "Http"): NO_SAMPLE,
    ("limit_conn_status", "HttpLocation"): NO_SAMPLE,
    ("limit_conn_status", "HttpServer"): NO_SAMPLE,
    ("limit_conn_zone", "Http"): NO_SAMPLE,
    ("limit_conn_zone", "Stream"): NO_SAMPLE,
    ("limit_req", "Http"): NO_SAMPLE,
    ("limit_req", "HttpLocation"): NO_SAMPLE,
    ("limit_req", "HttpServer"): NO_SAMPLE,
    ("limit_req_log_level", "Http"): NO_SAMPLE,
    ("limit_req_log_level", "HttpLocation"): NO_SAMPLE,
    ("limit_req_log_level", "HttpServer"): NO_SAMPLE,
    ("limit_req_status", "Http"): NO_SAMPLE,
    ("limit_req_status", "HttpLocation"): NO_SAMPLE,
    ("limit_req_status", "HttpServer"): NO_SAMPLE,
    ("limit_req_zone", "Http"): NO_SAMPLE,
    ("load_module", "Main"): NO_SAMPLE,
    ("log_format", "Stream"): NO_SAMPLE,
    ("map", "Http"): NO_SAMPLE,
    ("map", "Stream"): NO_SAMPLE,
    ("memcached_bind", "Http"): NO_SAMPLE,
    ("memcached_bind", "HttpLocation"): NO_SAMPLE,
    ("memcached_bind", "HttpServer"): NO_SAMPLE,
    ("memcached_next_upstream", "Http"): NO_SAMPLE,
    ("memcached_next_upstream", "HttpLocation"): NO_SAMPLE,
    ("memcached_next_upstream", "HttpServer"): NO_SAMPLE,
    ("memcached_pass", "HttpLocation"): NO_SAMPLE,
    ("memcached_pass", "HttpLocationIf"): NO_SAMPLE,
    ("modern_browser", "Http"): NO_SAMPLE,
    ("modern_browser", "HttpLocation"): NO_SAMPLE,
    ("modern_browser", "HttpServer"): NO_SAMPLE,
    ("pass", "StreamServer"): NO_SAMPLE,
    ("pid", "Main"): NO_SAMPLE,
    ("pop3_auth", "Mail"): NO_SAMPLE,
    ("pop3_auth", "MailServer"): NO_SAMPLE,
    ("protocol", "MailServer"): NO_SAMPLE,
    ("proxy_next_upstream", "Stream"): NO_SAMPLE,
    ("proxy_next_upstream", "StreamServer"): NO_SAMPLE,
    ("proxy_pass", "StreamServer"): NO_SAMPLE,
    ("proxy_ssl_name", "Stream"): NO_SAMPLE,
    ("proxy_ssl_name", "StreamServer"): NO_SAMPLE,
    ("proxy_temp_path", "Http"): NO_SAMPLE,
    ("quic_host_key", "Http"): NO_SAMPLE,
    ("quic_host_key", "HttpServer"): NO_SAMPLE,
    ("random", "HttpUpstream"): NO_SAMPLE,
    ("random", "StreamUpstream"): NO_SAMPLE,
    ("root", "Http"): NO_SAMPLE,
    ("scgi_bind", "Http"): NO_SAMPLE,
    ("scgi_bind", "HttpLocation"): NO_SAMPLE,
    ("scgi_bind", "HttpServer"): NO_SAMPLE,
    ("scgi_buffers", "Http"): NO_SAMPLE,
    ("scgi_buffers", "HttpLocation"): NO_SAMPLE,
    ("scgi_buffers", "HttpServer"): NO_SAMPLE,
    ("scgi_busy_buffers_size", "Http"): NO_SAMPLE,
    ("scgi_busy_buffers_size", "HttpLocation"): NO_SAMPLE,
    ("scgi_busy_buffers_size", "HttpServer"): NO_SAMPLE,
    ("scgi_cache", "Http"): NO_SAMPLE,
    ("scgi_cache", "HttpLocation"): NO_SAMPLE,
    ("scgi_cache", "HttpServer"): NO_SAMPLE,
    ("scgi_cache_methods", "Http"): NO_SAMPLE,
    ("scgi_cache_methods", "HttpLocation"): NO_SAMPLE,
    ("scgi_cache_methods", "HttpServer"): NO_SAMPLE,
    ("scgi_cache_path", "Http"): NO_SAMPLE,
    ("scgi_cache_use_stale", "Http"): NO_SAMPLE,
    ("scgi_cache_use_stale", "HttpLocation"): NO_SAMPLE,
    ("scgi_cache_use_stale", "HttpServer"): NO_SAMPLE,
    ("scgi_ignore_headers", "Http"): NO_SAMPLE,
    ("scgi_ignore_headers", "HttpLocation"): NO_SAMPLE,
    ("scgi_ignore_headers", "HttpServer"): NO_SAMPLE,
    ("scgi_max_temp_file_size", "Http"): NO_SAMPLE,
    ("scgi_max_temp_file_size", "HttpLocation"): NO_SAMPLE,
    ("scgi_max_temp_file_size", "HttpServer"): NO_SAMPLE,
    ("scgi_next_upstream", "Http"): NO_SAMPLE,
    ("scgi_next_upstream", "HttpLocation"): NO_SAMPLE,
    ("scgi_next_upstream", "HttpServer"): NO_SAMPLE,
    ("scgi_pass", "HttpLocation"): NO_SAMPLE,
    ("scgi_pass", "HttpLocationIf"): NO_SAMPLE,
    ("scgi_store_access", "Http"): NO_SAMPLE,
    ("scgi_store_access", "HttpLocation"): NO_SAMPLE,
    ("scgi_store_access", "HttpServer"): NO_SAMPLE,
    ("scgi_temp_file_write_size", "Http"): NO_SAMPLE,
    ("scgi_temp_file_write_size", "HttpLocation"): NO_SAMPLE,
    ("scgi_temp_file_write_size", "HttpServer"): NO_SAMPLE,
    ("scgi_temp_path", "Http"): NO_SAMPLE,
    ("server", "Http"): NO_SAMPLE,
    ("server", "Mail"): NO_SAMPLE,
    ("server", "Stream"): NO_SAMPLE,
    ("smtp_auth", "Mail"): NO_SAMPLE,
    ("smtp_auth", "MailServer"): NO_SAMPLE,
    ("split_clients", "Http"): NO_SAMPLE,
    ("split_clients", "Stream"): NO_SAMPLE,
    ("ssl_certificate", "Http"): NO_SAMPLE,
    ("ssl_certificate", "HttpServer"): NO_SAMPLE,
    ("ssl_certificate", "Stream"): NO_SAMPLE,
    ("ssl_certificate", "StreamServer"): NO_SAMPLE,
    ("ssl_certificate_cache", "Http"): NO_SAMPLE,
    ("ssl_certificate_cache", "HttpServer"): NO_SAMPLE,
    ("ssl_certificate_cache", "Stream"): NO_SAMPLE,
    ("ssl_certificate_cache", "StreamServer"): NO_SAMPLE,
    ("ssl_engine", "Main"): NO_SAMPLE,
    ("ssl_ocsp", "Http"): NO_SAMPLE,
    ("ssl_ocsp", "HttpServer"): NO_SAMPLE,
    ("ssl_ocsp", "Stream"): NO_SAMPLE,
    ("ssl_ocsp", "StreamServer"): NO_SAMPLE,
    ("ssl_ocsp_cache", "Http"): NO_SAMPLE,
    ("ssl_ocsp_cache", "HttpServer"): NO_SAMPLE,
    ("ssl_ocsp_cache", "Stream"): NO_SAMPLE,
    ("ssl_ocsp_cache", "StreamServer"): NO_SAMPLE,
    ("ssl_password_file", "Http"): NO_SAMPLE,
    ("ssl_password_file", "HttpServer"): NO_SAMPLE,
    ("ssl_password_file", "Mail"): NO_SAMPLE,
    ("ssl_password_file", "MailServer"): NO_SAMPLE,
    ("ssl_password_file", "Stream"): NO_SAMPLE,
    ("ssl_password_file", "StreamServer"): NO_SAMPLE,
    ("ssl_protocols", "Http"): NO_SAMPLE,
    ("ssl_protocols", "HttpServer"): NO_SAMPLE,
    ("ssl_protocols", "Mail"): NO_SAMPLE,
    ("ssl_protocols", "MailServer"): NO_SAMPLE,
    ("ssl_protocols", "Stream"): NO_SAMPLE,
    ("ssl_protocols", "StreamServer"): NO_SAMPLE,
    ("ssl_session_cache", "Http"): NO_SAMPLE,
    ("ssl_session_cache", "HttpServer"): NO_SAMPLE,
    ("ssl_session_cache", "Mail"): NO_SAMPLE,
    ("ssl_session_cache", "MailServer"): NO_SAMPLE,
    ("ssl_session_cache", "Stream"): NO_SAMPLE,
    ("ssl_session_cache", "StreamServer"): NO_SAMPLE,
    ("ssl_verify_client", "Http"): NO_SAMPLE,
    ("ssl_verify_client", "HttpServer"): NO_SAMPLE,
    ("ssl_verify_client", "Mail"): NO_SAMPLE,
    ("ssl_verify_client", "MailServer"): NO_SAMPLE,
    ("ssl_verify_client", "Stream"): NO_SAMPLE,
    ("ssl_verify_client", "StreamServer"): NO_SAMPLE,
    ("starttls", "Mail"): NO_SAMPLE,
    ("starttls", "MailServer"): NO_SAMPLE,
    ("sticky", "HttpUpstream"): NO_SAMPLE,
    ("thread_pool", "Main"): NO_SAMPLE,
    ("use", "Events"): NO_SAMPLE,
    ("userid", "Http"): NO_SAMPLE,
    ("userid", "HttpLocation"): NO_SAMPLE,
    ("userid", "HttpServer"): NO_SAMPLE,
    ("userid_flags", "Http"): NO_SAMPLE,
    ("userid_flags", "HttpLocation"): NO_SAMPLE,
    ("userid_flags", "HttpServer"): NO_SAMPLE,
    ("uwsgi_bind", "Http"): NO_SAMPLE,
    ("uwsgi_bind", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_bind", "HttpServer"): NO_SAMPLE,
    ("uwsgi_buffers", "Http"): NO_SAMPLE,
    ("uwsgi_buffers", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_buffers", "HttpServer"): NO_SAMPLE,
    ("uwsgi_busy_buffers_size", "Http"): NO_SAMPLE,
    ("uwsgi_busy_buffers_size", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_busy_buffers_size", "HttpServer"): NO_SAMPLE,
    ("uwsgi_cache", "Http"): NO_SAMPLE,
    ("uwsgi_cache", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_cache", "HttpServer"): NO_SAMPLE,
    ("uwsgi_cache_background_update", "Http"): NO_SAMPLE,
    ("uwsgi_cache_background_update", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_cache_background_update", "HttpServer"): NO_SAMPLE,
    ("uwsgi_cache_methods", "Http"): NO_SAMPLE,
    ("uwsgi_cache_methods", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_cache_methods", "HttpServer"): NO_SAMPLE,
    ("uwsgi_cache_path", "Http"): NO_SAMPLE,
    ("uwsgi_cache_use_stale", "Http"): NO_SAMPLE,
    ("uwsgi_cache_use_stale", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_cache_use_stale", "HttpServer"): NO_SAMPLE,
    ("uwsgi_ignore_headers", "Http"): NO_SAMPLE,
    ("uwsgi_ignore_headers", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_ignore_headers", "HttpServer"): NO_SAMPLE,
    ("uwsgi_max_temp_file_size", "Http"): NO_SAMPLE,
    ("uwsgi_max_temp_file_size", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_max_temp_file_size", "HttpServer"): NO_SAMPLE,
    ("uwsgi_next_upstream", "Http"): NO_SAMPLE,
    ("uwsgi_next_upstream", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_next_upstream", "HttpServer"): NO_SAMPLE,
    ("uwsgi_pass", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_pass", "HttpLocationIf"): NO_SAMPLE,
    ("uwsgi_ssl_certificate_cache", "Http"): NO_SAMPLE,
    ("uwsgi_ssl_certificate_cache", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_ssl_certificate_cache", "HttpServer"): NO_SAMPLE,
    ("uwsgi_ssl_password_file", "Http"): NO_SAMPLE,
    ("uwsgi_ssl_password_file", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_ssl_password_file", "HttpServer"): NO_SAMPLE,
    ("uwsgi_ssl_protocols", "Http"): NO_SAMPLE,
    ("uwsgi_ssl_protocols", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_ssl_protocols", "HttpServer"): NO_SAMPLE,
    ("uwsgi_store_access", "Http"): NO_SAMPLE,
    ("uwsgi_store_access", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_store_access", "HttpServer"): NO_SAMPLE,
    ("uwsgi_temp_file_write_size", "Http"): NO_SAMPLE,
    ("uwsgi_temp_file_write_size", "HttpLocation"): NO_SAMPLE,
    ("uwsgi_temp_file_write_size", "HttpServer"): NO_SAMPLE,
    ("uwsgi_temp_path", "Http"): NO_SAMPLE,
    ("xml_entities", "Http"): NO_SAMPLE,
    ("xml_entities", "HttpLocation"): NO_SAMPLE,
    ("xml_entities", "HttpServer"): NO_SAMPLE,
    ("xslt_stylesheet", "HttpLocation"): NO_SAMPLE,
    ("zone", "HttpUpstream"): NO_SAMPLE,
    ("zone", "StreamUpstream"): NO_SAMPLE,
}

# Arguments for a directive in one context: (arguments, block body).
CONTEXT_SAMPLES = {
}

# Lines a directive needs first: directive -> {(context or "*", the text they follow): lines}.
PREREQS = {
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

# A line of a skeleton that the directive under test replaces: a stream server
# has one handler, a mail server one protocol.
REPLACES = {
    "return": "return x; ", "proxy_pass": "return x; ", "pass": "return x; ",
    "protocol": "protocol imap; ", "events": "events { } ",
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
    out = []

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


def accepted(name, entries):
    """(description, configuration, "accepted") in each context the table allows,
    and (context, reason) of those left out."""
    out, left = [], []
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
            out.append((f"{name} in {context}", wrap(context, text, name, module), "accepted"))
    return out, left


def main():
    entries = table()
    accepted_cases, left = [], []
    for name in sorted(entries):
        c, l = accepted(name, entries[name])
        accepted_cases += c
        left += [(name, ctx, why) for ctx, why in l]

    names = sorted(n for n, es in entries.items() if any(e[0] in MODULES for e in es))
    names += sorted(n for n in set(SAMPLES) | OTHER_FLAGS if n in entries and n not in names)
    refused_cases = []
    for name in names:
        if name in LEFT_OUT:
            continue
        refused_cases += cases(name, entries[name])
    all_cases = accepted_cases + refused_cases
    body = "".join(f"\t{perl_string(n)},\n\t\t{perl_string(c)},\n\t\t'{v}',\n" for n, c, v in all_cases)
    OUT.write_text(HEAD % len(all_cases) + body + TAIL % ())
    reasons = {}
    for _, _, why in left:
        reasons[why] = reasons.get(why, 0) + 1
    print(f"{OUT.relative_to(REPO)}: {len(accepted_cases)} accepted cases,"
          f" {len(refused_cases)} refused cases; {len(left)} (directive, context) left out:",
          file=sys.stderr)
    for why, n in sorted(reasons.items(), key=lambda x: -x[1]):
        print(f"  {n:4} {why}", file=sys.stderr)
    if "-v" in sys.argv:
        for name, ctx, why in left:
            print(f"  {name} in {ctx}: {why}", file=sys.stderr)


if __name__ == "__main__":
    main()
