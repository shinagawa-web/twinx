use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::Directive;
use crate::nginx_directives::{Args, Context, NGINX_DIRECTIVES};
use crate::lua_directives::LUA_DIRECTIVES;
use crate::log::{AccessLog, Cache, Format, Target};
use crate::resolver::Resolver;
use crate::upstream::{Addr, Balance, Keepalive, Peer, Upstream};
use crate::vars::{Escape, Part, Template};

const MAIN: u16 = 1;
const EVENTS: u16 = 2;
const HTTP: u16 = 4;
const SRV: u16 = 8;
const LOC: u16 = 16;
const UPS: u16 = 32;
const LIF: u16 = 64;
const SIF: u16 = 128;
const LMT: u16 = 256;
const HSL: u16 = HTTP | SRV | LOC;
const MAIL: u16 = 512;
const MSRV: u16 = 1024;
const MSM: u16 = MAIL | MSRV;
const STREAM: u16 = 2048;
const SSRV: u16 = 4096;
const SSM: u16 = STREAM | SSRV;
const SUPS: u16 = 8192;

pub const LEVELS: &[&str] = &["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"];

const DIRECTIVES: &[(&str, u16, usize, usize, bool)] = &[
    ("daemon", MAIN, 1, 1, false),
    ("pid", MAIN, 1, 1, false),
    ("user", MAIN, 1, 2, false),
    ("ssl_object_cache_inheritable", MAIN, 1, 1, false),
    ("worker_rlimit_nofile", MAIN, 1, 1, false),
    ("worker_rlimit_core", MAIN, 1, 1, false),
    ("worker_priority", MAIN, 1, 1, false),
    ("master_process", MAIN, 1, 1, false),
    ("lock_file", MAIN, 1, 1, false),
    ("debug_points", MAIN, 1, 1, false),
    ("pcre_jit", MAIN, 1, 1, false),
    ("worker_processes", MAIN, 1, 1, false),
    ("working_directory", MAIN, 1, 1, false),
    ("env", MAIN, 1, 1, false),
    ("worker_shutdown_timeout", MAIN, 1, 1, false),
    ("error_log", MAIN | HSL, 1, usize::MAX, false),
    ("log_not_found", HSL, 1, 1, false),
    ("index", HSL, 1, usize::MAX, false),
    ("events", MAIN, 0, 0, true),
    ("worker_connections", EVENTS, 1, 1, false),
    ("multi_accept", EVENTS, 1, 1, false),
    ("accept_mutex", EVENTS, 1, 1, false),
    ("accept_mutex_delay", EVENTS, 1, 1, false),
    ("epoll_events", EVENTS, 1, 1, false),
    ("worker_aio_requests", EVENTS, 1, 1, false),
    ("debug_connection", EVENTS, 1, 1, false),
    ("thread_pool", MAIN, 2, 3, false),
    ("timer_resolution", MAIN, 1, 1, false),
    ("use", EVENTS, 1, 1, false),
    ("worker_cpu_affinity", MAIN, 1, usize::MAX, false),
    ("load_module", MAIN, 1, 1, false),
    ("quic_bpf", MAIN, 1, 1, false),
    ("http", MAIN, 0, 0, true),
    ("mail", MAIN, 0, 0, true),
    ("stream", MAIN, 0, 0, true),
    ("server", STREAM, 0, 0, true),
    ("listen", SSRV, 1, usize::MAX, false),
    ("proxy_pass", SSRV, 1, 1, false),
    ("proxy_protocol", SSM, 1, 1, false),
    ("proxy_timeout", SSM, 1, 1, false),
    ("proxy_requests", SSM, 1, 1, false),
    ("proxy_responses", SSM, 1, 1, false),
    ("proxy_connect_timeout", SSM, 1, 1, false),
    ("return", SSRV, 1, 1, false),
    ("pass", SSRV, 1, 1, false),
    ("set", SSRV, 2, 2, false),
    ("proxy_bind", SSM, 1, 2, false),
    ("proxy_half_close", SSM, 1, 1, false),
    ("proxy_next_upstream", SSM, 1, 1, false),
    ("proxy_ssl", SSM, 1, 1, false),
    ("proxy_ssl_session_reuse", SSM, 1, 1, false),
    ("proxy_ssl_certificate", SSM, 1, 1, false),
    ("proxy_ssl_certificate_key", SSM, 1, 1, false),
    ("proxy_ssl_password_file", SSM, 1, 1, false),
    ("proxy_ssl_certificate_cache", SSM, 1, 3, false),
    ("proxy_ssl_conf_command", SSM, 2, 2, false),
    ("proxy_ssl_server_name", SSM, 1, 1, false),
    ("proxy_ssl_name", SSM, 1, 1, false),
    ("proxy_ssl_verify", SSM, 1, 1, false),
    ("proxy_ssl_ciphers", SSM, 1, 1, false),
    ("proxy_ssl_protocols", SSM, 1, usize::MAX, false),
    ("proxy_socket_keepalive", SSM, 1, 1, false),
    ("resolver", SSM | SUPS, 1, usize::MAX, false),
    ("resolver_timeout", SSM | SUPS, 1, 1, false),
    ("proxy_ssl_trusted_certificate", SSM, 1, 1, false),
    ("proxy_ssl_crl", SSM, 1, 1, false),
    ("proxy_ssl_verify_depth", SSM, 1, 1, false),
    ("ssl_session_cache", SSM, 1, 2, false),
    ("proxy_next_upstream_tries", SSM, 1, 1, false),
    ("proxy_next_upstream_timeout", SSM, 1, 1, false),
    ("server_name", SSRV, 1, usize::MAX, false),
    ("server_names_hash_bucket_size", STREAM, 1, 1, false),
    ("server_names_hash_max_size", STREAM, 1, 1, false),
    ("variables_hash_bucket_size", STREAM, 1, 1, false),
    ("variables_hash_max_size", STREAM, 1, 1, false),
    ("map_hash_bucket_size", STREAM, 1, 1, false),
    ("map_hash_max_size", STREAM, 1, 1, false),
    ("ssl_preread", SSM, 1, 1, false),
    ("ssl_reject_handshake", SSM, 1, 1, false),
    ("ssl_stapling", SSM, 1, 1, false),
    ("ssl_stapling_file", SSM, 1, 1, false),
    ("ssl_stapling_responder", SSM, 1, 1, false),
    ("ssl_stapling_verify", SSM, 1, 1, false),
    ("preread_buffer_size", SSM, 1, 1, false),
    ("proxy_buffer_size", SSM, 1, 1, false),
    ("proxy_downstream_buffer", SSM, 1, 1, false),
    ("proxy_upstream_buffer", SSM, 1, 1, false),
    ("proxy_protocol_timeout", SSM, 1, 1, false),
    ("ssl_handshake_timeout", SSM, 1, 1, false),
    ("tcp_nodelay", SSM, 1, 1, false),
    ("preread_timeout", SSM, 1, 1, false),
    ("ssl_certificate", SSM, 1, 1, false),
    ("ssl_certificate_key", SSM, 1, 1, false),
    ("ssl_password_file", SSM, 1, 1, false),
    ("ssl_certificate_cache", SSM, 1, 3, false),
    ("ssl_protocols", SSM, 1, usize::MAX, false),
    ("ssl_ciphers", SSM, 1, 1, false),
    ("ssl_prefer_server_ciphers", SSM, 1, 1, false),
    ("ssl_conf_command", SSM, 2, 2, false),
    ("ssl_verify_client", SSM, 1, 1, false),
    ("ssl_verify_depth", SSM, 1, 1, false),
    ("ssl_client_certificate", SSM, 1, 1, false),
    ("ssl_trusted_certificate", SSM, 1, 1, false),
    ("ssl_crl", SSM, 1, 1, false),
    ("ssl_ocsp", SSM, 1, 1, false),
    ("ssl_ocsp_responder", SSM, 1, 1, false),
    ("ssl_ocsp_cache", SSM, 1, 1, false),
    ("ssl_alpn", SSM, 1, usize::MAX, false),
    ("ssl_session_tickets", SSM, 1, 1, false),
    ("ssl_certificate_compression", SSM, 1, 1, false),
    ("ssl_dhparam", SSM, 1, 1, false),
    ("ssl_ecdh_curve", SSM, 1, 1, false),
    ("ssl_session_ticket_key", SSM, 1, 1, false),
    ("ssl_session_timeout", SSM, 1, 1, false),
    ("set_real_ip_from", SSM, 1, 1, false),
    ("allow", SSM, 1, 1, false),
    ("deny", SSM, 1, 1, false),
    ("map", STREAM, 2, 2, true),
    ("split_clients", STREAM, 2, 2, true),
    ("geo", STREAM, 1, 2, true),
    ("geoip_country", STREAM, 1, 2, false),
    ("geoip_city", STREAM, 1, 2, false),
    ("geoip_org", STREAM, 1, 2, false),
    ("limit_conn_zone", STREAM, 2, 2, false),
    ("limit_conn", SSM, 2, 2, false),
    ("limit_conn_dry_run", SSM, 1, 1, false),
    ("limit_conn_log_level", SSM, 1, 1, false),
    ("log_format", STREAM, 2, usize::MAX, false),
    ("access_log", SSM, 1, usize::MAX, false),
    ("proxy_download_rate", SSM, 1, 1, false),
    ("proxy_upload_rate", SSM, 1, 1, false),
    ("error_log", SSM, 1, usize::MAX, false),
    ("upstream", STREAM, 1, 1, true),
    ("server", SUPS, 1, usize::MAX, false),
    ("server", MAIL, 0, 0, true),
    ("listen", MSRV, 1, usize::MAX, false),
    ("protocol", MSRV, 1, 1, false),
    ("server_name", MSM, 1, 1, false),
    ("timeout", MSM, 1, 1, false),
    ("proxy_timeout", MSM, 1, 1, false),
    ("proxy_pass_error_message", MSM, 1, 1, false),
    ("error_log", MSM, 1, usize::MAX, false),
    ("auth_http", MSM, 1, 1, false),
    ("imap_capabilities", MSM, 1, usize::MAX, false),
    ("pop3_capabilities", MSM, 1, usize::MAX, false),
    ("smtp_capabilities", MSM, 1, usize::MAX, false),
    ("imap_auth", MSM, 1, usize::MAX, false),
    ("pop3_auth", MSM, 1, usize::MAX, false),
    ("smtp_auth", MSM, 1, usize::MAX, false),
    ("starttls", MSM, 1, 1, false),
    ("ssl_certificate", MSM, 1, 1, false),
    ("ssl_certificate_key", MSM, 1, 1, false),
    ("ssl_verify_client", MSM, 1, 1, false),
    ("ssl_client_certificate", MSM, 1, 1, false),
    ("ssl_trusted_certificate", MSM, 1, 1, false),
    ("auth_http_pass_client_cert", MSM, 1, 1, false),
    ("max_errors", MSM, 1, 1, false),
    ("proxy_protocol", MSM, 1, 1, false),
    ("proxy_smtp_auth", MSM, 1, 1, false),
    ("xclient", MSM, 1, 1, false),
    ("auth_http_header", MSM, 2, 2, false),
    ("set_real_ip_from", MSM, 1, 1, false),
    ("resolver", MSM, 1, usize::MAX, false),
    ("resolver_timeout", MSM, 1, 1, false),
    ("smtp_client_buffer", MSM, 1, 1, false),
    ("imap_client_buffer", MSM, 1, 1, false),
    ("proxy_buffer", MSM, 1, 1, false),
    ("auth_http_timeout", MSM, 1, 1, false),
    ("smtp_greeting_delay", MSM, 1, 1, false),
    ("ssl_password_file", MSM, 1, 1, false),
    ("ssl_protocols", MSM, 1, usize::MAX, false),
    ("ssl_ciphers", MSM, 1, 1, false),
    ("ssl_prefer_server_ciphers", MSM, 1, 1, false),
    ("ssl_session_tickets", MSM, 1, 1, false),
    ("ssl_session_cache", MSM, 1, 2, false),
    ("ssl_session_timeout", MSM, 1, 1, false),
    ("ssl_conf_command", MSM, 2, 2, false),
    ("ssl_certificate_compression", MSM, 1, 1, false),
    ("ssl_crl", MSM, 1, 1, false),
    ("ssl_dhparam", MSM, 1, 1, false),
    ("ssl_ecdh_curve", MSM, 1, 1, false),
    ("ssl_session_ticket_key", MSM, 1, 1, false),
    ("ssl_verify_depth", MSM, 1, 1, false),
    ("proxy", MSM, 1, 1, false),
    ("server", HTTP, 0, 0, true),
    ("upstream", HTTP, 1, 1, true),
    ("server", UPS, 1, usize::MAX, false),
    ("keepalive", UPS, 1, 2, false),
    ("ip_hash", UPS, 0, 0, false),
    ("hash", UPS | SUPS, 1, 2, false),
    ("sticky", UPS, 2, usize::MAX, false),
    ("least_conn", UPS | SUPS, 0, 0, false),
    ("random", UPS | SUPS, 0, 2, false),
    ("zone", UPS | SUPS, 1, 2, false),
    ("keepalive_requests", UPS, 1, 1, false),
    ("keepalive_time", UPS, 1, 1, false),
    ("keepalive_timeout", UPS, 1, 1, false),
    ("listen", SRV, 1, usize::MAX, false),
    ("server_name", SRV, 1, usize::MAX, false),
    ("server_names_hash_bucket_size", HTTP, 1, 1, false),
    ("server_names_hash_max_size", HTTP, 1, 1, false),
    ("types_hash_max_size", HSL, 1, 1, false),
    ("types_hash_bucket_size", HSL, 1, 1, false),
    ("map_hash_max_size", HTTP, 1, 1, false),
    ("proxy_send_lowat", HSL, 1, 1, false),
    ("proxy_ssl_ciphers", HSL, 1, 1, false),
    ("rewrite_log", HSL | SIF | LIF, 1, 1, false),
    ("proxy_headers_hash_bucket_size", HSL, 1, 1, false),
    ("proxy_headers_hash_max_size", HSL, 1, 1, false),
    ("variables_hash_bucket_size", HTTP, 1, 1, false),
    ("variables_hash_max_size", HTTP, 1, 1, false),
    ("map_hash_bucket_size", HTTP, 1, 1, false),
    ("location", SRV | LOC, 1, 2, true),
    ("try_files", SRV | LOC, 2, usize::MAX, false),
    ("return", SRV | LOC | SIF | LIF, 1, 2, false),
    ("break", SRV | LOC | SIF | LIF, 0, 0, false),
    ("set", SRV | LOC | SIF | LIF, 2, 2, false),
    ("if", SRV | LOC, 1, usize::MAX, true),
    ("root", HSL | LIF, 1, 1, false),
    ("log_format", HTTP, 2, usize::MAX, false),
    ("access_log", HSL | LIF | LMT, 1, usize::MAX, false),
    ("open_log_file_cache", HSL, 1, 4, false),
    ("client_body_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("proxy_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("proxy_store", HSL, 1, 1, false),
    ("proxy_store_access", HSL, 1, 3, false),
    ("fastcgi_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("client_header_buffer_size", HTTP | SRV, 1, 1, false),
    ("large_client_header_buffers", HTTP | SRV, 2, 2, false),
    ("connection_pool_size", HTTP | SRV, 1, 1, false),
    ("max_headers", HTTP | SRV, 1, 1, false),
    ("ignore_invalid_headers", HTTP | SRV, 1, 1, false),
    ("underscores_in_headers", HTTP | SRV, 1, 1, false),
    ("merge_slashes", HTTP | SRV, 1, 1, false),
    ("client_body_buffer_size", HSL, 1, 1, false),
    ("client_body_in_file_only", HSL, 1, 1, false),
    ("client_body_in_single_buffer", HSL, 1, 1, false),
    ("client_max_body_size", HSL, 1, 1, false),
    ("add_header", HSL | LIF, 2, 3, false),
    ("add_trailer", HSL | LIF, 2, 3, false),
    ("add_header_inherit", HSL | LIF, 1, 1, false),
    ("add_trailer_inherit", HSL | LIF, 1, 1, false),
    ("chunked_transfer_encoding", HSL, 1, 1, false),
    ("keepalive_requests", HSL, 1, 1, false),
    ("keepalive_timeout", HSL, 1, 2, false),
    ("lingering_close", HSL, 1, 1, false),
    ("lingering_time", HSL, 1, 1, false),
    ("lingering_timeout", HSL, 1, 1, false),
    ("keepalive_min_timeout", HSL, 1, 1, false),
    ("msie_padding", HSL, 1, 1, false),
    ("recursive_error_pages", HSL, 1, 1, false),
    ("keepalive_time", HSL, 1, 1, false),
    ("keepalive_disable", HSL, 1, usize::MAX, false),
    ("error_page", HSL | LIF, 2, usize::MAX, false),
    ("proxy_pass", LOC | LIF | LMT, 1, 1, false),
    ("limit_except", LOC, 1, usize::MAX, true),
    ("internal", LOC, 0, 0, false),
    ("ssl_certificate", HTTP | SRV, 1, 1, false),
    ("ssl_certificate_key", HTTP | SRV, 1, 1, false),
    ("ssl_certificate_compression", HTTP | SRV, 1, 1, false),
    ("ssl_ciphers", HTTP | SRV, 1, 1, false),
    ("ssl_protocols", HTTP | SRV, 1, usize::MAX, false),
    ("ssl_ecdh_curve", HTTP | SRV, 1, 1, false),
    ("ssl_prefer_server_ciphers", HTTP | SRV, 1, 1, false),
    ("ssl_reject_handshake", HTTP | SRV, 1, 1, false),
    ("http2", HTTP | SRV, 1, 1, false),
    ("ssl_conf_command", HTTP | SRV, 2, 2, false),
    ("ssl_session_cache", HTTP | SRV, 1, 2, false),
    ("ssl_session_tickets", HTTP | SRV, 1, 1, false),
    ("ssl_session_ticket_key", HTTP | SRV, 1, 1, false),
    ("ssl_certificate_cache", HTTP | SRV, 1, 3, false),
    ("ssl_session_timeout", HTTP | SRV, 1, 1, false),
    ("proxy_ssl_session_reuse", HSL, 1, 1, false),
    ("ssl_password_file", HTTP | SRV, 1, 1, false),
    ("ssl_verify_client", HTTP | SRV, 1, 1, false),
    ("ssl_trusted_certificate", HTTP | SRV, 1, 1, false),
    ("ssl_buffer_size", HTTP | SRV, 1, 1, false),
    ("ssl_dhparam", HTTP | SRV, 1, 1, false),
    ("ssl_early_data", HTTP | SRV, 1, 1, false),
    ("ssl_client_certificate", HTTP | SRV, 1, 1, false),
    ("ssl_crl", HTTP | SRV, 1, 1, false),
    ("ssl_ocsp", HTTP | SRV, 1, 1, false),
    ("ssl_stapling", HTTP | SRV, 1, 1, false),
    ("ssl_stapling_file", HTTP | SRV, 1, 1, false),
    ("ssl_stapling_responder", HTTP | SRV, 1, 1, false),
    ("ssl_stapling_verify", HTTP | SRV, 1, 1, false),
    ("ssl_ocsp_responder", HTTP | SRV, 1, 1, false),
    ("ssl_ocsp_cache", HTTP | SRV, 1, 1, false),
    ("ssl_verify_depth", HTTP | SRV, 1, 1, false),
    ("proxy_ssl_certificate", HSL, 1, 1, false),
    ("proxy_ssl_certificate_key", HSL, 1, 1, false),
    ("proxy_ssl_password_file", HSL, 1, 1, false),
    ("proxy_ssl_certificate_cache", HSL, 1, 3, false),
    ("proxy_ssl_verify", HSL, 1, 1, false),
    ("proxy_ssl_trusted_certificate", HSL, 1, 1, false),
    ("proxy_ssl_crl", HSL, 1, 1, false),
    ("proxy_ssl_verify_depth", HSL, 1, 1, false),
    ("proxy_ssl_name", HSL, 1, 1, false),
    ("proxy_ssl_server_name", HSL, 1, 1, false),
    ("proxy_ssl_protocols", HSL, 1, usize::MAX, false),
    ("proxy_pass_trailers", HSL, 1, 1, false),
    ("proxy_method", HSL, 1, 1, false),
    ("early_hints", HSL, 1, usize::MAX, false),
    ("proxy_set_body", HSL, 1, 1, false),
    ("expires", HSL | LIF, 1, 2, false),
    ("post_action", HSL | LIF, 1, 1, false),
    ("alias", LOC, 1, 1, false),
    ("absolute_redirect", HSL, 1, 1, false),
    ("server_tokens", HSL, 1, 1, false),
    ("server_name_in_redirect", HSL, 1, 1, false),
    ("port_in_redirect", HSL, 1, 1, false),
    ("rewrite", SRV | LOC | SIF | LIF, 2, 3, false),
    ("default_type", HSL, 1, 1, false),
    ("types", HSL, 0, 0, true),
    ("proxy_set_header", HSL, 2, 2, false),
    ("proxy_hide_header", HSL, 1, 1, false),
    ("proxy_pass_header", HSL, 1, 1, false),
    ("proxy_next_upstream", HSL, 1, usize::MAX, false),
    ("proxy_next_upstream_tries", HSL, 1, 1, false),
    ("proxy_next_upstream_timeout", HSL, 1, 1, false),
    ("proxy_intercept_errors", HSL, 1, 1, false),
    ("proxy_pass_request_headers", HSL, 1, 1, false),
    ("proxy_pass_request_body", HSL, 1, 1, false),
    ("fastcgi_pass", LOC | LIF, 1, 1, false),
    ("geoip_country", HTTP, 1, 2, false),
    ("geoip_city", HTTP, 1, 2, false),
    ("geoip_org", HTTP, 1, 2, false),
    ("geoip_proxy", HTTP, 1, 1, false),
    ("geoip_proxy_recursive", HTTP, 1, 1, false),
    ("memcached_pass", LOC | LIF, 1, 1, false),
    ("disable_symlinks", HSL, 1, 2, false),
    ("memcached_gzip_flag", HSL, 1, 1, false),
    ("memcached_next_upstream", HSL, 1, usize::MAX, false),
    ("memcached_bind", HSL, 1, 2, false),
    ("memcached_socket_keepalive", HSL, 1, 1, false),
    ("memcached_buffer_size", HSL, 1, 1, false),
    ("memcached_connect_timeout", HSL, 1, 1, false),
    ("memcached_send_timeout", HSL, 1, 1, false),
    ("memcached_read_timeout", HSL, 1, 1, false),
    ("memcached_next_upstream_tries", HSL, 1, 1, false),
    ("memcached_next_upstream_timeout", HSL, 1, 1, false),
    ("fastcgi_pass_request_body", HSL, 1, 1, false),
    ("fastcgi_pass_request_headers", HSL, 1, 1, false),
    ("fastcgi_ignore_client_abort", HSL, 1, 1, false),
    ("fastcgi_hide_header", HSL, 1, 1, false),
    ("fastcgi_pass_header", HSL, 1, 1, false),
    ("fastcgi_ignore_headers", HSL, 1, usize::MAX, false),
    ("fastcgi_store", HSL, 1, 1, false),
    ("fastcgi_store_access", HSL, 1, 3, false),
    ("fastcgi_keep_conn", HSL, 1, 1, false),
    ("fastcgi_request_buffering", HSL, 1, 1, false),
    ("fastcgi_intercept_errors", HSL, 1, 1, false),
    ("fastcgi_next_upstream", HSL, 1, usize::MAX, false),
    ("fastcgi_param", HSL, 2, 3, false),
    ("fastcgi_catch_stderr", HSL, 1, 1, false),
    ("fastcgi_split_path_info", HSL, 1, 1, false),
    ("fastcgi_index", HSL, 1, 1, false),
    ("fastcgi_read_timeout", HSL, 1, 1, false),
    ("fastcgi_buffer_size", HSL, 1, 1, false),
    ("fastcgi_buffers", HSL, 2, 2, false),
    ("fastcgi_busy_buffers_size", HSL, 1, 1, false),
    ("fastcgi_temp_file_write_size", HSL, 1, 1, false),
    ("fastcgi_max_temp_file_size", HSL, 1, 1, false),
    ("fastcgi_limit_rate", HSL, 1, 1, false),
    ("scgi_buffer_size", HSL, 1, 1, false),
    ("scgi_buffers", HSL, 2, 2, false),
    ("scgi_busy_buffers_size", HSL, 1, 1, false),
    ("scgi_temp_file_write_size", HSL, 1, 1, false),
    ("scgi_max_temp_file_size", HSL, 1, 1, false),
    ("scgi_limit_rate", HSL, 1, 1, false),
    ("uwsgi_buffer_size", HSL, 1, 1, false),
    ("uwsgi_buffers", HSL, 2, 2, false),
    ("uwsgi_busy_buffers_size", HSL, 1, 1, false),
    ("uwsgi_temp_file_write_size", HSL, 1, 1, false),
    ("uwsgi_max_temp_file_size", HSL, 1, 1, false),
    ("uwsgi_limit_rate", HSL, 1, 1, false),
    ("uwsgi_buffering", HSL, 1, 1, false),
    ("uwsgi_request_buffering", HSL, 1, 1, false),
    ("uwsgi_cache_path", HTTP, 2, usize::MAX, false),
    ("uwsgi_cache", HSL, 1, 1, false),
    ("uwsgi_cache_key", HSL, 1, 1, false),
    ("uwsgi_cache_valid", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_bypass", HSL, 1, usize::MAX, false),
    ("uwsgi_no_cache", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_methods", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_min_uses", HSL, 1, 1, false),
    ("uwsgi_cache_revalidate", HSL, 1, 1, false),
    ("uwsgi_cache_use_stale", HSL, 1, usize::MAX, false),
    ("uwsgi_cache_background_update", HSL, 1, 1, false),
    ("uwsgi_cache_lock", HSL, 1, 1, false),
    ("uwsgi_cache_lock_timeout", HSL, 1, 1, false),
    ("uwsgi_cache_lock_age", HSL, 1, 1, false),
    ("uwsgi_cache_max_range_offset", HSL, 1, 1, false),
    ("fastcgi_cache_path", HTTP, 2, usize::MAX, false),
    ("fastcgi_cache", HSL, 1, 1, false),
    ("fastcgi_cache_key", HSL, 1, 1, false),
    ("fastcgi_cache_valid", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_bypass", HSL, 1, usize::MAX, false),
    ("fastcgi_no_cache", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_methods", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_min_uses", HSL, 1, 1, false),
    ("fastcgi_cache_revalidate", HSL, 1, 1, false),
    ("fastcgi_cache_use_stale", HSL, 1, usize::MAX, false),
    ("fastcgi_cache_background_update", HSL, 1, 1, false),
    ("fastcgi_cache_lock", HSL, 1, 1, false),
    ("fastcgi_cache_lock_timeout", HSL, 1, 1, false),
    ("fastcgi_cache_lock_age", HSL, 1, 1, false),
    ("fastcgi_cache_max_range_offset", HSL, 1, 1, false),
    ("fastcgi_bind", HSL, 1, 2, false),
    ("fastcgi_next_upstream_tries", HSL, 1, 1, false),
    ("fastcgi_next_upstream_timeout", HSL, 1, 1, false),
    ("fastcgi_send_timeout", HSL, 1, 1, false),
    ("fastcgi_connect_timeout", HSL, 1, 1, false),
    ("fastcgi_send_lowat", HSL, 1, 1, false),
    ("fastcgi_socket_keepalive", HSL, 1, 1, false),
    ("proxy_connect_timeout", HSL, 1, 1, false),
    ("proxy_read_timeout", HSL, 1, 1, false),
    ("proxy_send_timeout", HSL, 1, 1, false),
    ("send_timeout", HSL, 1, 1, false),
    ("proxy_buffer_size", HSL, 1, 1, false),
    ("proxy_buffering", HSL, 1, 1, false),
    ("proxy_ignore_client_abort", HSL, 1, 1, false),
    ("proxy_socket_keepalive", HSL, 1, 1, false),
    ("proxy_cache_path", HTTP, 2, usize::MAX, false),
    ("proxy_cache", HSL, 1, 1, false),
    ("proxy_cache_valid", HSL, 1, usize::MAX, false),
    ("proxy_cache_lock", HSL, 1, 1, false),
    ("proxy_cache_lock_timeout", HSL, 1, 1, false),
    ("proxy_cache_lock_age", HSL, 1, 1, false),
    ("proxy_cache_min_uses", HSL, 1, 1, false),
    ("proxy_cache_max_range_offset", HSL, 1, 1, false),
    ("proxy_cache_use_stale", HSL, 1, usize::MAX, false),
    ("proxy_no_cache", HSL, 1, usize::MAX, false),
    ("proxy_cache_bypass", HSL, 1, usize::MAX, false),
    ("proxy_cache_key", HSL, 1, 1, false),
    ("proxy_cache_background_update", HSL, 1, 1, false),
    ("proxy_cache_convert_head", HSL, 1, 1, false),
    ("proxy_cache_methods", HSL, 1, usize::MAX, false),
    ("proxy_cache_revalidate", HSL, 1, 1, false),
    ("proxy_force_ranges", HSL, 1, 1, false),
    ("max_ranges", HSL, 1, 1, false),
    ("proxy_ignore_headers", HSL, 1, usize::MAX, false),
    ("proxy_request_buffering", HSL, 1, 1, false),
    ("proxy_http_version", HSL, 1, 1, false),
    ("proxy_bind", HSL, 1, 2, false),
    ("proxy_buffers", HSL, 2, 2, false),
    ("proxy_busy_buffers_size", HSL, 1, 1, false),
    ("proxy_max_temp_file_size", HSL, 1, 1, false),
    ("proxy_temp_file_write_size", HSL, 1, 1, false),
    ("proxy_cookie_domain", HSL, 1, 2, false),
    ("proxy_cookie_path", HSL, 1, 2, false),
    ("proxy_redirect", HSL, 1, 2, false),
    ("proxy_cookie_flags", HSL, 1, 4, false),
    ("resolver", HSL | UPS, 1, usize::MAX, false),
    ("resolver_timeout", HSL | UPS, 1, 1, false),
    ("gzip", HSL | LIF, 1, 1, false),
    ("gzip_static", HSL, 1, 1, false),
    ("gunzip", HSL, 1, 1, false),
    ("gzip_vary", HSL, 1, 1, false),
    ("sendfile", HSL | LIF, 1, 1, false),
    ("sendfile_max_chunk", HSL, 1, 1, false),
    ("tcp_nopush", HSL, 1, 1, false),
    ("postpone_output", HSL, 1, 1, false),
    ("tcp_nodelay", HSL, 1, 1, false),
    ("gzip_http_version", HSL, 1, 1, false),
    ("gzip_types", HSL, 1, usize::MAX, false),
    ("gzip_min_length", HSL, 1, 1, false),
    ("gzip_comp_level", HSL, 1, 1, false),
    ("gzip_buffers", HSL, 2, 2, false),
    ("gzip_no_buffer", HSL, 1, 1, false),
    ("gzip_window", HSL, 1, 1, false),
    ("gzip_hash", HSL, 1, 1, false),
    ("postpone_gzipping", HSL, 1, 1, false),
    ("gunzip_buffers", HSL, 2, 2, false),
    ("gzip_proxied", HSL, 1, usize::MAX, false),
    ("gzip_disable", HSL, 1, usize::MAX, false),
    ("etag", HSL, 1, 1, false),
    ("log_subrequest", HSL, 1, 1, false),
    ("reset_timedout_connection", HSL, 1, 1, false),
    ("uninitialized_variable_warn", HSL | SIF | LIF, 1, 1, false),
    ("http2_max_field_size", HTTP | SRV, 1, 1, false),
    ("http2_max_header_size", HTTP | SRV, 1, 1, false),
    ("http2_max_requests", HTTP | SRV, 1, 1, false),
    ("http2_idle_timeout", HTTP | SRV, 1, 1, false),
    ("http2_recv_timeout", HTTP | SRV, 1, 1, false),
    ("http2_max_concurrent_pushes", HTTP | SRV, 1, 1, false),
    ("http2_push", HSL, 1, 1, false),
    ("http2_push_preload", HSL, 1, 1, false),
    ("http2_pool_size", HTTP | SRV, 1, 1, false),
    ("http2_streams_index_size", HTTP | SRV, 1, 1, false),
    ("http2_recv_buffer_size", HTTP, 1, 1, false),
    ("aio", HSL, 1, 1, false),
    ("aio_write", HSL, 1, 1, false),
    ("directio", HSL, 1, 1, false),
    ("directio_alignment", HSL, 1, 1, false),
    ("read_ahead", HSL, 1, 1, false),
    ("open_file_cache_events", HSL, 1, 1, false),
    ("send_lowat", HSL, 1, 1, false),
    ("request_pool_size", HTTP | SRV, 1, 1, false),
    ("open_file_cache", HSL, 1, 2, false),
    ("open_file_cache_valid", HSL, 1, 1, false),
    ("open_file_cache_min_uses", HSL, 1, 1, false),
    ("open_file_cache_errors", HSL, 1, 1, false),
    ("limit_rate", HSL | LIF, 1, 1, false),
    ("proxy_limit_rate", HSL, 1, 1, false),
    ("limit_rate_after", HSL | LIF, 1, 1, false),
    ("if_modified_since", HSL, 1, 1, false),
    ("auth_basic", HSL | LMT, 1, 1, false),
    ("allow", HSL | LMT, 1, 1, false),
    ("deny", HSL | LMT, 1, 1, false),
    ("satisfy", HSL, 1, 1, false),
    ("autoindex", HSL, 1, 1, false),
    ("stub_status", SRV | LOC, 0, 1, false),
    ("empty_gif", LOC, 0, 0, false),
    ("random_index", LOC, 1, 1, false),
    ("slice", HSL, 1, 1, false),
    ("valid_referers", SRV | LOC, 1, usize::MAX, false),
    ("secure_link", HSL, 1, 1, false),
    ("secure_link_md5", HSL, 1, 1, false),
    ("secure_link_secret", HSL, 1, 1, false),
    ("userid", HSL, 1, 1, false),
    ("userid_service", HSL, 1, 1, false),
    ("userid_name", HSL, 1, 1, false),
    ("userid_domain", HSL, 1, 1, false),
    ("userid_path", HSL, 1, 1, false),
    ("userid_expires", HSL, 1, 1, false),
    ("userid_flags", HSL, 1, 3, false),
    ("userid_p3p", HSL, 1, 1, false),
    ("userid_mark", HSL, 1, 1, false),
    ("referer_hash_max_size", SRV | LOC, 1, 1, false),
    ("referer_hash_bucket_size", SRV | LOC, 1, 1, false),
    ("mp4", LOC, 0, 0, false),
    ("flv", LOC, 0, 0, false),
    ("msie_refresh", HSL, 1, 1, false),
    ("mp4_buffer_size", HSL, 1, 1, false),
    ("mp4_max_buffer_size", HSL, 1, 1, false),
    ("mp4_start_key_frame", HSL, 1, 1, false),
    ("ssi", HSL | LIF, 1, 1, false),
    ("ssi_types", HSL, 1, usize::MAX, false),
    ("ssi_last_modified", HSL, 1, 1, false),
    ("ssi_silent_errors", HSL, 1, 1, false),
    ("ssi_value_length", HSL, 1, 1, false),
    ("ssi_min_file_chunk", HSL, 1, 1, false),
    ("ssi_ignore_recycled_buffers", HSL, 1, 1, false),
    ("subrequest_output_buffer_size", HSL, 1, 1, false),
    ("fastcgi_buffering", HSL, 1, 1, false),
    ("fastcgi_force_ranges", HSL, 1, 1, false),
    ("grpc_pass", LOC | LIF, 1, 1, false),
    ("grpc_set_header", HSL, 2, 2, false),
    ("grpc_buffer_size", HSL, 1, 1, false),
    ("grpc_connect_timeout", HSL, 1, 1, false),
    ("grpc_read_timeout", HSL, 1, 1, false),
    ("grpc_send_timeout", HSL, 1, 1, false),
    ("grpc_next_upstream", HSL, 1, usize::MAX, false),
    ("grpc_next_upstream_tries", HSL, 1, 1, false),
    ("grpc_next_upstream_timeout", HSL, 1, 1, false),
    ("grpc_intercept_errors", HSL, 1, 1, false),
    ("grpc_hide_header", HSL, 1, 1, false),
    ("grpc_pass_header", HSL, 1, 1, false),
    ("grpc_ignore_headers", HSL, 1, usize::MAX, false),
    ("grpc_bind", HSL, 1, 2, false),
    ("grpc_socket_keepalive", HSL, 1, 1, false),
    ("grpc_ssl_session_reuse", HSL, 1, 1, false),
    ("grpc_ssl_certificate", HSL, 1, 1, false),
    ("grpc_ssl_certificate_key", HSL, 1, 1, false),
    ("grpc_ssl_password_file", HSL, 1, 1, false),
    ("grpc_ssl_certificate_cache", HSL, 1, 3, false),
    ("grpc_ssl_verify", HSL, 1, 1, false),
    ("grpc_ssl_trusted_certificate", HSL, 1, 1, false),
    ("grpc_ssl_crl", HSL, 1, 1, false),
    ("grpc_ssl_verify_depth", HSL, 1, 1, false),
    ("grpc_ssl_name", HSL, 1, 1, false),
    ("grpc_ssl_server_name", HSL, 1, 1, false),
    ("grpc_ssl_protocols", HSL, 1, usize::MAX, false),
    ("grpc_ssl_ciphers", HSL, 1, 1, false),
    ("grpc_ssl_conf_command", HSL, 2, 2, false),
    ("proxy_ssl_conf_command", HSL, 2, 2, false),
    ("scgi_pass", LOC | LIF, 1, 1, false),
    ("scgi_param", HSL, 2, 3, false),
    ("scgi_pass_request_headers", HSL, 1, 1, false),
    ("scgi_pass_request_body", HSL, 1, 1, false),
    ("scgi_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("scgi_cache_path", HTTP, 2, usize::MAX, false),
    ("scgi_buffering", HSL, 1, 1, false),
    ("scgi_request_buffering", HSL, 1, 1, false),
    ("scgi_cache", HSL, 1, 1, false),
    ("scgi_cache_key", HSL, 1, 1, false),
    ("scgi_cache_valid", HSL, 1, usize::MAX, false),
    ("scgi_cache_bypass", HSL, 1, usize::MAX, false),
    ("scgi_no_cache", HSL, 1, usize::MAX, false),
    ("scgi_cache_methods", HSL, 1, usize::MAX, false),
    ("scgi_cache_min_uses", HSL, 1, 1, false),
    ("scgi_cache_revalidate", HSL, 1, 1, false),
    ("scgi_cache_use_stale", HSL, 1, usize::MAX, false),
    ("scgi_cache_background_update", HSL, 1, 1, false),
    ("scgi_cache_lock", HSL, 1, 1, false),
    ("scgi_cache_lock_timeout", HSL, 1, 1, false),
    ("scgi_cache_lock_age", HSL, 1, 1, false),
    ("scgi_cache_max_range_offset", HSL, 1, 1, false),
    ("scgi_bind", HSL, 1, 2, false),
    ("scgi_socket_keepalive", HSL, 1, 1, false),
    ("scgi_connect_timeout", HSL, 1, 1, false),
    ("scgi_read_timeout", HSL, 1, 1, false),
    ("scgi_send_timeout", HSL, 1, 1, false),
    ("scgi_next_upstream", HSL, 1, usize::MAX, false),
    ("scgi_next_upstream_tries", HSL, 1, 1, false),
    ("scgi_next_upstream_timeout", HSL, 1, 1, false),
    ("uwsgi_bind", HSL, 1, 2, false),
    ("uwsgi_socket_keepalive", HSL, 1, 1, false),
    ("uwsgi_connect_timeout", HSL, 1, 1, false),
    ("uwsgi_read_timeout", HSL, 1, 1, false),
    ("uwsgi_send_timeout", HSL, 1, 1, false),
    ("uwsgi_next_upstream", HSL, 1, usize::MAX, false),
    ("uwsgi_next_upstream_tries", HSL, 1, 1, false),
    ("uwsgi_next_upstream_timeout", HSL, 1, 1, false),
    ("scgi_hide_header", HSL, 1, 1, false),
    ("scgi_pass_header", HSL, 1, 1, false),
    ("scgi_ignore_headers", HSL, 1, usize::MAX, false),
    ("scgi_intercept_errors", HSL, 1, 1, false),
    ("scgi_force_ranges", HSL, 1, 1, false),
    ("scgi_ignore_client_abort", HSL, 1, 1, false),
    ("uwsgi_hide_header", HSL, 1, 1, false),
    ("uwsgi_pass_header", HSL, 1, 1, false),
    ("uwsgi_ignore_headers", HSL, 1, usize::MAX, false),
    ("uwsgi_intercept_errors", HSL, 1, 1, false),
    ("uwsgi_force_ranges", HSL, 1, 1, false),
    ("uwsgi_ignore_client_abort", HSL, 1, 1, false),
    ("uwsgi_string", HSL, 1, 1, false),
    ("scgi_store", HSL, 1, 1, false),
    ("scgi_store_access", HSL, 1, 3, false),
    ("uwsgi_store", HSL, 1, 1, false),
    ("uwsgi_store_access", HSL, 1, 3, false),
    ("uwsgi_pass", LOC | LIF, 1, 1, false),
    ("uwsgi_param", HSL, 2, 3, false),
    ("uwsgi_pass_request_headers", HSL, 1, 1, false),
    ("uwsgi_pass_request_body", HSL, 1, 1, false),
    ("uwsgi_modifier1", HSL, 1, 1, false),
    ("uwsgi_modifier2", HSL, 1, 1, false),
    ("uwsgi_temp_path", HTTP | SRV | LOC, 1, 4, false),
    ("uwsgi_ssl_session_reuse", HSL, 1, 1, false),
    ("uwsgi_ssl_certificate", HSL, 1, 1, false),
    ("uwsgi_ssl_certificate_key", HSL, 1, 1, false),
    ("uwsgi_ssl_password_file", HSL, 1, 1, false),
    ("uwsgi_ssl_certificate_cache", HSL, 1, 3, false),
    ("uwsgi_ssl_verify", HSL, 1, 1, false),
    ("uwsgi_ssl_trusted_certificate", HSL, 1, 1, false),
    ("uwsgi_ssl_crl", HSL, 1, 1, false),
    ("uwsgi_ssl_verify_depth", HSL, 1, 1, false),
    ("uwsgi_ssl_name", HSL, 1, 1, false),
    ("uwsgi_ssl_server_name", HSL, 1, 1, false),
    ("uwsgi_ssl_protocols", HSL, 1, usize::MAX, false),
    ("uwsgi_ssl_ciphers", HSL, 1, 1, false),
    ("uwsgi_ssl_conf_command", HSL, 2, 2, false),
    ("autoindex_format", HSL, 1, 1, false),
    ("autoindex_exact_size", HSL, 1, 1, false),
    ("autoindex_localtime", HSL, 1, 1, false),
    ("modern_browser", HSL, 1, 2, false),
    ("ancient_browser", HSL, 1, usize::MAX, false),
    ("modern_browser_value", HSL, 1, 1, false),
    ("ancient_browser_value", HSL, 1, 1, false),
    ("charset", HSL | LIF, 1, 1, false),
    ("source_charset", HSL | LIF, 1, 1, false),
    ("override_charset", HSL | LIF, 1, 1, false),
    ("charset_types", HSL, 1, usize::MAX, false),
    ("charset_map", HTTP, 2, 2, true),
    ("geo", HTTP, 1, 2, true),
    ("map", HTTP, 2, 2, true),
    ("split_clients", HTTP, 2, 2, true),
    ("http2_chunk_size", HSL, 1, 1, false),
    ("http2_body_preread_size", HTTP | SRV, 1, 1, false),
    ("output_buffers", HSL, 2, 2, false),
    ("http2_max_concurrent_streams", HTTP | SRV, 1, 1, false),
    ("http3_stream_buffer_size", HTTP | SRV, 1, 1, false),
    ("quic_retry", HTTP | SRV, 1, 1, false),
    ("http3", HTTP | SRV, 1, 1, false),
    ("http3_hq", HTTP | SRV, 1, 1, false),
    ("http3_max_concurrent_streams", HTTP | SRV, 1, 1, false),
    ("quic_active_connection_id_limit", HTTP | SRV, 1, 1, false),
    ("quic_gso", HTTP | SRV, 1, 1, false),
    ("quic_host_key", HTTP | SRV, 1, 1, false),
    ("client_header_timeout", HTTP | SRV, 1, 1, false),
    ("client_body_timeout", HSL, 1, 1, false),
    ("limit_req_zone", HTTP, 3, 3, false),
    ("limit_req", HSL, 1, 3, false),
    ("limit_req_log_level", HSL, 1, 1, false),
    ("limit_req_status", HSL, 1, 1, false),
    ("limit_req_dry_run", HSL, 1, 1, false),
    ("limit_conn_zone", HTTP, 2, 2, false),
    ("limit_conn", HSL, 2, 2, false),
    ("limit_conn_log_level", HSL, 1, 1, false),
    ("limit_conn_status", HSL, 1, 1, false),
    ("limit_conn_dry_run", HSL, 1, 1, false),
    ("set_real_ip_from", HSL, 1, 1, false),
    ("real_ip_header", HSL, 1, 1, false),
    ("real_ip_recursive", HSL, 1, 1, false),
    ("auth_basic_user_file", HSL | LMT, 1, 1, false),
    ("auth_delay", HSL, 1, 1, false),
    ("auth_request", HSL, 1, 1, false),
    ("mirror", HSL, 1, 1, false),
    ("mirror_request_body", HSL, 1, 1, false),
    ("add_before_body", HSL, 1, 1, false),
    ("add_after_body", HSL, 1, 1, false),
    ("addition_types", HSL, 1, usize::MAX, false),
    ("sub_filter", HSL, 2, 2, false),
    ("dav_methods", HSL, 1, usize::MAX, false),
    ("dav_access", HSL, 1, 3, false),
    ("create_full_put_path", HSL, 1, 1, false),
    ("min_delete_depth", HSL, 1, 1, false),
    ("sub_filter_once", HSL, 1, 1, false),
    ("sub_filter_last_modified", HSL, 1, 1, false),
    ("sub_filter_types", HSL, 1, usize::MAX, false),
    ("auth_request_set", HSL, 2, 2, false),
];

const REPEATED: &[&str] = &[
    "error_log", "env", "debug_connection", "load_module", "thread_pool", "index", "auth_http", "auth_http_header", "http2_max_field_size", "http2_max_header_size", "http2_max_requests", "http2_idle_timeout", "http2_recv_timeout", "http2_max_concurrent_pushes", "http2_push", "http2_push_preload", "server", "upstream", "listen", "server_name", "location", "return", "break", "set", "if", "rewrite", "log_format", "access_log", "add_header", "add_trailer", "keepalive_disable", "error_page", "ip_hash", "hash", "least_conn",
    "ssl_certificate", "ssl_certificate_key", "ssl_protocols", "proxy_ssl_protocols", "grpc_ssl_protocols", "uwsgi_ssl_protocols", "ssl_conf_command", "proxy_ssl_conf_command", "grpc_ssl_conf_command", "uwsgi_ssl_conf_command", "uwsgi_param", "scgi_param", "ssl_session_cache", "ssl_session_ticket_key", "early_hints", "proxy_set_header", "mirror", "fastcgi_param", "fastcgi_catch_stderr", "proxy_hide_header", "proxy_pass_header", "proxy_next_upstream", "grpc_next_upstream", "memcached_next_upstream", "fastcgi_next_upstream", "scgi_next_upstream",
    "proxy_cookie_domain", "proxy_cookie_path", "proxy_redirect", "proxy_cookie_flags", "gzip_types", "proxy_cache_path", "proxy_cache_valid", "fastcgi_cache_path", "fastcgi_cache_valid", "scgi_cache_path", "scgi_cache_valid", "uwsgi_cache_path", "uwsgi_cache_valid",
    "proxy_no_cache", "proxy_cache_bypass", "proxy_ignore_headers", "fastcgi_no_cache", "fastcgi_cache_bypass", "scgi_no_cache", "scgi_cache_bypass", "uwsgi_no_cache", "uwsgi_cache_bypass", "fastcgi_ignore_headers", "fastcgi_hide_header", "fastcgi_pass_header", "grpc_ignore_headers", "grpc_hide_header", "grpc_pass_header", "scgi_ignore_headers", "scgi_hide_header", "scgi_pass_header", "uwsgi_ignore_headers", "uwsgi_hide_header", "uwsgi_pass_header", "geoip_proxy",
    "imap_capabilities", "pop3_capabilities", "smtp_capabilities", "imap_auth", "pop3_auth", "smtp_auth", "protocol",
    "types", "auth_request_set", "sub_filter", "geo", "map", "split_clients", "charset_map", "limit_req_zone", "limit_req", "limit_conn_zone", "limit_conn", "set_real_ip_from", "allow", "deny", "modern_browser", "ancient_browser", "modern_browser_value", "ancient_browser_value",
];

const COMBINED: &str =
    "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

#[derive(Debug, Clone)]
pub struct Proxy {
    pub host: String,
    pub ssl: bool,
    pub upstream: Arc<Upstream>,
    pub uri: Option<String>,
    pub url: Option<Template>,
    pub grpc: bool,
    pub groups: HashMap<String, Arc<Upstream>>,
    pub implicit: Implicit,
}

pub type Implicit = Arc<Mutex<HashMap<String, Arc<Upstream>>>>;

#[derive(Debug, Clone, PartialEq)]
pub struct ErrorPage {
    pub codes: Vec<u16>,
    pub status: Option<u16>,
    pub url: Template,
}

#[derive(Debug, Clone)]
pub struct Rewrite {
    pub regex: regex::Regex,
    pub url: Template,
    pub status: u16,
    pub add_args: bool,
    pub redirect: bool,
    pub flag: Flag,
    /// The directive's FILE:LINE and its arguments as written.
    pub written: Written,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Flag {
    Next,
    Last,
    Break,
}

#[derive(Debug, Clone)]
pub enum Op {
    Rewrite(Rewrite),
    /// The status, the text or URL, and the directive's FILE:LINE.
    Return(u16, Template, String),
    Break,
    Set(String, Template),
    /// The condition, the block's script and level, and the directive's arguments as written.
    If(Condition, Vec<Op>, Arc<Level>, Written),
}

#[derive(Debug, Clone)]
pub enum Condition {
    Var(Template),
    Equal(Template, Template, bool),
    Match(Template, regex::Regex, bool),
    File(Template, char, bool),
}

#[derive(Debug, Clone)]
pub struct CookieRewrite {
    pub pattern: CookiePattern,
    pub replacement: Template,
}

#[derive(Debug, Clone)]
pub enum CookiePattern {
    Text(Template),
    Regex(regex::Regex),
}

#[derive(Debug, Clone)]
pub struct CookieFlags {
    pub cookie: CookiePattern,
    pub flags: Vec<Template>,
}

pub const COOKIE_FLAGS: [&str; 8] = ["secure", "httponly", "nosecure", "nohttponly", "samesite=none", "samesite=lax", "samesite=strict", "nosamesite"];

#[derive(Debug, Clone)]
pub enum CacheZone {
    Fixed(Arc<crate::cache::Zone>),
    Named(Template, Arc<HashMap<String, Arc<crate::cache::Zone>>>),
}

/// An add_header, add_trailer, proxy_set_header, proxy_pass, if or limit_except directive's value as written and where it is, FILE:LINE, as
/// `twinx explain` says them.
#[derive(Debug, Clone, Default)]
pub struct Written {
    pub value: String,
    pub at: String,
}

/// A directive nginx has that twinx does not implement, kept when checking so that later checks
/// can see it. `level` is where it is written: http, server, location, if or limit_except.
#[derive(Debug, Clone, PartialEq)]
pub struct Skipped {
    pub name: String,
    pub args: Vec<String>,
    pub file: String,
    pub line: usize,
    pub level: &'static str,
}

impl Level {
    pub fn gzip_deflate(&self) -> (u32, u8, u8) {
        (self.gzip_comp_level.max(1), if self.gzip_window == 0 { 15 } else { self.gzip_window }, if self.gzip_hash == 0 { 8 } else { self.gzip_hash })
    }

    /// The skipped directives of this name written at this level.
    pub fn skipped_here<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped> {
        self.skipped[self.skipped.len() - self.skipped_own..].iter().filter(move |s| s.name == name)
    }

    /// The skipped directives of this name that apply at this level, as nginx merges an array:
    /// this level's own if it has any, otherwise those of the level around it.
    pub fn skipped_inherited<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped> {
        self.skipped.iter().filter(move |s| s.name == name)
    }

    /// Takes the skipped directives written in `block`, over those inherited.
    fn take_skipped(&mut self, block: &[Directive]) {
        let own = SKIPPED.with_borrow(|t| t.get(&(block.as_ptr() as usize)).cloned()).unwrap_or_default();
        self.skipped.retain(|s| !own.iter().any(|o| o.name == s.name));
        self.skipped_own = own.len();
        self.skipped.extend(own);
    }
}

thread_local! {
    /// When checking, the skipped directives of each block, by the address of the block that
    /// skip_unimplemented returns, until the configuration is built.
    static SKIPPED: std::cell::RefCell<HashMap<usize, Vec<Skipped>>> = std::cell::RefCell::new(HashMap::new());
}

#[derive(Debug, Clone, Default)]
pub struct Level {
    /// When checking, the directives nginx has that twinx skips, as nginx merges an array: those
    /// of the nearest level that has any of the name. The last `skipped_own` are this level's own.
    pub skipped: Vec<Skipped>,
    pub skipped_own: usize,
    pub script: Vec<Op>,
    pub proxy_cookie_domain: Option<Vec<CookieRewrite>>,
    pub proxy_cookie_path: Option<Vec<CookieRewrite>>,
    pub proxy_cookie_flags: Option<Vec<CookieFlags>>,
    pub proxy_redirect: Option<Vec<CookieRewrite>>,
    pub access_log: Vec<Arc<AccessLog>>,
    pub log_cache: Option<Arc<Cache>>,
    pub root: PathBuf,
    pub root_vars: Option<Template>,
    /// The root or alias directive in effect, its name and where it is, as `twinx explain` says it;
    /// none for nginx's default root.
    pub root_written: Option<(&'static str, Written)>,
    /// The index directive in effect, as `twinx explain` says it; none for nginx's default index.html.
    pub index_written: Option<Written>,
    pub add_header: Vec<(String, Template, bool, Written)>,
    pub add_trailer: Vec<(String, Template, bool, Written)>,
    pub add_inherit: [Inherit; 2],
    pub error_page: Vec<ErrorPage>,
    pub index: Vec<Template>,
    pub error_log: Vec<(Arc<crate::log::Log>, usize)>,
    pub log_not_found: bool,
    pub rewrite_log: bool,
    /// uninitialized_variable_warn: whether a variable "set" declares, read before it has a value, is warned of.
    pub uninitialized_variable_warn: bool,
    pub proxy: Option<Arc<Proxy>>,
    /// The proxy_pass directive's URL as written and where it is, as `twinx explain` says them.
    pub proxy_pass: Option<Written>,
    pub max_body: u64,
    pub max_headers: usize,
    pub header_buffer: usize,
    pub large_header_buffers: (usize, usize),
    pub ignore_invalid_headers: bool,
    pub underscores_in_headers: bool,
    pub merge_slashes: bool,
    pub body_buffer: u64,
    pub body_in_file_only: bool,
    pub body_clean: bool,
    pub body_temp_path: PathBuf,
    pub body_temp_levels: Vec<usize>,
    pub expires: Option<Template>,
    pub post_action: Option<String>,
    pub alias: Option<PathBuf>,
    pub alias_len: Option<usize>,
    pub internal: bool,
    pub alias_vars: Option<Template>,
    pub try_files: Option<Arc<TryFiles>>,
    pub absolute_redirect: bool,
    pub server_tokens: bool,
    pub chunked: bool,
    pub server_name_in_redirect: bool,
    pub port_in_redirect: bool,
    pub keepalive_requests: u64,
    pub keepalive_timeout: Duration,
    pub keepalive_header: Option<u64>,
    pub keepalive_time: Duration,
    pub keepalive_disable_msie6: bool,
    pub keepalive_disable_safari: bool,
    pub lingering_close: Option<bool>,
    pub reset_timedout_connection: bool,
    pub lingering_time: Duration,
    pub lingering_timeout: Duration,
    pub keepalive_min_timeout: Duration,
    pub msie_padding: bool,
    pub recursive_error_pages: bool,
    pub default_type: String,
    pub types: Option<Arc<HashMap<String, String>>>,
    pub proxy_set_header: Vec<(String, Template, Written)>,
    pub proxy_hide_header: Vec<String>,
    pub proxy_pass_header: Vec<String>,
    pub proxy_intercept_errors: bool,
    pub proxy_pass_request_headers: bool,
    pub proxy_pass_request_body: bool,
    pub fastcgi: Option<Arc<Proxy>>,
    pub memcached: Option<Arc<Proxy>>,
    pub disable_symlinks: (u8, Option<Template>),
    pub memcached_gzip_flag: u32,
    pub memcached_next_upstream: Vec<String>,
    pub memcached_bind: Option<(Template, bool)>,
    pub memcached_socket_keepalive: bool,
    pub memcached_buffer_size: usize,
    pub memcached_timeouts: [Duration; 3],
    pub memcached_next_upstream_tries: usize,
    pub memcached_next_upstream_timeout: Duration,
    pub fastcgi_pass_request_body: bool,
    pub fastcgi_pass_request_headers: bool,
    pub fastcgi_ignore_client_abort: bool,
    pub fastcgi_hide_header: Vec<String>,
    pub fastcgi_pass_header: Vec<String>,
    pub fastcgi_ignore_headers: Vec<String>,
    pub fastcgi_store: Option<Option<Template>>,
    pub fastcgi_store_access: u32,
    pub fastcgi_keep_conn: bool,
    pub fastcgi_request_buffering: bool,
    pub fastcgi_intercept_errors: bool,
    pub fastcgi_next_upstream: Vec<String>,
    pub fastcgi_param: Vec<(String, Template, bool)>,
    pub fastcgi_catch_stderr: Vec<String>,
    pub fastcgi_split_path_info: Option<regex::Regex>,
    pub fastcgi_index: Option<String>,
    pub fastcgi_read_timeout: Duration,
    pub fastcgi_buffer_size: usize,
    pub fastcgi_buffers: (usize, usize),
    pub fastcgi_busy_buffers_size: Option<usize>,
    pub fastcgi_temp_file_write_size: Option<usize>,
    pub fastcgi_max_temp_file_size: usize,
    pub fastcgi_temp_path: PathBuf,
    pub fastcgi_temp_levels: Vec<usize>,
    pub fastcgi_limit_rate: Template,
    pub scgi_buffer_size: usize,
    pub scgi_buffers: (usize, usize),
    pub scgi_busy_buffers_size: Option<usize>,
    pub scgi_temp_file_write_size: Option<usize>,
    pub scgi_max_temp_file_size: usize,
    pub scgi_temp_path: PathBuf,
    pub scgi_temp_levels: Vec<usize>,
    pub scgi_limit_rate: Template,
    pub uwsgi_buffer_size: usize,
    pub uwsgi_buffers: (usize, usize),
    pub uwsgi_busy_buffers_size: Option<usize>,
    pub uwsgi_temp_file_write_size: Option<usize>,
    pub uwsgi_max_temp_file_size: usize,
    pub uwsgi_temp_path: PathBuf,
    pub uwsgi_temp_levels: Vec<usize>,
    pub uwsgi_limit_rate: Template,
    pub uwsgi_buffering: bool,
    pub uwsgi_request_buffering: bool,
    pub fastcgi_cache: Option<CacheZone>,
    pub fastcgi_cache_key: Option<Template>,
    pub fastcgi_cache_valid: Vec<(Option<u16>, Duration)>,
    pub fastcgi_cache_bypass: Vec<Template>,
    pub fastcgi_no_cache: Vec<Template>,
    pub fastcgi_cache_post: bool,
    pub fastcgi_cache_min_uses: u64,
    pub fastcgi_cache_revalidate: bool,
    pub fastcgi_cache_use_stale: Vec<String>,
    pub fastcgi_cache_background_update: bool,
    pub fastcgi_cache_lock: bool,
    pub fastcgi_cache_lock_timeout: Duration,
    pub fastcgi_cache_lock_age: Duration,
    pub fastcgi_cache_max_range_offset: Option<u64>,
    pub fastcgi_bind: Option<(Template, bool)>,
    pub fastcgi_next_upstream_tries: usize,
    pub fastcgi_next_upstream_timeout: Duration,
    pub fastcgi_send_timeout: Duration,
    pub fastcgi_connect_timeout: Duration,
    pub fastcgi_socket_keepalive: bool,
    pub proxy_request_buffering: bool,
    pub proxy_http_11: bool,
    pub proxy_h2: bool,
    pub proxy_pass_trailers: bool,
    pub proxy_buffer_size: usize,
    pub proxy_buffering: bool,
    pub proxy_cache: Option<CacheZone>,
    pub proxy_cache_lock: bool,
    pub proxy_cache_lock_timeout: Duration,
    pub proxy_cache_lock_age: Duration,
    pub proxy_cache_valid: Vec<(Option<u16>, Duration)>,
    pub proxy_cache_min_uses: u64,
    pub proxy_cache_max_range_offset: Option<u64>,
    pub proxy_cache_use_stale: Vec<String>,
    pub proxy_no_cache: Vec<Template>,
    pub proxy_cache_bypass: Vec<Template>,
    pub proxy_cache_key: Option<Template>,
    pub proxy_cache_background_update: bool,
    pub proxy_cache_convert_head: bool,
    pub proxy_cache_post: bool,
    pub proxy_cache_revalidate: bool,
    pub proxy_force_ranges: bool,
    pub max_ranges: Option<usize>,
    pub proxy_ignore_headers: Vec<String>,
    pub proxy_buffers: (usize, usize),
    pub proxy_busy_buffers_size: Option<usize>,
    pub proxy_temp_file_write_size: Option<usize>,
    pub proxy_max_temp_file_size: usize,
    pub proxy_temp_path: PathBuf,
    pub proxy_temp_levels: Vec<usize>,
    pub proxy_store: Option<Option<Template>>,
    pub proxy_store_access: u32,
    pub proxy_next_upstream: Vec<String>,
    pub proxy_next_upstream_tries: usize,
    pub proxy_next_upstream_timeout: Duration,
    pub gzip_static: Option<bool>,
    pub gzip: bool,
    pub gzip_types: Vec<String>,
    pub gunzip: bool,
    pub gzip_vary: bool,
    pub gzip_min_length: u64,
    /// postpone_gzipping in bytes, 0 by default.
    pub postpone_gzipping: usize,
    pub gzip_no_buffer: bool,
    /// gzip_buffers' number and size; (0, 0) is nginx's default, 32 4k.
    pub gzip_buffers: (usize, usize),
    /// 0 is nginx's default, 1.
    pub gzip_comp_level: u32,
    /// log2 of gzip_window and gzip_hash's memory level; 0 is nginx's default, 15 and 8.
    pub gzip_window: u8,
    pub gzip_hash: u8,
    pub gzip_http_11: bool,
    /// gzip_proxied as nginx's bits of GZIP_PROXIED, for requests with Via.
    pub gzip_proxied: u16,
    /// gzip_disable: the caseless regexes of the User-Agent, and "msie6".
    pub gzip_disable: Vec<regex::Regex>,
    pub gzip_disable_msie6: bool,
    pub etag: bool,
    /// log_subrequest: a subrequest answered at this level is also written to its access logs.
    pub log_subrequest: bool,
    pub resolver: Option<Arc<Resolver>>,
    pub resolver_timeout: Duration,
    pub proxy_connect_timeout: Duration,
    pub proxy_read_timeout: Duration,
    pub proxy_send_timeout: Duration,
    pub send_timeout: Duration,
    pub sendfile: bool,
    pub sendfile_max_chunk: u64,
    /// directio: the size from which a file is read with O_DIRECT; None for off.
    pub directio: Option<u64>,
    pub directio_alignment: u64,
    pub postpone_output: u64,
    pub open_file_cache: Option<Arc<crate::ofc::Cache>>,
    pub open_file_cache_use: crate::ofc::Use,
    pub tcp_nopush: bool,
    pub tcp_nodelay: bool,
    pub proxy_bind: Option<(Template, bool)>,
    pub limit_rate: Template,
    pub limit_rate_after: Template,
    pub proxy_method: Option<Template>,
    pub early_hints: Vec<Template>,
    pub proxy_set_body: Option<Template>,
    pub auth_basic: Option<Template>,
    pub autoindex: bool,
    pub random_index: bool,
    pub slice: u64,
    pub referers: Option<std::sync::Arc<crate::referer::Referers>>,
    pub secure_link: Option<Arc<crate::secure_link::SecureLink>>,
    pub userid: Arc<crate::userid::Userid>,
    pub stub_status: bool,
    pub empty_gif: bool,
    pub mp4: bool,
    pub flv: bool,
    pub msie_refresh: bool,
    pub mp4_buffer_size: u64,
    pub mp4_max_buffer_size: u64,
    pub mp4_start_key_frame: bool,
    pub ssi: bool,
    pub ssi_types: Vec<String>,
    pub ssi_last_modified: bool,
    pub ssi_silent_errors: bool,
    pub ssi_value_length: usize,
    pub ssi_ignore_recycled_buffers: bool,
    pub subrequest_output_buffer_size: usize,
    pub fastcgi_buffering: bool,
    pub fastcgi_force_ranges: bool,
    pub grpc: bool,
    pub grpc_set_header: Vec<(String, Template, Written)>,
    pub grpc_buffer_size: usize,
    pub grpc_timeouts: [Duration; 3],
    pub grpc_next_upstream: (Vec<String>, usize, Duration),
    pub grpc_intercept_errors: bool,
    pub grpc_hide_header: Vec<String>,
    pub grpc_pass_header: Vec<String>,
    pub grpc_ignore_headers: Vec<String>,
    pub grpc_bind: Option<(Template, bool)>,
    pub grpc_socket_keepalive: bool,
    pub autoindex_format: crate::autoindex::Format,
    pub autoindex_exact_size: bool,
    pub autoindex_localtime: bool,
    pub browser: Option<Arc<crate::browser::Browser>>,
    pub charset: Option<Template>,
    pub source_charset: Option<Template>,
    pub override_charset: bool,
    pub charset_types: Option<Vec<String>>,
    pub charset_maps: Arc<Vec<crate::charset::Map>>,
    pub auth_basic_user_file: Option<(Template, PathBuf)>,
    pub auth_delay: Duration,
    pub auth_request: Option<String>,
    pub mirror: Vec<String>,
    pub mirror_request_body: bool,
    pub auth_request_set: Vec<Op>,
    pub addition: [String; 2],
    pub addition_types: Vec<String>,
    pub sub_filter: Vec<(Template, Template)>,
    pub sub_filter_once: bool,
    pub sub_filter_last_modified: bool,
    pub sub_filter_types: Vec<String>,
    pub dav_methods: u8,
    pub dav_access: u32,
    pub create_full_put_path: bool,
    pub min_delete_depth: usize,
    pub limit_req: Vec<crate::limit::Limit>,
    pub http2_chunk_size: usize,
    pub http2_body_preread_size: i64,
    pub http2_max_concurrent_streams: usize,
    pub http3_stream_buffer_size: u64,
    pub quic_retry: bool,
    pub quic_gso: bool,
    /// The contents of the "quic_host_key" file: the stateless reset and address validation token keys derive from it.
    pub quic_host_key: Option<std::sync::Arc<[u8]>>,
    pub http3: bool,
    pub http3_hq: bool,
    pub http3_max_concurrent_streams: u64,
    pub quic_active_connection_id_limit: u64,
    pub client_header_timeout: Duration,
    pub client_body_timeout: Duration,
    pub limit_req_log_level: usize,
    pub limit_req_status: u16,
    pub limit_req_dry_run: bool,
    pub limit_conn: Vec<crate::limit::ConnLimit>,
    pub limit_conn_log_level: usize,
    pub limit_conn_status: u16,
    pub limit_conn_dry_run: bool,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub access: Vec<(Option<crate::geo::Net>, bool)>,
    pub satisfy_any: bool,
    pub real_ip_header: String,
    pub real_ip_recursive: bool,
    pub proxy_limit_rate: Template,
    pub if_modified_since: Option<bool>,
    pub ssl_certificate: Vec<PathBuf>,
    pub ssl_certificate_key: Vec<PathBuf>,
    pub ssl_certificate_compression: bool,
    /// The list and where it is set.
    pub ssl_ciphers: Option<(String, String)>,
    pub ssl_protocols: [bool; 2],
    pub ssl_prefer_server_ciphers: bool,
    pub ssl_reject_handshake: bool,
    pub http2: bool,
    pub ssl_ecdh_curve: Option<String>,
    pub ssl_session_ticket_key: Vec<PathBuf>,
    pub ssl_conf_command: Vec<(String, String)>,
    pub limit_except: Option<(Vec<String>, Arc<Level>, Written)>,
    pub ssl_sessions: crate::tls::Sessions,
    pub ssl_certificate_cache: Option<Arc<crate::tls::CertCache>>,
    pub ssl_password_file: Option<PathBuf>,
    pub ssl_verify_client: u8,
    pub ssl_trusted_certificate: Option<PathBuf>,
    pub ssl_dhparam: Option<PathBuf>,
    /// "ssl_buffer_size": the most plaintext bytes nginx gathers before each SSL_write, and where it is.
    pub ssl_buffer_size: Option<(u64, String)>,
    pub ssl_client_certificate: Option<PathBuf>,
    pub ssl_crl: Option<PathBuf>,
    pub ssl_verify_depth: usize,
    pub ssl_ocsp: Option<bool>,
    pub ssl_ocsp_responder: Option<String>,
    pub ssl_ocsp_cache: Option<String>,
    pub ssl_stapling: bool,
    pub ssl_stapling_file: Option<PathBuf>,
    pub ssl_stapling_responder: Option<String>,
    pub ssl_stapling_verify: bool,
    pub proxy_ignore_client_abort: bool,
    pub proxy_socket_keepalive: bool,
    pub proxy_ssl: SslTo,
    pub grpc_ssl: SslTo,
    pub uwsgi_ssl: SslTo,
    pub uwsgi: bool,
    pub scgi: bool,
    pub scgi_param: Vec<(String, Template, bool)>,
    pub scgi_pass_request_headers: bool,
    pub scgi_pass_request_body: bool,
    pub scgi_buffering: bool,
    pub scgi_request_buffering: bool,
    pub scgi_cache: Option<CacheZone>,
    pub scgi_cache_key: Option<Template>,
    pub scgi_cache_valid: Vec<(Option<u16>, Duration)>,
    pub scgi_cache_bypass: Vec<Template>,
    pub scgi_no_cache: Vec<Template>,
    pub scgi_cache_post: bool,
    pub scgi_cache_min_uses: u64,
    pub scgi_cache_revalidate: bool,
    pub scgi_cache_use_stale: Vec<String>,
    pub scgi_cache_background_update: bool,
    pub scgi_cache_lock: bool,
    pub scgi_cache_lock_timeout: Duration,
    pub scgi_cache_lock_age: Duration,
    pub scgi_cache_max_range_offset: Option<u64>,
    pub uwsgi_cache: Option<CacheZone>,
    pub uwsgi_cache_key: Option<Template>,
    pub uwsgi_cache_valid: Vec<(Option<u16>, Duration)>,
    pub uwsgi_cache_bypass: Vec<Template>,
    pub uwsgi_no_cache: Vec<Template>,
    pub uwsgi_cache_post: bool,
    pub uwsgi_cache_min_uses: u64,
    pub uwsgi_cache_revalidate: bool,
    pub uwsgi_cache_use_stale: Vec<String>,
    pub uwsgi_cache_background_update: bool,
    pub uwsgi_cache_lock: bool,
    pub uwsgi_cache_lock_timeout: Duration,
    pub uwsgi_cache_lock_age: Duration,
    pub uwsgi_cache_max_range_offset: Option<u64>,
    pub scgi_bind: Option<(Template, bool)>,
    pub scgi_socket_keepalive: bool,
    pub scgi_timeouts: [Duration; 3],
    pub scgi_next_upstream: (Vec<String>, usize, Duration),
    pub uwsgi_bind: Option<(Template, bool)>,
    pub uwsgi_socket_keepalive: bool,
    pub uwsgi_timeouts: [Duration; 3],
    pub uwsgi_next_upstream: (Vec<String>, usize, Duration),
    pub scgi_hide_header: Vec<String>,
    pub scgi_pass_header: Vec<String>,
    pub scgi_ignore_headers: Vec<String>,
    pub scgi_intercept_errors: bool,
    pub scgi_force_ranges: bool,
    pub scgi_ignore_client_abort: bool,
    pub uwsgi_hide_header: Vec<String>,
    pub uwsgi_pass_header: Vec<String>,
    pub uwsgi_ignore_headers: Vec<String>,
    pub uwsgi_intercept_errors: bool,
    pub uwsgi_force_ranges: bool,
    pub uwsgi_ignore_client_abort: bool,
    pub uwsgi_string: Option<String>,
    pub scgi_store: Option<Option<Template>>,
    pub scgi_store_access: u32,
    pub uwsgi_store: Option<Option<Template>>,
    pub uwsgi_store_access: u32,
    pub uwsgi_param: Vec<(String, Template, bool)>,
    pub uwsgi_pass_request_headers: bool,
    pub uwsgi_pass_request_body: bool,
    pub uwsgi_modifier: [u8; 2],
}

#[derive(Debug, Clone, Default)]
pub struct SslTo {
    pub session_reuse: bool,
    pub certificate: Option<Template>,
    pub certificate_key: Option<Template>,
    pub password_file: Option<PathBuf>,
    pub certificate_vars: Option<(Template, Template, PathBuf)>,
    pub certificate_cache: Option<Arc<crate::tls::CertCache>>,
    pub verify: bool,
    pub trusted_certificate: Option<PathBuf>,
    pub crl: Option<PathBuf>,
    pub verify_depth: usize,
    pub name: Option<Template>,
    pub server_name: bool,
    pub protocols: [bool; 2],
    pub ciphers: Option<String>,
    pub conf_commands: Vec<(String, String)>,
    pub tls: Option<Arc<rustls::ClientConfig>>,
}

#[derive(Debug)]
pub struct TryFiles {
    pub files: Vec<(Template, bool)>,
    pub fallback: Fallback,
    /// Where the directive is and its arguments as written, for explain.
    pub at: String,
    pub written: String,
}

#[derive(Debug, PartialEq)]
pub enum Fallback {
    Status(u16),
    Uri(Template),
}

#[derive(Debug)]
pub enum Match {
    Exact,
    Prefix,
    NoRegex,
    Regex(regex::bytes::Regex),
    Named,
}

#[derive(Debug)]
pub struct Location {
    pub kind: Match,
    pub path: String,
    pub level: Level,
    pub auto_redirect: bool,
    pub children: Vec<usize>,
    /// Where the location directive is, FILE:LINE, and its arguments, as `twinx explain` says them.
    pub at: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum ServerName {
    Exact(String),
    Leading(String),
    Trailing(String),
    Regex(regex::Regex),
}

#[derive(Debug)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    pub names: Vec<ServerName>,
    pub name: Arc<str>,
    pub level: Level,
    pub locations: Vec<Location>,
    pub children: Vec<usize>,
    pub ssl: Vec<SocketAddr>,
    pub tls: Option<crate::tls::ServerTls>,
    pub defaults: Vec<SocketAddr>,
    /// The FILE:LINE of the listen directive that makes the server the default for each of `defaults`.
    pub defaults_at: Vec<(SocketAddr, String)>,
    pub backlogs: Vec<(SocketAddr, i32)>,
    pub buffers: Vec<(SocketAddr, [Option<usize>; 2])>,
    pub ipv6only_off: Vec<SocketAddr>,
    /// The TCP addresses `listen ... reuseport` names: each worker gets a socket of its own there.
    pub reuseport: Vec<SocketAddr>,
    /// `listen ... so_keepalive=`, `deferred` and `fastopen=` of each address that has any.
    pub sockopts: Vec<(SocketAddr, SockOpts)>,
    pub http2: Vec<SocketAddr>,
    pub proxy_protocol: Vec<SocketAddr>,
    /// Each address listened on, and whether it is QUIC, which is UDP and so apart from TCP.
    pub sockets: Vec<(SocketAddr, bool)>,
    pub named: bool,
    /// Where the server directive is, FILE:LINE, as `twinx explain` says it.
    pub at: String,
}

/// The directives naming a file that TLS loads, which reading for checking and explaining does not;
/// so do "ssl_conf_command Certificate" and "ssl_conf_command PrivateKey".
const TLS_FILES: &[&str] = &["ssl_certificate", "ssl_certificate_key", "ssl_password_file", "ssl_trusted_certificate", "ssl_client_certificate", "ssl_crl", "ssl_stapling_file", "ssl_dhparam", "ssl_session_ticket_key", "proxy_ssl_certificate", "proxy_ssl_certificate_key", "proxy_ssl_password_file", "proxy_ssl_trusted_certificate", "proxy_ssl_crl", "grpc_ssl_certificate", "grpc_ssl_certificate_key", "grpc_ssl_password_file", "grpc_ssl_trusted_certificate", "grpc_ssl_crl", "uwsgi_ssl_certificate", "uwsgi_ssl_certificate_key", "uwsgi_ssl_password_file", "uwsgi_ssl_trusted_certificate", "uwsgi_ssl_crl"];
/// The socket options of `listen` that nginx sets in ngx_configure_listening_sockets.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SockOpts {
    /// SO_KEEPALIVE on or off, and TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT, each set when not 0.
    pub keepalive: Option<(bool, [u32; 3])>,
    /// TCP_DEFER_ACCEPT.
    pub deferred: bool,
    /// TCP_FASTOPEN with the queue length.
    pub fastopen: Option<i32>,
}

const LISTEN_WORDS: &[&str] = &["default_server", "default", "ssl", "http2", "quic", "proxy_protocol", "deferred", "bind", "reuseport", "multipath"];
// setfib= is left out: nginx has it only where SO_SETFIB exists, and on Linux it says
// "invalid parameter".
const LISTEN_VALUES: &[&str] = &["fastopen", "backlog", "rcvbuf", "sndbuf", "accept_filter", "ipv6only", "so_keepalive"];

pub const LISTEN_BACKLOG: i32 = 511;

#[derive(Debug)]
pub struct Config {
    pub daemon: bool,
    pub pid: PathBuf,
    pub rlimit_nofile: Option<u64>,
    pub rlimit_core: Option<u64>,
    pub priority: i32,
    /// worker_cpu_affinity: "auto", and the masks as the CPU numbers each one sets.
    pub cpu_affinity: Option<(bool, Vec<Vec<usize>>)>,
    pub master_process: bool,
    pub shutdown_timeout: Option<Duration>,
    pub timer_resolution: Duration,
    pub working_directory: Option<PathBuf>,
    /// The arguments of "env", in order: a name to keep, or a NAME=value to set (environment()).
    pub env: Vec<String>,
    pub user: Option<User>,
    pub warnings: Vec<String>,
    /// What nginx says it ignores at the level "emerg", yet goes on: accept filters, which Linux has not.
    pub ignored: Vec<String>,
    /// Server names that an earlier server has on the same address: the place of the server whose
    /// name is ignored, and nginx's warning for it.
    pub conflicts: Vec<(String, String)>,
    pub emerg_logs: Vec<Arc<crate::log::Log>>,
    pub alert_logs: Vec<Arc<crate::log::Log>>,
    pub notice_logs: Vec<Arc<crate::log::Log>>,
    pub warn_logs: Vec<Arc<crate::log::Log>>,
    pub logs: Vec<(PathBuf, Arc<crate::log::Log>)>,
    pub connections: usize,
    pub workers: usize,
    pub temp_paths: Vec<PathBuf>,
    pub servers: Vec<Server>,
    pub mail: Vec<Arc<crate::mail::Server>>,
    pub stream: Vec<Arc<crate::stream_proxy::Server>>,
    pub upstreams: Vec<Arc<Upstream>>,
    /// The zones of proxy_cache_path and its kin, which the cache manager looks after.
    pub caches: Vec<Arc<crate::cache::Zone>>,
}

impl Config {
    /// The environment nginx gives its workers and a new binary (ngx_set_environment): the
    /// variables "env" names, in its order, each NAME=value as set and each NAME with its value in
    /// `current` if it has one, and TZ from `current` unless "env" names TZ. Everything else is
    /// left out. A name given twice is kept once, first as getenv() finds it.
    pub fn environment(&self, current: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        let current: Vec<_> = current.into_iter().collect();
        let tz = !self.env.iter().any(|e| e == "TZ" || e.starts_with("TZ="));
        let mut out: Vec<(std::ffi::OsString, std::ffi::OsString)> = Vec::new();
        for e in self.env.iter().map(String::as_str).chain(tz.then_some("TZ")) {
            let entry = match e.split_once('=') {
                Some((name, value)) => Some((name.into(), value.into())),
                None => current.iter().find(|(k, _)| k == e).cloned(),
            };
            if let Some(entry) = entry.filter(|(k, _)| !out.iter().any(|(o, _)| o == k)) { out.push(entry) }
        }
        out
    }
}

#[derive(Debug)]
pub struct User {
    pub name: std::ffi::CString,
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
}

struct Builder<'a> {
    prefix: &'a Path,
    formats: HashMap<String, Arc<Format>>,
    logs: HashMap<PathBuf, Arc<crate::log::Log>>,
    upstreams: HashMap<String, Arc<Upstream>>,
    zones: HashMap<String, Arc<crate::cache::Zone>>,
    implicit: Implicit,
    errors: Vec<(Arc<crate::log::Log>, usize)>,
    temp_paths: Vec<(PathBuf, Vec<usize>, Option<String>)>,
    location: String,
    location_no_uri: bool,
    listens: HashMap<(SocketAddr, bool), (bool, bool)>,
    ssl_zones: HashMap<String, u64>,
    limit_zones: Vec<Arc<crate::limit::Zone>>,
    conn_zones: Vec<Arc<crate::limit::ConnZone>>,
    ignored: Vec<String>,
    /// nginx's warnings for obsolete or unsupported directives, in the order they are read.
    obsolete: Vec<String>,
    stream_formats: HashMap<String, Arc<crate::stream_proxy::Format>>,
    stream_maps: Vec<String>,
    stream_groups: Vec<Arc<crate::stream_proxy::Group>>,
    thread_pools: Vec<String>,
    stream_conn_zones: Vec<Arc<crate::limit::ConnZone<Vec<crate::stream_proxy::Piece>>>>,
    resolvers: HashMap<usize, Arc<Resolver>>,
}

#[derive(Clone)]
struct MailLevel {
    server_name: Option<String>,
    timeout: Duration,
    auth_http: Option<String>,
    protocol: Option<crate::mail::Protocol>,
    capabilities: [Option<Vec<String>>; 3],
    auth: [Option<u8>; 3],
    starttls: Option<(crate::mail::Starttls, String)>,
    certificates: Vec<(PathBuf, String)>,
    keys: Vec<PathBuf>,
    verify: u8,
    client_certificate: Option<PathBuf>,
    trusted_certificate: Option<PathBuf>,
    pass_client_cert: bool,
    max_errors: u32,
    proxy_timeout: Duration,
    pass_error_message: bool,
    error_log: Option<Vec<(Arc<crate::log::Log>, usize)>>,
    proxy_protocol: bool,
    smtp_auth: bool,
    xclient: bool,
    auth_http_headers: Option<String>,
    real_ip_from: Option<Vec<crate::geo::Net>>,
    resolver: Option<Arc<Resolver>>,
    resolver_timeout: Duration,
    client_buffer: usize,
    imap_client_buffer: usize,
    proxy_buffer: usize,
    auth_http_timeout: Duration,
    greeting_delay: Duration,
    password_file: Option<PathBuf>,
    protocols: [bool; 2],
    ciphers: Option<(String, String)>,
    prefer: bool,
    sessions: crate::tls::Sessions,
    conf_commands: Vec<(String, String)>,
    compress: bool,
    crl: Option<PathBuf>,
    dhparam: Option<PathBuf>,
    curves: Option<String>,
    ticket_keys: Vec<PathBuf>,
    depth: usize,
}

impl Default for MailLevel {
    fn default() -> MailLevel {
        MailLevel { server_name: None, timeout: Duration::from_secs(60), auth_http: None, protocol: None, capabilities: [None, None, None], auth: [None; 3], starttls: None, certificates: Vec::new(), keys: Vec::new(), verify: 0, client_certificate: None, trusted_certificate: None, pass_client_cert: false, max_errors: 5, proxy_timeout: Duration::from_secs(24 * 3600), pass_error_message: false, error_log: None, proxy_protocol: false, smtp_auth: false, xclient: true, auth_http_headers: None, real_ip_from: None, resolver: None, resolver_timeout: Duration::from_secs(30), client_buffer: 4096, imap_client_buffer: 4096, proxy_buffer: 4096, auth_http_timeout: Duration::from_secs(60), greeting_delay: Duration::ZERO, password_file: None, protocols: [true, true], ciphers: None, prefer: false, sessions: crate::tls::Sessions::default(), conf_commands: Vec::new(), compress: false, crl: None, dhparam: None, curves: None, ticket_keys: Vec::new(), depth: 1 }
    }
}

fn verify_client(value: &str) -> Result<u8, String> {
    let i = ["off", "on", "optional", "optional_no_ca"].iter().position(|v| *v == value);
    i.map(|i| i as u8).ok_or_else(|| format!("invalid value \"{value}\" in \"ssl_verify_client\" directive, it must be \"on\", \"off\", \"optional\" or \"optional_no_ca\""))
}

pub fn build(main: &[Directive], prefix: &Path) -> Result<Config, String> {
    let built = build_main(main, prefix);
    // When checking, a variable nginx has and twinx does not provide is noted where it is first used.
    for name in crate::vars::take_unprovided() {
        let at = first_use(main, &name).or_else(|| main.first().map(|d| d.at.as_str())).unwrap_or_default().to_string();
        crate::config::note(&at, format!("the value of ${name} is not known: twinx does not provide it"));
    }
    built
}

/// Where the first directive whose arguments use the variable is.
fn first_use<'a>(block: &'a [Directive], name: &str) -> Option<&'a str> {
    let ends = |r: &str| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let uses = |a: &str| a.match_indices('$').any(|(i, _)| match a[i + 1..].strip_prefix('{') {
        Some(b) => b.strip_prefix(name).is_some_and(|r| r.starts_with('}')),
        None => a[i + 1..].strip_prefix(name).is_some_and(ends),
    });
    block.iter().find_map(|d| if d.args.iter().any(|a| uses(a)) { Some(d.at.as_str()) } else { d.block.as_deref().and_then(|b| first_use(b, name)) })
}

fn build_main(main: &[Directive], prefix: &Path) -> Result<Config, String> {
    let built = build_levels(main, prefix);
    SKIPPED.with_borrow_mut(HashMap::clear);
    built
}

fn build_levels(main: &[Directive], prefix: &Path) -> Result<Config, String> {
    let skipped;
    let main = if crate::config::analyzing() { skipped = skip_unimplemented(main, Some(Context::Main))?; &skipped } else { main };
    let combined = Arc::new(Format { line: Template::parse(COMBINED)?, escape: Escape::Default });
    let formats = HashMap::from([("combined".to_string(), combined)]);
    let mut b = Builder { prefix, formats, logs: HashMap::new(), upstreams: HashMap::new(), zones: HashMap::new(), implicit: Implicit::default(), errors: Vec::new(), temp_paths: Vec::new(), location: String::new(), location_no_uri: false, listens: HashMap::new(), ssl_zones: HashMap::new(), limit_zones: Vec::new(), conn_zones: Vec::new(), ignored: Vec::new(), obsolete: Vec::new(), stream_formats: HashMap::new(), stream_maps: Vec::new(), stream_groups: Vec::new(), stream_conn_zones: Vec::new(), resolvers: HashMap::new(), thread_pools: thread_pools(main)? };
    let mut config = Config { daemon: true, pid: prefix.join("logs/nginx.pid"), rlimit_nofile: None, rlimit_core: None, priority: 0, cpu_affinity: None, master_process: true, shutdown_timeout: None, timer_resolution: Duration::ZERO, working_directory: None, env: Vec::new(), user: None, warnings: Vec::new(), ignored: Vec::new(), conflicts: Vec::new(), emerg_logs: Vec::new(), alert_logs: Vec::new(), notice_logs: Vec::new(), warn_logs: Vec::new(), logs: Vec::new(), connections: 512, workers: 1, temp_paths: Vec::new(), servers: Vec::new(), mail: Vec::new(), stream: Vec::new(), upstreams: Vec::new(), caches: Vec::new() };
    // Read first: the http block loads its certificates as it says.
    let inheritable = main.iter().find(|d| d.name == "ssl_object_cache_inheritable").map_or(Ok(true), |d| flag(d).map_err(|e| format!("{e} in {}", d.at)))?;
    crate::tls::new_configuration(inheritable);
    // So are the error logs, which the http block inherits wherever they are.
    for d in main.iter().filter(|d| d.name == "error_log") {
        b.check(d, MAIN)?;
        let log = b.error_log(d)?;
        b.errors.push(log);
    }
    // SAFETY: geteuid() always succeeds.
    let root = unsafe { libc::geteuid() } == 0;
    for (i, d) in main.iter().enumerate() {
        b.check(d, MAIN)?;
        if d.name == "user" && !root {
            // Whether it applies depends on how the server is started, not on the configuration.
            if !crate::config::analyzing() { config.warnings.push(format!("the \"user\" directive makes sense only if the master process runs with super-user privileges, ignored in {}", d.at)) }
            continue;
        }
        once(&main[..i], d)?;
        match d.name.as_str() {
            "daemon" => config.daemon = flag(d).map_err(|e| format!("{e} in {}", d.at))?,
            "pid" => config.pid = b.path(&d.args[0]),
            "worker_rlimit_core" => config.rlimit_core = Some(size(&d.args[0]).map_err(|_| format!("\"worker_rlimit_core\" directive invalid value in {}", d.at))?),
            "worker_priority" => {
                let (minus, digits) = match d.args[0].as_bytes().first() { Some(b'-') => (true, &d.args[0][1..]), Some(b'+') => (false, &d.args[0][1..]), _ => (false, &d.args[0][..]) };
                let n: i32 = digits.parse().ok().filter(|_| digits.bytes().all(|b| b.is_ascii_digit())).ok_or_else(|| format!("\"worker_priority\" directive invalid number in {}", d.at))?;
                config.priority = if minus { -n } else { n };
            }
            "master_process" => config.master_process = flag(d).map_err(|e| format!("{e} in {}", d.at))?,
            // Only checked: with atomic operations nginx makes no lock file, and twinx needs none.
            "lock_file" => {}
            // Only checked: they act on nginx's own ngx_debug_point() calls (stop or abort the
            // process on an internal error), which twinx has none of. An enum, as
            // ngx_conf_set_enum_slot reads it: in any case.
            "debug_points" if ["stop", "abort"].iter().any(|v| v.eq_ignore_ascii_case(&d.args[0])) => {}
            "debug_points" => return Err(format!("invalid value \"{}\" in {}", d.args[0], d.at)),
            // Only checked: regular expressions match the same with or without JIT.
            "pcre_jit" => _ = flag(d).map_err(|e| format!("{e} in {}", d.at))?,
            "worker_rlimit_nofile" => config.rlimit_nofile = Some(d.args[0].parse().map_err(|_| format!("invalid number in {}", d.at))?),
            // SAFETY: sysconf() only reads a system value.
            "worker_processes" if d.args[0] == "auto" => config.workers = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as usize,
            "worker_processes" => config.workers = d.args[0].parse::<u32>().map_err(|_| format!("invalid value \"{}\" in \"worker_processes\" directive in {}", d.args[0], d.at))? as usize,
            "worker_cpu_affinity" => config.cpu_affinity = Some(cpu_affinity(d)?),
            "load_module" => load_module(&main[..i], d, prefix)?,
            // Only checked: twinx serves no QUIC, so there is no packet to route to a worker (#814).
            "quic_bpf" => _ = flag(d).map_err(|e| format!("{e} in {}", d.at))?,
            "timer_resolution" => config.timer_resolution = millis(&d.args[0]).map_err(|e| format!("\"timer_resolution\" directive {e} in {}", d.at))?,
            "worker_shutdown_timeout" => config.shutdown_timeout = Some(millis(&d.args[0]).map_err(|e| format!("{e} in {}", d.at))?),
            "working_directory" => config.working_directory = Some(d.args[0].clone().into()),
            // Kept as written; nginx reads no more of it here either (ngx_set_env).
            "env" => config.env.push(d.args[0].clone()),
            "user" if crate::config::analyzing() => {}
            "user" => config.user = Some(user(d)?),
            "error_log" => {
                // Opened above, in the same order.
                let level = log_level(d)?;
                let file = b.errors[main[..i].iter().filter(|e| e.name == "error_log").count()].0.clone();
                config.emerg_logs.push(file.clone());
                if level.is_none_or(|l| l <= 6) { config.alert_logs.push(file.clone()) }
                if level.is_some_and(|l| l <= 3) { config.warn_logs.push(file.clone()) }
                if level.is_none_or(|l| l <= 2) { config.notice_logs.push(file) }
            }
            "events" => for (j, e) in d.block.iter().flatten().enumerate() {
                b.check(e, EVENTS)?;
                once(&d.block.as_deref().unwrap_or_default()[..j], e)?;
                match e.name.as_str() {
                    "worker_connections" => {
                        let n = Some(&e.args[0]).filter(|v| v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse().ok());
                        config.connections = n.filter(|&n| n <= isize::MAX as usize).ok_or_else(|| format!("invalid number \"{}\" in {}", e.args[0], e.at))?;
                    }
                    // Only checked: they tune how workers accept connections (one accept() or
                    // all pending, and whether workers take turns), not what a client gets;
                    // twinx's workers share the listening sockets through the kernel.
                    "multi_accept" | "accept_mutex" => { flag(e).map_err(|m| format!("{m} in {}", e.at))?; }
                    // Only checked: the wait of a worker that did not get the accept mutex, which
                    // twinx has no mutex for.
                    "accept_mutex_delay" => { millis(&e.args[0]).map_err(|m| format!("\"{}\" directive {m} in {}", e.name, e.at))?; }
                    // Only checked: epoll_events sizes the array of nginx's epoll_wait() and
                    // worker_aio_requests the Linux AIO ring of "aio on"; twinx has neither, and
                    // neither changes an answer. Numbers as ngx_atoi reads them: digits only.
                    "epoll_events" | "worker_aio_requests" => if !atoi(&e.args[0]) {
                        return Err(format!("\"{}\" directive invalid number in {}", e.name, e.at))
                    },
                    // The only method the reference nginx is built with on Linux (not poll or select); twinx uses its own.
                    // The reference nginx is not built --with-debug, so ngx_event_debug_connection
                    // only warns, with any argument (the address is read only under NGX_DEBUG),
                    // and no connection gets debug logging: twinx has no debug level to give it.
                    "debug_connection" => config.warnings.push(format!("\"debug_connection\" is ignored, you need to rebuild nginx using --with-debug option to enable it in {}", e.at)),
                    "use" if e.args[0] != "epoll" => return Err(format!("invalid event type \"{}\" in {}", e.args[0], e.at)),
                    _ => {}
                }
            },
            "http" => {
                let block = d.block.as_deref().unwrap_or_default();
                config.servers = b.http(block)?;
                config.upstreams = b.upstreams.values().cloned().collect();
                config.caches = b.zones.values().cloned().collect();
                config.ignored = std::mem::take(&mut b.ignored);
                config.warnings.append(&mut b.obsolete);
                config.conflicts = conflicting_names(block, &config.servers);
                hash_numbers(block)?;
                let names: Vec<Vec<String>> = block.iter().filter(|d| d.name == "server").map(block_server_names).collect();
                let sockets: Vec<Vec<(SocketAddr, bool)>> = config.servers.iter().map(|s| s.sockets.clone()).collect();
                config.warnings.extend(server_names_hash(block, &names, &sockets)?);
                variables_hash(block)?;
                config.warnings.extend(level_hashes(block)?);
                config.conflicts.extend(dropped_arrays(block));
                config.conflicts.extend(proxy_pass_slashes(block));
                // Not an error or a warning of nginx: only "twinx check" says it.
                if crate::config::analyzing() { config.conflicts.extend(location_order(block)) }
                config.conflicts.extend(skipped_try_files(block));
                if crate::config::analyzing() { config.conflicts.extend(fastcgi_traps(block)) }
            }
            "mail" => {
                config.mail = b.mail(d.block.as_deref().unwrap_or_default())?;
                config.warnings.append(&mut b.obsolete);
            }
            "stream" => {
                let block = d.block.as_deref().unwrap_or_default();
                config.stream = b.stream(block)?;
                hash_numbers(block)?;
                config.warnings.extend(map_hashes(block)?);
                variables_hash(block)?;
                let names: Vec<Vec<String>> = config.stream.iter()
                    .map(|s| if s.names.is_empty() && s.name_regexes.is_empty() { vec![String::new()] } else { s.names.clone() }).collect();
                let sockets: Vec<Vec<(SocketAddr, bool)>> = config.stream.iter()
                    .map(|s| s.listen.iter().map(|a| (*a, false)).chain(s.udp_listen.iter().map(|a| (*a, true))).collect()).collect();
                config.warnings.extend(server_names_hash(block, &names, &sockets)?);
                config.warnings.append(&mut b.obsolete);
            }
            _ => {}
        }
    }
    if !main.iter().any(|d| d.name == "events") { return Err("no \"events\" section in configuration".into()); }
    if root && config.user.is_none() && !crate::config::analyzing() { config.user = Some(default_user()?) }
    let mut listening: Vec<&SocketAddr> = config.servers.iter().flat_map(|s| &s.listen).chain(config.mail.iter().flat_map(|s| &s.listen)).chain(config.stream.iter().flat_map(|s| &s.listen)).collect();
    listening.sort();
    listening.dedup();
    let mut udp: Vec<&SocketAddr> = config.stream.iter().flat_map(|s| &s.udp_listen).collect();
    udp.sort();
    udp.dedup();
    listening.extend(udp);
    if config.connections < listening.len() + 1 { return Err(format!("{} worker_connections are not enough for {} listening sockets", config.connections, listening.len())); }
    config.temp_paths = b.temp_paths.into_iter().map(|t| t.0).collect();
    config.logs = b.logs.into_iter().collect();
    // As ngx_core_module_init_conf: one mask serves every worker, and the last one serves the rest.
    if let Some((false, masks)) = &config.cpu_affinity && masks.len() != 1 && masks.len() != config.workers {
        config.warnings.push("the number of \"worker_processes\" is not equal to the number of \"worker_cpu_affinity\" masks, using last mask for remaining worker processes".into());
    }
    Ok(config)
}

const FACILITIES: &[&str] = &["kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv", "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];

/// A syslog target: severity= counts only for access logs, an error log line goes with its own level.
fn syslog(params: &str, access: bool) -> Result<Arc<crate::log::Log>, String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is writable and its length is given.
    let host = (unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0).then(|| String::from_utf8_lossy(buf.split(|&b| b == 0).next().unwrap_or_default()).to_lowercase());
    let mut s = crate::log::Syslog { facility: 23, severity: access.then_some(6), tag: "nginx".into(), hostname: host };
    let mut server = None;
    for p in params.split_terminator(',') {
        let (name, value) = p.split_once('=').unwrap_or((p, ""));
        match name {
            "server" => server = Some(value),
            "facility" => s.facility = FACILITIES.iter().position(|f| *f == value).ok_or_else(|| format!("unknown syslog facility \"{value}\""))?,
            "severity" => s.severity = Some(LEVELS.iter().position(|l| *l == value).map(|i| 7 - i).ok_or_else(|| format!("unknown syslog severity \"{value}\""))?).filter(|_| access).or(s.severity),
            "tag" if value.len() > 32 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => return Err(format!("syslog \"tag\" {}", if value.len() > 32 { "length exceeds 32" } else { "only allows alphanumeric characters and underscore" })),
            "tag" => s.tag = value.to_string(),
            "nohostname" => s.hostname = None,
            _ => return Err(format!("unknown syslog parameter \"{p}\"")),
        }
    }
    let server = server.ok_or("no syslog server specified")?;
    let named = if server.rsplit_once(':').is_some_and(|(h, _)| !h.contains(':') || h.ends_with(']')) { server.to_string() } else { format!("{server}:514") };
    // Read for checking and explaining, nothing is resolved and the log goes nowhere.
    let file = if crate::config::analyzing() { File::open("/dev/null").map_err(|e| e.to_string())? } else { connect(&named).ok_or_else(|| format!("host not found in \"{server}\""))? };
    Ok(Arc::new(crate::log::Log { file, syslog: Some(s) }))
}

fn connect(server: &str) -> Option<File> {
    use std::net::ToSocketAddrs;
    let addr = server.to_socket_addrs().ok()?.next()?;
    let socket = std::net::UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.connect(addr).ok()?;
    Some(File::from(std::os::fd::OwnedFd::from(socket)))
}

/// The level an error_log directive names, if any. A debug_* word, which only a build with
/// debug support writes for, reads as debug.
fn log_level(d: &Directive) -> Result<Option<usize>, String> {
    const DEBUG: &[&str] = &["debug_core", "debug_alloc", "debug_mutex", "debug_event", "debug_http", "debug_mail", "debug_stream"];
    let (mut level, mut debug) = (None, false);
    for a in &d.args[1..] {
        if let Some(l) = LEVELS.iter().position(|v| v == a) {
            if level.is_some() || debug { return Err(format!("duplicate log level \"{a}\" in {}", d.at)); }
            level = Some(l);
        } else if DEBUG.contains(&a.as_str()) && level.is_none() {
            debug = true;
        } else {
            return Err(format!("invalid log level \"{a}\" in {}", d.at));
        }
    }
    Ok(level.or(debug.then_some(0)))
}

/// The blocks that hold entries, not directives, and so are not looked into for what twinx does
/// not implement. They are the directives that, in nginx 1.30.6, parse their own block by setting
/// cf->handler: types (ngx_http_core_type), map, geo and split_clients in http and in stream
/// (ngx_http_map, ngx_stream_map, ngx_http_geo, ngx_stream_geo, ngx_http_split_clients,
/// ngx_stream_split_clients) and charset_map (ngx_http_charset_map).
const DATA_BLOCKS: [&str; 5] = ["types", "map", "geo", "split_clients", "charset_map"];

/// Read for checking and explaining, leaves out each directive that twinx does not implement,
/// with everything inside it, and notes it: as not implemented if nginx has it, as Lua if
/// lua-nginx-module has it (LUA_DIRECTIVES), and as unknown otherwise. Serving stops at it as
/// not implemented if nginx has it, and as unknown otherwise.
/// One that nginx has is first refused, as nginx refuses it, where nginx does not allow it.
/// `ctx` is where `block` is, if it is somewhere nginx reads directives.
fn skip_unimplemented(block: &[Directive], ctx: Option<Context>) -> Result<Vec<Directive>, String> {
    // Allocated, so that its address names the block among those kept in SKIPPED.
    let mut out = Vec::with_capacity(block.len());
    let mut kept = Vec::new();
    let level = ctx.and_then(|c| Some(match c {
        Context::Http => "http",
        Context::HttpServer => "server",
        Context::HttpLocation => "location",
        Context::HttpServerIf | Context::HttpLocationIf => "if",
        Context::HttpLimitExcept => "limit_except",
        _ => return None,
    }));
    for d in block {
        if !DIRECTIVES.iter().any(|s| s.0 == d.name) {
            let name = &d.name;
            if ctx.is_some_and(|c| !nginx_allows(name, c)) {
                return Err(format!("\"{name}\" directive is not allowed here in {}", d.at));
            }
            if !nginx_takes(name, d.args.len()) {
                return Err(format!("invalid number of arguments in \"{name}\" directive in {}", d.at));
            }
            if nginx_has(name) {
                if let Some(level) = level {
                    let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                    kept.push(Skipped { name: name.clone(), args: d.args.clone(), file: file.into(), line, level });
                }
            }
            crate::config::note(&d.at, unimplemented(name));
            // A variable it defines is known, with its value unknown, as in nginx it is defined.
            if let Some(var) = defined_variable(d) {
                crate::vars::add_user(var);
                crate::config::note(&d.at, format!("the value of ${var} (\"{name}\") is not known"));
            }
            // What is inside a block twinx does not read, as stream and mail, is still refused
            // where nginx refuses it, and noted.
            // Only a block nginx reads directives in: one from a third-party module may hold data.
            if let (Some(inner), Some(inner_ctx)) = (d.block.as_deref(), ctx.and_then(|c| inner_context(c, name))) {
                check_unread(inner, Some(inner_ctx))?;
                if inner_ctx == Context::Stream {
                    check_stream_variables(inner)?;
                }
            }
            continue;
        }
        let inner_ctx = ctx.and_then(|c| inner_context(c, &d.name));
        let inner = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&d.name.as_str())).map(|b| skip_unimplemented(b, inner_ctx)).transpose()?;
        out.push(Directive { name: d.name.clone(), args: d.args.clone(), block: inner.or_else(|| d.block.clone()), at: d.at.clone() });
    }
    if !kept.is_empty() { SKIPPED.with_borrow_mut(|t| t.insert(out.as_ptr() as usize, kept)); }
    Ok(out)
}

/// The note for a directive twinx leaves out: as not implemented if nginx has it, as Lua if
/// lua-nginx-module has it (LUA_DIRECTIVES), and as unknown otherwise.
fn unimplemented(name: &str) -> String {
    if nginx_has(name) {
        not_implemented(name)
    } else if NOT_BUILT.contains(&name) {
        format!("unknown directive \"{name}\"")
    } else if LUA_DIRECTIVES.iter().any(|l| l.0 == name) {
        format!("\"{name}\" is Lua (lua-nginx-module), which twinx does not run")
    } else {
        format!("unknown directive \"{name}\", perhaps from a third-party module")
    }
}

/// The message for a directive nginx has that twinx does not implement, the same in checking
/// and in serving.
fn not_implemented(name: &str) -> String {
    let lacks = |n: &&str| name == *n || n.strip_suffix('*').is_some_and(|start| name.starts_with(start));
    match LACKS.iter().find(|l| l.0.iter().any(lacks)) {
        Some((_, needs)) => format!("\"{name}\" directive is not supported by twinx: it needs {needs}"),
        None => format!("\"{name}\" directive is not implemented by twinx"),
    }
}

/// Directives nginx has that need what twinx does not have, a C library or OpenSSL, with what
/// each needs (#814). A name ending in `*` stands for every name it starts.
const LACKS: &[(&[&str], &str)] = &[
    (&["xslt_*", "xml_entities"], "libxslt"),
    (&["image_filter*"], "libgd"),
    (&["ssl_engine"], "an OpenSSL ENGINE"),
    (&["ssl_ech_file"], "ECH keys"),
];

/// Directives in nginx's source whose modules the reference nginx 1.30.6 is not built with: perl
/// and degradation are left out of its build, and the event modules are not of Linux. nginx
/// answers each as unknown, and so does twinx (#814).
const NOT_BUILT: &[&str] = &[
    "acceptex_read", "degradation", "degrade", "devpoll_changes", "devpoll_events", "eventport_events", "iocp_threads",
    "kqueue_changes", "kqueue_events", "perl", "perl_modules", "perl_require", "perl_set", "post_acceptex",
];

/// Checks `load_module`, given the directives of the main context before it, as nginx 1.30.6's
/// ngx_load_module does: it must come before the blocks that use modules, the file, under the
/// prefix, must be one dlopen() can open, and a module is loaded once. twinx has the modules it
/// carries built in and loads nothing, so an accepted `load_module` has no effect: a directive
/// of a module twinx lacks is still refused where it is used. Of dlopen()'s checks, those that
/// take no loading are made, with glibc's text: whether the file is there, can be read and
/// starts as an ELF file; whether it is an nginx module would take loading it. A file that is
/// not there fails as in nginx, so a host that runs twinx in nginx's place needs the modules
/// its configuration names installed, as the judge's twinx image keeps them (#1018).
fn load_module(before: &[Directive], d: &Directive, prefix: &Path) -> Result<(), String> {
    let file = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let name = file(&d.args[0]);
    if before.iter().any(|b| ["events", "http", "mail", "stream"].contains(&b.name.as_str())) {
        return Err(format!("\"load_module\" directive is specified too late in {}", d.at));
    }
    let full = prefix.join(&d.args[0]);
    let text = |e: std::io::Error| e.to_string().split(" (os error").next().unwrap_or_default().to_string();
    let header = std::fs::File::open(&full).map_err(|e| format!("cannot open shared object file: {}", text(e))).and_then(|f| {
        let mut head = Vec::with_capacity(64);
        std::io::Read::read_to_end(&mut std::io::Read::take(f, 64), &mut head).map_err(|e| format!("cannot read file data: {}", text(e)))?;
        match head.len() {
            0..64 => Err("file too short".to_string()),
            _ if !head.starts_with(b"\x7fELF") => Err("invalid ELF header".to_string()),
            _ => Ok(()),
        }
    });
    if let Err(e) = header {
        let full = full.display();
        return Err(format!("dlopen() \"{full}\" failed ({full}: {e}) in {}", d.at));
    }
    if before.iter().any(|b| b.name == "load_module" && file(&b.args[0]) == name) {
        return Err(format!("module \"{}\" is already loaded in {}", name.trim_end_matches(".so"), d.at));
    }
    Ok(())
}

/// Reads, for checking and explaining, a block that twinx leaves out as a whole, as stream and
/// mail: each directive in it is refused where nginx does not allow it or by its argument count,
/// as nginx refuses it, and is noted, whether or not twinx has one of that name in http. Only the
/// blocks nginx reads directives in are looked into, not the entries of a data block. `ctx` is
/// where `block` is, if nginx reads directives there.
fn check_unread(block: &[Directive], ctx: Option<Context>) -> Result<(), String> {
    for d in block {
        let name = &d.name;
        if ctx.is_some_and(|c| !nginx_allows(name, c)) {
            return Err(format!("\"{name}\" directive is not allowed here in {}", d.at));
        }
        if !nginx_takes(name, d.args.len()) {
            return Err(format!("invalid number of arguments in \"{name}\" directive in {}", d.at));
        }
        crate::config::note(&d.at, unimplemented(name));
        if let (Some(inner), Some(inner_ctx)) = (d.block.as_deref(), ctx.and_then(|c| inner_context(c, name))) {
            check_unread(inner, Some(inner_ctx))?;
        }
    }
    Ok(())
}

/// Refuses a variable that a stream block uses and nginx 1.30.6 does not know there, as
/// ngx_stream_variables_init_vars refuses it once the block is read: one is known if nginx has it
/// in stream (crate::vars::nginx_has) or if the block defines it, anywhere in it, with set, map,
/// geo, split_clients or a named capture of a regex, as these are registered while the block is
/// parsed. Only the arguments nginx compiles for variables are looked at; one a directive takes as
/// a plain string is left alone.
fn check_stream_variables(block: &[Directive]) -> Result<(), String> {
    let mut defined = Vec::new();
    stream_defined(block, &mut defined);
    let mut used = Vec::new();
    stream_used(block, &mut used);
    for (name, at) in used {
        let lower = name.to_ascii_lowercase();
        if !crate::vars::nginx_has(&lower, "stream") && !defined.contains(&lower) {
            return Err(format!("unknown \"{name}\" variable in {at}"));
        }
    }
    Ok(())
}

/// The variables a stream block defines: with set, map, geo and split_clients, and by the named
/// captures of a regex in a map entry or in server_name.
fn stream_defined(block: &[Directive], out: &mut Vec<String>) {
    for d in block {
        let var = match (d.name.as_str(), d.args.len()) {
            ("set", 2) | ("geo", 1) => d.args.first(),
            ("map" | "split_clients" | "geo", 2) => d.args.get(1),
            _ => None,
        };
        if let Some(v) = var.and_then(|v| v.strip_prefix('$')) {
            out.push(v.to_ascii_lowercase());
        }
        let regexes: Vec<&str> = match d.name.as_str() {
            "map" => d.block.iter().flatten().map(|e| e.name.as_str()).collect(),
            "server_name" => d.args.iter().map(String::as_str).collect(),
            _ => Vec::new(),
        };
        for r in regexes.into_iter().filter_map(|r| r.strip_prefix('~')) {
            named_captures(r, out);
        }
        if !DATA_BLOCKS.contains(&d.name.as_str()) {
            if let Some(inner) = &d.block { stream_defined(inner, out); }
        }
    }
}

/// The names of the named captures of a PCRE regex: (?<name>...), (?'name'...) and (?P<name>...).
fn named_captures(regex: &str, out: &mut Vec<String>) {
    let b = regex.as_bytes();
    for i in 0..b.len() {
        if b[i] != b'(' || b.get(i + 1) != Some(&b'?') { continue; }
        let mut j = i + 2;
        if b.get(j) == Some(&b'P') { j += 1; }
        let close = match b.get(j) { Some(b'<') => b'>', Some(b'\'') => b'\'', _ => continue };
        let start = j + 1;
        let len = b[start..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
        if len > 0 && b.get(start + len) == Some(&close) {
            out.push(regex[start..start + len].to_ascii_lowercase());
        }
    }
}

/// The variables a stream block uses, with where, in the arguments that nginx 1.30.6 compiles
/// for variables: the complex values of set, map (its source and the values of its entries),
/// split_clients, return, pass, limit_conn_zone, hash, proxy_pass, proxy_bind, the proxy_ and
/// ssl_ certificates, proxy_ssl_name and the proxy rates; the source of geo; the path and the
/// if= condition of access_log; and the format of log_format.
fn stream_used<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, &'a str)>) {
    for d in block {
        let a = &d.args;
        let args: Vec<&str> = match d.name.as_str() {
            "set" => a.get(1).into_iter().map(String::as_str).collect(),
            "map" | "split_clients" | "return" | "pass" | "limit_conn_zone" | "hash" | "proxy_pass" | "ssl_certificate"
            | "ssl_certificate_key" | "proxy_ssl_certificate" | "proxy_ssl_certificate_key" | "proxy_ssl_name"
            | "proxy_upload_rate" | "proxy_download_rate" => a.first().into_iter().map(String::as_str).collect(),
            "proxy_bind" => a.first().filter(|v| *v != "off").into_iter().map(String::as_str).collect(),
            "geo" if a.len() == 2 => {
                // The source is a variable name after "$", as ngx_stream_geo_block takes it.
                if let Some(name) = a[0].strip_prefix('$') { out.push((name, &d.at)); }
                Vec::new()
            }
            "access_log" if a.first().is_some_and(|p| p != "off") => {
                let cond = a.iter().skip(2).filter_map(|v| v.strip_prefix("if="));
                std::iter::once(a[0].as_str()).chain(cond).collect()
            }
            "log_format" => a.iter().skip(1).filter(|v| !v.starts_with("escape=")).map(String::as_str).collect(),
            _ => Vec::new(),
        };
        for arg in args { script_variables(arg, &d.at, out); }
        match (d.name.as_str(), &d.block) {
            ("map", Some(entries)) => {
                for e in entries.iter().filter(|e| !matches!(e.name.as_str(), "hostnames" | "volatile" | "include")) {
                    if let Some(v) = e.args.first() { script_variables(v, &e.at, out); }
                }
            }
            (name, Some(inner)) if !DATA_BLOCKS.contains(&name) => stream_used(inner, out),
            _ => {}
        }
    }
}

/// The variable names in a value, as ngx_stream_script_compile reads them: "$" and then a name of
/// letters, digits and "_", or one in braces; "$1" to "$9" are captures, not variables.
fn script_variables<'a>(value: &'a str, at: &'a str, out: &mut Vec<(&'a str, &'a str)>) {
    let b = value.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' { i += 1; continue; }
        i += 1;
        if b.get(i).is_some_and(|c| (b'1'..=b'9').contains(c)) { i += 1; continue; }
        let bracket = b.get(i) == Some(&b'{');
        if bracket { i += 1; }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
        if i > start { out.push((&value[start..i], at)); }
        if bracket && b.get(i) == Some(&b'}') { i += 1; }
    }
}

/// Where the directives in the block of `name` are, for a block at `ctx`, as nginx 1.30.6 sets
/// cf->cmd_type for them; None for a block nginx does not have there.
fn inner_context(ctx: Context, name: &str) -> Option<Context> {
    use Context::*;
    Some(match (ctx, name) {
        (Main, "events") => Events,
        (Main, "http") => Http,
        (Main, "stream") => Stream,
        (Main, "mail") => Mail,
        (Http, "server") => HttpServer,
        (Http, "upstream") => HttpUpstream,
        (HttpServer | HttpLocation, "location") => HttpLocation,
        (HttpServer, "if") => HttpServerIf,
        (HttpLocation, "if") => HttpLocationIf,
        (HttpLocation, "limit_except") => HttpLimitExcept,
        (Stream, "server") => StreamServer,
        (Stream, "upstream") => StreamUpstream,
        (Mail, "server") => MailServer,
        _ => return None,
    })
}

/// Whether nginx allows a directive it has at `ctx`, in any module that has it. One nginx does
/// not have is left to be noted as unknown.
fn nginx_allows(name: &str, ctx: Context) -> bool {
    let mut named = nginx_named(name).peekable();
    named.peek().is_none() || named.any(|d| d.contexts.iter().any(|&c| c == ctx || c == Context::Any))
}

/// Whether nginx takes this number of arguments for a directive, in any module that has it, as
/// ngx_conf_handler checks it. One nginx does not have takes any number.
fn nginx_takes(name: &str, n: usize) -> bool {
    let mut named = nginx_named(name).peekable();
    named.peek().is_none() || named.any(|d| match d.args {
        Args::Counts(counts) => counts.iter().any(|&c| usize::from(c) == n),
        Args::Flag => n == 1,
        Args::OneOrMore => n >= 1,
        Args::TwoOrMore => n >= 2,
        Args::Any => true,
    })
}

/// The variable a directive defines, for one that twinx leaves out: perl_set, js_set and
/// set_by_lua.
fn defined_variable(d: &Directive) -> Option<&str> {
    let arg = match d.name.as_str() {
        "perl_set" | "js_set" | "set_by_lua" | "set_by_lua_block" | "set_by_lua_file" => d.args.first(),
        _ => None,
    }?;
    let name = arg.strip_prefix('$')?;
    let name = name.strip_prefix('{').and_then(|n| n.strip_suffix('}')).unwrap_or(name);
    (!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')).then_some(name)
}

/// Whether nginx has a directive of this name, in any module the reference nginx is built with.
fn nginx_has(name: &str) -> bool {
    !NOT_BUILT.contains(&name) && NGINX_DIRECTIVES.binary_search_by(|d| d.name.cmp(name)).is_ok()
}

/// nginx's directives of this name, in the modules the reference nginx is built with.
fn nginx_named(name: &str) -> impl Iterator<Item = &'static crate::nginx_directives::Directive> + '_ {
    NGINX_DIRECTIVES.iter().filter(move |d| d.name == name && !NOT_BUILT.contains(&name))
}

impl Builder<'_> {
    /// One resolver per `resolver` directive, so everything inheriting it shares its cache, as in nginx:
    /// upstreams that resolve the same name with the http level resolver ask once and see the same answer.
    fn resolver(&mut self, d: &Directive) -> Result<Arc<Resolver>, String> {
        let key = std::ptr::from_ref(d) as usize;
        if let Some(r) = self.resolvers.get(&key) { return Ok(r.clone()) }
        let r = Arc::new(Resolver::parse(&d.args, &d.at)?);
        self.resolvers.insert(key, r.clone());
        Ok(r)
    }

    fn mail(&mut self, block: &[Directive]) -> Result<Vec<Arc<crate::mail::Server>>, String> {
        use crate::mail::{Protocol, Starttls};
        let top = self.mail_level(block, MAIL, MailLevel::default())?;
        let mut servers = Vec::new();
        let mut seen: Vec<SocketAddr> = Vec::new();
        for d in block.iter().filter(|d| d.name == "server") {
            let inner = d.block.as_deref().unwrap_or_default();
            let l = self.mail_level(inner, MSRV, top.clone())?;
            let mut listen = Vec::new();
            let mut guessed = None;
            let (mut ssl, mut ssl_at, mut proxy_protocol) = (Vec::new(), None, Vec::new());
            for e in inner.iter().filter(|e| e.name == "listen") {
                if let Some(p) = e.args[1..].iter().find(|p| !["bind", "ssl", "proxy_protocol"].contains(&p.as_str())) {
                    let known = ["ipv6only=on", "ipv6only=on", "ipv6only=off", "so_keepalive=on", "so_keepalive=off"].contains(&p.as_str()) || ["backlog=", "rcvbuf=", "sndbuf=", "so_keepalive=", "multipath"].iter().any(|k| p.starts_with(k));
                    return Err(if known { format!("the \"{p}\" parameter of \"listen\" is not implemented by twinx in {}", e.at) } else { format!("invalid parameter \"{p}\" in {}", e.at) });
                }
                let addr = listen_addr(&e.args[0]).map_err(|m| format!("{m} in {}", e.at))?;
                if seen.contains(&addr) { return Err(format!("duplicate \"{addr}\" address and port pair in {}", e.at)) }
                seen.push(addr);
                listen.push(addr);
                if e.args[1..].iter().any(|p| p == "ssl") { ssl.push(addr); ssl_at.get_or_insert_with(|| e.at.clone()); }
                if e.args[1..].iter().any(|p| p == "proxy_protocol") { proxy_protocol.push(addr) }
                if guessed.is_none() { guessed = Protocol::by_port(addr.port()) }
            }
            if listen.is_empty() { return Err(format!("no \"listen\" is defined for server in {}", d.at)) }
            let protocol = l.protocol.or(guessed).ok_or_else(|| format!("unknown mail protocol for server in {}", d.at))?;
            if l.auth_http.is_none() { return Err(format!("no \"auth_http\" is defined for server in {}", d.at)) }
            let i = protocol as usize;
            let caps = l.capabilities[i].clone().unwrap_or_else(|| protocol.default_capabilities());
            let name = l.server_name.clone().unwrap_or_else(|| crate::vars::hostname().to_lowercase());
            let mut server = crate::mail::Server::new(listen, protocol, name, &caps, l.auth[i].unwrap_or_else(|| protocol.default_auth()));
            server.timeout = l.timeout;
            server.proxy_timeout = l.proxy_timeout;
            server.pass_error_message = l.pass_error_message;
            server.max_errors = l.max_errors;
            (server.proxy_protocol, server.send_proxy_protocol, server.smtp_auth, server.xclient) = (proxy_protocol, l.proxy_protocol, l.smtp_auth, l.xclient);
            server.auth_http_headers = l.auth_http_headers.clone().unwrap_or_default();
            server.real_ip_from = l.real_ip_from.clone().unwrap_or_default();
            server.resolver = l.resolver.clone().map(|r| (r, l.resolver_timeout));
            server.client_buffer = l.client_buffer;
            (server.imap_client_buffer, server.proxy_buffer, server.auth_http_timeout) = (l.imap_client_buffer, l.proxy_buffer, l.auth_http_timeout);
            server.greeting_delay = l.greeting_delay;
            if let Some((host, uri)) = l.auth_http.as_deref().and_then(crate::mail::AuthHttp::parse).filter(|_| !crate::config::analyzing()) {
                server.auth_http = self::listen(&host).ok().map(|addr| crate::mail::AuthHttp { addr, host, uri });
            }
            server.error_log = l.error_log.clone().unwrap_or_else(|| self.errors.clone());
            server.starttls = l.starttls.as_ref().map_or(Starttls::Off, |s| s.0);
            let starttls = l.starttls.as_ref().filter(|s| s.0 != Starttls::Off).map(|s| ("starttls", &s.1));
            if let Some((mode, at)) = ssl_at.as_ref().map(|at| ("listen ... ssl", at)).or(starttls) {
                if l.certificates.is_empty() { return Err(format!("no \"ssl_certificate\" is defined for the \"{mode}\" directive in {at}")) }
                if [1, 2].contains(&l.verify) && l.client_certificate.is_none() && l.trusted_certificate.is_none() { return Err("no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client".into()) }
                // nginx reads the DH parameters of a server that does TLS when it starts.
                if let Some(file) = l.dhparam.as_ref().filter(|_| !crate::config::analyzing()) {
                    crate::tls::dhparam(file)?;
                }
            }
            (server.ssl, server.verify, server.pass_client_cert) = (ssl, l.verify, l.pass_client_cert);
            if !l.certificates.is_empty() && !crate::config::analyzing() {
                let keys = &l.keys;
                if keys.len() < l.certificates.len() { return Err(format!("no \"ssl_certificate_key\" is defined for certificate \"{}\" in {}", l.certificates[keys.len()].0.display(), l.certificates[keys.len()].1)) }
                let files: Vec<(&Path, &Path)> = l.certificates.iter().zip(keys).map(|(c, k)| (c.0.as_path(), k.as_path())).collect();
                let client_ca = l.client_certificate.as_ref().filter(|_| l.verify > 0);
                let trust: Vec<&Path> = [l.trusted_certificate.as_ref(), client_ca].into_iter().flatten().map(PathBuf::as_path).collect();
                // nginx reads the CRL only for a server that verifies clients.
                let mut options = crate::tls::Options { verify: l.verify > 0, sessions: l.sessions.clone(), compress: l.compress, ciphers: None, protocols: l.protocols, prefer: l.prefer, curves: l.curves.clone(), crl: l.crl.clone().filter(|_| l.verify > 0), depth: l.depth, ocsp: None, ticket_keys: l.ticket_keys.clone(), stapling: None, client_ca: l.client_certificate.clone(), tls13: None };
                if let Some((list, at)) = &l.ciphers {
                    crate::tls::server_ciphers(list, l.protocols).map_err(|e| format!("{e} in {at}"))?;
                    options.ciphers = Some(list.clone());
                }
                let extra = server_conf_commands("ssl_conf_command", &l.conf_commands, &mut options)?;
                let files: Vec<(&Path, &Path)> = files.into_iter().chain(extra[0].iter().zip(&extra[1]).map(|(c, k)| (c.as_path(), k.as_path()))).collect();
                server.tls = Some(Arc::new(crate::tls::server((&files, l.password_file.as_deref()), None, &trust, options)?.with_alpn(protocol.alpn())));
            }
            servers.push(Arc::new(server));
        }
        Ok(servers)
    }

    fn stream(&mut self, block: &[Directive]) -> Result<Vec<Arc<crate::stream_proxy::Server>>, String> {
        check_stream_variables(block)?;
        let maps: Vec<&Directive> = block.iter().filter(|d| d.name == "map" && stream_reads(d, STREAM)).collect();
        let geos: Vec<&Directive> = block.iter().filter(|d| d.name == "geo" && stream_reads(d, STREAM)).collect();
        let splits: Vec<&Directive> = block.iter().filter(|d| d.name == "split_clients" && stream_reads(d, STREAM)).collect();
        let geo_names = geos.iter().filter_map(|d| d.args.last()?.strip_prefix('$'));
        let split_names = splits.iter().filter_map(|d| d.args.get(1)?.strip_prefix('$'));
        self.stream_maps = maps.iter().filter_map(|d| d.args.get(1)?.strip_prefix('$')).chain(geo_names).chain(split_names).map(str::to_ascii_lowercase).collect();
        for e in maps.iter().flat_map(|d| d.block.iter().flatten()) {
            if let Some(r) = e.name.strip_prefix('~') { named_captures(r, &mut self.stream_maps) }
        }
        let servers = block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten());
        for n in servers.filter(|e| e.name == "server_name").flat_map(|e| &e.args) {
            if let Some(r) = n.strip_prefix('~') { named_captures(r, &mut self.stream_maps) }
        }
        for d in block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten()).filter(|e| e.name == "set" && e.args.len() == 2) {
            let name = d.args[0].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[0], d.at))?;
            if crate::stream_proxy::VARIABLES.contains(&name.to_ascii_lowercase().as_str()) || crate::geoip::VARIABLES.iter().any(|v| v.eq_ignore_ascii_case(name)) { return Err(format!("the duplicate \"{name}\" variable in {}", d.at)) }
            self.stream_maps.push(name.to_string());
        }
        self.stream_maps.iter_mut().for_each(|n| n.make_ascii_lowercase());
        let mut parsed = crate::stream_proxy::Maps::default();
        for d in geos {
            let (name, geo) = crate::geo::parse(&d.args[d.args.len() - 1..], d.block.as_deref().unwrap_or_default(), &d.at, true)?;
            let source = match d.args.len() {
                2 => match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => Some(pieces),
                    Err(n) => { stream_unimplemented(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))?; continue }
                },
                _ => None,
            };
            parsed.1.push((name.to_ascii_lowercase(), source, geo));
        }
        for d in splits {
            let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
            let parts = crate::split::parts(d.block.as_deref().unwrap_or_default(), &d.at)?;
            match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                Ok(source) => parsed.2.push((name.to_ascii_lowercase(), source, parts)),
                Err(n) => stream_unimplemented(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))?,
            }
        }
        for d in maps {
            let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
            let names = self.stream_maps.clone();
            let unknown = std::cell::RefCell::new(None);
            let template = |v: &str| crate::stream_proxy::template_with(v, &names).map_err(|n| { unknown.borrow_mut().get_or_insert(n); String::new() });
            match crate::map::parse(&d.args[0], d.block.as_deref().unwrap_or_default(), &template) {
                Ok(map) => parsed.0.push((name.to_ascii_lowercase(), map)),
                Err(_) if let Some(n) = unknown.take() => stream_unimplemented(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))?,
                Err(e) => return Err(if e.contains(" in ") { e } else { format!("{e} in {}", d.at) }),
            }
        }
        for d in block.iter().filter(|d| d.name == "limit_conn_zone" && stream_reads(d, STREAM)) {
            self.check(d, STREAM)?;
            if let Err(n) = crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) { stream_unimplemented(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))? }
        }
        let names = self.stream_maps.clone();
        self.stream_conn_zones = crate::limit::declare_conn_with(block, 8 * page_size(), "stream limit_conn", |k| Ok(crate::stream_proxy::template_with(k, &names).unwrap_or_default()))?;
        let mut zones: HashMap<String, u64> = HashMap::new();
        for d in block.iter().filter(|d| d.name == "upstream" && stream_reads(d, STREAM)) {
            self.check(d, STREAM)?;
            if self.stream_groups.iter().any(|g| g.name.eq_ignore_ascii_case(&d.args[0])) { return Err(format!("duplicate upstream \"{}\" in {}", d.args[0], d.at)) }
            let inner = d.block.as_deref().unwrap_or_default();
            let mut peers = Vec::new();
            let mut balance = crate::stream_proxy::Balance::RoundRobin;
            let mut hashed = false;
            let mut shared = false;
            let mut zone = None;
            let mut resolving = Vec::new();
            let mut stream_resolver = None;
            let mut resolver = None;
            let mut resolver_timeout = Duration::from_secs(30);
            for e in inner {
                if e.name == "resolver" || e.name == "resolver_timeout" {
                    self.check(e, SUPS)?;
                    let at = |m: String| format!("{m} in {}", e.at);
                    if e.name == "resolver_timeout" { resolver_timeout = seconds(&e.args[0]).map_err(at)? } else { resolver = Some(self.resolver(e).map_err(at)?) }
                    continue
                }
                if e.name == "hash" {
                    if !nginx_takes(&e.name, e.args.len()) { return Err(format!("invalid number of arguments in \"hash\" directive in {}", e.at)) }
                    let consistent = match e.args.get(1).map(String::as_str) {
                        None => false,
                        Some("consistent") => true,
                        Some(a) => return Err(format!("invalid parameter \"{a}\" in {}", e.at)),
                    };
                    let key = match crate::stream_proxy::template_with(&e.args[0], &self.stream_maps) {
                        Ok(key) => key,
                        Err(n) => { stream_unimplemented(&e.at, format!("the value of ${n} is not known: twinx does not provide it"))?; Vec::new() }
                    };
                    balance = if consistent { crate::stream_proxy::Balance::Consistent(key, Vec::new()) } else { crate::stream_proxy::Balance::Hash(key) };
                    hashed = true;
                    continue
                }
                if e.name == "random" {
                    if !nginx_takes(&e.name, e.args.len()) { return Err(format!("invalid number of arguments in \"random\" directive in {}", e.at)) }
                    if let Some(a) = e.args.first().filter(|a| *a != "two").or_else(|| e.args.get(1).filter(|a| *a != "least_conn")) { return Err(format!("invalid parameter \"{a}\" in {}", e.at)) }
                    balance = crate::stream_proxy::Balance::Random(!e.args.is_empty());
                    hashed = true;
                    continue
                }
                if e.name == "zone" {
                    if !nginx_takes(&e.name, e.args.len()) { return Err(format!("invalid number of arguments in \"zone\" directive in {}", e.at)) }
                    let size = match e.args.get(1) {
                        None => 0,
                        Some(a) => {
                            let n = size(a).map_err(|_| format!("invalid zone size \"{a}\" in {}", e.at))?;
                            if n < 8 * page_size() { return Err(format!("zone \"{}\" is too small in {}", e.args[0], e.at)) }
                            n
                        }
                    };
                    let declared = zones.entry(e.args[0].clone()).or_insert(size);
                    if *declared == 0 { *declared = size }
                    if size != 0 && *declared != size { return Err(format!("the size {size} of shared memory zone \"{}\" conflicts with already declared size {declared} in {}", e.args[0], e.at)) }
                    shared = true;
                    zone = Some(e.args[0].clone());
                    continue
                }
                if e.name == "least_conn" {
                    if !nginx_takes(&e.name, e.args.len()) { return Err(format!("invalid number of arguments in \"least_conn\" directive in {}", e.at)) }
                    balance = crate::stream_proxy::Balance::LeastConn;
                    hashed = false;
                    continue
                }
                if e.name == "server" && hashed && e.args.iter().skip(1).any(|a| a == "backup") { return Err(format!("balancing method does not support parameter \"backup\" in {}", e.at)) }
                if e.name != "server" {
                    check_unread(std::slice::from_ref(e), Some(Context::StreamUpstream))?;
                    stream_unimplemented(&e.at, not_implemented(&e.name))?;
                    continue
                }
                self.check(e, SUPS)?;
                match stream_peer(&e.args) {
                    Ok(Ok((p, None))) => peers.push(p),
                    Ok(Ok((peer, Some((host, port, service))))) => resolving.push((crate::stream_proxy::Resolving { peer, host, port, service }, e.at.clone())),
                    Ok(Err(m)) => stream_unimplemented(&e.at, m)?,
                    Err(m) => return Err(format!("{m} in {}", e.at)),
                }
            }
            if let Some((_, at)) = resolving.first() {
                if !shared { return Err(format!("resolving names at run time requires upstream \"{}\" in {at} to be in shared memory", d.args[0])) }
                let resolver = match resolver {
                    Some(r) => Some(r),
                    None => block.iter().rfind(|r| r.name == "resolver" && r.args != ["off"]).map(|r| self.resolver(r).map_err(|m| format!("{m} in {}", r.at))).transpose()?,
                };
                if let Some(t) = block.iter().rfind(|r| r.name == "resolver_timeout").filter(|_| !inner.iter().any(|e| e.name == "resolver_timeout")) { resolver_timeout = seconds(&t.args[0]).map_err(|m| format!("{m} in {}", t.at))? }
                let Some(resolver) = resolver else { return Err(format!("no resolver defined to resolve names at run time in upstream \"{}\" in {at}", d.args[0])) };
                stream_resolver = Some((resolver, resolver_timeout));
            }
            if peers.is_empty() && resolving.is_empty() && !crate::config::analyzing() && !inner.iter().any(|e| e.name == "server") { return Err(format!("no servers are inside upstream in {}", d.at)) }
            if let crate::stream_proxy::Balance::Consistent(_, points) = &mut balance { *points = crate::stream_proxy::points(&peers) }
            let mut group = crate::stream_proxy::Group::new(d.args[0].clone(), peers);
            group.balance = balance;
            if shared && !crate::config::analyzing() { group.share().map_err(|m| format!("{m} in {}", d.at))? }
            group.resolving = resolving.into_iter().map(|(r, _)| r).collect();
            group.resolver = stream_resolver;
            group.zone = zone.filter(|_| !group.resolving.is_empty());
            self.stream_groups.push(Arc::new(group));
        }
        if let Some(name) = zones.iter().find(|(_, size)| **size == 0).map(|z| z.0) { return Err(format!("zero size shared memory zone \"{name}\"")) }
        for g in self.stream_groups.iter().filter(|_| !crate::config::analyzing()) {
            let Some((name, size)) = g.zone.as_ref().and_then(|z| zones.get_key_value(z)) else { continue };
            let _ = g.memory.set(crate::shm::zone(&format!("stream upstream {name}"), *size).map_err(|m| format!("{m} for zone \"{name}\""))?);
        }
        let top = crate::stream_proxy::Server { maps: Arc::new(parsed), error_log: self.errors.clone(), ..crate::stream_proxy::Server::default() };
        let top = self.stream_level(block, STREAM, Context::Stream, top)?;
        crate::geoip::configure_stream(&block.iter().filter(|d| d.name.starts_with("geoip_") && stream_reads(d, STREAM)).cloned().collect::<Vec<_>>())?;
        let mut servers: Vec<Arc<crate::stream_proxy::Server>> = Vec::new();
        let mut ats = Vec::new();
        for d in block.iter().filter(|d| d.name == "server" && stream_reads(d, STREAM)) {
            let inner = d.block.as_deref().unwrap_or_default();
            let mut server = self.stream_level(inner, SSRV, Context::StreamServer, top.clone())?;
            let mut seen: Vec<(SocketAddr, bool)> = Vec::new();
            for e in inner.iter().filter(|e| e.name == "listen") {
                let udp = e.args[1..].iter().any(|p| p == "udp");
                if let Some(p) = e.args[1..].iter().find(|p| udp && ["ssl", "proxy_protocol"].contains(&p.as_str())) { return Err(format!("\"{p}\" parameter is incompatible with \"udp\" in {}", e.at)) }
                if let Some(p) = e.args[1..].iter().find(|p| !["bind", "proxy_protocol", "ssl", "default_server", "udp"].contains(&p.as_str()) || (udp && e.args[0].starts_with("unix:"))) {
                    let known = ["ssl", "udp", "proxy_protocol", "reuseport", "fastopen", "multipath", "deferred", "ipv6only=on", "ipv6only=off", "so_keepalive=on", "so_keepalive=off"].contains(&p.as_str()) || ["backlog=", "rcvbuf=", "sndbuf=", "so_keepalive=", "setfib=", "accept_filter="].iter().any(|k| p.starts_with(k));
                    if !known { return Err(format!("invalid parameter \"{p}\" in {}", e.at)) }
                    stream_unimplemented(&e.at, format!("the \"{p}\" parameter of \"listen\" is not implemented by twinx"))?;
                    continue;
                }
                let addr = match e.args[0].strip_prefix("unix:") {
                    Some(path) => crate::unix::addr(Path::new(path)),
                    None => listen_addr(&e.args[0]).map_err(|m| format!("{m} in {}", e.at))?,
                };
                if seen.contains(&(addr, udp)) { return Err(format!("duplicate \"{}\" address and port pair in {}", crate::unix::show(&addr), e.at)) }
                seen.push((addr, udp));
                if udp { server.udp_listen.push(addr) } else { server.listen.push(addr) }
                if e.args[1..].iter().any(|p| p == "proxy_protocol") { server.proxy_protocol_listen.push(addr) }
                if e.args[1..].iter().any(|p| p == "ssl") { server.ssl_listen.push(addr) }
                if e.args[1..].iter().any(|p| p == "default_server") {
                    if servers.iter().any(|s| s.defaults.contains(&addr)) { return Err(format!("a duplicate default server for {} in {}", crate::unix::show(&addr), e.at)) }
                    server.defaults.push(addr);
                }
            }
            if !inner.iter().any(|e| e.name == "listen") { return Err(format!("no \"listen\" is defined for server in {}", d.at)) }
            if server.listen.is_empty() && server.udp_listen.is_empty() { continue }
            if !server.certificates.is_empty() {
                if [1, 2].contains(&server.verify) && server.client_certificate.is_none() && server.trusted_certificate.is_none() { return Err("no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client".into()) }
                if server.ocsp.is_some() && server.verify == 3 { return Err("\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"".into()) }
                if let Some(url) = server.ocsp_responder.as_ref().filter(|u| server.ocsp.is_some() && !u.starts_with("http://")) { return Err(format!("invalid URL prefix in OCSP responder \"{url}\" in resolver")) }
            }
            if !server.certificates.is_empty() || server.reject_handshake {
                // nginx reads the DH parameters of a server that does TLS when it starts.
                if let Some(file) = server.dhparam.as_ref().filter(|_| !crate::config::analyzing()) { crate::tls::dhparam(file)?; }
                if server.stapling.0 && server.compress { return Err("\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"".into()) }
            }
            if !server.certificates.is_empty() && !crate::config::analyzing() {
                if server.keys.len() < server.certificates.len() { return Err(format!("no \"ssl_certificate_key\" is defined for certificate \"{}\"", server.certificates[server.keys.len()].display())) }
                let ocsp = server.ocsp.map(|leaf| crate::ocsp::Ocsp { leaf, responder: server.ocsp_responder.clone(), cache: server.ocsp_cache.clone() });
                let mut options = crate::tls::Options { verify: server.verify > 0, sessions: server.sessions, compress: server.compress, ciphers: None, protocols: server.protocols, prefer: server.prefer, curves: server.curves.clone(), crl: server.crl.clone(), depth: server.verify_depth, ocsp, ticket_keys: server.ticket_keys.clone(), stapling: server.stapling.0.then(|| server.stapling.1.clone()), client_ca: server.client_certificate.clone(), tls13: None };
                let client_ca = server.client_certificate.as_ref().filter(|_| server.verify > 0);
                let trust: Vec<&Path> = [server.trusted_certificate.as_ref(), client_ca].into_iter().flatten().map(PathBuf::as_path).collect();
                if let Some((list, at)) = &server.ciphers {
                    crate::tls::server_ciphers(list, server.protocols).map_err(|e| format!("{e} in {at}"))?;
                    options.ciphers = Some(list.clone());
                }
                let extra = server_conf_commands("ssl_conf_command", &server.conf_commands, &mut options)?;
                let files: Vec<(&Path, &Path)> = server.certificates.iter().zip(&server.keys).chain(extra[0].iter().zip(&extra[1])).map(|(c, k)| (c.as_path(), k.as_path())).collect();
                let variable = files.iter().any(|(c, k)| [c, k].iter().any(|p| p.to_string_lossy().contains('$')));
                if variable {
                    let template = |p: &Path| crate::stream_proxy::template_with(&p.to_string_lossy(), &self.stream_maps).map_err(|n| format!("the value of ${n} is not known: twinx does not provide it in {}", d.at));
                    let pieces = files.iter().map(|(c, k)| Ok((template(c)?, template(k)?))).collect::<Result<Vec<_>, String>>()?;
                    server.cert_vars = Some((pieces, self.prefix.to_path_buf()));
                }
                server.tls = Some(Arc::new(crate::tls::server((&files, server.password_file.as_deref()), variable.then(|| server.certificate_cache.clone()), &trust, options)?.with_alpns(server.alpn.clone())));
            }
            servers.push(Arc::new(server));
            ats.push(&d.at);
        }
        let ssl: Vec<SocketAddr> = servers.iter().flat_map(|s| s.ssl_listen.clone()).collect();
        let proxied: Vec<SocketAddr> = servers.iter().flat_map(|s| s.proxy_protocol_listen.clone()).collect();
        for server in &mut servers {
            let Some(s) = Arc::get_mut(server) else { continue };
            s.ssl_listen = s.listen.iter().filter(|a| ssl.contains(a)).copied().collect();
            s.proxy_protocol_listen = s.listen.iter().filter(|a| proxied.contains(a)).copied().collect();
        }
        for addr in &ssl {
            let on: Vec<_> = servers.iter().zip(&ats).filter(|(s, _)| s.listen.contains(addr)).collect();
            let default = on.iter().find(|(s, _)| s.defaults.contains(addr)).unwrap_or(&on[0]);
            let mut on = on.iter().copied();
            let Some(default) = Some(*default).filter(|(s, _)| s.certificates.is_empty()) else { continue };
            if let Some((_, at)) = if default.0.reject_handshake { on.find(|(s, _)| s.certificates.is_empty() && !s.reject_handshake) } else { Some(default) } {
                return Err(format!("no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in {at}"))
            }
        }
        Ok(servers)
    }

    fn stream_level(&mut self, block: &[Directive], ctx: u16, context: Context, mut s: crate::stream_proxy::Server) -> Result<crate::stream_proxy::Server, String> {
        let mut access: Option<Vec<(Option<crate::geo::Net>, bool)>> = None;
        let mut logs: Option<Vec<Arc<crate::stream_proxy::AccessLog>>> = None;
        let mut errors: Option<Vec<(Arc<crate::log::Log>, usize)>> = None;
        let mut conns: Option<Vec<crate::limit::ConnLimit<Vec<crate::stream_proxy::Piece>>>> = None;
        let (mut certificates, mut keys): (Option<Vec<PathBuf>>, Option<Vec<PathBuf>>) = (None, None);
        let mut proxy_ssl = None;
        let mut commands: Option<Vec<(String, String)>> = None;
        let mut ssl_commands: Option<Vec<(String, String)>> = None;
        let mut ticket_keys: Option<Vec<PathBuf>> = None;
        for (i, d) in block.iter().enumerate() {
            if !stream_reads(d, ctx) {
                check_unread(std::slice::from_ref(d), Some(context))?;
                if !crate::config::analyzing() { return Err(format!("{} in {}", not_implemented(&d.name), d.at)) }
                continue;
            }
            self.check(d, ctx)?;
            once(&block[..i], d)?;
            let at = |m: String| format!("{m} in {}", d.at);
            match d.name.as_str() {
                "proxy_pass" if d.args[0].contains('$') => match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => { s.pass_var = Some(pieces); s.groups = Arc::new(self.stream_groups.clone()) }
                    Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "proxy_pass" => {
                    s.pass_name = Some(d.args[0].clone());
                    match self.stream_groups.iter().find(|g| g.name.eq_ignore_ascii_case(&d.args[0])) {
                        Some(group) => s.group = Some(group.clone()),
                        None => match stream_upstream(&d.args[0]) {
                            Ok(addr) => s.pass = Some(addr),
                            Err(m) => stream_unimplemented(&d.at, m)?,
                        },
                    }
                }
                "error_log" => errors.get_or_insert_default().push(self.error_log(d)?),
                "upstream" => {}
                "pass" => match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) if pieces.iter().any(|p| matches!(p, crate::stream_proxy::Piece::Var(_))) => s.pass_to = Some(pieces),
                    Ok(_) => match crate::stream_proxy::pass_addr(&d.args[0]) {
                        Some(addr) => s.pass_to = Some(vec![crate::stream_proxy::Piece::Text(crate::unix::show(&addr))]),
                        None => return Err(at(format!("invalid address \"{}\"", d.args[0]))),
                    },
                    Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "server_name" => {
                    for n in &d.args {
                        if s.server_name.is_empty() && s.names.is_empty() && s.name_regexes.is_empty() { s.server_name = n.strip_prefix('.').unwrap_or(n).to_string() }
                        if let Some(re) = n.strip_prefix('~') {
                            if re.is_empty() { return Err(at(format!("empty regex in server name \"{n}\""))) }
                            s.name_regexes.push(regex::Regex::new(&format!("(?i){}", pcre(re))).map_err(|e| at(format!("invalid regular expression \"{re}\": {e}")))?);
                            continue
                        }
                        s.names.push(n.to_ascii_lowercase());
                    }
                }
                "ssl_preread" => s.preread = flag(d).map_err(at)?,
                "ssl_reject_handshake" => s.reject_handshake = flag(d).map_err(at)?,
                "ssl_stapling" => s.stapling.0 = flag(d).map_err(at)?,
                "ssl_stapling_verify" => s.stapling.1.verify = flag(d).map_err(at)?,
                "ssl_stapling_responder" => s.stapling.1.responder = Some(d.args[0].clone()),
                "ssl_stapling_file" => s.stapling.1.file = Some(self.path(&d.args[0])),
                "preread_buffer_size" => s.preread_buffer = size(&d.args[0]).map_err(at)? as usize,
                "preread_timeout" => s.preread_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_half_close" => s.half_close = flag(d).map_err(at)?,
                "proxy_buffer_size" => s.buffer = size(&d.args[0]).map_err(at)? as usize,
                "proxy_downstream_buffer" | "proxy_upstream_buffer" => {
                    s.buffer = size(&d.args[0]).map_err(at)? as usize;
                    self.obsolete.push(format!("the \"{}\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in {}", d.name, d.at));
                }
                "proxy_protocol_timeout" => s.proxy_protocol_timeout = millis(&d.args[0]).map_err(at)?,
                "ssl_handshake_timeout" => s.ssl_handshake_timeout = millis(&d.args[0]).map_err(at)?,
                "tcp_nodelay" => s.nodelay = flag(d).map_err(at)?,
                "proxy_next_upstream" => s.next_upstream = flag(d).map_err(at)?,
                "proxy_ssl" => proxy_ssl = Some(flag(d).map_err(at)?),
                "proxy_ssl_session_reuse" => { s.proxy_ssl_reuse = flag(d).map_err(at)?; proxy_ssl.get_or_insert(s.proxy_ssl.is_some()); }
                "proxy_ssl_certificate" | "proxy_ssl_certificate_key" => {
                    let pieces = match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                        Ok(pieces) => pieces,
                        Err(name) => { stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?; continue }
                    };
                    if d.name == "proxy_ssl_certificate" { s.proxy_ssl_files.0 = Some(pieces) } else { s.proxy_ssl_files.1 = Some(pieces) }
                    proxy_ssl.get_or_insert(s.proxy_ssl.is_some());
                }
                "proxy_ssl_password_file" => { s.proxy_ssl_files.2 = Some(self.path(&d.args[0])); proxy_ssl.get_or_insert(s.proxy_ssl.is_some()); }
                "proxy_ssl_certificate_cache" => s.proxy_ssl_cache = cert_cache(&d.name, &d.args).map_err(at)?,
                "proxy_ssl_server_name" => { s.proxy_ssl_server_name = flag(d).map_err(at)?; proxy_ssl.get_or_insert(s.proxy_ssl.is_some()); }
                "proxy_ssl_protocols" => { s.proxy_ssl_protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?; proxy_ssl.get_or_insert(s.proxy_ssl.is_some()); }
                "proxy_ssl_ciphers" => { s.proxy_ssl_ciphers = Some(d.args[0].clone()); proxy_ssl.get_or_insert(s.proxy_ssl.is_some()); }
                "proxy_socket_keepalive" => s.socket_keepalive = flag(d).map_err(at)?,
                // Plain numbers, checked with the stream block and used for its server names,
                // variables and map hashes.
                "server_names_hash_bucket_size" | "server_names_hash_max_size" | "variables_hash_bucket_size" | "variables_hash_max_size"
                | "map_hash_bucket_size" | "map_hash_max_size" => {}
                "resolver" if d.args == ["off"] => s.resolver = None,
                "resolver" => s.resolver = Some(self.resolver(d).map_err(at)?),
                "resolver_timeout" => s.resolver_timeout = seconds(&d.args[0]).map_err(at)?,
                "proxy_ssl_verify" | "proxy_ssl_trusted_certificate" | "proxy_ssl_crl" | "proxy_ssl_verify_depth" => {
                    let v = &mut s.proxy_ssl_verify;
                    match d.name.as_str() {
                        "proxy_ssl_verify" => v.0 = flag(d).map_err(at)?,
                        "proxy_ssl_trusted_certificate" => v.1 = Some(self.path(&d.args[0])),
                        "proxy_ssl_crl" => v.2 = Some(self.path(&d.args[0])),
                        _ => v.3 = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"{}\" directive", d.args[0], d.name)))?,
                    }
                    proxy_ssl.get_or_insert(s.proxy_ssl.is_some());
                }
                "proxy_ssl_name" => match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => s.proxy_ssl_name = Some(pieces),
                    Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "proxy_ssl_conf_command" => {
                    let value = if conf_command_file(&d.args[0]) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    commands.get_or_insert_default().push((d.args[0].clone(), value));
                    proxy_ssl.get_or_insert(s.proxy_ssl.is_some());
                }
                "ssl_session_cache" => (s.sessions.cache, s.sessions.builtin, s.sessions.zone) = self.session_cache(d)?,
                "proxy_next_upstream_tries" => s.next_upstream_tries = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "proxy_next_upstream_timeout" => s.next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_bind" => {
                    if d.args.len() == 1 && d.args[0] == "off" { s.bind = None; continue }
                    if let Some(a) = d.args.get(1).filter(|a| *a != "transparent") { return Err(at(format!("invalid parameter \"{a}\""))) }
                    match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                        Ok(pieces) => {
                            let literal = pieces.iter().all(|p| matches!(p, crate::stream_proxy::Piece::Text(_)));
                            if literal && local_addr(&d.args[0]).is_none() { return Err(at(format!("invalid address \"{}\"", d.args[0]))) }
                            s.bind = Some((pieces, d.args.len() == 2));
                        }
                        Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                    }
                }
                "ssl_certificate" => certificates.get_or_insert_default().push(self.path_or_template(&d.args[0])),
                "ssl_certificate_key" => keys.get_or_insert_default().push(self.path_or_template(&d.args[0])),
                "ssl_session_tickets" => s.sessions.tickets = flag(d).map_err(at)?,
                "ssl_session_timeout" => s.sessions.timeout = seconds(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?.as_secs(),
                "ssl_session_ticket_key" => ticket_keys.get_or_insert_default().push(self.path(&d.args[0])),
                "ssl_certificate_compression" => s.compress = flag(d).map_err(at)?,
                "ssl_dhparam" => s.dhparam = Some(self.path(&d.args[0])),
                "ssl_ecdh_curve" => s.curves = Some(d.args[0].clone()),
                "ssl_password_file" => s.password_file = Some(self.path(&d.args[0])),
                "ssl_certificate_cache" => s.certificate_cache = cert_cache(&d.name, &d.args).map_err(at)?,
                // Only TLS 1.2 and 1.3 have an effect, as in http's ssl_protocols.
                "ssl_protocols" => s.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                "ssl_ciphers" => s.ciphers = Some((d.args[0].clone(), d.at.clone())),
                "ssl_prefer_server_ciphers" => s.prefer = flag(d).map_err(at)?,
                "ssl_verify_client" => s.verify = verify_client(&d.args[0]).map_err(at)?,
                "ssl_verify_depth" => s.verify_depth = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"{}\" directive", d.args[0], d.name)))?,
                "ssl_client_certificate" => s.client_certificate = Some(self.path(&d.args[0])),
                "ssl_trusted_certificate" => s.trusted_certificate = Some(self.path(&d.args[0])),
                "ssl_crl" => s.crl = Some(self.path(&d.args[0])),
                "ssl_ocsp" => s.ocsp = [("off", None), ("on", Some(false)), ("leaf", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"ssl_ocsp\" directive, it must be \"on\", \"off\" or \"leaf\"", d.args[0])))?.1,
                "ssl_ocsp_responder" => s.ocsp_responder = Some(d.args[0].clone()),
                "ssl_ocsp_cache" => s.ocsp_cache = ocsp_cache(&d.args[0]).map_err(at)?,
                "ssl_conf_command" => {
                    let value = if conf_command_file(&d.args[0]) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    ssl_commands.get_or_insert_default().push((d.args[0].clone(), value));
                }
                "ssl_alpn" => {
                    if d.args.iter().any(|a| a.len() > 255) { return Err(at("\"ssl_alpn\" directive protocol too long".into())) }
                    s.alpn = d.args.iter().map(|a| a.as_bytes().to_vec()).collect();
                }
                "set" => match crate::stream_proxy::template_with(&d.args[1], &self.stream_maps) {
                    Ok(pieces) => s.sets.push((d.args[0][1..].to_ascii_lowercase(), pieces)),
                    Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "return" => match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => s.ret = Some(pieces),
                    Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "set_real_ip_from" => s.real_ip_from.extend(real_ip_from(&d.args[0]).map_err(at)?),
                "proxy_protocol" => s.proxy_protocol = flag(d).map_err(at)?,
                "proxy_timeout" => s.timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_requests" => s.requests = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "proxy_responses" => s.responses = Some(d.args[0].parse().map_err(|_| at("invalid number".into()))?),
                "proxy_connect_timeout" => s.connect_timeout = millis(&d.args[0]).map_err(at)?,
                "allow" | "deny" => access.get_or_insert_default().push((access_net(&d.args[0]).map_err(at)?, d.name == "allow")),
                "proxy_download_rate" | "proxy_upload_rate" => {
                    let rate = match crate::stream_proxy::template_with(&d.args[0], &self.stream_maps) {
                        Ok(p) if p.iter().any(|p| matches!(p, crate::stream_proxy::Piece::Var(_))) => p,
                        Ok(_) => vec![crate::stream_proxy::Piece::Text(size(&d.args[0]).map_err(at)?.to_string())],
                        Err(name) => { stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?; continue }
                    };
                    if d.name == "proxy_download_rate" { s.download_rate = rate } else { s.upload_rate = rate }
                }
                "map" | "geo" | "limit_conn_zone" => {}
                "limit_conn" => { let l = conns.get_or_insert_default(); l.push(crate::limit::conn_limit(&d.args, l, &self.stream_conn_zones).map_err(at)?) }
                "limit_conn_dry_run" => s.conn_dry_run = flag(d).map_err(at)?,
                "limit_conn_log_level" => s.conn_log_level = LEVELS[1..5].iter().position(|l| *l == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? + 1,
                "log_format" => {
                    if self.stream_formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                    let escape = d.args[1].strip_prefix("escape=").map(|e| log_escape(e).map_err(at)).transpose()?;
                    let line = &d.args[1 + escape.is_some() as usize..].concat();
                    match crate::stream_proxy::template_with(line, &self.stream_maps) {
                        Ok(line) => { self.stream_formats.insert(d.args[0].clone(), Arc::new(crate::stream_proxy::Format { line, escape: escape.unwrap_or(Escape::Default) })); }
                        Err(name) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                    }
                }
                "access_log" => match self.stream_access_log(&d.args) {
                    Ok(log) => logs.get_or_insert_default().extend(log),
                    Err(Ok(name)) => stream_unimplemented(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                    Err(Err(m)) => return Err(at(m)),
                },
                _ => {}
            }
        }
        if let Some(access) = access { s.access = access }
        if let Some(conns) = conns { s.conn_limits = conns }
        if let Some(logs) = logs { s.logs = logs }
        if let Some(errors) = errors { s.error_log = errors }
        if let Some(certificates) = certificates { s.certificates = certificates }
        if let Some(keys) = keys { s.keys = keys }
        if let Some(commands) = commands { s.proxy_ssl_commands = commands }
        if let Some(commands) = ssl_commands { s.conf_commands = commands }
        // As certificates: the keys of a level replace those it inherits (ngx_conf_merge_ptr_value).
        if let Some(keys) = ticket_keys { s.ticket_keys = keys }
        if let Some(on) = proxy_ssl {
            let literal = |p: &[crate::stream_proxy::Piece]| p.iter().map(|p| match p { crate::stream_proxy::Piece::Text(t) => Some(t.as_str()), _ => None }).collect::<Option<String>>();
            let names = s.proxy_ssl_files.0.clone().zip(s.proxy_ssl_files.1.clone()).filter(|(c, _)| !c.is_empty());
            let fixed = names.as_ref().and_then(|(c, k)| literal(c).zip(literal(k))).map(|(c, k)| (self.path(&c), self.path(&k)));
            s.proxy_ssl_vars = names.filter(|_| fixed.is_none()).map(|(c, k)| (c, k, self.prefix.to_path_buf()));
            // nginx carries the commands out only on the context it makes when proxy_ssl is on.
            let mut protocols = s.proxy_ssl_protocols;
            let done = if on { conf_commands("proxy_ssl_conf_command", &s.proxy_ssl_commands, &mut protocols)? } else { Commanded::default() };
            let fixed = match (done.files[0].last().cloned(), done.files[1].last().cloned()) {
                (None, None) => fixed,
                (c, k) => fixed.map(|(fc, fk)| (c.clone().unwrap_or(fc), k.clone().unwrap_or(fk))).or(c.zip(k)),
            };
            let cert = fixed.as_ref().filter(|_| !crate::config::analyzing()).map(|(c, k)| (c.as_path(), k.as_path(), s.proxy_ssl_files.2.as_deref()));
            let v = &s.proxy_ssl_verify;
            let verify = (on && v.0 && !crate::config::analyzing()).then(|| crate::tls::verify(v.1.as_deref(), v.2.as_deref(), v.3)).transpose()?;
            // nginx reads the cipher list only when it proxies over TLS (ngx_stream_proxy_set_ssl),
            // and a CipherString command replaces it, as in http.
            let suites = done.ciphers.as_deref().or(s.proxy_ssl_ciphers.as_deref()).filter(|_| on).map(crate::tls::ciphers).transpose().map_err(|e| e.replace("\"ssl_ciphers\"", "\"proxy_ssl_ciphers\""))?;
            let suites = suites.or_else(|| done.tls13.is_some().then(|| rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec())).map(|all| crate::tls::with_tls13(all, done.tls13.as_deref()));
            let commanded = crate::tls::Commanded { suites, groups: done.groups, no_tickets: done.tickets == Some(false) };
            s.proxy_ssl = if on { Some(crate::tls::client_suites((s.proxy_ssl_reuse, s.proxy_ssl_server_name, protocols), commanded, cert, verify)?) } else { None };
        }
        if ctx == SSRV && s.proxy_ssl.is_some() && s.proxy_ssl_verify.0 && s.proxy_ssl_verify.1.is_none() { return Err("no proxy_ssl_trusted_certificate for proxy_ssl_verify".into()) }
        Ok(s)
    }

    /// The session cache of ssl_session_cache: whether sessions are kept, how many sessions the
    /// builtin cache holds (nginx leaves OpenSSL's default of 20480 for "builtin" and calls
    /// SSL_CTX_sess_set_cache_size(N) for "builtin:N"; the last one given wins), and the shared zone.
    fn session_cache(&mut self, d: &Directive) -> Result<(bool, usize, Option<&'static crate::shm::Zone>), String> {
        let at = |m: String| format!("{m} in {}", d.at);
        if let Some(a) = d.args.iter().find(|a| !(["off", "none", "builtin"].contains(&a.as_str()) || a.strip_prefix("builtin:").is_some_and(atoi) || a.starts_with("shared:") && a.matches(':').count() == 2)) { return Err(at(format!("invalid session cache \"{a}\""))); }
        let mut zone = None;
        for (a, (name, n)) in d.args.iter().filter_map(|a| Some((a, a.strip_prefix("shared:")?.split_once(':')?))) {
            let n = size(n).map_err(|_| at(format!("invalid session cache \"{a}\"")))?;
            if n < 8 * page_size() { return Err(at(format!("session cache \"{a}\" is too small"))); }
            let declared = *self.ssl_zones.entry(name.to_string()).or_insert(n);
            if declared != n { return Err(at(format!("the size {n} of shared memory zone \"{name}\" conflicts with already declared size {declared}"))); }
            zone = Some(crate::shm::zone(name, n).map_err(at)?);
        }
        let cache = d.args.iter().all(|a| a != "off" && a != "none");
        let builtin = d.args.iter().rev().find_map(|a| if a == "builtin" { Some(crate::tls::BUILTIN) } else { a.strip_prefix("builtin:")?.parse().ok() });
        Ok((cache, builtin.unwrap_or(crate::tls::BUILTIN), zone.filter(|_| cache)))
    }

    fn mail_level(&mut self, block: &[Directive], ctx: u16, mut l: MailLevel) -> Result<MailLevel, String> {
        use crate::mail::{Protocol, Starttls};
        let (mut caps_set, mut certs_set, mut logs_set, mut headers_set, mut real_set, mut keys_set) = ([false; 3], [false; 2], false, false, false, false);
        for (i, d) in block.iter().enumerate() {
            self.check(d, ctx)?;
            once(&block[..i], d)?;
            let at = |m: String| format!("{m} in {}", d.at);
            let protocol = |n: &str| Protocol::named(n.split('_').next().unwrap_or_default());
            match d.name.as_str() {
                "server_name" => l.server_name = Some(d.args[0].clone()),
                "timeout" => l.timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_timeout" => l.proxy_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_pass_error_message" => l.pass_error_message = flag(d).map_err(at)?,
                "error_log" => {
                    let log = self.error_log(d)?;
                    if !logs_set { l.error_log = Some(Vec::new()); logs_set = true; }
                    l.error_log.get_or_insert_default().push(log);
                }
                "auth_http" => {
                    let url = d.args[0].strip_prefix("http://").unwrap_or(&d.args[0]);
                    let host = url.split('/').next().unwrap_or_default();
                    if !crate::config::analyzing() && unresolved(host).is_none() && listen(host).is_err() {
                        return Err(at(format!("host not found in auth_http \"{}\"", d.args[0])));
                    }
                    l.auth_http = Some(d.args[0].clone());
                }
                "protocol" => l.protocol = Some(Protocol::named(&d.args[0]).ok_or_else(|| at(format!("unknown protocol \"{}\"", d.args[0])))?),
                "imap_capabilities" | "pop3_capabilities" | "smtp_capabilities" => {
                    let i = protocol(&d.name).map_or(0, |p| p as usize);
                    if !caps_set[i] { l.capabilities[i] = Some(Vec::new()); caps_set[i] = true; }
                    l.capabilities[i].get_or_insert_default().extend(d.args.iter().cloned());
                }
                "imap_auth" | "pop3_auth" | "smtp_auth" => {
                    let p = protocol(&d.name).unwrap_or(Protocol::Imap);
                    let bits = crate::mail::auth_methods(p, &d.args).map_err(at)?;
                    l.auth[p as usize] = Some(l.auth[p as usize].filter(|_| block[..i].iter().any(|b| b.name == d.name)).unwrap_or(0) | bits);
                }
                "starttls" => l.starttls = Some((match d.args[0].as_str() { "on" => Starttls::On, "off" => Starttls::Off, "only" => Starttls::Only, v => return Err(at(format!("invalid value \"{v}\""))) }, d.at.clone())),
                "ssl_certificate" => {
                    if !certs_set[0] { l.certificates.clear(); certs_set[0] = true; }
                    l.certificates.push((self.path(&d.args[0]), d.at.clone()));
                }
                "ssl_certificate_key" => {
                    if !certs_set[1] { l.keys.clear(); certs_set[1] = true; }
                    l.keys.push(self.path(&d.args[0]));
                }
                "ssl_verify_client" => l.verify = verify_client(&d.args[0]).map_err(at)?,
                "ssl_client_certificate" => l.client_certificate = Some(self.path(&d.args[0])),
                "ssl_password_file" => l.password_file = Some(self.path(&d.args[0])),
                // Only TLS 1.2 and 1.3 have an effect, as in http's ssl_protocols.
                "ssl_protocols" => l.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                "ssl_ciphers" => l.ciphers = Some((d.args[0].clone(), d.at.clone())),
                "ssl_prefer_server_ciphers" => l.prefer = flag(d).map_err(at)?,
                "ssl_session_tickets" => l.sessions.tickets = flag(d).map_err(at)?,
                "ssl_session_cache" => (l.sessions.cache, l.sessions.builtin, l.sessions.zone) = self.session_cache(d)?,
                "ssl_session_timeout" => l.sessions.timeout = seconds(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?.as_secs(),
                "ssl_conf_command" => {
                    if !block[..i].iter().any(|b| b.name == d.name) { l.conf_commands.clear() }
                    let value = if conf_command_file(&d.args[0]) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    l.conf_commands.push((d.args[0].clone(), value));
                }
                "ssl_trusted_certificate" => l.trusted_certificate = Some(self.path(&d.args[0])),
                "ssl_certificate_compression" => l.compress = flag(d).map_err(at)?,
                "ssl_crl" => l.crl = Some(self.path(&d.args[0])),
                "ssl_dhparam" => l.dhparam = Some(self.path(&d.args[0])),
                "ssl_ecdh_curve" => l.curves = Some(d.args[0].clone()),
                "ssl_session_ticket_key" => {
                    // As certificates: the keys of a level replace those inherited.
                    if !keys_set { l.ticket_keys.clear(); keys_set = true; }
                    l.ticket_keys.push(self.path(&d.args[0]));
                }
                // nginx reads it with ngx_atoi: digits only, no sign.
                "ssl_verify_depth" => l.depth = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse::<i64>().ok()).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?,
                // ngx_mail_proxy_module sets a flag from it and merges it, but nothing reads the flag
                // (ngx_mail_proxy_module.c): a mail server proxies whatever it says. So it changes
                // nothing in twinx either; the value is checked as nginx checks it.
                "proxy" => { flag(d).map_err(at)?; }
                "auth_http_pass_client_cert" => l.pass_client_cert = flag(d).map_err(at)?,
                "max_errors" => l.max_errors = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "proxy_protocol" => l.proxy_protocol = flag(d).map_err(at)?,
                "proxy_smtp_auth" => l.smtp_auth = flag(d).map_err(at)?,
                "resolver" if d.args == ["off"] => l.resolver = None,
                "resolver" => l.resolver = Some(Arc::new(Resolver::parse(&d.args, &d.at).map_err(at)?)),
                "resolver_timeout" => l.resolver_timeout = seconds(&d.args[0]).map_err(at)?,
                "smtp_client_buffer" => l.client_buffer = size(&d.args[0]).ok().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at("invalid value".into()))?,
                "imap_client_buffer" => l.imap_client_buffer = size(&d.args[0]).ok().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at("invalid value".into()))?,
                "proxy_buffer" => l.proxy_buffer = size(&d.args[0]).ok().and_then(|n| usize::try_from(n).ok()).ok_or_else(|| at("invalid value".into()))?,
                "auth_http_timeout" => l.auth_http_timeout = millis(&d.args[0]).map_err(at)?,
                "smtp_greeting_delay" => l.greeting_delay = millis(&d.args[0]).map_err(at)?,
                "xclient" => l.xclient = flag(d).map_err(at)?,
                "auth_http_header" => {
                    if !headers_set { l.auth_http_headers = Some(String::new()); headers_set = true; }
                    l.auth_http_headers.get_or_insert_default().push_str(&format!("{}: {}\r\n", d.args[0], d.args[1]));
                }
                "set_real_ip_from" => {
                    if !real_set { l.real_ip_from = Some(Vec::new()); real_set = true; }
                    l.real_ip_from.get_or_insert_default().extend(real_ip_from(&d.args[0]).map_err(at)?);
                }
                _ => {}
            }
        }
        Ok(l)
    }

    fn check(&self, d: &Directive, ctx: u16) -> Result<(), String> {
        let at = &d.at;
        let named = || DIRECTIVES.iter().filter(|s| s.0 == d.name);
        let spec = named().find(|s| s.1 & ctx != 0).or_else(|| named().next());
        // One that nginx has is not implemented by twinx, not unknown: serving stops at it as such.
        // nginx counts its arguments first.
        let (_, where_, min, max, block) = spec.ok_or_else(|| match nginx_has(&d.name) {
            true if !nginx_takes(&d.name, d.args.len()) => format!("invalid number of arguments in \"{}\" directive in {at}", d.name),
            true => format!("{} in {at}", not_implemented(&d.name)),
            false => format!("unknown directive \"{}\" in {at}", d.name),
        })?;
        if where_ & ctx == 0 { return Err(format!("\"{}\" directive is not allowed here in {at}", d.name)); }
        if d.block.is_some() != *block { return Err(format!("directive \"{}\" has no opening \"{{\" in {at}", d.name)); }
        if d.args.len() < *min || d.args.len() > *max || !nginx_takes(&d.name, d.args.len()) { return Err(format!("invalid number of arguments in \"{}\" directive in {at}", d.name)); }
        Ok(())
    }

    fn ssl_to(&self, d: &Directive, rest: &str, s: &mut SslTo) -> Result<(), String> {
        let a = &d.args[0];
        match rest {
            "session_reuse" => s.session_reuse = flag(d)?,
            "certificate" => s.certificate = Some(Template::parse(a)?),
            "certificate_key" => s.certificate_key = Some(Template::parse(a)?),
            "certificate_cache" => s.certificate_cache = cert_cache(&d.name, &d.args)?,
            "password_file" => s.password_file = Some(self.path(a)),
            "verify" => s.verify = flag(d)?,
            "trusted_certificate" => s.trusted_certificate = Some(self.path(a)),
            "crl" => s.crl = Some(self.path(a)),
            "verify_depth" => s.verify_depth = a.parse().map_err(|_| format!("invalid value \"{a}\" in \"{}\" directive", d.name))?,
            "server_name" => s.server_name = flag(d)?,
            "protocols" => s.protocols = protocols(&d.args)?,
            "ciphers" => s.ciphers = Some(a.clone()),
            "conf_command" => s.conf_commands.push((a.clone(), if conf_command_file(a) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() })),
            _ => s.name = Some(Template::parse(a)?),
        }
        Ok(())
    }

    fn ssl_to_tls(&self, s: &mut SslTo, used: bool, module: &str) -> Result<(), String> {
        let names = s.certificate.clone().zip(s.certificate_key.clone()).filter(|(c, _)| !c.0.is_empty());
        let fixed = names.as_ref().and_then(|(c, k)| text(c).zip(text(k))).map(|(c, k)| (self.path(&c), self.path(&k)));
        s.certificate_vars = names.filter(|_| fixed.is_none()).map(|(c, k)| (c, k, self.prefix.to_path_buf()));
        // Read for checking and explaining, nothing is loaded: the files were noted where they are named.
        let analyzing = crate::config::analyzing();
        // nginx carries the commands out only on a context it makes, for a module that is used.
        let mut protocols = s.protocols;
        let done = match conf_commands(&format!("{module}_ssl_conf_command"), &s.conf_commands, &mut protocols) {
            Err(e) if used => return Err(e),
            done => done.unwrap_or_else(|_| { protocols = s.protocols; Commanded::default() }),
        };
        let fixed = match (done.files[0].last().cloned(), done.files[1].last().cloned()) {
            (None, None) => fixed,
            (c, k) => fixed.map(|(fc, fk)| (c.clone().unwrap_or(fc), k.clone().unwrap_or(fk))).or(c.zip(k)),
        };
        let cert = fixed.as_ref().filter(|_| !analyzing).map(|(c, k)| (c.as_path(), k.as_path(), s.password_file.as_deref()));
        if s.verify && s.trusted_certificate.is_none() && used { return Err(format!("no {module}_ssl_trusted_certificate for {module}_ssl_verify")) }
        let verify = (s.verify && !analyzing).then(|| crate::tls::verify(s.trusted_certificate.as_deref(), s.crl.as_deref(), s.verify_depth)).transpose()?;
        let suites = match done.ciphers.as_deref().or(s.ciphers.as_deref()).map(crate::tls::ciphers) {
            Some(Err(e)) if used => return Err(e.replace("\"ssl_ciphers\"", &format!("\"{module}_ssl_ciphers\""))),
            suites => suites.and_then(Result::ok),
        };
        let suites = suites.or_else(|| done.tls13.is_some().then(|| rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec())).map(|all| crate::tls::with_tls13(all, done.tls13.as_deref()));
        let commanded = crate::tls::Commanded { suites, groups: done.groups, no_tickets: done.tickets == Some(false) };
        // nginx makes no context for a module that is not used, so what rustls cannot make, as
        // protocols of none of TLS 1.2 and 1.3, is let be there: a lower level that uses it makes
        // it again, and fails then (#1046).
        s.tls = match crate::tls::client_suites((s.session_reuse, s.server_name, protocols), commanded, cert, verify) {
            Ok(tls) => Some(tls),
            Err(e) if used => return Err(e),
            Err(_) => None,
        };
        Ok(())
    }

    fn path(&self, p: &str) -> PathBuf {
        self.prefix.join(p)
    }

    fn path_or_template(&self, p: &str) -> PathBuf {
        if p.contains('$') { PathBuf::from(p) } else { self.path(p) }
    }

    fn temp_path(&mut self, p: &str, levels: &[usize], at: Option<&str>) -> Result<(), String> {
        let path = self.path(if p.starts_with('/') { p } else { p.strip_suffix('/').unwrap_or(p) });
        let Some((_, other, first)) = self.temp_paths.iter().find(|t| t.0.as_os_str() == path.as_os_str()) else {
            self.temp_paths.push((path, levels.to_vec(), at.map(str::to_string)));
            return Ok(())
        };
        if other == levels { return Ok(()) }
        let (name, first) = (path.to_string_lossy(), first.as_deref().unwrap_or_default());
        let name = name.strip_suffix('/').unwrap_or(&name);
        Err(match at {
            Some(at) => format!("the same path name \"{name}\" in {first} has the different levels than in {at}"),
            None => format!("the path name \"{name}\" in {first} has the same name as default path, but the different levels, you need to define default path in http section"),
        })
    }

    fn open(&mut self, p: &str) -> Result<Arc<crate::log::Log>, String> {
        let path = self.path(p);
        if let Some(f) = self.logs.get(&path) { return Ok(f.clone()); }
        // Read for checking and explaining, a log goes nowhere and no file is made.
        let target = if crate::config::analyzing() { Path::new("/dev/null") } else { path.as_path() };
        let file = OpenOptions::new().create(true).append(true).open(target);
        let file = Arc::new(crate::log::Log::file(file.map_err(|e| format!("open() \"{}\" failed ({e})", path.display()))?));
        self.logs.insert(path, file.clone());
        Ok(file)
    }

    /// Where an error log goes: standard error, a syslog server, or a file under the prefix.
    fn error_log_file(&mut self, d: &Directive) -> Result<Arc<crate::log::Log>, String> {
        let p = &d.args[0];
        if p == "stderr" {
            use std::os::fd::AsFd;
            let fd = std::io::stderr().as_fd().try_clone_to_owned().map_err(|e| format!("dup() failed ({e}) in {}", d.at))?;
            return Ok(Arc::new(crate::log::Log::file(File::from(fd))));
        }
        // nginx 1.30.6 as built for the reference has no debug support.
        if p.starts_with("memory:") { return Err(format!("nginx was built without debug support in {}", d.at)); }
        if let Some(params) = p.strip_prefix("syslog:") { return syslog(params, false).map_err(|e| format!("{e} in {}", d.at)); }
        self.open(p).map_err(|e| format!("{e} in {}", d.at))
    }

    fn error_log(&mut self, d: &Directive) -> Result<(Arc<crate::log::Log>, usize), String> {
        let level = log_level(d)?;
        let file = self.error_log_file(d)?;
        Ok((file, level.unwrap_or(4)))
    }

    fn http(&mut self, block: &[Directive]) -> Result<Vec<Server>, String> {
        let (temp, proxy_temp, fastcgi_temp, scgi_temp, uwsgi_temp) = (self.path("client_body_temp"), self.path("proxy_temp"), self.path("fastcgi_temp"), self.path("scgi_temp"), self.path("uwsgi_temp"));
        let ssl = SslTo { session_reuse: true, verify_depth: 1, protocols: [true, true], tls: Some(crate::tls::client((true, false, [true, true]), None, None)?), ..SslTo::default() };
        let mut level = Level { error_log: self.errors.clone(), limit_req_log_level: 4, limit_req_status: 503, limit_conn_log_level: 4, limit_conn_status: 503, real_ip_header: "X-Real-IP".into(), http2_chunk_size: 8 << 10, http2_body_preread_size: 1 << 16, http2_max_concurrent_streams: 128, http3_stream_buffer_size: 64 << 10, http3: true, http3_max_concurrent_streams: 128, quic_active_connection_id_limit: 2, client_header_timeout: Duration::from_secs(60), client_body_timeout: Duration::from_secs(60), root: self.path("html"), default_type: "text/plain".into(), gzip_http_11: true, sub_filter_once: true, dav_access: 0o600, proxy_store_access: 0o600, fastcgi_store_access: 0o600, ssi_value_length: 256, scgi_store_access: 0o600, uwsgi_store_access: 0o600, fastcgi_pass_request_headers: true, gzip_proxied: GZIP_PROXIED[0].1, etag: true, gzip_min_length: 20, proxy_cache_min_uses: 1, fastcgi_cache_min_uses: 1, scgi_cache_min_uses: 1, uwsgi_cache_min_uses: 1, proxy_cache_lock_timeout: crate::cache::LOCK_TIMEOUT, proxy_cache_lock_age: crate::cache::LOCK_TIMEOUT, fastcgi_cache_lock_timeout: crate::cache::LOCK_TIMEOUT, fastcgi_cache_lock_age: crate::cache::LOCK_TIMEOUT, scgi_cache_lock_timeout: crate::cache::LOCK_TIMEOUT, scgi_cache_lock_age: crate::cache::LOCK_TIMEOUT, uwsgi_cache_lock_timeout: crate::cache::LOCK_TIMEOUT, uwsgi_cache_lock_age: crate::cache::LOCK_TIMEOUT, proxy_cache_convert_head: true, max_body: 1 << 20, max_headers: 1000, header_buffer: 1 << 10, proxy_http_11: true, proxy_buffer_size: 4 << 10, subrequest_output_buffer_size: 4 << 10, proxy_buffering: true, proxy_buffers: (8, 4 << 10), proxy_max_temp_file_size: 1 << 30, proxy_temp_path: proxy_temp, proxy_temp_levels: vec![1, 2], large_header_buffers: (4, 8 << 10), ignore_invalid_headers: true, merge_slashes: true, if_modified_since: Some(false), log_not_found: true, uninitialized_variable_warn: true, index: vec![Template::parse("index.html")?], body_buffer: 16 << 10, body_temp_path: temp, absolute_redirect: true, server_tokens: true, chunked: true, port_in_redirect: true,
            keepalive_requests: 1000, keepalive_timeout: Duration::from_secs(75), keepalive_time: Duration::from_secs(3600), keepalive_disable_msie6: true, lingering_close: Some(false), lingering_time: Duration::from_secs(30), lingering_timeout: Duration::from_secs(5), msie_padding: true,
            resolver_timeout: Duration::from_secs(30), proxy_connect_timeout: Duration::from_secs(60), proxy_pass_request_headers: true, proxy_pass_request_body: true, fastcgi_pass_request_body: true, fastcgi_request_buffering: true, fastcgi_buffering: true, grpc_buffer_size: 4 << 10, grpc_timeouts: [Duration::from_secs(60); 3], grpc_next_upstream: (vec!["error".into(), "timeout".into()], 0, Duration::ZERO), scgi_timeouts: [Duration::from_secs(60); 3], uwsgi_timeouts: [Duration::from_secs(60); 3], uwsgi_next_upstream: (vec!["error".into(), "timeout".into()], 0, Duration::ZERO), scgi_next_upstream: (vec!["error".into(), "timeout".into()], 0, Duration::ZERO), proxy_request_buffering: true, mirror_request_body: true, proxy_redirect: Some(Vec::new()), ssl_verify_depth: 1, ssl_protocols: [true, true], proxy_ssl: ssl.clone(), grpc_ssl: ssl.clone(), uwsgi_ssl: ssl, uwsgi_pass_request_headers: true, uwsgi_pass_request_body: true, scgi_pass_request_headers: true, scgi_pass_request_body: true, scgi_buffering: true, scgi_request_buffering: true, proxy_next_upstream: vec!["error".into(), "timeout".into()], fastcgi_next_upstream: vec!["error".into(), "timeout".into()], memcached_next_upstream: vec!["error".into(), "timeout".into()], memcached_buffer_size: 4 << 10, memcached_timeouts: [Duration::from_secs(60); 3], proxy_read_timeout: Duration::from_secs(60), fastcgi_read_timeout: Duration::from_secs(60), fastcgi_send_timeout: Duration::from_secs(60), fastcgi_connect_timeout: Duration::from_secs(60), fastcgi_buffer_size: 4 << 10, fastcgi_buffers: (8, 4 << 10), fastcgi_max_temp_file_size: 1 << 30, fastcgi_temp_path: fastcgi_temp, fastcgi_temp_levels: vec![1, 2], scgi_buffer_size: 4 << 10, scgi_buffers: (8, 4 << 10), scgi_max_temp_file_size: 1 << 30, scgi_temp_path: scgi_temp, scgi_temp_levels: vec![1, 2], uwsgi_buffer_size: 4 << 10, uwsgi_buffers: (8, 4 << 10), uwsgi_max_temp_file_size: 1 << 30, uwsgi_temp_path: uwsgi_temp, uwsgi_temp_levels: vec![1, 2], uwsgi_buffering: true, uwsgi_request_buffering: true, proxy_send_timeout: Duration::from_secs(60), send_timeout: Duration::from_secs(60), sendfile_max_chunk: 2 << 20, directio_alignment: 512, postpone_output: 1460, mp4_buffer_size: 512 << 10, mp4_max_buffer_size: 10 << 20, tcp_nodelay: true, open_file_cache_use: crate::ofc::Use { valid: 60, min_uses: 1, errors: false }, autoindex_exact_size: true, ..Level::default() };
        let (mut hashes, mut stickies) = (Vec::new(), Vec::new());
        let (mut upstream_zones, mut remembering): (HashMap<String, u64>, Vec<(String, String)>) = (HashMap::new(), Vec::new());
        let http = block;
        for d in block.iter().filter(|d| d.name == "upstream") {
            let block = d.block.as_deref().unwrap_or_default();
            if self.upstreams.keys().any(|u| u.eq_ignore_ascii_case(&d.args[0])) { return Err(format!("duplicate upstream \"{}\" in {}", d.args[0], d.at)); }
            block.iter().enumerate().try_for_each(|(i, s)| self.check(s, UPS).and_then(|()| once(&block[..i], s)))?;
            for s in block.iter().filter(|s| s.name == "resolver" || s.name == "resolver_timeout") {
                if s.name == "resolver" { Resolver::parse(&s.args, &s.at).map_err(|e| format!("{e} in {}", s.at))?; } else { seconds(&s.args[0]).map_err(|e| format!("{e} in {}", s.at))?; }
            }
            let (mut peers, mut resolving) = (Vec::new(), Vec::new());
            for (i, s) in block.iter().enumerate().filter(|(_, s)| s.name == "server") {
                let (found, p) = http_peer(&s.args).map_err(|e| format!("{e} in {}", s.at))?;
                if p.backup && block[..i].iter().any(|b| b.name == "hash" || b.name == "random") { return Err(format!("balancing method does not support parameter \"backup\" in {}", s.at)) }
                match found {
                    Some((host, port, service)) => resolving.push((crate::upstream::Resolving { peer: p, host, port, service }, s.at.clone())),
                    None => {
                        if let Addr::Name(name, _) = &p.addr { crate::config::note(&s.at, format!("host \"{name}\" not resolved")) }
                        peers.push(p)
                    }
                }
            }
            if peers.is_empty() && resolving.is_empty() { return Err(format!("no servers are inside upstream in {}", d.at)); }
            if resolving.is_empty() && peers.iter().all(|p| p.backup) { return Err(format!("no servers in upstream \"{}\" in {}", d.args[0], d.at)); }
            let mut upstream = Upstream::new(peers);
            upstream.name = d.args[0].clone();
            upstream.keepalive = upstream_keepalive(block)?;
            let balancing = block.iter().rfind(|d| matches!(d.name.as_str(), "ip_hash" | "hash" | "least_conn" | "random"));
            upstream.balance = match balancing.map(|d| (d.name.as_str(), d)) { Some(("ip_hash", _)) => Balance::IpHash, Some(("least_conn", _)) => Balance::LeastConn, Some(("random", r)) => Balance::Random(!r.args.is_empty()), _ => Balance::RoundRobin };
            for r in block.iter().filter(|r| r.name == "random") {
                if let Some(a) = r.args.first().filter(|a| *a != "two").or_else(|| r.args.get(1).filter(|a| *a != "least_conn")) { return Err(format!("invalid parameter \"{a}\" in {}", r.at)) }
            }
            for z in block.iter().filter(|z| z.name == "zone") {
                let size = match z.args.get(1) {
                    None => 0,
                    Some(a) => {
                        let n = size(a).map_err(|_| format!("invalid zone size \"{a}\" in {}", z.at))?;
                        if n < 8 * page_size() { return Err(format!("zone \"{}\" is too small in {}", z.args[0], z.at)) }
                        n
                    }
                };
                let declared = upstream_zones.entry(z.args[0].clone()).or_insert(size);
                if *declared == 0 { *declared = size }
                if size != 0 && *declared != size { return Err(format!("the size {size} of shared memory zone \"{}\" conflicts with already declared size {declared} in {}", z.args[0], z.at)) }
            }
            if block.iter().any(|z| z.name == "zone") && !crate::config::analyzing() { upstream.share().map_err(|m| format!("{m} in {}", d.at))? }
            if let Some((_, at)) = resolving.first() {
                let Some(zone) = block.iter().rfind(|z| z.name == "zone") else { return Err(format!("resolving names at run time requires upstream \"{}\" in {at} to be in shared memory", d.args[0])) };
                let resolver = block.iter().rfind(|r| r.name == "resolver").or_else(|| http.iter().rfind(|r| r.name == "resolver")).filter(|r| r.args != ["off"]);
                let timeout = block.iter().rfind(|r| r.name == "resolver_timeout").or_else(|| http.iter().rfind(|r| r.name == "resolver_timeout"));
                let timeout = timeout.map_or(Ok(Duration::from_secs(30)), |t| seconds(&t.args[0]).map_err(|m| format!("{m} in {}", t.at)))?;
                let Some(resolver) = resolver else { return Err(format!("no resolver defined to resolve names at run time in upstream \"{}\" in {at}", d.args[0])) };
                upstream.resolver = Some((self.resolver(resolver).map_err(|m| format!("{m} in {}", resolver.at))?, timeout));
                upstream.resolving = resolving.into_iter().map(|(r, _)| r).collect();
                remembering.push((d.args[0].clone(), zone.args[0].clone()));
            }
            let mut sticky = block.iter().filter(|st| st.name == "sticky");
            if let (Some(_), Some(again)) = (sticky.next(), sticky.next()) { return Err(format!("\"sticky\" directive is duplicate in {}", again.at)) }
            for st in block.iter().filter(|st| st.name == "sticky") {
                if !["route", "cookie", "learn"].contains(&st.args[0].as_str()) { return Err(format!("unknown parameter \"{}\" in {}", st.args[0], st.at)) }
                stickies.push((d.args[0].clone(), st));
            }
            for h in block.iter().filter(|h| h.name == "hash") {
                if let Some(a) = h.args.get(1).filter(|a| *a != "consistent") { return Err(format!("invalid parameter \"{a}\" in {}", h.at)) }
                hashes.push((d.args[0].clone(), h, balancing.is_some_and(|b| std::ptr::eq(b, h))));
            }
            self.upstreams.insert(d.args[0].clone(), Arc::new(upstream));
        }
        if let Some(name) = upstream_zones.iter().find(|(_, size)| **size == 0).map(|z| z.0) { return Err(format!("zero size shared memory zone \"{name}\"")) }
        for (name, zone) in remembering.into_iter().filter(|_| !crate::config::analyzing()) {
            let memory = crate::shm::zone(&format!("http upstream {zone}"), upstream_zones[&zone]).map_err(|m| format!("{m} for zone \"{zone}\""))?;
            self.upstreams.get_mut(&name).and_then(Arc::get_mut).ok_or("an upstream is shared before it is read")?.memory = Some(memory);
        }
        let mut cache_paths: Vec<(PathBuf, String)> = Vec::new();
        for d in block.iter().filter(|d| ["proxy_cache_path", "fastcgi_cache_path", "scgi_cache_path", "uwsgi_cache_path"].contains(&d.name.as_str())) {
            self.check(d, HTTP)?;
            let ((name, size), levels, inactive, limits, manager) = cache_path(&d.args[1..]).map_err(|e| format!("{e} in {}", d.at))?;
            if self.zones.contains_key(&name) { return Err(format!("duplicate zone \"{name}\" in {}", d.at)); }
            let path = self.path(d.args[0].strip_suffix('/').unwrap_or(&d.args[0]));
            if let Some((_, first)) = cache_paths.iter().find(|p| p.0 == path) { return Err(format!("the same path name \"{}\" used in {first} and in {at} in {at}", path.display(), at = d.at)); }
            cache_paths.push((path.clone(), d.at.clone()));
            let zone = crate::cache::Zone::at(path, &levels, (&name, size), inactive, limits, manager)?;
            self.zones.insert(name, Arc::new(zone));
        }
        // Named captures of server names are variables everywhere, so they are known first.
        let names = block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten()).filter(|d| d.name == "server_name");
        names.flat_map(|d| d.args.iter()).filter(|n| n.starts_with('~')).for_each(|n| drop(server_name(n)));
        fn declare(block: &[Directive]) {
            const REGEXES: &[&str] = &["location", "if", "rewrite", "proxy_redirect", "proxy_cookie_domain", "proxy_cookie_path", "proxy_cookie_flags"];
            for d in block {
                if let Some(name) = d.args.first().and_then(|a| a.strip_prefix('$')).filter(|_| d.name == "set" || d.name == "auth_request_set") {
                    if d.name == "set" { crate::vars::add_set(name); }
                    crate::vars::add_user(name);
                }
                if REGEXES.contains(&d.name.as_str()) { d.args.iter().flat_map(|a| capture_names(a)).for_each(crate::vars::add_user); }
                if d.name == "map" { d.block.iter().flatten().filter(|e| e.name.starts_with('~')).flat_map(|e| capture_names(&e.name)).for_each(crate::vars::add_user); }
                declare(d.block.as_deref().unwrap_or_default());
            }
        }
        crate::geoip::configure(block)?;
        for d in block.iter().filter(|d| d.name == "geo") {
            let (name, geo) = crate::geo::parse(&d.args, d.block.as_deref().unwrap_or_default(), &d.at, false)?;
            crate::geo::declare(name, geo);
        }
        declare(block);
        let splits = crate::split::declare(block)?;
        crate::map::declare(block)?;
        crate::split::define(splits)?;
        let mut learned: Vec<(String, String)> = Vec::new();
        for (name, st) in stickies {
            let up = self.upstreams.get_mut(&name).and_then(Arc::get_mut).ok_or("an upstream is shared before it is read")?;
            if st.args[0] == "learn" {
                let mut learn = crate::upstream::Learn::parse(&st.args[1..]).map_err(|e| format!("{e} in {}", st.at))?;
                if let Some(other) = learned.iter().find(|(_, zone)| *zone == learn.zone.0).map(|u| &u.0) { return Err(format!("sticky zone \"{}\" is already used in upstream \"{other}\" in {}", learn.zone.0, st.at)) }
                learned.push((name.clone(), learn.zone.0.clone()));
                if !crate::config::analyzing() { learn.memory = Some(crate::shm::zone(&format!("http sticky {}", learn.zone.0), learn.zone.1).map_err(|m| format!("{m} in {}", st.at))?) }
                up.sticky_learn = Some(Arc::new(learn));
                continue
            }
            if st.args[0] == "cookie" {
                up.sticky_cookie = Some(crate::upstream::StickyCookie::parse(&st.args[1..]).map_err(|e| format!("{e} in {}", st.at))?);
                continue
            }
            up.sticky_route = st.args[1..].iter().map(|a| Template::parse(a).map_err(|e| format!("{e} in {}", st.at))).collect::<Result<_, _>>()?;
        }
        for (name, h, used) in hashes {
            let key = Template::parse(&h.args[0]).map_err(|e| format!("{e} in {}", h.at))?;
            if !used { continue }
            let up = self.upstreams.get_mut(&name).and_then(Arc::get_mut).ok_or("an upstream is shared before it is read")?;
            up.balance = match h.args.get(1) {
                Some(_) => Balance::Consistent(key, crate::stream_proxy::chash_points(up.peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, &*p.name, p.weight as u64)))),
                None => Balance::Hash(key),
            };
        }
        self.limit_zones = crate::limit::declare(block, 8 * page_size())?;
        self.conn_zones = crate::limit::declare_conn(block, 8 * page_size())?;
        self.level(block, HTTP, &mut level)?;
        let servers = block.iter().filter(|d| d.name == "server");
        let servers: Vec<Server> = servers.map(|d| self.server(d.block.as_deref().unwrap_or_default(), &level, &d.at).map(|s| Server { at: d.at.clone(), ..s })).collect::<Result<_, _>>()?;
        certified(&servers, &block.iter().filter(|d| d.name == "server").map(|d| d.at.as_str()).collect::<Vec<_>>())?;
        let given = |block: &[Directive], name| block.iter().any(|d| d.name == name);
        let default = |name| !given(block, name) && block.iter().any(|d| d.name == "server" && !given(d.block.as_deref().unwrap_or_default(), name));
        if default("client_body_temp_path") { self.temp_path("client_body_temp", &[], None)?; }
        servers.iter().flat_map(|s| [&s.level].into_iter().chain(s.locations.iter().map(|l| &l.level))).try_for_each(|l| {
            check_buffers("proxy", (l.proxy_buffer_size, l.proxy_buffers), (l.proxy_busy_buffers_size, l.proxy_temp_file_write_size, l.proxy_max_temp_file_size))?;
            check_buffers("fastcgi", (l.fastcgi_buffer_size, l.fastcgi_buffers), (l.fastcgi_busy_buffers_size, l.fastcgi_temp_file_write_size, l.fastcgi_max_temp_file_size))?;
            check_buffers("scgi", (l.scgi_buffer_size, l.scgi_buffers), (l.scgi_busy_buffers_size, l.scgi_temp_file_write_size, l.scgi_max_temp_file_size))?;
            check_buffers("uwsgi", (l.uwsgi_buffer_size, l.uwsgi_buffers), (l.uwsgi_busy_buffers_size, l.uwsgi_temp_file_write_size, l.uwsgi_max_temp_file_size))
        })?;
        if default("proxy_temp_path") { self.temp_path("proxy_temp", &[1, 2], None)?; }
        if default("fastcgi_temp_path") { self.temp_path("fastcgi_temp", &[1, 2], None)?; }
        if default("uwsgi_temp_path") { self.temp_path("uwsgi_temp", &[1, 2], None)?; }
        if default("scgi_temp_path") { self.temp_path("scgi_temp", &[1, 2], None)?; }
        block.iter().filter(|d| d.name == "server").try_for_each(|d| same_locations(d.block.as_deref().unwrap_or_default()))?;
        Ok(servers)
    }

    fn server(&mut self, block: &[Directive], parent: &Level, at: &str) -> Result<Server, String> {
        let mut s = Server { listen: Vec::new(), names: Vec::new(), name: "".into(), level: parent.clone(), locations: Vec::new(), children: Vec::new(), ssl: Vec::new(), tls: None, defaults: Vec::new(), defaults_at: Vec::new(), backlogs: Vec::new(), buffers: Vec::new(), ipv6only_off: Vec::new(), sockopts: Vec::new(), reuseport: Vec::new(), http2: Vec::new(), proxy_protocol: Vec::new(), sockets: Vec::new(), named: false, at: String::new() };
        self.level(block, SRV, &mut s.level)?;
        let mut listens = Vec::new();
        for d in block {
            match d.name.as_str() {
                "listen" => {
                    let addrs = listen_ports(&d.args[0]).map_err(|e| format!("{e} in {}", d.at))?;
                    if let Some(name) = listen_name(&d.args[0]).filter(|_| crate::config::analyzing()) {
                        crate::config::note(&d.at, format!("host \"{name}\" not resolved"));
                    }
                    let quic = d.args[1..].iter().any(|a| a == "quic");
                    let valued = |a: &String| a.split_once('=').is_some_and(|(name, _)| LISTEN_VALUES.contains(&name));
                    if let Some(a) = d.args[1..].iter().find(|a| !LISTEN_WORDS.contains(&a.as_str()) && !valued(a)) { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                    // nginx on Linux says so at the level "emerg", and goes on.
                    if let Some(a) = d.args[1..].iter().find(|a| a.starts_with("accept_filter=")) {
                        self.ignored.push(format!("accept filters \"{a}\" are not supported on this platform, ignored in {}", d.at));
                    }
                    let options = d.args[1..].iter().any(|a| valued(a) || ["deferred", "bind", "reuseport", "multipath"].contains(&a.as_str()));
                    let default = d.args[1..].iter().any(|a| a == "default_server" || a == "default");
                    for a in &addrs {
                        if listens.contains(&(*a, quic)) { return Err(format!("a duplicate listen {a} in {}", d.at)); }
                        listens.push((*a, quic));
                        let given = self.listens.entry((*a, quic)).or_default();
                        if options && given.1 { return Err(format!("duplicate listen options for {a} in {}", d.at)); }
                        if default && given.0 { return Err(format!("a duplicate default server for {a} in {}", d.at)); }
                        *given = (given.0 || default, given.1 || options);
                    }
                    if d.args[1..].iter().any(|a| a == "ssl") { s.ssl.extend(&addrs); }
                    if d.args[1..].iter().any(|a| a == "http2") { s.http2.extend(&addrs); }
                    if d.args[1..].iter().any(|a| a == "proxy_protocol") { s.proxy_protocol.extend(&addrs); }
                    if !quic && d.args[1..].iter().any(|a| a == "reuseport") { s.reuseport.extend(&addrs); }
                    if default { s.defaults.extend(&addrs); s.defaults_at.extend(addrs.iter().map(|a| (*a, d.at.clone()))); }
                    for a in d.args[1..].iter().filter_map(|a| a.strip_prefix("backlog=")) {
                        let n = a.parse::<i32>().ok().filter(|n| *n != 0).ok_or_else(|| format!("invalid backlog \"{a}\" in {}", d.at))?;
                        s.backlogs.extend(addrs.iter().map(|addr| (*addr, n)));
                    }
                    let buffer = |name: &str| d.args[1..].iter().rev().find_map(|a| a.strip_prefix(name)).and_then(|v| size(v).ok()).map(|n| n as usize);
                    if let b @ [Some(_), _] | b @ [_, Some(_)] = [buffer("rcvbuf="), buffer("sndbuf=")] { s.buffers.extend(addrs.iter().map(|addr| (*addr, b))); }
                    // nginx checks each value, and sets the last one given, as ngx_http_core_listen does.
                    let mut opts = SockOpts::default();
                    for a in &d.args[1..] {
                        let (name, value) = a.split_once('=').unwrap_or((a.as_str(), ""));
                        let ok = match name {
                            "rcvbuf" | "sndbuf" => size(value).is_ok(),
                            // nginx keeps the number in an int, as these casts do.
                            "fastopen" => value.parse::<i64>().ok().filter(|_| atoi(value)).map(|n| opts.fastopen = Some(n as i32)).is_some(),
                            "so_keepalive" => so_keepalive(value).map(|k| opts.keepalive = Some(k)).is_some(),
                            "deferred" => { opts.deferred = true; true }
                            _ => true,
                        };
                        if ok { continue }
                        if name == "so_keepalive" { return Err(format!("invalid so_keepalive value: \"{value}\" in {}", d.at)); }
                        return Err(format!("invalid {name} \"{a}\" in {}", d.at));
                    }
                    if opts != SockOpts::default() { s.sockopts.extend(addrs.iter().filter(|_| !quic).map(|addr| (*addr, opts))); }
                    let mut ipv6only = true;
                    for a in d.args[1..].iter().filter_map(|a| a.strip_prefix("ipv6only=")) {
                        ipv6only = match a {
                            "on" => true,
                            "off" => false,
                            _ if a.starts_with('o') => return Err(format!("invalid ipv6only flags \"{a}\" in {}", d.at)),
                            _ => return Err(format!("invalid parameter \"ipv6only={a}\" in {}", d.at)),
                        };
                    }
                    if !ipv6only { s.ipv6only_off.extend(&addrs); }
                    s.listen.extend(addrs);
                }
                "server_name" => {
                    if s.names.is_empty() { s.name = d.args[0].strip_prefix('.').unwrap_or(&d.args[0]).into(); }
                    for n in &d.args { s.names.extend(server_name(n).map_err(|e| format!("{e} in {}", d.at))?); }
                }
                _ => {}
            }
        }
        if s.listen.is_empty() { s.listen.push(SocketAddr::from(([0, 0, 0, 0], 80))); }
        s.sockets = if listens.is_empty() { vec![(s.listen[0], false)] } else { listens };
        let l = &s.level;
        if let Some(cert) = l.ssl_certificate.get(l.ssl_certificate_key.len()) {
            return Err(format!("no \"ssl_certificate_key\" is defined for certificate \"{}\"", cert.strip_prefix(self.prefix).unwrap_or(cert).display()));
        }
        if !l.ssl_certificate.is_empty() || l.ssl_reject_handshake {
            if [1, 2].contains(&l.ssl_verify_client) && l.ssl_client_certificate.is_none() && l.ssl_trusted_certificate.is_none() { return Err("no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client".into()) }
            if l.ssl_ocsp.is_some() && l.ssl_verify_client == 3 { return Err("\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"".into()) }
            if let Some(url) = l.ssl_ocsp_responder.as_ref().filter(|u| l.ssl_ocsp.is_some() && !u.starts_with("http://")) { return Err(format!("invalid URL prefix in OCSP responder \"{url}\" in resolver")) }
            // nginx reads the DH parameters of a server that does TLS when it starts.
            if let Some(file) = l.ssl_dhparam.as_ref().filter(|_| !crate::config::analyzing()) {
                crate::tls::dhparam(file)?;
            }
        }
        let client_ca = l.ssl_client_certificate.as_ref().filter(|_| l.ssl_verify_client > 0);
        let trust: Vec<&Path> = [l.ssl_trusted_certificate.as_ref(), client_ca].into_iter().flatten().map(PathBuf::as_path).collect();
        // nginx reads the list only for a server that does TLS; what twinx does not carry out is
        // refused there, or only noted when checking.
        if let Some((list, at)) = l.ssl_ciphers.as_ref().filter(|_| !l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            match crate::tls::server_ciphers(list, l.ssl_protocols) {
                Err(e) if e.ends_with("is not implemented by twinx") && crate::config::analyzing() => crate::config::note(at, e),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(format!("{e} in {at}")),
                _ => {}
            }
        }
        // rustls offers no early data on a ticket from its own ticketer, so twinx cannot encrypt
        // tickets with the keys and still take early data on them as nginx does: refused in a server
        // that does TLS, or only noted when checking. Either may come from the http level.
        let sessions = &l.ssl_sessions;
        if sessions.early_data && sessions.tickets && !l.ssl_session_ticket_key.is_empty() && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake) {
            let what = "\"ssl_session_ticket_key\" with \"ssl_early_data on\" is not implemented by twinx".to_string();
            let at = block.iter().rev().find(|d| d.name == "ssl_early_data" || d.name == "ssl_session_ticket_key").map_or(at, |d| d.at.as_str());
            if crate::config::analyzing() { crate::config::note(at, what) } else { return Err(format!("{what} in {at}")) }
        }
        let mut options = crate::tls::Options { verify: l.ssl_verify_client > 0, sessions: l.ssl_sessions, compress: l.ssl_certificate_compression, ciphers: l.ssl_ciphers.as_ref().map(|c| c.0.clone()), protocols: l.ssl_protocols, prefer: l.ssl_prefer_server_ciphers, curves: l.ssl_ecdh_curve.clone(), crl: l.ssl_crl.clone(), depth: l.ssl_verify_depth, ocsp: l.ssl_ocsp.map(|leaf| crate::ocsp::Ocsp { leaf, responder: l.ssl_ocsp_responder.clone(), cache: l.ssl_ocsp_cache.clone() }), ticket_keys: l.ssl_session_ticket_key.clone(), stapling: l.ssl_stapling.then(|| crate::tls::Stapling { verify: l.ssl_stapling_verify, responder: l.ssl_stapling_responder.clone(), file: l.ssl_stapling_file.clone() }), client_ca: l.ssl_client_certificate.clone(), tls13: None };
        // nginx applies "ssl_conf_command" only to a server that does TLS, so a bad one elsewhere is never seen.
        let extra = match server_conf_commands("ssl_conf_command", &l.ssl_conf_command, &mut options) {
            Err(_) if l.ssl_certificate.is_empty() && !l.ssl_reject_handshake => [Vec::new(), Vec::new()],
            r => r?,
        };
        let pairs = l.ssl_certificate.iter().zip(&l.ssl_certificate_key).chain(extra[0].iter().zip(&extra[1]));
        let files: Vec<(&Path, &Path)> = pairs.map(|(cert, key)| (cert.as_path(), key.as_path())).collect();
        let named = files.iter().any(|(cert, key)| [cert, key].iter().any(|p| p.to_string_lossy().contains('$')));
        // Read for checking and explaining, nothing is loaded: the files were noted where they are named.
        // nginx gathers at most ssl_buffer_size bytes before each SSL_write, so no TLS record carries
        // more plaintext. rustls cannot make records of fewer than 27 plaintext bytes (32 with the
        // header), so such a size is refused in a server that does TLS, or only noted when checking.
        if let Some((size, at)) = l.ssl_buffer_size.as_ref().filter(|b| b.0 < crate::tls::MIN_BUFFER && (!l.ssl_certificate.is_empty() || l.ssl_reject_handshake)) {
            let what = format!("\"ssl_buffer_size\" below {} bytes ({size}) is not implemented by twinx", crate::tls::MIN_BUFFER);
            if crate::config::analyzing() { crate::config::note(at, what) } else { return Err(format!("{what} in {at}")) }
        }
        if !crate::config::analyzing() {
            let buffer = l.ssl_buffer_size.as_ref().map(|b| b.0);
            s.tls = (!files.is_empty()).then(|| crate::tls::server((&files, l.ssl_password_file.as_deref()), named.then(|| l.ssl_certificate_cache.clone()), &trust, options).map(|t| t.with_buffer(buffer))).transpose()?;
        }
        let level = s.level.clone();
        s.children = self.locations(block, None, &level, &mut s.locations)?;
        s.named = s.locations.iter().any(|l| matches!(l.kind, Match::Named));
        let names = s.names.clone();
        for level in std::iter::once(&mut s.level).chain(s.locations.iter_mut().map(|l| &mut l.level)) {
            if let Some(referers) = level.referers.as_mut().filter(|r| r.server_names) { std::sync::Arc::make_mut(referers).add_server_names(&names); }
        }
        Ok(s)
    }

    fn locations(&mut self, block: &[Directive], around: Option<(Kind, &str)>, parent: &Level, out: &mut Vec<Location>) -> Result<Vec<usize>, String> {
        let mut children = Vec::new();
        for d in block.iter().filter(|d| d.name == "location") {
            let mut level = Level { proxy: None, grpc: false, scgi: false, fastcgi: None, memcached: None, stub_status: false, empty_gif: false, mp4: false, flv: false, try_files: None, script: Vec::new(), limit_except: None, ..parent.clone() };
            let inner = d.block.as_deref().unwrap_or_default();
            let (kind, path) = location(&d.args).map_err(|e| format!("{e} in {}", d.at))?;
            nested(&kind, &path, around).map_err(|e| format!("{e} in {}", d.at))?;
            self.location = d.args.last().cloned().unwrap_or_default();
            self.location_no_uri = matches!(kind, Match::Regex(_) | Match::Named);
            self.level(inner, LOC, &mut level)?;
            let auto_redirect = level.proxy.is_some() && path.ends_with('/') && !matches!(kind, Match::Regex(_));
            if inner.iter().any(|d| d.name == "alias") { level.alias_len = (!matches!(kind, Match::Regex(_))).then_some(path.len()); }
            let name = path.clone();
            let around = match &kind { Match::Exact => Kind::Exact, Match::Named => Kind::Named, Match::Regex(_) => Kind::Regex, _ => Kind::Prefix };
            let index = out.len();
            out.push(Location { kind, path, level: level.clone(), auto_redirect, children: Vec::new(), at: d.at.clone(), args: d.args.clone() });
            out[index].children = self.locations(inner, Some((around, &name)), &level, out)?;
            children.push(index);
        }
        Ok(children)
    }

    fn level(&mut self, block: &[Directive], ctx: u16, level: &mut Level) -> Result<(), String> {
        if crate::config::analyzing() { level.take_skipped(block) }
        let mut logs: Option<Vec<Arc<AccessLog>>> = None;
        let mut errors: Option<Vec<(Arc<crate::log::Log>, usize)>> = None;
        let (mut headers, mut trailers): (Option<Vec<(String, Template, bool, Written)>>, Option<Vec<_>>) = (None, None);
        let mut pages: Option<Vec<ErrorPage>> = None;
        let mut certs: [Option<Vec<PathBuf>>; 2] = [None, None];
        let mut commands: Option<Vec<(String, String)>> = None;
        let mut ticket_keys: Option<Vec<PathBuf>> = None;
        let mut proxy_headers: Option<Vec<(String, Template, Written)>> = None;
        let mut mirrors: Option<Vec<String>> = None;
        let mut browser: Option<crate::browser::Browser> = None;
        let mut grpc_headers: Option<Vec<(String, Template, Written)>> = None;
        let mut uwsgi_params: Option<Vec<(String, Template, bool)>> = None;
        let mut scgi_params: Option<Vec<(String, Template, bool)>> = None;
        let (mut fastcgi_params, mut catch_stderr): (Option<Vec<(String, Template, bool)>>, Option<Vec<String>>) = (None, None);
        let mut auth_sets: Option<Vec<Op>> = None;
        let mut subs: Option<Vec<(Template, Template)>> = None;
        let mut disables: Option<Vec<regex::Regex>> = None;
        let mut limits: Option<Vec<crate::limit::Limit>> = None;
        let mut conns: Option<Vec<crate::limit::ConnLimit>> = None;
        let mut real_from: Option<Vec<crate::geo::Net>> = None;
        let mut access: Option<Vec<(Option<crate::geo::Net>, bool)>> = None;
        let mut types: Option<HashMap<String, String>> = None;
        let (mut hidden, mut passed): (Option<Vec<String>>, Option<Vec<String>>) = (None, None);
        let (mut fastcgi_hidden, mut fastcgi_passed): (Option<Vec<String>>, Option<Vec<String>>) = (None, None);
        let (mut grpc_hidden, mut grpc_passed): (Option<Vec<String>>, Option<Vec<String>>) = (None, None);
        let (mut scgi_hidden, mut scgi_passed): (Option<Vec<String>>, Option<Vec<String>>) = (None, None);
        let (mut uwsgi_hidden, mut uwsgi_passed): (Option<Vec<String>>, Option<Vec<String>>) = (None, None);
        let mut cookies: [Option<Option<Vec<CookieRewrite>>>; 2] = [None, None];
        let mut flags: Option<Option<Vec<CookieFlags>>> = None;
        let (mut redirects, mut own_proxy): (Option<Option<Vec<CookieRewrite>>>, bool) = (None, false);
        let (mut ifs, mut limit, mut own_tls, mut own_commands) = (Vec::new(), None, [false; 3], [false; 3]);
        let mut secure_link: [Option<&Directive>; 3] = [None; 3];
        for (i, d) in block.iter().enumerate() {
            self.check(d, ctx)?;
            once(&block[..i], d)?;
            if crate::config::analyzing() {
                let named = |name: &str| conf_command_file(name);
                let file = if d.name.ends_with("ssl_conf_command") { d.args.get(1).filter(|_| named(&d.args[0])) } else { d.args.first().filter(|_| TLS_FILES.contains(&d.name.as_str())) };
                if let Some(file) = file.filter(|f| !f.contains('$')) { crate::config::note(&d.at, format!("{} \"{file}\" not loaded", d.name)) }
            }
            let at = |e: String| format!("{e} in {}", d.at);
            let invalid = || at(format!("\"{}\" directive invalid value", d.name));
            match d.name.as_str() {
                "return" => level.script.push(ret(&d.args).map(|(code, text)| Op::Return(code, text, d.at.clone())).map_err(at)?),
                "rewrite" => level.script.push(rewrite(&d.args).map(|rw| Op::Rewrite(Rewrite { written: Written { value: d.args.join(" "), at: d.at.clone() }, ..rw })).map_err(at)?),
                "break" => level.script.push(Op::Break),
                "set" => level.script.push(set(&d.args, &d.at).map_err(at)?),
                "if" => {
                    ifs.push((level.script.len(), d));
                    level.script.push(condition(&d.args).map(|c| Op::If(c, Vec::new(), Arc::default(), Written { value: d.args.join(" "), at: d.at.clone() })).map_err(at)?);
                }
                "proxy_cookie_domain" | "proxy_cookie_path" => {
                    let (i, rewrite) = (d.name.ends_with("path") as usize, cookie_rewrite(&d.args, d.name.ends_with("domain")).map_err(at)?);
                    match (&mut cookies[i], rewrite) {
                        (None, rewrite) => cookies[i] = Some(rewrite.map(|r| vec![r])),
                        (Some(Some(list)), Some(rewrite)) => list.push(rewrite), _ => return Err(at(format!("\"{}\" directive is duplicate", d.name))),
                    }
                }
                "proxy_cookie_flags" => {
                    let rule = cookie_flags(&d.args).map_err(at)?;
                    if rule.is_none() && flags.is_some() || matches!(flags, Some(None)) { return Err(at("\"proxy_cookie_flags\" directive is duplicate".into())); }
                    flags = Some(rule.map(|rule| flags.take().flatten().unwrap_or_default().into_iter().chain([rule]).collect()));
                }
                "root" => {
                    let path = self.path(&d.args[0]);
                    let vars = Template::parse(&path.to_string_lossy()).map_err(at)?;
                    (level.root, level.root_vars, level.alias, level.alias_vars) = (path, vars.0.iter().any(|p| matches!(p, Part::Var(_))).then_some(vars), None, None);
                    level.root_written = Some(("root", Written { value: d.args[0].clone(), at: d.at.clone() }));
                }
                "alias" => {
                    let path = self.path(&d.args[0]);
                    level.alias_vars = d.args[0].contains('$').then(|| Template::parse(&path.to_string_lossy())).transpose().map_err(at)?;
                    level.alias = Some(path);
                    level.root_written = Some(("alias", Written { value: d.args[0].clone(), at: d.at.clone() }));
                }
                "try_files" => level.try_files = Some(Arc::new(TryFiles { at: d.at.clone(), written: d.args.join(" "), ..try_files(&d.args).map_err(at)? })),
                "absolute_redirect" => level.absolute_redirect = flag(d).map_err(at)?,
                "internal" => level.internal = true,
                "server_tokens" => level.server_tokens = d.args[0] == "build" || flag(d).map_err(|_| at(format!("invalid value \"{}\" in \"server_tokens\" directive, it must be \"on\", \"off\" or \"build\"", d.args[0])))?,
                "lingering_close" => level.lingering_close = [("off", None), ("on", Some(false)), ("always", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"lingering_close\" directive, it must be \"off\", \"on\" or \"always\"", d.args[0])))?.1,
                "lingering_time" => level.lingering_time = millis(&d.args[0]).map_err(at)?,
                "lingering_timeout" => level.lingering_timeout = millis(&d.args[0]).map_err(at)?,
                "keepalive_min_timeout" => level.keepalive_min_timeout = millis(&d.args[0]).map_err(at)?,
                "msie_padding" => level.msie_padding = flag(d).map_err(at)?,
                "recursive_error_pages" => level.recursive_error_pages = flag(d).map_err(at)?,
                "server_name_in_redirect" => level.server_name_in_redirect = flag(d).map_err(at)?,
                "port_in_redirect" => level.port_in_redirect = flag(d).map_err(at)?,
                "log_format" => {
                    if self.formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                    let escape = d.args[1].strip_prefix("escape=").map(|e| log_escape(e).map_err(at)).transpose()?;
                    let line = Template::parse(&d.args[1 + escape.is_some() as usize..].concat()).map_err(at)?;
                    self.formats.insert(d.args[0].clone(), Arc::new(Format { line, escape: escape.unwrap_or(Escape::Default) }));
                }
                "open_log_file_cache" => level.log_cache = log_cache(&d.args).map_err(at)?,
                "access_log" => logs.get_or_insert_default().extend(self.access_log(&d.args, &d.at).map_err(at)?),
                "add_header" => headers.get_or_insert_default().push(add_header(&d.args, &d.at).map_err(at)?),
                "add_trailer" => trailers.get_or_insert_default().push(add_header(&d.args, &d.at).map_err(at)?),
                "add_header_inherit" | "add_trailer_inherit" => {
                    const VALUES: [(&str, Inherit); 3] = [("on", Inherit::On), ("off", Inherit::Off), ("merge", Inherit::Merge)];
                    let value = VALUES.iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"{}\" directive, it must be \"on\", \"off\" or \"merge\"", d.args[0], d.name)))?.1;
                    level.add_inherit[usize::from(d.name == "add_trailer_inherit")] = value;
                }
                "error_page" => pages.get_or_insert_default().push(error_page(&d.args).map_err(at)?),
                "proxy_pass" => {
                    let proxy = self.proxy(&d.args[0]).map_err(at)?;
                    let implicit = !self.upstreams.contains_key(&proxy.host);
                    if let Some(Addr::Name(name, _)) = proxy.upstream.peers.first().map(|p| &p.addr).filter(|_| implicit) {
                        crate::config::note(&d.at, format!("host \"{name}\" not resolved"));
                    }
                    if proxy.uri.is_some() && (self.location_no_uri || ctx == LIF || ctx == LMT) {
                        return Err(at("\"proxy_pass\" cannot have URI part in location given by regular expression, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block".into()));
                    }
                    (level.proxy, own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, false, false, false);
                    level.proxy_pass = Some(Written { value: d.args[0].clone(), at: d.at.clone() });
                }
                "grpc_pass" => {
                    let a = &d.args[0];
                    let url = match (a.strip_prefix("grpc://"), a.strip_prefix("grpcs://")) { (Some(r), _) => format!("http://{r}"), (_, Some(r)) => format!("https://{r}"), _ => format!("http://{a}") };
                    let mut proxy = self.proxy(&url).map_err(|e| at(e.replace(&url, a)))?;
                    if proxy.url.is_some() { (proxy.url, proxy.grpc) = (Some(Template::parse(a).map_err(at)?), true); }
                    if proxy.uri.is_some() { return Err(at(format!("invalid host in upstream \"{a}\""))); }
                    (level.proxy, own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, true, false, false);
                }
                "uwsgi_pass" => {
                    let a = &d.args[0];
                    let url = match (a.strip_prefix("uwsgi://"), a.strip_prefix("suwsgi://")) { (Some(r), _) => format!("http://{r}"), (_, Some(r)) => format!("https://{r}"), _ => format!("http://{a}") };
                    let mut proxy = self.proxy(&url).map_err(|e| at(e.replace(&url, a)))?;
                    if proxy.url.is_some() { proxy.url = Some(Template::parse(&url).map_err(at)?); }
                    if proxy.uri.is_some() { return Err(at(format!("invalid host in upstream \"{a}\""))); }
                    (level.proxy, own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, false, true, false);
                }
                "scgi_pass" => {
                    let a = &d.args[0];
                    let url = format!("http://{a}");
                    let mut proxy = self.proxy(&url).map_err(|e| at(e.replace(&url, a)))?;
                    if proxy.url.is_some() { proxy.url = Some(Template::parse(&url).map_err(at)?); }
                    if proxy.uri.is_some() { return Err(at(format!("invalid host in upstream \"{a}\""))); }
                    (level.proxy, own_proxy, level.grpc, level.uwsgi, level.scgi) = (Some(Arc::new(proxy)), true, false, false, true);
                }
                "scgi_param" => {
                    if let Some(a) = d.args.get(2).filter(|a| *a != "if_not_empty") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                    scgi_params.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, d.args.len() == 3));
                }
                "scgi_pass_request_headers" => level.scgi_pass_request_headers = flag(d).map_err(at)?,
                "scgi_pass_request_body" => level.scgi_pass_request_body = flag(d).map_err(at)?,
                "scgi_buffering" => level.scgi_buffering = flag(d).map_err(at)?,
                "scgi_request_buffering" => level.scgi_request_buffering = flag(d).map_err(at)?,
                "scgi_temp_path" => {
                    level.scgi_temp_path = self.path(&d.args[0]);
                    level.scgi_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                    self.temp_path(&d.args[0], &level.scgi_temp_levels, Some(&d.at))?;
                }
                "uwsgi_param" => {
                    if let Some(a) = d.args.get(2).filter(|a| *a != "if_not_empty") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                    uwsgi_params.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, d.args.len() == 3));
                }
                "uwsgi_pass_request_headers" => level.uwsgi_pass_request_headers = flag(d).map_err(at)?,
                "uwsgi_pass_request_body" => level.uwsgi_pass_request_body = flag(d).map_err(at)?,
                "uwsgi_modifier1" | "uwsgi_modifier2" => level.uwsgi_modifier[usize::from(d.name == "uwsgi_modifier2")] = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"{}\" directive", d.args[0], d.name)))?,
                "uwsgi_temp_path" => {
                    level.uwsgi_temp_path = self.path(&d.args[0]);
                    level.uwsgi_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                    self.temp_path(&d.args[0], &level.uwsgi_temp_levels, Some(&d.at))?;
                }
                "uwsgi_buffering" => level.uwsgi_buffering = flag(d).map_err(at)?,
                "uwsgi_request_buffering" => level.uwsgi_request_buffering = flag(d).map_err(at)?,
                "limit_except" => {
                    const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "MKCOL", "COPY", "MOVE", "OPTIONS", "PROPFIND", "PROPPATCH", "LOCK", "UNLOCK", "PATCH"];
                    if let Some(m) = d.args.iter().find(|m| !METHODS.contains(&m.as_str())) { return Err(at(format!("invalid method \"{m}\""))); }
                    let get = d.args.iter().any(|m| m == "GET").then(|| "HEAD".to_string());
                    limit = Some((d.args.iter().cloned().chain(get).collect::<Vec<_>>(), d));
                }
                "ssl_certificate" | "ssl_certificate_key" => {
                    let key = d.name == "ssl_certificate_key";
                    certs[usize::from(key)].get_or_insert_default().push(if key && d.args[0].starts_with("store:") { PathBuf::from(&d.args[0]) } else { self.path(&d.args[0]) });
                }
                "ssl_certificate_compression" => level.ssl_certificate_compression = flag(d).map_err(at)?,
                "ssl_ciphers" => level.ssl_ciphers = Some((d.args[0].clone(), d.at.clone())),
                // Of the protocols, twinx's TLS (rustls) has only TLS 1.2 and 1.3. The others are
                // only checked: the reference nginx (OpenSSL 3.5 at its default security level)
                // refuses TLS 1.0 and 1.1 even when they are listed, with a protocol_version
                // alert where twinx closes the connection, and has no SSLv2 or SSLv3; neither
                // makes a session with them (twinx_conf_refused.t).
                "ssl_protocols" => level.ssl_protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                "ssl_ecdh_curve" => level.ssl_ecdh_curve = Some(d.args[0].clone()),
                "ssl_prefer_server_ciphers" => level.ssl_prefer_server_ciphers = flag(d).map_err(at)?,
                "ssl_reject_handshake" => level.ssl_reject_handshake = flag(d).map_err(at)?,
                "quic_retry" => level.quic_retry = flag(d).map_err(at)?,
                "http3" => level.http3 = flag(d).map_err(at)?,
                "http3_hq" => level.http3_hq = flag(d).map_err(at)?,
                "http3_max_concurrent_streams" => level.http3_max_concurrent_streams = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "quic_active_connection_id_limit" => level.quic_active_connection_id_limit = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "quic_gso" => level.quic_gso = flag(d).map_err(at)?,
                "quic_host_key" => {
                    let path = self.path(&d.args[0]);
                    let key = std::fs::read(&path).map_err(|e| at(crate::spool::failed("open()", &path, &e)))?;
                    if key.is_empty() { return Err(at(format!("\"{}\" zero key size", path.display()))) }
                    level.quic_host_key = Some(key.into());
                }
                "http2" => level.http2 = flag(d).map_err(at)?,
                "ssl_conf_command" => commands.get_or_insert_default().push((d.args[0].clone(), if conf_command_file(&d.args[0]) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() })),
                "ssl_session_cache" => (level.ssl_sessions.cache, level.ssl_sessions.builtin, level.ssl_sessions.zone) = self.session_cache(d)?,
                "ssl_session_ticket_key" => ticket_keys.get_or_insert_default().push(self.path(&d.args[0])),
                "ssl_session_tickets" => level.ssl_sessions.tickets = flag(d).map_err(at)?,
                "ssl_session_timeout" => level.ssl_sessions.timeout = seconds(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?.as_secs(),
                "ssl_password_file" => level.ssl_password_file = Some(self.path(&d.args[0])),
                "ssl_verify_client" => level.ssl_verify_client = verify_client(&d.args[0]).map_err(at)?,
                "ssl_ocsp" => level.ssl_ocsp = [("off", None), ("on", Some(false)), ("leaf", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"ssl_ocsp\" directive, it must be \"on\", \"off\" or \"leaf\"", d.args[0])))?.1,
                "ssl_ocsp_responder" | "ssl_stapling_responder" => {
                    // nginx reads the URL of "ssl_ocsp_responder" only for a server that does TLS with "ssl_ocsp" on.
                    let url = Some(d.args[0].clone());
                    if d.name == "ssl_ocsp_responder" { level.ssl_ocsp_responder = url } else { level.ssl_stapling_responder = url }
                }
                "ssl_stapling" => level.ssl_stapling = flag(d).map_err(at)?,
                "ssl_stapling_verify" => level.ssl_stapling_verify = flag(d).map_err(at)?,
                "ssl_stapling_file" => level.ssl_stapling_file = Some(self.path(&d.args[0])),
                "ssl_ocsp_cache" => level.ssl_ocsp_cache = ocsp_cache(&d.args[0]).map_err(at)?,
                "ssl_trusted_certificate" => level.ssl_trusted_certificate = Some(self.path(&d.args[0])),
                // Only checked: rustls has no DHE suites, so nginx's DH parameters are never used
                // with the ECDHE clients both answer; the file must still be there, as nginx reads it.
                "ssl_dhparam" => level.ssl_dhparam = Some(self.path(&d.args[0])),
                "ssl_buffer_size" => level.ssl_buffer_size = Some((size(&d.args[0]).map_err(|_| invalid())?, d.at.clone())),
                "ssl_early_data" => level.ssl_sessions.early_data = flag(d).map_err(at)?,
                "ssl_client_certificate" => level.ssl_client_certificate = Some(self.path(&d.args[0])),
                "ssl_crl" => level.ssl_crl = Some(self.path(&d.args[0])),
                "ssl_verify_depth" => level.ssl_verify_depth = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"ssl_verify_depth\" directive", d.args[0])))?,
                "ssl_certificate_cache" => level.ssl_certificate_cache = cert_cache(&d.name, &d.args).map_err(at)?,
                n if ssl_to(n).is_some() => {
                    let (module, rest) = ssl_to(n).unwrap_or_default();
                    if rest == "conf_command" && !own_commands[module] { [&mut level.proxy_ssl, &mut level.grpc_ssl, &mut level.uwsgi_ssl][module].conf_commands.clear(); own_commands[module] = true; }
                    let to = match module { 0 => &mut level.proxy_ssl, 1 => &mut level.grpc_ssl, _ => &mut level.uwsgi_ssl };
                    // As ssl_protocols: each one at a level adds to the earlier ones.
                    if rest == "protocols" { to.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?; } else { self.ssl_to(d, rest, to).map_err(at)?; }
                    own_tls[module] = true;
                }
                "proxy_pass_trailers" => level.proxy_pass_trailers = flag(d).map_err(at)?,
                "proxy_redirect" => {
                    let rule = if d.args == ["default"] {
                        let proxy = level.proxy.as_ref().filter(|_| own_proxy).ok_or_else(|| at("\"proxy_redirect default\" should be placed after the \"proxy_pass\" directive".into()))?;
                        Some(self.default_redirect(proxy).ok_or_else(|| at("\"proxy_redirect default\" cannot be used with \"proxy_pass\" directive with variables".into()))?)
                    } else {
                        cookie_rewrite(&d.args, false).map_err(at)?
                    };
                    match (&mut redirects, rule) {
                        (None, rule) => redirects = Some(rule.map(|r| vec![r])),
                        (Some(Some(list)), Some(rule)) => list.push(rule), _ => return Err(at("\"proxy_redirect\" directive is duplicate".into())),
                    }
                }
                "client_max_body_size" => level.max_body = Some(offset(&d.args[0]).map_err(at)?).filter(|&n| n > 0).unwrap_or(u64::MAX),
                // connection_pool_size is only checked: it sizes nginx's memory pool of a
                // connection, which twinx has none of. The number of large_client_header_buffers
                // as ngx_atoi reads it: digits only, no sign.
                "large_client_header_buffers" | "connection_pool_size" | "client_header_buffer_size" => {
                    let number = d.args.len() == 1 || atoi(&d.args[0]) && d.args[0].parse::<u64>().is_ok_and(|n| n > 0);
                    let bytes = size(d.args.last().unwrap()).ok().filter(|_| number);
                    let bytes = bytes.ok_or_else(|| at(format!("\"{}\" directive invalid value", d.name)))?;
                    let bytes = pool_size(&d.name, bytes).map_err(at)? as usize;
                    match d.name.as_str() {
                        "large_client_header_buffers" => level.large_header_buffers = (d.args[0].parse().unwrap_or(0), bytes),
                        "client_header_buffer_size" => level.header_buffer = bytes,
                        _ => {}
                    }
                }
                "max_headers" => level.max_headers = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "index" => {
                    level.index = d.args.iter().map(|a| Template::parse(a)).collect::<Result<_, _>>().map_err(at)?;
                    level.index_written = Some(Written { value: d.args.join(" "), at: d.at.clone() });
                }
                "log_not_found" => level.log_not_found = flag(d).map_err(at)?,
                "rewrite_log" => level.rewrite_log = flag(d).map_err(at)?,
                "uninitialized_variable_warn" => level.uninitialized_variable_warn = flag(d).map_err(at)?,
                "error_log" => errors.get_or_insert_default().push(self.error_log(d)?),
                "ignore_invalid_headers" => level.ignore_invalid_headers = flag(d).map_err(at)?,
                "underscores_in_headers" => level.underscores_in_headers = flag(d).map_err(at)?,
                "merge_slashes" => level.merge_slashes = flag(d).map_err(at)?,
                "chunked_transfer_encoding" => level.chunked = flag(d).map_err(at)?,
                "client_body_buffer_size" => level.body_buffer = size(&d.args[0]).map_err(at)?,
                "proxy_buffer_size" => level.proxy_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "proxy_busy_buffers_size" => level.proxy_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "proxy_temp_file_write_size" => level.proxy_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "proxy_buffering" => level.proxy_buffering = flag(d).map_err(at)?,
                "proxy_ignore_client_abort" => level.proxy_ignore_client_abort = flag(d).map_err(at)?,
                "fastcgi_ignore_client_abort" => level.fastcgi_ignore_client_abort = flag(d).map_err(at)?,
                "proxy_socket_keepalive" => level.proxy_socket_keepalive = flag(d).map_err(at)?,
                "proxy_cache" | "fastcgi_cache" | "scgi_cache" | "uwsgi_cache" => {
                    let zone = match Template::parse(&d.args[0]).map_err(at)? {
                    t if t.fixed().is_none() => Some(CacheZone::Named(t, Arc::new(self.zones.clone()))),
                    _ => (d.args[0] != "off").then(|| self.zones.get(&d.args[0]).cloned().map(CacheZone::Fixed).ok_or_else(|| at(format!("\"{}\" zone \"{}\" is unknown", d.name, d.args[0])))).transpose()?,
                    };
                    match d.name.as_str() { "proxy_cache" => level.proxy_cache = zone, "scgi_cache" => level.scgi_cache = zone, "uwsgi_cache" => level.uwsgi_cache = zone, _ => level.fastcgi_cache = zone }
                }
                "proxy_cache_valid" | "fastcgi_cache_valid" | "scgi_cache_valid" | "uwsgi_cache_valid" => {
                    let valid = block.iter().filter(|v| v.name == d.name).map(|v| seconds(&v.args[v.args.len() - 1]).and_then(|t| crate::cache::valid(&v.args[..v.args.len() - 1], t)).map_err(|e| format!("{e} in {}", v.at)));
                    let valid = valid.collect::<Result<Vec<_>, _>>()?.concat();
                    match d.name.as_str() { "proxy_cache_valid" => level.proxy_cache_valid = valid, "scgi_cache_valid" => level.scgi_cache_valid = valid, "uwsgi_cache_valid" => level.uwsgi_cache_valid = valid, _ => level.fastcgi_cache_valid = valid }
                }
                "uwsgi_cache_key" => level.uwsgi_cache_key = Some(Template::parse(&d.args[0]).map_err(at)?),
                "scgi_cache_key" => level.scgi_cache_key = Some(Template::parse(&d.args[0]).map_err(at)?),
                "fastcgi_cache_key" => level.fastcgi_cache_key = Some(Template::parse(&d.args[0]).map_err(at)?),
                "proxy_cache_lock" => level.proxy_cache_lock = flag(d).map_err(at)?,
                "proxy_cache_lock_timeout" => level.proxy_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_cache_lock_age" => level.proxy_cache_lock_age = millis(&d.args[0]).map_err(at)?,
                "proxy_cache_min_uses" | "fastcgi_cache_min_uses" | "scgi_cache_min_uses" | "uwsgi_cache_min_uses" => *match d.name.as_str() { "proxy_cache_min_uses" => &mut level.proxy_cache_min_uses, "scgi_cache_min_uses" => &mut level.scgi_cache_min_uses, "uwsgi_cache_min_uses" => &mut level.uwsgi_cache_min_uses, _ => &mut level.fastcgi_cache_min_uses } = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "proxy_cache_max_range_offset" => level.proxy_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
                "proxy_cache_use_stale" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_header", "updating", "http_500", "http_502", "http_503", "http_504", "http_403", "http_404", "http_429", "non_idempotent", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    level.proxy_cache_use_stale = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "proxy_no_cache" | "proxy_cache_bypass" | "fastcgi_no_cache" | "fastcgi_cache_bypass" | "scgi_no_cache" | "scgi_cache_bypass" | "uwsgi_no_cache" | "uwsgi_cache_bypass" => {
                    let all = block.iter().filter(|v| v.name == d.name).flat_map(|v| v.args.iter().map(move |a| Template::parse(a).map_err(|e| format!("{e} in {}", v.at))));
                    *match d.name.as_str() { "proxy_no_cache" => &mut level.proxy_no_cache, "proxy_cache_bypass" => &mut level.proxy_cache_bypass, "fastcgi_no_cache" => &mut level.fastcgi_no_cache, "scgi_no_cache" => &mut level.scgi_no_cache, "scgi_cache_bypass" => &mut level.scgi_cache_bypass, "uwsgi_no_cache" => &mut level.uwsgi_no_cache, "uwsgi_cache_bypass" => &mut level.uwsgi_cache_bypass, _ => &mut level.fastcgi_cache_bypass } = all.collect::<Result<_, _>>()?;
                }
                "proxy_cache_key" => level.proxy_cache_key = Some(Template::parse(&d.args[0]).map_err(at)?),
                "proxy_cache_background_update" => level.proxy_cache_background_update = flag(d).map_err(at)?,
                "proxy_cache_convert_head" => level.proxy_cache_convert_head = flag(d).map_err(at)?,
                "proxy_cache_methods" | "fastcgi_cache_methods" | "scgi_cache_methods" | "uwsgi_cache_methods" => {
                    if let Some(a) = d.args.iter().find(|a| !["GET", "HEAD", "POST"].iter().any(|m| m.eq_ignore_ascii_case(a))) { return Err(at(format!("invalid value \"{a}\""))); }
                    *match d.name.as_str() { "proxy_cache_methods" => &mut level.proxy_cache_post, "scgi_cache_methods" => &mut level.scgi_cache_post, "uwsgi_cache_methods" => &mut level.uwsgi_cache_post, _ => &mut level.fastcgi_cache_post } = d.args.iter().any(|a| a.eq_ignore_ascii_case("POST"));
                }
                "proxy_cache_revalidate" => level.proxy_cache_revalidate = flag(d).map_err(at)?,
                "fastcgi_cache_revalidate" => level.fastcgi_cache_revalidate = flag(d).map_err(at)?,
                "scgi_cache_revalidate" => level.scgi_cache_revalidate = flag(d).map_err(at)?,
                "fastcgi_cache_background_update" => level.fastcgi_cache_background_update = flag(d).map_err(at)?,
                "fastcgi_cache_lock" => level.fastcgi_cache_lock = flag(d).map_err(at)?,
                "fastcgi_cache_lock_timeout" => level.fastcgi_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
                "fastcgi_cache_lock_age" => level.fastcgi_cache_lock_age = millis(&d.args[0]).map_err(at)?,
                "fastcgi_cache_max_range_offset" => level.fastcgi_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
                "scgi_cache_background_update" => level.scgi_cache_background_update = flag(d).map_err(at)?,
                "scgi_cache_lock" => level.scgi_cache_lock = flag(d).map_err(at)?,
                "scgi_cache_lock_timeout" => level.scgi_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
                "scgi_cache_lock_age" => level.scgi_cache_lock_age = millis(&d.args[0]).map_err(at)?,
                "scgi_cache_max_range_offset" => level.scgi_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
                "uwsgi_cache_revalidate" => level.uwsgi_cache_revalidate = flag(d).map_err(at)?,
                "uwsgi_cache_background_update" => level.uwsgi_cache_background_update = flag(d).map_err(at)?,
                "uwsgi_cache_lock" => level.uwsgi_cache_lock = flag(d).map_err(at)?,
                "uwsgi_cache_lock_timeout" => level.uwsgi_cache_lock_timeout = millis(&d.args[0]).map_err(at)?,
                "uwsgi_cache_lock_age" => level.uwsgi_cache_lock_age = millis(&d.args[0]).map_err(at)?,
                "uwsgi_cache_max_range_offset" => level.uwsgi_cache_max_range_offset = Some(offset(&d.args[0]).map_err(|_| invalid())?),
                "fastcgi_cache_use_stale" | "scgi_cache_use_stale" | "uwsgi_cache_use_stale" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_header", "updating", "http_500", "http_503", "http_403", "http_404", "http_429", "non_idempotent", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    *match d.name.as_str() { "scgi_cache_use_stale" => &mut level.scgi_cache_use_stale, "uwsgi_cache_use_stale" => &mut level.uwsgi_cache_use_stale, _ => &mut level.fastcgi_cache_use_stale } = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "proxy_force_ranges" => level.proxy_force_ranges = flag(d).map_err(at)?,
                "max_ranges" => level.max_ranges = Some(d.args[0].parse().map_err(|_| at("invalid number".into()))?),
                "proxy_ignore_headers" | "fastcgi_ignore_headers" | "grpc_ignore_headers" | "scgi_ignore_headers" | "uwsgi_ignore_headers" => {
                    const VALUES: &[&str] = &["x-accel-redirect", "x-accel-expires", "x-accel-limit-rate", "x-accel-buffering", "x-accel-charset", "expires", "cache-control", "set-cookie", "vary"];
                    let all = block.iter().filter(|v| v.name == d.name).flat_map(|v| v.args.iter().map(move |a| (a, &v.at)));
                    *match d.name.as_str() { "proxy_ignore_headers" => &mut level.proxy_ignore_headers, "fastcgi_ignore_headers" => &mut level.fastcgi_ignore_headers, "scgi_ignore_headers" => &mut level.scgi_ignore_headers, "uwsgi_ignore_headers" => &mut level.uwsgi_ignore_headers, _ => &mut level.grpc_ignore_headers } = all.map(|(a, at)| Some(a.to_ascii_lowercase()).filter(|l| VALUES.contains(&l.as_str())).ok_or_else(|| format!("invalid value \"{a}\" in {at}"))).collect::<Result<_, _>>()?;
                }
                "proxy_request_buffering" => level.proxy_request_buffering = flag(d).map_err(at)?,
                "proxy_http_version" => {
                    let version = ["1.0", "1.1", "2"].iter().position(|v| *v == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"proxy_http_version\" directive, it must be \"1.0\", \"1.1\" or \"2\"", d.args[0])))?;
                    (level.proxy_http_11, level.proxy_h2) = (version > 0, version == 2);
                }
                "proxy_max_temp_file_size" => level.proxy_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "proxy_temp_path" => {
                    level.proxy_temp_path = self.path(&d.args[0]);
                    level.proxy_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                    self.temp_path(&d.args[0], &level.proxy_temp_levels, Some(&d.at))?;
                }
                "fastcgi_temp_path" => {
                    level.fastcgi_temp_path = self.path(&d.args[0]);
                    level.fastcgi_temp_levels = temp_levels(&d.args[1..]).ok_or_else(invalid)?;
                    self.temp_path(&d.args[0], &level.fastcgi_temp_levels, Some(&d.at))?;
                }
                "proxy_bind" => level.proxy_bind = proxy_bind(&d.args).map_err(at)?,
                "fastcgi_bind" => level.fastcgi_bind = proxy_bind(&d.args).map_err(at)?,
                "grpc_bind" => level.grpc_bind = proxy_bind(&d.args).map_err(at)?,
                "fastcgi_next_upstream_tries" => level.fastcgi_next_upstream_tries = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "fastcgi_next_upstream_timeout" => level.fastcgi_next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
                "fastcgi_send_timeout" => level.fastcgi_send_timeout = millis(&d.args[0]).map_err(at)?,
                "fastcgi_connect_timeout" => level.fastcgi_connect_timeout = millis(&d.args[0]).map_err(at)?,
                "fastcgi_socket_keepalive" => level.fastcgi_socket_keepalive = flag(d).map_err(at)?,
                "grpc_socket_keepalive" => level.grpc_socket_keepalive = flag(d).map_err(at)?,
                "fastcgi_send_lowat" | "proxy_send_lowat" => {
                    size(&d.args[0]).map_err(|_| invalid())?;
                    self.obsolete.push(format!("\"{}\" is not supported, ignored in {}", d.name, d.at));
                }
                "proxy_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                    (Ok(n @ 1..), Ok(size @ 1..)) => level.proxy_buffers = (n as usize, size as usize),
                    _ => return Err(invalid()),
                },
                "client_body_in_file_only" => {
                    let value = ["off", "on", "clean"].iter().position(|v| v.eq_ignore_ascii_case(&d.args[0])).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))?;
                    (level.body_in_file_only, level.body_clean) = (value > 0, value == 2);
                }
                "client_body_temp_path" => {
                    level.body_temp_path = self.path(&d.args[0]);
                    level.body_temp_levels = temp_levels(&d.args[1..]).ok_or_else(|| at("invalid value".into()))?;
                    self.temp_path(&d.args[0], &level.body_temp_levels, Some(&d.at))?;
                }
                "default_type" => level.default_type = d.args[0].clone(),
                "types" => {
                    let types = types.get_or_insert_default();
                    for t in d.block.as_deref().unwrap_or_default() {
                        if t.block.is_some() { return Err(format!("unexpected \"{{\" in {}", t.at)); }
                        types.extend(t.args.iter().map(|ext| (ext.to_ascii_lowercase(), t.name.clone())));
                    }
                }
                "grpc_set_header" => grpc_headers.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, Written { value: d.args[1].clone(), at: d.at.clone() })),
                "grpc_buffer_size" => level.grpc_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "grpc_connect_timeout" | "grpc_read_timeout" | "grpc_send_timeout" => level.grpc_timeouts[["grpc_connect_timeout", "grpc_read_timeout", "grpc_send_timeout"].iter().position(|n| *n == d.name).unwrap_or(0)] = millis(&d.args[0]).map_err(at)?,
                "proxy_set_header" => proxy_headers.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, Written { value: d.args[1].clone(), at: d.at.clone() })),
                "resolver" => level.resolver = Some(Arc::new(Resolver::parse(&d.args, &d.at).map_err(at)?)),
                "resolver_timeout" => level.resolver_timeout = seconds(&d.args[0]).map_err(at)?,
                "proxy_connect_timeout" => level.proxy_connect_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_read_timeout" => level.proxy_read_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_send_timeout" => level.proxy_send_timeout = millis(&d.args[0]).map_err(at)?,
                "fastcgi_read_timeout" => level.fastcgi_read_timeout = millis(&d.args[0]).map_err(at)?,
                "fastcgi_buffer_size" => level.fastcgi_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "fastcgi_busy_buffers_size" => level.fastcgi_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "fastcgi_temp_file_write_size" => level.fastcgi_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "fastcgi_max_temp_file_size" => level.fastcgi_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "fastcgi_limit_rate" => level.fastcgi_limit_rate = size_value(&d.args[0]).map_err(|_| invalid())?,
                "scgi_buffer_size" => level.scgi_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "scgi_busy_buffers_size" => level.scgi_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "scgi_temp_file_write_size" => level.scgi_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "scgi_max_temp_file_size" => level.scgi_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "scgi_limit_rate" => level.scgi_limit_rate = size_value(&d.args[0]).map_err(|_| invalid())?,
                "uwsgi_buffer_size" => level.uwsgi_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "uwsgi_busy_buffers_size" => level.uwsgi_busy_buffers_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "uwsgi_temp_file_write_size" => level.uwsgi_temp_file_write_size = Some(size(&d.args[0]).map_err(|_| invalid())? as usize),
                "uwsgi_max_temp_file_size" => level.uwsgi_max_temp_file_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "uwsgi_limit_rate" => level.uwsgi_limit_rate = size_value(&d.args[0]).map_err(|_| invalid())?,
                "uwsgi_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                    (Ok(n @ 1..), Ok(size @ 1..)) => level.uwsgi_buffers = (n as usize, size as usize),
                    _ => return Err(invalid()),
                },
                "scgi_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                    (Ok(n @ 1..), Ok(size @ 1..)) => level.scgi_buffers = (n as usize, size as usize),
                    _ => return Err(invalid()),
                },
                "fastcgi_buffers" => match (scaled(&d.args[0], &[("", 1)]), size(&d.args[1])) {
                    (Ok(n @ 1..), Ok(size @ 1..)) => level.fastcgi_buffers = (n as usize, size as usize),
                    _ => return Err(invalid()),
                },
                "send_timeout" => level.send_timeout = seconds(&d.args[0]).map_err(at)?,
                "proxy_intercept_errors" => level.proxy_intercept_errors = flag(d).map_err(at)?,
                "proxy_pass_request_headers" => level.proxy_pass_request_headers = flag(d).map_err(at)?,
                "proxy_pass_request_body" => level.proxy_pass_request_body = flag(d).map_err(at)?,
                "fastcgi_pass_request_body" => level.fastcgi_pass_request_body = flag(d).map_err(at)?,
                "fastcgi_pass_request_headers" => level.fastcgi_pass_request_headers = flag(d).map_err(at)?,
                "fastcgi_keep_conn" => level.fastcgi_keep_conn = flag(d).map_err(at)?,
                "fastcgi_request_buffering" => level.fastcgi_request_buffering = flag(d).map_err(at)?,
                "fastcgi_intercept_errors" => level.fastcgi_intercept_errors = flag(d).map_err(at)?,
                "fastcgi_next_upstream" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_503", "http_403", "http_404", "http_429", "non_idempotent", "updating", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    level.fastcgi_next_upstream = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "fastcgi_param" => {
                    if let Some(a) = d.args.get(2).filter(|a| *a != "if_not_empty") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)); }
                    // Analysis finds fastcgi_param among the directives it keeps, as it did when twinx left it out.
                    if fastcgi_params.is_none() { level.skipped.retain(|s| s.name != "fastcgi_param"); }
                    fastcgi_params.get_or_insert_default().push((d.args[0].clone(), Template::parse(&d.args[1]).map_err(at)?, d.args.len() == 3));
                    let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                    let kept = Skipped { name: d.name.clone(), args: d.args.clone(), file: file.into(), line, level: if ctx == HTTP { "http" } else if ctx == SRV { "server" } else { "location" } };
                    SKIPPED.with_borrow_mut(|t| t.entry(block.as_ptr() as usize).or_default().push(kept.clone()));
                    level.skipped.push(kept);
                    level.skipped_own += 1;
                }
                "fastcgi_catch_stderr" => catch_stderr.get_or_insert_default().push(d.args[0].clone()),
                "fastcgi_split_path_info" | "fastcgi_index" => {
                    if d.name == "fastcgi_index" {
                        level.fastcgi_index = Some(d.args[0].clone());
                    } else {
                        let re = regex::Regex::new(&d.args[0]).map_err(|e| at(format!("pcre2_compile() failed: {e}")))?;
                        if re.captures_len() != 3 { return Err(at(format!("pattern \"{}\" must have 2 captures", d.args[0]))); }
                        level.fastcgi_split_path_info = Some(re);
                    }
                    // Analysis finds them among the directives it keeps, as it did when twinx left them out.
                    let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                    let kept = Skipped { name: d.name.clone(), args: d.args.clone(), file: file.into(), line, level: if ctx == HTTP { "http" } else if ctx == SRV { "server" } else { "location" } };
                    SKIPPED.with_borrow_mut(|t| t.entry(block.as_ptr() as usize).or_default().push(kept.clone()));
                    level.skipped.push(kept);
                    level.skipped_own += 1;
                }
                "fastcgi_pass" => {
                    level.fastcgi = Some(Arc::new(self.proxy(&format!("http://{}", d.args[0])).map_err(at)?));
                    // Analysis finds fastcgi_pass among the directives it keeps, as it did when twinx left it out.
                    let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                    let kept = Skipped { name: d.name.clone(), args: d.args.clone(), file: file.into(), line, level: if ctx == LIF { "if" } else { "location" } };
                    SKIPPED.with_borrow_mut(|t| t.entry(block.as_ptr() as usize).or_default().push(kept.clone()));
                    level.skipped.push(kept);
                    level.skipped_own += 1;
                }
                "disable_symlinks" => {
                    const VALUES: [(&str, u8); 3] = [("off", crate::symlinks::OFF), ("on", crate::symlinks::ON), ("if_not_owner", crate::symlinks::IF_NOT_OWNER)];
                    let mut set = (None, None);
                    for a in &d.args {
                        match (a.strip_prefix("from="), VALUES.iter().find(|v| v.0 == a)) {
                            (Some(f), _) if set.1.is_none() => set.1 = Some(Template::parse(f).map_err(at)?),
                            (None, Some(v)) if set.0.is_none() => set.0 = Some(v.1),
                            _ => return Err(at(format!("invalid parameter \"{a}\""))),
                        }
                    }
                    let Some(mode) = set.0 else { return Err(at("\"off\", \"on\" or \"if_not_owner\" parameter expected".into())) };
                    if mode == crate::symlinks::OFF && set.1.is_some() { return Err(at("\"from=\" cannot be used with \"off\" parameter".into())) }
                    level.disable_symlinks = (mode, set.1);
                }
                "memcached_pass" => level.memcached = Some(Arc::new(self.proxy(&format!("http://{}", d.args[0])).map_err(at)?)),
                "memcached_bind" => level.memcached_bind = proxy_bind(&d.args).map_err(at)?,
                "memcached_socket_keepalive" => level.memcached_socket_keepalive = flag(d).map_err(at)?,
                "memcached_buffer_size" => level.memcached_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "memcached_connect_timeout" => level.memcached_timeouts[0] = millis(&d.args[0]).map_err(at)?,
                "memcached_send_timeout" => level.memcached_timeouts[1] = millis(&d.args[0]).map_err(at)?,
                "memcached_read_timeout" => level.memcached_timeouts[2] = millis(&d.args[0]).map_err(at)?,
                "memcached_next_upstream_tries" => level.memcached_next_upstream_tries = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "memcached_next_upstream_timeout" => level.memcached_next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
                "memcached_gzip_flag" => level.memcached_gzip_flag = d.args[0].parse().map_err(|_| invalid())?,
                "memcached_next_upstream" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_response", "not_found", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    level.memcached_next_upstream = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "proxy_next_upstream" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_502", "http_503", "http_504", "http_403", "http_404", "http_429", "non_idempotent", "updating", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    level.proxy_next_upstream = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "grpc_next_upstream" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_502", "http_503", "http_504", "http_403", "http_404", "http_429", "non_idempotent", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    level.grpc_next_upstream.0 = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "scgi_next_upstream" | "uwsgi_next_upstream" => {
                    const VALUES: &[&str] = &["error", "timeout", "invalid_header", "http_500", "http_503", "http_403", "http_404", "http_429", "non_idempotent", "off"];
                    if let Some(a) = d.args.iter().find(|a| !VALUES.contains(&a.as_str())) { return Err(at(format!("invalid value \"{a}\""))); }
                    (if d.name == "uwsgi_next_upstream" { &mut level.uwsgi_next_upstream } else { &mut level.scgi_next_upstream }).0 = if d.args.iter().any(|a| a == "off") { Vec::new() } else { d.args.clone() };
                }
                "uwsgi_next_upstream_tries" => level.uwsgi_next_upstream.1 = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "uwsgi_next_upstream_timeout" => level.uwsgi_next_upstream.2 = millis(&d.args[0]).map_err(at)?,
                "uwsgi_bind" => level.uwsgi_bind = proxy_bind(&d.args).map_err(at)?,
                "uwsgi_socket_keepalive" => level.uwsgi_socket_keepalive = flag(d).map_err(at)?,
                "uwsgi_connect_timeout" | "uwsgi_read_timeout" | "uwsgi_send_timeout" => level.uwsgi_timeouts[["uwsgi_connect_timeout", "uwsgi_read_timeout", "uwsgi_send_timeout"].iter().position(|n| *n == d.name).unwrap_or(0)] = millis(&d.args[0]).map_err(at)?,
                "scgi_next_upstream_tries" => level.scgi_next_upstream.1 = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "scgi_next_upstream_timeout" => level.scgi_next_upstream.2 = millis(&d.args[0]).map_err(at)?,
                "scgi_bind" => level.scgi_bind = proxy_bind(&d.args).map_err(at)?,
                "scgi_socket_keepalive" => level.scgi_socket_keepalive = flag(d).map_err(at)?,
                "scgi_connect_timeout" | "scgi_read_timeout" | "scgi_send_timeout" => level.scgi_timeouts[["scgi_connect_timeout", "scgi_read_timeout", "scgi_send_timeout"].iter().position(|n| *n == d.name).unwrap_or(0)] = millis(&d.args[0]).map_err(at)?,
                "grpc_next_upstream_tries" => level.grpc_next_upstream.1 = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "grpc_next_upstream_timeout" => level.grpc_next_upstream.2 = millis(&d.args[0]).map_err(at)?,
                "grpc_intercept_errors" => level.grpc_intercept_errors = flag(d).map_err(at)?,
                "proxy_next_upstream_tries" => level.proxy_next_upstream_tries = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "proxy_next_upstream_timeout" => level.proxy_next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
                "proxy_hide_header" => hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "proxy_pass_header" => passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "fastcgi_hide_header" => fastcgi_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "fastcgi_pass_header" => fastcgi_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "grpc_hide_header" => grpc_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "scgi_hide_header" => scgi_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "scgi_pass_header" => scgi_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "scgi_intercept_errors" => level.scgi_intercept_errors = flag(d).map_err(at)?,
                "scgi_force_ranges" => level.scgi_force_ranges = flag(d).map_err(at)?,
                "scgi_ignore_client_abort" => level.scgi_ignore_client_abort = flag(d).map_err(at)?,
                "uwsgi_hide_header" => uwsgi_hidden.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "uwsgi_pass_header" => uwsgi_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "uwsgi_intercept_errors" => level.uwsgi_intercept_errors = flag(d).map_err(at)?,
                "uwsgi_force_ranges" => level.uwsgi_force_ranges = flag(d).map_err(at)?,
                "uwsgi_ignore_client_abort" => level.uwsgi_ignore_client_abort = flag(d).map_err(at)?,
                "uwsgi_string" => level.uwsgi_string = Some(d.args[0].clone()),
                "grpc_pass_header" => grpc_passed.get_or_insert_default().push(d.args[0].to_ascii_lowercase()),
                "gzip_static" => level.gzip_static = [("off", None), ("on", Some(false)), ("always", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"gzip_static\" directive, it must be \"on\", \"off\" or \"always\"", d.args[0])))?.1,
                "gunzip" => level.gunzip = flag(d).map_err(at)?,
                "gzip" => level.gzip = flag(d).map_err(at)?,
                "keepalive_requests" => level.keepalive_requests = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "keepalive_timeout" | "keepalive_time" => {
                    let secs = d.args.iter().map(|a| crate::expires::parse_time(a).filter(|s| *s >= 0)).collect::<Option<Vec<_>>>();
                    let secs = secs.ok_or_else(|| at(format!("\"{}\" directive invalid value", d.name)))?;
                    let time = Duration::from_secs(secs[0] as u64);
                    if d.name == "keepalive_time" { level.keepalive_time = time } else { level.keepalive_timeout = time }
                    if let Some(&header) = secs.get(1) { level.keepalive_header = Some(header as u64); }
                }
                "keepalive_disable" => {
                    let unknown = d.args.iter().find(|a| !["none", "msie6", "safari"].contains(&a.as_str()));
                    if let Some(a) = unknown { return Err(at(format!("invalid value \"{a}\""))); }
                    (level.keepalive_disable_msie6, level.keepalive_disable_safari) = (d.args.iter().any(|a| a == "msie6"), d.args.iter().any(|a| a == "safari"));
                }
                "gzip_types" => level.gzip_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
                "gzip_vary" => level.gzip_vary = flag(d).map_err(at)?,
                "etag" => level.etag = flag(d).map_err(at)?,
                "log_subrequest" => level.log_subrequest = flag(d).map_err(at)?,
                "gzip_proxied" => level.gzip_proxied = d.args.iter().try_fold(0, |mask, a| {
                    GZIP_PROXIED.iter().find(|m| m.0 == a).map(|m| mask | m.1).ok_or_else(|| at(format!("invalid value \"{a}\"")))
                })?,
                // nginx keeps the regexes of the block's own gzip_disable, or else the parent's,
                // and "msie6" once set in the block or a parent.
                "gzip_disable" => {
                    let regexes = disables.get_or_insert_default();
                    for a in &d.args {
                        if a == "msie6" { level.gzip_disable_msie6 = true; continue; }
                        regexes.push(regex::Regex::new(&format!("(?i){}", pcre(a))).map_err(|e| at(format!("pcre2_compile() failed: {e} in \"{a}\"")))?);
                    }
                }
                "gzip_min_length" => level.gzip_min_length = size(&d.args[0]).map_err(at)?,
                "gzip_comp_level" => {
                    let n = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?;
                    level.gzip_comp_level = n.parse().ok().filter(|l| (1..=9).contains(l)).ok_or_else(|| at("value must be between 1 and 9".into()))?;
                }
                // Only checked: twinx compresses in buffers of its own, and the body is the same.
                "gzip_window" | "gzip_hash" => {
                    let n = size(&d.args[0]).map_err(|_| invalid())?;
                    let (top, sizes) = if d.name == "gzip_window" { (15, "512, 1k, 2k, 4k, 8k, 16k, or 32k") } else { (17, "512, 1k, 2k, 4k, 8k, 16k, 32k, 64k, or 128k") };
                    let bits = (9..=top).find(|b| n == 1 << b).ok_or_else(|| at(format!("\"{}\" directive must be {sizes}", d.name)))? as u8;
                    if d.name == "gzip_window" { level.gzip_window = bits } else { level.gzip_hash = bits - 8 }
                }
                "postpone_gzipping" => level.postpone_gzipping = size(&d.args[0]).map_err(|_| invalid())? as usize,
                // gunzip_buffers is only checked: the number and size of the buffers nginx
                // decompresses into; twinx's stream makes the same bytes whatever they are, and
                // only how the body is cut into chunks may differ.
                "gzip_buffers" | "gunzip_buffers" => {
                    let n = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse::<u64>().ok()).filter(|n| *n > 0);
                    let (Some(n), Ok(s)) = (n, size(&d.args[1])) else { return Err(invalid()) };
                    if s == 0 { return Err(invalid()) }
                    if d.name == "gzip_buffers" { level.gzip_buffers = (n.min(usize::MAX as u64) as usize, s as usize); }
                }
                "gzip_no_buffer" => level.gzip_no_buffer = flag(d).map_err(at)?,
                // A connection closed for a timeout or `return 444` is reset, not closed with a FIN.
                "reset_timedout_connection" => level.reset_timedout_connection = flag(d).map_err(at)?,
                // Only checked: they tune how nginx reads or writes files, not what a client gets.
                // open_file_cache_events needs kqueue's vnode events, which Linux has not, so
                // nginx itself never uses it there.
                "aio_write" | "open_file_cache_events" => { flag(d).map_err(at)?; }
                // Only checked: nginx reads a body into one buffer to spare a copy; $request_body
                // and what is passed upstream are the same without it.
                "client_body_in_single_buffer" => { flag(d).map_err(at)?; }
                "directio" if d.args[0] == "off" => level.directio = None,
                "directio" => level.directio = Some(offset(&d.args[0]).map_err(|_| invalid())?),
                "directio_alignment" => level.directio_alignment = offset(&d.args[0]).map_err(|_| invalid())?,
                // request_pool_size is only checked: it sizes nginx's memory pool of a request,
                // which twinx has none of.
                "read_ahead" | "request_pool_size" => { pool_size(&d.name, size(&d.args[0]).map_err(|_| invalid())?).map_err(at)?; }
                "send_lowat" => {
                    size(&d.args[0]).map_err(|_| invalid())?;
                    self.obsolete.push(format!("\"send_lowat\" is not supported, ignored in {}", d.at));
                }
                // Obsolete: nginx only warns, whatever the value.
                "http2_max_field_size" | "http2_max_header_size" | "http2_max_requests" | "http2_idle_timeout" | "http2_recv_timeout" => {
                    let instead = match d.name.as_str() { "http2_max_requests" => "keepalive_requests", "http2_idle_timeout" => "keepalive_timeout", "http2_recv_timeout" => "client_header_timeout", _ => "large_client_header_buffers" };
                    self.obsolete.push(format!("the \"{}\" directive is obsolete, use the \"{instead}\" directive instead in {}", d.name, d.at));
                }
                "http2_push" | "http2_push_preload" | "http2_max_concurrent_pushes" => self.obsolete.push(format!("the \"{}\" directive is obsolete, ignored in {}", d.name, d.at)),
                // Only checked: they size nginx's own memory (the pool of an HTTP/2 connection,
                // each worker's read buffer, the table that finds a stream by its id), not what a
                // client gets; twinx's HTTP/2 library keeps its own.
                "http2_pool_size" => { pool_size(&d.name, size(&d.args[0]).map_err(|_| invalid())?).map_err(at)?; }
                "http2_recv_buffer_size" => if size(&d.args[0]).map_err(|_| invalid())? <= 16 { return Err(at(format!("\"{}\" directive value is too small", d.name))) },
                "http2_streams_index_size" => {
                    let n: u64 = d.args[0].parse().ok().filter(|_| atoi(&d.args[0])).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?;
                    if !n.is_power_of_two() { return Err(at(format!("\"{}\" directive must be a power of two", d.name))) }
                }
                // nginx compiles a pool name with variables as a complex value and looks the pool
                // up at run time, so only the variables are checked at load.
                "aio" => match d.args[0].as_str() {
                    "on" | "off" | "threads" | "threads=default" => {}
                    a if a.starts_with("threads=") && a[8..].contains('$') => { Template::parse(&a[8..]).map_err(at)?; }
                    a if a.starts_with("threads=") && self.thread_pools.iter().any(|p| *p == a[8..]) => {}
                    a if a.starts_with("threads=") => return Err(at(format!("unknown thread pool \"{}\"", &a[8..]))),
                    _ => return Err(invalid()),
                },
                // nginx's cache keeps a file's descriptor and metadata for open_file_cache_valid
                // (src/ofc.rs). A location shares the cache of the level it inherits it from.
                "open_file_cache" => {
                    let (mut off, mut max, mut inactive) = (false, 0, 60);
                    for a in &d.args {
                        let bad = || at(format!("invalid \"open_file_cache\" parameter \"{a}\""));
                        let digits = |v: &str| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit());
                        if let Some(v) = a.strip_prefix("max=") {
                            max = Some(v).filter(|v| digits(v)).and_then(|v| v.parse::<i64>().ok()).filter(|&n| n > 0).ok_or_else(bad)?;
                        } else if let Some(v) = a.strip_prefix("inactive=") {
                            inactive = crate::expires::parse_time(v).filter(|&t| t >= 0).ok_or_else(bad)?;
                        } else if a == "off" {
                            off = true;
                        } else {
                            return Err(bad());
                        }
                    }
                    level.open_file_cache = if off { None } else {
                        if max == 0 { return Err(at("\"open_file_cache\" must have the \"max\" parameter".into())); }
                        Some(Arc::new(crate::ofc::Cache::new(max as usize, inactive as u64)))
                    };
                }
                "open_file_cache_valid" => level.open_file_cache_use.valid = seconds(&d.args[0]).map_err(|_| invalid())?.as_secs(),
                "open_file_cache_min_uses" => level.open_file_cache_use.min_uses = Some(&d.args[0]).filter(|a| !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit())).and_then(|a| a.parse::<i64>().ok())
                    .ok_or_else(|| at("\"open_file_cache_min_uses\" directive invalid number".into()))? as u64,
                "open_file_cache_errors" => level.open_file_cache_use.errors = flag(d).map_err(at)?,
                "sendfile" => level.sendfile = flag(d).map_err(at)?,
                "sendfile_max_chunk" => level.sendfile_max_chunk = size(&d.args[0]).map_err(|_| invalid())?,
                "tcp_nopush" => level.tcp_nopush = flag(d).map_err(at)?,
                "postpone_output" => level.postpone_output = size(&d.args[0]).map_err(|_| invalid())?,
                "tcp_nodelay" => level.tcp_nodelay = flag(d).map_err(at)?,
                "gzip_http_version" => level.gzip_http_11 = ["1.0", "1.1"].iter().position(|v| *v == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? == 1,
                "post_action" => level.post_action = Some(d.args[0].clone()).filter(|a| a != "off"),
                "expires" => level.expires = Some(expires(&d.args).map_err(at)?),
                "limit_rate" => level.limit_rate = size_value(&d.args[0]).map_err(at)?,
                "limit_rate_after" => level.limit_rate_after = size_value(&d.args[0]).map_err(at)?,
                "proxy_method" => level.proxy_method = Some(Template::parse(&d.args[0]).map_err(at)?),
                "early_hints" => level.early_hints = d.args.iter().map(|a| Template::parse(a)).collect::<Result<_, _>>().map_err(at)?,
                "proxy_set_body" => level.proxy_set_body = Some(Template::parse(&d.args[0]).map_err(at)?),
                "autoindex" => level.autoindex = flag(d).map_err(at)?,
                "stub_status" => level.stub_status = true,
                "empty_gif" => level.empty_gif = true,
                "random_index" => level.random_index = flag(d).map_err(at)?,
                "slice" => level.slice = size(&d.args[0]).map_err(at)?,
                "secure_link" => { Template::parse(&d.args[0]).map_err(at)?; secure_link[0] = Some(d) }
                "secure_link_md5" => { Template::parse(&d.args[0]).map_err(at)?; secure_link[1] = Some(d) }
                "secure_link_secret" => secure_link[2] = Some(d),
                "userid" | "userid_service" | "userid_name" | "userid_domain" | "userid_path" | "userid_expires" | "userid_flags" | "userid_p3p" | "userid_mark" => Arc::make_mut(&mut level.userid).directive(&d.name, &d.args).map_err(at)?,
                "valid_referers" => level.referers = Some(std::sync::Arc::new(crate::referer::Referers::parse(&d.args).map_err(at)?)),
                // Plain numbers, checked with the http block and used for the referer hash.
                "referer_hash_max_size" | "referer_hash_bucket_size" => {}
                "mp4" => level.mp4 = true,
                "flv" => level.flv = true,
                "msie_refresh" => level.msie_refresh = flag(d).map_err(at)?,
                "mp4_buffer_size" => level.mp4_buffer_size = size(&d.args[0]).map_err(|_| invalid())?,
                "mp4_max_buffer_size" => level.mp4_max_buffer_size = size(&d.args[0]).map_err(|_| invalid())?,
                "mp4_start_key_frame" => level.mp4_start_key_frame = flag(d).map_err(at)?,
                "ssi" => level.ssi = flag(d).map_err(at)?,
                "ssi_types" => level.ssi_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
                "ssi_last_modified" => level.ssi_last_modified = flag(d).map_err(at)?,
                "ssi_silent_errors" => level.ssi_silent_errors = flag(d).map_err(at)?,
                "ssi_value_length" => level.ssi_value_length = size(&d.args[0]).map_err(|_| invalid())? as usize,
                // Only checked: the size from which nginx sends an SSI part of a file with
                // sendfile; the bytes are the same.
                "ssi_min_file_chunk" => { size(&d.args[0]).map_err(|_| invalid())?; }
                "ssi_ignore_recycled_buffers" => level.ssi_ignore_recycled_buffers = flag(d).map_err(at)?,
                "subrequest_output_buffer_size" => level.subrequest_output_buffer_size = size(&d.args[0]).map_err(|_| invalid())? as usize,
                "fastcgi_buffering" => level.fastcgi_buffering = flag(d).map_err(at)?,
                "fastcgi_force_ranges" => level.fastcgi_force_ranges = flag(d).map_err(at)?,
                "autoindex_format" => level.autoindex_format = crate::autoindex::Format::parse(&d.args[0]).map_err(at)?,
                "autoindex_exact_size" => level.autoindex_exact_size = flag(d).map_err(at)?,
                "autoindex_localtime" => level.autoindex_localtime = flag(d).map_err(at)?,
                "modern_browser" | "ancient_browser" | "modern_browser_value" | "ancient_browser_value" => browser.get_or_insert_default().directive(&d.name, &d.args).map_err(at)?,
                "charset" => level.charset = (d.args[0] != "off").then(|| Template::parse(&d.args[0])).transpose().map_err(at)?,
                "source_charset" => level.source_charset = Some(Template::parse(&d.args[0]).map_err(at)?),
                "override_charset" => level.override_charset = flag(d).map_err(at)?,
                "charset_types" => level.charset_types = Some(d.args.iter().map(|t| t.to_ascii_lowercase()).collect()),
                "charset_map" => match crate::charset::map(&d.args, d.block.as_deref().unwrap_or_default(), &level.charset_maps) {
                    // What twinx does not implement is only noted when checking, and the rest is still read.
                    Err(e) if crate::config::analyzing() && e.ends_with("is not implemented by twinx") => crate::config::note(&d.at, e),
                    map => { let map = map.map_err(at)?; Arc::make_mut(&mut level.charset_maps).push(map); }
                },
                "auth_basic" => level.auth_basic = Some(Template::parse(&d.args[0]).map_err(at)?),
                "auth_delay" => level.auth_delay = millis(&d.args[0]).map_err(at)?,
                "mirror" => match (&mut mirrors, d.args[0] == "off") {
                    (None, true) => mirrors = Some(Vec::new()),
                    (None, false) => mirrors = Some(vec![d.args[0].clone()]),
                    (Some(m), false) if !m.is_empty() => m.push(d.args[0].clone()),
                    _ => return Err(at("\"mirror\" directive is duplicate".into())),
                },
                "mirror_request_body" => level.mirror_request_body = flag(d).map_err(at)?,
                "auth_request" => level.auth_request = Some(d.args[0].clone()).filter(|u| u != "off"),
                "add_before_body" | "add_after_body" => level.addition[usize::from(d.name == "add_after_body")] = d.args[0].clone(),
                "addition_types" => level.addition_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
                "sub_filter" => {
                    if d.args[0].is_empty() { return Err(at("empty search pattern".to_string())); }
                    let subs = subs.get_or_insert_default();
                    if subs.len() == 255 { return Err(at("number of search patterns exceeds 255".to_string())); }
                    subs.push((Template::parse(&d.args[0].to_ascii_lowercase()).map_err(at)?, Template::parse(&d.args[1]).map_err(at)?));
                }
                "dav_methods" => level.dav_methods = d.args.iter().try_fold(0, |m, a| {
                    if a.eq_ignore_ascii_case("off") { return Ok(m); }
                    crate::dav::METHODS.iter().find(|x| x.0.eq_ignore_ascii_case(a)).map(|x| m | x.1).ok_or_else(|| at(format!("invalid value \"{a}\"")))
                })?,
                "proxy_store" | "fastcgi_store" | "scgi_store" | "uwsgi_store" => *match d.name.as_str() { "proxy_store" => &mut level.proxy_store, "scgi_store" => &mut level.scgi_store, "uwsgi_store" => &mut level.uwsgi_store, _ => &mut level.fastcgi_store } = match d.args[0].as_str() { "off" => None, "on" => Some(None), a => Some(Some(Template::parse(a).map_err(at)?)) },
                "proxy_store_access" | "fastcgi_store_access" | "scgi_store_access" | "uwsgi_store_access" => *match d.name.as_str() { "proxy_store_access" => &mut level.proxy_store_access, "scgi_store_access" => &mut level.scgi_store_access, "uwsgi_store_access" => &mut level.uwsgi_store_access, _ => &mut level.fastcgi_store_access } = crate::dav::access(&d.args).map_err(at)?,
                "dav_access" => level.dav_access = crate::dav::access(&d.args).map_err(at)?,
                "create_full_put_path" => level.create_full_put_path = flag(d).map_err(at)?,
                "min_delete_depth" => level.min_delete_depth = d.args[0].parse().map_err(|_| at(format!("invalid number \"{}\"", d.args[0])))?,
                "sub_filter_once" => level.sub_filter_once = flag(d).map_err(at)?,
                "sub_filter_last_modified" => level.sub_filter_last_modified = flag(d).map_err(at)?,
                "sub_filter_types" => level.sub_filter_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
                "auth_request_set" => auth_sets.get_or_insert_default().push(set(&d.args, &d.at).map_err(at)?),
                "limit_req" => { let l = limits.get_or_insert_default(); l.push(crate::limit::limit(&d.args, l, &self.limit_zones).map_err(at)?) }
                "limit_req_log_level" => level.limit_req_log_level = LEVELS[1..5].iter().position(|l| *l == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? + 1,
                "limit_req_status" => level.limit_req_status = d.args[0].parse().ok().filter(|s| (400..600).contains(s)).ok_or_else(|| at("value must be between 400 and 599".into()))?,
                "limit_req_dry_run" => level.limit_req_dry_run = flag(d).map_err(at)?,
                "limit_conn" => { let l = conns.get_or_insert_default(); l.push(crate::limit::conn_limit(&d.args, l, &self.conn_zones).map_err(at)?) }
                "limit_conn_log_level" => level.limit_conn_log_level = LEVELS[1..5].iter().position(|l| *l == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? + 1,
                "limit_conn_status" => level.limit_conn_status = d.args[0].parse().ok().filter(|s| (400..600).contains(s)).ok_or_else(|| at("value must be between 400 and 599".into()))?,
                "limit_conn_dry_run" => level.limit_conn_dry_run = flag(d).map_err(at)?,
                "allow" | "deny" => {
                    access.get_or_insert_default().push((access_net(&d.args[0]).map_err(at)?, d.name == "allow"));
                }
                "satisfy" => level.satisfy_any = ["all", "any"].iter().position(|v| *v == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"satisfy\" directive, it must be \"all\" or \"any\"", d.args[0])))? == 1,
                "set_real_ip_from" => real_from.get_or_insert_default().extend(real_ip_from(&d.args[0]).map_err(at)?),
                "real_ip_header" => level.real_ip_header = d.args[0].clone(),
                "real_ip_recursive" => level.real_ip_recursive = flag(d).map_err(at)?,
                "http2_chunk_size" => level.http2_chunk_size = size(&d.args[0]).map_err(at)?.try_into().ok().filter(|&n| n > 0).ok_or_else(|| at("the http2 chunk size cannot be zero".into()))?,
                "http2_body_preread_size" => level.http2_body_preread_size = size(&d.args[0]).map_err(at)?.try_into().ok().filter(|&n| n < 1 << 31).ok_or_else(|| at("value is too large".into()))?,
                // Only checked: the buffers nginx reads a file into when it does not use
                // sendfile; the bytes are the same. As ngx_conf_set_bufs_slot reads it.
                "output_buffers" => { d.args[0].parse::<u64>().ok().filter(|&n| n > 0 && atoi(&d.args[0])).zip(size(&d.args[1]).ok().filter(|&n| n > 0)).ok_or_else(invalid)?; }
                "http2_max_concurrent_streams" => level.http2_max_concurrent_streams = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
                "http3_stream_buffer_size" => level.http3_stream_buffer_size = size(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?,
                "client_header_timeout" => level.client_header_timeout = seconds(&d.args[0]).map_err(at)?,
                "client_body_timeout" => level.client_body_timeout = seconds(&d.args[0]).map_err(at)?,
                "auth_basic_user_file" => level.auth_basic_user_file = Some((Template::parse(&d.args[0]).map_err(at)?, self.prefix.to_path_buf())),
                "proxy_limit_rate" => level.proxy_limit_rate = size_value(&d.args[0]).map_err(at)?,
                "if_modified_since" => level.if_modified_since = [("off", None), ("exact", Some(false)), ("before", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"if_modified_since\" directive, it must be \"off\", \"exact\" or \"before\"", d.args[0])))?.1,
                _ => {}
            }
        }
        if let Some(logs) = logs { level.access_log = logs; }
        if let Some(errors) = errors { level.error_log = errors; }
        level.add_header = inherited(level.add_inherit[0], std::mem::take(&mut level.add_header), headers);
        level.add_trailer = inherited(level.add_inherit[1], std::mem::take(&mut level.add_trailer), trailers);
        if let Some(pages) = pages { level.error_page = pages; }
        let [certificates, keys] = certs;
        if let Some(c) = certificates { level.ssl_certificate = c; }
        if let Some(k) = keys { level.ssl_certificate_key = k; }
        if let Some(c) = commands { level.ssl_conf_command = c; }
        if let Some(k) = ticket_keys { level.ssl_session_ticket_key = k; }
        if let Some(headers) = proxy_headers { level.proxy_set_header = headers; }
        if let Some(m) = mirrors { level.mirror = m; }
        if let Some(b) = browser { level.browser = Some(Arc::new(b.merged(level.browser.as_deref()))); }
        if let Some(headers) = grpc_headers { level.grpc_set_header = headers; }
        if let Some(params) = fastcgi_params { level.fastcgi_param = params; }
        if let Some(params) = uwsgi_params { level.uwsgi_param = params; }
        if let Some(params) = scgi_params { level.scgi_param = params; }
        if let Some(c) = catch_stderr { level.fastcgi_catch_stderr = c; }
        if let Some(sets) = auth_sets { level.auth_request_set = sets; }
        if let Some(subs) = subs { level.sub_filter = subs; }
        if let Some(d) = disables { level.gzip_disable = d; }
        if let Some(limits) = limits { level.limit_req = limits; }
        if let Some(conns) = conns { level.limit_conn = conns; }
        if let Some(from) = real_from { level.real_ip_from = from; }
        if let Some(access) = access { level.access = access; }
        if let Some(types) = types { level.types = Some(Arc::new(types)); }
        if let Some(hidden) = hidden { level.proxy_hide_header = hidden; }
        if let Some(passed) = passed { level.proxy_pass_header = passed; }
        if let Some(hidden) = fastcgi_hidden { level.fastcgi_hide_header = hidden; }
        if let Some(passed) = fastcgi_passed { level.fastcgi_pass_header = passed; }
        if let Some(hidden) = grpc_hidden { level.grpc_hide_header = hidden; }
        if let Some(passed) = grpc_passed { level.grpc_pass_header = passed; }
        if let Some(hidden) = scgi_hidden { level.scgi_hide_header = hidden; }
        if let Some(passed) = scgi_passed { level.scgi_pass_header = passed; }
        if let Some(hidden) = uwsgi_hidden { level.uwsgi_hide_header = hidden; }
        if let Some(passed) = uwsgi_passed { level.uwsgi_pass_header = passed; }
        let [domain, path] = cookies;
        if let Some(domain) = domain { level.proxy_cookie_domain = domain; }
        if let Some(path) = path { level.proxy_cookie_path = path; }
        if secure_link.iter().any(Option::is_some) {
            let [variable, md5, secret] = secure_link.map(|d| d.map(|d| &d.args[0]));
            let template = |t: Option<&String>| t.map(|t| Template::parse(t)).transpose();
            let around = level.secure_link.take().map(|l| (*l).clone()).unwrap_or_default();
            level.secure_link = Some(Arc::new(match secret {
                Some(_) if variable.is_some() || md5.is_some() => return Err(format!("\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\" in {}", secure_link[2].map_or_else(String::new, |d| d.at.to_string()))),
                Some(secret) => crate::secure_link::SecureLink { secret: Some(crate::vars::bytes(secret)), ..Default::default() },
                None => crate::secure_link::SecureLink { variable: template(variable)?.or(around.variable), md5: template(md5)?.or(around.md5), secret: None },
            }));
        }
        if let Some(flags) = flags { level.proxy_cookie_flags = flags; }
        if let Some(redirects) = redirects { level.proxy_redirect = redirects; }
        let ssl = level.proxy.as_ref().is_some_and(|p| p.ssl);
        let used = [ssl && !level.grpc && !level.uwsgi, ssl && level.grpc, ssl && level.uwsgi];
        let unmade = [&level.proxy_ssl, &level.grpc_ssl, &level.uwsgi_ssl].map(|s| s.tls.is_none());
        for (module, name) in ["proxy", "grpc", "uwsgi"].into_iter().enumerate().filter(|m| own_tls[m.0] || (used[m.0] && unmade[m.0])) {
            self.ssl_to_tls([&mut level.proxy_ssl, &mut level.grpc_ssl, &mut level.uwsgi_ssl][module], used[module], name)?;
        }
        if level.proxy_redirect.as_ref().is_some_and(Vec::is_empty) && own_proxy {
            level.proxy_redirect = level.proxy.as_ref().and_then(|p| self.default_redirect(p)).map(|r| vec![r]).or(Some(Vec::new()));
        }
        for (i, d) in ifs {
            let mut inner = Level { script: Vec::new(), ..level.clone() };
            self.level(d.block.as_deref().unwrap_or_default(), if ctx == SRV { SIF } else { LIF }, &mut inner)?;
            if let Op::If(_, body, to, _) = &mut level.script[i] { (*body, *to) = (std::mem::take(&mut inner.script), Arc::new(inner)); }
        }
        if let Some((methods, d)) = limit {
            let mut inner = Level { script: Vec::new(), ..level.clone() };
            self.level(d.block.as_deref().unwrap_or_default(), LMT, &mut inner)?;
            level.limit_except = Some((methods, Arc::new(inner), Written { value: d.args.join(" "), at: d.at.clone() }));
        }
        Ok(())
    }

    fn stream_access_log(&mut self, args: &[String]) -> Result<Option<Arc<crate::stream_proxy::AccessLog>>, Result<String, String>> {
        if args[0] == "off" { return Ok(None) }
        let Some(name) = args.get(1) else { return Err(Err("invalid number of arguments in \"access_log\" directive".into())) };
        let format = match self.stream_formats.get(name) {
            Some(format) => format.clone(),
            None if crate::config::analyzing() => return Ok(None),
            None => return Err(Err(format!("unknown log format \"{name}\""))),
        };
        let LogParameters { buffer, gzip, condition } = log_parameters(args).map_err(Err)?;
        let template = |v: &str| crate::stream_proxy::template_with(v, &self.stream_maps).map_err(Ok);
        let condition = condition.map(|c| template(&c)).transpose()?;
        let path = template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.iter().all(|p| matches!(p, crate::stream_proxy::Piece::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") {
            crate::stream_proxy::Target::File(syslog(params, true).map_err(Err)?)
        } else if literal {
            crate::stream_proxy::Target::File(self.open(&args[0]).map_err(Err)?)
        } else {
            crate::stream_proxy::Target::Path(path)
        };
        let buffer = log_buffer(&target_file(&target), buffer);
        Ok(Some(Arc::new(crate::stream_proxy::AccessLog { target, format, condition, gzip, buffer })))
    }

    fn access_log(&mut self, args: &[String], at: &str) -> Result<Option<Arc<AccessLog>>, String> {
        if args[0] == "off" { return Ok(None); }
        let name = args.get(1).map_or("combined", |n| n.as_str());
        let format = match self.formats.get(name) {
            Some(format) => format.clone(),
            // Read for checking and explaining, the format may be in a file that includes this one.
            None if crate::config::analyzing() => {
                crate::config::note(at, format!("unknown log format \"{name}\", read as \"combined\""));
                self.formats["combined"].clone()
            }
            None => return Err(format!("unknown log format \"{name}\"")),
        };
        let LogParameters { buffer, gzip, condition } = log_parameters(args)?;
        let condition = condition.map(|c| Template::parse(&c)).transpose()?;
        let path = Template::parse(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.0.iter().all(|p| matches!(p, Part::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") { Target::File(syslog(params, true)?) } else if literal { Target::File(self.open(&args[0])?) } else { Target::Path(path) };
        let file = match &target { Target::File(f) => Some(f.clone()), Target::Path(_) => None };
        let buffer = log_buffer(&file, buffer);
        Ok(Some(Arc::new(AccessLog { target, format, condition, gzip, buffer })))
    }

    fn default_redirect(&self, p: &Proxy) -> Option<CookieRewrite> {
        let text = |s: String| Template(vec![Part::Text(s)]);
        let url = format!("{}://{}{}", if p.ssl { "https" } else { "http" }, p.host, p.uri.as_deref().unwrap_or("/"));
        let replacement = if p.uri.is_some() { self.location.clone() } else { "/".to_string() };
        p.url.is_none().then(|| CookieRewrite { pattern: CookiePattern::Text(text(url)), replacement: text(replacement) })
    }

    fn proxy(&self, url: &str) -> Result<Proxy, String> {
        let template = Template::parse(url)?;
        if template.0.iter().any(|p| matches!(p, Part::Var(_))) {
            return Ok(Proxy { host: String::new(), ssl: false, upstream: Arc::new(Upstream::new(Vec::new())), uri: None, url: Some(template), grpc: false, groups: self.upstreams.clone(), implicit: self.implicit.clone() });
        }
        let (rest, ssl) = url.strip_prefix("http://").map(|r| (r, false)).or_else(|| Some((url.strip_prefix("https://")?, true))).ok_or_else(|| format!("invalid URL prefix in \"{url}\""))?;
        if let Some((path, uri)) = unix_url(rest) {
            let upstream = Arc::new(Upstream::new(vec![Peer::new(Addr::Unix(Path::new(path).into()))]));
            return Ok(Proxy { host: "localhost".into(), ssl, upstream, uri, url: None, grpc: false, groups: HashMap::new(), implicit: Implicit::default() });
        }
        let (host, uri) = rest.find('/').map_or((rest, None), |i| (&rest[..i], Some(rest[i..].to_string())));
        if host_port(host, 80).is_some_and(|(_, port)| port == 0) { return Err(format!("invalid port in upstream \"{rest}\"")); }
        let implicit = || {
            let (name, port) = host_port(host, if ssl { 443 } else { 80 }).ok_or(())?;
            let key = format!("{}:{port}", name.to_ascii_lowercase());
            let mut implicit = self.implicit.lock().unwrap();
            if let Some(up) = implicit.get(&key) { return Ok(up.clone()); }
            let peers = match unresolved(name) {
                Some(name) => vec![Peer::new(Addr::Name(name.into(), port))],
                None => addresses(name, port).into_iter().map(Peer::new).collect(),
            };
            let mut up = Upstream::new(peers);
            up.name = name.to_string();
            let up = Arc::new(up);
            if up.peers.is_empty() { return Err(()); }
            implicit.insert(key, up.clone());
            Ok(up)
        };
        let upstream = self.upstreams.get(host).cloned().map_or_else(implicit, Ok);
        let upstream = upstream.map_err(|_| format!("host not found in upstream \"{host}\""))?;
        Ok(Proxy { host: host.to_string(), ssl, upstream, uri, url: None, grpc: false, groups: HashMap::new(), implicit: Implicit::default() })
    }
}

fn user(d: &Directive) -> Result<User, String> {
    account(&d.args[0], d.args.get(1).unwrap_or(&d.args[0]), &format!(" in {}", d.at))
}

fn default_user() -> Result<User, String> {
    // SAFETY: getgrnam() reads a string ended by a zero byte and returns static data or null.
    let group = if unsafe { libc::getgrnam(c"nobody".as_ptr()).is_null() && !libc::getgrnam(c"nogroup".as_ptr()).is_null() } { "nogroup" } else { "nobody" };
    account("nobody", group, "")
}

fn account(user: &str, group: &str, at: &str) -> Result<User, String> {
    let failed = |call: &str, name: &str| {
        let e = std::io::Error::last_os_error();
        let text = e.to_string();
        let reason = match e.raw_os_error() { Some(0) | None => String::new(), Some(n) => format!(" ({n}: {})", text.split(" (os error").next().unwrap_or_default()) };
        format!("{call}(\"{name}\") failed{reason}{at}")
    };
    let (Ok(name), Ok(group_name)) = (std::ffi::CString::new(user), std::ffi::CString::new(group)) else { return Err(failed("getpwnam", user)) };
    // SAFETY: errno is this thread's own; getpwnam() reads a string ended by a zero byte and returns static data or null.
    let pwd = unsafe { *libc::__errno_location() = 0; libc::getpwnam(name.as_ptr()) };
    if pwd.is_null() { return Err(failed("getpwnam", user)) }
    // SAFETY: pwd is not null, read before the next call that may change what it points to.
    let uid = unsafe { (*pwd).pw_uid };
    // SAFETY: as for getpwnam() above.
    let grp = unsafe { *libc::__errno_location() = 0; libc::getgrnam(group_name.as_ptr()) };
    if grp.is_null() { return Err(failed("getgrnam", group)) }
    // SAFETY: grp is not null.
    Ok(User { name, uid, gid: unsafe { (*grp).gr_gid } })
}

/// nginx's checks of the masks: "auto" with at most one mask after it, each of 0, 1 and spaces.
/// The masks of "worker_cpu_affinity", as ngx_set_cpu_affinity reads them: each one from its last
/// character (CPU 0) on, spaces skipped. With "auto" the first mask is every online CPU, and the
/// one given after it, if any, comes last.
fn cpu_affinity(d: &Directive) -> Result<(bool, Vec<Vec<usize>>), String> {
    let auto = d.args[0] == "auto";
    let given = if auto { &d.args[1..] } else { &d.args[..] };
    if auto && given.len() > 1 { return Err(format!("invalid number of arguments in \"worker_cpu_affinity\" directive in {}", d.at)) }
    let mut masks = Vec::new();
    if auto {
        // SAFETY: sysconf() only reads a system value.
        let ncpu = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.clamp(1, 1024) as usize;
        masks.push((0..ncpu).collect());
    }
    for m in given {
        if m.len() > 1024 { return Err(format!("\"worker_cpu_affinity\" supports up to 1024 CPUs only in {}", d.at)) }
        if let Some(c) = m.chars().rev().find(|c| !matches!(c, '0' | '1' | ' ')) { return Err(format!("invalid character \"{c}\" in \"worker_cpu_affinity\" in {}", d.at)) }
        masks.push(m.bytes().rev().filter(|&c| c != b' ').enumerate().filter(|&(_, c)| c == b'1').map(|(i, _)| i).collect());
    }
    Ok((auto, masks))
}

impl Config {
    /// The CPUs worker `n` (counted from 0) binds to, as ngx_get_cpu_affinity: with "auto" the
    /// n-th CPU of the last mask, going round it again past its end, and nothing for an empty
    /// mask; otherwise the n-th mask, or the last one for the workers past them.
    pub fn worker_cpus(&self, n: usize) -> Option<Vec<usize>> {
        let (auto, masks) = self.cpu_affinity.as_ref()?;
        let last = masks.last()?;
        if !auto { return Some(masks.get(n).unwrap_or(last).clone()) }
        (!last.is_empty()).then(|| vec![last[n % last.len()]])
    }
}

fn thread_pools(main: &[Directive]) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for d in main.iter().filter(|d| d.name == "thread_pool" && (2..=3).contains(&d.args.len())) {
        if names.contains(&d.args[0]) { return Err(format!("duplicate thread pool \"{}\" in {}", d.args[0], d.at)) }
        let number = |v: &str| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) && v.parse::<i64>().is_ok();
        let mut threads = false;
        for a in &d.args[1..] {
            if let Some(v) = a.strip_prefix("threads=") {
                if !number(v) || v.parse::<i64>() == Ok(0) { return Err(format!("invalid threads value \"{a}\" in {}", d.at)) }
                threads = true;
            } else if a.strip_prefix("max_queue=").is_some_and(|v| !number(v)) {
                return Err(format!("invalid max_queue value \"{a}\" in {}", d.at));
            }
        }
        if !threads { return Err(format!("\"thread_pool\" must have \"threads\" parameter in {}", d.at)) }
        names.push(d.args[0].clone());
    }
    Ok(names)
}

fn once(before: &[Directive], d: &Directive) -> Result<(), String> {
    let off = (d.name == "proxy_redirect" || d.name.starts_with("proxy_cookie_")) && before.iter().any(|b| b.name == d.name && b.args == ["off"]);
    if !off && REPEATED.contains(&d.name.as_str()) { return Ok(()) }
    let other = match d.name.as_str() { "root" => "alias", "alias" => "root", _ => "" };
    let field = |n: &str| match n { "proxy_downstream_buffer" | "proxy_upstream_buffer" => "proxy_buffer_size", _ => n }.to_string();
    let Some(b) = before.iter().find(|b| field(&b.name) == field(&d.name) || b.name == other) else { return Ok(()) };
    let earlier = if b.name == other { format!(", \"{other}\" directive was specified earlier") } else { String::new() };
    Err(format!("\"{}\" directive is duplicate{earlier} in {}", d.name, d.at))
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Prefix, Exact, Named, Regex }

fn nested(kind: &Match, path: &str, around: Option<(Kind, &str)>) -> Result<(), String> {
    let Some((outer, name)) = around else { return Ok(()) };
    if outer == Kind::Exact { return Err(format!("location \"{path}\" cannot be inside the exact location \"{name}\"")); }
    if outer == Kind::Named { return Err(format!("location \"{path}\" cannot be inside the named location \"{name}\"")); }
    if matches!(kind, Match::Named) { return Err(format!("named location \"{path}\" can be on the server level only")); }
    if !matches!(kind, Match::Regex(_)) && !path.starts_with(name) { return Err(format!("location \"{path}\" is outside location \"{name}\"")); }
    Ok(())
}

fn same_locations(block: &[Directive]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for d in block.iter().filter(|d| d.name == "location") {
        let key = match &d.args[..] {
            [p] if !p.starts_with(['@', '~']) => (false, p),
            [m, p] if m == "=" || m == "^~" => (m == "=", p), _ => continue,
        };
        if !seen.insert(key) { return Err(format!("duplicate location \"{}\" in {}", key.1, d.at)); }
    }
    block.iter().filter(|d| d.name == "location").try_for_each(|d| same_locations(d.block.as_deref().unwrap_or_default()))
}

pub fn unix_url(rest: &str) -> Option<(&str, Option<String>)> {
    let path = rest.get(..5).filter(|p| p.eq_ignore_ascii_case("unix:")).map(|_| &rest[5..])?;
    Some(path.split_once(':').map_or((path, None), |(p, uri)| (p, Some(uri.to_string()))))
}

pub fn host_port(host: &str, default: u16) -> Option<(&str, u16)> {
    let (name, port) = match host.rsplit_once(':') { Some((n, p)) if !p.contains(']') => (n, p.parse().ok()?), _ => (host, default) };
    Some((name.strip_prefix('[').and_then(|n| n.strip_suffix(']')).unwrap_or(name), port))
}

pub fn addresses(name: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = name.parse::<IpAddr>() { return vec![SocketAddr::new(ip, port)]; }
    let Ok(c) = std::ffi::CString::new(name) else { return Vec::new() };
    // SAFETY: the hints are zeroed but for the fields set, the list getaddrinfo()
    // returns is read only before it is freed, and each address is read as
    // the structure its family says it is.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    (hints.ai_family, hints.ai_socktype, hints.ai_flags) = (libc::AF_UNSPEC, libc::SOCK_STREAM, libc::AI_ADDRCONFIG);
    let (mut list, mut ips) = (std::ptr::null_mut(), Vec::<IpAddr>::new());
    if unsafe { libc::getaddrinfo(c.as_ptr(), std::ptr::null(), &hints, &mut list) } != 0 { return Vec::new(); }
    let mut at = list;
    while let Some(ai) = unsafe { at.as_ref() } {
        let v4 = || IpAddr::from(unsafe { *(ai.ai_addr as *const libc::sockaddr_in) }.sin_addr.s_addr.to_ne_bytes());
        let v6 = || IpAddr::from(unsafe { *(ai.ai_addr as *const libc::sockaddr_in6) }.sin6_addr.s6_addr);
        ips.extend(if ai.ai_family == libc::AF_INET { Some(v4()) } else { (ai.ai_family == libc::AF_INET6).then(v6) });
        at = ai.ai_next;
    }
    unsafe { libc::freeaddrinfo(list) };
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

fn proxy_bind(args: &[String]) -> Result<Option<(Template, bool)>, String> {
    if args.len() == 1 && args[0] == "off" { return Ok(None); }
    if let Some(a) = args.get(1).filter(|a| *a != "transparent") { return Err(format!("invalid parameter \"{a}\"")); }
    let address = Template::parse(&args[0])?;
    let literal = address.0.iter().all(|p| matches!(p, Part::Text(_)));
    if literal && local_addr(&args[0]).is_none() { return Err(format!("invalid address \"{}\"", args[0])); }
    Ok(Some((address, args.len() == 2)))
}

pub fn local_addr(s: &str) -> Option<SocketAddr> {
    let ip = |a: &str| a.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0));
    ip(s).or_else(|| s.strip_prefix('[')?.strip_suffix(']').and_then(ip)).or_else(|| s.parse().ok())
}

/// The `buffer=`, `flush=`, `gzip` and `if=` parameters of an access_log. As nginx does, `gzip`
/// without `buffer=` buffers 64k.
fn log_parameters(args: &[String]) -> Result<LogParameters, String> {
    let (mut buffer, mut flush, mut gzip, mut condition) = (None, None, None, None);
    for a in args.iter().skip(2) {
        match a.split_once('=').unwrap_or((a, "")) {
            ("buffer", v) => buffer = Some(size(v).map_err(|_| format!("invalid buffer size \"{v}\""))?).filter(|s| *s > 0),
            ("flush", v) => flush = Some(millis(v).map_err(|_| format!("invalid flush time \"{v}\""))?),
            ("gzip", v) => gzip = Some(if v.is_empty() { 1 } else { v.parse().ok().filter(|l| (1..=9).contains(l)).ok_or_else(|| format!("invalid compression level \"{v}\""))? }),
            ("if", v) => condition = Some(v.to_string()),
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    if flush.is_some() && buffer.is_none() && gzip.is_none() { return Err(format!("no buffer is defined for access_log \"{}\"", args[0])); }
    let buffer = buffer.or(gzip.map(|_| 64 * 1024));
    Ok(LogParameters { buffer: buffer.map(|b| (b as usize, flush)), gzip, condition })
}

/// The buffer of an access log to a file; lines to a syslog server or to a path with variables
/// are written as they come.
fn log_buffer(file: &Option<Arc<crate::log::Log>>, buffer: Option<(usize, Option<Duration>)>) -> Option<Arc<crate::log::Buffer>> {
    let file = file.as_ref().filter(|f| f.syslog.is_none())?;
    buffer.map(|(size, flush)| Arc::new(crate::log::Buffer::new(file.clone(), size, flush)))
}

fn target_file(target: &crate::stream_proxy::Target) -> Option<Arc<crate::log::Log>> {
    match target { crate::stream_proxy::Target::File(f) => Some(f.clone()), crate::stream_proxy::Target::Path(_) => None }
}

struct LogParameters {
    buffer: Option<(usize, Option<Duration>)>,
    gzip: Option<u32>,
    condition: Option<String>,
}

fn log_escape(e: &str) -> Result<Escape, String> {
    let modes = [("default", Escape::Default), ("json", Escape::Json), ("none", Escape::None)];
    modes.into_iter().find(|m| m.0 == e).map(|m| m.1).ok_or_else(|| format!("unknown log format escaping \"{e}\""))
}

fn log_cache(args: &[String]) -> Result<Option<Arc<Cache>>, String> {
    if args[0] == "off" { return Ok(None); }
    let mut values = [("max", 0), ("inactive", 10), ("min_uses", 1), ("valid", 60)];
    for a in args {
        let invalid = format!("invalid \"open_log_file_cache\" parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or(invalid.clone())?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or(invalid.clone())?;
        slot.1 = if ["max", "min_uses"].contains(&name) { value.parse().ok() } else { crate::expires::parse_time(value) }.filter(|v| *v >= 0).ok_or(invalid)?;
    }
    let [max, inactive, min_uses, valid] = values.map(|v| v.1);
    if max == 0 { return Err("\"open_log_file_cache\" must have \"max\" parameter".into()); }
    let secs = |s: i64| Duration::from_secs(s as u64);
    Ok(Some(Arc::new(Cache::new(max as usize, secs(inactive), min_uses as u32, secs(valid)))))
}

fn text(t: &Template) -> Option<String> {
    t.0.iter().map(|p| match p { Part::Text(t) => Some(t.as_str()), Part::Var(_) => None }).collect()
}

fn ssl_to(name: &str) -> Option<(usize, &str)> {
    const NAMES: [&str; 14] = ["session_reuse", "certificate", "certificate_key", "certificate_cache", "password_file", "verify", "trusted_certificate", "crl", "verify_depth", "name", "server_name", "protocols", "ciphers", "conf_command"];
    let (module, rest) = ["proxy_ssl_", "grpc_ssl_", "uwsgi_ssl_"].iter().enumerate().find_map(|(i, p)| name.strip_prefix(p).map(|r| (i, r)))?;
    NAMES.contains(&rest).then_some((module, rest))
}

fn cert_cache(name: &str, args: &[String]) -> Result<Option<Arc<crate::tls::CertCache>>, String> {
    let mut values = [("max", 0), ("inactive", 10), ("valid", 60)];
    for a in args {
        if a == "off" { return Ok(None); }
        let invalid = format!("invalid parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or(invalid.clone())?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or(invalid.clone())?;
        slot.1 = if name == "max" { value.parse().ok().filter(|v| *v > 0) } else { crate::expires::parse_time(value).filter(|v| *v >= 0) }.ok_or(invalid)?;
    }
    let [max, inactive, valid] = values.map(|v| v.1 as u64);
    if max == 0 { return Err(format!("\"{name}\" must have the \"max\" parameter")); }
    Ok(Some(Arc::new(crate::tls::CertCache::new(max as usize, valid, inactive))))
}

fn try_files(args: &[String]) -> Result<TryFiles, String> {
    let (last, files) = args.split_last().unwrap_or((&args[0], &[]));
    let files = files.iter().map(|f| {
        let dir = f.ends_with('/');
        Template::parse(&f[..f.len() - dir as usize]).map(|t| (t, dir))
    });
    let fallback = match last.strip_prefix('=') {
        Some(code) => Fallback::Status(code.parse().ok().filter(|c| *c <= 999).ok_or_else(|| format!("invalid code \"{last}\""))?),
        None => Fallback::Uri(Template::parse(last)?),
    };
    Ok(TryFiles { files: files.collect::<Result<_, _>>()?, fallback, at: String::new(), written: String::new() })
}

fn location(args: &[String]) -> Result<(Match, String), String> {
    let (modifier, path) = if args.len() == 2 { (args[0].as_str(), &args[1]) } else { ("", &args[0]) };
    let kind = match modifier {
        "~" | "~*" => Match::Regex(bytes_regex(path, modifier == "~*").map_err(|e| format!("invalid regular expression \"{path}\": {e}"))?),
        _ => {
            let plain = [("", Match::Prefix), ("=", Match::Exact), ("^~", Match::NoRegex)].into_iter().find(|k| k.0 == modifier);
            let kind = plain.ok_or_else(|| format!("invalid location modifier \"{modifier}\""))?.1;
            if modifier.is_empty() && path.starts_with('@') { Match::Named } else { kind }
        }
    };
    Ok((kind, path.clone()))
}

fn peer(args: &[String]) -> Result<Peer, String> {
    let name = host_port(&args[0], 80).and_then(|(name, port)| Some((unresolved(name)?, port)));
    let addr = match (unix_url(&args[0]), name) {
        (Some((path, _)), _) => Addr::Unix(Path::new(path).into()),
        (None, Some((name, port))) => Addr::Name(name.into(), port),
        (None, None) => listen(&args[0]).map_err(|_| format!("host not found in upstream \"{}\"", args[0]))?.into(),
    };
    if matches!(addr, Addr::Inet(a) if a.port() == 0) || matches!(addr, Addr::Name(_, 0)) { return Err(format!("invalid port in upstream \"{}\"", args[0])); }
    let (mut values, mut backup, mut down, mut drain, mut route) = ([("weight", 1u64), ("max_fails", 1), ("fail_timeout", 10), ("max_conns", 0)], false, false, false, None);
    for a in &args[1..] {
        if a == "backup" { backup = true; continue; }
        if let Some(r) = a.strip_prefix("route=") { route = Some(r.to_string()); continue; }
        if a == "down" || a == "drain" { (down, drain) = (true, a == "drain"); continue; }
        let invalid = || format!("invalid parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or_else(invalid)?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or_else(invalid)?;
        slot.1 = value.trim_end_matches('s').parse().map_err(|_| invalid())?;
        if name == "weight" && slot.1 == 0 { return Err(invalid()); }
    }
    let [weight, max_fails, fail_timeout, max_conns] = values.map(|v| v.1);
    Ok(Peer { addr, name: args[0].as_str().into(), route, weight: weight as i64, max_fails, fail_timeout, backup, down, drain, max_conns })
}

fn http_peer(args: &[String]) -> Result<(Resolving, Peer), String> {
    let (resolve, service) = (args[1..].iter().any(|a| a == "resolve"), args[1..].iter().find_map(|a| a.strip_prefix("service=")));
    let rest = || args[1..].iter().filter(|a| *a != "resolve" && !a.starts_with("service="));
    let host = &args[0];
    if let Some(service) = service {
        if service.is_empty() { return Err("service is empty".into()) }
        if !resolve { return Err(format!("service upstream \"{host}\" requires \"resolve\" parameter")) }
        if host.parse::<SocketAddr>().is_ok() || !host.starts_with('[') && host.matches(':').count() == 1 { return Err(format!("service upstream \"{host}\" may not have port")) }
        if host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok() { return Err(format!("service upstream \"{host}\" requires domain name")) }
        let name = if service.starts_with('_') { format!("{service}.{host}") } else { format!("_{service}._tcp.{host}") };
        let p = peer(&std::iter::once("0.0.0.0:1".to_string()).chain(rest().cloned()).collect::<Vec<_>>())?;
        return Ok((Some((host.clone(), 0, Some(name))), Peer { name: host.as_str().into(), ..p }))
    }
    if resolve && host.parse::<SocketAddr>().is_err() && !host.starts_with("unix:") {
        let (name, port) = host.rsplit_once(':').filter(|(h, _)| !h.is_empty()).ok_or_else(|| format!("no port in upstream \"{host}\""))?;
        let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in upstream \"{host}\""))?;
        let p = peer(&std::iter::once(format!("0.0.0.0:{port}")).chain(rest().cloned()).collect::<Vec<_>>())?;
        return Ok((Some((name.to_string(), port, None)), Peer { name: host.as_str().into(), ..p }))
    }
    Ok((None, peer(&std::iter::once(host.clone()).chain(rest().cloned()).collect::<Vec<_>>())?))
}

fn upstream_keepalive(block: &[Directive]) -> Result<Option<Keepalive>, String> {
    let mut k = Keepalive::default();
    for d in block.iter().filter(|d| d.name.starts_with("keepalive")) {
        let at = |e: String| format!("{e} in {}", d.at);
        let directive = |e: &str| at(format!("\"{}\" directive {e}", d.name));
        let time = || millis(&d.args[0]).map_err(|e| directive(&e));
        match d.name.as_str() {
            "keepalive" => {
                k.max = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"keepalive\" directive", d.args[0])))?;
                if let Some(a) = d.args.get(1).filter(|a| *a != "local") { return Err(at(format!("invalid parameter \"{a}\""))); }
                k.local = d.args.len() > 1;
            }
            "keepalive_requests" => k.requests = d.args[0].parse().map_err(|_| directive("invalid number"))?,
            "keepalive_time" => k.time = time()?,
            _ => k.timeout = time()?,
        }
    }
    Ok((k.max > 0).then_some(k))
}

fn expires(args: &[String]) -> Result<Template, String> {
    let (value, t) = (args.join(" "), Template::parse(&args.join(" "))?);
    let literal = t.0.iter().all(|p| matches!(p, crate::vars::Part::Text(_)));
    if literal && crate::expires::parse(&value).is_none() { return Err(format!("invalid value \"{value}\"")); }
    Ok(t)
}

/// A time in milliseconds, as nginx's ngx_parse_time(s, 0) reads it: units from weeks down to
/// "ms", each once and in that order ("10s5ms"), no years or months, and a number without a unit
/// is seconds.
pub(crate) fn millis(s: &str) -> Result<Duration, String> {
    let (b, mut i, mut total, mut value, mut valid, mut step, mut unit) = (s.as_bytes(), 0, 0i64, 0i64, false, 0, false);
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() {
            value = value.checked_mul(10).and_then(|v| v.checked_add(i64::from(c - b'0'))).ok_or("invalid value")?;
            (valid, unit, i) = (true, false, i + 1);
            continue;
        }
        if c == b' ' && unit { i += 1; continue; }
        let (len, order, scale) = match c {
            b'w' => (1, 1, 604_800_000), b'd' => (1, 2, 86_400_000), b'h' => (1, 3, 3_600_000),
            b'm' if b.get(i + 1) == Some(&b's') => (2, 6, 1), b'm' => (1, 4, 60_000), b's' => (1, 5, 1000),
            _ => return Err("invalid value".into()),
        };
        if order <= step { return Err("invalid value".into()) }
        total = value.checked_mul(scale).and_then(|v| total.checked_add(v)).ok_or("invalid value")?;
        (step, value, unit, i) = (order, 0, true, i + len);
    }
    let total = value.checked_mul(1000).and_then(|v| total.checked_add(v)).filter(|_| valid).ok_or("invalid value")?;
    Ok(Duration::from_millis(total as u64))
}

fn seconds(s: &str) -> Result<Duration, String> {
    crate::expires::parse_time(s).filter(|t| *t >= 0).map(|t| Duration::from_secs(t as u64)).ok_or_else(|| "invalid value".to_string())
}

/// Finds each server name that an earlier server has on the same address, as nginx does when it
/// builds the server names of an address: a server without `server_name` has the name "", a name
/// such as ".example.com" also takes "example.com", and regular expressions never conflict. A QUIC
/// address is apart from the TCP one on the same port.
fn conflicting_names(block: &[Directive], servers: &[Server]) -> Vec<(String, String)> {
    let blocks: Vec<&Directive> = block.iter().filter(|d| d.name == "server").collect();
    let names: Vec<Vec<String>> = blocks.iter().map(|d| {
        let given: Vec<&Directive> = d.block.iter().flatten().filter(|d| d.name == "server_name").collect();
        if given.is_empty() { return vec![String::new()] }
        given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| n.to_lowercase()).collect()
    }).collect();
    let keys = |n: &str| -> Vec<(u8, String)> {
        if let Some(rest) = n.strip_prefix('.') { vec![(0, rest.to_string()), (1, n.to_string())] }
        else if let Some(rest) = n.strip_prefix('*') { vec![(1, rest.to_string())] }
        else if n.ends_with(".*") { vec![(2, n.to_string())] }
        else { vec![(0, n.to_string())] }
    };
    let mut sockets: Vec<(SocketAddr, bool)> = Vec::new();
    for a in servers.iter().flat_map(|s| &s.sockets) { if !sockets.contains(a) { sockets.push(*a) } }
    let mut conflicts = Vec::new();
    for socket in sockets {
        let (addr, mut taken) = (socket.0, HashMap::<(u8, String), usize>::new());
        for (i, _) in servers.iter().enumerate().filter(|(_, s)| s.sockets.contains(&socket)) {
            for n in &names[i] {
                let keys = keys(n);
                if keys.iter().any(|k| taken.get(k).is_some_and(|&j| j != i)) {
                    conflicts.push((blocks[i].at.clone(), format!("conflicting server name \"{n}\" on {addr}, ignored")));
                    continue;
                }
                keys.into_iter().for_each(|k| { taken.entry(k).or_insert(i); });
            }
        }
    }
    conflicts
}

/// The size of a CPU cache line, which nginx rounds `server_names_hash_bucket_size` up to: on
/// Linux it asks the system as nginx does, and takes 64 when the system does not say.
fn cacheline() -> u64 {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: sysconf only reads a value of the system.
    let size = unsafe { libc::sysconf(libc::_SC_LEVEL1_DCACHE_LINESIZE) };
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let size = 0;
    if size > 0 { size as u64 } else { 64 }
}

/// The value of a `*_hash_max_size` or `*_hash_bucket_size` directive, a plain number as nginx's
/// ngx_conf_set_num_slot() reads it: digits only, no sign and no unit.
fn hash_number(d: &Directive) -> Result<u64, String> {
    if atoi(&d.args[0]) { Ok(d.args[0].parse().unwrap_or_default()) } else { Err(format!("\"{}\" directive invalid number in {}", d.name, d.at)) }
}

/// Checks every `*_hash_max_size` and `*_hash_bucket_size` value at every level before any hash
/// is built, as nginx reads them all while it parses the file.
fn hash_numbers(block: &[Directive]) -> Result<(), String> {
    for d in block {
        if d.name.ends_with("_hash_max_size") || d.name.ends_with("_hash_bucket_size") { hash_number(d)?; }
        if let Some(inner) = d.block.as_deref() { if !matches!(d.name.as_str(), "types" | "map" | "geo" | "split_clients") { hash_numbers(inner)? } }
    }
    Ok(())
}

/// The size of a bucket as nginx keeps it: the given number, or the default, rounded up to the
/// cache line.
fn hash_bucket(d: Option<&Directive>, default: u64) -> Result<u64, String> {
    let line = cacheline();
    Ok(d.map(hash_number).transpose()?.unwrap_or(default).div_ceil(line) * line)
}

/// nginx's ngx_hash_init(): refuses a maximum size of 0, a bucket larger than 64k less a cache
/// line, or one that a key does not fit in; finds the smallest number of buckets, from its start
/// up to the maximum size, that holds every key, and warns when none does and takes the maximum
/// size, then refuses when a bucket of that grows past 64k less a cache line. A key of None is
/// one that nginx counts but leaves out (a hidden header that proxy_pass_header lets through).
fn hash_init(name: &str, keys: &[Option<&str>], max: u64, bucket: u64) -> Result<Option<String>, String> {
    let line = cacheline();
    if max == 0 { return Err(format!("could not build {name}, you should increase {name}_max_size: 0")) }
    if bucket > 65536 - line { return Err(format!("could not build {name}, too large {name}_bucket_size: {bucket}")) }
    // NGX_HASH_ELT_SIZE: a pointer, then the name with its length, aligned to a pointer.
    let elt = |len: usize| 8 + (len as u64 + 2).div_ceil(8) * 8;
    let hashed: Vec<(u64, u64)> = keys.iter().flatten()
        .map(|k| (k.bytes().fold(0u64, |h, c| h.wrapping_mul(31).wrapping_add(c.to_ascii_lowercase() as u64)), elt(k.len()))).collect();
    if hashed.iter().any(|&(_, e)| bucket < e + 8) {
        return Err(format!("could not build {name}, you should increase {name}_bucket_size: {bucket}"));
    }
    // Unsigned in nginx: a bucket of 0, which no key fits in, leaves a huge room.
    let room = bucket.wrapping_sub(8);
    let nelts = keys.len() as u64;
    let mut start = (nelts / (room / 16).max(1)).max(1);
    if max > 10000 && nelts > 0 && max / nelts < 100 { start = max - 1000 }
    let fits = |size: u64| {
        let mut test = vec![0u64; size as usize];
        hashed.iter().all(|&(k, e)| { let b = &mut test[(k % size) as usize]; *b += e; *b <= room })
    };
    let (size, warning) = match (start..=max).find(|&s| fits(s)) {
        Some(size) => (size, None),
        None => (max, Some(format!("could not build optimal {name}, you should increase either {name}_max_size: {max} or {name}_bucket_size: {bucket}; ignoring {name}_bucket_size"))),
    };
    let mut test = vec![8u64; size as usize];
    for &(k, e) in &hashed {
        let b = &mut test[(k % size) as usize];
        *b += e;
        if *b > 65536 - line { return Err(format!("could not build {name}, you should increase {name}_max_size: {max}")) }
    }
    Ok(warning)
}

/// nginx's ngx_hash_wildcard_init(): a hash of the first labels of the names, and below each
/// label one of the rest of the names that start with it, deepest first.
fn wildcard_init(name: &str, names: &[Vec<u8>], max: u64, bucket: u64, out: &mut Vec<String>) -> Result<(), String> {
    let mut curr: Vec<String> = Vec::new();
    let mut n = 0;
    while n < names.len() {
        let key = &names[n];
        let (label, dot) = match key.iter().position(|&c| c == b'.') { Some(p) => (p, true), None => (key.len(), false) };
        curr.push(String::from_utf8_lossy(&key[..label]).into_owned());
        let len = label + usize::from(dot);
        let mut next: Vec<Vec<u8>> = Vec::new();
        if key.len() != len { next.push(key[len..].to_vec()) }
        let mut i = n + 1;
        while i < names.len() {
            let other = &names[i];
            if other.len() < len || other[..len] != key[..len] { break }
            if !dot && other.len() > len && other[len] != b'.' { break }
            next.push(other.get(label + 1..).unwrap_or_default().to_vec());
            i += 1;
        }
        if !next.is_empty() { wildcard_init(name, &next, max, bucket, out)? }
        n = i;
    }
    let curr: Vec<Option<&str>> = curr.iter().map(|k| Some(k.as_str())).collect();
    out.extend(hash_init(name, &curr, max, bucket)?);
    Ok(())
}

/// The keys of a hash that can hold wildcard names, as nginx's ngx_hash_add_key() keeps them:
/// exact names; ".example.com" as "example.com" and the head wildcard "com.example";
/// "*.example.com" as the head wildcard "com.example."; "www.example.*" as the tail wildcard
/// "www.example"; each once, in lower case.
#[derive(Default)]
struct HashKeys { exact: Vec<String>, head: Vec<Vec<u8>>, tail: Vec<Vec<u8>> }

impl HashKeys {
    fn add(&mut self, key: &str, wildcard: bool) {
        let key = key.to_ascii_lowercase();
        let reversed = |s: &str| s.split('.').rev().collect::<Vec<_>>().join(".");
        let (head, k) = if wildcard && key.len() > 1 && key.starts_with('.') {
            if !self.exact.contains(&key[1..].to_string()) { self.exact.push(key[1..].to_string()) }
            (true, reversed(&key[1..]))
        } else if wildcard && key.len() > 2 && key.starts_with("*.") {
            (true, reversed(&key[2..]) + ".")
        } else if wildcard && key.len() > 2 && key.ends_with(".*") {
            (false, key[..key.len() - 2].to_string())
        } else {
            if !self.exact.contains(&key) { self.exact.push(key) }
            return
        };
        let list = if head { &mut self.head } else { &mut self.tail };
        if !list.contains(&k.as_bytes().to_vec()) { list.push(k.into_bytes()) }
    }

    fn is_empty(&self) -> bool { self.exact.is_empty() && self.head.is_empty() && self.tail.is_empty() }

    /// Builds the exact hash and the two wildcard ones, as nginx does for server names, map
    /// hostnames and valid_referers.
    fn build(mut self, name: &str, max: u64, bucket: u64) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        if !self.exact.is_empty() {
            let keys: Vec<Option<&str>> = self.exact.iter().map(|k| Some(k.as_str())).collect();
            out.extend(hash_init(name, &keys, max, bucket)?);
        }
        // Sorted as ngx_dns_strcmp() sorts them, with '.' below every other character.
        let dns = |k: &Vec<u8>| k.iter().map(|&c| if c == b'.' { b' ' } else { c }).collect::<Vec<u8>>();
        for list in [&mut self.head, &mut self.tail] {
            if list.is_empty() { continue }
            list.sort_by_key(dns);
            wildcard_init(name, list, max, bucket, &mut out)?;
        }
        Ok(out)
    }
}

/// The names of a server block as nginx puts them into its hashes: its exact and wildcard names,
/// or "" for a server without `server_name`; regular expressions are apart. nginx 1.30.6's
/// referer module takes them as they are at merge, after the core module's merge has added the
/// "", so `valid_referers server_names` takes them all, wherever `server_name` is.
fn block_server_names(d: &Directive) -> Vec<String> {
    let given: Vec<&Directive> = d.block.iter().flatten().filter(|d| d.name == "server_name").collect();
    if given.is_empty() { return vec![String::new()] }
    given.iter().flat_map(|d| &d.args).filter(|n| !n.starts_with('~')).map(|n| n.to_ascii_lowercase()).collect()
}

/// Builds the server names hash of each address that two or more servers listen on, as nginx's
/// ngx_http_server_names() and ngx_stream_server_names() do: the exact names, and the head and
/// tail wildcards, each with ngx_hash_init(); a name that a server before took is left out.
fn server_names_hash(block: &[Directive], names: &[Vec<String>], sockets: &[Vec<(SocketAddr, bool)>]) -> Result<Vec<String>, String> {
    let last = |name: &str| block.iter().rfind(|d| d.name == name);
    let bucket = hash_bucket(last("server_names_hash_bucket_size"), cacheline())?;
    let max = last("server_names_hash_max_size").map(hash_number).transpose()?.unwrap_or(512);
    let mut all: Vec<(SocketAddr, bool)> = Vec::new();
    for a in sockets.iter().flatten() { if !all.contains(a) { all.push(*a) } }
    let mut warnings = Vec::new();
    for socket in all {
        let on: Vec<usize> = (0..sockets.len()).filter(|&i| sockets[i].contains(&socket)).collect();
        if on.len() < 2 { continue }
        let mut keys = HashKeys::default();
        for n in on.iter().flat_map(|&i| &names[i]) { keys.add(n, true) }
        warnings.extend(keys.build("server_names_hash", max, bucket)?);
    }
    Ok(warnings)
}

/// The keys of a map's hash: its names without a leading backslash, but for regular expressions,
/// `default`, `hostnames`, `include` and `volatile`; with `hostnames`, wildcards too.
fn map_keys(map: &Directive) -> HashKeys {
    let entries = map.block.as_deref().unwrap_or_default();
    let hostnames = entries.iter().any(|e| e.name == "hostnames" && e.args.is_empty());
    let mut keys = HashKeys::default();
    for e in entries.iter().filter(|e| !e.name.starts_with('~') && !matches!(e.name.as_str(), "default" | "hostnames" | "include" | "volatile")) {
        keys.add(e.name.strip_prefix('\\').unwrap_or(&e.name), hostnames);
    }
    keys
}

/// The headers nginx's proxy module hides by default, and those it sets by default.
const PROXY_HIDE_HEADERS: [&str; 8] = ["Date", "Server", "X-Pad", "X-Accel-Expires", "X-Accel-Redirect", "X-Accel-Limit-Rate", "X-Accel-Buffering", "X-Accel-Charset"];
const PROXY_SET_HEADERS: [&str; 8] = ["Host", "Connection", "Content-Length", "Transfer-Encoding", "TE", "Keep-Alive", "Expect", "Upgrade"];
/// The headers nginx's proxy module sets by default on a request it may cache
/// (ngx_http_proxy_cache_headers).
const PROXY_CACHE_HEADERS: [&str; 14] = ["Host", "Connection", "Content-Length", "Transfer-Encoding", "TE", "Keep-Alive", "Expect", "Upgrade", "If-Modified-Since", "If-Unmodified-Since", "If-None-Match", "If-Match", "Range", "If-Range"];

/// Builds the hashes nginx builds per level of the http block with ngx_hash_init() when it merges
/// the levels: the types hash (the types of the level, those of the http block, or the three
/// default ones), the proxy module's hidden headers and set headers hashes (with `proxy_cache`
/// on, a second set headers hash of the headers for a request it may cache), the valid_referers
/// hash, and each map's hash. A level builds a hash of its own keys; the servers that take the
/// keys of the http block share one hash, built with the sizes of the first of them; a location
/// without keys of its own takes the hash of the level around it. nginx builds no hash of the
/// http block's own valid_referers.
fn level_hashes(block: &[Directive]) -> Result<Vec<String>, String> {
    #[derive(Clone, Copy)]
    struct Sizes { types: (u64, u64), referer: (u64, u64), proxy: (u64, u64) }
    type Headers<'a> = (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>);
    struct Http<'a> { types: Option<Vec<&'a str>>, headers: Headers<'a>, set_given: bool, built: [bool; 3], cache_built: bool }
    fn own<'a>(block: &'a [Directive], name: &str) -> Option<Vec<&'a str>> {
        let found: Vec<&Directive> = block.iter().filter(|d| d.name == name).collect();
        (!found.is_empty()).then(|| found.iter().flat_map(|d| d.args.first()).map(String::as_str).collect())
    }
    fn types(block: &[Directive]) -> Option<Vec<&str>> {
        let found: Vec<&Directive> = block.iter().filter(|d| d.name == "types").collect();
        if found.is_empty() { return None }
        let mut exts: Vec<&str> = Vec::new();
        for e in found.iter().flat_map(|d| d.block.iter().flatten()).flat_map(|t| &t.args) {
            if !exts.iter().any(|x| x.eq_ignore_ascii_case(e)) { exts.push(e) }
        }
        Some(exts)
    }
    fn hide<'a>(hidden: &[&'a str], passed: &[&str]) -> Vec<Option<&'a str>> {
        let mut keys: Vec<&str> = PROXY_HIDE_HEADERS.to_vec();
        for h in hidden { if !keys.iter().any(|k| k.eq_ignore_ascii_case(h)) { keys.push(h) } }
        keys.into_iter().map(|k| (!passed.iter().any(|p| p.eq_ignore_ascii_case(k))).then_some(k)).collect()
    }
    /// Whether the level turns proxy_cache on or off: `proxy_store` on turns it off.
    fn cache_on(block: &[Directive]) -> Option<bool> {
        let on = |d: &&Directive| d.args.first().is_some_and(|a| a != "off");
        if let Some(d) = block.iter().find(|d| d.name == "proxy_cache") { return Some(on(&d)) }
        block.iter().find(|d| d.name == "proxy_store").filter(on).map(|_| false)
    }
    fn set<'a>(given: &[&'a str], defaults: &[&'static str]) -> Vec<Option<&'a str>> {
        let defaults = defaults.iter().filter(|h| !given.iter().any(|g| g.eq_ignore_ascii_case(h))).copied();
        given.iter().copied().chain(defaults).map(Some).collect()
    }
    fn sizes_of(block: &[Directive], mut sizes: Sizes) -> Result<Sizes, String> {
        let bucket = |d: &Directive| hash_bucket(Some(d), 64);
        for d in block {
            match d.name.as_str() {
                "types_hash_bucket_size" => sizes.types.1 = bucket(d)?,
                "types_hash_max_size" => sizes.types.0 = hash_number(d)?,
                "referer_hash_bucket_size" => sizes.referer.1 = bucket(d)?,
                "referer_hash_max_size" => sizes.referer.0 = hash_number(d)?,
                "proxy_headers_hash_bucket_size" => sizes.proxy.1 = bucket(d)?,
                "proxy_headers_hash_max_size" => sizes.proxy.0 = hash_number(d)?,
                _ => {}
            }
        }
        Ok(sizes)
    }
    #[allow(clippy::too_many_arguments)]
    fn walk<'a>(block: &'a [Directive], sizes: Sizes, server: Option<&[String]>, names: &[String], http: &mut Http<'a>, around: &Headers<'a>, around_cache: (bool, bool), out: &mut Vec<String>) -> Result<(), String> {
        let sizes = sizes_of(block, sizes)?;
        let some = |v: &[&'a str]| v.iter().map(|k| Some(*k)).collect::<Vec<_>>();
        let (types_size, proxy_size) = (sizes.types, sizes.proxy);
        let types_hash = |keys: &[Option<&str>]| hash_init("types_hash", keys, types_size.0, types_size.1);
        let proxy_hash = |keys: &[Option<&str>]| hash_init("proxy_headers_hash", keys, proxy_size.0, proxy_size.1);
        let mine = types(block);
        if server.is_some() {
            // The http block's types are built by the first server, whatever its own.
            if let Some(t) = http.types.as_ref().filter(|_| !http.built[0]) {
                out.extend(types_hash(&some(t))?);
                http.built[0] = true;
            }
            match (&mine, &http.types) {
                (Some(t), _) => out.extend(types_hash(&some(t))?),
                (None, None) => out.extend(types_hash(&[Some("html"), Some("gif"), Some("jpg")])?),
                (None, Some(_)) => {}
            }
        } else if let Some(t) = &mine {
            out.extend(types_hash(&some(t))?);
        }
        let (hidden, passed, given) = (own(block, "proxy_hide_header"), own(block, "proxy_pass_header"), own(block, "proxy_set_header"));
        let mut headers = around.clone();
        if hidden.is_some() || passed.is_some() {
            headers.0 = hidden.unwrap_or_else(|| around.0.clone());
            headers.1 = passed.unwrap_or_else(|| around.1.clone());
            out.extend(proxy_hash(&hide(&headers.0, &headers.1))?);
        } else if server.is_some() && !http.built[1] {
            out.extend(proxy_hash(&hide(&headers.0, &headers.1))?);
            http.built[1] = true;
        }
        // With proxy_cache on, nginx builds a second set headers hash, which goes along with the
        // first: a level that takes the set headers of the level around takes it too, built or
        // not, and the first server that takes those of the http block gives it back to it. A
        // server takes them only when the http block has proxy_set_header of its own: without,
        // nginx leaves the http block's unset while the server's become none, which differ, so
        // each server builds its own.
        let cache = cache_on(block).unwrap_or(around_cache.0);
        let (mut cache_built, mut give_back) = (around_cache.1, false);
        if let Some(given) = given {
            headers.2 = given;
            out.extend(proxy_hash(&set(&headers.2, &PROXY_SET_HEADERS))?);
            cache_built = false;
        } else if server.is_some() && !(http.set_given && http.built[2]) {
            out.extend(proxy_hash(&set(&headers.2, &PROXY_SET_HEADERS))?);
            (cache_built, give_back) = (false, http.set_given);
        } else if server.is_some() {
            cache_built = http.cache_built;
        }
        if cache && !cache_built {
            out.extend(proxy_hash(&set(&headers.2, &PROXY_CACHE_HEADERS))?);
            cache_built = true;
        }
        if give_back {
            http.built[2] = true;
            http.cache_built = cache_built;
        }
        let names = server.unwrap_or(names);
        let referers: Vec<&Directive> = block.iter().filter(|d| d.name == "valid_referers").collect();
        if !referers.is_empty() {
            let mut keys = HashKeys::default();
            for a in referers.iter().flat_map(|d| &d.args).filter(|a| !a.starts_with('~') && !["none", "blocked"].contains(&a.as_str())) {
                if a == "server_names" { names.iter().for_each(|n| keys.add(n, true)); continue }
                keys.add(a.split('/').next().unwrap_or_default(), true);
            }
            if !keys.is_empty() { out.extend(keys.build("referer_hash", sizes.referer.0, sizes.referer.1)?) }
        }
        for d in block.iter().filter(|d| d.name == "location") {
            walk(d.block.as_deref().unwrap_or_default(), sizes, None, names, http, &headers, (cache, cache_built), out)?;
        }
        Ok(())
    }
    let default = 64u64.div_ceil(cacheline()) * cacheline();
    let sizes = sizes_of(block, Sizes { types: (1024, default), referer: (2048, default), proxy: (512, default) })?;
    let set_given = own(block, "proxy_set_header");
    let headers: Headers = (own(block, "proxy_hide_header").unwrap_or_default(), own(block, "proxy_pass_header").unwrap_or_default(), set_given.clone().unwrap_or_default());
    let mut http = Http { types: types(block), headers: headers.clone(), set_given: set_given.is_some(), built: [false; 3], cache_built: false };
    let cache = cache_on(block).unwrap_or(false);
    let mut out = Vec::new();
    for d in block.iter().filter(|d| d.name == "server") {
        let names = block_server_names(d);
        let around = http.headers.clone();
        walk(d.block.as_deref().unwrap_or_default(), sizes, Some(&names), &names, &mut http, &around, (cache, false), &mut out)?;
    }
    out.extend(map_hashes(block)?);
    Ok(out)
}

/// Builds the hash of each map of an http or stream block, as nginx's ngx_http_map_block() and
/// ngx_stream_map() do with ngx_hash_init() and the block's `map_hash_*` sizes.
fn map_hashes(block: &[Directive]) -> Result<Vec<String>, String> {
    let bucket = hash_bucket(block.iter().rfind(|d| d.name == "map_hash_bucket_size"), cacheline())?;
    let max = block.iter().rfind(|d| d.name == "map_hash_max_size").map(hash_number).transpose()?.unwrap_or(2048);
    let mut out = Vec::new();
    for map in block.iter().filter(|d| d.name == "map") {
        let keys = map_keys(map);
        if !keys.is_empty() { out.extend(keys.build("map_hash", max, bucket)?) }
    }
    Ok(out)
}

/// Checks the variables hash of an http or stream block, which nginx builds of every variable it
/// knows with ngx_hash_init() (ngx_http_variables_init_vars(), ngx_stream_variables_init_vars()):
/// a maximum size of 0, a bucket too large, or one that the name of a variable the configuration
/// makes does not fit in (nginx's own names all fit in a bucket of one cache line). twinx does not
/// know the full list of the reference nginx's variables, so it cannot tell when they fit in no
/// hash of the maximum size.
fn variables_hash(block: &[Directive]) -> Result<(), String> {
    fn made<'a>(block: &'a [Directive], out: &mut Vec<&'a str>) {
        for d in block {
            let name = match d.name.as_str() {
                "set" | "auth_request_set" | "perl_set" | "js_set" => d.args.first(),
                "map" | "split_clients" => d.args.get(1),
                "geo" => d.args.last(),
                _ => None,
            };
            if let Some(n) = name.and_then(|n| n.strip_prefix('$')) { if !out.contains(&n) { out.push(n) } }
            if !matches!(d.name.as_str(), "map" | "geo" | "split_clients" | "types") { if let Some(b) = d.block.as_deref() { made(b, out) } }
        }
    }
    let last = |name: &str| block.iter().rfind(|d| d.name == name);
    let bucket = hash_bucket(last("variables_hash_bucket_size"), 64)?;
    let max = last("variables_hash_max_size").map(hash_number).transpose()?.unwrap_or(1024);
    let mut names = vec!["request_uri"];
    made(block, &mut names);
    if max == 0 { return Err("could not build variables_hash, you should increase variables_hash_max_size: 0".into()) }
    if bucket > 65536 - cacheline() { return Err(format!("could not build variables_hash, too large variables_hash_bucket_size: {bucket}")) }
    if names.iter().any(|n| bucket < 16 + (n.len() as u64 + 2).div_ceil(8) * 8) {
        return Err(format!("could not build variables_hash, you should increase variables_hash_bucket_size: {bucket}"));
    }
    Ok(())
}

/// The array directives that a level takes from the one around it only when it has none of its
/// own, as nginx merges them: one at an inner level drops all those of the outer levels.
const ARRAYS: [&str; 7] = ["add_header", "add_trailer", "proxy_set_header", "grpc_set_header", "fastcgi_param", "scgi_param", "uwsgi_param"];

/// Finds each entry of an array directive that an inner level (server, location, `if` in
/// location) drops by having entries of its own, unless the inner level repeats its name.
/// `add_header_inherit merge` (and `add_trailer_inherit`) keeps them; `off` drops them on purpose.
fn dropped_arrays(block: &[Directive]) -> Vec<(String, String)> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mode { On, Off, Merge }
    fn walk(kind: &str, block: &[Directive], around: &[(String, &Directive)], mode: Mode, out: &mut Vec<(String, String)>) {
        let key = |d: &Directive| if kind.ends_with("_param") { d.args[0].clone() } else { d.args[0].to_lowercase() };
        let inherit = format!("{kind}_inherit");
        let mode = match block.iter().rev().find(|d| d.name == inherit).map(|d| d.args[0].as_str()) {
            Some("off") => Mode::Off,
            Some("merge") => Mode::Merge,
            Some("on") => Mode::On,
            _ => mode,
        };
        let own: Vec<(String, &Directive)> = block.iter().filter(|d| d.name == kind && !d.args.is_empty()).map(|d| (key(d), d)).collect();
        let here: Vec<(String, &Directive)> = match (mode, own.is_empty()) {
            (Mode::Merge, _) => around.iter().cloned().chain(own).collect(),
            (Mode::On, true) => around.to_vec(),
            (Mode::On, false) => {
                for (_, d) in around.iter().filter(|(k, _)| !own.iter().any(|(o, _)| o == k)) {
                    out.push((own[0].1.at.clone(), format!("\"{kind} {}\" of {} is dropped by the \"{kind}\"", d.args[0], d.at)));
                }
                own
            }
            (Mode::Off, _) => own,
        };
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location" | "if")) {
            walk(kind, d.block.as_deref().unwrap_or_default(), &here, mode, out);
        }
    }
    let mut out = Vec::new();
    for kind in ARRAYS { walk(kind, block, &[], Mode::On, &mut out) }
    out
}

/// Finds each prefix location whose `proxy_pass` has a URI part that disagrees with it about the
/// trailing slash. nginx replaces the part of the request URI that matched the location with
/// that URI, so `location /a/ { proxy_pass http://b/c; }` sends `/a/x` as `/cx`, and
/// `location /a { proxy_pass http://b/c/; }` sends `/a/x` as `/c//x`. Exact, regex and named
/// locations, `if` and `limit_except` are left out: there nginx does not replace, or refuses a
/// URI part. So are a `proxy_pass` with variables and a location that rewrites the URI.
fn proxy_pass_slashes(block: &[Directive]) -> Vec<(String, String)> {
    fn uri(pass: &str) -> Option<&str> {
        let lower = pass.to_ascii_lowercase();
        let rest = &pass[["http://", "https://"].iter().find(|s| lower.starts_with(*s))?.len()..];
        if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case("unix:") { return rest[5..].find(':').map(|i| &rest[5 + i + 1..]) }
        rest.find('/').map(|i| &rest[i..])
    }
    fn walk(block: &[Directive], out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location")) {
            let inner = d.block.as_deref().unwrap_or_default();
            walk(inner, out);
            if d.name != "location" || inner.iter().any(|e| e.name == "rewrite") { continue }
            let loc = match d.args.as_slice() {
                [m, l] if m == "^~" => l.as_str(),
                [l] if l.starts_with("^~") => &l[2..],
                [l] if !l.starts_with(['=', '~', '@']) => l.as_str(),
                _ => continue,
            };
            let Some(pass) = inner.iter().find(|e| e.name == "proxy_pass" && e.args.len() == 1 && !e.args[0].contains('$')) else { continue };
            let Some(to) = uri(&pass.args[0]).filter(|u| !u.is_empty()) else { continue };
            let (request, sent) = match (loc.ends_with('/'), to.ends_with('/')) {
                (true, false) => (format!("{loc}x"), format!("{to}x")),
                (false, true) => (format!("{loc}/x"), format!("{to}/x")),
                _ => continue,
            };
            out.push((pass.at.clone(), format!("\"proxy_pass {}\" in location \"{loc}\" of {} sends a request for \"{request}\" upstream as \"{sent}\", as the location and the URI part disagree about the trailing slash", pass.args[0], d.at)));
        }
    }
    let mut out = Vec::new();
    walk(block, &mut out);
    out
}

/// The regexes that always match a URI, as each one starts with "/".
const CATCH_ALL: [&str; 13] = ["", ".", "/", "^", "^/", ".*", "^.*", ".*$", "^.*$", "(.*)", "^(.*)$", "^/.*", "^/(.*)"];

/// Finds where nginx's order of picking a location surprises: a regex location that answers a
/// URI under a prefix location without `^~` (the first regex that matches wins over the longest
/// prefix), and a regex location that an earlier one always answers before it. Only the locations
/// at a server's own level are compared, and a prefix with nested locations or `location /` is
/// left out. Each warning on a prefix names a URI checked against the real regexes.
fn location_order(block: &[Directive]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for server in block.iter().filter(|d| d.name == "server") {
        let locations: Vec<(&Directive, Match, String)> = server.block.iter().flatten().filter(|d| d.name == "location")
            .filter_map(|d| location(&d.args).ok().map(|(kind, path)| (d, kind, path))).collect();
        let regexes: Vec<(&Directive, &regex::bytes::Regex, &String)> = locations.iter()
            .filter_map(|(d, kind, path)| if let Match::Regex(re) = kind { Some((*d, re, path)) } else { None }).collect();
        let name = |d: &Directive| d.args.join(" ");
        for (i, (b, _, path)) in regexes.iter().enumerate() {
            let caseless = b.args[0] == "~*";
            let earlier = regexes[..i].iter().find(|(a, _, p)| CATCH_ALL.contains(&p.as_str()) || *p == *path && (a.args[0] == "~*" || !caseless));
            if let Some((a, _, p)) = earlier {
                let what = if CATCH_ALL.contains(&p.as_str()) { "every URI" } else { "every URI it matches" };
                out.push((b.at.clone(), format!("location \"{}\" is never used: location \"{}\" of {} before it matches {what}", name(b), name(a), a.at)));
            }
        }
        for (d, kind, path) in &locations {
            if !matches!(kind, Match::Prefix) || path == "/" || d.block.iter().flatten().any(|d| d.name == "location") { continue }
            let longest = |uri: &str| locations.iter().filter(|(_, k, p)| matches!(k, Match::Prefix | Match::NoRegex) && uri.starts_with(p.as_str())).map(|(_, _, p)| p.len()).max();
            let exact = |uri: &str| locations.iter().any(|(_, k, p)| matches!(k, Match::Exact) && p == uri);
            let found = regexes.iter().find_map(|(_, _, p)| {
                let s = regex_sample(p);
                [format!("{path}a{s}"), format!("{path}{s}"), s.clone(), path.clone()].into_iter().find(|u| {
                    u.starts_with(path.as_str()) && !u.contains("//") && u.bytes().all(|c| c.is_ascii_graphic() && !b"?#%".contains(&c))
                        && longest(u) == Some(path.len()) && !exact(u) && regexes.iter().any(|(_, re, _)| re.is_match(u.as_bytes()))
                })
            });
            if let Some(uri) = found {
                let (r, _, _) = regexes.iter().find(|(_, re, _)| re.is_match(uri.as_bytes())).unwrap();
                out.push((d.at.clone(), format!("location \"{}\" of {} answers \"{uri}\" instead of location \"{path}\": nginx tries the regexes before a prefix without \"^~\"", name(r), r.at)));
            }
        }
    }
    out
}

/// A string that a regex is likely to match, taking the first branch of each alternation and
/// each repeated item once. It is a guess: the caller checks it against the regex.
fn regex_sample(p: &str) -> String {
    let (mut out, mut chars, mut skip, mut depth) = (String::new(), p.chars().peekable(), 0usize, 0usize);
    while let Some(c) = chars.next() {
        if skip > 0 {
            match c {
                '\\' => { chars.next(); }
                '(' => skip += 1,
                ')' => { skip -= 1; if skip == 0 { depth -= 1 } }
                _ => {}
            }
            continue;
        }
        match c {
            '^' | '$' | '*' | '+' | '?' => {}
            '{' => { for c in chars.by_ref() { if c == '}' { break } } }
            '(' => {
                depth += 1;
                if chars.peek() == Some(&'?') {
                    chars.next();
                    if let Some('<' | 'P' | '\'') = chars.next() { for c in chars.by_ref() { if c == '>' || c == '\'' { break } } }
                }
            }
            ')' => depth = depth.saturating_sub(1),
            '|' if depth > 0 => skip = 1,
            '|' => break,
            '.' => out.push('a'),
            '[' => {
                let mut first = None;
                if chars.peek() == Some(&'^') { chars.next(); first = Some('a') }
                let mut start = true;
                while let Some(c) = chars.next() {
                    if c == ']' && !start { break }
                    start = false;
                    let c = if c == '\\' { chars.next().unwrap_or('a') } else { c };
                    first.get_or_insert(c);
                }
                out.push(first.unwrap_or('a'));
            }
            '\\' => match chars.next() {
                Some('d') => out.push('0'),
                Some('w') => out.push('a'),
                Some('s' | 'b' | 'B' | 'A' | 'z' | 'Z') | None => {}
                Some(c) => out.push(c),
            },
            c => out.push(c),
        }
    }
    out
}

/// Finds each `if` in a location with `try_files` that can let the request go on in the `if`'s
/// own configuration: nginx's try_files module has no merge, so when the `if` matches, the
/// request is served without the location's `try_files`. An `if` with a `return`, or a `rewrite`
/// that ends with `last`, `redirect` or `permanent` or redirects to a URL, is left alone.
fn skipped_try_files(block: &[Directive]) -> Vec<(String, String)> {
    fn leaves(d: &Directive) -> bool {
        d.name == "return" || d.name == "rewrite" && d.args.len() >= 2
            && (matches!(d.args.last().map(String::as_str), Some("last" | "redirect" | "permanent"))
                || ["http://", "https://", "$scheme"].iter().any(|p| d.args[1].starts_with(p)))
    }
    fn walk(block: &[Directive], out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location")) {
            let inner = d.block.as_deref().unwrap_or_default();
            let try_files = inner.iter().find(|d| d.name == "try_files").filter(|_| d.name == "location");
            if let Some(t) = try_files {
                for i in inner.iter().filter(|d| d.name == "if" && !d.block.iter().flatten().any(leaves)) {
                    out.push((i.at.clone(), format!("\"try_files\" of {} is not run when the \"if\" matches", t.at)));
                }
            }
            walk(inner, out);
        }
    }
    let mut out = Vec::new();
    walk(block, &mut out);
    out
}

/// Finds the FastCGI traps at each level with its own `fastcgi_pass`, from the directives
/// analysis kept: no `fastcgi_param SCRIPT_FILENAME` applies there (the stock `fastcgi_params`
/// file has none, unlike `fastcgi.conf`), so PHP-FPM finds no script; or a regex location for
/// `.php` passes the request on without checking that the script exists (`try_files`, or an
/// `if` with `-f` or `-e`), so with `cgi.fix_pathinfo` a request such as `/uploads/x.jpg/a.php`
/// runs `x.jpg` as PHP. Whether SCRIPT_FILENAME is passed is only noted as not known when an
/// include was not read, since it may have set it.
fn fastcgi_traps(block: &[Directive]) -> Vec<(String, String)> {
    fn kept(block: &[Directive], name: &str) -> Vec<Skipped> {
        SKIPPED.with_borrow(|t| t.get(&(block.as_ptr() as usize)).map(|k| k.iter().filter(|s| s.name == name).cloned().collect()).unwrap_or_default())
    }
    fn checks(d: &Directive) -> bool {
        d.name == "try_files" || d.name == "if" && d.args.iter().any(|a| matches!(a.trim_start_matches('('), "-f" | "!-f" | "-e" | "!-e"))
    }
    fn walk(block: &[Directive], params: &[Skipped], php: Option<&Directive>, unread: bool, out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location" | "if")) {
            let inner = d.block.as_deref().unwrap_or_default();
            let own = kept(inner, "fastcgi_param");
            let params = if own.is_empty() { params } else { &own };
            let regex = d.name == "location" && matches!(d.args.first().map(String::as_str), Some("~" | "~*"))
                && d.args.get(1).is_some_and(|r| r.to_ascii_lowercase().contains("\\.php"));
            let php = if regex && !inner.iter().any(checks) { Some(d) } else if d.name == "if" { php } else { None };
            if let Some(pass) = kept(inner, "fastcgi_pass").first() {
                let at = format!("{}:{}", pass.file, pass.line);
                if params.iter().any(|p| p.args.first().is_some_and(|n| n == "SCRIPT_FILENAME")) {
                } else if unread {
                    crate::config::note(&at, "whether \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\" is not known: an include was not read".into());
                } else {
                    out.push((at.clone(), "no \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\": PHP-FPM gets no script to run (the stock \"fastcgi_params\" has none, \"fastcgi.conf\" has it)".into()));
                }
                if let Some(l) = php {
                    out.push((at, format!("location \"{}\" of {} passes to FastCGI without checking that the script exists, as \"try_files $uri =404\" does: with cgi.fix_pathinfo, \"/uploads/x.jpg/a.php\" runs \"/uploads/x.jpg\" as PHP", l.args.join(" "), l.at)));
                }
            }
            walk(inner, params, php, unread, out);
        }
    }
    let mut out = Vec::new();
    walk(block, &kept(block, "fastcgi_param"), None, crate::config::unread_includes(), &mut out);
    out
}

pub(crate) fn server_name(n: &str) -> Result<Vec<ServerName>, String> {
    if n.starts_with('*') && (n.len() < 3 || !n[1..].starts_with('.')) || n == "." { return Err(format!("server name \"{n}\" is invalid")); }
    if n == "~" { return Err(format!("empty regex in server name \"{n}\"")); }
    let star = n.matches('*').count();
    if !n.starts_with('~') && (star > 1 || star == 1 && !(n.len() > 1 && n.starts_with('.') || n.len() > 2 && (n.starts_with("*.") || n.ends_with(".*")))) { return Err(format!("invalid server name or wildcard \"{n}\"")); }
    let lower = n.to_lowercase();
    if let Some(re) = n.strip_prefix('~') {
        let re = regex::Regex::new(&format!("(?i){}", pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
        crate::vars::add_captures(re.capture_names().flatten());
        return Ok(vec![ServerName::Regex(re)]);
    }
    Ok(match (lower.strip_prefix('*'), lower.strip_suffix('*'), lower.strip_prefix('.')) {
        (Some(suffix), _, _) => vec![ServerName::Leading(suffix.to_string())],
        (_, Some(prefix), _) => vec![ServerName::Trailing(prefix.to_string())],
        (_, _, Some(name)) => vec![ServerName::Exact(name.to_string()), ServerName::Leading(lower.clone())],
        _ => vec![ServerName::Exact(lower)],
    })
}

fn capture_names(p: &str) -> Vec<&str> {
    let starts = p.match_indices("(?<").map(|(i, _)| i + 3).chain(p.match_indices("(?P<").map(|(i, _)| i + 4));
    let name = |i: usize| p[i..].split_once('>').map(|(n, _)| n).filter(|n| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
    starts.filter_map(name).collect()
}

pub fn bytes_regex(p: &str, caseless: bool) -> Result<regex::bytes::Regex, regex::Error> {
    let (p, mut out, mut class, mut escaped) = (pcre(p), String::new(), false, false);
    for c in p.chars() {
        let opened = class && (out.ends_with('[') || out.ends_with("[^"));
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' if !opened => class = false,
            '$' if !class => { out += "(?:\\n?\\z)"; continue }
            _ => {}
        }
        out.push(c);
    }
    regex::bytes::Regex::new(&format!("(?{}-u){out}", if caseless { "i" } else { "" }))
}

/// gzip_proxied's values and nginx's bits for them.
pub const GZIP_PROXIED: [(&str, u16); 9] = [("off", 1 << 1), ("expired", 1 << 2), ("no-cache", 1 << 3), ("no-store", 1 << 4), ("private", 1 << 5), ("no_last_modified", 1 << 6), ("no_etag", 1 << 7), ("auth", 1 << 8), ("any", 1 << 9)];

pub(crate) fn pcre(p: &str) -> String {
    let (mut out, mut rest) = (String::new(), p);
    while let Some(i) = rest.find("\\Q") {
        let (quoted, next) = rest[i + 2..].split_once("\\E").unwrap_or((&rest[i + 2..], ""));
        out += &format!("{}{}", &rest[..i], regex::escape(quoted));
        rest = next;
    }
    out + rest
}

fn protocols(args: &[String]) -> Result<[bool; 2], String> {
    if let Some(a) = args.iter().find(|a| !["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"].iter().any(|p| p.eq_ignore_ascii_case(a))) { return Err(format!("invalid value \"{a}\"")) }
    Ok(["TLSv1.2", "TLSv1.3"].map(|p| args.iter().any(|a| a.eq_ignore_ascii_case(p))))
}

/// ssl_protocols `d` after the directives `before` it at the same level, as
/// ngx_conf_set_bitmask_slot reads it: each one at a level adds its protocols to those of the
/// earlier ones, and a protocol named again only warns (nginx's `duplicate value "V"`, pushed to
/// `warnings`). Whether TLS 1.2 and TLS 1.3 are on.
fn protocols_at(before: &[Directive], d: &Directive, warnings: &mut Vec<String>) -> Result<[bool; 2], String> {
    const NAMES: [&str; 6] = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    protocols(&d.args)?;
    let mut set = [false; 6];
    for a in before.iter().filter(|b| b.name == d.name).flat_map(|b| &b.args) {
        if let Some(k) = NAMES.iter().position(|p| p.eq_ignore_ascii_case(a)) { set[k] = true }
    }
    for a in &d.args {
        let k = NAMES.iter().position(|p| p.eq_ignore_ascii_case(a)).unwrap_or_default();
        if set[k] { warnings.push(format!("duplicate value \"{a}\" in {}", d.at)) }
        set[k] = true;
    }
    Ok([set[4], set[5]])
}

/// KTLS changes nothing: twinx keeps TLS in user space.
/// Like nginx, what is not an address or a network is a host name, resolved once when reading:
/// so "1" is 0.0.0.1, as inet_aton() reads it.
fn real_ip_from(arg: &str) -> Result<Vec<crate::geo::Net>, String> {
    if arg == "unix:" { return Ok(crate::geo::net(&crate::unix::PEER.ip().to_string()).into_iter().collect()) }
    if let Some(net) = crate::geo::net(arg) { return Ok(vec![net]) }
    let not_found = || format!("host not found in set_real_ip_from \"{arg}\"");
    if arg.contains('/') { return Err(not_found()) }
    let addrs = std::net::ToSocketAddrs::to_socket_addrs(&(arg, 0)).map_err(|_| not_found())?;
    let nets: Vec<_> = addrs.filter_map(|a| crate::geo::net(&a.ip().to_string())).collect();
    if nets.is_empty() { Err(not_found()) } else { Ok(nets) }
}

/// The commands of OpenSSL's SSL_CONF_cmd that nginx can give in a configuration file (nginx sets
/// the file, server, client and certificate flags), by the name OpenSSL takes in any case there.
const SSL_CONF_COMMANDS: &[&str] = &[
    "SignatureAlgorithms", "ClientSignatureAlgorithms", "Curves", "Groups", "ECDHParameters", "CipherString", "Ciphersuites",
    "Protocol", "MinProtocol", "MaxProtocol", "Options", "VerifyMode", "Certificate", "PrivateKey", "ServerInfoFile",
    "ChainCAPath", "ChainCAFile", "ChainCAStore", "VerifyCAPath", "VerifyCAFile", "VerifyCAStore", "RequestCAFile", "ClientCAFile",
    "RequestCAPath", "ClientCAPath", "RequestCAStore", "ClientCAStore", "DHParameters", "RecordPadding", "NumTickets",
];

/// The names "Options" takes in OpenSSL 3.
const SSL_OPTIONS: &[&str] = &[
    "SessionTicket", "EmptyFragments", "Bugs", "Compression", "ServerPreference", "NoResumptionOnRenegotiation", "DHSingle", "ECDHSingle",
    "UnsafeLegacyRenegotiation", "UnsafeLegacyServerConnect", "NoRenegotiation", "AllowNoDHEKEX", "PreferNoDHEKEX", "PrioritizeChaCha",
    "MiddleboxCompat", "AntiReplay", "ExtendedMasterSecret", "CANames", "KTLS", "KTLSTxZerocopySendfile", "IgnoreUnexpectedEOF",
    "EncryptThenMac", "NoTxCertificateCompression", "NoRxCertificateCompression",
];

/// The protocols OpenSSL's "Protocol", "MinProtocol" and "MaxProtocol" name, oldest first.
const SSL_VERSIONS: &[&str] = &["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

/// Whether the value of this command is a file name, which nginx takes from the prefix.
fn conf_command_file(name: &str) -> bool {
    ["Certificate", "PrivateKey"].iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// What a list of "ssl_conf_command" or of an upstream "*_ssl_conf_command" sets.
#[derive(Debug, Default)]
struct Commanded {
    files: [Vec<PathBuf>; 2],
    tickets: Option<bool>,
    prefer: Option<bool>,
    ciphers: Option<String>,
    tls13: Option<Vec<rustls::SupportedCipherSuite>>,
    groups: Option<String>,
}

/// The commands carried out in order, as OpenSSL's SSL_CONF_cmd carries them out on nginx's context,
/// over the protocols the directive's "*_protocols" gives. A command OpenSSL does not know, or a
/// value it does not take, fails as in nginx. A command or value OpenSSL takes that twinx does not
/// carry out is refused as not implemented: twinx never drops one.
/// Carried out: Certificate, PrivateKey, CipherString, Ciphersuites, Groups, Curves, Protocol,
/// MinProtocol, MaxProtocol, and Options SessionTicket, ServerPreference, KTLS and -Compression.
fn conf_commands(directive: &str, commands: &[(String, String)], protocols: &mut [bool; 2]) -> Result<Commanded, String> {
    let mut done = Commanded::default();
    let (mut mask, mut bounds) = (*protocols, [0, SSL_VERSIONS.len() - 1]);
    for (name, value) in commands {
        let failed = || format!("SSL_CONF_cmd(\"{name}\", \"{value}\") failed");
        let refused = |what: String| format!("{what} in \"{directive}\" is not implemented by twinx");
        let Some(command) = SSL_CONF_COMMANDS.iter().copied().find(|c| c.eq_ignore_ascii_case(name)) else { return Err(failed()) };
        // OpenSSL takes the names of a list in any case, each with "-" to clear it or "+" or nothing to set it.
        let list = |names: &[&'static str]| value.split(',').map(str::trim).map(|o| {
            let (on, word) = o.strip_prefix('-').map_or((true, o.strip_prefix('+').unwrap_or(o)), |o| (false, o));
            names.iter().copied().find(|n| n.eq_ignore_ascii_case(word)).map(|n| (on, n)).ok_or_else(failed)
        }).collect::<Result<Vec<_>, _>>();
        match command {
            "Certificate" | "PrivateKey" => done.files[usize::from(command == "PrivateKey")].push(PathBuf::from(value)),
            "Options" => for (on, option) in list(SSL_OPTIONS)? {
                match (option, on) {
                    ("SessionTicket", _) => done.tickets = Some(on),
                    ("ServerPreference", _) => done.prefer = Some(on),
                    // Kernel TLS only moves the work; rustls never compresses, as OpenSSL by default.
                    ("KTLS", _) | ("Compression", false) => {}
                    _ => return Err(refused(format!("\"{command} {}{option}\"", if on { "" } else { "-" }))),
                }
            },
            "Protocol" => for (on, protocol) in list(&["ALL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "DTLSv1", "DTLSv1.2"])? {
                match protocol {
                    "ALL" if !on => mask = [false, false],
                    "TLSv1.2" => mask[0] = on,
                    "TLSv1.3" => mask[1] = on,
                    // Clearing a protocol twinx never does changes nothing; SSLv2 is not in OpenSSL 3.
                    _ if !on || protocol == "SSLv2" => {}
                    _ => return Err(refused(format!("\"{command} {protocol}\""))),
                }
            },
            "MinProtocol" | "MaxProtocol" => {
                let max = command == "MaxProtocol";
                bounds[usize::from(max)] = match SSL_VERSIONS.iter().position(|v| v == value) {
                    Some(i) => i,
                    None if value == "None" => if max { SSL_VERSIONS.len() - 1 } else { 0 },
                    None => return Err(failed()),
                };
            }
            "CipherString" => match crate::tls::ciphers(value) {
                Ok(_) => done.ciphers = Some(value.clone()),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(refused(format!("\"{command} {value}\""))),
                Err(_) => return Err(failed()),
            },
            "Ciphersuites" => match crate::tls::ciphersuites(value) {
                Ok(suites) => done.tls13 = Some(suites),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(refused(format!("\"{command} {value}\""))),
                Err(_) => return Err(failed()),
            },
            "Groups" | "Curves" => match crate::tls::curves(value) {
                Ok(_) => done.groups = Some(value.clone()),
                Err(_) => return Err(failed()),
            },
            _ => return Err(refused(format!("\"{command}\""))),
        }
    }
    // An empty "Ciphersuites" leaves TLS 1.3 no suite, so it is not used, as in OpenSSL.
    if done.tls13.as_ref().is_some_and(Vec::is_empty) { (mask[1], done.tls13) = (false, None); }
    let within = |v: &str| SSL_VERSIONS.iter().position(|s| *s == v).is_some_and(|i| bounds[0] <= i && i <= bounds[1]);
    *protocols = [mask[0] && within("TLSv1.2"), mask[1] && within("TLSv1.3")];
    Ok(done)
}

/// "ssl_conf_command" carried out on a server's options; the certificate and key files it names.
fn server_conf_commands(directive: &str, commands: &[(String, String)], options: &mut crate::tls::Options) -> Result<[Vec<PathBuf>; 2], String> {
    let done = conf_commands(directive, commands, &mut options.protocols)?;
    if let Some(on) = done.tickets { options.sessions.tickets = on }
    if let Some(on) = done.prefer { options.prefer = on }
    if done.ciphers.is_some() { options.ciphers = done.ciphers }
    if done.groups.is_some() { options.curves = done.groups }
    if done.tls13.is_some() { options.tls13 = done.tls13 }
    Ok(done.files)
}

fn ocsp_cache(value: &str) -> Result<Option<String>, String> {
    if value == "off" { return Ok(None) }
    let zone = value.strip_prefix("shared:").and_then(|z| z.rsplit_once(':')).filter(|(name, n)| !name.is_empty() && size(n).is_ok());
    let (name, n) = zone.ok_or_else(|| format!("invalid value \"{value}\""))?;
    crate::ocsp::zone(name, size(n)?)?;
    Ok(Some(name.to_string()))
}

pub(crate) fn flag(d: &Directive) -> Result<bool, String> {
    let (value, name) = (&d.args[0], &d.name);
    let found = [("on", true), ("off", false)].into_iter().find(|f| f.0 == value.to_ascii_lowercase()).map(|f| f.1);
    found.ok_or_else(|| format!("invalid value \"{value}\" in \"{name}\" directive, it must be \"on\" or \"off\""))
}

/// `at` is where it is, for the note when checking.
fn set(args: &[String], at: &str) -> Result<Op, String> {
    let name = args[0].strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{}\"", args[0]))?;
    if crate::vars::builtin(name) && !crate::vars::changeable(name) { return Err(format!("the duplicate \"{name}\" variable")); }
    // nginx accepts these, but rereads them when it proxies instead of keeping what "set" gave them.
    // Serving stops at it; checking notes it and reads on.
    if matches!(name, "proxy_host" | "proxy_port") {
        let what = format!("\"set\" of the \"${name}\" variable is not implemented by twinx");
        if !crate::config::analyzing() { return Err(what); }
        crate::config::note(at, what);
    }
    Ok(Op::Set(name.to_string(), Template::parse(&args[1])?))
}

fn condition(args: &[String]) -> Result<Condition, String> {
    let invalid = format!("invalid condition \"{}\"", args[0]);
    let mut words: Vec<&str> = args.iter().map(String::as_str).collect();
    let last = words.len() - 1;
    words[0] = words[0].strip_prefix('(').ok_or(invalid.clone())?;
    words[last] = words[last].strip_suffix(')').ok_or(invalid.clone())?;
    let (open, close) = (words[0].is_empty(), last > 0 && words[last].is_empty());
    match words[usize::from(open)..words.len() - usize::from(close)] {
        [var] if var.starts_with('$') => Ok(Condition::Var(Template::parse(var)?)),
        [var, op @ ("=" | "!="), value] if var.starts_with('$') => Ok(Condition::Equal(Template::parse(var)?, Template::parse(value)?, op == "!=")),
        [var, op @ ("~" | "~*" | "!~" | "!~*"), re] if var.starts_with('$') => {
            let regex = regex::Regex::new(&format!("{}{}", if op.ends_with('*') { "(?i)" } else { "" }, pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
            Ok(Condition::Match(Template::parse(var)?, regex, op.starts_with('!')))
        }
        [op @ ("-f" | "-d" | "-e" | "-x" | "!-f" | "!-d" | "!-e" | "!-x"), path] => Ok(Condition::File(Template::parse(path)?, op.chars().last().unwrap_or_default(), op.starts_with('!'))), _ => Err(invalid),
    }
}

fn cookie_flags(args: &[String]) -> Result<Option<CookieFlags>, String> {
    if args == ["off"] { return Ok(None); }
    let cookie = match args[0].strip_prefix('~') {
        Some(re) => CookiePattern::Regex(regex::Regex::new(&format!("(?i){}", pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?),
        None => CookiePattern::Text(Template::parse(&args[0])?),
    };
    let flag = |f: &String| Template::parse(f).and_then(|t| if t.0.iter().all(|p| matches!(p, Part::Text(_))) && !COOKIE_FLAGS.iter().any(|k| k.eq_ignore_ascii_case(f)) { Err(format!("invalid parameter \"{f}\"")) } else { Ok(t) });
    Ok(Some(CookieFlags { cookie, flags: args[1..].iter().map(flag).collect::<Result<_, _>>()? }))
}

fn cookie_rewrite(args: &[String], domain: bool) -> Result<Option<CookieRewrite>, String> {
    if args.len() == 1 { return if args[0] == "off" { Ok(None) } else { Err(format!("invalid parameter \"{}\"", args[0])) }; }
    let dot = |s: &str| Template::parse(if domain { s.strip_prefix('.').unwrap_or(s) } else { s });
    let Some(re) = args[0].strip_prefix('~') else { return Ok(Some(CookieRewrite { pattern: CookiePattern::Text(dot(&args[0])?), replacement: dot(&args[1])? })) };
    let (caseless, re) = if domain { (true, re) } else { re.strip_prefix('*').map_or((false, re), |re| (true, re)) };
    let regex = regex::Regex::new(&format!("{}{}", if caseless { "(?i)" } else { "" }, pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
    Ok(Some(CookieRewrite { pattern: CookiePattern::Regex(regex), replacement: Template::parse(&args[1])? }))
}

fn size_value(s: &str) -> Result<Template, String> {
    let t = Template::parse(s)?;
    if t.0.iter().all(|p| matches!(p, Part::Text(_))) { size(s)?; }
    Ok(t)
}

/// Products wrap around as nginx's do.
fn check_buffers(m: &str, (first, (count, size)): (usize, (usize, usize)), (busy, write, max): (Option<usize>, Option<usize>, usize)) -> Result<(), String> {
    let largest = first.max(size);
    let busy = busy.unwrap_or(2 * largest);
    let least = |name| format!("\"{m}_{name}\" must be equal to or greater than the maximum of the value of \"{m}_buffer_size\" and one of the \"{m}_buffers\"");
    if count < 2 { return Err(format!("there must be at least 2 \"{m}_buffers\"")); }
    if busy < largest { return Err(least("busy_buffers_size")); }
    if busy > (count - 1).wrapping_mul(size) { return Err(format!("\"{m}_busy_buffers_size\" must be less than the size of all \"{m}_buffers\" minus one buffer")); }
    if write.is_some_and(|n| n < largest) { return Err(least("temp_file_write_size")); }
    if max != 0 && max < largest { return Err(format!("\"{m}_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"{m}_buffer_size\" and one of the \"{m}_buffers\"")); }
    Ok(())
}

type CachePath = ((String, u64), Vec<usize>, i64, (u64, u64), (crate::cache::Manager, crate::cache::Manager, bool));

fn cache_path(args: &[String]) -> Result<CachePath, String> {
    let (mut zone, mut levels, mut inactive, mut limits, mut manager, mut loader, mut use_temp) = (None, Vec::new(), 600, (u64::MAX, 0), crate::cache::Manager::default(), crate::cache::Manager::default(), true);
    for a in args {
        let Some((name, value)) = a.split_once('=') else { return Err(format!("invalid parameter \"{a}\"")) };
        let ok = match name {
            "levels" => {
                let parsed: Option<Vec<usize>> = if value.is_empty() { Some(Vec::new()) } else { value.split(':').map(|l| matches!(l, "1" | "2").then(|| l.parse().unwrap())).collect() };
                levels = parsed.filter(|l| l.len() <= 3).ok_or_else(|| format!("invalid \"levels\" \"{a}\""))?;
                true
            }
            "use_temp_path" => matches!(value, "on" | "off").then(|| use_temp = value == "on").is_some(),
            "keys_zone" => {
                let (n, s) = value.split_once(':').ok_or_else(|| format!("invalid keys zone size \"{a}\""))?;
                let s = size(s).map_err(|_| format!("invalid keys zone size \"{a}\""))?;
                if s < 2 * page_size() { return Err(format!("keys zone \"{a}\" is too small")); }
                zone = Some((n.to_string(), s)).filter(|z| !z.0.is_empty());
                true
            }
            "inactive" => crate::expires::parse_time(value).map(|t| inactive = t).is_some(),
            "max_size" => offset(value).map(|n| limits.0 = n).is_ok(),
            "min_free" => offset(value).map(|n| limits.1 = n).is_ok(),
            "manager_files" => atoi(value) && value.parse().map(|n| manager.files = n).is_ok(),
            "manager_sleep" => millis(value).map(|t| manager.sleep = t).is_ok(),
            "manager_threshold" => millis(value).map(|t| manager.threshold = t).is_ok(),
            "loader_files" => atoi(value) && value.parse().map(|n| loader.files = n).is_ok(),
            "loader_sleep" => millis(value).map(|t| loader.sleep = t).is_ok(),
            "loader_threshold" => millis(value).map(|t| loader.threshold = t).is_ok(),
            _ => return Err(format!("invalid parameter \"{a}\"")),
        };
        if !ok { return Err(format!("invalid {name} value \"{a}\"")); }
    }
    Ok((zone.ok_or("\"proxy_cache_path\" must have \"keys_zone\" parameter")?, levels, inactive, limits, (manager, loader, use_temp)))
}

fn temp_levels(args: &[String]) -> Option<Vec<usize>> {
    let levels: Vec<usize> = args.iter().map(|a| a.parse().ok().filter(|&n| n > 0 && a.bytes().all(|c| c.is_ascii_digit()))).collect::<Option<_>>()?;
    (levels.iter().sum::<usize>() <= 10).then_some(levels)
}

pub(crate) fn page_size() -> u64 {
    // SAFETY: sysconf only reads a value of the system.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}

fn certified(servers: &[Server], at: &[&str]) -> Result<(), String> {
    let mut noted = std::collections::HashSet::new();
    let has = |s: &Server| !s.level.ssl_certificate.is_empty();
    for addr in servers.iter().flat_map(|s| &s.ssl) {
        let on: Vec<usize> = (0..servers.len()).filter(|&i| servers[i].listen.contains(addr)).collect();
        let default = on.iter().copied().find(|&i| servers[i].defaults.contains(addr)).unwrap_or(on[0]);
        let missing = if has(&servers[default]) { None } else if !servers[default].level.ssl_reject_handshake { Some(default) } else { on.into_iter().find(|&i| !has(&servers[i]) && !servers[i].level.ssl_reject_handshake) };
        let Some(i) = missing else { continue };
        let what = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
        // Read for checking and explaining, the certificate may be in a file that includes this one.
        if !crate::config::analyzing() { return Err(format!("{what} in {}", at[i])) }
        if noted.insert(i) { crate::config::note(at[i], what.into()) }
    }
    Ok(())
}

/// Whether nginx's ngx_atoi takes the string: digits only, at least one, and no overflow.
fn atoi(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i64>().is_ok()
}

/// Whether nginx takes the value of `listen ... so_keepalive=`: "on", "off", or
/// "idle:intvl:cnt", each part optional but not all of them empty or 0. It gives SO_KEEPALIVE
/// on or off, and the idle and interval seconds and the count, 0 for a part not given.
fn so_keepalive(value: &str) -> Option<(bool, [u32; 3])> {
    if value == "on" || value == "off" { return Some((value == "on", [0; 3])) }
    let mut parts = value.splitn(3, ':');
    let (idle, intvl, cnt) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // nginx keeps each in an int, as these casts do.
    let time = |s: &str| if s.is_empty() { Some(0) } else { seconds(s).ok().map(|t| t.as_secs() as u32) };
    let cnt = if cnt.is_empty() { Some(0) } else if atoi(cnt) { cnt.parse::<u64>().ok().map(|c| c as u32) } else { None };
    match (time(idle), time(intvl), cnt) {
        (Some(i), Some(v), Some(c)) if i > 0 || v > 0 || c > 0 => Some((true, [i, v, c])),
        _ => None,
    }
}

pub fn size(s: &str) -> Result<u64, String> {
    scaled(s, &[("", 1), ("k", 1 << 10), ("K", 1 << 10), ("m", 1 << 20), ("M", 1 << 20)])
}

fn pool_size(name: &str, n: u64) -> Result<u64, String> {
    match name {
        "request_pool_size" | "connection_pool_size" | "http2_pool_size" if n < 112 => Err("the pool size must be no less than 112".into()),
        "request_pool_size" | "connection_pool_size" | "http2_pool_size" if n % 16 != 0 => Err("the pool size must be a multiple of 16".into()),
        _ => Ok(n),
    }
}

fn offset(s: &str) -> Result<u64, String> {
    scaled(s, &[("", 1), ("k", 1 << 10), ("K", 1 << 10), ("m", 1 << 20), ("M", 1 << 20), ("g", 1 << 30), ("G", 1 << 30)])
}

fn scaled(s: &str, units: &[(&str, u64)]) -> Result<u64, String> {
    let (digits, unit) = s.find(|c: char| !c.is_ascii_digit()).map_or((s, ""), |i| s.split_at(i));
    let scale = units.iter().find(|u| u.0 == unit);
    digits.parse::<u64>().ok().zip(scale).and_then(|(n, (_, scale))| n.checked_mul(*scale)).filter(|&n| n <= i64::MAX as u64).ok_or_else(|| format!("\"{s}\" is invalid"))
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Inherit { #[default] On, Off, Merge }

fn inherited<T>(how: Inherit, around: Vec<T>, own: Option<Vec<T>>) -> Vec<T> {
    match (how, own) {
        (Inherit::On, None) => around,
        (Inherit::Merge, own) => around.into_iter().chain(own.unwrap_or_default()).collect(),
        (_, own) => own.unwrap_or_default(),
    }
}

fn add_header(args: &[String], at: &str) -> Result<(String, Template, bool, Written), String> {
    if let Some(a) = args.get(2).filter(|a| *a != "always") { return Err(format!("invalid parameter \"{a}\"")); }
    let always = args.len() > 2;
    Ok((args[0].clone(), Template::parse(&args[1])?, always, Written { value: args[1].clone(), at: at.to_string() }))
}

fn error_page(args: &[String]) -> Result<ErrorPage, String> {
    let (url, rest) = args.split_last().unwrap();
    let (status, codes) = match rest.split_last() {
        Some((last, codes)) if last.starts_with('=') => {
            let status = if last.len() == 1 { 0 } else { last[1..].parse::<u16>().map_err(|_| format!("invalid value \"{last}\""))? };
            (Some(status), codes)
        }
        _ => (None, rest),
    };
    let codes = codes.iter().map(|c| c.parse::<u16>().ok().filter(|c| (300..=599).contains(c) && *c != 499).ok_or_else(|| format!("value \"{c}\" must be between 300 and 599")));
    let codes = codes.collect::<Result<Vec<u16>, String>>()?;
    Ok(ErrorPage { codes, status, url: Template::parse(url)? })
}

fn rewrite(args: &[String]) -> Result<Rewrite, String> {
    if args[1].is_empty() { return Err("empty replacement".into()); }
    let regex = regex::Regex::new(&args[0]).map_err(|e| format!("invalid regular expression \"{}\": {e}", args[0]))?;
    let flag = args.get(2).map_or("", |f| f.as_str());
    if !["", "last", "break", "redirect", "permanent"].contains(&flag) { return Err(format!("invalid parameter \"{flag}\"")); }
    let (url, add_args) = args[1].strip_suffix('?').map_or((args[1].as_str(), true), |u| (u, false));
    let redirect = ["http://", "https://", "$scheme"].iter().any(|p| url.starts_with(p)) || ["redirect", "permanent"].contains(&flag);
    let flag = match flag { "last" => Flag::Last, "break" => Flag::Break, _ => Flag::Next };
    Ok(Rewrite { regex, url: Template::parse(url)?, status: if args.get(2).is_some_and(|f| f == "permanent") { 301 } else { 302 }, add_args, redirect, flag, written: Written::default() })
}

fn ret(args: &[String]) -> Result<(u16, Template), String> {
    let url = |p: &str| args[0].len() > p.len() && args[0].starts_with(p) || p == "$scheme" && args[0].starts_with(p);
    if args.len() == 1 && ["http://", "https://", "$scheme"].into_iter().any(url) { return Ok((302, Template::parse(&args[0])?)); }
    let code = args[0].parse::<u16>().ok().filter(|c| *c <= 999);
    let code = code.ok_or_else(|| format!("invalid return code \"{}\"", args[0]))?;
    Ok((code, Template::parse(args.get(1).map_or("", |t| t.as_str()))?))
}

fn listen_ports(arg: &str) -> Result<Vec<SocketAddr>, String> {
    if let Some(path) = arg.strip_prefix("unix:") { return Ok(vec![crate::unix::addr(Path::new(path))]) }
    let at = arg.rfind([':', ']']).map_or(0, |i| i + 1);
    let Some((from, to)) = arg[at..].split_once('-').filter(|_| arg[at..].bytes().all(|b| b.is_ascii_digit() || b == b'-')) else {
        let addr = listen_addr(arg)?;
        return if addr.port() == 0 { Err(format!("invalid port in \"{arg}\" of the \"listen\" directive")) } else { Ok(vec![addr]) };
    };
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    let (from, to) = port(from).zip(port(to)).ok_or_else(|| format!("invalid port in \"{arg}\" of the \"listen\" directive"))?;
    let host = arg[..at].strip_suffix(':').unwrap_or(&arg[..at]);
    (from <= to).then_some(()).ok_or_else(|| format!("invalid port range in \"{arg}\" of the \"listen\" directive"))?;
    (from..=to).map(|p| listen_addr(&if host.is_empty() { p.to_string() } else { format!("{host}:{p}") })).collect()
}

/// The address of a listen directive. "*" is any address, as in nginx. Read for checking and
/// explaining, a host name is not resolved: it is taken as any address on its port.
fn listen_addr(arg: &str) -> Result<SocketAddr, String> {
    let any = arg.strip_prefix('*').filter(|rest| rest.is_empty() || rest.starts_with(':'));
    let addr = any.map_or_else(|| arg.to_string(), |rest| format!("0.0.0.0{rest}"));
    if let Some((_, port)) = host_port(&addr, 80).filter(|_| crate::config::analyzing() && listen_name(&addr).is_some()) {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    listen(&addr).map_err(|_| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}

/// The host name in the address of a listen directive, when it is neither an address, nor "*", nor only a port.
fn listen_name(arg: &str) -> Option<&str> {
    if arg.starts_with("unix:") { return None }
    let host = match arg.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => host,
        _ if arg.bytes().all(|b| b.is_ascii_digit() || b == b'-') => return None,
        _ => arg,
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    (!host.is_empty() && host != "*" && host.parse::<IpAddr>().is_err()).then_some(host)
}

/// A host name that reading for checking and explaining keeps as it is, instead of resolving it.
fn unresolved(name: &str) -> Option<&str> {
    (crate::config::analyzing() && !name.is_empty() && name.parse::<IpAddr>().is_err() && name.parse::<u16>().is_err()).then_some(name)
}

fn stream_unimplemented(at: &str, what: String) -> Result<(), String> {
    if crate::config::analyzing() { crate::config::note(at, what); Ok(()) } else { Err(format!("{what} in {at}")) }
}

fn stream_reads(d: &Directive, ctx: u16) -> bool {
    DIRECTIVES.iter().any(|s| s.0 == d.name && s.1 & ctx != 0 && s.1 & (STREAM | SSRV) != 0)
}

/// The client an allow or deny rule takes, in http and in stream: None for "all".
fn access_net(arg: &str) -> Result<Option<crate::geo::Net>, String> {
    match arg {
        "all" => Ok(None),
        "unix:" => Ok(Some(crate::geo::unix())),
        _ => crate::geo::net(arg).map(Some).ok_or_else(|| format!("invalid parameter \"{arg}\"")),
    }
}

type Resolving = Option<(String, u16, Option<String>)>;

fn stream_peer(args: &[String]) -> Result<Result<(crate::stream_proxy::Peer, Resolving), String>, String> {
    let mut peer = crate::stream_proxy::Peer { name: args[0].clone(), addr: "0.0.0.0:0".parse().unwrap(), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
    let (mut resolve, mut service) = (false, None);
    for a in &args[1..] {
        let (name, value) = a.split_once('=').unwrap_or((a, ""));
        let number = || value.parse::<u64>().map_err(|_| format!("invalid parameter \"{a}\""));
        match name {
            "weight" => peer.weight = number().ok().filter(|&w| w > 0).ok_or_else(|| format!("invalid parameter \"{a}\""))?,
            "max_fails" => peer.max_fails = number()?,
            "max_conns" => peer.max_conns = number()?,
            "fail_timeout" => peer.fail_timeout = seconds(value).map_err(|_| format!("invalid parameter \"{a}\""))?,
            "down" if value.is_empty() => peer.down = true,
            "backup" if value.is_empty() => peer.backup = true,
            "resolve" if value.is_empty() => resolve = true,
            "service" if a.contains('=') => {
                if value.is_empty() { return Err("service is empty".into()) }
                service = Some(value.to_string())
            }
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    if let Some(service) = service {
        let host = &args[0];
        if !resolve { return Err(format!("service upstream \"{host}\" requires \"resolve\" parameter")) }
        if host.parse::<SocketAddr>().is_ok() || !host.starts_with('[') && host.matches(':').count() == 1 { return Err(format!("service upstream \"{host}\" may not have port")) }
        if host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok() { return Err(format!("service upstream \"{host}\" requires domain name")) }
        let name = if service.starts_with('_') { format!("{service}.{host}") } else { format!("_{service}._tcp.{host}") };
        return Ok(Ok((peer, Some((host.clone(), 0, Some(name))))))
    }
    if resolve && args[0].parse::<SocketAddr>().is_err() && !args[0].starts_with("unix:") {
        let (host, port) = args[0].rsplit_once(':').filter(|(h, _)| !h.is_empty()).ok_or_else(|| format!("no port in upstream \"{}\"", args[0]))?;
        let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in upstream \"{}\"", args[0]))?;
        return Ok(Ok((peer, Some((host.to_string(), port, None)))))
    }
    match stream_upstream(&args[0]) {
        Ok(addr) => peer.addr = addr,
        Err(m) if m.contains("not implemented") => return Err(format!("no port in upstream \"{}\"", args[0])),
        Err(m) => return Err(m),
    }
    Ok(Ok((peer, None)))
}

fn stream_upstream(arg: &str) -> Result<SocketAddr, String> {
    if let Some(path) = arg.strip_prefix("unix:").filter(|p| !p.contains('$')) { return Ok(crate::unix::addr(Path::new(path))) }
    if arg.contains('$') || arg.starts_with("unix:") { return Err(format!("\"proxy_pass\" to \"{arg}\" is not implemented by twinx")) }
    let port = arg.rsplit_once(':').filter(|(host, _)| !host.is_empty() && (!host.starts_with('[') || host.ends_with(']'))).map(|p| p.1);
    match port {
        Some(p) if p.parse::<u16>().is_ok_and(|p| p > 0) => arg.to_socket_addrs().ok().and_then(|mut a| a.next()).ok_or_else(|| format!("host not found in upstream \"{arg}\"")),
        Some(_) => Err(format!("invalid port in upstream \"{arg}\"")),
        None => Err(format!("\"proxy_pass\" to the upstream \"{arg}\" is not implemented by twinx")),
    }
}

fn listen(arg: &str) -> Result<SocketAddr, String> {
    let with_port = if arg.contains(':') { arg.to_string() } else if arg.parse::<u16>().is_ok() { format!("0.0.0.0:{arg}") } else { format!("{arg}:80") };
    let addr = with_port.to_socket_addrs().ok().and_then(|mut a| a.next());
    addr.ok_or_else(|| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse;

    #[test]
    fn names_of_captures() {
        assert_eq!(capture_names("^/(?<a>x)(?P<b_1>y)(?<=z)(?<1c>w)(?<d"), ["a", "b_1"]);
    }

    fn return_code(level: &Level) -> u16 {
        level.script.iter().find_map(|s| if let Op::Return(code, ..) = s { Some(*code) } else { None }).unwrap()
    }

    #[test]
    fn wildcards_and_empty_strings_as_nginx_takes_them() {
        for name in ["www.*.com", "www.example.*com", "a.*.*", "*.example.*", "a*"] {
            assert!(build_text(&format!("http {{ server {{ server_name {name}; }} }}")).unwrap_err().starts_with(&format!("invalid server name or wildcard \"{name}\"")), "{name}");
        }
        for name in [".example.*", "www.example.*", "*.example.com", ".example.com", "www.example.com.", "~^a*$"] {
            assert!(build_text(&format!("http {{ server {{ server_name {name}; }} }}")).is_ok(), "{name}");
        }
        for (args, value) in [(&["($arg_a", "=", "", ")"][..], ""), (&["(", "$arg_a", "!=", "x", ")"][..], "x"), (&["($arg_a", "=", "x)"][..], "x")] {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert!(matches!(condition(&args), Ok(Condition::Equal(_, v, _)) if v.0.iter().map(|p| match p { Part::Text(t) => t.as_str(), _ => "?" }).collect::<String>() == value), "{args:?}");
        }
        assert!(condition(&["($arg_a".to_string(), "=)".to_string()]).is_err());
    }

    fn build_text(text: &str) -> Result<Config, String> {
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let events = if text.contains("events") { "" } else { "events { } " };
        build(&parse(&format!("{events}{text}"), Path::new("t.conf")).unwrap(), &dir)
    }

    #[test]
    fn proxy_cache_zones() {
        let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; proxy_cache_valid 1m; proxy_cache_valid 404 any 2m; server { listen 127.0.0.1:8080; location / { proxy_cache Z; } location /off { proxy_cache off; proxy_cache_valid 200 0; } } }").unwrap();
        let (outer, locations) = (&c.servers[0].level, &c.servers[0].locations);
        assert!(outer.proxy_cache.is_none());
        assert_eq!(outer.proxy_cache_valid.len(), 5);
        let at = |path: &str| &locations.iter().find(|l| l.path == path).unwrap().level;
        assert!(at("/").proxy_cache.is_some());
        assert!(at("/off").proxy_cache.is_none() && at("/off").proxy_cache_valid.len() == 1);
        let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; server { proxy_cache $arg_c; } }").unwrap();
        assert!(matches!(&c.servers[0].level.proxy_cache, Some(CacheZone::Named(_, zones)) if zones.contains_key("Z")));
        assert!(build_text("http { server { proxy_cache $nothing_known; } }").is_err());
        let c = build_text("http { proxy_cache_path c keys_zone=Z:1m; proxy_cache_lock on; server { listen 127.0.0.1:8080; location / { } location /off { proxy_cache_lock off; } } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| l.level.proxy_cache_lock).collect::<Vec<_>>(), [true, false]);
        assert!(build_text("http { proxy_cache_lock yes; }").is_err());
        let c = build_text("http { proxy_cache_methods get; server { listen 127.0.0.1:8080; location / { } location /post { proxy_cache_methods POST; } } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| l.level.proxy_cache_post).collect::<Vec<_>>(), [false, true]);
        assert_eq!(build_text("http { proxy_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
        let refused = |paths: &str| build_text(&format!("http {{ {paths} }}")).unwrap_err();
        assert_eq!(refused("proxy_cache_path c levels=3 keys_zone=A:1m;"), "invalid \"levels\" \"levels=3\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c levels=1:1:1:1 keys_zone=A:1m;"), "invalid \"levels\" \"levels=1:1:1:1\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A;"), "invalid keys zone size \"keys_zone=A\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:x;"), "invalid keys zone size \"keys_zone=A:x\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1k;"), "keys zone \"keys_zone=A:1k\" is too small in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m inactive=x;"), "invalid inactive value \"inactive=x\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m manager_files=x;"), "invalid manager_files value \"manager_files=x\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m loader_files=+5;"), "invalid loader_files value \"loader_files=+5\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m loader_sleep=1y;"), "invalid loader_sleep value \"loader_sleep=1y\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m manager_threshold=5ms10s;"), "invalid manager_threshold value \"manager_threshold=5ms10s\" in t.conf:1");
        assert!(build_text("http { proxy_cache_path c keys_zone=A:1m loader_files=5000000000 loader_threshold=10s5ms manager_sleep=1h; }").is_ok());
        assert_eq!(millis("10s5ms"), Ok(Duration::from_millis(10_005)));
        assert_eq!(millis("50"), Ok(Duration::from_secs(50)));
        assert_eq!(millis("1w1d1h1m1s1ms"), Ok(Duration::from_millis(694_861_001)));
        assert!(millis("1M").is_err() && millis("ms").is_err() && millis("1s1s").is_err() && millis("").is_err());
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m nosuch;"), "invalid parameter \"nosuch\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m nosuch=1;"), "invalid parameter \"nosuch=1\" in t.conf:1");
        assert_eq!(refused("proxy_cache_path c keys_zone=A:1m; proxy_cache_path d keys_zone=A:1m;"), "duplicate zone \"A\" in t.conf:1");
        assert!(refused("proxy_cache_path c keys_zone=A:1m; proxy_cache_path c/ keys_zone=B:1m;").starts_with("the same path name"));
        assert!(build_text("http { proxy_cache_path c levels= keys_zone=A:1m use_temp_path=off inactive=1h max_size=1g min_free=1m loader_files=10 manager_sleep=50ms; proxy_cache_use_stale error non_idempotent; }").is_ok());
        let c = build_text("http { proxy_cache_lock_timeout 200ms; server { listen 127.0.0.1:8080; location / { } location /s { proxy_cache_lock_timeout 2s; } } server { listen 127.0.0.1:8081; } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| l.level.proxy_cache_lock_timeout).collect::<Vec<_>>(), [Duration::from_millis(200), Duration::from_secs(2)]);
        assert_eq!(build_text("http { server { listen 127.0.0.1:8080; } }").unwrap().servers[0].level.proxy_cache_lock_timeout, crate::cache::LOCK_TIMEOUT);
        assert!(build_text("http { proxy_cache_lock_timeout x; }").is_err());
        let c = build_text("http { server { listen 127.0.0.1:8080; proxy_cache_lock_age 100ms; } server { listen 127.0.0.1:8081; } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_cache_lock_age, c.servers[1].level.proxy_cache_lock_age), (Duration::from_millis(100), crate::cache::LOCK_TIMEOUT));
        assert!(build_text("http { proxy_cache_lock_age x; }").is_err());
        let c = build_text("http { proxy_cache_bypass $arg_a; proxy_cache_bypass $arg_b $arg_c; proxy_no_cache $arg_d; proxy_cache_key $uri; proxy_cache_min_uses 2; proxy_cache_use_stale error http_404; server { location / { proxy_cache_use_stale off; } } }").unwrap();
        let l = &c.servers[0].level;
        assert_eq!((l.proxy_cache_bypass.len(), l.proxy_no_cache.len(), l.proxy_cache_key.is_some(), l.proxy_cache_min_uses), (3, 1, true, 2));
        assert_eq!(l.proxy_cache_use_stale, ["error", "http_404"]);
        assert!(c.servers[0].locations[0].level.proxy_cache_use_stale.is_empty());
        assert_eq!(build_text("http { proxy_cache_use_stale http_418; }").unwrap_err(), "invalid value \"http_418\" in t.conf:1");
        let c = build_text("http { proxy_cache_convert_head off; server { location / { proxy_cache_convert_head on; } } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_cache_convert_head, c.servers[0].locations[0].level.proxy_cache_convert_head), (false, true));
        assert!(build_text("http { server { } }").unwrap().servers[0].level.proxy_cache_convert_head);
        let c = build_text("http { proxy_force_ranges on; max_ranges 2; server { location / { max_ranges 0; } } }").unwrap();
        let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((server.proxy_force_ranges, server.max_ranges, location.proxy_force_ranges, location.max_ranges), (true, Some(2), true, Some(0)));
        assert!(build_text("http { max_ranges x; }").is_err());
        let c = build_text("http { proxy_cache_revalidate on; server { location / { proxy_cache_revalidate off; } } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_cache_revalidate, c.servers[0].locations[0].level.proxy_cache_revalidate), (true, false));
        assert!(!build_text("http { server { } }").unwrap().servers[0].level.proxy_cache_revalidate);
        let c = build_text("http { fastcgi_cache_bypass $arg_a; fastcgi_cache_bypass $arg_b $arg_c; fastcgi_no_cache $arg_d; fastcgi_cache_min_uses 2; fastcgi_cache_methods GET POST; fastcgi_cache_revalidate on; server { location / { fastcgi_cache_revalidate off; fastcgi_cache_methods get; } } }").unwrap();
        let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((l.fastcgi_cache_bypass.len(), l.fastcgi_no_cache.len(), l.fastcgi_cache_min_uses, l.fastcgi_cache_post, l.fastcgi_cache_revalidate), (3, 1, 2, true, true));
        assert_eq!((inner.fastcgi_cache_min_uses, inner.fastcgi_cache_post, inner.fastcgi_cache_revalidate), (2, false, false));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_cache_min_uses, 1);
        assert_eq!(build_text("http { fastcgi_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
        assert!(build_text("http { fastcgi_cache_min_uses x; }").is_err());
        let c = build_text("http { scgi_cache_bypass $arg_a; scgi_cache_bypass $arg_b $arg_c; scgi_no_cache $arg_d; scgi_cache_min_uses 2; scgi_cache_methods GET POST; scgi_cache_revalidate on; server { location / { scgi_cache_revalidate off; scgi_cache_methods get; } } }").unwrap();
        let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((l.scgi_cache_bypass.len(), l.scgi_no_cache.len(), l.scgi_cache_min_uses, l.scgi_cache_post, l.scgi_cache_revalidate), (3, 1, 2, true, true));
        assert_eq!((inner.scgi_cache_min_uses, inner.scgi_cache_post, inner.scgi_cache_revalidate, inner.fastcgi_cache_min_uses, inner.fastcgi_cache_post), (2, false, false, 1, false));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.scgi_cache_min_uses, 1);
        assert_eq!(build_text("http { scgi_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
        assert_eq!(build_text("http { scgi_cache_use_stale http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
        assert!(build_text("http { scgi_cache_use_stale off; }").is_ok());
        assert!(build_text("http { scgi_cache_lock_timeout x; }").is_err());
        assert_eq!(build_text("http { scgi_next_upstream http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
        assert!(build_text("http { scgi_next_upstream_tries x; }").is_err());
        assert_eq!(build_text("http { uwsgi_next_upstream http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
        assert!(build_text("http { uwsgi_next_upstream_tries x; }").is_err());
        assert!(build_text("http { uwsgi_read_timeout x; }").is_err());
        assert_eq!(build_text("http { scgi_ignore_headers X-Foo; }").unwrap_err(), "invalid value \"X-Foo\" in t.conf:1");
        assert_eq!(build_text("http { uwsgi_ignore_headers X-Foo; }").unwrap_err(), "invalid value \"X-Foo\" in t.conf:1");
        let c = build_text("http { fastcgi_cache_use_stale error http_500 updating; fastcgi_cache_background_update on; fastcgi_cache_lock on; fastcgi_cache_lock_timeout 300ms; fastcgi_cache_lock_age 2s; fastcgi_cache_max_range_offset 2; server { location / { fastcgi_cache_use_stale off; } } }").unwrap();
        let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!(l.fastcgi_cache_use_stale, ["error", "http_500", "updating"]);
        assert!(inner.fastcgi_cache_use_stale.is_empty());
        assert_eq!((l.fastcgi_cache_background_update, l.fastcgi_cache_lock, l.fastcgi_cache_lock_timeout, l.fastcgi_cache_lock_age, l.fastcgi_cache_max_range_offset), (true, true, Duration::from_millis(300), Duration::from_secs(2), Some(2)));
        let d = build_text("http { server { } }").unwrap();
        assert_eq!((d.servers[0].level.fastcgi_cache_lock_timeout, d.servers[0].level.fastcgi_cache_max_range_offset), (crate::cache::LOCK_TIMEOUT, None));
        assert_eq!(build_text("http { fastcgi_cache_use_stale http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
        let c = build_text("http { fastcgi_bind 127.0.0.2; fastcgi_next_upstream_tries 2; fastcgi_next_upstream_timeout 200ms; fastcgi_send_timeout 500ms; fastcgi_socket_keepalive on; server { location / { fastcgi_bind off; } location /v { fastcgi_bind $arg_a transparent; } } }").unwrap();
        let (l, off, var) = (&c.servers[0].level, &c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!((l.fastcgi_bind.is_some(), off.fastcgi_bind.is_some(), var.fastcgi_bind.as_ref().map(|b| b.1)), (true, false, Some(true)));
        assert_eq!((l.fastcgi_next_upstream_tries, l.fastcgi_next_upstream_timeout, l.fastcgi_send_timeout, l.fastcgi_socket_keepalive), (2, Duration::from_millis(200), Duration::from_millis(500), true));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_send_timeout, Duration::from_secs(60));
        let c = build_text("http { fastcgi_connect_timeout 500ms; server { location / { } location /l { fastcgi_connect_timeout 2500ms; } } }").unwrap();
        assert_eq!((c.servers[0].locations[0].level.fastcgi_connect_timeout, c.servers[0].locations[1].level.fastcgi_connect_timeout), (Duration::from_millis(500), Duration::from_millis(2500)));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_connect_timeout, Duration::from_secs(60));
        assert!(build_text("http { fastcgi_connect_timeout x; }").is_err());
        assert_eq!(build_text("http { fastcgi_bind localhost; }").unwrap_err(), "invalid address \"localhost\" in t.conf:1");
        assert_eq!(build_text("events { } http { server { location / {\nfastcgi_send_lowat 1k; } } }").unwrap().warnings, ["\"fastcgi_send_lowat\" is not supported, ignored in t.conf:2"]);
        let c = build_text("http { proxy_cache_background_update on; proxy_ignore_headers Expires Set-Cookie; proxy_ignore_headers X-Accel-Expires; server { location / { proxy_ignore_headers vary; } } }").unwrap();
        let (http, l) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((http.proxy_cache_background_update, http.proxy_ignore_headers.clone()), (true, vec!["expires".to_string(), "set-cookie".into(), "x-accel-expires".into()]));
        assert_eq!(l.proxy_ignore_headers, ["vary"]);
        assert!(build_text("http { proxy_ignore_headers Server; }").unwrap_err().starts_with("invalid value \"Server\" in "));
        assert!(build_text("http { proxy_cache_min_uses x; }").is_err());
        let c = build_text("http { proxy_cache_max_range_offset 1k; server { location / { } } server { location / { proxy_cache_max_range_offset 0; } } }").unwrap();
        let max = |i: usize| c.servers[i].locations[0].level.proxy_cache_max_range_offset;
        assert_eq!((max(0), max(1), Level::default().proxy_cache_max_range_offset), (Some(1024), Some(0), None));
        assert!(build_text("http { proxy_cache_max_range_offset x; }").is_err());
        assert_eq!(build_text("http { server { proxy_cache Z; } }").unwrap_err(), "\"proxy_cache\" zone \"Z\" is unknown in t.conf:1");
        assert_eq!(build_text("http { proxy_cache_path c levels=1; }").unwrap_err(), "\"proxy_cache_path\" must have \"keys_zone\" parameter in t.conf:1");
    }

    #[test]
    fn listen_backlog() {
        let c = build_text("events {} http { server { listen 127.0.0.1:8080 backlog=1024; } server { listen 127.0.0.1:8081; } }").unwrap();
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(c.servers[0].backlogs, vec![(addr, 1024)]);
        assert!(c.servers[1].backlogs.is_empty());
        let c = build_text("events {} http { server { listen 127.0.0.1:8080 sndbuf=32k; listen 127.0.0.1:8082 rcvbuf=8k sndbuf=1m; } server { listen 127.0.0.1:8081; } }").unwrap();
        assert_eq!(c.servers[0].buffers, vec![(addr, [None, Some(32768)]), ("127.0.0.1:8082".parse().unwrap(), [Some(8192), Some(1 << 20)])]);
        assert!(c.servers[1].buffers.is_empty());
        for bad in ["x", "0"] {
            let e = build_text(&format!("events {{}} http {{ server {{ listen 127.0.0.1:8080 backlog={bad}; }} }}")).unwrap_err();
            assert!(e.starts_with(&format!("invalid backlog \"{bad}\" in ")), "{e}");
        }
    }

    #[test]
    fn listen_sockopts() {
        let c = build_text("events {} http { server { listen 127.0.0.1:8080 so_keepalive=30s:10s:3 deferred; listen 127.0.0.1:8081 fastopen=16 so_keepalive=off; listen 127.0.0.1:8082 so_keepalive=on; listen 127.0.0.1:8083; } }").unwrap();
        let opts = |keepalive, deferred, fastopen| SockOpts { keepalive, deferred, fastopen };
        assert_eq!(c.servers[0].sockopts, vec![
            ("127.0.0.1:8080".parse().unwrap(), opts(Some((true, [30, 10, 3])), true, None)),
            ("127.0.0.1:8081".parse().unwrap(), opts(Some((false, [0; 3])), false, Some(16))),
            ("127.0.0.1:8082".parse().unwrap(), opts(Some((true, [0; 3])), false, None)),
        ]);
        assert_eq!(so_keepalive("::5"), Some((true, [0, 0, 5])));
        for bad in ["::", "0:0:0", "x", "1s:1s:x"] { assert_eq!(so_keepalive(bad), None, "{bad}"); }
        let e = build_text("events {} http { server { listen 127.0.0.1:8080 fastopen=x; } }").unwrap_err();
        assert!(e.starts_with("invalid fastopen \"fastopen=x\" in "), "{e}");
    }

    #[test]
    fn listen_ipv6only() {
        let c = build_text("events {} http { server { listen [::]:8080 ipv6only=off; listen [::]:8081 ipv6only=on; listen [::]:8082; } }").unwrap();
        assert_eq!(c.servers[0].ipv6only_off, vec!["[::]:8080".parse::<SocketAddr>().unwrap()]);
        for (bad, e) in [("ox", "invalid ipv6only flags \"ox\" in "), ("x", "invalid parameter \"ipv6only=x\" in ")] {
            assert!(build_text(&format!("events {{}} http {{ server {{ listen [::]:8080 ipv6only={bad}; }} }}")).unwrap_err().starts_with(e));
        }
    }

    #[test]
    fn listen_http2() {
        let c = build_text("events {} http { server { listen 127.0.0.1:8080 http2; } server { listen 127.0.0.1:8081; http2 on; } server { listen 127.0.0.1:8082; } }").unwrap();
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(c.servers[0].http2, [addr]);
        assert!(!c.servers[0].level.http2);
        assert!(c.servers[1].http2.is_empty() && c.servers[1].level.http2);
        assert!(c.servers[2].http2.is_empty() && !c.servers[2].level.http2);
    }

    #[test]
    fn hosts_and_ports() {
        assert_eq!(host_port("a:81", 80), Some(("a", 81)));
        assert_eq!(host_port("a", 80), Some(("a", 80)));
        assert_eq!(host_port("[::1]:81", 80), Some(("::1", 81)));
        assert_eq!(host_port("[::1]", 80), Some(("::1", 80)));
        assert_eq!(host_port("a:x", 80), None);
    }

    #[test]
    fn resolves_names_ipv4_first() {
        assert_eq!(addresses("127.0.0.2", 81), ["127.0.0.2:81".parse().unwrap()]);
        assert_eq!(addresses("::1", 81), ["[::1]:81".parse().unwrap()]);
        let local = addresses("localhost", 82);
        assert!(local.contains(&"127.0.0.1:82".parse().unwrap()));
        assert!(local.windows(2).all(|w| w[0].is_ipv4() || w[1].is_ipv6()));
        assert_eq!(addresses("a\0b", 80), []);
        assert_eq!(addresses("no-such-host.invalid", 80), []);
    }

    #[test]
    fn implicit_upstreams() {
        let conf = build_text("http { server { listen 127.0.0.1:8080; location /a { proxy_pass http://$arg_h/; } location /b { proxy_pass http://LocalHost:8081/b; } location /c { proxy_pass http://localhost:8081/c; } } }").unwrap();
        let proxy = |i: usize| conf.servers[0].locations[i].level.proxy.clone().unwrap();
        assert!(Arc::ptr_eq(&proxy(1).upstream, &proxy(2).upstream));
        assert!(Arc::ptr_eq(&proxy(0).implicit.lock().unwrap()["localhost:8081"], &proxy(1).upstream));
        assert!(build_text("http { server { location / { proxy_pass http://no-such-host.invalid; } } }").unwrap_err().starts_with("host not found in upstream \"no-such-host.invalid\""));
    }

    #[test]
    fn listen_port_ranges() {
        let addrs = |a: &str| listen_ports(a).map(|v| v.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(addrs("127.0.0.1:81-83").unwrap(), ["127.0.0.1:81", "127.0.0.1:82", "127.0.0.1:83"]);
        assert_eq!(addrs("[::1]:81-82").unwrap(), ["[::1]:81", "[::1]:82"]);
        assert_eq!(addrs("81-81").unwrap(), ["0.0.0.0:81"]);
        assert_eq!(addrs("[::1]:81").unwrap(), ["[::1]:81"]);
        assert_eq!(addrs("127.0.0.1:0-1").unwrap_err(), "invalid port in \"127.0.0.1:0-1\" of the \"listen\" directive");
        assert_eq!(addrs("127.0.0.1:82-81").unwrap_err(), "invalid port range in \"127.0.0.1:82-81\" of the \"listen\" directive");
    }

    #[test]
    fn proxy_request_buffering() {
        let c = build_text("http { proxy_request_buffering off; server { location /a { } location /b { proxy_request_buffering on; } } }").unwrap();
        let on: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy_request_buffering).collect();
        assert_eq!(on, [false, true]);
        assert!(build_text("http { proxy_request_buffering 1; }").is_err());
        let c = build_text("http { proxy_http_version 1.1; server { location /a { proxy_http_version 1.0; } location /b { } } }").unwrap();
        let v: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy_http_11).collect();
        assert_eq!(v, [false, true]);
        let c = build_text("http { proxy_http_version 2; server { location /a { proxy_http_version 1.1; } location /b { } } }").unwrap();
        let v: Vec<_> = c.servers[0].locations.iter().map(|l| (l.level.proxy_http_11, l.level.proxy_h2)).collect();
        assert_eq!(v, [(true, false), (true, true)]);
        let c = build_text("http { proxy_pass_trailers on; server { location /a { proxy_pass_trailers off; } location /b { } } }").unwrap();
        let v: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.proxy_pass_trailers).collect();
        assert_eq!(v, [false, true]);
        assert!(build_text("http { proxy_http_version 3; }").unwrap_err().starts_with("invalid value \"3\" in \"proxy_http_version\" directive, it must be \"1.0\", \"1.1\" or \"2\""));
    }

    #[test]
    fn return_with_a_url_alone() {
        let c = build_text("http { server { location /a { return http://e/$uri; } location /b { return https://e; } } }").unwrap();
        let ret: Vec<_> = c.servers[0].locations.iter().map(|l| return_code(&l.level)).collect();
        assert_eq!(ret, [302, 302]);
        assert!(build_text("http { server { location /a { return http://; } } }").unwrap_err().starts_with("invalid return code \"http://\""));
    }

    #[test]
    fn directives_nginx_allows_in_more_places() {
        let c = build_text("http { server { listen 127.0.0.1:8080; location / { limit_except GET { access_log /dev/null; } if ($uri) { post_action /x; } } } }").unwrap();
        let level = &c.servers[0].locations[0].level;
        assert!(level.limit_except.as_ref().is_some_and(|(_, l, _)| l.access_log.len() == 1));
        let Some(Op::If(_, _, inner, _)) = level.script.first() else { panic!("no if") };
        assert_eq!(inner.post_action.as_deref(), Some("/x"));
        assert!(build_text("http { upstream u { server 127.0.0.1:1; resolver 127.0.0.1; resolver_timeout 5s; } }").is_ok());
        assert!(build_text("http { upstream u { server 127.0.0.1:1; resolver_timeout x; } }").is_err());
        assert!(build_text("http { upstream u { server 127.0.0.1:1; resolver no-such-host.invalid; } }").is_err());
    }

    #[test]
    fn post_action_inherits_and_turns_off() {
        let c = build_text("http { post_action /p; server { location /a { } location /b { post_action off; } location /c { post_action @n; } } }").unwrap();
        let actions: Vec<_> = c.servers[0].locations.iter().map(|l| l.level.post_action.as_deref()).collect();
        assert_eq!(actions, [Some("/p"), None, Some("@n")]);
    }

    #[test]
    fn inherits_and_overrides_access_log() {
        let c = build_text(
            "http { log_format f '$uri' ' $status'; access_log a.log; server { listen 127.0.0.1:8080; \
             location /x { access_log b.log f; return 200 'ok $uri'; } location /y { } } }",
        )
        .unwrap();
        let s = &c.servers[0];
        assert_eq!(s.listen, vec!["127.0.0.1:8080".parse().unwrap()]);
        assert_eq!(s.locations[0].level.access_log[0].format.line.0.len(), 3);
        assert_eq!(return_code(&s.locations[0].level), 200);
        assert_eq!(s.locations[1].level.access_log[0].format.line.0.len(), 16);
    }

    #[test]
    fn chunked_transfer_encoding() {
        let c = build_text("http { server { location /a { chunked_transfer_encoding off; } location /b { } } }").unwrap();
        let l = &c.servers[0].locations;
        assert_eq!((l[0].level.chunked, l[1].level.chunked), (false, true));
        assert!(build_text("http { chunked_transfer_encoding x; }").is_err());
    }

    #[test]
    fn working_directory_and_alert_logs() {
        let c = build_text("working_directory wd; error_log a.log; error_log b.log emerg; error_log c.log alert; http { }").unwrap();
        assert_eq!(c.working_directory, Some(PathBuf::from("wd")));
        assert_eq!((c.alert_logs.len(), c.notice_logs.len()), (2, 1));
        assert_eq!(build_text("ssl_object_cache_inheritable x;").unwrap_err(), "invalid value \"x\" in \"ssl_object_cache_inheritable\" directive, it must be \"on\" or \"off\" in t.conf:1");
        assert_eq!(build_text("http { }").unwrap().working_directory, None);
        assert!(build_text("working_directory;").is_err());
        assert!(build_text("http { working_directory wd; }").is_err());
    }

    #[test]
    fn inherits_and_overrides_error_log() {
        let c = build_text("http { server { location /a { error_log a2.log; error_log b2.log info; } location /b { } } } error_log m.log; error_log n.log warn;").unwrap();
        let logs = |l: usize| c.servers[0].locations[l].level.error_log.iter().map(|e| e.1).collect::<Vec<_>>();
        assert_eq!((logs(0), logs(1)), (vec![4, 1], vec![4, 3]));
        assert!(build_text("http { } error_log;").is_err());
    }

    // The error texts are those of nginx 1.30.6.
    #[test]
    fn error_log_levels() {
        for text in ["error_log a.log bogus;", "http { error_log a.log bogus; }", "http { server { location / { error_log stderr bogus; } } }", "error_log a.log warn debug_http;"] {
            let word = if text.contains("bogus") { "bogus" } else { "debug_http" };
            assert_eq!(build_text(text).unwrap_err(), format!("invalid log level \"{word}\" in t.conf:1"), "{text}");
        }
        assert_eq!(build_text("error_log a.log warn error;").unwrap_err(), "duplicate log level \"error\" in t.conf:1");
        assert_eq!(build_text("http { error_log a.log debug_http warn; }").unwrap_err(), "duplicate log level \"warn\" in t.conf:1");
        let c = build_text("error_log a.log debug_http debug_core; http { server { error_log b.log debug_http; } }").unwrap();
        assert_eq!((c.notice_logs.len(), c.warn_logs.len(), c.servers[0].level.error_log[0].1), (1, 1, 0));
    }

    #[test]
    fn error_log_targets() {
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        let c = build_text("error_log stderr warn; http { error_log stderr; }").unwrap();
        assert!(!dir.join("stderr").exists() && c.logs.is_empty());
        assert_eq!((c.warn_logs.len(), c.servers.len()), (1, 0));
        assert_eq!(build_text("error_log memory:1m;").unwrap_err(), "nginx was built without debug support in t.conf:1");
        assert_eq!(build_text("http { server { error_log memory:1m; } }").unwrap_err(), "nginx was built without debug support in t.conf:1");
        let c = build_text("error_log syslog:server=127.0.0.1:5140,facility=user,severity=alert,tag=t_1 warn; http { server { access_log syslog:severity=alert,server=localhost,nohostname; } }").unwrap();
        let syslog = c.warn_logs[0].syslog.as_ref().unwrap();
        assert_eq!((syslog.facility, syslog.severity, syslog.tag.as_str(), syslog.hostname.is_some()), (1, None, "t_1", true));
        let Target::File(log) = &c.servers[0].level.access_log[0].target else { panic!() };
        assert_eq!(log.syslog, Some(crate::log::Syslog { facility: 23, severity: Some(1), tag: "nginx".into(), hostname: None }));
        for (params, e) in [("", "no syslog server specified"), ("server=a,b", "unknown syslog parameter \"b\""), ("server=a,facility=x", "unknown syslog facility \"x\""), ("server=a,severity=x", "unknown syslog severity \"x\""), ("server=a,tag=a-b", "syslog \"tag\" only allows alphanumeric characters and underscore"), (&format!("server=a,tag={}", "a".repeat(33)), "syslog \"tag\" length exceeds 32"), ("server=host.invalid", "host not found in \"host.invalid\"")] {
            assert_eq!(build_text(&format!("error_log syslog:{params};")).unwrap_err(), format!("{e} in t.conf:1"));
        }
        let (built, notes) = analyzed("error_log syslog:server=host.invalid;");
        assert!(built.is_ok() && notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn memcached_options_are_inherited() {
        let c = build_text("http { memcached_bind 127.0.0.2; memcached_buffer_size 1k; memcached_connect_timeout 1s; memcached_send_timeout 2s; memcached_read_timeout 3s; memcached_next_upstream_tries 2; memcached_next_upstream_timeout 500ms; memcached_socket_keepalive on; server { location / { memcached_bind off; } location /v { memcached_bind $arg_a transparent; } } }").unwrap();
        let (off, var) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!((c.servers[0].level.memcached_bind.is_some(), off.memcached_bind.is_some(), var.memcached_bind.as_ref().map(|b| b.1)), (true, false, Some(true)));
        assert_eq!((off.memcached_buffer_size, off.memcached_timeouts.map(|t| t.as_millis()), off.memcached_next_upstream_tries, off.memcached_next_upstream_timeout.as_millis(), off.memcached_socket_keepalive), (1024, [1000, 2000, 3000], 2, 500, true));
        let d = build_text("http { server { } }").unwrap();
        let l = &d.servers[0].level;
        assert_eq!((l.memcached_buffer_size, l.memcached_timeouts, l.memcached_next_upstream_tries, l.memcached_socket_keepalive), (4096, [Duration::from_secs(60); 3], 0, false));
        assert_eq!(build_text("http { memcached_buffer_size x; }").unwrap_err(), "\"memcached_buffer_size\" directive invalid value in t.conf:1");
        assert_eq!(build_text("http { memcached_next_upstream_tries x; }").unwrap_err(), "invalid number in t.conf:1");
    }

    #[test]
    fn main_context_directives_are_taken() {
        let c = build_text("worker_priority -5; worker_rlimit_core 1m; master_process off; lock_file logs/nginx.lock; debug_points abort; pcre_jit on; http { }").unwrap();
        assert!(build_text("debug_points STOP; http { }").is_ok());
        assert_eq!((c.priority, c.rlimit_core, c.master_process), (-5, Some(1 << 20), false));
        let c = build_text("worker_priority +10; http { }").unwrap();
        assert_eq!((c.priority, c.rlimit_core, c.master_process), (10, None, true));
        for (conf, err) in [
            ("worker_priority x;", "\"worker_priority\" directive invalid number in t.conf:1"),
            ("worker_priority 1; worker_priority 2;", "\"worker_priority\" directive is duplicate in t.conf:1"),
            ("worker_rlimit_core x;", "\"worker_rlimit_core\" directive invalid value in t.conf:1"),
            ("master_process no;", "invalid value \"no\" in \"master_process\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("debug_points x;", "invalid value \"x\" in t.conf:1"),
            ("debug_points stop; debug_points abort;", "\"debug_points\" directive is duplicate in t.conf:1"),
            ("pcre_jit x;", "invalid value \"x\" in \"pcre_jit\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("http { pcre_jit on; }", "\"pcre_jit\" directive is not allowed here in t.conf:1"),
        ] {
            assert_eq!(build_text(conf).unwrap_err(), err, "{conf}");
        }
    }

    #[test]
    fn worker_rlimit_nofile() {
        assert_eq!(build_text("worker_rlimit_nofile 32; http { }").unwrap().rlimit_nofile, Some(32));
        assert_eq!(build_text("http { }").unwrap().rlimit_nofile, None);
        assert_eq!(build_text("worker_rlimit_nofile x;").unwrap_err(), "invalid number in t.conf:1");
    }

    #[test]
    fn dropped_array_entries() {
        let dropped = |text: &str| crate::config::analysis(|| build_text(text).unwrap().conflicts).0;
        let warning = |kind: &str, name: &str, outer: &str, inner: &str| (format!("t.conf:{inner}"), format!("\"{kind} {name}\" of t.conf:{outer} is dropped by the \"{kind}\""));
        assert_eq!(dropped("http {\nadd_header X-A a;\nserver {\nadd_header X-B b;\n} }"), [warning("add_header", "X-A", "2", "4")]);
        assert_eq!(dropped("http {\nadd_header X-A a;\nadd_header X-C c always;\nserver {\nlocation / {\nadd_header X-B b always;\n} } }"),
            [warning("add_header", "X-A", "2", "6"), warning("add_header", "X-C", "3", "6")]);
        assert_eq!(dropped("http { server {\nlocation / {\nadd_header X-A a;\nif ($arg_a) {\nadd_header X-B b;\n} } } }"), [warning("add_header", "X-A", "3", "5")]);
        assert_eq!(dropped("http {\nproxy_set_header X-A a;\nserver { location / {\nproxy_set_header X-B b;\n} } }"), [warning("proxy_set_header", "X-A", "2", "4")]);
        assert_eq!(dropped("http {\nadd_header X-A a;\nserver { location / { location /b {\nadd_header X-B b;\n} } } }"), [warning("add_header", "X-A", "2", "4")]);
        // the inner level repeats every outer one, has none of its own, or there is no outer one
        assert!(dropped("http { add_header X-A a; server { add_header x-a b; add_header X-B b; } }").is_empty());
        assert!(dropped("http { add_header X-A a; server { location / { return 200; } } }").is_empty());
        assert!(dropped("http { server { location / { add_header X-A a; if ($arg_a) { return 200; } } } }").is_empty());
        assert!(dropped("http { proxy_set_header X-A a; server { add_header X-B b; } }").is_empty());
        assert!(dropped("http { server { location / { proxy_set_header X-A a; } location /b { proxy_set_header X-B b; } } }").is_empty());
        // add_header_inherit merge keeps them, off drops them on purpose, and both are inherited
        assert!(dropped("http { add_header X-A a; server { add_header_inherit merge; add_header X-B b; location / { add_header X-C c; } } }").is_empty());
        assert!(dropped("http { add_header X-A a; server { add_header_inherit off; add_header X-B b; } }").is_empty());
        assert_eq!(dropped("http { add_header_inherit merge;\nadd_header X-A a; server { location / {\nadd_header_inherit on; add_header X-B b; } } }"), [warning("add_header", "X-A", "2", "3")]);
        assert!(dropped("http { add_header X-A a; server { add_trailer_inherit merge; add_header X-B b; } }").len() == 1);
    }

    #[test]
    fn proxy_pass_slash_mismatches() {
        let found = |text: &str| crate::config::analysis(|| build_text(&format!("http {{ server {{\n{text}\n}} }}")).unwrap().conflicts).0;
        let warning = |pass: &str, loc: &str, request: &str, sent: &str| (String::from("t.conf:3"), format!("\"proxy_pass {pass}\" in location \"{loc}\" of t.conf:2 sends a request for \"{request}\" upstream as \"{sent}\", as the location and the URI part disagree about the trailing slash"));
        assert_eq!(found("location /api/ {\nproxy_pass http://127.0.0.1:8081/v1;\n}"), [warning("http://127.0.0.1:8081/v1", "/api/", "/api/x", "/v1x")]);
        assert_eq!(found("location /api {\nproxy_pass http://127.0.0.1:8081/;\n}"), [warning("http://127.0.0.1:8081/", "/api", "/api/x", "//x")]);
        assert_eq!(found("location ^~ /api {\nproxy_pass http://127.0.0.1:8081/v1/;\n}"), [warning("http://127.0.0.1:8081/v1/", "/api", "/api/x", "/v1//x")]);
        assert_eq!(found("location / {\nproxy_pass http://unix:/tmp/s.sock:/v1;\n}"), [warning("http://unix:/tmp/s.sock:/v1", "/", "/x", "/v1x")]);
        assert_eq!(found("location / { location /api/ {\nproxy_pass https://b/v1;\n} }").len(), 1);
        // no URI part, slashes that agree, exact and regex locations, variables and rewrites
        for text in ["location /api/ { proxy_pass http://b; }", "location /api/ { proxy_pass http://b/; }", "location /api { proxy_pass http://b/v1; }",
            "location = /api { proxy_pass http://b/v1/; }", "location ~ ^/api { proxy_pass http://b; }", "location /api { proxy_pass http://unix:/tmp/s.sock; }",
            "location /api/ { proxy_pass http://b/v1$request_uri; }", "location /api/ { rewrite ^ /x break; proxy_pass http://b/v1; }"] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn fastcgi_traps_found() {
        let warned = |text: &str| crate::config::analysis(|| build_text(&format!("http {{ server {{\n{text}\n}} }}")).unwrap().conflicts).0;
        let script = "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;";
        // No SCRIPT_FILENAME: none at all, only others, or the location's own params replacing the server's.
        let w = warned("location /x { fastcgi_pass 127.0.0.1:9000; }");
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].0, "t.conf:2");
        assert!(w[0].1.starts_with("no \"fastcgi_param SCRIPT_FILENAME\" applies"), "{}", w[0].1);
        assert_eq!(warned("location /x { fastcgi_param QUERY_STRING $query_string; fastcgi_pass 127.0.0.1:9000; }").len(), 1);
        let w = warned(&format!("{script}\nlocation /x {{ fastcgi_param A b; fastcgi_pass 127.0.0.1:9000; }}"));
        assert_eq!(w.iter().map(|w| w.1.split_once(':').map_or("", |s| s.0)).collect::<Vec<_>>(), ["\"fastcgi_param SCRIPT_FILENAME\" of t.conf", "no \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\""]);
        // Inherited from the server, or set in the location.
        assert!(warned(&format!("{script}\nlocation /x {{ fastcgi_pass 127.0.0.1:9000; }}")).is_empty());
        assert!(warned(&format!("location /x {{ {script} fastcgi_pass 127.0.0.1:9000; }}")).is_empty());
        assert!(warned("location /x { }").is_empty());
        // A .php regex location without a check that the script exists.
        for loc in ["location ~ \\.php$", "location ~ \\.php", "location ~* \\.PHP$", "location ~ [^/]\\.php(/|$)"] {
            let w = warned(&format!("{loc} {{ {script} fastcgi_split_path_info ^(.+\\.php)(/.+)$; fastcgi_pass 127.0.0.1:9000; }}"));
            assert_eq!(w.len(), 1, "{loc}");
            assert!(w[0].1.contains("without checking that the script exists"), "{}", w[0].1);
        }
        for check in ["try_files $uri =404;", "try_files $fastcgi_script_name =404;", "if (!-f $request_filename) { return 404; }"] {
            assert!(warned(&format!("location ~ \\.php$ {{ {check} {script} fastcgi_pass 127.0.0.1:9000; }}")).is_empty(), "{check}");
        }
        assert!(warned(&format!("location = /index.php {{ {script} fastcgi_pass 127.0.0.1:9000; }}")).is_empty());
    }

    #[test]
    fn fastcgi_unread_include_is_unknown() {
        let (c, notes) = analyzed("http { server { location /x { include /nonexistent/fastcgi_params; fastcgi_pass 127.0.0.1:9000; } } }");
        assert!(c.unwrap().conflicts.is_empty());
        assert!(notes.iter().any(|n| n.contains("is not known: an include was not read")), "{notes:?}");
    }

    #[test]
    fn location_order_traps() {
        let warned = |text: &str| crate::config::analysis(|| build_text(&format!("http {{ server {{\n{text}\n}} }}")).unwrap().conflicts).0;
        let at = |line: u32| format!("t.conf:{line}");
        assert_eq!(warned("location /static/ { }\nlocation ~ \\.(js|css)$ { }"),
            [(at(2), "location \"~ \\.(js|css)$\" of t.conf:3 answers \"/static/a.js\" instead of location \"/static/\": nginx tries the regexes before a prefix without \"^~\"".to_string())]);
        assert!(warned("location ~ ^/api/v2 { }\nlocation /api/ { }")[0].1.contains(" answers \"/api/v2\" "));
        assert_eq!(warned("location ~* \\.png$ { }\nlocation /images/ { }").len(), 1);
        assert_eq!(warned("location ~ \\.php$ { }\nlocation ~ \\.php$ { }"),
            [(at(3), "location \"~ \\.php$\" is never used: location \"~ \\.php$\" of t.conf:2 before it matches every URI it matches".to_string())]);
        assert_eq!(warned("location ~ . { }\nlocation ~ \\.js$ { }"),
            [(at(3), "location \"~ \\.js$\" is never used: location \"~ .\" of t.conf:2 before it matches every URI".to_string())]);
        assert_eq!(warned("location ~* \\.JPG$ { }\nlocation ~ \\.JPG$ { }").len(), 1);
        // ^~, an unrelated regex, a longer ^~ prefix, location /, nested locations, ~ before ~*
        assert!(warned("location ^~ /static/ { }\nlocation ~ \\.js$ { }").is_empty());
        assert!(warned("location /static/ { }\nlocation ~ ^/api/ { }").is_empty());
        assert!(warned("location /static/ { }\nlocation ^~ /static/a { }\nlocation ~ ^/static/a { }").is_empty());
        assert!(warned("location / { }\nlocation ~ \\.php$ { }").is_empty());
        assert!(warned("location /a/ { location ~ \\.js$ { } }\nlocation ~ \\.css$ { }").is_empty());
        assert!(warned("location ~ \\.JPG$ { }\nlocation ~* \\.JPG$ { }").is_empty());
        assert!(warned("location ~ \\.js$ { }\nlocation ~ \\.css$ { }").is_empty());
        assert_eq!(regex_sample("^/(?<x>a|b)[0-9]+\\.(js|css)$"), "/a0.js");
        // only "twinx check" says it
        assert!(build_text("http { server { location /s/ { } location ~ \\.js$ { } } }").unwrap().conflicts.is_empty());
    }

    #[test]
    fn try_files_skipped_by_if() {
        let warned = |text: &str| crate::config::analysis(|| build_text(text).unwrap().conflicts).0;
        let warning = |tf: &str, at: &str| (format!("t.conf:{at}"), format!("\"try_files\" of t.conf:{tf} is not run when the \"if\" matches"));
        assert_eq!(warned("http { server { location / {\ntry_files $uri /f;\nif ($arg_a) {\nset $x 1;\n} } } }"), [warning("2", "3")]);
        assert_eq!(warned("http { server { location / {\nif ($arg_a) { add_header X-A a; }\ntry_files $uri /f;\n}\nlocation /b { location /b/c {\ntry_files $uri /f;\nif ($arg_b) { rewrite ^ /x break; } } } } }"),
            [warning("3", "2"), warning("6", "7")]);
        assert_eq!(warned("http { server { location / {\ntry_files $uri /f;\nif ($arg_a) { rewrite ^/a /x; } } } }"), [warning("2", "3")]);
        // the if leaves, there is no try_files, or the try_files is in another level
        assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { return 404; } } } }").is_empty());
        assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { rewrite ^ /x last; } } } }").is_empty());
        assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { rewrite ^ /x redirect; } } } }").is_empty());
        assert!(warned("http { server { location / { try_files $uri /f; if ($arg_a) { rewrite ^ http://a/; } } } }").is_empty());
        assert!(warned("http { server { location / { if ($arg_a) { set $x 1; } } } }").is_empty());
        assert!(warned("http { server { try_files $uri /f; if ($arg_a) { set $x 1; } location / { if ($arg_a) { set $x 1; } } } }").is_empty());
    }

    #[test]
    fn conflicting_server_names() {
        let conflicts = |servers: &str| build_text(&format!("http {{\n{servers}\n}}")).unwrap().conflicts;
        let warning = |at: &str, name: &str, addr: &str| (format!("t.conf:{at}"), format!("conflicting server name \"{name}\" on {addr}, ignored"));
        assert_eq!(conflicts("server { listen *:8080; }\nserver { listen 0.0.0.0:8080; }"), [warning("3", "", "0.0.0.0:8080")]);
        assert_eq!(conflicts("server { listen 8080; }\nserver { listen 8080; }\nserver { listen 8081; listen 8080; }"), [warning("3", "", "0.0.0.0:8080"), warning("4", "", "0.0.0.0:8080")]);
        assert_eq!(conflicts("server { listen 8080; server_name A.example.com; }\nserver { listen 8080; server_name a.example.com b; }"), [warning("3", "a.example.com", "0.0.0.0:8080")]);
        assert_eq!(conflicts("server { listen [::]:8080; }\nserver { listen [::]:8080; }"), [warning("3", "", "[::]:8080")]);
        assert_eq!(conflicts("server { listen 8080; server_name example.com; }\nserver { listen 8080; server_name .example.com; }"), [warning("3", ".example.com", "0.0.0.0:8080")]);
        assert_eq!(conflicts("server { listen 8080; server_name *.example.com; }\nserver { listen 8080; server_name .example.com; }"), [warning("3", ".example.com", "0.0.0.0:8080")]);
        assert_eq!(conflicts("server { listen 8080; server_name www.*; }\nserver { listen 8080; server_name www.*; }"), [warning("3", "www.*", "0.0.0.0:8080")]);
        assert!(conflicts("server { listen 8080; server_name a; }\nserver { listen 8080; server_name b; }").is_empty());
        assert!(conflicts("server { listen 8080; server_name ~^a; }\nserver { listen 8080; server_name ~^a; }").is_empty());
        assert!(conflicts("server { listen 8080; server_name a a; }").is_empty());
        let tls = "ssl_certificate t.crt; ssl_certificate_key t.key;";
        let quic = |servers: &str| crate::config::analysis(|| build_text(&format!("http {{ {tls}\n{servers}\n}}")).unwrap().conflicts).0;
        assert!(quic("server { listen 443 ssl; server_name a; }\nserver { listen 443 quic; server_name a; }").is_empty());
        assert_eq!(quic("server { listen 443 quic; server_name a; }\nserver { listen 443 quic; server_name a; }"), [warning("3", "a", "0.0.0.0:443")]);
        assert_eq!(quic("server { listen 443 quic; }\nserver { listen 443 quic; }"), [warning("3", "", "0.0.0.0:443")]);
        assert_eq!(quic("server { listen 443 ssl; listen 443 quic; server_name a; }\nserver { listen 443 ssl; listen 443 quic; server_name a; }"), vec![warning("3", "a", "0.0.0.0:443"); 2]);
        assert!(conflicts("server { listen 127.0.0.1:8080; }\nserver { listen 0.0.0.0:8080; }\nserver { listen 8081; }").is_empty());
    }

    #[test]
    fn user() {
        // SAFETY: geteuid() always succeeds.
        if unsafe { libc::geteuid() } == 0 { return }
        let c = build_text("user nobody;\nuser nosuchuser nosuchgroup; http { }").unwrap();
        let warning = "the \"user\" directive makes sense only if the master process runs with super-user privileges, ignored in t.conf:";
        assert_eq!(c.warnings, [format!("{warning}1"), format!("{warning}2")]);
        assert!(c.user.is_none());
        assert!(build_text("http { }").unwrap().user.is_none());
    }

    #[test]
    fn user_when_analyzing() {
        // Checking does not know how the server will be started, so it does not warn.
        let c = crate::config::analysis(|| build_text("user nobody; http { }").unwrap()).0;
        assert!(c.warnings.is_empty());
        assert!(c.user.is_none());
    }

    #[test]
    fn default_user() {
        let u = super::default_user().unwrap();
        // SAFETY: as in account().
        let nobody = unsafe { &*libc::getpwnam(c"nobody".as_ptr()) };
        assert_eq!((u.name.as_c_str(), u.uid), (c"nobody", nobody.pw_uid));
        assert_eq!(account("nosuchuser", "nogroup", "").unwrap_err(), "getpwnam(\"nosuchuser\") failed");
        assert_eq!(account("nobody", "nosuchgroup", "").unwrap_err(), "getgrnam(\"nosuchgroup\") failed");
    }

    #[test]
    fn worker_processes() {
        assert_eq!(build_text("worker_processes 2; events { }").unwrap().workers, 2);
        assert!(build_text("worker_processes auto; events { }").unwrap().workers >= 1);
        assert_eq!(build_text("worker_processes x;").unwrap_err(), "invalid value \"x\" in \"worker_processes\" directive in t.conf:1");
    }

    #[test]
    fn ssl_buffer_size_below_what_rustls_makes_is_refused_in_a_server_that_does_tls() {
        let tls = |size: &str| build_text(&format!("events {{ }} http {{ ssl_buffer_size {size}; server {{ listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; }} }}"));
        assert_eq!(tls("26").unwrap_err(), "\"ssl_buffer_size\" below 27 bytes (26) is not implemented by twinx in t.conf:1");
        assert_eq!(tls("0").unwrap_err(), "\"ssl_buffer_size\" below 27 bytes (0) is not implemented by twinx in t.conf:1");
        assert_eq!(tls("27").unwrap().servers[0].level.ssl_buffer_size.as_ref().map(|b| b.0), Some(27));
        assert!(tls("1k").is_ok());
        assert!(build_text("events { } http { ssl_buffer_size 0; server { listen 127.0.0.1:8080; } }").is_ok());
    }

    #[test]
    fn worker_cpu_affinity() {
        let c = build_text("worker_processes 3; worker_cpu_affinity 0101 10 10; events { }").unwrap();
        assert_eq!((c.worker_cpus(0), c.worker_cpus(1), c.worker_cpus(2)), (Some(vec![0, 2]), Some(vec![1]), Some(vec![1])));
        assert!(c.warnings.is_empty());
        // Spaces do not count as CPUs; the last mask serves the workers past the masks.
        let c = build_text("worker_processes 4; worker_cpu_affinity \"1 0\" 0001; events { }").unwrap();
        assert_eq!((c.worker_cpus(0), c.worker_cpus(3)), (Some(vec![1]), Some(vec![0])));
        assert_eq!(c.warnings, ["the number of \"worker_processes\" is not equal to the number of \"worker_cpu_affinity\" masks, using last mask for remaining worker processes"]);
        // One mask for all workers is no mismatch.
        assert!(build_text("worker_processes 4; worker_cpu_affinity 11; events { }").unwrap().warnings.is_empty());
        // "auto" takes the n-th CPU of the mask, going round it.
        let c = build_text("worker_processes 4; worker_cpu_affinity auto 1010; events { }").unwrap();
        assert_eq!([0, 1, 2, 3].map(|n| c.worker_cpus(n)), [Some(vec![1]), Some(vec![3]), Some(vec![1]), Some(vec![3])]);
        assert!(c.warnings.is_empty());
        assert_eq!(build_text("worker_cpu_affinity auto 0000; events { }").unwrap().worker_cpus(0), None);
        assert_eq!(build_text("worker_cpu_affinity auto; events { }").unwrap().worker_cpus(0), Some(vec![0]));
        assert_eq!(build_text("events { }").unwrap().worker_cpus(0), None);
    }

    #[test]
    fn tuning() {
        let ok = "worker_cpu_affinity auto 0011; events { multi_accept on; accept_mutex off; use epoll; } http { gzip_comp_level 9; gzip_buffers 16 8k; reset_timedout_connection on; aio threads=default; aio_write off; ssl_buffer_size 0; ssl_early_data off; ssl_dhparam nosuch.pem; open_file_cache off; open_file_cache_valid 60s; open_file_cache_min_uses 3; open_file_cache_errors on; server { listen 80; location / { open_file_cache max=10 off; } } }";
        assert!(build_text(ok).is_ok());
        let config = build_text("events { } http { open_file_cache max=10 inactive=30s; open_file_cache_valid 2m; open_file_cache_min_uses 3; open_file_cache_errors on; server { listen 127.0.0.1:8080; location / { } location /off/ { open_file_cache off; } } }").unwrap();
        let server = &config.servers[0];
        let u = server.level.open_file_cache_use;
        assert_eq!((u.valid, u.min_uses, u.errors), (120, 3, true));
        assert!(server.level.open_file_cache.is_some());
        let of = |at: usize| server.locations[at].level.open_file_cache.clone();
        let shared = server.locations.iter().position(|l| l.level.open_file_cache.is_some()).expect("a location with the cache");
        assert!(Arc::ptr_eq(&of(shared).unwrap(), server.level.open_file_cache.as_ref().unwrap()), "a location shares the cache it inherits");
        assert!(server.locations.iter().any(|l| l.level.open_file_cache.is_none()));
        let ok = "worker_cpu_affinity auto 0011; events { multi_accept on; accept_mutex off; use epoll; } http { gzip_comp_level 9; gzip_buffers 16 8k; reset_timedout_connection on; aio threads=default; aio_write off; ssl_buffer_size 0; ssl_early_data off; ssl_dhparam nosuch.pem; uninitialized_variable_warn off; server { listen 80; location / { if ($uri) { uninitialized_variable_warn on; } } } }";
        assert!(build_text(ok).is_ok());
        // nginx warns of the obsolete ones, whatever the value, and does not count them as duplicates.
        let c = build_text("events { } http { http2_max_field_size x; server { http2_max_header_size 1k;\nhttp2_max_requests 1; http2_max_requests 2; } }").unwrap();
        assert_eq!(c.warnings, [
            "the \"http2_max_field_size\" directive is obsolete, use the \"large_client_header_buffers\" directive instead in t.conf:1",
            "the \"http2_max_header_size\" directive is obsolete, use the \"large_client_header_buffers\" directive instead in t.conf:1",
            "the \"http2_max_requests\" directive is obsolete, use the \"keepalive_requests\" directive instead in t.conf:2",
            "the \"http2_max_requests\" directive is obsolete, use the \"keepalive_requests\" directive instead in t.conf:2",
        ]);
        let c = build_text("events { } http { http2_idle_timeout x; http2_idle_timeout 1s; server { http2_recv_timeout 1s; http2_max_concurrent_pushes x; location / { http2_push /a; http2_push_preload yes; } } }").unwrap();
        assert_eq!(c.warnings, [
            "the \"http2_idle_timeout\" directive is obsolete, use the \"keepalive_timeout\" directive instead in t.conf:1",
            "the \"http2_idle_timeout\" directive is obsolete, use the \"keepalive_timeout\" directive instead in t.conf:1",
            "the \"http2_recv_timeout\" directive is obsolete, use the \"client_header_timeout\" directive instead in t.conf:1",
            "the \"http2_max_concurrent_pushes\" directive is obsolete, ignored in t.conf:1",
            "the \"http2_push\" directive is obsolete, ignored in t.conf:1",
            "the \"http2_push_preload\" directive is obsolete, ignored in t.conf:1",
        ]);
        assert!(build_text("events { } http { http2_recv_buffer_size 17; http2_pool_size 4k; server { http2_streams_index_size 64; } }").is_ok());
        for (conf, err) in [
            ("http2_recv_buffer_size 16;", "\"http2_recv_buffer_size\" directive value is too small in t.conf:1"),
            ("http2_recv_buffer_size x;", "\"http2_recv_buffer_size\" directive invalid value in t.conf:1"),
            ("server { http2_recv_buffer_size 64; }", "\"http2_recv_buffer_size\" directive is not allowed here in t.conf:1"),
            ("http2_pool_size 64;", "the pool size must be no less than 112 in t.conf:1"),
            ("http2_pool_size 1000;", "the pool size must be a multiple of 16 in t.conf:1"),
            ("http2_pool_size 1k; http2_pool_size 1k;", "\"http2_pool_size\" directive is duplicate in t.conf:1"),
            ("http2_streams_index_size 3;", "\"http2_streams_index_size\" directive must be a power of two in t.conf:1"),
            ("http2_streams_index_size 0;", "\"http2_streams_index_size\" directive must be a power of two in t.conf:1"),
            ("http2_streams_index_size x;", "\"http2_streams_index_size\" directive invalid number in t.conf:1"),
            ("http2_streams_index_size +4;", "\"http2_streams_index_size\" directive invalid number in t.conf:1"),
            ("http2_streams_index_size 9223372036854775808;", "\"http2_streams_index_size\" directive invalid number in t.conf:1"),
            ("output_buffers +2 32k;", "\"output_buffers\" directive invalid value in t.conf:1"),
            ("output_buffers 2 0;", "\"output_buffers\" directive invalid value in t.conf:1"),
            ("large_client_header_buffers +4 8k;", "\"large_client_header_buffers\" directive invalid value in t.conf:1"),
            ("client_body_in_single_buffer yes;", "invalid value \"yes\" in \"client_body_in_single_buffer\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("client_body_in_single_buffer on; client_body_in_single_buffer on;", "\"client_body_in_single_buffer\" directive is duplicate in t.conf:1"),
            ("server { location / { http2_idle_timeout 1s; } }", "\"http2_idle_timeout\" directive is not allowed here in t.conf:1"),
        ] {
            assert_eq!(build_text(&format!("events {{ }} http {{ {conf} }}")).unwrap_err(), err, "{conf}");
        }
        for (conf, err) in [
            ("events { use kqueue; }", "invalid event type \"kqueue\" in t.conf:1"),
            ("events { use epoll; use epoll; }", "\"use\" directive is duplicate in t.conf:1"),
            ("events { use poll; }", "invalid event type \"poll\" in t.conf:1"),
            ("events { multi_accept yes; }", "invalid value \"yes\" in \"multi_accept\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("worker_cpu_affinity 0102; events { }", "invalid character \"2\" in \"worker_cpu_affinity\" in t.conf:1"),
            ("worker_cpu_affinity auto 01 10; events { }", "invalid number of arguments in \"worker_cpu_affinity\" directive in t.conf:1"),
            ("events { } http { gzip_comp_level 10; }", "value must be between 1 and 9 in t.conf:1"),
            ("events { } http { gzip_comp_level x; }", "\"gzip_comp_level\" directive invalid number in t.conf:1"),
            ("events { } http { gzip_buffers 0 8k; }", "\"gzip_buffers\" directive invalid value in t.conf:1"),
            ("events { } http { gzip_buffers 16 x; }", "\"gzip_buffers\" directive invalid value in t.conf:1"),
            ("events { } http { aio sendfile; }", "\"aio\" directive invalid value in t.conf:1"),
            ("events { } http { aio threads=nosuch; }", "unknown thread pool \"nosuch\" in t.conf:1"),
            ("events { } http { aio_write yes; }", "invalid value \"yes\" in \"aio_write\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("events { } http { ssl_buffer_size 1g; }", "\"ssl_buffer_size\" directive invalid value in t.conf:1"),
            ("events { } http { ssl_buffer_size -1; }", "\"ssl_buffer_size\" directive invalid value in t.conf:1"),
            ("events { } http { ssl_early_data yes; }", "invalid value \"yes\" in \"ssl_early_data\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("events { } http { open_file_cache max=0; }", "invalid \"open_file_cache\" parameter \"max=0\" in t.conf:1"),
            ("events { } http { open_file_cache max=+5; }", "invalid \"open_file_cache\" parameter \"max=+5\" in t.conf:1"),
            ("events { } http { open_file_cache inactive=10s; }", "\"open_file_cache\" must have the \"max\" parameter in t.conf:1"),
            ("events { } http { open_file_cache max=10 foo=1; }", "invalid \"open_file_cache\" parameter \"foo=1\" in t.conf:1"),
            ("events { } http { open_file_cache off inactive=x; }", "invalid \"open_file_cache\" parameter \"inactive=x\" in t.conf:1"),
            ("events { } http { open_file_cache off; open_file_cache off; }", "\"open_file_cache\" directive is duplicate in t.conf:1"),
            ("events { } http { open_file_cache_valid x; }", "\"open_file_cache_valid\" directive invalid value in t.conf:1"),
            ("events { } http { open_file_cache_min_uses x; }", "\"open_file_cache_min_uses\" directive invalid number in t.conf:1"),
            ("events { } http { open_file_cache_errors maybe; }", "invalid value \"maybe\" in \"open_file_cache_errors\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("events { } http { uninitialized_variable_warn yes; }", "invalid value \"yes\" in \"uninitialized_variable_warn\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("events { } http { http2_max_requests 1 2; }", "invalid number of arguments in \"http2_max_requests\" directive in t.conf:1"),
            ("events { } http { server { location / { http2_max_field_size 8k; } } }", "\"http2_max_field_size\" directive is not allowed here in t.conf:1"),
        ] {
            assert_eq!(build_text(conf).err().as_deref(), Some(err), "{conf}");
        }
    }

    #[test]
    fn worker_connections() {
        assert_eq!(build_text("events { worker_connections 3; } http { server { listen 127.0.0.1:1; } server { listen 127.0.0.1:2; } }").unwrap().connections, 3);
        assert_eq!(build_text("events { worker_connections 2; } http { server { listen 127.0.0.1:1; } server { listen 127.0.0.1:2; } }").unwrap_err(), "2 worker_connections are not enough for 2 listening sockets");
        assert_eq!(build_text("events { worker_connections 0; }").unwrap_err(), "0 worker_connections are not enough for 0 listening sockets");
        assert_eq!(build_text("events { worker_connections -1; }").unwrap_err(), "invalid number \"-1\" in t.conf:1");
        assert_eq!(build_text("events { worker_connections 1; worker_connections 1; }").unwrap_err(), "\"worker_connections\" directive is duplicate in t.conf:1");
        assert_eq!(build_text("http { }").unwrap().connections, 512);
    }

    #[test]
    fn shared_session_caches() {
        let c = build_text("http { server { ssl_session_cache builtin shared:SSL:1m; } server { ssl_session_cache builtin; } server { ssl_session_cache none; } }").unwrap();
        assert_eq!(c.servers.iter().map(|s| s.level.ssl_sessions.zone.is_some()).collect::<Vec<_>>(), [true, false, false]);
    }

    #[test]
    fn worker_shutdown_timeout() {
        assert_eq!(build_text("worker_shutdown_timeout 10ms; http { }").unwrap().shutdown_timeout, Some(Duration::from_millis(10)));
        assert_eq!(build_text("worker_shutdown_timeout x;").unwrap_err(), "invalid value in t.conf:1");
    }

    #[test]
    fn body_files_and_no_limit() {
        let c = build_text("http { server { client_max_body_size 0; client_body_in_file_only clean; client_body_temp_path /t 1 2; } }").unwrap();
        let l = &c.servers[0].level;
        assert_eq!((l.max_body, l.body_in_file_only, l.body_clean, l.body_temp_levels.as_slice()), (u64::MAX, true, true, &[1, 2][..]));
        assert_eq!(build_text("http { client_body_in_file_only yes; }").unwrap_err(), "invalid value \"yes\" in t.conf:1");
        assert_eq!(build_text("http { client_body_temp_path /t 0; }").unwrap_err(), "invalid value in t.conf:1");
        assert_eq!(build_text("http { client_body_temp_path /t 5 6; }").unwrap_err(), "invalid value in t.conf:1");
    }

    #[test]
    fn headers_inherited() {
        let c = build_text(
            "http { add_header A a; add_trailer T t; server { \
             location /m { add_header_inherit merge; add_header B b; add_trailer U u; } \
             location /o { add_header_inherit off; add_trailer_inherit merge; } location /n { add_header B b; } } }",
        )
        .unwrap();
        let names = |l: &Level| (l.add_header.iter().map(|h| h.0.as_str()).collect::<Vec<_>>().join(""), l.add_trailer.iter().map(|h| h.0.as_str()).collect::<Vec<_>>().join(""));
        let [m, o, n] = [0, 1, 2].map(|i| names(&c.servers[0].locations[i].level));
        assert_eq!((m.0.as_str(), m.1.as_str(), o.0.as_str(), o.1.as_str(), n.0.as_str(), n.1.as_str()), ("AB", "U", "", "T", "B", "T"));
        assert_eq!(c.servers[0].locations[0].level.add_inherit, [Inherit::Merge, Inherit::On]);
        assert_eq!(build_text("http { add_header_inherit yes; }").unwrap_err(), "invalid value \"yes\" in \"add_header_inherit\" directive, it must be \"on\", \"off\" or \"merge\" in t.conf:1");
    }

    #[test]
    fn proxy_upstream_and_body_settings() {
        let c = build_text(
            "http { upstream u { server 127.0.0.1:8082 backup; server 127.0.0.1:8081 weight=2; } \
             client_max_body_size 1k; server { listen 127.0.0.1:8080; add_header X a; add_trailer T b; \
             location /a { add_trailer U c always; proxy_pass http://u/x; client_body_buffer_size 2k; client_body_in_file_only on; } \
             location /b { proxy_pass http://127.0.0.1:8083; error_page 404 =301 http://e/; } } }",
        )
        .unwrap();
        let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        let p = a.proxy.as_ref().unwrap();
        assert_eq!((p.host.as_str(), p.uri.as_deref()), ("u", Some("/x")));
        let addrs: Vec<String> = p.upstream.peers.iter().map(|p| format!("{} {} {}", p.addr, p.weight, p.backup)).collect();
        assert_eq!(addrs, vec!["127.0.0.1:8082 1 true", "127.0.0.1:8081 2 false"]);
        assert_eq!((a.max_body, a.body_buffer, a.body_in_file_only, a.body_clean), (1024, 2048, true, false));
        assert_eq!(a.add_header[0].0, "X");
        assert_eq!((a.add_trailer[0].0.as_str(), a.add_trailer[0].2, b.add_trailer[0].0.as_str()), ("U", true, "T"));
        assert_eq!(b.proxy.as_ref().unwrap().host, "127.0.0.1:8083");
        assert_eq!((b.error_page[0].codes.clone(), b.error_page[0].status), (vec![404], Some(301)));
        assert_eq!(b.body_buffer, 16384);
        let e = build_text("http { server { expires modified 1h; location / { expires $arg_e; } } }").unwrap();
        assert!(e.servers[0].level.expires.is_some() && e.servers[0].locations[0].level.expires.is_some());
        let e = build_text("http { expires bad; }").unwrap_err();
        assert_eq!(e, "invalid value \"bad\" in t.conf:1");
    }

    #[test]
    fn max_headers() {
        let c = build_text("http { max_headers 5; server { } server { max_headers 7; } }").unwrap();
        assert_eq!((c.servers[0].level.max_headers, c.servers[1].level.max_headers), (5, 7));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.max_headers, 1000);
        assert_eq!(build_text("http { max_headers x; }").unwrap_err(), "invalid number in t.conf:1");
    }

    #[test]
    fn proxy_busy_buffers_size() {
        assert_eq!(build_text("http { proxy_busy_buffers_size 20k; server { } }").unwrap().servers[0].level.proxy_busy_buffers_size, Some(20480));
        assert!(build_text("http { proxy_busy_buffers_size x; server { } }").is_err());
    }

    #[test]
    fn early_hints() {
        let c = build_text("http { early_hints $uri 1; server { location / { } location /off { early_hints 0; } } }").unwrap();
        let [on, off] = [0, 1].map(|i| c.servers[0].locations[i].level.early_hints.len());
        assert_eq!((on, off), (2, 1));
        assert!(build_text("http { server { early_hints; } }").is_err());
    }

    #[test]
    fn proxy_hide_header_inherits_as_a_whole() {
        let c = build_text("http { proxy_hide_header X-A; server { location /a { proxy_hide_header X-B; proxy_hide_header x-c; } location /b { } } }").unwrap();
        let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!((a.proxy_hide_header.clone(), b.proxy_hide_header.clone()), (vec!["x-b".to_string(), "x-c".into()], vec!["x-a".to_string()]));
    }

    #[test]
    fn proxy_pass_header_inherits_as_a_whole() {
        let c = build_text("http { proxy_pass_header Date; server { location /a { proxy_pass_header X-Pad; proxy_pass_header server; } location /b { proxy_hide_header X-B; } } }").unwrap();
        let (a, b) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!((a.proxy_pass_header.clone(), b.proxy_pass_header.clone()), (vec!["x-pad".to_string(), "server".into()], vec!["date".to_string()]));
    }

    #[test]
    fn locations_and_peers() {
        assert!(matches!(location(&["=".into(), "/".into()]).unwrap().0, Match::Exact));
        assert!(matches!(location(&["^~".into(), "/i/".into()]).unwrap().0, Match::NoRegex));
        assert!(matches!(location(&["/".into()]).unwrap().0, Match::Prefix));
        let Match::Regex(re) = location(&["~*".into(), "\\.GIF$".into()]).unwrap().0 else { panic!() };
        assert!(re.is_match(b"/a.gif") && re.is_match(b"/a.gif\n") && !re.is_match(b"/a.gif\n\n"));
        let re = bytes_regex("^/[$]a.b$", false).unwrap();
        assert!(re.is_match(b"/$a\xffb") && !re.is_match("/$a\u{e9}b".as_bytes()));
        assert!(bytes_regex("^/[]$]$", false).unwrap().is_match(b"/$\n") && bytes_regex("^/[^]]\\$", false).unwrap().is_match(b"/a$"));
        assert_eq!(location(&["!".into(), "/".into()]).unwrap_err(), "invalid location modifier \"!\"");
        assert!(location(&["~".into(), "(".into()]).is_err());
        let p = peer(&["127.0.0.1:1".into(), "max_fails=3".into(), "fail_timeout=5s".into()]).unwrap();
        assert_eq!((p.max_fails, p.fail_timeout, p.weight, p.backup), (3, 5, 1, false));
        assert!(peer(&["127.0.0.1:1".into(), "down".into()]).unwrap().down);
        let drained = |args: &[&str]| peer(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).map(|p| (p.down, p.drain));
        assert_eq!((drained(&["127.0.0.1:1", "drain"]), drained(&["127.0.0.1:1", "drain", "down"]), drained(&["127.0.0.1:1", "down", "drain"])), (Ok((true, true)), Ok((true, false)), Ok((true, true))));
        assert_eq!(drained(&["127.0.0.1:1", "drain=1"]), Err("invalid parameter \"drain=1\"".into()));
        assert_eq!(peer(&["127.0.0.1:1".into(), "up".into()]).unwrap_err(), "invalid parameter \"up\"");
        assert_eq!(peer(&["127.0.0.1:1".into(), "max_conns=2".into()]).unwrap().max_conns, 2);
        assert_eq!(peer(&["unix:/a.sock".into()]).unwrap().addr.to_string(), "unix:/a.sock");
        let c = build_text("http { server { location /a { proxy_pass http://unix:/a.sock; } location /b { proxy_pass http://unix:/b.sock:/u/; } } }").unwrap();
        let p = |i: usize| c.servers[0].locations[i].level.proxy.clone().unwrap();
        assert_eq!((p(0).host.as_str(), p(0).uri.clone(), p(0).upstream.peers[0].addr.to_string()), ("localhost", None, "unix:/a.sock".into()));
        assert_eq!((p(1).uri.as_deref(), p(1).upstream.peers[0].addr.to_string()), (Some("/u/"), "unix:/b.sock".into()));
        assert!(build_text("http { server { location / { proxy_pass $arg_u; } } }").unwrap().servers[0].locations[0].level.proxy.as_ref().unwrap().url.is_some());
    }

    #[test]
    fn upstream_keepalive_settings() {
        let keepalive = |block: &str| {
            let c = build_text(&format!("http {{ upstream u {{ server 127.0.0.1:8081; {block} }} server {{ location / {{ proxy_pass http://u; }} }} }}"))?;
            let up = c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.clone();
            assert_eq!(up.peers.len(), 1);
            Ok::<_, String>(up.keepalive.clone())
        };
        let (requests, time, timeout) = (1000, Duration::from_secs(3600), Duration::from_secs(60));
        assert_eq!(keepalive(""), Ok(Some(Keepalive { max: 32, local: true, requests, time, timeout })));
        assert_eq!(keepalive("keepalive 0;"), Ok(None));
        assert_eq!(keepalive("keepalive 5;"), Ok(Some(Keepalive { max: 5, local: false, requests, time, timeout })));
        assert_eq!(keepalive("keepalive 5 local;"), Ok(Some(Keepalive { max: 5, local: true, requests, time, timeout })));
        let set = Keepalive { requests: 2, time: Duration::from_secs(60), timeout: Duration::from_millis(500), ..Keepalive::default() };
        assert_eq!(keepalive("keepalive_requests 2; keepalive_time 1m; keepalive_timeout 500ms;"), Ok(Some(set)));
        for (block, error) in [
            ("keepalive x;", "invalid value \"x\" in \"keepalive\" directive"),
            ("keepalive -1;", "invalid value \"-1\" in \"keepalive\" directive"),
            ("keepalive 5 x;", "invalid parameter \"x\""),
            ("keepalive 5; keepalive 5;", "\"keepalive\" directive is duplicate"),
            ("keepalive_requests 2; keepalive_requests 2;", "\"keepalive_requests\" directive is duplicate"),
            ("keepalive_time 1s; keepalive_time 1s;", "\"keepalive_time\" directive is duplicate"),
            ("keepalive_timeout 1s; keepalive_timeout 1s;", "\"keepalive_timeout\" directive is duplicate"),
            ("keepalive_requests x;", "\"keepalive_requests\" directive invalid number"),
            ("keepalive_time x;", "\"keepalive_time\" directive invalid value"),
            ("keepalive_timeout x;", "\"keepalive_timeout\" directive invalid value"),
        ] {
            assert_eq!(keepalive(block), Err(format!("{error} in t.conf:1")));
        }
        let c = build_text("http { server { location / { proxy_pass http://127.0.0.1:8081; } } }").unwrap();
        assert_eq!(c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.keepalive, None);
    }

    #[test]
    fn balancing_methods() {
        let up = |block: &str| {
            let c = build_text(&format!("http {{ upstream u {{ server 127.0.0.1:8081; {block} }} server {{ location / {{ proxy_pass http://u; }} }} }}")).unwrap();
            let up = c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream.clone();
            (up.balance.clone(), up.keepalive.is_some())
        };
        assert_eq!(up("keepalive 0;"), (Balance::RoundRobin, false));
        assert_eq!(up("ip_hash; keepalive 2;"), (Balance::IpHash, true));
        assert_eq!(up("least_conn; keepalive 2;"), (Balance::LeastConn, true));
        assert_eq!(up("keepalive 2; ip_hash;"), (Balance::IpHash, true));
        assert_eq!(up("ip_hash; least_conn; keepalive 0;"), (Balance::LeastConn, false));
        assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; ip_hash x; } }").unwrap_err(), "invalid number of arguments in \"ip_hash\" directive in t.conf:1");
        assert!(build_text("http { ip_hash; }").is_err());
        assert_eq!(up("hash $arg_a; ip_hash; hash $uri; keepalive 0;"), (Balance::Hash(Template::parse("$uri").unwrap()), false));
        let Balance::Consistent(key, points) = up("hash $arg_v consistent; server 127.0.0.1:8082 weight=2; keepalive 1;").0 else { panic!() };
        assert_eq!((key, points.len(), points.iter().filter(|p| p.1 == 1).count()), (Template::parse("$arg_v").unwrap(), 480, 320));
        assert!(build_text("http { upstream u { server 127.0.0.1:1 backup; server 127.0.0.1:2; hash $uri; } }").is_ok());
        assert_eq!(build_text("http { upstream u { hash $uri; server 127.0.0.1:1; server 127.0.0.1:2 backup; } }").unwrap_err(), "balancing method does not support parameter \"backup\" in t.conf:1");
        assert_eq!(build_text("http { upstream u { hash $uri x; server 127.0.0.1:1; } }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
        assert_eq!(up("random; keepalive 1;"), (Balance::Random(false), true));
        assert_eq!(up("random two least_conn;").0, Balance::Random(true));
        assert_eq!(up("random two; ip_hash;").0, Balance::IpHash);
        assert_eq!(build_text("http { upstream u { random three; server 127.0.0.1:1; } }").unwrap_err(), "invalid parameter \"three\" in t.conf:1");
        assert_eq!(build_text("http { upstream u { random two x; server 127.0.0.1:1; } }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
        assert_eq!(build_text("http { upstream u { random; server 127.0.0.1:1; server 127.0.0.1:2 backup; } }").unwrap_err(), "balancing method does not support parameter \"backup\" in t.conf:1");
        assert_eq!(up("zone z 1m;").0, Balance::RoundRobin);
        assert_eq!(build_text("http { upstream u { zone z 1k; server 127.0.0.1:1; } }").unwrap_err(), "zone \"z\" is too small in t.conf:1");
        assert_eq!(build_text("http { upstream u { zone z x; server 127.0.0.1:1; } }").unwrap_err(), "invalid zone size \"x\" in t.conf:1");
        assert_eq!(build_text("http { upstream u { zone z 1m; server 127.0.0.1:1; } upstream v { zone z 2m; server 127.0.0.1:1; } }").unwrap_err(), "the size 2097152 of shared memory zone \"z\" conflicts with already declared size 1048576 in t.conf:1");
    }

    #[test]
    fn servers_resolved_at_run_time() {
        let up = |text: &str| build_text(text).map(|c| c.upstreams.into_iter().next().unwrap());
        let u = up("http { resolver 127.0.0.1:5353; upstream u { zone z 1m; server 127.0.0.1:1; server example.net:8080 resolve max_fails=0 weight=2; server example.org service=http resolve; } }").unwrap();
        assert_eq!(u.peers.iter().map(|p| &*p.name).collect::<Vec<_>>(), ["127.0.0.1:1"]);
        let found: Vec<_> = u.resolving.iter().map(|r| (r.host.as_str(), r.port, r.service.as_deref(), &*r.peer.name, r.peer.weight, r.peer.max_fails)).collect();
        assert_eq!(found, [("example.net", 8080, None, "example.net:8080", 2, 0), ("example.org", 0, Some("_http._tcp.example.org"), "example.org", 1, 1)]);
        assert_eq!(u.resolver.as_ref().unwrap().1, Duration::from_secs(30));
        let own = up("http { resolver 127.0.0.1:5353; resolver_timeout 5s; upstream u { zone z 1m; server example.net:80 resolve; resolver 127.0.0.1:5354; resolver_timeout 2s; } }").unwrap();
        assert_eq!(own.resolver.as_ref().unwrap().1, Duration::from_secs(2));
        // As in nginx, upstreams inheriting one resolver directive share it and its cache; their own directive is apart.
        let c = build_text("http { resolver 127.0.0.1:5353; upstream u { zone z 1m; server a.net resolve service=http; } upstream u2 { zone z2 1m; server a.net:80 resolve; } upstream u3 { zone z3 1m; server a.net:80 resolve; resolver 127.0.0.1:5353; } }").unwrap();
        let resolver = |name: &str| c.upstreams.iter().find(|u| u.name == name).unwrap().resolver.as_ref().unwrap().0.clone();
        assert!(Arc::ptr_eq(&resolver("u"), &resolver("u2")) && !Arc::ptr_eq(&resolver("u"), &resolver("u3")));
        assert!(up("http { upstream u { server 127.0.0.1:1 resolve; } }").unwrap().resolving.is_empty());
        let err = |text: &str| up(text).unwrap_err();
        assert_eq!(err("http { resolver 127.0.0.1; upstream u { server example.net:80 resolve; } }"), "resolving names at run time requires upstream \"u\" in t.conf:1 to be in shared memory");
        assert_eq!(err("http { upstream u { zone z 1m; server example.net:80 resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
        assert_eq!(err("http { resolver off; upstream u { zone z 1m; server example.net:80 resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
        assert_eq!(err("http { upstream u { zone z 1m; server example.net resolve; } }"), "no port in upstream \"example.net\" in t.conf:1");
        assert_eq!(err("http { upstream u { zone z 1m; server example.net service=http; } }"), "service upstream \"example.net\" requires \"resolve\" parameter in t.conf:1");
        assert_eq!(err("http { upstream u { zone z 1m; server example.net:80 service=http resolve; } }"), "service upstream \"example.net:80\" may not have port in t.conf:1");
        assert_eq!(err("http { upstream u { zone z; server 127.0.0.1:1; } }"), "zero size shared memory zone \"z\"");
        assert!(build_text("http { upstream u { hash $nope; hash $uri; server 127.0.0.1:1; } }").unwrap_err().starts_with("unknown \"nope\" variable"));
        assert!(build_text("http { upstream u { hash $later; server 127.0.0.1:1; } server { set $later 1; } }").is_ok());
        let c = build_text("http { upstream u { server 127.0.0.1:1 route=a; server 127.0.0.1:2; sticky route $later $arg_r; } server { set $later 1; location / { proxy_pass http://u; } } }").unwrap();
        let up = &c.servers[0].locations[0].level.proxy.as_ref().unwrap().upstream;
        assert_eq!((up.peers[0].route.as_deref(), up.peers[1].route.as_deref(), up.sticky_route.len()), (Some("a"), None, 2));
        assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; sticky cookie s; sticky cookie t; } }").unwrap_err(), "\"sticky\" directive is duplicate in t.conf:1");
        assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; sticky cookie s foo; } }").unwrap_err(), "unknown parameter \"foo\" in t.conf:1");
        let c = build_text("http { upstream u { server 127.0.0.1:1; sticky cookie srv expires=max; } }").unwrap();
        assert_eq!(c.upstreams.iter().find(|u| u.name == "u").unwrap().sticky_cookie.as_ref().map(|s| s.name.as_str()), Some("srv"));
        let c = build_text("http { upstream u { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=z:1m timeout=2 header; } }").unwrap();
        let learn = c.upstreams.iter().find(|u| u.name == "u").unwrap().sticky_learn.clone().unwrap();
        assert_eq!((learn.zone.clone(), learn.timeout, learn.header, learn.memory.is_some()), (("z".to_string(), 1 << 20), 2000, true, true));
        assert_eq!(build_text("http { upstream u { server 127.0.0.1:1; sticky other x; } }").unwrap_err(), "unknown parameter \"other\" in t.conf:1");
        let twice = "http { upstream u { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=y:1m; } upstream v { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=y:1m; } }";
        assert_eq!(build_text(twice).unwrap_err(), "sticky zone \"y\" is already used in upstream \"u\" in t.conf:1");
    }

    #[test]
    fn proxy_socket_options() {
        let c = build_text("http { proxy_socket_keepalive on; proxy_ignore_client_abort on; proxy_ssl_protocols TLSv1.2; server { location /a { proxy_socket_keepalive off; proxy_ssl_protocols TLSv1 TLSv1.3; } location /b { } } }").unwrap();
        let l = &c.servers[0].locations;
        let of = |l: &Location| (l.level.proxy_socket_keepalive, l.level.proxy_ignore_client_abort, l.level.proxy_ssl.protocols);
        assert_eq!((of(&l[0]), of(&l[1])), ((false, true, [false, true]), (true, true, [true, false])));
        assert_eq!(build_text("http { proxy_ssl_protocols TLSv2; }").unwrap_err(), "invalid value \"TLSv2\" in t.conf:1");
        assert!(build_text("http { proxy_socket_keepalive yes; }").is_err());
    }

    #[test]
    fn checks_proxy_buffers() {
        assert!(build_text("http { server { proxy_buffer_size 128; proxy_buffers 4 128; location / { proxy_buffers 8 4k; } } }").is_ok());
        for v in ["0 4k", "x 4k", "+4 4k", "4 0", "4 x"] {
            assert_eq!(build_text(&format!("http {{ proxy_buffers {v}; }}")).unwrap_err(), "\"proxy_buffers\" directive invalid value in t.conf:1");
        }
    }

    #[test]
    fn checks_proxy_buffering() {
        assert!(build_text("http { server { location / { proxy_buffer_size 512; proxy_buffering off; } } }").is_ok());
        let c = build_text("http { server { location /a { proxy_buffer_size 8k; } location /b { } } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| (l.level.proxy_buffer_size, l.level.proxy_http_11)).collect::<Vec<_>>(), [(8192, true), (4096, true)]);
        for name in ["proxy_buffer_size", "proxy_busy_buffers_size", "proxy_temp_file_write_size", "proxy_max_temp_file_size"] {
            for v in ["5x", "1g", "-1", "''"] { assert_eq!(build_text(&format!("http {{ {name} {v}; }}")).unwrap_err(), format!("\"{name}\" directive invalid value in t.conf:1")); }
        }
        assert!(build_text("http { proxy_max_temp_file_size 0; server { proxy_max_temp_file_size 4k; } }").is_ok());
        assert!(build_text("http { proxy_buffering of; }").is_err());
        assert!(build_text("http { proxy_ignore_client_abort on; server { location / { proxy_ignore_client_abort off; } } }").is_ok());
        assert!(build_text("http { proxy_ignore_client_abort yes; }").is_err());
        let c = build_text("http { fastcgi_ignore_client_abort on; server { location /a { fastcgi_ignore_client_abort off; } location /b { } } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| (l.level.fastcgi_ignore_client_abort, l.level.proxy_ignore_client_abort)).collect::<Vec<_>>(), [(false, false), (true, false)]);
        assert!(build_text("http { fastcgi_ignore_client_abort yes; }").is_err());
        let c = build_text("http { proxy_buffers 4 8k; server { location /a { proxy_buffering off; proxy_busy_buffers_size 16k; } location /b { proxy_buffers 16 2k; } location /c { proxy_buffering on; } } }").unwrap();
        let settings: Vec<_> = c.servers[0].locations.iter().map(|l| (l.level.proxy_buffering, l.level.proxy_buffers, l.level.proxy_busy_buffers_size)).collect();
        assert_eq!(settings, [(false, (4, 8192), Some(16384)), (true, (16, 2048), None), (true, (4, 8192), None)]);
        let c = build_text("http { server { location / { } } }").unwrap();
        assert_eq!((c.servers[0].locations[0].level.proxy_buffering, c.servers[0].locations[0].level.proxy_buffers), (true, (8, 4096)));
    }

    #[test]
    fn proxy_temp_files() {
        let c = build_text("http { server { location / { } } server { proxy_temp_path /t; proxy_max_temp_file_size 0; proxy_temp_file_write_size 8k; location / { } location /b { proxy_temp_path u 2 1; } } }").unwrap();
        let settings = |l: &Level| (l.proxy_temp_path.clone(), l.proxy_temp_levels.clone(), l.proxy_max_temp_file_size, l.proxy_temp_file_write_size);
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        assert_eq!(settings(&c.servers[0].locations[0].level), (dir.join("proxy_temp"), vec![1, 2], 1 << 30, None));
        assert_eq!(settings(&c.servers[1].locations[0].level), ("/t".into(), vec![], 0, Some(8192)));
        assert_eq!(settings(&c.servers[1].locations[1].level), (dir.join("u"), vec![2, 1], 0, Some(8192)));
        for v in ["0", "x", "5 6"] {
            assert_eq!(build_text(&format!("http {{ proxy_temp_path /t {v}; }}")).unwrap_err(), "\"proxy_temp_path\" directive invalid value in t.conf:1");
        }
    }

    #[test]
    fn directories_of_temporary_files() {
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        for (http, want) in [
            ("", &[][..]),
            ("server { }", &["client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]),
            ("server { location / { client_body_temp_path a; } }", &["a", "client_body_temp", "proxy_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]),
            ("server { client_body_temp_path a/; proxy_temp_path a; fastcgi_temp_path a; uwsgi_temp_path a; scgi_temp_path a; }", &["a"]),
            ("server { client_body_temp_path a; proxy_temp_path b 1; } server { proxy_temp_path /c/; }", &["a", "b", "/c/", "client_body_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]),
            ("client_body_temp_path a; proxy_temp_path b; fastcgi_temp_path e 1 2; server { client_body_temp_path c; location / { client_body_temp_path d; } } server { }", &["a", "b", "e", "c", "d", "uwsgi_temp", "scgi_temp"]),
        ] {
            let paths = build_text(&format!("http {{ {http} }}")).unwrap().temp_paths;
            let want: Vec<_> = want.iter().map(|p| dir.join(p).into_os_string()).collect();
            assert_eq!(paths.into_iter().map(PathBuf::into_os_string).collect::<Vec<_>>(), want, "{http}");
        }
    }

    #[test]
    fn levels_of_temporary_files() {
        let prefix = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        let default = |name: &str, line: usize| format!("the path name \"{}\" in t.conf:{line} has the same name as default path, but the different levels, you need to define default path in http section", prefix.join(name).display());
        let same = |name: &str, first: usize, second: usize| format!("the same path name \"{}\" in t.conf:{first} has the different levels than in t.conf:{second}", prefix.join(name).display());
        for (http, want) in [
            ("client_body_temp_path /a;\nproxy_temp_path /a 1;", same("/a", 1, 2)),
            ("client_body_temp_path /a/ 1;\nproxy_temp_path /a/;", same("/a", 1, 2)),
            ("client_body_temp_path a/ 1;\nproxy_temp_path a 2;", same("a", 1, 2)),
            ("server { client_body_temp_path /a 1;\n}\nserver { location / { client_body_temp_path /a 1 1; } }", same("/a", 1, 3)),
            ("client_body_temp_path proxy_temp;\nserver { }", default("proxy_temp", 1)),
            ("\nproxy_temp_path client_body_temp 1; server { }", default("client_body_temp", 2)),
            ("server { proxy_buffers 1 4k; }\nserver { proxy_temp_path client_body_temp 1; }", default("client_body_temp", 2)),
            ("server { proxy_buffers 1 4k; }\nserver { client_body_temp_path proxy_temp; }", "there must be at least 2 \"proxy_buffers\"".into()),
        ] {
            assert_eq!(build_text(&format!("http {{ {http} }}")).err(), Some(want), "{http}");
        }
        for http in ["client_body_temp_path /a 1 2; proxy_temp_path /a 1 2; server { }", "client_body_temp_path /a/ 1; proxy_temp_path /a 2;", "client_body_temp_path proxy_temp 1 2; server { }", "proxy_temp_path client_body_temp 1;"] {
            assert!(build_text(&format!("http {{ {http} }}")).is_ok(), "{http}");
        }
    }

    #[test]
    fn directives_given_twice() {
        let again = |d: &str| format!("\"{d}\" directive is duplicate in t.conf:2");
        for (conf, want) in [
            ("daemon on;\ndaemon on;", again("daemon")),
            ("events { }\nevents { }", again("events")),
            ("http { }\nhttp { }", again("http")),
            ("http { gzip on;\ngzip off; }", again("gzip")),
            ("http { server { http2 on;\nhttp2 x; } }", again("http2")),
            ("ssl_object_cache_inheritable on;\nssl_object_cache_inheritable x;", again("ssl_object_cache_inheritable")),
            ("http { proxy_cookie_path off;\nproxy_cookie_path x; }", again("proxy_cookie_path")),
            ("http { proxy_redirect off;\nproxy_redirect default; }", again("proxy_redirect")),
            ("http { server { location / { proxy_pass http://127.0.0.1:1;\nproxy_pass http://$host; } } }", again("proxy_pass")),
            ("http { server { location / { limit_except GET { }\nlimit_except PUT { } } } }", again("limit_except")),
            ("http { server { location / { if ($uri) { root /a;\nroot /b; } } } }", again("root")),
            ("http { server { location / { root /a;\nalias /b; } } }", "\"alias\" directive is duplicate, \"root\" directive was specified earlier in t.conf:2".into()),
            ("http { server { location / { alias /a;\nroot /b; } } }", "\"root\" directive is duplicate, \"alias\" directive was specified earlier in t.conf:2".into()),
            ("http { upstream u { server 127.0.0.1:1; keepalive 1;\nkeepalive 1; } }", again("keepalive")),
            ("http { upstream u { server 127.0.0.1:1; }\nupstream U { server 127.0.0.1:1; } }", "duplicate upstream \"U\" in t.conf:2".into()),
            ("http { log_format a x;\nlog_format a y; }", "duplicate \"log_format\" name \"a\" in t.conf:2".into()),
            ("http { log_format combined x; }", "duplicate \"log_format\" name \"combined\" in t.conf:1".into()),
            ("http { server { listen 8080;\nlisten 0.0.0.0:8080 ssl; } }", "a duplicate listen 0.0.0.0:8080 in t.conf:2".into()),
            ("http { server { location /a { }\nlocation ^~ /a { } } }", "duplicate location \"/a\" in t.conf:2".into()),
            ("http { server { location / { location = /a { }\nlocation = /a { } } } }", "duplicate location \"/a\" in t.conf:2".into()),
        ] {
            assert_eq!(build_text(conf).err(), Some(want), "{conf}");
        }
        for conf in [
            "http { gzip on; root /a; server { gzip on; root /a; location / { gzip on; root /a; if ($uri) { gzip on; root /a; } if ($uri) { gzip on; } } } server { gzip on; } }",
            "http { index a; index a; server { listen 8080; listen 8081; location / { } location = / { } location ~ a { } location ~ a { } location @a { } location @a { } } }",
            "http { server { listen 8080; location /a { location /a { } } } server { listen 8080; location /a { } } }",
        ] {
            assert!(build_text(conf).is_ok(), "{conf}");
        }
        // A quic listen is a socket of its own, so it is no duplicate of a TCP one on the same port.
        let conf = "http { server { listen 8080; listen 8080 quic; } }";
        assert!(crate::config::analysis(|| build_text(conf)).0.is_ok(), "{conf}");
        assert!(REPEATED.iter().all(|r| DIRECTIVES.iter().any(|d| d.0 == *r)));
    }

    #[test]
    fn checks_merged_proxy_buffers() {
        const TWO: &str = "there must be at least 2 \"proxy_buffers\"";
        const BUSY: &str = "\"proxy_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"";
        const ALL: &str = "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer";
        const WRITE: &str = "\"proxy_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"";
        const MAX: &str = "\"proxy_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"";
        for (http, want) in [
            ("server { proxy_buffers 1 4k; }", TWO),
            ("proxy_buffers 1 4k; server { }", TWO),
            ("server { proxy_buffers 2 4k; }", ALL),
            ("server { proxy_buffer_size 8k; proxy_busy_buffers_size 4k; }", BUSY),
            ("server { proxy_busy_buffers_size 0; }", BUSY),
            ("server { proxy_busy_buffers_size 28673; }", ALL),
            ("server { proxy_temp_file_write_size 4095; }", WRITE),
            ("server { proxy_max_temp_file_size 4095; }", MAX),
            ("proxy_busy_buffers_size 8k; server { location / { location /a { proxy_buffers 2 8k; } } location /b { proxy_buffer_size 16k; } }", BUSY),
            ("proxy_buffers 8 16k; server { proxy_max_temp_file_size 8k; location / { proxy_temp_file_write_size 8k; } }", MAX),
            ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; proxy_busy_buffers_size 1; proxy_buffers 1 4k; }", TWO),
            ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; proxy_busy_buffers_size 1; }", BUSY),
            ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; proxy_busy_buffers_size 1m; }", ALL),
            ("server { proxy_max_temp_file_size 1; proxy_temp_file_write_size 1; }", WRITE),
            ("server { proxy_buffers 1 4k; } server { proxy_buffers 0 4k; }", "\"proxy_buffers\" directive invalid value in t.conf:1"),
        ] {
            assert_eq!(build_text(&format!("http {{ {http} }}")).err().as_deref(), Some(want), "{http}");
            let (http, want) = (http.replace("proxy_", "fastcgi_"), want.replace("proxy_", "fastcgi_"));
            assert_eq!(build_text(&format!("http {{ {http} }}")).err(), Some(want), "{http}");
        }
        for http in ["proxy_buffers 1 4k;", "proxy_buffers 1 4k; server { proxy_buffers 3 4k; }", "proxy_buffer_size 0; server { }", "server { proxy_buffers 2 8k; proxy_busy_buffers_size 8k; proxy_temp_file_write_size 8k; proxy_max_temp_file_size 8k; }"] {
            assert!(build_text(&format!("http {{ {http} }}")).is_ok(), "{http}");
        }
        for d in ["proxy_buffer_size 4k;", "proxy_buffers 8 4k;", "proxy_busy_buffers_size 8k;", "proxy_temp_file_write_size 8k;", "proxy_max_temp_file_size 8k;", "proxy_temp_path /t;"] {
            let name = d.split(' ').next().unwrap();
            assert_eq!(build_text(&format!("http {{ {d}\n{d} }}")).unwrap_err(), format!("\"{name}\" directive is duplicate in t.conf:2"));
            assert!(build_text(&format!("http {{ {d} server {{ {d} location / {{ {d} }} }} }}")).is_ok());
        }
    }

    #[test]
    fn sizes_and_error_pages() {
        assert_eq!(size("8k"), Ok(8192));
        assert_eq!(size("1M"), Ok(1 << 20));
        assert_eq!(size("10"), Ok(10));
        assert_eq!(size("1x"), Err("\"1x\" is invalid".into()));
        assert_eq!((size("1g"), offset("1g"), offset("2G")), (Err("\"1g\" is invalid".into()), Ok(1 << 30), Ok(2 << 30)));
        assert_eq!(offset("8589934592g"), Err("\"8589934592g\" is invalid".into()));
        assert_eq!(error_page(&["200".into(), "http://e/".into()]).unwrap_err(), "value \"200\" must be between 300 and 599");
        assert!(error_page(&["404".into(), "@named".into()]).is_ok());
        assert!(matches!(location(&["@named".into()]).unwrap().0, Match::Named));
        let r = rewrite(&["^".into(), "/x?".into(), "break".into()]).unwrap();
        assert_eq!((r.redirect, r.add_args, r.flag), (false, false, Flag::Break));
        assert_eq!(error_page(&["404".into(), "/local".into()]).unwrap().status, None);
        assert_eq!(error_page(&["404".into(), "=".into(), "/local".into()]).unwrap().status, Some(0));
        assert_eq!(error_page(&["404".into(), "500".into(), "http://e/".into()]).unwrap().codes, vec![404, 500]);
    }

    #[test]
    fn redirect_settings_and_alias() {
        let c = build_text(
            "http { absolute_redirect off; server { server_name_in_redirect on; location /i/ { alias /a/; port_in_redirect OFF; \
             location /i/x { root /r; } } location /p/ { proxy_pass http://127.0.0.1:1; } } }",
        )
        .unwrap();
        let s = &c.servers[0];
        assert_eq!((s.level.absolute_redirect, s.level.server_name_in_redirect, s.level.port_in_redirect), (false, true, true));
        let (i, x, p) = (&s.locations[0], &s.locations[1], &s.locations[2]);
        assert_eq!((i.level.alias.as_deref(), i.level.port_in_redirect, i.auto_redirect), (Some(Path::new("/a/")), false, false));
        assert_eq!((x.level.alias.as_deref(), x.level.root.as_path()), (None, Path::new("/r")));
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.root, dir.join("html"));
        assert!(p.auto_redirect);
        let e = build_text("http { absolute_redirect yes; }").unwrap_err();
        assert_eq!(e, "invalid value \"yes\" in \"absolute_redirect\" directive, it must be \"on\" or \"off\" in t.conf:1");
        let c = build_text("http { server { try_files $uri $uri/ =404; location /a/ { alias /b/; location ~ x { } } location ~ y { alias /c; } } }").unwrap();
        let s = &c.servers[0];
        let tf = s.level.try_files.as_deref().unwrap();
        assert_eq!((tf.files.len(), tf.files[0].1, tf.files[1].1, &tf.fallback), (2, false, true, &Fallback::Status(404)));
        let alias_len = |i: usize| (s.locations[i].level.alias_len, s.locations[i].level.try_files.is_none());
        assert_eq!((alias_len(0), alias_len(1), alias_len(2)), ((Some(3), true), (Some(3), true), (None, true)));
        assert!(matches!(try_files(&["a".into(), "/b".into()]).unwrap().fallback, Fallback::Uri(_)));
        assert_eq!(try_files(&["a".into(), "=1000".into()]).unwrap_err(), "invalid code \"=1000\"");
        let e = build_text("http { absolute_redirect yes; }").unwrap_err();
        assert_eq!(e, "invalid value \"yes\" in \"absolute_redirect\" directive, it must be \"on\" or \"off\" in t.conf:1");
    }

    #[test]
    fn rewrites() {
        let r = rewrite(&["^/a".into(), "http://e/?".into(), "permanent".into()]).unwrap();
        assert_eq!((r.status, r.add_args, r.regex.is_match("/ab")), (301, false, true));
        let r = rewrite(&["^".into(), "/x".into(), "redirect".into()]).unwrap();
        assert_eq!((r.status, r.add_args), (302, true));
        let r = rewrite(&["^".into(), "/x".into()]).unwrap();
        assert_eq!((r.redirect, r.flag), (false, Flag::Next));
        assert_eq!(rewrite(&["^".into(), "/x".into(), "last".into()]).unwrap().flag, Flag::Last);
        assert_eq!(rewrite(&["^".into(), "http://e/".into(), "x".into()]).unwrap_err(), "invalid parameter \"x\"");
        assert!(rewrite(&["(".into(), "http://e/".into()]).is_err());
        let c = build_text("http { server { rewrite ^/s http://s/; set $a 1; location / { rewrite ^/l http://l/; if ($a) { set $a 2; } break; return 204; } } }").unwrap();
        assert!(matches!(c.servers[0].level.script[..], [Op::Rewrite(_), Op::Set(..)]));
        let ops = &c.servers[0].locations[0].level.script;
        assert!(matches!(&ops[..], [Op::Rewrite(_), Op::If(_, body, ..), Op::Break, Op::Return(204, ..)] if matches!(body[..], [Op::Set(..)])));
        assert_eq!(build_text("http { server { break 1; } }").unwrap_err(), "invalid number of arguments in \"break\" directive in t.conf:1");
    }

    #[test]
    fn access_log_parameters_and_cache() {
        let c = build_text(
            "http { log_format j escape=json $uri; open_log_file_cache max=3 inactive=20s min_uses=2 valid=1m; server { \
             access_log l_$arg_n j gzip=9 buffer=1k flush=100ms if=$arg_x; location / { open_log_file_cache off; access_log a.log j gzip; } } }",
        )
        .unwrap();
        let (s, l) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        let log = &s.access_log[0];
        assert_eq!((log.format.escape, log.gzip, log.condition.is_some()), (Escape::Json, Some(9), true));
        assert!(matches!(log.target, Target::Path(_)) && matches!(l.access_log[0].target, Target::File(_)));
        let cache = s.log_cache.as_ref().unwrap();
        assert_eq!((cache.max, cache.inactive, cache.min_uses, cache.valid), (3, Duration::from_secs(20), 2, Duration::from_secs(60)));
        assert!(l.log_cache.is_none() && l.access_log[0].gzip == Some(1));
        for (text, e) in [
            ("log_format x escape=html $uri;", "unknown log format escaping \"html\""),
            ("access_log a.log combined flush=1s;", "no buffer is defined for access_log \"a.log\""),
            ("access_log a.log combined gzip=10;", "invalid compression level \"10\""),
            ("access_log a.log combined buffer=x;", "invalid buffer size \"x\""),
            ("access_log a.log combined flush=x;", "invalid flush time \"x\""),
            ("access_log a.log combined bad;", "invalid parameter \"bad\""),
            ("open_log_file_cache inactive=1s;", "\"open_log_file_cache\" must have \"max\" parameter"),
            ("open_log_file_cache max=x;", "invalid \"open_log_file_cache\" parameter \"max=x\""),
            ("open_log_file_cache max;", "invalid \"open_log_file_cache\" parameter \"max\""),
        ] {
            assert_eq!(build_text(&format!("http {{ {text} }}")).unwrap_err(), format!("{e} in t.conf:1"));
        }
    }

    #[test]
    fn gzip_and_proxy_headers() {
        let c = build_text(
            "http { proxy_set_header X $uri; gzip_http_version 1.0; server { default_type a/b; gunzip on; gzip_vary on; gzip_types text/plain; \
             location /a { gzip on; gzip_static always; proxy_set_header Y 1; proxy_set_header Z ''; } location /b { gzip_static on; } } }",
        )
        .unwrap();
        let s = &c.servers[0];
        let (a, b) = (&s.locations[0].level, &s.locations[1].level);
        assert_eq!((s.level.default_type.as_str(), s.level.gunzip, s.level.gzip_vary, s.level.gzip_http_11), ("a/b", true, true, false));
        assert_eq!((a.gzip_static, b.gzip_static, s.level.gzip_static), (Some(true), Some(false), None));
        assert_eq!((a.gzip, s.level.gzip, b.gzip_types.clone()), (true, false, vec!["text/plain".to_string()]));
        let names = |l: &Level| l.proxy_set_header.iter().map(|h| h.0.clone()).collect::<Vec<_>>();
        assert_eq!((names(a), names(b)), (vec!["Y".to_string(), "Z".to_string()], vec!["X".to_string()]));
        let e = build_text("http { gzip_static yes; }").unwrap_err();
        assert_eq!(e, "invalid value \"yes\" in \"gzip_static\" directive, it must be \"on\", \"off\" or \"always\" in t.conf:1");
        assert_eq!(build_text("http { gzip_http_version 2; }").unwrap_err(), "invalid value \"2\" in t.conf:1");
    }

    #[test]
    fn keepalive_settings() {
        let c = build_text("http { server { keepalive_requests 2; keepalive_timeout 1 9; location /a { keepalive_timeout 30s; keepalive_time 1s; keepalive_disable none; } location /b { keepalive_disable safari msie6; } } }").unwrap();
        let s = &c.servers[0];
        let (a, b) = (&s.locations[0].level, &s.locations[1].level);
        assert_eq!((s.level.keepalive_requests, s.level.keepalive_timeout, s.level.keepalive_header), (2, Duration::from_secs(1), Some(9)));
        assert_eq!((a.keepalive_requests, a.keepalive_timeout, a.keepalive_header, a.keepalive_time), (2, Duration::from_secs(30), Some(9), Duration::from_secs(1)));
        assert_eq!((a.keepalive_disable_msie6, a.keepalive_disable_safari, b.keepalive_disable_msie6, b.keepalive_disable_safari), (false, false, true, true));
        assert_eq!((s.level.keepalive_time, s.level.keepalive_disable_msie6), (Duration::from_secs(3600), true));
        assert_eq!(build_text("http { keepalive_requests x; }").unwrap_err(), "invalid number in t.conf:1");
        assert_eq!(build_text("http { keepalive_timeout 1x; }").unwrap_err(), "\"keepalive_timeout\" directive invalid value in t.conf:1");
        assert_eq!(build_text("http { keepalive_disable opera; }").unwrap_err(), "invalid value \"opera\" in t.conf:1");
    }

    #[test]
    fn limit_rate_values() {
        let c = build_text("http { limit_rate 12k; server { limit_rate_after $arg_a; } }").unwrap();
        let level = &c.servers[0].level;
        assert_eq!((level.limit_rate.0.len(), level.limit_rate_after.0.len()), (1, 1));
        assert_eq!(build_text("http { limit_rate 1x; }").unwrap_err(), "\"1x\" is invalid in t.conf:1");
        let c = build_text("http { proxy_method POST; server { location / { } } }").unwrap();
        assert_eq!(c.servers[0].locations[0].level.proxy_method.as_ref().map(|m| m.0.len()), Some(1));
        let c = build_text("http { proxy_set_body \"a $arg_b\"; server { location / { } } }").unwrap();
        assert_eq!(c.servers[0].locations[0].level.proxy_set_body.as_ref().map(|b| b.0.len()), Some(2));
        let c = build_text("http { proxy_limit_rate $upstream_http_x_rate; server { proxy_limit_rate 8k; } }").unwrap();
        assert_eq!(c.servers[0].level.proxy_limit_rate.0.len(), 1);
        assert_eq!(build_text("http { proxy_limit_rate 1x; }").unwrap_err(), "\"1x\" is invalid in t.conf:1");
        let c = build_text("http { proxy_pass_request_body off; server { proxy_pass_request_headers off; } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_pass_request_headers, c.servers[0].level.proxy_pass_request_body), (false, false));
        let c = build_text("http { proxy_next_upstream http_404; server { proxy_next_upstream error off; } server { } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_next_upstream.len(), c.servers[1].level.proxy_next_upstream.as_slice()), (0, &["http_404".to_string()][..]));
        let c = build_text("http { proxy_next_upstream_tries 2; proxy_next_upstream_timeout 3800ms; server { proxy_next_upstream_timeout 2s; } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_next_upstream_tries, c.servers[0].level.proxy_next_upstream_timeout), (2, Duration::from_secs(2)));
        assert_eq!(millis("3800ms"), Ok(Duration::from_millis(3800)));
        let c = build_text("http { proxy_read_timeout 500ms; server { } server { proxy_read_timeout 2; } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_read_timeout, c.servers[1].level.proxy_read_timeout), (Duration::from_millis(500), Duration::from_secs(2)));
        assert!(build_text("http { proxy_read_timeout 5x; }").is_err());
        let c = build_text("http { proxy_send_timeout 100ms; server { } server { proxy_send_timeout \"1m 30s\"; } }").unwrap();
        assert_eq!((c.servers[0].level.proxy_send_timeout, c.servers[1].level.proxy_send_timeout), (Duration::from_millis(100), Duration::from_secs(90)));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.proxy_send_timeout, Duration::from_secs(60));
        assert!(build_text("http { proxy_send_timeout 1s1m; }").is_err());
        assert!(build_text("http { proxy_next_upstream_tries x; }").is_err());
        let c = build_text("http { grpc_next_upstream http_404 non_idempotent; grpc_next_upstream_tries 3; server { grpc_next_upstream off; grpc_next_upstream_timeout 2s; grpc_intercept_errors on; } server { } }").unwrap();
        let [off, on] = [0, 1].map(|i| &c.servers[i].level);
        assert_eq!((off.grpc_next_upstream.clone(), off.grpc_intercept_errors, on.grpc_next_upstream.0.len(), on.grpc_intercept_errors), ((Vec::new(), 3, Duration::from_secs(2)), true, 2, false));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.grpc_next_upstream.0, ["error", "timeout"]);
        assert!(build_text("http { grpc_next_upstream updating; }").is_err());
        let c = build_text("http { if_modified_since before; server { location / { if_modified_since off; } } }").unwrap();
        assert_eq!((c.servers[0].level.if_modified_since, c.servers[0].locations[0].level.if_modified_since), (Some(true), None));
        assert!(build_text("http { if_modified_since x; }").unwrap_err().starts_with("invalid value \"x\""));
        let c = build_text("http { autoindex on; charset koi8-r; server { autoindex_format xml; location / { autoindex off; charset off; } } }").unwrap();
        let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((server.autoindex, server.autoindex_format, server.charset.is_some()), (true, crate::autoindex::Format::Xml, true));
        assert_eq!((location.autoindex, location.autoindex_format, location.charset.is_some()), (false, crate::autoindex::Format::Xml, false));
        assert!(build_text("http { autoindex_format yaml; }").unwrap_err().starts_with("invalid value \"yaml\""));
    }

    #[test]
    fn grpc_pass_takes_grpc_urls_and_its_own_headers() {
        let c = build_text("http { grpc_set_header X a; proxy_set_header Y b; server { location /a { grpc_pass grpc://127.0.0.1:1; location /a/b { } } \
            location /s { grpc_pass grpcs://127.0.0.1:2; grpc_set_header Z c; grpc_buffer_size 8k; grpc_read_timeout 5s; } location /p { grpc_pass 127.0.0.1:3; proxy_pass http://127.0.0.1:4; } } }").unwrap();
        let l = &c.servers[0].locations;
        let (a, nested, s, p) = (&l[0].level, &l[l[0].children[0]].level, &l[2].level, &l[3].level);
        assert!(a.grpc && !a.proxy.as_ref().unwrap().ssl && a.grpc_set_header[0].0 == "X");
        assert!(!nested.grpc && nested.proxy.is_none());
        assert!(s.grpc && s.proxy.as_ref().unwrap().ssl && s.grpc_set_header.len() == 1 && s.grpc_set_header[0].0 == "Z");
        assert_eq!((s.grpc_buffer_size, s.grpc_timeouts[1], a.grpc_buffer_size), (8 << 10, Duration::from_secs(5), 4 << 10));
        assert!(!p.grpc && p.proxy.is_some());
        assert!(build_text("http { server { location / { grpc_pass grpc://127.0.0.1:1/x; } } }").is_err());
        assert!(build_text("http { server { grpc_pass 127.0.0.1:1; } }").is_err());
        let c = build_text("http { server { location / { grpc_pass $arg_b; } } }").unwrap();
        let p = c.servers[0].locations[0].level.proxy.clone().unwrap();
        assert!(p.grpc && p.url.as_ref().unwrap().0.len() == 1);
    }

    #[test]
    fn core_answer_directives() {
        let c = build_text("http { lingering_time 2s; server { lingering_timeout 500ms; keepalive_min_timeout 30s; location / { msie_padding off; recursive_error_pages on; } } }").unwrap();
        let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((server.lingering_time, server.lingering_timeout, server.keepalive_min_timeout), (Duration::from_secs(2), Duration::from_millis(500), Duration::from_secs(30)));
        assert_eq!((server.msie_padding, server.recursive_error_pages, location.msie_padding, location.recursive_error_pages), (true, false, false, true));
        let d = build_text("http { server { } }").unwrap();
        assert_eq!((d.servers[0].level.lingering_time, d.servers[0].level.lingering_timeout, d.servers[0].level.keepalive_min_timeout), (Duration::from_secs(30), Duration::from_secs(5), Duration::ZERO));
    }

    #[test]
    fn browser_directives_repeat_and_inherit() {
        let c = build_text("http { ancient_browser Lynx; ancient_browser curl; server { modern_browser unlisted; modern_browser_value a; modern_browser_value b; location / { autoindex_exact_size off; autoindex_localtime on; } } }").unwrap();
        let (server, location) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!(server.browser, location.browser);
        assert_eq!(crate::browser::Browser::value(location.browser.as_deref(), Some("x curl"), false), "1");
        assert_eq!(crate::browser::Browser::value(location.browser.as_deref(), Some("wget"), true), "b");
        assert_eq!((server.autoindex_exact_size, server.autoindex_localtime, location.autoindex_exact_size, location.autoindex_localtime), (true, false, false, true));
        assert!(build_text("http { modern_browser opera 7.x; }").unwrap_err().starts_with("invalid browser version \"7.x\""));
    }

    #[test]
    fn empty_gif_is_only_in_locations_and_not_inherited() {
        let c = build_text("http { server { location / { empty_gif; location /a { } } } }").unwrap();
        let l = &c.servers[0].locations;
        assert!(l[0].level.empty_gif && !l[l[0].children[0]].level.empty_gif);
        assert!(build_text("http { server { empty_gif; } }").is_err());
        assert!(build_text("http { server { location / { empty_gif on; } } }").is_err());
    }

    #[test]
    fn stub_status_is_not_inherited() {
        let c = build_text("http { server { stub_status; location / { } location /s { stub_status on; } } }").unwrap();
        let s = &c.servers[0];
        assert_eq!((s.level.stub_status, s.locations[0].level.stub_status, s.locations[1].level.stub_status), (true, false, true));
        assert!(build_text("http { stub_status; }").is_err());
        assert!(build_text("http { server { stub_status a b; } }").is_err());
    }

    #[test]
    fn header_buffers() {
        let c = build_text("http { connection_pool_size 128; client_header_buffer_size 128; server { large_client_header_buffers 5 256; } }").unwrap();
        assert_eq!((c.servers[0].level.header_buffer, c.servers[0].level.large_header_buffers), (128, (5, 256)));
        let e = build_text("http { large_client_header_buffers 0 1k; }").unwrap_err();
        assert_eq!(e, "\"large_client_header_buffers\" directive invalid value in t.conf:1");
        assert!(build_text("http { connection_pool_size 1x; }").is_err());
    }

    #[test]
    fn events_and_thread_pools() {
        let c = build_text("thread_pool p threads=2 max_queue=16; timer_resolution 100ms; events { epoll_events 1; worker_aio_requests 16; accept_mutex on; accept_mutex_delay 100ms; } http { aio threads=p; server { location / { aio threads=default; } } } thread_pool q threads=1;").unwrap();
        assert_eq!(c.timer_resolution, Duration::from_millis(100));
        assert_eq!(build_text("events { }").unwrap().timer_resolution, Duration::ZERO);
        // A pool name with variables is looked up at run time, as nginx does.
        assert!(build_text("events { } http { aio threads=$host; server { location / { aio threads=pool_${uri}; } } }").is_ok());
        assert!(build_text("events { } http { aio threads=$nope; }").unwrap_err().starts_with("unknown \"nope\" variable"));
        for (conf, err) in [
            ("thread_pool p threads=2; thread_pool p threads=3; events { }", "duplicate thread pool \"p\""),
            ("thread_pool p threads=0; events { }", "invalid threads value \"threads=0\""),
            ("thread_pool p max_queue=x threads=1; events { }", "invalid max_queue value \"max_queue=x\""),
            ("thread_pool p max_queue=1; events { }", "\"thread_pool\" must have \"threads\" parameter"),
            ("thread_pool p threads=1; events { } http { aio threads=q; }", "unknown thread pool \"q\""),
            ("events { epoll_events x; }", "\"epoll_events\" directive invalid number"),
            ("events { worker_aio_requests -1; }", "\"worker_aio_requests\" directive invalid number"),
            ("events { epoll_events +1; }", "\"epoll_events\" directive invalid number"),
            ("events { accept_mutex_delay x; }", "\"accept_mutex_delay\" directive invalid value"),
            ("events { epoll_events 1; epoll_events 1; }", "\"epoll_events\" directive is duplicate"),
            ("timer_resolution x; events { }", "\"timer_resolution\" directive invalid value"),
            ("events { timer_resolution 1s; }", "\"timer_resolution\" directive is not allowed here"),
        ] {
            assert_eq!(build_text(conf).unwrap_err(), format!("{err} in t.conf:1"), "{conf}");
        }
        assert!(build_text("thread_pool p threads=1 foo=1; events { }").is_ok());
    }

    #[test]
    fn file_reading_directives() {
        let c = build_text("events { } http { request_pool_size 4k; server { request_pool_size 112; location / { directio 4k; directio_alignment 512; read_ahead 1m; open_file_cache_events on; } location /o { directio off; read_ahead 0;\nsend_lowat 1k; } } }").unwrap();
        let (top, o) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!((top.directio, top.directio_alignment, o.directio, o.directio_alignment, c.servers[0].level.directio), (Some(4096), 512, None, 512, None));
        assert_eq!(c.warnings, ["\"send_lowat\" is not supported, ignored in t.conf:2"]);
        for (conf, err) in [
            ("directio x;", "\"directio\" directive invalid value"),
            ("directio 4k; directio off;", "\"directio\" directive is duplicate"),
            ("directio_alignment 1x;", "\"directio_alignment\" directive invalid value"),
            ("read_ahead 2g;", "\"read_ahead\" directive invalid value"),
            ("open_file_cache_events maybe;", "invalid value \"maybe\" in \"open_file_cache_events\" directive, it must be \"on\" or \"off\""),
            ("send_lowat x;", "\"send_lowat\" directive invalid value"),
            ("request_pool_size 100;", "the pool size must be no less than 112"),
            ("request_pool_size 120;", "the pool size must be a multiple of 16"),
            ("connection_pool_size 96;", "the pool size must be no less than 112"),
            ("connection_pool_size 130;", "the pool size must be a multiple of 16"),
            ("server { location / { request_pool_size 1k; } }", "\"request_pool_size\" directive is not allowed here"),
        ] {
            assert_eq!(build_text(&format!("events {{ }} http {{ {conf} }}")).unwrap_err(), format!("{err} in t.conf:1"), "{conf}");
        }
    }

    #[test]
    fn proxy_bind_values() {
        assert!(build_text("http { proxy_bind 127.0.0.2; server { location / { proxy_bind off; } location /v { proxy_bind $arg_b transparent; } } }").is_ok());
        assert_eq!(build_text("http { proxy_bind localhost; }").unwrap_err(), "invalid address \"localhost\" in t.conf:1");
        assert_eq!(build_text("http { proxy_bind 127.0.0.1 x; }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
        let c = build_text("stream { proxy_bind 127.0.0.2; server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; } server { listen 127.0.0.1:9001; proxy_pass 127.0.0.1:1; proxy_bind off; } server { listen 127.0.0.1:9002; proxy_pass 127.0.0.1:1; proxy_bind $remote_addr transparent; } }").unwrap();
        assert_eq!(c.stream.iter().map(|s| s.bind.clone()).collect::<Vec<_>>(), [Some((vec![crate::stream_proxy::Piece::Text("127.0.0.2".into())], false)), None, Some((vec![crate::stream_proxy::Piece::Var("remote_addr".into())], true))]);
        assert_eq!(build_text("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_bind localhost; } }").unwrap_err(), "invalid address \"localhost\" in t.conf:1");
        assert_eq!(build_text("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_bind 127.0.0.1 x; } }").unwrap_err(), "invalid parameter \"x\" in t.conf:1");
        assert_eq!(local_addr("127.0.0.2"), Some("127.0.0.2:0".parse().unwrap()));
        assert_eq!(local_addr("127.0.0.2:8000"), Some("127.0.0.2:8000".parse().unwrap()));
        assert_eq!(local_addr("::1"), Some("[::1]:0".parse().unwrap()));
        assert_eq!(local_addr("[::1]"), Some("[::1]:0".parse().unwrap()));
        assert_eq!(local_addr("[::1]:81"), Some("[::1]:81".parse().unwrap()));
        assert_eq!(local_addr("127.0.0.1:x"), None);
    }

    #[test]
    fn listen_forms() {
        assert_eq!(listen("8080").unwrap(), "0.0.0.0:8080".parse().unwrap());
        assert_eq!(listen("127.0.0.1").unwrap(), "127.0.0.1:80".parse().unwrap());
    }

    #[test]
    fn refuses_what_nginx_refuses() {
        let http = |conf: &str| build_text(&format!("http {{ {conf} server {{ listen 127.0.0.1:8080; }} }}")).err();
        let server = |conf: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {conf} }} }}")).err();
        let refused = |e: Option<String>, want: &str| assert_eq!(e.as_deref(), Some(format!("{want} in t.conf:1").as_str()));
        let dir = std::env::temp_dir();
        assert_eq!(build(&parse("http { }", Path::new("t.conf")).unwrap(), &dir).unwrap_err(), "no \"events\" section in configuration");
        refused(http("upstream u { }"), "no servers are inside upstream");
        refused(http("upstream u { server 127.0.0.1:8081 backup; }"), "no servers in upstream \"u\"");
        refused(http("upstream u { server 127.0.0.1:8081 weight=0; }"), "invalid parameter \"weight=0\"");
        refused(http("upstream u { server 127.0.0.1:0; }"), "invalid port in upstream \"127.0.0.1:0\"");
        refused(http("error_page 404 =x /a;"), "invalid value \"=x\"");
        refused(http("error_page 499 /a;"), "value \"499\" must be between 300 and 599");
        refused(http("server { listen 127.0.0.1:8080 default_server; } server { listen 127.0.0.1:8080 default; }"), "a duplicate default server for 127.0.0.1:8080");
        refused(http("server { listen 127.0.0.1:8080 backlog=10; } server { listen 127.0.0.1:8080 reuseport; }"), "duplicate listen options for 127.0.0.1:8080");
        refused(http("server { listen 127.0.0.1:0; }"), "invalid port in \"127.0.0.1:0\" of the \"listen\" directive");
        refused(http("server { listen 127.0.0.1:8080 nosuch; }"), "invalid parameter \"nosuch\"");
        refused(http("server { listen 127.0.0.1:8080 backlog; }"), "invalid parameter \"backlog\"");
        refused(http("keepalive_timeout 30s1m;"), "\"keepalive_timeout\" directive invalid value");
        refused(http("add_header X-A b c;"), "invalid parameter \"c\"");
        refused(server("server_name ~;"), "empty regex in server name \"~\"");
        refused(server("server_name *a;"), "server name \"*a\" is invalid");
        refused(server("location /a { location /b { } }"), "location \"/b\" is outside location \"/a\"");
        refused(server("location = /a { location /a/b { } }"), "location \"/a/b\" cannot be inside the exact location \"/a\"");
        refused(server("location @a { location /b { } }"), "location \"/b\" cannot be inside the named location \"@a\"");
        refused(server("location /a { location @b { } }"), "named location \"@b\" can be on the server level only");
        refused(server("rewrite ^ \"\";"), "empty replacement");
        refused(server("location / { internal; internal; }"), "\"internal\" directive is duplicate");
        refused(server("location / { internal on; }"), "invalid number of arguments in \"internal\" directive");
        refused(server("internal;"), "\"internal\" directive is not allowed here");
        refused(server("location / { if ($uri) { internal; } }"), "\"internal\" directive is not allowed here");
        refused(server("location / { proxy_pass http://127.0.0.1:0; }"), "invalid port in upstream \"127.0.0.1:0\"");
        let uri = "\"proxy_pass\" cannot have URI part in location given by regular expression, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block";
        refused(server("location / { limit_except GET { proxy_pass http://127.0.0.1:8081/a; } }"), uri);
        refused(server("location / { if ($uri) { proxy_pass http://127.0.0.1:8081/a; } }"), uri);
        refused(server("location ~ /a { proxy_pass http://127.0.0.1:8081/; }"), uri);
        assert!(http("upstream u { server 127.0.0.1:8081 down; } error_page 404 /a; error_page 404 /b;").is_none());
        assert!(server("server_name a a *.b c.*; location ~ ^/a { location ~ y { } location ^/a/x { } } location ~ ^/a { } location @a { } location @a { proxy_pass http://127.0.0.1:8081; } location /b { location /bc { } } location /p { proxy_pass http://127.0.0.1:8081/p; }").is_none());
        assert!(http("ssl_reject_handshake on; server { listen 127.0.0.1:8080 default_server backlog=10 ssl http2 deferred; } server { listen 127.0.0.1:8080; }").is_none());
    }

    #[test]
    fn errors() {
        assert_eq!(build_text("nope;").unwrap_err(), "unknown directive \"nope\" in t.conf:1");
        // Lua is read to its end, and serving still refuses it.
        let e = build_text("http { server { location / {\ncontent_by_lua_block { ngx.say('}') } } } }").unwrap_err();
        assert_eq!(e, "unknown directive \"content_by_lua_block\" in t.conf:2");
        assert_eq!(build_text("listen 80;").unwrap_err(), "\"listen\" directive is not allowed here in t.conf:1");
        assert_eq!(build_text("http;").unwrap_err(), "directive \"http\" has no opening \"{\" in t.conf:1");
        assert_eq!(build_text("pid;").unwrap_err(), "invalid number of arguments in \"pid\" directive in t.conf:1");
        let e = build_text("http { server { return x; } }").unwrap_err();
        assert_eq!(e, "invalid return code \"x\" in t.conf:1");
        let e = build_text("http { server { location / { proxy_pass ftp://x; } } }").unwrap_err();
        assert_eq!(e, "invalid URL prefix in \"ftp://x\" in t.conf:1");
        let e = build_text("http { server { listen 80; } upstream u { listen 80; } }").unwrap_err();
        assert_eq!(e, "\"listen\" directive is not allowed here in t.conf:1");
        let e = build_text("http { server { set limit_rate 1; } }").unwrap_err();
        assert_eq!(e, "invalid variable name \"limit_rate\" in t.conf:1");
        let e = build_text("http { server { set $remote_addr 1; } }").unwrap_err();
        assert_eq!(e, "the duplicate \"remote_addr\" variable in t.conf:1");
        let e = build_text("http { access_log a.log nope; }").unwrap_err();
        assert_eq!(e, "unknown log format \"nope\" in t.conf:1");
        let e = build_text("http { server { location / { limit_except GET NOPE { } } } }").unwrap_err();
        assert_eq!(e, "invalid method \"NOPE\" in t.conf:1");
    }

    #[test]
    fn types() {
        let mime = include_str!("../conf/mime.types");
        let c = build_text(&format!("http {{ {mime} server {{ location /a {{ types {{ }} }} location /b {{ types {{ a/b X; }} types {{ c/d x y; }} }} }} }}")).unwrap();
        let s = &c.servers[0];
        let get = |l: &Level, ext: &str| l.types.as_ref().map(|t| (t.len(), t.get(ext).cloned()));
        assert_eq!(get(&s.level, "htm"), Some((110, Some("text/html".into()))));
        assert_eq!(get(&s.locations[0].level, "htm"), Some((0, None)));
        assert_eq!(get(&s.locations[1].level, "x"), Some((2, Some("c/d".into()))));
        assert_eq!(build_text("http { types { a/b { } } }").unwrap_err(), "unexpected \"{\" in t.conf:1");
    }

    #[test]
    fn https_and_limit_except() {
        let c = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; location / { proxy_pass https://127.0.0.1/u; } \
                            location /l { limit_except GET { } } } }").unwrap();
        let s = &c.servers[0];
        assert_eq!(s.ssl, ["127.0.0.1:8443".parse().unwrap()]);
        let p = s.locations[0].level.proxy.as_ref().unwrap();
        assert!(p.ssl);
        assert_eq!(p.upstream.peers[0].addr.to_string(), "127.0.0.1:443");
        let redirect = s.locations[0].level.proxy_redirect.as_ref().unwrap();
        assert!(matches!(&redirect[0].pattern, CookiePattern::Text(t) if matches!(&t.0[..], [Part::Text(u)] if u == "https://127.0.0.1/u")));
        assert_eq!(s.locations[1].level.limit_except.as_ref().unwrap().0, ["GET", "HEAD"]);
        let c = build_text("http { server { break; location / { return 200; limit_except GET { } } } }").unwrap();
        let level = &c.servers[0].locations[0].level;
        assert_eq!(level.script.len(), 1);
        assert!(level.limit_except.as_ref().unwrap().1.script.is_empty());
    }

    #[test]
    fn ssl_refused() {
        let refused = |text: &str| build_text(&format!("http {{ {text} }}")).unwrap_err();
        let pair = "ssl_certificate c.crt; ssl_certificate_key c.key;";
        assert_eq!(refused("server { listen 127.0.0.1:8080; ssl_certificate c.crt; }"), "no \"ssl_certificate_key\" is defined for certificate \"c.crt\"");
        assert_eq!(refused(&format!("server {{ {pair} ssl_certificate d.crt; }}")), "no \"ssl_certificate_key\" is defined for certificate \"d.crt\"");
        assert_eq!(refused(&format!("server {{ {pair} ssl_verify_client optional; }}")), "no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client");
        assert_eq!(refused("server { ssl_reject_handshake on; ssl_verify_client optional_no_ca; ssl_ocsp on; }"), "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"");
        assert_eq!(refused("server { listen 127.0.0.1:8443 ssl; }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
        assert_eq!(refused("server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; }\nserver { listen 127.0.0.1:8443; }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
        assert_eq!(refused("server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; }\nserver { listen 127.0.0.1:8443 default_server; }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
        assert!(build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; } server { listen 127.0.0.1:8443; ssl_reject_handshake on; } }").is_ok());
        assert_eq!(refused("ssl_session_cache shared:S:1k;"), "session cache \"shared:S:1k\" is too small in t.conf:1");
        assert_eq!(refused("ssl_session_cache shared:S:1x;"), "invalid session cache \"shared:S:1x\" in t.conf:1");
        assert_eq!(refused("ssl_session_cache builtin:1k;"), "invalid session cache \"builtin:1k\" in t.conf:1");
        assert_eq!(refused("ssl_session_cache builtin:;"), "invalid session cache \"builtin:\" in t.conf:1");
        assert!(build_text("http { ssl_session_cache builtin:1000; }").is_ok());
        let builtin = |conf: &str| build_text(&format!("http {{ server {{ {conf} }} }}")).unwrap().servers[0].level.ssl_sessions.builtin;
        assert_eq!(builtin("ssl_session_cache builtin:1000;"), 1000);
        assert_eq!(builtin("ssl_session_cache builtin;"), 20480);
        assert_eq!(builtin("ssl_session_cache builtin:1 builtin;"), 20480);
        assert_eq!(builtin("ssl_session_cache builtin builtin:7;"), 7);
        assert_eq!(builtin("ssl_session_cache shared:B:1m builtin:7;"), 7);
        assert_eq!(refused("ssl_session_cache shared:S:1m; server { ssl_session_cache builtin shared:S:2m; }"), "the size 2097152 of shared memory zone \"S\" conflicts with already declared size 1048576 in t.conf:1");
        assert!(build_text("http { ssl_session_cache shared:S:1m; server { ssl_session_cache shared:S:1m; } }").is_ok());
    }

    #[test]
    fn disable_symlinks() {
        let c = build_text("http { disable_symlinks on from=$document_root; server { location / { disable_symlinks if_not_owner; } location /a { } } }").unwrap();
        let (l, a) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!((l.disable_symlinks.0, l.disable_symlinks.1.is_some()), (crate::symlinks::IF_NOT_OWNER, false));
        assert_eq!((a.disable_symlinks.0, a.disable_symlinks.1.is_some()), (crate::symlinks::ON, true));
        assert!(build_text("http { disable_symlinks off from=/x; }").unwrap_err().contains("\"from=\" cannot be used with \"off\" parameter"));
        assert!(build_text("http { disable_symlinks yes; }").unwrap_err().contains("invalid parameter \"yes\""));
        assert!(build_text("http { disable_symlinks from=/x; }").unwrap_err().contains("parameter expected"));
    }

    #[test]
    fn memcached_directives() {
        let c = build_text("http { memcached_gzip_flag 2; server { listen 127.0.0.1:8080; location / { memcached_pass 127.0.0.1:11211; memcached_next_upstream not_found error; } location /a { } } }").unwrap();
        let (l, a) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert!(l.memcached.is_some() && a.memcached.is_none());
        assert_eq!((l.memcached_gzip_flag, l.memcached_next_upstream.clone()), (2, vec!["not_found".to_string(), "error".to_string()]));
        assert_eq!(a.memcached_next_upstream, ["error", "timeout"]);
        let e = build_text("http { server { location / { memcached_next_upstream http_404; } } }").unwrap_err();
        assert!(e.contains("invalid value \"http_404\""), "{e}");
        let e = build_text("http { memcached_gzip_flag x; }").unwrap_err();
        assert!(e.contains("\"memcached_gzip_flag\" directive invalid value"), "{e}");
    }

    #[test]
    fn uwsgi_buffers_keep_to_each_other_as_nginx_checks_them() {
        let pass = |set: &str| build_text(&format!("http {{ server {{ location / {{ uwsgi_pass 127.0.0.1:1; {set} }} }} }}"));
        assert_eq!(pass("uwsgi_buffers 1 4k;").unwrap_err(), "there must be at least 2 \"uwsgi_buffers\"");
        assert!(pass("uwsgi_buffers 2 4k; uwsgi_busy_buffers_size 4k;").is_ok());
        assert!(pass("uwsgi_buffer_size 16k;").unwrap_err().contains("\"uwsgi_busy_buffers_size\" must be less than"));
        assert!(pass("uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 2k;").unwrap_err().contains("\"uwsgi_busy_buffers_size\" must be equal to or greater"));
        assert!(pass("uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 16k;").unwrap_err().contains("\"uwsgi_busy_buffers_size\" must be less than"));
        assert!(pass("uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 12k;").is_ok());
        assert!(pass("uwsgi_buffers 4 4k; uwsgi_temp_file_write_size 2k;").unwrap_err().contains("\"uwsgi_temp_file_write_size\" must be equal to or greater"));
        assert!(pass("uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 2k;").unwrap_err().contains("\"uwsgi_max_temp_file_size\" must be equal to zero"));
        assert!(pass("uwsgi_limit_rate x;").unwrap_err().contains("\"uwsgi_limit_rate\" directive invalid value"));
        assert!(pass("uwsgi_buffering x;").is_err() && pass("uwsgi_request_buffering x;").is_err());
        assert!(pass("uwsgi_buffers 4 4k; uwsgi_max_temp_file_size 4k; uwsgi_temp_file_write_size 4k;").is_ok());
    }

    #[test]
    fn scgi_buffers_keep_to_each_other_as_nginx_checks_them() {
        let pass = |set: &str| build_text(&format!("http {{ server {{ location / {{ scgi_pass 127.0.0.1:1; {set} }} }} }}"));
        assert_eq!(pass("scgi_buffers 1 4k;").unwrap_err(), "there must be at least 2 \"scgi_buffers\"");
        assert!(pass("scgi_buffers 2 4k; scgi_busy_buffers_size 4k;").is_ok());
        assert!(pass("scgi_buffer_size 16k;").unwrap_err().contains("\"scgi_busy_buffers_size\" must be less than"));
        assert!(pass("scgi_buffers 4 4k; scgi_temp_file_write_size 2k;").unwrap_err().contains("\"scgi_temp_file_write_size\" must be equal to or greater"));
        assert!(pass("scgi_buffers 4 4k; scgi_max_temp_file_size 2k;").unwrap_err().contains("\"scgi_max_temp_file_size\" must be equal to zero"));
        assert!(pass("scgi_limit_rate x;").unwrap_err().contains("\"scgi_limit_rate\" directive invalid value"));
        assert!(pass("proxy_buffers 1 4k;").is_err() && pass("scgi_buffers 4 4k; scgi_max_temp_file_size 4k;").is_ok());
    }

    #[test]
    fn grpc_ssl_ciphers_set_the_suites_offered_to_the_backend() {
        let c = build_text("http { server { listen 127.0.0.1:8080; grpc_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256; location / { grpc_pass grpcs://127.0.0.1:8081; } location /p/ { proxy_pass https://127.0.0.1:8081; } } }").unwrap();
        let suites = |l: &Level, grpc: bool| { let ssl = if grpc { &l.grpc_ssl } else { &l.proxy_ssl }; ssl.tls.as_ref().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).collect::<Vec<_>>() };
        let (g, p) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!(suites(g, true).last(), Some(&rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
        assert_eq!(suites(g, true).iter().filter(|s| !format!("{s:?}").starts_with("TLS13")).count(), 1);
        assert!(suites(p, false).len() > suites(g, true).len());
        let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_ciphers NOPE; } } }").unwrap_err();
        assert!(e.contains("SSL_CTX_set_cipher_list(\"NOPE\") failed"), "{e}");
        let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_ciphers @SECLEVEL=0; } } }").unwrap_err();
        assert!(e.contains("\"grpc_ssl_ciphers\" value"), "{e}");
        assert!(build_text("http { server { listen 127.0.0.1:8080; location / { grpc_ssl_ciphers NOPE; } } }").is_ok());
    }

    #[test]
    fn uwsgi_ssl_ciphers_set_the_suites_offered_to_the_backend() {
        let c = build_text("http { server { listen 127.0.0.1:8080; uwsgi_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; location / { uwsgi_pass suwsgi://127.0.0.1:8081; } location /p/ { proxy_pass https://127.0.0.1:8081; } } }").unwrap();
        let suites = |ssl: &SslTo| ssl.tls.as_ref().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).filter(|s| !format!("{s:?}").starts_with("TLS13")).collect::<Vec<_>>();
        let (u, p) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!(suites(&u.uwsgi_ssl), [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
        assert!(suites(&p.proxy_ssl).len() > 1);
        let e = build_text("http { server { listen 127.0.0.1:8080; location / { uwsgi_pass suwsgi://127.0.0.1:8081; uwsgi_ssl_ciphers @SECLEVEL=0; } } }").unwrap_err();
        assert!(e.contains("\"uwsgi_ssl_ciphers\" value"), "{e}");
    }

    #[test]
    fn grpc_ssl_settings_are_apart_from_proxy_ssl() {
        let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_verify on; } } }").unwrap_err();
        assert!(e.contains("no grpc_ssl_trusted_certificate for grpc_ssl_verify"), "{e}");
        assert!(build_text("http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; grpc_ssl_verify on; } } }").is_ok());
        let e = build_text("http { server { listen 127.0.0.1:8080; location / { grpc_ssl_verify_depth x; } } }").unwrap_err();
        assert!(e.contains("invalid value \"x\" in \"grpc_ssl_verify_depth\" directive"), "{e}");
        let c = build_text("http { grpc_ssl_name $host; grpc_ssl_server_name on; server { listen 127.0.0.1:8080; grpc_ssl_certificate $arg_c.crt; grpc_ssl_certificate_key k.key; location / { } } }").unwrap();
        let l = &c.servers[0].level;
        assert!(l.grpc_ssl.name.is_some() && l.grpc_ssl.server_name && l.grpc_ssl.certificate_vars.is_some());
        assert!(l.proxy_ssl.name.is_none() && !l.proxy_ssl.server_name && l.proxy_ssl.certificate_vars.is_none());
        assert_eq!(ssl_to("grpc_ssl_crl"), Some((1, "crl")));
        assert_eq!(ssl_to("proxy_ssl_protocols"), Some((0, "protocols")));
        assert_eq!(ssl_to("uwsgi_ssl_conf_command"), Some((2, "conf_command")));
        assert_eq!(ssl_to("grpc_ssl_ciphers"), Some((1, "ciphers")));
    }

    #[test]
    fn proxy_store_takes_on_off_or_a_path() {
        let c = build_text("http { proxy_store on; proxy_store_access user:rw group:r; server { listen 127.0.0.1:8080; location /a { } location /b { proxy_store off; } location /c { proxy_store /s$uri; proxy_store_access all:r; } } }").unwrap();
        let [a, b, p] = [0, 1, 2].map(|i| &c.servers[0].locations[i].level);
        assert!(matches!(a.proxy_store, Some(None)) && a.proxy_store_access == 0o640);
        assert!(b.proxy_store.is_none());
        assert!(matches!(p.proxy_store, Some(Some(_))) && p.proxy_store_access == 0o604);
        assert!(build_text("http { proxy_store_access user:x; }").is_err());
    }

    #[test]
    fn upstream_ssl_conf_commands_are_kept_per_module_and_replaced_as_a_whole() {
        let c = build_text("http { proxy_ssl_conf_command Options -SessionTicket; uwsgi_ssl_conf_command Certificate c.crt; server { listen 127.0.0.1:8080; \
            location / { proxy_ssl_conf_command PrivateKey k.key; } location /u { } } }").unwrap();
        let (own, inherited) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        assert_eq!(own.proxy_ssl.conf_commands.len(), 1);
        assert!(own.proxy_ssl.conf_commands[0].0 == "PrivateKey" && own.proxy_ssl.conf_commands[0].1.ends_with("/k.key"));
        assert_eq!(inherited.proxy_ssl.conf_commands, [("Options".to_string(), "-SessionTicket".to_string())]);
        assert!(inherited.uwsgi_ssl.conf_commands[0].1.ends_with("/c.crt") && inherited.grpc_ssl.conf_commands.is_empty());
    }

    #[test]
    fn upstream_ssl_conf_commands_are_carried_out_or_refused() {
        let proxied = |commands: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; location / {{ proxy_pass https://127.0.0.1:8443; {commands} }} }} }}"));
        for ok in ["proxy_ssl_conf_command Groups X25519;", "proxy_ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384; proxy_ssl_conf_command CipherString ECDHE-RSA-AES128-GCM-SHA256;",
            "proxy_ssl_conf_command MinProtocol TLSv1.3; proxy_ssl_conf_command Options -SessionTicket;", "proxy_ssl_conf_command Protocol -TLSv1.3;"] {
            assert!(proxied(ok).is_ok(), "{ok}");
        }
        assert_eq!(proxied("proxy_ssl_conf_command Curves nothing;").unwrap_err(), "SSL_CONF_cmd(\"Curves\", \"nothing\") failed");
        assert_eq!(proxied("proxy_ssl_conf_command VerifyMode Peer;").unwrap_err(), "\"VerifyMode\" in \"proxy_ssl_conf_command\" is not implemented by twinx");
        // A module that is not used makes no context, so its commands are not carried out, as in nginx.
        assert!(proxied("grpc_ssl_conf_command VerifyMode Peer;").is_ok());
        let grpc = "http { server { listen 127.0.0.1:8080; location / { grpc_pass grpcs://127.0.0.1:8443; grpc_ssl_conf_command SignatureAlgorithms RSA+SHA256; } } }";
        assert_eq!(build_text(grpc).unwrap_err(), "\"SignatureAlgorithms\" in \"grpc_ssl_conf_command\" is not implemented by twinx");
        let stream = |commands: &str| build_text(&format!("stream {{ server {{ listen 127.0.0.1:8080; proxy_pass 127.0.0.1:8443; proxy_ssl on; {commands} }} }}"));
        assert!(stream("proxy_ssl_conf_command Groups X25519; proxy_ssl_conf_command MaxProtocol TLSv1.2;").is_ok());
        assert!(stream("proxy_ssl_conf_command NumTickets 1;").unwrap_err().starts_with("\"NumTickets\" in \"proxy_ssl_conf_command\" is not implemented by twinx"));
    }

    #[test]
    fn grpc_header_and_connection_directives_are_kept_apart_from_proxy() {
        let c = build_text("http { grpc_hide_header X-A; grpc_ignore_headers X-Accel-Redirect; proxy_bind 127.0.0.3; server { listen 127.0.0.1:8080; \
            location /a { grpc_hide_header X-B; grpc_pass_header X-Accel-Buffering; grpc_bind 127.0.0.2 transparent; grpc_socket_keepalive on; } location /b { } } }").unwrap();
        let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
        assert_eq!((a.grpc_hide_header.clone(), a.grpc_pass_header.clone(), b.grpc_hide_header.clone()), (vec!["x-b".to_string()], vec!["x-accel-buffering".to_string()], vec!["x-a".to_string()]));
        assert!(a.proxy_hide_header.is_empty() && a.proxy_ignore_headers.is_empty() && a.grpc_ignore_headers == ["x-accel-redirect"]);
        assert!(a.grpc_bind.as_ref().is_some_and(|b| b.1) && b.grpc_bind.is_none() && a.grpc_socket_keepalive && !b.grpc_socket_keepalive && !a.proxy_socket_keepalive);
        assert!(build_text("http { grpc_ignore_headers Server; }").is_err());
    }

    #[test]
    fn fastcgi_header_and_store_directives_are_kept_apart_from_proxy() {
        let c = build_text("http { fastcgi_hide_header X-A; fastcgi_ignore_headers X-Accel-Redirect; fastcgi_store_access user:rw all:r; server { listen 127.0.0.1:8080; \
            location /a { fastcgi_hide_header X-B; fastcgi_pass_header X-Accel-Buffering; fastcgi_pass_request_headers off; fastcgi_store on; } location /b { fastcgi_store /s$uri; } } }").unwrap();
        let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
        assert_eq!((a.fastcgi_hide_header.clone(), a.fastcgi_pass_header.clone(), b.fastcgi_hide_header.clone()), (vec!["x-b".to_string()], vec!["x-accel-buffering".to_string()], vec!["x-a".to_string()]));
        assert!(a.proxy_hide_header.is_empty() && a.proxy_ignore_headers.is_empty() && a.proxy_store.is_none());
        assert_eq!((a.fastcgi_ignore_headers.clone(), a.fastcgi_pass_request_headers, b.fastcgi_pass_request_headers), (vec!["x-accel-redirect".to_string()], false, true));
        assert!(matches!(a.fastcgi_store, Some(None)) && matches!(b.fastcgi_store, Some(Some(_))) && a.fastcgi_store_access == 0o604);
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.fastcgi_store_access, 0o600);
        assert!(build_text("http { fastcgi_ignore_headers Server; }").is_err());
    }

    #[test]
    fn ssi_value_length_min_file_chunk_and_recycled_buffers() {
        let c = build_text("http { ssi_value_length 4; ssi_min_file_chunk 1k; server { location / { ssi_ignore_recycled_buffers on; } } }").unwrap();
        let (l, inner) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((l.ssi_value_length, l.ssi_ignore_recycled_buffers, inner.ssi_value_length, inner.ssi_ignore_recycled_buffers), (4, false, 4, true));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.ssi_value_length, 256);
        assert_eq!(build_text("http { ssi_value_length x; }").unwrap_err(), "\"ssi_value_length\" directive invalid value in t.conf:1");
        assert_eq!(build_text("http { ssi_min_file_chunk x; }").unwrap_err(), "\"ssi_min_file_chunk\" directive invalid value in t.conf:1");
    }

    #[test]
    fn uwsgi_cache_takes_its_own_zone_key_validity_and_conditions() {
        let dir = std::env::temp_dir().join(format!("twinx-uwsgi-cache-{}", std::process::id()));
        let c = build_text(&format!("http {{ uwsgi_cache_path {}/u levels=1:2 keys_zone=one:1m; uwsgi_cache_key $uri; uwsgi_cache_bypass $arg_a; uwsgi_cache_bypass $arg_b; server {{ listen 127.0.0.1:8080; \
            location /a {{ uwsgi_pass 127.0.0.1:8081; uwsgi_cache one; uwsgi_cache_valid 200 1m; uwsgi_cache_valid 404 1s; uwsgi_no_cache $arg_n; uwsgi_cache_methods POST; uwsgi_cache_min_uses 2; }} location /b {{ uwsgi_pass 127.0.0.1:8081; }} }} }}", dir.display())).unwrap();
        let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
        assert!(a.uwsgi_cache.is_some() && a.uwsgi_cache_key.is_some() && a.uwsgi_cache_valid.len() == 2 && a.proxy_cache.is_none() && a.scgi_cache.is_none());
        assert_eq!((a.uwsgi_cache_bypass.len(), a.uwsgi_no_cache.len(), a.uwsgi_cache_post, a.uwsgi_cache_min_uses), (2, 1, true, 2));
        assert_eq!((b.uwsgi_cache.is_none(), b.uwsgi_cache_key.is_some(), b.uwsgi_no_cache.len(), b.uwsgi_cache_post, b.uwsgi_cache_min_uses), (true, true, 0, false, 1));
        assert!(build_text("http { server { listen 127.0.0.1:8080; uwsgi_cache two; } }").unwrap_err().contains("\"uwsgi_cache\" zone \"two\" is unknown"));
        assert_eq!(build_text("http { uwsgi_cache_methods PUT; }").unwrap_err(), "invalid value \"PUT\" in t.conf:1");
        assert_eq!(build_text("http { uwsgi_cache_use_stale http_502; }").unwrap_err(), "invalid value \"http_502\" in t.conf:1");
        assert!(build_text("http { uwsgi_cache_use_stale off; uwsgi_cache_revalidate on; uwsgi_cache_lock on; uwsgi_cache_max_range_offset 2; }").is_ok());
        assert!(build_text("http { uwsgi_cache_lock_age x; }").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn scgi_cache_takes_its_own_zone_key_and_validity() {
        let dir = std::env::temp_dir().join(format!("twinx-scgi-cache-{}", std::process::id()));
        let c = build_text(&format!("http {{ scgi_cache_path {} keys_zone=one:1m; scgi_cache_key $uri; server {{ listen 127.0.0.1:8080; \
            location /a {{ scgi_pass 127.0.0.1:8081; scgi_cache one; scgi_cache_valid 200 1m; scgi_buffering off; scgi_request_buffering off; }} location /b {{ scgi_pass 127.0.0.1:8081; }} }} }}", dir.display())).unwrap();
        let [a, b] = [0, 1].map(|i| &c.servers[0].locations[i].level);
        assert!(!a.scgi_request_buffering && b.scgi_request_buffering);
        assert!(a.scgi_cache.is_some() && a.scgi_cache_key.is_some() && a.scgi_cache_valid.len() == 1 && a.proxy_cache.is_none());
        assert!(b.scgi_cache.is_none() && b.scgi_cache_key.is_some() && b.scgi_buffering && !a.scgi_buffering);
        assert!(build_text("http { server { listen 127.0.0.1:8080; scgi_cache two; } }").unwrap_err().contains("\"scgi_cache\" zone \"two\" is unknown"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn secure_link_secret_replaces_and_is_replaced_by_secure_link() {
        let c = build_text("http { server { listen 127.0.0.1:8080; secure_link $arg_h; secure_link_md5 s$uri; \
            location /a { } location /b { secure_link_secret s; location /b/c { } location /b/d { secure_link $arg_x; } } } }").unwrap();
        let link = |l: &Level| l.secure_link.as_ref().map(|s| (s.variable.is_some(), s.md5.is_some(), s.secret.is_some()));
        let a = &c.servers[0].locations[0].level;
        let b = c.servers[0].locations.iter().find(|l| l.level.secure_link.as_ref().is_some_and(|s| s.secret.is_some())).map(|l| &l.level).unwrap();
        assert_eq!(link(a), Some((true, true, false)));
        assert_eq!(link(b), Some((false, false, true)));
        let d = build_text("http { server { listen 127.0.0.1:8080; location /b { secure_link_secret s; location /b/d { secure_link $arg_x; } } } }").unwrap();
        let inner: Vec<_> = d.servers[0].locations.iter().map(|l| link(&l.level)).collect();
        assert!(inner.contains(&Some((true, false, false))));
        assert!(build_text("http { server { listen 127.0.0.1:8080; location / { secure_link $arg_h; secure_link_secret s; } } }").unwrap_err().contains("cannot be mixed"));
    }

    #[test]
    fn scgi_pass_and_its_params() {
        let c = build_text("http { server { listen 127.0.0.1:8080; scgi_param A $uri; scgi_param A2 b; \
            location /a { scgi_pass 127.0.0.1:8081; scgi_pass_request_headers off; } location /b { scgi_pass $arg_b; scgi_param B 1 if_not_empty; } location /c { scgi_pass 127.0.0.1:8081; proxy_pass http://127.0.0.1:8082; } } }").unwrap();
        let [a, b, c] = [0, 1, 2].map(|i| &c.servers[0].locations[i].level);
        assert!(a.scgi && a.proxy.is_some() && !a.scgi_pass_request_headers && a.scgi_param.len() == 2 && a.scgi_pass_request_body);
        assert!(b.scgi && b.proxy.as_ref().unwrap().url.is_some() && b.scgi_param.len() == 1 && b.scgi_param[0].2);
        assert!(!c.scgi);
        assert!(build_text("http { server { listen 127.0.0.1:8080; location / { scgi_pass 127.0.0.1:8081/x; } } }").unwrap_err().contains("invalid host in upstream"));
        assert!(build_text("http { server { listen 127.0.0.1:8080; scgi_param A b if_empty; } }").unwrap_err().contains("invalid parameter \"if_empty\""));
    }

    #[test]
    fn uwsgi_pass_takes_uwsgi_and_suwsgi_addresses() {
        let c = build_text("http { server { listen 127.0.0.1:8080; uwsgi_param A $uri; uwsgi_modifier1 5; \
            location /a { uwsgi_pass suwsgi://127.0.0.1:8081; uwsgi_pass_request_headers off; } location /b { uwsgi_pass 127.0.0.1:8081; uwsgi_param B 1 if_not_empty; } location /c { uwsgi_pass uwsgi://127.0.0.1:8081; proxy_pass http://127.0.0.1:8082; } } }").unwrap();
        let [a, b, p] = [0, 1, 2].map(|i| &c.servers[0].locations[i].level);
        assert!(a.uwsgi && a.proxy.as_ref().unwrap().ssl && !a.uwsgi_pass_request_headers && a.uwsgi_param.len() == 1 && a.uwsgi_modifier == [5, 0]);
        assert!(b.uwsgi && !b.proxy.as_ref().unwrap().ssl && b.uwsgi_pass_request_headers && b.uwsgi_param.len() == 1 && b.uwsgi_param[0].2);
        assert!(!p.uwsgi && !p.grpc);
        assert!(build_text("http { server { listen 127.0.0.1:8080; location / { uwsgi_pass uwsgi://127.0.0.1:8081/x; } } }").unwrap_err().contains("invalid host in upstream"));
        assert!(build_text("http { server { listen 127.0.0.1:8080; uwsgi_param A b if_empty; } }").unwrap_err().contains("invalid parameter \"if_empty\""));
        assert!(build_text("http { server { listen 127.0.0.1:8080; uwsgi_modifier1 x; } }").is_err());
    }

    #[test]
    fn proxy_ssl_verify() {
        let e = build_text("http { proxy_ssl_verify on; server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; } } }").unwrap_err();
        assert!(e.contains("no proxy_ssl_trusted_certificate for proxy_ssl_verify"), "{e}");
        let e = build_text("http { server { listen 127.0.0.1:8080; location / { proxy_ssl_verify_depth x; } } }").unwrap_err();
        assert!(e.contains("invalid value \"x\" in \"proxy_ssl_verify_depth\" directive"), "{e}");
        let c = build_text("http { proxy_ssl_verify on; proxy_ssl_name $host; server { listen 127.0.0.1:8080; location / { proxy_ssl_verify_depth 2; } } }").unwrap();
        assert!(c.servers[0].level.proxy_ssl.verify && c.servers[0].level.proxy_ssl.name.is_some());
    }

    #[test]
    fn ssl_certificates_of_a_level_replace_those_inherited() {
        let c = build_text("http { ssl_certificate_compression on; ssl_certificate a$ssl_server_name.crt; ssl_certificate_key a$ssl_server_name.key; server { listen 127.0.0.1:8080; ssl_certificate b$ssl_server_name.crt; ssl_certificate_key b$ssl_server_name.key; ssl_certificate c$ssl_server_name.crt; ssl_certificate_key c$ssl_server_name.key; ssl_certificate_compression off; } server { listen 127.0.0.1:8081; } }").unwrap();
        let names = |files: &[PathBuf]| files.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>();
        let (own, inherited) = (&c.servers[0].level, &c.servers[1].level);
        assert_eq!((names(&own.ssl_certificate), names(&own.ssl_certificate_key)), (vec!["b$ssl_server_name.crt".to_string(), "c$ssl_server_name.crt".into()], vec!["b$ssl_server_name.key".to_string(), "c$ssl_server_name.key".into()]));
        assert_eq!(names(&inherited.ssl_certificate), ["a$ssl_server_name.crt"]);
        assert_eq!((own.ssl_certificate_compression, inherited.ssl_certificate_compression), (false, true));
        assert!(c.servers.iter().all(|s| s.tls.is_some()));
    }

    #[test]
    fn proxy_ssl_certificate_cache() {
        assert!(cert_cache("proxy_ssl_certificate_cache", &["off".into()]).unwrap().is_none());
        assert!(cert_cache("proxy_ssl_certificate_cache", &["max=4".into(), "inactive=1s".into(), "valid=2s".into()]).unwrap().is_some());
        assert_eq!(cert_cache("proxy_ssl_certificate_cache", &["valid=2s".into()]).unwrap_err(), "\"proxy_ssl_certificate_cache\" must have the \"max\" parameter");
        assert_eq!(cert_cache("ssl_certificate_cache", &[]).unwrap_err(), "\"ssl_certificate_cache\" must have the \"max\" parameter");
        assert_eq!(cert_cache("proxy_ssl_certificate_cache", &["max=0".into()]).unwrap_err(), "invalid parameter \"max=0\"");
        assert_eq!(cert_cache("proxy_ssl_certificate_cache", &["size=1".into()]).unwrap_err(), "invalid parameter \"size=1\"");
        let c = build_text("http { server { listen 127.0.0.1:8080; proxy_ssl_certificate $arg_c.crt; proxy_ssl_certificate_key k.key; location / { } } }").unwrap();
        assert!(c.servers[0].level.proxy_ssl.certificate_vars.is_some());
        let c = build_text("http { server { listen 127.0.0.1:8080; proxy_ssl_certificate \"\"; proxy_ssl_certificate_key \"\"; location / { } } }").unwrap();
        assert!(c.servers[0].level.proxy_ssl.certificate_vars.is_none());
    }

    #[test]
    fn ssl_protocols() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(protocols(&args(&["TLSv1", "TLSv1.2"])).unwrap(), [true, false]);
        assert_eq!(protocols(&args(&["tlsv1.3"])).unwrap(), [false, true]);
        assert_eq!(protocols(&args(&["TLSv1.4"])).unwrap_err(), "invalid value \"TLSv1.4\"");
        // As nginx: each ssl_protocols at a level adds to the earlier ones, and a protocol named
        // again only warns.
        let c = build_text("events { } http { ssl_protocols TLSv1.2 tlsv1.2; server { ssl_protocols TLSv1; ssl_protocols TLSv1.3 TLSv1; } }").unwrap();
        assert_eq!(c.warnings, ["duplicate value \"tlsv1.2\" in t.conf:1", "duplicate value \"TLSv1\" in t.conf:1"]);
        assert_eq!(c.servers[0].level.ssl_protocols, [false, true]);
        let c = build_text("events { } stream { ssl_protocols TLSv1.2; server { listen 127.0.0.1:8443; ssl_protocols TLSv1.3; ssl_protocols TLSv1.2 TLSv1.3; return x; } }").unwrap();
        assert_eq!(c.warnings, ["duplicate value \"TLSv1.3\" in t.conf:1"]);
        let c = build_text("events { } mail { ssl_protocols TLSv1.2 TLSv1.2; }").unwrap();
        assert_eq!(c.warnings, ["duplicate value \"TLSv1.2\" in t.conf:1"]);
        assert_eq!(build_text("events { } stream { ssl_protocols TLSv1.2; ssl_protocols x; }").unwrap_err(), "invalid value \"x\" in t.conf:1");
        let c = build_text("http { ssl_protocols TLSv1.2; server { listen 127.0.0.1:8080; } }").unwrap();
        assert_eq!(c.servers[0].level.ssl_protocols, [true, false]);
    }

    #[test]
    fn upstream_ssl_protocols_add_up_and_warn_as_nginx_does() {
        // proxy_ssl_protocols, grpc_ssl_protocols and uwsgi_ssl_protocols are bitmasks too: each
        // one at a level adds to the earlier ones, a protocol named again only warns.
        for m in ["proxy", "grpc", "uwsgi"] {
            let c = build_text(&format!("events {{ }} http {{ server {{ location / {{ {m}_ssl_protocols TLSv1.2; {m}_ssl_protocols TLSv1.3 tlsv1.2; }} }} }}")).unwrap();
            assert_eq!(c.warnings, ["duplicate value \"tlsv1.2\" in t.conf:1"], "{m}");
            let l = &c.servers[0].locations[0].level;
            assert_eq!([&l.proxy_ssl, &l.grpc_ssl, &l.uwsgi_ssl][["proxy", "grpc", "uwsgi"].iter().position(|n| *n == m).unwrap()].protocols, [true, true], "{m}");
            // A lower level starts again from nothing.
            let c = build_text(&format!("events {{ }} http {{ {m}_ssl_protocols TLSv1.2; server {{ location / {{ {m}_ssl_protocols TLSv1.3; }} }} }}")).unwrap();
            assert!(c.warnings.is_empty(), "{m}");
            assert_eq!(build_text(&format!("http {{ {m}_ssl_protocols TLSv1.2; {m}_ssl_protocols x; }}")).unwrap_err(), "invalid value \"x\" in t.conf:1");
        }
        let c = build_text("events { } stream { proxy_ssl_protocols TLSv1.3; server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:9001; proxy_ssl on; proxy_ssl_protocols TLSv1.2; proxy_ssl_protocols TLSv1.2 TLSv1; } }").unwrap();
        assert_eq!(c.warnings, ["duplicate value \"TLSv1.2\" in t.conf:1"]);
        assert_eq!(c.stream[0].proxy_ssl_protocols, [true, false]);
    }

    #[test]
    fn upstream_ssl_protocols_twinx_cannot_speak_are_refused_only_where_used() {
        // nginx makes no context where the module is not used: only TLS 1.0 there still warns (#1046).
        for m in ["proxy", "grpc", "uwsgi"] {
            let c = build_text(&format!("events {{ }} http {{ server {{ location / {{ {m}_ssl_protocols TLSv1; {m}_ssl_protocols TLSv1; }} }} }}")).unwrap();
            assert_eq!(c.warnings, ["duplicate value \"TLSv1\" in t.conf:1"], "{m}");
        }
        // A lower level that uses it makes it again, and is refused.
        assert!(build_text("events { } http { server { location / { proxy_ssl_protocols TLSv1; location /a { proxy_pass https://127.0.0.1:8081; } } } }").is_err());
    }

    #[test]
    fn ssl_session_timeout_invalid_value_is_told_as_nginx_does() {
        for conf in ["http { ssl_session_timeout x; }", "http { server { ssl_session_timeout -1; } }", "mail { auth_http 127.0.0.1:80; ssl_session_timeout x; }", "mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtp; ssl_session_timeout 1y1x; } }"] {
            assert_eq!(build_text(conf).unwrap_err(), "\"ssl_session_timeout\" directive invalid value in t.conf:1", "{conf}");
        }
    }

    #[test]
    fn reset_timedout_connection() {
        let c = build_text("http { reset_timedout_connection on; server { location /a { reset_timedout_connection off; } location /b { } } server { } }").unwrap();
        let (s, l) = (&c.servers[0], &c.servers[0].locations);
        assert_eq!((s.level.reset_timedout_connection, l[0].level.reset_timedout_connection, l[1].level.reset_timedout_connection, c.servers[1].level.reset_timedout_connection), (true, false, true, true));
        assert!(!build_text("http { server { } }").unwrap().servers[0].level.reset_timedout_connection);
    }

    #[test]
    fn lingering_close() {
        let c = build_text("http { lingering_close always; server { location /a { lingering_close on; } location /b { } } server { lingering_close off; } }").unwrap();
        let l = &c.servers[0].locations;
        assert_eq!((l[0].level.lingering_close, l[1].level.lingering_close, c.servers[1].level.lingering_close), (Some(false), Some(true), None));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.lingering_close, Some(false));
        assert_eq!(build_text("http { lingering_close yes; }").unwrap_err(), "invalid value \"yes\" in \"lingering_close\" directive, it must be \"off\", \"on\" or \"always\" in t.conf:1");
    }

    #[test]
    fn sendfile() {
        let of = |text: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {text} }} }}")).map(|c| { let l = c.servers[0].level.clone(); (l.sendfile, l.sendfile_max_chunk, l.tcp_nopush, l.tcp_nodelay) });
        assert_eq!(of(""), Ok((false, 2 << 20, false, true)));
        assert_eq!(of("sendfile on; sendfile_max_chunk 0; tcp_nopush ON; tcp_nodelay off;"), Ok((true, 0, true, false)));
        for (text, error) in [
            ("sendfile_max_chunk x;", "\"sendfile_max_chunk\" directive invalid value"),
            ("sendfile_max_chunk 1g;", "\"sendfile_max_chunk\" directive invalid value"),
            ("tcp_nopush 1;", "invalid value \"1\" in \"tcp_nopush\" directive, it must be \"on\" or \"off\""),
            ("tcp_nodelay on; tcp_nodelay on;", "\"tcp_nodelay\" directive is duplicate"),
            ("sendfile_max_chunk 1; sendfile_max_chunk 1;", "\"sendfile_max_chunk\" directive is duplicate"),
            ("location / { if ($args) { sendfile_max_chunk 1; } }", "\"sendfile_max_chunk\" directive is not allowed here"),
            ("location / { if ($args) { tcp_nopush on; } }", "\"tcp_nopush\" directive is not allowed here"),
        ] {
            assert!(of(text).unwrap_err().starts_with(error), "{text} {:?}", of(text));
        }
        assert!(of("location / { if ($args) { sendfile on; } }").is_ok());
        assert!(of("postpone_output 0; location / { postpone_output 2k; }").is_ok());
        let postpone = |text: &str| build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; {text} }} }}")).unwrap().servers[0].level.postpone_output;
        assert_eq!((postpone(""), postpone("postpone_output 0;"), postpone("postpone_output 2k;")), (1460, 0, 2048));
        for (text, error) in [
            ("postpone_output x;", "\"postpone_output\" directive invalid value"),
            ("postpone_output 1; postpone_output 1;", "\"postpone_output\" directive is duplicate"),
            ("location / { if ($args) { postpone_output 1; } }", "\"postpone_output\" directive is not allowed here"),
        ] {
            assert!(of(text).unwrap_err().starts_with(error), "{text} {:?}", of(text));
        }
    }

    #[test]
    fn send_timeout() {
        let c = build_text("http { send_timeout 2s; server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8081; send_timeout 0; } }").unwrap();
        assert_eq!((c.servers[0].level.send_timeout, c.servers[1].level.send_timeout), (Duration::from_secs(2), Duration::ZERO));
        assert_eq!(build_text("http { }").unwrap().servers.first().map(|s| s.level.send_timeout), None);
    }

    #[test]
    fn ssl_stapling() {
        let c = build_text("http { ssl_stapling on; ssl_stapling_verify on; ssl_stapling_responder http://127.0.0.1:8081/; server { ssl_stapling_file resp.der; } }").unwrap();
        let l = &c.servers[0].level;
        assert_eq!((l.ssl_stapling, l.ssl_stapling_verify, l.ssl_stapling_responder.as_deref()), (true, true, Some("http://127.0.0.1:8081/")));
        assert!(l.ssl_stapling_file.as_ref().unwrap().ends_with("resp.der"));
        assert!(build_text("http { ssl_stapling_responder https://a; }").is_ok());
    }

    #[test]
    fn ssl_ocsp() {
        let c = build_text("http { ssl_ocsp leaf; ssl_ocsp_responder http://127.0.0.1:8080/x; ssl_ocsp_cache shared:OCSP:1m; ssl_verify_client optional_no_ca; server { listen 127.0.0.1:8080; ssl_ocsp_cache off; } }").unwrap();
        let level = &c.servers[0].level;
        assert_eq!((level.ssl_ocsp, level.ssl_ocsp_responder.as_deref(), level.ssl_ocsp_cache.as_deref(), level.ssl_verify_client), (Some(true), Some("http://127.0.0.1:8080/x"), None, 3));
        assert_eq!(ocsp_cache("shared:OCSP:1m"), Ok(Some("OCSP".to_string())));
        assert_eq!(ocsp_cache("shared::1m"), Err("invalid value \"shared::1m\"".to_string()));
        assert!(build_text("http { ssl_ocsp yes; }").unwrap_err().starts_with("invalid value \"yes\" in \"ssl_ocsp\" directive"));
        // Like nginx, the URL is read only for a server that does TLS with "ssl_ocsp" on.
        for text in ["http { ssl_ocsp_responder 1; }", "http { server { listen 127.0.0.1:8080; ssl_ocsp_responder 1; } }", "http { ssl_ocsp on; ssl_ocsp_responder 1; server { listen 127.0.0.1:8080; } }"] { assert!(build_text(text).is_ok(), "{text}") }
        let text = "http { ssl_ocsp on; ssl_ocsp_responder https://a; server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; } }";
        assert!(build_text(text).unwrap_err().starts_with("invalid URL prefix in OCSP responder \"https://a\""));
    }

    #[test]
    fn ssl_session_ticket_keys_replace_those_inherited() {
        let c = build_text("http { ssl_session_ticket_key a; ssl_session_ticket_key b; server { } server { ssl_session_ticket_key c; } }").unwrap();
        let names = |i: usize| c.servers[i].level.ssl_session_ticket_key.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>();
        assert_eq!((names(0), names(1)), (vec!["a".to_string(), "b".to_string()], vec!["c".to_string()]));
    }

    #[test]
    fn ssl_ciphers_of_only_dhe_suites_are_refused_without_tls13() {
        // rustls has no DHE suite: with TLS 1.3 off nothing is left, so the list is refused; with
        // it on, as nginx always offers the TLS 1.3 suites, twinx offers those alone.
        let tls = "listen 127.0.0.1:8443 ssl; ssl_reject_handshake on;";
        let refused = |at: &str| format!("\"ssl_ciphers\" allowing only DHE cipher suites is not implemented by twinx in t.conf:{at}");
        assert_eq!(build_text(&format!("http {{ ssl_protocols TLSv1.2;\nserver {{ {tls}\nssl_ciphers DHE-RSA-AES128-GCM-SHA256; }} }}")).unwrap_err(), refused("3"));
        assert_eq!(build_text(&format!("http {{ ssl_protocols TLSv1.2;\nssl_ciphers kDHE;\nserver {{ {tls} }} }}")).unwrap_err(), refused("2"));
        for text in [format!("http {{ ssl_ciphers DHE; server {{ {tls} }} }}"), format!("http {{ ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers DHE-RSA-AES128-GCM-SHA256; server {{ {tls} }} }}"), "http { ssl_protocols TLSv1.2; ssl_ciphers DHE; server { listen 127.0.0.1:8080; } }".to_string()] {
            assert!(build_text(&text).is_ok(), "{text}");
        }
    }

    #[test]
    fn ssl_session_ticket_keys_with_early_data_are_refused() {
        let tls = "listen 127.0.0.1:8443 ssl; ssl_reject_handshake on;";
        let refused = |at: &str| format!("\"ssl_session_ticket_key\" with \"ssl_early_data on\" is not implemented by twinx in t.conf:{at}");
        // Both inherited from http: the server is named; one in the server: that directive is.
        assert_eq!(build_text(&format!("http {{ ssl_session_ticket_key k; ssl_early_data on;\nserver {{ {tls} }} }}")).unwrap_err(), refused("2"));
        assert_eq!(build_text(&format!("http {{ ssl_session_ticket_key k;\nserver {{ {tls}\nssl_early_data on; }} }}")).unwrap_err(), refused("3"));
        assert_eq!(build_text(&format!("http {{ ssl_early_data on;\nserver {{ {tls}\nssl_session_ticket_key k; }} }}")).unwrap_err(), refused("3"));
        // No tickets, early data off where the server is, or no TLS in the server: nothing is dropped.
        for text in [format!("http {{ ssl_session_ticket_key k; ssl_early_data on; ssl_session_tickets off; server {{ {tls} }} }}"), format!("http {{ ssl_session_ticket_key k; ssl_early_data on; server {{ {tls} ssl_early_data off; }} }}"), "http { ssl_session_ticket_key k; ssl_early_data on; server { listen 127.0.0.1:8080; } }".to_string()] {
            assert!(build_text(&text).is_ok(), "{text}");
        }
    }

    #[test]
    fn ssl_conf_commands() {
        // nginx applies them only to a server that does TLS.
        for text in ["http { ssl_conf_command 1 1; }", "http { server { listen 127.0.0.1:8080; ssl_conf_command 1 1; } }"] { assert!(build_text(text).is_ok(), "{text}") }
        let text = "http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; ssl_conf_command 1 1; } }";
        assert!(build_text(text).unwrap_err().starts_with("SSL_CONF_cmd(\"1\", \"1\") failed"));
        let mut options = crate::tls::Options { verify: false, sessions: crate::tls::Sessions::default(), compress: false, ciphers: None, protocols: [true, true], prefer: true, curves: None, crl: None, depth: 1, ocsp: None, ticket_keys: Vec::new(), stapling: None, client_ca: None, tls13: None };
        let commands = |c: &[(&str, &str)]| c.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
        let run = |c: &[(&str, &str)], options: &mut crate::tls::Options| server_conf_commands("ssl_conf_command", &commands(c), options);
        let files = run(&[("Options", "-SessionTicket, -ServerPreference"), ("Certificate", "/c.crt"), ("PrivateKey", "/c.key")], &mut options).unwrap();
        assert!(!options.sessions.tickets && !options.prefer);
        assert_eq!(files, [vec![PathBuf::from("/c.crt")], vec![PathBuf::from("/c.key")]]);
        run(&[("Options", "SessionTicket,ServerPreference,KTLS")], &mut options).unwrap();
        assert!(options.sessions.tickets && options.prefer);
        run(&[("options", "-sessionticket, ktls,-Ktls,-Compression")], &mut options).unwrap();
        assert!(!options.sessions.tickets);
        let refused = |what: &str| format!("{what} in \"ssl_conf_command\" is not implemented by twinx");
        // OpenSSL does not know these: they fail as in nginx.
        for (name, value) in [("Options", "KTLS,"), ("Options", "Nothing"), ("Protocol", "TLSv1.4"), ("MinProtocol", "tlsv1.2"), ("Groups", "nothing"), ("Ciphersuites", "TLS_NOTHING"), ("CipherString", "NOTHING"), ("Nothing", "1")] {
            assert_eq!(run(&[(name, value)], &mut options).unwrap_err(), format!("SSL_CONF_cmd(\"{name}\", \"{value}\") failed"));
        }
        // OpenSSL takes these, twinx does not carry them out: refused, never dropped.
        for ((name, value), what) in [(("Options", "Bugs"), "\"Options Bugs\""), (("Options", "-NoRenegotiation"), "\"Options -NoRenegotiation\""), (("Options", "Compression"), "\"Options Compression\""),
            (("Protocol", "TLSv1.1"), "\"Protocol TLSv1.1\""), (("Protocol", "ALL"), "\"Protocol ALL\""), (("Ciphersuites", "TLS_AES_128_CCM_SHA256"), "\"Ciphersuites TLS_AES_128_CCM_SHA256\""),
            (("SignatureAlgorithms", "RSA+SHA256"), "\"SignatureAlgorithms\""), (("numtickets", "4"), "\"NumTickets\""), (("VerifyCAFile", "/ca.crt"), "\"VerifyCAFile\"")] {
            assert_eq!(run(&[(name, value)], &mut options).unwrap_err(), refused(what), "{name} {value}");
        }
        let fresh = || crate::tls::Options { protocols: [true, true], ..options.clone() };
        let protocols = |c: &[(&str, &str)]| { let mut o = fresh(); run(c, &mut o).map(|_| o.protocols) };
        assert_eq!(protocols(&[("MinProtocol", "TLSv1.3")]), Ok([false, true]));
        assert_eq!(protocols(&[("MaxProtocol", "TLSv1.2")]), Ok([true, false]));
        assert_eq!(protocols(&[("MaxProtocol", "TLSv1.1")]), Ok([false, false]));
        assert_eq!(protocols(&[("MinProtocol", "TLSv1.3"), ("MinProtocol", "None")]), Ok([true, true]));
        // The bounds and the protocols on are kept apart, as in OpenSSL.
        assert_eq!(protocols(&[("MinProtocol", "TLSv1.3"), ("Protocol", "TLSv1.2")]), Ok([false, true]));
        assert_eq!(protocols(&[("Protocol", "-ALL,TLSv1.3,-SSLv3")]), Ok([false, true]));
        assert_eq!(protocols(&[("Protocol", "-TLSv1.3"), ("Protocol", "+TLSv1.3")]), Ok([true, true]));
        assert_eq!(protocols(&[("Ciphersuites", "")]), Ok([true, false]));
        let mut o = fresh();
        run(&[("CipherString", "ECDHE-RSA-AES128-GCM-SHA256"), ("Groups", "X25519:P-256"), ("Ciphersuites", "TLS_CHACHA20_POLY1305_SHA256:TLS_NOTHING:TLS_AES_256_GCM_SHA384")], &mut o).unwrap();
        assert_eq!((o.ciphers.as_deref(), o.curves.as_deref()), (Some("ECDHE-RSA-AES128-GCM-SHA256"), Some("X25519:P-256")));
        let names: Vec<_> = o.tls13.unwrap().iter().map(|s| format!("{:?}", s.suite())).collect();
        assert_eq!(names, ["TLS13_CHACHA20_POLY1305_SHA256", "TLS13_AES_256_GCM_SHA384"]);
        // A refused command stops serving at the server that does TLS, with the directive named.
        let text = "http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; ssl_conf_command RecordPadding 16; } }";
        assert_eq!(build_text(text).unwrap_err(), refused("\"RecordPadding\""));
        let c = build_text("http { ssl_conf_command Options SessionTicket; server { listen 127.0.0.1:8080; ssl_conf_command Certificate c.crt; } }").unwrap();
        let level = &c.servers[0].level;
        assert_eq!(level.ssl_conf_command.len(), 1);
        assert!(level.ssl_conf_command[0].1.ends_with("/c.crt") && level.ssl_conf_command[0].1.len() > "/c.crt".len());
    }

    fn analyzed(text: &str) -> (Result<Config, String>, Vec<String>) {
        let (built, notes) = crate::config::analysis(|| build_text(text));
        (built, notes.iter().map(|n| n.to_string()).collect())
    }

    fn analysis_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id())).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn analysis_knows_a_variable_from_a_skipped_directive() {
        let text = "http {\nmap $http_upgrade $skipped_map_upgrade { default upgrade; '' close; }\ngeo $skipped_geo_inner { default 0; 10.0.0.0/8 1; }\nperl_set $skipped_split 'sub { }';\nserver {\nlisten 127.0.0.1:8080;\nif ($skipped_geo_inner) { return 403; }\nlocation / {\nproxy_set_header Connection $skipped_map_upgrade;\nadd_header X-Variant $skipped_split;\nproxy_pass http://127.0.0.1:8081;\n}\n}\n}\n";
        let (built, notes) = analyzed(text);
        assert!(built.is_ok(), "{built:?}");
        // map and geo are implemented, so they define their variables without a note.
        assert_eq!(notes, [
            "t.conf:4: unknown directive \"perl_set\"",
            "t.conf:4: the value of $skipped_split (\"perl_set\") is not known",
        ]);
    }

    #[test]
    fn analysis_does_not_look_into_the_entries_of_a_data_block() {
        // Entries named like directives twinx does not implement would each be noted if read as directives.
        let text = "http {\nsplit_clients $remote_addr $data_split { 50% gzip_proxied; * accept_mutex; }\nmap $uri $data_map { default 0; gzip_proxied 1; accept_mutex 2; }\nserver { listen 127.0.0.1:8080; add_header X $data_map$data_split; }\n}\n";
        let (built, notes) = analyzed(text);
        assert!(built.is_ok(), "{built:?}");
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn analysis_knows_the_variables_of_nginx_that_twinx_does_not_provide() {
        let text = "http {\nlog_format f '$upstream_cache_etag $grpc_internal_trailers';\nserver {\nlisten 127.0.0.1:8080;\nadd_header X ${upstream_cache_last_modified}.$upstream_cache_etag;\nadd_header Y $grpc_internal_trailers;\n}\n}\n";
        let (built, notes) = analyzed(text);
        assert!(built.is_ok(), "{built:?}");
        // Each once, where it is first used.
        assert_eq!(notes, [
            "t.conf:2: the value of $upstream_cache_etag is not known: twinx does not provide it",
            "t.conf:2: the value of $grpc_internal_trailers is not known: twinx does not provide it",
            "t.conf:5: the value of $upstream_cache_last_modified is not known: twinx does not provide it",
        ]);
        // An unknown variable still stops the reading, as in nginx.
        let (built, _) = analyzed("http { server { listen 127.0.0.1:8080; add_header X $upstream_cache_etag$nope; } }");
        assert!(built.unwrap_err().starts_with("unknown \"nope\" variable"));
        // When serving, nothing changes.
        assert!(build_text("http { server { listen 127.0.0.1:8080; add_header X $upstream_cache_etag; } }").unwrap_err().starts_with("unknown \"upstream_cache_etag\" variable"));
    }

    #[test]
    fn analysis_still_stops_at_an_undefined_variable() {
        let text = "http { perl_set $skipped_defined 'sub { }'; server { listen 127.0.0.1:8080; location / { add_header X $skipped_undefined; } } }";
        let (built, _) = analyzed(text);
        let err = built.unwrap_err();
        assert!(err.starts_with("unknown \"skipped_undefined\" variable"), "{err}");
    }

    #[test]
    fn analysis_reads_the_variable_each_skipped_directive_defines() {
        let names = ["map $a $v1 { }", "geo $a $v2 { }", "geo $v3 { }", "split_clients $a $v4 { }", "perl_set $v5 'sub { }';", "js_set $v6 m.f;", "set_by_lua $v7 'return 1';", "set_by_lua_block $v8 { return 1; }", "set_by_lua_file ${v9} f.lua;", "userid_p3p x;"];
        let parsed = parse(&names.join("\n"), Path::new("t.conf")).unwrap();
        let vars: Vec<Option<&str>> = parsed.iter().map(defined_variable).collect();
        assert_eq!(vars, [None, None, None, None, Some("v5"), Some("v6"), Some("v7"), Some("v8"), Some("v9"), None]);
    }

    #[test]
    fn every_mode_of_sticky_is_implemented() {
        let (built, notes) = analyzed("http { upstream u { server 127.0.0.1:1 route=a; sticky learn create=$a lookup=$b zone=z:1m; } upstream v { server 127.0.0.1:1 route=a; sticky route $arg_r; } }");
        assert!(built.is_ok(), "{built:?}");
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn analysis_skips_what_twinx_does_not_implement() {
        let text = "http {\nperl_set $b 'sub { }';\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nimage_filter_buffer x;\n}\nlocation /p { proxy_pass http://late.invalid; }\n}\n}\nstream { server { listen 1; } }\n";
        let (built, notes) = analyzed(text);
        let config = built.unwrap();
        assert_eq!(config.servers[0].locations.len(), 2);
        assert_eq!(notes, [
            "t.conf:2: unknown directive \"perl_set\"",
            "t.conf:2: the value of $b (\"perl_set\") is not known",
            "t.conf:6: \"image_filter_buffer\" directive is not supported by twinx: it needs libgd",
            "t.conf:8: host \"late.invalid\" not resolved",
        ]);
        // Each is looked for wherever directives are read: in upstream, if and limit_except too.
        let (built, notes) = analyzed("events { } http { upstream u { server 127.0.0.1:8081; perl d; } server { if ($uri) { perl b; } location / { if ($uri) { perl c; } limit_except GET { perl a; } } } }");
        assert!(built.is_ok(), "{built:?}");
        assert_eq!(notes, ["t.conf:1: unknown directive \"perl\""; 4]);
        // Serving still stops at each, as not implemented by twinx, as nginx's blocks and load_module.
        let not_implemented = |n: &str| format!("\"{n}\" directive is not implemented by twinx in t.conf:1");
        assert_eq!(build_text("stream { server { listen 1; return 1; open_log_file_cache off; } }").unwrap_err(), not_implemented("open_log_file_cache"));
        // A name nginx does not have stays unknown.
        assert_eq!(build_text("http { brotli on; }").unwrap_err(), "unknown directive \"brotli\" in t.conf:1");
    }

    #[test]
    fn directives_the_reference_nginx_is_not_built_with_are_unknown() {
        // As the reference nginx answers them, whatever their arguments or context in nginx's source.
        for name in NOT_BUILT {
            let (built, notes) = analyzed(&format!("{name} a b c d;\nevents {{ }}\nhttp {{ server {{ listen 127.0.0.1:8080; }} }}"));
            assert!(built.is_ok(), "{name}: {built:?}");
            assert_eq!(notes, [format!("t.conf:1: unknown directive \"{name}\"")]);
            assert_eq!(build_text(&format!("{name} a;\nevents {{ }}")).unwrap_err(), format!("unknown directive \"{name}\" in t.conf:1"));
        }
        assert_eq!(build_text("http { server { location / { perl Mod::handler; } } }").unwrap_err(), "unknown directive \"perl\" in t.conf:1");
        assert_eq!(build_text("events { kqueue_events 512; }").unwrap_err(), "unknown directive \"kqueue_events\" in t.conf:1");
    }

    #[test]
    fn directives_that_need_what_twinx_lacks_say_what_it_lacks() {
        let cases = [
            ("http { server { location / { xslt_stylesheet a.xslt; } } }", "xslt_stylesheet", "libxslt"),
            ("http { xslt_types text/xml; }", "xslt_types", "libxslt"),
            ("http { xml_entities a.dtd; }", "xml_entities", "libxslt"),
            ("http { server { location / { image_filter resize 10 10; } } }", "image_filter", "libgd"),
            ("http { image_filter_jpeg_quality 75; }", "image_filter_jpeg_quality", "libgd"),
            ("ssl_engine pkcs11;", "ssl_engine", "an OpenSSL ENGINE"),
            ("http { server { ssl_ech_file ech.pem; } }", "ssl_ech_file", "ECH keys"),
        ];
        for (text, name, needs) in cases {
            let message = format!("\"{name}\" directive is not supported by twinx: it needs {needs}");
            assert_eq!(build_text(text).unwrap_err(), format!("{message} in t.conf:1"));
            let (built, notes) = analyzed(text);
            assert!(built.is_ok(), "{name}: {built:?}");
            assert_eq!(notes, [format!("t.conf:1: {message}")]);
        }
        // nginx's own checks still come first.
        assert_eq!(analyzed("http { ssl_engine x; }").0.unwrap_err(), "\"ssl_engine\" directive is not allowed here in t.conf:1");
    }

    #[test]
    fn quic_bpf_is_accepted_as_a_no_op() {
        // Accepted without a stage test, as the user decided in #814.
        let server = "http { server { listen 127.0.0.1:8080; } }";
        for value in ["on", "off"] {
            assert!(build_text(&format!("quic_bpf {value};\n{server}")).is_ok(), "{value}");
            let (built, notes) = analyzed(&format!("quic_bpf {value};\n{server}"));
            assert!(built.is_ok() && notes.is_empty(), "{value}: {built:?} {notes:?}");
        }
        for (text, error) in [
            ("http { quic_bpf on; }", "\"quic_bpf\" directive is not allowed here in t.conf:1"),
            ("quic_bpf yes;", "invalid value \"yes\" in \"quic_bpf\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("quic_bpf;", "invalid number of arguments in \"quic_bpf\" directive in t.conf:1"),
            ("quic_bpf on off;", "invalid number of arguments in \"quic_bpf\" directive in t.conf:1"),
            ("quic_bpf on;\nquic_bpf off;", "\"quic_bpf\" directive is duplicate in t.conf:2"),
        ] {
            assert_eq!(build_text(text).unwrap_err(), error, "{text}");
        }
    }

    #[test]
    fn load_module_is_checked_as_nginx_does_and_loads_nothing() {
        // The files, under the prefix build_text gives: an ELF header is all twinx looks at.
        let dir = analysis_dir("load_module");
        std::fs::create_dir_all(dir.join("modules")).unwrap();
        let elf = [b"\x7fELF".as_slice(), &[0; 60]].concat();
        for name in ["ngx_http_geoip_module.so", "ngx_stream_geoip_module.so", "ngx_http_image_filter_module.so"] {
            std::fs::write(dir.join("modules").join(name), &elf).unwrap();
        }
        std::fs::write(dir.join("short.so"), &elf[..63]).unwrap();
        std::fs::write(dir.join("text.so"), [b'#'; 64]).unwrap();
        let prefix = dir.parent().unwrap();
        // Given before events, which build_text adds first when there is none.
        let server = "events { }\nhttp { server { listen 127.0.0.1:8080; } }";
        let absolute = dir.join("modules/ngx_stream_geoip_module.so").display().to_string();
        // A module twinx lacks is accepted too: loading it has no effect, its directives are still refused.
        for path in ["load_module/modules/ngx_http_geoip_module.so", &absolute, "load_module/modules/ngx_http_image_filter_module.so"] {
            assert!(build_text(&format!("load_module {path};\n{server}")).is_ok(), "{path}");
            let (built, notes) = analyzed(&format!("load_module {path};\n{server}"));
            assert!(built.is_ok(), "{path}: {built:?}");
            assert!(notes.is_empty(), "{notes:?}");
        }
        assert!(build_text(&format!("load_module load_module/modules/ngx_http_geoip_module.so;\nload_module {absolute};\n{server}")).is_ok());
        assert_eq!(build_text("load_module load_module/modules/ngx_http_image_filter_module.so;\nevents { }\nhttp { image_filter_buffer 1m; }").unwrap_err(),
            "\"image_filter_buffer\" directive is not supported by twinx: it needs libgd in t.conf:3");
        let failed = |name: &str, why: &str| {
            let full = prefix.join(name).display().to_string();
            format!("dlopen() \"{full}\" failed ({full}: {why}) in t.conf:1")
        };
        let refused = [
            // A file that is not there fails as in nginx, with glibc's dlerror() text.
            ("load_module load_module/missing.so;\nevents { }".to_string(), failed("load_module/missing.so", "cannot open shared object file: No such file or directory")),
            ("load_module load_module/modules;\nevents { }".to_string(), failed("load_module/modules", "cannot read file data: Is a directory")),
            ("load_module load_module/short.so;\nevents { }".to_string(), failed("load_module/short.so", "file too short")),
            ("load_module load_module/text.so;\nevents { }".to_string(), failed("load_module/text.so", "invalid ELF header")),
            ("load_module load_module/modules/ngx_http_geoip_module.so;\nload_module load_module/../load_module/modules/ngx_http_geoip_module.so;\nevents { }".to_string(), "module \"ngx_http_geoip_module\" is already loaded in t.conf:2".to_string()),
        ];
        for (text, error) in refused {
            assert_eq!(build_text(&text).unwrap_err(), error, "{text}");
            assert_eq!(analyzed(&text).0.unwrap_err(), error, "{text}");
        }
        let refused = [
            ("events { }\nload_module modules/ngx_http_geoip_module.so;", "\"load_module\" directive is specified too late in t.conf:2"),
            ("load_module;\nevents { }", "invalid number of arguments in \"load_module\" directive in t.conf:1"),
            ("load_module a b;\nevents { }", "invalid number of arguments in \"load_module\" directive in t.conf:1"),
            ("http { load_module modules/ngx_http_geoip_module.so; }\nevents { }", "\"load_module\" directive is not allowed here in t.conf:1"),
        ];
        for (text, error) in refused {
            assert_eq!(build_text(text).unwrap_err(), error, "{text}");
            assert_eq!(analyzed(text).0.unwrap_err(), error, "{text}");
        }
    }

    #[test]
    fn analysis_notes_what_a_directive_twinx_has_does_not_implement() {
        // A charset_map to utf-8 is noted, and what follows is still read.
        let text = "http {\ncharset_map koi8-r utf-8 { C0 D18E; }\ncharset_map koi8-r windows-1251 { C0 FE; }\nserver { listen 127.0.0.1:8080; }\n}\nstream { }\n";
        let (built, notes) = analyzed(text);
        assert_eq!(built.unwrap().servers.len(), 1);
        // Skipped directives are noted first, as they are left out before the rest is read.
        assert_eq!(notes, ["t.conf:2: \"charset_map\" to \"utf-8\" is not implemented by twinx"]);
        // So is a "set" of $proxy_host or $proxy_port.
        let (built, notes) = analyzed("http {\nserver {\nset $proxy_host x;\nlocation / { set $proxy_port 1; }\n}\n}");
        assert!(built.is_ok(), "{built:?}");
        assert_eq!(notes, ["t.conf:3: \"set\" of the \"$proxy_host\" variable is not implemented by twinx", "t.conf:4: \"set\" of the \"$proxy_port\" variable is not implemented by twinx"]);
        // What nginx refuses is still refused.
        assert_eq!(analyzed("http { charset_map utf-8 koi8-r { } }").0.unwrap_err(), "\"charset_map\" with \"utf-8\" charset should be given in the second column in t.conf:1");
        // Serving still stops at each.
        assert_eq!(build_text("http { charset_map koi8-r utf-8 { C0 D18E; } }").unwrap_err(), "\"charset_map\" to \"utf-8\" is not implemented by twinx in t.conf:1");
        assert_eq!(build_text("http { server { set $proxy_port 1; } }").unwrap_err(), "\"set\" of the \"$proxy_port\" variable is not implemented by twinx in t.conf:1");
    }

    #[test]
    fn listen_quic_is_a_socket_of_its_own() {
        let (built, notes) = analyzed("http {\nserver {\nlisten 8443;\nlisten 8443 quic;\nserver_name a;\n}\n}\n");
        assert!(notes.is_empty());
        assert_eq!(built.unwrap().servers[0].sockets, [("0.0.0.0:8443".parse().unwrap(), false), ("0.0.0.0:8443".parse().unwrap(), true)]);
        assert_eq!(build_text("http { server { listen 8443 quic; } }").unwrap().servers[0].sockets, [("0.0.0.0:8443".parse().unwrap(), true)]);
    }

    #[test]
    fn listen_setfib_is_refused_as_nginx_on_linux_does() {
        // nginx 1.30.6 on Linux: invalid parameter "setfib=1". Checking refuses it too.
        let want = "invalid parameter \"setfib=1\" in t.conf:1";
        assert_eq!(build_text("http { server { listen 8080 setfib=1; } }").unwrap_err(), want);
        assert_eq!(analyzed("http { server { listen 8080 setfib=1; } }").0.unwrap_err(), want);
        // nginx on Linux accepts accept_filter=, only saying it is ignored.
        let c = build_text("http { server { listen 8080 accept_filter=dataready; } }").unwrap();
        assert_eq!(c.ignored, ["accept filters \"accept_filter=dataready\" are not supported on this platform, ignored in t.conf:1"]);
    }

    #[test]
    fn referer_directives_are_not_allowed_in_http() {
        // As nginx 1.30.6's referer module takes them: in server and location only.
        for d in ["valid_referers none", "referer_hash_max_size 2048", "referer_hash_bucket_size 64"] {
            let name = d.split(' ').next().unwrap();
            assert_eq!(build_text(&format!("http {{ {d}; server {{ }} }}")).unwrap_err(), format!("\"{name}\" directive is not allowed here in t.conf:1"));
            assert!(build_text(&format!("http {{ server {{ {d}; }} }}")).is_ok(), "{d}");
            assert!(build_text(&format!("http {{ server {{ location / {{ {d}; }} }} }}")).is_ok(), "{d}");
        }
    }

    #[test]
    fn types_referer_and_map_hashes() {
        // As nginx 1.30.6 answers on a machine whose cache line is 64 bytes.
        if cacheline() != 64 { return }
        let (e46, e47) = ("e".repeat(46), "e".repeat(47));
        assert!(build_text(&format!("http {{ types {{ a/b {e46}; }} server {{ }} }}")).is_ok());
        assert_eq!(build_text(&format!("http {{ types {{ a/b {e47}; }} server {{ }} }}")).unwrap_err(), "could not build types_hash, you should increase types_hash_bucket_size: 64");
        assert!(build_text(&format!("http {{ types_hash_bucket_size 65; types {{ a/b {e47}; }} server {{ }} }}")).is_ok());
        assert!(build_text(&format!("http {{ types {{ a/b {e47}; }} }}")).is_ok());
        assert_eq!(build_text(&format!("http {{ server {{ location / {{ types {{ a/b {e47}; }} }} }} }}")).unwrap_err(), "could not build types_hash, you should increase types_hash_bucket_size: 64");
        assert!(build_text(&format!("http {{ types_hash_bucket_size 128; server {{ location / {{ types {{ a/b {e47}; }} }} }} }}")).is_ok());
        let referers = |pre: &str, names: &str| build_text(&format!("http {{ server {{ location / {{ {pre} valid_referers none blocked {names}; }} }} }}"));
        let refused = "could not build referer_hash, you should increase referer_hash_bucket_size: 64";
        assert!(referers("", &format!("{e46}/path")).is_ok());
        assert_eq!(referers("", &format!("{e47}/path")).unwrap_err(), refused);
        assert_eq!(referers("", &format!(".{e47}")).unwrap_err(), refused);
        assert!(referers("", &format!("~{e47}")).is_ok());
        // A wildcard is a hash of its labels, each of which must fit.
        assert_eq!(referers("", &format!("*.{e47}")).unwrap_err(), refused);
        assert!(referers("", &format!("*.{e46}.com")).is_ok());
        let c = referers("referer_hash_max_size 1;", "*.a.com *.b.com *.c.com *.d.com").unwrap();
        assert_eq!(c.warnings, ["could not build optimal referer_hash, you should increase either referer_hash_max_size: 1 or referer_hash_bucket_size: 64; ignoring referer_hash_bucket_size"]);
        // Plain numbers, as nginx's ngx_conf_set_num_slot() reads them.
        assert_eq!(referers("referer_hash_bucket_size 1k;", "a").unwrap_err(), "\"referer_hash_bucket_size\" directive invalid number in t.conf:1");
        assert!(referers("referer_hash_bucket_size 128;", &e47).is_ok());
        let c = referers("referer_hash_max_size 1;", "a b c d e f g").unwrap();
        assert_eq!(c.warnings, ["could not build optimal referer_hash, you should increase either referer_hash_max_size: 1 or referer_hash_bucket_size: 64; ignoring referer_hash_bucket_size"]);
        assert!(referers("", "a b c d e f g").unwrap().warnings.is_empty());
        // nginx adds the server names when it merges the levels: all of them, wherever
        // server_name is, or "" for a server without one.
        assert_eq!(build_text(&format!("http {{ server {{ valid_referers server_names; server_name {e47}; }} }}")).unwrap_err(), refused);
        assert_eq!(build_text(&format!("http {{ server {{ location / {{ valid_referers server_names; }} server_name a {e47}; }} }}")).unwrap_err(), refused);
        let c = build_text("http { map_hash_max_size 1; map $uri $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; ~h 8; default 0; } server { } }").unwrap();
        assert_eq!(c.warnings, ["could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size"]);
        assert!(build_text("http { map_hash_max_size 1; map $uri $m { a 1; ~b 2; default 0; } server { } }").unwrap().warnings.is_empty());
    }

    #[test]
    fn proxy_send_lowat_is_ignored_with_a_warning_and_proxy_ssl_ciphers_is_taken() {
        let c = build_text("http { server { location / { proxy_pass http://127.0.0.1:8081; proxy_send_lowat 1k; } } }").unwrap();
        assert_eq!(c.warnings, ["\"proxy_send_lowat\" is not supported, ignored in t.conf:1"]);
        assert!(build_text("http { server { location / { proxy_send_lowat x; } } }").unwrap_err().contains("\"proxy_send_lowat\" directive invalid value"));
        let c = build_text("http { server { location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; } } }").unwrap();
        let suites: Vec<_> = c.servers[0].locations[0].level.proxy_ssl.tls.as_ref().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).filter(|s| !format!("{s:?}").starts_with("TLS13")).collect();
        assert_eq!(suites, [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
        let e = build_text("http { server { location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_ciphers NOPE; } } }").unwrap_err();
        assert!(e.contains("SSL_CTX_set_cipher_list(\"NOPE\") failed"), "{e}");
    }

    #[test]
    fn server_names_hash() {
        // As nginx 1.30.6 answers on a machine whose cache line is 64 bytes.
        if cacheline() != 64 { return }
        let two = |pre: &str, name: &str| build_text(&format!("http {{ {pre} server {{ listen 127.0.0.1:8080; server_name {name}; }} server {{ listen 127.0.0.1:8080; server_name b; }} }}"));
        let refused = "could not build server_names_hash, you should increase server_names_hash_bucket_size: 64";
        let (n46, n47) = ("a".repeat(46), "a".repeat(47));
        assert!(two("", &n46).unwrap().warnings.is_empty());
        assert_eq!(two("", &n47).unwrap_err(), refused);
        // The bucket size is rounded up to the cache line.
        assert_eq!(two("server_names_hash_bucket_size 32;", &n47).unwrap_err(), refused);
        assert!(two("server_names_hash_bucket_size 65;", &"a".repeat(110)).is_ok());
        assert_eq!(two("server_names_hash_bucket_size 65;", &"a".repeat(111)).unwrap_err(), refused.replace("64", "128"));
        // A wildcard name fits when each label does; ".name" is also the exact "name".
        assert!(two("", &format!(".{n46}")).is_ok());
        assert_eq!(two("", &format!(".{n47}")).unwrap_err(), refused);
        assert_eq!(two("", &format!("*.{}", "a".repeat(60))).unwrap_err(), refused);
        assert_eq!(two("", &format!("{n47}.*")).unwrap_err(), refused);
        // Regular expressions are not in the hash.
        assert!(two("", &format!("~^{n47}$")).is_ok());
        // Only an address that two servers listen on has a hash.
        assert!(build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; server_name {n47}; }} }}")).is_ok());
        assert!(build_text(&format!("http {{ server {{ listen 127.0.0.1:8080; server_name {n47}; }} server {{ listen 127.0.0.1:8081; }} }}")).is_ok());
        assert_eq!(two("server_names_hash_max_size 0;", "a").unwrap_err(), "could not build server_names_hash, you should increase server_names_hash_max_size: 0");
        assert_eq!(two("server_names_hash_bucket_size 65536;", "a").unwrap_err(), "could not build server_names_hash, too large server_names_hash_bucket_size: 65536");
        // A hash that cannot keep the bucket size within its maximum size is only a warning.
        let c = two("server_names_hash_max_size 1;", "a c d e f g").unwrap();
        assert_eq!(c.warnings, ["could not build optimal server_names_hash, you should increase either server_names_hash_max_size: 1 or server_names_hash_bucket_size: 64; ignoring server_names_hash_bucket_size"]);
        assert!(two("server_names_hash_max_size 2;", "a c").unwrap().warnings.is_empty());
        assert_eq!(two("server_names_hash_max_size +2;", "a").unwrap_err(), "\"server_names_hash_max_size\" directive invalid number in t.conf:1");
        assert_eq!(two("server_names_hash_bucket_size 1k;", "a").unwrap_err(), "\"server_names_hash_bucket_size\" directive invalid number in t.conf:1");
        // Stream servers on one address have a hash of their names too.
        let stream = |pre: &str, name: &str| build_text(&format!("stream {{ {pre} server {{ listen 127.0.0.1:8090; server_name {name}; return x; }} server {{ listen 127.0.0.1:8090; server_name b; return x; }} }}"));
        assert!(stream("", &n46).is_ok());
        assert_eq!(stream("", &n47).unwrap_err(), refused);
        assert_eq!(stream("server_names_hash_max_size 0;", "a").unwrap_err(), "could not build server_names_hash, you should increase server_names_hash_max_size: 0");
        assert_eq!(stream("server_names_hash_bucket_size 1k;", "a").unwrap_err(), "\"server_names_hash_bucket_size\" directive invalid number in t.conf:1");
    }

    #[test]
    fn hash_init_as_nginx() {
        // As nginx 1.30.6 answers on a machine whose cache line is 64 bytes.
        if cacheline() != 64 { return }
        assert_eq!(hash_init("h", &[Some("a")], 1, 64), Ok(None));
        // A key that nginx counts but leaves out takes no room.
        assert_eq!(hash_init("h", &[Some("a"), None, None, None, None], 1, 64), Ok(None));
        let warned = "could not build optimal h, you should increase either h_max_size: 1 or h_bucket_size: 64; ignoring h_bucket_size";
        assert_eq!(hash_init("h", &[Some("a"), Some("b"), Some("c"), Some("d")], 1, 64), Ok(Some(warned.to_string())));
        // At the maximum size a bucket may not grow past 64k less a cache line.
        let many: Vec<String> = (0..5000).map(|i| format!("k{i}")).collect();
        let keys: Vec<Option<&str>> = many.iter().map(|k| Some(k.as_str())).collect();
        assert_eq!(hash_init("h", &keys, 1, 64).unwrap_err(), "could not build h, you should increase h_max_size: 1");
        let mut wildcards = HashKeys::default();
        ["*.a.com", ".b.com", "www.c.*"].iter().for_each(|k| wildcards.add(k, true));
        assert_eq!(wildcards.exact, ["b.com"]);
        assert_eq!(wildcards.head, [b"com.a.".to_vec(), b"com.b".to_vec()]);
        assert_eq!(wildcards.tail, [b"www.c".to_vec()]);
        let c = build_text("http { proxy_headers_hash_max_size 1; server { } }").unwrap();
        assert!(c.warnings.iter().all(|w| w.starts_with("could not build optimal proxy_headers_hash")) && c.warnings.len() == 2);
        // With proxy_cache on, a second set headers hash: built where the cache is turned on, and
        // shared by the levels that take the set headers of the level around.
        let warned = |text: &str| build_text(&format!("http {{ proxy_cache_path c keys_zone=Z:1m; {text} }}")).unwrap().warnings.len();
        assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_cache Z; server { }"), 3);
        // Without proxy_set_header in the http block, each server builds its own set headers
        // hashes; only the hidden headers hash is shared.
        assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_cache Z; server { } server { }"), 5);
        assert_eq!(warned("proxy_headers_hash_max_size 1; server { proxy_cache Z; } server { proxy_cache Z; }"), 5);
        assert_eq!(warned("proxy_headers_hash_max_size 1; server { } server { proxy_cache Z; } server { proxy_cache Z; }"), 6);
        // With it, the servers share them: the first builds both, as its cache is on.
        assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_set_header X 1; proxy_cache Z; server { } server { }"), 3);
        assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_set_header X 1; server { proxy_cache Z; } server { proxy_cache Z; }"), 3);
        // The first gives back the set headers hash without the cache one, which each later server
        // with the cache on then builds.
        assert_eq!(warned("proxy_headers_hash_max_size 1; proxy_set_header X 1; server { } server { proxy_cache Z; } server { proxy_cache Z; }"), 4);
        // So a later server's sizes count unless the http block has proxy_set_header.
        let second = "server { } server { proxy_headers_hash_max_size 0; }";
        assert_eq!(build_text(&format!("http {{ {second} }}")).unwrap_err(), "could not build proxy_headers_hash, you should increase proxy_headers_hash_max_size: 0");
        assert!(build_text(&format!("http {{ proxy_set_header X 1; {second} }}")).is_ok());
        assert_eq!(warned("server { location / { proxy_headers_hash_max_size 1; proxy_cache Z; } }"), 1);
        assert_eq!(warned("server { location / { proxy_headers_hash_max_size 1; proxy_cache off; } }"), 0);
        assert_eq!(warned("proxy_cache Z; server { location / { proxy_headers_hash_max_size 1; } }"), 0);
        assert_eq!(warned("proxy_cache Z; server { location / { proxy_headers_hash_max_size 1; proxy_store on; } }"), 0);
        assert_eq!(warned("server { proxy_cache Z; location / { proxy_headers_hash_max_size 1; proxy_set_header X 1; } }"), 2);
        assert_eq!(build_text(&format!("http {{ server {{ set ${} 1; }} }}", "v".repeat(47))).unwrap_err(), "could not build variables_hash, you should increase variables_hash_bucket_size: 64");
        assert_eq!(build_text("http { map_hash_bucket_size 1k; }").unwrap_err(), "\"map_hash_bucket_size\" directive invalid number in t.conf:1");
        // The stream block builds its own variables and map hashes with its own sizes.
        assert_eq!(build_text(&format!("stream {{ map $remote_addr ${} {{ default 1; }} }}", "v".repeat(47))).unwrap_err(), "could not build variables_hash, you should increase variables_hash_bucket_size: 64");
        assert_eq!(build_text("stream { variables_hash_max_size 0; }").unwrap_err(), "could not build variables_hash, you should increase variables_hash_max_size: 0");
        assert_eq!(build_text("stream { variables_hash_bucket_size 65536; }").unwrap_err(), "could not build variables_hash, too large variables_hash_bucket_size: 65536");
        assert_eq!(build_text(&format!("stream {{ map $remote_addr $m {{ {} 1; }} }}", "k".repeat(47))).unwrap_err(), "could not build map_hash, you should increase map_hash_bucket_size: 64");
        assert_eq!(build_text("stream { map_hash_max_size 0; map $remote_addr $m { a 1; } }").unwrap_err(), "could not build map_hash, you should increase map_hash_max_size: 0");
        let c = build_text("stream { map_hash_max_size 1; map $remote_addr $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; } }").unwrap();
        assert_eq!(c.warnings, ["could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size"]);
        assert_eq!(build_text("stream { variables_hash_max_size +1; }").unwrap_err(), "\"variables_hash_max_size\" directive invalid number in t.conf:1");
    }

    #[test]
    fn analysis_keeps_what_it_skips_at_each_level() {
        let text = "http {\nfastcgi_param A 1;\nserver {\nfastcgi_param B 2;\nfastcgi_param C 3 if_not_empty;\nfastcgi_index i.php;\nlocation /a {\nfastcgi_param D 4;\nif ($uri) { set $x 1; }\n}\nlocation /b {\nlocation /b/c { }\n}\n}\n}\n";
        let config = analyzed(text).0.unwrap();
        let (s, a, b, c) = (&config.servers[0], &config.servers[0].locations[0].level, &config.servers[0].locations[1].level, &config.servers[0].locations[2].level);
        let at = |l: &Level, name: &str, inherited: bool| {
            let found: Vec<_> = if inherited { l.skipped_inherited(name).collect() } else { l.skipped_here(name).collect() };
            found.iter().map(|s| format!("{} {} {}:{} {}", s.name, s.args.join(" "), s.file, s.line, s.level)).collect::<Vec<_>>()
        };
        // Each is kept with its arguments, file, line and level.
        assert_eq!(at(&s.level, "fastcgi_param", false), ["fastcgi_param B 2 t.conf:4 server", "fastcgi_param C 3 if_not_empty t.conf:5 server"]);
        assert_eq!(at(&s.level, "fastcgi_index", false), ["fastcgi_index i.php t.conf:6 server"]);
        // As nginx merges an array, the inner level's own replace the outer ones, of the same name only.
        assert_eq!(at(a, "fastcgi_param", true), ["fastcgi_param D 4 t.conf:8 location"]);
        assert_eq!(at(a, "fastcgi_index", true), ["fastcgi_index i.php t.conf:6 server"]);
        assert!(at(a, "fastcgi_index", false).is_empty());
        // A level with none of its own inherits the outer ones, through nested locations too.
        assert!(at(b, "fastcgi_param", false).is_empty());
        assert_eq!(at(b, "fastcgi_param", true), at(&s.level, "fastcgi_param", true));
        assert_eq!(at(c, "fastcgi_param", true), at(&s.level, "fastcgi_param", true));
        let http = analyzed("http { fastcgi_param A 1; server { } }").0.unwrap();
        assert_eq!(at(&http.servers[0].level, "fastcgi_param", true), ["fastcgi_param A 1 t.conf:1 http"]);
        // Inside if.
        let Some(Op::If(_, _, inner, _)) = a.script.first() else { panic!("{:?}", a.script) };
        assert_eq!(at(inner, "fastcgi_param", true), ["fastcgi_param D 4 t.conf:8 location"]);
        // Nothing is kept when serving.
        assert!(build_text("http { server { } }").unwrap().servers[0].level.skipped.is_empty());
    }

    #[test]
    fn analysis_refuses_a_skipped_directive_where_nginx_does_not_allow_it() {
        // As nginx 1.30.6 refuses each.
        let refused = |text: &str| analyzed(text).0.unwrap_err();
        assert_eq!(refused("userid_p3p x;\nevents { }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        assert_eq!(refused("events { }\nhttp {\nserver {\nlocation / {\nmap $a $b { }\n}\n}\n}"), "\"map\" directive is not allowed here in t.conf:5");
        assert_eq!(refused("events { userid_p3p x; }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        assert_eq!(refused("events { } http { server { if ($uri) { userid_p3p x; } } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        assert_eq!(refused("events { } http { server { location / { if ($uri) { userid_p3p x; } } } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        assert_eq!(refused("events { } http { server { location / { limit_except GET { userid_p3p x; } } } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        assert_eq!(refused("events { } http { upstream u { server 127.0.0.1:1; userid_p3p x; } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        // Where nginx allows it, it is only noted and left out, inside a skipped block too.
        let (built, notes) = analyzed("events { } stream { upstream u { server 127.0.0.1:1; } server { listen 1; open_log_file_cache off; proxy_pass u; } }");
        assert!(built.is_ok(), "{built:?}");
        assert_eq!(notes, ["t.conf:1: \"open_log_file_cache\" directive is not implemented by twinx"]);
        // Serving is unchanged: it stops at the directive.
        assert_eq!(build_text("stream { server { listen 1; return 1; open_log_file_cache off; } }").unwrap_err(), "\"open_log_file_cache\" directive is not implemented by twinx in t.conf:1");
    }

    #[test]
    fn analysis_reads_stream_and_mail_with_the_table() {
        // As nginx 1.30.6 refuses each, though twinx serves neither.
        let refused = |text: &str| analyzed(text).0.unwrap_err();
        let not_allowed = |name: &str, line: usize| format!("\"{name}\" directive is not allowed here in t.conf:{line}");
        let invalid = |name: &str, line: usize| format!("invalid number of arguments in \"{name}\" directive in t.conf:{line}");
        assert_eq!(refused("events { }\nstream {\nserver {\nlisten 1;\nuserid_p3p x;\n}\n}"), not_allowed("userid_p3p", 5));
        assert_eq!(refused("events { }\nstream {\nuserid_p3p x;\n}"), not_allowed("userid_p3p", 3));
        assert_eq!(refused("events { }\nstream {\nserver {\nlisten 1;\nproxy_timeout;\n}\n}"), invalid("proxy_timeout", 5));
        assert_eq!(refused("events { }\nstream {\nupstream u {\nserver 127.0.0.1:1;\nproxy_timeout 1s;\n}\n}"), not_allowed("proxy_timeout", 5));
        assert_eq!(refused("events { }\nmail {\nserver {\nlisten 1;\nuserid_p3p x;\n}\n}"), not_allowed("userid_p3p", 5));
        assert_eq!(refused("events { }\nmail {\nserver {\nlisten 1;\nprotocol;\n}\n}"), invalid("protocol", 5));
        // A stream directive in http is refused there too.
        assert_eq!(refused("events { }\nhttp {\nproxy_timeout 1s;\n}"), not_allowed("proxy_timeout", 3));
        // Each directive is noted as not implemented, and what comes after is read to the end.
        let text = "events { }\nstream {\nopen_log_file_cache off;\nserver {\nlisten 127.0.0.1:9000;\nproxy_pass 127.0.0.1:9001;\n}\n}\nmail {\nauth_http 127.0.0.1:9002;\nserver {\nlisten 127.0.0.1:2525;\nprotocol smtp;\n}\n}\nhttp { server { listen 127.0.0.1:8080; } }\n";
        let (built, notes) = analyzed(text);
        let built = built.unwrap();
        assert_eq!((built.servers.len(), built.mail.len(), built.stream.len()), (1, 1, 1));
        let noted = |n: &str, line: usize| format!("t.conf:{line}: \"{n}\" directive is not implemented by twinx");
        assert_eq!(notes, [noted("open_log_file_cache", 3)]);
        // One nginx does not have is noted as unknown, as in http.
        let (built, notes) = analyzed("events { } stream { server { listen 1; foo_bar 1; } }");
        assert!(built.is_ok(), "{built:?}");
        assert_eq!(notes.last().unwrap(), "t.conf:1: unknown directive \"foo_bar\", perhaps from a third-party module");
    }

    #[test]
    fn stream_ssl_certificate_with_variables_is_kept_as_pieces_to_load_per_connection() {
        let c = build_text("stream { ssl_session_tickets off; server { listen 9000 ssl; return $ssl_protocol; ssl_certificate $ssl_server_name.crt; ssl_certificate_key k.key; } }").unwrap();
        let (files, prefix) = c.stream[0].cert_vars.clone().unwrap();
        use crate::stream_proxy::Piece::{Text, Var};
        assert_eq!(files, [(vec![Var("ssl_server_name".into()), Text(".crt".into())], vec![Text(prefix.join("k.key").to_string_lossy().into_owned())])]);
        assert!(!c.stream[0].sessions.tickets && c.stream[0].tls.is_some());
        assert!(build_text("stream { server { listen 9000 ssl; return 1; ssl_certificate $nx.crt; ssl_certificate_key k.key; } }").is_err());
    }

    #[test]
    fn stream_ssl_alpn_is_inherited_and_a_protocol_over_255_bytes_is_refused() {
        let c = build_text("stream { ssl_alpn a b; server { listen 9000; return 1; } server { listen 9001; return $ssl_alpn_protocol; ssl_alpn c; } }").unwrap();
        assert_eq!((c.stream[0].alpn.clone(), c.stream[1].alpn.clone()), (vec![b"a".to_vec(), b"b".to_vec()], vec![b"c".to_vec()]));
        let long = "x".repeat(256);
        assert_eq!(build_text(&format!("stream {{ server {{ listen 9000; return 1; ssl_alpn a {long}; }} }}")).unwrap_err(), "\"ssl_alpn\" directive protocol too long in t.conf:1");
    }

    #[test]
    fn stream_ssl_options_and_conf_commands_are_read_and_replaced_as_a_whole() {
        let c = build_text("stream { ssl_protocols TLSv1.2; ssl_prefer_server_ciphers on; ssl_conf_command Options -SessionTicket; server { listen 9000; return 1; ssl_ciphers HIGH; } server { listen 9001; return 1; ssl_conf_command PrivateKey k.key; ssl_conf_command Certificate c.crt; } }").unwrap();
        assert_eq!((c.stream[0].protocols, c.stream[0].prefer, c.stream[0].ciphers.as_ref().map(|c| c.0.as_str())), ([true, false], true, Some("HIGH")));
        assert_eq!(c.stream[0].conf_commands, [("Options".to_string(), "-SessionTicket".to_string())]);
        assert!(c.stream[1].conf_commands.len() == 2 && c.stream[1].conf_commands[1].1.ends_with("/c.crt"));
        assert_eq!(build_text("stream { server { listen 9000; return 1; ssl_protocols TLSv9; } }").unwrap_err(), "invalid value \"TLSv9\" in t.conf:1");
    }

    #[test]
    fn stream_ssl_server_options_are_read_and_checked_as_nginx_does() {
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stream-ssl.crt"), crate::http::tests::CERT).unwrap();
        std::fs::write(dir.join("stream-ssl.key"), crate::http::tests::KEY).unwrap();
        std::fs::write(dir.join("stream-ssl.ticket"), [7u8; 80]).unwrap();
        let tls = "ssl_certificate stream-ssl.crt; ssl_certificate_key stream-ssl.key;";
        let build = |stream: &str, server: &str| build_text(&format!("stream {{ {tls} {stream} server {{ listen 127.0.0.1:9443 ssl; return 1; {server} }} }}"));
        let err = |stream: &str, server: &str| build(stream, server).err().unwrap_or_default();
        // Each is accepted in stream and in a stream server, and the values reach the server's TLS.
        let all = "ssl_certificate_compression on; ssl_ecdh_curve X25519:prime256v1; ssl_session_ticket_key stream-ssl.ticket; ssl_session_timeout 1h;";
        for c in [build(all, "").unwrap(), build("", all).unwrap()] {
            let s = &c.stream[0];
            assert_eq!((s.compress, s.curves.as_deref(), s.ticket_keys.len(), s.sessions.timeout), (true, Some("X25519:prime256v1"), 1, 3600));
            assert!(!s.tls.as_ref().unwrap().config.cert_compressors.is_empty());
        }
        let plain = build("", "").unwrap();
        assert!(plain.stream[0].tls.as_ref().unwrap().config.cert_compressors.is_empty());
        assert_eq!(plain.stream[0].sessions.timeout, 300);
        // OpenSSL's refusals are twinx's too.
        assert_eq!(err("ssl_ecdh_curve nosuch;", ""), "SSL_CTX_set1_curves_list(\"nosuch\") failed");
        assert!(err("", "ssl_session_ticket_key nosuch.key;").starts_with("open() \""), "{}", err("", "ssl_session_ticket_key nosuch.key;"));
        // A server's ticket keys replace those of stream.
        assert!(build("ssl_session_ticket_key nosuch.key;", "ssl_session_ticket_key stream-ssl.ticket;").is_ok());
        // nginx reads the DH parameters, the curves and the keys only for a server that does TLS.
        assert!(err("ssl_dhparam nosuch.pem;", "").starts_with("BIO_new_file(\""));
        assert!(build_text("stream { ssl_dhparam nosuch.pem; ssl_ecdh_curve nosuch; server { listen 127.0.0.1:9000; return 1; } }").is_ok());
        assert_eq!(err("ssl_stapling on;", "ssl_certificate_compression on;"), "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"");
        for (conf, e) in [
            ("ssl_certificate_compression maybe;", "invalid value \"maybe\" in \"ssl_certificate_compression\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("ssl_session_timeout x;", "\"ssl_session_timeout\" directive invalid value in t.conf:1"),
            ("ssl_session_timeout -1;", "\"ssl_session_timeout\" directive invalid value in t.conf:1"),
            ("ssl_dhparam a; ssl_dhparam b;", "\"ssl_dhparam\" directive is duplicate in t.conf:1"),
            ("ssl_ecdh_curve auto; ssl_ecdh_curve auto;", "\"ssl_ecdh_curve\" directive is duplicate in t.conf:1"),
            ("ssl_session_timeout 1; ssl_session_timeout 2;", "\"ssl_session_timeout\" directive is duplicate in t.conf:1"),
            ("ssl_session_timeout 1 2;", "invalid number of arguments in \"ssl_session_timeout\" directive in t.conf:1"),
        ] {
            assert_eq!(err(conf, ""), e, "{conf}");
            assert_eq!(err("", conf), e, "{conf}");
        }
    }

    #[test]
    fn stream_proxy_ssl_ciphers_protocols_and_socket_keepalive_are_read_as_nginx_does() {
        // The versions a client offers: rustls shows them only in its Debug output.
        let versions = |c: &rustls::ClientConfig| { let d = format!("{c:?}"); let v = &d[d.find("versions: [").unwrap()..]; let v = &v[..v.find(']').unwrap()]; (v.contains("TLSv1_2"), v.contains("TLSv1_3")) };
        let build = |stream: &str, server: &str| build_text(&format!("stream {{ {stream} server {{ listen 127.0.0.1:9000; proxy_pass 127.0.0.1:9001; {server} }} }}"));
        let tls12 = |c: &Config| c.stream[0].proxy_ssl.as_ref().unwrap().crypto_provider().cipher_suites.iter().map(|s| s.suite()).filter(|s| !format!("{s:?}").starts_with("TLS13")).collect::<Vec<_>>();
        // Each is accepted in stream and in a stream server, and reaches the upstream TLS client.
        let all = "proxy_ssl on; proxy_ssl_protocols TLSv1.2; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; proxy_socket_keepalive on;";
        for c in [build(all, "").unwrap(), build("", all).unwrap(), build("proxy_ssl_protocols TLSv1.2; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; proxy_socket_keepalive on;", "proxy_ssl on;").unwrap()] {
            let s = &c.stream[0];
            assert!(s.socket_keepalive);
            let client = s.proxy_ssl.as_ref().unwrap();
            assert_eq!(versions(client), (true, false));
            assert_eq!(tls12(&c), [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
        }
        // A server that sets one gets its own client, with what it inherits for the rest.
        let c = build("proxy_ssl on; proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", "proxy_ssl_protocols TLSv1.3;").unwrap();
        let client = c.stream[0].proxy_ssl.as_ref().unwrap();
        assert_eq!(versions(client), (false, true));
        assert_eq!(tls12(&c), [rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]);
        // The defaults: TLSv1.2 and TLSv1.3, nginx's DEFAULT ciphers, no keepalive.
        let c = build("proxy_ssl on;", "").unwrap();
        let client = c.stream[0].proxy_ssl.as_ref().unwrap();
        assert!(versions(client) == (true, true) && !c.stream[0].socket_keepalive);
        assert_eq!(tls12(&c).len(), 6);
        // nginx reads the cipher list only when it proxies over TLS.
        assert!(build("proxy_ssl_ciphers NOPE;", "").is_ok());
        let e = build("proxy_ssl_ciphers NOPE;", "proxy_ssl on;").unwrap_err();
        assert!(e.contains("SSL_CTX_set_cipher_list(\"NOPE\") failed"), "{e}");
        for (conf, e) in [
            ("proxy_socket_keepalive maybe;", "invalid value \"maybe\" in \"proxy_socket_keepalive\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("proxy_socket_keepalive on; proxy_socket_keepalive off;", "\"proxy_socket_keepalive\" directive is duplicate in t.conf:1"),
            ("proxy_ssl_protocols TLSv9;", "invalid value \"TLSv9\" in t.conf:1"),
            ("proxy_ssl_ciphers a; proxy_ssl_ciphers b;", "\"proxy_ssl_ciphers\" directive is duplicate in t.conf:1"),
            ("proxy_ssl_ciphers a b;", "invalid number of arguments in \"proxy_ssl_ciphers\" directive in t.conf:1"),
        ] {
            assert_eq!(build(conf, "").err().unwrap_or_default(), e, "{conf}");
            assert_eq!(build("", conf).err().unwrap_or_default(), e, "{conf}");
        }
    }

    #[test]
    fn stream_ssl_client_verification_is_read_and_checked() {
        let c = build_text("stream { ssl_verify_client on; ssl_verify_depth 2; ssl_client_certificate ca.crt; ssl_ocsp leaf; server { listen 9000; return 1; ssl_ocsp_responder http://127.0.0.1:1; ssl_ocsp_cache off; } }").unwrap();
        let s = &c.stream[0];
        assert_eq!((s.verify, s.verify_depth, s.ocsp, s.ocsp_responder.as_deref(), s.ocsp_cache.as_deref()), (1, 2, Some(true), Some("http://127.0.0.1:1"), None));
        assert!(s.client_certificate.as_ref().is_some_and(|p| p.ends_with("ca.crt")));
        let refused = |text: &str| build_text(&format!("stream {{ server {{ listen 127.0.0.1:9000 ssl; return 1; ssl_certificate c.crt; ssl_certificate_key c.key; {text} }} }}")).unwrap_err();
        assert_eq!(refused("ssl_verify_client on;"), "no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client");
        assert_eq!(refused("ssl_verify_client optional_no_ca; ssl_ocsp on;"), "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"");
        assert_eq!(refused("ssl_verify_client optional_no_ca; ssl_ocsp_responder https://a; ssl_ocsp_cache off; ssl_ocsp yes;"), "invalid value \"yes\" in \"ssl_ocsp\" directive, it must be \"on\", \"off\" or \"leaf\" in t.conf:1");
    }

    #[test]
    fn stream_ssl_certificate_cache_is_inherited_and_turned_off_per_server() {
        let c = build_text("stream { ssl_certificate_cache max=4 valid=1s; server { listen 9000; return 1; } server { listen 9001; return 1; ssl_certificate_cache off; } }").unwrap();
        assert!(c.stream[0].certificate_cache.is_some() && c.stream[1].certificate_cache.is_none());
        assert_eq!(build_text("stream { server { listen 9000; return 1; ssl_certificate_cache inactive=1s; } }").unwrap_err(), "\"ssl_certificate_cache\" must have the \"max\" parameter in t.conf:1");
    }

    #[test]
    fn stream_ssl_password_file_is_inherited_by_a_server_without_one() {
        let c = build_text("stream { ssl_password_file outer; server { listen 9000; return 1; } server { listen 9001; return 1; ssl_password_file inner; } }").unwrap();
        let file = |i: usize| c.stream[i].password_file.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned());
        assert_eq!((file(0), file(1)), (Some("outer".into()), Some("inner".into())));
        assert!(build_text("stream { server { listen 9000; return 1; ssl_password_file; } }").is_err());
    }

    #[test]
    fn stream_split_clients_is_read_into_the_maps_of_every_server() {
        let c = build_text("stream { split_clients $connection $Variant { 51.2% first; 10% second; * third; } server { listen 9000; return $variant; } }").unwrap();
        let splits = &c.stream[0].maps.2;
        assert_eq!(splits.len(), 1);
        assert_eq!((splits[0].0.as_str(), &splits[0].1), ("variant", &vec![crate::stream_proxy::Piece::Var("connection".into())]));
        assert_eq!(splits[0].2.iter().map(|p| p.1.as_str()).collect::<Vec<_>>(), ["first", "second", "third"]);
        assert_eq!(build_text("stream { split_clients $connection v { * a; } server { listen 9000; return 1; } }").unwrap_err(), "invalid variable name \"v\" in t.conf:1");
        assert_eq!(build_text("stream { split_clients $connection $v { 60% a; 50% b; } server { listen 9000; return 1; } }").unwrap_err(), "\"split_clients\" directive percent total is greater than 100% in t.conf:1");
    }

    #[test]
    fn stream_set_is_read_per_server_and_its_variables_are_known_in_every_server() {
        let c = build_text("stream { map 0 $m { default o; } server { listen 9000; return $m:$v; set $v $m; set $M new; } server { listen 9001; return $v; } }").unwrap();
        let var = |n: &str| vec![crate::stream_proxy::Piece::Var(n.into())];
        assert_eq!(c.stream[0].sets, [("v".to_string(), var("m")), ("m".to_string(), vec![crate::stream_proxy::Piece::Text("new".into())])]);
        assert_eq!(c.stream[1].ret, Some(var("v")));
        assert!(c.stream[1].sets.is_empty());
        assert_eq!(build_text("stream { server { listen 9000; return 1; set v 1; } }").unwrap_err(), "invalid variable name \"v\" in t.conf:1");
        assert_eq!(build_text("stream { server { listen 9000; return 1; set $Remote_Addr 1; } }").unwrap_err(), "the duplicate \"Remote_Addr\" variable in t.conf:1");
        assert!(build_text("stream { set $v 1; server { listen 9000; return 1; } }").is_err());
    }

    #[test]
    fn stream_geoip_databases_are_checked_as_nginx_checks_them() {
        let dir = std::env::temp_dir().join(format!("twinx-stream-geoip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let country = dir.join("country.dat");
        std::fs::write(&country, [0; 12]).unwrap();
        let path = country.display();
        let server = "server { listen 9000; return \"$geoip_country_code $geoip_city $geoip_org\"; }";
        let c = build_text(&format!("stream {{ geoip_country {path}; {server} }}")).unwrap();
        assert!(c.stream[0].ret.as_ref().unwrap().iter().any(|p| *p == crate::stream_proxy::Piece::Var("geoip_country_code".into())));
        assert!(build_text(&format!("stream {{ geoip_country {path} utf8; {server} }}")).is_ok());
        let missing = dir.join("missing.dat");
        let cases = [
            (format!("stream {{ geoip_country {}; {server} }}", missing.display()), format!("GeoIP_open(\"{}\") failed in t.conf:1", missing.display())),
            (format!("stream {{ geoip_country {path} latin1; {server} }}"), "invalid parameter \"latin1\" in t.conf:1".to_string()),
            (format!("stream {{ geoip_city {path}; {server} }}"), format!("invalid GeoIP City database \"{path}\" type:1 in t.conf:1")),
            (format!("stream {{ geoip_org {path}; {server} }}"), format!("invalid GeoIP database \"{path}\" type:1 in t.conf:1")),
            (format!("stream {{ geoip_country {path};\ngeoip_country {path}; {server} }}"), "\"geoip_country\" directive is duplicate in t.conf:2".to_string()),
            (format!("stream {{ server {{ listen 9000; return 1; geoip_country {path}; }} }}"), "\"geoip_country\" directive is not allowed here in t.conf:1".to_string()),
            ("stream { server { listen 9000; return 1; set $geoip_org 1; } }".to_string(), "the duplicate \"geoip_org\" variable in t.conf:1".to_string()),
        ];
        for (text, error) in cases {
            assert_eq!(build_text(&text).unwrap_err(), error, "{text}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stream_servers_take_proxy_buffer_size_and_tcp_nodelay_from_the_stream_block() {
        let c = build_text("stream { proxy_buffer_size 1; tcp_nodelay off; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; tcp_nodelay on; proxy_buffer_size 4k; } }").unwrap();
        assert_eq!((c.stream[0].buffer, c.stream[0].nodelay, c.stream[1].buffer, c.stream[1].nodelay), (1, false, 4096, true));
        let c = build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap();
        assert_eq!((c.stream[0].buffer, c.stream[0].nodelay), (16384, true));
    }

    #[test]
    fn stream_proxy_downstream_and_upstream_buffer_set_proxy_buffer_size_with_a_warning() {
        let c = build_text("stream { proxy_downstream_buffer 1k; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_upstream_buffer 512; } }").unwrap();
        assert_eq!((c.stream[0].buffer, c.stream[1].buffer), (1024, 512));
        assert_eq!(c.warnings, [
            "the \"proxy_downstream_buffer\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in t.conf:1",
            "the \"proxy_upstream_buffer\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in t.conf:1",
        ]);
        assert_eq!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_buffer_size 1k; proxy_upstream_buffer 512; } }").unwrap_err(), "\"proxy_upstream_buffer\" directive is duplicate in t.conf:1");
        assert_eq!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_downstream_buffer 1k; proxy_upstream_buffer 512; } }").unwrap_err(), "\"proxy_upstream_buffer\" directive is duplicate in t.conf:1");
        assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_downstream_buffer x; } }").is_err());
    }

    #[test]
    fn stream_proxy_protocol_and_ssl_handshake_timeouts_default_to_30s_and_60s_and_are_set_per_server() {
        let c = build_text("stream { proxy_protocol_timeout 2s; server { listen 9000 proxy_protocol; return 1; } server { listen 9001; return 1; proxy_protocol_timeout 1s; ssl_handshake_timeout 500ms; } }").unwrap();
        let of = |i: usize| (c.stream[i].proxy_protocol_timeout, c.stream[i].ssl_handshake_timeout);
        assert_eq!((of(0), of(1)), ((Duration::from_secs(2), Duration::from_secs(60)), (Duration::from_secs(1), Duration::from_millis(500))));
        let c = build_text("stream { server { listen 9000; return 1; } }").unwrap();
        assert_eq!((c.stream[0].proxy_protocol_timeout, c.stream[0].ssl_handshake_timeout), (Duration::from_secs(30), Duration::from_secs(60)));
        assert!(build_text("stream { server { listen 9000; return 1; ssl_handshake_timeout x; } }").is_err());
    }

    #[test]
    fn stream_next_upstream_is_on_by_default_and_set_per_server() {
        let c = build_text("stream { upstream u { server 127.0.0.1:9002; } proxy_next_upstream_tries 2; server { listen 9000; proxy_pass u; proxy_next_upstream off; proxy_next_upstream_timeout 3s; } server { listen 9001; proxy_pass u; } }").unwrap();
        let next = |i: usize| (c.stream[i].next_upstream, c.stream[i].next_upstream_tries, c.stream[i].next_upstream_timeout);
        assert_eq!((next(0), next(1)), ((false, 2, Duration::from_secs(3)), (true, 2, Duration::ZERO)));
        assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_next_upstream_tries x; } }").unwrap_err().starts_with("invalid number"));
        let c = build_text("stream { proxy_ssl on; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl off; } }").unwrap();
        assert_eq!((c.stream[0].proxy_ssl.is_some(), c.stream[1].proxy_ssl.is_some()), (true, false));
        let c = build_text("stream { proxy_ssl on; proxy_ssl_session_reuse off; ssl_session_cache builtin; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl_session_reuse on; ssl_session_cache off; } }").unwrap();
        let ssl = |i: usize| (c.stream[i].proxy_ssl.is_some(), c.stream[i].proxy_ssl_reuse, c.stream[i].sessions.cache);
        assert_eq!((ssl(0), ssl(1)), ((true, false, true), (true, true, false)));
        assert!(!Arc::ptr_eq(c.stream[0].proxy_ssl.as_ref().unwrap(), c.stream[1].proxy_ssl.as_ref().unwrap()));
        let c = build_text("stream { proxy_ssl_certificate c.crt; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_password_file p; } }").unwrap();
        assert!(c.stream[0].proxy_ssl.is_none() && c.stream[0].proxy_ssl_files.0 == Some(vec![crate::stream_proxy::Piece::Text("c.crt".into())]) && c.stream[0].proxy_ssl_files.2.is_some());
        let c = build_text("stream { proxy_ssl on; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_server_name on; proxy_ssl_name x${server_port}x; } server { listen 9001; proxy_pass 127.0.0.1:1; } }").unwrap();
        assert!(c.stream[0].proxy_ssl_server_name && c.stream[0].proxy_ssl_name.as_ref().is_some_and(|p| p.len() == 3) && c.stream[0].pass_name.as_deref() == Some("127.0.0.1:1"));
        assert!(!c.stream[1].proxy_ssl_server_name && c.stream[1].proxy_ssl_name.is_none());
        let c = build_text("stream { proxy_ssl on; proxy_ssl_verify on; proxy_ssl_verify_depth 2; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_trusted_certificate t.crt; proxy_ssl_crl c.pem; } }");
        assert!(c.is_err_and(|e| e.contains("t.crt")));
        assert_eq!(build_text("stream { proxy_ssl on; proxy_ssl_verify on; server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap_err(), "no proxy_ssl_trusted_certificate for proxy_ssl_verify");
        let c = build_text("stream { proxy_ssl_verify on; server { listen 9000; proxy_pass 127.0.0.1:1; } }").unwrap();
        assert!(c.stream[0].proxy_ssl.is_none() && c.stream[0].proxy_ssl_verify.0);
        assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_verify_depth x; } }").unwrap_err().starts_with("invalid value \"x\""));
        let c = build_text("stream { server_names_hash_bucket_size 64; server { listen 9000; server_name .a.example.com b; server_name ~^(?<x>c)$; return $x$server_name; } server { listen 9000; server_name ~^C$; return $server_name; } }").unwrap();
        assert!(c.stream[0].server_name == "a.example.com" && c.stream[0].names.len() == 2 && c.stream[0].name_regexes.len() == 1 && c.stream[1].server_name == "~^C$");
        assert!(build_text("stream { server { listen 9000; server_name ~; return x; } }").unwrap_err().starts_with("empty regex in server name"));
        let c = build_text("stream { resolver 127.0.0.1:5353; resolver_timeout 5s; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; resolver off; } }").unwrap();
        assert!(c.stream[0].resolver.is_some() && c.stream[0].resolver_timeout == Duration::from_secs(5) && c.stream[1].resolver.is_none());
        assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; resolver_timeout x; } }").is_err());
        let c = build_text("stream { proxy_ssl_conf_command Options -SessionTicket; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl_conf_command Certificate o.crt; proxy_ssl_conf_command PrivateKey o.key; } }").unwrap();
        assert_eq!(c.stream[0].proxy_ssl_commands, [("Options".to_string(), "-SessionTicket".to_string())]);
        assert!(c.stream[1].proxy_ssl_commands.len() == 2 && c.stream[1].proxy_ssl_commands[0].1.ends_with("/o.crt"));
        assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl on; proxy_ssl_conf_command Certificate /nonexistent/o.crt; proxy_ssl_conf_command PrivateKey /nonexistent/o.key; } }").is_err());
        let c = build_text("stream { proxy_ssl on; proxy_ssl_certificate $ssl_server_name.crt; proxy_ssl_certificate_key $ssl_server_name.key; proxy_ssl_certificate_cache max=4; server { listen 9000; proxy_pass 127.0.0.1:1; } server { listen 9001; proxy_pass 127.0.0.1:1; proxy_ssl_certificate_cache off; } }").unwrap();
        assert!(c.stream[0].proxy_ssl.is_some() && c.stream[0].proxy_ssl_vars.is_some() && c.stream[0].proxy_ssl_cache.is_some());
        assert!(c.stream[1].proxy_ssl_vars.is_some() && c.stream[1].proxy_ssl_cache.is_none());
        assert_eq!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_certificate_cache valid=1s; } }").unwrap_err(), "\"proxy_ssl_certificate_cache\" must have the \"max\" parameter in t.conf:1");
        assert!(build_text("stream { proxy_ssl on; server { listen 9000; proxy_pass 127.0.0.1:1; proxy_ssl_certificate /nonexistent/c.crt; proxy_ssl_certificate_key /nonexistent/c.key; } }").is_err());
        assert!(build_text("stream { server { listen 9000; proxy_pass 127.0.0.1:1; proxy_next_upstream error; } }").unwrap_err().starts_with("invalid value \"error\""));
    }

    #[test]
    fn stream_servers_pass_connections_on() {
        let c = build_text("stream { proxy_protocol on; proxy_timeout 5s; server { listen 127.0.0.1:9000; listen 9001; proxy_pass [::1]:9002; proxy_connect_timeout 1s; } server { listen 127.0.0.1:9003; proxy_pass 127.0.0.1:9004; proxy_protocol off; } }").unwrap();
        let s = &c.stream[0];
        assert_eq!(s.listen, ["127.0.0.1:9000".parse::<SocketAddr>().unwrap(), "0.0.0.0:9001".parse().unwrap()]);
        assert_eq!((s.pass, s.proxy_protocol, s.timeout, s.connect_timeout), (Some("[::1]:9002".parse().unwrap()), true, Duration::from_secs(5), Duration::from_secs(1)));
        assert_eq!((c.stream[1].proxy_protocol, c.stream[1].timeout), (false, Duration::from_secs(5)));
        let err = |t: &str| build_text(t).unwrap_err();
        assert!(build_text("stream { server { listen 127.0.0.1:9000; } }").is_ok());
        assert_eq!(err("stream { server { proxy_pass 127.0.0.1:1; } }"), "no \"listen\" is defined for server in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1; } }"), "\"proxy_pass\" to the upstream \"127.0.0.1\" is not implemented by twinx in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:x; } }"), "invalid port in upstream \"127.0.0.1:x\" in t.conf:1");
        let c = build_text("stream { proxy_responses 1; server { listen 127.0.0.1:9000 udp; listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_requests 2; } }").unwrap();
        assert_eq!((c.stream[0].udp_listen.as_slice(), c.stream[0].listen.as_slice(), c.stream[0].requests, c.stream[0].responses), (&["127.0.0.1:9000".parse::<SocketAddr>().unwrap()][..], &["127.0.0.1:9000".parse::<SocketAddr>().unwrap()][..], 2, Some(1)));
        assert_eq!(err("stream { server { listen 127.0.0.1:9000 udp ssl; proxy_pass 127.0.0.1:1; } }"), "\"ssl\" parameter is incompatible with \"udp\" in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000 udp; listen 127.0.0.1:9000 udp; proxy_pass 127.0.0.1:1; } }"), "duplicate \"127.0.0.1:9000\" address and port pair in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; return $ssl_curve; } }"), "the value of $ssl_curve is not known: twinx does not provide it in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; userid_p3p x; } }"), "\"userid_p3p\" directive is not allowed here in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; } }"), "duplicate \"127.0.0.1:9000\" address and port pair in t.conf:1");
    }

    #[test]
    fn stream_servers_share_addresses_by_name_and_pass_connections_to_listening_ports() {
        let c = build_text("stream { ssl_preread on; server { listen 127.0.0.1:9000; server_name Default *.example.com; pass 127.0.0.1:9001; } server { listen 127.0.0.1:9000; server_name sni; pass unix:/tmp/x; ssl_preread off; } geo $to { default 127.0.0.1:1; } server { listen 127.0.0.1:9002; pass $to; } }").unwrap();
        let text = |p: &str| vec![crate::stream_proxy::Piece::Text(p.into())];
        assert_eq!((&c.stream[0].names, &c.stream[0].pass_to, c.stream[0].preread), (&vec!["default".to_string(), "*.example.com".into()], &Some(text("127.0.0.1:9001")), true));
        assert_eq!((&c.stream[1].pass_to, c.stream[1].preread, &c.stream[1].listen), (&Some(text("unix:/tmp/x")), false, &c.stream[0].listen));
        assert_eq!(c.stream[2].pass_to, Some(vec![crate::stream_proxy::Piece::Var("to".into())]));
        let c = build_text("stream { upstream u { server 127.0.0.1:1; } server { listen 127.0.0.1:9000; proxy_pass $server_port; } }").unwrap();
        assert_eq!((c.stream[0].pass_var.clone(), c.stream[0].groups.len()), (Some(vec![crate::stream_proxy::Piece::Var("server_port".into())]), 1));
        let err = |t: &str| build_text(t).unwrap_err();
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; pass 127.0.0.1; } }"), "invalid address \"127.0.0.1\" in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000 ssl; pass 127.0.0.1:1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
        let c = build_text("stream { ssl_stapling on; ssl_stapling_verify on; server { listen 127.0.0.1:9000; ssl_stapling_responder http://127.0.0.1:1/; ssl_stapling_file r.der; return 1; } server { listen 127.0.0.1:9001; ssl_stapling off; return 1; } }").unwrap();
        assert_eq!(c.stream[0].stapling, (true, crate::tls::Stapling { verify: true, responder: Some("http://127.0.0.1:1/".into()), file: Some(c.stream[0].stapling.1.file.clone().unwrap()) }));
        assert!(c.stream[0].stapling.1.file.as_ref().unwrap().ends_with("r.der"));
        assert_eq!(c.stream[1].stapling, (false, crate::tls::Stapling { verify: true, responder: None, file: None }));
        let c = build_text("stream { server { listen 127.0.0.1:9000; listen 127.0.0.1:9001 proxy_protocol; return 1; } server { listen 127.0.0.1:9000 default_server; listen 127.0.0.1:9001; server_name b; return 1; } }").unwrap();
        assert_eq!((&c.stream[0].defaults, &c.stream[1].defaults), (&vec![], &vec!["127.0.0.1:9000".parse().unwrap()]));
        assert_eq!(c.stream[1].proxy_protocol_listen, ["127.0.0.1:9001".parse().unwrap()]);
        assert_eq!(err("stream { server { listen 127.0.0.1:9000 default_server; return 1; }\nserver { listen 127.0.0.1:9000 default_server; server_name b; return 1; } }"), "a duplicate default server for 127.0.0.1:9000 in t.conf:2");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000 ssl; ssl_reject_handshake on; return 1; }\nserver { listen 127.0.0.1:9000 default_server; server_name b; return 1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
        let c = build_text("stream { server { listen 127.0.0.1:9000 ssl; ssl_reject_handshake on; return 1; }\nserver { listen 127.0.0.1:9000; server_name v; ssl_reject_handshake on; return 1; } }").unwrap();
        assert!(c.stream.iter().all(|s| s.reject_handshake && s.tls.is_none()));
        assert_eq!(err("stream { server { listen 127.0.0.1:9000 ssl; ssl_reject_handshake on; return 1; }\nserver { listen 127.0.0.1:9000; server_name v; return 1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:2");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; return 1; }\nserver { listen 127.0.0.1:9000 ssl; server_name v; return 1; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; pass 127.0.0.1:1; ssl_preread maybe; } }"), "invalid value \"maybe\" in \"ssl_preread\" directive, it must be \"on\" or \"off\" in t.conf:1");
    }

    #[test]
    fn stream_access_rules_are_inherited_unless_a_server_has_its_own() {
        let c = build_text("stream { deny 10.0.0.0/8; server { listen 127.0.0.1:9000; return x; } server { listen 127.0.0.1:9001; return x; allow unix:; deny all; } }").unwrap();
        assert_eq!(c.stream[0].access, [(crate::geo::net("10.0.0.0/8"), false)]);
        assert_eq!(c.stream[1].access, [(crate::geo::net("100::/64"), true), (None, false)]);
        assert_eq!(build_text("stream { server { listen 127.0.0.1:9000; return x; allow 1.2.3; } }").unwrap_err(), "invalid parameter \"1.2.3\" in t.conf:1");
    }

    #[test]
    fn http_access_rules_take_unix_clients_as_nginx_does() {
        let c = build_text("http { server { listen 127.0.0.1:8080; location /au { allow unix:; } location /du { deny unix:; } location /da { deny all; } location /d6 { deny ::/0; } } }").unwrap();
        let level = |i: usize| &c.servers[0].locations[i].level;
        let (unix, lo, six) = (crate::unix::PEER.ip(), std::net::IpAddr::from([127, 0, 0, 1]), "::1".parse().unwrap());
        assert_eq!(level(0).access, [(Some(crate::geo::unix()), true)]);
        assert!(!crate::http::denied(level(0), unix) && !crate::http::denied(level(0), lo));
        assert!(crate::http::denied(level(1), unix) && !crate::http::denied(level(1), lo) && !crate::http::denied(level(1), six));
        assert!(crate::http::denied(level(2), unix) && crate::http::denied(level(2), lo));
        assert!(!crate::http::denied(level(3), unix) && crate::http::denied(level(3), six));
        assert_eq!(build_text("http { server { allow unix:/a; } }").unwrap_err(), "invalid parameter \"unix:/a\" in t.conf:1");
    }

    #[test]
    fn stream_logs_maps_and_rates_are_read() {
        let dir = std::env::temp_dir().join(format!("twinx-stream-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!("stream {{ log_format a $remote_addr:$logme; access_log {0}/all.log a; map $server_port $logme {{ 9001 1; default 0; }} proxy_download_rate 2; \
            server {{ listen 127.0.0.1:9000; return x; access_log off; proxy_upload_rate 1k; }} \
            server {{ listen 127.0.0.1:9001; return x; access_log {0}/gz.log a gzip flush=1s if=$logme; access_log {0}/v_$bytes_sent.log a; }} \
            server {{ listen 127.0.0.1:9002; return $logme; proxy_download_rate $logme; }} }}", dir.display());
        let c = build_text(&text).unwrap();
        let [off, own, inherited] = [&c.stream[0], &c.stream[1], &c.stream[2]];
        assert!(off.logs.is_empty());
        let text = |t: &str| vec![crate::stream_proxy::Piece::Text(t.into())];
        assert_eq!((&off.download_rate, &off.upload_rate, &own.upload_rate), (&text("2"), &text("1024"), &Vec::new()));
        assert_eq!(inherited.download_rate, [crate::stream_proxy::Piece::Var("logme".into())]);
        assert_eq!(own.logs.len(), 2);
        assert_eq!((own.logs[0].gzip, own.logs[0].condition.clone()), (Some(1), Some(vec![crate::stream_proxy::Piece::Var("logme".into())])));
        assert!(matches!(own.logs[1].target, crate::stream_proxy::Target::Path(_)));
        assert!(matches!(inherited.logs[..], [ref l] if matches!(l.target, crate::stream_proxy::Target::File(_))));
        assert!(dir.join("all.log").exists() && dir.join("gz.log").exists());
        assert_eq!(c.stream[0].maps.0.len(), 1);
        let err = |t: &str| build_text(t).unwrap_err();
        assert_eq!(err("stream { server { listen 127.0.0.1:9000; return x; access_log /dev/null nosuch; } }"), "unknown log format \"nosuch\" in t.conf:1");
        assert_eq!(err("stream { log_format a x; log_format a y; }"), "duplicate \"log_format\" name \"a\" in t.conf:1");
        assert_eq!(err("stream { log_format a x; server { listen 127.0.0.1:9000; return x; access_log /dev/null a flush=1s; } }"), "no buffer is defined for access_log \"/dev/null\" in t.conf:1");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stream_upstreams_and_error_logs_are_read() {
        let c = build_text("stream { upstream u { server 127.0.0.1:1 weight=2 max_fails=3 fail_timeout=5s; server 127.0.0.1:2 down; server 127.0.0.1:3 backup; } error_log /dev/null info; \
            server { listen 127.0.0.1:9000; proxy_pass U; } server { listen 127.0.0.1:9001; proxy_pass 127.0.0.1:4; error_log /dev/null warn; error_log stderr error; } }").unwrap();
        let g = c.stream[0].group.as_ref().unwrap();
        assert_eq!((g.name.as_str(), g.peers.len(), g.peers[0].weight, g.peers[1].down, g.peers[2].backup), ("u", 3, 2, true, true));
        assert_eq!(c.stream[0].error_log.iter().map(|l| l.1).collect::<Vec<_>>(), [1]);
        assert_eq!(c.stream[1].error_log.iter().map(|l| l.1).collect::<Vec<_>>(), [3, 4]);
        let err = |t: &str| build_text(t).unwrap_err();
        assert_eq!(err("stream { upstream u { server 127.0.0.1; } }"), "no port in upstream \"127.0.0.1\" in t.conf:1");
        assert_eq!(err("stream { upstream u { server 127.0.0.1:1 weight=0; } }"), "invalid parameter \"weight=0\" in t.conf:1");
        assert_eq!(err("stream { upstream u { server 127.0.0.1:1; } upstream U { server 127.0.0.1:1; } }"), "duplicate upstream \"U\" in t.conf:1");
        let c = build_text("stream { upstream u { server 127.0.0.1:1 max_conns=3; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
        assert_eq!(c.stream[0].group.as_ref().unwrap().peers[0].max_conns, 3);
        assert_eq!(err("stream { upstream u { server 127.0.0.1:1 max_conns=x; } }"), "invalid parameter \"max_conns=x\" in t.conf:1");
        let c = build_text("stream { resolver 127.0.0.1:5353 valid=1s; upstream u { zone z 1m; server example.net:80 resolve max_fails=0; server 127.0.0.1:1 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
        let g = c.stream[0].group.as_ref().unwrap();
        assert_eq!((g.peers.len(), g.resolving.len(), g.resolving[0].host.as_str(), g.resolving[0].port, g.resolving[0].peer.max_fails), (1, 1, "example.net", 80, 0));
        assert!(g.resolver.is_some());
        let c = build_text("stream { resolver 127.0.0.1:5353; upstream u { zone z 1m; server a.net:80 resolve; } upstream u2 { zone z2 1m; server a.net:80 resolve; } upstream u3 { zone z3 1m; resolver 127.0.0.1:5353; server a.net:80 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } server { listen 127.0.0.1:9001; proxy_pass u2; } server { listen 127.0.0.1:9002; proxy_pass u3; } }").unwrap();
        let resolver = |i: usize| c.stream[i].group.as_ref().unwrap().resolver.as_ref().unwrap().0.clone();
        assert!(Arc::ptr_eq(&resolver(0), &resolver(1)) && Arc::ptr_eq(&resolver(0), c.stream[2].resolver.as_ref().unwrap()));
        assert!(!Arc::ptr_eq(&resolver(0), &resolver(2)));
        assert!(build_text("stream { upstream u { zone z 1m; resolver 127.0.0.1; resolver_timeout 2s; server example.net:80 resolve; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap().stream[0].group.as_ref().unwrap().resolver.as_ref().is_some_and(|r| r.1 == Duration::from_secs(2)));
        assert_eq!(err("stream { resolver 127.0.0.1; upstream u { server example.net:80 resolve; } }"), "resolving names at run time requires upstream \"u\" in t.conf:1 to be in shared memory");
        assert_eq!(err("stream { upstream u { zone z 1m; server example.net:80 resolve; } }"), "no resolver defined to resolve names at run time in upstream \"u\" in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1m; server example.net resolve; } }"), "no port in upstream \"example.net\" in t.conf:1");
        let c = build_text("stream { resolver 127.0.0.1; upstream u { zone z 1m; server example.net resolve service=http; server example.org resolve service=_ldap._udp; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
        let g = c.stream[0].group.as_ref().unwrap();
        assert_eq!(g.resolving.iter().map(|r| r.service.as_deref()).collect::<Vec<_>>(), [Some("_http._tcp.example.net"), Some("_ldap._udp.example.org")]);
        assert_eq!(err("stream { upstream u { server example.net service=http; } }"), "service upstream \"example.net\" requires \"resolve\" parameter in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1m; server example.net:80 resolve service=http; } }"), "service upstream \"example.net:80\" may not have port in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1m; server 127.0.0.1 resolve service=http; } }"), "service upstream \"127.0.0.1\" requires domain name in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1m; server example.net resolve service=; } }"), "service is empty in t.conf:1");
        assert_eq!(err("stream { upstream u { proxy_timeout 1s; } }"), "\"proxy_timeout\" directive is not allowed here in t.conf:1");
        let c = build_text("stream { upstream u { hash $remote_addr consistent; server 127.0.0.1:1; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
        assert!(matches!(c.stream[0].group.as_ref().unwrap().balance, crate::stream_proxy::Balance::Consistent(_, ref p) if p.len() == 160));
        assert_eq!(err("stream { upstream u { hash $remote_addr ketama; server 127.0.0.1:1; } }"), "invalid parameter \"ketama\" in t.conf:1");
        let c = build_text("stream { upstream u { least_conn; server 127.0.0.1:1; server 127.0.0.1:2 backup; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
        assert!(matches!(c.stream[0].group.as_ref().unwrap().balance, crate::stream_proxy::Balance::LeastConn));
        assert_eq!(err("stream { upstream u { least_conn 1; server 127.0.0.1:1; } }"), "invalid number of arguments in \"least_conn\" directive in t.conf:1");
        assert_eq!(err("stream { upstream u { hash; server 127.0.0.1:1; } }"), "invalid number of arguments in \"hash\" directive in t.conf:1");
        assert_eq!(err("stream { upstream u { hash $remote_addr; server 127.0.0.1:1 backup; } }"), "balancing method does not support parameter \"backup\" in t.conf:1");

        let c = build_text("stream { upstream u { zone z 1m; random two least_conn; server 127.0.0.1:1; } upstream v { zone z; random; server 127.0.0.1:2; } server { listen 127.0.0.1:9000; proxy_pass u; } }").unwrap();
        assert!(matches!(c.stream[0].group.as_ref().unwrap().balance, crate::stream_proxy::Balance::Random(true)));
        assert_eq!(err("stream { upstream u { random three; server 127.0.0.1:1; } }"), "invalid parameter \"three\" in t.conf:1");
        assert_eq!(err("stream { upstream u { random two most_conn; server 127.0.0.1:1; } }"), "invalid parameter \"most_conn\" in t.conf:1");
        assert_eq!(err("stream { upstream u { random; server 127.0.0.1:1 backup; } }"), "balancing method does not support parameter \"backup\" in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1k; server 127.0.0.1:1; } }"), "zone \"z\" is too small in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1x; server 127.0.0.1:1; } }"), "invalid zone size \"1x\" in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z 1m; server 127.0.0.1:1; } upstream v { zone z 2m; server 127.0.0.1:1; } }"), "the size 2097152 of shared memory zone \"z\" conflicts with already declared size 1048576 in t.conf:1");
        assert_eq!(err("stream { upstream u { zone z; server 127.0.0.1:1; } }"), "zero size shared memory zone \"z\"");
    }

    #[test]
    fn unix_sockets_are_listened_on_and_passed_to() {
        use crate::stream_proxy::Piece;
        let c = build_text("stream { set_real_ip_from unix:; server { listen unix:/tmp/a.sock proxy_protocol; listen 127.0.0.1:9000; return \"$remote_addr:${proxy_protocol_addr}\"; } server { listen 127.0.0.1:9001; proxy_pass unix:/tmp/b.sock; } } http { server { listen unix:/tmp/c.sock proxy_protocol; set_real_ip_from unix:; } }").unwrap();
        let (a, b, h) = (crate::unix::addr(Path::new("/tmp/a.sock")), crate::unix::addr(Path::new("/tmp/b.sock")), crate::unix::addr(Path::new("/tmp/c.sock")));
        let s = &c.stream[0];
        assert_eq!((s.listen.clone(), s.proxy_protocol_listen.clone()), (vec![a, "127.0.0.1:9000".parse().unwrap()], vec![a]));
        assert_eq!(s.ret.as_deref().unwrap(), [Piece::Var("remote_addr".into()), Piece::Text(":".into()), Piece::Var("proxy_protocol_addr".into())]);
        assert!(s.real_ip_from.iter().any(|n| n.holds(crate::geo::mapped(crate::unix::PEER.ip()))));
        assert_eq!(c.stream[1].pass, Some(b));
        assert_eq!((c.servers[0].listen.clone(), c.servers[0].proxy_protocol.clone()), (vec![h], vec![h]));
        assert!(c.servers[0].level.real_ip_from.iter().any(|n| n.holds(crate::geo::mapped(crate::unix::PEER.ip()))));
        assert_eq!(listen_name("unix:/tmp/d.sock"), None);
        assert_eq!(build_text("stream { server { listen unix:/tmp/d.sock; listen unix:/tmp/d.sock; return x; } }").unwrap_err(), "duplicate \"unix:/tmp/d.sock\" address and port pair in t.conf:1");
    }

    #[test]
    fn mail_buffers_and_the_auth_http_timeout_are_inherited_by_servers() {
        let built = build_text("mail { auth_http 127.0.0.1:80; imap_client_buffer 64; auth_http_timeout 1s; server { listen 127.0.0.1:143; } server { listen 127.0.0.1:144; protocol imap; proxy_buffer 1k; imap_client_buffer 8k; auth_http_timeout 500ms; } }").unwrap();
        let options = |s: &Arc<crate::mail::Server>| (s.imap_client_buffer, s.proxy_buffer, s.auth_http_timeout.as_millis());
        assert_eq!(built.mail.iter().map(options).collect::<Vec<_>>(), [(64, 4096, 1000), (8192, 1024, 500)]);
        for (conf, err) in [
            ("imap_client_buffer x;", "invalid value in t.conf:1"),
            ("proxy_buffer x;", "invalid value in t.conf:1"),
            ("proxy_buffer 1k; proxy_buffer 1k;", "\"proxy_buffer\" directive is duplicate in t.conf:1"),
        ] {
            assert_eq!(build_text(&format!("mail {{ auth_http 127.0.0.1:80; server {{ listen 127.0.0.1:143; {conf} }} }}")).unwrap_err(), err, "{conf}");
        }
    }

    #[test]
    fn mail_servers_are_refused_as_nginx_refuses_them() {
        let err = |t: &str| build_text(t).unwrap_err();
        // auth_http may be given again, as nginx's handler sets it each time: the last is taken.
        let c = build_text("mail { server { listen 127.0.0.1:8025; protocol imap; auth_http 127.0.0.1:81; auth_http 127.0.0.1:82; } }").unwrap();
        assert_eq!(c.mail[0].auth_http.as_ref().map(|a| a.addr.port()), Some(82));
        assert_eq!(err("mail { server { listen 127.0.0.1:8025; protocol smtp; } }"), "no \"auth_http\" is defined for server in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; } }"), "unknown mail protocol for server in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { protocol smtp; } }"), "no \"listen\" is defined for server in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtp; starttls on; } }"), "no \"ssl_certificate\" is defined for the \"starttls\" directive in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtp; listen 127.0.0.1:8025; } }"), "duplicate \"127.0.0.1:8025\" address and port pair in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol smtpx; } }"), "unknown protocol \"smtpx\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; pop3_auth plain foo; server { listen 127.0.0.1:8025; protocol pop3; } }"), "invalid value \"foo\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025; protocol pop3; starttls maybe; } }"), "invalid value \"maybe\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8025 foo; protocol pop3; } }"), "invalid parameter \"foo\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; imap_capabilities; }"), "invalid number of arguments in \"imap_capabilities\" directive in t.conf:1");
        assert_eq!(err("mail { } mail { }"), "\"mail\" directive is duplicate in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:8993 ssl; protocol imap; } }"), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_password_file p; ssl_password_file q; }"), "\"ssl_password_file\" directive is duplicate in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_certificate c.crt; ssl_certificate_key c.key; ssl_conf_command Protocol TLSv1.4; server { listen 127.0.0.1:8993 ssl; protocol imap; } }"), "SSL_CONF_cmd(\"Protocol\", \"TLSv1.4\") failed");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_certificate c.crt; ssl_certificate_key c.key; ssl_conf_command NumTickets 1; server { listen 127.0.0.1:8993 ssl; protocol imap; } }"), "\"NumTickets\" in \"ssl_conf_command\" is not implemented by twinx");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_protocols TLSv9; }"), "invalid value \"TLSv9\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_session_cache shared:x; }"), "invalid session cache \"shared:x\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_session_cache shared:MAILSSL:1m; server { listen 127.0.0.1:8993; ssl_session_cache shared:MAILSSL:2m; } }"), "the size 2097152 of shared memory zone \"MAILSSL\" conflicts with already declared size 1048576 in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_session_tickets maybe; }"), "invalid value \"maybe\" in \"ssl_session_tickets\" directive, it must be \"on\" or \"off\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; ssl_verify_client maybe; }"), "invalid value \"maybe\" in \"ssl_verify_client\" directive, it must be \"on\", \"off\", \"optional\" or \"optional_no_ca\" in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; max_errors x; }"), "invalid number in t.conf:1");
        assert_eq!(build_text("mail { auth_http 127.0.0.1:80; max_errors 2; server { listen 127.0.0.1:8025; protocol smtp; } }").unwrap().mail[0].max_errors, 2);
        assert_eq!(err("mail { auth_http 127.0.0.1:80; auth_http_pass_client_cert maybe; }"), "invalid value \"maybe\" in \"auth_http_pass_client_cert\" directive, it must be \"on\" or \"off\" in t.conf:1");
        let built = build_text("mail { auth_http 127.0.0.1:80; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:8143; protocol imap; } }").unwrap();
        assert_eq!(built.mail.iter().map(|s| s.protocol).collect::<Vec<_>>(), [crate::mail::Protocol::Smtp, crate::mail::Protocol::Imap]);
        let built = build_text("mail { auth_http 127.0.0.1:80; proxy_timeout 15s; server { listen 127.0.0.1:25; error_log stderr info; error_log stderr debug; } server { listen 127.0.0.1:110; proxy_timeout 1s; } }").unwrap();
        assert_eq!(built.mail.iter().map(|s| (s.error_log.iter().map(|l| l.1).collect::<Vec<_>>(), s.proxy_timeout.as_secs())).collect::<Vec<_>>(), [(vec![1, 0], 15), (vec![], 1)]);
        let built = build_text("mail { auth_http 127.0.0.1:80; proxy_protocol on; proxy_smtp_auth on; auth_http_header X-A 1; set_real_ip_from 127.0.0.1; server { listen 127.0.0.1:25 proxy_protocol; } server { listen 127.0.0.1:26; protocol smtp; xclient off; auth_http_header X-B 2; auth_http_header X-C 3; set_real_ip_from 10.0.0.0/8; } }").unwrap();
        let (a, b) = (&built.mail[0], &built.mail[1]);
        assert_eq!((a.proxy_protocol.len(), b.proxy_protocol.len(), a.send_proxy_protocol, a.smtp_auth, a.xclient, b.xclient), (1, 0, true, true, true, false));
        assert_eq!((a.auth_http_headers.as_str(), b.auth_http_headers.as_str()), ("X-A: 1\r\n", "X-B: 2\r\nX-C: 3\r\n"));
        assert_eq!((a.real_ip_from.len(), b.real_ip_from.len()), (1, 1));
        let built = build_text("mail { auth_http 127.0.0.1:80; resolver 127.0.0.1:5353; resolver_timeout 2s; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:26; protocol smtp; resolver off; } server { listen 127.0.0.1:27; protocol smtp; resolver_timeout 1s; } }").unwrap();
        assert_eq!(built.mail.iter().map(|s| s.resolver.as_ref().map(|r| r.1.as_secs())).collect::<Vec<_>>(), [Some(2), None, Some(1)]);
        let built = build_text("mail { auth_http 127.0.0.1:80; smtp_client_buffer 1k; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:26; protocol smtp; smtp_client_buffer 128; } }").unwrap();
        assert_eq!(built.mail.iter().map(|s| s.client_buffer).collect::<Vec<_>>(), [1024, 128]);
        let built = build_text("mail { auth_http 127.0.0.1:80; smtp_greeting_delay 500ms; server { listen 127.0.0.1:25; } server { listen 127.0.0.1:26; protocol smtp; smtp_greeting_delay 0; } }").unwrap();
        assert_eq!(built.mail.iter().map(|s| s.greeting_delay.as_millis()).collect::<Vec<_>>(), [500, 0]);
        assert_eq!(err("mail { auth_http 127.0.0.1:80; smtp_client_buffer x; }"), "invalid value in t.conf:1");
        assert_eq!(err("mail { auth_http 127.0.0.1:80; proxy_smtp_auth maybe; }"), "invalid value \"maybe\" in \"proxy_smtp_auth\" directive, it must be \"on\" or \"off\" in t.conf:1");
    }

    #[test]
    fn mail_ssl_options_are_read_and_checked_as_nginx_does() {
        let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mail-ssl.crt"), crate::http::tests::CERT).unwrap();
        std::fs::write(dir.join("mail-ssl.key"), crate::http::tests::KEY).unwrap();
        std::fs::write(dir.join("mail-ssl.ticket"), [7u8; 80]).unwrap();
        let tls = "auth_http 127.0.0.1:80; ssl_certificate mail-ssl.crt; ssl_certificate_key mail-ssl.key;";
        let build = |mail: &str, server: &str| build_text(&format!("mail {{ {tls} {mail} server {{ listen 127.0.0.1:8993 ssl; protocol imap; {server} }} }}"));
        let err = |mail: &str, server: &str| build(mail, server).err().unwrap_or_default();
        // Each is accepted in mail and in a mail server, as nginx accepts it.
        let all = "ssl_certificate_compression on; ssl_ecdh_curve X25519:prime256v1; ssl_session_ticket_key mail-ssl.ticket; ssl_verify_depth 2; ssl_verify_client on; ssl_client_certificate mail-ssl.crt; proxy on;";
        assert!(build(all, "").is_ok());
        assert!(build("", all).is_ok());
        // The values reach the server's TLS, which refuses what OpenSSL refuses.
        assert_eq!(err("ssl_ecdh_curve nosuch;", ""), "SSL_CTX_set1_curves_list(\"nosuch\") failed");
        assert!(err("", "ssl_session_ticket_key nosuch.key;").starts_with("open() \""), "{}", err("", "ssl_session_ticket_key nosuch.key;"));
        // A server's ticket keys replace those of mail.
        assert!(build("ssl_session_ticket_key nosuch.key;", "ssl_session_ticket_key mail-ssl.ticket;").is_ok());
        // nginx reads the CRL only when it verifies clients, and the DH parameters only for a server that does TLS.
        assert!(build("ssl_crl nosuch.pem;", "").is_ok());
        assert!(err("ssl_crl nosuch.pem; ssl_verify_client on; ssl_client_certificate mail-ssl.crt;", "").starts_with("cannot load CRL \""));
        assert!(err("ssl_dhparam nosuch.pem;", "").starts_with("BIO_new_file(\""));
        assert!(build_text(&format!("mail {{ {tls} ssl_dhparam nosuch.pem; server {{ listen 127.0.0.1:8025; protocol smtp; }} }}")).is_ok());
        for (conf, e) in [
            ("ssl_certificate_compression maybe;", "invalid value \"maybe\" in \"ssl_certificate_compression\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("ssl_verify_depth x;", "\"ssl_verify_depth\" directive invalid number in t.conf:1"),
            ("ssl_verify_depth -1;", "\"ssl_verify_depth\" directive invalid number in t.conf:1"),
            ("ssl_crl a; ssl_crl b;", "\"ssl_crl\" directive is duplicate in t.conf:1"),
            ("ssl_dhparam a; ssl_dhparam b;", "\"ssl_dhparam\" directive is duplicate in t.conf:1"),
            ("ssl_ecdh_curve auto; ssl_ecdh_curve auto;", "\"ssl_ecdh_curve\" directive is duplicate in t.conf:1"),
            ("ssl_verify_depth 1 2;", "invalid number of arguments in \"ssl_verify_depth\" directive in t.conf:1"),
            ("proxy maybe;", "invalid value \"maybe\" in \"proxy\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("proxy on; proxy off;", "\"proxy\" directive is duplicate in t.conf:1"),
        ] {
            assert_eq!(err(conf, ""), e, "{conf}");
            assert_eq!(err("", conf), e, "{conf}");
        }
        // mail's "proxy" is a mail directive only.
        assert_eq!(build_text("http { proxy on; }").unwrap_err(), "\"proxy\" directive is not allowed here in t.conf:1");
    }

    #[test]
    fn analysis_checks_the_variables_stream_uses() {
        let read = |text: &str| analyzed(text).0.map(|_| ());
        // Those nginx has in stream, and those stream defines anywhere in it, are known.
        assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nreturn \"$remote_addr ${ssl_preread_server_name}\";\n}\n}"), Ok(()));
        assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nproxy_pass $m;\n}\nmap $remote_addr $m { default 127.0.0.1:1; }\n}"), Ok(()));
        assert_eq!(read("events { }\nstream {\nmap $remote_addr $n { ~(?<oct>\\d+) $oct; }\nserver {\nlisten 1;\nset $s $n;\nreturn \"$s$1\";\n}\n}"), Ok(()));
        // An http-only variable and an unknown one are refused, as nginx refuses them.
        assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nreturn $request_uri;\n}\n}"), Err("unknown \"request_uri\" variable in t.conf:5".into()));
        assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nreturn ${nope}x;\n}\n}"), Err("unknown \"nope\" variable in t.conf:5".into()));
        assert_eq!(read("events { }\nstream {\nmap $nope $m { default 1; }\n}"), Err("unknown \"nope\" variable in t.conf:3".into()));
        // A directive that takes a plain string is left alone, and mail has no variables.
        assert_eq!(read("events { }\nstream {\nserver {\nlisten 1;\nproxy_ssl_ciphers $nope;\n}\n}"), Ok(()));
        assert_eq!(read("events { }\nmail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 1;\nprotocol smtp;\nauth_http_header X-V $nope;\n}\n}"), Ok(()));
    }

    #[test]
    fn env_keeps_and_sets_variables_as_nginx_does() {
        let c = build_text("env A;\nenv B=1;\nenv C=x=y;\nenv A=2;\nenv MISSING;\nevents { }").unwrap();
        assert_eq!(c.env, ["A", "B=1", "C=x=y", "A=2", "MISSING"]);
        let pairs = |v: Vec<(std::ffi::OsString, std::ffi::OsString)>| v.into_iter().map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy())).collect::<Vec<_>>();
        let parent = [("PATH", "/bin"), ("A", "a"), ("TZ", "UTC"), ("HOME", "/h")];
        let env = |c: &Config, parent: &[(&str, &str)]| pairs(c.environment(parent.iter().map(|(k, v)| ((*k).into(), (*v).into()))));
        // Everything else is left out; TZ is kept though not named; the first A wins, as getenv() finds it.
        assert_eq!(env(&c, &parent), ["A=a", "B=1", "C=x=y", "TZ=UTC"]);
        // A name the parent does not have is not set; neither is TZ.
        assert_eq!(env(&c, &[("PATH", "/bin")]), ["B=1", "C=x=y", "A=2"]);
        // TZ named by "env" is not added again.
        let tz = build_text("env TZ=JST-9;\nevents { }").unwrap();
        assert_eq!(env(&tz, &parent), ["TZ=JST-9"]);
        assert_eq!(env(&build_text("events { }").unwrap(), &parent), ["TZ=UTC"]);
        // Any argument is taken, as ngx_set_env takes it.
        assert!(build_text("env =x;\nevents { }").is_ok());
        assert_eq!(build_text("events { }\nhttp { env A; }").unwrap_err(), "\"env\" directive is not allowed here in t.conf:2");
    }

    #[test]
    fn debug_connection_is_ignored_with_nginx_warning_as_in_a_build_without_debug() {
        // Any one argument, as ngx_event_debug_connection reads the address only --with-debug.
        let c = build_text("events {\ndebug_connection 127.0.0.1;\ndebug_connection unix:;\ndebug_connection not-an-address.invalid;\n}").unwrap();
        let warning = |line: usize| format!("\"debug_connection\" is ignored, you need to rebuild nginx using --with-debug option to enable it in t.conf:{line}");
        assert_eq!(c.warnings, [warning(2), warning(3), warning(4)]);
        let (built, notes) = analyzed("events {\ndebug_connection 10.0.0.1/8;\n}");
        assert_eq!(built.unwrap().warnings, [warning(2)]);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(build_text("debug_connection 127.0.0.1;\nevents { }").unwrap_err(), "\"debug_connection\" directive is not allowed here in t.conf:1");
    }

    #[test]
    fn a_wrong_argument_count_is_refused_as_nginx_refuses_it() {
        // As nginx 1.30.6 refuses each, whether twinx implements the directive or skips it.
        let refused = |text: &str| analyzed(text).0.unwrap_err();
        let invalid = |name: &str, line: usize| format!("invalid number of arguments in \"{name}\" directive in t.conf:{line}");
        assert_eq!(refused("events { }\nhttp {\naio;\n}"), invalid("aio", 3));
        assert_eq!(refused("events { }\nhttp {\naio on off;\n}"), invalid("aio", 3));
        assert_eq!(refused("events { accept_mutex; }"), invalid("accept_mutex", 1));
        assert_eq!(refused("events { accept_mutex on off; }"), invalid("accept_mutex", 1));
        assert_eq!(refused("env;\nevents { }"), invalid("env", 1));
        assert_eq!(refused("events { debug_connection; }"), invalid("debug_connection", 1));
        assert_eq!(refused("events { debug_connection 127.0.0.1 ::1; }"), invalid("debug_connection", 1));
        assert_eq!(refused("env A B;\nevents { }"), invalid("env", 1));
        assert_eq!(refused("events { } http { gzip_buffers 4; }"), invalid("gzip_buffers", 1));
        assert_eq!(refused("events { } http { gzip_no_buffer on off; }"), invalid("gzip_no_buffer", 1));
        assert!(refused("events { } http { gzip_no_buffer yes; }").contains("it must be \"on\" or \"off\""));
        assert!(analyzed("events { } http { server { location / { gzip_no_buffer on; } } }").0.is_ok());
        assert_eq!(refused("events { } http { gunzip_buffers 4; }"), invalid("gunzip_buffers", 1));
        assert_eq!(refused("events { } http { gzip_window 1000; }"), "\"gzip_window\" directive must be 512, 1k, 2k, 4k, 8k, 16k, or 32k in t.conf:1");
        assert_eq!(refused("events { } http { gzip_hash 256; }"), "\"gzip_hash\" directive must be 512, 1k, 2k, 4k, 8k, 16k, 32k, 64k, or 128k in t.conf:1");
        assert_eq!(refused("events { } http { postpone_gzipping x; }"), "\"postpone_gzipping\" directive invalid value in t.conf:1");
        let c = build_text("http { gzip_window 512; server { listen 127.0.0.1:8080; gzip_hash 128k; location / { } location /d/ { gzip_window 32k; gzip_hash 1k; gunzip_buffers 2 1k; postpone_gzipping 0; } } }").unwrap();
        assert_eq!(c.servers[0].locations[0].level.gzip_deflate(), (1, 9, 9));
        assert_eq!(c.servers[0].locations[1].level.gzip_deflate(), (1, 15, 2));
        assert_eq!(Level::default().gzip_deflate(), (1, 15, 8));
        assert_eq!(refused("events { } http { gzip_buffers 4 8k 1; }"), invalid("gzip_buffers", 1));
        assert_eq!(refused("events { } http { open_file_cache max=1 inactive=1s 1; }"), invalid("open_file_cache", 1));
        assert_eq!(refused("events { } http { server { location / { satisfy; } } }"), invalid("satisfy", 1));
        assert_eq!(refused("events { } http { server { location / { satisfy any all; } } }"), invalid("satisfy", 1));
        assert_eq!(refused("events { } http { types_hash_max_size; }"), invalid("types_hash_max_size", 1));
        assert_eq!(refused("events { } http { gzip_proxied; }"), invalid("gzip_proxied", 1));
        assert_eq!(refused("events { } http { keepalive_disable msie6 safari none; }"), invalid("keepalive_disable", 1));
        // Serving refuses them too, by their count.
        assert_eq!(build_text("http { server { location / { satisfy; } } }").unwrap_err(), invalid("satisfy", 1));
        assert_eq!(build_text("http { gzip_proxied; }").unwrap_err(), invalid("gzip_proxied", 1));
        assert_eq!(build_text("http { server { break 1; } }").unwrap_err(), invalid("break", 1));
        // A valid count is accepted: a block, NGX_CONF_1MORE and NGX_CONF_2MORE, and skipped ones.
        let (built, _) = analyzed("events { accept_mutex on; }\nenv A;\nhttp {\naio on;\nread_ahead 0;\nkeepalive_disable msie6 safari;\nmap $uri $argc_count_map { default 1; }\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nindex a b c;\nsatisfy any;\nopen_file_cache max=1 inactive=1s;\n}\n}\n}");
        assert!(built.is_ok(), "{built:?}");
        let (built, _) = analyzed("events { } http { log_format f '$uri' '$host' '$status'; server { listen 127.0.0.1:8080; location / { proxy_set_header A b; } } }");
        assert!(built.is_ok(), "{built:?}");
    }

    #[test]
    fn analysis_skips_what_nginx_does_not_have_either() {
        let text = "http {\nmore_set_headers \"X: y\";\nserver {\nlisten 127.0.0.1:8080;\nmodsecurity on;\nlocation / {\ncontent_by_lua_block { ngx.say(\"}\") }\naccess_by_lua_file x.lua;\n}\nlocation /p { proxy_pass http://late.invalid; }\n}\n}\n";
        let (built, notes) = analyzed(text);
        let config = built.unwrap();
        assert_eq!(config.servers[0].locations.len(), 2);
        assert_eq!(notes, [
            "t.conf:2: unknown directive \"more_set_headers\", perhaps from a third-party module",
            "t.conf:5: unknown directive \"modsecurity\", perhaps from a third-party module",
            "t.conf:7: \"content_by_lua_block\" is Lua (lua-nginx-module), which twinx does not run",
            "t.conf:8: \"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run",
            "t.conf:10: host \"late.invalid\" not resolved",
        ]);
        // A block of an unknown directive goes with it, and a types block is not looked into.
        let (built, notes) = analyzed("http { types { text/html html; } server { listen 127.0.0.1:8080; geoip2 /x.mmdb { $c country; } } }");
        assert!(built.is_ok(), "{built:?}");
        assert_eq!(notes, ["t.conf:1: unknown directive \"geoip2\", perhaps from a third-party module"]);
        // Serving still stops at each.
        assert_eq!(build_text("http { more_set_headers \"X: y\"; }").unwrap_err(), "unknown directive \"more_set_headers\" in t.conf:1");
        assert_eq!(build_text("http { server { modsecurity on; } }").unwrap_err(), "unknown directive \"modsecurity\" in t.conf:1");
        assert_eq!(build_text("http { server { location / { access_by_lua_file x.lua; } } }").unwrap_err(), "unknown directive \"access_by_lua_file\" in t.conf:1");
    }

    /// The data blocks of the checks below, each with entries that look like directives, then a
    /// location after it. nginx 1.30.6 `nginx -t` accepts each. charset_map takes only hex codes.
    const DATA_BLOCK_CONFS: [(&str, &str); 5] = [
        ("types", "types {\ngzip_proxied any;\nproxy_pass x;\nmore_set_headers y;\ncontent_by_lua_block z;\n}"),
        ("map", "map $uri $data_map {\ngzip_proxied any;\nproxy_pass x;\nmore_set_headers y;\ncontent_by_lua_block z;\n}"),
        ("geo", "geo $data_geo {\ndefault gzip_proxied;\n10.0.0.0/8 proxy_pass;\n192.168.0.0/16 more_set_headers;\n172.16.0.0/12 content_by_lua_block;\n}"),
        ("split_clients", "split_clients $remote_addr $data_split {\n10% gzip_proxied;\n20% proxy_pass;\n30% more_set_headers;\n* content_by_lua_block;\n}"),
        ("charset_map", "charset_map koi8-r windows-1251 {\nC0 FE;\nC1 E0;\nA4 A4;\n}"),
    ];

    #[test]
    fn analysis_does_not_take_the_entries_of_a_data_block_as_directives() {
        let mut passed = 0;
        for (name, block) in DATA_BLOCK_CONFS {
            let text = format!("events {{ }}\nhttp {{\n{block}\nserver {{\nlisten 127.0.0.1:8080;\nlocation / {{ }}\nlocation /after {{ }}\n}}\n}}\n");
            let (built, notes) = analyzed(&text);
            let config = built.unwrap_or_else(|e| panic!("{name}: {e}"));
            // Read to the end: the locations after the block are there.
            assert_eq!(config.servers[0].locations.len(), 2, "{name}");
            // Nothing inside the block is noted.
            assert_eq!(notes, Vec::<String>::new(), "{name}");
            for n in &notes {
                assert!(!n.contains("unknown directive") && !n.contains("is Lua") && !n.contains("\"gzip_proxied\""), "{name}: {n}");
            }
            passed += 1;
        }
        assert_eq!((passed, DATA_BLOCKS.len()), (5, 5));
        assert!(DATA_BLOCK_CONFS.iter().all(|(n, _)| DATA_BLOCKS.contains(n)));
    }

    #[test]
    fn analysis_notes_and_skips_every_lua_directive() {
        // Lua code with braces, quotes, words that are directives and no semicolons, which a
        // block directive is left out with.
        let lua = "{\nlocal t = { proxy_pass = 1, gzip_proxied = \"}\" }\nif ngx.var.uri then ngx.say(\"{\") end\nmore_set_headers(t)\n}";
        let mut passed = 0;
        for &(name, block) in crate::lua_directives::LUA_DIRECTIVES {
            let directive = if block { format!("{name} {lua}") } else { format!("{name} 'ngx.say(1)';") };
            let text = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\nlocation / {{\n{directive}\n}}\nlocation /after {{ }}\n}}\n}}\n");
            let (built, notes) = analyzed(&text);
            let config = built.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(config.servers[0].locations.len(), 2, "{name}");
            assert_eq!(notes, [format!("t.conf:6: \"{name}\" is Lua (lua-nginx-module), which twinx does not run")], "{name}");
            passed += 1;
        }
        // lua-nginx-module v0.10.31: 88 directives, 19 of them blocks.
        assert_eq!(passed, 88);
        assert_eq!(crate::lua_directives::LUA_DIRECTIVES.iter().filter(|l| l.1).count(), 19);
        // None of them is a directive nginx has.
        assert!(crate::lua_directives::LUA_DIRECTIVES.iter().all(|l| !nginx_has(l.0)));
    }

    #[test]
    fn analysis_notes_and_skips_a_directive_nginx_does_not_have() {
        let names = ["more_set_headers \"X: y\";", "vhost_traffic_status_zone;", "brotli on;", "modsecurity on;", "geoip2 /x.mmdb {\n$c country;\nproxy_pass x;\n}"];
        let mut passed = 0;
        for directive in names {
            let name = directive.split([' ', ';']).next().unwrap();
            let text = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\nlocation / {{\n{directive}\n}}\nlocation /after {{ }}\n}}\n}}\n");
            let (built, notes) = analyzed(&text);
            let config = built.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(config.servers[0].locations.len(), 2, "{name}");
            assert_eq!(notes, [format!("t.conf:6: unknown directive \"{name}\", perhaps from a third-party module")], "{name}");
            passed += 1;
        }
        assert_eq!(passed, 5);
    }

    #[test]
    fn analysis_opens_logs_as_dev_null() {
        let dir = analysis_dir("logs");
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display();
        let text = format!("error_log {d}/main.log; http {{ access_log {d}/access.log; error_log {d}/none/http.log; server {{ access_log {d}/none/server.log combined; }} }}");
        let (built, notes) = analyzed(&text);
        let config = built.unwrap();
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(config.logs.len(), 4);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "no log is made");
        assert!(build_text(&text).unwrap_err().starts_with(&format!("open() \"{d}/none/http.log\" failed")));
        assert!(dir.join("main.log").exists() && dir.join("access.log").exists());
    }

    #[test]
    fn analysis_looks_up_no_user() {
        let (built, _) = analyzed("user no-such-user no-such-group; http { }");
        assert!(built.unwrap().user.is_none());
        // Only the super-user looks users up, and takes "nobody" when none is given.
        // SAFETY: geteuid() always succeeds.
        if unsafe { libc::geteuid() } == 0 {
            assert!(build_text("user no-such-user; http { }").unwrap_err().starts_with("getpwnam(\"no-such-user\") failed"));
            assert!(build_text("http { }").unwrap().user.is_some());
            assert!(analyzed("http { }").0.unwrap().user.is_none());
        }
    }

    #[test]
    fn analysis_loads_no_certificate() {
        let text = "http { ssl_certificate no.crt; server { listen 127.0.0.1:8443 ssl; ssl_certificate_key no.key; ssl_verify_client on; ssl_client_certificate ca.crt; ssl_crl crl.pem; ssl_trusted_certificate t.crt;\nssl_password_file p; ssl_session_ticket_key k; ssl_stapling on; ssl_stapling_file s.der; ssl_conf_command Certificate c.crt; ssl_conf_command PrivateKey c.key; ssl_conf_command Options -SessionTicket; } }";
        assert!(build_text(text).is_err());
        let (built, notes) = analyzed(text);
        assert!(built.unwrap().servers[0].tls.is_none());
        assert_eq!(notes, [
            "t.conf:1: ssl_certificate \"no.crt\" not loaded", "t.conf:1: ssl_certificate_key \"no.key\" not loaded",
            "t.conf:1: ssl_client_certificate \"ca.crt\" not loaded", "t.conf:1: ssl_crl \"crl.pem\" not loaded", "t.conf:1: ssl_trusted_certificate \"t.crt\" not loaded",
            "t.conf:2: ssl_password_file \"p\" not loaded", "t.conf:2: ssl_session_ticket_key \"k\" not loaded", "t.conf:2: ssl_stapling_file \"s.der\" not loaded",
            "t.conf:2: ssl_conf_command \"c.crt\" not loaded", "t.conf:2: ssl_conf_command \"c.key\" not loaded",
        ]);
        // A certificate named by variables is loaded only by a handshake.
        let (built, notes) = analyzed("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key; } }");
        assert!(built.is_ok() && notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn analysis_loads_no_proxy_certificate() {
        let text = "http { server { location / { proxy_pass https://127.0.0.1:8443; proxy_ssl_certificate no.crt; proxy_ssl_certificate_key no.key;\nproxy_ssl_password_file p; proxy_ssl_verify on; proxy_ssl_trusted_certificate ca.crt; proxy_ssl_crl crl.pem; } } }";
        assert!(build_text(text).is_err());
        let (built, notes) = analyzed(text);
        assert!(built.unwrap().servers[0].locations[0].level.proxy_ssl.tls.is_some());
        assert_eq!(notes, [
            "t.conf:1: proxy_ssl_certificate \"no.crt\" not loaded", "t.conf:1: proxy_ssl_certificate_key \"no.key\" not loaded",
            "t.conf:2: proxy_ssl_password_file \"p\" not loaded", "t.conf:2: proxy_ssl_trusted_certificate \"ca.crt\" not loaded", "t.conf:2: proxy_ssl_crl \"crl.pem\" not loaded",
        ]);
        let (built, notes) = analyzed("http { server { location / { proxy_pass https://127.0.0.1:8443; proxy_ssl_certificate $arg_c; proxy_ssl_certificate_key $arg_k; } } }");
        assert!(built.unwrap().servers[0].locations[0].level.proxy_ssl.certificate_vars.is_some() && notes.is_empty());
    }

    #[test]
    fn analysis_resolves_no_host() {
        let text = "http { upstream u { server no-such-host.invalid:8081; server 127.0.0.1:8082; }\nserver { listen no-such-host.invalid:8080; listen 127.0.0.1:8090; listen [::1]:8091; listen 8092; listen *:8093;\nlocation /u { proxy_pass http://u; } location /n { proxy_pass https://other.invalid/n; } location /a { proxy_pass http://127.0.0.1:8083; } } }";
        let (built, notes) = analyzed(text);
        let config = built.unwrap();
        let s = &config.servers[0];
        assert_eq!(s.listen.iter().map(|a| a.to_string()).collect::<Vec<_>>(), ["0.0.0.0:8080", "127.0.0.1:8090", "[::1]:8091", "0.0.0.0:8092", "0.0.0.0:8093"]);
        let peers = |i: usize| s.locations[i].level.proxy.as_ref().unwrap().upstream.peers.iter().map(|p| p.addr.clone()).collect::<Vec<_>>();
        assert_eq!(peers(0), [Addr::Name("no-such-host.invalid".into(), 8081), Addr::Inet("127.0.0.1:8082".parse().unwrap())]);
        assert_eq!(peers(1), [Addr::Name("other.invalid".into(), 443)]);
        assert_eq!(peers(2), [Addr::Inet("127.0.0.1:8083".parse().unwrap())]);
        assert_eq!(notes, ["t.conf:1: host \"no-such-host.invalid\" not resolved", "t.conf:2: host \"no-such-host.invalid\" not resolved", "t.conf:3: host \"other.invalid\" not resolved"]);
        assert_eq!(build_text(text).unwrap_err(), "host not found in upstream \"no-such-host.invalid:8081\" in t.conf:1");
        assert_eq!(analyzed("http { upstream u { server a.invalid:0; } }").0.unwrap_err(), "invalid port in upstream \"a.invalid:0\" in t.conf:1");
        assert_eq!(analyzed("http { server { listen a.invalid:0; } }").0.unwrap_err(), "invalid port in \"a.invalid:0\" of the \"listen\" directive in t.conf:1");
        // A name of a listen is any address on its port, so two of them are the same.
        assert_eq!(analyzed("http { server { listen a.invalid:80; listen b.invalid:80; } }").0.unwrap_err(), "a duplicate listen 0.0.0.0:80 in t.conf:1");
    }

    #[test]
    fn listen_star_is_any_address() {
        let addrs = |a: &str| listen_ports(a).map(|v| v.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(addrs("*:8080").unwrap(), ["0.0.0.0:8080"]);
        assert_eq!(addrs("*").unwrap(), ["0.0.0.0:80"]);
        assert_eq!(addrs("*:81-82").unwrap(), ["0.0.0.0:81", "0.0.0.0:82"]);
        assert_eq!(addrs("*:0").unwrap_err(), "invalid port in \"*:0\" of the \"listen\" directive");
        assert_eq!(addrs("*:x").unwrap_err(), "host not found in \"*:x\" of the \"listen\" directive");
        assert_eq!(addrs("*x:80").unwrap_err(), "host not found in \"*x:80\" of the \"listen\" directive");
        let c = build_text("http { server { listen *:8080; } server { listen 8080; server_name b; } }").unwrap();
        assert_eq!(c.servers[0].listen, c.servers[1].listen);
        assert_eq!(listen_name("*:80"), None);
        assert_eq!(listen_name("8000-8010"), None);
        assert_eq!(listen_name("[::1]"), None);
        assert_eq!(listen_name("localhost"), Some("localhost"));
        assert_eq!(listen_name("localhost:8000-8010"), Some("localhost"));
    }

    #[test]
    fn analysis_notes_an_unknown_log_format() {
        let text = "http { server { access_log a.log main; } }";
        assert_eq!(build_text(text).unwrap_err(), "unknown log format \"main\" in t.conf:1");
        let (built, notes) = analyzed(text);
        assert_eq!(built.unwrap().servers[0].level.access_log.len(), 1);
        assert_eq!(notes, ["t.conf:1: unknown log format \"main\", read as \"combined\""]);
    }

    #[test]
    fn analysis_notes_a_listen_ssl_without_certificate() {
        let text = "http { server { listen 127.0.0.1:8443 ssl; }\nserver { listen 127.0.0.1:8443 ssl; server_name b; } }";
        assert_eq!(build_text(text).unwrap_err(), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1");
        let (built, notes) = analyzed(text);
        assert!(built.is_ok());
        assert_eq!(notes, ["t.conf:1: no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive"]);
    }

    #[test]
    fn analysis_notes_a_host_name_in_resolver() {
        let text = "http { resolver 127.0.0.1 no-such-host.invalid [::1]:5353 valid=5s; server { } }";
        assert_eq!(build_text(text).unwrap_err(), "host not found in resolver \"no-such-host.invalid\" in t.conf:1");
        let (built, notes) = analyzed(text);
        assert!(built.unwrap().servers[0].level.resolver.is_some());
        assert_eq!(notes, ["t.conf:1: host \"no-such-host.invalid\" not resolved"]);
        assert_eq!(analyzed("http { resolver a.invalid:x; }").0.unwrap_err(), "host not found in resolver \"a.invalid:x\" in t.conf:1");
    }

    #[test]
    fn auth_request_set_replaces_the_inherited_list() {
        let c = build_text("http { auth_request_set $a $uri; auth_request_set $b 1; server { location / { } location /s { auth_request_set $args x; } } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| l.level.auth_request_set.len()).collect::<Vec<_>>(), [2, 1]);
        assert!(build_text("http { auth_request_set $uri 1; }").is_err());
        assert!(build_text("http { auth_request_set a 1; }").is_err());
    }

    #[test]
    fn real_ip_settings() {
        let c = build_text("http { set_real_ip_from 10.0.0.0/8; set_real_ip_from ::1; server { listen 127.0.0.1:8080 proxy_protocol; location / { real_ip_header proxy_protocol; real_ip_recursive on; } } }").unwrap();
        let l = &c.servers[0].locations[0].level;
        assert_eq!((l.real_ip_from.len(), l.real_ip_header.as_str(), l.real_ip_recursive, c.servers[0].level.real_ip_header.as_str()), (2, "proxy_protocol", true, "X-Real-IP"));
        assert_eq!(c.servers[0].proxy_protocol, ["127.0.0.1:8080".parse::<SocketAddr>().unwrap()]);
        assert_eq!(build_text("http { set_real_ip_from no-such-host.invalid; }").unwrap_err(), "host not found in set_real_ip_from \"no-such-host.invalid\" in t.conf:1");
        assert_eq!(build_text("http { set_real_ip_from 1/8; }").unwrap_err(), "host not found in set_real_ip_from \"1/8\" in t.conf:1");
        // nginx resolves what is not an address as a host name, and "1" is 0.0.0.1 then.
        for text in ["http { set_real_ip_from 1; server { } }", "http { server { set_real_ip_from 1; } }", "http { server { location / { set_real_ip_from 1; } } }"] {
            let c = build_text(text).unwrap();
            let s = &c.servers[0];
            assert_eq!(s.locations.first().map_or(&s.level, |l| &l.level).real_ip_from.len(), 1, "{text}");
        }
        assert_eq!(real_ip_from("1"), Ok(vec![crate::geo::net("0.0.0.1").unwrap()]));
    }

    #[test]
    fn http2_and_client_timeouts() {
        let c = build_text("http { http2_chunk_size 1; client_body_timeout 2s; server { http2_max_concurrent_streams 1; client_header_timeout 3s; location / { output_buffers 2 1m; http2_chunk_size 64k; } } }").unwrap();
        let (s, l) = (&c.servers[0].level, &c.servers[0].locations[0].level);
        assert_eq!((s.http2_chunk_size, s.http2_max_concurrent_streams, s.client_header_timeout, l.client_body_timeout, l.http2_chunk_size), (1, 1, Duration::from_secs(3), Duration::from_secs(2), 64 << 10));
        assert!(build_text("http { http2_chunk_size 0; }").is_err());
        let c = build_text("http { http2_body_preread_size 2147483647; server { http2_body_preread_size 0; } server { } }").unwrap();
        assert_eq!((c.servers[0].level.http2_body_preread_size, c.servers[1].level.http2_body_preread_size), (0, (1 << 31) - 1));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.http2_body_preread_size, 1 << 16);
        assert!(build_text("http { http2_body_preread_size 2147483648; }").is_err());
        assert!(build_text("http { output_buffers 0 1m; }").is_err());
        assert!(build_text("http { client_body_in_file_only CLEAN; client_body_in_single_buffer ON; }").is_ok());
        assert!(build_text("http { http2_max_concurrent_streams x; }").is_err());
    }

    #[test]
    fn http3_stream_buffer_size_is_a_size_inherited_by_servers() {
        let c = build_text("http { http3_stream_buffer_size 1m; server { } server { http3_stream_buffer_size 64; } }").unwrap();
        assert_eq!((c.servers[0].level.http3_stream_buffer_size, c.servers[1].level.http3_stream_buffer_size), (1 << 20, 64));
        assert_eq!(build_text("http { server { } }").unwrap().servers[0].level.http3_stream_buffer_size, 64 << 10);
        let e = build_text("http { http3_stream_buffer_size 1x; }").unwrap_err();
        assert!(e.contains("\"http3_stream_buffer_size\" directive invalid value"), "{e}");
        assert!(build_text("http { server { location / { http3_stream_buffer_size 1k; } } }").is_err());
    }

    #[test]
    fn http3_and_quic_options_are_inherited_by_servers() {
        let c = build_text("http { http3 off; http3_hq on; http3_max_concurrent_streams 10; quic_active_connection_id_limit 5; quic_gso on; server { } server { http3 on; http3_hq off; http3_max_concurrent_streams 1; quic_active_connection_id_limit 3; } }").unwrap();
        let options = |l: &Level| (l.http3, l.http3_hq, l.http3_max_concurrent_streams, l.quic_active_connection_id_limit);
        assert_eq!(options(&c.servers[0].level), (false, true, 10, 5));
        assert_eq!(options(&c.servers[1].level), (true, false, 1, 3));
        assert_eq!(options(&build_text("http { server { } }").unwrap().servers[0].level), (true, false, 128, 2));
        let gso = build_text("http { quic_gso on; server { } server { quic_gso off; } }").unwrap();
        assert_eq!((gso.servers[0].level.quic_gso, gso.servers[1].level.quic_gso), (true, false));
        assert!(!build_text("http { server { } }").unwrap().servers[0].level.quic_gso);
        for (conf, err) in [
            ("http3 yes;", "invalid value \"yes\" in \"http3\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("http3_max_concurrent_streams x;", "invalid number in t.conf:1"),
            ("quic_active_connection_id_limit x;", "invalid number in t.conf:1"),
            ("quic_gso on; quic_gso on;", "\"quic_gso\" directive is duplicate in t.conf:1"),
            ("quic_gso yes;", "invalid value \"yes\" in \"quic_gso\" directive, it must be \"on\" or \"off\" in t.conf:1"),
            ("server { location / { http3_hq on; } }", "\"http3_hq\" directive is not allowed here in t.conf:1"),
        ] {
            assert_eq!(build_text(&format!("http {{ {conf} }}")).unwrap_err(), err, "{conf}");
        }
    }

    #[test]
    fn quic_host_key_must_be_a_file_with_a_key() {
        let dir = std::env::temp_dir().join(format!("twinx-quic-host-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("host.key"), "x".repeat(32)).unwrap();
        std::fs::write(dir.join("empty.key"), "").unwrap();
        let built = |name: &str| build(&crate::config::parse(&format!("events {{ }} http {{ server {{ quic_host_key {name}; }} }}"), Path::new("t.conf")).unwrap(), &dir);
        assert_eq!(built("host.key").unwrap().servers[0].level.quic_host_key.as_deref(), Some("x".repeat(32).as_bytes()));
        let empty = dir.join("empty.key");
        assert_eq!(built("empty.key").unwrap_err(), format!("\"{}\" zero key size in t.conf:1", empty.display()));
        let missing = dir.join("missing.key");
        assert_eq!(built("missing.key").unwrap_err(), format!("open() \"{}\" failed (2: No such file or directory) in t.conf:1", missing.display()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quic_retry_is_a_flag_inherited_by_servers() {
        let c = build_text("http { quic_retry on; server { } server { quic_retry off; } }").unwrap();
        assert_eq!((c.servers[0].level.quic_retry, c.servers[1].level.quic_retry), (true, false));
        assert!(!build_text("http { server { } }").unwrap().servers[0].level.quic_retry);
        assert!(build_text("http { quic_retry yes; }").is_err());
        assert!(build_text("http { server { location / { quic_retry on; } } }").is_err());
    }

    #[test]
    fn limit_req_settings_are_inherited() {
        let c = build_text("http { limit_req_zone $uri zone=conf_test:1m rate=1r/s; limit_req zone=conf_test; limit_req_log_level warn; limit_req_status 429; server { location / { } location /s { limit_req_dry_run on; limit_req_log_level info; } } }").unwrap();
        let at = |i: usize| &c.servers[0].locations[i].level;
        assert_eq!((at(0).limit_req.len(), at(0).limit_req_log_level, at(0).limit_req_status, at(0).limit_req_dry_run), (1, 3, 429, false));
        assert_eq!((at(1).limit_req_log_level, at(1).limit_req_dry_run), (1, true));
        assert!(build_text("http { limit_req_status 600; }").is_err());
        assert!(build_text("http { limit_req_log_level debug; }").is_err());
        assert!(build_text("http { limit_req zone=missing; }").is_err());
        let c = build_text("http { limit_conn_zone $uri zone=conf_conn:1m; limit_conn conf_conn 2; limit_conn_status 429; server { location / { limit_conn_log_level notice; limit_conn_dry_run on; } } }").unwrap();
        let l = &c.servers[0].locations[0].level;
        assert_eq!((l.limit_conn.len(), l.limit_conn_status, l.limit_conn_log_level, l.limit_conn_dry_run), (1, 429, 2, true));
        assert!(build_text("http { limit_conn missing 1; }").is_err());
    }

    #[test]
    fn auth_delay() {
        let c = build_text("http { auth_delay 2s; server { listen 127.0.0.1:8080; location / { } location /s { auth_delay 300ms; } } }").unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| l.level.auth_delay).collect::<Vec<_>>(), [Duration::from_secs(2), Duration::from_millis(300)]);
        assert_eq!(build_text("http { server { listen 127.0.0.1:8080; } }").unwrap().servers[0].level.auth_delay, Duration::ZERO);
        assert!(build_text("http { auth_delay x; }").is_err());
    }

    #[test]
    fn analysis_reads_to_the_end_and_creates_nothing() {
        let dir = analysis_dir("nothing");
        let d = dir.display();
        let text = format!("user nobody;\nerror_log {d}/logs/error.log;\nhttp {{\ninclude {d}/conf.d/*.conf;\ninclude {d}/mime.types;\nresolver resolver.invalid;\nupstream app {{ server app.invalid:8080; }}\nserver {{\nlisten site.invalid:443 ssl;\nssl_certificate {d}/tls/site.crt;\nssl_certificate_key {d}/tls/site.key;\naccess_log {d}/logs/access.log main;\nlocation / {{ proxy_pass http://app; }}\nlocation /api {{ proxy_pass https://api.invalid:8443; proxy_ssl_verify on; proxy_ssl_trusted_certificate {d}/tls/ca.crt; }}\n}}\n}}\n");
        assert!(parse(&text, Path::new("t.conf")).unwrap_err().contains("mime.types\" failed"));
        let (built, notes) = crate::config::analysis(|| build(&parse(&format!("events {{ }} {text}"), Path::new("t.conf"))?, &dir));
        let config = built.unwrap();
        assert_eq!(config.servers[0].listen, [SocketAddr::from(([0, 0, 0, 0], 443))]);
        assert!(!dir.exists(), "nothing is created");
        let notes: Vec<String> = notes.iter().map(|n| n.to_string()).collect();
        assert_eq!(notes, [
            format!("t.conf:5: include \"{d}/mime.types\" not read: open() \"{d}/mime.types\" failed (2: No such file or directory)"),
            "t.conf:7: host \"app.invalid\" not resolved".into(),
            "t.conf:6: host \"resolver.invalid\" not resolved".into(),
            format!("t.conf:10: ssl_certificate \"{d}/tls/site.crt\" not loaded"),
            format!("t.conf:11: ssl_certificate_key \"{d}/tls/site.key\" not loaded"),
            "t.conf:12: unknown log format \"main\", read as \"combined\"".into(),
            "t.conf:9: host \"site.invalid\" not resolved".into(),
            "t.conf:14: host \"api.invalid\" not resolved".into(),
            format!("t.conf:14: proxy_ssl_trusted_certificate \"{d}/tls/ca.crt\" not loaded"),
        ]);
    }
}
