use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::Directive;
use crate::host::Host;
use crate::nginx_directives::Context;
use twinx_engine::directive_checks::{Refusal, nginx_has, nginx_takes};
use twinx_engine::directive_notes::not_implemented;
use twinx_engine::check::{DATA_BLOCKS, defined_variable, inner_context, note_inside, note_unread};
use crate::log::{AccessLog, Cache, Format, Target};
use crate::resolver::Resolver;
use crate::upstream::{Addr, Balance, Keepalive, Peer, Upstream};
use crate::vars::{Escape, Part, Template};

mod stream;
use stream::{check_stream_variables, named_captures, stream_peer, stream_reads, stream_unimplemented, stream_upstream};
#[macro_use]
mod backends;
use backends::fastcgi_traps;
#[macro_use]
mod cache;
use cache::cache_path;
mod listen;
use listen::{listen, listen_addr, listen_name, listen_ports, listening, so_keepalive};
#[macro_use]
mod log;
use log::{log_cache_params, log_escape, log_level, log_parameters, syslog};
#[macro_use]
mod proxy;
use proxy::proxy_pass_slashes;
mod tls_load;
pub use tls_load::{BUILTIN, Ocsp, SessionOptions, Stapling};
#[macro_use]
mod ssl;
use ssl::{certified, small_ssl_buffer, verify_client};
use crate::tls_names::{conf_command_file, conf_commands, protocols, protocols_at};
#[cfg(test)]
use ssl::{server_conf_commands, ssl_to};
mod upstream;
use upstream::{build_upstreams, http_upstream};
#[cfg(test)]
use upstream::peer;
mod main;
use main::{cpu_affinity, default_user, load_module, thread_pools, transparent, user};
#[cfg(test)]
use main::account;
#[macro_use]
mod location;
use location::{location, nested, same_locations};
pub(crate) use location::server_name;
#[cfg(test)]
use location::{error_page, try_files};
mod hash;
use hash::{block_server_names, hash_error_first, hash_init, level_hashes, numbers_and_maps, server_names_hash, variables_hash, wildcard_init};
mod analysis;
use analysis::{conflicting_names, dropped_arrays, location_order, skipped_try_files};
#[cfg(test)]
use analysis::regex_sample;
#[macro_use]
mod rewrite;
#[cfg(test)]
use rewrite::{condition, rewrite};
#[macro_use]
mod access;
use access::{access_net, real_ip_from};
#[macro_use]
mod http;
#[macro_use]
mod gzip;
#[macro_use]
mod http2;
#[macro_use]
mod quic;
#[macro_use]
mod ssi;
#[macro_use]
mod filter;
#[macro_use]
mod charset;
#[macro_use]
mod dav;
#[macro_use]
mod mirror;
#[macro_use]
mod media;
mod mail;
mod http_block;
mod server;
mod journal;
mod zone;
mod plain;
mod build;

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

type Spec = (&'static str, u16, usize, usize, bool);

const DIRECTIVES: &[&[Spec]] = &[
    MOD_DIRECTIVES,
    access::ACCESS_DIRECTIVES,
    backends::BACKENDS_DIRECTIVES,
    cache::CACHE_DIRECTIVES,
    charset::CHARSET_DIRECTIVES,
    dav::DAV_DIRECTIVES,
    filter::FILTER_DIRECTIVES,
    gzip::GZIP_DIRECTIVES,
    http::HTTP_DIRECTIVES,
    http2::HTTP2_DIRECTIVES,
    location::LOCATION_DIRECTIVES,
    log::LOG_DIRECTIVES,
    media::MEDIA_DIRECTIVES,
    mirror::MIRROR_DIRECTIVES,
    proxy::PROXY_DIRECTIVES,
    quic::QUIC_DIRECTIVES,
    rewrite::REWRITE_DIRECTIVES,
    ssi::SSI_DIRECTIVES,
    ssl::SSL_DIRECTIVES,
];

fn directives() -> impl Iterator<Item = &'static Spec> {
    DIRECTIVES.iter().copied().flatten()
}

const MOD_DIRECTIVES: &[Spec] = &[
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
    ("proxy_protocol", SSM, 1, 1, false),
    ("proxy_timeout", SSM, 1, 1, false),
    ("proxy_requests", SSM, 1, 1, false),
    ("proxy_responses", SSM, 1, 1, false),
    ("pass", SSRV, 1, 1, false),
    ("proxy_half_close", SSM, 1, 1, false),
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
    ("proxy_ssl_trusted_certificate", SSM, 1, 1, false),
    ("proxy_ssl_crl", SSM, 1, 1, false),
    ("proxy_ssl_verify_depth", SSM, 1, 1, false),
    ("server_name", SSRV, 1, usize::MAX, false),
    ("server_names_hash_bucket_size", STREAM, 1, 1, false),
    ("server_names_hash_max_size", STREAM, 1, 1, false),
    ("variables_hash_bucket_size", STREAM, 1, 1, false),
    ("variables_hash_max_size", STREAM, 1, 1, false),
    ("map_hash_bucket_size", STREAM, 1, 1, false),
    ("map_hash_max_size", STREAM, 1, 1, false),
    ("ssl_preread", SSM, 1, 1, false),
    ("preread_buffer_size", SSM, 1, 1, false),
    ("proxy_downstream_buffer", SSM, 1, 1, false),
    ("proxy_upstream_buffer", SSM, 1, 1, false),
    ("proxy_protocol_timeout", SSM, 1, 1, false),
    ("ssl_handshake_timeout", SSM, 1, 1, false),
    ("preread_timeout", SSM, 1, 1, false),
    ("ssl_alpn", SSM, 1, usize::MAX, false),
    ("map", STREAM, 2, 2, true),
    ("split_clients", STREAM, 2, 2, true),
    ("geo", STREAM, 1, 2, true),
    ("geoip_country", STREAM, 1, 2, false),
    ("geoip_city", STREAM, 1, 2, false),
    ("geoip_org", STREAM, 1, 2, false),
    ("limit_conn_zone", STREAM, 2, 2, false),
    ("proxy_download_rate", SSM, 1, 1, false),
    ("proxy_upload_rate", SSM, 1, 1, false),
    ("upstream", STREAM, 1, 1, true),
    ("server", SUPS, 1, usize::MAX, false),
    ("server", MAIL, 0, 0, true),
    ("listen", MSRV, 1, usize::MAX, false),
    ("protocol", MSRV, 1, 1, false),
    ("server_name", MSM, 1, 1, false),
    ("timeout", MSM, 1, 1, false),
    ("proxy_timeout", MSM, 1, 1, false),
    ("proxy_pass_error_message", MSM, 1, 1, false),
    ("auth_http", MSM, 1, 1, false),
    ("imap_capabilities", MSM, 1, usize::MAX, false),
    ("pop3_capabilities", MSM, 1, usize::MAX, false),
    ("smtp_capabilities", MSM, 1, usize::MAX, false),
    ("imap_auth", MSM, 1, usize::MAX, false),
    ("pop3_auth", MSM, 1, usize::MAX, false),
    ("smtp_auth", MSM, 1, usize::MAX, false),
    ("starttls", MSM, 1, 1, false),
    ("auth_http_pass_client_cert", MSM, 1, 1, false),
    ("max_errors", MSM, 1, 1, false),
    ("proxy_protocol", MSM, 1, 1, false),
    ("proxy_smtp_auth", MSM, 1, 1, false),
    ("xclient", MSM, 1, 1, false),
    ("auth_http_header", MSM, 2, 2, false),
    ("smtp_client_buffer", MSM, 1, 1, false),
    ("imap_client_buffer", MSM, 1, 1, false),
    ("proxy_buffer", MSM, 1, 1, false),
    ("auth_http_timeout", MSM, 1, 1, false),
    ("smtp_greeting_delay", MSM, 1, 1, false),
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
    ("listen", SRV, 1, usize::MAX, false),
    ("server_name", SRV, 1, usize::MAX, false),
    ("server_names_hash_bucket_size", HTTP, 1, 1, false),
    ("server_names_hash_max_size", HTTP, 1, 1, false),
    ("types_hash_max_size", HSL, 1, 1, false),
    ("types_hash_bucket_size", HSL, 1, 1, false),
    ("map_hash_max_size", HTTP, 1, 1, false),
    ("proxy_ssl_ciphers", HSL, 1, 1, false),
    ("proxy_headers_hash_bucket_size", HSL, 1, 1, false),
    ("proxy_headers_hash_max_size", HSL, 1, 1, false),
    ("variables_hash_bucket_size", HTTP, 1, 1, false),
    ("variables_hash_max_size", HTTP, 1, 1, false),
    ("map_hash_bucket_size", HTTP, 1, 1, false),
    ("location", SRV | LOC, 1, 2, true),
    ("limit_except", LOC, 1, usize::MAX, true),
    ("proxy_ssl_session_reuse", HSL, 1, 1, false),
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
    ("geoip_country", HTTP, 1, 2, false),
    ("geoip_city", HTTP, 1, 2, false),
    ("geoip_org", HTTP, 1, 2, false),
    ("geoip_proxy", HTTP, 1, 1, false),
    ("geoip_proxy_recursive", HTTP, 1, 1, false),
    ("uwsgi_cache_path", HTTP, 2, usize::MAX, false),
    ("fastcgi_cache_path", HTTP, 2, usize::MAX, false),
    ("proxy_cache_path", HTTP, 2, usize::MAX, false),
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
    ("scgi_cache_path", HTTP, 2, usize::MAX, false),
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
    ("geo", HTTP, 1, 2, true),
    ("map", HTTP, 2, 2, true),
    ("split_clients", HTTP, 2, 2, true),
    ("limit_req_zone", HTTP, 3, 3, false),
    ("limit_conn_zone", HTTP, 2, 2, false),
];

#[allow(dead_code)]
const MOD_NOTES: &[(&str, &str, &str)] = &[
    (
        "validated",
        "pcre_jit",
        "only makes PCRE compile nginx's regular expressions to machine code, so they match faster; the same requests match, and the reference nginx's PCRE2 has JIT, so it gives no warning. twinx's regular expressions are not PCRE. twinx checks the value as nginx does.",
    ),
    (
        "validated",
        "debug_connection",
        "only turns on debug logging for the clients it names in an nginx built with `--with-debug`; the reference nginx is built without it, so nginx only warns that the directive is ignored, whatever the value, and logs no debug lines. twinx gives the same warning.",
    ),
    (
        "validated",
        "multi_accept",
        "only decides whether a worker accepts all new connections at once or one at a time; the answers are the same. twinx checks the value as nginx does.",
    ),
    (
        "validated",
        "accept_mutex",
        "only makes nginx's workers take turns accepting connections; the answers are the same. twinx checks the value as nginx does.",
    ),
    (
        "validated",
        "thread_pool",
        "only sets the threads and queue of the pool nginx reads files in with `aio threads`; twinx's I/O threads are tokio's, so a thread count can never match, and no answer changes. twinx checks the name, `threads=` and `max_queue=` as nginx does.",
    ),
    (
        "validated",
        "debug_points",
        "nginx acts on it only in ngx_debug_point(), which it calls when it detects an internal error of its own; no request or signal reaches one, and no answer changes. twinx checks the value as nginx does: `stop` or `abort` in any case, given once.",
    ),
    (
        "validated",
        "accept_mutex_delay",
        "only sets how long a worker waits before trying the accept mutex again, with `accept_mutex on` and more than one worker; which worker accepts a connection is not seen, and no answer changes. twinx checks the time as nginx does.",
    ),
    (
        "validated",
        "epoll_events",
        "only sets how many events one epoll_wait() call returns, the rest coming at the next call; no answer changes. twinx checks the number as nginx does.",
    ),
    (
        "validated",
        "worker_aio_requests",
        "only sizes the io_setup() queue of nginx's file AIO with `aio on`; no answer changes. twinx checks the number as nginx does.",
    ),
    (
        "validated",
        "use",
        "only chooses nginx's connection processing method; twinx has its own, and the answers are the same. twinx refuses every method but `epoll`, as the reference nginx does: it has not `kqueue`, `/dev/poll` or `eventport` on Linux, and is built without `poll` and `select`.",
    ),
    (
        "validated",
        "listen ... bind",
        "in http, stream (tcp and udp apart) and mail, twinx opens one socket on the wildcard address of a port and finds the server by the local address of the connection, as nginx does, unless the address has `bind` or an option that implies it; bind()ed addresses are opened before the wildcard, so the same `Address already in use` stops the start.",
    ),
    (
        "validated",
        "server_names_hash_bucket_size` / `server_names_hash_max_size",
        "only size the hash nginx finds a server name in; servers are found by the same names. twinx checks the numbers as nginx does, rounds the bucket size up to the cache line, refuses to start when the names do not fit (two or more servers on one address, a size of 0, a name longer than the bucket) and warns `could not build optimal server_names_hash` when the maximum size is too small, as nginx does.",
    ),
    (
        "validated",
        "types_hash_max_size` / `proxy_headers_hash_bucket_size` / `proxy_headers_hash_max_size` / `variables_hash_bucket_size` / `variables_hash_max_size` / `map_hash_bucket_size",
        "only size the hashes nginx finds MIME types, hidden proxy headers, variables and map keys in; the same are found. twinx checks the numbers as nginx does, rounds the bucket sizes up to the cache line, refuses to start with a size of 0, a bucket size too large, or a type, header, variable or map key longer than the bucket, and warns `could not build optimal ...` when types, proxy headers or map keys do not fit the maximum size, in nginx's order and for the sizes set in the http, server, location and stream blocks, as nginx does. nginx's own variables are not known to twinx, so twinx does not give nginx's warning when they do not fit a small `variables_hash_max_size`.",
    ),
    (
        "differs",
        "proxy_ssl_ciphers` / `grpc_ssl_ciphers` / `uwsgi_ssl_ciphers",
        "in http, and `proxy_ssl_ciphers` in stream, twinx connects to the upstream with the suites rustls has: for TLS 1.2 only ECDHE suites with AES-GCM or ChaCha20-Poly1305, over the X25519, P-256 and P-384 groups. RSA key exchange, CBC, CCM, ARIA, CAMELLIA and DHE suites and the X448 and P-521 groups are not available, so an upstream that accepts only those with TLS 1.2 is reached by nginx but not by twinx.",
    ),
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

pub(super) type Resolved = HashMap<String, (String, Vec<Addr>)>;

fn build_implicit(resolved: Resolved) -> Implicit {
    let groups = resolved.into_iter().map(|(key, (name, addrs))| {
        let mut up = Upstream::new(addrs.into_iter().map(Peer::new).collect());
        up.name = name;
        (key, Arc::new(up))
    }).collect();
    Arc::new(Mutex::new(groups))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassFacts {
    pub ssl: bool,
    pub host: String,
    pub uri: Option<String>,
    pub variable: bool,
}

#[derive(Debug, Clone)]
pub(super) struct PlainPass {
    pub(super) host: String,
    pub(super) ssl: bool,
    pub(super) uri: Option<String>,
    pub(super) url: Option<Template>,
    pub(super) grpc: bool,
    pub(super) group: PassGroup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PassGroup { Named(String), Implicit(String), Unix(Addr), Variable }

fn build_passes(passes: HashMap<usize, PlainPass>, groups: &HashMap<String, Arc<Upstream>>, implicit: &Implicit) -> HashMap<usize, Arc<Proxy>> {
    let implicit_groups = implicit.lock().unwrap().clone();
    passes.into_iter().map(|(id, p)| {
        let upstream = match &p.group {
            PassGroup::Named(name) => groups.get(name).cloned(),
            PassGroup::Implicit(key) => implicit_groups.get(key).cloned(),
            PassGroup::Unix(addr) => Some(Arc::new(Upstream::new(vec![Peer::new(addr.clone())]))),
            PassGroup::Variable => None,
        };
        let upstream = upstream.unwrap_or_else(|| Arc::new(Upstream::new(Vec::new())));
        let (groups, implicit) = if p.group == PassGroup::Variable { (groups.clone(), implicit.clone()) } else { (HashMap::new(), Implicit::default()) };
        (id, Arc::new(Proxy { host: p.host, ssl: p.ssl, upstream, uri: p.uri, url: p.url, grpc: p.grpc, groups, implicit }))
    }).collect()
}

impl PassFacts {
    fn of(p: &PlainPass) -> PassFacts {
        PassFacts { ssl: p.ssl, host: p.host.clone(), uri: p.uri.clone(), variable: p.url.is_some() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassModule { Proxy, Grpc, Uwsgi, Scgi, Fastcgi, Memcached }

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
    pub written: Written,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Flag {
    Next,
    Last,
    Break,
}

#[derive(Debug, Clone)]
pub enum OpOf<K: kind::Kind> {
    Rewrite(Rewrite),
    Return(u16, Template, String),
    Break,
    Set(String, Template),
    If(Condition, Vec<OpOf<K>>, Arc<LevelOf<K>>, Written),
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
    Named(Template, &'static str, Arc<HashMap<String, Arc<crate::cache::Zone>>>),
}

#[derive(Debug, Clone, Default)]
pub struct Written {
    pub value: String,
    pub at: String,
}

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

    pub fn skipped_here<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped> {
        self.skipped[self.skipped.len() - self.skipped_own..].iter().filter(move |s| s.name == name)
    }

    pub fn skipped_inherited<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Skipped> {
        self.skipped.iter().filter(move |s| s.name == name)
    }
}

impl<K: kind::Kind> LevelOf<K> {
    fn take_skipped(&mut self, block: &[Directive], table: &Skips) {
        let own = table.get(&(block.as_ptr() as usize)).cloned().unwrap_or_default();
        self.skipped.retain(|s| !own.iter().any(|o| o.name == s.name));
        self.skipped_own = own.len();
        self.skipped.extend(own);
    }
}

type Skips = HashMap<usize, Vec<Skipped>>;

#[derive(Debug, PartialEq)]
pub struct Refused {
    pub error: String,
    pub warnings: Vec<String>,
}

impl From<String> for Refused {
    fn from(error: String) -> Self {
        Refused { error, warnings: Vec::new() }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.error)
    }
}

pub mod kind {
    use std::fmt::Debug;
    use std::sync::Arc;

    pub trait Kind {
        type LimitReq: std::fmt::Debug + Clone + Default;
        type LimitConn: std::fmt::Debug + Clone + Default;
        type AccessLog: std::fmt::Debug + Clone + Default;
        type ErrorLog: std::fmt::Debug + Clone + Default;
        type QuicHostKey: std::fmt::Debug + Clone + Default;
        type Resolver: std::fmt::Debug + Clone + Default;
        type LogCache: Debug + Clone + Default;
        type FileCache: Debug + Clone + Default;
        type CacheZone: Debug + Clone + Default;
        type Proxy: Debug + Clone + Default;
        type CertCache: Debug + Clone + Default;
        type ClientTls: Debug + Clone + Default;
        type ServerTls: Debug + Default;
        type Tables: Debug + Default;
        type MainLogs: Debug + Default;
        type LogPaths: Debug + Default;
        type Mail: Debug + Default;
        type Stream: Debug + Default;
        type Upstreams: Debug + Default;
        type Caches: Debug + Default;
    }

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Plain;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Runtime;

    impl Kind for Plain {
        type LimitReq = ();
        type LimitConn = ();
        type AccessLog = ();
        type ErrorLog = ();
        type QuicHostKey = ();
        type Resolver = ();
        type LogCache = ();
        type FileCache = ();
        type CacheZone = ();
        type Proxy = ();
        type CertCache = ();
        type ClientTls = ();
        type ServerTls = ();
        type Tables = ();
        type MainLogs = ();
        type LogPaths = ();
        type Mail = ();
        type Stream = ();
        type Upstreams = ();
        type Caches = ();
    }

    impl Kind for Runtime {
        type LimitReq = Vec<crate::limit::Limit>;
        type LimitConn = Vec<crate::limit::ConnLimit>;
        type AccessLog = Vec<std::sync::Arc<crate::log::AccessLog>>;
        type ErrorLog = Vec<(std::sync::Arc<crate::log::Log>, usize)>;
        type QuicHostKey = Option<std::sync::Arc<std::sync::OnceLock<Box<[u8]>>>>;
        type Resolver = Option<std::sync::Arc<crate::resolver::Resolver>>;
        type LogCache = Option<Arc<crate::log::Cache>>;
        type FileCache = Option<Arc<crate::ofc::Cache>>;
        type CacheZone = Option<super::CacheZone>;
        type Proxy = Option<Arc<super::Proxy>>;
        type CertCache = Option<Arc<crate::tls::CertCache>>;
        type ClientTls = Option<super::ssl::ClientSlot>;
        type ServerTls = Option<crate::tls::ServerTls>;
        type Tables = Arc<crate::vars::Tables>;
        type MainLogs = Vec<Arc<crate::log::Log>>;
        type LogPaths = Vec<(std::path::PathBuf, Arc<crate::log::Log>)>;
        type Mail = Vec<Arc<crate::mail::Server>>;
        type Stream = Vec<Arc<crate::stream_proxy::Server>>;
        type Upstreams = Vec<Arc<crate::upstream::Upstream>>;
        type Caches = Vec<Arc<crate::cache::Zone>>;
    }

    const _: fn(Vec<crate::limit::Limit>) -> <Runtime as Kind>::LimitReq = |v| v;
    const _: fn(Vec<crate::limit::ConnLimit>) -> <Runtime as Kind>::LimitConn = |v| v;
    const _: fn(Vec<std::sync::Arc<crate::log::AccessLog>>) -> <Runtime as Kind>::AccessLog = |v| v;
    const _: fn(Vec<(std::sync::Arc<crate::log::Log>, usize)>) -> <Runtime as Kind>::ErrorLog = |v| v;
    const _: fn(Option<std::sync::Arc<std::sync::OnceLock<Box<[u8]>>>>) -> <Runtime as Kind>::QuicHostKey = |v| v;
    const _: fn(Option<std::sync::Arc<crate::resolver::Resolver>>) -> <Runtime as Kind>::Resolver = |v| v;
}

pub type Level = LevelOf<kind::Runtime>;
pub type Op = OpOf<kind::Runtime>;
pub type SslTo = SslToOf<kind::Runtime>;
pub type Location = LocationOf<kind::Runtime>;
pub type Server = ServerOf<kind::Runtime>;
pub type Config = ConfigOf<kind::Runtime>;

type Reading = kind::Plain;
type ReadLevel = LevelOf<Reading>;
type ReadOp = OpOf<Reading>;
type ReadSslTo = SslToOf<Reading>;
type ReadLocation = LocationOf<Reading>;
type ReadServer = ServerOf<Reading>;
type ReadConfig = ConfigOf<Reading>;

macro_rules! level {
    ([$next:ident $($rest:ident)*] $($fields:tt)*) => { $next! { [$($rest)*] $($fields)* } };
    ([] $( $(#[$attr:meta])* $vis:vis $name:ident : $ty:ty $(= $default:expr)? , )*) => {
        #[derive(Debug, Clone, Default)]
        pub struct LevelOf<K: kind::Kind> {
            $( $(#[$attr])* $vis $name: $ty, )*
            pub of: std::marker::PhantomData<K>,
        }

        impl<K: kind::Kind + Default> LevelOf<K> {
            pub fn nginx() -> LevelOf<K> {
                LevelOf { $($( $name: $default, )?)* ..LevelOf::default() }
            }
        }

        impl build::Build<Level> for LevelOf<kind::Plain> {
            fn build(self, levels: &mut build::Levels) -> Level {
                Level { $( $name: build::Build::build(self.$name, levels), )* of: std::marker::PhantomData }
            }
        }
    };
}

level! {
    [gzip_level http2_level quic_level ssi_level filter_level charset_level dav_level mirror_level media_level rewrite_level log_level ssl_level access_level location_level http_level proxy_level cache_level backends_level]
    pub skipped: Vec<Skipped>,
    pub skipped_own: usize,
    pub script: Vec<OpOf<K>>,
    pub limit_except: Option<(Vec<String>, Arc<LevelOf<K>>, Written)>,
}

#[derive(Debug, Clone, Default)]
pub struct SslToOf<K: kind::Kind> {
    pub session_reuse: bool,
    pub certificate: Option<Template>,
    pub certificate_text: String,
    pub certificate_key: Option<Template>,
    pub password_file: Option<PathBuf>,
    pub certificate_vars: Option<(Template, Template, PathBuf)>,
    pub certificate_cache_id: Option<usize>,
    pub certificate_cache: K::CertCache,
    pub verify: bool,
    pub trusted_certificate: Option<PathBuf>,
    pub crl: Option<PathBuf>,
    pub verify_depth: usize,
    pub name: Option<Template>,
    pub server_name: bool,
    pub protocols: [bool; 2],
    pub ciphers: Option<String>,
    pub conf_commands: Vec<(String, String)>,
    pub tls_id: Option<usize>,
    pub tls: K::ClientTls,
}

#[derive(Debug)]
pub struct TryFiles {
    pub files: Vec<(Template, bool)>,
    pub fallback: Fallback,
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
pub struct LocationOf<K: kind::Kind> {
    pub kind: Match,
    pub path: String,
    pub level: LevelOf<K>,
    pub auto_redirect: bool,
    pub children: Vec<usize>,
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
pub struct ServerOf<K: kind::Kind> {
    pub listen: Vec<SocketAddr>,
    pub names: Vec<ServerName>,
    pub name: Arc<str>,
    pub level: LevelOf<K>,
    pub locations: Vec<LocationOf<K>>,
    pub children: Vec<usize>,
    pub ssl: Vec<SocketAddr>,
    pub tls: K::ServerTls,
    pub defaults: Vec<SocketAddr>,
    pub defaults_at: Vec<(SocketAddr, String)>,
    pub backlogs: Vec<(SocketAddr, i32)>,
    pub buffers: Vec<(SocketAddr, [Option<usize>; 2])>,
    pub ipv6only_off: Vec<SocketAddr>,
    pub reuseport: Vec<(SocketAddr, bool)>,
    pub sockopts: Vec<(SocketAddr, SockOpts)>,
    pub http2: Vec<SocketAddr>,
    pub proxy_protocol: Vec<SocketAddr>,
    pub sockets: Vec<(SocketAddr, bool)>,
    pub binds: Vec<SocketAddr>,
    pub named: bool,
    pub at: String,
    pub tables: K::Tables,
}

const TLS_FILES: &[&str] = &["ssl_certificate", "ssl_certificate_key", "ssl_password_file", "ssl_trusted_certificate", "ssl_client_certificate", "ssl_crl", "ssl_stapling_file", "ssl_dhparam", "ssl_session_ticket_key", "proxy_ssl_certificate", "proxy_ssl_certificate_key", "proxy_ssl_password_file", "proxy_ssl_trusted_certificate", "proxy_ssl_crl", "grpc_ssl_certificate", "grpc_ssl_certificate_key", "grpc_ssl_password_file", "grpc_ssl_trusted_certificate", "grpc_ssl_crl", "uwsgi_ssl_certificate", "uwsgi_ssl_certificate_key", "uwsgi_ssl_password_file", "uwsgi_ssl_trusted_certificate", "uwsgi_ssl_crl"];
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SockOpts {
    pub keepalive: Option<(bool, [u32; 3])>,
    pub deferred: bool,
    pub fastopen: Option<i32>,
    pub multipath: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Listening {
    pub backlog: Option<i32>,
    pub buffers: [Option<usize>; 2],
    pub ipv6only_off: bool,
    pub reuseport: bool,
    pub opts: SockOpts,
}

const LISTEN_WORDS: &[&str] = &["default_server", "default", "ssl", "http2", "quic", "proxy_protocol", "deferred", "bind", "reuseport", "multipath"];
const LISTEN_VALUES: &[&str] = &["fastopen", "backlog", "rcvbuf", "sndbuf", "accept_filter", "ipv6only", "so_keepalive"];

pub const LISTEN_BACKLOG: i32 = 511;

#[derive(Debug)]
pub struct ConfigOf<K: kind::Kind> {
    pub daemon: bool,
    pub pid: PathBuf,
    pub lock_file: PathBuf,
    pub rlimit_nofile: Option<u64>,
    pub rlimit_core: Option<u64>,
    pub priority: i32,
    pub cpu_affinity: Option<(bool, Vec<Vec<usize>>)>,
    pub master_process: bool,
    pub shutdown_timeout: Option<Duration>,
    pub timer_resolution: Duration,
    pub working_directory: Option<PathBuf>,
    pub env: Vec<String>,
    pub user: Option<User>,
    pub warnings: Vec<String>,
    pub ignored: Vec<String>,
    pub conflicts: Vec<(String, String)>,
    pub emerg_logs: K::MainLogs,
    pub alert_logs: K::MainLogs,
    pub crit_logs: K::MainLogs,
    pub notice_logs: K::MainLogs,
    pub warn_logs: K::MainLogs,
    pub logs: K::LogPaths,
    pub connections: usize,
    pub workers: usize,
    pub quic_bpf: bool,
    pub transparent: bool,
    pub temp_paths: Vec<PathBuf>,
    pub servers: Vec<ServerOf<K>>,
    pub mail: K::Mail,
    pub stream: K::Stream,
    pub upstreams: K::Upstreams,
    pub caches: K::Caches,
    pub user_variables: Vec<String>,
    pub capture_variables: Vec<String>,
}

impl Config {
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
    pub uid: u32,
    pub gid: u32,
}

struct Builder<'a> {
    prefix: &'a Path,
    host: &'a dyn Host,
    analysis: bool,
    unread: bool,
    notes: std::cell::RefCell<crate::config::Notes>,
    formats: HashMap<String, Format>,
    logs: log::Logs,
    upstreams: HashMap<String, upstream::HttpUpstream>,
    zones: cache::CacheZones,
    implicit: std::cell::RefCell<Resolved>,
    errors: Vec<log::ErrorPlain>,
    temp_paths: Vec<(PathBuf, Vec<usize>, Option<String>)>,
    location: String,
    location_no_uri: bool,
    listens: HashMap<(SocketAddr, bool), (bool, bool)>,
    ssl_zones: HashMap<String, u64>,
    limit_zones: Vec<crate::limit::ReqZonePlain>,
    conn_zones: Vec<crate::limit::ConnZonePlain>,
    ignored: Vec<String>,
    obsolete: Vec<String>,
    stream_logs: stream::StreamLogs,
    stream_maps: Vec<String>,
    stream_tables: crate::stream_proxy::Maps,
    stream_groups: Vec<stream::StreamUpstream>,
    thread_pools: Vec<String>,
    stream_conn_zones: Vec<crate::limit::ConnZonePlain<Vec<crate::stream_proxy::Piece>>>,
    streams: Vec<stream::StreamRead>,
    mails: Vec<mail::MailRead>,
    resolvers: plain::Resolvers,
    quic_keys: quic::PlainKeys,
    passes: HashMap<usize, PlainPass>,
    limits: plain::Limits,
    access_logs: plain::AccessLogs,
    error_logs: plain::ErrorLogs,
    cert_caches: plain::CertCaches,
    clients: Vec<bool>,
    stream_clients: usize,
    names: crate::vars::Names,
    set: Vec<String>,
    skips: Skips,
    journal: Vec<journal::Event>,
    geoip: Option<crate::geoip::Conf>,
    later: Vec<String>,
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
    error_log: Option<Vec<log::ErrorPlain>>,
    proxy_protocol: bool,
    smtp_auth: bool,
    xclient: bool,
    auth_http_headers: Option<String>,
    real_ip_from: Option<Vec<crate::geo::Net>>,
    resolver: Option<usize>,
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
    session_zone: Option<String>,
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
        MailLevel { server_name: None, timeout: Duration::from_secs(60), auth_http: None, protocol: None, capabilities: [None, None, None], auth: [None; 3], starttls: None, certificates: Vec::new(), keys: Vec::new(), verify: 0, client_certificate: None, trusted_certificate: None, pass_client_cert: false, max_errors: 5, proxy_timeout: Duration::from_secs(24 * 3600), pass_error_message: false, error_log: None, proxy_protocol: false, smtp_auth: false, xclient: true, auth_http_headers: None, real_ip_from: None, resolver: None, resolver_timeout: Duration::from_secs(30), client_buffer: 4096, imap_client_buffer: 4096, proxy_buffer: 4096, auth_http_timeout: Duration::from_secs(60), greeting_delay: Duration::ZERO, password_file: None, protocols: [true, true], ciphers: None, prefer: false, sessions: crate::tls::Sessions::default(), session_zone: None, conf_commands: Vec::new(), compress: false, crl: None, dhparam: None, curves: None, ticket_keys: Vec::new(), depth: 1 }
    }
}

#[cfg(test)]
pub fn build(main: &[Directive], prefix: &Path) -> Result<Config, String> {
    tests::checks_as_it_replays(main, prefix, &crate::host::Os, Vec::new());
    build_with(main, prefix, &crate::host::Os)
}

pub fn build_with(main: &[Directive], prefix: &Path, host: &dyn Host) -> Result<Config, String> {
    build_refusing(main, prefix, host).map_err(|r| r.error)
}

pub fn build_refusing(main: &[Directive], prefix: &Path, host: &dyn Host) -> Result<Config, Refused> {
    build_levels(main, prefix, host, &Default::default(), None)
}

pub fn analyze(main: &[Directive], prefix: &Path, host: &dyn Host, read: Vec<crate::config::Note>) -> (Result<Config, Refused>, Vec<crate::config::Note>) {
    let unprovided: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let mut notes = read;
    let built = build_levels(main, prefix, host, &unprovided, Some(&mut notes));
    note_unprovided(main, std::mem::take(&mut *unprovided.lock().unwrap()), &mut notes);
    (built, notes)
}

#[derive(Debug, PartialEq)]
pub struct Checked {
    pub ignored: Vec<String>,
    pub warnings: Vec<String>,
    pub conflicts: Vec<(String, String)>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn check(main: &[Directive], prefix: &Path, host: &dyn Host, mut notes: Vec<crate::config::Note>) -> (Result<Checked, Refused>, Vec<crate::config::Note>) {
    let Read { config, journal, unprovided, mut obsolete, error, .. } = match read(main, prefix, host, Some(&mut notes)) {
        Ok(read) => read,
        Err(refused) => return (Err(refused), notes),
    };
    note_unprovided(main, unprovided, &mut notes);
    let ReadConfig { ignored, mut warnings, conflicts, .. } = config;
    let checked = match journal::check(journal, error, host.files()) {
        Ok(()) => Ok(Checked { ignored, warnings, conflicts }),
        Err(error) => {
            warnings.append(&mut obsolete);
            Err(Refused { error, warnings })
        }
    };
    (checked, notes)
}

fn note_unprovided(main: &[Directive], names: Vec<String>, notes: &mut Vec<crate::config::Note>) {
    for name in names {
        let at = first_use(main, &name).or_else(|| main.first().map(|d| d.at.as_str())).unwrap_or_default().to_string();
        notes.push(crate::config::Note { at, what: format!("the value of ${name} is not known: twinx does not provide it") });
    }
}

fn first_use<'a>(block: &'a [Directive], name: &str) -> Option<&'a str> {
    let ends = |r: &str| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let uses = |a: &str| a.match_indices('$').any(|(i, _)| match a[i + 1..].strip_prefix('{') {
        Some(b) => b.strip_prefix(name).is_some_and(|r| r.starts_with('}')),
        None => a[i + 1..].strip_prefix(name).is_some_and(ends),
    });
    block.iter().find_map(|d| if d.args.iter().any(|a| uses(a)) { Some(d.at.as_str()) } else { d.block.as_deref().and_then(|b| first_use(b, name)) })
}

fn unread_includes(notes: &[crate::config::Note]) -> bool {
    notes.iter().any(|n| n.what.starts_with("include \"") && n.what.contains("\" not read: "))
}

fn hand(kept: Option<&mut Vec<crate::config::Note>>, notes: crate::config::Notes) {
    if let Some(kept) = kept { kept.extend(notes.into_vec()) }
}

fn build_levels(main: &[Directive], prefix: &Path, host: &dyn Host, unprovided: &std::sync::Arc<std::sync::Mutex<Vec<String>>>, notes: Option<&mut Vec<crate::config::Note>>) -> Result<Config, Refused> {
    let read = read(main, prefix, host, notes)?;
    if let Ok(inheritable) = inheritable(main) { crate::tls::new_configuration(inheritable) }
    build_read(read, unprovided)
}

struct Read {
    config: ReadConfig,
    journal: Vec<journal::Event>,
    names: crate::vars::Names,
    set: Vec<String>,
    geoip: Option<crate::geoip::Conf>,
    unprovided: Vec<String>,
    obsolete: Vec<String>,
    error: Result<(), String>,
    quic_keys: quic::PlainKeys,
    resolvers: plain::Resolvers,
    passes: HashMap<usize, PlainPass>,
    upstreams: HashMap<String, upstream::HttpUpstream>,
    implicit: Resolved,
    limits: plain::Limits,
    limit_zones: plain::LimitZones,
    formats: HashMap<String, Format>,
    logs: log::Logs,
    access_logs: plain::AccessLogs,
    error_logs: plain::ErrorLogs,
    cert_caches: plain::CertCaches,
    clients: usize,
    stream_clients: usize,
    session_zones: HashMap<String, u64>,
    zones: cache::CacheZones,
    stream: Vec<stream::StreamRead>,
    mail: Vec<mail::MailRead>,
    stream_conn_zones: Vec<crate::limit::ConnZonePlain<Vec<crate::stream_proxy::Piece>>>,
    stream_logs: stream::StreamLogs,
    stream_maps: crate::stream_proxy::Maps,
    stream_groups: Vec<stream::StreamUpstream>,
}

fn read(main: &[Directive], prefix: &Path, host: &dyn Host, kept: Option<&mut Vec<crate::config::Note>>) -> Result<Read, Refused> {
    let skipped;
    let mut skips = Skips::new();
    let mut user = Vec::new();
    let analysis = kept.is_some();
    let unread = kept.as_deref().is_some_and(|n| unread_includes(n));
    let mut notes = if analysis { crate::config::Notes::taking() } else { crate::config::Notes::default() };
    let main = if analysis {
        match skip_unimplemented(main, Some(Context::Main), &mut skips, &mut user, &mut notes) {
            Ok(s) => { skipped = s; &skipped[..] }
            Err(e) => { hand(kept, notes); return Err(e.into()) }
        }
    } else { main };
    let thread_pools = match thread_pools(main) {
        Ok(t) => t,
        Err(e) => { hand(kept, notes); return Err(e.into()) }
    };
    let combined = Format { line: Template::parse_in(&crate::vars::Names { analyzing: analysis, ..Default::default() }, COMBINED)?, escape: Escape::Default };
    let formats = HashMap::from([("combined".to_string(), combined)]);
    let mut b = Builder { prefix, host, analysis, unread, notes: std::cell::RefCell::new(notes), formats, logs: Default::default(), upstreams: HashMap::new(), zones: HashMap::new(), implicit: Default::default(), errors: Vec::new(), temp_paths: Vec::new(), location: String::new(), location_no_uri: false, listens: HashMap::new(), ssl_zones: HashMap::new(), limit_zones: Vec::new(), conn_zones: Vec::new(), ignored: Vec::new(), obsolete: Vec::new(), stream_logs: Default::default(), stream_maps: Vec::new(), stream_tables: Default::default(), stream_groups: Vec::new(), stream_conn_zones: Vec::new(), streams: Vec::new(), mails: Vec::new(), resolvers: HashMap::new(), quic_keys: HashMap::new(), passes: HashMap::new(), limits: Default::default(), access_logs: HashMap::new(), error_logs: HashMap::new(), cert_caches: HashMap::new(), clients: Vec::new(), stream_clients: 0, names: crate::vars::Names { user, analyzing: analysis, ..Default::default() }, set: Vec::new(), skips, geoip: None, journal: Vec::new(), thread_pools, later: Vec::new() };
    let mut config = ReadConfig { daemon: true, pid: prefix.join("logs/nginx.pid"), lock_file: prefix.join("logs/nginx.lock"), rlimit_nofile: None, rlimit_core: None, priority: 0, cpu_affinity: None, master_process: true, shutdown_timeout: None, timer_resolution: Duration::ZERO, working_directory: None, env: Vec::new(), user: None, warnings: Vec::new(), ignored: Vec::new(), conflicts: Vec::new(), emerg_logs: Default::default(), alert_logs: Default::default(), crit_logs: Default::default(), notice_logs: Default::default(), warn_logs: Default::default(), logs: Default::default(), connections: 512, workers: 1, quic_bpf: false, transparent: transparent(main), temp_paths: Vec::new(), servers: Vec::new(), mail: Default::default(), stream: Default::default(), upstreams: Default::default(), caches: Default::default(), user_variables: Vec::new(), capture_variables: Vec::new() };
    let error = fill(main, prefix, &mut b, &mut config);
    config.user_variables = b.names.user.clone();
    config.capture_variables = b.names.captures.clone();
    hand(kept, b.notes.take());
    let unprovided = std::mem::take(&mut *b.names.unprovided.lock().unwrap());
    Ok(Read { config, journal: std::mem::take(&mut b.journal), names: std::mem::take(&mut b.names), set: std::mem::take(&mut b.set), geoip: std::mem::take(&mut b.geoip), unprovided, obsolete: std::mem::take(&mut b.obsolete), error, quic_keys: std::mem::take(&mut b.quic_keys), resolvers: std::mem::take(&mut b.resolvers), passes: std::mem::take(&mut b.passes), upstreams: std::mem::take(&mut b.upstreams), implicit: b.implicit.take(), limits: std::mem::take(&mut b.limits), limit_zones: (std::mem::take(&mut b.limit_zones), std::mem::take(&mut b.conn_zones)), formats: std::mem::take(&mut b.formats), logs: std::mem::take(&mut b.logs), access_logs: std::mem::take(&mut b.access_logs), error_logs: std::mem::take(&mut b.error_logs), cert_caches: std::mem::take(&mut b.cert_caches), clients: b.clients.len(), stream_clients: b.stream_clients, session_zones: std::mem::take(&mut b.ssl_zones), zones: std::mem::take(&mut b.zones), stream: std::mem::take(&mut b.streams), mail: std::mem::take(&mut b.mails), stream_conn_zones: std::mem::take(&mut b.stream_conn_zones), stream_logs: std::mem::take(&mut b.stream_logs), stream_maps: std::mem::take(&mut b.stream_tables), stream_groups: std::mem::take(&mut b.stream_groups) })
}

fn build_read(read: Read, unprovided: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Result<Config, Refused> {
    let Read { config, journal, mut names, set, geoip, unprovided: read_unprovided, mut obsolete, error, quic_keys, resolvers, passes, upstreams, implicit, limits, limit_zones, formats, logs: log::Logs { list, paths, main: main_logs, access }, access_logs, error_logs, cert_caches, clients, stream_clients, session_zones, zones, stream, mail, stream_conn_zones, stream_logs, stream_maps, stream_groups } = read;
    let mut config: Config = build::Build::build(config, &mut build::Levels::default());
    let resolvers = plain::build_resolvers(resolvers);
    let groups = build_upstreams(upstreams, &resolvers);
    config.upstreams = groups.values().cloned().collect();
    let passes = build_passes(passes, &groups, &build_implicit(implicit));
    {
        let mut kept = unprovided.lock().unwrap();
        for name in read_unprovided { if !kept.contains(&name) { kept.push(name) } }
    }
    names.unprovided = Arc::clone(unprovided);
    let limit_zones = crate::limit::Zones { req: crate::limit::build_zones(limit_zones.0), conn: crate::limit::build_conn_zones(limit_zones.1), stream_conn: crate::limit::build_conn_zones(stream_conn_zones) };
    let limits = plain::build_limits(limits, &limit_zones);
    let cert_caches: plain::BuiltCertCaches = cert_caches.into_iter().map(|(id, p)| (id, p.map(ssl::cert_cache_of))).collect();
    let session_zones: plain::BuiltSessionZones = session_zones.into_keys().map(|name| (name, Default::default())).collect();
    let quic_keys: quic::BuiltKeys = quic_keys.into_iter().map(|(id, (_, key))| (id, quic::host_key(key))).collect();
    let zones = Arc::new(cache::cache_zones_of(&zones));
    config.caches = zones.values().cloned().collect();
    let logs = log::build_logs(list);
    logs.install_main(&mut config, paths, &main_logs);
    let access = logs.access(access, formats);
    let access_logs: plain::BuiltAccessLogs = access_logs.into_iter().map(|(id, l)| (id, l.into_iter().map(|i| Arc::clone(&access[i])).collect())).collect();
    let error_logs: plain::BuiltErrorLogs = error_logs.into_iter().map(|(id, l)| (id, logs.errors(&l))).collect();
    config.mail = mail::build_servers(mail, &logs, &resolvers);
    let stream_groups = stream::build_groups(stream_groups, &resolvers);
    let stream_clients = ssl::client_slots(stream_clients);
    config.stream = stream::build_servers(stream, &limit_zones.stream_conn, (stream_logs, &logs), stream_maps, &stream_groups, (&cert_caches, &session_zones, &stream_clients, &resolvers));
    plain::install(&mut config.servers, plain::Shared { passes: &passes, limits: &limits, access_logs: &access_logs, error_logs: &error_logs, quic_keys: &quic_keys, cert_caches: &cert_caches, resolvers: &resolvers, zones: &zones, names: &names, files: HashMap::new(), logs: HashMap::new(), caches: HashMap::new() });
    let clients = ssl::client_slots(clients);
    plain::install_clients(&mut config.servers, &clients, &cert_caches);
    let (filled, built) = journal::replay_names(journal, error, &names, ssl::Built::with_cert_caches(cert_caches).with_quic_keys(quic_keys).with_limit_zones(limit_zones).with_session_zones(session_zones).with_clients(clients, stream_clients).with_logs(logs.files), &zones, (&groups, &stream_groups));
    built.install(&mut config);
    match filled {
        Ok(()) => {
            let tables = Arc::new(crate::vars::Tables { names, set, geoip: geoip.map(Arc::new) });
            for server in &mut config.servers { server.tables = tables.clone() }
            Ok(config)
        }
        Err(e) => {
            config.warnings.append(&mut obsolete);
            Err(Refused { error: e, warnings: config.warnings })
        }
    }
}

fn inheritable(main: &[Directive]) -> Result<bool, String> {
    main.iter().find(|d| d.name == "ssl_object_cache_inheritable").map_or(Ok(true), |d| flag(d).map_err(|e| format!("{e} in {}", d.at)))
}

fn fill(main: &[Directive], prefix: &Path, b: &mut Builder<'_>, config: &mut ReadConfig) -> Result<(), String> {
    inheritable(main)?;
    for d in main.iter().filter(|d| d.name == "error_log") {
        b.check(d, MAIN)?;
        let log = b.error_log(&d.args, &d.at)?;
        b.errors.push(log);
        b.error_logs.insert(std::ptr::from_ref(d) as usize, b.errors.clone());
    }
    for (i, d) in main.iter().enumerate() {
        b.check(d, MAIN)?;
        if d.name == "user" && !b.host.root() {
            if !b.analysis { config.warnings.push(format!("the \"user\" directive makes sense only if the master process runs with super-user privileges, ignored in {}", d.at)) }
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
            "lock_file" => config.lock_file = b.path(&d.args[0]),
            "debug_points" if ["stop", "abort"].iter().any(|v| v.eq_ignore_ascii_case(&d.args[0])) => {}
            "debug_points" => return Err(format!("invalid value \"{}\" in {}", d.args[0], d.at)),
            "pcre_jit" => _ = flag(d).map_err(|e| format!("{e} in {}", d.at))?,
            "worker_rlimit_nofile" => config.rlimit_nofile = Some(d.args[0].parse().map_err(|_| format!("invalid number in {}", d.at))?),
            "worker_processes" if d.args[0] == "auto" => config.workers = b.host.cpus(),
            "worker_processes" => config.workers = d.args[0].parse::<u32>().map_err(|_| format!("invalid value \"{}\" in \"worker_processes\" directive in {}", d.args[0], d.at))? as usize,
            "worker_cpu_affinity" => config.cpu_affinity = Some(cpu_affinity(b.host, d)?),
            "load_module" => load_module(b.host.files(), &main[..i], d, prefix, &mut b.journal, b.analysis)?,
            "quic_bpf" => config.quic_bpf = flag(d).map_err(|e| format!("{e} in {}", d.at))?,
            "timer_resolution" => config.timer_resolution = millis(&d.args[0]).map_err(|e| format!("\"timer_resolution\" directive {e} in {}", d.at))?,
            "worker_shutdown_timeout" => config.shutdown_timeout = Some(millis(&d.args[0]).map_err(|e| format!("{e} in {}", d.at))?),
            "working_directory" => config.working_directory = Some(d.args[0].clone().into()),
            "env" => config.env.push(d.args[0].clone()),
            "user" if b.analysis => {}
            "user" => config.user = Some(user(b.host, d)?),
            "error_log" => {
                let level = log_level(&d.args, &d.at)?;
                b.logs.main.push((b.errors[b.logs.main.len()].0, level));
            }
            "events" => for (j, e) in d.block.iter().flatten().enumerate() {
                b.check(e, EVENTS)?;
                once(&d.block.as_deref().unwrap_or_default()[..j], e)?;
                match e.name.as_str() {
                    "worker_connections" => {
                        let n = Some(&e.args[0]).filter(|v| v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse().ok());
                        config.connections = n.filter(|&n| n <= isize::MAX as usize).ok_or_else(|| format!("invalid number \"{}\" in {}", e.args[0], e.at))?;
                    }
                    "multi_accept" | "accept_mutex" => { flag(e).map_err(|m| format!("{m} in {}", e.at))?; }
                    "accept_mutex_delay" => { millis(&e.args[0]).map_err(|m| format!("\"{}\" directive {m} in {}", e.name, e.at))?; }
                    "epoll_events" | "worker_aio_requests" => if !atoi(&e.args[0]) {
                        return Err(format!("\"{}\" directive invalid number in {}", e.name, e.at))
                    },
                    "debug_connection" => config.warnings.push(format!("\"debug_connection\" is ignored, you need to rebuild nginx using --with-debug option to enable it in {}", e.at)),
                    "use" if e.args[0] != "epoll" => return Err(format!("invalid event type \"{}\" in {}", e.args[0], e.at)),
                    _ => {}
                }
            },
            "http" => {
                let block = d.block.as_deref().unwrap_or_default();
                let errors = main.iter().rfind(|d| d.name == "error_log").map(|d| std::ptr::from_ref(d) as usize);
                config.servers = b.http(block, errors).map_err(|e| hash_error_first(b.host, block, e))?;
                b.journal.push(journal::Event::End(journal::Block::Http));
                config.ignored = std::mem::take(&mut b.ignored);
                config.warnings.append(&mut b.obsolete);
                config.conflicts = conflicting_names(block, &config.servers);
                config.warnings.extend(numbers_and_maps(b.host, block)?);
                config.warnings.extend(level_hashes(b.host, block)?);
                variables_hash(b.host, block, false, &mut config.warnings)?;
                let names: Vec<Vec<String>> = block.iter().filter(|d| d.name == "server").map(block_server_names).collect();
                let sockets: Vec<Vec<(SocketAddr, bool)>> = config.servers.iter().map(|s| s.sockets.clone()).collect();
                config.warnings.extend(server_names_hash(b.host, block, &names, &sockets)?);
                config.conflicts.extend(dropped_arrays(block));
                config.conflicts.extend(proxy_pass_slashes(block));
                if b.analysis { config.conflicts.extend(location_order(block)) }
                config.conflicts.extend(skipped_try_files(block));
                if b.analysis { let mut notes = b.notes(); config.conflicts.extend(fastcgi_traps(block, &b.skips, b.unread, &mut notes)); b.keep(notes) }
            }
            "mail" => {
                b.mails = b.mail(d.block.as_deref().unwrap_or_default())?;
                b.journal.push(journal::Event::End(journal::Block::Mail));
                config.warnings.append(&mut b.obsolete);
            }
            "stream" => {
                let block = d.block.as_deref().unwrap_or_default();
                b.streams = b.stream(block).map_err(|e| hash_error_first(b.host, block, e))?;
                let hashes = numbers_and_maps(b.host, block);
                if b.analysis || hashes.is_ok() { b.journal.push(journal::Event::End(journal::Block::Stream)) }
                config.warnings.extend(hashes?);
                variables_hash(b.host, block, true, &mut config.warnings)?;
                let names: Vec<Vec<String>> = b.streams.iter()
                    .map(|s| if s.level.names.is_empty() && s.level.name_regexes.is_empty() { vec![String::new()] } else { s.level.names.clone() }).collect();
                let sockets: Vec<Vec<(SocketAddr, bool)>> = b.streams.iter()
                    .map(|s| s.server.listen.iter().map(|a| (*a, false)).chain(s.server.udp_listen.iter().map(|a| (*a, true))).collect()).collect();
                config.warnings.extend(server_names_hash(b.host, block, &names, &sockets)?);
                config.warnings.append(&mut b.obsolete);
            }
            _ => {}
        }
    }
    if !main.iter().any(|d| d.name == "events") { return Err("no \"events\" section in configuration".into()); }
    if config.user.is_none() && !b.analysis && b.host.root() { config.user = Some(default_user(b.host)?) }
    let mut listening: Vec<&SocketAddr> = config.servers.iter().flat_map(|s| &s.listen).chain(b.mails.iter().flat_map(|s| &s.server.listen)).chain(b.streams.iter().flat_map(|s| &s.server.listen)).collect();
    listening.sort();
    listening.dedup();
    let mut udp: Vec<&SocketAddr> = b.streams.iter().flat_map(|s| &s.server.udp_listen).collect();
    udp.sort();
    udp.dedup();
    listening.extend(udp);
    if config.connections < listening.len() + 1 { return Err(format!("{} worker_connections are not enough for {} listening sockets", config.connections, listening.len())); }
    config.temp_paths = std::mem::take(&mut b.temp_paths).into_iter().map(|t| t.0).collect();
    if let Some((false, masks)) = &config.cpu_affinity && masks.len() != 1 && masks.len() != config.workers {
        config.warnings.push("the number of \"worker_processes\" is not equal to the number of \"worker_cpu_affinity\" masks, using last mask for remaining worker processes".into());
    }
    Ok(())
}

fn skip_unimplemented(block: &[Directive], ctx: Option<Context>, skips: &mut Skips, user: &mut Vec<String>, notes: &mut crate::config::Notes) -> Result<Vec<Directive>, String> {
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
        if !directives().any(|s| s.0 == d.name) {
            let name = &d.name;
            note_unread(d, ctx, notes)?;
            if nginx_has(name) {
                if let Some(level) = level {
                    let (file, line) = d.at.rsplit_once(':').map_or((d.at.as_str(), 0), |(f, l)| (f, l.parse().unwrap_or(0)));
                    kept.push(Skipped { name: name.clone(), args: d.args.clone(), file: file.into(), line, level });
                }
            }
            if let Some(var) = defined_variable(d) {
                crate::vars::add_user(user, var);
            }
            if let (Some(inner), Some(Context::Stream)) = (d.block.as_deref(), ctx.and_then(|c| inner_context(c, name))) {
                check_stream_variables(inner)?;
            }
            continue;
        }
        let inner_ctx = ctx.and_then(|c| inner_context(c, &d.name));
        let inner = d.block.as_deref().filter(|_| !DATA_BLOCKS.contains(&d.name.as_str())).map(|b| skip_unimplemented(b, inner_ctx, skips, user, notes)).transpose()?;
        out.push(Directive { name: d.name.clone(), args: d.args.clone(), block: inner.or_else(|| d.block.clone()), at: d.at.clone(), end: d.end.clone() });
    }
    if !kept.is_empty() { skips.insert(out.as_ptr() as usize, kept); }
    Ok(out)
}

fn engine_context(ctx: u16) -> Option<Context> {
    Some(match ctx {
        MAIN => Context::Main,
        EVENTS => Context::Events,
        HTTP => Context::Http,
        SRV => Context::HttpServer,
        LOC => Context::HttpLocation,
        UPS => Context::HttpUpstream,
        LIF => Context::HttpLocationIf,
        SIF => Context::HttpServerIf,
        LMT => Context::HttpLimitExcept,
        MAIL => Context::Mail,
        MSRV => Context::MailServer,
        STREAM => Context::Stream,
        SSRV => Context::StreamServer,
        SUPS => Context::StreamUpstream,
        _ => return None,
    })
}

fn check_directive(d: &Directive, ctx: u16) -> Result<(), String> {
    engine_context(ctx).map_or(Ok(()), |c| twinx_engine::check::check_directive(d, c))
}

#[derive(Default)]
struct Pending<'d> {
    certs: [Option<Vec<PathBuf>>; 2],
    commands: Option<Vec<(String, String)>>,
    ticket_keys: Option<Vec<PathBuf>>,
    proxy_headers: Option<Vec<(String, Template, Written)>>,
    grpc_headers: Option<Vec<(String, Template, Written)>>,
    uwsgi_params: Option<Vec<(String, Template, bool)>>,
    scgi_params: Option<Vec<(String, Template, bool)>>,
    fastcgi_params: Option<Vec<(String, Template, bool)>>,
    catch_stderr: Option<Vec<String>>,
    hidden: Option<Vec<String>>,
    passed: Option<Vec<String>>,
    fastcgi_hidden: Option<Vec<String>>,
    fastcgi_passed: Option<Vec<String>>,
    grpc_hidden: Option<Vec<String>>,
    grpc_passed: Option<Vec<String>>,
    scgi_hidden: Option<Vec<String>>,
    scgi_passed: Option<Vec<String>>,
    uwsgi_hidden: Option<Vec<String>>,
    uwsgi_passed: Option<Vec<String>>,
    cookies: [Option<Option<Vec<CookieRewrite>>>; 2],
    flags: Option<Option<Vec<CookieFlags>>>,
    redirects: Option<Option<Vec<CookieRewrite>>>,
    own_proxy: bool,
    own_tls: [bool; 3],
    own_commands: [bool; 3],
    logs: Option<log::AccessList>,
    errors: Option<Vec<log::ErrorPlain>>,
    pages: Option<Vec<ErrorPage>>,
    types: Option<HashMap<String, String>>,
    ifs: Vec<(usize, &'d Directive)>,
    auth_sets: Option<Vec<ReadOp>>,
    limit_args: Vec<Vec<String>>,
    conn_args: Vec<Vec<String>>,
    real_from: Option<Vec<crate::geo::Net>>,
    access: Option<Vec<(Option<crate::geo::Net>, bool)>>,
    secure_link: [Option<&'d Directive>; 3],
    headers: Option<Vec<(String, Template, bool, Written)>>,
    trailers: Option<Vec<(String, Template, bool, Written)>>,
    mirrors: Option<Vec<String>>,
    browser: Option<crate::browser::Browser>,
    subs: Option<Vec<(Template, Template)>>,
    disables: Option<Vec<regex::Regex>>,
}

impl Builder<'_> {
    fn resolver(&mut self, d: &Directive) -> Result<usize, String> {
        let id = std::ptr::from_ref(d) as usize;
        if self.resolvers.contains_key(&id) { return Ok(id) }
        let params = self.resolver_noting(&d.args, &d.at)?;
        self.resolvers.insert(id, params);
        Ok(id)
    }

    fn check(&self, d: &Directive, ctx: u16) -> Result<(), String> {
        check_directive(d, ctx)
    }

    fn ssl_to(&self, d: &Directive, rest: &str, s: &mut ReadSslTo) -> Result<(), String> {
        let a = &d.args[0];
        match rest {
            "session_reuse" => s.session_reuse = flag(d)?,
            "certificate" => (s.certificate, s.certificate_text) = (Some(self.template(a)?), a.clone()),
            "certificate_key" => s.certificate_key = Some(self.template(a)?),
            "password_file" => s.password_file = Some(self.path(a)),
            "verify" => s.verify = flag(d)?,
            "trusted_certificate" => s.trusted_certificate = (!a.is_empty()).then(|| self.path(a)),
            "crl" => s.crl = (!a.is_empty()).then(|| self.path(a)),
            "verify_depth" => s.verify_depth = a.parse().map_err(|_| format!("invalid value \"{a}\" in \"{}\" directive", d.name))?,
            "server_name" => s.server_name = flag(d)?,
            "protocols" => s.protocols = protocols(&d.args)?,
            "ciphers" => s.ciphers = Some(a.clone()),
            "conf_command" => s.conf_commands.push((a.clone(), if conf_command_file(a) { self.path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() })),
            "name" => s.name = Some(self.template(a)?),
            _ => {}
        }
        Ok(())
    }

    fn note(&self, at: &str, what: String) {
        self.notes.borrow_mut().note(at, what)
    }

    fn notes(&self) -> crate::config::Notes {
        if self.analysis { crate::config::Notes::taking() } else { crate::config::Notes::default() }
    }

    fn keep(&self, notes: crate::config::Notes) {
        for n in notes.into_vec() { self.note(&n.at, n.what) }
    }

    fn resolver_noting(&self, args: &[String], at: &str) -> Result<crate::resolver::Params, String> {
        let mut notes = self.notes();
        let r = crate::resolver::Params::parse(args, at, &mut notes);
        self.keep(notes);
        r
    }

    fn unimplemented_stream(&self, at: &str, what: String) -> Result<(), String> {
        if self.analysis { self.note(at, what); Ok(()) } else { Err(format!("{what} in {at}")) }
    }

    fn ssl_to_tls(&mut self, s: &mut ReadSslTo, used: bool, module: &str, own: bool) {
        let after = s.tls_id.filter(|_| !own);
        if after.is_some_and(|id| self.clients[id]) { return }
        let names = s.certificate.clone().zip(s.certificate_key.clone()).filter(|(c, _)| !c.0.is_empty());
        let fixed = names.as_ref().and_then(|(c, k)| text(c).zip(text(k))).map(|(c, k)| (self.path(&c), crate::tls::key_path(self.prefix, &k)));
        s.certificate_vars = names.filter(|_| fixed.is_none()).map(|(c, k)| (c, k, self.prefix.to_path_buf()));
        let keyless = s.certificate.as_ref().filter(|c| !c.0.is_empty() && s.certificate_key.is_none()).map(|_| s.certificate_text.clone());
        let load = ssl::ClientLoad { commands: s.conf_commands.clone(), protocols: s.protocols, fixed, keyless, password: s.password_file.clone(), verify: (s.verify, s.trusted_certificate.clone(), s.crl.clone(), s.verify_depth), ciphers: s.ciphers.clone(), reuse: s.session_reuse, server_name: s.server_name, used, module: module.to_string(), analyzing: self.analysis };
        let id = self.clients.len();
        let checked = self.analysis.then(|| ssl::check_client(&load));
        self.clients.push(matches!(checked, Some(Ok(true))));
        s.tls_id = Some(id);
        let phase = if matches!(checked, Some(Ok(_))) { journal::Phase::Directive } else { journal::Phase::BlockEnd(journal::Block::Http) };
        self.journal.push(journal::Event::Load(phase, journal::Load::Tls(ssl::Load::Client { load: Box::new(load), id, after })));
    }

    fn template(&self, s: &str) -> Result<Template, String> {
        Template::parse_in(&self.names, s)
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

    fn default_redirect(&self, p: &PassFacts) -> Option<CookieRewrite> {
        let text = |s: String| Template::new(vec![Part::Text(s)]);
        let url = format!("{}://{}{}", if p.ssl { "https" } else { "http" }, p.host, p.uri.as_deref().unwrap_or("/"));
        let replacement = if p.uri.is_some() { self.location.clone() } else { "/".to_string() };
        (!p.variable).then(|| CookieRewrite { pattern: CookiePattern::Text(text(url)), replacement: text(replacement) })
    }

    fn pass(&self, module: PassModule, a: &str) -> Result<PlainPass, String> {
        let wrapped = |plain: &str, secure: &str| match (a.strip_prefix(plain), a.strip_prefix(secure)) { (Some(r), _) => format!("http://{r}"), (_, Some(r)) => format!("https://{r}"), _ => format!("http://{a}") };
        let url = match module {
            PassModule::Proxy => return self.proxy(a),
            PassModule::Fastcgi | PassModule::Memcached => return self.proxy(&format!("http://{a}")),
            PassModule::Grpc => wrapped("grpc://", "grpcs://"),
            PassModule::Uwsgi => wrapped("uwsgi://", "suwsgi://"),
            PassModule::Scgi => format!("http://{a}"),
        };
        let mut proxy = self.proxy(&url).map_err(|e| e.replace(&url, a))?;
        if proxy.url.is_some() { (proxy.url, proxy.grpc) = (Some(self.template(if module == PassModule::Grpc { a } else { url.as_str() })?), module == PassModule::Grpc); }
        if proxy.uri.is_some() { return Err(format!("invalid host in upstream \"{a}\"")); }
        Ok(proxy)
    }

    fn record_pass(&mut self, module: PassModule, d: &Directive) -> Result<PlainPass, String> {
        let plain = self.pass(module, &d.args[0])?;
        self.passes.insert(std::ptr::from_ref(d) as usize, plain.clone());
        Ok(plain)
    }

    fn unresolved_name(&self, pass: &PlainPass) -> Option<Arc<str>> {
        let PassGroup::Implicit(key) = &pass.group else { return None };
        match self.implicit.borrow().get(key)?.1.first()? { Addr::Name(name, _) => Some(name.clone()), _ => None }
    }

    fn proxy(&self, url: &str) -> Result<PlainPass, String> {
        let template = self.template(url)?;
        if template.0.iter().any(|p| matches!(p, Part::Var(_))) {
            return Ok(PlainPass { host: String::new(), ssl: false, uri: None, url: Some(template), grpc: false, group: PassGroup::Variable });
        }
        let (rest, ssl) = url.strip_prefix("http://").map(|r| (r, false)).or_else(|| Some((url.strip_prefix("https://")?, true))).ok_or_else(|| format!("invalid URL prefix in \"{url}\""))?;
        if let Some((path, uri)) = unix_url(rest) {
            return Ok(PlainPass { host: "localhost".into(), ssl, uri, url: None, grpc: false, group: PassGroup::Unix(Addr::Unix(Path::new(path).into())) });
        }
        let (host, uri) = rest.find('/').map_or((rest, None), |i| (&rest[..i], Some(rest[i..].to_string())));
        if host_port(host, 80).is_some_and(|(_, port)| port == 0) { return Err(format!("invalid port in upstream \"{rest}\"")); }
        let implicit = || {
            let (name, port) = host_port(host, if ssl { 443 } else { 80 }).ok_or(())?;
            let key = format!("{}:{port}", name.to_ascii_lowercase());
            let mut implicit = self.implicit.borrow_mut();
            if implicit.contains_key(&key) { return Ok(PassGroup::Implicit(key)); }
            let addrs = match unresolved(name, self.analysis) {
                Some(name) => vec![Addr::Name(name.into(), port)],
                None => addresses(self.host, name, port).into_iter().map(Addr::from).collect(),
            };
            if addrs.is_empty() { return Err(()); }
            implicit.insert(key.clone(), (name.to_string(), addrs));
            Ok(PassGroup::Implicit(key))
        };
        let group = self.group(host)?.map(PassGroup::Named).map_or_else(implicit, Ok);
        let group = group.map_err(|_| format!("host not found in upstream \"{host}\""))?;
        Ok(PlainPass { host: host.to_string(), ssl, uri, url: None, grpc: false, group })
    }

    fn written<'a>(&'a self, name: &'a str) -> &'a str {
        self.later.iter().find(|u| u.eq_ignore_ascii_case(name)).map_or(name, String::as_str)
    }

    fn group(&self, host: &str) -> Result<Option<String>, String> {
        let named = |name: &str| self.upstreams.keys().find(|u| u.eq_ignore_ascii_case(name)).cloned();
        if let Some(up) = named(host) { return Ok(Some(up)) }
        match host.rsplit_once(':') {
            Some((name, port)) if named(name).is_some() => Err(port_refused(self.written(name), port)),
            _ => Ok(None),
        }
    }
}

pub(super) fn later_upstreams(block: &[Directive], server: &Directive) -> Vec<String> {
    block.iter().skip_while(|d| !std::ptr::eq(*d, server)).filter(|d| d.name == "upstream").filter_map(|d| d.args.first().cloned()).collect()
}

pub(crate) fn port_refused(name: &str, port: &str) -> String {
    format!("upstream \"{name}\" may not have port {}", port.parse::<u16>().map_or_else(|_| port.to_string(), |p| p.to_string()))
}

impl Config {
    pub fn worker_cpus(&self, n: usize) -> Option<Vec<usize>> {
        let (auto, masks) = self.cpu_affinity.as_ref()?;
        let last = masks.last()?;
        if !auto { return Some(masks.get(n).unwrap_or(last).clone()) }
        (!last.is_empty()).then(|| vec![last[n % last.len()]])
    }
}

fn once(before: &[Directive], d: &Directive) -> Result<(), String> {
    let off = (d.name == "proxy_redirect" || d.name.starts_with("proxy_cookie_")) && before.iter().any(|b| b.name == d.name && b.args == ["off"]);
    if !off && REPEATED.contains(&d.name.as_str()) { return Ok(()) }
    if d.name.starts_with("map_hash_") && before.iter().any(|b| b.name == "map") { return Err(format!("\"{}\" directive is duplicate in {}", d.name, d.at)) }
    let other = match d.name.as_str() { "root" => "alias", "alias" => "root", _ => "" };
    let field = |n: &str| match n { "proxy_downstream_buffer" | "proxy_upstream_buffer" => "proxy_buffer_size", _ => n }.to_string();
    let Some(b) = before.iter().find(|b| field(&b.name) == field(&d.name) || b.name == other) else { return Ok(()) };
    let earlier = if b.name == other { format!(", \"{other}\" directive was specified earlier") } else { String::new() };
    Err(format!("\"{}\" directive is duplicate{earlier} in {}", d.name, d.at))
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Prefix, Exact, Named, Regex }

pub fn unix_url(rest: &str) -> Option<(&str, Option<String>)> {
    let path = rest.get(..5).filter(|p| p.eq_ignore_ascii_case("unix:")).map(|_| &rest[5..])?;
    Some(path.split_once(':').map_or((path, None), |(p, uri)| (p, Some(uri.to_string()))))
}

pub fn host_port(host: &str, default: u16) -> Option<(&str, u16)> {
    let (name, port) = match host.rsplit_once(':') { Some((n, p)) if !p.contains(']') => (n, p.parse().ok()?), _ => (host, default) };
    Some((name.strip_prefix('[').and_then(|n| n.strip_suffix(']')).unwrap_or(name), port))
}

pub fn addresses(host: &dyn Host, name: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = name.parse::<IpAddr>() { return vec![SocketAddr::new(ip, port)]; }
    let mut ips = host.addrinfo(name);
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

pub(super) fn socket_addrs(host: &dyn Host, s: &str) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = s.parse::<SocketAddr>() { return Ok(vec![addr]) }
    let invalid = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.to_string());
    let (name, port) = s.rsplit_once(':').ok_or_else(|| invalid("invalid socket address"))?;
    host.resolve(name, port.parse().map_err(|_| invalid("invalid port value"))?)
}

fn proxy_bind(names: &crate::vars::Names, args: &[String]) -> Result<Option<(Template, bool)>, String> {
    if args.len() == 1 && args[0] == "off" { return Ok(None); }
    if let Some(a) = args.get(1).filter(|a| *a != "transparent") { return Err(format!("invalid parameter \"{a}\"")); }
    let address = Template::parse_in(names, &args[0])?;
    let literal = address.0.iter().all(|p| matches!(p, Part::Text(_)));
    if literal && local_addr(&args[0]).is_none() { return Err(format!("invalid address \"{}\"", args[0])); }
    Ok(Some((address, args.len() == 2)))
}

pub fn local_addr(s: &str) -> Option<SocketAddr> {
    let ip = |a: &str| a.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0));
    ip(s).or_else(|| s.strip_prefix('[')?.strip_suffix(']').and_then(ip)).or_else(|| s.parse().ok())
}

struct LogParameters {
    buffer: Option<(usize, Option<Duration>)>,
    gzip: Option<u32>,
    condition: Option<String>,
}

fn text(t: &Template) -> Option<String> {
    t.0.iter().map(|p| match p { Part::Text(t) => Some(t.as_str()), Part::Var(_) => None }).collect()
}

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

    fn build(mut self, host: &dyn Host, name: &str, max: u64, bucket: u64) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        if !self.exact.is_empty() {
            let keys: Vec<Option<&str>> = self.exact.iter().map(|k| Some(k.as_str())).collect();
            out.extend(hash_init(host, name, &keys, max, bucket)?);
        }
        let dns = |k: &Vec<u8>| k.iter().map(|&c| if c == b'.' { b' ' } else { c }).collect::<Vec<u8>>();
        for list in [&mut self.head, &mut self.tail] {
            if list.is_empty() { continue }
            list.sort_by_key(dns);
            wildcard_init(host, name, list, max, bucket, &mut out)?;
        }
        Ok(out)
    }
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

pub(crate) fn flag(d: &Directive) -> Result<bool, String> {
    let (value, name) = (&d.args[0], &d.name);
    let found = [("on", true), ("off", false)].into_iter().find(|f| f.0 == value.to_ascii_lowercase()).map(|f| f.1);
    found.ok_or_else(|| format!("invalid value \"{value}\" in \"{name}\" directive, it must be \"on\" or \"off\""))
}

fn size_value(names: &crate::vars::Names, s: &str) -> Result<Template, String> {
    let t = Template::parse_in(names, s)?;
    if t.0.iter().all(|p| matches!(p, Part::Text(_))) { size(s)?; }
    Ok(t)
}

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

pub(crate) fn page_size() -> u64 {
    crate::host::Os.page_size()
}

fn atoi(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i64>().is_ok()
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

fn unresolved(name: &str, analysis: bool) -> Option<&str> {
    (analysis && !name.is_empty() && name.parse::<IpAddr>().is_err() && name.parse::<u16>().is_err()).then_some(name)
}

type Resolving = Option<(String, u16, Option<String>)>;

#[cfg(test)]
mod tests;
