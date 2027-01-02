use core::net::{IpAddr, SocketAddr};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::addr::{Socket, socket_addrs, unix_path, url_error};
pub use crate::addr::{addresses, host_port, local_addr, unix_url};
use crate::check::{DATA_BLOCKS, defined_variable, inner_context, note_inside, note_unread};
use crate::config::{Directive, Note, NoteKind, Unread};
use crate::cookie::{cookie_flags, cookie_rewrite};
pub use crate::cookie::{COOKIE_FLAGS, CookieFlags, CookiePattern, CookieRewrite};
use crate::directive_checks::{Refusal, nginx_has, nginx_takes};
use crate::directive_notes::not_implemented;
pub use crate::gzip::GZIP_PROXIED;
use crate::host::Host;
use crate::inherit::inherited;
pub use crate::inherit::Inherit;
use crate::listen::{http_listening, listen, listen_name, listen_ports, mail_listening, not_looked_up, shown, stream_listening, unchecked_host};
pub use crate::listen::{LISTEN_BACKLOG, Listening, SockOpts};
use crate::location::{error_page, location, try_files};
pub use crate::location::{ErrorPage, Fallback, Match, TryFiles};
use crate::log::Format;
use crate::nginx_directives::Context;
use crate::pass::{PassGroup, PassModule, PlainPass, proxy_bind};
pub use crate::pass::PassFacts;
use crate::pattern::{BytesRegex, Regex, capture_names};
pub use crate::refused::Refused;
use crate::rewrite::{condition, ret, rewrite};
pub use crate::rewrite::{Condition, Flag, Rewrite};
use crate::server_name::{regex_captures, server_name};
pub use crate::server_name::ServerName;
use crate::template::Escape;
use crate::tls_names::{conf_command_file, conf_commands, protocols, protocols_at};
use crate::units::{atoi, check_buffers, flag, offset, pool_size, scaled, seconds, size_value};
pub use crate::units::{millis, size};
use crate::upstream::{Addr, Balance, Keepalive, Peer};
pub use crate::user::User;
use crate::vars::{Part, Template};
pub use crate::written::{Skipped, Written};

pub mod kind;
#[macro_use]
pub mod backends;
pub mod bitmask;
#[macro_use]
pub mod cache;
#[macro_use]
pub mod log;
#[macro_use]
pub mod proxy;
#[macro_use]
pub mod ssl;
#[macro_use]
pub mod location;
#[macro_use]
pub mod rewrite;
#[macro_use]
pub mod access;
#[macro_use]
pub mod http;
#[macro_use]
pub mod gzip;
#[macro_use]
pub mod http2;
#[macro_use]
pub mod quic;
#[macro_use]
pub mod ssi;
#[macro_use]
pub mod filter;
#[macro_use]
pub mod charset;
#[macro_use]
pub mod dav;
#[macro_use]
pub mod mirror;
mod module;
#[macro_use]
pub mod media;
pub mod analysis;
pub mod hash;
pub mod json;
pub mod http_block;
pub mod journal;
pub mod mail;
pub mod main;
pub mod merge;
pub mod pass_ports;
pub mod plain;
pub mod server;
pub mod stream;
pub mod tls_load;
pub mod unbound;
pub mod upstream;
pub mod xslt;
mod xslt_file;
pub mod zone;

use access::access_net;
use bitmask::duplicate_values;
pub(crate) use analysis::by_address;
use analysis::{conflicting_names, dropped_arrays, location_order, missing_cache_keys, skipped_try_files};
use backends::fastcgi_traps;
use cache::cache_path;
use hash::{block_server_names, earlier_hash_error, hash_error_first, level_hashes, numbers_and_maps, server_names_hash, variables_hash};
use location::nested;
pub use location::same_locations;
use log::{log_cache_params, log_level};
pub use main::{AFFINITY_FAILED, affinity_notice, chdir_failed, cpu_affinity, fatal_exit, is_dir, worker_cpus};
use main::{default_user, load_module, thread_pools, transparent, user};
use proxy::proxy_pass_slashes;
use ssl::{certified, small_ssl_buffer, verify_client};
use stream::check_stream_variables;
pub use tls_load::{BUILTIN, Ocsp, SessionOptions, Stapling};
use upstream::http_upstream;

#[derive(Debug, Clone)]
pub enum OpOf<K: kind::Kind> {
    Rewrite(Rewrite),
    Return(u16, Template, Written),
    Break,
    Set(String, Template),
    If(Condition, Vec<OpOf<K>>, Arc<LevelOf<K>>, Written),
}

pub type Skips = HashMap<usize, Vec<Skipped>>;

macro_rules! level {
    ([$next:ident $($rest:ident)*] $($fields:tt)*) => { $next! { [$($rest)*] $($fields)* } };
    ([] $( $(#[$attr:meta])* $vis:vis $name:ident : $ty:ty $(= $default:expr)? , )*) => {
        #[derive(Debug, Clone, Default)]
        pub struct LevelOf<K: kind::Kind> {
            $( $(#[$attr])* $vis $name: $ty, )*
            pub of: std::marker::PhantomData<K>,
        }

        impl LevelOf<kind::Plain> {
            pub fn nginx() -> LevelOf<kind::Plain> {
                LevelOf { $($( $name: $default, )?)* ..LevelOf::default() }
            }
        }

        #[macro_export]
        macro_rules! level_fields {
            ($then:ident) => { $then! { $($name)* } };
        }
    };
}

level! {
    [gzip_level http2_level quic_level ssi_level filter_level charset_level dav_level mirror_level media_level rewrite_level log_level ssl_level access_level location_level http_level proxy_level cache_level backends_level]
    pub skipped: Vec<Skipped>,
    pub skipped_own: usize,
    pub script: Vec<OpOf<K>>,
    pub limit_except: Option<(Vec<String>, Arc<LevelOf<K>>, Written)>,
    pub passed: K::Passed,
    pub short: K::Short,
    pub check: K::Check,
    pub unguarded: bool,
    pub unused_body: bool,
}

impl<K: kind::Kind> LevelOf<K> {
    pub fn take_skipped(&mut self, block: &[Directive], table: &Skips) {
        let own = table.get(&(block.as_ptr() as usize)).cloned().unwrap_or_default();
        self.skipped.retain(|s| !own.iter().any(|o| o.name == s.name));
        self.skipped_own = own.len();
        self.skipped.extend(own);
    }
}

#[derive(Debug, Clone, Default)]
pub struct SslToOf<K: kind::Kind> {
    pub session_reuse: bool,
    pub certificate: Option<Template>,
    pub certificate_text: String,
    pub file_at: [String; 5],
    pub certificate_key: Option<Template>,
    pub password_file: Option<PathBuf>,
    pub certificate_vars: Option<(Template, Template, PathBuf)>,
    pub certificate_cache_id: Option<usize>,
    pub certificate_cache: K::CertCache,
    pub verify: bool,
    pub trusted_certificate: Option<PathBuf>,
    pub crl: Option<PathBuf>,
    pub verify_depth: K::Size,
    pub name: Option<Template>,
    pub server_name: bool,
    pub protocols: [bool; 2],
    pub ciphers: Option<String>,
    pub conf_commands: Vec<(String, String)>,
    pub tls_id: Option<usize>,
    pub tls: K::ClientTls,
}

#[derive(Debug)]
pub struct LocationOf<K: kind::Kind> {
    pub kind: Match,
    pub path: String,
    pub level: LevelOf<K>,
    pub auto_redirect: bool,
    pub children: crate::route::Children,
    pub at: String,
    pub args: Vec<String>,
}

#[derive(Debug)]
pub struct ServerOf<K: kind::Kind> {
    pub listen: Vec<K::Addr>,
    pub names: Vec<ServerName>,
    pub name: Arc<str>,
    pub level: LevelOf<K>,
    pub locations: Vec<LocationOf<K>>,
    pub children: crate::route::Children,
    pub ssl: Vec<K::Addr>,
    pub tls: K::ServerTls,
    pub defaults: Vec<K::Addr>,
    pub defaults_at: Vec<(K::Addr, String)>,
    pub quic_defaults: Vec<K::Addr>,
    pub backlogs: Vec<(K::Addr, i32)>,
    pub buffers: Vec<(K::Addr, (bool, [Option<K::Size>; 2]))>,
    pub ipv6only_off: Vec<(K::Addr, bool)>,
    pub reuseport: Vec<(K::Addr, bool)>,
    pub sockopts: Vec<(K::Addr, SockOpts)>,
    pub http2: Vec<K::Addr>,
    pub proxy_protocol: Vec<K::Addr>,
    pub sockets: Vec<(K::Addr, bool)>,
    pub binds: Vec<K::Addr>,
    pub named: bool,
    pub allows_connect: bool,
    pub at: String,
    pub tables: K::Tables,
}

impl<K: kind::Kind> ServerOf<K> {
    pub fn tcp_default(&self, address: &K::Addr) -> bool {
        let count = |defaults: &[K::Addr]| defaults.iter().filter(|a| *a == address).count();
        count(&self.defaults) > count(&self.quic_defaults)
    }
}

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
    pub advice: Vec<(String, String)>,
    pub emerg_logs: K::MainLogs,
    pub alert_logs: K::MainLogs,
    pub crit_logs: K::MainLogs,
    pub notice_logs: K::MainLogs,
    pub warn_logs: K::MainLogs,
    pub logs: K::LogPaths,
    pub connections: K::Size,
    pub workers: usize,
    pub quic_bpf: bool,
    pub transparent: bool,
    pub temp_paths: Vec<PathBuf>,
    pub servers: Vec<ServerOf<K>>,
    pub by_address: crate::by_name::ByAddress<K::Addr>,
    pub mail: K::Mail,
    pub stream: K::Stream,
    pub upstreams: K::Upstreams,
    pub caches: K::Caches,
    pub limit_zones: Vec<crate::limit::ZoneLoad>,
    pub user_variables: Vec<String>,
    pub capture_variables: Vec<String>,
}

pub const MAIN: u16 = 1;
pub const EVENTS: u16 = 2;
pub const HTTP: u16 = 4;
pub const SRV: u16 = 8;
pub const LOC: u16 = 16;
pub const UPS: u16 = 32;
pub const LIF: u16 = 64;
pub const SIF: u16 = 128;
pub const LMT: u16 = 256;
pub const HSL: u16 = HTTP | SRV | LOC;
pub const MAIL: u16 = 512;
pub const MSRV: u16 = 1024;
pub const MSM: u16 = MAIL | MSRV;
pub const STREAM: u16 = 2048;
pub const SSRV: u16 = 4096;
pub const SSM: u16 = STREAM | SSRV;
pub const SUPS: u16 = 8192;

pub const LEVELS: &[&str] = &["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"];

pub type Spec = (&'static str, u16, usize, usize, bool);

pub const DIRECTIVES: &[&[Spec]] = &[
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

pub fn directives() -> impl Iterator<Item = &'static Spec> {
    DIRECTIVES.iter().copied().flatten()
}

pub const MOD_DIRECTIVES: &[Spec] = &[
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
    ("proxy_ssl_alpn", SSM, 1, usize::MAX, false),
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
    ("ssl", MSM, 1, 1, false),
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
    ("least_time", UPS | SUPS, 1, 2, false),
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

pub const MOD_NOTES: &[(&str, &str, &str)] = &[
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

pub const REPEATED: &[&str] = &[
    "error_log", "env", "debug_connection", "load_module", "thread_pool", "index", "auth_http", "auth_http_header", "http2_max_field_size", "http2_max_header_size", "http2_max_requests", "http2_idle_timeout", "http2_recv_timeout", "http2_max_concurrent_pushes", "http2_push", "http2_push_preload", "server", "upstream", "listen", "server_name", "location", "return", "break", "set", "if", "rewrite", "log_format", "access_log", "add_header", "add_trailer", "keepalive_disable", "error_page", "ip_hash", "hash", "least_conn",
    "ssl_certificate", "ssl_certificate_key", "ssl_protocols", "proxy_ssl_protocols", "grpc_ssl_protocols", "uwsgi_ssl_protocols", "ssl_conf_command", "proxy_ssl_conf_command", "grpc_ssl_conf_command", "uwsgi_ssl_conf_command", "uwsgi_param", "scgi_param", "ssl_session_cache", "ssl_session_ticket_key", "ssl_ech_file", "early_hints", "proxy_set_header", "mirror", "fastcgi_param", "fastcgi_catch_stderr", "proxy_hide_header", "proxy_pass_header", "proxy_next_upstream", "grpc_next_upstream", "memcached_next_upstream", "fastcgi_next_upstream", "scgi_next_upstream", "tunnel_next_upstream",
    "proxy_cookie_domain", "proxy_cookie_path", "proxy_redirect", "proxy_cookie_flags", "gzip_types", "proxy_cache_path", "proxy_cache_valid", "fastcgi_cache_path", "fastcgi_cache_valid", "scgi_cache_path", "scgi_cache_valid", "uwsgi_cache_path", "uwsgi_cache_valid",
    "proxy_no_cache", "proxy_cache_bypass", "proxy_ignore_headers", "fastcgi_no_cache", "fastcgi_cache_bypass", "scgi_no_cache", "scgi_cache_bypass", "uwsgi_no_cache", "uwsgi_cache_bypass", "fastcgi_ignore_headers", "fastcgi_hide_header", "fastcgi_pass_header", "grpc_ignore_headers", "grpc_hide_header", "grpc_pass_header", "scgi_ignore_headers", "scgi_hide_header", "scgi_pass_header", "uwsgi_ignore_headers", "uwsgi_hide_header", "uwsgi_pass_header", "geoip_proxy",
    "imap_capabilities", "pop3_capabilities", "smtp_capabilities", "imap_auth", "pop3_auth", "smtp_auth", "protocol",
    "types", "auth_request_set", "sub_filter", "geo", "map", "split_clients", "charset_map", "limit_req_zone", "limit_req", "limit_conn_zone", "limit_conn", "set_real_ip_from", "allow", "deny", "modern_browser", "ancient_browser", "modern_browser_value", "ancient_browser_value",
    "dav_methods", "empty_gif", "fastcgi_split_path_info", "flv", "grpc_set_header", "gzip_disable", "gzip_proxied", "mp4", "random", "stub_status", "userid_flags", "uwsgi_next_upstream", "valid_referers", "zone", "addition_types", "charset_types", "ssi_types", "sub_filter_types", "proxy_cache_methods", "proxy_cache_use_stale", "fastcgi_cache_methods", "fastcgi_cache_use_stale", "scgi_cache_methods", "scgi_cache_use_stale", "uwsgi_cache_methods", "uwsgi_cache_use_stale",
];

const JOINED: &[&str] = &[
    "addition_types", "charset_types", "dav_methods", "early_hints", "gzip_proxied", "gzip_types", "index", "keepalive_disable", "ssi_types", "sub_filter_types", "userid_flags", "valid_referers", "proxy_next_upstream", "fastcgi_next_upstream", "grpc_next_upstream", "memcached_next_upstream", "scgi_next_upstream", "uwsgi_next_upstream", "tunnel_next_upstream", "proxy_cache_methods", "proxy_cache_use_stale", "fastcgi_cache_methods", "fastcgi_cache_use_stale", "scgi_cache_methods", "scgi_cache_use_stale", "uwsgi_cache_methods", "uwsgi_cache_use_stale",
];

pub const COMBINED: &str =
    "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

pub type Resolved = HashMap<String, (String, Vec<Addr>)>;

pub type Reading = crate::conf::kind::Plain;
pub type ReadLevel = LevelOf<Reading>;
pub type ReadOp = OpOf<Reading>;
pub type ReadSslTo = SslToOf<Reading>;
pub type ReadLocation = LocationOf<Reading>;
pub type ReadServer = ServerOf<Reading>;
pub type ReadConfig = ConfigOf<Reading>;

pub const TLS_FILES: &[&str] = &["ssl_certificate", "ssl_certificate_key", "ssl_password_file", "ssl_trusted_certificate", "ssl_client_certificate", "ssl_crl", "ssl_stapling_file", "ssl_dhparam", "ssl_session_ticket_key", "proxy_ssl_certificate", "proxy_ssl_certificate_key", "proxy_ssl_password_file", "proxy_ssl_trusted_certificate", "proxy_ssl_crl", "grpc_ssl_certificate", "grpc_ssl_certificate_key", "grpc_ssl_password_file", "grpc_ssl_trusted_certificate", "grpc_ssl_crl", "uwsgi_ssl_certificate", "uwsgi_ssl_certificate_key", "uwsgi_ssl_password_file", "uwsgi_ssl_trusted_certificate", "uwsgi_ssl_crl"];

pub struct Builder<'a> {
    prefix: &'a Path,
    host: &'a dyn Host,
    analysis: bool,
    loading: bool,
    unread: Vec<Option<Context>>,
    unread_blocks: HashSet<(Context, usize)>,
    not_given: Vec<Option<Context>>,
    partial: Vec<Context>,
    notes: std::cell::RefCell<crate::config::Notes>,
    formats: HashMap<String, Format>,
    format_names: HashMap<String, String>,
    logs: log::Logs,
    upstreams: HashMap<String, upstream::HttpUpstream>,
    upstream_names: HashMap<String, String>,
    zones: cache::CacheZones,
    implicit: std::cell::RefCell<Resolved>,
    errors: Vec<log::ErrorPlain>,
    temp_paths: cache::TempPaths,
    location: String,
    location_no_uri: bool,
    location_named: bool,
    listens: HashMap<(Socket, bool), crate::listen::Listened>,
    ssl_zones: HashMap<String, u64>,
    zone_clash: Option<(usize, String)>,
    declared_zones: Vec<crate::limit::Declared>,
    limit_zones: Vec<crate::limit::ReqZonePlain>,
    conn_zones: Vec<crate::limit::ConnZonePlain>,
    ignored: Vec<String>,
    obsolete: Vec<String>,
    stream_logs: stream::StreamLogs,
    stream_maps: Vec<String>,
    stream_tables: crate::stream_upstream::Maps<crate::geoip::Conf>,
    stream_groups: Vec<stream::StreamUpstream>,
    stream_group_names: HashMap<String, String>,
    thread_pools: Vec<String>,
    stream_conn_zones: Vec<crate::limit::ConnZonePlain<Vec<crate::piece::Piece>>>,
    streams: Vec<stream::StreamRead>,
    mails: Vec<mail::MailRead>,
    resolvers: plain::Resolvers,
    quic_keys: quic::PlainKeys,
    passes: HashMap<usize, PlainPass>,
    limits: plain::Limits,
    access_logs: plain::AccessLogs,
    error_logs: plain::ErrorLogs,
    cert_caches: plain::CertCaches,
    clients: Vec<[bool; 2]>,
    stream_clients: usize,
    names: crate::vars::Names,
    set: Vec<String>,
    skips: Skips,
    journal: Vec<journal::Event>,
    geoip: Option<crate::geoip::Conf>,
    later: Later,
    raised_at_http_end: Option<(String, String)>,
    failed_at_http_end: bool,
    sheet: Option<String>,
    before_http: usize,
    pass_ports: pass_ports::PassPorts,
    unknown_zones: Vec<cache::UnknownZone>,
    zero_zones: Vec<String>,
    ssl_on_in_http: bool,
    block_end: String,
}

fn all_written(block: &[Directive], name: &'static str) -> Vec<(&'static str, Written)> {
    block.iter().filter(|d| d.name == name).map(|d| (name, Written { value: d.args.join(" "), at: d.at.clone() })).collect()
}

fn last_written(blocks: [&[Directive]; 2], name: &'static str) -> Option<(&'static str, Written)> {
    blocks.into_iter().rev().find_map(|block| all_written(block, name).pop())
}

#[derive(Clone)]
pub struct MailLevel {
    pub server_name: Option<String>,
    pub timeout: Duration,
    pub auth_http: Option<String>,
    pub protocol: Option<crate::mail::Protocol>,
    pub capabilities: [Option<Vec<String>>; 3],
    pub auth: [Option<u8>; 3],
    pub starttls: Option<(crate::mail::Starttls, String)>,
    pub ssl_on: Option<(bool, String)>,
    pub certificates: Vec<PathBuf>,
    pub keys: Vec<PathBuf>,
    pub verify: u8,
    pub client_certificate: Option<PathBuf>,
    pub trusted_certificate: Option<PathBuf>,
    pub pass_client_cert: bool,
    pub max_errors: u64,
    pub proxy_timeout: Duration,
    pub pass_error_message: bool,
    pub error_log: Option<Vec<log::ErrorPlain>>,
    pub proxy_protocol: bool,
    pub smtp_auth: bool,
    pub xclient: bool,
    pub auth_http_headers: Option<String>,
    pub real_ip_from: Option<Vec<crate::geo::Net>>,
    pub resolver: Option<usize>,
    pub resolver_timeout: Duration,
    pub client_buffer: u64,
    pub imap_client_buffer: u64,
    pub proxy_buffer: u64,
    pub auth_http_timeout: Duration,
    pub greeting_delay: Duration,
    pub password_file: Option<PathBuf>,
    pub protocols: [bool; 2],
    pub ciphers: Option<(String, String)>,
    pub prefer: bool,
    pub sessions: SessionOptions,
    pub session_zone: Option<String>,
    pub conf_commands: Vec<(String, String)>,
    pub compress: bool,
    pub crl: Option<PathBuf>,
    pub dhparam: Option<PathBuf>,
    pub curves: Option<String>,
    pub ticket_keys: Vec<PathBuf>,
    pub depth: u64,
}

impl Default for MailLevel {
    fn default() -> MailLevel {
        MailLevel { server_name: None, timeout: Duration::from_secs(60), auth_http: None, protocol: None, capabilities: [None, None, None], auth: [None; 3], starttls: None, ssl_on: None, certificates: Vec::new(), keys: Vec::new(), verify: 0, client_certificate: None, trusted_certificate: None, pass_client_cert: false, max_errors: 5, proxy_timeout: Duration::from_secs(24 * 3600), pass_error_message: false, error_log: None, proxy_protocol: false, smtp_auth: false, xclient: true, auth_http_headers: None, real_ip_from: None, resolver: None, resolver_timeout: Duration::from_secs(30), client_buffer: 4096, imap_client_buffer: 4096, proxy_buffer: 4096, auth_http_timeout: Duration::from_secs(60), greeting_delay: Duration::ZERO, password_file: None, protocols: crate::tls_names::default_protocols(), ciphers: None, prefer: false, sessions: SessionOptions::default(), session_zone: None, conf_commands: Vec::new(), compress: false, crl: None, dhparam: None, curves: None, ticket_keys: Vec::new(), depth: 1 }
    }
}

#[derive(Debug, PartialEq)]
pub struct Checked {
    pub ignored: Vec<String>,
    pub warnings: Vec<String>,
    pub conflicts: Vec<(String, String)>,
    pub advice: Vec<(String, String)>,
    pub stopped: Vec<String>,
}

#[derive(Debug)]
pub struct Accepted {
    pub config: ReadConfig,
    pub passes: HashMap<usize, PlainPass>,
    pub stream: Vec<stream::StreamRead>,
    pub stream_maps: StreamMaps,
    pub mail: Vec<mail::MailRead>,
}

pub type StreamMaps = crate::stream_upstream::Maps<crate::geoip::Conf>;

pub fn check(main: &[Directive], prefix: &Path, host: &dyn Host, notes: Vec<crate::config::Note>) -> (Result<Checked, Refused>, Vec<crate::config::Note>) {
    let (accepted, notes) = accept(main, prefix, host, notes);
    if host.asks_system() { return checked(main, host, (accepted, notes)) }
    checked(main, host, (open_file_limit(main, host, accepted), notes))
}

pub fn check_loading(main: &[Directive], prefix: &Path, host: &dyn Host, notes: Vec<crate::config::Note>, tls: journal::TlsLoader<'_>) -> (Result<Checked, Refused>, Vec<crate::config::Note>) {
    let (accepted, notes) = accept_in(main, prefix, host, notes, Some(tls));
    checked(main, host, (open_file_limit(main, host, accepted), notes))
}

fn open_file_limit(main: &[Directive], host: &dyn Host, accepted: Result<Accepted, Refused>) -> Result<Accepted, Refused> {
    accepted.map(|mut a| {
        let logged = main.iter().filter(|d| d.name == "error_log").any(|d| log_level(&d.args, &d.at).is_ok_and(|l| l.is_some_and(|l| l <= 3)));
        let limit = host.open_files().filter(|_| logged);
        a.config.conflicts.extend(limit.and_then(|limit| analysis::open_files(a.config.connections, a.config.rlimit_nofile, limit)).map(|w| (String::new(), w)));
        a
    })
}

fn checked(main: &[Directive], host: &dyn Host, (accepted, notes): (Result<Accepted, Refused>, Vec<crate::config::Note>)) -> (Result<Checked, Refused>, Vec<crate::config::Note>) {
    (accepted.map(|a| {
        let unbound = unbound::bind_failures(main, &a, host.taken());
        let stopped = if unbound.is_empty() { quic::bpf_failure(&a.config, host) } else { unbound };
        let ReadConfig { ignored, warnings, conflicts, advice, .. } = a.config;
        Checked { ignored, warnings, conflicts, advice, stopped }
    }), notes)
}

pub fn accept(main: &[Directive], prefix: &Path, host: &dyn Host, notes: Vec<crate::config::Note>) -> (Result<Accepted, Refused>, Vec<crate::config::Note>) {
    accept_in(main, prefix, host, notes, None)
}

fn accept_in(main: &[Directive], prefix: &Path, host: &dyn Host, mut notes: Vec<crate::config::Note>, tls: Option<journal::TlsLoader<'_>>) -> (Result<Accepted, Refused>, Vec<crate::config::Note>) {
    let Read { mut config, mut journal, passes, unprovided, mut obsolete, error, stream, stream_maps, mail, .. } = match read_in(main, prefix, host, Some(&mut notes), tls.is_some()) {
        Ok(read) => read,
        Err(refused) => return (Err(refused), notes),
    };
    note_unprovided(main, unprovided, &mut notes);
    if (tls.is_some() || !host.asks_system()) && !crate::report::refused_in(&notes) {
        let defaults = !unread_includes(&notes) && !notes.iter().any(|n| matches!(n.kind, NoteKind::Partial { .. }));
        journal.push(journal::Event::Load(journal::Phase::CycleEnd, journal::Load::Opens(log::Opens::written(main, host.files().nginx_prefix().unwrap_or(prefix), host, defaults))));
    }
    let accepted = match journal::check(journal, error, host, &mut notes, &mut config.warnings, tls) {
        Ok(()) => Ok(Accepted { config, passes, stream, stream_maps, mail }),
        Err(mut error) => {
            let partial = notes.iter().any(|n| matches!(n.kind, NoteKind::Partial { .. }));
            if !partial && let Some(key) = xslt::host_key(main, &error) {
                let mut taken = crate::config::Notes::taking();
                for n in std::mem::take(&mut notes) { taken.push(n) }
                let (earlier, rest) = key.refused_before(main, taken);
                notes = rest;
                error = match earlier {
                    Some(e) => crate::check::earliest(main, e),
                    None => key.or_earlier(main, crate::check::earliest(main, String::new())),
                };
            }
            config.warnings.append(&mut obsolete);
            config.warnings.extend(std::mem::take(&mut config.conflicts).into_iter().map(|(_, w)| w));
            Err(Refused { error, warnings: config.warnings })
        }
    };
    (accepted, notes)
}

pub fn note_unprovided(main: &[Directive], names: Vec<String>, notes: &mut Vec<crate::config::Note>) {
    for name in names {
        let at = first_use(main, &name).or_else(|| main.first().map(|d| d.at.as_str())).unwrap_or_default().to_string();
        notes.push(crate::config::Note::new(at, format!("the value of ${name} is not known: twinx does not provide it")));
    }
}

pub fn first_use<'a>(block: &'a [Directive], name: &str) -> Option<&'a str> {
    let ends = |r: &str| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let uses = |a: &str| {
        let a = a.to_ascii_lowercase();
        a.match_indices('$').any(|(i, _)| match a[i + 1..].strip_prefix('{') {
            Some(b) => b.strip_prefix(name).is_some_and(|r| r.starts_with('}')),
            None => a[i + 1..].strip_prefix(name).is_some_and(ends),
        })
    };
    block.iter().find_map(|d| if d.args.iter().any(|a| uses(a)) { Some(d.at.as_str()) } else { d.block.as_deref().and_then(|b| first_use(b, name)) })
}

pub fn unread_includes(notes: &[crate::config::Note]) -> bool {
    notes.iter().any(|n| matches!(n.kind, NoteKind::Unread { .. }))
}

pub fn hand(kept: Option<&mut Vec<crate::config::Note>>, notes: crate::config::Notes) {
    if let Some(kept) = kept { kept.extend(notes.into_vec()) }
}

pub struct Read {
    pub config: ReadConfig,
    pub journal: Vec<journal::Event>,
    pub names: crate::vars::Names,
    pub set: Vec<String>,
    pub geoip: Option<crate::geoip::Conf>,
    pub unprovided: Vec<String>,
    pub obsolete: Vec<String>,
    pub error: Result<(), String>,
    pub quic_keys: quic::PlainKeys,
    pub resolvers: plain::Resolvers,
    pub passes: HashMap<usize, PlainPass>,
    pub upstreams: HashMap<String, upstream::HttpUpstream>,
    pub implicit: Resolved,
    pub limits: plain::Limits,
    pub limit_zones: plain::LimitZones,
    pub formats: HashMap<String, Format>,
    pub logs: log::Logs,
    pub access_logs: plain::AccessLogs,
    pub error_logs: plain::ErrorLogs,
    pub cert_caches: plain::CertCaches,
    pub clients: usize,
    pub stream_clients: usize,
    pub session_zones: HashMap<String, u64>,
    pub zones: cache::CacheZones,
    pub stream: Vec<stream::StreamRead>,
    pub mail: Vec<mail::MailRead>,
    pub stream_conn_zones: Vec<crate::limit::ConnZonePlain<Vec<crate::piece::Piece>>>,
    pub stream_logs: stream::StreamLogs,
    pub stream_maps: crate::stream_upstream::Maps<crate::geoip::Conf>,
    pub stream_groups: Vec<stream::StreamUpstream>,
}

pub fn read(main: &[Directive], prefix: &Path, host: &dyn Host, kept: Option<&mut Vec<crate::config::Note>>) -> Result<Read, Refused> {
    read_in(main, prefix, host, kept, false)
}

fn read_in(main: &[Directive], prefix: &Path, host: &dyn Host, kept: Option<&mut Vec<crate::config::Note>>, loading: bool) -> Result<Read, Refused> {
    read_placed(main, prefix, host, kept, loading).map(|r| Read { error: r.error.map_err(unplaced), ..r }).map_err(|r| Refused { error: unplaced(r.error), ..r })
}

pub fn unplaced(error: String) -> String {
    match crate::place::cut(&error) {
        Some((message, _)) if message.strip_prefix("unknown \"").and_then(|m| m.strip_suffix("\" variable")).is_some_and(|name| !name.contains('"')) => message.to_string(),
        _ => error,
    }
}

fn read_placed(main: &[Directive], prefix: &Path, host: &dyn Host, kept: Option<&mut Vec<crate::config::Note>>, loading: bool) -> Result<Read, Refused> {
    let skipped;
    let written = main;
    let mut skips = Skips::new();
    let mut user = Vec::new();
    let analysis = kept.is_some();
    let (mut unread, mut not_given, mut partial) = (Vec::new(), Vec::new(), Vec::new());
    let mut unread_blocks = HashSet::new();
    for n in kept.as_deref().into_iter().flatten() {
        if let NoteKind::Unread { inside: Some(inside), nth } = n.kind { unread_blocks.insert((inside, nth)); }
        if let NoteKind::Unread { inside, .. } = n.kind && !n.what.ends_with(" not read: no matching file was given") { not_given.push(inside) }
        match n.kind {
            NoteKind::Unread { inside, .. } if !unread.contains(&inside) => unread.push(inside),
            NoteKind::Partial { inside } => partial.push(inside),
            _ => {}
        }
    }
    let mut notes = if analysis { crate::config::Notes::taking() } else { crate::config::Notes::default() };
    let sheet = if analysis { xslt::missing(written, prefix, host, &mut notes) } else { None };
    let refused = |e: String| sheet.as_ref().map_or(e.clone(), |s| s.or_earlier(written, e));
    let main = if analysis {
        match skip_unimplemented(main, Some(Context::Main), &mut skips, &mut user, &mut notes) {
            Ok(s) => { skipped = s; &skipped[..] }
            Err(e) => { hand(kept, notes); return Err(refused(crate::check::earliest(written, e)).into()) }
        }
    } else { main };
    let thread_pools = match thread_pools(main) {
        Ok(t) => t,
        Err(e) => { hand(kept, notes); return Err(refused(e).into()) }
    };
    let combined = Format { line: Template::parse_in(&crate::vars::Names { analyzing: analysis, ..Default::default() }, COMBINED)?, escape: Escape::Default };
    let formats = HashMap::from([("combined".to_string(), combined)]);
    let mut b = Builder { prefix, host, analysis, loading, unread, unread_blocks, not_given, partial, notes: std::cell::RefCell::new(notes), formats, format_names: HashMap::from([("combined".to_string(), "combined".to_string())]), logs: Default::default(), upstreams: HashMap::new(), upstream_names: HashMap::new(), zones: HashMap::new(), implicit: Default::default(), errors: Vec::new(), temp_paths: Vec::new(), location: String::new(), location_no_uri: false, location_named: false, listens: HashMap::new(), ssl_zones: HashMap::new(), zone_clash: None, declared_zones: Vec::new(), limit_zones: Vec::new(), conn_zones: Vec::new(), ignored: Vec::new(), obsolete: Vec::new(), stream_logs: Default::default(), stream_maps: Vec::new(), stream_tables: Default::default(), stream_groups: Vec::new(), stream_group_names: HashMap::new(), stream_conn_zones: Vec::new(), streams: Vec::new(), mails: Vec::new(), resolvers: HashMap::new(), quic_keys: HashMap::new(), passes: HashMap::new(), limits: Default::default(), access_logs: HashMap::new(), error_logs: HashMap::new(), cert_caches: HashMap::new(), clients: Vec::new(), stream_clients: 0, names: crate::vars::Names { user, analyzing: analysis, ..Default::default() }, set: Vec::new(), skips, geoip: None, journal: Vec::new(), thread_pools, later: Later::default(), raised_at_http_end: None, failed_at_http_end: false, pass_ports: Default::default(), unknown_zones: Vec::new(), zero_zones: Vec::new(), ssl_on_in_http: false, block_end: String::new(), sheet: sheet.as_ref().map(|s| s.error.clone()), before_http: 0 };
    let mut config = ReadConfig { daemon: true, pid: prefix.join("logs/nginx.pid"), lock_file: prefix.join("logs/nginx.lock"), rlimit_nofile: None, rlimit_core: None, priority: 0, cpu_affinity: None, master_process: true, shutdown_timeout: None, timer_resolution: Duration::ZERO, working_directory: None, env: Vec::new(), user: None, warnings: Vec::new(), ignored: Vec::new(), conflicts: Vec::new(), advice: Vec::new(), emerg_logs: Default::default(), alert_logs: Default::default(), crit_logs: Default::default(), notice_logs: Default::default(), warn_logs: Default::default(), logs: Default::default(), connections: 512, workers: 1, quic_bpf: false, transparent: transparent(main), temp_paths: Vec::new(), servers: Vec::new(), by_address: Default::default(), mail: Default::default(), stream: Default::default(), upstreams: Default::default(), caches: Default::default(), limit_zones: Vec::new(), user_variables: Vec::new(), capture_variables: Vec::new() };
    let mut error = fill(main, written, prefix, &mut b, &mut config).map_err(|e| refused(earlier_hash_error(host, main, crate::check::earliest(written, e))));
    if let (Some(s), Err(e)) = (&sheet, &error) && *e == s.error {
        s.reached(written, &mut b.journal, b.before_http);
        let (earlier, rest) = s.refused_before(written, b.notes.take());
        for n in rest { b.notes.borrow_mut().push(n) }
        if let Some(e) = earlier { error = Err(e) }
    }
    config.user_variables = b.names.user.clone();
    config.capture_variables = b.names.captures.clone();
    hand(kept, b.notes.take());
    let unprovided = std::mem::take(&mut *b.names.unprovided.lock().unwrap());
    Ok(Read { config, journal: std::mem::take(&mut b.journal), names: std::mem::take(&mut b.names), set: std::mem::take(&mut b.set), geoip: std::mem::take(&mut b.geoip), unprovided, obsolete: std::mem::take(&mut b.obsolete), error, quic_keys: std::mem::take(&mut b.quic_keys), resolvers: std::mem::take(&mut b.resolvers), passes: std::mem::take(&mut b.passes), upstreams: std::mem::take(&mut b.upstreams), implicit: b.implicit.take(), limits: std::mem::take(&mut b.limits), limit_zones: (std::mem::take(&mut b.limit_zones), std::mem::take(&mut b.conn_zones)), formats: std::mem::take(&mut b.formats), logs: std::mem::take(&mut b.logs), access_logs: std::mem::take(&mut b.access_logs), error_logs: std::mem::take(&mut b.error_logs), cert_caches: std::mem::take(&mut b.cert_caches), clients: b.clients.len(), stream_clients: b.stream_clients, session_zones: std::mem::take(&mut b.ssl_zones), zones: std::mem::take(&mut b.zones), stream: std::mem::take(&mut b.streams), mail: std::mem::take(&mut b.mails), stream_conn_zones: std::mem::take(&mut b.stream_conn_zones), stream_logs: std::mem::take(&mut b.stream_logs), stream_maps: std::mem::take(&mut b.stream_tables), stream_groups: std::mem::take(&mut b.stream_groups) })
}

pub fn inheritable(main: &[Directive]) -> Result<bool, String> {
    main.iter().find(|d| d.name == "ssl_object_cache_inheritable" && !d.args.is_empty()).map_or(Ok(true), |d| flag(d).map_err(|e| crate::units::at(d, e)))
}

pub fn fill(main: &[Directive], written: &[Directive], prefix: &Path, b: &mut Builder<'_>, config: &mut ReadConfig) -> Result<(), String> {
    inheritable(main)?;
    for d in main.iter().filter(|d| d.name == "error_log") {
        b.check(d, MAIN)?;
        let log = b.error_log(&d.args, &d.at)?;
        b.errors.push(log);
        b.error_logs.insert(std::ptr::from_ref(d) as usize, b.errors.clone());
    }
    let unknown_workers = b.analysis && !b.host.asks_system() && main.iter().any(|d| d.name == "worker_processes" && d.args == ["auto"]);
    for (i, d) in main.iter().enumerate() {
        b.check(d, MAIN)?;
        if d.name == "user" && !b.host.root() {
            config.warnings.push(format!("the \"user\" directive makes sense only if the master process runs with super-user privileges, ignored in {}", d.at));
            continue;
        }
        once(&main[..i], d)?;
        match d.name.as_str() {
            "daemon" => config.daemon = flag(d).map_err(|e| crate::units::at(d, e))?,
            "pid" => config.pid = b.path(&d.args[0]),
            "worker_rlimit_core" => config.rlimit_core = Some(offset(&d.args[0]).map_err(|_| format!("\"worker_rlimit_core\" directive invalid value in {}", d.at))?),
            "worker_priority" => {
                let (minus, digits) = match d.args[0].as_bytes().first() { Some(b'-') => (true, &d.args[0][1..]), Some(b'+') => (false, &d.args[0][1..]), _ => (false, &d.args[0][..]) };
                let n: i32 = digits.parse().ok().filter(|_| digits.bytes().all(|b| b.is_ascii_digit())).ok_or_else(|| format!("\"worker_priority\" directive invalid number in {}", d.at))?;
                config.priority = if minus { -n } else { n };
            }
            "master_process" => config.master_process = flag(d).map_err(|e| crate::units::at(d, e))?,
            "lock_file" => config.lock_file = b.path(&d.args[0]),
            "debug_points" if ["stop", "abort"].iter().any(|v| v.eq_ignore_ascii_case(&d.args[0])) => {}
            "debug_points" => return Err(format!("invalid value \"{}\" in {}", d.args[0], d.at)),
            "pcre_jit" => _ = flag(d).map_err(|e| crate::units::at(d, e))?,
            "worker_rlimit_nofile" => config.rlimit_nofile = Some(crate::units::num(&d.args[0]).map_err(|()| format!("\"{}\" directive invalid number in {}", d.name, d.at))?),
            "worker_processes" if d.args[0] == "auto" => config.workers = b.host.cpus(),
            "worker_processes" => config.workers = crate::units::num(&d.args[0]).map_err(|()| format!("\"worker_processes\" directive invalid value in {}", d.at))?.min(u32::MAX.into()) as usize,
            "worker_cpu_affinity" => {
                let (auto, masks) = cpu_affinity(b.host, d)?;
                if unknown_workers && !auto && masks.len() != 1 { b.note(&d.at, "not checked: the number of \"worker_cpu_affinity\" masks, the number of CPUs is not known here".into()) }
                config.cpu_affinity = Some((auto, masks));
            }
            "load_module" => load_module(b.host.files(), &main[..i], d, prefix, &mut b.journal, b.analysis)?,
            "quic_bpf" => config.quic_bpf = flag(d).map_err(|e| crate::units::at(d, e))?,
            "timer_resolution" => config.timer_resolution = millis(&d.args[0]).map_err(|e| format!("\"timer_resolution\" directive {e} in {}", d.at))?,
            "worker_shutdown_timeout" => config.shutdown_timeout = Some(millis(&d.args[0]).map_err(|e| crate::units::at(d, e))?),
            "working_directory" if crate::nginx_version::since("1.31") => {
                let path = b.prefixed(&d.args[0]);
                b.journal.push(journal::Event::Load(journal::Phase::CycleEnd, journal::Load::Directory(main::Directory { path: path.clone(), at: d.at.clone() })));
                config.working_directory = Some(path);
            }
            "working_directory" => config.working_directory = Some(d.args[0].clone().into()),
            "env" => config.env.push(d.args[0].clone()),
            "user" if b.analysis && b.host.accounts() => _ = user(b.host, d)?,
            "user" if b.analysis => b.note(&d.at, format!("not checked: user \"{}\" and group \"{}\" cannot be looked up here", d.args[0], d.args.get(1).unwrap_or(&d.args[0]))),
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
                        config.connections = n.filter(|&n: &u64| n <= i64::MAX as u64).ok_or_else(|| format!("invalid number \"{}\" in {}", e.args[0], e.at))?;
                    }
                    "multi_accept" | "accept_mutex" => { flag(e).map_err(|m| crate::units::at(e, m))?; }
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
                b.block_end.clone_from(&d.end);
                let servers = b.http(block, &d.end, errors).map_err(|e| hash_error_first(b.host, block, b.failed_at_http_end, e));
                let bad_variable = |e: &&String| b.all_given(&[Context::Http, Context::HttpServer]) && !ssl::is_keyless(e) && crate::unknown_variable::certificate_error(block, &d.end).as_ref() == Some(*e);
                if servers.as_ref().err().filter(bad_variable).is_some_and(|e| e.ends_with(&format!(" in {}", d.end)) && crate::check::earliest(written, e.clone()) == *e) {
                    b.journal.push(journal::Event::End(journal::Block::Http, d.end.clone()));
                }
                config.servers = servers.map_err(|e| match b.raised_at_http_end.take() {
                    Some((raised, message)) if raised == e && !b.partial.contains(&Context::Http) => {
                        if let Some(paths) = cache::written_paths(b.host, prefix, block) { b.temp_paths = paths }
                        let mut temp = |module: &str| b.default_temp_path(module, Some(&d.end)).err();
                        merge::merge_error(block, &d.end, &mut temp).unwrap_or_else(|| format!("{message} in {}", d.end))
                    }
                    _ => crate::unknown_variable::first_in_http(written, d, e),
                })?;
                json::json_sources(b.skips.get(&(block.as_ptr() as usize)).map_or(&[][..], Vec::as_slice), &b.names)?;
                b.journal.push(journal::Event::End(journal::Block::Http, d.end.clone()));
                config.ignored = std::mem::take(&mut b.ignored);
                config.warnings.append(&mut b.obsolete);
                let sockets: Vec<Vec<(Socket, bool)>> = config.servers.iter().map(|s| s.sockets.clone()).collect();
                config.warnings.extend(numbers_and_maps(b.host, block)?);
                config.warnings.extend(level_hashes(b.host, block, Some(d.end.as_str()).filter(|_| !b.partial.contains(&Context::Http)))?);
                config.warnings.extend(missing_cache_keys(block, &d.end));
                if b.not_given.is_empty() && !b.partial.contains(&Context::Http) && let Some(e) = crate::unknown_variable::in_filters_and_memcached(written, d) { return Err(e) }
                variables_hash(b.host, block, false, &mut config.warnings)?;
                if !b.notes.borrow().refused() { config.conflicts.extend(conflicting_names(b.host, block, &sockets)?) }
                let names: Vec<Vec<String>> = block.iter().filter(|d| d.name == "server").map(|d| block_server_names(b.host, d)).collect();
                config.warnings.extend(server_names_hash(b.host, block, &names, &sockets)?);
                config.advice.extend(dropped_arrays(block));
                config.advice.extend(proxy_pass_slashes(block));
                if b.analysis { config.advice.extend(location_order(block)) }
                config.advice.extend(skipped_try_files(block));
                if b.analysis { let mut notes = b.notes(); config.advice.extend(fastcgi_traps(block, &b.skips, !b.unread.is_empty(), &mut notes)); b.keep(notes) }
            }
            "mail" => {
                b.block_end.clone_from(&d.end);
                b.mails = b.mail(d.block.as_deref().unwrap_or_default())?;
                b.journal.push(journal::Event::End(journal::Block::Mail, d.end.clone()));
                config.warnings.append(&mut b.obsolete);
            }
            "stream" => {
                let block = d.block.as_deref().unwrap_or_default();
                b.block_end.clone_from(&d.end);
                b.streams = b.stream(block, crate::unknown_variable::loaded(&main[..i], "stream_geoip")).map_err(|e| hash_error_first(b.host, block, false, e))?;
                let hashes = numbers_and_maps(b.host, block);
                if b.analysis || hashes.is_ok() { b.journal.push(journal::Event::End(journal::Block::Stream, d.end.clone())) }
                config.warnings.extend(hashes?);
                variables_hash(b.host, block, true, &mut config.warnings)?;
                let names: Vec<Vec<String>> = b.streams.iter()
                    .map(|s| if s.level.names.is_empty() && s.level.name_regexes.is_empty() { vec![String::new()] } else { s.level.names.clone() }).collect();
                let sockets: Vec<Vec<(Socket, bool)>> = b.streams.iter()
                    .map(|s| s.server.listen.iter().map(|a| (a.clone(), false)).chain(s.server.udp_listen.iter().map(|a| (a.clone(), true))).collect()).collect();
                if !b.notes.borrow().refused() { config.conflicts.extend(conflicting_names(b.host, block, &sockets)?) }
                config.warnings.extend(server_names_hash(b.host, block, &names, &sockets)?);
                config.warnings.append(&mut b.obsolete);
            }
            _ => {}
        }
    }
    if !main.iter().any(|d| d.name == "events") { return Err("no \"events\" section in configuration".into()); }
    if config.user.is_none() && !b.analysis && b.host.root() { config.user = Some(default_user(b.host)?) }
    b.unused_zones_check()?;
    let modules: [Vec<Socket>; 4] = [
        config.servers.iter().flat_map(|s| &s.listen).cloned().collect(),
        b.streams.iter().flat_map(|s| &s.server.listen).cloned().collect(),
        b.streams.iter().flat_map(|s| &s.server.udp_listen).cloned().collect(),
        b.mails.iter().flat_map(|s| &s.server.listen).cloned().collect(),
    ];
    let mut listening: Vec<Socket> = Vec::new();
    for mut sockets in modules {
        sockets.sort();
        sockets.dedup();
        listening.extend(sockets);
    }
    if b.analysis && !b.host.asks_system() { listening.retain(|s| !matches!(s, Socket::Inet(SocketAddr::V4(a)) if a.ip().octets()[0] == 0 && !a.ip().is_unspecified())) }
    if config.connections < listening.len() as u64 + 1 { return Err(format!("{} worker_connections are not enough for {} listening sockets", config.connections, listening.len())); }
    config.temp_paths = std::mem::take(&mut b.temp_paths).into_iter().map(|t| t.0).collect();
    if let Some((false, masks)) = &config.cpu_affinity && masks.len() != 1 && masks.len() != config.workers && !unknown_workers {
        config.warnings.push("the number of \"worker_processes\" is not equal to the number of \"worker_cpu_affinity\" masks, using last mask for remaining worker processes".into());
    }
    Ok(())
}

pub fn skip_unimplemented(block: &[Directive], ctx: Option<Context>, skips: &mut Skips, user: &mut Vec<String>, notes: &mut crate::config::Notes) -> Result<Vec<Directive>, String> {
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
    for (i, d) in block.iter().enumerate() {
        if !directives().any(|s| s.0 == d.name) {
            let name = &d.name;
            note_unread(d, ctx, notes)?;
            crate::image_filter::refuse(&block[..i], d)?;
            crate::check::refuse_unread_flag(block, i)?;
            json::json_directive(block, i)?;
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

pub fn engine_context(ctx: u16) -> Option<Context> {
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

pub fn check_directive(d: &Directive, ctx: u16) -> Result<(), String> {
    engine_context(ctx).map_or(Ok(()), |c| crate::check::check_directive(d, c))
}

#[derive(Default)]
pub struct Pending<'d> {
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
    disables: Option<Vec<Regex>>,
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
            "certificate" => (s.certificate, s.certificate_text, s.file_at[0]) = (Some(self.file_template(a)?), a.clone(), d.at.clone()),
            "certificate_key" => (s.certificate_key, s.file_at[1]) = (Some(self.file_template(a)?), d.at.clone()),
            "password_file" => s.password_file = Some(self.conf_path(a)),
            "verify" => s.verify = flag(d)?,
            "trusted_certificate" => (s.trusted_certificate, s.file_at[2]) = ((!a.is_empty()).then(|| self.conf_path(a)), d.at.clone()),
            "crl" => (s.crl, s.file_at[3]) = ((!a.is_empty()).then(|| self.conf_path(a)), d.at.clone()),
            "verify_depth" => s.verify_depth = crate::units::num(a).map_err(|()| format!("\"{}\" directive invalid number", d.name))?,
            "server_name" => s.server_name = flag(d)?,
            "protocols" => s.protocols = protocols(&d.args)?,
            "ciphers" => {
                if let Some(what) = self.analysis.then(|| crate::tls_names::unimplemented_client_ciphers(&d.name, a)).flatten() { self.note(&d.at, what) }
                s.ciphers = Some(a.clone());
            }
            "conf_command" => {
                self.note_option(d);
                s.file_at[4] = d.at.clone();
                s.conf_commands.push((a.clone(), if conf_command_file(a) { self.conf_path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() }));
            }
            "name" => s.name = Some(self.template(a)?),
            _ => {}
        }
        Ok(())
    }

    fn note_option(&self, d: &Directive) {
        if !self.analysis { return }
        if let Some(what) = crate::tls_names::unimplemented_option(&d.name, &d.args[0], &d.args[1]) { self.note(&d.at, what) }
    }

    fn note_curves(&self, d: &Directive) {
        if !self.analysis { return }
        if let Some(what) = crate::tls_names::unimplemented_curves(&d.args[0]) { self.note(&d.at, what) }
    }

    fn note(&self, at: &str, what: String) {
        self.notes.borrow_mut().note(at, what)
    }

    fn names_noted(&self) -> bool {
        self.analysis && !self.loading
    }

    fn pass_names_noted(&self) -> bool {
        self.names_noted() || self.analysis && !self.all_read(&[Context::Http])
    }

    fn note_host(&self, d: &Directive, arg: &str) {
        if let Some(name) = not_looked_up(self.host, arg) { self.note(&d.at, unchecked_host(name, &d.name)) }
    }

    fn notes(&self) -> crate::config::Notes {
        if self.analysis { crate::config::Notes::taking() } else { crate::config::Notes::default() }
    }

    fn keep(&self, notes: crate::config::Notes) {
        for n in notes.into_vec() { self.notes.borrow_mut().push(n) }
    }

    fn all_read(&self, blocks: &[Context]) -> bool {
        !blocks.iter().any(|b| self.unread.contains(&Some(*b)) || self.partial.contains(b))
    }

    fn block_read(&self, around: &[Context], inside: Context, nth: usize) -> bool {
        self.all_read(around) && !self.partial.contains(&inside) && !self.unread_blocks.contains(&(inside, nth))
    }

    fn all_given(&self, blocks: &[Context]) -> bool {
        !blocks.iter().any(|b| self.not_given.contains(&Some(*b)) || self.partial.contains(b))
    }

    fn note_refusal(&self, at: &str, what: String, error: String, certain: bool) {
        let kind = if certain { NoteKind::Refused { error } } else { NoteKind::Plain };
        self.notes.borrow_mut().push(Note { kind, ..Note::new(at, what) })
    }

    fn resolver_noting(&self, args: &[String], at: &str) -> Result<crate::resolver::Params, String> {
        let mut notes = self.notes();
        let r = crate::resolver::Params::parse(args, at, self.host, self.names_noted(), &mut notes);
        self.keep(notes);
        r
    }

    fn unimplemented_stream(&self, at: &str, what: String) -> Result<(), String> {
        if self.analysis { self.note(at, what); Ok(()) } else { Err(format!("{what} in {at}")) }
    }

    fn ssl_to_tls(&mut self, s: &mut ReadSslTo, used: bool, module: &str, own: bool) {
        let after = s.tls_id.filter(|_| !own);
        if let Some(id) = after.filter(|id| self.clients[*id][0]) {
            if used && !self.clients[id][1] {
                self.clients[id][1] = true;
                let files = self.client_files(s, module);
                for load in files.into_iter().flatten() { self.push_files(load) }
            }
            return
        }
        let names = s.certificate.clone().zip(s.certificate_key.clone()).filter(|(c, _)| !c.0.is_empty());
        let fixed = names.as_ref().and_then(|(c, k)| text(c).zip(text(k))).map(|(c, k)| (crate::tls::certificate_path(self.conf_prefix(), &c), crate::tls::key_path(self.conf_prefix(), &k)));
        s.certificate_vars = names.filter(|_| fixed.is_none()).map(|(c, k)| (c, k, self.conf_prefix().to_path_buf()));
        let keyless = s.certificate.as_ref().filter(|c| (!c.0.is_empty() && !s.certificate_text.is_empty() || (crate::nginx_version::since("1.21") && crate::nginx_version::before("1.23"))) && s.certificate_key.is_none()).map(|_| s.certificate_text.clone());
        let load = ssl::ClientLoad { commands: s.conf_commands.clone(), protocols: s.protocols, fixed, keyless, password: s.password_file.clone(), verify: (s.verify, s.trusted_certificate.clone(), s.crl.clone(), s.verify_depth), ciphers: s.ciphers.clone(), reuse: s.session_reuse, server_name: s.server_name, used, module: module.to_string(), analyzing: self.analysis && !self.loading };
        let id = self.clients.len();
        let checked = self.analysis.then(|| ssl::check_client(&ssl::ClientLoad { analyzing: true, ..load.clone() }));
        self.clients.push([matches!(checked, Some(Ok(true))), used]);
        s.tls_id = Some(id);
        let phase = if matches!(checked, Some(Ok(_))) && !self.loading { journal::Phase::Directive } else { journal::Phase::BlockEnd(journal::Block::Http) };
        let [certificate, cas] = if used { self.client_files(s, module) } else { [None, None] };
        let reached = match checked {
            Some(Err(_)) => match ssl::planned(&load, || Err(String::new()), || Err::<(), _>(String::new())) {
                Err(e) if e.is_empty() => match ssl::planned(&load, || Ok(()), || Err::<(), _>(String::new())) {
                    Err(e) if e.is_empty() => 2,
                    _ => 1,
                },
                _ => 0,
            },
            _ => 2,
        };
        let first = reached >= 1 || !crate::nginx_version::since("1.21");
        let (before, after_files) = match (first, reached == 2) {
            (true, true) => ([certificate, cas], [None, None]),
            (true, false) => ([certificate, None], [cas, None]),
            _ => ([None, None], [certificate, cas]),
        };
        for load in before.into_iter().flatten() { self.push_files(load) }
        self.journal.push(journal::Event::Load(phase, journal::Load::Tls(ssl::Load::Client { load: Box::new(load), id, after })));
        for load in after_files.into_iter().flatten() { self.push_files(load) }
    }

    fn push_files(&mut self, load: crate::tls_files::Load) {
        self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Http), journal::Load::TlsFiles(load)));
    }

    fn client_files(&self, s: &ReadSslTo, module: &str) -> [Option<crate::tls_files::Load>; 2] {
        use crate::tls_files::Kind;
        if !self.analysis || self.loading || self.host.files().complete() { return [None, None] }
        let names = s.certificate.as_ref().zip(s.certificate_key.as_ref()).filter(|(c, _)| !c.0.is_empty());
        let fixed = names.and_then(|(c, k)| text(c).zip(text(k))).map(|(c, k)| (crate::tls::certificate_path(self.conf_prefix(), &c), crate::tls::key_path(self.conf_prefix(), &k)));
        let certificate: Vec<(Kind, PathBuf, String)> = fixed.into_iter().flat_map(|(c, k)| [(Kind::Certificate, c, s.file_at[0].clone()), (Kind::Key, k, s.file_at[1].clone())]).collect();
        let mut cas: Vec<(Kind, PathBuf, String)> = if s.verify && s.trusted_certificate.is_some() {
            [(Kind::Trusted, s.trusted_certificate.clone(), &s.file_at[2]), (Kind::Crl, s.crl.clone(), &s.file_at[3])].into_iter().filter_map(|(kind, path, at)| path.map(|p| (kind, p, at.clone()))).collect()
        } else { Vec::new() };
        cas.extend(crate::tls_files::conf_ca_files(&s.conf_commands, &s.file_at[4]));
        let module = match module { "grpc" => "grpc_", "uwsgi" => "uwsgi_", _ => "proxy_" };
        [certificate, cas].map(|files| (!files.is_empty()).then(|| crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module, files, passwords: s.password_file.clone(), stapling: None }))
    }

    fn at_http_end(&mut self, message: String, at: &str) -> String {
        let raised = format!("{message} in {at}");
        self.raised_at_http_end = Some((raised.clone(), message));
        raised
    }

    fn template(&self, s: &str) -> Result<Template, String> {
        Template::parse_in(&self.names, s)
    }

    fn file_template(&self, s: &str) -> Result<Template, String> {
        if crate::nginx_version::before("1.21") { Ok(Template::new(vec![Part::Text(s.to_string())])) } else { self.template(s) }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.prefix.join(crate::try_files::os_path(p))
    }

    fn conf_prefix(&self) -> &Path {
        self.host.files().conf_prefix().unwrap_or(self.prefix)
    }

    fn optional_path(&self, p: &str) -> Option<PathBuf> {
        (!p.is_empty()).then(|| self.conf_path(p))
    }

    fn conf_path(&self, p: &str) -> PathBuf {
        self.conf_prefix().join(crate::try_files::os_path(p))
    }

    fn prefixed(&self, p: &str) -> PathBuf {
        self.host.files().nginx_prefix().unwrap_or(self.prefix).join(crate::try_files::os_path(p))
    }

    fn temp_path(&mut self, p: &str, levels: &[usize], at: Option<&str>) -> Result<(), String> {
        let path = self.compared_path(p);
        cache::place(&mut self.temp_paths, path, Some(levels), at)
    }

    fn default_redirect(&self, p: &PassFacts, written: &str) -> Option<CookieRewrite> {
        let text = |s: String| Template::new(vec![Part::Text(s)]);
        let (url, replacement) = if p.uri.as_deref().is_some_and(|u| !u.is_empty()) { (written.to_string(), self.location.clone()) } else { (format!("{written}/"), "/".to_string()) };
        (!p.variable).then(|| CookieRewrite { pattern: CookiePattern::Text(text(url)), replacement: text(replacement) })
    }

    fn pass(&self, module: PassModule, a: &str) -> Result<PlainPass, String> {
        let wrapped = |plain: &str, secure: &str| match (pass_ports::strip_scheme(a, plain), pass_ports::strip_scheme(a, secure)) { (Some(r), _) => format!("http://{r}"), (_, Some(r)) => format!("https://{r}"), _ => format!("http://{a}") };
        if module != PassModule::Proxy && !pass_ports::takes_variables(module, a) && let Some(e) = pass_ports::address_error(pass_ports::address(module, a), false) { return Err(e) }
        let url = match module {
            PassModule::Proxy => return self.proxy(a),
            PassModule::Fastcgi => return self.proxy(&format!("http://{a}")),
            PassModule::Memcached => return self.fixed_proxy(&format!("http://{a}")),
            PassModule::Grpc => wrapped("grpc://", "grpcs://"),
            PassModule::Uwsgi => wrapped("uwsgi://", "suwsgi://"),
            PassModule::Scgi | PassModule::Tunnel => format!("http://{a}"),
        };
        let mut proxy = self.proxy(&url).map_err(|e| e.replace(&url, a))?;
        if proxy.url.is_some() { (proxy.url, proxy.grpc) = (Some(self.template(if module == PassModule::Grpc { a } else { url.as_str() })?), module == PassModule::Grpc); }
        if proxy.uri.is_some() { return Err(format!("invalid host in upstream \"{a}\"")); }
        Ok(proxy)
    }

    fn record_pass(&mut self, module: PassModule, d: &Directive) -> Result<PlainPass, String> {
        let plain = self.pass_to_port(module, d)?;
        if !self.host.asks_system() && module != PassModule::Proxy && let Some(name) = self.unresolved_name(&plain) { self.note(&d.at, unchecked_host(&name, &d.name)) }
        self.passes.insert(std::ptr::from_ref(d) as usize, plain.clone());
        Ok(plain)
    }

    fn pass_to_port(&self, module: PassModule, d: &Directive) -> Result<PlainPass, String> {
        let a = &d.args[0];
        let rest = pass_ports::address(module, a);
        match self.pass_ports.of(d) {
            Some(Some(port)) => Ok(PlainPass { host: rest.to_string(), ..self.pass(module, &format!("{a}:{port}"))? }),
            Some(None) if self.pass_ports.missing.is_some() => Ok(PlainPass { host: rest.to_string(), scheme: String::new(), ssl: false, uri: None, url: None, grpc: false, group: PassGroup::Variable }),
            _ => self.pass(module, a),
        }
    }

    fn unresolved_name(&self, pass: &PlainPass) -> Option<Arc<str>> {
        let PassGroup::Implicit(key) = &pass.group else { return None };
        match self.implicit.borrow().get(key)?.1.first()? { Addr::Name(name, _) => Some(name.clone()), _ => None }
    }

    fn proxy(&self, url: &str) -> Result<PlainPass, String> {
        let template = self.template(url)?;
        if template.0.iter().any(|p| matches!(p, Part::Var(_))) {
            return Ok(PlainPass { host: String::new(), scheme: String::new(), ssl: false, uri: None, url: Some(template), grpc: false, group: PassGroup::Variable });
        }
        self.fixed_proxy(url)
    }

    fn fixed_proxy(&self, url: &str) -> Result<PlainPass, String> {
        let (rest, ssl) = pass_ports::strip_scheme(url, "http://").map(|r| (r, false)).or_else(|| Some((pass_ports::strip_scheme(url, "https://")?, true))).ok_or("invalid URL prefix")?;
        let scheme = url[..if ssl { 5 } else { 4 }].to_string();
        if let Some(e) = pass_ports::address_error(rest, true) { return Err(e) }
        if let Some((path, uri)) = unix_url(rest) {
            return Ok(PlainPass { host: "localhost".into(), scheme, ssl, uri, url: None, grpc: false, group: PassGroup::Unix(Addr::Unix(crate::try_files::os_path(path).into())) });
        }
        let (host, uri) = rest.find(['/', '?']).map_or((rest, None), |i| (&rest[..i], Some(rest[i..].to_string())));
        let implicit = || {
            let (name, port) = host_port(host, if ssl { 443 } else { 80 }).ok_or(())?;
            let key = format!("{}:{port}", name.to_ascii_lowercase());
            let mut implicit = self.implicit.borrow_mut();
            if implicit.contains_key(&key) { return Ok(PassGroup::Implicit(key)); }
            let addrs = match unresolved(self.host, name, self.pass_names_noted()).or_else(|| crate::addr::stand_in(self.host, name).map(|_| name)) {
                Some(name) => vec![Addr::Name(name.into(), port)],
                None => addresses(self.host, name, port).into_iter().map(Addr::from).collect(),
            };
            if addrs.is_empty() { return Err(()); }
            implicit.insert(key.clone(), (name.to_string(), addrs));
            Ok(PassGroup::Implicit(key))
        };
        let group = self.group(host)?.map(PassGroup::Named).map_or_else(implicit, Ok);
        let group = group.map_err(|_| format!("host not found in upstream \"{}\"", host_port(host, 80).map_or(host, |(name, _)| name)))?;
        Ok(PlainPass { host: host.to_string(), scheme, ssl, uri, url: None, grpc: false, group })
    }

    fn format_later(&self, name: &str) -> bool {
        self.later.formats.get(&name.to_ascii_lowercase()).is_some_and(|&i| i > self.later.after)
    }

    fn written<'a>(&'a self, name: &'a str) -> &'a str {
        self.later.upstreams.get(&name.to_ascii_lowercase()).filter(|u| u.0 > self.later.after).map_or(name, |u| u.1.as_str())
    }

    fn group(&self, host: &str) -> Result<Option<String>, String> {
        let named = |name: &str| self.upstream_names.get(&name.to_ascii_lowercase()).cloned();
        if let Some(up) = named(host).filter(|_| !crate::addr::has_port(host)) { return Ok(Some(up)) }
        match host.rsplit_once(':') {
            Some((name, port)) if named(name).is_some() => Err(port_refused(self.written(name), port)),
            _ => Ok(None),
        }
    }
}

#[derive(Default)]
pub struct Later {
    upstreams: HashMap<String, (usize, String)>,
    formats: HashMap<String, usize>,
    after: usize,
}

impl Later {
    fn of(block: &[Directive]) -> Later {
        let upstreams = block.iter().enumerate().filter(|(_, d)| d.name == "upstream").filter_map(|(i, d)| d.args.first().map(|name| (name.to_ascii_lowercase(), (i, name.clone())))).collect();
        let mut formats = HashMap::new();
        for (i, d) in block.iter().enumerate().filter(|(_, d)| d.name == "log_format") {
            if let Some(name) = d.args.first() { formats.entry(name.to_ascii_lowercase()).or_insert(i); }
        }
        Later { upstreams, formats, after: 0 }
    }
}

pub fn port_refused(name: &str, port: &str) -> String {
    format!("upstream \"{name}\" may not have port {}", port.parse::<u16>().map_or_else(|_| port.to_string(), |p| p.to_string()))
}

fn joined(before: &[Directive], d: &Directive) -> Option<Directive> {
    if !JOINED.contains(&d.name.as_str()) || !before.iter().any(|b| b.name == d.name) { return None }
    let args = before.iter().filter(|b| b.name == d.name).chain([d]).flat_map(|b| b.args.iter().cloned()).collect();
    Some(Directive { args, ..d.clone() })
}

pub fn once(before: &[Directive], d: &Directive) -> Result<(), String> {
    once_in(before, d, &[])
}

const NONZERO_SIZES: &[&str] = &[
    "client_body_buffer_size", "client_header_buffer_size", "fastcgi_buffer_size", "grpc_buffer_size", "http3_stream_buffer_size",
    "memcached_buffer_size", "mp4_buffer_size", "mp4_max_buffer_size", "preread_buffer_size", "proxy_buffer", "proxy_buffer_size",
    "scgi_buffer_size", "ssl_buffer_size", "subrequest_output_buffer_size", "tunnel_buffer_size", "uwsgi_buffer_size",
];

pub fn once_in(before: &[Directive], d: &Directive, single: &[&str]) -> Result<(), String> {
    duplicate(before, d, single)?;
    let zero = NONZERO_SIZES.contains(&d.name.as_str()) && d.args.first().is_some_and(|a| size(a) == Ok(0));
    if zero && crate::nginx_version::since("1.31") { return Err(format!("\"{}\" directive value must be nonzero in {}", d.name, d.at)) }
    Ok(())
}

fn duplicate(before: &[Directive], d: &Directive, single: &[&str]) -> Result<(), String> {
    let off = crate::nginx_version::since("1.19") && (d.name == "proxy_redirect" || d.name.starts_with("proxy_cookie_")) && before.iter().any(|b| b.name == d.name && b.args == ["off"]);
    if !off && REPEATED.contains(&d.name.as_str()) && !single.contains(&d.name.as_str()) { return Ok(()) }
    if d.name.starts_with("map_hash_") && before.iter().any(|b| b.name == "map") { return Err(format!("\"{}\" directive is duplicate in {}", d.name, d.at)) }
    let other = match d.name.as_str() { "root" => "alias", "alias" => "root", _ => "" };
    let field = |n: &str| match n { "proxy_downstream_buffer" | "proxy_upstream_buffer" => "proxy_buffer_size", _ => n }.to_string();
    let Some(b) = before.iter().find(|b| field(&b.name) == field(&d.name) || b.name == other) else { return Ok(()) };
    let earlier = if b.name == other { format!(", \"{other}\" directive was specified earlier") } else { String::new() };
    Err(format!("\"{}\" directive is duplicate{earlier} in {}", d.name, d.at))
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind { Prefix, Exact, Named, Regex, Predicate }

pub struct LogParameters {
    buffer: Option<(u64, Option<Duration>)>,
    gzip: Option<u32>,
    condition: Option<String>,
}

pub fn text(t: &Template) -> Option<String> {
    t.0.iter().map(|p| match p { Part::Text(t) => Some(t.as_str()), Part::Var(_) => None }).collect()
}

pub fn unresolved<'a>(host: &dyn Host, name: &'a str, analysis: bool) -> Option<&'a str> {
    (analysis && !crate::addr::not_found(host, name) && !name.is_empty() && crate::addr::ip_literal(name).is_none() && name.parse::<u16>().is_err()).then_some(name)
}

pub type Resolving = Option<(String, u16, Option<String>)>;

#[cfg(test)]
pub(crate) mod tests;
