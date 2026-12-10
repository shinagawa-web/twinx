use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::config::Directive;
use crate::cookie::{CookieFlags, CookieRewrite};
use crate::gzip::GZIP_PROXIED;
use crate::inherit::Inherit;
use crate::listen::SockOpts;
use crate::location::{ErrorPage, Match, TryFiles};
use crate::pass::PassFacts;
use crate::rewrite::{Condition, Rewrite};
use crate::server_name::ServerName;
use crate::user::User;
use crate::vars::Template;
use crate::written::{Skipped, Written};

pub mod kind;
#[macro_use]
mod backends;
#[macro_use]
mod cache;
#[macro_use]
mod log;
#[macro_use]
mod proxy;
#[macro_use]
mod ssl;
#[macro_use]
mod location;
#[macro_use]
mod rewrite;
#[macro_use]
mod access;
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

#[derive(Debug, Clone)]
pub enum OpOf<K: kind::Kind> {
    Rewrite(Rewrite),
    Return(u16, Template, String),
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

        impl<K: kind::Kind + Default> LevelOf<K> {
            pub fn nginx() -> LevelOf<K> {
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
pub struct LocationOf<K: kind::Kind> {
    pub kind: Match,
    pub path: String,
    pub level: LevelOf<K>,
    pub auto_redirect: bool,
    pub children: Vec<usize>,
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
    pub children: Vec<usize>,
    pub ssl: Vec<K::Addr>,
    pub tls: K::ServerTls,
    pub defaults: Vec<K::Addr>,
    pub defaults_at: Vec<(K::Addr, String)>,
    pub backlogs: Vec<(K::Addr, i32)>,
    pub buffers: Vec<(K::Addr, [Option<usize>; 2])>,
    pub ipv6only_off: Vec<K::Addr>,
    pub reuseport: Vec<(K::Addr, bool)>,
    pub sockopts: Vec<(K::Addr, SockOpts)>,
    pub http2: Vec<K::Addr>,
    pub proxy_protocol: Vec<K::Addr>,
    pub sockets: Vec<(K::Addr, bool)>,
    pub binds: Vec<K::Addr>,
    pub named: bool,
    pub at: String,
    pub tables: K::Tables,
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
