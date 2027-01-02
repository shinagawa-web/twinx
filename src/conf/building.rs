use std::sync::Mutex;

use super::*;
use super::upstream_build::build_upstreams;
pub(super) use crate::log::{AccessLog, Cache, Target};
pub(super) use crate::resolver::Resolver;
pub(super) use crate::upstream::Upstream;

#[derive(Debug, Clone)]
pub struct Proxy {
    pub host: String,
    pub scheme: String,
    pub ssl: bool,
    pub unix: bool,
    pub upstream: Arc<Upstream>,
    pub uri: Option<String>,
    pub url: Option<Template>,
    pub grpc: bool,
    pub groups: Arc<HashMap<String, Arc<Upstream>>>,
    pub implicit: Implicit,
}

impl Proxy {
    pub fn scheme(&self) -> &str {
        match (self.scheme.as_str(), self.ssl) { ("", true) => "https", ("", false) => "http", (written, _) => written }
    }
}

pub type Implicit = Arc<Mutex<HashMap<String, Arc<Upstream>>>>;

pub(super) fn build_implicit(resolved: Resolved) -> Implicit {
    let groups = resolved.into_iter().map(|(key, (name, addrs))| {
        let mut up = Upstream::new(addrs.into_iter().map(Peer::new).collect());
        up.name = name;
        (key, Arc::new(up))
    }).collect();
    Arc::new(Mutex::new(groups))
}

pub(super) fn build_passes(passes: HashMap<usize, PlainPass>, groups: &HashMap<String, Arc<Upstream>>, implicit: &Implicit) -> HashMap<usize, Arc<Proxy>> {
    let implicit_groups = implicit.lock().unwrap().clone();
    let every = Arc::new(groups.clone());
    passes.into_iter().map(|(id, p)| {
        let upstream = match &p.group {
            PassGroup::Named(name) => groups.get(name).cloned(),
            PassGroup::Implicit(key) => implicit_groups.get(key).cloned(),
            PassGroup::Unix(addr) => Some(Arc::new(Upstream::new(vec![Peer::new(addr.clone())]))),
            PassGroup::Variable => None,
        };
        let upstream = upstream.unwrap_or_else(|| Arc::new(Upstream::new(Vec::new())));
        let (groups, implicit) = if p.group == PassGroup::Variable { (Arc::clone(&every), implicit.clone()) } else { Default::default() };
        (id, Arc::new(Proxy { host: p.host, scheme: p.scheme, ssl: p.ssl, unix: matches!(p.group, PassGroup::Unix(_)), upstream, uri: p.uri, url: p.url, grpc: p.grpc, groups, implicit }))
    }).collect()
}

#[derive(Debug, Clone)]
pub enum CacheZone {
    Fixed(Arc<crate::cache::Zone>),
    Named(Template, &'static str, Arc<HashMap<String, Arc<crate::cache::Zone>>>),
}

pub mod kind {
    use std::sync::Arc;

    pub use twinx_engine::conf::kind::{Kind, Plain};

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Runtime;

    impl Kind for Runtime {
        type Size = usize;
        type Addr = std::net::SocketAddr;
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
        type Passed = Option<Arc<super::Passed>>;
        type Short = Option<Arc<crate::http::Short>>;
        type Check = Option<Arc<(usize, crate::http::Check)>>;
        type CertCache = Option<Arc<crate::tls::CertCache>>;
        type ClientTls = Option<super::ssl_build::ClientSlot>;
        type ServerTls = Option<crate::tls::ServerTls>;
        type Tables = Arc<crate::vars::Tables>;
        type MainLogs = Vec<Arc<crate::log::Log>>;
        type LogPaths = Vec<(std::path::PathBuf, Arc<crate::log::Log>)>;
        type Mail = Vec<Arc<crate::mail::Server>>;
        type Stream = crate::stream_proxy::Servers;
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

#[derive(Debug)]
pub struct Passed(pub Level);

pub type Op = OpOf<kind::Runtime>;
pub type SslTo = SslToOf<kind::Runtime>;
pub type Location = LocationOf<kind::Runtime>;
pub type Server = ServerOf<kind::Runtime>;
pub type Config = ConfigOf<kind::Runtime>;

#[cfg(test)]
pub fn build_with(main: &[Directive], prefix: &Path, host: &dyn Host) -> Result<Config, String> {
    build_refusing(main, prefix, host).map_err(|r| r.error)
}

pub fn build_refusing(main: &[Directive], prefix: &Path, host: &dyn Host) -> Result<Config, Refused> {
    build_levels(main, prefix, host, &Default::default(), None)
}

pub fn command_line_error(globals: &[Directive], prefix: &Path, host: &dyn Host) -> Option<String> {
    if globals.is_empty() { return None }
    let events = Directive { name: "events".into(), args: Vec::new(), block: Some(Vec::new()), at: String::new(), end: String::new() };
    let main: Vec<Directive> = globals.iter().cloned().chain([events]).collect();
    let in_command_line = format!(" in {}", crate::config::COMMAND_LINE);
    build_refusing(&main, prefix, host).err().map(|r| r.error).filter(|e| e.ends_with(&in_command_line))
}

#[cfg(test)]
pub fn analyze(main: &[Directive], prefix: &Path, host: &dyn Host, read: Vec<crate::config::Note>) -> (Result<Config, Refused>, Vec<crate::config::Note>) {
    let unprovided: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let mut notes = read;
    let built = build_levels(main, prefix, host, &unprovided, Some(&mut notes));
    note_unprovided(main, std::mem::take(&mut *unprovided.lock().unwrap()), &mut notes);
    (built, notes)
}

fn build_levels(main: &[Directive], prefix: &Path, host: &dyn Host, unprovided: &std::sync::Arc<std::sync::Mutex<Vec<String>>>, notes: Option<&mut Vec<crate::config::Note>>) -> Result<Config, Refused> {
    let read = read(main, prefix, host, notes)?;
    if let Ok(inheritable) = inheritable(main) { crate::tls::new_configuration(inheritable) }
    let mut config = build_read(read, unprovided)?;
    if !names_the_body(main) {
        for server in &mut config.servers { server.level.unused_body = crate::http::no_level_uses_the_body(server); }
    }
    Ok(config)
}

fn names_the_body(block: &[Directive]) -> bool {
    block.iter().any(|d| d.args.iter().any(|a| a.to_ascii_lowercase().contains("request_body")) || d.block.as_deref().is_some_and(names_the_body))
}

pub(super) fn build_read(read: Read, unprovided: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Result<Config, Refused> {
    let Read { config, journal, mut names, set, geoip, unprovided: read_unprovided, mut obsolete, error, quic_keys, resolvers, passes, upstreams, implicit, limits, limit_zones, formats, logs: log::Logs { list, paths, main: main_logs, access }, access_logs, error_logs, cert_caches, clients, stream_clients, session_zones, zones, stream, mail, stream_conn_zones, stream_logs, stream_maps, stream_groups } = read;
    let mut config: Config = build::Build::build(config, &mut build::Levels::default());
    let resolvers = plain_build::build_resolvers(resolvers);
    let groups = build_upstreams(upstreams, &resolvers);
    config.upstreams = groups.values().cloned().collect();
    let passes = build_passes(passes, &groups, &build_implicit(implicit));
    {
        let mut kept = unprovided.lock().unwrap();
        for name in read_unprovided { if !kept.contains(&name) { kept.push(name) } }
    }
    names.unprovided = Arc::clone(unprovided);
    let limit_zones = crate::limit::Zones { req: crate::limit::build_zones(limit_zones.0), conn: crate::limit::build_conn_zones(limit_zones.1), stream_conn: crate::limit::build_conn_zones(stream_conn_zones) };
    let limits = plain_build::build_limits(limits, &limit_zones);
    let cert_caches: plain_build::BuiltCertCaches = cert_caches.into_iter().map(|(id, p)| (id, p.map(ssl_build::cert_cache_of))).collect();
    let session_zones: plain_build::BuiltSessionZones = session_zones.into_keys().map(|name| (name, Default::default())).collect();
    let quic_keys: quic_build::BuiltKeys = quic_keys.into_iter().map(|(id, (_, key))| (id, quic_build::host_key(key))).collect();
    let zones = Arc::new(cache_build::cache_zones_of(&zones));
    config.caches = zones.values().cloned().collect();
    config.limit_zones = journal.iter().filter_map(|e| if let journal::Event::Load(_, journal::Load::Limit(l)) = e { Some(l.clone()) } else { None }).collect();
    let logs = log_build::build_logs(list);
    logs.install_main(&mut config, paths, &main_logs);
    for zone in &limit_zones.req { let _ = zone.alerts.set(config.alert_logs.clone()); }
    let main_errors: Vec<_> = main_logs.iter().map(|&(log, level)| (log, level.unwrap_or(4))).collect();
    let main_errors = logs.errors(&main_errors);
    for resolver in resolvers.values() { let _ = resolver.logs.set(main_errors.clone()); }
    let access = logs.access(access, formats);
    let access_logs: plain_build::BuiltAccessLogs = access_logs.into_iter().map(|(id, l)| (id, l.into_iter().map(|i| Arc::clone(&access[i])).collect())).collect();
    let error_logs: plain_build::BuiltErrorLogs = error_logs.into_iter().map(|(id, l)| (id, logs.errors(&l))).collect();
    config.mail = mail_build::build_servers(mail, &logs, &resolvers);
    let stream_groups = stream_build::build_groups(stream_groups, &resolvers);
    let stream_clients = ssl_build::client_slots(stream_clients);
    config.stream = stream_build::build_servers(stream, &limit_zones.stream_conn, (stream_logs, &logs), stream_maps, &stream_groups, (&cert_caches, &session_zones, &stream_clients, &resolvers)).into();
    plain_build::install(&mut config.servers, plain_build::Shared { passes: &passes, limits: &limits, access_logs: &access_logs, error_logs: &error_logs, quic_keys: &quic_keys, cert_caches: &cert_caches, resolvers: &resolvers, zones: &zones, names: &names, files: HashMap::new(), logs: HashMap::new(), caches: HashMap::new() });
    let clients = ssl_build::client_slots(clients);
    plain_build::install_clients(&mut config.servers, &clients, &cert_caches);
    let (filled, mut built) = journal_build::replay_names(journal, error, &names, ssl_build::Built::with_cert_caches(cert_caches).with_quic_keys(quic_keys).with_limit_zones(limit_zones).with_session_zones(session_zones).with_clients(clients, stream_clients).with_logs(logs.files).with_many_workers(config.master_process && config.workers > 1), &zones, (&groups, &stream_groups));
    let mut stapled = built.take_warnings();
    built.install(&mut config);
    let stream_tls = config.stream.iter().filter_map(|s| Some((s.tls.as_deref()?, s.resolver.clone().map(|r| (r, s.resolver_timeout)))));
    let http_tls = config.servers.iter().filter_map(|s| Some((s.tls.as_ref()?, s.level.resolver.clone().map(|r| (r, s.level.resolver_timeout)))));
    for (tls, resolver) in http_tls.chain(stream_tls) { let _ = tls.surroundings.set((main_errors.clone(), resolver)); }
    match filled {
        Ok(()) => {
            config.warnings.append(&mut stapled);
            let tables = Arc::new(crate::vars::Tables { names, set, geoip: geoip.map(Arc::new) });
            for server in &mut config.servers { server.tables = tables.clone() }
            config.by_address.fill(&config.servers);
            config.stream.by_address();
            Ok(config)
        }
        Err(e) => {
            config.warnings.append(&mut obsolete);
            config.warnings.append(&mut stapled);
            config.warnings.extend(std::mem::take(&mut config.conflicts).into_iter().map(|(_, w)| w));
            Err(Refused { error: e, warnings: config.warnings })
        }
    }
}

pub(crate) fn page_size() -> u64 {
    crate::host::Os.page_size()
}
