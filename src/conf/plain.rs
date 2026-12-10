use super::*;

pub(super) type AccessLogs = HashMap<usize, Vec<usize>>;

pub(super) type BuiltAccessLogs = HashMap<usize, Vec<Arc<AccessLog>>>;

pub(super) type ErrorLogs = HashMap<usize, Vec<log::ErrorPlain>>;

pub(super) type BuiltErrorLogs = HashMap<usize, Vec<(Arc<crate::log::Log>, usize)>>;

pub(super) type CertCaches = HashMap<usize, Option<[u64; 3]>>;

pub(super) type BuiltCertCaches = HashMap<usize, Option<Arc<crate::tls::CertCache>>>;

pub(super) type BuiltSessionZones = HashMap<String, crate::tls::SessionZone>;

pub(super) type Limits = (HashMap<usize, Vec<crate::limit::ReqPlain>>, HashMap<usize, Vec<crate::limit::ConnPlain>>);

pub(super) type LimitZones = (Vec<crate::limit::ReqZonePlain>, Vec<crate::limit::ConnZonePlain>);

pub(super) type BuiltLimits = (HashMap<usize, Vec<crate::limit::Limit>>, HashMap<usize, Vec<crate::limit::ConnLimit>>);

pub(super) fn build_limits((reqs, conns): Limits, zones: &crate::limit::Zones) -> BuiltLimits {
    (reqs.into_iter().map(|(id, p)| (id, crate::limit::built(&p, &zones.req))).collect(), conns.into_iter().map(|(id, p)| (id, crate::limit::built_conn(&p, &zones.conn))).collect())
}

pub(super) type Resolvers = HashMap<usize, crate::resolver::Params>;

pub(super) type BuiltResolvers = HashMap<usize, Arc<Resolver>>;

pub(super) fn build_resolvers(resolvers: Resolvers) -> BuiltResolvers {
    resolvers.into_iter().map(|(id, params)| (id, Arc::new(Resolver::new(params)))).collect()
}

pub(super) struct Shared<'a> {
    pub(super) passes: &'a HashMap<usize, Arc<Proxy>>,
    pub(super) limits: &'a BuiltLimits,
    pub(super) access_logs: &'a BuiltAccessLogs,
    pub(super) error_logs: &'a BuiltErrorLogs,
    pub(super) quic_keys: &'a quic::BuiltKeys,
    pub(super) cert_caches: &'a BuiltCertCaches,
    pub(super) session_zones: &'a BuiltSessionZones,
    pub(super) resolvers: &'a BuiltResolvers,
    pub(super) zones: &'a Arc<cache::BuiltCacheZones>,
    pub(super) names: &'a crate::vars::Names,
    pub(super) files: HashMap<usize, Arc<crate::ofc::Cache>>,
    pub(super) logs: HashMap<usize, Arc<Cache>>,
    pub(super) caches: HashMap<usize, Option<CacheZone>>,
}

impl Shared<'_> {
    fn zone(&mut self, name: &Option<(usize, String)>, directive: &str) -> Option<CacheZone> {
        let (id, name) = name.as_ref()?;
        let (names, zones) = (self.names, self.zones);
        self.caches.entry(*id).or_insert_with(|| cache::cache_zone(names, zones, directive, name).ok().flatten()).clone()
    }

    fn set(&mut self, level: &mut Level) {
        [level.proxy, level.fastcgi, level.memcached] = [level.proxy_id, level.fastcgi_id, level.memcached_id].map(|id| id.and_then(|id| self.passes.get(&id).cloned()));
        level.limit_req = level.limit_req_id.and_then(|id| self.limits.0.get(&id).cloned()).unwrap_or_default();
        level.limit_conn = level.limit_conn_id.and_then(|id| self.limits.1.get(&id).cloned()).unwrap_or_default();
        level.access_log = level.access_log_id.and_then(|id| self.access_logs.get(&id).cloned()).unwrap_or_default();
        level.error_log = level.error_log_id.and_then(|id| self.error_logs.get(&id).cloned()).unwrap_or_default();
        level.open_file_cache = level.open_file_cache_params.map(|(id, params)| Arc::clone(self.files.entry(id).or_insert_with(|| cache::file_cache_of(params))));
        level.log_cache = level.open_log_file_cache.map(|(id, params)| Arc::clone(self.logs.entry(id).or_insert_with(|| log::log_cache_of(params))));
        level.quic_host_key = level.quic_host_key_id.and_then(|id| self.quic_keys.get(&id).cloned());
        level.resolver = level.resolver_id.and_then(|id| self.resolvers.get(&id).cloned());
        level.proxy_cache = self.zone(&level.proxy_cache_name, "proxy_cache");
        level.fastcgi_cache = self.zone(&level.fastcgi_cache_name, "fastcgi_cache");
        level.scgi_cache = self.zone(&level.scgi_cache_name, "scgi_cache");
        level.uwsgi_cache = self.zone(&level.uwsgi_cache_name, "uwsgi_cache");
        level.ssl_certificate_cache = level.ssl_certificate_cache_id.and_then(|id| self.cert_caches.get(&id).cloned().flatten());
        level.ssl_sessions.zone = level.ssl_session_zone.as_ref().and_then(|name| self.session_zones.get(name).cloned());
        for op in &mut level.script {
            if let Op::If(_, _, inner, _) = op { self.set(Arc::make_mut(inner)) }
        }
        if let Some((_, inner, _)) = &mut level.limit_except { self.set(Arc::make_mut(inner)) }
    }
}

pub(super) fn install(servers: &mut [Server], mut shared: Shared<'_>) {
    for s in servers {
        for level in std::iter::once(&mut s.level).chain(s.locations.iter_mut().map(|l| &mut l.level)) { shared.set(level) }
    }
}

pub(super) fn install_clients(servers: &mut [Server], clients: &[ssl::ClientSlot], cert_caches: &BuiltCertCaches) {
    for s in servers {
        for level in std::iter::once(&mut s.level).chain(s.locations.iter_mut().map(|l| &mut l.level)) { set_clients(level, clients, cert_caches) }
    }
}

fn set_clients(level: &mut Level, clients: &[ssl::ClientSlot], cert_caches: &BuiltCertCaches) {
    for op in &mut level.script {
        if let Op::If(_, _, inner, _) = op { set_clients(Arc::make_mut(inner), clients, cert_caches) }
    }
    if let Some((_, inner, _)) = &mut level.limit_except { set_clients(Arc::make_mut(inner), clients, cert_caches) }
    for to in [&mut level.proxy_ssl, &mut level.grpc_ssl, &mut level.uwsgi_ssl] {
        to.tls = to.tls_id.and_then(|id| clients.get(id).cloned());
        to.certificate_cache = to.certificate_cache_id.and_then(|id| cert_caches.get(&id).cloned().flatten());
    }
}
