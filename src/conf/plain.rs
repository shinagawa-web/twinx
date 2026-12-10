use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct PlainServer {
    pub(super) level: LevelOf<kind::Plain>,
    pub(super) locations: Vec<LevelOf<kind::Plain>>,
    pub(super) inner: Vec<Inner>,
    pub(super) nearest: NearestIds,
    pub(super) location_nearest: Vec<NearestIds>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Inner {
    pub(super) own: Ids,
    pub(super) ifs: Vec<Ids>,
    pub(super) limit_except: Option<Ids>,
    pub(super) access_logs: Vec<Option<usize>>,
}

pub(super) type Ids = [Option<usize>; 3];

const NEAREST: [&str; 4] = ["limit_req", "limit_conn", "access_log", "error_log"];

pub(super) type NearestIds = [Option<usize>; 4];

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

pub(super) fn plain_servers(main: &[Directive]) -> Vec<PlainServer> {
    let mut servers = Vec::new();
    for http in main.iter().filter(|d| d.name == "http") {
        let block = http.block.as_deref().unwrap_or_default();
        let mut level = LevelOf::<kind::Plain> { error_log: main.iter().filter(|d| d.name == "error_log").map(|d| d.args.clone()).collect(), ..Default::default() };
        plain_level(block, &mut level);
        let http_ids = nearest_ids(block, [None, None, None, main.iter().rfind(|d| d.name == "error_log").map(|d| std::ptr::from_ref(d) as usize)]);
        for s in block.iter().filter(|d| d.name == "server") {
            let inner = s.block.as_deref().unwrap_or_default();
            let mut server = PlainServer { level: level.clone(), locations: Vec::new(), inner: Vec::new(), nearest: nearest_ids(inner, http_ids), location_nearest: Vec::new() };
            plain_level(inner, &mut server.level);
            let parent = server.level.clone();
            plain_locations(inner, &parent, &mut server.locations, &mut server.inner);
            location_nearest_ids(inner, server.nearest, &mut server.location_nearest);
            servers.push(server);
        }
    }
    servers
}

type Shared = (<kind::Runtime as kind::Kind>::FileCache, <kind::Runtime as kind::Kind>::LogCache, <kind::Runtime as kind::Kind>::QuicHostKey, <kind::Runtime as kind::Kind>::Resolver, [<kind::Runtime as kind::Kind>::CacheZone; 4], <kind::Runtime as kind::Kind>::CertCache, Option<crate::tls::SessionZone>);

pub(super) fn install(servers: &mut [Server], plain: &[PlainServer], (quic_keys, cert_caches, session_zones, resolvers): (&HashMap<usize, quic::HostKey>, &BuiltCertCaches, &BuiltSessionZones, &BuiltResolvers), (passes, limits, access_logs, error_logs): (&HashMap<usize, Arc<Proxy>>, &BuiltLimits, &BuiltAccessLogs, &BuiltErrorLogs), zones: Arc<HashMap<String, Arc<crate::cache::Zone>>>, names: &crate::vars::Names) {
    let (mut files, mut logs, mut caches) = (HashMap::new(), HashMap::new(), HashMap::new());
    let mut zone = |p: &<kind::Plain as kind::Kind>::CacheZone, directive: &str| p.as_ref().and_then(|(id, a)| caches.entry(*id).or_insert_with(|| cache::cache_zone(names, &zones, directive, a).ok().flatten()).clone());
    let mut shared = |p: &LevelOf<kind::Plain>, session: &Option<crate::tls::SessionZone>| (built(&mut files, &p.open_file_cache, cache::file_cache), built(&mut logs, &p.log_cache, log_cache), p.quic_host_key.as_ref().and_then(|(id, _)| quic_keys.get(id).cloned()), p.resolver.as_ref().and_then(|(id, _)| resolvers.get(id).cloned()), [zone(&p.proxy_cache, "proxy_cache"), zone(&p.fastcgi_cache, "fastcgi_cache"), zone(&p.scgi_cache, "scgi_cache"), zone(&p.uwsgi_cache, "uwsgi_cache")], p.ssl_certificate_cache.as_ref().and_then(|(id, _)| cert_caches.get(id).cloned().flatten()), session.clone());
    for (s, p) in servers.iter_mut().zip(plain) {
        let session = s.level.ssl_session_zone.as_ref().and_then(|name| session_zones.get(name).cloned());
        set_shared(&mut s.level, &shared(&p.level, &session));
        set_nearest(&mut s.level, p.nearest, (limits, access_logs, error_logs));
        for (((l, p), i), ids) in s.locations.iter_mut().zip(&p.locations).zip(&p.inner).zip(&p.location_nearest) {
            let value = shared(p, &session);
            set_shared(&mut l.level, &value);
            set_passes(&mut l.level, i.own, passes);
            set_nearest(&mut l.level, *ids, (limits, access_logs, error_logs));
            for ((pass, level), access) in inner_levels(&mut l.level, i).into_iter().zip(&i.access_logs) {
                set_shared(level, &value);
                set_passes(level, std::array::from_fn(|k| pass[k].or(i.own[k])), passes);
                set_nearest(level, [ids[0], ids[1], access.or(ids[2]), ids[3]], (limits, access_logs, error_logs));
            }
        }
    }
}

fn built<T: Clone>(values: &mut HashMap<usize, Option<T>>, plain: &Option<(usize, Vec<String>)>, make: fn(&[String]) -> Result<Option<T>, String>) -> Option<T> {
    plain.as_ref().and_then(|(id, args)| values.entry(*id).or_insert_with(|| make(args).ok().flatten()).clone())
}

fn set_shared(level: &mut Level, value: &Shared) {
    for op in &mut level.script {
        if let Op::If(_, _, inner, _) = op { set_shared(Arc::make_mut(inner), value) }
    }
    if let Some((_, inner, _)) = &mut level.limit_except { set_shared(Arc::make_mut(inner), value) }
    (level.open_file_cache, level.log_cache, level.quic_host_key, level.resolver, [level.proxy_cache, level.fastcgi_cache, level.scgi_cache, level.uwsgi_cache], level.ssl_certificate_cache, level.ssl_sessions.zone) = value.clone();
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

fn set_passes(level: &mut Level, ids: Ids, passes: &HashMap<usize, Arc<Proxy>>) {
    [level.proxy, level.fastcgi, level.memcached] = ids.map(|id| id.and_then(|id| passes.get(&id).cloned()));
}

fn set_nearest(level: &mut Level, ids: NearestIds, lists: (&BuiltLimits, &BuiltAccessLogs, &BuiltErrorLogs)) {
    for op in &mut level.script {
        if let Op::If(_, _, inner, _) = op { set_nearest(Arc::make_mut(inner), ids, lists) }
    }
    if let Some((_, inner, _)) = &mut level.limit_except { set_nearest(Arc::make_mut(inner), ids, lists) }
    let [req, conn, access, error] = ids;
    let ((reqs, conns), access_logs, error_logs) = lists;
    level.limit_req = req.and_then(|id| reqs.get(&id).cloned()).unwrap_or_default();
    level.limit_conn = conn.and_then(|id| conns.get(&id).cloned()).unwrap_or_default();
    level.access_log = access.and_then(|id| access_logs.get(&id).cloned()).unwrap_or_default();
    level.error_log = error.and_then(|id| error_logs.get(&id).cloned()).unwrap_or_default();
}

fn nearest_ids(block: &[Directive], parent: NearestIds) -> NearestIds {
    std::array::from_fn(|k| block.iter().rfind(|d| d.name == NEAREST[k]).map(|d| std::ptr::from_ref(d) as usize).or(parent[k]))
}

fn location_nearest_ids(block: &[Directive], parent: NearestIds, out: &mut Vec<NearestIds>) {
    for d in block.iter().filter(|d| d.name == "location") {
        let inner = d.block.as_deref().unwrap_or_default();
        let ids = nearest_ids(inner, parent);
        out.push(ids);
        location_nearest_ids(inner, ids, out);
    }
}

fn access_log_id(block: &[Directive]) -> Option<usize> {
    block.iter().rfind(|d| d.name == "access_log").map(|d| std::ptr::from_ref(d) as usize)
}

pub(super) fn inner_levels<'a>(level: &'a mut Level, inner: &Inner) -> Vec<(Ids, &'a mut Level)> {
    let ifs = level.script.iter_mut().filter_map(|op| if let Op::If(_, _, l, _) = op { Some(Arc::make_mut(l)) } else { None });
    let limit = inner.limit_except.zip(level.limit_except.as_mut().map(|(_, l, _)| Arc::make_mut(l)));
    inner.ifs.iter().copied().zip(ifs).chain(limit).collect()
}

fn pass_ids(block: &[Directive]) -> Ids {
    let id = |names: &[&str]| block.iter().rfind(|d| names.contains(&d.name.as_str())).map(|d| std::ptr::from_ref(d) as usize);
    [id(&["proxy_pass", "grpc_pass", "uwsgi_pass", "scgi_pass"]), id(&["fastcgi_pass"]), id(&["memcached_pass"])]
}

fn inner_passes(block: &[Directive]) -> Inner {
    let body = |d: &Directive| pass_ids(d.block.as_deref().unwrap_or_default());
    let (ifs, limit_except) = (block.iter().filter(|d| d.name == "if"), block.iter().rfind(|d| d.name == "limit_except"));
    let access_logs = ifs.clone().chain(limit_except).map(|d| access_log_id(d.block.as_deref().unwrap_or_default())).collect();
    Inner { own: pass_ids(block), ifs: ifs.map(body).collect(), limit_except: limit_except.map(body), access_logs }
}

fn plain_locations(block: &[Directive], parent: &LevelOf<kind::Plain>, out: &mut Vec<LevelOf<kind::Plain>>, inner_out: &mut Vec<Inner>) {
    for d in block.iter().filter(|d| d.name == "location") {
        let inner = d.block.as_deref().unwrap_or_default();
        let mut level = LevelOf::<kind::Plain> { proxy: None, fastcgi: None, memcached: None, ..parent.clone() };
        plain_level(inner, &mut level);
        out.push(level.clone());
        inner_out.push(inner_passes(inner));
        plain_locations(inner, &level, out, inner_out);
    }
}

fn plain_level(block: &[Directive], level: &mut LevelOf<kind::Plain>) {
    let listed = |name: &str| block.iter().filter(|d| d.name == name).map(|d| d.args.clone()).collect::<Vec<_>>();
    for (name, field) in [("limit_req", &mut level.limit_req), ("limit_conn", &mut level.limit_conn), ("access_log", &mut level.access_log), ("error_log", &mut level.error_log)] {
        let own = listed(name);
        if !own.is_empty() { *field = own }
    }
    let pass = |module, d: &Directive| Some(Box::new(Pass { module, target: d.args[0].clone() }));
    for d in block {
        match d.name.as_str() {
            "proxy_pass" => level.proxy = pass(PassModule::Proxy, d),
            "grpc_pass" => level.proxy = pass(PassModule::Grpc, d),
            "uwsgi_pass" => level.proxy = pass(PassModule::Uwsgi, d),
            "scgi_pass" => level.proxy = pass(PassModule::Scgi, d),
            "fastcgi_pass" => level.fastcgi = pass(PassModule::Fastcgi, d),
            "memcached_pass" => level.memcached = pass(PassModule::Memcached, d),
            "open_log_file_cache" => level.log_cache = Some((std::ptr::from_ref(d) as usize, d.args.clone())),
            "open_file_cache" => level.open_file_cache = Some((std::ptr::from_ref(d) as usize, d.args.clone())),
            "proxy_cache" => level.proxy_cache = Some((std::ptr::from_ref(d) as usize, d.args[0].clone())),
            "fastcgi_cache" => level.fastcgi_cache = Some((std::ptr::from_ref(d) as usize, d.args[0].clone())),
            "scgi_cache" => level.scgi_cache = Some((std::ptr::from_ref(d) as usize, d.args[0].clone())),
            "uwsgi_cache" => level.uwsgi_cache = Some((std::ptr::from_ref(d) as usize, d.args[0].clone())),
            "resolver" => level.resolver = Some((std::ptr::from_ref(d) as usize, d.args.clone())),
            "quic_host_key" => level.quic_host_key = Some((std::ptr::from_ref(d) as usize, std::path::PathBuf::from(&d.args[0]))),
            "ssl_certificate_cache" => level.ssl_certificate_cache = Some((std::ptr::from_ref(d) as usize, d.args.clone())),
            _ => {}
        }
    }
}
