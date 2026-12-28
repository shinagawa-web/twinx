use super::*;
use super::building::Cache;
use super::build::{addrs, keyed};
use super::stream::{GroupLoad, StreamLevel, StreamLogs, StreamRead, StreamServer, StreamUpstream};

pub(super) fn apply(level: StreamLevel, s: &mut crate::stream_proxy::Server, zones: &[Arc<crate::limit::ConnZone<Vec<crate::stream_proxy::Piece>>>]) {
    (s.sets, s.real_ip_from, s.access, s.cert_vars) = (level.sets, level.real_ip_from, level.access, level.cert_vars);
    s.conn_limits = crate::limit::built_conn(&level.conn_limits, zones);
    (s.requests, s.responses, s.pass, s.pass_name, s.pass_var, s.pass_to, s.ret, s.bind) = (level.requests as usize, level.responses.map(|n| n as usize), level.pass.first().map(crate::unix::of), level.pass_name, level.pass_var, level.pass_to, level.ret, level.bind);
    (s.connect_timeout, s.timeout, s.preread_timeout, s.proxy_protocol_timeout, s.ssl_handshake_timeout, s.resolver_timeout) = (level.connect_timeout, level.timeout, level.preread_timeout, level.proxy_protocol_timeout, level.ssl_handshake_timeout, level.resolver_timeout);
    (s.proxy_protocol, s.download_rate, s.upload_rate, s.conn_dry_run, s.conn_log_level) = (level.proxy_protocol, level.download_rate, level.upload_rate, level.conn_dry_run, level.conn_log_level);
    (s.server_name, s.names, s.name_regexes) = (level.server_name, level.names, level.name_regexes);
    (s.preread, s.preread_buffer, s.half_close, s.buffer, s.nodelay, s.socket_keepalive) = (level.preread, level.preread_buffer as usize, level.half_close, level.buffer as usize, level.nodelay, level.socket_keepalive);
    (s.next_upstream, s.next_upstream_tries, s.next_upstream_timeout) = (level.next_upstream, level.next_upstream_tries as usize, level.next_upstream_timeout);
    let t = level.tls;
    (s.certificates, s.keys, s.password_file, s.protocols, s.ciphers, s.prefer, s.conf_commands) = (t.certificates, t.keys, t.password_file, t.protocols, t.ciphers, t.prefer, t.conf_commands);
    (s.verify, s.verify_depth, s.client_certificate, s.trusted_certificate, s.crl, s.ocsp, s.ocsp_responder, s.ocsp_cache) = (t.verify, t.verify_depth as usize, t.client_certificate, t.trusted_certificate, t.crl, t.ocsp, t.ocsp_responder, t.ocsp_cache);
    (s.alpn, s.reject_handshake, s.compress, s.dhparam, s.curves, s.ticket_keys, s.sessions.tickets) = (t.alpn, t.reject_handshake, t.compress, t.dhparam, t.curves, t.ticket_keys, t.tickets);
    (s.stapling, s.sessions.cache, s.sessions.builtin, s.sessions.timeout) = (t.stapling, t.session_cache.on, t.session_cache.builtin as usize, t.session_timeout);
    let x = level.proxy_tls;
    (s.proxy_ssl_reuse, s.proxy_ssl_files, s.proxy_ssl_vars, s.proxy_ssl_commands) = (x.reuse, x.files, x.vars, x.commands);
    (s.proxy_ssl_server_name, s.proxy_ssl_protocols, s.proxy_ssl_ciphers, s.proxy_ssl_name, s.proxy_ssl_verify) = (x.server_name, x.protocols, x.ciphers, x.name, (x.verify.0, x.verify.1, x.verify.2, x.verify.3 as usize));
}

fn built_logs(plain: StreamLogs, logs: &super::log_build::BuiltLogs) -> Vec<Arc<crate::stream_proxy::AccessLog>> {
    use super::log::{AccessPlain, TargetPlain};
    use crate::stream_proxy::Target;
    let formats: HashMap<String, Arc<crate::stream_proxy::Format>> = plain.formats.into_iter().map(|(name, format)| (name, Arc::new(format))).collect();
    plain.access.into_iter().map(|AccessPlain { target, format, condition, gzip }| {
        let buffer = logs.buffer(&target);
        let target = match target { TargetPlain::Log(i) => Target::File(Arc::clone(&logs.files[i])), TargetPlain::Path(path) => Target::Path(path) };
        Arc::new(crate::stream_proxy::AccessLog { target, format: Arc::clone(&formats[&format]), condition, gzip, buffer, failures: Default::default() })
    }).collect()
}

pub(super) fn build_servers(read: Vec<StreamRead>, conn_zones: &[Arc<crate::limit::ConnZone<Vec<crate::stream_proxy::Piece>>>], (logs, files): (StreamLogs, &super::log_build::BuiltLogs), maps: crate::stream_proxy::Maps<crate::geoip::Conf>, groups: &BuiltGroups, (cert_caches, session_zones, clients, resolvers): (&super::plain_build::BuiltCertCaches, &super::plain_build::BuiltSessionZones, &[ssl_build::ClientSlot], &super::plain_build::BuiltResolvers)) -> Vec<Arc<crate::stream_proxy::Server>> {
    let logs = built_logs(logs, files);
    let maps = Arc::new(maps);
    let ssl: Vec<Socket> = read.iter().flat_map(|r| r.server.ssl_listen.clone()).collect();
    let proxied: Vec<Socket> = read.iter().flat_map(|r| r.server.proxy_protocol_listen.clone()).collect();
    let mut log_caches: HashMap<usize, Arc<Cache>> = HashMap::new();
    let mut implicit: HashMap<String, Arc<crate::stream_proxy::Group>> = HashMap::new();
    read.into_iter().map(|StreamRead { mut server, level, .. }| {
        let mut built = crate::stream_proxy::Server {
            logs: level.access_log.iter().map(|&i| Arc::clone(&logs[i])).collect(),
            log_cache: level.open_log_file_cache.map(|(id, params)| Arc::clone(log_caches.entry(id).or_insert_with(|| super::log_build::log_cache_of(params)))),
            error_log: files.errors(&level.error_log),
            maps: Arc::clone(&maps),
            resolver: level.resolver.and_then(|id| resolvers.get(&id).cloned()),
            group: level.pass_group.as_deref().and_then(|name| named_group(groups, name)).cloned().or_else(|| implicit_group(&level, &mut implicit)),
            ..crate::stream_proxy::Server::default()
        };
        if level.pass_var.is_some() { built.groups = Arc::clone(groups) }
        server.ssl_listen = server.listen.iter().filter(|a| ssl.contains(a)).cloned().collect();
        server.proxy_protocol_listen = server.listen.iter().filter(|a| proxied.contains(a)).cloned().collect();
        built_server(server, level, &mut built, (conn_zones, cert_caches, session_zones, clients));
        Arc::new(built)
    }).collect()
}

fn built_server(read: StreamServer, plain: StreamLevel, server: &mut crate::stream_proxy::Server, (conn_zones, cert_caches, session_zones, clients): (&[Arc<crate::limit::ConnZone<Vec<crate::stream_proxy::Piece>>>], &super::plain_build::BuiltCertCaches, &super::plain_build::BuiltSessionZones, &[ssl_build::ClientSlot])) {
    let cache = |id: Option<usize>| id.and_then(|id| cert_caches.get(&id).cloned().flatten());
    (server.certificate_cache, server.proxy_ssl_cache) = (cache(plain.tls.certificate_cache), cache(plain.proxy_tls.cache));
    server.proxy_ssl = plain.proxy_tls.slot.and_then(|id| clients.get(id).cloned());
    server.sessions.zone = plain.tls.session_cache.shared.as_ref().and_then(|(name, _)| session_zones.get(name).cloned());
    apply(plain, server, conn_zones);
    (server.listen, server.sockets, server.udp_listen, server.udp_sockets) = (addrs(read.listen), keyed(read.sockets), addrs(read.udp_listen), keyed(read.udp_sockets));
    (server.binds, server.proxy_protocol_listen, server.ssl_listen, server.defaults) = (keyed(read.binds), addrs(read.proxy_protocol_listen), addrs(read.ssl_listen), addrs(read.defaults));
    server.udp_defaults = addrs(read.udp_defaults);
}

pub(super) fn built_group(plain: StreamUpstream, resolvers: &super::plain_build::BuiltResolvers) -> crate::stream_proxy::Group {
    let mut balance = plain.balance;
    if let (Some(_), crate::stream_proxy::Balance::Consistent(_, points)) = (&plain.zone, &mut balance) { *points = crate::stream_proxy::points(&plain.peers).unwrap_or_default() }
    let mut group = crate::stream_proxy::Group::new(plain.name, plain.peers.into_iter().map(crate::stream_proxy::built).collect());
    group.balance = balance;
    group.resolving = plain.resolving.into_iter().map(|(r, _)| crate::stream_proxy::built_resolving(r)).collect();
    group.resolver = plain.resolver.and_then(|(id, timeout)| resolvers.get(&id).map(|r| (Arc::clone(r), timeout)));
    group
}

pub(super) type BuiltGroups = Arc<Vec<Arc<crate::stream_proxy::Group>>>;

pub(super) fn build_groups(groups: Vec<StreamUpstream>, resolvers: &super::plain_build::BuiltResolvers) -> BuiltGroups {
    Arc::new(groups.into_iter().map(|plain| Arc::new(built_group(plain, resolvers))).collect())
}

fn implicit_group(level: &StreamLevel, known: &mut HashMap<String, Arc<crate::stream_proxy::Group>>) -> Option<Arc<crate::stream_proxy::Group>> {
    let (name, _) = level.pass_name.as_deref().filter(|_| level.pass.len() > 1)?.rsplit_once(':')?;
    let key = format!("{}:{}", name.to_ascii_lowercase(), crate::unix::of(&level.pass[0]).port());
    let peer = |addr: &Socket| crate::stream_proxy::Peer { name: addr.to_string(), addr: crate::unix::of(addr), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: std::time::Duration::from_secs(10), max_conns: 0 };
    Some(Arc::clone(known.entry(key).or_insert_with(|| Arc::new(crate::stream_proxy::Group::new(name.to_string(), level.pass.iter().map(peer).collect())))))
}

fn named_group<'a>(groups: &'a [Arc<crate::stream_proxy::Group>], name: &str) -> Option<&'a Arc<crate::stream_proxy::Group>> {
    groups.iter().find(|g| g.name == name)
}

pub(super) fn run(load: GroupLoad, groups: &[Arc<crate::stream_proxy::Group>]) -> Result<(), String> {
    match load {
        GroupLoad::Zone { group, at } => named_group(groups, &group).map_or(Ok(()), |g| g.share().map_err(|m| format!("{m} in {at}"))),
        GroupLoad::Resolve { group, zone, size } => {
            let Some(g) = named_group(groups, &group) else { return Ok(()) };
            let made = |kind: &str| crate::shm::zone(&format!("stream {kind} {zone}"), size).map_err(|m| format!("{m} for zone \"{zone}\""));
            let _ = g.memory.set(made("upstream")?);
            g.share_placed(made("counts")?).map_err(|m| format!("{m} for zone \"{zone}\""))
        }
    }
}
