use super::*;

pub(super) fn peer(host: &dyn Host, args: &[String], analysis: bool) -> Result<Peer, String> {
    let name = host_port(&args[0], 80).and_then(|(name, port)| Some((unresolved(name, analysis)?, port)));
    let addr = match (unix_url(&args[0]), name) {
        (Some((path, _)), _) => Addr::Unix(Path::new(path).into()),
        (None, Some((name, port))) => Addr::Name(name.into(), port),
        (None, None) => listen(host, &args[0]).map_err(|_| format!("host not found in upstream \"{}\"", args[0]))?.into(),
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

pub(super) fn http_peer(resolver: &dyn Host, args: &[String], analysis: bool) -> Result<(Resolving, Peer), String> {
    let (resolve, service) = (args[1..].iter().any(|a| a == "resolve"), args[1..].iter().find_map(|a| a.strip_prefix("service=")));
    let rest = || args[1..].iter().filter(|a| *a != "resolve" && !a.starts_with("service="));
    let host = &args[0];
    if let Some(service) = service {
        if service.is_empty() { return Err("service is empty".into()) }
        if !resolve { return Err(format!("service upstream \"{host}\" requires \"resolve\" parameter")) }
        if host.parse::<SocketAddr>().is_ok() || !host.starts_with('[') && host.matches(':').count() == 1 { return Err(format!("service upstream \"{host}\" may not have port")) }
        if host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok() { return Err(format!("service upstream \"{host}\" requires domain name")) }
        let name = if service.starts_with('_') { format!("{service}.{host}") } else { format!("_{service}._tcp.{host}") };
        let p = peer(resolver, &std::iter::once("0.0.0.0:1".to_string()).chain(rest().cloned()).collect::<Vec<_>>(), analysis)?;
        return Ok((Some((host.clone(), 0, Some(name))), Peer { name: host.as_str().into(), ..p }))
    }
    if resolve && host.parse::<SocketAddr>().is_err() && !host.starts_with("unix:") {
        let (name, port) = host.rsplit_once(':').filter(|(h, _)| !h.is_empty()).ok_or_else(|| format!("no port in upstream \"{host}\""))?;
        let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in upstream \"{host}\""))?;
        let p = peer(resolver, &std::iter::once(format!("0.0.0.0:{port}")).chain(rest().cloned()).collect::<Vec<_>>(), analysis)?;
        return Ok((Some((name.to_string(), port, None)), Peer { name: host.as_str().into(), ..p }))
    }
    Ok((None, peer(resolver, &std::iter::once(host.clone()).chain(rest().cloned()).collect::<Vec<_>>(), analysis)?))
}

pub(super) fn upstream_keepalive(block: &[Directive]) -> Result<Option<Keepalive>, String> {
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

#[derive(Debug, Clone, Default)]
pub(super) struct HttpUpstream {
    pub name: String,
    pub peers: Vec<Peer>,
    pub resolving: Vec<(crate::upstream::Resolving, String)>,
    pub keepalive: Option<Keepalive>,
    pub balance: Balance,
    pub zones: Vec<(String, u64, String)>,
    pub sticky: Vec<(Vec<String>, String)>,
    pub hash: Vec<(Vec<String>, String, bool)>,
    pub resolver: Option<(usize, Duration)>,
    pub sticky_route: Vec<Template>,
    pub sticky_cookie: Option<crate::upstream::StickyCookie>,
    pub sticky_learn: Option<crate::upstream::LearnPlain>,
}

impl HttpUpstream {
    pub(super) fn build(self, resolvers: &plain::BuiltResolvers) -> Upstream {
        let mut upstream = Upstream::new(self.peers);
        (upstream.name, upstream.keepalive, upstream.balance) = (self.name, self.keepalive, self.balance);
        upstream.resolving = self.resolving.into_iter().map(|(r, _)| r).collect();
        upstream.resolver = self.resolver.and_then(|(id, timeout)| resolvers.get(&id).map(|r| (Arc::clone(r), timeout)));
        (upstream.sticky_route, upstream.sticky_cookie, upstream.sticky_learn) = (self.sticky_route, self.sticky_cookie, self.sticky_learn.map(|l| Arc::new(crate::upstream::Learn::new(l))));
        upstream
    }
}

pub(super) type BuiltUpstreams = HashMap<String, Arc<Upstream>>;

pub(super) fn build_upstreams(upstreams: HashMap<String, HttpUpstream>, resolvers: &plain::BuiltResolvers) -> BuiltUpstreams {
    upstreams.into_iter().map(|(name, plain)| (name, Arc::new(plain.build(resolvers)))).collect()
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Load {
    Zone { group: String, at: String },
    Resolve { group: String, zone: String, size: u64 },
    Learn { group: String, at: String },
}

impl Load {
    pub(super) fn run(self, groups: &BuiltUpstreams) -> Result<(), String> {
        match self {
            Load::Zone { group, at } => groups.get(&group).map_or(Ok(()), |up| up.share().map_err(|m| format!("{m} in {at}"))),
            Load::Resolve { group, zone, size } => {
                let Some(up) = groups.get(&group) else { return Ok(()) };
                let _ = up.memory.set(crate::shm::zone(&format!("http upstream {zone}"), size).map_err(|m| format!("{m} for zone \"{zone}\""))?);
                Ok(())
            }
            Load::Learn { group, at } => {
                let Some(learn) = groups.get(&group).and_then(|up| up.sticky_learn.as_ref()) else { return Ok(()) };
                let _ = learn.memory.set(crate::shm::zone(&format!("http sticky {}", learn.plain.zone.0), learn.plain.zone.1).map_err(|m| format!("{m} in {at}"))?);
                Ok(())
            }
        }
    }
}

impl Builder<'_> {
    pub(super) fn record_upstream(&mut self, load: Load) {
        if self.analysis { return }
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Upstream(load)));
    }
}

pub(super) fn apply_sticky(host: &dyn Host, up: &mut HttpUpstream, names: &crate::vars::Names, args: &[String], at: &str) -> Result<(), String> {
    match args[0].as_str() {
        "learn" => up.sticky_learn = Some(crate::upstream::LearnPlain::parse(host, names, &args[1..]).map_err(|e| format!("{e} in {at}"))?),
        "cookie" => up.sticky_cookie = Some(crate::upstream::StickyCookie::parse(names, &args[1..]).map_err(|e| format!("{e} in {at}"))?),
        _ => up.sticky_route = args[1..].iter().map(|a| Template::parse_in(names, a).map_err(|e| format!("{e} in {at}"))).collect::<Result<_, _>>()?,
    }
    Ok(())
}

pub(super) fn apply_hash(up: &mut HttpUpstream, names: &crate::vars::Names, args: &[String], at: &str, used: bool) -> Result<(), String> {
    let key = Template::parse_in(names, &args[0]).map_err(|e| format!("{e} in {at}"))?;
    if !used { return Ok(()) }
    up.balance = match args.get(1) {
        Some(_) => Balance::Consistent(key, crate::stream_proxy::chash_points(up.peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, &*p.name, p.weight as u64)))),
        None => Balance::Hash(key),
    };
    Ok(())
}

pub(super) fn http_upstream(host: &dyn Host, d: &Directive, notes: &mut crate::config::Notes) -> Result<HttpUpstream, String> {
    let block = d.block.as_deref().unwrap_or_default();
    let mut upstream = HttpUpstream { name: d.args[0].clone(), ..HttpUpstream::default() };
    for (i, s) in block.iter().enumerate().filter(|(_, s)| s.name == "server") {
        let (found, p) = http_peer(host, &s.args, notes.analyzing()).map_err(|e| format!("{e} in {}", s.at))?;
        if p.backup && block[..i].iter().any(|b| b.name == "hash" || b.name == "random") { return Err(format!("balancing method does not support parameter \"backup\" in {}", s.at)) }
        match found {
            Some((host, port, service)) => upstream.resolving.push((crate::upstream::Resolving { peer: p, host, port, service }, s.at.clone())),
            None => {
                if let Addr::Name(name, _) = &p.addr { notes.note(&s.at, format!("host \"{name}\" not resolved")) }
                upstream.peers.push(p)
            }
        }
    }
    if upstream.peers.is_empty() && upstream.resolving.is_empty() { return Err(format!("no servers are inside upstream in {}", d.end)); }
    if upstream.resolving.is_empty() && upstream.peers.iter().all(|p| p.backup) { return Err(format!("no servers in upstream \"{}\" in {}", d.args[0], d.at)); }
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
                if n < 8 * host.page_size() { return Err(format!("zone \"{}\" is too small in {}", z.args[0], z.at)) }
                n
            }
        };
        upstream.zones.push((z.args[0].clone(), size, z.at.clone()));
    }
    upstream.sticky = block.iter().filter(|st| st.name == "sticky").map(|st| (st.args.clone(), st.at.clone())).collect();
    upstream.hash = block.iter().filter(|h| h.name == "hash").map(|h| (h.args.clone(), h.at.clone(), balancing.is_some_and(|b| std::ptr::eq(b, h)))).collect();
    Ok(upstream)
}
