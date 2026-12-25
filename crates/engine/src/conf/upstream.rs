use super::*;

pub fn peer(host: &dyn Host, args: &[String], analysis: bool) -> Result<Peer, String> {
    peers(host, args, analysis).map(|mut p| p.swap_remove(0))
}

fn peers(host: &dyn Host, args: &[String], analysis: bool) -> Result<Vec<Peer>, String> {
    if let Some(e) = crate::addr::unix_error(&args[0], false) { return Err(format!("{e} in upstream \"{}\"", args[0])) }
    let name = host_port(&args[0], 80).and_then(|(name, port)| Some((unresolved(host, name, analysis)?, port)));
    let addrs: Vec<Addr> = match (unix_path(&args[0]), name) {
        (Some(path), _) => vec![Addr::Unix(crate::try_files::os_path(path).into())],
        (None, Some((name, port))) => vec![Addr::Name(name.into(), port)],
        (None, None) if args[0].rsplit_once(':').is_some_and(|(h, p)| (!h.contains(':') || h.ends_with(']')) && !p.parse::<u16>().is_ok_and(|p| p > 0)) => return Err(format!("invalid port in upstream \"{}\"", args[0])),
        (None, None) => crate::listen::host_addrs(host, &args[0], 80).into_iter().map(Addr::from).collect(),
    };
    if addrs.is_empty() { return Err(format!("host not found in upstream \"{}\"", args[0])) }
    if addrs.iter().any(|a| matches!(a, Addr::Inet(a) if a.port() == 0) || matches!(a, Addr::Name(_, 0))) { return Err(format!("invalid port in upstream \"{}\"", args[0])); }
    let (mut values, mut backup, mut down, mut drain, mut route) = ([("weight", 1u64), ("max_fails", 1), ("fail_timeout", 10), ("max_conns", 0)], false, false, false, None);
    for a in &args[1..] {
        if a == "backup" { backup = true; continue; }
        if let Some(r) = a.strip_prefix("route=").filter(|_| crate::nginx_version::since("1.29")) {
            if r.is_empty() { return Err("route is empty".into()); }
            if r.len() > 32 { return Err("route is longer than 32".into()); }
            route = Some(r.to_string());
            continue;
        }
        if a == "down" || a == "drain" && crate::nginx_version::since("1.29") { (down, drain) = (true, a == "drain"); continue; }
        let invalid = || format!("invalid parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or_else(invalid)?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or_else(invalid)?;
        slot.1 = if name == "fail_timeout" { seconds(value).ok().map(|t| t.as_secs()) } else { value.parse().ok() }.ok_or_else(invalid)?;
        if name == "weight" && slot.1 == 0 { return Err(invalid()); }
    }
    let [weight, max_fails, fail_timeout, max_conns] = values.map(|v| v.1);
    let name: Arc<str> = args[0].as_str().into();
    Ok(addrs.into_iter().map(|addr| Peer { addr, name: name.clone(), route: route.clone(), weight: weight as i64, max_fails, fail_timeout, backup, down, drain, max_conns }).collect())
}

pub fn http_peer(resolver: &dyn Host, args: &[String], analysis: bool) -> Result<(Resolving, Vec<Peer>), String> {
    if crate::nginx_version::before("1.27") {
        if let Some(e) = url_error(&args[0], false, false) { return Err(format!("{e} in upstream \"{}\"", args[0])) }
        return Ok((None, peers(resolver, args, analysis)?))
    }
    let (resolve, service) = (args[1..].iter().any(|a| a == "resolve"), args[1..].iter().find_map(|a| a.strip_prefix("service=")));
    let rest = || args[1..].iter().filter(|a| *a != "resolve" && !a.starts_with("service="));
    let host = &args[0];
    if let Some(service) = service {
        if service.is_empty() { return Err("service is empty".into()) }
        if !resolve { return Err(format!("service upstream \"{host}\" requires \"resolve\" parameter")) }
    }
    if let Some(e) = url_error(host, false, false) { return Err(format!("{e} in upstream \"{host}\"")) }
    if let Some(service) = service {
        if host.parse::<SocketAddr>().is_ok() || !host.starts_with('[') && host.matches(':').count() == 1 { return Err(format!("service upstream \"{host}\" may not have port")) }
        if host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok() { return Err(format!("service upstream \"{host}\" requires domain name")) }
        let name = if service.starts_with('_') { format!("{service}.{host}") } else { format!("_{service}._tcp.{host}") };
        let p = peer(resolver, &std::iter::once("0.0.0.0:1".to_string()).chain(rest().cloned()).collect::<Vec<_>>(), analysis)?;
        return Ok((Some((host.clone(), 0, Some(name))), vec![Peer { name: host.as_str().into(), ..p }]))
    }
    if resolve && host.parse::<SocketAddr>().is_err() && unix_path(host).is_none() {
        let (name, port) = if host.contains(':') { host.rsplit_once(':').filter(|(h, _)| !h.is_empty()).ok_or_else(|| format!("no port in upstream \"{host}\""))? } else { (host.as_str(), "80") };
        let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in upstream \"{host}\""))?;
        let p = peer(resolver, &std::iter::once(format!("0.0.0.0:{port}")).chain(rest().cloned()).collect::<Vec<_>>(), analysis)?;
        return Ok((Some((name.to_string(), port, None)), vec![Peer { name: host.as_str().into(), ..p }]))
    }
    Ok((None, peers(resolver, &std::iter::once(host.clone()).chain(rest().cloned()).collect::<Vec<_>>(), analysis)?))
}

pub fn upstream_keepalive(block: &[Directive]) -> Result<Option<Keepalive>, String> {
    let mut k = Keepalive::default();
    for d in block.iter().filter(|d| d.name.starts_with("keepalive")) {
        let at = |e: String| crate::units::at(d, e);
        let directive = |e: &str| at(format!("\"{}\" directive {e}", d.name));
        let time = || millis(&d.args[0]).map_err(|e| directive(&e));
        match d.name.as_str() {
            "keepalive" => {
                k.max = d.args[0].parse().ok().filter(|&n| n > 0 || crate::nginx_version::since("1.29")).ok_or_else(|| at(format!("invalid value \"{}\" in \"keepalive\" directive", d.args[0])))?;
                if let Some(a) = d.args.get(1).filter(|a| *a != "local") { return Err(at(format!("invalid parameter \"{a}\""))); }
                k.local = d.args.len() > 1;
            }
            "keepalive_requests" => k.requests = crate::units::num(&d.args[0]).map_err(|()| directive("invalid number"))?,
            "keepalive_time" => k.time = time()?,
            _ => k.timeout = time()?,
        }
    }
    Ok((k.max > 0).then_some(k))
}

#[derive(Debug, Clone, Default)]
pub struct HttpUpstream {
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

#[derive(Debug, PartialEq, Eq)]
pub enum Load {
    Zone { group: String, at: String },
    Resolve { group: String, zone: String, size: u64 },
    Learn { group: String, at: String },
}

impl Builder<'_> {
    pub fn record_upstream(&mut self, load: Load) {
        if self.analysis { return }
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Upstream(load)));
    }
}

pub fn apply_sticky(host: &dyn Host, up: &mut HttpUpstream, names: &crate::vars::Names, args: &[String], at: &str) -> Result<(), String> {
    match args[0].as_str() {
        "learn" => up.sticky_learn = Some(crate::upstream::LearnPlain::parse(host, names, &args[1..]).map_err(|e| format!("{e} in {at}"))?),
        "cookie" => up.sticky_cookie = Some(crate::upstream::StickyCookie::parse(names, &args[1..]).map_err(|e| format!("{e} in {at}"))?),
        _ => up.sticky_route = args[1..].iter().map(|a| route_variable(names, a).map_err(|e| format!("{e} in {at}"))).collect::<Result<_, _>>()?,
    }
    Ok(())
}

fn route_variable(names: &crate::vars::Names, arg: &str) -> Result<Template, String> {
    let name = arg.strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{arg}\""))?;
    if !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') { return Err(format!("unknown \"{}\" variable", crate::template::lowered(name))) }
    Template::parse_in(names, arg)
}

fn backup_refused(host: &dyn Host, before: &[Directive], args: &[String]) -> Result<(), String> {
    let method = before.iter().rfind(|b| ["ip_hash", "hash", "least_conn", "least_time", "random"].contains(&b.name.as_str()));
    if !method.is_some_and(|m| ["ip_hash", "hash", "random"].contains(&m.name.as_str())) { return Ok(()) }
    let Some(i) = args.iter().skip(1).position(|a| a == "backup") else { return Ok(()) };
    let stand_in: &[&str] = if crate::nginx_version::since("1.27") { &["a", "resolve"] } else { &["127.0.0.1"] };
    let earlier: Vec<String> = stand_in.iter().map(|a| a.to_string()).chain(args[1..=i].iter().cloned()).collect();
    http_peer(host, &earlier, true)?;
    Err("balancing method does not support parameter \"backup\"".into())
}

pub fn apply_hash(host: &dyn Host, up: &mut HttpUpstream, names: &crate::vars::Names, args: &[String], at: &str, used: bool) -> Result<(), String> {
    let key = Template::parse_in(names, &args[0]).map_err(|e| format!("{e} in {at}"))?;
    if !used { return Ok(()) }
    up.balance = match args.get(1) {
        Some(_) => {
            let peers = || up.peers.iter().enumerate().filter(|(_, p)| !p.backup);
            let points = if host.only_checks() {
                crate::stream_upstream::points_fit(peers().map(|(_, p)| p.weight as u64)).map(|()| Vec::new())
            } else {
                crate::stream_upstream::chash_points(peers().map(|(i, p)| (i, &*p.name, p.weight as u64)))
            };
            Balance::Consistent(key, if up.zones.is_empty() { points? } else { points.unwrap_or_default() })
        }
        None => Balance::Hash(key),
    };
    Ok(())
}

pub fn balancing_redefined(block: &[Directive], stream: bool) -> Vec<String> {
    let methods: &[&str] = if stream { &["hash", "least_conn", "random"] } else { &["ip_hash", "hash", "least_conn", "random", "sticky"] };
    let least_time = crate::nginx_version::since("1.31");
    let mut set = false;
    let mut warnings = Vec::new();
    for d in block.iter().filter(|d| methods.contains(&d.name.as_str()) || least_time && d.name == "least_time") {
        if set && d.name != "sticky" { warnings.push(format!("load balancing method redefined in {}", d.at)) }
        set = true;
    }
    warnings
}

pub fn least_time(block: &[Directive], stream: bool, notes: &mut crate::config::Notes) -> Result<(), String> {
    if !crate::nginx_version::since("1.31") {
        return block.iter().find(|d| d.name == "least_time").map_or(Ok(()), |d| Err(format!("unknown directive \"least_time\" in {}", d.at)))
    }
    let modes: &[&str] = if stream { &["connect", "first_byte", "last_byte"] } else { &["header", "last_byte"] };
    let mut seen = false;
    for d in block.iter().filter(|d| d.name == "least_time") {
        if let Some(a) = d.args.get(1).filter(|a| *a != "inflight") { return Err(format!("invalid parameter \"{a}\" in {}", d.at)) }
        if seen { return Err(format!("\"least_time\" directive is duplicate in {}", d.at)) }
        if let Some(a) = d.args.first().filter(|a| !modes.contains(&a.as_str())) { return Err(format!("invalid value \"{a}\" in {}", d.at)) }
        seen = true;
        notes.note(&d.at, "\"least_time\" is accepted by nginx; twinx's server does not run it".into());
    }
    Ok(())
}

pub fn serverless<'a>(upstream: &HttpUpstream, d: &'a Directive) -> Option<(String, &'a str)> {
    if !upstream.resolving.is_empty() || upstream.peers.iter().any(|p| !p.backup) { return None }
    Some(if upstream.peers.is_empty() { ("no servers are inside upstream".into(), d.end.as_str()) } else { (format!("no servers in upstream \"{}\"", d.args[0]), d.at.as_str()) })
}

pub fn http_upstream(host: &dyn Host, d: &Directive, notes: &mut crate::config::Notes, names_noted: bool) -> Result<HttpUpstream, String> {
    let block = d.block.as_deref().unwrap_or_default();
    let mut upstream = HttpUpstream { name: d.args[0].clone(), ..HttpUpstream::default() };
    least_time(block, false, notes)?;
    for (i, s) in block.iter().enumerate().filter(|(_, s)| s.name == "server") {
        let (found, mut peers) = backup_refused(host, &block[..i], &s.args).and_then(|()| http_peer(host, &s.args, names_noted)).map_err(|e| crate::units::at(s, e))?;
        match found {
            Some((host, port, service)) => upstream.resolving.push((crate::upstream::Resolving { peer: peers.swap_remove(0), host, port, service }, s.at.clone())),
            None => {
                if let Addr::Name(name, _) = &peers[0].addr { notes.note(&s.at, format!("host \"{name}\" not resolved")) }
                upstream.peers.append(&mut peers)
            }
        }
    }
    if let Some((what, at)) = serverless(&upstream, d).filter(|_| !notes.analyzing()) { return Err(format!("{what} in {at}")) }
    upstream.keepalive = upstream_keepalive(block)?;
    let balancing = block.iter().rfind(|d| matches!(d.name.as_str(), "ip_hash" | "hash" | "least_conn" | "random"));
    upstream.balance = match balancing.map(|d| (d.name.as_str(), d)) { Some(("ip_hash", _)) => Balance::IpHash, Some(("least_conn", _)) => Balance::LeastConn, Some(("random", _)) => Balance::Random(block.iter().any(|r| r.name == "random" && !r.args.is_empty())), _ => Balance::RoundRobin };
    for r in block.iter().filter(|r| r.name == "random") {
        if let Some(a) = r.args.first().filter(|a| *a != "two").or_else(|| r.args.get(1).filter(|a| *a != "least_conn")) { return Err(format!("invalid parameter \"{a}\" in {}", r.at)) }
    }
    for z in block.iter().filter(|z| z.name == "zone") {
        if z.args[0].is_empty() { return Err(format!("invalid zone name \"\" in {}", z.at)) }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::tests::{Literals, at_minor};
    use crate::nginx_version::with;

    #[test]
    fn a_unix_server_keeps_its_whole_path() {
        let args = |line: &str| line.split(' ').map(String::from).collect::<Vec<_>>();
        let http = |line: &str| http_peer(&Literals, &args(line), false).map(|(_, p)| (p[0].addr.clone(), p[0].name.to_string()));
        let stream = |line: &str| stream::stream_peer(&Literals, &args(line)).map(|r| r.map(|(p, _)| (p[0].addr.clone(), p[0].name.clone())));
        for (line, path) in [
            ("unix:/run/app:1.sock", "/run/app:1.sock"),
            ("unix:/run/app:/uri", "/run/app:/uri"),
            ("unix:/run/app: weight=2", "/run/app:"),
            ("unix:/run/app.sock", "/run/app.sock"),
        ] {
            let name = line.split(' ').next().unwrap();
            for minor in ["1.26", "1.31"] {
                assert_eq!(with(at_minor(minor), || http(line)), Ok((Addr::Unix(Path::new(path).into()), name.into())), "{line} at {minor}");
                assert_eq!(with(at_minor(minor), || stream(line)), Ok(Ok((Socket::Unix(Path::new(path).into()), name.into()))), "stream {line} at {minor}");
            }
        }
    }
}
