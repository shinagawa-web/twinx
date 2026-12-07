//! The upstream module: the free functions that read the servers and keepalive of an upstream block.

use super::*;

pub(super) fn peer(args: &[String]) -> Result<Peer, String> {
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

pub(super) fn http_peer(args: &[String]) -> Result<(Resolving, Peer), String> {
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
