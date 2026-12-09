use super::*;

pub(super) fn so_keepalive(value: &str, earlier: Option<(bool, [u32; 3])>) -> Option<(bool, [u32; 3])> {
    let [old_idle, old_intvl, old_cnt] = earlier.map_or([0; 3], |(_, p)| p);
    if value == "on" || value == "off" { return Some((value == "on", [old_idle, old_intvl, old_cnt])) }
    let mut parts = value.splitn(3, ':');
    let (idle, intvl, cnt) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let time = |s: &str, old: u32| if s.is_empty() { Some(old) } else { seconds(s).ok().map(|t| t.as_secs() as u32) };
    let cnt = if cnt.is_empty() { Some(old_cnt) } else if atoi(cnt) { cnt.parse::<u64>().ok().map(|c| c as u32) } else { None };
    match (time(idle, old_idle), time(intvl, old_intvl), cnt) {
        (Some(i), Some(v), Some(c)) if i > 0 || v > 0 || c > 0 => Some((true, [i, v, c])),
        _ => None,
    }
}

pub(super) fn listening(args: &[String], at: &str, allowed: &[&str]) -> Result<Listening, String> {
    let mut l = Listening::default();
    for a in args {
        let (name, value) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        let key = if value.is_some() { format!("{name}=") } else { name.to_string() };
        if !allowed.contains(&key.as_str()) { return Err(format!("invalid parameter \"{a}\" in {at}")) }
        let invalid = || format!("invalid {name} \"{a}\" in {at}");
        match (name, value) {
            ("backlog", Some(v)) => l.backlog = Some(v.parse::<i32>().ok().filter(|n| *n != 0 && atoi(v)).ok_or_else(invalid)?),
            ("rcvbuf", Some(v)) => l.buffers[0] = Some(size(v).map_err(|_| invalid())? as usize),
            ("sndbuf", Some(v)) => l.buffers[1] = Some(size(v).map_err(|_| invalid())? as usize),
            ("fastopen", Some(v)) => l.opts.fastopen = Some(v.parse::<i64>().ok().filter(|_| atoi(v)).ok_or_else(invalid)? as i32),
            ("so_keepalive", Some(v)) => l.opts.keepalive = Some(so_keepalive(v, l.opts.keepalive).ok_or_else(|| format!("invalid so_keepalive value: \"{v}\" in {at}"))?),
            ("ipv6only", Some("on")) => l.ipv6only_off = false,
            ("ipv6only", Some("off")) => l.ipv6only_off = true,
            ("ipv6only", Some(v)) if v.starts_with('o') => return Err(format!("invalid ipv6only flags \"{v}\" in {at}")),
            ("ipv6only", Some(_)) => return Err(format!("invalid parameter \"{a}\" in {at}")),
            ("deferred", None) => l.opts.deferred = true,
            ("multipath", None) => l.opts.multipath = true,
            ("reuseport", None) => l.reuseport = true,
            _ => {}
        }
    }
    Ok(l)
}

pub(super) fn listen_ports(host: &dyn Host, arg: &str, analysis: bool) -> Result<Vec<SocketAddr>, String> {
    if let Some(path) = arg.strip_prefix("unix:") { return Ok(vec![crate::unix::addr(Path::new(path))]) }
    let at = arg.rfind([':', ']']).map_or(0, |i| i + 1);
    let Some((from, to)) = arg[at..].split_once('-').filter(|_| arg[at..].bytes().all(|b| b.is_ascii_digit() || b == b'-')) else {
        let addr = listen_addr(host, arg, analysis)?;
        return if addr.port() == 0 { Err(format!("invalid port in \"{arg}\" of the \"listen\" directive")) } else { Ok(vec![addr]) };
    };
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    let (from, to) = port(from).zip(port(to)).ok_or_else(|| format!("invalid port in \"{arg}\" of the \"listen\" directive"))?;
    let name = arg[..at].strip_suffix(':').unwrap_or(&arg[..at]);
    (from <= to).then_some(()).ok_or_else(|| format!("invalid port range in \"{arg}\" of the \"listen\" directive"))?;
    (from..=to).map(|p| listen_addr(host, &if name.is_empty() { p.to_string() } else { format!("{name}:{p}") }, analysis)).collect()
}

pub(super) fn listen_addr(host: &dyn Host, arg: &str, analysis: bool) -> Result<SocketAddr, String> {
    let any = arg.strip_prefix('*').filter(|rest| rest.is_empty() || rest.starts_with(':'));
    let addr = any.map_or_else(|| arg.to_string(), |rest| format!("0.0.0.0{rest}"));
    if let Some((_, port)) = host_port(&addr, 80).filter(|_| analysis && listen_name(&addr).is_some()) {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    listen(host, &addr).map_err(|_| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}

pub(super) fn listen_name(arg: &str) -> Option<&str> {
    if arg.starts_with("unix:") { return None }
    let host = match arg.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => host,
        _ if arg.bytes().all(|b| b.is_ascii_digit() || b == b'-') => return None,
        _ => arg,
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    (!host.is_empty() && host != "*" && host.parse::<IpAddr>().is_err()).then_some(host)
}

pub(super) fn listen(host: &dyn Host, arg: &str) -> Result<SocketAddr, String> {
    let with_port = if arg.contains(':') { arg.to_string() } else if arg.parse::<u16>().is_ok() { format!("0.0.0.0:{arg}") } else { format!("{arg}:80") };
    let addr = socket_addrs(host, &with_port).ok().and_then(|a| a.into_iter().next());
    addr.ok_or_else(|| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}
