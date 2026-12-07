//! The listen module: the free functions that read the listen directive and its parameters.

use super::*;

/// Whether nginx takes the value of `listen ... so_keepalive=`: "on", "off", or
/// "idle:intvl:cnt", each part optional but not all of them empty or 0. It gives SO_KEEPALIVE
/// on or off, and the idle and interval seconds and the count, 0 for a part not given.
pub(super) fn so_keepalive(value: &str) -> Option<(bool, [u32; 3])> {
    if value == "on" || value == "off" { return Some((value == "on", [0; 3])) }
    let mut parts = value.splitn(3, ':');
    let (idle, intvl, cnt) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // nginx keeps each in an int, as these casts do.
    let time = |s: &str| if s.is_empty() { Some(0) } else { seconds(s).ok().map(|t| t.as_secs() as u32) };
    let cnt = if cnt.is_empty() { Some(0) } else if atoi(cnt) { cnt.parse::<u64>().ok().map(|c| c as u32) } else { None };
    match (time(idle), time(intvl), cnt) {
        (Some(i), Some(v), Some(c)) if i > 0 || v > 0 || c > 0 => Some((true, [i, v, c])),
        _ => None,
    }
}

pub(super) fn listen_ports(arg: &str) -> Result<Vec<SocketAddr>, String> {
    if let Some(path) = arg.strip_prefix("unix:") { return Ok(vec![crate::unix::addr(Path::new(path))]) }
    let at = arg.rfind([':', ']']).map_or(0, |i| i + 1);
    let Some((from, to)) = arg[at..].split_once('-').filter(|_| arg[at..].bytes().all(|b| b.is_ascii_digit() || b == b'-')) else {
        let addr = listen_addr(arg)?;
        return if addr.port() == 0 { Err(format!("invalid port in \"{arg}\" of the \"listen\" directive")) } else { Ok(vec![addr]) };
    };
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    let (from, to) = port(from).zip(port(to)).ok_or_else(|| format!("invalid port in \"{arg}\" of the \"listen\" directive"))?;
    let host = arg[..at].strip_suffix(':').unwrap_or(&arg[..at]);
    (from <= to).then_some(()).ok_or_else(|| format!("invalid port range in \"{arg}\" of the \"listen\" directive"))?;
    (from..=to).map(|p| listen_addr(&if host.is_empty() { p.to_string() } else { format!("{host}:{p}") })).collect()
}

/// The address of a listen directive. "*" is any address, as in nginx. Read for checking and
/// explaining, a host name is not resolved: it is taken as any address on its port.
pub(super) fn listen_addr(arg: &str) -> Result<SocketAddr, String> {
    let any = arg.strip_prefix('*').filter(|rest| rest.is_empty() || rest.starts_with(':'));
    let addr = any.map_or_else(|| arg.to_string(), |rest| format!("0.0.0.0{rest}"));
    if let Some((_, port)) = host_port(&addr, 80).filter(|_| crate::config::analyzing() && listen_name(&addr).is_some()) {
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    listen(&addr).map_err(|_| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}

/// The host name in the address of a listen directive, when it is neither an address, nor "*", nor only a port.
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

pub(super) fn listen(arg: &str) -> Result<SocketAddr, String> {
    let with_port = if arg.contains(':') { arg.to_string() } else if arg.parse::<u16>().is_ok() { format!("0.0.0.0:{arg}") } else { format!("{arg}:80") };
    let addr = with_port.to_socket_addrs().ok().and_then(|mut a| a.next());
    addr.ok_or_else(|| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}
