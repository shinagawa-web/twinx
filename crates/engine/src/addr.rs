use core::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use crate::host::Host;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Socket {
    Inet(SocketAddr),
    Unix(Arc<Path>),
}

impl Socket {
    pub fn unix(arg: &str) -> Option<Socket> {
        unix_path(arg).map(|path| Socket::Unix(crate::try_files::os_path(path).into()))
    }
}

pub fn unix_path(arg: &str) -> Option<&str> {
    arg.get(..5).filter(|p| p.eq_ignore_ascii_case("unix:")).map(|_| &arg[5..])
}

impl Socket {
    pub fn is_stand_in(&self) -> bool {
        matches!(self, Socket::Inet(SocketAddr::V4(a)) if a.ip().octets()[0] == 0 && !a.ip().is_unspecified())
    }
}

impl From<SocketAddr> for Socket {
    fn from(a: SocketAddr) -> Socket {
        Socket::Inet(a)
    }
}

impl std::fmt::Display for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Socket::Inet(a) => a.fmt(f),
            Socket::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

pub fn host_port(host: &str, default: u16) -> Option<(&str, u16)> {
    let (name, port) = match host.rsplit_once(':') { Some((n, p)) if !p.contains(']') => (n, p.parse().ok()?), _ => (host, default) };
    Some((name.strip_prefix('[').and_then(|n| n.strip_suffix(']')).unwrap_or(name), port))
}

pub fn has_port(host: &str) -> bool {
    host.rsplit_once(':').is_some_and(|(_, port)| !port.contains(']'))
}

fn number(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return None }
    s.parse().ok()
}

fn port_error(port: &str, listen: bool) -> Option<&'static str> {
    let valid = |s: &str| number(s).filter(|n| (1..=65535).contains(n));
    let (from, to) = match port.split_once('-').filter(|_| listen) { Some((from, to)) => (from, to), None => (port, port) };
    match (valid(from), valid(to)) {
        (Some(from), Some(to)) => (from > to).then_some("invalid port range"),
        _ => Some("invalid port"),
    }
}

pub fn url_error(url: &str, uri_part: bool, listen: bool) -> Option<&'static str> {
    if unix_path(url).is_some() { return None }
    if let Some(rest) = url.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else { return Some("invalid host") };
        let (port, uri) = after.split_once('/').map_or((after, false), |(port, _)| (port, true));
        if uri && (listen || !uri_part) { return Some("invalid host") }
        if !port.is_empty() {
            let Some(port) = port.strip_prefix(':') else { return Some("invalid host") };
            if let Some(e) = port_error(port, listen) { return Some(e) }
        }
        if host.is_empty() { return Some("no host") }
        return host.parse::<Ipv6Addr>().is_err().then_some("invalid IPv6 address");
    }
    let end = url.find(['/', '?']).unwrap_or(url.len());
    if end < url.len() && (listen || !uri_part) { return Some("invalid host") }
    let host = match url[..end].split_once(':') {
        Some((host, port)) => {
            if let Some(e) = port_error(port, listen) { return Some(e) }
            host
        }
        None => {
            let (from, to) = url.split_once('-').unwrap_or((url, url));
            if listen && number(from).is_some() && number(to).is_some() { return port_error(url, true) }
            &url[..end]
        }
    };
    host.is_empty().then_some("no host")
}

pub fn unix_error(url: &str, uri_part: bool) -> Option<&'static str> {
    let path = unix_path(url)?;
    let path = if uri_part { path.split_once(':').map_or(path, |(p, _)| p) } else { path };
    if path.is_empty() { Some("no path in the unix domain socket") } else if path.len() >= 108 { Some("too long path in the unix domain socket") } else { None }
}

pub fn unix_url(rest: &str) -> Option<(&str, Option<String>)> {
    let path = unix_path(rest)?;
    Some(path.split_once(':').map_or((path, None), |(p, uri)| (p, Some(uri.to_string()))))
}

pub fn stand_in(host: &dyn Host, name: &str) -> Option<IpAddr> {
    if host.asks_system() || not_found(host, name) { return None }
    name_stand_in(name)
}

pub fn not_found(host: &dyn Host, name: &str) -> bool {
    host.unresolved().iter().any(|n| n.eq_ignore_ascii_case(name))
}

pub fn ip_literal(name: &str) -> Option<IpAddr> {
    crate::geo::inet_addr(name).map(|a| IpAddr::V4(a.into())).or_else(|| name.parse().ok())
}

pub fn name_stand_in(name: &str) -> Option<IpAddr> {
    if name.is_empty() || name.contains([':', '/', ' ']) || ip_literal(name).is_some() { return None }
    let hash = name.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0193));
    let [_, a, b, c] = hash.to_be_bytes();
    Some(IpAddr::from([0, a, b, c.max(1)]))
}

pub fn addresses(host: &dyn Host, name: &str, port: u16) -> Vec<SocketAddr> {
    if let Some(ip) = ip_literal(name) { return vec![SocketAddr::new(ip, port)]; }
    let mut ips = host.addrinfo(name);
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

pub fn socket_addrs(host: &dyn Host, s: &str) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = s.parse::<SocketAddr>() { return Ok(vec![addr]) }
    let invalid = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.to_string());
    let (name, port) = s.rsplit_once(':').ok_or_else(|| invalid("invalid socket address"))?;
    let port = port.parse().map_err(|_| invalid("invalid port value"))?;
    if let Some(ip) = ip_literal(name) { return Ok(vec![SocketAddr::new(ip, port)]) }
    if let Some(ip) = stand_in(host, name) { return Ok(vec![SocketAddr::new(ip, port)]) }
    host.resolve(name, port)
}

pub fn local_addr(s: &str) -> Option<SocketAddr> {
    crate::geo::parse_addr_port(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_carries_its_path() {
        let (a, b) = (Socket::unix("unix:/tmp/a.sock").unwrap(), Socket::unix("unix:/tmp/b.sock").unwrap());
        assert_eq!((a.to_string(), a == b, Socket::unix("127.0.0.1:80")), ("unix:/tmp/a.sock".into(), false, None));
        assert_eq!(Socket::from(SocketAddr::from(([127, 0, 0, 1], 80))).to_string(), "127.0.0.1:80");
    }

    #[test]
    fn the_unix_prefix_is_matched_in_any_case() {
        assert_eq!(Socket::unix("UNIX:/tmp/a.sock"), Socket::unix("unix:/tmp/a.sock"));
        assert_eq!((Socket::unix("Unix:/a").map(|s| s.to_string()), Socket::unix("unix/a")), (Some("unix:/a".into()), None));
    }

    #[test]
    fn addresses_are_refused_as_nginx_refuses_them() {
        for (url, want) in [
            ("127.0.0.1:x", Some("invalid port")), ("127.0.0.1:", Some("invalid port")), ("127.0.0.1:0", Some("invalid port")), ("127.0.0.1:70000", Some("invalid port")), ("127.0.0.1:+80", Some("invalid port")),
            ("a:80-81", Some("invalid port")), ("a:b:80", Some("invalid port")), ("::1", Some("invalid port")), ("[::1]:x", Some("invalid port")), ("[::1]x", Some("invalid host")), ("[::1", Some("invalid host")),
            ("[]:80", Some("no host")), ("[x]:80", Some("invalid IPv6 address")), ("", Some("no host")), (":80", Some("no host")), ("a/b", Some("invalid host")), ("a?b", Some("invalid host")),
            ("a:65535", None), ("[::1]:80", None), ("[::1]", None), ("a", None), ("70000", None), ("unix:/a:x", None), ("UNIX:/a", None),
        ] {
            assert_eq!(url_error(url, false, false), want, "{url}");
        }
        for (url, want) in [("a:x/b", Some("invalid port")), ("[::1]:x/b", Some("invalid port")), ("a:80/b:x", None), ("a/b:x", None), ("a?b:x", None), ("[::1]/b", None), ("/b", Some("no host"))] {
            assert_eq!(url_error(url, true, false), want, "{url}");
        }
        for (url, want) in [
            ("*:x", Some("invalid port")), ("70000", Some("invalid port")), ("0", Some("invalid port")), ("80-70000", Some("invalid port")), ("82-81", Some("invalid port range")), ("a:82-81", Some("invalid port range")),
            ("a:80-x", Some("invalid port")), ("[::]:81-x", Some("invalid port")), ("a/b", Some("invalid host")), ("80", None), ("80-81", None), ("80-x", None), ("x-80", None), ("a:80-81", None), ("*", None),
        ] {
            assert_eq!(url_error(url, false, true), want, "{url}");
        }
    }

    #[test]
    fn unix_paths_are_refused_as_nginx_refuses_them() {
        let long = format!("unix:/{}", "a".repeat(107));
        for (url, uri_part, want) in [
            ("unix:", false, Some("no path in the unix domain socket")), ("UNIX:", false, Some("no path in the unix domain socket")), ("unix::/a", true, Some("no path in the unix domain socket")),
            (&long[..long.len() - 1], false, None), (&long, false, Some("too long path in the unix domain socket")), ("unix:/a:/b", true, None), ("unix:/a", false, None), ("a:80", false, None),
        ] {
            assert_eq!(unix_error(url, uri_part), want, "{url}");
        }
    }

    #[test]
    fn hosts_and_ports() {
        assert_eq!(host_port("a:81", 80), Some(("a", 81)));
        assert_eq!(host_port("a", 80), Some(("a", 80)));
        assert_eq!(host_port("[::1]:81", 80), Some(("::1", 81)));
        assert_eq!(host_port("[::1]", 80), Some(("::1", 80)));
        assert_eq!(host_port("a:x", 80), None);
    }

    #[test]
    fn local_addresses() {
        assert_eq!(local_addr("127.0.0.2"), Some("127.0.0.2:0".parse().unwrap()));
        assert_eq!(local_addr("127.0.0.2:8000"), Some("127.0.0.2:8000".parse().unwrap()));
        assert_eq!(local_addr("::1"), Some("[::1]:0".parse().unwrap()));
        assert_eq!(local_addr("[::1]"), Some("[::1]:0".parse().unwrap()));
        assert_eq!(local_addr("[::1]:81"), Some("[::1]:81".parse().unwrap()));
        assert_eq!(local_addr("127.0.0.1:x"), None);
        assert_eq!(local_addr("010.0.0.1"), Some("10.0.0.1:0".parse().unwrap()));
        assert_eq!((local_addr("127.0.0.1:0"), local_addr("127.0.0.1:+80")), (None, None));
    }
}
