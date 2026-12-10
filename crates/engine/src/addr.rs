use core::net::{IpAddr, SocketAddr};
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
        arg.strip_prefix("unix:").map(|path| Socket::Unix(Path::new(path).into()))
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

pub fn unix_url(rest: &str) -> Option<(&str, Option<String>)> {
    let path = rest.get(..5).filter(|p| p.eq_ignore_ascii_case("unix:")).map(|_| &rest[5..])?;
    Some(path.split_once(':').map_or((path, None), |(p, uri)| (p, Some(uri.to_string()))))
}

pub fn stand_in(host: &dyn Host, name: &str) -> Option<IpAddr> {
    if host.asks_system() || name.is_empty() || name.contains([':', '/', ' ']) || name.parse::<IpAddr>().is_ok() { return None }
    let hash = name.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0193));
    let [_, a, b, c] = hash.to_be_bytes();
    Some(IpAddr::from([0, a, b, c.max(1)]))
}

pub fn addresses(host: &dyn Host, name: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = name.parse::<IpAddr>() { return vec![SocketAddr::new(ip, port)]; }
    let mut ips = host.addrinfo(name);
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

pub fn socket_addrs(host: &dyn Host, s: &str) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(addr) = s.parse::<SocketAddr>() { return Ok(vec![addr]) }
    let invalid = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, m.to_string());
    let (name, port) = s.rsplit_once(':').ok_or_else(|| invalid("invalid socket address"))?;
    let port = port.parse().map_err(|_| invalid("invalid port value"))?;
    if let Some(ip) = stand_in(host, name) { return Ok(vec![SocketAddr::new(ip, port)]) }
    host.resolve(name, port)
}

pub fn local_addr(s: &str) -> Option<SocketAddr> {
    let ip = |a: &str| a.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0));
    ip(s).or_else(|| s.strip_prefix('[')?.strip_suffix(']').and_then(ip)).or_else(|| s.parse().ok())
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
    }
}
