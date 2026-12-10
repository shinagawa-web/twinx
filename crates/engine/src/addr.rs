use core::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_carries_its_path() {
        let (a, b) = (Socket::unix("unix:/tmp/a.sock").unwrap(), Socket::unix("unix:/tmp/b.sock").unwrap());
        assert_eq!((a.to_string(), a == b, Socket::unix("127.0.0.1:80")), ("unix:/tmp/a.sock".into(), false, None));
        assert_eq!(Socket::from(SocketAddr::from(([127, 0, 0, 1], 80))).to_string(), "127.0.0.1:80");
    }
}
