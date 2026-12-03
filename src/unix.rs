use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::os::fd::{FromRawFd, IntoRawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// A unix socket takes its place among the listening addresses as an address of the discard
// prefix 100::/64 (RFC 6666), which no host holds; the client of one is that prefix's first address.
const PREFIX: [u16; 4] = [0x100, 0, 0, 0];

static PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub const PEER: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 0, 0, 0));

pub fn addr(path: &Path) -> SocketAddr {
    let mut paths = PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let i = paths.iter().position(|p| p == path).unwrap_or_else(|| { paths.push(path.into()); paths.len() - 1 });
    let [a, b, c, d] = PREFIX;
    let i = u32::try_from(i + 1).unwrap_or(u32::MAX);
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(a, b, c, d, 0, 0, (i >> 16) as u16, i as u16), 0, 0, 0))
}

pub fn is(addr: &SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(a) if a.ip().segments()[..4] == PREFIX)
}

pub fn path(addr: &SocketAddr) -> Option<PathBuf> {
    let SocketAddr::V6(a) = addr else { return None };
    if !is(addr) { return None }
    let s = a.ip().segments();
    let i = (usize::from(s[6]) << 16 | usize::from(s[7])).checked_sub(1)?;
    PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(i).cloned()
}

pub fn show(addr: &SocketAddr) -> String {
    match path(addr) {
        Some(p) => format!("unix:{}", p.display()),
        None if is(addr) => "unix:".into(),
        None => addr.to_string(),
    }
}

pub fn ip(addr: &SocketAddr) -> String {
    if is(addr) { show(addr) } else { addr.ip().to_string() }
}

/// A listening unix socket, held as a TcpListener: the worker reads and writes it as it does a TCP socket.
pub fn bind(path: &Path, backlog: i32) -> std::io::Result<TcpListener> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.bind(&socket2::SockAddr::unix(path)?)?;
    socket.listen(backlog)?;
    // SAFETY: the descriptor is a listening socket owned by nothing else.
    Ok(unsafe { TcpListener::from_raw_fd(socket.into_raw_fd()) })
}

pub fn accept(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
    let socket = socket2::SockRef::from(listener).accept()?.0;
    // SAFETY: the descriptor is a connected socket owned by nothing else.
    Ok((unsafe { TcpStream::from_raw_fd(socket.into_raw_fd()) }, PEER))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_path_has_one_address_and_is_served_as_a_socket() {
        let dir = std::env::temp_dir().join(format!("twinx-unix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("a.sock");
        let a = addr(&sock);
        assert!(is(&a) && is(&PEER) && !is(&"127.0.0.1:80".parse().unwrap()));
        assert_eq!((addr(&sock), path(&a), path(&PEER)), (a, Some(sock.clone()), None));
        assert_eq!((show(&a), ip(&PEER), ip(&"10.0.0.1:80".parse().unwrap())), (format!("unix:{}", sock.display()), "unix:".into(), "10.0.0.1".into()));
        let listener = bind(&sock, 16).unwrap();
        let mut client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let (mut conn, peer) = accept(&listener).unwrap();
        assert_eq!(peer, PEER);
        client.write_all(b"x").unwrap();
        let mut got = [0; 1];
        conn.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"x");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
