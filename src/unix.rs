use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::os::fd::{FromRawFd, IntoRawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const PREFIX: [u16; 4] = [0xff00, 0, 0, 0];

static PATHS: Mutex<Paths> = Mutex::new(Paths(Vec::new()));

#[derive(Clone, Debug, PartialEq)]
enum Use {
    Configured,
    Sessions(usize),
}

#[derive(Clone, Debug, PartialEq)]
struct Paths(Vec<Option<(PathBuf, Use)>>);

impl Paths {
    fn place(&mut self, path: &Path) -> usize {
        if let Some(i) = self.0.iter().position(|p| p.as_ref().is_some_and(|p| p.0 == path)) { return i }
        let i = self.0.iter().position(Option::is_none).unwrap_or(self.0.len());
        if i == self.0.len() { self.0.push(None) }
        self.0[i] = Some((path.into(), Use::Sessions(0)));
        i
    }

    fn configure(&mut self, path: &Path) -> usize {
        let i = self.place(path);
        if let Some((_, by)) = &mut self.0[i] { *by = Use::Configured }
        i
    }

    fn hold(&mut self, path: &Path) -> usize {
        let i = self.place(path);
        if let Some((_, Use::Sessions(n))) = &mut self.0[i] { *n += 1 }
        i
    }

    fn release(&mut self, i: usize) {
        let Some(Some((_, Use::Sessions(n)))) = self.0.get_mut(i) else { return };
        *n -= 1;
        if *n > 0 { return }
        self.0[i] = None;
        while self.0.last().is_some_and(Option::is_none) { self.0.pop(); }
    }
}

fn paths() -> std::sync::MutexGuard<'static, Paths> {
    PATHS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug)]
pub struct Held(usize);

impl Held {
    pub fn new(path: &Path) -> Held {
        Held(paths().hold(path))
    }

    pub fn read(value: &str) -> Option<Result<Held, &'static str>> {
        if let Some(e) = twinx_engine::addr::unix_error(value, false) { return Some(Err(e)) }
        value.strip_prefix("unix:").map(|path| Ok(Held::new(Path::new(path))))
    }

    pub fn addr(&self) -> SocketAddr {
        at(self.0)
    }
}

impl Drop for Held {
    fn drop(&mut self) { paths().release(self.0) }
}

pub const PEER: SocketAddr = SocketAddr::V6(SocketAddrV6::new(crate::geo::UNIX, 0, 0, 0));

pub fn addr(path: &Path) -> SocketAddr {
    let i = paths().configure(path);
    at(i)
}

fn at(i: usize) -> SocketAddr {
    let [a, b, c, d] = PREFIX;
    let i = u32::try_from(i + 1).unwrap_or(u32::MAX);
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(a, b, c, d, 0, 0, (i >> 16) as u16, i as u16), 0, 0, 0))
}

pub fn of(socket: &twinx_engine::addr::Socket) -> SocketAddr {
    match socket {
        twinx_engine::addr::Socket::Inet(a) => *a,
        twinx_engine::addr::Socket::Unix(path) => addr(path),
    }
}

pub fn is(addr: &SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(a) if a.ip().segments()[..4] == PREFIX)
}

pub fn path(addr: &SocketAddr) -> Option<PathBuf> {
    let SocketAddr::V6(a) = addr else { return None };
    if !is(addr) { return None }
    let s = a.ip().segments();
    let i = (usize::from(s[6]) << 16 | usize::from(s[7])).checked_sub(1)?;
    paths().0.get(i)?.as_ref().map(|p| p.0.clone())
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

pub fn bind(path: &Path, backlog: i32) -> std::io::Result<TcpListener> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.bind(&socket2::SockAddr::unix(path)?)?;
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o666))?;
    socket.listen(backlog)?;
    Ok(unsafe { TcpListener::from_raw_fd(socket.into_raw_fd()) })
}

pub fn accept(listener: &impl std::os::fd::AsFd) -> std::io::Result<(TcpStream, SocketAddr)> {
    let socket = socket2::SockRef::from(listener).accept()?.0;
    Ok((unsafe { TcpStream::from_raw_fd(socket.into_raw_fd()) }, PEER))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_hundred_paths_of_sessions_leave_the_table_as_it_was() {
        let mut table = Paths(Vec::new());
        let configured = table.configure(Path::new("/configured"));
        let before = table.clone();
        for n in 0..100 {
            let path = PathBuf::from(format!("/session/{n}"));
            let i = table.hold(&path);
            assert_eq!(table.hold(&path), i);
            table.release(i);
            assert_eq!(table.0[i], Some((path, Use::Sessions(1))));
            table.release(i);
            assert_eq!(table, before);
        }
        assert_eq!(table.hold(Path::new("/configured")), configured);
        table.release(configured);
        assert_eq!(table, before);
        let i = table.hold(Path::new("/both"));
        assert_eq!(table.configure(Path::new("/both")), i);
        table.release(i);
        assert_eq!(table.0[i], Some(("/both".into(), Use::Configured)));
    }

    #[test]
    fn a_path_of_a_session_is_gone_with_it_and_a_long_one_is_refused() {
        let known = |path: &str| paths().0.iter().flatten().any(|p| p.0 == Path::new(path));
        for n in 0..100 {
            let name = format!("/tmp/twinx-held-{n}.sock");
            let held = Held::read(&format!("unix:{name}")).unwrap().unwrap();
            assert_eq!((path(&held.addr()), show(&held.addr())), (Some(name.clone().into()), format!("unix:{name}")));
            drop(held);
            assert!(!known(&name));
        }
        let long = format!("/{}", "a".repeat(107));
        assert_eq!(Held::read(&format!("unix:{long}")).unwrap().unwrap_err(), "too long path in the unix domain socket");
        assert!(!known(&long));
        assert!(Held::read(&format!("unix:{}", &long[..107])).unwrap().is_ok());
        assert_eq!(Held::read("unix:").unwrap().unwrap_err(), "no path in the unix domain socket");
        assert!(Held::read("127.0.0.1:80").is_none());
    }

    #[test]
    fn a_path_has_one_address_and_is_served_as_a_socket() {
        let dir = std::env::temp_dir().join(format!("twinx-unix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("a.sock");
        let a = addr(&sock);
        let plain = twinx_engine::addr::Socket::Unix(sock.as_path().into());
        assert_eq!((of(&plain), plain.to_string()), (a, show(&a)));
        assert_eq!(of(&PEER.into()), PEER);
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
