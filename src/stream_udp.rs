use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use crate::conf::Config;
use crate::stream_proxy::Pace;

static SOCKETS: Mutex<Vec<(UdpSocket, SocketAddr)>> = Mutex::new(Vec::new());

pub fn inherit(list: &[(UdpSocket, SocketAddr)]) {
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    sockets.extend(list.iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))));
}

pub fn swap(list: Vec<(UdpSocket, SocketAddr)>) -> Vec<(UdpSocket, SocketAddr)> {
    std::mem::replace(&mut *SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner), list)
}

pub fn copies() -> Vec<(UdpSocket, SocketAddr)> {
    SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))).collect()
}

pub fn addresses() -> Vec<SocketAddr> {
    SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|s| s.1).collect()
}

pub fn fds() -> Vec<std::os::fd::RawFd> {
    SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|s| std::os::fd::AsRawFd::as_raw_fd(&s.0)).collect()
}

fn opened(config: &Config) -> Vec<SocketAddr> {
    let mut addrs = crate::http::distinct(config.stream.iter().flat_map(|s| &s.udp_listen).copied());
    crate::http::fold(&mut addrs, |a| config.stream.iter().any(|s| s.binds.contains(&(*a, true))));
    addrs
}

fn listening(config: &Config, addr: SocketAddr) -> crate::conf::Listening {
    config.stream.iter().flat_map(|s| &s.udp_sockets).find(|o| o.0 == addr).map_or_else(crate::conf::Listening::default, |o| o.1)
}

pub fn test(config: &Config) -> Result<(), String> {
    opened(config).into_iter().try_for_each(|addr| crate::http::try_bind(addr, socket2::Type::DGRAM, !listening(config, addr).ipv6only_off, false))
}

pub fn bind(config: &Config, bound: &mut Vec<(UdpSocket, SocketAddr)>) -> Result<(), String> {
    let addrs = opened(config);
    let listening = |addr: SocketAddr| listening(config, addr);
    let clones = |addr: SocketAddr| if listening(addr).reuseport && config.master_process { config.workers.max(1) } else { 1 };
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let get = |addr: SocketAddr, n: usize| sockets.iter().filter(|o| o.1 == addr).nth(n).map_or_else(|| udp(addr, listening(addr)), |o| configure(&o.0, listening(addr)).and_then(|()| o.0.try_clone()));
    for (addr, n) in addrs.into_iter().flat_map(|addr| (0..clones(addr)).map(move |n| (addr, n))).skip(bound.len()) {
        bound.push((get(addr, n).map_err(|e| format!("bind() to {} failed {}", crate::unix::show(&addr), crate::http::os_error(&e)))?, addr));
    }
    *sockets = std::mem::take(bound);
    Ok(())
}

fn own(sockets: &[(UdpSocket, SocketAddr)], worker: usize) -> Vec<(UdpSocket, SocketAddr)> {
    let places = crate::http::places(sockets.iter().map(|s| s.1));
    sockets.iter().enumerate().filter(|(i, (_, addr))| {
        let clones = &places[addr];
        clones.len() == 1 || clones.get(worker % clones.len()) == Some(i)
    }).filter_map(|(_, (s, a))| Some((s.try_clone().ok()?, *a))).collect()
}

fn udp(addr: SocketAddr, l: crate::conf::Listening) -> std::io::Result<UdpSocket> {
    if let Some(path) = crate::unix::path(&addr) {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::DGRAM, None)?;
        socket.bind(&socket2::SockAddr::unix(&path)?)?;
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o666))?;
        let socket: UdpSocket = socket.into();
        configure(&socket, l)?;
        return Ok(socket)
    }
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    if l.reuseport { socket.set_reuse_port(true)?; }
    if addr.is_ipv6() { socket.set_only_v6(!l.ipv6only_off)?; }
    socket.bind(&addr.into())?;
    let socket: UdpSocket = socket.into();
    configure(&socket, l)?;
    Ok(socket)
}

fn configure(socket: &UdpSocket, l: crate::conf::Listening) -> std::io::Result<()> {
    let s = socket2::SockRef::from(socket);
    if l.reuseport { s.set_reuse_port(true)?; }
    if let Some(n) = l.buffers[0] { s.set_recv_buffer_size(n as usize)?; }
    if let Some(n) = l.buffers[1] { s.set_send_buffer_size(n as usize)?; }
    Ok(())
}

pub fn serve(config: &Arc<Config>, worker: usize) -> Vec<tokio::task::JoinHandle<()>> {
    let sockets = own(&SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner), worker);
    sockets.into_iter().filter_map(|(socket, addr)| {
        socket.set_nonblocking(true).ok()?;
        let socket = tokio::net::UdpSocket::from_std(socket).ok()?;
        Some(crate::clock::spawn_local(receive(config.clone(), Rc::new(socket), addr)))
    }).collect()
}

type Sessions = Rc<RefCell<HashMap<(SocketAddr, Option<IpAddr>), (u64, usize, Rc<Inbox>)>>>;

struct Taken {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
    room: Option<usize>,
    pace: Pace,
}

pub struct Inbox {
    taken: RefCell<Taken>,
    more: tokio::sync::Notify,
}

impl Inbox {
    pub fn new(first: usize) -> Inbox {
        let mut pace = Pace::new(0);
        pace.read(first);
        Inbox { taken: RefCell::new(Taken { queue: VecDeque::new(), bytes: 0, room: None, pace }), more: tokio::sync::Notify::new() }
    }

    pub fn offer(&self, data: &[u8]) -> bool {
        let mut t = self.taken.borrow_mut();
        let room = t.room.map_or(usize::MAX, |room| room.saturating_sub(t.bytes));
        if room == 0 || t.pace.left().is_none() { return false }
        let data = &data[..data.len().min(room)];
        t.pace.read(data.len());
        t.bytes += data.len();
        t.queue.push_back(data.to_vec());
        self.more.notify_one();
        true
    }

    pub fn take(&self) -> Option<Vec<u8>> {
        let mut t = self.taken.borrow_mut();
        let data = t.queue.pop_front()?;
        t.bytes -= data.len();
        Some(data)
    }

    pub fn hold(&self, room: Option<usize>) { self.taken.borrow_mut().room = room }

    pub fn limit(&self, rate: u64) { self.taken.borrow_mut().pace.rate = rate }

    pub fn pause(&self) -> Option<tokio::time::Instant> { self.taken.borrow().pace.ready }

    pub fn bytes(&self) -> usize { self.taken.borrow().bytes }

    pub fn is_empty(&self) -> bool { self.taken.borrow().queue.is_empty() }

    pub async fn more(&self) { self.more.notified().await }
}

#[cfg(target_os = "linux")]
fn want_pktinfo(socket: &tokio::net::UdpSocket, addr: SocketAddr) -> bool {
    use std::os::fd::AsRawFd;
    let (level, name) = if addr.is_ipv6() { (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO) } else { (libc::IPPROTO_IP, libc::IP_PKTINFO) };
    let on: libc::c_int = 1;
    let set = unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, std::ptr::from_ref(&on).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    set == 0
}

#[cfg(not(target_os = "linux"))]
fn want_pktinfo(_: &tokio::net::UdpSocket, _: SocketAddr) -> bool { false }

type Received = ((usize, SocketAddr, Option<IpAddr>), Option<crate::unix::Held>);

async fn recv(socket: &tokio::net::UdpSocket, buf: &mut [u8], raw: bool) -> std::io::Result<Received> {
    #[cfg(target_os = "linux")]
    if raw {
        use std::os::fd::AsRawFd;
        return socket.async_io(tokio::io::Interest::READABLE, || sys::recv(socket.as_raw_fd(), buf)).await
    }
    let _ = raw;
    socket.recv_from(buf).await.map(|(n, peer)| ((n, peer, None), None))
}

pub async fn send(socket: &tokio::net::UdpSocket, data: &[u8], peer: SocketAddr, source: Option<IpAddr>) -> std::io::Result<usize> {
    if crate::unix::is(&peer) {
        let to = crate::unix::path(&peer).map(socket2::SockAddr::unix).transpose()?.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))?;
        return socket.async_io(tokio::io::Interest::WRITABLE, || socket2::SockRef::from(socket).send_to(data, &to)).await
    }
    #[cfg(target_os = "linux")]
    if let Some(source) = source {
        use std::os::fd::AsRawFd;
        return socket.async_io(tokio::io::Interest::WRITABLE, || sys::send(socket.as_raw_fd(), data, peer, source)).await
    }
    let _ = source;
    socket.send_to(data, peer).await
}

pub fn try_send(socket: &tokio::net::UdpSocket, data: &[u8], peer: SocketAddr, source: Option<IpAddr>) -> std::io::Result<usize> {
    if crate::unix::is(&peer) {
        let to = crate::unix::path(&peer).map(socket2::SockAddr::unix).transpose()?.ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))?;
        return socket.try_io(tokio::io::Interest::WRITABLE, || socket2::SockRef::from(socket).send_to(data, &to))
    }
    #[cfg(target_os = "linux")]
    if let Some(source) = source {
        use std::os::fd::AsRawFd;
        return socket.try_io(tokio::io::Interest::WRITABLE, || sys::send(socket.as_raw_fd(), data, peer, source))
    }
    let _ = source;
    socket.try_send_to(data, peer)
}

#[cfg(target_os = "linux")]
mod sys {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::RawFd;

    fn name(addr: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match libc::c_int::from(addr.ss_family) {
            libc::AF_INET => {
                let a = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in>() };
                Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u16::from_be(a.sin_port))))
            }
            libc::AF_INET6 => {
                let a = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in6>() };
                Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(a.sin6_addr.s6_addr), u16::from_be(a.sin6_port), a.sin6_flowinfo, a.sin6_scope_id)))
            }
            _ => None,
        }
    }

    fn unix(addr: &libc::sockaddr_storage, len: libc::socklen_t) -> (SocketAddr, Option<crate::unix::Held>) {
        use std::os::unix::ffi::OsStrExt;
        let a = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_un>() };
        let n = (len as usize).saturating_sub(std::mem::offset_of!(libc::sockaddr_un, sun_path)).min(a.sun_path.len());
        let path: Vec<u8> = a.sun_path[..n].iter().map(|&c| c as u8).take_while(|&c| c != 0).collect();
        if path.is_empty() { return (crate::unix::PEER, None) }
        let held = crate::unix::Held::new(std::path::Path::new(std::ffi::OsStr::from_bytes(&path)));
        (held.addr(), Some(held))
    }

    fn storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match addr {
            SocketAddr::V4(a) => {
                let s = unsafe { &mut *std::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in>() };
                s.sin_family = libc::AF_INET as libc::sa_family_t;
                s.sin_port = a.port().to_be();
                s.sin_addr.s_addr = u32::from(*a.ip()).to_be();
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(a) => {
                let s = unsafe { &mut *std::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in6>() };
                s.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                s.sin6_port = a.port().to_be();
                s.sin6_addr.s6_addr = a.ip().octets();
                s.sin6_flowinfo = a.flowinfo();
                s.sin6_scope_id = a.scope_id();
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, len as libc::socklen_t)
    }

    pub fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<super::Received> {
        let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut control = [0u64; 16];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = std::ptr::from_mut(&mut from).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
        if n < 0 { return Err(io::Error::last_os_error()) }
        let (peer, held) = if msg.msg_namelen == 0 || libc::c_int::from(from.ss_family) == libc::AF_UNIX { unix(&from, msg.msg_namelen) } else { (name(&from).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "recvmsg() gave no inet address"))?, None) };
        let mut to = None;
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
            while !c.is_null() {
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                        let info = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::in_pktinfo>());
                        to = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr))));
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                        let info = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::in6_pktinfo>());
                        to = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(&raw const msg, c);
            }
        }
        Ok(((n as usize, peer, to), held))
    }

    pub fn send(fd: RawFd, data: &[u8], peer: SocketAddr, source: IpAddr) -> io::Result<usize> {
        let (mut to, len) = storage(peer);
        let mut control = [0u64; 8];
        let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = std::ptr::from_mut(&mut to).cast();
        msg.msg_namelen = len;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        let size = match source { IpAddr::V4(_) => std::mem::size_of::<libc::in_pktinfo>(), IpAddr::V6(_) => std::mem::size_of::<libc::in6_pktinfo>() } as libc::c_uint;
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(size) as _;
            let c = libc::CMSG_FIRSTHDR(&raw const msg);
            (*c).cmsg_len = libc::CMSG_LEN(size) as _;
            match source {
                IpAddr::V4(ip) => {
                    (*c).cmsg_level = libc::IPPROTO_IP;
                    (*c).cmsg_type = libc::IP_PKTINFO;
                    let info = libc::in_pktinfo { ipi_ifindex: 0, ipi_spec_dst: libc::in_addr { s_addr: u32::from(ip).to_be() }, ipi_addr: libc::in_addr { s_addr: 0 } };
                    std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::in_pktinfo>(), info);
                }
                IpAddr::V6(ip) => {
                    (*c).cmsg_level = libc::IPPROTO_IPV6;
                    (*c).cmsg_type = libc::IPV6_PKTINFO;
                    let info = libc::in6_pktinfo { ipi6_addr: libc::in6_addr { s6_addr: ip.octets() }, ipi6_ifindex: 0 };
                    std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::in6_pktinfo>(), info);
                }
            }
        }
        let n = unsafe { libc::sendmsg(fd, &raw const msg, 0) };
        if n < 0 { return Err(io::Error::last_os_error()) }
        Ok(n as usize)
    }
}

async fn receive(config: Arc<Config>, socket: Rc<tokio::net::UdpSocket>, addr: SocketAddr) {
    let sessions: Sessions = Rc::default();
    let mut buf = vec![0u8; 65536];
    let mut next = 0u64;
    let mut handed = false;
    let limit = |addr: SocketAddr| config.stream.iter().filter(|s| s.udp_listen.contains(&addr)).min_by_key(|s| !s.udp_defaults.contains(&addr)).map_or(0, |s| s.requests);
    let raw = crate::unix::is(&addr) || (addr.ip().is_unspecified() && want_pktinfo(&socket, addr));
    loop {
        let Ok(((n, peer, to), path)) = recv(&socket, &mut buf, raw).await else { tokio::time::sleep(std::time::Duration::from_millis(10)).await; continue };
        let data = &buf[..n];
        let key = (peer, to);
        let listen = to.map(|ip| SocketAddr::new(ip, addr.port())).filter(|l| addr.ip().is_unspecified() && config.stream.iter().any(|s| s.udp_listen.contains(l))).unwrap_or(addr);
        let limit = limit(listen);
        let shared = peer != crate::unix::PEER;
        let mut held = sessions.borrow_mut();
        if let Some((_, taken, inbox)) = held.get_mut(&key).filter(|_| shared) {
            if inbox.offer(data) {
                handed = true;
                *taken += 1;
                if limit > 0 && *taken >= limit { held.remove(&key); }
            }
            continue
        }
        drop(held);
        if std::mem::take(&mut handed) { tokio::task::yield_now().await }
        let seat = match crate::http::seat() {
            Ok(seat) => seat,
            Err(n) => { crate::stream_proxy::refused_udp(&config, &addr, n); continue }
        };
        next += 1;
        let inbox = Rc::new(Inbox::new(n));
        if shared { sessions.borrow_mut().insert(key, (next, 1, inbox.clone())); }
        let (id, held) = (next, sessions.clone());
        let detach = Box::new(move || { let mut held = held.borrow_mut(); if held.get(&key).is_some_and(|s| s.0 == id) { held.remove(&key); } });
        let source = key.1;
        let datagrams = crate::stream_proxy::Datagrams { socket: socket.clone(), first: data.to_vec(), inbox, detach: Some(detach), source };
        let local = match source {
            Some(ip) => SocketAddr::new(ip, addr.port()),
            None if addr.ip().is_unspecified() => socket.local_addr().unwrap_or(addr),
            None => addr,
        };
        let session = crate::stream_proxy::serve_udp(config.clone(), datagrams, (listen, peer, local));
        let mut session = Box::pin(async move {
            session.await;
            drop((path, seat));
        });
        let ended = std::future::poll_fn(|cx| std::task::Poll::Ready(session.as_mut().poll(cx).is_ready())).await;
        if !ended { crate::clock::spawn_local(session); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_address_keeps_its_session_until_proxy_requests_are_taken() {
        crate::stream::block_on(async {
            let backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let front = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = front.local_addr().unwrap();
            let text = format!("events {{ }} stream {{ server {{ listen {addr} udp; proxy_pass {}; proxy_requests 2; proxy_timeout 300ms; }} }}", backend.local_addr().unwrap());
            let dir = std::env::temp_dir();
            let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t.conf"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            front.set_nonblocking(true).unwrap();
            crate::clock::spawn_local(receive(config, Rc::new(tokio::net::UdpSocket::from_std(front).unwrap()), addr));
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for d in [b"a", b"b", b"c"] { client.send_to(d, addr).await.unwrap(); }
            let mut buf = [0u8; 8];
            let mut from = Vec::new();
            for _ in 0..3 { from.push(backend.recv_from(&mut buf).await.unwrap().1); }
            assert_eq!(from[0], from[1]);
            assert_ne!(from[1], from[2]);
            backend.send_to(b"x", from[2]).await.unwrap();
            assert_eq!(client.recv_from(&mut buf).await.unwrap(), (1, addr));
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_wildcard_socket_answers_from_the_address_the_client_sent_to() {
        crate::stream::block_on(async {
            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            assert!(want_pktinfo(&socket, addr));
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(("127.0.0.2", addr.port())).await.unwrap();
            client.send(b"q").await.unwrap();
            let mut buf = [0u8; 8];
            let ((n, peer, to), _held) = recv(&socket, &mut buf, true).await.unwrap();
            assert_eq!((n, peer, to), (1, client.local_addr().unwrap(), Some("127.0.0.2".parse().unwrap())));
            send(&socket, b"ab", peer, to).await.unwrap();
            assert_eq!(client.recv(&mut buf).await.unwrap(), 2);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_unix_datagram_listen_answers_a_bound_client_by_its_path() {
        crate::stream::block_on(async {
            let dir = std::env::temp_dir().join(format!("twinx-unix-udp-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let addr = crate::unix::addr(&dir.join("s.sock"));
            let socket = udp(addr, crate::conf::Listening::default()).unwrap();
            socket.set_nonblocking(true).unwrap();
            let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
            let client = std::os::unix::net::UnixDatagram::bind(dir.join("c.sock")).unwrap();
            client.send_to(b"q", dir.join("s.sock")).unwrap();
            let mut buf = [0u8; 8];
            let ((n, peer, to), _held) = recv(&socket, &mut buf, true).await.unwrap();
            assert_eq!((n, crate::unix::ip(&peer), to), (1, format!("unix:{}", dir.join("c.sock").display()), None));
            send(&socket, b"ab", peer, to).await.unwrap();
            assert_eq!(client.recv(&mut buf).unwrap(), 2);
            let unbound = std::os::unix::net::UnixDatagram::unbound().unwrap();
            unbound.send_to(b"z", dir.join("s.sock")).unwrap();
            assert_eq!(recv(&socket, &mut buf, true).await.unwrap().0.1, crate::unix::PEER);
            assert!(send(&socket, b"x", crate::unix::PEER, None).await.is_err());
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn sockets_are_bound_for_udp_listens() {
        let addr = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr()).unwrap();
        assert_eq!(udp(addr, crate::conf::Listening::default()).unwrap().local_addr().unwrap(), addr);
    }
}
