use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::UnboundedSender;

use crate::conf::Config;

static SOCKETS: Mutex<Vec<(UdpSocket, SocketAddr)>> = Mutex::new(Vec::new());

/// Takes the sockets a new master inherits, for bind() to keep those the configuration names.
pub fn inherit(list: &[(UdpSocket, SocketAddr)]) {
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    sockets.extend(list.iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))));
}

/// The descriptors of the bound sockets, for a new binary to inherit.
pub fn fds() -> Vec<std::os::fd::RawFd> {
    SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|s| std::os::fd::AsRawFd::as_raw_fd(&s.0)).collect()
}

pub fn bind(config: &Config) -> Result<(), String> {
    let mut addrs = Vec::new();
    for addr in config.stream.iter().flat_map(|s| &s.udp_listen) { if !addrs.contains(addr) { addrs.push(*addr) } }
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let get = |addr: SocketAddr| sockets.iter().find(|o| o.1 == addr).map_or_else(|| udp(addr), |o| o.0.try_clone());
    let bound = addrs.into_iter().map(|addr| get(addr).map(|s| (s, addr)).map_err(|e| format!("bind() to {addr} failed ({e})"))).collect::<Result<Vec<_>, _>>()?;
    *sockets = bound;
    Ok(())
}

fn udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() { socket.set_only_v6(true)?; }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

pub fn serve(config: &Arc<Config>) -> Vec<tokio::task::JoinHandle<()>> {
    let sockets: Vec<_> = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))).collect();
    sockets.into_iter().filter_map(|(socket, addr)| {
        socket.set_nonblocking(true).ok()?;
        let socket = tokio::net::UdpSocket::from_std(socket).ok()?;
        Some(tokio::task::spawn_local(receive(config.clone(), Rc::new(socket), addr)))
    }).collect()
}

/// A client is told apart by its address and, on a wildcard socket, by the address it sent to.
type Sessions = Rc<RefCell<HashMap<(SocketAddr, Option<IpAddr>), (u64, usize, UnboundedSender<Vec<u8>>)>>>;

/// Asks a wildcard socket for the address each datagram was sent to, as nginx sets IP_PKTINFO and
/// IPV6_RECVPKTINFO on it: the answer then leaves from that address, not one the kernel picks.
#[cfg(target_os = "linux")]
fn want_pktinfo(socket: &tokio::net::UdpSocket, addr: SocketAddr) -> bool {
    use std::os::fd::AsRawFd;
    let (level, name) = if addr.is_ipv6() { (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO) } else { (libc::IPPROTO_IP, libc::IP_PKTINFO) };
    let on: libc::c_int = 1;
    // SAFETY: the option value is a c_int that lives for the call.
    let set = unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, std::ptr::from_ref(&on).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    set == 0
}

#[cfg(not(target_os = "linux"))]
fn want_pktinfo(_: &tokio::net::UdpSocket, _: SocketAddr) -> bool { false }

/// Receives a datagram with its source and, when the socket gives it, the address it was sent to.
pub async fn recv(socket: &tokio::net::UdpSocket, buf: &mut [u8], pktinfo: bool) -> std::io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    #[cfg(target_os = "linux")]
    if pktinfo {
        use std::os::fd::AsRawFd;
        return socket.async_io(tokio::io::Interest::READABLE, || sys::recv(socket.as_raw_fd(), buf)).await
    }
    let _ = pktinfo;
    socket.recv_from(buf).await.map(|(n, peer)| (n, peer, None))
}

/// Sends a datagram to peer from source, the address the client sent to, when one is known.
pub async fn send(socket: &tokio::net::UdpSocket, data: &[u8], peer: SocketAddr, source: Option<IpAddr>) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    if let Some(source) = source {
        use std::os::fd::AsRawFd;
        return socket.async_io(tokio::io::Interest::WRITABLE, || sys::send(socket.as_raw_fd(), data, peer, source)).await
    }
    let _ = source;
    socket.send_to(data, peer).await
}

#[cfg(target_os = "linux")]
mod sys {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::RawFd;

    fn name(addr: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match libc::c_int::from(addr.ss_family) {
            libc::AF_INET => {
                // SAFETY: the family says the storage holds a sockaddr_in.
                let a = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in>() };
                Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u16::from_be(a.sin_port))))
            }
            libc::AF_INET6 => {
                // SAFETY: the family says the storage holds a sockaddr_in6.
                let a = unsafe { &*std::ptr::from_ref(addr).cast::<libc::sockaddr_in6>() };
                Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(a.sin6_addr.s6_addr), u16::from_be(a.sin6_port), a.sin6_flowinfo, a.sin6_scope_id)))
            }
            _ => None,
        }
    }

    fn storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        // SAFETY: an all-zero sockaddr_storage is valid.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match addr {
            SocketAddr::V4(a) => {
                // SAFETY: sockaddr_storage is large and aligned enough for a sockaddr_in.
                let s = unsafe { &mut *std::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in>() };
                s.sin_family = libc::AF_INET as libc::sa_family_t;
                s.sin_port = a.port().to_be();
                s.sin_addr.s_addr = u32::from(*a.ip()).to_be();
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(a) => {
                // SAFETY: sockaddr_storage is large and aligned enough for a sockaddr_in6.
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

    pub fn recv(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
        // SAFETY: an all-zero sockaddr_storage is valid.
        let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut control = [0u64; 16];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // SAFETY: an all-zero msghdr is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = std::ptr::from_mut(&mut from).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: every pointer in msg points at a live buffer of the length given.
        let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
        if n < 0 { return Err(io::Error::last_os_error()) }
        let peer = name(&from).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "recvmsg() gave no inet address"))?;
        let mut to = None;
        // SAFETY: the control messages are walked with the CMSG macros over the buffer recvmsg filled.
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
        Ok((n as usize, peer, to))
    }

    pub fn send(fd: RawFd, data: &[u8], peer: SocketAddr, source: IpAddr) -> io::Result<usize> {
        let (mut to, len) = storage(peer);
        let mut control = [0u64; 8];
        let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
        // SAFETY: an all-zero msghdr is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = std::ptr::from_mut(&mut to).cast();
        msg.msg_namelen = len;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        let size = match source { IpAddr::V4(_) => std::mem::size_of::<libc::in_pktinfo>(), IpAddr::V6(_) => std::mem::size_of::<libc::in6_pktinfo>() } as libc::c_uint;
        // SAFETY: the one control message fits the aligned buffer; its data is written unaligned.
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
        // SAFETY: every pointer in msg points at a live buffer of the length given.
        let n = unsafe { libc::sendmsg(fd, &raw const msg, 0) };
        if n < 0 { return Err(io::Error::last_os_error()) }
        Ok(n as usize)
    }
}

async fn receive(config: Arc<Config>, socket: Rc<tokio::net::UdpSocket>, addr: SocketAddr) {
    let sessions: Sessions = Rc::default();
    let mut buf = vec![0u8; 65536];
    let mut next = 0u64;
    let mut servers: Vec<_> = config.stream.iter().filter(|s| s.udp_listen.contains(&addr)).collect();
    servers.sort_by_key(|s| !s.defaults.contains(&addr));
    let limit = servers.first().map_or(0, |s| s.requests);
    let pktinfo = addr.ip().is_unspecified() && want_pktinfo(&socket, addr);
    loop {
        let Ok((n, peer, to)) = recv(&socket, &mut buf, pktinfo).await else { tokio::time::sleep(std::time::Duration::from_millis(10)).await; continue };
        let data = buf[..n].to_vec();
        let key = (peer, to);
        let mut held = sessions.borrow_mut();
        let data = match held.get_mut(&key) {
            Some((_, taken, to)) => match to.send(data) {
                Ok(()) => {
                    *taken += 1;
                    if limit > 0 && *taken >= limit { held.remove(&key); }
                    continue
                }
                Err(e) => e.0,
            },
            None => data,
        };
        drop(held);
        next += 1;
        let (to, more) = tokio::sync::mpsc::unbounded_channel();
        if limit != 1 { sessions.borrow_mut().insert(key, (next, 1, to)); }
        let (id, held) = (next, sessions.clone());
        let detach = Box::new(move || { let mut held = held.borrow_mut(); if held.get(&key).is_some_and(|s| s.0 == id) { held.remove(&key); } });
        let source = key.1;
        let datagrams = crate::stream_proxy::Datagrams { socket: socket.clone(), first: data, more, detach: Some(detach), source };
        let local = match source {
            Some(ip) => SocketAddr::new(ip, addr.port()),
            None if addr.ip().is_unspecified() => socket.local_addr().unwrap_or(addr),
            None => addr,
        };
        tokio::task::spawn_local(crate::stream_proxy::serve_udp(config.clone(), datagrams, (addr, peer, local)));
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
            let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t.conf")).unwrap(), &dir).unwrap());
            front.set_nonblocking(true).unwrap();
            tokio::task::spawn_local(receive(config, Rc::new(tokio::net::UdpSocket::from_std(front).unwrap()), addr));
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
            // A connected socket only takes datagrams from the address it is connected to.
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(("127.0.0.2", addr.port())).await.unwrap();
            client.send(b"q").await.unwrap();
            let mut buf = [0u8; 8];
            let (n, peer, to) = recv(&socket, &mut buf, true).await.unwrap();
            assert_eq!((n, peer, to), (1, client.local_addr().unwrap(), Some("127.0.0.2".parse().unwrap())));
            send(&socket, b"ab", peer, to).await.unwrap();
            assert_eq!(client.recv(&mut buf).await.unwrap(), 2);
        });
    }

    #[test]
    fn sockets_are_bound_for_udp_listens() {
        let addr = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr()).unwrap();
        assert_eq!(udp(addr).unwrap().local_addr().unwrap(), addr);
    }
}
