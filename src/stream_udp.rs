use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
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

type Sessions = Rc<RefCell<HashMap<SocketAddr, (u64, usize, UnboundedSender<Vec<u8>>)>>>;

async fn receive(config: Arc<Config>, socket: Rc<tokio::net::UdpSocket>, addr: SocketAddr) {
    let sessions: Sessions = Rc::default();
    let mut buf = vec![0u8; 65536];
    let mut next = 0u64;
    let mut servers: Vec<_> = config.stream.iter().filter(|s| s.udp_listen.contains(&addr)).collect();
    servers.sort_by_key(|s| !s.defaults.contains(&addr));
    let limit = servers.first().map_or(0, |s| s.requests);
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else { tokio::time::sleep(std::time::Duration::from_millis(10)).await; continue };
        let data = buf[..n].to_vec();
        let mut held = sessions.borrow_mut();
        let data = match held.get_mut(&peer) {
            Some((_, taken, to)) => match to.send(data) {
                Ok(()) => {
                    *taken += 1;
                    if limit > 0 && *taken >= limit { held.remove(&peer); }
                    continue
                }
                Err(e) => e.0,
            },
            None => data,
        };
        drop(held);
        next += 1;
        let (to, more) = tokio::sync::mpsc::unbounded_channel();
        if limit != 1 { sessions.borrow_mut().insert(peer, (next, 1, to)); }
        let (id, held) = (next, sessions.clone());
        let detach = Box::new(move || { let mut held = held.borrow_mut(); if held.get(&peer).is_some_and(|s| s.0 == id) { held.remove(&peer); } });
        let datagrams = crate::stream_proxy::Datagrams { socket: socket.clone(), first: data, more, detach: Some(detach) };
        let local = if addr.ip().is_unspecified() { socket.local_addr().unwrap_or(addr) } else { addr };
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

    #[test]
    fn sockets_are_bound_for_udp_listens() {
        let addr = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr()).unwrap();
        assert_eq!(udp(addr).unwrap().local_addr().unwrap(), addr);
    }
}
