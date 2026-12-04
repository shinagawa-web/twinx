use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::UnboundedSender;

use crate::conf::Config;

static SOCKETS: Mutex<Vec<(UdpSocket, SocketAddr)>> = Mutex::new(Vec::new());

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

type Sessions = Rc<RefCell<HashMap<SocketAddr, (u64, UnboundedSender<Vec<u8>>)>>>;

async fn receive(config: Arc<Config>, socket: Rc<tokio::net::UdpSocket>, addr: SocketAddr) {
    let sessions: Sessions = Rc::default();
    let mut buf = vec![0u8; 65536];
    let mut next = 0u64;
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else { tokio::time::sleep(std::time::Duration::from_millis(10)).await; continue };
        let data = buf[..n].to_vec();
        let data = match sessions.borrow().get(&peer) {
            Some((_, to)) => match to.send(data) { Ok(()) => continue, Err(e) => e.0 },
            None => data,
        };
        next += 1;
        let (to, more) = tokio::sync::mpsc::unbounded_channel();
        sessions.borrow_mut().insert(peer, (next, to));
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
    fn sockets_are_bound_for_udp_listens_and_kept() {
        let addr = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.local_addr()).unwrap();
        let socket = udp(addr).unwrap();
        assert_eq!(socket.local_addr().unwrap(), addr);
        SOCKETS.lock().unwrap().push((socket, addr));
        let held = SOCKETS.lock().unwrap().iter().find(|s| s.1 == addr).map(|s| s.0.try_clone().unwrap());
        assert!(held.is_some());
    }
}
