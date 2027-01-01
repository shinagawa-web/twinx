use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::task::{Context, Poll};

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};

use crate::Socket;

pub trait Readiness {
    fn socket(&self) -> &UdpSocket;
    fn poll_read(&mut self, cx: &mut Context, op: &mut dyn FnMut(&UdpSocket) -> io::Result<usize>) -> Poll<io::Result<usize>>;
    fn poll_write(&mut self, cx: &mut Context, op: &mut dyn FnMut(&UdpSocket) -> io::Result<()>) -> Poll<io::Result<()>>;
}

pub struct Udp<R> {
    ready: R,
    state: UdpSocketState,
    gso: bool,
}

impl<R: Readiness> Udp<R> {
    pub fn new(ready: R, gso: bool) -> io::Result<Self> {
        let state = UdpSocketState::new(ready.socket().into())?;
        if state.may_fragment() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "fragmentation cannot be forbidden on this socket"));
        }
        Ok(Udp { ready, state, gso })
    }
}

impl<R: Readiness> Socket for Udp<R> {
    fn poll_recv(&mut self, cx: &mut Context, bufs: &mut [IoSliceMut], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let state = &self.state;
        self.ready.poll_read(cx, &mut |socket| state.recv(socket.into(), bufs, meta))
    }

    fn poll_send(&mut self, cx: &mut Context, batch: &Transmit) -> Poll<io::Result<()>> {
        let state = &self.state;
        self.ready.poll_write(cx, &mut |socket| state.send(socket.into(), batch))
    }

    fn segments(&self) -> usize {
        if self.gso { self.state.max_gso_segments() } else { 1 }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.ready.socket().local_addr()
    }
}
