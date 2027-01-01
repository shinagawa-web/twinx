use std::future::Future;
use std::io;
use std::net::UdpSocket;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use quic_drive::{Clock, Readiness, Udp};
pub use quic_drive::{Connection, Endpoint, Incoming, RecvStream, SendStream};
use quinn_proto::{EndpointConfig, ServerConfig};
use tokio::io::unix::AsyncFd;
use tokio::time::Sleep;

use crate::pass::OncePerPass;

const GSO: bool = cfg!(feature = "gso");

struct Ready(AsyncFd<UdpSocket>);

impl Readiness for Ready {
    fn socket(&self) -> &UdpSocket {
        self.0.get_ref()
    }

    fn poll_read(&mut self, cx: &mut Context, op: &mut dyn FnMut(&UdpSocket) -> io::Result<usize>) -> Poll<io::Result<usize>> {
        loop {
            if let Ok(done) = ready!(self.0.poll_read_ready(cx))?.try_io(|fd| op(fd.get_ref())) {
                return Poll::Ready(done);
            }
        }
    }

    fn poll_write(&mut self, cx: &mut Context, op: &mut dyn FnMut(&UdpSocket) -> io::Result<()>) -> Poll<io::Result<()>> {
        loop {
            if let Ok(done) = ready!(self.0.poll_write_ready(cx))?.try_io(|fd| op(fd.get_ref())) {
                return Poll::Ready(done);
            }
        }
    }
}

struct Timer {
    sleep: Pin<Box<Sleep>>,
    armed: Option<Instant>,
}

impl Clock for Timer {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn poll_until(&mut self, at: Option<Instant>, cx: &mut Context) -> Poll<()> {
        let Some(at) = at else { return Poll::Pending };
        loop {
            if self.armed.is_none_or(|armed| at < armed) {
                self.sleep.as_mut().reset(at.into());
                self.armed = Some(at);
            }
            ready!(self.sleep.as_mut().poll(cx));
            if self.armed.take() == Some(at) {
                return Poll::Ready(());
            }
        }
    }
}

pub fn endpoint(ends: EndpointConfig, server: ServerConfig, udp: UdpSocket) -> io::Result<Endpoint> {
    let socket = Udp::new(Ready(unsafe { AsyncFd::register(udp) }?), GSO)?;
    let clock = Timer { sleep: Box::pin(tokio::time::sleep_until(Instant::now().into())), armed: None };
    let (endpoint, driver) = quic_drive::serve(ends, server, socket, clock);
    let driver = Box::pin(async move {
        if let Err(e) = driver.await {
            eprintln!("h3-trial: {e}");
        }
    });
    tokio::task::spawn_local(OncePerPass::new(driver));
    Ok(endpoint)
}
