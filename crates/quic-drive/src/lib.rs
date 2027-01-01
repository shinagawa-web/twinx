mod connection;
mod driver;
mod endpoint;
mod limiter;
mod shared;
mod stream;
mod udp;

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::Instant;

pub use connection::{Connecting, Connection};
pub use driver::{Driver, serve};
pub use endpoint::{Endpoint, Incoming};
pub use quinn_proto::{Chunk, ClosedStream, ConnectionError, EndpointConfig, ServerConfig, StreamId, VarInt, Written};
pub use quinn_udp::{BATCH_SIZE, EcnCodepoint, RecvMeta, Transmit};
pub use stream::{ReadError, RecvStream, ResetError, SendStream, StoppedError, WriteError};
pub use udp::{Readiness, Udp};

pub trait Socket {
    fn poll_recv(&mut self, cx: &mut Context, bufs: &mut [IoSliceMut], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>>;
    fn poll_send(&mut self, cx: &mut Context, batch: &Transmit) -> Poll<io::Result<()>>;
    fn segments(&self) -> usize;
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

pub trait Clock {
    fn now(&self) -> Instant;
    fn poll_until(&mut self, at: Option<Instant>, cx: &mut Context) -> Poll<()>;
}
