use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn_proto::{ConnectionError, VarInt};

use crate::shared::ConnRef;

pub struct Connecting(pub(crate) ConnRef);

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let mut conn = self.0.conn.borrow_mut();
        if conn.connected {
            drop(conn);
            return Poll::Ready(Ok(Connection(self.0.clone())));
        }
        if let Some(error) = &conn.error {
            return Poll::Ready(Err(error.clone()));
        }
        conn.connecting.register(cx);
        Poll::Pending
    }
}

#[derive(Clone)]
pub struct Connection(pub(crate) ConnRef);

impl Connection {
    pub fn remote_address(&self) -> SocketAddr {
        self.0.conn.borrow().quic.remote_address()
    }

    pub fn close(&self, code: VarInt, reason: &[u8]) {
        self.0.close(code, Bytes::copy_from_slice(reason));
    }

    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.0.conn.borrow().error.clone()
    }

    pub async fn closed(&self) -> ConnectionError {
        poll_fn(|cx| {
            let mut conn = self.0.conn.borrow_mut();
            if let Some(error) = &conn.error {
                return Poll::Ready(error.clone());
            }
            conn.closed.register(cx);
            Poll::Pending
        })
        .await
    }
}
