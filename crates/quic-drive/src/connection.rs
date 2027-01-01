use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn_proto::{ConnectionError, Dir, StreamId, VarInt};

use crate::shared::ConnRef;
use crate::stream::{RecvStream, SendStream};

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

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let id = self.accept(Dir::Bi).await?;
        Ok((SendStream::new(self.0.clone(), id), RecvStream::new(self.0.clone(), id)))
    }

    pub async fn accept_uni(&self) -> Result<RecvStream, ConnectionError> {
        let id = self.accept(Dir::Uni).await?;
        Ok(RecvStream::new(self.0.clone(), id))
    }

    pub async fn open_uni(&self) -> Result<SendStream, ConnectionError> {
        let id = poll_fn(|cx| {
            let mut conn = self.0.conn.borrow_mut();
            if let Some(error) = &conn.error {
                return Poll::Ready(Err(error.clone()));
            }
            if let Some(id) = conn.quic.streams().open(Dir::Uni) {
                return Poll::Ready(Ok(id));
            }
            conn.openable.register(cx);
            Poll::Pending
        })
        .await?;
        Ok(SendStream::new(self.0.clone(), id))
    }

    async fn accept(&self, dir: Dir) -> Result<StreamId, ConnectionError> {
        poll_fn(|cx| {
            let mut conn = self.0.conn.borrow_mut();
            if let Some(id) = conn.quic.streams().accept(dir) {
                return Poll::Ready(Ok(id));
            }
            if let Some(error) = &conn.error {
                return Poll::Ready(Err(error.clone()));
            }
            conn.opened[dir as usize].register(cx);
            Poll::Pending
        })
        .await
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
