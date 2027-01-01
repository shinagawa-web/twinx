use std::error::Error;
use std::fmt;
use std::future::{Future, poll_fn};
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn_proto::{Chunk, ClosedStream, ConnectionError, FinishError, ReadableError, StreamId, VarInt, Written};

use crate::shared::ConnRef;

pub struct SendStream {
    conn: ConnRef,
    id: StreamId,
}

impl SendStream {
    pub(crate) fn new(conn: ConnRef, id: StreamId) -> Self {
        SendStream { conn, id }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    pub async fn write_all(&mut self, mut buf: &[u8]) -> Result<(), WriteError> {
        while !buf.is_empty() {
            let written = poll_fn(|cx| self.poll_write_with(cx, |stream| stream.write(buf))).await?;
            buf = &buf[written..];
        }
        Ok(())
    }

    pub async fn write_chunk(&mut self, buf: Bytes) -> Result<(), WriteError> {
        let mut bufs = [buf];
        while self.write_chunks(&mut bufs).await?.chunks == 0 {}
        Ok(())
    }

    pub async fn write_chunks(&mut self, bufs: &mut [Bytes]) -> Result<Written, WriteError> {
        poll_fn(|cx| self.poll_write_with(cx, |stream| stream.write_chunks(bufs))).await
    }

    fn poll_write_with<T>(
        &mut self,
        cx: &mut Context,
        write: impl FnOnce(&mut quinn_proto::SendStream) -> Result<T, quinn_proto::WriteError>,
    ) -> Poll<Result<T, WriteError>> {
        self.conn.with(|state, conn| {
            if let Some(error) = &conn.error {
                return Poll::Ready(Err(WriteError::ConnectionLost(error.clone())));
            }
            Poll::Ready(match write(&mut conn.quic.send_stream(self.id)) {
                Ok(written) => {
                    state.transmit(conn);
                    Ok(written)
                }
                Err(quinn_proto::WriteError::Blocked) => {
                    conn.writers.insert(self.id, cx.waker().clone());
                    return Poll::Pending;
                }
                Err(quinn_proto::WriteError::Stopped(code)) => Err(WriteError::Stopped(code)),
                Err(quinn_proto::WriteError::ClosedStream) => Err(WriteError::ClosedStream),
            })
        })
    }

    pub fn finish(&mut self) -> Result<(), ClosedStream> {
        self.conn.with(|state, conn| match conn.quic.send_stream(self.id).finish() {
            Ok(()) => {
                state.transmit(conn);
                Ok(())
            }
            Err(FinishError::Stopped(_)) => Ok(()),
            Err(FinishError::ClosedStream) => Err(ClosedStream::default()),
        })
    }

    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        self.conn.with(|state, conn| {
            conn.quic.send_stream(self.id).reset(error_code)?;
            state.transmit(conn);
            Ok(())
        })
    }

    pub fn stopped(&self) -> impl Future<Output = Result<Option<VarInt>, StoppedError>> + 'static + use<> {
        let conn = self.conn.clone();
        let id = self.id;
        poll_fn(move |cx| {
            let conn = &mut *conn.conn.borrow_mut();
            match conn.quic.send_stream(id).stopped() {
                Err(_) => return Poll::Ready(Ok(None)),
                Ok(Some(code)) => return Poll::Ready(Ok(Some(code))),
                Ok(None) => {}
            }
            if let Some(error) = &conn.error {
                return Poll::Ready(Err(StoppedError::ConnectionLost(error.clone())));
            }
            conn.stopped.entry(id).or_default().register(cx);
            Poll::Pending
        })
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        self.conn.with(|state, conn| {
            conn.writers.remove(&self.id);
            if conn.error.is_some() {
                return;
            }
            let mut stream = conn.quic.send_stream(self.id);
            let changed = match stream.finish() {
                Ok(()) => true,
                Err(FinishError::Stopped(code)) => stream.reset(code).is_ok(),
                Err(FinishError::ClosedStream) => false,
            };
            if changed {
                state.transmit(conn);
            }
        });
    }
}

pub struct RecvStream {
    conn: ConnRef,
    id: StreamId,
    done: bool,
    reset: Option<VarInt>,
}

impl RecvStream {
    pub(crate) fn new(conn: ConnRef, id: StreamId) -> Self {
        RecvStream { conn, id, done: false, reset: None }
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    pub async fn read_chunk(&mut self, max_length: usize, ordered: bool) -> Result<Option<Chunk>, ReadError> {
        poll_fn(|cx| self.poll_read_chunk(cx, max_length, ordered)).await
    }

    fn poll_read_chunk(&mut self, cx: &mut Context, max_length: usize, ordered: bool) -> Poll<Result<Option<Chunk>, ReadError>> {
        if self.done {
            return Poll::Ready(Ok(None));
        }
        let id = self.id;
        let result = self.conn.with(|state, conn| {
            let mut stream = conn.quic.recv_stream(id);
            let mut chunks = stream.read(ordered)?;
            let next = chunks.next(max_length);
            if chunks.finalize().should_transmit() {
                state.transmit(conn);
            }
            match next {
                Ok(chunk) => Ok(Some(chunk)),
                Err(quinn_proto::ReadError::Reset(code)) => Err(ReadError::Reset(code)),
                Err(quinn_proto::ReadError::Blocked) => match &conn.error {
                    Some(error) => Err(ReadError::ConnectionLost(error.clone())),
                    None => {
                        conn.readers.insert(id, cx.waker().clone());
                        Ok(None)
                    }
                },
            }
        });
        match result {
            Ok(None) => return Poll::Pending,
            Ok(Some(None)) => self.done = true,
            Err(ReadError::Reset(code)) => {
                self.done = true;
                self.reset = Some(code);
            }
            _ => {}
        }
        Poll::Ready(result.map(Option::flatten))
    }

    pub async fn received_reset(&mut self) -> Result<Option<VarInt>, ResetError> {
        poll_fn(|cx| {
            if let Some(code) = self.reset {
                return Poll::Ready(Ok(Some(code)));
            }
            self.conn.with(|state, conn| match conn.quic.recv_stream(self.id).received_reset() {
                Err(_) => Poll::Ready(Ok(None)),
                Ok(Some(code)) => {
                    state.transmit(conn);
                    Poll::Ready(Ok(Some(code)))
                }
                Ok(None) => {
                    if let Some(error) = &conn.error {
                        return Poll::Ready(Err(ResetError::ConnectionLost(error.clone())));
                    }
                    conn.readers.insert(self.id, cx.waker().clone());
                    Poll::Pending
                }
            })
        })
        .await
    }

    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        self.conn.with(|state, conn| {
            conn.quic.recv_stream(self.id).stop(error_code)?;
            conn.readers.remove(&self.id);
            state.transmit(conn);
            Ok(())
        })?;
        self.done = true;
        Ok(())
    }
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        self.conn.with(|state, conn| {
            conn.readers.remove(&self.id);
            if !self.done && conn.error.is_none() && conn.quic.recv_stream(self.id).stop(VarInt::from_u32(0)).is_ok() {
                state.transmit(conn);
            }
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    Reset(VarInt),
    ConnectionLost(ConnectionError),
    ClosedStream,
    IllegalOrderedRead,
}

impl From<ReadableError> for ReadError {
    fn from(error: ReadableError) -> Self {
        match error {
            ReadableError::ClosedStream => ReadError::ClosedStream,
            ReadableError::IllegalOrderedRead => ReadError::IllegalOrderedRead,
        }
    }
}

impl From<ConnectionError> for ReadError {
    fn from(error: ConnectionError) -> Self {
        ReadError::ConnectionLost(error)
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ReadError::Reset(code) => write!(f, "stream reset by peer: error {code}"),
            ReadError::ConnectionLost(_) => f.write_str("connection lost"),
            ReadError::ClosedStream => f.write_str("closed stream"),
            ReadError::IllegalOrderedRead => f.write_str("ordered read after unordered read"),
        }
    }
}

impl Error for ReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ReadError::ConnectionLost(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetError {
    ConnectionLost(ConnectionError),
}

impl From<ConnectionError> for ResetError {
    fn from(error: ConnectionError) -> Self {
        ResetError::ConnectionLost(error)
    }
}

impl fmt::Display for ResetError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("connection lost")
    }
}

impl Error for ResetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        let ResetError::ConnectionLost(error) = self;
        Some(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    Stopped(VarInt),
    ConnectionLost(ConnectionError),
    ClosedStream,
}

impl From<ClosedStream> for WriteError {
    fn from(_: ClosedStream) -> Self {
        WriteError::ClosedStream
    }
}

impl From<ConnectionError> for WriteError {
    fn from(error: ConnectionError) -> Self {
        WriteError::ConnectionLost(error)
    }
}

impl From<StoppedError> for WriteError {
    fn from(error: StoppedError) -> Self {
        let StoppedError::ConnectionLost(error) = error;
        WriteError::ConnectionLost(error)
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            WriteError::Stopped(code) => write!(f, "sending stopped by peer: error {code}"),
            WriteError::ConnectionLost(_) => f.write_str("connection lost"),
            WriteError::ClosedStream => f.write_str("closed stream"),
        }
    }
}

impl Error for WriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            WriteError::ConnectionLost(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoppedError {
    ConnectionLost(ConnectionError),
}

impl From<ConnectionError> for StoppedError {
    fn from(error: ConnectionError) -> Self {
        StoppedError::ConnectionLost(error)
    }
}

impl fmt::Display for StoppedError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("connection lost")
    }
}

impl Error for StoppedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        let StoppedError::ConnectionLost(error) = self;
        Some(error)
    }
}
