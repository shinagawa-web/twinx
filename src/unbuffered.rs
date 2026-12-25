use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, EncodeTlsData, EncryptError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const PLAIN_MOST: usize = 16384;

enum Act<'a> {
    Nothing,
    Send(&'a [u8]),
    Close,
}

pub struct Client {
    tcp: TcpStream,
    conn: UnbufferedClientConnection,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    plain: Vec<u8>,
    read: usize,
    closed: bool,
    notified: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Client").field("tcp", &self.tcp).field("closed", &self.closed).finish_non_exhaustive()
    }
}

pub fn encode(state: &mut EncodeTlsData<ClientConnectionData>, out: &mut Vec<u8>) -> io::Result<()> {
    let start = out.len();
    out.resize(start + 1024, 0);
    let n = loop {
        match state.encode(&mut out[start..]) {
            Ok(n) => break n,
            Err(EncodeError::InsufficientSize(e)) => out.resize(start + e.required_size, 0),
            Err(e) => return Err(io::Error::other(e)),
        }
    };
    out.truncate(start + n);
    Ok(())
}

fn encrypt(out: &mut Vec<u8>, room: usize, mut write: impl FnMut(&mut [u8]) -> Result<usize, EncryptError>) -> io::Result<()> {
    let start = out.len();
    out.resize(start + room, 0);
    let wrote = loop {
        match write(&mut out[start..]) {
            Ok(n) => break Ok(n),
            Err(EncryptError::InsufficientSize(e)) => out.resize(start + e.required_size, 0),
            Err(e) => break Err(io::Error::other(e)),
        }
    };
    out.truncate(start + wrote.as_ref().map_or(0, |n| *n));
    wrote.map(drop)
}

impl Client {
    pub fn new(tcp: TcpStream, conn: UnbufferedClientConnection, plain: Vec<u8>) -> Client {
        Client { tcp, conn, incoming: Vec::new(), outgoing: Vec::new(), plain, read: 0, closed: false, notified: false }
    }

    pub fn tcp(&self) -> &TcpStream {
        &self.tcp
    }

    pub fn wants_write(&self) -> bool {
        !self.outgoing.is_empty()
    }

    pub fn drained(&self) -> bool {
        self.plain.is_empty() && !self.closed
    }

    fn process(&mut self, act: Act) -> io::Result<()> {
        let mut failed = None;
        loop {
            let status = self.conn.process_tls_records(&mut self.incoming);
            let mut discard = status.discard;
            let mut done = false;
            match status.state {
                Ok(ConnectionState::EncodeTlsData(mut state)) => encode(&mut state, &mut self.outgoing)?,
                Ok(ConnectionState::TransmitTlsData(state)) => state.done(),
                Ok(ConnectionState::ReadTraffic(mut state)) => {
                    while let Some(record) = state.next_record() {
                        let record = record.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        discard += record.discard;
                        self.plain.extend_from_slice(record.payload);
                    }
                }
                Ok(ConnectionState::PeerClosed) => self.closed = true,
                Ok(ConnectionState::WriteTraffic(mut state)) => {
                    done = true;
                    if failed.is_none() {
                        match act {
                            Act::Nothing => {}
                            Act::Send(data) => encrypt(&mut self.outgoing, data.len() + 64, |out| state.encrypt(data, out))?,
                            Act::Close => encrypt(&mut self.outgoing, 64, |out| state.queue_close_notify(out))?,
                        }
                    }
                }
                Ok(ConnectionState::Closed) => {
                    self.closed = true;
                    if let Act::Send(_) = act { return Err(io::ErrorKind::BrokenPipe.into()) }
                    done = true;
                }
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                Err(e) => {
                    done = failed.is_some();
                    failed.get_or_insert(e);
                }
            }
            self.incoming.drain(..discard);
            if done { break }
        }
        failed.map_or(Ok(()), |e| Err(io::Error::new(io::ErrorKind::InvalidData, e)))
    }

    fn poll_drain(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut sent = 0;
        let end = loop {
            if sent == self.outgoing.len() { break Poll::Ready(Ok(())) }
            match Pin::new(&mut self.tcp).poll_write(cx, &self.outgoing[sent..]) {
                Poll::Ready(Ok(0)) => break Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => sent += n,
                Poll::Ready(Err(e)) => break Poll::Ready(Err(e)),
                Poll::Pending => break Poll::Pending,
            }
        };
        self.outgoing.drain(..sent);
        end
    }
}

impl AsyncRead for Client {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 { return Poll::Ready(Ok(())) }
        loop {
            if !this.plain.is_empty() {
                let n = buf.remaining().min(this.plain.len() - this.read);
                buf.put_slice(&this.plain[this.read..this.read + n]);
                this.read += n;
                if this.read == this.plain.len() { this.plain.clear(); this.read = 0; }
                return Poll::Ready(Ok(()));
            }
            if this.closed { return Poll::Ready(Ok(())) }
            let start = this.incoming.len();
            this.incoming.resize(start + PLAIN_MOST, 0);
            let mut into = ReadBuf::new(&mut this.incoming[start..]);
            let read = Pin::new(&mut this.tcp).poll_read(cx, &mut into);
            let n = into.filled().len();
            this.incoming.truncate(start + n);
            ready!(read)?;
            if n == 0 { return Poll::Ready(Ok(())) }
            let processed = this.process(Act::Nothing);
            let _ = this.poll_drain(cx);
            if this.plain.is_empty() { processed?; }
        }
    }
}

impl AsyncWrite for Client {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        let buf = &buf[..buf.len().min(PLAIN_MOST)];
        if buf.is_empty() { return Poll::Ready(Ok(0)) }
        this.process(Act::Send(buf))?;
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) { return Poll::Ready(Err(e)) }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, bufs: &[IoSlice]) -> Poll<io::Result<usize>> {
        let mut whole = Vec::new();
        for buf in bufs { whole.extend_from_slice(&buf[..buf.len().min(PLAIN_MOST - whole.len())]); }
        self.poll_write(cx, &whole)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.get_mut().poll_drain(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.notified {
            this.process(Act::Close)?;
            this.notified = true;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}
