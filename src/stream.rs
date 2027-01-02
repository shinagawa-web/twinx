use std::cell::{Cell, OnceCell, RefCell};
use std::collections::VecDeque;
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

#[derive(Debug)]
pub enum Stream {
    Tcp(TcpStream),
    Fresh(Fresh),
    Server(Box<tokio_rustls::server::TlsStream<crate::ktls::Wire>>, Option<usize>),
    Client(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Unbuffered(Box<crate::unbuffered::Client>),
    Pipe(Pipe),
    Fastcgi(crate::fastcgi::Stdout),
    Memcached(crate::memcached::Value),
    Http2(crate::h2::Polled),
    #[allow(dead_code)]
    Ktls(Box<crate::ktls::Ktls>),
    Shared(Box<Shared>),
}

pub struct Fresh { socket: Cell<Option<std::net::TcpStream>>, waits: OnceCell<Box<TcpStream>>, emptied: (bool, u16) }

impl std::fmt::Debug for Fresh {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.debug_struct("Fresh").field("waits", &self.waits).finish_non_exhaustive() }
}

impl From<std::net::TcpStream> for Fresh {
    fn from(socket: std::net::TcpStream) -> Self { Fresh { socket: Some(socket).into(), waits: OnceCell::new(), emptied: (false, 0) } }
}

impl From<TcpStream> for Fresh {
    fn from(tcp: TcpStream) -> Self { Fresh { socket: None.into(), waits: Box::new(tcp).into(), emptied: (false, 0) } }
}

impl Fresh {
    pub fn into_tcp(self) -> std::io::Result<TcpStream> {
        self.tcp()?;
        self.waits.into_inner().map(|tcp| *tcp).ok_or_else(|| std::io::ErrorKind::NotConnected.into())
    }

    pub fn into_stream(self) -> Stream {
        match self.waits.into_inner() { Some(tcp) => Stream::Tcp(*tcp), None => Stream::Fresh(Fresh { socket: self.socket, waits: OnceCell::new(), emptied: self.emptied }) }
    }

    fn tcp(&self) -> std::io::Result<&TcpStream> {
        if let Some(tcp) = self.waits.get() { return Ok(tcp) }
        let tcp = Box::new(TcpStream::from_std(self.socket.take().ok_or(std::io::ErrorKind::NotConnected)?)?);
        Ok(self.waits.get_or_init(|| tcp))
    }

    fn socket<T>(&self, f: impl FnOnce(socket2::SockRef) -> T) -> Option<T> {
        if let Some(tcp) = self.waits.get() { return Some(f((&**tcp).into())) }
        let socket = self.socket.take()?;
        let done = f((&socket).into());
        self.socket.set(Some(socket));
        Some(done)
    }

    fn poll_now<T>(&mut self, cx: &mut Context, f: impl FnOnce(&mut std::net::TcpStream) -> std::io::Result<T>) -> Poll<Option<std::io::Result<T>>> {
        let Some(socket) = self.socket.get_mut() else { return Poll::Ready(None) };
        let budget = std::task::ready!(tokio::task::coop::poll_proceed(cx));
        let done = f(socket);
        if matches!(&done, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock) { return Poll::Ready(None) }
        budget.made_progress();
        Poll::Ready(Some(done))
    }

    fn waiting(&mut self) -> std::io::Result<Pin<&mut TcpStream>> {
        self.tcp()?;
        self.waits.get_mut().map(|tcp| Pin::new(&mut **tcp)).ok_or_else(|| std::io::ErrorKind::NotConnected.into())
    }
}

impl AsyncRead for Fresh {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        let unwatched = self.waits.get().is_none();
        let now = std::task::ready!(self.poll_now(cx, |s| std::io::Read::read(s, buf.initialize_unfilled())));
        if unwatched {
            let emptied = now.as_ref().is_none_or(|read| matches!(read, Ok(n) if *n > 0 && *n < buf.remaining()));
            self.emptied = (emptied, crate::clock::tick_msec() as u16);
        }
        if let Some(read) = now { return Poll::Ready(read.map(|n| buf.advance(n))) }
        self.waiting()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Fresh {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let now = self.poll_now(cx, |s| std::io::Write::write(s, buf));
        if let Some(written) = std::task::ready!(now) { return Poll::Ready(written) }
        self.waiting()?.poll_write(cx, buf)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context, bufs: &[IoSlice]) -> Poll<std::io::Result<usize>> {
        let now = self.poll_now(cx, |s| std::io::Write::write_vectored(s, bufs));
        if let Some(written) = std::task::ready!(now) { return Poll::Ready(written) }
        self.waiting()?.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool { true }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context) -> Poll<std::io::Result<()>> { Poll::Ready(Ok(())) }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context) -> Poll<std::io::Result<()>> {
        Poll::Ready(self.socket(|s| s.shutdown(std::net::Shutdown::Write)).unwrap_or_else(|| Err(std::io::ErrorKind::NotConnected.into())))
    }
}

#[derive(Debug)]
pub struct Shared { tcp: TcpStream, client: Arc<Mutex<Stream>>, passed: Arc<OnceLock<Vec<u8>>> }

#[derive(Debug)]
pub enum Body { Parts(Parts), Shared(Arc<Mutex<Stream>>, Arc<OnceLock<Vec<u8>>>) }

impl Body {
    pub fn passed(self, rest: Vec<u8>) {
        if let Body::Shared(client, passed) = self { drop(client); let _ = passed.set(rest); }
    }
}

impl AsyncRead for Body {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Body::Parts(parts) => parts.poll_read(cx, buf),
            Body::Shared(client, _) => match &mut *client.lock().unwrap() {
                Stream::Server(s, _) => Pin::new(&mut **s).poll_read(cx, buf),
                s => Pin::new(s).poll_read(cx, buf),
            },
        }
    }
}

#[derive(Debug)]
pub enum Pipe { Duplex(tokio::io::DuplexStream, Option<Asking>), Answer(Box<Answer>), Reading(Reading) }

type Asking = tokio::sync::oneshot::Sender<()>;

#[derive(Debug)]
pub struct Reading { from: tokio::io::ReadHalf<tokio::io::DuplexStream>, pump: Option<tokio::task::JoinHandle<()>> }

impl Drop for Reading {
    fn drop(&mut self) {
        if let Some(pump) = &self.pump { pump.abort(); }
    }
}

#[derive(Debug)]
pub struct Answer { to: Held, handing: Option<Handing>, asked: Asked, sending: Option<Arc<OnceLock<crate::http::Answering>>>, plain: bool }

#[derive(Debug)]
pub enum Asked { Nothing, Parts(Parts) }

#[derive(Debug)]
pub struct Parts(Arc<Mutex<Queue>>);

#[derive(Debug, Default)]
struct Queue { parts: VecDeque<Vec<u8>>, at: usize, held: usize, most: usize, ended: bool, closed: bool, reader: Option<Waker>, feeder: Option<Waker> }

#[derive(Debug)]
pub struct Feed(Arc<Mutex<Queue>>);

pub fn parts(most: usize) -> (Feed, Parts) {
    let queue = Arc::new(Mutex::new(Queue { most, ..Queue::default() }));
    (Feed(queue.clone()), Parts(queue))
}

impl Feed {
    pub async fn add(&self, part: Vec<u8>) -> bool {
        if part.is_empty() { return true }
        let reader = {
            let mut q = self.0.lock().unwrap();
            if q.closed { return false }
            q.held += part.len();
            q.parts.push_back(part);
            q.reader.take()
        };
        if let Some(reader) = reader { reader.wake(); }
        std::future::poll_fn(|cx| {
            let mut q = self.0.lock().unwrap();
            if q.held <= q.most { return Poll::Ready(true) }
            if q.closed { return Poll::Ready(false) }
            q.feeder = Some(cx.waker().clone());
            Poll::Pending
        }).await
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        let reader = { let mut q = self.0.lock().unwrap(); q.ended = true; q.reader.take() };
        if let Some(reader) = reader { reader.wake(); }
    }
}

impl Parts {
    fn poll_read(&mut self, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        let mut q = self.0.lock().unwrap();
        if q.parts.is_empty() {
            if q.ended { return Poll::Ready(Ok(())) }
            q.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        while buf.remaining() > 0 && let Some(part) = q.parts.front() {
            let n = buf.remaining().min(part.len() - q.at);
            buf.put_slice(&part[q.at..q.at + n]);
            if q.at + n == part.len() { q.parts.pop_front(); q.at = 0; } else { q.at += n; }
            q.held -= n;
        }
        let feeder = if q.held <= q.most { q.feeder.take() } else { None };
        drop(q);
        if let Some(feeder) = feeder { feeder.wake(); }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Parts {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> { Parts::poll_read(self.get_mut(), cx, buf) }
}

impl Drop for Parts {
    fn drop(&mut self) {
        let feeder = { let mut q = self.0.lock().unwrap(); q.closed = true; q.parts.clear(); q.feeder.take() };
        if let Some(feeder) = feeder { feeder.wake(); }
    }
}

#[derive(Debug, Default)]
struct Hold { bytes: Vec<u8>, plain: Option<Plain>, most: usize, wide: usize, head: Option<crate::h2::Answered>, ended: bool, gone: bool, reader: Option<Waker>, writer: Option<Waker>, waiting: Vec<Waker> }

#[derive(Clone, Debug)]
struct Held(Arc<Mutex<Hold>>);

#[derive(Debug)]
pub struct Reads(Held);

pub enum Came { Head(crate::h2::Answered), Bytes(usize), Plain(Plain) }

#[derive(Debug, Default)]
struct Course { sent: usize, passed: usize, end: Option<Result<(), (std::io::Result<usize>, usize)>>, over: bool, waker: Option<Waker> }

#[derive(Debug)]
pub struct Plain { file: crate::ofc::Handle, start: u64, len: u64, at: u64, course: Arc<Mutex<Course>> }

impl PartialEq for Plain {
    fn eq(&self, other: &Plain) -> bool { Arc::ptr_eq(&self.course, &other.course) }
}

pub struct Following(Arc<Mutex<Course>>);

impl Plain {
    pub fn new(file: crate::ofc::Handle, start: u64, len: u64) -> (Plain, Following) {
        let course = Arc::new(Mutex::new(Course::default()));
        (Plain { file, start, len, at: 0, course: course.clone() }, Following(course))
    }

    pub fn left(&self) -> u64 { self.len - self.at }

    pub fn gone(&self) -> bool { Arc::strong_count(&self.course) == 1 }

    pub fn read(&mut self, buf: &mut Vec<u8>, most: usize) -> usize {
        let (want, before) = (self.left().min(most as u64) as usize, buf.len());
        buf.reserve(want);
        let got = crate::http::read_behind(&self.file, buf, want, self.start + self.at);
        let whole = self.took(got, want);
        buf.truncate(before + whole);
        whole
    }

    pub fn read_apart(&mut self, buf: &mut Vec<u8>, most: usize, part: usize, gap: usize) -> usize {
        let (want, before) = (self.left().min(most as u64) as usize, buf.len());
        let got = crate::http::read_apart_behind(&self.file, buf, want, self.start + self.at, (part, gap));
        if !matches!(got, Ok(n) if n == want) { buf.truncate(before); }
        self.took(got, want)
    }

    pub unsafe fn read_to(&mut self, places: &[libc::iovec], want: usize) -> usize {
        let got = unsafe { crate::http::read_to_places(&self.file, places, self.start + self.at) };
        self.took(got, want)
    }

    fn took(&mut self, got: std::io::Result<usize>, want: usize) -> usize {
        let piece = crate::http::PIECE as usize;
        let whole = match got { Ok(n) if n == want => n, Ok(n) => n / piece * piece, Err(_) => 0 };
        self.at += whole as u64;
        if whole == 0 {
            let asked = self.left().min(piece as u64) as usize;
            self.course.lock().unwrap().end = Some(Err((got, asked)));
        }
        whole
    }

    pub fn sent(&self, n: usize, buffer: usize) {
        let mut course = self.course.lock().unwrap();
        course.sent += n;
        course.passed = crate::h2::passed_on(course.sent, buffer).min(self.len as usize);
        if self.at < self.len || course.passed < self.len as usize || course.end.is_some() { return }
        course.end = Some(Ok(()));
        let waker = course.waker.take();
        drop(course);
        if let Some(waker) = waker { waker.wake(); }
    }

    pub fn finish(self) {
        let mut course = self.course.lock().unwrap();
        course.passed = self.len as usize;
        course.end.get_or_insert(Ok(()));
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        let waker = { let mut course = self.course.lock().unwrap(); course.over = true; course.waker.take() };
        if let Some(waker) = waker { waker.wake(); }
    }
}

impl Following {
    pub fn sent(&self) -> usize { self.0.lock().unwrap().sent }

    pub fn passed(&self) -> usize { self.0.lock().unwrap().passed }

    pub fn end(&mut self) -> impl Future<Output = Option<Result<(), (std::io::Result<usize>, usize)>>> + '_ {
        std::future::poll_fn(|cx| {
            let mut course = self.0.lock().unwrap();
            if course.over || matches!(course.end, Some(Ok(()))) { return Poll::Ready(course.end.take()) }
            listen(&mut course.waker, cx);
            Poll::Pending
        })
    }
}

pub fn answer(most: usize, asked: Asked, hands: bool) -> (Reads, Stream) {
    let held = Held(Arc::new(Mutex::new(Hold { most, wide: most, ..Hold::default() })));
    let handing = hands.then(Handing::default);
    (Reads(held.clone()), Stream::Pipe(Pipe::Answer(Box::new(Answer { to: held, handing, asked, sending: None, plain: false }))))
}

fn listen(waits: &mut Option<Waker>, cx: &Context) {
    if waits.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) { *waits = Some(cx.waker().clone()); }
}

impl Reads {
    pub fn next<'a>(&'a mut self, buf: &'a mut Vec<u8>, room: usize) -> impl Future<Output = Came> + 'a {
        std::future::poll_fn(move |cx| self.poll_next(cx, buf, room))
    }

    fn poll_next(&mut self, cx: &mut Context, buf: &mut Vec<u8>, room: usize) -> Poll<Came> {
        let mut hold = self.0.0.lock().unwrap();
        if let Some(head) = hold.head.take() { return Poll::Ready(Came::Head(head)) }
        if hold.bytes.is_empty() && let Some(plain) = hold.plain.take() { return Poll::Ready(Came::Plain(plain)) }
        let n = hold.bytes.len().min(room);
        hold.most = if room - n < hold.wide { hold.wide.min(crate::h2::PIPE) } else { hold.wide };
        if n == 0 {
            if hold.ended && room > 0 {
                recycle(std::mem::take(&mut hold.bytes));
                return Poll::Ready(Came::Bytes(0));
            }
            listen(&mut hold.reader, cx);
            return Poll::Pending;
        }
        if buf.is_empty() && n == hold.bytes.len() { std::mem::swap(buf, &mut hold.bytes); hold.bytes.clear(); } else { buf.extend_from_slice(&hold.bytes[..n]); hold.bytes.drain(..n); }
        let writer = hold.writer.take();
        drop(hold);
        if let Some(writer) = writer { writer.wake(); }
        Poll::Ready(Came::Bytes(n))
    }
}

impl Drop for Reads {
    fn drop(&mut self) {
        let (writer, waiting, plain) = { let mut hold = self.0.0.lock().unwrap(); hold.gone = true; (hold.writer.take(), std::mem::take(&mut hold.waiting), hold.plain.take()) };
        drop(plain);
        writer.into_iter().chain(waiting).for_each(Waker::wake);
    }
}

impl Held {
    fn gone(&self) -> impl Future<Output = ()> {
        std::future::poll_fn(|cx| {
            let mut hold = self.0.lock().unwrap();
            if hold.gone { return Poll::Ready(()) }
            if !hold.waiting.iter().any(|w| w.will_wake(cx.waker())) { hold.waiting.push(cx.waker().clone()); }
            Poll::Pending
        })
    }

    fn end(&self) {
        let reader = { let mut hold = self.0.lock().unwrap(); hold.ended = true; hold.reader.take() };
        if let Some(reader) = reader { reader.wake(); }
    }
}

impl Drop for Answer {
    fn drop(&mut self) { self.to.end(); }
}

impl Answer {
    fn poll_write(&mut self, cx: &mut Context, bufs: &[IoSlice]) -> Poll<std::io::Result<usize>> {
        let mut hold = self.to.0.lock().unwrap();
        if hold.gone || hold.ended { return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())) }
        let given = self.handing.as_mut().and_then(|h| h.head.as_mut());
        let whole: usize = bufs.iter().map(|b| b.len()).sum();
        let taken = given.as_ref().map_or(0, |(_, left)| whole.min(*left));
        let room = hold.most.saturating_sub(hold.bytes.len());
        if room == 0 && taken == 0 {
            listen(&mut hold.writer, cx);
            return Poll::Pending;
        }
        let (mut skip, wrote) = (taken, room.min(whole - taken));
        let mut left = wrote;
        if wrote > 0 && hold.bytes.capacity() == 0 { hold.bytes = buffer(); }
        hold.bytes.reserve(wrote);
        for buf in bufs {
            let part = &buf[skip.min(buf.len())..];
            skip -= buf.len() - part.len();
            let part = &part[..part.len().min(left)];
            hold.bytes.extend_from_slice(part);
            left -= part.len();
        }
        if let Some((_, left)) = given {
            *left -= taken;
            if *left == 0 { hold.head = self.handing.take().and_then(|h| h.head).map(|h| h.0); }
        }
        let reader = if wrote > 0 || hold.head.is_some() { hold.reader.take() } else { None };
        drop(hold);
        if let Some(reader) = reader { reader.wake(); }
        Poll::Ready(Ok(taken + wrote))
    }
}

#[derive(Default)]
pub struct Bell(std::cell::Cell<Option<Waker>>);

impl Bell {
    pub fn ring(&self) {
        if let Some(waker) = self.0.take() { waker.wake(); }
    }

    pub fn until(&self, ready: impl Fn() -> bool) -> impl Future<Output = ()> {
        std::future::poll_fn(move |cx| {
            if ready() { return Poll::Ready(()) }
            let mut waits = self.0.take();
            listen(&mut waits, cx);
            self.0.set(waits);
            Poll::Pending
        })
    }
}

#[derive(Debug, Default)]
pub struct Handing { pub head: Option<(crate::h2::Answered, usize)> }

impl From<tokio::io::DuplexStream> for Pipe {
    fn from(end: tokio::io::DuplexStream) -> Pipe { Pipe::Duplex(end, None) }
}

impl AsyncRead for Pipe {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Pipe::Duplex(end, _) => Pin::new(end).poll_read(cx, buf),
            Pipe::Reading(half) => Pin::new(&mut half.from).poll_read(cx, buf),
            Pipe::Answer(answer) => match &mut answer.asked { Asked::Nothing => Poll::Ready(Ok(())), Asked::Parts(parts) => parts.poll_read(cx, buf) },
        }
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, bufs: &[IoSlice]) -> Poll<std::io::Result<usize>> {
        match self.get_mut() { Pipe::Duplex(end, _) => Pin::new(end).poll_write_vectored(cx, bufs), Pipe::Answer(answer) => answer.poll_write(cx, bufs), Pipe::Reading(_) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())) }
    }

    fn is_write_vectored(&self) -> bool { true }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context) -> Poll<std::io::Result<()>> { Poll::Ready(Ok(())) }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        match self.get_mut() { Pipe::Duplex(end, _) => Pin::new(end).poll_shutdown(cx), Pipe::Answer(answer) => { answer.to.end(); Poll::Ready(Ok(())) } Pipe::Reading(_) => Poll::Ready(Ok(())) }
    }
}

impl Stream {
    pub fn take_parts(&mut self) -> Option<Parts> {
        let Stream::Pipe(Pipe::Answer(a)) = self else { return None };
        match std::mem::replace(&mut a.asked, Asked::Nothing) { Asked::Parts(parts) => Some(parts), Asked::Nothing => None }
    }

    pub fn share(&mut self) -> Option<Body> {
        if let Some(parts) = self.take_parts() { return Some(Body::Parts(parts)) }
        let (Stream::Tcp(_) | Stream::Fresh(_) | Stream::Server(..) | Stream::Ktls(_)) = self else { return None };
        let tcp = TcpStream::from_std(self.socket(|s| s.try_clone())?.ok()?.into()).ok()?;
        let shared = Arc::new(Mutex::new(std::mem::replace(self, Stream::Pipe(tokio::io::duplex(1).0.into()))));
        let passed = Arc::new(OnceLock::new());
        *self = Stream::Shared(Box::new(Shared { tcp, client: shared.clone(), passed: passed.clone() }));
        Some(Body::Shared(shared, passed))
    }

    pub fn take_back(&mut self, body: Body) {
        match body {
            Body::Parts(parts) => if let Stream::Pipe(Pipe::Answer(a)) = self { a.asked = Asked::Parts(parts); },
            body => { body.passed(Vec::new()); self.unshare(); }
        }
    }

    pub fn unshare(&mut self) -> Option<Vec<u8>> {
        let Stream::Shared(s) = self else { return None };
        let rest = s.passed.get()?.clone();
        let Stream::Shared(s) = std::mem::replace(self, Stream::Pipe(tokio::io::duplex(1).0.into())) else { return None };
        *self = Arc::into_inner(s.client)?.into_inner().ok()?;
        Some(rest)
    }

    pub fn split_off(&mut self) -> Option<(tokio::io::WriteHalf<tokio::io::DuplexStream>, Option<Asking>)> {
        let Stream::Pipe(pipe @ Pipe::Duplex(..)) = self else { return None };
        let Pipe::Duplex(end, asking) = std::mem::replace(pipe, tokio::io::duplex(1).0.into()) else { return None };
        let (from, to) = tokio::io::split(end);
        *pipe = Pipe::Reading(Reading { from, pump: None });
        Some((to, asking))
    }

    pub fn pumped(&mut self, pump: tokio::task::JoinHandle<()>) {
        if let Stream::Pipe(Pipe::Reading(half)) = self { half.pump = Some(pump); }
    }

    pub fn handing(&mut self) -> Option<&mut Option<Handing>> {
        match self { Stream::Pipe(Pipe::Answer(a)) => Some(&mut a.handing).filter(|h| h.is_some()), _ => None }
    }

    pub fn takes_plain(&self) -> bool {
        matches!(self, Stream::Pipe(Pipe::Answer(a)) if a.plain || a.sending.is_some())
    }

    pub fn take_plain(&mut self) {
        if let Stream::Pipe(Pipe::Answer(a)) = self { a.plain = true; }
    }

    pub fn give(&self, plain: Plain) {
        let Stream::Pipe(Pipe::Answer(a)) = self else { return };
        let mut hold = a.to.0.lock().unwrap();
        if hold.gone || hold.ended { return }
        hold.plain = Some(plain);
        let reader = hold.reader.take();
        drop(hold);
        if let Some(reader) = reader { reader.wake(); }
    }

    pub fn tell_sending(&mut self, to: Option<Arc<OnceLock<crate::http::Answering>>>) {
        if let Stream::Pipe(Pipe::Answer(a)) = self { a.sending = to; }
    }

    pub fn paced(&self) {
        if let Stream::Pipe(Pipe::Answer(a)) = self {
            let mut hold = a.to.0.lock().unwrap();
            hold.wide = hold.wide.min(crate::h2::PIPE);
            hold.most = hold.most.min(hold.wide);
        }
    }

    pub fn sending(&self, how: impl FnOnce() -> crate::http::Answering) {
        if let Stream::Pipe(Pipe::Answer(a)) = self && let Some(to) = &a.sending { let _ = to.set(how()); }
    }

    pub fn tcp(&self) -> Option<&TcpStream> {
        match self { Stream::Tcp(s) => Some(s), Stream::Fresh(s) => s.tcp().ok(), Stream::Server(s, _) => Some(s.get_ref().0.tcp()), Stream::Client(s) => Some(s.get_ref().0), Stream::Ktls(s) => Some(s.tcp()), Stream::Unbuffered(s) => Some(s.tcp()), Stream::Shared(s) => Some(&s.tcp), Stream::Pipe(_) | Stream::Fastcgi(_) | Stream::Memcached(_) | Stream::Http2(_) => None }
    }

    pub fn socket<T>(&self, f: impl FnOnce(socket2::SockRef) -> T) -> Option<T> {
        match self { Stream::Fresh(s) => s.socket(f), s => s.tcp().map(|tcp| f(tcp.into())) }
    }

    pub fn is_plain(&self) -> bool { matches!(self, Stream::Tcp(_) | Stream::Fresh(_)) }

    fn unwatched_gone(&self) -> bool {
        use std::os::fd::AsRawFd;
        matches!(self, Stream::Fresh(s) if s.waits.get().is_none() && s.socket(|s| hung_up(s.as_raw_fd())).unwrap_or(true))
    }

    pub fn buffered(&self) -> bool {
        match self { Stream::Server(s, _) => s.get_ref().1.wants_write(), Stream::Client(s) => s.get_ref().1.wants_write(), Stream::Ktls(s) => s.blocked(), Stream::Unbuffered(s) => s.wants_write(), Stream::Shared(s) => s.client.lock().unwrap().buffered(), Stream::Tcp(_) | Stream::Fresh(_) | Stream::Pipe(_) | Stream::Fastcgi(_) | Stream::Memcached(_) | Stream::Http2(_) => false }
    }

    pub fn drained(&mut self) -> bool {
        let state = match self {
            Stream::Tcp(_) | Stream::Fresh(_) | Stream::Pipe(_) | Stream::Fastcgi(_) | Stream::Memcached(_) | Stream::Http2(_) => return true,
            Stream::Ktls(s) => return s.drained(),
            Stream::Unbuffered(s) => return s.drained(),
            Stream::Shared(s) => return s.client.lock().unwrap().drained(),
            Stream::Server(s, _) => s.get_mut().1.process_new_packets(),
            Stream::Client(s) => s.get_mut().1.process_new_packets(),
        };
        state.is_ok_and(|s| s.plaintext_bytes_to_read() == 0 && !s.peer_has_closed())
    }

    pub fn waiting(&mut self) -> bool {
        let peek = |socket: socket2::SockRef| socket.peek(&mut [std::mem::MaybeUninit::uninit()]);
        if let Stream::Fresh(s) = self && (!s.emptied.0 || s.waits.get().is_none()) {
            return s.emptied != (true, crate::clock::tick_msec() as u16) && matches!(s.socket(peek), Some(Ok(1..)))
        }
        !self.drained() || self.tcp().is_some_and(|tcp| matches!(tcp.try_io(tokio::io::Interest::READABLE, || peek(tcp.into())), Ok(1..)))
    }

    fn most(&self) -> usize {
        match self { Stream::Server(_, Some(most)) => *most, _ => usize::MAX }
    }

    pub fn close(&self) {
        self.socket(|s| s.shutdown(std::net::Shutdown::Both));
    }
}

macro_rules! each {
    ($self:ident, $s:ident => $e:expr) => {
        match $self.get_mut() { Stream::Tcp($s) => $e, Stream::Fresh($s) => $e, Stream::Server($s, _) => $e, Stream::Client($s) => $e, Stream::Ktls($s) => $e, Stream::Unbuffered($s) => $e, Stream::Pipe($s) => $e, Stream::Shared(shared) => { let $s = &mut *shared.client.lock().unwrap(); $e } Stream::Fastcgi(_) | Stream::Memcached(_) | Stream::Http2(_) => Poll::Ready(Err(std::io::ErrorKind::Unsupported.into())) }
    };
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let read = match this { Stream::Tcp(s) => Pin::new(s).poll_read(cx, buf), Stream::Fresh(s) => Pin::new(s).poll_read(cx, buf), Stream::Server(s, _) => Pin::new(&mut **s).poll_read(cx, buf), Stream::Client(s) => Pin::new(&mut **s).poll_read(cx, buf), Stream::Ktls(s) => Pin::new(&mut **s).poll_read(cx, buf), Stream::Unbuffered(s) => Pin::new(&mut **s).poll_read(cx, buf), Stream::Pipe(s) => Pin::new(s).poll_read(cx, buf), Stream::Fastcgi(s) => s.poll_read(cx, buf), Stream::Memcached(s) => s.poll_read(cx, buf), Stream::Http2(s) => s.poll_read(cx, buf), Stream::Shared(s) => Pin::new(&mut *s.client.lock().unwrap()).poll_read(cx, buf) };
        let wants = match this { Stream::Tcp(_) | Stream::Fresh(_) | Stream::Pipe(_) | Stream::Fastcgi(_) | Stream::Memcached(_) | Stream::Http2(_) | Stream::Ktls(_) | Stream::Unbuffered(_) | Stream::Shared(..) => false, Stream::Server(s, _) => s.get_ref().1.wants_write(), Stream::Client(s) => s.get_ref().1.wants_write() };
        if wants { let _ = Pin::new(&mut *this).poll_flush(cx); }
        match read {
            Poll::Ready(Err(e)) if matches!(this, Stream::Client(_)) && e.kind() == std::io::ErrorKind::UnexpectedEof => Poll::Ready(Ok(())),
            read => read,
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let buf = &buf[..buf.len().min(self.most())];
        if let Stream::Http2(s) = &mut *self { return Poll::Ready(s.write(buf)) }
        each!(self, s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, bufs: &[IoSlice]) -> Poll<std::io::Result<usize>> {
        #[cfg(test)]
        WRITES.set(WRITES.get() + 1);
        if self.most() < usize::MAX || matches!(*self, Stream::Http2(_)) { return self.poll_write(cx, bufs.iter().find(|b| !b.is_empty()).map_or(&[][..], |b| &**b)) }
        each!(self, s => Pin::new(s).poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        match self { Stream::Tcp(s) => s.is_write_vectored(), Stream::Fresh(s) => s.is_write_vectored(), Stream::Server(s, most) => most.is_none() && s.is_write_vectored(), Stream::Client(s) => s.is_write_vectored(), Stream::Ktls(s) => s.is_write_vectored(), Stream::Unbuffered(s) => s.is_write_vectored(), Stream::Pipe(s) => s.is_write_vectored(), Stream::Shared(s) => s.client.lock().unwrap().is_write_vectored(), Stream::Fastcgi(_) | Stream::Memcached(_) | Stream::Http2(_) => false }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        if let Stream::Http2(_) | Stream::Pipe(_) = &*self { return Poll::Ready(Ok(())) }
        each!(self, s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        if let Stream::Http2(s) = &mut *self { s.shutdown(); return Poll::Ready(Ok(())) }
        each!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

pub async fn within<F: Future>(time: Option<Duration>, f: F) -> Option<F::Output> {
    until(|| time.and_then(|t| Instant::now().checked_add(t)), f).await
}

pub async fn until<F: Future>(deadline: impl Fn() -> Option<Instant>, f: F) -> Option<F::Output> {
    let (mut f, mut sleep) = (std::pin::pin!(f), std::pin::pin!(None));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = f.as_mut().poll(cx) { return Poll::Ready(Some(out)) }
        if sleep.is_none() { sleep.set(deadline().map(|d| tokio::time::sleep_until(d.into()))); }
        sleep.as_mut().as_pin_mut().map_or(Poll::Pending, |s| s.poll(cx).map(|()| None))
    }).await
}

#[derive(Debug, Default)]
pub struct Timer {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    wakes: Option<Waker>,
}

impl Timer {
    fn poll_at(&mut self, at: tokio::time::Instant, cx: &mut Context) -> Poll<()> {
        let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        let (set, elapsed) = (sleep.deadline(), sleep.is_elapsed());
        let wakes = self.wakes.as_ref().is_some_and(|w| w.will_wake(cx.waker()));
        if wakes && elapsed && set >= at { return Poll::Ready(()) }
        if wakes && !elapsed && set <= at { return Poll::Pending }
        if set != at { sleep.as_mut().reset(at); }
        if !tokio::task::coop::has_budget_remaining() { self.wakes = None } else if !wakes { self.wakes = Some(cx.waker().clone()) }
        sleep.as_mut().poll(cx)
    }
}

pub async fn reset_until<F: Future>(timer: &mut Timer, deadline: impl Fn() -> Option<Instant>, f: F) -> Option<F::Output> {
    let (mut f, mut at) = (std::pin::pin!(f), None);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = f.as_mut().poll(cx) { return Poll::Ready(Some(out)) }
        match *at.get_or_insert_with(|| deadline().map(Into::into)) { Some(at) => timer.poll_at(at, cx).map(|()| None), None => Poll::Pending }
    }).await
}

pub async fn read_into<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, time: Option<Duration>) -> usize {
    until(|| time.and_then(|t| Instant::now().checked_add(t)), lend(s, buf, usize::MAX)).await.and_then(Result::ok).unwrap_or(0)
}

thread_local! { static DROPPED: RefCell<Box<[std::mem::MaybeUninit<u8>]>> = RefCell::new(Box::new_uninit_slice(65536)); }

pub fn poll_past<S: AsyncRead + Unpin, T>(s: &mut S, cx: &mut Context<'_>, max: usize, take: impl FnOnce(&[u8]) -> T) -> Poll<Option<T>> {
    DROPPED.with_borrow_mut(|buf| {
        let room = buf.len().min(max.max(1));
        let mut buf = ReadBuf::uninit(&mut buf[..room]);
        Pin::new(s).poll_read(cx, &mut buf).map(|got| got.ok().filter(|()| !buf.filled().is_empty()).map(|()| take(buf.filled())))
    })
}

pub async fn read_until<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, max: usize, timer: &mut Timer, deadline: impl Fn() -> Option<Instant>) -> std::io::Result<usize> {
    reset_until(timer, deadline, lend(s, buf, max.max(1))).await.unwrap_or_else(|| Err(std::io::ErrorKind::TimedOut.into()))
}

pub fn read_ready<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, max: usize) -> usize {
    match std::pin::pin!(lend(s, buf, max.max(1))).poll(&mut Context::from_waker(std::task::Waker::noop())) {
        Poll::Ready(Ok(n)) => n,
        _ => 0,
    }
}

pub fn lend<'a, S: AsyncRead + Unpin>(s: &'a mut S, buf: &'a mut Vec<u8>, max: usize) -> impl Future<Output = std::io::Result<usize>> + 'a {
    std::future::poll_fn(move |cx| {
        let lent = buf.capacity() == 0;
        if lent { *buf = buffer_of(max.min(4096)); }
        buf.reserve(max.min(4096));
        let spare = buf.spare_capacity_mut();
        let room = spare.len().min(max);
        let mut spare = ReadBuf::uninit(&mut spare[..room]);
        let read = Pin::new(&mut *s).poll_read(cx, &mut spare).map_ok(|()| spare.filled().len());
        if let Poll::Ready(Ok(n)) = read { unsafe { buf.set_len(buf.len() + n) } }
        if lent && read.is_pending() { recycle(std::mem::take(buf)); }
        read
    })
}

pub async fn at_once<F: Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    std::future::poll_fn(|cx| Poll::Ready(match f.as_mut().poll(cx) { Poll::Ready(out) => Some(out), Poll::Pending => None })).await
}

pub async fn read_more<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, max: usize) -> std::io::Result<usize> {
    buf.reserve(max);
    let mut spare = ReadBuf::uninit(&mut buf.spare_capacity_mut()[..max]);
    std::future::poll_fn(|cx| Pin::new(&mut *s).poll_read(cx, &mut spare)).await?;
    let n = spare.filled().len();
    unsafe { buf.set_len(buf.len() + n) };
    Ok(n)
}

pub async fn read_arrived<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, max: usize) -> std::io::Result<usize> {
    std::future::poll_fn(|cx| {
        *buf = body_buffer();
        buf.reserve(max);
        let mut spare = ReadBuf::uninit(&mut buf.spare_capacity_mut()[..max]);
        let read = Pin::new(&mut *s).poll_read(cx, &mut spare).map_ok(|()| spare.filled().len());
        match read { Poll::Ready(Ok(n)) => unsafe { buf.set_len(n) }, _ => recycle_body(std::mem::take(buf)) }
        read
    }).await
}

pub async fn read_more_within<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, max: usize, time: Duration) -> usize {
    let room = max.saturating_sub(buf.len());
    if room == 0 { return 0 }
    within(Some(time), read_more(s, buf, room)).await.and_then(Result::ok).unwrap_or(0)
}

thread_local! {
    static SPARE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static BODIES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) }
}

const BODY: usize = 68 << 10;
const SPARE_BODIES: usize = 8;
const SPARE_BUFFERS: usize = 16;

pub fn body_buffer() -> Vec<u8> {
    BODIES.with_borrow_mut(Vec::pop).unwrap_or_else(buffer)
}

pub fn recycle_body(mut buf: Vec<u8>) {
    if buf.capacity() <= 16384 { return recycle(buf) }
    if buf.capacity() > BODY { return }
    buf.clear();
    BODIES.with_borrow_mut(|spare| if spare.len() < SPARE_BODIES {
        buf.reserve_exact(BODY);
        spare.push(buf);
    });
}

pub fn buffer() -> Vec<u8> {
    SPARE.with_borrow_mut(Vec::pop).unwrap_or_default()
}

fn buffer_of(room: usize) -> Vec<u8> {
    let large = SPARE.with_borrow_mut(|spare| {
        let at = spare.iter().rposition(|b| b.capacity() >= room);
        if at.is_none() && spare.len() == SPARE_BUFFERS { spare.pop(); }
        at.map(|i| spare.swap_remove(i))
    });
    large.unwrap_or_else(|| Vec::with_capacity(room))
}

pub fn recycle(mut buf: Vec<u8>) {
    buf.clear();
    SPARE.with_borrow_mut(|spare| if (1..=16384).contains(&buf.capacity()) && spare.len() < SPARE_BUFFERS { spare.push(buf) });
}

pub async fn write_all<S: AsyncWrite + Unpin>(s: &mut S, data: &[u8], time: Option<Duration>) -> bool {
    write_vectored(s, &mut [IoSlice::new(data)], time).await
}

pub async fn write_vectored<S: AsyncWrite + Unpin>(s: &mut S, mut bufs: &mut [IoSlice<'_>], time: Option<Duration>) -> bool {
    loop {
        IoSlice::advance_slices(&mut bufs, 0);
        if bufs.is_empty() { break }
        let Some(n) = write_once(s, bufs, time).await else { return false };
        IoSlice::advance_slices(&mut bufs, n);
    }
    matches!(within(time, s.flush()).await, Some(Ok(())))
}

pub async fn write_once<S: AsyncWrite + Unpin>(s: &mut S, bufs: &[IoSlice<'_>], time: Option<Duration>) -> Option<usize> {
    match within(time, s.write_vectored(bufs)).await {
        Some(Ok(0)) | None => None,
        Some(Ok(n)) => Some(n),
        Some(Err(e)) => (e.kind() == std::io::ErrorKind::Interrupted).then_some(0),
    }
}

pub fn sendfile(tcp: &TcpStream, file: &std::fs::File, at: u64, n: usize) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    let mut at = at as libc::off_t;
    tcp.try_io(tokio::io::Interest::WRITABLE, || {
        match unsafe { libc::sendfile(tcp.as_raw_fd(), file.as_raw_fd(), &mut at, n) } {
            -1 => Err(std::io::Error::last_os_error()),
            n => Ok(n as usize),
        }
    })
}

pub trait Flush {
    fn needs_flush(&self) -> bool;
}

impl Flush for Stream {
    fn needs_flush(&self) -> bool { !matches!(self, Stream::Tcp(_) | Stream::Fresh(_) | Stream::Ktls(_)) }
}

impl Flush for Writing<'_, '_> {
    fn needs_flush(&self) -> bool { self.0.borrow().needs_flush() }
}

pub struct Writing<'a, 'b>(pub &'a RefCell<&'b mut Stream>);

impl AsyncWrite for Writing<'_, '_> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut **self.0.borrow_mut()).poll_write(cx, buf)
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, bufs: &[IoSlice]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut **self.0.borrow_mut()).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.borrow().is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        Pin::new(&mut **self.0.borrow_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        Pin::new(&mut **self.0.borrow_mut()).poll_shutdown(cx)
    }
}

impl AsyncRead for Writing<'_, '_> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        Pin::new(&mut **self.0.borrow_mut()).poll_read(cx, buf)
    }
}

impl Writing<'_, '_> {
    pub async fn gone(&self) {
        use std::os::fd::AsRawFd;
        let held = match &**self.0.borrow() { Stream::Pipe(Pipe::Answer(answer)) => Some(answer.to.clone()), _ => None };
        if let Some(held) = held { return held.gone().await }
        if self.0.borrow().unwatched_gone() { return }
        loop {
            let readable = |cx: &mut Context| self.0.borrow().tcp().map_or(Poll::Pending, |tcp| tcp.poll_read_ready(cx));
            if std::future::poll_fn(readable).await.is_err() { return }
            let fd = self.0.borrow().tcp().map(|tcp| tcp.as_raw_fd());
            if fd.is_none_or(hung_up) { return }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn hung_up(fd: std::os::fd::RawFd) -> bool {
    let mut fd = libc::pollfd { fd, events: libc::POLLRDHUP, revents: 0 };
    unsafe { libc::poll(&mut fd, 1, 0) != 0 }
}

pub async fn closed(tcp: &TcpStream) {
    use std::os::fd::AsRawFd;
    loop {
        if std::future::poll_fn(|cx| tcp.poll_read_ready(cx)).await.is_err() { return }
        if hung_up(tcp.as_raw_fd()) { return }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn gone(client: &Stream) {
    match client {
        Stream::Pipe(Pipe::Answer(answer)) => answer.to.gone().await,
        Stream::Pipe(Pipe::Duplex(..) | Pipe::Reading(_)) => std::future::pending().await,
        _ if client.unwatched_gone() => {}
        _ => if let Some(tcp) = client.tcp() { closed(tcp).await },
    }
}

pub async fn unless_closed<F: Future>(client: &Stream, f: F) -> Option<F::Output> {
    tokio::select! { biased; out = f => Some(out), () = gone(client) => None }
}

#[cfg(test)]
thread_local! { pub static WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) } }

#[cfg(test)]
pub fn block_on<F: Future>(f: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    crate::clock::block_on(&rt, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn asked(asked: Asked) -> Stream { answer(1, asked, false).1 }

    async fn read_until<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>, max: usize, timer: &mut Timer, deadline: impl Fn() -> Option<Instant>) -> usize {
        super::read_until(s, buf, max, timer, deadline).await.unwrap_or(0)
    }

    #[test]
    fn a_read_takes_a_spare_buffer_that_is_large_enough() {
        let spare = || SPARE.with_borrow(|s| s.iter().map(Vec::capacity).collect::<Vec<_>>());
        SPARE.with_borrow_mut(Vec::clear);
        for size in [100, 5000, 200] { recycle(Vec::with_capacity(size)); }
        assert_eq!((buffer_of(4096).capacity(), spare()), (5000, vec![100, 200]));
        assert_eq!((buffer_of(4096).capacity(), spare()), (4096, vec![100, 200]));
        for _ in 0..SPARE_BUFFERS { recycle(Vec::with_capacity(100)); }
        let read = buffer_of(4096);
        recycle(read);
        assert_eq!((buffer_of(4096).capacity(), spare().len()), (4096, SPARE_BUFFERS - 1));
        SPARE.with_borrow_mut(Vec::clear);
    }

    #[test]
    fn an_answer_is_held_up_to_its_most_and_ends_with_either_side() {
        block_on(async {
            let (mut reads, mut s) = answer(4, Asked::Nothing, false);
            let mut got = Vec::new();
            assert!(at_once(reads.next(&mut got, 9)).await.is_none());
            assert_eq!(s.write_vectored(&[IoSlice::new(b"ab"), IoSlice::new(b"cde")]).await.unwrap(), 4);
            assert!(at_once(s.write(b"e")).await.is_none() && at_once(reads.next(&mut got, 0)).await.is_none());
            assert!(matches!(at_once(reads.next(&mut got, 3)).await, Some(Came::Bytes(3))) && got == b"abc");
            assert_eq!(s.write(b"ef").await.unwrap(), 2);
            assert!(matches!(at_once(reads.next(&mut got, 9)).await, Some(Came::Bytes(3))) && got == b"abcdef");
            let (wrote, came) = tokio::join!(write_all(&mut s, b"0123456789", None), async {
                let mut all = Vec::new();
                while all.len() < 10 { got.clear(); reads.next(&mut got, 9).await; all.append(&mut got); }
                all
            });
            assert!(wrote && came == b"0123456789");
            assert_eq!(s.write(b"z").await.unwrap(), 1);
            assert!(at_once(gone(&s)).await.is_none());
            drop(s);
            got.clear();
            assert!(matches!(reads.next(&mut got, 9).await, Came::Bytes(1)) && got == b"z");
            assert!(matches!(reads.next(&mut got, 9).await, Came::Bytes(0)));
            let (mut reads, mut s) = answer(4, Asked::Nothing, false);
            s.shutdown().await.unwrap();
            assert!(matches!(reads.next(&mut got, 9).await, Came::Bytes(0)) && s.write(b"a").await.is_err());
        });
    }

    #[test]
    fn a_wide_stream_is_narrow_while_its_reader_has_no_room_or_its_writer_is_paced() {
        block_on(async {
            let (small, wide, data) = (crate::h2::PIPE, 2 * crate::h2::PIPE, vec![b'x'; 1 << 18]);
            let (mut reads, mut s) = answer(wide, Asked::Nothing, false);
            let mut got = Vec::new();
            assert_eq!(s.write(&data).await.unwrap(), wide);
            assert!(matches!(reads.next(&mut got, wide).await, Came::Bytes(n) if n == wide));
            assert_eq!(s.write(&data).await.unwrap(), small);
            assert!(at_once(reads.next(&mut got, 0)).await.is_none() && at_once(s.write(&data)).await.is_none());
            assert!(matches!(reads.next(&mut got, 2 * wide).await, Came::Bytes(n) if n == small));
            assert_eq!(s.write(&data).await.unwrap(), wide);
            assert!(at_once(reads.next(&mut got, 0)).await.is_none() && at_once(s.write(&data)).await.is_none());
            s.paced();
            assert!(matches!(reads.next(&mut got, 2 * wide).await, Came::Bytes(n) if n == wide));
            assert_eq!(s.write(&data).await.unwrap(), small);
        });
    }

    #[test]
    fn a_reader_that_goes_fails_the_write_that_waits_and_is_seen() {
        block_on(async {
            let (reads, mut s) = answer(1, Asked::Nothing, false);
            let (wrote, ()) = tokio::join!(write_all(&mut s, b"ab", None), async { drop(reads) });
            assert!(!wrote);
            assert_eq!(s.write(b"a").await.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
            assert!(unless_closed(&s, std::future::pending::<()>()).await.is_none());
            let (reads, s) = answer(1, Asked::Nothing, false);
            assert!(tokio::join!(unless_closed(&s, std::future::pending::<()>()), async { drop(reads) }).0.is_none());
        });
    }

    #[test]
    fn parts_are_read_in_order_and_let_go_once_they_fit() {
        block_on(async {
            assert_eq!(asked(Asked::Nothing).read(&mut [0; 4]).await.unwrap(), 0);
            let (feed, parts) = parts(4);
            let mut s = asked(Asked::Parts(parts));
            let mut buf = [0; 3];
            assert!(at_once(s.read(&mut buf)).await.is_none());
            assert!(feed.add(b"ab".to_vec()).await && feed.add(Vec::new()).await && feed.add(b"cd".to_vec()).await);
            let mut over = Box::pin(feed.add(b"efgh".to_vec()));
            assert!(at_once(over.as_mut()).await.is_none());
            assert_eq!((s.read(&mut buf).await.unwrap(), &buf), (3, b"abc"));
            assert!(at_once(over.as_mut()).await.is_none());
            assert_eq!((s.read(&mut buf[..1]).await.unwrap(), buf[0]), (1, b'd'));
            assert!(over.as_mut().await);
            drop(over);
            drop(feed);
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"efgh");
        });
    }

    #[test]
    fn parts_nobody_reads_any_more_are_refused() {
        block_on(async {
            let (feed, parts) = parts(1);
            let s = asked(Asked::Parts(parts));
            let (added, ()) = tokio::join!(feed.add(b"ab".to_vec()), async { drop(s) });
            assert!(!added && feed.add(Vec::new()).await && !feed.add(b"a".to_vec()).await);
        });
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (l.accept().await.unwrap().0, other)
    }

    #[test]
    fn writes_slices_in_order_and_reads_with_a_timeout() {
        block_on(async {
            let (s, mut other) = pair().await;
            let mut s = Stream::Tcp(s);
            assert!(format!("{s:?}").starts_with("Tcp("));
            assert!(write_vectored(&mut s, &mut [IoSlice::new(b"ab"), IoSlice::new(b""), IoSlice::new(b"cd")], None).await);
            assert!(write_all(&mut s, b"e", Some(Duration::from_secs(1))).await);
            let mut got = vec![0u8; 5];
            other.read_exact(&mut got).await.unwrap();
            assert_eq!(got, b"abcde");
            let mut buf = Vec::new();
            assert_eq!(read_into(&mut s, &mut buf, Some(Duration::from_millis(50))).await, 0);
            other.write_all(b"x").await.unwrap();
            assert_eq!((read_into(&mut s, &mut buf, None).await, buf.as_slice()), (1, &b"x"[..]));
            buf.clear();
            assert!(at_once(read_more(&mut s, &mut buf, 1)).await.is_none());
            other.write_all(b"y").await.unwrap();
            s.tcp().unwrap().readable().await.unwrap();
            assert!(matches!(at_once(read_more(&mut s, &mut buf, 1)).await, Some(Ok(1))) && buf == b"y");
            assert_eq!(within(Some(Duration::from_millis(10)), std::future::pending::<()>()).await, None);
            let data = vec![b'x'; 1 << 24];
            assert!(matches!(write_once(&mut s, &[IoSlice::new(&data)], None).await, Some(n) if (1..data.len()).contains(&n)));
            assert!(!write_vectored(&mut s, &mut [IoSlice::new(&data)], Some(Duration::from_millis(50))).await);
        });
    }

    #[test]
    fn sends_files() {
        block_on(async {
            let (s, mut other) = pair().await;
            let path = std::env::temp_dir().join(format!("twinx-sendfile-{}", std::process::id()));
            std::fs::write(&path, b"abcdefgh").unwrap();
            let file = std::fs::File::open(&path).unwrap();
            s.writable().await.unwrap();
            assert_eq!([sendfile(&s, &file, 2, 3).unwrap(), sendfile(&s, &file, 6, 10).unwrap(), sendfile(&s, &file, 8, 1).unwrap()], [3, 2, 0]);
            let mut got = [0; 5];
            other.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"cdegh");
            std::fs::write(&path, vec![b'x'; 1 << 24]).unwrap();
            while sendfile(&s, &file, 0, 1 << 24).is_ok() {}
            assert_eq!(sendfile(&s, &file, 0, 1).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            drop(other);
            s.writable().await.unwrap();
            assert!(sendfile(&s, &file, 0, 1).is_err());
            std::fs::remove_file(path).unwrap();
        });
    }

    #[test]
    fn lends_buffers() {
        block_on(async {
            let (s, mut other) = pair().await;
            let (mut s, mut buf) = (Stream::Tcp(s), Vec::new());
            assert_eq!(read_into(&mut s, &mut buf, Some(Duration::from_millis(10))).await, 0);
            assert_eq!(buf.capacity(), 0);
            let lent = buffer();
            assert!(lent.is_empty() && lent.capacity() >= 4096);
            recycle(lent);
            other.write_all(b"x").await.unwrap();
            assert_eq!(read_into(&mut s, &mut buf, None).await, 1);
            assert_eq!((buf.as_slice(), buffer().capacity()), (&b"x"[..], 0));
            recycle(Vec::with_capacity(1 << 20));
            assert_eq!(buffer().capacity(), 0);
        });
    }

    #[test]
    fn a_read_that_waits_holds_no_buffer() {
        block_on(async {
            let (mut s, mut other) = tokio::io::duplex(1 << 20);
            let mut buf = Vec::new();
            recycle_body(Vec::with_capacity(BODY));
            {
                let mut read = std::pin::pin!(read_arrived(&mut s, &mut buf, 65536));
                assert!(at_once(read.as_mut()).await.is_none());
                assert_eq!(BODIES.with_borrow(Vec::len), 1);
                other.write_all(&[b'x'; 70000]).await.unwrap();
                assert_eq!(read.await.unwrap(), 65536);
            }
            assert_eq!(buf, [b'x'; 65536]);
            assert_eq!(read_arrived(&mut s, &mut buf, 65536).await.unwrap(), 70000 - 65536);
            drop(other);
            assert_eq!(read_arrived(&mut s, &mut buf, 65536).await.unwrap(), 0);
        });
    }

    #[test]
    fn keeps_a_few_body_buffers() {
        for _ in 0..SPARE_BODIES + 4 { recycle_body(vec![b'x'; 40000]); }
        recycle_body(Vec::with_capacity(BODY + 1));
        assert_eq!(buffer().capacity(), 0);
        for _ in 0..SPARE_BODIES {
            let buf = body_buffer();
            assert!(buf.is_empty() && buf.capacity() == BODY);
        }
        assert_eq!(body_buffer().capacity(), 0);
        recycle_body(Vec::with_capacity(8000));
        assert_eq!(body_buffer().capacity(), 8000);
    }

    #[test]
    fn finds_what_is_waiting_to_be_read() {
        block_on(async {
            let (s, mut other) = pair().await;
            let (mut s, mut buf) = (Stream::Tcp(s), Vec::new());
            assert!(!s.waiting());
            other.write_all(b"xy").await.unwrap();
            s.tcp().unwrap().readable().await.unwrap();
            assert!(s.waiting());
            assert_eq!(s.read(&mut [0; 2]).await.unwrap(), 2);
            assert!(!s.waiting());
            assert!(within(Some(Duration::from_millis(50)), s.tcp().unwrap().readable()).await.is_none());
            other.write_all(b"z").await.unwrap();
            other.shutdown().await.unwrap();
            s.tcp().unwrap().readable().await.unwrap();
            assert!(s.waiting());
            assert_eq!(read_into(&mut s, &mut buf, None).await, 1);
            assert!(!s.waiting());
        });
    }

    #[test]
    fn finds_the_client_closing() {
        block_on(async {
            let (s, mut other) = pair().await;
            other.write_all(b"pipelined").await.unwrap();
            assert!(within(Some(Duration::from_millis(300)), closed(&s)).await.is_none());
            other.shutdown().await.unwrap();
            assert!(within(Some(Duration::from_secs(2)), closed(&s)).await.is_some());
            let s = Stream::Tcp(s);
            assert_eq!(unless_closed(&s, std::future::ready(1)).await, Some(1));
            assert_eq!(unless_closed(&s, std::future::pending::<()>()).await, None);
            s.close();
            let mut buf = [0u8; 16];
            assert_eq!(other.read(&mut buf).await.unwrap(), 0);
        });
    }

    #[test]
    fn a_kernel_tls_stream_reads_early_plaintext_first_and_shuts_down_with_close_notify() {
        block_on(async {
            let (s, mut other) = pair().await;
            let mut s = Stream::Ktls(Box::new(crate::ktls::Ktls::new(s, b"early ".to_vec())));
            assert!(s.tcp().is_some() && !s.drained() && s.waiting() && !s.needs_flush() && s.is_write_vectored());
            let mut buf = Vec::new();
            assert_eq!(read_into(&mut s, &mut buf, None).await, 6);
            assert!(s.drained());
            other.write_all(b"data").await.unwrap();
            assert_eq!(read_into(&mut s, &mut buf, None).await, 4);
            assert_eq!(buf, b"early data");
            assert!(write_vectored(&mut s, &mut [IoSlice::new(b"ab"), IoSlice::new(b""), IoSlice::new(b"cd")], None).await);
            assert!(write_all(&mut s, b"e", Some(Duration::from_secs(1))).await);
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            other.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"abcde\x01\x00");
            drop(other);
            buf.clear();
            assert_eq!(read_into(&mut s, &mut buf, Some(Duration::from_secs(1))).await, 0);
        });
    }

    #[test]
    fn read_until_takes_at_most_the_room_given() {
        block_on(async {
            let (mut s, mut other) = pair().await;
            other.write_all(b"GET /0123456789").await.unwrap();
            let (mut buf, mut timer) = (b"x".to_vec(), Timer::default());
            assert_eq!(read_until(&mut s, &mut buf, 4, &mut timer, || None).await, 4);
            assert_eq!(read_until(&mut s, &mut buf, 0, &mut timer, || None).await, 1);
            assert_eq!(buf, b"xGET /");
            assert_eq!(read_until(&mut s, &mut buf, usize::MAX, &mut timer, || None).await, 10);
            assert_eq!(buf, b"xGET /0123456789");
        });
    }

    #[test]
    fn a_timer_is_moved_only_when_it_would_fire_late() {
        block_on(async { crate::clock::spawn_local(async {
            let (mut s, mut other) = pair().await;
            let (mut buf, mut timer) = (Vec::new(), Timer::default());
            let start = Instant::now();
            let at = |ms| Some(start + Duration::from_millis(ms));
            let set = |timer: &Timer| timer.sleep.as_ref().map(|s| s.deadline().into_std());
            other.write_all(b"a").await.unwrap();
            assert_eq!(read_until(&mut s, &mut buf, 1, &mut timer, || at(0)).await, 1);
            assert_eq!(set(&timer), None);
            for (after, by, left) in [(20, 60_000, 60_000), (20, 70_000, 60_000), (20, 50_000, 50_000), (20, 50_100, 50_000)] {
                let send = async { tokio::time::sleep(Duration::from_millis(after)).await; other.write_all(b"a").await.unwrap() };
                assert_eq!(tokio::join!(read_until(&mut s, &mut buf, 1, &mut timer, || at(by)), send).0, 1);
                assert_eq!(set(&timer), at(left));
            }
        }).await.unwrap() });
    }

    #[test]
    fn a_kept_timer_that_fires_early_is_set_for_the_deadline() {
        block_on(async {
            let (mut s, mut other) = pair().await;
            let (mut buf, mut timer) = (Vec::new(), Timer::default());
            let start = Instant::now();
            let send = async { tokio::time::sleep(Duration::from_millis(10)).await; other.write_all(b"a").await.unwrap() };
            assert_eq!(tokio::join!(read_until(&mut s, &mut buf, 1, &mut timer, || Some(start + Duration::from_millis(60))), send).0, 1);
            for ms in [150, 250] {
                let by = start + Duration::from_millis(ms);
                assert_eq!(tokio::time::timeout(Duration::from_secs(5), read_until(&mut s, &mut buf, 1, &mut timer, || Some(by))).await, Ok(0));
                assert!(Instant::now() >= by);
            }
            let past = start + Duration::from_millis(100);
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), read_until(&mut s, &mut buf, 1, &mut timer, || Some(past))).await, Ok(0));
            assert_eq!(buf, b"a");
        });
    }

    #[test]
    fn a_timer_wakes_the_task_that_waits_on_it_now() {
        block_on(async {
            let (mut s, _other) = pair().await;
            let (mut buf, mut timer) = (Vec::new(), Timer::default());
            let by = Instant::now() + Duration::from_millis(50);
            {
                let mut read = std::pin::pin!(read_until(&mut s, &mut buf, 1, &mut timer, || Some(by)));
                assert!(read.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
            }
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), read_until(&mut s, &mut buf, 1, &mut timer, || Some(by))).await, Ok(0));
        });
    }

    fn unwatched() -> (Stream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = listener.accept().unwrap().0;
        socket.set_nonblocking(true).unwrap();
        (Fresh::from(socket).into_stream(), other)
    }

    fn watched(s: &Stream) -> bool { matches!(s, Stream::Fresh(f) if f.waits.get().is_some()) }

    #[test]
    fn a_write_that_blocks_goes_on_once_the_client_reads() {
        block_on(async {
            let (mut s, other) = unwatched();
            let sent: Vec<u8> = (0..16 << 20).map(|i: u32| (i % 251) as u8).collect();
            let expected = sent.clone();
            assert!(within(Some(Duration::from_millis(50)), std::future::poll_fn(|cx| {
                while let Poll::Ready(n) = Pin::new(&mut s).poll_write(cx, &[0; 65536]) { assert!(n.unwrap() > 0); }
                Poll::<()>::Pending
            })).await.is_none());
            assert!(watched(&s));
            let (mut s, mut other) = { drop((s, other)); unwatched() };
            let reader = std::thread::spawn(move || { let mut got = Vec::new(); std::io::Read::read_to_end(&mut other, &mut got).unwrap(); got });
            let (head, rest) = sent.split_at(1000);
            let n = s.write_vectored(&[IoSlice::new(head), IoSlice::new(rest)]).await.unwrap();
            s.write_all(&sent[n..]).await.unwrap();
            s.shutdown().await.unwrap();
            assert!(reader.join().unwrap() == expected);
        });
    }

    #[test]
    fn an_error_on_a_fresh_socket_ends_it() {
        block_on(async {
            for waits in [false, true] {
                let (mut s, other) = unwatched();
                if waits { assert!(within(Some(Duration::from_millis(5)), s.read(&mut [0; 4])).await.is_none()); }
                socket2::SockRef::from(&other).set_linger(Some(Duration::ZERO)).unwrap();
                drop(other);
                assert_eq!(s.read(&mut [0; 4]).await.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
                assert_eq!(watched(&s), waits);
                assert!(s.write(b"x").await.is_err() && !s.waiting());
                gone(&s).await;
            }
        });
    }

    #[test]
    fn a_fresh_socket_that_cannot_be_watched_is_given_up() {
        block_on(async {
            let file = std::net::TcpStream::from(std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap()));
            file.set_nonblocking(true).unwrap_or_default();
            let mut s = Fresh::from(file).into_stream();
            assert!(s.socket(|_| ()).is_some() && s.tcp().is_none() && s.socket(|_| ()).is_none() && !s.waiting());
            assert!(s.read(&mut [0; 4]).await.is_err() && s.write(b"x").await.is_err() && s.shutdown().await.is_err());
            gone(&s).await;
        });
    }

    #[test]
    fn bytes_left_by_a_full_read_are_found_after_the_socket_is_watched() {
        block_on(async {
            let (mut s, mut other) = unwatched();
            std::io::Write::write_all(&mut other, b"abcd").unwrap();
            assert_eq!(s.read(&mut [0; 2]).await.unwrap(), 2);
            assert!(s.waiting() && s.tcp().is_some() && watched(&s) && s.waiting());
            assert_eq!(s.read(&mut [0; 9]).await.unwrap(), 2);
            assert!(!s.waiting());
        });
    }

    #[test]
    fn a_client_that_closed_its_side_is_found_gone_and_still_gets_the_answer() {
        block_on(async {
            let (mut s, mut other) = unwatched();
            std::io::Write::write_all(&mut other, b"ab").unwrap();
            other.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(s.read(&mut [0; 9]).await.unwrap(), 2);
            gone(&s).await;
            assert!(!watched(&s) && !s.waiting());
            assert_eq!(s.read(&mut [0; 9]).await.unwrap(), 0);
            s.write_all(b"xy").await.unwrap();
            drop(s);
            let mut got = Vec::new();
            std::io::Read::read_to_end(&mut other, &mut got).unwrap();
            assert_eq!(got, b"xy");
        });
    }

    #[test]
    fn a_fresh_socket_is_watched_only_once_it_has_to_wait() {
        block_on(async {
            let (mut s, mut other) = unwatched();
            std::io::Write::write_all(&mut other, b"abc").unwrap();
            let (mut buf, mut timer) = (Vec::new(), Timer::default());
            assert_eq!(read_until(&mut s, &mut buf, 2, &mut timer, || None).await, 2);
            assert!(s.waiting() && !watched(&s));
            assert_eq!(read_until(&mut s, &mut buf, 9, &mut timer, || None).await, 1);
            s.write_all(b"xy").await.unwrap();
            assert!(!s.waiting() && !watched(&s) && s.is_plain() && !s.needs_flush());
            assert!(within(Some(Duration::from_millis(20)), s.read(&mut [0; 4])).await.is_none() && watched(&s));
            std::io::Write::write_all(&mut other, b"d").unwrap();
            assert_eq!((read_until(&mut s, &mut buf, 9, &mut timer, || None).await, &buf[..]), (1, &b"abcd"[..]));
            drop(other);
            gone(&s).await;
        });
    }

    #[test]
    fn read_ready_takes_what_came_with_the_head_without_waiting() {
        block_on(async {
            let (mut s, mut other) = pair().await;
            other.write_all(b"GET / HTTP/1.1\r\nContent-Length: 6\r\n\r\nbody").await.unwrap();
            let (mut buf, mut timer) = (Vec::new(), Timer::default());
            assert_eq!(read_until(&mut s, &mut buf, 37, &mut timer, || None).await, 37);
            assert_eq!(read_ready(&mut s, &mut buf, 2), 2);
            assert_eq!(read_ready(&mut s, &mut buf, 6), 2);
            assert_eq!(read_ready(&mut s, &mut buf, 6), 0);
            assert_eq!(buf, b"GET / HTTP/1.1\r\nContent-Length: 6\r\n\r\nbody");
        });
    }
}
