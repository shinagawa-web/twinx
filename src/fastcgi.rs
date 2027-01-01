use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::upstream::{Addr, Conn, Upstream};
use crate::vars::Lines;

pub const BEGIN_REQUEST: u8 = 1;
pub const END_REQUEST: u8 = 3;
pub const PARAMS: u8 = 4;
pub const STDIN: u8 = 5;
pub const STDOUT: u8 = 6;
pub const STDERR: u8 = 7;

pub(crate) fn record(kind: u8, content: &[u8], out: &mut Vec<u8>) {
    let pad = (8 - content.len() % 8) % 8;
    out.extend_from_slice(&[1, kind, 0, 1, (content.len() >> 8) as u8, content.len() as u8, pad as u8, 0]);
    out.extend_from_slice(content);
    out.resize(out.len() + pad, 0);
}

pub fn stdin(body: &[u8], ended: bool, out: &mut Vec<u8>) {
    body.chunks(32768).for_each(|c| record(STDIN, c, out));
    if ended { record(STDIN, &[], out) }
}

pub type Record = (u8, std::ops::Range<usize>, usize);

#[derive(Debug, Clone, PartialEq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(&self.0) }
}

impl std::error::Error for Invalid {}

impl Invalid {
    pub fn is(e: &std::io::Error) -> bool { e.get_ref().is_some_and(|e| e.is::<Invalid>()) }
}

pub fn next(buf: &[u8]) -> Result<Option<Record>, Invalid> {
    let why = match *buf {
        [version, ..] if version != 1 => format!("unsupported FastCGI protocol version: {version}"),
        [_, kind, ..] if !matches!(kind, STDOUT | STDERR | END_REQUEST) => format!("invalid FastCGI record type: {kind}"),
        [_, _, high, ..] if high != 0 => format!("unexpected FastCGI request id high byte: {high}"),
        [_, _, _, low, ..] if low != 1 => format!("unexpected FastCGI request id low byte: {low}"),
        _ => return Ok(whole(buf)),
    };
    Err(Invalid(format!("upstream sent {why}")))
}

pub fn filled(at: usize, (first, size): (usize, usize)) -> usize {
    if at < first { first } else { at + size - (at - first) % size }
}

pub(crate) fn whole(buf: &[u8]) -> Option<Record> {
    let len = usize::from(u16::from_be_bytes([*buf.get(4)?, *buf.get(5)?]));
    let total = 8 + len + usize::from(*buf.get(6)?);
    (buf.len() >= total).then_some((buf[1], 8..8 + len, total))
}

pub type Sizes = (usize, usize);

pub fn stdout(buf: &[u8]) -> Option<Sizes> { sizes(buf, STDOUT) }

pub fn sizes(buf: &[u8], wanted: u8) -> Option<Sizes> {
    let [_, kind, _, _, high, low, pad, _, ..] = *buf else { return None };
    (kind == wanted).then_some((usize::from(u16::from_be_bytes([high, low])), usize::from(pad)))
}

pub fn said(content: &[u8]) -> &[u8] {
    let last = content.iter().rposition(|c| !b"\n\r. ".contains(c)).unwrap_or(0);
    &content[..content.len().min(last + 1)]
}

pub type Head = (Lines, usize, u16);

pub fn head(out: &[u8]) -> Result<Option<Head>, String> {
    let mut headers = crate::vars::Head::with_room(out.len().min(512));
    let mut at = 0;
    loop {
        let end = out[at..].iter().position(|&c| c == b'\n').map(|n| at + n);
        let line = &out[at..end.unwrap_or(out.len())];
        if matches!(line, b"" | b"\r") {
            let headers = Lines::from(headers);
            let framing = end.map(|_| crate::http::invalid_length(&headers)).unwrap_or_default();
            if !framing.is_empty() { return Err(framing) }
            return end.map(|end| status(&headers).map(|status| (headers, end + 1, status))).transpose()
        }
        if let Some(n) = invalid(line, end.is_some()) {
            return Err(format!("upstream sent invalid header: \"{}\\x{:02x}...\"", crate::vars::as_text(&line[..n]), line.get(n).unwrap_or(&b'\n')))
        }
        let Some(end) = end else { return Ok(None) };
        let line = crate::vars::as_text(line);
        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
        headers.push(name, value.trim());
        at = end + 1;
    }
}

fn invalid(line: &[u8], ended: bool) -> Option<usize> {
    let name = line.iter().position(|&c| c == b':' || c <= 0x20 || c == 0x7f);
    let Some(colon) = name.filter(|&n| n > 0 && line[n] == b':') else { return name.or(ended.then_some(line.len())) };
    let text = line.iter().rposition(|&c| c != b'\r').map_or(0, |n| n + 1);
    line[colon..text].iter().position(|&c| matches!(c, 0 | b'\r')).map(|n| colon + n)
}

fn status(headers: &Lines) -> Result<u16, String> {
    let named = |n: &str| headers.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1);
    let Some(given) = named("status") else { return Ok(if named("location").is_some() { 302 } else { 200 }) };
    given.get(..3).filter(|s| s.bytes().all(|c| c.is_ascii_digit())).and_then(|s| s.parse().ok()).ok_or_else(|| format!("upstream sent invalid status \"{given}\""))
}

type Lost = Option<(Option<i32>, std::io::ErrorKind, Option<Invalid>)>;
pub type Home = Option<(Arc<Upstream>, Addr, usize)>;
pub type Log = Option<Box<dyn Fn(&[u8])>>;

const CHUNK: usize = 16384;
const DIRECT: usize = 4096;
const BEYOND: usize = 512;

enum Step { Stdout, End, More, Invalid(Invalid) }

struct Reading { conn: Option<Conn>, buf: Vec<u8>, at: usize, left: usize, size: usize, pad: usize, skip: usize, done: bool, over: Option<Lost>, wait: Duration, sleep: Option<Pin<Box<tokio::time::Sleep>>>, home: Home, stderr: Log, buffers: Option<(usize, usize)>, came: Arc<AtomicU64>, before: usize, upload: Option<Upload>, unsent: bool, reset: bool, cut: bool }

pub struct Upload { piece: Vec<u8>, at: usize, more: Box<dyn FnMut(&mut Vec<u8>) -> bool> }

impl Upload {
    pub fn new(piece: Vec<u8>, more: Box<dyn FnMut(&mut Vec<u8>) -> bool>) -> Upload { Upload { piece, at: 0, more } }

    fn left(&mut self) -> bool {
        if self.at < self.piece.len() { return true }
        self.at = 0;
        self.piece.clear();
        (self.more)(&mut self.piece)
    }

    #[cfg(test)]
    pub fn rest(mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while self.left() { out.extend_from_slice(&self.piece); self.at = self.piece.len(); }
        out
    }
}

pub struct Stdout(Option<Box<Reading>>);

impl std::fmt::Debug for Stdout {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Stdout") }
}

impl Stdout {
    pub fn new(conn: Conn, (buf, (left, pad)): (Vec<u8>, Sizes), wait: Duration, (home, stderr): (Home, Log), buffers: Option<(usize, usize)>, (came, before): (Arc<AtomicU64>, usize)) -> Stdout {
        let (pad, skip) = if left > 0 { (pad, 0) } else { (0, pad) };
        Stdout(Some(Box::new(Reading { conn: Some(conn), buf, at: 0, left, size: left, pad, skip, done: false, over: None, wait, sleep: None, home, stderr, buffers, came, before, upload: None, unsent: false, reset: false, cut: false })))
    }

    pub fn sending(mut self, upload: Option<Upload>, (unsent, reset): (bool, bool)) -> Stdout {
        if let Some(r) = &mut self.0 { (r.unsent, r.upload, r.reset) = (unsent || upload.is_some(), upload, reset); }
        self
    }

    pub fn poll_read(&mut self, cx: &mut Context, out: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        self.0.as_mut().map_or(Poll::Ready(Ok(())), |r| r.poll_read(cx, out))
    }

    pub fn standing(&self) -> Option<(usize, usize)> {
        self.0.as_ref().filter(|r| r.buffers.is_some() && r.home.is_some()).map(|r| (r.left, r.size - r.left))
    }

    pub fn leave(&mut self) {
        if self.0.as_ref().is_some_and(|r| r.upload.is_some()) { self.0 = None; }
    }

    pub fn settle(&mut self) -> bool {
        self.0.as_mut().is_none_or(|r| r.poll_end(&mut Context::from_waker(Waker::noop()), false).is_ready())
    }

    pub async fn over(&mut self) -> bool {
        if let Some(r) = self.0.as_mut() { std::future::poll_fn(|cx| r.poll_end(cx, true)).await }
        self.whole()
    }

    pub fn cut(&self) -> bool {
        self.0.as_ref().is_some_and(|r| r.cut)
    }

    pub fn whole(&self) -> bool {
        if self.cut() { return false }
        self.0.as_ref().and_then(|r| r.over.as_ref()).is_none_or(|over| over.as_ref().is_none_or(|lost| lost.1 == std::io::ErrorKind::UnexpectedEof))
    }
}

impl Drop for Stdout {
    fn drop(&mut self) {
        if self.settle() {
            if let Some(reading) = &mut self.0 { crate::stream::recycle(std::mem::take(&mut reading.buf)); }
            return
        }
        if tokio::runtime::Handle::try_current().is_err() { return }
        let Some(mut reading) = self.0.take() else { return };
        crate::clock::spawn_local(async move { std::future::poll_fn(|cx| reading.poll_end(cx, true)).await });
    }
}

impl Reading {
    fn step(&mut self) -> Step {
        loop {
            let n = self.skip.min(self.buf.len() - self.at);
            (self.at, self.skip) = (self.at + n, self.skip - n);
            if self.skip > 0 { return Step::More }
            if self.left > 0 { return Step::Stdout }
            let held = &self.buf[self.at..];
            let record = match next(held) { Ok(record) => record, Err(why) => return Step::Invalid(why) };
            if let Some((len, pad)) = stdout(held) {
                self.at += 8;
                if self.done || len == 0 { self.skip = len + pad; } else { (self.left, self.size, self.pad) = (len, len, pad); }
                self.done |= len == 0 && self.buffers.is_some() && self.home.is_none();
                continue
            }
            let Some((kind, content, total)) = record else { return Step::More };
            if kind == STDERR && let Some(log) = &self.stderr { log(&held[content]) }
            self.at += total;
            if kind == END_REQUEST { return Step::End }
        }
    }

    fn took(&mut self, n: usize) {
        self.left -= n;
        if self.left == 0 { self.skip = std::mem::take(&mut self.pad); }
    }

    fn end(&mut self) {
        let clean = self.at == self.buf.len();
        if let (Some(conn), Some((up, addr, tag))) = (self.conn.take(), self.home.take().filter(|_| clean && !self.unsent)) { up.put(conn, addr, tag) }
        self.unsent = false;
        self.over = Some(None);
    }

    fn full(&self) -> bool {
        let received = self.before + self.came.load(Ordering::Relaxed) as usize;
        self.buffers.filter(|_| self.home.is_none()).is_none_or(|sizes| received >= filled(received - (self.buf.len() - self.at), sizes))
    }

    fn refused(&mut self, why: Invalid) -> Option<Invalid> {
        if !self.done && !self.full() { return Some(why) }
        self.over = Some((!self.done).then_some((None, std::io::ErrorKind::InvalidData, Some(why))));
        None
    }

    fn feed(&mut self, cx: &mut Context) {
        while let (Some(upload), Some(conn)) = (&mut self.upload, &mut self.conn) {
            if !upload.left() { (self.upload, self.unsent) = (None, false); return }
            match Pin::new(&mut conn.stream).poll_write(cx, &upload.piece[upload.at..]) {
                Poll::Ready(Ok(n @ 1..)) => upload.at += n,
                Poll::Ready(Err(_)) => { (self.upload, self.reset) = (None, true); return }
                _ => return,
            }
            self.sleep = None;
        }
    }

    fn received(&mut self, cx: &mut Context, read: Poll<std::io::Result<usize>>, invalid: Option<Invalid>, timed: bool) -> Poll<()> {
        let read = if self.reset && matches!(read, Poll::Ready(Ok(0))) { Poll::Ready(Err(std::io::Error::from_raw_os_error(libc::ECONNRESET))) } else { read };
        self.over = Some(match read {
            Poll::Pending => {
                if !timed { return Poll::Pending }
                let wait = self.wait;
                ready!(self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(wait))).as_mut().poll(cx));
                Some((None, std::io::ErrorKind::TimedOut, None))
            }
            Poll::Ready(Ok(0)) if invalid.is_some() => Some((None, std::io::ErrorKind::InvalidData, invalid)),
            Poll::Ready(Ok(0)) => (self.buffers.is_some() && self.home.is_some()).then_some((None, std::io::ErrorKind::UnexpectedEof, None)),
            Poll::Ready(Ok(n)) => {
                self.came.fetch_add(n as u64, Ordering::Relaxed);
                self.sleep = None;
                return Poll::Ready(())
            }
            Poll::Ready(Err(_)) if self.done => None,
            Poll::Ready(Err(e)) => Some((e.raw_os_error(), e.kind(), None)),
        });
        self.conn = None;
        Poll::Ready(())
    }

    fn fill(&mut self, cx: &mut Context, invalid: Option<Invalid>, timed: bool) -> Poll<()> {
        self.feed(cx);
        self.buf.drain(..std::mem::take(&mut self.at));
        if !self.done { self.buf.reserve(CHUNK); }
        let read = self.conn.as_mut().map_or(Poll::Ready(Ok(0)), |c| std::pin::pin!(crate::stream::lend(&mut c.stream, &mut self.buf, CHUNK)).poll(cx));
        self.received(cx, read, invalid, timed)
    }

    fn pass(&mut self, cx: &mut Context, out: &mut ReadBuf) -> Poll<()> {
        self.feed(cx);
        let room = out.remaining().min(self.left + BEYOND);
        let mut spare = ReadBuf::new(out.initialize_unfilled_to(room));
        let read = self.conn.as_mut().map_or(Poll::Ready(Ok(())), |c| Pin::new(&mut c.stream).poll_read(cx, &mut spare)).map_ok(|()| spare.filled().len());
        if let Poll::Ready(Ok(n)) = read {
            let content = n.min(self.left);
            self.buf.clear();
            self.at = 0;
            self.buf.extend_from_slice(&spare.filled()[content..]);
            out.advance(content);
            if content > 0 { self.took(content); }
        }
        self.received(cx, read, None, true)
    }

    fn poll_read(&mut self, cx: &mut Context, out: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        let before = out.filled().len();
        loop {
            let some = out.filled().len() > before;
            if out.remaining() == 0 { return Poll::Ready(Ok(())) }
            if let Some(lost) = &self.over {
                self.cut |= !some && self.unsent && !self.done;
                return Poll::Ready(match lost.as_ref().filter(|_| !some) {
                    None => Ok(()),
                    Some((_, kind, Some(why))) => Err(std::io::Error::new(*kind, why.clone())),
                    Some((Some(code), ..)) => Err(std::io::Error::from_raw_os_error(*code)),
                    Some((None, kind, None)) => Err((*kind).into()),
                })
            }
            let invalid = match self.step() {
                Step::Stdout => {
                    let held = &self.buf[self.at..];
                    let n = held.len().min(self.left).min(out.remaining());
                    if n > 0 {
                        out.put_slice(&held[..n]);
                        self.at += n;
                        self.took(n);
                        continue
                    }
                    if some { return Poll::Ready(Ok(())) }
                    if self.left.min(out.remaining()) >= DIRECT { ready!(self.pass(cx, out)); continue }
                    None
                }
                Step::End => { self.end(); continue }
                Step::More => None,
                Step::Invalid(why) => match self.refused(why) { Some(why) => Some(why), None => continue },
            };
            if some { return Poll::Ready(Ok(())) }
            ready!(self.fill(cx, invalid, true));
        }
    }

    fn poll_end(&mut self, cx: &mut Context, timed: bool) -> Poll<()> {
        while self.over.is_none() {
            let invalid = match self.step() {
                Step::Stdout => { (self.conn, self.over) = (None, Some(None)); continue }
                Step::End => { self.end(); continue }
                Step::More => None,
                Step::Invalid(why) => match self.refused(why) { Some(why) => Some(why), None => continue },
            };
            ready!(self.fill(cx, invalid, timed));
        }
        Poll::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_record_headers_are_refused_at_their_first_wrong_byte() {
        let refused = |buf: &[u8], why: &str| assert_eq!(next(buf), Err(Invalid(format!("upstream sent {why}"))), "{buf:?}");
        refused(b"H", "unsupported FastCGI protocol version: 72");
        refused(b"HTTP/1.1 200 OK\r\n", "unsupported FastCGI protocol version: 72");
        refused(&[2, STDOUT, 0, 1, 0, 0, 0, 0], "unsupported FastCGI protocol version: 2");
        refused(&[1, 9], "invalid FastCGI record type: 9");
        refused(&[1, BEGIN_REQUEST, 0, 1, 0, 0, 0, 0], "invalid FastCGI record type: 1");
        refused(&[1, STDOUT, 1], "unexpected FastCGI request id high byte: 1");
        refused(&[1, STDOUT, 2, 1], "unexpected FastCGI request id high byte: 2");
        refused(&[1, STDOUT, 0, 2], "unexpected FastCGI request id low byte: 2");
        refused(&[1, STDOUT, 0, 0], "unexpected FastCGI request id low byte: 0");
        for kind in [STDOUT, STDERR, END_REQUEST] {
            let mut good = Vec::new();
            record(kind, b"abc", &mut good);
            assert_eq!(next(&good), Ok(Some((kind, 8..11, 16))));
            for n in 0..good.len() { assert_eq!(next(&good[..n]), Ok(None), "{n}"); }
        }
    }

    #[test]
    fn the_buffer_that_holds_a_byte_is_full_at_its_end() {
        assert_eq!([0, 99, 100, 129, 130, 131].map(|at| filled(at, (100, 30))), [100, 100, 130, 130, 160, 160]);
    }

    #[test]
    fn head_and_status() {
        let answer = |out: &[u8]| head(out).unwrap().map(|h| (h.0.len(), h.1, h.2));
        assert_eq!(answer(b"Status: 404 Not Found\r\nX-A: b\n\nbody"), Some((2, 31, 404)));
        assert_eq!(answer(b"Location: /x\r\n\r\n"), Some((1, 16, 302)));
        assert_eq!(answer(b"Content-Type: text/html\n\n"), Some((1, 25, 200)));
        assert_eq!(answer(b"Status: 200\nStatus: abc\n\n"), Some((2, 25, 200)));
        assert_eq!(answer(b"X: a\r\r\n\r\n"), Some((1, 9, 200)));
        for part in ["", "\r", "Content-Type: text/html\n", "X-Par", "X-A: b\r", "Status: abc\r\n"] { assert_eq!(answer(part.as_bytes()), None, "{part:?}"); }
    }

    #[test]
    fn invalid_header_lines_are_refused_as_soon_as_they_come() {
        for (line, shown) in [
            ("PHP Warning something\r\n", "PHP\\x20"), ("PHP Warning: something\r\n", "PHP\\x20"), ("PHP ", "PHP\\x20"), ("nocolon\r\n", "nocolon\\x0d"), ("nocolon\n", "nocolon\\x0a"),
            (": v\r\n", "\\x3a"), (" X: b\r\n", "\\x20"), ("B\x01d: x\r\n", "B\\x01"), ("X: a\0b\r\n", "X: a\\x00"), ("X: a\rb\r\n", "X: a\\x0d"), ("X\r\r\n", "X\\x0d"),
        ] {
            let want = Err(format!("upstream sent invalid header: \"{shown}...\""));
            assert_eq!(head(line.as_bytes()), want, "{line:?}");
            assert_eq!(head(format!("Status: abc\r\n{line}\r\nbody").as_bytes()), if line.ends_with('\n') { want } else { head(b"PHP Warning") }, "{line:?}");
        }
    }

    #[test]
    fn invalid_statuses_are_refused() {
        for (lines, shown) in [("Status: abc\r\n", "abc"), ("Status: abc\r\nLocation: /x\r\n", "abc"), ("Status: 40\r\n", "40"), ("Status: +40\r\n", "+40"), ("Status: 4x4\n", "4x4"), ("Status:\r\n", "")] {
            assert_eq!(head(format!("{lines}\r\nbody").as_bytes()), Err(format!("upstream sent invalid status \"{shown}\"")), "{lines:?}");
        }
    }

    use std::time::Instant;
    use crate::stream::{Stream, read_more};

    type Said = Arc<std::sync::Mutex<Vec<String>>>;

    fn reading(from: tokio::io::DuplexStream, buf: &[u8], buffers: Option<(usize, usize)>, home: Home) -> (Stream, Said) {
        reading_within(Duration::from_millis(50), from, buf, buffers, home)
    }

    fn reading_within(wait: Duration, from: tokio::io::DuplexStream, buf: &[u8], buffers: Option<(usize, usize)>, home: Home) -> (Stream, Said) {
        let (said, came) = (Said::default(), Arc::new(AtomicU64::new(buf.len() as u64)));
        let log = { let said = said.clone(); Box::new(move |s: &[u8]| said.lock().unwrap().push(String::from_utf8_lossy(s).into_owned())) };
        (Stream::Fastcgi(Stdout::new(Conn::new(Stream::Pipe(from.into()), Instant::now()), (buf.to_vec(), (0, 0)), wait, (home, Some(log)), buffers, (came, 0))), said)
    }

    async fn all(s: &mut Stream, max: usize) -> (Vec<u8>, Option<std::io::Error>) {
        let mut got = Vec::new();
        loop { match read_more(s, &mut got, max).await { Ok(0) => return (got, None), Ok(_) => {} Err(e) => return (got, Some(e)) } }
    }

    fn records(parts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, content) in parts { record(*kind, content, &mut out); }
        out
    }

    #[test]
    fn stdout_is_the_same_wherever_its_records_are_split() {
        let sent = records(&[(STDOUT, b"ab"), (STDERR, b"e"), (STDOUT, b"cde"), (STDERR, b"f"), (STDOUT, b""), (END_REQUEST, &[0; 8]), (STDOUT, b"late")]);
        crate::stream::block_on(async {
            for at in 0..sent.len() {
                let (mut upstream, from) = tokio::io::duplex(1024);
                let (first, rest) = sent[at / 2..].split_at(at - at / 2);
                let (mut s, said) = reading(from, &sent[..at / 2], Some((4096, 4096)), None);
                let send = async { for part in [first, rest] { tokio::io::AsyncWriteExt::write_all(&mut upstream, part).await.unwrap(); tokio::task::yield_now().await; } };
                let ((got, error), ()) = tokio::join!(all(&mut s, 2), send);
                assert_eq!((got.as_slice(), error.is_none()), (&b"abcde"[..], true), "{at}");
                assert_eq!(*said.lock().unwrap(), ["e", "f"], "{at}");
            }
        });
    }

    #[test]
    fn long_stdout_goes_straight_to_its_reader() {
        let body: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let mut sent = Vec::new();
        for piece in body.chunks(65_001) { record(STDOUT, piece, &mut sent); }
        record(END_REQUEST, &[0; 8], &mut sent);
        crate::stream::block_on(async {
            for (pipe, max) in [(1 << 20, 65536), (5000, 65536), (30_000, 9000), (1 << 20, 100)] {
                let (mut upstream, from) = tokio::io::duplex(pipe);
                let (mut s, _) = reading_within(Duration::from_secs(60), from, &[], None, None);
                let ((got, error), sent) = tokio::join!(all(&mut s, max), tokio::io::AsyncWriteExt::write_all(&mut upstream, &sent));
                assert!(error.is_none(), "{pipe} {max}: the read failed after {} bytes: {error:?}", got.len());
                assert!(sent.is_ok(), "{pipe} {max}: the write failed: {sent:?}");
                assert!(got == body, "{pipe} {max}: the body differs, {} bytes came and {} were sent", got.len(), body.len());
            }
        });
    }

    #[test]
    fn stdout_that_stops_early_tells_why() {
        let bad = [records(&[(STDOUT, b"ab")]), b"HTTP".to_vec()].concat();
        crate::stream::block_on(async {
            for (sent, buffers, closed, want) in [
                (records(&[(STDOUT, b"ab")]), None, true, None),
                (records(&[(STDOUT, b"ab")]), None, false, Some(std::io::ErrorKind::TimedOut)),
                (bad.clone(), None, false, Some(std::io::ErrorKind::InvalidData)),
                (bad.clone(), Some((4096, 4096)), true, Some(std::io::ErrorKind::InvalidData)),
                (bad, Some((4096, 4096)), false, Some(std::io::ErrorKind::TimedOut)),
            ] {
                let (mut upstream, from) = tokio::io::duplex(1024);
                tokio::io::AsyncWriteExt::write_all(&mut upstream, &sent).await.unwrap();
                let open = (!closed).then_some(upstream);
                let (got, error) = all(&mut reading(from, &[], buffers, None).0, 100).await;
                assert_eq!((got.as_slice(), error.map(|e| e.kind())), (&b"ab"[..], want));
                drop(open);
            }
        });
    }

    #[test]
    fn what_follows_the_body_is_still_read_when_its_reader_has_gone() {
        crate::stream::block_on(async {
            for late in [false, true] {
                let (mut upstream, from) = tokio::io::duplex(1024);
                let (mut s, said) = reading(from, &records(&[(STDOUT, b"ab")]), None, None);
                assert_eq!(read_more(&mut s, &mut Vec::new(), 2).await.unwrap(), 2);
                let rest = records(&[(STDERR, b"e"), (END_REQUEST, &[0; 8])]);
                if late { drop(s); tokio::io::AsyncWriteExt::write_all(&mut upstream, &rest).await.unwrap(); tokio::time::sleep(Duration::from_millis(5)).await; }
                else { tokio::io::AsyncWriteExt::write_all(&mut upstream, &rest).await.unwrap(); drop(s); }
                assert_eq!(*said.lock().unwrap(), ["e"], "{late}");
            }
        });
    }
}
