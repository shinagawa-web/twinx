use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};

use crate::upstream::{Addr, Conn, Upstream};
pub const TRAILER: &[u8] = b"\r\nEND\r\n";
const MAX_LENGTH: usize = i64::MAX as usize - TRAILER.len();

pub fn escape(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len());
    for &b in key {
        if b <= b' ' || b == b'%' || b == 0x7f {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

pub fn request(key: &[u8]) -> Vec<u8> {
    [&b"get "[..], key, b"\r\n"].concat()
}

#[derive(Debug, PartialEq)]
pub enum Head {
    Value { flags: u32, length: usize, at: usize },
    NotFound { at: usize },
    Invalid(String),
}

pub fn head(buf: &[u8], key: &[u8]) -> Option<Head> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    let line = &buf[..end];
    let shown = || crate::vars::as_text(line.strip_suffix(b"\r").unwrap_or(line)).into_owned();
    if line == b"END\r" { return Some(Head::NotFound { at: end + 1 }) }
    let Some(rest) = line.strip_prefix(b"VALUE ") else { return Some(Head::Invalid(format!("memcached sent invalid response: \"{}\"", shown()))) };
    let Some(rest) = rest.strip_prefix(key).and_then(|r| r.strip_prefix(b" ")) else {
        return Some(Head::Invalid(format!("memcached sent invalid key in response \"{}\" for key \"{}\"", shown(), crate::vars::as_text(key))));
    };
    let Some(space) = rest.iter().position(|&b| b == b' ') else { return Some(Head::Invalid(format!("memcached sent invalid response: \"{}\"", shown()))) };
    let Some(flags) = std::str::from_utf8(&rest[..space]).ok().and_then(|f| f.parse().ok()) else {
        return Some(Head::Invalid(format!("memcached sent invalid flags in response \"{}\" for key \"{}\"", shown(), crate::vars::as_text(key))));
    };
    let rest = &rest[space + 1..];
    let digits = rest.iter().position(|&b| b == b'\r' || b == b' ').unwrap_or(rest.len());
    let Some(length) = std::str::from_utf8(&rest[..digits]).ok().filter(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())).and_then(|d| d.parse().ok()).filter(|&l| l <= MAX_LENGTH) else {
        return Some(Head::Invalid(format!("memcached sent invalid length in response \"{}\" for key \"{}\"", shown(), crate::vars::as_text(key))));
    };
    Some(Head::Value { flags, length, at: end + 1 })
}

type Log = Box<dyn Fn(Option<&std::io::Error>)>;

struct Reading { conn: Option<Conn>, left: usize, window: (usize, usize), tail: Vec<u8>, wait: Duration, sleep: Option<Pin<Box<tokio::time::Sleep>>>, home: Option<(Arc<Upstream>, Addr, usize)>, log: Log, came: Arc<AtomicU64> }

pub struct Value(Box<Reading>);

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Value") }
}

impl Value {
    pub fn new(conn: Conn, (left, tail): (usize, Vec<u8>), wait: Duration, home: (Arc<Upstream>, Addr, usize), log: Log, came: Arc<AtomicU64>) -> Value {
        Value(Box::new(Reading { conn: Some(conn), left, window: (0, usize::MAX), tail, wait, sleep: None, home: Some(home), log, came }))
    }

    pub fn only(&mut self, skip: usize, most: usize) {
        self.0.window = (skip, most);
    }

    pub fn poll_read(&mut self, cx: &mut Context, out: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        let value = &mut self.0;
        loop {
            if value.left == 0 { return value.poll_end(cx).map(Ok) }
            if out.remaining() == 0 { return Poll::Ready(Ok(())) }
            let to = out.initialize_unfilled();
            let n = ready!(value.poll_some(cx, to))?;
            let content = n.min(value.left);
            value.tail.extend_from_slice(&to[content..n.min(content + TRAILER.len() + 1)]);
            let skipped = value.window.0.min(content);
            let passed = value.window.1.min(content - skipped);
            if skipped > 0 { to.copy_within(skipped..skipped + passed, 0); }
            value.window = (value.window.0 - skipped, value.window.1 - passed);
            out.advance(passed);
            value.left -= content;
            if value.left == 0 { let _ = value.poll_end(cx); }
            if passed > 0 { return Poll::Ready(Ok(())) }
        }
    }
}

impl Reading {
    fn poll_some(&mut self, cx: &mut Context, to: &mut [u8]) -> Poll<std::io::Result<usize>> {
        let Some(conn) = &mut self.conn else { return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into())) };
        let mut to = ReadBuf::new(to);
        let read = match Pin::new(&mut conn.stream).poll_read(cx, &mut to) {
            Poll::Ready(read) => read.map(|()| to.filled().len()),
            Poll::Pending => {
                let wait = self.wait;
                ready!(self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(wait))).as_mut().poll(cx));
                Err(std::io::ErrorKind::TimedOut.into())
            }
        };
        self.sleep = None;
        let read = read.and_then(|n| if n == 0 { Err(std::io::ErrorKind::UnexpectedEof.into()) } else { Ok(n) });
        match &read {
            Ok(n) => { self.came.fetch_add(*n as u64, Ordering::Relaxed); }
            Err(_) => self.conn = None,
        }
        Poll::Ready(read)
    }

    fn poll_end(&mut self, cx: &mut Context) -> Poll<()> {
        while self.conn.is_some() {
            if !TRAILER.starts_with(&self.tail) {
                self.conn = None;
                (self.log)(None);
            } else if self.tail.len() == TRAILER.len() {
                if let (Some(conn), Some((up, addr, tag))) = (self.conn.take(), self.home.take()) { up.put(conn, addr, tag) }
            } else {
                let mut more = [0; TRAILER.len() + 1];
                let room = more.len() - self.tail.len();
                match ready!(self.poll_some(cx, &mut more[..room])) {
                    Ok(n) => self.tail.extend_from_slice(&more[..n]),
                    Err(e) => (self.log)(Some(&e)),
                }
            }
        }
        Poll::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_escaped_for_the_get_line() {
        assert_eq!(escape(b"/a b%c\x01\x7f\xff"), b"/a%20b%25c%01%7F\xff");
        assert_eq!(request(b"/k"), b"get /k\r\n");
    }

    #[test]
    fn heads() {
        assert_eq!(head(b"VALUE / 0 8\r\nSEE-THIS\r\nEND\r\n", b"/"), Some(Head::Value { flags: 0, length: 8, at: 13 }));
        assert_eq!(head(b"VALUE /k 2 3 77\r\nabc", b"/k"), Some(Head::Value { flags: 2, length: 3, at: 17 }));
        assert_eq!(head(b"END\r\n", b"/"), Some(Head::NotFound { at: 5 }));
        assert_eq!(head(b"VALUE / 0", b"/"), None);
        assert_eq!(head(b"SERVER_ERROR x\r\n", b"/"), Some(Head::Invalid("memcached sent invalid response: \"SERVER_ERROR x\"".into())));
        assert!(matches!(head(b"VALUE /x 0 1\r\n", b"/"), Some(Head::Invalid(e)) if e.contains("invalid key")));
        assert!(matches!(head(b"VALUE / z 1\r\n", b"/"), Some(Head::Invalid(e)) if e.contains("invalid flags")));
        assert!(matches!(head(b"VALUE / 0 -1\r\n", b"/"), Some(Head::Invalid(e)) if e.contains("invalid length")));
    }

    #[test]
    fn lengths() {
        for (length, value) in [("0", 0), ("9223372036854775800", 9223372036854775800)] {
            let line = format!("VALUE / 0 {length}\r\n");
            assert_eq!(head(line.as_bytes(), b"/"), Some(Head::Value { flags: 0, length: value, at: line.len() }));
            assert!(line.len().checked_add(value).and_then(|n| n.checked_add(TRAILER.len())).is_some());
        }
        for length in ["9223372036854775801", "9223372036854775807", "9223372036854775808", "18446744073709551608", "18446744073709551615", "99999999999999999999", "", "5x"] {
            let error = format!("memcached sent invalid length in response \"VALUE / 0 {length}\" for key \"/\"");
            assert_eq!(head(format!("VALUE / 0 {length}\r\n").as_bytes(), b"/"), Some(Head::Invalid(error)));
        }
    }
}
