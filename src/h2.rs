use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

use crate::conf::Config;
use crate::http::{Busy, Origin, Reading};
use crate::stream::{Came, Stream, at_once, buffer, lend, read_more, recycle, within, write_all};
use crate::upstream::{Conn, Upstream};
use twinx_engine::request::Authority;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY_FLAG: u8 = 0x20;
const NO_ERROR: u32 = 0;
const PROTOCOL_ERROR: u32 = 1;
const INTERNAL_ERROR: u32 = 2;
const FLOW_CONTROL_ERROR: u32 = 3;
const STREAM_CLOSED: u32 = 5;
const FRAME_SIZE_ERROR: u32 = 6;
const REFUSED_STREAM: u32 = 7;
const COMPRESSION_ERROR: u32 = 9;
const ENHANCE_YOUR_CALM: u32 = 11;
const AGAIN: u32 = u32::MAX;

const MAX_WINDOW: i64 = (1 << 31) - 1;
const PREREAD: i64 = 65536;
#[cfg(test)]
const CONCURRENT: usize = 128;
pub(crate) const WAITING: usize = 65536;
pub(crate) const PIPE: usize = 16384;
const LARGE_PIPE: usize = 32768;
const FRAME: usize = 16384;

const SMALL: usize = 16384;
const LARGE: usize = 160 << 10;
const LARGEST: usize = 2 * LARGE;
const SPARE_LARGE: usize = 4;

thread_local! { static SPARE: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) }; }

fn give(mut out: Vec<u8>) {
    if !(LARGE..=LARGEST).contains(&out.capacity()) { return recycle(out) }
    out.clear();
    SPARE.with_borrow_mut(|spare| if spare.len() < SPARE_LARGE { spare.push(out) });
}

fn grow(out: &mut Vec<u8>, comes: usize) {
    if comes <= SMALL || out.capacity() > SMALL { return }
    let mut large = SPARE.with_borrow_mut(Vec::pop).unwrap_or_else(|| Vec::with_capacity(LARGE));
    large.extend_from_slice(out);
    recycle(std::mem::replace(out, large));
}

const TABLE_SIZE: usize = 4096;
const UNREAD_ALLOWANCE: u64 = 1 << 20;
const MOST_ANSWERS: usize = 10000;

pub(crate) type Fields = Vec<(Vec<u8>, Vec<u8>)>;
pub type Addrs = (SocketAddr, SocketAddr, (SocketAddr, u64), Option<Arc<crate::tls::Session>>);
#[derive(Debug, PartialEq)]
pub(crate) enum Ended { Whole(Fields), Cut }
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Part { pub hints: Vec<Vec<u8>>, pub head: Option<(Vec<u8>, bool)>, pub data: Vec<u8>, pub plain: Option<crate::stream::Plain>, pub ended: Option<Ended>, pub more: bool }
pub(crate) type Encode = fn(u16, &[(&[u8], &[u8])]) -> Vec<u8>;
enum Told { Reading(Reading, Duration, usize, bool), Widen, Answer(Part), Taken }

static STATIC: [(&str, &str); 61] = [
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
    (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
    ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""),
    ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
    ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
];

static HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

struct Longer { len: u8, first: u32, limit: u32, at: usize }

static SHORT: [(u8, u8); 256] = short();
static LONG: ([Longer; 17], [u8; 256]) = long();

const fn short() -> [(u8, u8); 256] {
    let (mut table, mut c) = ([(0, u8::MAX); 256], 0);
    while c < 256 {
        let (code, len) = HUFFMAN[c];
        if len <= 8 {
            let (mut at, end) = ((code as usize) << (8 - len), (code as usize + 1) << (8 - len));
            while at < end { table[at] = (c as u8, len); at += 1; }
        }
        c += 1;
    }
    table
}

const fn long() -> ([Longer; 17], [u8; 256]) {
    let (mut lengths, mut octets) = ([const { Longer { len: 0, first: 0, limit: 0, at: 0 } }; 17], [0; 256]);
    let (mut len, mut i, mut at) = (9, 0, 0);
    while len <= 30 {
        let (mut first, mut count, mut c) = (u32::MAX, 0, 0);
        while c < 256 {
            if HUFFMAN[c].1 == len { count += 1; if HUFFMAN[c].0 < first { first = HUFFMAN[c].0; } }
            c += 1;
        }
        if count > 0 {
            c = 0;
            while c < 256 { if HUFFMAN[c].1 == len { octets[at + (HUFFMAN[c].0 - first) as usize] = c as u8; } c += 1; }
            lengths[i] = Longer { len, first, limit: (first + count) << (32 - len), at };
            (i, at) = (i + 1, at + count as usize);
        }
        len += 1;
    }
    assert!(i == lengths.len());
    (lengths, octets)
}

fn write_string(out: &mut Vec<u8>, s: &[u8], lower: bool) {
    write_prefixed(out, s, lower, (0, 0x80, 7));
}

pub(crate) fn write_prefixed(out: &mut Vec<u8>, s: &[u8], lower: bool, (first, huffman, bits): (u8, u8, u8)) {
    let octet = |c: u8| if lower { c.to_ascii_lowercase() } else { c };
    let len = s.iter().map(|&c| usize::from(HUFFMAN[usize::from(octet(c))].1)).sum::<usize>().div_ceil(8);
    if len >= s.len() {
        write_integer(out, first, bits, s.len());
        return out.extend(s.iter().map(|&c| octet(c)));
    }
    write_integer(out, first | huffman, bits, len);
    out.reserve(len);
    let (mut acc, mut bits) = (0u64, 0);
    for &c in s {
        let (code, len) = HUFFMAN[usize::from(octet(c))];
        (acc, bits) = (acc << len | u64::from(code), bits + len);
        if bits >= 32 { bits -= 32; out.extend_from_slice(&((acc >> bits) as u32).to_be_bytes()); }
    }
    while bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    if bits > 0 { out.push((acc << (8 - bits)) as u8 | 0xff >> bits); }
}

pub(crate) fn unhuffman(mut src: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    out.resize(start + src.len() * 8 / 5, 0);
    let (room, mut n, mut acc, mut bits) = (&mut out[start..], 0, 0u64, 0u32);
    let whole = loop {
        if let Some(word) = src.first_chunk::<8>() {
            let taken = (63 - bits) / 8;
            acc |= u64::from_be_bytes(*word) >> bits;
            (bits, src) = (bits + 8 * taken, &src[taken as usize..]);
        } else {
            while bits <= 56 && let Some((&b, rest)) = src.split_first() { (acc, bits, src) = (acc | u64::from(b) << (56 - bits), bits + 8, rest); }
        }
        loop {
            let (octet, len) = SHORT[(acc >> 56) as usize];
            if u32::from(len) > bits { break }
            room[n] = octet;
            (n, acc, bits) = (n + 1, acc << len, bits - u32::from(len));
        }
        if bits < 30 && !src.is_empty() { continue }
        let next = (acc >> 32) as u32 | u32::MAX.checked_shr(bits).unwrap_or(0);
        let Some(of) = LONG.0.iter().find(|of| next < of.limit && u32::from(of.len) <= bits) else { break bits < 30 && next == u32::MAX };
        room[n] = LONG.1[of.at + ((next >> (32 - of.len)) - of.first) as usize];
        (n, acc, bits) = (n + 1, acc << of.len, bits - u32::from(of.len));
    };
    out.truncate(start + n);
    whole
}

pub(crate) fn integer(block: &[u8], at: &mut usize, bits: u8, length: usize) -> Result<usize, u32> {
    let (rest, prefix, length) = (&block[*at..], (1 << bits) - 1, length - *at);
    #[cfg(test)]
    DECODED.set(DECODED.get() + 1);
    let mut value = usize::from(rest[0]) & prefix;
    if value < prefix { *at += 1; return Ok(value) }
    for (i, &octet) in rest[1..rest.len().min(4)].iter().enumerate() {
        value += usize::from(octet & 0x7f) << (7 * i);
        if octet < 128 { *at += i + 2; return Ok(value) }
    }
    let end = rest.len().min(4);
    Err(if end >= length { FRAME_SIZE_ERROR } else if end == 4 { COMPRESSION_ERROR } else { AGAIN })
}

pub(crate) const MAX_FIELD: usize = 127 + (1 << 21) - 1;

#[cfg(test)]
thread_local! { pub(crate) static AS_TEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[cfg(test)]
thread_local! { static DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

pub(crate) fn hands_heads() -> bool {
    #[cfg(test)]
    if AS_TEXT.get() { return false }
    true
}

#[derive(Debug)]
pub struct AskedUp { block: Vec<u8>, authority: bool, pub(crate) length: usize, pub(crate) long: Option<&'static str>, pub(crate) head_method: bool, odd: bool }

impl AskedUp {
    pub(crate) fn new(method: &str, scheme: &str, path: &str, authority: Option<&str>, room: usize) -> AskedUp {
        let plain = |s: &str| !s.contains([' ', '\n']) && crate::vars::plain(s.as_bytes());
        let long = if method.len() > MAX_FIELD { Some("method") } else { (path.len() > MAX_FIELD).then_some("URI") };
        let mut head = AskedUp { block: Vec::with_capacity(room), authority: authority.is_some(), length: method.len() + path.len() + 14, long, head_method: method == "HEAD", odd: !plain(method) || !plain(path) };
        if !head.odd && long.is_none() {
            pseudo_fields(&mut head.block, method.as_bytes(), scheme.as_bytes(), authority.map(|a| a.trim_ascii().as_bytes()).into_iter(), path.as_bytes());
        }
        head
    }

    pub(crate) fn add(&mut self, name: &str, value: &str) {
        self.length += name.len() + value.len() + 4;
        self.odd |= name.contains([':', '\n']) || value.contains('\n') || !crate::vars::plain(name.as_bytes()) || !crate::vars::plain(value.as_bytes());
        if self.odd || self.long.is_some() { return }
        let (value, host) = (value.trim_ascii(), self.authority && name.eq_ignore_ascii_case("host"));
        if name.len() > MAX_FIELD || value.len() > MAX_FIELD {
            self.long = Some(if name.len() > MAX_FIELD { "header name" } else if host { "host" } else { "header value" });
        } else if !host { literals(&mut self.block, [(name, value)].iter()); }
    }

    pub(crate) fn sound(self) -> Option<AskedUp> { (!self.odd).then_some(self) }
}

#[derive(Debug)]
pub struct AnsweredUp { pub(crate) length: usize, pub(crate) fields: crate::vars::Head, pub(crate) status: u16 }

impl AnsweredUp {
    fn new(status: u16, block: &Block) -> AnsweredUp {
        let (mut length, mut fields) = (17, crate::vars::Head::with_room(block.bytes.len()));
        let whole = std::str::from_utf8(&block.bytes).ok().filter(|_| !twinx_engine::vars::odd(&block.bytes)).unwrap_or_default();
        let string = |from: usize, to: usize| whole.get(from..to).map_or_else(|| Cow::Owned(crate::vars::text(&block.bytes[from..to])), Cow::Borrowed);
        let mut start = 0;
        for &(name, end) in &block.ends {
            let from = std::mem::replace(&mut start, end);
            if block.bytes[from..name].starts_with(b":") { continue }
            length += end - from + 4;
            fields.push(&string(from, name), string(name, end).trim_matches(' '));
        }
        AnsweredUp { length, fields, status }
    }
}

pub(crate) fn too_long(req: &[u8], authority: bool) -> Option<&'static str> {
    let head = req.windows(4).position(|w| w == b"\r\n\r\n").map_or(req, |end| &req[..end]);
    let mut lines = head.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut line = lines.next().unwrap_or_default().split(|&c| c == b' ');
    if line.next().is_some_and(|m| m.len() > MAX_FIELD) { return Some("method") }
    if line.next().is_some_and(|u| u.len() > MAX_FIELD) { return Some("URI") }
    lines.filter_map(|l| l.iter().position(|&c| c == b':').map(|at| (&l[..at], l[at + 1..].trim_ascii()))).find_map(|(name, value)| match () {
        _ if name.len() > MAX_FIELD => Some("header name"),
        _ if value.len() <= MAX_FIELD => None,
        _ if authority && name.eq_ignore_ascii_case(b"host") => Some("host"),
        _ => Some("header value"),
    })
}

pub(crate) fn write_integer(out: &mut Vec<u8>, first: u8, bits: u8, mut value: usize) {
    let prefix = (1 << bits) - 1;
    if value < prefix { out.push(first | value as u8); return }
    out.push(first | prefix as u8);
    value -= prefix;
    while value >= 128 { out.push(value as u8 | 0x80); value >>= 7; }
    out.push(value as u8);
}

#[derive(Clone)]
struct Table { entries: VecDeque<(Vec<u8>, usize)>, size: usize, used: usize, limit: usize }

#[derive(Default)]
struct Decoder {
    fields: Block, at: usize, left: usize, seen: [bool; 4], last: usize, dropped: Option<bool>,
    open: Option<(bool, Option<usize>)>, string: Option<(bool, usize)>, scanned: usize, strings: usize,
}

impl Decoder {
    fn new((number, size): (usize, usize), dropped: Option<bool>) -> Decoder {
        Decoder { fields: Block::spare(), left: number * size, last: usize::MAX, dropped, ..Decoder::default() }
    }

    fn string(&mut self, block: &[u8], length: usize, size: usize) -> Result<(), u32> {
        let (huff, len) = match self.string {
            Some(string) => string,
            None => {
                let huff = block.get(self.at).ok_or(if self.at < length { AGAIN } else { FRAME_SIZE_ERROR })? & 0x80 != 0;
                let len = integer(block, &mut self.at, 7, length)?;
                if len > size { return Err(ENHANCE_YOUR_CALM) }
                *self.string.insert((huff, len))
            }
        };
        if self.at + len > length { return Err(FRAME_SIZE_ERROR) }
        let raw = block.get(self.at..self.at + len).ok_or(AGAIN)?;
        #[cfg(test)]
        DECODED.set(DECODED.get() + len);
        let to = &mut self.fields.bytes;
        if !huff { to.extend_from_slice(raw); } else if !unhuffman(raw, to) { return Err(COMPRESSION_ERROR) }
        (self.at, self.string) = (self.at + len, None);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(crate) struct Block { pub bytes: Vec<u8>, pub ends: Vec<(usize, usize)> }

type Room = (Vec<u8>, Vec<(usize, usize)>);

thread_local! { static ROOMS: std::cell::RefCell<Vec<Room>> = const { std::cell::RefCell::new(Vec::new()) }; }

impl Drop for Block {
    fn drop(&mut self) {
        let (mut bytes, mut ends) = (std::mem::take(&mut self.bytes), std::mem::take(&mut self.ends));
        if !(256..=2048).contains(&bytes.capacity()) || !(16..=64).contains(&ends.capacity()) { return }
        (bytes.clear(), ends.clear());
        let _ = ROOMS.try_with(|rooms| if let Ok(mut rooms) = rooms.try_borrow_mut() && rooms.len() < 64 { rooms.push((bytes, ends)) });
    }
}

impl Block {
    pub(crate) fn spare() -> Block {
        let (bytes, ends) = ROOMS.with_borrow_mut(Vec::pop).unwrap_or_else(|| (Vec::with_capacity(256), Vec::with_capacity(16)));
        Block { bytes, ends }
    }

    fn add(&mut self, name: &[&[u8]], value: &[&[u8]]) {
        name.iter().for_each(|part| self.bytes.extend_from_slice(part));
        let name = self.bytes.len();
        value.iter().for_each(|part| self.bytes.extend_from_slice(part));
        self.ends.push((name, self.bytes.len()));
    }

    pub(crate) fn fields(&self) -> impl Iterator<Item = (&[u8], &[u8])> + Clone {
        let starts = std::iter::once(0).chain(self.ends.iter().map(|e| e.1));
        starts.zip(&self.ends).map(|(start, &(name, value))| (&self.bytes[start..name], &self.bytes[name..value]))
    }
}

impl Table {
    fn field(&self, index: usize) -> Option<(&[u8], &[u8])> {
        if index <= STATIC.len() { return index.checked_sub(1).map(|i| (STATIC[i].0.as_bytes(), STATIC[i].1.as_bytes())) }
        self.entries.get(index - STATIC.len() - 1).map(|(field, name)| field.split_at(*name))
    }

    fn evict(&mut self, size: usize) {
        while self.used > size { let (field, _) = self.entries.pop_back().unwrap_or_default(); self.used -= field.len() + 32; }
    }

    fn add(&mut self, field: &[u8], name: usize) {
        let size = field.len() + 32;
        self.evict(self.size.saturating_sub(size));
        if size > self.size { return }
        self.entries.push_front((field.to_vec(), name));
        self.used += size;
    }

    fn decode(&mut self, block: &[u8], length: usize, limits: (usize, usize)) -> Result<Fields, u32> {
        self.block(block, length, limits, None).map(|b| b.fields().map(|(n, v)| (n.to_vec(), v.to_vec())).collect())
    }

    fn block(&mut self, block: &[u8], length: usize, limits: (usize, usize), dropped: Option<&mut bool>) -> Result<Block, u32> {
        let mut decoder = Decoder::new(limits, dropped.as_deref().copied());
        let done = self.resume(block, length, limits.1, &mut decoder);
        if let (Some(to), Some(d)) = (dropped, decoder.dropped) { *to = d; }
        done.map(|()| decoder.fields)
    }

    fn resume(&mut self, block: &[u8], length: usize, size: usize, d: &mut Decoder) -> Result<(), u32> {
        while d.open.is_some() || d.at < block.len() {
            let start = d.fields.ends.last().map_or(0, |e| e.1);
            let (add, name, whole) = if let Some((add, name)) = d.open { (add, name, false) } else {
                let (bits, add) = match block[d.at] { 0x80.. => (7, false), 0x40.. => (6, true), 0x20.. => (5, false), _ => (4, false) };
                let mut at = d.at;
                let index = integer(block, &mut at, bits, length)?;
                if bits == 5 {
                    if index > self.limit { return Err(COMPRESSION_ERROR) }
                    (self.size, _, d.at) = (index, self.evict(index), at);
                    continue;
                }
                let named = index != 0 || bits == 7;
                let (known, value) = if named { self.field(index).ok_or(COMPRESSION_ERROR)? } else { Default::default() };
                d.at = at;
                d.fields.bytes.extend_from_slice(known);
                let name = named.then_some(d.fields.bytes.len());
                if bits == 7 { d.fields.bytes.extend_from_slice(value); }
                d.open = Some((add, name));
                (add, name, bits == 7)
            };
            let skip = d.dropped == Some(true) && !add;
            let name = if let Some(name) = name { name } else {
                d.string(block, length, size)?;
                let name = d.fields.bytes.len();
                if skip && d.last == 0 || name == start { return Err(PROTOCOL_ERROR) }
                if !skip { d.last = name - start; }
                d.open = Some((add, Some(name)));
                name
            };
            if !whole {
                d.string(block, length, size)?;
                if !skip { d.last = d.fields.bytes.len() - name; }
            }
            let to = &d.fields.bytes;
            d.left = d.left.checked_sub(to.len() - start).ok_or(ENHANCE_YOUR_CALM)?;
            if add { self.add(&to[start..], name - start); }
            if d.dropped == Some(false) { d.dropped = Some(drops(&to[start..name], &to[name..], &mut d.seen)); }
            d.fields.ends.push((name, to.len()));
            d.open = None;
        }
        Ok(())
    }
}

fn squeeze(block: &mut Vec<u8>, limit: usize, d: &mut Decoder) {
    let (mut at, mut runs, mut run) = (d.scanned, Vec::new(), None::<(usize, usize, usize, usize)>);
    while at < block.len() {
        if d.strings > 0 {
            let Ok(len) = integer(block, &mut at, 7, usize::MAX) else { break };
            (at, d.strings) = (at + len, d.strings - 1);
            continue;
        }
        let start = at;
        let bits = match block[at] { 0x80.. => 7, 0x40.. => 6, 0x20.. => 5, _ => 4 };
        let Ok(index) = integer(block, &mut at, bits, usize::MAX) else { break };
        if bits == 5 {
            if index > limit { break }
            let (first, min) = run.map_or((start, index), |r| (r.0, r.2.min(index)));
            run = Some((first, at, min, index));
            continue;
        }
        runs.extend(run.take());
        d.strings = if bits == 7 { 0 } else if index == 0 { 2 } else { 1 };
    }
    d.scanned = run.map_or(at, |r| r.0);
    runs.extend(run);
    for (first, end, min, last) in runs.into_iter().rev() {
        let mut out = Vec::with_capacity(8);
        if min != last { write_integer(&mut out, 0x20, 5, min); }
        write_integer(&mut out, 0x20, 5, last);
        let less = (end - first).saturating_sub(out.len());
        if less == 0 { continue }
        block.splice(first..end, out);
        for at in [&mut d.at, &mut d.scanned] { if *at > first { *at -= less; } }
    }
}

fn drops(name: &[u8], value: &[u8], seen: &mut [bool; 4]) -> bool {
    let Some(own) = name.strip_prefix(b":") else { return refused(name, value) };
    let Some(i) = [&b"method"[..], b"scheme", b"path", b"authority"].iter().position(|p| *p == own) else { return true };
    refused(name, value) || std::mem::replace(&mut seen[i], true) || value.is_empty()
}

pub(crate) fn refused(name: &[u8], value: &[u8]) -> bool {
    name.strip_prefix(b":").unwrap_or(name).iter().fold(false, |bad, &c| bad | (c <= 0x20) | (c == 0x7f) | (c == b':') | c.is_ascii_uppercase()) || value.iter().fold(false, |bad, &c| bad | (c == 0) | (c == b'\n') | (c == b'\r'))
}

fn status<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Option<u16> {
    let mut status = None;
    for (name, value) in fields {
        if refused(name, value) { return None }
        match (name, status) {
            (b":status", None) if value.len() == 3 && value.iter().all(u8::is_ascii_digit) => status = std::str::from_utf8(value).ok()?.parse().ok().filter(|s| *s == 103 || *s >= 200),
            (b"content-length" | b"transfer-encoding", Some(200..)) if value.contains(&b' ') => return None,
            _ if name.starts_with(b":") => return None,
            _ => {}
        }
        status?;
    }
    status
}

#[derive(Debug)]
pub(crate) struct AskedHead { text: String, ends: Vec<(usize, usize)>, pub ended: bool }

impl AskedHead {
    pub fn line(&self) -> &str { &self.text[..self.ends[0].1] }

    pub fn headers(&self) -> impl Iterator<Item = (&str, &str)> + Clone {
        self.ends.windows(2).map(|w| (&self.text[w[0].1..w[1].0], &self.text[w[1].0..w[1].1]))
    }

    pub fn text(&self) -> Vec<u8> { head_text(self.line().as_bytes(), self.headers()) }
}

impl Drop for AskedHead {
    fn drop(&mut self) {
        drop(Block { bytes: std::mem::take(&mut self.text).into_bytes(), ends: std::mem::take(&mut self.ends) });
    }
}

#[derive(Debug)]
pub(crate) enum Asked { Fields(AskedHead), Text(Vec<u8>) }

impl Asked {
    pub fn refused() -> Asked { Asked::Text(b"-\r\n\r\n".to_vec()) }

    fn new(mut head: Block, ended: bool) -> Asked {
        let named = head.fields().skip(1).all(|(name, _)| !name.is_empty());
        let plain = std::str::from_utf8(&head.bytes).is_ok_and(|text| head.ends.iter().all(|e| text.is_char_boundary(e.0) && text.is_char_boundary(e.1))) && !twinx_engine::vars::odd(&head.bytes);
        if !named || !plain {
            let line = head.fields().next().map_or(&[][..], |(line, _)| line);
            return Asked::Text(head_text(line, head.fields().skip(1)))
        }
        let text = String::from_utf8(std::mem::take(&mut head.bytes)).unwrap_or_default();
        Asked::Fields(AskedHead { text, ends: std::mem::take(&mut head.ends), ended })
    }
}

fn head_text<T: AsRef<[u8]>>(line: &[u8], headers: impl Iterator<Item = (T, T)>) -> Vec<u8> {
    let mut head = Vec::with_capacity(512);
    head.extend_from_slice(line);
    head.extend_from_slice(b"\r\n");
    for (name, value) in headers { [name.as_ref(), b": ", value.as_ref(), b"\r\n"].iter().for_each(|part| head.extend_from_slice(part)); }
    head.extend_from_slice(b"\r\n");
    head
}

pub(crate) struct Decoded { pub asked: Asked, pub made: usize, pub authority: Option<Authority>, pub chunked: bool }

pub(crate) fn request<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone, end: bool, version: &[u8]) -> Option<Decoded> {
    request_of(fields, end, version, false, false)
}

pub(crate) fn request_cut_off<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone, version: &[u8]) -> Option<Decoded> {
    request_of(fields, false, version, false, true)
}

fn request_of<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone, end: bool, version: &[u8], sound: bool, cut_off: bool) -> Option<Decoded> {
    let mut pseudo: [Option<&[u8]>; 4] = [None; 4];
    let (mut cookies, mut host, mut length, mut before, mut crumb, mut from, mut before_path) = (false, None, None, 0, None, None, false);
    for (name, value) in fields.clone() {
        if !sound && refused(name, value) { return None }
        if let Some(own) = name.strip_prefix(b":") {
            let i = [&b"method"[..], b"scheme", b"path", b"authority"].iter().position(|p| *p == own)?;
            if value.is_empty() || pseudo[i].replace(value).is_some() { return None }
            if i == 3 { from = from.or(Some(before)); }
            if i == 2 { before_path = from.is_some() && version != b"HTTP/3.0"; }
            continue;
        }
        match name { b"cookie" => { cookies = true; crumb = crumb.or(Some(before)); } b"host" => { host = Some(value); if version != b"HTTP/3.0" { from = from.or(Some(before)); } } b"content-length" => length = Some(value), _ => {} }
        if name != b"cookie" { before += 1; }
    }
    let [Some(method), Some(scheme), Some(path), authority] = pseudo else { return None };
    if !method.iter().all(|&c| c.is_ascii_uppercase() || c == b'_' || c == b'-') { return None }
    let scheme_char = |(i, &c): (usize, &u8)| c.is_ascii_alphabetic() || i > 0 && (c.is_ascii_digit() || b"+-.".contains(&c));
    let valid = scheme.iter().enumerate().all(scheme_char) && path.iter().all(|&c| c > 0x20 && c != 0x7f);
    let missing = end && length.and_then(|l| std::str::from_utf8(l).ok()?.parse::<u64>().ok()).is_some_and(|n| n > 0);
    if !valid || !cut_off && (missing || host.is_none() && authority.is_none() || authority.zip(host).is_some_and(|(a, h)| a != h)) { return None }
    let mut head = Block::spare();
    head.add(&[method, b" ", path, b" ", version], &[]);
    fields.clone().filter(|(name, _)| !name.starts_with(b":") && *name != b"cookie").for_each(|(name, value)| head.add(&[name], &[value]));
    let sent = head.ends.len();
    if cookies {
        head.bytes.extend_from_slice(b"cookie");
        let name = head.bytes.len();
        for (i, (_, value)) in fields.filter(|(name, _)| *name == b"cookie").enumerate() {
            if i > 0 { head.bytes.extend_from_slice(b"; "); }
            head.bytes.extend_from_slice(value);
        }
        head.ends.push((name, head.bytes.len()));
    }
    if let (Some(a), None) = (authority, host) { head.add(&[b"host"], &[a]); }
    let chunked = length.is_none() && !end;
    if chunked { head.add(&[b"transfer-encoding"], &[b"chunked"]); }
    let made = head.ends.len() - sent;
    let after_kept = version == b"HTTP/3.0";
    let from = from.map(|at| Authority { at: if after_kept { crumb.unwrap_or(before) } else { at }, after_kept, before_path });
    Some(Decoded { asked: Asked::new(head, end), made, authority: from, chunked })
}

#[derive(Debug)]
pub struct Answered { status: u16, block: Block }

impl Answered {
    pub(crate) fn new(status: u16) -> Answered {
        Answered { status, block: Block::spare() }
    }

    pub(crate) fn add(&mut self, name: &str, value: &[u8]) {
        let Block { bytes, ends } = &mut self.block;
        bytes.extend_from_slice(name.as_bytes());
        let named = bytes.len();
        bytes.extend_from_slice(value);
        ends.push((named, bytes.len()));
    }

    pub(crate) fn length(&self) -> usize {
        self.block.bytes.len() + 4 * self.block.ends.len() + 2
    }

    pub(crate) fn sound(&self) -> bool {
        !self.block.bytes.contains(&b'\n') && self.block.fields().all(|(name, _)| !name.contains(&b':')) && crate::vars::plain(&self.block.bytes)
    }

    pub(crate) fn text(&self, to: &mut Vec<u8>) {
        self.block.fields().for_each(|(name, value)| [name, b": ", value, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p)));
        to.extend_from_slice(b"\r\n");
    }

    fn fields(&self) -> (Vec<(&[u8], &[u8])>, bool) {
        let mut chunked = false;
        let mut headers = Vec::with_capacity(self.block.ends.len());
        for (name, value) in self.block.fields() {
            chunked |= name.eq_ignore_ascii_case(b"transfer-encoding") && value.get(..7).is_some_and(|v| v.eq_ignore_ascii_case(b"chunked"));
            if !own_to_a_connection(name) { headers.push((name, value.trim_ascii())); }
        }
        (headers, chunked)
    }
}

fn own_to_a_connection(name: &[u8]) -> bool {
    ["connection", "keep-alive", "transfer-encoding"].iter().any(|h| name.eq_ignore_ascii_case(h.as_bytes()))
}

pub(crate) fn answer_head(head: &[u8]) -> Option<(u16, Vec<(&[u8], &[u8])>)> {
    let mut lines = head.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = std::str::from_utf8(lines.next()?.split(|&c| c == b' ').nth(1)?).ok()?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        let at = line.iter().position(|&c| c == b':')?;
        let (name, value) = (&line[..at], line[at + 1..].trim_ascii());
        if !own_to_a_connection(name) { headers.push((name, value)); }
    }
    Some((status, headers))
}

pub(crate) fn header_block(status: u16, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    match [200, 204, 206, 304, 400, 404, 500].iter().position(|&s| s == status) {
        Some(i) => out.push(0x88 + i as u8),
        None => out.extend(format!("\x48\x03{status:03}").bytes()),
    }
    const OWN: [(&str, u8); 6] = [("server", 54), ("date", 33), ("content-type", 31), ("content-length", 28), ("last-modified", 44), ("location", 46)];
    let mut placed = Vec::new();
    for (name, index) in OWN {
        let Some(i) = headers.iter().position(|h| h.0.eq_ignore_ascii_case(name.as_bytes())) else { continue };
        out.push(0x40 | index);
        if index == 28 { write_integer(&mut out, 0, 7, headers[i].1.len()); out.extend_from_slice(headers[i].1); } else { write_string(&mut out, headers[i].1, false); }
        placed.push(i);
    }
    literals(&mut out, headers.iter().enumerate().filter(|(i, _)| !placed.contains(i)).map(|(_, h)| h));
    out
}

fn literals<'a, T: AsRef<[u8]> + 'a>(out: &mut Vec<u8>, fields: impl Iterator<Item = &'a (T, T)>) {
    for (name, value) in fields {
        out.push(0);
        write_string(out, name.as_ref(), true);
        write_string(out, value.as_ref(), false);
    }
}

const READ_IN_PLACE: usize = 64;

fn pseudo_fields<'a>(out: &mut Vec<u8>, method: &[u8], scheme: &[u8], authorities: impl Iterator<Item = &'a [u8]>, path: &[u8]) {
    let mut field = |index: u8, held: &[&[u8]], value: &[u8]| match held.iter().position(|h| *h == value) {
        Some(i) => out.push(0x80 | (index + i as u8)),
        None => { out.push(index); write_string(out, value, false); }
    };
    field(2, &[b"GET", b"POST"], method);
    field(6, &[b"http", b"https"], scheme);
    for authority in authorities { field(1, &[], authority); }
    field(4, &[b"/", b"/index.html"], path);
}

fn read_frames(out: &mut Vec<u8>, plain: &mut crate::stream::Plain, sid: u32, whole: usize) -> usize {
    #[cfg(test)]
    if tests::OLD_WAY.get() { return tests::read_frames_the_old_way(out, plain, sid, whole) }
    let (begun, piece) = (out.len(), crate::http::PIECE as usize);
    out.reserve(piece + 9 * piece.div_ceil(whole));
    let in_place = (plain.left().min(piece as u64) as usize).div_ceil(whole) <= READ_IN_PLACE;
    let n = if in_place { plain.read_apart(out, piece, whole, 9) } else { read_and_move(out, plain, whole) };
    for i in 0..n.div_ceil(whole) {
        let (len, to) = (whole.min(n - i * whole), begun + i * (whole + 9));
        out[to..to + 3].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
        out[to + 3..to + 5].copy_from_slice(&[DATA, 0]);
        out[to + 5..to + 9].copy_from_slice(&sid.to_be_bytes());
    }
    n
}

const LAID_WHOLE: usize = crate::http::PIECE as usize / READ_IN_PLACE;

#[derive(Default)]
struct Laid { room: Option<(usize, usize, usize)>, records: Vec<Vec<u8>>, len: usize }

impl Laid {
    fn ready(&mut self, stream: &Stream) {
        if self.len > 0 { return }
        self.room = match stream { Stream::Server(s, None) => s.get_ref().1.in_place(0), _ => None };
        #[cfg(test)]
        if tests::OLD_WAY.get() { self.room = None; }
    }

    fn add(&mut self, (front, most, tail): (usize, usize, usize), end: usize) {
        while self.records.len() * most < end {
            let mut record = Vec::with_capacity(front + most + tail);
            record.resize(front, 0);
            self.records.push(record);
        }
    }

    fn push(&mut self, mut bytes: &[u8]) {
        let Some(room) = self.room else { return };
        self.add(room, self.len + bytes.len());
        while !bytes.is_empty() {
            let (now, rest) = bytes.split_at(bytes.len().min(room.1 - self.len % room.1));
            self.records[self.len / room.1].extend_from_slice(now);
            self.len += now.len();
            bytes = rest;
        }
    }

    fn read(&mut self, plain: &mut crate::stream::Plain, sid: u32, whole: usize, ends: bool) -> usize {
        let Some(room @ (front, most, _)) = self.room else { return 0 };
        let want = plain.left().min(crate::http::PIECE) as usize;
        let (begun, end) = (self.len, self.len + want + 9 * want.div_ceil(whole));
        self.add(room, end);
        let starts: Vec<*mut u8> = self.records.iter_mut().map(|r| r.as_mut_ptr()).collect();
        let spans = |mut at: usize, len: usize| {
            let (starts, to) = (&starts, at + len);
            std::iter::from_fn(move || {
                let n = (most - at % most).min(to - at);
                let place = (n > 0).then(|| (unsafe { starts[at / most].add(front + at % most) }, n));
                at += n;
                place
            })
        };
        let (mut at, mut places) = (begun, Vec::with_capacity(want.div_ceil(whole) + 4));
        for from in (0..want).step_by(whole) {
            let len = whole.min(want - from);
            let last = ends && from + len == want && want as u64 == plain.left();
            let (head, mut done) = (frame_head(DATA, if last { END_STREAM } else { 0 }, sid, len), 0);
            for (place, n) in spans(at, 9) {
                unsafe { std::ptr::copy_nonoverlapping(head[done..done + n].as_ptr(), place, n) }
                done += n;
            }
            places.extend(spans(at + 9, len).map(|(place, n)| libc::iovec { iov_base: place.cast(), iov_len: n }));
            at += 9 + len;
        }
        let n = unsafe { plain.read_to(&places, want) };
        if n == 0 { self.records.truncate(begun.div_ceil(most)); return 0 }
        for (i, record) in self.records.iter_mut().enumerate().skip(begun / most) { unsafe { record.set_len(front + most.min(end - i * most)) } }
        self.len = end;
        n
    }

    fn take(&mut self) -> Vec<Vec<u8>> {
        self.len = 0;
        std::mem::take(&mut self.records)
    }

    fn back(&mut self, out: &mut Vec<u8>) {
        let Some((front, ..)) = self.room.filter(|_| self.len > 0) else { return };
        let mut all = Vec::with_capacity(self.len + out.len());
        self.take().iter().for_each(|r| all.extend_from_slice(&r[front..]));
        all.append(out);
        *out = all;
    }

    fn queue(&mut self, stream: &mut Stream, out: &mut Vec<u8>) -> Option<usize> {
        let len = self.len + out.len();
        match stream {
            Stream::Server(s, None) if self.len > 0 && self.room.is_some() && s.get_ref().1.in_place(len) == self.room => {
                self.push(out);
                out.clear();
                #[cfg(test)]
                tests::LAID.set(tests::LAID.get() + 1);
                s.get_mut().1.write_in_place(self.take()).then_some(len)
            }
            _ => { self.back(out); Some(0) }
        }
    }
}

fn read_and_move(out: &mut Vec<u8>, plain: &mut crate::stream::Plain, whole: usize) -> usize {
    let begun = out.len();
    out.extend_from_slice(&[0; 9]);
    let n = plain.read(out, crate::http::PIECE as usize);
    if n == 0 { out.truncate(begun); return 0 }
    let frames = n.div_ceil(whole);
    out.resize(begun + n + 9 * frames, 0);
    for i in (1..frames).rev() {
        let (len, from) = (whole.min(n - i * whole), begun + 9 + i * whole);
        out.copy_within(from..from + len, from + 9 * i);
    }
    n
}

fn header_frames(out: &mut Vec<u8>, sid: u32, block: &[u8], frame_size: usize, end: bool) {
    let mut parts = block.chunks(frame_size).peekable();
    let mut kind = HEADERS;
    while let Some(part) = parts.next() {
        let flags = if parts.peek().is_none() { END_HEADERS } else { 0 } | if kind == HEADERS && end { END_STREAM } else { 0 };
        frame(out, kind, flags, sid, part);
        kind = CONTINUATION;
    }
}

fn frame_head(kind: u8, flags: u8, sid: u32, len: usize) -> [u8; 9] {
    let ([_, a, b, c], [d, e, f, g]) = ((len as u32).to_be_bytes(), sid.to_be_bytes());
    [a, b, c, kind, flags, d, e, f, g]
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, sid: u32, payload: &[u8]) {
    out.extend_from_slice(&frame_head(kind, flags, sid, payload.len()));
    out.extend_from_slice(payload);
}

pub(crate) fn fixed_block(head: &[u8]) -> Option<Vec<u8>> {
    answer_head(head).map(|(status, headers)| header_block(status, &headers))
}

#[cfg(test)]
pub(crate) fn block_fields(block: &[u8]) -> Fields {
    Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE }.decode(block, block.len(), (4, 8192)).unwrap()
}

pub(crate) fn request_text(fields: &Block) -> Option<Vec<u8>> {
    request_of(fields.fields(), true, b"HTTP/1.1", true, false).map(|head| match head.asked { Asked::Fields(fields) => fields.text(), Asked::Text(text) => text })
}

#[derive(Default)]
struct Open {
    send: i64, recv: i64, head: Option<(Asked, usize, Option<Authority>)>, ended: bool, reading: Option<Reading>,
    body: Option<UnboundedSender<Vec<u8>>>, taker: Option<UnboundedReceiver<Vec<u8>>>,
    declared: Option<u64>, got: u64, chunked: bool, bad: bool, passing: std::rc::Rc<Passing>, queued: i64, gathered: (Vec<u8>, i64),
    answer: Option<Vec<u8>>, sent: usize, end: Option<Ended>, closed: bool, more: bool, taken: Option<Taken>, untold: usize, plain: Option<crate::stream::Plain>, fed: usize,
    number: u64, exchange: u32, block: usize,
    early: Option<bool>,
    at_once: bool,
    short: Option<Block>,
    widened: bool,
    chunk: usize,
    body_timeout: Duration,
    heard: Option<Instant>,
    stalled: Option<Instant>,
    expired: Option<Arc<std::sync::atomic::AtomicBool>>,
    heard_body: std::rc::Rc<crate::http::Heard>,
    held: std::rc::Rc<std::cell::RefCell<Vec<crate::limit::Held>>>,
}

#[derive(Default)]
struct Passing { pending: std::cell::RefCell<VecDeque<i64>>, taken: std::cell::Cell<i64> }

impl Passing {
    fn take(&self) -> bool {
        let size = self.pending.borrow_mut().pop_front().unwrap_or(0);
        size > 0 && self.taken.replace(self.taken.get() + size) == 0
    }
}

impl Open {
    fn gather(&mut self, part: Vec<u8>, size: i64) -> bool {
        if self.gathered.0.len() + part.len() > FRAME && !self.pass() { return false }
        if self.body.is_none() { return false }
        if self.gathered.0.is_empty() { self.gathered.0 = part; } else { self.gathered.0.extend_from_slice(&part); }
        (self.gathered.1, self.queued) = (self.gathered.1 + size, self.queued + size);
        true
    }

    fn pass(&mut self) -> bool {
        let (part, size) = std::mem::take(&mut self.gathered);
        if part.is_empty() { return true }
        let passed = self.body.as_ref().is_some_and(|body| body.send(part).is_ok());
        if passed { self.passing.pending.borrow_mut().push_back(size); } else { self.unqueue(); }
        passed
    }

    fn unqueue(&mut self) { (self.passing, self.queued, self.gathered) = Default::default(); }
}

const CLOSED_NODES: usize = 32;

#[derive(Default)]
struct Node { parent: Option<u32>, weight: u16, rank: usize, share: f64, children: BTreeSet<u32>, closed: Option<u64> }

struct Priorities {
    nodes: HashMap<u32, Node>,
    closed: BTreeMap<u64, u32>,
    turn: u64,
}

impl Priorities {
    fn new() -> Priorities {
        Priorities { nodes: HashMap::from([(0, Node { share: 1.0, ..Node::default() })]), closed: BTreeMap::new(), turn: 0 }
    }

    fn open(&mut self, sid: u32, depends: Option<(u32, u16)>) {
        self.make(sid);
        let Some(node) = self.nodes.get_mut(&sid) else { return };
        let new = node.parent.is_none();
        if let Some(turn) = node.closed.take() { self.closed.remove(&turn); }
        if new || depends.is_some() { let (on, weight) = depends.unwrap_or((0, 16)); self.depend(sid, on, weight); }
    }

    fn prioritize(&mut self, sid: u32, on: u32, weight: u16) {
        self.make(sid);
        if self.nodes.get(&sid).is_some_and(|n| n.closed.is_some() || n.parent.is_none()) { self.queue(sid); }
        self.depend(sid, on, weight);
    }

    fn close(&mut self, sid: u32) {
        if self.nodes.get(&sid).is_some_and(|n| n.closed.is_none() && n.parent.is_some()) { self.queue(sid); }
    }

    fn rank(&self, sid: u32) -> (usize, f64) {
        self.nodes.get(&sid).map_or((0, -1.0), |n| (n.rank, -n.share))
    }

    fn make(&mut self, sid: u32) {
        if self.nodes.contains_key(&sid) { return }
        if self.closed.len() >= CLOSED_NODES { self.forget(); }
        self.nodes.insert(sid, Node::default());
    }

    fn queue(&mut self, sid: u32) {
        let Some(node) = self.nodes.get_mut(&sid) else { return };
        if let Some(turn) = node.closed.replace(self.turn) { self.closed.remove(&turn); }
        self.closed.insert(self.turn, sid);
        self.turn += 1;
    }

    fn forget(&mut self) {
        let Some(gone) = self.closed.pop_first().and_then(|(_, sid)| {
            let gone = self.nodes.remove(&sid)?;
            self.nodes.get_mut(&gone.parent?)?.children.remove(&sid);
            Some(gone)
        }) else { return };
        let total: u32 = gone.children.iter().filter_map(|c| self.nodes.get(c)).map(|n| u32::from(n.weight)).sum();
        for &child in &gone.children {
            if let Some(n) = self.nodes.get_mut(&child) { n.weight = (u32::from(gone.weight) * u32::from(n.weight) / total).max(1) as u16; }
            self.place(child, gone.parent.unwrap_or(0));
            self.spread(child);
        }
    }

    fn depend(&mut self, sid: u32, on: u32, weight: u16) {
        let (exclusive, on) = (on >> 31 == 1, on & 0x7fff_ffff);
        let parent = if self.nodes.contains_key(&on) { on } else { 0 };
        let exclusive = exclusive && parent == on;
        let Some(node) = self.nodes.get_mut(&sid) else { return };
        node.weight = weight;
        if let Some(was) = node.parent.filter(|_| self.under(parent, sid)) {
            self.place(parent, was);
            self.spread(parent);
        }
        if self.nodes.get(&parent).is_some_and(|n| n.closed.is_some()) { self.queue(parent); }
        if exclusive {
            let mut children = self.nodes.get_mut(&parent).map(|n| std::mem::take(&mut n.children)).unwrap_or_default();
            children.remove(&sid);
            for child in &children { if let Some(n) = self.nodes.get_mut(child) { n.parent = Some(sid); } }
            if let Some(n) = self.nodes.get_mut(&sid) { n.children.append(&mut children); }
        }
        self.place(sid, parent);
        self.spread(sid);
    }

    fn under(&self, mut sid: u32, top: u32) -> bool {
        let rank = self.rank(top).0;
        while let Some(parent) = self.nodes.get(&sid).and_then(|n| n.parent).filter(|&p| self.rank(p).0 >= rank) {
            if parent == top { return true }
            sid = parent;
        }
        false
    }

    fn place(&mut self, sid: u32, parent: u32) {
        let (rank, share) = self.nodes.get(&parent).map_or((0, 1.0), |n| (n.rank, n.share));
        let Some(node) = self.nodes.get_mut(&sid) else { return };
        (node.rank, node.share) = (rank + 1, share / 256.0 * f64::from(node.weight));
        let was = node.parent.replace(parent);
        if let Some(n) = was.and_then(|was| self.nodes.get_mut(&was)) { n.children.remove(&sid); }
        if let Some(n) = self.nodes.get_mut(&parent) { n.children.insert(sid); }
    }

    fn spread(&mut self, sid: u32) {
        let mut above = vec![sid];
        while let Some((rank, share, children)) = above.pop().and_then(|sid| self.nodes.get(&sid)).map(|n| (n.rank, n.share, n.children.iter().copied().collect::<Vec<_>>())) {
            for child in children {
                let Some(n) = self.nodes.get_mut(&child) else { continue };
                (n.rank, n.share) = (rank + 1, share / 256.0 * f64::from(n.weight));
                if !n.children.is_empty() { above.push(child); }
            }
        }
    }
}

struct Connection {
    out: Vec<u8>,
    laid: Laid,
    streams: BTreeMap<u32, Open>,
    ready: Vec<u32>,
    bad: Vec<u32>,
    block: Option<(u32, u8, Vec<u8>, bool, Decoder)>,
    partial: Option<(Table, Decoder)>,
    last_sid: u32,
    table: Table,
    tree: Priorities,
    limits: (usize, usize),
    send: i64,
    window: i64,
    frame_size: usize,
    recv: i64,
    table_update: bool,
    started: Instant,
    requests: u64,
    goaway: bool,
    keepalive: (u64, Duration, Duration),
    priorities: usize,
    refused: usize,
    concurrent: usize,
    chunk: usize,
    dropped: Option<u32>,
    send_timeout: Option<Duration>,
    preread: i64,
    acked: bool,
    paused: bool,
    skipping: usize,
    received: u64,
    payload: u64,
    untold: Vec<u32>,
    owed: BTreeSet<u32>,
    gathers: Vec<u32>,
    budget: usize,
    goes_on: bool,
    shorts: Option<(usize, usize)>,
    answers: Vec<usize>,
    unwritten: usize,
    overrun: bool,
}

impl Connection {
    fn gathered(&self) -> usize { self.laid.len + self.out.len() }

    fn close(&mut self, sid: u32) {
        if let Some(mut s) = self.streams.remove(&sid) { s.pass(); }
        self.owed.remove(&sid);
        self.tree.close(sid);
    }

    fn flooded(&self) -> bool {
        self.received / 8 > self.payload + UNREAD_ALLOWANCE
    }

    fn goaway(&mut self) {
        frame(&mut self.out, GOAWAY, 0, 0, &[self.last_sid.to_be_bytes(), NO_ERROR.to_be_bytes()].concat());
        self.goaway = true;
    }

    fn expire(&mut self, header: Option<u32>) {
        if let Some(sid) = header { frame(&mut self.out, RST_STREAM, 0, sid, &PROTOCOL_ERROR.to_be_bytes()); self.dropped = Some(sid); }
        let stalled = |s: &Open| s.stalled.zip(self.send_timeout).is_some_and(|(at, t)| at.elapsed() >= t);
        let late: Vec<u32> = self.streams.iter().filter(|(_, s)| s.body.is_some() && s.heard.is_some_and(|h| h.elapsed() >= s.body_timeout) || stalled(s)).map(|(&sid, _)| sid).collect();
        for sid in late {
            if let Some(expired) = self.streams.get(&sid).and_then(|s| s.expired.as_ref()) { expired.store(true, std::sync::atomic::Ordering::Relaxed); }
            self.rst(sid, PROTOCOL_ERROR);
        }
    }

    fn rst(&mut self, sid: u32, code: u32) {
        frame(&mut self.out, RST_STREAM, 0, sid, &code.to_be_bytes());
        self.received += 13;
        self.close(sid);
    }

    fn read(&mut self, buf: &mut Vec<u8>) -> Result<(), u32> {
        let mut at = 0;
        let read = loop {
            let skipped = self.skipping.min(buf.len() - at);
            self.skipping -= skipped;
            at += skipped;
            let Some(head) = buf.get(at..at + 9) else { break Ok(()) };
            let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let sid = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            self.paused = head[3] == DATA && self.block.is_none() && len as i64 <= self.recv && self.streams.get(&sid).is_some_and(|s| s.reading.is_none() && s.answer.is_none() && len as i64 > s.recv);
            if self.paused { break Ok(()) }
            let needed = if head[3] > CONTINUATION { 0 } else if head[3] == GOAWAY { len.min(8) } else { len };
            let Some(payload) = buf.get(at + 9..at + 9 + needed) else { break self.early([head[3], head[4]], sid, &buf[at + 9..], len) };
            self.partial = None;
            if let Err(code) = self.frame(head[3], head[4], sid, payload) { break Err(code) }
            at += 9 + needed;
            self.skipping = len - needed;
        };
        buf.drain(..at);
        self.pass();
        read
    }

    fn pass(&mut self) {
        for sid in std::mem::take(&mut self.gathers) {
            if self.streams.get_mut(&sid).is_some_and(|s| !s.pass()) { self.owed.insert(sid); }
        }
    }

    fn early(&mut self, [kind, flags]: [u8; 2], sid: u32, p: &[u8], len: usize) -> Result<(), u32> {
        self.header([kind, flags], sid, len)?;
        let skip = Self::skip(flags);
        if kind != HEADERS || self.goaway || self.block.is_some() || p.len() <= skip { return Ok(()) }
        let length = len.saturating_sub(skip + if flags & PADDED != 0 { usize::from(p[0]) } else { 0 });
        let whole = if flags & END_HEADERS != 0 { length } else { usize::MAX };
        let (mut table, mut decoder) = self.partial.take().unwrap_or_else(|| (self.table.clone(), Decoder::new(self.limits, Some(false))));
        match table.resume(&p[skip..p.len().min(skip + length)], whole, self.limits.1, &mut decoder) {
            Err(code) if code != AGAIN => { self.last_sid = sid; Err(code) }
            _ => { self.partial = Some((table, decoder)); Ok(()) }
        }
    }

    fn skip(flags: u8) -> usize {
        usize::from(flags & PADDED != 0) + if flags & PRIORITY_FLAG != 0 { 5 } else { 0 }
    }

    fn header(&self, [kind, flags]: [u8; 2], sid: u32, len: usize) -> Result<(), u32> {
        if let Some(b) = &self.block { return if kind == CONTINUATION && b.0 == sid { Ok(()) } else { Err(PROTOCOL_ERROR) } }
        let size = match kind {
            HEADERS => len > Self::skip(flags),
            PRIORITY => len == 5,
            RST_STREAM | WINDOW_UPDATE => len == 4,
            SETTINGS if sid != 0 => return Err(PROTOCOL_ERROR),
            SETTINGS if flags == ACK => len == 0,
            SETTINGS => len % 6 == 0,
            PING => len == 8,
            GOAWAY => len >= 8,
            PUSH_PROMISE | CONTINUATION => return Err(PROTOCOL_ERROR),
            _ => true,
        };
        if size { Ok(()) } else { Err(FRAME_SIZE_ERROR) }
    }

    fn frame(&mut self, kind: u8, flags: u8, sid: u32, p: &[u8]) -> Result<(), u32> {
        self.header([kind, flags], sid, p.len())?;
        if self.block.is_some() { return self.header_block(flags, p) }
        let stray = matches!(kind, PRIORITY | RST_STREAM) && sid == 0 || matches!(kind, PING | GOAWAY) && sid != 0;
        let word = |at: usize| u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]);
        if stray || kind == PRIORITY && word(0) & 0x7fff_ffff == sid { return Err(PROTOCOL_ERROR) }
        match kind {
            DATA => self.data(flags, sid, p),
            HEADERS => self.headers(flags, sid, p),
            PRIORITY => {
                self.priorities -= 1;
                if self.priorities == 0 { return Err(ENHANCE_YOUR_CALM) }
                self.tree.prioritize(sid, word(0), u16::from(p[4]) + 1);
                Ok(())
            }
            SETTINGS => self.settings(flags, p),
            WINDOW_UPDATE => self.window_update(sid, i64::from(word(0) & 0x7fff_ffff)),
            _ => {
                if kind == RST_STREAM {
                    if let Some(s) = self.streams.get(&sid).filter(|s| !s.bad) { s.heard_body.left.set(true); }
                    self.close(sid);
                }
                if kind == PING && flags & ACK == 0 { self.acknowledge(PING, p) } else { Ok(()) }
            }
        }
    }

    fn acknowledge(&mut self, kind: u8, p: &[u8]) -> Result<(), u32> {
        self.overrun = self.answers.len() + self.unwritten >= MOST_ANSWERS;
        if self.overrun { return Err(INTERNAL_ERROR) }
        frame(&mut self.out, kind, ACK, 0, p);
        self.answers.push(self.gathered());
        self.received += 9 + p.len() as u64;
        Ok(())
    }

    fn header_block(&mut self, flags: u8, p: &[u8]) -> Result<(), u32> {
        let Some((_, first, block, _, decoder)) = &mut self.block else { return Ok(()) };
        *first |= flags;
        let (last, size) = (flags & END_HEADERS != 0, self.limits.1);
        if p.is_empty() && !last { return Ok(()) }
        block.extend_from_slice(p);
        let mut done = self.table.resume(block, if last { block.len() } else { usize::MAX }, size, decoder);
        if !last && done == Err(COMPRESSION_ERROR) { done = self.table.resume(block, block.len(), size, decoder); }
        squeeze(block, self.table.limit, decoder);
        if !last && matches!(done, Ok(()) | Err(AGAIN)) { return Ok(()) }
        self.headers_done(done)
    }

    fn headers(&mut self, flags: u8, sid: u32, p: &[u8]) -> Result<(), u32> {
        let (pad, priority) = (usize::from(flags & PADDED != 0), if flags & PRIORITY_FLAG != 0 { 5 } else { 0 });
        if self.goaway { return Ok(()) }
        let padding = if pad == 1 { usize::from(p[0]) } else { 0 };
        if padding > p.len() - pad - priority { return Err(PROTOCOL_ERROR) }
        let depends = (priority > 0).then(|| (u32::from_be_bytes([p[pad], p[pad + 1], p[pad + 2], p[pad + 3]]), u16::from(p[pad + 4]) + 1));
        if sid % 2 == 0 || sid <= self.last_sid || depends.is_some_and(|d| d.0 & 0x7fff_ffff == sid) { return Err(PROTOCOL_ERROR) }
        self.last_sid = sid;
        let early = !self.acked && flags & END_STREAM == 0 && self.preread < 65535;
        let refused = self.streams.len() >= self.concurrent || self.dropped == Some(sid) || early;
        self.refused += usize::from(refused);
        if self.refused > self.concurrent.max(100) + 1 { return Err(NO_ERROR) }
        self.requests += u64::from(!refused);
        if !refused { self.priorities += self.concurrent; self.tree.open(sid, depends); }
        let (requests, timeout, time) = self.keepalive;
        if !refused && (timeout.is_zero() || self.requests >= requests || crate::clock::since(self.started) > time) { self.goaway(); }
        self.block = Some((sid, flags, Vec::new(), refused, Decoder::new(self.limits, Some(false))));
        self.header_block(flags, &p[pad + priority..p.len() - padding])
    }

    fn headers_done(&mut self, done: Result<(), u32>) -> Result<(), u32> {
        let Some((sid, flags, block, refused, decoder)) = self.block.take() else { return Ok(()) };
        let dropped = decoder.dropped == Some(true);
        let (fields, error) = match done { Err(code) if dropped && !refused => (Block::default(), Some(code)), done => (done.map(|()| decoder.fields)?, None) };
        if refused { if self.dropped != Some(sid) { self.rst(sid, REFUSED_STREAM); } return Ok(()) }
        let ended = flags & END_STREAM != 0;
        let shortens = self.shorts.is_some() && ended && !dropped;
        let head = if dropped || shortens { None } else { request_of(fields.fields(), ended, b"HTTP/2.0", true, false) };
        let declared = fields.fields().find(|f| f.0 == b"content-length").and_then(|f| std::str::from_utf8(f.1).ok()?.parse().ok());
        let chunked = head.as_ref().is_some_and(|h| h.chunked);
        let head = head.map(|h| (h.asked, h.made, h.authority));
        let (body, taker) = (!ended).then(tokio::sync::mpsc::unbounded_channel).unzip();
        self.payload += block.len() as u64;
        let short = shortens.then_some(fields);
        self.streams.insert(sid, Open { send: self.window, recv: self.preread, at_once: head.is_none() && short.is_none(), short, head, ended, body, taker, declared, chunked, number: self.requests, block: block.len(), chunk: self.chunk, ..Open::default() });
        self.ready.push(sid);
        error.map_or(Ok(()), Err)
    }

    fn data(&mut self, flags: u8, sid: u32, p: &[u8]) -> Result<(), u32> {
        let size = p.len() as i64;
        let padding = if flags & PADDED != 0 { usize::from(*p.first().ok_or(FRAME_SIZE_ERROR)?) + 1 } else { 0 };
        if padding > p.len() || sid == 0 { return Err(PROTOCOL_ERROR) }
        if size > self.recv { return Err(FLOW_CONTROL_ERROR) }
        self.recv -= size;
        if self.recv < MAX_WINDOW / 4 { frame(&mut self.out, WINDOW_UPDATE, 0, 0, &((MAX_WINDOW - self.recv) as u32).to_be_bytes()); self.recv = MAX_WINDOW; }
        let Some(s) = self.streams.get_mut(&sid) else { return Ok(()) };
        self.payload += p.len() as u64;
        s.heard = s.heard.map(|_| Instant::now());
        if size > s.recv { self.rst(sid, FLOW_CONTROL_ERROR); return Ok(()) }
        if s.reading.is_none() { s.recv -= size; }
        if s.ended && s.early.is_some() { s.early = Some(true); return Ok(()) }
        if s.ended { self.rst(sid, STREAM_CLOSED); return Ok(()) }
        let data = &p[usize::from(padding > 0)..p.len() - padding.saturating_sub(1)];
        (s.ended, s.got) = (flags & END_STREAM != 0, s.got + data.len() as u64);
        s.heard_body.bytes.set(s.got as usize);
        if s.ended && s.reading.is_none() { s.early = Some(false); }
        if !s.bad && s.reading != Some(Reading::Discarded) && s.declared.is_some_and(|n| s.got > n || s.ended && s.got < n) {
            if s.declared == Some(s.got - data.len() as u64) { s.gather(data.to_vec(), size); }
            s.pass();
            (s.bad, s.body, s.exchange) = (true, None, s.exchange + 1);
            self.bad.push(sid);
        }
        let mut part = if s.chunked && !data.is_empty() { [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat() } else { data.to_vec() };
        if s.chunked && s.ended { part.extend_from_slice(b"0\r\n\r\n"); }
        let empty = part.is_empty();
        let begins = s.gathered.0.is_empty();
        let queued = !empty && s.gather(part, size);
        if !queued && !empty { s.unqueue(); }
        if s.ended { s.pass(); s.body = None; return Ok(()) }
        if queued && begins { self.gathers.push(sid); }
        if matches!(s.reading, Some(Reading::Buffered | Reading::Unbuffered)) { s.recv -= size; }
        if !queued { self.owed.insert(sid); }
        Ok(())
    }

    fn taken(&mut self, sid: u32) {
        let Some(s) = self.streams.get_mut(&sid) else { return };
        s.queued -= s.passing.taken.take();
        self.credit(sid);
    }

    fn credit(&mut self, sid: u32) {
        let Some(s) = self.streams.get_mut(&sid) else { return };
        let more = match s.reading { Some(Reading::Buffered) if s.recv < MAX_WINDOW / 4 => MAX_WINDOW / 4, Some(Reading::Unbuffered) => 1, _ => return };
        let grant = Self::target(s) - s.queued - s.recv;
        if !s.ended && grant >= more { frame(&mut self.out, WINDOW_UPDATE, 0, sid, &(grant as u32).to_be_bytes()); s.recv += grant; }
    }

    fn target(s: &Open) -> i64 { if s.reading == Some(Reading::Buffered) && s.widened { MAX_WINDOW } else { PREREAD } }

    fn reading(&mut self, sid: u32, reading: Reading, at_once: bool) {
        let Some(s) = self.streams.get_mut(&sid) else { return };
        s.reading = Some(reading);
        match s.early.take() { Some(_) if reading == Reading::Discarded => s.ended = false, Some(true) => return self.rst(sid, STREAM_CLOSED), _ => {} }
        if reading == Reading::Discarded || reading == Reading::Buffered && !at_once { return }
        self.widen(sid);
    }

    fn widen(&mut self, sid: u32) {
        let Some(s) = self.streams.get_mut(&sid).filter(|s| s.reading.is_some_and(|r| r != Reading::Discarded) && !s.widened) else { return };
        s.widened = true;
        let to = Self::target(s) - s.queued;
        if !s.ended && s.recv < to { frame(&mut self.out, WINDOW_UPDATE, 0, sid, &((to - s.recv).min(MAX_WINDOW) as u32).to_be_bytes()); s.recv = to.min(s.recv + MAX_WINDOW); }
    }

    fn settings(&mut self, flags: u8, p: &[u8]) -> Result<(), u32> {
        if flags == ACK { self.acked = true; return Ok(()) }
        let mut delta = 0;
        for s in p.chunks(6) {
            let (id, value) = (u16::from_be_bytes([s[0], s[1]]), u32::from_be_bytes([s[2], s[3], s[4], s[5]]));
            if id == 2 && value > 1 || id == 5 && !(1 << 14..1 << 24).contains(&value) { return Err(PROTOCOL_ERROR) }
            if id == 4 && i64::from(value) > MAX_WINDOW { return Err(FLOW_CONTROL_ERROR) }
            self.table_update |= id == 1;
            if id == 4 { delta = i64::from(value) - self.window; }
            if id == 5 { self.frame_size = value as usize; }
        }
        self.acknowledge(SETTINGS, &[])?;
        self.window += delta;
        self.streams.values_mut().for_each(|s| s.send += delta);
        Ok(())
    }

    fn window_update(&mut self, sid: u32, window: i64) -> Result<(), u32> {
        if window == 0 { return Err(PROTOCOL_ERROR) }
        if sid == 0 {
            if window > MAX_WINDOW - self.send { return Err(FLOW_CONTROL_ERROR) }
            self.send += window;
            return Ok(());
        }
        let Some(s) = self.streams.get_mut(&sid) else { return Ok(()) };
        if window > MAX_WINDOW - s.send { self.rst(sid, FLOW_CONTROL_ERROR); return Ok(()) }
        s.send += window;
        Ok(())
    }

    fn answer(&mut self, sid: u32, part: Part) {
        let Some(s) = self.streams.get_mut(&sid) else { return };
        for mut hint in part.hints {
            if std::mem::take(&mut self.table_update) { hint.insert(0, 0x20); }
            header_frames(&mut self.out, sid, &hint, self.frame_size, false);
            self.payload += hint.len() as u64;
        }
        if part.head.is_none() && s.answer.is_none() && part.data.is_empty() && part.ended.is_none() { return }
        if let Some((mut block, chunked)) = part.head {
            if std::mem::take(&mut self.table_update) { block.insert(0, 0x20); }
            s.closed = !chunked && part.plain.is_none() && part.data.is_empty() && part.ended == Some(Ended::Whole(Vec::new()));
            header_frames(&mut self.out, sid, &block, self.frame_size, s.closed);
            self.payload += block.len() as u64;
            s.answer = Some(Vec::new());
        }
        let Some(body) = &mut s.answer else { return self.rst(sid, INTERNAL_ERROR) };
        if body.is_empty() { *body = part.data; } else {
            body.drain(..std::mem::take(&mut s.sent));
            body.extend_from_slice(&part.data);
        }
        if part.ended == Some(Ended::Cut) && s.sent == body.len() { return self.rst(sid, INTERNAL_ERROR) }
        (s.end, s.more) = (part.ended, part.more);
        if part.plain.is_some() { (s.plain, s.fed) = (part.plain, 0); }
    }

    #[cfg(test)]
    fn told(&mut self, told: (u32, u32, Told)) {
        let sid = told.0;
        self.hold(told);
        self.send(sid, 0);
    }

    fn hold(&mut self, (sid, number, told): (u32, u32, Told)) {
        if self.streams.get(&sid).is_none_or(|s| s.exchange != number) { return }
        match told {
            Told::Reading(r, timeout, chunk, at_once) => {
                if let Some(s) = self.streams.get_mut(&sid) { (s.chunk, s.body_timeout, s.heard) = (chunk, timeout, (!s.ended && r != Reading::Discarded).then(Instant::now)); }
                self.reading(sid, r, at_once)
            }
            Told::Widen => self.widen(sid),
            Told::Answer(part) => self.answer(sid, part),
            Told::Taken => self.taken(sid),
        }
    }

    fn send_data(&mut self) {
        for sid in std::mem::take(&mut self.owed) { self.credit(sid); }
        let waits = |s: &Open| s.answer.as_ref().is_some_and(|body| s.sent < body.len() || s.end.is_some() || s.more);
        let mut order: Vec<_> = self.streams.iter().filter(|(_, s)| waits(s)).map(|(&sid, _)| (self.tree.rank(sid), sid)).collect();
        order.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let comes = |sid| self.streams.get(sid).map_or(0, |s| (s.answer.as_ref().map_or(0, |body| body.len() - s.sent) + s.plain.as_ref().map_or(0, |f| f.left().min(WAITING as u64) as usize)).min(s.send.max(0) as usize));
        let comes = order.iter().map(|(_, sid)| comes(sid)).sum::<usize>().min(self.send.max(0) as usize);
        if self.laid.len == 0 && (comes <= SMALL || !order.iter().any(|(_, sid)| self.streams.get(sid).is_some_and(|s| s.send > 0 && s.plain.as_ref().is_some_and(|f| f.left() > 0)))) { self.laid.room = None; }
        if self.laid.room.is_none() { grow(&mut self.out, comes); }
        (self.budget, self.goes_on) = (WAITING, false);
        let (mut claimed, mut hungry) = (0, false);
        for (_, sid) in order {
            self.send(sid, claimed);
            if let Some((s, left)) = self.streams.get(&sid).and_then(|s| Some((s, s.plain.as_ref()?.left()))) {
                let can = s.send.min(self.send - claimed) > 0;
                self.goes_on |= can;
                hungry |= can && s.fed < WAITING;
                claimed += s.send.min(WAITING.saturating_sub(s.fed) as i64).min(left.min(WAITING as u64) as i64).max(0);
            }
            if let Some(s) = self.streams.get(&sid).filter(|s| s.more) { claimed += s.send.min(WAITING as i64 - s.untold as i64).max(0); }
        }
        if !hungry { self.streams.values_mut().filter(|s| s.fed >= WAITING).for_each(|s| s.fed = 0); }
    }

    fn written(&mut self) {
        for sid in self.untold.drain(..) {
            let Some(s) = self.streams.get_mut(&sid) else { continue };
            let waiting = s.answer.as_ref().map_or(0, |body| body.len() - s.sent);
            if s.untold == 0 || s.untold + waiting < WAITING { continue }
            if let Some(taken) = &s.taken { taken.add(std::mem::take(&mut s.untold)); }
        }
    }

    fn send(&mut self, sid: u32, claimed: i64) {
        let Some(s) = self.streams.get_mut(&sid) else { return };
        let Some(body) = &mut s.answer else { return };
        let (before, whole, lays) = (s.send, self.frame_size.min(s.chunk), self.laid.room.is_some());
        loop {
            while s.sent < body.len() {
                let rest = body.len() - s.sent;
                let room = s.send.min(self.send - claimed).max(0) as usize;
                let (n, comes) = (rest.min(whole).min(room), s.more || s.plain.is_some() && rest < WAITING.min(room));
                if n == 0 || comes && n == rest && n < whole { break }
                s.closed = s.sent + n == body.len() && s.plain.is_none() && s.end == Some(Ended::Whole(Vec::new()));
                let (flags, data) = (if s.closed { END_STREAM } else { 0 }, &body[s.sent..s.sent + n]);
                if lays {
                    for part in [&self.out[..], &frame_head(DATA, flags, sid, n), data] { self.laid.push(part); }
                    self.out.clear();
                } else { frame(&mut self.out, DATA, flags, sid, data); }
                (s.sent, s.send, self.send, s.untold) = (s.sent + n, s.send - n as i64, self.send - n as i64, s.untold + n);
                self.payload += n as u64;
            }
            let (rest, room) = (body.len() - s.sent, s.send.min(self.send - claimed).max(0) as usize);
            if rest >= whole.min(WAITING) || room <= rest || self.budget == 0 || s.fed >= WAITING { break }
            let Some(plain) = &mut s.plain else { break };
            let comes = plain.left().min(crate::http::PIECE) as usize;
            let straight = rest == 0 && room >= comes && (comes.is_multiple_of(whole) || comes as u64 == plain.left());
            let placed = straight && lays && whole >= LAID_WHOLE;
            let n = if placed {
                self.laid.push(&self.out);
                self.out.clear();
                self.laid.read(plain, sid, whole, s.end == Some(Ended::Whole(Vec::new())))
            } else if straight { read_frames(&mut self.out, plain, sid, whole) } else {
                body.drain(..std::mem::take(&mut s.sent));
                plain.read(body, comes)
            };
            (self.budget, s.fed) = (self.budget.saturating_sub(n), s.fed + n);
            plain.sent(n, 0);
            if n == 0 { s.end = Some(Ended::Cut); }
            if straight { (s.send, self.send, self.payload) = (s.send - n as i64, self.send - n as i64, self.payload + n as u64); }
            if n > 0 && plain.left() > 0 { continue }
            s.plain = None;
            if straight && n > 0 && s.end == Some(Ended::Whole(Vec::new())) {
                if !placed {
                    let last = self.out.len() - 9 - (n - 1) % whole - 1;
                    self.out[last + 4] = END_STREAM;
                }
                s.closed = true;
            }
        }
        if s.untold > 0 { self.untold.push(sid); }
        let waits = s.sent < body.len() || s.plain.is_some() && s.send.min(self.send - claimed) <= 0;
        s.stalled = waits.then(|| s.stalled.filter(|_| s.send == before).unwrap_or_else(Instant::now));
        if s.sent < body.len() { return }
        if s.plain.is_some() { return (*body, s.sent) = (Vec::new(), 0) }
        (*body, s.sent) = (Vec::new(), 0);
        match s.end.take() {
            Some(Ended::Cut) => return self.rst(sid, INTERNAL_ERROR),
            Some(Ended::Whole(trailers)) if !s.closed => {
                let mut block = Vec::new();
                literals(&mut block, trailers.iter());
                if block.is_empty() { frame(&mut self.out, DATA, END_STREAM, sid, &[]); } else { header_frames(&mut self.out, sid, &block, self.frame_size, true); }
                self.payload += block.len() as u64;
                s.closed = true;
            }
            _ => {}
        }
        if !s.closed { return }
        if !s.ended { frame(&mut self.out, RST_STREAM, 0, sid, &NO_ERROR.to_be_bytes()); }
        self.close(sid);
    }
}

struct Hearing { hears: bool, heard: bool, failed: Option<u32> }

impl Hearing {
    fn poll(&mut self, c: &mut Connection, stream: &mut Stream, buf: &mut Vec<u8>, cx: &mut Context) -> Poll<()> {
        while self.hears && !c.paused && !c.flooded() && c.ready.len() < c.concurrent {
            match ready!(std::pin::pin!(lend(stream, buf, usize::MAX)).poll(cx)) {
                Ok(n) if n > 0 => c.received += n as u64,
                _ => { self.hears = false; break }
            }
            self.heard = true;
            self.failed = c.read(buf).err();
            self.hears = self.failed.is_none();
        }
        if c.overrun { Poll::Ready(()) } else { Poll::Pending }
    }

    async fn write(&mut self, c: &mut Connection, stream: &mut Stream, buf: &mut Vec<u8>, (out, queued): (&[u8], usize), time: Option<Duration>) -> bool {
        let (ends, mut at) = (std::mem::take(&mut c.answers), 0);
        c.unwritten = ends.len() - ends.partition_point(|&end| end <= queued);
        loop {
            let done = at == out.len();
            let step = within(time, std::future::poll_fn(|cx| {
                let step = if done { Pin::new(&mut *stream).poll_flush(cx).map_ok(|()| 0) } else { Pin::new(&mut *stream).poll_write(cx, &out[at..]) };
                if let Poll::Ready(step) = step { return Poll::Ready(Some(step)) }
                self.poll(c, stream, buf, cx).map(|()| None)
            })).await.flatten();
            match step {
                Some(Ok(_)) if done => return true,
                Some(Ok(n)) if n > 0 => at += n,
                Some(Err(e)) if !done && e.kind() == std::io::ErrorKind::Interrupted => {}
                _ => return false,
            }
            c.unwritten = ends.len() - ends.partition_point(|&end| end <= at);
        }
    }
}

pub async fn serve(config: Arc<Config>, mut stream: Stream, mut buf: Vec<u8>, mut addrs: Addrs, _busy: Option<Busy>) {
    let level = &crate::http::server_when_read(&config, addrs.0, addrs.3.as_deref(), None).level;
    let first_timeout = crate::http::default_server(&config, addrs.0).level.client_header_timeout;
    let (limits, keepalive) = (level.large_header_buffers, (level.keepalive_requests, level.keepalive_timeout, level.keepalive_time));
    let lingers = level.lingering_close.is_some().then(|| crate::http::lingering(level));
    let send = crate::http::send_timeout(level);
    let (concurrent, header_timeout) = (level.http2_max_concurrent_streams, level.client_header_timeout);
    let table = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
    let mut c = Connection { out: Vec::new(), laid: Laid::default(), streams: BTreeMap::new(), ready: Vec::new(), bad: Vec::new(), block: None, partial: None, last_sid: 0, table, tree: Priorities::new(), limits, send: 65535, window: 65535, frame_size: 16384, recv: MAX_WINDOW, table_update: false, started: crate::clock::tick_instant(), requests: 0, goaway: false, keepalive, priorities: concurrent.max(100), refused: 0, concurrent, chunk: level.http2_chunk_size, dropped: None, send_timeout: send, preread: level.http2_body_preread_size, acked: false, paused: false, skipping: 0, received: buf.len() as u64, payload: 0, untold: Vec::new(), owed: BTreeSet::new(), gathers: Vec::new(), shorts: None, budget: 0, goes_on: false, answers: Vec::new(), unwritten: 0, overrun: false };
    if crate::http::short::over_h2(&config, addrs.0) {
        let own = &crate::http::default_server(&config, addrs.0).level;
        c.shorts = Some((own.header_buffer, own.large_header_buffers.1));
    }
    frame(&mut c.out, SETTINGS, 0, 0, &[&[0, 3][..], &(concurrent as u32).to_be_bytes(), &[0, 4], &(c.preread as u32).to_be_bytes(), &[0, 5, 0, 0xff, 0xff, 0xff]].concat());
    frame(&mut c.out, WINDOW_UPDATE, 0, 0, &((MAX_WINDOW - 65535) as u32).to_be_bytes());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (mut preface, mut begun, mut failed, mut partial, mut reads, mut idle) = (false, false, None, None::<(u32, Instant)>, true, None::<(u64, Instant)>);
    if level.tcp_nodelay && !crate::http::nodelay_settled(&config, addrs.0, addrs.3.is_some(), false) { stream.socket(|s| s.set_tcp_nodelay(true)); }
    loop {
        if crate::http::shutting() && !c.goaway { c.goaway(); }
        let read = if failed.is_some() { Ok(()) } else if preface { c.read(&mut buf) } else if buf.len() < PREFACE.len() { Ok(()) } else if buf.starts_with(PREFACE) { preface = true; buf.drain(..PREFACE.len()); c.read(&mut buf) } else { Err(PROTOCOL_ERROR) };
        if c.overrun { return }
        if c.flooded() {
            c.laid.back(&mut c.out);
            frame(&mut c.out, GOAWAY, 0, 0, &[c.last_sid.to_be_bytes(), NO_ERROR.to_be_bytes()].concat());
            if write_all(&mut stream, &c.out, send).await { crate::http::close(&mut stream, None).await; }
            return;
        }
        let (bad, answered): (Vec<u32>, Vec<u32>) = std::mem::take(&mut c.bad).into_iter().partition(|sid| c.streams.get(sid).is_none_or(|s| s.answer.is_none()));
        answered.into_iter().for_each(|sid| c.rst(sid, INTERNAL_ERROR));
        let bad = bad.into_iter().map(|sid| (sid, true));
        for (sid, bad) in std::mem::take(&mut c.ready).into_iter().map(|sid| (sid, false)).chain(bad) {
            let Some(s) = c.streams.get_mut(&sid) else { continue };
            if s.bad && !bad { continue }
            if let Some((fields, header_buffers)) = s.short.take().zip(c.shorts) {
                match crate::http::short::answer_h2(&config, &addrs, header_buffers, &fields, (s.number, s.block)) {
                    Some(crate::http::short::Framed::Whole(chunk, (block, data))) => {
                        #[cfg(test)]
                        tests::QUICK.set(tests::QUICK.get() + 1);
                        (s.reading, s.chunk) = (Some(Reading::Discarded), chunk);
                        crate::shm::count(crate::shm::Stat::Requests);
                        let _ = tx.send((sid, s.exchange, Told::Answer(Part { head: Some((block, false)), data, ended: Some(Ended::Whole(Vec::new())), ..Part::default() })));
                        continue
                    }
                    Some(crate::http::short::Framed::Proxied(chunk)) => {
                        (s.reading, s.chunk) = (Some(Reading::Discarded), chunk);
                        let start = Start::of(s, c.started, (tx.clone(), sid));
                        let (taken, sent) = sending(0);
                        s.taken = Some(taken);
                        crate::clock::begin(Box::pin(proxied(config.clone(), addrs.clone(), (fields, header_buffers), start, sent))).await;
                        continue
                    }
                    None => {}
                }
                let head = request_of(fields.fields(), true, b"HTTP/2.0", true, false);
                (s.at_once, s.head) = (head.is_none(), head.map(|h| (h.asked, h.made, h.authority)));
            }
            let (request, made, authority, taker) = match s.head.take().filter(|_| !bad) {
                Some((asked, made, authority)) => (asked, made, authority, s.taker.take()),
                None => (Asked::refused(), 0, None, None),
            };
            let (config, addrs) = (config.clone(), addrs.clone());
            if taker.is_some() { s.expired = Some(Arc::default()); }
            let start = Start::of(s, c.started, (tx.clone(), sid));
            let origin = start.origin((made, authority), None);
            let (taken, sent) = sending(0);
            s.taken = Some(taken);
            let (taken, passing, number) = (tx.clone(), s.passing.clone(), s.exchange);
            let taken = move || if passing.take() { let _ = taken.send((sid, number, Told::Taken)); };
            let tell = move |part| start.tell(part);
            crate::clock::begin(Box::pin(exchanging(config, (request, header_block), (taker, taken), addrs, origin, (tell, LARGE_PIPE), sent))).await;
        }
        let mut heard = false;
        while read.is_ok() && let Ok(told) = rx.try_recv() {
            if c.out.capacity() == 0 { c.out = buffer(); }
            c.hold(told);
            heard = true;
        }
        if heard && c.paused { continue }
        c.laid.ready(&stream);
        c.send_data();
        let started = c.block.as_ref().map(|b| b.0).or_else(|| buf.get(..9).filter(|h| preface && h[3] == HEADERS).map(|h| u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff));
        partial = started.filter(|&sid| c.dropped != Some(sid)).map(|sid| partial.filter(|p| p.0 == sid).unwrap_or((sid, Instant::now())));
        let bodies = c.streams.values().filter(|s| s.body.is_some()).filter_map(|s| Some(s.heard? + s.body_timeout));
        let stalled = c.streams.values().filter_map(|s| Some(s.stalled? + send?));
        let wake = partial.map(|p| p.1 + header_timeout).into_iter().chain(bodies).chain(stalled).min();
        failed = failed.or(read.err());
        if let Some(code) = failed.filter(|_| !c.streams.values().any(|s| s.at_once)) {
            c.laid.back(&mut c.out);
            frame(&mut c.out, GOAWAY, 0, 0, &[c.last_sid.to_be_bytes(), code.to_be_bytes()].concat());
            if !write_all(&mut stream, &c.out, send).await { return }
            return crate::http::close(&mut stream, lingers).await;
        }
        if buf.is_empty() { recycle(std::mem::take(&mut buf)); }
        if c.goes_on && failed.is_none() && c.gathered() < 2 * WAITING {
            tokio::task::yield_now().await;
            continue;
        }
        if reads && failed.is_none() && !c.paused && (1..WAITING).contains(&c.gathered()) && let Some(n) = at_once(lend(&mut stream, &mut buf, usize::MAX)).await {
            match n { Ok(n) if n > 0 => c.received += n as u64, _ => return }
            crate::tls::past_early(&mut addrs.3);
            continue;
        }
        reads = false;
        let mut out = std::mem::take(&mut c.out);
        let Some(queued) = c.laid.queue(&mut stream, &mut out) else { return };
        let mut hearing = Hearing { hears: preface && failed.is_none(), heard: false, failed: None };
        if (queued > 0 || !out.is_empty()) && !hearing.write(&mut c, &mut stream, &mut buf, (&out, queued), send).await { return }
        give(out);
        c.written();
        failed = failed.or(hearing.failed);
        if hearing.heard { continue }
        let asking = c.block.as_ref().is_some_and(|b| !b.3 && c.dropped != Some(b.0));
        if c.goaway && c.streams.is_empty() && !asking { return crate::http::close(&mut stream, lingers).await }
        let refused = c.block.as_ref().is_some_and(|b| b.3);
        begun |= c.requests > 0 || partial.is_some() && !refused;
        let unasked = c.streams.is_empty() && (partial.is_none() || refused);
        idle = unasked.then(|| idle.filter(|i| i.0 == c.requests).unwrap_or_else(|| (c.requests, Instant::now())));
        tokio::select! {
            n = lend(&mut stream, &mut buf, usize::MAX), if failed.is_none() && !c.paused => match n { Ok(n) if n > 0 => { c.received += n as u64; reads = true; crate::tls::past_early(&mut addrs.3); } _ => return },
            Some(told) = rx.recv() => {
                c.out = buffer();
                c.hold(told);
                while let Ok(told) = rx.try_recv() { c.hold(told); }
            }
            () = tokio::task::yield_now(), if c.goes_on => {}
            () = crate::http::shut(), if !c.goaway => {}
            () = tokio::time::sleep_until(wake.unwrap_or(c.started).into()), if wake.is_some() => c.expire(partial.take().filter(|p| p.1.elapsed() >= header_timeout).map(|p| p.0)),
            () = tokio::time::sleep(if !begun { first_timeout.saturating_sub(c.started.elapsed()) } else { c.keepalive.1.saturating_sub(idle.map_or(Duration::ZERO, |i| i.1.elapsed())) }), if idle.is_some() && (!begun || !c.keepalive.1.is_zero()) => c.goaway(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum End { Whole, #[default] Closed, Failed }

#[derive(Debug, Default)]
pub struct Ending { pub asked: Option<Arc<AskedUp>>, pub hand: bool, pub answered: Option<AnsweredUp>, pub end: End, pub why: String, pub trailers: Vec<(String, String)>, pub bodiless: bool, pub unreadable: Option<crate::spool::Cut>, ended: Option<Arc<tokio::sync::Notify>>, conn: Option<Conn>, home: Option<Home>, left: Option<tokio::sync::oneshot::Receiver<()>>, pub stuck: Arc<tokio::sync::Notify>, pub blocked: bool, pub blocks: Arc<tokio::sync::Notify>, pub headed: Arc<tokio::sync::Notify>, pub passed: u64, pub sent: Option<std::time::Instant>, pub moved: Option<std::time::Instant>, pub heard: Option<std::time::Instant> }

impl Ending {
    pub fn ended(&mut self) -> Arc<tokio::sync::Notify> {
        let ended = self.ended.get_or_insert_default().clone();
        if self.end != End::Closed { ended.notify_one(); }
        ended
    }

    pub fn passes_on(&mut self) -> tokio::sync::oneshot::Sender<()> {
        let (asking, left) = tokio::sync::oneshot::channel();
        self.left = Some(left);
        asking
    }
}

type Home = (Arc<Upstream>, crate::upstream::Addr, usize, Option<Duration>);

pub(crate) fn slot_for(asked: Option<Arc<AskedUp>>) -> Slot {
    Slot::new(Ending { asked, hand: hands_heads(), ..Ending::default() }.into())
}

pub fn give_back(slot: &Slot, home: Home) {
    let mut ending = slot.lock().unwrap();
    match ending.conn.take() {
        Some(conn) => home.0.put(conn, home.1, home.2),
        None => ending.home = Some(home),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Session { id: u32, window: i64, initial: i64, recv: i64, skipped: u64 }

impl Default for Session {
    fn default() -> Session {
        Session { id: 1, window: 65535, initial: 65535, recv: MAX_WINDOW, skipped: 0 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Framing { pub authority: bool, pub chunked: bool, pub length: u64 }

pub type Slot = Arc<std::sync::Mutex<Ending>>;

pub async fn upstream(mut conn: Conn, mut pipe: tokio::io::DuplexStream, scheme: &str, head_size: usize, slot: Slot, framing: Framing) {
    let (kept, mut buf) = (conn.h2.take(), Vec::new());
    let (asked, mut left) = { let mut ending = slot.lock().unwrap(); (ending.asked.clone(), ending.left.take()) };
    let (head_method, text);
    let block = match &asked {
        Some(asked) => {
            head_method = asked.head_method;
            if framing.chunked || framing.length > 0 { let _ = at_once(read_more(&mut pipe, &mut buf, if framing.chunked { 4096 } else { framing.length.min(16384) as usize })).await; }
            &asked.block
        }
        None => {
            let Some(read) = asked_as_text(&mut pipe, &mut buf, scheme, framing.authority).await else { return };
            (text, head_method) = read;
            &text
        }
    };
    let mut talk = Talk::new(kept, (block, head_method), (buf, framing), head_size, slot);
    let (up, mut deaf, mut rest) = (&mut conn.stream, false, None);
    let noted = left.as_ref().map(|_| talk.slot.clone());
    loop {
        talk.frames(false);
        let mut full = left.as_mut().filter(|_| !talk.pending.is_empty());
        let (frames, had) = (std::mem::take(&mut talk.out), talk.buf.len());
        if !frames.is_empty() && !deaf {
            if noted.is_some() { talk.blocked(true); }
            tokio::select! {
                sent = within(rest.flatten(), write_noted(up, &frames, noted.as_ref())) => { deaf = !matches!(sent, Some(Ok(()))); talk.moved(); }
                () = unwanted(&mut pipe, &mut talk.buf), if rest.is_none() && full.is_none() => return,
                () = gone(&mut full), if full.is_some() => return,
            }
            if talk.buf.len() > had { continue }
        }
        if noted.is_some() { talk.blocked(!talk.pending.is_empty()); }
        talk.sent();
        talk.got.reserve(4096);
        tokio::select! {
            () = gone(&mut full), if full.is_some() => return,
            n = pipe.read_buf(&mut talk.buf), if rest.is_none() && full.is_none() => if n.unwrap_or(0) == 0 {
                rest = talk.slot.lock().unwrap().home.as_ref().map(|h| h.3);
                if rest.is_none() || !talk.keep || !talk.ended { return }
            },
            n = within(rest.flatten(), up.read_buf(&mut talk.got)) => if n.and_then(Result::ok).unwrap_or(0) == 0 {
                if let Some(data) = talk.cut_short() { let _ = pipe.write_all(data).await; }
                return
            },
        }
        let mut to_pipe = Vec::new();
        let came = talk.read(&mut to_pipe);
        let answered = {
            let mut answering = std::pin::pin!(pipe.write_all(&to_pipe));
            match at_once(answering.as_mut()).await {
                Some(answered) => answered,
                None => {
                    if left.is_some() && !talk.pending.is_empty() { talk.slot.lock().unwrap().stuck.notify_one(); }
                    answering.await
                }
            }
        };
        if answered.is_err() || came == Heard::Failed { return }
        if came == Heard::Whole {
            let Some(session) = talk.over(deaf) else { return };
            let mut sent = async || talk.out.is_empty() || at_once(async { up.write_all(&talk.out).await.is_ok() && up.flush().await.is_ok() }).await == Some(true);
            if !sent().await { return }
            return talk.release(conn, session)
        }
    }
}

#[derive(PartialEq)]
enum Heard { Part, Whole, Failed }

struct Talk {
    slot: Slot, hand: bool, id: u32, head_size: usize,
    window: i64, initial: i64, recv: i64, skipped: u64, stream_window: i64, stream_recv: i64, data_sent: u64,
    out: Vec<u8>, got: Vec<u8>, buf: Vec<u8>, pending: Vec<u8>, body: Body, file: Option<(Arc<std::fs::File>, u64, crate::spool::Reads)>, finished: bool, ended: bool, told: bool,
    table: Table, answer: Option<(u8, Vec<u8>)>, headed: bool, hinted: bool, size: usize,
    head_method: bool, no_body: bool, bodiless: bool, keep: bool, left: Option<u64>, kept: Option<Box<Session>>,
}

impl Talk {
    fn new(kept: Option<Box<Session>>, (block, head_method): (&[u8], bool), (buf, framing): (Vec<u8>, Framing), head_size: usize, slot: Slot) -> Talk {
        let Session { id, window, initial, recv, skipped } = kept.as_deref().copied().unwrap_or_default();
        let body = if framing.chunked { Body::Chunked(0, false) } else { Body::Length(framing.length) };
        let mut out = buffer();
        out.reserve(block.len() + 96);
        if kept.is_none() {
            out.extend_from_slice(PREFACE);
            frame(&mut out, SETTINGS, 0, 0, &[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff]);
            frame(&mut out, WINDOW_UPDATE, 0, 0, &((MAX_WINDOW - 65535) as u32).to_be_bytes());
        }
        let ended = body == Body::Length(0);
        header_frames(&mut out, id, block, 16384, ended);
        let hand = slot.lock().unwrap().hand;
        Talk {
            slot, hand, id, head_size,
            window, initial, recv, skipped, stream_window: initial, stream_recv: MAX_WINDOW, data_sent: 0,
            out, got: buffer(), buf, pending: Vec::new(), body, file: None, finished: ended, ended, told: false,
            table: Table { entries: VecDeque::new(), size: 0, used: 0, limit: 0 }, answer: None, headed: false, hinted: false, size: 0,
            head_method, no_body: head_method, bodiless: false, keep: true, left: None, kept,
        }
    }

    fn moved(&self) {
        if !self.told { self.slot.lock().unwrap().moved = Some(Instant::now()); }
    }

    fn blocked(&self, blocked: bool) {
        let mut ending = self.slot.lock().unwrap();
        if std::mem::replace(&mut ending.blocked, blocked) == blocked { return }
        if blocked {
            ending.moved = Some(Instant::now());
            ending.blocks.notify_one();
        }
    }

    fn sent(&mut self) {
        if self.ended && !std::mem::replace(&mut self.told, true) { self.slot.lock().unwrap().sent = Some(Instant::now()); }
    }

    fn cut_short(&self) -> Option<&[u8]> {
        let &[a, b, c, _, flags, ..] = self.got.get(..9).filter(|f| self.headed && f[3] == DATA && f[5..] == self.id.to_be_bytes())? else { return None };
        let (p, padded) = (&self.got[9..], usize::from(flags & PADDED != 0));
        let padding = if padded == 1 { p.first().copied().unwrap_or(0) } else { 0 };
        let end = (u32::from_be_bytes([0, a, b, c]) as usize).saturating_sub(padding.into());
        p.get(padded..end.min(p.len()))
    }

    fn over(&mut self, deaf: bool) -> Option<Session> {
        self.skipped += self.data_sent;
        self.keep &= self.skipped < 4 << 20;
        let clean = self.keep && !deaf && self.ended && self.got.is_empty() && (!self.bodiless || self.out.is_empty());
        clean.then_some(Session { id: self.id + 2, window: self.window, initial: self.initial, recv: self.recv, skipped: self.skipped })
    }

    fn release(&mut self, mut conn: Conn, session: Session) {
        let mut kept = self.kept.take().unwrap_or_default();
        *kept = session;
        conn.h2 = Some(kept);
        let mut ending = self.slot.lock().unwrap();
        match ending.home.take() {
            Some((up, addr, tag, _)) => up.put(conn, addr, tag),
            None => ending.conn = Some(conn),
        }
    }

    fn room(&self) -> u64 { self.window.min(self.stream_window).max(0) as u64 }

    fn goes(&self) -> bool { self.file.is_some() && !self.ended && self.room() > 0 }

    fn frame_of_file(&mut self, deaf: bool) {
        let room = self.room();
        let (Some((file, at, reads)), Body::Length(left)) = (&mut self.file, &mut self.body) else { return };
        let n = (*left).min(room).min(if deaf { u64::MAX } else { FRAME as u64 });
        if self.ended || n == 0 { return }
        if !deaf {
            if self.slot.lock().unwrap().unreadable.is_some() { return }
            let from = self.out.len() + 9;
            self.out.reserve(9 + n as usize);
            self.out.extend_from_slice(&(n as u32).to_be_bytes()[1..]);
            self.out.extend_from_slice(&[DATA, if n == *left { END_STREAM } else { 0 }]);
            self.out.extend_from_slice(&self.id.to_be_bytes());
            self.out.resize(from + n as usize, 0);
            if let Err(cut) = crate::spool::read_piece(file, &mut self.out[from..], *at, (0, *at + *left)) {
                self.out.truncate(from + cut.goes(*reads));
                self.slot.lock().unwrap().unreadable = Some(cut);
                return
            }
        }
        (*at, *left, self.window, self.stream_window, self.data_sent) = (*at + n, *left - n, self.window - n as i64, self.stream_window - n as i64, self.data_sent + 9 + n);
        self.ended = *left == 0;
        self.finished = self.ended;
    }

    fn frames(&mut self, deaf: bool) {
        if self.file.is_some() { return if deaf || self.out.len() < FRAME { self.frame_of_file(deaf) } }
        let Talk { id, window, stream_window, data_sent, out, buf, pending, body, finished, ended, .. } = self;
        let id = *id;
        if *finished { buf.clear(); }
        match body {
            Body::Length(left) if !*finished && pending.is_empty() && buf.len() as u64 <= *left => {
                std::mem::swap(buf, pending);
                *left -= pending.len() as u64;
                *finished = *left == 0;
            }
            _ => *finished |= body.take(buf, pending),
        }
        let can = pending.len().min((*window).min(*stream_window).max(0) as usize);
        out.reserve(can + can.div_ceil(16384) * 9);
        let mut at = 0;
        loop {
            let n = (pending.len() - at).min(16384).min((*window).min(*stream_window).max(0) as usize);
            let last = *finished && at + n == pending.len();
            if *ended || n == 0 && !last { break }
            *ended = last;
            frame(out, DATA, if *ended { END_STREAM } else { 0 }, id, &pending[at..at + n]);
            (at, *window, *stream_window, *data_sent) = (at + n, *window - n as i64, *stream_window - n as i64, *data_sent + 9 + n as u64);
        }
        pending.drain(..at);
    }

    fn read(&mut self, to_pipe: &mut Vec<u8>) -> Heard {
        let (id, head_size, head_method, hand, headed) = (self.id, self.head_size, self.head_method, self.hand, self.headed);
        let (mut head_end, mut done, mut reset, mut failed) = (to_pipe.len(), false, false, false);
        let (mut why, mut moved, mut answered, mut trailers) = (String::new(), false, None, Vec::new());
        let (mut got, mut at) = (std::mem::take(&mut self.got), 0);
        to_pipe.reserve(got.len());
        while let Some(&[a, b, c, kind, flags, d, e, f, g]) = got[at..].first_chunk::<9>() {
            let (len, sid) = (u32::from_be_bytes([0, a, b, c]) as usize, u32::from_be_bytes([d, e, f, g]) & 0x7fff_ffff);
            let block = sid == id && matches!(kind, HEADERS | CONTINUATION) && !self.headed;
            let misplaced = if sid == 0 { matches!(kind, DATA | HEADERS | CONTINUATION | RST_STREAM) } else { matches!(kind, SETTINGS | PING | GOAWAY) };
            failed = wrong_length(kind, flags, len) || block && self.size + 9 + len > head_size || sid == id && (kind == DATA && !self.headed || done && !matches!(kind, RST_STREAM | WINDOW_UPDATE)) || sid != id && sid != 0 && !(sid < id && matches!(kind, RST_STREAM | WINDOW_UPDATE)) || misplaced || kind == PUSH_PROMISE || kind == DATA && len as i64 > self.recv.min(self.stream_recv) || self.answer.is_some() != (kind == CONTINUATION);
            if failed {
                why = if len > 16384 { format!("upstream sent too large http2 frame: {len}") }
                    else if wrong_length(kind, flags, len) { format!("upstream sent {} frame with invalid length: {len}", named(kind)) }
                    else if kind == PUSH_PROMISE { "upstream sent unexpected push promise frame".to_string() }
                    else if block && self.size + 9 + len > head_size { "upstream sent too big header".to_string() }
                    else if sid != id && sid != 0 { format!("upstream sent frame for unknown stream {sid}") }
                    else if sid == id && done { format!("upstream sent frame for closed stream {sid}") }
                    else if kind == DATA && self.headed && len as i64 > self.recv.min(self.stream_recv) {
                        let (of, window) = if self.stream_recv < self.recv { ("stream", self.stream_recv) } else { ("connection", self.recv) };
                        format!("upstream violated {of} flow control, received {len} data frame with window {window}")
                    }
                    else { format!("upstream sent unexpected http2 frame: {kind}") };
            }
            if failed || got.len() < at + 9 + len { break }
            if block { self.size += 9 + len; }
            let p = &got[at + 9..at + 9 + len];
            at += 9 + len;
            let word = |at: usize| u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]);
            match kind {
                SETTINGS if flags & ACK == 0 => {
                    for s in p.chunks_exact(6).filter(|s| s[..2] == [0, 4]) {
                        let value = i64::from(u32::from_be_bytes([s[2], s[3], s[4], s[5]]));
                        (self.stream_window, self.initial) = (self.stream_window + value - self.initial, value);
                        failed |= value > MAX_WINDOW || self.stream_window > MAX_WINDOW;
                        if failed { why = format!("upstream sent settings frame with too large initial window size: {value}"); }
                    }
                    frame(&mut self.out, SETTINGS, ACK, 0, &[]);
                }
                PING if flags & ACK == 0 => frame(&mut self.out, PING, ACK, 0, p),
                PING => failed = true,
                WINDOW_UPDATE if sid == 0 || sid == id => {
                    let of = if sid == 0 { &mut self.window } else { &mut self.stream_window };
                    *of += i64::from(word(0) & 0x7fff_ffff);
                    failed = *of > MAX_WINDOW;
                    if failed { why = "upstream sent too large window update".to_string(); }
                    moved |= !self.ended;
                }
                HEADERS | CONTINUATION if sid == id => {
                    let before = self.answer.take();
                    let first = before.as_ref().map_or(flags, |b| b.0);
                    let Some(part) = unpadded(kind, flags, p) else { failed = true; break };
                    let joined;
                    let whole = if before.is_none() && flags & END_HEADERS != 0 { part } else {
                        let mut so_far = before.map_or_else(Vec::new, |b| b.1);
                        so_far.extend_from_slice(part);
                        if flags & END_HEADERS == 0 { self.answer = Some((first, so_far)); continue }
                        joined = so_far;
                        &joined
                    };
                    let Ok(decoded) = self.table.block(whole, whole.len(), (1000, 1 << 20), None) else { failed = true; break };
                    let mut fields = decoded.fields();
                    done |= first & END_STREAM != 0;
                    if self.headed {
                        failed = !done || fields.any(|(n, v)| n.starts_with(b":") || refused(n, v));
                        if failed { why = (if done { "upstream sent invalid trailer" } else { "upstream sent trailer without end stream flag" }).to_string(); break }
                        trailers.extend(decoded.fields().map(|(n, v)| (crate::vars::text(n), crate::vars::text(v))));
                    } else {
                        let Some(status) = status(fields).filter(|s| *s != 103 || !done) else { failed = true; break };
                        (self.headed, self.size) = (status != 103, 0);
                        let length = decoded.fields().find(|f| f.0 == b"content-length" && !head_method && ![103, 204, 304].contains(&status));
                        self.left = length.and_then(|f| std::str::from_utf8(f.1).ok()?.parse().ok());
                        self.no_body |= matches!(status, 204 | 304);
                        if self.headed && self.no_body && !(done && at == got.len()) { self.keep = false; }
                        self.bodiless = self.headed && done;
                        self.hinted |= !self.headed;
                        if hand && !self.hinted && decoded.fields().all(|f| !f.0.is_empty()) {
                            let head = AnsweredUp::new(status, &decoded);
                            head_end = to_pipe.len() + head.length;
                            to_pipe.reserve(head.length + got.len() - at);
                            to_pipe.resize(head_end, 0);
                            answered = Some(head);
                            continue
                        }
                        let headers = decoded.fields().filter(|f| !f.0.starts_with(b":"));
                        to_pipe.reserve(17 + headers.clone().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>());
                        let _ = std::io::Write::write_fmt(to_pipe, format_args!("HTTP/1.1 {status} \r\n"));
                        headers.for_each(|(n, v)| [n, b": ", v, b"\r\n"].iter().for_each(|part| to_pipe.extend_from_slice(part)));
                        to_pipe.extend_from_slice(b"\r\n");
                        head_end = to_pipe.len();
                    }
                }
                DATA if sid == id => {
                    let Some(data) = unpadded(kind, flags, p) else { failed = true; break };
                    if self.left.is_some_and(|n| n < data.len() as u64) { (failed, why) = (true, "upstream sent response body larger than indicated content length".to_string()); break }
                    self.left = self.left.map(|n| n - data.len() as u64);
                    to_pipe.extend_from_slice(data);
                    done |= flags & END_STREAM != 0;
                    (self.recv, self.stream_recv) = (self.recv - len as i64, self.stream_recv - len as i64);
                    if self.recv.min(self.stream_recv) < MAX_WINDOW / 4 {
                        for (sid, window) in [(0, &mut self.recv), (id, &mut self.stream_recv)] {
                            frame(&mut self.out, WINDOW_UPDATE, 0, sid, &((MAX_WINDOW - *window) as u32).to_be_bytes());
                            *window = MAX_WINDOW;
                        }
                    }
                }
                RST_STREAM if sid == id => {
                    failed = word(0) != NO_ERROR || reset || !done;
                    if failed { why = if reset && word(0) == NO_ERROR && done { format!("upstream sent frame for closed stream {sid}") } else { format!("upstream rejected request with error {}", word(0)) }; }
                    reset = true;
                }
                GOAWAY => {
                    (failed, self.keep) = (word(0) & 0x7fff_ffff < id, false);
                    if failed { why = format!("upstream sent goaway with error {}", word(4)); }
                }
                _ => {}
            }
            if failed { break }
        }
        got.drain(..at);
        self.got = got;
        if !failed && done && self.left.is_some_and(|n| n > 0) { (failed, why) = (true, "upstream prematurely closed stream".to_string()); }
        if failed { to_pipe.truncate(head_end); }
        let mut ending = self.slot.lock().unwrap();
        ending.heard = Some(Instant::now());
        if moved { ending.moved = ending.heard; }
        ending.bodiless = self.bodiless;
        if answered.is_some() { ending.answered = answered; }
        if self.headed && !headed { ending.headed.notify_one(); }
        if !trailers.is_empty() { ending.trailers.append(&mut trailers); }
        if failed || done {
            ending.end = if failed { End::Failed } else { End::Whole };
            if failed { ending.why = if why.is_empty() { "upstream sent invalid header".to_string() } else { why }; }
            if let Some(ended) = &ending.ended { ended.notify_one(); }
        }
        drop(ending);
        if done { self.ended |= reset; }
        if failed { Heard::Failed } else if done { Heard::Whole } else { Heard::Part }
    }
}

pub struct Polled(Option<Box<Polling>>);

struct Polling { conn: Option<Conn>, talk: Talk, ahead: bool, at: usize, deaf: bool, given: Vec<u8>, taken: usize }

impl std::fmt::Debug for Polled {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Polled") }
}

impl Session {
    fn lets_go(&self, n: usize) -> bool { n as i64 <= self.window.min(self.initial).min(WAITING as i64) }

    pub(crate) fn ask(&self, text: &[u8], authority: bool, to: &mut Vec<u8>) -> Option<()> {
        let head = text.strip_suffix(b"\r\n\r\n")?;
        let mut lines = head.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let path = lines.next()?.strip_prefix(b"GET ")?.strip_suffix(b" HTTP/1.1")?;
        let (odd, ends) = (head.iter().filter(|c| !(0x20..=0x7e).contains(*c)).count(), head.windows(2).filter(|w| w == b"\r\n").count());
        if odd != 2 * ends || path.contains(&b' ') || !lines.all(|l| l.contains(&b':')) { return None }
        let (block, _) = block_of_text(head, "http", authority);
        if block.len() > FRAME { return None }
        frame(to, HEADERS, END_HEADERS | END_STREAM, self.id, &block);
        Some(())
    }

    pub(crate) fn whole(&self, answer: &[u8], head_size: usize, to: &mut Vec<u8>) -> Option<Session> {
        let next = |rest: &[u8], kind: u8| {
            let (&[a, b, c, came, flags, ref sid @ ..], _) = rest.split_first_chunk::<9>()?;
            let end = 9 + u32::from_be_bytes([0, a, b, c]) as usize;
            (came == kind && *sid == self.id.to_be_bytes() && end <= 9 + FRAME && end <= rest.len()).then_some((flags, end))
        };
        let (END_HEADERS, head) = next(answer, HEADERS)? else { return None };
        let (flags, end) = next(&answer[head..], DATA)?;
        let (block, body, rest) = (&answer[9..head], &answer[head + 9..head + end], &answer[head + end..]);
        let ends = match flags {
            END_STREAM => rest.is_empty(),
            0 => rest.len() == 9 && next(rest, DATA) == Some((END_STREAM, 9)),
            _ => false,
        };
        let recv = self.recv - body.len() as i64;
        if !ends || head > head_size || recv < MAX_WINDOW / 4 { return None }
        let mut table = Table { entries: VecDeque::new(), size: 0, used: 0, limit: 0 };
        let decoded = table.block(block, block.len(), (1000, 1 << 20), None).ok()?;
        if status(decoded.fields()) != Some(200) || decoded.fields().any(|(_, v)| v.iter().any(u8::is_ascii_control)) { return None }
        let mut lengths = decoded.fields().filter(|f| f.0 == b"content-length").map(|f| f.1);
        let (length, None) = (lengths.next()?, lengths.next()) else { return None };
        if !length.iter().all(u8::is_ascii_digit) || std::str::from_utf8(length).ok()?.parse() != Ok(body.len()) { return None }
        to.reserve(19 + decoded.bytes.len() + 4 * decoded.ends.len() + body.len());
        to.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        decoded.fields().skip(1).for_each(|(n, v)| [n, b": ", v, b"\r\n"].iter().for_each(|part| to.extend_from_slice(part)));
        to.extend_from_slice(b"\r\n");
        to.extend_from_slice(body);
        Some(Session { id: self.id + 2, recv, ..*self })
    }
}

pub fn goes_at_once(conn: &Conn, body: usize) -> bool {
    conn.h2.as_deref().copied().unwrap_or_default().lets_go(body)
}

impl Polled {
    pub fn new(mut conn: Conn, asked: &AskedUp, head_size: usize, slot: Slot, framing: Framing) -> Polled {
        let talk = Talk::new(conn.h2.take(), (&asked.block, asked.head_method), (Vec::new(), framing), head_size, slot);
        Polled(Some(Box::new(Polling { conn: Some(conn), talk, ahead: false, at: 0, deaf: false, given: Vec::new(), taken: 0 })))
    }

    pub fn resumed((conn, sent): (Conn, crate::upstream::Sent), asked: &AskedUp, head_size: usize, slot: Slot, framing: Framing) -> Polled {
        let mut polled = Polled::new(conn, asked, head_size, slot, framing);
        if let Some(p) = &mut polled.0 {
            p.ahead = !sent.answer.is_empty();
            p.talk.told = p.talk.ended && sent.rest.is_empty();
            let mut ending = p.talk.slot.lock().unwrap();
            if p.talk.told { ending.sent = Some(sent.at); } else if sent.went > 0 { ending.moved = Some(sent.at); }
            drop(ending);
            for (buf, held) in [(&mut p.talk.out, sent.rest), (&mut p.talk.got, sent.answer)] { recycle(std::mem::replace(buf, held)); }
        }
        polled
    }

    pub fn with_file(mut self, file: Arc<std::fs::File>, reads: crate::spool::Reads) -> Polled {
        if let Some(p) = &mut self.0 { p.talk.file = Some((file, 0, reads)); }
        self
    }

    pub fn poll_read(&mut self, cx: &mut Context, out: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        self.0.as_mut().map_or(Poll::Ready(()), |p| p.poll_read(cx, out)).map(Ok)
    }

    pub fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let open = self.0.as_mut().filter(|p| p.conn.is_some()).ok_or(std::io::ErrorKind::BrokenPipe)?;
        if !open.talk.finished { open.talk.buf.extend_from_slice(data); }
        Ok(data.len())
    }

    pub fn shutdown(&mut self) {
        if let Some(p) = &mut self.0 { p.conn = None; }
    }
}

impl Drop for Polled {
    fn drop(&mut self) {
        let Some(mut p) = self.0.take().filter(|p| p.conn.is_some() && p.talk.keep && p.talk.ended) else { return };
        let Some(wait) = p.talk.slot.lock().unwrap().home.as_ref().map(|h| h.3) else { return };
        p.given.clear();
        if p.poll_rest(&mut Context::from_waker(Waker::noop())).is_ready() || tokio::runtime::Handle::try_current().is_err() { return }
        crate::clock::spawn_local(async move {
            while p.conn.is_some() && within(wait, std::future::poll_fn(|cx| p.poll_turn(cx))).await.is_some() && p.given.is_empty() {}
        });
    }
}

impl Drop for Polling {
    fn drop(&mut self) {
        for buf in [&mut self.talk.out, &mut self.talk.got, &mut self.given] { recycle(std::mem::take(buf)); }
    }
}

impl Polling {
    fn poll_read(&mut self, cx: &mut Context, out: &mut ReadBuf) -> Poll<()> {
        while self.conn.is_some() && out.remaining() > self.given.len() - self.taken && (self.given.is_empty() || !self.talk.got.is_empty()) {
            if self.poll_turn(cx).is_pending() {
                if self.given.is_empty() { return Poll::Pending }
                break
            }
        }
        let n = out.remaining().min(self.given.len() - self.taken);
        out.put_slice(&self.given[self.taken..self.taken + n]);
        self.taken += n;
        if self.taken == self.given.len() && self.given.capacity() > 0 {
            recycle(std::mem::take(&mut self.given));
            self.taken = 0;
        }
        Poll::Ready(())
    }

    fn poll_rest(&mut self, cx: &mut Context) -> Poll<()> {
        while self.conn.is_some() && self.given.is_empty() { ready!(self.poll_turn(cx)); }
        self.conn = None;
        Poll::Ready(())
    }

    fn poll_sent(&mut self, cx: &mut Context) -> Poll<bool> {
        let Some(conn) = &mut self.conn else { return Poll::Ready(false) };
        let mut moved = false;
        let flushed = loop {
            if self.at == self.talk.out.len() { break Pin::new(&mut conn.stream).poll_flush(cx) }
            match Pin::new(&mut conn.stream).poll_write(cx, &self.talk.out[self.at..]) {
                Poll::Ready(Ok(n)) if n > 0 => (self.at, moved) = (self.at + n, true),
                Poll::Ready(_) => return Poll::Ready(false),
                Poll::Pending => break Poll::Pending,
            }
        };
        if moved && (flushed.is_pending() || !self.talk.ended) { self.talk.moved(); }
        if ready!(flushed).is_err() { return Poll::Ready(false) }
        self.talk.out.clear();
        self.at = 0;
        Poll::Ready(true)
    }

    fn poll_turn(&mut self, cx: &mut Context) -> Poll<()> {
        let n = loop {
            self.talk.frames(self.deaf);
            let sent = if self.deaf || self.talk.out.is_empty() { Poll::Ready(true) } else { self.poll_sent(cx) };
            if sent == Poll::Ready(false) {
                self.deaf = true;
                self.talk.moved();
            }
            if self.deaf { self.talk.out.clear(); self.at = 0; }
            if sent.is_ready() && self.talk.file.is_some() && self.talk.slot.lock().unwrap().unreadable.is_some() { self.conn = None; }
            if sent.is_ready() { self.talk.sent(); } else if self.talk.out.len() > WAITING { return Poll::Pending }
            let Some(conn) = &mut self.conn else { return Poll::Ready(()) };
            if std::mem::take(&mut self.ahead) { break self.talk.got.len() }
            self.talk.got.reserve(4096);
            let read = std::pin::pin!(conn.stream.read_buf(&mut self.talk.got)).poll(cx);
            if read.is_pending() && sent.is_ready() && self.talk.goes() { continue }
            break ready!(read).unwrap_or(0)
        };
        if n == 0 {
            self.given.extend_from_slice(self.talk.cut_short().unwrap_or_default());
            self.conn = None;
            return Poll::Ready(())
        }
        if self.given.capacity() == 0 { self.given = buffer(); }
        let came = self.talk.read(&mut self.given);
        if came == Heard::Whole { self.settle(cx); }
        if came != Heard::Part { self.conn = None; }
        Poll::Ready(())
    }

    fn settle(&mut self, cx: &mut Context) {
        let Some(session) = self.talk.over(self.deaf) else { return };
        if !self.talk.out.is_empty() && self.poll_sent(cx) != Poll::Ready(true) { return }
        if let Some(conn) = self.conn.take() { self.talk.release(conn, session); }
    }
}

async fn asked_as_text(pipe: &mut tokio::io::DuplexStream, buf: &mut Vec<u8>, scheme: &str, authority: bool) -> Option<(Vec<u8>, bool)> {
    let end = loop {
        if let Some(n) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break n }
        if pipe.read_buf(buf).await.unwrap_or(0) == 0 { return None }
    };
    let read = block_of_text(&buf[..end], scheme, authority);
    buf.drain(..end + 4);
    Some(read)
}

fn block_of_text(head: &[u8], scheme: &str, authority: bool) -> (Vec<u8>, bool) {
    let mut lines = head.split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut line = lines.next().unwrap_or_default().split(|&c| c == b' ');
    let (method, path) = (std::str::from_utf8(line.next().unwrap_or_default()).unwrap_or_default(), line.next().unwrap_or_default());
    let (mut hosts, mut fields) = (Vec::new(), Vec::with_capacity(head.iter().filter(|&&c| c == b'\n').count()));
    for (name, value) in lines.filter_map(|l| l.iter().position(|&c| c == b':').map(|at| (&l[..at], l[at + 1..].trim_ascii()))) {
        if authority && name.eq_ignore_ascii_case(b"host") { hosts.push(value) } else { fields.push((name, value)) }
    }
    let mut block = Vec::with_capacity(head.len() + 64);
    pseudo_fields(&mut block, method.as_bytes(), scheme.as_bytes(), hosts.into_iter().rev(), path);
    literals(&mut block, fields.iter());
    (block, method == "HEAD")
}

fn named(kind: u8) -> &'static str {
    match kind {
        DATA => "data",
        HEADERS => "headers",
        RST_STREAM => "rst stream",
        SETTINGS => "settings",
        PING => "ping",
        GOAWAY => "goaway",
        WINDOW_UPDATE => "window update",
        _ => "http2",
    }
}

fn wrong_length(kind: u8, flags: u8, len: usize) -> bool {
    let padded = usize::from(flags & PADDED != 0);
    len > 16384 || match kind {
        DATA => len < padded,
        HEADERS => len < padded + if flags & PRIORITY_FLAG != 0 { 5 } else { 0 },
        RST_STREAM | WINDOW_UPDATE => len != 4,
        SETTINGS => len % 6 != 0 || flags & ACK != 0 && len != 0,
        PING => len != 8,
        GOAWAY => len < 8,
        _ => false,
    }
}

fn unpadded(kind: u8, flags: u8, p: &[u8]) -> Option<&[u8]> {
    let padded = kind != CONTINUATION && flags & PADDED != 0;
    let skip = usize::from(padded) + if kind == HEADERS && flags & PRIORITY_FLAG != 0 { 5 } else { 0 };
    let padding = if padded { usize::from(*p.first()?) } else { 0 };
    p.get(skip..p.len().checked_sub(padding)?)
}

async fn write_noted<W: tokio::io::AsyncWrite + Unpin>(up: &mut W, mut data: &[u8], slot: Option<&Slot>) -> std::io::Result<()> {
    let Some(slot) = slot else { return up.write_all(data).await };
    while !data.is_empty() {
        let n = up.write(data).await?;
        if n == 0 { return Err(std::io::ErrorKind::WriteZero.into()) }
        data = &data[n..];
        slot.lock().unwrap().moved = Some(Instant::now());
    }
    Ok(())
}

async fn gone(asking: &mut Option<&mut tokio::sync::oneshot::Receiver<()>>) {
    if let Some(asking) = asking { let _ = asking.await; }
}

async fn unwanted(pipe: &mut tokio::io::DuplexStream, buf: &mut Vec<u8>) {
    while buf.len() < 65536 {
        if pipe.read_buf(buf).await.unwrap_or(0) == 0 { return }
    }
    std::future::pending().await
}

#[derive(PartialEq)]
enum Body { Length(u64), Chunked(u64, bool) }

impl Body {
    fn take(&mut self, buf: &mut Vec<u8>, to: &mut Vec<u8>) -> bool {
        let len = buf.len() as u64;
        let all = match self {
            Body::Length(left) if *left >= len => Some(left),
            Body::Chunked(left, _) if *left > len => Some(left),
            _ => None,
        };
        if let Some(left) = all.filter(|_| to.is_empty() && buf.len() >= buf.capacity() / 2) {
            *left -= len;
            std::mem::swap(buf, to);
            return *self == Body::Length(0)
        }
        let mut at = 0;
        let mut data = |left: &mut u64, at: &mut usize| {
            let n = (*left).min((buf.len() - *at) as u64);
            to.extend_from_slice(&buf[*at..*at + n as usize]);
            (*left, *at) = (*left - n, *at + n as usize);
            *left == 0
        };
        let whole = loop {
            match self {
                Body::Length(left) => break data(left, &mut at),
                Body::Chunked(left, _) if *left > 0 => { if !data(left, &mut at) { break false } *self = Body::Chunked(0, true) }
                Body::Chunked(_, crlf) => {
                    let Some(n) = buf[at..].windows(2).position(|w| w == b"\r\n") else { break false };
                    let line = &buf[at..at + n];
                    at += n + 2;
                    if *crlf { *crlf = false; continue }
                    let size = std::str::from_utf8(line).ok().and_then(|l| u64::from_str_radix(l.split(';').next()?.trim(), 16).ok()).unwrap_or(0);
                    if size == 0 { break true }
                    *self = Body::Chunked(size, false);
                }
            }
        };
        buf.drain(..at);
        whole
    }
}

struct Reply { buf: Vec<u8>, bodiless: bool, comes: Option<Comes>, encode: Encode }

enum Comes { Nothing, Body(Body), Trailers, Unframed }

fn begun(part: &mut Part, (status, mut headers, chunked): (u16, Vec<(&[u8], &[u8])>, bool), bodiless: bool, encode: Encode) -> Option<Comes> {
    if status == 103 {
        part.hints.push(encode(status, &headers));
        return None
    }
    headers.retain(|h| status != 204 || !h.0.eq_ignore_ascii_case(b"content-type") && !h.0.eq_ignore_ascii_case(b"content-length"));
    let length = headers.iter().find(|h| h.0.eq_ignore_ascii_case(b"content-length")).and_then(|h| std::str::from_utf8(h.1).ok()?.parse().ok());
    let comes = match length {
        _ if bodiless || [204, 304].contains(&status) => Comes::Nothing,
        _ if chunked => Comes::Body(Body::Chunked(0, false)),
        Some(n) => Comes::Body(Body::Length(n)),
        None => Comes::Unframed,
    };
    part.head = Some((encode(status, &headers), chunked));
    Some(comes)
}

impl Part {
    fn holds(&self) -> bool {
        !self.hints.is_empty() || self.head.is_some() || !self.data.is_empty() || self.plain.is_some() || self.ended.is_some() || self.more
    }
}

fn first_piece(part: &mut Part) {
    let Some(mut plain) = part.plain.take() else { return };
    let n = plain.read(&mut part.data, crate::http::PIECE as usize);
    plain.sent(n, 0);
    if n == 0 { (part.head, part.ended) = (None, Some(Ended::Cut)); }
    if n > 0 && plain.left() > 0 { part.plain = Some(plain); }
}

impl Reply {
    fn pass(&mut self, part: &mut Part, plain: crate::stream::Plain) {
        match &mut self.comes {
            Some(Comes::Body(Body::Length(left))) => match left.checked_sub(plain.left()) {
                Some(0) => { *left = 0; self.comes = Some(Comes::Nothing); part.ended = Some(Ended::Whole(Vec::new())); }
                Some(rest) => *left = rest,
                None => part.ended = Some(Ended::Cut),
            },
            Some(Comes::Unframed) => {}
            _ => return plain.finish(),
        }
        part.plain = Some(plain);
    }

    fn hand(&mut self, part: &mut Part, answered: &Answered) {
        let (headers, chunked) = answered.fields();
        self.comes = begun(part, (answered.status, headers, chunked), self.bodiless, self.encode);
    }

    fn take(&mut self, part: &mut Part, closed: bool) {
        while self.comes.is_none() {
            let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") else { break };
            let Some((status, headers)) = answer_head(&self.buf[..end]) else { return part.ended = Some(Ended::Cut) };
            const CHUNKED: &[u8] = b"\r\ntransfer-encoding: chunked";
            let chunked = self.buf[..end].windows(CHUNKED.len()).any(|w| w.eq_ignore_ascii_case(CHUNKED));
            self.comes = begun(part, (status, headers, chunked), self.bodiless, self.encode);
            self.buf.drain(..end + 4);
        }
        if let Some(Comes::Body(body)) = &mut self.comes {
            if body.take(&mut self.buf, &mut part.data) { self.comes = Some(if *body == Body::Length(0) { Comes::Nothing } else { Comes::Trailers }); }
        }
        match &self.comes {
            Some(Comes::Nothing) => part.ended = Some(Ended::Whole(Vec::new())),
            Some(Comes::Trailers) => {
                let end = if self.buf.starts_with(b"\r\n") { Some(0) } else { self.buf.windows(4).position(|w| w == b"\r\n\r\n") };
                let field = |line: &[u8]| line.iter().position(|&c| c == b':').map(|at| (line[..at].to_vec(), line[at + 1..].trim_ascii().to_vec()));
                part.ended = end.map(|end| Ended::Whole(self.buf[..end].split(|&c| c == b'\n').filter_map(field).collect()));
            }
            Some(Comes::Unframed) => {
                part.data.append(&mut self.buf);
                if closed { part.ended = Some(Ended::Whole(Vec::new())); }
            }
            _ => {}
        }
        if closed && part.ended.is_none() { part.ended = Some(Ended::Cut); }
    }
}

#[derive(Default)]
struct Count { sent: std::cell::Cell<usize>, closed: std::cell::Cell<bool>, bell: crate::stream::Bell }

pub(crate) struct Taken(std::rc::Rc<Count>);

#[derive(Clone)]
pub(crate) struct Sent(std::rc::Rc<Count>);

pub(crate) fn passed_on(sent: usize, buffer: usize) -> usize {
    ((buffer.saturating_add(sent).saturating_add(1) / PIPE).saturating_add(2)).saturating_mul(PIPE)
}

pub(crate) fn sending(from: usize) -> (Taken, Sent) {
    let count = std::rc::Rc::new(Count { sent: from.into(), ..Count::default() });
    (Taken(count.clone()), Sent(count))
}

impl Taken {
    pub(crate) fn add(&self, more: usize) {
        self.0.sent.set(self.0.sent.get() + more);
        self.0.bell.ring();
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.0.closed.set(true);
        self.0.bell.ring();
    }
}

impl Sent {
    fn get(&self) -> usize { self.0.sent.get() }

    async fn passed(&self, seen: usize) -> bool {
        self.0.bell.until(|| self.get() != seen || self.0.closed.get()).await;
        self.get() != seen
    }

    fn gone(&self) -> impl Future<Output = ()> {
        self.0.bell.until(|| self.0.closed.get())
    }
}

struct Start {
    tx: UnboundedSender<(u32, u32, Told)>, sid: u32, exchange: u32,
    connected: Instant, number: u64, length: usize,
    held: std::rc::Rc<std::cell::RefCell<Vec<crate::limit::Held>>>, expired: Option<Arc<std::sync::atomic::AtomicBool>>, received: std::rc::Rc<crate::http::Heard>,
}

impl Start {
    fn of(s: &Open, connected: Instant, (tx, sid): (UnboundedSender<(u32, u32, Told)>, u32)) -> Start {
        Start { tx, sid, exchange: s.exchange, connected, number: s.number, length: s.block, held: s.held.clone(), expired: s.expired.clone(), received: s.heard_body.clone() }
    }

    fn tell(&self, part: Part) {
        let _ = self.tx.send((self.sid, self.exchange, Told::Answer(part)));
    }

    fn origin(&self, (made, authority): (usize, Option<Authority>), ahead: Option<(Box<crate::http::Ahead>, crate::clock::Stamp)>) -> Origin {
        let (told, sid, number) = (self.tx.clone(), self.sid, self.exchange);
        let reading = move |r, timeout, chunk, at_once| {
            let _ = told.send((sid, number, Told::Reading(r, timeout, chunk, at_once)));
            Some(Box::new(move || { let _ = told.send((sid, number, Told::Widen)); }) as Box<dyn FnOnce()>)
        };
        Origin { connected: self.connected, number: self.number, made, authority, length: self.length, reading: Some(Box::new(reading)), held: self.held.clone(), refuse: None, expired: self.expired.clone(), received: Some(self.received.clone()), fields: None, sending: None, ahead }
    }
}

async fn proxied(config: Arc<Config>, addrs: Addrs, (fields, header_buffers): (Block, (usize, usize)), start: Start, sent: Sent) {
    let ahead = match crate::http::short::proxied_h2(&config, &addrs, header_buffers, &fields, (start.number, start.length), sent.gone()).await {
        Ok((block, data)) => return start.tell(Part { head: Some((block, false)), data, ended: Some(Ended::Whole(Vec::new())), ..Part::default() }),
        Err(ahead) => ahead,
    };
    let head = request_of(fields.fields(), true, b"HTTP/2.0", true, false);
    drop(fields);
    let (request, from) = head.map_or_else(|| (Asked::refused(), (0, None)), |h| (h.asked, (h.made, h.authority)));
    let origin = start.origin(from, ahead);
    Box::pin(exchanging(config, (request, header_block), (None, || {}), addrs, origin, (move |part| start.tell(part), LARGE_PIPE), sent)).await;
}

pub(crate) async fn exchange(config: Arc<Config>, request: (Asked, Encode), body: (Option<UnboundedReceiver<Vec<u8>>>, impl Fn()), addrs: Addrs, origin: Origin, tell: impl Fn(Part), sent: Sent) {
    exchanging(config, request, body, addrs, origin, (tell, PIPE), sent).await;
}

async fn exchanging(config: Arc<Config>, (request, encode): (Asked, Encode), (body, taken): (Option<UnboundedReceiver<Vec<u8>>>, impl Fn()), (listen, local, peer, ssl): Addrs, mut origin: Origin, (tell, pipe): (impl Fn(Part), usize), sent: Sent) {
    let (text, bodiless) = match request {
        Asked::Text(text) => { let head = text.starts_with(b"HEAD "); (Some(text), head) }
        Asked::Fields(fields) => { let head = fields.line().starts_with("HEAD "); origin.fields = Some(fields); (None, head) }
    };
    let (feed, asked) = if text.is_some() || body.is_some() {
        let (feed, parts) = crate::stream::parts(WAITING + 16384);
        (Some(feed), crate::stream::Asked::Parts(parts))
    } else { (None, crate::stream::Asked::Nothing) };
    let (mut ours, mut theirs) = crate::stream::answer(pipe, asked, true);
    let gathers = origin.sending.is_some();
    theirs.tell_sending(origin.sending.take());
    if pipe > PIPE { theirs.take_plain(); }
    let connection = crate::http::asked(config, theirs, (listen, local, peer, ssl), Box::new(origin));
    let (mut reply, mut part, mut told, mut got, mut promised) = (Reply { buf: buffer(), bodiless, comes: None, encode }, Part::default(), 0, 0, false);
    let passes = async move {
        let Some(feed) = feed else { return };
        if let Some(text) = text { feed.add(text).await; }
        let Some(mut body) = body else { return };
        while let Some(part) = body.recv().await {
            if !feed.add(part).await { return }
            taken();
        }
    };
    let mut tell = Telling { tell, ended: false };
    let reads = async move {
        while part.ended.is_none() {
            let seen = sent.get();
            let (room, some) = ((seen + WAITING).saturating_sub(told + part.data.len()), part.holds());
            let room = if gathers && room < PIPE { 0 } else { room };
            tokio::select! {
                biased;
                came = ours.next(&mut reply.buf, room), if part.plain.is_none() => match came {
                    Came::Head(answered) => {
                        reply.hand(&mut part, &answered);
                        reply.take(&mut part, false);
                    }
                    Came::Bytes(n) => {
                        got += n;
                        reply.take(&mut part, n == 0);
                    }
                    Came::Plain(plain) => {
                        reply.pass(&mut part, plain);
                        if !gathers { first_piece(&mut part); }
                    }
                },
                () = std::future::ready(()), if some => {
                    told += part.data.len();
                    promised = std::mem::take(&mut got) >= PIPE && told < sent.get() + WAITING;
                    part.more = promised;
                    tell.tell(std::mem::take(&mut part));
                }
                () = tokio::task::yield_now(), if promised => {
                    promised = false;
                    tell.tell(Part::default());
                }
                more = sent.passed(seen) => if !more { return },
            }
        }
        tell.tell(part);
        reply.buf.clear();
        while !matches!(ours.next(&mut reply.buf, usize::MAX).await, Came::Bytes(0)) { reply.buf.clear(); }
        recycle(reply.buf);
    };
    tokio::join!(biased; passes, connection, reads);
}

struct Telling<F: Fn(Part)> { tell: F, ended: bool }

impl<F: Fn(Part)> Telling<F> {
    fn tell(&mut self, part: Part) {
        self.ended = part.ended.is_some();
        (self.tell)(part);
    }
}

impl<F: Fn(Part)> Drop for Telling<F> {
    fn drop(&mut self) {
        if !self.ended { (self.tell)(Part { ended: Some(Ended::Cut), ..Part::default() }); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::tests::{CHUNKED, DELIMITED, GZ, LENGTH, Pieces, after_head, at_once, files, letters, listening, log_path, logged, member, passing, pieces_after, plays, sends_after, served_by, serves_files, serving_on, with_length};
    use crate::stream::within;

    fn encoded(s: &[u8], lower: bool) -> Vec<u8> {
        let mut out = Vec::new();
        write_string(&mut out, s, lower);
        out
    }

    fn decoded(s: &[u8]) -> Option<Vec<u8>> {
        let mut out = b"before".to_vec();
        unhuffman(s, &mut out).then(|| out.split_off(6))
    }

    fn header_block(status: u16, headers: &[(Vec<u8>, Vec<u8>)], table_update: bool) -> Vec<u8> {
        let headers: Vec<_> = headers.iter().map(|(n, v)| (&n[..], &v[..])).collect();
        [if table_update { &[0x20][..] } else { &[] }, &super::header_block(status, &headers)].concat()
    }

    async fn upstream(up: Stream, pipe: tokio::io::DuplexStream, scheme: &str, head_size: usize, slot: Slot) {
        upstream_framed(up, pipe, (scheme, head_size, slot), GET).await
    }

    async fn upstream_framed(up: Stream, pipe: tokio::io::DuplexStream, (scheme, head_size, slot): (&str, usize, Slot), framing: Framing) {
        super::upstream(Conn::new(up, Instant::now()), pipe, scheme, head_size, slot, framing).await
    }

    const GET: Framing = Framing { authority: true, chunked: false, length: 0 };

    #[test]
    fn fields_over_the_hpack_limit() {
        let head = |method: &[u8], uri: &[u8], lines: &[(&[u8], &[u8])]| {
            let mut h = [method, b" ", uri, b" HTTP/1.1\r\n"].concat();
            lines.iter().for_each(|(n, v)| h.extend([*n, b": ", *v, b"\r\n"].concat()));
            h.extend_from_slice(b"\r\nbody");
            h
        };
        let (fits, over) = (vec![b'a'; MAX_FIELD], vec![b'a'; MAX_FIELD + 1]);
        assert_eq!(MAX_FIELD, 2097278);
        assert_eq!(too_long(&head(&fits, &fits, &[(&fits, &fits), (b"Host", &fits)]), true), None);
        assert_eq!(too_long(&head(&over, b"/", &[]), true), Some("method"));
        assert_eq!(too_long(&head(b"GET", &over, &[]), true), Some("URI"));
        assert_eq!(too_long(&head(b"GET", b"/", &[(&over, b"v")]), true), Some("header name"));
        assert_eq!(too_long(&head(b"GET", b"/", &[(b"X-A", &over)]), true), Some("header value"));
        assert_eq!(too_long(&head(b"GET", b"/", &[(b"X-A", &[b" ", &fits[..], b" "].concat())]), true), None);
        assert_eq!(too_long(&head(b"GET", b"/", &[(b"Host", &over)]), true), Some("host"));
        assert_eq!(too_long(&head(b"GET", b"/", &[(b"Host", &over)]), false), Some("header value"));
    }

    #[test]
    fn huffman_codes() {
        assert_eq!(encoded(b"www.example.com", false), [0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
        assert_eq!(encoded(b"{{{{{", false), b"\x05{{{{{");
        assert_eq!(encoded(b"X-Sent-Foo", true), encoded(b"x-sent-foo", false));
        assert_eq!(encoded(b"{{{{X", true), b"\x05{{{{x");
        for c in 0..=255 {
            let s = [&[b'0'; 80][..], &[c], b"a~e", &[c]].concat();
            let coded = encoded(&s, false);
            let length = coded.len() - 1;
            assert_eq!(coded[0], 0x80 | length as u8);
            assert_eq!(decoded(&coded[1..]).unwrap(), s);
        }
        assert_eq!(decoded(&[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]).unwrap(), b"www.example.com");
        assert_eq!(decoded(&[0xa0, 0xe4, 0x1d, 0x13, 0x9d, 0x09, 0xff]).unwrap(), b"localhost");
        assert_eq!(decoded(&[0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(decoded(&[0x00]), None);
        let coded = |octets: &[u8]| {
            let bits: String = octets.iter().map(|&c| { let (code, len) = HUFFMAN[usize::from(c)]; format!("{code:00$b}", usize::from(len)) }).collect();
            bits.as_bytes().chunks(8).map(|b| u8::from_str_radix(&format!("{:1<8}", std::str::from_utf8(b).unwrap()), 2).unwrap()).collect::<Vec<_>>()
        };
        for c in 0..=255 { assert_eq!(decoded(&coded(&[c])), Some(vec![c])); }
        let all: Vec<u8> = (0..=255).chain((0..=255).rev()).collect();
        assert_eq!(decoded(&coded(&all)), Some(all));
    }

    fn bit_by_bit(octets: &std::collections::HashMap<(u32, u8), u8>, src: &[u8]) -> Option<Vec<u8>> {
        let (mut out, mut code, mut len) = (Vec::new(), 0, 0);
        for bit in src.iter().flat_map(|b| (0..8).rev().map(move |i| u32::from(b >> i & 1))) {
            (code, len) = (code << 1 | bit, len + 1);
            if let Some(&c) = octets.get(&(code, len)) { out.push(c); (code, len) = (0, 0); }
            if len == 30 { return None }
        }
        (code == (1 << len) - 1).then_some(out)
    }

    #[test]
    fn huffman_beside_a_reading_bit_by_bit() {
        let packed = |codes: &[(u32, u8)], end: u8| {
            let bits: Vec<u8> = codes.iter().flat_map(|&(code, len)| (0..len).rev().map(move |i| (code >> i & 1) as u8)).collect();
            bits.chunks(8).map(|b| (0..8).fold(0, |octet, i| octet << 1 | b.get(i).copied().unwrap_or(end))).collect::<Vec<u8>>()
        };
        let octets = HUFFMAN.iter().zip(0..=255u8).map(|(&code, c)| (code, c)).collect();
        let same = |src: &[u8]| { let read = decoded(src); assert_eq!(read, bit_by_bit(&octets, src), "{src:02x?}"); read };
        let eos = (0x3fff_ffff, 30);
        for c in 0..=255u8 {
            for before in 0..12 {
                let codes = [&vec![HUFFMAN[usize::from(b'0')]; before][..], &[HUFFMAN[usize::from(c)]]].concat();
                let (coded, plain) = (packed(&codes, 1), [&vec![b'0'; before][..], &[c]].concat());
                assert_eq!(same(&coded), Some(plain));
                same(&packed(&codes, 0));
                same(&coded[..coded.len() - 1]);
                for more in 1..6 { same(&[&coded[..], &vec![0xff; more]].concat()); }
                assert_eq!(same(&packed(&[&codes[..], &[eos, HUFFMAN[0x61]]].concat(), 1)), None);
            }
        }
        let mut seed = 2445u64;
        let mut random = |below: usize| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; (seed >> 20) as usize % below };
        for round in 0..3000 {
            let text: Vec<u8> = (0..random(60)).map(|_| if round % 3 == 0 { random(256) } else { 0x20 + random(95) } as u8).collect();
            let mut coded = packed(&text.iter().map(|&c| HUFFMAN[usize::from(c)]).collect::<Vec<_>>(), 1);
            assert_eq!(same(&coded), Some(text));
            if !coded.is_empty() { let at = random(coded.len()); coded[at] = if round % 2 == 0 { 0xff } else { random(256) as u8 }; }
            same(&coded);
            same(&(0..random(24)).map(|_| if random(3) == 0 { random(256) as u8 } else { 0xff }).collect::<Vec<_>>());
        }
    }

    #[test]
    fn integers() {
        let mut out = Vec::new();
        write_integer(&mut out, 0, 5, 1337);
        assert_eq!(out, [31, 154, 10]);
        let mut at = 0;
        assert_eq!(integer(&out, &mut at, 5, 3), Ok(1337));
        assert_eq!(at, 3);
        assert_eq!(integer(&[0x1f, 0x80], &mut 0, 5, 2), Err(FRAME_SIZE_ERROR));
        assert_eq!(integer(&[0x1f, 0x80, 0x80, 0x80, 0x01], &mut 0, 5, 5), Err(COMPRESSION_ERROR));
    }

    #[test]
    fn table() {
        let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
        let fields = t.decode(&[0x82, 0x86, 0x84, 0x41, 0x03, b'a', b'.', b'b', 0x40, 0x01, b'x', 0x01, b'y'], 13, (4, 8192)).unwrap();
        assert_eq!(fields[3], (b":authority".to_vec(), b"a.b".to_vec()));
        assert_eq!(t.field(62), Some((&b"x"[..], &b"y"[..])));
        assert_eq!(t.field(63), Some((&b":authority"[..], &b"a.b"[..])));
        assert_eq!(t.decode(&[0x80], 1, (4, 8192)), Err(COMPRESSION_ERROR));
        assert_eq!(t.decode(&[0xc2], 1, (4, 8192)), Err(COMPRESSION_ERROR));
        assert_eq!(t.decode(&[0x40, 0x00, 0x00], 3, (4, 8192)), Err(PROTOCOL_ERROR));
        assert_eq!(t.decode(&[0x00, 0x03, b'a'], 3, (4, 8192)), Err(FRAME_SIZE_ERROR));
        assert_eq!(t.decode(&[0x00, 0x03, b'a', b'b', b'c', 0x00], 6, (1, 2)), Err(ENHANCE_YOUR_CALM));
        assert_eq!(t.decode(&[0x3f, 0xe2, 0x1f], 3, (4, 8192)), Err(COMPRESSION_ERROR));
        assert_eq!(t.decode(&[0x3f, 0x03], 2, (4, 8192)), Ok(Vec::new()));
        assert_eq!((t.entries.len(), t.used), (1, 34));
        t.add(b"long namelong value", 9);
        assert_eq!((t.entries.len(), t.used), (0, 0));
    }

    #[test]
    fn requests() {
        let request = |list: &[(&str, &str)], end| request(list.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())), end, b"HTTP/2.0");
        let base = [(":method", "GET"), (":scheme", "http"), (":path", "/a?b"), (":authority", "h")];
        let text = |d: &Decoded| match &d.asked { Asked::Fields(f) => String::from_utf8(f.text()).unwrap(), Asked::Text(_) => panic!("text") };
        let cookies = [&base[..], &[("cookie", "a=b"), ("x-a", "1"), ("cookie", "c=d")]].concat();
        let d = request(&cookies, true).unwrap();
        assert_eq!((text(&d).as_str(), d.chunked, d.made), ("GET /a?b HTTP/2.0\r\nx-a: 1\r\ncookie: a=b; c=d\r\nhost: h\r\n\r\n", false, 2));
        let d = request(&cookies, false).unwrap();
        assert_eq!((text(&d).as_str(), d.chunked, d.made), ("GET /a?b HTTP/2.0\r\nx-a: 1\r\ncookie: a=b; c=d\r\nhost: h\r\ntransfer-encoding: chunked\r\n\r\n", true, 3));
        assert!(matches!(request(&[&base[..], &[("", "1")]].concat(), true).unwrap().asked, Asked::Text(t) if t == b"GET /a?b HTTP/2.0\r\n: 1\r\nhost: h\r\n\r\n"));
        let raw = [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b"host", b"h"), (b"x-a", b"\xff")];
        assert!(matches!(super::request(raw.into_iter(), true, b"HTTP/2.0").unwrap().asked, Asked::Text(t) if t == b"GET / HTTP/2.0\r\nhost: h\r\nx-a: \xff\r\n\r\n"));
        assert_eq!(request(&[&base[..], &[("host", "h")]].concat(), true).unwrap().made, 0);
        assert!(request(&[&base[..], &[("host", "h"), ("content-length", "1")]].concat(), false).is_some_and(|d| !d.chunked));
        assert!(request(&[&base[..], &[("content-length", "1")]].concat(), true).is_none());
        assert!(request(&[&base[..], &[("host", "other")]].concat(), true).is_none());
        assert!(request(&[&base[..], &[("X-A", "1")]].concat(), true).is_none());
        assert!(request(&[&base[..], &[("x-a", "1\n")]].concat(), true).is_none());
        assert!(request(&[&base[..], &[(":path", "/")]].concat(), true).is_none());
        assert!(request(&[&base[..], &[(":other", "/")]].concat(), true).is_none());
        assert!(request(&base[..3], true).is_none());
        assert!(request(&[base[0], (":scheme", "1x"), base[2], base[3]], true).is_none());
        assert!(request(&[(":method", "GET "), base[1], base[2], base[3]], true).is_none());
        assert!(request(&[(":method", "M-_"), base[1], base[2], base[3]], true).is_some());
    }

    #[test]
    fn answers() {
        let (status, headers) = answer_head(b"HTTP/1.1 301 Moved Permanently\r\nServer: twinx\r\nConnection: close\r\nX-A: b\r\nLocation: /x\r\nKeep-Alive: timeout=5").unwrap();
        assert_eq!((status, headers.len()), (301, 3));
        assert!(answer_head(b"HTTP/1.1").is_none());
        assert!(answer_head(b"HTTP/1.1 200 OK\r\nbroken").is_none());
        let block = [&[0x20], &super::header_block(status, &headers)[..]].concat();
        assert_eq!(block[..6], [0x20, 0x48, 0x03, b'3', b'0', b'1']);
        let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
        let fields = t.decode(&block, block.len(), (4, 8192)).unwrap();
        let text: Vec<_> = fields.iter().map(|(n, v)| format!("{}: {}", String::from_utf8_lossy(n), String::from_utf8_lossy(v))).collect();
        assert_eq!(text, [":status: 301", "server: twinx", "location: /x", "x-a: b"]);
        assert_eq!(header_block(200, &[(b"Content-Length".to_vec(), b"12".to_vec())], false), [0x88, 0x5c, 0x02, b'1', b'2']);
    }

    #[test]
    fn heads_for_servers_are_written_as_their_text_was_read() {
        crate::stream::block_on(async {
            let long = "a".repeat(MAX_FIELD + 1);
            let sets: [&[(&str, &str)]; 9] = [&[], &[("Host", " h ")], &[("X-A", " \t b  c \t"), ("host", "h"), ("TE", "trailers"), ("X-A", "")], &[("", "v"), ("x y", "a\rb\r")], &[("X-\u{e9}", "\u{e9}")], &[("x", &long)], &[(&long, "v")], &[("host", &long)], &[("x", &long[1..])]];
            for (method, path) in [("GET", "/a?b"), ("HEAD", ""), ("", "/"), (&long[..], "/"), ("GET", &long[..])] {
                for authority in [true, false] {
                    for (i, fields) in sets.into_iter().enumerate() {
                        if i > 4 && path != "/a?b" || i > 0 && method.len() + path.len() > MAX_FIELD { continue }
                        let host = fields.iter().find(|f| f.0.eq_ignore_ascii_case("host")).map(|f| f.1);
                        let mut head = AskedUp::new(method, "http", path, host.filter(|_| authority), 0);
                        fields.iter().for_each(|(n, v)| head.add(n, v));
                        let text = format!("{method} {path} HTTP/1.1\r\n{}\r\n", fields.iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect::<String>());
                        let head = head.sound().unwrap();
                        assert_eq!((head.length, head.long), (text.len(), too_long(text.as_bytes(), authority)));
                        if head.long.is_some() { continue }
                        let (_ours, mut pipe) = tokio::io::duplex(1);
                        let read = asked_as_text(&mut pipe, &mut text.into_bytes(), "http", authority).await.unwrap();
                        assert!((head.block, head.head_method) == read, "{method} {path} {authority} {:?}", fields.first().map(|f| f.0));
                    }
                }
            }
        });
        for (method, path, name, value) in [("G T", "/", "x", ""), ("GET", "/ a", "x", ""), ("GET", "/\n", "x", ""), ("GET", "/", "x:y", ""), ("GET", "/", "x", "a\nb: c"), ("GET", "/", "x", &crate::vars::text(b"\xff"))] {
            let mut head = AskedUp::new(method, "http", path, None, 0);
            head.add(name, value);
            assert!(head.sound().is_none(), "{method} {path} {name} {value}");
        }
    }

    #[test]
    fn pseudo_fields_go_to_servers_by_their_numbers() {
        let host = b"\x01\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff";
        let long = format!("/{}", "a".repeat(202));
        let long_coded = [&b"\x04\xff\x00\x60"[..], &b"\x63\x18\xc6\x31\x8c".repeat(25), b"\x63"].concat();
        let methods: [(&str, &[u8]); 4] = [("GET", b"\x82"), ("POST", b"\x83"), ("PUT", b"\x02\x03PUT"), ("PROPFIND", b"\x02\x87\xd7\xb7\x56\xbc\x39\x34\xdf")];
        let schemes: [(&str, &[u8]); 2] = [("http", b"\x86"), ("https", b"\x87")];
        let paths: [(&str, &[u8]); 4] = [("/", b"\x84"), ("/index.html", b"\x85"), ("/sample/path", b"\x04\x89\x61\x03\xa6\xba\x0a\xc5\x63\x4c\xff"), (&long, &long_coded)];
        let authorities: [(Option<&str>, &[u8]); 4] = [(Some("www.example.com"), host), (Some("h"), b"\x01\x01h"), (Some(""), b"\x01\x00"), (None, b"")];
        let decoded = |block: &[u8]| {
            let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
            let fields = t.decode(block, block.len(), (4, 8192)).unwrap();
            assert!(t.entries.is_empty());
            fields
        };
        for (method, m) in methods {
            for (scheme, s) in schemes {
                for (path, p) in paths {
                    for (authority, a) in authorities {
                        let mut head = AskedUp::new(method, scheme, path, authority, 0);
                        head.add("X-A", "{{");
                        assert_eq!(head.block, [m, s, a, p, &encoded_literal(b"x-a", b"{{")].concat(), "{method} {scheme} {path} {authority:?}");
                        let mut old = Vec::new();
                        let place = authority.map(|a| (":authority", a));
                        literals(&mut old, [(":method", method), (":scheme", scheme)].iter().chain(&place).chain(&[(":path", path), ("x-a", "{{")]));
                        assert_eq!(decoded(&head.block), decoded(&old));
                    }
                }
            }
        }
        let (mut old, head) = (Vec::new(), AskedUp::new("GET", "http", "/", Some("www.example.com"), 0));
        literals(&mut old, [(":method", "GET"), (":scheme", "http"), (":authority", "www.example.com"), (":path", "/")].iter());
        assert_eq!((old.len(), head.block.len()), (53, 17));
        let text = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: {{\r\nHost: h\r\n\r\n";
        let (_ours, mut pipe) = tokio::io::duplex(1);
        let (block, _) = crate::stream::block_on(asked_as_text(&mut pipe, &mut text.to_vec(), "http", true)).unwrap();
        assert_eq!(block, [&b"\x82\x86\x01\x01h\x01\x01a\x84"[..], &encoded_literal(b"x-a", b"{{")].concat());
    }

    fn asked(text: &[u8], authority: bool) -> Option<Vec<u8>> {
        let mut to = b"before".to_vec();
        let asked = ON_THIRD.ask(text, authority, &mut to);
        let frame = to.strip_prefix(b"before").unwrap();
        assert_eq!(asked.is_some(), !frame.is_empty());
        asked.map(|()| frame.to_vec())
    }

    #[test]
    fn a_request_text_becomes_the_frame_of_the_usual_path() {
        let sets: [&[(&str, &str)]; 8] = [
            &[("Host", "www.example.com")], &[("Host", "")], &[("Host", "h"), ("Cookie", "a=b; c=d"), ("cookie", "e=f")],
            &[("X-A", "1"), ("Host", "h:8080"), ("X-A", "2"), ("x-a", "1")], &[("Host", "h"), ("X-Empty", ""), ("Accept", "*/*")],
            &[("Host", "h"), ("X-A", "  a  b: c  "), ("X-B", "!~{\"}")], &[("X-Host", "x"), ("hOST", " h ")], &[("Host", "h"), ("X-Long", &"{".repeat(9000))],
        ];
        for path in ["/", "/index.html", "/a%20b?c=d&e", "*", ""] {
            for fields in sets {
                for authority in [true, false] {
                    let host = fields.iter().find(|f| f.0.eq_ignore_ascii_case("host")).map(|f| f.1);
                    let mut head = AskedUp::new("GET", "http", path, host.filter(|_| authority), 0);
                    fields.iter().for_each(|(n, v)| head.add(n, v));
                    let head = head.sound().unwrap();
                    let text = format!("GET {path} HTTP/1.1\r\n{}\r\n", fields.iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect::<String>());
                    assert_eq!((head.length, head.long), (text.len(), None));
                    let frame = asked(text.as_bytes(), authority).unwrap();
                    assert_eq!(frame, framed(HEADERS, END_HEADERS | END_STREAM, 3, &head.block), "{text}");
                    assert_eq!(frame, Talk::new(Some(Box::new(ON_THIRD)), (&head.block, false), (Vec::new(), GET), 4096, Slot::default()).out);
                }
            }
        }
        let bare = AskedUp::new("GET", "http", "/", None, 0);
        assert_eq!(asked(b"GET / HTTP/1.1\r\n\r\n", false), Some(framed(HEADERS, END_HEADERS | END_STREAM, 3, &bare.block)));
    }

    #[test]
    fn a_request_text_that_cannot_be_one_frame_is_refused() {
        for c in 0..=255u8 {
            let around = |before: &str, after: &str| asked(&[before.as_bytes(), &[c], after.as_bytes()].concat(), true).is_some();
            let good = (0x20..=0x7e).contains(&c);
            assert_eq!(around("GET /a", "b HTTP/1.1\r\nHost: h\r\n\r\n"), good && c != b' ', "path {c}");
            assert_eq!(around("GET / HTTP/1.1\r\nHost: h\r\nX", "A: b\r\n\r\n"), good, "name {c}");
            assert_eq!(around("GET / HTTP/1.1\r\nHost: h\r\nX: a", "b\r\n\r\n"), good, "value {c}");
            assert_eq!(around("GET / HTTP/1.1\r\nX: a\r\nHost: h", "\r\n\r\n"), good, "last {c}");
        }
        for text in [
            "", "\r\n\r\n", "GET / HTTP/1.1", "GET / HTTP/1.1\r\n", "GET / HTTP/1.1\r\nHost: h\r\n", "GET / HTTP/1.1\n\n", "GET / HTTP/1.1\nHost: h\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: h\r\n\r\nbody", "GET / HTTP/1.1\r\nHost: h\r\n\r\nX: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: h\r\n\r\n\r\n", "GET / HTTP/1.1\r\nHost h\r\n\r\n",
            "GET / HTTP/1.0\r\n\r\n", "GET /\r\n\r\n", "GET / a HTTP/1.1\r\n\r\n", "HEAD / HTTP/1.1\r\n\r\n", "POST / HTTP/1.1\r\n\r\n", "get / HTTP/1.1\r\n\r\n", " / HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(asked(text.as_bytes(), true), None, "{text:?}");
        }
        let sized = |n: usize| format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "{".repeat(n));
        let room = (16000..17000).take_while(|&n| asked(sized(n).as_bytes(), false).is_some()).last().unwrap();
        assert_eq!(asked(sized(room).as_bytes(), false).unwrap().len(), 9 + FRAME);
        assert_eq!(asked(sized(room + 1).as_bytes(), false), None);
    }

    fn encoded_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
        [&[0][..], &encoded(name, false), &encoded(value, false)].concat()
    }

    #[test]
    fn heads_go_to_and_from_servers_as_their_text_did() {
        use std::io::{Read, Write};
        let field = |name: &str, value: &[u8]| (name.as_bytes().to_vec(), value.to_vec());
        let head = |status: u16, fields: &[(Vec<u8>, Vec<u8>)], flags: u8| framed(HEADERS, END_HEADERS | flags, 1, &header_block(status, fields, false));
        let ok = [head(200, &[field("content-length", b"2")], 0), framed(DATA, END_STREAM, 1, b"ok")].concat();
        let many = [field("x-a", b"  a b "), field("x-b", b"\xff\xc3"), field("etag", b"\"1\""), field("etag", b"\"2\""), field("content-type", b"a/b"), field("connection", b"close"), field("set-cookie", b"a"), field("set-cookie", b""), field("server", b"s"), field("cache-control", b"max-age=9")];
        let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 1, b"\x00\x0bgrpc-status\x010");
        let big = |n: usize| [head(200, &[field("x-a", &vec![b'a'; n])], 0), framed(DATA, END_STREAM, 1, &[b'x'; 6000])].concat();
        let answers: Vec<(&str, Vec<u8>)> = vec![
            ("/ok", ok.clone()), ("/many", [head(201, &many, 0), framed(DATA, 0, 1, b"ab"), trailers.clone()].concat()), ("/ended", head(200, &[field("grpc-status", b"5")], END_STREAM)),
            ("/none", head(204, &[], END_STREAM)), ("/hints", [head(103, &[field("link", b"</a>")], 0), head(200, &many, 0), framed(DATA, END_STREAM, 1, b"ok")].concat()),
            ("/nameless", [head(200, &[field("", b"v")], 0), framed(DATA, END_STREAM, 1, b"ok")].concat()), ("/lengths", [head(200, &[field("content-length", b"2"), field("content-length", b"2")], 0), framed(DATA, END_STREAM, 1, b"ok")].concat()),
            ("/length", [head(200, &[field("content-length", b"x")], 0), framed(DATA, END_STREAM, 1, b"ok")].concat()), ("/upper", head(200, &[field("a b", b"v")], END_STREAM)),
            ("/fits", big(974)), ("/over", big(975)), ("/far", big(1500)), ("/reset", [ok.clone(), framed(RST_STREAM, 0, 1, &[0, 0, 0, 2])].concat()),
            ("/short", [head(200, &[field("content-length", b"9")], 0), framed(DATA, END_STREAM, 1, b"ok")].concat()), ("/cut", head(200, &[field("x-a", b"b")], 0)), ("/away", framed(GOAWAY, 0, 0, &[0; 8])),
        ];
        let (up, came) = listening(move |_, mut s, came: &Arc<std::sync::Mutex<Vec<String>>>| {
            let (answers, came) = (answers.clone(), came.clone());
            std::thread::spawn(move || {
                let (mut fields, mut body, mut ended) = (Vec::new(), Vec::new(), false);
                if s.read_exact(&mut [0; 24]).is_err() { return }
                while !ended {
                    let mut head = [0; 9];
                    if s.read_exact(&mut head).is_err() { return }
                    let mut payload = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
                    if s.read_exact(&mut payload).is_err() { return }
                    if head[3] == DATA { body.extend_from_slice(&payload); }
                    if head[3] == HEADERS { fields = Table { entries: VecDeque::new(), size: 0, used: 0, limit: 0 }.decode(&payload, payload.len(), (1000, 1 << 20)).unwrap(); }
                    ended = matches!(head[3], HEADERS | DATA) && head[4] & END_STREAM != 0;
                }
                came.lock().unwrap().push(format!("{fields:?} {:?}", String::from_utf8_lossy(&body)));
                let path = fields.iter().find(|f| f.0 == b":path").unwrap().1.clone();
                let answer = answers.iter().find(|a| path.starts_with(a.0.as_bytes())).map_or(&answers[0].1, |a| &a.1);
                let _ = s.write_all(answer);
                let _ = s.shutdown(std::net::Shutdown::Write);
                let _ = s.read_to_end(&mut Vec::new());
            });
        });
        let _busy = serving_on();
        let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close, x\r\nX-Mixed: \u{e9} b\r\nTE: trailers\r\nUpgrade: x\r\nRange: bytes=0-0\r\nIf-None-Match: \"3\"\r\n\r\n").into_bytes();
        let mut requests: Vec<(&str, Vec<u8>)> = ["/ok?a%20b", "/many", "/ended", "/none", "/hints", "/nameless", "/lengths", "/length", "/upper", "/fits", "/over", "/far", "/reset", "/short", "/cut", "/away"].iter().map(|p| ("", get(p))).collect();
        for set in ["proxy_set_header Host x; proxy_set_header X-A \"a\nX-B: c\";", "proxy_set_header X-A \" $http_x_mixed \"; proxy_set_header Empty \"\"; proxy_set_header Connection close;", "proxy_method HEAD;", "proxy_method \"G T\";", "proxy_set_body abc;", "proxy_pass_request_headers off;", "proxy_pass_trailers on;", "early_hints 1;", "proxy_buffering off;", "proxy_hide_header X-A; proxy_pass_header Server;", "proxy_next_upstream off;"] {
            for path in ["/many", "/hints", "/many"] { requests.push((set, get(path))); }
        }
        let again = String::from_utf8(get("/many")).unwrap().replace("Connection: close, x\r\n", "").into_bytes();
        requests.push(("proxy_cache z; proxy_cache_valid 1m; proxy_ignore_headers Set-Cookie;", [again, get("/many")].concat()));
        requests.push(("", b"HEAD /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n".to_vec()));
        requests.push(("", b"GET /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-Raw: \xff\r\n\r\n".to_vec()));
        requests.push(("", b"POST /many HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 5\r\n\r\nHEAD ".to_vec()));
        for buffered in ["", "proxy_request_buffering off;"] { requests.push((buffered, b"POST /many HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec())); }
        requests.push(("client_body_in_file_only clean;", [&b"POST /many HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 40000\r\n\r\n"[..], &[b'x'; 40000]].concat()));
        let run = |text: bool| {
            AS_TEXT.set(text);
            let dir = std::env::temp_dir().join(format!("twinx-h2-up-{}-{text}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let mut all = Vec::new();
            for (set, request) in &requests {
                let pass = format!("proxy_http_version 2; proxy_buffer_size 1k; proxy_buffers 4 1k; proxy_read_timeout 5s; proxy_pass http://u; {set}");
                for pass in [Some(pass), set.is_empty().then(|| "grpc_buffer_size 1k; grpc_read_timeout 5s; grpc_pass u;".to_string())].into_iter().flatten() {
                    let directives = format!("log_format s '$status $bytes_sent $body_bytes_sent $request_completion $upstream_status $upstream_bytes_sent $upstream_bytes_received $upstream_response_length $upstream_cache_status $upstream_http_x_b $upstream_http_etag'; access_log {0}/a s; error_log {0}/e info; proxy_cache_path {0}/c keys_zone=z:1m; upstream u {{ server {up}; server {up} backup; }} server {{ location / {{ {pass} }} }}", dir.display());
                    let answer = crate::stream::block_on(async {
                        let (mut client, _task) = served_by(&directives).await;
                        client.write_all(request).await.unwrap();
                        let mut got = Vec::new();
                        let _ = within(Some(Duration::from_secs(5)), client.read_to_end(&mut got)).await.expect("no answer");
                        got
                    });
                    let answer: Vec<_> = String::from_utf8_lossy(&answer).lines().filter(|l| !l.starts_with("Date: ")).map(str::to_string).collect();
                    let read = |name: &str| { let text = std::fs::read(dir.join(name)).unwrap_or_default(); let _ = std::fs::write(dir.join(name), ""); String::from_utf8_lossy(&text).into_owned() };
                    let errors: Vec<_> = read("e").lines().map(|l| l.split_once('*').and_then(|l| l.1.split_once(' ')).map_or(String::new(), |l| l.1.to_string())).collect();
                    all.push((pass, String::from_utf8_lossy(request).into_owned(), answer, read("a"), errors, std::mem::take(&mut *came.lock().unwrap())));
                }
            }
            AS_TEXT.set(false);
            let _ = std::fs::remove_dir_all(&dir);
            all
        };
        let (old, new) = (run(true), run(false));
        assert_eq!(old.len(), new.len());
        for (old, new) in old.iter().zip(&new) { assert_eq!(new, old); }
        let whole = new.iter().filter(|n| n.2.first().is_some_and(|l| l.contains(" 20"))).count();
        assert!(whole > 40, "{whole} {:?}", new.iter().map(|n| &n.3).collect::<Vec<_>>());
        assert!(new.iter().any(|n| !n.4.is_empty()) && new.iter().any(|n| n.3.contains(" HIT ")));
    }

    #[test]
    fn requests_are_passed_over_http2() {
        crate::stream::block_on(async {
            let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
            let slot = Slot::default();
            let bridge = upstream_framed(Stream::Pipe(up.into()), theirs, ("http", 4096, slot.clone()), Framing { chunked: true, ..GET });
            let test = async {
                ours.write_all(b"POST /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\nX-A: b\r\nX-C: \xff\xc3\r\n\r\n").await.unwrap();
                let mut out = Vec::new();
                frame(&mut out, SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1, 0, 9, 0, 0, 0, 0]);
                frame(&mut out, PING, 0, 0, b"12345678");
                server.write_all(&out).await.unwrap();
                let mut got = Vec::new();
                let frames = |got: &[u8]| { let mut at = PREFACE.len(); std::iter::from_fn(|| { let len = u32::from_be_bytes([0, *got.get(at)?, *got.get(at + 1)?, *got.get(at + 2)?]) as usize; let f = (got.get(at + 3).copied()?, got.get(at + 4).copied()?, got.get(at + 9..at + 9 + len)?.to_vec()); at += 9 + len; Some(f) }).collect::<Vec<_>>() };
                while !frames(&got).iter().any(|f| f.0 == PING) { server.read_buf(&mut got).await.unwrap(); }
                ours.write_all(b"2\r\nab\r\n1;e\r\nc\r\n0\r\n\r\n").await.unwrap();
                while !frames(&got).iter().any(|f| f.0 == DATA) { server.read_buf(&mut got).await.unwrap(); }
                assert!(slot.lock().unwrap().sent.is_none());
                out.clear();
                frame(&mut out, WINDOW_UPDATE, 0, 1, &[0, 0, 0, 10]);
                server.write_all(&out).await.unwrap();
                while !frames(&got).iter().any(|f| f.0 == DATA && f.1 == END_STREAM) { server.read_buf(&mut got).await.unwrap(); }
                assert!(slot.lock().unwrap().sent.is_some());
                let sent = frames(&got);
                let kinds: Vec<_> = sent.iter().map(|f| (f.0, f.1)).collect();
                assert_eq!(kinds, [(SETTINGS, 0), (WINDOW_UPDATE, 0), (HEADERS, END_HEADERS), (SETTINGS, ACK), (PING, ACK), (DATA, 0), (DATA, END_STREAM)]);
                assert_eq!((&sent[5].2[..], &sent[6].2[..]), (&b"a"[..], &b"bc"[..]));
                let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
                let fields = t.decode(&sent[2].2, sent[2].2.len(), (100, 100)).unwrap();
                let text: Vec<_> = fields.iter().map(|(n, v)| format!("{}: {}", String::from_utf8_lossy(n), String::from_utf8_lossy(v))).collect();
                assert_eq!(text[..6], [":method: POST", ":scheme: http", ":authority: h", ":path: /x", "connection: close", "x-a: b"]);
                assert_eq!(fields[6], (b"x-c".to_vec(), b"\xff\xc3".to_vec()));
                out.clear();
                let block = header_block(200, &[(b"x-b".to_vec(), b"c".to_vec())], false);
                frame(&mut out, HEADERS, PADDED, 1, &[[1].as_slice(), &block[..1], &[0]].concat());
                frame(&mut out, CONTINUATION, END_HEADERS, 1, &block[1..]);
                frame(&mut out, DATA, PADDED, 1, b"\x01ok\x00");
                frame(&mut out, DATA, END_STREAM, 1, b"!");
                server.write_all(&out).await.unwrap();
                let mut answer = Vec::new();
                ours.read_to_end(&mut answer).await.unwrap();
                assert_eq!(String::from_utf8_lossy(&answer), "HTTP/1.1 200 \r\nx-b: c\r\n\r\nok!");
            };
            tokio::join!(bridge, test);
        });
    }

    #[test]
    fn trailers_go_apart() {
        crate::stream::block_on(async {
            let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
            let slot = Slot::default();
            let bridge = upstream(Stream::Pipe(up.into()), theirs, "http", 4096, slot.clone());
            let test = async {
                ours.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
                let mut out = Vec::new();
                frame(&mut out, HEADERS, END_HEADERS, 1, &header_block(103, &[(b"link".to_vec(), b"<a>".to_vec())], false));
                frame(&mut out, HEADERS, END_HEADERS, 1, &header_block(200, &[], false));
                frame(&mut out, DATA, 0, 1, b"ok");
                let mut block = Vec::new();
                literals(&mut block, [(b"x-t".to_vec(), b"1".to_vec())].iter());
                frame(&mut out, HEADERS, END_HEADERS | END_STREAM, 1, &block);
                server.write_all(&out).await.unwrap();
                let mut answer = Vec::new();
                ours.read_to_end(&mut answer).await.unwrap();
                String::from_utf8_lossy(&answer).into_owned()
            };
            assert_eq!(tokio::join!(bridge, test).1, "HTTP/1.1 103 \r\nlink: <a>\r\n\r\nHTTP/1.1 200 \r\n\r\nok");
            assert_eq!(slot.lock().unwrap().trailers, [("x-t".to_string(), "1".to_string())]);
        });
    }

    #[test]
    fn tables_without_room() {
        let mut t = Table { entries: VecDeque::new(), size: 0, used: 0, limit: 0 };
        assert_eq!(t.decode(&[0x20, 0x48, 0x03, b'2', b'0', b'0'], 6, (10, 100)).unwrap(), [(b":status".to_vec(), b"200".to_vec())]);
        assert!(t.entries.is_empty() && t.field(62).is_none());
        assert_eq!(t.decode(&[0x21, 0x88], 2, (10, 100)), Err(COMPRESSION_ERROR));
    }

    fn framed(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        frame(&mut out, kind, flags, sid, payload);
        out
    }

    fn passed(pieces: &[&[u8]], closes: bool) -> (String, End, Vec<(String, String)>) {
        let (answer, told) = ran(pieces, closes);
        (answer, told.end, told.trailers)
    }

    fn asks(method: &str) -> AskedUp {
        let mut asked = AskedUp::new(method, "http", "/", Some("h"), 64);
        if method == "POST" { asked.add("Content-Length", "5"); }
        asked
    }

    fn ran(pieces: &[&[u8]], closes: bool) -> (String, Ending) {
        let (bridged, polled) = crate::stream::block_on(async { tokio::join!(ran_so(pieces, closes, false), ran_so(pieces, closes, true)) });
        let told = |(answer, e): &(String, Ending)| (answer.clone(), e.end, e.why.clone(), e.trailers.clone(), e.bodiless, e.conn.as_ref().map(|c| c.h2.as_deref().copied()));
        assert_eq!(told(&bridged), told(&polled), "{pieces:?}");
        bridged
    }

    async fn ran_so(pieces: &[&[u8]], closes: bool, direct: bool) -> (String, Ending) {
        let (up, server) = tokio::io::duplex(1 << 20);
        let (slot, up) = (Slot::default(), Stream::Pipe(up.into()));
        let told = slot.clone();
        let (mut ours, bridge) = if direct {
            (Stream::Http2(Polled::new(Conn::new(up, Instant::now()), &asks("GET"), 4096, slot, GET)), None)
        } else {
            let (mut ours, theirs) = tokio::io::duplex(1 << 16);
            let bridge = crate::clock::spawn_local(upstream(up, theirs, "http", 4096, slot));
            ours.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
            (Stream::Pipe(ours.into()), Some(bridge))
        };
        let mut answer = Vec::new();
        {
            let feeding = async {
                let mut server = Some(server);
                let taken = async || for _ in 0..32 { tokio::task::yield_now().await; };
                for piece in pieces {
                    if server.as_mut().unwrap().write_all(piece).await.is_err() { break }
                    taken().await;
                }
                if closes { server.take(); }
                taken().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                server
            };
            let reading = async { let _ = ours.read_to_end(&mut answer).await; };
            tokio::pin!(feeding, reading);
            tokio::select! { _ = &mut feeding => {} () = &mut reading => {} }
        }
        drop(ours);
        if let Some(bridge) = bridge { crate::stream::within(Some(Duration::from_secs(1)), bridge).await.expect("the bridge stays").unwrap(); }
        let told = std::mem::take(&mut *told.lock().unwrap());
        (String::from_utf8_lossy(&answer).into_owned(), told)
    }

    #[test]
    fn answered_heads_keep_every_field_as_it_was_read() {
        let mut fields = vec![(b":status".to_vec(), b"200".to_vec()), (b"a".to_vec(), b"  b c ".to_vec()), (b"x".to_vec(), vec![0xe9, b'\t']), (b"e".to_vec(), Vec::new())];
        fields.extend((0..20).map(|n| (b"set-cookie".to_vec(), format!("n={n}").into_bytes())));
        let coded = header_block(200, &fields[1..], false);
        let read = Table { entries: VecDeque::new(), size: 0, used: 0, limit: 0 }.block(&coded, coded.len(), (1000, 1 << 20), None).unwrap();
        let answered = AnsweredUp::new(200, &read);
        assert_eq!(answered.length, 17 + fields[1..].iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>());
        let text = |b: &[u8]| std::str::from_utf8(b).map_or_else(|_| crate::vars::text(b), str::to_string);
        let wanted: Vec<_> = fields[1..].iter().map(|(n, v)| (text(n), text(v).trim_matches(' ').to_string())).collect();
        assert_eq!(crate::vars::Lines::from(answered.fields), wanted.into());
    }

    #[test]
    fn fields_are_text_each_for_itself() {
        for fields in [&[(&b"a"[..], &b" b "[..]), (b"c", "\u{e9}".as_bytes())][..], &[(b"a\xc3", b"\xa9"), (b"b", b"c")], &[(b"a", b"\xff"), (b"b", "\u{e9}".as_bytes())], &[(b"a", b"")], &[(b"a", "\u{10FF2E}".as_bytes()), (b"b", b"c")]] {
            let mut block = Block::default();
            block.add(&[b":status"], &[b"200"]);
            for (n, v) in fields { block.add(&[n], &[v]); }
            let mut want = crate::vars::Head::with_room(0);
            for (n, v) in fields { want.push(&crate::vars::text(n), crate::vars::text(v).trim_matches(' ')); }
            let got = AnsweredUp::new(200, &block);
            assert_eq!(format!("{:?}", got.fields), format!("{want:?}"));
            assert_eq!(got.length, 17 + fields.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>());
        }
    }

    #[test]
    fn a_request_of_the_last_characters_is_read_from_its_bytes() {
        for (value, handed) in [("\u{10FEFF}\u{e9}", true), ("\u{10FF0A}", false), ("a\u{10FFFF}", false)] {
            let path = format!("/{value}");
            for fields in [[(":path", path.as_str()), ("x", "a")], [(":path", "/"), ("x", value)]] {
                let fields = [(":method", "GET"), (":scheme", "http"), (":authority", "a"), fields[0], fields[1]];
                let asked = request(fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())), true, b"HTTP/2.0").unwrap().asked;
                let text = match &asked { Asked::Fields(f) => f.text(), Asked::Text(t) => t.clone() };
                assert_eq!(matches!(asked, Asked::Fields(_)), handed, "{fields:?}");
                assert!(text.windows(value.len()).any(|w| w == value.as_bytes()), "{fields:?}");
            }
        }
    }

    #[test]
    fn bytes_refused_in_names_and_values() {
        for c in 0..=255u8 {
            let bad = c <= 0x20 || c == 0x7f || c == b':' || c.is_ascii_uppercase();
            assert_eq!((refused(&[b'a', c, b'b'], b"v"), refused(b"n", &[b'a', c, b'b'])), (bad, [0, b'\n', b'\r'].contains(&c)), "{c}");
        }
        assert!(!refused(b":status", b"200") && refused(b"::", b""));
    }

    #[test]
    fn who_asks_for_the_end_late_hears_of_it_too() {
        for (end, told) in [(End::Closed, false), (End::Whole, true), (End::Failed, true)] {
            let ended = Ending { end, ..Ending::default() }.ended();
            assert_eq!(polled(ended.notified()).is_some(), told, "{end:?}");
        }
        let slot = Slot::default();
        let ended = slot.lock().unwrap().ended();
        let mut talk = Talk::new(None, (b"", false), (Vec::new(), GET), 4096, slot.clone());
        talk.got = framed(HEADERS, END_HEADERS | END_STREAM, 1, &header_block(200, &[], false));
        assert!(polled(ended.notified()).is_none() && talk.read(&mut Vec::new()) == Heard::Whole);
        assert!(polled(ended.notified()).is_some() && slot.lock().unwrap().heard.is_some());
    }

    #[test]
    fn a_polled_request_tells_when_it_was_sent_and_when_a_part_of_it_was() {
        crate::stream::block_on(async {
            for (room, whole) in [(1 << 16, true), (16, false)] {
                let ((up, _server), slot) = (tokio::io::duplex(room), Slot::default());
                let mut s = Stream::Http2(Polled::new(Conn::new(Stream::Pipe(up.into()), Instant::now()), &asks("GET"), 4096, slot.clone(), GET));
                assert!(polled(s.read_buf(&mut Vec::new())).is_none());
                let ending = slot.lock().unwrap();
                assert_eq!((ending.sent.is_some(), ending.moved.is_some(), ending.heard), (whole, !whole, None));
            }
        });
    }

    #[test]
    fn failed_streams_say_why_in_the_words_of_nginx() {
        let head = framed(HEADERS, END_HEADERS, 1, &header_block(200, &[(b"content-length".to_vec(), b"2".to_vec())], false));
        let rst = |code: u32| framed(RST_STREAM, 0, 1, &code.to_be_bytes());
        let goaway = |last: u32, code: u32| framed(GOAWAY, 0, 0, &[last.to_be_bytes(), code.to_be_bytes()].concat());
        let cases: [(Vec<u8>, &str); 9] = [
            (goaway(0, 0), "upstream sent goaway with error 0"),
            (goaway(0, 2), "upstream sent goaway with error 2"),
            (rst(INTERNAL_ERROR), "upstream rejected request with error 2"),
            (rst(NO_ERROR), "upstream rejected request with error 0"),
            ([head.clone(), framed(DATA, END_STREAM, 1, b"!")].concat(), "upstream prematurely closed stream"),
            ([head.clone(), framed(DATA, 0, 1, b"long")].concat(), "upstream sent response body larger than indicated content length"),
            (framed(PUSH_PROMISE, END_HEADERS, 1, &[0, 0, 0, 2]), "upstream sent unexpected push promise frame"),
            (framed(RST_STREAM, 0, 3, &[0; 4]), "upstream sent frame for unknown stream 3"),
            (framed(WINDOW_UPDATE, 0, 0, &[0; 3]), "upstream sent window update frame with invalid length: 3"),
        ];
        for (frames, why) in cases {
            let (_, told) = ran(&[&frames], false);
            assert_eq!((told.end, told.why.as_str()), (End::Failed, why), "{frames:?}");
        }
        assert_eq!(ran(&[&framed(HEADERS, END_HEADERS | END_STREAM, 1, &header_block(200, &[], false))], false).1.why, "");
    }

    #[test]
    fn answers_end_as_their_streams_do() {
        let head = framed(HEADERS, END_HEADERS, 1, &header_block(200, &[], false));
        let data = framed(DATA, 0, 1, b"ok");
        let last = framed(DATA, END_STREAM, 1, b"!");
        let rst = |code: u32| framed(RST_STREAM, 0, 1, &code.to_be_bytes());
        let goaway = |last: u32| framed(GOAWAY, 0, 0, &[last.to_be_bytes(), [0; 4]].concat());
        let trailers = |flags: u8| { let mut block = Vec::new(); literals(&mut block, [(b"x-t".to_vec(), b"1".to_vec())].iter()); framed(HEADERS, END_HEADERS | flags, 1, &block) };
        let cases = [
            (vec![last.clone()], "ok!", "ok!", End::Whole),
            (vec![last.clone(), rst(NO_ERROR)], "ok!", "ok!", End::Whole),
            (vec![goaway(1), last.clone()], "ok!", "ok!", End::Whole),
            (vec![trailers(END_STREAM)], "ok", "ok", End::Whole),
            (vec![rst(INTERNAL_ERROR)], "ok", "", End::Failed),
            (vec![rst(NO_ERROR)], "ok", "", End::Failed),
            (vec![last.clone(), rst(INTERNAL_ERROR)], "ok", "", End::Failed),
            (vec![last.clone(), rst(NO_ERROR), rst(NO_ERROR)], "ok", "", End::Failed),
            (vec![last.clone(), data.clone()], "ok", "", End::Failed),
            (vec![goaway(0)], "ok", "", End::Failed),
            (vec![trailers(0)], "ok", "", End::Failed),
            (vec![framed(WINDOW_UPDATE, 0, 0, &[0; 3])], "ok", "", End::Failed),
            (vec![], "ok", "ok", End::Closed),
            (vec![goaway(1)], "ok", "ok", End::Closed),
            (vec![data[..10].to_vec()], "oko", "oko", End::Closed),
            (vec![framed(DATA, PADDED, 1, b"\x02okay..")[..15].to_vec()], "okokay", "okokay", End::Closed),
        ];
        for (frames, apart, at_once, end) in cases {
            let (frames, text) = (frames.concat(), |body: &str| format!("HTTP/1.1 200 \r\n\r\n{body}"));
            let got = passed(&[&head, &data, &frames], end == End::Closed);
            assert_eq!((got.0, got.1), (text(apart), end), "{frames:?}");
            let got = passed(&[&[&head[..], &data, &frames].concat()], end == End::Closed);
            assert_eq!((got.0, got.1), (text(at_once), end), "{frames:?}");
        }
        for (frames, end) in [(rst(INTERNAL_ERROR), End::Failed), (rst(NO_ERROR), End::Failed), (goaway(0), End::Failed), (data.clone(), End::Failed), (goaway(1), End::Closed), (Vec::new(), End::Closed)] {
            assert_eq!(passed(&[&frames], end == End::Closed), (String::new(), end, Vec::new()), "{frames:?}");
        }
        assert_eq!(passed(&[&framed(HEADERS, END_HEADERS | END_STREAM, 1, &header_block(200, &[], false))], false).1, End::Whole);
        assert_eq!(passed(&[&head, &data, &trailers(END_STREAM)], false).2, [("x-t".to_string(), "1".to_string())]);
    }

    #[test]
    fn answers_are_read_after_a_write_fails() {
        let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 20));
        let slot = Slot::default();
        let body = crate::stream::block_on(async {
            let mut out = framed(SETTINGS, 0, 0, &[]);
            frame(&mut out, HEADERS, END_HEADERS, 1, &header_block(200, &[], false));
            (0..20).for_each(|i| frame(&mut out, DATA, u8::from(i == 19), 1, &[b'x'; 16384]));
            server.write_all(&out).await.unwrap();
            drop(server);
            ours.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
            let mut answer = Vec::new();
            tokio::join!(upstream(Stream::Pipe(up.into()), theirs, "http", 4096, slot.clone()), ours.read_to_end(&mut answer)).1.unwrap();
            answer.len() - "HTTP/1.1 200 \r\n\r\n".len()
        });
        assert_eq!((body, slot.lock().unwrap().end), (20 * 16384, End::Whole));
    }

    #[test]
    fn unwanted_answers_end_the_connection() {
        let head = framed(HEADERS, END_HEADERS, 1, &header_block(200, &[], false));
        let pings = framed(PING, 0, 0, &[0; 8]).repeat(200);
        for (sent, room) in [(Vec::new(), 1 << 16), (head.clone(), 1 << 16), ([head, pings].concat(), 256)] {
            crate::stream::block_on(async {
                let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(room));
                let bridge = crate::clock::spawn_local(upstream(Stream::Pipe(up.into()), theirs, "http", 4096, Slot::default()));
                ours.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
                let _ = crate::stream::within(Some(Duration::from_millis(50)), server.write_all(&sent)).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                drop(ours);
                crate::stream::within(Some(Duration::from_millis(500)), bridge).await.expect("the bridge stays").unwrap();
                assert!(server.read_to_end(&mut Vec::new()).await.is_ok());
            });
        }
    }

    #[test]
    fn a_full_pipe_holds_the_server_back() {
        crate::stream::block_on(async {
            let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
            let bridge = crate::clock::spawn_local(upstream(Stream::Pipe(up.into()), theirs, "http", 4096, Slot::default()));
            ours.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
            server.write_all(&framed(HEADERS, END_HEADERS, 1, &header_block(200, &[], false))).await.unwrap();
            let mut sent = 0;
            while crate::stream::within(Some(Duration::from_millis(20)), server.write_all(&framed(DATA, 0, 1, &[b'x'; 1000]))).await.is_some() { sent += 1; }
            assert!((64..300).contains(&sent), "{sent}");
            drop(ours);
            crate::stream::within(Some(Duration::from_millis(500)), bridge).await.expect("the bridge stays").unwrap();
        });
    }

    #[test]
    fn frames_that_are_wrong_fail_the_answer() {
        let head = framed(HEADERS, END_HEADERS, 1, &header_block(200, &[], false));
        let word = |n: u32| n.to_be_bytes();
        let setting = |id: u8, n: u32| [&[0, id][..], &word(n)].concat();
        let max = (1u32 << 31) - 1;
        let wrong = [
            framed(DATA, 0, 1, &[0; 16385]), framed(77, 0, 0, &[0; 16385]), framed(77, 0, 0, &[0; 16385])[..9].to_vec(),
            framed(DATA, PADDED, 1, &[]), framed(DATA, PADDED, 1, &[4, 0, 0, 0]), framed(HEADERS, END_HEADERS | PADDED, 1, &[]), framed(HEADERS, END_HEADERS | PADDED, 1, &[3, 0, 0]),
            framed(HEADERS, END_HEADERS | PRIORITY_FLAG, 1, &[0; 4]), framed(HEADERS, END_HEADERS | PADDED | PRIORITY_FLAG, 1, &[0; 5]), framed(HEADERS, END_HEADERS | PADDED | PRIORITY_FLAG, 1, &[2, 0, 0, 0, 0, 0, 0]),
            framed(RST_STREAM, 0, 1, &[0; 3]), framed(RST_STREAM, 0, 1, &[]), framed(WINDOW_UPDATE, 0, 0, &[]), framed(WINDOW_UPDATE, 0, 1, &[0; 5]),
            framed(PING, 0, 0, &[0; 7]), framed(GOAWAY, 0, 0, &[0; 7]), framed(SETTINGS, 0, 0, &[0; 5]), framed(SETTINGS, ACK, 0, &[0; 6]),
            framed(SETTINGS, 0, 0, &setting(4, max + 1)), framed(WINDOW_UPDATE, 0, 0, &word(max - 65534)), framed(WINDOW_UPDATE, 0, 1, &word(max - 65534)),
            [framed(WINDOW_UPDATE, 0, 1, &word(max - 65535)), framed(SETTINGS, 0, 0, &setting(4, 65536))].concat(),
            framed(HEADERS, END_HEADERS, 1, &[0x00, 0x05, b'x']), framed(HEADERS, END_HEADERS, 1, &[0xff, 0xff, 0xff, 0xff]),
        ];
        for frames in &wrong {
            assert_eq!((passed(&[frames], false).0, passed(&[frames], false).1), (String::new(), End::Failed), "{}", frames[..frames.len().min(20)].escape_ascii());
            assert_eq!(passed(&[&head, frames], false).1, End::Failed, "{}", frames[..frames.len().min(20)].escape_ascii());
        }
        let fine = [
            framed(DATA, PADDED, 1, &[3, 0, 0, 0]), framed(PRIORITY, 0, 1, &[0; 4]), framed(SETTINGS, ACK, 0, &[]), framed(WINDOW_UPDATE, 0, 1, &[0; 4]),
            framed(SETTINGS, 0, 0, &[setting(4, max), setting(4, 65535), setting(4, max)].concat()), framed(SETTINGS, 0, 0, &[setting(5, 0), setting(2, 2)].concat()),
            framed(WINDOW_UPDATE, 0, 0, &word(max - 65535)), framed(WINDOW_UPDATE, 0, 1, &word(max - 65535)), framed(77, 0, 0, &[0; 16384]),
        ];
        for frames in &fine {
            let last = framed(DATA, END_STREAM, 1, b"ok");
            assert_eq!(passed(&[&head, frames, &last], false), ("HTTP/1.1 200 \r\n\r\nok".to_string(), End::Whole, Vec::new()), "{}", frames[..frames.len().min(20)].escape_ascii());
        }
        let field = |n: usize| { let mut block = Vec::new(); literals(&mut block, [(b":status".to_vec(), b"200".to_vec()), (b"x".to_vec(), vec![b'~'; n])].iter()); block };
        let long = |size: usize| (0..size).map(field).find(|b| b.len() == size).unwrap();
        assert_eq!(passed(&[&framed(HEADERS, END_HEADERS, 1, &long(4096 - 9))], true).1, End::Closed);
        assert_eq!(passed(&[&framed(HEADERS, END_HEADERS, 1, &long(4097 - 9))], false).1, End::Failed);
        let endless = [framed(HEADERS, 0, 1, &[0x88]), framed(CONTINUATION, 0, 1, &[]).repeat(500)].concat();
        assert_eq!(passed(&[&endless], false).1, End::Failed);
    }

    #[test]
    fn a_polled_answer_goes_on_only_for_a_reader_that_wants_its_connection_back() {
        let frames = |sid: u32| [framed(HEADERS, END_HEADERS, sid, &header_block(200, &[(b"content-length".to_vec(), b"2".to_vec())], false)), framed(DATA, 0, sid, b"ok")].concat();
        for (home, last, back) in [(true, &b""[..], true), (true, b"more", false), (false, b"", false)] {
            crate::stream::block_on(async {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = l.local_addr().unwrap();
                let (up, server) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
                let (mut server, slot) = (server.unwrap().0, Slot::default());
                let mut s = Stream::Http2(Polled::new(Conn::new(Stream::Tcp(up.unwrap()), Instant::now()), &asks("GET"), 4096, slot.clone(), GET));
                server.write_all(&frames(1)).await.unwrap();
                let mut got = Vec::new();
                while !got.ends_with(b"ok") { assert!(s.read_buf(&mut got).await.unwrap() > 0); }
                let mut pool = Upstream::new(vec![crate::upstream::Peer::new(addr)]);
                pool.keepalive = Some(Default::default());
                let pool = Arc::new(pool);
                if home { give_back(&slot, (pool.clone(), crate::upstream::Addr::Inet(addr), 0, Some(Duration::from_secs(1)))); }
                drop(s);
                let _ = server.write_all(&framed(DATA, END_STREAM, 1, last)).await;
                let mut came = false;
                for _ in 0..30 { tokio::time::sleep(Duration::from_millis(1)).await; came |= pool.take_for(&crate::upstream::Addr::Inet(addr), 0, true).is_some(); }
                assert_eq!(came, back, "{home} {last:?}");
            });
        }
    }

    #[test]
    fn what_stays_with_a_connection() {
        let head = |sid: u32, end: u8| framed(HEADERS, END_HEADERS | end, sid, &header_block(200, &[], false));
        let word = |n: u32| n.to_be_bytes();
        let exchange_so = |session: Option<Session>, request: &'static str, frames: Vec<u8>, direct: bool| crate::stream::block_on(async move {
            let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
            let slot = Slot::default();
            let mut conn = Conn::new(Stream::Pipe(up.into()), Instant::now());
            conn.h2 = session.map(Box::new);
            ours.write_all(request.as_bytes()).await.unwrap();
            server.write_all(&frames).await.unwrap();
            let framing = Framing { length: if request.starts_with("POST") { 5 } else { 0 }, ..GET };
            if direct {
                let mut s = Stream::Http2(Polled::new(conn, &asks(&request[..request.find(' ').unwrap()]), 4096, slot.clone(), framing));
                if framing.length > 0 { s.write_all(b"abcde").await.unwrap(); }
                s.read_to_end(&mut Vec::new()).await.unwrap();
            } else {
                super::upstream(conn, theirs, "http", 4096, slot.clone(), framing).await;
            }
            let mut ending = slot.lock().unwrap();
            let kept = ending.conn.take().map(|c| *c.h2.unwrap());
            let mut sent = vec![0; 1 << 16];
            let n = crate::stream::within(Some(Duration::from_millis(20)), server.read(&mut sent)).await.map_or(0, Result::unwrap);
            sent.truncate(n);
            (sent, ending.end, kept)
        });
        let exchange = |session: Option<Session>, request: &'static str, frames: Vec<u8>| {
            let bridged = exchange_so(session, request, frames.clone(), false);
            assert_eq!(bridged, exchange_so(session, request, frames, true));
            bridged
        };
        let get = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let post = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nabcde";
        let settings = framed(SETTINGS, 0, 0, &[&[0, 4][..], &word(3), &[0, 1], &word(0)].concat());
        let (sent, end, kept) = exchange(None, post, [settings, framed(WINDOW_UPDATE, 0, 0, &word(9)), head(1, 0), framed(DATA, END_STREAM, 1, b"ok")].concat());
        assert!(sent.starts_with(PREFACE) && sent.ends_with(&framed(SETTINGS, ACK, 0, &[])) && end == End::Whole);
        let session = Session { id: 3, window: 65535 - 5 + 9, initial: 3, recv: MAX_WINDOW - 2, skipped: 14 };
        assert_eq!(kept, Some(session));
        let (sent, end, kept) = exchange(kept, post, [framed(WINDOW_UPDATE, 0, 3, &word(2)), head(3, END_STREAM)].concat());
        let data = [framed(DATA, 0, 3, b"abc"), framed(DATA, END_STREAM, 3, b"de")].concat();
        assert!(sent[3..9] == [HEADERS, END_HEADERS, 0, 0, 0, 3] && sent.ends_with(&data[..12]) && end == End::Whole && kept.is_none());
        let answered = [head(3, 0), framed(DATA, END_STREAM, 3, b"ok")].concat();
        let reset = [answered.clone(), framed(RST_STREAM, 0, 3, &word(0))].concat();
        let (sent, end, kept) = exchange(Some(session), post, reset.clone());
        assert!(sent.ends_with(&data[..12]) && end == End::Whole);
        assert_eq!(kept, Some(Session { id: 5, window: session.window - 3, recv: MAX_WINDOW - 4, skipped: 26, ..session }));
        assert_eq!(exchange(Some(session), post, answered).2, None);
        assert_eq!(exchange(Some(Session { skipped: (4 << 20) - 12, ..session }), post, reset).2, None);
        let (sent, _, kept) = exchange(Some(session), get, [head(3, 0), framed(DATA, END_STREAM, 3, b"ok")].concat());
        assert!(sent[3..9] == [HEADERS, END_HEADERS | END_STREAM, 0, 0, 0, 3]);
        assert_eq!(kept, Some(Session { id: 5, recv: MAX_WINDOW - 4, ..session }));
        let late = [framed(RST_STREAM, 0, 3, &word(0)), framed(WINDOW_UPDATE, 0, 3, &word(1)), head(5, 0), framed(DATA, END_STREAM, 5, b"ok")].concat();
        assert_eq!(exchange(Some(Session { id: 5, ..session }), get, late).2, Some(Session { id: 7, recv: MAX_WINDOW - 4, ..session }));
        let little = Session { recv: MAX_WINDOW / 4 + 1, ..session };
        let answer = |data: &[u8]| [head(3, 0), framed(DATA, 0, 3, data), framed(DATA, END_STREAM, 3, b"")].concat();
        assert_eq!(exchange(Some(little), get, answer(b"a")).2, Some(Session { id: 5, recv: MAX_WINDOW / 4, ..session }));
        let (sent, _, kept) = exchange(Some(little), get, answer(b"ab"));
        let grown = [framed(WINDOW_UPDATE, 0, 0, &word((MAX_WINDOW - MAX_WINDOW / 4 + 1) as u32)), framed(WINDOW_UPDATE, 0, 3, &word(2))].concat();
        assert!(sent.ends_with(&grown) && kept == Some(Session { id: 5, recv: MAX_WINDOW, ..session }));
        let (_, end, kept) = exchange(Some(Session { recv: 1, ..session }), get, answer(b"ab"));
        assert_eq!((end, kept), (End::Failed, None));
        for frame in [framed(DATA, 0, 5, b"a"), framed(DATA, 0, 0, b"a"), framed(PING, ACK, 0, &[0; 8])] {
            let (_, end, kept) = exchange(Some(session), get, [frame, head(3, END_STREAM)].concat());
            assert_eq!((end, kept), (End::Failed, None));
        }
    }

    #[derive(Debug, PartialEq)]
    struct Outcome { answer: String, end: End, why: String, trailers: Vec<(String, String)>, bodiless: bool, session: Option<Session>, head: Option<String>, headed: bool, moved: bool }

    fn asked_on(session: Session) -> Vec<u8> {
        std::mem::take(&mut Talk::new(Some(Box::new(session)), (&asks("GET").block, false), (Vec::new(), GET), 4096, Slot::default()).out)
    }

    fn kept_on(up: Stream, session: Session) -> Conn {
        let mut conn = Conn::new(up, Instant::now());
        conn.h2 = Some(Box::new(session));
        conn
    }

    fn outcome(answer: Vec<u8>, slot: &Slot) -> Outcome {
        let mut e = slot.lock().unwrap();
        let session = e.conn.take().map(|c| *c.h2.unwrap());
        Outcome {
            answer: String::from_utf8(answer).unwrap(), end: e.end, why: e.why.clone(), trailers: e.trailers.clone(), bodiless: e.bodiless, session,
            head: e.answered.as_ref().map(|a| format!("{} {:?}", a.length, a.fields)), headed: polled(e.headed.notified()).is_some(), moved: e.moved.is_some(),
        }
    }

    async fn parted_at(session: Session, (first, later): (&[u8], &[u8]), hand: bool, resumes: bool) -> (Outcome, Vec<u8>) {
        tokio::task::yield_now().await;
        let (up, mut server) = tokio::io::duplex(1 << 20);
        let (conn, slot) = (kept_on(Stream::Pipe(up.into()), session), Slot::new(Ending { hand, ..Ending::default() }.into()));
        let at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        let p = if resumes {
            let sent = crate::upstream::Sent { answer: first.to_vec(), went: asked_on(session).len(), rest: Vec::new(), start: at, at, failed: None };
            Polled::resumed((conn, sent), &asks("GET"), 4096, slot.clone(), GET)
        } else {
            server.write_all(first).await.unwrap();
            Polled::new(conn, &asks("GET"), 4096, slot.clone(), GET)
        };
        let (mut s, mut answer) = (Stream::Http2(p), Vec::new());
        let _ = polled(s.read_buf(&mut answer));
        let _ = server.write_all(later).await;
        server.shutdown().await.unwrap();
        s.read_to_end(&mut answer).await.unwrap();
        drop(s);
        let sent = slot.lock().unwrap().sent.unwrap();
        assert_eq!(sent == at, resumes);
        let (got, mut written) = (outcome(answer, &slot), Vec::new());
        server.read_to_end(&mut written).await.unwrap();
        (got, written)
    }

    #[test]
    fn a_request_already_asked_goes_on_from_any_byte_of_its_answer() {
        let word = |n: u32| n.to_be_bytes();
        let block = super::header_block(200, &[(b"content-type", b"text/html"), (b"content-length", b"2")]);
        let (head, free) = (framed(HEADERS, END_HEADERS, 3, &block), framed(HEADERS, END_HEADERS, 3, &[0x88]));
        let (data, last) = (framed(DATA, 0, 3, b"o"), framed(DATA, END_STREAM, 3, b"k"));
        let whole = framed(DATA, END_STREAM, 3, b"ok");
        let hint = framed(HEADERS, END_HEADERS, 3, &raw_block(b"\x08\x03103", &[(b"link", b"<a>")]));
        let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 3, &raw_block(&[], &[(b"x-t", b"1")]));
        let apart = [framed(HEADERS, 0, 3, &block[..4]), framed(CONTINUATION, 0, 3, &block[4..9]), framed(CONTINUATION, END_HEADERS, 3, &block[9..])].concat();
        let rst = |code: u32| framed(RST_STREAM, 0, 3, &word(code));
        let goaway = |last: u32| framed(GOAWAY, 0, 0, &[word(last), word(0)].concat());
        let settings = framed(SETTINGS, 0, 0, &[&[0, 4][..], &word(70)].concat());
        let (ping, grown) = (framed(PING, 0, 0, b"12345678"), [framed(WINDOW_UPDATE, 0, 0, &word(9)), framed(WINDOW_UPDATE, 0, 3, &word(8))].concat());
        let cases: [(&[&[u8]], End); 20] = [
            (&[&head, &whole], End::Whole),
            (&[&head, &data, &last], End::Whole),
            (&[&free, &data, &data, &data, &last], End::Whole),
            (&[&framed(HEADERS, END_HEADERS | END_STREAM, 3, &[0x89])], End::Whole),
            (&[&hint, &hint, &head, &whole], End::Whole),
            (&[&head, &data, &data, &trailers], End::Whole),
            (&[&apart, &whole], End::Whole),
            (&[&settings, &head, &ping, &data, &grown, &last], End::Whole),
            (&[&grown, &head, &settings, &whole], End::Whole),
            (&[&head, &framed(DATA, PADDED | END_STREAM, 3, b"\x02ok..")], End::Whole),
            (&[&goaway(3), &head, &whole], End::Whole),
            (&[&head, &whole, &rst(NO_ERROR)], End::Whole),
            (&[&head, &data, &goaway(1), &last], End::Failed),
            (&[&rst(INTERNAL_ERROR)], End::Failed),
            (&[&head, &data, &rst(INTERNAL_ERROR)], End::Failed),
            (&[&head, &last], End::Failed),
            (&[&head, &ping, &framed(DATA, 0, 5, b"ok")], End::Failed),
            (&[&free, &data], End::Closed),
            (&[&settings, &ping], End::Closed),
            (&[], End::Closed),
        ];
        crate::stream::block_on(async {
            for session in [ON_THIRD, Session { recv: MAX_WINDOW / 4 + 1, ..ON_THIRD }] {
                let asked = asked_on(session);
                for (frames, end) in &cases {
                    let frames = frames.concat();
                    for (n, hand) in (0..=frames.len()).flat_map(|n| [(n, false), (n, true)]) {
                        let (wanted, written) = parted_at(session, frames.split_at(n), hand, false).await;
                        let (got, since) = parted_at(session, frames.split_at(n), hand, true).await;
                        assert_eq!(got, wanted, "{n} {hand} {}", frames.escape_ascii());
                        assert_eq!([&asked[..], &since].concat(), written, "{n} {hand} {}", frames.escape_ascii());
                        assert!(got.end == *end || n == frames.len() && *end == End::Failed, "{n} {got:?}");
                    }
                }
            }
        });
    }

    #[test]
    fn a_request_asked_in_part_sends_only_the_rest_of_its_bytes() {
        let asked = asked_on(ON_THIRD);
        let answer = [framed(HEADERS, END_HEADERS, 3, &[0x88]), framed(DATA, END_STREAM, 3, b"ok")].concat();
        crate::stream::block_on(async {
            for went in 0..asked.len() {
                let ((mut up, mut server), slot) = (tokio::io::duplex(went + 1), Slot::default());
                up.write_all(&asked[..went]).await.unwrap();
                let at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
                let sent = crate::upstream::Sent { answer: Vec::new(), went, rest: asked[went..].to_vec(), start: at, at, failed: None };
                let mut s = Stream::Http2(Polled::resumed((kept_on(Stream::Pipe(up.into()), ON_THIRD), sent), &asks("GET"), 4096, slot.clone(), GET));
                let times = || { let e = slot.lock().unwrap(); (e.sent, e.moved) };
                assert_eq!(times(), (None, (went > 0).then_some(at)), "{went}");
                let mut text = Vec::new();
                assert!(polled(s.read_buf(&mut text)).is_none());
                assert_eq!(times().0.is_some(), went + 1 == asked.len(), "{went}");
                let mut came = vec![0; asked.len()];
                let serving = async { server.read_exact(&mut came).await.unwrap(); server.write_all(&answer).await.unwrap(); };
                tokio::join!(serving, s.read_to_end(&mut text)).1.unwrap();
                assert!(came == asked && times().0.is_some_and(|t| t > at), "{went}");
                let told = outcome(text, &slot);
                assert_eq!((told.answer.as_str(), told.end), ("HTTP/1.1 200 \r\n\r\nok", End::Whole));
                assert_eq!(told.session, Some(Session { id: 5, recv: ON_THIRD.recv - 2, ..ON_THIRD }));
            }
        });
    }

    #[test]
    fn the_time_of_a_request_already_asked_counts_from_its_first_writing() {
        crate::stream::block_on(async {
            let ((up, mut server), slot) = (tokio::io::duplex(1 << 16), Slot::default());
            let at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
            let sent = crate::upstream::Sent { answer: framed(PING, 0, 0, &[7; 8]), went: 1, rest: Vec::new(), start: at, at, failed: None };
            let mut s = Stream::Http2(Polled::resumed((kept_on(Stream::Pipe(up.into()), ON_THIRD), sent), &asks("GET"), 4096, slot.clone(), GET));
            assert_eq!(slot.lock().unwrap().sent, Some(at));
            assert!(polled(s.read_buf(&mut Vec::new())).is_none());
            let mut pong = [0; 17];
            server.read_exact(&mut pong).await.unwrap();
            assert_eq!(pong[..], framed(PING, ACK, 0, &[7; 8]));
            let e = slot.lock().unwrap();
            assert_eq!((e.sent, e.moved), (Some(at), None));
        });
    }

    #[test]
    fn a_connection_closed_before_any_answer_ends_a_request_already_asked_too() {
        crate::stream::block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let asked = asked_on(ON_THIRD);
            for (resets, early) in [(false, false), (true, false), (true, true)] {
                let mut ends = Vec::new();
                for resumes in [false, true] {
                    let (up, server) = tokio::join!(tokio::net::TcpStream::connect(l.local_addr().unwrap()), l.accept());
                    let (mut up, server, slot) = (up.unwrap(), server.unwrap().0, Slot::default());
                    if resets { socket2::SockRef::from(&server).set_linger(Some(Duration::ZERO)).unwrap(); }
                    let ending = async |mut server: tokio::net::TcpStream| {
                        if !early { server.read_exact(&mut vec![0; asked.len()]).await.unwrap(); }
                        drop(server);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    };
                    let p = if resumes {
                        let (went, failed) = if early {
                            ending(server).await;
                            (0, up.write_all(&asked).await.err())
                        } else {
                            up.write_all(&asked).await.unwrap();
                            ending(server).await;
                            (asked.len(), up.read_buf(&mut Vec::new()).await.err())
                        };
                        assert_eq!(failed.is_some(), resets);
                        let sent = crate::upstream::Sent { answer: Vec::new(), went, rest: asked[went..].to_vec(), start: Instant::now(), at: Instant::now(), failed };
                        Polled::resumed((kept_on(Stream::Tcp(up), ON_THIRD), sent), &asks("GET"), 4096, slot.clone(), GET)
                    } else {
                        let mut p = Polled::new(kept_on(Stream::Tcp(up), ON_THIRD), &asks("GET"), 4096, slot.clone(), GET);
                        if !early { assert!(polled(std::future::poll_fn(|cx| p.poll_read(cx, &mut ReadBuf::new(&mut [0; 64])))).is_none()); }
                        ending(server).await;
                        p
                    };
                    let (mut s, mut answer) = (Stream::Http2(p), Vec::new());
                    crate::stream::within(Some(Duration::from_secs(1)), s.read_to_end(&mut answer)).await.expect("it ends").unwrap();
                    assert!(slot.lock().unwrap().sent.is_some());
                    ends.push(outcome(answer, &slot));
                }
                assert_eq!(ends[0], ends[1], "{resets} {early}");
                assert_eq!((ends[1].answer.as_str(), ends[1].end, ends[1].session), ("", End::Closed, None));
            }
        });
    }

    const ON_THIRD: Session = Session { id: 3, window: 70000, initial: 9, recv: MAX_WINDOW - 2, skipped: 14 };

    fn raw_block(first: &[u8], fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = first.to_vec();
        for (name, value) in fields { block.extend([&[0, name.len() as u8], *name, &[value.len() as u8], *value].concat()); }
        block
    }

    fn by_talk(session: Session, frames: &[u8]) -> (Vec<u8>, Option<Session>) {
        let mut talk = Talk::new(Some(Box::new(session)), (b"", false), (Vec::new(), GET), 4096, Slot::default());
        talk.got = frames.to_vec();
        let mut text = Vec::new();
        let whole = talk.read(&mut text) == Heard::Whole;
        (text, whole.then(|| talk.over(false)).flatten())
    }

    fn at_a_glance(session: Session, frames: &[u8], head_size: usize) -> Option<(Vec<u8>, Session)> {
        let mut to = b"before".to_vec();
        let next = session.whole(frames, head_size, &mut to);
        let text = to.strip_prefix(b"before").unwrap();
        assert!(next.is_some() || text.is_empty(), "{}", frames.escape_ascii());
        next.map(|next| (text.to_vec(), next))
    }

    #[test]
    fn a_whole_simple_answer_becomes_the_text_and_the_session_of_the_usual_path() {
        let data = |flags: u8, body: &[u8]| framed(DATA, flags, 3, body);
        let large = vec![b'x'; FRAME];
        let coded = super::header_block(200, &[(b"content-type", b"text/html"), (b"content-length", b"2"), (b"etag", b"\"a-b\"")]);
        let raw = raw_block(&[0x88], &[(b"content-length", b"2"), (b"x", b""), (b"x", b" a: \xe9 "), (b"x/y", b"b")]);
        let many = raw_block(&[0x20, 0x88], &[(b"content-length", b"16384")]);
        let none = raw_block(&[0x88], &[(b"content-length", b"0")]);
        let quarter = Session { recv: MAX_WINDOW / 4 + 2, ..ON_THIRD };
        for (session, block, body) in [(ON_THIRD, &coded, &b"ok"[..]), (ON_THIRD, &raw, b"ok"), (ON_THIRD, &many, &large), (ON_THIRD, &none, b""), (quarter, &coded, b"ok")] {
            let head = framed(HEADERS, END_HEADERS, 3, block);
            for ends in [data(END_STREAM, body), [data(0, body), data(END_STREAM, b"")].concat()] {
                let answer = [head.clone(), ends].concat();
                let (text, next) = at_a_glance(session, &answer, head.len()).unwrap();
                let (usual, kept) = by_talk(session, &answer);
                assert_eq!(text, [b"HTTP/1.1 200 OK", usual.strip_prefix(b"HTTP/1.1 200 ").unwrap()].concat());
                assert!(kept == Some(next) && next == Session { id: 5, recv: session.recv - body.len() as i64, ..session });
                for cut in 0..answer.len() { assert_eq!(at_a_glance(session, &answer[..cut], 4096), None, "{cut}"); }
                assert_eq!(at_a_glance(session, &[&answer[..], b"\0"].concat(), 4096), None);
                assert_eq!(at_a_glance(session, &answer, head.len() - 1), None);
            }
        }
        let text = at_a_glance(ON_THIRD, &[framed(HEADERS, END_HEADERS, 3, &raw), data(END_STREAM, b"ok")].concat(), 4096).unwrap().0;
        assert_eq!(text, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx: \r\nx:  a: \xe9 \r\nx/y: b\r\n\r\nok");
    }

    #[test]
    fn an_answer_that_is_not_simple_is_left_as_it_was() {
        let good = raw_block(&[0x88], &[(b"content-length", b"2")]);
        let (head, last) = (framed(HEADERS, END_HEADERS, 3, &good), framed(DATA, END_STREAM, 3, b"ok"));
        let (part, end) = (framed(DATA, 0, 3, b"ok"), framed(DATA, END_STREAM, 3, b""));
        let word = |n: u32| n.to_be_bytes();
        let refused = |why: &str, session: Session, frames: &[&[u8]]| assert_eq!(at_a_glance(session, &frames.concat(), 4096), None, "{why}");
        assert!(at_a_glance(ON_THIRD, &[&head[..], &last].concat(), 4096).is_some());
        for (why, frame) in [
            ("window update", framed(WINDOW_UPDATE, 0, 0, &word(9))), ("window update of the stream", framed(WINDOW_UPDATE, 0, 3, &word(9))),
            ("settings", framed(SETTINGS, 0, 0, &[])), ("settings taken", framed(SETTINGS, ACK, 0, &[])), ("ping", framed(PING, 0, 0, &[0; 8])),
            ("reset", framed(RST_STREAM, 0, 3, &word(0))), ("refused stream", framed(RST_STREAM, 0, 3, &word(REFUSED_STREAM))),
            ("goaway", framed(GOAWAY, 0, 0, &[word(3), word(0)].concat())), ("push promise", framed(PUSH_PROMISE, END_HEADERS, 3, &word(2))),
            ("priority", framed(PRIORITY, 0, 3, &[0; 5])), ("unknown", framed(77, 0, 3, b"")),
            ("early hints", framed(HEADERS, END_HEADERS, 3, &raw_block(&[], &[(b":status", b"103")]))),
        ] {
            refused(why, ON_THIRD, &[&frame]);
            refused(why, ON_THIRD, &[&frame, &head, &last]);
            refused(why, ON_THIRD, &[&head, &frame, &last]);
            refused(why, ON_THIRD, &[&head, &part, &frame, &end]);
            refused(why, ON_THIRD, &[&head, &last, &frame]);
        }
        let split = [framed(HEADERS, 0, 3, &good[..1]), framed(CONTINUATION, END_HEADERS, 3, &good[1..])].concat();
        let padded = |kind: u8, flags: u8, payload: &[u8]| framed(kind, flags | PADDED, 3, &[&[1], payload, &[0]].concat());
        let weighed = framed(HEADERS, END_HEADERS | PRIORITY_FLAG, 3, &[&[0; 5], &good[..]].concat());
        let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 3, &raw_block(&[], &[(b"x", b"y")]));
        for (why, frames) in [
            ("continuation", vec![&split, &last]), ("head without its end", vec![&framed(HEADERS, 0, 3, &good), &last]),
            ("no body", vec![&framed(HEADERS, END_HEADERS | END_STREAM, 3, &good)]), ("body after the end", vec![&framed(HEADERS, END_HEADERS | END_STREAM, 3, &good), &last]),
            ("trailers", vec![&head, &part, &trailers]), ("no end", vec![&head, &part]), ("body first", vec![&last, &head]),
            ("three parts", vec![&head, &framed(DATA, 0, 3, b"o"), &framed(DATA, 0, 3, b"k"), &end]), ("two parts", vec![&head, &framed(DATA, 0, 3, b"o"), &framed(DATA, END_STREAM, 3, b"k")]),
            ("empty part that does not end", vec![&head, &part, &framed(DATA, 0, 3, b"")]), ("data after the end", vec![&head, &last, &end]),
            ("padded head", vec![&padded(HEADERS, END_HEADERS, &good), &last]), ("padded body", vec![&head, &padded(DATA, END_STREAM, b"ok")]),
            ("padded end", vec![&head, &part, &framed(DATA, END_STREAM | PADDED, 3, &[0])]), ("priority in the head", vec![&weighed, &last]),
            ("head of another stream", vec![&framed(HEADERS, END_HEADERS, 5, &good), &last]), ("body of another stream", vec![&head, &framed(DATA, END_STREAM, 1, b"ok")]),
            ("end of another stream", vec![&head, &part, &framed(DATA, END_STREAM, 5, b"")]), ("body of no stream", vec![&head, &framed(DATA, END_STREAM, 0, b"ok")]),
        ] {
            refused(why, ON_THIRD, &frames.iter().map(|f| &f[..]).collect::<Vec<_>>());
        }
        refused("window update due", Session { recv: MAX_WINDOW / 4 + 1, ..ON_THIRD }, &[&head, &last]);
        refused("more than the window", Session { recv: 1, ..ON_THIRD }, &[&head, &last]);
        let large = raw_block(&[0x88], &[(b"content-length", b"16385")]);
        refused("frame too large", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &large), &framed(DATA, END_STREAM, 3, &[b'x'; FRAME + 1])]);
        let length = (&b"content-length"[..], &b"2"[..]);
        let fields: [&[(&[u8], &[u8])]; 21] = [
            &[], &[(b"content-length", b"1")], &[(b"content-length", b"3")], &[(b"content-length", b"")], &[(b"content-length", b"+2")], &[(b"content-length", b"2 ")], &[(b"content-length", b"2, 2")], &[length, length],
            &[length, (b"x\r\ny", b"a")], &[length, (b"x\0", b"a")], &[length, (b"x\x7f", b"a")], &[length, (b"x y", b"a")], &[length, (b"x:y", b"a")], &[length, (b"x:", b"a")], &[length, (b"X", b"a")], &[length, (b"", b"a")],
            &[length, (b":status", b"200")], &[length, (b":path", b"/")], &[(b":path", b"/"), length], &[length, (b":", b"a")], &[length, (b"::status", b"200")],
        ];
        for fields in fields {
            refused("field", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &raw_block(&[0x88], fields)), &last]);
        }
        for c in (0..b' ').chain([0x7f]) {
            refused("control character", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &raw_block(&[0x88], &[length, (b"x", &[b'a', c, b'b'])])), &last]);
            refused("control character", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &raw_block(&[0x88], &[length, (&[b'x', c], b"a")])), &last]);
        }
        for first in [&[][..], &[0x89], &[0x8a], &[0x8b], &[0x8d], &[0x8e], &[0x88, 0xbe], &[0x88, 0x80], &[0x21, 0x88], &[0x88, 0xff]] {
            refused("first bytes", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &raw_block(first, &[length])), &last]);
        }
        for status in [&b"100"[..], b"103", b"201", b"2000", b"20", b"", b"200 OK"] {
            refused("status", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &raw_block(&[], &[(b":status", status), length])), &last]);
        }
        refused("status after a field", ON_THIRD, &[&framed(HEADERS, END_HEADERS, 3, &raw_block(&[], &[length, (b":status", b"200")])), &last]);
    }

    type Plays = fn(u32) -> (Vec<u8>, Option<Vec<u8>>);

    fn kept(plays: Plays, method: &str, (upstream, location): (&str, &str)) -> (Vec<u16>, Vec<usize>) {
        use std::io::{Read, Write};
        use std::sync::{Mutex, atomic::{AtomicUsize, Ordering::SeqCst}};
        let (sent, answered): (Arc<AtomicUsize>, Arc<AtomicUsize>) = Default::default();
        let (plays_on, seen) = (sent.clone(), answered.clone());
        let (addr, came) = listening(move |i, mut s, came: &Arc<Mutex<Vec<usize>>>| {
            came.lock().unwrap().push(0);
            let (came, sent, answered) = (came.clone(), plays_on.clone(), seen.clone());
            s.set_nodelay(true).unwrap();
            std::thread::spawn(move || {
                if s.read_exact(&mut [0; 24]).is_err() { return }
                loop {
                    let mut ended = None;
                    while ended.is_none() {
                        let mut head = [0; 9];
                        if s.read_exact(&mut head).is_err() { return }
                        let mut payload = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
                        if s.read_exact(&mut payload).is_err() { return }
                        ended = (matches!(head[3], HEADERS | DATA) && head[4] & END_STREAM != 0).then(|| u32::from_be_bytes([head[5], head[6], head[7], head[8]]));
                    }
                    came.lock().unwrap()[i] += 1;
                    let (at_once, then) = plays(ended.unwrap());
                    let _ = s.write_all(&at_once);
                    if let Some(then) = &then {
                        while !at_once.is_empty() && sent.load(SeqCst) == answered.load(SeqCst) { std::thread::sleep(Duration::from_millis(1)); }
                        let _ = s.write_all(then);
                    }
                    let closes = then.is_some_and(|t| t.is_empty());
                    if closes { let _ = s.shutdown(std::net::Shutdown::Both); }
                    if !at_once.is_empty() { sent.fetch_add(1, SeqCst); }
                    if closes { return }
                }
            });
        });
        let _busy = serving_on();
        let text = format!("access_log off; upstream u {{ server {addr}; {upstream} }} server {{ proxy_http_version 2; location / {{ proxy_pass http://u; {location} }} location /ok {{ return 200; }} }}");
        let statuses = crate::stream::block_on(async {
            let (mut client, _task) = served_by(&text).await;
            let (mut statuses, length) = (Vec::new(), if method == "POST" { "Content-Length: 3\r\n\r\nabc" } else { "\r\n" });
            for n in 1..=4 {
                client.write_all(format!("{method} / HTTP/1.1\r\nHost: a\r\n{length}").as_bytes()).await.unwrap();
                let mut got = Vec::new();
                let whole = |got: &[u8]| {
                    let text = String::from_utf8_lossy(got).into_owned();
                    let (head, body) = text.split_once("\r\n\r\n")?;
                    let bodiless = method == "HEAD" || head.starts_with("HTTP/1.1 204") || head.contains("Content-Length: 0");
                    (bodiless || body == "ok" || body.ends_with("0\r\n\r\n") || body.ends_with("</html>\r\n")).then(|| head[9..12].parse::<u16>().unwrap())
                };
                let status = loop {
                    if let Some(status) = whole(&got) { break status }
                    let n = crate::stream::within(Some(Duration::from_secs(5)), client.read_buf(&mut got)).await.expect("no answer").unwrap();
                    assert!(n > 0, "{}", String::from_utf8_lossy(&got));
                };
                statuses.push(status);
                answered.store(n, SeqCst);
                for _ in 0..5000 { if sent.load(SeqCst) >= n || status >= 500 { break } tokio::time::sleep(Duration::from_millis(1)).await; }
                tokio::time::sleep(Duration::from_millis(10)).await;
                sent.store(n, SeqCst);
            }
            statuses
        });
        (statuses, std::mem::take(&mut *came.lock().unwrap()))
    }

    #[test]
    fn connections_are_kept_as_nginx_keeps_them() {
        fn head(sid: u32, status: u16, flags: u8) -> Vec<u8> { framed(HEADERS, END_HEADERS | flags, sid, &header_block(status, &[], false)) }
        fn fields(sid: u32, fields: &[(&str, &str)], flags: u8) -> Vec<u8> { framed(HEADERS, END_HEADERS | flags, sid, &header_block(200, &fields.iter().map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())).collect::<Vec<_>>(), false)) }
        fn ok(sid: u32) -> Vec<u8> { [head(sid, 200, 0), framed(DATA, END_STREAM, sid, b"ok")].concat() }
        fn with(sid: u32, frame: Vec<u8>) -> (Vec<u8>, Option<Vec<u8>>) { ([ok(sid), frame].concat(), None) }
        fn later(sid: u32, frame: Vec<u8>) -> (Vec<u8>, Option<Vec<u8>>) { (ok(sid), Some(frame)) }
        fn ping() -> Vec<u8> { framed(PING, 0, 0, &[0; 8]) }
        fn goaway(last: u32) -> Vec<u8> { framed(GOAWAY, 0, 0, &[last.to_be_bytes(), [0; 4]].concat()) }
        fn rst(sid: u32) -> Vec<u8> { framed(RST_STREAM, 0, sid, &[0; 4]) }
        let (kept_all, kept_none) = (&[4][..], &[1, 1, 1, 1][..]);
        let cases: Vec<(&str, &str, Plays, &[usize])> = vec![
            ("the end with the data", "GET", |i| (ok(i), None), kept_all),
            ("the same of a POST", "POST", |i| (ok(i), None), kept_all),
            ("the end with the head", "GET", |i| (head(i, 200, END_STREAM), None), kept_all),
            ("no content", "GET", |i| (head(i, 204, END_STREAM), None), kept_all),
            ("HEAD", "HEAD", |i| (fields(i, &[("content-length", "2")], END_STREAM), None), kept_all),
            ("no length in the head", "GET", |i| ([fields(i, &[("content-length", "0")], 0), framed(DATA, END_STREAM, i, b"")].concat(), None), kept_all),
            ("a length and the end with the data", "GET", |i| ([fields(i, &[("content-length", "2")], 0), framed(DATA, END_STREAM, i, b"ok")].concat(), None), kept_all),
            ("the end after the length", "GET", |i| ([fields(i, &[("content-length", "2")], 0), framed(DATA, 0, i, b"ok")].concat(), Some(framed(DATA, END_STREAM, i, b""))), kept_all),
            ("trailers", "GET", |i| ([head(i, 200, 0), framed(DATA, 0, i, b"ok"), framed(HEADERS, END_HEADERS | END_STREAM, i, b"\x00\x01x\x011")].concat(), None), kept_all),
            ("a reset after the end", "GET", |i| with(i, rst(i)), kept_all),
            ("windows after the end", "GET", |i| with(i, [framed(WINDOW_UPDATE, 0, 0, &[0, 0, 0, 1]), framed(WINDOW_UPDATE, 0, i, &[0, 0, 0, 1])].concat()), kept_all),
            ("a ping after the end", "GET", |i| with(i, ping()), kept_all),
            ("settings after the end", "GET", |i| with(i, framed(SETTINGS, 0, 0, &[0, 5, 0, 0, 0x40, 0])), kept_all),
            ("an unknown frame after the end", "GET", |i| with(i, framed(77, 0, 0, b"a")), kept_all),
            ("connection: close", "GET", |i| ([fields(i, &[("connection", "close")], 0), framed(DATA, END_STREAM, i, b"ok")].concat(), None), kept_all),
            ("a reset after the end with the head", "GET", |i| ([head(i, 200, END_STREAM), rst(i)].concat(), None), kept_all),
            ("a reset later", "GET", |i| later(i, rst(i)), kept_none),
            ("windows later", "GET", |i| later(i, framed(WINDOW_UPDATE, 0, 0, &[0, 0, 0, 1])), kept_none),
            ("a ping later", "GET", |i| later(i, ping()), kept_none),
            ("settings later", "GET", |i| later(i, framed(SETTINGS, 0, 0, &[])), kept_none),
            ("going away later", "GET", |i| later(i, goaway(i)), kept_none),
            ("the end of the connection later", "GET", |i| later(i, Vec::new()), kept_none),
            ("going away", "GET", |i| ([goaway(i), ok(i)].concat(), None), kept_none),
            ("going away after the end", "GET", |i| with(i, goaway(i)), kept_none),
            ("a part of a frame", "GET", |i| with(i, vec![0, 0, 4]), kept_none),
            ("no content, with the end after the head", "GET", |i| ([head(i, 204, 0), framed(DATA, END_STREAM, i, b"")].concat(), None), kept_none),
            ("HEAD, with the end after the head", "HEAD", |i| ([head(i, 200, 0), framed(DATA, END_STREAM, i, b"")].concat(), None), kept_none),
            ("no content, with a reset", "GET", |i| ([head(i, 204, END_STREAM), rst(i)].concat(), None), kept_none),
            ("the end with the head, and a ping", "GET", |i| ([ping(), head(i, 200, END_STREAM)].concat(), None), kept_none),
            ("the end with the head, and a ping after it", "GET", |i| ([head(i, 200, END_STREAM), ping()].concat(), None), kept_none),
        ];
        at_once(cases, |(case, method, plays, connections)| {
            let (statuses, came) = kept(plays, method, ("", ""));
            assert!(statuses.iter().all(|s| *s < 300), "{case} {statuses:?}");
            assert_eq!(came, connections, "{case}");
        });
        let second: Plays = |i| if i == 1 { (ok(i), None) } else { (Vec::new(), Some(Vec::new())) };
        assert_eq!(kept(second, "GET", ("", "")), (vec![200; 4], vec![2, 2, 2, 1]));
        assert_eq!(kept(second, "GET", ("", "proxy_next_upstream off;")), (vec![200, 502, 200, 502], vec![2, 2]));
        assert_eq!(kept(second, "POST", ("", "")), (vec![200, 502, 200, 502], vec![2, 2]));
        let fails: [Plays; 2] = [|i| if i == 1 { (ok(i), None) } else { (goaway(1), None) }, |i| if i == 1 { (ok(i), None) } else { (rst(i), None) }];
        for fails in fails { assert_eq!(kept(fails, "GET", ("", "")), (vec![200, 502, 200, 502], vec![2, 2])); }
        let plain: Plays = |i| (ok(i), None);
        assert_eq!(kept(plain, "GET", ("keepalive_requests 3;", "")).1, [3, 1]);
        assert_eq!(kept(plain, "GET", ("keepalive 0;", "")).1, kept_none);
        assert_eq!(kept(|i| (fields(i, &[("x-accel-redirect", "/ok")], END_STREAM), None), "GET", ("", "")).1, kept_all);
        assert_eq!(kept(|i| ([fields(i, &[("x-accel-redirect", "/ok")], 0), framed(DATA, END_STREAM, i, b"ok")].concat(), None), "GET", ("", "")).1, kept_none);
        for buffering in ["proxy_buffering off;", "proxy_pass_trailers on;", "proxy_limit_rate 1m;"] { assert_eq!(kept(plain, "GET", ("", buffering)).1, kept_all, "{buffering}"); }
    }

    #[test]
    fn frames_out_of_place_fail_the_answer() {
        let (head, data) = (framed(HEADERS, END_HEADERS, 1, &header_block(200, &[], false)), framed(DATA, END_STREAM, 1, b"ok"));
        let push = [&2u32.to_be_bytes()[..], b"\x00\x07:method\x03GET"].concat();
        let misplaced = [framed(SETTINGS, 0, 1, &[]), framed(PING, 0, 1, &[0; 8]), framed(GOAWAY, 0, 1, &[0; 8]), framed(RST_STREAM, 0, 0, &[0; 4]), framed(HEADERS, END_HEADERS, 0, &header_block(200, &[], false)), framed(PUSH_PROMISE, END_HEADERS, 1, &push), framed(PUSH_PROMISE, END_HEADERS, 0, &push)];
        for frame in &misplaced {
            assert_eq!(passed(&[&[frame.clone(), head.clone(), data.clone()].concat()], false).1, End::Failed, "{frame:?}");
            assert_eq!(passed(&[&[head.clone(), frame.clone(), data.clone()].concat()], false), ("HTTP/1.1 200 \r\n\r\n".to_string(), End::Failed, vec![]), "{frame:?}");
        }
    }

    #[test]
    fn heads_nginx_refuses_fail_the_answer() {
        let block = |fields: &[(&str, &str)]| fields.iter().flat_map(|(n, v)| [&[0, n.len() as u8], n.as_bytes(), &[v.len() as u8], v.as_bytes()].concat()).collect::<Vec<u8>>();
        let head = |fields: &[(&str, &str)]| framed(HEADERS, END_HEADERS, 1, &block(fields));
        let (ok, last) = ((":status", "200"), framed(DATA, END_STREAM, 1, b"ok"));
        let names = ["x a", "x\ra", "x\na", "x\0", "x\x7f", "x:a", "X", "::x"];
        let values = ["a\r\nb: c", "a\r", "\nb", "a\0"];
        let fields = names.iter().map(|n| (*n, "v")).chain(values.iter().map(|v| ("x", *v)));
        for field in fields {
            assert_eq!(passed(&[&[head(&[ok, field]), last.clone()].concat()], false), (String::new(), End::Failed, vec![]), "{field:?}");
            let hints = [(":status", "103"), field];
            assert_eq!(passed(&[&[head(&hints), head(&[ok]), last.clone()].concat()], false), (String::new(), End::Failed, vec![]), "{field:?}");
            assert_eq!(passed(&[&[head(&hints[..1]), head(&[ok, field])].concat()], false), ("HTTP/1.1 103 \r\n\r\n".to_string(), End::Failed, vec![]), "{field:?}");
            let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 1, &block(&[("x-t", "1"), field]));
            assert_eq!(passed(&[&head(&[ok]), &framed(DATA, 0, 1, b"ok"), &trailers], false), ("HTTP/1.1 200 \r\n\r\nok".to_string(), End::Failed, vec![]), "{field:?}");
            assert_eq!(passed(&[&[head(&[ok]), framed(DATA, 0, 1, b"ok"), trailers].concat()], false), ("HTTP/1.1 200 \r\n\r\n".to_string(), End::Failed, vec![]), "{field:?}");
        }
        for field in [(":status", "200"), (":x", "1")] {
            let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 1, &block(&[field]));
            assert_eq!(passed(&[&[head(&[ok]), trailers].concat()], false), ("HTTP/1.1 200 \r\n\r\n".to_string(), End::Failed, vec![]), "{field:?}");
        }
        for fields in [
            &[][..], &[("x", "1")], &[("x", "1"), ok], &[ok, ok], &[ok, ("x", "1"), ok], &[ok, (":x", "1")], &[ok, ("x", "1"), (":path", "/")],
            &[(":status", "")], &[(":status", "20")], &[(":status", "0200")], &[(":status", "+20")], &[(":status", "2x0")], &[(":status", "000")], &[(":status", "100")], &[(":status", "101")], &[(":status", "199")],
            &[ok, ("content-length", " 2")], &[ok, ("content-length", "2 ")], &[ok, ("transfer-encoding", " chunked")],
        ] { assert_eq!(passed(&[&[head(fields), last.clone()].concat()], false), (String::new(), End::Failed, vec![]), "{fields:?}"); }
        for frames in [
            framed(HEADERS, END_HEADERS | END_STREAM, 1, &block(&[(":status", "103")])), framed(CONTINUATION, END_HEADERS, 1, &block(&[ok])),
            [framed(HEADERS, 0, 1, &block(&[ok])), head(&[("x", "1")])].concat(), [framed(HEADERS, 0, 1, &block(&[ok])), framed(PING, 0, 0, &[0; 8])].concat(),
        ] { assert_eq!(passed(&[&frames], false), (String::new(), End::Failed, vec![]), "{frames:?}"); }
        for (field, line) in [(("x", "\t\u{7f}"), "x: \t\u{7f}\r\n"), (("x_(/", ""), "x_(/: \r\n"), (("connection", "close"), "connection: close\r\n"), ((":status", "999"), "")] {
            let (fields, status) = if line.is_empty() { (vec![field], "999") } else { (vec![ok, field], "200") };
            assert_eq!(passed(&[&[head(&fields), last.clone()].concat()], false), (format!("HTTP/1.1 {status} \r\n{line}\r\nok"), End::Whole, vec![]), "{field:?}");
        }
        let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 1, &[&[0, 1, b'x', 1], &[0xff][..]].concat());
        assert_eq!(passed(&[&[head(&[ok]), trailers].concat()], false).2, [("x".to_string(), crate::vars::text(&[0xff]))]);
    }

    #[test]
    fn data_is_as_long_as_the_answer_says() {
        let head = |length: &str, status: &str, flags: u8| { let mut block = Vec::new(); literals(&mut block, [(":status", status), ("content-length", length)].map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())).iter()); framed(HEADERS, END_HEADERS | flags, 1, &block) };
        let data = |data: &[u8], flags: u8| framed(DATA, flags, 1, data);
        let trailers = framed(HEADERS, END_HEADERS | END_STREAM, 1, &[0, 1, b'x', 1, b'1']);
        for (sent, body) in [
            (vec![head("2", "200", 0), data(b"ok", END_STREAM)], Some("ok")), (vec![head("2", "200", 0), data(b"o", 0), data(b"", 0), data(b"k", 0), trailers.clone()], Some("ok")),
            (vec![head("0", "200", END_STREAM)], Some("")), (vec![head("2", "304", END_STREAM)], Some("")), (vec![head("2", "204", END_STREAM)], Some("")),
            (vec![head("2", "200", END_STREAM)], None), (vec![head("3", "200", 0), data(b"ok", END_STREAM)], None), (vec![head("1", "200", 0), data(b"ok", END_STREAM)], None),
            (vec![head("3", "200", 0), data(b"ok", 0), data(b"!!", 0)], None), (vec![head("3", "200", 0), data(b"ok", 0), trailers], None),
        ] {
            let (answer, end, _) = passed(&[&sent.concat()], false);
            assert_eq!((answer.split_once("\r\n\r\n").unwrap().1, end), (body.unwrap_or(""), if body.is_some() { End::Whole } else { End::Failed }), "{sent:?}");
        }
    }

    #[test]
    fn headers_set_go_as_they_are() {
        for (framing, want, end) in [(Framing { authority: false, ..GET }, "host: h", END_STREAM), (Framing { length: 2, ..GET }, ":authority: h", 0)] {
            crate::stream::block_on(async {
                let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
                crate::clock::spawn_local(upstream_framed(Stream::Pipe(up.into()), theirs, ("http", 4096, Slot::default()), framing));
                ours.write_all(b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\nTE: trailers\r\n\r\n").await.unwrap();
                let mut got = Vec::new();
                let at = PREFACE.len() + 9 + 18 + 9 + 4;
                while got.len() < at + 9 || got.len() < at + 9 + u32::from_be_bytes([0, got[at], got[at + 1], got[at + 2]]) as usize { server.read_buf(&mut got).await.unwrap(); }
                assert_eq!((got[at + 3], got[at + 4]), (HEADERS, END_HEADERS | end));
                let len = u32::from_be_bytes([0, got[at], got[at + 1], got[at + 2]]) as usize;
                let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
                let fields = t.decode(&got[at + 9..at + 9 + len], len, (100, 100)).unwrap();
                let text: Vec<_> = fields.iter().map(|(n, v)| format!("{}: {}", String::from_utf8_lossy(n), String::from_utf8_lossy(v))).collect();
                assert!(text.contains(&want.to_string()) && text.contains(&"transfer-encoding: chunked".to_string()) && text.contains(&"te: trailers".to_string()), "{text:?}");
            });
        }
    }

    #[test]
    fn a_body_in_a_file_goes_as_the_windows_let() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("twinx-h2-file-{}", std::process::id()));
        let body: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        std::fs::File::create(&path).unwrap().write_all(&body).unwrap();
        let file = Arc::new(std::fs::File::open(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        let answer = [framed(HEADERS, END_HEADERS, 1, &header_block(200, &[], false)), framed(DATA, END_STREAM, 1, b"ok")].concat();
        let asked = |up: tokio::io::DuplexStream, slot: &Slot, length: u64| Stream::Http2(Polled::new(Conn::new(Stream::Pipe(up.into()), Instant::now()), &asks("POST"), 4096, slot.clone(), Framing { length, ..GET }).with_file(file.clone(), crate::spool::Reads { sendfile: false, size: 1024 }));
        for (room, step) in [(1 << 20, 65535), (100, 30_000), (20_000, 1000)] {
            crate::stream::block_on(async {
                let ((up, mut server), slot) = (tokio::io::duplex(room), Slot::default());
                let mut s = asked(up, &slot, 200_000);
                let serve = async {
                    let (mut got, mut at, mut came, mut open) = (Vec::new(), PREFACE.len(), Vec::new(), 65535);
                    loop {
                        assert!(server.read_buf(&mut got).await.unwrap() > 0);
                        while let Some(&[a, b, c, kind, flags, ..]) = got.get(at..at + 9) {
                            let len = u32::from_be_bytes([0, a, b, c]) as usize;
                            if got.len() < at + 9 + len { break }
                            if kind == DATA { came.extend_from_slice(&got[at + 9..at + 9 + len]); }
                            at += 9 + len;
                            assert!(len <= 16384 && came.len() <= open);
                            if kind == DATA && flags == END_STREAM { server.write_all(&answer).await.unwrap(); return (came, server) }
                        }
                        if came.len() == open {
                            open += step;
                            for sid in [0, 1] { server.write_all(&framed(WINDOW_UPDATE, 0, sid, &(step as u32).to_be_bytes())).await.unwrap(); }
                        }
                    }
                };
                let mut answered = Vec::new();
                let ((came, _server), read) = within(Some(Duration::from_secs(5)), async { tokio::join!(serve, s.read_to_end(&mut answered)) }).await.expect("it stands still");
                read.unwrap();
                assert!(came == body && answered.ends_with(b"\r\n\r\nok"), "{room} {step}");
                let ending = slot.lock().unwrap();
                assert!(ending.end == End::Whole && ending.conn.is_some() && ending.sent.is_some());
            });
        }
        for (closes, length, want) in [(false, 200_000, true), (true, 200_000, true), (false, 200_001, false)] {
            crate::stream::block_on(async {
                let ((up, mut server), slot) = (tokio::io::duplex(1 << 10), Slot::default());
                let mut s = asked(up, &slot, length);
                let (mut answered, mut _held) = (Vec::new(), None);
                if want {
                    server.write_all(&answer).await.unwrap();
                    if !closes { _held = Some(server); }
                } else {
                    let raised = [framed(SETTINGS, 0, 0, &[0, 4, 0, 16, 0, 0]), framed(WINDOW_UPDATE, 0, 0, &(1u32 << 20).to_be_bytes())].concat();
                    server.write_all(&raised).await.unwrap();
                    crate::clock::spawn_local(async move { let _ = tokio::io::copy(&mut server, &mut tokio::io::sink()).await; });
                }
                within(Some(Duration::from_secs(5)), s.read_to_end(&mut answered)).await.expect("it stands still").unwrap();
                let ending = slot.lock().unwrap();
                assert_eq!((answered.ends_with(b"ok"), ending.unreadable.is_some(), ending.conn.is_some()), (want, !want, false), "{closes} {length}");
            });
        }
    }

    #[test]
    fn bodies_go_in_frames_every_server_takes() {
        for size in [0, 1, 100, 16384, 1 << 24] {
            crate::stream::block_on(async {
                let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
                crate::clock::spawn_local(upstream_framed(Stream::Pipe(up.into()), theirs, ("http", 4096, Slot::default()), Framing { length: 20000, ..GET }));
                ours.write_all(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 20000\r\n\r\n").await.unwrap();
                server.write_all(&framed(SETTINGS, 0, 0, &[&[0, 5][..], &u32::to_be_bytes(size)].concat())).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
                ours.write_all(&[b'x'; 20000]).await.unwrap();
                let (mut got, mut at, mut body) = (Vec::new(), PREFACE.len(), 0);
                loop {
                    assert!(crate::stream::within(Some(Duration::from_secs(1)), server.read_buf(&mut got)).await.is_some_and(|n| n.unwrap() > 0), "{size}");
                    while let Some(&[a, b, c, kind, flags, ..]) = got.get(at..at + 9) {
                        let len = u32::from_be_bytes([0, a, b, c]) as usize;
                        assert!(len <= 16384, "{size}");
                        (at, body) = (at + 9 + len, body + if kind == DATA { len } else { 0 });
                        if kind == DATA && flags == END_STREAM { assert_eq!(body, 20000, "{size}"); return }
                    }
                }
            });
        }
    }

    #[test]
    fn frames_at_random_end() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |n: usize| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; (seed % n as u64) as usize };
        let block = header_block(200, &[(b"x-a".to_vec(), b"b".to_vec())], false);
        crate::stream::block_on(async {
            for _ in 0..3000 {
                let mut sent = Vec::new();
                for _ in 0..random(8) {
                    match random(6) {
                        0 => frame(&mut sent, HEADERS, END_HEADERS, 1, &block),
                        1 => frame(&mut sent, DATA, 0, 1, b"data"),
                        2 => sent.extend(framed(DATA, PADDED, 1, &[2, 0, 0, 0])),
                        3 => frame(&mut sent, SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 1]),
                        _ => { let payload: Vec<u8> = (0..random(20)).map(|_| random(256) as u8).collect(); frame(&mut sent, random(11) as u8, random(256) as u8, random(3) as u32, &payload) }
                    }
                }
                for _ in 0..random(4) { if !sent.is_empty() { let at = random(sent.len()); sent[at] = random(256) as u8; } }
                let ((mut ours, theirs), (up, mut server)) = (tokio::io::duplex(1 << 16), tokio::io::duplex(1 << 16));
                let post = random(2) == 0;
                ours.write_all(if post { b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc" } else { b"GET / HTTP/1.1\r\nHost: h\r\n\r\n" }).await.unwrap();
                server.write_all(&sent).await.unwrap();
                let (server, ours) = match random(3) { 0 => { drop(server); (None, Some(ours)) } 1 => { drop(ours); (Some(server), None) } _ => { drop((server, ours)); (None, None) } };
                let framing = Framing { length: if post { 3 } else { 0 }, ..GET };
                let ended = crate::stream::within(Some(Duration::from_secs(1)), upstream_framed(Stream::Pipe(up.into()), theirs, ("http", 4096, Slot::default()), framing)).await;
                assert!(ended.is_some(), "{}", sent.escape_ascii());
                drop((server, ours));
            }
        });
    }

    #[test]
    fn bodies_come_so() {
        let (mut buf, mut to) = (b"abc".to_vec(), Vec::new());
        assert!(!Body::Length(5).take(&mut buf, &mut to));
        assert!(Body::Length(1).take(&mut b"xy".to_vec(), &mut to));
        let mut body = Body::Chunked(0, false);
        let mut buf = b"3\r\nab".to_vec();
        assert!(!body.take(&mut buf, &mut to));
        buf.extend_from_slice(b"c\r");
        assert!(!body.take(&mut buf, &mut to));
        buf.extend_from_slice(b"\n0\r\n\r\n");
        assert!(body.take(&mut buf, &mut to));
        assert_eq!(to, b"abcxabc");
    }

    #[test]
    fn a_body_is_swapped_as_it_is_copied() {
        let bodies: [(fn() -> Body, bool); 10] = [
            (|| Body::Length(9), true), (|| Body::Length(5), true), (|| Body::Length(4), false), (|| Body::Length(0), false),
            (|| Body::Chunked(9, false), true), (|| Body::Chunked(6, true), true), (|| Body::Chunked(5, false), false),
            (|| Body::Chunked(2, false), false), (|| Body::Chunked(0, false), false), (|| Body::Chunked(0, true), false),
        ];
        for (new, swaps) in bodies {
            for sent in [&b"ab\r\nc"[..], b"3\r\nab", b"0\r\n\r\n", b""] {
                let (mut one, mut two) = (new(), new());
                let (mut buf, mut to, mut left, mut copied) = (sent.to_vec(), Vec::new(), sent.to_vec(), b"x".to_vec());
                let at = buf.as_ptr();
                assert_eq!(one.take(&mut buf, &mut to), two.take(&mut left, &mut copied));
                assert!(one == two);
                assert_eq!((&buf[..], &to[..]), (&left[..], &copied[1..]));
                if sent.len() == 5 { assert_eq!(to.as_ptr() == at, swaps); }
            }
        }
        let (mut buf, mut to) = (Vec::with_capacity(16384), Vec::new());
        buf.extend_from_slice(b"abc");
        assert!(!Body::Length(5).take(&mut buf, &mut to));
        assert_eq!((&to[..], buf.len()), (&b"abc"[..], 0));
        assert!(to.capacity() < 16384 && buf.capacity() >= 16384);
    }

    fn told(pieces: &[&[u8]], bodiless: bool, closes: bool) -> Part {
        let (mut reply, mut all) = (Reply { buf: Vec::new(), bodiless, comes: None, encode: super::header_block }, Part::default());
        for piece in pieces.iter().chain([&&b""[..]].into_iter().filter(|_| closes)) {
            let mut part = Part::default();
            reply.buf.extend_from_slice(piece);
            reply.take(&mut part, piece.is_empty());
            assert!(part.head.is_none() || all.head.is_none());
            all.head = part.head.or(all.head);
            all.hints.extend(part.hints);
            all.data.extend(part.data);
            all.ended = part.ended;
            if all.ended.is_some() { break }
        }
        all
    }

    fn shown(status: u16, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = format!("{status}\n").into_bytes();
        for (n, v) in headers { [&n.to_ascii_lowercase()[..], b"=", if n.eq_ignore_ascii_case(b"date") { b"now" } else { v }, b"\n"].iter().for_each(|p| out.extend_from_slice(p)); }
        out
    }

    #[test]
    fn answers_are_handed_over_as_their_text_was_read() {
        let dir = std::env::temp_dir().join(format!("twinx-h2-handed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), "0123456789".repeat(30)).unwrap();
        std::fs::write(dir.join("big.txt"), "0123456789".repeat(20_000)).unwrap();
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up = upstream.local_addr().unwrap();
        let hinted = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: \t b \r\n\r\nok";
        let chunked = "HTTP/1.1 201 Made Up\r\nTransfer-Encoding: chunked\r\nTrailer: x-t\r\n\r\n2\r\nab\r\n0\r\nX-T: 1\r\n\r\n";
        let sent = [("/hints", hinted), ("/chunked", chunked), ("/short", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"), ("/odd", "HTTP/1.1 200\r\nX-B: \u{e9}\r\nConnection: close\r\n\r\nto the end"), ("/named", "HTTP/1.1 200 \u{10fe41}\r\nContent-Length: 2\r\n\r\nok"), ("/none", "")];
        std::thread::spawn(move || for conn in upstream.incoming() {
            let (mut conn, mut asked) = (conn.unwrap(), Vec::new());
            let mut byte = [0];
            while !asked.ends_with(b"\r\n\r\n") && std::io::Read::read(&mut conn, &mut byte).is_ok_and(|n| n > 0) { asked.push(byte[0]); }
            let asked = String::from_utf8_lossy(&asked).into_owned();
            let answer = sent.iter().find(|s| asked.split(' ').nth(1) == Some(s.0)).map_or("", |s| s.1);
            let _ = std::io::Write::write_all(&mut conn, answer.as_bytes());
        });
        let log = dir.join("access.log");
        let text = format!("events {{ }} http {{ log_format s '$request_method $uri $status $bytes_sent $body_bytes_sent $request_completion $sent_http_x_a'; access_log {} s; error_log /dev/null; keepalive_timeout 65 60; server {{ listen 127.0.0.1:1; http2 on; root {};
            location = /said {{ add_header X-A \" b \"; add_header Empty \"\"; add_header X-A c; return 200 hello; }}
            location = /empty {{ return 204; }}
            location = /moved {{ return 301 /x; }}
            location = /same {{ return 304; }}
            location = /early {{ return 103; }}
            location = /lines {{ add_header X-A \"a\nX-B: c\"; return 200 hello; }}
            location = /broken {{ add_header X-A \"a\nb\"; return 200 hello; }}
            location = /colon {{ add_header X:A b; return 200 hello; }}
            location = /bytes {{ add_header X-A \u{e9}$arg_a; return 200 hello; }}
            location = /coded {{ add_header Transfer-Encoding chunked; return 200 hello; }}
            location = /f.txt {{ add_trailer X-T v; add_header X-A $http_x_a; }}
            location = /gz {{ gzip on; gzip_min_length 1; gzip_types *; gzip_vary on; alias {}/f.txt; }}
            location = /slow.txt {{ alias {}/f.txt; limit_rate 1000k; }}
            location = /drop {{ return 444; }}
            location ~ ^/(hints|chunked|short|odd|named|none)$ {{ proxy_pass http://{up}; proxy_http_version 1.1; proxy_pass_trailers on; early_hints 1; }}
        }} }}", log.display(), dir.display(), dir.display(), dir.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
        let at: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let addrs: Addrs = (at, at, (at, 1), None);
        let origin = || Origin { connected: Instant::now(), number: 1, made: 0, authority: None, length: 0, reading: None, held: Default::default(), refuse: None, expired: None, received: None, fields: None, sending: None, ahead: None };
        let add = |all: &mut Part, part: Part| {
            assert!(part.head.is_none() || all.head.is_none());
            all.head = part.head.or(all.head.take());
            all.hints.extend(part.hints);
            all.data.extend(part.data);
            all.ended = part.ended;
        };
        let asked = |method: &str, path: &str, version: &str, more: &str| format!("{method} {path} {version}\r\nhost: a\r\n{more}\r\n").into_bytes();
        let mut requests = Vec::new();
        for path in ["/said", "/empty", "/moved", "/same", "/early", "/lines", "/broken", "/colon", "/bytes", "/bytes?a=%ff", "/coded", "/f.txt", "/big.txt", "/gz", "/slow.txt", "/drop", "/missing", "/hints", "/chunked", "/short", "/odd", "/named", "/none"] {
            for (method, version) in [("GET", "HTTP/2.0"), ("HEAD", "HTTP/3.0")] { requests.push(asked(method, path, version, "accept-encoding: gzip\r\nx-a: z\r\n")); }
        }
        requests.push(asked("GET", "/f.txt", "HTTP/2.0", "range: bytes=1-3\r\n"));
        requests.push(asked("GET", "/f.txt", "HTTP/2.0", "range: bytes=1-3,5-6\r\n"));
        requests.push(asked("GET", "/f.txt", "HTTP/3.0", "range: bytes=999-\r\n"));
        requests.push(b"-\r\n\r\n".to_vec());
        let logged = || std::mem::take(&mut std::fs::read_to_string(&log).unwrap_or_default()).lines().last().map(str::to_string);
        let mut heads = 0;
        crate::stream::block_on(async {
            for request in requests {
                let name = String::from_utf8_lossy(&request).into_owned();
                let (feed, parts) = crate::stream::parts(1 << 20);
                feed.add(request.clone()).await;
                drop(feed);
                let (mut ours, pipe) = crate::stream::answer(1 << 20, crate::stream::Asked::Parts(parts), false);
                Box::pin(crate::http::connection(config.clone(), pipe, addrs.clone(), Busy::new(), Some(Box::new(origin())), Vec::new(), None)).await;
                let mut reply = Reply { buf: Vec::new(), bodiless: name.starts_with("HEAD "), comes: None, encode: shown };
                while !matches!(ours.next(&mut reply.buf, usize::MAX).await, Came::Bytes(0)) {}
                let mut old = Part::default();
                reply.take(&mut old, true);
                let old_log = logged();
                let (_taken, sent) = sending(1 << 20);
                let new = std::cell::RefCell::new(Part::default());
                exchange(config.clone(), (Asked::Text(request), shown), (None, || {}), addrs.clone(), origin(), |part| add(&mut new.borrow_mut(), part), sent).await;
                let (new, new_log) = (new.into_inner(), logged());
                let boundary = |p: &Part| p.head.as_ref().is_some_and(|h| h.0.windows(10).any(|w| w == b"multipart/"));
                if boundary(&old) {
                    assert!(boundary(&new) && new.data.len() == old.data.len() && new.ended == old.ended, "{name}");
                } else { assert_eq!(new, old, "{name}"); }
                assert_eq!(new_log, old_log, "{name}");
                heads += usize::from(new.head.is_some());
                let mut lines = name.lines().filter(|l| !l.is_empty());
                let [Some(method), Some(path), Some(version)] = ({ let mut words = lines.next().unwrap().split(' '); [(); 3].map(|()| words.next()) }) else { continue };
                let fields = [(":method", method), (":scheme", "http"), (":path", path)].into_iter().chain(lines.filter_map(|l| l.split_once(": ")));
                let head = super::request(fields.map(|(n, v)| (n.as_bytes(), v.as_bytes())), true, version.as_bytes()).unwrap().asked;
                assert!(matches!(head, Asked::Fields(_)), "{name}");
                let (_taken, sent) = sending(1 << 20);
                let read = std::cell::RefCell::new(Part::default());
                exchange(config.clone(), (head, shown), (None, || {}), addrs.clone(), origin(), |part| add(&mut read.borrow_mut(), part), sent).await;
                let (read, read_log) = (read.into_inner(), logged());
                if boundary(&old) { assert!(boundary(&read) && read.data.len() == old.data.len(), "{name}") } else { assert_eq!(read, old, "{name}"); }
                assert_eq!(read_log, old_log, "{name}");
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert!(heads > 35, "{heads}");
    }

    #[test]
    fn a_request_shows_nothing_of_one_answered_or_cut_before_it() {
        let _busy = serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-h2-cut-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (up, _held) = listening(|_, s, held: &Arc<std::sync::Mutex<Vec<std::net::TcpStream>>>| held.lock().unwrap().push(s));
        let (log, line) = (dir.join("access.log"), "$uri [$http_x_a] [$http_cookie] [$v]");
        let text = format!("events {{ }} http {{ log_format s '{line}'; access_log {} s; error_log /dev/null; server {{ listen 127.0.0.1:1; http2 on; location /a {{ set $v $arg_v; return 200 \"{line}\"; }} location /b {{ return 200 \"{line}\"; }} location /cut {{ set $v $arg_v; proxy_pass http://{up}; }} }} }}", log.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
        let at: SocketAddr = "127.0.0.1:1".parse().unwrap();
        crate::stream::block_on(async {
            let base = [(":method", "GET"), (":scheme", "http"), (":authority", "a")];
            let cases: [(&str, &[(&str, &str)], &str, &str); 5] = [
                ("/a?v=1", &[("x-a", "a long value of the first"), ("cookie", "a=b"), ("cookie", "c=d")], "/a [a long value of the first] [a=b; c=d] [1]", "/a [a long value of the first] [a=b; c=d] [1]"),
                ("/b", &[], "/b [] [] []", "/b [-] [-] [-]"),
                ("/cut?v=2", &[("x-a", "cut"), ("cookie", "e=f")], "", ""),
                ("/b", &[("x-a", "")], "/b [] [] []", "/b [] [-] [-]"),
                ("/a?v=3", &[("x-a", "z")], "/a [z] [] [3]", "/a [z] [-] [3]"),
            ];
            for (path, more, want, line) in cases {
                let fields = base.iter().copied().chain([(":path", path)]).chain(more.iter().copied());
                let head = super::request(fields.map(|(n, v)| (n.as_bytes(), v.as_bytes())), true, b"HTTP/2.0").unwrap();
                let origin = Origin { connected: Instant::now(), number: 1, made: head.made, authority: head.authority, length: 0, reading: None, held: Default::default(), refuse: None, expired: None, received: None, fields: None, sending: None, ahead: None };
                let (_taken, sent) = sending(1 << 20);
                let got = std::cell::RefCell::new(Vec::new());
                let answered = exchange(config.clone(), (head.asked, shown), (None, || {}), (at, at, (at, 1), None), origin, |part| got.borrow_mut().extend(part.data), sent);
                let whole = tokio::time::timeout(std::time::Duration::from_millis(if want.is_empty() { 50 } else { 5000 }), answered).await.is_ok();
                assert_eq!((whole, String::from_utf8(got.into_inner()).unwrap().as_str()), (!want.is_empty(), want));
                if !want.is_empty() { assert_eq!(std::fs::read_to_string(&log).unwrap().lines().last(), Some(line)); }
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn polled<F: Future>(f: F) -> Option<F::Output> {
        match std::pin::pin!(f).poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) { std::task::Poll::Ready(out) => Some(out), std::task::Poll::Pending => None }
    }

    #[test]
    fn a_head_is_handed_over_once_all_of_it_is_written() {
        crate::stream::block_on(async {
            let (mut ours, mut pipe) = crate::stream::answer(8, crate::stream::Asked::Nothing, true);
            let mut head = Answered::new(200);
            head.add("X-A", b"bc");
            let mut text = Vec::new();
            head.text(&mut text);
            assert_eq!((text.as_slice(), head.length()), (&b"X-A: bc\r\n\r\n"[..], text.len()));
            pipe.handing().unwrap().as_mut().unwrap().head = Some((head, 10));
            let mut got = Vec::new();
            assert_eq!(pipe.write(&[0; 4]).await.unwrap(), 4);
            assert!(polled(ours.next(&mut got, 9)).is_none());
            let parts = [&[0; 6][..], b"abcde", b"fghij"].map(std::io::IoSlice::new);
            assert_eq!(pipe.write_vectored(&parts).await.unwrap(), 14);
            assert!(matches!(polled(ours.next(&mut got, 9)), Some(Came::Head(head)) if head.fields().0 == [(&b"X-A"[..], &b"bc"[..])]));
            assert!(matches!(polled(ours.next(&mut got, 9)), Some(Came::Bytes(8))) && got == b"abcdefgh");
        });
    }

    #[test]
    fn answers_are_taken_as_they_come() {
        let (length, chunks) = ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n");
        let both = |end: &str| format!("{chunks}2\r\nab\r\n3\r\ncde\r\n{end}");
        let whole = |trailers: &[(&str, &str)]| Some(Ended::Whole(trailers.iter().map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())).collect()));
        let cut = || Some(Ended::Cut);
        for (answer, bodiless, data, open, ended) in [
            (format!("{length}abcde"), false, "abcde", None, whole(&[])),
            (format!("{length}abc"), false, "abc", None, cut()),
            (length.to_string(), false, "", None, cut()),
            (length.to_string(), true, "", whole(&[]), whole(&[])),
            (length.replace('5', "0"), false, "", whole(&[]), whole(&[])),
            ("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n".into(), false, "", whole(&[]), whole(&[])),
            ("HTTP/1.1 304 Not Modified\r\n\r\n".into(), false, "", whole(&[]), whole(&[])),
            (both("0\r\n\r\n"), false, "abcde", None, whole(&[])),
            (both("0\r\nX-A: b\r\nY:c \r\n\r\n"), false, "abcde", None, whole(&[("X-A", "b"), ("Y", "c")])),
            (both(""), false, "abcde", None, cut()),
            (both("0\r\n"), false, "abcde", None, cut()),
            (both("0\r\nX-A: b\r\n"), false, "abcde", None, cut()),
            (format!("{chunks}0\r\n\r\n"), false, "", None, whole(&[])),
            ("HTTP/1.1 101 Switching Protocols\r\n\r\nab".into(), false, "ab", None, whole(&[])),
            ("HTTP/1.1 200 OK\r\n".into(), false, "", None, cut()),
            ("HTTP/1.1 200 OK\r\nbroken\r\n\r\n".into(), false, "", cut(), cut()),
            (String::new(), false, "", None, cut()),
        ] {
            let bytes = answer.as_bytes();
            let one = told(&[bytes], bodiless, true);
            assert_eq!((String::from_utf8_lossy(&one.data).as_ref(), &one.ended), (data, &ended), "{answer}");
            assert_eq!(told(&bytes.chunks(1).collect::<Vec<_>>(), bodiless, true), one, "{answer}");
            for at in 1..bytes.len() { assert_eq!(told(&[&bytes[..at], &bytes[at..]], bodiless, true), one, "{answer} {at}"); }
            let early = if matches!(&ended, Some(Ended::Whole(_))) && !answer.contains("101") { ended } else { open };
            if !bytes.is_empty() { assert_eq!(told(&[bytes], bodiless, false).ended, early, "{answer}"); }
        }
        assert_eq!(told(&[length.as_bytes()], true, false).head, Some((header_block(200, &[(b"Content-Length".to_vec(), b"5".to_vec())], false), false)));
        assert_eq!(told(&[chunks.as_bytes()], false, false).head, Some((header_block(200, &[(b"Content-Length".to_vec(), b"5".to_vec())], false), true)));
        let hinted = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 103 \r\nLink: </b>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_bytes();
        let link = |to: &str| header_block(103, &[(b"Link".to_vec(), to.as_bytes().to_vec())], false);
        for pieces in [vec![hinted], hinted.chunks(7).collect()] {
            let all = told(&pieces, false, false);
            assert_eq!((all.hints, all.head, all.ended), (vec![link("</a>"), link("</b>")], Some((header_block(200, &[(b"Content-Length".to_vec(), b"0".to_vec())], false), false)), Some(Ended::Whole(Vec::new()))));
        }
    }

    #[test]
    fn early_hints_come_before_the_answer() {
        let kinds = |out: &[u8]| frames_in(out).iter().map(|f| (f.0, f.1)).collect::<Vec<_>>();
        let mut c = connection();
        c.streams.insert(1, Open { send: 100, ended: true, chunk: 16384, ..Open::default() });
        c.answer(1, Part { hints: vec![header_block(103, &[], false)], ..Part::default() });
        assert_eq!((kinds(&std::mem::take(&mut c.out)), c.streams.len()), (vec![(HEADERS, END_HEADERS)], 1));
        c.answer(1, Part { hints: vec![header_block(103, &[], false)], head: Some((header_block(200, &[], false), false)), data: Vec::new(), ended: Some(Ended::Whole(Vec::new())), plain: None, more: false });
        assert_eq!(kinds(&c.out), [(HEADERS, END_HEADERS), (HEADERS, END_HEADERS | END_STREAM)]);
    }

    #[test]
    fn a_cut_answer_is_reset_before_a_later_head() {
        let part = |head: bool, data: &[u8], ended| Part { hints: Vec::new(), head: head.then(|| (header_block(200, &[], false), true)), data: data.to_vec(), ended, plain: None, more: false };
        let sent = |c: &mut Connection| { c.send_data(); frames_in(&std::mem::take(&mut c.out)).iter().map(|f| (f.0, f.2)).collect::<Vec<_>>() };
        let start = || {
            let mut c = connection();
            for sid in [1, 3] { c.streams.insert(sid, Open { send: 100, chunk: 16384, ..Open::default() }); }
            c.hold((1, 0, Told::Answer(part(true, b"", None))));
            assert_eq!(sent(&mut c), [(HEADERS, 1)]);
            c
        };
        let mut c = start();
        c.hold((1, 0, Told::Answer(part(false, b"", Some(Ended::Cut)))));
        c.hold((3, 0, Told::Answer(part(true, b"", None))));
        assert_eq!(sent(&mut c), [(RST_STREAM, 1), (HEADERS, 3)]);
        let mut c = start();
        c.hold((1, 0, Told::Answer(part(false, b"ab", Some(Ended::Cut)))));
        c.hold((3, 0, Told::Answer(part(true, b"", None))));
        assert_eq!(sent(&mut c), [(HEADERS, 3), (DATA, 1), (RST_STREAM, 1)]);
    }

    #[test]
    fn parts_are_sent_as_the_windows_let() {
        let part = |data: &[u8], ended| Part { hints: Vec::new(), head: None, data: data.to_vec(), ended, plain: None, more: false };
        let whole = || Some(Ended::Whole(Vec::new()));
        let kinds = |out: &mut Vec<u8>| frames_in(&std::mem::take(out)).iter().map(|f| (f.0, f.1, f.3.len())).collect::<Vec<_>>();
        let start = |send: i64| {
            let (mut c, (taken, sent)) = (connection(), sending(0));
            c.streams.insert(1, Open { send, ended: true, chunk: 16384, taken: Some(taken), ..Open::default() });
            c.answer(1, Part { hints: Vec::new(), head: Some((header_block(200, &[], false), false)), data: b"abc".to_vec(), ended: None, plain: None, more: false });
            c.send_data();
            (c, sent)
        };
        let (mut c, _) = start(100);
        assert_eq!(kinds(&mut c.out), [(HEADERS, END_HEADERS, 1), (DATA, 0, 3)]);
        c.answer(1, part(b"de", whole()));
        c.send_data();
        assert_eq!((kinds(&mut c.out), c.streams.len()), (vec![(DATA, END_STREAM, 2)], 0));
        let (mut c, _) = start(2);
        c.answer(1, part(b"de", None));
        c.answer(1, part(b"", whole()));
        c.send_data();
        assert_eq!((kinds(&mut c.out), c.streams[&1].answer.as_deref()), (vec![(HEADERS, END_HEADERS, 1), (DATA, 0, 2)], Some(&b"cde"[..])));
        assert!(c.window_update(1, 100).is_ok());
        c.send_data();
        assert_eq!((kinds(&mut c.out), c.streams.len()), (vec![(DATA, END_STREAM, 3)], 0));
        for (ended, want) in [(whole(), vec![(DATA, END_STREAM, 0)]), (Some(Ended::Cut), vec![(RST_STREAM, 0, 4)])] {
            let (mut c, _) = start(100);
            c.out.clear();
            c.answer(1, part(b"", ended));
            c.send_data();
            assert_eq!((kinds(&mut c.out), c.streams.len()), (want, 0));
        }
        let (mut c, _) = start(2);
        c.answer(1, part(b"de", Some(Ended::Cut)));
        c.send_data();
        assert_eq!(kinds(&mut c.out), [(HEADERS, END_HEADERS, 1), (DATA, 0, 2)]);
        assert!(c.window_update(1, 100).is_ok());
        c.send_data();
        assert_eq!((kinds(&mut c.out), c.streams.len()), (vec![(DATA, 0, 3), (RST_STREAM, 0, 4)], 0));
        let mut c = connection();
        c.streams.insert(1, Open::default());
        c.answer(1, part(b"", Some(Ended::Cut)));
        assert_eq!((kinds(&mut c.out), c.streams.len()), (vec![(RST_STREAM, 0, 4)], 0));
        let (mut c, sent) = start(1 << 20);
        c.send = 1 << 20;
        c.answer(1, part(&vec![b'x'; WAITING - 4], None));
        c.send_data();
        c.written();
        assert_eq!((sent.get(), sent.0.closed.get()), (0, false));
        c.answer(1, part(b"y", None));
        c.send_data();
        assert_eq!(sent.get(), 0);
        c.written();
        assert_eq!(sent.get(), WAITING);
        c.streams.get_mut(&1).unwrap().send = 1;
        c.answer(1, part(&vec![b'x'; WAITING], None));
        c.send_data();
        c.written();
        assert_eq!(sent.get(), WAITING + 1);
        assert_eq!(c.frame(RST_STREAM, 0, 1, &[0, 0, 0, 8]), Ok(()));
        assert!(sent.0.closed.get());
    }

    fn frames_in(mut buf: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut all = Vec::new();
        while buf.len() >= 9 {
            let end = 9 + u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
            if buf.len() < end { break }
            all.push((buf[3], buf[4], u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]), buf[9..end].to_vec()));
            buf = &buf[end..];
        }
        all
    }

    struct Client { s: tokio::net::TcpStream, buf: Vec<u8>, task: tokio::task::JoinHandle<()>, gives: bool }

    impl Client {
        async fn new(directives: &str, window: u32) -> Client {
            Client::new_by(&format!("http2 on; {directives}"), window).await
        }

        async fn new_by(http: &str, window: u32) -> Client {
            let (mut s, task) = served_by(http).await;
            let settings = framed(SETTINGS, 0, 0, &[&[0, 4][..], &window.to_be_bytes()].concat());
            s.write_all(&[PREFACE, &settings].concat()).await.unwrap();
            Client { s, buf: Vec::new(), task, gives: false }
        }

        async fn send(&mut self, frames: &[Vec<u8>]) {
            self.s.write_all(&frames.concat()).await.unwrap();
        }

        async fn get(&mut self, sid: u32, method: &str) {
            let block = [&[0x86, 0x84, 0x41, 0x01, b'h', 0x02, method.len() as u8], method.as_bytes()].concat();
            self.send(&[framed(HEADERS, END_HEADERS | END_STREAM, sid, &block)]).await;
        }

        async fn next(&mut self) -> Vec<(u8, u8, u32, Vec<u8>)> {
            loop {
                let frames = frames_in(&self.buf);
                self.buf.drain(..frames.iter().map(|f| 9 + f.3.len()).sum::<usize>());
                let given: Vec<_> = frames.iter().filter(|f| self.gives && f.0 == DATA && !f.3.is_empty()).flat_map(|f| [0, f.2].map(|sid| framed(WINDOW_UPDATE, 0, sid, &(f.3.len() as u32).to_be_bytes()))).collect();
                let _ = self.s.write_all(&given.concat()).await;
                let frames: Vec<_> = frames.into_iter().filter(|f| f.2 != 0).collect();
                if !frames.is_empty() { return frames }
                self.buf.reserve(1 << 18);
                if within(Some(Duration::from_secs(5)), self.s.read_buf(&mut self.buf)).await.expect("nothing comes").unwrap_or(0) == 0 { return frames }
            }
        }

        async fn all(&mut self, sid: u32) -> Vec<(u128, String)> {
            self.all_telling(sid, || ()).await
        }

        async fn all_telling(&mut self, sid: u32, mut seen: impl FnMut()) -> Vec<(u128, String)> {
            let (started, mut all) = (Instant::now(), Vec::new());
            loop {
                let frames = self.next().await;
                assert!(!frames.is_empty(), "closed after {all:?}");
                for (kind, flags, of, payload) in frames {
                    if of != sid { continue }
                    let text = match kind {
                        HEADERS => fields_of(&payload),
                        DATA => String::from_utf8(payload).unwrap(),
                        RST_STREAM => format!("reset {}", payload[3]),
                        _ => format!("{kind}"),
                    };
                    let end = kind == RST_STREAM || flags & END_STREAM != 0;
                    all.push((started.elapsed().as_millis(), format!("{text}{}", if end && kind != RST_STREAM { "|" } else { "" })));
                    seen();
                    if end { return all }
                }
            }
        }

        async fn close(self) {
            drop(self.s);
            within(Some(Duration::from_secs(2)), self.task).await.unwrap().unwrap();
        }
    }

    fn fields_of(block: &[u8]) -> String {
        let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
        let fields = t.decode(block, block.len(), (4, 8192)).unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        fields.iter().filter(|f| !["server", "date", "content-type"].contains(&text(&f.0).as_str())).map(|f| format!("{}: {};", text(&f.0), text(&f.1))).collect()
    }

    fn texts(all: &[(u128, String)]) -> Vec<&str> {
        all.iter().map(|f| f.1.as_str()).collect()
    }

    fn got(pieces: &Pieces, closes: bool, directives: &str, method: &str) -> Vec<(u128, String)> {
        let (addr, _count) = plays(pieces, closes);
        crate::stream::block_on(async {
            let mut c = Client::new(&passing(addr, directives), 1 << 20).await;
            c.get(1, method).await;
            let all = c.all(1).await;
            c.close().await;
            all
        })
    }

    type Seen = Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>;

    fn plays_as_seen(head: &str, parts: &[&str], waits: &[usize], closes: bool) -> (std::net::SocketAddr, crate::http::tests::Told<()>, Seen) {
        let seen = Arc::new((std::sync::Mutex::new(0), std::sync::Condvar::new()));
        let pieces: Vec<_> = after_head(head, parts, 0).into_iter().map(|p| p.1).zip([0].into_iter().chain(waits.iter().copied())).collect();
        let upstream_seen = seen.clone();
        let (addr, told) = listening::<()>(move |_, mut s, _| {
            let (pieces, seen) = (pieces.clone(), upstream_seen.clone());
            std::thread::spawn(move || {
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut part = [0; 1024];
                    match std::io::Read::read(&mut s, &mut part) { Ok(n @ 1..) => got.extend_from_slice(&part[..n]), _ => return }
                }
                for (piece, wait) in pieces {
                    let (count, ready) = &*seen;
                    let held = ready.wait_timeout_while(count.lock().unwrap(), Duration::from_secs(30), |n| *n < wait).unwrap().1.timed_out();
                    if held || std::io::Write::write_all(&mut s, &piece).is_err() { return }
                }
                if !closes { let _ = std::io::Read::read(&mut s, &mut [0; 1]); }
            });
        });
        (addr, told, seen)
    }

    fn got_as_seen(head: &str, parts: &[&str], waits: &[usize], directives: &str) -> Vec<(usize, i64, String)> {
        let (addr, _told, seen) = plays_as_seen(head, parts, waits, false);
        let (second, mut times) = (crate::clock::seconds(), Vec::new());
        let all = crate::stream::block_on(async {
            let mut c = Client::new(&passing(addr, directives), 1 << 20).await;
            let asked = Instant::now();
            c.get(1, "GET").await;
            let all = c.all_telling(1, || {
                times.push((asked.elapsed().as_millis() as usize, chrono::Utc::now().timestamp() - second));
                *seen.0.lock().unwrap() += 1;
                seen.1.notify_all();
            }).await;
            c.close().await;
            all
        });
        times.into_iter().zip(all).map(|((ms, seconds), (_, text))| (ms, seconds, text)).collect()
    }

    const OK: &str = ":status: 200;";
    const OK4: &str = ":status: 200;content-length: 4;";

    #[test]
    fn parts_of_answers_arrive_as_they_come() {
        let _busy = serving_on();
        let length = LENGTH.replace("30000", "4");
        let chunks = ["2\r\nab\r\n", "2\r\ncd\r\n", "0\r\n\r\n"];
        at_once([
            (length.as_str(), &["ab", "c", "d"][..], [2, 3], false, "proxy_buffering off;", vec![OK4, "ab", "c", "d|"]),
            (CHUNKED, &chunks, [2, 3], false, "", vec![OK, "ab", "cd", "|"]),
            (CHUNKED, &chunks, [2, 3], false, "chunked_transfer_encoding off;", vec![OK, "ab", "cd", "|"]),
            (DELIMITED, &["ab", "cd", ""], [2, 3], true, "proxy_buffering off;", vec![OK, "ab", "cd", "|"]),
            (&length, &["ab", "c", "d"], [2, 3], false, "proxy_buffering off; add_trailer X $upstream_response_length;", vec![OK4, "ab", "c", "d", "x: 4;|"]),
            (CHUNKED, &chunks, [2, 3], false, "add_trailer X 1;", vec![OK, "ab", "cd", "x: 1;|"]),
            (&length, &["ab", "c", "d"], [1, 1], false, "", vec![OK4, "abcd|"]),
            (DELIMITED, &["ab", "cd", ""], [1, 1], true, "", vec![OK, "abcd|"]),
            (&length, &["", "ab", "cd"], [1, 2], false, "proxy_buffering off;", vec![OK4, "ab", "cd|"]),
        ], |(head, parts, waits, closes, directives, want)| {
            let (addr, _told, seen) = plays_as_seen(head, parts, &waits, closes);
            let all = crate::stream::block_on(async {
                let mut c = Client::new(&passing(addr, directives), 1 << 20).await;
                c.get(1, "GET").await;
                let all = c.all_telling(1, || { *seen.0.lock().unwrap() += 1; seen.1.notify_all(); }).await;
                c.close().await;
                all
            });
            assert_eq!(texts(&all), want, "{directives}");
        });
    }

    #[test]
    fn exchanges_that_go_cut_their_answers_off() {
        let told = std::cell::RefCell::new(Vec::new());
        let telling = || Telling { tell: |part: Part| told.borrow_mut().push(part.ended), ended: false };
        telling().tell(Part { ended: Some(Ended::Whole(Vec::new())), ..Part::default() });
        telling().tell(Part { data: b"a".to_vec(), ..Part::default() });
        assert_eq!(told.take(), [Some(Ended::Whole(Vec::new())), None, Some(Ended::Cut)]);
    }

    #[test]
    fn late_streams_are_reset() {
        let mut c = connection();
        c.expire(Some(9));
        assert_eq!(frames_in(&c.out).iter().map(|f| (f.0, f.2, f.3.clone())).collect::<Vec<_>>(), [(RST_STREAM, 9, PROTOCOL_ERROR.to_be_bytes().to_vec())]);
        assert_eq!(c.dropped, Some(9));
        let ago = Instant::now() - Duration::from_secs(2);
        c.send_timeout = Some(Duration::from_secs(1));
        c.streams.insert(1, Open { body: Some(tokio::sync::mpsc::unbounded_channel().0), heard: Some(ago), body_timeout: Duration::from_secs(1), ..Open::default() });
        c.streams.insert(3, Open { stalled: Some(ago), ..Open::default() });
        c.streams.insert(5, Open { body: Some(tokio::sync::mpsc::unbounded_channel().0), heard: Some(Instant::now()), body_timeout: Duration::from_secs(1), ..Open::default() });
        c.expire(None);
        assert_eq!(c.streams.keys().collect::<Vec<_>>(), [&5]);
        assert_eq!(c.early([PUSH_PROMISE, 0], 1, &[], 4), Err(PROTOCOL_ERROR));
    }

    #[test]
    fn answers_of_streams_follow_one_another() {
        let mut c = connection();
        let opened = |exchange| Open { send: 100, ended: true, exchange, chunk: 8192, ..Open::default() };
        c.streams.extend([(1, opened(0)), (3, opened(1)), (5, opened(0))]);
        let part = |data: &[u8], ended| Told::Answer(Part { hints: Vec::new(), head: Some((header_block(200, &[], false), false)), data: data.to_vec(), ended, plain: None, more: false });
        let whole = || Some(Ended::Whole(Vec::new()));
        c.told((5, 0, part(b"e", whole())));
        c.told((3, 0, part(b"old", whole())));
        c.told((1, 0, part(&[b'x'; 150], whole())));
        c.told((7, 0, part(b"gone", whole())));
        c.told((3, 1, part(b"c", None)));
        let sent: Vec<_> = frames_in(&c.out).iter().map(|f| (f.0, f.1, f.2, f.3.len())).collect();
        let head = sent[0].3;
        assert_eq!(sent, [(HEADERS, END_HEADERS, 5, head), (DATA, END_STREAM, 5, 1), (HEADERS, END_HEADERS, 1, head), (DATA, 0, 1, 100), (HEADERS, END_HEADERS, 3, head), (DATA, 0, 3, 1)]);
        assert_eq!(c.streams.keys().collect::<Vec<_>>(), [&1, &3]);
    }

    #[test]
    fn a_stream_with_more_to_come_keeps_its_claim_on_the_window() {
        let mut c = connection();
        for sid in [1, 3] { c.streams.insert(sid, Open { send: 1 << 20, ended: true, chunk: 8192, ..Open::default() }); }
        let part = |head: bool, len: usize, more| Part { head: head.then(|| (header_block(200, &[], false), false)), data: vec![b'x'; len], more, ..Part::default() };
        c.answer(1, part(true, PIPE, true));
        c.answer(3, part(true, PIPE, true));
        c.send_data();
        assert_eq!((c.streams[&1].untold, c.streams[&3].untold, c.send), (PIPE, 0, 65535 - PIPE as i64));
        c.answer(1, part(false, 0, false));
        c.send_data();
        assert_eq!((c.streams[&1].untold, c.streams[&3].untold), (PIPE, PIPE));
        c.answer(3, part(false, 0, false));
        c.answer(1, part(false, WAITING, false));
        c.send_data();
        assert_eq!((c.streams[&1].untold, c.streams[&3].untold, c.send), (65535 - PIPE, PIPE, 0));
    }

    #[test]
    fn a_large_answer_borrows_a_large_buffer() {
        let sent = |len: usize, send: i64, all: i64| {
            let mut c = connection();
            c.send = all;
            c.streams.insert(1, Open { send, ended: true, chunk: 8192, ..Open::default() });
            c.answer(1, Part { head: Some((header_block(200, &[], false), false)), data: vec![b'x'; len], ..Part::default() });
            c.send_data();
            let frames = frames_in(&c.out);
            assert_eq!((frames[0].0, frames.iter().filter(|f| f.0 == DATA).map(|f| f.3.len()).sum::<usize>()), (HEADERS, len.min(send.min(all) as usize)));
            std::mem::take(&mut c.out)
        };
        let window = 1 << 20;
        for (len, send, all) in [(SMALL, window, window), (WAITING, 1000, window), (WAITING, window, 1000)] {
            assert!(sent(len, send, all).capacity() < LARGE, "{len} {send} {all}");
        }
        let out = sent(WAITING, window, window);
        let at = out.as_ptr();
        assert_eq!(out.capacity(), LARGE);
        give(out);
        let again = sent(WAITING, window, window);
        assert_eq!((again.as_ptr(), SPARE.with_borrow(Vec::len)), (at, 0));
        give(Vec::with_capacity(LARGEST + 1));
        assert_eq!(SPARE.with_borrow(Vec::len), 0);
        for _ in 0..SPARE_LARGE + 1 { give(Vec::with_capacity(LARGE)); }
        assert_eq!(SPARE.with_borrow(Vec::len), SPARE_LARGE);
    }

    #[test]
    fn only_answers_over_http2_come_in_large_pieces() {
        let _busy = serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-h2-pieces-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x"), vec![b'x'; 100_000]).unwrap();
        let text = format!("events {{ }} http {{ access_log off; server {{ listen 127.0.0.1:1; http2 on; root {}; directio 1; }} }}", dir.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
        let at: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        for (pipe, most) in [(PIPE, 16384), (LARGE_PIPE, 32768)] {
            let sizes = std::cell::RefCell::new(Vec::new());
            let origin = Origin { connected: Instant::now(), number: 1, made: 0, authority: None, length: 0, reading: None, held: Default::default(), refuse: None, expired: None, received: None, fields: None, sending: None, ahead: None };
            crate::stream::block_on(async {
                let (taken, sent) = sending(0);
                let asked = Asked::Text(b"GET /x HTTP/2.0\r\nhost: a\r\n\r\n".to_vec());
                let tell = |part: Part| { taken.add(part.data.len()); sizes.borrow_mut().push(part.data.len()); };
                exchanging(config.clone(), (asked, super::header_block), (None, || {}), (at, at, (at, 1), None), origin, (tell, pipe), sent).await;
            });
            let sizes = sizes.into_inner();
            assert_eq!((sizes.iter().sum::<usize>(), sizes.iter().max()), (100_000, Some(&most)), "{sizes:?}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn plain_file(name: &str, len: usize) -> (crate::stream::Plain, crate::stream::Following, Vec<u8>, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("twinx-h2-{name}-{}", std::process::id()));
        let body: Vec<u8> = (0..len).map(|i| (i / 7) as u8).collect();
        std::fs::write(&path, &body).unwrap();
        let (plain, following) = crate::stream::Plain::new(crate::ofc::Handle::from(std::fs::File::open(&path).unwrap()), 0, len as u64);
        (plain, following, body, path)
    }

    fn opened_with(c: &mut Connection, sid: u32, plain: crate::stream::Plain, open: Open) {
        c.streams.insert(sid, Open { ended: true, ..open });
        c.answer(sid, Part { head: Some((header_block(200, &[], false), false)), plain: Some(plain), ended: Some(Ended::Whole(Vec::new())), ..Part::default() });
        assert_eq!(frames_in(&std::mem::take(&mut c.out))[0].1, END_HEADERS);
    }

    fn data_of(out: &mut Vec<u8>, sid: u32) -> (Vec<u8>, Vec<usize>, Option<u8>) {
        let out = std::mem::take(out);
        let frames: Vec<_> = frames_in(&out).into_iter().filter(|f| f.2 == sid).collect();
        let data: Vec<_> = frames.iter().filter(|f| f.0 == DATA).collect();
        (data.iter().flat_map(|f| f.3.to_vec()).collect(), data.iter().map(|f| f.3.len()).collect(), frames.last().map(|f| if f.0 == DATA { f.1 } else { f.0 }))
    }

    #[test]
    fn a_plain_file_is_framed_in_the_output_buffer() {
        for (chunk, len, sizes) in [(8192, 40_000, vec![8192, 8192, 8192, 8192, 7232]), (16384, 32768, vec![16384, 16384]), (12000, 40_000, vec![12000, 12000, 12000, 4000])] {
            let (plain, _following, body, path) = plain_file("framed", len);
            let mut c = connection();
            opened_with(&mut c, 1, plain, Open { send: 1 << 20, chunk, ..Open::default() });
            c.send_data();
            assert_eq!(data_of(&mut c.out, 1), (body, sizes, Some(END_STREAM)), "{chunk}");
            assert!(c.streams.is_empty() && !c.goes_on);
            assert_eq!(c.send, 65535 - len as i64);
            std::fs::remove_file(path).unwrap();
        }
    }

    thread_local! { pub(super) static OLD_WAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

    pub(super) fn read_frames_the_old_way(out: &mut Vec<u8>, plain: &mut crate::stream::Plain, sid: u32, whole: usize) -> usize {
        let mut part = Vec::new();
        let n = plain.read(&mut part, crate::http::PIECE as usize);
        part.chunks(whole).for_each(|data| frame(out, DATA, 0, sid, data));
        n
    }

    fn both_ways<T: PartialEq + std::fmt::Debug>(what: &str, run: impl Fn() -> T) -> T {
        OLD_WAY.set(true);
        let old = run();
        OLD_WAY.set(false);
        let new = run();
        assert!(old == new, "{what}");
        new
    }

    #[test]
    fn a_file_read_into_place_gives_the_frames_of_the_old_way() {
        let piece = crate::http::PIECE as usize;
        for whole in [1, 511, 512, 513, 8191, 8192, 8193, 16384, piece - 1, piece, piece + 1] {
            for len in [1, whole - 1, whole, whole + 1, 2 * whole + 1, piece - 1, piece, piece + 1, 100_000] {
                let (_, _, body, path) = plain_file("in-place", len);
                let sent = both_ways(&format!("{whole} {len}"), || {
                    let file = crate::ofc::Handle::from(std::fs::File::open(&path).unwrap());
                    let (mut plain, _following) = crate::stream::Plain::new(file, 0, len as u64);
                    let (mut out, mut steps) = (b"before".to_vec(), Vec::new());
                    while plain.left() > 0 { steps.push((read_frames(&mut out, &mut plain, 7, whole), plain.left())); }
                    (out, steps)
                });
                assert!(frames_in(&sent.0[6..]).iter().flat_map(|f| f.3.to_vec()).eq(body), "{whole} {len}");
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[test]
    fn windows_resets_and_files_that_change_send_the_frames_of_the_old_way() {
        let windows = [1, 8191, 8192, 8193, 32767, 32769, 65536, 65537];
        for (at, change) in ["", "shorter", "empty", "longer", "reset"].into_iter().enumerate() {
            for (own, all) in windows.iter().flat_map(|&own| [(own, 1 << 20), (1 << 20, own), (own, own)]) {
                for len in [65536, 100_000] {
                    let sent = both_ways(&format!("{change} {own} {all} {len}"), || {
                        let mut c = connection();
                        c.send = all;
                        let files = [1, 3].map(|sid| (sid, plain_file(&format!("same{at}-{sid}"), len)));
                        c.tree.open(1, None);
                        c.tree.open(3, Some((0, 200)));
                        let mut kept = Vec::new();
                        for (sid, (plain, following, _, path)) in files {
                            opened_with(&mut c, sid, plain, Open { send: own, chunk: 8192, ..Open::default() });
                            kept.push((following, path));
                        }
                        let mut out = Vec::new();
                        let mut pass = |c: &mut Connection| { c.send_data(); out.append(&mut c.out); };
                        pass(&mut c);
                        let path = &kept[0].1;
                        let resize = |to| std::fs::File::options().write(true).open(path).unwrap().set_len(to).unwrap();
                        match change {
                            "shorter" => resize(len as u64 - 1),
                            "empty" => resize(0),
                            "longer" => resize(len as u64 + 50_000),
                            "reset" => { let _ = c.read(&mut framed(RST_STREAM, 0, 1, &[0, 0, 0, 8])); }
                            _ => {}
                        }
                        for _ in 0..12 {
                            for sid in [0, 1, 3] { let _ = c.window_update(sid, 50_001); }
                            pass(&mut c);
                        }
                        let ends: Vec<_> = kept.iter().map(|(following, _)| following.sent()).collect();
                        kept.iter().for_each(|(_, path)| std::fs::remove_file(path).unwrap());
                        (out, c.send, c.payload, c.goes_on, ends, c.streams.iter().map(|(sid, s)| (*sid, s.send, s.fed)).collect::<Vec<_>>())
                    });
                    assert!(!sent.0.is_empty());
                }
            }
        }
    }

    thread_local! { pub(super) static LAID: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

    const ROOM: (usize, usize, usize) = (5, 16384, 17);

    fn pass_laid(c: &mut Connection, room: Option<(usize, usize, usize)>, out: &mut Vec<u8>) -> Vec<Vec<u8>> {
        c.laid.room = room;
        c.send_data();
        if c.laid.len == 0 { out.append(&mut c.out); return Vec::new() }
        let rest = std::mem::take(&mut c.out);
        c.laid.push(&rest);
        let (len, records) = (c.laid.len, c.laid.take());
        assert_eq!(records.len(), len.div_ceil(ROOM.1));
        for (i, record) in records.iter().enumerate() {
            assert!(record.len() == ROOM.0 + ROOM.1.min(len - i * ROOM.1) && record.capacity() - record.len() >= ROOM.2);
            out.extend_from_slice(&record[ROOM.0..]);
        }
        records
    }

    #[test]
    fn a_file_laid_out_in_records_gives_the_bytes_and_records_of_the_usual_way() {
        let suite = crate::tls::provider().cipher_suites.iter().copied().find(|s| s.tls13().is_some()).unwrap();
        let [mut new, mut old] = [(); 2].map(|()| crate::tls::tests::joined(suite, &rustls::version::TLS13));
        for server in [&mut new.0, &mut old.0] { server.set_buffer_limit(Some(2 * WAITING + 16384)); }
        for (pair, _) in [(&mut new, 0), (&mut old, 0)] { crate::tls::tests::over(&mut pair.0, &mut pair.1); }
        for chunk in [511, 1024, 8192, 16384] {
            let edges = [16384, 32768, WAITING, 2 * WAITING].into_iter().flat_map(|n| [n - 1, n, n + 1, n - 9 * n.div_ceil(chunk), n + chunk + 1]);
            for len in edges.chain([200 << 10, 1 << 20]) {
                let (_, _, body, path) = plain_file("laid", len);
                let run = |room| {
                    let file = crate::ofc::Handle::from(std::fs::File::open(&path).unwrap());
                    let (plain, _following) = crate::stream::Plain::new(file, 0, len as u64);
                    let (mut c, mut passes, mut laid) = (connection(), Vec::new(), Vec::new());
                    c.send = 1 << 30;
                    opened_with(&mut c, 1, plain, Open { send: 1 << 30, chunk, ..Open::default() });
                    while !c.streams.is_empty() {
                        let mut out = Vec::new();
                        laid.push(pass_laid(&mut c, room, &mut out));
                        passes.push(out);
                    }
                    (passes, laid)
                };
                let ((want, _), (passes, laid)) = (run(None), run(Some(ROOM)));
                assert!(passes == want, "{chunk} {len}");
                assert!(frames_in(&want.concat()).iter().flat_map(|f| f.3.to_vec()).eq(body), "{chunk} {len}");
                assert!(chunk < 512 || laid[0].is_empty() == (len <= SMALL), "{chunk} {len}");
                for (bytes, records) in want.iter().zip(laid) {
                    if records.is_empty() { continue }
                    assert!(new.0.write_in_place(records));
                    assert_eq!(std::io::Write::write(&mut old.0.writer(), bytes).unwrap(), bytes.len());
                    let got = crate::tls::tests::over(&mut new.0, &mut new.1);
                    assert!(got.1 == *bytes && got == crate::tls::tests::over(&mut old.0, &mut old.1), "{chunk} {len}");
                }
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[test]
    fn windows_resets_and_files_that_change_are_laid_out_as_the_usual_way() {
        let mut laid = 0;
        for chunk in [1024, 8192, 16384] {
            for change in ["", "shorter", "empty", "longer", "reset"] {
                for (own, all) in [1, 8193, 32769, 65537].into_iter().flat_map(|own| [(own, 1 << 20), (1 << 20, own), (own, own)]) {
                    let mut run = |room: Option<_>| {
                        let mut c = connection();
                        c.send = all;
                        c.tree.open(1, None);
                        c.tree.open(3, Some((0, 200)));
                        let mut kept = Vec::new();
                        for sid in [1, 3] {
                            let (plain, following, _, path) = plain_file(&format!("laid-same-{sid}"), 100_000);
                            opened_with(&mut c, sid, plain, Open { send: own, chunk, ..Open::default() });
                            kept.push((following, path));
                        }
                        let mut out = Vec::new();
                        laid += pass_laid(&mut c, room, &mut out).len();
                        let resize = |to| std::fs::File::options().write(true).open(&kept[0].1).unwrap().set_len(to).unwrap();
                        match change {
                            "shorter" => resize(99_999),
                            "empty" => resize(0),
                            "longer" => resize(150_000),
                            "reset" => { let _ = c.read(&mut framed(RST_STREAM, 0, 1, &[0, 0, 0, 8])); }
                            _ => {}
                        }
                        for _ in 0..12 {
                            for sid in [0, 1, 3] { let _ = c.window_update(sid, 50_001); }
                            let _ = c.read(&mut framed(PING, 0, 0, b"12345678"));
                            laid += pass_laid(&mut c, room, &mut out).len();
                        }
                        let ends: Vec<_> = kept.iter().map(|(following, _)| following.sent()).collect();
                        kept.iter().for_each(|(_, path)| std::fs::remove_file(path).unwrap());
                        (out, c.send, c.payload, c.goes_on, ends, c.streams.iter().map(|(sid, s)| (*sid, s.send, s.fed)).collect::<Vec<_>>())
                    };
                    let want = run(None);
                    assert!(run(Some(ROOM)) == want, "{chunk} {change} {own} {all}");
                }
            }
        }
        assert!(laid > 500, "{laid}");
    }

    #[test]
    fn a_read_that_fails_leaves_the_records_as_they_were() {
        let (_, _, _, path) = plain_file("laid-short", 20_000);
        for before in [0, 100, 16384, 20_000] {
            for (path, len) in [(path.clone(), 30_000), (path.clone(), 50_000), (std::env::temp_dir(), 50_000)] {
                let file = crate::ofc::Handle::from(std::fs::File::open(&path).unwrap());
                let (mut plain, mut following) = crate::stream::Plain::new(file, 0, len);
                let mut laid = Laid { room: Some(ROOM), ..Laid::default() };
                laid.push(&vec![b'x'; before]);
                assert_eq!((laid.read(&mut plain, 7, 8192, true), plain.left(), laid.len), (0, len, before));
                laid.push(b"after");
                let mut out = b"rest".to_vec();
                laid.back(&mut out);
                assert!(out == [&vec![b'x'; before][..], b"afterrest"].concat() && laid.records.is_empty());
                drop(plain);
                assert!(matches!(crate::stream::block_on(following.end()), Some(Err(_))));
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn files_over_tls_go_laid_out_in_records_and_arrive_as_the_usual_way() {
        use tokio::io::AsyncReadExt;
        let _busy = serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-h2-served-laid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..1usize << 20).map(|i| (i * 7 + i / 251) as u8).collect();
        let at: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let run = |old: bool, protocols: &str, chunk: &str, lens: &[usize], (window, slow, change): (u32, bool, &str)| {
            for (i, len) in lens.iter().enumerate() { std::fs::write(dir.join(format!("f{i}")), &data[..*len]).unwrap(); }
            let text = format!("events {{ }} http {{ access_log off; server {{ listen 127.0.0.1:1; http2 on; http2_chunk_size {chunk}; root {}; }} }}", dir.display());
            let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            OLD_WAY.set(old);
            LAID.set(0);
            let got = crate::stream::block_on(async {
                let (stream, mut client) = crate::tls::tests::pair_with(protocols, "").await;
                if slow { stream.socket(|s| s.set_send_buffer_size(20_000)).unwrap().unwrap(); }
                let task = crate::clock::spawn_local(serve(config, stream, Vec::new(), (at, at, (at, 1), None), None));
                let mut asks = [PREFACE, &framed(SETTINGS, 0, 0, &[&[0, 4][..], &window.to_be_bytes()].concat()), &framed(WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes())].concat();
                for i in 0..lens.len() {
                    let block = [&[0x86, 0x82, 0x41, 1, b'h', 4, 3, b'/', b'f', b'0' + i as u8][..]].concat();
                    asks.extend(framed(HEADERS, END_HEADERS | END_STREAM | PRIORITY_FLAG, 2 * i as u32 + 1, &[&[0, 0, 0, 0, 50 * (i as u8 + 1)][..], &block].concat()));
                }
                client.write_all(&asks).await.unwrap();
                client.flush().await.unwrap();
                if slow { tokio::time::sleep(Duration::from_millis(100)).await; }
                let (mut buf, mut all) = (Vec::new(), vec![(Vec::new(), Vec::new(), None); lens.len()]);
                let mut changed = false;
                while all.iter().any(|(_, _, end)| end.is_none()) {
                    let n = within(Some(Duration::from_secs(10)), client.read_buf(&mut buf)).await.expect("nothing comes").unwrap();
                    assert!(n > 0, "closed");
                    let frames = frames_in(&buf);
                    buf.drain(..frames.iter().map(|f| 9 + f.3.len()).sum::<usize>());
                    for (kind, flags, sid, payload) in frames {
                        if sid == 0 { continue }
                        let (body, sizes, end) = &mut all[sid as usize / 2];
                        if kind == DATA { body.extend_from_slice(&payload); sizes.push(payload.len()); }
                        if kind == RST_STREAM || flags & END_STREAM != 0 { *end = Some(kind); }
                    }
                    if !changed && window < 1 << 20 && all.iter().all(|(body, ..)| body.len() == window as usize) {
                        changed = true;
                        let file = std::fs::File::options().write(true).open(dir.join("f0")).unwrap();
                        match change { "cut" => file.set_len(150_000).unwrap(), "grown" => file.set_len(1 << 21).unwrap(), _ => {} }
                        if change == "reset" {
                            client.write_all(&framed(RST_STREAM, 0, 1, &[0, 0, 0, 8])).await.unwrap();
                            all[0].2 = Some(RST_STREAM);
                        }
                        for i in usize::from(change == "reset")..lens.len() { client.write_all(&framed(WINDOW_UPDATE, 0, 2 * i as u32 + 1, &(1u32 << 30).to_be_bytes())).await.unwrap(); }
                        client.flush().await.unwrap();
                    }
                }
                drop(client);
                within(Some(Duration::from_secs(5)), task).await.unwrap().unwrap();
                all
            });
            OLD_WAY.set(false);
            (got, LAID.get())
        };
        let free = (1 << 30, false, "");
        let same = |protocols: &str, chunk: &str, lens: &[usize], how: (u32, bool, &str)| {
            let ((want, none), (got, laid)) = (run(true, protocols, chunk, lens, how), run(false, protocols, chunk, lens, how));
            assert!(got == want, "{protocols} {chunk} {lens:?} {how:?}");
            assert_eq!((none, laid > 0), (0, protocols == "TLSv1.3"), "{chunk} {lens:?} {how:?}");
            got
        };
        for chunk in ["1k", "8k", "16k"] {
            for len in [49_151, 65_535, 65_536, 65_537, 131_072, 200 << 10, 1 << 20] {
                let got = same("TLSv1.3", chunk, &[len], free);
                assert!(got[0].0 == data[..len] && got[0].2 == Some(DATA), "{chunk} {len}");
            }
            for how in [free, (70_000, false, ""), (1 << 30, true, "")] {
                let got = same("TLSv1.3", chunk, &[300_000, 200_000, 100_000], how);
                assert!(got.iter().zip([300_000, 200_000, 100_000]).all(|(g, len)| g.0 == data[..len] && g.2 == Some(DATA)), "{chunk} {how:?}");
            }
            for (change, end, kept) in [("cut", RST_STREAM, None), ("grown", DATA, Some(300_000)), ("reset", RST_STREAM, Some(70_000))] {
                let got = same("TLSv1.3", chunk, &[300_000, 200_000], (70_000, false, change));
                assert!(got[0].2 == Some(end) && got[0].0 == data[..kept.unwrap_or(got[0].0.len())] && got[0].0.len() <= 300_000, "{chunk} {change}");
                assert!(change != "cut" || got[0].0.len() <= 150_000);
                assert!(got[1].0 == data[..200_000] && got[1].2 == Some(DATA), "{chunk} {change}");
            }
        }
        assert!(same("TLSv1.2", "8k", &[1 << 20], free)[0].0 == data);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_short_or_failed_read_into_place_leaves_the_buffer_and_tells_as_before() {
        let (_, _, _, path) = plain_file("short-read", 20_000);
        for (path, len) in [(path.clone(), 30_000), (path.clone(), 50_000), (std::env::temp_dir(), 50_000)] {
            let ended = both_ways("short", || {
                let file = crate::ofc::Handle::from(std::fs::File::open(&path).unwrap());
                let (mut plain, mut following) = crate::stream::Plain::new(file, 0, len);
                let mut out = b"before".to_vec();
                let n = read_frames(&mut out, &mut plain, 7, 8192);
                let left = plain.left();
                drop(plain);
                (n, out, left, format!("{:?}", crate::stream::block_on(following.end())))
            });
            assert_eq!((ended.0, &ended.1[..], ended.2), (0, &b"before"[..], len));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_plain_file_is_read_only_as_far_as_the_windows_let() {
        let (plain, _following, body, path) = plain_file("windows", 100_000);
        let mut c = connection();
        c.send = 1 << 20;
        opened_with(&mut c, 1, plain, Open { send: 0, chunk: 8192, ..Open::default() });
        c.send_data();
        assert!(c.out.is_empty() && !c.goes_on && c.streams[&1].stalled.is_some());
        assert_eq!((c.streams[&1].plain.as_ref().unwrap().left(), c.streams[&1].answer.as_ref().unwrap().capacity()), (100_000, 0));
        let mut got = Vec::new();
        for more in [1, 9000, 23767, 40_000, 27_232] {
            c.window_update(1, more).unwrap();
            while { c.send_data(); c.goes_on } {}
            let (data, _, _) = data_of(&mut c.out, 1);
            assert_eq!(data.len() as i64, more);
            got.extend(data);
        }
        assert!(got == body && c.streams.is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn plain_files_take_turns_of_64k() {
        let mut c = connection();
        c.send = 1 << 20;
        let files: Vec<_> = [1, 3, 5].map(|sid| (sid, plain_file(&format!("turns{sid}"), 200_000))).into();
        let paths: Vec<_> = files.iter().map(|(_, f)| f.3.clone()).collect();
        let mut held = Vec::new();
        for (sid, (plain, following, ..)) in files { opened_with(&mut c, sid, plain, Open { send: 1 << 20, chunk: 8192, ..Open::default() }); held.push(following); }
        let mut order = Vec::new();
        for _ in 0..6 {
            c.send_data();
            assert!(c.goes_on);
            let out = std::mem::take(&mut c.out);
            let mut sids: Vec<_> = frames_in(&out).iter().map(|f| f.2).collect();
            assert_eq!(sids.len(), WAITING / 8192);
            sids.dedup();
            order.extend(sids);
        }
        assert_eq!(order, [1, 3, 5, 1, 3, 5]);
        paths.into_iter().for_each(|p| std::fs::remove_file(p).unwrap());
    }

    #[test]
    fn a_plain_file_cut_while_it_is_sent_ends_with_a_reset() {
        let (plain, mut following, body, path) = plain_file("shorter", 100_000);
        let mut c = connection();
        c.send = 1 << 20;
        opened_with(&mut c, 1, plain, Open { send: 40_000, chunk: 8192, ..Open::default() });
        c.send_data();
        std::fs::File::options().write(true).open(&path).unwrap().set_len(70_000).unwrap();
        c.window_update(1, 60_000).unwrap();
        while { c.send_data(); c.goes_on } {}
        let (data, _, last) = data_of(&mut c.out, 1);
        assert_eq!((data == body[..65536], last), (true, Some(RST_STREAM)));
        assert!(c.streams.is_empty());
        assert_eq!(following.sent(), 65536);
        let end = crate::stream::block_on(following.end());
        assert!(matches!(end, Some(Err((Ok(4464), 32768)))), "{end:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_plain_file_over_http2_is_handed_on_after_its_first_piece() {
        let _busy = serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-h2-handed-on-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x"), vec![b'x'; 100_000]).unwrap();
        let at: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        for (set, pipe, want) in [("", LARGE_PIPE, vec![(32768, 67232)]), ("limit_rate 100m;", LARGE_PIPE, vec![]), ("", PIPE, vec![])] {
            let text = format!("events {{ }} http {{ access_log off; server {{ listen 127.0.0.1:1; http2 on; root {}; {set} }} }}", dir.display());
            let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            let handed = std::cell::RefCell::new(Vec::new());
            let origin = Origin { connected: Instant::now(), number: 1, made: 0, authority: None, length: 0, reading: None, held: Default::default(), refuse: None, expired: None, received: None, fields: None, sending: None, ahead: None };
            crate::stream::block_on(async {
                let (taken, sent) = sending(0);
                let asked = Asked::Text(b"GET /x HTTP/2.0\r\nhost: a\r\n\r\n".to_vec());
                let tell = |part: Part| { taken.add(part.data.len()); if let Some(plain) = &part.plain { handed.borrow_mut().push((part.data.len(), plain.left())); } };
                exchanging(config, (asked, super::header_block), (None, || {}), (at, at, (at, 1), None), origin, (tell, pipe), sent).await;
            });
            assert_eq!(handed.into_inner(), want, "{set} {pipe}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_with_nothing_to_read_leaves_no_head() {
        let (plain, following, _, path) = plain_file("empty", 100_000);
        std::fs::File::create(&path).unwrap();
        let mut part = Part { head: Some((header_block(200, &[], false), false)), plain: Some(plain), ended: Some(Ended::Whole(Vec::new())), ..Part::default() };
        first_piece(&mut part);
        assert_eq!((part, following.sent()), (Part { ended: Some(Ended::Cut), ..Part::default() }, 0));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_frame_waits_for_what_is_to_come() {
        let mut c = connection();
        c.frame_size = 32768;
        c.streams.insert(1, Open { send: 1 << 20, ended: true, chunk: WAITING, ..Open::default() });
        c.answer(1, Part { head: Some((header_block(200, &[], false), false)), data: vec![b'x'; PIPE], more: true, ..Part::default() });
        c.send_data();
        assert_eq!(c.streams[&1].untold, 0);
        c.answer(1, Part { data: vec![b'x'; PIPE + 5], more: true, ..Part::default() });
        c.send_data();
        assert_eq!(c.streams[&1].untold, 32768);
        c.answer(1, Part::default());
        c.send_data();
        let sizes: Vec<_> = frames_in(&c.out).iter().filter(|f| f.0 == DATA).map(|f| f.3.len()).collect();
        assert_eq!(sizes, [32768, 5]);
    }

    #[test]
    fn requests_read_together_are_answered_in_the_turn_that_reads_them() {
        let _busy = serving_on();
        crate::stream::block_on(async {
            let main = crate::config::parse("events { } http { server { listen 80; http2 on; location / { return 200 ok; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
            let config = Arc::new(crate::conf::build(&main, &std::env::temp_dir()).unwrap());
            let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
            let (ours, mut client) = tokio::io::duplex(1 << 16);
            let block = [&[0x86, 0x84, 0x41, 0x01, b'h', 0x82][..], &[0x00, 0x01, b'x', 0x7f, 0x79], &[b'v'; 248]].concat();
            let asked: Vec<u8> = (0..32).flat_map(|i| framed(HEADERS, END_HEADERS | END_STREAM, 2 * i + 1, &block)).collect();
            client.write_all(&[PREFACE, &framed(SETTINGS, 0, 0, &[]), &asked].concat()).await.unwrap();
            let mut served = Box::pin(serve(config, Stream::Pipe(ours.into()), Vec::new(), (addr, addr, (addr, 0), None), None));
            assert!(crate::stream::at_once(&mut served).await.is_none());
            let mut got = Vec::new();
            crate::stream::at_once(client.read_buf(&mut got)).await.unwrap().unwrap();
            while crate::stream::at_once(client.read_buf(&mut got)).await.is_some() {}
            let ended: Vec<u32> = frames_in(&got).iter().filter(|f| f.0 == DATA && f.1 & END_STREAM != 0).map(|f| f.2).collect();
            assert_eq!(ended, (0..32).map(|i| 2 * i + 1).collect::<Vec<_>>());
        });
    }

    #[test]
    fn a_fixed_text_is_answered_without_a_task_and_in_the_order_of_all_answers() {
        let _busy = serving_on();
        crate::stream::block_on(async {
            let main = crate::config::parse("events { } http { access_log off; server { listen 80; http2 on; location / { http2_chunk_size 2; return 200 fixed; } location /n { return 200 $connection_requests; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
            let addr: SocketAddr = "0.0.0.0:80".parse().unwrap();
            let get = |sid, path: &[u8]| framed(HEADERS, END_HEADERS | END_STREAM, sid, &[&[0x86, 0x82, 0x41, 1, b'h', 4, path.len() as u8], path].concat());
            let window = |size: u32| framed(SETTINGS, 0, 0, &[&[0, 4][..], &size.to_be_bytes()].concat());
            let reset = |sid| framed(RST_STREAM, 0, sid, &8u32.to_be_bytes());
            let head = |sid| (HEADERS, END_HEADERS, sid, 0);
            let data = |sid, flags, size| (DATA, flags, sid, size);
            for (sent, short, want) in [
                (vec![get(1, b"/")], true, vec![head(1), data(1, 0, 2), data(1, 0, 2), data(1, END_STREAM, 1)]),
                (vec![get(1, b"/n"), get(3, b"/")], true, vec![head(1), head(3), data(1, END_STREAM, 1), data(3, 0, 2), data(3, 0, 2), data(3, END_STREAM, 1)]),
                (vec![get(1, b"/"), window(3)], true, vec![(SETTINGS, ACK, 0, 0), head(1), data(1, 0, 2), data(1, 0, 1)]),
                (vec![get(1, b"/"), reset(1)], false, vec![]),
                (vec![get(1, b"/"), framed(PING, 0, 1, &[0; 8])], true, vec![(GOAWAY, 0, 0, 8)]),
                (vec![get(1, b"/n")], false, vec![head(1), data(1, END_STREAM, 1)]),
                (vec![framed(HEADERS, END_HEADERS, 1, &get(1, b"/")[9..]), framed(DATA, END_STREAM, 1, &[])], false, vec![head(1), data(1, 0, 2), data(1, 0, 2), data(1, END_STREAM, 1), (RST_STREAM, 0, 1, 4)]),
            ] {
                let config = Arc::new(crate::conf::build(&main, &std::env::temp_dir()).unwrap());
                let (ours, mut client) = tokio::io::duplex(1 << 16);
                client.write_all(&[PREFACE, &framed(SETTINGS, 0, 0, &[]), &sent.concat()].concat()).await.unwrap();
                let mut served = Box::pin(serve(config.clone(), Stream::Pipe(ours.into()), Vec::new(), (addr, addr, (addr, 0), None), None));
                let _ = crate::stream::at_once(&mut served).await;
                let mut got = Vec::new();
                while let Some(Ok(1..)) = crate::stream::at_once(client.read_buf(&mut got)).await {}
                let got: Vec<_> = frames_in(&got).iter().skip(3).map(|f| (f.0, f.1, f.2, if f.0 == HEADERS { 0 } else { f.3.len() })).collect();
                assert_eq!(got, want);
                assert_eq!(config.servers[0].locations.iter().any(|l| matches!(l.level.short.as_deref(), Some(crate::http::Short::Text(text)) if text.sent_over_h2())), short, "{want:?}");
            }
        });
    }

    thread_local! { pub(super) static QUICK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) } }

    #[test]
    fn a_proxied_stream_is_told_and_logged_as_on_the_usual_path_and_asked_once() {
        let _alone = crate::http::tests::alone();
        std::fs::create_dir_all(std::env::temp_dir().join("proxy_temp")).unwrap();
        let log = std::env::temp_dir().join(format!("twinx-h2-proxied-{}", std::process::id()));
        let _ = std::fs::remove_file(&log);
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = backend.local_addr().unwrap();
            let addr: SocketAddr = "0.0.0.0:80".parse().unwrap();
            let addrs: Addrs = (addr, addr, ("192.0.2.7:9".parse().unwrap(), 5), None);
            let text = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
            let get = framed(HEADERS, END_HEADERS | END_STREAM, 1, &[&[0x86, 0x82, 4][..], &text("/a?b=1"), &[1], &text("h:81"), &[0x0f, 43], &text("me")].concat());
            let answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nX-One: 1\r\n\r\nhello world";
            let wait = Duration::from_secs(5);
            let shown = |got: &[u8]| {
                let (mut fields, mut data, mut kinds) = (Vec::new(), Vec::<u8>::new(), Vec::new());
                for f in frames_in(got).into_iter().filter(|f| f.2 == 1) {
                    if f.0 == HEADERS { fields.extend(block_fields(&f.3).into_iter().filter(|f| f.0 != b"date")); } else { data.extend(&f.3); }
                    if kinds.last() != Some(&(f.0, f.1)) { kinds.push((f.0, f.1)); }
                }
                (fields, data, kinds)
            };
            let ended = |got: &[u8]| frames_in(got).iter().any(|f| f.2 == 1 && f.1 & END_STREAM != 0);
            let mut all = Vec::new();
            for usual in [false, true] {
                let http = format!("events {{ }} http {{ log_format f '$status $bytes_sent $body_bytes_sent $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received $request $request_length $connection_requests $http_user_agent $http_host $remote_addr'; log_format t '$request_time'; access_log {0} f; access_log {0}.times t; error_log /dev/null; upstream b {{ server {up}; keepalive 2; }} server {{ listen 80; http2 on; location / {{ {1} proxy_pass http://b; }} }} }}", log.display(), if usual { "allow all;" } else { "" });
                let config = Arc::new(crate::conf::build(&crate::config::parse(&http, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                assert_eq!(config.servers[0].locations[0].level.short.is_some(), !usual);
                let mut other = None;
                for (pieces, leaves, shorts) in [(vec![&answer[..]], false, (0, 0)), (vec![&answer[..]], false, (1, 0)), (vec![&answer[..30], &answer[30..]], false, (0, 1)), (vec![&answer[..answer.len() - 3], &answer[answer.len() - 3..]], false, (0, 1)), (vec![], true, (0, 1))] {
                    let told = format!("{usual} {} {leaves} {shorts:?}", pieces.len());
                    let counts = || [crate::shm::Stat::Requests, crate::shm::Stat::Writing].map(crate::shm::own);
                    let [requests, writing] = counts();
                    std::fs::write(&log, "").unwrap();
                    std::fs::write(format!("{}.times", log.display()), "").unwrap();
                    crate::http::short::PASSED.set((0, 0));
                    let (leave, left) = tokio::sync::oneshot::channel();
                    let asks = async {
                        if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                        let other = other.as_mut().unwrap();
                        let mut asked = Vec::new();
                        while !asked.ends_with(b"\r\n\r\n") { assert!(other.read_buf(&mut asked).await.unwrap() > 0, "{told}"); }
                        assert_eq!(asked, b"GET /a?b=1 HTTP/1.1\r\nHost: b\r\nuser-agent: me\r\n\r\n", "{told}");
                        for (i, piece) in pieces.iter().enumerate() {
                            if i > 0 { tokio::time::sleep(Duration::from_millis(40)).await; }
                            other.write_all(piece).await.unwrap();
                        }
                        if leaves { let _ = leave.send(()); }
                    };
                    let client = async {
                        if usual {
                            let (ours, mut client) = tokio::io::duplex(1 << 18);
                            client.write_all(&[PREFACE, &framed(SETTINGS, 0, 0, &[]), &get].concat()).await.unwrap();
                            let task = crate::clock::spawn_local(serve(config.clone(), Stream::Pipe(ours.into()), Vec::new(), addrs.clone(), None));
                            let mut got = Vec::new();
                            if leaves {
                                left.await.unwrap();
                                client.write_all(&framed(RST_STREAM, 0, 1, &8u32.to_be_bytes())).await.unwrap();
                            } else {
                                while !ended(&got) { assert!(client.read_buf(&mut got).await.unwrap() > 0, "{told}"); }
                            }
                            while !std::fs::read_to_string(&log).unwrap_or_default().ends_with('\n') { tokio::time::sleep(Duration::from_millis(1)).await; }
                            drop(client);
                            task.await.unwrap();
                            return got
                        }
                        let mut c = Connection { shorts: Some((1024, 8192)), keepalive: (1000, Duration::from_secs(75), Duration::from_secs(3600)), ..connection() };
                        c.read(&mut get.clone()).unwrap();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                        let (taken, sent) = sending(0);
                        let (started, header_buffers) = (c.started, c.shorts.unwrap());
                        let s = c.streams.get_mut(&1).unwrap();
                        s.taken = Some(taken);
                        let (fields, start) = (s.short.take().unwrap(), Start::of(s, started, (tx, 1)));
                        let leaving = async {
                            if left.await.is_ok() { c.read(&mut framed(RST_STREAM, 0, 1, &8u32.to_be_bytes())).unwrap(); }
                            c
                        };
                        let ((), mut c) = tokio::join!(proxied(config.clone(), addrs.clone(), (fields, header_buffers), start, sent), leaving);
                        while let Ok(told) = rx.try_recv() { c.hold(told); }
                        c.send_data();
                        assert!(c.streams.is_empty(), "{told}");
                        c.out
                    };
                    let (got, ()) = tokio::time::timeout(wait, async { tokio::join!(client, asks) }).await.expect(&told);
                    assert_eq!(crate::http::short::PASSED.get(), if usual { (0, 0) } else { shorts }, "{told}");
                    assert_eq!(counts(), [requests + 1, writing], "{told}");
                    if !leaves { assert!(other.as_ref().unwrap().try_read(&mut [0; 9]).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock), "{told}"); }
                    assert!(tokio::time::timeout(Duration::from_millis(10), backend.accept()).await.is_err(), "{told}");
                    let line = std::fs::read_to_string(&log).unwrap();
                    let head = if leaves { "499 0 0 " } else { "200 " };
                    assert!(line.lines().count() == 1 && line.starts_with(head), "{told} {line}");
                    let time: f64 = std::fs::read_to_string(format!("{}.times", log.display())).unwrap().trim().parse().unwrap();
                    assert!(pieces.len() < 2 || time >= 0.03, "{told} {time}");
                    let shown = shown(&got);
                    assert_eq!(shown.1, if leaves { &b""[..] } else { b"hello world" }, "{told}");
                    all.push((told.split_once(' ').unwrap().1.to_string(), shown, line));
                }
            }
            let usual = all.split_off(all.len() / 2);
            assert_eq!(all, usual);
        });
        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(format!("{}.times", log.display())).unwrap();
    }

    #[test]
    fn a_proxied_answer_and_its_log_line_are_the_same_on_the_short_and_the_usual_path() {
        let _alone = crate::http::tests::alone();
        std::fs::create_dir_all(std::env::temp_dir().join("proxy_temp")).unwrap();
        let log = std::env::temp_dir().join(format!("twinx-h2-short-proxy-{}", std::process::id()));
        crate::stream::block_on(async {
            let addr: SocketAddr = "0.0.0.0:80".parse().unwrap();
            let text = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
            let block = |method: u8, sid: u32| [&[method, 0x86, 4][..], &text(&format!("/s{sid}?a=1")), &[1], &text("h:81"), &[0x0f, 43], &text("me")].concat();
            let get = |sid| framed(HEADERS, END_HEADERS | END_STREAM, sid, &block(0x82, sid));
            let post = [framed(HEADERS, END_HEADERS, 1, &block(0x83, 1)), framed(DATA, END_STREAM, 1, b"abc")].concat();
            let many: Vec<u8> = [1, 3, 5, 7].into_iter().flat_map(get).collect();
            let mut all = Vec::new();
            for usual in [false, true] {
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let up = backend.local_addr().unwrap();
                let (barrier, opened) = (std::rc::Rc::new(std::cell::RefCell::new(Arc::new(tokio::sync::Barrier::new(1)))), std::rc::Rc::new(std::cell::Cell::new(0)));
                let (waits, opens) = (barrier.clone(), opened.clone());
                let accepts = crate::clock::spawn_local(async move {
                    loop {
                        let (mut conn, _) = backend.accept().await.unwrap();
                        opens.set(opens.get() + 1);
                        let waits = waits.clone();
                        crate::clock::spawn_local(async move {
                            loop {
                                let mut asked = Vec::new();
                                loop {
                                    let text = String::from_utf8_lossy(&asked).to_lowercase();
                                    let end = if text.contains("chunked") { "\r\n0\r\n\r\n" } else if text.starts_with("post") { "abc" } else { "\r\n\r\n" };
                                    if text.contains("\r\n\r\n") && text.ends_with(end) { break }
                                    if !matches!(conn.read_buf(&mut asked).await, Ok(1..)) { return }
                                }
                                let all = waits.borrow().clone();
                                all.wait().await;
                                let body = String::from_utf8(asked).unwrap().split(" HTTP/").next().unwrap().to_string();
                                conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nX-One: 1\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                            }
                        });
                    }
                });
                let http = format!("events {{ }} http {{ log_format f '$request $status $bytes_sent $body_bytes_sent $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received $request_length $connection_requests $http_user_agent $http_host $remote_addr $scheme'; access_log {} f; error_log /dev/null; upstream b {{ server {up}; keepalive 4; }} server {{ listen 80; http2 on; location / {{ {} http2_chunk_size 4; proxy_pass http://b; }} }} }}", log.display(), if usual { "allow all;" } else { "" });
                let config = Arc::new(crate::conf::build(&crate::config::parse(&http, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                assert_eq!(config.servers[0].locations[0].level.short.is_some(), !usual);
                for (name, sent, early, streams, shorts, conns) in [
                    ("first", get(1), None, 1, 0, 1), ("kept", get(1), None, 1, 1, 1), ("tls", get(1), Some(false), 1, 1, 1), ("early", get(1), Some(true), 1, 0, 1),
                    ("post", post.clone(), None, 1, 0, 1), ("many", many.clone(), None, 4, 1, 4), ("many kept", many.clone(), None, 4, 4, 4),
                ] {
                    std::fs::write(&log, "").unwrap();
                    *barrier.borrow_mut() = Arc::new(tokio::sync::Barrier::new(streams));
                    crate::http::short::PASSED.set((0, 0));
                    let counts = || [crate::shm::Stat::Requests, crate::shm::Stat::Writing].map(crate::shm::own);
                    let [requests, writing] = counts();
                    let ssl = early.map(|early| Arc::new(crate::tls::Session { early, ..Default::default() }));
                    let (ours, mut client) = tokio::io::duplex(1 << 18);
                    let asked = [PREFACE, &framed(SETTINGS, 0, 0, &[]), &sent].concat();
                    let task = crate::clock::spawn_local(serve(config.clone(), Stream::Pipe(ours.into()), asked, (addr, addr, ("192.0.2.7:9".parse().unwrap(), 5), ssl), None));
                    let mut got = Vec::new();
                    let line = tokio::time::timeout(Duration::from_secs(5), async {
                        while frames_in(&got).iter().filter(|f| f.2 > 0 && f.1 & END_STREAM != 0).count() < streams { assert!(client.read_buf(&mut got).await.unwrap() > 0, "{usual} {name}"); }
                        loop {
                            let line = std::fs::read_to_string(&log).unwrap();
                            if line.lines().count() >= streams && counts()[1] == writing { break line }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }).await.unwrap_or_else(|_| panic!("{usual} {name}"));
                    drop(client);
                    task.await.unwrap();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    assert_eq!(crate::http::short::PASSED.get(), (if usual { 0 } else { shorts }, 0), "{usual} {name}");
                    assert_eq!(counts(), [requests + streams as i64, writing], "{usual} {name}");
                    assert_eq!(opened.get(), conns, "{usual} {name}");
                    let mut lines: Vec<String> = line.lines().map(str::to_string).collect();
                    lines.sort();
                    assert_eq!(lines.len(), streams, "{usual} {name}");
                    let answers: Vec<_> = (0..streams as u32).map(|i| {
                        let sid = 2 * i + 1;
                        let frames: Vec<_> = frames_in(&got).into_iter().filter(|f| f.2 == sid).collect();
                        let data: Vec<u8> = frames.iter().filter(|f| f.0 == DATA).flat_map(|f| f.3.clone()).collect();
                        assert_eq!(String::from_utf8(data).unwrap(), format!("{} /s{sid}?a=1", if name == "post" { "POST" } else { "GET" }), "{usual} {name}");
                        frames.into_iter().map(|f| match f.0 {
                            HEADERS => (f.0, f.1, block_fields(&f.3).into_iter().filter(|f| f.0 != b"date").collect(), Vec::new()),
                            _ => (f.0, f.1, Vec::new(), f.3.clone()),
                        }).collect::<Vec<_>>()
                    }).collect();
                    all.push((name, answers, lines));
                }
                accepts.abort();
            }
            let usual = all.split_off(all.len() / 2);
            assert_eq!(all, usual);
        });
        std::fs::remove_file(&log).unwrap();
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Does { Answers, Holds, Closes }

    #[test]
    fn the_edges_of_proxied_streams_are_the_same_on_the_short_and_the_usual_path() {
        use std::{cell::{Cell, RefCell}, rc::Rc};
        let _alone = crate::http::tests::alone();
        std::fs::create_dir_all(std::env::temp_dir().join("proxy_temp")).unwrap();
        let log = std::env::temp_dir().join(format!("twinx-h2-edges-{}", std::process::id()));
        let times = format!("{}.times", log.display());
        crate::stream::block_on(async {
            let addr: SocketAddr = "0.0.0.0:80".parse().unwrap();
            let text = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
            let get = |sid: u32| framed(HEADERS, END_HEADERS | END_STREAM, sid, &[&[0x82, 0x86, 4][..], &text(&format!("/s{sid}")), &[1], &text("h:81")].concat());
            let reset = |sid| framed(RST_STREAM, 0, sid, &8u32.to_be_bytes());
            let window = |sid, more: u32| framed(WINDOW_UPDATE, 0, sid, &more.to_be_bytes());
            let turn_of = |name: &str| name.starts_with("reset in its turn");
            let pause = || tokio::time::sleep(Duration::from_millis(1));
            for (name, keepalive, warm, streams, least) in [
                ("many", 2, 2, 32, 2), ("many, crowded", 2, 32, 32, 2), ("window", 2, 1, 1, 1), ("reset", 2, 1, 1, 0), ("reset in its turn", 1, 2, 1, 0), ("reset in its turn, handed", 1, 2, 1, 0),
                ("closed", 2, 2, 2, 0), ("goaway", 4, 3, 3, 3), ("upstream closes", 2, 1, 1, 0), ("upstream closes, two servers", 2, 2, 1, 0),
            ] {
                let mut all = Vec::new();
                for usual in [true, false] {
                    let told = format!("{name}, usual {usual}");
                    let (does, asked, served, opened) = (Rc::new(Cell::new(Does::Holds)), Rc::new(RefCell::new(Vec::<String>::new())), Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
                    let (bell, two) = (Rc::new(tokio::sync::Notify::new()), name.ends_with("two servers"));
                    let (mut servers, mut accepts) = (String::new(), Vec::new());
                    for _ in 0..1 + two as usize {
                        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                        servers += &format!("server {}; ", backend.local_addr().unwrap());
                        let (does, asked, served, bell, opened) = (does.clone(), asked.clone(), served.clone(), bell.clone(), opened.clone());
                        accepts.push(crate::clock::spawn_local(async move {
                            loop {
                                let (mut conn, _) = backend.accept().await.unwrap();
                                opened.set(opened.get() + 1);
                                let (does, asked, served, bell) = (does.clone(), asked.clone(), served.clone(), bell.clone());
                                crate::clock::spawn_local(async move {
                                    for turn in 0.. {
                                        let mut head = Vec::new();
                                        while !head.ends_with(b"\r\n\r\n") { if !matches!(conn.read_buf(&mut head).await, Ok(1..)) { return } }
                                        let body = String::from_utf8(head).unwrap().split(" HTTP/").next().unwrap().to_string();
                                        asked.borrow_mut().push(body.clone());
                                        if does.get() == Does::Closes && turn > 0 { does.set(Does::Answers); return }
                                        while does.get() == Does::Holds {
                                            tokio::select! {
                                                () = bell.notified() => {}
                                                n = conn.read_u8() => { assert!(n.is_err()); asked.borrow_mut().push(format!("{body} left")); return }
                                            }
                                        }
                                        conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                                        served.set(served.get() + 1);
                                    }
                                });
                            }
                        }));
                    }
                    let http = format!("events {{ }} http {{ log_format f '$request $status $bytes_sent $body_bytes_sent $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received $request_length $connection_requests $http_host'; log_format t '$request_time'; access_log {0} f; access_log {times} t; error_log /dev/null; upstream b {{ {servers} keepalive {keepalive}; }} server {{ listen 80; http2 on; {1} location / {{ {2} proxy_next_upstream error timeout; proxy_pass http://b; }} }} }}", log.display(), if name == "goaway" { "keepalive_requests 3;" } else { "" }, if usual { "allow all;" } else { "" });
                    let config = Arc::new(crate::conf::build(&crate::config::parse(&http, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                    assert_eq!(config.servers[0].locations[0].level.short.is_some(), !usual && !two);
                    let lines = || std::fs::read_to_string(&log).unwrap();
                    let counts = || [crate::shm::Stat::Requests, crate::shm::Stat::Writing].map(crate::shm::own);
                    let begin = |sent: Vec<u8>| {
                        let (ours, client) = tokio::io::duplex(1 << 18);
                        (crate::clock::spawn_local(serve(config.clone(), Stream::Pipe(ours.into()), sent, (addr, addr, ("192.0.2.7:9".parse().unwrap(), 5), None), None)), client)
                    };
                    let opening = |size: u32| [PREFACE, &framed(SETTINGS, 0, 0, &[&[0, 4][..], &size.to_be_bytes()].concat())].concat();
                    let ends = |got: &[u8]| frames_in(got).iter().filter(|f| f.2 > 0 && f.1 & END_STREAM != 0 && f.0 < 2).count();
                    let free = counts()[1];
                    let body = async {
                        std::fs::write(&log, "").unwrap();
                        let (task, mut client) = begin([opening(65535), (0..warm).filter(|_| name != "goaway").flat_map(|i| get(2 * i + 1)).collect()].concat());
                        let mut others = Vec::new();
                        if name == "goaway" { for _ in 0..warm { others.push(begin([opening(65535), get(1)].concat())); } }
                        while asked.borrow().len() < warm as usize { pause().await; }
                        does.set(Does::Answers);
                        bell.notify_waiters();
                        while served.get() < warm as usize || lines().lines().count() < warm as usize || counts()[1] != free { pause().await; }
                        let mut got = Vec::new();
                        while name != "goaway" && ends(&got) < warm as usize { client.read_buf(&mut got).await.unwrap(); }
                        drop((client, others));
                        task.await.unwrap();
                        tokio::time::sleep(Duration::from_millis(5)).await;

                        for file in [&log, std::path::Path::new(&times)] { std::fs::write(file, "").unwrap(); }
                        asked.borrow_mut().clear();
                        served.set(0);
                        opened.set(0);
                        crate::http::short::PASSED.set((0, 0));
                        let requests = counts()[0];
                        does.set(if name.starts_with("upstream closes") { Does::Closes } else if name == "window" { Does::Answers } else { Does::Holds });
                        let turn = turn_of(name);
                        let up = config.upstreams.iter().find(|u| u.name == "b").unwrap().clone();
                        let (other, taken) = (turn.then(|| up.held(0)), if turn { up.take_for(&up.peers[0].addr, 0, false) } else { None });
                        assert!(!turn || taken.is_some(), "{told}");
                        let asks = [opening(if name == "window" { 3 } else { 65535 }), (0..streams).flat_map(|i| get(2 * i + 1)).collect()].concat();
                        let (task, mut client) = begin(asks);
                        let (mut got, mut early) = (Vec::new(), None);
                        if turn {
                            client.write_all(&reset(1)).await.unwrap();
                            if name.ends_with("handed") { crate::clock::spawn_local(async move { up.put(taken.unwrap(), up.peers[0].addr.clone(), 0) }); }
                        } else if does.get() == Does::Holds {
                            while asked.borrow().len() < streams as usize { pause().await; }
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            match name {
                                "reset" => client.write_all(&reset(1)).await.unwrap(),
                                "closed" => {}
                                _ => { does.set(Does::Answers); bell.notify_waiters(); }
                            }
                        } else if name == "window" {
                            while lines().is_empty() { pause().await; }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            early = Some(lines());
                            while !frames_in(&got).iter().any(|f| f.0 == DATA) { client.read_buf(&mut got).await.unwrap(); }
                            client.write_all(&window(1, 2)).await.unwrap();
                            while frames_in(&got).iter().filter(|f| f.0 == DATA).count() < 2 { client.read_buf(&mut got).await.unwrap(); }
                            client.write_all(&window(1, 100)).await.unwrap();
                        }
                        let mut client = if name == "closed" { drop(client); None } else { Some(client) };
                        if let Some(client) = client.as_mut().filter(|_| !turn && name != "reset") {
                            while ends(&got) < streams as usize { assert!(client.read_buf(&mut got).await.unwrap() > 0, "{told}"); }
                            if name == "goaway" { client.read_to_end(&mut got).await.unwrap(); }
                        }
                        while lines().lines().count() < streams as usize || counts()[1] != free { pause().await; }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        drop((client, other));
                        task.await.unwrap();
                        assert_eq!(counts(), [requests + streams as i64, free], "{told}");
                        (got, early)
                    };
                    let (got, early) = tokio::time::timeout(Duration::from_secs(5), body).await.unwrap_or_else(|_| panic!("{told}: {:?} {}", asked.borrow(), lines()));
                    let passed = crate::http::short::PASSED.get();
                    if turn_of(name) { assert_eq!(opened.get(), !name.ends_with("handed") as usize, "{told}"); }
                    assert!(if usual { passed == (0, 0) } else { passed.0 >= least }, "{told} {passed:?}");
                    if name.starts_with("upstream closes") { assert!(lines().contains(" 200 149 7 502, 200 ") && asked.borrow()[..] == ["GET /s1", "GET /s1"], "{told} {}", lines()); }
                    let (mut log, mut asked) = (lines().lines().map(str::to_string).collect::<Vec<_>>(), asked.borrow().clone());
                    assert_eq!(log.len(), streams as usize, "{told}");
                    log.sort();
                    asked.sort();
                    let waited: Vec<bool> = std::fs::read_to_string(&times).unwrap().lines().map(|t| t.parse::<f64>().unwrap() >= 0.03).collect();
                    let frames: Vec<Vec<_>> = (0..streams).map(|i| frames_in(&got).into_iter().filter(|f| f.2 == 2 * i + 1).map(|f| match f.0 {
                        HEADERS => (f.0, f.1, block_fields(&f.3).into_iter().filter(|f| f.0 != b"date").collect(), Vec::new()),
                        _ => (f.0, f.1, Vec::new(), f.3),
                    }).collect()).collect();
                    let goaway: Vec<_> = frames_in(&got).into_iter().filter(|f| f.0 == GOAWAY).collect();
                    assert_eq!(goaway.len(), (name == "goaway") as usize, "{told}");
                    accepts.iter().for_each(|a| a.abort());
                    all.push((frames, goaway, log, asked, waited, early, opened.get()));
                }
                assert_eq!(all[1], all[0], "{name}");
            }
        });
        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(&times).unwrap();
    }

    enum Step { Get(u32, &'static str), Many(u32, u32), Window(u32, u32), Reset(u32), Asked(usize), Data(u32, usize), Done(usize, usize) }

    #[test]
    fn a_client_of_an_upstream_over_http2_gets_the_same_on_the_short_and_the_usual_path() {
        use std::{cell::{Cell, RefCell}, rc::Rc};
        use Step::*;
        let _alone = crate::http::tests::alone();
        std::fs::create_dir_all(std::env::temp_dir().join("proxy_temp")).unwrap();
        let log = std::env::temp_dir().join(format!("twinx-h2-to-h2-{}", std::process::id()));
        crate::stream::block_on(async {
            let addr: SocketAddr = "0.0.0.0:80".parse().unwrap();
            let text = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
            let get = |sid: u32, path: &str| framed(HEADERS, END_HEADERS | END_STREAM, sid, &[&[0x82, 0x86, 4][..], &text(path), &[1], &text("h:81"), &[0x0f, 43], &text("me")].concat());
            let pause = || tokio::time::sleep(Duration::from_millis(1));
            let cases: [(&str, u32, Vec<Step>, (u32, u32), usize); 5] = [
                ("one after another", 65535, (0..6).flat_map(|i| [Get(2 * i + 1, "/ok"), Done(i as usize + 1, i as usize + 1)]).collect(), (5, 0), 1),
                ("32 at once", 65535, vec![Many(1, 2), Done(2, 2), Many(5, 32), Done(34, 34), Get(69, "/ok"), Done(35, 35)], (3, 0), 32),
                ("small windows", 3, vec![
                    Get(1, "/big"), Window(1, 70000), Done(1, 1),
                    Get(3, "/ok"), Data(3, 3), Window(3, 100), Data(3, 5), Window(0, 2), Data(3, 7), Window(0, 100), Done(2, 2),
                    Get(5, "/ok"), Data(5, 3), Window(5, 100), Done(3, 3),
                ], (2, 0), 1),
                ("reset", 65535, vec![Get(1, "/ok"), Done(1, 1), Get(3, "/held"), Asked(2), Reset(3), Done(1, 2), Get(5, "/ok"), Done(2, 3), Get(7, "/ok"), Done(3, 4)], (1, 1), 2),
                ("handed on", 65535, vec![
                    Get(1, "/ok"), Done(1, 1), Get(3, "/missing"), Done(2, 2), Get(5, "/ok"), Done(3, 3),
                    Get(7, "/unsized"), Done(4, 4), Get(9, "/ok"), Done(5, 5), Get(11, "/missing-unsized"), Done(6, 6), Get(13, "/ok"), Done(7, 7),
                ], (3, 3), 1),
            ];
            for (name, size, steps, passes, conns) in &cases {
                let mut all = Vec::new();
                for usual in [true, false] {
                    let told = format!("{name}, usual {usual}");
                    let (asked, heard, opened) = (Rc::new(Cell::new(0)), Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(0)));
                    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let up = backend.local_addr().unwrap();
                    let accepts = {
                        let (asked, heard, opened, log) = (asked.clone(), heard.clone(), opened.clone(), Rc::new(log.clone()));
                        crate::clock::spawn_local(async move {
                            loop {
                                let (mut conn, _) = backend.accept().await.unwrap();
                                opened.set(opened.get() + 1);
                                let (asked, heard, log) = (asked.clone(), heard.clone(), log.clone());
                                crate::clock::spawn_local(async move {
                                    let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
                                    let (mut buf, mut last) = (Vec::new(), 0);
                                    while buf.len() < PREFACE.len() { assert!(conn.read_buf(&mut buf).await.unwrap() > 0); }
                                    assert!(buf.starts_with(PREFACE));
                                    buf.drain(..PREFACE.len());
                                    conn.write_all(&framed(SETTINGS, 0, 0, &[])).await.unwrap();
                                    loop {
                                        let frames = frames_in(&buf);
                                        buf.drain(..frames.iter().map(|f| 9 + f.3.len()).sum::<usize>());
                                        for (kind, flags, sid, payload) in frames {
                                            heard.borrow_mut().push((kind, flags, sid, payload.clone()));
                                            if kind != HEADERS { continue }
                                            last = sid;
                                            let path = t.decode(&payload, payload.len(), (4, 8192)).unwrap().iter().find(|f| f.0[..] == b":path"[..]).map(|f| String::from_utf8(f.1.to_vec()).unwrap()).unwrap();
                                            asked.set(asked.get() + 1);
                                            if path == "/held" { continue }
                                            if let Some((i, n)) = path.strip_prefix("/many/").and_then(|p| p.split_once('/')) {
                                                let (i, n) = (i.parse::<usize>().unwrap(), n.parse::<usize>().unwrap());
                                                let before = if n == 32 { 2 } else { 0 };
                                                while asked.get() < before + n || std::fs::read_to_string(&*log).unwrap().lines().count() < before + i { tokio::time::sleep(Duration::from_millis(1)).await; }
                                            }
                                            let body = match &path[..] { "/big" => vec![b'x'; 65530], "/ok" => b"hello world".to_vec(), _ => path.clone().into_bytes() };
                                            let mut fields = vec![(b"content-type".to_vec(), b"text/plain".to_vec()), (b"x-one".to_vec(), b"1".to_vec())];
                                            if !path.ends_with("unsized") { fields.push((b"content-length".to_vec(), body.len().to_string().into_bytes())); }
                                            let mut answer = framed(HEADERS, END_HEADERS, sid, &header_block(if path.starts_with("/missing") { 404 } else { 200 }, &fields, false));
                                            let count = body.chunks(16384).count();
                                            for (i, part) in body.chunks(16384).enumerate() { answer.extend(framed(DATA, if i + 1 == count { END_STREAM } else { 0 }, sid, part)); }
                                            if conn.write_all(&answer).await.is_err() { return }
                                        }
                                        if !matches!(conn.read_buf(&mut buf).await, Ok(1..)) { break }
                                    }
                                    heard.borrow_mut().push((u8::MAX, 0, last, Vec::new()));
                                });
                            }
                        })
                    };
                    std::fs::write(&log, "").unwrap();
                    let allow = if usual { "allow all;" } else { "" };
                    let http = format!("events {{ }} http {{ log_format f '$request $status $bytes_sent $body_bytes_sent $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received $request_length $connection_requests $http_host $http_user_agent'; access_log {} f; error_log /dev/null; upstream b {{ server {up}; keepalive 2; }} server {{ listen 80; http2 on; location / {{ {allow} proxy_http_version 2; proxy_pass http://b; }} }} }}", log.display());
                    let config = Arc::new(crate::conf::build(&crate::config::parse(&http, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                    assert_eq!(config.servers[0].locations[0].level.short.is_some(), !usual);
                    let lines = || std::fs::read_to_string(&log).unwrap();
                    let writing = || crate::shm::own(crate::shm::Stat::Writing);
                    let free = writing();
                    crate::http::short::PASSED.set((0, 0));
                    let (ours, mut client) = tokio::io::duplex(1 << 18);
                    let opening = [PREFACE, &framed(SETTINGS, 0, 0, &[&[0, 4][..], &size.to_be_bytes()].concat())].concat();
                    let task = crate::clock::spawn_local(serve(config.clone(), Stream::Pipe(ours.into()), opening, (addr, addr, ("192.0.2.7:9".parse().unwrap(), 5), None), None));
                    let got = RefCell::new(Vec::new());
                    let body = async {
                        let ends = || frames_in(&got.borrow()).iter().filter(|f| f.2 > 0 && f.1 & END_STREAM != 0 && f.0 < 2).count();
                        let data = |sid| frames_in(&got.borrow()).iter().filter(|f| f.2 == sid && f.0 == DATA).map(|f| f.3.len()).sum::<usize>();
                        for step in steps {
                            match *step {
                                Get(sid, path) => client.write_all(&get(sid, path)).await.unwrap(),
                                Many(first, n) => client.write_all(&(0..n).flat_map(|i| get(first + 2 * i, &format!("/many/{i}/{n}"))).collect::<Vec<_>>()).await.unwrap(),
                                Window(sid, more) => client.write_all(&framed(WINDOW_UPDATE, 0, sid, &more.to_be_bytes())).await.unwrap(),
                                Reset(sid) => client.write_all(&framed(RST_STREAM, 0, sid, &8u32.to_be_bytes())).await.unwrap(),
                                Asked(n) => while asked.get() < n { pause().await; },
                                Data(sid, n) => {
                                    while data(sid) < n { let mut more = Vec::new(); assert!(client.read_buf(&mut more).await.unwrap() > 0); got.borrow_mut().extend(more); }
                                    let mut more = Vec::new();
                                    let _ = tokio::time::timeout(Duration::from_millis(20), client.read_buf(&mut more)).await;
                                    got.borrow_mut().extend(more);
                                    assert_eq!(data(sid), n, "{told}");
                                }
                                Done(ended, logged) => {
                                    while ends() < ended { let mut more = Vec::new(); assert!(client.read_buf(&mut more).await.unwrap() > 0); got.borrow_mut().extend(more); }
                                    while lines().lines().count() < logged || writing() != free { pause().await; }
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    };
                    let over = tokio::time::timeout(Duration::from_secs(5), body).await;
                    assert!(over.is_ok(), "{told}: asked {} {} {:?}", asked.get(), lines(), frames_in(&got.borrow()).iter().map(|f| (f.0, f.1, f.2, f.3.len())).collect::<Vec<_>>());
                    let passed = crate::http::short::PASSED.get();
                    assert_eq!(passed, if usual { (0, 0) } else { *passes }, "{told}");
                    assert_eq!(opened.get(), *conns, "{told}");
                    let (mut log, mut frames) = (lines().lines().map(str::to_string).collect::<Vec<_>>(), heard.borrow().clone());
                    if *name == "32 at once" { log.sort(); frames.sort(); }
                    let mut shown: Vec<_> = frames_in(&got.borrow()).into_iter().filter(|f| f.2 > 0).map(|f| match f.0 {
                        HEADERS => (f.2, f.0, f.1, block_fields(&f.3).into_iter().filter(|f| f.0 != b"date").collect(), Vec::new()),
                        _ => (f.2, f.0, f.1, Vec::new(), f.3),
                    }).collect();
                    shown.sort_by_key(|f| f.0);
                    drop(client);
                    task.await.unwrap();
                    accepts.abort();
                    all.push((shown, log, frames));
                }
                let (short, usual) = (all.pop().unwrap(), all.pop().unwrap());
                assert_eq!(short.1, usual.1, "{name}");
                assert_eq!(short.2, usual.2, "{name}");
                assert_eq!(short.0, usual.0, "{name}");
            }
        });
        std::fs::remove_file(&log).unwrap();
    }

    #[test]
    fn a_file_and_its_log_line_are_the_same_on_the_short_and_the_usual_path() {
        let (_busy, _stopped) = (serving_on(), crate::clock::stop());
        let dir = std::env::temp_dir().join(format!("twinx-h2-files-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("dir")).unwrap();
        for (name, len) in [("empty", 0), ("a.html", 5), ("b", PIPE), ("c", PIPE + 1), ("moved.css", 9), ("dir/index.html", 6)] { std::fs::write(dir.join(name), vec![b'x'; len]).unwrap(); }
        crate::stream::block_on(async {
            let addr: SocketAddr = "0.0.0.0:80".parse().unwrap();
            let text = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
            let get = |sid, method: &str, path: &str| framed(HEADERS, END_HEADERS | END_STREAM, sid, &[&[0x86, 2][..], &text(method), &[4], &text(path), &[1], &text("h:81"), &[0x0f, 36], &text(" http://r/\"")].concat());
            let served = async |usual: bool, lines: &str, sent: Vec<u8>| {
                let log = dir.join("log");
                let _ = std::fs::remove_file(&log);
                let usual = if usual { "allow all;" } else { "" };
                let http = format!("events {{ }} http {{ log_format f '$request $uri $status $bytes_sent $body_bytes_sent $request_length $connection_requests $host $http_referer $http_user_agent $http_host $server_protocol $scheme $server_name $server_port $http_x_forwarded_for $upstream_addr'; access_log {0}/log f; error_log {0}/errors; server {{ listen 80; http2 on; root {0}; location / {{ {usual} {lines} }} location /t {{ {usual} return 404 fixed; }} location = /moved.css {{ {usual} expires modified -1h; add_header X-M 1; http2_chunk_size 1k; }} location /full/ {{ {usual} access_log /dev/full; alias {0}/; }} }} }}", dir.display());
                let config = Arc::new(crate::conf::build(&crate::config::parse(&http, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                assert_eq!(config.servers[0].locations.iter().any(|l| l.level.short.is_some()), usual.is_empty());
                let (ours, mut client) = tokio::io::duplex(1 << 18);
                client.write_all(&[PREFACE, &framed(SETTINGS, 0, 0, &[]), &sent].concat()).await.unwrap();
                let mut served = Box::pin(serve(config, Stream::Pipe(ours.into()), Vec::new(), (addr, addr, (addr, 0), None), None));
                let mut got = Vec::new();
                for _ in 0..9 {
                    let _ = crate::stream::at_once(&mut served).await;
                    while let Some(Ok(1..)) = crate::stream::at_once(client.read_buf(&mut got)).await {}
                    tokio::task::yield_now().await;
                }
                let answers: Vec<_> = frames_in(&got).iter().skip(3).map(|f| {
                    if f.0 != HEADERS { return (f.0, f.1, f.2, Vec::new(), f.3.clone()) }
                    let mut table = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
                    let fields = table.decode(&f.3, f.3.len(), (4, 8192)).unwrap();
                    (f.0, f.1, f.2, fields.into_iter().filter(|f| f.0 != b"date").collect(), Vec::new())
                }).collect();
                (answers, std::fs::read_to_string(log).unwrap_or_default())
            };
            let window = |size: u32| framed(SETTINGS, 0, 0, &[&[0, 4][..], &size.to_be_bytes()].concat());
            for lines in ["", "etag off; server_tokens off; add_header X-A 1; keepalive_timeout 5 9;", "open_file_cache max=9; http2_chunk_size 1k; sendfile on;", "expires max; add_header Cache-Control public;", "expires epoch;", "expires modified -1h;", "try_files $uri $uri/ /a.html =404;", "try_files $uri /moved.css;"] {
                for (sent, logged) in [
                    (["/empty", "/a.html?a=1", "/b", "/none", "/dir", "/t", "/dir/?a=1"].iter().enumerate().flat_map(|(i, path)| get(2 * i as u32 + 1, "GET", path)).collect(), 7),
                    ([get(1, "HEAD", "/a.html"), get(3, "HEAD", "/t"), get(5, "GET", "/c")].concat(), 3),
                    ([window(3), get(1, "GET", "/a.html")].concat(), 1),
                    ([get(1, "GET", "/a.html"), framed(RST_STREAM, 0, 1, &8u32.to_be_bytes())].concat(), 0),
                ] {
                    let quick = if logged < 7 { logged.min(1) } else if lines.contains("moved") { 7 } else if lines.contains("$uri/ ") { 6 } else { 5 };
                    let mut tries = 0;
                    let (short, usual) = loop {
                        let second = crate::clock::seconds();
                        crate::http::short::TRIED.set(0);
                        QUICK.set(0);
                        let short = served(false, lines, sent.clone()).await;
                        assert_eq!(QUICK.take(), quick, "{lines} {logged}");
                        let tried = crate::http::short::TRIED.take();
                        assert_eq!(tried > 0, lines.contains("try_files") && logged > 0 || logged == 7, "{lines}");
                        if lines.contains("$uri/ ") && logged == 7 { assert_eq!(tried, 5, "{lines}") }
                        let usual = served(true, lines, sent.clone()).await;
                        assert_eq!((crate::http::short::TRIED.take(), QUICK.take()), (0, 0), "{lines}");
                        tries += 1;
                        if short == usual || crate::clock::seconds() == second || tries == 9 { break (short, usual) }
                    };
                    assert_eq!(short, usual, "{lines}");
                    assert_eq!(short.1.contains(" HTTP/2.0 /moved.css 200 "), lines.contains("moved") && logged == 7, "{lines}");
                    assert_eq!(short.1.contains("GET /dir/?a=1 HTTP/2.0 /dir/index.html 200 "), !lines.contains("moved") && logged == 7, "{lines}");
                    assert_eq!(short.1.lines().count(), logged, "{lines} {}", short.1);
                }
            }
            let mut told = Vec::new();
            for usual in [false, true] {
                let _ = std::fs::remove_file(dir.join("errors"));
                served(usual, "", get(1, "GET", "/full/a.html")).await;
                told.push(std::fs::read_to_string(dir.join("errors")).unwrap().split_once("[alert]").unwrap().1.to_string());
            }
            assert!(told[0].contains("request: \"GET /full/a.html HTTP/2.0\", host: \"h:81\""), "{}", told[0]);
            assert_eq!(told[0], told[1]);
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn small_answers_come_in_one_write() {
        let _busy = serving_on();
        let length = LENGTH.replace("30000", "4");
        for (answer, directives, want) in [
            (format!("{length}abcd"), "", vec![OK4, "abcd|"]),
            (format!("{CHUNKED}4\r\nabcd\r\n0\r\n\r\n"), "", vec![OK, "abcd|"]),
            (format!("{CHUNKED}0\r\n\r\n"), "", vec![OK, "|"]),
            (LENGTH.replace("30000", "0"), "", vec![":status: 200;content-length: 0;|"]),
            (format!("{length}abcd"), "add_trailer X 1;", vec![OK4, "abcd", "x: 1;|"]),
            ("HTTP/1.1 304 Not Modified\r\n\r\n".into(), "", vec![":status: 304;|"]),
        ] {
            let (addr, _count) = plays(&vec![(0, answer.clone().into_bytes())], false);
            crate::stream::block_on(async {
                let mut c = Client::new(&passing(addr, directives), 1 << 20).await;
                c.get(1, "GET").await;
                let frames = c.next().await;
                let text: Vec<_> = frames.iter().map(|f| format!("{}{}", if f.0 == HEADERS { fields_of(&f.3) } else { String::from_utf8_lossy(&f.3).into_owned() }, if f.1 & END_STREAM != 0 { "|" } else { "" })).collect();
                assert_eq!(text, want, "{answer}");
                c.close().await;
            });
        }
        let all = got(&vec![(0, length.into_bytes())], false, "", "HEAD");
        assert!(all.len() == 1 && all[0].1.ends_with('|'), "{all:?}");
        for (head, method, want) in [("204 No Content", "GET", ":status: 204;|"), ("204 No Content\r\nContent-Length: 5", "GET", ":status: 204;|"), ("304 Not Modified\r\nContent-Length: 5", "GET", ":status: 304;content-length: 5;|"), ("200 OK\r\nContent-Length: 5", "HEAD", ":status: 200;content-length: 5;|"), ("200 OK", "HEAD", ":status: 200;|")] {
            let all = got(&vec![(0, format!("HTTP/1.1 {head}\r\n\r\n").into_bytes())], false, "", method);
            assert_eq!(texts(&all), [want], "{head}");
        }
    }

    #[test]
    fn answers_changed_by_gzip_arrive_as_they_come() {
        let _busy = serving_on();
        let log = log_path("h2-coded");
        let (a, b) = ("a".repeat(50), "b".repeat(50));
        let gz = member(&[&a, &b]);
        let bad = [&gz[1][..gz[1].len() - 8], b"12345678"].concat();
        let length = |n: usize| with_length(n, GZ);
        let (whole, half, with_bad) = (length(gz.concat().len()), length(gz[0].len() + 1), length(gz[0].len() + bad.len()));
        let end = format!("{b}|");
        for (head, pieces, closes, directives, want) in [
            (&whole, gz.clone(), false, "gunzip on; proxy_buffering off;", vec![OK, &a, &end]),
            (&length(30000), vec![gz[0].clone(), Vec::new()], true, "gunzip on; proxy_buffering off;", vec![OK, &a, "reset 2"]),
            (&half, vec![gz[0].clone(), gz[1][..1].to_vec()], false, "gunzip on; proxy_buffering off;", vec![OK, &a, "reset 2"]),
            (&with_bad, vec![gz[0].clone(), bad.clone()], false, "gunzip on; proxy_buffering off;", vec![OK, &a, "reset 2"]),
            (&with_bad, vec![[&gz[0][..], &bad].concat()], false, "gunzip on;", vec![OK, "reset 2"]),
            (&length(5), vec![gz[0][..5].to_vec()], false, "gunzip on;", vec![OK, "reset 2"]),
        ] {
            let all = got(&pieces_after(head, &pieces), closes, &format!("{directives} access_log {} f;", log.display()), "GET");
            let mut texts = texts(&all);
            let last = format!("{}|", texts[texts.len() - 2]);
            if texts.last() == Some(&"|") { texts.truncate(texts.len() - 2); texts.push(&last); }
            assert_eq!(texts, want, "{directives} {pieces:?}");
            let body: usize = want.iter().map(|w| w.trim_end_matches('|').len()).filter(|n| *n == 50).sum();
            let line = logged(&log);
            assert!(line.starts_with(&format!("200 {body} ")), "{line}");
        }
        let (addr, _count) = plays(&pieces_after(&with_length(100, ""), &[Vec::new(), a.clone().into_bytes(), b.clone().into_bytes()]), false);
        crate::stream::block_on(async {
            let mut c = Client::new(&passing(addr, &format!("gzip on; proxy_buffering off; access_log {} f;", log.display())), 1 << 20).await;
            let block = [&[0x82, 0x86, 0x84, 0x41, 0x01, b'h', 0x00, 15][..], b"accept-encoding", &[4], b"gzip"].concat();
            c.send(&[framed(HEADERS, END_HEADERS | END_STREAM, 1, &block)]).await;
            let (mut body, mut parts, mut ended) = (Vec::new(), Vec::new(), false);
            while !ended {
                for (kind, flags, _, payload) in c.next().await {
                    if kind == HEADERS { assert_eq!(fields_of(&payload), ":status: 200;content-encoding: gzip;"); }
                    if kind == DATA && !payload.is_empty() {
                        body.extend(payload);
                        let mut plain = Vec::with_capacity(1 << 10);
                        flate2::Decompress::new(false).decompress_vec(&body[10..], &mut plain, flate2::FlushDecompress::None).unwrap();
                        parts.push(String::from_utf8(plain).unwrap());
                    }
                    ended |= flags & END_STREAM != 0;
                }
            }
            parts.dedup();
            assert_eq!(parts, [String::new(), a.clone(), format!("{a}{b}")]);
            c.close().await;
            let line = logged(&log);
            assert!(line.starts_with(&format!("200 {} ", body.len())), "{line}");
        });
    }

    #[test]
    fn answers_cut_off_or_malformed_are_reset() {
        let _busy = serving_on();
        let (long, reset) = (":status: 200;content-length: 30000;", "reset 2");
        at_once([
            (LENGTH, &["ab", "cd", ""][..], true, "", vec![long, "abcd", reset]),
            (LENGTH, &["ab", "cd", ""], true, "proxy_buffering off;", vec![long, "ab", "cd", reset]),
            (LENGTH, &["ab"], true, "", vec![long, "ab", reset]),
            (LENGTH, &["", ""], true, "", vec![long, reset]),
            (CHUNKED, &["2\r\nab\r\n", "3\r\ncd", ""], true, "", vec![OK, "ab", "cd", reset]),
            (CHUNKED, &["2\r\nab\r\n", "0\r\n", ""], true, "", vec![OK, "ab", reset]),
            (CHUNKED, &["", ""], true, "", vec![OK, reset]),
            (CHUNKED, &["2\r\nab\r\n", ""], true, "add_trailer X 1;", vec![OK, "ab", reset]),
            (DELIMITED, &["ab", "cd"], false, "proxy_read_timeout 1s;", vec![OK, reset]),
            (DELIMITED, &["ab", "cd"], false, "proxy_buffering off; proxy_read_timeout 1s;", vec![OK, "ab", "cd", reset]),
            (CHUNKED, &["2\r\nab\r\n", "zz\r\nz"], false, "", vec![OK, "ab", reset]),
            (CHUNKED, &["2\r\nab\r\n", "2\r\ncd\r\nzz"], false, "", vec![OK, "ab", reset]),
            (CHUNKED, &["2\r\nab\r\nzz"], false, "", vec![reset]),
        ], |(head, pieces, closes, directives, want)| {
            let all = got(&after_head(head, pieces, 60), closes, directives, "GET");
            assert_eq!(texts(&all), want, "{head} {pieces:?}");
        });
    }

    #[test]
    fn trailers_of_servers_come_after_their_length() {
        let _busy = serving_on();
        let head = framed(HEADERS, END_HEADERS, 1, &header_block(200, &[(b"Content-Length".to_vec(), b"4".to_vec())], false));
        let mut block = Vec::new();
        literals(&mut block, [(b"x-t".to_vec(), b"1".to_vec())].iter());
        let trailer = framed(HEADERS, END_HEADERS | END_STREAM, 1, &block);
        for (last, want) in [(vec![framed(DATA, 0, 1, b"cd"), trailer], vec![OK4, "ab", "cd", "x-t: 1;|"]), (vec![framed(DATA, END_STREAM, 1, b"cd")], vec![OK4, "ab", "cd|"])] {
            let (seen, sees) = std::sync::mpsc::channel();
            let (addr, _came) = sends_after(&[[&head[..], &framed(DATA, 0, 1, b"ab")].concat(), last.concat()], false, move || for _ in 0..2 { let _ = sees.recv_timeout(Duration::from_secs(10)); });
            crate::stream::block_on(async {
                let mut c = Client::new(&passing(addr, "proxy_http_version 2; proxy_pass_trailers on;"), 1 << 20).await;
                c.get(1, "GET").await;
                let all = c.all_telling(1, || { let _ = seen.send(()); }).await;
                assert_eq!(texts(&all).join(" ").replace(" |", "|"), want.join(" "));
                c.close().await;
            });
        }
    }

    #[test]
    fn large_answers_come_byte_for_byte_through_small_windows() {
        let _busy = serving_on();
        let data: Vec<u8> = (0..5usize << 20).map(|i| (i * 7 + i / 251) as u8).collect();
        let chunks: Vec<u8> = data.chunks(50_000).flat_map(|d| [format!("{:x}\r\n", d.len()).as_bytes(), d, b"\r\n"].concat()).chain(*b"0\r\n\r\n").collect();
        let length = LENGTH.replace("30000", &data.len().to_string());
        for (answer, closes) in [([length.as_bytes(), &data].concat(), false), ([CHUNKED.as_bytes(), &chunks].concat(), false), ([DELIMITED.as_bytes(), &data].concat(), true)] {
            let (addr, _count) = plays(&vec![(0, answer)], closes);
            crate::stream::block_on(async {
                let mut c = Client::new(&passing(addr, ""), 5000).await;
                c.gives = true;
                c.get(1, "GET").await;
                let (mut body, mut ended) = (Vec::new(), false);
                while !ended {
                    for (kind, flags, _, payload) in c.next().await {
                        assert!(kind == HEADERS || kind == DATA && payload.len() <= 5000);
                        if kind == DATA { body.extend(payload); }
                        ended |= flags & END_STREAM != 0;
                    }
                }
                assert!(body == data);
                c.close().await;
            });
        }
    }

    #[test]
    fn a_stream_without_window_holds_its_server_back_and_no_other() {
        let _busy = serving_on();
        let log = log_path("held");
        let size = 8 << 20;
        let (addr, count) = plays(&vec![(0, [LENGTH.replace("30000", &size.to_string()).as_bytes(), &vec![b'x'; size]].concat())], false);
        crate::stream::block_on(async {
            let mut c = Client::new(&passing(addr, &format!("proxy_max_temp_file_size 0; access_log {} f;", log.display())), 20000).await;
            c.send(&[framed(WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes())]).await;
            c.get(1, "GET").await;
            c.get(3, "GET").await;
            let mut came = [0, 0];
            while came[1] < size {
                for (kind, _, sid, payload) in c.next().await {
                    if kind != DATA { continue }
                    came[sid as usize / 2] += payload.len();
                    if sid == 3 { c.send(&[framed(WINDOW_UPDATE, 0, 3, &(payload.len() as u32).to_be_bytes())]).await; }
                }
            }
            assert_eq!(came[0], 20000);
            c.send(&[framed(WINDOW_UPDATE, 0, 1, &5000u32.to_be_bytes())]).await;
            while came[0] < 25000 { came[0] += c.next().await.iter().map(|f| f.3.len()).sum::<usize>(); }
            c.send(&[framed(RST_STREAM, 0, 1, &[0, 0, 0, 8])]).await;
            let started = Instant::now();
            while count.lock().unwrap()[1] == 0 { assert!(started.elapsed() < Duration::from_secs(1)); tokio::time::sleep(Duration::from_millis(5)).await; }
            c.close().await;
        });
        let text = logged(&log);
        let lines: Vec<Vec<usize>> = text.lines().map(|l| l.split(' ').take(6).map(|n| n.parse().unwrap()).collect()).collect();
        assert!(lines.len() == 2 && lines[0][1] == size && lines[0][4] == size, "{text}");
        assert!((25000..250_000).contains(&lines[1][1]) && lines[1][4] < 250_000, "{text}");
    }

    #[test]
    fn files_come_piece_by_piece() {
        let _busy = serving_on();
        let dir = files("h2");
        let http = format!("http2 on; {}", serves_files(&dir, "location / { index f; }"));
        let asks = |window| Client::new_by(&http, window);
        let body = |all: &[(u128, String)]| all[1..].iter().map(|f| f.1.trim_end_matches('|')).collect::<String>();
        for n in [0, 32767, 32768, 32769, 65536, 65537, 102_400, 1_000_000] {
            let data = letters(n);
            std::fs::write(dir.join("f"), &data).unwrap();
            for window in [1 << 21, 30_000] {
                crate::stream::block_on(async {
                    let mut c = asks(window).await;
                    c.gives = true;
                    for (sid, method) in [(1, "GET"), (3, "HEAD"), (5, "GET")] {
                        c.get(sid, method).await;
                        let all = c.all(sid).await;
                        assert!(all[0].1.contains(&format!("content-length: {n};")) && all.last().unwrap().1.ends_with('|'), "{n} {}", all[0].1);
                        assert!(body(&all).as_bytes() == if method == "GET" { &data[..] } else { b"" }, "{n} {window} {method}");
                    }
                    c.close().await;
                });
            }
        }
        std::fs::write(dir.join("f"), letters(4 << 20)).unwrap();
        crate::stream::block_on(async {
            let mut c = asks(0).await;
            c.get(1, "GET").await;
            assert!(c.next().await[0].0 == HEADERS);
            c.get(3, "HEAD").await;
            assert!(c.all(3).await.len() == 1);
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::File::options().write(true).open(dir.join("f")).unwrap().set_len(1 << 20).unwrap();
            c.gives = true;
            c.send(&[framed(WINDOW_UPDATE, 0, 1, &(1u32 << 20).to_be_bytes())]).await;
            let all: String = c.all(1).await.into_iter().map(|f| f.1).collect();
            assert!(all.ends_with("reset 2") && (1 << 20) - 32768 - 65535 <= all.len() && all.len() <= (1 << 20) + 7, "{}", all.len());
            c.close().await;
        });
        crate::stream::block_on(async {
            let mut c = asks(1 << 20).await;
            c.get(1, "GET").await;
            c.get(3, "GET").await;
            let mut came = [0, 0];
            while came[0] + came[1] < 65535 {
                for (_, _, sid, payload) in c.next().await.into_iter().filter(|f| f.0 == DATA) { came[sid as usize / 2] += payload.len(); }
            }
            assert_eq!(came, [65535, 0]);
            c.close().await;
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_client_that_takes_nothing_for_send_timeout_loses_its_connection() {
        let _busy = serving_on();
        let dir = files("h2-send");
        std::fs::write(dir.join("f"), letters(32 << 20)).unwrap();
        let http = format!("http2 on; send_timeout 1s; {}", serves_files(&dir, "location / { index f; }"));
        crate::stream::block_on(async {
            let mut c = Client::new_by(&http, 1 << 30).await;
            c.send(&[framed(WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes())]).await;
            c.get(1, "GET").await;
            let started = Instant::now();
            within(Some(Duration::from_secs(10)), &mut c.task).await.expect("still served").unwrap();
            assert!(started.elapsed() >= Duration::from_secs(1), "{:?}", started.elapsed());
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exchanges_end_when_their_streams_go_away() {
        let _busy = serving_on();
        let log = log_path("away");
        let length = LENGTH.replace("30000", "60000000");
        let big = "x".repeat(8 << 20);
        for closes in [false, true] {
            for (pieces, directives, window, reads, status) in [
                (vec![(0, b"HTTP/1.1 200 OK\r\n".to_vec())], "", 1 << 20, 0, "499"),
                (vec![(0, length.clone().into_bytes())], "", 1 << 20, 0, "200"),
                (after_head(&length, &["ab"], 0), "", 1 << 20, 1, "200"),
                (after_head(CHUNKED, &["2\r\nab\r\n"], 0), "", 1 << 20, 1, "200"),
                (after_head(&length, &["ab", &"x".repeat(5000)], 0), "limit_rate 500;", 1 << 20, 1, "200"),
                (after_head(&length, &["ab", &big], 0), "", 1, 1, "200"),
            ] {
                let (addr, count) = plays(&pieces, false);
                crate::stream::block_on(async {
                    let mut c = Client::new(&passing(addr, &format!("{directives} access_log {} f;", log.display())), window).await;
                    c.get(1, "GET").await;
                    if reads == 0 {
                        let asked = Instant::now();
                        while count.lock().unwrap()[2] == 0 { assert!(asked.elapsed() < Duration::from_secs(8), "{pieces:.0?}"); tokio::time::sleep(Duration::from_millis(1)).await; }
                        for _ in 0..32 { tokio::task::yield_now().await; }
                    } else { assert!(!c.next().await.is_empty()); }
                    assert_eq!(count.lock().unwrap()[1], 0);
                    let mut left = None;
                    if closes { c.close().await; } else { c.send(&[framed(RST_STREAM, 0, 1, &[0, 0, 0, 8])]).await; left = Some(c); }
                    let started = Instant::now();
                    while count.lock().unwrap()[1] == 0 { assert!(started.elapsed() < Duration::from_secs(1), "{pieces:.0?}"); tokio::time::sleep(Duration::from_millis(1)).await; }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let text = logged(&log);
                    assert!(text.starts_with(&format!("{status} ")) && text.lines().count() == 1, "{text}");
                    if let Some(mut c) = left {
                        c.send(&[framed(PING, 0, 0, b"12345678")]).await;
                        let mut answered = false;
                        while !answered { assert!(c.s.read_buf(&mut c.buf).await.unwrap() > 0); answered = frames_in(&c.buf).iter().any(|f| f.0 == PING); }
                        c.close().await;
                    }
                });
            }
        }
    }

    #[test]
    fn answers_are_paced_and_logged_without_their_chunks() {
        let _busy = serving_on();
        let log = log_path("streams");
        let (length, data) = (LENGTH.replace("30000", "5000"), "x".repeat(2500));
        let to_log = format!("access_log {} f;", log.display());
        let chunk = format!("9c4\r\n{data}\r\n");
        let (whole, chunks) = ([data.as_str(), &data], [chunk.as_str(), &chunk, "0\r\n\r\n"]);
        let answers = [(length.as_str(), &whole[..], &[1][..]), (CHUNKED, &chunks, &[2, 2])];
        at_once(answers.into_iter().flat_map(|a| ["limit_rate 2000;", "limit_rate 2000; proxy_limit_rate 1m;"].map(|d| (a, d))), |((head, parts, waits), directives)| {
            let mut sent = 0;
            for (ms, seconds, text) in got_as_seen(head, parts, waits, &format!("{directives} {to_log}")).into_iter().skip(1) {
                assert!(ms >= sent * 1000 / 2000, "{directives} {sent} bytes were sent before {ms} ms");
                sent += text.trim_end_matches('|').len();
                assert!(sent <= 2000 * (seconds as usize + 1), "{directives} {sent} bytes came within {seconds} turns of the second");
            }
            assert_eq!(sent, 5000, "{directives}");
        });
        let _ = logged(&log);
        let body = |text: &str| text.split(' ').take(3).map(|n| n.parse::<usize>().unwrap()).collect::<Vec<_>>();
        let mut bytes = Vec::new();
        for (head, pieces, wait, directives, data) in [
            (length.replace("5000", "4"), &["ab", "cd"][..], 1, "", 4), (CHUNKED.to_string(), &["2\r\nab\r\n", "2\r\ncd\r\n0\r\n\r\n"], 2, "", 4),
            (CHUNKED.to_string(), &["4\r\nabcd\r\n0\r\n\r\n"], 0, "", 4), (length.replace("5000", "4"), &["ab", "cd"], 1, "add_trailer Xyz 123;", 4),
            (CHUNKED.to_string(), &["2\r\nab\r\n", "zz\r\nz"], 2, "", 2),
        ] {
            got_as_seen(&head, pieces, &[wait], &format!("{directives} {to_log}"));
            let line = body(&logged(&log));
            assert_eq!(line[..2], [200, data], "{head} {pieces:?}");
            bytes.push(line[2] - line[1]);
        }
        let content_length = "Content-Length: 4\r\n".len();
        assert_eq!(bytes[1..], [bytes[0] - content_length, bytes[0] - content_length, bytes[0] + "Xyz: 123\r\n".len(), bytes[0] - content_length]);
    }

    #[test]
    fn trailers_come_after_the_body() {
        let sent = |out: &[u8]| { let mut at = 0; std::iter::from_fn(|| { let len = u32::from_be_bytes([0, *out.get(at)?, out[at + 1], out[at + 2]]) as usize; let f = (out[at + 3], out[at + 4]); at += 9 + len; Some(f) }).collect::<Vec<_>>() };
        let trailer = |value: &[u8]| Some(vec![(b"X".to_vec(), value.to_vec())]);
        for (body, trailers, want) in [
            (&b"ab"[..], trailer(b"1"), vec![(HEADERS, END_HEADERS), (DATA, 0), (HEADERS, END_HEADERS | END_STREAM)]),
            (b"", trailer(b"1"), vec![(HEADERS, END_HEADERS), (HEADERS, END_HEADERS | END_STREAM)]),
            (b"", trailer(&[b'x'; 20000]), vec![(HEADERS, END_HEADERS), (HEADERS, END_STREAM), (CONTINUATION, END_HEADERS)]),
            (b"ab", Some(Vec::new()), vec![(HEADERS, END_HEADERS), (DATA, END_STREAM)]),
            (b"", Some(Vec::new()), vec![(HEADERS, END_HEADERS), (DATA, END_STREAM)]),
            (b"", None, vec![(HEADERS, END_HEADERS | END_STREAM)]),
        ] {
            let mut c = connection();
            c.streams.insert(1, Open { send: 65535, ended: true, chunk: 8192, ..Open::default() });
            let (chunked, trailers) = (trailers.is_some(), trailers.unwrap_or_default());
            c.answer(1, Part { hints: Vec::new(), head: Some((header_block(200, &[], false), chunked)), data: body.to_vec(), ended: Some(Ended::Whole(trailers)), plain: None, more: false });
            c.send_data();
            assert_eq!((sent(&c.out), c.streams.is_empty()), (want, true), "{body:?}");
        }
    }

    fn connection() -> Connection {
        let table = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
        Connection { out: Vec::new(), laid: Laid::default(), streams: BTreeMap::new(), ready: Vec::new(), bad: Vec::new(), block: None, partial: None, last_sid: 0, table, tree: Priorities::new(), limits: (4, 8192), send: 65535, window: 65535, frame_size: 16384, recv: MAX_WINDOW, table_update: false, started: Instant::now(), requests: 0, goaway: false, keepalive: (2, Duration::from_secs(75), Duration::from_secs(3600)), priorities: CONCURRENT.max(100), refused: 0, concurrent: CONCURRENT, chunk: 8192, dropped: None, send_timeout: None, preread: PREREAD, acked: true, paused: false, skipping: 0, received: 0, payload: 0, untold: Vec::new(), owed: BTreeSet::new(), gathers: Vec::new(), shorts: None, budget: 0, goes_on: false, answers: Vec::new(), unwritten: 0, overrun: false }
    }

    fn parents(t: &Priorities, sids: &[u32]) -> Vec<Option<u32>> {
        sids.iter().map(|sid| t.nodes.get(sid).and_then(|n| n.parent)).collect()
    }

    #[test]
    fn priorities() {
        let mut t = Priorities::new();
        t.open(3, None);
        t.open(1, Some((3, 16)));
        t.open(5, Some((0, 256)));
        assert_eq!((t.rank(1), t.rank(3), t.rank(5)), ((2, -1.0 / 256.0), (1, -1.0 / 16.0), (1, -1.0)));
        t.prioritize(3, 1, 16);
        assert_eq!(parents(&t, &[1, 3]), [Some(0), Some(1)]);
        assert_eq!((t.rank(1), t.rank(3)), ((1, -1.0 / 16.0), (2, -1.0 / 256.0)));
        t.open(7, Some((1 << 31, 16)));
        assert_eq!(parents(&t, &[1, 5, 7]), [Some(7), Some(7), Some(0)]);
        assert_eq!((t.rank(1), t.rank(3).0, t.rank(5)), ((2, -1.0 / 256.0), 3, (2, -1.0 / 16.0)));
        t.open(9, Some((11 | 1 << 31, 16)));
        assert_eq!(parents(&t, &[7, 9]), [Some(0), Some(0)]);
        t.prioritize(7, 3 | 1 << 31, 256);
        assert_eq!(parents(&t, &[1, 3, 5, 7]), [Some(7), Some(0), Some(7), Some(3)]);
        assert_eq!((t.rank(3), t.rank(7), t.rank(1)), ((1, -1.0 / 16.0), (2, -1.0 / 16.0), (3, -1.0 / 256.0)));
    }

    #[test]
    fn priorities_of_finished_streams_are_forgotten() {
        let mut c = connection();
        c.keepalive.0 = u64::MAX;
        for sid in (1..20_000).step_by(2) {
            assert_eq!(c.frame(HEADERS, END_HEADERS | END_STREAM, sid, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']), Ok(()));
            assert!(c.tree.nodes[&sid].closed.is_none());
            if sid > 8 { assert_eq!(c.frame(RST_STREAM, 0, sid - 8, &[0; 4]), Ok(())); }
            assert!(c.tree.nodes.len() <= CLOSED_NODES + 6 && c.tree.closed.len() <= CLOSED_NODES);
        }
        assert_eq!(c.tree.nodes[&0].children.len(), c.tree.nodes.len() - 1);
        for sid in (20_001..20_201).step_by(2) { c.tree.prioritize(sid, sid - 2, 16); }
        assert!(c.tree.nodes.len() <= CLOSED_NODES + 6);
    }

    #[test]
    fn refused_streams_take_no_priority() {
        let mut c = connection();
        c.concurrent = 0;
        assert_eq!(c.frame(HEADERS, END_HEADERS | END_STREAM, 1, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']), Ok(()));
        assert!(!c.tree.nodes.contains_key(&1));
    }

    #[test]
    fn streams_depend_on_closed_ones_until_these_are_forgotten() {
        let mut t = Priorities::new();
        for sid in 1..=32 { t.open(sid, Some((0, 128))); t.close(sid); }
        t.open(33, Some((1, 256)));
        assert_eq!((parents(&t, &[1, 33]), t.rank(33)), (vec![None, Some(0)], (1, -1.0)));
        t.close(33);
        t.open(34, Some((3, 256)));
        assert_eq!((parents(&t, &[2, 3, 34]), t.rank(34)), (vec![None, Some(0), Some(3)], (2, -0.5)));
        t.close(34);
        for sid in 35..=64 { t.open(sid, None); t.close(sid); }
        assert_eq!(parents(&t, &[33, 3, 34]), [None, Some(0), Some(3)]);
        t.open(65, None);
        assert_eq!((parents(&t, &[3, 34]), t.rank(34)), (vec![None, Some(0)], (1, -0.5)));
    }

    #[test]
    fn children_of_a_forgotten_stream_go_to_its_parent() {
        let mut t = Priorities::new();
        t.open(1, Some((0, 128)));
        t.open(3, Some((1, 64)));
        t.open(5, Some((3, 30)));
        t.open(7, Some((3, 10)));
        t.open(9, Some((3, 1)));
        t.open(11, Some((5, 256)));
        t.close(3);
        t.forget();
        assert_eq!(parents(&t, &[3, 5, 7, 9, 11]), [None, Some(1), Some(1), Some(1), Some(5)]);
        assert_eq!([5, 7, 9].map(|sid| t.nodes[&sid].weight), [46, 15, 1]);
        assert_eq!((t.rank(5), t.rank(11)), ((2, -46.0 / 512.0), (3, -46.0 / 512.0)));
        t.close(1);
        t.forget();
        assert_eq!(parents(&t, &[5, 7, 9, 11]), [Some(0), Some(0), Some(0), Some(5)]);
        assert_eq!(t.nodes[&0].children, BTreeSet::from([5, 7, 9]));
        assert_eq!((t.nodes[&5].weight, t.rank(5), t.rank(11)), (94, (1, -94.0 / 256.0), (2, -94.0 / 256.0)));
    }

    #[test]
    fn bytes_that_carry_no_request_count_against_the_connection() {
        let mut c = connection();
        c.received = 8 << 20;
        assert!(!c.flooded());
        c.received += 8;
        assert!(c.flooded());
        assert_eq!(c.frame(HEADERS, END_HEADERS, 1, &[0x83, 0x86, 0x84, 0x41, 0x01, b'h']), Ok(()));
        assert_eq!(c.frame(DATA, 0, 1, &[0; 1000]), Ok(()));
        assert!(!c.flooded());
        assert_eq!(c.frame(77, 0, 0, &[0; 1000]), Ok(()));
        assert_eq!(c.payload, 1006);
    }

    #[test]
    fn headers_and_data_sent_count_for_the_connection() {
        let trailers = vec![(b"x-t".to_vec(), b"v".to_vec())];
        let mut c = connection();
        c.streams.insert(1, Open { send: 65535, ended: true, chunk: 300, ..Open::default() });
        let hint = header_block(103, &[(b"link".to_vec(), b"<a>".to_vec())], false);
        c.answer(1, Part { hints: vec![hint], head: Some((header_block(200, &[], false), true)), data: vec![b'x'; 1000], ended: Some(Ended::Whole(trailers)), plain: None, more: false });
        c.send_data();
        let sent: Vec<_> = frames_in(&c.out).into_iter().map(|f| (f.0, f.3.len())).collect();
        assert_eq!(sent.iter().map(|f| f.0).collect::<Vec<_>>(), [HEADERS, HEADERS, DATA, DATA, DATA, DATA, HEADERS]);
        assert_eq!(c.payload, sent.iter().map(|f| f.1 as u64).sum::<u64>());

        for (name, len, chunk) in [("sent-whole", 20000, 8192), ("sent-odd", 20000, 300)] {
            let (plain, _following, _, path) = plain_file(name, len);
            let mut c = connection();
            opened_with(&mut c, 1, plain, Open { send: 65535, ended: true, chunk, ..Open::default() });
            let before = c.payload;
            c.send_data();
            std::fs::remove_file(path).unwrap();
            let sent: Vec<_> = frames_in(&c.out).into_iter().map(|f| (f.0, f.3.len())).collect();
            assert_eq!(sent.iter().filter(|f| f.0 == DATA).map(|f| f.1).sum::<usize>(), len);
            assert_eq!(c.payload - before, sent.iter().map(|f| f.1 as u64).sum::<u64>());
        }
    }

    #[test]
    fn a_frame_of_unread_bytes_ends_the_connection_with_goaway() {
        let _busy = serving_on();
        crate::stream::block_on(async {
            let mut c = Client::new("server { location / { return 200 ok; } }", 65535).await;
            c.send(&[vec![0xff, 0xff, 0xff, 77, 0, 0, 0, 0, 0]]).await;
            let (mut r, mut w) = c.s.split();
            let writing = async {
                let zeros = vec![0; 1 << 16];
                for _ in 0..192 { if w.write_all(&zeros).await.is_err() { break } }
                std::future::pending::<()>().await
            };
            let reading = async {
                let mut buf = Vec::new();
                loop {
                    let n = r.read_buf(&mut buf).await.unwrap_or(0);
                    if let Some(f) = frames_in(&buf).into_iter().find(|f| f.0 == GOAWAY) { return Some(f.3) }
                    if n == 0 { return None }
                }
            };
            let goaway = within(Some(Duration::from_secs(10)), async { tokio::select! { () = writing => None, g = reading => g } }).await.expect("no goaway");
            assert_eq!(goaway.map(|p| p[4..8].to_vec()), Some(vec![0; 4]));
            within(Some(Duration::from_secs(5)), &mut c.task).await.expect("still served").unwrap();
        });
    }

    #[test]
    fn skipped_payloads_leave_the_buffer_as_they_come() {
        for (kind, needed) in [(77, 0), (CONTINUATION + 1, 0), (GOAWAY, 8)] {
            let mut c = connection();
            let all = [framed(kind, 0xff, 0, &[1; 100_000]), framed(kind, 0, 0, &[0; 8]), framed(PING, 0, 0, b"12345678")].concat();
            let mut buf = Vec::new();
            for (i, piece) in all[..90_000].chunks(1000).enumerate() {
                buf.extend_from_slice(piece);
                assert_eq!(c.read(&mut buf), Ok(()));
                assert_eq!((buf.len(), c.skipping), (0, 100_009 - (i + 1) * 1000));
            }
            buf.extend_from_slice(&all[90_000..]);
            assert_eq!((c.read(&mut buf), buf.len(), c.skipping), (Ok(()), 0, 0));
            assert_eq!(c.out, framed(PING, ACK, 0, b"12345678"));
            buf = framed(kind, 0, 0, &[0; 100])[..9 + needed].to_vec();
            assert_eq!((c.read(&mut buf), buf.len(), c.skipping), (Ok(()), 0, 100 - needed));
            let mut c = connection();
            buf = [framed(HEADERS, 0, 1, &[0x82]), framed(kind, 0, 1, &[0; 100])[..9].to_vec()].concat();
            assert_eq!(c.read(&mut buf), Err(PROTOCOL_ERROR));
        }
        let mut buf = framed(GOAWAY, 0, 1, &[0; 100])[..17].to_vec();
        assert_eq!(connection().read(&mut buf), Err(PROTOCOL_ERROR));
    }

    #[test]
    fn too_many_refused_streams_end_the_connection() {
        let mut c = Connection { keepalive: (1000, Duration::from_secs(75), Duration::from_secs(3600)), ..connection() };
        let get = [0x82, 0x86, 0x84, 0x41, 0x01, b'h'];
        for sid in (1..=CONCURRENT as u32 * 2).step_by(2) { assert_eq!(c.frame(HEADERS, END_HEADERS | END_STREAM, sid, &get), Ok(())); }
        let first = CONCURRENT as u32 * 2 + 1;
        for sid in (first..first + (CONCURRENT as u32 + 1) * 2).step_by(2) { assert_eq!(c.frame(HEADERS, END_HEADERS | END_STREAM, sid, &get), Ok(())); }
        assert_eq!((c.streams.len(), c.refused), (CONCURRENT, CONCURRENT + 1));
        let last = first + (CONCURRENT as u32 + 1) * 2;
        assert_eq!((c.frame(HEADERS, END_HEADERS | END_STREAM, last, &get), c.last_sid), (Err(NO_ERROR), last));
    }

    #[test]
    fn early_errors() {
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x82, 0x86]);
        buf.truncate(buf.len() - 1);
        assert_eq!(c.read(&mut buf), Ok(()));
        buf = vec![0, 0, 6, HEADERS, END_HEADERS, 0, 0, 0, 3, 0x42, 0xff, 0xff, 0xff, 0xff];
        assert_eq!((c.read(&mut buf), c.last_sid), (Err(COMPRESSION_ERROR), 3));
    }

    #[test]
    fn header_limits_before_end_headers() {
        let field = |len: usize, value: bool| { let mut f = vec![0x00, 0x03, b'x', b'-', b'a']; write_integer(&mut f, 0, 7, len); if value { f.resize(f.len() + len, b'a'); } f };
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, 0, 1, &[0x82, 0x86, 0x84]);
        frame(&mut buf, CONTINUATION, 0, 1, &field(9000, false));
        assert_eq!(c.read(&mut buf), Err(ENHANCE_YOUR_CALM));
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, 0, 1, &[0x82, 0x86, 0x84]);
        (0..4).for_each(|_| frame(&mut buf, CONTINUATION, 0, 1, &field(8000, true)));
        assert_eq!(c.read(&mut buf), Ok(()));
        frame(&mut buf, CONTINUATION, 0, 1, &field(8000, true));
        assert_eq!(c.read(&mut buf), Err(ENHANCE_YOUR_CALM));
    }

    #[test]
    fn size_updates_before_end_headers() {
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, 0, 1, &[0x82, 0x86, 0x84, 0x3f, 0xe1, 0x1f, 0x20]);
        (0..64).for_each(|_| frame(&mut buf, CONTINUATION, 0, 1, &[0x20, 0x3f, 0xe1, 0x1f].repeat(250)));
        assert_eq!(c.read(&mut buf), Ok(()));
        assert_eq!(c.block.as_ref().map(|b| b.2.len()), Some(7));
        frame(&mut buf, CONTINUATION, END_HEADERS, 1, &[0x41, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0x20]);
        assert_eq!(c.read(&mut buf), Ok(()));
        assert!(c.block.is_none() && c.streams[&1].head.is_some());
    }

    #[test]
    fn keepalive() {
        let goaway = |last: u32| { let mut f = Vec::new(); frame(&mut f, GOAWAY, 0, 0, &[last.to_be_bytes(), [0; 4]].concat()); f };
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, END_HEADERS | END_STREAM, 1, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']);
        assert_eq!((c.read(&mut buf), c.goaway), (Ok(()), false));
        frame(&mut buf, HEADERS, END_HEADERS | END_STREAM, 3, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']);
        frame(&mut buf, HEADERS, END_HEADERS | END_STREAM, 5, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']);
        assert_eq!(c.read(&mut buf), Ok(()));
        assert_eq!((c.goaway, c.last_sid, c.ready.clone(), c.streams[&3].number), (true, 3, vec![1, 3], 2));
        assert!(c.out.ends_with(&goaway(3)));
        for keepalive in [(9, Duration::ZERO, Duration::from_secs(9)), (9, Duration::from_secs(9), Duration::ZERO)] {
            let mut c = Connection { keepalive, started: Instant::now() - Duration::from_millis(1), ..connection() };
            assert_eq!(c.frame(HEADERS, END_HEADERS, 1, &[0x82]), Ok(()));
            assert_eq!(c.out, goaway(1));
        }
    }

    #[test]
    fn fields_after_a_refused_one() {
        let plain = |name: &[u8], value: &[u8]| [&[0, name.len() as u8][..], name, &[value.len() as u8], value].concat();
        let added = |name: &[u8], value: &[u8]| [&[0x40, name.len() as u8][..], name, &[value.len() as u8], value].concat();
        let decode = |block: &[u8]| { let mut dropped = false; let got = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE }.block(block, block.len(), (4, 8192), Some(&mut dropped)); (got.map(|b| b.ends.len()), dropped) };
        assert_eq!(decode(&[plain(b":method", b""), plain(b":path", b"/")].concat()), (Err(PROTOCOL_ERROR), true));
        assert_eq!(decode(&[plain(b":method", b""), added(b":path", b"/")].concat()), (Ok(2), true));
        assert_eq!(decode(&[plain(b":method", b"G"), plain(b":method", b"G"), plain(b"x", b"y")].concat()), (Ok(3), true));
        assert_eq!(decode(&[plain(b":method", b"G"), plain(b"x", b"")].concat()), (Ok(2), false));
        let mut seen = [false; 4];
        assert_eq!([drops(b":method", b"G", &mut seen), drops(b":path", b"", &mut seen), drops(b":method", b"G", &mut seen), drops(b":x", b"G", &mut seen), drops(b"a\x01", b"b", &mut seen)], [false, true, true, true, true]);
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, END_HEADERS | END_STREAM, 1, &[plain(b":method", b""), plain(b":path", b"/")].concat());
        assert_eq!(c.read(&mut buf), Err(PROTOCOL_ERROR));
        assert_eq!((c.ready.clone(), c.streams[&1].at_once, c.streams[&1].head.is_none()), (vec![1], true, true));
    }

    #[test]
    fn bodies_beyond_the_preread_size() {
        let post = [0x83, 0x86, 0x84, 0x41, 0x01, b'h'];
        let mut c = Connection { preread: 4, acked: false, ..connection() };
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, END_HEADERS | END_STREAM, 1, &post);
        frame(&mut buf, HEADERS, END_HEADERS, 3, &post);
        assert_eq!(c.read(&mut buf), Ok(()));
        assert_eq!((c.ready.clone(), c.out.ends_with(&[&3u32.to_be_bytes()[..], &REFUSED_STREAM.to_be_bytes()].concat())), (vec![1], true));
        assert_eq!(c.settings(ACK, &[]), Ok(()));
        c.out.clear();
        frame(&mut buf, HEADERS, END_HEADERS, 5, &post);
        frame(&mut buf, DATA, 0, 5, b"abc");
        frame(&mut buf, DATA, 0, 5, b"de");
        assert_eq!(c.read(&mut buf), Ok(()));
        assert_eq!((c.ready.clone(), c.streams[&5].recv, c.paused, buf.len()), (vec![1, 5], 1, true, 11));
        assert_eq!((c.read(&mut buf), c.paused, buf.len()), (Ok(()), true, 11));
        c.reading(5, Reading::Buffered, false);
        assert!(!c.out.ends_with(&FLOW_CONTROL_ERROR.to_be_bytes()));
        assert_eq!((c.read(&mut buf), c.paused, buf.len()), (Ok(()), false, 0));
        assert!(c.out.ends_with(&[&5u32.to_be_bytes()[..], &FLOW_CONTROL_ERROR.to_be_bytes()].concat()));
        let mut c = Connection { preread: 65535, acked: false, ..connection() };
        frame(&mut buf, HEADERS, END_HEADERS, 1, &post);
        assert_eq!((c.read(&mut buf), c.streams[&1].recv), (Ok(()), 65535));
    }

    #[test]
    fn bodies_that_end_before_they_are_read() {
        let open = |c: &mut Connection, late: bool| {
            let mut buf = Vec::new();
            frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x83, 0x86, 0x84, 0x41, 0x01, b'h']);
            frame(&mut buf, DATA, END_STREAM, 1, b"ab");
            if late { frame(&mut buf, DATA, END_STREAM, 1, b"c"); }
            assert_eq!(c.read(&mut buf), Ok(()));
            c.out.clear();
        };
        for late in [false, true] {
            let mut c = connection();
            open(&mut c, late);
            assert_eq!(c.streams[&1].early, Some(late));
            c.reading(1, Reading::Discarded, true);
            assert!(!c.streams[&1].ended && c.out.is_empty());
        }
        let mut c = connection();
        open(&mut c, true);
        c.reading(1, Reading::Buffered, true);
        assert!(c.streams.is_empty() && c.out.ends_with(&STREAM_CLOSED.to_be_bytes()));
        let mut c = connection();
        open(&mut c, false);
        c.reading(1, Reading::Buffered, true);
        assert!(c.streams[&1].ended && c.streams[&1].early.is_none());
    }

    #[test]
    fn declared_lengths() {
        for (data, flags) in [(&b"abc"[..], 0), (&b"a"[..], END_STREAM)] {
            let mut c = connection();
            let mut buf = Vec::new();
            frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h', 0x5c, 0x01, b'2']);
            frame(&mut buf, DATA, flags, 1, data);
            assert_eq!(c.read(&mut buf), Ok(()));
            let s = &c.streams[&1];
            assert_eq!((c.bad.clone(), s.bad, s.exchange, s.declared, s.chunked), (vec![1], true, 1, Some(2), false));
            let mut c = connection();
            c.streams.insert(1, Open { recv: PREREAD, declared: Some(2), reading: Some(Reading::Discarded), ..Open::default() });
            assert_eq!(c.data(flags, 1, data), Ok(()));
            assert!(c.bad.is_empty() && c.streams[&1].exchange == 0);
        }
    }

    #[test]
    fn passes_on_what_follows_the_whole_declared_length() {
        for (first, then, passed) in [(&b"ab"[..], &b"c"[..], vec![b"ab".to_vec(), b"c".to_vec()]), (b"a", b"bc", vec![b"a".to_vec()])] {
            let mut c = connection();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            c.streams.insert(1, Open { recv: PREREAD, declared: Some(2), body: Some(tx), ..Open::default() });
            assert_eq!(c.data(0, 1, first), Ok(()));
            c.pass();
            assert_eq!(c.data(0, 1, then), Ok(()));
            let mut got = Vec::new();
            while let Ok(part) = rx.try_recv() { got.push(part) }
            assert_eq!((got, c.bad.clone()), (passed, vec![1]));
        }
    }

    #[test]
    fn body_windows() {
        let open = |c: &mut Connection| {
            let mut buf = Vec::new();
            frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']);
            frame(&mut buf, DATA, 0, 1, &[0; 1000]);
            assert_eq!(c.read(&mut buf), Ok(()));
            c.out.clear();
        };
        let taken = |c: &mut Connection| { c.pass(); c.streams[&1].passing.take(); c.taken(1); };
        let mut c = connection();
        open(&mut c);
        c.reading(1, Reading::Buffered, true);
        assert_eq!(c.out, [&[0, 0, 4, WINDOW_UPDATE, 0, 0, 0, 0, 1][..], &((MAX_WINDOW - PREREAD) as u32).to_be_bytes()].concat());
        c.out.clear();
        taken(&mut c);
        assert!(c.out.is_empty());
        c.streams.get_mut(&1).unwrap().recv = MAX_WINDOW / 4 + 10;
        assert_eq!((c.data(0, 1, &[0; 20]), c.data(0, 1, &[0; 1 << 14])), (Ok(()), Ok(())));
        assert!(c.out.is_empty());
        taken(&mut c);
        assert_eq!(&c.out[9..], &((MAX_WINDOW - MAX_WINDOW / 4 + 10) as u32).to_be_bytes());
        c.out.clear();
        taken(&mut c);
        assert!(c.out.is_empty());
        let mut c = connection();
        open(&mut c);
        c.reading(1, Reading::Unbuffered, true);
        assert!(c.out.is_empty());
        taken(&mut c);
        assert_eq!(&c.out[9..], &1000u32.to_be_bytes());
        c.out.clear();
        assert_eq!(c.data(0, 1, &[0; 7]), Ok(()));
        assert_eq!((c.out.is_empty(), c.streams[&1].recv), (true, PREREAD - 7));
        assert_eq!(c.data(0, 1, &vec![0; PREREAD as usize]), Ok(()));
        assert!(c.streams.is_empty() && c.out.ends_with(&FLOW_CONTROL_ERROR.to_be_bytes()));
        let mut c = connection();
        open(&mut c);
        c.streams.get_mut(&1).unwrap().taker = None;
        c.reading(1, Reading::Unbuffered, true);
        c.out.clear();
        for _ in 0..3 { assert_eq!(c.data(0, 1, &[0; 7]), Ok(())); c.pass(); }
        assert!(c.out.is_empty());
        c.send_data();
        assert_eq!(&c.out[9..], &1021u32.to_be_bytes());
        c.out.clear();
        c.send_data();
        assert!(c.out.is_empty());
        let mut c = connection();
        open(&mut c);
        c.reading(1, Reading::Discarded, true);
        assert_eq!(c.data(0, 1, &[0; 7]), Ok(()));
        assert!(c.out.is_empty());
        c.answer(1, Part { hints: Vec::new(), head: Some((header_block(204, &[], false), false)), data: Vec::new(), ended: Some(Ended::Whole(Vec::new())), plain: None, more: false });
        c.send_data();
        assert!(c.out.ends_with(&[0, 0, 4, RST_STREAM, 0, 0, 0, 0, 1, 0, 0, 0, 0]) && c.streams.is_empty());
    }

    #[test]
    fn taken_parts_are_told_once_until_heard() {
        let mut c = connection();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        c.streams.insert(1, Open { recv: PREREAD, body: Some(tx), reading: Some(Reading::Unbuffered), ..Open::default() });
        let passing = c.streams[&1].passing.clone();
        let mut told = 0;
        for _ in 0..1000 {
            assert_eq!((c.data(0, 1, b"a"), c.data(0, 1, b""), c.data(PADDED, 1, &[1, 0]), c.data(0, 1, b"b")), (Ok(()), Ok(()), Ok(()), Ok(())));
            c.pass();
            assert_eq!((rx.try_recv().unwrap(), rx.try_recv().is_err()), (b"ab".to_vec(), true));
            told += usize::from(passing.take());
        }
        assert!(c.out.is_empty() && passing.pending.borrow().is_empty());
        assert_eq!((told, c.streams[&1].queued, c.streams[&1].recv), (1, 2000, PREREAD - 4000));
        c.taken(1);
        c.send_data();
        assert_eq!((c.out.len(), &c.out[9..], c.streams[&1].queued), (13, &4000u32.to_be_bytes()[..], 0));
        assert_eq!(c.data(0, 1, &[b'c'; FRAME - 1]), Ok(()));
        assert_eq!((c.data(0, 1, b"dd"), c.data(PADDED, 1, &[1, 0])), (Ok(()), Ok(())));
        assert_eq!((rx.try_recv().unwrap().len(), rx.try_recv().is_err()), (FRAME - 1, true));
        c.close(1);
        assert!(c.owed.is_empty() && rx.try_recv().unwrap() == b"dd");
    }

    #[test]
    fn buffered_body_windows_open_when_the_body_is_read() {
        let open = || {
            let mut c = connection();
            let mut buf = Vec::new();
            frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x83, 0x86, 0x84, 0x41, 0x01, b'h']);
            frame(&mut buf, DATA, 0, 1, &[0; 1000]);
            assert_eq!(c.read(&mut buf), Ok(()));
            c.out.clear();
            c.reading(1, Reading::Buffered, false);
            assert!(c.out.is_empty());
            c
        };
        let mut c = open();
        c.hold((1, 0, Told::Widen));
        assert_eq!(c.out, [&[0, 0, 4, WINDOW_UPDATE, 0, 0, 0, 0, 1][..], &((MAX_WINDOW - PREREAD) as u32).to_be_bytes()].concat());
        c.out.clear();
        c.hold((1, 0, Told::Widen));
        assert!(c.out.is_empty());
        let mut c = open();
        assert_eq!(c.data(0, 1, &vec![0; PREREAD as usize]), Ok(()));
        assert!(c.streams.is_empty() && c.out.ends_with(&FLOW_CONTROL_ERROR.to_be_bytes()));
    }

    #[test]
    fn bodies_beyond_the_window_before_reading() {
        let open = |at_once: bool, reading: Reading| {
            let mut c = connection();
            let mut buf = Vec::new();
            frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x83, 0x86, 0x84, 0x41, 0x01, b'h']);
            frame(&mut buf, DATA, END_STREAM, 1, &vec![0; PREREAD as usize + 10]);
            assert_eq!(c.read(&mut buf), Ok(()));
            assert!(c.paused && c.streams[&1].recv == PREREAD && c.streams[&1].got == 0);
            c.out.clear();
            c.reading(1, reading, at_once);
            assert_eq!((c.read(&mut buf), c.paused, buf.len()), (Ok(()), false, 0));
            c
        };
        assert!(open(true, Reading::Buffered).streams[&1].ended);
        for (at_once, reading) in [(false, Reading::Buffered), (true, Reading::Unbuffered), (true, Reading::Discarded)] {
            let c = open(at_once, reading);
            assert!(c.streams.is_empty() && c.out.ends_with(&FLOW_CONTROL_ERROR.to_be_bytes()));
        }
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, END_HEADERS, 1, &[0x83, 0x86, 0x84, 0x41, 0x01, b'h']);
        frame(&mut buf, DATA, 0, 1, &vec![0; PREREAD as usize + 10]);
        frame(&mut buf, HEADERS, END_HEADERS | END_STREAM, 3, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']);
        assert_eq!((c.read(&mut buf), c.paused, c.ready.clone()), (Ok(()), true, vec![1]));
        c.answer(1, Part { hints: Vec::new(), head: Some((header_block(413, &[], false), false)), data: Vec::new(), ended: None, plain: None, more: false });
        c.out.clear();
        assert_eq!((c.read(&mut buf), c.paused, c.ready.clone()), (Ok(()), false, vec![1, 3]));
        assert!(!c.streams.contains_key(&1) && c.out.starts_with(&[&[0, 0, 4, RST_STREAM, 0, 0, 0, 0, 1][..], &FLOW_CONTROL_ERROR.to_be_bytes()].concat()));
    }

    #[test]
    fn frames() {
        let mut c = connection();
        let mut buf = Vec::new();
        frame(&mut buf, HEADERS, 0, 1, &[0x82, 0x86]);
        frame(&mut buf, CONTINUATION, END_HEADERS, 1, &[0x84, 0x41, 0x01, b'h']);
        frame(&mut buf, DATA, PADDED, 1, &[1, b'a', 0]);
        frame(&mut buf, DATA, END_STREAM, 1, b"b");
        frame(&mut buf, PING, 0, 0, b"12345678");
        frame(&mut buf, SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 10, 0, 5, 0, 0, 0x40, 0, 0, 1, 0, 0, 0, 0]);
        frame(&mut buf, WINDOW_UPDATE, 0, 1, &[0, 0, 0, 5]);
        buf.extend_from_slice(&[0, 0]);
        assert_eq!(c.read(&mut buf), Ok(()));
        assert_eq!((buf.len(), c.ready.clone(), c.frame_size, c.table_update), (2, vec![1], 16384, true));
        assert_eq!(c.streams[&1].block, 6);
        let s = c.streams.get_mut(&1).unwrap();
        let mut taker = s.taker.take().unwrap();
        let parts: Vec<_> = std::iter::from_fn(|| taker.try_recv().ok()).collect();
        assert_eq!((parts.concat(), s.body.is_none(), s.chunked, s.send), (b"1\r\na\r\n1\r\nb\r\n0\r\n\r\n".to_vec(), true, true, 65535 - 65525 + 5));
        c.answer(1, Part { hints: Vec::new(), head: Some((header_block(200, &[(b"x".to_vec(), vec![b'y'; 20000])], false), false)), data: vec![b'z'; 20], ended: Some(Ended::Whole(Vec::new())), plain: None, more: false });
        c.send_data();
        assert_eq!(c.streams[&1].sent, 15);
        assert!(c.window_update(1, 10).is_ok());
        c.send_data();
        assert!(c.streams.is_empty());
        assert_eq!(c.window_update(0, MAX_WINDOW), Err(FLOW_CONTROL_ERROR));
        assert_eq!(c.frame(CONTINUATION, 0, 1, &[]), Err(PROTOCOL_ERROR));
        assert_eq!(c.frame(HEADERS, END_HEADERS, 1, &[0x82]), Err(PROTOCOL_ERROR));
        assert_eq!(c.frame(PING, 0, 0, &[]), Err(FRAME_SIZE_ERROR));
        assert_eq!(c.frame(SETTINGS, 0, 0, &[0, 5, 0, 0, 0, 1]), Err(PROTOCOL_ERROR));
    }

    #[test]
    fn priority_frames_are_limited() {
        let priority = framed(PRIORITY, 0, 1, &[0, 0, 0, 0, 16])[9..].to_vec();
        let mut c = connection();
        (1..CONCURRENT).for_each(|_| assert_eq!(c.frame(PRIORITY, 0, 1, &priority), Ok(())));
        assert_eq!(c.frame(PRIORITY, 0, 1, &priority), Err(ENHANCE_YOUR_CALM));
        let mut c = connection();
        assert_eq!(c.frame(HEADERS, END_HEADERS | END_STREAM, 1, &[0x82, 0x86, 0x84, 0x41, 0x01, b'h']), Ok(()));
        (1..2 * CONCURRENT).for_each(|_| assert_eq!(c.frame(PRIORITY, 0, 3, &priority), Ok(())));
        assert_eq!(c.frame(PRIORITY, 0, 3, &priority), Err(ENHANCE_YOUR_CALM));
    }

    fn asking(sid: u32, method: &str, path: &str, end: bool) -> Vec<u8> {
        let block = [&[0x86, 0x41, 0x01, b'h', 0x02, method.len() as u8], method.as_bytes(), &[0x04, path.len() as u8], path.as_bytes()].concat();
        framed(HEADERS, END_HEADERS | if end { END_STREAM } else { 0 }, sid, &block)
    }

    fn all_fields(block: &[u8]) -> String {
        let mut t = Table { entries: VecDeque::new(), size: TABLE_SIZE, used: 0, limit: TABLE_SIZE };
        let fields = t.decode(block, block.len(), (4, 8192)).unwrap();
        fields.iter().filter(|f| f.0 != b"server" && f.0 != b"date").map(|f| format!("{}: {};", String::from_utf8_lossy(&f.0), String::from_utf8_lossy(&f.1))).collect()
    }

    #[test]
    fn answers_without_a_body_over_h2() {
        let _busy = serving_on();
        crate::stream::block_on(async {
            let mut c = Client::new("default_type text/plain; server { location /n { return 204; } location /m { return 304 abc; } location /p/ { return 204 abc; } }", 1 << 20).await;
            for (sid, method, path, want) in [(1, "GET", "/n", ":status: 204;"), (3, "HEAD", "/n", ":status: 204;"), (5, "GET", "/p/", ":status: 204;"), (7, "GET", "/m", ":status: 304;content-type: text/plain;content-length: 3;")] {
                c.send(&[asking(sid, method, path, true)]).await;
                let frames = c.next().await;
                assert_eq!((frames[0].0, frames[0].1 & END_STREAM, all_fields(&frames[0].3)), (HEADERS, END_STREAM, want.to_string()), "{path}");
            }
            c.close().await;
        });
        let (addr, _count) = plays(&after_head("HTTP/1.1 204 No Content\r\nContent-Type: text/x\r\nContent-Length: 5\r\nX-A: b\r\n\r\n", &[""], 0), false);
        crate::stream::block_on(async {
            let mut c = Client::new(&passing(addr, ""), 1 << 20).await;
            c.send(&[asking(1, "GET", "/", true)]).await;
            let frames = c.next().await;
            assert_eq!(all_fields(&frames[0].3), ":status: 204;x-a: b;");
            c.close().await;
        });
    }

    #[test]
    fn a_location_that_returns_answers_before_the_body() {
        let _busy = serving_on();
        crate::stream::block_on(async {
            let mut c = Client::new("server { location / { return 200 ok; } }", 1 << 20).await;
            c.send(&[asking(1, "POST", "/", false)]).await;
            assert_eq!(texts(&c.all(1).await), [":status: 200;content-length: 2;", "ok|"]);
            c.close().await;
        });
    }

    #[test]
    fn idle_connections_go_away_after_keepalive_timeout() {
        let _busy = serving_on();
        crate::stream::block_on(async {
            let mut c = Client::new("keepalive_timeout 1; server { location / { return 200 ok; } }", 1 << 20).await;
            c.get(1, "GET").await;
            c.all(1).await;
            let started = Instant::now();
            within(Some(Duration::from_secs(3)), c.s.read_to_end(&mut c.buf)).await.unwrap().unwrap();
            let goaway = frames_in(&c.buf).into_iter().find(|f| f.0 == GOAWAY).unwrap();
            assert_eq!(goaway.3, [1u32.to_be_bytes(), NO_ERROR.to_be_bytes()].concat());
            assert!(started.elapsed() >= Duration::from_millis(900), "{:?}", started.elapsed());
            c.close().await;
        });
    }

    #[test]
    fn fields_go_on_in_continuation_frames() {
        let block = [&[0x82, 0x86, 0x84, 0x00, 0x03][..], b"x-a", &[0x0a], b"abcde"].concat();
        let mut c = connection();
        let head = framed(HEADERS, END_STREAM, 1, &block);
        let frames = [&head[..head.len() - 2], &head[head.len() - 2..], &framed(CONTINUATION, END_HEADERS, 1, b"fghij")];
        let mut buf = Vec::new();
        for part in frames {
            buf.extend_from_slice(part);
            assert_eq!(c.read(&mut buf), Ok(()));
        }
        assert_eq!(c.ready, [1]);
        let mut c = connection();
        let head = framed(HEADERS, END_STREAM | END_HEADERS, 1, &block);
        assert_eq!(c.read(&mut head[..head.len() - 2].to_vec()), Err(FRAME_SIZE_ERROR));
    }

    #[test]
    fn a_block_in_many_frames_is_decoded_once() {
        let mut name = vec![0x00];
        write_string(&mut name, &[b'n'; 4000], true);
        let mut value = Vec::new();
        write_string(&mut value, &[b'v'; 4000], false);
        let block = [&[0x82, 0x86, 0x84, 0x3f, 0xe1, 0x1f, 0x20, 0x3f, 0xe1, 0x1f, 0x41, 0x01, b'h', 0x40, 0x01, b'x', 0x01, b'y', 0xbe][..], &name, &value].concat();
        for (size, empty) in [(1, 0), (1, 2), (7, 1), (1000, 100)] {
            let mut c = Connection { limits: (4, 8192), ..connection() };
            DECODED.set(0);
            assert_eq!(c.frame(HEADERS, END_STREAM, 1, &block[..1]), Ok(()));
            for p in block[1..].chunks(size) {
                assert_eq!(c.frame(CONTINUATION, 0, 1, p), Ok(()));
                for _ in 0..empty { assert_eq!(c.frame(CONTINUATION, 0, 1, &[]), Ok(())); }
            }
            assert_eq!(c.frame(CONTINUATION, END_HEADERS, 1, &[]), Ok(()));
            assert!(DECODED.get() <= block.len() + 100, "{} of {} in frames of {size}", DECODED.get(), block.len());
            assert!(c.block.is_none() && c.streams[&1].head.is_some());
            assert_eq!((c.table.entries.len(), c.streams[&1].block), (2, block.len() - 3));
        }
    }

    #[test]
    fn a_frame_in_many_reads_is_decoded_once_early() {
        let mut block = vec![0x82, 0x86, 0x84, 0x41, 0x01, b'h', 0x40, 0x01, b'x', 0x01, b'y', 0xbe, 0x00];
        write_string(&mut block, &[b'n'; 4000], true);
        write_string(&mut block, &[b'v'; 4000], false);
        let padded = [&[3, 0, 0, 0, 0, 15][..], &block, &[0; 3]].concat();
        for (flags, payload) in [(0, &block), (PADDED | PRIORITY_FLAG, &padded)] {
            let mut c = Connection { limits: (4, 8192), ..connection() };
            let mut buf = Vec::new();
            DECODED.set(0);
            for sid in [1, 3] {
                for &octet in &framed(HEADERS, END_STREAM | END_HEADERS | flags, sid, payload) {
                    buf.push(octet);
                    assert_eq!(c.read(&mut buf), Ok(()));
                }
                assert!(buf.is_empty() && c.partial.is_none() && c.streams[&sid].head.is_some());
            }
            assert!(DECODED.get() <= 4 * block.len() + 200, "{} of {}", DECODED.get(), block.len());
            assert_eq!((c.table.entries.len(), c.streams[&3].block), (4, block.len()));
        }
    }

    #[test]
    fn a_block_cut_anywhere_reads_as_a_whole_one() {
        let start = [&[0x82, 0x86, 0x84, 0x3f, 0xe1, 0x1f, 0x20, 0x21, 0x3f, 0xe1, 0x1f, 0x41, 0x8c][..], &[0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]].concat();
        let ends: [(&[u8], Result<(), u32>); 10] = [
            (&[0x40, 0x01, b'x', 0x01, b'y', 0xbe], Ok(())), (&[0x20, 0x3f, 0xe1, 0x1f], Ok(())), (&[0x00, 0x00, 0x00], Err(PROTOCOL_ERROR)),
            (&[0x00, 0x01, b'x', 0x81, 0x00], Err(COMPRESSION_ERROR)), (&[0x3f, 0xe2, 0x1f], Err(COMPRESSION_ERROR)), (&[0xc5, 0x82], Err(COMPRESSION_ERROR)),
            (&[0x00, 0x01, b'X', 0x01, b'y', 0x20, 0x20, 0x00, 0x00], Err(PROTOCOL_ERROR)), (&[0xff, 0xff, 0xff, 0xff, 0xff], Err(COMPRESSION_ERROR)),
            (&[0x00, 0x01, b'x', 0x05, b'y'], Err(FRAME_SIZE_ERROR)), (&[0x00, 0x7f, 0xff, 0x7f], Err(ENHANCE_YOUR_CALM)),
        ];
        for (end, answer) in ends {
            let block = [&start[..], end].concat();
            let read = |cuts: &[usize]| {
                let (mut c, mut from, mut kind, mut done) = (connection(), 0, HEADERS, Ok(()));
                for &to in cuts.iter().chain([&block.len()]) {
                    done = c.frame(kind, if to == block.len() { END_HEADERS } else { 0 }, 1, &block[from..to]);
                    if done.is_err() { break }
                    (from, kind) = (to, CONTINUATION);
                }
                let s = c.streams.get(&1).map(|s| (s.block, s.head.as_ref().map(|h| match &h.0 { Asked::Fields(h) => h.text(), Asked::Text(t) => t.clone() })));
                (done, s, c.table.entries, c.table.size, c.table.used)
            };
            let whole = read(&[]);
            assert_eq!(whole.0, answer, "{end:x?}");
            for a in 1..block.len() {
                for b in a..block.len() {
                    let cut = read(&[a, b]);
                    if whole.0.is_ok() { assert_eq!(cut, whole, "{end:x?} {a} {b}"); } else { assert!(cut.0.is_err(), "{end:x?} {a} {b}"); }
                }
            }
        }
    }
}
