use std::io::Write;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, atomic::{AtomicU32, Ordering::Relaxed}};
use std::task::{Context, Poll};

use super::*;
use crate::vars::{Part, Passed, Var};
use twinx_engine::{pattern::Regex, rewrite::Condition};

const MOST_HEADERS: usize = 32;
const MOST_LINES: usize = 64;
const MOST_MOVES: usize = 3;
const MOST_MISSES: u32 = 8;
const TRIES_EVERY: u32 = 64;

const NAMES: &[&str] = &[
    "host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cache-control", "pragma",
    "referer", "cookie", "dnt", "priority", "origin", "upgrade-insecure-requests",
];

const WATCHED: &[&str] = &[
    "host", "connection", "user-agent", "referer", "authorization", "x-forwarded-for", "range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since",
    "expect", "upgrade", "transfer-encoding", "content-length", "content-range", "proxy-authorization", "keep-alive",
];

const WATCHED_LENGTHS: u64 = {
    let (mut bits, mut i) = (0, 0);
    while i < WATCHED.len() { bits |= length_bit(WATCHED[i].len()); i += 1; }
    bits
};

const PASSED_ONCE: &[&str] = &["content-type", "content-length", "last-modified", "etag", "expires", "connection", "keep-alive", "date", "server", "x-pad"];

const GIVEN_ONCE: &[&str] = &["content-type", "content-length", "status", "location", "cache-control", "last-modified", "etag", "expires"];

const GIVEN_AWAY: &[&str] = &["transfer-encoding", "connection", "keep-alive", "date", "server", "x-pad"];

thread_local! { static ROOM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) } }

#[derive(Debug)]
pub enum Short { Text(Arc<Text>), Files(Files), Proxy(Direct), Fastcgi(Records) }

#[derive(Debug)]
pub struct Direct { up: Arc<Upstream>, h2: Option<(bool, Misses)>, uri: Option<(String, usize)>, set: Vec<Bit>, own: Vec<String>, own_lengths: u64, hide: Vec<String>, server: &'static [u8], after: Vec<u8>, added: Vec<u8>, asks: bool, late: Vec<Bit> }

#[derive(Debug, Default)]
struct Misses(AtomicU32);

#[derive(Debug)]
pub struct Check { direct: Direct, first: Vec<u8>, head: bool, room: usize }

#[derive(Debug)]
pub struct Records { up: Arc<Upstream>, params: crate::params::Ready, server: &'static [u8], after: Vec<u8>, first: usize, most: usize, chunked: bool, absolute: bool }

#[derive(Debug)]
enum Bit { Text(Vec<u8>), Scheme, Host, HostLine, Target, Addr, Forwarded, Kept(String), Line(Vec<u8>, Vec<Bit>) }

pub struct Ahead { up: Arc<Upstream>, tag: usize, conn: Option<Conn>, waited: bool, start: Instant, pub phase: Phase, _held: crate::upstream::Held, yes: Option<Kept> }

type Kept = Vec<(String, String)>;

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Ahead") }
}

type Opened = (crate::ofc::Handle, std::fs::Metadata);

enum Tried<'a> { File(Opened), Moved(Cow<'a, str>), Missing, Left }

pub enum Went { Sent(bool), Ahead(Box<Ahead>) }

pub type Going<'f> = Pin<Box<dyn Future<Output = Went> + 'f>>;

pub struct Yes { answer: Vec<u8>, head: usize }

pub type Asking<'f> = Pin<Box<dyn Future<Output = Result<Yes, Box<Ahead>>> + 'f>>;

impl Yes {
    pub fn head(&self) -> &[u8] { &self.answer[..self.head] }
}

impl Drop for Yes {
    fn drop(&mut self) { recycle(std::mem::take(&mut self.answer)) }
}

#[derive(Debug)]
pub struct Text {
    code: u16,
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
    kept: std::ops::Range<usize>,
    text_at: usize,
    length: usize,
    plain: bool,
    block: Mutex<(i64, (Vec<u8>, Vec<u8>))>,
    streamed: Mutex<(i64, crate::h3::Ready)>,
}

#[derive(Debug)]
pub struct Files {
    base: PathBuf,
    cut: usize,
    most: u64,
    before: Vec<u8>,
    partial: Vec<u8>,
    kept: Vec<u8>,
    expires: expires::Expires,
    after: Vec<u8>,
    plain: bool,
    indexed: bool,
    zips: Option<Zips>,
}

#[derive(Debug)]
struct Zips { other: bool, unlike: Vec<String>, index: bool, asked_first: bool }

const CLOSE: &str = "Connection: close\r\n";

const OK_LINE: &[u8] = b"HTTP/1.1 200 OK\r\n";

pub struct Asked<'a> { head: bool, pub path: Cow<'a, str>, found: std::cell::OnceCell<String>, dot: bool, pub host: &'a str, host_line: &'a [u8], target: &'a [u8], version: &'static str, referer: Option<&'a [u8]>, agent: Option<&'a [u8]>, forwarded: Option<&'a [u8]>, tls: bool, unlogged: bool, range: Option<Span>, pub close: bool }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Span { From(u64, Option<u64>), Last(u64) }

pub struct Size { pub status: u16, pub head: usize, pub body: usize }

pub struct Answered<'a, 'b> { pub server: &'a Server, pub level: &'a Level, pub asked: Asked<'b>, pub left: Vec<u8>, pub size: Size }

pub enum Found<'a, 'b> { Answered(Answered<'a, 'b>), Proxied(&'a Server, &'a Level, &'a Direct, Asked<'b>), Scripted(&'a Server, &'a Level, &'a Records, Asked<'b>) }

type Values<'a> = [(&'a str, String)];

pub type Sides<'a> = (SocketAddr, SocketAddr, &'a crate::vars::Texts);

struct Made { status: u16, rest: usize, body: usize, length: usize, more: Option<Box<More>> }

struct Heard { busy: Busy, phase: Phase, made: Made, more: Option<(Box<More>, Box<Request>, Conn)>, text: Vec<u8>, answer: Vec<u8>, start: Instant, took: Duration, went: usize, received: usize }

struct Came { at: usize, owed: crate::fastcgi::Sizes, over: bool }

struct Written { status: u16, at: usize, length: Option<usize> }

struct More { content: Vec<u8>, came: Came, at: usize, length: Option<usize> }

impl Span {
    fn of(value: &[u8]) -> Option<Span> {
        let number = |text: &[u8]| {
            if text.is_empty() || !text.iter().all(u8::is_ascii_digit) { return None }
            std::str::from_utf8(text).ok()?.parse::<u64>().ok().filter(|&n| n <= i64::MAX as u64)
        };
        let spec = value.get(6..).filter(|_| value[..6].eq_ignore_ascii_case(b"bytes="))?;
        let (first, last) = spec.split_at(spec.iter().position(|&c| c == b'-')?);
        match (first, &last[1..]) {
            (b"", last) => number(last).filter(|&n| n > 0).map(Span::Last),
            (first, b"") => Some(Span::From(number(first)?, None)),
            (first, last) => Some(Span::From(number(first)?, Some(number(last)?))).filter(|span| !matches!(span, Span::From(first, Some(last)) if first > last)),
        }
    }

    fn part(self, len: u64) -> Option<(u64, u64)> {
        let (start, end) = match self {
            Span::From(first, last) => (first, last.map_or(len, |last| len.min(last + 1))),
            Span::Last(n) => (len.saturating_sub(n), len),
        };
        (start < end).then_some((start, end))
    }

    fn fits(self, len: u64, most: u64) -> bool {
        self.part(len).is_some_and(|(start, end)| end - start <= most)
    }
}

impl<'a> Asked<'a> {
    pub fn hosts(&self) -> (&'a str, &'a [u8]) { (self.host, self.host_line) }

    fn uri(&self) -> &str { self.found.get().map_or(&self.path, String::as_str) }

    pub fn log(&self, (server, level): (&Server, &Level), (size, passed): (&Size, Option<Passed>), (local, peer, requests, started, length): (SocketAddr, (SocketAddr, u64), u64, crate::clock::Stamp, usize), tell: impl Fn(&str, &str)) {
        if level.access_log.is_empty() { return }
        let method = if self.head { "HEAD" } else { "GET" };
        let brief = crate::vars::Brief {
            method, uri: self.uri(), target: self.target, version: self.version, host: self.host, host_line: self.host_line, referer: self.referer, agent: self.agent, forwarded: self.forwarded,
            server_name: &server.name, local, tls: self.tls, passed,
            peer: peer.0, number: peer.1, requests, started, length, status: size.status, bytes: size.head + size.body, body: size.body,
        };
        level.access_log.iter().for_each(|log| log.write_brief(&brief, &tell));
    }

    fn log_framed(&self, config: &Config, (server, level): (&Server, &Level), addrs: &crate::h2::Addrs, fields: &crate::h2::Block, (started, (requests, length), logged): (crate::clock::Stamp, (u64, usize), (&Size, Option<Passed>))) {
        self.log((server, level), logged, (addrs.1, addrs.2, requests, started, length), |severity, msg| {
            let Some(text) = crate::h2::request_text(fields) else { return };
            told(config, (&addrs.0, &addrs.1, &addrs.2), (&text, self.version), |r| log_lost(level, r, severity, msg));
        });
    }
}

impl Short {
    pub fn of(level: &Level, path: &str) -> Option<Short> {
        let asks = asks(level);
        let plain = level.access_log.iter().all(|log| log.brief(|part| asks && kept(level, part).is_some())) && (level.unguarded || asks) && !level.internal && level.limit_except.is_none()
            && !level.gunzip && level.charset.is_none() && !level.ssi && level.sub_filter.is_empty() && level.addition.iter().all(String::is_empty)
            && level.add_trailer.is_empty() && level.userid.enable == crate::userid::Enable::Off && level.post_action.is_none()
            && level.limit_rate.0.is_empty() && level.early_hints.is_empty() && level.slice == 0
            && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero();
        let idle = level.script.iter().all(idle);
        let files = level.proxy.is_none() && level.fastcgi.is_none() && idle;
        if !plain || !files && (level.gzip || level.expires.is_some() || level.try_files.is_some()) { return None }
        if level.proxy.is_some() { return Direct::of(level, path).map(Short::Proxy) }
        if level.fastcgi.is_some() { return Records::of(level).map(Short::Fastcgi) }
        if idle { Files::of(level).map(Short::Files) } else { Text::of(level).map(Arc::new).map(Short::Text) }
    }

    fn over_h2(&self) -> bool {
        match self { Short::Text(text) => text.plain, Short::Files(files) => files.plain, Short::Proxy(direct) => !direct.asks, Short::Fastcgi(_) => false }
    }

    fn over_h3(&self) -> bool {
        matches!(self, Short::Text(_) | Short::Files(_))
    }

    fn part<'a, 'b, T>(&'a self, (server, level): (&'a Server, &'a Level), asked: &mut Asked<'b>, most: u64, fits: impl Fn(&Short) -> bool, (text_of, file_of): (impl FnOnce(&Text) -> T, impl FnOnce(&[u8], &[u8]) -> Option<T>)) -> Option<(&'a Level, (T, Size))> where 'a: 'b {
        match self {
            Short::Text(text) => {
                let size = Size { status: text.code, head: text.closing_head(), body: text.length };
                Some((level, (text_of(text), size)))
            }
            Short::Files(files) => {
                let (level, files, file) = files.settled((server, level), asked, |level| level.short.as_deref().is_some_and(&fits))?;
                Some((level, files.part(level, asked, file, most, file_of)?))
            }
            Short::Proxy(_) | Short::Fastcgi(_) => None,
        }
    }
}

impl Zips {
    fn of(level: &Level) -> Option<Zips> {
        if !level.gzip { return None }
        let typed = |ext: &str| gzip_typed(level, &content_type(level, ext));
        let other = typed("");
        let mut unlike: Vec<String> = match &level.types {
            Some(types) => types.keys().filter(|ext| typed(ext) != other).cloned().collect(),
            None => ["html", "gif", "jpg"].into_iter().filter(|ext| typed(ext) != other).map(String::from).collect(),
        };
        unlike.sort_unstable();
        let mut zips = Zips { other, unlike, index: false, asked_first: false };
        zips.index = !level.index.is_empty() && level.index.iter().all(|name| name.fixed().is_some_and(|name| zips.touches(name)));
        zips.asked_first = level.try_files.as_ref().is_some_and(|tf| matches!(tf.files.first(), Some((name, false)) if matches!(name.0[..], [Part::Var(_)])));
        Some(zips)
    }

    fn touches(&self, uri: &str) -> bool {
        let ext = exten(uri);
        self.other != (!ext.is_empty() && self.unlike.iter().any(|unlike| unlike.eq_ignore_ascii_case(ext)))
    }
}

fn idle(op: &Op) -> bool {
    let Op::If(cond, ..) = op else { return false };
    ["GET", "HEAD"].iter().all(|method| holds_for(cond, method) == Some(false))
}

fn unsent(level: &mut Level) {
    (level.access_log, level.add_header, level.add_trailer, level.sub_filter) = Default::default();
    (level.gzip, level.gunzip, level.ssi, level.charset, level.expires) = Default::default();
    (level.addition, level.limit_rate, level.post_action) = Default::default();
    Arc::make_mut(&mut level.userid).enable = crate::userid::Enable::Off;
    (level.keepalive_disable_safari, level.reset_timedout_connection, level.keepalive_timeout) = (false, false, Duration::MAX);
    level.early_hints.retain(|hint| hint.fixed().is_none());
}

fn holds_for(cond: &Condition, method: &str) -> Option<bool> {
    let (Condition::Equal(var, ..) | Condition::Match(var, ..)) = cond else { return None };
    if !matches!(var.0[..], [Part::Var(Var::RequestMethod)]) { return None }
    match cond {
        Condition::Equal(_, to, not) => Some((to.fixed()? == method) != *not),
        Condition::Match(_, re @ Regex::Plain(..), not) => Some(re.is_match(method, &Steps::default()).ok()? != *not),
        _ => None,
    }
}

fn started(level: &Level, code: u16) -> String {
    format!("HTTP/1.1 {code} {}\r\n{}", reason(code), server_line(level))
}

fn server_line(level: &Level) -> &'static str {
    if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" }
}

fn kept_alive(level: &Level) -> String {
    let timeout = level.keepalive_header.map_or_else(String::new, |t| format!("Keep-Alive: timeout={t}\r\n"));
    format!("Connection: keep-alive\r\n{timeout}")
}

fn added(level: &Level, code: u16) -> Option<String> {
    let mut lines = String::new();
    for (name, value, always, _) in &level.add_header {
        if ["etag", "last-modified"].iter().any(|n| name.eq_ignore_ascii_case(n)) { return None }
        let value = value.fixed()?;
        if (*always || ADDED.contains(&code)) && !value.is_empty() { lines += &format!("{name}: {value}\r\n"); }
    }
    Some(lines + "\r\n")
}

fn asks(level: &Level) -> bool {
    let plain = |op: &Op| matches!(op, Op::Set(name, _) if matches!(Var::named(name), None | Some(Var::User(_))));
    level.auth_request.is_some() && level.check.is_some() && level.proxy.is_some() && !level.satisfy_any && !level.proxy_h2
        && level.real_ip_from.is_empty() && level.limit_req.is_empty() && level.limit_conn.is_empty() && level.access.is_empty() && level.auth_basic.is_none() && level.mirror.is_empty()
        && level.auth_request_set.iter().all(plain)
}

fn kept<'a>(level: &Level, part: &'a Part) -> Option<&'a String> {
    let Part::Var(Var::User(name) | Var::Set(name, _)) = part else { return None };
    level.auth_request_set.iter().any(|op| matches!(op, Op::Set(to, _) if to == name)).then_some(name)
}

fn late(level: &Level) -> Option<Vec<Bit>> {
    level.add_header.iter().map(|(name, value, ..)| {
        if ["etag", "last-modified"].iter().any(|n| name.eq_ignore_ascii_case(n)) { return None }
        let bits = value.0.iter().map(|part| match part {
            Part::Text(text) => (!text.bytes().any(|c| c < b' ' || c == 0x7f)).then(|| Bit::Text(crate::vars::bytes(text))),
            part => kept(level, part).cloned().map(Bit::Kept),
        }).collect::<Option<_>>()?;
        Some(Bit::Line(crate::vars::bytes(&format!("{name}: ")), bits))
    }).collect()
}

fn simple(level: &Level) -> bool {
    known_names(level) && level.add_header.iter().all(|(_, value, ..)| value.fixed().is_some_and(|v| !v.bytes().any(|c| c < b' ' || c == 0x7f)))
}

fn known_names(level: &Level) -> bool {
    const OWN: &[&str] = &["connection", "keep-alive", "transfer-encoding", "server", "date", "content-type", "content-length", "location"];
    level.add_header.iter().all(|(name, ..)| name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') && !OWN.iter().any(|n| name.eq_ignore_ascii_case(n)))
}

fn put(stream: &mut Stream, cx: &mut Context, answer: &[u8]) -> Option<Vec<u8>> {
    match Pin::new(stream).poll_write(cx, answer) {
        Poll::Ready(Ok(n)) if n > 0 => Some(answer[n..].to_vec()),
        _ => None,
    }
}

impl Ahead {
    pub fn is_for(&self, level: &Level) -> bool { self.tag == level as *const Level as usize && self.yes.is_none() }

    pub fn said_yes(begun: &RefCell<Option<Box<Ahead>>>, level: &Level) -> Option<Kept> {
        let mut begun = begun.borrow_mut();
        let ahead = begun.as_mut()?;
        let yes = ahead.yes.take()?;
        let ours = ahead.tag == level as *const Level as usize;
        if !ours || ahead.conn.is_none() && !ahead.waited { *begun = None; }
        ours.then_some(yes)
    }

    pub fn taken(self, tag: usize, up: &Arc<Upstream>, waited: &mut bool) -> Option<Conn> {
        *waited |= self.waited;
        self.conn.filter(|_| self.tag == tag && Arc::ptr_eq(&self.up, up))
    }

    pub fn start(&self) -> Instant { self.start }
}

fn named_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&c| c == b':')?;
    Some((&line[..colon], spaces_off(&line[colon + 1..])))
}

fn spaces_off(value: &[u8]) -> &[u8] {
    let from = value.iter().position(|&c| c != b' ').unwrap_or(value.len());
    let to = value.iter().rposition(|&c| c != b' ').map_or(from, |at| at + 1);
    &value[from..to]
}

fn lines(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let end = stop(rest).filter(|&at| at > 0)?;
        let line = &rest[..end];
        rest = &rest[end + 2..];
        Some(line)
    })
}

fn number(text: &[u8]) -> Option<usize> {
    let plain = (1..=15).contains(&text.len()) && text.iter().all(u8::is_ascii_digit) && (text.len() == 1 || text[0] != b'0');
    plain.then(|| text.iter().fold(0, |n, c| n * 10 + usize::from(c - b'0')))
}

fn stop(text: &[u8]) -> Option<usize> {
    let (words, _) = text.as_chunks::<8>();
    for (i, word) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*word);
        let mut low = !(((word & 0x7f7f_7f7f_7f7f_7f7f) + 0x7272_7272_7272_7272) | word) & 0x8080_8080_8080_8080;
        while low != 0 {
            let at = i * 8 + low.trailing_zeros() as usize / 8;
            if matches!(text[at], 0 | b'\r' | b'\n') { return Some(at) }
            low &= low - 1;
        }
    }
    let done = words.len() * 8;
    text[done..].iter().position(|c| matches!(c, 0 | b'\r' | b'\n')).map(|at| done + at)
}

const fn length_bit(length: usize) -> u64 { 1 << if length < 63 { length } else { 63 } }

fn among(names: &[impl AsRef<[u8]>], name: &[u8]) -> bool {
    names.iter().any(|n| n.as_ref().eq_ignore_ascii_case(name))
}

fn passed_once(name: &[u8]) -> Option<usize> {
    PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name))
}

fn forwarded(name: &[u8]) -> bool {
    const NAME: &[u8] = b"x-forwarded-for";
    name.len() == NAME.len() && name.iter().zip(NAME).all(|(a, b)| a.eq_ignore_ascii_case(b) || *a == b'_' && *b == b'-')
}

fn text_on(set: &mut Vec<Bit>, text: &str) {
    let text = crate::vars::bytes(text);
    if let Some(Bit::Text(before)) = set.last_mut() { before.extend(text) } else { set.push(Bit::Text(text)) }
}

fn join(to: &mut Vec<u8>, parts: &[&[u8]]) {
    parts.iter().for_each(|p| to.extend_from_slice(p));
}

impl Misses {
    fn tries(&self) -> bool {
        let count = self.0.load(Relaxed);
        if count < MOST_MISSES { return true }
        let tries = count + 1 >= MOST_MISSES + TRIES_EVERY;
        self.0.store(if tries { MOST_MISSES } else { count + 1 }, Relaxed);
        tries
    }

    fn missed(&self) {
        let count = self.0.load(Relaxed);
        if count < MOST_MISSES { self.0.store(count + 1, Relaxed); }
    }

    fn took(&self) {
        if self.0.load(Relaxed) != 0 { self.0.store(0, Relaxed); }
    }
}

impl Bit {
    fn write(bits: &[Bit], (host, host_line, target): (&str, &[u8], &[u8]), (peer, tls, kept): (&SocketAddr, bool, &Values), to: &mut Vec<u8>, before: &impl Fn(&mut Vec<u8>)) {
        for bit in bits {
            match bit {
                Bit::Text(text) => join(to, &[text]),
                Bit::Scheme => join(to, &[if tls { b"https" } else { b"http" }]),
                Bit::Host => join(to, &[host.as_bytes()]),
                Bit::HostLine => join(to, &[host_line]),
                Bit::Target => join(to, &[target]),
                Bit::Addr => { let _ = write!(to, "{}", peer.ip()); }
                Bit::Forwarded => {
                    before(to);
                    let _ = write!(to, "{}", peer.ip());
                }
                Bit::Kept(name) => if let Some((_, value)) = kept.iter().rfind(|k| k.0 == name) { join(to, &[&crate::vars::bytes(value)]) },
                Bit::Line(name, bits) => {
                    let from = to.len();
                    join(to, &[name]);
                    Bit::write(bits, (host, host_line, target), (peer, tls, kept), to, before);
                    if to.len() == from + name.len() { to.truncate(from) } else { join(to, &[b"\r\n"]) }
                }
            }
        }
    }
}

impl Direct {
    fn tries(&self) -> bool { self.h2.as_ref().is_none_or(|(_, misses)| misses.tries()) }

    fn of(level: &Level, path: &str) -> Option<Direct> {
        let p = level.proxy.as_deref()?;
        let (up, asks) = (&p.upstream, asks(level));
        let ours = level.fastcgi.is_none() && level.script.is_empty() && level.memcached.is_none() && (simple(level) || asks && known_names(level)) && !level.grpc && !level.scgi && !level.uwsgi && !(level.proxy_h2 && level.proxy_pass_trailers) && level.proxy_http_11
            && level.proxy_method.is_none() && level.proxy_set_body.is_none()
            && level.proxy_pass_request_headers && !level.proxy_hide_header.iter().any(|h| h.eq_ignore_ascii_case("content-type")) && level.proxy_pass_header.is_empty()
            && level.proxy_cookie_domain.is_none() && level.proxy_cookie_path.is_none() && level.proxy_cookie_flags.is_none() && level.proxy_cache.is_none() && level.proxy_store.is_none()
            && level.proxy_bind.is_none() && level.proxy_limit_rate.0.is_empty() && !level.proxy_force_ranges && !level.proxy_ignore_client_abort && level.proxy_buffering;
        let to = !p.ssl && !p.unix && !p.grpc && p.uri.as_deref().is_none_or(|uri| target(uri.as_bytes()).is_some_and(|(whole, ..)| whole == uri)) && p.url.is_none() && up.keepalive.is_some() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !ours || !to { return None }
        let host = format!("Host: {}\r\n", ProxyHost::new(p.host.clone(), false, false).host);
        let mut set = Vec::new();
        for (name, value, _) in &level.proxy_set_header {
            if value.fixed() == Some("") { continue }
            if among(PROXY_DROPPED, name.as_bytes()) && !name.eq_ignore_ascii_case("host") { return None }
            let (named, mut line) = (format!("{name}: "), Vec::new());
            let waits = asks && value.0.iter().any(|part| kept(level, part).is_some());
            if !waits { text_on(&mut set, &named); }
            let to = if waits { &mut line } else { &mut set };
            for part in &value.0 {
                match part {
                    part if asks && let Some(name) = kept(level, part) => to.push(Bit::Kept(name.clone())),
                    Part::Text(text) => text_on(to, text),
                    Part::Var(Var::Scheme) => to.push(Bit::Scheme),
                    Part::Var(Var::Host) => to.push(Bit::Host),
                    Part::Var(Var::Http(name)) if name.eq_ignore_ascii_case("host") => to.push(Bit::HostLine),
                    Part::Var(Var::RequestUri) => to.push(Bit::Target),
                    Part::Var(Var::RequestMethod) => text_on(to, "GET"),
                    Part::Var(Var::RemoteAddr) => to.push(Bit::Addr),
                    Part::Var(Var::ProxyAddXForwardedFor) => to.push(Bit::Forwarded),
                    Part::Var(_) => return None,
                }
            }
            if waits { set.push(Bit::Line(crate::vars::bytes(&named), line)) } else { text_on(&mut set, "\r\n") }
        }
        let named = || level.proxy_set_header.iter().map(|h| h.0.clone());
        let authority = !named().any(|name| name.eq_ignore_ascii_case("host"));
        if authority { text_on(&mut set, &host); }
        let own: Vec<String> = ["host", "connection", "te"].map(String::from).into_iter().chain(named()).collect();
        let own_lengths = own.iter().fold(0, |bits, name| bits | length_bit(name.len()));
        Some(Direct { up: up.clone(), h2: level.proxy_h2.then(|| (authority, Misses::default())), uri: p.uri.clone().map(|uri| (uri, path.len())), set, own, own_lengths, hide: level.proxy_hide_header.clone(), server: server_line(level).as_bytes(), after: kept_alive(level).into(), added: if asks { b"\r\n".to_vec() } else { crate::vars::bytes(&added(level, 200)?) }, asks, late: if asks { late(level)? } else { Vec::new() } })
    }

    fn given(&self, asked: (&str, &[u8], &[u8]), from: (&SocketAddr, bool), to: &mut Vec<u8>, before: impl Fn(&mut Vec<u8>)) {
        Bit::write(&self.set, asked, (from.0, from.1, &[]), to, &before);
    }

    fn first_line(&self, target: &[u8], to: &mut Vec<u8>) {
        let Some((uri, cut)) = &self.uri else { return join(to, &[b"GET ", target, b" HTTP/1.1\r\n"]) };
        let (path, args) = target.split_at(target.iter().position(|&c| c == b'?').unwrap_or(target.len()));
        let args = if args.len() > 1 { args } else { b"" };
        join(to, &[b"GET ", uri.as_bytes(), path.get(*cut..).unwrap_or_default(), args, b" HTTP/1.1\r\n"]);
    }

    fn leaves(&self, name: &[u8]) -> bool {
        self.own_lengths & length_bit(name.len()) != 0 && among(&self.own, name)
    }

    fn asking_h2(&self, fields: &crate::h2::Block, (host, peer, tls): (&str, &SocketAddr, bool), to: &mut Vec<u8>) -> Option<()> {
        let (mut own, mut seen, mut count, mut cookies) = ([None; 4], 0u32, 0, 0);
        for (name, value) in fields.fields() {
            count += 1;
            if count > MOST_HEADERS || !value.iter().all(|c| (b' '..=b'~').contains(c)) { return None }
            if let Some(name) = name.strip_prefix(b":") {
                if own[pseudo(name)?].replace(value).is_some() { return None }
                continue;
            }
            let Plain::Known(known) = plain_name(name)? else { continue };
            if name == b"cookie" { cookies += 1 } else if seen & 1 << known != 0 { return None }
            seen |= 1 << known;
        }
        let [Some(b"GET"), Some(b"http" | b"https"), Some(path), Some(authority)] = own else { return None };
        if !target(path)?.2.is_empty() || plain_host(authority)? != host { return None }
        self.first_line(path, to);
        self.given((host, authority, path), (peer, tls), to, |_| {});
        for (name, value) in fields.fields().filter(|(name, _)| !name.starts_with(b":") && *name != b"cookie" && !self.leaves(name)) {
            join(to, &[name, b": ", spaces_off(value), b"\r\n"]);
        }
        if cookies > 0 && !self.leaves(b"cookie") {
            join(to, &[b"cookie: "]);
            let from = to.len();
            for (i, (_, value)) in fields.fields().filter(|(name, _)| *name == b"cookie").enumerate() {
                if i > 0 { join(to, &[b"; ", value]) } else { join(to, &[value.trim_ascii_start()]) }
            }
            to.truncate(from + to[from..].trim_ascii_end().len());
            join(to, &[b"\r\n"]);
        }
        join(to, &[b"\r\n"]);
        Some(())
    }

    fn asking(&self, buf: &[u8], from: ((&str, &[u8]), &SocketAddr, bool), to: &mut Vec<u8>) -> Option<()> {
        self.asking_with(buf, from, (None, &[]), to)
    }

    fn asking_with(&self, buf: &[u8], ((host, host_line), peer, tls): ((&str, &[u8]), &SocketAddr, bool), (line, kept): (Option<&[u8]>, &Values), to: &mut Vec<u8>) -> Option<()> {
        let first = stop(buf)? + 2;
        let target = buf[..first].strip_prefix(b"GET ")?.strip_suffix(b" HTTP/1.1\r\n")?;
        if let Some(line) = line { join(to, &[line]) } else { self.first_line(target, to) }
        Bit::write(&self.set, (host, host_line, target), (peer, tls, kept), to, &|to: &mut Vec<u8>| lines(&buf[first..]).filter_map(named_line).filter(|h| forwarded(h.0)).for_each(|(_, value)| join(to, &[value, b", "])));
        let (mut same, mut at) = (first, first);
        for line in lines(&buf[first..]) {
            let colon = line.iter().position(|&c| c == b':')?;
            let (name, value, after) = (&line[..colon], &line[colon + 1..], at + line.len() + 2);
            let leaves = self.leaves(name);
            if leaves || !matches!(value, [b' ', from, ..] if *from != b' ' && !value.ends_with(b" ")) {
                join(to, &[&buf[same..at]]);
                if !leaves { join(to, &[name, b": ", spaces_off(value), b"\r\n"]); }
                same = after;
            }
            at = after;
        }
        join(to, &[&buf[same..at], b"\r\n"]);
        Some(())
    }

    fn checked<'a>(answer: &'a [u8], mut each: impl FnMut(Option<usize>, &'a [u8], &'a [u8])) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
        let (ctype, length, body) = Self::headers(answer.strip_prefix(OK_LINE)?, |known, name, value| {
            each(known, name, value);
            known.is_some() || !among(&["location", "refresh"], name)
        })?;
        let (ctype, length) = (ctype?, length?);
        if body.is_empty() || length != digits(&mut [0; 20], body.len() as u64) { return None }
        Some((ctype, length, body))
    }

    fn headers<'a>(mut rest: &'a [u8], mut takes: impl FnMut(Option<usize>, &'a [u8], &'a [u8]) -> bool) -> Option<(Option<&'a [u8]>, Option<&'a [u8]>, &'a [u8])> {
        let (mut seen, mut ctype, mut length) = (0u32, None, None);
        while !rest.starts_with(b"\r\n") {
            let end = stop(rest).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(line).filter(|(n, _)| !n.is_empty() && n.iter().all(|&c| c > b' ' && c != 0x7f && c != b'/'))?;
            let known = passed_once(name);
            if !takes(known, name, value) { return None }
            let Some(known) = known else {
                let leaves = name.eq_ignore_ascii_case(b"transfer-encoding") || name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-");
                if leaves { return None }
                continue
            };
            if seen & 1 << known != 0 { return None }
            seen |= 1 << known;
            match known {
                0 => ctype = Some(value).filter(|v| !v.is_empty()),
                1 => length = Some(value),
                5 if !value.eq_ignore_ascii_case(b"keep-alive") => return None,
                _ => {}
            }
        }
        Some((ctype, length, &rest[2..]))
    }

    fn passes(&self, known: Option<usize>, name: &[u8]) -> bool {
        known.is_none_or(|k| (2..5).contains(&k)) && !among(&self.hide, name)
    }

    fn answered(&self, answer: &[u8], to: &mut Vec<u8>) -> Option<usize> { self.answered_with(answer, &[], to) }

    fn answered_with(&self, answer: &[u8], kept: &Values, to: &mut Vec<u8>) -> Option<usize> {
        let (ctype, length, body) = Self::checked(answer, |_, _, _| {})?;
        join(to, &[OK_LINE, self.server]);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        join(to, &[b"Content-Type: ", ctype, b"\r\nContent-Length: ", length, b"\r\n", &self.after]);
        for (name, value) in lines(&answer[OK_LINE.len()..]).filter_map(named_line) {
            if self.passes(passed_once(name), name) { join(to, &[name, b": ", value, b"\r\n"]); }
        }
        if !self.late.is_empty() { Bit::write(&self.late, ("", b"", b""), (&SocketAddr::from(([0; 4], 0)), false, kept), to, &|_: &mut Vec<u8>| {}); }
        join(to, &[&self.added]);
        Some(answer.len() - body.len())
    }

    fn answered_h2<'a>(&self, answer: &'a [u8], to: &mut Vec<u8>) -> Option<(&'a [u8], Size)> {
        let mut fields: Vec<(&[u8], &[u8])> = Vec::with_capacity(16);
        fields.resize(4, (b"", b""));
        let (ctype, length, body) = Self::checked(answer, |known, name, value| if self.passes(known, name) { fields.push((name, value)) })?;
        fields.extend(lines(&self.added).filter_map(|line| Some((&line[..line.iter().position(|&c| c == b':')?], line))).map(|(name, line)| (name, &line[name.len() + 2..])));
        let mut head = 0;
        crate::clock::date_line(|date| {
            let mut fields = fields;
            let [server, date] = [self.server, date.as_bytes()].map(|line| named_line(&line[..line.len() - 2]).unwrap_or_default());
            fields[..4].copy_from_slice(&[server, date, (b"Content-Type", ctype), (b"Content-Length", length)]);
            head = OK_LINE.len() + fields.iter().map(|(name, value)| name.len() + value.len() + 4).sum::<usize>() + CLOSE.len() + 2;
            fields.iter_mut().for_each(|(_, value)| *value = value.trim_ascii());
            join(to, &[&crate::h2::header_block(200, &fields)]);
        });
        Some((body, Size { status: 200, head, body: body.len() }))
    }

    pub fn pass<'f>(&'f self, level: &'f Level, (buf, host, peer): (&[u8], (&str, &[u8]), &SocketAddr), (stream, phase): (&'f mut Stream, &'f mut Phase), stays: impl Fn() -> bool + 'f, log: impl Fn(&Size, Passed) + 'f) -> Option<Going<'f>> {
        let up = &self.up;
        if self.asks || !up.uncounted() || !self.tries() { return None }
        let (tag, held) = (level as *const Level as usize, up.held(0));
        let conn = up.take_for(&up.peers[0].addr, tag, self.h2.is_some());
        if conn.is_none() && (self.h2.is_some() || !up.crowded()) { return None }
        let mut text = crate::stream::buffer();
        self.asking(buf, (host, peer, matches!(stream, Stream::Server(..))), &mut text)?;
        let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
        let answered = |answer: &[u8], to: &mut Vec<u8>| self.answered(answer, to).map(|rest| Made { status: 200, rest, body: answer.len() - rest, length: answer.len() - rest, more: None });
        Some(Box::pin(passed((up, conn, held, tag), (level, wait, level.proxy_buffer_size, self.h2.as_ref()), text, (stream, phase), answered, (stays, || None, log))))
    }

    pub fn pass_checked<'f>(&'f self, level: &'f Level, (check, at): (&'f Check, &'f Level), (buf, host, peer): (&'f [u8], (&'f str, &'f [u8]), &'f SocketAddr), (stream, phase): (&'f mut Stream, &'f mut Phase), stays: impl Fn() -> bool + 'f, log: impl Fn(&Size, Passed) + 'f) -> Option<Going<'f>> {
        let (up, from) = (&self.up, (host, peer, matches!(stream, Stream::Server(..))));
        if !up.uncounted() { return None }
        let ready = check.ready(at, |text| check.direct.asking_with(buf, from, (Some(&check.first), &[]), text))?;
        Some(Box::pin(async move {
            phase.writing();
            let yes = |kept: &Values| Some(kept.iter().map(|(name, value)| (name.to_string(), value.clone())).collect());
            let kept: Vec<(&str, String)> = match check.answer(at, ready).await {
                Ok(yes) => Check::values(&level.auth_request_set, yes.head()).collect(),
                Err(mut ahead) => {
                    ahead.phase = std::mem::take(phase);
                    return Went::Ahead(ahead)
                }
            };
            let (tag, held, mut text) = (level as *const Level as usize, up.held(0), crate::stream::buffer());
            let written = self.asking_with(buf, from, (None, &kept), &mut text);
            let conn = written.and_then(|()| up.take_for(&up.peers[0].addr, tag, false));
            if written.is_none() || conn.is_none() && !up.crowded() {
                recycle(text);
                return Went::Ahead(Box::new(Ahead { up: up.clone(), tag, conn, waited: false, start: crate::clock::tick_instant(), phase: std::mem::take(phase), _held: held, yes: yes(&kept) }))
            }
            let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
            let answered = |answer: &[u8], to: &mut Vec<u8>| self.answered_with(answer, &kept, to).map(|rest| Made { status: 200, rest, body: answer.len() - rest, length: answer.len() - rest, more: None });
            let log = |size: &Size, passed: Passed| log(size, Passed { kept: &kept, ..passed });
            let mut went = passed((up, conn, held, tag), (level, wait, level.proxy_buffer_size, None), text, (stream, phase), answered, (stays, || None, log)).await;
            if let Went::Ahead(ahead) = &mut went { ahead.yes = yes(&kept); }
            went
        }))
    }
}

async fn ask((up, conn, held, tag): (&Arc<Upstream>, Option<Conn>, crate::upstream::Held, usize), (wait, room, h2, phase): (Option<Duration>, usize, Option<&(bool, Misses)>, Phase), mut text: Vec<u8>, gone: impl Future<Output = ()>, answered: impl Fn(&[u8], &mut Vec<u8>) -> Option<Made>, (stays, asked): (impl Fn() -> bool, impl Fn() -> Option<Request>)) -> Result<Heard, Box<Ahead>> {
    let (busy, begun, mut waited) = (Busy::new(), crate::clock::tick_instant(), false);
    let taken = match conn {
        None => up.take_in_turn(&up.peers[0].addr, tag, h2.is_some(), &mut waited).await,
        conn => conn,
    };
    let ahead = |conn, phase, held| Err(Box::new(Ahead { up: up.clone(), tag, conn, waited, start: begun, phase, _held: held, yes: None }));
    let mut conn = match taken {
        Some(conn) if matches!(conn.stream, Stream::Tcp(_)) => conn,
        other => { recycle(text); return ahead(other, phase, held) }
    };
    let length = text.len();
    if let Some(&(authority, _)) = h2 {
        let mut frame = crate::stream::buffer();
        let framed = conn.h2.as_ref().and_then(|session| session.ask(&text, authority, &mut frame));
        recycle(std::mem::replace(&mut text, frame));
        if framed.is_none() { recycle(text); return ahead(Some(conn), phase, held) }
    }
    let (start, mut failed) = (crate::clock::tick_instant(), None);
    let went = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut conn.stream).poll_write(cx, &text) {
        Poll::Ready(Ok(n)) => n,
        Poll::Ready(Err(e)) => { failed = Some(e); 0 }
        Poll::Pending => 0,
    })).await;
    let (whole, at, mut answer) = (went == text.len(), Instant::now(), Vec::new());
    if whole {
        borrow_timer(&mut conn.timer);
        let read = crate::stream::reset_until(&mut conn.timer, || wait.and_then(|t| at.checked_add(t)), crate::stream::lend(&mut conn.stream, &mut answer, room.min(4096)));
        tokio::select! { biased; () = gone => {}, () = halted() => {}, read = read => failed = read.and_then(Result::err) }
        lend_timer(&mut conn.timer);
    }
    let took = crate::clock::since(start);
    let rest = if h2.is_some() { text[went..].to_vec() } else { Vec::new() };
    text.clear();
    let next = conn.h2.as_ref().filter(|_| h2.is_some()).and_then(|session| {
        let mut plain = crate::stream::buffer();
        match session.whole(&answer, room, &mut plain) {
            Some(next) => Some((next, plain)),
            None => { recycle(plain); None }
        }
    });
    let plain = if h2.is_some() { next.as_ref().map(|(_, plain)| plain) } else { Some(&answer) };
    let ready = plain.and_then(|plain| answered(plain, &mut text)).filter(|_| stays()).and_then(|made| {
        let r = match made.more { Some(_) => Some(Box::new(asked()?)), None => None };
        Some((made, r))
    });
    let Some((mut made, r)) = ready else {
        #[cfg(test)]
        PASSED.set((PASSED.get().0, PASSED.get().1 + 1));
        if let Some((_, misses)) = h2.filter(|_| !answer.is_empty()) { misses.missed(); }
        recycle(text);
        if let Some((_, plain)) = next { recycle(plain); }
        conn.ahead = Some(Box::new(crate::upstream::Sent { answer, went, rest, start, at, failed }));
        return ahead(Some(conn), phase, held)
    };
    #[cfg(test)]
    PASSED.set((PASSED.get().0 + 1, PASSED.get().1));
    if let Some((_, misses)) = h2 { misses.took(); }
    let mut received = answer.len();
    if let Some((next, plain)) = next {
        received = plain.len() - "OK".len();
        recycle(std::mem::replace(&mut answer, plain));
        conn.h2 = Some(Box::new(next));
    }
    let more = match made.more.take().zip(r) {
        Some((more, r)) => Some((more, r, conn)),
        None => { up.put(conn, up.peers[0].addr.clone(), tag); None }
    };
    drop(held);
    Ok(Heard { busy, phase, made, more, text, answer, start, took, went: length, received })
}

async fn passed((up, conn, held, tag): (&Arc<Upstream>, Option<Conn>, crate::upstream::Held, usize), (level, wait, room, h2): (&Level, Option<Duration>, usize, Option<&(bool, Misses)>), text: Vec<u8>, (stream, phase): (&mut Stream, &mut Phase), answered: impl Fn(&[u8], &mut Vec<u8>) -> Option<Made>, (stays, asked, log): (impl Fn() -> bool, impl Fn() -> Option<Request>, impl Fn(&Size, Passed))) -> Went {
    phase.writing();
    let heard = ask((up, conn, held, tag), (wait, room, h2, std::mem::take(phase)), text, crate::stream::gone(stream), answered, (stays, asked)).await;
    let Heard { busy: _busy, phase: _phase, made, more, text, answer, start, took, went, received } = match heard {
        Ok(heard) => heard,
        Err(ahead) => return Went::Ahead(ahead),
    };
    if let Some((more, r, conn)) = more {
        let sent = Box::pin(more.pass((up, conn, tag), (level, &r), (&text, answer, made.status), stream, (start, took, [made.length, went]), log)).await;
        recycle(text);
        return Went::Sent(sent)
    }
    let parts = [&text[..], &answer[made.rest..]];
    let mut pace = Pace::new(0, 0, 0);
    let written = match send_now(stream, &parts, &mut pace).await {
        None => Box::pin(send_the_rest(stream, &parts, &mut pace, send_timeout(level))).await,
        written => written,
    };
    let head = pace.sent.min(text.len() + answer.len() - made.rest - made.body);
    let size = Size { status: if written.is_none() && pace.sent == 0 { LEFT } else { made.status }, head, body: pace.sent - head };
    log(&size, Passed { addr: up.addr_text(0), status: made.status, times: [Duration::ZERO, took, took], bytes: [made.length, received, went], kept: &[] });
    recycle(text);
    recycle(answer);
    Went::Sent(written == Some(true))
}

impl Check {
    pub fn of(at: &crate::conf::Location, uri: &str) -> Option<Check> {
        if !matches!(at.kind, Match::Exact | Match::Prefix | Match::NoRegex) || at.level.log_subrequest || at.level.proxy_h2 { return None }
        let rest = escape_uri(uri.strip_prefix(at.path.as_str())?);
        let mut level = at.level.clone();
        let method = match level.proxy_method.take() {
            None => "GET",
            Some(method) => method.fixed().filter(|m| *m == "HEAD").map(|_| "HEAD")?,
        };
        let to = match Arc::make_mut(level.proxy.as_mut()?).uri.take() {
            Some(to) => to + &rest,
            None => escape_uri(uri),
        };
        (level.internal, level.auth_request) = (false, None);
        level.unguarded = unguarded(&level);
        unsent(&mut level);
        let Some(Short::Proxy(direct)) = Short::of(&level, &at.path) else { return None };
        Some(Check { direct, first: crate::vars::bytes(&format!("{method} {to} HTTP/1.1\r\n")).to_vec(), head: method == "HEAD", room: level.proxy_buffer_size })
    }

    pub fn found(server: &Server, level: &Level) -> Option<(usize, Check)> {
        let uri = level.auth_request.as_ref()?;
        if !server.level.script.is_empty() || !Check::answers(&level.auth_request_set) { return None }
        let ((_, _, redirect), at, _, failed) = route::search(server, uri, &Steps::default());
        if redirect || failed.is_some() { return None }
        Some((at?, Check::of(server.locations.get(at?)?, uri)?))
    }

    pub fn ask<'f>(&'f self, level: &'f Level, r: &Request) -> Option<Asking<'f>> {
        let bodied = !r.body.is_empty() || r.body_file.is_some() || r.shared.unread.borrow().is_some();
        if bodied { return None }
        let ready = self.ready(level, |text| self.asking(r, text))?;
        Some(Box::pin(self.answer(level, ready)))
    }

    fn ready(&self, level: &Level, write: impl FnOnce(&mut Vec<u8>) -> Option<()>) -> Option<(Vec<u8>, Conn, crate::upstream::Held)> {
        let up = &self.direct.up;
        if !up.uncounted() { return None }
        let mut text = crate::stream::buffer();
        if write(&mut text).is_none() { recycle(text); return None }
        let held = up.held(0);
        let Some(conn) = up.take_for(&up.peers[0].addr, level as *const Level as usize, false) else { recycle(text); return None };
        Some((text, conn, held))
    }

    async fn answer(&self, level: &Level, (text, conn, held): (Vec<u8>, Conn, crate::upstream::Held)) -> Result<Yes, Box<Ahead>> {
        let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
        let answered = |answer: &[u8], _: &mut Vec<u8>| self.allowed(answer).map(|head| Made { status: 200, rest: head.len(), body: 0, length: 0, more: None });
        let heard = ask((&self.direct.up, Some(conn), held, level as *const Level as usize), (wait, self.room, None, Phase::default()), text, std::future::pending(), answered, (|| true, || None)).await?;
        recycle(heard.text);
        Ok(Yes { answer: heard.answer, head: heard.made.rest })
    }

    pub fn allowed<'a>(&self, answer: &'a [u8]) -> Option<&'a [u8]> {
        let status = answer.strip_prefix(b"HTTP/1.1 ")?;
        let [b'2', b'0'..=b'9', b'0'..=b'9', b' ' | b'\r', ..] = status else { return None };
        let end = stop(status).filter(|&at| status[at..].starts_with(b"\r\n"))?;
        let (_, length, body) = Direct::headers(&status[end + 2..], |_, _, _| true)?;
        let whole = match length {
            _ if self.head => body.is_empty() && length.is_none_or(|l| number(l).is_some()),
            _ if status.starts_with(b"204") => body.is_empty() && length.is_none_or(|l| l == b"0"),
            length => length? == digits(&mut [0; 20], body.len() as u64),
        };
        let head = &answer[..answer.len() - body.len()];
        (whole && head.len() <= self.room).then_some(head)
    }

    pub fn answers(sets: &[Op]) -> bool {
        let known = |part: &Part| matches!(part, Part::Text(_) | Part::Var(Var::UpstreamHttp(_)));
        sets.iter().all(|op| matches!(op, Op::Set(_, value) if value.0.iter().all(known)))
    }

    pub fn values<'a, 'b>(sets: &'a [Op], head: &'b [u8]) -> impl Iterator<Item = (&'a str, String)> {
        sets.iter().filter_map(move |op| {
            let Op::Set(to, value) = op else { return None };
            let mut all = Vec::new();
            for part in &value.0 {
                match part {
                    Part::Text(text) => join(&mut all, &[&crate::vars::raw(text)]),
                    Part::Var(Var::UpstreamHttp(name)) => {
                        let found = lines(head).skip(1).filter_map(named_line).filter(|line| line.0.eq_ignore_ascii_case(name.as_bytes()));
                        for (i, (_, value)) in found.enumerate() { join(&mut all, &[if i > 0 { b", " } else { b"" }, value]); }
                    }
                    Part::Var(_) => return None,
                }
            }
            Some((to.as_str(), crate::vars::text(&all)))
        })
    }

    pub fn asking(&self, r: &Request, to: &mut Vec<u8>) -> Option<()> {
        let peer = r.peer.get();
        let bodied = ["content-length", "transfer-encoding"].iter().any(|name| header(r, name).is_some());
        if bodied || r.shared.realip.get().is_some() || crate::unix::is(&peer) { return None }
        let (host, line) = (r.host.as_deref().filter(|h| !h.is_empty())?, header(r, "host").filter(|h| !h.is_empty())?);
        let headers = || r.headers.iter().map(|(name, value)| (crate::vars::bytes(name), crate::vars::bytes(value)));
        join(to, &[&self.first]);
        self.direct.given((host, &crate::vars::bytes(line), &crate::vars::bytes(r.request_uri())), (&peer, r.ssl.is_some()), to, |to| headers().filter(|h| forwarded(&h.0)).for_each(|(_, value)| join(to, &[&value, b", "])));
        for (name, value) in headers().filter(|(name, _)| !among(PROXY_DROPPED, name) && !self.direct.leaves(name)) {
            join(to, &[&name, b": ", &value, b"\r\n"]);
        }
        join(to, &[b"\r\n"]);
        Some(())
    }
}

impl Records {
    fn of(level: &Level) -> Option<Records> {
        let p = level.fastcgi.as_deref()?;
        let up = &p.upstream;
        let ours = level.proxy.is_none() && level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && level.fastcgi_cache.is_none() && level.fastcgi_store.is_none()
            && level.fastcgi_hide_header.is_empty() && level.fastcgi_pass_header.is_empty() && level.fastcgi_bind.is_none() && level.fastcgi_limit_rate.0.is_empty()
            && !level.fastcgi_force_ranges && !level.fastcgi_ignore_client_abort && level.fastcgi_buffering && !level.fastcgi_intercept_errors && level.fastcgi_keep_conn;
        let to = !p.unix && p.url.is_none() && up.keepalive.is_some() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !ours || !to { return None }
        let params = crate::params::Ready::of(&level.fastcgi_param, &crate::vars::Files::of(level, ""), level.fastcgi_pass_request_headers)?;
        Some(Records { up: up.clone(), params, server: server_line(level).as_bytes(), after: kept_alive(level).into(), first: level.fastcgi_buffer_size, most: level.fastcgi_buffers.0 * level.fastcgi_buffers.1, chunked: level.chunked, absolute: level.absolute_redirect })
    }

    fn asking(&self, buf: &[u8], (path, host, server_name): (&str, &str, &str), ((local, peer, texts), tls): (Sides<'_>, bool), to: &mut Vec<u8>) -> Option<()> {
        let mut head = lines(buf);
        let line = head.next()?;
        let target = line.strip_prefix(b"GET ")?.strip_suffix(b" HTTP/1.1")?;
        let mut headers: Vec<(&[u8], &[u8])> = Vec::with_capacity(16);
        for line in head { headers.push(named_line(line)?); }
        self.params.write(&crate::params::Line { path, target, line, host, server_name, headers, local, peer, texts, tls }, to)
    }

    fn content(answer: &[u8], to: &mut Vec<u8>) -> Option<Came> {
        let mut came = Came { at: 0, owed: (0, 0), over: false };
        while came.owed == (0, 0) {
            let rest = &answer[came.at..];
            let record = crate::fastcgi::next(rest).ok()?;
            if let Some((len, pad)) = crate::fastcgi::stdout(rest) {
                let end = 8 + len.min(rest.len() - 8);
                let next = end + pad.min(rest.len() - end);
                to.extend_from_slice(&rest[8..end]);
                came.owed = (len + 8 - end, pad + end - next);
                came.at += next;
                continue
            }
            if rest.get(1) == Some(&crate::fastcgi::STDERR) { return None }
            let Some((_, _, total)) = record else { break };
            if total != rest.len() { return None }
            came.over = true;
            break
        }
        Some(came)
    }

    fn length(answer: &[u8], at: usize) -> Option<usize> {
        let (mut rest, mut out, mut length) = (answer, 0, 0);
        while let Some((len, pad)) = crate::fastcgi::stdout(rest) {
            if out < at { length = rest.len().checked_sub(8 + at - out)?; }
            out += len;
            rest = rest.get(8 + len + pad..).unwrap_or_default();
        }
        Some(length)
    }

    fn answered(&self, answer: &[u8], to: &mut Vec<u8>) -> Option<Made> {
        let mut content = crate::stream::buffer();
        let written = Records::content(answer, &mut content).and_then(|came| self.written(&content, came.over, to).map(|w| (came, w)));
        let Some((came, w)) = written else { recycle(content); return None };
        let (status, body, length) = (w.status, content.len() - w.at, Records::length(answer, w.at)?);
        let more = if came.over { recycle(content); None } else { Some(Box::new(More { content, came, at: w.at, length: w.length })) };
        Some(Made { status, rest: answer.len(), body, length, more })
    }

    fn written(&self, head: &[u8], over: bool, to: &mut Vec<u8>) -> Option<Written> {
        let (mut rest, mut seen, mut ctype, mut length, mut status, mut line, mut moved) = (head, 0u32, None, None, None, None, false);
        while !rest.starts_with(b"\r\n") {
            let end = rest.iter().position(|c| !(b' '..=b'~').contains(c)).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let field = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(field).filter(|(n, _)| !n.is_empty() && n.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'))?;
            let Some(known) = GIVEN_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else {
                if among(GIVEN_AWAY, name) || name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-") { return None }
                continue
            };
            if seen & 1 << known != 0 { return None }
            seen |= 1 << known;
            match known {
                0 => ctype = Some(value).filter(|v| !v.is_empty()).map(Some)?,
                1 => length = Some(number(value)?),
                2 => (status, line) = (Some(number(value.get(..3)?)? as u16), Some(value).filter(|v| v.len() > 3)),
                3 if self.absolute && value.starts_with(b"/") => return None,
                3 => moved = true,
                _ => {}
            }
        }
        let (at, body) = (head.len() - rest.len() + 2, &rest[2..]);
        let status = status.unwrap_or(if moved { 302 } else { 200 });
        let bare = matches!(status, 204 | 304);
        if !(200..600).contains(&status) || matches!(status, 206 | 408 | 416 | 444 | 494..=499) || at + 8 > self.first { return None }
        if bare && !(over && body.is_empty() && length.is_none()) || over && (length.is_some_and(|l| l != body.len()) || body.len() > self.most) { return None }
        let told = length.or(over.then_some(body.len()));
        if told.is_none() && !self.chunked { return None }
        if let Some(line) = line { join(to, &[b"HTTP/1.1 ", line, b"\r\n"]) } else if status == 200 { join(to, &[b"HTTP/1.1 200 OK\r\n"]) } else { join(to, &[b"HTTP/1.1 ", digits(&mut [0; 20], status as u64), b" ", reason(status).as_bytes(), b"\r\n"]) }
        join(to, &[self.server]);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        if let Some(ctype) = ctype { join(to, &[b"Content-Type: ", ctype, b"\r\n"]); }
        match told {
            Some(n) if !bare => join(to, &[b"Content-Length: ", digits(&mut [0; 20], n as u64), b"\r\n"]),
            None => join(to, &[b"Transfer-Encoding: chunked\r\n"]),
            _ => {}
        }
        join(to, &[&self.after]);
        for (name, value) in lines(head).filter_map(named_line).filter(|(name, _)| !among(&GIVEN_ONCE[..3], name)) { join(to, &[name, b": ", value, b"\r\n"]); }
        join(to, &[b"\r\n"]);
        if over { join(to, &[body]); }
        Some(Written { status, at, length })
    }

    pub fn pass<'f>(&'f self, level: &'f Level, (buf, found, sides): (&[u8], (&str, &str, &str), Sides<'_>), (stream, phase): (&'f mut Stream, &'f mut Phase), (stays, asked): (impl Fn() -> bool + 'f, impl Fn() -> Option<Request> + 'f), log: impl Fn(&Size, Passed) + 'f) -> Option<Going<'f>> {
        let tag = level as *const Level as usize;
        let mut text = crate::stream::buffer();
        let Some(conn) = self.asking(buf, found, (sides, matches!(stream, Stream::Server(..))), &mut text).filter(|()| self.up.uncounted()).and_then(|()| self.up.take_for(&self.up.peers[0].addr, tag, false)) else {
            recycle(text);
            return None
        };
        Some(Box::pin(passed((&self.up, Some(conn), self.up.held(0), tag), (level, Some(level.fastcgi_read_timeout), level.fastcgi_buffer_size, None), text, (stream, phase), |answer, to| self.answered(answer, to), (stays, asked, log))))
    }
}

impl More {
    async fn pass(self: Box<Self>, (up, conn, tag): (&Arc<Upstream>, Conn, usize), (level, r): (&Level, &Request), (head, mut answer, status): (&[u8], Vec<u8>, u16), stream: &mut Stream, (start, took, [after, went]): (Instant, Duration, [usize; 2]), log: impl Fn(&Size, Passed)) -> bool {
        let More { content, came, at, length } = *self;
        let (addr, before) = (up.peers[0].addr.clone(), answer.len() - after);
        answer.drain(..came.at);
        let raw = Raw { came: Arc::new(std::sync::atomic::AtomicU64::new(after as u64)), before: before as u64, start };
        let home = Some((up.clone(), addr.clone(), tag));
        let stderr = stderr_log(level, r, &format!("fastcgi://{}", addr.with_uri("")));
        let stdout = crate::fastcgi::Stdout::new(conn, (answer, came.owed), level.fastcgi_read_timeout, (home, stderr), Some((level.fastcgi_buffer_size, level.fastcgi_buffers.1)), (raw.came.clone(), before));
        let rest = Rest { conn: Some(Conn::new(Stream::Fastcgi(stdout), Instant::now())), answer: content, end: at, length, chunked: false, rate: 0, started: crate::clock::tick_instant(), wait: None, keep: false, home: None, held: None, trailers: None, slot: None, sizes: fastcgi_sizes(level, true), coder: None, part: None, to: Some(("fastcgi".into(), addr, String::new())), store: None, raw: Some(raw) };
        let mut resp = Response { status, fastcgi: true, upstream_time: Some(vec![[None; 3]]), upstream_bytes: Some(vec![[0; 3]]), ..Response::default() };
        let ending = |_: &Response, to: &mut Vec<u8>| { to.extend_from_slice(b"0\r\n\r\n"); Vec::new() };
        let (written, (bytes, _), _) = super::pass(stream, Box::new(rest), &mut resp, (head, length.is_none()), Pace::new(0, 0, 0), (level, r), (None, ending)).await;
        let whole = resp.upstream_time.iter().flatten().find_map(|t| t[2]).map_or_else(|| crate::clock::since(start), |t| Duration::from_millis(t as u64));
        let [length, received, _] = resp.upstream_bytes.iter().flatten().next().map_or([after, before + after, 0], |b| b.map(|n| n as usize));
        log(&Size { status: resp.status, head: bytes.min(head.len()), body: bytes.saturating_sub(head.len()) }, Passed { addr: up.addr_text(0), status, times: [Duration::ZERO, took, whole], bytes: [length, received, went], kept: &[] });
        written && resp.cut.is_none()
    }
}

impl Text {
    fn of(level: &Level) -> Option<Text> {
        let Some(Op::Return(code, text, _)) = level.script.first() else { return None };
        let (code, text) = (*code, text.fixed().filter(|t| (1..=4096).contains(&t.len()))?);
        let ordinary = (200..600).contains(&code) && !(300..400).contains(&code) && ![204, 206, 408, 444, 499].contains(&code) && !(494..=497).contains(&code);
        if !ordinary || error_page_for(&level.error_page, code, true).is_some() { return None }
        let mut head = started(level, code);
        let date_at = head.len();
        crate::clock::date_line(|line| head += line);
        head += &format!("Content-Type: {}\r\nContent-Length: {}\r\n", content_type(level, ""), crate::vars::bytes(text).len());
        let kept_at = crate::vars::bytes(&head).len();
        let kept = kept_at..kept_at + kept_alive(level).len();
        head += &kept_alive(level);
        head += &added(level, code)?;
        let mut answer = crate::vars::bytes(&head);
        let text_at = answer.len();
        answer.extend(crate::vars::bytes(text));
        Some(Text { code, date_at, answer: Mutex::new((i64::MIN, answer)), kept, text_at, length: crate::vars::bytes(text).len(), plain: simple(level), block: Mutex::new((i64::MIN, Default::default())), streamed: Mutex::new((i64::MIN, Default::default())) })
    }

    fn closing_head(&self) -> usize {
        self.text_at - self.kept.len() + CLOSE.len()
    }

    fn dated(&self) -> MutexGuard<'_, (i64, Vec<u8>)> {
        let now = crate::clock::seconds();
        let mut kept = self.answer.lock().unwrap_or_else(|e| e.into_inner());
        let (at, answer) = &mut *kept;
        if *at != now {
            crate::clock::date_line(|line| answer[self.date_at..self.date_at + line.len()].copy_from_slice(line.as_bytes()));
            *at = now;
        }
        kept
    }

    fn made<T: Clone>(&self, kept: &Mutex<(i64, T)>, make: impl FnOnce(&[u8], &[u8]) -> T) -> T {
        let answer = self.dated();
        let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
        if kept.0 != answer.0 { *kept = (answer.0, make(&answer.1[..self.text_at - 4], &answer.1[self.text_at..])); }
        kept.1.clone()
    }

    pub(crate) fn block_and_text(&self) -> (Vec<u8>, Vec<u8>) {
        self.made(&self.block, |head, text| (crate::h2::fixed_block(head).unwrap_or_default(), text.to_vec()))
    }

    pub(crate) fn streamed(&self) -> crate::h3::Ready {
        self.made(&self.streamed, crate::h3::Ready::of)
    }

    #[cfg(test)]
    pub(crate) fn sent_over_h2(&self) -> bool {
        self.block.lock().unwrap().0 != i64::MIN
    }

    #[cfg(test)]
    pub(crate) fn used_over_h3(&self) -> bool {
        std::mem::replace(&mut self.streamed.lock().unwrap().0, i64::MIN) != i64::MIN
    }

    fn write(&self, close: bool, stream: &mut Stream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        let kept = self.dated();
        let size = Size { status: self.code, head: if close { self.closing_head() } else { self.text_at }, body: self.length };
        if stream.is_plain() && !close { return Some((put(stream, cx, &kept.1)?, size)) }
        ROOM.with_borrow_mut(|room| {
            room.clear();
            if close {
                room.extend_from_slice(&kept.1[..self.kept.start]);
                room.extend_from_slice(CLOSE.as_bytes());
                room.extend_from_slice(&kept.1[self.kept.end..]);
            } else { room.extend_from_slice(&kept.1) }
            drop(kept);
            Some((put(stream, cx, room)?, size))
        })
    }
}

impl Files {
    fn of(level: &Level) -> Option<Files> {
        const OWN: &[&str] = &["accept-ranges", "content-range", "content-encoding"];
        let plain = level.root_vars.is_none() && level.alias_vars.is_none() && level.memcached.is_none() && !level.stub_status && !level.empty_gif && !level.flv && !level.mp4
            && level.gzip_static.is_none() && level.directio.is_none() && level.aio_pool.is_none() && level.max_ranges.is_none()
            && level.disable_symlinks.0 == crate::symlinks::OFF && (level.open_file_cache.is_none() || level.open_file_cache_use.min_uses <= 1)
            && !level.add_header.iter().any(|h| OWN.iter().any(|own| h.0.eq_ignore_ascii_case(own)));
        let known = |part: &Part| match part { Part::Text(text) => crate::vars::plain(text.as_bytes()), Part::Var(var) => matches!(var, Var::Uri) };
        let tries = level.try_files.as_ref().is_none_or(|tf| level.alias.is_none() && tf.files.iter().all(|(name, _)| name.0.iter().all(known)));
        if !plain || !tries { return None }
        let (base, cut) = match &level.alias { Some(alias) => (alias, level.alias_len?), None => (&level.root, 0) };
        let expires = match &level.expires { Some((modified, value)) => expires::read(value.fixed()?, *modified).ok()?, None => expires::Expires::Off };
        Some(Files {
            base: base.clone(), cut, most: if level.sendfile { PIECE / 2 } else { PIECE },
            before: started(level, 200).into(), partial: started(level, 206).into(), kept: kept_alive(level).into(), expires, after: crate::vars::bytes(&added(level, 200)?), plain: simple(level),
            indexed: !level.random_index && level.index.iter().all(|name| name.fixed().is_some()),
            zips: Zips::of(level),
        })
    }

    fn zipped(&self, uri: &str) -> bool {
        self.zips.as_ref().is_some_and(|zips| zips.touches(uri))
    }

    fn leaves(&self, level: &Level, path: &str) -> bool {
        let Some(zips) = &self.zips else { return false };
        match (path.ends_with('/'), &level.try_files) {
            (true, None) => zips.index,
            (true, Some(_)) => false,
            (false, tries) => (tries.is_none() || zips.asked_first) && zips.touches(path),
        }
    }

    fn open(&self, level: &Level, path: &std::path::Path, range: Option<Span>) -> crate::ofc::Opened {
        match &level.open_file_cache {
            None => kept::open(path, |len| range.map_or(len <= self.most, |span| span.fits(len, self.most)), range.is_some()).map(|(file, meta)| (crate::ofc::Handle::Shared(file), meta)),
            Some(cache) => cache.open_walked(path, level.open_file_cache_use, crate::clock::seconds() as u64, None, |p| nonblocking(p, None)),
        }
    }

    fn tested(&self, level: &Level, path: &std::path::Path) -> std::io::Result<std::fs::Metadata> {
        if level.open_file_cache.is_none() { std::fs::metadata(path) } else { self.open(level, path, None).map(|(_, meta)| meta) }
    }

    fn index<'a>(&self, level: &'a Level, uri: &str) -> Option<Cow<'a, str>> {
        if !self.indexed { return None }
        let dir = twinx_engine::try_files::under(&self.base, uri.get(self.cut..)?);
        let mut dir_tested = false;
        for name in level.index.iter().filter_map(|name| name.fixed()) {
            if name.starts_with('/') { return Some(Cow::Borrowed(name)) }
            match self.tested(level, &dir.join(os_path(name))) {
                Ok(_) => return Some(Cow::Owned(format!("{uri}{name}"))),
                Err(e) if e.raw_os_error() != Some(libc::ENOENT) => return None,
                Err(_) if !dir_tested && !self.tested(level, &dir).is_ok_and(|meta| meta.is_dir()) => return None,
                Err(_) => dir_tested = true,
            }
        }
        None
    }

    fn found<'a>(&self, level: &'a Level, asked: &Asked) -> Tried<'a> {
        let Some(tf) = &level.try_files else {
            if asked.path.ends_with('/') { return self.index(level, &asked.path).map_or(Tried::Left, Tried::Moved) }
            let Some(rest) = asked.path.get(self.cut..) else { return Tried::Left };
            return self.open(level, &twinx_engine::try_files::under(&self.base, rest), asked.range).map_or(Tried::Left, Tried::File)
        };
        for (name, wants_dir) in &tf.files {
            let name = match &name.0[..] {
                [Part::Var(_)] => Cow::Borrowed(&*asked.path),
                parts => Cow::Owned(parts.iter().map(|part| match part { Part::Text(text) => text.as_str(), Part::Var(_) => &asked.path }).collect()),
            };
            let path = twinx_engine::try_files::under(&self.base, &name);
            let zipped = !*wants_dir && self.zipped(&name);
            let got = if (*wants_dir || zipped) && level.open_file_cache.is_none() { std::fs::metadata(&path).map(|meta| (None, meta)) } else { self.open(level, &path, asked.range).map(|(file, meta)| (Some(file), meta)) };
            match got {
                Ok((_, meta)) if meta.is_dir() != *wants_dir => {}
                Ok((Some(file), meta)) if !*wants_dir && !zipped => {
                    if let Cow::Owned(name) = name { let _ = asked.found.set(name); }
                    return Tried::File((file, meta))
                }
                Ok(_) if name.ends_with('/') => return self.index(level, &name).map_or(Tried::Left, Tried::Moved),
                Ok(_) => return Tried::Left,
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
                Err(_) => return Tried::Left,
            }
        }
        Tried::Missing
    }

    fn settled<'a, 'b>(&'a self, (server, level): (&'a Server, &'a Level), asked: &mut Asked<'b>, fits: impl Fn(&Level) -> bool) -> Option<(&'a Level, &'a Files, Opened)> where 'a: 'b {
        let (mut level, mut files) = (level, self);
        for moves in 0..=MOST_MOVES {
            if files.leaves(level, &asked.path) { return None }
            if level.try_files.is_none() && !fits(level) && !asked.path.ends_with('/') { return None }
            match files.found(level, asked) {
                Tried::File(file) => return fits(level).then_some((level, files, file)),
                Tried::Missing if moves < MOST_MOVES => {
                    let Fallback::Uri(uri) = &level.try_files.as_ref()?.fallback else { return None };
                    (level, files) = moved(server, asked, Cow::Borrowed(uri.fixed()?))?;
                }
                Tried::Moved(uri) if moves < MOST_MOVES => (level, files) = moved(server, asked, uri)?,
                _ => return None,
            }
        }
        None
    }

    fn read(&self, level: &Level, asked: &Asked, (file, meta): Opened, most: u64, room: &mut Vec<u8>) -> Option<Size> {
        if !meta.is_file() { return None }
        let (start, end) = match asked.range {
            Some(span) => span.part(meta.len()).filter(|(start, end)| end - start <= most)?,
            None => (0, meta.len()),
        };
        if !asked.head && end - start > most { return None }
        room.clear();
        self.head(level, asked, &meta, asked.range.map(|_| (start, end)), room)?;
        let head = room.len();
        if !asked.head {
            room.resize(head + (end - start) as usize, 0);
            file.read_exact_at(&mut room[head..], start).ok()?;
        }
        #[cfg(test)]
        if level.gzip || level.try_files.is_some() || asked.range.is_some() || asked.path.as_ptr() != asked.target.as_ptr() { TRIED.set(TRIED.get() + 1) }
        Some(Size { status: if asked.range.is_some() { 206 } else { 200 }, head, body: room.len() - head })
    }

    fn write(&self, level: &Level, asked: &Asked, file: Opened, stream: &mut Stream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        ROOM.with_borrow_mut(|room| {
            let size = self.read(level, asked, file, self.most, room)?;
            Some((put(stream, cx, room)?, size))
        })
    }

    fn part<T>(&self, level: &Level, asked: &Asked, file: Opened, most: u64, of: impl FnOnce(&[u8], &[u8]) -> Option<T>) -> Option<(T, Size)> {
        ROOM.with_borrow_mut(|room| {
            let size = self.read(level, asked, file, self.most.min(most), room)?;
            let (head, data) = room.split_at(size.head);
            let size = Size { head: head.len() - self.kept.len() + CLOSE.len(), ..size };
            Some((of(&head[..head.len() - 4], data)?, size))
        })
    }

    fn head(&self, level: &Level, asked: &Asked, meta: &std::fs::Metadata, part: Option<(u64, u64)>, out: &mut Vec<u8>) -> Option<()> {
        const YEAR_10000: u64 = 253_402_300_800;
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        if matches!(self.expires, expires::Expires::Modified(_)) && mtime >= YEAR_10000 { return None }
        out.extend_from_slice(if part.is_some() { &self.partial } else { &self.before });
        crate::clock::date_line(|line| out.extend_from_slice(line.as_bytes()));
        out.extend_from_slice(b"Content-Type: ");
        out.extend(crate::vars::bytes(&content_type(level, exten(asked.uri()))));
        out.extend_from_slice(b"\r\nContent-Length: ");
        out.extend_from_slice(digits(&mut [0; 20], part.map_or(meta.len(), |(start, end)| end - start)));
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(if asked.close { CLOSE.as_bytes() } else { &self.kept });
        out.extend_from_slice(b"Last-Modified: ");
        out.extend_from_slice(expires::http_date(mtime as i64).as_bytes());
        out.extend_from_slice(b"\r\n");
        if level.etag { let _ = write!(out, "ETag: \"{mtime:x}-{:x}\"\r\n", meta.len()); }
        if part.is_none() { out.extend_from_slice(b"Accept-Ranges: bytes\r\n"); }
        if let Some((expires, control)) = expires::headers(self.expires, Some(mtime as i64)) { let _ = write!(out, "Expires: {expires}\r\nCache-Control: {control}\r\n"); }
        out.extend_from_slice(&self.after);
        if let Some((start, end)) = part {
            out.truncate(out.len() - 2);
            let _ = write!(out, "Content-Range: bytes {start}-{}/{}\r\n\r\n", end - 1, meta.len());
        }
        Some(())
    }
}

#[cfg(test)]
thread_local! { pub(crate) static TRIED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) } }

#[cfg(test)]
thread_local! { pub(crate) static PASSED: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) } }

pub fn answer<'a, 'b>(config: &'a Config, listen: SocketAddr, (header_buffer, buf): (usize, &'b [u8]), stream: &mut Stream, keeps: impl Fn(&Level) -> bool, cx: &mut Context) -> Option<Found<'a, 'b>> where 'a: 'b {
    let tls = match stream { Stream::Tcp(_) | Stream::Fresh(_) => false, Stream::Server(..) => true, _ => return None };
    let (server, level, short, mut asked) = found(config, (listen, tls), header_buffer, buf)?;
    let close = asked.close;
    let (level, (left, size)) = match short {
        Short::Proxy(direct) => return (!close && keeps(level)).then_some(Found::Proxied(server, level, direct, asked)),
        Short::Fastcgi(records) => return (!close && keeps(level)).then_some(Found::Scripted(server, level, records, asked)),
        Short::Text(text) => {
            if !close && !keeps(level) { return None }
            (level, text.write(close, stream, cx)?)
        }
        Short::Files(files) => {
            let (level, files, file) = files.settled((server, level), &mut asked, |level| close || keeps(level))?;
            (level, files.write(level, &asked, file, stream, cx)?)
        }
    };
    Some(Found::Answered(Answered { server, level, asked, left, size }))
}

pub fn told(config: &Config, (listen, local, peer): (&SocketAddr, &SocketAddr, &(SocketAddr, u64)), (buf, version): (&[u8], &str), tell: impl FnOnce(&Request)) {
    if let Some(r) = request(config, (listen, local, peer), (buf, version)) { tell(&r) }
}

pub fn request(config: &Config, (listen, local, peer): (&SocketAddr, &SocketAddr, &(SocketAddr, u64)), (buf, version): (&[u8], &str)) -> Option<Request> {
    let (_, _, mut r) = route(config, listen, *local, &crate::vars::text(buf)).ok()?;
    r.line.truncate(r.line.len() - version.len());
    r.line.push_str(version);
    if version == "HTTP/3.0" { r.server_name = server(config, *listen, true, r.host.as_deref(), &Steps::default()).0.name.clone(); }
    r.peer.set(peer.0);
    r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
    Some(r)
}

pub fn listens(config: &Config, listen: SocketAddr, tls: bool) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| on.ssl == tls && !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

fn found<'a, 'b>(config: &'a Config, (listen, tls): (SocketAddr, bool), header_buffer: usize, buf: &'b [u8]) -> Option<(&'a Server, &'a Level, &'a Short, Asked<'b>)> {
    if !buf.ends_with(b"\r\n\r\n") { return None }
    let asked = Asked { tls, ..asked(buf, || route::on_address(config, &listen, false)?.name_flags)? };
    let (server, level, short) = placed(config, (listen, false), &asked, MOST_LINES)?;
    let fits = |server: &Server| { let (number, size) = server.level.large_header_buffers; number > 0 && buf.len() <= size };
    if asked.range.is_some() && !matches!(short, Short::Files(_)) { return None }
    if buf.len() > header_buffer && !(fits(server) && fits(default_of(config, listen, false))) { return None }
    if tls && server.level.ssl_verify_client > 0 || asked.unlogged && !level.access_log.is_empty() { return None }
    Some((server, level, short, asked))
}

fn any(config: &Config, socket: (SocketAddr, bool), fits: impl Fn(&Short) -> bool) -> bool {
    config.servers.iter().any(|s| s.sockets.contains(&socket) && s.locations.iter().any(|l| l.level.short.as_deref().is_some_and(&fits)))
}

pub fn over_h2(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.proxy_protocol) && any(config, (listen, false), Short::over_h2)
}

pub fn over_h3(config: &Config, listen: SocketAddr) -> bool {
    any(config, (listen, true), Short::over_h3)
}

pub(crate) enum Framed { Whole(usize, (Vec<u8>, Vec<u8>)), Proxied(usize) }

pub(crate) fn answer_h2(config: &Config, addrs: &crate::h2::Addrs, header_buffers: (usize, usize), fields: &crate::h2::Block, counted: (u64, usize)) -> Option<Framed> {
        let started = crate::clock::Stamp::now();
    let (server, level, short, asked) = found_h2(config, addrs.0, header_buffers, (fields.fields(), fields.bytes.len()))?;
    if let Short::Proxy(direct) = short { return (addrs.3.as_ref().is_none_or(|s| !s.early) && direct.tries()).then_some(Framed::Proxied(level.http2_chunk_size)) }
    let mut asked = Asked { tls: addrs.3.is_some(), ..asked };
    let file = |head: &[u8], data: &[u8]| Some((crate::h2::fixed_block(head)?, data.to_vec()));
    let (level, (answer, size)) = short.part((server, level), &mut asked, crate::h2::PIPE as u64, Short::over_h2, (Text::block_and_text, file))?;
    asked.log_framed(config, (server, level), addrs, fields, (started, counted, (&size, None)));
    Some(Framed::Whole(level.http2_chunk_size, answer))
}

pub(crate) async fn proxied_h2(config: &Config, addrs: &crate::h2::Addrs, header_buffers: (usize, usize), fields: &crate::h2::Block, counted: (u64, usize), gone: impl Future<Output = ()>) -> Result<(Vec<u8>, Vec<u8>), Option<(Box<Ahead>, crate::clock::Stamp)>> {
    let started = crate::clock::Stamp::now();
    let found = found_fields(config, (addrs.0, false), header_buffers, (fields.fields(), fields.bytes.len())).filter(|(server, ..)| http2(config, addrs.0, server));
    let Some((server, level, Short::Proxy(direct), asked)) = found else { return Err(None) };
    let (asked, up) = (Asked { tls: addrs.3.is_some(), ..asked }, &direct.up);
    if !up.uncounted() { return Err(None) }
    let mut text = crate::stream::buffer();
    let written = direct.asking_h2(fields, (asked.host, &addrs.2.0, asked.tls), &mut text);
    let (tag, held) = (level as *const Level as usize, up.held(0));
    let conn = written.and_then(|()| up.take_for(&up.peers[0].addr, tag, direct.h2.is_some()));
    if written.is_none() || conn.is_none() && (direct.h2.is_some() || !up.crowded()) {
        recycle(text);
        return Err(None)
    }
    let (wait, sized) = (Some(level.proxy_read_timeout).filter(|t| !t.is_zero()), Cell::new(None));
    let answered = |answer: &[u8], to: &mut Vec<u8>| {
        let (body, size) = direct.answered_h2(answer, to)?;
        let made = Made { status: size.status, rest: answer.len() - body.len(), body: body.len(), length: body.len(), more: None };
        sized.set(Some(size));
        Some(made)
    };
    let mut phase = Phase::default();
    phase.writing();
    let heard = ask((up, conn, held, tag), (wait, level.proxy_buffer_size, direct.h2.as_ref(), phase), text, gone, answered, (|| true, || None)).await;
    let Heard { busy: _busy, phase: _phase, made, text, answer, took, went, received, .. } = heard.map_err(|ahead| Some((ahead, started)))?;
    let passed = Passed { addr: up.addr_text(0), status: made.status, times: [Duration::ZERO, took, took], bytes: [made.length, received, went], kept: &[] };
    if let Some(size) = sized.take() { asked.log_framed(config, (server, level), addrs, fields, (started, counted, (&size, Some(passed)))); }
    let told = (text.to_vec(), answer[made.rest..].to_vec());
    recycle(text);
    recycle(answer);
    Ok(told)
}

pub(crate) struct Streamed<'a, 'b> { pub ready: crate::h3::Ready, started: crate::clock::Stamp, server: &'a Server, level: &'a Level, asked: Asked<'b>, size: Size }

impl Streamed<'_, '_> {
    pub(crate) fn log(&self, config: &Config, addrs: &crate::h2::Addrs, fields: &crate::h2::Block, counted: (u64, usize)) {
        self.asked.log_framed(config, (self.server, self.level), addrs, fields, (self.started, counted, (&self.size, None)));
    }
}

pub(crate) fn answer_h3<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, fields: &'b crate::h2::Block, most: u64) -> Option<Streamed<'a, 'b>> where 'a: 'b {
    let started = crate::clock::Stamp::now();
    let (server, level, short, mut asked) = found_h3(config, listen, header_buffer, (fields.fields(), fields.bytes.len()))?;
    let file = |head: &[u8], data: &[u8]| Some(crate::h3::Ready::of(head, data));
    let (level, (ready, size)) = short.part((server, level), &mut asked, most.min(crate::h2::PIPE as u64), Short::over_h3, (Text::streamed, file))?;
    Some(Streamed { ready, started, server, level, asked, size })
}

fn found_h2<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffers: (usize, usize), asked: (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<(&'a Server, &'a Level, &'a Short, Asked<'b>)> {
    let (server, level, short, asked) = found_fields(config, (listen, false), header_buffers, asked)?;
    (http2(config, listen, server) && (short.over_h2() || level.try_files.is_some() || asked.path.ends_with('/'))).then_some((server, level, short, asked))
}

fn found_h3<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, asked: (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<(&'a Server, &'a Level, &'a Short, Asked<'b>)> {
    let (server, level, short, asked) = found_fields(config, (listen, true), (header_buffer, 0), asked)?;
    short.over_h3().then_some((server, level, short, asked))
}

enum Plain { Sec, Known(usize) }

fn plain_name(name: &[u8]) -> Option<Plain> {
    if name.starts_with(b"sec-") && !name.starts_with(b"sec-websocket") && name.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') { return Some(Plain::Sec) }
    NAMES.iter().position(|n| n.as_bytes() == name).filter(|&at| at > 1).map(Plain::Known)
}

fn pseudo(name: &[u8]) -> Option<usize> {
    [&b"method"[..], b"scheme", b"path", b"authority"].iter().position(|p| *p == name)
}

fn found_fields<'a, 'b>(config: &'a Config, socket: (SocketAddr, bool), (first, large): (usize, usize), (mut fields, size): (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<(&'a Server, &'a Level, &'a Short, Asked<'b>)> {
    if size > first.max(large) { return None }
    let shown = |value: &[u8]| value.iter().all(|c| (b' '..=b'~').contains(c));
    let (mut own, mut referer, mut agent, mut seen, mut count) = ([None; 4], None, None, 0u32, 4);
    for (name, value) in fields.by_ref().take(4) {
        if !shown(value) || own[pseudo(name.strip_prefix(b":")?)?].replace(value).is_some() { return None }
    }
    let [Some(method @ (b"GET" | b"HEAD")), Some(b"http" | b"https"), Some(whole), Some(host)] = own else { return None };
    let (path, dot, rest) = target(whole)?;
    if !rest.is_empty() { return None }
    let mut asked = Asked { head: method == b"HEAD", path: path.into(), found: Default::default(), dot, host: plain_host(host)?, host_line: host, target: whole, version: if socket.1 { "HTTP/3.0" } else { "HTTP/2.0" }, referer: None, agent: None, forwarded: None, tls: socket.1, unlogged: false, range: None, close: false };
    let (server, level, short) = placed(config, socket, &asked, MOST_HEADERS)?;
    if matches!(short, Short::Files(files) if files.leaves(level, path)) || matches!(short, Short::Proxy(direct) if direct.asks) { return None }
    for (name, value) in fields {
        count += 1;
        if count > MOST_HEADERS || !shown(value) { return None }
        let Plain::Known(known) = plain_name(name)? else { continue };
        if seen & 1 << known != 0 && name != b"cookie" { return None }
        seen |= 1 << known;
        match known { 2 => agent = Some(value.trim_ascii()), 8 => referer = Some(value.trim_ascii()), _ => {} }
    }
    (asked.referer, asked.agent) = (referer, agent);
    let size = size + 4 * count + 32;
    let fits = size <= first.min(server.level.header_buffer) || size <= large.min(server.level.large_header_buffers.1);
    (fits && server.level.ssl_verify_client == 0).then_some((server, level, short, asked))
}

fn placed<'a>(config: &'a Config, (listen, quic): (SocketAddr, bool), asked: &Asked, most: usize) -> Option<(&'a Server, &'a Level, &'a Short)> {
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, quic, Some(asked.host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < most { return None }
    let (level, short, regex) = short_at(server, &asked.path, &steps)?;
    let (files, scripted) = (matches!(short, Short::Files(_)), matches!(short, Short::Fastcgi(_)));
    if regex && !scripted || asked.head && !files || asked.dot && !files && !scripted { return None }
    Some((server, level, short))
}

fn short_at<'a>(server: &'a Server, path: &str, steps: &Steps) -> Option<(&'a Level, &'a Short, bool)> {
    let ((_, level, redirect), at, regex, failed) = route::search(server, path, steps);
    if at.is_none() || redirect || failed.is_some() { return None }
    Some((level, level.short.as_deref()?, regex.is_some()))
}

fn moved<'a, 'b>(server: &'a Server, asked: &mut Asked<'b>, uri: Cow<'b, str>) -> Option<(&'a Level, &'a Files)> {
    target(uri.as_bytes()).filter(|(path, ..)| path.len() == uri.len())?;
    let (level, Short::Files(files), false) = short_at(server, &uri, &Steps::default())? else { return None };
    if asked.unlogged && !level.access_log.is_empty() { return None }
    asked.path = uri;
    Some((level, files))
}

fn asked(buf: &[u8], flags_for: impl Fn() -> Option<NameFlags>) -> Option<Asked<'_>> {
    let (head, rest) = match buf.strip_prefix(b"GET ") { Some(rest) => (false, rest), None => (true, buf.strip_prefix(b"HEAD ")?) };
    let whole = rest;
    let (path, dot, mut rest) = target(whole)?;
    let target = &whole[..whole.len() - rest.len()];
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut host, mut host_line, mut referer, mut agent, mut seen, mut count, mut odd) = (None, None, None, None, 0u32, 0, false);
    let (mut range, mut close, mut forwarded) = (None, false, None);
    loop {
        if rest == b"\r\n" { return Some(Asked { head, path: path.into(), found: Default::default(), dot, host: host?, host_line: host_line?, target, version: "HTTP/1.1", referer, agent, forwarded, tls: false, unlogged: odd || seen & 1 << 4 != 0, range, close }) }
        let plain = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
        let mut colon = rest.iter().position(|&c| !plain(c))?;
        if rest[colon] != b':' {
            colon = rest.iter().position(|&c| c == b':' || c <= b' ' || c == 0x7f).filter(|&at| rest[at] == b':')?;
            odd = true;
            let flags = flags_for()?;
            if flags.ignore_invalid && !rest[..colon].iter().all(|&c| plain(c) || c == b'_' && flags.underscores) { return None }
        }
        if colon == 0 { return None }
        let (name, after) = (&rest[..colon], &rest[colon + 1..]);
        let end = stop(after).filter(|&at| after[at..].starts_with(b"\r\n"))?;
        let value = &after[..end];
        rest = &after[end + 2..];
        count += 1;
        if count > MOST_LINES || name.len() >= 13 && name[..13].eq_ignore_ascii_case(b"sec-websocket") { return None }
        if WATCHED_LENGTHS & length_bit(colon) == 0 { continue }
        let Some(known) = WATCHED.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else { continue };
        if known > 6 || known != 5 && seen & 1 << known != 0 { return None }
        seen |= 1 << known;
        match known {
            0 => (host, host_line) = (Some(plain_host(spaces_off(value))?), Some(spaces_off(value))),
            2 => agent = Some(spaces_off(value)),
            3 => referer = Some(spaces_off(value)),
            5 => odd |= forwarded.replace(spaces_off(value)).is_some(),
            6 => range = Some(Span::of(spaces_off(value))?),
            1 => {
                close = spaces_off(value).eq_ignore_ascii_case(b"close");
                if !close && !spaces_off(value).eq_ignore_ascii_case(b"keep-alive") { return None }
            }
            _ => {}
        }
    }
}

fn target(rest: &[u8]) -> Option<(&str, bool, &[u8])> {
    let (mut before, mut dot, mut end) = (0, false, rest.len());
    for (at, &c) in rest.iter().enumerate() {
        match c {
            b'/' if before == b'/' => return None,
            b'/' => dot = false,
            b'.' if before == b'/' => return None,
            b'.' => dot = true,
            b'-' | b'_' | b'~' => {}
            _ if c.is_ascii_alphanumeric() => {}
            _ => { end = at; break }
        }
        before = c;
    }
    let (path, after) = rest.split_at(end);
    if path.first() != Some(&b'/') { return None }
    let args = match after.strip_prefix(b"?") {
        Some(args) => &args[args.iter().position(|c| !(c.is_ascii_alphanumeric() || b"/.-_~=&%+".contains(c))).unwrap_or(args.len())..],
        None => after,
    };
    Some((std::str::from_utf8(path).ok()?, dot, args))
}

fn plain_host(value: &[u8]) -> Option<&str> {
    let name = value.iter().position(|&c| c == b':').unwrap_or(value.len());
    let (host, port) = value.split_at(name);
    let mut before = b'.';
    for &c in host {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.' && before != b'.') { return None }
        before = c;
    }
    let port = port.strip_prefix(b":").unwrap_or(b"80");
    if before == b'.' || port.is_empty() || !port.iter().all(u8::is_ascii_digit) || port[0] == b'0' || std::str::from_utf8(port).ok()?.parse::<u16>().is_err() { return None }
    std::str::from_utf8(host).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn ends() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    const ASKED: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    const CLOSING: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

    fn built(http: &str) -> Config {
        let http = if http.contains("listen ") { http.to_string() } else { http.replace("server {", "server { listen 80;") };
        crate::conf::build(&crate::config::parse(&format!("events {{ }} http {{ access_log off; {http} }}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()
    }

    fn address() -> SocketAddr {
        "0.0.0.0:80".parse().unwrap()
    }

    fn taken(http: &str, asked: &str) -> bool {
        let config = built(http);
        listens(&config, address(), false) && found(&config, (address(), false), config.servers[0].level.header_buffer, asked.as_bytes()).is_some()
    }

    #[test]
    fn a_location_that_only_returns_a_text_is_short() {
        for lines in ["", "add_header X-A 1;", "keepalive_timeout 5 9;", "server_tokens off;", "types { }", "tcp_nodelay off;"] {
            assert!(taken(&format!("server {{ location / {{ {lines} return 200 ok; }} }}"), ASKED), "{lines}");
        }
        for code in [200, 201, 400, 404, 500, 503] {
            assert!(taken(&format!("server {{ location / {{ return {code} ok; }} }}"), ASKED), "{code}");
        }
    }

    #[test]
    fn a_location_that_does_anything_else_is_not_short() {
        for lines in [
            "access_log /dev/null p;", "limit_req zone=r;", "limit_conn c 1;", "allow all;", "deny all;", "auth_basic x; auth_basic_user_file f;", "auth_request /x;",
            "mirror /x;", "set_real_ip_from 127.0.0.1;", "internal;", "limit_except GET { deny all; }", "rewrite ^ /x;", "set $x 1;", "if ($arg_a) { return 201 a; }",
            "gzip on;", "gunzip on;", "charset utf-8;", "ssi on;", "sub_filter a b;", "add_before_body /x;", "add_after_body /x;", "expires 1h;",
            "add_trailer X 1;", "add_header X $uri;", "add_header ETag a;", "add_header Last-Modified a;", "userid on;", "post_action /x;", "limit_rate 1k;",
            "try_files /x =404;", "keepalive_timeout 0;", "keepalive_disable safari;", "reset_timedout_connection on;",
        ] {
            let http = format!("log_format p $pipe; limit_req_zone $uri zone=r:1m rate=1r/s; limit_conn_zone $uri zone=c:1m; server {{ location / {{ {lines} return 200 ok; }} }}");
            assert!(!taken(&http, ASKED), "{lines}");
        }
        for returns in ["return 200;", "return 204 x;", "return 302 /x;", "return 404;", "return 444;", "return 200 $uri;", "return 499 x;", "return 497 x;", "error_page 404 /x; return 404 x;"] {
            assert!(!taken(&format!("server {{ location / {{ {returns} }} }}"), ASKED), "{returns}");
        }
        for server in ["set $x 1; location / { return 200 ok; }", "max_headers 5; location / { return 200 ok; }", "location ~ / { return 200 ok; }", "return 200 ok;", "server_name ~^(.)$; location / { return 200 ok; }"] {
            assert!(!taken(&format!("server {{ {server} }}"), ASKED), "{server}");
        }
        for listen in ["listen 80 proxy_protocol;", "listen 81;"] {
            assert!(!taken(&format!("server {{ {listen} location / {{ return 200 ok; }} }}"), ASKED), "{listen}");
        }
    }

    #[test]
    fn only_a_plain_request_is_short() {
        let http = "server { location / { return 200 ok; } }";
        for (line, headers) in [
            ("GET / HTTP/1.1", ""), ("GET /a/b_c-d~?a=1&b=%20 HTTP/1.1", ""), ("GET /? HTTP/1.1", "Connection: Keep-Alive\r\n"), ("GET / HTTP/1.1", "Connection: close\r\n"), ("GET / HTTP/1.1", "connection:  CLOSE \r\n"), ("GET /a.b/c HTTP/1.1", "Sec-Fetch-Mode: cors\r\nSEC-FETCH-DEST: x\r\n"),
            ("GET / HTTP/1.1", "user-agent: x\r\nAccept:*/*\r\nCookie: a=b\r\n"),
            ("GET / HTTP/1.1", "X-Any: 1\r\nCookie: a\r\nCookie: b\r\nAccept: \t\r\nX-B: \u{e9}\r\nAuthorization: x\r\nTE: trailers\r\n"),
        ] {
            assert!(taken(http, &format!("{line}\r\nHost: a:8080\r\n{headers}\r\n")), "{line} {headers}");
        }
        for line in [
            "HEAD / HTTP/1.1", "POST / HTTP/1.1", "get / HTTP/1.1", "GET / HTTP/1.0", "GET / HTTP/1.1 ", "GET /", "GET  / HTTP/1.1", "GET http://a/ HTTP/1.1", "GET * HTTP/1.1", "GET //a HTTP/1.1", "GET /./a HTTP/1.1",
            "GET /a/../b HTTP/1.1", "GET /a.html HTTP/1.1", "GET /%41 HTTP/1.1", "GET /a#b HTTP/1.1", "GET /?a#b HTTP/1.1", "GET /a b HTTP/1.1",
        ] {
            assert!(!taken(http, &format!("{line}\r\nHost: a\r\n\r\n")), "{line}");
        }
        for header in [
            "Connection: close, x", "Connection: closed", "Connection:", "Connection:\tclose", "Connection: close\r\nConnection: close", "Connection: keep-alive, x", "Connection: upgrade", "Host: a", "User-Agent: a\r\nUser-Agent: b", "If-Range: x", "Keep-Alive: 1", "Range: bytes=0-0", "If-None-Match: *", "If-Match: *", "If-Modified-Since: x", "If-Unmodified-Since: x", "Content-Range: x", "Proxy-Authorization: x", "Content-Length: 0", "Transfer-Encoding: chunked",
            "Expect: 100-continue", "Upgrade: websocket", "Sec-WebSocket-Key: x", "X_Under: 1", "X.Dot: 1", "Accept : x", "Accept", ": x", " folded", "Accept: a\nPragma: b", "Accept: a\0", "Accept: a\rb",
        ] {
            assert!(!taken(http, &format!("GET / HTTP/1.1\r\nHost: a\r\n{header}\r\n\r\n")), "{header}");
        }
        for (line, takes) in [("underscores_in_headers on;", [true, false]), ("ignore_invalid_headers off;", [true, true])] {
            let http = http.replace("server {", &format!("server {{ {line}"));
            assert_eq!(["X_Under", "X.Dot"].map(|name| taken(&http, &format!("GET / HTTP/1.1\r\nHost: a\r\n{name}: 1\r\n\r\n"))), takes, "{line}");
        }
        let many = |n: usize| "X-A: 1\r\n".repeat(n);
        assert_eq!([63, 64].map(|n| taken(http, &format!("GET / HTTP/1.1\r\nHost: a\r\n{}\r\n", many(n)))), [true, false]);
        for host in ["", "A", "a.", "a..b", ".a", "a_b", "a:", "a:0", "a:080", "a:65536", "[::1]", "a b"] {
            assert!(!taken(http, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")), "{host}");
        }
        for asked in ["GET / HTTP/1.1\r\n\r\n", &format!("{CLOSING}x"), &CLOSING.repeat(2), "GET / HTTP/1.1\r\nHost: a\r\n", "GET / HTTP/1.1\nHost: a\n\n", "", &format!("{ASKED}x"), &ASKED.repeat(2), &format!("\r\n{ASKED}")] {
            assert!(!taken(http, asked), "{asked}");
        }
    }

    #[test]
    fn a_request_past_the_first_buffer_is_short_when_one_large_buffer_of_both_servers_holds_it() {
        for (default, named, short, long) in [
            ("", "", 8192, 8193), ("large_client_header_buffers 1 2k;", "", 2048, 2049), ("", "large_client_header_buffers 1 2k;", 2048, 2049), ("client_header_buffer_size 4k; large_client_header_buffers 4 2k;", "", 4096, 4097),
            ("client_header_buffer_size 64;", "client_header_buffer_size 4k; large_client_header_buffers 4 512;", 512, 513),
        ] {
            for location in ["return 200 ok;", "", "proxy_pass http://b;"] {
                let http = format!("upstream b {{ server 127.0.0.1:9; keepalive 2; }} server {{ {default} location / {{ }} }} server {{ server_name n; {named} location / {{ {location} }} }}");
                let sized = |size: usize| { let head = "GET / HTTP/1.1\r\nHost: n\r\nCookie: "; format!("{head}{}\r\n\r\n", "c".repeat(size - head.len() - 4)) };
                assert_eq!([short, long].map(|size| taken(&http, &sized(size))), [true, false], "{default} {named} {location}");
            }
        }
    }

    fn taken_over_h2(http: &str, change: &[(&str, Option<&str>)], more: &[(&str, &str)]) -> bool {
        let config = built(http);
        let mut fields = vec![(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a")];
        for (name, value) in change {
            let at = fields.iter().position(|f| f.0 == *name).unwrap();
            match value { Some(value) => fields[at].1 = value, None => { fields.remove(at); } }
        }
        fields.extend(more);
        let size = fields.iter().map(|(n, v)| n.len() + v.len()).sum();
        let fields = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes()));
        over_h2(&config, address()) && found_h2(&config, address(), (config.servers[0].level.header_buffer, config.servers[0].level.large_header_buffers.1), (fields, size)).is_some()
    }

    #[test]
    fn only_a_plain_request_is_short_over_h2() {
        let http = "server { http2 on; location / { return 200 ok; } }";
        let (no, long, longer) = ([], "a".repeat(1024), "a".repeat(8192));
        for (change, more) in [
            (&no[..], &[][..]), (&[(":path", Some("/a/b?c=1"))], &[]), (&[(":scheme", Some("https"))], &[]), (&[(":authority", Some("a:8080"))], &[]), (&[(":path", Some(&format!("/{long}")[..]))], &[]), (&[], &[("referer", &long[..])]),
            (&[], &[("cookie", "a=b"), ("cookie", "c=d"), ("user-agent", "x"), ("sec-fetch-mode", "cors")]),
        ] {
            assert!(taken_over_h2(http, change, more), "{change:?} {more:?}");
        }
        for change in [
            (":method", Some("HEAD")), (":method", Some("POST")), (":scheme", Some("ftp")), (":path", Some("/a.html")), (":path", Some("//a")), (":path", Some("/a#b")), (":path", Some("*")), (":path", Some(&longer)),
            (":authority", Some("A")), (":authority", Some("a_b")), (":method", None), (":scheme", None), (":path", None), (":authority", None),
        ] {
            assert!(!taken_over_h2(http, &[change], &[]), "{change:?}");
        }
        for more in [
            (":method", "GET"), (":x", "1"), ("host", "a"), ("connection", "keep-alive"), ("content-length", "0"), ("te", "trailers"), ("range", "bytes=0-0"), ("if-none-match", "*"), ("expect", "100-continue"),
            ("x-any", "1"), ("sec-websocket-key", "x"), ("sec_a", "1"), ("Accept", "x"), ("accept", "\u{e9}"), ("accept", "a\nb"), ("referer", &longer),
        ] {
            assert!(!taken_over_h2(http, &[], &[more]), "{more:?}");
        }
        assert!(!taken_over_h2(http, &[], &[("accept", "x"), ("accept", "y")]));
        assert!(!taken_over_h2(http, &[], &[("sec-a", "1"); MOST_HEADERS - 3]));
    }

    #[test]
    fn a_location_is_short_over_h2_only_with_headers_that_need_no_care() {
        for (lines, short) in [
            ("", true), ("add_header X-A 1;", true), ("add_header Set-Cookie a=1;", true), ("access_log /dev/null;", true), ("access_log /dev/null combined if=$arg_a;", false), ("add_header Server x;", false), ("add_header Connection x;", false),
            ("add_header Transfer-Encoding chunked;", false), ("add_header Content-Type x;", false), ("add_header X_A 1;", false), ("add_header X-A \"a\nb\";", false),
        ] {
            assert_eq!(taken_over_h2(&format!("server {{ http2 on; location / {{ {lines} return 200 ok; }} }}"), &[], &[]), short, "{lines}");
        }
        for (location, short) in [("return 200 ok;", true), ("", true), ("gzip on;", true), ("gzip on; return 200 ok;", false), ("add_header X_A 1;", false), ("add_header X_A 1; return 200 ok;", false), ("proxy_pass http://b;", true),
            ("proxy_set_header Host $http_host; proxy_set_header X-A $scheme://$http_host$request_uri; proxy_set_header X-M $request_method; proxy_pass http://b;", true), ("proxy_set_header X-A $http_a; proxy_pass http://b;", false)] {
            let http = format!("upstream b {{ server 127.0.0.1:9; keepalive 2; }} server {{ listen 80; http2 on; location / {{ {location} }} }} server {{ listen 81; location / {{ return 200 ok; }} }}");
            assert_eq!(over_h2(&built(&http), address()), short, "{location}");
        }
        let mixed = "server { http2 on; location / { } location /t { return 200 ok; } }";
        for (method, path, short) in [("GET", "/t", true), ("HEAD", "/t", false), ("GET", "/t.a", false), ("GET", "/a.b", true), ("HEAD", "/a.b", true), ("POST", "/a.b", false)] {
            assert_eq!(taken_over_h2(mixed, &[(":method", Some(method)), (":path", Some(path))], &[]), short, "{method} {path}");
        }
        for (log, short) in [("$http2", false), ("$server_protocol $scheme", true), ("$ssl_protocol", false), ("$request $request_length", true)] {
            assert_eq!(taken_over_h2(&format!("log_format f '{log}'; server {{ http2 on; location / {{ access_log /dev/null f; }} }}"), &[], &[]), short, "{log}");
        }
        for server in ["location / { return 200 ok; }", "http2 on; ssl_verify_client optional_no_ca; location / { return 200 ok; }", "http2 on; listen 80 proxy_protocol; location / { return 200 ok; }"] {
            assert!(!taken_over_h2(&format!("server {{ {server} }}"), &[], &[]), "{server}");
        }
    }

    #[test]
    fn a_text_or_a_file_is_looked_for_over_h3_only_on_an_address_that_has_one() {
        for (http, any, taken) in [
            ("server { listen 80 quic; location / { return 200 ok; } }", true, true), ("server { listen 80 quic; location / { add_header Server x; return 200 ok; } }", true, true),
            ("server { listen 80 quic; location / { } location /t { return 200 ok; } }", true, true), ("server { listen 80 quic; location / { } }", true, true), ("server { listen 80 quic; location / { add_header X-A $uri; } }", false, false),
            ("log_format p '$http3 $ssl_protocol'; server { listen 80 quic; location / { access_log /dev/null p; } }", false, false),
            ("server { listen 80 quic; location / { access_log /dev/null; return 200 ok; } }", true, true), ("server { listen 80 quic; location / { access_log /dev/null; } }", true, true),
            ("server { listen 80; location / { return 200 ok; } }", false, false), ("server { listen 80 quic; location / { add_header X-A $uri; } } server { listen 81 quic; listen 80; location / { return 200 ok; } }", false, false),
            ("upstream b { server 127.0.0.1:9; keepalive 2; } server { listen 80 quic; location / { proxy_pass http://b; } }", false, false), ("upstream b { server 127.0.0.1:9; keepalive 2; } server { listen 80 quic; location / { proxy_pass http://b; } location /t { return 200 ok; } }", true, false),
        ] {
            let config = built(&format!("ssl_reject_handshake on; {http}"));
            assert_eq!(over_h3(&config, address()), any, "{http}");
            if http.contains("proxy_pass") { assert!(matches!(config.servers[0].locations[0].level.short.as_deref(), Some(Short::Proxy(_))), "{http}"); }
            let fields = [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "a")];
            let fields = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes()));
            assert_eq!(over_h3(&config, address()) && found_h3(&config, address(), 1024, (fields, 42)).is_some(), taken, "{http}");
        }
    }

    #[test]
    fn a_connection_takes_the_short_path_only_while_it_is_kept_and_a_request_comes_alone() {
        let _busy = super::super::tests::serving_on();
        let long = ASKED.replace("Host", &format!("Cookie: {}\r\nHost", "c".repeat(2000)));
        crate::stream::block_on(async {
            for (lines, sent, want) in [
                ("", &[&[ASKED][..], &[ASKED]][..], &[true, true][..]),
                ("keepalive_requests 2;", &[&[ASKED], &[ASKED]], &[true, false]),
                ("keepalive_time 1ms;", &[&[ASKED]], &[false]),
                ("", &[&["GET / HT", "TP/1.1\r\nHost: a\r\n\r\n"], &[ASKED]], &[false, true]),
                ("", &[&[ASKED], &[CLOSING]], &[true, true]),
                ("keepalive_requests 1;", &[&[CLOSING]], &[true]),
                ("", &[&[&long], &[&long[..1500], &long[1500..]], &[&long]], &[true, false, true]),
            ] {
                let config = Arc::new(built(&format!("server {{ location / {{ {lines} return 200 ok; }} }}")));
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                client.set_nodelay(true).unwrap();
                let stream = listener.accept().await.unwrap().0;
                let _task = crate::clock::spawn_local(serving(config.clone(), stream.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                tokio::time::sleep(Duration::from_millis(10)).await;
                for (pieces, short) in sent.iter().zip(want) {
                    let level = &config.servers[0].locations[0].level;
                    let Some(Short::Text(text)) = level.short.as_deref() else { unreachable!() };
                    let closing = pieces.concat() == CLOSING;
                    let kept = &text.answer;
                    kept.lock().unwrap().0 = i64::MIN;
                    for piece in *pieces {
                        client.write_all(piece.as_bytes()).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let mut got = Vec::new();
                    while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                    assert_eq!(kept.lock().unwrap().0 != i64::MIN, *short, "{lines} {pieces:?}");
                    if closing { assert_eq!(client.read(&mut [0]).await.unwrap(), 0, "{lines}"); }
                }
            }
        });
    }

    const PASSES: &str = "upstream b { server 127.0.0.1:9; keepalive 2; } server { location / { LINES proxy_pass http://b; } }";
    const CACHES: &str = "proxy_cache_path /tmp/twinx-short-cache keys_zone=z:1m; fastcgi_cache_path /tmp/twinx-short-records keys_zone=f:1m;";
    const ANSWER: &str = "HTTP/1.1 200 OK\r\nServer: b\r\nDate: x\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\nETag: \"a\"\r\nX-One: 1\r\nx-one:  2 \r\n\r\nok";

    #[test]
    fn a_location_that_only_passes_the_request_on_is_short() {
        for lines in ["", "proxy_set_header Connection \"\";", "proxy_read_timeout 1s;", "proxy_next_upstream off;", "keepalive_timeout 5 9;", "error_page 502 /x;", "access_log /dev/null;", "proxy_hide_header X-A;",
            "proxy_set_header X-A 1;", "proxy_set_header Host $host;", "proxy_set_header Upgrade '';", "proxy_set_header X-A '$remote_addr $scheme'; proxy_set_header X-B $proxy_add_x_forwarded_for;",
            "add_header X-A 1;", "add_header X-A '' always; add_header X-A 2 always;",
            "proxy_set_header Host $http_host;", "proxy_set_header X-A $request_uri;", "proxy_set_header X-A $request_method;", "proxy_set_header X-A $scheme://$http_host$request_uri;", "proxy_http_version 2;"] {
            assert!(taken(&PASSES.replace("LINES", lines), ASKED), "{lines}");
        }
        for uri in ["/", "/app", "/app/", "/a-b_c~d/e.f"] {
            assert!(taken(&PASSES.replace("LINES", "").replace("http://b", &format!("http://b{uri}")), ASKED), "{uri}");
        }
        for lines in [
            "proxy_set_header X-A $http_a;", "proxy_set_header X-A $request_uri$http_a;", "proxy_set_header X-A $uri;", "proxy_set_header X-A $request;", "proxy_set_header Connection close;", "proxy_set_header TE x;", "proxy_set_header Content-Length 0;", "proxy_cookie_path / /a;", "proxy_cookie_domain a b;", "proxy_cookie_flags a secure;", "proxy_http_version 1.0;", "proxy_method GET;", "proxy_set_body x;", "proxy_pass_request_headers off;",
            "proxy_hide_header Content-Type;", "proxy_pass_header Server;", "proxy_store on;", "proxy_bind 127.0.0.1;", "proxy_limit_rate 1k;", "proxy_force_ranges on;", "proxy_ignore_client_abort on;",
            "proxy_buffering off;", "add_header X-A $uri;", "add_header X-A 1; add_header X-B $upstream_status always;", "add_header ETag 1;", "add_header Last-Modified '';", "add_header Content-Type a/b;", "add_header Connection close;", "add_header Server a;", "add_header Location /a;", "add_header X_A 1;", "add_header X-A 'a\tb';", "access_log /dev/null combined gzip;", "limit_except GET { deny all; }", "auth_request /x;", "mirror /x;", "gzip on;", "expires 1h;", "limit_rate 1k;", "rewrite ^/a /x;", "keepalive_timeout 0;",
            "proxy_cache z;", "proxy_http_version 2; proxy_pass_trailers on;",
        ] {
            assert!(!taken(&format!("{CACHES} {}", PASSES.replace("LINES", lines)), ASKED), "{lines}");
        }
        for asked in [ASKED.replace("GET", "HEAD"), ASKED.replace("/ ", "/a.html ")] {
            assert!(!taken(&PASSES.replace("LINES", ""), &asked), "{asked}");
        }
        for (from, to) in [("keepalive 2;", "server 127.0.0.1:8; keepalive 2;"), ("keepalive 2;", "keepalive 0;"), ("127.0.0.1:9", "unix:/x"), ("127.0.0.1:9", "127.0.0.1:9 down"), ("server 127.0.0.1:9", "zone u 64k; resolver 127.0.0.1; server b.test:9 resolve"), ("http://b", "http://b/?a=1"), ("http://b", "http://b/%20"), ("http://b", "http://b/a//b"), ("http://b", "http://b/$uri"), ("pass http://b;", "pass http://b; grpc_pass b;"), ("pass http://b;", "pass http://b; scgi_pass b;"), ("pass http://b;", "pass http://b; uwsgi_pass b;"), ("http://b", "http://b$uri"), ("http://b", "https://b")] {
            assert!(!taken(&PASSES.replace("LINES", "").replace(from, to), ASKED), "{to}");
        }
        let under = PASSES.replace("LINES", "").replace("location /", "location /a/");
        assert_eq!(["/a/ ", "/a "].map(|path| taken(&under, &ASKED.replace("/ ", path))), [true, false]);
    }

    #[test]
    fn a_request_that_closes_is_not_passed_on_the_short_path() {
        crate::stream::block_on(async {
            for http in [PASSES, RECORDS] {
                let config = built(&http.replace("LINES", ""));
                let (_client, server) = ends().await;
                let mut stream = Stream::Tcp(server);
                for (asked, keeps, short) in [(ASKED, true, true), (ASKED, false, false), (CLOSING, true, false)] {
                    let found = std::future::poll_fn(|cx| Poll::Ready(answer(&config, address(), (1024, asked.as_bytes()), &mut stream, |_| keeps, cx).is_some())).await;
                    assert_eq!(found, short, "{http} {asked} {keeps}");
                }
            }
        });
    }

    #[test]
    fn a_backend_whose_connections_are_counted_is_not_asked_on_the_short_path() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            for (conns, shared, short) in [("", "", true), (" max_conns=9", "", false), ("", "zone", false), ("", "counts", false)] {
                for http in [PASSES, RECORDS] {
                    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let up = backend.local_addr().unwrap();
                    let config = built(&http.replace("LINES", "").replace("127.0.0.1:9", &format!("{up}{conns}")));
                    let level = &config.servers[0].locations[0].level;
                    let (_client, server) = ends().await;
                    let mut stream = Stream::Tcp(server);
                    let kept = |up: &Arc<Upstream>, stream| {
                        if shared == "zone" { up.share().unwrap(); }
                        if shared == "counts" { up.share_placed(crate::shm::zone("short counts", 65536).unwrap()).unwrap(); }
                        up.put(Conn::new(Stream::Tcp(stream), Instant::now()), up.peers[0].addr.clone(), level as *const Level as usize);
                    };
                    let other = TcpStream::connect(up).await.unwrap();
                    let passes = match level.short.as_deref() {
                        Some(Short::Proxy(direct)) => { kept(&direct.up, other); direct.pass(level, (ASKED.as_bytes(), ("a", b"a"), &address()), (&mut stream, &mut Phase::default()), || true, |_, _| {}).is_some() }
                        Some(Short::Fastcgi(records)) => { kept(&records.up, other); records.pass(level, (ASKED.as_bytes(), ("/", "a", "n"), (address(), address(), &Default::default())), (&mut stream, &mut Phase::default()), (|| true, || None), |_, _| {}).is_some() }
                        _ => unreachable!(),
                    };
                    assert_eq!(passes, short, "{conns} {shared} {http}");
                }
            }
        });
    }

    #[test]
    fn an_answer_that_comes_when_the_connection_is_no_longer_kept_is_left_to_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            for stays in [true, false] {
                let config = built(&PASSES.replace("LINES", ""));
                let (level, up) = (&config.servers[0].locations[0].level, &direct(&config).up);
                let ((mut other, conn), (_client, server)) = (ends().await, ends().await);
                up.put(Conn::new(Stream::Tcp(conn), Instant::now()), up.peers[0].addr.clone(), level as *const Level as usize);
                let (mut stream, mut phase) = (Stream::Tcp(server), Phase::default());
                let passing = direct(&config).pass(level, (ASKED.as_bytes(), ("a", b"a"), &address()), (&mut stream, &mut phase), || stays, |_, _| {}).unwrap();
                let answers = async {
                    assert!(other.read_buf(&mut Vec::new()).await.unwrap() > 0);
                    other.write_all(ANSWER.as_bytes()).await.unwrap();
                };
                let (went, ()) = tokio::join!(passing, answers);
                assert_eq!(matches!(went, Went::Sent(true)), stays);
            }
        });
    }

    fn direct(config: &Config) -> &Direct {
        let Some(Short::Proxy(direct)) = config.servers[0].locations[0].level.short.as_deref() else { panic!() };
        direct
    }

    fn host_line_of(asked: &str) -> &[u8] {
        lines(asked.as_bytes()).filter_map(named_line).find(|(name, _)| name.eq_ignore_ascii_case(b"host")).unwrap().1
    }

    #[test]
    fn a_backend_gets_the_request_with_its_own_host_and_no_connection() {
        for (tls, lines, headers, want) in [
            ("", "Host: h\r\nConnection: keep-alive\r\naccept:*/*\r\nCookie:  a=b \r\nPragma:\r\n", "Host: b\r\naccept: */*\r\nCookie: a=b\r\nPragma: \r\n"),
            ("", "X-A: 1\r\nTe: x\r\nHost: h\r\nX-B: \t2\r\nx-a: 3\r\n", "Host: b\r\nX-A: 1\r\nX-B: \t2\r\nx-a: 3\r\n"),
            ("proxy_set_header X-A 'a $scheme $host'; proxy_set_header host $host; proxy_set_header X-R $remote_addr;", "x-a: 1\r\nHost: h:81\r\nX-B: 2\r\nX-R: 3\r\n", "X-A: a http h\r\nhost: h\r\nX-R: 1.2.3.4\r\nX-B: 2\r\n"),
            ("proxy_set_header Host $http_host; proxy_set_header X-U $http_host$request_uri; proxy_set_header X-M $request_method;", "x-m: 1\r\nHost:  h:81 \r\nX-B: 2\r\n", "Host: h:81\r\nX-U: h:81/a?b\r\nX-M: GET\r\nX-B: 2\r\n"),
            ("proxy_set_header Accept ''; proxy_set_header Host '';", "Host: h\r\naccept: x\r\nX-B: 2\r\n", "X-B: 2\r\n"),
            ("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "Host: h\r\n", "X-Forwarded-For: 1.2.3.4\r\nHost: b\r\n"),
            ("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "x-forwarded-for: a\r\nHost: h\r\nX_Forwarded_For: b\r\n", "X-Forwarded-For: a, b, 1.2.3.4\r\nHost: b\r\nX_Forwarded_For: b\r\n"),
        ].into_iter().flat_map(|case| [(false, case), (true, case)]).map(|(tls, (lines, headers, want))| (tls, lines, headers, if tls { want.replace("a http h", "a https h") } else { want.to_string() })) {
            let (config, mut sent) = (built(&PASSES.replace("LINES", lines)), Vec::new());
            let asked = format!("GET /a?b HTTP/1.1\r\n{headers}\r\n");
            let host_line = host_line_of(&asked);
            direct(&config).asking(asked.as_bytes(), (("h", host_line), &"1.2.3.4:5".parse().unwrap(), tls), &mut sent).unwrap();
            assert_eq!(String::from_utf8(sent).unwrap(), format!("GET /a?b HTTP/1.1\r\n{want}\r\n"), "{lines}");
        }
    }

    #[test]
    fn the_end_of_a_line_is_found_at_any_place() {
        for at in 0..20 {
            for end in [0, b'\r', b'\n'] {
                let mut line = [b'\t', 0xff, 0x80, 0x8d, 14, b' ', 1].repeat(4);
                assert_eq!(stop(&line), None);
                line[at] = end;
                assert_eq!(stop(&line), Some(at));
            }
        }
    }

    #[test]
    fn only_a_plain_answer_that_is_all_there_is_short() {
        let config = built(&PASSES.replace("LINES", "keepalive_timeout 5 9;"));
        let mut to = Vec::new();
        assert_eq!(direct(&config).answered(ANSWER.as_bytes(), &mut to), Some(ANSWER.len() - 2));
        let got = String::from_utf8(to).unwrap();
        assert!(got.starts_with(&format!("HTTP/1.1 200 OK\r\n{SERVER_LINE}Date: ")), "{got}");
        assert!(got.ends_with(" GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=9\r\nETag: \"a\"\r\nX-One: 1\r\nx-one: 2\r\n\r\n"), "{got}");
        for (from, to) in [
            ("200 OK", "204 No Content"), ("200 OK", "200 Fine"), ("HTTP/1.1", "HTTP/1.0"), ("HTTP/1.1 200", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200"), ("Length: 2", "Length: 3"), ("Length: 2", "Length: 1"), ("Length: 2", "Length: 02"),
            ("Content-Length: 2", "Transfer-Encoding: chunked"), ("Content-Length: 2", "X-A: 2"), ("Content-Type: text/plain", "Content-Type:"), ("Connection: keep-alive", "Connection: close"), ("ETag", "Last-Modified: a\r\nLast-Modified"),
            ("X-One", "X-Accel-Expires"), ("X-One", "X-Pad: 1\r\nX-Pad"), ("X-One", "Refresh"), ("X-One", "Location"), ("X-One", "Expires: 1\r\nExpires"), ("X-One", "X One"), ("X-One: 1", "Transfer-Encoding: chunked"), ("X-One: 1", "X-One"), ("X-One: 1", "X-One: \0"), ("X-One: 1\r", "X-One: 1"), ("\r\n\r\nok", "\r\n"),
        ] {
            assert_eq!(direct(&config).answered(ANSWER.replacen(from, to, 1).as_bytes(), &mut Vec::new()), None, "{to}");
        }
        let config = built(&PASSES.replace("LINES", "proxy_hide_header X-One; proxy_hide_header Etag;"));
        let more = "Set-Cookie: a\r\nVary: b\r\nX-Pad: c\r\nset-cookie: \u{e9}\r\nExpires: 0\r\nCache-Control: d\r\ncache-control: e\r\nX_One: 3\r\n";
        let mut to = Vec::new();
        direct(&config).answered(ANSWER.replace("X-One: 1\r\n", more).as_bytes(), &mut to).unwrap();
        let got = String::from_utf8(to).unwrap();
        assert!(got.ends_with(&format!("Connection: keep-alive\r\n{}\r\n", more.replace("X-Pad: c\r\n", ""))), "{got}");
    }

    fn block(fields: &[(&str, &str)]) -> crate::h2::Block {
        let mut block = crate::h2::Block::default();
        for (name, value) in fields {
            block.bytes.extend_from_slice(name.as_bytes());
            let named = block.bytes.len();
            block.bytes.extend_from_slice(value.as_bytes());
            block.ends.push((named, block.bytes.len()));
        }
        block
    }

    fn headers_frame(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut coded = Vec::new();
        for (name, value) in fields {
            coded.push(0);
            for text in [name, value] {
                match text.len() {
                    len @ ..127 => coded.push(len as u8),
                    len @ ..255 => coded.extend([127, (len - 127) as u8]),
                    len => coded.extend([127, ((len - 127) % 128) as u8 | 128, u8::try_from((len - 127) / 128).unwrap()]),
                }
                coded.extend_from_slice(text.as_bytes());
            }
        }
        [&(coded.len() as u32).to_be_bytes()[1..], &[1, 5, 0, 0, 0, 1], &coded].concat()
    }

    const SAID: &str = "proxy_set_header Host $http_host; proxy_set_header X-U $request_uri; proxy_set_header X-M $request_method; proxy_set_header X-Original-URL $scheme://$http_host$request_uri; proxy_set_header X-Z 'a $request_method $http_host, $request_uri z';";

    async fn telling(listener: tokio::net::TcpListener, told: Rc<RefCell<Vec<String>>>, answer: impl AsRef<[u8]> + Copy + 'static) {
        loop {
            let (mut conn, told) = (listener.accept().await.unwrap().0, told.clone());
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !got.ends_with(b"\r\n\r\n") { continue }
                    told.borrow_mut().push(String::from_utf8(std::mem::take(&mut got)).unwrap());
                    conn.write_all(answer.as_ref()).await.unwrap();
                }
            });
        }
    }

    #[test]
    fn a_backend_is_told_the_target_host_and_method_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let get = |target: &str, host: &str| format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nX-U: no\r\n\r\n");
        let cases = [
            (get("/", "a"), true, 1), (get("/a/b?c=d&e", "a:8080"), true, 1), (get("/?", "a"), true, 1), (get("/?a=&b", "a"), true, 1), (get("/?a=%20%2F+%zz", "a"), true, 1), (get("/a?u=//b//c", "  a:81 "), true, 1), (get("/a?u=http://b", "a"), false, 1),
            (get("//", "a"), false, 1), (get("//a//b?c=//", "a"), false, 1), (get("/a%20b%2Fc?d", "a"), false, 1), (get("/./a/../b", "a"), false, 1), (get("/a?b=\"", "a"), false, 1),
            (get("/", "A"), false, 1), (get("/", "A.Test:81"), false, 1), (get("http://a/b", "a"), false, 1), (get("http://a/b?c", "x:81"), false, 1), (get("/", "a\r\nHost: a"), false, 0), (get("/", "a\r\nHost: b"), false, 0),
            ("GET /a?b HTTP/1.0\r\n\r\n".into(), false, 1), ("GET /a?b HTTP/1.0\r\nHost: a:81\r\n\r\n".into(), false, 1), ("GET / HTTP/1.1\r\n\r\n".into(), false, 0), (get("/a?b", "a:81").replace("GET", "HEAD"), false, 1),
        ];
        crate::stream::block_on(async {
            let clients = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut all = Vec::new();
            for more in ["", "allow all;"] {
                let (listener, told) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(RefCell::new(Vec::new())));
                let config = Arc::new(built(&PASSES.replace("127.0.0.1:9", &listener.local_addr().unwrap().to_string()).replace("LINES", &format!("{more} {SAID}"))));
                assert_eq!(config.servers[0].locations[0].level.short.is_some(), more.is_empty());
                let _backend = crate::clock::spawn_local(telling(listener, told.clone(), ANSWER));
                for (asked, short, times) in &cases {
                    let mut client = TcpStream::connect(clients.local_addr().unwrap()).await.unwrap();
                    let server = clients.accept().await.unwrap().0;
                    let _task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                    for asked in [ASKED, asked] {
                        told.borrow_mut().clear();
                        PASSED.set((0, 0));
                        client.write_all(asked.as_bytes()).await.unwrap();
                        let (mut got, head) = (Vec::new(), asked.starts_with("HEAD"));
                        while !got.ends_with(if head { b"\r\n\r\n" } else { b"\r\n\r\nok" }) && client.read_buf(&mut got).await.unwrap() > 0 {}
                        assert!(!got.is_empty(), "{asked}");
                    }
                    assert_eq!(PASSED.get(), (u32::from(more.is_empty() && *short), 0), "{asked}");
                    assert_eq!(told.borrow().len(), *times, "{asked}");
                    all.push((asked.clone(), told.take()));
                }
            }
            let (ours, theirs) = all.split_at(cases.len());
            assert_eq!(ours, theirs);
            assert_eq!(ours[1].1, ["GET /a/b?c=d&e HTTP/1.1\r\nHost: a:8080\r\nX-U: /a/b?c=d&e\r\nX-M: GET\r\nX-Original-URL: http://a:8080/a/b?c=d&e\r\nX-Z: a GET a:8080, /a/b?c=d&e z\r\n\r\n"]);
        });
    }

    const CHECKS: &str = "upstream b { server 127.0.0.1:9; keepalive 2; } server { location /p { auth_request /check; proxy_pass http://b; } location = /check { LINES proxy_pass http://b/validate; } }";

    fn kept_out(asks: bool) -> &'static str { if asks { "" } else { "allow all;" } }

    fn check(config: &Config) -> Option<Check> {
        let locations = &config.servers[0].locations;
        let uri = locations.iter().find(|l| l.path == "/p").unwrap().level.auth_request.as_ref().unwrap();
        Check::of(locations.iter().find(|l| l.path != "/p").unwrap(), uri)
    }

    #[test]
    fn a_check_is_asked_with_the_bytes_of_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let with = |lines: &str| CHECKS.replace("LINES", lines);
        let at = |check: &str, location: &str, to: &str| with("").replace("auth_request /check", &format!("auth_request {check}")).replace("location = /check", &format!("location {location}")).replace("http://b/validate", to);
        let configs = [
            (with(""), "GET /validate "), (with("internal;"), "GET /validate "), (with("internal; proxy_method HEAD; proxy_set_header X-M $request_method;"), "HEAD /validate "),
            (with("proxy_pass_request_body off; proxy_set_header Content-Length '';"), "GET /validate "),
            (with("proxy_set_header X-Original-URI $request_uri;"), "GET /validate "), (with(SAID), "GET /validate "),
            (with("proxy_set_header X-Original-Method $request_method;"), "GET /validate "),
            (with("proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header Cookie '';"), "GET /validate "),
            (with("").replace("auth_request /check;", "auth_request /check; auth_request_set $user $upstream_http_x_user; proxy_set_header X-User $user; error_page 401 = /login;"), "GET /validate "),
            (with("internal;").replace("auth_request /check;", "").replace("server { location", "server { auth_request /check; location"), "GET /validate "),
            (at("/check", "= /check", "http://b"), "GET /check "), (at("/check", "= /check", "http://b/v?a=1&b"), "GET /v?a=1&b "),
            (at("/check/a/b", "/check/", "http://b/v/"), "GET /v/a/b "), (at("/check/a/b", "^~ /check", "http://b/v"), "GET /v/a/b "),
            (at("'/check/a b%c?d=e'", "/check/", "http://b/v/"), "GET /v/a%20b%25c%3Fd=e "), (at("'/check/a b'", "/check/", "http://b"), "GET /check/a%20b "),
        ];
        let asked = [
            "GET /p HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /p/x%20y?c=d&e=%2F HTTP/1.1\r\nhost:  A.test:81 \r\nConnection: keep-alive\r\nKeep-Alive: 5\r\nTE: trailers\r\nCookie: a=b\r\nAuthorization: Basic eA==\r\ncookie: c=d\r\nX-Forwarded-For: 9.9.9.9\r\nx-forwarded-for: 8.8.8.8\r\nX-Empty:\r\nX-U: no\r\nX-B: \u{e9}\r\nRange: bytes=0-1\r\n\r\n",
            "HEAD /p HTTP/1.1\r\nHost: a\r\nUpgrade: x\r\n\r\n", "POST /p HTTP/1.1\r\nHost: a\r\nX-M: 1\r\n\r\n", "GET http://b.test:82/p HTTP/1.1\r\nHost: b.test:82\r\n\r\n",
        ];
        crate::stream::block_on(async {
            let clients = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (http, line) in &configs {
                let (listener, told) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(RefCell::new(Vec::new())));
                let config = Arc::new(built(&http.replace("127.0.0.1:9", &listener.local_addr().unwrap().to_string())));
                let check = check(&config).unwrap_or_else(|| panic!("{http}"));
                let _backend = crate::clock::spawn_local(telling(listener, told.clone(), "HTTP/1.1 204 No Content\r\n\r\n"));
                for asked in asked {
                    told.borrow_mut().clear();
                    let mut client = TcpStream::connect(clients.local_addr().unwrap()).await.unwrap();
                    let (server, peer) = clients.accept().await.unwrap();
                    let _task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (peer, 0)), Busy::new()));
                    client.write_all(asked.as_bytes()).await.unwrap();
                    let mut got = Vec::new();
                    while !got.ends_with(b"\r\n\r\n") { assert!(client.read_buf(&mut got).await.unwrap() > 0, "{http} {asked}"); }
                    let r = request(&config, (&address(), &address(), &(peer, 0)), (asked.as_bytes(), "HTTP/1.1")).unwrap();
                    let mut ours = Vec::new();
                    check.asking(&r, &mut ours).unwrap();
                    let ours = String::from_utf8(ours).unwrap();
                    assert_eq!(told.borrow().len(), 2, "{http} {asked}");
                    assert_eq!(ours, told.borrow()[0], "{http} {asked}");
                    assert!(ours.starts_with(line), "{ours}");
                }
            }
        });
    }

    #[test]
    fn a_check_of_a_request_with_a_body_or_no_host_is_left_to_the_usual_path() {
        let config = built(&CHECKS.replace("LINES", ""));
        for (asked, version) in [("POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1"), ("POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok", "HTTP/1.1"),
            ("POST /p HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1"), ("GET /p HTTP/1.0\r\n\r\n", "HTTP/1.0")] {
            let r = request(&config, (&address(), &address(), &(address(), 0)), (asked.as_bytes(), version)).unwrap();
            let mut sent = Vec::new();
            assert_eq!(check(&config).unwrap().asking(&r, &mut sent), None, "{asked}");
            assert!(sent.is_empty(), "{asked}");
        }
    }

    #[test]
    fn a_location_that_does_more_than_ask_is_no_short_check() {
        let taken = |http: &str| check(&built(&format!("{CACHES} limit_req_zone $remote_addr zone=r:1m rate=1r/s; limit_conn_zone $remote_addr zone=c:1m; {http}"))).is_some();
        assert!(taken(&CHECKS.replace("LINES", "internal;")));
        for lines in ["set $a 1;", "rewrite ^ /x;", "if ($arg_a) { return 403; }", "log_subrequest on;", "limit_req zone=r;", "limit_conn c 1;", "slice 1k;", "early_hints $arg_a;", "limit_except GET { deny all; }", "mirror /m;", "proxy_cache z;", "proxy_store on;",
            "allow all;", "auth_basic x;", "set_real_ip_from 1.2.3.4;", "proxy_method POST;", "proxy_method $request_method;", "proxy_set_body x;", "proxy_http_version 1.0;", "proxy_http_version 2;", "proxy_set_header X-A $http_a;", "proxy_set_header X-A $uri;", "proxy_set_header X-A $a;", "proxy_set_header Connection close;"] {
            let set = if lines.ends_with("$a;") { "map $uri $a { default 1; } " } else { "" };
            assert!(!taken(&format!("{set}{}", CHECKS.replace("LINES", lines))), "{lines}");
        }
        for (from, to) in [("location = /check", "location ~ ^/check$"), ("http://b/validate", "https://b/validate"), ("http://b/validate", "http://b$uri"), ("keepalive 2;", "keepalive 0;"), ("http://b/validate", "http://127.0.0.1:9/validate"),
            ("127.0.0.1:9;", "unix:/x;"), ("keepalive 2;", "server 127.0.0.1:8; keepalive 2;"), ("proxy_pass http://b/validate;", "fastcgi_pass b;"), ("proxy_pass http://b/validate;", "return 204;")] {
            let http = CHECKS.replace("LINES", "").replace(from, to);
            let http = if to.contains('~') { http.replace("http://b/validate", "http://b") } else { http };
            assert!(!taken(&http), "{to}");
        }
        assert!(!taken(&CHECKS.replace("LINES", "").replace("auth_request /check", "auth_request @check").replace("location = /check", "location @check").replace("http://b/validate", "http://b")));
    }

    #[test]
    fn a_yes_is_short_only_when_it_is_whole_and_its_connection_can_be_kept() {
        let (get, head) = ["", "proxy_method HEAD;"].map(|lines| check(&built(&CHECKS.replace("LINES", lines))).unwrap()).into();
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-User: a\r\n\r\nok";
        for (check, answer, body) in [
            (&get, ok, 2), (&get, ANSWER, 2), (&get, "HTTP/1.1 204 No Content\r\n\r\n", 0), (&get, "HTTP/1.1 204\r\nX-User: a\r\nConnection: Keep-Alive\r\n\r\n", 0), (&get, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", 0),
            (&get, "HTTP/1.1 200 OK\r\ncontent-length:0\r\n\r\n", 0), (&get, "HTTP/1.1 200 \r\nContent-Type:\r\nContent-Length: 11\r\n\r\n\r\n\r\nok\0\r\n\r\n", 11), (&get, "HTTP/1.1 201 Created\r\nLocation: /a\r\nRefresh: 1\r\nContent-Length: 1\r\n\r\na", 1),
            (&get, "HTTP/1.1 299 Any: thing\r\nSet-Cookie: a\r\nset-cookie: \u{e9}\r\nContent-Length: 1\r\n\r\na", 1),
            (&head, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: a/b\r\n\r\n", 0), (&head, "HTTP/1.1 200 OK\r\n\r\n", 0), (&head, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0), (&head, "HTTP/1.1 204 No Content\r\n\r\n", 0),
        ] {
            let answer = answer.as_bytes();
            assert_eq!(check.allowed(answer), Some(&answer[..answer.len() - body]), "{}", answer.escape_ascii());
            for cut in 0..answer.len() { assert_eq!(check.allowed(&answer[..cut]), None, "{}", answer[..cut].escape_ascii()); }
            assert_eq!(check.allowed(&[answer, b"a"].concat()), None, "{}", answer.escape_ascii());
        }
        for (from, to) in [
            ("200 OK", "100 Continue"), ("200 OK", "103 Early Hints"), ("HTTP/1.1 200", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200"), ("200 OK", "199 A"), ("200 OK", "300 A"), ("200 OK", "301 A"), ("200 OK", "304 A"), ("200 OK", "401 A"), ("200 OK", "403 A"), ("200 OK", "404 A"), ("200 OK", "500 A"),
            ("200 OK", "20"), ("200 OK", "2000 OK"), ("200 OK", "20x OK"), ("200 OK", " 200 OK"), ("200 OK", "200 O\0K"), ("200 OK\r", "200 OK"), ("200 OK\r", "200 OK\r\r"), ("HTTP/1.1", "HTTP/1.0"), ("HTTP/1.1", "HTTP/2.0"), ("HTTP/1.1", "http/1.1"), ("HTTP/1.1 200 OK\r\n", ""),
            ("Content-Length: 2", "Transfer-Encoding: chunked"), ("X-User: a", "transfer-encoding: chunked"), ("Content-Length: 2\r\n", ""), ("Length: 2", "Length: 1"), ("Length: 2", "Length: 3"), ("Length: 2", "Length: 02"), ("Length: 2", "Length: +2"), ("Length: 2", "Length:"), ("X-User: a", "Content-Length: 2"),
            ("200 OK", "204 No Content"), ("X-User: a", "Connection: close"), ("X-User: a", "connection: Close"), ("X-User: a", "Connection: keep-alive, close"), ("X-User: a", "X-Accel-Redirect: /a"), ("X-User: a", "x-accel-expires: 1"), ("X-User: a", "X-Accel-Buffering: no"),
            ("X-User: a", "X-User"), ("X-User: a", "X User: a"), ("X-User: a", ": a"), ("X-User: a", "X-User: \0"), ("X-User: a\r", "X-User: a"), ("X-User: a", "X-User: a\rb"), ("X-User: a", "X-User: a\r\n b"),
        ] {
            let answer = ok.replacen(from, to, 1);
            assert_ne!(answer, ok);
            assert_eq!(get.allowed(answer.as_bytes()), None, "{answer:?}");
        }
        for (check, answer) in [(&get, "HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n"), (&get, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"), (&head, ok), (&head, "HTTP/1.1 200 OK\r\nContent-Length: a\r\n\r\n"),
            (&head, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"), (&head, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"), (&head, "HTTP/1.0 200 OK\r\n\r\n"), (&head, "HTTP/1.1 401 A\r\n\r\n")] {
            assert_eq!(check.allowed(answer.as_bytes()), None, "{answer:?}");
        }
    }

    #[test]
    fn a_yes_is_short_only_when_its_head_fits_in_proxy_buffer_size() {
        for (lines, room) in [("", 4096), ("proxy_buffer_size 1k;", 1024)] {
            let check = check(&built(&CHECKS.replace("LINES", lines))).unwrap();
            let sized = |head: usize| format!("{:a<1$}\r\n\r\nok", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: ", head - 4);
            assert_eq!(check.allowed(sized(room).as_bytes()).map(<[u8]>::len), Some(room));
            assert_eq!(check.allowed(sized(room + 1).as_bytes()), None);
        }
    }

    fn sets(config: &Config) -> &[Op] {
        &config.servers[0].locations.iter().find(|l| l.path == "/p").unwrap().level.auth_request_set
    }

    #[test]
    fn the_values_of_a_yes_are_those_of_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        const YES: &[u8] = b"HTTP/1.1 200 X-User: no\r\nServer: up\r\nX-User: a\r\nx-uSER:  b c  \r\nX-Empty:\r\nX-Blank:   \r\nX-Tab: \t1\t \r\nX-Colon: a:b: c\r\nX_Under: u\r\nX-Under-Two: v\r\nX-Raw: \xff\xe9\r\nX-Text: caf\xc3\xa9\r\nX-Kept: \xf4\x8f\xbc\x80\r\nX-First: \xc3\r\nX-Second: \xa9\r\nX-Gap: 1\r\nX-Gap:\r\nX-Gap: 3\r\nX-Users: no\r\nSet-Cookie: a=1; Path=/\r\nset-cookie: b=2\r\nX-\xe9: odd\r\nContent-Type: a/b\r\nContent-Length: 11\r\n\r\nX-None: no\n";
        let cases: [(&str, &[u8]); 28] = [
            ("$upstream_http_x_user", b"a, b c"), ("$UPSTREAM_HTTP_X_User", b"a, b c"), ("$upstream_http_x_none", b""), ("$upstream_http_x_empty", b""), ("$upstream_http_x_blank", b""),
            ("$upstream_http_x_tab", b"\t1\t"), ("$upstream_http_x_colon", b"a:b: c"), ("$upstream_http_x_under", b""), ("$upstream_http_x_under_two", b"v"), ("$upstream_http_x_raw", b"\xff\xe9"),
            ("$upstream_http_x_text", b"caf\xc3\xa9"), ("$upstream_http_x_kept", b"\xf4\x8f\xbc\x80"), ("$upstream_http_x_first$upstream_http_x_second", b"\xc3\xa9"), ("$upstream_http_x_first-$upstream_http_x_second", b"\xc3-\xa9"),
            ("$upstream_http_x_gap", b"1, , 3"), ("$upstream_http_set_cookie", b"a=1; Path=/, b=2"), ("$upstream_http_server", b"up"), ("$upstream_http_content_type", b"a/b"), ("$upstream_http_content_length", b"11"), ("$upstream_http_", b""),
            ("", b""), ("text", b"text"), ("caf\u{e9}", b"caf\xc3\xa9"), ("<$upstream_http_x_user>", b"<a, b c>"), ("<$upstream_http_x_none>", b"<>"), ("\u{e9}$upstream_http_x_raw\u{e9}", b"\xc3\xa9\xff\xe9\xc3\xa9"),
            ("$upstream_http_x_user$upstream_http_x_text", b"a, b ccaf\xc3\xa9"), ("a ${upstream_http_x_user}b $upstream_http_x_colon c", b"a a, b cb a:b: c c"),
        ];
        let lines: String = cases.iter().enumerate().map(|(i, (value, _))| format!("auth_request_set $got{i} '{value}'; add_header X-Got{i} '[$got{i}]'; ")).collect();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let http = CHECKS.replace("LINES", "").replace("auth_request /check;", &format!("auth_request /check; {lines}")).replace("127.0.0.1:9", &listener.local_addr().unwrap().to_string());
            let (config, told) = (Arc::new(built(&http)), Rc::new(RefCell::new(Vec::new())));
            let _backend = crate::clock::spawn_local(telling(listener, told.clone(), YES));
            let (mut client, server) = ends().await;
            let _task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
            client.write_all(b"GET /p HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            assert_eq!(told.borrow().len(), 2);
            let head = check(&config).unwrap().allowed(YES).unwrap();
            assert!(Check::answers(sets(&config)));
            let ours: Vec<_> = Check::values(sets(&config), head).collect();
            assert_eq!(ours.len(), cases.len());
            for (i, ((value, want), (name, ours))) in cases.iter().zip(&ours).enumerate() {
                let usual = super::lines(&got).skip(1).filter_map(named_line).find(|line| line.0 == format!("X-Got{i}").as_bytes()).unwrap().1;
                let ours = crate::vars::bytes(ours);
                assert_eq!((*name, ours.escape_ascii().to_string()), (&*format!("got{i}"), want.escape_ascii().to_string()), "{value}");
                assert_eq!([b"[", &ours[..], b"]"].concat().escape_ascii().to_string(), usual.escape_ascii().to_string(), "{value}");
            }
        });
    }

    #[test]
    fn a_value_with_any_other_variable_is_left_to_the_usual_path() {
        let taken = |lines: &str| {
            let sets_of = "geo $geo { default 1; } map $uri $map { default 1; } split_clients $uri $split { * 1; }";
            let http = CHECKS.replace("LINES", "").replace("auth_request /check;", &format!("auth_request /check; {lines}")).replace("server { location", "server { set $own 1; set $upstream_http_x_set 1; location");
            Check::answers(sets(&built(&format!("{sets_of} {http}"))))
        };
        for lines in ["", "auth_request_set $a '';", "auth_request_set $a b;", "auth_request_set $a $upstream_http_x; auth_request_set $b 'c $upstream_http_y$upstream_http_z';", "auth_request_set $args $upstream_http_x;"] { assert!(taken(lines), "{lines}"); }
        for name in ["uri", "request_uri", "args", "arg_a", "http_x", "cookie_a", "host", "scheme", "remote_addr", "remote_user", "request_id", "request_method", "msec", "status", "sent_http_x", "sent_trailer_x",
            "upstream_status", "upstream_addr", "upstream_response_time", "upstream_response_length", "upstream_cache_status", "upstream_cookie_a", "upstream_trailer_x", "content_type", "1", "own", "a", "upstream_http_x_set", "geo", "map", "split"] {
            for lines in [format!("auth_request_set $a ${name};"), format!("auth_request_set $a 'b $upstream_http_x ${{{name}}} c';"), format!("auth_request_set $b $upstream_http_x; auth_request_set $a ${name};")] { assert!(!taken(&lines), "{lines}"); }
        }
    }

    #[test]
    fn a_level_keeps_the_check_of_the_location_that_answers_it() {
        let kept = |lines: &str, server: &str| {
            let config = built(&CHECKS.replace("LINES", "").replace("auth_request /check;", lines).replace("location /p", &format!("{server} location /p")));
            let locations = &config.servers[0].locations;
            let level = &locations.iter().find(|l| l.path == "/p").unwrap().level;
            level.check.as_deref().map(|(at, _)| locations[*at].path.clone())
        };
        for (lines, server) in [("auth_request /check;", ""), ("auth_request /check; auth_request_set $a $upstream_http_x;", "location / { }")] {
            assert_eq!(kept(lines, server).as_deref(), Some("/check"), "{lines} {server}");
        }
        for (lines, server) in [
            ("auth_request off;", ""), ("auth_request /check; auth_request_set $a $uri;", ""), ("auth_request /check;", "set $a 1;"), ("auth_request /check;", "rewrite ^/x /y;"), ("auth_request /none;", ""),
            ("auth_request /other;", "location /other { return 204; }"), ("auth_request /re;", "location ~ ^/re { proxy_pass http://b; }"), ("auth_request /dir;", "location /dir/ { proxy_pass http://b; }"),
        ] { assert_eq!(kept(lines, server), None, "{lines} {server}"); }
    }

    async fn checking(listener: tokio::net::TcpListener, told: Rc<RefCell<Vec<String>>>, pieces: Rc<RefCell<&'static [&'static str]>>) {
        loop {
            let (mut conn, told, pieces) = (listener.accept().await.unwrap().0, told.clone(), pieces.clone());
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !got.ends_with(b"\r\n\r\n") && !got.ends_with(b"\r\n\r\nhi") { continue }
                    let asked = String::from_utf8(std::mem::take(&mut got)).unwrap();
                    let answer = if asked.starts_with("GET /validate ") { *pieces.borrow() } else { &["HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 4\r\n\r\npage"] };
                    told.borrow_mut().push(asked);
                    if answer.is_empty() { socket2::SockRef::from(&conn).set_linger(Some(Duration::ZERO)).unwrap(); return }
                    for (i, piece) in answer.iter().enumerate() {
                        if i > 0 { tokio::time::sleep(Duration::from_millis(30)).await; }
                        conn.write_all(piece.as_bytes()).await.unwrap();
                    }
                }
            });
        }
    }

    #[test]
    fn a_check_asked_directly_is_asked_once_and_says_what_the_usual_path_says() {
        let _busy = super::super::tests::serving_on();
        const GET: &str = "GET /p?q HTTP/1.1\r\nHost: a\r\n";
        const YES: &[&str] = &["HTTP/1.1 204 No Content\r\nX-User: b\r\n\r\n"];
        type Case = (&'static str, &'static str, bool, &'static [&'static str], u16, (u32, u32), usize);
        let cases: [Case; 12] = [
            ("200", "", true, &["HTTP/1.1 200 OK\r\nX-User: b\r\nx-user: c\r\nContent-Length: 2\r\n\r\nok"], 200, (1, 0), 1),
            ("204", "", true, YES, 200, (1, 0), 1),
            ("401", "", true, &["HTTP/1.1 401 No\r\nX-User: b\r\nWWW-Authenticate: Basic\r\nContent-Length: 2\r\n\r\nno"], 401, (0, 1), 1),
            ("403", "", true, &["HTTP/1.1 403 No\r\nX-User: b\r\nContent-Length: 0\r\n\r\n"], 403, (0, 1), 1),
            ("500", "", true, &["HTTP/1.1 500 No\r\nX-User: b\r\nContent-Length: 2\r\n\r\nno"], 500, (0, 1), 1),
            ("chunks", "", true, &["HTTP/1.1 200 OK\r\nX-User: b\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"], 200, (0, 1), 1),
            ("head in two", "", true, &["HTTP/1.1 200 OK\r\nX-Us", "er: b\r\nContent-Length: 2\r\n\r\nok"], 200, (0, 1), 1),
            ("body in two", "", true, &["HTTP/1.1 200 OK\r\nX-User: b\r\nContent-Length: 2\r\n\r\no", "k"], 200, (0, 1), 1),
            ("reset", "proxy_next_upstream off;", true, &[], 500, (0, 1), 1),
            ("reset and tried again", "", true, &[], 500, (0, 1), 2),
            ("no kept connection", "", false, YES, 200, (0, 0), 1),
            ("a body", "", true, YES, 200, (0, 0), 1),
        ];
        crate::stream::block_on(async {
            for (name, lines, warm, answer, status, passed, times) in cases {
                let mut both = Vec::new();
                for asks in [true, false] {
                    let (listener, told, pieces) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(RefCell::new(Vec::new())), Rc::new(RefCell::new(YES)));
                    let set = "auth_request /check; auth_request_set $got '<$upstream_http_x_user>'; auth_request_set $args 'u=$upstream_http_x_user'; add_header X-Got $got always; add_header X-Args $args always; proxy_set_header X-User $got;";
                    let http = CHECKS.replace("LINES", &format!("{lines} {}", kept_out(asks))).replace("auth_request /check;", set).replace("127.0.0.1:9", &listener.local_addr().unwrap().to_string());
                    let config = Arc::new(built(&http));
                    assert_eq!(config.servers[0].locations.iter().any(|l| l.level.check.is_some()), asks);
                    let _backend = crate::clock::spawn_local(checking(listener, told.clone(), pieces.clone()));
                    let mut got = String::new();
                    for first in [true, false] {
                        if first && !warm { continue }
                        told.borrow_mut().clear();
                        PASSED.set((0, 0));
                        if !first { pieces.replace(answer); }
                        let (mut client, server) = ends().await;
                        let _task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                        let asked = if name == "a body" { GET.replace("GET", "POST") + "Content-Length: 2\r\nConnection: close\r\n\r\nhi" } else { format!("{GET}Connection: close\r\n\r\n") };
                        client.write_all(asked.as_bytes()).await.unwrap();
                        got.clear();
                        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut got)).await.expect(name).unwrap();
                    }
                    assert_eq!(PASSED.get(), if asks { passed } else { (0, 0) }, "{name}");
                    assert_eq!(told.borrow().iter().filter(|asked| asked.starts_with("GET /validate ")).count(), times, "{name} {asks}");
                    assert!(got.starts_with(&format!("HTTP/1.1 {status} ")), "{name} {asks} {got}");
                    let got: Vec<String> = got.split("\r\n").filter(|line| !line.starts_with("Date: ")).map(String::from).collect();
                    both.push((got, told.take()));
                }
                assert_eq!(both[0], both[1], "{name}");
                if !answer.is_empty() { assert!(both[0].0.iter().any(|line| line.starts_with("X-Got: <b")), "{name} {both:?}"); }
            }
        });
    }

    async fn heard_by(name: &'static str, listener: tokio::net::TcpListener, told: Rc<RefCell<Vec<(&'static str, usize, String)>>>, answer: Rc<Cell<&'static str>>) {
        let mut number = 0;
        loop {
            let (mut conn, told, answer) = (listener.accept().await.unwrap().0, told.clone(), answer.clone());
            number += 1;
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !got.ends_with(b"\r\n\r\n") { continue }
                    let asked = String::from_utf8(std::mem::take(&mut got)).unwrap();
                    let check = ["GET /validate ", "HEAD /validate ", "GET /check "].iter().any(|line| asked.starts_with(line));
                    told.borrow_mut().push((name, number, asked));
                    conn.write_all(if check { answer.get() } else { "HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nX-Page: 1\r\nContent-Length: 4\r\n\r\npage" }.as_bytes()).await.unwrap();
                }
            });
        }
    }

    #[test]
    fn a_request_whose_check_is_asked_directly_is_answered_and_logged_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        const YES: &str = "HTTP/1.1 204 No Content\r\nX-User: u\r\nSet-Cookie: s=1; Path=/\r\n\r\n";
        const NO: &str = "HTTP/1.1 401 No\r\nX-User: n\r\nWWW-Authenticate: Bearer\r\nSet-Cookie: s=0\r\nContent-Length: 2\r\n\r\nno";
        const NEVER: &str = "HTTP/1.1 403 No\r\nX-User: n\r\nContent-Length: 0\r\n\r\n";
        const WRONG: &str = "HTTP/1.1 500 No\r\nX-User: n\r\nContent-Length: 2\r\n\r\nno";
        const PAGE: &str = "auth_request /check; proxy_pass http://b;";
        const CHECK: &str = "internal; proxy_pass http://c/validate; proxy_pass_request_body off; proxy_set_header Content-Length '';";
        const KNOWN: &str = "Authorization: Basic dTpwdw==\r\n";
        const UNKNOWN: &str = "Authorization: Basic dTpubw==\r\n";
        const BASIC: &str = "auth_basic r; auth_basic_user_file DIR/users;";
        type Case = (&'static str, String, String, String, &'static str, &'static str, u16, (u32, u32));
        let page = |more: &str| format!("{PAGE} {more}");
        let usual = || (String::new(), page(""), CHECK.to_string());
        let with = |name, more: &str, asked, answer, status, passed| -> Case { (name, String::new(), page(more), CHECK.into(), asked, answer, status, passed) };
        let checked = |name, check: &str, answer| -> Case { (name, String::new(), page(""), check.into(), "Cookie: a=b\r\n", answer, 200, (1, 0)) };
        let answered = |name, answer, status, passed| -> Case { let (server, page, check) = usual(); (name, server, page, check, "", answer, status, passed) };
        let served = |name, server: &str, page: &str, answer, status, passed| -> Case { (name, server.into(), page.into(), CHECK.into(), "", answer, status, passed) };
        let any = |rule: &str| format!("satisfy any; {rule}");
        let cases: Vec<Case> = vec![
            checked("no uri", "proxy_pass http://c;", YES),
            checked("a uri", "proxy_pass http://c/validate;", YES),
            checked("internal and no body", CHECK, YES),
            checked("the uri of the client", &format!("{CHECK} proxy_set_header X-Original-URI $request_uri;"), YES),
            checked("the host of the client", &format!("{CHECK} proxy_set_header Host $http_host; proxy_set_header X-Original-URL $scheme://$http_host$request_uri;"), YES),
            checked("the method of the client", &format!("{CHECK} proxy_set_header X-Original-Method $request_method;"), YES),
            checked("a check with HEAD", &format!("{CHECK} proxy_method HEAD;"), "HTTP/1.1 200 OK\r\nX-User: h\r\nContent-Length: 2\r\n\r\n"),
            answered("200 with a body", "HTTP/1.1 200 OK\r\nX-User: u\r\nContent-Type: a/b\r\nContent-Length: 2\r\n\r\nok", 200, (1, 0)),
            answered("200 without a body", "HTTP/1.1 200 OK\r\nX-User: u\r\nContent-Length: 0\r\n\r\n", 200, (1, 0)),
            answered("202", "HTTP/1.1 202 Accepted\r\nX-User: u\r\nContent-Length: 0\r\n\r\n", 200, (1, 0)),
            answered("204", YES, 200, (1, 0)),
            answered("302", "HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n", 500, (0, 1)),
            answered("401", NO, 401, (0, 1)),
            answered("403", NEVER, 403, (0, 1)),
            answered("500", WRONG, 500, (0, 1)),
            with("a variable for the page", "auth_request_set $user $upstream_http_x_user; proxy_set_header X-User $user;", "X-User: forged\r\n", YES, 200, (1, 0)),
            with("a variable without a value for the page", "proxy_set_header X-User $user;", "X-User: forged\r\n", "HTTP/1.1 204 No Content\r\n\r\n", 200, (1, 0)),
            with("a variable for the client", "add_header Set-Cookie $cookie; add_header X-User '<$user>' always;", "", YES, 200, (1, 0)),
            with("a variable without a value for the client", "add_header Set-Cookie $cookie; add_header X-User '<$user>' always;", "", "HTTP/1.1 204 No Content\r\n\r\n", 200, (1, 0)),
            with("a variable for the client after a no", "add_header Set-Cookie $cookie always; add_header X-User '<$user>' always;", "", NO, 401, (0, 1)),
            with("any with allow", &any("allow all;"), "", NO, 200, (0, 0)),
            with("any with deny and a yes", &any("deny all;"), "", YES, 200, (1, 0)),
            with("any with deny and a 401", &any("deny all;"), "", NO, 401, (0, 1)),
            with("any with deny and a 403", &any("deny all;"), "", NEVER, 403, (0, 1)),
            with("any with deny and a 500", &any("deny all;"), "", WRONG, 500, (0, 1)),
            with("any with a known user", &any(BASIC), KNOWN, NO, 200, (0, 0)),
            with("any with no user and a yes", &any(BASIC), "", YES, 200, (1, 0)),
            with("any with a wrong user and a yes", &any(BASIC), UNKNOWN, YES, 200, (1, 0)),
            with("any with no user and a 401", &any(BASIC), "", NO, 401, (0, 1)),
            with("any with no user and a 403", &any(BASIC), "", NEVER, 401, (0, 1)),
            with("any with deny, no user and a 401", &any(&format!("deny all; {BASIC}")), "", NO, 401, (0, 1)),
            with("all with a known user and a yes", BASIC, KNOWN, YES, 200, (1, 0)),
            with("all with a known user and a 401", BASIC, KNOWN, NO, 401, (0, 1)),
            with("all with a wrong user", BASIC, UNKNOWN, YES, 401, (0, 0)),
            with("delay and a yes", "auth_delay 60ms;", "", YES, 200, (1, 0)),
            with("delay and a 401", "auth_delay 60ms;", "", NO, 401, (0, 1)),
            with("a 401 to a text", "error_page 401 = /login;", "", NO, 200, (0, 1)),
            with("a 401 to a file", "error_page 401 /login.html;", "", NO, 401, (0, 1)),
            with("a 401 to a named text", "error_page 401 = @login;", "", NO, 302, (0, 1)),
            with("a 401 to a named proxy", "error_page 401 = @back;", "", NO, 200, (0, 1)),
            with("a 403 to a text", "error_page 403 /login;", "", NEVER, 403, (0, 1)),
            with("a 500 to a named text", "error_page 500 = @said;", "", WRONG, 200, (0, 1)),
            served("a file", "", "auth_request /check; add_header X-User $user;", YES, 200, (1, 0)),
            served("a file after a 401", "", "auth_request /check; add_header X-User $user always;", NO, 401, (0, 1)),
            served("a text, before any check", "", "auth_request /check; return 200 'hi $user';", NO, 200, (0, 0)),
            served("a text after the check", "", "auth_request /check; try_files /none @said;", YES, 200, (1, 0)),
            served("a text after a 403", "", "auth_request /check; try_files /none @said;", NEVER, 403, (0, 1)),
            served("inherited and a yes", "auth_request /check;", "proxy_pass http://b; proxy_set_header X-User $user;", YES, 200, (1, 0)),
            served("inherited and a 401", "auth_request /check; error_page 401 = /login;", "proxy_pass http://b;", NO, 200, (0, 1)),
            served("inherited and a 403", "auth_request /check;", "proxy_pass http://b;", NEVER, 403, (0, 1)),
        ];
        let dir = std::env::temp_dir().join(format!("twinx-short-checked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in [("users", "u:{PLAIN}pw\n"), ("p", "a file"), ("login.html", "log in")] { std::fs::write(dir.join(name), text).unwrap(); }
        let line = "$request|$uri|$status|$body_bytes_sent|$bytes_sent|$remote_user|$user|$cookie|$upstream_addr|$upstream_status|$upstream_bytes_sent|$upstream_bytes_received|$upstream_response_length|$upstream_http_x_user|$sent_http_set_cookie";
        let more = "location = /login { return 200 'login $user'; } location = /login.html { auth_request off; } location @login { return 302 /login?u=$user; } location @said { return 200 'hi $user'; } location @back { auth_request off; proxy_set_header X-User $user; proxy_pass http://b; }";
        crate::stream::block_on(async {
            let (told, answer, mut wrong) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(YES)), Vec::new());
            let mut ups = Vec::new();
            for name in ["page", "check"] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                ups.push(listener.local_addr().unwrap());
                crate::clock::spawn_local(heard_by(name, listener, told.clone(), answer.clone()));
            }
            let inherited = [
                "gzip on; gzip_types a/b; gzip_min_length 0;", "gunzip on;", "charset utf-8; charset_types a/b;", "expires epoch;",
                "add_header X-A '$uri $upstream_status' always; add_header ETag a; add_header Content-Type a/c; add_header X_B 1;", "add_trailer X-T $uri always;", "sub_filter page $uri; sub_filter_types a/b;",
                "add_before_body /login; add_after_body /login; addition_types a/b;", "ssi on; ssi_types a/b;", "userid on;", "limit_rate 100k;", "keepalive_disable safari;", "keepalive_timeout 0;", "reset_timedout_connection on;", "post_action /login;", "early_hints 1;",
            ];
            let every = inherited.concat();
            let logs = "access_log DIR/access l; access_log DIR$uri.log combined; access_log DIR/some combined if=$arg_none;";
            let plain = cases.iter().map(|case| (case, ""));
            let each = inherited.iter().flat_map(|lines| cases.iter().filter(|case| ["204", "401"].contains(&case.0)).map(|case| (case, *lines)));
            let all = cases.iter().filter(|case| case.0 == "a check with HEAD" || case.0.as_bytes()[0].is_ascii_digit()).map(|case| (case, &every[..]));
            for ((case, lines), one) in plain.chain(each).chain(all).flat_map(|case| [(case, true), (case, false)]) {
                let (name, server, page, check, asked, said, status, passed) = case;
                let (log, off) = if lines.is_empty() { ("access_log DIR/access l;", "access_log off;") } else { (logs, "") };
                let known = if lines.is_empty() { "" } else { "Cookie: uid=AAAAAAAAAAAAAAAAAAAAAQ==\r\n" };
                let name = &format!("{name}, {lines}");
                let mut both = Vec::new();
                for asks in [true, false] {
                    let http = format!("log_format l '{line}'; upstream b {{ server {}; keepalive 4; }} upstream c {{ server {}; keepalive 4; }} {lines} server {{ server_name s.t; root DIR; {log} error_log DIR/error info; auth_request_set $user $upstream_http_x_user; auth_request_set $cookie $upstream_http_set_cookie; {server} location /p {{ {page} }} location = /check {{ {off} {check} {} }} {more} }}", ups[0], ups[1], kept_out(asks));
                    let http = if one { http.replace("http://c", "http://b") } else { http }.replace("DIR", dir.to_str().unwrap());
                    let config = Arc::new(built(&http));
                    assert_eq!(config.servers[0].locations.iter().find(|l| l.path == "/p").unwrap().level.check.is_some(), asks, "{name}");
                    for file in ["access", "error"] { std::fs::write(dir.join(file), "").unwrap(); }
                    let mut answers = Vec::new();
                    for now in [YES, *said] {
                        answer.set(now);
                        PASSED.set((0, 0));
                        let (mut client, server) = ends().await;
                        let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                        let began = std::time::Instant::now();
                        client.write_all(format!("GET /p?q=%20a HTTP/1.1\r\nHost: s.t:80\r\n{asked}{known}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
                        let mut got = String::new();
                        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut got)).await.expect(name).unwrap();
                        assert!(case.0 != "delay and a 401" || now == YES || began.elapsed() >= Duration::from_millis(55), "{asks} {:?}", began.elapsed());
                        drop(client);
                        task.await.unwrap();
                        answers.push(got.split("\r\n").filter(|line| !line.starts_with("Date: ")).map(String::from).collect::<Vec<_>>());
                    }
                    let went = PASSED.get();
                    if went != if asks { *passed } else { (0, 0) } || !answers[1][0].starts_with(&format!("HTTP/1.1 {status} ")) { wrong.push(format!("{name}, one {one}, asks {asks}: {went:?} {:?}", answers[1])); }
                    let access = std::fs::read_to_string(dir.join("access")).unwrap();
                    assert_eq!(access.lines().count(), 2, "{name} {access}");
                    let error = std::fs::read_to_string(dir.join("error")).unwrap();
                    let errors: Vec<String> = error.lines().map(|line| {
                        let (level, rest) = line.split_once('[').unwrap().1.split_once("] ").unwrap();
                        let rest = rest.split_once(": ").unwrap().1;
                        format!("{level} {}", if rest.starts_with('*') { rest.split_once(' ').unwrap().1 } else { rest })
                    }).collect();
                    let mut heard = told.take();
                    for who in ["page", "check"] {
                        let start = heard.iter().find(|h| h.0 == who).map_or(0, |h| h.1);
                        heard.iter_mut().filter(|h| h.0 == who).for_each(|h| h.1 -= start);
                    }
                    if one && case.0 == "200 with a body" {
                        assert_eq!(heard.iter().map(|h| h.1).collect::<Vec<_>>(), [0, 0, 0, usize::from(!asks)], "{asks}");
                        heard.iter_mut().for_each(|h| h.1 = 0);
                    }
                    both.push((answers, access, errors, heard));
                }
                if both[0] != both[1] { wrong.push(format!("{name}, one {one}:\n{:#?}\n{:#?}", both[0], both[1])); }
                if case.0.contains("500") { assert!(both[0].2.iter().any(|line| line.contains("auth request unexpected status: 500")), "{name} {both:?}"); }
                if case.0 == "a variable for the page" { assert!(both[0].3.last().unwrap().2.contains("\r\nX-User: u\r\n"), "{both:?}"); }
                if case.0 == "a variable for the client" { assert!(both[0].0[1].iter().any(|line| line == "Set-Cookie: s=1; Path=/"), "{both:?}"); }
                if case.0 == "204" { assert!(both[0].1.lines().last().unwrap().contains("|u|s=1; Path=/|"), "{both:?}"); }
            }
            assert!(dir.join("p.log").exists() && !dir.join("check.log").exists());
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    type Said = &'static [&'static str];

    async fn saying(listener: tokio::net::TcpListener, told: Rc<RefCell<Vec<String>>>, said: Rc<RefCell<Vec<(&'static str, Said)>>>) {
        loop {
            let (mut conn, told, said) = (listener.accept().await.unwrap().0, told.clone(), said.clone());
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !got.ends_with(b"\r\n\r\n") { continue }
                    let asked = String::from_utf8(std::mem::take(&mut got)).unwrap();
                    let path = asked.split(' ').nth(1).unwrap().to_string();
                    told.borrow_mut().push(asked);
                    let pieces = {
                        let mut said = said.borrow_mut();
                        let at = said.iter().position(|s| s.0 == path).unwrap_or_else(|| panic!("{path} was not expected"));
                        said.remove(at).1
                    };
                    for (i, piece) in pieces.iter().enumerate() {
                        if i > 0 { tokio::time::sleep(Duration::from_millis(30)).await; }
                        conn.write_all(piece.as_bytes()).await.unwrap();
                    }
                    if pieces.concat().contains("Connection: close") { return }
                }
            });
        }
    }

    struct Carried { client: TcpStream, told: Rc<RefCell<Vec<String>>>, said: Rc<RefCell<Vec<(&'static str, Said)>>> }

    impl Carried {
        const YES: Said = &["HTTP/1.1 204 No Content\r\nX-User: first\r\n\r\n"];
        const NEVER: Said = &["HTTP/1.1 403 No\r\nX-User: n\r\nContent-Length: 0\r\n\r\n"];
        const PAGE: Said = &["HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 4\r\n\r\npage"];
        const CHUNKS: Said = &["HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npage\r\n0\r\n\r\n"];

        async fn new(lines: &str, more: &str) -> Carried {
            let (listener, told, said) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::default(), Rc::default());
            let http = format!("upstream c {{ server UP; keepalive 2; }} upstream b {{ server UP; keepalive 2; }} server {{ location /p {{ auth_request /check; auth_request_set $user $upstream_http_x_user; add_header X-Got $user always; proxy_set_header X-User $user; proxy_pass http://b; {lines} }} location = /check {{ proxy_pass http://c/validate; }} {more} }}").replace("UP", &listener.local_addr().unwrap().to_string());
            let config = Arc::new(built(&http));
            let level = &config.servers[0].locations.iter().find(|l| l.path == "/p").unwrap().level;
            assert!(level.short.is_some() && level.check.is_some(), "{lines}");
            crate::clock::spawn_local(saying(listener, Rc::clone(&told), Rc::clone(&said)));
            let (client, server) = ends().await;
            crate::clock::spawn_local(serving(config, server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
            let mut all = Carried { client, told, said };
            let (got, asked) = all.get(&[("/validate", Self::YES), ("/p", Self::PAGE)]).await;
            assert!(got.starts_with("HTTP/1.1 200 ") && asked == ["/validate", "/p"], "{got} {asked:?}");
            all
        }

        async fn get(&mut self, said: &[(&'static str, Said)]) -> (String, Vec<String>) {
            *self.said.borrow_mut() = said.to_vec();
            self.told.borrow_mut().clear();
            PASSED.set((0, 0));
            self.client.write_all(b"GET /p HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
            let mut got = Vec::new();
            let whole = |got: &[u8]| {
                let text = String::from_utf8_lossy(got);
                text.split_once("\r\n\r\n").is_some_and(|(head, body)| match head.split("\r\n").find_map(|l| l.strip_prefix("Content-Length: ")) {
                    Some(length) => length.parse::<usize>().unwrap() == body.len(),
                    None => body.ends_with("0\r\n\r\n"),
                })
            };
            while !whole(&got) { assert!(tokio::time::timeout(Duration::from_secs(5), self.client.read_buf(&mut got)).await.expect("an answer").unwrap() > 0); }
            let asked = self.told.borrow().iter().map(|a| a.split(' ').nth(1).unwrap().to_string()).collect();
            (String::from_utf8(got).unwrap(), asked)
        }
    }

    #[test]
    fn a_page_left_to_the_usual_path_after_a_yes_does_not_ask_the_check_again() {
        let _busy = super::super::tests::serving_on();
        const PIECES: Said = &["HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nConte", "nt-Length: 4\r\n\r\npage"];
        const LAST: Said = &["HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 4\r\nConnection: close\r\n\r\npage"];
        crate::stream::block_on(async {
            for (name, before, page, passed) in [("chunks", None, Carried::CHUNKS, (1, 1)), ("two pieces", None, PIECES, (1, 1)), ("no connection", Some(LAST), Carried::PAGE, (1, 0))] {
                let mut all = Carried::new("", "").await;
                if let Some(before) = before {
                    all.get(&[("/validate", Carried::YES), ("/p", before)]).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let yes: Said = &["HTTP/1.1 204 No Content\r\nX-User: second\r\n\r\n"];
                let (got, asked) = all.get(&[("/validate", yes), ("/p", page)]).await;
                assert_eq!((&asked[..], PASSED.get()), (&["/validate".to_string(), "/p".to_string()][..], passed), "{name}");
                assert!(got.starts_with("HTTP/1.1 200 ") && got.contains("page") && got.contains("\r\nX-Got: second\r\n"), "{name} {got}");
                assert!(all.told.borrow()[1].contains("\r\nX-User: second\r\n"), "{name}");
                let (got, asked) = all.get(&[("/validate", Carried::NEVER)]).await;
                assert!(got.starts_with("HTTP/1.1 403 ") && !got.contains("page") && !got.contains("second"), "{name} {got}");
                assert_eq!((asked, PASSED.get()), (vec!["/validate".to_string()], (0, 1)), "{name}");
            }
        });
    }

    #[test]
    fn a_check_that_is_no_plain_yes_leaves_no_yes_behind() {
        let _busy = super::super::tests::serving_on();
        const NO: Said = &["HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n"];
        const WRONG: Said = &["HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n"];
        const MOVED: Said = &["HTTP/1.1 302 No\r\nLocation: /\r\nContent-Length: 0\r\n\r\n"];
        const LATE_NO: Said = &["HTTP/1.1 4", "03 No\r\nContent-Length: 0\r\n\r\n"];
        crate::stream::block_on(async {
            for (said, status) in [(NO, 401), (Carried::NEVER, 403), (WRONG, 500), (MOVED, 500), (LATE_NO, 403)] {
                let mut all = Carried::new("", "").await;
                for _ in 0..if status == 500 { 1 } else { 2 } {
                    let (got, asked) = all.get(&[("/validate", said)]).await;
                    assert!(got.starts_with(&format!("HTTP/1.1 {status} ")), "{got}");
                    assert_eq!(asked, ["/validate"], "{said:?}");
                }
                if status == 500 {
                    assert_eq!(all.client.read(&mut [0; 1]).await.unwrap(), 0);
                    continue
                }
                let (got, asked) = all.get(&[("/validate", Carried::CHUNKS), ("/p", Carried::CHUNKS)]).await;
                assert!(got.starts_with("HTTP/1.1 200 ") && got.contains("page"), "{got}");
                assert_eq!(asked, ["/validate", "/p"]);
            }
        });
    }

    #[test]
    fn a_yes_for_one_location_is_no_yes_for_the_next() {
        let _busy = super::super::tests::serving_on();
        const TO_Q: Said = &["HTTP/1.1 200 OK\r\nX-Accel-Redirect: /q\r\nContent-Length: 0\r\n\r\n"];
        const TO_ITSELF: Said = &["HTTP/1.1 200 OK\r\nX-Accel-Redirect: /p/2\r\nContent-Length: 0\r\n\r\n"];
        const BROKEN: Said = &["HTTP/1.1 500 No\r\nContent-Length: 0\r\n\r\n"];
        const OTHER: &str = "location /q { auth_request /other; proxy_pass http://b; } location = /other { proxy_pass http://c/second; } location @n { rewrite ^ /q last; }";
        const SAME: &str = "location /q { auth_request /check; proxy_pass http://b; } location @n { rewrite ^ /q last; }";
        crate::stream::block_on(async {
            for (lines, page) in [("", TO_Q), ("proxy_intercept_errors on; error_page 500 = /q;", BROKEN), ("proxy_intercept_errors on; error_page 500 = @n;", BROKEN), ("", TO_ITSELF)] {
                for (more, second) in [(OTHER, "/second"), (SAME, "/validate")] {
                    let (second, next) = if page == TO_ITSELF { ("/validate", "/p/2") } else { (second, "/q") };
                    for (says, status) in [(Carried::YES, 200), (Carried::NEVER, 403)] {
                        let mut all = Carried::new(lines, more).await;
                        let (got, asked) = all.get(&[("/validate", Carried::YES), ("/p", page), (second, says), (next, Carried::CHUNKS)]).await;
                        assert_eq!(PASSED.get().0, if status == 200 { 2 } else { 1 }, "{lines} {page:?}");
                        assert!(got.starts_with(&format!("HTTP/1.1 {status} ")) && got.contains("page") == (status == 200), "{lines} {page:?} {got}");
                        assert_eq!(asked, ["/validate", "/p", second, next][..if status == 200 { 4 } else { 3 }], "{lines} {page:?}");
                    }
                }
            }
        });
    }

    #[test]
    fn a_yes_is_taken_once_and_only_by_its_own_location() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let http = CHECKS.replace("LINES", "").replace("127.0.0.1:9", &backend.local_addr().unwrap().to_string()).replace("keepalive 2", "keepalive 1").replace("location = /check", "location /q { auth_request /check; proxy_pass http://b; } location = /check");
            let config = built(&http);
            let at = |path: &str| &config.servers[0].locations.iter().find(|l| l.path == path).unwrap().level;
            let (page, up) = (at("/p"), at("/p").proxy.as_ref().unwrap().upstream.clone());
            let begun = |waited, yes: Option<&str>| RefCell::new(Some(Box::new(Ahead { up: up.clone(), tag: page as *const Level as usize, conn: None, waited, start: Instant::now(), phase: Phase::default(), _held: up.held(0), yes: yes.map(|v| vec![("user".to_string(), v.to_string())]) })));
            for other in ["/q", "/check"] {
                let begun = begun(true, Some("a"));
                assert!(Ahead::said_yes(&begun, at(other)).is_none());
                assert!(begun.borrow().is_none() && Ahead::said_yes(&begun, page).is_none());
            }
            for waited in [false, true] {
                let begun = begun(waited, Some("a"));
                assert!(!begun.borrow().as_ref().unwrap().is_for(page));
                assert_eq!(Ahead::said_yes(&begun, page), Some(vec![("user".to_string(), "a".to_string())]));
                assert_eq!(begun.borrow().is_some(), waited);
                assert!(Ahead::said_yes(&begun, page).is_none());
            }
            let silent = begun(true, None);
            assert!(Ahead::said_yes(&silent, page).is_none() && silent.borrow().is_some());

            let begun = begun(false, Some("a"));
            let _others = up.held(0);
            let _mine = up.held(0);
            let (conn, _other) = crowded(&backend, &up).await;
            assert!(Ahead::said_yes(&begun, page).is_some() && begun.borrow().is_none() && up.crowded());
            let (mut waited, addr) = (false, up.peers[0].addr.clone());
            let (got, ()) = tokio::join!(up.take_in_turn(&addr, 0, false, &mut waited), async { up.put(conn, addr.clone(), 0) });
            assert!(got.is_some() && waited);
        });
    }

    #[test]
    fn a_page_with_a_check_is_short_only_when_nothing_else_guards_it() {
        let short = |lines: &str, page: &str| {
            let http = format!("limit_req_zone $uri zone=r:1m rate=1r/s; limit_conn_zone $uri zone=c:1m; {}", CHECKS.replace("LINES", "").replace("auth_request /check; proxy_pass http://b;", &format!("auth_request /check; {lines} {page}")));
            let config = built(&http);
            let level = &config.servers[0].locations.iter().find(|l| l.path == "/p").unwrap().level;
            (level.check.is_some(), level.short.is_some())
        };
        const PAGE: &str = "proxy_pass http://b;";
        for lines in ["", "auth_request_set $a $upstream_http_a; add_header X-A 'b $a'; proxy_set_header X-A $a;", "add_header X-A 1;"] { assert_eq!(short(lines, PAGE), (true, true), "{lines}"); }
        for lines in ["satisfy any;", "allow all;", "deny all;", "auth_basic x; auth_basic_user_file f;", "limit_req zone=r;", "limit_conn c 1;", "set_real_ip_from 127.0.0.1;", "mirror /x;", "add_header X-A $uri;", "proxy_set_header X-A $uri;", "proxy_http_version 2;", "auth_request_set $args $upstream_http_a;"] {
            assert_eq!(short(lines, PAGE), (true, false), "{lines}");
        }
        for page in ["return 200 ok;", "root /tmp;", "fastcgi_keep_conn on; fastcgi_pass b;"] { assert_eq!(short("", page), (true, false), "{page}"); }
        assert_eq!(short("auth_request_set $a $uri;", PAGE), (false, false));
        let own = built(&PASSES.replace("LINES", "auth_request /x;"));
        let level = &own.servers[0].locations[0].level;
        assert!(level.check.is_some() && level.short.is_none());
    }

    #[test]
    fn a_check_and_its_page_both_go_the_short_way() {
        let _busy = super::super::tests::serving_on();
        const YES: &str = "HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 4\r\nVary: Accept-Language\r\n\r\n";
        const SILENT: &str = "HTTP/1.1 204 No Content\r\n\r\n";
        const NO: &str = "HTTP/1.1 401 No\r\nWWW-Authenticate: Bearer\r\nContent-Length: 2\r\n\r\n";
        const NEVER: &str = "HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n";
        crate::stream::block_on(async {
            for (said, status, passed, line) in [(YES, 200, (2, 0), Some("X-Checked: Accept-Language")), (SILENT, 200, (2, 0), None), (NO, 401, (0, 1), None), (NEVER, 403, (0, 1), None)] {
                let mut both = Vec::new();
                for short in [true, false] {
                    let (listener, told, answer) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(YES)));
                    let guard = if short { "" } else { "allow all;" };
                    let http = format!("upstream backend {{ server {}; keepalive 4; }} server {{ location / {{ {guard} auth_request /auth; auth_request_set $checked $upstream_http_vary; add_header X-Checked $checked; proxy_set_header X-Seen $checked; proxy_pass http://backend; }} location = /auth {{ {guard} internal; proxy_pass http://backend/validate; proxy_method HEAD; proxy_pass_request_body off; proxy_set_header Content-Length \"\"; proxy_set_header X-Original-URI $request_uri; }} }}", listener.local_addr().unwrap());
                    let config = Arc::new(built(&http));
                    let level = &config.servers[0].locations.iter().find(|l| l.path == "/").unwrap().level;
                    assert_eq!((level.short.is_some(), level.check.is_some()), (short, short));
                    assert!(!over_h2(&config, address()));
                    let fields = [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/p"), (b":authority", b"a")];
                    for quic in [false, true] { assert!(found_fields(&config, (address(), quic), (1024, 8192), (fields.into_iter(), 60)).is_none()); }
                    let _backend = crate::clock::spawn_local(heard_by("b", listener, told.clone(), answer.clone()));
                    let (mut client, server) = ends().await;
                    let _task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                    let mut got = Vec::new();
                    for now in [YES, said] {
                        answer.set(now);
                        told.borrow_mut().clear();
                        PASSED.set((0, 0));
                        got.clear();
                        client.write_all(b"GET /p?q=1 HTTP/1.1\r\nHost: a:80\r\nX-Seen: forged\r\nAccept:  */* \r\nCookie: a=b\r\n\r\n").await.unwrap();
                        let whole = |got: &[u8]| {
                            let text = String::from_utf8_lossy(got);
                            text.split_once("\r\n\r\n").is_some_and(|(head, body)| head.split("\r\n").find_map(|l| l.strip_prefix("Content-Length: ")).is_some_and(|n| n.parse::<usize>().unwrap() == body.len()))
                        };
                        while !whole(&got) { assert!(tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut got)).await.unwrap().unwrap() > 0); }
                    }
                    assert_eq!(PASSED.get(), if short { passed } else { (0, 0) }, "{said}");
                    let got = String::from_utf8(got).unwrap();
                    assert!(got.starts_with(&format!("HTTP/1.1 {status} ")), "{got}");
                    assert_eq!(got.split("\r\n").find(|l| l.starts_with("X-Checked")), line, "{got}");
                    let asked: Vec<String> = told.take().into_iter().map(|t| t.2).collect();
                    assert_eq!(asked.iter().map(|a| a.split(' ').take(2).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>(), if status == 200 { vec!["HEAD /validate", "GET /p?q=1"] } else { vec!["HEAD /validate"] });
                    both.push((got.split("\r\n").filter(|l| !l.starts_with("Date: ")).map(String::from).collect::<Vec<_>>(), asked));
                }
                assert_eq!(both[0], both[1]);
            }
        });
    }

    #[derive(Clone, Copy)]
    struct Pair { name: &'static str, http: &'static str, server: &'static str, page: &'static str, asked: &'static str, said: &'static [u8], gives: &'static [u8], status: u16, passed: (u32, u32) }

    async fn paired(listener: tokio::net::TcpListener, name: &'static str, told: Rc<RefCell<Vec<(&'static str, String)>>>, answers: Rc<Cell<[&'static [u8]; 2]>>) {
        loop {
            let (mut conn, told, answers) = (listener.accept().await.unwrap().0, told.clone(), answers.clone());
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    let Some(head) = got.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4) else { continue };
                    let length = lines(&got).filter_map(named_line).find(|(name, _)| name.eq_ignore_ascii_case(b"content-length")).map_or(0, |(_, value)| number(value).unwrap());
                    if got.len() < head + length { continue }
                    let check = got.starts_with(b"GET /validate ");
                    told.borrow_mut().push((name, got.escape_ascii().to_string()));
                    got.clear();
                    conn.write_all(answers.get()[usize::from(!check)]).await.unwrap();
                }
            });
        }
    }

    fn whole_answer(got: &[u8], head: bool) -> Option<usize> {
        let end = got.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
        if head || got.starts_with(b"HTTP/1.1 204 ") { return Some(end) }
        let length = lines(got).filter_map(named_line).find(|(name, _)| name.eq_ignore_ascii_case(b"content-length")).map(|(_, value)| number(value).unwrap());
        match length {
            Some(length) => Some(end + length).filter(|&end| end <= got.len()),
            None => got[end..].windows(5).position(|w| w == b"0\r\n\r\n").map(|at| end + at + 5),
        }
    }

    fn pairs() -> Vec<Pair> {
        const YES: &[u8] = b"HTTP/1.1 204 No Content\r\nX-User: u\r\n\r\n";
        const NO: &[u8] = b"HTTP/1.1 401 No\r\nX-User: n\r\nWWW-Authenticate: Bearer realm=\"a\"\r\nContent-Length: 2\r\n\r\nno";
        const NEVER: &[u8] = b"HTTP/1.1 403 No\r\nX-User: n\r\nContent-Length: 0\r\n\r\n";
        const MISSING: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        const TWICE: &[u8] = b"HTTP/1.1 204 No Content\r\nX-User: u\r\nX-User: v\r\n\r\n";
        const WIDE: &[u8] = "HTTP/1.1 204 No Content\r\nX-User: p\u{e9}\u{3042}\r\n\r\n".as_bytes();
        const RAW: &[u8] = b"HTTP/1.1 204 No Content\r\nX-User: p\xe9\xff\r\n\r\n";
        const TAB: &[u8] = b"HTTP/1.1 204 No Content\r\nX-User: a\tb\r\n\r\n";
        const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nX-Page: 1\r\nContent-Length: 4\r\n\r\npage";
        const CHUNKS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npage\r\n0\r\n\r\n";
        const LOST: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Type: a/b\r\nContent-Length: 4\r\n\r\nlost";
        const BROKEN: &[u8] = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: a/b\r\nContent-Length: 3\r\n\r\nbad";
        const GET: &str = "GET /p HTTP/1.1\r\nHost: s.t:80\r\nCookie: a=b\r\n\r\n";
        const PLAIN: Pair = Pair { name: "", http: "", server: "", page: "auth_request /check;", asked: GET, said: YES, gives: PAGE, status: 200, passed: (2, 0) };
        const ADDED: &str = "auth_request /check; add_header X-User $user; add_header X-Always $user always; add_header X-Around '<$user>'; add_header X-Around-Always 'a $user b' always; add_header X-Fixed 1;";
        const SENT: &str = "auth_request /check; proxy_set_header X-User $user; proxy_set_header X-Around '<$user>';";
        const FORGED: &str = "GET /p HTTP/1.1\r\nHost: s.t:80\r\nX-User: forged\r\nx-around: forged\r\n\r\n";
        let plain = |name, asked| Pair { name, asked, ..PLAIN };
        let said = |name, said, status, passed| Pair { name, said, status, passed, ..PLAIN };
        let gives = |name, gives, status| Pair { name, gives, status, passed: (1, 1), ..PLAIN };
        let page = |name, page| Pair { name, page, ..PLAIN };
        let mut all = vec![
            said("200 with a body", b"HTTP/1.1 200 OK\r\nX-User: u\r\nContent-Type: a/b\r\nContent-Length: 2\r\n\r\nok", 200, (2, 0)),
            said("200 without a body", b"HTTP/1.1 200 OK\r\nX-User: u\r\nContent-Length: 0\r\n\r\n", 200, (2, 0)),
            said("202", b"HTTP/1.1 202 Accepted\r\nX-User: u\r\nContent-Length: 0\r\n\r\n", 200, (2, 0)),
            said("204", YES, 200, (2, 0)),
            said("302", b"HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n", 500, (0, 1)),
            said("401", NO, 401, (0, 1)),
            said("403", NEVER, 403, (0, 1)),
            said("500", b"HTTP/1.1 500 No\r\nX-User: n\r\nContent-Length: 2\r\n\r\nno", 500, (0, 1)),
            gives("a page of 404", LOST, 404),
            gives("a page of 500", BROKEN, 500),
            gives("a page in chunks", CHUNKS, 200),
            Pair { gives: LOST, status: 404, passed: (1, 1), ..page("added to a 404", ADDED) },
            Pair { gives: CHUNKS, passed: (1, 1), ..page("added to chunks", ADDED) },
            page("a fixed header alone", "auth_request /check; add_header X-Fixed 1; add_header X-Empty '';"),
            page("a space before the variable", "auth_request /check; add_header X-User ' $user'; proxy_set_header X-User ' $user';"),
            Pair { passed: (1, 0), ..plain("HEAD", "HEAD /p HTTP/1.1\r\nHost: s.t:80\r\n\r\n") },
            Pair { passed: (0, 0), ..plain("a body", "POST /p HTTP/1.1\r\nHost: s.t:80\r\nContent-Length: 4\r\n\r\nbody") },
            Pair { asked: "GET /p HTTP/1.1\r\nHost: s.t:80\r\nX-Forwarded-For: 1.1.1.1\r\n\r\n", ..page("X-Forwarded-For once", "auth_request /check; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Real-IP $remote_addr;") },
            Pair { passed: (1, 0), asked: "GET /p HTTP/1.1\r\nHost: s.t:80\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n\r\n", ..page("X-Forwarded-For twice", "auth_request /check; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Real-IP $remote_addr;") },
            Pair { passed: (1, 0), ..plain("X-Forwarded-For twice, passed on", "GET /p HTTP/1.1\r\nHost: s.t:80\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n\r\n") },
            Pair { asked: "GET /p HTTP/1.1\r\nHost: s.t:80\r\nX-Forwarded-For: 1.1.1.1\r\n\r\n", ..page("X-Forwarded-For once without a log", "auth_request /check; access_log off; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;") },
            Pair { asked: "GET /p HTTP/1.1\r\nHost: s.t:80\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n\r\n", ..page("X-Forwarded-For twice without a log", "auth_request /check; access_log off; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;") },
            plain("arguments", "GET /p?a=1&b=%20c HTTP/1.1\r\nHost: s.t:80\r\n\r\n"),
            Pair { passed: (1, 0), ..plain("%20", "GET /p%20q?a=%20 HTTP/1.1\r\nHost: s.t:80\r\n\r\n") },
            Pair { server: "auth_request /check;", ..page("inherited", "proxy_set_header X-User $user;") },
            Pair { server: "auth_request /check;", said: NO, status: 401, passed: (0, 1), ..page("inherited and a 401", "add_header X-User $user always;") },
            Pair { server: "auth_request /check; add_header X-User '<$user>' always; proxy_set_header X-User $user;", ..page("everything inherited", "") },
            Pair { said: NO, passed: (0, 1), ..page("a 401 to a text", "auth_request /check; error_page 401 = /login;") },
            Pair { said: NO, status: 401, passed: (0, 1), ..page("a 401 to a text with its status", "auth_request /check; error_page 401 /login;") },
            Pair { said: NO, passed: (0, 1), ..page("a 401 to a named proxy", "auth_request /check; error_page 401 = @back;") },
            page("a yes with an error_page", "auth_request /check; error_page 401 = @back;"),
            Pair { http: "map $user $who { default other; u known; }", passed: (1, 0), ..page("a map of the variable", "auth_request /check; add_header X-Who $who; proxy_set_header X-Who $who;") },
            Pair { http: "map $uri $user { default mapped; }", ..page("a variable of a map", ADDED) },
            Pair { http: "map $uri $user { default mapped; }", said: MISSING, ..page("a variable of a map without a value", ADDED) },
            Pair { server: "set $user before;", passed: (0, 0), ..page("a set in the server", ADDED) },
            Pair { server: "set $user before;", said: MISSING, passed: (0, 0), ..page("a set in the server without a value", SENT) },
            Pair { passed: (1, 0), ..page("a set in the location", "auth_request /check; set $user before; add_header X-User $user; proxy_set_header X-User $user;") },
            Pair { passed: (1, 0), said: MISSING, ..page("a set in the location without a value", "auth_request /check; set $user before; add_header X-User $user; proxy_set_header X-User $user;") },
            Pair { http: "server { listen 81; location / { set $user other; return 200; } }", ..page("a set in another server", ADDED) },
            page("a name with an underscore", "auth_request /check; auth_request_set $other $upstream_http_x_other; add_header X-Other '<$other>'; proxy_set_header X-Other '<$other>';"),
            page("names of the head", "auth_request /check; auth_request_set $other '$upstream_http_set_cookie|$upstream_http_server|$upstream_http_connection|$upstream_http_content_length|$upstream_http_www_authenticate'; add_header X-Other $other; proxy_set_header X-Other $other;"),
            page("a space after the variable", "auth_request /check; auth_request_set $user '$upstream_http_x_user '; add_header X-User '$user '; proxy_set_header X-User '$user ';"),
            Pair { passed: (0, 0), ..page("a variable of the status", "auth_request /check; auth_request_set $user $upstream_status; add_header X-User $user; proxy_set_header X-User $user;") },
            Pair { gives: LOST, passed: (1, 1), ..page("a 404 to a text", "auth_request /check; proxy_intercept_errors on; error_page 404 = /login;") },
            page("the same variable set twice", "auth_request /check; auth_request_set $user a; auth_request_set $user 'b $upstream_http_x_user'; add_header X-User $user; proxy_set_header X-User $user;"),
            Pair { passed: (1, 0), ..plain("two in one packet", "GET /p?1 HTTP/1.1\r\nHost: s.t:80\r\n\r\nGET /p?2 HTTP/1.1\r\nHost: s.t:80\r\n\r\n") },
        ];
        for (name, value) in [("one value", YES), ("no value", MISSING), ("two values", TWICE), ("a wide value", WIDE), ("a value of raw bytes", RAW), ("a value with a tab", TAB)] {
            all.push(Pair { said: value, ..page(Box::leak(format!("{name}, added").into_boxed_str()), ADDED) });
            all.push(Pair { said: value, asked: FORGED, ..page(Box::leak(format!("{name}, sent").into_boxed_str()), SENT) });
        }
        all.push(Pair { said: NO, status: 401, passed: (0, 1), ..page("added to a 401", ADDED) });
        for case in &mut all {
            if ["a name with an underscore", "names of the head"].contains(&case.name) { case.said = b"HTTP/1.1 200 Yes\r\nX_Other: u\r\nx-other: v\r\nServer: s\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2; Path=/\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok"; }
        }
        all
    }

    #[test]
    fn a_check_and_its_page_on_the_short_path_are_answered_and_logged_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-pairs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let line = "$request|$uri|$status|$body_bytes_sent|$bytes_sent|$remote_user|$host|$http_host|$http_x_forwarded_for|$upstream_addr|$upstream_status|$upstream_bytes_sent|$upstream_bytes_received|$request_length|$connection_requests";
        let warm = pairs().into_iter().find(|case| case.name == "204").unwrap();
        crate::stream::block_on(async {
            let (told, answers, mut wrong) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new([warm.said, warm.gives])), Vec::new());
            let mut ups = Vec::new();
            for name in ["page", "check"] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                ups.push(listener.local_addr().unwrap());
                crate::clock::spawn_local(paired(listener, name, told.clone(), answers.clone()));
            }
            for (case, one, logs) in pairs().into_iter().flat_map(|case| [(case, true, false), (case, false, false), (case, true, true), (case, false, true)]) {
                let name = format!("{}, one {one}, logs {logs}", case.name);
                let silent = case.page.contains("access_log off;");
                let (more, off) = if logs { ("|$user", "access_log off;") } else { ("", "") };
                let mut both = Vec::new();
                for short in [true, false] {
                    let guard = kept_out(short);
                    let http = format!("log_format l '{line}{more}'; upstream b {{ server {}; keepalive 4; }} upstream c {{ server {}; keepalive 4; }} {} server {{ listen 80; server_name s.t; access_log DIR/access l; error_log DIR/error info; auth_request_set $user $upstream_http_x_user; {} location /p {{ {guard} {} proxy_pass http://b; }} location = /check {{ {guard} {off} internal; proxy_pass http://c/validate; proxy_pass_request_body off; proxy_set_header Content-Length ''; proxy_set_header X-Original-URI $request_uri; }} location = /login {{ auth_request off; return 200 'login $user'; }} location @back {{ auth_request off; proxy_set_header X-User $user; proxy_pass http://b; }} }}", ups[0], ups[1], case.http, case.server, case.page);
                    let http = if one { http.replace("http://c", "http://b") } else { http }.replace("DIR", dir.to_str().unwrap());
                    let config = Arc::new(built(&http));
                    for file in ["access", "error"] { std::fs::write(dir.join(file), "").unwrap(); }
                    let (mut client, server) = ends().await;
                    let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                    let mut given = Vec::new();
                    for now in [&warm, &case] {
                        answers.set([now.said, if now.asked.starts_with("HEAD ") { &now.gives[..now.gives.len() - 4] } else { now.gives }]);
                        PASSED.set((0, 0));
                        client.write_all(now.asked.as_bytes()).await.unwrap();
                        let mut got = Vec::new();
                        for _ in 0..now.asked.matches(" HTTP/1.1\r\n").count() {
                            let end = loop {
                                if let Some(end) = whole_answer(&got, now.asked.starts_with("HEAD ")) { break end }
                                assert!(tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut got)).await.expect(&name).unwrap() > 0, "{name}");
                            };
                            let answer: Vec<u8> = got.drain(..end).collect();
                            given.push(answer.split(|&c| c == b'\n').filter(|line| !line.starts_with(b"Date: ")).map(|line| line.escape_ascii().to_string()).collect::<Vec<_>>());
                        }
                        assert!(got.is_empty(), "{name}");
                    }
                    let went = PASSED.get();
                    drop(client);
                    task.await.unwrap();
                    let wanted = match case.passed { _ if !short => (0, 0), _ if case.name == "two in one packet" => (2, 0), _ if logs && case.page.contains("auth_request_set $other") => (1, 0), passed => passed };
                    if went != wanted || !given[1][0].starts_with(&format!("HTTP/1.1 {} ", case.status)) { wrong.push(format!("{name}, short {short}: {went:?} and not {wanted:?}, {:?}", given[1][0])); }
                    let access = std::fs::read(dir.join("access")).unwrap().escape_ascii().to_string();
                    assert_eq!(access.matches("\\n").count(), if silent { 0 } else { given.len() }, "{name} {access}");
                    let error = String::from_utf8_lossy(&std::fs::read(dir.join("error")).unwrap()).into_owned();
                    let errors: Vec<String> = error.lines().map(|line| {
                        let (level, rest) = line.split_once('[').unwrap().1.split_once("] ").unwrap();
                        let rest = rest.split_once(": ").unwrap().1;
                        format!("{level} {}", if rest.starts_with('*') { rest.split_once(' ').unwrap().1 } else { rest })
                    }).collect();
                    both.push((given, access, errors, told.take()));
                }
                let (given, _, _, heard) = &both[0];
                if case.name == "one value, added" { for line in ["X-User: u", "X-Always: u", "X-Around: <u>", "X-Around-Always: a u b", "X-Fixed: 1"] { assert!(given[1].iter().any(|l| l == &format!("{line}\\r")), "{line} {given:?}"); } }
                if case.name == "one value, sent" { assert!(heard.last().unwrap().1.contains("X-User: u\\r\\nX-Around: <u>\\r\\n") && !heard.last().unwrap().1.contains("forged"), "{heard:?}"); }
                if both[0] != both[1] { wrong.push(format!("{name}:\n{:#?}\n{:#?}", both[0], both[1])); }
            }
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_user_of_a_check_is_logged_on_the_short_path_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        const SET: &str = "auth_request_set $user $upstream_http_x_user;";
        const WHO: &str = "$remote_addr - $user [$status]";
        const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 4\r\n\r\npage";
        const ONE: &[u8] = b"HTTP/1.1 204 No Content\r\nX-User: one\r\nX-Role: r1\r\n\r\n";
        const TWO: &[u8] = b"HTTP/1.1 204 No Content\r\nX-User: two\r\nX-Role: r2\r\n\r\n";
        const NO: &[u8] = b"HTTP/1.1 401 No\r\nX-User: n\r\nContent-Length: 0\r\n\r\n";
        const MAP: &str = "map $uri $user { default mapped; }";
        const MISSING: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        type Case = (&'static str, &'static str, &'static str, &'static str, &'static [u8], bool, Option<[&'static str; 3]>);
        let cases: [Case; 18] = [
            ("one value", "", SET, WHO, TWO, true, Some(["two"; 3])),
            ("a missing value", "", SET, WHO, MISSING, true, None),
            ("an empty value", "", SET, WHO, b"HTTP/1.1 204 No Content\r\nX-User:\r\n\r\n", true, None),
            ("sent twice", "", SET, WHO, b"HTTP/1.1 204 No Content\r\nX-User: a\r\nX-User: b\r\n\r\n", true, Some(["a, b"; 3])),
            ("not ASCII", "", SET, WHO, "HTTP/1.1 204 No Content\r\nX-User: \u{e9}\r\n\r\n".as_bytes(), true, Some(["\\xC3\\xA9", "\u{e9}", "\u{e9}"])),
            ("not UTF-8", "", SET, WHO, b"HTTP/1.1 204 No Content\r\nX-User: p\xe9\xff\r\n\r\n", true, None),
            ("a quote and a backslash", "", SET, WHO, b"HTTP/1.1 204 No Content\r\nX-User: a\"b\\c\r\n\r\n", true, Some(["a\\x22b\\x5Cc", "a\\\"b\\\\c", "a\"b\\c"])),
            ("text around it", "", SET, "<$user>:x${user}y", TWO, true, None),
            ("text in the value", "", "auth_request_set $user 'u=$upstream_http_x_user;';", WHO, TWO, true, Some(["u=two;"; 3])),
            ("set twice", "", "auth_request_set $user a; auth_request_set $user $upstream_http_x_user;", WHO, TWO, true, Some(["two"; 3])),
            ("two variables", "", "auth_request_set $user $upstream_http_x_user; auth_request_set $role $upstream_http_x_role;", "$role $remote_addr - $user [$role]", TWO, true, Some(["two"; 3])),
            ("two variables and one value", "", "auth_request_set $user $upstream_http_x_user; auth_request_set $role $upstream_http_x_role;", "$role|$user|$role", b"HTTP/1.1 204 No Content\r\nX-Role: r\r\n\r\n", true, None),
            ("also set by a map", MAP, SET, WHO, TWO, true, Some(["two"; 3])),
            ("also set by a map and missing", MAP, SET, WHO, MISSING, true, None),
            ("only set by a map", "map $uri $other { default mapped; }", SET, "$other $remote_addr - $user [", TWO, false, Some(["two"; 3])),
            ("a map of it", "map $user $other { default mapped; two known; }", SET, "$other $remote_addr - $user [", TWO, false, Some(["two"; 3])),
            ("only set by a set", "", "auth_request_set $user $upstream_http_x_user; set $other b;", "$other $remote_addr - $user [", TWO, false, Some(["two"; 3])),
            ("only set by a set elsewhere", "server { listen 81; location / { set $other b; return 200; } }", SET, "$other $remote_addr - $user [", TWO, false, Some(["two"; 3])),
        ];
        let dir = std::env::temp_dir().join(format!("twinx-short-users-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        crate::stream::block_on(async {
            let (told, answers, listener) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new([ONE, PAGE])), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
            let up = listener.local_addr().unwrap();
            crate::clock::spawn_local(paired(listener, "both", told.clone(), answers.clone()));
            for ((name, http, set, format, said, taken, shown), (i, escape)) in cases.into_iter().flat_map(|case| ["default", "json", "none"].into_iter().enumerate().map(move |escape| (case, escape))) {
                let mut both = Vec::new();
                for short in [true, false] {
                    let guard = kept_out(short);
                    let text = format!("{http} log_format l escape={escape} '{format}'; upstream b {{ server {up}; keepalive 4; }} server {{ listen 80; access_log {}/access l; location /p {{ {guard} auth_request /check; {set} proxy_pass http://b; }} location = /check {{ {guard} access_log off; internal; proxy_pass http://b/validate; }} location /open {{ {set} proxy_pass http://b; }} }}", dir.display());
                    let config = Arc::new(built(&text));
                    let level = |path: &str| &config.servers.last().unwrap().locations.iter().find(|l| l.path == path).unwrap().level;
                    assert_eq!((level("/p").short.is_some(), level("/open").short.is_some()), (short && taken, false), "{name}");
                    std::fs::write(dir.join("access"), "").unwrap();
                    let (mut client, server) = ends().await;
                    let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                    let mut given = Vec::new();
                    for (said, status) in [(ONE, 200), (said, 200), (ONE, 200), (TWO, 200), (NO, 401)] {
                        answers.set([said, PAGE]);
                        PASSED.set((0, 0));
                        client.write_all(b"GET /p HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
                        let mut got = Vec::new();
                        while whole_answer(&got, false).is_none() { assert!(tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut got)).await.expect(name).unwrap() > 0, "{name}"); }
                        assert!(got.starts_with(format!("HTTP/1.1 {status} ").as_bytes()), "{name} {}", got.escape_ascii());
                        let wanted = match (short, given.len(), status) { (false, ..) | (_, 0, _) => None, (_, _, 401) => Some((0, 1)), _ if taken => Some((2, 0)), _ => Some((1, 0)) };
                        if let Some(wanted) = wanted { assert_eq!(PASSED.get(), wanted, "{name} {escape} {}", given.len()); }
                        if !short { assert_eq!(PASSED.get(), (0, 0), "{name}"); }
                        given.push(undated(&got));
                    }
                    drop(client);
                    task.await.unwrap();
                    both.push((given, std::fs::read(dir.join("access")).unwrap(), told.take()));
                }
                assert!(both[0] == both[1], "{name} {escape}:\n{:?} {}\n{:?} {}", both[0], both[0].1.escape_ascii(), both[1], both[1].1.escape_ascii());
                let log: Vec<&[u8]> = both[0].1.split(|&c| c == b'\n').collect();
                assert_eq!(log.len(), 6, "{name}");
                let has = |line: &[u8], text: &str| line.windows(text.len()).any(|part| part == text.as_bytes());
                if let Some(shown) = shown { assert!(has(log[1], &format!(" - {} [", shown[i])), "{name} {escape} {}", log[1].escape_ascii()); }
                if set.contains("$user $upstream_http_x_user") { assert!(has(log[0], "one") && has(log[2], "one") && has(log[3], "two") && !has(log[3], "one"), "{name} {}", both[0].1.escape_ascii()); }
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Act { Sends(&'static str), Waits(u64), Closes, Resets }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Client { Stays, Closes, Resets, Streams(u8), ResetsAStream }

    #[derive(Debug, Default)]
    struct Backend { conns: usize, checks: usize, pages: usize, left: Option<Instant>, does: &'static [&'static [Act]] }

    #[derive(Debug, PartialEq)]
    struct Told { answers: Vec<Vec<String>>, lines: Vec<String>, errors: Vec<String>, backend: [usize; 3], left: bool }

    async fn acting(listener: tokio::net::TcpListener, state: Rc<RefCell<Backend>>) {
        loop {
            let (mut conn, state) = (listener.accept().await.unwrap().0, state.clone());
            state.borrow_mut().conns += 1;
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !got.ends_with(b"\r\n\r\n") { continue }
                    let page = !std::mem::take(&mut got).starts_with(b"GET /validate ");
                    let does = {
                        let mut state = state.borrow_mut();
                        if page { state.pages += 1 } else { state.checks += 1 }
                        match state.does {
                            _ if page => &[Act::Sends("HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 4\r\n\r\npage")][..],
                            [first, rest @ ..] => { if !rest.is_empty() { state.does = rest; } first }
                            [] => &[],
                        }
                    };
                    for does in does {
                        match *does {
                            Act::Sends(piece) => if conn.write_all(piece.as_bytes()).await.is_err() { return },
                            Act::Waits(ms) => if let Ok(more) = tokio::time::timeout(Duration::from_millis(ms), conn.read_buf(&mut got)).await {
                                if !matches!(more, Ok(n) if n > 0) { state.borrow_mut().left = Some(Instant::now()); }
                                return
                            },
                            Act::Closes => return,
                            Act::Resets => { socket2::SockRef::from(&conn).set_linger(Some(Duration::ZERO)).unwrap(); return }
                        }
                    }
                }
            });
        }
    }

    async fn answers_of_streams(client: &mut tokio::io::DuplexStream, count: u8) -> Vec<Vec<String>> {
        let (mut all, mut open) = (vec![Vec::new(); count.into()], count);
        while open > 0 {
            let mut head = [0; 9];
            client.read_exact(&mut head).await.unwrap();
            let mut frame = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
            client.read_exact(&mut frame).await.unwrap();
            assert_ne!(head[3], 7);
            if head[8] == 0 || !matches!(head[3], 0 | 1 | 3) { continue }
            let to = &mut all[usize::from(head[8] / 2)];
            match head[3] {
                1 => to.extend(crate::h2::block_fields(&frame).into_iter().filter(|f| f.0 != b"date").map(|(name, value)| format!("{}: {}", name.escape_ascii(), value.escape_ascii()))),
                kind => to.push(format!("{kind} {}", frame.escape_ascii())),
            }
            if head[3] == 3 || head[4] & 1 != 0 { open -= 1; }
        }
        all
    }

    async fn told_to(asks: bool, lines: &str, does: &'static [&'static [Act]], client: Client) -> (Told, (u32, u32), [Duration; 2]) {
        let (listener, state) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(RefCell::new(Backend::default())));
        let (access, errors) = (super::super::tests::log_path("check-access"), super::super::tests::log_path("check-errors"));
        let up = listener.local_addr().unwrap().to_string();
        let set = format!("access_log {} s; auth_request /check; auth_request_set $got '<$upstream_http_x_user>'; add_header X-Got $got always;", access.display());
        let http = CHECKS.replace("LINES", &format!("{lines} {}", kept_out(asks))).replace("auth_request /check;", &set).replace("127.0.0.1:9", &up).replace("keepalive 2", "keepalive 16").replace("server { location", "server { http2 on; location");
        let config = Arc::new(built(&format!("log_format s '$request $status $body_bytes_sent $upstream_status $got'; error_log {} info; {http}", errors.display())));
        assert_eq!(config.servers[0].locations.iter().any(|l| l.level.check.is_some()), asks);
        let _backend = crate::clock::spawn_local(acting(listener, state.clone()));
        let asking = || async { while state.borrow().checks == 0 { tokio::time::sleep(Duration::from_millis(1)).await; } tokio::time::sleep(Duration::from_millis(20)).await; };
        let (mut answers, mut took, mut left, mut skipped) = (Vec::new(), Duration::ZERO, None, [0; 2]);
        for first in [true, false] {
            if !first {
                skipped = [&access, &errors].map(|log| std::fs::read(log).unwrap().len());
                answers.clear();
            }
            *state.borrow_mut() = Backend { does: if first { &[&[Act::Waits(50), Act::Sends(YES)]] } else { does }, ..Backend::default() };
            PASSED.set((0, 0));
            let (begun, leaves) = (Instant::now(), !first && matches!(client, Client::Closes | Client::Resets | Client::ResetsAStream));
            let task = if let Client::Streams(_) | Client::ResetsAStream = client {
                let count = if let Client::Streams(count) = client { count } else { 1 };
                let (server, mut ours) = tokio::io::duplex(1 << 16);
                let mut all = [crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0]].concat();
                for i in 0..count {
                    let mut frame = headers_frame(&[(":method", "GET"), (":scheme", "http"), (":path", "/p?q"), (":authority", "a")]);
                    frame[8] = 2 * i + 1;
                    all.extend(frame);
                }
                ours.write_all(&all).await.unwrap();
                let task = crate::clock::spawn_local(crate::h2::serve(config.clone(), Stream::Pipe(server.into()), Vec::new(), (address(), address(), (address(), 0), None), None));
                if leaves {
                    asking().await;
                    left = Some(Instant::now());
                    ours.write_all(&h2_frame(3, 0, 1, &[0, 0, 0, 8])).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(400)).await;
                } else {
                    answers = tokio::time::timeout(Duration::from_secs(5), answers_of_streams(&mut ours, count)).await.expect("no answer");
                }
                took = begun.elapsed();
                drop(ours);
                task
            } else {
                let (mut ours, server) = ends().await;
                let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                ours.write_all(b"GET /p?q HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
                if leaves {
                    asking().await;
                    if client == Client::Resets { socket2::SockRef::from(&ours).set_linger(Some(Duration::ZERO)).unwrap(); }
                    left = Some(Instant::now());
                    drop(ours);
                    tokio::time::sleep(Duration::from_millis(400)).await;
                } else {
                    let mut got = Vec::new();
                    let whole = |got: &[u8]| got.windows(4).position(|w| w == b"\r\n\r\n").is_some_and(|at| {
                        let length = super::lines(got).filter_map(named_line).find(|l| l.0 == b"Content-Length").map(|l| std::str::from_utf8(l.1).unwrap().parse::<usize>().unwrap());
                        got.len() >= at + 4 + length.unwrap()
                    });
                    while !whole(&got) { assert!(tokio::time::timeout(Duration::from_secs(5), ours.read_buf(&mut got)).await.expect("no answer").unwrap() > 0); }
                    took = begun.elapsed();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    while matches!(ours.try_read_buf(&mut got), Ok(n) if n > 0) {}
                    answers = vec![undated(&got)];
                }
                task
            };
            tokio::time::timeout(Duration::from_secs(5), task).await.expect("still served").unwrap();
        }
        let errors = super::super::tests::logged(&errors)[skipped[1]..].lines().map(|l| l["2027/01/02 00:00:00 ".len()..].replace(&up, "UP")).collect();
        let lines = super::super::tests::logged(&access)[skipped[0]..].lines().map(String::from).collect();
        let state = state.borrow();
        let gave_up = state.left.zip(left).map(|(at, left)| at.saturating_duration_since(left));
        (Told { answers, lines, errors, backend: [state.conns, state.checks, state.pages], left: state.left.is_some() }, PASSED.get(), [took, gave_up.unwrap_or_default()])
    }

    const YES: &str = "HTTP/1.1 204 No Content\r\nX-User: b\r\n\r\n";

    type Case = (&'static str, &'static str, &'static [&'static [Act]], Client, (u32, u32), (u16, [usize; 3]));

    async fn compared(cases: &[Case]) {
        let mut differ = Vec::new();
        for &(name, lines, does, client, passed, (status, backend)) in cases {
            let (ours, ours_passed, times) = told_to(true, lines, does, client).await;
            let (usual, usual_passed, usual_times) = told_to(false, lines, does, client).await;
            let close = times.iter().zip(&usual_times).all(|(a, b)| a.abs_diff(*b) < Duration::from_millis(120));
            let logged = !ours.lines.is_empty() && ours.lines.iter().all(|line| line.split(' ').nth(3) == Some(&status.to_string()));
            if !logged || ours.backend != backend || ours != usual || !close || (ours_passed, usual_passed) != (passed, (0, 0)) { differ.push(format!("{name} {client:?}\n  {ours:?} {times:?} {ours_passed:?}\n  {usual:?} {usual_times:?} {usual_passed:?}")); }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    #[test]
    fn a_check_that_ends_badly_says_what_the_usual_path_says() {
        use Act::{Closes, Resets, Sends, Waits};
        const HEAD: &str = "HTTP/1.1 200 OK\r\nX-Us";
        const BODY: &str = "HTTP/1.1 200 OK\r\nX-User: b\r\nContent-Length: 2\r\n\r\no";
        const SHORT: &str = "proxy_read_timeout 300ms;";
        let _busy = super::super::tests::serving_on();
        let cases: [Case; 17] = [
            ("closes before an answer", "", &[&[Closes]], Client::Stays, (0, 1), (500, [1, 2, 0])),
            ("resets before an answer", "", &[&[Resets]], Client::Stays, (0, 1), (500, [1, 2, 0])),
            ("closes once", "", &[&[Closes], &[Sends(YES)]], Client::Stays, (0, 1), (200, [1, 2, 1])),
            ("resets once", "", &[&[Resets], &[Sends(YES)]], Client::Stays, (0, 1), (200, [1, 2, 1])),
            ("closes late", "", &[&[Waits(50), Closes]], Client::Stays, (0, 1), (500, [1, 2, 0])),
            ("closes in the head", "", &[&[Sends(HEAD), Closes]], Client::Stays, (0, 1), (500, [1, 2, 0])),
            ("resets in the head", "", &[&[Sends(HEAD), Waits(30), Resets]], Client::Stays, (0, 1), (500, [1, 2, 0])),
            ("closes in the head once", "", &[&[Sends(HEAD), Waits(30), Closes], &[Sends(YES)]], Client::Stays, (0, 1), (200, [1, 2, 1])),
            ("closes in the body", "", &[&[Sends(BODY), Closes]], Client::Stays, (0, 1), (200, [1, 1, 1])),
            ("resets in the body", "", &[&[Sends(BODY), Waits(30), Resets]], Client::Stays, (0, 1), (200, [1, 1, 1])),
            ("closes when the page is asked", "", &[&[Sends(YES), Waits(30), Closes]], Client::Stays, (1, 1), (200, [1, 1, 1])),
            ("answers after 50 ms", "", &[&[Waits(50), Sends(YES)]], Client::Stays, (2, 0), (200, [0, 1, 1])),
            ("no answer in time", SHORT, &[&[Waits(900)]], Client::Stays, (0, 1), (500, [0, 1, 0])),
            ("no answer in time once", SHORT, &[&[Waits(900)], &[Sends(YES)]], Client::Stays, (0, 1), (500, [0, 1, 0])),
            ("stops in the head", SHORT, &[&[Waits(150), Sends(HEAD), Waits(900)]], Client::Stays, (0, 1), (500, [0, 1, 0])),
            ("stops in the body", SHORT, &[&[Waits(150), Sends(BODY), Waits(900)]], Client::Stays, (0, 1), (200, [1, 1, 1])),
            ("each piece in time, the head too late", SHORT, &[&[Waits(150), Sends(HEAD), Waits(200), Sends("er: b\r\nContent-Length: 2\r\n\r\no"), Waits(150), Sends("k")]], Client::Stays, (0, 1), (500, [0, 1, 0])),
        ];
        crate::stream::block_on(async { compared(&cases).await; });
    }

    #[test]
    fn a_client_that_leaves_while_a_check_is_asked_is_treated_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        const LATE: &[&[Act]] = &[&[Act::Waits(300), Act::Sends(YES)]];
        const NEVER: &[&[Act]] = &[&[Act::Waits(900)]];
        let clients = [Client::Closes, Client::Resets, Client::ResetsAStream];
        let cases = [clients.map(|client| ("leaves", "", LATE, client, (1, u32::from(client != Client::ResetsAStream)), (499, [0, 1, 1]))), clients.map(|client| ("leaves, no answer", "proxy_read_timeout 300ms;", NEVER, client, (0, 1), (500, [0, 1, 0])))].concat();
        crate::stream::block_on(async { compared(&cases).await; });
    }

    #[test]
    fn a_check_of_an_http2_client_says_what_the_usual_path_says() {
        use Act::{Closes, Sends, Waits};
        const NO: &str = "HTTP/1.1 401 No\r\nWWW-Authenticate: Basic\r\nContent-Length: 2\r\n\r\nno";
        let _busy = super::super::tests::serving_on();
        let cases: [Case; 7] = [
            ("yes", "", &[&[Sends(YES)]], Client::Streams(1), (1, 0), (200, [0, 1, 1])),
            ("no", "", &[&[Sends(NO)]], Client::Streams(1), (0, 1), (401, [0, 1, 0])),
            ("closes", "", &[&[Closes]], Client::Streams(1), (0, 1), (500, [1, 2, 0])),
            ("yes", "", &[&[Waits(50), Sends(YES)]], Client::Streams(8), (8, 0), (200, [0, 8, 8])),
            ("no", "", &[&[Waits(50), Sends(NO)]], Client::Streams(8), (0, 8), (401, [0, 8, 0])),
            ("closes", "", &[&[Waits(50), Closes]], Client::Streams(8), (0, 8), (500, [8, 16, 0])),
            ("no answer in time", "proxy_read_timeout 300ms;", &[&[Waits(900)]], Client::Streams(1), (0, 1), (500, [0, 1, 0])),
        ];
        crate::stream::block_on(async { compared(&cases).await; });
    }

    #[test]
    fn a_yes_with_a_body_keeps_its_connection_only_when_it_is_asked_directly() {
        const WHOLE: &[&[Act]] = &[&[Act::Sends("HTTP/1.1 200 OK\r\nX-User: b\r\nContent-Length: 2\r\n\r\nok")]];
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            for (client, both) in [(Client::Stays, 2), (Client::Streams(1), 1)] {
                let (ours, passed, _) = told_to(true, "", WHOLE, client).await;
                let (usual, ..) = told_to(false, "", WHOLE, client).await;
                assert_eq!((passed, ours.backend, usual.backend), ((both, 0), [0, 1, 1], [1, 1, 1]), "{client:?}");
                assert_eq!(ours, Told { backend: [0, 1, 1], ..usual }, "{client:?}");
            }
        });
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ends { Stays, Closes(Of), Resets(Of), Stops(Of), Halts(Of) }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Of { Check, Page }

    type Acts = &'static [&'static [Act]];

    #[derive(Clone, Copy)]
    struct Bad { name: &'static str, lines: &'static str, check: Acts, page: Acts, ends: Ends, status: u16, least: u32 }

    #[derive(Debug, Default)]
    struct Script { check: Acts, page: Acts, conns: [usize; 2], open: [usize; 2], drops: bool, events: Vec<(&'static str, String)> }

    #[derive(Debug, PartialEq)]
    struct Ending { answers: Vec<(Vec<String>, bool)>, lines: Vec<String>, errors: Vec<String>, conns: [usize; 2], open: [usize; 2], checks: usize, pages: usize, stats: Vec<[i64; 5]>, busy: usize, held: usize }

    const GIVES: &str = "HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 6\r\n\r\npage ID";
    const REFUSES: &str = "HTTP/1.1 403 No\r\nContent-Length: 2\r\n\r\nno";

    fn states() -> [i64; 5] {
        use crate::shm::Stat::{Active, Reading, Requests, Waiting, Writing};
        [Active, Requests, Reading, Writing, Waiting].map(crate::shm::own)
    }

    fn all_there(answer: &[u8]) -> bool {
        let Some(at) = answer.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
        let length = super::lines(answer).filter_map(named_line).find(|l| l.0.eq_ignore_ascii_case(b"Content-Length")).map_or(0, |l| std::str::from_utf8(l.1).unwrap().trim().parse::<usize>().unwrap());
        answer.len() >= at + 4 + length
    }

    async fn playing(listener: tokio::net::TcpListener, at: usize, script: Rc<RefCell<Script>>) {
        loop {
            let (mut conn, script) = (listener.accept().await.unwrap().0, script.clone());
            script.borrow_mut().conns[at] += 1;
            script.borrow_mut().open[at] += 1;
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                'asked: loop {
                    tokio::select! {
                        read = conn.read_buf(&mut got) => if !matches!(read, Ok(n) if n > 0) { break },
                        () = async { while !script.borrow().drops || at == 0 { tokio::time::sleep(Duration::from_millis(1)).await; } } => break,
                    }
                    if !got.ends_with(b"\r\n\r\n") { continue }
                    let asked = String::from_utf8(std::mem::take(&mut got)).unwrap();
                    let id = asked.split("\r\n").find_map(|l| l.strip_prefix("X-Id: ")).unwrap().to_string();
                    let check = asked.starts_with("GET /validate ");
                    let acts = {
                        let mut script = script.borrow_mut();
                        script.events.push((if check { "check" } else { "page" }, id.clone()));
                        let acts = if check { &mut script.check } else { &mut script.page };
                        let (first, rest) = acts.split_first().unwrap();
                        if !rest.is_empty() { *acts = rest; }
                        *first
                    };
                    let (mut said, mut noted) = (Vec::new(), [false; 2]);
                    for act in acts {
                        match *act {
                            Act::Sends(piece) => {
                                let piece = piece.replace("ID", &id);
                                if conn.write_all(piece.as_bytes()).await.is_err() { break 'asked }
                                said.extend(piece.bytes());
                                let yes = check && said.starts_with(b"HTTP/1.1 2");
                                for (i, now) in [yes && said.windows(4).any(|w| w == b"\r\n\r\n"), yes && all_there(&said)].into_iter().enumerate() {
                                    if now && !std::mem::replace(&mut noted[i], true) { script.borrow_mut().events.push((["head", "whole"][i], id.clone())); }
                                }
                            }
                            Act::Waits(ms) => if tokio::time::timeout(Duration::from_millis(ms), conn.read_buf(&mut got)).await.is_ok() { break 'asked },
                            Act::Closes => break 'asked,
                            Act::Resets => { socket2::SockRef::from(&conn).set_linger(Some(Duration::ZERO)).unwrap(); break 'asked }
                        }
                    }
                }
                drop(conn);
                script.borrow_mut().open[at] -= 1;
            });
        }
    }

    async fn settled_answer(client: &mut TcpStream) -> (Vec<String>, bool) {
        let (mut got, mut open) = (Vec::new(), true);
        while open && !all_there(&got) { open = tokio::time::timeout(Duration::from_secs(10), client.read_buf(&mut got)).await.expect("no answer").is_ok_and(|n| n > 0); }
        let settled = tokio::time::Instant::now() + Duration::from_millis(30);
        while open && let Ok(read) = tokio::time::timeout_at(settled, client.read_buf(&mut got)).await { open = read.is_ok_and(|n| n > 0); }
        (undated(&got), open)
    }

    async fn ending(bad: Bad, one: bool, short: bool) -> (Ending, (u32, u32), Vec<(&'static str, String)>) {
        let script = Rc::new(RefCell::new(Script { check: &[&[Act::Sends(YES)]], page: &[&[Act::Sends(GIVES)]], ..Script::default() }));
        let (mut ups, mut backends) = (Vec::new(), Vec::new());
        for at in 0..2 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            ups.push(listener.local_addr().unwrap().to_string());
            backends.push(crate::clock::spawn_local(playing(listener, at, script.clone())));
        }
        let (access, errors) = (super::super::tests::log_path("ending-access"), super::super::tests::log_path("ending-errors"));
        let (guard, checker, most) = (kept_out(short), if one { "b" } else { "c" }, if one { 1 } else { 4 });
        let config = Arc::new(built(&format!("log_format s '$request $status $body_bytes_sent $upstream_status'; error_log {} info; upstream c {{ server {}; keepalive 4; }} upstream b {{ server {}; keepalive {most}; }} server {{ {} location /p {{ {guard} access_log {} s; auth_request /check; auth_request_set $got '<$upstream_http_x_user>'; add_header X-Got $got always; proxy_pass http://b; }} location = /check {{ {guard} proxy_pass http://{checker}/validate; }} }}", errors.display(), ups[0], ups[1], bad.lines, access.display())));
        let level = &config.servers[0].locations.iter().find(|l| l.path == "/p").unwrap().level;
        assert_eq!((level.short.is_some(), level.check.is_some()), (short, short), "{}", bad.name);
        let up = level.proxy.as_ref().unwrap().upstream.clone();
        let held = Arc::strong_count(&up);
        let connect = async || {
            let (client, server) = ends().await;
            (client, crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new())))
        };
        let (mut client, mut task) = connect().await;
        let asking = |id: u8| format!("GET /p?{id} HTTP/1.1\r\nHost: a\r\nX-Id: {id}\r\n\r\n");
        for id in [1, 2] {
            PASSED.set((0, 0));
            client.write_all(asking(id).as_bytes()).await.unwrap();
            let (answer, open) = settled_answer(&mut client).await;
            assert!(open && answer[0] == "HTTP/1.1 200 OK" && answer.last().unwrap() == &format!("page {id}"), "{answer:?}");
        }
        assert_eq!(PASSED.get(), if short { (2, 0) } else { (0, 0) }, "{}", bad.name);
        if bad.name.contains("meanwhile") {
            script.borrow_mut().drops = true;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        {
            let mut script = script.borrow_mut();
            (script.check, script.page, script.conns, script.drops) = (bad.check, bad.page, [0; 2], false);
            script.events.clear();
        }
        let skipped = [&access, &errors].map(|log| std::fs::read(log).unwrap_or_default().len());
        PASSED.set((0, 0));
        let (mut answers, mut stats, mut stopping) = (Vec::new(), Vec::new(), None);
        client.write_all(asking(3).as_bytes()).await.unwrap();
        if let Ends::Closes(of) | Ends::Resets(of) | Ends::Stops(of) | Ends::Halts(of) = bad.ends {
            let begun = if of == Of::Check { "check" } else { "page" };
            while !script.borrow().events.iter().any(|e| e.0 == begun) { tokio::time::sleep(Duration::from_millis(1)).await; }
            tokio::time::sleep(Duration::from_millis(20)).await;
            stats.push(states());
        }
        let stays = match bad.ends {
            Ends::Stays => true,
            Ends::Closes(_) => false,
            Ends::Resets(_) => { socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap(); false }
            Ends::Stops(_) | Ends::Halts(_) => {
                let limit = Duration::from_millis(if matches!(bad.ends, Ends::Halts(_)) { 50 } else { 5000 });
                stopping = Some(crate::clock::spawn_local(super::super::shut_down(Vec::new(), Some(limit))));
                true
            }
        };
        let mut open = false;
        if stays {
            let answer = settled_answer(&mut client).await;
            open = answer.1;
            answers.push(answer);
            stats.push(states());
        }
        if !open {
            drop(client);
            tokio::time::timeout(Duration::from_secs(10), task).await.expect("still served").unwrap();
            stats.push(states());
            if stopping.is_none() { (client, task) = connect().await; } else { (client, task) = (ends().await.0, crate::clock::spawn_local(async {})); }
        }
        let passed = PASSED.get();
        match stopping {
            Some(stopping) => tokio::time::timeout(Duration::from_secs(10), stopping).await.expect("still stopping").unwrap(),
            None => {
                script.borrow_mut().check = &[&[Act::Sends(REFUSES)]];
                script.borrow_mut().page = &[&[Act::Sends(GIVES)]];
                client.write_all(asking(4).as_bytes()).await.unwrap();
                let (answer, open) = settled_answer(&mut client).await;
                assert!(answer[0].starts_with("HTTP/1.1 403 "), "{} {answer:?}", bad.name);
                answers.push((answer, open));
            }
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(10), task).await.expect("still served").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        stats.push(states());
        let errors = super::super::tests::logged(&errors)[skipped[1]..].lines().map(|l| ups.iter().fold(l["2027/01/02 00:00:00 ".len()..].to_string(), |l, up| l.replace(up, "UP"))).collect();
        let lines = super::super::tests::logged(&access)[skipped[0]..].lines().map(String::from).collect();
        let script = script.borrow();
        let count = |kind: &str| script.events.iter().filter(|e| e.0 == kind && e.1 == "3").count();
        let told = Ending { answers, lines, errors, conns: script.conns, open: script.open, checks: count("check"), pages: count("page"), stats, busy: super::super::BUSY.get(), held: Arc::strong_count(&up) - held };
        backends.iter().for_each(|b| b.abort());
        (told, passed, script.events.clone())
    }

    fn wrong(bad: &Bad, (told, passed, events): &(Ending, (u32, u32), Vec<(&'static str, String)>), short: bool) -> Option<String> {
        let before = |at: usize, kind: &str| events[..at].iter().any(|e| e.0 == kind && e.1 == events[at].1);
        let cut = bad.name.contains("check") && bad.name.contains("body");
        let early = (0..events.len()).any(|at| events[at].0 == "page" && !before(at, if cut { "head" } else { "whole" }));
        let leaked = told.answers.iter().flat_map(|a| &a.0).any(|line| line.contains("page") && !events.iter().any(|e| e.0 == "head" && line.contains(&format!("page {}", e.1))));
        let begun = if short { passed.0 + passed.1 >= bad.least } else { *passed == (0, 0) };
        let logged = told.lines.first().is_some_and(|l| l.split(' ').nth(3) == Some(&bad.status.to_string()));
        let left = told.busy != 0 || told.held != 0 || told.stats.last().is_none_or(|s| [s[0], s[2], s[3], s[4]] != [0; 4]);
        let marks = [(early, "page before yes"), (leaked, "page without yes"), (!begun, "not begun"), (!logged, "another status"), (left, "left behind")];
        let marks: Vec<_> = marks.into_iter().filter(|m| m.0).map(|m| m.1).collect();
        (!marks.is_empty()).then(|| marks.join(", "))
    }

    fn judged(bad: Bad, one: bool, ours: (Ending, (u32, u32), Vec<(&'static str, String)>), usual: (Ending, (u32, u32), Vec<(&'static str, String)>)) -> Option<String> {
        let wrongs = [wrong(&bad, &ours, true), wrong(&bad, &usual, false)];
        let checks = [ours.0.checks, usual.0.checks];
        (wrongs != [None, None] || ours.0 != usual.0).then(|| format!("{} {:?} one {one} checks {checks:?} {wrongs:?}\n  {ours:?}\n  {usual:?}", bad.name, bad.ends))
    }

    fn side_by_side(cases: &[Bad], ones: &[bool]) {
        let differ: Vec<String> = std::thread::scope(|scope| {
            let each = |bad: Bad, one: bool, short: bool| scope.spawn(move || crate::stream::block_on(ending(bad, one, short)));
            let all: Vec<_> = cases.iter().flat_map(|bad| ones.iter().map(|one| (*bad, *one))).map(|(bad, one)| (bad, one, each(bad, one, true), each(bad, one, false))).collect();
            all.into_iter().filter_map(|(bad, one, ours, usual)| judged(bad, one, ours.join().unwrap(), usual.join().unwrap())).collect()
        });
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    const PLAINLY: Bad = Bad { name: "", lines: "", check: &[&[Act::Sends(YES)]], page: &[&[Act::Sends(GIVES)]], ends: Ends::Stays, status: 200, least: 2 };
    const IN_TIME: &str = "proxy_read_timeout 300ms;";

    #[test]
    fn a_check_asked_before_its_page_ends_badly_as_on_the_usual_path() {
        use Act::{Closes, Resets, Sends, Waits};
        const HEAD: &str = "HTTP/1.1 200 OK\r\nX-Us";
        const BODY: &str = "HTTP/1.1 200 OK\r\nX-User: b\r\nContent-Length: 2\r\n\r\no";
        let _busy = super::super::tests::serving_on();
        let big: &'static str = format!("HTTP/1.1 200 OK\r\nX-User: b\r\nX-Big: {}\r\nContent-Length: 0\r\n\r\n", "x".repeat(2000)).leak();
        let long: &'static str = format!("HTTP/1.1 200 OK\r\nX-User: b\r\nContent-Length: 3000\r\n\r\n{}", "y".repeat(3000)).leak();
        let (big, long): (Acts, Acts) = (vec![&*vec![Sends(big)].leak()].leak(), vec![&*vec![Sends(long)].leak()].leak());
        let of = |name, lines, check, status| Bad { name, lines, check, status, least: 1, ..PLAINLY };
        side_by_side(&[
            of("check closes", "", &[&[Closes]], 500),
            of("check resets", "", &[&[Resets]], 500),
            of("check closes once", "", &[&[Closes], &[Sends(YES)]], 200),
            of("check resets once", "", &[&[Resets], &[Sends(YES)]], 200),
            of("check closes once, then no", "", &[&[Closes], &[Sends(REFUSES)]], 403),
            of("check closes in the head", "", &[&[Sends(HEAD), Waits(30), Closes]], 500),
            of("check resets in the head", "", &[&[Sends(HEAD), Waits(30), Resets]], 500),
            of("check closes in the body", "", &[&[Sends(BODY), Waits(30), Closes]], 200),
            of("check resets in the body", "", &[&[Sends(BODY), Waits(30), Resets]], 200),
            of("check too late", IN_TIME, &[&[Waits(900)]], 500),
            of("check says yes too late", IN_TIME, &[&[Waits(450), Sends(YES)]], 500),
            of("check too late in the head", IN_TIME, &[&[Sends(HEAD), Waits(900)]], 500),
            of("check too late in the body", IN_TIME, &[&[Sends(BODY), Waits(900)]], 200),
            of("check answers after 50 ms", "", &[&[Waits(50), Sends(YES)]], 200),
            of("check in two pieces", "", &[&[Sends("HTTP/1.1 204 No Con"), Waits(50), Sends("tent\r\nX-User: b\r\n\r\n")]], 200),
            of("check refuses in two pieces", "", &[&[Sends("HTTP/1.1 403 N"), Waits(50), Sends("o\r\nContent-Length: 0\r\n\r\n")]], 403),
            of("check refuses", "", &[&[Sends(REFUSES)]], 403),
            of("check head over the buffer", "proxy_buffer_size 1k;", big, 500),
            of("check answer over the buffer", "proxy_buffer_size 1k;", long, 200),
        ], &[false, true]);
    }

    #[test]
    fn a_page_asked_after_its_check_ends_badly_as_on_the_usual_path() {
        use Act::{Closes, Resets, Sends, Waits};
        const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Ty";
        const BODY: &str = "HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 9\r\n\r\npage ID";
        let _busy = super::super::tests::serving_on();
        let big: &'static str = format!("HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nX-Big: {}\r\nContent-Length: 6\r\n\r\npage ID", "x".repeat(2000)).leak();
        let long: &'static str = format!("HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nContent-Length: 3006\r\n\r\npage ID{}", "y".repeat(3000)).leak();
        let (big, long): (Acts, Acts) = (vec![&*vec![Sends(big)].leak()].leak(), vec![&*vec![Sends(long)].leak()].leak());
        let of = |name, lines, page, status| Bad { name, lines, page, status, ..PLAINLY };
        side_by_side(&[
            of("page closes once", "", &[&[Closes], &[Sends(GIVES)]], 200),
            of("page resets once", "", &[&[Resets], &[Sends(GIVES)]], 200),
            of("page closes in the body", "", &[&[Sends(BODY), Waits(30), Closes]], 200),
            of("page resets in the body", "", &[&[Sends(BODY), Waits(30), Resets]], 200),
            of("page too late", IN_TIME, &[&[Waits(900)]], 504),
            of("page too late in the head", IN_TIME, &[&[Sends(HEAD), Waits(900)]], 504),
            of("page too late in the body", IN_TIME, &[&[Sends(BODY), Waits(900)]], 200),
            of("page answers after 50 ms", "", &[&[Waits(50), Sends(GIVES)]], 200),
            of("page head over the buffer", "proxy_buffer_size 1k;", big, 502),
            of("page closes", "", &[&[Closes]], 502),
            of("page resets", "", &[&[Resets]], 502),
            of("page closes in the head", "", &[&[Sends(HEAD), Waits(30), Closes]], 502),
            of("page resets in the head", "", &[&[Sends(HEAD), Waits(30), Resets]], 502),
            of("page answer over the buffer", "proxy_buffer_size 1k;", long, 200),
        ], &[false, true]);
        side_by_side(&[Bad { least: 1, ..of("page connection closed meanwhile", "", &[&[Sends(GIVES)]], 200) }], &[false]);
    }

    #[test]
    fn a_client_that_leaves_a_check_or_its_page_leaves_nothing_behind() {
        use Act::{Sends, Waits};
        let _busy = super::super::tests::serving_on();
        let mut cases = Vec::new();
        for ends in [Ends::Closes, Ends::Resets] {
            let of = |name, of, check, page, status, least| Bad { name, lines: IN_TIME, check, page, ends: ends(of), status, least };
            cases.push(of("leaves the check", Of::Check, &[&[Waits(150), Sends(YES)]], PLAINLY.page, 499, 1));
            cases.push(of("leaves the check, which refuses", Of::Check, &[&[Waits(150), Sends(REFUSES)]], PLAINLY.page, 403, 1));
            cases.push(of("leaves the check, which never answers", Of::Check, &[&[Waits(900)]], PLAINLY.page, 500, 1));
            cases.push(of("leaves the page", Of::Page, PLAINLY.check, &[&[Waits(150), Sends(GIVES)]], 499, 2));
            cases.push(of("leaves the page, which never answers", Of::Page, PLAINLY.check, &[&[Waits(900)]], 499, 2));
        }
        side_by_side(&cases, &[false, true]);
    }

    #[test]
    fn a_server_that_stops_while_a_check_is_asked_before_its_page_ends_as_on_the_usual_path_in_its_own_process() {
        use Act::{Sends, Waits};
        let _alone = super::super::tests::alone();
        let mut differ = Vec::new();
        const CASES: [(&str, Ends, Acts, Acts, u16, u32); 6] = [
            ("stops at the check, which refuses", Ends::Stops(Of::Check), &[&[Waits(150), Sends(REFUSES)]], PLAINLY.page, 403, 1),
            ("stops at the check, which closes", Ends::Stops(Of::Check), &[&[Waits(150), Act::Closes]], PLAINLY.page, 500, 1),
            ("halts at the check", Ends::Halts(Of::Check), &[&[Waits(900)]], PLAINLY.page, 500, 1),
            ("stops at the check, which says yes", Ends::Stops(Of::Check), &[&[Waits(150), Sends(YES)]], PLAINLY.page, 200, 1),
            ("stops at the page", Ends::Stops(Of::Page), PLAINLY.check, &[&[Waits(150), Sends(GIVES)]], 200, 2),
            ("halts at the page", Ends::Halts(Of::Page), PLAINLY.check, &[&[Waits(900)]], 499, 2),
        ];
        for (name, ends, check, page, status, least) in CASES {
            let bad = Bad { name, check, page, ends, status, least, ..PLAINLY };
            for one in [false, true] {
                let [ours, usual] = [true, false].map(|short| {
                    super::super::SHUTTING.store(false, std::sync::atomic::Ordering::SeqCst);
                    super::super::HALTED.store(false, std::sync::atomic::Ordering::SeqCst);
                    std::thread::spawn(move || crate::stream::block_on(ending(bad, one, short))).join().unwrap()
                });
                differ.extend(judged(bad, one, ours, usual));
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    fn ended(mut frames: &[u8]) -> bool {
        while let [a, b, c, kind, flags, _, _, _, stream, rest @ ..] = frames {
            if *stream == 1 && (*kind < 2 && flags & 1 != 0 || *kind == 3) { return true }
            frames = rest.get(u32::from_be_bytes([0, *a, *b, *c]) as usize..).unwrap_or_default();
        }
        false
    }

    #[test]
    fn a_backend_is_told_the_host_of_a_request_over_h2_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let cases: [(&[(&str, &str)], bool, usize); 9] = [
            (&[(":authority", "a")], true, 1), (&[(":authority", "a:81")], true, 1), (&[(":authority", "A.Test:81")], false, 1),
            (&[(":authority", "a:81"), ("host", "a:81")], false, 1), (&[("host", "a:81")], false, 1), (&[("host", "A")], false, 1),
            (&[(":authority", "a:81"), ("host", "a")], false, 0), (&[(":authority", "a"), ("host", "b")], false, 0), (&[], false, 0),
        ];
        crate::stream::block_on(async {
            let mut all = Vec::new();
            for more in ["", "allow all;"] {
                let (listener, told) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(RefCell::new(Vec::new())));
                let config = Arc::new(built(&PASSES.replace("server {", "server { http2 on;").replace("127.0.0.1:9", &listener.local_addr().unwrap().to_string()).replace("LINES", &format!("{more} {SAID}"))));
                assert_eq!(config.servers[0].locations[0].level.short.is_some(), more.is_empty());
                let _backend = crate::clock::spawn_local(telling(listener, told.clone(), ANSWER));
                for (hosts, short, times) in cases {
                    for hosts in [&[(":authority", "a")][..], hosts] {
                        told.borrow_mut().clear();
                        PASSED.set((0, 0));
                        let (server, mut client) = tokio::io::duplex(1 << 16);
                        let fields = [&[(":method", "GET"), (":scheme", "http"), (":path", "/a/b?c=%20&d=")][..], hosts].concat();
                        client.write_all(&[crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0], &headers_frame(&fields)].concat()).await.unwrap();
                        let task = crate::clock::spawn_local(crate::h2::serve(config.clone(), Stream::Pipe(server.into()), Vec::new(), (address(), address(), (address(), 0), None), None));
                        let mut got = Vec::new();
                        while !ended(&got) { assert!(tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut got)).await.expect("no answer").unwrap() > 0, "{hosts:?}"); }
                        task.abort();
                    }
                    assert_eq!(PASSED.get(), (u32::from(more.is_empty() && short), 0), "{hosts:?}");
                    assert_eq!(told.borrow().len(), times, "{hosts:?}");
                    all.push((hosts, told.take()));
                }
            }
            let (ours, theirs) = all.split_at(cases.len());
            assert_eq!(ours, theirs);
            assert!(ours[1].1[0].contains("\r\nX-Original-URL: http://a:81/a/b?c=%20&d=\r\n"), "{ours:?}");
        });
    }

    #[test]
    fn a_backend_gets_the_request_of_a_block_as_on_the_usual_path_over_h2() {
        let _busy = super::super::tests::serving_on();
        let pseudo = |path: &'static str, host: &'static str| vec![(":method", "GET"), (":scheme", "http"), (":path", path), (":authority", host)];
        let blocks: Vec<Vec<(&str, &str)>> = [
            ("/", "h", vec![]),
            ("/a/b?", "h:81", vec![("user-agent", "Mozilla/5.0 (X; Y)"), ("accept", "text/html, */*;q=0.8"), ("referer", "http://H/Path?Q=1")]),
            ("/a?B=c%20d&e", "h.example", vec![("cookie", "a=b"), ("accept", "X/y"), ("cookie", "C=D; e=f"), ("user-agent", "x"), ("cookie", "g=h")]),
            ("/", "h", vec![("sec-fetch-mode", "cors"), ("sec-ch-ua", "\"A\";v=\"1\""), ("sec-fetch-mode", "twice"), ("upgrade-insecure-requests", "1"), ("priority", "u=0, i")]),
            ("/", "h", vec![("accept", ""), ("cookie", ""), ("pragma", "  "), ("dnt", " 1 "), ("origin", "a  b")]),
            ("/", "h", vec![("cookie", ""), ("cookie", " a=b "), ("cookie", "")]),
            ("/", "h", vec![("cookie", "  a=b "), ("cookie", " c=d  "), ("accept-encoding", "gzip, BR"), ("accept-language", "EN"), ("cache-control", "no-cache")]),
        ].into_iter().map(|(path, host, more)| [pseudo(path, host), more].concat()).collect();
        let configs = [
            "", "proxy_set_header Host $host;", "proxy_set_header Host x; proxy_set_header Connection '';", "proxy_set_header Host '';", "proxy_set_header Accept '';", "proxy_set_header Cookie ''; proxy_set_header Sec-Fetch-Mode '';",
            "proxy_set_header cookie 'o=p'; proxy_set_header User-Agent me;", "proxy_set_header X-S $scheme;", "proxy_set_header X-R $remote_addr;", "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "proxy_set_header X-A 'a $scheme://$host $remote_addr, $proxy_add_x_forwarded_for z'; proxy_set_header Referer $host;",
            SAID,
        ];
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = backend.local_addr().unwrap().to_string();
            let peer: SocketAddr = "1.2.3.4:5".parse().unwrap();
            for lines in configs {
                let http = |more: &str| built(&PASSES.replace("server {", "server { http2 on;").replace("127.0.0.1:9", &up).replace("LINES", &format!("{more} {lines}")));
                let (short, usual) = (http(""), Arc::new(http("allow all;")));
                assert!(usual.servers[0].locations[0].level.short.is_none());
                for (fields, tls) in blocks.iter().flat_map(|fields| [(fields, false), (fields, true)]) {
                    let block = block(fields);
                    let (.., asked) = found_fields(&short, (address(), false), (1024, 8192), (block.fields(), block.bytes.len())).unwrap();
                    let mut ours = Vec::new();
                    direct(&short).asking_h2(&block, (asked.host, &peer, tls), &mut ours).unwrap();
                    let session = tls.then(|| Arc::new(crate::tls::Session { alpn: "h2".into(), ..Default::default() }));
                    let (server, mut client) = tokio::io::duplex(1 << 16);
                    client.write_all(&[crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0], &headers_frame(fields)].concat()).await.unwrap();
                    let task = crate::clock::spawn_local(crate::h2::serve(usual.clone(), Stream::Pipe(server.into()), Vec::new(), (address(), address(), (peer, 0), session), None));
                    let mut other = tokio::time::timeout(Duration::from_secs(5), backend.accept()).await.expect("no request").unwrap().0;
                    let mut theirs = Vec::new();
                    while !theirs.ends_with(b"\r\n\r\n") { assert!(other.read_buf(&mut theirs).await.unwrap() > 0); }
                    assert_eq!(String::from_utf8(ours).unwrap(), String::from_utf8(theirs).unwrap(), "{lines} {fields:?} {tls}");
                    task.abort();
                }
            }
        });
    }

    fn over_the_text(direct: &Direct, answer: &[u8]) -> Option<(Vec<u8>, Vec<u8>, [usize; 3])> {
        let mut text = Vec::new();
        let body = &answer[direct.answered(answer, &mut text)?..];
        let block = crate::h2::fixed_block(&text[..text.len() - 4])?;
        Some((block, body.to_vec(), [200, text.len() - direct.after.len() + CLOSE.len(), body.len()]))
    }

    #[test]
    fn a_client_gets_the_block_of_an_answer_as_on_the_usual_path_over_h2() {
        let _busy = super::super::tests::serving_on();
        let log = std::env::temp_dir().join(format!("twinx-short-answer-h2-{}", std::process::id()));
        let answer = |more: &[u8]| [b"HTTP/1.1 200 OK\r\nServer: b\r\nContent-Type: text/plain\r\nDate: x\r\n", more, b"Content-Length: 2\r\n\r\nok"].concat();
        let answers = [
            &b""[..],
            b"Set-Cookie: a=b; Path=/\r\nX-One: 1\r\nset-cookie: c=d\r\nSET-COOKIE: a=b; Path=/\r\n",
            b"X-Empty:\r\nX-Spaces:    \r\nX-One:  a  b  \r\nx-one: \r\n",
            b"X-UPPER: Value\r\nETAG: \"A\"\r\nLAST-MODIFIED: Fri, 01 Jan 2027 00:00:00 GMT\r\nX_Under!: 1\r\n",
            b"X-Latin: caf\xe9\r\nX-Utf: caf\xc3\xa9\r\nX-Last: \xf4\x8f\xbc\x8a\xf4\x8f\xbf\xbf\r\nX-Cut: \xc3\r\nX-N\xe9: 1\r\nX-N\xc3\x89: 2\r\n",
            b"X-Tab: \t a\tb\t \r\nX-Form: \x0ca\x0c\r\nX-Low: \x01a\x0b\x1b\x7f\r\nX-Only: \t\r\n",
            b"Cache-Control: no-cache\r\ncache-control: private\r\nExpires: 0\r\nVary: Accept\r\n",
            b"Connection: Keep-Alive\r\nKeep-Alive: timeout=3\r\nProxy-Connection: keep-alive\r\nUpgrade: h2c\r\nTE: trailers\r\nTrailer: x\r\nX-Pad: 1\r\n",
        ];
        let client = [crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0], &headers_frame(&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "h")])].concat();
        let fields = |block: &[u8]| -> Vec<(Vec<u8>, Vec<u8>)> {
            crate::h2::block_fields(block).into_iter().map(|(name, value)| if name == b"date" { (name, vec![b'x'; value.len()]) } else { (name, value) }).collect()
        };
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = backend.local_addr().unwrap().to_string();
            for lines in ["", "proxy_hide_header X-One; proxy_hide_header Etag; proxy_hide_header set-cookie;", "server_tokens off;", "keepalive_timeout 5 9;", "server_tokens off; keepalive_timeout 5 9; proxy_hide_header Cache-Control;"] {
                let http = |more: &str| built(&format!("log_format s '$status $bytes_sent $body_bytes_sent'; {}", PASSES.replace("server {", "server { http2 on;").replace("127.0.0.1:9", &up).replace("LINES", &format!("{more} {lines}"))));
                let short = http("");
                for more in answers {
                    let (answer, told) = (answer(more), format!("{lines} {}", more.escape_ascii()));
                    let mut ours = Vec::new();
                    let before = over_the_text(direct(&short), &answer);
                    let (body, size) = direct(&short).answered_h2(&answer, &mut ours).expect(&told);
                    let made = Some((ours.clone(), body.to_vec(), [size.status.into(), size.head, size.body]));
                    if made != before { assert_eq!(made, over_the_text(direct(&short), &answer), "{told}"); }
                    let _ = std::fs::remove_file(&log);
                    let usual = Arc::new(http(&format!("allow all; access_log {} s;", log.display())));
                    assert!(usual.servers[0].locations[0].level.short.is_none());
                    let (server, mut asks) = tokio::io::duplex(1 << 16);
                    asks.write_all(&client).await.unwrap();
                    let task = crate::clock::spawn_local(crate::h2::serve(usual, Stream::Pipe(server.into()), Vec::new(), (address(), address(), ("1.2.3.4:5".parse().unwrap(), 0), None), None));
                    let wait = Duration::from_secs(5);
                    let mut other = tokio::time::timeout(wait, backend.accept()).await.expect("no request").unwrap().0;
                    let mut asked = Vec::new();
                    while !asked.ends_with(b"\r\n\r\n") { assert!(other.read_buf(&mut asked).await.unwrap() > 0); }
                    other.write_all(&answer).await.unwrap();
                    let (mut theirs, mut data) = (Vec::new(), Vec::new());
                    loop {
                        let mut head = [0; 9];
                        tokio::time::timeout(wait, asks.read_exact(&mut head)).await.expect("no answer").unwrap();
                        let mut frame = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
                        asks.read_exact(&mut frame).await.unwrap();
                        match head[3] { 0 => data.extend(frame), 1 => theirs.extend(frame), 3 | 7 => panic!("{told}"), _ => continue }
                        if head[4] & 1 != 0 { break }
                    }
                    assert_eq!(fields(&ours), fields(&theirs), "{told}");
                    assert_eq!(body, data, "{told}");
                    let line = tokio::time::timeout(wait, async { loop {
                        let line = std::fs::read_to_string(&log).unwrap_or_default();
                        if line.ends_with('\n') { break line }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    } }).await.expect("no line");
                    assert_eq!(format!("{} {} {}\n", size.status, size.head + size.body, size.body), line, "{told}");
                    task.abort();
                }
                for more in ["Location: /a\r\n", "Refresh: 1\r\n", "X-Accel-Expires: 1\r\n", "Transfer-Encoding: chunked\r\n", "Connection: close\r\n", "Connection: upgrade\r\n", "Etag: a\r\nETag: b\r\n", "X-A: a\0b\r\n", "X-A: a\rb\r\n", "X-A: a\nX-B: b\r\n", "X A: 1\r\n", "X-A\r\n"] {
                    let mut to = Vec::new();
                    assert!(direct(&short).answered_h2(&answer(more.as_bytes()), &mut to).is_none() && to.is_empty(), "{more}");
                }
            }
        });
        std::fs::remove_file(&log).unwrap();
    }

    #[test]
    fn a_block_that_needs_care_is_not_asked_for() {
        let config = built(&PASSES.replace("LINES", ""));
        let asks = |fields: &[(&str, &str)], host: &str| {
            let mut to = Vec::new();
            direct(&config).asking_h2(&block(fields), (host, &"1.2.3.4:5".parse().unwrap(), false), &mut to).is_some()
        };
        let plain = [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "h")];
        assert!(asks(&plain, "h") && !asks(&plain, "x"));
        for at in 0..4 { assert!(!asks(&[&plain[..at], &plain[at + 1..]].concat(), "h"), "{at}"); }
        for (at, value) in [(0, "HEAD"), (0, "POST"), (1, "ftp"), (2, "*"), (2, "/a#b"), (2, "//a"), (2, "/a b"), (3, "H")] {
            let mut fields = plain;
            fields[at].1 = value;
            assert!(!asks(&fields, "h"), "{value}");
        }
        for more in [
            (":path", "/"), (":x", "1"), ("host", "h"), ("connection", "close"), ("te", "trailers"), ("content-length", "0"), ("transfer-encoding", "chunked"), ("expect", "100-continue"), ("upgrade", "x"),
            ("x-forwarded-for", "a"), ("x_forwarded_for", "a"), ("x-any", "1"), ("sec_a", "1"), ("sec-websocket-key", "x"), ("Accept", "x"), ("range", "bytes=0-0"), ("accept", "a\tb"), ("accept", "\u{e9}"), ("cookie", "a\nb"),
        ] {
            assert!(!asks(&[&plain[..], &[more]].concat(), "h"), "{more:?}");
        }
        assert!(!asks(&[&plain[..], &[("accept", "x"); 2]].concat(), "h"));
        assert!(!asks(&[&plain[..], &[("sec-a", "1"); MOST_HEADERS - 3]].concat(), "h"));
    }

    #[test]
    fn a_request_passed_on_the_short_path_is_asked_once_whatever_the_answer() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = backend.local_addr().unwrap();
            let config = Arc::new(built(&PASSES.replace("LINES", "").replace("127.0.0.1:9", &up.to_string())));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let stream = listener.accept().await.unwrap().0;
            let _task = crate::clock::spawn_local(serving(config.clone(), stream.into(), false, (address(), address(), (address(), 0)), Busy::new()));
            let (mut other, mut shorts) = (None, Vec::new());
            for pieces in [vec![ANSWER], vec![ANSWER], vec![&ANSWER[..30], &ANSWER[30..]], vec!["HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nok"], vec![ANSWER]] {
                client.write_all(ASKED.as_bytes()).await.unwrap();
                if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                let other = other.as_mut().unwrap();
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") { assert!(other.read_buf(&mut asked).await.unwrap() > 0); }
                assert_eq!(asked, b"GET / HTTP/1.1\r\nHost: b\r\n\r\n");
                for piece in pieces {
                    other.write_all(piece.as_bytes()).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let mut got = Vec::new();
                while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                assert!(other.try_read(&mut [0; 9]).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock));
                shorts.push(PASSED.replace((0, 0)));
            }
            assert_eq!(shorts, [(0, 0), (1, 0), (0, 1), (0, 1), (1, 0)]);
        });
    }

    #[test]
    fn a_backend_that_resets_a_kept_connection_is_asked_again_only_in_time() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            for (lines, status) in [("", "200"), ("proxy_next_upstream_timeout 20ms;", "502")] {
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let up = backend.local_addr().unwrap();
                let log = std::env::temp_dir().join(format!("short-{}-{}", std::process::id(), up.port()));
                let config = Arc::new(built(&PASSES.replace("LINES", &format!("{lines} error_log {};", log.display())).replace("127.0.0.1:9", &up.to_string())));
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                let stream = listener.accept().await.unwrap().0;
                let _task = crate::clock::spawn_local(serving(config.clone(), stream.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                let mut got = Vec::new();
                client.write_all(ASKED.as_bytes()).await.unwrap();
                let mut other = backend.accept().await.unwrap().0;
                other.read_buf(&mut Vec::new()).await.unwrap();
                other.write_all(ANSWER.as_bytes()).await.unwrap();
                while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                client.write_all(ASKED.as_bytes()).await.unwrap();
                other.readable().await.unwrap();
                tokio::time::sleep(Duration::from_millis(60)).await;
                drop(other);
                got.clear();
                if status == "200" {
                    let mut other = backend.accept().await.unwrap().0;
                    other.read_buf(&mut Vec::new()).await.unwrap();
                    other.write_all(ANSWER.as_bytes()).await.unwrap();
                }
                client.read_buf(&mut got).await.unwrap();
                assert!(got.starts_with(format!("HTTP/1.1 {status}").as_bytes()), "{lines}");
                let logged = std::fs::read_to_string(&log).unwrap();
                assert!(logged.contains("recv() failed (104: Connection reset by peer) while reading response header from upstream"), "{logged}");
                std::fs::remove_file(log).unwrap();
            }
        });
    }

    async fn crowded(backend: &tokio::net::TcpListener, up: &Arc<Upstream>) -> (Conn, TcpStream) {
        let mut opened = Vec::new();
        for _ in 0..3 {
            let conn = Conn::new(Stream::Tcp(TcpStream::connect(backend.local_addr().unwrap()).await.unwrap()), Instant::now());
            opened.push((conn, backend.accept().await.unwrap().0));
        }
        let addr = &up.peers[0].addr;
        let given = opened.pop().unwrap();
        for (conn, _) in opened { up.put(conn, addr.clone(), 0); }
        while up.take_for(addr, 0, false).is_some() {}
        given
    }

    #[test]
    fn a_request_on_the_short_path_waits_a_turn_for_a_kept_connection() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            for comes in ["in time", "closed", "never", "reset once asked"] {
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let config = built(&PASSES.replace("LINES", "").replace("keepalive 2", "keepalive 1").replace("127.0.0.1:9", &backend.local_addr().unwrap().to_string()));
                let (level, up) = (&config.servers[0].locations[0].level, direct(&config).up.clone());
                let mut client = TcpStream::connect(backend.local_addr().unwrap()).await.unwrap();
                let (mut stream, mut phase) = (Stream::Tcp(backend.accept().await.unwrap().0), Phase::default());
                let _others = up.held(0);
                assert!(direct(&config).pass(level, (ASKED.as_bytes(), ("a", b"a"), &address()), (&mut stream, &mut phase), || true, |_, _| {}).is_none());
                let (conn, mut other) = crowded(&backend, &up).await;
                let port = other.peer_addr().unwrap();
                PASSED.set((0, 0));
                let mut passing = direct(&config).pass(level, (ASKED.as_bytes(), ("a", b"a"), &address()), (&mut stream, &mut phase), || true, |_, _| {}).unwrap();
                assert!(passing.as_mut().poll(&mut Context::from_waker(std::task::Waker::noop())).is_pending());
                if comes == "closed" { drop(other); up.put(conn, up.peers[0].addr.clone(), 0); }
                else if comes == "never" { drop((conn, other)); }
                else {
                    up.put(conn, up.peers[0].addr.clone(), 0);
                    let answers = async {
                        let mut asked = Vec::new();
                        while !asked.ends_with(b"\r\n\r\n") { assert!(other.read_buf(&mut asked).await.unwrap() > 0); }
                        assert_eq!(asked, b"GET / HTTP/1.1\r\nHost: b\r\n\r\n");
                        if comes == "in time" { other.write_all(ANSWER.as_bytes()).await.unwrap(); Some(other) } else { None }
                    };
                    let (went, _other) = tokio::join!(passing, answers);
                    if comes == "in time" {
                        assert!(matches!(went, Went::Sent(true)));
                        let mut got = Vec::new();
                        while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                        let kept = up.take_for(&up.peers[0].addr, 0, false).unwrap();
                        assert_eq!((kept.stream.tcp().unwrap().local_addr().unwrap(), PASSED.get()), (port, (1, 0)));
                    } else {
                        let (Went::Ahead(ahead), mut waited) = (went, false) else { panic!("{comes}") };
                        assert!(ahead.taken(level as *const Level as usize, &up, &mut waited).is_some_and(|c| c.ahead.is_some()) && waited);
                    }
                    continue
                }
                let (Went::Ahead(ahead), mut waited) = (passing.await, false) else { panic!("{comes}") };
                assert!(ahead.taken(level as *const Level as usize, &up, &mut waited).is_none() && waited, "{comes}");
            }
        });
    }

    #[test]
    fn a_location_that_only_sends_files_is_short() {
        let file = &ASKED.replace("/ ", "/a.html ");
        for lines in ["", "root /x;", "alias /x/;", "add_header X-A 1;", "types { }", "etag off;", "sendfile on;", "aio threads;", "gzip off;", "gzip on;", "gzip on; gzip_types *; gzip_vary on;", "output_buffers 1 1k;", "open_file_cache max=9;", "autoindex on;", "error_page 404 /x;",
            "expires 1h;", "expires -1h;", "expires 0;", "expires epoch;", "expires max;", "expires off;", "expires modified 1h;", "expires modified -1h;", "expires @15h30m;", "expires 1h; add_header Cache-Control public;",
            "try_files $uri =404;", "try_files $uri $uri/ =404;", "try_files $uri $uri.html /x/$uri/y /z /$host;", "try_files $document_uri @n;",
            "if ($request_method = POST) { return 405; }", "if ($request_method = get) { return 405; }", "if ($request_method = \"\") { return 405; }", "if ($request_method ~ ^P) { return 405; }", "if ($request_method ~ ^get$) { return 405; }", "if ($request_method ~* ^post$) { set $x 1; }",
            "if ($request_method !~ ^(GET|HEAD)$) { return 405; }", "if ($request_method !~* ^(get|head)$) { return 405; }", "if ($request_method = POST) { return 405; } if ($request_method = PUT) { rewrite ^ /x; }", "if ($request_method = POST) { return 405; } expires 1h; try_files $uri =404;"] {
            for asked in [file, &file.replace("GET", "HEAD")] {
                assert!(taken(&format!("server {{ location / {{ {lines} }} }}"), asked), "{lines}");
            }
        }
        for lines in [
            "root /$host;", "alias /$host/;", "gzip_static on;", "gzip on; gzip_static on;", "gzip on; gunzip on;", "gzip on; return 200 ok;", "gzip on; proxy_pass http://127.0.0.1:1;", "gzip on; fastcgi_pass 127.0.0.1:1;", "charset utf-8;", "directio 1;", "aio threads=a$host;", "max_ranges 1;", "disable_symlinks on;", "open_file_cache max=9; open_file_cache_min_uses 2;",
            "mp4;", "flv;", "empty_gif;", "stub_status;", "proxy_pass http://127.0.0.1:1;", "fastcgi_pass 127.0.0.1:1;", "try_files /$host =404;", "try_files $uri $uri$is_args =404;", "alias /x/; try_files $uri =404;", "try_files $uri =404; proxy_pass http://127.0.0.1:1;", "try_files $uri =404; fastcgi_pass 127.0.0.1:1;", "expires $arg_a;", "expires modified $arg_a;", "expires max; proxy_pass http://127.0.0.1:1;", "expires off; fastcgi_pass 127.0.0.1:1;", "expires off; return 200 ok;", "limit_rate 1k;", "internal;", "allow all;",
            "add_header X $uri;", "add_header Accept-Ranges none;", "add_header Content-Range a;", "add_header Content-Encoding a;", "add_header ETag a;", "add_header Last-Modified a;", "access_log /dev/null combined if=$arg_a;", "set $x 1;",
            "if ($request_method = GET) { return 405; }", "if ($request_method != GET) { return 405; }", "if ($request_method = HEAD) { return 405; }", "if ($request_method != POST) { }", "if ($request_method ~* ^get$) { return 405; }", "if ($request_method !~ ^GET$) { return 405; }", "if ($request_method !~ ^(get|head)$) { return 405; }",
            "if ($request_method ~ ^P(?!UT)) { return 405; }", "if ($request_method = $arg_a) { return 405; }", "if ($arg_a) { return 405; }", "if ($arg_a = POST) { return 405; }", "if ($request_method) { return 405; }", "if (-f /x) { return 405; }",
            "if ($request_method = POST) { return 405; } set $x 1;", "set $x 1; if ($request_method = POST) { return 405; }", "if ($request_method = POST) { return 405; } rewrite ^/x /y;", "if ($request_method = POST) { return 405; } break;", "if ($request_method = POST) { return 405; } return 200 ok;",
            "if ($request_method = POST) { return 405; } if ($arg_a) { return 405; }", "if ($request_method = POST) { return 405; } proxy_pass http://127.0.0.1:1;", "if ($request_method = POST) { return 405; } fastcgi_pass 127.0.0.1:1;", "} if ($request_method = POST) { return 405; } location /x {",
        ] {
            assert!(!taken(&format!("server {{ location / {{ {lines} }} }}"), file), "{lines}");
        }
        for path in ["/%41 ", "/../a ", "/./a ", "//a ", "/.a "] {
            assert!(!taken("server { location / { } }", &ASKED.replace("/ ", path)), "{path}");
        }
    }

    async fn answered_bytes(config: &Arc<Config>, asked: &str, (mut client, server): (TcpStream, TcpStream)) -> Vec<u8> {
        client.write_all(asked.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let _task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        got
    }

    #[test]
    fn a_small_file_is_answered_as_on_the_usual_path_and_anything_else_is_left_to_it() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("dir")).unwrap();
        for (name, len) in [("empty.txt", 0), ("a.html", 5), ("b", 16384), ("c.gif", 16385), ("d", 32768), ("e", 32769), ("cut", 9), ("spare.gif", 7)] {
            std::fs::write(dir.join(name), vec![b'x'; len]).unwrap();
        }
        std::fs::create_dir(dir.join("own")).unwrap();
        std::fs::write(dir.join("own/spare.gif"), "moved g").unwrap();
        for at in ["site/sub", "own/site"] { std::fs::create_dir_all(dir.join(at)).unwrap(); }
        for (name, text) in [("index.html", "root"), ("site/index.html", "index"), ("site/i.html", "second"), ("site/sub/index.html", "index of sub"), ("own/site/index.html", "nested")] { std::fs::write(dir.join(name), text).unwrap(); }
        std::fs::File::options().write(true).open(dir.join("b")).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000)).unwrap();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ends = async || {
                let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                (client, listener.accept().await.unwrap().0)
            };
            let undated = |text: String| text.split_inclusive("\r\n").filter(|line| !line.starts_with("Date: ")).collect::<String>();
            let latin = |bytes: Vec<u8>| bytes.into_iter().map(char::from).collect::<String>();
            let compared = async |config: &Arc<Config>, asked: &str| loop {
                let second = crate::clock::seconds();
                let (mut client, server) = ends().await;
                let mut stream = Stream::Tcp(server);
                let left = std::future::poll_fn(|cx| Poll::Ready(answer(config, address(), (1024, asked.as_bytes()), &mut stream, |_| true, cx).and_then(|f| match f { Found::Answered(a) => Some(a.left), _ => None }))).await?;
                assert!(left.is_empty());
                drop(stream);
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                let usual = answered_bytes(config, &asked.replace("Host: a", "Host: a\r\nX_Any: 1"), ends().await).await;
                if crate::clock::seconds() != second { continue }
                let got = undated(latin(got));
                assert_eq!(got, undated(latin(usual)), "{asked}");
                break Some(got)
            };
            for (lines, most) in [("", 32768), ("sendfile on;", 16384), ("etag off; keepalive_timeout 5 9; add_header X-A \u{e9};", 32768), ("open_file_cache max=9; server_tokens off;", 32768),
                ("expires 1h;", 32768), ("expires -1h;", 32768), ("expires 0;", 32768), ("expires epoch;", 32768), ("expires max;", 32768), ("expires off;", 32768),
                ("expires modified 1h;", 32768), ("expires modified -1h;", 32768), ("expires modified 0;", 32768), ("expires @15h30m;", 32768), ("expires @0;", 32768), ("expires @24h;", 32768),
                ("expires 1h; add_header Cache-Control public; add_header X-A 1;", 32768), ("expires max; add_header Expires 0 always; etag off;", 32768), ("expires off; add_header Cache-Control public;", 32768),
                ("try_files $uri $uri/ =404;", 32768), ("open_file_cache max=9; try_files $uri $uri/ =404;", 32768), ("open_file_cache max=9 inactive=9s; open_file_cache_errors on; try_files $uri /spare.gif =404;", 32768),
                ("try_files $uri /spare.gif =404;", 32768), ("sendfile on; expires 1h; try_files $uri /dir /none/ /spare.gif/ $uri.none /spare.gif @none;", 16384),
                ("try_files $uri /spare.gif;", 32768), ("try_files /none/ $uri.none $uri /spare.gif; } location = /spare.gif { root DIR/own; expires 1h; add_header X-A 1; keepalive_timeout 5 9; etag off;", 32768),
                ("expires 1h; add_header X-B 1; keepalive_timeout 5 9; try_files $uri /spare.gif; } location = /spare.gif { expires off; root DIR/own;", 32768), ("try_files $uri /one; } location /one { try_files $uri.none /spare.gif =404;", 32768),
                ("try_files $uri /one; } location /one { try_files $uri /two; } location /two { try_files $uri /spare.gif; } location = /spare.gif { root DIR/own; server_tokens off;", 32768),
                ("try_files $uri /one; } location /one { try_files $uri /two; } location /two { try_files $uri /three; } location /three { try_files $uri /a.html; } location = /a.html {", 32768),
                ("try_files $uri /text; } location /text { return 200 ok;", 32768), ("try_files $uri /b; } location = /b { internal;", 32768), ("try_files $uri /one;", 32768), ("try_files $uri /one; } location /one { try_files $uri /two; } location /two { try_files $uri /one;", 32768),
                ("try_files $uri /one; } location /one {", 32768), ("try_files $uri /one/; } location /one/ {", 32768), ("try_files $uri =404;", 32768), ("try_files $uri @one; } location @one {", 32768), ("try_files $uri /a.html?a=1;", 32768), ("try_files $uri /a.html$is_args;", 32768), ("try_files $uri //a.html;", 32768),
                ("try_files $uri /a.html; } location ~ html { expires 1h;", 32768)] {
                let lines = &lines.replace("DIR", dir.to_str().unwrap());
                let config = Arc::new(built(&format!("server {{ root {}; location / {{ {lines} }} }}", dir.display())));
                for (path, len) in [("empty.txt", 0), ("a.html", 5), ("b", 16384), ("c.gif", 16385), ("d", 32768), ("e", 32769), ("dir", u64::MAX), ("dir/", u64::MAX), ("none", u64::MAX), ("a.html/x", u64::MAX), ("cut", 9)] {
                    let spare = len == u64::MAX && lines.contains("/spare.gif");
                    let len = if spare { 7 } else { len };
                    for method in ["GET", "HEAD"] {
                        let asked = format!("{method} /{path} HTTP/1.1\r\nHost: a\r\n\r\n");
                        let got = compared(&config, &asked).await;
                        let elsewhere = ["/a.html", "/b"].iter().any(|p| path == &p[1..] && (lines.contains(&format!("location = {p} {{ internal")) || *p == "/a.html" && lines.contains("location ~ html")));
                        assert_eq!(got.is_some(), !elsewhere && len != u64::MAX && (len <= most || method == "HEAD"), "{lines} {asked}");
                        let Some(got) = got else { continue };
                        assert!(!spare || got.contains("\r\nContent-Type: image/gif\r\nContent-Length: 7\r\n"), "{lines} {got}");
                        assert_eq!(got.contains("\r\nExpires: "), if lines.contains("location") { lines.split("location").nth(spare as usize).unwrap().contains("expires 1h") } else { lines.contains("expires") && !lines.contains("expires off;") }, "{lines} {got}");
                    }
                }
            }
            for (lines, path, body) in [
                ("", "site/", "index"), ("", "site/?a=1", "index"), ("index none.html i.html;", "site/", "second"), ("} location /al/ { alias DIR/site/;", "al/", "index"), ("} location /al/ { index no i.html; alias DIR/site/;", "al/", "second"),
                ("expires 1h; add_header X-A 1;", "site/", "index"), ("expires 1h; } location = /site/index.html { root DIR/own; add_header X-N 1; etag off; keepalive_timeout 5 9;", "site/", "nested"), ("} location /site/ { add_header X-N 1;", "site/", "index"),
                ("index sub;", "site/", ""), ("index sub/;", "site/", ""), ("index sub/; } location /site/sub/ {", "site/", "index of sub"), ("index i.html/x index.html;", "site/", ""),
                ("index /site/i.html;", "dir/", "second"), ("index none.html /site/i.html;", "dir/", "second"), ("index /site/i.html;", "none/", "second"), ("index none.html /site/i.html;", "none/", ""), ("index none.html /site/i.html;", "a.html/", ""), ("index //site/i.html;", "dir/", ""),
                ("", "dir/", ""), ("autoindex on;", "dir/", ""), ("autoindex on;", "site/", "index"), ("random_index on;", "site/", ""), ("random_index on;", "dir/", ""), ("", "none/", ""), ("index $host i.html;", "site/", ""), ("index i.html $host;", "site/", ""),
                ("open_file_cache max=9;", "site/", "index"), ("open_file_cache max=9; open_file_cache_errors on; index none.html i.html;", "site/", "second"), ("open_file_cache max=9;", "dir/", ""),
                ("index i.html; } location ~ html {", "site/", ""), ("index i.html; } location = /site/i.html { internal;", "site/", ""), ("index i.html; } location = /site/i.html { return 200 ok;", "site/", ""),
                ("index i.html; } location = /site/i.html { try_files /none /site/index.html;", "site/", "index"), ("try_files $uri /site/; } location /site/ {", "none", "index"), ("try_files $uri $uri/ =404;", "site/", "index"),
                ("try_files $uri $uri/ =404;", "", "root"), ("try_files $uri $uri/ =404;", "?a=1", "root"), ("try_files $uri $uri/ =404;", "site", ""), ("try_files $uri $uri/ =404;", "dir/", ""), ("autoindex on; try_files $uri $uri/ =404;", "dir/", ""), ("try_files $uri $uri/ =404;", "none/", ""),
                ("try_files $uri $uri/ /index.html;", "", "root"), ("try_files $uri $uri/ /index.html;", "site/", "index"), ("try_files $uri $uri/ /index.html;", "site", ""), ("try_files $uri $uri/ /index.html;", "dir/", ""), ("autoindex on; try_files $uri $uri/ /index.html;", "dir/", ""), ("try_files $uri $uri/ /index.html;", "none/", "root"),
                ("index none.html i.html; try_files $uri $uri/ =404;", "site/", "second"), ("open_file_cache max=9; index none.html i.html; try_files $uri $uri/ =404;", "site/", "second"), ("random_index on; try_files $uri $uri/ =404;", "site/", ""), ("index /site/i.html; try_files $uri $uri/ =404;", "dir/", "second"),
                ("try_files $uri $uri// =404;", "site", "index"), ("try_files /site/ =404; } location /site/ {", "none", ""), ("try_files /site// =404; } location /site/ { add_header X-N 1;", "none", "index"), ("try_files $uri $uri/ =404; } location = /site/index.html { root DIR/own; add_header X-N 1;", "site/", "nested"),
                ("index /1/; try_files $uri $uri/ =404; } location /1/ { index /2/; } location /2/ { index /site/i.html;", "dir/", "second"), ("index /1/; try_files $uri $uri/ =404; } location /1/ { index /2/; } location /2/ { index /3/; } location /3/ { index /site/i.html;", "dir/", ""),
                ("index /1/; } location /1/ { index /2/; } location /2/ { index /site/i.html;", "dir/", "second"), ("index /1/; } location /1/ { index /2/; } location /2/ { index /3/; } location /3/ { index /site/i.html;", "dir/", ""), ("index /dir/;", "dir/", ""),
            ] {
                let lines = &lines.replace("DIR", dir.to_str().unwrap());
                let config = Arc::new(built(&format!("server {{ root {}; location / {{ {lines} }} }}", dir.display())));
                for method in ["GET", "HEAD", "GET"] {
                    let got = compared(&config, &format!("{method} /{path} HTTP/1.1\r\nHost: a\r\n\r\n")).await;
                    assert_eq!(got.is_some(), !body.is_empty(), "{lines} {path}");
                    let Some(got) = got else { continue };
                    let (head, sent) = got.split_once("\r\n\r\n").unwrap();
                    assert_eq!(sent, if method == "GET" { body } else { "" }, "{lines} {path}");
                    assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("\r\nContent-Type: text/html\r\n"), "{lines} {head}");
                    assert_eq!((head.contains("\r\nX-N: 1"), head.contains("\r\nExpires: ")), (lines.contains("X-N"), lines.contains("X-A")), "{lines} {head}");
                }
            }
            for cond in ["= POST", "!~ ^(GET|HEAD)$"] {
                let lines = format!("location /a/ {{ alias {}/site/; index none.html i.html; expires 1h; rewrite_log on; if ($request_method {cond}) {{ return 405; }} }}", dir.display());
                let config = Arc::new(built(&format!("server {{ {lines} }}")));
                for (path, body) in [("", "second"), ("i.html", "second"), ("index.html", "index")] {
                    for method in ["GET", "HEAD"] {
                        let got = compared(&config, &format!("{method} /a/{path} HTTP/1.1\r\nHost: a\r\n\r\n")).await.expect("not taken");
                        let (head, sent) = got.split_once("\r\n\r\n").unwrap();
                        assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("\r\nExpires: "), "{cond} {head}");
                        assert_eq!(sent, if method == "GET" { body } else { "" }, "{cond} {path}");
                    }
                    let post = format!("POST /a/{path} HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n");
                    assert_eq!(compared(&config, &post).await, None, "{cond} {path}");
                    let got = latin(answered_bytes(&config, &post, ends().await).await);
                    assert!(got.starts_with("HTTP/1.1 405 Not Allowed\r\n"), "{cond} {got}");
                }
            }
            let config = built(&format!("server {{ root {}; location / {{ open_file_cache max=9; }} }}", dir.display()));
            for (len, short) in [(9, true), (12, true), (4, false)] {
                std::fs::OpenOptions::new().write(true).open(dir.join("cut")).unwrap().set_len(len).unwrap();
                let (_client, server) = ends().await;
                let mut stream = Stream::Tcp(server);
                let wrote = std::future::poll_fn(|cx| Poll::Ready(answer(&config, address(), (1024, b"GET /cut HTTP/1.1\r\nHost: a\r\n\r\n"), &mut stream, |_| true, cx).is_some())).await;
                assert_eq!(wrote, short, "{len}");
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_range_is_answered_and_logged_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-range-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let put = |name: &str, len: usize, step: usize, at: u64| {
            let new = dir.join("new");
            std::fs::write(&new, (0..len).map(|n| (n * step % 251) as u8).collect::<Vec<_>>()).unwrap();
            std::fs::File::options().write(true).open(&new).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(at)).unwrap();
            std::fs::rename(&new, dir.join(name)).unwrap();
        };
        for (name, len) in [("empty.txt", 0), ("a.html", 5), ("m", 1 << 20)] { put(name, len, 1, 1_000_000_000); }
        let built = |name: &str, lines: &str| {
            let also = if name == "usual" { "access_log /dev/null p;" } else { "" };
            let config = built(&format!("log_format p '$pipe'; log_format l '$request $uri $status $body_bytes_sent $bytes_sent $connection_requests $request_length'; server {{ root {0}; location / {{ access_log {0}/{name}.log l; {also} {lines} }} }}", dir.display()));
            Arc::new(config)
        };
        let log = |name: &str| {
            let path = dir.join(format!("{name}.log"));
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::File::options().write(true).open(&path).unwrap().set_len(0).unwrap();
            text
        };
        let undated = |bytes: Vec<u8>| bytes.into_iter().map(char::from).collect::<String>().split_inclusive("\r\n").filter(|line| !line.starts_with("Date: ")).collect::<String>();
        let date = "Sun, 09 Sep 2001 01:46:40 GMT";
        let cases = [
            ("m", "Range: bytes=1000-5095", 206, Some(4096)), ("m", "range:BYTES=0-0 ", 206, Some(1)), ("m", "Range: bytes=1048570-", 206, Some(6)), ("m", "Range: bytes=1048570-9999999", 206, Some(6)),
            ("m", "Range: bytes=1048575-9223372036854775807", 206, Some(1)), ("m", "Range: bytes=-7", 206, Some(7)), ("m", "Range: bytes=-16384", 206, Some(16384)), ("m", "Range: bytes=-16385", 206, Some(16385)),
            ("m", "Range: bytes=5-32772", 206, Some(32768)), ("m", "Range: bytes=5-32773", 206, Some(32769)), ("m", "Range: bytes=0-", 206, Some(1 << 20)), ("m", "Range: bytes=-9999999", 206, Some(1 << 20)),
            ("a.html", "Range: bytes=0-4", 206, Some(5)), ("a.html", "Range: bytes=0-", 206, Some(5)), ("a.html", "Range: bytes=0-99", 206, Some(5)), ("a.html", "Range: bytes=-9", 206, Some(5)), ("a.html", "Range: bytes=4-4\r\nConnection: close", 206, Some(1)),
            ("m", "Range: bytes=1048576-", 416, None), ("a.html", "Range: bytes=5-9", 416, None), ("m", "Range: bytes=5-1", 416, None), ("m", "Range: bytes=-0", 416, None), ("m", "Range: bytes=a-b", 416, None), ("m", "Range: bytes=1", 416, None), ("m", "Range: bytes=-", 416, None),
            ("m", "Range: bytes=+1-2", 416, None), ("m", "Range: bytes=1-2x", 416, None), ("m", "Range: bytes=0-9223372036854775808", 416, None), ("m", "Range: bytes=99999999999999999999-", 416, None), ("empty.txt", "Range: bytes=0-", 200, None), ("empty.txt", "Range: bytes=0-5", 200, None), ("empty.txt", "Range: bytes=-5", 200, None),
            ("m", "Range: bytes=0-1,4-5", 206, None), ("a.html", "Range: bytes=0-3,0-3", 200, None), ("m", "Range: bytes= 1-2", 206, None), ("m", "Range: lines=0-1", 200, None), ("m", "Range: bytes=", 200, None), ("m", "Range:", 200, None),
            ("m", &format!("Range: bytes=0-1\r\nIf-Range: {date}"), 206, None), ("m", "Range: bytes=0-1\r\nIf-Range: Sun, 09 Sep 2001 01:46:41 GMT", 200, None), ("m", "If-Range: W/\"3b9aca00-100000\"\r\nRange: bytes=0-1", 200, None),
            ("m", "Range: bytes=0-1\r\nIf-None-Match: *", 304, None), ("m", &format!("Range: bytes=0-1\r\nIf-Modified-Since: {date}"), 304, None), ("m", "Range: bytes=0-1\r\nIf-Match: \"x\"", 412, None), ("m", "Range: bytes=0-1\r\nIf-Unmodified-Since: Sun, 09 Sep 2001 01:46:39 GMT", 412, None),
            ("none", "Range: bytes=0-1", 404, None),
        ];
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ends = async || {
                let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                (client, listener.accept().await.unwrap().0)
            };
            for (lines, most) in [("", 32768), ("sendfile on;", 16384), ("expires 1h; add_header X-A \u{e9}; add_header X-B 1 always; keepalive_timeout 5 9;", 32768), ("expires modified 1h; etag off; server_tokens off;", 32768), ("open_file_cache max=9;", 32768), ("try_files $uri =404;", 32768), ("max_ranges 1;", 0)] {
                let configs = ["short", "usual"].map(|name| (name, built(name, lines)));
                for (path, header, status, part) in cases {
                    for method in ["GET", "HEAD"] {
                        let asked = format!("{method} /{path} HTTP/1.1\r\nHost: a\r\n{header}\r\n\r\n");
                        loop {
                            let second = crate::clock::seconds();
                            let mut got = Vec::new();
                            for (name, config) in &configs {
                                TRIED.set(0);
                                let answer = undated(answered_bytes(config, &asked, ends().await).await);
                                assert_eq!(TRIED.take() == 1, *name == "short" && part.is_some_and(|part| part <= most), "{name} {lines} {asked}");
                                got.push((answer, log(name)));
                            }
                            if crate::clock::seconds() != second { continue }
                            let several = header.contains(',');
                            if several && most > 0 { got.iter_mut().for_each(|(answer, _)| answer.truncate(12)); }
                            if !(several && most == 0) { assert!(got[0].0.starts_with(&format!("HTTP/1.1 {status} ")[..12]), "{lines} {asked} {}", &got[0].0[..got[0].0.len().min(300)]); }
                            assert!(got[0] == got[1], "{lines} {asked}");
                            if let Some(part) = part {
                                let sent = if method == "GET" { part } else { 0 };
                                assert!(got[0].1.contains(&format!(" 206 {sent} ")), "{}", got[0].1);
                                assert!(got[0].0.contains(&format!("\r\nContent-Length: {part}\r\n")) && !got[0].0.contains("Accept-Ranges"), "{asked}");
                            }
                            break
                        }
                    }
                }
            }
            let mut got = Vec::new();
            for name in ["short", "usual"] {
                put("m", 1 << 20, 1, 1_000_000_000);
                let (mut client, server) = ends().await;
                let task = crate::clock::spawn_local(serving(built(name, "add_header X-A 1;"), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                let mut answers = Vec::new();
                TRIED.set(0);
                for (asked, body) in [("GET /m HTTP/1.1\r\nRange: bytes=1000-5095", 4096), ("HEAD /m HTTP/1.1\r\nRange: bytes=-9", 0), ("", 0), ("GET /m HTTP/1.1\r\nRange: bytes=1000-5095", 1000), ("GET /a.html HTTP/1.1", 5), ("GET /m HTTP/1.1\r\nRange: bytes=0-0", 1)] {
                    if asked.is_empty() { put("m", 2000, 3, 1_000_000_001); continue }
                    client.write_all(format!("{asked}\r\nHost: a\r\n\r\n").as_bytes()).await.unwrap();
                    let mut answer = Vec::new();
                    while answer.windows(4).position(|w| w == b"\r\n\r\n").is_none_or(|at| answer.len() < at + 4 + body) { assert!(client.read_buf(&mut answer).await.unwrap() > 0); }
                    answers.push(undated(answer));
                }
                drop(client);
                task.await.unwrap();
                assert_eq!(TRIED.take(), if name == "short" { 4 } else { 0 });
                got.push((answers, log(name)));
            }
            assert!(got[0] == got[1]);
            assert!(got[0].0[2].contains("\r\nContent-Range: bytes 1000-1999/2000\r\n\r\n"), "{}", got[0].0[2]);
            assert_eq!(got[0].1.lines().count(), 5);
        });
        std::fs::remove_dir_all(&dir).unwrap();
        for (http, short) in [("server { location / { } }", true), (&PASSES.replace("LINES", ""), false), (&RECORDS.replace("LINES", ""), false), ("server { location / { return 200 ok; } }", false)] {
            let asked = ["Host", "Range: bytes=0-1\r\nHost", "Range: bytes=0-1\r\nRange: bytes=0-1\r\nHost"].map(|lines| ASKED.replace("Host", lines));
            assert_eq!(asked.map(|asked| taken(http, &asked)), [true, short, false], "{http}");
        }
    }

    #[test]
    fn a_request_that_closes_is_answered_and_logged_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-close-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.html"), "file").unwrap();
        let undated = |bytes: Vec<u8>| crate::vars::text(&bytes).split_inclusive("\r\n").filter(|line| !line.starts_with("Date: ")).collect::<String>();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for lines in ["", "keepalive_timeout 5 9;", "server_tokens off; add_header X-A \u{e9};", "lingering_close always; lingering_timeout 1s;", "lingering_close off;", "keepalive_requests 1;"] {
                let http = format!("log_format l '$request $status $bytes_sent $body_bytes_sent $connection $connection_requests $request_length'; server {{ root {0}; access_log {0}/log l; {lines} location / {{ return 200 ok; }} location /none {{ return 404 gone; }} location /f {{ }} }}", dir.display());
                let config = Arc::new(built(&http));
                for (method, path) in [("GET", "/"), ("GET", "/none"), ("GET", "/f.html"), ("HEAD", "/f.html")] {
                    for (value, after) in [("close", ""), ("CLOSE", ""), ("close", "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), ("close", "x")] {
                        let asked = format!("{method} {path} HTTP/1.1\r\nHost: a\r\nConnection: {value}\r\nX-Any: 1\r\n\r\n{after}");
                        assert_eq!(found(&config, (address(), false), 1024, asked.as_bytes()).is_some(), after.is_empty(), "{asked}");
                        let mut both = Vec::new();
                        for asked in [asked.clone(), asked.replace("X-Any", "X_Any")] {
                            let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                            let got = answered_bytes(&config, &asked, (client, listener.accept().await.unwrap().0)).await;
                            both.push((undated(got), std::fs::read_to_string(dir.join("log")).unwrap()));
                            std::fs::write(dir.join("log"), "").unwrap();
                        }
                        assert_eq!(both[0], both[1], "{lines} {asked}");
                        assert!(both[0].0.contains("\r\nConnection: close\r\n") && !both[0].0.contains("Keep-Alive") && both[0].1.lines().count() == 1, "{lines} {asked} {both:?}");
                    }
                }
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_log_is_written_on_the_short_path_only_when_each_part_of_its_line_is_known_there() {
        let taken = |log: &str| taken(&format!("log_format p '$pipe'; log_format q '$upstream_cache_status'; log_format c '$http_cookie'; log_format z '$gzip_ratio'; log_format k escape=json '$request $request_length $msec $http_Referer $http_x_forwarded_for $upstream_addr $server_port'; server {{ location / {{ {log} return 200 ok; }} }}"), ASKED);
        for log in ["access_log /dev/null;", "access_log /dev/null k;", "access_log /dev/null z;", "access_log /dev/null k buffer=1k flush=1s;", "access_log /dev/null; access_log /dev/null k;", "open_log_file_cache max=9; access_log /dev/null;"] {
            assert!(taken(log), "{log}");
        }
        for log in ["access_log /dev/null p;", "access_log /dev/null q;", "access_log /dev/null c;", "access_log /dev/null; access_log /dev/null p;", "access_log /dev/null combined if=$arg_a;", "access_log /dev/null combined gzip;", "access_log /tmp/$host;", "access_log syslog:server=127.0.0.1:1;"] {
            assert!(!taken(log), "{log}");
        }
        for (field, logged) in [("Authorization: Basic YTpi", false), ("X-Forwarded-For: 1.2.3.4", true), ("X-Forwarded-For: 1.2.3.4\r\nx-forwarded-for: 5.6.7.8", false), ("X-Forwarded-For: 1.2.3.4\r\nAuthorization: Basic YTpi", false), ("X_Forwarded_For: 1.2.3.4", false)] {
            let named = ASKED.replace("Host", &format!("{field}\r\nHost"));
            assert_eq!(["off", "/dev/null"].map(|log| super::tests::taken(&format!("server {{ underscores_in_headers on; location / {{ access_log {log}; }} }}"), &named)), [true, logged], "{field}");
        }
    }

    #[test]
    fn the_location_a_request_moves_to_decides_whether_the_short_path_takes_it() {
        let dir = std::env::temp_dir().join(format!("twinx-short-moves-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "f").unwrap();
        let settles = |first: &str, second: &str, unlogged: bool, fits: fn(&Level) -> bool| {
            let config = built(&format!("server {{ root {}; location / {{ {first} try_files $uri /f; }} location = /f {{ {second} }} }}", dir.display()));
            let asked = ASKED.replace("/ ", "/none?a=1 ").replace("\r\n\r\n", if unlogged { "\r\nAuthorization: Basic YTpi\r\n\r\n" } else { "\r\n\r\n" });
            let (server, level, short, mut asked) = found(&config, (address(), false), 1024, asked.as_bytes()).unwrap();
            let Short::Files(files) = short else { panic!("{short:?}") };
            let settled = files.settled((server, level), &mut asked, fits).is_some();
            assert!(!settled || asked.uri() == "/f" && asked.target == b"/none?a=1");
            settled
        };
        let (keeps, over_h2): (fn(&Level) -> bool, fn(&Level) -> bool) = (|level| stays(level, 1, Instant::now()), |level| level.short.as_ref().unwrap().over_h2());
        for (first, second, unlogged, fits, settled) in [
            ("", "", false, keeps, true), ("keepalive_requests 1;", "", false, keeps, true), ("", "keepalive_requests 1;", false, keeps, false),
            ("", "", false, over_h2, true), ("add_header X_A 1;", "", false, over_h2, true), ("", "add_header X_A 1;", false, over_h2, false),
            ("", "", true, keeps, true), ("", "access_log /dev/null;", false, keeps, true), ("", "access_log /dev/null;", true, keeps, false),
        ] {
            assert_eq!(settles(first, second, unlogged, fits), settled, "{first} {second} {unlogged}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    async fn logged(config: &Arc<Config>, asked: &str, (mut client, server): (TcpStream, TcpStream), wants: usize) {
        client.write_all(asked.as_bytes()).await.unwrap();
        let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
        let mut got = vec![0; wants];
        client.read_exact(&mut got).await.unwrap();
        drop(client);
        task.await.unwrap();
    }

    #[test]
    fn a_line_of_the_short_path_is_that_of_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), vec![b'x'; 32768]).unwrap();
        std::fs::write(dir.join("g.html"), vec![b'x'; 200]).unwrap();
        std::fs::write(dir.join("h.html"), vec![b'x'; 201]).unwrap();
        std::fs::create_dir(dir.join("z")).unwrap();
        std::fs::write(dir.join("z/i.html"), vec![b'x'; 202]).unwrap();
        std::fs::create_dir(dir.join("w")).unwrap();
        std::fs::write(dir.join("w/i.html"), vec![b'x'; 203]).unwrap();
        std::fs::write(dir.join("r.html"), vec![b'x'; 204]).unwrap();
        let log = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ends = async |small: bool| {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                if small { socket.set_recv_buffer_size(2048).unwrap(); }
                let client = socket.connect(listener.local_addr().unwrap()).await.unwrap();
                let server = listener.accept().await.unwrap().0;
                if small { socket2::SockRef::from(&server).set_send_buffer_size(4096).unwrap(); }
                (client, server)
            };
            let line = "$server_port $server_addr $server_name $server_protocol $scheme $remote_port $http_host $http_x_forwarded_for $upstream_addr $upstream_status $upstream_response_time $upstream_connect_time $upstream_header_time $upstream_response_length $upstream_bytes_sent $upstream_bytes_received $remote_addr $remote_user $request_method $uri $request_uri $request $status $body_bytes_sent $bytes_sent $host $connection $connection_requests $request_length $http_referer $http_user_agent";
            let config = |escape: &str, usual: bool| {
                let (name, also) = if usual { ("usual", "access_log /dev/null p;") } else { ("short", "") };
                let http = format!("log_format p '$pipe'; log_format l escape={escape} '{line}'; server {{ server_name s.t; root {0}; error_log {0}/{name}.error; location / {{ access_log {0}/{name} l; {also} }} location /t {{ access_log {0}/{name} l; {also} return 404 gone; }} location /x/ {{ access_log {0}/{name} l; {also} try_files $uri $uri/ /g.html =404; }} location /y/ {{ access_log {0}/first l; {also} try_files $uri /h.html; }} location = /h.html {{ access_log {0}/{name} l; {also} }} location /z/ {{ access_log {0}/first l; {also} index none.html i.html; }} location = /z/i.html {{ access_log {0}/{name} l; {also} }} location /w/ {{ access_log {0}/{name} l; {also} index none.html i.html; try_files $uri $uri/ =404; }} location = / {{ access_log {0}/first l; {also} index r.html; try_files $uri $uri/ /g.html; }} location /full {{ access_log /dev/full l; {also} return 200 ok; }} }}", dir.display());
                assert_eq!(taken(&http, &ASKED.replace("/ ", "/f ")), !usual);
                Arc::new(built(&http))
            };
            for escape in ["default", "json", "none"] {
                for asked in ["GET /f?a=%20b HTTP/1.1\r\nHost: a:80\r\n\r\n", "HEAD /f HTTP/1.1\r\nHost: b\r\nUser-Agent:  \"x\" \\ y \r\n\r\n", "GET /t HTTP/1.1\r\nReferer:\r\nHost: a\r\nuser-agent: z\r\n\r\n", "GET /x/none?a=1 HTTP/1.1\r\nHost: a\r\n\r\n", "GET /y/none?a=1 HTTP/1.1\r\nHost: a\r\n\r\n", "GET /z/?a=1 HTTP/1.1\r\nHost: a\r\n\r\n", "GET /w/?a=1 HTTP/1.1\r\nHost: a\r\n\r\n", "GET /?a=1 HTTP/1.1\r\nHost: a\r\n\r\n",
                    &format!("GET /t HTTP/1.1\r\nReferer: \t\u{e9} \r\nX-Any: 1\r\nHost: a\r\nCookie: {}\r\nUser-Agent: \t\r\n\r\n", "c".repeat(2000))] {
                    for usual in [false, true] {
                        TRIED.set(0);
                        logged(&config(escape, usual), asked, ends(false).await, 100).await;
                        assert_eq!(TRIED.take(), (!usual && ["/x/", "/y/", "/z/", "/w/", "GET /?"].iter().any(|at| asked.contains(at))) as u32, "{asked}");
                    }
                    assert_eq!(log("short"), log("usual"), "{escape} {asked}");
                }
            }
            assert_eq!(log("short").lines().count(), 27);
            assert_eq!(log("first"), "");
            assert!(log("short").contains("192.0.2.7 - GET /w/i.html /w/?a=1 GET /w/?a=1 HTTP/1.1 200 203 "), "{}", log("short"));
            assert!(log("short").contains("192.0.2.7 - GET /r.html /?a=1 GET /?a=1 HTTP/1.1 200 204 "), "{}", log("short"));
            assert!(log("short").contains("192.0.2.7 - GET /z/i.html /z/?a=1 GET /z/?a=1 HTTP/1.1 200 202 "), "{}", log("short"));
            assert!(log("short").contains("192.0.2.7 - GET /h.html /y/none?a=1 GET /y/none?a=1 HTTP/1.1 200 201 "), "{}", log("short"));
            assert!(log("short").contains("192.0.2.7 - GET /g.html /x/none?a=1 GET /x/none?a=1 HTTP/1.1 200 200 "), "{}", log("short"));
            assert!(log("short").contains("192.0.2.7 - GET /f /f?a=%20b GET /f?a=%20b HTTP/1.1 200 32768 "), "{}", log("short"));
            for usual in [false, true] { logged(&config("none", usual), &ASKED.replace("/ ", "/full "), ends(false).await, 100).await; }
            let undated = |text: String| text.split_once("[alert]").map(|(_, rest)| rest.to_string());
            assert!(undated(log("short.error")).unwrap().contains("while logging request, client: 192.0.2.7, server: s.t, request: \"GET /full HTTP/1.1\", host: \"a\""), "{}", log("short.error"));
            assert_eq!(undated(log("short.error")), undated(log("usual.error")));
            for path in ["/f ", "/t "] {
                for name in ["short", "usual"] { std::fs::remove_file(dir.join(name)).unwrap(); }
                for usual in [false, true] { logged(&config("none", usual), &ASKED.replace("/ ", path), ends(true).await, 1).await; }
                assert_eq!((log("short").lines().count(), log("short")), (1, log("usual")));
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn h2_frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
        [&(payload.len() as u32).to_be_bytes()[1..], &[kind, flags, 0, 0, 0, stream], payload].concat()
    }

    fn h2_answer(stream: u8) -> Vec<u8> {
        let block = crate::h2::header_block(200, &[(b"content-type", b"text/plain"), (b"content-length", b"11")]);
        [h2_frame(1, 4, stream, &block), h2_frame(0, 1, stream, b"hello world")].concat()
    }

    async fn next_asked_over_h2(conn: &mut TcpStream) -> Vec<u8> {
        let mut got = Vec::new();
        loop {
            let mut rest = got.strip_prefix(crate::h2::PREFACE).unwrap_or(&got);
            while let Some(head) = rest.first_chunk::<9>() {
                let end = 9 + u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let Some(frame) = rest.get(..end) else { break };
                if head[3] == 1 { assert_eq!(rest.len(), end); return frame.to_vec() }
                rest = &rest[end..];
            }
            assert!(conn.read_buf(&mut got).await.unwrap() > 0);
        }
    }

    async fn exchanged_over_h2(config: &Arc<Config>, lines: &[u8], ahead: Option<Box<Ahead>>) -> (Vec<u8>, Option<Vec<u8>>) {
        let asked = crate::h2::Asked::Text([b"GET / HTTP/2.0\r\nhost: a\r\n", lines, b"\r\n"].concat());
        let ahead = ahead.map(|a| (a, crate::clock::Stamp::now()));
        let origin = super::super::Origin { connected: Instant::now(), number: 1, made: 0, authority: None, length: 0, reading: None, held: Default::default(), refuse: None, expired: None, received: None, fields: None, sending: None, ahead };
        let (_taken, sent) = crate::h2::sending(1 << 20);
        let got = std::cell::RefCell::new((Vec::new(), None));
        let shown: crate::h2::Encode = |status, _| status.to_string().into_bytes();
        let tell = |part: crate::h2::Part| {
            let mut got = got.borrow_mut();
            got.0.extend(part.data);
            got.1 = part.head.map(|h| h.0).or(got.1.take());
        };
        let at: SocketAddr = "127.0.0.1:1".parse().unwrap();
        crate::h2::exchange(config.clone(), (asked, shown), (None, || {}), (at, at, (at, 1), None), origin, tell, sent).await;
        got.into_inner()
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Then { Answers, Closes, Resets }

    #[derive(Debug, PartialEq)]
    struct Seen { answer: (Vec<u8>, Option<Vec<u8>>), line: String, errors: Vec<String>, asked: Vec<Vec<u8>>, kept: Option<crate::h2::Session> }

    async fn seen_over_h2(backend: &tokio::net::TcpListener, lines: &[u8], (answer, cut): (&[u8], usize), then: Then, unsent: Option<usize>) -> (Seen, Vec<Vec<f64>>) {
        let (access, errors) = (super::super::tests::log_path("h2-ahead"), super::super::tests::log_path("h2-ahead-errors"));
        let config = Arc::new(built(&format!("log_format s '$status $body_bytes_sent $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received|$upstream_connect_time|$upstream_header_time|$upstream_response_time'; error_log {} info; upstream b {{ server {}; keepalive 2; }} server {{ listen 127.0.0.1:1; http2 on; location / {{ access_log {} s; allow all; proxy_http_version 2; proxy_pass http://b; }} }}", errors.display(), backend.local_addr().unwrap(), access.display())));
        let level = &config.servers[0].locations[0].level;
        let (up, tag) = (level.proxy.as_ref().unwrap().upstream.clone(), level as *const Level as usize);
        let (first, server) = tokio::join!(exchanged_over_h2(&config, b"", None), async {
            let mut server = backend.accept().await.unwrap().0;
            next_asked_over_h2(&mut server).await;
            server.write_all(&h2_answer(1)).await.unwrap();
            server
        });
        assert_eq!(first, (b"hello world".to_vec(), Some(b"200".to_vec())));
        let pause = || tokio::time::sleep(Duration::from_millis(5));
        let ends = |server: TcpStream| { if then == Then::Resets { socket2::SockRef::from(&server).set_linger(Some(Duration::ZERO)).unwrap(); } };
        let (mut asked, mut ahead) = (Vec::new(), None);
        let mut server = if let Some(unsent) = unsent {
            let mut conn = up.take_for(&up.peers[0].addr, tag, true).unwrap();
            let mut frame = Vec::new();
            conn.h2.as_ref().unwrap().ask(b"GET / HTTP/1.1\r\nHost: b\r\n\r\n", true, &mut frame).unwrap();
            let rest = frame.split_off(frame.len() - unsent);
            conn.stream.write_all(&frame).await.unwrap();
            let at = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
            let (mut got, mut failed, mut server) = (Vec::new(), None, Some(server));
            if unsent == 0 {
                asked.push(next_asked_over_h2(server.as_mut().unwrap()).await);
                server.as_mut().unwrap().write_all(&answer[..cut]).await.unwrap();
                while got.len() < cut { assert!(conn.stream.read_buf(&mut got).await.unwrap() > 0); }
                if then != Then::Answers { ends(server.take().unwrap()); pause().await; }
                if then == Then::Resets { failed = conn.stream.read_buf(&mut got).await.err(); assert!(failed.is_some()); }
            }
            conn.ahead = Some(Box::new(crate::upstream::Sent { answer: got, went: frame.len(), rest, start: at, at, failed }));
            ahead = Some(Box::new(Ahead { up: up.clone(), tag, conn: Some(conn), waited: false, start: at, phase: Phase::default(), _held: up.held(0), yes: None }));
            server
        } else { Some(server) };
        let begun = ahead.is_some() && unsent == Some(0);
        let (answered, servers) = tokio::join!(exchanged_over_h2(&config, lines, ahead), async {
            if let Some(mut s) = server.take_if(|_| !begun) {
                asked.push(next_asked_over_h2(&mut s).await);
                s.write_all(&answer[..cut]).await.unwrap();
                server = Some(s);
            }
            pause().await;
            if then != Then::Answers { if let Some(server) = server.take() { ends(server); } }
            if then == Then::Answers && !(begun && !lines.is_empty()) {
                server.as_mut().unwrap().write_all(&answer[cut..]).await.unwrap();
                return vec![server.unwrap()]
            }
            let mut other = backend.accept().await.unwrap().0;
            asked.push(next_asked_over_h2(&mut other).await);
            other.write_all(&h2_answer(1)).await.unwrap();
            server.into_iter().chain([other]).collect()
        });
        pause().await;
        let last = servers.len() - 1;
        for (i, server) in servers.iter().enumerate() {
            let more = server.try_read(&mut [0; 9]);
            if i == last { assert!(more.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)); } else { assert_eq!(more.unwrap(), 0); }
        }
        assert!(tokio::time::timeout(Duration::from_millis(5), backend.accept()).await.is_err());
        let line = super::super::tests::logged(&access);
        assert_eq!(line.lines().count(), 2, "{line}");
        let (line, times) = line.lines().last().unwrap().split_once('|').unwrap();
        let times = times.split('|').map(|t| t.split(", ").map(|t| t.parse().unwrap_or(-1.0)).collect()).collect();
        let errors = super::super::tests::logged(&errors).lines().map(|l| l.split_once('*').and_then(|l| l.1.split_once(' ')).map_or(l, |l| l.1).to_string()).collect();
        let kept = up.take_for(&up.peers[0].addr, tag, true).map(|c| *c.h2.unwrap());
        (Seen { answer: answered, line: line.to_string(), errors, asked, kept }, times)
    }

    #[test]
    fn a_request_already_asked_over_http2_goes_on_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (whole, hint) = (h2_answer(3), h2_frame(1, 4, 3, b"\x08\x03103"));
            let (hinted, head) = ([&hint[..], &whole].concat(), whole.len() - 20);
            let missing = h2_frame(1, 5, 3, &[0x8d]);
            let mut cases = vec![(&missing, 0, Then::Answers, 0), (&missing, missing.len(), Then::Answers, 0)];
            cases.extend([0, 5, head - 1, head, head + 4, whole.len() - 3, whole.len()].map(|cut| (&whole, cut, Then::Answers, 0)));
            cases.extend([3, hint.len(), hint.len() + 4, hinted.len() - 3, hinted.len()].map(|cut| (&hinted, cut, Then::Answers, 0)));
            cases.extend([1, 5, 12].map(|unsent| (&whole, 0, Then::Answers, unsent)));
            for then in [Then::Closes, Then::Resets] { cases.extend([0, 5].map(|cut| (&whole, cut, then, 0))); }
            for (answer, cut, then, unsent) in cases {
                let (usual, now) = seen_over_h2(&backend, b"", (answer, cut), then, None).await;
                let (got, since) = seen_over_h2(&backend, b"", (answer, cut), then, Some(unsent)).await;
                let case = format!("{} {cut} {then:?} {unsent} {got:?} {since:?} {now:?}", answer.len());
                assert_eq!(got, usual, "{case}");
                let tries = if then == Then::Answers { 1 } else { 2 };
                assert!(got.asked.len() == tries && got.errors.len() == tries - 1 && got.kept.is_some(), "{case}");
                assert!(got.answer.1.as_deref() == Some(if answer == &missing { b"404" } else { b"200" }), "{case}");
                assert!(now.iter().chain(&since).all(|t| t.len() == tries), "{case}");
                assert!(now.iter().flatten().all(|t| *t < 1.0) && since[0].iter().all(|t| *t < 1.0), "{case}");
                assert!(since[1..].iter().all(|t| (t[0] >= 4.9 || then != Then::Answers && t[0] < 0.0) && t[1..].iter().all(|t| *t < 1.0)), "{case}");
                assert!(since[2][0] >= 4.9, "{case}");
            }
        });
    }

    #[test]
    fn a_request_already_asked_over_http2_that_can_not_go_on_is_asked_on_another_connection() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let whole = h2_answer(3);
            for cut in [0, 5, whole.len()] {
                let (got, times) = seen_over_h2(&backend, b"x-raw: \xff\r\n", (&whole, cut), Then::Answers, Some(0)).await;
                assert_eq!(got.answer, (b"hello world".to_vec(), Some(b"200".to_vec())), "{cut}");
                assert_eq!(got.asked.iter().map(|a| a[8]).collect::<Vec<_>>(), [3, 1], "{cut}");
                assert!(got.errors.is_empty() && got.line.starts_with(&format!("200 11 {} 200 11 ", backend.local_addr().unwrap())), "{cut} {got:?}");
                assert!(times.iter().flatten().all(|t| (0.0..1.0).contains(t)), "{cut} {times:?}");
            }
        });
    }

    fn with_a_type(stream: u8, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let fields = [fields, &[(b"content-length", b"11")]].concat();
        [h2_frame(1, 4, stream, &crate::h2::header_block(200, &fields)), h2_frame(0, 1, stream, b"hello world")].concat()
    }

    fn answers_over_h2() -> [(Vec<u8>, (u32, u32)); 7] {
        let simple = |stream| with_a_type(stream, &[(b"content-type", b"text/plain"), (b"server", b"b"), (b"x-one", b"1")]);
        let missing = [h2_frame(1, 4, 7, &[0x8d]), h2_frame(0, 1, 7, b"hello world")].concat();
        [(simple(1), (0, 0)), (simple(3), (1, 0)), (simple(5), (1, 0)), (missing, (0, 1)), (simple(9), (1, 0)), (with_a_type(11, &[(b"x-one", b"1")]), (0, 1)), (simple(13), (1, 0))]
    }

    fn over_h2_to(up: SocketAddr, log: &std::path::Path, listen: &str, short: bool) -> Arc<Config> {
        let usual = if short { "" } else { "allow all;" };
        let http = format!("log_format l '$request $status $body_bytes_sent $bytes_sent $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received $upstream_connect_time'; upstream b {{ server {up}; keepalive 2; }} server {{ {listen} location / {{ access_log {} l; proxy_http_version 2; proxy_pass http://b; {usual} }} }}", log.display());
        let config = Arc::new(built(&http));
        assert_eq!(matches!(config.servers[0].locations[0].level.short.as_deref(), Some(Short::Proxy(_))), short);
        config
    }

    fn undated(answer: &[u8]) -> Vec<String> {
        String::from_utf8_lossy(answer).split("\r\n").filter(|l| !l.starts_with("Date: ")).map(String::from).collect()
    }

    #[test]
    fn a_backend_over_http2_is_asked_on_the_short_path_without_trailers() {
        let config = |lines: &str| built(&PASSES.replace("LINES", &format!("proxy_http_version 2; {lines}")));
        let short = |lines: &str| config(lines).servers[0].locations[0].level.short.is_some();
        assert!(short("") && !short("proxy_pass_trailers on;"));
        assert_eq!(["", "proxy_set_header Host x;"].map(|lines| direct(&config(lines)).h2.as_ref().map(|h2| h2.0)), [Some(true), Some(false)]);
    }

    #[test]
    fn a_backend_asked_over_http2_on_the_short_path_gives_the_answer_and_the_line_of_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let log = super::super::tests::log_path("h2-short");
            let mut seen = Vec::new();
            for short in [false, true] {
                let config = over_h2_to(backend.local_addr().unwrap(), &log, "listen 80;", short);
                let (mut client, server) = ends().await;
                let task = crate::clock::spawn_local(serving(config, server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                let (mut other, mut got) = (None, Vec::new());
                for (answer, passed) in answers_over_h2() {
                    PASSED.set((0, 0));
                    client.write_all(b"GET /a?b HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n\r\n").await.unwrap();
                    if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                    let other = other.as_mut().unwrap();
                    let asked = next_asked_over_h2(other).await;
                    other.write_all(&answer).await.unwrap();
                    let mut text = Vec::new();
                    while !text.ends_with(b"hello world") && !text.ends_with(b"\r\n0\r\n\r\n") { assert!(client.read_buf(&mut text).await.unwrap() > 0); }
                    assert_eq!(PASSED.get(), if short { passed } else { (0, 0) });
                    got.push((asked, undated(&text)));
                }
                drop(client);
                task.await.unwrap();
                let lines = super::super::tests::logged(&log);
                let (lines, connected): (Vec<_>, Vec<_>) = lines.lines().filter_map(|l| l.rsplit_once(' ')).map(|(line, time)| (line.to_string(), time.to_string())).unzip();
                assert!(lines.len() == 7 && connected[1..].iter().all(|t| t == "0.000"), "{lines:?} {connected:?}");
                seen.push((got, lines));
            }
            assert_eq!(seen[1], seen[0]);
        });
    }

    async fn backend_over_h2(listener: tokio::net::TcpListener, parts: Rc<RefCell<Vec<Vec<u8>>>>, heard: Rc<RefCell<Vec<Vec<Vec<u8>>>>>, answered: Rc<Cell<usize>>) {
        loop {
            let (mut conn, parts, heard, answered) = (listener.accept().await.unwrap().0, parts.clone(), heard.clone(), answered.clone());
            let number = heard.borrow().len();
            heard.borrow_mut().push(Vec::new());
            crate::clock::spawn_local(async move {
                let (mut got, mut greeted) = (Vec::new(), false);
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !greeted && got.starts_with(crate::h2::PREFACE) { got.drain(..crate::h2::PREFACE.len()); greeted = true; }
                    while let Some(head) = got.first_chunk::<9>().copied().filter(|_| greeted) {
                        let end = 9 + u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                        if got.len() < end { break }
                        heard.borrow_mut()[number].push(got.drain(..end).collect());
                        if !matches!(head[3], 1 | 9) || head[4] & 4 == 0 { continue }
                        let now = parts.borrow().clone();
                        let (mut all, mut at) = (now.concat(), 0);
                        while at < all.len() {
                            if all[at + 8] != 0 { all[at + 5..at + 9].copy_from_slice(&head[5..]); }
                            at += 9 + u32::from_be_bytes([0, all[at], all[at + 1], all[at + 2]]) as usize;
                        }
                        for (i, part) in now.iter().enumerate() {
                            if i > 0 { tokio::time::sleep(Duration::from_millis(3)).await; }
                            let rest = all.split_off(part.len());
                            if conn.write_all(&std::mem::replace(&mut all, rest)).await.is_err() { break }
                        }
                        answered.set(answered.get() + 1);
                    }
                }
            });
        }
    }

    fn is_whole(text: &[u8]) -> bool {
        let Some(end) = text.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
        let (head, body) = (String::from_utf8_lossy(&text[..end]).to_ascii_lowercase(), &text[end + 4..]);
        if head.starts_with("http/1.1 1") { return is_whole(body) }
        if head.starts_with("http/1.1 204") || head.starts_with("http/1.1 304") { return true }
        match head.lines().find_map(|l| l.strip_prefix("content-length: ")) {
            Some(length) => body.len() >= length.parse().unwrap(),
            None => body.ends_with(b"0\r\n\r\n"),
        }
    }

    fn cases_over_h2() -> Vec<(&'static str, Vec<Vec<u8>>, (u32, u32), (u32, u32))> {
        let typed: (&[u8], &[u8]) = (b"content-type", b"text/plain");
        let block = |status, length: &'static str| {
            let mut fields = vec![typed, (b"x-one", b"1")];
            if !length.is_empty() { fields.push((b"content-length", length.as_bytes())); }
            crate::h2::header_block(status, &fields)
        };
        let head = |status, length, flags| h2_frame(1, flags, 1, &block(status, length));
        let data = |flags, body: &[u8]| h2_frame(0, flags, 1, body);
        let (ok, body) = (head(200, "11", 4), data(1, b"hello world"));
        let whole = [&ok[..], &body].concat();
        let after = |before: Vec<u8>| vec![[before, whole.clone()].concat()];
        let (kept, left) = ((1, 0), (0, 1));
        let fields = block(200, "11");
        let (one, two) = fields.split_at(7);
        let padded = |kind, flags: u8, payload: &[u8]| h2_frame(kind, flags | 8, 1, &[&[3], payload, &[0; 3]].concat());
        let grown = 1000u32.to_be_bytes();
        vec![
            ("one read", vec![whole.clone()], kept, kept),
            ("head, then body", vec![ok.clone(), body.clone()], left, kept),
            ("half a head first", vec![whole[..12].to_vec(), whole[12..].to_vec()], left, kept),
            ("an empty DATA at the end", vec![[&ok[..], &data(0, b"hello world"), &data(1, b"")].concat()], kept, kept),
            ("an empty DATA later", vec![[&ok[..], &data(0, b"hello world")].concat(), data(1, b"")], left, kept),
            ("two DATA", vec![[&ok[..], &data(0, b"hello "), &data(1, b"world")].concat()], left, kept),
            ("100 first", after(h2_frame(1, 4, 1, &crate::h2::header_block(100, &[]))), left, (0, 0)),
            ("103 first", after(h2_frame(1, 4, 1, &crate::h2::header_block(103, &[(b"link", b"</a>")]))), left, kept),
            ("103 in its own read", vec![h2_frame(1, 4, 1, &crate::h2::header_block(103, &[(b"link", b"</a>")])), whole.clone()], left, kept),
            ("204", vec![head(204, "", 5)], left, kept),
            ("304", vec![head(304, "", 5)], left, kept),
            ("304 with a length", vec![head(304, "11", 5)], left, kept),
            ("500", vec![[&head(500, "11", 4)[..], &body].concat()], left, kept),
            ("trailers", vec![[&ok[..], &data(0, b"hello world"), &h2_frame(1, 5, 1, &crate::h2::header_block(200, &[(b"x-sum", b"1")])[1..])].concat()], left, kept),
            ("CONTINUATION", vec![[h2_frame(1, 0, 1, one), h2_frame(9, 4, 1, two), body.clone()].concat()], left, kept),
            ("CONTINUATION in its own read", vec![h2_frame(1, 0, 1, one), [h2_frame(9, 4, 1, two), body.clone()].concat()], left, kept),
            ("a padded head", vec![[padded(1, 4, &fields), body.clone()].concat()], left, kept),
            ("a padded body", vec![[ok.clone(), padded(0, 1, b"hello world")].concat()], left, kept),
            ("WINDOW_UPDATE first", after([h2_frame(8, 0, 0, &grown), h2_frame(8, 0, 1, &grown)].concat()), left, kept),
            ("SETTINGS first", after(h2_frame(4, 0, 0, &[0, 4, 0, 1, 0, 0])), left, kept),
            ("PING first", after(h2_frame(6, 0, 0, b"12345678")), left, kept),
            ("PING in its own read", vec![h2_frame(6, 0, 0, b"12345678"), whole.clone()], left, kept),
            ("no content-length", vec![[&head(200, "", 4)[..], &body].concat()], left, kept),
            ("an empty body", vec![head(200, "0", 5)], left, kept),
            ("an empty body in DATA", vec![[&head(200, "0", 4)[..], &data(1, b"")].concat()], left, kept),
            ("an empty body without a length", vec![head(200, "", 5)], left, kept),
            ("content-length too large", vec![[&head(200, "12", 4)[..], &body].concat()], left, (0, 0)),
            ("content-length too small", vec![[&head(200, "10", 4)[..], &body].concat()], left, (0, 0)),
            ("content-length not a number", vec![[&head(200, "x", 4)[..], &body].concat()], left, (0, 0)),
        ]
    }

    #[test]
    fn any_answer_of_a_backend_asked_over_http2_on_the_short_path_is_given_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let long = format!("X-Long: {}\r\n", "a".repeat(17000));
        let refused = [("a byte past ASCII", &b"X-Raw: \xff\r\n"[..]), ("a block past one frame", long.as_bytes())];
        let line = "$request $status $body_bytes_sent $bytes_sent $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received";
        for (to, lines) in [("", ""), ("", "proxy_set_header Host c.test;"), ("/app/", "add_header X-Added yes; proxy_set_header X-Uri $request_uri;")] {
            let mut seen = Vec::new();
            for short in [false, true] {
                seen.push(crate::stream::block_on(async {
                    let (log, errors) = (super::super::tests::log_path("h2-answers"), super::super::tests::log_path("h2-answers-errors"));
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let up = listener.local_addr().unwrap();
                    let usual = if short { "" } else { "allow all;" };
                    let config = Arc::new(built(&format!("log_format l '{line}'; upstream b {{ server {up}; keepalive 2; }} server {{ listen 80; large_client_header_buffers 4 32k; error_log {} info; location /x/ {{ access_log {} l; proxy_http_version 2; proxy_pass http://b{to}; {lines} {usual} }} }}", errors.display(), log.display())));
                    assert_eq!(matches!(config.servers[0].locations[0].level.short.as_deref(), Some(Short::Proxy(_))), short);
                    let (parts, heard, answered) = (Rc::<RefCell<Vec<Vec<u8>>>>::default(), Rc::<RefCell<Vec<Vec<Vec<u8>>>>>::default(), Rc::new(Cell::new(0)));
                    let _backend = crate::clock::spawn_local(backend_over_h2(listener, parts.clone(), heard.clone(), answered.clone()));
                    let cases = cases_over_h2();
                    let simple = cases[0].1.clone();
                    let mut asks = vec![("the first", simple.clone(), &b""[..], (0, 0))];
                    for (name, answer, passed, then) in cases {
                        asks.extend([(name, answer, &b""[..], passed), (name, simple.clone(), b"", then)]);
                    }
                    for (name, field) in refused { asks.extend([(name, simple.clone(), field, (0, 0)), (name, simple.clone(), b"", (1, 0))]); }
                    let (mut kept, mut tasks, mut got, count) = (None, Vec::new(), Vec::new(), asks.len());
                    for (i, (name, answer, field, passed)) in asks.into_iter().enumerate() {
                        if kept.is_none() {
                            let (client, server) = ends().await;
                            tasks.push(crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new())));
                            kept = Some(client);
                        }
                        let client = kept.as_mut().unwrap();
                        *parts.borrow_mut() = answer;
                        PASSED.set((0, 0));
                        let asked = [b"GET /x/a?b HTTP/1.1\r\nHost: a\r\n", field, b"\r\n"].concat();
                        if short { assert!(found(&config, (address(), false), config.servers[0].level.header_buffer, &asked).is_some(), "{name}"); }
                        client.write_all(&asked).await.unwrap();
                        let (mut text, mut closed) = (Vec::new(), false);
                        while !closed && !is_whole(&text) { closed = client.read_buf(&mut text).await.unwrap() == 0; }
                        while answered.get() <= i { tokio::time::sleep(Duration::from_millis(1)).await; }
                        tokio::time::sleep(Duration::from_millis(3)).await;
                        closed |= client.try_read(&mut [0; 1]).is_ok_and(|n| n == 0);
                        if closed { kept = None; }
                        assert_eq!(PASSED.get(), if short { passed } else { (0, 0) }, "{lines} {i} {name}");
                        got.push((name, undated(&text), closed));
                    }
                    drop(kept);
                    for task in tasks { task.await.unwrap(); }
                    let lines: Vec<String> = super::super::tests::logged(&log).lines().map(|l| l.replace(&up.to_string(), "UP")).collect();
                    assert_eq!(lines.len(), count, "{lines:?}");
                    let errors: Vec<String> = super::super::tests::logged(&errors).lines().map(|l| l.splitn(3, ' ').last().unwrap().replace(&up.to_string(), "UP")).collect();
                    (got.into_iter().zip(lines).collect::<Vec<_>>(), errors, heard.take())
                }));
            }
            let (now, usual) = (seen.pop().unwrap(), seen.pop().unwrap());
            for (now, usual) in now.0.iter().zip(&usual.0) { assert_eq!(now, usual, "{lines}"); }
            assert_eq!(now.1, usual.1, "{lines}");
            assert_eq!(usual.1.iter().filter(|l| l.starts_with("[error]")).count(), 4, "{:?}", usual.1);
            assert!(now.2 == usual.2, "{lines} {:?} {:?}", now.2, usual.2);
            let failed: Vec<_> = usual.0.iter().filter(|((name, ..), line)| !name.starts_with("204") && !name.starts_with("304") && !name.starts_with("500") && !line.contains(" HTTP/1.1 200 ")).map(|((name, ..), _)| *name).collect();
            assert_eq!(failed, ["100 first", "content-length not a number"]);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Leaves { Never, Closes, Resets }

    enum Does { Sends(Vec<u8>), Pauses, Closes, Resets }

    struct Broken { name: &'static str, gives: &'static str, does: Vec<Vec<Does>>, leaves: Leaves, taken: bool }

    fn broken_over_h2(stream: u8) -> Vec<Broken> {
        use Does::{Closes, Pauses, Resets, Sends};
        let whole = || h2_answer(stream);
        let (head, in_body) = (whole().len() - 20, whole().len() - 6);
        let begins = |n: usize| Sends(whole()[..n].to_vec());
        let reset = |code: u8| h2_frame(3, 0, stream, &[0, 0, 0, code]);
        let goaway = |last: u8, code: u8| h2_frame(7, 0, 0, &[0, 0, 0, last, 0, 0, 0, code]);
                let started = |then: Vec<u8>| [&whole()[..head], &h2_frame(0, 0, stream, b"hello"), &then].concat();
        let case = |name, gives, does| Broken { name, gives, does, leaves: Leaves::Never, taken: false };
        let left = |name, gives, does, leaves| Broken { name, gives, does: vec![does], leaves, taken: false };
        vec![
            case("closes before the answer", "200 502, 200", vec![vec![Closes]]),
            case("closes later before the answer", "200 502, 200", vec![vec![Pauses, Closes]]),
            case("resets before the answer", "200 502, 200", vec![vec![Resets]]),
            case("resets later before the answer", "200 502, 200", vec![vec![Pauses, Resets]]),
            case("closes twice", "502 502, 502", vec![vec![Closes], vec![Closes]]),
            case("resets twice", "502 502, 502", vec![vec![Resets], vec![Resets]]),
            case("closes in the head", "200 502, 200", vec![vec![begins(12), Pauses, Closes]]),
            case("resets in the head", "200 502, 200", vec![vec![begins(12), Pauses, Resets]]),
            case("closes after the head", "200 200", vec![vec![begins(head), Pauses, Closes]]),
            case("resets after the head", "200 200", vec![vec![begins(head), Pauses, Resets]]),
            case("closes in the body", "200 200", vec![vec![begins(in_body), Pauses, Closes]]),
            case("closes in the body at once", "200 200", vec![vec![begins(in_body), Closes]]),
            case("resets in the body", "200 200", vec![vec![begins(in_body), Pauses, Resets]]),
            case("closes between two DATA", "200 200", vec![vec![Sends(started(Vec::new())), Pauses, Closes]]),
            case("REFUSED_STREAM", "502 502", vec![vec![Sends(reset(7))]]),
            case("REFUSED_STREAM twice", "502 502", vec![vec![Sends(reset(7))], vec![Sends(reset(7))]]),
            case("INTERNAL_ERROR", "502 502", vec![vec![Sends(reset(2))]]),
            case("REFUSED_STREAM in the body", "200 200", vec![vec![Sends(started(reset(7)))]]),
            case("INTERNAL_ERROR in the body", "200 200", vec![vec![Sends(started(reset(2)))]]),
            case("INTERNAL_ERROR later in the body", "200 200", vec![vec![Sends(started(Vec::new())), Pauses, Sends(reset(2))]]),
            case("GOAWAY, then the answer", "200 200", vec![vec![Sends([goaway(stream, 0), whole()].concat())]]),
            case("GOAWAY, then the answer later", "200 200", vec![vec![Sends(goaway(stream, 0)), Pauses, Sends(whole())]]),
            case("GOAWAY, then closes", "200 502, 200", vec![vec![Sends(goaway(stream, 0)), Pauses, Closes]]),
            case("GOAWAY without the request", "502 502", vec![vec![Sends(goaway(1, 0)), Pauses, Closes]]),
            case("GOAWAY with an error", "200 502, 200", vec![vec![Sends(goaway(stream, 2)), Pauses, Closes]]),
            case("GOAWAY right behind the answer", "200 200", vec![vec![Sends([whole(), goaway(stream, 0)].concat())]]),
            Broken { taken: true, ..case("GOAWAY behind the answer later", "200 200", vec![vec![Sends(whole()), Pauses, Sends(goaway(stream, 0))]]) },
            Broken { taken: true, ..case("closes behind the answer later", "200 200", vec![vec![Sends(whole()), Pauses, Closes]]) },
            case("silent", "504 504", vec![vec![]]),
            case("silent in the head", "504 504", vec![vec![begins(12)]]),
            case("silent in the body", "200 200", vec![vec![begins(in_body)]]),
            left("the client closes", "499 -", vec![], Leaves::Closes),
            left("the client resets", "499 -", vec![], Leaves::Resets),
            left("the client closes in the head", "499 -", vec![begins(12)], Leaves::Closes),
            left("the client closes in the body", "499 200", vec![begins(in_body)], Leaves::Closes),
            left("the client resets in the body", "499 200", vec![begins(in_body)], Leaves::Resets),
        ]
    }

    async fn breaking_over_h2(listener: tokio::net::TcpListener, case: usize, heard: Rc<RefCell<Vec<Vec<Vec<u8>>>>>, (asked, done): (Rc<Cell<usize>>, Rc<Cell<usize>>)) {
        loop {
            let (mut conn, heard, asked, done) = (listener.accept().await.unwrap().0, heard.clone(), asked.clone(), done.clone());
            conn.set_nodelay(true).unwrap();
            let number = heard.borrow().len();
            heard.borrow_mut().push(Vec::new());
            crate::clock::spawn_local(async move {
                let (mut got, mut greeted) = (Vec::new(), false);
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !greeted && got.starts_with(crate::h2::PREFACE) { got.drain(..crate::h2::PREFACE.len()); greeted = true; }
                    while let Some(head) = got.first_chunk::<9>().copied().filter(|_| greeted) {
                        let end = 9 + u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                        if got.len() < end { break }
                        heard.borrow_mut()[number].push(got.drain(..end).collect());
                        if head[3] != 1 { continue }
                        let turn = asked.replace(asked.get() + 1);
                        let does = broken_over_h2(head[8]).swap_remove(case).does.into_iter().nth(turn.wrapping_sub(1));
                        let mut ends = false;
                        for step in does.unwrap_or_else(|| vec![Does::Sends(h2_answer(head[8]))]) {
                            match step {
                                Does::Sends(bytes) => { let _ = conn.write_all(&bytes).await; }
                                Does::Pauses => tokio::time::sleep(Duration::from_millis(10)).await,
                                Does::Closes => ends = true,
                                Does::Resets => { socket2::SockRef::from(&conn).set_linger(Some(Duration::ZERO)).unwrap(); ends = true; }
                            }
                        }
                        if ends { drop(conn); done.set(done.get() + 1); return }
                        done.set(done.get() + 1);
                    }
                }
                heard.borrow_mut()[number].push(Vec::new());
            });
        }
    }

    #[derive(Debug, PartialEq)]
    struct Broke { answers: Vec<(Vec<String>, bool)>, lines: Vec<String>, errors: Vec<String>, heard: Vec<Vec<Vec<u8>>> }

    async fn broke_over_h2(case: usize, lines: &str, short: bool) -> Broke {
        let Broken { name, leaves, taken, .. } = broken_over_h2(1).swap_remove(case);
        let (log, errors) = (super::super::tests::log_path("h2-broken"), super::super::tests::log_path("h2-broken-errors"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = listener.local_addr().unwrap();
        let limit = if name.starts_with("silent") { "proxy_read_timeout 200ms;" } else { "" };
        let usual = if short { "" } else { "allow all;" };
        let config = Arc::new(built(&format!("log_format l '$status $upstream_status|$request $body_bytes_sent $bytes_sent $upstream_addr $upstream_response_length $upstream_bytes_sent $upstream_bytes_received'; upstream b {{ server {up}; keepalive 2; }} server {{ listen 80; error_log {} info; location / {{ access_log {} l; proxy_http_version 2; proxy_pass http://b; {limit} {lines} {usual} }} }}", errors.display(), log.display())));
        assert_eq!(matches!(config.servers[0].locations[0].level.short.as_deref(), Some(Short::Proxy(_))), short);
        let (heard, asked, done) = (Rc::<RefCell<Vec<Vec<Vec<u8>>>>>::default(), Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let _backend = crate::clock::spawn_local(breaking_over_h2(listener, case, heard.clone(), (asked.clone(), done.clone())));
        let pause = || tokio::time::sleep(Duration::from_millis(5));
        let (mut kept, mut answers) = (None, Vec::new());
        for turn in 0..3 {
            let (mut client, task) = match kept.take() {
                Some(kept) => kept,
                None => {
                    let (client, server) = ends().await;
                    (client, crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new())))
                }
            };
            let (before, conns) = (asked.get(), heard.borrow().len());
            PASSED.set((0, 0));
            client.write_all(ASKED.as_bytes()).await.unwrap();
            let leaves = if turn == 1 { leaves } else { Leaves::Never };
            let (mut text, mut closed) = (Vec::new(), false);
            if leaves == Leaves::Never { while !closed && !is_whole(&text) { closed = client.read_buf(&mut text).await.unwrap() == 0; } }
            while asked.get() == before || done.get() < asked.get() { tokio::time::sleep(Duration::from_millis(1)).await; }
            pause().await;
            closed |= client.try_read_buf(&mut text).is_ok_and(|n| n == 0);
            if leaves == Leaves::Resets { socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap(); }
            if closed || leaves != Leaves::Never || turn == 2 { drop(client); task.await.unwrap(); pause().await; } else { kept = Some((client, task)); }
            let (took, handed) = PASSED.get();
            match turn {
                _ if !short => assert_eq!((took, handed), (0, 0), "{name}"),
                0 => assert_eq!((took, handed), (0, 0), "{name}"),
                1 => assert_eq!((took, handed), if taken { (1, 0) } else { (0, 1) }, "{name}"),
                _ => assert_eq!(took + handed, u32::from(heard.borrow().len() == conns), "{name}"),
            }
            answers.push((undated(&text), closed));
        }
        let heard = heard.borrow().clone();
        let read = |log| super::super::tests::logged(log).replace(&up.to_string(), "UP");
        Broke {
            answers, heard,
            lines: read(&log).lines().map(String::from).collect(),
            errors: read(&errors).lines().map(|l| l.splitn(3, ' ').last().unwrap().to_string()).collect(),
        }
    }

    #[test]
    fn a_broken_connection_of_a_backend_asked_over_http2_on_the_short_path_ends_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let mut wrong = Vec::new();
        for lines in ["", "proxy_next_upstream off;"] {
            for (case, Broken { name, gives, .. }) in broken_over_h2(1).into_iter().enumerate() {
                let (usual, now) = crate::stream::block_on(async {
                    let limited = |short| tokio::time::timeout(Duration::from_secs(20), broke_over_h2(case, lines, short));
                    (limited(false).await.expect(name), limited(true).await.expect(name))
                });
                let gives = if lines.starts_with("proxy_next") && gives.contains(", ") { "502 502" } else { gives };
                assert_eq!(usual.lines.len(), 3, "{lines} {name} {usual:?}");
                let status = |line: usize| usual.lines[line].split('|').next().unwrap();
                let goes_on = name.ends_with("twice") || status(2) == "200 200";
                if now != usual || status(1) != gives || !goes_on { wrong.push(format!("{lines} {name}\n  now {now:?}\nusual {usual:?}")); }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_client_over_http2_gets_the_answer_and_the_line_of_the_usual_path_from_a_backend_over_http2() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let log = super::super::tests::log_path("h2-short-framed");
            let at: SocketAddr = "127.0.0.1:1".parse().unwrap();
            let fields = block(&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a")]);
            let mut seen = Vec::new();
            for short in [false, true] {
                let config = over_h2_to(backend.local_addr().unwrap(), &log, "listen 127.0.0.1:1; http2 on;", short);
                let (mut other, mut got) = (None, Vec::new());
                for (answer, passed) in answers_over_h2() {
                    PASSED.set((0, 0));
                    let client = async {
                        let went = if short { proxied_h2(&config, &(at, at, (at, 1), None), (1024, 8192), &fields, (1, 0), std::future::pending()).await } else { Err(None) };
                        match went {
                            Ok((_, body)) => (body, Some(b"200".to_vec())),
                            Err(ahead) => exchanged_over_h2(&config, b"", ahead.map(|a| a.0)).await,
                        }
                    };
                    let server = async {
                        if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                        let other = other.as_mut().unwrap();
                        let asked = next_asked_over_h2(other).await;
                        other.write_all(&answer).await.unwrap();
                        asked
                    };
                    let (answered, asked) = tokio::join!(client, server);
                    assert_eq!(PASSED.get(), if short { passed } else { (0, 0) });
                    got.push((asked, answered));
                }
                let count = || std::fs::read_to_string(&log).unwrap_or_default().lines().count();
                for _ in 0..1000 { if count() < 7 { tokio::time::sleep(Duration::from_millis(1)).await; } }
                let lines = super::super::tests::logged(&log);
                let (lines, connected): (Vec<_>, Vec<_>) = lines.lines().filter_map(|l| l.rsplit_once(' ')).unzip();
                assert!(lines.len() == 7 && connected[1..].iter().all(|t| *t == "0.000"), "{lines:?} {connected:?}");
                let lines: Vec<Vec<String>> = lines.iter().map(|l| l.split(' ').enumerate().filter(|(i, _)| *i != 5).map(|(_, part)| part.to_string()).collect()).collect();
                seen.push((got, lines));
            }
            assert_eq!(seen[1], seen[0]);
        });
    }

    async fn answer_over_h2(client: &mut TcpStream, stream: u32) -> Vec<(u8, u8, Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>)> {
        let (mut got, mut frames) = (Vec::new(), Vec::new());
        loop {
            while let Some(head) = got.first_chunk::<9>().copied() {
                let end = 9 + u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                if got.len() < end { break }
                let frame: Vec<u8> = got.drain(..end).collect();
                if head[5..] != stream.to_be_bytes() { continue }
                let (fields, data) = if head[3] == 1 { (crate::h2::block_fields(&frame[9..]), &[][..]) } else { (Vec::new(), &frame[9..]) };
                frames.push((head[3], head[4], fields.into_iter().map(|(name, value)| (name.to_vec(), value.to_vec())).filter(|(name, _)| name != b"date").collect(), data.to_vec()));
                if head[4] & 1 != 0 { return frames }
            }
            assert!(client.read_buf(&mut got).await.unwrap() > 0);
        }
    }

    #[test]
    fn a_location_that_keeps_missing_over_http2_is_tried_only_now_and_then_until_an_answer_is_taken() {
        let _busy = super::super::tests::serving_on();
        let (taken, missed) = (vec![h2_answer(1)], vec![[h2_frame(1, 4, 1, &[0x8d]), h2_frame(0, 1, 1, b"hello world")].concat()]);
        let mut asks = vec![(&taken, (0, 0)), (&taken, (1, 0))];
        asks.extend([(&missed, (0, 1)); 7]);
        asks.push((&taken, (1, 0)));
        asks.extend([(&missed, (0, 1)); 8]);
        asks.extend([(&taken, (0, 0)); 63]);
        asks.push((&missed, (0, 1)));
        asks.extend([(&missed, (0, 0)); 63]);
        asks.extend([(&taken, (1, 0)); 2]);
        asks.extend([(&missed, (0, 1)); 8]);
        asks.push((&taken, (0, 0)));
        for framed in [false, true] {
            let mut seen = Vec::new();
            for short in [false, true] {
                seen.push(crate::stream::block_on(async {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let log = super::super::tests::log_path("h2-misses");
                    let config = over_h2_to(listener.local_addr().unwrap(), &log, "listen 80; http2 on;", short);
                    let (parts, heard) = (Rc::<RefCell<Vec<Vec<u8>>>>::default(), Rc::<RefCell<Vec<Vec<Vec<u8>>>>>::default());
                    let _backend = crate::clock::spawn_local(backend_over_h2(listener, parts.clone(), heard.clone(), Rc::default()));
                    let (mut client, server) = ends().await;
                    let task = crate::clock::spawn_local(serving(config, server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                    if framed { client.write_all(&[crate::h2::PREFACE, &h2_frame(4, 0, 0, &[])].concat()).await.unwrap(); }
                    let mut got = Vec::new();
                    for (i, (answer, passed)) in asks.iter().enumerate() {
                        parts.borrow_mut().clone_from(answer);
                        PASSED.set((0, 0));
                        if framed {
                            let id = 2 * i as u32 + 1;
                            let mut frame = headers_frame(&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a")]);
                            frame[5..9].copy_from_slice(&id.to_be_bytes());
                            client.write_all(&frame).await.unwrap();
                            got.push((Vec::new(), answer_over_h2(&mut client, id).await));
                        } else {
                            client.write_all(ASKED.as_bytes()).await.unwrap();
                            let mut text = Vec::new();
                            while !is_whole(&text) { assert!(client.read_buf(&mut text).await.unwrap() > 0); }
                            got.push((undated(&text), Vec::new()));
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        assert_eq!(PASSED.get(), if short { *passed } else { (0, 0) }, "{framed} {i}");
                    }
                    drop(client);
                    task.await.unwrap();
                    (got, super::super::tests::logged(&log).lines().map(|l| l.split(' ').enumerate().filter(|(i, _)| !matches!(i, 5 | 6 | 11)).map(|(_, part)| part.to_string()).collect()).collect::<Vec<Vec<_>>>(), heard.take())
                }));
            }
            assert!(seen[1] == seen[0], "{framed}");
        }
    }

    async fn backend(listener: tokio::net::TcpListener, asked: Rc<Cell<u32>>) {
        loop {
            let (mut conn, asked) = (listener.accept().await.unwrap().0, asked.clone());
            crate::clock::spawn_local(async move {
                let mut got = Vec::new();
                while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                    if !got.ends_with(b"\r\n\r\n") { continue }
                    asked.set(asked.get() + 1);
                    let text = String::from_utf8(std::mem::take(&mut got)).unwrap();
                    if text.starts_with("GET /held") { continue }
                    if text.starts_with("GET /slow") { tokio::time::sleep(Duration::from_millis(80)).await; }
                    let answer = if text.contains("chunked") { "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n" } else { ANSWER };
                    conn.write_all(answer.as_bytes()).await.unwrap();
                }
            });
        }
    }

    #[test]
    fn a_line_of_a_request_passed_on_the_short_path_is_that_of_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-passed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
        crate::stream::block_on(async {
            let (listener, asked) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), Rc::new(Cell::new(0)));
            let up = listener.local_addr().unwrap();
            let clients = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let _backend = crate::clock::spawn_local(backend(listener, asked.clone()));
            let line = "$remote_addr $remote_port $server_addr $server_port $server_name $server_protocol $scheme $http_host $http_x_forwarded_for $request $status $body_bytes_sent $bytes_sent $request_length $connection_requests $http_user_agent $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received";
            for escape in ["default", "json", "none"] {
                for name in ["usual", "short"] {
                    let also = if name == "usual" { "access_log /dev/null p;" } else { "" };
                    let http = format!("log_format p '$pipe'; log_format l escape={escape} '{}'; log_format t '$upstream_header_time $upstream_response_time $request_time $upstream_connect_time'; upstream b {{ server {up}; keepalive 2; }} server {{ server_name s.t; error_log {1}/{name}.error; access_log {1}/{name} l; access_log {1}/{name}.times t; {also} location / {{ proxy_pass http://b; }} location /full {{ proxy_pass http://b; access_log /dev/full l; {also} }} }}", line, dir.display());
                    let config = Arc::new(built(&http));
                    assert_eq!(taken(&http, ASKED), name == "short");
                    let mut client = TcpStream::connect(clients.local_addr().unwrap()).await.unwrap();
                    let server = clients.accept().await.unwrap().0;
                    let task = crate::clock::spawn_local(serving(config, server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                    PASSED.set((0, 0));
                    for path in ["/", "/a?b=%20", "/full", "/slow", "/slow?chunked", "/chunked", "/"] {
                        client.write_all(format!("GET {path} HTTP/1.1\r\nHost: s.t:80\r\nUser-Agent: \"x\" \\ y\r\n\r\n").as_bytes()).await.unwrap();
                        let mut got = Vec::new();
                        while !got.ends_with(b"ok") && !got.ends_with(b"\r\n0\r\n\r\n") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                    }
                    let before = asked.get();
                    client.write_all(b"GET /held HTTP/1.1\r\nHost: s.t\r\n\r\n").await.unwrap();
                    while asked.get() == before { tokio::time::sleep(Duration::from_millis(1)).await; }
                    drop(client);
                    task.await.unwrap();
                    assert_eq!(PASSED.get(), if name == "short" { (4, 3) } else { (0, 0) });
                    let times = log(&format!("{name}.times"));
                    let slow: Vec<f64> = times.lines().skip(2).take(2).flat_map(|l| l.split(' ').take(3)).map(|t| t.parse().unwrap()).collect();
                    assert!(slow.len() == 6 && slow.iter().all(|t| (0.06..10.0).contains(t)), "{times}");
                    assert!(times.lines().skip(1).all(|l| l.ends_with(" 0.000")), "{times}");
                    std::fs::remove_file(dir.join(format!("{name}.times"))).unwrap();
                }
                assert_eq!(log("short"), log("usual"), "{escape}");
            }
            assert_eq!(log("short").lines().count(), 21);
            let first = "192.0.2.7 9 0.0.0.0 80 s.t HTTP/1.1 http s.t:80 - GET /a?b=%20 HTTP/1.1 200 2 ";
            assert!(log("short").lines().nth(1).unwrap().starts_with(first), "{}", log("short"));
            assert!(log("short").lines().nth(1).unwrap().ends_with(&format!(" {up} 200 2 {} {}", "GET /a?b=%20 HTTP/1.1\r\nHost: b\r\nUser-Agent: \"x\" \\ y\r\n\r\n".len(), ANSWER.len())), "{}", log("short"));
            let undated = |text: String| text.lines().filter_map(|l| Some(l.split_once("] ")?.1.split_once(' ')?.1.to_string())).collect::<Vec<_>>();
            assert!(log("short.error").contains("while logging request, client: 192.0.2.7, server: s.t, request: \"GET /full HTTP/1.1\""), "{}", log("short.error"));
            assert_eq!(undated(log("short.error")), undated(log("usual.error")));
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_request_with_x_forwarded_for_is_answered_and_logged_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-forwarded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["f", "g"] { std::fs::write(dir.join(name), "ok").unwrap(); }
        let long = |length: usize| [b"X-Forwarded-For: ", "1".repeat(length).as_bytes(), b"\r\n"].concat();
        let cases: Vec<(Vec<u8>, bool)> = [
            (&b"X-Forwarded-For: 1.2.3.4\r\n"[..], true), (b"", true), (b"x-forwarded-for: 1.2.3.4\r\n", true), (b"X-FORWARDED-FOR: \t 1.2.3.4, 5.6.7.8 \t \r\n", true),
            (b"X-Forwarded-For:\r\n", true), (b"X-Forwarded-For:  \r\n", true), (b"X-Forwarded-For: \xc3\xa9 \xff\x80\r\n", true), (b"X-Forwarded-For: \"a\" \\ b\\\"\r\n", true), (b"X-Forwarded-For: a\tb\r\n", true),
            (b"X-Forwarded-For: 1.2.3.4\r\nx-forwarded-for: 5.6.7.8\r\n", false), (b"X-Forwarded-For:\r\nX-Forwarded-For: 1.2.3.4\r\n", false), (b"X-Forwarded-For: 1.2.3.4\r\nAuthorization: Basic YTpi\r\n", false),
        ].map(|(lines, short)| (lines.to_vec(), short)).into_iter().chain([(long(900), true), (long(5000), true), (long(9000), false)]).collect();
        crate::stream::block_on(async {
            let (listener, clients) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
            let (up, heard) = (listener.local_addr().unwrap(), Rc::new(RefCell::new(Vec::new())));
            let to = heard.clone();
            let _backend = crate::clock::spawn_local(async move {
                loop {
                    let (mut conn, to) = (listener.accept().await.unwrap().0, to.clone());
                    crate::clock::spawn_local(async move {
                        let mut got = Vec::new();
                        while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                            if !got.ends_with(b"\r\n\r\n") { continue }
                            to.borrow_mut().push(std::mem::take(&mut got));
                            conn.write_all(ANSWER.as_bytes()).await.unwrap();
                        }
                    });
                }
            });
            let sent = "$remote_addr $request $status $bytes_sent $body_bytes_sent $request_length $http_user_agent $upstream_addr $upstream_bytes_sent $upstream_bytes_received";
            let with = format!("<$http_x_forwarded_for> {sent}");
            for (escape, line, format) in [("default", &*with, "l"), ("json", &with, "l"), ("none", &with, "l"), ("default", sent, "l"), ("default", sent, "combined")] {
                let configs = ["short", "usual"].map(|name| {
                    let also = if name == "usual" { "access_log /dev/null p;" } else { "" };
                    let http = format!("log_format p '$pipe'; log_format l escape={escape} '{line}'; upstream b {{ server {up}; keepalive 2; }} server {{ root {0}; access_log {0}/{name} {format}; {also} location /t {{ return 200 ok; }} location /f {{ }} location /g {{ try_files $uri =404; }} location /p {{ proxy_pass http://b; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; }} location /q {{ proxy_pass http://b; }} }}", dir.display());
                    (name, Arc::new(built(&http)))
                });
                for (lines, short) in &cases {
                    for path in ["/t", "/f", "/g", "/p", "/q"] {
                        let first = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
                        let asked = [format!("GET {path} HTTP/1.1\r\nHost: a\r\n").as_bytes(), lines, b"User-Agent: z\r\n\r\n"].concat();
                        let shown = format!("{escape} {line} {format} {path} {}", asked.escape_ascii());
                        let mut both = Vec::new();
                        for (name, config) in &configs {
                            let takes = *short && *name == "short";
                            assert_eq!(found(config, (address(), false), 1024, &asked).is_some(), takes, "{shown}");
                            let mut client = TcpStream::connect(clients.local_addr().unwrap()).await.unwrap();
                            let server = clients.accept().await.unwrap().0;
                            let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                            let mut got = Vec::new();
                            for asked in [first.as_bytes(), &asked] {
                                got.clear();
                                TRIED.set(0);
                                PASSED.set((0, 0));
                                client.write_all(asked).await.unwrap();
                                while !got.ends_with(b"\r\n\r\nok") && !got.ends_with(b"</html>\r\n") { assert!(client.read_buf(&mut got).await.unwrap() > 0, "{shown}"); }
                            }
                            drop(client);
                            task.await.unwrap();
                            assert_eq!((TRIED.take(), PASSED.take()), (u32::from(takes && path == "/g"), (u32::from(takes && ["/p", "/q"].contains(&path)), 0)), "{name} {shown}");
                            let answer: String = crate::vars::text(&got).split_inclusive("\r\n").filter(|line| !line.starts_with("Date: ")).collect();
                            let log = crate::vars::text(&std::fs::read(dir.join(name)).unwrap());
                            std::fs::write(dir.join(name), "").unwrap();
                            let log: Vec<String> = log.lines().map(|line| match line.split_once(" [") {
                                Some((before, after)) if format == "combined" => format!("{before}{}", after.split_once(']').unwrap().1),
                                _ => line.to_string(),
                            }).collect();
                            both.push((answer, log, heard.take()));
                        }
                        assert_eq!(both[0], both[1], "{shown}");
                        let (_, log, told) = &both[0];
                        assert_eq!((log.len(), told.len()), (2, if !["/p", "/q"].contains(&path) { 0 } else if lines.len() < 9000 { 2 } else { 1 }), "{shown}");
                        if *lines == cases[0].0 && line.starts_with('<') { assert!(log[1].starts_with("<1.2.3.4> 192.0.2.7 GET "), "{log:?}"); }
                        if *lines == cases[0].0 && path == "/p" { assert!(crate::vars::text(&told[1]).contains("\r\nX-Forwarded-For: 1.2.3.4, 192.0.2.7\r\n"), "{}", told[1].escape_ascii()); }
                    }
                }
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn added_headers_of_a_passed_answer_are_those_of_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let log = std::env::temp_dir().join(format!("twinx-short-added-{}", std::process::id()));
        let answer = ANSWER.replace("X-One: 1\r\n", "X-One: 1\r\nCache-Control: private\r\nExpires: 0\r\n");
        let cases = [
            ("", "add_header X-A 1;", "X-A: 1|"),
            ("", "add_header X-B 'b  c; d: e'; add_header X-A 1 always; add_header x-c \"\u{e9}\";", "X-B: b  c; d: e|X-A: 1|x-c: \u{e9}|"),
            ("", "add_header X-A ''; add_header X-B '' always;", ""),
            ("", "add_header X-A ' '; add_header X-B ' b ' always;", "X-A:  |X-B:  b |"),
            ("", "add_header X-A 2; add_header X-B ''; add_header X-A 1 always; add_header x-a 2;", "X-A: 2|X-A: 1|x-a: 2|"),
            ("", "add_header X-One 3; add_header Cache-Control no-store; add_header Expires 1 always;", "X-One: 3|Cache-Control: no-store|Expires: 1|"),
            ("", "proxy_hide_header X-One; add_header X-One 3;", "X-One: 3|"),
            ("", "add_header Upgrade h2c; add_header Trailer x; add_header Proxy-Connection a; add_header X-Accel-Expires 1; add_header Refresh 1; add_header X-Pad 1; add_header Status 1; add_header TE trailers;", "Upgrade: h2c|Trailer: x|Proxy-Connection: a|X-Accel-Expires: 1|Refresh: 1|X-Pad: 1|Status: 1|TE: trailers|"),
            ("add_header X-S s; add_header X-T t always;", "", "X-S: s|X-T: t|"),
            ("add_header X-S s; add_header X-T t always;", "add_header X-A 1;", "X-A: 1|"),
            ("add_header X-S s;", "add_header_inherit merge; add_header X-A 1;", "X-A: 1|X-S: s|"),
            ("add_header X-S s;", "add_header_inherit off;", ""),
            ("server_tokens off; keepalive_timeout 5 9; add_header X-S s;", "", "X-S: s|"),
        ];
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = listener.local_addr().unwrap();
            let sent = answer.clone();
            let _backend = crate::clock::spawn_local(async move {
                loop {
                    let (mut conn, sent) = (listener.accept().await.unwrap().0, sent.clone());
                    crate::clock::spawn_local(async move {
                        let mut got = Vec::new();
                        while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                            if !got.ends_with(b"\r\n\r\n") { continue }
                            got.clear();
                            conn.write_all(sent.as_bytes()).await.unwrap();
                        }
                    });
                }
            });
            for (outer, lines, want) in cases {
                for h2 in [false, true] {
                    let mut seen = Vec::new();
                    for short in [false, true] {
                        let told = format!("{outer} {lines} h2={h2} short={short}");
                        let also = if short { "" } else { "allow all;" };
                        let http = format!("log_format l '$status $bytes_sent $body_bytes_sent $upstream_status $upstream_bytes_received'; {}", PASSES.replace("server {", &format!("server {{ http2 on; access_log {} l; {outer}", log.display())).replace("LINES", &format!("{also} {lines}")).replace("127.0.0.1:9", &up.to_string()));
                        let _ = std::fs::remove_file(&log);
                        let config = Arc::new(built(&http));
                        assert_eq!(config.servers[0].locations[0].level.short.is_some(), short, "{told}");
                        let (mut client, server) = ends().await;
                        let task = crate::clock::spawn_local(serving(config, server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                        if h2 { client.write_all(&[crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0]].concat()).await.unwrap(); }
                        PASSED.set((0, 0));
                        let (mut heads, wait) = (Vec::new(), Duration::from_secs(5));
                        for stream in [1, 3, 5] {
                            if h2 {
                                let mut frame = headers_frame(&[(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a")]);
                                frame[8] = stream;
                                client.write_all(&frame).await.unwrap();
                                let (mut fields, mut body) = (Vec::new(), Vec::new());
                                loop {
                                    let mut head = [0; 9];
                                    tokio::time::timeout(wait, client.read_exact(&mut head)).await.expect(&told).unwrap();
                                    let mut frame = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
                                    client.read_exact(&mut frame).await.unwrap();
                                    match head[3] { 0 => body.extend(frame), 1 => fields.extend(crate::h2::block_fields(&frame)), 3 | 7 => panic!("{told}"), _ => continue }
                                    if head[4] & 1 != 0 { break }
                                }
                                assert_eq!(body, b"ok", "{told}");
                                fields.iter_mut().filter(|f| f.0 == b"date").for_each(|f| f.1 = vec![b'x'; f.1.len()]);
                                heads.push(fields);
                            } else {
                                client.write_all(ASKED.as_bytes()).await.unwrap();
                                let mut got = Vec::new();
                                while !got.ends_with(b"\r\n\r\nok") { assert!(tokio::time::timeout(wait, client.read_buf(&mut got)).await.expect(&told).unwrap() > 0, "{told}"); }
                                let text = String::from_utf8(got).unwrap();
                                let after = want.replace('|', "\r\n");
                                assert!(text.ends_with(&format!("{after}\r\nok")), "{told} {text}");
                                heads.push(text.split("\r\n").map(|l| if l.starts_with("Date: ") { (b"date".to_vec(), vec![b'x'; l.len()]) } else { (l.as_bytes().to_vec(), Vec::new()) }).collect());
                            }
                        }
                        assert_eq!(PASSED.get(), if short { (2, 0) } else { (0, 0) }, "{told}");
                        drop(client);
                        task.await.unwrap();
                        let logged = std::fs::read_to_string(&log).unwrap();
                        assert_eq!(logged.lines().count(), 3, "{told}");
                        seen.push((heads, logged));
                    }
                    assert_eq!(seen[1], seen[0], "{outer} {lines} h2={h2}");
                }
            }
        });
        std::fs::remove_file(&log).unwrap();
    }

    async fn over_tls(config: &Arc<Config>, name: &str, (client, server): (TcpStream, TcpStream)) -> (Stream, tokio::task::JoinHandle<()>) {
        let task = crate::clock::spawn_local(serving(config.clone(), server.into(), true, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
        let tls = crate::tls::client((true, true, [true, true]), None, None).unwrap();
        let client = crate::tls::connect(client, ("127.0.0.1".parse().unwrap(), Some(name)), Duration::from_secs(5), &tls).await.unwrap();
        (client, task)
    }

    fn built_for_tls(protocol: &str, http: &str) -> Arc<Config> {
        let dir = crate::tls::tests::dir();
        Arc::new(built(&format!("ssl_protocols {protocol}; ssl_certificate {0}/c.pem; ssl_certificate_key {0}/k.pem; {http}", dir.display())))
    }

    #[test]
    fn a_request_over_tls_takes_the_short_path_but_not_where_a_client_certificate_counts() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for protocol in ["TLSv1.2", "TLSv1.3"] {
                for (verify, sni, host, want, short) in [
                    ("off", "a", "a", "one", true), ("off", "a", "b", "two", true), ("off", "b", "none", "one", true),
                    ("optional", "a", "b", "421", false), ("optional", "b", "b", "two", false), ("optional", "b", "a", "one", true), ("optional_no_ca", "b", "b", "two", false), ("on", "b", "b", "400", false),
                ] {
                    let config = built_for_tls(protocol, &format!("ssl_client_certificate {}/c.pem; server {{ listen 80 ssl; server_name a; location / {{ return 200 one; }} }} server {{ listen 80 ssl; server_name b; ssl_verify_client {verify}; location / {{ return 200 two; }} }}", crate::tls::tests::dir().display()));
                    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                    let (mut client, _task) = over_tls(&config, sni, (client, listener.accept().await.unwrap().0)).await;
                    client.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).await.unwrap();
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                    let got = String::from_utf8(got).unwrap();
                    assert!(got.starts_with(&format!("HTTP/1.1 {want} ")) || got.ends_with(&format!("\r\n\r\n{want}")), "{protocol} {verify} {sni} {host} {got}");
                    let used = config.servers.iter().any(|s| matches!(s.locations[0].level.short.as_deref(), Some(Short::Text(text)) if text.answer.lock().unwrap().0 != i64::MIN));
                    assert_eq!(used, short, "{protocol} {verify} {sni} {host}");
                }
            }
        });
    }

    #[test]
    fn an_answer_over_tls_that_does_not_fit_at_once_is_sent_whole_and_once() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let body: Vec<u8> = (0..32768u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.join("f"), &body).unwrap();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (protocol, lines) in [("TLSv1.2", ""), ("TLSv1.3", ""), ("TLSv1.3", "ssl_buffer_size 1k;")] {
                let config = built_for_tls(protocol, &format!("log_format s '$scheme $server_protocol $status $body_bytes_sent'; server {{ listen 80 ssl; {lines} root {0}; location / {{ access_log {0}/log s; }} }}", dir.display()));
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.set_recv_buffer_size(2048).unwrap();
                let client = socket.connect(listener.local_addr().unwrap()).await.unwrap();
                let server = listener.accept().await.unwrap().0;
                socket2::SockRef::from(&server).set_send_buffer_size(4096).unwrap();
                let (mut client, task) = over_tls(&config, "a", (client, server)).await;
                for _ in 0..3 {
                    client.write_all(ASKED.replace("/ ", "/f ").as_bytes()).await.unwrap();
                    let (mut got, mut head) = (Vec::new(), None);
                    while head.is_none_or(|at| got.len() < at + body.len()) {
                        assert!(client.read_buf(&mut got).await.unwrap() > 0);
                        head = got.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4);
                    }
                    assert!(got[head.unwrap()..] == body, "{protocol} {lines}");
                }
                client.shutdown().await.unwrap();
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                assert!(rest.is_empty());
                task.await.unwrap();
            }
        });
        let log = std::fs::read_to_string(dir.join("log")).unwrap();
        assert!(log.lines().count() == 9 && log.lines().all(|l| l == "https HTTP/1.1 200 32768"), "{log}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_answer_that_tls_took_but_could_not_send_is_under_send_timeout() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), vec![b'x'; 32768]).unwrap();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for protocol in ["TLSv1.2", "TLSv1.3"] {
                let config = built_for_tls(protocol, &format!("server {{ listen 80 ssl; root {0}; location / {{ access_log {0}/{protocol}; send_timeout 100ms; }} }}", dir.display()));
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.set_recv_buffer_size(2048).unwrap();
                let client = socket.connect(listener.local_addr().unwrap()).await.unwrap();
                let server = listener.accept().await.unwrap().0;
                socket2::SockRef::from(&server).set_send_buffer_size(4096).unwrap();
                let (mut client, task) = over_tls(&config, "a", (client, server)).await;
                let asked = Instant::now();
                client.write_all(ASKED.replace("/ ", "/f ").as_bytes()).await.unwrap();
                while std::fs::read(dir.join(protocol)).unwrap().is_empty() {
                    assert!(asked.elapsed() < Duration::from_secs(10), "{protocol}");
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                assert!(asked.elapsed() >= Duration::from_millis(50), "{protocol} {:?}", asked.elapsed());
                drop(client);
                task.await.unwrap();
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    async fn asked_until(other: &mut TcpStream, end: &[u8]) -> Vec<u8> {
        let mut asked = Vec::new();
        while !asked.ends_with(end) { assert!(other.read_buf(&mut asked).await.unwrap() > 0); }
        asked
    }

    #[test]
    fn a_request_over_tls_is_passed_on_the_short_path_and_answered_in_one_record() {
        let _busy = super::super::tests::serving_on();
        let log = std::env::temp_dir().join(format!("twinx-short-tls-passed-{}", std::process::id()));
        let _ = std::fs::remove_file(&log);
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (protocol, sealing) in [("TLSv1.2", 5 + 8 + 16), ("TLSv1.3", 5 + 1 + 16)] {
                for (http, lines, told_scheme, end, answer) in [
                    (PASSES, "proxy_set_header X-S $scheme;", &b"X-S: https\r\n"[..], b"\r\n\r\n".to_vec(), ANSWER.as_bytes().to_vec()),
                    (RECORDS, "fastcgi_param S $scheme; fastcgi_param HTTPS $https if_not_empty;", b"\x01\x05Shttps\x05\x02HTTPSon", record(5, &[]), told(SCRIPT)),
                ] {
                    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let http = http.replace("LINES", lines).replace("127.0.0.1:9", &backend.local_addr().unwrap().to_string()).replace("server { ", &format!("server {{ listen 80 ssl; access_log {} s; ", log.display()));
                    let config = built_for_tls(protocol, &format!("log_format s '$scheme $status $body_bytes_sent'; {http}"));
                    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                    let (mut client, _task) = over_tls(&config, "a", (client, listener.accept().await.unwrap().0)).await;
                    PASSED.set((0, 0));
                    let mut other = None;
                    for at in 0..3 {
                        client.write_all(ASKED.as_bytes()).await.unwrap();
                        if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                        let other = other.as_mut().unwrap();
                        let asked = asked_until(other, &end).await;
                        assert!(asked.windows(told_scheme.len()).any(|w| w == told_scheme), "{protocol} {lines}");
                        other.write_all(&answer).await.unwrap();
                        let mut first = [0; 5];
                        while client.tcp().unwrap().peek(&mut first).await.unwrap() < 5 {}
                        let mut got = Vec::new();
                        while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                        if at == 0 { continue }
                        assert_eq!((first[0], usize::from(u16::from_be_bytes([first[3], first[4]])) + 5), (23, got.len() + sealing), "{protocol} {lines}");
                    }
                    assert_eq!(PASSED.get(), (2, 0), "{protocol} {lines}");
                }
            }
        });
        let logged = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_file(&log).unwrap();
        assert_eq!(logged, "https 200 2\n".repeat(12));
    }

    #[test]
    fn a_passed_answer_that_tls_took_but_could_not_send_goes_on_when_read_and_is_under_send_timeout() {
        let _busy = super::super::tests::serving_on();
        let log = std::env::temp_dir().join(format!("twinx-short-tls-stall-{}", std::process::id()));
        let logged = || std::fs::read_to_string(&log).unwrap_or_default().lines().count();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (protocol, time) in [("TLSv1.2", "30s"), ("TLSv1.3", "30s"), ("TLSv1.2", "1500ms"), ("TLSv1.3", "1500ms")] {
                let _ = std::fs::remove_file(&log);
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let http = PASSES.replace("LINES", "").replace("127.0.0.1:9", &backend.local_addr().unwrap().to_string()).replace("server { ", &format!("server {{ listen 80 ssl; access_log {}; send_timeout {time}; ", log.display()));
                let config = built_for_tls(protocol, &http);
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.set_recv_buffer_size(2048).unwrap();
                let client = socket.connect(listener.local_addr().unwrap()).await.unwrap();
                let server = listener.accept().await.unwrap().0;
                socket2::SockRef::from(&server).set_send_buffer_size(4096).unwrap();
                let (mut client, task) = over_tls(&config, "a", (client, server)).await;
                let body: String = (0..3000u32).map(|i| char::from(b'a' + (i % 23) as u8)).collect();
                let answer = ANSWER.replace("Length: 2", "Length: 3000").replace("\r\n\r\nok", &format!("\r\n\r\n{body}"));
                PASSED.set((0, 0));
                let (mut other, mut asked, mut stalled) = (None, 0, None);
                while stalled.is_none() {
                    client.write_all(ASKED.as_bytes()).await.unwrap();
                    asked += 1;
                    if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                    asked_until(other.as_mut().unwrap(), b"\r\n\r\n").await;
                    other.as_mut().unwrap().write_all(answer.as_bytes()).await.unwrap();
                    let at = Instant::now();
                    while logged() < asked && stalled.is_none() {
                        if at.elapsed() >= Duration::from_millis(500) { stalled = Some(at); }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
                assert!(asked > 1);
                assert_eq!(PASSED.get(), (asked as u32 - 1, 0), "{protocol} {time}");
                if time == "1500ms" {
                    while logged() < asked { assert!(stalled.unwrap().elapsed() < Duration::from_secs(10), "{protocol}"); tokio::time::sleep(Duration::from_millis(2)).await; }
                    assert!(stalled.unwrap().elapsed() >= Duration::from_millis(1400), "{protocol}");
                    drop(client);
                } else {
                    client.shutdown().await.unwrap();
                    let mut got = Vec::new();
                    client.read_to_end(&mut got).await.unwrap();
                    let got = String::from_utf8(got).unwrap();
                    assert!(got.matches("HTTP/1.1 200 OK").count() == asked && got.matches(&format!("\r\n\r\n{body}")).count() == asked, "{protocol}");
                    assert_eq!(logged(), asked);
                }
                task.await.unwrap();
            }
        });
        std::fs::remove_file(&log).unwrap();
    }

    const RECORDS: &str = "upstream b { server 127.0.0.1:9; keepalive 2; } server { server_name n; location / { fastcgi_keep_conn on; LINES fastcgi_pass b; } }";
    const SCRIPT: &str = "X-One: 1\r\nContent-type: text/html\r\nCache-Control: no-cache\r\nx-one:  2 \r\n\r\nok";

    fn record(kind: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::fastcgi::record(kind, content, &mut out);
        out
    }

    fn told(content: &str) -> Vec<u8> {
        [record(6, content.as_bytes()), record(3, &[0; 8])].concat()
    }

    #[test]
    fn a_location_that_only_asks_a_fastcgi_server_is_short() {
        for lines in [
            "", "fastcgi_param A $document_root$fastcgi_script_name;", "fastcgi_param A $request_filename$https$content_length$query_string;", "fastcgi_param HTTP_HOST x;", "fastcgi_pass_request_headers off;", "fastcgi_index i.php;",
            "fastcgi_read_timeout 1s;", "fastcgi_next_upstream off;", "server_tokens off;", "error_page 502 /x;",
        ] {
            assert!(taken(&RECORDS.replace("LINES", lines), ASKED), "{lines}");
        }
        for lines in [
            "fastcgi_param A $msec;", "fastcgi_param A $1;", "fastcgi_param http_host x;", "fastcgi_split_path_info ^(.+)(/.*)$; fastcgi_param A $fastcgi_path_info;", "root /$host; fastcgi_param A $document_root;",
            "alias /x/; fastcgi_param A $request_filename;", "fastcgi_keep_conn off;", "fastcgi_hide_header X-A;", "fastcgi_pass_header Status;", "fastcgi_intercept_errors on;", "fastcgi_store on;", "fastcgi_bind 127.0.0.1;",
            "fastcgi_limit_rate 1k;", "fastcgi_force_ranges on;", "fastcgi_ignore_client_abort on;", "fastcgi_buffering off;", "add_header X-A 1;", "gzip on;", "expires 1h;", "auth_request /x;", "rewrite ^/a /x;",
            "fastcgi_cache f;",
        ] {
            assert!(!taken(&format!("{CACHES} {}", RECORDS.replace("LINES", lines)).replace(if lines.starts_with("fastcgi_keep") { "fastcgi_keep_conn on;" } else { "\0" }, ""), ASKED), "{lines}");
        }
        for (from, to) in [("keepalive 2;", "server 127.0.0.1:8; keepalive 2;"), ("keepalive 2;", "keepalive 0;"), ("127.0.0.1:9", "unix:/x"), ("127.0.0.1:9", "127.0.0.1:9 down"), ("server 127.0.0.1:9", "zone u 64k; resolver 127.0.0.1; server b.test:9 resolve"), ("pass b;", "pass b; grpc_pass b;"), ("pass b;", "pass b; scgi_pass b;"), ("pass b;", "pass b; uwsgi_pass b;"), ("pass b", "pass $host:9")] {
            assert!(!taken(&RECORDS.replace("LINES", "").replace(from, to), ASKED), "{to}");
        }
        let signed = ASKED.replace("Host: a\r\n", "Host: a\r\nAuthorization: x\r\n");
        for (log, plain, with) in [("", true, true), ("access_log /dev/null;", true, false), ("access_log /dev/null combined buffer=1k;", true, false), ("access_log /dev/null combined if=$arg_a;", false, false)] {
            assert_eq!([ASKED, &signed].map(|asked| taken(&RECORDS.replace("LINES", log), asked)), [plain, with], "{log}");
        }
        let config = built(&RECORDS.replace("LINES", ""));
        assert_eq!([false, true].map(|tls| found(&config, (address(), tls), 1024, ASKED.as_bytes()).is_some()), [true, true]);
        assert!(!over_h2(&config, address()) && !over_h3(&config, address()));
        assert!(!taken_over_h2(&RECORDS.replace("LINES", "").replace("server_name n;", "http2 on; server_name n;"), &[], &[]));
        let script = ASKED.replace("/ ", "/a.php ");
        assert!(taken(&RECORDS.replace("LINES", "").replace("location /", "location ~ \\.php$"), &script));
        assert!(!taken(&PASSES.replace("LINES", ""), &script));
    }

    fn records(config: &Config) -> &Records {
        let Some(Short::Fastcgi(records)) = config.servers[0].locations[0].level.short.as_deref() else { panic!() };
        records
    }

    fn params(lines: &str, asked: &str) -> Option<Vec<(String, String)>> {
        params_of(&built(&RECORDS.replace("LINES", lines)), asked, false)
    }

    fn params_of(config: &Config, asked: &str, tls: bool) -> Option<Vec<(String, String)>> {
        let (server, _, _, found) = found(config, (address(), tls), config.servers[0].level.large_header_buffers.1, asked.as_bytes()).unwrap();
        let mut sent = Vec::new();
        records(config).asking(asked.as_bytes(), (&found.path, found.host, &server.name), (("127.0.0.1:80".parse().unwrap(), "127.0.0.2:99".parse().unwrap(), &Default::default()), tls), &mut sent)?;
        assert_eq!(sent[..16], record(1, &[0, 1, 1, 0, 0, 0, 0, 0]));
        assert!(sent.len() % 8 == 0 && sent.ends_with(&[record(4, &[]), record(5, &[])].concat()));
        let (_, content, total) = crate::fastcgi::whole(&sent[16..]).unwrap();
        assert_eq!(16 + total + 16, sent.len());
        let (mut rest, mut pairs) = (&sent[16..][content], Vec::new());
        while !rest.is_empty() {
            let mut size = || if rest[0] < 128 { let n = usize::from(rest[0]); rest = &rest[1..]; n } else { let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) & 0x7fff_ffff; rest = &rest[4..]; n as usize };
            let (name, value) = (size(), size());
            pairs.push((String::from_utf8_lossy(&rest[..name]).into(), String::from_utf8_lossy(&rest[name..name + value]).into()));
            rest = &rest[name + value..];
        }
        Some(pairs)
    }

    #[test]
    fn a_fastcgi_server_gets_the_params_in_order_and_then_the_headers() {
        let asked = "GET /d/?a=1 HTTP/1.1\r\nHost: h:81\r\nConnection: keep-alive\r\nuser-agent:x y\r\nCookie:  a=b \r\nPragma:\r\nSec-Fetch-Mode: cors\r\n\r\n";
        let lines = "root /r; fastcgi_index i.php; fastcgi_param S $document_root$fastcgi_script_name; fastcgi_param Q $query_string; fastcgi_param E \"\"; fastcgi_param N $https if_not_empty; fastcgi_param H $https; fastcgi_param P $remote_addr:$remote_port-$server_addr:$server_port; \
            fastcgi_param V $host$server_name$request_uri$document_uri$is_args; fastcgi_param HTTP_COOKIE $http_cookie!; fastcgi_param M $http_sec_fetch_mode$http_none;";
        let long = "v".repeat(200);
        let want = [
            ("S", "/r/d/i.php"), ("Q", "a=1"), ("E", ""), ("H", ""), ("P", "127.0.0.2:99-127.0.0.1:80"), ("V", "hn/d/?a=1/d/?"), ("HTTP_COOKIE", "a=b!"), ("M", "cors"), ("L", long.as_str()),
            ("HTTP_HOST", "h:81"), ("HTTP_CONNECTION", "keep-alive"), ("HTTP_USER_AGENT", "x y"), ("HTTP_PRAGMA", ""), ("HTTP_SEC_FETCH_MODE", "cors"),
        ].map(|(n, v)| (n.to_string(), v.to_string()));
        assert_eq!(params(&format!("{lines} fastcgi_param L {long};"), asked).unwrap(), want);
        assert_eq!(params("fastcgi_param HTTP_HOST x; fastcgi_pass_request_headers off;", asked).unwrap(), [("HTTP_HOST".to_string(), "x".to_string())]);
        assert_eq!(params(&format!("fastcgi_param L {};", "v".repeat(3000)).repeat(11), asked), None);
    }

    #[test]
    fn a_fastcgi_server_is_told_whether_the_request_came_over_tls() {
        let config = built(&RECORDS.replace("LINES", "fastcgi_pass_request_headers off; fastcgi_param REQUEST_SCHEME $scheme; fastcgi_param HTTPS $https if_not_empty; fastcgi_param H [$https];"));
        let given = |tls| params_of(&config, "GET / HTTP/1.1\r\nHost: h\r\n\r\n", tls).unwrap();
        let want = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
        assert_eq!(given(false), want(&[("REQUEST_SCHEME", "http"), ("H", "[]"), ("HTTP_HOST", "h")]));
        assert_eq!(given(true), want(&[("REQUEST_SCHEME", "https"), ("HTTPS", "on"), ("H", "[on]"), ("HTTP_HOST", "h")]));
    }

    #[test]
    fn a_fastcgi_server_gets_a_repeated_header_once_with_all_its_values() {
        let long = "l".repeat(5000);
        let asked = format!("GET / HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 1.1.1.1\r\nCookie: a\r\nAuthorization: Basic x\r\nX_A.b: 1\r\nx-forwarded-for:  2.2.2.2 \r\nCOOKIE: b\r\nX-a.B: 2\r\nX-Long: {long}\r\nX-Tab: \ta\r\nX_Forwarded_For: 3\r\n\r\n");
        let lines = "underscores_in_headers on; ignore_invalid_headers off;";
        let http = "fastcgi_param F $http_x_forwarded_for; fastcgi_param C $http_cookie; fastcgi_param HTTP_X_TAB t;";
        let want = [
            ("F", "1.1.1.1, 2.2.2.2, 3"), ("C", "a; b"), ("HTTP_X_TAB", "t"), ("HTTP_HOST", "h"), ("HTTP_X_FORWARDED_FOR", "1.1.1.1, 2.2.2.2, 3"), ("HTTP_COOKIE", "a; b"), ("HTTP_AUTHORIZATION", "Basic x"), ("HTTP_X_A.B", "1, 2"), ("HTTP_X_LONG", long.as_str()),
        ].map(|(n, v)| (n.to_string(), v.to_string()));
        let config = built(&RECORDS.replace("server_name n;", &format!("server_name n; {lines}")).replace("LINES", http));
        assert_eq!(params_of(&config, &asked, false).unwrap(), want);
        assert!(!taken(&RECORDS.replace("LINES", http), &asked));
    }

    #[test]
    fn only_a_plain_fastcgi_answer_that_has_ended_is_short() {
        let config = built(&RECORDS.replace("LINES", ""));
        let whole = told(SCRIPT);
        let cut = [record(6, &SCRIPT.as_bytes()[..9]), record(6, b""), record(6, &SCRIPT.as_bytes()[9..]), record(3, &[0, 0, 0, 1, 0, 0, 0, 0])].concat();
        for answer in [&whole, &cut, &told(&SCRIPT.replace("X-One", "Content-Length: 2\r\nX-One"))] {
            let mut to = Vec::new();
            let made = records(&config).answered(answer, &mut to).unwrap();
            assert_eq!((made.rest, made.body), (answer.len(), 2));
            assert_eq!(made.length, answer.len() - answer.windows(6).position(|w| w == b"\r\n\r\nok").unwrap() - 4);
            let got = String::from_utf8(to).unwrap();
            assert!(got.ends_with(" GMT\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: keep-alive\r\nX-One: 1\r\nCache-Control: no-cache\r\nx-one: 2\r\n\r\nok"), "{got}");
        }
        for (from, to) in [
            ("X-One", "X-Accel-Expires"), ("X-One", "X-Pad"), ("X-One", "Date"), ("X-One", "Server"), ("X-One", "Connection"), ("X-One", "Transfer-Encoding"), ("X-One", "X_One"), ("X-One: 1", "X-One"), ("X-One: 1", "X-One: \u{e9}"), ("X-One: 1\r", "X-One: 1"),
            ("X-One: 1", "Content-Length: 3"), ("X-One: 1", "Content-Length: 02"), ("X-One: 1", "Cache-Control: a"), ("X-One: 1", "ETag: a\r\nETag: b"), ("X-One: 1", "Location: /a"), ("X-One: 1", "Location: a\r\nLocation: b"), ("text/html", ""), ("\r\n\r\nok", ""),
            ("X-One: 1", "Status: 4"), ("X-One: 1", "Status: abc"), ("X-One: 1", "Status: 100"), ("X-One: 1", "Status: 206"), ("X-One: 1", "Status: 416"), ("X-One: 1", "Status: 444"), ("X-One: 1", "Status: 499"), ("X-One: 1", "Status: 600"), ("X-One: 1", "Status: 204"), ("X-One: 1", "Status: 304"),
        ] {
            assert_eq!(records(&config).answered(&told(&SCRIPT.replacen(from, to, 1)), &mut Vec::new()).map(|m| m.rest), None, "{to}");
        }
        for answer in [&whole[..9], &[&whole[..], b"x"].concat(), &[record(7, b"x"), whole.clone()].concat(), &[&[2], &whole[1..]].concat(), b""] {
            assert!(records(&config).answered(answer, &mut Vec::new()).is_none());
        }
        for (lines, answer) in [("fastcgi_buffer_size 64;", &whole), ("fastcgi_buffer_size 512; fastcgi_buffers 3 512; fastcgi_busy_buffers_size 512;", &told(&SCRIPT.replace("ok", &"o".repeat(1600)))), ("chunked_transfer_encoding off;", &whole[..whole.len() - 16].to_vec())] {
            let tight = built(&RECORDS.replace("LINES", lines));
            assert!(records(&tight).answered(answer, &mut Vec::new()).is_none(), "{lines}");
            assert!(records(&config).answered(answer, &mut Vec::new()).is_some(), "{lines}");
        }
    }

    #[test]
    fn a_fastcgi_answer_with_any_plain_header_or_status_is_short() {
        let config = built(&RECORDS.replace("LINES", "server_tokens off;"));
        for (answer, line, rest) in [
            ("Status: 404 Gone Away\r\nContent-Type: a/b\r\n\r\nno", "404 Gone Away", "Content-Type: a/b\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nno"),
            ("Set-Cookie: a=1\r\nstatus: 503\r\nSet-Cookie:  b=2 \r\n\r\nno", "503 Service Temporarily Unavailable", "Content-Length: 2\r\nConnection: keep-alive\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nno"),
            ("Location: http://a/b\r\n\r\n", "302 Moved Temporarily", "Content-Length: 0\r\nConnection: keep-alive\r\nLocation: http://a/b\r\n\r\n"),
            ("Location: a\r\nStatus: 201\r\n\r\n", "201 Created", "Content-Length: 0\r\nConnection: keep-alive\r\nLocation: a\r\n\r\n"),
            ("Status: 299\r\nExpires: 0\r\nPragma: no-cache\r\nETag: \"e\"\r\nVary: *\r\n\r\n", "299 ", "Content-Length: 0\r\nConnection: keep-alive\r\nExpires: 0\r\nPragma: no-cache\r\nETag: \"e\"\r\nVary: *\r\n\r\n"),
            ("\r\nok", "200 OK", "Content-Length: 2\r\nConnection: keep-alive\r\n\r\nok"),
            ("Status: 204\r\nX-A: 1\r\n\r\n", "204 No Content", "Connection: keep-alive\r\nX-A: 1\r\n\r\n"),
        ] {
            let mut to = Vec::new();
            let made = records(&config).answered(&told(answer), &mut to).unwrap();
            let got = String::from_utf8(to).unwrap();
            assert!(made.more.is_none() && line.starts_with(&made.status.to_string()) && got.starts_with(&format!("HTTP/1.1 {line}\r\nServer: twinx\r\nDate: ")) && got.ends_with(&format!(" GMT\r\n{rest}")), "{got}");
        }
        let moved = told("Location: /a\r\n\r\n");
        assert!(records(&built(&RECORDS.replace("LINES", "absolute_redirect off;"))).answered(&moved, &mut Vec::new()).is_some());
    }

    #[test]
    fn a_fastcgi_answer_that_goes_on_is_short_from_the_end_of_its_head() {
        let config = built(&RECORDS.replace("LINES", ""));
        let whole = told(SCRIPT);
        let head = SCRIPT.len() - 2;
        for (cut, body, over, owed) in [(8 + head, 0, false, true), (8 + head + 1, 1, false, true), (whole.len() - 16, 2, false, false), (whole.len() - 1, 2, false, false), (whole.len(), 2, true, false)] {
            let mut to = Vec::new();
            let made = records(&config).answered(&whole[..cut], &mut to).unwrap();
            assert_eq!((made.body, made.length, made.more.is_none()), (body, cut - 8 - head, over), "{cut}");
            assert_eq!(made.more.as_ref().is_some_and(|m| m.came.owed != (0, 0)), owed, "{cut}");
            assert_eq!(String::from_utf8(to).unwrap().contains("Transfer-Encoding: chunked\r\nConnection"), !over);
        }
        assert!(records(&config).answered(&whole[..8 + head - 1], &mut Vec::new()).is_none());
    }

    #[test]
    fn a_fastcgi_server_is_asked_once_whatever_the_answer() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = backend.local_addr().unwrap();
            let log = std::env::temp_dir().join(format!("twinx-short-fastcgi-{}", std::process::id()));
            let http = RECORDS.replace("LINES", &format!("fastcgi_param A b; access_log {} f;", log.display())).replace("127.0.0.1:9", &up.to_string());
            let line = "$status $body_bytes_sent $bytes_sent $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received";
            let config = Arc::new(built(&format!("log_format f '{line}'; {http}")));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let stream = listener.accept().await.unwrap().0;
            let _task = crate::clock::spawn_local(serving(config.clone(), stream.into(), false, (address(), address(), (address(), 0)), Busy::new()));
            let (mut other, mut shorts, mut first) = (None, Vec::new(), None);
            let whole = told(SCRIPT);
            for pieces in [vec![&whole[..]], vec![&whole], vec![&whole[..30], &whole[30..]], vec![&whole[..whole.len() - 16], &whole[whole.len() - 16..]], vec![&told(&SCRIPT.replace("X-One", "X-Pad"))], vec![&whole]] {
                client.write_all(ASKED.as_bytes()).await.unwrap();
                if other.is_none() { other = Some(backend.accept().await.unwrap().0); }
                let other = other.as_mut().unwrap();
                let mut asked = Vec::new();
                while !asked.ends_with(&record(5, &[])) { assert!(other.read_buf(&mut asked).await.unwrap() > 0); }
                assert_eq!(first.get_or_insert_with(|| asked.clone()), &asked);
                for piece in pieces {
                    other.write_all(piece).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let mut got = Vec::new();
                while !got.ends_with(b"\r\n\r\nok") && !got.ends_with(b"\r\n0\r\n\r\n") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                assert!(other.try_read(&mut [0; 9]).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock));
                shorts.push(PASSED.replace((0, 0)));
            }
            assert_eq!(shorts, [(0, 0), (1, 0), (0, 1), (1, 0), (0, 1), (1, 0)]);
            let logged = std::fs::read_to_string(&log).unwrap();
            std::fs::remove_file(&log).unwrap();
            let logged: Vec<_> = logged.lines().collect();
            let end = format!(" {up} 200 {} {} {}", whole.len() - whole.windows(6).position(|w| w == b"\r\n\r\nok").unwrap() - 4, first.unwrap().len(), whole.len());
            assert!(logged.len() >= 5 && logged[0].starts_with("200 2 ") && logged[0].ends_with(&end), "{logged:?}");
            assert_eq!(logged[1], logged[0]);
        });
    }

    async fn framed_answer(client: &mut TcpStream) -> String {
        let (mut got, mut at, mut data) = (Vec::new(), 0, Vec::new());
        loop {
            while got.len() < at + 9 || got.len() < at + 9 + u32::from_be_bytes([0, got[at], got[at + 1], got[at + 2]]) as usize { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
            let end = at + 9 + u32::from_be_bytes([0, got[at], got[at + 1], got[at + 2]]) as usize;
            let (kind, flags, stream) = (got[at + 3], got[at + 4], got[at + 8]);
            if kind == 0 { data.extend_from_slice(&got[at + 9..end]); }
            if kind < 2 && stream == 1 && flags & 1 != 0 { return String::from_utf8(data).unwrap() }
            at = end;
        }
    }

    async fn plain_answer(client: &mut TcpStream) -> String {
        let mut got = Vec::new();
        loop {
            assert!(client.read_buf(&mut got).await.unwrap() > 0);
            let text = String::from_utf8(got.clone()).unwrap();
            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
            let length = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse::<usize>().unwrap();
            if body.len() == length { return text.lines().filter(|l| !l.starts_with("Date: ")).collect::<Vec<_>>().join("\n") }
        }
    }

    #[test]
    fn a_uri_in_proxy_pass_is_put_in_place_of_the_location_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-uri-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let clients = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = listener.local_addr().unwrap();
            let asked: Rc<RefCell<Vec<String>>> = Rc::default();
            let told = asked.clone();
            let _backend = crate::clock::spawn_local(async move {
                loop {
                    let (mut conn, told) = (listener.accept().await.unwrap().0, told.clone());
                    crate::clock::spawn_local(async move {
                        let mut got = Vec::new();
                        while conn.read_buf(&mut got).await.is_ok_and(|n| n > 0) {
                            if !got.ends_with(b"\r\n\r\n") { continue }
                            let text = String::from_utf8(std::mem::take(&mut got)).unwrap();
                            let uri = text.split_once("X-Uri: ").unwrap().1.split_once("\r\n").unwrap().0;
                            let answer = if text.contains("moved") { ANSWER.replace("200 OK", "302 Found").replace("X-One: 1", &format!("Location: http://b{uri}to")) }
                                else if text.contains("refreshed") { ANSWER.replace("X-One: 1", &format!("Refresh: 5; url=http://b{uri}to")) }
                                else { ANSWER.to_string() };
                            told.borrow_mut().push(text);
                            conn.write_all(answer.as_bytes()).await.unwrap();
                        }
                    });
                }
            });
            let line = "$remote_addr $server_name $server_protocol $request $uri $status $body_bytes_sent $bytes_sent $request_length $upstream_addr $upstream_status $upstream_response_length $upstream_bytes_sent $upstream_bytes_received";
            for (location, uri) in [("/", "/"), ("/", "/app"), ("/", "/app/"), ("/x/", "/"), ("/x/", "/app/"), ("/x/", "/app"), ("/a/longer/one/", "/y"), ("/x", "/a-much/longer_one/"), ("= /x", "/app/z"), ("^~ /x/", "/v1.0/")] {
                let (exact, prefix) = (location.starts_with('='), location.rsplit(' ').next().unwrap());
                let paths = ["", "?", "?q=%20/a", "a", "a/b?x=1&y=/z", "a?", "a%20b?c", "%7Ea", "/a", "a//b", "b/../a", "moved", "refreshed", "a"].iter().map(|rest| format!("{prefix}{rest}"));
                let paths: Vec<String> = paths.chain(prefix.strip_suffix('/').filter(|p| !p.is_empty()).map(String::from)).collect();
                for framed in [false, true] {
                    let mut all = Vec::new();
                    for name in ["usual", "short"] {
                        let log = dir.join(name);
                        let _ = std::fs::remove_file(&log);
                        let also = if name == "usual" { "allow all;" } else { "" };
                        let http = format!("log_format l '{line}'; upstream b {{ server {up}; keepalive 2; }} server {{ server_name s.t; http2 on; root {}; error_log /dev/null; access_log {} l; location {location} {{ proxy_set_header X-Uri {uri}; proxy_pass http://b{uri}; {also} }} }}", dir.display(), log.display());
                        let config = Arc::new(built(&http));
                        assert_eq!(config.servers[0].locations[0].level.short.is_some(), name == "short", "{location} {uri}");
                        let (mut kept, mut seen) = (None, Vec::new());
                        for (at, path) in paths.iter().enumerate() {
                            let said = format!("{name} {location} {uri} {path} {framed}");
                            if framed || kept.is_none() {
                                let client = TcpStream::connect(clients.local_addr().unwrap()).await.unwrap();
                                let server = clients.accept().await.unwrap().0;
                                crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
                                kept = Some(client);
                            }
                            let client = kept.as_mut().unwrap();
                            PASSED.set((0, 0));
                            let before = asked.borrow().len();
                            let got = if framed {
                                let fields = [(":method", "GET"), (":scheme", "http"), (":path", path), (":authority", "s.t"), ("user-agent", "me")];
                                client.write_all(&[crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0], &headers_frame(&fields)].concat()).await.unwrap();
                                framed_answer(client).await
                            } else {
                                client.write_all(format!("GET {path} HTTP/1.1\r\nHost: s.t\r\nUser-Agent: me\r\n\r\n").as_bytes()).await.unwrap();
                                plain_answer(client).await
                            };
                            let sent = asked.borrow()[before..].to_vec();
                            let (bare, args) = path.split_at(path.find('?').unwrap_or(path.len()));
                            let plain = !["%", "//", ".."].iter().any(|odd| bare.contains(odd)) && if exact { bare == prefix } else { bare.starts_with(prefix) };
                            let odd = bare.ends_with("moved") || bare.ends_with("refreshed");
                            let want = if name == "usual" || at == 0 || !plain { (0, 0) } else if odd { (0, 1) } else { (1, 0) };
                            assert_eq!(PASSED.get(), want, "{said}");
                            if plain {
                                let args = if args == "?" { "" } else { args };
                                assert_eq!(sent.len(), 1, "{said}");
                                assert!(sent[0].starts_with(&format!("GET {uri}{}{args} HTTP/1.1\r\n", &bare[prefix.len()..])), "{said} {sent:?}");
                                if odd && !framed { assert!(got.contains(&format!("{prefix}to\n")) && !got.contains("//b"), "{said} {got}"); }
                            }
                            seen.push((path.clone(), sent, got));
                        }
                        while std::fs::read_to_string(&log).unwrap_or_default().lines().count() < paths.len() { tokio::time::sleep(Duration::from_millis(1)).await; }
                        all.push((seen, std::fs::read_to_string(&log).unwrap()));
                    }
                    assert_eq!(all[1], all[0], "{location} {uri} {framed}");
                }
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_gzip_leaves_alone_is_answered_and_logged_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-gzip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for at in ["dir", "pic"] { std::fs::create_dir_all(dir.join(at)).unwrap(); }
        for (name, len) in [("p.jpg", 2000), ("pic/i.jpg", 1500), ("a.css", 2000), ("s.css", 5), ("h.html", 2000), ("dir/index.html", 1000), ("c.txt", 2000), ("x.odd", 2000), ("plain", 2000), ("big.jpg", 40000), ("p.jpg.gz", 30)] {
            std::fs::write(dir.join(name), (0..len).map(|n| b'a' + (n % 7) as u8).collect::<Vec<_>>()).unwrap();
            std::fs::File::options().write(true).open(dir.join(name)).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000)).unwrap();
        }
        let types = "types { image/jpeg jpg; text/css css; text/html html; 'text/plain; charset=utf-8' txt; 'application/x-odd; charset=utf-8' odd; } default_type application/octet-stream;";
        let line = "$request $uri $status $body_bytes_sent $bytes_sent $gzip_ratio $request_length";
        let some = "gzip on; gzip_types text/css text/plain;";
        let tried = |fallback: &str| format!("{some} gzip_vary on; try_files $uri $uri/ {fallback};");
        let cases: Vec<(String, &[&str], bool)> = vec![
            ("gzip on;".into(), &["html"], true), (some.into(), &["html", "css", "txt"], true), (format!("{some} gzip_vary on;"), &["html", "css", "txt"], true),
            (format!("{some} gzip_min_length 1; etag off; sendfile on;"), &["html", "css", "txt"], true), ("gzip on; gzip_vary on; gzip_types application/x-odd application/octet-stream;".into(), &["html", "odd", ""], true),
            ("gzip on; gzip_types *; gzip_vary on;".into(), &["html", "css", "txt", "jpg", "odd", ""], true), (format!("{some} open_file_cache max=9;"), &["html", "css", "txt"], true),
            (tried("=404"), &["html", "css", "txt"], true), (tried("/p.jpg"), &["html", "css", "txt"], true), (tried("/h.html"), &["html", "css", "txt"], true), (format!("open_file_cache max=9; {}", tried("/h.html")), &["html", "css", "txt"], true),
            (format!("{some} gzip_vary on; gzip_static on;"), &[], false),
        ];
        let date = "Sun, 09 Sep 2001 01:46:40 GMT";
        let asks = [("", "", true), ("accept-encoding", "gzip, br", true), ("accept-encoding", "gzip;q=0", true), ("range", "bytes=2-9", true), ("if-modified-since", date, false)];
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (lines, touched, short) in &cases {
                let configs = ["short", "usual"].map(|name| {
                    let also = if name == "usual" { "access_log /dev/null p;" } else { "" };
                    let http = format!("{types} log_format p '$pipe'; log_format l '{line}'; server {{ http2 on; root {0}; error_log /dev/null; access_log {0}/{name}.log l; {also} index index.html i.jpg; location / {{ {lines} }} }}", dir.display());
                    let config = Arc::new(built(&http));
                    assert_eq!(config.servers[0].locations[0].level.short.is_some(), name == "short" && *short, "{lines}");
                    (name, config)
                });
                for path in ["p.jpg", "a.css", "s.css", "h.html", "c.txt", "x.odd", "plain", "big.jpg", "dir/", "pic/", "none"] {
                    let end = match path {
                        "dir/" => Some("index.html"), "pic/" => Some("i.jpg"),
                        "none" => ["p.jpg", "h.html"].into_iter().find(|name| lines.contains(&format!("/{name};"))),
                        _ => Some(path),
                    };
                    let left_alone = end.is_some_and(|name| !touched.contains(&name.rsplit_once('.').map_or("", |(_, ext)| ext)));
                    for (method, (name, value, plain), framed) in ["GET", "HEAD"].into_iter().flat_map(|m| asks.into_iter().flat_map(move |ask| [(m, ask, false), (m, ask, true)])) {
                        let said = format!("{lines} {method} {path} {name}: {value} {framed}");
                        let fits = path != "big.jpg" || name == "range" || method == "HEAD";
                        let takes = *short && left_alone && plain && fits && !(framed && name == "range");
                        let mut got = Vec::new();
                        if path == "big.jpg" && !left_alone && value == "gzip, br" && method == "GET" {
                            let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                            answered_bytes(&configs[1].1, "GET /big.jpg HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n", (client, listener.accept().await.unwrap().0)).await;
                            std::fs::write(dir.join("usual.log"), "").unwrap();
                        }
                        for (which, config) in &configs {
                            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                            let server = listener.accept().await.unwrap().0;
                            TRIED.set(0);
                            let answer = if framed {
                                let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                                let path = format!("/{path}");
                                let mut fields = vec![(":method", method), (":scheme", "http"), (":path", path.as_str()), (":authority", "a")];
                                if !name.is_empty() { fields.push((name, value)); }
                                client.write_all(&[crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0], &headers_frame(&fields)].concat()).await.unwrap();
                                let frames = answer_over_h2(&mut client, 1).await;
                                drop(client);
                                task.await.unwrap();
                                let head = frames[0].2.iter().map(|(name, value)| format!("{}: {}\r\n", crate::vars::text(name), crate::vars::text(value))).collect::<String>();
                                (head, frames[1..].iter().flat_map(|frame| frame.3.clone()).collect::<Vec<u8>>())
                            } else {
                                let header = if name.is_empty() { String::new() } else { format!("{name}: {value}\r\n") };
                                let all = answered_bytes(config, &format!("{method} /{path} HTTP/1.1\r\nHost: a\r\n{header}\r\n"), (client, server)).await;
                                let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 2;
                                let head = crate::vars::text(&all[..at]).split_inclusive("\r\n").filter(|line| !line.starts_with("Date: ")).collect::<String>();
                                (head, all[at..].to_vec())
                            };
                            assert_eq!(TRIED.take(), (*which == "short" && takes) as u32, "{which} {said}");
                            let log = dir.join(format!("{which}.log"));
                            let logged = std::fs::read_to_string(&log).unwrap();
                            std::fs::write(&log, "").unwrap();
                            assert_eq!(logged.lines().count(), 1, "{which} {said}");
                            got.push((answer, logged));
                        }
                        assert!(got[0] == got[1], "{said}\n{}{}{}{}", got[0].0.0, got[0].1, got[1].0.0, got[1].1);
                        let head = got[0].0.0.to_ascii_lowercase();
                        if *short && left_alone { assert!(!head.contains("vary:") && !head.contains("content-encoding") && !head.contains("w/") && got[0].1.contains(" - "), "{said} {head} {}", got[0].1); }
                        let large = !["s.css"].contains(&path);
                        if *short && end.is_some() && !left_alone && large && plain && name != "range" {
                            assert_eq!(head.contains("vary: accept-encoding"), lines.contains("gzip_vary on"), "{said} {head}");
                            assert_eq!(head.contains("content-encoding: gzip"), value == "gzip, br", "{said} {head}");
                        }
                    }
                }
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const BROWSER: &[(&str, &str)] = &[
        ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "ja,en-US;q=0.9,en;q=0.8"),
        ("cache-control", "max-age=0"),
        ("dnt", "1"),
        ("priority", "u=0, i"),
        ("referer", "https://shop.example.com/products?category=furniture&page=1"),
        ("sec-ch-ua", "\"Chromium\";v=\"140\", \"Not=A?Brand\";v=\"24\", \"Google Chrome\";v=\"140\""),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-user", "?1"),
        ("upgrade-insecure-requests", "1"),
        ("sec-gpc", "1"),
        ("cookie", "session=7d1f0c52a94e4b0c8f3b6a1e2d5c9087; _ga=GA1.1.1482093377.1764547200; _ga_K3V9X2M1QZ=GS2.1.s1766361600$o4$g1$t1766362211$j52$l0$h0; cart=3f9a1c; theme=light"),
    ];

    #[test]
    fn a_file_that_gzip_touches_leaves_before_its_headers_and_is_answered_as_on_the_usual_path() {
        let _busy = super::super::tests::serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-short-leaves-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("assets/dir")).unwrap();
        for name in ["site.css", "S.CSS", "hero.jpg", "page.html", "odd", "dir/index.html"] { std::fs::write(dir.join("assets").join(name), "abcdefg\n".repeat(512)).unwrap(); }
        let types = "types { text/css css; image/jpeg jpg; text/html html; } default_type application/octet-stream;";
        let cases = [
            ("expires 30d; try_files $uri =404;", ["site.css", "S.CSS", "none.css", "page.html"].as_slice(), ["hero.jpg", "odd"].as_slice()),
            ("expires 30d; try_files $uri $uri/ /assets/hero.jpg;", &["site.css", "none.css", "page.html"], &["hero.jpg", "odd", "none"]),
            ("", &["site.css", "S.CSS", "none.css", "page.html", "dir/"], &["hero.jpg", "odd"]),
            ("gzip_types application/octet-stream;", &["odd", "none", "page.html", "dir/"], &["site.css", "hero.jpg"]),
            ("gzip_types *;", &["odd", "site.css", "hero.jpg", "dir/"], &[]),
            ("try_files /assets/hero.jpg $uri =404;", &[], &["site.css", "hero.jpg", "none"]),
            ("gzip off; try_files $uri =404;", &[], &["site.css", "hero.jpg", "page.html"]),
        ];
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            for (lines, leave, stay) in cases {
                let configs = ["short", "usual"].map(|name| {
                    let also = if name == "usual" { "access_log /dev/null p;" } else { "" };
                    let more = if lines.contains("gzip_types") { "" } else { "gzip_types text/css application/javascript;" };
                    Arc::new(built(&format!("{types} log_format p '$pipe'; gzip on; gzip_vary on; gzip_min_length 1024; server {{ http2 on; root {0}; error_log /dev/null; access_log {0}/{name}.log; {also} add_header X-Content-Type-Options nosniff always; location /assets/ {{ {more} {lines} }} }}", dir.display())))
                });
                for (name, left) in leave.iter().map(|name| (name, true)).chain(stay.iter().map(|name| (name, false))) {
                    let (said, path) = (format!("{lines} {name}"), format!("/assets/{name}"));
                    let fields = [&[(":method", "GET"), (":scheme", "http"), (":path", path.as_str()), (":authority", "a")], BROWSER].concat();
                    let read = Cell::new(0);
                    let counted = fields.iter().map(|(name, value)| { read.set(read.get() + 1); (name.as_bytes(), value.as_bytes()) });
                    let size = fields.iter().map(|(name, value)| name.len() + value.len()).sum();
                    assert_eq!(found_h2(&configs[0], address(), (1024, 8192), (counted, size)).is_none(), left, "{said}");
                    assert_eq!(read.get(), if left { 4 } else { fields.len() }, "{said}");
                    let mut got = Vec::new();
                    for (config, which) in configs.iter().zip(["short", "usual"]) {
                        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                        let server = listener.accept().await.unwrap().0;
                        TRIED.set(0);
                        let task = crate::clock::spawn_local(serving(config.clone(), server.into(), false, (address(), address(), (address(), 0)), Busy::new()));
                        client.write_all(&[crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0], &headers_frame(&fields)].concat()).await.unwrap();
                        let frames = answer_over_h2(&mut client, 1).await;
                        drop(client);
                        task.await.unwrap();
                        assert_eq!(TRIED.take() > 0, which == "short" && !left, "{which} {said}");
                        let log = dir.join(format!("{which}.log"));
                        let logged = std::fs::read_to_string(&log).unwrap();
                        std::fs::write(&log, "").unwrap();
                        let untimed = logged.split_once('[').zip(logged.split_once(']')).map(|(before, after)| [before.0, after.1].concat());
                        let head = frames[0].2.iter().filter(|(name, _)| name != b"expires").cloned().collect::<Vec<_>>();
                        got.push((head, frames[1..].iter().flat_map(|frame| frame.3.clone()).collect::<Vec<u8>>(), untimed.unwrap()));
                    }
                    assert!(got[0] == got[1], "{said}\n{got:?}");
                }
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
