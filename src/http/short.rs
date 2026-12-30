use std::io::Write;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use super::*;
use crate::vars::{Part, Var};

const MOST_HEADERS: usize = 64;
const MOST_PEERS: usize = 16;

const WATCHED: &[&str] = &[
    "host", "connection", "user-agent", "referer", "authorization", "range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since",
    "expect", "upgrade", "transfer-encoding", "content-length", "content-range", "proxy-authorization", "keep-alive",
];

const WATCHED_LENGTHS: u64 = {
    let (mut bits, mut i) = (0, 0);
    while i < WATCHED.len() { bits |= length_bit(WATCHED[i].len()); i += 1; }
    bits
};

const NAMED: [bool; 256] = {
    let (mut named, mut c) = ([false; 256], 0);
    while c < 256 { named[c] = (c as u8).is_ascii_alphanumeric() || c as u8 == b'-'; c += 1; }
    named
};

const PASSED_ONCE: &[&str] = &["content-type", "content-length", "last-modified", "etag", "expires", "connection", "keep-alive", "date", "server", "x-pad"];

thread_local! { static ROOM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) } }

#[derive(Debug)]
pub enum Short { Text(Text), Files(Files), Proxy(Direct), Fastcgi(Records) }

#[derive(Debug)]
pub struct Direct { up: Arc<Upstream>, set: Vec<Bit>, own: Vec<String>, own_lengths: u64, hide: Vec<String>, server: &'static [u8], after: Vec<u8> }

#[derive(Debug)]
enum Bit { Text(Vec<u8>), Scheme, Host, Port, Addr, Forwarded }

#[derive(Debug)]
pub struct Records { up: Arc<Upstream>, params: crate::params::Ready, server: &'static [u8], after: Vec<u8> }

pub struct Ahead {
    pub(super) up: Arc<Upstream>,
    pub(super) tag: usize,
    pub(super) at: usize,
    pub(super) conn: Option<Result<Conn, NoAnswer>>,
    pub(super) kept: bool,
    pub(super) waited: bool,
    pub(super) start: Instant,
    pub(super) held: Option<crate::upstream::Held>,
}

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Ahead") }
}

#[derive(Debug)]
pub struct Text {
    code: u16,
    body: usize,
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
    frames: Mutex<(i64, crate::h2::Ready)>,
    streamed: Mutex<(i64, crate::h3::Ready)>,
}

#[derive(Debug)]
pub struct Files {
    base: PathBuf,
    cut: usize,
    once: u64,
    before: Vec<u8>,
    kept: Vec<u8>,
    after: Vec<u8>,
    fields: Option<crate::h2::FileFields>,
    streamed: Option<crate::h3::FileFields>,
}

pub(super) enum Went { Whole, Left(Vec<u8>), File(Vec<u8>, Box<FileBody>), Rest(Vec<u8>, Box<Rest>), More(Box<More>), Ahead(Box<Ahead>) }

pub(crate) struct Size { pub head: usize, pub body: usize }

struct Came { at: usize, owed: crate::fastcgi::Sizes, over: bool, parts: Vec<(usize, usize)> }

struct Told { status: u16, size: Size, at: usize, length: Option<usize> }

pub(super) struct More { head: Vec<u8>, status: u16, content: Vec<u8>, at: usize, length: Option<usize>, conn: Conn, held: (Vec<u8>, crate::fastcgi::Sizes), came: (usize, usize), start: Instant, up: Arc<Upstream>, tag: usize }

const ANSWERED: &[&str] = &["content-type", "content-length", "status", "location", "cache-control", "expires", "pragma"];

pub struct Asked<'a> { head: bool, path: &'a str, dot: bool, host: &'a str, named: &'a [u8], pub target: &'a [u8], version: &'static str, referer: Option<&'a [u8]>, agent: Option<&'a [u8]>, basic: bool, flags: Option<NameFlags>, forwarded: (usize, &'a [u8]) }

impl Asked<'_> {
    fn keeps(&self, name: &[u8]) -> bool { self.flags.is_none_or(|flags| kept(name, flags)) }

    pub(super) fn request(&self, server: &Server, (_, local, peer): (SocketAddr, SocketAddr, (SocketAddr, u64))) -> Request {
        let mut r = unread(server.name.clone(), local, 0);
        r.line = crate::vars::text(&[if self.head { b"HEAD " } else { &b"GET "[..] }, self.target, b" ", self.version.as_bytes()].concat());
        r.headers = vec![("Host".to_string(), crate::vars::text(self.named))].into();
        r.peer.set(peer.0);
        r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
        r
    }

    pub(super) fn log(&self, level: &Level, status: u16, (sent, size): (usize, &Size), (peer, requests, started, length): ((SocketAddr, u64), u64, crate::clock::Stamp, usize), tell: impl Fn(&str, &str)) {
        if level.access_log.is_empty() { return }
        let method = if self.head { "HEAD" } else { "GET" };
        let brief = crate::vars::Brief {
            method, uri: self.path, target: self.target, version: self.version, host: self.host, referer: self.referer, agent: self.agent,
            peer: peer.0, number: peer.1, requests, started, length, status, bytes: sent, body: sent.saturating_sub(size.head),
        };
        level.access_log.iter().for_each(|log| log.write_brief(&brief, &tell));
    }

    pub(crate) fn log_framed(&self, (config, level, short): (&Config, &Level, &Short), addrs: (SocketAddr, SocketAddr, (SocketAddr, u64)), (requests, started, length): (u64, crate::clock::Stamp, usize), size: &Size) {
        self.log(level, short.code(), (size.head + size.body, size), (addrs.2, requests, started, length), |severity, msg| {
            let text = [if self.head { b"HEAD " } else { &b"GET "[..] }, self.target, b" HTTP/1.1\r\nHost: ", self.host.as_bytes(), b"\r\n\r\n"].concat();
            told(config, addrs, (&text, self.version), |r| log_lost(level, r, severity, msg));
        });
    }
}

impl Short {
    pub(super) fn passes(&self) -> bool { matches!(self, Short::Proxy(_) | Short::Fastcgi(_)) }

    pub fn of(level: &Level) -> Option<Short> {
        let plain = level.access_log.iter().all(|log| log.brief()) && level.unguarded && !level.internal && level.limit_except.is_none()
            && !level.gzip && !level.gunzip && level.charset.is_none() && !level.ssi && level.sub_filter.is_empty() && level.addition.iter().all(String::is_empty)
            && level.expires.is_none() && level.add_trailer.is_empty() && level.userid.enable == crate::userid::Enable::Off && level.post_action.is_none()
            && level.limit_rate.0.is_empty() && level.early_hints.is_empty() && level.try_files.is_none() && level.slice == 0
            && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero();
        if !plain { return None }
        if level.fastcgi.is_some() { return Records::of(level).map(Short::Fastcgi) }
        if level.proxy.is_some() { return Direct::of(level).map(Short::Proxy) }
        if level.script.is_empty() { Files::of(level).map(Short::Files) } else { Text::of(level).map(Short::Text) }
    }

    pub(super) async fn send(&self, level: &Level, asked: &Asked<'_>, stream: &mut Stream) -> Option<(Went, Size)> {
        std::future::poll_fn(|cx| Poll::Ready(match self {
            Short::Text(text) => text.write(stream, cx),
            Short::Files(files) => files.write(level, asked, stream, cx),
            Short::Proxy(_) | Short::Fastcgi(_) => None,
        })).await
    }

    pub(crate) fn frames(&self, level: &Level, asked: &Asked<'_>, out: &mut Vec<u8>, to: &crate::h2::Within) -> Option<Size> {
        match self {
            Short::Text(text) => text.frames(out, to),
            Short::Files(files) => files.frames(level, asked, out, to),
            Short::Proxy(_) | Short::Fastcgi(_) => None,
        }
    }

    pub(crate) fn streamed(&self, level: &Level, asked: &Asked<'_>, most: u64) -> Option<(crate::h3::Ready, Size)> {
        match self {
            Short::Text(text) => Some(text.streamed()),
            Short::Files(files) => files.streamed(level, asked, most),
            Short::Proxy(_) | Short::Fastcgi(_) => None,
        }
    }

    pub(super) fn code(&self) -> u16 { match self { Short::Text(text) => text.code, _ => 200 } }

    pub(super) fn counts_unsent(&self) -> bool { matches!(self, Short::Text(_)) }
}

fn started(level: &Level, code: u16) -> String {
    format!("HTTP/1.1 {code} {}\r\n{}", reason(code), server_line(level))
}

fn server_line(level: &Level) -> &'static str { if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" } }

fn kept_alive(level: &Level) -> String {
    level.keepalive_header.map_or_else(|| "Connection: keep-alive\r\n".into(), |t| format!("Connection: keep-alive\r\nKeep-Alive: timeout={t}\r\n"))
}

fn added(level: &Level, code: u16) -> Option<String> {
    let mut lines = String::new();
    for (name, value, always, _) in &level.add_header {
        let value = value.fixed()?;
        if (*always || ADDED.contains(&code)) && !value.is_empty() { lines += &format!("{name}: {value}\r\n"); }
    }
    Some(lines + "\r\n")
}

fn put(stream: &mut Stream, cx: &mut Context, answer: &[u8]) -> Option<Went> {
    match Pin::new(&mut *stream).poll_write(cx, answer) {
        Poll::Ready(Ok(n)) if n == answer.len() && !stream.buffered() => Some(Went::Whole),
        Poll::Ready(Ok(n)) if n > 0 => Some(Went::Left(answer[n..].to_vec())),
        _ => None,
    }
}

fn over_tls(stream: &Stream) -> Option<bool> {
    match stream { Stream::Tcp(_) => Some(false), Stream::Server(..) => Some(true), _ => None }
}

async fn sealed(stream: &mut Stream, answer: Vec<u8>) -> Went {
    let went = std::future::poll_fn(|cx| Poll::Ready(put(stream, cx, &answer))).await;
    let Some(went) = went else { return Went::Left(answer) };
    recycle(answer);
    went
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
        head += &kept_alive(level);
        head += &added(level, code)?;
        let mut answer = crate::vars::bytes(&head);
        answer.extend(crate::vars::bytes(text));
        Some(Text { code, body: crate::vars::bytes(text).len(), date_at, answer: Mutex::new((i64::MIN, answer)), frames: Mutex::default(), streamed: Mutex::default() })
    }

    fn frames(&self, out: &mut Vec<u8>, to: &crate::h2::Within) -> Option<Size> {
        if self.body > to.window || self.body > to.piece { return None }
        let now = crate::clock::seconds();
        let mut kept = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        let (at, ready) = &mut *kept;
        if *at != now {
            *ready = self.dated(crate::h2::Ready::of);
            *at = now;
        }
        ready.write(out, to.sid).map(|head| Size { head, body: self.body })
    }

    fn streamed(&self) -> (crate::h3::Ready, Size) {
        let now = crate::clock::seconds();
        let mut kept = self.streamed.lock().unwrap_or_else(|e| e.into_inner());
        if kept.0 != now { *kept = (now, self.dated(crate::h3::Ready::of)); }
        (kept.1.clone(), Size { head: kept.1.head, body: self.body })
    }

    fn dated<T>(&self, of: impl FnOnce(&[u8], &[u8]) -> T) -> T {
        let mut answer = self.answer.lock().unwrap_or_else(|e| e.into_inner());
        crate::clock::date_line(|line| answer.1[self.date_at..self.date_at + line.len()].copy_from_slice(line.as_bytes()));
        let (head, body) = answer.1.split_at(answer.1.len() - self.body);
        of(&head[..head.len() - 4], body)
    }

    fn write(&self, stream: &mut Stream, cx: &mut Context) -> Option<(Went, Size)> {
        let now = crate::clock::seconds();
        let mut kept = self.answer.lock().unwrap_or_else(|e| e.into_inner());
        let (at, answer) = &mut *kept;
        if *at != now {
            crate::clock::date_line(|line| answer[self.date_at..self.date_at + line.len()].copy_from_slice(line.as_bytes()));
            *at = now;
        }
        let size = Size { head: answer.len() - self.body, body: self.body };
        if let Stream::Tcp(_) = stream { return Some((put(stream, cx, answer)?, size)) }
        ROOM.with_borrow_mut(|room| {
            room.clear();
            room.extend_from_slice(answer);
        });
        drop(kept);
        ROOM.with_borrow(|room| Some((put(stream, cx, room)?, size)))
    }
}

fn named_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&c| c == b':')?;
    Some((&line[..colon], spaces_off(&line[colon + 1..])))
}

fn kept(name: &[u8], flags: NameFlags) -> bool {
    !flags.ignore_invalid || name.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' && flags.underscores)
}

fn forwarded(name: &[u8]) -> bool {
    const NAME: &[u8] = b"x-forwarded-for";
    name.len() == NAME.len() && name.iter().zip(NAME).all(|(a, b)| a.eq_ignore_ascii_case(b) || *a == b'_' && *b == b'-')
}

fn among(names: &[impl AsRef<[u8]>], name: &[u8]) -> bool {
    names.iter().any(|n| n.as_ref().eq_ignore_ascii_case(name))
}

fn lines(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let end = rest.iter().position(|&c| c == b'\r').filter(|&at| at > 0)?;
        let line = &rest[..end];
        rest = &rest[end + 2..];
        Some(line)
    })
}

fn stop(line: &[u8]) -> Option<usize> {
    let (words, _) = line.as_chunks::<8>();
    for (i, word) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*word);
        let mut low = !(((word & 0x7f7f_7f7f_7f7f_7f7f) + 0x7272_7272_7272_7272) | word) & 0x8080_8080_8080_8080;
        while low != 0 {
            let at = i * 8 + low.trailing_zeros() as usize / 8;
            if matches!(line[at], 0 | b'\r' | b'\n') { return Some(at) }
            low &= low - 1;
        }
    }
    let done = words.len() * 8;
    line[done..].iter().position(|c| matches!(c, 0 | b'\r' | b'\n')).map(|at| done + at)
}

const fn length_bit(length: usize) -> u64 { 1 << if length < 63 { length } else { 63 } }

fn text_on(set: &mut Vec<Bit>, text: &str) {
    let text = crate::vars::bytes(text);
    if let Some(Bit::Text(before)) = set.last_mut() { before.extend(text) } else { set.push(Bit::Text(text)) }
}

impl Direct {
    fn of(level: &Level) -> Option<Direct> {
        let p = level.proxy.as_deref()?;
        let up = &p.upstream;
        let ours = level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && !level.grpc && !level.scgi && !level.uwsgi && !level.proxy_h2 && level.proxy_http_11
            && level.proxy_method.is_none() && level.proxy_set_body.is_none()
            && level.proxy_pass_request_headers && level.proxy_cookie_domain.is_none() && level.proxy_cookie_path.is_none() && level.proxy_cookie_flags.is_none() && level.proxy_pass_header.is_empty() && level.proxy_cache.is_none() && level.proxy_store.is_none()
            && level.proxy_bind.is_none() && level.proxy_limit_rate.0.is_empty() && !level.proxy_force_ranges && !level.proxy_ignore_client_abort && level.proxy_buffering;
        let to = !p.ssl && !p.unix && !p.grpc && p.uri.is_none() && p.url.is_none() && up.keepalive.is_some() && up.plain_turns() && (1..=MOST_PEERS).contains(&up.peers.len());
        if !ours || !to { return None }
        if level.proxy_hide_header.iter().any(|h| h.eq_ignore_ascii_case("content-type")) { return None }
        let host = format!("Host: {}\r\n", ProxyHost::new(p.host.clone(), false, false).host);
        let mut set = Vec::new();
        for (name, value, _) in &level.proxy_set_header {
            if value.fixed() == Some("") { continue }
            if among(PROXY_DROPPED, name.as_bytes()) && !name.eq_ignore_ascii_case("host") { return None }
            text_on(&mut set, &format!("{name}: "));
            for part in &value.0 {
                match part {
                    Part::Text(text) => text_on(&mut set, text),
                    Part::Var(Var::Scheme) => set.push(Bit::Scheme),
                    Part::Var(Var::ServerPort) => set.push(Bit::Port),
                    Part::Var(Var::Host) => set.push(Bit::Host),
                    Part::Var(Var::RemoteAddr) => set.push(Bit::Addr),
                    Part::Var(Var::ProxyAddXForwardedFor) => set.push(Bit::Forwarded),
                    Part::Var(_) => return None,
                }
            }
            text_on(&mut set, "\r\n");
        }
        let named = || level.proxy_set_header.iter().map(|h| h.0.to_ascii_lowercase());
        if !named().any(|name| name == "host") { text_on(&mut set, &host); }
        let own: Vec<String> = ["host", "connection", "te"].map(String::from).into_iter().chain(named()).collect();
        let own_lengths = own.iter().fold(0, |bits, name| bits | length_bit(name.len()));
        Some(Direct { up: up.clone(), set, own, own_lengths, hide: level.proxy_hide_header.clone(), server: server_line(level).as_bytes(), after: kept_alive(level).into() })
    }

    fn asking(&self, (buf, asked, (local, peer, tls)): (&[u8], &Asked, (SocketAddr, SocketAddr, bool)), to: &mut Vec<u8>) -> Option<()> {
        let first = stop(buf)? + 2;
        to.extend_from_slice(&buf[..first]);
        for bit in &self.set {
            match bit {
                Bit::Text(text) => to.extend_from_slice(text),
                Bit::Scheme => to.extend_from_slice(if tls { b"https" } else { b"http" }),
                Bit::Port => { let _ = write!(to, "{}", local.port()); }
                Bit::Host => to.extend_from_slice(asked.host.as_bytes()),
                Bit::Addr => { let _ = write!(to, "{}", peer.ip()); }
                Bit::Forwarded => {
                    if asked.forwarded.0 == 1 { [asked.forwarded.1, b", "].iter().for_each(|p| to.extend_from_slice(p)); }
                    if asked.forwarded.0 > 1 { for (_, value) in lines(buf).skip(1).filter_map(named_line).filter(|h| asked.keeps(h.0) && forwarded(h.0)) { [value, b", "].iter().for_each(|p| to.extend_from_slice(p)); } }
                    let _ = write!(to, "{}", peer.ip());
                }
            }
        }
        let (mut same, mut at) = (first, first);
        while buf.get(at).is_some_and(|&c| c != b'\r') {
            let end = at + stop(&buf[at..])?;
            let line = &buf[at..end];
            let colon = line.iter().position(|&c| c == b':')?;
            let (name, value) = (&line[..colon], &line[colon + 1..]);
            let leaves = self.own_lengths & length_bit(colon) != 0 && among(&self.own, name) || !asked.keeps(name);
            if leaves || !matches!(value, [b' ', from, ..] if *from != b' ' && !value.ends_with(b" ")) {
                to.extend_from_slice(&buf[same..at]);
                if !leaves { [name, b": ", spaces_off(value), b"\r\n"].iter().for_each(|p| to.extend_from_slice(p)); }
                same = end + 2;
            }
            at = end + 2;
        }
        to.extend_from_slice(&buf[same..at]);
        to.extend_from_slice(b"\r\n");
        Some(())
    }

    fn answered(&self, answer: &[u8], to: &mut Vec<u8>) -> Option<(usize, usize)> {
        let head = answer.strip_prefix(b"HTTP/1.1 200 OK\r\n")?;
        let (mut rest, mut seen, mut ctype, mut length) = (head, 0u32, None, None);
        while !rest.starts_with(b"\r\n") {
            let end = rest.iter().position(|c| matches!(c, 0 | b'\r' | b'\n')).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(line).filter(|(n, _)| !n.is_empty() && n.iter().all(|&c| c > b' ' && c != 0x7f && c != b'/'))?;
            let Some(known) = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else {
                let leaves = among(&["transfer-encoding", "location", "refresh"], name) || name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-");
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
        let (ctype, length, body) = (ctype?, length?, rest.len() - 2);
        let whole = std::str::from_utf8(length).ok()?.parse::<usize>().ok()?;
        if whole == 0 || body > whole || length != digits(&mut [0; 20], whole as u64) { return None }
        to.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        to.extend_from_slice(self.server);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        [b"Content-Type: ", ctype, b"\r\nContent-Length: ", length, b"\r\n", &self.after].iter().for_each(|p| to.extend_from_slice(p));
        for (name, value) in lines(head).filter_map(named_line) {
            let known = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name));
            if known.is_none_or(|k| (2..5).contains(&k)) && !among(&self.hide, name) { [name, b": ", value, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p)); }
        }
        to.extend_from_slice(b"\r\n");
        Some((answer.len() - body, whole))
    }

    pub(super) async fn pass(&self, level: &Level, (buf, asked, (local, peer)): (&[u8], &Asked<'_>, (SocketAddr, SocketAddr)), stream: &mut Stream, timer: &mut crate::stream::Timer, begin: impl FnOnce(), stays: impl Fn() -> bool) -> Option<(Went, Size)> {
        let up = &self.up;
        let tls = over_tls(stream)?;
        let i = up.pick(&mut [false; MOST_PEERS][..up.peers.len()])?;
        let (held, addr, tag) = (up.held(i), &up.peers[i].addr, level as *const Level as usize);
        let ahead = |conn: Option<Conn>, held, waited| Some((Went::Ahead(Box::new(Ahead { up: up.clone(), tag, at: i, kept: conn.is_some(), waited, conn: conn.map(Ok), start: crate::clock::tick_instant(), held: Some(held) })), Size { head: 0, body: 0 }));
        begin();
        let mut waited = false;
        let taken = match up.take_for(addr, tag, false) {
            None if up.crowded() => Box::pin(up.take_in_turn(addr, tag, false, &mut waited)).await,
            taken => taken,
        };
        let Some(mut conn) = taken.filter(|c| matches!(c.stream, Stream::Tcp(_))) else {
            return if up.uncounted() && !waited { None } else { ahead(None, held, waited) }
        };
        let mut text = crate::stream::buffer();
        if self.asking((buf, asked, (local, peer, tls)), &mut text).is_none() { return ahead(Some(conn), held, waited) }
        let start = crate::clock::tick_instant();
        let mut failed = None;
        let went = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut conn.stream).poll_write(cx, &text) { Poll::Ready(Ok(n)) => n, Poll::Ready(Err(e)) => { failed = Some(e); 0 } Poll::Pending => 0 })).await;
        let (whole, at, mut answer) = (went == text.len(), Instant::now(), Vec::new());
        let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
        if whole {
            let read = crate::stream::reset_until(timer, || wait.and_then(|t| at.checked_add(t)), crate::stream::lend(&mut conn.stream, &mut answer, level.proxy_buffer_size.min(4096)));
            tokio::select! { biased; () = crate::stream::gone(stream) => {}, () = halted() => {}, read = read => failed = read.and_then(Result::err) }
        }
        text.clear();
        let Some((end, length)) = self.answered(&answer, &mut text).filter(|_| stays()) else {
            recycle(text);
            conn.ahead = Some(Box::new(crate::upstream::Sent { answer, went, start, at, failed }));
            return ahead(Some(conn), held, waited)
        };
        up.done(i, false);
        let size = Size { head: text.len(), body: length };
        if answer.len() - end < length {
            let (first, (count, each)) = (level.proxy_buffer_size, level.proxy_buffers);
            let sizes = Sizes { first, count, size: each, busy: level.proxy_busy_buffers_size.unwrap_or(2 * first.max(each)) };
            let target = crate::vars::text(asked.target);
            let (to, home) = (Some(("http".to_string(), addr.clone(), target)), Some((up.clone(), addr.clone(), tag)));
            let rest = Rest { conn: Some(conn), answer, end, length: Some(length), chunked: false, rate: 0, started: start, wait, keep: true, home, held: Some(held), trailers: None, slot: None, sizes: Ok(sizes), coder: None, part: None, to, store: None, raw: None };
            return Some((Went::Rest(text, Box::new(rest)), size))
        }
        up.put(conn, addr.clone(), tag);
        drop(held);
        if tls {
            text.extend_from_slice(&answer[end..]);
            recycle(answer);
            return Some((sealed(stream, text).await, size))
        }
        let parts = [&text[..], &answer[end..]];
        let sent = std::future::poll_fn(|cx| Poll::Ready(match poll_parts(stream, cx, &parts) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let went = if sent == size.head + size.body { Went::Whole } else { Went::Left(parts.concat().split_off(sent)) };
        recycle(text);
        recycle(answer);
        Some((went, size))
    }
}

impl Records {
    fn of(level: &Level) -> Option<Records> {
        let p = level.fastcgi.as_deref()?;
        let up = &p.upstream;
        let ours = level.proxy.is_none() && level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && level.fastcgi_cache.is_none() && level.fastcgi_store.is_none()
            && level.fastcgi_hide_header.is_empty() && level.fastcgi_pass_header.is_empty() && level.fastcgi_bind.is_none() && level.fastcgi_limit_rate.0.is_empty()
            && !level.fastcgi_force_ranges && !level.fastcgi_ignore_client_abort && level.fastcgi_buffering && !level.fastcgi_intercept_errors && level.chunked;
        let to = !p.unix && p.url.is_none() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !ours || !to { return None }
        let params = crate::params::Ready::of(&level.fastcgi_param, &crate::vars::Files::of(level, ""), level.fastcgi_pass_request_headers, level.fastcgi_keep_conn)?;
        Some(Records { up: up.clone(), params, server: server_line(level).as_bytes(), after: kept_alive(level).into() })
    }

    fn asking(&self, buf: &[u8], (server, asked): (&Server, &Asked<'_>), ((local, peer, texts), tls): (Sides<'_>, bool), to: &mut Vec<u8>) -> Option<()> {
        let mut head = lines(buf);
        let line = head.next()?;
        let mut headers: Vec<(&[u8], &[u8])> = Vec::with_capacity(16);
        for line in head {
            let (name, value) = named_line(line)?;
            if !asked.keeps(name) { continue }
            if !name.is_ascii() || headers.iter().any(|h| crate::params::same_name(h.0, name)) { return None }
            headers.push((name, value));
        }
        self.params.write(&crate::params::Line { path: asked.path, target: asked.target, line, host: asked.host, server_name: &server.name, headers, local, peer, texts, tls }, to)
    }

    fn content(answer: &[u8], to: &mut Vec<u8>) -> Option<Came> {
        let mut came = Came { at: 0, owed: (0, 0), over: false, parts: Vec::new() };
        while came.owed == (0, 0) {
            let rest = &answer[came.at..];
            let record = crate::fastcgi::next(rest).ok()?;
            if let Some((len, pad)) = crate::fastcgi::stdout(rest) {
                let end = 8 + len.min(rest.len() - 8);
                let next = end + pad.min(rest.len() - end);
                came.parts.push((to.len(), came.at + 8));
                to.extend_from_slice(&rest[8..end]);
                came.owed = (len + 8 - end, pad + end - next);
                came.at += next;
                continue
            }
            if rest.get(1) == Some(&crate::fastcgi::STDERR) { return None }
            let Some((_, _, total)) = record else { break };
            if total != rest.len() { return None }
            came.at += total;
            came.over = true;
            break
        }
        Some(came)
    }

    fn answered(&self, level: &Level, head: &[u8], over: bool, to: &mut Vec<u8>) -> Option<Told> {
        let (mut rest, mut seen, mut ctype, mut length, mut status, mut moved) = (head, 0u32, None, None, None, false);
        while !rest.starts_with(b"\r\n") {
            let end = rest.iter().position(|c| !(b' '..=b'~').contains(c)).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(line).filter(|(n, _)| !n.is_empty() && n.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'))?;
            let Some(known) = ANSWERED.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else {
                let own = name.len() > 2 && name[..2].eq_ignore_ascii_case(b"x-") && !name.eq_ignore_ascii_case(b"x-pad") && !(name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-"));
                if own || name.eq_ignore_ascii_case(b"set-cookie") { continue }
                return None
            };
            if seen & 1 << known != 0 { return None }
            seen |= 1 << known;
            match known {
                0 => ctype = Some(value).filter(|v| !v.is_empty()).map(Some)?,
                1 => length = Some(value).filter(|v| (1..=15).contains(&v.len()) && v.iter().all(u8::is_ascii_digit)).map(Some)?,
                2 => status = Some(value.get(..3).filter(|v| v.iter().all(u8::is_ascii_digit))?.iter().fold(0, |n, c| n * 10 + u16::from(c - b'0'))),
                3 if value.starts_with(b"/") && level.absolute_redirect => return None,
                3 => moved = true,
                _ => {}
            }
        }
        let (at, body) = (head.len() - rest.len() + 2, rest.len() - 2);
        let status = status.unwrap_or(if moved { 302 } else { 200 });
        if !(200..600).contains(&status) || matches!(status, 204 | 206 | 304 | 408 | 416 | 444 | 494..=499) || at + 8 > level.fastcgi_buffer_size { return None }
        let length = length.map(|l| l.iter().fold(0, |n, c| n * 10 + usize::from(c - b'0')));
        if over && (length.is_some_and(|l| l != body) || body > level.fastcgi_buffers.0 * level.fastcgi_buffers.1) { return None }
        if status == 200 { to.extend_from_slice(b"HTTP/1.1 200 OK\r\n") } else {
            [b"HTTP/1.1 ", digits(&mut [0; 20], status as u64), b" ", reason(status).as_bytes(), b"\r\n"].iter().for_each(|p| to.extend_from_slice(p));
        }
        to.extend_from_slice(self.server);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        if let Some(ctype) = ctype { [b"Content-Type: ", ctype, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p)); }
        match length.or(over.then_some(body)) {
            Some(n) => [b"Content-Length: ", digits(&mut [0; 20], n as u64), b"\r\n"].iter().for_each(|p| to.extend_from_slice(p)),
            None => to.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        }
        to.extend_from_slice(&self.after);
        for (name, value) in lines(&head[..at]).filter_map(named_line) {
            if ANSWERED[..3].iter().any(|n| n.as_bytes().eq_ignore_ascii_case(name)) { continue }
            [name, b": ", value, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p));
        }
        to.extend_from_slice(b"\r\n");
        let size = Size { head: to.len(), body };
        if over { to.extend_from_slice(&head[at..]); }
        Some(Told { status, size, at, length })
    }

    pub(super) async fn pass(&self, level: &Level, (buf, found, ends): (&[u8], (&Server, &Asked<'_>), Sides<'_>), stream: &mut Stream, timer: &mut crate::stream::Timer, begin: impl FnOnce(), stays: impl Fn() -> bool) -> Option<(Went, Size, u16)> {
        let up = &self.up;
        let tls = over_tls(stream)?;
        if !up.uncounted() { return None }
        let mut text = crate::stream::buffer();
        self.asking(buf, found, (ends, tls), &mut text)?;
        let (addr, tag) = (&up.peers[0].addr, level as *const Level as usize);
        let taken = if level.fastcgi_keep_conn { up.take_for(addr, tag, false) } else { None };
        let (held, kept) = (up.held(0), taken.is_some());
        begin();
        let start = crate::clock::tick_instant();
        let ahead = |conn, held| Some((Went::Ahead(Box::new(Ahead { up: up.clone(), tag, at: 0, conn: Some(conn), kept, waited: false, start, held: Some(held) })), Size { head: 0, body: 0 }, 200));
        let mut conn = match taken {
            Some(conn) => conn,
            None => match Box::pin(connect_within(addr, None, level, level.fastcgi_connect_timeout)).await {
                Ok(s) => {
                    if level.fastcgi_socket_keepalive { let _ = socket2::SockRef::from(&s).set_keepalive(true); }
                    Conn::new(Stream::Tcp(s), Instant::now())
                }
                Err(e) => return ahead(Err(e), held),
            },
        };
        let wrote = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut conn.stream).poll_write(cx, &text) { Poll::Ready(n) => n, Poll::Pending => Ok(0) })).await;
        let (went, mut failed) = match wrote { Ok(n) => (n, None), Err(e) => (0, Some(e)) };
        let (whole, at, mut answer) = (went == text.len(), Instant::now(), Vec::new());
        if whole {
            let read = crate::stream::reset_until(timer, || at.checked_add(level.fastcgi_read_timeout), crate::stream::lend(&mut conn.stream, &mut answer, header_room(level.fastcgi_buffer_size, 0, 16384)));
            tokio::select! { biased; () = crate::stream::gone(stream) => {}, () = halted() => {}, n = read => if let Some(Err(e)) = n { failed = Some(e) } }
        }
        text.clear();
        let mut content = crate::stream::buffer();
        let done = Records::content(&answer, &mut content).and_then(|came| self.answered(level, &content, came.over, &mut text).map(|told| (came, told))).filter(|_| stays());
        let Some((came, told)) = done else {
            recycle(content);
            recycle(text);
            conn.ahead = Some(Box::new(crate::upstream::Sent { answer, went, start, at, failed }));
            return ahead(Ok(conn), held)
        };
        if !came.over {
            drop(held);
            let (before, received) = (came_with(told.at, None, &came.parts), answer.len());
            answer.drain(..came.at);
            let more = More { head: text, status: told.status, content, at: told.at, length: told.length, conn, held: (answer, came.owed), came: (before, received - before), start, up: up.clone(), tag };
            return Some((Went::More(Box::new(more)), told.size, told.status))
        }
        recycle(content);
        if level.fastcgi_keep_conn { up.put(conn, addr.clone(), tag) } else { drop(conn) }
        drop(held);
        recycle(answer);
        if tls { return Some((sealed(stream, text).await, told.size, told.status)) }
        let sent = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut *stream).poll_write(cx, &text) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let went = if sent == text.len() { Went::Whole } else { Went::Left(text.split_off(sent)) };
        recycle(text);
        Some((went, told.size, told.status))
    }
}

impl More {
    pub(super) async fn pass(self: Box<Self>, level: &Level, r: &Request, stream: &mut Stream) -> (bool, u16, usize) {
        let More { head, status, content, at, length, conn, held, came: (before, after), start, up, tag } = *self;
        let addr = up.peers[0].addr.clone();
        let url = format!("fastcgi://{}", addr.with_uri(""));
        let raw = Raw { came: Arc::new(std::sync::atomic::AtomicU64::new(after as u64)), before: before as u64, start };
        let home = level.fastcgi_keep_conn.then(|| (up.clone(), addr.clone(), tag));
        let buffers = Some((level.fastcgi_buffer_size, level.fastcgi_buffers.1));
        let stdout = crate::fastcgi::Stdout::new(conn, held, level.fastcgi_read_timeout, (home, stderr_log(level, r, &url)), buffers, (raw.came.clone(), before));
        let rest = Rest { conn: Some(Conn::new(Stream::Fastcgi(stdout), Instant::now())), answer: content, end: at, length, chunked: false, rate: 0, started: crate::clock::tick_instant(), wait: None, keep: false, home: None, held: None, trailers: None, slot: None, sizes: fastcgi_sizes(level, true), coder: None, part: None, to: Some(("fastcgi".into(), addr, String::new())), store: None, raw: Some(raw) };
        let mut resp = Response { status, fastcgi: true, ..Response::default() };
        let ending = |_: &Response, to: &mut Vec<u8>| { to.extend_from_slice(b"0\r\n\r\n"); Vec::new() };
        let (written, (bytes, _), _) = pass(stream, Box::new(rest), &mut resp, (&head, length.is_none()), Pace::new(0, 0, 0), (level, r), (None, ending)).await;
        recycle(head);
        (written && resp.cut.is_none(), resp.status, bytes)
    }
}

impl Files {
    fn of(level: &Level) -> Option<Files> {
        const OWN: &[&str] = &["etag", "last-modified", "accept-ranges", "content-range", "content-encoding"];
        let plain = level.root_vars.is_none() && level.alias_vars.is_none() && level.memcached.is_none() && !level.stub_status && !level.empty_gif && !level.flv && !level.mp4
            && level.gzip_static.is_none() && level.directio.is_none() && level.aio_pool.is_none() && level.max_ranges.is_none()
            && level.disable_symlinks.0 == crate::symlinks::OFF && (level.open_file_cache.is_none() || level.open_file_cache_use.min_uses <= 1)
            && !level.add_header.iter().any(|h| OWN.iter().any(|own| h.0.eq_ignore_ascii_case(own)));
        if !plain { return None }
        let (base, cut) = match &level.alias { Some(alias) => (alias, level.alias_len?), None => (&level.root, 0) };
        let after = format!("Accept-Ranges: bytes\r\n{}", added(level, 200)?);
        Some(Files {
            base: base.clone(), cut, once: if level.sendfile { PIECE / 2 } else { PIECE },
            fields: crate::h2::FileFields::of(started(level, 200).as_bytes(), &crate::vars::bytes(&after)),
            streamed: crate::h3::FileFields::of(started(level, 200).as_bytes(), &crate::vars::bytes(&after)),
            before: started(level, 200).into(), kept: kept_alive(level).into(), after: crate::vars::bytes(&after),
        })
    }

    fn open(&self, level: &Level, asked: &Asked) -> Option<(crate::ofc::Handle, std::fs::Metadata, Option<Arc<[u8]>>, PathBuf)> {
        if asked.path.ends_with('/') { return None }
        let path = twinx_engine::try_files::under(&self.base, asked.path.get(self.cut..)?);
        let (file, meta, body) = match &level.open_file_cache {
            None => kept::open(&path, self.once).map(|found| (crate::ofc::Handle::Shared(found.file), found.meta, found.body)),
            Some(cache) => cache.open_walked(&path, level.open_file_cache_use, crate::clock::seconds() as u64, None, |p| nonblocking(p, None)).map(|(file, meta)| (file, meta, None)),
        }.ok()?;
        meta.is_file().then_some((file, meta, body, path))
    }

    fn frames(&self, level: &Level, asked: &Asked, out: &mut Vec<u8>, to: &crate::h2::Within) -> Option<Size> {
        let fields = self.fields.as_ref()?;
        let (file, meta, kept, _) = self.open(level, asked)?;
        let len = usize::try_from(meta.len()).ok()?;
        if !asked.head && (meta.len() > self.once || len > to.window) { return None }
        let (mtime, from) = (modified(&meta), out.len());
        let ctype = crate::vars::bytes(&content_type(level, exten(asked.path)));
        let etag = level.etag.then(|| format!("\"{mtime:x}-{len:x}\""));
        let head = fields.write(out, to.sid, (&ctype, len, expires::http_date(mtime as i64).as_bytes(), etag.as_deref()), asked.head || len == 0)?;
        let body = if asked.head { 0 } else { len };
        if !crate::h2::data_frames(out, to, body, |part, at| filled(&file, kept.as_deref(), part, at)) { out.truncate(from); return None }
        Some(Size { head, body })
    }

    fn streamed(&self, level: &Level, asked: &Asked, most: u64) -> Option<(crate::h3::Ready, Size)> {
        let fields = self.streamed.as_ref()?;
        let (file, meta, kept, _) = self.open(level, asked)?;
        let len = usize::try_from(meta.len()).ok()?;
        if !asked.head && meta.len() > self.once.min(most) { return None }
        let mtime = modified(&meta);
        let ctype = crate::vars::bytes(&content_type(level, exten(asked.path)));
        let etag = level.etag.then(|| format!("\"{mtime:x}-{len:x}\""));
        let body = if asked.head { 0 } else { len };
        let modified = expires::http_date(mtime as i64);
        let of = (&ctype[..], len, modified.as_bytes(), etag.as_deref());
        let ready = fields.answer(of, body, |part| filled(&file, kept.as_deref(), part, 0))?;
        let head = ready.head;
        Some((ready, Size { head, body }))
    }

    fn write(&self, level: &Level, asked: &Asked, stream: &mut Stream, cx: &mut Context) -> Option<(Went, Size)> {
        let (file, meta, body, path) = self.open(level, asked)?;
        let len = meta.len();
        let plain = matches!(stream, Stream::Tcp(_));
        let large = !asked.head && len > if plain { self.once } else { PIECE };
        if large && plain && !level.sendfile { return None }
        ROOM.with_borrow_mut(|room| {
            room.clear();
            self.head(level, asked.path, &meta, room);
            let size = Size { head: room.len(), body: if asked.head { 0 } else { len as usize } };
            if large { return Some((Went::File(room.clone(), Box::new(FileBody { file, path, start: 0, len, coder: None, directio: 0, keep: Default::default() })), size)) }
            if let Some(body) = body.filter(|_| !asked.head) {
                room.extend_from_slice(&body);
            } else if !asked.head {
                let at = room.len();
                room.resize(at + len as usize, 0);
                file.read_exact_at(&mut room[at..], 0).ok()?;
            }
            Some((put(stream, cx, room)?, size))
        })
    }

    fn head(&self, level: &Level, path: &str, meta: &std::fs::Metadata, out: &mut Vec<u8>) {
        let mtime = modified(meta);
        let ctype = content_type(level, exten(path));
        out.extend_from_slice(&self.before);
        crate::clock::date_line(|line| out.extend_from_slice(line.as_bytes()));
        out.extend_from_slice(b"Content-Type: ");
        if crate::vars::plain(ctype.as_bytes()) { out.extend_from_slice(ctype.as_bytes()) } else { out.extend(crate::vars::bytes(&ctype)) }
        out.extend_from_slice(b"\r\nContent-Length: ");
        out.extend_from_slice(digits(&mut [0; 20], meta.len()));
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.kept);
        out.extend_from_slice(b"Last-Modified: ");
        out.extend_from_slice(expires::http_date(mtime as i64).as_bytes());
        out.extend_from_slice(b"\r\n");
        if level.etag { let _ = write!(out, "ETag: \"{mtime:x}-{:x}\"\r\n", meta.len()); }
        out.extend_from_slice(&self.after);
    }
}

fn filled(file: &std::fs::File, kept: Option<&[u8]>, part: &mut [u8], at: usize) -> bool {
    match kept.and_then(|body| body.get(at..at + part.len())) {
        Some(body) => { part.copy_from_slice(body); true }
        None => file.read_exact_at(part, at as u64).is_ok(),
    }
}

fn modified(meta: &std::fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

pub(super) async fn send_large(stream: &Stream, (head, file): (&[u8], Box<FileBody>), level: &Level, told: impl Fn(&str, &str)) -> (bool, usize) {
    let Stream::Tcp(tcp) = stream else { return (false, 0) };
    let mut pace = Pace::new(0, 0, crate::clock::seconds());
    let (socket, head) = (socket2::SockRef::from(tcp), [head, &[], &[]]);
    if level.tcp_nopush { let _ = socket.set_tcp_cork(true); }
    let sent = tokio::select! {
        biased;
        sent = send_part((tcp, ""), (&head, &[]), &file, &mut pace, (&told, level)) => sent,
        () = crate::stream::closed(tcp) => false,
        () = halted() => false,
    };
    if level.tcp_nopush { let _ = socket.set_tcp_cork(false); }
    (sent, pace.sent)
}

pub(super) async fn send_large_tls(stream: &mut Stream, (head, file): (&[u8], Box<FileBody>), level: &Level, r: &Request) -> (bool, usize) {
    let pace = Pace::new(0, 0, crate::clock::seconds());
    let (written, (sent, _), _) = send_file(stream, file, &Response::default(), (head, false), pace, (r, level), (None, |_, _| Vec::new())).await;
    (written, sent)
}

pub fn told(config: &Config, (listen, local, peer): (SocketAddr, SocketAddr, (SocketAddr, u64)), (buf, version): (&[u8], &str), tell: impl FnOnce(&Request)) {
    if let Some(r) = request(config, (listen, local, peer), (buf, version)) { tell(&r) }
}

pub fn request(config: &Config, (listen, local, peer): (SocketAddr, SocketAddr, (SocketAddr, u64)), (buf, version): (&[u8], &str)) -> Option<Request> {
    let (_, _, mut r) = route(config, &listen, local, &crate::vars::text(buf)).ok()?;
    r.peer.set(peer.0);
    if version != "HTTP/1.1" { r.line = r.line.replace("HTTP/1.1", version); }
    r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
    Some(r)
}

pub fn listens(config: &Config, listen: SocketAddr, tls: bool) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| on.ssl == tls && !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

pub type Sides<'a> = (SocketAddr, SocketAddr, &'a crate::vars::Texts);

pub fn found<'a, 'b>(config: &'a Config, (listen, shaken): (SocketAddr, Option<usize>), buf: &'b [u8]) -> Option<(&'a Server, (&'a Level, &'a Short, Asked<'b>))> {
    let asked = asked(buf, || route::on_address(config, &listen, false)?.name_flags)?;
    let (server, level, short) = placed(config, (listen, false), &asked)?;
    if shaken.is_some_and(|at| server.level.ssl_verify_client > 0 || !config.servers.get(at).is_some_and(|s| std::ptr::eq(s, server))) { return None }
    Some((server, (level, short, asked)))
}

fn answers_itself(config: &Config) -> bool {
    config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.as_deref().is_some_and(|short| !short.passes())))
}

pub fn over_h2(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.proxy_protocol)
        && answers_itself(config)
}

pub fn over_h3(config: &Config, listen: SocketAddr) -> bool {
    route::on_address(config, &listen, true).is_some() && answers_itself(config)
}

pub fn found_h2<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffers: (usize, usize), asked: (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<(&'a Level, &'a Short, Asked<'b>)> {
    let (server, found) = found_fields(config, (listen, false), header_buffers, asked)?;
    http2(config, listen, server).then_some(found)
}

pub fn found_h3<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, asked: (impl Iterator<Item = (&'b [u8], &'b [u8])> + Clone, usize)) -> Option<(&'a Level, &'a Short, Asked<'b>)> {
    let named = asked.0.clone().skip_while(|f| f.0.starts_with(b":")).any(|f| f.0.starts_with(b":"));
    if named { return None }
    found_fields(config, (listen, true), (header_buffer, 0), asked).map(|(_, found)| found)
}

fn found_fields<'a, 'b>(config: &'a Config, on: (SocketAddr, bool), (first, large): (usize, usize), (fields, size): (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<(&'a Server, (&'a Level, &'a Short, Asked<'b>))> {
    if size > first.max(large) { return None }
    let (mut own, mut referer, mut agent, mut basic, mut seen, mut count) = ([None; 4], None, None, false, 0u32, 0);
    for (name, value) in fields {
        count += 1;
        if count > MOST_HEADERS || value.iter().any(|c| matches!(c, 0 | b'\r' | b'\n')) { return None }
        if let Some(name) = name.strip_prefix(b":") {
            let at = [&b"method"[..], b"scheme", b"path", b"authority"].iter().position(|p| *p == name)?;
            if own[at].replace(value).is_some() { return None }
            continue;
        }
        if name.is_empty() || !name.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') || matches!(name, b"te" | b"proxy-connection") { return None }
        match watched(name, &mut seen)? {
            Some(0 | 1) => return None,
            Some(2) => agent = Some(value),
            Some(3) => referer = Some(value),
            Some(4) => basic = is_basic(value),
            _ => {}
        }
    }
    let [Some(method @ (b"GET" | b"HEAD")), Some(b"http" | b"https"), Some(whole), Some(host)] = own else { return None };
    let (path, dot, rest) = target(whole)?;
    if !rest.is_empty() { return None }
    let size = size + 4 * count + 32;
    let version = if on.1 { "HTTP/3.0" } else { "HTTP/2.0" };
    let asked = Asked { head: method == b"HEAD", path, dot, host: plain_host(host)?, named: host, target: whole, version, referer, agent, basic, flags: None, forwarded: (0, &[]) };
    let (server, level, short) = placed(config, on, &asked)?;
    let fits = size <= first.min(server.level.header_buffer) || size <= large.min(server.level.large_header_buffers.1);
    (fits && server.level.ssl_verify_client == 0).then_some((server, (level, short, asked)))
}

fn placed<'a>(config: &'a Config, (listen, quic): (SocketAddr, bool), asked: &Asked) -> Option<(&'a Server, &'a Level, &'a Short)> {
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, quic, Some(asked.host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < MOST_HEADERS { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, asked.path, &steps);
    if at.is_none() || redirect || failed.is_some() { return None }
    let short = level.short.as_deref()?;
    if asked.basic && !level.access_log.is_empty() { return None }
    if regex.is_some() && !matches!(short, Short::Fastcgi(_)) { return None }
    let fits = match short { Short::Text(_) => !asked.head && !asked.dot, Short::Files(_) => true, Short::Proxy(_) | Short::Fastcgi(_) => !asked.head && asked.version == "HTTP/1.1" };
    fits.then_some((server, level, short))
}

fn watched(name: &[u8], seen: &mut u32) -> Option<Option<usize>> {
    if name.len() >= 13 && name[..13].eq_ignore_ascii_case(b"sec-websocket") { return None }
    if WATCHED_LENGTHS & length_bit(name.len()) == 0 { return Some(None) }
    let first = name[0] | 0x20;
    let Some(known) = WATCHED.iter().position(|n| n.len() == name.len() && n.as_bytes()[0] == first && n.as_bytes().eq_ignore_ascii_case(name)) else { return Some(None) };
    if known > 4 || *seen & 1 << known != 0 { return None }
    *seen |= 1 << known;
    Some(Some(known))
}

fn is_basic(value: &[u8]) -> bool { value.get(..5).is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"basic")) }

fn asked(buf: &[u8], flags_for: impl Fn() -> Option<NameFlags>) -> Option<Asked<'_>> {
    let (head, rest) = match buf.strip_prefix(b"GET ") { Some(rest) => (false, rest), None => (true, buf.strip_prefix(b"HEAD ")?) };
    let asked_for = rest;
    let (path, dot, mut rest) = target(rest)?;
    let target = &asked_for[..asked_for.len() - rest.len()];
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut named, mut host, mut referer, mut agent, mut basic, mut flags, mut forwards, mut seen, mut count) = (&[][..], None, None, None, false, None, (0, &[][..]), 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some(Asked { head, path, dot, host: host?, named, target, version: "HTTP/1.1", referer, agent, basic, flags, forwarded: forwards }) }
        let mut colon = rest.iter().position(|&c| !NAMED[c as usize])?;
        if rest[colon] != b':' {
            colon = rest.iter().position(|&c| c == b':' || c <= b' ' || c == 0x7f).filter(|&at| rest[at] == b':')?;
            if flags.is_none() { flags = Some(flags_for()?); }
        }
        if colon == 0 { return None }
        let (name, after) = (&rest[..colon], &rest[colon + 1..]);
        let end = stop(after).filter(|&at| after[at..].starts_with(b"\r\n"))?;
        let value = &after[..end];
        rest = &after[end + 2..];
        count += 1;
        if count > MOST_HEADERS { return None }
        if forwarded(name) && flags.is_none_or(|flags| kept(name, flags)) { forwards = (forwards.0 + 1, spaces_off(value)); }
        let Some(known) = watched(name, &mut seen)? else { continue };
        let value = spaces_off(value);
        match known {
            0 => (named, host) = (value, Some(plain_host(value)?)),
            1 if !value.eq_ignore_ascii_case(b"keep-alive") => return None,
            2 => agent = Some(value),
            3 => referer = Some(value),
            4 => basic = is_basic(value),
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

fn spaces_off(value: &[u8]) -> &[u8] {
    let from = value.iter().position(|&c| c != b' ').unwrap_or(value.len());
    let to = value.iter().rposition(|&c| c != b' ').map_or(from, |at| at + 1);
    &value[from..to]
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
