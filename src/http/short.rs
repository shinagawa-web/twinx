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
pub enum Short { Text(Text), Files(Files), Proxy(Direct) }

#[derive(Debug)]
pub struct Direct { up: Arc<Upstream>, set: Vec<Bit>, own: Vec<String>, own_lengths: u64, hide: Vec<String>, server: &'static [u8], after: Vec<u8> }

#[derive(Debug)]
enum Bit { Text(Vec<u8>), Host, Addr, Forwarded }

#[derive(Debug)]
pub struct Ahead { pub up: Arc<Upstream>, pub tag: usize, pub at: usize, pub conn: Option<Conn>, pub held: Option<crate::upstream::Held> }

#[derive(Debug)]
pub struct Text {
    code: u16,
    body: usize,
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
}

#[derive(Debug)]
pub struct Files {
    base: PathBuf,
    cut: usize,
    once: u64,
    before: Vec<u8>,
    kept: Vec<u8>,
    after: Vec<u8>,
}

pub(super) enum Went { Whole, Left(Vec<u8>), File(Vec<u8>, Box<FileBody>), Rest(Vec<u8>, Box<Rest>), Ahead(Box<Ahead>) }

pub(super) struct Size { pub head: usize, pub body: usize }

pub struct Asked<'a> { head: bool, path: &'a str, dot: bool, host: &'a str, named: &'a [u8], pub line: &'a [u8], referer: Option<&'a [u8]>, agent: Option<&'a [u8]>, basic: bool, flags: Option<NameFlags>, forwarded: (usize, &'a [u8]) }

impl Asked<'_> {
    fn keeps(&self, name: &[u8]) -> bool { self.flags.is_none_or(|flags| kept(name, flags)) }

    pub(super) fn request(&self, server: &Server, (_, local, peer): (SocketAddr, SocketAddr, (SocketAddr, u64))) -> Request {
        let mut r = unread(server.name.clone(), local, 0);
        r.line = crate::vars::text(self.line);
        r.headers = vec![("Host".to_string(), crate::vars::text(self.named))].into();
        r.peer.set(peer.0);
        r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
        r
    }

    pub(super) fn log(&self, level: &Level, status: u16, (sent, size): (usize, &Size), (peer, requests, started, length): ((SocketAddr, u64), u64, crate::clock::Stamp, usize), tell: impl Fn(&str, &str)) {
        if level.access_log.is_empty() { return }
        let method = if self.head { "HEAD" } else { "GET" };
        let brief = crate::vars::Brief {
            method, uri: self.path, target: &self.line[method.len() + 1..self.line.len() - " HTTP/1.1".len()], line: self.line, host: self.host, referer: self.referer, agent: self.agent,
            peer: peer.0, number: peer.1, requests, started, length, status, bytes: sent, body: sent.saturating_sub(size.head),
        };
        level.access_log.iter().for_each(|log| log.write_brief(&brief, &tell));
    }
}

impl Short {
    pub fn of(level: &Level) -> Option<Short> {
        let plain = level.access_log.iter().all(|log| log.brief()) && level.unguarded && !level.internal && level.limit_except.is_none()
            && !level.gzip && !level.gunzip && level.charset.is_none() && !level.ssi && level.sub_filter.is_empty() && level.addition.iter().all(String::is_empty)
            && level.expires.is_none() && level.add_trailer.is_empty() && level.userid.enable == crate::userid::Enable::Off && level.post_action.is_none()
            && level.limit_rate.0.is_empty() && level.early_hints.is_empty() && level.try_files.is_none() && level.slice == 0
            && level.fastcgi.is_none() && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero();
        if !plain { return None }
        if level.proxy.is_some() { return Direct::of(level).map(Short::Proxy) }
        if level.script.is_empty() { Files::of(level).map(Short::Files) } else { Text::of(level).map(Short::Text) }
    }

    pub(super) async fn send(&self, level: &Level, asked: &Asked<'_>, stream: &mut Stream) -> Option<(Went, Size)> {
        let Stream::Tcp(tcp) = stream else { return None };
        std::future::poll_fn(|cx| Poll::Ready(match self {
            Short::Text(text) => text.write(tcp, cx),
            Short::Files(files) => files.write(level, asked, tcp, cx),
            Short::Proxy(_) => None,
        })).await
    }

    pub(super) fn code(&self) -> u16 { match self { Short::Text(text) => text.code, _ => 200 } }

    pub(super) fn counts_unsent(&self) -> bool { matches!(self, Short::Text(_)) }
}

fn started(level: &Level, code: u16) -> String {
    format!("HTTP/1.1 {code} {}\r\n{}", reason(code), if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" })
}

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

fn put(tcp: &mut TcpStream, cx: &mut Context, answer: &[u8]) -> Option<Went> {
    match Pin::new(tcp).poll_write(cx, answer) {
        Poll::Ready(Ok(n)) if n == answer.len() => Some(Went::Whole),
        Poll::Ready(Ok(n)) if n > 0 => Some(Went::Left(answer[n..].to_vec())),
        _ => None,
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
        head += &kept_alive(level);
        head += &added(level, code)?;
        let mut answer = crate::vars::bytes(&head);
        answer.extend(crate::vars::bytes(text));
        Some(Text { code, body: crate::vars::bytes(text).len(), date_at, answer: Mutex::new((i64::MIN, answer)) })
    }

    fn write(&self, tcp: &mut TcpStream, cx: &mut Context) -> Option<(Went, Size)> {
        let now = crate::clock::seconds();
        let mut kept = self.answer.lock().unwrap_or_else(|e| e.into_inner());
        let (at, answer) = &mut *kept;
        if *at != now {
            crate::clock::date_line(|line| answer[self.date_at..self.date_at + line.len()].copy_from_slice(line.as_bytes()));
            *at = now;
        }
        Some((put(tcp, cx, answer)?, Size { head: answer.len() - self.body, body: self.body }))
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
                    Part::Var(Var::Scheme) => text_on(&mut set, "http"),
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
        Some(Direct { up: up.clone(), set, own, own_lengths, hide: level.proxy_hide_header.clone(), server: (if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" }).as_bytes(), after: kept_alive(level).into() })
    }

    fn asking(&self, (buf, asked, peer): (&[u8], &Asked, SocketAddr), to: &mut Vec<u8>) -> Option<()> {
        let first = stop(buf)? + 2;
        to.extend_from_slice(&buf[..first]);
        for bit in &self.set {
            match bit {
                Bit::Text(text) => to.extend_from_slice(text),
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

    pub(super) async fn pass(&self, level: &Level, (buf, asked, peer): (&[u8], &Asked<'_>, SocketAddr), stream: &mut Stream, timer: &mut crate::stream::Timer, begin: impl FnOnce(), stays: impl Fn() -> bool) -> Option<(Went, Size)> {
        let up = &self.up;
        if !matches!(stream, Stream::Tcp(_)) { return None }
        let mut text = crate::stream::buffer();
        self.asking((buf, asked, peer), &mut text)?;
        let i = up.pick(&mut [false; MOST_PEERS][..up.peers.len()])?;
        let (held, addr, tag) = (up.held(i), &up.peers[i].addr, level as *const Level as usize);
        let ahead = |conn, held| Some((Went::Ahead(Box::new(Ahead { up: up.clone(), tag, at: i, conn, held: Some(held) })), Size { head: 0, body: 0 }));
        let Some(mut conn) = up.take_for(addr, tag, false).filter(|c| matches!(c.stream, Stream::Tcp(_))) else {
            recycle(text);
            return if up.uncounted() { None } else { ahead(None, held) }
        };
        begin();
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
            return ahead(Some(conn), held)
        };
        up.done(i, false);
        let size = Size { head: text.len(), body: length };
        if answer.len() - end < length {
            let (first, (count, each)) = (level.proxy_buffer_size, level.proxy_buffers);
            let sizes = Sizes { first, count, size: each, busy: level.proxy_busy_buffers_size.unwrap_or(2 * first.max(each)) };
            let target = crate::vars::text(&asked.line["GET ".len()..asked.line.len() - " HTTP/1.1".len()]);
            let (to, home) = (Some(("http".to_string(), addr.clone(), target)), Some((up.clone(), addr.clone(), tag)));
            let rest = Rest { conn: Some(conn), answer, end, length: Some(length), chunked: false, rate: 0, started: start, wait, keep: true, home, held: Some(held), trailers: None, slot: None, sizes: Ok(sizes), coder: None, part: None, to, store: None, raw: None };
            return Some((Went::Rest(text, Box::new(rest)), size))
        }
        up.put(conn, addr.clone(), tag);
        drop(held);
        let parts = [&text[..], &answer[end..]];
        let sent = std::future::poll_fn(|cx| Poll::Ready(match poll_parts(stream, cx, &parts) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let went = if sent == size.head + size.body { Went::Whole } else { Went::Left(parts.concat().split_off(sent)) };
        recycle(text);
        recycle(answer);
        Some((went, size))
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
            before: started(level, 200).into(), kept: kept_alive(level).into(), after: crate::vars::bytes(&after),
        })
    }

    fn write(&self, level: &Level, asked: &Asked, tcp: &mut TcpStream, cx: &mut Context) -> Option<(Went, Size)> {
        if asked.path.ends_with('/') { return None }
        let path = twinx_engine::try_files::under(&self.base, asked.path.get(self.cut..)?);
        let (file, meta) = match &level.open_file_cache {
            None => nonblocking(&path, None).map(|(file, meta)| (file.into(), meta)),
            Some(cache) => cache.open_walked(&path, level.open_file_cache_use, crate::clock::seconds() as u64, None, |p| nonblocking(p, None)),
        }.ok()?;
        let len = meta.len();
        let large = !asked.head && len > self.once;
        if !meta.is_file() || large && !level.sendfile { return None }
        ROOM.with_borrow_mut(|room| {
            room.clear();
            self.head(level, asked.path, &meta, room);
            let size = Size { head: room.len(), body: if asked.head { 0 } else { len as usize } };
            if large { return Some((Went::File(room.clone(), Box::new(FileBody { file, path, start: 0, len, coder: None, directio: 0 })), size)) }
            if !asked.head {
                let at = room.len();
                room.resize(at + len as usize, 0);
                file.read_exact_at(&mut room[at..], 0).ok()?;
            }
            Some((put(tcp, cx, room)?, size))
        })
    }

    fn head(&self, level: &Level, path: &str, meta: &std::fs::Metadata, out: &mut Vec<u8>) {
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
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

pub fn told(config: &Config, (listen, local, peer): (SocketAddr, SocketAddr, (SocketAddr, u64)), buf: &[u8], tell: impl FnOnce(&Request)) {
    let Ok((_, _, mut r)) = route(config, &listen, local, &crate::vars::text(buf)) else { return };
    r.peer.set(peer.0);
    r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
    tell(&r);
}

pub fn listens(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.ssl && !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

pub fn found<'a, 'b>(config: &'a Config, listen: SocketAddr, buf: &'b [u8]) -> Option<(&'a Server, (&'a Level, &'a Short, Asked<'b>))> {
    let asked = asked(buf, || route::on_address(config, &listen, false)?.name_flags)?;
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, false, Some(asked.host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < MOST_HEADERS { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, asked.path, &steps);
    if at.is_none() || redirect || regex.is_some() || failed.is_some() { return None }
    let short = level.short.as_deref()?;
    if asked.basic && !level.access_log.is_empty() { return None }
    if match short { Short::Text(_) => asked.head || asked.dot, Short::Files(_) => false, Short::Proxy(_) => asked.head } { return None }
    Some((server, (level, short, asked)))
}

fn asked(buf: &[u8], flags_for: impl Fn() -> Option<NameFlags>) -> Option<Asked<'_>> {
    let (head, rest) = match buf.strip_prefix(b"GET ") { Some(rest) => (false, rest), None => (true, buf.strip_prefix(b"HEAD ")?) };
    let (path, dot, mut rest) = target(rest)?;
    let line = &buf[..buf.len() - rest.len() + " HTTP/1.1".len().min(rest.len())];
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut named, mut host, mut referer, mut agent, mut basic, mut flags, mut forwards, mut seen, mut count) = (&[][..], None, None, None, false, None, (0, &[][..]), 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some(Asked { head, path, dot, host: host?, named, line, referer, agent, basic, flags, forwarded: forwards }) }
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
        if name.len() > 4 && name[..4].eq_ignore_ascii_case(b"sec-") {
            if name[4..].len() >= 9 && name[4..13].eq_ignore_ascii_case(b"websocket") { return None }
            continue
        }
        if forwarded(name) && flags.is_none_or(|flags| kept(name, flags)) { forwards = (forwards.0 + 1, spaces_off(value)); }
        if WATCHED_LENGTHS & length_bit(colon) == 0 { continue }
        let first = name[0] | 0x20;
        let Some(known) = WATCHED.iter().position(|n| n.len() == colon && n.as_bytes()[0] == first && n.as_bytes().eq_ignore_ascii_case(name)) else { continue };
        if known > 4 || seen & 1 << known != 0 { return None }
        seen |= 1 << known;
        let value = spaces_off(value);
        match known {
            0 => (named, host) = (value, Some(plain_host(value)?)),
            1 if !value.eq_ignore_ascii_case(b"keep-alive") => return None,
            2 => agent = Some(value),
            3 => referer = Some(value),
            4 => basic = value.get(..5).is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"basic")),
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
        Some(args) => &args[args.iter().position(|c| !(c.is_ascii_alphanumeric() || b"/.-_~=&%+".contains(c)))?..],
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
