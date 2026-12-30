use std::io::Write;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll};

use super::*;
use crate::vars::{Part, Var};

const MOST_HEADERS: usize = 32;
const MOST_LINES: usize = 64;

const NAMES: &[&str] = &[
    "host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cache-control", "pragma",
    "referer", "cookie", "dnt", "priority", "origin", "upgrade-insecure-requests",
];

const WATCHED: &[&str] = &[
    "host", "connection", "user-agent", "referer", "authorization", "range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since",
    "expect", "upgrade", "transfer-encoding", "content-length", "content-range", "proxy-authorization", "keep-alive",
];

const WATCHED_LENGTHS: u64 = {
    let (mut bits, mut i) = (0, 0);
    while i < WATCHED.len() { bits |= length_bit(WATCHED[i].len()); i += 1; }
    bits
};

const PASSED_ONCE: &[&str] = &["content-type", "content-length", "last-modified", "etag", "expires", "connection", "keep-alive", "date", "server", "x-pad"];

thread_local! { static ROOM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) } }

#[derive(Debug)]
pub enum Short { Text(Arc<Text>), Files(Files), Proxy(Direct) }

#[derive(Debug)]
pub struct Direct { up: Arc<Upstream>, set: Vec<Bit>, own: Vec<String>, own_lengths: u64, hide: Vec<String>, server: &'static [u8], after: Vec<u8> }

#[derive(Debug)]
enum Bit { Text(Vec<u8>), Host, Addr, Forwarded }

pub struct Ahead { up: Arc<Upstream>, tag: usize, conn: Conn, pub phase: Phase, _held: crate::upstream::Held }

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Ahead") }
}

pub enum Went { Sent(bool), Ahead(Box<Ahead>) }

#[derive(Debug)]
pub struct Text {
    code: u16,
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
    text_at: usize,
    pub(crate) chunk: usize,
    over_h2: bool,
    over_h3: bool,
    block: Mutex<(i64, (Vec<u8>, Vec<u8>))>,
    streamed: Mutex<(i64, crate::h3::Ready)>,
}

#[derive(Debug)]
pub struct Files {
    base: PathBuf,
    cut: usize,
    most: u64,
    before: Vec<u8>,
    kept: Vec<u8>,
    after: Vec<u8>,
}

pub struct Asked<'a> { head: bool, path: &'a str, dot: bool, host: &'a str, line: &'a [u8], referer: Option<&'a [u8]>, agent: Option<&'a [u8]>, user: bool }

pub struct Size { pub status: u16, pub head: usize, pub body: usize }

pub struct Answered<'a, 'b> { pub level: &'a Level, pub asked: Asked<'b>, pub left: Vec<u8>, pub size: Size }

pub enum Found<'a, 'b> { Answered(Answered<'a, 'b>), Proxied(&'a Level, &'a Direct, &'b str) }

impl Asked<'_> {
    pub fn log(&self, level: &Level, size: &Size, (peer, requests, started, length): ((SocketAddr, u64), u64, crate::clock::Stamp, usize), tell: impl Fn(&str, &str)) {
        if level.access_log.is_empty() { return }
        let method = if self.head { "HEAD" } else { "GET" };
        let brief = crate::vars::Brief {
            method, uri: self.path, target: &self.line[method.len() + 1..self.line.len() - " HTTP/1.1".len()], line: self.line, host: self.host, referer: self.referer, agent: self.agent,
            peer: peer.0, number: peer.1, requests, started, length, status: size.status, bytes: size.head + size.body, body: size.body,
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
        if level.script.is_empty() { Files::of(level).map(Short::Files) } else { Text::of(level).map(Arc::new).map(Short::Text) }
    }

    fn write(&self, level: &Level, asked: &Asked, tcp: &mut TcpStream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        match self {
            Short::Text(text) => text.write(tcp, cx),
            Short::Files(files) => files.write(level, asked, tcp, cx),
            Short::Proxy(_) => None,
        }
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

fn put(tcp: &mut TcpStream, cx: &mut Context, answer: &[u8]) -> Option<Vec<u8>> {
    match Pin::new(tcp).poll_write(cx, answer) {
        Poll::Ready(Ok(n)) if n > 0 => Some(answer[n..].to_vec()),
        _ => None,
    }
}

impl Ahead {
    pub fn taken(self, tag: usize, up: &Arc<Upstream>) -> Option<Conn> {
        (self.tag == tag && Arc::ptr_eq(&self.up, up)).then_some(self.conn)
    }

    pub fn start(&self) -> Option<Instant> {
        self.conn.ahead.as_ref().map(|sent| sent.start)
    }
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

impl Direct {
    fn of(level: &Level) -> Option<Direct> {
        let p = level.proxy.as_deref()?;
        let up = &p.upstream;
        let ours = level.access_log.is_empty() && level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && !level.grpc && !level.scgi && !level.uwsgi && !level.proxy_h2 && level.proxy_http_11
            && level.proxy_method.is_none() && level.proxy_set_body.is_none()
            && level.proxy_pass_request_headers && !level.proxy_hide_header.iter().any(|h| h.eq_ignore_ascii_case("content-type")) && level.proxy_pass_header.is_empty()
            && level.proxy_cookie_domain.is_none() && level.proxy_cookie_path.is_none() && level.proxy_cookie_flags.is_none() && level.proxy_cache.is_none() && level.proxy_store.is_none()
            && level.proxy_bind.is_none() && level.proxy_limit_rate.0.is_empty() && !level.proxy_force_ranges && !level.proxy_ignore_client_abort && level.proxy_buffering;
        let to = !p.ssl && !p.unix && !p.grpc && p.uri.is_none() && p.url.is_none() && up.keepalive.is_some() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !ours || !to { return None }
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
        let named = || level.proxy_set_header.iter().map(|h| h.0.clone());
        if !named().any(|name| name.eq_ignore_ascii_case("host")) { text_on(&mut set, &host); }
        let own: Vec<String> = ["host", "connection", "te"].map(String::from).into_iter().chain(named()).collect();
        let own_lengths = own.iter().fold(0, |bits, name| bits | length_bit(name.len()));
        Some(Direct { up: up.clone(), set, own, own_lengths, hide: level.proxy_hide_header.clone(), server: server_line(level).as_bytes(), after: kept_alive(level).into() })
    }

    fn asking(&self, buf: &[u8], (host, peer): (&str, &SocketAddr), to: &mut Vec<u8>) -> Option<()> {
        let first = stop(buf)? + 2;
        join(to, &[&buf[..first]]);
        for bit in &self.set {
            match bit {
                Bit::Text(text) => join(to, &[text]),
                Bit::Host => join(to, &[host.as_bytes()]),
                Bit::Addr => { let _ = write!(to, "{}", peer.ip()); }
                Bit::Forwarded => {
                    lines(&buf[first..]).filter_map(named_line).filter(|h| forwarded(h.0)).for_each(|(_, value)| join(to, &[value, b", "]));
                    let _ = write!(to, "{}", peer.ip());
                }
            }
        }
        let (mut same, mut at) = (first, first);
        for line in lines(&buf[first..]) {
            let colon = line.iter().position(|&c| c == b':')?;
            let (name, value, after) = (&line[..colon], &line[colon + 1..], at + line.len() + 2);
            let leaves = self.own_lengths & length_bit(colon) != 0 && among(&self.own, name);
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

    fn answered(&self, answer: &[u8], to: &mut Vec<u8>) -> Option<usize> {
        let head = answer.strip_prefix(b"HTTP/1.1 200 OK\r\n")?;
        let (mut rest, mut seen, mut ctype, mut length) = (head, 0u32, None, None);
        while !rest.starts_with(b"\r\n") {
            let end = stop(rest).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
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
        if body == 0 || length != digits(&mut [0; 20], body as u64) { return None }
        join(to, &[b"HTTP/1.1 200 OK\r\n", self.server]);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        join(to, &[b"Content-Type: ", ctype, b"\r\nContent-Length: ", length, b"\r\n", &self.after]);
        for (name, value) in lines(head).filter_map(named_line) {
            let known = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name));
            if known.is_none_or(|k| (2..5).contains(&k)) && !among(&self.hide, name) { join(to, &[name, b": ", value, b"\r\n"]); }
        }
        join(to, &[b"\r\n"]);
        Some(answer.len() - body)
    }

    fn kept(&self, tag: usize) -> Option<Conn> {
        if !self.up.uncounted() { return None }
        self.up.take_for(&self.up.peers[0].addr, tag, false).filter(|c| matches!(c.stream, Stream::Tcp(_)))
    }

    pub fn pass<'f>(&'f self, level: &'f Level, (buf, host, peer): (&[u8], &str, &SocketAddr), stream: &'f mut Stream, stays: impl Fn() -> bool + 'f) -> Option<Pin<Box<dyn Future<Output = Went> + 'f>>> {
        let tag = level as *const Level as usize;
        let conn = self.kept(tag)?;
        let mut text = crate::stream::buffer();
        self.asking(buf, (host, peer), &mut text)?;
        Some(Box::pin(self.passed((conn, tag), level, text, stream, stays)))
    }

    async fn passed(&self, (mut conn, tag): (Conn, usize), level: &Level, mut text: Vec<u8>, stream: &mut Stream, stays: impl Fn() -> bool) -> Went {
        let (up, _busy, mut phase) = (&self.up, Busy::new(), Phase::default());
        let held = up.held(0);
        phase.writing();
        let (start, mut failed) = (crate::clock::tick_instant(), None);
        let went = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut conn.stream).poll_write(cx, &text) {
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(e)) => { failed = Some(e); 0 }
            Poll::Pending => 0,
        })).await;
        let (whole, at, mut answer) = (went == text.len(), Instant::now(), Vec::new());
        let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
        if whole {
            borrow_timer(&mut conn.timer);
            let read = crate::stream::reset_until(&mut conn.timer, || wait.and_then(|t| at.checked_add(t)), crate::stream::lend(&mut conn.stream, &mut answer, level.proxy_buffer_size.min(4096)));
            tokio::select! { biased; () = crate::stream::gone(stream) => {}, () = halted() => {}, read = read => failed = read.and_then(Result::err) }
            lend_timer(&mut conn.timer);
        }
        text.clear();
        let Some(end) = self.answered(&answer, &mut text).filter(|_| stays()) else {
            #[cfg(test)]
            PASSED.set((PASSED.get().0, PASSED.get().1 + 1));
            recycle(text);
            conn.ahead = Some(Box::new(crate::upstream::Sent { answer, went, start, at, failed }));
            return Went::Ahead(Box::new(Ahead { up: up.clone(), tag, conn, phase, _held: held }))
        };
        #[cfg(test)]
        PASSED.set((PASSED.get().0 + 1, PASSED.get().1));
        up.put(conn, up.peers[0].addr.clone(), tag);
        drop(held);
        let parts = [&text[..], &answer[end..]];
        let sent = std::future::poll_fn(|cx| Poll::Ready(match poll_parts(stream, cx, &parts) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let left = if sent == text.len() + answer.len() - end { Vec::new() } else { parts.concat().split_off(sent) };
        recycle(text);
        recycle(answer);
        Went::Sent(left.is_empty() || write_all(stream, &left, send_timeout(level)).await)
    }
}

impl Text {
    fn of(level: &Level) -> Option<Text> {
        const OWN: &[&str] = &["connection", "keep-alive", "transfer-encoding", "server", "date", "content-type", "content-length", "location"];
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
        let over_h2 = level.access_log.is_empty() && level.add_header.iter().all(|(name, value, ..)| {
            name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') && !OWN.iter().any(|n| name.eq_ignore_ascii_case(n))
                && value.fixed().is_some_and(|v| !v.bytes().any(|c| c < b' ' || c == 0x7f))
        });
        let mut answer = crate::vars::bytes(&head);
        let text_at = answer.len();
        answer.extend(crate::vars::bytes(text));
        Some(Text { code, date_at, answer: Mutex::new((i64::MIN, answer)), text_at, chunk: level.http2_chunk_size, over_h2, over_h3: level.access_log.is_empty(), block: Mutex::new((i64::MIN, Default::default())), streamed: Mutex::new((i64::MIN, Default::default())) })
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

    fn write(&self, tcp: &mut TcpStream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        let answer = &self.dated().1;
        Some((put(tcp, cx, answer)?, Size { status: self.code, head: self.text_at, body: answer.len() - self.text_at }))
    }
}

impl Files {
    fn of(level: &Level) -> Option<Files> {
        const OWN: &[&str] = &["accept-ranges", "content-range", "content-encoding"];
        let plain = level.root_vars.is_none() && level.alias_vars.is_none() && level.memcached.is_none() && !level.stub_status && !level.empty_gif && !level.flv && !level.mp4
            && level.gzip_static.is_none() && level.directio.is_none() && level.aio_pool.is_none() && level.max_ranges.is_none()
            && level.disable_symlinks.0 == crate::symlinks::OFF && (level.open_file_cache.is_none() || level.open_file_cache_use.min_uses <= 1)
            && !level.add_header.iter().any(|h| OWN.iter().any(|own| h.0.eq_ignore_ascii_case(own)));
        if !plain { return None }
        let (base, cut) = match &level.alias { Some(alias) => (alias, level.alias_len?), None => (&level.root, 0) };
        let after = format!("Accept-Ranges: bytes\r\n{}", added(level, 200)?);
        Some(Files {
            base: base.clone(), cut, most: if level.sendfile { PIECE / 2 } else { PIECE },
            before: started(level, 200).into(), kept: kept_alive(level).into(), after: crate::vars::bytes(&after),
        })
    }

    fn write(&self, level: &Level, asked: &Asked, tcp: &mut TcpStream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        if asked.path.ends_with('/') { return None }
        let path = twinx_engine::try_files::under(&self.base, asked.path.get(self.cut..)?);
        let (file, meta) = match &level.open_file_cache {
            None => nonblocking(&path, None).map(|(file, meta)| (file.into(), meta)),
            Some(cache) => cache.open_walked(&path, level.open_file_cache_use, crate::clock::seconds() as u64, None, |p| nonblocking(p, None)),
        }.ok()?;
        if !meta.is_file() || !asked.head && meta.len() > self.most { return None }
        ROOM.with_borrow_mut(|room| {
            room.clear();
            self.head(level, asked.path, &meta, room);
            let head = room.len();
            if !asked.head {
                room.resize(head + meta.len() as usize, 0);
                file.read_exact_at(&mut room[head..], 0).ok()?;
            }
            Some((put(tcp, cx, room)?, Size { status: 200, head, body: room.len() - head }))
        })
    }

    fn head(&self, level: &Level, path: &str, meta: &std::fs::Metadata, out: &mut Vec<u8>) {
        let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        out.extend_from_slice(&self.before);
        crate::clock::date_line(|line| out.extend_from_slice(line.as_bytes()));
        out.extend_from_slice(b"Content-Type: ");
        out.extend(crate::vars::bytes(&content_type(level, exten(path))));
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

#[cfg(test)]
thread_local! { static PASSED: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) } }

pub fn answer<'a, 'b>(config: &'a Config, listen: SocketAddr, (header_buffer, buf): (usize, &'b [u8]), stream: &mut Stream, keeps: impl Fn(&Level) -> bool, cx: &mut Context) -> Option<Found<'a, 'b>> {
    let Stream::Tcp(tcp) = stream else { return None };
    let (level, short, asked) = found(config, listen, header_buffer, buf)?;
    if !keeps(level) { return None }
    if let Short::Proxy(direct) = short { return Some(Found::Proxied(level, direct, asked.host)) }
    let (left, size) = short.write(level, &asked, tcp, cx)?;
    Some(Found::Answered(Answered { level, asked, left, size }))
}

pub fn told(config: &Config, (listen, local, peer): (&SocketAddr, &SocketAddr, &(SocketAddr, u64)), buf: &[u8], tell: impl FnOnce(&Request)) {
    let Ok((_, _, mut r)) = route(config, listen, *local, &crate::vars::text(buf)) else { return };
    r.peer.set(peer.0);
    r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
    tell(&r);
}

pub fn listens(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.ssl && !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

fn found<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, buf: &'b [u8]) -> Option<(&'a Level, &'a Short, Asked<'b>)> {
    if !buf.ends_with(b"\r\n\r\n") { return None }
    let asked = asked(buf, || route::on_address(config, &listen, false)?.name_flags)?;
    let (server, level, short) = placed(config, (listen, false), asked.path, asked.host, MOST_LINES)?;
    let fits = |server: &Server| { let (number, size) = server.level.large_header_buffers; number > 0 && buf.len() <= size };
    if buf.len() > header_buffer && !(fits(server) && fits(default_of(config, listen, false))) { return None }
    if !matches!(short, Short::Files(_)) && (asked.head || asked.dot) || asked.user && !level.access_log.is_empty() { return None }
    Some((level, short, asked))
}

fn any_text(config: &Config, socket: (SocketAddr, bool), fits: impl Fn(&Text) -> bool) -> bool {
    config.servers.iter().any(|s| s.sockets.contains(&socket) && s.locations.iter().any(|l| matches!(l.level.short.as_deref(), Some(Short::Text(text)) if fits(text))))
}

pub fn over_h2(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.proxy_protocol) && any_text(config, (listen, false), |text| text.over_h2)
}

pub fn over_h3(config: &Config, listen: SocketAddr) -> bool {
    any_text(config, (listen, true), |text| text.over_h3)
}

pub fn found_h2<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, asked: (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<&'a Arc<Text>> {
    let (server, text) = found_text(config, (listen, false), header_buffer, asked)?;
    (http2(config, listen, server) && text.over_h2).then_some(text)
}

pub fn found_h3<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, asked: (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<&'a Arc<Text>> {
    found_text(config, (listen, true), header_buffer, asked).map(|(_, text)| text).filter(|text| text.over_h3)
}

fn found_text<'a, 'b>(config: &'a Config, socket: (SocketAddr, bool), header_buffer: usize, (fields, size): (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<(&'a Server, &'a Arc<Text>)> {
    let (mut own, mut seen, mut count) = ([None; 4], 0u32, 0);
    for (name, value) in fields {
        count += 1;
        if count > MOST_HEADERS || !value.iter().all(|c| (b' '..=b'~').contains(c)) { return None }
        if let Some(name) = name.strip_prefix(b":") {
            let at = [&b"method"[..], b"scheme", b"path", b"authority"].iter().position(|p| *p == name)?;
            if own[at].replace(value).is_some() { return None }
            continue;
        }
        if own.contains(&None) { return None }
        if name.starts_with(b"sec-") && !name.starts_with(b"sec-websocket") && name.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') { continue }
        let known = NAMES.iter().position(|n| n.as_bytes() == name).filter(|&at| at > 1)?;
        if seen & 1 << known != 0 && name != b"cookie" { return None }
        seen |= 1 << known;
    }
    let [Some(b"GET"), Some(b"http" | b"https"), Some(path), Some(host)] = own else { return None };
    let (path, dot, rest) = target(path)?;
    if dot || !rest.is_empty() { return None }
    let size = size + 4 * count + 32;
    let (server, _, Short::Text(text)) = placed(config, socket, path, plain_host(host)?, MOST_HEADERS)? else { return None };
    (size <= header_buffer.min(server.level.header_buffer) && server.level.ssl_verify_client == 0).then_some((server, text))
}

fn placed<'a>(config: &'a Config, (listen, quic): (SocketAddr, bool), path: &str, host: &str, most: usize) -> Option<(&'a Server, &'a Level, &'a Short)> {
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, quic, Some(host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < most { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, path, &steps);
    if at.is_none() || redirect || regex.is_some() || failed.is_some() { return None }
    Some((server, level, level.short.as_deref()?))
}

fn asked(buf: &[u8], flags_for: impl Fn() -> Option<NameFlags>) -> Option<Asked<'_>> {
    let (head, rest) = match buf.strip_prefix(b"GET ") { Some(rest) => (false, rest), None => (true, buf.strip_prefix(b"HEAD ")?) };
    let (path, dot, mut rest) = target(rest)?;
    let line = &buf[..buf.len() - rest.len() + " HTTP/1.1".len().min(rest.len())];
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut host, mut referer, mut agent, mut seen, mut count) = (None, None, None, 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some(Asked { head, path, dot, host: host?, line, referer, agent, user: seen & 1 << 4 != 0 }) }
        let plain = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
        let mut colon = rest.iter().position(|&c| !plain(c))?;
        if rest[colon] != b':' {
            colon = rest.iter().position(|&c| c == b':' || c <= b' ' || c == 0x7f).filter(|&at| rest[at] == b':')?;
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
        if known > 4 || seen & 1 << known != 0 { return None }
        seen |= 1 << known;
        match known {
            0 => host = Some(plain_host(spaces_off(value))?),
            2 => agent = Some(spaces_off(value)),
            3 => referer = Some(spaces_off(value)),
            1 if !spaces_off(value).eq_ignore_ascii_case(b"keep-alive") => return None,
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

    const ASKED: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    fn built(http: &str) -> Config {
        let http = if http.contains("listen ") { http.to_string() } else { http.replace("server {", "server { listen 80;") };
        crate::conf::build(&crate::config::parse(&format!("events {{ }} http {{ access_log off; {http} }}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()
    }

    fn address() -> SocketAddr {
        "0.0.0.0:80".parse().unwrap()
    }

    fn taken(http: &str, asked: &str) -> bool {
        let config = built(http);
        listens(&config, address()) && found(&config, address(), config.servers[0].level.header_buffer, asked.as_bytes()).is_some()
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
        for returns in ["return 200;", "return 204 x;", "return 302 /x;", "return 404;", "return 444;", "return 200 $uri;", "return 499 x;", "return 497 x;"] {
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
            ("GET / HTTP/1.1", ""), ("GET /a/b_c-d~?a=1&b=%20 HTTP/1.1", ""), ("GET /? HTTP/1.1", "Connection: Keep-Alive\r\n"), ("GET /a.b/c HTTP/1.1", "Sec-Fetch-Mode: cors\r\nSEC-FETCH-DEST: x\r\n"),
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
            "Connection: close", "Connection: keep-alive, x", "Connection: upgrade", "Host: a", "User-Agent: a\r\nUser-Agent: b", "If-Range: x", "Keep-Alive: 1", "Range: bytes=0-0", "If-None-Match: *", "Content-Length: 0", "Transfer-Encoding: chunked",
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
        for asked in ["GET / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\n", "GET / HTTP/1.1\nHost: a\n\n", "", &format!("{ASKED}x"), &ASKED.repeat(2), &format!("\r\n{ASKED}")] {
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
        over_h2(&config, address()) && found_h2(&config, address(), config.servers[0].level.header_buffer, (fields, size)).is_some()
    }

    #[test]
    fn only_a_plain_request_is_short_over_h2() {
        let http = "server { http2 on; location / { return 200 ok; } }";
        let (no, long) = ([], "a".repeat(1024));
        for (change, more) in [
            (&no[..], &[][..]), (&[(":path", Some("/a/b?c=1"))], &[]), (&[(":scheme", Some("https"))], &[]), (&[(":authority", Some("a:8080"))], &[]),
            (&[], &[("cookie", "a=b"), ("cookie", "c=d"), ("user-agent", "x"), ("sec-fetch-mode", "cors")]),
        ] {
            assert!(taken_over_h2(http, change, more), "{change:?} {more:?}");
        }
        for change in [
            (":method", Some("HEAD")), (":method", Some("POST")), (":scheme", Some("ftp")), (":path", Some("/a.html")), (":path", Some("//a")), (":path", Some("/a#b")), (":path", Some("*")), (":path", Some(&long)),
            (":authority", Some("A")), (":authority", Some("a_b")), (":method", None), (":scheme", None), (":path", None), (":authority", None),
        ] {
            assert!(!taken_over_h2(http, &[change], &[]), "{change:?}");
        }
        for more in [
            (":method", "GET"), (":x", "1"), ("host", "a"), ("connection", "keep-alive"), ("content-length", "0"), ("te", "trailers"), ("range", "bytes=0-0"), ("if-none-match", "*"), ("expect", "100-continue"),
            ("x-any", "1"), ("sec-websocket-key", "x"), ("sec_a", "1"), ("Accept", "x"), ("accept", "\u{e9}"), ("accept", "a\nb"), ("referer", &long),
        ] {
            assert!(!taken_over_h2(http, &[], &[more]), "{more:?}");
        }
        assert!(!taken_over_h2(http, &[], &[("accept", "x"), ("accept", "y")]));
        assert!(!taken_over_h2(http, &[], &[("sec-a", "1"); MOST_HEADERS - 3]));
    }

    #[test]
    fn a_location_is_short_over_h2_only_with_headers_that_need_no_care() {
        for (lines, short) in [
            ("", true), ("add_header X-A 1;", true), ("add_header Set-Cookie a=1;", true), ("access_log /dev/null;", false), ("add_header Server x;", false), ("add_header Connection x;", false),
            ("add_header Transfer-Encoding chunked;", false), ("add_header Content-Type x;", false), ("add_header X_A 1;", false), ("add_header X-A \"a\nb\";", false),
        ] {
            assert_eq!(taken_over_h2(&format!("server {{ http2 on; location / {{ {lines} return 200 ok; }} }}"), &[], &[]), short, "{lines}");
        }
        for (location, short) in [("return 200 ok;", true), ("", false), ("add_header X_A 1; return 200 ok;", false)] {
            let http = format!("server {{ listen 80; http2 on; location / {{ {location} }} }} server {{ listen 81; location / {{ return 200 ok; }} }}");
            assert_eq!(over_h2(&built(&http), address()), short, "{location}");
        }
        let mixed = "server { http2 on; location / { } location /t { return 200 ok; } }";
        assert!(taken_over_h2(mixed, &[(":path", Some("/t"))], &[]) && !taken_over_h2(mixed, &[], &[]));
        for server in ["location / { return 200 ok; }", "http2 on; ssl_verify_client optional_no_ca; location / { return 200 ok; }", "http2 on; listen 80 proxy_protocol; location / { return 200 ok; }"] {
            assert!(!taken_over_h2(&format!("server {{ {server} }}"), &[], &[]), "{server}");
        }
    }

    #[test]
    fn a_text_is_looked_for_over_h3_only_on_an_address_that_has_one() {
        for (http, any, taken) in [
            ("server { listen 80 quic; location / { return 200 ok; } }", true, true), ("server { listen 80 quic; location / { add_header Server x; return 200 ok; } }", true, true),
            ("server { listen 80 quic; location / { } location /t { return 200 ok; } }", true, false), ("server { listen 80 quic; location / { } }", false, false),
            ("server { listen 80 quic; location / { access_log /dev/null; return 200 ok; } }", false, false), ("server { listen 80 quic; location / { access_log /dev/null; return 200 ok; } location /t { return 200 ok; } }", true, false),
            ("server { listen 80; location / { return 200 ok; } }", false, false), ("server { listen 80 quic; location / { } } server { listen 81 quic; listen 80; location / { return 200 ok; } }", false, false),
        ] {
            let config = built(&format!("ssl_reject_handshake on; {http}"));
            assert_eq!(over_h3(&config, address()), any, "{http}");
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
                ("", &[&["GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"]], &[false]),
                ("", &[&[&long], &[&long[..1500], &long[1500..]], &[&long]], &[true, false, true]),
            ] {
                let config = Arc::new(built(&format!("server {{ location / {{ {lines} return 200 ok; }} }}")));
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                client.set_nodelay(true).unwrap();
                let stream = listener.accept().await.unwrap().0;
                let _task = crate::clock::spawn_local(serving(config.clone(), stream, false, (address(), address(), (address(), 0)), Busy::new()));
                tokio::time::sleep(Duration::from_millis(10)).await;
                for (pieces, short) in sent.iter().zip(want) {
                    let level = &config.servers[0].locations[0].level;
                    let Some(Short::Text(text)) = level.short.as_deref() else { unreachable!() };
                    let kept = &text.answer;
                    kept.lock().unwrap().0 = i64::MIN;
                    for piece in *pieces {
                        client.write_all(piece.as_bytes()).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    let mut got = Vec::new();
                    while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                    assert_eq!(kept.lock().unwrap().0 != i64::MIN, *short, "{lines} {pieces:?}");
                }
            }
        });
    }

    const PASSES: &str = "upstream b { server 127.0.0.1:9; keepalive 2; } server { location / { LINES proxy_pass http://b; } }";
    const ANSWER: &str = "HTTP/1.1 200 OK\r\nServer: b\r\nDate: x\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\nETag: \"a\"\r\nX-One: 1\r\nx-one:  2 \r\n\r\nok";

    #[test]
    fn a_location_that_only_passes_the_request_on_is_short() {
        for lines in ["", "proxy_set_header Connection \"\";", "proxy_read_timeout 1s;", "proxy_next_upstream off;", "keepalive_timeout 5 9;", "error_page 502 /x;", "proxy_hide_header X-A;",
            "proxy_set_header X-A 1;", "proxy_set_header Host $host;", "proxy_set_header Upgrade '';", "proxy_set_header X-A '$remote_addr $scheme'; proxy_set_header X-B $proxy_add_x_forwarded_for;"] {
            assert!(taken(&PASSES.replace("LINES", lines), ASKED), "{lines}");
        }
        for lines in [
            "proxy_set_header X-A $http_a;", "proxy_set_header Host $http_host;", "proxy_set_header Connection close;", "proxy_set_header TE x;", "proxy_set_header Content-Length 0;", "proxy_cookie_path / /a;", "proxy_cookie_domain a b;", "proxy_cookie_flags a secure;", "proxy_http_version 1.0;", "proxy_method GET;", "proxy_set_body x;", "proxy_pass_request_headers off;",
            "proxy_hide_header Content-Type;", "proxy_pass_header Server;", "proxy_store on;", "proxy_bind 127.0.0.1;", "proxy_limit_rate 1k;", "proxy_force_ranges on;", "proxy_ignore_client_abort on;",
            "proxy_buffering off;", "add_header X-A 1;", "access_log /dev/null;", "limit_except GET { deny all; }", "auth_request /x;", "mirror /x;", "gzip on;", "expires 1h;", "limit_rate 1k;", "rewrite ^/a /x;", "keepalive_timeout 0;",
        ] {
            assert!(!taken(&PASSES.replace("LINES", lines), ASKED), "{lines}");
        }
        for asked in [ASKED.replace("GET", "HEAD"), ASKED.replace("/ ", "/a.html ")] {
            assert!(!taken(&PASSES.replace("LINES", ""), &asked), "{asked}");
        }
        for (from, to) in [("keepalive 2;", "server 127.0.0.1:8; keepalive 2;"), ("keepalive 2;", "keepalive 0;"), ("127.0.0.1:9", "unix:/x"), ("http://b", "http://b/"), ("http://b", "http://b$uri"), ("http://b", "https://b")] {
            assert!(!taken(&PASSES.replace("LINES", "").replace(from, to), ASKED), "{to}");
        }
    }

    fn direct(config: &Config) -> &Direct {
        let Some(Short::Proxy(direct)) = config.servers[0].locations[0].level.short.as_deref() else { panic!() };
        direct
    }

    #[test]
    fn a_backend_gets_the_request_with_its_own_host_and_no_connection() {
        for (lines, headers, want) in [
            ("", "Host: h\r\nConnection: keep-alive\r\naccept:*/*\r\nCookie:  a=b \r\nPragma:\r\n", "Host: b\r\naccept: */*\r\nCookie: a=b\r\nPragma: \r\n"),
            ("", "X-A: 1\r\nTe: x\r\nHost: h\r\nX-B: \t2\r\nx-a: 3\r\n", "Host: b\r\nX-A: 1\r\nX-B: \t2\r\nx-a: 3\r\n"),
            ("proxy_set_header X-A 'a $scheme $host'; proxy_set_header host $host; proxy_set_header X-R $remote_addr;", "x-a: 1\r\nHost: h:81\r\nX-B: 2\r\nX-R: 3\r\n", "X-A: a http h\r\nhost: h\r\nX-R: 1.2.3.4\r\nX-B: 2\r\n"),
            ("proxy_set_header Accept ''; proxy_set_header Host '';", "Host: h\r\naccept: x\r\nX-B: 2\r\n", "X-B: 2\r\n"),
            ("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "Host: h\r\n", "X-Forwarded-For: 1.2.3.4\r\nHost: b\r\n"),
            ("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "x-forwarded-for: a\r\nHost: h\r\nX_Forwarded_For: b\r\n", "X-Forwarded-For: a, b, 1.2.3.4\r\nHost: b\r\nX_Forwarded_For: b\r\n"),
        ] {
            let (config, mut sent) = (built(&PASSES.replace("LINES", lines)), Vec::new());
            direct(&config).asking(format!("GET /a?b HTTP/1.1\r\n{headers}\r\n").as_bytes(), ("h", &"1.2.3.4:5".parse().unwrap()), &mut sent).unwrap();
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
            ("X-One", "X-Accel-Expires"), ("X-One", "X-Pad: 1\r\nX-Pad"), ("X-One", "Refresh"), ("X-One", "Location"), ("X-One", "Expires: 1\r\nExpires"), ("X-One", "X One"), ("X-One: 1", "X-One"), ("X-One: 1", "X-One: \0"), ("X-One: 1\r", "X-One: 1"), ("\r\n\r\nok", "\r\n"),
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
            let _task = crate::clock::spawn_local(serving(config.clone(), stream, false, (address(), address(), (address(), 0)), Busy::new()));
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
                let _task = crate::clock::spawn_local(serving(config.clone(), stream, false, (address(), address(), (address(), 0)), Busy::new()));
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

    #[test]
    fn a_location_that_only_sends_files_is_short() {
        let file = &ASKED.replace("/ ", "/a.html ");
        for lines in ["", "root /x;", "alias /x/;", "add_header X-A 1;", "types { }", "etag off;", "sendfile on;", "aio threads;", "output_buffers 1 1k;", "open_file_cache max=9;", "autoindex on;", "error_page 404 /x;"] {
            for asked in [file, &file.replace("GET", "HEAD")] {
                assert!(taken(&format!("server {{ location / {{ {lines} }} }}"), asked), "{lines}");
            }
        }
        for lines in [
            "root /$host;", "alias /$host/;", "gzip_static on;", "gzip on;", "charset utf-8;", "directio 1;", "aio threads=a$host;", "max_ranges 1;", "disable_symlinks on;", "open_file_cache max=9; open_file_cache_min_uses 2;",
            "mp4;", "flv;", "empty_gif;", "stub_status;", "proxy_pass http://127.0.0.1:1;", "fastcgi_pass 127.0.0.1:1;", "try_files $uri =404;", "expires 1h;", "limit_rate 1k;", "internal;", "allow all;",
            "add_header X $uri;", "add_header Accept-Ranges none;", "add_header Content-Range a;", "add_header Content-Encoding a;", "add_header ETag a;", "add_header Last-Modified a;", "access_log /dev/null combined if=$arg_a;", "set $x 1;",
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
        let _task = crate::clock::spawn_local(serving(config.clone(), server, false, (address(), address(), (address(), 0)), Busy::new()));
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
        for (name, len) in [("empty.txt", 0), ("a.html", 5), ("b", 16384), ("c.gif", 16385), ("d", 32768), ("e", 32769), ("cut", 9)] {
            std::fs::write(dir.join(name), vec![b'x'; len]).unwrap();
        }
        crate::stream::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ends = async || {
                let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
                (client, listener.accept().await.unwrap().0)
            };
            let undated = |text: String| text.split_inclusive("\r\n").filter(|line| !line.starts_with("Date: ")).collect::<String>();
            for (lines, most) in [("", 32768), ("sendfile on;", 16384), ("etag off; keepalive_timeout 5 9; add_header X-A \u{e9};", 32768), ("open_file_cache max=9; server_tokens off;", 32768)] {
                let config = Arc::new(built(&format!("server {{ root {}; location / {{ {lines} }} }}", dir.display())));
                for (path, len) in [("empty.txt", 0), ("a.html", 5), ("b", 16384), ("c.gif", 16385), ("d", 32768), ("e", 32769), ("dir", u64::MAX), ("dir/", u64::MAX), ("none", u64::MAX), ("a.html/x", u64::MAX), ("cut", 9)] {
                    for method in ["GET", "HEAD"] {
                        let asked = format!("{method} /{path} HTTP/1.1\r\nHost: a\r\n\r\n");
                        let (mut client, server) = ends().await;
                        let mut stream = Stream::Tcp(server);
                        let write = async |stream: &mut Stream| std::future::poll_fn(|cx| Poll::Ready(answer(&config, address(), (1024, asked.as_bytes()), stream, |_| true, cx).and_then(|f| match f { Found::Answered(a) => Some(a.left), Found::Proxied(..) => None }))).await;
                        let wrote = write(&mut stream).await;
                        assert_eq!(wrote.is_some(), len != u64::MAX && (len <= most || method == "HEAD"), "{lines} {asked}");
                        let Some(left) = wrote else { continue };
                        assert!(left.is_empty());
                        drop(stream);
                        let mut got = Vec::new();
                        client.read_to_end(&mut got).await.unwrap();
                        let latin = |bytes: Vec<u8>| bytes.into_iter().map(char::from).collect::<String>();
                        let usual = answered_bytes(&config, &asked.replace("Host: a", "Host: a\r\nX_Any: 1"), ends().await).await;
                        assert_eq!(undated(latin(got)), undated(latin(usual)), "{lines} {asked}");
                    }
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
    fn a_log_is_written_on_the_short_path_only_when_each_part_of_its_line_is_known_there() {
        let taken = |log: &str| taken(&format!("log_format p '$pipe'; log_format k escape=json '$request $request_length $msec $http_Referer'; server {{ location / {{ {log} return 200 ok; }} }}"), ASKED);
        for log in ["access_log /dev/null;", "access_log /dev/null k;", "access_log /dev/null k buffer=1k flush=1s;", "access_log /dev/null; access_log /dev/null k;", "open_log_file_cache max=9; access_log /dev/null;"] {
            assert!(taken(log), "{log}");
        }
        for log in ["access_log /dev/null p;", "access_log /dev/null; access_log /dev/null p;", "access_log /dev/null combined if=$arg_a;", "access_log /dev/null combined gzip;", "access_log /tmp/$host;", "access_log syslog:server=127.0.0.1:1;"] {
            assert!(!taken(log), "{log}");
        }
        let named = ASKED.replace("Host", "Authorization: Basic YTpi\r\nHost");
        assert_eq!(["off", "/dev/null"].map(|log| super::tests::taken(&format!("server {{ location / {{ access_log {log}; }} }}"), &named)), [true, false]);
    }

    async fn logged(config: &Arc<Config>, asked: &str, (mut client, server): (TcpStream, TcpStream), wants: usize) {
        client.write_all(asked.as_bytes()).await.unwrap();
        let task = crate::clock::spawn_local(serving(config.clone(), server, false, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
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
            let line = "$remote_addr $remote_user $request_method $uri $request_uri $request $status $body_bytes_sent $bytes_sent $host $connection $connection_requests $request_length $http_referer $http_user_agent";
            let config = |escape: &str, usual: bool| {
                let (name, also) = if usual { ("usual", "access_log /dev/null p;") } else { ("short", "") };
                let http = format!("log_format p '$pipe'; log_format l escape={escape} '{line}'; server {{ root {0}; error_log {0}/{name}.error; location / {{ access_log {0}/{name} l; {also} }} location /t {{ access_log {0}/{name} l; {also} return 404 gone; }} location /full {{ access_log /dev/full l; {also} return 200 ok; }} }}", dir.display());
                assert_eq!(taken(&http, &ASKED.replace("/ ", "/f ")), !usual);
                Arc::new(built(&http))
            };
            for escape in ["default", "json", "none"] {
                for asked in ["GET /f?a=%20b HTTP/1.1\r\nHost: a:80\r\n\r\n", "HEAD /f HTTP/1.1\r\nHost: b\r\nUser-Agent:  \"x\" \\ y \r\n\r\n", "GET /t HTTP/1.1\r\nReferer:\r\nHost: a\r\nuser-agent: z\r\n\r\n",
                    &format!("GET /t HTTP/1.1\r\nReferer: \t\u{e9} \r\nX-Any: 1\r\nHost: a\r\nCookie: {}\r\nUser-Agent: \t\r\n\r\n", "c".repeat(2000))] {
                    for usual in [false, true] { logged(&config(escape, usual), asked, ends(false).await, 100).await; }
                    assert_eq!(log("short"), log("usual"), "{escape} {asked}");
                }
            }
            assert_eq!(log("short").lines().count(), 12);
            assert!(log("short").contains("192.0.2.7 - GET /f /f?a=%20b GET /f?a=%20b HTTP/1.1 200 32768 "), "{}", log("short"));
            for usual in [false, true] { logged(&config("none", usual), &ASKED.replace("/ ", "/full "), ends(false).await, 100).await; }
            let undated = |text: String| text.split_once("[alert]").map(|(_, rest)| rest.to_string());
            assert!(undated(log("short.error")).unwrap().contains("while logging request, client: 192.0.2.7, server: , request: \"GET /full HTTP/1.1\", host: \"a\""), "{}", log("short.error"));
            assert_eq!(undated(log("short.error")), undated(log("usual.error")));
            for path in ["/f ", "/t "] {
                for name in ["short", "usual"] { std::fs::remove_file(dir.join(name)).unwrap(); }
                for usual in [false, true] { logged(&config("none", usual), &ASKED.replace("/ ", path), ends(true).await, 1).await; }
                assert_eq!((log("short").lines().count(), log("short")), (1, log("usual")));
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
