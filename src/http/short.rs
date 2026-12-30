use std::io::Write;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll};

use super::*;

const MOST_HEADERS: usize = 32;

const NAMES: &[&str] = &[
    "host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cache-control", "pragma",
    "referer", "cookie", "dnt", "priority", "origin", "upgrade-insecure-requests",
];

thread_local! { static ROOM: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) } }

#[derive(Debug)]
pub enum Short { Text(Arc<Text>), Files(Files) }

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

pub struct Asked<'a> { head: bool, path: &'a str, dot: bool, host: &'a str, line: &'a [u8], referer: Option<&'a [u8]>, agent: Option<&'a [u8]> }

pub struct Size { pub status: u16, pub head: usize, pub body: usize }

pub struct Answered<'a, 'b> { pub level: &'a Level, pub asked: Asked<'b>, pub left: Vec<u8>, pub size: Size }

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
            && level.proxy.is_none() && level.fastcgi.is_none() && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero();
        if !plain { return None }
        if level.script.is_empty() { Files::of(level).map(Short::Files) } else { Text::of(level).map(Arc::new).map(Short::Text) }
    }

    fn write(&self, level: &Level, asked: &Asked, stream: &mut Stream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        match self {
            Short::Text(text) => text.write(stream, cx),
            Short::Files(files) => files.write(level, asked, stream, cx),
        }
    }
}

fn started(level: &Level, code: u16) -> String {
    format!("HTTP/1.1 {code} {}\r\n{}", reason(code), if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" })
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

fn put(stream: &mut Stream, cx: &mut Context, answer: &[u8]) -> Option<Vec<u8>> {
    match Pin::new(stream).poll_write(cx, answer) {
        Poll::Ready(Ok(n)) if n > 0 => Some(answer[n..].to_vec()),
        _ => None,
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

    fn write(&self, stream: &mut Stream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
        let kept = self.dated();
        let size = Size { status: self.code, head: self.text_at, body: kept.1.len() - self.text_at };
        if let Stream::Tcp(_) = stream { return Some((put(stream, cx, &kept.1)?, size)) }
        ROOM.with_borrow_mut(|room| {
            room.clear();
            room.extend_from_slice(&kept.1);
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
        if !plain { return None }
        let (base, cut) = match &level.alias { Some(alias) => (alias, level.alias_len?), None => (&level.root, 0) };
        let after = format!("Accept-Ranges: bytes\r\n{}", added(level, 200)?);
        Some(Files {
            base: base.clone(), cut, most: if level.sendfile { PIECE / 2 } else { PIECE },
            before: started(level, 200).into(), kept: kept_alive(level).into(), after: crate::vars::bytes(&after),
        })
    }

    fn write(&self, level: &Level, asked: &Asked, stream: &mut Stream, cx: &mut Context) -> Option<(Vec<u8>, Size)> {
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
            Some((put(stream, cx, room)?, Size { status: 200, head, body: room.len() - head }))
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

pub fn answer<'a, 'b>(config: &'a Config, listen: SocketAddr, (header_buffer, buf): (usize, &'b [u8]), stream: &mut Stream, keeps: impl Fn(&Level) -> bool, cx: &mut Context) -> Option<Answered<'a, 'b>> {
    let tls = match stream { Stream::Tcp(_) => false, Stream::Server(..) => true, _ => return None };
    let (level, short, asked) = found(config, (listen, tls), header_buffer, buf)?;
    if !keeps(level) { return None }
    let (left, size) = short.write(level, &asked, stream, cx)?;
    Some(Answered { level, asked, left, size })
}

pub fn told(config: &Config, (listen, local, peer): (&SocketAddr, &SocketAddr, &(SocketAddr, u64)), buf: &[u8], tell: impl FnOnce(&Request)) {
    let Ok((_, _, mut r)) = route(config, listen, *local, &crate::vars::text(buf)) else { return };
    r.peer.set(peer.0);
    r.shared = std::rc::Rc::new(crate::vars::Shared { number: peer.1, ..Default::default() });
    tell(&r);
}

pub fn listens(config: &Config, listen: SocketAddr, tls: bool) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| on.ssl == tls && !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

fn found<'a, 'b>(config: &'a Config, (listen, tls): (SocketAddr, bool), header_buffer: usize, buf: &'b [u8]) -> Option<(&'a Level, &'a Short, Asked<'b>)> {
    if buf.len() > header_buffer { return None }
    let asked = asked(buf)?;
    let (server, level, short) = placed(config, (listen, false), asked.path, asked.host)?;
    if tls && server.level.ssl_verify_client > 0 { return None }
    if matches!(short, Short::Text(_)) && (asked.head || asked.dot) { return None }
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
    let (server, _, Short::Text(text)) = placed(config, socket, path, plain_host(host)?)? else { return None };
    (size <= header_buffer.min(server.level.header_buffer) && server.level.ssl_verify_client == 0).then_some((server, text))
}

fn placed<'a>(config: &'a Config, (listen, quic): (SocketAddr, bool), path: &str, host: &str) -> Option<(&'a Server, &'a Level, &'a Short)> {
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, quic, Some(host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < MOST_HEADERS { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, path, &steps);
    if at.is_none() || redirect || regex.is_some() || failed.is_some() { return None }
    Some((server, level, level.short.as_deref()?))
}

fn asked(buf: &[u8]) -> Option<Asked<'_>> {
    let (head, rest) = match buf.strip_prefix(b"GET ") { Some(rest) => (false, rest), None => (true, buf.strip_prefix(b"HEAD ")?) };
    let (path, dot, mut rest) = target(rest)?;
    let line = &buf[..buf.len() - rest.len() + " HTTP/1.1".len().min(rest.len())];
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut host, mut referer, mut agent, mut seen, mut count) = (None, None, None, 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some(Asked { head, path, dot, host: host?, line, referer, agent }) }
        let colon = rest.iter().position(|c| !(c.is_ascii_alphanumeric() || *c == b'-')).filter(|&at| at > 0 && rest[at] == b':')?;
        let (name, after) = (&rest[..colon], &rest[colon + 1..]);
        let end = after.iter().position(|c| !(b' '..=b'~').contains(c)).filter(|&at| after[at..].starts_with(b"\r\n"))?;
        let value = &after[..end];
        rest = &after[end + 2..];
        count += 1;
        if count > MOST_HEADERS { return None }
        if name.len() > 4 && name[..4].eq_ignore_ascii_case(b"sec-") {
            if name[4..].len() >= 9 && name[4..13].eq_ignore_ascii_case(b"websocket") { return None }
            continue
        }
        let known = NAMES.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name))?;
        if seen & 1 << known != 0 { return None }
        seen |= 1 << known;
        match known {
            0 => host = Some(plain_host(value.trim_ascii())?),
            2 => agent = Some(value.trim_ascii()),
            8 => referer = Some(value.trim_ascii()),
            1 if !value.trim_ascii().eq_ignore_ascii_case(b"keep-alive") => return None,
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
            "Connection: close", "Connection: keep-alive, x", "Connection: upgrade", "Host: a", "Cookie: a\r\nCookie: b", "Range: bytes=0-0", "If-None-Match: *", "Content-Length: 0", "Transfer-Encoding: chunked",
            "Expect: 100-continue", "Upgrade: websocket", "Sec-WebSocket-Key: x", "X-Any: 1", "X_Under: 1", "Accept : x", "Accept", ": x", " folded", "Accept: \t", "Accept: \u{e9}", "Accept: a\nPragma: b",
        ] {
            assert!(!taken(http, &format!("GET / HTTP/1.1\r\nHost: a\r\n{header}\r\n\r\n")), "{header}");
        }
        for host in ["", "A", "a.", "a..b", ".a", "a_b", "a:", "a:0", "a:080", "a:65536", "[::1]", "a b"] {
            assert!(!taken(http, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")), "{host}");
        }
        for asked in ["GET / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\n", "GET / HTTP/1.1\nHost: a\n\n", "", &format!("{ASKED}x"), &ASKED.repeat(2), &format!("\r\n{ASKED}"), &ASKED.replace("/ ", &format!("/{} ", "a".repeat(1024)))] {
            assert!(!taken(http, asked), "{asked}");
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
        crate::stream::block_on(async {
            for (lines, sent, want) in [
                ("", &[&[ASKED][..], &[ASKED]][..], &[true, true][..]),
                ("keepalive_requests 2;", &[&[ASKED], &[ASKED]], &[true, false]),
                ("keepalive_time 1ms;", &[&[ASKED]], &[false]),
                ("", &[&["GET / HT", "TP/1.1\r\nHost: a\r\n\r\n"], &[ASKED]], &[false, true]),
                ("", &[&["GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"]], &[false]),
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
                        let write = async |stream: &mut Stream| std::future::poll_fn(|cx| Poll::Ready(answer(&config, address(), (1024, asked.as_bytes()), stream, |_| true, cx).map(|a| a.left))).await;
                        let wrote = write(&mut stream).await;
                        assert_eq!(wrote.is_some(), len != u64::MAX && (len <= most || method == "HEAD"), "{lines} {asked}");
                        let Some(left) = wrote else { continue };
                        assert!(left.is_empty());
                        drop(stream);
                        let mut got = Vec::new();
                        client.read_to_end(&mut got).await.unwrap();
                        let latin = |bytes: Vec<u8>| bytes.into_iter().map(char::from).collect::<String>();
                        let usual = answered_bytes(&config, &asked.replace("Host: a", "Host: a\r\nX-Any: 1"), ends().await).await;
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
                for asked in ["GET /f?a=%20b HTTP/1.1\r\nHost: a:80\r\n\r\n", "HEAD /f HTTP/1.1\r\nHost: b\r\nUser-Agent:  \"x\" \\ y \r\n\r\n", "GET /t HTTP/1.1\r\nReferer:\r\nHost: a\r\nuser-agent: z\r\n\r\n"] {
                    for usual in [false, true] { logged(&config(escape, usual), asked, ends(false).await, 100).await; }
                    assert_eq!(log("short"), log("usual"), "{escape} {asked}");
                }
            }
            assert_eq!(log("short").lines().count(), 9);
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

    async fn over_tls(config: &Arc<Config>, name: &str, (client, server): (TcpStream, TcpStream)) -> (Stream, tokio::task::JoinHandle<()>) {
        let task = crate::clock::spawn_local(serving(config.clone(), server, true, (address(), address(), ("192.0.2.7:9".parse().unwrap(), 5)), Busy::new()));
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
                let config = built_for_tls(protocol, &format!("server {{ listen 80 ssl; {lines} root {0}; location / {{ access_log {0}/log; }} }}", dir.display()));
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
        assert!(log.lines().count() == 9 && log.lines().all(|l| l.contains(" 200 32768 ")), "{log}");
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
}
