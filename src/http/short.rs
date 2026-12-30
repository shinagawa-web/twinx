use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use super::*;

const MOST_HEADERS: usize = 32;

const NAMES: &[&str] = &[
    "host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cache-control", "pragma",
    "referer", "cookie", "dnt", "priority", "origin", "upgrade-insecure-requests",
];

const PASSED_ONCE: &[&str] = &["content-type", "content-length", "last-modified", "etag", "cache-control", "connection", "keep-alive", "date", "server"];

const GIVEN_ONCE: &[&str] = &["content-type", "content-length", "cache-control"];

#[derive(Debug)]
pub enum Short { Text(Text), Proxy(Direct), Fastcgi(Records) }

#[derive(Debug)]
pub struct Direct { up: Arc<Upstream>, host: Vec<u8>, server: &'static [u8], after: Vec<u8> }

#[derive(Debug)]
pub struct Records { up: Arc<Upstream>, params: crate::params::Ready, server: &'static [u8], after: Vec<u8> }

pub struct Ahead { up: Arc<Upstream>, tag: usize, conn: Conn, pub phase: Phase, _held: crate::upstream::Held }

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Ahead") }
}

pub enum Went { Sent(bool), Ahead(Box<Ahead>) }

#[derive(Debug)]
pub struct Text {
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
}

impl Short {
    pub fn of(level: &Level) -> Option<Short> {
        Text::of(level).map(Short::Text).or_else(|| Direct::of(level).map(Short::Proxy)).or_else(|| Records::of(level).map(Short::Fastcgi))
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

fn plain(level: &Level) -> bool {
    level.access_log.is_empty() && level.unguarded && !level.internal && level.limit_except.is_none()
        && !level.gzip && !level.gunzip && level.charset.is_none() && !level.ssi && level.sub_filter.is_empty() && level.addition.iter().all(String::is_empty)
        && level.expires.is_none() && level.add_trailer.is_empty() && level.userid.enable == crate::userid::Enable::Off && level.post_action.is_none()
        && level.limit_rate.0.is_empty() && level.early_hints.is_empty() && level.try_files.is_none() && level.slice == 0
        && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero()
}

fn server_line(level: &Level) -> &'static str {
    if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" }
}

fn kept_lines(level: &Level) -> Vec<u8> {
    let mut after = b"Connection: keep-alive\r\n".to_vec();
    if let Some(t) = level.keepalive_header { put(&mut after, &[format!("Keep-Alive: timeout={t}\r\n").as_bytes()]); }
    after
}

fn own(name: &[u8]) -> bool {
    name.len() > 2 && name[..2].eq_ignore_ascii_case(b"x-") && !name.eq_ignore_ascii_case(b"x-pad") && !(name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-"))
}

fn named_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&c| c == b':')?;
    Some((&line[..colon], line[colon + 1..].trim_ascii()))
}

fn lines(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let end = rest.windows(2).position(|w| w == b"\r\n").filter(|&at| at > 0)?;
        let line = &rest[..end];
        rest = &rest[end + 2..];
        Some(line)
    })
}

fn put(to: &mut Vec<u8>, parts: &[&[u8]]) {
    parts.iter().for_each(|p| to.extend_from_slice(p));
}

impl Direct {
    fn of(level: &Level) -> Option<Direct> {
        let p = level.proxy.as_deref()?;
        let up = &p.upstream;
        let ours = level.fastcgi.is_none() && level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && !level.grpc && !level.scgi && !level.uwsgi && !level.proxy_h2 && level.proxy_http_11
            && level.proxy_set_header.iter().all(|h| h.0.eq_ignore_ascii_case("connection") && h.1.fixed() == Some("")) && level.proxy_method.is_none() && level.proxy_set_body.is_none()
            && level.proxy_pass_request_headers && level.proxy_hide_header.is_empty() && level.proxy_pass_header.is_empty() && level.proxy_cache.is_none() && level.proxy_store.is_none()
            && level.proxy_bind.is_none() && level.proxy_limit_rate.0.is_empty() && !level.proxy_force_ranges && !level.proxy_ignore_client_abort && level.proxy_buffering;
        let to = !p.ssl && !p.unix && !p.grpc && p.uri.is_none() && p.url.is_none() && up.keepalive.is_some() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !plain(level) || !ours || !to { return None }
        let host = format!("Host: {}\r\n", ProxyHost::new(p.host.clone(), false, false).host);
        Some(Direct { up: up.clone(), host: crate::vars::bytes(&host), server: server_line(level).as_bytes(), after: kept_lines(level) })
    }

    fn asking(&self, buf: &[u8], to: &mut Vec<u8>) {
        let mut head = lines(buf);
        put(to, &[head.next().unwrap_or_default(), b"\r\n", &self.host]);
        for (name, value) in head.filter_map(named_line) {
            if name.eq_ignore_ascii_case(b"host") || name.eq_ignore_ascii_case(b"connection") { continue }
            put(to, &[name, b": ", value, b"\r\n"]);
        }
        put(to, &[b"\r\n"]);
    }

    fn answered(&self, answer: &[u8], to: &mut Vec<u8>) -> Option<usize> {
        let head = answer.strip_prefix(b"HTTP/1.1 200 OK\r\n")?;
        let (mut rest, mut seen, mut ctype, mut length) = (head, 0u32, None, None);
        while !rest.starts_with(b"\r\n") {
            let end = rest.iter().position(|c| !(b' '..=b'~').contains(c)).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(line).filter(|(n, _)| !n.is_empty() && n.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'))?;
            let Some(known) = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else {
                if own(name) { continue }
                return None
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
        put(to, &[b"HTTP/1.1 200 OK\r\n", self.server]);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        put(to, &[b"Content-Type: ", ctype, b"\r\nContent-Length: ", length, b"\r\n", &self.after]);
        for (name, value) in lines(head).filter_map(named_line) {
            let known = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name));
            if known.is_none_or(|k| (2..5).contains(&k)) { put(to, &[name, b": ", value, b"\r\n"]); }
        }
        put(to, &[b"\r\n"]);
        Some(answer.len() - body)
    }

    pub fn pass<'f>(&'f self, level: &'f Level, buf: &[u8], stream: &'f mut Stream, stays: impl Fn() -> bool + 'f) -> Option<Passing<'f>> {
        let tag = level as *const Level as usize;
        let conn = kept(&self.up, tag)?;
        let mut text = crate::stream::buffer();
        self.asking(buf, &mut text);
        let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
        Some(Box::pin(passed((&self.up, conn, tag), (level, wait, level.proxy_buffer_size), text, stream, |answer, to| self.answered(answer, to), stays)))
    }
}

type Passing<'f> = Pin<Box<dyn Future<Output = Went> + 'f>>;

fn kept(up: &Upstream, tag: usize) -> Option<Conn> {
    if !up.uncounted() { return None }
    up.take_for(&up.peers[0].addr, tag, false).filter(|c| matches!(c.stream, Stream::Tcp(_)))
}

async fn passed((up, mut conn, tag): (&Arc<Upstream>, Conn, usize), (level, wait, room): (&Level, Option<Duration>, usize), mut text: Vec<u8>, stream: &mut Stream, answered: impl Fn(&[u8], &mut Vec<u8>) -> Option<usize>, stays: impl Fn() -> bool) -> Went {
    let (_busy, mut phase) = (Busy::new(), Phase::default());
    let held = up.held(0);
    phase.writing();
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
        tokio::select! { biased; () = crate::stream::gone(stream) => {}, () = halted() => {}, read = read => failed = read.and_then(Result::err) }
        lend_timer(&mut conn.timer);
    }
    text.clear();
    let Some(end) = answered(&answer, &mut text).filter(|_| stays()) else {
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

impl Records {
    fn of(level: &Level) -> Option<Records> {
        let p = level.fastcgi.as_deref()?;
        let up = &p.upstream;
        let ours = level.proxy.is_none() && level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && level.fastcgi_cache.is_none() && level.fastcgi_store.is_none()
            && level.fastcgi_hide_header.is_empty() && level.fastcgi_pass_header.is_empty() && level.fastcgi_bind.is_none() && level.fastcgi_limit_rate.0.is_empty()
            && !level.fastcgi_force_ranges && !level.fastcgi_ignore_client_abort && level.fastcgi_buffering && !level.fastcgi_intercept_errors && level.fastcgi_keep_conn;
        let to = !p.unix && p.url.is_none() && up.keepalive.is_some() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !plain(level) || !ours || !to { return None }
        let params = crate::params::Ready::of(&level.fastcgi_param, &crate::vars::Files::of(level, ""), level.fastcgi_pass_request_headers)?;
        Some(Records { up: up.clone(), params, server: server_line(level).as_bytes(), after: kept_lines(level) })
    }

    fn asking(&self, buf: &[u8], found: &Found<'_, '_>, (local, peer, texts): Sides<'_>, to: &mut Vec<u8>) -> Option<()> {
        let mut head = lines(buf);
        let line = head.next()?;
        let target = line.strip_prefix(b"GET ")?.strip_suffix(b" HTTP/1.1")?;
        let mut headers: Vec<(&[u8], &[u8])> = Vec::with_capacity(16);
        for line in head {
            let (name, value) = named_line(line)?;
            if name.len() > 4 && name[..4].eq_ignore_ascii_case(b"sec-") && headers.iter().any(|h| h.0.eq_ignore_ascii_case(name)) { return None }
            headers.push((name, value));
        }
        self.params.write(&crate::params::Line { path: found.path, target, line, host: found.host, server_name: &found.server.name, headers, local, peer, texts }, to)
    }

    fn content(answer: &[u8], to: &mut Vec<u8>) -> Option<()> {
        let mut rest = answer;
        loop {
            let (kind, content, total) = crate::fastcgi::next(rest).ok()??;
            match kind {
                crate::fastcgi::STDOUT => to.extend_from_slice(&rest[content]),
                crate::fastcgi::END_REQUEST => return (total == rest.len()).then_some(()),
                _ => return None,
            }
            rest = &rest[total..];
        }
    }

    fn answered(&self, answer: &[u8], to: &mut Vec<u8>) -> Option<usize> {
        let mut content = crate::stream::buffer();
        let written = Records::content(answer, &mut content).and_then(|()| self.written(&content, to));
        recycle(content);
        written.map(|()| answer.len())
    }

    fn written(&self, head: &[u8], to: &mut Vec<u8>) -> Option<()> {
        let (mut rest, mut seen, mut ctype, mut length) = (head, 0u32, None, None);
        while !rest.starts_with(b"\r\n") {
            let end = rest.iter().position(|c| !(b' '..=b'~').contains(c)).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(line).filter(|(n, _)| !n.is_empty() && n.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'))?;
            let Some(known) = GIVEN_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else {
                if own(name) { continue }
                return None
            };
            if seen & 1 << known != 0 { return None }
            seen |= 1 << known;
            match known { 0 => ctype = Some(value).filter(|v| !v.is_empty()), 1 => length = Some(value), _ => {} }
        }
        let (ctype, body) = (ctype?, &rest[2..]);
        let mut size = [0; 20];
        let size = digits(&mut size, body.len() as u64);
        if body.is_empty() || length.is_some_and(|l| l != size) { return None }
        put(to, &[b"HTTP/1.1 200 OK\r\n", self.server]);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        put(to, &[b"Content-Type: ", ctype, b"\r\nContent-Length: ", size, b"\r\n", &self.after]);
        for (name, value) in lines(head).filter_map(named_line) {
            if name.eq_ignore_ascii_case(b"content-type") || name.eq_ignore_ascii_case(b"content-length") { continue }
            put(to, &[name, b": ", value, b"\r\n"]);
        }
        put(to, &[b"\r\n", body]);
        Some(())
    }

    pub fn pass<'f>(&'f self, level: &'f Level, (buf, found, ends): (&[u8], &Found<'_, '_>, Sides<'_>), stream: &'f mut Stream, stays: impl Fn() -> bool + 'f) -> Option<Passing<'f>> {
        let tag = level as *const Level as usize;
        let mut text = crate::stream::buffer();
        let Some(conn) = self.asking(buf, found, ends, &mut text).and_then(|()| kept(&self.up, tag)) else {
            recycle(text);
            return None
        };
        Some(Box::pin(passed((&self.up, conn, tag), (level, Some(level.fastcgi_read_timeout), level.fastcgi_buffer_size), text, stream, |answer, to| self.answered(answer, to), stays)))
    }
}

impl Text {
    fn of(level: &Level) -> Option<Text> {
        let Some(Op::Return(code, text, _)) = level.script.first() else { return None };
        let (code, text) = (*code, text.fixed().filter(|t| (1..=4096).contains(&t.len()))?);
        let ordinary = (200..600).contains(&code) && !(300..400).contains(&code) && ![204, 206, 408, 444, 499].contains(&code) && !(494..=497).contains(&code);
        let plain = plain(level) && level.fastcgi.is_none() && level.proxy.is_none() && error_page_for(&level.error_page, code, true).is_none();
        if !ordinary || !plain { return None }
        let mut head = format!("HTTP/1.1 {code} {}\r\n{}", reason(code), server_line(level));
        let date_at = head.len();
        crate::clock::date_line(|line| head += line);
        head += &format!("Content-Type: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n", content_type(level, ""), crate::vars::bytes(text).len());
        if let Some(t) = level.keepalive_header { head += &format!("Keep-Alive: timeout={t}\r\n"); }
        for (name, value, always, _) in &level.add_header {
            if ["etag", "last-modified"].iter().any(|n| name.eq_ignore_ascii_case(n)) { return None }
            let value = value.fixed()?;
            if (*always || ADDED.contains(&code)) && !value.is_empty() { head += &format!("{name}: {value}\r\n"); }
        }
        head += "\r\n";
        let mut answer = crate::vars::bytes(&head);
        answer.extend(crate::vars::bytes(text));
        Some(Text { date_at, answer: Mutex::new((i64::MIN, answer)) })
    }

    fn write(&self, tcp: &mut TcpStream, cx: &mut Context) -> Option<(usize, Vec<u8>)> {
        let now = crate::clock::seconds();
        let mut kept = self.answer.lock().unwrap_or_else(|e| e.into_inner());
        let (at, answer) = &mut *kept;
        if *at != now {
            crate::clock::date_line(|line| answer[self.date_at..self.date_at + line.len()].copy_from_slice(line.as_bytes()));
            *at = now;
        }
        match Pin::new(tcp).poll_write(cx, answer) {
            Poll::Ready(Ok(n)) if n > 0 => Some((n, if n < answer.len() { answer[n..].to_vec() } else { Vec::new() })),
            _ => None,
        }
    }

    pub async fn send(&self, stream: &mut Stream) -> Option<Vec<u8>> {
        let Stream::Tcp(tcp) = stream else { return None };
        std::future::poll_fn(|cx| Poll::Ready(self.write(tcp, cx))).await.map(|(_, left)| left)
    }
}

#[cfg(test)]
thread_local! { static PASSED: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) } }

pub fn listens(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.ssl && !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

pub type Sides<'a> = (SocketAddr, SocketAddr, &'a crate::vars::Texts);

pub struct Found<'a, 'b> { pub level: &'a Level, pub short: &'a Short, server: &'a Server, path: &'b str, host: &'b str }

pub fn found<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, buf: &'b [u8]) -> Option<Found<'a, 'b>> {
    if buf.len() > header_buffer { return None }
    let (path, host, dot) = asked(buf)?;
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, false, Some(host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < MOST_HEADERS { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, path, &steps);
    if at.is_none() || redirect || failed.is_some() { return None }
    let short = level.short.as_deref()?;
    if (dot || regex.is_some()) && !matches!(short, Short::Fastcgi(_)) { return None }
    Some(Found { level, short, server, path, host })
}

fn asked(buf: &[u8]) -> Option<(&str, &str, bool)> {
    let rest = buf.strip_prefix(b"GET ")?;
    let (path, mut rest, dot) = target(rest)?;
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut host, mut seen, mut count) = (None, 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some((path, host?, dot)) }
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
            1 if !value.trim_ascii().eq_ignore_ascii_case(b"keep-alive") => return None,
            _ => {}
        }
    }
}

fn target(rest: &[u8]) -> Option<(&str, &[u8], bool)> {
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
    Some((std::str::from_utf8(path).ok()?, args, dot))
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
            "access_log /dev/null;", "limit_req zone=r;", "limit_conn c 1;", "allow all;", "deny all;", "auth_basic x; auth_basic_user_file f;", "auth_request /x;",
            "mirror /x;", "set_real_ip_from 127.0.0.1;", "internal;", "limit_except GET { deny all; }", "rewrite ^ /x;", "set $x 1;", "if ($arg_a) { return 201 a; }",
            "gzip on;", "gunzip on;", "charset utf-8;", "ssi on;", "sub_filter a b;", "add_before_body /x;", "add_after_body /x;", "expires 1h;",
            "add_trailer X 1;", "add_header X $uri;", "add_header ETag a;", "add_header Last-Modified a;", "userid on;", "post_action /x;", "limit_rate 1k;",
            "try_files /x =404;", "keepalive_timeout 0;", "keepalive_disable safari;", "reset_timedout_connection on;",
        ] {
            let http = format!("limit_req_zone $uri zone=r:1m rate=1r/s; limit_conn_zone $uri zone=c:1m; server {{ location / {{ {lines} return 200 ok; }} }}");
            assert!(!taken(&http, ASKED), "{lines}");
        }
        for returns in ["return 200;", "return 204 x;", "return 302 /x;", "return 404;", "return 444;", "return 200 $uri;", "return 499 x;", "return 497 x;", ""] {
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
                    let Some(Short::Text(Text { answer: kept, .. })) = level.short.as_deref() else { panic!() };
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
        for lines in ["", "proxy_set_header Connection \"\";", "proxy_read_timeout 1s;", "proxy_next_upstream off;", "keepalive_timeout 5 9;", "error_page 502 /x;"] {
            assert!(taken(&PASSES.replace("LINES", lines), ASKED), "{lines}");
        }
        for lines in [
            "proxy_set_header X-A 1;", "proxy_set_header Host $host;", "proxy_set_header Connection close;", "proxy_http_version 1.0;", "proxy_method GET;", "proxy_set_body x;", "proxy_pass_request_headers off;",
            "proxy_hide_header X-A;", "proxy_pass_header Server;", "proxy_store on;", "proxy_bind 127.0.0.1;", "proxy_limit_rate 1k;", "proxy_force_ranges on;", "proxy_ignore_client_abort on;",
            "proxy_buffering off;", "add_header X-A 1;", "access_log /dev/null;", "limit_except GET { deny all; }", "auth_request /x;", "mirror /x;", "gzip on;", "expires 1h;", "limit_rate 1k;", "rewrite ^/a /x;", "keepalive_timeout 0;",
        ] {
            assert!(!taken(&PASSES.replace("LINES", lines), ASKED), "{lines}");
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
        let config = built(&PASSES.replace("LINES", ""));
        let mut sent = Vec::new();
        direct(&config).asking(b"GET /a?b HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\naccept:*/*\r\nCookie:  a=b \r\nPragma:\r\n\r\n", &mut sent);
        assert_eq!(String::from_utf8(sent).unwrap(), "GET /a?b HTTP/1.1\r\nHost: b\r\naccept: */*\r\nCookie: a=b\r\nPragma: \r\n\r\n");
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
            ("X-One", "X-Accel-Expires"), ("X-One", "X-Pad"), ("X-One", "Set-Cookie"), ("X-One", "Location"), ("X-One", "Expires"), ("X-One", "X_One"), ("X-One: 1", "X-One"), ("X-One: 1", "X-One: \u{e9}"), ("X-One: 1\r", "X-One: 1"), ("\r\n\r\nok", "\r\n"),
        ] {
            assert_eq!(direct(&config).answered(ANSWER.replacen(from, to, 1).as_bytes(), &mut Vec::new()), None, "{to}");
        }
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
            "fastcgi_limit_rate 1k;", "fastcgi_force_ranges on;", "fastcgi_ignore_client_abort on;", "fastcgi_buffering off;", "add_header X-A 1;", "access_log /dev/null;", "gzip on;", "expires 1h;", "auth_request /x;", "rewrite ^/a /x;",
        ] {
            assert!(!taken(&RECORDS.replace("LINES", lines).replace(if lines.starts_with("fastcgi_keep") { "fastcgi_keep_conn on;" } else { "\0" }, ""), ASKED), "{lines}");
        }
        for (from, to) in [("keepalive 2;", "server 127.0.0.1:8; keepalive 2;"), ("keepalive 2;", "keepalive 0;"), ("127.0.0.1:9", "unix:/x"), ("pass b", "pass $host:9")] {
            assert!(!taken(&RECORDS.replace("LINES", "").replace(from, to), ASKED), "{to}");
        }
        let script = ASKED.replace("/ ", "/a.php ");
        assert!(taken(&RECORDS.replace("LINES", "").replace("location /", "location ~ \\.php$"), &script));
        assert!(!taken(&PASSES.replace("LINES", ""), &script));
    }

    fn records(config: &Config) -> &Records {
        let Some(Short::Fastcgi(records)) = config.servers[0].locations[0].level.short.as_deref() else { panic!() };
        records
    }

    fn params(lines: &str, asked: &str) -> Option<Vec<(String, String)>> {
        let config = built(&RECORDS.replace("LINES", lines));
        let found = found(&config, address(), 1024, asked.as_bytes()).unwrap();
        let mut sent = Vec::new();
        records(&config).asking(asked.as_bytes(), &found, ("127.0.0.1:80".parse().unwrap(), "127.0.0.2:99".parse().unwrap(), &Default::default()), &mut sent)?;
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
        assert_eq!(params("", &asked.replace("Pragma:", "sec-fetch-mode: x")), None);
    }

    #[test]
    fn only_a_plain_fastcgi_answer_that_has_ended_is_short() {
        let config = built(&RECORDS.replace("LINES", ""));
        let whole = told(SCRIPT);
        let cut = [record(6, &SCRIPT.as_bytes()[..9]), record(6, b""), record(6, &SCRIPT.as_bytes()[9..]), record(3, &[0, 0, 0, 1, 0, 0, 0, 0])].concat();
        for answer in [&whole, &cut, &told(&SCRIPT.replace("X-One", "Content-Length: 2\r\nX-One"))] {
            let mut to = Vec::new();
            assert_eq!(records(&config).answered(answer, &mut to), Some(answer.len()));
            let got = String::from_utf8(to).unwrap();
            assert!(got.ends_with(" GMT\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: keep-alive\r\nX-One: 1\r\nCache-Control: no-cache\r\nx-one: 2\r\n\r\nok"), "{got}");
        }
        for (from, to) in [
            ("X-One", "Status"), ("X-One", "Set-Cookie"), ("X-One", "Location"), ("X-One", "X-Accel-Expires"), ("X-One", "X-Pad"), ("X-One", "ETag"), ("X-One", "X_One"), ("X-One: 1", "X-One"), ("X-One: 1", "X-One: \u{e9}"), ("X-One: 1\r", "X-One: 1"),
            ("X-One: 1", "Content-Length: 3"), ("X-One: 1", "Content-Length: 02"), ("X-One: 1", "Cache-Control: a"), ("text/html", ""), ("Content-type: text/html\r\n", ""), ("\r\n\r\nok", "\r\n\r\n"), ("\r\n\r\nok", ""), ("X-One", "\r\nX-One"),
        ] {
            assert_eq!(records(&config).answered(&told(&SCRIPT.replacen(from, to, 1)), &mut Vec::new()), None, "{to}");
        }
        for answer in [&whole[..whole.len() - 1], &whole[..whole.len() - 16], &[&whole[..], b"x"].concat(), &[record(7, b"x"), whole.clone()].concat(), &[&[2], &whole[1..]].concat(), b""] {
            assert_eq!(records(&config).answered(answer, &mut Vec::new()), None);
        }
    }

    #[test]
    fn a_fastcgi_server_is_asked_once_whatever_the_answer() {
        let _busy = super::super::tests::serving_on();
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up = backend.local_addr().unwrap();
            let config = Arc::new(built(&RECORDS.replace("LINES", "fastcgi_param A b;").replace("127.0.0.1:9", &up.to_string())));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let stream = listener.accept().await.unwrap().0;
            let _task = crate::clock::spawn_local(serving(config.clone(), stream, false, (address(), address(), (address(), 0)), Busy::new()));
            let (mut other, mut shorts, mut first) = (None, Vec::new(), None);
            let whole = told(SCRIPT);
            for pieces in [vec![&whole[..]], vec![&whole], vec![&whole[..30], &whole[30..]], vec![&whole[..whole.len() - 16], &whole[whole.len() - 16..]], vec![&told(&SCRIPT.replace("X-One", "Set-Cookie"))], vec![&whole]] {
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
            assert_eq!(shorts, [(0, 0), (1, 0), (0, 1), (0, 1), (0, 1), (1, 0)]);
        });
    }
}
