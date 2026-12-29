use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use super::*;

const MOST_HEADERS: usize = 32;

const NAMES: &[&str] = &[
    "host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cache-control", "pragma",
    "referer", "cookie", "dnt", "priority", "origin", "upgrade-insecure-requests",
];

#[derive(Debug)]
pub enum Short { Text(Fixed), Proxy(Direct), Fastcgi(Records) }

#[derive(Debug)]
pub struct Direct { up: Arc<Upstream>, host: Vec<u8>, server: &'static [u8], after: Vec<u8> }

#[derive(Debug)]
pub struct Records { up: Arc<Upstream>, params: crate::params::Ready, server: &'static [u8], after: Vec<u8> }

pub struct Ahead {
    pub(super) up: Arc<Upstream>,
    pub(super) tag: usize,
    pub(super) conn: Result<Conn, NoAnswer>,
    pub(super) kept: bool,
    pub(super) start: Instant,
    pub(super) lost: Option<std::io::Error>,
    pub(super) held: crate::upstream::Held,
}

impl std::fmt::Debug for Ahead {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Ahead") }
}

pub enum Went { Left(Vec<u8>), Ahead(Box<Ahead>) }

const PASSED_ONCE: &[&str] = &["content-type", "content-length", "last-modified", "etag", "cache-control", "connection", "keep-alive", "date", "server"];

#[derive(Debug)]
pub struct Fixed {
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
}

impl Short {
    pub fn of(level: &Level) -> Option<Short> {
        Fixed::of(level).map(Short::Text).or_else(|| Direct::of(level).map(Short::Proxy)).or_else(|| Records::of(level).map(Short::Fastcgi))
    }
}

fn plain(level: &Level) -> bool {
    level.access_log.is_empty() && level.unguarded && !level.internal && level.limit_except.is_none()
        && !level.gzip && !level.gunzip && level.charset.is_none() && !level.ssi && level.sub_filter.is_empty() && level.addition.iter().all(String::is_empty)
        && level.expires.is_none() && level.add_trailer.is_empty() && level.userid.enable == crate::userid::Enable::Off && level.post_action.is_none()
        && level.limit_rate.0.is_empty() && level.early_hints.is_empty() && level.try_files.is_none() && level.slice == 0
        && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero()
}

fn server_line(level: &Level) -> &'static str { if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" } }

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
        let mut after = b"Connection: keep-alive\r\n".to_vec();
        if let Some(t) = level.keepalive_header { after.extend_from_slice(format!("Keep-Alive: timeout={t}\r\n").as_bytes()); }
        Some(Direct { up: up.clone(), host: crate::vars::bytes(&host), server: server_line(level).as_bytes(), after })
    }

    fn asking(&self, buf: &[u8], to: &mut Vec<u8>) -> Option<()> {
        let mut head = lines(buf);
        to.extend_from_slice(head.next()?);
        to.extend_from_slice(b"\r\n");
        to.extend_from_slice(&self.host);
        for line in head {
            let (name, value) = named_line(line)?;
            if name.eq_ignore_ascii_case(b"host") || name.eq_ignore_ascii_case(b"connection") { continue }
            [name, b": ", value, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p));
        }
        to.extend_from_slice(b"\r\n");
        Some(())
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
                let own = name.len() > 2 && name[..2].eq_ignore_ascii_case(b"x-") && !name.eq_ignore_ascii_case(b"x-pad") && !(name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-"));
                if own { continue }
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
        to.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        to.extend_from_slice(self.server);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        [b"Content-Type: ", ctype, b"\r\nContent-Length: ", length, b"\r\n", &self.after].iter().for_each(|p| to.extend_from_slice(p));
        for (name, value) in lines(head).filter_map(named_line) {
            let known = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name));
            if known.is_none_or(|k| (2..5).contains(&k)) { [name, b": ", value, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p)); }
        }
        to.extend_from_slice(b"\r\n");
        Some(answer.len() - body)
    }

    pub async fn pass(&self, level: &Level, buf: &[u8], stream: &mut Stream, timer: &mut crate::stream::Timer, begin: impl FnOnce(), stays: impl Fn() -> bool) -> Option<Went> {
        let up = &self.up;
        if !matches!(stream, Stream::Tcp(_)) || !up.uncounted() { return None }
        let (addr, tag) = (&up.peers[0].addr, level as *const Level as usize);
        let mut conn = up.take_for(addr, tag, false).filter(|c| matches!(c.stream, Stream::Tcp(_)))?;
        let held = up.held(0);
        begin();
        let mut text = crate::stream::buffer();
        self.asking(buf, &mut text)?;
        let start = crate::clock::tick_instant();
        let went = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut conn.stream).poll_write(cx, &text) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let (whole, at, mut answer) = (went == text.len(), Instant::now(), Vec::new());
        let wait = Some(level.proxy_read_timeout).filter(|t| !t.is_zero());
        if whole {
            let read = crate::stream::reset_until(timer, || wait.and_then(|t| at.checked_add(t)), crate::stream::lend(&mut conn.stream, &mut answer, level.proxy_buffer_size.min(4096)));
            tokio::select! { biased; () = crate::stream::gone(stream) => {}, () = halted() => {}, _ = read => {} }
        }
        text.clear();
        let Some(end) = self.answered(&answer, &mut text).filter(|_| stays()) else {
            recycle(text);
            conn.ahead = Some(Box::new((answer, went, start, at)));
            return Some(Went::Ahead(Box::new(Ahead { up: up.clone(), tag, conn: Ok(conn), kept: true, start, lost: None, held })))
        };
        up.put(conn, addr.clone(), tag);
        drop(held);
        let parts = [&text[..], &answer[end..]];
        let sent = std::future::poll_fn(|cx| Poll::Ready(match poll_parts(stream, cx, &parts) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let left = if sent == text.len() + answer.len() - end { Vec::new() } else { parts.concat().split_off(sent) };
        recycle(text);
        recycle(answer);
        Some(Went::Left(left))
    }
}

impl Records {
    fn of(level: &Level) -> Option<Records> {
        let p = level.fastcgi.as_deref()?;
        let up = &p.upstream;
        let ours = level.proxy.is_none() && level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && level.fastcgi_cache.is_none() && level.fastcgi_store.is_none()
            && level.fastcgi_hide_header.is_empty() && level.fastcgi_pass_header.is_empty() && level.fastcgi_bind.is_none() && level.fastcgi_limit_rate.0.is_empty()
            && !level.fastcgi_force_ranges && !level.fastcgi_ignore_client_abort && level.fastcgi_buffering && !level.fastcgi_intercept_errors;
        let to = !p.unix && p.url.is_none() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !plain(level) || !ours || !to { return None }
        let params = crate::params::Ready::of(&level.fastcgi_param, &crate::vars::Files::of(level, ""), level.fastcgi_pass_request_headers, level.fastcgi_keep_conn)?;
        let mut after = b"Connection: keep-alive\r\n".to_vec();
        if let Some(t) = level.keepalive_header { after.extend_from_slice(format!("Keep-Alive: timeout={t}\r\n").as_bytes()); }
        Some(Records { up: up.clone(), params, server: server_line(level).as_bytes(), after })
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

    fn answered(&self, head: &[u8], to: &mut Vec<u8>) -> Option<()> {
        let (mut rest, mut seen, mut ctype, mut length) = (head, 0u32, None, None);
        while !rest.starts_with(b"\r\n") {
            let end = rest.iter().position(|c| !(b' '..=b'~').contains(c)).filter(|&at| rest[at..].starts_with(b"\r\n"))?;
            let line = &rest[..end];
            rest = &rest[end + 2..];
            let (name, value) = named_line(line).filter(|(n, _)| !n.is_empty() && n.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-'))?;
            let Some(known) = ["content-type", "content-length", "cache-control"].iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else {
                let own = name.len() > 2 && name[..2].eq_ignore_ascii_case(b"x-") && !name.eq_ignore_ascii_case(b"x-pad") && !(name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"x-accel-"));
                if own { continue }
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
        to.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        to.extend_from_slice(self.server);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        [b"Content-Type: ", ctype, b"\r\nContent-Length: ", size, b"\r\n", &self.after].iter().for_each(|p| to.extend_from_slice(p));
        for (name, value) in lines(head).filter_map(named_line) {
            if name.eq_ignore_ascii_case(b"content-type") || name.eq_ignore_ascii_case(b"content-length") { continue }
            [name, b": ", value, b"\r\n"].iter().for_each(|p| to.extend_from_slice(p));
        }
        to.extend_from_slice(b"\r\n");
        to.extend_from_slice(body);
        Some(())
    }

    pub async fn pass(&self, level: &Level, (buf, found, ends): (&[u8], &Found<'_, '_>, Sides<'_>), stream: &mut Stream, timer: &mut crate::stream::Timer, begin: impl FnOnce(), stays: impl Fn() -> bool) -> Option<Went> {
        let up = &self.up;
        if !matches!(stream, Stream::Tcp(_)) || !up.uncounted() { return None }
        let mut text = crate::stream::buffer();
        self.asking(buf, found, ends, &mut text)?;
        let (addr, tag) = (&up.peers[0].addr, level as *const Level as usize);
        let taken = if level.fastcgi_keep_conn { up.take_for(addr, tag, false) } else { None };
        let (held, kept) = (up.held(0), taken.is_some());
        begin();
        let start = crate::clock::tick_instant();
        let ahead = |conn, lost, held| Some(Went::Ahead(Box::new(Ahead { up: up.clone(), tag, conn, kept, start, lost, held })));
        let mut conn = match taken {
            Some(conn) => conn,
            None => match Box::pin(connect_within(addr, None, level, level.fastcgi_connect_timeout)).await {
                Ok(s) => {
                    if level.fastcgi_socket_keepalive { let _ = socket2::SockRef::from(&s).set_keepalive(true); }
                    Conn::new(Stream::Tcp(s), Instant::now())
                }
                Err(e) => return ahead(Err(e), None, held),
            },
        };
        let wrote = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut conn.stream).poll_write(cx, &text) { Poll::Ready(n) => n, Poll::Pending => Ok(0) })).await;
        let (went, mut lost) = match wrote { Ok(n) => (n, None), Err(e) => (0, Some(e)) };
        let (whole, at, mut answer) = (went == text.len(), Instant::now(), Vec::new());
        if whole {
            let read = crate::stream::reset_until(timer, || at.checked_add(level.fastcgi_read_timeout), crate::stream::lend(&mut conn.stream, &mut answer, level.fastcgi_buffer_size.min(4096)));
            tokio::select! { biased; () = crate::stream::gone(stream) => {}, () = halted() => {}, n = read => if let Some(Err(e)) = n { lost = Some(e) } }
        }
        text.clear();
        let mut content = crate::stream::buffer();
        let done = Records::content(&answer, &mut content).and_then(|()| self.answered(&content, &mut text)).filter(|()| stays());
        recycle(content);
        if done.is_none() {
            recycle(text);
            conn.ahead = Some(Box::new((answer, went, start, at)));
            return ahead(Ok(conn), lost, held)
        }
        if level.fastcgi_keep_conn { up.put(conn, addr.clone(), tag) } else { drop(conn) }
        drop(held);
        recycle(answer);
        let sent = std::future::poll_fn(|cx| Poll::Ready(match Pin::new(&mut *stream).poll_write(cx, &text) { Poll::Ready(Ok(n)) => n, _ => 0 })).await;
        let left = if sent == text.len() { Vec::new() } else { text.split_off(sent) };
        recycle(text);
        Some(Went::Left(left))
    }
}

impl Fixed {
    fn of(level: &Level) -> Option<Fixed> {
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
            let value = value.fixed()?;
            if (*always || ADDED.contains(&code)) && !value.is_empty() { head += &format!("{name}: {value}\r\n"); }
        }
        head += "\r\n";
        let mut answer = crate::vars::bytes(&head);
        answer.extend(crate::vars::bytes(text));
        Some(Fixed { date_at, answer: Mutex::new((i64::MIN, answer)) })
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
