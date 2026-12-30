use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use super::*;
use crate::vars::{Part, Var};

const MOST_HEADERS: usize = 64;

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

#[derive(Debug)]
pub enum Short { Text(Text), Proxy(Direct) }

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
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
}

impl Short {
    pub fn of(level: &Level) -> Option<Short> {
        Text::of(level).map(Short::Text).or_else(|| Direct::of(level).map(Short::Proxy))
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
        && level.fastcgi.is_none() && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero()
}

fn server_line(level: &Level) -> &'static str {
    if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" }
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

fn put(to: &mut Vec<u8>, parts: &[&[u8]]) {
    parts.iter().for_each(|p| to.extend_from_slice(p));
}

impl Direct {
    fn of(level: &Level) -> Option<Direct> {
        let p = level.proxy.as_deref()?;
        let up = &p.upstream;
        let ours = level.script.is_empty() && level.memcached.is_none() && level.add_header.is_empty() && !level.grpc && !level.scgi && !level.uwsgi && !level.proxy_h2 && level.proxy_http_11
            && level.proxy_method.is_none() && level.proxy_set_body.is_none()
            && level.proxy_pass_request_headers && !level.proxy_hide_header.iter().any(|h| h.eq_ignore_ascii_case("content-type")) && level.proxy_pass_header.is_empty()
            && level.proxy_cookie_domain.is_none() && level.proxy_cookie_path.is_none() && level.proxy_cookie_flags.is_none() && level.proxy_cache.is_none() && level.proxy_store.is_none()
            && level.proxy_bind.is_none() && level.proxy_limit_rate.0.is_empty() && !level.proxy_force_ranges && !level.proxy_ignore_client_abort && level.proxy_buffering;
        let to = !p.ssl && !p.unix && !p.grpc && p.uri.is_none() && p.url.is_none() && up.keepalive.is_some() && up.resolving.is_empty() && matches!(up.peers[..], [Peer { addr: Addr::Inet(_), down: false, .. }]);
        if !plain(level) || !ours || !to { return None }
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
        let mut after = b"Connection: keep-alive\r\n".to_vec();
        if let Some(t) = level.keepalive_header { put(&mut after, &[format!("Keep-Alive: timeout={t}\r\n").as_bytes()]); }
        Some(Direct { up: up.clone(), set, own, own_lengths, hide: level.proxy_hide_header.clone(), server: server_line(level).as_bytes(), after })
    }

    fn asking(&self, buf: &[u8], (host, peer): (&str, &SocketAddr), to: &mut Vec<u8>) -> Option<()> {
        let first = stop(buf)? + 2;
        put(to, &[&buf[..first]]);
        for bit in &self.set {
            match bit {
                Bit::Text(text) => put(to, &[text]),
                Bit::Host => put(to, &[host.as_bytes()]),
                Bit::Addr => { let _ = write!(to, "{}", peer.ip()); }
                Bit::Forwarded => {
                    lines(&buf[first..]).filter_map(named_line).filter(|h| forwarded(h.0)).for_each(|(_, value)| put(to, &[value, b", "]));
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
                put(to, &[&buf[same..at]]);
                if !leaves { put(to, &[name, b": ", spaces_off(value), b"\r\n"]); }
                same = after;
            }
            at = after;
        }
        put(to, &[&buf[same..at], b"\r\n"]);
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
        put(to, &[b"HTTP/1.1 200 OK\r\n", self.server]);
        crate::clock::date_line(|line| to.extend_from_slice(line.as_bytes()));
        put(to, &[b"Content-Type: ", ctype, b"\r\nContent-Length: ", length, b"\r\n", &self.after]);
        for (name, value) in lines(head).filter_map(named_line) {
            let known = PASSED_ONCE.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name));
            if known.is_none_or(|k| (2..5).contains(&k)) && !among(&self.hide, name) { put(to, &[name, b": ", value, b"\r\n"]); }
        }
        put(to, &[b"\r\n"]);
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
        let Some(Op::Return(code, text, _)) = level.script.first() else { return None };
        let (code, text) = (*code, text.fixed().filter(|t| (1..=4096).contains(&t.len()))?);
        let ordinary = (200..600).contains(&code) && !(300..400).contains(&code) && ![204, 206, 408, 444, 499].contains(&code) && !(494..=497).contains(&code);
        let plain = plain(level) && level.proxy.is_none() && error_page_for(&level.error_page, code, true).is_none();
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

pub fn found<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, buf: &'b [u8]) -> Option<(&'a Level, &'a Short, &'b str)> {
    if buf.len() > header_buffer { return None }
    let (path, host) = asked(buf, || route::on_address(config, &listen, false)?.name_flags)?;
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, false, Some(host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < MOST_HEADERS { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, path, &steps);
    if at.is_none() || redirect || regex.is_some() || failed.is_some() { return None }
    Some((level, level.short.as_deref()?, host))
}

fn asked(buf: &[u8], flags_for: impl Fn() -> Option<NameFlags>) -> Option<(&str, &str)> {
    let rest = buf.strip_prefix(b"GET ")?;
    let (path, mut rest) = target(rest)?;
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut host, mut seen, mut count) = (None, 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some((path, host?)) }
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
        if count > MOST_HEADERS || name.len() >= 13 && name[..13].eq_ignore_ascii_case(b"sec-websocket") { return None }
        if WATCHED_LENGTHS & length_bit(colon) == 0 { continue }
        let Some(known) = WATCHED.iter().position(|n| n.as_bytes().eq_ignore_ascii_case(name)) else { continue };
        if known > 4 || seen & 1 << known != 0 { return None }
        seen |= 1 << known;
        match known {
            0 => host = Some(plain_host(spaces_off(value))?),
            1 if !spaces_off(value).eq_ignore_ascii_case(b"keep-alive") => return None,
            _ => {}
        }
    }
}

fn target(rest: &[u8]) -> Option<(&str, &[u8])> {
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
    if dot || path.first() != Some(&b'/') { return None }
    let args = match after.strip_prefix(b"?") {
        Some(args) => &args[args.iter().position(|c| !(c.is_ascii_alphanumeric() || b"/.-_~=&%+".contains(c)))?..],
        None => after,
    };
    Some((std::str::from_utf8(path).ok()?, args))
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
}
