use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use super::*;

const MOST_HEADERS: usize = 32;

const NAMES: &[&str] = &[
    "host", "connection", "user-agent", "accept", "accept-encoding", "accept-language", "cache-control", "pragma",
    "referer", "cookie", "dnt", "priority", "origin", "upgrade-insecure-requests",
];

const OWN: &[&str] = &["connection", "keep-alive", "transfer-encoding", "server", "date", "content-type", "content-length", "location"];

#[derive(Debug)]
pub struct Short {
    date_at: usize,
    answer: Mutex<(i64, Vec<u8>)>,
    text_at: usize,
    pub(crate) chunk: usize,
    over_h2: bool,
    block: Mutex<(i64, Vec<u8>)>,
}

impl Short {
    pub fn of(level: &Level) -> Option<Short> {
        let Some(Op::Return(code, text, _)) = level.script.first() else { return None };
        let (code, text) = (*code, text.fixed().filter(|t| (1..=4096).contains(&t.len()))?);
        let ordinary = (200..600).contains(&code) && !(300..400).contains(&code) && ![204, 206, 408, 444, 499].contains(&code) && !(494..=497).contains(&code);
        let plain = level.access_log.is_empty() && level.unguarded && !level.internal && level.limit_except.is_none() && error_page_for(&level.error_page, code, true).is_none()
            && !level.gzip && !level.gunzip && level.charset.is_none() && !level.ssi && level.sub_filter.is_empty() && level.addition.iter().all(String::is_empty)
            && level.expires.is_none() && level.add_trailer.is_empty() && level.userid.enable == crate::userid::Enable::Off && level.post_action.is_none()
            && level.limit_rate.0.is_empty() && level.early_hints.is_empty() && level.try_files.is_none() && level.slice == 0
            && level.proxy.is_none() && level.fastcgi.is_none() && !level.keepalive_disable_safari && !level.reset_timedout_connection && !level.keepalive_timeout.is_zero();
        if !ordinary || !plain { return None }
        let mut head = format!("HTTP/1.1 {code} {}\r\n{}", reason(code), if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" });
        let date_at = head.len();
        crate::clock::date_line(|line| head += line);
        head += &format!("Content-Type: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n", content_type(level, ""), crate::vars::bytes(text).len());
        if let Some(t) = level.keepalive_header { head += &format!("Keep-Alive: timeout={t}\r\n"); }
        let mut over_h2 = true;
        for (name, value, always, _) in &level.add_header {
            if ["etag", "last-modified"].iter().any(|n| name.eq_ignore_ascii_case(n)) { return None }
            let value = value.fixed()?;
            over_h2 &= name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') && !OWN.iter().any(|n| name.eq_ignore_ascii_case(n)) && !value.bytes().any(|c| c < b' ' || c == 0x7f);
            if (*always || ADDED.contains(&code)) && !value.is_empty() { head += &format!("{name}: {value}\r\n"); }
        }
        head += "\r\n";
        let mut answer = crate::vars::bytes(&head);
        let text_at = answer.len();
        answer.extend(crate::vars::bytes(text));
        Some(Short { date_at, answer: Mutex::new((i64::MIN, answer)), text_at, chunk: level.http2_chunk_size, over_h2, block: Mutex::new((i64::MIN, Vec::new())) })
    }

    pub(crate) fn block_and_text(&self) -> (Vec<u8>, Vec<u8>) {
        let mut answer = self.answer.lock().unwrap_or_else(|e| e.into_inner());
        let mut block = self.block.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::clock::seconds();
        if block.0 != now {
            crate::clock::date_line(|line| answer.1[self.date_at..self.date_at + line.len()].copy_from_slice(line.as_bytes()));
            *block = (now, crate::h2::fixed_block(&answer.1[..self.text_at - 4]).unwrap_or_default());
        }
        (block.1.clone(), answer.1[self.text_at..].to_vec())
    }

    #[cfg(test)]
    pub(crate) fn sent_over_h2(&self) -> bool {
        self.block.lock().unwrap().0 != i64::MIN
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

pub fn found<'a>(config: &'a Config, listen: SocketAddr, header_buffer: usize, buf: &[u8]) -> Option<(&'a Level, &'a Short)> {
    if buf.len() > header_buffer { return None }
    let (path, host) = asked(buf)?;
    placed(config, listen, path, host).map(|(_, level, short)| (level, &**short))
}

pub fn over_h2(config: &Config, listen: SocketAddr) -> bool {
    !crate::unix::is(&listen) && route::on_address(config, &listen, false).is_some_and(|on| !on.proxy_protocol)
        && config.servers.iter().any(|s| s.locations.iter().any(|l| l.level.short.is_some()))
}

pub fn found_h2<'a, 'b>(config: &'a Config, listen: SocketAddr, header_buffer: usize, (fields, size): (impl Iterator<Item = (&'b [u8], &'b [u8])>, usize)) -> Option<&'a Arc<Short>> {
    let (mut own, mut seen, mut count) = ([None; 4], 0u32, 0);
    for (name, value) in fields {
        count += 1;
        if count > MOST_HEADERS || !value.iter().all(|c| (b' '..=b'~').contains(c)) { return None }
        if let Some(name) = name.strip_prefix(b":") {
            let at = [&b"method"[..], b"scheme", b"path", b"authority"].iter().position(|p| *p == name)?;
            if own[at].replace(value).is_some() { return None }
            continue;
        }
        if name.starts_with(b"sec-") && !name.starts_with(b"sec-websocket") && name.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') { continue }
        let known = NAMES.iter().position(|n| n.as_bytes() == name).filter(|&at| at > 1)?;
        if seen & 1 << known != 0 && name != b"cookie" { return None }
        seen |= 1 << known;
    }
    let [Some(b"GET"), Some(b"http" | b"https"), Some(path), Some(host)] = own else { return None };
    let (path, rest) = target(path)?;
    if !rest.is_empty() { return None }
    let size = size + 4 * count + 32;
    let (server, _, short) = placed(config, listen, path, plain_host(host)?)?;
    (size <= header_buffer.min(server.level.header_buffer) && server.level.ssl_verify_client == 0 && http2(config, listen, server) && short.over_h2).then_some(short)
}

fn placed<'a>(config: &'a Config, listen: SocketAddr, path: &str, host: &str) -> Option<(&'a Server, &'a Level, &'a Arc<Short>)> {
    let steps = Steps::default();
    let (server, captures, failed) = server(config, listen, false, Some(host), &steps);
    if failed.is_some() || !captures.is_empty() || !server.level.script.is_empty() || server.level.max_headers < MOST_HEADERS { return None }
    let ((_, level, redirect), at, regex, failed) = route::search(server, path, &steps);
    if at.is_none() || redirect || regex.is_some() || failed.is_some() { return None }
    Some((server, level, level.short.as_ref()?))
}

fn asked(buf: &[u8]) -> Option<(&str, &str)> {
    let rest = buf.strip_prefix(b"GET ")?;
    let (path, mut rest) = target(rest)?;
    rest = rest.strip_prefix(b" HTTP/1.1\r\n")?;
    let (mut host, mut seen, mut count) = (None, 0u32, 0);
    loop {
        if rest == b"\r\n" { return Some((path, host?)) }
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
        Some(args) => &args[args.iter().position(|c| !(c.is_ascii_alphanumeric() || b"/.-_~=&%+".contains(c))).unwrap_or(args.len())..],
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
        for server in ["location / { return 200 ok; }", "http2 on; ssl_verify_client optional_no_ca; location / { return 200 ok; }", "http2 on; listen 80 proxy_protocol; location / { return 200 ok; }"] {
            assert!(!taken_over_h2(&format!("server {{ {server} }}"), &[], &[]), "{server}");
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
                    let kept = &level.short.as_ref().unwrap().answer;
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
}
