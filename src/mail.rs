use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub use twinx_engine::mail::*;

use crate::stream::Stream;
use crate::stream_proxy::{Piped, Traffic, pipe, until_halted};

const IMAP_NAMES: [&str; 5] = ["AUTH=PLAIN", "AUTH=LOGIN", "", "AUTH=CRAM-MD5", "AUTH=EXTERNAL"];
const POP3_NAMES: [&str; 5] = ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"];
const SMTP_NAMES: [&str; 5] = ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"];

#[derive(Debug)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    pub sockets: Vec<(SocketAddr, crate::conf::Listening)>,
    pub binds: Vec<SocketAddr>,
    pub protocol: Protocol,
    pub name: String,
    pub starttls: Starttls,
    pub tls: Option<Arc<crate::tls::ServerTls>>,
    pub ssl: Vec<SocketAddr>,
    pub verify: u8,
    pub pass_client_cert: bool,
    pub max_errors: u64,
    pub timeout: Duration,
    pub proxy_timeout: Duration,
    pub error_log: Vec<(Arc<crate::log::Log>, usize)>,
    pub auth_http: Option<AuthHttp>,
    pub pass_error_message: bool,
    pub proxy_protocol: Vec<SocketAddr>,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub send_proxy_protocol: bool,
    pub smtp_auth: bool,
    pub xclient: bool,
    pub auth_http_headers: String,
    pub resolver: Option<(Arc<crate::resolver::Resolver>, Duration)>,
    pub client_buffer: usize,
    pub imap_client_buffer: usize,
    pub proxy_buffer: usize,
    pub auth_http_timeout: Duration,
    pub greeting_delay: Duration,
    auth: u8,
    replies: Replies,
}

#[derive(Debug, Default, PartialEq)]
struct Replies {
    greeting: Vec<u8>,
    salt: bool,
    capability: Vec<u8>,
    starttls: Vec<u8>,
    starttls_only: Vec<u8>,
    methods: Vec<u8>,
}

impl Server {
    pub fn new(listen: Vec<SocketAddr>, protocol: Protocol, name: String, capabilities: &[String], auth: u8) -> Server {
        let replies = replies(protocol, &name, capabilities, auth);
        Server { listen, sockets: Vec::new(), binds: Vec::new(), protocol, name, starttls: Starttls::Off, tls: None, ssl: Vec::new(), verify: 0, pass_client_cert: false, max_errors: 5, timeout: Duration::from_secs(60), proxy_timeout: Duration::from_secs(24 * 3600), error_log: Vec::new(), auth_http: None, pass_error_message: false, proxy_protocol: Vec::new(), real_ip_from: Vec::new(), send_proxy_protocol: false, smtp_auth: false, xclient: true, auth_http_headers: String::new(), resolver: None, client_buffer: BUFFER, imap_client_buffer: BUFFER, proxy_buffer: BUFFER, auth_http_timeout: Duration::from_secs(60), greeting_delay: Duration::ZERO, auth, replies }
    }
}

fn enabled(auth: u8, names: &[&'static str; 5]) -> Vec<&'static str> {
    names.iter().enumerate().filter(|(i, n)| auth & (1 << i) != 0 && !n.is_empty()).map(|(_, n)| *n).collect()
}

fn replies(protocol: Protocol, name: &str, caps: &[String], auth: u8) -> Replies {
    match protocol {
        Protocol::Imap => {
            let caps = caps.iter().map(|c| format!(" {c}")).collect::<String>();
            let methods = enabled(auth, &IMAP_NAMES).iter().map(|m| format!(" {m}")).collect::<String>();
            Replies {
                greeting: b"* OK IMAP4 ready\r\n".to_vec(),
                salt: false,
                capability: format!("* CAPABILITY{caps}{methods}\r\n").into_bytes(),
                starttls: format!("* CAPABILITY{caps}{methods} STARTTLS\r\n").into_bytes(),
                starttls_only: format!("* CAPABILITY{caps} STARTTLS LOGINDISABLED\r\n").into_bytes(),
                methods: Vec::new(),
            }
        }
        Protocol::Pop3 => {
            let auth = if auth & PLAIN != 0 { auth | LOGIN } else { auth };
            let lines = caps.iter().map(|c| format!("{c}\r\n")).collect::<String>();
            let methods = enabled(auth, &POP3_NAMES);
            let sasl = if methods.is_empty() { String::new() } else { format!("SASL {}\r\n", methods.join(" ")) };
            let not_user = caps.iter().filter(|c| !c.eq_ignore_ascii_case("USER")).map(|c| format!("{c}\r\n")).collect::<String>();
            const HEAD: &str = "+OK Capability list follows\r\n";
            Replies {
                greeting: b"+OK POP3 ready\r\n".to_vec(),
                salt: auth & (APOP | CRAM_MD5) != 0,
                capability: format!("{HEAD}{lines}{sasl}.\r\n").into_bytes(),
                starttls: format!("{HEAD}{lines}{sasl}STLS\r\n.\r\n").into_bytes(),
                starttls_only: format!("{HEAD}{not_user}STLS\r\n.\r\n").into_bytes(),
                methods: format!("+OK methods supported:\r\n{}.\r\n", methods.iter().map(|m| format!("{m}\r\n")).collect::<String>()).into_bytes(),
            }
        }
        Protocol::Smtp => {
            let methods = enabled(auth, &SMTP_NAMES);
            let mut lines: Vec<String> = std::iter::once(name.to_string()).chain(caps.iter().cloned()).collect();
            let plain = lines.clone();
            if !methods.is_empty() { lines.push(format!("AUTH {}", methods.join(" "))) }
            let ehlo = |lines: &[String]| lines.iter().enumerate().map(|(i, l)| format!("250{}{l}\r\n", if i + 1 == lines.len() { ' ' } else { '-' })).collect::<String>().into_bytes();
            let with = |mut lines: Vec<String>| { lines.push("STARTTLS".into()); ehlo(&lines) };
            Replies {
                greeting: format!("220 {name} ESMTP ready\r\n").into_bytes(),
                salt: false,
                capability: ehlo(&lines),
                starttls: with(lines.clone()),
                starttls_only: with(plain),
                methods: Vec::new(),
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Next { Stay, Quit, Tls, Invalid }

struct Session<'a> {
    server: &'a Server,
    tls: bool,
}

impl Session<'_> {
    fn capability(&self) -> &[u8] {
        let r = &self.server.replies;
        match (self.tls, self.server.starttls) {
            (false, Starttls::On) => &r.starttls,
            (false, Starttls::Only) => &r.starttls_only,
            _ => &r.capability,
        }
    }

    fn starttls(&self) -> bool {
        !self.tls && self.server.starttls != Starttls::Off && self.server.tls.is_some()
    }

    fn command(&self, line: &[u8]) -> (Vec<u8>, Next) {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let text = String::from_utf8_lossy(line);
        match self.server.protocol {
            Protocol::Imap => self.imap(&text),
            Protocol::Pop3 => self.pop3(&text),
            Protocol::Smtp => self.smtp(&text),
        }
    }

    fn imap(&self, line: &str) -> (Vec<u8>, Next) {
        let (tag, rest) = match line.split_once(' ') { Some((t, r)) if !t.is_empty() => (format!("{t} "), r), _ => ("* ".to_string(), "") };
        self.imap_command(tag.as_bytes(), &rest.split(' ').next().unwrap_or_default().to_ascii_uppercase())
    }

    fn imap_command(&self, tag: &[u8], command: &str) -> (Vec<u8>, Next) {
        let (text, next): (&[u8], Next) = match command {
            "CAPABILITY" => (self.capability(), Next::Stay),
            "NOOP" => (b"", Next::Stay),
            "LOGOUT" => (b"* BYE\r\n", Next::Quit),
            "STARTTLS" if self.starttls() => (b"", Next::Tls),
            "STARTTLS" => return ([tag, b"BAD invalid command\r\n"].concat(), Next::Stay),
            _ => return ([tag, b"BAD invalid command\r\n"].concat(), Next::Invalid),
        };
        ([text, tag, b"OK completed\r\n"].concat(), next)
    }

    fn pop3(&self, line: &str) -> (Vec<u8>, Next) {
        let command = line.split(' ').next().unwrap_or_default().to_ascii_uppercase();
        match command.as_str() {
            "CAPA" => (self.capability().to_vec(), Next::Stay),
            "NOOP" => (b"+OK\r\n".to_vec(), Next::Stay),
            "QUIT" => (b"+OK\r\n".to_vec(), Next::Quit),
            "STLS" if self.starttls() => (b"+OK\r\n".to_vec(), Next::Tls),
            "STLS" => (b"-ERR invalid command\r\n".to_vec(), Next::Stay),
            _ => (b"-ERR invalid command\r\n".to_vec(), Next::Invalid),
        }
    }

    fn smtp(&self, line: &str) -> (Vec<u8>, Next) {
        let mut words = line.split(' ').filter(|w| !w.is_empty());
        let command = words.next().unwrap_or_default().to_ascii_uppercase();
        let args = words.count();
        match command.as_str() {
            "HELO" | "EHLO" if args != 1 => (b"501 5.5.4 Invalid argument\r\n".to_vec(), Next::Stay),
            "HELO" => (format!("250 {}\r\n", self.server.name).into_bytes(), Next::Stay),
            "EHLO" => (self.capability().to_vec(), Next::Stay),
            "NOOP" | "RSET" => (b"250 2.0.0 OK\r\n".to_vec(), Next::Stay),
            "QUIT" => (b"221 2.0.0 Bye\r\n".to_vec(), Next::Quit),
            "STARTTLS" if self.starttls() => (b"220 2.0.0 Start TLS\r\n".to_vec(), Next::Tls),
            "STARTTLS" => (b"500 5.5.1 Invalid command\r\n".to_vec(), Next::Stay),
            _ => (b"500 5.5.1 Invalid command\r\n".to_vec(), Next::Invalid),
        }
    }
}

const BUFFER: usize = 4096;
const POP3_BUFFER: usize = 128;
const TAG: usize = 32;

fn info(server: &Server, text: &str) {
    let line = format!("{} [info] {}#0: {text}\n", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id());
    server.error_log.iter().filter(|l| l.1 <= 1).for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

#[derive(Debug)]
enum Closed { Eof, Timeout, Error, TooLong, Invalid, LiteralFollows, Broken(&'static str, std::io::Error) }

struct Io {
    stream: Stream,
    buf: Vec<u8>,
    pos: usize,
    ssl: Option<Box<crate::tls::Session>>,
    timeout: Duration,
    deadline: tokio::time::Instant,
    limit: usize,
    cr_ends: bool,
    held: Vec<u8>,
    login: Vec<u8>,
}

impl Io {
    fn new(stream: Stream, timeout: Duration) -> Io {
        Io { stream, buf: Vec::new(), pos: 0, ssl: None, timeout, deadline: tokio::time::Instant::now() + timeout, limit: BUFFER, cr_ends: false, held: Vec::new(), login: Vec::new() }
    }

    fn restart(&mut self) {
        self.deadline = tokio::time::Instant::now() + self.timeout;
    }

    async fn fill(&mut self) -> Result<(), Closed> {
        self.buf.drain(..self.pos);
        self.pos = 0;
        let mut chunk = [0u8; BUFFER];
        if tokio::time::Instant::now() >= self.deadline { return Err(Closed::Timeout) }
        match tokio::time::timeout_at(self.deadline, self.stream.read(&mut chunk)).await {
            Ok(Ok(0)) => Err(Closed::Eof),
            Ok(Ok(n)) => { self.buf.extend_from_slice(&chunk[..n]); Ok(()) }
            Ok(Err(e)) => Err(Closed::Broken("recv()", e)),
            Err(_) => Err(Closed::Timeout),
        }
    }

    async fn byte(&mut self) -> Result<u8, Closed> {
        while self.pos >= self.buf.len() { self.fill().await? }
        self.pos += 1;
        Ok(self.buf[self.pos - 1])
    }

    fn too_long(&mut self, room: usize) -> Closed {
        self.held.extend_from_slice(&self.buf[self.pos..self.pos + room]);
        Closed::TooLong
    }

    async fn line(&mut self) -> Result<Vec<u8>, Closed> {
        let room = self.limit.saturating_sub(self.held.len());
        loop {
            if let Some(i) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                if i >= room { return Err(self.too_long(room)) }
                if !self.held.is_empty() { self.held.extend_from_slice(&self.buf[self.pos..=self.pos + i]) }
                let line = &self.buf[self.pos..self.pos + i];
                let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
                self.pos += i + 1;
                if self.cr_ends && line.contains(&b'\r') { return Err(Closed::Invalid) }
                return Ok(line)
            }
            if self.buf.len() - self.pos >= room { return Err(self.too_long(room)) }
            self.fill().await?;
        }
    }

    async fn send(&mut self, mut data: &[u8]) -> Result<(), Closed> {
        let broken = |e| Closed::Broken("send()", e);
        while !data.is_empty() {
            match tokio::time::timeout(self.timeout, self.stream.write(data)).await.map_err(|_| Closed::Timeout)?.map_err(broken)? {
                0 => return Err(broken(std::io::ErrorKind::WriteZero.into())),
                n => data = &data[n..],
            }
        }
        tokio::time::timeout(self.timeout, self.stream.flush()).await.map_err(|_| Closed::Timeout)?.map_err(broken)
    }

    async fn close(&mut self) {
        let _ = tokio::time::timeout(self.timeout, self.stream.shutdown()).await;
    }

    async fn pass(&mut self, data: &[u8]) -> Result<(), Closed> {
        self.stream.write_all(data).await.map_err(|e| Closed::Broken("send()", e))
    }

    fn rest(&mut self) -> Vec<u8> {
        let rest = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        rest
    }

    async fn secure(self, server: &Server) -> Result<Io, Closed> {
        let (Stream::Tcp(tcp), Some(tls)) = (self.stream, server.tls.as_deref()) else { return Err(Closed::Error) };
        let (stream, session) = tokio::time::timeout_at(self.deadline, Box::pin(crate::tls::accept_fixed(tcp, tls, self.timeout))).await.ok().flatten().ok_or(Closed::Error)?;
        let mut io = Io { stream, buf: Vec::new(), pos: 0, ssl: None, timeout: self.timeout, deadline: self.deadline, limit: self.limit, cr_ends: self.cr_ends, held: Vec::new(), login: self.login };
        if let Err(status) = crate::http::cert_error(server.verify, Some(&session)) {
            io.send(cert_reply(server.protocol, status == 496)).await?;
            return Err(Closed::Error)
        }
        io.ssl = Some(Box::new(session));
        Ok(io)
    }
}

async fn imap_words(io: &mut Io, tag: &mut Option<Vec<u8>>) -> Result<Vec<Vec<u8>>, Closed> {
    let mut words: Vec<Vec<u8>> = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    io.held.clear();
    macro_rules! byte {
        () => {{
            let b = io.byte().await?;
            io.held.push(b);
            if io.held.len() >= io.limit && b != b'\n' {
                *tag = words.first().cloned();
                return Err(Closed::TooLong)
            }
            b
        }};
    }
    macro_rules! invalid {
        ($from:expr) => {{
            let mut b = $from;
            let mut skipped = Vec::new();
            while b != b'\n' {
                skipped.push(b);
                b = byte!();
            }
            let skipped = skipped.strip_suffix(b"\r").unwrap_or(&skipped);
            if skipped.ends_with(b"+}") && io.pos.max(io.held.len()) > b"{1+}\n".len() {
                *tag = words.first().cloned();
                return Err(Closed::LiteralFollows)
            }
            words.truncate(1);
            return Ok(words)
        }};
    }
    let mut first = Vec::new();
    loop {
        let b = byte!();
        if b == b' ' { break }
        if first.len() < TAG && (b.is_ascii_alphanumeric() || b"-._".contains(&b)) {
            first.push(b);
            continue
        }
        invalid!(b)
    }
    words.push(first);
    loop {
        match byte!() {
            b'\n' => break,
            b'\r' => {}
            b' ' => words.extend(word.take()),
            b'"' if word.is_none() => {
                let mut quoted = Vec::new();
                loop {
                    match byte!() {
                        b'\\' => quoted.push(byte!()),
                        b'"' => break,
                        b'\n' => { words.push(quoted); return Ok(words) }
                        c => quoted.push(c),
                    }
                }
                words.push(quoted);
            }
            b'{' if word.is_none() => {
                let (mut n, mut sync) = (0usize, true);
                loop {
                    match byte!() {
                        b'}' if !sync || n <= usize::MAX / 10 => break,
                        b'+' if sync && n <= usize::MAX / 10 => sync = false,
                        b @ b'0'..=b'9' if sync && n <= usize::MAX / 10 => n = n.wrapping_mul(10).wrapping_add(usize::from(b - b'0')),
                        b => invalid!(b),
                    }
                }
                loop {
                    match byte!() {
                        b'\r' => {}
                        b'\n' => break,
                        b => invalid!(b),
                    }
                }
                if sync { io.send(b"+ OK\r\n").await? }
                let mut literal = Vec::new();
                for _ in 0..n.max(1) { literal.push(byte!()) }
                words.push(literal);
                match byte!() {
                    b' ' | b'\r' => {}
                    b'\n' => break,
                    b => invalid!(b),
                }
            }
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

#[derive(Debug, PartialEq)]
struct Credentials {
    login: Vec<u8>,
    passwd: Vec<u8>,
    method: &'static str,
}

fn base64(word: &[u8]) -> Option<Vec<u8>> {
    crate::vars::decode_base64(std::str::from_utf8(word).ok()?)
}

fn plain(word: &[u8]) -> Option<Credentials> {
    let decoded = base64(word)?;
    let mut parts = decoded.splitn(3, |&b| b == 0).skip(1);
    let (login, passwd) = (parts.next()?.to_vec(), parts.next()?.to_vec());
    Some(Credentials { login, passwd, method: "plain" })
}

fn cram_md5(word: &[u8]) -> Option<Credentials> {
    let decoded = base64(word)?;
    let at = decoded.iter().rposition(|&b| b == b' ')?;
    let digest = decoded[at + 1..].to_vec();
    (digest.len() == 32).then(|| Credentials { login: decoded[..at].to_vec(), passwd: digest, method: "cram-md5" })
}

fn salt(server: &Server) -> String {
    let mut random = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    format!("<{}.{}@{}>", u32::from_le_bytes(random) >> 1, crate::clock::seconds(), server.name)
}

fn greeting(server: &Server, salt: &str) -> Vec<u8> {
    let r = &server.replies;
    if !r.salt { return r.greeting.clone() }
    let head = r.greeting.strip_suffix(b"\r\n").unwrap_or(&r.greeting);
    [head, format!(" {salt}\r\n").as_bytes()].concat()
}

const USERNAME: &str = "VXNlcm5hbWU6";
const PASSWORD: &str = "UGFzc3dvcmQ6";

async fn authenticate(server: &Server, io: &mut Io, args: &[Vec<u8>], salt: &str, next: &str) -> Result<Option<Credentials>, Closed> {
    let Some(method) = args.first().map(|m| String::from_utf8_lossy(m).to_ascii_uppercase()) else { return Ok(None) };
    let ask = |text: &str| format!("{next}{text}\r\n").into_bytes();
    let auth = server.auth;
    Ok(match (method.as_str(), args.len()) {
        ("LOGIN", 1 | 2) => {
            let login = if args.len() == 2 { base64(&args[1]) } else { io.send(&ask(USERNAME)).await?; base64(&io.line().await?) };
            let Some(login) = login else { return Ok(None) };
            io.login.clone_from(&login);
            io.send(&ask(PASSWORD)).await?;
            base64(&io.line().await?).map(|passwd| Credentials { login, passwd, method: "plain" })
        }
        ("PLAIN", 1) => { io.send(&ask("")).await?; plain(&io.line().await?) }
        ("PLAIN", 2) => plain(&args[1]),
        ("CRAM-MD5", 1) if auth & CRAM_MD5 != 0 => {
            io.send(&ask(&crate::tls::base64(salt.as_bytes()))).await?;
            let line = io.line().await?;
            if let Some(sent) = base64(&line) { io.login = sent.split(|&b| b == b' ').next().unwrap_or_default().to_vec() }
            cram_md5(&line)
        }
        ("EXTERNAL", 1 | 2) if auth & EXTERNAL != 0 => {
            let login = if args.len() == 2 { base64(&args[1]) } else { io.send(&ask(USERNAME)).await?; base64(&io.line().await?) };
            login.map(|login| Credentials { login, passwd: Vec::new(), method: "external" })
        }
        _ => None,
    })
}

#[derive(Debug, PartialEq)]
enum Auth {
    Ok { addr: SocketAddr, login: Vec<u8>, passwd: Option<Vec<u8>> },
    Fail { message: Vec<u8>, wait: u64, code: Vec<u8> },
    Wait(u64),
    Error,
}

struct Client {
    number: u64,
    peer: SocketAddr,
    local: SocketAddr,
    addr: SocketAddr,
    proxied: Option<crate::proxy_protocol::Proxied>,
    host: String,
}

#[derive(Debug, Default)]
struct Smtp {
    helo: Vec<u8>,
    esmtp: bool,
    from: Vec<u8>,
    to: Vec<u8>,
}

const UNAVAILABLE: &str = "[UNAVAILABLE]";
const TEMPUNAVAIL: &str = "[TEMPUNAVAIL]";

const CONNECTING: &str = "connecting to upstream";
const READING: &str = "reading response from upstream";
const PROXY_HEADER: &str = "sending PROXY protocol header to upstream";
const SENDING_USER: &str = "sending user name to upstream";
const SENDING_PASSWORD: &str = "sending password to upstream";
const HTTP_AUTH: &str = "in http auth state";
const SENDING_AUTH: &str = "sending AUTH to upstream";
const TIMED_OUT: &str = "client timed out (110: Connection timed out)";
const LOG_LINE: usize = 2048;
const AUTH_ANSWER: usize = 1024;

#[derive(Clone, Copy)]
struct Context<'a> {
    server: &'a Server,
    client: &'a Client,
    login: &'a [u8],
    starttls: bool,
    upstream: Option<SocketAddr>,
}

impl<'a> Context<'a> {
    fn new(server: &'a Server, client: &'a Client, login: &'a [u8], tls: bool) -> Context<'a> {
        Context { server, client, login, starttls: tls && !server.ssl.contains(&client.addr), upstream: None }
    }

    fn text(&self, text: &[u8], action: &str) -> Vec<u8> {
        let Client { number, peer, addr, .. } = self.client;
        let starttls = if self.starttls { " using starttls" } else { "" };
        let action = if action.is_empty() { String::new() } else { format!(" while {action}") };
        let mut line = [format!("*{number} ").as_bytes(), text, format!("{action}, client: {}{starttls}, server: {}", crate::unix::ip(peer), crate::unix::show(addr)).as_bytes()].concat();
        if !self.login.is_empty() { line.extend([b", login: \"", self.login, b"\""].concat()) }
        if let Some(up) = self.upstream { line.extend(format!(", upstream: {}:{}", up.ip(), up.port()).into_bytes()) }
        line
    }

    fn log(&self, severity: &str, text: impl AsRef<[u8]>, action: &str) {
        let level = match severity { "info" => 1, "error" => 4, _ => 5 };
        let mut line = format!("{} [{severity}] {}#0: ", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id()).into_bytes();
        line.extend(self.text(text.as_ref(), action));
        line.truncate(LOG_LINE - 1);
        line.push(b'\n');
        self.server.error_log.iter().filter(|l| l.1 <= level).for_each(|l| { let _ = l.0.write_all(&line); });
    }

    async fn refuse(&self, io: &mut Io, reply: &[u8], action: &str) {
        if let Err(Closed::Timeout) = io.send(reply).await { self.log("info", TIMED_OUT, action) }
    }

    fn broken(&self, call: &str, e: &std::io::Error, action: &str) {
        self.log("error", format!("{call} failed {}", crate::http::os_error(e)), action);
    }

    fn unconnected(&self, addr: impl std::fmt::Display, e: &std::io::Error, action: &str, (call, next): (&str, &str)) {
        let (severity, at_once) = crate::http::connect_error(false, e);
        if !at_once { return self.broken(call, e, next) }
        self.log(severity, format!("connect() to {addr} failed {}", crate::http::os_error(e)), action);
    }
}

fn valid_host(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
}

async fn client_host(server: &Server, ip: std::net::IpAddr) -> String {
    let Some((resolver, timeout)) = &server.resolver else { return UNAVAILABLE.into() };
    if crate::geo::stand_in(ip) { return TEMPUNAVAIL.into() }
    let unresolved = |none: bool| if none { UNAVAILABLE } else { TEMPUNAVAIL }.to_string();
    let host = match resolver.reverse(ip, *timeout).await {
        Ok(host) if valid_host(&host) => host,
        Ok(_) => return TEMPUNAVAIL.into(),
        Err(none) => return unresolved(none),
    };
    match resolver.resolve(&host, *timeout).await {
        Some(addrs) if addrs.contains(&ip) => host,
        Some(_) => UNAVAILABLE.into(),
        None => TEMPUNAVAIL.into(),
    }
}

fn escape(value: &[u8]) -> String {
    value.iter().map(|&b| if b <= b' ' || b == b'%' || b >= 0x7f { format!("%{b:02X}") } else { (b as char).to_string() }).collect()
}

fn ssl_headers(server: &Server, ssl: Option<&crate::tls::Session>) -> String {
    let Some(s) = ssl else { return String::new() };
    let mut fields = vec![("", "on".to_string())];
    if server.verify > 0 {
        fields.extend([("-Verify", s.verify.clone()), ("-Subject", s.subject.clone().unwrap_or_default()), ("-Issuer", s.client_var("i_dn"))]);
        fields.extend([("-Serial", s.client_var("serial")), ("-Fingerprint", s.client_var("fingerprint"))]);
        if server.pass_client_cert { fields.push(("-Cert", escape(s.client_var("raw_cert").as_bytes()))) }
    }
    fields.extend([("-Cipher", s.cipher.clone()), ("-Protocol", s.protocol.clone())]);
    fields.iter().filter(|f| !f.1.is_empty()).map(|(name, value)| format!("Auth-SSL{name}: {value}\r\n")).collect()
}

fn cert_reply(protocol: Protocol, no_cert: bool) -> &'static [u8] {
    match (protocol, no_cert) {
        (Protocol::Imap, false) => b"* BYE SSL certificate error\r\n",
        (Protocol::Imap, true) => b"* BYE No required SSL certificate\r\n",
        (Protocol::Pop3, false) => b"-ERR SSL certificate error\r\n",
        (Protocol::Pop3, true) => b"-ERR No required SSL certificate\r\n",
        (Protocol::Smtp, false) => b"421 4.7.1 SSL certificate error\r\n",
        (Protocol::Smtp, true) => b"421 4.7.1 No required SSL certificate\r\n",
    }
}

fn auth_request(server: &Server, a: &AuthHttp, c: &Credentials, (salt, attempt, client): (&str, u32, &Client), ssl: Option<&crate::tls::Session>, smtp: Option<&Smtp>) -> Vec<u8> {
    let protocol = server.protocol.name();
    let salt = if ["cram-md5", "apop"].contains(&c.method) { format!("Auth-Salt: {salt}\r\n") } else { String::new() };
    let host = if server.protocol == Protocol::Smtp { format!("Client-Host: {}\r\n", client.host) } else { String::new() };
    let proxied = client.proxied.as_ref().and_then(|p| p.src.zip(p.dst)).map_or_else(String::new, |(src, dst)| format!(
        "Proxy-Protocol-Addr: {}\r\nProxy-Protocol-Port: {}\r\nProxy-Protocol-Server-Addr: {}\r\nProxy-Protocol-Server-Port: {}\r\n", src.ip(), src.port(), dst.ip(), dst.port()));
    let envelope = smtp.filter(|_| c.method == "none").map_or_else(String::new, |m| format!(
        "Auth-SMTP-Helo: {}\r\nAuth-SMTP-From: {}\r\nAuth-SMTP-To: {}\r\n", String::from_utf8_lossy(&m.helo), String::from_utf8_lossy(&m.from), String::from_utf8_lossy(&m.to)));
    format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nAuth-Method: {}\r\nAuth-User: {}\r\nAuth-Pass: {}\r\n{salt}Auth-Protocol: {protocol}\r\nAuth-Login-Attempt: {attempt}\r\nClient-IP: {}\r\n{host}{proxied}{envelope}{}{}\r\n",
        a.uri, a.host, c.method, escape(&c.login), escape(&c.passwd), crate::unix::ip(&client.peer), ssl_headers(server, ssl), server.auth_http_headers
    ).into_bytes()
}

#[derive(Debug, PartialEq)]
enum Head<'a> {
    More,
    Wrong(&'static str),
    End,
    Field(&'a [u8], &'a [u8], usize),
}

fn line_end(got: &[u8], at: usize, wrong: &'static str) -> Result<(usize, usize), Head<'static>> {
    let end = at + got[at..].iter().position(|b| matches!(b, b'\r' | b'\n')).ok_or(Head::More)?;
    match (got[end], got.get(end + 1)) {
        (b'\n', _) => Ok((end, end + 1)),
        (_, Some(b'\n')) => Ok((end, end + 2)),
        (_, None) => Err(Head::More),
        _ => Err(Head::Wrong(wrong)),
    }
}

fn auth_field(got: &[u8], at: usize) -> Head<'_> {
    const WRONG: &str = "sent invalid header in response";
    let name = at + got[at..].iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'-').count();
    match got.get(name) {
        _ if got.get(at) == Some(&b'-') => return Head::Wrong(WRONG),
        None => return Head::More,
        Some(b':' | b'\r' | b'\n') => {}
        Some(_) => return Head::Wrong(WRONG),
    }
    if name == at && got[at] == b':' { return Head::Wrong(WRONG) }
    let (end, next) = match line_end(got, name, WRONG) { Ok(ends) => ends, Err(head) => return head };
    if end == at { return Head::End }
    let mut value = &got[(name + 1).min(end)..end];
    while let Some(rest) = value.strip_prefix(b" ") { value = rest }
    while let Some(rest) = value.strip_suffix(b" ") { value = rest }
    Head::Field(&got[at..name], value, next)
}

#[derive(Debug, PartialEq)]
struct Answered {
    login: Vec<u8>,
    passwd: Option<Vec<u8>>,
    waiting: bool,
    auth: Result<Auth, String>,
}

fn auth_answer(got: &[u8], c: &Credentials, smtp: bool, mut waiting: bool) -> Option<Answered> {
    const STATUS: &[u8] = b"HTTP/";
    let (mut login, mut passwd) = (c.login.clone(), Some(c.passwd.clone()).filter(|p| match c.method { "cram-md5" | "apop" => false, "external" => !p.is_empty(), _ => true }));
    let (mut message, mut server, mut port, mut wait, mut code) = (None, Vec::new(), Vec::new(), 0, Vec::new());
    let mut at = 0;
    if STATUS.starts_with(got) { return None }
    if got.starts_with(STATUS) {
        match line_end(got, 0, "sent invalid response") {
            Ok((_, next)) => at = next,
            Err(Head::Wrong(text)) => return Some(Answered { login, passwd, waiting, auth: Err(text.into()) }),
            Err(_) => return None,
        }
    }
    loop {
        let (name, value) = match auth_field(got, at) {
            Head::More => return None,
            Head::Wrong(text) => return Some(Answered { login, passwd, waiting, auth: Err(text.into()) }),
            Head::End => break,
            Head::Field(name, value, next) => { at = next; (name, value.to_vec()) }
        };
        match name.to_ascii_lowercase().as_slice() {
            b"auth-status" if value == b"WAIT" => waiting = true,
            b"auth-status" if value != b"OK" => message = Some(value),
            b"auth-server" => server = value,
            b"auth-port" => port = value,
            b"auth-user" => login = value,
            b"auth-pass" => passwd = Some(value),
            b"auth-wait" => wait = digits(&value).map_or(wait, i64::unsigned_abs),
            b"auth-error-code" => code = value,
            _ => {}
        }
    }
    if let Some(message) = message.filter(|m| !smtp || !m.is_empty()) { return Some(Answered { login, passwd, waiting, auth: Ok(Auth::Fail { message, wait, code }) }) }
    if waiting { return Some(Answered { login, passwd, waiting, auth: Ok(Auth::Wait(wait)) }) }
    let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    let auth = if server.is_empty() || port.is_empty() {
        Err("did not send server or port".into())
    } else if passwd.is_none() && !smtp {
        Err("did not send password".into())
    } else {
        let ip = twinx_engine::addr::ip_literal(&text(&server)).ok_or_else(|| format!("sent invalid server address:\"{}\"", text(&server)));
        let port = digits(&port).and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0).ok_or_else(|| format!("sent invalid server port:\"{}\"", text(&port)));
        ip.and_then(|ip| Ok(Auth::Ok { addr: SocketAddr::new(ip, port?), login: login.clone(), passwd: passwd.clone() }))
    };
    Some(Answered { login, passwd, waiting, auth })
}

fn digits(value: &[u8]) -> Option<i64> {
    std::str::from_utf8(value).ok().filter(|v| v.bytes().all(|b| b.is_ascii_digit()))?.parse().ok()
}

enum AuthConn {
    Tcp(TcpStream),
    Unix(tokio::net::UnixStream),
}

impl AuthConn {
    async fn connect(addr: &twinx_engine::addr::Socket) -> std::io::Result<AuthConn> {
        match addr {
            twinx_engine::addr::Socket::Inet(a) => TcpStream::connect(*a).await.map(AuthConn::Tcp),
            twinx_engine::addr::Socket::Unix(path) => tokio::net::UnixStream::connect(path).await.map(AuthConn::Unix),
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self { AuthConn::Tcp(s) => s.write_all(data).await, AuthConn::Unix(s) => s.write_all(data).await }
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self { AuthConn::Tcp(s) => s.read(buf).await, AuthConn::Unix(s) => s.read(buf).await }
    }

    fn try_read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self { AuthConn::Tcp(s) => s.try_read(buf), AuthConn::Unix(s) => s.try_read(buf) }
    }
}

async fn auth_http(server: &Server, c: &Credentials, asked: (&str, u32, &Client), ssl: Option<&crate::tls::Session>, smtp: Option<&Smtp>) -> Auth {
    let (mut changed, mut waiting) = (None, false);
    loop {
        let c = changed.as_ref().unwrap_or(c);
        let Some(answered) = auth_ask(server, c, asked, ssl, smtp, waiting).await else { return Auth::Error };
        let wait = match answered.auth {
            Ok(Auth::Wait(wait)) => wait,
            Ok(Auth::Fail { wait, .. }) if answered.waiting && wait > 0 => wait,
            auth => return auth.unwrap_or(Auth::Error),
        };
        changed = Some(Credentials { login: answered.login, passwd: answered.passwd.unwrap_or_default(), method: c.method });
        waiting = wait == 0;
        if !waiting { tokio::time::sleep(Duration::from_secs(wait)).await }
    }
}

async fn auth_ask(server: &Server, c: &Credentials, (salt, attempt, client): (&str, u32, &Client), ssl: Option<&crate::tls::Session>, smtp: Option<&Smtp>, waiting: bool) -> Option<Answered> {
    let a = server.auth_http.as_ref()?;
    let of = Context::new(server, client, &c.login, ssl.is_some());
    let lost = |e: std::io::Error| of.broken("recv()", &e, HTTP_AUTH);
    let ask = async {
        let mut tcp = AuthConn::connect(&a.addr).await.map_err(|e| of.unconnected(&a.addr, &e, HTTP_AUTH, ("recv()", HTTP_AUTH))).ok()?;
        tcp.write_all(&auth_request(server, a, c, (salt, attempt, client), ssl, smtp)).await.map_err(lost).ok()?;
        let mut head = Vec::new();
        let mut chunk = [0u8; AUTH_ANSWER];
        loop {
            if head.len() == AUTH_ANSWER {
                while matches!(tcp.try_read(&mut chunk), Ok(1..)) {}
                let _ = tcp.read(&mut chunk).await;
                return None
            }
            let n = tcp.read(&mut chunk[head.len()..]).await.map_err(lost).ok()?;
            if n == 0 { return None }
            let start = head.len();
            head.extend_from_slice(&chunk[start..start + n]);
            if let Some(answered) = auth_answer(&head, c, server.protocol == Protocol::Smtp, waiting) { return Some(answered) }
        }
    };
    match tokio::time::timeout(server.auth_http_timeout, ask).await {
        Ok(Some(answered)) => {
            let of = Context { login: &answered.login, ..of };
            match &answered.auth {
                Ok(Auth::Fail { message, .. }) => of.log("info", [b"client login failed: \"", message.as_slice(), b"\""].concat(), HTTP_AUTH),
                Err(text) => of.log("error", format!("auth http server {} {text}", a.addr), HTTP_AUTH),
                Ok(_) => {}
            }
            Some(answered)
        }
        Ok(None) => None,
        Err(_) => { of.log("error", format!("auth http server {} timed out (110: Connection timed out)", a.addr), HTTP_AUTH); None }
    }
}

struct Backend<'a> {
    io: Io,
    of: Context<'a>,
    deadline: tokio::time::Instant,
    action: &'static str,
}

impl Backend<'_> {
    fn failed(&self, e: Closed) {
        match e {
            Closed::Broken("recv()", e) => self.of.broken("recv()", &e, READING),
            Closed::Broken(call, e) => self.of.broken(call, &e, self.action),
            Closed::Timeout => self.of.log("info", "upstream timed out (110: Connection timed out)", self.action),
            Closed::Eof | Closed::Error | Closed::TooLong | Closed::Invalid | Closed::LiteralFollows => {}
        }
    }

    async fn response(&mut self, answer: impl Fn(&[u8]) -> Answer) -> Result<Vec<u8>, Refusal> {
        let mut got = Vec::new();
        loop {
            let start = got.len();
            got.resize(self.io.limit, 0);
            let n = match tokio::time::timeout_at(self.deadline, self.io.stream.read(&mut got[start..])).await {
                Ok(Ok(0)) => return Err(None),
                Ok(Ok(n)) => n,
                Ok(Err(e)) => { self.failed(Closed::Broken("recv()", e)); return Err(None) }
                Err(_) => { self.failed(Closed::Timeout); return Err(None) }
            };
            got.truncate(start + n);
            self.action = READING;
            if got.len() < 4 { continue }
            if !got.ends_with(b"\r\n") {
                if got.len() < self.io.limit { continue }
                self.of.log("error", [b"upstream sent too long response line: \"", &got[..got.len() - 1], b"\""].concat(), READING);
                return Err(None)
            }
            match answer(&got) {
                Answer::Good => return Ok(got),
                Answer::More => {}
                Answer::Bad(from) => {
                    let pass = self.of.server.pass_error_message;
                    self.of.log(if pass { "info" } else { "error" }, [b"upstream sent invalid response: \"", &got[from..got.len() - 2], b"\""].concat(), READING);
                    return Err(Some(got).filter(|_| pass))
                }
            }
        }
    }

    async fn send(&mut self, action: &'static str, data: &[u8]) -> Option<()> {
        self.action = action;
        self.io.pass(data).await.map_err(|e| self.failed(e)).ok()
    }

    async fn ask(&mut self, action: &'static str, data: &[u8], answer: impl Fn(&[u8]) -> Answer) -> Result<Vec<u8>, Refusal> {
        self.send(action, data).await.ok_or(None)?;
        self.response(answer).await
    }
}

type Refusal = Option<Vec<u8>>;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Answer { Good, More, Bad(usize) }

fn starts(with: &'static [u8]) -> impl Fn(&[u8]) -> Answer {
    move |got| if got.starts_with(with) { Answer::Good } else { Answer::Bad(0) }
}

fn imap_done(tag: &[u8], got: &[u8]) -> Answer {
    let mut rest = got;
    if got.starts_with(b"* ") {
        rest = got.windows(2).position(|w| w == b"\r\n").map_or(&got[got.len()..], |i| &got[i + 2..]);
        if rest.len() < 4 { return Answer::More }
    }
    let rest = rest.strip_prefix(tag).map_or(rest, |r| if r.starts_with(b"OK") { &[] } else { r });
    if rest.is_empty() { Answer::Good } else { Answer::Bad(got.len() - rest.len()) }
}

fn smtp_answer(codes: &[&str], got: &[u8]) -> Answer {
    if got[3] == b'-' {
        let last = got.len().checked_sub(7).and_then(|end| (1..=end).rev().find(|&i| got[i..].starts_with(b"\r\n")));
        if last.is_none_or(|i| got.get(i + 5) == Some(&b'-')) { return Answer::More }
    }
    if codes.is_empty() || codes.iter().any(|c| got.starts_with(c.as_bytes())) { Answer::Good } else { Answer::Bad(0) }
}

async fn upstream(of: Context<'_>, addr: SocketAddr) -> Option<Backend<'_>> {
    let (server, of) = (of.server, Context { upstream: Some(addr), ..of });
    let deadline = tokio::time::Instant::now() + server.timeout;
    let tcp = match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => { of.unconnected(addr, &e, CONNECTING, if server.send_proxy_protocol { ("send()", PROXY_HEADER) } else { ("recv()", READING) }); return None }
        Err(_) => { of.log("info", "upstream timed out (110: Connection timed out)", CONNECTING); return None }
    };
    let mut up = Backend { io: Io::new(Stream::Tcp(tcp), server.timeout), of, deadline, action: CONNECTING };
    up.io.limit = server.proxy_buffer;
    if server.send_proxy_protocol { up.send(PROXY_HEADER, &crate::proxy_protocol::header(of.client.peer, of.client.local)).await? }
    Some(up)
}

async fn imap_login(of: Context<'_>, tag: &[u8], addr: SocketAddr, passwd: &[u8]) -> Result<(Io, Vec<u8>), Refusal> {
    let mut up = upstream(of, addr).await.ok_or(None)?;
    up.response(starts(b"* OK")).await?;
    up.ask("sending LOGIN command to upstream", &[tag, format!("LOGIN {{{}}}\r\n", of.login.len()).as_bytes()].concat(), starts(b"+")).await?;
    up.ask(SENDING_USER, &[of.login, format!(" {{{}}}\r\n", passwd.len()).as_bytes()].concat(), starts(b"+")).await?;
    let reply = up.ask(SENDING_PASSWORD, &[passwd, b"\r\n"].concat(), |got| imap_done(tag, got)).await?;
    Ok((up.io, reply))
}

async fn proxy(of: Context<'_>, addr: SocketAddr, mut client: Io, (mut up, reply): (Io, Vec<u8>)) -> Result<(), Closed> {
    let of = Context { upstream: Some(addr), ..of };
    of.log("info", "client logged in", "");
    client.pass(&reply).await?;
    let pending = client.rest();
    if up.pass(&pending).await.is_err() { return Ok(()) }
    let pending = up.rest();
    if client.pass(&pending).await.is_err() { return Ok(()) }
    let traffic = Traffic::default();
    match until_halted(pipe(&mut client.stream, &mut up.stream, of.server.proxy_timeout, (0, 0), &traffic, (false, BUFFER))).await {
        Some(Piped::Ended(_)) => of.log("info", "proxied session done", ""),
        Some(Piped::TimedOut) => of.log("info", TIMED_OUT, "proxying"),
        Some(Piped::Broken(_)) => {}
        None => of.log("info", "shutdown timeout", "proxying"),
    }
    Ok(())
}

const INTERNAL: &[u8] = b"* BAD internal server error\r\n";

fn too_long(server: &Server, client: &Client, io: &Io) {
    let text = [b"client sent too long command \"", io.held.as_slice(), b"\""].concat();
    Context::new(server, client, &io.login, io.ssl.is_some()).log("info", text, "in auth state");
}

fn too_many(of: Context<'_>, errors: &mut u64) -> bool {
    *errors += 1;
    let over = *errors >= of.server.max_errors;
    if over { of.log("info", "client sent too many invalid commands", "in auth state") }
    over
}

async fn imap(server: &Server, mut io: Io, salt: &str, client: &Client) -> Result<(), Closed> {
    let (mut attempt, mut errors) = (0, 0);
    io.limit = server.imap_client_buffer;
    loop {
        let mut started = None;
        let words = match imap_words(&mut io, &mut started).await {
            Err(Closed::TooLong) => {
                too_long(server, client, &io);
                let tag = started.map_or_else(|| b"* ".to_vec(), |t| [t.as_slice(), b" "].concat());
                io.send(&[tag.as_slice(), b"BAD invalid command\r\n"].concat()).await?;
                io.close().await;
                return Ok(())
            }
            Err(Closed::LiteralFollows) => {
                too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors);
                let tag = started.map_or_else(|| b"* ".to_vec(), |t| [t.as_slice(), b" "].concat());
                io.send(&[tag.as_slice(), b"BAD invalid command\r\n"].concat()).await?;
                io.close().await;
                return Ok(())
            }
            words => words?,
        };
        let tag = words.first().map_or_else(|| b"* ".to_vec(), |t| [t.as_slice(), b" "].concat());
        let command = words.get(1).map(|c| String::from_utf8_lossy(c).to_ascii_uppercase()).unwrap_or_default();
        let args = words.get(2..).unwrap_or_default();
        let only = io.ssl.is_none() && server.starttls == Starttls::Only;
        let credentials = match command.as_str() {
            "LOGIN" if args.len() == 2 && !only => Some(Credentials { login: args[0].clone(), passwd: args[1].clone(), method: "plain" }),
            "AUTHENTICATE" if !only => match authenticate(server, &mut io, args, salt, "+ ").await {
                Err(Closed::TooLong) => {
                    too_long(server, client, &io);
                    io.send(&[tag.as_slice(), b"BAD invalid command\r\n"].concat()).await?;
                    io.close().await;
                    return Ok(())
                }
                credentials => credentials?,
            },
            "LOGIN" | "AUTHENTICATE" => None,
            _ => {
                let (reply, next) = Session { server, tls: io.ssl.is_some() }.imap_command(&tag, &command);
                io.send(&reply).await?;
                match next {
                    Next::Stay => continue,
                    Next::Invalid if !too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) => continue,
                    Next::Quit | Next::Invalid => { io.close().await; return Ok(()) }
                    Next::Tls => { io = io.secure(server).await?; continue }
                }
            }
        };
        let Some(c) = credentials else {
            io.send(&[tag.as_slice(), b"BAD invalid command\r\n"].concat()).await?;
            continue
        };
        attempt += 1;
        io.login.clone_from(&c.login);
        match auth_http(server, &c, (salt, attempt, client), io.ssl.as_deref(), None).await {
            Auth::Fail { message, wait, .. } => {
                let reply = [tag.as_slice(), b"NO ", &message, b"\r\n"].concat();
                if wait == 0 { Context::new(server, client, &c.login, io.ssl.is_some()).refuse(&mut io, &reply, HTTP_AUTH).await; return Ok(()) }
                tokio::time::sleep(Duration::from_secs(wait)).await;
                io.send(&reply).await?;
                io.restart();
            }
            Auth::Error | Auth::Wait(_) => { Context::new(server, client, &c.login, io.ssl.is_some()).refuse(&mut io, INTERNAL, HTTP_AUTH).await; return Ok(()) }
            Auth::Ok { addr, login, passwd } => {
                let of = Context::new(server, client, &login, io.ssl.is_some());
                match imap_login(of, &tag, addr, &passwd.unwrap_or_default()).await {
                    Ok(up) => proxy(of, addr, io, up).await?,
                    Err(refusal) => { Context { upstream: Some(addr), ..of }.refuse(&mut io, refusal.as_deref().unwrap_or(INTERNAL), READING).await; }
                }
                return Ok(())
            }
        }
    }
}

async fn pop3_login(of: Context<'_>, addr: SocketAddr, passwd: &[u8]) -> Result<(Io, Vec<u8>), Refusal> {
    let mut up = upstream(of, addr).await.ok_or(None)?;
    up.response(starts(b"+OK")).await?;
    up.ask(SENDING_USER, &[b"USER ", of.login, b"\r\n"].concat(), starts(b"+OK")).await?;
    let reply = up.ask(SENDING_PASSWORD, &[b"PASS ", passwd, b"\r\n"].concat(), starts(b"+OK")).await?;
    Ok((up.io, reply))
}

fn pop3_argument(line: &[u8]) -> Option<Vec<u8>> {
    let from = |line: &[u8], space: bool| line.iter().position(|&b| (b == b' ') == space).map(|i| line[i..].to_vec());
    from(&from(&from(line, false)?, true)?, false)
}

async fn pop3(server: &Server, mut io: Io, salt: &str, client: &Client) -> Result<(), Closed> {
    const INVALID: &[u8] = b"-ERR invalid command\r\n";
    let (mut attempt, mut errors, mut user) = (0, 0, None);
    io.limit = POP3_BUFFER;
    io.cr_ends = true;
    loop {
        let line = match io.line().await {
            Err(Closed::TooLong) => { too_long(server, client, &io); io.send(INVALID).await?; io.close().await; return Ok(()) }
            Err(Closed::Invalid) => {
                user = None;
                io.send(INVALID).await?;
                if too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) { io.close().await; return Ok(()) }
                continue
            }
            line => line?,
        };
        let words: Vec<Vec<u8>> = line.split(|&b| b == b' ').filter(|w| !w.is_empty()).map(<[u8]>::to_vec).collect();
        let command = words.first().map(|c| String::from_utf8_lossy(c).to_ascii_uppercase()).unwrap_or_default();
        let rest = pop3_argument(&line);
        let args = match command.as_str() {
            "USER" | "PASS" => rest.as_slice(),
            _ => words.get(1..).unwrap_or_default(),
        };
        let only = io.ssl.is_none() && server.starttls == Starttls::Only;
        let credentials = match command.as_str() {
            "USER" if args.len() == 1 && !only => { user = Some(args[0].clone()); io.login.clone_from(&args[0]); io.send(b"+OK\r\n").await?; continue }
            "PASS" if args.len() == 1 && !only && user.is_some() => user.take().map(|login| Credentials { login, passwd: args[0].clone(), method: "plain" }),
            "APOP" if args.len() == 2 && !only && server.auth & APOP != 0 => Some(Credentials { login: args[0].clone(), passwd: args[1].clone(), method: "apop" }),
            "AUTH" if args.is_empty() && !only => { io.send(&server.replies.methods).await?; continue }
            "AUTH" if !only => match authenticate(server, &mut io, args, salt, "+ ").await {
                Err(Closed::Invalid) if !too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) => None,
                Err(e @ (Closed::Invalid | Closed::TooLong)) => { if matches!(e, Closed::TooLong) { too_long(server, client, &io) } io.send(INVALID).await?; io.close().await; return Ok(()) }
                credentials => credentials?,
            },
            "USER" | "PASS" | "APOP" | "AUTH" => None,
            _ => {
                let (reply, next) = Session { server, tls: io.ssl.is_some() }.command(&line);
                io.send(&reply).await?;
                match next {
                    Next::Stay => continue,
                    Next::Invalid if !too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) => continue,
                    Next::Quit | Next::Invalid => { io.close().await; return Ok(()) }
                    Next::Tls => { io = io.secure(server).await?; continue }
                }
            }
        };
        let Some(c) = credentials else { io.send(INVALID).await?; continue };
        attempt += 1;
        io.login.clone_from(&c.login);
        match auth_http(server, &c, (salt, attempt, client), io.ssl.as_deref(), None).await {
            Auth::Fail { message, wait, .. } => {
                let reply = [b"-ERR ", message.as_slice(), b"\r\n"].concat();
                if wait == 0 { Context::new(server, client, &c.login, io.ssl.is_some()).refuse(&mut io, &reply, HTTP_AUTH).await; return Ok(()) }
                tokio::time::sleep(Duration::from_secs(wait)).await;
                io.send(&reply).await?;
                io.restart();
            }
            Auth::Error | Auth::Wait(_) => { Context::new(server, client, &c.login, io.ssl.is_some()).refuse(&mut io, POP3_INTERNAL, HTTP_AUTH).await; return Ok(()) }
            Auth::Ok { addr, login, passwd } => {
                let of = Context::new(server, client, &login, io.ssl.is_some());
                match pop3_login(of, addr, &passwd.unwrap_or_default()).await {
                    Ok(up) => proxy(of, addr, io, up).await?,
                    Err(refusal) => { Context { upstream: Some(addr), ..of }.refuse(&mut io, refusal.as_deref().unwrap_or(POP3_INTERNAL), READING).await; }
                }
                return Ok(())
            }
        }
    }
}

const POP3_INTERNAL: &[u8] = b"-ERR internal server error\r\n";

const SMTP_INTERNAL: &[u8] = b"451 4.3.2 Internal server error\r\n";

fn words(line: &[u8]) -> Vec<&[u8]> {
    line.split(|&b| b == b' ').filter(|w| !w.is_empty()).collect()
}

async fn smtp(server: &Server, mut io: Io, salt: &str, client: &Client, log: &dyn Fn(&str)) -> Result<(), Closed> {
    const INVALID: &[u8] = b"500 5.5.1 Invalid command\r\n";
    const ARGUMENT: &[u8] = b"501 5.5.4 Invalid argument\r\n";
    const SEQUENCE: &[u8] = b"503 5.5.1 Bad sequence of commands\r\n";
    const OK: &[u8] = b"250 2.0.0 OK\r\n";
    let (mut attempt, mut errors, mut state) = (0, 0, Smtp::default());
    io.limit = server.client_buffer;
    io.cr_ends = true;
    loop {
        let line = match io.line().await {
            Err(Closed::TooLong) => { too_long(server, client, &io); io.send(INVALID).await?; io.close().await; return Ok(()) }
            Err(Closed::Invalid) => {
                io.send(INVALID).await?;
                if too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) { io.close().await; return Ok(()) }
                continue
            }
            line => line?,
        };
        let words = words(&line);
        let command = words.first().map(|c| String::from_utf8_lossy(c).to_ascii_uppercase()).unwrap_or_default();
        let args: Vec<Vec<u8>> = words.iter().skip(1).map(|w| w.to_vec()).collect();
        let only = io.ssl.is_none() && server.starttls == Starttls::Only;
        let envelope = || line.trim_ascii().to_vec();
        let reply: &[u8] = match command.as_str() {
            "HELO" | "EHLO" if args.len() == 1 => {
                state = Smtp { helo: args[0].clone(), esmtp: state.esmtp || command == "EHLO", ..Smtp::default() };
                io.send(&Session { server, tls: io.ssl.is_some() }.command(&line).0).await?;
                continue
            }
            "AUTH" if only => INVALID,
            "AUTH" if args.is_empty() => ARGUMENT,
            "AUTH" => match authenticate(server, &mut io, &args, salt, "334 ").await {
                Ok(Some(c)) => { io.login.clone_from(&c.login); match login(server, io, c, (salt, &mut attempt, client), &state).await? { Some(back) => { io = back; continue } None => return Ok(()) } }
                Ok(None) => INVALID,
                Err(Closed::Invalid) if !too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) => INVALID,
                Err(e @ (Closed::Invalid | Closed::TooLong)) => { if matches!(e, Closed::TooLong) { too_long(server, client, &io) } io.send(INVALID).await?; io.close().await; return Ok(()) }
                Err(e) => return Err(e),
            },
            "MAIL" if server.auth & NONE == 0 => {
                log(&format!("client was rejected: \"{}__\"", String::from_utf8_lossy(&line)));
                b"530 5.7.1 Authentication required\r\n"
            }
            "MAIL" if !state.from.is_empty() => SEQUENCE,
            "MAIL" | "RCPT" if args.is_empty() => ARGUMENT,
            "MAIL" => { state.from = envelope(); OK }
            "RCPT" if state.from.is_empty() => SEQUENCE,
            "RCPT" => {
                state.to = envelope();
                let none = Credentials { login: Vec::new(), passwd: Vec::new(), method: "none" };
                match login(server, io, none, (salt, &mut attempt, client), &state).await? { Some(back) => { io = back; continue } None => return Ok(()) }
            }
            "RSET" => { (state.from, state.to) = (Vec::new(), Vec::new()); OK }
            _ => {
                let (reply, next) = Session { server, tls: io.ssl.is_some() }.command(&line);
                io.send(&reply).await?;
                match next {
                    Next::Stay => {}
                    Next::Invalid if !too_many(Context::new(server, client, &io.login, io.ssl.is_some()), &mut errors) => {}
                    Next::Quit | Next::Invalid => { io.close().await; return Ok(()) }
                    Next::Tls => { io = io.secure(server).await?; state = Smtp { esmtp: state.esmtp, ..Smtp::default() }; }
                }
                continue
            }
        };
        io.send(reply).await?;
    }
}

async fn login(server: &Server, mut io: Io, c: Credentials, (salt, attempt, client): (&str, &mut u32, &Client), state: &Smtp) -> Result<Option<Io>, Closed> {
    *attempt += 1;
    match auth_http(server, &c, (salt, *attempt, client), io.ssl.as_deref(), Some(state)).await {
        Auth::Fail { message, wait, code } => {
            let code = if code.is_empty() { b"535 5.7.0".to_vec() } else { code };
            let reply = [code.as_slice(), b" ", &message, b"\r\n"].concat();
            if wait == 0 { Context::new(server, client, &c.login, io.ssl.is_some()).refuse(&mut io, &reply, HTTP_AUTH).await; return Ok(None) }
            tokio::time::sleep(Duration::from_secs(wait)).await;
            io.send(&reply).await?;
            io.restart();
            Ok(Some(io))
        }
        Auth::Error | Auth::Wait(_) => { Context::new(server, client, &c.login, io.ssl.is_some()).refuse(&mut io, SMTP_INTERNAL, HTTP_AUTH).await; Ok(None) }
        Auth::Ok { addr, login, passwd } => {
            let of = Context::new(server, client, &login, io.ssl.is_some());
            match smtp_login(of, addr, state, (passwd.as_deref(), c.method == "none")).await {
                Ok(up) => proxy(of, addr, io, up).await?,
                Err(refusal) => { Context { upstream: Some(addr), ..of }.refuse(&mut io, refusal.as_deref().unwrap_or(SMTP_INTERNAL), READING).await; }
            }
            Ok(None)
        }
    }
}

fn xtext(value: &[u8]) -> String {
    value.iter().map(|&b| if b <= b' ' || b == b'+' || b == b'=' || b >= 0x7f { format!("+{b:02X}") } else { (b as char).to_string() }).collect()
}

fn hello(esmtp: bool, name: &[u8]) -> Vec<u8> {
    [if esmtp { b"EHLO " } else { b"HELO " }, name, b"\r\n"].concat()
}

fn xclient(server: &Server, client: &Client, login: &[u8]) -> Vec<u8> {
    let v6 = if client.peer.is_ipv6() && !crate::unix::is(&client.peer) { "IPV6:" } else { "" };
    let login = if login.is_empty() || server.smtp_auth { String::new() } else { format!(" LOGIN={}", xtext(login)) };
    format!("XCLIENT ADDR={v6}{}{login} NAME={}\r\n", crate::unix::ip(&client.peer), client.host).into_bytes()
}

async fn smtp_login(of: Context<'_>, addr: SocketAddr, state: &Smtp, (passwd, none): (Option<&[u8]>, bool)) -> Result<(Io, Vec<u8>), Refusal> {
    let Context { server, client, login, .. } = of;
    let mut up = upstream(of, addr).await.ok_or(None)?;
    up.response(|got| smtp_answer(&["220"], got)).await?;
    up.ask("sending HELO/EHLO to upstream", &hello(state.esmtp || server.xclient, server.name.as_bytes()), |got| smtp_answer(&["250"], got)).await?;
    if server.xclient {
        up.ask("sending XCLIENT to upstream", &xclient(server, client, login), |got| smtp_answer(&["220", "250"], got)).await?;
        if !state.helo.is_empty() { up.ask("sending client HELO/EHLO to upstream", &hello(state.esmtp, &state.helo), |got| smtp_answer(&["250"], got)).await?; }
    }
    if none {
        up.ask("sending MAIL FROM to upstream", &[state.from.as_slice(), b"\r\n"].concat(), |got| smtp_answer(&["250"], got)).await?;
        let reply = up.ask("sending RCPT TO to upstream", &[state.to.as_slice(), b"\r\n"].concat(), |got| smtp_answer(&[], got)).await?;
        return Ok((up.io, reply))
    }
    if server.smtp_auth {
        let Some(passwd) = passwd else { up.of.log("error", "no password available", SENDING_AUTH); return Err(None) };
        let plain = crate::tls::base64(&[b"\0", login, b"\0", passwd].concat());
        up.ask(SENDING_AUTH, format!("AUTH PLAIN {plain}\r\n").as_bytes(), |got| smtp_answer(&["235"], got)).await?;
    }
    Ok((up.io, b"235 2.0.0 OK\r\n".to_vec()))
}

pub fn serve(server: Arc<Server>, stream: Stream, ssl: Option<Box<crate::tls::Session>>, addrs: (SocketAddr, SocketAddr, SocketAddr, u64)) -> impl Future<Output = ()> {
    let busy = crate::http::Busy::new();
    async move {
        let _busy = busy;
        tokio::select! { biased; () = session(server, stream, ssl, addrs) => {} () = crate::http::halted() => {} }
    }
}

async fn session(server: Arc<Server>, mut stream: Stream, ssl: Option<Box<crate::tls::Session>>, (peer, addr, local, number): (SocketAddr, SocketAddr, SocketAddr, u64)) {
    info(&server, &format!("*{number} client {} connected to {}", crate::unix::show(&peer), crate::unix::show(&addr)));
    let deadline = tokio::time::Instant::now() + server.timeout;
    let proxied = if server.proxy_protocol.contains(&addr) {
        let Stream::Tcp(tcp) = &mut stream else { return };
        match tokio::time::timeout_at(deadline, crate::proxy_protocol::read(tcp)).await {
            Ok(Ok(p)) => Some(p),
            Ok(Err(_)) => return,
            Err(_) => return info(&server, &format!("*{number} client timed out (110: Connection timed out) while reading PROXY protocol, client: {}, server: {}", crate::unix::ip(&peer), crate::unix::show(&addr))),
        }
    } else { None };
    let trusted = server.real_ip_from.iter().any(|n| n.matches(crate::geo::mapped(peer.ip())));
    let peer = proxied.as_ref().and_then(|p| p.src).filter(|a| trusted && !crate::geo::stand_in(a.ip())).unwrap_or(peer);
    let mut client = Client { number, peer, local, addr, proxied, host: String::new() };
    let during = |what: &str, action: &str| info(&server, &format!("*{number} {what} while {action}, client: {}, server: {}", crate::unix::ip(&peer), crate::unix::show(&addr)));
    let state = |what: &str| during(what, "in auth state");
    let salt = salt(&server);
    let mut io = Io { ssl, ..Io::new(stream, server.timeout) };
    io.deadline = deadline;
    if server.ssl.contains(&addr) {
        io = match io.secure(&server).await {
            Ok(secured) => secured,
            Err(Closed::Timeout) => return during(TIMED_OUT, "SSL handshaking"),
            Err(_) => return,
        };
    }
    if server.protocol == Protocol::Smtp { client.host = client_host(&server, peer.ip()).await }
    io.restart();
    let mut action = "sending client greeting line";
    if server.protocol == Protocol::Smtp && !server.greeting_delay.is_zero() {
        action = "in delay pipelining state";
        io.deadline = tokio::time::Instant::now() + server.greeting_delay;
        match io.fill().await {
            Err(Closed::Timeout) => io.restart(),
            Ok(()) => {
                let sent: Vec<u8> = io.rest().iter().map(|&b| if b == b'\r' || b == b'\n' { b'_' } else { b }).collect();
                state(&format!("client was rejected before greeting: \"{}\"", String::from_utf8_lossy(&sent)));
                if let Err(Closed::Timeout) = io.send(b"503 5.5.0 Improper use of SMTP command pipelining\r\n").await { return during(TIMED_OUT, action) }
                io.close().await;
                return
            }
            Err(_) => return,
        }
    }
    match io.send(&greeting(&server, &salt)).await {
        Ok(()) => {}
        Err(Closed::Timeout) => return during(TIMED_OUT, action),
        Err(_) => return,
    }
    let done = match server.protocol {
        Protocol::Imap => imap(&server, io, &salt, &client).await,
        Protocol::Pop3 => pop3(&server, io, &salt, &client).await,
        Protocol::Smtp => smtp(&server, io, &salt, &client, &state).await,
    };
    match done {
        Err(Closed::Eof) => state("client closed connection"),
        Err(Closed::Timeout) => state(TIMED_OUT),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(protocol: Protocol, caps: &[&str], auth: u8, starttls: Starttls) -> Server {
        let caps: Vec<String> = caps.iter().map(|c| c.to_string()).collect();
        let mut s = Server::new(Vec::new(), protocol, "mx.example".into(), &caps, auth);
        s.starttls = starttls;
        s
    }

    fn client(proxied: Option<crate::proxy_protocol::Proxied>) -> Client {
        Client { number: 7, peer: "127.0.0.2:5000".parse().unwrap(), local: "127.0.0.1:8025".parse().unwrap(), addr: "0.0.0.0:8025".parse().unwrap(), proxied, host: UNAVAILABLE.into() }
    }

    fn auth_response(head: &[u8], c: &Credentials, smtp: bool) -> Auth {
        auth_answer(head, c, smtp, false).unwrap().auth.unwrap_or(Auth::Error)
    }

    #[test]
    fn wrong_auth_http_answers_are_named() {
        let c = Credentials { login: b"u".to_vec(), passwd: Vec::new(), method: "external" };
        let wrong = |head: &str, smtp| auth_answer(head.as_bytes(), &c, smtp, false).map(|a| (String::from_utf8(a.login).unwrap(), a.auth.unwrap_err()));
        let said = |login: &str, text: &str| Some((login.to_string(), text.to_string()));
        for head in ["", "HT", "HTTP/1.0 200 OK", "HTTP/1.0 200 OK\r", "HTTP/1.0 200 OK\r\n", "HTTP/1.0 200 OK\r\nAuth", "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\n", "HTTP/1.0 200 OK\r\n\r"] {
            assert_eq!(wrong(head, false), None, "{head:?}");
        }
        for (head, login, text) in [
            ("HTTP/1.0\rx", "u", "sent invalid response"), ("200 OK\r\n", "u", "sent invalid header in response"), ("HTTP/1.0\n-a: b\n", "u", "sent invalid header in response"),
            ("HTTP/1.0\n: b\n", "u", "sent invalid header in response"), ("HTTP/1.0\nAuth-User: v\na: b\rc", "v", "sent invalid header in response"), ("HTTP/1.0\nAuth-User: v\n\n", "v", "did not send server or port"),
            ("HTTP/1.0\nAuth-Server: 127.0.0.1\nAuth-Port: 1\n\n", "u", "did not send password"), ("HTTP/1.0\nAuth-Server: h\nAuth-Pass:\nAuth-Port: 1\n\n", "u", "sent invalid server address:\"h\""),
            ("HTTP/1.0\nAuth-Server: ::1\nAuth-Pass: p\nAuth-Port: +1\n\n", "u", "sent invalid server port:\"+1\""),
        ] {
            assert_eq!(wrong(head, false), said(login, text), "{head:?}");
        }
        assert_eq!(auth_response(b"HTTP/1.0\nAuth-Server: 127.0.0.1\nAuth-Port: 1\n\n", &c, true), Auth::Ok { addr: "127.0.0.1:1".parse().unwrap(), login: b"u".to_vec(), passwd: None });
        assert_eq!(auth_response(b"HTTP/1.0\nAuth-Server: 010.0.0.1\nAuth-Port: 25\n\n", &c, true), Auth::Ok { addr: "10.0.0.1:25".parse().unwrap(), login: b"u".to_vec(), passwd: None });
    }

    fn reply(s: &Server, line: &str) -> String {
        String::from_utf8(Session { server: s, tls: false }.command(format!("{line}\r\n").as_bytes()).0).unwrap()
    }

    #[test]
    fn imap_lists_its_capabilities_and_methods() {
        let s = server(Protocol::Imap, &["SEE-THIS"], PLAIN, Starttls::Off);
        assert_eq!(reply(&s, "1 CAPABILITY"), "* CAPABILITY SEE-THIS AUTH=PLAIN\r\n1 OK completed\r\n");
        let s = server(Protocol::Imap, &["IMAP4", "IMAP4rev1"], PLAIN | LOGIN | CRAM_MD5, Starttls::On);
        assert_eq!(reply(&s, "a capability"), "* CAPABILITY IMAP4 IMAP4rev1 AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 STARTTLS\r\na OK completed\r\n");
        let s = server(Protocol::Imap, &["IMAP4"], PLAIN, Starttls::Only);
        assert_eq!(reply(&s, "2 CAPABILITY"), "* CAPABILITY IMAP4 STARTTLS LOGINDISABLED\r\n2 OK completed\r\n");
        assert_eq!(reply(&s, "3 NOOP"), "3 OK completed\r\n");
        assert_eq!(reply(&s, "4 FOO"), "4 BAD invalid command\r\n");
        assert_eq!(reply(&s, "5 LOGOUT"), "* BYE\r\n5 OK completed\r\n");
    }

    #[test]
    fn pop3_lists_sasl_and_leaves_user_out_with_starttls_only() {
        let caps = ["TOP", "USER", "UIDL"];
        let s = server(Protocol::Pop3, &caps, PLAIN | APOP | CRAM_MD5, Starttls::Off);
        assert_eq!(reply(&s, "CAPA"), "+OK Capability list follows\r\nTOP\r\nUSER\r\nUIDL\r\nSASL PLAIN LOGIN CRAM-MD5\r\n.\r\n");
        assert!(s.replies.salt);
        let s = server(Protocol::Pop3, &caps, PLAIN, Starttls::On);
        assert_eq!(reply(&s, "capa"), "+OK Capability list follows\r\nTOP\r\nUSER\r\nUIDL\r\nSASL PLAIN LOGIN\r\nSTLS\r\n.\r\n");
        let s = server(Protocol::Pop3, &caps, PLAIN, Starttls::Only);
        assert_eq!(reply(&s, "CAPA"), "+OK Capability list follows\r\nTOP\r\nUIDL\r\nSTLS\r\n.\r\n");
        assert_eq!(reply(&s, "STAT"), "-ERR invalid command\r\n");
        assert!(!s.replies.salt);
    }

    #[test]
    fn smtp_ehlo_ends_with_auth_or_starttls() {
        let s = server(Protocol::Smtp, &[], PLAIN | LOGIN, Starttls::Off);
        assert_eq!(reply(&s, "EHLO example.com"), "250-mx.example\r\n250 AUTH PLAIN LOGIN\r\n");
        assert_eq!(reply(&s, "HELO example.com"), "250 mx.example\r\n");
        assert_eq!(reply(&s, "EHLO"), "501 5.5.4 Invalid argument\r\n");
        let s = server(Protocol::Smtp, &["8BITMIME"], PLAIN | LOGIN, Starttls::On);
        assert_eq!(reply(&s, "EHLO example.com"), "250-mx.example\r\n250-8BITMIME\r\n250-AUTH PLAIN LOGIN\r\n250 STARTTLS\r\n");
        let s = server(Protocol::Smtp, &[], PLAIN | LOGIN, Starttls::Only);
        assert_eq!(reply(&s, "EHLO example.com"), "250-mx.example\r\n250 STARTTLS\r\n");
        let s = server(Protocol::Smtp, &[], 0, Starttls::Off);
        assert_eq!(reply(&s, "EHLO example.com"), "250 mx.example\r\n");
        assert_eq!(String::from_utf8(greeting(&s, "")).unwrap(), "220 mx.example ESMTP ready\r\n");
        assert_eq!(reply(&s, "QUIT"), "221 2.0.0 Bye\r\n");
    }

    #[test]
    fn starttls_needs_a_certificate_and_a_plain_connection() {
        let s = server(Protocol::Smtp, &[], PLAIN, Starttls::On);
        assert_eq!(reply(&s, "STARTTLS"), "500 5.5.1 Invalid command\r\n");
    }

    fn limited<T>(input: &[u8], limit: usize, read: impl AsyncFnOnce(&mut Io) -> T) -> T {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (ours, mut theirs) = tokio::io::duplex(4096);
            theirs.write_all(input).await.unwrap();
            let mut io = Io::new(Stream::Pipe(ours.into()), Duration::from_secs(1));
            io.limit = limit;
            read(&mut io).await
        })
    }

    #[tokio::test]
    async fn an_answer_the_client_does_not_read_ends_with_the_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _theirs = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let mut io = Io::new(Stream::Tcp(listener.accept().await.unwrap().0), Duration::from_millis(200));
        let answer = vec![b'x'; 64 << 20];
        let sent = tokio::time::timeout(Duration::from_secs(5), io.send(&answer)).await;
        assert!(matches!(sent, Ok(Err(Closed::Timeout))), "{sent:?}");
    }

    #[test]
    fn an_imap_command_longer_than_the_buffer_is_too_long() {
        let command = |input: &[u8], limit| limited(input, limit, async |io: &mut Io| {
            let mut tag = None;
            (imap_words(io, &mut tag).await.map_err(|e| format!("{e:?}")), tag)
        });
        assert_eq!(command(b"a1 LOGIN abc d\r\n", 16), (Ok(vec![b"a1".to_vec(), b"LOGIN".to_vec(), b"abc".to_vec(), b"d".to_vec()]), None));
        assert_eq!(command(b"a1 LOGIN abcd d\r\n", 16), (Err("TooLong".into()), Some(b"a1".to_vec())));
        assert_eq!(command(b"LOGINLOGINLOGIN\r\n", 16), (Err("TooLong".into()), None));
    }

    #[test]
    fn a_line_must_fit_in_the_buffer_with_its_newline() {
        let line = |input: &[u8], limit| limited(input, limit, async |io: &mut Io| io.line().await.map_err(|e| format!("{e:?}")));
        assert_eq!(line(b"* OK ready\r\n", 12), Ok(b"* OK ready".to_vec()));
        assert_eq!(line(b"* OK ready!\r\n", 12), Err("TooLong".into()));
        assert_eq!(line(b"* OK ready and more\r\n", 8), Err("TooLong".into()));
    }

    fn words(input: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (ours, mut theirs) = tokio::io::duplex(4096);
            theirs.write_all(input).await.unwrap();
            let mut io = Io::new(Stream::Pipe(ours.into()), Duration::from_secs(1));
            let words = imap_words(&mut io, &mut None).await.unwrap();
            drop(io);
            let mut sent = Vec::new();
            theirs.read_to_end(&mut sent).await.unwrap();
            (words, sent)
        })
    }

    #[test]
    fn imap_reads_atoms_quoted_strings_and_literals() {
        let w = |list: &[&str]| list.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        assert_eq!(words(b"a01 LOGIN \"te\\\\\\\"st\" secret\r\n"), (w(&["a01", "LOGIN", "te\\\"st", "secret"]), Vec::new()));
        assert_eq!(words(b"a01 LOGIN {4}\r\nuser {2}\r\npw\r\n"), (w(&["a01", "LOGIN", "user", "pw"]), b"+ OK\r\n+ OK\r\n".to_vec()));
        assert_eq!(words(b"a03 FOOBAR {10+}\r\ntest test \r\na04 NOOP\r\n"), (w(&["a03", "FOOBAR", "test test "]), Vec::new()));
    }

    #[test]
    fn credentials_are_decoded_as_each_method_sends_them() {
        let b = |s: &[u8]| crate::tls::base64(s).into_bytes();
        assert_eq!(plain(&b(b"\0user\0pass")), Some(Credentials { login: b"user".to_vec(), passwd: b"pass".to_vec(), method: "plain" }));
        assert_eq!(plain(&b(b"user")), None);
        assert_eq!(plain(b"*"), None);
        let digest = "0".repeat(32);
        assert_eq!(cram_md5(&b(format!("user {digest}").as_bytes())), Some(Credentials { login: b"user".to_vec(), passwd: digest.into_bytes(), method: "cram-md5" }));
        assert_eq!(cram_md5(&b(b"user 00")), None);
    }

    #[test]
    fn auth_http_asks_with_escaped_credentials_and_reads_the_answer() {
        assert_eq!(AuthHttp::parse("http://127.0.0.1:8080/mail/auth"), Some(("127.0.0.1:8080".into(), "/mail/auth".into())));
        assert_eq!(AuthHttp::parse("127.0.0.1"), Some(("127.0.0.1".into(), "/".into())));
        assert_eq!(AuthHttp::parse("unix:/run/auth.sock:/mail/auth"), Some(("unix:/run/auth.sock".into(), "/mail/auth".into())));
        assert_eq!(AuthHttp::parse("http://unix:/run/auth.sock"), Some(("unix:/run/auth.sock".into(), "/".into())));
        let s = server(Protocol::Imap, &[], PLAIN, Starttls::Off);
        let a = AuthHttp { addr: "127.0.0.1:8080".parse::<SocketAddr>().unwrap().into(), host: "127.0.0.1:8080".into(), uri: "/auth".into() };
        let c = Credentials { login: b"a b%".to_vec(), passwd: b"te\\\"st".to_vec(), method: "cram-md5" };
        assert_eq!(String::from_utf8(auth_request(&s, &a, &c, ("<1.2@mx>", 1, &client(None)), None, None)).unwrap(),
            "GET /auth HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nAuth-Method: cram-md5\r\nAuth-User: a%20b%25\r\nAuth-Pass: te\\\"st\r\nAuth-Salt: <1.2@mx>\r\nAuth-Protocol: imap\r\nAuth-Login-Attempt: 1\r\nClient-IP: 127.0.0.2\r\n\r\n");
        let ok = auth_response(b"HTTP/1.1 204 No Content\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 8144\r\nAuth-Pass: secret\r\n\r\n", &c, false);
        assert_eq!(ok, Auth::Ok { addr: "127.0.0.1:8144".parse().unwrap(), login: b"a b%".to_vec(), passwd: Some(b"secret".to_vec()) });
        assert_eq!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: Invalid login\r\nAuth-Wait: 1\r\n\r\n", &c, false), Auth::Fail { message: b"Invalid login".to_vec(), wait: 1, code: Vec::new() });
        for wait in ["x", "-1", "+1", "", "99999999999999999999"] {
            assert_eq!(auth_response(format!("HTTP/1.0 200 OK\r\nAuth-Status: No\r\nAuth-Wait: {wait}\r\n\r\n").as_bytes(), &c, false), Auth::Fail { message: b"No".to_vec(), wait: 0, code: Vec::new() });
        }
        assert_eq!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: host\r\nAuth-Port: 1\r\n\r\n", &c, false), Auth::Error);
        assert_eq!(auth_response(b"200 OK\r\n\r\n", &c, false), Auth::Error);
        let external = Credentials { login: b"u".to_vec(), passwd: Vec::new(), method: "external" };
        assert_eq!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 1\r\n\r\n", &external, false), Auth::Error);
    }

    #[test]
    fn auth_http_may_tell_to_wait() {
        let c = |method| Credentials { login: b"u".to_vec(), passwd: b"p".to_vec(), method };
        let ask = |fields: &str, method, waiting| {
            let a = auth_answer(format!("HTTP/1.0 200 OK\r\n{fields}\r\n").as_bytes(), &c(method), false, waiting).unwrap();
            (a.login, a.passwd, a.waiting, a.auth.unwrap())
        };
        let (u, p) = (b"u".to_vec(), Some(b"p".to_vec()));
        assert_eq!(ask("Auth-Status: WAIT\r\nAuth-Wait: 2\r\n", "plain", false), (u.clone(), p.clone(), true, Auth::Wait(2)));
        assert_eq!(ask("Auth-Status: WAIT\r\n", "cram-md5", false), (u.clone(), None, true, Auth::Wait(0)));
        assert_eq!(ask("Auth-Status: WAIT\r\nAuth-User: x\r\nAuth-Pass: y\r\n", "apop", false), (b"x".to_vec(), Some(b"y".to_vec()), true, Auth::Wait(0)));
        assert_eq!(ask("Auth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 1\r\n", "plain", true), (u.clone(), p.clone(), true, Auth::Wait(0)));
        let no = Auth::Fail { message: b"No".to_vec(), wait: 0, code: Vec::new() };
        assert_eq!(ask("Auth-Status: WAIT\r\nAuth-Status: No\r\n", "plain", false), (u, p, true, no));
    }

    #[test]
    fn auth_http_tells_of_the_tls_session_and_the_client_certificate() {
        let mut s = server(Protocol::Imap, &[], PLAIN, Starttls::Off);
        let plain = crate::tls::Session { protocol: "TLSv1.3".into(), cipher: "TLS_AES_256_GCM_SHA384".into(), verify: "NONE".into(), ..Default::default() };
        assert_eq!(ssl_headers(&s, None), "");
        assert_eq!(ssl_headers(&s, Some(&plain)), "Auth-SSL: on\r\nAuth-SSL-Cipher: TLS_AES_256_GCM_SHA384\r\nAuth-SSL-Protocol: TLSv1.3\r\n");
        s.verify = 2;
        assert_eq!(ssl_headers(&s, Some(&plain)), "Auth-SSL: on\r\nAuth-SSL-Verify: NONE\r\nAuth-SSL-Cipher: TLS_AES_256_GCM_SHA384\r\nAuth-SSL-Protocol: TLSv1.3\r\n");
        let signed = crate::tls::Session { subject: Some("CN=a b".into()), verify: "SUCCESS".into(), ..plain };
        assert!(ssl_headers(&s, Some(&signed)).contains("Auth-SSL-Verify: SUCCESS\r\nAuth-SSL-Subject: CN=a b\r\n"));
        assert_eq!(cert_reply(Protocol::Imap, true), b"* BYE No required SSL certificate\r\n");
        assert_eq!(cert_reply(Protocol::Smtp, false), b"421 4.7.1 SSL certificate error\r\n");
    }

    #[test]
    fn only_commands_unknown_to_the_parser_count_as_errors() {
        let next = |p, line: &str| Session { server: &server(p, &[], PLAIN, Starttls::Off), tls: false }.command(line.as_bytes()).1;
        assert_eq!([next(Protocol::Imap, "a FOO"), next(Protocol::Pop3, "FOO"), next(Protocol::Smtp, "FOO")], [Next::Invalid, Next::Invalid, Next::Invalid]);
        assert_eq!([next(Protocol::Imap, "a STARTTLS"), next(Protocol::Pop3, "STLS"), next(Protocol::Smtp, "HELO")], [Next::Stay, Next::Stay, Next::Stay]);
        let mut s = server(Protocol::Smtp, &[], PLAIN, Starttls::Off);
        s.max_errors = 2;
        let (mut errors, c) = (0, client(None));
        let of = Context::new(&s, &c, b"", false);
        assert_eq!([too_many(of, &mut errors), too_many(of, &mut errors)], [false, true]);
    }

    #[test]
    fn pop3_auth_lists_the_methods_it_takes() {
        let s = server(Protocol::Pop3, &[], PLAIN | APOP | CRAM_MD5 | EXTERNAL, Starttls::Off);
        assert_eq!(String::from_utf8(s.replies.methods.clone()).unwrap(), "+OK methods supported:\r\nPLAIN\r\nLOGIN\r\nCRAM-MD5\r\nEXTERNAL\r\n.\r\n");
    }

    #[tokio::test]
    async fn pop3_logs_in_to_the_backend_with_user_and_pass() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for last in ["+OK pass ok\r\n", "-ERR bad\r\n"] {
                let (mut tcp, _) = listener.accept().await.unwrap();
                tcp.write_all(b"+OK ready\r\n").await.unwrap();
                let mut seen = Vec::new();
                for reply in ["+OK user ok\r\n", last] {
                    let mut buf = [0u8; 64];
                    let n = tcp.read(&mut buf).await.unwrap();
                    seen.extend_from_slice(&buf[..n]);
                    tcp.write_all(reply.as_bytes()).await.unwrap();
                }
                assert_eq!(seen, b"USER u\r\nPASS p\r\n");
            }
        });
        let mut s = server(Protocol::Pop3, &[], PLAIN, Starttls::Off);
        s.pass_error_message = true;
        let (_, reply) = pop3_login(Context::new(&s, &client(None), b"u", false), addr, b"p").await.map_err(|_| "refused").unwrap();
        assert_eq!(reply, b"+OK pass ok\r\n");
        assert_eq!(pop3_login(Context::new(&s, &client(None), b"u", false), addr, b"p").await.err(), Some(Some(b"-ERR bad\r\n".to_vec())));
    }

    #[test]
    fn backend_answers_are_taken_whole() {
        assert_eq!((starts(b"* OK")(b"* OK a\r\n* b\r\n"), starts(b"+OK")(b"-ERR\r\n")), (Answer::Good, Answer::Bad(0)));
        for (got, answer) in [
            ("a1 OK in\r\n", Answer::Good), ("a1 NO\r\n", Answer::Bad(3)), ("b2 OK\r\n", Answer::Bad(0)),
            ("* CAPABILITY\r\n", Answer::More), ("* CAPABILITY\r\na1 OK\r\n", Answer::Good), ("* CAPABILITY\r\na1 NO\r\n", Answer::Bad(17)),
        ] {
            assert_eq!(imap_done(b"a1 ", got.as_bytes()), answer, "{got}");
        }
        for (got, answer) in [
            ("250 ok\r\n", Answer::Good), ("550 no\r\n", Answer::Bad(0)), ("250-a\r\n", Answer::More), ("250-a\r\n250-b\r\n", Answer::More),
            ("250-a\r\n250 b\r\n", Answer::Good), ("250-a\r\n250\r\n", Answer::Good), ("550-a\r\n550 b\r\n", Answer::Bad(0)),
        ] {
            assert_eq!(smtp_answer(&["250"], got.as_bytes()), answer, "{got}");
        }
        assert_eq!(smtp_answer(&[], b"550 no\r\n"), Answer::Good);
    }

    #[tokio::test]
    async fn smtp_greeting_delay_rejects_a_client_that_speaks_first() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut s = server(Protocol::Smtp, &[], PLAIN, Starttls::Off);
        s.greeting_delay = Duration::from_millis(300);
        let s = Arc::new(s);
        let mut early = TcpStream::connect(addr).await.unwrap();
        early.write_all(b"HELO example.com\r\n").await.unwrap();
        let (tcp, peer) = listener.accept().await.unwrap();
        let mut seen = Vec::new();
        let ((), read) = tokio::join!(serve(s.clone(), Stream::Tcp(tcp), None, (peer, addr, addr, 1)), early.read_to_end(&mut seen));
        read.unwrap();
        assert_eq!(seen, b"503 5.5.0 Improper use of SMTP command pipelining\r\n");
        let mut patient = TcpStream::connect(addr).await.unwrap();
        let (tcp, peer) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let mut buf = [0u8; 64];
        tokio::select! {
            _ = serve(s, Stream::Tcp(tcp), None, (peer, addr, addr, 2)) => panic!("the session ended"),
            n = patient.read(&mut buf) => assert!(buf[..n.unwrap()].starts_with(b"220 ")),
        }
        assert!(started.elapsed() >= Duration::from_millis(250));
    }

    #[tokio::test]
    async fn the_backend_is_told_of_the_local_address_given_to_serve() {
        let bind = || tokio::net::TcpListener::bind("127.0.0.1:0");
        let (listener, auth, backend) = (bind().await.unwrap(), bind().await.unwrap(), bind().await.unwrap());
        let (addr, up) = (listener.local_addr().unwrap(), backend.local_addr().unwrap());
        let mut s = server(Protocol::Pop3, &[], PLAIN, Starttls::Off);
        s.auth_http = Some(AuthHttp { addr: auth.local_addr().unwrap().into(), host: "localhost".into(), uri: "/".into() });
        s.send_proxy_protocol = true;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"USER u\r\nPASS p\r\n").await.unwrap();
        let (tcp, peer) = listener.accept().await.unwrap();
        let told = async {
            let (mut asked, _) = auth.accept().await.unwrap();
            asked.write_all(format!("HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: {}\r\n\r\n", up.port()).as_bytes()).await.unwrap();
            let mut seen = [0u8; 128];
            let n = backend.accept().await.unwrap().0.read(&mut seen).await.unwrap();
            String::from_utf8_lossy(&seen[..n]).into_owned()
        };
        let told = tokio::select! {
            _ = serve(Arc::new(s), Stream::Tcp(tcp), None, (peer, addr, "192.0.2.7:110".parse().unwrap(), 1)) => panic!("the session ended"),
            told = tokio::time::timeout(Duration::from_secs(10), told) => told.unwrap(),
        };
        assert_eq!(told, format!("PROXY TCP4 127.0.0.1 192.0.2.7 {} 110\r\n", peer.port()));
    }

    #[test]
    fn smtp_asks_auth_http_with_the_client_host_the_proxy_protocol_and_the_envelope() {
        let mut s = server(Protocol::Smtp, &[], PLAIN | NONE, Starttls::Off);
        s.auth_http_headers = "X-Type: proxy\r\n".into();
        let a = AuthHttp { addr: "127.0.0.1:8080".parse::<SocketAddr>().unwrap().into(), host: "localhost".into(), uri: "/a".into() };
        let none = Credentials { login: Vec::new(), passwd: Vec::new(), method: "none" };
        let src = Some("192.0.2.1:123".parse().unwrap());
        let proxied = crate::proxy_protocol::Proxied { src, dst: Some("192.0.2.2:5678".parse().unwrap()), tlvs: Vec::new() };
        let envelope = Smtp { helo: b"example.com".to_vec(), esmtp: true, from: b"MAIL FROM:<a@b>".to_vec(), to: b"RCPT TO:<c@d>".to_vec() };
        assert_eq!(String::from_utf8(auth_request(&s, &a, &none, ("", 1, &client(Some(proxied))), None, Some(&envelope))).unwrap(),
            "GET /a HTTP/1.0\r\nHost: localhost\r\nAuth-Method: none\r\nAuth-User: \r\nAuth-Pass: \r\nAuth-Protocol: smtp\r\nAuth-Login-Attempt: 1\r\nClient-IP: 127.0.0.2\r\nClient-Host: [UNAVAILABLE]\r\n\
            Proxy-Protocol-Addr: 192.0.2.1\r\nProxy-Protocol-Port: 123\r\nProxy-Protocol-Server-Addr: 192.0.2.2\r\nProxy-Protocol-Server-Port: 5678\r\n\
            Auth-SMTP-Helo: example.com\r\nAuth-SMTP-From: MAIL FROM:<a@b>\r\nAuth-SMTP-To: RCPT TO:<c@d>\r\nX-Type: proxy\r\n\r\n");
        let fail = auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: No\r\nAuth-Error-Code: 550 5.7.1\r\n\r\n", &none, true);
        assert_eq!(fail, Auth::Fail { message: b"No".to_vec(), wait: 0, code: b"550 5.7.1".to_vec() });
        assert!(matches!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 1\r\n\r\n", &none, true), Auth::Ok { .. }));
    }

    #[test]
    fn an_upstream_error_tells_of_the_client_the_server_the_login_and_the_upstream() {
        let mut s = server(Protocol::Smtp, &[], PLAIN, Starttls::On);
        let c = client(None);
        let text = |of: Context<'_>| String::from_utf8(of.text(b"failed", "waiting")).unwrap();
        assert_eq!(Context::new(&s, &c, b"u", false).text(b"client logged in", ""), b"*7 client logged in, client: 127.0.0.2, server: 0.0.0.0:8025, login: \"u\"");
        assert_eq!(text(Context::new(&s, &c, b"", false)), "*7 failed while waiting, client: 127.0.0.2, server: 0.0.0.0:8025");
        let up = Some("[::1]:25".parse().unwrap());
        assert_eq!(text(Context { upstream: up, ..Context::new(&s, &c, b"u", true) }), "*7 failed while waiting, client: 127.0.0.2 using starttls, server: 0.0.0.0:8025, login: \"u\", upstream: ::1:25");
        s.ssl.push(c.addr);
        assert_eq!(text(Context::new(&s, &c, b"u", true)), "*7 failed while waiting, client: 127.0.0.2, server: 0.0.0.0:8025, login: \"u\"");
    }

    #[test]
    fn client_host_names_are_checked() {
        assert!(valid_host("a-b.example.net") && !valid_host("") && !valid_host("a_b") && !valid_host("a b"));
        let s = server(Protocol::Smtp, &[], PLAIN, Starttls::Off);
        assert_eq!(crate::stream::block_on(client_host(&s, "127.0.0.1".parse().unwrap())), UNAVAILABLE);
    }

    #[test]
    fn xclient_tells_the_address_and_the_login_in_xtext() {
        let mut s = server(Protocol::Smtp, &[], PLAIN, Starttls::Off);
        assert_eq!(xclient(&s, &client(None), b"a+b=c d%20"), b"XCLIENT ADDR=127.0.0.2 LOGIN=a+2Bb+3Dc+20d%20 NAME=[UNAVAILABLE]\r\n");
        let six = Client { peer: "[::1]:1".parse().unwrap(), ..client(None) };
        assert_eq!(xclient(&s, &six, b""), b"XCLIENT ADDR=IPV6:::1 NAME=[UNAVAILABLE]\r\n");
        s.smtp_auth = true;
        assert_eq!(xclient(&s, &client(None), b"u"), b"XCLIENT ADDR=127.0.0.2 NAME=[UNAVAILABLE]\r\n");
        assert_eq!(crate::proxy_protocol::header("192.0.2.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()), b"PROXY TCP4 192.0.2.1 127.0.0.1 1 2\r\n");
    }

    async fn smtp_backend(replies: &'static [&'static str]) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = crate::clock::spawn_local(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut io = Io::new(Stream::Tcp(tcp), Duration::from_secs(5));
            let mut seen = Vec::new();
            for reply in replies {
                if !seen.is_empty() || !reply.starts_with("220 ") {
                    seen.extend(io.line().await.unwrap());
                    seen.push(b'|');
                }
                io.send(reply.as_bytes()).await.unwrap();
            }
            seen
        });
        (addr, seen)
    }

    #[test]
    fn smtp_logs_in_to_the_backend_with_xclient_and_auth_plain() {
        crate::stream::block_on(async {
            let mut s = server(Protocol::Smtp, &[], PLAIN, Starttls::Off);
            (s.smtp_auth, s.send_proxy_protocol) = (true, true);
            let (addr, seen) = smtp_backend(&["220 ready\r\n", "", "250-hi\r\n250 ok\r\n", "220 xclient ok\r\n", "250 hello\r\n", "235 auth ok\r\n"]).await;
            let state = Smtp { helo: b"example.com".to_vec(), esmtp: true, ..Smtp::default() };
            let (_, reply) = smtp_login(Context::new(&s, &client(None), b"u", false), addr, &state, (Some(b"p"), false)).await.unwrap();
            assert_eq!(reply, b"235 2.0.0 OK\r\n");
            assert_eq!(String::from_utf8(seen.await.unwrap()).unwrap(),
                "PROXY TCP4 127.0.0.2 127.0.0.1 5000 8025|EHLO mx.example|XCLIENT ADDR=127.0.0.2 NAME=[UNAVAILABLE]|EHLO example.com|AUTH PLAIN AHUAcA==|");
        });
    }

    #[test]
    fn smtp_without_auth_sends_the_envelope_and_passes_the_last_reply() {
        crate::stream::block_on(async {
            let mut s = server(Protocol::Smtp, &[], NONE, Starttls::Off);
            (s.xclient, s.pass_error_message) = (false, true);
            let (addr, seen) = smtp_backend(&["220 ready\r\n", "250 hi\r\n", "250 from ok\r\n", "550 no\r\n"]).await;
            let state = Smtp { from: b"MAIL FROM:<a@b>".to_vec(), to: b"RCPT TO:<c@d>".to_vec(), ..Smtp::default() };
            let (_, reply) = smtp_login(Context::new(&s, &client(None), b"", false), addr, &state, (Some(b""), true)).await.unwrap();
            assert_eq!(reply, b"550 no\r\n");
            assert_eq!(seen.await.unwrap(), b"HELO mx.example|MAIL FROM:<a@b>|RCPT TO:<c@d>|");
            let mut auth = server(Protocol::Smtp, &[], EXTERNAL, Starttls::Off);
            (auth.xclient, auth.smtp_auth) = (false, true);
            let (addr, seen) = smtp_backend(&["220 ready\r\n", "250 hi\r\n"]).await;
            assert_eq!(smtp_login(Context::new(&auth, &client(None), b"u", false), addr, &Smtp::default(), (None, false)).await.err(), Some(None));
            assert_eq!(seen.await.unwrap(), b"HELO mx.example|");
            let (addr, _) = smtp_backend(&["220 ready\r\n", "500 who\r\n"]).await;
            assert_eq!(smtp_login(Context::new(&s, &client(None), b"", false), addr, &state, (Some(b""), true)).await.err(), Some(Some(b"500 who\r\n".to_vec())));
        });
    }
}
