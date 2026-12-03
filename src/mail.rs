use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::stream::Stream;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Protocol { Imap, Pop3, Smtp }

impl Protocol {
    pub fn named(name: &str) -> Option<Protocol> {
        Some(match name { "imap" => Protocol::Imap, "pop3" => Protocol::Pop3, "smtp" => Protocol::Smtp, _ => return None })
    }

    pub fn by_port(port: u16) -> Option<Protocol> {
        Some(match port { 143 | 993 => Protocol::Imap, 110 | 995 => Protocol::Pop3, 25 | 465 | 587 => Protocol::Smtp, _ => return None })
    }

    fn methods(self) -> &'static [&'static str] {
        match self {
            Protocol::Imap => &["plain", "login", "", "cram-md5", "external"],
            Protocol::Pop3 => &["plain", "", "apop", "cram-md5", "external"],
            Protocol::Smtp => &["plain", "login", "", "cram-md5", "external", "none"],
        }
    }

    pub fn default_auth(self) -> u8 {
        match self { Protocol::Smtp => PLAIN | LOGIN, _ => PLAIN }
    }

    pub fn default_capabilities(self) -> Vec<String> {
        let caps: &[&str] = match self { Protocol::Imap => &["IMAP4", "IMAP4rev1", "UIDPLUS"], Protocol::Pop3 => &["TOP", "USER", "UIDL"], Protocol::Smtp => &[] };
        caps.iter().map(|c| c.to_string()).collect()
    }
}

pub const PLAIN: u8 = 1;
pub const LOGIN: u8 = 2;
pub const APOP: u8 = 4;
pub const CRAM_MD5: u8 = 8;
pub const EXTERNAL: u8 = 16;

const IMAP_NAMES: [&str; 5] = ["AUTH=PLAIN", "AUTH=LOGIN", "", "AUTH=CRAM-MD5", "AUTH=EXTERNAL"];
const POP3_NAMES: [&str; 5] = ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"];
const SMTP_NAMES: [&str; 5] = ["PLAIN", "LOGIN", "", "CRAM-MD5", "EXTERNAL"];

pub fn auth_methods(protocol: Protocol, args: &[String]) -> Result<u8, String> {
    let names = protocol.methods();
    let mut bits = 0;
    for a in args {
        let i = names.iter().position(|n| !n.is_empty() && n.eq_ignore_ascii_case(a)).ok_or_else(|| format!("invalid value \"{a}\""))?;
        bits |= 1 << i;
    }
    Ok(bits)
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Starttls { #[default] Off, On, Only }

#[derive(Debug)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    pub protocol: Protocol,
    pub name: String,
    pub starttls: Starttls,
    pub tls: Option<Arc<crate::tls::ServerTls>>,
    pub ssl: Vec<SocketAddr>,
    pub verify: u8,
    pub pass_client_cert: bool,
    pub max_errors: u32,
    pub timeout: Duration,
    pub proxy_timeout: Duration,
    pub error_log: Vec<(Arc<crate::log::Log>, usize)>,
    pub auth_http: Option<AuthHttp>,
    pub pass_error_message: bool,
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
        Server { listen, protocol, name, starttls: Starttls::Off, tls: None, ssl: Vec::new(), verify: 0, pass_client_cert: false, max_errors: 5, timeout: Duration::from_secs(60), proxy_timeout: Duration::from_secs(24 * 3600), error_log: Vec::new(), auth_http: None, pass_error_message: false, auth, replies }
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

fn info(server: &Server, text: &str) {
    let line = format!("{} [info] {}#0: {text}\n", chrono::Local::now().format("%Y/%m/%d %H:%M:%S"), std::process::id());
    server.error_log.iter().filter(|l| l.1 <= 1).for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthHttp {
    pub addr: SocketAddr,
    pub host: String,
    pub uri: String,
}

impl AuthHttp {
    pub fn parse(url: &str) -> Option<(String, String)> {
        let rest = url.strip_prefix("http://").unwrap_or(url);
        let (host, uri) = rest.find('/').map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
        (!host.is_empty()).then(|| (host.to_string(), uri.to_string()))
    }
}

#[derive(Debug)]
enum Closed { Eof, Timeout, Error }

struct Io {
    stream: Stream,
    buf: Vec<u8>,
    pos: usize,
    ssl: Option<Box<crate::tls::Session>>,
    timeout: Duration,
}

impl Io {
    fn new(stream: Stream, timeout: Duration) -> Io {
        Io { stream, buf: Vec::new(), pos: 0, ssl: None, timeout }
    }

    async fn fill(&mut self) -> Result<(), Closed> {
        self.buf.drain(..self.pos);
        self.pos = 0;
        let mut chunk = [0u8; BUFFER];
        match tokio::time::timeout(self.timeout, self.stream.read(&mut chunk)).await {
            Ok(Ok(0)) => Err(Closed::Eof),
            Ok(Ok(n)) => { self.buf.extend_from_slice(&chunk[..n]); Ok(()) }
            Ok(Err(_)) => Err(Closed::Error),
            Err(_) => Err(Closed::Timeout),
        }
    }

    async fn byte(&mut self) -> Result<u8, Closed> {
        while self.pos >= self.buf.len() { self.fill().await? }
        self.pos += 1;
        Ok(self.buf[self.pos - 1])
    }

    async fn line(&mut self) -> Result<Vec<u8>, Closed> {
        loop {
            if let Some(i) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let line = &self.buf[self.pos..self.pos + i];
                let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
                self.pos += i + 1;
                return Ok(line)
            }
            if self.buf.len() - self.pos >= BUFFER { return Err(Closed::Error) }
            self.fill().await?;
        }
    }

    async fn send(&mut self, data: &[u8]) -> Result<(), Closed> {
        self.stream.write_all(data).await.map_err(|_| Closed::Error)
    }

    fn rest(&mut self) -> Vec<u8> {
        let rest = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        rest
    }

    async fn secure(self, server: &Server) -> Result<Io, Closed> {
        let (Stream::Tcp(tcp), Some(tls)) = (self.stream, server.tls.as_deref()) else { return Err(Closed::Error) };
        let (stream, session) = crate::tls::accept_fixed(tcp, tls, self.timeout).await.ok_or(Closed::Error)?;
        let mut io = Io { stream, buf: Vec::new(), pos: 0, ssl: None, timeout: self.timeout };
        if let Err(status) = crate::http::cert_error(server.verify, Some(&session)) {
            let _ = io.send(cert_reply(server.protocol, status == 496)).await;
            return Err(Closed::Error)
        }
        io.ssl = Some(Box::new(session));
        Ok(io)
    }
}

async fn imap_words(io: &mut Io) -> Result<Vec<Vec<u8>>, Closed> {
    let mut words = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    loop {
        match io.byte().await? {
            b'\n' => break,
            b'\r' => {}
            b' ' => words.extend(word.take()),
            b'"' if word.is_none() => {
                let mut quoted = Vec::new();
                loop {
                    match io.byte().await? {
                        b'\\' => quoted.push(io.byte().await?),
                        b'"' => break,
                        b'\n' => { words.push(quoted); return Ok(words) }
                        c => quoted.push(c),
                    }
                }
                words.push(quoted);
            }
            b'{' if word.is_none() => {
                let mut spec = Vec::new();
                loop {
                    match io.byte().await? {
                        b'}' => break,
                        b'\n' => return Ok(words),
                        c => spec.push(c),
                    }
                }
                let sync = spec.last() != Some(&b'+');
                if !sync { spec.pop(); }
                let n = std::str::from_utf8(&spec).ok().filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).and_then(|n| n.parse::<usize>().ok());
                let n = n.filter(|&n| n <= BUFFER).ok_or(Closed::Error)?;
                while io.byte().await? != b'\n' {}
                if sync { io.send(b"+ OK\r\n").await? }
                let mut literal = Vec::with_capacity(n);
                for _ in 0..n { literal.push(io.byte().await?) }
                words.push(literal);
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
    format!("<{}.{}@{}>", u32::from_le_bytes(random) >> 1, chrono::Utc::now().timestamp(), server.name)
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
            io.send(&ask(PASSWORD)).await?;
            base64(&io.line().await?).map(|passwd| Credentials { login, passwd, method: "plain" })
        }
        ("PLAIN", 1) => { io.send(&ask("")).await?; plain(&io.line().await?) }
        ("PLAIN", 2) => plain(&args[1]),
        ("CRAM-MD5", 1) if auth & CRAM_MD5 != 0 => {
            io.send(&ask(&crate::tls::base64(salt.as_bytes()))).await?;
            cram_md5(&io.line().await?)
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
    Ok { addr: SocketAddr, login: Vec<u8>, passwd: Vec<u8> },
    Fail { message: Vec<u8>, wait: u64 },
    Error,
}

fn escape(value: &[u8]) -> String {
    value.iter().map(|&b| if b <= b' ' || b == b'%' || b >= 0x7f { format!("%{b:02X}") } else { (b as char).to_string() }).collect()
}

fn ssl_headers(server: &Server, ssl: Option<&crate::tls::Session>) -> String {
    let Some(s) = ssl else { return String::new() };
    let mut fields = vec![("", "on".to_string())];
    if server.verify > 0 {
        let subject = s.subject.clone().unwrap_or_default();
        fields.extend([("-Verify", s.verify.clone()), ("-Subject", escape(subject.as_bytes())), ("-Issuer", escape(s.client_var("i_dn").as_bytes()))]);
        fields.extend([("-Serial", s.client_var("serial")), ("-Fingerprint", s.client_var("fingerprint"))]);
        if server.pass_client_cert { fields.push(("-Cert", s.client_var("escaped_cert"))) }
    }
    fields.extend([("-Cipher", escape(s.cipher.as_bytes())), ("-Protocol", escape(s.protocol.as_bytes()))]);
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

fn auth_request(server: &Server, a: &AuthHttp, c: &Credentials, (salt, attempt, peer): (&str, u32, SocketAddr), ssl: Option<&crate::tls::Session>) -> Vec<u8> {
    let protocol = match server.protocol { Protocol::Imap => "imap", Protocol::Pop3 => "pop3", Protocol::Smtp => "smtp" };
    let salt = if ["cram-md5", "apop"].contains(&c.method) { format!("Auth-Salt: {salt}\r\n") } else { String::new() };
    format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nAuth-Method: {}\r\nAuth-User: {}\r\nAuth-Pass: {}\r\n{salt}Auth-Protocol: {protocol}\r\nAuth-Login-Attempt: {attempt}\r\nClient-IP: {}\r\n{}\r\n",
        a.uri, a.host, c.method, escape(&c.login), escape(&c.passwd), peer.ip(), ssl_headers(server, ssl)
    ).into_bytes()
}

fn auth_response(head: &[u8], c: &Credentials) -> Auth {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    if !lines.next().is_some_and(|l| l.starts_with("HTTP/")) { return Auth::Error }
    let (mut status, mut server, mut port, mut wait) = (None, None, None, 0);
    let (mut login, mut passwd) = (c.login.clone(), c.passwd.clone());
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "auth-status" => status = Some(value.to_string()),
            "auth-server" => server = Some(value.to_string()),
            "auth-port" => port = Some(value.to_string()),
            "auth-user" => login = value.as_bytes().to_vec(),
            "auth-pass" => passwd = value.as_bytes().to_vec(),
            "auth-wait" => match value.parse() { Ok(n) => wait = n, Err(_) => return Auth::Error },
            _ => {}
        }
    }
    match status {
        None => Auth::Error,
        Some(s) if s != "OK" => Auth::Fail { message: s.into_bytes(), wait },
        Some(_) => {
            let ip = server.and_then(|s| s.parse::<std::net::IpAddr>().ok());
            let port = port.and_then(|p| p.parse::<u16>().ok()).filter(|&p| p > 0);
            match (ip, port) {
                (Some(ip), Some(port)) if c.method != "external" || !passwd.is_empty() => Auth::Ok { addr: SocketAddr::new(ip, port), login, passwd },
                _ => Auth::Error,
            }
        }
    }
}

async fn auth_http(server: &Server, c: &Credentials, (salt, attempt, peer): (&str, u32, SocketAddr), ssl: Option<&crate::tls::Session>) -> Auth {
    let Some(a) = &server.auth_http else { return Auth::Error };
    let ask = async {
        let mut tcp = TcpStream::connect(a.addr).await.ok()?;
        tcp.write_all(&auth_request(server, a, c, (salt, attempt, peer), ssl)).await.ok()?;
        let mut head = Vec::new();
        let mut chunk = [0u8; BUFFER];
        loop {
            let n = tcp.read(&mut chunk).await.ok()?;
            head.extend_from_slice(&chunk[..n]);
            if n == 0 || head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 4 * BUFFER { break }
        }
        Some(head)
    };
    match tokio::time::timeout(Duration::from_secs(60), ask).await {
        Ok(Some(head)) => auth_response(&head, c),
        _ => Auth::Error,
    }
}

async fn upstream_line(up: &mut Io) -> Option<Vec<u8>> {
    up.line().await.ok()
}

async fn imap_login(server: &Server, tag: &[u8], addr: SocketAddr, login: &[u8], passwd: &[u8]) -> Option<(Io, Vec<u8>)> {
    let tcp = tokio::time::timeout(server.timeout, TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut up = Io::new(Stream::Tcp(tcp), server.timeout);
    if !upstream_line(&mut up).await?.starts_with(b"* OK") { return None }
    up.send(&[tag, format!("LOGIN {{{}}}\r\n", login.len()).as_bytes()].concat()).await.ok()?;
    if !upstream_line(&mut up).await?.starts_with(b"+") { return None }
    up.send(&[login, format!(" {{{}}}\r\n", passwd.len()).as_bytes()].concat()).await.ok()?;
    if !upstream_line(&mut up).await?.starts_with(b"+") { return None }
    up.send(&[passwd, b"\r\n"].concat()).await.ok()?;
    let mut reply = Vec::new();
    loop {
        let line = upstream_line(&mut up).await?;
        reply.extend_from_slice(&line);
        reply.extend_from_slice(b"\r\n");
        if let Some(rest) = line.strip_prefix(tag) {
            return rest.starts_with(b"OK").then_some((up, reply))
        }
    }
}

async fn proxy(server: &Server, mut client: Io, mut up: Io) {
    let pending = client.rest();
    if up.send(&pending).await.is_err() { return }
    let pending = up.rest();
    if client.send(&pending).await.is_err() { return }
    let (mut a, mut b) = ([0u8; BUFFER], [0u8; BUFFER]);
    loop {
        let moved = tokio::time::timeout(server.proxy_timeout, async {
            tokio::select! {
                r = client.stream.read(&mut a) => match r { Ok(n @ 1..) => up.stream.write_all(&a[..n]).await.is_ok(), _ => false },
                r = up.stream.read(&mut b) => match r { Ok(n @ 1..) => client.stream.write_all(&b[..n]).await.is_ok(), _ => false },
            }
        }).await;
        if moved != Ok(true) { return }
    }
}

const INTERNAL: &[u8] = b"* BAD internal server error\r\n";

fn too_many(server: &Server, errors: &mut u32) -> bool {
    *errors += 1;
    let over = *errors >= server.max_errors;
    if over { info(server, "client sent too many invalid commands") }
    over
}

async fn imap(server: &Server, mut io: Io, salt: &str, peer: SocketAddr, log: &dyn Fn(&str)) -> Result<(), Closed> {
    let (mut attempt, mut errors) = (0, 0);
    loop {
        let words = imap_words(&mut io).await?;
        let tag = words.first().filter(|t| !t.is_empty()).map_or_else(|| b"* ".to_vec(), |t| [t.as_slice(), b" "].concat());
        let command = words.get(1).map(|c| String::from_utf8_lossy(c).to_ascii_uppercase()).unwrap_or_default();
        let args = words.get(2..).unwrap_or_default();
        let only = io.ssl.is_none() && server.starttls == Starttls::Only;
        let credentials = match command.as_str() {
            "LOGIN" if args.len() == 2 && !only => Some(Credentials { login: args[0].clone(), passwd: args[1].clone(), method: "plain" }),
            "AUTHENTICATE" if !only => authenticate(server, &mut io, args, salt, "+ ").await?,
            "LOGIN" | "AUTHENTICATE" => None,
            _ => {
                let (reply, next) = Session { server, tls: io.ssl.is_some() }.imap_command(&tag, &command);
                io.send(&reply).await?;
                match next {
                    Next::Stay => continue,
                    Next::Invalid if !too_many(server, &mut errors) => continue,
                    Next::Quit | Next::Invalid => { let _ = io.stream.shutdown().await; return Ok(()) }
                    Next::Tls => { io = io.secure(server).await?; continue }
                }
            }
        };
        let Some(c) = credentials else {
            io.send(&[tag.as_slice(), b"BAD invalid command\r\n"].concat()).await?;
            continue
        };
        attempt += 1;
        match auth_http(server, &c, (salt, attempt, peer), io.ssl.as_deref()).await {
            Auth::Fail { message, wait } => {
                log(&format!("client login failed: \"{}\"", String::from_utf8_lossy(&message)));
                let reply = [tag.as_slice(), b"NO ", &message, b"\r\n"].concat();
                if wait == 0 { let _ = io.send(&reply).await; return Ok(()) }
                tokio::time::sleep(Duration::from_secs(wait)).await;
                io.send(&reply).await?;
            }
            Auth::Error => { let _ = io.send(INTERNAL).await; return Ok(()) }
            Auth::Ok { addr, login, passwd } => {
                let Some((up, reply)) = imap_login(server, &tag, addr, &login, &passwd).await else { let _ = io.send(INTERNAL).await; return Ok(()) };
                io.send(&reply).await?;
                proxy(server, io, up).await;
                return Ok(())
            }
        }
    }
}

async fn pop3_login(server: &Server, addr: SocketAddr, login: &[u8], passwd: &[u8]) -> Option<(Option<Io>, Vec<u8>)> {
    let tcp = tokio::time::timeout(server.timeout, TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut up = Io::new(Stream::Tcp(tcp), server.timeout);
    if !upstream_line(&mut up).await?.starts_with(b"+OK") { return None }
    up.send(&[b"USER ", login, b"\r\n"].concat()).await.ok()?;
    if !upstream_line(&mut up).await?.starts_with(b"+OK") { return None }
    up.send(&[b"PASS ", passwd, b"\r\n"].concat()).await.ok()?;
    let line = upstream_line(&mut up).await?;
    let reply = [line.as_slice(), b"\r\n"].concat();
    Some((line.starts_with(b"+OK").then_some(up), reply))
}

async fn pop3(server: &Server, mut io: Io, salt: &str, peer: SocketAddr, log: &dyn Fn(&str)) -> Result<(), Closed> {
    const INVALID: &[u8] = b"-ERR invalid command\r\n";
    let (mut attempt, mut errors, mut user) = (0, 0, None);
    loop {
        let line = io.line().await?;
        let words: Vec<Vec<u8>> = line.split(|&b| b == b' ').filter(|w| !w.is_empty()).map(<[u8]>::to_vec).collect();
        let command = words.first().map(|c| String::from_utf8_lossy(c).to_ascii_uppercase()).unwrap_or_default();
        let args = words.get(1..).unwrap_or_default();
        let only = io.ssl.is_none() && server.starttls == Starttls::Only;
        let credentials = match command.as_str() {
            "USER" if args.len() == 1 && !only => { user = Some(args[0].clone()); io.send(b"+OK\r\n").await?; continue }
            "PASS" if args.len() == 1 && !only && user.is_some() => user.take().map(|login| Credentials { login, passwd: args[0].clone(), method: "plain" }),
            "APOP" if args.len() == 2 && !only && server.auth & APOP != 0 => Some(Credentials { login: args[0].clone(), passwd: args[1].clone(), method: "apop" }),
            "AUTH" if args.is_empty() && !only => { io.send(&server.replies.methods).await?; continue }
            "AUTH" if !only => authenticate(server, &mut io, args, salt, "+ ").await?,
            "USER" | "PASS" | "APOP" | "AUTH" => None,
            _ => {
                let (reply, next) = Session { server, tls: io.ssl.is_some() }.command(&line);
                io.send(&reply).await?;
                match next {
                    Next::Stay => continue,
                    Next::Invalid if !too_many(server, &mut errors) => continue,
                    Next::Quit | Next::Invalid => { let _ = io.stream.shutdown().await; return Ok(()) }
                    Next::Tls => { io = io.secure(server).await?; continue }
                }
            }
        };
        let Some(c) = credentials else { io.send(INVALID).await?; continue };
        attempt += 1;
        match auth_http(server, &c, (salt, attempt, peer), io.ssl.as_deref()).await {
            Auth::Fail { message, wait } => {
                log(&format!("client login failed: \"{}\"", String::from_utf8_lossy(&message)));
                let reply = [b"-ERR ", message.as_slice(), b"\r\n"].concat();
                if wait == 0 { let _ = io.send(&reply).await; return Ok(()) }
                tokio::time::sleep(Duration::from_secs(wait)).await;
                io.send(&reply).await?;
            }
            Auth::Error => { let _ = io.send(POP3_INTERNAL).await; return Ok(()) }
            Auth::Ok { addr, login, passwd } => {
                match pop3_login(server, addr, &login, &passwd).await {
                    Some((Some(up), reply)) => { io.send(&reply).await?; proxy(server, io, up).await; }
                    Some((None, reply)) if server.pass_error_message => { let _ = io.send(&reply).await; }
                    _ => { let _ = io.send(POP3_INTERNAL).await; }
                }
                return Ok(())
            }
        }
    }
}

const POP3_INTERNAL: &[u8] = b"-ERR internal server error\r\n";

async fn lines(server: &Server, mut io: Io) -> Result<(), Closed> {
    let mut errors = 0;
    loop {
        let line = io.line().await?;
        let (reply, next) = Session { server, tls: io.ssl.is_some() }.command(&line);
        io.send(&reply).await?;
        match next {
            Next::Stay => {}
            Next::Invalid if !too_many(server, &mut errors) => {}
            Next::Quit | Next::Invalid => { let _ = io.stream.shutdown().await; return Ok(()) }
            Next::Tls => io = io.secure(server).await?,
        }
    }
}

pub async fn serve(server: Arc<Server>, tcp: TcpStream, (peer, addr, number): (SocketAddr, SocketAddr, u64)) {
    info(&server, &format!("*{number} client {peer} connected to {addr}"));
    let state = |what: &str| info(&server, &format!("*{number} {what} while in auth state, client: {}, server: {addr}", peer.ip()));
    let salt = salt(&server);
    let mut io = Io::new(Stream::Tcp(tcp), server.timeout);
    if server.ssl.contains(&addr) {
        let Ok(secured) = io.secure(&server).await else { return };
        io = secured;
    }
    if io.send(&greeting(&server, &salt)).await.is_err() { return }
    let done = match server.protocol {
        Protocol::Imap => imap(&server, io, &salt, peer, &state).await,
        Protocol::Pop3 => pop3(&server, io, &salt, peer, &state).await,
        _ => lines(&server, io).await,
    };
    match done {
        Err(Closed::Eof) => state("client closed connection"),
        Err(Closed::Timeout) => state("client timed out (110: Connection timed out)"),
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

    #[test]
    fn auth_methods_are_named_per_protocol() {
        assert_eq!(auth_methods(Protocol::Pop3, &["plain".into(), "APOP".into(), "cram-md5".into()]), Ok(PLAIN | APOP | CRAM_MD5));
        assert_eq!(auth_methods(Protocol::Pop3, &["login".into()]), Err("invalid value \"login\"".into()));
        assert_eq!(auth_methods(Protocol::Smtp, &["none".into()]), Ok(1 << 5));
        assert_eq!(auth_methods(Protocol::Imap, &["none".into()]), Err("invalid value \"none\"".into()));
    }

    fn words(input: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (ours, mut theirs) = tokio::io::duplex(4096);
            theirs.write_all(input).await.unwrap();
            let mut io = Io::new(Stream::Pipe(ours.into()), Duration::from_secs(1));
            let words = imap_words(&mut io).await.unwrap();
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
        let s = server(Protocol::Imap, &[], PLAIN, Starttls::Off);
        let a = AuthHttp { addr: "127.0.0.1:8080".parse().unwrap(), host: "127.0.0.1:8080".into(), uri: "/auth".into() };
        let c = Credentials { login: b"a b%".to_vec(), passwd: b"te\\\"st".to_vec(), method: "cram-md5" };
        assert_eq!(String::from_utf8(auth_request(&s, &a, &c, ("<1.2@mx>", 1, "127.0.0.2:5000".parse().unwrap()), None)).unwrap(),
            "GET /auth HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nAuth-Method: cram-md5\r\nAuth-User: a%20b%25\r\nAuth-Pass: te\\\"st\r\nAuth-Salt: <1.2@mx>\r\nAuth-Protocol: imap\r\nAuth-Login-Attempt: 1\r\nClient-IP: 127.0.0.2\r\n\r\n");
        let ok = auth_response(b"HTTP/1.1 204 No Content\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 8144\r\nAuth-Pass: secret\r\n\r\n", &c);
        assert_eq!(ok, Auth::Ok { addr: "127.0.0.1:8144".parse().unwrap(), login: b"a b%".to_vec(), passwd: b"secret".to_vec() });
        assert_eq!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: Invalid login\r\nAuth-Wait: 1\r\n\r\n", &c), Auth::Fail { message: b"Invalid login".to_vec(), wait: 1 });
        assert_eq!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: host\r\nAuth-Port: 1\r\n\r\n", &c), Auth::Error);
        assert_eq!(auth_response(b"200 OK\r\n\r\n", &c), Auth::Error);
        let external = Credentials { login: b"u".to_vec(), passwd: Vec::new(), method: "external" };
        assert_eq!(auth_response(b"HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 127.0.0.1\r\nAuth-Port: 1\r\n\r\n", &external), Auth::Error);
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
        assert!(ssl_headers(&s, Some(&signed)).contains("Auth-SSL-Verify: SUCCESS\r\nAuth-SSL-Subject: CN=a%20b\r\n"));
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
        let mut errors = 0;
        assert_eq!([too_many(&s, &mut errors), too_many(&s, &mut errors)], [false, true]);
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
        let s = server(Protocol::Pop3, &[], PLAIN, Starttls::Off);
        let (up, reply) = pop3_login(&s, addr, b"u", b"p").await.unwrap();
        assert_eq!((up.is_some(), reply), (true, b"+OK pass ok\r\n".to_vec()));
        let (up, reply) = pop3_login(&s, addr, b"u", b"p").await.unwrap();
        assert_eq!((up.is_some(), reply), (false, b"-ERR bad\r\n".to_vec()));
    }
}
