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
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub timeout: Duration,
    pub proxy_timeout: Duration,
    pub error_log: Vec<(Arc<crate::log::Log>, usize)>,
    replies: Replies,
}

#[derive(Debug, Default, PartialEq)]
struct Replies {
    greeting: Vec<u8>,
    salt: bool,
    capability: Vec<u8>,
    starttls: Vec<u8>,
    starttls_only: Vec<u8>,
}

impl Server {
    pub fn new(listen: Vec<SocketAddr>, protocol: Protocol, name: String, capabilities: &[String], auth: u8) -> Server {
        let replies = replies(protocol, &name, capabilities, auth);
        Server { listen, protocol, name, starttls: Starttls::Off, tls: None, timeout: Duration::from_secs(60), proxy_timeout: Duration::from_secs(24 * 3600), error_log: Vec::new(), replies }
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
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Next { Stay, Quit, Tls }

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
        let command = rest.split(' ').next().unwrap_or_default().to_ascii_uppercase();
        let (text, next): (&[u8], Next) = match command.as_str() {
            "CAPABILITY" => (self.capability(), Next::Stay),
            "NOOP" => (b"", Next::Stay),
            "LOGOUT" => (b"* BYE\r\n", Next::Quit),
            "STARTTLS" if self.starttls() => (b"", Next::Tls),
            _ => return ([tag.as_bytes(), b"BAD invalid command\r\n"].concat(), Next::Stay),
        };
        ([text, tag.as_bytes(), b"OK completed\r\n"].concat(), next)
    }

    fn pop3(&self, line: &str) -> (Vec<u8>, Next) {
        let command = line.split(' ').next().unwrap_or_default().to_ascii_uppercase();
        match command.as_str() {
            "CAPA" => (self.capability().to_vec(), Next::Stay),
            "NOOP" => (b"+OK\r\n".to_vec(), Next::Stay),
            "QUIT" => (b"+OK\r\n".to_vec(), Next::Quit),
            "STLS" if self.starttls() => (b"+OK\r\n".to_vec(), Next::Tls),
            _ => (b"-ERR invalid command\r\n".to_vec(), Next::Stay),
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
            _ => (b"500 5.5.1 Invalid command\r\n".to_vec(), Next::Stay),
        }
    }
}

fn greeting(server: &Server) -> Vec<u8> {
    let r = &server.replies;
    if !r.salt { return r.greeting.clone() }
    let mut random = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    let head = r.greeting.strip_suffix(b"\r\n").unwrap_or(&r.greeting);
    let salt = format!(" <{}.{}@{}>\r\n", u32::from_le_bytes(random) >> 1, chrono::Utc::now().timestamp(), server.name);
    [head, salt.as_bytes()].concat()
}

const BUFFER: usize = 4096;

fn info(server: &Server, text: &str) {
    let line = format!("{} [info] {}#0: {text}\n", chrono::Local::now().format("%Y/%m/%d %H:%M:%S"), std::process::id());
    server.error_log.iter().filter(|l| l.1 <= 1).for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

pub async fn serve(server: Arc<Server>, tcp: TcpStream, (peer, addr, number): (SocketAddr, SocketAddr, u64)) {
    info(&server, &format!("*{number} client {peer} connected to {addr}"));
    let state = |what: &str| info(&server, &format!("*{number} {what} while in auth state, client: {}, server: {addr}", peer.ip()));
    let mut stream = Stream::Tcp(tcp);
    let mut tls = false;
    if stream.write_all(&greeting(&server)).await.is_err() { return }
    let mut buf = Vec::new();
    loop {
        let Some(end) = buf.iter().position(|&b| b == b'\n') else {
            if buf.len() >= BUFFER { return }
            let mut chunk = [0u8; BUFFER];
            match tokio::time::timeout(server.timeout, stream.read(&mut chunk)).await {
                Ok(Ok(n @ 1..)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Ok(_)) => return state("client closed connection"),
                Ok(Err(_)) => return,
                Err(_) => return state("client timed out (110: Connection timed out)"),
            }
            continue
        };
        let line: Vec<u8> = buf.drain(..=end).collect();
        let (reply, next) = Session { server: &server, tls }.command(&line);
        if stream.write_all(&reply).await.is_err() { return }
        match next {
            Next::Stay => {}
            Next::Quit => { let _ = stream.shutdown().await; return }
            Next::Tls => {
                let (Stream::Tcp(tcp), Some(config)) = (stream, server.tls.clone()) else { return };
                buf.clear();
                match tokio_rustls::TlsAcceptor::from(config).accept(tcp).await {
                    Ok(s) => stream = Stream::Server(Box::new(s)),
                    Err(_) => return,
                }
                tls = true;
            }
        }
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
        assert_eq!(String::from_utf8(greeting(&s)).unwrap(), "220 mx.example ESMTP ready\r\n");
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
}
