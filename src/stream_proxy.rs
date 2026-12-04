use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const BUFFER: usize = 16384;

pub const VARIABLES: &[&str] = &["remote_addr", "remote_port", "binary_remote_addr", "server_addr", "server_port", "proxy_protocol_addr", "proxy_protocol_port", "proxy_protocol_server_addr", "proxy_protocol_server_port", "realip_remote_addr", "realip_remote_port"];

#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
    Text(String),
    Var(String),
}

#[derive(Debug, Clone)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    pub proxy_protocol_listen: Vec<SocketAddr>,
    pub pass: Option<SocketAddr>,
    pub ret: Option<Vec<Piece>>,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub proxy_protocol: bool,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub access: Vec<(Option<crate::geo::Net>, bool)>,
}

impl Default for Server {
    fn default() -> Server {
        Server { listen: Vec::new(), proxy_protocol_listen: Vec::new(), pass: None, ret: None, real_ip_from: Vec::new(), proxy_protocol: false, connect_timeout: Duration::from_secs(60), timeout: Duration::from_secs(600), access: Vec::new() }
    }
}

/// The pieces of a value with variables, or the name of the first variable twinx does not provide.
pub fn template(value: &str) -> Result<Vec<Piece>, String> {
    let (mut pieces, mut rest) = (Vec::new(), value);
    while let Some(i) = rest.find('$') {
        if i > 0 { pieces.push(Piece::Text(rest[..i].into())) }
        let after = &rest[i + 1..];
        let (name, next) = match after.strip_prefix('{') {
            Some(inner) => match inner.find('}') { Some(j) => (&inner[..j], &inner[j + 1..]), None => (inner, "") },
            None => {
                let j = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len());
                (&after[..j], &after[j..])
            }
        };
        let lower = name.to_ascii_lowercase();
        if !VARIABLES.contains(&lower.as_str()) { return Err(lower) }
        pieces.push(Piece::Var(lower));
        rest = next;
    }
    if !rest.is_empty() { pieces.push(Piece::Text(rest.into())) }
    Ok(pieces)
}

struct Session {
    remote: SocketAddr,
    peer: SocketAddr,
    local: SocketAddr,
    proxied: Option<crate::proxy_protocol::Proxied>,
}

impl Session {
    fn value(&self, name: &str) -> Vec<u8> {
        let port = |a: &SocketAddr| if a.port() == 0 { String::new() } else { a.port().to_string() };
        let pp = self.proxied.as_ref();
        match name {
            "remote_addr" => crate::unix::ip(&self.remote),
            "remote_port" => port(&self.remote),
            "binary_remote_addr" => return match self.remote.ip() { _ if crate::unix::is(&self.remote) => Vec::new(), IpAddr::V4(a) => a.octets().to_vec(), IpAddr::V6(a) => a.octets().to_vec() },
            "server_addr" => crate::unix::ip(&self.local),
            "server_port" => port(&self.local),
            "proxy_protocol_addr" => pp.and_then(|p| p.src).map(|a| a.ip().to_string()).unwrap_or_default(),
            "proxy_protocol_port" => pp.and_then(|p| p.src).map(|a| a.port().to_string()).unwrap_or_default(),
            "proxy_protocol_server_addr" => pp.and_then(|p| p.dst).map(|a| a.ip().to_string()).unwrap_or_default(),
            "proxy_protocol_server_port" => pp.and_then(|p| p.dst).map(|a| a.port().to_string()).unwrap_or_default(),
            "realip_remote_addr" => crate::unix::ip(&self.peer),
            "realip_remote_port" => port(&self.peer),
            _ => String::new(),
        }.into_bytes()
    }

    fn eval(&self, pieces: &[Piece]) -> Vec<u8> {
        pieces.iter().flat_map(|p| match p { Piece::Text(t) => t.as_bytes().to_vec(), Piece::Var(v) => self.value(v) }).collect()
    }
}

pub async fn serve(server: Arc<Server>, mut client: TcpStream, (addr, peer, local): (SocketAddr, SocketAddr, SocketAddr)) {
    let mut session = Session { remote: peer, peer, local, proxied: None };
    if server.proxy_protocol_listen.contains(&addr) {
        let Ok(Ok(proxied)) = tokio::time::timeout(Duration::from_secs(30), crate::proxy_protocol::read(&mut client)).await else { return };
        let trusted = server.real_ip_from.iter().any(|n| n.holds(crate::geo::mapped(peer.ip())));
        if let Some(src) = proxied.src.filter(|_| trusted) { session.remote = src }
        session.proxied = Some(proxied);
    }
    if denied(&server.access, session.remote) { return }
    if let Some(ret) = &server.ret {
        let _ = client.write_all(&session.eval(ret)).await;
        let _ = client.shutdown().await;
        return
    }
    let Some(pass) = server.pass else { return };
    let head = server.proxy_protocol.then(|| crate::proxy_protocol::header(session.remote, local));
    let _ = client.set_nodelay(true);
    match crate::unix::path(&pass) {
        Some(path) => {
            let Ok(Ok(mut up)) = tokio::time::timeout(server.connect_timeout, tokio::net::UnixStream::connect(path)).await else { return };
            if let Some(head) = head && up.write_all(&head).await.is_err() { return }
            relay(client, up, server.timeout).await;
        }
        None => {
            let Ok(Ok(mut up)) = tokio::time::timeout(server.connect_timeout, TcpStream::connect(pass)).await else { return };
            let _ = up.set_nodelay(true);
            if let Some(head) = head && up.write_all(&head).await.is_err() { return }
            relay(client, up, server.timeout).await;
        }
    }
}

fn denied(access: &[(Option<crate::geo::Net>, bool)], remote: SocketAddr) -> bool {
    let ip = crate::geo::mapped(remote.ip());
    access.iter().find(|(net, _)| net.is_none_or(|n| n.holds(ip))).is_some_and(|(_, allow)| !*allow)
}

pub async fn relay(mut client: impl AsyncRead + AsyncWrite + Unpin, mut up: impl AsyncRead + AsyncWrite + Unpin, timeout: Duration) {
    let (mut a, mut b) = (vec![0u8; BUFFER], vec![0u8; BUFFER]);
    loop {
        let moved = tokio::time::timeout(timeout, async {
            tokio::select! {
                r = client.read(&mut a) => match r { Ok(n @ 1..) => up.write_all(&a[..n]).await.is_ok(), _ => false },
                r = up.read(&mut b) => match r { Ok(n @ 1..) => client.write_all(&b[..n]).await.is_ok(), _ => false },
            }
        }).await;
        if moved != Ok(true) { break }
    }
    let _ = up.shutdown().await;
    let _ = client.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_is_passed_on_with_a_proxy_protocol_header() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (pass, local) = (backend.local_addr().unwrap(), front.local_addr().unwrap());
            let server = Arc::new(Server { listen: vec![local], pass: Some(pass), proxy_protocol: true, ..Server::default() });
            let mut client = TcpStream::connect(local).await.unwrap();
            let (accepted, peer) = front.accept().await.unwrap();
            tokio::task::spawn_local(serve(server, accepted, (local, peer, local)));
            let (mut theirs, _) = backend.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let head = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\nping", peer.port(), local.port());
            let mut got = vec![0; head.len()];
            theirs.read_exact(&mut got).await.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), head);
            theirs.write_all(b"pong").await.unwrap();
            drop(theirs);
            let mut back = Vec::new();
            client.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, b"pong");
        });
    }

    #[test]
    fn the_first_rule_that_holds_the_client_decides() {
        let rules = |r: &[(&str, bool)]| r.iter().map(|(n, a)| (crate::geo::net(n), *a)).collect::<Vec<_>>();
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let unix = rules(&[("100::/64", false)]);
        assert!(denied(&unix, crate::unix::PEER));
        assert!(!denied(&unix, at("[::1]:1")));
        let inet = rules(&[("127.0.0.1", false)]);
        assert!(denied(&inet, at("127.0.0.1:1")));
        assert!(denied(&inet, at("[::ffff:127.0.0.1]:1")));
        assert!(!denied(&inet, at("[::1]:1")));
        assert!(!denied(&inet, crate::unix::PEER));
        let six = rules(&[("::1", false)]);
        assert!(denied(&six, at("[::1]:1")) && !denied(&six, at("127.0.0.1:1")));
        let first = vec![(crate::geo::net("10.0.0.1"), true), (None, false)];
        assert!(!denied(&first, at("10.0.0.1:1")) && denied(&first, at("10.0.0.2:1")) && denied(&first, crate::unix::PEER));
        assert!(!denied(&[], at("10.0.0.2:1")));
    }

    #[test]
    fn values_are_read_into_pieces() {
        assert_eq!(template("a$remote_addr-${SERVER_PORT}b$").unwrap_err(), "");
        assert_eq!(template("a$remote_addr-${SERVER_PORT}b").unwrap(), [Piece::Text("a".into()), Piece::Var("remote_addr".into()), Piece::Text("-".into()), Piece::Var("server_port".into()), Piece::Text("b".into())]);
        assert_eq!(template("$hostname").unwrap_err(), "hostname");
        assert_eq!(template("plain").unwrap(), [Piece::Text("plain".into())]);
    }

    #[test]
    fn a_unix_client_is_answered_with_the_proxied_address_when_trusted() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let dir = std::env::temp_dir().join(format!("twinx-stream-unix-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("s.sock");
            let addr = crate::unix::addr(&path);
            let listener = crate::unix::bind(&path, 16).unwrap();
            let answer = |trusted: bool| {
                let ret = Some(template("$remote_addr:$proxy_protocol_addr:$realip_remote_addr:$server_port").unwrap());
                let real_ip_from = if trusted { crate::geo::net("100::").into_iter().collect() } else { Vec::new() };
                Arc::new(Server { listen: vec![addr], proxy_protocol_listen: vec![addr], ret, real_ip_from, ..Server::default() })
            };
            for (trusted, expected) in [(false, "unix::10.0.0.1:unix::"), (true, "10.0.0.1:10.0.0.1:unix::")] {
                let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
                let (accepted, peer) = crate::unix::accept(&listener).unwrap();
                accepted.set_nonblocking(true).unwrap();
                tokio::task::spawn_local(serve(answer(trusted), TcpStream::from_std(accepted).unwrap(), (addr, peer, addr)));
                client.write_all(b"PROXY TCP4 10.0.0.1 10.0.0.2 1 2\r\n").await.unwrap();
                let mut got = String::new();
                client.read_to_string(&mut got).await.unwrap();
                assert_eq!(got, expected);
            }
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn a_connection_is_passed_to_a_unix_socket_with_an_unknown_proxy_protocol_header() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let dir = std::env::temp_dir().join(format!("twinx-stream-pass-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("up.sock");
            let backend = tokio::net::UnixListener::bind(&path).unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = front.local_addr().unwrap();
            let server = Arc::new(Server { listen: vec![local], pass: Some(crate::unix::addr(&path)), proxy_protocol: true, ..Server::default() });
            let mut client = TcpStream::connect(local).await.unwrap();
            let (accepted, peer) = front.accept().await.unwrap();
            tokio::task::spawn_local(serve(server, accepted, (local, peer, local)));
            let (mut theirs, _) = backend.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let head = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\nping", peer.port(), local.port());
            let mut got = vec![0; head.len()];
            theirs.read_exact(&mut got).await.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), head);
            assert_eq!(crate::proxy_protocol::header(crate::unix::PEER, local), b"PROXY UNKNOWN\r\n");
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn a_silent_connection_is_closed_after_the_timeout() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (client, mut ours) = tokio::io::duplex(64);
            let (up, _theirs) = tokio::io::duplex(64);
            relay(client, up, Duration::from_millis(50)).await;
            let mut rest = Vec::new();
            ours.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        });
    }
}
