use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const BUFFER: usize = 16384;

#[derive(Debug, Clone)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    pub pass: Option<SocketAddr>,
    pub proxy_protocol: bool,
    pub connect_timeout: Duration,
    pub timeout: Duration,
}

impl Default for Server {
    fn default() -> Server {
        Server { listen: Vec::new(), pass: None, proxy_protocol: false, connect_timeout: Duration::from_secs(60), timeout: Duration::from_secs(600) }
    }
}

pub async fn serve(server: Arc<Server>, client: TcpStream, (peer, local): (SocketAddr, SocketAddr)) {
    let Some(pass) = server.pass else { return };
    let Ok(Ok(mut up)) = tokio::time::timeout(server.connect_timeout, TcpStream::connect(pass)).await else { return };
    let _ = up.set_nodelay(true);
    let _ = client.set_nodelay(true);
    if server.proxy_protocol && up.write_all(&crate::proxy_protocol::header(peer, local)).await.is_err() { return }
    relay(client, up, server.timeout).await;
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
            tokio::task::spawn_local(serve(server, accepted, (peer, local)));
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
