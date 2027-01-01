use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

type Failure = Box<dyn std::error::Error + Send + Sync>;

const ROUNDS: usize = 3;
const AT_ONCE: usize = 4;

fn varint(buf: &mut &[u8]) -> Option<usize> {
    let first = *buf.first()?;
    let bytes = buf.split_off(..1 << (first >> 6))?;
    Some(bytes[1..].iter().fold(usize::from(first & 0x3f), |v, &b| v << 8 | usize::from(b)))
}

fn split(mut answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    let (mut status, mut body) = (None, Vec::new());
    while !answer.is_empty() {
        let (kind, len) = (varint(&mut answer)?, varint(&mut answer)?);
        let payload = answer.split_off(..len)?;
        match (kind, payload) {
            (1, [0, 0, 0xd9, ..]) => status = Some(200),
            (1, [0, 0, 0xdb, ..]) => status = Some(404),
            (0, _) if status.is_some() => body.extend_from_slice(payload),
            _ => return None,
        }
    }
    Some((status?, body))
}

async fn get(conn: Connection, path: &str) -> Result<(u16, Vec<u8>), Failure> {
    let mut fields = vec![0, 0, 0xd1, 0xd7, 0x50, 9];
    fields.extend(b"localhost");
    fields.extend([0x51, path.len() as u8]);
    fields.extend(path.as_bytes());
    let mut request = vec![1, fields.len() as u8];
    request.extend(fields);
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(&request).await?;
    send.finish()?;
    let answer = recv.read_to_end(4 << 20).await?;
    split(&answer).ok_or_else(|| format!("{path}: an answer that cannot be read").into())
}

async fn check(port: u16, cert: &str, root: &str) -> Result<(), Failure> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(cert)?)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = Endpoint::client((Ipv4Addr::LOCALHOST, 0).into())?;
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?)));
    let conn = endpoint.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)), "localhost")?.await?;
    let mut control = conn.open_uni().await?;
    control.write_all(&[0, 4, 0]).await?;
    let loads = [
        ("/static/1m.bin", 200, Some(std::fs::read(format!("{root}/static/1m.bin"))?)),
        ("/static/4k.bin", 200, Some(std::fs::read(format!("{root}/static/4k.bin"))?)),
        ("/return", 200, Some(b"ok\n".to_vec())),
        ("/missing", 404, None),
    ];
    for (path, status, body) in loads {
        let mut size = 0;
        for _ in 0..ROUNDS {
            let asked: Vec<_> = (0..AT_ONCE).map(|_| tokio::spawn(get(conn.clone(), path))).collect();
            for answer in asked {
                let (got, data) = answer.await??;
                if got != status || body.as_ref().is_some_and(|b| *b != data) {
                    return Err(format!("{path}: status {got} and {} bytes, which is not the answer", data.len()).into());
                }
                size = data.len();
            }
        }
        println!("{path}: {} answers right, status {status}, {size} bytes", ROUNDS * AT_ONCE);
    }
    conn.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let mut args = std::env::args().skip(1);
    let (Some(port), Some(cert), Some(root)) = (args.next(), args.next(), args.next()) else {
        return Err("usage: check PORT CERT ROOT".into());
    };
    tokio::time::timeout(Duration::from_secs(20), check(port.parse()?, &cert, &root)).await?
}
