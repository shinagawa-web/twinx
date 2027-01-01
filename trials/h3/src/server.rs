use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::net::{SocketAddrV4, TcpListener, UdpSocket};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Endpoint, EndpointConfig, Incoming, RecvStream, SendStream, ServerConfig, TransportConfig, VarInt};
use quinn_proto::RandomConnectionIdGenerator;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::answer::{Answers, Source, What};
use crate::request::{self, Parsed};
use crate::runtime::{self, Passes, begin, spawn_local};

const ID: usize = 8;
const STREAM_WINDOW: u32 = 64 << 10;
const BIDI_STREAMS: u32 = 128;
const UNI_STREAMS: u32 = 3;
const IDLE_MS: u32 = 75_000;

#[derive(Default)]
struct Scratch {
    name: Vec<u8>,
    value: Vec<u8>,
}

struct Shared {
    answers: RefCell<Answers>,
    scratch: RefCell<Scratch>,
}

fn second() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl Shared {
    fn parse(&self, buf: &[u8]) -> Parsed {
        let scratch = &mut *self.scratch.borrow_mut();
        request::parse(buf, &mut scratch.name, &mut scratch.value)
    }

    fn answer(&self, what: What, head_only: bool) -> (Bytes, Source) {
        let mut answers = self.answers.borrow_mut();
        answers.renew(second());
        answers.source(what, head_only)
    }
}

async fn read(recv: &mut RecvStream, shared: &Shared) -> Option<(Bytes, Source)> {
    let mut kept = Vec::new();
    loop {
        let chunk = recv.read_chunk(usize::MAX, true).await.ok()??;
        let parsed = if kept.is_empty() {
            shared.parse(&chunk.bytes)
        } else {
            kept.extend_from_slice(&chunk.bytes);
            shared.parse(&kept)
        };
        match parsed {
            Parsed::Short if kept.is_empty() => kept.extend_from_slice(&chunk.bytes),
            Parsed::Short => {}
            Parsed::Bad => return None,
            Parsed::Request(r) => return Some(shared.answer(r.what, r.head_only)),
        }
    }
}

async fn drain(recv: &mut RecvStream) {
    while let Ok(Some(_)) = recv.read_chunk(usize::MAX, true).await {}
}

async fn request(mut send: SendStream, mut recv: RecvStream, shared: Rc<Shared>) {
    match read(&mut recv, &shared).await {
        Some((head, mut source)) => {
            let mut next = Some(head);
            while let Some(chunk) = next {
                if send.write_chunk(chunk).await.is_err() {
                    return;
                }
                next = source.next();
            }
            let _ = send.finish();
        }
        None => {
            let _ = send.reset(VarInt::from_u32(0x10e));
        }
    }
    drain(&mut recv).await;
}

async fn connection(incoming: Incoming, shared: Rc<Shared>) {
    let Ok(connecting) = incoming.accept() else { return };
    let Ok(conn) = connecting.await else { return };
    let Ok(mut control) = conn.open_uni().await else { return };
    if control.write_all(&[0, 4, 4, 1, 0, 7, 0]).await.is_err() {
        return;
    }
    spawn_local(unidirectional(conn.clone()));
    while let Ok((send, recv)) = conn.accept_bi().await {
        begin(Box::pin(request(send, recv, shared.clone()))).await;
    }
}

async fn unidirectional(conn: Connection) {
    while let Ok(mut recv) = conn.accept_uni().await {
        spawn_local(async move { drain(&mut recv).await });
    }
}

async fn accept(endpoint: Endpoint, shared: Rc<Shared>) {
    while let Some(incoming) = endpoint.accept().await {
        spawn_local(connection(incoming, shared.clone()));
    }
}

type Failure = Box<dyn std::error::Error + Send + Sync>;

fn config(cert: &str, key: &str) -> Result<ServerConfig, Failure> {
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(VarInt::from_u32(IDLE_MS).into()));
    transport.receive_window(VarInt::MAX);
    transport.stream_receive_window(VarInt::from_u32(STREAM_WINDOW));
    transport.stream_send_window(STREAM_WINDOW.into());
    transport.max_concurrent_bidi_streams(VarInt::from_u32(BIDI_STREAMS));
    transport.max_concurrent_uni_streams(VarInt::from_u32(UNI_STREAMS));
    let mut server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(Arc::new(transport));
    Ok(server)
}

async fn listen(addr: SocketAddrV4, server: ServerConfig, root: String) -> io::Result<()> {
    let udp = UdpSocket::bind(addr)?;
    udp.set_nonblocking(true)?;
    let tcp = TcpListener::bind(addr)?;
    tcp.set_nonblocking(true)?;
    let tcp = tokio::net::TcpListener::from_std(tcp)?;
    let mut ends = EndpointConfig::default();
    ends.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(ID)));
    ends.max_udp_payload_size(65527).map_err(io::Error::other)?;
    let endpoint = Endpoint::new_with_abstract_socket(ends, Some(server), runtime::wrap(udp)?, Arc::new(Passes))?;
    let shared = Shared { answers: RefCell::new(Answers::new(second(), &root)?), scratch: RefCell::default() };
    spawn_local(accept(endpoint, Rc::new(shared)));
    loop {
        let _ = tcp.accept().await;
    }
}

fn block_on<F: Future>(fut: F) -> io::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let set = tokio::task::LocalSet::new();
    Ok(runtime.block_on(set.run_until(fut)))
}

pub fn serve(addr: SocketAddrV4, cert: &str, key: &str, root: String) -> io::Result<()> {
    let server = config(cert, key).map_err(io::Error::other)?;
    block_on(listen(addr, server, root))?
}
