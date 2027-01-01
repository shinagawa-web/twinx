#![allow(deprecated)]

use std::future::{Future, poll_fn};
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quic_drive::{
    BATCH_SIZE, Clock, EcnCodepoint, EndpointConfig, Readiness, RecvMeta, ServerConfig, Socket, Transmit, Udp, VarInt, serve,
};
use quinn_proto::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::unix::AsyncFd;
use tokio::time::Sleep;

const LIMIT: Duration = Duration::from_secs(20);

struct Ready(AsyncFd<UdpSocket>);

impl Readiness for Ready {
    fn socket(&self) -> &UdpSocket {
        self.0.get_ref()
    }

    fn poll_read(&mut self, cx: &mut Context, op: &mut dyn FnMut(&UdpSocket) -> io::Result<usize>) -> Poll<io::Result<usize>> {
        loop {
            if let Ok(done) = ready!(self.0.poll_read_ready(cx))?.try_io(|fd| op(fd.get_ref())) {
                return Poll::Ready(done);
            }
        }
    }

    fn poll_write(&mut self, cx: &mut Context, op: &mut dyn FnMut(&UdpSocket) -> io::Result<()>) -> Poll<io::Result<()>> {
        loop {
            if let Ok(done) = ready!(self.0.poll_write_ready(cx))?.try_io(|fd| op(fd.get_ref())) {
                return Poll::Ready(done);
            }
        }
    }
}

struct Timer(Pin<Box<Sleep>>);

impl Clock for Timer {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn poll_until(&mut self, at: Option<Instant>, cx: &mut Context) -> Poll<()> {
        let Some(at) = at else { return Poll::Pending };
        self.0.as_mut().reset(at.into());
        self.0.as_mut().poll(cx)
    }
}

fn udp(gso: bool) -> Udp<Ready> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    Udp::new(Ready(AsyncFd::new(socket).unwrap()), gso).unwrap()
}

fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let set = tokio::task::LocalSet::new();
    runtime.block_on(set.run_until(async { tokio::time::timeout(LIMIT, test).await.expect("the test takes too long") }));
}

fn cert() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(include_bytes!("cert.pem")).unwrap()
}

fn server_config() -> ServerConfig {
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("key.pem")).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert()], key)
        .unwrap();
    ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()))
}

fn client() -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert()).unwrap();
    let mut client = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
    client
}

fn one_megabyte_arrives_whole(gso: bool) {
    run(async move {
        let body: Bytes = (0..1u32 << 18).flat_map(|i| i.wrapping_mul(0x9e37_79b9).to_le_bytes()).collect();
        let socket = udp(gso);
        let addr = socket.local_addr().unwrap();
        let clock = Timer(Box::pin(tokio::time::sleep(Duration::ZERO)));
        let (endpoint, driver) = serve(EndpointConfig::default(), server_config(), socket, clock);
        let driver = tokio::task::spawn_local(driver);
        let sent = body.clone();
        tokio::task::spawn_local(async move {
            let conn = endpoint.accept().await.unwrap().accept().unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let request = recv.read_chunk(usize::MAX, true).await.unwrap().unwrap();
            assert_eq!(&request.bytes[..], b"1 MB");
            send.write_chunk(sent).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });
        let client = client();
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"1 MB").await.unwrap();
        send.finish().unwrap();
        let got = recv.read_to_end(2 << 20).await.unwrap();
        assert!(got == body, "{} bytes arrived", got.len());
        conn.close(VarInt::from_u32(0), b"");
        client.wait_idle().await;
        driver.await.unwrap().unwrap();
    });
}

#[test]
fn one_megabyte_arrives_whole_with_gso() {
    one_megabyte_arrives_whole(true);
}

#[test]
fn one_megabyte_arrives_whole_without_gso() {
    one_megabyte_arrives_whole(false);
}

async fn receive(socket: &mut Udp<Ready>, want: usize) -> (Vec<u8>, Vec<RecvMeta>) {
    let mut data = vec![vec![0; 1 << 16]; BATCH_SIZE];
    let (mut got, mut metas) = (Vec::new(), Vec::new());
    while got.len() < want {
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        let n = {
            let mut bufs: Vec<_> = data.iter_mut().map(|d| IoSliceMut::new(d)).collect();
            poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)).await.unwrap()
        };
        for (meta, data) in meta[..n].iter().zip(&data) {
            got.extend_from_slice(&data[..meta.len]);
            metas.push(*meta);
        }
    }
    (got, metas)
}

#[test]
fn a_batch_keeps_its_datagrams_its_ecn_and_its_addresses() {
    run(async {
        let (mut from, mut to) = (udp(true), udp(true));
        let segments = from.segments().min(10);
        let contents: Vec<u8> = (0..segments * 1200).map(|i| (i / 1200) as u8).collect();
        let sender: SocketAddr = from.local_addr().unwrap();
        for ecn in [None, Some(EcnCodepoint::Ect0), Some(EcnCodepoint::Ect1), Some(EcnCodepoint::Ce)] {
            let batch = Transmit {
                destination: to.local_addr().unwrap(),
                ecn,
                contents: &contents,
                segment_size: (segments > 1).then_some(1200),
                src_ip: None,
            };
            poll_fn(|cx| from.poll_send(cx, &batch)).await.unwrap();
            let (got, metas) = receive(&mut to, contents.len()).await;
            assert!(got == contents);
            for meta in metas {
                assert_eq!((meta.stride, meta.ecn, meta.addr), (1200, ecn, sender));
                assert_eq!(meta.dst_ip, Some(Ipv4Addr::LOCALHOST.into()));
            }
        }
    });
}

#[test]
fn gso_off_leaves_one_segment_for_a_send() {
    run(async {
        assert_eq!(udp(false).segments(), 1);
        #[cfg(target_os = "linux")]
        assert!(udp(true).segments() > 1);
    });
}
