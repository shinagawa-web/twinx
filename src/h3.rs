use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use quinn::{Connection, RecvStream, Runtime, SendStream};
use tokio::sync::{Notify, mpsc};
use twinx_engine::by_name::ByName;

use crate::conf::Config;
use crate::h2::{Block, Ended, Part, unhuffman, write_integer, write_prefixed};
use crate::http::{Busy, Origin};

const DATA: u64 = 0;
const HEADERS: u64 = 1;
const PRIORITY: u64 = 2;
const CANCEL_PUSH: u64 = 3;
const SETTINGS: u64 = 4;
const PUSH_PROMISE: u64 = 5;
const PING: u64 = 6;
const GOAWAY: u64 = 7;
const WINDOW_UPDATE: u64 = 8;
const CONTINUATION: u64 = 9;
const MAX_PUSH_ID: u64 = 13;
const CONTROL: u8 = 0;
const ENCODER: u64 = 2;
const DECODER: u8 = 3;
const NO_ERROR: u32 = 0x100;
const REUSED: &[u8] = b"graceful shutdown";
const GENERAL_PROTOCOL_ERROR: u32 = 0x101;
const INTERNAL_ERROR: u32 = 0x102;
const STREAM_CREATION_ERROR: u32 = 0x103;
const CLOSED_CRITICAL_STREAM: u32 = 0x104;
const FRAME_UNEXPECTED: u32 = 0x105;
const EXCESSIVE_LOAD: u32 = 0x107;
const UNPAID_ALLOWANCE: u64 = 1 << 20;
const TOO_MANY: &[u8] = b"too many requests per connection";
const ID_ERROR: u32 = 0x108;
const SETTINGS_ERROR: u32 = 0x109;
const MISSING_SETTINGS: u32 = 0x10a;
const REQUEST_REJECTED: u32 = 0x10b;
const DECOMPRESSION_FAILED: u32 = 0x200;
const ENCODER_STREAM_ERROR: u32 = 0x201;
const MAX_TABLE_CAPACITY: usize = 4096;

static SOCKETS: Mutex<Vec<(UdpSocket, SocketAddr)>> = Mutex::new(Vec::new());
static HOST_KEY: Mutex<[u8; 32]> = Mutex::new([0; 32]);

static STATIC: [(&str, &str); 99] = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"),
    ("cookie", ""), ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""),
    ("last-modified", ""), ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""),
    (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"), (":method", "OPTIONS"),
    (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"), (":status", "103"),
    (":status", "200"), (":status", "304"), (":status", "404"), (":status", "503"), ("accept", "*/*"),
    ("accept", "application/dns-message"), ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"), ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"), ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"), ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"), ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"), ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"), ("content-type", "image/gif"), ("content-type", "image/jpeg"),
    ("content-type", "image/png"), ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"), ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"), ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"), ("vary", "accept-encoding"), ("vary", "origin"),
    ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"),
    (":status", "206"), (":status", "302"), (":status", "400"), (":status", "403"), (":status", "421"),
    (":status", "425"), (":status", "500"), ("accept-language", ""), ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"), ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"), ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"), ("access-control-request-method", "post"), ("alt-svc", "clear"),
    ("authorization", ""), ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""), ("origin", ""), ("purpose", "prefetch"),
    ("server", ""), ("timing-allow-origin", "*"), ("upgrade-insecure-requests", "1"), ("user-agent", ""),
    ("x-forwarded-for", ""), ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
];

pub fn inherit(list: &[(UdpSocket, SocketAddr)]) {
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    sockets.extend(list.iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))));
}

pub fn swap(list: Vec<(UdpSocket, SocketAddr)>) -> Vec<(UdpSocket, SocketAddr)> {
    std::mem::replace(&mut *SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner), list)
}

pub fn copies() -> Vec<(UdpSocket, SocketAddr)> {
    SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))).collect()
}

pub fn sockets() -> Vec<(std::os::fd::RawFd, SocketAddr)> {
    SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|s| (std::os::fd::AsRawFd::as_raw_fd(&s.0), s.1)).collect()
}

pub fn bind(config: &Config) -> Result<(), String> {
    let mut key = [0; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut key).map_err(|_| "RAND_bytes() failed".to_string())?;
    *HOST_KEY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let fresh = crate::bpf::grouped();
    let bound = open(config, &sockets, &fresh)?;
    *sockets = bound;
    Ok(())
}

fn addresses(config: &Config) -> Vec<SocketAddr> {
    crate::http::distinct(config.servers.iter().flat_map(|s| &s.sockets).filter(|a| a.1).map(|a| a.0))
}

fn ipv6only(config: &Config, addr: SocketAddr) -> bool {
    !config.servers.iter().any(|s| s.ipv6only_off.contains(&(addr, true)))
}

pub fn test(config: &Config) -> Result<(), String> {
    addresses(config).into_iter().try_for_each(|addr| crate::http::try_bind(addr, socket2::Type::DGRAM, ipv6only(config, addr), false))
}

fn open(config: &Config, kept: &[(UdpSocket, SocketAddr)], fresh: &[SocketAddr]) -> Result<Vec<(UdpSocket, SocketAddr)>, String> {
    let addrs = addresses(config);
    let reused: HashSet<SocketAddr> = config.servers.iter().flat_map(|s| &s.reuseport).filter(|r| r.1).map(|r| r.0).collect();
    let reuseport = |addr: SocketAddr| reused.contains(&addr);
    let sizes = crate::http::first(config.servers.iter().flat_map(|s| &s.buffers).filter(|b| b.1.0));
    let buffers = |addr: SocketAddr| sizes.get(&addr).map(|b| b.1).unwrap_or_default();
    let clones = |addr: SocketAddr| if reuseport(addr) && config.master_process { config.workers.max(1) } else { 1 };
    let get = |addr: SocketAddr, n: usize| kept.iter().filter(|o| o.1 == addr && !fresh.contains(&addr)).nth(n).map_or_else(|| udp(addr, reuseport(addr), ipv6only(config, addr), buffers(addr)), |o| -> std::io::Result<UdpSocket> {
        if reuseport(addr) { socket2::SockRef::from(&o.0).set_reuse_port(true)? }
        resize(&socket2::SockRef::from(&o.0), buffers(addr))?;
        o.0.try_clone()
    });
    addrs.into_iter().flat_map(|addr| (0..clones(addr)).map(move |n| (addr, n))).map(|(addr, n)| get(addr, n).map(|s| (s, addr)).map_err(|e| format!("bind() to {addr} failed {}", crate::http::os_error(&e)))).collect()
}

fn own(sockets: &[(UdpSocket, SocketAddr)], worker: usize) -> Vec<(UdpSocket, SocketAddr)> {
    let places = crate::http::places(sockets.iter().map(|s| s.1));
    sockets.iter().enumerate().filter(|(i, (_, addr))| {
        let clones = &places[addr];
        clones.len() == 1 || clones.get(worker % clones.len()) == Some(i)
    }).filter_map(|(_, (s, a))| Some((s.try_clone().ok()?, *a))).collect()
}

fn resize(socket: &socket2::Socket, [rcvbuf, sndbuf]: [Option<usize>; 2]) -> std::io::Result<()> {
    if let Some(n) = rcvbuf { socket.set_recv_buffer_size(n)?; }
    if let Some(n) = sndbuf { socket.set_send_buffer_size(n)?; }
    Ok(())
}

fn udp(addr: SocketAddr, reuseport: bool, ipv6only: bool, buffers: [Option<usize>; 2]) -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    if reuseport { socket.set_reuse_port(true)?; }
    if addr.is_ipv6() { socket.set_only_v6(ipv6only)?; }
    socket.bind(&addr.into())?;
    resize(&socket, buffers)?;
    Ok(socket.into())
}

pub fn serve(config: &Arc<Config>, worker: usize) {
    let sockets = own(&SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner), worker);
    for (socket, addr) in sockets {
        let endpoint = match endpoint(config, socket, addr) {
            Ok(endpoint) => endpoint,
            Err(e) => { error(&crate::http::default_of(config, addr, true).level.error_log, &format!("no QUIC endpoint for {addr}: {e}")); continue }
        };
        crate::clock::spawn_local(accept(config.clone(), endpoint, addr));
    }
}

fn endpoint(config: &Arc<Config>, socket: UdpSocket, addr: SocketAddr) -> Result<quinn::Endpoint, String> {
    let default_server = crate::http::default_of(config, addr, true);
    let tls_of = |s: &crate::conf::Server| s.tls.as_ref().map(|t| (t.quic(alpn(&s.level)), t.named().map(|n| Arc::new(Loads(n.clone(), s.level.error_log.clone())))));
    let tls = tls_of(default_server).or_else(|| config.servers.iter().filter(|s| s.sockets.contains(&(addr, true))).find_map(tls_of)).ok_or("no certificate")?;
    let quic = |(tls, loads): (rustls::ServerConfig, Option<Arc<Loads>>)| {
        let tls = Arc::new(tls);
        let initial = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().and_then(|s| s.quic_suite()).ok_or("no cipher suite for the first packets")?;
        Ok::<Quic, String>((Arc::new(quinn::crypto::rustls::QuicServerConfig::with_initial(tls.clone(), initial).map_err(|e| e.to_string())?), tls.max_early_data_size > 0, tls, loads))
    };
    let default = quic(tls)?;
    let choice = |s: &crate::conf::Server| Choice { names: s.names.clone(), reject: s.level.ssl_reject_handshake, quic: tls_of(s).and_then(|tls| quic(tls).ok()) };
    let servers: Vec<Choice> = config.servers.iter().filter(|s| s.sockets.contains(&(addr, true))).map(choice).collect();
    let level = &default_server.level;
    let id_limit = level.quic_active_connection_id_limit.min(5);
    let crypto = Crypto { default, by_name: by_name(&servers), servers, fallback: Some(choice(default_server)), id_limit };
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = transport(level.http3_stream_buffer_size, level.keepalive_timeout);
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(level.http3_max_concurrent_streams).unwrap_or(quinn::VarInt::MAX));
    server.transport_config(Arc::new(transport));
    let random = *HOST_KEY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let (reset, token) = host_keys(level.quic_host_key.as_deref().and_then(std::sync::OnceLock::get).map_or(&random[..], |k| &k[..]));
    server.retry_token_lifetime(RETRY_TOKEN_LIFETIME).validation_token_config(new_token(level.quic_retry)).token_key(token);
    let failed = |e: std::io::Error| crate::http::os_error(&e).to_string();
    socket.set_nonblocking(true).map_err(failed)?;
    let ids = ServerIds { fd: std::os::fd::AsRawFd::as_raw_fd(&socket), logs: level.error_log.clone() };
    let socket = segmenting(quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket).map_err(failed)?, level.quic_gso);
    let mut ends = quinn::EndpointConfig::new(reset);
    ends.cid_generator(move || Box::new(ids.clone()));
    quinn::Endpoint::new_with_abstract_socket(ends, Some(server), socket, Arc::new(Passes)).map_err(failed)
}

const SERVER_CID_LEN: usize = 20;

#[derive(Clone)]
struct ServerIds {
    fd: std::os::fd::RawFd,
    logs: Vec<(Arc<crate::log::Log>, usize)>,
}

fn error(logs: &[(Arc<crate::log::Log>, usize)], msg: &str) {
    let least = crate::conf::LEVELS.iter().position(|l| *l == "error");
    let line = format!("{} [error] {}#0: {msg}\n", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id());
    logs.iter().filter(|l| least >= Some(l.1)).for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

#[cfg(target_os = "linux")]
fn socket_key(fd: std::os::fd::RawFd) -> Option<Result<u64, String>> {
    Some(crate::bpf::socket_cookie(fd).map_err(|e| format!("quic getsockopt(SO_COOKIE) failed {}", crate::http::os_error(&e))))
}

#[cfg(not(target_os = "linux"))]
fn socket_key(_: std::os::fd::RawFd) -> Option<Result<u64, String>> {
    None
}

impl quinn_proto::ConnectionIdGenerator for ServerIds {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        let mut id = [0; SERVER_CID_LEN];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id);
        match socket_key(self.fd) {
            Some(Ok(key)) => id[..8].copy_from_slice(&key.to_be_bytes()),
            Some(Err(msg)) => { error(&self.logs, &msg); error(&self.logs, "quic bpf failed to generate socket key") }
            None => {}
        }
        quinn_proto::ConnectionId::new(&id)
    }

    fn cid_len(&self) -> usize {
        SERVER_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

fn segmenting(socket: Arc<dyn quinn::AsyncUdpSocket>, gso: bool) -> Arc<dyn quinn::AsyncUdpSocket> {
    if gso { socket } else { Arc::new(NoGso(socket)) }
}

#[derive(Debug)]
struct NoGso(Arc<dyn quinn::AsyncUdpSocket>);

impl quinn::AsyncUdpSocket for NoGso {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(&self, cx: &mut std::task::Context, bufs: &mut [std::io::IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> std::task::Poll<std::io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

fn host_keys(host_key: &[u8]) -> (Arc<ring::hmac::Key>, Arc<ring::hkdf::Prk>) {
    let derive = |label: &[u8]| ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, label).extract(host_key);
    let mut reset = [0; 32];
    derive(b"stateless_reset_key").expand(&[], ring::hkdf::HKDF_SHA256).and_then(|okm| okm.fill(&mut reset)).unwrap_or_else(|_| unreachable!("32 bytes fit SHA-256"));
    (Arc::new(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &reset)), Arc::new(derive(b"av_token_key")))
}

const RETRY_TOKEN_LIFETIME: std::time::Duration = std::time::Duration::new(3, 999_999_999);

fn new_token(retry: bool) -> quinn_proto::ValidationTokenConfig {
    let mut tokens = quinn_proto::ValidationTokenConfig::default();
    tokens.lifetime(std::time::Duration::from_secs(600)).sent(retry.into()).log(Arc::new(Reusable));
    tokens
}

struct Reusable;

impl quinn_proto::TokenLog for Reusable {
    fn check_and_insert(&self, _: u128, _: std::time::SystemTime, _: std::time::Duration) -> Result<(), quinn_proto::TokenReuseError> {
        Ok(())
    }
}

fn session(quic: &Quic, version: u32, params: &quinn_proto::transport_parameters::TransportParameters, id_limit: u64) -> Box<dyn quinn::crypto::Session> {
    let mut written = Vec::new();
    params.write(&mut written);
    let quic_version = match version {
        0xff00_001d..=0xff00_0020 => rustls::quic::Version::V1Draft,
        _ => rustls::quic::Version::V1,
    };
    match rustls::quic::ServerConnection::new(quic.2.clone(), quic_version, with_parameter(&written, 0x0e, id_limit)) {
        Ok(tls) => Box::new(Tls { tls: rustls::quic::Connection::Server(tls), version, initial: quic.0.clone(), next: None, got_handshake_data: false }),
        Err(e) => Box::new(Refused { version, initial: quic.0.clone(), reason: e.to_string() }),
    }
}

struct Refused { version: u32, initial: Arc<quinn::crypto::rustls::QuicServerConfig>, reason: String }

impl quinn::crypto::Session for Refused {
    fn initial_keys(&self, dst_cid: &quinn::ConnectionId, _: quinn::Side) -> quinn::crypto::Keys {
        quinn::crypto::ServerConfig::initial_keys(&*self.initial, self.version, dst_cid).unwrap_or_else(|_| unreachable!("the version was accepted"))
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn quinn::crypto::HeaderKey>, Box<dyn quinn::crypto::PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        true
    }

    fn read_handshake(&mut self, _: &[u8], _: quinn_proto::SpaceId) -> Result<bool, quinn_proto::TransportError> {
        Err(quinn_proto::TransportError { code: quinn_proto::TransportErrorCode::crypto(0x46), frame: None, reason: self.reason.clone() })
    }

    fn transport_parameters(&self) -> Result<Option<quinn_proto::transport_parameters::TransportParameters>, quinn_proto::TransportError> {
        Ok(None)
    }

    fn write_handshake(&mut self, _: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        None
    }

    fn next_1rtt_keys(&mut self) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        None
    }

    fn is_valid_retry(&self, _: &quinn::ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    fn export_keying_material(&self, _: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), quinn::crypto::ExportKeyingMaterialError> {
        Err(quinn::crypto::ExportKeyingMaterialError)
    }
}

fn with_parameter(params: &[u8], id: u64, value: u64) -> Vec<u8> {
    let (mut out, mut at) = (Vec::new(), 0);
    while at < params.len() {
        let start = at;
        let (Some(this), Some(len)) = (read_varint(params, &mut at), read_varint(params, &mut at)) else { break };
        at = at.saturating_add(len as usize).min(params.len());
        if this != id { out.extend_from_slice(&params[start..at]); }
    }
    let mut encoded = Vec::new();
    varint(&mut encoded, value);
    varint(&mut out, id);
    varint(&mut out, encoded.len() as u64);
    out.extend_from_slice(&encoded);
    out
}

struct Tls {
    tls: rustls::quic::Connection,
    version: u32,
    initial: Arc<quinn::crypto::rustls::QuicServerConfig>,
    next: Option<rustls::quic::Secrets>,
    got_handshake_data: bool,
}

impl Tls {
    fn server_name(&self) -> Option<&str> {
        match &self.tls { rustls::quic::Connection::Server(tls) => tls.server_name(), rustls::quic::Connection::Client(_) => None }
    }
}

fn keys(keys: rustls::quic::Keys) -> quinn::crypto::Keys {
    quinn::crypto::Keys {
        header: quinn::crypto::KeyPair { local: Box::new(keys.local.header), remote: Box::new(keys.remote.header) },
        packet: quinn::crypto::KeyPair { local: Box::new(keys.local.packet), remote: Box::new(keys.remote.packet) },
    }
}

impl quinn::crypto::Session for Tls {
    fn initial_keys(&self, dst_cid: &quinn::ConnectionId, _: quinn::Side) -> quinn::crypto::Keys {
        quinn::crypto::ServerConfig::initial_keys(&*self.initial, self.version, dst_cid).unwrap_or_else(|_| unreachable!("the version was accepted"))
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        if !self.got_handshake_data { return None }
        let data = quinn::crypto::rustls::HandshakeData { protocol: self.tls.alpn_protocol().map(<[u8]>::to_vec), server_name: self.server_name().map(String::from) };
        let group = self.tls.negotiated_key_exchange_group().map(|g| u16::from(g.name()));
        Some(Box::new((data, group)))
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> = self.tls.peer_certificates()?.iter().map(|c| c.clone().into_owned()).collect();
        Some(Box::new(certs))
    }

    fn early_crypto(&self) -> Option<(Box<dyn quinn::crypto::HeaderKey>, Box<dyn quinn::crypto::PacketKey>)> {
        let keys = self.tls.zero_rtt_keys()?;
        Some((Box::new(keys.header), Box::new(keys.packet)))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8], space: quinn_proto::SpaceId) -> Result<bool, quinn_proto::TransportError> {
        let space = match space {
            quinn_proto::SpaceId::Initial => rustls::quic::Space::Initial,
            quinn_proto::SpaceId::Handshake => rustls::quic::Space::Handshake,
            quinn_proto::SpaceId::Data => rustls::quic::Space::ApplicationData,
        };
        self.tls.read_hs_in_space(buf, space).map_err(|e| match self.tls.alert() {
            Some(alert) => quinn_proto::TransportError { code: quinn_proto::TransportErrorCode::crypto(alert.into()), frame: None, reason: e.to_string() },
            None => quinn_proto::TransportError { code: quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION, frame: None, reason: format!("TLS error: {e}") },
        })?;
        if !self.got_handshake_data && (self.tls.alpn_protocol().is_some() || self.server_name().is_some() || !self.tls.is_handshaking()) {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<quinn_proto::transport_parameters::TransportParameters>, quinn_proto::TransportError> {
        let Some(mut buf) = self.tls.quic_transport_parameters() else { return Ok(None) };
        quinn_proto::transport_parameters::TransportParameters::read(quinn::Side::Server, &mut buf).map(Some).map_err(Into::into)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        Some(keys(match self.tls.write_hs(buf)? {
            rustls::quic::KeyChange::Handshake { keys } => keys,
            rustls::quic::KeyChange::OneRtt { keys, next } => {
                self.next = Some(next);
                keys
            }
        }))
    }

    fn next_1rtt_keys(&mut self) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        let keys = self.next.as_mut()?.next_packet_keys();
        Some(quinn::crypto::KeyPair { local: Box::new(keys.local), remote: Box::new(keys.remote) })
    }

    fn is_valid_retry(&self, _: &quinn::ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), quinn::crypto::ExportKeyingMaterialError> {
        self.tls.export_keying_material(output, label, Some(context)).map(drop).map_err(|_| quinn::crypto::ExportKeyingMaterialError)
    }
}

#[derive(Debug)]
struct Passes;

impl quinn::Runtime for Passes {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }

    fn spawn(&self, driver: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(OncePerPass { driver, waker: None });
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        quinn::TokioRuntime.now()
    }
}

thread_local! {
    static DRIVING: Cell<*const PassEnd> = const { Cell::new(std::ptr::null()) };
}

struct PassEnd { task: Waker, waiting: AtomicBool }

impl std::task::Wake for PassEnd {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let driving = DRIVING.try_with(Cell::get).unwrap_or(std::ptr::null());
        if !driving.is_null() && driving != Arc::as_ptr(self) {
            self.task.wake_by_ref();
        } else if !self.waiting.swap(true, Ordering::AcqRel) {
            let _ = std::pin::pin!(tokio::task::yield_now()).poll(&mut Context::from_waker(&self.task));
        }
    }
}

struct OncePerPass<F> { driver: F, waker: Option<(Arc<PassEnd>, Waker)> }

impl<F: Future<Output = ()> + Unpin> Future for OncePerPass<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        if this.waker.as_ref().is_none_or(|(end, _)| !end.task.will_wake(cx.waker())) {
            let end = Arc::new(PassEnd { task: cx.waker().clone(), waiting: AtomicBool::new(false) });
            this.waker = Some((end.clone(), Waker::from(end)));
        }
        let Some((end, waker)) = &this.waker else { return Poll::Pending };
        end.waiting.store(false, Ordering::Release);
        let before = DRIVING.replace(Arc::as_ptr(end));
        let polled = Pin::new(&mut this.driver).poll(&mut Context::from_waker(waker));
        DRIVING.set(before);
        polled
    }
}

fn transport(stream_buffer_size: u64, idle: std::time::Duration) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle.try_into().unwrap_or(quinn::VarInt::MAX.into())));
    transport.stream_receive_window(quinn::VarInt::from_u64(stream_buffer_size).unwrap_or(quinn::VarInt::MAX));
    transport.stream_send_window(stream_buffer_size);
    transport.max_concurrent_uni_streams(MAX_UNI_STREAMS.into());
    transport
}

fn alpn(level: &crate::conf::Level) -> Vec<Vec<u8>> {
    [(level.http3, &b"h3"[..]), (level.http3_hq, HQ)].into_iter().filter(|p| p.0).map(|p| p.1.to_vec()).collect()
}

const MAX_UNI_STREAMS: u32 = 3;

const HQ: &[u8] = b"hq-interop";

type Quic = (Arc<quinn::crypto::rustls::QuicServerConfig>, bool, Arc<rustls::ServerConfig>, Option<Arc<Loads>>);

struct Loads(Arc<crate::tls::Named>, Vec<(Arc<crate::log::Log>, usize)>);

struct Choice { names: Vec<crate::conf::ServerName>, reject: bool, quic: Option<Quic> }

fn by_name(servers: &[Choice]) -> ByName {
    ByName::new(servers.iter().enumerate().map(|(i, c)| (i, &c.names[..])))
}

struct Crypto {
    default: Quic,
    servers: Vec<Choice>,
    by_name: ByName,
    fallback: Option<Choice>,
    id_limit: u64,
}

type Client = ((SocketAddr, SocketAddr), SocketAddr, u64);

thread_local! { static ACCEPTING: Cell<Option<Client>> = const { Cell::new(None) } }

impl Crypto {
    fn chosen(&self, hello: &[u8]) -> Result<&Quic, quinn_proto::TransportError> {
        let Some(fallback) = &self.fallback else { return Ok(&self.default) };
        let name = crate::tls::hello_name(hello).as_deref().and_then(twinx_engine::request::valid_host);
        let found = self.by_name.search(|i| &self.servers[i].names, name.as_deref(), &Default::default());
        let found = found.map_err(|failed| quinn_proto::TransportError { code: quinn_proto::TransportErrorCode::crypto(0x50), frame: None, reason: failed.0 })?;
        let server = found.map_or(fallback, |(i, _, _)| &self.servers[i]);
        if server.reject {
            return Err(quinn_proto::TransportError { code: quinn_proto::TransportErrorCode::crypto(0x70), frame: None, reason: "unrecognized name".into() });
        }
        Ok(server.quic.as_ref().unwrap_or(&self.default))
    }

    fn loaded(&self, chosen: &Quic, hello: &[u8], client: Option<Client>) -> Result<Quic, quinn_proto::TransportError> {
        let Some((loads, (addrs, listen, number))) = chosen.3.as_ref().zip(client) else { return Ok(chosen.clone()) };
        match loads.0.load(&chosen.2, addrs, &crate::tls::hello_name(hello).unwrap_or_default()) {
            Some(Ok(tls)) => return Ok((chosen.0.clone(), chosen.1, tls, None)),
            Some(Err(crate::tls::Unloaded::File(e))) => crate::http::log_connection(&loads.1, "error", &format!("{e} while handling frames"), (addrs.0, number), listen),
            Some(Err(crate::tls::Unloaded::OtherKey(e))) => {
                crate::http::log_connection(&loads.1, "error", &format!("{e} while handling frames"), (addrs.0, number), listen);
                crate::http::log_connection(&loads.1, "info", "SSL_do_handshake() failed while SSL handshaking", (addrs.0, number), listen);
            }
            None => {}
        }
        Err(quinn_proto::TransportError { code: quinn_proto::TransportErrorCode::crypto(0x50), frame: None, reason: "certificate not loaded".into() })
    }
}

impl quinn::crypto::ServerConfig for Crypto {
    fn initial_keys(&self, version: u32, dst_cid: &quinn::ConnectionId) -> Result<quinn::crypto::Keys, quinn::crypto::UnsupportedVersion> {
        self.default.0.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &quinn::ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.default.0.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(self: Arc<Self>, version: u32, params: &quinn_proto::transport_parameters::TransportParameters) -> Box<dyn quinn::crypto::Session> {
        let inner = session(&self.default, version, params, self.id_limit);
        Box::new(Tracked { inner, reused: false, early_data: self.default.1, name: None, hello: Some((self.clone(), version, *params, Vec::new(), ACCEPTING.take())), cipher: None, ciphers: Vec::new(), curves: Vec::new(), signed: [None; 2] })
    }
}

struct Handshake { server_name: Option<String>, reused: bool, early: bool, cipher: String, ciphers: String, curve: String, curves: String, sigalgs: [String; 2], alpn: Vec<u8> }

type Hello = (Arc<Crypto>, u32, quinn_proto::transport_parameters::TransportParameters, Vec<u8>, Option<Client>);

struct Tracked { inner: Box<dyn quinn::crypto::Session>, reused: bool, early_data: bool, name: Option<String>, hello: Option<Hello>, cipher: Option<u16>, ciphers: Vec<u16>, curves: Vec<u16>, signed: crate::tls::Signed }

impl quinn::crypto::Session for Tracked {
    fn initial_keys(&self, dst_cid: &quinn::ConnectionId, side: quinn::Side) -> quinn::crypto::Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        let (data, group) = *self.inner.handshake_data()?.downcast::<(quinn::crypto::rustls::HandshakeData, Option<u16>)>().ok()?;
        let names = |ids: &[u16]| ids.iter().map(|&c| crate::tls_names::cipher(c)).collect::<Vec<_>>().join(":");
        let cipher = self.cipher.map(|c| crate::tls_names::cipher(c)).unwrap_or_default();
        let curve = group.map(crate::tls_names::curve).unwrap_or_default();
        let curves = self.curves.iter().map(|&g| crate::tls_names::curve(g)).collect::<Vec<_>>().join(":");
        Some(Box::new(Handshake { server_name: self.name.clone(), reused: self.reused, early: self.early_data, cipher, ciphers: names(&self.ciphers), curve, curves, sigalgs: self.signed.map(crate::tls::sigalg), alpn: data.protocol.unwrap_or_default() }))
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn quinn::crypto::HeaderKey>, Box<dyn quinn::crypto::PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8], space: quinn_proto::SpaceId) -> Result<bool, quinn_proto::TransportError> {
        if let Some((_, _, _, hello, _)) = &mut self.hello {
            hello.extend_from_slice(buf);
            let length = hello.get(1..4).map(|l| usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2]));
            if length.is_none_or(|l| hello.len() < 4 + l) { return Ok(false) }
            let Some((crypto, version, params, hello, client)) = self.hello.take() else { return Ok(false) };
            self.name = crate::tls::hello_name(&hello);
            self.ciphers = crate::tls::hello_ciphers(&hello).unwrap_or_default();
            self.curves = crate::tls::hello_groups(&hello).unwrap_or_default();
            let chosen = crypto.loaded(crypto.chosen(&hello)?, &hello, client)?;
            if !Arc::ptr_eq(&chosen.2, &crypto.default.2) { self.inner = session(&chosen, version, &params, crypto.id_limit); }
            self.early_data = chosen.1;
            return self.read_handshake(&hello, space);
        }
        crate::tls::take_resumed();
        let (read, signed) = crate::tls::with_signed(self.signed, || self.inner.read_handshake(buf, space));
        self.signed = signed;
        self.reused |= crate::tls::take_resumed();
        read
    }

    fn transport_parameters(&self) -> Result<Option<quinn_proto::transport_parameters::TransportParameters>, quinn_proto::TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        let start = buf.len();
        let keys = self.inner.write_handshake(buf);
        if self.cipher.is_none() && buf.get(start) == Some(&2) { self.cipher = crate::tls::hello_ciphers(&buf[start..]).and_then(|c| c.first().copied()); }
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &quinn::ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), quinn::crypto::ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

async fn accept(config: Arc<Config>, endpoint: quinn::Endpoint, addr: SocketAddr) {
    let _busy = Busy::new();
    let level = &crate::http::default_of(&config, addr, true).level;
    let (retry, expired) = (level.quic_retry, level.keepalive_timeout.is_zero());
    loop {
        let incoming = tokio::select! {
            i = endpoint.accept() => i,
            () = crate::http::SHUTDOWN.notified(), if !crate::http::shutting() => continue,
            () = endpoint.wait_idle(), if crate::http::shutting() => None,
        };
        let Some(incoming) = incoming else { break };
        let Some(incoming) = admitted(incoming, retry, crate::http::shutting()) else { continue };
        crate::shm::count(crate::shm::Stat::Accepted);
        let seat = match crate::http::seat() {
            Ok(seat) => seat,
            Err(n) => {
                crate::http::refused(&config, addr, true, n);
                incoming.ignore();
                continue
            }
        };
        crate::shm::count(crate::shm::Stat::Handled);
        if expired {
            incoming.ignore();
            continue;
        }
        crate::clock::spawn_local(connection(config.clone(), incoming, addr, (seat, Busy::new())));
    }
}

fn admitted(incoming: quinn::Incoming, retry: bool, exiting: bool) -> Option<quinn::Incoming> {
    if retry && (exiting || !incoming.remote_address_validated()) {
        if let Err(e) = incoming.retry() { e.into_incoming().ignore(); }
        return None;
    }
    if exiting {
        incoming.ignore();
        return None;
    }
    Some(incoming)
}

struct Active<F> { count: Cell<usize>, since: Cell<Instant>, done: crate::stream::Bell, unheard: RefCell<Unheard<F>> }

const UNHEARD: usize = 32;

struct Unheard<F> { first: Pin<Box<Option<F>>>, rest: VecDeque<F> }

impl<F: Future> Unheard<F> {
    fn new() -> Self {
        Unheard { first: Box::pin(None), rest: VecDeque::new() }
    }

    fn add(&mut self, stopped: F) {
        self.rest.push_back(stopped);
        while self.rest.len() > UNHEARD {
            if self.first.as_mut().as_pin_mut().is_some_and(|f| f.poll(&mut Context::from_waker(Waker::noop())).is_pending()) { return }
            self.first.set(self.rest.pop_front());
        }
    }

    fn is_empty(&self) -> bool {
        self.first.is_none() && self.rest.is_empty()
    }

    async fn all(mut self) {
        loop {
            if let Some(stopped) = self.first.as_mut().as_pin_mut() { stopped.await; }
            let Some(next) = self.rest.pop_front() else { return };
            self.first.set(Some(next));
        }
    }
}

impl<F: Future> Active<F> {
    async fn unused(&self, timeout: std::time::Duration) {
        let idle = || self.count.get() == 0;
        loop {
            self.done.until(idle).await;
            let Some(end) = self.since.get().checked_add(timeout) else { return std::future::pending().await };
            if crate::clock::tick_instant() >= end { break }
            tokio::time::sleep_until(end.into()).await;
        }
        loop {
            self.done.until(idle).await;
            let unheard = self.unheard.replace(Unheard::new());
            if unheard.is_empty() { return }
            unheard.all().await;
        }
    }
}

async fn connection(config: Arc<Config>, incoming: quinn::Incoming, listen: SocketAddr, (seat, _busy): (crate::http::Seat, Busy)) {
    let seat = Rc::new(seat);
    seat.idle(true);
    let local_of = |ip: Option<std::net::IpAddr>| ip.filter(|_| listen.ip().is_unspecified()).map_or(listen, |ip| SocketAddr::new(ip, listen.port()));
    let number = crate::shm::connection_number();
    let handshake = async {
        ACCEPTING.set(Some(((incoming.remote_address(), local_of(incoming.local_ip())), listen, number)));
        let mut connecting = incoming.accept().ok()?;
        let data = connecting.handshake_data().await.ok()?.downcast::<Handshake>().ok()?;
        let handshaking = Rc::new(Cell::new(false));
        let conn = if data.early && data.reused {
            let (conn, accepted) = connecting.into_0rtt().ok()?;
            handshaking.set(true);
            let done = handshaking.clone();
            crate::clock::spawn_local(async move {
                accepted.await;
                done.set(false);
            });
            conn
        } else {
            connecting.await.ok()?
        };
        Some((data, handshaking, conn))
    };
    let limit = crate::http::default_of(&config, listen, true).level.client_header_timeout;
    let shaken = tokio::select! {
        biased;
        h = handshake => h,
        () = seat.reused() => None,
        () = crate::http::shut() => None,
        () = tokio::time::sleep(limit) => None,
    };
    let Some((data, handshaking, conn)) = shaken else { return };
    let peer = conn.remote_address();
    let local = local_of(conn.local_ip());
    let id = crate::tls::new_session_id().iter().map(|b| format!("{b:02x}")).collect();
    let [sigalg, client_sigalg] = conn.handshake_data().and_then(|d| d.downcast::<Handshake>().ok()).map(|d| d.sigalgs).unwrap_or_default();
    let mut session = crate::tls::Session { id, sigalg, client_sigalg, protocol: "TLSv1.3".into(), server_name: data.server_name.clone().unwrap_or_default(), reused: data.reused, alpn: crate::vars::text(&data.alpn), cipher: data.cipher.clone(), ciphers: data.ciphers.clone(), curve: data.curve.clone(), curves: data.curves.clone(), quic: true, ..crate::tls::Session::default() };
    let chain = conn.peer_identity().and_then(|p| p.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok()).map(|c| *c).unwrap_or_default();
    let server = crate::http::server(&config, listen, true, data.server_name.as_deref().and_then(twinx_engine::request::valid_host).as_deref(), &Default::default()).0;
    let owner = if server.tls.is_some() { server } else { crate::http::default_of(&config, listen, true) };
    if let Some(tls) = &owner.tls {
        if crate::tls::peer(&mut session, chain, tls, owner.level.resolver.as_ref().map(|r| (r, owner.level.resolver_timeout)), (&server.level.error_log, number)).await.is_none() { return }
    }
    let early = Arc::new(crate::tls::Session { early: true, ..session.clone() });
    let addrs: crate::h2::Addrs = (listen, local, (peer, number), Some(Arc::new(session)));
    if data.alpn == HQ { return hq(config, conn, addrs, seat).await }
    let Ok(mut control) = conn.open_uni().await else { return };
    let level = &crate::http::server_when_read(&config, listen, addrs.3.as_deref(), None).level;
    let mut settings = vec![CONTROL];
    let mut values = Vec::new();
    for v in [1, MAX_TABLE_CAPACITY as u64, 7, level.http3_max_concurrent_streams.min(quinn::VarInt::MAX.into_inner())] { varint(&mut values, v); }
    frame(&mut settings, SETTINGS, &values);
    if control.write_all(&settings).await.is_err() { return }
    let session = Rc::new(Session { table: RefCell::new(Table::default()), grew: Notify::new(), decoder: RefCell::new(None), blocked: Cell::new(0), max_blocked: level.http3_max_concurrent_streams, critical: Cell::new(0), count: Rc::default(), limits: level.large_header_buffers, headers: level.max_headers, timeout: level.client_header_timeout, conn: conn.clone(), config: config.clone(), addrs, early });
    session.count.add(settings.len(), 0);
    let (peers, uni_session) = (conn.clone(), session.clone());
    crate::clock::spawn_local(async move {
        while let Ok(uni) = peers.accept_uni().await {
            if u64::from(uni.id()) >> 2 >= u64::from(MAX_UNI_STREAMS) {
                return peers.close(STREAM_CREATION_ERROR.into(), b"reached maximum number of uni streams");
            }
            crate::clock::spawn_local(unidirectional(uni_session.clone(), uni));
        }
    });
    let (connected, active) = (crate::clock::tick_instant(), Rc::new(Active { count: Cell::new(0), since: Cell::new(crate::clock::tick_instant()), done: crate::stream::Bell::default(), unheard: RefCell::new(Unheard::new()) }));
    let (mut number, mut next) = (0, 0);
    let shorts = Shorts::of(&config, listen);
    let (requests, time) = (level.keepalive_requests, level.keepalive_time);
    let mut unused = std::pin::pin!(active.unused(level.keepalive_timeout));
    loop {
        let accepted = tokio::select! {
            biased;
            () = seat.reused() => return conn.close(NO_ERROR.into(), REUSED),
            s = conn.accept_bi() => s,
            () = crate::http::SHUTDOWN.notified(), if !crate::http::shutting() => continue,
            () = std::future::ready(()), if crate::http::shutting() => break,
            () = &mut unused => return conn.close(NO_ERROR.into(), b"keepalive timeout"),
        };
        let Ok((mut send, mut recv)) = accepted else { return };
        number += 1;
        let index = u64::from(recv.id()) >> 2;
        next = next.max(index + 1);
        let last = closing(index, requests, crate::clock::since(connected), time);
        active.count.set(active.count.get() + 1);
        seat.idle(false);
        let mut early = Early::default();
        if let Some(shorts) = shorts.as_ref().filter(|_| !last) {
            match shorts.answer(&mut send, &mut recv, &session, number).await {
                Ok(left) if left.is_empty() => {
                    active.unheard.borrow_mut().add(send.stopped());
                    active.count.set(active.count.get() - 1);
                    if active.count.get() == 0 { seat.idle(true); }
                    active.since.set(crate::clock::tick_instant());
                    continue;
                }
                Ok(left) => {
                    let (active, seat, stopped) = (active.clone(), seat.clone(), send.stopped());
                    crate::clock::spawn_local(async move {
                        let _ = send.write_chunk(left).await;
                        drop(send);
                        active.unheard.borrow_mut().add(stopped);
                        active.count.set(active.count.get() - 1);
                        if active.count.get() == 0 { seat.idle(true); }
                        active.since.set(crate::clock::tick_instant());
                        active.done.ring();
                    });
                    continue;
                }
                Err(read) => early = read,
            }
        }
        let (from, session, active, seat) = ((conn.remote_address(), handshaking.get()), session.clone(), active.clone(), seat.clone());
        let stopped = send.stopped();
        crate::clock::begin(Box::pin(async move {
            request((send, recv), from, &session, (connected, number), early).await;
            active.unheard.borrow_mut().add(stopped);
            active.count.set(active.count.get() - 1);
            if active.count.get() == 0 { seat.idle(true); }
            active.since.set(crate::clock::tick_instant());
            active.done.ring();
        })).await;
        if last { break }
    }
    let sent = conn.stats().frame_tx.stream;
    let last = goaway(next);
    session.count.add(last.len(), 0);
    let _ = control.write_all(&last).await;
    active.done.until(|| active.count.get() == 0).await;
    active.unheard.replace(Unheard::new()).all().await;
    let grace = conn.rtt() * 3 + std::time::Duration::from_millis(100);
    let _ = tokio::time::timeout(grace, async {
        while conn.stats().frame_tx.stream == sent { tokio::time::sleep(std::time::Duration::from_millis(1)).await; }
    }).await;
    conn.close(NO_ERROR.into(), b"");
}

async fn hq(config: Arc<Config>, conn: Connection, addrs: crate::h2::Addrs, seat: Rc<crate::http::Seat>) {
    let level = &crate::http::server_when_read(&config, addrs.0, addrs.3.as_deref(), None).level;
    let (requests, time) = (level.keepalive_requests, level.keepalive_time);
    let (connected, active) = (crate::clock::tick_instant(), Rc::new(Active { count: Cell::new(0), since: Cell::new(crate::clock::tick_instant()), done: crate::stream::Bell::default(), unheard: RefCell::new(Unheard::new()) }));
    let excessive = |recv: &RecvStream| u64::from(recv.id()) >> 2 >= requests.saturating_mul(2);
    let reason: &[u8] = loop {
        let accepted = tokio::select! {
            biased;
            () = seat.reused() => return conn.close(NO_ERROR.into(), REUSED),
            s = conn.accept_bi() => s,
            () = crate::http::SHUTDOWN.notified(), if !crate::http::shutting() => continue,
            () = std::future::ready(()), if crate::http::shutting() => break b"connection shutdown",
        };
        let Ok((mut send, mut recv)) = accepted else { return };
        if excessive(&recv) { return conn.close(EXCESSIVE_LOAD.into(), TOO_MANY) }
        let last = closing(u64::from(recv.id()) >> 2, requests, crate::clock::since(connected), time);
        active.count.set(active.count.get() + 1);
        seat.idle(false);
        let (active, seat, stopped) = (active.clone(), seat.clone(), send.stopped());
        let (config, addrs) = (config.clone(), (addrs.0, addrs.1, (conn.remote_address(), addrs.2.1), addrs.3.clone()));
        crate::clock::spawn_local(async move {
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let (mut from, mut to) = tokio::io::split(ours);
            let serving = crate::http::connection(config, crate::stream::Stream::Pipe(theirs.into()), addrs, Busy::new(), None, Vec::new(), None);
            let answering = async {
                let _ = tokio::io::copy(&mut from, &mut send).await;
                let _ = send.finish();
            };
            let asking = async {
                let _ = tokio::io::copy(&mut recv, &mut to).await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut to).await;
                std::future::pending::<()>().await;
            };
            tokio::select! {
                _ = async { tokio::join!(serving, answering) } => {}
                () = asking => {}
            }
            active.unheard.borrow_mut().add(stopped);
            active.count.set(active.count.get() - 1);
            if active.count.get() == 0 { seat.idle(true); }
            active.done.ring();
        });
        if last { break b"reached maximum number of requests" }
    };
    while let Some(Ok((mut send, mut recv))) = tokio::select! {
        biased;
        s = conn.accept_bi() => Some(s),
        () = std::future::ready(()) => None,
    } {
        if excessive(&recv) { return conn.close(EXCESSIVE_LOAD.into(), TOO_MANY) }
        let _ = send.reset(REQUEST_REJECTED.into());
        let _ = recv.stop(NO_ERROR.into());
    }
    active.done.until(|| active.count.get() == 0).await;
    active.unheard.replace(Unheard::new()).all().await;
    conn.close(NO_ERROR.into(), reason);
}

fn closing(index: u64, requests: u64, elapsed: std::time::Duration, time: std::time::Duration) -> bool {
    index + 1 >= requests || elapsed > time
}

fn goaway(next: u64) -> Vec<u8> {
    let (mut out, mut id) = (Vec::new(), Vec::new());
    varint(&mut id, next * 4);
    frame(&mut out, GOAWAY, &id);
    out
}

thread_local! {
    static HEADS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn small() -> Vec<u8> {
    HEADS.with_borrow_mut(Vec::pop).unwrap_or_else(|| Vec::with_capacity(256))
}

fn recycle_small(mut buf: Vec<u8>) {
    buf.clear();
    HEADS.with_borrow_mut(|spare| if (256..=2048).contains(&buf.capacity()) && spare.len() < 64 { spare.push(buf) });
}

async fn request((mut send, mut recv): (SendStream, RecvStream), from: (SocketAddr, bool), session: &Session, (connected, number): (Instant, u64), early: Early) {
    let conn = &session.conn;
    let sid = u64::from(recv.id());
    let mut frames = Frames { buf: if early.read.capacity() == 0 { small() } else { early.read }, reset: early.reset, count: session.count.clone(), ..Frames::default() };
    let (number_of, size) = session.limits;
    let mut scan = Scan::new(&session.table, size, number_of * size, session);
    let mut wait = Wait { heard: frames.buf.len(), ..Wait::default() };
    session.count.add(wait.heard, 0);
    if wait.heard > 0 && session.count.flooded() { return session.flooded(" while reading client request", None) }
    let (block, over, seen) = loop {
        let read = read_head(&mut recv, &mut frames, &mut scan, (session, &mut wait)).await;
        if matches!(&read, Err(broken) if !matches!(broken, Broken::Blocked(_) | Broken::Flood)) { session.count.add(0, spelled(&scan.seen(&frames.buf))); }
        match read {
            Err(Broken::Flood) => return session.flooded(" while reading client request", None),
            Ok((HEADERS, block)) => break (block, false, None),
            Err(Broken::Large) => break (Vec::new(), true, Some(Block::default())),
            Err(Broken::Invalid) => break (Vec::new(), false, Some(Block::default())),
            Err(Broken::Order(..) | Broken::Many(_)) => break (Vec::new(), false, Some(scan.seen(&frames.buf))),
            Ok(_) => {}
            Err(Broken::Reset) => {
                let _ = send.reset(NO_ERROR.into());
                return session.cancel(sid);
            }
            Err(Broken::Bad) => return conn.close(FRAME_UNEXPECTED.into(), b""),
            Err(Broken::Field(code)) => {
                let _ = send.reset(code.into());
                return session.cancel(sid);
            }
            Err(Broken::Blocked(required)) => match session.wait(required, &mut recv, &mut wait).await {
                Ok(true) => {}
                Ok(false) => {
                    let _ = send.reset(NO_ERROR.into());
                    return session.cancel(sid);
                }
                Err(Broken::Field(code)) => {
                    let _ = send.reset(code.into());
                    return session.cancel(sid);
                }
                Err(_) => return Box::pin(unread((send, recv), from, session, (connected, number), (Block::default(), &wait, Broken::Late))).await,
            },
            Err(broken @ (Broken::Late | Broken::Ended)) => return Box::pin(unread((send, recv), from, session, (connected, number), (scan.seen(&frames.buf), &wait, broken))).await,
        }
    };
    let skip = seen.is_some();
    let mut fields = if let Some(seen) = seen { seen } else {
        match session.fields(&block, sid, &mut recv, &mut wait).await {
            Ok(Some(fields)) => fields,
            Ok(None) => Block::default(),
            Err(Broken::Field(code)) => {
                let _ = send.reset(code.into());
                return session.cancel(sid);
            }
            Err(_) => return Box::pin(unread((send, recv), from, session, (connected, number), (Block::default(), &wait, Broken::Late))).await,
        }
    };
    if !skip { session.count.add(0, spelled(&fields)); }
    let unread = if skip { 0 } else { second_proxy_authorization(&fields).map_or(0, |at| block.len() - session.table.borrow().end_of(&block, at, size)) };
    let length = framed(block.len()) - unread;
    recycle_small(block);
    let empty = skip || fields.ends.is_empty();
    let ended = empty || frames.idle() && {
        let over = finished(&mut recv, &mut frames).await;
        session.count.add(frames.buf.len(), 0);
        over
    };
    let first = first_refusal(fields.fields(), number_of * size, session);
    let large = over || first == Some(Broken::Large);
    let declared: Option<u64> = fields.fields().find(|f| f.0 == b"content-length").and_then(|f| std::str::from_utf8(f.1).ok()?.parse().ok());
    let cut_off = if let Some(Broken::Order(at, _) | Broken::Many(at)) = first { fields.ends.truncate(at); true } else { false };
    let many = matches!(first, Some(Broken::Many(_))) && second_proxy_authorization(&fields).is_none();
    let head = if cut_off { crate::h2::request_cut_off(fields.fields(), b"HTTP/3.0") } else if first.is_some() || large || empty { None } else { crate::h2::request(fields.fields(), ended, b"HTTP/3.0") };
    if let Some(Broken::Order(_, why)) = first && (why != OUT_OF_ORDER || head.is_some()) {
        session.log_request(&format!("client sent {why} while reading client request"), (&fields, false), &session.addrs(from));
    }
    if many && head.is_some() { session.log_request("client sent too many header lines while reading client request", (&fields, false), &session.addrs(from)); }
    let named = fields.fields().any(|f| f.0 == b"host");
    let fields = (!ended).then_some(fields);
    let (request, made, authority, chunked) = head.map_or_else(|| (crate::h2::Asked::refused(), 0, None, false), |h| (h.asked, h.made, h.authority, h.chunked));
    let (body, taker) = if ended { (None, None) } else { let (tx, rx) = mpsc::unbounded_channel(); (Some(tx), Some(rx)) };
    let turns = &Rc::new(Turns::default());
    let expired = (!ended).then(|| Arc::new(AtomicBool::new(false)));
    let received = (!ended).then(|| Rc::new(crate::http::Heard { left: Cell::new(true), ..Default::default() }));
    let tell = || {
        let turns = turns.clone();
        Box::new(move |r, timeout, _, _| { if r != crate::http::Reading::Discarded { turns.timing.set(Some(timeout)); turns.reading.ring(); } None }) as Box<dyn FnOnce(crate::http::Reading, std::time::Duration, usize, bool) -> Option<Box<dyn FnOnce()>>>
    };
    let origin = |made, authority, refuse| Origin { connected, number, made, authority, length, reading: (!ended).then(tell), held: Default::default(), refuse, expired: expired.clone(), received: received.clone(), fields: None, sending: Some(turns.sending.clone()), ahead: None };
    let buffer = usize::try_from(crate::http::default_of(&session.config, session.addrs.0, true).level.http3_stream_buffer_size).unwrap_or(usize::MAX);
    let (taken, sent) = crate::h2::sending(buffer.saturating_add(crate::h2::PIPE + 1).saturating_sub(crate::h2::WAITING));
    let telling = |at: u8| move |part| if turns.current.get() == at && !turns.answered.get() { turns.parts.borrow_mut().push(part); };
    let taken_part = || { turns.queued.set(turns.queued.get().saturating_sub(1)); turns.reading.ring(); };
    let mut first = std::pin::pin!(Some(crate::h2::exchange(session.config.clone(), (request, encode), (taker, taken_part), session.addrs(from), origin(made, authority, if large || many { Some(494) } else { cut_off.then_some(400) }), telling(0), sent.clone())));
    let exchanging = async move {
        tokio::select! {
            biased;
            () = turns.exchanging.until(|| turns.wrong.get()), if !ended => {
                first.set(None);
                if turns.started.get() { telling(1)(Part { ended: Some(Ended::Cut), ..Part::default() }); } else {
                    Box::pin(crate::h2::exchange(session.config.clone(), (crate::h2::Asked::refused(), encode), (None, || {}), session.addrs(from), origin(0, None, None), telling(1), sent)).await;
                }
            }
            () = std::future::poll_fn(|cx| first.as_mut().as_pin_mut().map_or(Poll::Ready(()), |f| f.poll(cx))) => {}
        }
        turns.over.set(true);
    };
    let (expired, received) = (expired.clone(), received.clone());
    let reading = move |body: mpsc::UnboundedSender<Vec<u8>>| async move {
        let refuse = || { turns.current.set(1); turns.wrong.set(true); turns.exchanging.ring(); };
        let (mut got, mut heard, before) = (0u64, Instant::now(), frames.heard);
        loop {
            let late = turns.timing.get().map(|timeout| tokio::time::Instant::from_std(heard + timeout));
            let room = turns.queued.get() == 0;
            let frame = tokio::select! {
                biased;
                frame = read_frame(&mut recv, &mut frames), if room => frame,
                () = turns.reading.until(|| turns.queued.get() == 0), if !room => { heard = Instant::now(); continue }
                () = turns.reading.until(|| turns.answered.get()) => {
                    let _ = recv.stop(NO_ERROR.into());
                    return session.cancel(sid);
                }
                () = turns.reading.until(|| turns.timing.get().is_some()), if late.is_none() => { heard = Instant::now(); continue }
                () = tokio::time::sleep_until(late.unwrap_or_else(tokio::time::Instant::now)), if room && late.is_some() => {
                    if let Some(expired) = &expired { expired.store(true, Ordering::Relaxed); }
                    let _ = recv.stop(GENERAL_PROTOCOL_ERROR.into());
                    session.cancel(sid);
                    return turns.reset.set(Some(GENERAL_PROTOCOL_ERROR));
                }
            };
            heard = Instant::now();
            if let Some(received) = &received { received.bytes.set(frames.heard - before); }
            match frame {
                Some(Ok((DATA, data))) if data.is_empty() => {}
                Some(Ok((DATA, data))) => {
                    got += data.len() as u64;
                    if declared.is_some_and(|n| got > n) { return refuse() }
                    turns.queued.set(turns.queued.get() + 1);
                    if chunked { let _ = body.send([format!("{:x}\r\n", data.len()).as_bytes(), &data, b"\r\n"].concat()); } else { let _ = body.send(data); }
                }
                Some(Ok((HEADERS, _))) => break,
                Some(Ok(_)) => {}
                Some(Err(Broken::Reset)) => {
                    session.cancel(sid);
                    return turns.reset.set(Some(INTERNAL_ERROR));
                }
                Some(Err(Broken::Field(code))) => {
                    turns.reading.until(|| turns.timing.get().is_some() || turns.answered.get()).await;
                    let _ = recv.stop(NO_ERROR.into());
                    session.cancel(sid);
                    if turns.answered.get() { return }
                    refuse();
                    return turns.reset.set(Some(code));
                }
                Some(Err(Broken::Flood)) => return session.flooded("", fields.as_ref().map(|fields| (fields, from))),
                Some(Err(_)) => return,
                None => break,
            }
        }
        if declared.is_some_and(|n| got < n) { refuse(); } else if chunked { let _ = body.send(b"0\r\n\r\n".to_vec()); }
        drop(body);
        while frames.whole {
            let frame = tokio::select! {
                biased;
                frame = read_frame(&mut recv, &mut frames) => frame,
                () = turns.reading.until(|| turns.answered.get()) => {
                    let _ = recv.stop(NO_ERROR.into());
                    return session.cancel(sid);
                }
            };
            match frame {
                Some(Ok(_)) => {}
                Some(Err(Broken::Flood)) => return session.flooded("", fields.as_ref().map(|fields| (fields, from))),
                Some(Err(Broken::Reset)) => return session.cancel(sid),
                Some(Err(_)) | None => return,
            }
        }
    };
    let reading = async move { if let Some(body) = body { Box::pin(reading(body)).await } };
    let writing = async move {
        turns.write(send, taken, (buffer, named), &session.count).await;
        turns.answered.set(true);
        *turns.parts.borrow_mut() = Parts::default();
        turns.reading.ring();
    };
    tokio::join!(biased; exchanging, reading, writing);
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Ready { bytes: bytes::Bytes, payload: usize }

impl Ready {
    pub(crate) fn of(head: &[u8], body: &[u8]) -> Ready {
        let Some((status, headers)) = crate::h2::answer_head(head) else { return Ready::default() };
        let block = encode(status, &headers);
        let mut bytes = Vec::with_capacity(framed(block.len()) + framed(body.len()));
        frame(&mut bytes, HEADERS, &block);
        if !body.is_empty() { frame(&mut bytes, DATA, body); }
        let payload = block.len() + body.len();
        recycle_small(block);
        Ready { bytes: bytes.into(), payload }
    }
}

#[derive(Default)]
struct Early { read: Vec<u8>, reset: bool }

struct Shorts { header_buffer: usize, stream_buffer: u64 }

impl Shorts {
    fn of(config: &Config, listen: SocketAddr) -> Option<Shorts> {
        let level = &crate::http::default_of(config, listen, true).level;
        crate::http::short::over_h3(config, listen).then(|| Shorts { header_buffer: level.header_buffer, stream_buffer: level.http3_stream_buffer_size })
    }

    async fn answer(&self, send: &mut SendStream, recv: &mut RecvStream, session: &Session, number: u64) -> Result<bytes::Bytes, Early> {
        let mut early = Early { read: small(), reset: false };
        if !whole(recv, &mut early).await { return Err(early) }
        let Some((fields, required, length)) = self.fields(&early.read, session) else { return Err(early) };
        let Some(mut streamed) = crate::http::short::answer_h3(&session.config, session.addrs.0, self.header_buffer, &fields, self.stream_buffer) else { return Err(early) };
        let ready = std::mem::take(&mut streamed.ready);
        let whole = ready.bytes.len();
        if whole == 0 || whole as u64 > self.stream_buffer { return Err(early) }
        let mut out = [ready.bytes];
        let wrote = std::future::poll_fn(|cx| Poll::Ready(matches!(std::pin::pin!(send.write_chunks(&mut out)).poll(cx), Poll::Ready(Ok(_))))).await;
        if !wrote { return Err(early) }
        #[cfg(test)]
        tests::SHORT.set(tests::SHORT.get() + 1);
        session.count.add(early.read.len(), spelled(&fields));
        session.count.add(whole, ready.payload);
        recycle_small(early.read);
        session.decoded(required, recv.id().into());
        crate::shm::count(crate::shm::Stat::Requests);
        let addrs = session.addrs((session.conn.remote_address(), false));
        streamed.log(&session.config, &addrs, &fields, (number, length));
        let [left] = out;
        Ok(left)
    }

    fn fields(&self, read: &[u8], session: &Session) -> Option<(Block, u64, usize)> {
        let mut at = 0;
        let (_, length) = read_varint(read, &mut at).zip(read_varint(read, &mut at))?;
        let block = &read[at..];
        let (number, size) = session.limits;
        if length != block.len() as u64 || block.len() > size || session.count.flooded_with(read.len()) { return None }
        let table = session.table.borrow();
        let (required, base, at) = table.prefix(block).ok()?;
        if required > table.inserted() { return None }
        let fields = table.fields(block, at, base, size, number * size).ok()?;
        (fields.bytes.len() <= number * size).then(|| (fields, required, framed(block.len())))
    }
}

async fn whole(recv: &mut RecvStream, Early { read, reset }: &mut Early) -> bool {
    std::future::poll_fn(|cx| loop {
        let chunk = std::pin::pin!(recv.read_chunk(usize::MAX, true)).poll(cx);
        match chunk {
            Poll::Ready(Ok(Some(chunk))) => read.extend_from_slice(&chunk.bytes),
            Poll::Ready(Ok(None)) => return Poll::Ready(read.first() == Some(&(HEADERS as u8))),
            Poll::Ready(Err(quinn::ReadError::Reset(_))) => { *reset = true; return Poll::Ready(false) }
            _ => return Poll::Ready(false),
        }
        let mut at = 0;
        let ends = read_varint(read, &mut at).zip(read_varint(read, &mut at));
        if !ends.is_some_and(|(kind, length)| kind == HEADERS && length == (read.len() - at) as u64) { return Poll::Ready(false) }
    }).await
}

#[derive(Default)]
struct Wait { until: Option<tokio::time::Instant>, heard: usize }

impl Wait {
    fn deadline(&mut self, timeout: impl FnOnce() -> std::time::Duration) -> tokio::time::Instant {
        *self.until.get_or_insert_with(|| tokio::time::sleep(timeout()).deadline())
    }
}

fn asked_host(fields: &Block, whole: bool) -> Option<Option<String>> {
    if !whole && !fields.fields().any(|(name, _)| !name.starts_with(b":")) { return None }
    let named = |wanted: &[u8]| fields.fields().find(|f| f.0 == wanted).map(|f| crate::vars::text(f.1));
    Some(named(b":authority").or_else(|| named(b"host")).and_then(|host| twinx_engine::request::valid_host(&host)))
}

async fn unread((mut send, mut recv): (SendStream, RecvStream), from: (SocketAddr, bool), session: &Session, (connected, number): (Instant, u64), (fields, wait, broken): (Block, &Wait, Broken)) {
    let (msg, code, status) = if broken == Broken::Ended { ("client prematurely closed connection while", INTERNAL_ERROR, 499) } else { ("client timed out (110: Connection timed out) while", GENERAL_PROTOCOL_ERROR, 408) };
    let _ = send.reset(code.into());
    if broken != Broken::Ended {
        let _ = recv.stop(NO_ERROR.into());
        session.cancel(recv.id().into());
    }
    let (config, listen, addrs) = (&session.config, session.addrs.0, session.addrs(from));
    let default = crate::http::default_of(config, listen, true);
    if wait.heard == 0 {
        let msg = if broken == Broken::Ended { "client closed connection while" } else { msg };
        return crate::http::log_connection(&default.level.error_log, "info", &format!("{msg} waiting for request"), addrs.2, listen);
    }
    session.log_request(&format!("{msg} reading client request"), (&fields, false), &addrs);
    let head = fields.fields().any(|f| !f.0.starts_with(b":")).then(|| crate::h2::request(fields.fields(), false, b"HTTP/3.0")).flatten();
    let (request, made, authority) = head.map_or_else(|| (crate::h2::Asked::refused(), 0, None), |h| (h.asked, h.made, h.authority));
    let origin = Origin { connected, number, made, authority, length: wait.heard, reading: None, held: Default::default(), refuse: Some(status), expired: None, received: None, fields: None, sending: None, ahead: None };
    let (_taken, sent) = crate::h2::sending(0);
    crate::h2::exchange(session.config.clone(), (request, encode), (None, || {}), addrs, origin, |_| {}, sent).await;
}

#[derive(Default)]
struct Parts { first: Option<Part>, rest: VecDeque<Part> }

impl Parts {
    fn push(&mut self, part: Part) {
        if self.first.is_none() && self.rest.is_empty() { self.first = Some(part) } else { self.rest.push_back(part) }
    }

    fn pop(&mut self) -> Option<Part> {
        self.first.take().or_else(|| self.rest.pop_front())
    }

    fn len(&self) -> usize {
        self.first.iter().chain(&self.rest).map(|p| p.data.len() + p.plain.as_ref().map_or(0, |f| f.left() as usize)).sum()
    }
}

#[derive(Default)]
struct Turns {
    parts: RefCell<Parts>,
    over: Cell<bool>,
    reset: Cell<Option<u32>>,
    wrong: Cell<bool>,
    started: Cell<bool>,
    answered: Cell<bool>,
    current: Cell<u8>,
    queued: Cell<usize>,
    timing: Cell<Option<std::time::Duration>>,
    exchanging: crate::stream::Bell,
    reading: crate::stream::Bell,
    sending: Arc<std::sync::OnceLock<crate::http::Answering>>,
}

const FILE_PIECE: usize = 98304;

enum Next { Part(Part), Reset(u32), Over }

impl Turns {
    async fn within<T>(&self, wrote: impl Future<Output = T>, left: usize, buffer: usize) -> Option<T> {
        let (mut wrote, mut late) = (std::pin::pin!(wrote), std::pin::pin!(None));
        std::future::poll_fn(|cx| {
            if let Poll::Ready(wrote) = wrote.as_mut().poll(cx) { return Poll::Ready(Some(wrote)) }
            let Some(timeout) = self.sending.get().and_then(|s| s.timeout) else { return Poll::Pending };
            if left + self.parts.borrow().len() <= buffer { return Poll::Pending }
            if late.is_none() { late.set(Some(tokio::time::sleep(timeout))); }
            late.as_mut().as_pin_mut().map_or(Poll::Pending, |l| l.poll(cx)).map(|()| None)
        }).await
    }

    async fn write(&self, mut send: SendStream, taken: crate::h2::Taken, (buffer, named): (usize, bool), count: &Count) {
        let mut stopped = std::pin::pin!(None);
        loop {
            let next = std::future::poll_fn(|cx| {
                if let Some(code) = self.reset.take() { return Poll::Ready(Next::Reset(code)) }
                if let Some(part) = self.parts.borrow_mut().pop() { return Poll::Ready(Next::Part(part)) }
                if self.over.get() { return Poll::Ready(Next::Over) }
                if stopped.is_none() { stopped.set(Some(send.stopped())); }
                stopped.as_mut().as_pin_mut().map_or(Poll::Pending, |s| s.poll(cx)).map(|_| Next::Over)
            }).await;
            let part = match next {
                Next::Part(part) => part,
                Next::Reset(code) => { let _ = send.reset(code.into()); return }
                Next::Over => return,
            };
            self.started.set(true);
            let len = part.data.len();
            let mut plain = part.plain;
            let room = part.hints.iter().chain(part.head.as_ref().map(|h| &h.0)).map(Vec::len).chain((len > 0).then_some(len)).map(framed).sum::<usize>();
            let mut out = Vec::with_capacity(room + plain.as_ref().map_or(0, |f| { let left = f.left() as usize; framed(left) - left.saturating_sub(FILE_PIECE) }));
            let mut payload = len + part.hints.iter().map(Vec::len).sum::<usize>();
            part.hints.iter().for_each(|hint| frame(&mut out, HEADERS, hint));
            if let Some((block, _)) = part.head {
                frame(&mut out, HEADERS, &block);
                payload += block.len();
                recycle_small(block);
            }
            if len > 0 { frame(&mut out, DATA, &part.data); }
            if let Some(Ended::Whole(trailers)) = part.ended.as_ref().filter(|e| matches!(e, Ended::Whole(t) if !t.is_empty())) {
                let mut block = vec![0, 0];
                trailers.iter().for_each(|(n, v)| literal(&mut block, n, v));
                frame(&mut out, HEADERS, &block);
                payload += block.len();
            }
            count.add(out.len(), payload);
            let ended = part.ended;
            drop(part.data);
            if let Some(plain) = &plain {
                let before = out.len();
                varint(&mut out, DATA);
                varint(&mut out, plain.left());
                count.add(out.len() - before, 0);
            }
            let (mut untold, mut ahead) = (len, out.len());
            loop {
                if let Some(plain) = &mut plain {
                    if let Some(code) = self.reset.take() { let _ = send.reset(code.into()); return }
                    let n = if plain.gone() { 0 } else { plain.read(&mut out, FILE_PIECE) };
                    if n == 0 { let _ = send.reset(INTERNAL_ERROR.into()); return }
                    count.add(n, n);
                    plain.sent(0, buffer);
                }
                let unread = plain.as_ref().map_or(0, |f| f.left() as usize);
                let (mut left, mut chunks) = (out.len(), [out.into()]);
                while left > 0 {
                    let wrote = match self.within(send.write_chunks(&mut chunks), left + unread, buffer).await {
                        Some(Ok(wrote)) => wrote.bytes,
                        Some(Err(_)) => return,
                        None => {
                            let _ = send.reset(GENERAL_PROTOCOL_ERROR.into());
                            if let Some(sending) = self.sending.get() { sending.timed_out(named); }
                            return
                        }
                    };
                    left -= wrote;
                    let told = wrote.min(untold);
                    untold -= told;
                    if told > 0 { taken.add(told); }
                    let head = wrote.min(ahead);
                    ahead -= head;
                    if let Some(plain) = &plain { plain.sent(wrote - head, buffer); }
                }
                if unread == 0 { break }
                out = Vec::with_capacity(unread.min(FILE_PIECE));
            }
            if let Some(plain) = plain {
                plain.finish();
                #[cfg(test)]
                tests::PLAIN.set(tests::PLAIN.get() + 1);
            }
            match ended {
                Some(Ended::Whole(_)) => return,
                Some(Ended::Cut) => { let _ = send.reset(INTERNAL_ERROR.into()); return }
                None => {}
            }
        }
    }
}

async fn finished(recv: &mut RecvStream, frames: &mut Frames) -> bool {
    if frames.reset { return false }
    tokio::select! {
        biased;
        chunk = recv.read_chunk(usize::MAX, true) => match chunk {
            Ok(Some(chunk)) => { frames.buf.extend_from_slice(&chunk.bytes); false }
            Ok(None) => true,
            Err(quinn::ReadError::Reset(_)) => { frames.reset = true; false }
            Err(_) => false,
        },
        () = std::future::ready(()) => false,
    }
}

#[derive(Debug, PartialEq)]
enum Broken { Reset, Bad, Ended, Field(u32), Large, Many(usize), Blocked(u64), Invalid, Order(usize, &'static str), Late, Flood }

const OUT_OF_ORDER: &str = "out of order pseudo-headers";

#[derive(Default)]
struct Order { read: usize, pseudo: [bool; 4], over: bool, broken: bool }

struct Headers<'a> { count: usize, most: usize, hosted: bool, order: Order, session: Option<&'a Session> }

impl From<usize> for Headers<'_> {
    fn from(most: usize) -> Self {
        Headers { count: 0, most, hosted: false, order: Order::default(), session: None }
    }
}

impl<'a> From<&'a Session> for Headers<'a> {
    fn from(session: &'a Session) -> Self {
        Headers { session: Some(session), ..session.headers.into() }
    }
}

impl Headers<'_> {
    fn ordered(&mut self, name: &[u8], value: &[u8]) -> Result<(), Broken> {
        let Some(session) = self.session else { return Ok(()) };
        let at = self.order.read;
        self.order.read += 1;
        if self.order.broken { return Ok(()) }
        if name.starts_with(b":") {
            let known = [&b":method"[..], b":scheme", b":path", b":authority"].iter().position(|p| *p == name);
            if self.order.over && (known.is_some() || plain(name)) { return Err(Broken::Order(at, OUT_OF_ORDER)) }
            self.order.broken = value.is_empty() || known.is_none_or(|i| std::mem::replace(&mut self.order.pseudo[i], true));
            return Ok(())
        }
        if self.order.over || !plain(name) && session.ignores(name) { return Ok(()) }
        self.order.over = true;
        let absent = ["no \":method\" header", "no \":scheme\" header", "no \":path\" header"].into_iter().zip(self.order.pseudo).find(|(_, seen)| !seen);
        absent.map_or(Ok(()), |(why, _)| Err(Broken::Order(at, why)))
    }

    fn add(&mut self, name: &[u8], value: &[u8]) -> Result<(), Broken> {
        self.ordered(name, value)?;
        if header(name) {
            if self.count >= self.most { return Err(Broken::Many(self.order.read.saturating_sub(1))) }
            self.count += 1;
        }
        if !self.hosted && (name == b":authority" || name == b"host") {
            self.hosted = true;
            if let Some(session) = self.session { self.most = session.max_headers(value) }
        }
        Ok(())
    }
}

fn first_refusal<'a, 's>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>, mut left: usize, headers: impl Into<Headers<'s>>) -> Option<Broken> {
    let mut headers = headers.into();
    for (name, value) in fields {
        let Some(rest) = left.checked_sub(name.len() + value.len()) else { return Some(Broken::Large) };
        left = rest;
        if crate::h2::refused(name, value) { return Some(Broken::Invalid) }
        if let Err(broken) = headers.add(name, value) { return Some(broken) }
    }
    None
}

struct Scan<'a> { at: usize, limit: usize, left: usize, headers: Headers<'a>, prefix: Option<(u64, u64)>, table: &'a RefCell<Table> }

impl<'a> Scan<'a> {
    fn new(table: &'a RefCell<Table>, limit: usize, left: usize, headers: impl Into<Headers<'a>>) -> Self {
        Scan { at: 0, limit, left, headers: headers.into(), prefix: None, table }
    }

    fn seen(&self, buf: &[u8]) -> Block {
        let (mut at, mut fields) = (0, Block::default());
        let Some((_, base)) = self.prefix else { return fields };
        let _ = read_varint(buf, &mut at).zip(read_varint(buf, &mut at));
        let (payload, table) = (&buf[at..], self.table.borrow());
        at = 0;
        let _ = prefixed(payload, &mut at, 8).and_then(|_| prefixed(payload, &mut at, 7));
        while at < self.at && line(payload, &mut at, self.limit, &table, base, &mut fields).is_ok() {}
        fields
    }

    fn check(&mut self, payload: &[u8]) -> Result<(), Broken> {
        let table = self.table.borrow();
        let (required, base) = match self.prefix {
            Some(prefix) => prefix,
            None => {
                let mut at = 0;
                match prefixed(payload, &mut at, 8).and_then(|_| prefixed(payload, &mut at, 7)) {
                    Ok(_) => {}
                    Err(Short::More) => return Ok(()),
                    Err(Short::Bad(code)) => return Err(Broken::Field(code)),
                }
                let (required, base, at) = table.prefix(payload).map_err(Broken::Field)?;
                self.at = at;
                *self.prefix.insert((required, base))
            }
        };
        if required > table.inserted() { return Err(Broken::Blocked(required)) }
        let mut read = Block::default();
        loop {
            let mut at = self.at;
            (read.bytes.clear(), read.ends.clear());
            match line(payload, &mut at, self.limit, &table, base, &mut read) {
                Ok(()) => {
                    let (name, value) = read.fields().next().unwrap_or_default();
                    self.at = at;
                    self.left = self.left.checked_sub(name.len() + value.len()).ok_or(Broken::Large)?;
                    if crate::h2::refused(name, value) { return Err(Broken::Invalid) }
                    self.headers.add(name, value)?;
                }
                Err(Short::More) => return Ok(()),
                Err(Short::Bad(code)) => return Err(Broken::Field(code)),
            }
        }
    }
}

fn line(buf: &[u8], at: &mut usize, limit: usize, table: &Table, base: u64, to: &mut Block) -> Result<(), Short> {
    let fixed = |index: u64| STATIC.get(usize::try_from(index).unwrap_or(usize::MAX)).map(|(n, v)| (n.as_bytes(), v.as_bytes())).ok_or(Short::Bad(DECOMPRESSION_FAILED));
    let field = |index: Option<u64>| index.and_then(|i| table.get(i)).map(|(n, v)| (&n[..], &v[..])).ok_or(Short::Bad(DECOMPRESSION_FAILED));
    let before = |index: u64| base.checked_sub(index).and_then(|i| i.checked_sub(1));
    let first = *buf.get(*at).ok_or(Short::More)?;
    let (known, whole) = if first & 0x80 != 0 {
        let index = prefixed(buf, at, 6)?;
        (Some(if first & 0x40 != 0 { fixed(index)? } else { field(before(index))? }), true)
    } else if first & 0x40 != 0 {
        let index = prefixed(buf, at, 4)?;
        (Some(if first & 0x10 != 0 { fixed(index)? } else { field(before(index))? }), false)
    } else if first & 0x20 != 0 {
        (None, false)
    } else if first & 0x10 != 0 {
        (Some(field(base.checked_add(prefixed(buf, at, 4)?))?), true)
    } else {
        (Some(field(base.checked_add(prefixed(buf, at, 3)?))?), false)
    };
    match known {
        Some((name, _)) => to.bytes.extend_from_slice(name),
        None => string(buf, at, 3, limit, &mut to.bytes)?,
    }
    let named = to.bytes.len();
    match known {
        Some((_, value)) if whole => to.bytes.extend_from_slice(value),
        _ => string(buf, at, 7, limit, &mut to.bytes)?,
    }
    to.ends.push((named, to.bytes.len()));
    Ok(())
}

fn plain(name: &[u8]) -> bool {
    name.strip_prefix(b":").unwrap_or(name).iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn header(name: &[u8]) -> bool {
    !name.starts_with(b":") && name != b"cookie"
}

#[derive(Default)]
struct Count { total: Cell<u64>, payload: Cell<u64> }

impl Count {
    fn add(&self, total: usize, payload: usize) {
        self.total.set(self.total.get() + total as u64);
        self.payload.set(self.payload.get() + payload as u64);
    }

    fn flooded(&self) -> bool {
        self.flooded_with(0)
    }

    fn flooded_with(&self, more: usize) -> bool {
        (self.total.get() + more as u64) / 8 > self.payload.get() + UNPAID_ALLOWANCE
    }
}

fn spelled(fields: &Block) -> usize {
    let size = |len: usize, bits: u8| len + 1 + len.checked_sub((1 << bits) - 1).map_or(0, |rest| (rest | 1).ilog2() as usize / 7 + 1);
    fields.fields().map(|(name, value)| size(name.len(), 3) + size(value.len(), 7)).sum()
}

#[derive(Default)]
struct Frames { buf: Vec<u8>, data: u64, skip: u64, trailers: bool, whole: bool, reset: bool, count: Rc<Count>, heard: usize }

impl Frames {
    fn next(&mut self, scan: &mut Option<&mut Scan<'_>>, heads: bool) -> Option<Result<(u64, Vec<u8>), Broken>> {
        let skipped = usize::try_from(self.skip).unwrap_or(usize::MAX).min(self.buf.len());
        self.buf.drain(..skipped);
        self.skip -= skipped as u64;
        if self.trailers { self.count.add(0, skipped); } else { self.heard += skipped; }
        if self.skip > 0 { return None }
        if self.data > 0 {
            if self.buf.is_empty() { return None }
            let piece = usize::try_from(self.data).unwrap_or(usize::MAX).min(self.buf.len());
            self.data -= piece as u64;
            self.count.add(0, piece);
            self.heard += piece;
            return Some(Ok((DATA, self.cut(piece))));
        }
        let mut at = 0;
        let kind = read_varint(&self.buf, &mut at)?;
        let typed = at;
        if heads && kind == DATA || !self.whole && matches!(kind, PRIORITY..=CONTINUATION | MAX_PUSH_ID) { return Some(Err(Broken::Field(FRAME_UNEXPECTED))) }
        let len = read_varint(&self.buf, &mut at)?;
        if kind != HEADERS || !heads {
            self.buf.drain(..at);
            self.trailers = kind == HEADERS;
            self.heard += if self.trailers { typed } else { at };
            self.whole |= self.trailers;
            if kind == DATA { self.data = len } else { self.skip = len }
            return Some(Ok((kind, Vec::new())));
        }
        let len = usize::try_from(len).ok()?;
        if self.buf.len() >= at + len {
            self.buf.drain(..at);
            return Some(Ok((kind, self.cut(len))));
        }
        if let Some(scan) = scan.as_deref_mut() && let Err(broken) = scan.check(&self.buf[at..]) {
            return Some(Err(broken));
        }
        None
    }

    fn cut(&mut self, len: usize) -> Vec<u8> {
        if len == self.buf.len() { std::mem::take(&mut self.buf) } else { self.buf.drain(..len).collect() }
    }

    fn idle(&self) -> bool {
        self.buf.is_empty() && self.data == 0 && self.skip == 0
    }
}

async fn read_frame(recv: &mut RecvStream, frames: &mut Frames) -> Option<Result<(u64, Vec<u8>), Broken>> {
    read_checked(recv, frames, None, false).await
}

async fn read_checked(recv: &mut RecvStream, frames: &mut Frames, mut scan: Option<&mut Scan<'_>>, heads: bool) -> Option<Result<(u64, Vec<u8>), Broken>> {
    loop {
        if let Some(next) = frames.next(&mut scan, heads) { return Some(next) }
        if frames.reset { return Some(Err(Broken::Reset)) }
        match recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => {
                frames.count.add(chunk.bytes.len(), 0);
                if frames.count.flooded() { return Some(Err(Broken::Flood)) }
                frames.buf.extend_from_slice(&chunk.bytes);
            }
            Ok(None) if frames.idle() => return None,
            Err(quinn::ReadError::Reset(_)) => return Some(Err(Broken::Reset)),
            _ => return Some(Err(Broken::Bad)),
        }
    }
}

async fn read_head(recv: &mut RecvStream, frames: &mut Frames, scan: &mut Scan<'_>, (session, wait): (&Session, &mut Wait)) -> Result<(u64, Vec<u8>), Broken> {
    loop {
        if let Some(next) = frames.next(&mut Some(&mut *scan), true) { return next }
        if frames.reset { return Err(Broken::Reset) }
        let chunk = tokio::select! {
            biased;
            chunk = recv.read_chunk(usize::MAX, true) => chunk,
            () = async { tokio::time::sleep_until(wait.deadline(|| session.header_timeout(&scan.seen(&frames.buf)))).await } => return Err(Broken::Late),
        };
        match chunk {
            Ok(Some(chunk)) => {
                wait.heard += chunk.bytes.len();
                frames.count.add(chunk.bytes.len(), 0);
                if frames.count.flooded() { return Err(Broken::Flood) }
                frames.buf.extend_from_slice(&chunk.bytes);
            }
            Ok(None) => return Err(Broken::Ended),
            Err(quinn::ReadError::Reset(_)) => return Err(Broken::Reset),
            _ => return Err(Broken::Bad),
        }
    }
}

fn read_varint(buf: &[u8], at: &mut usize) -> Option<u64> {
    let first = *buf.get(*at)?;
    let len = 1 << (first >> 6);
    let bytes = buf.get(*at..*at + len)?;
    *at += len;
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |v, &b| v << 8 | u64::from(b)))
}

fn varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..64 => out.push(v as u8),
        64..16384 => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        16384..1_073_741_824 => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn second_proxy_authorization(fields: &Block) -> Option<usize> {
    let at = fields.fields().enumerate().filter(|(_, (name, _))| *name == b"proxy-authorization").nth(1)?.0;
    twinx_engine::nginx_version::since("1.29").then_some(at)
}

fn framed(len: usize) -> usize {
    1 + len + match len { 0..64 => 1, 64..16384 => 2, 16384..1_073_741_824 => 4, _ => 8 }
}

fn frame(out: &mut Vec<u8>, kind: u64, payload: &[u8]) {
    varint(out, kind);
    varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

struct Session {
    table: RefCell<Table>,
    grew: Notify,
    decoder: RefCell<Option<Rc<Outbox>>>,
    blocked: Cell<u64>,
    max_blocked: u64,
    critical: Cell<u8>,
    count: Rc<Count>,
    limits: (usize, usize),
    headers: usize,
    timeout: std::time::Duration,
    conn: Connection,
    config: Arc<Config>,
    addrs: crate::h2::Addrs,
    early: Arc<crate::tls::Session>,
}

#[derive(Default)]
struct Outbox { bytes: RefCell<Vec<u8>>, closed: Cell<bool>, bell: crate::stream::Bell }

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(decoder) = self.decoder.get_mut() {
            decoder.closed.set(true);
            decoder.bell.ring();
        }
    }
}

impl Session {
    fn addrs(&self, (peer, early): (SocketAddr, bool)) -> crate::h2::Addrs {
        (self.addrs.0, self.addrs.1, (peer, self.addrs.2.1), if early { Some(self.early.clone()) } else { self.addrs.3.clone() })
    }

    fn max_headers(&self, host: &[u8]) -> usize {
        crate::http::server_when_read(&self.config, self.addrs.0, self.addrs.3.as_deref(), Some(&crate::vars::text(host))).level.max_headers
    }

    fn ignores(&self, name: &[u8]) -> bool {
        let level = &crate::http::server_when_read(&self.config, self.addrs.0, self.addrs.3.as_deref(), None).level;
        level.ignore_invalid_headers && !(level.underscores_in_headers && name.iter().all(|c| *c == b'_' || plain(&[*c])))
    }

    fn header_timeout(&self, fields: &Block) -> std::time::Duration {
        let Some(Some(host)) = asked_host(fields, false) else { return self.timeout };
        crate::http::server_when_read(&self.config, self.addrs.0, self.addrs.3.as_deref(), Some(&host)).level.client_header_timeout
    }

    fn log_request(&self, msg: &str, (fields, whole): (&Block, bool), addrs: &crate::h2::Addrs) {
        let (config, listen) = (&self.config, self.addrs.0);
        let host = asked_host(fields, whole);
        let server = crate::http::server_when_read(config, listen, addrs.3.as_deref(), host.as_ref().and_then(|h| h.as_deref()));
        let mut about = format!(", client: {}, server: {}", addrs.2.0.ip(), server.name);
        let named = |wanted: &[u8]| fields.fields().find(|f| f.0 == wanted).map(|f| crate::vars::text(f.1));
        if let Some((method, path)) = host.and(named(b":method").zip(named(b":path"))) {
            about += &format!(", request: \"{method} {path} HTTP/3.0\"");
            if let Some(host) = named(b"host") { about += &format!(", host: \"{host}\""); }
        }
        about.push('\n');
        crate::http::log_about(&server.level.error_log, "info", msg, (addrs.2.1, &about));
    }

    fn flooded(&self, action: &str, request: Option<(&Block, (SocketAddr, bool))>) {
        if self.conn.close_reason().is_some() { return }
        let msg = format!("http3 flood detected{action}");
        if let Some((fields, from)) = request { self.log_request(&msg, (fields, true), &self.addrs(from)); } else {
            crate::http::log_connection(&crate::http::default_of(&self.config, self.addrs.0, true).level.error_log, "info", &msg, self.addrs.2, self.addrs.0);
        }
        self.conn.close(NO_ERROR.into(), b"HTTP/3 flood detected");
    }

    fn instruct(&self, bytes: &[u8]) {
        let mut decoder = self.decoder.borrow_mut();
        self.count.add(bytes.len() + usize::from(decoder.is_none()), 0);
        let outbox = decoder.get_or_insert_with(|| {
            let outbox = Rc::new(Outbox::default());
            let (conn, waiting) = (self.conn.clone(), outbox.clone());
            crate::clock::spawn_local(async move {
                let Ok(mut stream) = conn.open_uni().await else { return };
                let mut out = vec![DECODER];
                loop {
                    waiting.bell.until(|| waiting.closed.get() || !waiting.bytes.borrow().is_empty()).await;
                    if waiting.bytes.borrow().is_empty() { return }
                    out.append(&mut waiting.bytes.borrow_mut());
                    if stream.write_all(&out).await.is_err() { return }
                    out.clear();
                }
            });
            outbox
        });
        outbox.bytes.borrow_mut().extend_from_slice(bytes);
        outbox.bell.ring();
    }

    fn cancel(&self, sid: u64) {
        let mut out = Vec::new();
        write_integer(&mut out, 0x40, 6, sid as usize);
        self.instruct(&out);
    }

    fn inserted(&self) {
        let mut table = self.table.borrow_mut();
        let count = table.inserted() - table.acked;
        if count == 0 { return }
        table.acked = table.inserted();
        drop(table);
        let mut out = Vec::new();
        write_integer(&mut out, 0, 6, count as usize);
        self.instruct(&out);
        self.grew.notify_waiters();
    }

    async fn wait(&self, required: u64, recv: &mut RecvStream, wait: &mut Wait) -> Result<bool, Broken> {
        if required <= self.table.borrow().inserted() { return Ok(true) }
        Box::pin(self.grown(required, recv, wait)).await
    }

    async fn grown(&self, required: u64, recv: &mut RecvStream, wait: &mut Wait) -> Result<bool, Broken> {
        if self.blocked.get() == self.max_blocked {
            self.conn.close(DECOMPRESSION_FAILED.into(), b"too many blocked streams");
            return Err(Broken::Field(DECOMPRESSION_FAILED));
        }
        self.blocked.set(self.blocked.get() + 1);
        let deadline = wait.deadline(|| self.timeout);
        let mut open = true;
        let waited = loop {
            let grew = self.grew.notified();
            if required <= self.table.borrow().inserted() { break Ok(true) }
            tokio::select! {
                () = grew => {}
                reset = recv.received_reset(), if open => if reset.is_ok_and(|r| r.is_some()) { break Ok(false) } else { open = false },
                _ = self.conn.closed() => break Err(Broken::Field(GENERAL_PROTOCOL_ERROR)),
                () = tokio::time::sleep_until(deadline) => break Err(Broken::Late),
            }
        };
        self.blocked.set(self.blocked.get() - 1);
        waited
    }

    async fn fields(&self, block: &[u8], sid: u64, recv: &mut RecvStream, wait: &mut Wait) -> Result<Option<Block>, Broken> {
        let (required, base, at) = self.table.borrow().prefix(block).map_err(Broken::Field)?;
        if !self.wait(required, recv, wait).await? { return Ok(None) }
        let fields = self.table.borrow().fields(block, at, base, self.limits.1, self.limits.0 * self.limits.1).map_err(Broken::Field)?;
        self.decoded(required, sid);
        Ok(Some(fields))
    }

    fn decoded(&self, required: u64, sid: u64) {
        if required == 0 { return }
        let mut out = Vec::new();
        write_integer(&mut out, 0x80, 7, sid as usize);
        self.instruct(&out);
        let mut table = self.table.borrow_mut();
        table.acked = table.acked.max(required);
    }
}

async fn unidirectional(session: Rc<Session>, mut uni: RecvStream) {
    let mut buf = Vec::new();
    let mut kind = None;
    let mut control = Control::default();
    let critical = |k: u64| k == u64::from(CONTROL) || k == ENCODER || k == u64::from(DECODER);
    loop {
        let chunk = match uni.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) if kind.is_some_and(critical) => return session.conn.close(CLOSED_CRITICAL_STREAM.into(), b"stream error"),
            Err(quinn::ReadError::Reset(_)) if kind.is_none_or(critical) => return session.conn.close(INTERNAL_ERROR.into(), b"stream error"),
            _ => return,
        };
        session.count.add(chunk.bytes.len(), 0);
        if session.count.flooded() { return session.flooded(" while waiting for request", None) }
        if kind.is_some_and(|k| k != ENCODER && k != u64::from(CONTROL)) { continue }
        buf.extend_from_slice(&chunk.bytes);
        let mut at = 0;
        if kind.is_none() {
            let Some(k) = read_varint(&buf, &mut at) else { continue };
            if critical(k) {
                let seen = session.critical.get();
                if seen & (1 << k) != 0 { return session.conn.close(STREAM_CREATION_ERROR.into(), b"stream error") }
                session.critical.set(seen | 1 << k);
            }
            kind = Some(k);
            buf.drain(..at);
        }
        if kind == Some(CONTROL.into()) {
            match control.read(&buf) {
                Ok(read) => { buf.drain(..read); }
                Err(code) => return session.conn.close(code.into(), b"stream error"),
            }
        }
        if kind != Some(ENCODER) { continue }
        loop {
            let mut at = 0;
            match session.table.borrow_mut().instruction(&buf, &mut at, session.limits.1) {
                Ok(()) => { buf.drain(..at); }
                Err(Short::More) => break,
                Err(Short::Bad(code)) => return session.conn.close(code.into(), b"stream error"),
            }
        }
        session.inserted();
    }
}

#[derive(Default)]
struct Control { settled: bool, settings: u64, skip: u64 }

impl Control {
    fn read(&mut self, buf: &[u8]) -> Result<usize, u32> {
        let mut read = 0;
        loop {
            let (rest, mut at) = (&buf[read..], 0);
            let within = |len: u64| usize::try_from(len).unwrap_or(usize::MAX).min(rest.len());
            if self.skip > 0 {
                let skipped = within(self.skip);
                self.skip -= skipped as u64;
                read += skipped;
                if self.skip > 0 { return Ok(read) }
                continue;
            }
            if self.settings > 0 {
                let part = &rest[..within(self.settings)];
                if read_varint(part, &mut at).and_then(|_| read_varint(part, &mut at)).is_none() {
                    return if part.len() as u64 == self.settings { Err(SETTINGS_ERROR) } else { Ok(read) };
                }
                self.settings -= at as u64;
                read += at;
                continue;
            }
            let Some(kind) = read_varint(rest, &mut at) else { return Ok(read) };
            match kind {
                SETTINGS if !self.settled => {}
                _ if !self.settled => return Err(MISSING_SETTINGS),
                DATA | HEADERS | PRIORITY | SETTINGS | PUSH_PROMISE | PING | WINDOW_UPDATE | CONTINUATION => return Err(FRAME_UNEXPECTED),
                CANCEL_PUSH => return Err(ID_ERROR),
                _ => {}
            }
            let Some(len) = read_varint(rest, &mut at) else { return Ok(read) };
            self.settled = true;
            if kind == SETTINGS { self.settings = len } else { self.skip = len }
            read += at;
        }
    }
}

enum Short { More, Bad(u32) }

#[derive(Default)]
struct Table { entries: VecDeque<(Vec<u8>, Vec<u8>)>, dropped: u64, size: usize, capacity: usize, acked: u64 }

impl Table {
    fn end_of(&self, block: &[u8], field: usize, limit: usize) -> usize {
        let Ok((_, base, mut at)) = self.prefix(block) else { return block.len() };
        let mut fields = Block::default();
        for _ in 0..=field { if line(block, &mut at, limit, self, base, &mut fields).is_err() { return block.len() } }
        at
    }

    fn inserted(&self) -> u64 { self.dropped + self.entries.len() as u64 }

    fn get(&self, index: u64) -> Option<&(Vec<u8>, Vec<u8>)> {
        self.entries.get(usize::try_from(index.checked_sub(self.dropped)?).ok()?)
    }

    fn evict(&mut self, target: usize) {
        while self.size > target && let Some((n, v)) = self.entries.pop_front() {
            self.size -= n.len() + v.len() + 32;
            self.dropped += 1;
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<(), Short> {
        let size = name.len() + value.len() + 32;
        if size > self.capacity { return Err(Short::Bad(ENCODER_STREAM_ERROR)) }
        self.entries.push_back((name, value));
        self.size += size;
        self.evict(self.capacity);
        Ok(())
    }

    fn relative(&self, index: u64) -> Result<&(Vec<u8>, Vec<u8>), Short> {
        self.inserted().checked_sub(index + 1).and_then(|i| self.get(i)).ok_or(Short::Bad(ENCODER_STREAM_ERROR))
    }

    fn instruction(&mut self, buf: &[u8], at: &mut usize, limit: usize) -> Result<(), Short> {
        let first = *buf.first().ok_or(Short::More)?;
        if first & 0x80 != 0 {
            let index = prefixed(buf, at, 6)?;
            let name = if first & 0x40 != 0 {
                STATIC.get(usize::try_from(index).unwrap_or(usize::MAX)).ok_or(Short::Bad(ENCODER_STREAM_ERROR))?.0.as_bytes().to_vec()
            } else {
                self.relative(index)?.0.clone()
            };
            let value = owned(buf, at, 7, limit)?;
            self.insert(name, value)
        } else if first & 0x40 != 0 {
            let name = owned(buf, at, 5, limit)?;
            let value = owned(buf, at, 7, limit)?;
            self.insert(name, value)
        } else if first & 0x20 != 0 {
            let capacity = usize::try_from(prefixed(buf, at, 5)?).unwrap_or(usize::MAX);
            if capacity > MAX_TABLE_CAPACITY { return Err(Short::Bad(ENCODER_STREAM_ERROR)) }
            self.evict(capacity);
            self.capacity = capacity;
            Ok(())
        } else {
            let index = prefixed(buf, at, 5)?;
            let (name, value) = self.relative(index)?.clone();
            self.insert(name, value)
        }
    }

    fn prefix(&self, block: &[u8]) -> Result<(u64, u64, usize), u32> {
        let at = &mut 0;
        let encoded = prefixed(block, at, 8).map_err(|_| DECOMPRESSION_FAILED)?;
        let negative = block.get(*at).is_some_and(|b| b & 0x80 != 0);
        let delta = prefixed(block, at, 7).map_err(|_| DECOMPRESSION_FAILED)?;
        let required = self.required(encoded).ok_or(DECOMPRESSION_FAILED)?;
        let base = if negative { required.checked_sub(delta + 1).ok_or(DECOMPRESSION_FAILED)? } else { required + delta };
        Ok((required, base, *at))
    }

    fn required(&self, encoded: u64) -> Option<u64> {
        if encoded == 0 { return Some(0) }
        let entries = (MAX_TABLE_CAPACITY / 32) as u64;
        let full = 2 * entries;
        if encoded > full { return None }
        let most = self.inserted() + entries;
        let mut required = most / full * full + encoded - 1;
        if required > most {
            if required <= full { return None }
            required -= full;
        }
        (required != 0).then_some(required)
    }

    fn fields(&self, block: &[u8], mut at: usize, base: u64, limit: usize, room: usize) -> Result<Block, u32> {
        let mut fields = Block::spare();
        while at < block.len() && fields.bytes.len() <= room {
            line(block, &mut at, limit, self, base, &mut fields).map_err(|short| match short { Short::Bad(code) => code, Short::More => DECOMPRESSION_FAILED })?;
        }
        Ok(fields)
    }
}

fn prefixed(buf: &[u8], at: &mut usize, bits: u8) -> Result<u64, Short> {
    let most = (1u64 << bits) - 1;
    let mut value = u64::from(*buf.get(*at).ok_or(Short::More)?) & most;
    *at += 1;
    if value < most { return Ok(value) }
    for shift in (0..63).step_by(7) {
        let octet = *buf.get(*at).ok_or(Short::More)?;
        *at += 1;
        value = value.checked_add(u64::from(octet & 0x7f) << shift).ok_or(Short::Bad(DECOMPRESSION_FAILED))?;
        if octet & 0x80 == 0 { return Ok(value) }
    }
    Err(Short::Bad(DECOMPRESSION_FAILED))
}

fn string(buf: &[u8], at: &mut usize, bits: u8, limit: usize, out: &mut Vec<u8>) -> Result<(), Short> {
    let huffman = *buf.get(*at).ok_or(Short::More)? & 1 << bits != 0;
    let len = usize::try_from(prefixed(buf, at, bits)?).unwrap_or(usize::MAX);
    if len > limit { return Err(Short::Bad(EXCESSIVE_LOAD)) }
    let raw = buf.get(*at..*at + len).ok_or(Short::More)?;
    *at += len;
    if !huffman { out.extend_from_slice(raw) } else if !unhuffman(raw, out) { return Err(Short::Bad(INTERNAL_ERROR)) }
    Ok(())
}

fn owned(buf: &[u8], at: &mut usize, bits: u8, limit: usize) -> Result<Vec<u8>, Short> {
    let mut out = Vec::new();
    string(buf, at, bits, limit, &mut out)?;
    Ok(out)
}

fn encode(status: u16, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = small();
    out.extend_from_slice(&[0, 0, 0x5f, 0x09, 0x03]);
    out.extend_from_slice(&[100, 10, 1].map(|d| b'0' + (status / d % 10) as u8));
    headers.iter().for_each(|(n, v)| literal(&mut out, n, v));
    out
}

fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    write_prefixed(out, name, true, (0x20, 0x08, 3));
    write_prefixed(out, value, false, (0, 0x80, 7));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2::Fields;

    #[test]
    fn server_ids_are_20_bytes_and_start_with_the_socket_cookie() {
        use quinn_proto::ConnectionIdGenerator;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut ids = ServerIds { fd: std::os::fd::AsRawFd::as_raw_fd(&socket), logs: Vec::new() };
        let (a, b) = (ids.generate_cid(), ids.generate_cid());
        assert_eq!((a.len(), b.len(), ids.cid_len()), (20, 20, 20));
        assert_ne!(a, b);
        #[cfg(target_os = "linux")]
        {
            let cookie = crate::bpf::socket_cookie(std::os::fd::AsRawFd::as_raw_fd(&socket)).unwrap().to_be_bytes();
            assert_eq!((&a[..8], &b[..8]), (&cookie[..], &cookie[..]));
        }
    }

    #[test]
    fn binds_a_quic_socket_for_each_worker_with_reuseport() {
        let addr = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let bound = |conf: &str, option: &str| {
            let text = format!("{conf} events {{ }} http {{ server {{ ssl_reject_handshake on; listen {addr} quic {option}; }} }}");
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let sockets = open(&config, &[], &[]).unwrap();
            let reuse: Vec<bool> = sockets.iter().map(|s| socket2::SockRef::from(&s.0).reuse_port().unwrap()).collect();
            assert_eq!(open(&config, &sockets, &[]).unwrap().len(), sockets.len());
            let served: Vec<usize> = (0..sockets.len()).map(|w| own(&sockets, w).len()).collect();
            assert_eq!(served, vec![1; sockets.len()]);
            reuse
        };
        assert_eq!(bound("worker_processes 2;", "reuseport"), [true, true]);
        assert_eq!(bound("worker_processes 1;", "reuseport"), [true]);
        assert_eq!(bound("worker_processes 2; master_process off;", "reuseport"), [true]);
        assert_eq!(bound("worker_processes 2;", ""), [false]);
    }

    #[test]
    fn ipv6only_of_a_quic_listen_goes_to_the_quic_socket() {
        let free = UdpSocket::bind("[::]:0").and_then(|s| s.local_addr()).ok();
        let addr = free.unwrap_or_else(|| "[::]:8443".parse().unwrap());
        for (tcp, quic, off, only_v6) in [("", "ipv6only=off", vec![(addr, true)], false), ("ipv6only=off", "", vec![(addr, false)], true), ("", "", vec![], true)] {
            let text = format!("events {{ }} http {{ server {{ ssl_reject_handshake on; listen {addr} ssl {tcp}; listen {addr} quic {quic}; }} }}");
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            assert_eq!(config.servers[0].ipv6only_off, off, "{text}");
            if free.is_none() { continue }
            let sockets = open(&config, &[], &[]).unwrap();
            assert_eq!(sockets.iter().map(|s| socket2::SockRef::from(&s.0).only_v6().unwrap()).collect::<Vec<_>>(), [only_v6], "{text}");
        }
    }

    #[test]
    fn buffers_of_a_quic_listen_go_to_the_quic_socket() {
        let addr = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = |tcp: &str, quic: &str| {
            let text = format!("events {{ }} http {{ server {{ ssl_reject_handshake on; listen {addr} ssl {tcp}; listen {addr} quic {quic}; }} }}");
            crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()
        };
        let sizes = |s: &UdpSocket| (socket2::SockRef::from(s).recv_buffer_size().unwrap(), socket2::SockRef::from(s).send_buffer_size().unwrap());
        let default = sizes(&UdpSocket::bind("127.0.0.1:0").unwrap());
        let mut kept = open(&config("rcvbuf=48k sndbuf=40k", ""), &[], &[]).unwrap();
        assert_eq!(sizes(&kept[0].0), default);
        for (quic, expected) in [("rcvbuf=24k sndbuf=20k", (24576, 20480)), ("rcvbuf=32k", (32768, 20480)), ("", (32768, 20480))] {
            kept = open(&config("rcvbuf=48k sndbuf=40k", quic), &kept, &[]).unwrap();
            let (rcvbuf, sndbuf) = sizes(&kept[0].0);
            assert!([(rcvbuf, sndbuf), (rcvbuf / 2, sndbuf / 2)].contains(&expected), "{quic}: {rcvbuf} {sndbuf}");
        }
    }

    #[test]
    fn reload_opens_fresh_sockets_for_bpf_grouped_addresses_and_keeps_the_others() {
        let grouped = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let plain = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let text = format!("worker_processes 2; quic_bpf on; events {{ }} http {{ server {{ ssl_reject_handshake on; listen {grouped} quic reuseport; listen {plain} quic; }} }}");
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let inode = |s: &UdpSocket| {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(std::os::fd::AsRawFd::as_raw_fd(s), &mut st) }, 0);
            st.st_ino
        };
        let old = open(&config, &[], &[]).unwrap();
        let worker: Vec<UdpSocket> = old.iter().map(|s| s.0.try_clone().unwrap()).collect();
        let new = open(&config, &old, &[grouped]).unwrap();
        assert_eq!(new.iter().map(|s| s.1).collect::<Vec<_>>(), [grouped, grouped, plain]);
        assert!(new[..2].iter().all(|n| old[..2].iter().all(|o| inode(&o.0) != inode(&n.0))));
        assert_eq!(inode(&new[2].0), inode(&old[2].0));
        drop(old);
        assert!(worker.iter().all(|s| s.local_addr().is_ok()));
        assert_eq!(worker[0].local_addr().unwrap(), new[0].0.local_addr().unwrap());
    }

    #[test]
    fn each_worker_serves_its_own_reuseport_socket_and_every_shared_one() {
        let one: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let two: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let socket = || UdpSocket::bind("127.0.0.1:0").unwrap();
        let sockets = vec![(socket(), one), (socket(), one), (socket(), one), (socket(), two)];
        let local = |s: &UdpSocket| s.local_addr().unwrap();
        for worker in 0..3 {
            let mine = own(&sockets, worker);
            assert_eq!(mine.iter().map(|s| s.1).collect::<Vec<_>>(), [one, two]);
            assert_eq!(local(&mine[0].0), local(&sockets[worker].0));
            assert_eq!(local(&mine[1].0), local(&sockets[3].0));
        }
    }

    #[test]
    fn the_same_host_key_gives_the_same_reset_and_token_keys() {
        use quinn_proto::crypto::{HandshakeTokenKey, HmacKey};
        let (reset, token) = host_keys(b"host key one");
        let (same_reset, same_token) = host_keys(b"host key one");
        let (other_reset, other_token) = host_keys(b"host key two");
        let mut tag = vec![0; reset.signature_len()];
        reset.sign(b"connection id", &mut tag);
        assert!(same_reset.verify(b"connection id", &tag).is_ok());
        assert!(other_reset.verify(b"connection id", &tag).is_err());
        let mut sealed = b"token".to_vec();
        token.aead_from_hkdf(b"random").seal(&mut sealed, &[]).unwrap();
        assert_eq!(same_token.aead_from_hkdf(b"random").open(&mut sealed.clone(), &[]).unwrap(), b"token");
        assert!(other_token.aead_from_hkdf(b"random").open(&mut sealed, &[]).is_err());
    }

    #[test]
    fn one_new_token_is_sent_with_retry_and_none_without_and_tokens_may_be_used_again_within_their_lifetime() {
        for (retry, sent) in [(true, "sent: 1"), (false, "sent: 0")] {
            let shown = format!("{:?}", new_token(retry));
            assert!(shown.contains("lifetime: 600s") && shown.contains(sent), "{shown}");
        }
        let issued = std::time::SystemTime::now();
        for _ in 0..2 {
            assert!(quinn_proto::TokenLog::check_and_insert(&Reusable, 7, issued, std::time::Duration::from_secs(600)).is_ok());
        }
    }

    #[test]
    fn with_retry_an_unvalidated_address_is_retried_and_a_new_token_validates_the_next_connection() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let seen = Rc::new(RefCell::new(Vec::new()));
        crate::stream::block_on(async {
            let mut server = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
            server.retry_token_lifetime(RETRY_TOKEN_LIFETIME).validation_token_config(new_token(true));
            let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
            let at = endpoint.local_addr().unwrap();
            let (serving, noted) = (endpoint.clone(), seen.clone());
            crate::clock::spawn_local(async move {
                while let Some(incoming) = serving.accept().await {
                    noted.borrow_mut().push(incoming.remote_address_validated());
                    if let Some(incoming) = admitted(incoming, true, false) {
                        crate::clock::spawn_local(async move { if let Ok(conn) = incoming.await { conn.closed().await; } });
                    }
                }
            });
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let first = endpoint.connect(at, "localhost").unwrap().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            first.close(0u32.into(), b"");
            let second = endpoint.connect(at, "localhost").unwrap().await.unwrap();
            second.close(0u32.into(), b"");
        });
        assert_eq!(*seen.borrow(), [false, true, true]);
    }

    #[test]
    fn after_shutdown_starts_an_open_connection_still_answers_and_a_new_initial_gets_no_connection() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let exiting = Rc::new(Cell::new(false));
        crate::stream::block_on(async {
            let server = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
            let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
            let at = endpoint.local_addr().unwrap();
            let (serving, shutting) = (endpoint.clone(), exiting.clone());
            crate::clock::spawn_local(async move {
                while let Some(incoming) = serving.accept().await {
                    let Some(incoming) = admitted(incoming, false, shutting.get()) else { continue };
                    crate::clock::spawn_local(async move {
                        let Ok(conn) = incoming.await else { return };
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let data = recv.read_to_end(64).await.unwrap();
                            send.write_all(&data).await.unwrap();
                            send.finish().unwrap();
                        }
                    });
                }
            });
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let open = endpoint.connect(at, "localhost").unwrap().await.unwrap();
            exiting.set(true);
            let (mut send, mut recv) = open.open_bi().await.unwrap();
            send.write_all(b"GET /").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(64).await.unwrap(), b"GET /");
            let fresh = tokio::time::timeout(std::time::Duration::from_millis(500), endpoint.connect(at, "localhost").unwrap()).await;
            assert!(fresh.is_err());
            open.close(0u32.into(), b"");
        });
    }

    #[test]
    fn the_stream_receive_window_is_the_stream_buffer_size() {
        let shown = |size| format!("{:?}", transport(size, std::time::Duration::from_secs(75)));
        assert!(shown(64 << 10).contains("stream_receive_window: 65536"), "{}", shown(64 << 10));
        assert!(shown(u64::MAX).contains(&format!("stream_receive_window: {}", quinn::VarInt::MAX)));
        assert!(shown(64 << 10).contains("stream_send_window: 65536"), "{}", shown(64 << 10));
    }

    #[test]
    fn the_idle_timeout_is_keepalive_timeout() {
        let shown = |idle| format!("{:?}", transport(64 << 10, idle));
        assert!(shown(std::time::Duration::from_millis(7500)).contains("max_idle_timeout: Some(7500)"), "{}", shown(std::time::Duration::from_millis(7500)));
        assert!(shown(std::time::Duration::MAX).contains(&format!("max_idle_timeout: Some({})", quinn::VarInt::MAX)));
    }

    #[test]
    fn a_stream_reset_while_its_body_waits_on_limit_req_ends_it_with_499() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-limit-req-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("access.log");
        let text = format!("events {{ }} http {{ limit_req_zone $binary_remote_addr zone=h3_reset:1m rate=1r/m; log_format s '$status $limit_req_status'; server {{ listen 127.0.0.1:1; access_log {} s; location / {{ limit_req zone=h3_reset burst=2; root {}; dav_methods PUT; }} }} }}", log.display(), dir.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
        let at: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let addrs: crate::h2::Addrs = (at, at, (at, 1), None);
        let origin = || Origin { connected: Instant::now(), number: 1, made: 0, authority: None, length: 0, reading: None, held: Default::default(), refuse: None, expired: None, received: None, fields: None, sending: None, ahead: None };
        let head = b"PUT /x HTTP/3.0\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        crate::stream::block_on(async {
            let (_taken, sent) = crate::h2::sending(0);
            let (body, taker) = mpsc::unbounded_channel();
            let _ = body.send(b"0\r\n\r\n".to_vec());
            drop(body);
            crate::h2::exchange(config.clone(), (crate::h2::Asked::Text(head.clone()), encode), (Some(taker), || {}), addrs.clone(), origin(), |_| {}, sent).await;
            let (taken, sent) = crate::h2::sending(0);
            let (body, taker) = mpsc::unbounded_channel::<Vec<u8>>();
            let reset = async { tokio::time::sleep(std::time::Duration::from_millis(200)).await; drop((taken, body)) };
            let started = Instant::now();
            tokio::join!(crate::h2::exchange(config, (crate::h2::Asked::Text(head), encode), (Some(taker), || {}), addrs, origin(), |_| {}, sent), reset);
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
        });
        let logged = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(logged, "201 PASSED\n499 DELAYED\n");
    }

    #[test]
    fn quic_gso_off_sends_one_datagram_a_call() {
        crate::stream::block_on(async {
            let wrapped = || {
                let socket = udp("127.0.0.1:0".parse().unwrap(), false, true, [None; 2]).unwrap();
                socket.set_nonblocking(true).unwrap();
                quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket).unwrap()
            };
            let system = wrapped().max_transmit_segments();
            assert_eq!(segmenting(wrapped(), true).max_transmit_segments(), system);
            let off = segmenting(wrapped(), false);
            assert_eq!(off.max_transmit_segments(), 1);
            assert_eq!(off.max_receive_segments(), wrapped().max_receive_segments());
            assert_eq!(off.local_addr().unwrap().ip(), std::net::Ipv4Addr::LOCALHOST);
        });
    }

    #[derive(Debug)]
    struct Recorded(Arc<dyn quinn::AsyncUdpSocket>, Arc<std::sync::Mutex<Vec<(usize, Option<usize>)>>>);

    impl quinn::AsyncUdpSocket for Recorded {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            self.0.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
            self.1.lock().unwrap().push((transmit.contents.len(), transmit.segment_size));
            self.0.try_send(transmit)
        }

        fn poll_recv(&self, cx: &mut std::task::Context, bufs: &mut [std::io::IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> std::task::Poll<std::io::Result<usize>> {
            self.0.poll_recv(cx, bufs, meta)
        }

        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            self.0.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            self.0.max_transmit_segments()
        }

        fn max_receive_segments(&self) -> usize {
            self.0.max_receive_segments()
        }

        fn may_fragment(&self) -> bool {
            self.0.may_fragment()
        }
    }

    fn sends_of_a_long_answer(gso: bool) -> (usize, Vec<(usize, Option<usize>)>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let provider = crate::tls::provider();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let sends = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut system = 0;
        crate::stream::block_on(async {
            let socket = udp("127.0.0.1:0".parse().unwrap(), false, true, [None; 2]).unwrap();
            socket.set_nonblocking(true).unwrap();
            let socket = segmenting(quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket).unwrap(), gso);
            system = socket.max_transmit_segments();
            let mut config = quinn::ServerConfig::with_crypto(quic_of(tls, false).0);
            config.transport_config(Arc::new(transport(1 << 20, std::time::Duration::from_secs(75))));
            let server = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(config), Arc::new(Recorded(socket, sends.clone())), Arc::new(quinn::TokioRuntime)).unwrap();
            let at = server.local_addr().unwrap();
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let serving = async {
                let conn = server.accept().await.unwrap().await.unwrap();
                let mut stream = conn.open_uni().await.unwrap();
                stream.write_all(&vec![b'x'; 8 << 20]).await.unwrap();
                stream.finish().unwrap();
                conn.closed().await;
            };
            let asking = async {
                let conn = endpoint.connect(at, "localhost").unwrap().await.unwrap();
                let read = conn.accept_uni().await.unwrap().read_to_end(8 << 20).await.unwrap();
                assert_eq!(read.len(), 8 << 20);
                conn.close(0u32.into(), b"");
            };
            tokio::join!(serving, asking);
        });
        let sends = std::mem::take(&mut *sends.lock().unwrap());
        (system, sends)
    }

    #[test]
    fn a_send_with_quic_gso_holds_up_to_44_datagrams_and_fits_one_udp_payload() {
        let (system, sends) = sends_of_a_long_answer(true);
        let datagrams = |s: &(usize, Option<usize>)| s.1.map_or(1, |size| s.0.div_ceil(size));
        let most = sends.iter().map(datagrams).max().unwrap();
        assert!(sends.iter().all(|s| s.0 <= 65507));
        assert_eq!(most, system.min(44));
        assert!(system == 1 || sends.iter().any(|s| s.1 == Some(1452)));
        assert!(sends_of_a_long_answer(false).1.iter().all(|s| s.1.is_none() && s.0 <= 1452));
    }

    fn quic_of(tls: rustls::ServerConfig, early: bool) -> Quic {
        let tls = Arc::new(tls);
        (Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls.clone()).unwrap()), early, tls, None)
    }

    fn over_quic<F: std::future::Future<Output = ()>>(config: Arc<Config>, user: impl FnOnce(Connection) -> F) {
        over_quic_with(config, b"h3", user);
    }

    fn over_quic_with<F: std::future::Future<Output = ()>>(config: Arc<Config>, alpn: &[u8], user: impl FnOnce(Connection) -> F) {
        let any = || "127.0.0.1:0".parse().unwrap();
        over_quic_between(config, alpn, |server| (quinn::Endpoint::server(server, any()).unwrap(), quinn::Endpoint::client(any()).unwrap()), user);
    }

    fn over_quic_between<F: std::future::Future<Output = ()>>(config: Arc<Config>, alpn: &[u8], ends: impl FnOnce(quinn::ServerConfig) -> (quinn::Endpoint, quinn::Endpoint), user: impl FnOnce(Connection) -> F) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec(), HQ.to_vec()];
        let _busy = crate::http::tests::serving_on();
        crate::stream::block_on(async {
            let server = quinn::ServerConfig::with_crypto(Arc::new(Crypto { default: quic_of(tls, false), servers: Vec::new(), by_name: ByName::default(), fallback: None, id_limit: 2 }));
            let (serving, mut endpoint) = ends(server);
            let at = serving.local_addr().unwrap();
            crate::clock::spawn_local(async move {
                let incoming = serving.accept().await.unwrap();
                connection(config, incoming, "127.0.0.1:1".parse().unwrap(), (crate::http::seat().unwrap(), Busy::new())).await;
            });
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let conn = endpoint.connect(at, "localhost").unwrap().await.unwrap();
            user(conn.clone()).await;
            conn.close(0u32.into(), b"");
        });
    }

    type Datagrams = (tokio::sync::mpsc::UnboundedReceiver<(tokio::time::Instant, Vec<u8>)>, Option<(std::pin::Pin<Box<tokio::time::Sleep>>, Vec<u8>)>);

    #[derive(Debug)]
    struct Linked {
        ports: [u16; 2],
        bytes_per_ms: u64,
        cut: Arc<AtomicBool>,
        free: Mutex<tokio::time::Instant>,
        out: tokio::sync::mpsc::UnboundedSender<(tokio::time::Instant, Vec<u8>)>,
        inbound: Mutex<Datagrams>,
    }

    #[derive(Debug)]
    struct Writable;

    impl quinn::UdpPoller for Writable {
        fn poll_writable(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl quinn::AsyncUdpSocket for Linked {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(Writable)
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
            if self.cut.load(Ordering::Relaxed) { return Ok(()) }
            let mut free = self.free.lock().unwrap();
            *free = (*free).max(tokio::time::Instant::now()) + std::time::Duration::from_micros(transmit.contents.len() as u64 * 1000 / self.bytes_per_ms);
            let _ = self.out.send((*free, transmit.contents.to_vec()));
            Ok(())
        }

        fn poll_recv(&self, cx: &mut std::task::Context, bufs: &mut [std::io::IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> std::task::Poll<std::io::Result<usize>> {
            let (queue, next) = &mut *self.inbound.lock().unwrap();
            if next.is_none() {
                let Some((at, data)) = std::task::ready!(queue.poll_recv(cx)) else { return std::task::Poll::Pending };
                *next = Some((Box::pin(tokio::time::sleep_until(at)), data));
            }
            std::task::ready!(next.as_mut().unwrap().0.as_mut().poll(cx));
            let data = next.take().unwrap().1;
            bufs[0][..data.len()].copy_from_slice(&data);
            meta[0] = quinn::udp::RecvMeta { addr: (std::net::Ipv4Addr::LOCALHOST, self.ports[1]).into(), len: data.len(), stride: data.len(), ecn: None, dst_ip: None };
            std::task::Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok((std::net::Ipv4Addr::LOCALHOST, self.ports[0]).into())
        }
    }

    fn slow_link(mut server: quinn::ServerConfig, window: u64, bytes_per_ms: u64, silent: Arc<AtomicBool>) -> (quinn::Endpoint, quinn::Endpoint) {
        server.transport_config(Arc::new(transport(window, std::time::Duration::from_secs(75))));
        let ((to_client, at_client), (to_server, at_server)) = (tokio::sync::mpsc::unbounded_channel(), tokio::sync::mpsc::unbounded_channel());
        let end = |ports, bytes_per_ms, cut, out, inbound, server| {
            let socket = Linked { ports, bytes_per_ms, cut, free: Mutex::new(tokio::time::Instant::now()), out, inbound: Mutex::new((inbound, None)) };
            quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), server, Arc::new(socket), Arc::new(quinn::TokioRuntime)).unwrap()
        };
        (end([1, 2], bytes_per_ms, Arc::default(), to_client, at_server, Some(server)), end([2, 1], 10_000, silent, to_server, at_client, None))
    }

    fn over_slow_link(name: &str, silent_after: usize) -> (usize, bool, std::time::Duration, String) {
        const SIZE: usize = 128 << 10;
        let dir = std::env::temp_dir().join(format!("twinx-h3-{name}-{}", std::process::id()));
        let errors = dir.join("errors");
        let config = configured(&dir, &format!("http3_stream_buffer_size 32k; send_timeout 300ms; error_log {} info; location / {{ root {}; }}", errors.display(), dir.display()));
        std::fs::write(dir.join("large"), vec![b'x'; SIZE]).unwrap();
        let (silent, seen, log) = (Arc::new(AtomicBool::new(false)), Rc::new(Cell::new((0, false, std::time::Duration::ZERO))), errors.clone());
        let (cut, told) = (silent.clone(), seen.clone());
        over_quic_between(config, b"h3", |server| slow_link(server, 32 << 10, 32, silent), |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&head("/large", &[])).await.unwrap();
            send.finish().unwrap();
            let mut got = 0;
            let whole = loop {
                match recv.read_chunk(usize::MAX, true).await {
                    Ok(Some(chunk)) => got += chunk.bytes.len(),
                    Ok(None) => break true,
                    Err(_) => break false,
                }
                if got >= silent_after { cut.store(true, Ordering::Relaxed); break false }
            };
            let since = Instant::now();
            while !whole && since.elapsed().as_secs() < 5 && !std::fs::read_to_string(&log).is_ok_and(|l| l.contains("timed out")) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            told.set((got, whole && got > SIZE, since.elapsed()));
        });
        let logged = std::fs::read_to_string(&errors).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let (got, whole, took) = seen.get();
        (got, whole, took, logged)
    }

    #[test]
    fn a_slow_client_that_goes_on_acknowledging_is_not_ended_by_send_timeout() {
        let (got, whole, _, logged) = over_slow_link("slow", usize::MAX);
        assert!(whole && !logged.contains("timed out"), "{got} bytes: {logged}");
    }

    #[test]
    fn a_client_that_stops_acknowledging_is_ended_by_send_timeout() {
        let (_, _, took, logged) = over_slow_link("silent", 20_000);
        assert!(logged.contains("client timed out (110: Connection timed out) while sending response to client"), "{logged}");
        assert!(took < std::time::Duration::from_millis(1500), "{took:?}");
    }

    #[test]
    fn a_worker_shutting_down_waits_until_its_quic_connections_are_closed_in_its_own_process() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let _alone = crate::http::tests::alone();
        let dir = std::env::temp_dir().join(format!("twinx-h3-drain-{}", std::process::id()));
        let config = configured(&dir, "location / { return 200 ok; }");
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        crate::stream::block_on(async {
            let server = quinn::ServerConfig::with_crypto(Arc::new(Crypto { default: quic_of(tls, false), servers: Vec::new(), by_name: ByName::default(), fallback: None, id_limit: 2 }));
            let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
            let at = endpoint.local_addr().unwrap();
            crate::clock::spawn_local(accept(config, endpoint.clone(), "127.0.0.1:1".parse().unwrap()));
            let mut ours = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            ours.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let conn = ours.connect(at, "localhost").unwrap().await.unwrap();
            let _control = conn.accept_uni().await.unwrap();
            crate::http::shut_down(Vec::new(), None).await;
            assert_eq!(endpoint.open_connections(), 0);
            let closed = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed()).await.unwrap();
            assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code == quinn::VarInt::from(NO_ERROR)), "{closed:?}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_request_waiting_for_the_qpack_table_ends_when_its_connection_is_lost_in_its_own_process() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let _alone = crate::http::tests::alone();
        let dir = std::env::temp_dir().join(format!("twinx-h3-lost-{}", std::process::id()));
        let config = configured(&dir, "client_header_timeout 30s; location / { return 200 ok; }");
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        crate::stream::block_on(async {
            let server = quinn::ServerConfig::with_crypto(Arc::new(Crypto { default: quic_of(tls, false), servers: Vec::new(), by_name: ByName::default(), fallback: None, id_limit: 2 }));
            let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
            let at = endpoint.local_addr().unwrap();
            crate::clock::spawn_local(accept(config, endpoint.clone(), "127.0.0.1:1".parse().unwrap()));
            let mut ours = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            ours.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let conn = ours.connect(at, "localhost").unwrap().await.unwrap();
            let (mut whole, _answer) = conn.open_bi().await.unwrap();
            whole.write_all(&[HEADERS as u8, 3, 2, 0, 0x80]).await.unwrap();
            whole.finish().unwrap();
            let (mut partial, _other) = conn.open_bi().await.unwrap();
            partial.write_all(&[HEADERS as u8, 9, 2, 0, 0x80]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let mut shut = std::pin::pin!(crate::http::shut_down(Vec::new(), None));
            assert!(tokio::time::timeout(std::time::Duration::from_millis(300), shut.as_mut()).await.is_err());
            assert!(conn.close_reason().is_none());
            conn.close(0u32.into(), b"");
            let lost = Instant::now();
            let ended = tokio::time::timeout(std::time::Duration::from_secs(5), shut).await;
            assert!(ended.is_ok(), "still waiting {:?} after the connection was lost, {} connections open", lost.elapsed(), endpoint.open_connections());
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_worker_shutting_down_closes_a_quic_connection_in_its_handshake_in_its_own_process() {
        let _alone = crate::http::tests::alone();
        let dir = std::env::temp_dir().join(format!("twinx-h3-half-hello-{}", std::process::id()));
        let config = configured(&dir, "location / { return 200 ok; }");
        let (mut client, _, now) = quic_peers_offering(None, 10);
        let (mut buf, conn) = (Vec::new(), &mut client.conn.as_mut().unwrap().1);
        let first = conn.poll_transmit(now, 1, &mut buf).unwrap().size;
        assert!(conn.poll_transmit(now, 1, &mut Vec::new()).is_some());
        crate::stream::block_on(async {
            let (mut server, _) = quic_server();
            let mut transport = transport(64 << 10, std::time::Duration::from_secs(75));
            transport.initial_rtt(std::time::Duration::from_millis(10));
            server.transport_config(Arc::new(transport));
            let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
            crate::clock::spawn_local(accept(config, endpoint.clone(), "127.0.0.1:1".parse().unwrap()));
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.send_to(&buf[..first], endpoint.local_addr().unwrap()).unwrap();
            while endpoint.open_connections() == 0 { tokio::time::sleep(std::time::Duration::from_millis(1)).await; }
            tokio::time::timeout(std::time::Duration::from_secs(5), crate::http::shut_down(Vec::new(), None)).await.unwrap();
            assert_eq!(endpoint.open_connections(), 0);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_connection_whose_client_falls_silent_after_its_hello_ends_at_the_smaller_idle_timeout() {
        let (mut client, mut server, now) = quic_peers(None);
        quic_send(&mut client, &mut server, now);
        quic_receive(&mut server, &mut client, now);
        let mut at = now;
        while !server.conn.as_ref().unwrap().1.is_drained() {
            quic_send(&mut server, &mut client, at);
            let conn = &mut server.conn.as_mut().unwrap().1;
            at = conn.poll_timeout().unwrap();
            conn.handle_timeout(at);
        }
        assert_eq!((at - now).as_secs(), 30);
    }

    #[test]
    fn a_connection_whose_first_packet_closes_it_ends_after_three_probe_timeouts() {
        let (mut client, mut server, now) = quic_peers(None);
        let conn = &mut client.conn.as_mut().unwrap().1;
        while conn.poll_transmit(now, 1, &mut Vec::new()).is_some() {}
        conn.close(now, 0u32.into(), Vec::new().into());
        assert!(quic_send(&mut client, &mut server, now));
        quic_receive(&mut server, &mut client, now);
        let mut at = now;
        while !server.conn.as_ref().unwrap().1.is_drained() {
            quic_send(&mut server, &mut client, at);
            let conn = &mut server.conn.as_mut().unwrap().1;
            at = conn.poll_timeout().unwrap();
            conn.handle_timeout(at);
        }
        assert!((at - now).as_secs() < 4, "{:?}", at - now);
    }

    fn hello(name: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(name) = name {
            let n = name.len() as u16;
            ext.extend_from_slice(&[0, 0]);
            ext.extend_from_slice(&(n + 5).to_be_bytes());
            ext.extend_from_slice(&(n + 3).to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&n.to_be_bytes());
            ext.extend_from_slice(name.as_bytes());
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut msg = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn a_quic_handshake_takes_the_server_its_name_chooses_or_is_rejected() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let quic = |early: bool| {
            let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
            let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
            let tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
            quic_of(tls, early)
        };
        let exact = |n: &str| vec![crate::conf::ServerName::Exact(n.into())];
        let (default, virtual_) = (quic(false), quic(true));
        let servers = vec![
            Choice { names: exact("localhost"), reject: true, quic: None },
            Choice { names: exact("virtual"), reject: false, quic: Some(virtual_.clone()) },
            Choice { names: exact("bare"), reject: false, quic: None },
        ];
        let crypto = Crypto {
            default: default.clone(),
            by_name: by_name(&servers),
            servers,
            fallback: Some(Choice { names: Vec::new(), reject: true, quic: None }),
            id_limit: 2,
        };
        let code = |r: Result<&Quic, quinn_proto::TransportError>| r.err().map(|e| e.code);
        assert_eq!(code(crypto.chosen(&hello(None))), Some(quinn_proto::TransportErrorCode::crypto(0x70)));
        assert_eq!(code(crypto.chosen(&hello(Some("other")))), Some(quinn_proto::TransportErrorCode::crypto(0x70)));
        assert_eq!(code(crypto.chosen(&hello(Some("localhost")))), Some(quinn_proto::TransportErrorCode::crypto(0x70)));
        assert!(crypto.chosen(&hello(Some("Virtual."))).is_ok_and(|q| Arc::ptr_eq(&q.0, &virtual_.0) && q.1));
        assert!(crypto.chosen(&hello(Some("bare"))).is_ok_and(|q| Arc::ptr_eq(&q.0, &default.0) && !q.1));
    }

    #[test]
    fn a_handshake_message_split_over_two_packet_number_spaces_is_an_error() {
        use quinn::crypto::{ClientConfig, ServerConfig, Session};
        use quinn_proto::SpaceId::{Data, Handshake, Initial};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let params = quinn_proto::transport_parameters::TransportParameters::read(quinn::Side::Server, &mut &[][..]).unwrap();
        let written = |session: &mut dyn Session| {
            let mut out = Vec::new();
            session.write_handshake(&mut out);
            out
        };
        let peers = || {
            let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
            let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
            let mut tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider()).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
            client.alpn_protocols = vec![b"h3".to_vec()];
            let client = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap());
            let server = Arc::new(Crypto { default: quic_of(tls, false), servers: Vec::new(), by_name: ByName::default(), fallback: None, id_limit: 2 });
            let (mut client, mut server) = (client.start_session(1, "localhost", &params).unwrap(), server.start_session(1, &params));
            let hello = written(&mut *client);
            let (start, end) = hello.split_at(hello.len() / 2);
            server.read_handshake(start, Initial).unwrap();
            server.read_handshake(end, Initial).unwrap();
            client.read_handshake(&written(&mut *server), Initial).unwrap();
            let flight = written(&mut *server);
            (client, server, flight)
        };
        let halves = |session: &mut dyn Session, message: &[u8], second| {
            let (start, end) = message.split_at(message.len() / 2);
            session.read_handshake(start, Handshake).unwrap();
            session.read_handshake(end, second).map(|_| session.is_handshaking()).map_err(|e| e.code)
        };
        let unexpected = Err(quinn_proto::TransportErrorCode::crypto(10));

        let (mut client, _, flight) = peers();
        assert_eq!(halves(&mut *client, &flight, Data), unexpected);

        for (second, result) in [(Handshake, Ok(false)), (Data, unexpected)] {
            let (mut client, mut server, flight) = peers();
            assert_eq!(halves(&mut *client, &flight, Handshake), Ok(false));
            let mut finished = written(&mut *client);
            finished.extend(written(&mut *client));
            assert_eq!(halves(&mut *server, &finished, second), result);
        }
    }

    #[test]
    fn a_resumed_quic_session_is_reused_and_takes_early_data() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.session_storage = rustls::server::ServerSessionMemoryCache::new(16);
        tls.max_early_data_size = u32::MAX;
        crate::tls::noting(&mut tls);
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        client.enable_early_data = true;
        client.resumption = rustls::client::Resumption::in_memory_sessions(8);
        let seen = crate::stream::block_on(async {
            let server = quinn::ServerConfig::with_crypto(Arc::new(Crypto { default: quic_of(tls, true), servers: Vec::new(), by_name: ByName::default(), fallback: None, id_limit: 2 }));
            let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
            let at = endpoint.local_addr().unwrap();
            let (tell, mut told) = mpsc::unbounded_channel();
            crate::clock::spawn_local(async move {
                while let Some(incoming) = endpoint.accept().await {
                    let mut connecting = incoming.accept().unwrap();
                    let data = connecting.handshake_data().await.unwrap().downcast::<Handshake>().unwrap();
                    let (conn, _) = connecting.into_0rtt().ok().unwrap();
                    let _ = tell.send((data.reused, data.early, data.server_name));
                    crate::clock::spawn_local(async move { conn.closed().await });
                }
            });
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap())));
            let first = endpoint.connect(at, "localhost").unwrap().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            first.close(0u32.into(), b"");
            let (second, accepted) = endpoint.connect(at, "localhost").unwrap().into_0rtt().ok().unwrap();
            let early = accepted.await;
            second.close(0u32.into(), b"");
            (told.recv().await.unwrap(), told.recv().await.unwrap(), early)
        });
        assert_eq!(seen, ((false, true, None), (true, true, None), true));
    }

    fn configured(dir: &std::path::Path, server: &str) -> Arc<Config> {
        std::fs::create_dir_all(dir).unwrap();
        let text = format!("events {{ }} http {{ log_format s '$uri:$status:$request_completion'; server {{ listen 127.0.0.1:1; access_log {} s; {server} }} }}", dir.join("access.log").display());
        Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), dir).unwrap())
    }

    fn head(path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        let mut block = vec![0, 0];
        for (n, v) in [(":method", "GET"), (":scheme", "https"), (":path", path), (":authority", "localhost")].iter().chain(extra) { literal(&mut block, n.as_bytes(), v.as_bytes()); }
        let mut out = Vec::new();
        frame(&mut out, HEADERS, &block);
        out
    }

    async fn status(recv: &mut RecvStream) -> Option<String> {
        let mut frames = Frames::default();
        let Some(Ok((HEADERS, block))) = read_checked(recv, &mut frames, None, true).await else { return None };
        let fields = decode(&Table::default(), &block).ok()?;
        fields.into_iter().find(|f| f.0 == b":status").map(|f| String::from_utf8(f.1).unwrap())
    }

    #[test]
    fn a_stream_stopped_while_its_answer_waits_on_the_upstream_ends_it_with_499() {
        let (upstream, _held) = crate::http::tests::listening(|_, s, held: &Arc<Mutex<Vec<std::net::TcpStream>>>| held.lock().unwrap().push(s));
        let dir = std::env::temp_dir().join(format!("twinx-h3-stopped-{}", std::process::id()));
        let log = dir.join("access.log");
        let watched = log.clone();
        over_quic(configured(&dir, &format!("location / {{ proxy_pass http://{upstream}; }}")), |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&head("/x", &[])).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            recv.stop(0x10c_u32.into()).unwrap();
            for _ in 0..500 {
                if std::fs::read_to_string(&watched).is_ok_and(|l| !l.is_empty()) { break }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
        let logged = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(logged, "/x:499:\n");
    }

    #[test]
    fn a_stream_reset_in_its_body_or_stopped_in_its_answer_ends_the_request() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-ends-{}", std::process::id()));
        let log = dir.join("access.log");
        let watched = log.clone();
        let config = configured(&dir, &format!("location / {{ root {}; dav_methods PUT; }}", dir.display()));
        std::fs::write(dir.join("large"), vec![b'x'; 4 << 20]).unwrap();
        let got = Rc::new(RefCell::new(None));
        let seen = got.clone();
        over_quic(config, |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&head("/large", &[])).await.unwrap();
            send.finish().unwrap();
            let answered = status(&mut recv).await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            recv.stop(0x10c_u32.into()).unwrap();
            for _ in 0..500 {
                if std::fs::read_to_string(&watched).is_ok_and(|l| !l.is_empty()) { break }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let mut out = Vec::new();
            let mut block = vec![0, 0];
            for (n, v) in [(":method", "PUT"), (":scheme", "https"), (":path", "/put"), (":authority", "localhost"), ("content-length", "10")] { literal(&mut block, n.as_bytes(), v.as_bytes()); }
            frame(&mut out, HEADERS, &block);
            frame(&mut out, DATA, b"four");
            send.write_all(&out).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            send.reset(0x10c_u32.into()).unwrap();
            let reset = tokio::time::timeout(std::time::Duration::from_secs(5), recv.received_reset()).await.ok().and_then(|r| r.ok().flatten()).map(u64::from);
            for _ in 0..500 {
                if std::fs::read_to_string(&watched).is_ok_and(|l| l.lines().count() == 2) { break }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            *seen.borrow_mut() = Some((answered, reset));
        });
        let logged = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((got.borrow().clone(), logged.as_str()), (Some((Some("200".to_string()), Some(u64::from(INTERNAL_ERROR)))), "/large:200:\n/put:400:\n"));
    }

    #[test]
    fn a_body_unlike_its_declared_length_is_a_bad_request() {
        use std::io::{Read, Write};
        let (upstream, _told) = crate::http::tests::listening(|_, mut s, _: &Arc<Mutex<()>>| {
            let _ = s.read(&mut [0; 4096]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let dir = std::env::temp_dir().join(format!("twinx-h3-declared-{}", std::process::id()));
        let statuses = Rc::new(RefCell::new(Vec::new()));
        let seen = statuses.clone();
        over_quic(configured(&dir, &format!("location / {{ proxy_pass http://{upstream}; }}")), |conn| async move {
            for (length, body) in [("5", "TEST"), ("3", "TEST"), ("4", "TEST")] {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                let mut out = head("/", &[("content-length", length)]);
                frame(&mut out, DATA, body.as_bytes());
                send.write_all(&out).await.unwrap();
                send.finish().unwrap();
                seen.borrow_mut().push(status(&mut recv).await);
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(*statuses.borrow(), [Some("400".to_string()), Some("400".to_string()), Some("200".to_string())]);
    }

    #[test]
    fn an_hq_interop_stream_is_answered_as_http_0_9() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-hq-{}", std::process::id()));
        let got = Rc::new(RefCell::new(Vec::new()));
        let seen = got.clone();
        over_quic_with(configured(&dir, "location / { return 200 \"hq $uri\"; }"), HQ, |conn| async move {
            for path in ["/a", "/b"] {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(format!("GET {path}\r\n").as_bytes()).await.unwrap();
                send.finish().unwrap();
                let body = tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_to_end(1 << 16)).await.unwrap().unwrap();
                seen.borrow_mut().push(String::from_utf8(body).unwrap());
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(*got.borrow(), ["hq /a", "hq /b"]);
    }

    #[test]
    fn the_alpn_offered_follows_http3_and_http3_hq() {
        let level = |http3, http3_hq| alpn(&crate::conf::Level { http3, http3_hq, ..crate::conf::Level::default() });
        assert_eq!(level(true, false), [b"h3".to_vec()]);
        assert_eq!(level(true, true), [b"h3".to_vec(), HQ.to_vec()]);
        assert_eq!(level(false, true), [HQ.to_vec()]);
        assert!(level(false, false).is_empty());
    }

    #[test]
    fn a_transport_parameter_is_replaced_or_added() {
        let mut params = Vec::new();
        for (id, value) in [(0x08u64, &[0x40, 0x64][..]), (0x0e, &[0x05]), (0x1b, &[])] {
            varint(&mut params, id);
            varint(&mut params, value.len() as u64);
            params.extend_from_slice(value);
        }
        assert_eq!(with_parameter(&params, 0x0e, 2), [0x08, 0x02, 0x40, 0x64, 0x1b, 0x00, 0x0e, 0x01, 0x02]);
        assert_eq!(with_parameter(&params[..4], 0x0e, 300), [0x08, 0x02, 0x40, 0x64, 0x0e, 0x02, 0x41, 0x2c]);
        assert_eq!(with_parameter(&[], 0x0e, 5), [0x0e, 0x01, 0x05]);
    }

    #[test]
    fn a_body_waiting_on_limit_req_is_not_read_past_the_stream_flow_control() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-held-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x"), "x").unwrap();
        let text = format!("events {{ }} http {{ limit_req_zone $binary_remote_addr zone=h3_held:1m rate=1r/m; server {{ listen 127.0.0.1:1; access_log off; location / {{ limit_req zone=h3_held burst=2; root {}; dav_methods PUT; client_max_body_size 8m; }} }} }}", dir.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
        let got = Rc::new(RefCell::new(None));
        let seen = got.clone();
        over_quic(config, |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&head("/x", &[])).await.unwrap();
            send.finish().unwrap();
            let first = status(&mut recv).await;
            let (mut send, _recv) = conn.open_bi().await.unwrap();
            let body = vec![b'a'; 4 << 20];
            let mut block = vec![0, 0];
            for (n, v) in [(":method", "PUT"), (":scheme", "https"), (":path", "/y"), (":authority", "localhost"), ("content-length", &body.len().to_string())] { literal(&mut block, n.as_bytes(), v.as_bytes()); }
            let mut out = Vec::new();
            frame(&mut out, HEADERS, &block);
            frame(&mut out, DATA, &body);
            let held = tokio::time::timeout(std::time::Duration::from_secs(3), send.write_all(&out)).await.is_err();
            *seen.borrow_mut() = Some((first, held));
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(*got.borrow(), Some((Some("200".to_string()), true)));
    }

    #[test]
    fn a_body_left_unread_after_the_answer_is_stopped_and_cancelled() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-unread-{}", std::process::id()));
        let got = Rc::new(RefCell::new(None));
        let seen = got.clone();
        over_quic(configured(&dir, "location / { return 200 ok; }"), |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let mut out = head("/", &[]);
            frame(&mut out, DATA, b"more");
            send.write_all(&out).await.unwrap();
            let answered = status(&mut recv).await;
            let stopped = tokio::time::timeout(std::time::Duration::from_secs(5), send.stopped()).await.ok().and_then(|s| s.ok().flatten()).map(u64::from);
            let mut cancelled = Vec::new();
            while cancelled.len() < 2 {
                let Ok(Ok(mut uni)) = tokio::time::timeout(std::time::Duration::from_secs(5), conn.accept_uni()).await else { break };
                let mut kind = [0];
                if uni.read_exact(&mut kind).await.is_ok() && kind[0] == DECODER {
                    cancelled.resize(2, 0);
                    let _ = uni.read_exact(&mut cancelled[1..]).await;
                    cancelled[0] = kind[0];
                }
            }
            *seen.borrow_mut() = Some((answered, stopped, cancelled));
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.borrow().clone(), Some((Some("200".to_string()), Some(u64::from(NO_ERROR)), vec![DECODER, 0x40])));
    }

    #[test]
    fn a_stream_reset_before_its_headers_are_read_is_reset_in_turn() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-early-reset-{}", std::process::id()));
        let got = Rc::new(RefCell::new(None));
        let seen = got.clone();
        over_quic(configured(&dir, "location / { return 200 ok; }"), |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&[HEADERS as u8]).await.unwrap();
            send.reset(0x010c_u32.into()).unwrap();
            let reset = tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_chunk(usize::MAX, true)).await;
            let reset = matches!(reset, Ok(Err(quinn::ReadError::Reset(code))) if u64::from(code) == u64::from(NO_ERROR));
            *seen.borrow_mut() = Some((reset, conn.close_reason().is_none()));
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(*got.borrow(), Some((true, true)));
    }

    thread_local! { pub(super) static SHORT: Cell<usize> = const { Cell::new(0) } }

    #[test]
    fn a_file_and_its_log_line_are_the_same_on_the_short_and_the_usual_path() {
        let _stopped = crate::clock::stop();
        let dir = std::env::temp_dir().join(format!("twinx-h3-files-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("dir")).unwrap();
        for (name, len) in [("empty", 0), ("a.html", 5), ("b", 16384), ("c", 16385), ("moved.css", 9), ("dir/index.html", 6)] {
            std::fs::write(dir.join(name), vec![b'x'; len]).unwrap();
            std::fs::File::options().write(true).open(dir.join(name)).unwrap().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000)).unwrap();
        }
        let of = |method: &str, path: &str, more: &[(&str, &str)]| {
            let mut block = vec![0, 0];
            for (n, v) in [(":method", method), (":scheme", "https"), (":path", path), (":authority", "h:81"), ("referer", "http://r/\"")].iter().chain(more) { literal(&mut block, n.as_bytes(), v.as_bytes()); }
            let mut out = Vec::new();
            frame(&mut out, HEADERS, &block);
            out
        };
        let asked = [
            of("GET", "/empty", &[]), of("GET", "/a.html?a=1", &[]), of("GET", "/b", &[]), of("HEAD", "/c", &[]), of("HEAD", "/a.html", &[]), of("GET", "/t", &[]), of("GET", "/full/a.html", &[]),
            of("HEAD", "/t", &[]), of("GET", "/c", &[]), of("GET", "/none", &[]), of("GET", "/dir", &[]), of("GET", "/dir/?a=1", &[]), of("GET", "/a.html", &[("range", "bytes=1-2")]),
        ];
        for (outside, lines, shortly) in [("", "", 8), ("", "etag off; server_tokens off; add_header X-A 1; add_header Connection close; keepalive_timeout 5 9;", 8), ("http3_stream_buffer_size 4k;", "open_file_cache max=9; sendfile on;", 7), ("", "expires max; add_header Cache-Control public;", 8), ("", "expires epoch;", 8), ("", "expires modified 1h;", 8), ("", "try_files $uri /a.html =404;", 10), ("", "try_files $uri $uri/ =404;", 8), ("", "try_files $uri /moved.css;", 10)] {
            for window in [None, Some(100u32)] {
                let mut tries = 0;
                let told = loop {
                    let second = crate::clock::seconds();
                    let mut told = Vec::new();
                    for usual in ["", "allow all;"] {
                        for name in ["log", "errors"] { let _ = std::fs::remove_file(dir.join(name)); }
                        let http = format!("events {{ }} http {{ {outside} log_format f '$request $uri $status $bytes_sent $body_bytes_sent $request_length $connection_requests $host $http_referer $http_user_agent $http_host $server_protocol $scheme $server_name $server_port $http_x_forwarded_for $upstream_addr'; access_log {0}/log f; error_log {0}/errors; ssl_reject_handshake on; server {{ listen 127.0.0.1:2; server_name first; }} server {{ listen 127.0.0.1:1 quic; server_name own; root {0}; location / {{ {usual} {lines} }} location /t {{ {usual} return 404 fixed; }} location = /moved.css {{ {usual} expires modified -1h; add_header X-M 1; }} location /full/ {{ {usual} access_log /dev/full; alias {0}/; }} }} }}", dir.display());
                        let config = Arc::new(crate::conf::build(&crate::config::parse(&http, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
                        let (seen, asked) = (Rc::new(RefCell::new(Vec::new())), &asked);
                        let got = seen.clone();
                        SHORT.set(0);
                        over_quic(config, |conn| async move {
                            if let Some(window) = window { conn.set_receive_window(window.into()); }
                            for asked in asked { got.borrow_mut().extend(answers(&conn, std::slice::from_ref(asked)).await); }
                        });
                        assert_eq!(SHORT.take(), if usual.is_empty() { shortly } else { 0 }, "{outside} {lines}");
                        let errors = std::fs::read_to_string(dir.join("errors")).unwrap();
                        let alert = errors.split_once("[alert]").unwrap().1.split_once(": *").unwrap().1.split_once(' ').unwrap().1.lines().next().unwrap().to_string();
                        assert!(alert.contains("server: own, request: \"GET /full/a.html HTTP/3.0\", host: \"h:81\""), "{alert}");
                        told.push((seen.take(), std::fs::read_to_string(dir.join("log")).unwrap(), alert));
                    }
                    tries += 1;
                    if told[0] == told[1] || crate::clock::seconds() == second || tries == 9 { break told }
                };
                assert_eq!(told[0].1.lines().count(), asked.len() - 1, "{}", told[0].1);
                assert_eq!(told[0], told[1], "{outside} {lines}");
                assert_eq!(told[0].1.matches(" HTTP/3.0 /moved.css 200 ").count(), if lines.contains("moved") { 3 } else { 0 }, "{}", told[0].1);
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    thread_local! { pub(super) static PLAIN: Cell<usize> = const { Cell::new(0) } }

    #[test]
    fn a_large_file_and_its_log_line_are_the_same_on_the_plain_and_the_usual_path() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-plain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..60_000).flat_map(|i| format!("{i:07},").into_bytes()).collect();
        std::fs::write(dir.join("large"), &data).unwrap();
        let mut told = Vec::new();
        for (usual, plain) in [("", 2), ("limit_rate 999m;", 0)] {
            let log = dir.join("access.log");
            let _ = std::fs::remove_file(&log);
            let config = configured(&dir, &format!("root {}; location / {{ {usual} }}", dir.display()));
            let (seen, got) = (Rc::new(RefCell::new(Vec::new())), &data);
            let bodies = seen.clone();
            PLAIN.set(0);
            over_quic(config, |conn| async move {
                for (extra, from, to) in [(&[][..], 0, got.len()), (&[("range", "bytes=40000-399999")][..], 40_000, 400_000)] {
                    let (mut send, mut recv) = conn.open_bi().await.unwrap();
                    send.write_all(&head("/large", extra)).await.unwrap();
                    send.finish().unwrap();
                    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), recv.read_to_end(1 << 20)).await.unwrap().unwrap();
                    let (mut at, mut body, mut blocks) = (0, Vec::new(), 0);
                    while at < answer.len() {
                        let (kind, length) = (read_varint(&answer, &mut at).unwrap(), read_varint(&answer, &mut at).unwrap() as usize);
                        if kind == DATA { body.extend_from_slice(&answer[at..at + length]) } else { blocks += 1 }
                        at += length;
                    }
                    assert!(blocks == 1 && body == got[from..to], "{usual} {from} {}", body.len());
                    bodies.borrow_mut().push(body.len());
                }
            });
            assert_eq!(PLAIN.take(), plain, "{usual}");
            told.push((seen.take(), std::fs::read_to_string(&log).unwrap()));
        }
        assert_eq!(told[0], told[1]);
        assert_eq!(told[0].1, "/large:200:OK\n/large:206:OK\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn used(short: &crate::http::Short) -> bool {
        matches!(short, crate::http::Short::Text(text) if text.used_over_h3())
    }

    fn quiet(dir: &std::path::Path, http: &str, location: &str) -> Arc<Config> {
        let text = format!("events {{ }} http {{ access_log off; ssl_reject_handshake on; {http} server {{ listen 127.0.0.1:1 quic; location / {{ {location} }} }} }}");
        Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), dir).unwrap())
    }

    async fn answers(conn: &Connection, asked: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut streams = Vec::new();
        for asked in asked {
            let (mut send, recv) = conn.open_bi().await.unwrap();
            send.write_all(asked).await.unwrap();
            send.finish().unwrap();
            streams.push(recv);
        }
        let mut answers = Vec::new();
        for mut recv in streams {
            answers.push(tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_to_end(1 << 16)).await.unwrap().unwrap());
        }
        answers
    }

    #[test]
    fn a_text_is_answered_alike_on_the_short_and_the_usual_path() {
        let _stopped = crate::clock::stop();
        let long = "x".repeat(1200);
        let data = |head: Vec<u8>| { let mut out = head; frame(&mut out, DATA, b"four"); out };
        let of = |fields: &[(&str, &str)]| {
            let mut block = vec![0, 0];
            for (n, v) in fields { literal(&mut block, n.as_bytes(), v.as_bytes()); }
            let mut out = Vec::new();
            frame(&mut out, HEADERS, &block);
            out
        };
        let cases = [
            (head("/", &[]), true), (head("/a?b=c", &[("user-agent", "x"), ("cookie", "a=b"), ("cookie", "c=d"), ("priority", "u=1")]), true),
            (head("/", &[("x-any", "1")]), false), (head("/", &[("host", "localhost")]), false), (head("/", &[("user-agent", &long)]), false),
            (head("/", &[(":method", "GET")]), false), (head("/%41", &[]), false), (data(head("/", &[])), false),
            (of(&[(":method", "HEAD"), (":scheme", "https"), (":path", "/"), (":authority", "a")]), false),
            (of(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("host", "a")]), false),
            (of(&[(":method", "GET"), (":scheme", "https"), (":authority", "a")]), false),
            (of(&[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("accept", "x"), (":authority", "a")]), false),
        ];
        let dir = std::env::temp_dir();
        for lines in ["return 200 ok;", "add_header X-A 1; add_header Connection close; server_tokens off; return 404 none;", "types { } default_type a/b; return 503 busy;"] {
            let mut got = Vec::new();
            for before in ["", "set $x 1;"] {
                let config = quiet(&dir, "", &format!("{before} {lines}"));
                let (kept, seen, cases) = (config.clone(), Rc::new(RefCell::new(Vec::new())), &cases);
                let answered = seen.clone();
                over_quic(config, |conn| async move {
                    for (asked, takes) in cases {
                        let answer = answers(&conn, std::slice::from_ref(asked)).await;
                        let used = kept.servers[0].locations[0].level.short.as_deref().is_some_and(used);
                        assert_eq!(used, *takes && before.is_empty(), "{lines} {asked:?}");
                        answered.borrow_mut().extend(answer);
                    }
                });
                got.push(seen.take());
            }
            assert!(got[0].iter().all(|a| !a.is_empty()));
            assert_eq!(got[0], got[1], "{lines}");
        }
    }

    #[test]
    fn the_last_request_of_a_connection_takes_the_usual_path() {
        let config = quiet(&std::env::temp_dir(), "keepalive_requests 2;", "return 200 ok;");
        let kept = config.clone();
        over_quic(config, |conn| async move {
            for short in [true, false] {
                assert!(!answers(&conn, &[head("/", &[])]).await[0].is_empty());
                assert_eq!(kept.servers[0].locations[0].level.short.as_deref().is_some_and(used), short);
            }
            let closed = tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed()).await.unwrap();
            assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code == quinn::VarInt::from(NO_ERROR)), "{closed:?}");
        });
    }

    #[test]
    fn a_text_longer_than_the_window_of_the_client_arrives_whole() {
        let text = "x".repeat(4000);
        over_quic(quiet(&std::env::temp_dir(), "", &format!("return 200 {text};")), |conn| async move {
            conn.set_receive_window(100u32.into());
            for answer in answers(&conn, &vec![head("/", &[]); 20]).await { assert!(answer.ends_with(text.as_bytes())); }
        });
    }

    #[test]
    fn a_stream_reset_while_the_short_path_reads_it_is_reset_in_turn() {
        over_quic(quiet(&std::env::temp_dir(), "", "return 200 ok;"), |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&head("/", &[])).await.unwrap();
            send.reset(0x010c_u32.into()).unwrap();
            let reset = tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_chunk(usize::MAX, true)).await;
            assert!(matches!(reset, Ok(Err(quinn::ReadError::Reset(code))) if u64::from(code) == u64::from(NO_ERROR)), "{reset:?}");
        });
    }

    #[test]
    fn frames_are_skipped_or_streamed_before_they_are_whole() {
        let empty = RefCell::new(Table::default());
        let mut frames = Frames::default();
        varint(&mut frames.buf, 0x21);
        varint(&mut frames.buf, (1 << 62) - 1);
        frames.buf.extend_from_slice(b"junk");
        assert_eq!(frames.next(&mut None, true), Some(Ok((0x21, Vec::new()))));
        assert_eq!(frames.next(&mut None, true), None);
        assert!(frames.buf.is_empty());
        assert_eq!(frames.skip, (1 << 62) - 5);
        let mut frames = Frames::default();
        varint(&mut frames.buf, DATA);
        varint(&mut frames.buf, (1 << 62) - 1);
        frames.buf.extend_from_slice(b"abc");
        assert_eq!(frames.next(&mut None, false), Some(Ok((DATA, Vec::new()))));
        assert_eq!(frames.next(&mut None, false), Some(Ok((DATA, b"abc".to_vec()))));
        assert_eq!(frames.next(&mut None, false), None);
        frames.buf.extend_from_slice(b"de");
        assert_eq!(frames.next(&mut None, false), Some(Ok((DATA, b"de".to_vec()))));
        assert_eq!(frames.data, (1 << 62) - 6);
        let mut frames = Frames::default();
        varint(&mut frames.buf, HEADERS);
        varint(&mut frames.buf, 4);
        frames.buf.extend_from_slice(&[0, 0]);
        assert_eq!(frames.next(&mut None, false), Some(Ok((HEADERS, Vec::new()))));
        assert_eq!(frames.next(&mut None, false), None);
        assert_eq!(frames.skip, 2);
        let mut frames = Frames::default();
        varint(&mut frames.buf, HEADERS);
        varint(&mut frames.buf, 1_000_000);
        frames.buf.extend_from_slice(&[0, 0, 0xd1]);
        let mut scan = Scan::new(&empty, 512, 24, usize::MAX);
        assert_eq!(frames.next(&mut Some(&mut scan), true), None);
        frames.buf.push(0x26);
        frames.buf.extend_from_slice(b"x-long");
        frames.buf.extend_from_slice(&[0x7f, 0xd9, 0x03]);
        assert_eq!(frames.next(&mut Some(&mut scan), true), Some(Err(Broken::Field(EXCESSIVE_LOAD))));
        let mut frames = Frames::default();
        frame(&mut frames.buf, HEADERS, &[0, 0, 0xd1]);
        let mut scan = Scan::new(&empty, 512, 24, usize::MAX);
        assert_eq!(frames.next(&mut Some(&mut scan), true), Some(Ok((HEADERS, vec![0, 0, 0xd1]))));
        assert!(frames.idle());
    }

    #[test]
    fn a_body_that_stops_arriving_is_reset_after_client_body_timeout() {
        let (upstream, _held) = crate::http::tests::listening(|_, s, held: &Arc<Mutex<Vec<std::net::TcpStream>>>| held.lock().unwrap().push(s));
        let dir = std::env::temp_dir().join(format!("twinx-h3-body-timeout-{}", std::process::id()));
        let got = Rc::new(RefCell::new(None));
        let seen = got.clone();
        over_quic(configured(&dir, &format!("client_body_timeout 1s; location / {{ proxy_pass http://{upstream}; }}")), |conn| async move {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let mut out = head("/", &[("content-length", "10")]);
            frame(&mut out, DATA, b"TEST");
            send.write_all(&out).await.unwrap();
            let started = Instant::now();
            let reset = tokio::time::timeout(std::time::Duration::from_secs(10), recv.read_chunk(usize::MAX, true)).await;
            let reset = matches!(reset, Ok(Err(quinn::ReadError::Reset(code))) if u64::from(code) == u64::from(GENERAL_PROTOCOL_ERROR));
            *seen.borrow_mut() = Some((reset, started.elapsed() >= std::time::Duration::from_millis(900)));
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(*got.borrow(), Some((true, true)));
    }

    #[test]
    fn requests_that_come_together_are_answered_while_one_of_them_waits_for_its_head() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-together-{}", std::process::id()));
        over_quic(configured(&dir, "location / { return 200 $uri; }"), |conn| async move {
            let (mut asked, mut late) = (Vec::new(), None);
            for i in 0..32 {
                let (mut send, recv) = conn.open_bi().await.unwrap();
                let head = head(&format!("/{i}"), &[]);
                if i == 7 {
                    send.write_all(&head[..9]).await.unwrap();
                    late = Some((send, recv, head));
                } else {
                    send.write_all(&head).await.unwrap();
                    send.finish().unwrap();
                    asked.push((i, recv));
                }
            }
            let answered = |i: usize, mut recv: RecvStream| async move {
                let mut frames = Frames::default();
                assert!(matches!(read_checked(&mut recv, &mut frames, None, true).await, Some(Ok((HEADERS, _)))));
                let mut body = Vec::new();
                while let Some(Ok((DATA, data))) = read_frame(&mut recv, &mut frames).await { body.extend(data); }
                assert_eq!(body, format!("/{i}").into_bytes());
            };
            for (i, recv) in asked { answered(i, recv).await; }
            let (mut send, recv, head) = late.unwrap();
            send.write_all(&head[9..]).await.unwrap();
            send.finish().unwrap();
            answered(7, recv).await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requests_of_one_connection_share_nothing_but_their_buffers() {
        let dir = std::env::temp_dir().join(format!("twinx-h3-buffers-{}", std::process::id()));
        let long = "v".repeat(3000);
        let cases = [("/a", "one", ""), ("/bb", "", "x"), ("/c", &long, "third"), ("/d", "4", &long), ("/eee", "", "")];
        over_quic(configured(&dir, "location / { add_header X-U $uri; add_header X-A $http_x_a; return 200 $http_x_b$request_method; }"), |conn| async move {
            for (path, a, b) in cases.into_iter().chain(cases) {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                let named = [("x-a", a), ("x-b", b)];
                send.write_all(&head(path, &named)).await.unwrap();
                send.finish().unwrap();
                let mut frames = Frames::default();
                let Some(Ok((HEADERS, block))) = read_checked(&mut recv, &mut frames, None, true).await else { panic!("no head") };
                let fields = decode(&Table::default(), &block).unwrap();
                let value = |name: &str| fields.iter().find(|f| f.0 == name.as_bytes()).map(|f| String::from_utf8(f.1.clone()).unwrap());
                assert_eq!((value(":status").as_deref(), value("x-u").as_deref(), value("x-a").as_deref()), (Some("200"), Some(path), Some(a).filter(|a| !a.is_empty())));
                let mut body = Vec::new();
                while let Some(Ok((DATA, data))) = read_frame(&mut recv, &mut frames).await { body.extend(data); }
                assert_eq!(body, format!("{b}GET").into_bytes());
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parts_are_taken_in_the_order_they_came() {
        let part = |n: u8| Part { data: vec![n], ..Part::default() };
        let mut parts = Parts::default();
        parts.push(part(1));
        parts.push(part(2));
        assert_eq!(parts.pop(), Some(part(1)));
        parts.push(part(3));
        assert_eq!([parts.pop(), parts.pop(), parts.pop()], [Some(part(2)), Some(part(3)), None]);
        for len in [0, 63, 64, 16383, 16384] {
            let mut out = Vec::new();
            frame(&mut out, HEADERS, &vec![0; len]);
            assert_eq!(out.len(), framed(len));
        }
    }

    #[test]
    fn varints() {
        for v in [0, 63, 64, 16383, 16384, 1 << 30, (1 << 62) - 1] {
            let mut out = Vec::new();
            varint(&mut out, v);
            assert_eq!(read_varint(&out, &mut 0), Some(v));
        }
        let mut out = Vec::new();
        varint(&mut out, 494_878_333);
        assert_eq!(out, [0x9d, 0x7f, 0x3e, 0x7d]);
        assert_eq!(read_varint(&[0x40], &mut 0), None);
    }

    fn decode(table: &Table, block: &[u8]) -> Result<Fields, u32> {
        let (_, base, at) = table.prefix(block)?;
        table.fields(block, at, base, 8192, usize::MAX).map(|b| b.fields().map(|(n, v)| (n.to_vec(), v.to_vec())).collect())
    }

    fn texts(fields: &Fields) -> Vec<String> {
        fields.iter().map(|(n, v)| format!("{}: {}", String::from_utf8_lossy(n), String::from_utf8_lossy(v))).collect()
    }

    #[test]
    fn field_sections() {
        let table = Table::default();
        let block = [&[0x00, 0x00, 0xd1, 0xd7, 0x51, 0x02, b'/', b'a', 0x50, 0x01, b'h'][..], &[0x23, b'x', b'-', b'a', 0x01, b'b'], &[0x2f, 0x05, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff, 0x01, b'1']].concat();
        let fields = decode(&table, &block).unwrap();
        assert_eq!(texts(&fields), [":method: GET", ":scheme: https", ":path: /a", ":authority: h", "x-a: b", "www.example.com: 1"]);
        assert!(decode(&table, &[0x01, 0x00]).is_err());
        assert!(decode(&table, &[0x00, 0x00, 0xff, 0x7f]).is_err());
        assert!(decode(&table, &[0x00, 0x00, 0x10]).is_err());
        assert!(decode(&table, &[0x00, 0x00, 0x51, 0x05, b'/']).is_err());
        assert_eq!(table.fields(&[0x23, b'x', b'-', b'a', 0x01, b'b'], 0, 0, 2, usize::MAX).unwrap_err(), EXCESSIVE_LOAD);
        let empty = RefCell::new(Table::default());
        let partial = [0x00, 0x00, 0xd1, 0x23, b'x', b'-', b'a', 0x7f, 0xd9, 0x03, b'v'];
        assert_eq!(Scan::new(&empty, 512, usize::MAX, usize::MAX).check(&partial), Err(Broken::Field(EXCESSIVE_LOAD)));
        assert_eq!(Scan::new(&empty, 1024, usize::MAX, usize::MAX).check(&partial), Ok(()));
        let mut scan = Scan::new(&empty, 512, usize::MAX, usize::MAX);
        assert_eq!(scan.check(&partial[..3]), Ok(()));
        assert_eq!(scan.at, 3);
        assert_eq!(scan.check(&partial[..7]), Ok(()));
        assert_eq!(scan.check(&partial), Err(Broken::Field(EXCESSIVE_LOAD)));
        assert_eq!(Scan::new(&empty, 2, usize::MAX, usize::MAX).check(&[0x00, 0x00, 0x23, b'x', b'-', b'a']), Err(Broken::Field(EXCESSIVE_LOAD)));
        let many = [0x00, 0x00, 0xd1, 0xd1, 0x23, b'x', b'-', b'a', 0x01, b'b', 0x23, b'x', b'-'];
        assert_eq!(Scan::new(&empty, 512, 24, usize::MAX).check(&many), Ok(()));
        assert_eq!(Scan::new(&empty, 512, 23, usize::MAX).check(&many), Err(Broken::Large));
        assert_eq!(Scan::new(&empty, 512, usize::MAX, usize::MAX).check(&[0x00, 0x00, 0xff, 0x40]), Err(Broken::Field(DECOMPRESSION_FAILED)));
        let blank = [0x00, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00];
        assert_eq!(Scan::new(&empty, 512, 0, 3).check(&blank), Ok(()));
        assert_eq!(Scan::new(&empty, 512, 0, 2).check(&blank), Err(Broken::Many(0)));
        let named = [0x00, 0x00, 0xd1, 0xc5, 0xc5, 0x23, b'x', b'-', b'a', 0x00];
        assert_eq!(Scan::new(&empty, 512, usize::MAX, 1).check(&named), Ok(()));
        assert_eq!(Scan::new(&empty, 512, usize::MAX, 0).check(&named), Err(Broken::Many(0)));
        let invalid = [0x00, 0x00, 0xd1, 0x23, b'x', b'-', b'A', 0x01, b'b', 0x23, b'x', b'-', b'a', 0x7f, 0x00];
        assert_eq!(Scan::new(&empty, 512, 14, usize::MAX).check(&invalid), Err(Broken::Invalid));
        assert_eq!(Scan::new(&empty, 512, 13, usize::MAX).check(&invalid), Err(Broken::Large));
        assert_eq!(first_refusal([(&b"x-A"[..], &b"b"[..]), (b"x-a", &[b'v'; 600])].into_iter(), 512, usize::MAX), Some(Broken::Invalid));
        assert_eq!(first_refusal([(&b"x-a"[..], &[b'v'; 600][..]), (b"x-A", b"b")].into_iter(), 512, usize::MAX), Some(Broken::Large));
        let answer = encode(103, &[(b"Link", b"</a>")]);
        assert_eq!(decode(&table, &answer).unwrap(), [(b":status".to_vec(), b"103".to_vec()), (b"link".to_vec(), b"</a>".to_vec())]);
        let long = encode(200, &[(b"x-a-long-name", &[b'v'; 200])]);
        assert_eq!(decode(&table, &long).unwrap()[1], (b"x-a-long-name".to_vec(), vec![b'v'; 200]));
        let rare = encode(200, &[(b"X-A", b"{{{{{")]);
        assert!(rare.ends_with(b"\x05{{{{{"));
        let mut huffman = Vec::new();
        literal(&mut huffman, b"x-a", b"aaaaa");
        assert_eq!(huffman, [0x23, b'x', b'-', b'a', 0x84, 0x18, 0xc6, 0x31, 0xff]);
    }

    fn instruct(table: &mut Table, bytes: &[u8]) -> Result<usize, u32> {
        let mut at = 0;
        while at < bytes.len() {
            let mut used = 0;
            match table.instruction(&bytes[at..], &mut used, 512) {
                Ok(()) => at += used,
                Err(Short::More) => break,
                Err(Short::Bad(code)) => return Err(code),
            }
        }
        Ok(at)
    }

    #[test]
    fn encoder_instructions() {
        let mut table = Table::default();
        assert_eq!(instruct(&mut table, &[0x3f, 0xe1, 0x1f]), Ok(3));
        assert_eq!(table.capacity, 4096);
        assert_eq!(instruct(&mut table, &[0x3f, 0xe2, 0x1f]), Err(ENCODER_STREAM_ERROR));
        assert_eq!(instruct(&mut table, &[0x43, b'x', b'-', b'a', 0x01]), Ok(0));
        assert_eq!(instruct(&mut table, &[0x43, b'x', b'-', b'a', 0x01, b'b', 0xc1, 0x02, b'/', b'q', 0x81, 0x01, b'c', 0x01]), Ok(14));
        assert_eq!((table.inserted(), table.size), (4, 36 + 39 + 36 + 39));
        assert_eq!(table.get(3), Some(&(b":path".to_vec(), b"/q".to_vec())));
        assert_eq!(table.get(2), Some(&(b"x-a".to_vec(), b"c".to_vec())));
        assert_eq!(instruct(&mut table, &[0x05]), Err(ENCODER_STREAM_ERROR));
        assert_eq!(instruct(&mut table, &[0x20 | 31, 30]), Ok(2));
        assert_eq!((table.dropped, table.entries.len(), table.size), (3, 1, 39));
        assert_eq!(instruct(&mut table, &[0x01]), Err(ENCODER_STREAM_ERROR));
        assert_eq!(instruct(&mut table, &[0x00]), Ok(1));
        assert_eq!((table.dropped, table.get(4)), (4, Some(&(b":path".to_vec(), b"/q".to_vec()))));
        assert_eq!(instruct(&mut table, &[0x5f, 0xe2, 0x03]), Err(EXCESSIVE_LOAD));
        assert_eq!(instruct(&mut table, &[&[0x41, b'n', 0x1e][..], &[b'v'; 30]].concat()), Err(ENCODER_STREAM_ERROR));
        assert_eq!(instruct(&mut table, &[0x41, b'n', 0x1e, b'v']), Ok(0));
    }

    #[test]
    fn dynamic_references() {
        let mut table = Table::default();
        instruct(&mut table, &[0x3f, 0xe1, 0x1f, 0x43, b'x', b'-', b'a', 0x01, b'b', 0x43, b'x', b'-', b'b', 0x01, b'c']).unwrap();
        assert_eq!(table.required(3), Some(2));
        assert_eq!(table.required(0), Some(0));
        assert_eq!(table.required(1), None);
        assert_eq!(table.required(257), None);
        assert_eq!(texts(&decode(&table, &[0x03, 0x00, 0x80, 0x81]).unwrap()), ["x-b: c", "x-a: b"]);
        assert_eq!(texts(&decode(&table, &[0x03, 0x81, 0x11, 0x00, 0x01, b'd']).unwrap()), ["x-b: c", "x-a: d"]);
        assert_eq!(texts(&decode(&table, &[0x03, 0x00, 0x41, 0x01, b'e']).unwrap()), ["x-a: e"]);
        assert_eq!(decode(&table, &[0x03, 0x00, 0x82]), Err(DECOMPRESSION_FAILED));
        assert_eq!(decode(&table, &[0x03, 0x82]), Err(DECOMPRESSION_FAILED));
        assert_eq!(table.prefix(&[0x05, 0x00]), Ok((4, 4, 2)));
        let shared = RefCell::new(table);
        let refs = [0x03, 0x00, 0x80, 0x81, 0x80];
        assert_eq!(Scan::new(&shared, 512, 12, usize::MAX).check(&refs), Ok(()));
        assert_eq!(Scan::new(&shared, 512, 11, usize::MAX).check(&refs), Err(Broken::Large));
        let post = [0x03, 0x81, 0x11, 0x00, 0x01, b'd', 0x10];
        assert_eq!(Scan::new(&shared, 512, 12, usize::MAX).check(&post), Ok(()));
        assert_eq!(Scan::new(&shared, 512, 11, usize::MAX).check(&post), Err(Broken::Large));
        assert_eq!(Scan::new(&shared, 512, usize::MAX, usize::MAX).check(&[0x03, 0x00, 0x82]), Err(Broken::Field(DECOMPRESSION_FAILED)));
        let mut blocked = Scan::new(&shared, 512, 4, usize::MAX);
        assert_eq!(blocked.check(&[0x05, 0x00, 0x80]), Err(Broken::Blocked(4)));
        instruct(&mut shared.borrow_mut(), &[0x43, b'x', b'-', b'c', 0x01, b'd', 0x43, b'x', b'-', b'd', 0x01, b'e']).unwrap();
        assert_eq!(blocked.check(&[0x05, 0x00, 0x80]), Ok(()));
        assert_eq!(blocked.check(&[0x05, 0x00, 0x80, 0x81]), Err(Broken::Large));
        let mut table = shared.into_inner();
        table.evict(34);
        assert_eq!(decode(&table, &[0x03, 0x00, 0x81]), Err(DECOMPRESSION_FAILED));
    }

    #[test]
    fn a_whole_field_section_is_expanded_up_to_the_limit() {
        let mut table = Table { capacity: MAX_TABLE_CAPACITY, ..Table::default() };
        assert!(table.insert(b"x-a".to_vec(), vec![b'v'; 3997]).is_ok());
        let block = [&[0x02, 0x00][..], &[0x80; 10_000]].concat();
        let (_, base, at) = table.prefix(&block).unwrap();
        let fields = table.fields(&block, at, base, 8192, 32_768).unwrap();
        assert_eq!((fields.ends.len(), fields.bytes.len()), (9, 36_000));
        assert_eq!(first_refusal(fields.fields(), 32_768, usize::MAX), Some(Broken::Large));
        let fields = table.fields(&block[..10], at, base, 8192, 32_000).unwrap();
        assert_eq!((fields.ends.len(), fields.bytes.len()), (8, 32_000));
        assert_eq!(first_refusal(fields.fields(), 32_000, usize::MAX), None);
    }

    #[test]
    fn last_requests() {
        let second = std::time::Duration::from_secs(1);
        assert!(!closing(0, 2, second / 2, second));
        assert!(closing(1, 2, second / 2, second));
        assert!(closing(0, 1000, second * 2, second));
        assert_eq!(goaway(2), [0x07, 0x01, 0x08]);
        assert_eq!(goaway(0), [0x07, 0x01, 0x00]);
    }

    #[test]
    fn frames() {
        let mut out = Vec::new();
        frame(&mut out, HEADERS, b"abc");
        frame(&mut out, 0x21, &[0; 100]);
        assert_eq!(out[..5], [0x01, 0x03, b'a', b'b', b'c']);
        let mut at = 5;
        assert_eq!((read_varint(&out, &mut at), read_varint(&out, &mut at)), (Some(0x21), Some(100)));
    }

    struct Peer {
        endpoint: quinn_proto::Endpoint,
        conn: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)>,
        addr: SocketAddr,
        inbound: Vec<(SocketAddr, Vec<u8>)>,
    }

    fn quic_server() -> (quinn_proto::ServerConfig, rustls::ClientConfig) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let provider = crate::tls::provider();
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let mut tls = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = (*crate::tls::client((false, false, [false, true]), None, None).unwrap()).clone();
        client.alpn_protocols = vec![b"h3".to_vec()];
        (quinn_proto::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap())), client)
    }

    fn quic_peers(token: Option<Vec<u8>>) -> (Peer, Peer, std::time::Instant) {
        quic_peers_offering(token, 0)
    }

    fn quic_peers_offering(token: Option<Vec<u8>>, others: usize) -> (Peer, Peer, std::time::Instant) {
        quic_peers_over(token, others, transport(64 << 10, std::time::Duration::from_secs(75)))
    }

    fn quic_peers_over(token: Option<Vec<u8>>, others: usize, transport: quinn::TransportConfig) -> (Peer, Peer, std::time::Instant) {
        quic_peers_between(token, others, transport, quinn::TransportConfig::default())
    }

    fn quic_peers_between(token: Option<Vec<u8>>, others: usize, transport: quinn::TransportConfig, receiving: quinn::TransportConfig) -> (Peer, Peer, std::time::Instant) {
        let (mut server, mut client) = quic_server();
        client.alpn_protocols.extend(vec![vec![b'x'; 200]; others]);
        server.transport_config(Arc::new(transport));
        let mut config = quinn_proto::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client)).unwrap()));
        config.transport_config(Arc::new(receiving));
        if let Some(token) = token {
            let store = quinn_proto::TokenMemoryCache::default();
            quinn_proto::TokenStore::insert(&store, "localhost", token.into());
            config.token_store(Arc::new(store));
        }
        let endpoint = |server| quinn_proto::Endpoint::new(Arc::new(quinn_proto::EndpointConfig::default()), server, false, Some([0; 32]));
        let now = std::time::Instant::now();
        let mut client = Peer { endpoint: endpoint(None), conn: None, addr: "127.0.0.1:4433".parse().unwrap(), inbound: Vec::new() };
        let server = Peer { endpoint: endpoint(Some(Arc::new(server))), conn: None, addr: "127.0.0.1:443".parse().unwrap(), inbound: Vec::new() };
        client.conn = Some(client.endpoint.connect(now, config, server.addr, "localhost").unwrap());
        (client, server, now)
    }

    fn quic_receive(peer: &mut Peer, other: &mut Peer, now: std::time::Instant) -> bool {
        let inbound = std::mem::take(&mut peer.inbound);
        let got = !inbound.is_empty();
        for (remote, data) in inbound {
            let mut buf = Vec::new();
            match peer.endpoint.handle(now, remote, None, None, data[..].into(), &mut buf) {
                Some(quinn_proto::DatagramEvent::NewConnection(incoming)) => {
                    if let Ok(conn) = peer.endpoint.accept(incoming, now, &mut buf, None) {
                        peer.conn = Some(conn);
                    }
                }
                Some(quinn_proto::DatagramEvent::ConnectionEvent(_, event)) => peer.conn.as_mut().unwrap().1.handle_event(event),
                Some(quinn_proto::DatagramEvent::Response(transmit)) => other.inbound.push((peer.addr, buf[..transmit.size].to_vec())),
                None => {}
            }
        }
        got
    }

    fn quic_send(peer: &mut Peer, other: &mut Peer, now: std::time::Instant) -> bool {
        let mut sent = false;
        if let Some((ch, conn)) = peer.conn.as_mut() {
            while let Some(event) = conn.poll_endpoint_events() {
                if let Some(event) = peer.endpoint.handle_event(*ch, event) {
                    conn.handle_event(event);
                }
            }
            let mut buf = Vec::new();
            while let Some(transmit) = conn.poll_transmit(now, 1, &mut buf) {
                other.inbound.push((peer.addr, buf[..transmit.size].to_vec()));
                buf.clear();
                sent = true;
            }
        }
        sent
    }

    fn quic_drive(client: &mut Peer, server: &mut Peer, now: std::time::Instant) {
        for _ in 0..100 {
            let moved = [quic_receive(client, server, now), quic_send(client, server, now), quic_receive(server, client, now), quic_send(server, client, now)];
            if !moved.contains(&true) {
                return;
            }
        }
        panic!("the QUIC peers kept sending");
    }

    #[test]
    fn an_acknowledgement_due_by_count_goes_with_the_answer() {
        let (mut client, mut server, now) = quic_peers(None);
        quic_drive(&mut client, &mut server, now);
        while let Some(at) = server.conn.as_mut().unwrap().1.poll_timeout().filter(|at| *at <= now) {
            server.conn.as_mut().unwrap().1.handle_timeout(at);
            quic_drive(&mut client, &mut server, now);
        }
        let two_packets = |client: &mut Peer, server: &mut Peer| {
            for _ in 0..2 {
                client.conn.as_mut().unwrap().1.ping();
                assert!(quic_send(client, server, now));
            }
            assert!(quic_receive(server, client, now));
            let acks = server.conn.as_ref().unwrap().1.stats().frame_tx.acks;
            while quic_send(server, client, now) {}
            let conn = &mut server.conn.as_mut().unwrap().1;
            assert_eq!(conn.stats().frame_tx.acks, acks);
            assert!(conn.poll_timeout().is_some_and(|at| at <= now));
            conn.handle_timeout(now);
            client.inbound.clear();
            acks
        };
        let acks = two_packets(&mut client, &mut server);
        assert!(quic_send(&mut server, &mut client, now));
        assert_eq!(server.conn.as_ref().unwrap().1.stats().frame_tx.acks, acks + 1);

        let acks = two_packets(&mut client, &mut server);
        server.conn.as_mut().unwrap().1.ping();
        assert!(quic_send(&mut server, &mut client, now));
        assert_eq!((client.inbound.len(), server.conn.as_ref().unwrap().1.stats().frame_tx.acks), (1, acks + 1));
    }

    #[test]
    fn an_answer_with_lost_and_reordered_packets_arrives_whole() {
        const SIZE: usize = 300_000;
        let (mut client, mut server, mut now) = quic_peers(None);
        quic_drive(&mut client, &mut server, now);
        let id = server.conn.as_mut().unwrap().1.streams().open(quinn_proto::Dir::Uni).unwrap();
        let answer: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
        let (mut written, mut got, mut count) = (0, Vec::new(), 0);
        for _ in 0..2000 {
            written += server.conn.as_mut().unwrap().1.send_stream(id).write(&answer[written..]).unwrap_or(0);
            quic_send(&mut server, &mut client, now);
            client.inbound.retain(|_| {
                count += 1;
                count % 7 != 0
            });
            for pair in client.inbound.chunks_exact_mut(2) {
                pair.swap(0, 1);
            }
            quic_receive(&mut client, &mut server, now);
            quic_send(&mut client, &mut server, now);
            server.inbound.reverse();
            quic_receive(&mut server, &mut client, now);
            now += std::time::Duration::from_millis(10);
            for peer in [&mut client, &mut server] {
                let conn = &mut peer.conn.as_mut().unwrap().1;
                if conn.poll_timeout().is_some_and(|at| at <= now) {
                    conn.handle_timeout(now);
                }
            }
            let mut stream = client.conn.as_mut().unwrap().1.recv_stream(id);
            if let Ok(mut chunks) = stream.read(true) {
                while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                    got.extend_from_slice(&chunk.bytes);
                }
                let _ = chunks.finalize();
            };
            if got.len() == SIZE {
                break;
            }
        }
        assert!(got == answer, "{} of {SIZE}", got.len());
        assert!(server.conn.as_ref().unwrap().1.stats().path.lost_packets > 10);
    }

    #[test]
    fn the_loss_timer_is_set_when_the_amplification_limit_is_reached() {
        let (mut client, mut server, mut now) = quic_peers(None);
        quic_send(&mut client, &mut server, now);
        quic_receive(&mut server, &mut client, now);
        let mut sent = 0;
        while quic_send(&mut server, &mut client, now) {
            sent = client.inbound.iter().map(|(_, data)| data.len()).sum();
            let conn = &mut server.conn.as_mut().unwrap().1;
            let at = conn.poll_timeout().unwrap();
            assert!(at < now + std::time::Duration::from_secs(20), "after {sent} bytes");
            now = at;
            conn.handle_timeout(now);
        }
        assert!(sent >= 3 * 1200);
    }

    #[test]
    fn a_stream_holds_no_more_unacknowledged_than_the_stream_buffer_size() {
        const WINDOW: usize = 64 << 10;
        let (mut client, mut server, mut now) = quic_peers(None);
        quic_drive(&mut client, &mut server, now);
        let ids = [(); 2].map(|()| {
            let conn = &mut client.conn.as_mut().unwrap().1;
            let id = conn.streams().open(quinn_proto::Dir::Bi).unwrap();
            conn.send_stream(id).write(b"x").unwrap();
            id
        });
        quic_drive(&mut client, &mut server, now);
        let answer: Vec<u8> = (0..5 * WINDOW + 7).map(|i| (i % 251) as u8).collect();
        let (mut written, mut got) = (0, Vec::new());
        {
            let conn = &mut server.conn.as_mut().unwrap().1;
            while conn.poll().is_some() {}
            assert_eq!(conn.send_stream(ids[1]).write(&answer[..100]), Ok(100));
            written += conn.send_stream(ids[0]).write(&answer).unwrap();
            assert_eq!(written, WINDOW);
            assert_eq!(conn.send_stream(ids[0]).write(&answer[written..]), Err(quinn_proto::WriteError::Blocked));
            assert_eq!(conn.send_stream(ids[1]).write(&answer[100..]), Ok(WINDOW - 100));
            assert!(conn.poll().is_none());
        }
        let mut other = 0;
        for _ in 0..500 {
            quic_drive(&mut client, &mut server, now);
            now += std::time::Duration::from_millis(30);
            for peer in [&mut client, &mut server] {
                let conn = &mut peer.conn.as_mut().unwrap().1;
                if conn.poll_timeout().is_some_and(|at| at <= now) { conn.handle_timeout(now); }
            }
            let conn = &mut client.conn.as_mut().unwrap().1;
            for id in ids {
                let mut stream = conn.recv_stream(id);
                let Ok(mut chunks) = stream.read(true) else { continue };
                while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                    if id == ids[0] { got.extend_from_slice(&chunk.bytes) } else { other += chunk.bytes.len() }
                }
                let _ = chunks.finalize();
            }
            let conn = &mut server.conn.as_mut().unwrap().1;
            let mut told = 0;
            while let Some(event) = conn.poll() {
                if matches!(event, quinn_proto::Event::Stream(quinn_proto::StreamEvent::Writable { id }) if id == ids[0]) { told += 1; }
            }
            assert!(told <= 1);
            if told == 1 {
                while written < answer.len() {
                    let Ok(n) = conn.send_stream(ids[0]).write(&answer[written..]) else { break };
                    written += n;
                }
            }
            assert!(written - got.len() <= WINDOW, "{written} {}", got.len());
            if got.len() == answer.len() { break }
        }
        assert!(got == answer, "{written} {}", got.len());
        assert_eq!(other, WINDOW);
        assert_eq!(server.conn.as_ref().unwrap().1.stats().frame_tx.stream_data_blocked, 0);
    }

    struct Link {
        delay: std::time::Duration,
        bytes_per_ms: u64,
        lost_of_1000: u64,
        seed: u64,
    }

    struct Answers {
        sizes: Vec<usize>,
        last_after: usize,
        cut: bool,
    }

    fn quic_answers(sending: quinn::TransportConfig, receiving: quinn::TransportConfig, link: Link, answers: &Answers) -> Vec<std::time::Duration> {
        use quinn_proto::{Dir, Event, Side, StreamEvent, StreamId};
        let (mut client, mut server, mut now) = quic_peers_between(None, 0, sending, receiving);
        quic_drive(&mut client, &mut server, now);
        let (start, count) = (now, answers.sizes.len());
        let id = |i: usize| StreamId::new(Side::Client, Dir::Bi, i as u64);
        let (mut opened, mut done) = (vec![None; count], vec![None; count]);
        let (mut got, mut written) = (vec![0; count], vec![None; count]);
        let mut wire: Vec<(std::time::Instant, bool, SocketAddr, Vec<u8>)> = Vec::new();
        let (mut free, mut seed) = ([now; 2], link.seed);
        while done.contains(&None) {
            assert!(now - start < std::time::Duration::from_secs(70), "a stream hangs: {written:?} written, {got:?} got of {:?}", answers.sizes);
            let conn = &mut client.conn.as_mut().unwrap().1;
            while conn.poll().is_some() {}
            for i in 0..count {
                if opened[i].is_none() && (i + 1 < count || got.iter().sum::<usize>() >= answers.last_after) {
                    assert_eq!(conn.streams().open(Dir::Bi), Some(id(i)));
                    conn.send_stream(id(i)).write(b"x").unwrap();
                    conn.send_stream(id(i)).finish().unwrap();
                    opened[i] = Some(now);
                }
                if opened[i].is_none() || done[i].is_some() { continue }
                let mut stream = conn.recv_stream(id(i));
                let mut chunks = stream.read(true).unwrap();
                loop {
                    match chunks.next(usize::MAX) {
                        Ok(Some(chunk)) => got[i] += chunk.bytes.len(),
                        Ok(None) => {
                            assert_eq!(got[i], answers.sizes[i]);
                            done[i] = Some(now);
                        }
                        Err(quinn_proto::ReadError::Blocked) => break,
                        Err(e) => {
                            assert!(answers.cut && i == 1, "{e}");
                            done[i] = Some(now);
                        }
                    }
                    if done[i].is_some() { break }
                }
                let _ = chunks.finalize();
                if answers.cut && i == 0 && done[i].is_none() && got[i] > 0 {
                    stream.stop(0u32.into()).unwrap();
                    done[i] = Some(now);
                }
            }
            let conn = &mut server.conn.as_mut().unwrap().1;
            let mut ready = Vec::new();
            while let Some(event) = conn.poll() {
                match event {
                    Event::Stream(StreamEvent::Writable { id }) => ready.push(id.index() as usize),
                    Event::Stream(StreamEvent::Stopped { id, .. }) => { let _ = conn.send_stream(id).reset(0u32.into()); }
                    _ => {}
                }
            }
            for i in ready {
                if answers.cut && i == 1 { let _ = conn.send_stream(id(i)).reset(0u32.into()); }
                quic_write_answer(conn, id(i), &mut written[i], answers.sizes[i]);
            }
            while let Some(id) = conn.streams().accept(Dir::Bi) {
                let i = id.index() as usize;
                written[i] = Some(0);
                quic_write_answer(conn, id, &mut written[i], answers.sizes[i]);
            }
            quic_send(&mut client, &mut server, now);
            quic_send(&mut server, &mut client, now);
            for (to_client, peer) in [(false, &mut server), (true, &mut client)] {
                for (from, data) in peer.inbound.drain(..) {
                    let free = &mut free[to_client as usize];
                    *free = (*free).max(now) + std::time::Duration::from_nanos(data.len() as u64 * 1_000_000 / link.bytes_per_ms);
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    if (seed >> 33) % 1000 >= link.lost_of_1000 { wire.push((*free + link.delay, to_client, from, data)); }
                }
            }
            let timeouts = [&mut client, &mut server].map(|peer| peer.conn.as_mut().unwrap().1.poll_timeout());
            now = wire.iter().map(|w| w.0).chain(timeouts.into_iter().flatten()).min().unwrap().max(now);
            for (_, to_client, from, data) in wire.extract_if(.., |w| w.0 <= now) {
                if to_client { &mut client } else { &mut server }.inbound.push((from, data));
            }
            quic_receive(&mut client, &mut server, now);
            quic_receive(&mut server, &mut client, now);
            for peer in [&mut client, &mut server] {
                let conn = &mut peer.conn.as_mut().unwrap().1;
                if conn.poll_timeout().is_some_and(|at| at <= now) { conn.handle_timeout(now); }
            }
        }
        done.iter().zip(&opened).map(|(done, opened)| done.unwrap() - opened.unwrap()).collect()
    }

    fn quic_write_answer(conn: &mut quinn_proto::Connection, id: quinn_proto::StreamId, written: &mut Option<usize>, size: usize) {
        let Some(at) = written.as_mut() else { return };
        while *at < size {
            let Ok(n) = conn.send_stream(id).write(&vec![b'a'; size - *at]) else { return };
            *at += n;
        }
        conn.send_stream(id).finish().unwrap();
        *written = None;
    }

    #[test]
    fn no_answer_hangs_whatever_window_blocks_its_writer() {
        let ms = std::time::Duration::from_millis;
        let case = |window: usize, (stream, connection): (u32, u32), lost_of_1000: u64, cut: bool| {
            let most = (window * 5).min(window + 20_000);
            let sizes = vec![most, most, window, window + 1, window / 2, most / 3 + 1, 1];
            let mut receiving = quinn::TransportConfig::default();
            receiving.stream_receive_window(stream.into()).receive_window(connection.into());
            let link = Link { delay: ms(2), bytes_per_ms: 12_500, lost_of_1000, seed: window as u64 + lost_of_1000 };
            quic_answers(transport(window as u64, ms(75_000)), receiving, link, &Answers { sizes, last_after: 0, cut });
        };
        std::thread::scope(|threads| {
            for window in [1, 64, 1500, 10_000, 64 << 10] {
                threads.spawn(move || {
                    for limits in [(1 << 20, 1 << 20), (window as u32, 1 << 20), (5000, 7000), (1 << 20, 3000)] {
                        for (lost_of_1000, cut) in [(0, false), (50, false), (100, true)] {
                            case(window, limits, lost_of_1000, cut);
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn equal_answers_end_together_and_a_small_one_overtakes_them() {
        let ms = std::time::Duration::from_millis;
        let link = Link { delay: ms(10), bytes_per_ms: 12_500, lost_of_1000: 10, seed: 7 };
        let mut sizes = vec![500_000; 8];
        sizes.push(2000);
        let took = quic_answers(transport(64 << 10, ms(75_000)), quinn::TransportConfig::default(), link, &Answers { sizes, last_after: 800_000, cut: false });
        let (first, last) = (took[..8].iter().min().unwrap(), took[..8].iter().max().unwrap());
        assert!(*first > *last * 3 / 4, "{took:?}");
        assert!(took[8] < *last / 30, "{took:?}");
    }

    #[test]
    fn a_blocked_writer_is_woken_when_half_of_its_window_is_free() {
        const WINDOW: usize = 64 << 10;
        let (mut client, mut server, now) = quic_peers(None);
        quic_drive(&mut client, &mut server, now);
        let conn = &mut client.conn.as_mut().unwrap().1;
        let id = conn.streams().open(quinn_proto::Dir::Bi).unwrap();
        conn.send_stream(id).write(b"x").unwrap();
        quic_drive(&mut client, &mut server, now);
        let conn = &mut server.conn.as_mut().unwrap().1;
        while conn.poll().is_some() {}
        assert_eq!(conn.send_stream(id).write(&[0; 2 * WINDOW]), Ok(WINDOW));
        assert_eq!(conn.send_stream(id).write(&[0]), Err(quinn_proto::WriteError::Blocked));
        let mut now = now;
        for _ in 0..1000 {
            now += std::time::Duration::from_millis(1);
            quic_send(&mut server, &mut client, now);
            let later = client.inbound.split_off(client.inbound.len().min(2));
            quic_receive(&mut client, &mut server, now);
            client.inbound = later;
            let conn = &mut client.conn.as_mut().unwrap().1;
            if conn.poll_timeout().is_some_and(|at| at <= now) { conn.handle_timeout(now); }
            quic_send(&mut client, &mut server, now);
            quic_receive(&mut server, &mut client, now);
            let conn = &mut server.conn.as_mut().unwrap().1;
            if conn.poll_timeout().is_some_and(|at| at <= now) { conn.handle_timeout(now); }
            while let Some(event) = conn.poll() {
                if matches!(event, quinn_proto::Event::Stream(quinn_proto::StreamEvent::Writable { .. })) {
                    let room = conn.send_stream(id).write(&[0; 2 * WINDOW]).unwrap();
                    assert!((WINDOW / 2..WINDOW / 2 + 6000).contains(&room), "{room}");
                    return;
                }
            }
        }
        panic!("the writer was not woken");
    }

    #[test]
    fn a_driver_woken_by_several_tasks_runs_once_after_them() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let (woken, seen) = (Arc::new(Mutex::new(None::<Waker>)), Arc::new(Mutex::new(Vec::new())));
            let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (kept, polls, count) = (woken.clone(), seen.clone(), written.clone());
            Passes.spawn(Box::pin(std::future::poll_fn(move |cx| {
                *kept.lock().unwrap() = Some(cx.waker().clone());
                polls.lock().unwrap().push(count.load(Ordering::Relaxed));
                Poll::Pending
            })));
            while woken.lock().unwrap().is_none() {
                tokio::task::yield_now().await;
            }
            for _ in 0..8 {
                let (woken, written) = (woken.clone(), written.clone());
                crate::clock::spawn_local(async move {
                    written.fetch_add(1, Ordering::Relaxed);
                    woken.lock().unwrap().as_ref().unwrap().wake_by_ref();
                });
            }
            while seen.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
            tokio::task::yield_now().await;
            assert_eq!(*seen.lock().unwrap(), [0, 8]);
        });
    }

    #[test]
    fn a_migration_reports_the_old_address_until_the_new_path_is_validated() {
        let (mut client, mut server, now) = quic_peers(None);
        quic_drive(&mut client, &mut server, now);
        let remote = |server: &Peer| server.conn.as_ref().unwrap().1.remote_address();
        let old = client.addr;
        assert_eq!(remote(&server), old);
        client.addr = "127.0.0.1:4434".parse().unwrap();
        client.conn.as_mut().unwrap().1.ping();
        assert!(quic_send(&mut client, &mut server, now));
        assert!(quic_receive(&mut server, &mut client, now));
        assert_eq!(remote(&server), old);
        quic_drive(&mut client, &mut server, now);
        assert_eq!(remote(&server), client.addr);
    }

    #[test]
    fn a_stream_opened_by_the_migrating_packet_keeps_the_old_address_after_validation() {
        let (mut client, mut server, now) = quic_peers(None);
        quic_drive(&mut client, &mut server, now);
        let old = client.addr;
        client.addr = "127.0.0.1:4434".parse().unwrap();
        let open_and_accept = |client: &mut Peer, server: &mut Peer| {
            let conn = &mut client.conn.as_mut().unwrap().1;
            let id = conn.streams().open(quinn_proto::Dir::Bi).unwrap();
            conn.send_stream(id).write(b"hello").unwrap();
            quic_drive(client, server, now);
            let conn = &mut server.conn.as_mut().unwrap().1;
            assert_eq!(conn.streams().accept(quinn_proto::Dir::Bi), Some(id));
            conn.remote_address()
        };
        assert_eq!(open_and_accept(&mut client, &mut server), old);
        assert_eq!(open_and_accept(&mut client, &mut server), client.addr);
    }

    #[test]
    fn frames_before_between_and_after_runs_of_padding_are_all_read() {
        let (mut client, mut server, now) = quic_peers(None);
        assert!(quic_send(&mut client, &mut server, now));
        let packet = &mut server.inbound[0].1;
        let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap().quic_suite().unwrap();
        let id = packet[6..6 + packet[5] as usize].to_vec();
        let keys = suite.keys(&id, rustls::Side::Client, rustls::quic::Version::V1).local;
        let source = 6 + id.len();
        let number = source + 1 + packet[source] as usize + 1 + 2;
        let sample = packet[number + 4..number + 4 + keys.header.sample_len()].to_vec();
        let (first, rest) = packet.split_first_mut().unwrap();
        keys.header.decrypt_in_place(&sample, first, &mut rest[number - 1..number + 3]).unwrap();
        let header = number + (packet[0] & 3) as usize + 1;
        let count = packet[number..header].iter().fold(0, |n, byte| n << 8 | u64::from(*byte));
        let (head, payload) = packet.split_at_mut(header);
        let len = keys.packet.decrypt_in_place(count, head, payload).unwrap().len();
        assert!(payload[len - 100..len].iter().all(|byte| *byte == 0));
        payload[..len].rotate_right(50);
        payload[40] = 1;
        let tag = keys.packet.encrypt_in_place(count, head, &mut payload[..len]).unwrap();
        payload[len..].copy_from_slice(tag.as_ref());
        let sample = packet[number + 4..number + 4 + keys.header.sample_len()].to_vec();
        let (first, rest) = packet.split_first_mut().unwrap();
        keys.header.encrypt_in_place(&sample, first, &mut rest[number - 1..header - 1]).unwrap();
        assert!(quic_receive(&mut server, &mut client, now));
        let stats = server.conn.as_ref().unwrap().1.stats().frame_rx;
        assert_eq!((stats.ping, stats.crypto), (1, 1));
        quic_drive(&mut client, &mut server, now);
        assert!(!server.conn.as_ref().unwrap().1.is_handshaking());
    }

    #[test]
    fn a_request_received_with_its_reset_is_read_first_and_credited_once() {
        const WINDOW: usize = 256 << 10;
        const SENT: usize = 4000;
        let mut limited = transport(64 << 10, std::time::Duration::from_secs(75));
        limited.receive_window(quinn::VarInt::from_u64(WINDOW as u64).unwrap());
        let (mut client, mut server, mut now) = quic_peers_over(None, 0, limited);
        quic_drive(&mut client, &mut server, now);
        for round in 0..400 {
            let conn = &mut client.conn.as_mut().unwrap().1;
            let id = conn.streams().open(quinn_proto::Dir::Bi).unwrap();
            assert_eq!(conn.send_stream(id).write(&[round as u8; SENT]), Ok(SENT), "round {round}");
            while quic_send(&mut client, &mut server, now) {}
            client.conn.as_mut().unwrap().1.send_stream(id).reset(0x10c_u32.into()).unwrap();
            while quic_send(&mut client, &mut server, now) {}
            assert!(quic_receive(&mut server, &mut client, now));
            let conn = &mut server.conn.as_mut().unwrap().1;
            assert_eq!(conn.streams().accept(quinn_proto::Dir::Bi), Some(id));
            let mut stream = conn.recv_stream(id);
            let mut got = 0;
            if round % 4 != 3 {
                let mut chunks = stream.read(true).unwrap();
                while let Ok(Some(chunk)) = chunks.next(if round % 4 == 0 { usize::MAX } else { 100 }) {
                    assert!(chunk.bytes.iter().all(|&b| b == round as u8));
                    got += chunk.bytes.len();
                    if round % 4 == 1 { break }
                }
                if round % 4 != 1 {
                    assert_eq!(chunks.next(usize::MAX), Err(quinn_proto::ReadError::Reset(0x10c_u32.into())));
                }
            }
            assert_eq!(got, [SENT, 100, SENT, 0][round % 4]);
            if round % 2 == 1 { stream.stop(0x10c_u32.into()).unwrap(); }
            conn.send_stream(id).finish().unwrap();
            quic_drive(&mut client, &mut server, now);
            now += std::time::Duration::from_millis(30);
            for peer in [&mut client, &mut server] {
                let conn = &mut peer.conn.as_mut().unwrap().1;
                if conn.poll_timeout().is_some_and(|at| at <= now) { conn.handle_timeout(now); }
            }
            quic_drive(&mut client, &mut server, now);
        }
        let conn = &mut client.conn.as_mut().unwrap().1;
        let room: usize = (0..8).map(|_| {
            let id = conn.streams().open(quinn_proto::Dir::Bi).unwrap();
            conn.send_stream(id).write(&[0; WINDOW]).unwrap_or(0)
        }).sum();
        assert!(room > WINDOW / 8 * 7 && room <= WINDOW, "{room}");
    }

    #[test]
    fn the_server_keeps_the_client_first_connection_id_after_new_connection_id() {
        let (mut client, mut server, now) = quic_peers(None);
        assert!(quic_send(&mut client, &mut server, now));
        assert!(quic_receive(&mut server, &mut client, now));
        assert!(quic_send(&mut server, &mut client, now));
        let initial = &client.inbound[0].1;
        let first = initial[6..6 + initial[5] as usize].to_vec();
        quic_drive(&mut client, &mut server, now);
        server.conn.as_mut().unwrap().1.ping();
        assert!(quic_send(&mut server, &mut client, now));
        let short = client.inbound.iter().map(|(_, data)| data).find(|data| data[0] & 0x80 == 0).unwrap();
        assert_eq!(short[1..1 + first.len()], first[..]);
    }

    #[test]
    fn an_undecryptable_token_is_refused_with_invalid_token() {
        let (mut client, mut server, now) = quic_peers(Some(vec![0; 64]));
        quic_drive(&mut client, &mut server, now);
        let conn = &mut client.conn.as_mut().unwrap().1;
        let lost = std::iter::from_fn(|| conn.poll()).find_map(|event| match event {
            quinn_proto::Event::ConnectionLost { reason: quinn_proto::ConnectionError::ConnectionClosed(close) } => Some(close.error_code),
            _ => None,
        });
        assert_eq!(lost, Some(quinn_proto::TransportErrorCode::INVALID_TOKEN));
        assert_eq!(server.endpoint.open_connections(), 0);
    }

    #[test]
    fn a_connection_waits_for_every_stream_not_yet_heard_of() {
        crate::stream::block_on(async {
            let mut unheard = Unheard::new();
            let mut tells: Vec<_> = (0..UNHEARD + 8).map(|_| {
                let (tell, told) = tokio::sync::oneshot::channel::<()>();
                unheard.add(told);
                tell
            }).collect();
            assert_eq!(unheard.rest.len(), UNHEARD + 7);
            for tell in tells.drain(..4) { let _ = tell.send(()); }
            unheard.add(tokio::sync::oneshot::channel().1);
            assert_eq!(unheard.rest.len(), UNHEARD + 4);
            let last = tells.pop();
            tells.into_iter().for_each(|tell| drop(tell.send(())));
            let mut all = std::pin::pin!(unheard.all());
            assert!(all.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
            drop(last);
            all.await;
        });
    }
}
