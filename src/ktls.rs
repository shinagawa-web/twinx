use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use rustls::client::ClientConnectionData;
use rustls::kernel::KernelConnection;
use rustls::{CipherSuite, ConnectionTrafficSecrets, ExtractedSecrets, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;

const TLS_1_2_VERSION: u16 = 0x0303;
const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;
const NONCE_LEN: usize = 12;

#[cfg(target_os = "linux")]
const TCP_ULP: libc::c_int = 31;
const SOL_TLS: libc::c_int = 282;
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
const TLS_GET_RECORD_TYPE: libc::c_int = 2;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const CLOSE_NOTIFY: [u8; 2] = [1, 0];
#[cfg(target_os = "linux")]
const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_RX: libc::c_int = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Cipher {
    fn kind(self) -> u16 {
        match self {
            Cipher::Aes128Gcm => TLS_CIPHER_AES_GCM_128,
            Cipher::Aes256Gcm => TLS_CIPHER_AES_GCM_256,
            Cipher::Chacha20Poly1305 => TLS_CIPHER_CHACHA20_POLY1305,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            Cipher::Aes256Gcm | Cipher::Chacha20Poly1305 => 32,
        }
    }

    fn salt_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes256Gcm => 4,
            Cipher::Chacha20Poly1305 => 0,
        }
    }
}

pub fn cipher(suite: CipherSuite) -> Option<Cipher> {
    match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => Some(Cipher::Aes128Gcm),
        CipherSuite::TLS13_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Some(Cipher::Aes256Gcm),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            Some(Cipher::Chacha20Poly1305)
        }
        _ => None,
    }
}

pub fn tls_version(version: ProtocolVersion) -> Option<u16> {
    match version {
        ProtocolVersion::TLSv1_2 => Some(TLS_1_2_VERSION),
        ProtocolVersion::TLSv1_3 => Some(TLS_1_3_VERSION),
        _ => None,
    }
}

#[derive(Debug, Default)]
pub struct Answers(Vec<(ProtocolVersion, Cipher)>);

static ANSWERS: std::sync::OnceLock<Answers> = std::sync::OnceLock::new();
static NO_ANSWERS: Answers = Answers(Vec::new());

impl Answers {
    pub fn from(mut takes: impl FnMut(ProtocolVersion, Cipher) -> bool) -> Answers {
        let ciphers = [Cipher::Aes128Gcm, Cipher::Aes256Gcm, Cipher::Chacha20Poly1305];
        let all = [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3].into_iter().flat_map(|v| ciphers.map(|c| (v, c)));
        Answers(all.filter(|(v, c)| takes(*v, *c)).collect())
    }

    pub fn supported(&self, version: ProtocolVersion, suite: CipherSuite) -> bool {
        cipher(suite).is_some_and(|c| self.0.contains(&(version, c)))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn answers() -> &'static Answers {
    ANSWERS.get().unwrap_or(&NO_ANSWERS)
}

pub fn ask() {
    if ANSWERS.get().is_none() && let Ok(answers) = asked() {
        let _ = ANSWERS.set(answers);
    }
}

fn asked() -> io::Result<Answers> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let pair = || -> io::Result<_> {
        let near = std::net::TcpStream::connect(addr)?;
        let far = listener.accept()?.0;
        ulp(near.as_raw_fd())?;
        Ok((near, far))
    };
    pair()?;
    Ok(Answers::from(|version, cipher| {
        let made_up = tls_version(version).and_then(|v| crypto_info(v, cipher, &vec![1; cipher.key_len()], &[1; NONCE_LEN], 0));
        made_up.zip(pair().ok()).is_some_and(|(info, (near, _far))| set_crypto(near.as_raw_fd(), &info, &info).is_ok())
    }))
}

pub fn crypto_info(version: u16, cipher: Cipher, key: &[u8], iv: &[u8], seq: u64) -> Option<Vec<u8>> {
    if key.len() != cipher.key_len() || iv.len() != NONCE_LEN {
        return None;
    }
    let (salt, iv) = iv.split_at(cipher.salt_len());
    let mut out = Vec::with_capacity(4 + iv.len() + key.len() + salt.len() + 8);
    out.extend_from_slice(&version.to_ne_bytes());
    out.extend_from_slice(&cipher.kind().to_ne_bytes());
    out.extend_from_slice(iv);
    out.extend_from_slice(key);
    out.extend_from_slice(salt);
    out.extend_from_slice(&seq.to_be_bytes());
    Some(out)
}

pub fn secret_info(version: u16, secret: &(u64, ConnectionTrafficSecrets)) -> Option<Vec<u8>> {
    let (seq, secrets) = secret;
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            crypto_info(version, Cipher::Aes128Gcm, key.as_ref(), iv.as_ref(), *seq)
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            crypto_info(version, Cipher::Aes256Gcm, key.as_ref(), iv.as_ref(), *seq)
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            crypto_info(version, Cipher::Chacha20Poly1305, key.as_ref(), iv.as_ref(), *seq)
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn setsockopt(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &[u8]) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value.as_ptr() as *const libc::c_void,
            value.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub fn ulp(fd: RawFd) -> io::Result<()> {
    setsockopt(fd, libc::IPPROTO_TCP, TCP_ULP, b"tls")
}

#[cfg(not(target_os = "linux"))]
pub fn ulp(_fd: RawFd) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn unsupported() -> io::Error {
    io::Error::from(io::ErrorKind::Unsupported)
}

pub fn start(fd: RawFd, version: ProtocolVersion, secrets: &ExtractedSecrets) -> io::Result<()> {
    let version = tls_version(version).ok_or_else(unsupported)?;
    let tx = secret_info(version, &secrets.tx).ok_or_else(unsupported)?;
    let rx = secret_info(version, &secrets.rx).ok_or_else(unsupported)?;
    set_crypto(fd, &tx, &rx)
}

#[cfg(target_os = "linux")]
fn set_crypto(fd: RawFd, tx: &[u8], rx: &[u8]) -> io::Result<()> {
    setsockopt(fd, SOL_TLS, TLS_TX, tx)?;
    setsockopt(fd, SOL_TLS, TLS_RX, rx)
}

#[cfg(not(target_os = "linux"))]
fn set_crypto(_fd: RawFd, _tx: &[u8], _rx: &[u8]) -> io::Result<()> {
    Err(unsupported())
}

#[cfg(target_os = "linux")]
fn rekey(fd: RawFd, tx: bool, info: &[u8]) -> io::Result<()> {
    setsockopt(fd, SOL_TLS, if tx { TLS_TX } else { TLS_RX }, info)
}

#[cfg(not(target_os = "linux"))]
fn rekey(_fd: RawFd, _tx: bool, _info: &[u8]) -> io::Result<()> {
    Err(unsupported())
}

struct Len(usize);

impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_label(secret: &[u8], label: &[u8], len: usize) -> Option<Vec<u8>> {
    let alg = if secret.len() == 48 { ring::hkdf::HKDF_SHA384 } else { ring::hkdf::HKDF_SHA256 };
    let prk = ring::hkdf::Prk::new_less_safe(alg, secret);
    let size = u16::try_from(len).ok()?.to_be_bytes();
    let named = [u8::try_from(6 + label.len()).ok()?];
    let info: [&[u8]; 5] = [&size, &named, b"tls13 ", label, &[0]];
    let mut out = vec![0; len];
    prk.expand(&info, Len(len)).and_then(|okm| okm.fill(&mut out)).ok()?;
    Some(out)
}

fn traffic_info(cipher: Cipher, secret: &[u8]) -> Option<Vec<u8>> {
    let key = expand_label(secret, b"key", cipher.key_len())?;
    let iv = expand_label(secret, b"iv", NONCE_LEN)?;
    crypto_info(TLS_1_3_VERSION, cipher, &key, &iv, 0)
}

pub struct Traffic {
    cipher: Cipher,
    tx: Vec<u8>,
    rx: Vec<u8>,
}

struct Logged {
    random: Vec<u8>,
    iv: Option<Vec<u8>>,
    client: Option<Vec<u8>>,
    server: Option<Vec<u8>>,
}

const LOGGED_MOST: usize = 256;

thread_local! {
    static LOGGED: std::cell::RefCell<std::collections::VecDeque<Logged>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[derive(Debug)]
pub struct TrafficLog;

impl rustls::KeyLog for TrafficLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let client = match label {
            "CLIENT_TRAFFIC_SECRET_0" => true,
            "SERVER_TRAFFIC_SECRET_0" => false,
            _ => return,
        };
        LOGGED.with_borrow_mut(|logged| {
            let at = match logged.iter().position(|e| e.random == client_random) {
                Some(at) => at,
                None => {
                    if logged.len() >= LOGGED_MOST {
                        logged.pop_front();
                    }
                    logged.push_back(Logged { random: client_random.to_vec(), iv: None, client: None, server: None });
                    logged.len() - 1
                }
            };
            let entry = &mut logged[at];
            if client {
                entry.client = Some(secret.to_vec());
            } else {
                entry.iv = expand_label(secret, b"iv", NONCE_LEN);
                entry.server = Some(secret.to_vec());
            }
        });
    }

    fn will_log(&self, label: &str) -> bool {
        matches!(label, "CLIENT_TRAFFIC_SECRET_0" | "SERVER_TRAFFIC_SECRET_0")
    }
}

pub fn traffic(version: ProtocolVersion, secrets: &ExtractedSecrets) -> Option<Traffic> {
    if version != ProtocolVersion::TLSv1_3 {
        return None;
    }
    let (cipher, iv) = match &secrets.tx.1 {
        ConnectionTrafficSecrets::Aes128Gcm { iv, .. } => (Cipher::Aes128Gcm, iv),
        ConnectionTrafficSecrets::Aes256Gcm { iv, .. } => (Cipher::Aes256Gcm, iv),
        ConnectionTrafficSecrets::Chacha20Poly1305 { iv, .. } => (Cipher::Chacha20Poly1305, iv),
        _ => return None,
    };
    LOGGED.with_borrow_mut(|logged| {
        let at = logged.iter().position(|e| e.iv.as_deref() == Some(iv.as_ref()))?;
        let entry = logged.remove(at)?;
        Some(Traffic { cipher, tx: entry.server?, rx: entry.client? })
    })
}

enum Keys {
    Client(KernelConnection<ClientConnectionData>),
    Server(Traffic),
}

impl Keys {
    fn update(&mut self, tx: bool) -> io::Result<Vec<u8>> {
        let info = match self {
            Keys::Client(kernel) => {
                let secret = if tx { kernel.update_tx_secret() } else { kernel.update_rx_secret() };
                secret_info(TLS_1_3_VERSION, &secret.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?)
            }
            Keys::Server(traffic) => {
                let cipher = traffic.cipher;
                let secret = if tx { &mut traffic.tx } else { &mut traffic.rx };
                *secret = expand_label(secret, b"traffic upd", secret.len()).ok_or_else(unsupported)?;
                traffic_info(cipher, secret)
            }
        };
        info.ok_or_else(unsupported)
    }
}

#[repr(C, align(8))]
struct Control([u8; 64]);

fn message(iov: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = std::mem::size_of::<Control>() as _;
    msg
}

fn put_record_type(msg: &mut libc::msghdr, name: libc::c_int, kind: u8) {
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(msg);
        (*cmsg).cmsg_level = SOL_TLS;
        (*cmsg).cmsg_type = name;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = kind;
        msg.msg_controllen = (*cmsg).cmsg_len as _;
    }
}

fn record_type(msg: &libc::msghdr) -> Option<u8> {
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(msg);
        if cmsg.is_null() || (*cmsg).cmsg_level != SOL_TLS || (*cmsg).cmsg_type != TLS_GET_RECORD_TYPE {
            return None;
        }
        if ((*cmsg).cmsg_len as usize) < libc::CMSG_LEN(1) as usize {
            return None;
        }
        Some(*libc::CMSG_DATA(cmsg))
    }
}

fn recv(fd: RawFd, buf: &mut [MaybeUninit<u8>]) -> io::Result<(usize, Option<u8>)> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
    let mut control = Control([0; 64]);
    let mut msg = message(&mut iov, &mut control);
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((n as usize, record_type(&msg)))
}

fn send_record(fd: RawFd, kind: u8, data: &[u8]) -> io::Result<usize> {
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
    let mut control = Control([0; 64]);
    let mut msg = message(&mut iov, &mut control);
    put_record_type(&mut msg, TLS_SET_RECORD_TYPE, kind);
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[derive(Debug, PartialEq, Eq)]
enum Record {
    Data,
    Closed,
}

fn record(kind: Option<u8>, payload: &[u8]) -> io::Result<Record> {
    match (kind.unwrap_or(APPLICATION_DATA), payload) {
        (APPLICATION_DATA, _) => Ok(Record::Data),
        (ALERT, [_, 0, ..]) => Ok(Record::Closed),
        (ALERT, [_, alert, ..]) => {
            Err(io::Error::new(io::ErrorKind::ConnectionAborted, format!("SSL alert number {alert}")))
        }
        (HANDSHAKE, _) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handshake record after the switch to kernel TLS",
        )),
        (kind, _) => Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected TLS record type {kind}"))),
    }
}

const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
const KEY_UPDATED: [u8; 5] = [KEY_UPDATE, 0, 0, 1, 0];

fn after_switch() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "handshake record after the switch to kernel TLS")
}

pub struct Ktls {
    tcp: TcpStream,
    early: Vec<u8>,
    closed: bool,
    notified: bool,
    answer: bool,
    blocked: bool,
    keys: Option<Box<Keys>>,
    pending: Vec<u8>,
}

impl std::fmt::Debug for Ktls {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Ktls").field("tcp", &self.tcp).field("closed", &self.closed).field("keys", &self.keys.is_some()).finish()
    }
}

impl Ktls {
    pub fn new(tcp: TcpStream, early: Vec<u8>) -> Ktls {
        Ktls { tcp, early, closed: false, notified: false, answer: false, blocked: false, keys: None, pending: Vec::new() }
    }

    pub fn client(tcp: TcpStream, early: Vec<u8>, kernel: KernelConnection<ClientConnectionData>) -> Ktls {
        Ktls { keys: Some(Box::new(Keys::Client(kernel))), ..Ktls::new(tcp, early) }
    }

    pub fn server(tcp: TcpStream, early: Vec<u8>, traffic: Option<Traffic>) -> Ktls {
        Ktls { keys: traffic.map(|t| Box::new(Keys::Server(t))), ..Ktls::new(tcp, early) }
    }

    fn post_handshake(&mut self, fd: RawFd) -> io::Result<()> {
        let keys = self.keys.as_deref_mut().ok_or_else(after_switch)?;
        while let [kind, a, b, c, ..] = self.pending[..] {
            let end = 4 + ((usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c));
            if self.pending.len() < end {
                break;
            }
            match (kind, &self.pending[4..end], &mut *keys) {
                (NEW_SESSION_TICKET, body, Keys::Client(kernel)) => {
                    kernel.handle_new_session_ticket(body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                }
                (KEY_UPDATE, [request @ (0 | 1)], keys) => {
                    let requested = *request == 1;
                    rekey(fd, false, &keys.update(false)?)?;
                    self.answer |= requested;
                }
                _ => return Err(after_switch()),
            }
            self.pending.drain(..end);
        }
        Ok(())
    }

    fn poll_answer(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let fd = self.tcp.as_raw_fd();
        while self.answer {
            ready!(self.tcp.poll_write_ready(cx))?;
            match self.tcp.try_io(Interest::WRITABLE, || send_record(fd, HANDSHAKE, &KEY_UPDATED)) {
                Ok(_) => {
                    self.answer = false;
                    let info = self.keys.as_deref_mut().ok_or_else(unsupported)?.update(true)?;
                    rekey(fd, true, &info)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    pub fn tcp(&self) -> &TcpStream {
        &self.tcp
    }

    pub fn blocked(&self) -> bool {
        self.blocked
    }

    pub fn drained(&self) -> bool {
        self.early.is_empty() && !self.closed
    }
}

impl AsyncRead for Ktls {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.early.is_empty() {
            let n = this.early.len().min(buf.remaining());
            buf.put_slice(&this.early[..n]);
            this.early.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if this.closed || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let fd = this.tcp.as_raw_fd();
        loop {
            ready!(this.tcp.poll_read_ready(cx))?;
            let unfilled = unsafe { buf.unfilled_mut() };
            let (n, kind) = match this.tcp.try_io(Interest::READABLE, || recv(fd, &mut *unfilled)) {
                Ok(got) => got,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let payload = unsafe { std::slice::from_raw_parts(unfilled.as_ptr() as *const u8, n) };
            if this.keys.is_some() && kind == Some(HANDSHAKE) {
                this.pending.extend_from_slice(payload);
                this.post_handshake(fd)?;
                if let Poll::Ready(Err(e)) = this.poll_answer(cx) {
                    return Poll::Ready(Err(e));
                }
                continue;
            }
            return match record(kind, payload) {
                Ok(Record::Data) => {
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                Ok(Record::Closed) => {
                    this.closed = true;
                    Poll::Ready(Ok(()))
                }
                Err(e) => Poll::Ready(Err(e)),
            };
        }
    }
}

impl AsyncWrite for Ktls {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.blocked = true;
        ready!(this.poll_answer(cx))?;
        let wrote = ready!(Pin::new(&mut this.tcp).poll_write(cx, buf));
        this.blocked = false;
        Poll::Ready(wrote)
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context, bufs: &[IoSlice]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.blocked = true;
        ready!(this.poll_answer(cx))?;
        let wrote = ready!(Pin::new(&mut this.tcp).poll_write_vectored(cx, bufs));
        this.blocked = false;
        Poll::Ready(wrote)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_answer(cx))?;
        let fd = this.tcp.as_raw_fd();
        while !this.notified {
            ready!(this.tcp.poll_write_ready(cx))?;
            match this.tcp.try_io(Interest::WRITABLE, || send_record(fd, ALERT, &CLOSE_NOTIFY)) {
                Ok(_) => this.notified = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::cipher::{AeadKey, Iv};

    #[repr(C)]
    struct TlsCryptoInfo {
        version: u16,
        cipher_type: u16,
    }

    #[repr(C)]
    struct AesGcm128 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 16],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct AesGcm256 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 32],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct Chacha20Poly1305 {
        info: TlsCryptoInfo,
        iv: [u8; 12],
        key: [u8; 32],
        salt: [u8; 0],
        rec_seq: [u8; 8],
    }

    fn bytes<T>(value: &T) -> Vec<u8> {
        let ptr = value as *const T as *const u8;
        unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<T>()) }.to_vec()
    }

    fn fill<const N: usize>(start: u8) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = start.wrapping_add(i as u8);
        }
        out
    }

    fn split_iv(iv: &[u8; 12]) -> ([u8; 4], [u8; 8]) {
        let mut salt = [0u8; 4];
        let mut rest = [0u8; 8];
        salt.copy_from_slice(&iv[..4]);
        rest.copy_from_slice(&iv[4..]);
        (salt, rest)
    }

    #[test]
    fn aes_gcm_128_matches_kernel_layout_both_versions() {
        let key: [u8; 16] = fill(0x10);
        let iv: [u8; 12] = fill(0xa0);
        let seq = 0x0102_0304_0506_0708u64;
        let (salt, explicit) = split_iv(&iv);
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let expected = AesGcm128 {
                info: TlsCryptoInfo { version, cipher_type: 51 },
                iv: explicit,
                key,
                salt,
                rec_seq: [1, 2, 3, 4, 5, 6, 7, 8],
            };
            let got = crypto_info(version, Cipher::Aes128Gcm, &key, &iv, seq).unwrap();
            assert_eq!(got.len(), 40);
            assert_eq!(got.len(), std::mem::size_of::<AesGcm128>());
            assert_eq!(got, bytes(&expected));
            assert_eq!(&got[4..12], &iv[4..]);
            assert_eq!(&got[28..32], &iv[..4]);
        }
    }

    #[test]
    fn aes_gcm_256_matches_kernel_layout_both_versions() {
        let key: [u8; 32] = fill(0x40);
        let iv: [u8; 12] = fill(0xc0);
        let (salt, explicit) = split_iv(&iv);
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let expected = AesGcm256 {
                info: TlsCryptoInfo { version, cipher_type: 52 },
                iv: explicit,
                key,
                salt,
                rec_seq: [0, 0, 0, 0, 0, 0, 0, 7],
            };
            let got = crypto_info(version, Cipher::Aes256Gcm, &key, &iv, 7).unwrap();
            assert_eq!(got.len(), 56);
            assert_eq!(got.len(), std::mem::size_of::<AesGcm256>());
            assert_eq!(got, bytes(&expected));
        }
    }

    #[test]
    fn chacha20_poly1305_matches_kernel_layout_both_versions() {
        let key: [u8; 32] = fill(0x70);
        let iv: [u8; 12] = fill(0xe0);
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let expected = Chacha20Poly1305 {
                info: TlsCryptoInfo { version, cipher_type: 54 },
                iv,
                key,
                salt: [],
                rec_seq: [0xff; 8],
            };
            let got = crypto_info(version, Cipher::Chacha20Poly1305, &key, &iv, u64::MAX).unwrap();
            assert_eq!(got.len(), 56);
            assert_eq!(got.len(), std::mem::size_of::<Chacha20Poly1305>());
            assert_eq!(got, bytes(&expected));
        }
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        assert!(crypto_info(TLS_1_3_VERSION, Cipher::Aes128Gcm, &[0; 32], &[0; 12], 0).is_none());
        assert!(crypto_info(TLS_1_3_VERSION, Cipher::Aes256Gcm, &[0; 16], &[0; 12], 0).is_none());
        assert!(crypto_info(TLS_1_3_VERSION, Cipher::Chacha20Poly1305, &[0; 32], &[0; 8], 0).is_none());
    }

    #[test]
    fn extracted_secrets_become_crypto_info() {
        let key: [u8; 32] = fill(0x01);
        let iv: [u8; 12] = fill(0x81);
        let aes = (
            3u64,
            ConnectionTrafficSecrets::Aes256Gcm { key: AeadKey::from(key), iv: Iv::new(iv) },
        );
        assert_eq!(
            secret_info(TLS_1_3_VERSION, &aes).unwrap(),
            crypto_info(TLS_1_3_VERSION, Cipher::Aes256Gcm, &key, &iv, 3).unwrap()
        );
        let chacha = (
            9u64,
            ConnectionTrafficSecrets::Chacha20Poly1305 { key: AeadKey::from(key), iv: Iv::new(iv) },
        );
        assert_eq!(
            secret_info(TLS_1_2_VERSION, &chacha).unwrap(),
            crypto_info(TLS_1_2_VERSION, Cipher::Chacha20Poly1305, &key, &iv, 9).unwrap()
        );
    }

    #[test]
    fn suites_and_versions() {
        assert_eq!(cipher(CipherSuite::TLS13_AES_128_GCM_SHA256), Some(Cipher::Aes128Gcm));
        assert_eq!(
            cipher(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384),
            Some(Cipher::Aes256Gcm)
        );
        assert_eq!(
            cipher(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
            Some(Cipher::Chacha20Poly1305)
        );
        assert_eq!(cipher(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA), None);
        assert_eq!(tls_version(ProtocolVersion::TLSv1_2), Some(0x0303));
        assert_eq!(tls_version(ProtocolVersion::TLSv1_3), Some(0x0304));
    }

    #[test]
    fn only_what_the_kernel_takes_is_supported() {
        let mut asked = Vec::new();
        let answers = Answers::from(|version, cipher| {
            asked.push((version, cipher));
            cipher != Cipher::Chacha20Poly1305 && (version, cipher) != (ProtocolVersion::TLSv1_2, Cipher::Aes256Gcm)
        });
        assert_eq!(asked.len(), 6);
        assert!(!answers.is_empty() && Answers::from(|_, _| false).is_empty());
        let (v12, v13) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
        for (version, suite, supported) in [
            (v12, CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, true),
            (v13, CipherSuite::TLS13_AES_128_GCM_SHA256, true),
            (v12, CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, false),
            (v13, CipherSuite::TLS13_AES_256_GCM_SHA384, true),
            (v12, CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, false),
            (v13, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, false),
            (ProtocolVersion::TLSv1_1, CipherSuite::TLS13_AES_128_GCM_SHA256, false),
            (v12, CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA, false),
        ] {
            assert_eq!(answers.supported(version, suite), supported, "{version:?} {suite:?}");
        }
    }

    #[test]
    fn the_record_type_control_message_matches_the_kernel_layout() {
        let mut data = [0u8; 2];
        let mut iov = libc::iovec { iov_base: data.as_mut_ptr() as *mut libc::c_void, iov_len: 2 };
        let mut control = Control([0; 64]);
        let mut msg = message(&mut iov, &mut control);
        put_record_type(&mut msg, TLS_SET_RECORD_TYPE, ALERT);
        assert_eq!(msg.msg_controllen as usize, unsafe { libc::CMSG_LEN(1) } as usize);
        let header = std::mem::size_of::<libc::cmsghdr>();
        assert!(unsafe { libc::CMSG_SPACE(1) } as usize <= std::mem::size_of::<Control>());
        let cmsg: &libc::cmsghdr = unsafe { &*(control.0.as_ptr() as *const libc::cmsghdr) };
        assert_eq!((cmsg.cmsg_level, cmsg.cmsg_type), (282, 1));
        assert_eq!(cmsg.cmsg_len as usize, header + 1);
        assert_eq!(control.0[header], 21);
    }

    #[test]
    fn the_record_type_is_read_from_the_control_message() {
        let mut iov = libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 };
        let mut control = Control([0; 64]);
        let mut msg = message(&mut iov, &mut control);
        put_record_type(&mut msg, TLS_GET_RECORD_TYPE, HANDSHAKE);
        assert_eq!(record_type(&msg), Some(22));
        let mut msg = message(&mut iov, &mut control);
        put_record_type(&mut msg, TLS_SET_RECORD_TYPE, HANDSHAKE);
        assert_eq!(record_type(&msg), None);
        msg.msg_controllen = 0;
        assert_eq!(record_type(&msg), None);
    }

    #[test]
    fn records_are_data_eof_or_errors() {
        assert_eq!(record(None, b"GET").unwrap(), Record::Data);
        assert_eq!(record(Some(23), b"").unwrap(), Record::Data);
        assert_eq!(record(Some(21), &CLOSE_NOTIFY).unwrap(), Record::Closed);
        assert_eq!(record(Some(21), &[2, 0]).unwrap(), Record::Closed);
        let alert = record(Some(21), &[2, 48]).unwrap_err();
        assert_eq!(alert.to_string(), "SSL alert number 48");
        assert!(record(Some(21), &[2]).is_err());
        assert!(record(Some(22), &[24, 0, 0, 1, 0]).is_err());
        assert!(record(Some(20), &[1]).is_err());
    }

    #[test]
    fn close_notify_is_a_warning_alert_with_description_zero() {
        assert_eq!(CLOSE_NOTIFY, [1, 0]);
        assert_eq!(ALERT, 21);
    }
}
