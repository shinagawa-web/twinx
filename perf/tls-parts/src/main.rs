use std::cell::RefCell;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm, UnsupportedOperationError};
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, ring as provider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{Acceptor, ClientHello, ProducesTickets, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ClientConfig, ClientConnection, ConnectionTrafficSecrets, DigitallySignedStruct, Error, HandshakeKind, NamedGroup, ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite};

const PARTS: [&str; 7] = ["signature", "key exchange", "key schedule", "transcript hash", "ticket", "record encryption", "record decryption"];
const MB: usize = 1 << 20;

#[derive(Default)]
struct Clock {
    ns: [u64; 7],
    calls: [u64; 7],
    open: Vec<(Instant, u64)>,
}

thread_local! { static CLOCK: RefCell<Clock> = RefCell::default(); }

fn part<T>(i: usize, run: impl FnOnce() -> T) -> T {
    CLOCK.with_borrow_mut(|c| c.open.push((Instant::now(), 0)));
    let out = run();
    CLOCK.with_borrow_mut(|c| {
        let (start, inner) = c.open.pop().unwrap();
        let took = start.elapsed().as_nanos() as u64;
        c.ns[i] += took - inner;
        c.calls[i] += 1;
        if let Some(outer) = c.open.last_mut() { outer.1 += took }
    });
    out
}

#[derive(Debug)]
struct Kx(&'static dyn SupportedKxGroup);
struct Started(Box<dyn ActiveKeyExchange>);

impl SupportedKxGroup for Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> { part(1, || Ok(Box::new(Started(self.0.start()?)) as _)) }
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> { part(1, || self.0.start_and_complete(peer)) }
    fn name(&self) -> NamedGroup { self.0.name() }
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> { part(1, || self.0.complete(peer)) }
    fn pub_key(&self) -> &[u8] { self.0.pub_key() }
    fn group(&self) -> NamedGroup { self.0.group() }
}

struct Hashes(&'static dyn Hash);
struct Hashing(Box<dyn Context>);

impl Hash for Hashes {
    fn start(&self) -> Box<dyn Context> { part(3, || Box::new(Hashing(self.0.start())) as _) }
    fn hash(&self, data: &[u8]) -> Output { part(3, || self.0.hash(data)) }
    fn output_len(&self) -> usize { self.0.output_len() }
    fn algorithm(&self) -> HashAlgorithm { self.0.algorithm() }
}

impl Context for Hashing {
    fn fork_finish(&self) -> Output { part(3, || self.0.fork_finish()) }
    fn fork(&self) -> Box<dyn Context> { part(3, || Box::new(Hashing(self.0.fork())) as _) }
    fn finish(self: Box<Self>) -> Output { part(3, || self.0.finish()) }
    fn update(&mut self, data: &[u8]) { part(3, || self.0.update(data)) }
}

struct Schedule(&'static dyn Hkdf);
struct Expander(Box<dyn HkdfExpander>);

impl Hkdf for Schedule {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> { part(2, || Box::new(Expander(self.0.extract_from_zero_ikm(salt))) as _) }
    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> { part(2, || Box::new(Expander(self.0.extract_from_secret(salt, secret))) as _) }
    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> { part(2, || Box::new(Expander(self.0.expander_for_okm(okm))) as _) }
    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag { part(2, || self.0.hmac_sign(key, message)) }
}

impl HkdfExpander for Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> { part(2, || self.0.expand_slice(info, output)) }
    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock { part(2, || self.0.expand_block(info)) }
    fn hash_len(&self) -> usize { self.0.hash_len() }
}

struct Aead(&'static dyn Tls13AeadAlgorithm);
struct Sealing(Box<dyn MessageEncrypter>);
struct Opening(Box<dyn MessageDecrypter>);

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> { part(5, || Box::new(Sealing(self.0.encrypter(key, iv))) as _) }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> { part(6, || Box::new(Opening(self.0.decrypter(key, iv))) as _) }
    fn key_len(&self) -> usize { self.0.key_len() }
    fn extract_keys(&self, key: AeadKey, iv: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> { self.0.extract_keys(key, iv) }
}

impl MessageEncrypter for Sealing {
    fn encrypt(&mut self, msg: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, Error> { part(5, || self.0.encrypt(msg, seq)) }
    fn encrypted_payload_len(&self, n: usize) -> usize { self.0.encrypted_payload_len(n) }
}

impl MessageDecrypter for Opening {
    fn decrypt<'a>(&mut self, msg: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, Error> { part(6, || self.0.decrypt(msg, seq)) }
}

#[derive(Debug)]
struct Key(Arc<dyn SigningKey>);
#[derive(Debug)]
struct Signing(Box<dyn Signer>);

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> { Some(Box::new(Signing(offered.iter().find_map(|s| self.0.choose_scheme(&[*s]))?))) }
    fn algorithm(&self) -> SignatureAlgorithm { self.0.algorithm() }
}

impl Signer for Signing {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> { part(0, || self.0.sign(message)) }
    fn scheme(&self) -> SignatureScheme { self.0.scheme() }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> { Some(self.0.clone()) }
}

#[derive(Debug)]
struct Tickets { name: [u8; 16], key: LessSafeKey, context: [u8; 32] }

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool { true }
    fn lifetime(&self) -> u32 { 300 }
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        part(4, || {
            let mut nonce = [0; 12];
            provider::default_provider().secure_random.fill(&mut nonce).ok()?;
            let mut sealed = [&self.context[..], &UnixTime::now().as_secs().to_be_bytes(), plain].concat();
            self.key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(self.name), &mut sealed).ok()?;
            Some([&self.name[..], &nonce, &sealed].concat())
        })
    }
    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        part(4, || {
            let (nonce, sealed) = ticket.strip_prefix(&self.name)?.split_at_checked(12)?;
            let mut sealed = sealed.to_vec();
            let plain = self.key.open_in_place(Nonce::try_assume_unique_for_key(nonce).ok()?, Aad::from(self.name), &mut sealed).ok()?;
            Some(plain.strip_prefix(&self.context)?.get(8..)?.to_vec())
        })
    }
}

#[derive(Debug)]
struct Trusting;

impl ServerCertVerifier for Trusting {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> { Ok(ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { provider::default_provider().signature_verification_algorithms.supported_schemes() }
}

fn timed(suite: SupportedCipherSuite) -> SupportedCipherSuite {
    let SupportedCipherSuite::Tls13(s) = suite else { return suite };
    let mut t: Tls13CipherSuite = rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384.tls13().map(|_| Tls13CipherSuite { common: rustls::crypto::CipherSuiteCommon { suite: s.common.suite, hash_provider: s.common.hash_provider, confidentiality_limit: s.common.confidentiality_limit }, hkdf_provider: s.hkdf_provider, aead_alg: s.aead_alg, quic: None }).unwrap();
    t.common.hash_provider = Box::leak(Box::new(Hashes(s.common.hash_provider)));
    t.hkdf_provider = Box::leak(Box::new(Schedule(s.hkdf_provider)));
    t.aead_alg = Box::leak(Box::new(Aead(s.aead_alg)));
    SupportedCipherSuite::Tls13(Box::leak(Box::new(t)))
}

fn server(cert: &str, key: &str, split: bool) -> ServerConfig {
    let mut p = provider::default_provider();
    if split {
        p.cipher_suites = p.cipher_suites.into_iter().map(timed).collect();
        p.kx_groups = p.kx_groups.into_iter().map(|g| &*Box::leak(Box::new(Kx(g))) as _).collect();
    }
    let chain = vec![CertificateDer::from_pem_file(cert).unwrap()];
    let der = PrivateKeyDer::from_pem_file(key).unwrap();
    let certified = CertifiedKey::from_der(chain, der, &p).unwrap();
    let certified = CertifiedKey { key: Arc::new(Key(certified.key.clone())), ..certified };
    let mut c = ServerConfig::builder_with_provider(Arc::new(p)).with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13]).unwrap()
        .with_no_client_auth().with_cert_resolver(Arc::new(Fixed(Arc::new(certified))));
    c.cert_compressors = Vec::new();
    c.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    c.ticketer = Arc::new(Tickets { name: [7; 16], key: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[9; 32]).unwrap()), context: [3; 32] });
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    c
}

fn client(group: &'static dyn SupportedKxGroup) -> Arc<ClientConfig> {
    let p = CryptoProvider { kx_groups: vec![group], ..provider::default_provider() };
    Arc::new(ClientConfig::builder_with_provider(Arc::new(p)).with_safe_default_protocol_versions().unwrap()
        .dangerous().with_custom_certificate_verifier(Arc::new(Trusting)).with_no_client_auth())
}

fn connect(server: &ServerConfig, client: &Arc<ClientConfig>) -> (ServerConnection, ClientConnection, u64) {
    let mut c = ClientConnection::new(client.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
    let (mut up, mut down) = (Vec::new(), Vec::new());
    c.write_tls(&mut up).unwrap();
    let start = Instant::now();
    let mut acceptor = Acceptor::default();
    acceptor.read_tls(&mut &up[..]).unwrap();
    let accepted = acceptor.accept().unwrap().unwrap();
    let mut s = accepted.into_connection(Arc::new(server.clone())).map_err(|e| e.0).unwrap();
    while s.wants_write() { s.write_tls(&mut down).unwrap(); }
    let mut took = start.elapsed();
    let mut rest = &down[..];
    while !rest.is_empty() { c.read_tls(&mut rest).unwrap(); c.process_new_packets().unwrap(); }
    up.clear();
    while c.wants_write() { c.write_tls(&mut up).unwrap(); }
    down.clear();
    let start = Instant::now();
    let mut rest = &up[..];
    while !rest.is_empty() { s.read_tls(&mut rest).unwrap(); s.process_new_packets().unwrap(); }
    while s.wants_write() { s.write_tls(&mut down).unwrap(); }
    took += start.elapsed();
    let mut rest = &down[..];
    while !rest.is_empty() { c.read_tls(&mut rest).unwrap(); c.process_new_packets().unwrap(); }
    (s, c, took.as_nanos() as u64)
}

fn row(name: &str, total: u64, n: u64, calls: bool) {
    CLOCK.with_borrow(|c| {
        println!("\n{name}: {:.1} us", total as f64 / n as f64 / 1e3);
        let show = |p: &str, ns: u64, k: u64| println!("  {p:18} {:8.1} us {:5.1} %  {:.0} calls", ns as f64 / n as f64 / 1e3, 100.0 * ns as f64 / total as f64, k as f64 / n as f64);
        for (i, p) in PARTS.iter().enumerate().filter(|_| calls) { show(p, c.ns[i], c.calls[i]) }
        if calls { show("the rest", total - c.ns.iter().sum::<u64>(), 0) }
    });
}

fn handshakes(name: &str, (cert, key): (&str, &str), group: &'static dyn SupportedKxGroup, resumed: bool, split: bool) {
    let (s, c) = (server(cert, key, split), client(group));
    for _ in 0..200 { connect(&s, &c); }
    CLOCK.take();
    let (mut n, mut total) = (0, 0);
    while total < 700_000_000 {
        let c = if resumed { c.clone() } else { client(group) };
        let (server, _, ns) = connect(&s, &c);
        assert_eq!(server.handshake_kind(), Some(if resumed { HandshakeKind::Resumed } else { HandshakeKind::Full }));
        total += ns;
        n += 1;
    }
    row(name, total, n, split);
}

fn send(name: &str, cert: (&str, &str), split: bool) {
    let (mut s, mut c, _) = connect(&server(cert.0, cert.1, split), &client(provider::kx_group::X25519));
    let body = vec![7u8; MB];
    let (mut wire, mut plain) = (Vec::with_capacity(MB + (1 << 16)), vec![0; MB]);
    let (n, mut total) = (300, 0);
    CLOCK.take();
    for _ in 0..n {
        wire.clear();
        let start = Instant::now();
        for block in body.chunks(1 << 16) {
            s.writer().write_all(block).unwrap();
            while s.wants_write() { s.write_tls(&mut wire).unwrap(); }
        }
        total += start.elapsed().as_nanos() as u64;
        let (mut rest, mut got) = (&wire[..], 0);
        while !rest.is_empty() {
            c.read_tls(&mut rest).unwrap();
            c.process_new_packets().unwrap();
            while let Ok(k @ 1..) = c.reader().read(&mut plain[got..]) { got += k }
        }
        assert_eq!(got, MB);
    }
    row(name, total, n, split);
}

fn bare() {
    let mut body = vec![7u8; 16384];
    for (name, alg) in [("AES-128-GCM", &AES_128_GCM), ("AES-256-GCM", &AES_256_GCM), ("ChaCha20-Poly1305", &CHACHA20_POLY1305)] {
        let key = LessSafeKey::new(UnboundKey::new(alg, &vec![9; alg.key_len()]).unwrap());
        let start = Instant::now();
        for i in 0..64 * 300u64 {
            let mut nonce = [0; 12];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            let _ = std::hint::black_box(key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from([0u8; 5]), &mut body).unwrap());
        }
        println!("ring {name}, 1 MB in 16 KB records: {:.1} us", start.elapsed().as_nanos() as f64 / 300e3);
    }
    let (from, mut to) = (vec![1u8; MB], vec![0u8; MB]);
    let start = Instant::now();
    for _ in 0..300 { std::hint::black_box(&mut to).copy_from_slice(std::hint::black_box(&from)); }
    println!("one copy of 1 MB: {:.1} us", start.elapsed().as_nanos() as f64 / 300e3);
    for group in provider::ALL_KX_GROUPS {
        let peer = group.start().unwrap().pub_key().to_vec();
        let start = Instant::now();
        for _ in 0..2000 { std::hint::black_box(group.start().unwrap()); }
        let made = start.elapsed().as_nanos() as f64 / 2e6;
        let start = Instant::now();
        for _ in 0..2000 { std::hint::black_box(group.start_and_complete(&peer).unwrap()); }
        println!("ring {:?}: a key {made:.1} us, a key and the secret {:.1} us", group.name(), start.elapsed().as_nanos() as f64 / 2e6);
    }
    CLOCK.take();
    for _ in 0..100_000 { part(0, || ()); }
    let start = Instant::now();
    for _ in 0..100_000 { part(0, || ()); }
    println!("the clock itself, each call: {:.3} us", start.elapsed().as_nanos() as f64 / 1e8);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, rsa, rsa_key, ec, ec_key] = args.iter().map(String::as_str).collect::<Vec<_>>()[..] else { panic!("usage: tls-parts rsa.pem rsa.key ec.pem ec.key") };
    use provider::kx_group::{SECP256R1, SECP384R1, X25519};
    for split in [false, true] {
        handshakes("full, RSA 2048, X25519", (rsa, rsa_key), X25519, false, split);
        handshakes("full, ECDSA P-256, X25519", (ec, ec_key), X25519, false, split);
        handshakes("full, ECDSA P-256, P-256", (ec, ec_key), SECP256R1, false, split);
        handshakes("full, ECDSA P-256, P-384", (ec, ec_key), SECP384R1, false, split);
        handshakes("resumed, X25519", (rsa, rsa_key), X25519, true, split);
        send("1 MB", (rsa, rsa_key), split);
    }
    println!();
    bare();
}
