use std::cell::Cell;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime};
use x509_parser::asn1_rs::{Any, BitString, Tag};
use x509_parser::prelude::{ASN1Time, AlgorithmIdentifier, CertificateRevocationList, FromDer, GeneralName, ParsedExtension, SubjectPublicKeyInfo, X509Certificate, X509Extension, X509Version};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::conf::Config;
use crate::ktls::{Kernel, OwnLog, Wire, KERNEL};
use crate::stream::Stream;
use crate::tls_names::{cipher, curve};
use crate::vars::Render;
use twinx_engine::tls_files::{bad_end, no_start_line, unmarked, Kind};

#[derive(Debug)]
enum Key {
    Der(PrivateKeyDer<'static>),
    Signing(Arc<dyn rustls::sign::SigningKey>),
}

impl Key {
    fn copy(&self) -> Key {
        match self { Key::Der(der) => Key::Der(der.clone_key()), Key::Signing(key) => Key::Signing(key.clone()) }
    }
}

pub struct Passwords(Vec<Vec<u8>>);

impl std::fmt::Debug for Passwords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passwords")
    }
}

impl Passwords {
    pub fn read(path: &Path) -> Result<Passwords, String> {
        let mut bytes = Vec::new();
        let mut opened = std::fs::File::open(path).map_err(|e| crate::spool::failed("open()", path, &e))?;
        std::io::Read::read_to_end(&mut opened, &mut bytes).map_err(|e| crate::spool::failed("read()", path, &e))?;
        Ok(Passwords(twinx_engine::tls_keys::password_lines(&bytes)))
    }
}

pub type Client = (Arc<ClientConfig>, Option<Arc<Passwords>>);

fn load(cert: &Path, key: &Path, passwords: Option<&Passwords>, kept: bool) -> Result<(Vec<CertificateDer<'static>>, Key), String> {
    Ok((chain(cert, kept)?, private_key(key, passwords, kept)?.0))
}

static GENERATION: AtomicU64 = AtomicU64::new(0);

#[cfg(not(test))]
static CURRENT: (AtomicBool, AtomicU64) = (AtomicBool::new(true), AtomicU64::new(0));

#[cfg(test)]
thread_local! { static CURRENT: (AtomicBool, AtomicU64) = const { (AtomicBool::new(true), AtomicU64::new(0)) } }

#[cfg(not(test))]
fn current<T>(f: impl FnOnce(&(AtomicBool, AtomicU64)) -> T) -> T {
    f(&CURRENT)
}

#[cfg(test)]
fn current<T>(f: impl FnOnce(&(AtomicBool, AtomicU64)) -> T) -> T {
    CURRENT.with(f)
}

pub fn new_configuration(inheritable: bool) {
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    current(|c| { c.0.store(inheritable, Ordering::Relaxed); c.1.store(generation, Ordering::Relaxed) });
}

static LOADED: Mutex<Vec<(PathBuf, (i64, u64), u64, Vec<u8>)>> = Mutex::new(Vec::new());

#[cfg(test)]
pub fn holding() -> impl Sized {
    LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn read(path: &Path, kept: bool) -> std::io::Result<Vec<u8>> {
    if let Some(data) = data(path) { return Ok(data.to_vec()) }
    let ((inheritable, generation), mut loaded) = (current(|c| (c.0.load(Ordering::Relaxed), c.1.load(Ordering::Relaxed))), LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    if let Some(old) = loaded.iter().find(|l| kept && l.0 == path && l.2 == generation) { return Ok(old.3.clone()) }
    let (meta, inherit) = (file(path), kept && inheritable);
    if let Some(old) = loaded.iter_mut().find(|l| inherit && l.0 == path && Some(l.1) == meta) { old.2 = generation; return Ok(old.3.clone()) }
    let data = std::fs::read(path)?;
    if let Some(meta) = meta.filter(|_| kept) { loaded.retain(|l| l.0 != path); loaded.push((path.to_path_buf(), meta, generation, data.clone())); }
    Ok(data)
}

fn certificates(pem: &[u8]) -> Option<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem) {
        let block = block.ok()?;
        if !["CERTIFICATE", "TRUSTED CERTIFICATE"].contains(&block.label.as_str()) { continue }
        let rest = X509Certificate::from_der(&block.contents).ok()?.0.len();
        let rest = if block.label == "CERTIFICATE" { 0 } else { rest };
        certs.push(CertificateDer::from(block.contents[..block.contents.len() - rest].to_vec()));
    }
    Some(certs)
}

fn chain(cert: &Path, kept: bool) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = read(cert, kept).map_err(|e| format!("cannot load certificate \"{}\": {}", shown(cert), match e.kind() {
        std::io::ErrorKind::IsADirectory => format!("PEM_read_bio_X509_AUX() failed (SSL: {})", no_start_line(Kind::Certificate)),
        _ => bio_failed(cert, &e),
    }))?;
    let pem = unmarked(&pem);
    if let Some(e) = bad_end(Kind::Certificate, &pem) { return Err(format!("cannot load certificate \"{}\": {e}", shown(cert))) }
    certificates(&pem).filter(|c| !c.is_empty()).ok_or_else(|| format!("cannot load certificate \"{}\"", shown(cert)))
}

fn empty_directory(e: std::io::Error) -> std::io::Result<Vec<u8>> {
    if e.kind() == std::io::ErrorKind::IsADirectory { Ok(Vec::new()) } else { Err(e) }
}

fn bio_failed(path: &Path, e: &std::io::Error) -> String {
    match fopen_failed(path, e) {
        Some(ssl) => format!("BIO_new_file() failed (SSL: {ssl})"),
        None => "BIO_new_file() failed".to_string(),
    }
}

fn fopen_failed(path: &Path, e: &std::io::Error) -> Option<String> {
    fopen_failed_in(path, "r", e)
}

fn fopen_failed_in(path: &Path, mode: &str, e: &std::io::Error) -> Option<String> {
    let f = path.display();
    match e.kind() {
        std::io::ErrorKind::NotFound => Some(format!("error:80000002:system library::No such file or directory:calling fopen({f}, {mode}) error:10000080:BIO routines::no such file")),
        std::io::ErrorKind::PermissionDenied => Some(format!("error:8000000D:system library::Permission denied:calling fopen({f}, {mode}) error:10080002:BIO routines::system lib")),
        _ => None,
    }
}

pub fn conf_command_files(files: &[Vec<PathBuf>; 3]) -> Result<(), String> {
    for (command, list) in ["Certificate", "PrivateKey", "ChainCAFile"].into_iter().zip(files) {
        for file in list {
            if let Err(e) = std::fs::File::open(file) {
                if e.kind() == std::io::ErrorKind::NotFound { return Err(twinx_engine::tls_files::conf_command_missing(command, file)) }
                let ssl = fopen_failed(file, &e).map_or_else(String::new, |ssl| format!(" (SSL: {ssl})"));
                return Err(format!("SSL_CONF_cmd(\"{command}\", \"{}\") failed{ssl}", file.display()))
            }
        }
    }
    if files[2].is_empty() { Ok(()) } else { Err(twinx_engine::tls_names::chain_ca_file_refused("ssl_conf_command")) }
}

pub fn certless(trust: &[&Path], options: &Options) -> Result<(), String> {
    if options.verify { ca_names(options.client_ca.as_deref())?; }
    trust.iter().try_for_each(|p| trusted(p).map(drop))?;
    options.crl.as_deref().map(crls).transpose().map(drop)
}

pub fn ticket_keys(files: &[PathBuf]) -> Result<(), String> {
    files.iter().try_for_each(|f| TicketKey::load(f).map(drop))
}

fn private_key(key: &Path, passwords: Option<&Passwords>, kept: bool) -> Result<(Key, bool), String> {
    if let Some(spec) = key.to_str().filter(|k| k.starts_with("engine:")) {
        return crate::pkcs11::engine_key(spec).map(|k| (Key::Signing(k), false)).map_err(|e| engine_error(spec, &e));
    }
    let passwords = passwords.map(|p| p.0.as_slice());
    if let Some(spec) = key.to_str().filter(|k| k.strip_prefix("store:").and_then(crate::pkcs11::store_scheme).is_some()) {
        let password = passwords.map(|p| p.first().map(|p| String::from_utf8_lossy(p)).unwrap_or_default());
        let (signing, asked) = crate::pkcs11::store_key(spec, crate::openssl_conf::load(), password.as_deref())?;
        return Ok((Key::Signing(Arc::new(signing)), asked));
    }
    let given = passwords.is_some();
    let passwords = passwords.unwrap_or_default();
    let path = stored(key);
    let text = read(&path, kept).map_err(|e| format!("cannot load certificate key \"{}\": {}", shown(key), bio_failed(&path, &e)))?;
    let text = String::from_utf8(unmarked(&text).into_owned()).unwrap_or_default();
    if let Some(e) = bad_end(Kind::Key, text.as_bytes()) { return Err(format!("cannot load certificate key \"{}\": PEM_read_bio_PrivateKey() failed (SSL: {e})", shown(key))) }
    let encrypted = pkcs8::der::Document::from_pem(&text).ok().filter(|(label, _)| *label == "ENCRYPTED PRIVATE KEY").map(|(_, doc)| doc);
    if given && let Some(e) = encrypted.as_ref().and_then(|doc| twinx_engine::tls_keys::illegal_scrypt(doc.as_bytes())) {
        return Err(format!("cannot load certificate key \"{}\": PEM_read_bio_PrivateKey() failed (SSL: {e})", shown(key)));
    }
    let decrypt = |doc: &pkcs8::der::Document| passwords.iter().find_map(|p| pkcs8::EncryptedPrivateKeyInfoRef::try_from(doc.as_bytes()).ok()?.decrypt(p).ok());
    let found = match &encrypted { Some(doc) => decrypt(doc).map(|d| PrivateKeyDer::Pkcs8(d.as_bytes().to_vec().into())), None => PrivateKeyDer::from_pem_slice(text.as_bytes()).ok() };
    let old = if found.is_none() && encrypted.is_none() { old_pem_key(text.as_bytes(), given.then_some(passwords)).map_err(|e| format!("cannot load certificate key \"{}\": PEM_read_bio_PrivateKey() failed (SSL: {e})", shown(key)))? } else { None };
    let asked = encrypted.is_some() || old.is_some();
    let found = found.or(old).and_then(|k| match provider().key_provider.load_private_key(k.clone_key()) {
        Ok(_) => Some(Key::Der(k)),
        Err(_) => crate::rsa::RsaKey::load(&k).map(|k| Key::Signing(Arc::new(k))),
    });
    Ok((found.ok_or_else(|| format!("cannot load certificate key \"{}\"", shown(key)))?, asked))
}

fn old_pem_key(pem: &[u8], passwords: Option<&[Vec<u8>]>) -> Result<Option<PrivateKeyDer<'static>>, String> {
    let Some(passwords) = passwords else { return twinx_engine::tls_keys::no_password(pem).map_or(Ok(None), |e| Err(e.to_string())) };
    let Some((name, der)) = twinx_engine::tls_keys::decrypted(pem, passwords)? else { return Ok(None) };
    Ok(match name.as_str() {
        "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(der.into())),
        "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(der.into())),
        "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(der.into())),
        _ => None,
    })
}

pub use twinx_engine::tls::{certificate_path, key_path};
use twinx_engine::tls::{data, shown};

fn engine_error(key: &str, reason: &str) -> String {
    if reason == crate::pkcs11::ENGINE_BY_ID { return format!("cannot load certificate key \"{key}\": {}", crate::pkcs11::engine_by_id_failed(key)) }
    format!("cannot load certificate key \"{key}\": {reason}")
}

fn stored(key: &Path) -> PathBuf {
    let Some(uri) = key.to_str().and_then(|k| k.strip_prefix("store:")) else { return key.to_path_buf() };
    let path = uri.strip_prefix("file:").map_or(uri, |p| p.strip_prefix("//localhost").or_else(|| p.strip_prefix("//")).unwrap_or(p));
    PathBuf::from(path)
}

#[derive(Debug)]
pub struct CertCache {
    max: usize,
    valid: u64,
    inactive: u64,
    nodes: Mutex<Vec<Node>>,
}

#[derive(Debug)]
struct Node {
    key: bool,
    path: PathBuf,
    value: Object,
    created: u64,
    accessed: u64,
    file: (i64, u64),
}

#[derive(Debug)]
struct Object {
    chain: Vec<CertificateDer<'static>>,
    key: Option<Key>,
}

impl Object {
    fn copy(&self) -> Object {
        Object { chain: self.chain.clone(), key: self.key.as_ref().map(Key::copy) }
    }
}

fn file(path: &Path) -> Option<(i64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.mtime(), m.ino()))
}

fn now() -> u64 {
    crate::clock::seconds() as u64
}

impl CertCache {
    pub fn new(max: usize, valid: u64, inactive: u64) -> CertCache {
        CertCache { max, valid, inactive, nodes: Mutex::new(Vec::new()) }
    }

    fn fetch(&self, key: bool, path: &Path, invalidate: bool, create: &dyn Fn() -> Result<(Object, bool), String>) -> Result<Object, String> {
        let (now, mut nodes) = (now(), self.nodes.lock().unwrap());
        if let Some(i) = nodes.iter().position(|n| n.key == key && n.path == path) {
            let mut node = nodes.remove(i);
            let stale = invalidate || now.saturating_sub(node.created) > self.valid;
            let changed = if stale { file(path) } else { Some(node.file) };
            if invalidate || changed != Some(node.file) {
                node.file = changed.unwrap_or_default();
                let (value, uncached) = create()?;
                if uncached { return Ok(value) }
                node.value = value;
            }
            if stale { node.created = now; }
            node.accessed = now;
            let value = node.value.copy();
            nodes.push(node);
            return Ok(value);
        }
        let (value, uncached) = create()?;
        if uncached { return Ok(value) }
        self.expire(&mut nodes, 1, now);
        if nodes.len() >= self.max { self.expire(&mut nodes, 0, now); }
        nodes.push(Node { key, path: path.into(), value: value.copy(), created: now, accessed: now, file: file(path).unwrap_or_default() });
        Ok(value)
    }

    fn expire(&self, nodes: &mut Vec<Node>, mut n: u32, now: u64) {
        while n < 3 && !nodes.is_empty() {
            if n != 0 && now.saturating_sub(nodes[0].accessed) <= self.inactive { return }
            n += 1;
            nodes.remove(0);
        }
    }
}

fn trusted(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = read(path, true).map_err(|e| format!("cannot load certificate \"{}\": {}", path.display(), bio_failed(path, &e)))?;
    let pem = unmarked(&pem);
    if let Some(e) = bad_end(Kind::Trusted, &pem) {
        let shown = path.display();
        return Err(if twinx_engine::nginx_version::before("1.27") { format!("SSL_CTX_load_verify_locations(\"{shown}\") failed{e}") } else { format!("cannot load certificate \"{shown}\": {e}") });
    }
    let certs = certificates(&pem).filter(|c| !c.is_empty());
    certs.ok_or_else(|| format!("cannot load certificate \"{}\": PEM_read_bio_X509_AUX() failed", path.display()))
}

fn crls(path: &Path) -> Result<Arc<[Crl]>, String> {
    let lookup = twinx_engine::nginx_version::before("1.27");
    let failed = |why: String| if lookup { format!("X509_LOOKUP_load_file(\"{}\") failed{why}", path.display()) } else { format!("cannot load CRL \"{}\": {why}", path.display()) };
    let pem = read(path, true).or_else(empty_directory).map_err(|e| if lookup { failed(fopen_failed(path, &e).map(|ssl| format!(" (SSL: {ssl})")).unwrap_or_default()) } else { failed(bio_failed(path, &e)) })?;
    if let Some(e) = bad_end(Kind::Crl, &pem) { return Err(failed(e)) }
    let crls: Option<Vec<Crl>> = CertificateRevocationListDer::pem_slice_iter(&pem).map(|c| c.ok().and_then(|c| Crl::load(&c))).collect();
    let found = CertificateRevocationListDer::pem_slice_iter(&pem).next().is_some();
    crls.filter(|c| !c.is_empty()).map(Arc::from).ok_or_else(|| failed(crl_queue(lookup, found)))
}

fn crl_queue(lookup: bool, found: bool) -> String {
    match (lookup, found) {
        (false, false) => "PEM_read_bio_X509_CRL() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: X509 CRL)".to_string(),
        (false, true) => "PEM_read_bio_X509_CRL() failed".to_string(),
        (true, false) if twinx_engine::nginx_version::before("1.25") => " (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)".to_string(),
        (true, false) => " (SSL: error:05800088:x509 certificate routines::no certificate or crl found)".to_string(),
        (true, true) => String::new(),
    }
}

const DELTA_CRL_INDICATOR: &str = "2.5.29.27";

#[derive(Debug)]
struct Crl {
    der: Vec<u8>,
    issuer: Vec<u8>,
    last_update: ASN1Time,
    next_update: Option<ASN1Time>,
    revoked: HashSet<Vec<u8>>,
    usable: bool,
    critical: bool,
    only_user: bool,
    only_ca: bool,
    only_attribute: bool,
}

impl Crl {
    fn load(der: &[u8]) -> Option<Crl> {
        let (_, crl) = CertificateRevocationList::from_der(der).ok()?;
        let revoked = crl.iter_revoked_certificates().map(|r| r.raw_serial().to_vec()).collect();
        let unknown = |extensions: &[X509Extension], known: &[&str]| extensions.iter().any(|e| e.critical && !known.contains(&e.oid.to_id_string().as_str()));
        let critical = unknown(crl.extensions(), &[DELTA_CRL_INDICATOR, "2.5.29.28", "2.5.29.35"]) || crl.iter_revoked_certificates().any(|r| unknown(r.extensions(), &["2.5.29.29"]));
        let delta = crl.extensions().iter().any(|e| e.oid.to_id_string() == DELTA_CRL_INDICATOR);
        let scope = crl.extensions().iter().find_map(|e| if let ParsedExtension::IssuingDistributionPoint(p) = e.parsed_extension() { Some(p) } else { None });
        let (only_user, only_ca, only_attribute) = scope.map_or((false, false, false), |p| (p.only_contains_user_certs, p.only_contains_ca_certs, p.only_contains_attribute_certs));
        let only = [only_user, only_ca, only_attribute].into_iter().filter(|o| *o).count();
        let usable = !delta && scope.is_none_or(|p| !p.indirect_crl && p.only_some_reasons.is_none() && (only == 1 || only == 0 && p.distribution_point.is_some()));
        Some(Crl { der: der.to_vec(), issuer: crl.issuer().as_raw().to_vec(), last_update: crl.last_update(), next_update: crl.next_update(), revoked, usable, critical, only_user, only_ca, only_attribute })
    }

    fn covers(&self, cert: &X509Certificate) -> bool {
        !self.only_attribute && if cert.is_ca() { !self.only_user } else { !self.only_ca }
    }

    fn time_errors(&self, now: ASN1Time) -> impl Iterator<Item = &'static str> {
        let early = (self.last_update > now).then_some("CRL is not yet valid");
        early.into_iter().chain(self.next_update.is_some_and(|t| t <= now).then_some("CRL has expired"))
    }

    fn signed_by(&self, key: &SubjectPublicKeyInfo) -> bool {
        let Ok((_, outer)) = Any::from_der(&self.der) else { return false };
        let Ok((rest, _)) = Any::from_der(outer.data) else { return false };
        let tbs = &outer.data[..outer.data.len() - rest.len()];
        let Ok((rest, algorithm)) = AlgorithmIdentifier::from_der(rest) else { return false };
        let Ok((_, signature)) = BitString::from_der(rest) else { return false };
        x509_parser::verify::verify_signature(key, &algorithm, &signature, tbs).is_ok()
    }
}

#[derive(Debug)]
struct Renamed<T: ?Sized>(Arc<T>, Option<String>, Arc<Mutex<Option<String>>>);

impl<T: ?Sized> Renamed<T> {
    fn rename(&self, value: Vec<u8>) -> Option<Vec<u8>> {
        let n = usize::from(*value.get(1).filter(|_| value[0] == 1).unwrap_or(&0));
        let (was, rest) = match *value.first()? { 0 => (None, value.get(1..)?), 1 => (Some(String::from_utf8_lossy(value.get(2..2 + n)?).into_owned()), value.get(2 + n..)?), _ => return None };
        *self.2.lock().unwrap() = was;
        let name = self.1.as_deref().map(str::as_bytes).filter(|n| n.len() <= 255);
        Some(name.map_or_else(|| vec![0], |n| [&[1, n.len() as u8][..], n].concat()).into_iter().chain(rest.iter().copied()).collect())
    }
}

impl rustls::server::ProducesTickets for Renamed<dyn rustls::server::ProducesTickets> {
    fn enabled(&self) -> bool {
        self.0.enabled()
    }

    fn lifetime(&self) -> u32 {
        self.0.lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.rename(self.0.decrypt(cipher)?)
    }
}

impl rustls::server::StoresServerSessions for Renamed<dyn rustls::server::StoresServerSessions> {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.0.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.rename(self.0.get(key)?)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.rename(self.0.take(key)?)
    }

    fn can_cache(&self) -> bool {
        self.0.can_cache()
    }
}

thread_local! { static RESUMED: Cell<bool> = const { Cell::new(false) } }

pub fn take_resumed() -> bool {
    RESUMED.with(|r| r.replace(false))
}

fn noted(found: Option<Vec<u8>>) -> Option<Vec<u8>> {
    if found.is_some() { RESUMED.with(|r| r.set(true)); }
    found
}

#[derive(Debug)]
struct Noted<T: ?Sized>(Arc<T>);

impl rustls::server::ProducesTickets for Noted<dyn rustls::server::ProducesTickets> {
    fn enabled(&self) -> bool {
        self.0.enabled()
    }

    fn lifetime(&self) -> u32 {
        self.0.lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        noted(self.0.decrypt(cipher))
    }
}

impl rustls::server::StoresServerSessions for Noted<dyn rustls::server::StoresServerSessions> {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.0.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        noted(self.0.get(key))
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        noted(self.0.take(key))
    }

    fn can_cache(&self) -> bool {
        self.0.can_cache()
    }
}

pub fn noting(config: &mut ServerConfig) {
    config.session_storage = Arc::new(Noted(config.session_storage.clone()));
    config.ticketer = Arc::new(Noted(config.ticketer.clone()));
}

#[derive(Debug)]
struct Kept(Arc<dyn rustls::server::StoresServerSessions>);

impl rustls::server::StoresServerSessions for Kept {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.0.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key)
    }

    fn can_cache(&self) -> bool {
        self.0.can_cache()
    }
}

#[derive(Debug)]
struct Builtin {
    max: usize,
    timeout: Duration,
    kept: Mutex<(std::collections::HashMap<Vec<u8>, (Vec<u8>, Instant)>, std::collections::VecDeque<Vec<u8>>, usize)>,
}

impl Builtin {
    fn new(max: usize, timeout: Duration) -> Builtin {
        Builtin { max: if max == 0 { usize::MAX } else { max }, timeout, kept: Mutex::default() }
    }

    fn expired(&self, at: Instant, now: Instant) -> bool {
        now.saturating_duration_since(at) > self.timeout
    }

    fn put_at(&self, key: Vec<u8>, value: Vec<u8>, now: Instant) -> bool {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        let (map, oldest, puts) = &mut *kept;
        if map.insert(key.clone(), (value, now)).is_none() {
            oldest.push_back(key);
            while map.len() > self.max {
                let Some(old) = oldest.pop_front() else { break };
                map.remove(&old);
            }
        }
        *puts += 1;
        if puts.is_multiple_of(255) {
            map.retain(|_, (_, at)| !self.expired(*at, now));
            oldest.retain(|k| map.contains_key(k));
        }
        true
    }

    fn get_at(&self, key: &[u8], now: Instant) -> Option<Vec<u8>> {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        let (map, oldest, _) = &mut *kept;
        let (value, at) = map.get(key)?;
        if !self.expired(*at, now) { return Some(value.clone()); }
        map.remove(key);
        oldest.retain(|k| k.as_slice() != key);
        None
    }

    fn take_at(&self, key: &[u8], now: Instant) -> Option<Vec<u8>> {
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        let (map, oldest, _) = &mut *kept;
        let (value, at) = map.remove(key)?;
        oldest.retain(|k| k.as_slice() != key);
        (!self.expired(at, now)).then_some(value)
    }
}

impl rustls::server::StoresServerSessions for Builtin {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.put_at(key, value, Instant::now())
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.get_at(key, Instant::now())
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.take_at(key, Instant::now())
    }

    fn can_cache(&self) -> bool {
        true
    }
}

#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    let kx_groups = crate::tls_names::GROUPS.iter().map(|g| g.0).collect::<Vec<_>>();
    Arc::new(CryptoProvider { kx_groups: groups(&kx_groups), ..rustls::crypto::ring::default_provider() })
}

fn suites(ids: &[u16]) -> Vec<rustls::SupportedCipherSuite> {
    ids.iter().filter_map(|&id| rustls::crypto::ring::ALL_CIPHER_SUITES.iter().find(|s| u16::from(s.suite()) == id).copied()).collect()
}

fn groups(ids: &[u16]) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    ids.iter().filter_map(|&id| rustls::crypto::ring::ALL_KX_GROUPS.iter().find(|g| u16::from(g.name()) == id).copied()).collect()
}

#[derive(Debug)]
pub struct ServerTls {
    pub(crate) config: Arc<ServerConfig>,
    trusted: Vec<CertificateDer<'static>>,
    crls: Option<Arc<[Crl]>>,
    depth: usize,
    named: Option<Arc<Named>>,
    no_version: bool,
    tls12_ticketer: Option<Arc<dyn rustls::server::ProducesTickets>>,
    ocsp: Option<crate::ocsp::Ocsp>,
    #[allow(dead_code)]
    pub(crate) ktls: bool,
    pub(crate) warnings: Vec<String>,
    pub(crate) surroundings: Surroundings,
}

type Resolving = Option<(Arc<crate::resolver::Resolver>, Duration)>;
type Surroundings = Arc<std::sync::OnceLock<(Vec<(Arc<crate::log::Log>, usize)>, Resolving)>>;

pub use crate::conf::{BUILTIN, Stapling};

pub type SessionZone = Arc<std::sync::OnceLock<Arc<crate::shm::Zone>>>;

#[derive(Debug, Clone)]
pub struct Sessions {
    pub tickets: bool,
    pub cache: bool,
    pub builtin: usize,
    pub zone: Option<SessionZone>,
    pub timeout: u64,
    pub early_data: bool,
    pub unnamed: Option<usize>,
}

impl Default for Sessions {
    fn default() -> Sessions {
        let plain = crate::conf::SessionOptions::default();
        Sessions { tickets: plain.tickets, cache: plain.cache, builtin: plain.builtin as usize, zone: None, timeout: plain.timeout, early_data: plain.early_data, unnamed: None }
    }
}

#[derive(Debug)]
struct Shared(SessionZone, u64, [u8; 32]);

impl Shared {
    fn key(&self, id: &[u8]) -> Vec<u8> {
        [&self.2[..], id].concat()
    }
}

impl rustls::server::StoresServerSessions for Shared {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.0.get().is_some_and(|zone| zone.put(&self.key(&key), &value, now() + self.1))
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get()?.get(&self.key(key), now())
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.get(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct Rotated {
    zone: Option<(SessionZone, u64)>,
    file: Vec<TicketKey>,
    fixed: TicketKey,
}

impl Rotated {
    fn new(zone: Option<(SessionZone, u64)>, file: Vec<TicketKey>) -> Result<Rotated, String> {
        Ok(Rotated { zone, file, fixed: TicketKey::random()? })
    }

    fn keys(&self) -> Option<Vec<TicketKey>> {
        let Some((zone, timeout)) = &self.zone else { return None };
        let now = now();
        zone.get()?.ticket_keys(now, now + timeout, || random_key().ok())?.iter().map(TicketKey::raw).collect()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if let Some(key) = self.file.first() { return key.seal(plain) }
        if self.zone.is_some() { return self.keys()?.first()?.seal(plain) }
        self.fixed.seal(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let open = |keys: &[TicketKey]| keys.iter().find(|k| cipher.starts_with(&k.name))?.open(cipher);
        if !self.file.is_empty() { return open(&self.file) }
        if self.zone.is_some() { return open(&self.keys()?) }
        open(std::slice::from_ref(&self.fixed))
    }
}

fn context(keys: &[Arc<rustls::sign::CertifiedKey>], names: &[&Path], cas: &[DistinguishedName]) -> [u8; 32] {
    let mut c = ring::digest::Context::new(&ring::digest::SHA256);
    keys.iter().flat_map(|k| &k.cert).for_each(|d| c.update(d));
    names.iter().for_each(|n| c.update(n.as_os_str().as_encoded_bytes()));
    cas.iter().for_each(|n| c.update(n.as_ref()));
    c.finish().as_ref().try_into().unwrap_or_default()
}

fn own_context(context: [u8; 32], server: usize) -> [u8; 32] {
    let own = [&context[..], &server.to_be_bytes()].concat();
    ring::digest::digest(&ring::digest::SHA256, &own).as_ref().try_into().unwrap_or(context)
}

pub fn unnamed_zone() -> Result<SessionZone, String> {
    Ok(Arc::new(std::sync::OnceLock::from(crate::shm::zone("early data:", 1 << 20)?)))
}

fn random_key() -> Result<[u8; 48], String> {
    let mut data = [0u8; 48];
    provider().secure_random.fill(&mut data).map_err(|_| "no random bytes for a session ticket key")?;
    Ok(data)
}

#[derive(Debug)]
struct TicketKey {
    name: [u8; 16],
    key: ring::aead::LessSafeKey,
}

impl TicketKey {
    fn load(file: &Path) -> Result<TicketKey, String> {
        let mut opened = std::fs::File::open(file).map_err(|e| crate::spool::failed("open()", file, &e))?;
        let size = opened.metadata().map_err(|e| crate::spool::failed("fstat()", file, &e))?.len();
        if size != 48 && size != 80 { return Err(format!("\"{}\" must be 48 or 80 bytes", file.display())) }
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut opened, &mut data).map_err(|e| crate::spool::failed("pread()", file, &e))?;
        let (alg, key) = match data.len() { 48 => (&ring::aead::AES_128_GCM, &data[16..32]), 80 => (&ring::aead::AES_256_GCM, &data[48..]), _ => return Err(format!("\"{}\" must be 48 or 80 bytes", file.display())) };
        Ok(TicketKey { name: data[..16].try_into().map_err(|_| "short")?, key: ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(alg, key).map_err(|_| "bad key")?) })
    }

    fn random() -> Result<TicketKey, String> {
        TicketKey::raw(&random_key()?).ok_or_else(|| "bad key".to_string())
    }

    fn raw(data: &[u8; 48]) -> Option<TicketKey> {
        Some(TicketKey { name: data[..16].try_into().ok()?, key: ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &data[16..]).ok()?) })
    }

    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; 12];
        provider().secure_random.fill(&mut nonce).ok()?;
        let mut sealed = plain.to_vec();
        self.key.seal_in_place_append_tag(ring::aead::Nonce::assume_unique_for_key(nonce), ring::aead::Aad::from(self.name), &mut sealed).ok()?;
        Some([&self.name[..], &nonce, &sealed].concat())
    }

    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let (nonce, sealed) = ticket.get(16..)?.split_at_checked(12)?;
        let mut sealed = sealed.to_vec();
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
        Some(self.key.open_in_place(nonce, ring::aead::Aad::from(self.name), &mut sealed).ok()?.to_vec())
    }
}

const TLS13_TICKET_LIFETIME: u64 = 7 * 24 * 60 * 60;

thread_local! { static SEALED_TLS13: Cell<bool> = const { Cell::new(false) } }

fn is_tls13(session: &[u8]) -> bool {
    let name = match session { [1, n, ..] => 1 + usize::from(*n), _ => 0 };
    session.get(1 + name..3 + name) == Some(&[3, 4])
}

#[derive(Debug)]
struct Timed<T>(T, u64, [u8; 32]);

impl<T> Timed<T> {
    fn stamp(data: &[u8]) -> Vec<u8> {
        now().to_be_bytes().iter().chain(data).copied().collect()
    }

    fn fresh(&self, data: Vec<u8>) -> Option<Vec<u8>> {
        let (made, rest) = data.split_at_checked(8)?;
        (now() <= u64::from_be_bytes(made.try_into().ok()?) + self.1).then(|| rest.to_vec())
    }
}

impl rustls::server::ProducesTickets for Timed<Rotated> {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        let most = if SEALED_TLS13.with(Cell::get) { TLS13_TICKET_LIFETIME } else { u32::MAX.into() };
        self.1.min(most) as u32
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        SEALED_TLS13.with(|s| s.set(is_tls13(plain)));
        self.0.encrypt(&[&self.2[..], &Self::stamp(plain)].concat())
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.fresh(self.0.decrypt(cipher)?.strip_prefix(&self.2[..])?.to_vec())
    }
}

#[derive(Debug)]
struct Fixed(Vec<Arc<rustls::sign::CertifiedKey>>, Vec<Option<Arc<Staple>>>);

impl Fixed {
    fn new(keys: Vec<Arc<rustls::sign::CertifiedKey>>) -> Fixed {
        Fixed::stapled(keys, Vec::new())
    }

    fn stapled(keys: Vec<Arc<rustls::sign::CertifiedKey>>, staples: Vec<Option<Arc<Staple>>>) -> Fixed {
        let mut kept: Vec<(Arc<rustls::sign::CertifiedKey>, Option<Arc<Staple>>)> = Vec::new();
        let mut staples = staples.into_iter();
        for key in keys {
            let pair = (key, staples.next().flatten());
            match kept.iter_mut().find(|k| k.0.key.algorithm() == pair.0.key.algorithm()) {
                Some(k) => *k = pair,
                None => kept.push(pair),
            }
        }
        let (keys, staples) = kept.into_iter().unzip();
        Fixed(keys, staples)
    }

    fn choose(&self, schemes: &[SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let signs = |scheme: &SignatureScheme| self.0.iter().position(|k| k.key.choose_scheme(&[*scheme]).is_some());
        let i = schemes.iter().find_map(signs).or((!self.0.is_empty()).then_some(0))?;
        Some(self.1.get(i).cloned().flatten().map_or_else(|| self.0[i].clone(), |s| s.key(&self.0[i])))
    }
}

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(&self, hello: rustls::server::ClientHello) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.choose(hello.signature_schemes())
    }
}

const LONGEST_STAPLE: usize = 0xffff - 8;

#[derive(Debug)]
struct Staple {
    source: Option<crate::ocsp::Source>,
    named: bool,
    verify: bool,
    certificate: String,
    around: Surroundings,
    state: Mutex<(Option<(Arc<rustls::sign::CertifiedKey>, i64)>, i64, bool)>,
}

impl Staple {
    fn new(key: &rustls::sign::CertifiedKey, stapling: &Stapling, trusted: &[CertificateDer<'static>], name: &Path, warnings: &mut Vec<String>, around: &Surroundings) -> Result<Option<Arc<Staple>>, String> {
        if let Some(file) = &stapling.file {
            let mut response = std::fs::read(file).map_err(|e| match fopen_failed_in(file, "rb", &e) {
                Some(ssl) => format!("BIO_new_file(\"{}\") failed (SSL: {ssl})", file.display()),
                None => format!("BIO_new_file(\"{}\") failed", file.display()),
            })?;
            if let Some(length) = crate::ocsp::length(&response) { response.truncate(length) }
            if response.len() > LONGEST_STAPLE { return Ok(None) }
            let stapled = Arc::new(rustls::sign::CertifiedKey { ocsp: Some(response), ..key.clone() });
            return Ok(Some(Arc::new(Staple { source: None, named: false, verify: false, certificate: shown(name), around: around.clone(), state: Mutex::new((Some((stapled, i64::MAX)), i64::MAX, false)) })));
        }
        let source = crate::ocsp::stapled(&key.cert, trusted, stapling.responder.as_deref(), &crate::host::Os).unwrap_or_else(|e| {
            warnings.push(format!("\"ssl_stapling\" ignored, {e} \"{}\"", shown(name)));
            None
        });
        let named = stapling.responder.as_deref().is_none_or(str::is_empty);
        Ok(source.map(|source| Arc::new(Staple { source: Some(source), named, verify: stapling.verify, certificate: shown(name), around: around.clone(), state: Mutex::new((None, 0, false)) })))
    }

    fn key(self: &Arc<Self>, key: &Arc<rustls::sign::CertifiedKey>) -> Arc<rustls::sign::CertifiedKey> {
        let now = chrono::Utc::now().timestamp();
        let mut state = self.state.lock().unwrap();
        if now >= state.1 && !state.2 {
            state.2 = true;
            let (staple, key) = (self.clone(), key.clone());
            let runtime = tokio::runtime::Handle::try_current().ok();
            std::thread::spawn(move || {
                let _entered = runtime.as_ref().map(tokio::runtime::Handle::enter);
                staple.refresh(&key);
            });
        }
        state.0.as_ref().filter(|s| s.1 >= now).map_or_else(|| key.clone(), |s| s.0.clone())
    }

    fn refresh(&self, key: &rustls::sign::CertifiedKey) {
        let now = chrono::Utc::now().timestamp();
        let mut lines = Vec::new();
        let (logs, resolver) = self.around.get().map_or((&[][..], None), |(logs, resolver)| (logs.as_slice(), resolver.as_ref()));
        let fetched = self.source.as_ref().and_then(|(url, addrs, request, id, issuer)| {
            let addrs = if self.named { crate::ocsp::relocated(url, addrs, resolver.map(|(r, timeout)| (r, *timeout)), &mut lines)? } else { addrs.clone() };
            crate::ocsp::staple((url, &addrs), (request, id, issuer), self.verify, now, &mut lines)
        });
        crate::ocsp::log((logs, 0), &lines, Some(&self.certificate));
        let mut state = self.state.lock().unwrap();
        state.2 = false;
        let Some((response, next)) = fetched else { state.1 = now + 300; return };
        let valid = next.unwrap_or(i64::MAX);
        state.0 = Some((Arc::new(rustls::sign::CertifiedKey { ocsp: Some(response), ..key.clone() }), valid));
        state.1 = valid.saturating_sub(300).min(now + 3600).max(now + 300);
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub verify: bool,
    pub sessions: Sessions,
    pub compress: bool,
    pub ciphers: Option<String>,
    pub protocols: [bool; 2],
    pub prefer: bool,
    pub curves: Option<String>,
    pub crl: Option<PathBuf>,
    pub depth: usize,
    pub ocsp: Option<crate::ocsp::Ocsp>,
    pub ticket_keys: Vec<PathBuf>,
    pub stapling: Option<Stapling>,
    pub client_ca: Option<PathBuf>,
    pub tls13: Option<Vec<u16>>,
    pub ktls: bool,
}

#[derive(Debug)]
pub struct Named {
    files: Vec<(crate::vars::Template, crate::vars::Template)>,
    passwords: Option<Arc<Passwords>>,
    cache: Option<Arc<CertCache>>,
    prefix: PathBuf,
}

#[derive(Debug)]
pub enum Unloaded {
    File(String),
    OtherKey(String),
}

pub const CERT_CB_ERROR: &str = "SSL_do_handshake() failed (SSL: error:0A000179:SSL routines::cert cb error)";

fn unfit(key: &Path, e: &rustls::Error) -> Option<Unloaded> {
    let other = matches!(e, rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch));
    other.then(|| Unloaded::OtherKey(format!("SSL_use_PrivateKey(\"{}\") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)", shown(key))))
}

fn cached<T>((cert, key, passwords): (&Path, &Path, Option<&Passwords>), cache: Option<&CertCache>, check: &dyn Fn(Vec<CertificateDer<'static>>, Key) -> Result<T, rustls::Error>) -> Result<Result<T, rustls::Error>, String> {
    let fetch = |key: bool, path: &Path, invalidate: bool, create: &dyn Fn() -> Result<(Object, bool), String>| match cache.filter(|_| data(path).is_none()) { Some(c) => c.fetch(key, path, invalidate, create), None => create().map(|o| o.0) };
    let mut invalidate = false;
    loop {
        let chain = fetch(false, cert, invalidate, &|| Ok((Object { chain: chain(cert, false)?, key: None }, false)))?.chain;
        let pkey = fetch(true, key, invalidate, &|| private_key(key, passwords, false).map(|(k, encrypted)| (Object { chain: Vec::new(), key: Some(k) }, encrypted)))?.key;
        let checked = check(chain, pkey.ok_or("no key")?);
        if !invalidate && matches!(checked, Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch))) { invalidate = true; continue }
        return Ok(checked);
    }
}

fn paired(chain: Vec<CertificateDer<'static>>, key: Key) -> Result<rustls::sign::CertifiedKey, rustls::Error> {
    let key = match key { Key::Der(der) => return rustls::sign::CertifiedKey::from_der(chain, der, &provider()), Key::Signing(key) => key };
    let certified = rustls::sign::CertifiedKey::new(chain, key);
    match certified.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => Ok(certified),
        Err(e) => Err(e),
    }
}

fn certified(chain: Vec<CertificateDer<'static>>, key: Key) -> Result<Arc<rustls::sign::CertifiedKey>, rustls::Error> {
    let certified = paired(chain, key)?;
    Ok(Arc::new(rustls::sign::CertifiedKey { key: Arc::new(Told(certified.key.clone())), ..certified }))
}

pub type Signed = [Option<SignatureScheme>; 2];

tokio::task_local! {
    static SIGNED: std::cell::Cell<Signed>;
}

fn signed(side: usize, scheme: SignatureScheme) {
    let _ = SIGNED.try_with(|s| { let mut both = s.get(); both[side] = Some(scheme); s.set(both) });
}

pub fn with_signed<T>(so_far: Signed, run: impl FnOnce() -> T) -> (T, Signed) {
    SIGNED.sync_scope(std::cell::Cell::new(so_far), || (run(), SIGNED.with(std::cell::Cell::get)))
}

#[derive(Debug)]
struct Told(Arc<dyn rustls::sign::SigningKey>);

impl rustls::sign::SigningKey for Told {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        Some(Box::new(ToldSigner(offered.iter().find_map(|s| self.0.choose_scheme(&[*s]))?)))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}

#[derive(Debug)]
struct ToldSigner(Box<dyn rustls::sign::Signer>);

impl rustls::sign::Signer for ToldSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        signed(0, self.0.scheme());
        self.0.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
}

const SIGALGS: &[(u16, &str)] = &[
    (0x0403, "ecdsa_secp256r1_sha256"), (0x0503, "ecdsa_secp384r1_sha384"), (0x0603, "ecdsa_secp521r1_sha512"), (0x0807, "ed25519"), (0x0808, "ed448"),
    (0x0809, "rsa_pss_pss_sha256"), (0x080a, "rsa_pss_pss_sha384"), (0x080b, "rsa_pss_pss_sha512"),
    (0x0804, "rsa_pss_rsae_sha256"), (0x0805, "rsa_pss_rsae_sha384"), (0x0806, "rsa_pss_rsae_sha512"),
    (0x0401, "rsa_pkcs1_sha256"), (0x0501, "rsa_pkcs1_sha384"), (0x0601, "rsa_pkcs1_sha512"), (0x0203, "ecdsa_sha1"), (0x0201, "rsa_pkcs1_sha1"),
];

pub fn sigalg(scheme: Option<SignatureScheme>) -> String {
    scheme.map(u16::from).map_or_else(String::new, |id| SIGALGS.iter().find(|s| s.0 == id).map_or_else(|| format!("0x{id:04x}"), |s| s.1.to_string()))
}

pub fn server((files, passwords): (&[(&Path, &Path)], Option<&Arc<Passwords>>), named: Option<(Option<Arc<CertCache>>, &Path, &crate::vars::Names)>, trust: &[&Path], options: Options) -> Result<ServerTls, String> {
    let mut fixed = Vec::new();
    for (cert, key) in files.iter().filter(|_| named.is_none()) {
        let (chain, key) = load(cert, key, passwords.map(Arc::as_ref), true)?;
        fixed.push(certified(chain, key).map_err(|e| format!("cannot load certificate \"{}\" ({e})", shown(cert)))?);
    }
    let template = |names: &crate::vars::Names, p: &Path| crate::vars::Template::parse_named(names, &p.to_string_lossy());
    let templates = |names: &crate::vars::Names| files.iter().map(|(c, k)| Ok((template(names, c)?, template(names, k)?))).collect::<Result<Vec<_>, String>>();
    let named = named.map(|(cache, prefix, names)| Arc::new(Named { files: templates(names).unwrap_or_default(), passwords: passwords.cloned(), cache, prefix: prefix.to_path_buf() }));
    let trusted = trust.iter().map(|p| trusted(p)).collect::<Result<Vec<_>, _>>()?.concat();
    let ciphers = options.ciphers.as_deref().map(|list| crate::tls_names::server_ciphers(list, options.protocols)).transpose()?;
    let curves = crate::tls_names::curves(options.curves.as_deref().unwrap_or("auto"))?;
    let ciphers = crate::tls_names::with_tls13(ciphers.unwrap_or_else(|| crate::tls_names::SUITES.to_vec()), options.tls13.as_deref());
    let suites = CryptoProvider { cipher_suites: suites(&ciphers), kx_groups: groups(&curves), ..(*provider()).clone() };
    let versions: Vec<_> = [&rustls::version::TLS12, &rustls::version::TLS13].into_iter().zip(options.protocols).filter_map(|(v, on)| on.then_some(v)).collect();
    let loaded = fixed.clone();
    let no_version = versions.is_empty();
    let (versions, fixed) = if no_version { (vec![&rustls::version::TLS13], Vec::new()) } else { (versions, fixed) };
    let builder = ServerConfig::builder_with_provider(Arc::new(suites)).with_protocol_versions(&versions).map_err(|e| e.to_string())?;
    let cas = if options.verify { ca_names(options.client_ca.as_deref())? } else { Vec::new() };
    let builder = if options.verify { builder.with_client_cert_verifier(Arc::new(AnyClient(provider().signature_verification_algorithms, cas.clone()))) } else { builder.with_no_client_auth() };
    let mut warnings = Vec::new();
    let surroundings = Surroundings::default();
    let staples = match &options.stapling {
        Some(stapling) => loaded.iter().zip(files).map(|(k, (cert, _))| Staple::new(k, stapling, &trusted, cert, &mut warnings, &surroundings)).collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    let fixed = Fixed::stapled(fixed, staples);
    let names: Vec<&Path> = files.iter().filter(|_| named.is_some()).map(|(c, _)| *c).collect();
    let context = context(&fixed.0, &names, &cas);
    let mut config = builder.with_cert_resolver(Arc::new(fixed));
    config.ignore_client_order = options.prefer;
    config.cert_compressors = if options.compress { vec![rustls::compress::ZLIB_COMPRESSOR] } else { Vec::new() };
    let sessions = options.sessions;
    let context = sessions.unnamed.map_or(context, |server| own_context(context, server));
    let stored = sessions.cache || sessions.early_data;
    config.session_storage = match &sessions.zone {
        Some(zone) => Arc::new(Shared(zone.clone(), sessions.timeout, context)),
        None if stored => Arc::new(Kept(Arc::new(Builtin::new(if sessions.cache { sessions.builtin } else { BUILTIN as usize }, Duration::from_secs(sessions.timeout))))),
        None => Arc::new(rustls::server::NoServerSessionStorage {}),
    };
    let file = options.ticket_keys.iter().map(|f| TicketKey::load(f)).collect::<Result<Vec<_>, _>>()?;
    let keys = Rotated::new(sessions.zone.map(|z| (z, sessions.timeout)), file)?;
    let ticketer: Arc<dyn rustls::server::ProducesTickets> = Arc::new(Timed(keys, sessions.timeout, context));
    let tls12_ticketer = sessions.unnamed.map(|_| ticketer.clone());
    if sessions.tickets && !sessions.early_data { config.ticketer = ticketer; }
    if sessions.early_data { config.max_early_data_size = 16384; }
    config.enable_secret_extraction = options.ktls;
    if options.ktls {
        crate::ktls::ask();
        config.key_log = Arc::new(crate::ktls::TrafficLog);
    }
    Ok(ServerTls { config: Arc::new(config), trusted, crls: options.crl.as_deref().map(crls).transpose()?, depth: options.depth, named, no_version, tls12_ticketer, ocsp: options.ocsp, ktls: options.ktls, warnings, surroundings })
}

impl ServerTls {
    pub fn with_alpn(self, protocol: &[u8]) -> ServerTls {
        self.with_alpns(vec![protocol.to_vec()])
    }

    pub fn with_alpns(mut self, protocols: Vec<Vec<u8>>) -> ServerTls {
        let mut config = (*self.config).clone();
        config.alpn_protocols = protocols;
        self.config = Arc::new(config);
        self
    }

    pub fn quic(&self, alpn: Vec<Vec<u8>>) -> ServerConfig {
        let mut config = (*self.config).clone();
        config.alpn_protocols = alpn;
        config.max_fragment_size = None;
        if config.max_early_data_size > 0 {
            config.max_early_data_size = u32::MAX;
        }
        noting(&mut config);
        config
    }

    pub fn with_files(&self, files: &[(PathBuf, PathBuf)]) -> Option<Result<Arc<ServerConfig>, Unloaded>> {
        let n = self.named.as_ref()?;
        if self.no_version { return Some(Ok(self.config.clone())) }
        let mut keys = Vec::new();
        for (c, k) in files {
            match cached((c, k, n.passwords.as_deref()), n.cache.as_deref(), &certified) {
                Ok(Ok(key)) => keys.push(key),
                Ok(Err(e)) => return unfit(k, &e).map(Err),
                Err(e) => return Some(Err(Unloaded::File(e))),
            }
        }
        let mut config = (*self.config).clone();
        config.cert_resolver = Arc::new(Fixed::new(keys));
        Some(Ok(Arc::new(config)))
    }

    pub fn named(&self) -> Option<&Arc<Named>> {
        self.named.as_ref().filter(|_| !self.no_version)
    }

    fn for_connection(&self, addrs: (SocketAddr, SocketAddr), name: &str) -> Option<Result<Arc<ServerConfig>, Unloaded>> {
        self.named().map_or_else(|| Some(Ok(self.config.clone())), |n| n.load(&self.config, addrs, name))
    }
}

impl Named {
    pub fn load(&self, base: &Arc<ServerConfig>, (peer, local): (SocketAddr, SocketAddr), name: &str) -> Option<Result<Arc<ServerConfig>, Unloaded>> {
        let r = crate::vars::Request::connection(peer, local, Some(Arc::new(Session { server_name: name.to_string(), ..Session::default() })));
        let sent = crate::vars::Sent::default();
        let mut keys = Vec::new();
        for (cert, key) in &self.files {
            let (cert, key) = (certificate_path(&self.prefix, &cert.render(&r, &sent)), key_path(&self.prefix, &key.render(&r, &sent)));
            match cached((&cert, &key, self.passwords.as_deref()), self.cache.as_deref(), &certified) {
                Ok(Ok(k)) => keys.push(k),
                Ok(Err(e)) => return unfit(&key, &e).map(Err),
                Err(e) => return Some(Err(Unloaded::File(e))),
            }
        }
        let mut config = (**base).clone();
        config.cert_resolver = Arc::new(Fixed::new(keys));
        Some(Ok(Arc::new(config)))
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Session {
    pub protocol: String,
    pub server_name: String,
    pub resumed_name: Option<String>,
    pub reused: bool,
    pub verify: String,
    pub subject: Option<String>,
    pub id: String,
    pub cipher: String,
    pub ciphers: String,
    pub cert: Option<CertificateDer<'static>>,
    pub curve: String,
    pub curves: String,
    pub alpn: String,
    pub sigalg: String,
    pub client_sigalg: String,
    pub early_data: Vec<u8>,
    pub early: bool,
    pub quic: bool,
}

pub fn over_quic(ssl: Option<&Session>) -> bool {
    ssl.is_some_and(|s| s.quic)
}

pub fn past_early(ssl: &mut Option<Arc<Session>>) {
    if let Some(s) = ssl.as_mut().filter(|s| s.early) { Arc::make_mut(s).early = false; }
}

const ATTRIBUTES: &[(&str, &str)] = &[
    ("2.5.4.3", "CN"), ("2.5.4.4", "SN"), ("2.5.4.5", "serialNumber"), ("2.5.4.6", "C"), ("2.5.4.7", "L"), ("2.5.4.8", "ST"),
    ("2.5.4.9", "street"), ("2.5.4.10", "O"), ("2.5.4.11", "OU"), ("2.5.4.12", "title"), ("2.5.4.17", "postalCode"),
    ("2.5.4.42", "GN"), ("2.5.4.43", "initials"), ("2.5.4.46", "dnQualifier"), ("2.5.4.65", "pseudonym"),
    ("0.9.2342.19200300.100.1.1", "UID"), ("0.9.2342.19200300.100.1.25", "DC"), ("1.2.840.113549.1.9.1", "emailAddress"),
];

fn escape_2253(value: &str) -> String {
    let last = value.len().saturating_sub(1);
    value.bytes().enumerate().map(|(i, c)| match c {
        b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' => format!("\\{}", c as char), 0..0x20 | 0x7f.. => format!("\\{c:02X}"),
        b'#' if i == 0 => "\\#".to_string(),
        b' ' if i == 0 || i == last => "\\ ".to_string(),
        _ => (c as char).to_string(),
    }).collect()
}

fn string_value(value: &Any, legacy: bool) -> String {
    let width = match value.tag() {
        Tag::NumericString | Tag::PrintableString | Tag::T61String | Tag::Ia5String => 1,
        Tag::BmpString => 2,
        Tag::UniversalString => 4,
        _ => return String::new(),
    };
    if legacy { return value.data.iter().map(|&c| if matches!(c, b' '..=b'~') { (c as char).to_string() } else { format!("\\x{c:02X}") }).collect() }
    let char = |unit: &[u8]| char::from_u32(unit.iter().fold(0, |n, &b| n << 8 | u32::from(b)));
    escape_2253(&value.data.chunks_exact(width).filter_map(char).collect::<String>())
}

fn name(name: &x509_parser::x509::X509Name, legacy: bool) -> String {
    let attr = |a: &x509_parser::x509::AttributeTypeAndValue| {
        let oid = a.attr_type().to_id_string();
        let value = match a.as_str() {
            Ok(text) => if legacy { text.to_string() } else { escape_2253(text) },
            Err(_) => string_value(a.attr_value(), legacy),
        };
        format!("{}={value}", ATTRIBUTES.iter().find(|t| t.0 == oid).map_or(oid.as_str(), |t| t.1))
    };
    if legacy { return name.iter_attributes().map(|a| format!("/{}", attr(a))).collect() }
    let attrs: Vec<(usize, String)> = name.iter_rdn().enumerate().flat_map(|(i, rdn)| rdn.iter().map(move |a| (i, attr(a)))).collect();
    attrs.iter().rev().enumerate().map(|(n, (i, a))| if n == 0 { a.clone() } else { format!("{}{a}", if attrs[attrs.len() - n].0 == *i { "+" } else { "," }) }).collect()
}

pub fn dhparam(file: &Path) -> Result<(), String> {
    let text = std::fs::read(file).or_else(empty_directory).map_err(|e| match fopen_failed(file, &e) {
        Some(ssl) => format!("BIO_new_file(\"{}\") failed (SSL: {ssl})", file.display()),
        None => format!("BIO_new_file(\"{}\") failed", file.display()),
    })?;
    let bad = bad_end(Kind::Dhparam, &text);
    let text = String::from_utf8_lossy(&text);
    let read = |e: &str| format!("PEM_read_bio_DHparams(\"{}\") failed (SSL: {e})", file.display());
    if let Some(e) = bad { return Err(read(&e)) }
    let block = text.split("-----BEGIN ").skip(1).find_map(|b| {
        let (label, rest) = b.split_once("-----")?;
        let x942 = match label { "DH PARAMETERS" => false, "X9.42 DH PARAMETERS" => true, _ => return None };
        Some((x942, rest.split_once(&format!("-----END {label}-----")).map(|(body, _)| body)))
    });
    let Some((x942, body)) = block else { return Err(read(&no_start_line(Kind::Dhparam))) };
    let der = body.and_then(|b| crate::vars::decode_base64(&b.split_whitespace().collect::<String>()));
    let ints = der.as_deref().and_then(der_integers).filter(|i| i.len() >= 2);
    let Some(ints) = ints else { return Err(read("error:0488000D:PEM routines::ASN1 lib")) };
    let l = bits(ints[0]);
    let n = if x942 { ints.get(2).map(|q| bits(q)) } else { ints.get(2).map(|v| v.iter().fold(0usize, |n, b| n << 8 | usize::from(*b))).filter(|&v| v > 0) };
    if dh_security_bits(l, n) < 112 && twinx_engine::nginx_version::since("1.20") {
        return Err(format!("SSL_CTX_set_tmp_dh(\"{}\") failed (SSL: error:0A00018A:SSL routines::dh key too small)", file.display()));
    }
    Ok(())
}

fn dh_security_bits(l: usize, n: Option<usize>) -> usize {
    let secbits = match l { 15360.. => 256, 7680.. => 192, 3072.. => 128, 2048.. => 112, 1024.. => 80, _ => return 0 };
    match n { None => secbits, Some(n) if n / 2 < 80 => 0, Some(n) => secbits.min(n / 2) }
}

fn bits(int: &[u8]) -> usize {
    let int = &int[int.iter().take_while(|&&b| b == 0).count()..];
    int.first().map_or(0, |b| 8 * int.len() - b.leading_zeros() as usize)
}

fn der_integers(der: &[u8]) -> Option<Vec<&[u8]>> {
    fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = der.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 { (usize::from(first), rest) } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n { return None }
            (rest[..n].iter().fold(0usize, |l, b| l << 8 | usize::from(*b)), &rest[n..])
        };
        (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
    }
    let (tag, mut body, _) = element(der)?;
    if tag != 0x30 { return None }
    let mut ints = Vec::new();
    while let Some((0x02, int, rest)) = element(body) { ints.push(int); body = rest; }
    Some(ints)
}

pub fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let quad = |c: &[u8]| { let (n, len) = (c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len())), c.len()); (0..4).map(move |i| if i <= len { DIGITS[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }) };
    data.chunks(3).flat_map(quad).collect()
}

pub fn escape(text: &str) -> String {
    text.bytes().map(|c| if c.is_ascii_alphanumeric() || b"-._~".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect()
}

fn pem(der: &[u8]) -> String {
    let base64 = base64(der);
    let lines: Vec<&str> = base64.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap_or_default()).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

impl Session {
    pub fn client_var(&self, var: &str) -> String {
        let Some((_, cert)) = self.cert.as_ref().and_then(|c| x509_parser::parse_x509_certificate(c).ok()) else { return String::new() };
        let time = |t: ASN1Time| chrono::DateTime::from_timestamp(t.timestamp(), 0).map(|t| t.format("%b %e %H:%M:%S %Y GMT").to_string()).unwrap_or_default();
        match var {
            "i_dn" => name(cert.issuer(), false),
            "s_dn_legacy" => name(cert.subject(), true),
            "i_dn_legacy" => name(cert.issuer(), true),
            "serial" => serial(cert.raw_serial()),
            "fingerprint" => ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, self.cert.as_deref().unwrap_or_default()).as_ref().iter().map(|b| format!("{b:02x}")).collect(),
            "v_start" => time(cert.validity().not_before),
            "v_end" => time(cert.validity().not_after),
            "raw_cert" => pem(self.cert.as_deref().unwrap_or_default()),
            "escaped_cert" => escape(&pem(self.cert.as_deref().unwrap_or_default())),
            "cert" => pem(self.cert.as_deref().unwrap_or_default()).trim_end().replace('\n', "\n\t"),
            _ => ((cert.validity().not_after.timestamp() - now() as i64) / 86400).max(0).to_string(),
        }
    }
}

fn serial(raw: &[u8]) -> String {
    let negative = raw.first().is_some_and(|b| b & 0x80 != 0);
    let mut magnitude = raw.to_vec();
    if negative {
        let mut carry = true;
        for b in magnitude.iter_mut().rev() { (*b, carry) = (!*b).overflowing_add(u8::from(carry)); }
    }
    let first = magnitude.iter().position(|b| *b != 0).unwrap_or(magnitude.len());
    let hex: String = magnitude[first..].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}{}", if negative { "-" } else { "" }, if hex.is_empty() { "00" } else { &hex })
}

pub async fn plain(tcp: &TcpStream) -> std::io::Result<bool> {
    let mut first = [0];
    let n = tcp.peek(&mut first).await?;
    Ok(n == 1 && first[0] != 0x16 && first[0] & 0x80 == 0)
}

pub async fn accept(tcp: TcpStream, config: &Config, listen: SocketAddr, client: (SocketAddr, u64), left: Duration) -> Option<(Stream, Session)> {
    accept_on(tcp, config, listen, client, left, &KERNEL).await
}

async fn accept_on(tcp: TcpStream, config: &Config, listen: SocketAddr, client: (SocketAddr, u64), left: Duration, system: &Kernel<'_>) -> Option<(Stream, Session)> {
    let addrs = (tcp.peer_addr().ok()?, tcp.local_addr().ok()?);
    let named = std::cell::Cell::new(None);
    let accepted = async {
        let taken = async { (handshake(tcp, config, (listen, client), addrs, &named).await, SIGNED.with(std::cell::Cell::get)) };
        let (taken, [ours, theirs]) = SIGNED.scope(std::cell::Cell::new([None; 2]), taken).await;
        let (stream, tls, mut session, most) = taken?;
        (session.sigalg, session.client_sigalg) = (sigalg(ours), sigalg(theirs));
        let chain = stream.get_ref().1.peer_certificates().map(<[_]>::to_vec).unwrap_or_default();
        let server = named.get().unwrap_or_else(|| crate::http::default_server(config, listen));
        let owner = if server.tls.is_some() { server } else { crate::http::default_server(config, listen) };
        peer(&mut session, chain, tls, owner.level.resolver.as_ref().map(|r| (r, owner.level.resolver_timeout)), (&server.level.error_log, client.1)).await?;
        let late = stream.get_ref().0.is_late() && session.alpn != "h2";
        Some((kernel(stream, (tls.ktls, late), most, system)?, session))
    };
    let accepted = tokio::time::timeout(left, accepted).await;
    accepted.unwrap_or_else(|_| { timed_out(named.get().unwrap_or_else(|| crate::http::default_server(config, listen)), client, listen); None })
}

pub fn timed_out(server: &crate::conf::Server, client: (SocketAddr, u64), listen: SocketAddr) {
    crate::http::log_connection(&server.level.error_log, "info", "client timed out (110: Connection timed out) while SSL handshaking", client, listen);
}

pub fn unread(plain: Result<std::io::Result<bool>, tokio::time::error::Elapsed>, server: &crate::conf::Server, client: (SocketAddr, u64), listen: SocketAddr) -> Option<bool> {
    match plain {
        Ok(Ok(plain)) => return Some(plain),
        Ok(Err(e)) => not_shaken(server, &format!("recv() failed {}", crate::http::os_error(&e)), client, listen),
        Err(_) => timed_out(server, client, listen),
    }
    None
}

fn not_shaken(server: &crate::conf::Server, text: &str, client: (SocketAddr, u64), listen: SocketAddr) {
    crate::http::log_connection(&server.level.error_log, "info", &format!("{text} while SSL handshaking"), client, listen);
}

fn handshake_error(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => "peer closed connection in SSL handshake".to_string(),
        _ if e.raw_os_error().is_some() => format!("peer closed connection in SSL handshake {}", crate::http::os_error(e)),
        _ => format!("SSL_do_handshake() failed (SSL: {e})"),
    }
}

fn handshake_failed(server: &crate::conf::Server, e: &std::io::Error, client: (SocketAddr, u64), listen: SocketAddr) {
    not_shaken(server, &handshake_error(e), client, listen);
}

fn hello_failed(server: &crate::conf::Server, read: std::io::Result<usize>, begun: bool, client: (SocketAddr, u64), listen: SocketAddr) {
    match read {
        Ok(_) if !begun => not_shaken(server, "client closed connection", client, listen),
        Ok(_) => handshake_failed(server, &std::io::ErrorKind::UnexpectedEof.into(), client, listen),
        Err(e) => handshake_failed(server, &e, client, listen),
    }
}

pub fn to_kernel(stream: Stream, on: bool) -> Option<Stream> {
    match stream {
        Stream::Server(s, most) if on => kernel(*s, (true, false), most, &KERNEL),
        other => Some(other),
    }
}

fn kernel(mut stream: tokio_rustls::server::TlsStream<Wire>, (on, late): (bool, bool), most: Option<usize>, system: &Kernel<'_>) -> Option<Stream> {
    use std::os::fd::AsRawFd;
    let taken = chosen(stream.get_ref().1).filter(|(v, s)| on && (system.takes)(*v, *s));
    match taken {
        Some(_) if late => {}
        Some((version, _)) if (system.ulp)(stream.get_ref().0.tcp().as_raw_fd()).is_ok() => return switched(stream, version, system),
        _ => stream.get_mut().0.forget(),
    }
    Some(Stream::Server(Box::new(stream), most))
}

fn chosen(conn: &rustls::ServerConnection) -> Option<(rustls::ProtocolVersion, rustls::CipherSuite)> {
    conn.protocol_version().zip(conn.negotiated_cipher_suite().map(|s| s.suite()))
}

fn switched(stream: tokio_rustls::server::TlsStream<Wire>, version: rustls::ProtocolVersion, system: &Kernel<'_>) -> Option<Stream> {
    use std::os::fd::AsRawFd;
    let (wire, mut conn) = stream.into_inner();
    let mut early = Vec::new();
    let _ = std::io::Read::read_to_end(&mut conn.reader(), &mut early);
    let secrets = conn.dangerous_extract_secrets().ok()?;
    (system.start)(wire.tcp().as_raw_fd(), version, &secrets).ok()?;
    let traffic = wire.traffic(version, &secrets);
    Some(Stream::Ktls(Box::new(crate::ktls::Ktls::server(wire.into_tcp(), early, traffic))))
}

pub async fn hand_over(stream: &mut Stream, time: Option<Duration>, system: &Kernel<'_>) -> bool {
    let Stream::Server(s, _) = &mut *stream else { return true };
    let version = match ready_to_switch(s, time, system).await {
        Ok(Some(version)) => version,
        Ok(None) => return true,
        Err(_) => return false,
    };
    let gone = || Stream::Pipe(tokio::io::duplex(1).0.into());
    let Stream::Server(s, _) = std::mem::replace(stream, gone()) else { return false };
    let Some(switched) = switched(*s, version, system) else { return false };
    *stream = switched;
    true
}

async fn ready_to_switch(s: &mut tokio_rustls::server::TlsStream<Wire>, time: Option<Duration>, system: &Kernel<'_>) -> std::io::Result<Option<rustls::ProtocolVersion>> {
    use std::os::fd::AsRawFd;
    let Some((version, _)) = chosen(s.get_ref().1).filter(|_| s.get_ref().0.whole()) else { return Ok(None) };
    std::io::Write::write(&mut s.get_mut().1.writer(), &[])?;
    crate::stream::within(time, s.flush()).await.ok_or(std::io::ErrorKind::TimedOut)??;
    let (wire, conn) = s.get_mut();
    if conn.wants_write() || !conn.process_new_packets().is_ok_and(|state| !state.peer_has_closed()) { return Ok(None) }
    if (system.ulp)(wire.tcp().as_raw_fd()).is_err() {
        wire.forget();
        return Ok(None)
    }
    Ok(Some(version))
}

fn issues_tickets(config: &ServerConfig) -> bool {
    config.ticketer.enabled() || config.session_storage.can_cache()
}

fn acknowledge(stream: &tokio_rustls::server::TlsStream<Wire>, tickets: bool) {
    let (tcp, conn) = stream.get_ref();
    let answered = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => tickets,
        _ => conn.handshake_kind() != Some(rustls::HandshakeKind::Resumed),
    };
    if !answered { let _ = tcp.tcp().set_quickack(true); }
}

async fn record_exact((accepted, cut): (rustls::server::Accepted, Vec<u8>), mut tcp: TcpStream, config: Arc<ServerConfig>, log: Option<Arc<OwnLog>>) -> std::io::Result<tokio_rustls::server::TlsStream<Wire>> {
    let mut conn = match accepted.into_connection(config.clone()) {
        Ok(conn) => conn,
        Err((e, mut alert)) => {
            let mut out = Vec::new();
            let _ = alert.write_all(&mut out);
            let _ = tcp.write_all(&out).await;
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }
    };
    handshake_records(&mut tcp, &mut conn, cut).await?;
    tokio_rustls::TlsAcceptor::from(config).accept_with(Wire::new(tcp, log), |c| *c = conn).await
}

pub async fn peer(session: &mut Session, chain: Vec<CertificateDer<'static>>, tls: &ServerTls, names: crate::ocsp::Names<'_>, logs: crate::ocsp::Logs<'_>) -> Option<()> {
    session.verify = chain_verified(chain.clone(), tls, names, logs).await?;
    (session.subject, session.cert) = (chain.first().and_then(|c| subject(c)), chain.first().cloned());
    Some(())
}

async fn chain_verified(chain: Vec<CertificateDer<'static>>, tls: &ServerTls, names: crate::ocsp::Names<'_>, logs: crate::ocsp::Logs<'_>) -> Option<String> {
    match tls.ocsp.clone().filter(|_| !chain.is_empty()) {
        Some(ocsp) => {
            let (trusted, crls, depth) = (tls.trusted.clone(), tls.crls.clone(), tls.depth);
            let names = names.map(|(resolver, timeout)| (resolver.clone(), timeout));
            let (verify, lines) = tokio::task::spawn_blocking(move || {
                let mut lines = Vec::new();
                (verified(&chain, (&trusted, crls.as_deref(), depth), Some((&ocsp, names.as_ref().map(|(resolver, timeout)| (resolver, *timeout)), &mut lines))), lines)
            }).await.ok()?;
            crate::ocsp::log(logs, &lines, None);
            Some(verify)
        }
        None => Some(verified(&chain, (&tls.trusted, tls.crls.as_deref(), tls.depth), None)),
    }
}

pub async fn client_verify(stream: &crate::stream::Stream, tls: &ServerTls, names: crate::ocsp::Names<'_>, logs: crate::ocsp::Logs<'_>) -> String {
    let crate::stream::Stream::Server(s, _) = stream else { return "NONE".to_string() };
    let chain = s.get_ref().1.peer_certificates().map(<[_]>::to_vec).unwrap_or_default();
    chain_verified(chain, tls, names, logs).await.unwrap_or_else(|| "FAILED:certificate status request failed".to_string())
}

async fn refuse_old(tcp: &mut TcpStream, came: &[u8]) {
    if let Some(alert) = too_old(came) { let _ = tcp.write_all(&alert).await; }
}

pub async fn accept_fixed(mut tcp: TcpStream, tls: &ServerTls, timeout: Duration) -> Option<(Stream, Session)> {
    let mut first = [0u8; 2048];
    let n = tokio::time::timeout(timeout, tcp.peek(&mut first)).await.ok()?.ok()?;
    if too_old(&first[..n]).is_some() { refuse_old(&mut tcp, &first[..n]).await; return None }
    let stream = if tls.ktls {
        let exact = async {
            let (accepted, came) = read_hello(&mut tcp, |_| {}).await?;
            Box::pin(record_exact((accepted, cut_record(&came).to_vec()), tcp, tls.config.clone(), None)).await.ok()
        };
        tokio::time::timeout(timeout, exact).await.ok()??
    } else {
        tokio::time::timeout(timeout, tokio_rustls::TlsAcceptor::from(tls.config.clone()).accept(Wire::new(tcp, None))).await.ok()?.ok()?
    };
    acknowledge(&stream, issues_tickets(&tls.config));
    let conn = stream.get_ref().1;
    let protocol = conn.protocol_version().map(|v| format!("{v:?}").replace('_', ".")).unwrap_or_default();
    let cipher = conn.negotiated_cipher_suite().map(|c| cipher(u16::from(c.suite()))).unwrap_or_default();
    let chain = conn.peer_certificates().map(<[_]>::to_vec).unwrap_or_default();
    let verify = verified(&chain, (&tls.trusted, tls.crls.as_deref(), tls.depth), None);
    let reused = conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    let session = Session { protocol, cipher, verify, subject: chain.first().and_then(|c| subject(c)), cert: chain.first().cloned(), reused, ..Session::default() };
    Some((kernel(stream, (tls.ktls, false), None, &KERNEL)?, session))
}

#[derive(Debug, Default)]
struct SessionIds {
    stored: Vec<u8>,
    resumed: Option<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug)]
struct Identified<T: ?Sized>(Arc<T>, Vec<u8>, Arc<Mutex<SessionIds>>);

impl rustls::server::StoresServerSessions for Identified<dyn rustls::server::StoresServerSessions> {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.2.lock().unwrap().stored.clone_from(&key);
        self.0.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.take(key)
    }

    fn can_cache(&self) -> bool {
        self.0.can_cache()
    }
}

impl rustls::server::ProducesTickets for Identified<dyn rustls::server::ProducesTickets> {
    fn enabled(&self) -> bool {
        self.0.enabled()
    }

    fn lifetime(&self) -> u32 {
        self.0.lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let kept = self.2.lock().unwrap();
        let id = kept.resumed.as_ref().zip(tls12_session(plain)).filter(|((was, _), (secret, data, _))| was == secret && data.is_empty());
        let Some(((_, id), (_, _, rest))) = id else { return self.0.encrypt(plain) };
        let head = plain.get(..plain.len() - rest.len() - 2)?;
        self.0.encrypt(&[head, &(id.len() as u16).to_be_bytes(), id, rest].concat())
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let plain = self.0.decrypt(cipher)?;
        self.2.lock().unwrap().resumed = tls12_session(&plain).map(|(secret, id, _)| (secret.to_vec(), if id.is_empty() { self.1.clone() } else { id.to_vec() }));
        Some(plain)
    }
}

fn tls12_session(session: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    fn part(from: &[u8], width: usize) -> Option<(&[u8], &[u8])> {
        let (len, rest) = from.split_at_checked(width)?;
        rest.split_at_checked(len.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
    }
    fn optional(from: &[u8], width: usize) -> Option<&[u8]> {
        let (has, rest) = from.split_first()?;
        if *has == 1 { Some(part(rest, width)?.1) } else { Some(rest) }
    }
    let rest = optional(session, 1)?.strip_prefix(&[3, 3])?;
    let (secret, rest) = part(rest.get(2..)?, 1)?;
    let rest = optional(optional(rest.get(1..)?, 3)?, 1)?;
    let (data, rest) = part(rest, 2)?;
    Some((secret, data, rest))
}

struct SessionId {
    offered: Vec<u8>,
    ticket: bool,
    kept: Arc<Mutex<SessionIds>>,
}

impl SessionId {
    fn of(came: &[u8], config: &mut ServerConfig) -> SessionId {
        let (offered, ticket) = offered_session(came).unwrap_or_default();
        let kept = Arc::new(Mutex::new(SessionIds::default()));
        config.session_storage = Arc::new(Identified(config.session_storage.clone(), Vec::new(), kept.clone()));
        config.ticketer = Arc::new(Identified(config.ticketer.clone(), offered.clone(), kept.clone()));
        SessionId { offered, ticket: ticket && config.ticketer.enabled(), kept }
    }

    fn hex(self, conn: &rustls::ServerConnection) -> String {
        let kept = std::mem::take(&mut *self.kept.lock().unwrap());
        let id = if conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
            new_session_id()
        } else if conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
            kept.resumed.map_or(self.offered, |(_, id)| id)
        } else if self.ticket {
            Vec::new()
        } else {
            Some(kept.stored).filter(|id| !id.is_empty()).unwrap_or_else(new_session_id)
        };
        id.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn offered_session(records: &[u8]) -> Option<(Vec<u8>, bool)> {
    let u16_at = |b: &[u8]| Some(usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?])));
    let msg = hello_message(records)?;
    let rest = msg.get(4 + 2 + 32..)?;
    let (id, rest) = rest.get(1..)?.split_at_checked(usize::from(*rest.first()?))?;
    let rest = rest.get(2 + u16_at(rest)?..)?;
    let rest = rest.get(1 + usize::from(*rest.first()?)..)?;
    let mut extensions = rest.get(2..).unwrap_or_default();
    while let [kind @ .., _, _] = extensions.get(..4).unwrap_or_default() {
        if kind == [0, 35] { return Some((id.to_vec(), true)) }
        extensions = extensions.get(4 + u16_at(&extensions[2..])?..)?;
    }
    Some((id.to_vec(), false))
}

pub fn new_session_id() -> Vec<u8> {
    let mut new = [0u8; 32];
    provider().secure_random.fill(&mut new).map(|()| new.to_vec()).unwrap_or_default()
}

pub fn sni(records: &[u8]) -> Option<String> {
    hello_name(&hello_message(records)?)
}

fn hello_message(records: &[u8]) -> Option<Vec<u8>> {
    let (mut msg, mut rest) = (Vec::new(), records);
    while let [0x16, _, _, hi, lo, more @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        msg.extend_from_slice(more.get(..len)?);
        rest = &more[len..];
    }
    Some(msg)
}

pub fn too_old(records: &[u8]) -> Option<[u8; 7]> {
    let (mut msg, mut rest) = (Vec::new(), records);
    while let [0x16, _, _, hi, lo, more @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        msg.extend_from_slice(more.get(..len)?);
        rest = &more[len..];
    }
    let [1, _, _, _, hi, lo, ..] = msg[..] else { return None };
    if u16::from_be_bytes([hi, lo]) >= 0x0303 || hello_extension(&msg, 43)?.is_some() { return None }
    Some([0x15, hi, lo, 0x00, 0x02, 0x02, 0x46])
}

fn hello_extension(msg: &[u8], kind: u16) -> Option<Option<&[u8]>> {
    let take = |at: &mut usize, n: usize| { let part = msg.get(*at..*at + n); *at += n; part };
    let u16_at = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
    if msg.len() < 4 || msg.len() - 4 < u16_at(&msg[2..4]) | usize::from(msg[1]) << 16 { return None }
    let mut at = 4 + 2 + 32;
    let n = usize::from(*take(&mut at, 1)?.first()?); take(&mut at, n)?;
    let n = u16_at(take(&mut at, 2)?); take(&mut at, n)?;
    let n = usize::from(*take(&mut at, 1)?.first()?); take(&mut at, n)?;
    let Some(n) = take(&mut at, 2) else { return Some(None) };
    let end = u16_at(n) + at;
    while at + 4 <= end {
        let (k, len) = (u16_at(take(&mut at, 2)?), u16_at(take(&mut at, 2)?));
        let ext = take(&mut at, len)?;
        if k == usize::from(kind) { return Some(Some(ext)) }
    }
    Some(None)
}

pub fn hello_ciphers(msg: &[u8]) -> Option<Vec<u16>> {
    let at = 4 + 2 + 32;
    let at = at + 1 + usize::from(*msg.get(at)?);
    if msg.first() == Some(&2) { return Some(vec![u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?])]) }
    let n = usize::from(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]));
    Some(msg.get(at + 2..at + 2 + n)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

pub fn hello_groups(msg: &[u8]) -> Option<Vec<u16>> {
    let [hi, lo, groups @ ..] = hello_extension(msg, 10)?? else { return None };
    Some(groups.get(..usize::from(u16::from_be_bytes([*hi, *lo])))?.chunks_exact(2).map(|g| u16::from_be_bytes([g[0], g[1]])).collect())
}

pub fn hello_name(msg: &[u8]) -> Option<String> {
    let take = |at: &mut usize, n: usize| { let part = msg.get(*at..*at + n); *at += n; part };
    let u16_at = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
    let mut at = 4 + 2 + 32;
    let n = usize::from(*take(&mut at, 1)?.first()?); take(&mut at, n)?;
    let n = u16_at(take(&mut at, 2)?); take(&mut at, n)?;
    let n = usize::from(*take(&mut at, 1)?.first()?); take(&mut at, n)?;
    let end = u16_at(take(&mut at, 2)?) + at;
    while at + 4 <= end {
        let (kind, len) = (u16_at(take(&mut at, 2)?), u16_at(take(&mut at, 2)?));
        let ext = take(&mut at, len)?;
        if let (0, [_, _, 0, hi, lo, name @ ..]) = (kind, ext) { return name.get(..u16_at(&[*hi, *lo])).map(crate::vars::text) }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Hello {
    pub server_name: Option<String>,
    pub alpn: Option<String>,
    pub version: u16,
}

impl Hello {
    pub fn protocol(&self) -> &'static str {
        match self.version { 0x0002 => "SSLv2", 0x0300 => "SSLv3", 0x0301 => "TLSv1", 0x0302 => "TLSv1.1", 0x0303 => "TLSv1.2", 0x0304 => "TLSv1.3", _ => "" }
    }
}

pub fn preread(data: &[u8]) -> Option<Option<Hello>> {
    let (mut msg, mut rest) = (Vec::new(), data);
    while let [first, _, third, ..] = rest {
        if rest.len() < 5 { break }
        if first & 0x80 != 0 && *third == 1 { return Some(Some(Hello { version: u16::from_be_bytes([rest[3], rest[4]]), ..Hello::default() })) }
        if *first != 0x16 || rest[1] != 3 { return Some(None) }
        let len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        let Some(record) = rest.get(5..5 + len) else { break };
        msg.extend_from_slice(record);
        match client_hello(&msg) {
            Ok(Some(hello)) => return Some(Some(hello)),
            Ok(None) => rest = &rest[5 + len..],
            Err(()) => return Some(None),
        }
    }
    None
}

fn client_hello(msg: &[u8]) -> Result<Option<Hello>, ()> {
    struct Reader<'a> { msg: &'a [u8], at: usize, left: usize }
    impl Reader<'_> {
        fn take(&mut self, n: usize) -> Result<Option<&[u8]>, ()> {
            if self.left < n { return Err(()) }
            let Some(part) = self.msg.get(self.at..self.at + n) else { return Ok(None) };
            (self.at, self.left) = (self.at + n, self.left - n);
            Ok(Some(part))
        }
    }
    macro_rules! take { ($r:expr, $n:expr) => { match $r.take($n)? { Some(p) => p, None => return Ok(None) } } }
    let mut r = Reader { msg, at: 0, left: 4 };
    let header = take!(r, 4);
    if header[0] != 1 { return Err(()) }
    r.left = usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
    let version = take!(r, 2);
    let mut hello = Hello { version: u16::from_be_bytes([version[0], version[1]]), ..Hello::default() };
    take!(r, 32);
    for width in [1, 2, 1] {
        let len = take!(r, width).iter().fold(0, |n, b| n << 8 | usize::from(*b));
        take!(r, len);
    }
    if r.left > 0 { take!(r, 2); }
    while r.left > 0 {
        let ext = take!(r, 4);
        let (kind, len) = (u16::from_be_bytes([ext[0], ext[1]]), usize::from(u16::from_be_bytes([ext[2], ext[3]])));
        match kind {
            0 if hello.server_name.is_none() => {
                let list = take!(r, 2);
                let list = usize::from(u16::from_be_bytes([list[0], list[1]]));
                let head = take!(r, 3);
                let n = usize::from(u16::from_be_bytes([head[1], head[2]]));
                if head[0] != 0 || list < 3 + n { return Err(()) }
                hello.server_name = Some(crate::vars::text(take!(r, n)));
                take!(r, list - 3 - n);
            }
            16 if hello.alpn.is_none() => {
                let list = take!(r, 2);
                let mut list = usize::from(u16::from_be_bytes([list[0], list[1]]));
                let mut alpn = String::new();
                loop {
                    let n = usize::from(take!(r, 1)[0]);
                    if n == 0 || list < 1 + n { return Err(()) }
                    list -= 1 + n;
                    alpn.push_str(&crate::vars::as_text(take!(r, n)));
                    if list == 0 { break }
                    alpn.push(',');
                }
                hello.alpn = Some(alpn);
            }
            43 => {
                hello.version = 0x0304;
                let n = usize::from(take!(r, 1)[0]);
                take!(r, n);
            }
            _ => { take!(r, len); }
        }
    }
    Ok(Some(hello))
}

const UNRECOGNIZED_NAME: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];
const INTERNAL_ERROR: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50];

async fn read_hello(tcp: &mut TcpStream, failed: impl Fn(&str)) -> Option<(rustls::server::Accepted, Vec<u8>)> {
    let (mut acceptor, mut buf, mut came) = (rustls::server::Acceptor::default(), Vec::new(), Vec::new());
    loop {
        buf.clear();
        let read = crate::stream::lend(tcp, &mut buf, usize::MAX).await;
        if !matches!(read, Ok(1..)) { failed(&handshake_error(&read.err().unwrap_or_else(|| std::io::ErrorKind::UnexpectedEof.into()))); return None }
        came.extend_from_slice(&buf);
        let mut data = &buf[..];
        while !data.is_empty() { if acceptor.read_tls(&mut data).inspect_err(|e| failed(&handshake_error(e))).ok()? == 0 { break } }
        match acceptor.accept() {
            Ok(Some(accepted)) => return Some((accepted, came)),
            Ok(None) => {}
            Err((e, _)) => { failed(&handshake_error(&std::io::Error::new(std::io::ErrorKind::InvalidData, e))); refuse_old(tcp, &came).await; return None }
        }
    }
}

pub async fn accept_choosing<T>(mut tcp: TcpStream, timeout: Duration, failed: impl Fn(&str), choose: impl FnOnce(Option<&str>) -> Option<Option<(Arc<ServerConfig>, T)>>) -> Option<(Stream, T, String)> {
    let handshake = async {
        let (accepted, came) = read_hello(&mut tcp, &failed).await?;
        let Some((config, chosen)) = choose(sni(&came).as_deref())? else {
            failed("handshake rejected");
            let _ = tcp.write_all(&UNRECOGNIZED_NAME).await;
            return None
        };
        let mut config = (*config).clone();
        let id = SessionId::of(&came, &mut config);
        let tickets = issues_tickets(&config);
        let stream = if config.enable_secret_extraction {
            Box::pin(record_exact((accepted, cut_record(&came).to_vec()), tcp, Arc::new(config), None)).await
        } else {
            tokio_rustls::StartHandshake::from_parts(accepted, Wire::new(tcp, None)).into_stream(Arc::new(config)).await
        };
        let stream = stream.inspect_err(|e| failed(&handshake_error(e))).ok()?;
        acknowledge(&stream, tickets);
        let id = id.hex(stream.get_ref().1);
        Some((Stream::Server(Box::new(stream), None), chosen, id))
    };
    tokio::time::timeout(timeout, handshake).await.ok().flatten()
}

const ONE_WRITE: usize = 2 * crate::h2::WAITING + 16384;

async fn handshake<'a>(mut tcp: TcpStream, config: &'a Config, (listen, client): (SocketAddr, (SocketAddr, u64)), addrs: (SocketAddr, SocketAddr), named: &std::cell::Cell<Option<&'a crate::conf::Server>>) -> Option<(tokio_rustls::server::TlsStream<Wire>, &'a ServerTls, Session, Option<usize>)> {
    let (mut acceptor, mut buf) = (rustls::server::Acceptor::default(), Vec::new());
    let mut came = Vec::new();
    let first = || crate::http::default_server(config, listen);
    let accepted = loop {
        buf.clear();
        let read = crate::stream::lend(&mut tcp, &mut buf, usize::MAX).await;
        if !matches!(read, Ok(1..)) { hello_failed(first(), read, !came.is_empty(), client, listen); return None }
        came.extend_from_slice(&buf);
        let mut data = &buf[..];
        while !data.is_empty() {
            match acceptor.read_tls(&mut data) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => { handshake_failed(first(), &e, client, listen); return None }
            }
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((e, _)) => { handshake_failed(first(), &std::io::Error::new(std::io::ErrorKind::InvalidData, e), client, listen); refuse_old(&mut tcp, &came).await; return None }
        }
    };
    let hello = accepted.client_hello();
    let sent = sni(&came);
    let chosen = sent.as_deref().and_then(twinx_engine::request::valid_host);
    let name = sent.or_else(|| hello.server_name().map(str::to_string)).unwrap_or_default();
    let (server, _, failed) = crate::http::server(config, listen, false, chosen.as_deref().or(hello.server_name()), &Default::default());
    named.set(Some(server));
    if let Some(failed) = failed {
        crate::http::log_connection(&server.level.error_log, "alert", &format!("{} while SSL handshaking", failed.0), client, listen);
        let _ = tcp.write_all(&INTERNAL_ERROR).await;
        return None
    }
    if server.level.ssl_reject_handshake { not_shaken(server, "handshake rejected", client, listen); let _ = tcp.write_all(&UNRECOGNIZED_NAME).await; return None }
    let tls = server.tls.as_ref().or(crate::http::default_server(config, listen).tls.as_ref())?;
    let ciphers = hello.cipher_suites().iter().map(|c| cipher(u16::from(*c))).collect::<Vec<_>>().join(":");
    let curves = hello.named_groups().unwrap_or_default().iter().map(|g| curve(u16::from(*g))).collect::<Vec<_>>().join(":");
    let mut for_connection = match tls.for_connection(addrs, &name)? {
        Ok(c) => (*c).clone(),
        Err(Unloaded::File(e)) => { crate::http::log_connection(&server.level.error_log, "error", &format!("{e} while SSL handshaking"), client, listen); return None }
        Err(Unloaded::OtherKey(e)) => {
            crate::http::log_connection(&server.level.error_log, "error", &format!("{e} while SSL handshaking"), client, listen);
            not_shaken(server, CERT_CB_ERROR, client, listen);
            return None
        }
    };
    if let Some(ticketer) = &tls.tls12_ticketer && preread(&came).flatten().is_some_and(|h| h.version < 0x0304) {
        for_connection.ticketer = ticketer.clone();
    }
    let h2 = crate::http::http2(config, listen, server).then_some(&b"h2"[..]);
    let was = Arc::new(Mutex::new(None));
    let current = hello.server_name().map(str::to_string);
    for_connection.ticketer = Arc::new(Renamed(for_connection.ticketer.clone(), current.clone(), was.clone()));
    for_connection.session_storage = Arc::new(Renamed(for_connection.session_storage.clone(), current, was.clone()));
    for_connection.alpn_protocols = h2.into_iter().chain([&b"http/1.1"[..], b"http/1.0", b"http/0.9"]).map(<[u8]>::to_vec).collect();
    let id = SessionId::of(&came, &mut for_connection);
    let tickets = issues_tickets(&for_connection);
    let stream = if tls.ktls {
        let log = Arc::new(OwnLog::default());
        for_connection.key_log = log.clone();
        Box::pin(record_exact((accepted, cut_record(&came).to_vec()), tcp, Arc::new(for_connection), Some(log))).await
    } else {
        let start = tokio_rustls::StartHandshake::from_parts(accepted, Wire::new(tcp, None));
        start.into_stream(Arc::new(for_connection)).await
    };
    let stream = match stream {
        Ok(stream) => stream,
        Err(e) => { handshake_failed(server, &e, client, listen); return None }
    };
    acknowledge(&stream, tickets);
    let conn = stream.get_ref().1;
    let protocol = conn.protocol_version().map(|v| format!("{v:?}").replace('_', ".")).unwrap_or_default();
    let cipher = conn.negotiated_cipher_suite().map(|c| cipher(u16::from(c.suite()))).unwrap_or_default();
    let curve = conn.negotiated_key_exchange_group().map(|g| curve(u16::from(g.name()))).unwrap_or_default();
    let reused = conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    let alpn = crate::vars::text(conn.alpn_protocol().unwrap_or_default());
    let id = id.hex(conn);
    let resumed_name = (reused && protocol == "TLSv1.2").then(|| was.lock().unwrap().take()).flatten();
    let mut stream = stream;
    let mut early_data = Vec::new();
    if let Some(mut early) = stream.get_mut().1.early_data() { std::io::Read::read_to_end(&mut early, &mut early_data).ok()?; }
    stream.get_mut().1.set_buffer_limit(Some(ONE_WRITE));
    let most = server.level.ssl_buffer_size.as_ref().map(|b| b.0).filter(|b| *b < 16384).map(|b| b as usize);
    Some((stream, tls, Session { protocol, server_name: name, resumed_name, reused, id, cipher, ciphers, curve, curves, alpn, early: !early_data.is_empty(), early_data, ..Session::default() }, most))
}

#[derive(Debug)]
struct AnyClient(WebPkiSupportedAlgorithms, Vec<DistinguishedName>);

fn ca_names(file: Option<&Path>) -> Result<Vec<DistinguishedName>, String> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for cert in file.map(trusted).transpose()?.unwrap_or_default() {
        let name = X509Certificate::from_der(&cert).map_err(|e| e.to_string())?.1.subject().as_raw().to_vec();
        if !names.contains(&name) { names.push(name) }
    }
    Ok(names.into_iter().map(DistinguishedName::from).collect())
}

impl ClientCertVerifier for AnyClient {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.1
    }

    fn verify_client_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        signed(1, dss.scheme);
        signature_tls12(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        signed(1, dss.scheme);
        signature_tls13(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.0.supported_schemes();
        schemes.sort_by_key(|s| SIGALGS.iter().position(|a| a.0 == u16::from(*s)).unwrap_or(usize::MAX));
        schemes
    }
}

fn verified(chain: &[CertificateDer<'static>], (trusted, crls, depth): (&[CertificateDer<'static>], Option<&[Crl]>, usize), ocsp: Option<(&crate::ocsp::Ocsp, crate::ocsp::Names, &mut Vec<crate::ocsp::Line>)>) -> String {
    let Some(leaf) = chain.first() else { return "NONE".to_string() };
    let checked = verify_chain(leaf, &chain[1..], trusted, crls, depth, true).and_then(|certs| ocsp.map_or(Ok(()), |(o, names, lines)| crate::ocsp::check(o, &certs, names, lines)));
    checked.map_or_else(|e| format!("FAILED:{e}"), |()| "SUCCESS".to_string())
}

pub(crate) fn subject(der: &[u8]) -> Option<String> {
    Some(name(x509_parser::parse_x509_certificate(der).ok()?.1.subject(), false))
}

#[derive(Debug)]
struct Proxied(WebPkiSupportedAlgorithms, Option<Verify>);

impl ServerCertVerifier for Proxied {
    fn verify_server_cert(&self, end: &CertificateDer, sent: &[CertificateDer], name: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        self.1.as_ref().map_or(Ok(()), |v| v.check(end, sent, name))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { signature_tls12(m, c, d, &self.0) }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        signature_tls13(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[derive(Debug)]
pub struct Verify {
    trusted: Vec<CertificateDer<'static>>,
    crls: Option<Arc<[Crl]>>,
    depth: usize,
}

pub fn verify(trust: Option<&Path>, crl: Option<&Path>, depth: usize) -> Result<Verify, String> {
    Ok(Verify { trusted: trust.map(trusted).transpose()?.unwrap_or_default(), crls: crl.map(crls).transpose()?, depth })
}

impl Verify {
    fn check(&self, end: &CertificateDer, sent: &[CertificateDer], name: &ServerName) -> Result<(), rustls::Error> {
        let name = match name { ServerName::IpAddress(ip) => IpAddr::from(*ip).to_string(), n => n.to_str().into_owned() };
        let chain = verify_chain(end, sent, &self.trusted, self.crls.as_deref(), self.depth, false).map_err(|e| rustls::Error::General(format!("upstream SSL certificate verify error: ({})", numbered(e))))?;
        for_name(&chain[0], &name).then_some(()).ok_or_else(|| rustls::Error::General(format!("upstream SSL certificate does not match \"{name}\"")))
    }
}

fn signature_tls12(message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct, algorithms: &WebPkiSupportedAlgorithms) -> Result<HandshakeSignatureValid, rustls::Error> {
    let bad = |e| rustls::Error::InvalidCertificate(e);
    let (_, c) = X509Certificate::from_der(cert).map_err(|_| bad(rustls::CertificateError::BadEncoding))?;
    let key = c.public_key();
    let (_, id) = Any::from_der(key.raw).and_then(|(_, k)| Any::from_der(k.data)).map_err(|_| bad(rustls::CertificateError::BadEncoding))?;
    let (_, known) = algorithms.mapping.iter().find(|(s, _)| *s == dss.scheme).ok_or(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?;
    let valid = known.iter().any(|a| a.public_key_alg_id().as_ref() == id.data && a.verify_signature(&key.subject_public_key.data, message, dss.signature()).is_ok());
    if valid { Ok(HandshakeSignatureValid::assertion()) } else { Err(bad(rustls::CertificateError::BadSignature)) }
}

fn signature_tls13(message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct, algorithms: &WebPkiSupportedAlgorithms) -> Result<HandshakeSignatureValid, rustls::Error> {
    let (_, c) = X509Certificate::from_der(cert).map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    rustls::crypto::verify_tls13_signature_with_raw_key(message, &c.public_key().raw.into(), dss, algorithms)
}

const KNOWN_EXTENSIONS: [&str; 15] = [
    "2.16.840.1.113730.1.1",
    "2.5.29.15",
    "2.5.29.17",
    "2.5.29.19",
    "2.5.29.32",
    "2.5.29.31",
    "2.5.29.37",
    "1.3.6.1.5.5.7.1.7",
    "1.3.6.1.5.5.7.1.8",
    "1.3.6.1.5.5.7.48.1.5",
    "2.5.29.36",
    "1.3.6.1.5.5.7.1.14",
    "2.5.29.30",
    "2.5.29.33",
    "2.5.29.54",
];

const WEAK_DIGEST: &str = "CA signature digest algorithm too weak";

const WEAK_DIGESTS: [&str; 3] = ["1.3.14.3.2.26", "1.2.840.113549.2.5", "1.3.36.3.2.1"];

const WEAK_SIGNATURES: [&str; 8] = [
    "1.2.840.113549.1.1.5",
    "1.3.14.3.2.29",
    "1.2.840.10045.4.1",
    "1.2.840.10040.4.3",
    "1.3.14.3.2.27",
    "1.2.840.113549.1.1.4",
    "1.3.14.3.2.3",
    "1.3.36.3.3.1.2",
];

fn weak_digest(cert: &X509Certificate) -> bool {
    let algorithm = &cert.signature_algorithm;
    let id = algorithm.algorithm.to_id_string();
    if id != "1.2.840.113549.1.1.10" { return WEAK_SIGNATURES.contains(&id.as_str()) }
    let params = algorithm.parameters.as_ref().and_then(|p| x509_parser::signature_algorithm::RsaSsaPssParams::try_from(p).ok());
    params.is_some_and(|p| WEAK_DIGESTS.contains(&p.hash_algorithm_oid().to_id_string().as_str()))
}

pub(crate) fn numbered(error: &str) -> String {
    if error == WEAK_DIGEST { format!("68:{error}") } else { error.to_string() }
}

fn verify_chain<'a>(end: &'a [u8], sent: &'a [CertificateDer], trusted: &'a [CertificateDer], crls: Option<&'a [Crl]>, depth: usize, last: bool) -> Result<Vec<X509Certificate<'a>>, &'static str> {
    let parse = |d: &'a [u8]| X509Certificate::from_der(d).ok().map(|(_, c)| c);
    let (anchors, sent): (Vec<_>, Vec<_>) = (trusted.iter().filter_map(|d| parse(d)).collect(), sent.iter().filter_map(|d| parse(d)).collect());
    let mut chain = vec![parse(end).ok_or("unable to decode certificate")?];
    let is_trusted = |c: &X509Certificate| trusted.iter().any(|t| t.as_ref() == c.as_raw());
    loop {
        let cur = chain.last().unwrap();
        let self_signed = cur.subject().as_raw() == cur.issuer().as_raw();
        if self_signed && is_trusted(cur) { break }
        let issued = |c: &&X509Certificate<'a>| c.subject().as_raw() == cur.issuer().as_raw() && match cur.verify_signature(Some(c.public_key())) {
            Err(x509_parser::error::X509Error::SignatureUnsupportedAlgorithm) => weak_digest(cur),
            verified => verified.is_ok(),
        };
        let best = |all: &[X509Certificate<'a>]| {
            let all: Vec<_> = all.iter().filter(issued).collect();
            all.iter().find(|c| c.validity().is_valid()).or_else(|| all.iter().rev().max_by_key(|c| c.validity().not_after.timestamp())).map(|&c| c.clone())
        };
        let issuer = if self_signed || chain.len() > depth + 1 { None } else { best(&anchors).or_else(|| best(&sent)) };
        let Some(issuer) = issuer else {
            if chain[..chain.len() - 1].iter().any(weak_digest) { return Err(WEAK_DIGEST) }
            let alone = if chain.len() == 1 { "self-signed certificate" } else { "self-signed certificate in certificate chain" };
            if !self_signed && last && chain.len() == 1 { return Err("unable to verify the first certificate") }
            return Err(if self_signed { alone } else if chain.iter().any(is_trusted) { "unable to get issuer certificate" } else { "unable to get local issuer certificate" });
        };
        chain.push(issuer);
    }
    let mut errors = Vec::new();
    let signs = |c: &X509Certificate| c.key_usage().is_ok_and(|u| u.is_none_or(|u| u.value.key_cert_sign()));
    let purpose = |c: &&X509Certificate| c.extended_key_usage().ok().flatten().is_some_and(|u| !if last { u.value.client_auth } else { u.value.server_auth });
    let self_issued = |c: &X509Certificate| c.subject().as_raw() == c.issuer().as_raw();
    let unhandled = "unhandled critical extension";
    let mut below = 0;
    for (i, c) in chain.iter().enumerate() {
        if c.extensions().iter().any(|e| e.critical && !KNOWN_EXTENSIONS.contains(&e.oid.to_id_string().as_str())) { errors.push(unhandled) }
        if i > 0 && (!signs(c) || !c.is_ca() && (c.version() != X509Version::V1 || !self_issued(c))) {
            errors.extend(["invalid CA certificate", "unsuitable certificate purpose"]);
        } else if !is_trusted(c) && purpose(&c) {
            errors.push("unsuitable certificate purpose");
        }
        let limit = c.basic_constraints().ok().flatten().and_then(|b| b.value.path_len_constraint);
        if i > 0 && limit.is_some_and(|l| below > l) { errors.push("path length constraint exceeded") }
        if i > 0 && !self_issued(c) { below += 1 }
    }
    if chain[..chain.len() - 1].iter().any(weak_digest) { errors.push(WEAK_DIGEST) }
    for (i, c) in chain.iter().enumerate().filter(|(_, c)| crls.is_some() && !self_issued(c)) {
        let issuer = chain.get(i + 1).unwrap_or(c);
        let now = ASN1Time::now();
        let found = crls.into_iter().flatten().filter(|l| l.usable && l.issuer == c.issuer().as_raw() && l.signed_by(issuer.public_key()));
        let Some(crl) = found.rev().max_by_key(|l| (!l.critical, l.covers(c), l.time_errors(now).next().is_none(), l.last_update)) else { errors.push("unable to get certificate CRL"); continue };
        if !crl.covers(c) { errors.push("different CRL scope") }
        errors.extend(crl.time_errors(now));
        if crl.critical { errors.push("unhandled critical CRL extension") }
        if crl.revoked.contains(c.raw_serial()) { errors.push("certificate revoked") }
        if !crl.covers(c) { errors.push("unable to get certificate CRL") }
    }
    let usage = "key usage does not include certificate signing";
    for (i, c) in chain.iter().enumerate().rev() {
        if chain.get(i + 1).is_some_and(|issuer| !signs(issuer)) { errors.push(usage) }
        if !c.validity().is_valid() { errors.push(if c.validity().not_before > ASN1Time::now() { "certificate is not yet valid" } else { "certificate has expired" }) }
    }
    if let Some(e) = crate::name_constraints::check(&chain).last() { return Err(e) }
    match if last || errors.contains(&usage) || errors.contains(&unhandled) || errors.contains(&WEAK_DIGEST) { errors.last() } else { errors.first() } { Some(e) => Err(e), None => Ok(chain) }
}

fn for_name(cert: &X509Certificate, name: &str) -> bool {
    let names = cert.subject_alternative_name().ok().flatten().map(|e| e.value.general_names.clone()).unwrap_or_default();
    let mut dns: Vec<&str> = names.iter().filter_map(|g| if let GeneralName::DNSName(d) = g { Some(*d) } else { None }).collect();
    if dns.is_empty() { dns.extend(cert.subject().iter_common_name().last().and_then(|a| a.as_str().ok())); }
    dns.iter().any(|p| host_matches(p, name))
}

fn host_matches(pattern: &str, name: &str) -> bool {
    let (Some((p, rest)), Some((n, nrest))) = (pattern.split_once('.'), name.split_once('.')) else { return pattern.eq_ignore_ascii_case(name) };
    let Some((pre, post)) = p.split_once('*').filter(|(_, post)| rest.contains('.') && !post.contains('*')) else { return pattern.eq_ignore_ascii_case(name) };
    let n = n.as_bytes();
    rest.eq_ignore_ascii_case(nrest) && n.len() >= (pre.len() + post.len()).max(1) && n[..pre.len()].eq_ignore_ascii_case(pre.as_bytes()) && n[n.len() - post.len()..].eq_ignore_ascii_case(post.as_bytes())
}

pub fn client(options: (bool, bool, [bool; 2]), cert: Option<(&Path, &Path, Option<&Passwords>)>, verify: Option<Verify>) -> Result<Arc<ClientConfig>, String> {
    client_suites(options, Commanded::default(), cert, verify)
}

#[derive(Debug, Clone, Default)]
pub struct Commanded {
    pub suites: Option<Vec<u16>>,
    pub groups: Option<Vec<u16>>,
    pub no_tickets: bool,
    pub ktls: bool,
}

pub fn client_suites((reuse, sni, protocols): (bool, bool, [bool; 2]), commanded: Commanded, cert: Option<(&Path, &Path, Option<&Passwords>)>, verify: Option<Verify>) -> Result<Arc<ClientConfig>, String> {
    let builder = proxied(verify, protocols, commanded.suites.as_deref().map(suites), commanded.groups.as_deref().map(groups))?;
    let mut c = match cert.map(|(c, k, p)| load(c, k, p, true)).transpose()? {
        Some((chain, key)) => authed(builder, chain, key).map_err(|e| e.to_string())?,
        None => builder.with_no_client_auth(),
    };
    c.enable_sni = sni;
    if commanded.ktls { crate::ktls::ask(); }
    c.enable_secret_extraction = commanded.ktls;
    if commanded.no_tickets { c.resumption = c.resumption.tls12_resumption(rustls::client::Tls12Resumption::SessionIdOnly); }
    if !reuse { c.resumption = rustls::client::Resumption::disabled(); }
    Ok(Arc::new(c))
}

fn authed(builder: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, chain: Vec<CertificateDer<'static>>, key: Key) -> Result<ClientConfig, rustls::Error> {
    match key {
        Key::Der(der) => builder.with_client_auth_cert(chain, der),
        key => Ok(builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(paired(chain, key)?)))),
    }
}

fn proxied(verify: Option<Verify>, protocols: [bool; 2], suites: Option<Vec<rustls::SupportedCipherSuite>>, groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, String> {
    let verifier = Arc::new(Proxied(provider().signature_verification_algorithms, verify));
    let versions: Vec<_> = [&rustls::version::TLS12, &rustls::version::TLS13].into_iter().zip(protocols).filter_map(|(v, on)| on.then_some(v)).collect();
    let provider = match (suites, groups) {
        (None, None) => provider(),
        (suites, groups) => {
            let base = provider();
            Arc::new(CryptoProvider { cipher_suites: suites.unwrap_or(base.cipher_suites.clone()), kx_groups: groups.unwrap_or(base.kx_groups.clone()), ..(*base).clone() })
        }
    };
    Ok(ClientConfig::builder_with_provider(provider).with_protocol_versions(&versions).map_err(|e| e.to_string())?.dangerous().with_custom_certificate_verifier(verifier))
}

pub fn client_cert(base: &Arc<ClientConfig>, files: (&Path, &Path, Option<&Passwords>), cache: Option<&CertCache>) -> Result<Arc<ClientConfig>, String> {
    let config = cached(files, cache, &|chain, pkey| authed(proxied(None, [true, true], None, None).expect("TLS 1.2 and 1.3 are both had"), chain, pkey))?;
    let mut c = (**base).clone();
    c.client_auth_cert_resolver = config.map_err(|e| format!("SSL_use_PrivateKey(\"{}\") failed ({e})", shown(files.1)))?.client_auth_cert_resolver;
    Ok(Arc::new(c))
}

pub fn h2(config: &Arc<ClientConfig>) -> Arc<ClientConfig> {
    let mut c = (**config).clone();
    c.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(c)
}

pub async fn connect(tcp: TcpStream, (peer, name): (IpAddr, Option<&str>), timeout: Duration, config: &Arc<ClientConfig>) -> std::io::Result<Stream> {
    let name = name.map_or(Ok(ServerName::from(peer)), |n| ServerName::try_from(n.to_string()).map_err(std::io::Error::other))?;
    if config.enable_secret_extraction {
        return tokio::time::timeout(timeout, Box::pin(connect_kernel(tcp, name, config.clone()))).await.unwrap_or_else(|_| Err(std::io::ErrorKind::WouldBlock.into()))
    }
    match tokio::time::timeout(timeout, tokio_rustls::TlsConnector::from(config.clone()).connect(name, tcp)).await {
        Ok(stream) => stream.map(|s| Stream::Client(Box::new(s))),
        Err(_) => Err(std::io::ErrorKind::WouldBlock.into()),
    }
}

async fn connect_kernel(tcp: TcpStream, name: ServerName<'static>, config: Arc<ClientConfig>) -> std::io::Result<Stream> {
    use std::os::fd::AsRawFd;
    let answers = crate::ktls::answers();
    if answers.is_empty() || crate::ktls::ulp(tcp.as_raw_fd()).is_err() {
        return tokio_rustls::TlsConnector::from(config).connect(name, tcp).await.map(|s| Stream::Client(Box::new(s)))
    }
    connect_answered(tcp, name, config, answers).await
}

async fn connect_answered(mut tcp: TcpStream, name: ServerName<'static>, config: Arc<ClientConfig>, answers: &crate::ktls::Answers) -> std::io::Result<Stream> {
    use std::os::fd::AsRawFd;
    use rustls::unbuffered::ConnectionState;
    let refused = |e: rustls::Error| std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e.to_string());
    let mut conn = rustls::client::UnbufferedClientConnection::new(config, name).map_err(std::io::Error::other)?;
    let (mut incoming, mut outgoing, mut early) = (Vec::new(), Vec::new(), Vec::new());
    loop {
        let status = conn.process_tls_records(&mut incoming);
        let mut discard = status.discard;
        let (read, done) = match status.state.map_err(refused)? {
            ConnectionState::EncodeTlsData(mut state) => {
                crate::unbuffered::encode(&mut state, &mut outgoing)?;
                (false, false)
            }
            ConnectionState::TransmitTlsData(state) => {
                tcp.write_all(&outgoing).await?;
                outgoing.clear();
                state.done();
                (false, false)
            }
            ConnectionState::BlockedHandshake => (true, false),
            ConnectionState::ReadTraffic(mut state) => {
                while let Some(record) = state.next_record() {
                    let record = record.map_err(refused)?;
                    discard += record.discard;
                    early.extend_from_slice(record.payload);
                }
                (false, false)
            }
            ConnectionState::WriteTraffic(_) => (false, true),
            _ => return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "TLS handshake failed")),
        };
        incoming.drain(..discard);
        if done && incoming.is_empty() { break }
        if read { read_record(&mut tcp, &mut incoming).await?; }
    }
    let chosen = conn.protocol_version().zip(conn.negotiated_cipher_suite().map(|s| s.suite()));
    if !chosen.is_some_and(|(v, s)| answers.supported(v, s)) {
        return Ok(Stream::Unbuffered(Box::new(crate::unbuffered::Client::new(tcp, conn, early))))
    }
    let (secrets, kernel) = conn.dangerous_into_kernel_connection().map_err(std::io::Error::other)?;
    crate::ktls::start(tcp.as_raw_fd(), kernel.protocol_version(), &secrets)?;
    Ok(Stream::Ktls(Box::new(crate::ktls::Ktls::client(tcp, early, kernel))))
}

const MAX_RECORD: usize = 16384 + 2048;

pub async fn read_record<S: tokio::io::AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    let start = buf.len();
    read_rest(io, buf, start).await
}

fn cut_record(mut records: &[u8]) -> &[u8] {
    while let [_, _, _, hi, lo, more @ ..] = records {
        let Some(next) = more.get(usize::from(u16::from_be_bytes([*hi, *lo]))..) else { break };
        records = next;
    }
    records
}

async fn read_rest<S: tokio::io::AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>, start: usize) -> std::io::Result<usize> {
    use tokio::io::AsyncReadExt;
    let mut had = buf.len();
    if had < start + 5 {
        buf.resize(start + 5, 0);
        io.read_exact(&mut buf[had..]).await?;
        had = start + 5;
    }
    let len = usize::from(u16::from_be_bytes([buf[start + 3], buf[start + 4]]));
    if len > MAX_RECORD { return Err(std::io::ErrorKind::InvalidData.into()) }
    buf.resize(start + 5 + len, 0);
    io.read_exact(&mut buf[had..]).await?;
    Ok(5 + len)
}

async fn flush_tls<S: tokio::io::AsyncWrite + Unpin, C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>, D>(io: &mut S, conn: &mut C) -> std::io::Result<()> {
    let mut out = Vec::new();
    while conn.wants_write() { conn.write_tls(&mut out)?; }
    if !out.is_empty() { io.write_all(&out).await?; }
    Ok(())
}

pub async fn handshake_records<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>, D>(io: &mut S, conn: &mut C, mut record: Vec<u8>) -> std::io::Result<()> {
    loop {
        if let Err(e) = conn.process_new_packets() { let _ = flush_tls(io, conn).await; return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)) }
        flush_tls(io, conn).await?;
        if !conn.is_handshaking() { return Ok(()) }
        let had = record.len();
        read_rest(io, &mut record, 0).await?;
        let mut data = &record[had..];
        while !data.is_empty() { if conn.read_tls(&mut data)? == 0 { return Err(std::io::ErrorKind::UnexpectedEof.into()) } }
        record.clear();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn files_are_read_after_a_panic_that_held_the_list() {
        assert!(std::panic::catch_unwind(|| { let _held = holding(); panic!("held") }).is_err());
        let path = std::env::temp_dir().join(format!("twinx-held-{}", std::process::id()));
        std::fs::write(&path, "a").unwrap();
        assert_eq!(super::read(&path, true).unwrap(), b"a");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reads_the_cipher_suites_of_hellos() {
        let mut client = vec![1, 0, 0, 0, 3, 3];
        client.extend_from_slice(&[0; 32]);
        client.extend_from_slice(&[1, 9, 0, 4, 0x13, 0x02, 0x13, 0x01, 1, 0]);
        assert_eq!(hello_ciphers(&client), Some(vec![0x1302, 0x1301]));
        let mut server = vec![2, 0, 0, 0, 3, 3];
        server.extend_from_slice(&[0; 32]);
        server.extend_from_slice(&[0, 0x13, 0x03, 0]);
        assert_eq!(hello_ciphers(&server), Some(vec![0x1303]));
        assert_eq!(hello_ciphers(&server[..39]), None);
    }

    #[test]
    fn reads_the_groups_of_a_client_hello() {
        let hello = |extensions: &[u8]| {
            let mut msg = vec![1, 0, 0, 0, 3, 3];
            msg.extend_from_slice(&[0; 32]);
            msg.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0, 0, extensions.len() as u8]);
            msg.extend_from_slice(extensions);
            msg[3] = (msg.len() - 4) as u8;
            msg
        };
        assert_eq!(hello_groups(&hello(&[0, 23, 0, 0, 0, 10, 0, 6, 0, 4, 0, 29, 0x1a, 0x1a])), Some(vec![0x001d, 0x1a1a]));
        assert_eq!(hello_groups(&hello(&[0, 10, 0, 4, 0, 4, 0, 29])), None);
        assert_eq!(hello_groups(&hello(&[0, 10, 0, 1, 0])), None);
        assert_eq!(hello_groups(&hello(&[0, 23, 0, 0])), None);
    }

    #[test]
    fn a_session_found_for_a_handshake_is_noted_once() {
        let store: Arc<dyn rustls::server::StoresServerSessions> = rustls::server::ServerSessionMemoryCache::new(4);
        let noted = Noted(store);
        take_resumed();
        assert!(rustls::server::StoresServerSessions::put(&noted, b"id".to_vec(), b"session".to_vec()));
        assert!(rustls::server::StoresServerSessions::get(&noted, b"other").is_none());
        assert!(!take_resumed());
        assert_eq!(rustls::server::StoresServerSessions::take(&noted, b"id"), Some(b"session".to_vec()));
        assert!(take_resumed());
        assert!(!take_resumed());
    }

    fn hello(name: &str) -> Vec<u8> {
        let host = [&[0u8][..], &(name.len() as u16).to_be_bytes(), name.as_bytes()].concat();
        let list = [&(host.len() as u16).to_be_bytes()[..], &host].concat();
        let ext = [&[0u8, 0][..], &(list.len() as u16).to_be_bytes(), &list].concat();
        let body = [&[3u8, 3][..], &[0; 32], &[0], &[0, 2, 0x13, 1], &[1, 0], &(ext.len() as u16).to_be_bytes(), &ext].concat();
        let msg = [&[1u8][..], &(body.len() as u32).to_be_bytes()[1..], &body].concat();
        [&[0x16u8, 3, 1][..], &(msg.len() as u16).to_be_bytes(), &msg].concat()
    }

    #[test]
    fn preread_waits_for_the_whole_client_hello() {
        let named = |name: &str| Some(Some(Hello { server_name: Some(name.into()), version: 0x0303, ..Hello::default() }));
        let full = hello("sni.example");
        assert_eq!(preread(&full), named("sni.example"));
        assert_eq!(preread(&full[..3]), None);
        assert_eq!(preread(&full[..full.len() - 1]), None);
        assert_eq!(preread(b""), None);
        assert_eq!(preread(b"GET / HTTP/1.0\r\n"), Some(None));
        assert_eq!(preread(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0]), Some(None));
        assert_eq!(preread(&[0x16, 2, 1, 0, 4, 1, 0, 0, 0]), Some(None));
        let (one, two) = full[9..].split_at(20);
        let split = [&[0x16u8, 3, 1][..], &(one.len() as u16 + 4).to_be_bytes(), &full[5..9], one, &[0x16, 3, 1], &(two.len() as u16).to_be_bytes(), two].concat();
        assert_eq!(preread(&split), named("sni.example"));
        let mut short = full.clone();
        short[8] -= 4;
        assert_eq!(preread(&short), Some(None));
    }

    #[test]
    fn preread_reads_the_protocol_and_alpn_of_a_client_hello() {
        let with = |exts: &[u8]| {
            let body = [&[3u8, 1][..], &[0; 32], &[0], &[0, 2, 0x13, 1], &[1, 0], &(exts.len() as u16).to_be_bytes(), exts].concat();
            let msg = [&[1u8, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat();
            preread(&[&[0x16u8, 3, 0][..], &(msg.len() as u16).to_be_bytes(), &msg].concat()).flatten()
        };
        assert_eq!(with(&[]).map(|h| h.protocol()), Some("TLSv1"));
        assert_eq!(with(&[0, 43, 0, 3, 2, 3, 4]).map(|h| h.protocol()), Some("TLSv1.3"));
        assert_eq!(with(&[0, 16, 0, 9, 0, 7, 2, b'h', b'2', 3, b'f', b'o', b'o']).and_then(|h| h.alpn), Some("h2,foo".into()));
        assert_eq!(with(&[0, 16, 0, 3, 0, 1, 0]), None);
        let v2 = preread(&[0x80, 0x1c, 1, 0, 2, 0, 3]).flatten();
        assert_eq!(v2.map(|h| h.protocol()), Some("SSLv2"));
    }

    #[test]
    fn names_of_client_hellos() {
        let ext = |name: &[u8]| { let mut e = vec![0, 0]; let list = [&[0u8][..], &(name.len() as u16).to_be_bytes(), name].concat(); e.extend((list.len() as u16 + 2).to_be_bytes()); e.extend((list.len() as u16).to_be_bytes()); e.extend(list); e };
        let hello = |exts: Vec<u8>| {
            let body = [&[3u8, 3][..], &[0; 32], &[0], &[0, 2, 0x13, 1], &[1, 0], &(exts.len() as u16).to_be_bytes(), &exts].concat();
            let msg = [&[1u8, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat();
            let (a, b) = msg.split_at(10);
            [&[0x16u8, 3, 1][..], &(a.len() as u16).to_be_bytes(), a, &[0x16, 3, 1], &(b.len() as u16).to_be_bytes(), b].concat()
        };
        assert_eq!(sni(&hello([&[0u8, 23, 0, 0][..], &ext(b"SeCond.")].concat())).as_deref(), Some("SeCond."));
        assert_eq!(sni(&hello(ext(b"127.0.0.1"))).as_deref(), Some("127.0.0.1"));
        assert_eq!(sni(&hello(Vec::new())), None);
        assert_eq!(sni(&hello(ext(b"x"))[..20]), None);
    }

    pub(crate) const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBfzCCASWgAwIBAgIUL/k6KpzbDaaBQg3M39x5hxZbbP0wCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEyMjA3MTIwNloYDzIxMjYxMDI5
MDcxMjA2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQV8MnIDQbB8/uMHXJwABFJKcRsUCxXPNBj+/rwm0WoMqtlMzej/znJ
b0K03rUCX+VpEXgEh09RKGvdwPekFRxUo1MwUTAdBgNVHQ4EFgQU309aNfa5jPXn
4RFv+yUFxPorPDEwHwYDVR0jBBgwFoAU309aNfa5jPXn4RFv+yUFxPorPDEwDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAk0fv7zTkdaWCsAMhYPTH
46MJDkmwZkVvsVL0qG7rF94CIEQVXimlAO6CUG2+vllY1IOXyT3Aj6CpZw8vYMkx
wYWN
-----END CERTIFICATE-----
";
    pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyVQ8zOCCB5Ypxmn4
9mx0WR6gW23XHmPnXG6EJkf8P8OhRANCAAQV8MnIDQbB8/uMHXJwABFJKcRsUCxX
PNBj+/rwm0WoMqtlMzej/znJb0K03rUCX+VpEXgEh09RKGvdwPekFRxU
-----END PRIVATE KEY-----
";

    const ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBYzCCAQqgAwIBAgIUIv/pRqL1Az/j5BHh2Let4xBS2jIwCgYIKoZIzj0EAwIw
DzENMAsGA1UEAwwEcm9vdDAgFw0yNjExMjIwOTQ1MzRaGA8yMTI2MTAyOTA5NDUz
NFowDzENMAsGA1UEAwwEcm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABABw
ae10AMAhl8c/BoFz9q/w11p0gkpzzAC2SxnWawPlYQvYh8g8Jqp1YyoK3T1nsF33
w5qmnItsLHRcopZK/tqjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
AgGGMB0GA1UdDgQWBBRwrEbKw5rBr1CWseCMgK/RhJML+zAKBggqhkjOPQQDAgNH
ADBEAiB4a+vdhEcjCrUyuWZldZUksLYMtq84fO7m1jLtsenSTAIgK3tuL3cBUkgI
IFy7nh4LNruGJY4pdxA84ruSOSlgfxo=
-----END CERTIFICATE-----
";
    const INT: &str = "-----BEGIN CERTIFICATE-----
MIIBczCCARigAwIBAgICEAAwCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEcm9vdDAg
Fw0yNjExMjIwOTQ1MzRaGA8yMTI2MTAyOTA5NDUzNFowDjEMMAoGA1UEAwwDaW50
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEktCMzU0NVv0Z+DPJbjFgT21DMhog
TOcDyN3aoht5E4dcYU+mCjWBUDHpQdDi9k4rLRcj2hISi95yJQtfBE3WmaNjMGEw
DwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAYYwHQYDVR0OBBYEFK5URGEK
vn5ctHP2iDwCqvWS0SkyMB8GA1UdIwQYMBaAFHCsRsrDmsGvUJax4IyAr9GEkwv7
MAoGCCqGSM49BAMCA0kAMEYCIQClDdR8mOhN9TtUT8TggrEiR09w1sPFpaw8uZe/
gIXy7wIhAKfgRdXTI5WZ+1xG+YONzrbNF2/wYkhn6ktkoUAwrLJy
-----END CERTIFICATE-----
";
    const END: &str = "-----BEGIN CERTIFICATE-----
MIIBcDCCARegAwIBAgICEAEwCgYIKoZIzj0EAwIwDjEMMAoGA1UEAwwDaW50MCAX
DTI2MTEyMjA5NDUzNFoYDzIxMjYxMDI5MDk0NTM0WjAOMQwwCgYDVQQDDANlbmQw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT6xm5HERgVoebZ6H67ZCF74GeFajaw
FKXmF6lKHOjmIH03bQk5MZJjdckE0FgQjTC9D+zP2W0evumcK2dJR3CTo2MwYTAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQU1RTqTPRC
3Tpb95yIPVn7wi4v6RYwHwYDVR0jBBgwFoAUrlREYQq+fly0c/aIPAKq9ZLRKTIw
CgYIKoZIzj0EAwIDRwAwRAIgRpBwhXEdp9/JA49lztWjfdzy9M/KrTA3D8AXD1i8
UW4CICCNDgcxcN0yXyhmyTeQfYsG7BCDWBfCyCP84gEfEO3B
-----END CERTIFICATE-----
";
    const ROOT_CRL: &str = "-----BEGIN X509 CRL-----
MIGWMD0wCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEcm9vdBcNMjYxMTIyMDk0NTM0
WhgPMjEyNjEwMjkwOTQ1MzRaMAoGCCqGSM49BAMCA0kAMEYCIQCS/4IYGgU9omGJ
4UWg11Ujpz2TmQ9sy5rLq0DXtKjvOQIhAPmIZQVF+BFA4vdtCCCb4yxT3mv/6lIK
KvMb7DTelAtI
-----END X509 CRL-----
";
    const INT_CRL: &str = "-----BEGIN X509 CRL-----
MIGVMDwwCgYIKoZIzj0EAwIwDjEMMAoGA1UEAwwDaW50Fw0yNjExMjIwOTQ1MzRa
GA8yMTI2MTAyOTA5NDUzNFowCgYIKoZIzj0EAwIDSQAwRgIhAMipASw24YTfro53
dWN+wM2EflB90tqJyjbgsYP1ykKbAiEA+3eISlmqDMihzNFquUe6FCOZH7+1VP97
gj8U+vs04KU=
-----END X509 CRL-----
";
    const REVOKED_CRL: &str = "-----BEGIN X509 CRL-----
MIGtMFQwCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEcm9vdBcNMjYxMTIyMDk0NTM0
WhgPMjEyNjEwMjkwOTQ1MzRaMBUwEwICEAAXDTI2MTEyMjA5NDUzNFowCgYIKoZI
zj0EAwIDSQAwRgIhAKrH2gSMjnYnNwAuqh5X34wyu2L1YI9k8XkzT+cGx1t6AiEA
0R29jMSPXK8ryrqczZDuYUeDGnru7yYK+cOrmnEcL1U=
-----END X509 CRL-----
";

    const OLD_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBDjCBtgIBATAKBggqhkjOPQQDAjATMREwDwYDVQQDDAhvbGRfcm9vdDAgFw0y
NjEyMjUwMDAzNTRaGA8yMTI2MTIwMTAwMDM1NFowEzERMA8GA1UEAwwIb2xkX3Jv
b3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASp9yEL/il/2nSBj40i1YqV/Ube
PX5Uksk9rLCs/hEznUEJbvDvrDA2ktQF7aCuzwT4DScpy1zoTL+rMnQPCmklMAoG
CCqGSM49BAMCA0cAMEQCIHY1B3ML/zpkl/6KB4NnLRo9C7g31U+V2YWj6t4MyTo8
AiAjIqfhwa66g4LVvS0KnEgzHauqu1GRK4sJ0x7UsErwAQ==
-----END CERTIFICATE-----
";
    const OLD_INT: &str = "-----BEGIN CERTIFICATE-----
MIIBDzCBtQIBAjAKBggqhkjOPQQDAjATMREwDwYDVQQDDAhvbGRfcm9vdDAgFw0y
NjEyMjUwMDAzNTRaGA8yMTI2MTIwMTAwMDM1NFowEjEQMA4GA1UEAwwHb2xkX2lu
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNWYibpYvmyWlvIbDIBdqvLoL5S3
U3/m7PNAGz4t9lJDkHQ9f8ptwHE6gtbOv17YuUtOWCyOb00X/uFps+wLCdAwCgYI
KoZIzj0EAwIDSQAwRgIhAJhEqqNfMhtK4ZttZ31iFgolPkVNG1k38aGE5Xe7cGK2
AiEA9sdka4SfD2QttQYElgUn3NjNAdDT3RPNxl0SH9ubZT8=
-----END CERTIFICATE-----
";
    const OLD_END: &str = "-----BEGIN CERTIFICATE-----
MIIBDTCBtAIBAzAKBggqhkjOPQQDAjASMRAwDgYDVQQDDAdvbGRfaW50MCAXDTI2
MTIyNTAwMDM1NFoYDzIxMjYxMjAxMDAwMzU0WjASMRAwDgYDVQQDDAdvbGRfZW5k
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE57ExMwvR+5k+T+AyiAud2ue4puz9
LzWi3tr1NUoqL7Xu46GhIYWH32zejIIiI7YHBx3x3lw0XOY2nSPboxsceTAKBggq
hkjOPQQDAgNIADBFAiAi4yq8e8RK86m9nUQnfmU1j/ZZC8qpauJM1+uZ6QktLAIh
AOzYkVyGPNNBaETlI8m7qIgDgVDdAhTxJzLzSAe3A6aG
-----END CERTIFICATE-----
";
    const PATH_0_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBYzCCAQmgAwIBAgIUas1BtvDJnHqx6P1udb2PPmWjW5UwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKcGF0aF9yb290MDAgFw0yNjEyMjUwMDIyNDRaGA8yMTI2MTIw
MTAwMjI0NFowFTETMBEGA1UEAwwKcGF0aF9yb290MDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABDRAF8xBtEWRhFPPDbmis3RxaYifpQpBAVbzlQyw2vN5x2ZAzBcI
c6INMlBLkeo+50uKAookhYY91GLk2bsrTROjNTAzMBIGA1UdEwEB/wQIMAYBAf8C
AQAwHQYDVR0OBBYEFCj7/Zm4wWOjCZamkji6vfINj2qfMAoGCCqGSM49BAMCA0gA
MEUCIGvXTD2F4UWQaE22k59GgBV1/BftFJOs8vPwtHZsulVPAiEAnfGO/a+5nP+r
/ejcnwqoTvLKWCrTwE9nJjNqt/TJUuM=
-----END CERTIFICATE-----
";
    const PATH_0_INT: &str = "-----BEGIN CERTIFICATE-----
MIIBgDCCASagAwIBAgIUdqr/gMOn4TITMxJKMmhqbT7viPwwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKcGF0aF9yb290MDAgFw0yNjEyMjUwMDIyNDRaGA8yMTI2MTIw
MTAwMjI0NFowFDESMBAGA1UEAwwJcGF0aF9pbnQwMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEHxLEd3SWooRaL7EnuUWRZwc+0UPp5lXQwMGArf+dH7AmUA+/nxHL
cuNIs2RcEXZLJ+SjtZ/OqdjxqFTYQ6/SiaNTMFEwDwYDVR0TAQH/BAUwAwEB/zAd
BgNVHQ4EFgQUuBFQqV1AiBirYXv19NC8tddeWTswHwYDVR0jBBgwFoAUKPv9mbjB
Y6MJlqaSOLq98g2Pap8wCgYIKoZIzj0EAwIDSAAwRQIgHKPlgvElm8W1qiI2lIta
hfb0/2SZIs+0YtkGaLCek9gCIQC4VlaMU9ga79KhFeExKFaYYsuowFHuUiBoeZPL
zJdVDg==
-----END CERTIFICATE-----
";
    const PATH_0_END: &str = "-----BEGIN CERTIFICATE-----
MIIBJDCBywIUfayl/TQuxLYDXyV8GfV5LHplfFcwCgYIKoZIzj0EAwIwFDESMBAG
A1UEAwwJcGF0aF9pbnQwMCAXDTI2MTIyNTAwMjI0NFoYDzIxMjYxMjAxMDAyMjQ0
WjAUMRIwEAYDVQQDDAlwYXRoX2VuZDAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AASjh81M9p5+i/ed1rzwMABY6SYFrS2fIDA3SV3WN7k+DGnAIiTga7zrznzUvUk+
jFN235mfXa0QrWSvwbMVhsBRMAoGCCqGSM49BAMCA0gAMEUCIBTmw0FbExDCdAMg
dwN3EopN14X2asNSxMXkdihQMse4AiEAxhaPg/KJIY0/U3VkrI/AsqSG2x097smC
spfuTjg4UF0=
-----END CERTIFICATE-----
";
    const PATH_0_DIRECT: &str = "-----BEGIN CERTIFICATE-----
MIIBKDCBzwIUDqQJBh+J00pLd41Ji/dakr4dVqEwCgYIKoZIzj0EAwIwFTETMBEG
A1UEAwwKcGF0aF9yb290MDAgFw0yNjEyMjUwMDIyNDRaGA8yMTI2MTIwMTAwMjI0
NFowFzEVMBMGA1UEAwwMcGF0aF9kaXJlY3QwMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAENGuYenzZHD6cYv6a+a3xIeBiXLplRhTsIDkquVIHygYu1qFW5cooL1Cs
Au8Cm2lGKTMDPap1NbdIhH9uuFibHzAKBggqhkjOPQQDAgNIADBFAiAL/8dl9kvd
i8Dc5wHwUbUPxCsTOdNGxt9m/u6dVV86LgIhANZtxvMLzolR8pNp0RULzeVw8kq7
NjfAkPWJldDOCZbZ
-----END CERTIFICATE-----
";
    const PATH_1_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIIBYzCCAQmgAwIBAgIUBsIQwWJKiKa4JBadzmaYFDt5zgUwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKcGF0aF9yb290MTAgFw0yNjEyMjUwMDIyNDRaGA8yMTI2MTIw
MTAwMjI0NFowFTETMBEGA1UEAwwKcGF0aF9yb290MTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABL0mrITQzAwJfLoSHVh3m9dun2bmG+xKhwVTTNbrNcunZsFMDYkC
qx41a1uJf0mh5AYrt63+JepPs8HESDiRCW6jNTAzMBIGA1UdEwEB/wQIMAYBAf8C
AQEwHQYDVR0OBBYEFOau4zzNw5Ni00ciZW4VViXmT9kBMAoGCCqGSM49BAMCA0gA
MEUCIQCDTHQb4T/H7KMkn950YX/crYvcSz7MKXjYjPbvoslypQIgJfYm9exgmfSh
udgEeFWxod6m9l7RXuPwVp8GLrQVi/o=
-----END CERTIFICATE-----
";
    const PATH_1_INT: &str = "-----BEGIN CERTIFICATE-----
MIIBfzCCASagAwIBAgIUVMSAL+XU+49rLig0iNgpCte/FqowCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKcGF0aF9yb290MTAgFw0yNjEyMjUwMDIyNDRaGA8yMTI2MTIw
MTAwMjI0NFowFDESMBAGA1UEAwwJcGF0aF9pbnQxMFkwEwYHKoZIzj0CAQYIKoZI
zj0DAQcDQgAEEhZJZwSchJGNHLKNmacfOzmHbARiDb8pXZM+OXeI+MJwvx6Um/xz
Cc6/OCAjqmaULu4zVjtr5l2Pe+ezm8nCE6NTMFEwDwYDVR0TAQH/BAUwAwEB/zAd
BgNVHQ4EFgQURof028uyciCsmPuegZYfDPiJwQcwHwYDVR0jBBgwFoAU5q7jPM3D
k2LTRyJlbhVWJeZP2QEwCgYIKoZIzj0EAwIDRwAwRAIgcvhiiz7jV3gRPLWg2Pyt
AZ0WU5mJ8oCp46bOb3h6JJkCIGWoYMJ1rNxGnP0TZkvye5us5MJk9/ZZbLYaj4lA
MeFl
-----END CERTIFICATE-----
";
    const PATH_1_END: &str = "-----BEGIN CERTIFICATE-----
MIIBIzCBywIUSpjB9PqKJnLjUC4lHRrZxHpa0pMwCgYIKoZIzj0EAwIwFDESMBAG
A1UEAwwJcGF0aF9pbnQxMCAXDTI2MTIyNTAwMjI0NFoYDzIxMjYxMjAxMDAyMjQ0
WjAUMRIwEAYDVQQDDAlwYXRoX2VuZDEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AAQOO6OOLftlACj+PoIjsIc/uZi0ARC1t+7sWLg+6OZrsnm64F+KXcTL3Hp2y8wZ
B6PJ0v7S3qNiwNbu9tPnuEfrMAoGCCqGSM49BAMCA0cAMEQCIHnQDm4J9PpkarZg
I61QvXzPDKBIrPi9LHZWM2cbrzivAiAdnLkWx83gXtUxJ0FDQlw2NYTCBnB7K3cP
6+4DyzVAZQ==
-----END CERTIFICATE-----
";

    fn der(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    fn crl(pem: &str) -> Crl {
        Crl::load(&CertificateRevocationListDer::from_pem_slice(pem.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn verifies_chains_as_openssl() {
        let (root, int, end) = (der(ROOT), der(INT), der(END));
        let ok = |sent: &[CertificateDer<'static>], trusted: &[CertificateDer<'static>], crls: Option<&[Crl]>, depth| verify_chain(&end, sent, trusted, crls, depth, false).map(|_| ());
        assert_eq!(ok(&[int.clone()], &[root.clone()], None, 2), Ok(()));
        assert_eq!(ok(&[int.clone()], &[root.clone()], None, 1), Ok(()));
        assert_eq!(ok(&[int.clone()], &[root.clone()], None, 0), Err("unable to get local issuer certificate"));
        assert_eq!(ok(&[], &[root.clone()], None, 2), Err("unable to get local issuer certificate"));
        assert_eq!(verify_chain(&end, &[], &[root.clone()], None, 2, true).map(|_| ()), Err("unable to verify the first certificate"));
        assert_eq!(verify_chain(&end, &[int.clone()], &[], None, 2, true).map(|_| ()), Err("unable to get local issuer certificate"));
        assert_eq!(ok(&[], &[int.clone(), root.clone()], None, 1), Ok(()));
        assert_eq!(ok(&[], &[int.clone(), root.clone()], None, 0), Err("unable to get issuer certificate"));
        assert_eq!(ok(&[], &[int.clone()], None, 2), Err("unable to get issuer certificate"));
        assert_eq!(ok(&[int.clone()], &[root.clone()], Some(&[crl(ROOT_CRL)]), 2), Err("unable to get certificate CRL"));
        assert_eq!(ok(&[int.clone()], &[root.clone()], Some(&[crl(ROOT_CRL), crl(INT_CRL)]), 2), Ok(()));
        assert_eq!(ok(&[int.clone()], &[root.clone()], Some(&[crl(REVOKED_CRL), crl(INT_CRL)]), 2), Err("certificate revoked"));
        let last = |crls: &[Crl]| verified(&[end.clone(), int.clone()], (std::slice::from_ref(&root), Some(crls), 2), None);
        assert_eq!(last(&[crl(REVOKED_CRL)]), "FAILED:certificate revoked");
        assert_eq!(last(&[crl(ROOT_CRL)]), "FAILED:unable to get certificate CRL");
        assert_eq!(last(&[crl(ROOT_CRL), crl(INT_CRL)]), "SUCCESS");
        assert!(verify_chain(&root, &[], &[root.clone()], None, 0, false).is_ok());
        assert_eq!(verify_chain(&root, &[], &[], None, 0, false).map(|_| ()), Err("self-signed certificate"));
        assert_eq!(verify_chain(&int, &[root.clone()], &[], None, 1, false).map(|_| ()), Err("self-signed certificate in certificate chain"));
    }

    #[test]
    fn takes_version_1_issuers_as_openssl() {
        let (root, int, end) = (der(OLD_ROOT), der(OLD_INT), der(OLD_END));
        for cert in [&root, &int, &end] {
            assert_eq!(X509Certificate::from_der(cert).unwrap().1.version(), X509Version::V1);
        }
        for (last, refused) in [(false, "invalid CA certificate"), (true, "unsuitable certificate purpose")] {
            let check = |end, sent: &[CertificateDer<'static>], trusted: &[CertificateDer<'static>]| verify_chain(end, sent, trusted, None, 2, last).map(|_| ());
            assert_eq!(check(&int, &[], &[root.clone()]), Ok(()));
            assert_eq!(check(&end, &[int.clone()], &[root.clone()]), Err(refused));
            assert_eq!(check(&end, &[], &[int.clone(), root.clone()]), Err(refused));
        }
        assert_eq!(verified(&[end, int], (&[root], None, 2), None), "FAILED:unsuitable certificate purpose");
    }

    #[test]
    fn applies_path_lengths_as_openssl() {
        let exceeded = Err("path length constraint exceeded");
        for last in [false, true] {
            let check = |end: &str, int: &[&str], root: &str| {
                let sent: Vec<_> = int.iter().map(|c| der(c)).collect();
                verify_chain(&der(end), &sent, &[der(root)], None, 2, last).map(|_| ())
            };
            assert_eq!(check(PATH_0_END, &[PATH_0_INT], PATH_0_ROOT), exceeded);
            assert_eq!(check(PATH_0_DIRECT, &[], PATH_0_ROOT), Ok(()));
            assert_eq!(check(PATH_1_END, &[PATH_1_INT], PATH_1_ROOT), Ok(()));
        }
        let (root, int, end) = (der(PATH_0_ROOT), der(PATH_0_INT), der(PATH_0_END));
        let crls = |last| verify_chain(&end, std::slice::from_ref(&int), std::slice::from_ref(&root), Some(&[]), 2, last).map(|_| ());
        assert_eq!(crls(false), exceeded);
        assert_eq!(crls(true), Err("unable to get certificate CRL"));
    }

    #[test]
    fn writes_serials_as_openssl() {
        for (raw, text) in [(&[0x01][..], "01"), (&[0x00, 0x80], "80"), (&[0xff, 0x01], "-FF"), (&[0x80], "-80"), (&[0x00], "00"), (&[0xff], "-01"), (&[0x01, 0x23, 0xab], "0123AB")] {
            assert_eq!(serial(raw), text, "{raw:02x?}");
        }
    }

    #[test]
    fn escapes_names_as_rfc_2253() {
        assert_eq!(escape_2253("d\"e;f<g>h"), "d\\\"e\\;f\\<g\\>h");
        assert_eq!(escape_2253("a, b+c"), "a\\, b\\+c");
        assert_eq!(escape_2253(" a#b "), "\\ a#b\\ ");
        assert_eq!(escape_2253("#c\\"), "\\#c\\\\");
        assert_eq!(escape_2253("\u{e9}\n"), "\\C3\\A9\\0A");
        assert_eq!(escape_2253(""), "");
    }

    #[test]
    fn matches_wildcard_names() {
        assert!(host_matches("example.com", "EXAMPLE.com"));
        assert!(host_matches("*.example.com", "foo.example.com"));
        assert!(!host_matches("*.example.com", "no.match.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(!host_matches("*.com", "example.com"));
        assert!(host_matches("f*o.example.com", "fo.example.com"));
        assert!(host_matches("f*o.example.com", "FOOO.example.com"));
        assert!(!host_matches("f*o.example.com", "bar.example.com"));
        assert!(!host_matches("**.example.com", "foo.example.com"));
        assert!(!host_matches("*.example.com", "localhost"));
    }

    #[test]
    fn sigalgs() {
        assert_eq!(sigalg(None), "");
        assert_eq!(sigalg(Some(SignatureScheme::RSA_PSS_SHA256)), "rsa_pss_rsae_sha256");
        assert_eq!(sigalg(Some(SignatureScheme::ED25519)), "ed25519");
        assert_eq!(sigalg(Some(SignatureScheme::Unknown(0x0102))), "0x0102");
        let asked = AnyClient(provider().signature_verification_algorithms, Vec::new()).supported_verify_schemes();
        assert_eq!(asked[..2], [SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384]);
        assert!(asked.iter().position(|s| *s == SignatureScheme::RSA_PSS_SHA256) < asked.iter().position(|s| *s == SignatureScheme::RSA_PSS_SHA512));
        signed(0, SignatureScheme::ED25519);
    }

    #[test]
    fn resumed_sessions_are_kept() {
        use rustls::server::StoresServerSessions;
        let kept = Kept(rustls::server::ServerSessionMemoryCache::new(4));
        assert!(kept.can_cache() && kept.put(b"id".to_vec(), b"session".to_vec()));
        for _ in 0..3 { assert_eq!(kept.take(b"id").as_deref(), Some(&b"session"[..])); }
        assert_eq!(kept.get(b"id").as_deref(), Some(&b"session"[..]));
        assert!(kept.take(b"other").is_none());
    }

    #[test]
    fn builtin_cache_holds_its_size() {
        use rustls::server::StoresServerSessions;
        let one = Builtin::new(1, Duration::from_secs(300));
        assert!(one.put(b"a".to_vec(), b"1".to_vec()) && one.put(b"b".to_vec(), b"2".to_vec()));
        assert!(one.get(b"a").is_none());
        assert_eq!(one.get(b"b").as_deref(), Some(&b"2"[..]));
        let two = Builtin::new(2, Duration::from_secs(300));
        for k in [&b"a"[..], b"b", b"a", b"c"] { two.put(k.to_vec(), k.to_vec()); }
        assert!(two.get(b"a").is_none() && two.get(b"b").is_some() && two.get(b"c").is_some());
        assert_eq!(two.take(b"b").as_deref(), Some(&b"b"[..]));
        two.put(b"d".to_vec(), Vec::new());
        assert!(two.get(b"c").is_some() && two.get(b"d").is_some());
        let unlimited = Builtin::new(0, Duration::from_secs(300));
        for i in 0..100u8 { unlimited.put(vec![i], Vec::new()); }
        assert!(unlimited.get(&[0]).is_some());
    }

    #[test]
    fn builtin_cache_drops_expired_sessions() {
        let cache = Builtin::new(0, Duration::from_secs(1));
        let start = Instant::now();
        let later = start + Duration::from_millis(1500);
        cache.put_at(b"old".to_vec(), b"1".to_vec(), start);
        cache.put_at(b"new".to_vec(), b"2".to_vec(), start + Duration::from_millis(1000));
        assert_eq!(cache.get_at(b"old", start + Duration::from_secs(1)).as_deref(), Some(&b"1"[..]));
        assert_eq!(cache.get_at(b"new", later).as_deref(), Some(&b"2"[..]));
        cache.put_at(b"gone".to_vec(), b"3".to_vec(), start);
        assert!(cache.take_at(b"gone", later).is_none());
        for i in 0..251u8 { cache.put_at(vec![i], Vec::new(), later); }
        assert!(cache.kept.lock().unwrap().0.contains_key(&b"old"[..]));
        cache.put_at(vec![251], Vec::new(), later);
        let kept = cache.kept.lock().unwrap();
        assert!(!kept.0.contains_key(&b"old"[..]) && kept.0.contains_key(&b"new"[..]));
        assert_eq!((kept.0.len(), kept.1.len()), (253, 253));
        drop(kept);
        cache.put_at(b"stale".to_vec(), Vec::new(), start);
        assert!(cache.get_at(b"stale", later).is_none());
        assert!(!cache.kept.lock().unwrap().0.contains_key(&b"stale"[..]));
    }

    #[test]
    fn verifies_names_and_loads_files() {
        let dir = dir();
        std::fs::write(dir.join("root.crt"), ROOT).unwrap();
        std::fs::write(dir.join("chain.crl"), format!("{ROOT_CRL}{INT_CRL}")).unwrap();
        let v = verify(Some(&dir.join("root.crt")), Some(&dir.join("chain.crl")), 2).unwrap();
        let name = |n: &str| ServerName::try_from(n.to_string()).unwrap();
        assert!(v.check(&der(END), &[der(INT)], &name("END")).is_ok());
        assert_eq!(v.check(&der(END), &[der(INT)], &name("int")).unwrap_err().to_string(), "unexpected error: upstream SSL certificate does not match \"int\"");
        assert!(v.check(&der(END), &[der(INT)], &name("127.0.0.1")).is_err());
        assert!(verify(None, Some(&dir.join("none")), 1).unwrap_err().starts_with("cannot load CRL \""));
        let none = dir.join("none").display().to_string();
        assert!(verify(Some(&dir.join("none")), None, 1).unwrap_err().ends_with(&format!("\": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory:calling fopen({none}, r) error:10000080:BIO routines::no such file)")));
        std::fs::write(dir.join("empty"), "").unwrap();
        std::fs::write(dir.join("broken"), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
        std::fs::write(dir.join("broken.crl"), "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n").unwrap();
        for file in ["empty", "broken", "chain.crl"] {
            assert_eq!(verify(Some(&dir.join(file)), None, 1).unwrap_err(), format!("cannot load certificate \"{}\": PEM_read_bio_X509_AUX() failed", dir.join(file).display()));
        }
        for file in ["empty", "root.crt"] {
            assert_eq!(verify(None, Some(&dir.join(file)), 1).unwrap_err(), format!("cannot load CRL \"{}\": PEM_read_bio_X509_CRL() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: X509 CRL)", dir.join(file).display()));
        }
        assert_eq!(verify(None, Some(&dir.join("broken.crl")), 1).unwrap_err(), format!("cannot load CRL \"{}\": PEM_read_bio_X509_CRL() failed", dir.join("broken.crl").display()));
        let at = |minor: &str, file: &str| twinx_engine::nginx_version::with(twinx_engine::nginx_version::NginxVersion::find(minor).ok(), || verify(None, Some(&dir.join(file)), 1).unwrap_err());
        let lookup = |file: &str| format!("X509_LOOKUP_load_file(\"{}\") failed", dir.join(file).display());
        assert_eq!(at("1.27", "empty"), format!("cannot load CRL \"{}\": PEM_read_bio_X509_CRL() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: X509 CRL)", dir.join("empty").display()));
        assert_eq!(at("1.26", "empty"), format!("{} (SSL: error:05800088:x509 certificate routines::no certificate or crl found)", lookup("empty")));
        assert_eq!(at("1.25", "empty"), format!("{} (SSL: error:05800088:x509 certificate routines::no certificate or crl found)", lookup("empty")));
        assert_eq!(at("1.24", "empty"), format!("{} (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)", lookup("empty")));
        assert_eq!(at("1.26", "broken.crl"), lookup("broken.crl"));
        assert!(verify(None, None, 1).unwrap().check(&der(END), &[der(INT)], &name("end")).is_err());
    }

    pub(crate) fn dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("twinx-tls-{}", std::process::id()));
        static WRITTEN: std::sync::Once = std::sync::Once::new();
        WRITTEN.call_once(|| {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("c.pem"), CERT).unwrap();
            std::fs::write(dir.join("k.pem"), KEY).unwrap();
        });
        dir
    }

    #[test]
    fn loads_certificates() {
        let dir = dir();
        assert_eq!(load(&dir.join("c.pem"), &dir.join("k.pem"), None, false).unwrap().0.len(), 1);
        let none = dir.join("none");
        assert_eq!(load(&none, &dir.join("k.pem"), None, false).unwrap_err(), format!("cannot load certificate \"{0}\": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory:calling fopen({0}, r) error:10000080:BIO routines::no such file)", none.display()));
        assert_eq!(load(&dir.join("c.pem"), &dir.join("c.pem"), None, false).unwrap_err(), format!("cannot load certificate key \"{}\"", dir.join("c.pem").display()));
        assert!(Passwords::read(&dir.join("none")).unwrap_err().starts_with("open() "));
        assert_eq!(Passwords::read(&dir).unwrap_err(), format!("read() \"{}\" failed (21: Is a directory)", dir.display()));
        assert_eq!(trusted(&dir.join("c.pem")).unwrap().len(), 1);
    }

    const ED_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIABI8p3dtZAQNO9IIpddv0KdrpTZgBtF07GcXXMRAqlr\n-----END PRIVATE KEY-----\n";
    const ED_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBMDCB46ADAgECAhQw6INwvSpRntD3tYuScAjkJthNEDAFBgMrZXAwDTELMAkG
A1UEAwwCZWQwIBcNMjYxMTIyMTE0MTE3WhgPMjEyNjEwMjkxMTQxMTdaMA0xCzAJ
BgNVBAMMAmVkMCowBQYDK2VwAyEAL8XKbEjgrlhEUcjM4UHN6toe66wfOnYQD/ra
ShFX2D6jUzBRMB0GA1UdDgQWBBRx0M5Y4lwOex/ffMorAD1tsQoe8TAfBgNVHSME
GDAWgBRx0M5Y4lwOex/ffMorAD1tsQoe8TAPBgNVHRMBAf8EBTADAQH/MAUGAytl
cANBAI+4pL55PDAZuSVQBnX+wbeY2bLsGvIt8cw+b8Ugbunb6nN+nFiEuOXlpGgT
4q04yOy8aX97GVjXKn4C5xldyA0=
-----END CERTIFICATE-----
";

    #[test]
    fn reads_keys_from_file_store_uris() {
        let read = |k: &str| stored(Path::new(k));
        assert_eq!(read("store:file:/d/a.key"), Path::new("/d/a.key"));
        assert_eq!(read("store:file:///d/a.key"), Path::new("/d/a.key"));
        assert_eq!(read("store:file://localhost/d/a.key"), Path::new("/d/a.key"));
        assert_eq!(read("store:/d/a.key"), Path::new("/d/a.key"));
        assert_eq!(read("/p/store:a.key"), Path::new("/p/store:a.key"));
    }

    #[test]
    fn resumes_sessions_under_the_name_the_client_sends() {
        let was = Arc::new(Mutex::new(None));
        let renamed = |name: Option<&str>| Renamed(Arc::new(()), name.map(str::to_string), was.clone());
        assert_eq!(renamed(Some("same")).rename(b"\x01\x01arest".to_vec()), Some(b"\x01\x04samerest".to_vec()));
        assert_eq!(was.lock().unwrap().take().as_deref(), Some("a"));
        assert_eq!(renamed(None).rename(b"\x01\x01arest".to_vec()), Some(b"\x00rest".to_vec()));
        assert_eq!(renamed(Some("b")).rename(b"\x00rest".to_vec()), Some(b"\x01\x01brest".to_vec()));
        assert_eq!(*was.lock().unwrap(), None);
        assert_eq!([b"\x02".to_vec(), b"\x01\x05a".to_vec(), Vec::new()].map(|v| renamed(None).rename(v)), [None, None, None]);
        let cas = |n: &[u8]| vec![DistinguishedName::from(n.to_vec())];
        assert_eq!(context(&[], &[], &cas(b"a")), context(&[], &[], &cas(b"a")));
        assert_ne!(context(&[], &[], &cas(b"a")), context(&[], &[], &cas(b"b")));
        let (one, two) = (Path::new("$one.crt"), Path::new("$two.crt"));
        assert_eq!(context(&[], &[one], &[]), context(&[], &[one], &[]));
        assert_ne!(context(&[], &[one], &[]), context(&[], &[two], &[]));
    }

    #[test]
    fn names_each_client_ca_once() {
        let dir = dir();
        std::fs::write(dir.join("dup.pem"), format!("{CERT}{CERT}")).unwrap();
        let names = ca_names(Some(&dir.join("dup.pem"))).unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].as_ref(), X509Certificate::from_der(&der(CERT)).unwrap().1.subject().as_raw());
        assert!(ca_names(None).unwrap().is_empty());
        assert!(ca_names(Some(&dir.join("none"))).is_err());
    }

    #[test]
    fn staples_the_response_of_a_file_or_fetched() {
        let dir = dir();
        std::fs::write(dir.join("resp.der"), b"response").unwrap();
        let key = certified(vec![der(CERT)], Key::Der(PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap())).unwrap();
        let stapling = |file: Option<&str>, responder: Option<&str>| Stapling { verify: false, responder: responder.map(str::to_string), file: file.map(|f| dir.join(f)) };
        let mut warnings = Vec::new();
        let filed = Staple::new(&key, &stapling(Some("resp.der"), None), &[], Path::new("c.crt"), &mut warnings, &Surroundings::default()).unwrap().unwrap();
        let fixed = Fixed(vec![key.clone()], vec![Some(filed)]);
        assert_eq!(fixed.choose(&[]).unwrap().ocsp.as_deref(), Some(&b"response"[..]));
        let answer = |content: usize| [&[0x30, 0x83][..], &(content as u32).to_be_bytes()[1..], &vec![0; content]].concat();
        for (content, added, stapled) in [(65522, 0, true), (65522, 1 << 20, true), (65523, 0, false)] {
            std::fs::write(dir.join("long.der"), [answer(content), vec![0; added]].concat()).unwrap();
            let long = Staple::new(&key, &stapling(Some("long.der"), None), &[], Path::new("c.crt"), &mut warnings, &Surroundings::default()).unwrap();
            assert_eq!(long.and_then(|s| s.key(&key).ocsp.clone()), stapled.then(|| answer(content)), "{content} {added}");
        }
        assert!(Staple::new(&key, &stapling(Some("none"), None), &[], Path::new("c.crt"), &mut warnings, &Surroundings::default()).unwrap_err().starts_with("BIO_new_file("));
        assert!(warnings.is_empty());
        assert!(Staple::new(&key, &stapling(None, Some("http://127.0.0.1:1/")), &[], Path::new("/p/c.crt"), &mut warnings, &Surroundings::default()).unwrap().is_none());
        assert_eq!(warnings, ["\"ssl_stapling\" ignored, issuer certificate not found for certificate \"/p/c.crt\""]);
        let fetched = Arc::new(Staple { source: Some(("http://127.0.0.1:1/".into(), Vec::new(), Vec::new(), Vec::new(), Vec::new())), named: true, verify: false, certificate: String::new(), around: Surroundings::default(), state: Mutex::new((None, 0, false)) });
        assert!(fetched.key(&key).ocsp.is_none());
        while fetched.state.lock().unwrap().2 { std::thread::yield_now(); }
        assert!(fetched.state.lock().unwrap().1 > chrono::Utc::now().timestamp());
    }

    #[test]
    fn gives_the_client_certificate_in_pem() {
        let session = Session { cert: Some(der(CERT)), ..Session::default() };
        assert_eq!(session.client_var("raw_cert"), CERT);
        let escaped = session.client_var("escaped_cert");
        assert!(escaped.starts_with("-----BEGIN%20CERTIFICATE-----%0AMIIBfzCCASWgAwIBAgIUL%2Fk6"));
        assert!(escaped.ends_with("wYWN%0A-----END%20CERTIFICATE-----%0A"));
        assert_eq!(pem(b"ab"), "-----BEGIN CERTIFICATE-----\nYWI=\n-----END CERTIFICATE-----\n");
        assert_eq!(Session::default().client_var("raw_cert"), "");
        assert_eq!(session.client_var("cert"), CERT.trim_end().replace('\n', "\n\t"));
    }

    #[test]
    fn presents_the_certificate_the_client_can_verify() {
        let key = |cert: &str, key: &str| certified(vec![der(cert)], Key::Der(PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap())).unwrap();
        let (ec, ed) = (key(CERT, KEY), key(ED_CERT, ED_KEY));
        let fixed = Fixed::new(vec![ed.clone(), key(CERT, KEY), ec.clone()]);
        assert_eq!(fixed.0.len(), 2);
        assert!(Arc::ptr_eq(&fixed.0[1], &ec));
        let chosen = |schemes: &[SignatureScheme]| fixed.choose(schemes).unwrap();
        assert!(Arc::ptr_eq(&chosen(&[SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ED25519]), &ec));
        assert!(Arc::ptr_eq(&chosen(&[SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519]), &ed));
        assert!(Arc::ptr_eq(&chosen(&[SignatureScheme::RSA_PSS_SHA256]), &ed));
        assert!(Fixed::new(Vec::new()).choose(&[SignatureScheme::ED25519]).is_none());
    }

    #[test]
    fn takes_only_the_signature_of_the_key_of_the_certificate() {
        use rustls::internal::msgs::codec::Codec;
        let algorithms = provider().signature_verification_algorithms;
        let (ec, ed) = (SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ED25519);
        let sign = |key: &str, scheme| {
            let key = provider().key_provider.load_private_key(PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap()).unwrap();
            key.choose_scheme(&[scheme]).unwrap().sign(b"message").unwrap()
        };
        let checked = |message: &[u8], cert: &str, scheme: SignatureScheme, signature: &[u8]| {
            let bytes = [&u16::from(scheme).to_be_bytes()[..], &(signature.len() as u16).to_be_bytes(), signature].concat();
            let signed = DigitallySignedStruct::read_bytes(&bytes).unwrap();
            [signature_tls12, signature_tls13].map(|verify| verify(message, &der(cert), &signed, &algorithms).is_ok())
        };
        for (cert, key, scheme, other, wrong) in [(CERT, KEY, ec, ED_CERT, ed), (ED_CERT, ED_KEY, ed, CERT, ec)] {
            let good = sign(key, scheme);
            let mut bad = good.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert_eq!(checked(b"message", cert, scheme, &good), [true; 2]);
            assert_eq!(checked(b"another", cert, scheme, &good), [false; 2]);
            assert_eq!(checked(b"message", cert, scheme, &bad), [false; 2]);
            assert_eq!(checked(b"message", cert, scheme, b""), [false; 2]);
            assert_eq!(checked(b"message", cert, wrong, &good), [false; 2]);
            assert_eq!(checked(b"message", other, scheme, &good), [false; 2]);
        }
    }

    #[test]
    fn takes_a_signing_key_as_it_takes_der() {
        let der_key = || Key::Der(PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap());
        let Key::Der(loaded) = der_key() else { unreachable!() };
        let signing = Key::Signing(provider().key_provider.load_private_key(loaded).unwrap());
        let mismatched = certified(vec![der(ED_CERT)], signing.copy()).unwrap_err();
        assert_eq!(mismatched, rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch));
        let shake = |key: Key| {
            let resolver = Arc::new(Fixed::new(vec![certified(vec![der(CERT)], key.copy()).unwrap()]));
            let verifier = Arc::new(AnyClient(provider().signature_verification_algorithms, Vec::new()));
            let server = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap().with_client_cert_verifier(verifier).with_cert_resolver(resolver);
            let client = authed(proxied(None, [true, true], None, None).unwrap(), vec![der(CERT)], key).unwrap();
            let mut c = rustls::ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
            let mut s = rustls::ServerConnection::new(Arc::new(server)).unwrap();
            for _ in 0..10 {
                let mut wire = Vec::new();
                while c.wants_write() { c.write_tls(&mut wire).unwrap(); }
                if !wire.is_empty() { s.read_tls(&mut &wire[..]).unwrap(); s.process_new_packets().unwrap(); }
                let mut wire = Vec::new();
                while s.wants_write() { s.write_tls(&mut wire).unwrap(); }
                if !wire.is_empty() { c.read_tls(&mut &wire[..]).unwrap(); c.process_new_packets().unwrap(); }
            }
            assert!(!c.is_handshaking() && !s.is_handshaking());
            (s.peer_certificates().map(<[_]>::to_vec), c.peer_certificates().map(<[_]>::to_vec), s.negotiated_cipher_suite(), c.protocol_version())
        };
        let by_der = shake(der_key());
        assert_eq!(by_der.0.as_deref(), Some(&[der(CERT)][..]));
        assert_eq!(shake(signing), by_der);
    }

    #[test]
    fn the_group_of_the_key_share_needs_no_second_client_hello() {
        let dir = dir();
        let files = [(&*dir.join("c.pem"), &*dir.join("k.pem"))];
        let options = Options { verify: false, sessions: Sessions::default(), compress: false, ciphers: None, protocols: [true, true], prefer: false, curves: None, crl: None, depth: 1, ocsp: None, ticket_keys: Vec::new(), stapling: None, client_ca: None, tls13: None, ktls: false };
        let tls = server((&files, None), None, &[], options).unwrap();
        let commanded = Commanded { groups: Some(vec![0x001d, 0x0017, 0x0018]), ..Commanded::default() };
        let client = client_suites((false, false, [false, true]), commanded, None, None).unwrap();
        let mut c = rustls::ClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(tls.config.clone()).unwrap();
        let mut wire = Vec::new();
        c.write_tls(&mut wire).unwrap();
        s.read_tls(&mut &wire[..]).unwrap();
        s.process_new_packets().unwrap();
        assert_eq!(s.handshake_kind(), Some(rustls::HandshakeKind::Full));
        assert_eq!(s.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519));
    }

    #[test]
    fn an_upstream_is_offered_an_x25519_key_share() {
        let suites = Commanded { suites: Some(crate::tls_names::SUITES.to_vec()), ..Commanded::default() };
        for commanded in [Commanded::default(), suites] {
            let client = client_suites((false, false, [true, true]), commanded, None, None).unwrap();
            let mut c = rustls::ClientConnection::new(client, "localhost".try_into().unwrap()).unwrap();
            let mut hello = Vec::new();
            c.write_tls(&mut hello).unwrap();
            let share = [0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
            assert!(hello.windows(share.len()).any(|w| w == share));
        }
    }

    #[test]
    fn loads_the_certificate_a_connection_names() {
        let dir = dir();
        let names = [(&*dir.join("$ssl_server_name"), &*dir.join("k.pem"))];
        let files = (&names[..], None);
        let options = Options { verify: false, sessions: Sessions::default(), compress: false, ciphers: None, protocols: [true, true], prefer: false, curves: None, crl: None, depth: 1, ocsp: None, ticket_keys: Vec::new(), stapling: None, client_ca: None, tls13: None, ktls: false };
        let tls = server(files, Some((Some(Arc::new(CertCache::new(4, 60, 10))), Path::new(""), &crate::vars::Names::default())), &[], options.clone()).unwrap();
        let addrs = ("127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap());
        assert!(matches!(tls.for_connection(addrs, "c.pem"), Some(Ok(_))));
        assert!(matches!(tls.for_connection(addrs, "none"), Some(Err(_))));
        assert!(server(files, None, &[], options.clone()).is_err());
        assert!(server(files, Some((Some(Arc::new(CertCache::new(4, 60, 10))), Path::new(""), &crate::vars::Names::default())), &[], Options { protocols: [false, false], ..options }).is_ok());
    }

    #[test]
    fn reads_trusted_certificates_without_their_trust_settings() {
        let cert = CertificateDer::pem_slice_iter(CERT.as_bytes()).next().unwrap().unwrap();
        let aux = [0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
        let trusted = pem(&[cert.as_ref(), &aux].concat()).replace("CERTIFICATE", "TRUSTED CERTIFICATE");
        let certs = certificates(format!("{KEY}{trusted}{CERT}").as_bytes()).unwrap();
        assert_eq!(certs, [cert.clone(), cert]);
        assert_eq!(certificates(b"-----BEGIN TRUSTED CERTIFICATE-----\nAAAA\n-----END TRUSTED CERTIFICATE-----\n"), None);
    }

    #[test]
    fn takes_files_loaded_before_while_their_time_and_inode_stay() {
        let path = dir().join(format!("kept-{}", std::process::id()));
        std::fs::write(&path, "a").unwrap();
        assert_eq!(read(&path, true).unwrap(), b"a");
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, "b").unwrap();
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(mtime).unwrap();
        new_configuration(true);
        assert_eq!((read(&path, true).unwrap(), read(&path, false).unwrap()), (b"a".to_vec(), b"b".to_vec()));
        new_configuration(false);
        assert_eq!(read(&path, true).unwrap(), b"b");
        std::fs::write(&path, "x").unwrap();
        assert_eq!(read(&path, true).unwrap(), b"b");
        new_configuration(true);
        let new = path.with_extension("new");
        std::fs::write(&new, "c").unwrap();
        std::fs::rename(&new, &path).unwrap();
        assert_eq!(read(&path, true).unwrap(), b"c");
    }

    #[test]
    fn a_scrypt_key_with_odd_numbers_is_refused() {
        let (_, good) = pkcs8::der::Document::from_pem("-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
            MIHjME4GCSqGSIb3DQEFDTBBMCAGCSsGAQQB2kcECzATBAgZpGEy+lJyBwIBEAIB\n\
            CAIBATAdBglghkgBZQMEASoEELkdySknU8HTRXS+jBpvaisEgZAVh97ZQTcYxdR8\n\
            3yDXMhSNZ72Ou+TY0G8iLiu3iIZLN6GaFGfIMONNiGjHNj6VnDbHBZTBIgh6AxYU\n\
            UL3Vsie7L1Fijb2ATIQ8EijTA5KSlOGLyP1iDUF/7I3No744U3sD9BPEcoKygNsg\n\
            6Xcpm1biSIPIyEHOUMg1X4V//v6bffvJdPa7UCzsQ1mYfI94bRk=\n\
            -----END ENCRYPTED PRIVATE KEY-----\n").unwrap();
        let at = good.as_bytes().windows(9).position(|w| w == [2, 1, 16, 2, 1, 8, 2, 1, 1]).unwrap();
        let dir = std::env::temp_dir().join(format!("twinx-scrypt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (key, passwords) = (dir.join("e.pem"), dir.join("passwords"));
        std::fs::write(&passwords, "secret\n").unwrap();
        let loaded = |n: u8, r: u8, p: u8| {
            let mut der = good.as_bytes().to_vec();
            der[at..at + 9].copy_from_slice(&[2, 1, n, 2, 1, r, 2, 1, p]);
            std::fs::write(&key, format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n", base64(&der).as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect::<Vec<_>>().join("\n"))).unwrap();
            private_key(&key, Some(&Passwords::read(&passwords).unwrap()), false).map(drop)
        };
        assert_eq!(loaded(16, 8, 1), Ok(()));
        for (n, r, p) in [(0, 8, 1), (3, 8, 1), (16, 0, 1), (16, 8, 0)] {
            assert_eq!(loaded(n, r, p), Err(format!("cannot load certificate key \"{}\": PEM_read_bio_PrivateKey() failed (SSL: error:030000AB:digital envelope routines::illegal scrypt parameters error:030000AB:digital envelope routines::illegal scrypt parameters)", key.display())));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypts_keys_with_the_password_that_works() {
        let dir = dir();
        let encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAjFTCshcGXqRQICCAAw\nDAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEE4Q9tYczPUHfCtbunvgXjcEgZCF\nZEkeGhOhIcDghmEGcasLrWUT9mM7JCtGch9N9XhIdxCtpRVi7y7BdDoJx3qbbuL/\ns13ZM5I8hD8DXSitMu7hbJGEg332YbZ/h8qknf0owJaNNWwj2t2tiOT4gR6Ei9C4\n6HZM+qGHgPRfZoSlQpEBrlAJmGaXPXcBu3LZ1K5KmJbzaz9kp+jdx9GbkrYbH8g=\n-----END ENCRYPTED PRIVATE KEY-----\n";
        std::fs::write(dir.join("e.pem"), encrypted).unwrap();
        std::fs::write(dir.join("passwords"), "wrong\nright\n").unwrap();
        std::fs::write(dir.join("wrong"), "wrong").unwrap();
        assert!(load(&dir.join("c.pem"), &dir.join("e.pem"), Some(&Passwords::read(&dir.join("passwords")).unwrap()), false).is_ok());
        assert!(load(&dir.join("c.pem"), &dir.join("e.pem"), Some(&Passwords::read(&dir.join("wrong")).unwrap()), false).is_err());
    }

    #[test]
    fn verifies_and_names_client_certificates() {
        let cert = CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap();
        assert_eq!(verified(&[], (&[], None, 1), None), "NONE");
        assert_eq!(verified(std::slice::from_ref(&cert), (std::slice::from_ref(&cert), None, 1), None), "SUCCESS");
        assert_eq!(verified(std::slice::from_ref(&cert), (&[], None, 1), None), "FAILED:self-signed certificate");
        assert_eq!(subject(&cert).as_deref(), Some("CN=localhost"));
    }

    #[test]
    fn the_name_tables_hold_what_rustls_offers() {
        use crate::tls_names::{GROUPS, SUITES, ciphers, ciphersuites, curves, tls13, usable};
        let ids = |all: &[rustls::SupportedCipherSuite]| all.iter().map(|s| u16::from(s.suite())).collect::<Vec<_>>();
        for all in [rustls::crypto::ring::ALL_CIPHER_SUITES, rustls::crypto::ring::DEFAULT_CIPHER_SUITES, provider().cipher_suites.as_slice(), suites(SUITES).as_slice()] { assert_eq!(ids(all), SUITES) }
        for suite in rustls::crypto::ring::ALL_CIPHER_SUITES {
            let (id, name) = (u16::from(suite.suite()), suite.suite().as_str().unwrap());
            assert_eq!(tls13(id), suite.tls13().is_some(), "{name}");
            if tls13(id) {
                assert_eq!(cipher(id), name.replace("TLS13_", "TLS_"));
                assert_eq!(ciphersuites(&cipher(id)), Ok(vec![id]));
            } else {
                let openssl = name.replace("TLS_", "").replace("_WITH_", "_").replace("AES_", "AES").replace("POLY1305_SHA256", "POLY1305").replace('_', "-");
                assert_eq!(cipher(id), openssl);
                assert_eq!(ciphers(&openssl).unwrap().into_iter().filter(|&id| !tls13(id)).collect::<Vec<_>>(), [id]);
            }
        }
        let names = |all: &[&dyn rustls::crypto::SupportedKxGroup]| all.iter().map(|g| (u16::from(g.name()), format!("{:?}", g.name()))).collect::<Vec<_>>();
        let known: Vec<_> = GROUPS.iter().map(|g| (g.0, g.1.to_string())).collect();
        let sorted = |mut all: Vec<(u16, String)>| { all.sort(); all };
        assert_eq!(sorted(names(rustls::crypto::ring::ALL_KX_GROUPS)), sorted(known.clone()));
        for all in [provider().kx_groups.as_slice(), groups(&curves("auto").unwrap()).as_slice()] { assert_eq!(names(all), known) }
        for protocols in [[false, false], [true, false], [false, true], [true, true]] {
            assert_eq!(client((true, true, protocols), None, None).map(drop), usable(protocols));
            for suite in SUITES.iter().filter(|&&id| protocols[usize::from(tls13(id))]) {
                let commanded = Commanded { suites: Some(vec![*suite]), groups: Some(vec![GROUPS[0].0]), ..Commanded::default() };
                assert!(client_suites((true, true, protocols), commanded, None, None).is_ok());
            }
        }
    }

    #[test]
    fn names_ciphers_and_certificates_as_openssl() {
        assert_eq!((cipher(0x1302), cipher(0xc030), cipher(0x00ff), cipher(0xabcd)), ("TLS_AES_256_GCM_SHA384".into(), "ECDHE-RSA-AES256-GCM-SHA384".into(), "TLS_EMPTY_RENEGOTIATION_INFO_SCSV".into(), "0xabcd".into()));
        let session = Session { cert: Some(der(END)), ..Session::default() };
        let vars = ["i_dn", "s_dn_legacy", "i_dn_legacy", "v_start", "v_end"].map(|v| session.client_var(v));
        assert_eq!(vars, ["CN=int", "/CN=end", "/CN=int", "Nov 22 09:45:34 2026 GMT", "Oct 29 09:45:34 2126 GMT"]);
        assert!(session.client_var("v_remain").parse::<u64>().unwrap() > 36000);
        assert_eq!(Session::default().client_var("i_dn"), "");
    }

    #[test]
    fn shared_ticket_keys_rotate_after_the_timeout() {
        let zone = crate::shm::zone("rotate", 32768).unwrap();
        let slot: SessionZone = Arc::new(std::sync::OnceLock::from(zone.clone()));
        let keys = Rotated::new(Some((slot.clone(), 10)), Vec::new()).unwrap();
        let first = keys.encrypt(b"a").unwrap();
        assert_eq!(&keys.encrypt(b"b").unwrap()[..16], &first[..16]);
        let other = Rotated::new(Some((slot, 10)), Vec::new()).unwrap();
        assert_eq!(other.decrypt(&first), Some(b"a".to_vec()));
        let fresh = || random_key().ok();
        let [current, ..] = zone.ticket_keys(now() + 5, now() + 15, fresh).unwrap();
        assert_eq!(&current[..16], &first[..16]);
        let [next, previous, _] = zone.ticket_keys(now() + 11, now() + 21, fresh).unwrap();
        assert_ne!(&next[..16], &first[..16]);
        assert_eq!((&previous[..16], keys.decrypt(&first)), (&first[..16], Some(b"a".to_vec())));
        let fixed = Rotated::new(None, Vec::new()).unwrap();
        assert_eq!(&fixed.encrypt(b"b").unwrap()[..16], &fixed.encrypt(b"a").unwrap()[..16]);
        assert_eq!(keys.decrypt(b"x"), None);
    }

    #[test]
    fn shared_sessions_expire_and_make_room() {
        let zone = crate::shm::zone("sessions", 4096).unwrap();
        assert!(zone.put(b"a", b"one", now() + 10) && zone.put(b"b", &[1; 300], now() + 10));
        assert_eq!((zone.get(b"a", now()), zone.get(b"b", now()).map(|v| v.len()), zone.get(b"a", now() + 11)), (Some(b"one".to_vec()), Some(300), None));
        assert!(zone.put(b"a", b"two", now() + 10));
        assert_eq!(zone.get(b"a", now()), Some(b"two".to_vec()));
        for i in 0..20u8 { assert!(zone.put(&[i], b"x", now() + 10)) }
        assert_eq!((zone.get(b"b", now()), zone.get(&[19], now())), (None, Some(b"x".to_vec())));
        assert!(!zone.put(b"c", &[0; 4096], now()));
    }

    #[test]
    fn ticket_keys_from_files_encrypt_with_the_first() {
        let dir = dir();
        let (short, long, bad) = (dir.join("t48.key"), dir.join("t80.key"), dir.join("t1.key"));
        std::fs::write(&short, [b'1'; 48]).unwrap();
        std::fs::write(&long, [b'2'; 80]).unwrap();
        std::fs::write(&bad, b"1").unwrap();
        let keys = Rotated::new(None, vec![TicketKey::load(&long).unwrap(), TicketKey::load(&short).unwrap()]).unwrap();
        let ticket = keys.encrypt(b"a").unwrap();
        assert_eq!((&ticket[..16], keys.decrypt(&ticket)), (&[b'2'; 16][..], Some(b"a".to_vec())));
        let other = Rotated::new(None, vec![TicketKey::load(&short).unwrap()]).unwrap();
        let theirs = other.encrypt(b"b").unwrap();
        assert_eq!((keys.decrypt(&theirs), other.decrypt(&ticket)), (Some(b"b".to_vec()), None));
        let mut forged = theirs.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!((keys.decrypt(&forged), keys.decrypt(&theirs[..20])), (None, None));
        assert!(TicketKey::load(&bad).unwrap_err().ends_with("must be 48 or 80 bytes"));
        assert!(TicketKey::load(&dir.join("none")).unwrap_err().starts_with("open() "));
        let empty_dir = dir.join("keys.d");
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::write(dir.join("empty"), b"").unwrap();
        for f in [empty_dir, dir.join("empty")] { assert!(TicketKey::load(&f).unwrap_err().ends_with("must be 48 or 80 bytes"), "{}", f.display()) }
    }

    #[test]
    fn sessions_last_for_the_timeout() {
        let timed = Timed((), 10, [0; 32]);
        let stamped = Timed::<()>::stamp(b"data");
        assert_eq!(timed.fresh(stamped.clone()), Some(b"data".to_vec()));
        let old = [(now() - 11).to_be_bytes().as_slice(), b"data"].concat();
        assert_eq!((timed.fresh(old), timed.fresh(b"short".to_vec())), (None, None));
        let tickets = Timed(Rotated::new(None, Vec::new()).unwrap(), 10, [0; 32]);
        use rustls::server::ProducesTickets;
        assert!(tickets.enabled() && tickets.lifetime() == 10);
        assert_eq!(tickets.decrypt(&tickets.encrypt(b"t").unwrap()), Some(b"t".to_vec()));
        let keyed = |context| Timed(Rotated { file: vec![TicketKey::raw(&[1; 48]).unwrap()], ..Rotated::new(None, Vec::new()).unwrap() }, 10, context);
        let (one, same, other) = (keyed([1; 32]), keyed([1; 32]), keyed([2; 32]));
        let ticket = one.encrypt(b"t").unwrap();
        assert_eq!((same.decrypt(&ticket), other.decrypt(&ticket)), (Some(b"t".to_vec()), None));
    }

    #[test]
    fn tls13_tickets_name_seven_days_at_most() {
        use rustls::server::ProducesTickets;
        let named = |timeout, session: &[u8]| {
            let tickets = Timed(Rotated::new(None, Vec::new()).unwrap(), timeout, [0; 32]);
            tickets.encrypt(session).unwrap();
            tickets.lifetime()
        };
        for session in [&[0, 3, 4, 19, 1][..], &[1, 2, 3, 3, 3, 4, 19, 1]] {
            assert_eq!((named(2592000, session), named(3600, session)), (604800, 3600));
        }
        for session in [&[0, 3, 3, 3, 4][..], &[1, 2, 3, 4, 3, 3, 192, 47]] {
            assert_eq!((named(2592000, session), named(3600, session)), (2592000, 3600));
        }
    }

    async fn listener() -> (tokio::net::TcpListener, SocketAddr) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        (l, addr)
    }

    #[test]
    fn rejects_handshakes_and_lends_the_default_certificate() {
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("http {{ server {{ listen {addr} ssl; server_name localhost; ssl_certificate c.pem; ssl_certificate_key k.pem; }} server {{ listen {addr}; server_name virtual1; }} server {{ listen {addr}; server_name virtual2; ssl_reject_handshake on; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            let accepted = crate::clock::spawn_local(async move {
                let mut names = Vec::new();
                for _ in 0..2 { names.push(accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.map(|a| a.1.server_name)); }
                names
            });
            let tls = client((false, true, [true, true]), None, None).unwrap();
            let ok = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("virtual1")), Duration::from_secs(5), &tls).await.unwrap();
            drop(ok);
            let refused = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("virtual2")), Duration::from_secs(5), &tls).await.err().unwrap();
            assert!(format!("{refused:?}").contains("UnrecognisedName"), "{refused:?}");
            assert_eq!(accepted.await.unwrap(), [Some("virtual1".to_string()), None]);
        });
    }

    #[test]
    fn a_chosen_server_may_reject_the_handshake() {
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let accepted = crate::clock::spawn_local(async move {
                let tcp = l.accept().await.unwrap().0;
                accept_choosing(tcp, Duration::from_secs(5), |_| {}, |name| { assert_eq!(name, Some("virtual")); Some(None::<(Arc<ServerConfig>, ())>) }).await.is_none()
            });
            let tls = client((false, true, [true, true]), None, None).unwrap();
            let refused = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("virtual")), Duration::from_secs(5), &tls).await.err().unwrap();
            assert!(format!("{refused:?}").contains("UnrecognisedName"), "{refused:?}");
            assert!(accepted.await.unwrap());
        });
    }

    fn old_hello(version: [u8; 2], ext: Option<&[u8]>) -> Vec<u8> {
        let mut body = [&version[..], &[7; 32], &[0], &[0, 2, 0, 0x2f], &[1, 0]].concat();
        if let Some(ext) = ext { body.extend_from_slice(&(ext.len() as u16).to_be_bytes()); body.extend_from_slice(ext); }
        let msg = [&[1, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat();
        [&[0x16, 3, 1][..], &(msg.len() as u16).to_be_bytes(), &msg].concat()
    }

    #[test]
    fn a_hello_of_tls_1_1_or_older_gets_a_protocol_version_alert() {
        assert_eq!(too_old(&old_hello([3, 2], None)), Some([0x15, 3, 2, 0, 2, 2, 70]));
        assert_eq!(too_old(&old_hello([3, 1], Some(&[0, 0x0d, 0, 0]))), Some([0x15, 3, 1, 0, 2, 2, 70]));
        assert_eq!(too_old(&old_hello([3, 3], None)), None);
        assert_eq!(too_old(&old_hello([3, 1], Some(&[0, 43, 0, 3, 2, 3, 4]))), None);
        let whole = old_hello([3, 2], None);
        assert_eq!(too_old(&whole[..whole.len() - 1]), None);
        assert_eq!(too_old(b"GET / HTTP/1.1\r\n"), None);
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let accepted = crate::clock::spawn_local(async move {
                let tcp = l.accept().await.unwrap().0;
                accept_choosing(tcp, Duration::from_secs(5), |_| {}, |_| -> Option<Option<(Arc<ServerConfig>, ())>> { panic!("no server is chosen for it") }).await.is_none()
            });
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(&old_hello([3, 2], None)).await.unwrap();
            let mut answer = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut tcp, &mut answer).await.unwrap();
            assert_eq!(answer, [0x15, 3, 2, 0, 2, 2, 70]);
            assert!(accepted.await.unwrap());
        });
    }

    #[test]
    fn a_chosen_handshake_gives_its_session_id_in_hex() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("stream {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_session_cache builtin; ssl_protocols TLSv1.2; return x; }} }}");
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
            let server = config.stream[0].tls.as_ref().unwrap().config.clone();
            let accepted = crate::clock::spawn_local(async move {
                let mut ids = Vec::new();
                for _ in 0..2 {
                    let (mut stream, (), id) = accept_choosing(l.accept().await.unwrap().0, Duration::from_secs(5), |_| {}, |_| Some(Some((server.clone(), ())))).await.unwrap();
                    stream.write_all(b"x").await.unwrap();
                    stream.shutdown().await.unwrap();
                    ids.push(id);
                }
                ids
            });
            let tls = client((true, true, [true, true]), None, None).unwrap();
            for _ in 0..2 {
                let mut c = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("localhost")), Duration::from_secs(5), &tls).await.unwrap();
                let mut all = Vec::new();
                c.read_to_end(&mut all).await.ok();
            }
            let ids = accepted.await.unwrap();
            assert_eq!(ids[0], "");
            assert!(ids[1].len() == 64 && ids[1].bytes().all(|b| b.is_ascii_hexdigit()), "{ids:?}");
        });
    }

    #[test]
    fn http_with_ktls_passes_data_both_ways_in_kernel_or_userspace_tls() {
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            for protocols in ["TLSv1.2", "TLSv1.3"] {
                let (l, addr) = listener().await;
                let text = format!("http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols {protocols}; ssl_conf_command Options KTLS; }} }}");
                let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
                let accepted = crate::clock::spawn_local(async move { accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap() });
                let tls = client((true, false, [true, true]), None, None).unwrap();
                let mut client = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("localhost")), Duration::from_secs(5), &tls).await.unwrap();
                assert!(crate::stream::write_all(&mut client, b"ping", None).await);
                let (mut server, session) = accepted.await.unwrap();
                assert_eq!(session.protocol, protocols);
                assert!(matches!(server, Stream::Server(..) | Stream::Ktls(_)), "{protocols}");
                let mut buf = [0u8; 4];
                server.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping", "{protocols}");
                assert!(crate::stream::write_all(&mut server, b"pong", None).await);
                client.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"pong", "{protocols}");
            }
        });
    }

    #[test]
    fn passes_data_both_ways_until_closed() {
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_verify_client optional_no_ca; ssl_trusted_certificate c.pem; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            assert_eq!(config.servers[0].ssl, [addr]);
            let accepted = crate::clock::spawn_local(async move { accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap() });
            let c = dir.join("c.pem");
            let tls = client((false, true, [true, true]), Some((&c, &dir.join("k.pem"), None)), None).unwrap();
            let mut client = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("localhost")), Duration::from_secs(5), &tls).await.unwrap();
            let (mut server, session) = accepted.await.unwrap();
            assert!(matches!(server, Stream::Server(..)) && matches!(client, Stream::Client(_)));
            assert_eq!((session.id.len(), session.cipher.as_str(), session.cert.as_ref()), (64, "TLS_AES_256_GCM_SHA384", Some(&der(CERT))));
            assert!(session.ciphers.starts_with("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:"), "{}", session.ciphers);
            let session = Session { id: String::new(), cipher: String::new(), ciphers: String::new(), cert: None, ..session };
            assert_eq!(session, Session { protocol: "TLSv1.3".into(), server_name: "localhost".into(), reused: false, verify: "SUCCESS".into(), subject: Some("CN=localhost".into()), curve: "X25519".into(), curves: "X25519:prime256v1:secp384r1".into(), sigalg: "ecdsa_secp256r1_sha256".into(), client_sigalg: "ecdsa_secp256r1_sha256".into(), ..Session::default() });
            let mut buf = [0u8; 4];
            assert!(crate::stream::write_all(&mut client, b"ping", None).await);
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            assert!(crate::stream::write_all(&mut server, b"pong", None).await);
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            server.shutdown().await.unwrap();
            assert_eq!(client.read(&mut buf).await.unwrap(), 0);
            drop(client);
            assert_eq!(crate::stream::read_into(&mut server, &mut Vec::new(), None).await, 0);
        });
    }

    fn records_of(room: (usize, usize, usize), data: &[u8]) -> Vec<Vec<u8>> {
        data.chunks(room.1).map(|d| {
            let mut record = Vec::with_capacity(room.0 + d.len() + room.2);
            record.resize(room.0, 0);
            record.extend_from_slice(d);
            record
        }).collect()
    }

    pub(crate) fn joined(suite: rustls::SupportedCipherSuite, version: &'static rustls::SupportedProtocolVersion) -> (rustls::ServerConnection, rustls::ClientConnection) {
        let given = Arc::new(CryptoProvider { cipher_suites: vec![suite], ..(*provider()).clone() });
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
        let cert = rustls::pki_types::CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(given.clone()).with_protocol_versions(&[version]).unwrap().with_no_client_auth().with_single_cert(vec![cert], key).unwrap();
        let (mut server, mut client) = (rustls::ServerConnection::new(Arc::new(server)).unwrap(), rustls::ClientConnection::new(client_suites((false, false, [true, true]), Commanded { suites: Some(vec![u16::from(suite.suite())]), ..Commanded::default() }, None, None).unwrap(), ServerName::try_from("localhost").unwrap()).unwrap());
        assert!(server.in_place(1).is_none() && !server.write_in_place(records_of((5, 16384, 17), b"early")));
        while server.is_handshaking() || client.is_handshaking() {
            over(&mut client, &mut server);
            assert!(!server.is_handshaking() || server.in_place(1).is_none());
            over(&mut server, &mut client);
        }
        (server, client)
    }

    pub(crate) fn over<A, B>(from: &mut rustls::ConnectionCommon<A>, to: &mut rustls::ConnectionCommon<B>) -> (Vec<(u8, usize)>, Vec<u8>) where B: rustls::SideData {
        let (mut wire, mut plain) = (Vec::new(), Vec::new());
        while from.wants_write() { from.write_tls(&mut wire).unwrap(); }
        let (mut rest, mut records) = (&wire[..], Vec::new());
        while !rest.is_empty() {
            let len = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            records.push((rest[0], len));
            rest = &rest[len..];
        }
        let mut rest = &wire[..];
        while !rest.is_empty() {
            to.read_tls(&mut rest).unwrap();
            let waits = to.process_new_packets().unwrap().plaintext_bytes_to_read();
            let begun = plain.len();
            plain.resize(begun + waits, 0);
            std::io::Read::read_exact(&mut to.reader(), &mut plain[begun..]).unwrap();
        }
        (records, plain)
    }

    #[test]
    fn records_encrypted_in_place_are_those_of_the_usual_way() {
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        for suite in provider().cipher_suites.iter().filter(|s| s.tls13().is_some()) {
            let ((mut a, mut to_a), (mut b, mut to_b)) = (joined(*suite, &rustls::version::TLS13), joined(*suite, &rustls::version::TLS13));
            for len in [1, 16_383, 16_384, 16_385, 32_768, 40_000] {
                let room = a.in_place(len).unwrap();
                assert!(a.write_in_place(records_of(room, &data[..len])));
                std::io::Write::write_all(&mut b.writer(), &data[..len]).unwrap();
                let got = over(&mut a, &mut to_a);
                assert_eq!(got.1, data[..len]);
                assert_eq!(got, over(&mut b, &mut to_b));
            }
            a.refresh_traffic_keys().unwrap();
            std::io::Write::write_all(&mut a.writer(), b"before").unwrap();
            let room = a.in_place(5).unwrap();
            assert!(a.write_in_place(records_of(room, b"after")));
            to_a.refresh_traffic_keys().unwrap();
            over(&mut to_a, &mut a);
            let room = a.in_place(5).unwrap();
            assert!(a.write_in_place(records_of(room, b"again")));
            std::io::Write::write_all(&mut a.writer(), b"last").unwrap();
            assert_eq!(over(&mut a, &mut to_a).1, b"beforeafteragainlast");
        }
    }

    #[test]
    fn records_that_cannot_be_encrypted_in_place_are_refused_whole() {
        for suite in &provider().cipher_suites {
            let tls13 = suite.tls13().is_some();
            if !tls13 && !format!("{:?}", suite.suite()).contains("_ECDSA_") { continue }
            let (mut server, mut client) = joined(*suite, if tls13 { &rustls::version::TLS13 } else { &rustls::version::TLS12 });
            over(&mut server, &mut client);
            assert_eq!(server.in_place(1).is_some(), tls13);
            let room = (5, 16384, 17);
            let good = || records_of(room, b"good").remove(0);
            let mut tight = good();
            tight.shrink_to_fit();
            for bad in [tight, vec![0; 5], Vec::new(), records_of((5, 16385, 17), &[0; 16385]).remove(0)] { assert!(!server.write_in_place(vec![good(), bad])); }
            server.set_buffer_limit(Some(7));
            assert!(server.in_place(8).is_none() && !server.write_in_place(vec![good(), good()]));
            assert!(!server.wants_write());
            assert_eq!(server.write_in_place(vec![good()]), tls13);
            server.set_buffer_limit(None);
            std::io::Write::write_all(&mut server.writer(), b"x").unwrap();
            assert_eq!(over(&mut server, &mut client).1, if tls13 { &b"goodx"[..] } else { b"x" });
        }
    }

    #[test]
    fn records_in_place_count_for_the_limit_of_a_key_and_bring_its_update() {
        let Some(suite) = provider().cipher_suites.iter().find_map(|s| s.tls13()) else { panic!() };
        let limited: &'static rustls::Tls13CipherSuite = Box::leak(Box::new(rustls::Tls13CipherSuite { common: rustls::crypto::CipherSuiteCommon { suite: suite.common.suite, hash_provider: suite.common.hash_provider, confidentiality_limit: 8 }, hkdf_provider: suite.hkdf_provider, aead_alg: suite.aead_alg, quic: suite.quic }));
        let (mut server, mut client) = joined(rustls::SupportedCipherSuite::Tls13(limited), &rustls::version::TLS13);
        over(&mut server, &mut client);
        let (mut updates, mut since) = (0, 0);
        for n in 0..40u8 {
            let data = [n; 3];
            if n % 5 == 4 { std::io::Write::write_all(&mut server.writer(), &data).unwrap(); } else { assert!(server.write_in_place(records_of((5, 1, 17), &data))); }
            let (records, got) = over(&mut server, &mut client);
            assert_eq!(got, data);
            let sent = if n % 5 == 4 { 1 } else { 3 };
            since += sent;
            if records.len() > sent { (updates, since) = (updates + 1, sent); }
            assert!(records.len() <= sent + 1 && since < 8, "{n} {records:?}");
        }
        assert!(updates > 10, "{updates}");
        assert!(!server.write_in_place(records_of((5, 1, 17), &[0; 8])));
        std::io::Write::write_all(&mut server.writer(), b"usual").unwrap();
        assert_eq!(over(&mut server, &mut client).1, b"usual");
    }

    #[test]
    fn takes_what_one_pass_gathers_for_one_write() {
        let dir = dir();
        crate::stream::block_on(async {
            for h2 in [false, true] {
                let (mut server, _client) = late_pair(&dir, "TLSv1.3", "", (h2, false)).await;
                let Stream::Server(s, _) = &mut server else { panic!() };
                let conn = s.get_mut().1;
                assert!(!conn.wants_write());
                let pass = vec![b'x'; 2 * crate::h2::WAITING + 16 * 9 + 1000];
                assert_eq!(std::io::Write::write(&mut conn.writer(), &pass).unwrap(), pass.len());
                let mut sizes = Vec::new();
                struct Once<'a>(&'a mut Vec<usize>);
                impl std::io::Write for Once<'_> {
                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.0.push(buf.len()); Ok(buf.len()) }
                    fn write_vectored(&mut self, bufs: &[std::io::IoSlice]) -> std::io::Result<usize> { self.0.extend(bufs.iter().map(|b| b.len())); Ok(bufs.iter().map(|b| b.len()).sum()) }
                    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
                }
                conn.write_tls(&mut Once(&mut sizes)).unwrap();
                assert!(!conn.wants_write());
                assert_eq!(sizes, [vec![16384 + 22; 8], vec![16 * 9 + 1000 + 22]].concat());
                assert_eq!(std::io::Write::write(&mut conn.writer(), &vec![b'x'; 1 << 20]).unwrap(), ONE_WRITE);
            }
        });
    }

    #[test]
    fn writes_at_most_ssl_buffer_size_bytes_per_record() {
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("events {{ }} http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_buffer_size 1; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&text, Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            let accepted = crate::clock::spawn_local(async move { accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap().0 });
            let tls = client((false, true, [true, true]), None, None).unwrap();
            let mut client = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("localhost")), Duration::from_secs(5), &tls).await.unwrap();
            let mut server = accepted.await.unwrap();
            assert!(matches!(server, Stream::Server(_, Some(1))));
            assert!(!tokio::io::AsyncWrite::is_write_vectored(&server));
            assert_eq!(server.write(b"pong").await.unwrap(), 1);
            assert_eq!(server.write_vectored(&[std::io::IoSlice::new(b""), std::io::IoSlice::new(b"ong")]).await.unwrap(), 1);
            assert!(crate::stream::write_all(&mut server, b"ng", None).await);
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
        });
    }

    #[test]
    fn splits_only_application_data_at_ssl_buffer_size() {
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("events {{ }} http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_buffer_size 64; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&text, Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            let served = crate::clock::spawn_local(async move {
                let mut server = accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap().0;
                assert!(crate::stream::write_all(&mut server, &[b'x'; 1000], None).await);
                server.shutdown().await.unwrap();
            });
            let tls = client((false, true, [true, true]), None, None).unwrap();
            let mut conn = rustls::ClientConnection::new(tls, "localhost".try_into().unwrap()).unwrap();
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            let (mut wire, mut handshake, mut data, mut plain) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            loop {
                while conn.wants_write() {
                    let mut out = Vec::new();
                    conn.write_tls(&mut out).unwrap();
                    tcp.write_all(&out).await.unwrap();
                }
                let mut buf = vec![0u8; 65536];
                let n = tcp.read(&mut buf).await.unwrap();
                if n == 0 { break }
                wire.extend_from_slice(&buf[..n]);
                while let Some(size) = wire.get(3..5).map(|n| 5 + u16::from_be_bytes([n[0], n[1]]) as usize).filter(|size| wire.len() >= *size) {
                    let record: Vec<u8> = wire.drain(..size).collect();
                    if conn.is_handshaking() { handshake.push(record.len() - 5) }
                    conn.read_tls(&mut &record[..]).unwrap();
                    conn.process_new_packets().unwrap();
                    let had = plain.len();
                    let _ = std::io::Read::read_to_end(&mut conn.reader(), &mut plain);
                    if plain.len() > had { data.push(plain.len() - had) }
                }
            }
            served.await.unwrap();
            assert_eq!(plain, vec![b'x'; 1000]);
            assert!(handshake.iter().any(|n| *n > 64 + 17), "{handshake:?}");
            let mut expected = vec![64; 15];
            expected.push(40);
            assert_eq!(data, expected);
        });
    }

    #[test]
    fn verifies_the_client_of_an_accepted_stream() {
        let dir = dir();
        crate::stream::block_on(async {
            let (c, k) = (dir.join("c.pem"), dir.join("k.pem"));
            let options = Options { verify: true, sessions: Sessions::default(), compress: false, ciphers: None, protocols: [true, true], prefer: false, curves: None, crl: None, depth: 1, ocsp: None, ticket_keys: Vec::new(), stapling: None, client_ca: None, tls13: None, ktls: false };
            let tls = Arc::new(server((&[(&c, &k)], None), None, &[&c], options).unwrap());
            for signed in [true, false] {
                let (l, addr) = listener().await;
                let fixed = tls.clone();
                let accepted = crate::clock::spawn_local(async move { accept_fixed(l.accept().await.unwrap().0, &fixed, Duration::from_secs(5)).await.unwrap().0 });
                let config = client((false, true, [true, true]), signed.then_some((&c, &k, None)), None).unwrap();
                let _client = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some("localhost")), Duration::from_secs(5), &config).await.unwrap();
                let stream = accepted.await.unwrap();
                assert_eq!(client_verify(&stream, &tls, None, (&[], 0)).await, if signed { "SUCCESS" } else { "NONE" });
            }
            let (l, addr) = listener().await;
            let _plain = TcpStream::connect(addr).await.unwrap();
            assert_eq!(client_verify(&Stream::Tcp(l.accept().await.unwrap().0), &tls, None, (&[], 0)).await, "NONE");
        });
    }

    #[test]
    fn offers_h2_only_where_the_server_speaks_it() {
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("http {{ server {{ listen {addr} ssl; server_name localhost; ssl_certificate c.pem; ssl_certificate_key k.pem; http2 on; }} server {{ listen {addr}; server_name plain; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            let accepted = crate::clock::spawn_local(async move {
                let mut alpn = Vec::new();
                for _ in 0..2 { alpn.push(accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap().1.alpn); }
                alpn
            });
            let mut tls = (*client((false, true, [true, true]), None, None).unwrap()).clone();
            tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let tls = Arc::new(tls);
            for name in ["localhost", "plain"] {
                drop(connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), Some(name)), Duration::from_secs(5), &tls).await.unwrap());
            }
            assert_eq!(accepted.await.unwrap(), ["h2", "http/1.1"]);
        });
    }

    #[test]
    fn a_client_offers_the_protocols_of_proxy_ssl_protocols() {
        assert!(client((true, false, [false, false]), None, None).is_err());
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("http {{ server {{ listen {addr} ssl; server_name localhost; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols TLSv1.3; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            crate::clock::spawn_local(async move { loop { let s = l.accept().await.unwrap().0; drop(accept(s, &config, addr, (addr, 0), Duration::from_secs(5)).await) } });
            let connected = |protocols| async move { connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &client((true, false, protocols), None, None).unwrap()).await.is_ok() };
            assert!(connected([false, true]).await);
            assert!(connected([true, true]).await);
            assert!(!connected([true, false]).await);
        });
    }

    #[test]
    fn a_client_for_http2_offers_h2_alone() {
        let base = client((true, false, [true, true]), None, None).unwrap();
        assert!(base.alpn_protocols.is_empty());
        assert_eq!(h2(&base).alpn_protocols, [b"h2".to_vec()]);
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("http {{ server {{ listen {addr} ssl; server_name localhost; ssl_certificate c.pem; ssl_certificate_key k.pem; http2 on; }} }}");
            let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
            let accepted = crate::clock::spawn_local(async move { accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap().1.alpn });
            drop(connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &h2(&base)).await.unwrap());
            assert_eq!(accepted.await.unwrap(), "h2");
        });
    }

    #[test]
    fn a_mail_server_takes_only_its_own_protocol_in_alpn() {
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("mail {{ auth_http 127.0.0.1:1; server {{ listen {addr} ssl; protocol imap; ssl_certificate c.pem; ssl_certificate_key k.pem; }} }}");
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
            let tls = config.mail[0].tls.clone().unwrap();
            let accepted = crate::clock::spawn_local(async move {
                let mut done = Vec::new();
                for _ in 0..2 { done.push(accept_fixed(l.accept().await.unwrap().0, &tls, Duration::from_secs(5)).await.is_some()) }
                done
            });
            for (offered, ok) in [(&b"imap"[..], true), (b"unknown", false)] {
                let mut c = (*client((true, false, [true, true]), None, None).unwrap()).clone();
                c.alpn_protocols = vec![offered.to_vec()];
                assert_eq!(connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &Arc::new(c)).await.is_ok(), ok);
            }
            assert_eq!(accepted.await.unwrap(), [true, false]);
        });
    }

    #[test]
    fn a_mail_server_takes_its_protocols_and_conf_commands() {
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("mail {{ auth_http 127.0.0.1:1; server {{ listen {addr} ssl; protocol imap; ssl_protocols TLSv1.2; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_conf_command Certificate c.pem; ssl_conf_command PrivateKey k.pem; }} }}");
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
            let tls = config.mail[0].tls.clone().unwrap();
            let accepted = crate::clock::spawn_local(async move { accept_fixed(l.accept().await.unwrap().0, &tls, Duration::from_secs(5)).await.unwrap().1.protocol });
            drop(connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &client((true, false, [true, true]), None, None).unwrap()).await.unwrap());
            assert_eq!(accepted.await.unwrap(), "TLSv1.2");
        });
    }

    #[test]
    fn a_mail_server_resumes_sessions_from_its_cache() {
        let dir = dir();
        crate::stream::block_on(async {
            for (cache, resumed) in [("builtin", true), ("off", false)] {
                let (l, addr) = listener().await;
                let text = format!("mail {{ auth_http 127.0.0.1:1; server {{ listen {addr} ssl; protocol imap; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_session_tickets off; ssl_session_cache {cache}; }} }}");
                let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
                let tls = config.mail[0].tls.clone().unwrap();
                let accepted = crate::clock::spawn_local(async move {
                    let mut reused = Vec::new();
                    for _ in 0..2 {
                        let (mut stream, session) = accept_fixed(l.accept().await.unwrap().0, &tls, Duration::from_secs(5)).await.unwrap();
                        stream.write_all(b"* OK\r\n").await.unwrap();
                        reused.push(session.reused);
                    }
                    reused
                });
                let c = client((true, false, [true, true]), None, None).unwrap();
                for _ in 0..2 {
                    let mut stream = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &c).await.unwrap();
                    let mut buf = [0u8; 8];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await.unwrap();
                }
                assert_eq!(accepted.await.unwrap(), [false, resumed]);
            }
        });
    }

    #[test]
    fn a_handshake_that_does_not_end_in_time_times_out() {
        crate::stream::block_on(async {
            let (_l, addr) = listener().await;
            let e = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_millis(100), &client((true, false, [true, true]), None, None).unwrap()).await.unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
        });
    }

    #[test]
    fn a_failed_handshake_gives_no_connection() {
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let peer = crate::clock::spawn_local(async move { let mut s = l.accept().await.unwrap().0; s.write_all(b"HTTP/1.0 400\r\n\r\n").await.unwrap(); });
            assert!(connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &client((true, false, [true, true]), None, None).unwrap()).await.is_err());
            peer.await.unwrap();
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", "http { server { } }"), Path::new("t"), &crate::disk::Disk).unwrap(), &dir()).unwrap();
            let (l, addr) = listener().await;
            let mut other = TcpStream::connect(addr).await.unwrap();
            other.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
            assert!(accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.is_none());
            drop(TcpStream::connect(addr).await.unwrap());
            assert!(accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.is_none());
        });
    }

    #[test]
    fn tells_plain_connections_by_their_first_byte() {
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let mut open = Vec::new();
            for (first, expected) in [(&b"GET"[..], Some(true)), (&[0x16, 3, 1][..], Some(false)), (&[0x80][..], Some(false)), (&[][..], Some(false))] {
                let mut other = TcpStream::connect(addr).await.unwrap();
                other.write_all(first).await.unwrap();
                if first.is_empty() { drop(other) } else { open.push(other) }
                assert_eq!(plain(&l.accept().await.unwrap().0).await.ok(), expected);
            }
        });
    }

    #[test]
    fn keeps_what_it_loaded_as_nginx_does() {
        let dir = dir();
        let (a, b, none) = (dir.join("c.pem"), dir.join("k.pem"), dir.join("none"));
        let (cache, loads) = (CertCache::new(2, 60, 10), std::cell::Cell::new(0));
        let loads = &loads;
        let load = |uncached: bool| move || { loads.set(loads.get() + 1); Ok((Object { chain: Vec::new(), key: None }, uncached)) };
        let (kept, uncached) = (load(false), load(true));
        let fetch = |key, path: &Path, invalidate| { cache.fetch(key, path, invalidate, &kept).unwrap(); loads.get() };
        assert_eq!((fetch(false, &a, false), fetch(false, &a, false)), (1, 1));
        assert_eq!((fetch(true, &a, false), fetch(false, &b, false), fetch(false, &a, false)), (2, 3, 4));
        assert_eq!(fetch(false, &a, true), 5);
        cache.nodes.lock().unwrap().last_mut().unwrap().created = 0;
        assert_eq!(fetch(false, &a, false), 5);
        (cache.nodes.lock().unwrap().last_mut().unwrap().created, cache.nodes.lock().unwrap().last_mut().unwrap().file) = (0, (0, 0));
        assert_eq!(fetch(false, &a, false), 6);
        for _ in 0..2 { cache.fetch(false, &none, false, &uncached).unwrap(); }
        assert_eq!(loads.get(), 8);
        assert!(cache.fetch(false, &a, true, &|| Err("failed".into())).is_err());
        assert_eq!(cache.nodes.lock().unwrap().len(), 1);
        cache.nodes.lock().unwrap()[0].accessed = 0;
        fetch(true, &b, false);
        assert_eq!(cache.nodes.lock().unwrap().len(), 1);
    }

    #[test]
    fn data_for_a_connection_is_loaded_and_never_shown() {
        let (base, cache) = (client((true, false, [true, true]), None, None).unwrap(), CertCache::new(4, 60, 10));
        let given = |text: &str| certificate_path(Path::new("/p"), &format!("data:{text}"));
        let (cert, key) = (given(CERT), given(KEY));
        let load = |cert: &Path, key: &Path| client_cert(&base, (cert, key, None), Some(&cache)).map(drop);
        assert_eq!(load(&cert, &key), Ok(()));
        assert!(cache.nodes.lock().unwrap().is_empty());
        let other = given("-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwQWPnC2Jx/3u3hdA\njGUmqcD72PuhGmag3j4c7dVV64OhRANCAATANLzVnsMiRvhgpGBwTwrnsEsESgL3\nwQJBCIlLunPAFCk9taxLVaqjkHBX5E7184ZLnPSc8ZVLhpB/saEm9hMD\n-----END PRIVATE KEY-----\n");
        assert!(load(&cert, &other).unwrap_err().starts_with("SSL_use_PrivateKey(\"data:\") failed ("));
        assert_eq!(load(&cert, &given("broken")), Err("cannot load certificate key \"data:\"".into()));
        assert_eq!(load(&given("broken"), &key), Err("cannot load certificate \"data:\"".into()));
    }

    #[test]
    fn loads_the_certificate_for_a_connection() {
        let dir = dir();
        std::fs::write(dir.join("other.pem"), "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwQWPnC2Jx/3u3hdA\njGUmqcD72PuhGmag3j4c7dVV64OhRANCAATANLzVnsMiRvhgpGBwTwrnsEsESgL3\nwQJBCIlLunPAFCk9taxLVaqjkHBX5E7184ZLnPSc8ZVLhpB/saEm9hMD\n-----END PRIVATE KEY-----\n").unwrap();
        let (base, cache) = (client((true, false, [true, true]), None, None).unwrap(), CertCache::new(4, 60, 10));
        let (cert, key, other) = (dir.join("c.pem"), dir.join("k.pem"), dir.join("other.pem"));
        assert!(client_cert(&base, (&cert, &key, None), Some(&cache)).is_ok());
        assert!(client_cert(&base, (&cert, &key, None), None).is_ok());
        assert!(client_cert(&base, (&cert, &other, None), Some(&cache)).unwrap_err().starts_with("SSL_use_PrivateKey("));
        assert!(client_cert(&base, (&dir.join("none"), &key, None), None).is_err());
    }

    #[test]
    fn a_directory_as_a_certificate_dhparam_or_crl_is_refused_as_a_file_without_pem() {
        use twinx_engine::nginx_version::{with, NginxVersion};
        let dir = std::env::temp_dir();
        let d = dir.display();
        let old = "error:0909006C:PEM routines:get_name:no start line";
        let new = "error:0480006C:PEM routines::no start line";
        let lookup = |e: &str| format!("X509_LOOKUP_load_file(\"{d}\") failed (SSL: {e}:no certificate or crl found)");
        for (minor, line, crl) in [
            ("1.18", old, lookup("error:0B084088:x509 certificate routines:X509_load_cert_crl_file")),
            ("1.25", new, lookup("error:05800088:x509 certificate routines:")),
            ("1.31", new, format!("cannot load CRL \"{d}\": PEM_read_bio_X509_CRL() failed (SSL: {new}:Expecting: X509 CRL)")),
        ] {
            with(Some(NginxVersion::find(minor).unwrap()), || {
                assert_eq!(chain(&dir, false).unwrap_err(), format!("cannot load certificate \"{d}\": PEM_read_bio_X509_AUX() failed (SSL: {line}:Expecting: TRUSTED CERTIFICATE)"), "{minor}");
                assert_eq!(dhparam(&dir).unwrap_err(), format!("PEM_read_bio_DHparams(\"{d}\") failed (SSL: {line}:Expecting: DH PARAMETERS)"), "{minor}");
                assert_eq!(crls(&dir).unwrap_err(), crl, "{minor}");
            });
        }
    }

    #[test]
    fn dhparam_refused_as_openssl_refuses() {
        let der = |lens: &[usize]| {
            let len = |n: usize| if n < 0x80 { vec![n as u8] } else if n < 0x100 { vec![0x81, n as u8] } else { vec![0x82, (n >> 8) as u8, n as u8] };
            let body: Vec<u8> = lens.iter().flat_map(|&bits| {
                let mut int = vec![0u8; bits.div_ceil(8)];
                int[0] = 1 << ((bits - 1) % 8);
                if int[0] & 0x80 != 0 { int.insert(0, 0); }
                [vec![2], len(int.len()), int].concat()
            }).collect();
            [vec![0x30], len(body.len()), body].concat()
        };
        let pem = |label: &str, der: &[u8]| format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64(der));
        let dir = std::env::temp_dir().join(format!("twinx-dh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let check = |name: &str, text: &str| { let f = dir.join(name); std::fs::write(&f, text).unwrap(); dhparam(&f).map_err(|e| e.replace(&f.display().to_string(), "F")) };
        let small = "SSL_CTX_set_tmp_dh(\"F\") failed (SSL: error:0A00018A:SSL routines::dh key too small)";
        let none = "PEM_read_bio_DHparams(\"F\") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)";
        assert_eq!(check("a", &pem("DH PARAMETERS", &der(&[2048, 2]))), Ok(()));
        assert_eq!(check("b", &pem("DH PARAMETERS", &der(&[1024, 2]))).unwrap_err(), small);
        assert_eq!(check("c", &pem("DH PARAMETERS", &der(&[2047, 2]))).unwrap_err(), small);
        let at = |minor: &str| twinx_engine::nginx_version::NginxVersion::find(minor).ok();
        assert_eq!(twinx_engine::nginx_version::with(at("1.19"), || check("b", &pem("DH PARAMETERS", &der(&[1024, 2])))), Ok(()));
        assert_eq!(twinx_engine::nginx_version::with(at("1.20"), || check("b", &pem("DH PARAMETERS", &der(&[1024, 2])))).unwrap_err(), small);
        assert_eq!(check("d", &pem("X9.42 DH PARAMETERS", &der(&[2048, 2048, 224]))), Ok(()));
        assert_eq!(check("e", &pem("X9.42 DH PARAMETERS", &der(&[1024, 1024, 160]))).unwrap_err(), small);
        assert_eq!(check("f", &pem("X9.42 DH PARAMETERS", &der(&[2048, 2048, 200]))).unwrap_err(), small);
        assert_eq!(check("g", &pem("DH PARAMETERS", &der(&[2048, 2, 8]))).unwrap_err(), small);
        assert_eq!(check("h", &format!("{}{}", pem("CERTIFICATE", &der(&[8])), pem("DH PARAMETERS", &der(&[3072, 2])))), Ok(()));
        assert_eq!(check("i", &pem("CERTIFICATE", &der(&[2048, 2]))).unwrap_err(), none);
        assert_eq!(check("j", "").unwrap_err(), none);
        assert!(check("k", &pem("DH PARAMETERS", &[0x30, 0])).unwrap_err().starts_with("PEM_read_bio_DHparams(\"F\") failed (SSL: "));
        let f = dir.join("nosuch").display().to_string();
        assert_eq!(dhparam(&dir.join("nosuch")).unwrap_err(), format!("BIO_new_file(\"{f}\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen({f}, r) error:10000080:BIO routines::no such file)"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn options_ktls_turns_on_secret_extraction_in_http_stream_and_mail_servers() {
        let dir = dir();
        let tls = "ssl_certificate c.pem; ssl_certificate_key k.pem;";
        for (option, on) in [(Some("KTLS"), true), (Some("-KTLS"), false), (Some("SessionTicket,ktls"), true), (None, false)] {
            let command = option.map_or_else(String::new, |o| format!("ssl_conf_command Options {o};"));
            let build = |text: String| crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
            let http = build(format!("http {{ server {{ listen 127.0.0.1:8443 ssl; {tls} {command} }} }}"));
            let stream = build(format!("stream {{ server {{ listen 127.0.0.1:9443 ssl; {tls} {command} return x; }} }}"));
            let mail = build(format!("mail {{ auth_http 127.0.0.1:1; server {{ listen 127.0.0.1:9993 ssl; protocol imap; {tls} {command} }} }}"));
            let servers = [http.servers[0].tls.as_ref().unwrap(), stream.stream[0].tls.as_deref().unwrap(), mail.mail[0].tls.as_deref().unwrap()];
            for server in servers {
                assert_eq!((server.ktls, server.config.enable_secret_extraction), (on, on), "{option:?}");
            }
        }
    }

    #[test]
    fn a_record_read_stops_at_the_record_boundary() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let mut client = TcpStream::connect(addr).await.unwrap();
            let mut server = l.accept().await.unwrap().0;
            client.write_all(&[0x16, 3, 3, 0, 3, b'a', b'b', b'c', b'a', b'p', b'p']).await.unwrap();
            let mut record = vec![9];
            assert_eq!(read_record(&mut server, &mut record).await.unwrap(), 8);
            assert_eq!(record, [9, 0x16, 3, 3, 0, 3, b'a', b'b', b'c']);
            let mut rest = [0u8; 3];
            server.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, b"app");
            client.write_all(&[0x17, 3, 3, 0xff, 0xff]).await.unwrap();
            assert_eq!(read_record(&mut server, &mut Vec::new()).await.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        });
    }

    #[derive(Debug)]
    struct Counted(rustls::client::ClientSessionMemoryCache, std::sync::atomic::AtomicUsize);

    impl rustls::client::ClientSessionStore for Counted {
        fn set_kx_hint(&self, name: ServerName<'static>, group: rustls::NamedGroup) { self.0.set_kx_hint(name, group) }
        fn kx_hint(&self, name: &ServerName<'_>) -> Option<rustls::NamedGroup> { self.0.kx_hint(name) }
        fn set_tls12_session(&self, name: ServerName<'static>, value: rustls::client::Tls12ClientSessionValue) { self.0.set_tls12_session(name, value) }
        fn tls12_session(&self, name: &ServerName<'_>) -> Option<rustls::client::Tls12ClientSessionValue> { self.0.tls12_session(name) }
        fn remove_tls12_session(&self, name: &ServerName<'static>) { self.0.remove_tls12_session(name) }
        fn insert_tls13_ticket(&self, name: ServerName<'static>, value: rustls::client::Tls13ClientSessionValue) { self.0.insert_tls13_ticket(name, value) }
        fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<rustls::client::Tls13ClientSessionValue> {
            let ticket = self.0.take_tls13_ticket(name);
            if ticket.is_some() { self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed); }
            ticket
        }
    }

    #[test]
    fn an_upstream_ktls_connection_takes_one_ticket_and_resumes() {
        use tokio::io::AsyncWriteExt;
        let dir = dir();
        crate::stream::block_on(async {
            for (protocols, takes) in [("TLSv1.2", 0), ("TLSv1.3", 1)] {
                let (l, addr) = listener().await;
                let text = format!("http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols {protocols}; ssl_session_cache builtin; }} }}");
                let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
                let accepted = crate::clock::spawn_local(async move {
                    let mut reused = Vec::new();
                    for _ in 0..2 {
                        let (mut stream, session) = accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap();
                        stream.write_all(b"x").await.unwrap();
                        stream.flush().await.unwrap();
                        reused.push(session.reused);
                    }
                    reused
                });
                crate::ktls::ask();
                let store = Arc::new(Counted(rustls::client::ClientSessionMemoryCache::new(8), std::sync::atomic::AtomicUsize::new(0)));
                let mut c = (*client((true, false, [true, true]), None, None).unwrap()).clone();
                c.enable_secret_extraction = true;
                c.resumption = rustls::client::Resumption::store(store.clone());
                let c = Arc::new(c);
                for _ in 0..2 {
                    let mut stream = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &c).await.unwrap();
                    let mut buf = [0u8; 1];
                    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut buf).await.unwrap();
                }
                assert_eq!(accepted.await.unwrap(), [false, true], "{protocols}");
                assert_eq!(store.1.load(std::sync::atomic::Ordering::Relaxed), takes, "{protocols}");
            }
        });
    }

    #[test]
    fn an_upstream_cipher_that_the_kernel_refuses_uses_tls_in_user_space() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = dir();
        crate::stream::block_on(async {
            let answers = crate::ktls::Answers::from(|_, cipher| cipher != crate::ktls::Cipher::Chacha20Poly1305);
            for (protocols, suite, in_kernel) in [("TLSv1.2", 0xcca9, false), ("TLSv1.3", 0x1303, false), ("TLSv1.2", 0xc02b, true), ("TLSv1.3", 0x1301, true)] {
                let (l, addr) = listener().await;
                let text = format!("events {{ }} http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols {protocols}; }} }}");
                let config = Arc::new(crate::conf::build(&crate::config::parse(&text, Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
                let accepted = crate::clock::spawn_local(async move { accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await.unwrap().0 });
                let commanded = Commanded { suites: Some(vec![suite]), ktls: true, ..Commanded::default() };
                let tls = client_suites((true, false, [true, true]), commanded, None, None).unwrap();
                let connected = connect_answered(TcpStream::connect(addr).await.unwrap(), ServerName::from(addr.ip()), tls, &answers).await;
                let mut server = accepted.await.unwrap();
                if in_kernel {
                    assert!(connected.is_err(), "{protocols}: keys were not given to a socket without the tls ULP");
                    continue;
                }
                let mut client = connected.unwrap();
                assert!(matches!(client, Stream::Unbuffered(_)), "{protocols}");
                let sent = (0..300_000u32).map(|i| i as u8).collect::<Vec<_>>();
                let (mut there, mut back) = (vec![0; sent.len()], vec![0; sent.len()]);
                let echo = async {
                    server.read_exact(&mut there).await.unwrap();
                    assert!(crate::stream::write_all(&mut server, &there, None).await);
                    server.shutdown().await.unwrap();
                    server
                };
                let ask = async {
                    assert!(crate::stream::write_all(&mut client, &sent, None).await);
                    client.read_exact(&mut back).await.unwrap();
                };
                let (mut server, ()) = tokio::join!(echo, ask);
                assert!(back == sent, "{protocols}");
                assert_eq!(client.read(&mut [0; 4]).await.unwrap(), 0, "{protocols}");
                assert!(!client.drained(), "{protocols}");
                client.shutdown().await.unwrap();
                assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0, "{protocols}");
            }
        });
    }

    #[test]
    fn a_record_exact_handshake_leaves_application_data_in_the_socket() {
        use tokio::io::AsyncWriteExt;
        let dir = dir();
        crate::stream::block_on(async {
            for protocols in ["TLSv1.2", "TLSv1.3"] {
                let (l, addr) = listener().await;
                let text = format!("stream {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols {protocols}; ssl_conf_command Options KTLS; return x; }} }}");
                let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
                let server = config.stream[0].tls.as_ref().unwrap().config.clone();
                let accepted = crate::clock::spawn_local(async move {
                    let mut tcp = l.accept().await.unwrap().0;
                    let mut conn = rustls::ServerConnection::new(server).unwrap();
                    handshake_records(&mut tcp, &mut conn, Vec::new()).await.unwrap();
                    let mut plain = [0u8; 16];
                    let buffered = std::io::Read::read(&mut conn.reader(), &mut plain).is_ok();
                    let mut record = Vec::new();
                    read_record(&mut tcp, &mut record).await.unwrap();
                    (buffered, record[0], conn.dangerous_extract_secrets().is_ok())
                });
                let mut stream = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &client((true, false, [true, true]), None, None).unwrap()).await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
                assert_eq!(accepted.await.unwrap(), (false, 0x17, true), "{protocols}");
                drop(stream);
            }
        });
    }

    pub(crate) async fn pair_over_tls() -> (Stream, tokio_rustls::client::TlsStream<TcpStream>) {
        late_pair(&dir(), "TLSv1.3", "", (false, false)).await
    }

    pub(crate) async fn pair_with(protocols: &str, option: &str) -> (Stream, tokio_rustls::client::TlsStream<TcpStream>) {
        late_pair(&dir(), protocols, option, (false, false)).await
    }

    async fn late_pair(dir: &Path, protocols: &str, option: &str, (h2, takes): (bool, bool)) -> (Stream, tokio_rustls::client::TlsStream<TcpStream>) {
        let (l, addr) = listener().await;
        let text = format!("events {{ }} http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols {protocols}; http2 on; {option} }} }}");
        let config = Arc::new(crate::conf::build(&crate::config::parse(&text, Path::new("t"), &crate::disk::Disk).unwrap(), dir).unwrap());
        let accepted = crate::clock::spawn_local(async move { accept_on(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5), &Kernel { takes: &|_, _| takes, ulp: &|_| Ok(()), start: &|_, _, _| Ok(()) }).await.unwrap().0 });
        let mut c = (*client((true, false, [true, true]), None, None).unwrap()).clone();
        c.enable_secret_extraction = true;
        if h2 { c.alpn_protocols = vec![b"h2".to_vec()]; }
        let tcp = TcpStream::connect(addr).await.unwrap();
        let client = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(ServerName::from(addr.ip()), tcp).await.unwrap();
        (accepted.await.unwrap(), client)
    }

    #[test]
    fn a_late_switch_takes_the_record_numbers_the_keys_and_what_was_read() {
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            for (protocols, version, updates) in [("TLSv1.2", 0x0303, 0), ("TLSv1.3", 0x0304, 0), ("TLSv1.3", 0x0304, 1), ("TLSv1.3", 0x0304, 2)] {
                let (mut server, mut client) = late_pair(&dir, protocols, "ssl_conf_command Options KTLS;", (false, true)).await;
                assert!(matches!(server, Stream::Server(..)));
                let mut buf = [0; 4];
                for _ in 0..3 {
                    assert!(crate::stream::write_all(&mut server, b"pong", None).await);
                    client.read_exact(&mut buf).await.unwrap();
                }
                for n in 0..updates {
                    if n > 0 {
                        assert!(crate::stream::write_all(&mut server, b"pong", None).await);
                        client.read_exact(&mut buf).await.unwrap();
                    }
                    client.get_mut().1.refresh_traffic_keys().unwrap();
                    assert!(crate::stream::write_all(&mut client, b"ping", None).await);
                    server.read_exact(&mut buf).await.unwrap();
                }
                assert!(crate::stream::write_all(&mut client, b"ping", None).await);
                server.read_exact(&mut buf[..2]).await.unwrap();
                let given = std::cell::RefCell::new(Vec::new());
                let start = |_, _, secrets: &rustls::ExtractedSecrets| {
                    given.borrow_mut().extend([&secrets.tx, &secrets.rx].map(|s| crate::ktls::secret_info(version, s).unwrap()));
                    Ok(())
                };
                hand_over(&mut server, Some(Duration::from_secs(5)), &Kernel { takes: &|_, _| true, ulp: &|_| Ok(()), start: &start }).await;
                assert!(format!("{server:?}").contains(&format!("keys: {}", version == 0x0304)) && matches!(server, Stream::Ktls(_)), "{server:?}");
                server.read_exact(&mut buf[..2]).await.unwrap();
                assert_eq!(&buf[..2], b"ng");
                if updates > 0 {
                    client.get_ref().0.readable().await.unwrap();
                    assert!(tokio::time::timeout(Duration::from_millis(20), client.read(&mut buf)).await.is_err());
                }
                let secrets = client.into_inner().1.dangerous_extract_secrets().unwrap();
                assert_eq!(*given.borrow(), [&secrets.rx, &secrets.tx].map(|s| crate::ktls::secret_info(version, s).unwrap()), "{protocols} {updates}");
            }
        });
    }

    #[test]
    fn a_late_switch_waits_for_a_whole_record_and_a_kernel_that_takes_it() {
        use std::io::Read;
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            for protocols in ["TLSv1.2", "TLSv1.3"] {
                let refused = || std::io::Error::from(std::io::ErrorKind::Unsupported);
                let good = Kernel { takes: &|_, _| true, ulp: &|_| Ok(()), start: &|_, _, _| Ok(()) };
                let (mut server, client) = late_pair(&dir, protocols, "ssl_conf_command Options KTLS;", (false, true)).await;
                let (mut tcp, mut conn) = client.into_inner();
                let mut records = Vec::new();
                for data in [b"ping", b"more"] {
                    std::io::Write::write_all(&mut conn.writer(), data).unwrap();
                    while conn.wants_write() { conn.write_tls(&mut records).unwrap(); }
                }
                let (first, rest) = records.split_at(records.len() - 6);
                tcp.write_all(first).await.unwrap();
                let mut buf = [0; 4];
                server.read_exact(&mut buf).await.unwrap();
                assert!(hand_over(&mut server, None, &good).await);
                assert!(matches!(server, Stream::Server(..)), "{protocols}");
                tcp.write_all(rest).await.unwrap();
                server.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"more");
                assert!(hand_over(&mut server, None, &Kernel { ulp: &|_| Err(refused()), ..good }).await);
                assert!(matches!(&server, Stream::Server(s, _) if !s.get_ref().0.is_late()), "{protocols}");
                assert!(crate::stream::write_all(&mut server, b"pong", None).await);
                let mut client = Vec::new();
                while conn.reader().read_to_end(&mut client).is_err() && client.len() < 4 {
                    tcp.readable().await.unwrap();
                    let mut came = [0; 4096];
                    let n = tcp.read(&mut came).await.unwrap();
                    conn.read_tls(&mut &came[..n]).unwrap();
                    conn.process_new_packets().unwrap();
                }
                assert_eq!(client, b"pong", "{protocols}");
                assert!(hand_over(&mut server, None, &good).await && matches!(server, Stream::Server(..)), "{protocols}");
                let (mut server, _client) = late_pair(&dir, protocols, "ssl_conf_command Options KTLS;", (false, true)).await;
                assert!(!hand_over(&mut server, None, &Kernel { start: &|_, _, _| Err(refused()), ..good }).await);
                assert!(!crate::stream::write_all(&mut server, b"plain", None).await, "{protocols}");
                let (mut server, _client) = late_pair(&dir, protocols, "", (false, true)).await;
                assert!(hand_over(&mut server, None, &good).await);
                assert!(matches!(server, Stream::Server(..)), "{protocols}");
            }
        });
    }

    #[test]
    fn a_late_switch_leaves_a_closed_connection_in_rustls() {
        use tokio::io::AsyncReadExt;
        let dir = dir();
        crate::stream::block_on(async {
            for protocols in ["TLSv1.2", "TLSv1.3"] {
                let (mut server, mut client) = late_pair(&dir, protocols, "ssl_conf_command Options KTLS;", (false, true)).await;
                assert!(crate::stream::write_all(&mut client, b"ping", None).await);
                client.shutdown().await.unwrap();
                let mut got = Vec::new();
                server.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"ping");
                let good = Kernel { takes: &|_, _| true, ulp: &|_| Ok(()), start: &|_, _, _| Ok(()) };
                assert!(hand_over(&mut server, None, &good).await && matches!(server, Stream::Server(..)), "{protocols}");
            }
        });
    }

    #[test]
    fn only_http_1_waits_for_a_large_file_and_only_if_the_kernel_takes_the_cipher() {
        let dir = dir();
        crate::stream::block_on(async {
            for protocols in ["TLSv1.2", "TLSv1.3"] {
                for (h2, takes, option, late) in [(false, true, "KTLS", Some(true)), (true, true, "KTLS", None), (false, false, "KTLS", Some(false)), (true, false, "KTLS", Some(false)), (false, true, "-KTLS", Some(false))] {
                    let (server, _client) = late_pair(&dir, protocols, &format!("ssl_conf_command Options {option};"), (h2, takes)).await;
                    let found = match &server { Stream::Server(s, _) => Some(s.get_ref().0.is_late()), _ => None };
                    assert_eq!(found, late, "{protocols} {h2} {takes} {option}");
                }
            }
        });
    }

    #[test]
    fn a_ktls_handshake_goes_on_when_early_data_is_cut_inside_a_record() {
        use std::io::{Read, Write};
        let dir = dir();
        crate::stream::block_on(async {
            let (l, addr) = listener().await;
            let text = format!("events {{ }} http {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols TLSv1.3; ssl_early_data on; ssl_conf_command Options KTLS; }} }}");
            let config = crate::conf::build(&crate::config::parse(&text, Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
            let mut c = (*client((true, false, [false, true]), None, None).unwrap()).clone();
            c.enable_early_data = true;
            let c = Arc::new(c);
            for (len, cut) in [(100, 0), (100, 2), (100, 5), (100, 20), (12000, 3), (12000, 11000)] {
                let c = c.clone();
                let client = std::thread::spawn(move || {
                    let early = vec![b'e'; len];
                    for resumes in [false, true] {
                        let mut conn = rustls::ClientConnection::new(c.clone(), ServerName::from(addr.ip())).unwrap();
                        let mut tcp = std::net::TcpStream::connect(addr).unwrap();
                        tcp.set_nodelay(true).unwrap();
                        let mut flight = Vec::new();
                        conn.write_tls(&mut flight).unwrap();
                        if resumes {
                            conn.early_data().unwrap().write_all(&early).unwrap();
                            while conn.wants_write() { conn.write_tls(&mut flight).unwrap(); }
                            let mut at = 0;
                            while flight[at] != 0x17 { at += 5 + usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]])); }
                            tcp.write_all(&flight[..at + cut]).unwrap();
                            std::thread::sleep(Duration::from_millis(100));
                            flight.drain(..at + cut);
                        }
                        tcp.write_all(&flight).unwrap();
                        let mut got = [0; 1];
                        let _ = rustls::Stream::new(&mut conn, &mut tcp).read(&mut got);
                    }
                });
                for expected in [0, len] {
                    let accepted = accept(l.accept().await.unwrap().0, &config, addr, (addr, 0), Duration::from_secs(5)).await;
                    let (mut stream, session) = accepted.unwrap_or_else(|| panic!("no handshake, {len} bytes cut at {cut}"));
                    assert_eq!(session.early_data, vec![b'e'; expected], "{len} bytes cut at {cut}");
                    tokio::io::AsyncWriteExt::write_all(&mut stream, b"x").await.unwrap();
                    tokio::io::AsyncWriteExt::flush(&mut stream).await.unwrap();
                }
                client.join().unwrap();
            }
        });
    }

    #[test]
    fn a_handshake_that_ends_with_nothing_to_send_is_acknowledged_at_once() {
        let dir = dir();
        crate::stream::block_on(async {
            for (tickets, at_once) in [("off", true), ("on", false)] {
                let (l, addr) = listener().await;
                let text = format!("events {{ }} stream {{ server {{ listen {addr} ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_protocols TLSv1.3; ssl_session_tickets {tickets}; return x; }} }}");
                let config = crate::conf::build(&crate::config::parse(&text, Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
                let server = config.stream[0].tls.as_ref().unwrap().config.clone();
                let accepted = crate::clock::spawn_local(async move {
                    let tcp = l.accept().await.unwrap().0;
                    accept_choosing(tcp, Duration::from_secs(5), |_| {}, |_| Some(Some((server, ())))).await.unwrap().0
                });
                let client = client((true, false, [true, true]), None, None).unwrap();
                let _stream = connect(TcpStream::connect(addr).await.unwrap(), (addr.ip(), None), Duration::from_secs(5), &client).await.unwrap();
                assert_eq!(accepted.await.unwrap().tcp().unwrap().quickack().unwrap(), at_once, "{tickets}");
            }
        });
    }

    #[test]
    fn engine_key_errors() {
        let err = |k: &str| private_key(Path::new(k), None, false).err();
        assert_eq!(err("engine:pkcs11").as_deref(), Some("cannot load certificate key \"engine:pkcs11\": invalid syntax"));
        let file = format!("/usr/lib/{}-linux-gnu/engines-3/foo.so", std::env::consts::ARCH);
        let by_id = format!("cannot load certificate key \"engine:foo:01\": ENGINE_by_id() failed (SSL: error:12800067:DSO support routines::could not load the shared library:filename({file}): {file}: cannot open shared object file: No such file or directory error:12800067:DSO support routines::could not load the shared library error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id=foo)");
        if std::env::var("OPENSSL_ENGINES").is_err() { assert_eq!(err("engine:foo:01"), Some(by_id)) }
        assert_eq!(err("engine:pkcs11:slot_x").as_deref(), Some("cannot load certificate key \"engine:pkcs11:slot_x\": ENGINE_load_private_key() failed (SSL: error:40000064:pkcs11 engine::invalid id error:13000080:engine routines::failed loading private key)"));
    }
}
