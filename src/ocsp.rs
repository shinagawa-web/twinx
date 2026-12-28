use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use twinx_engine::tls_keys::{responder_addrs, responder_literal};
use x509_parser::prelude::*;

pub use crate::conf::Ocsp;
pub use twinx_engine::ocsp::memory;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

#[repr(C)]
struct Entry {
    valid: i64,
    head: u32,
    next: u32,
    newer: u32,
    older: u32,
    root: u32,
    key: [u8; 128],
    len: u8,
    status: u8,
}

const _: () = assert!(size_of::<Entry>() == twinx_engine::ocsp::ENTRY);

struct Zone {
    lock: crate::shm::Owned,
    memory: crate::shm::Trial,
    n: usize,
    seed: std::hash::RandomState,
}

struct Table<'a> {
    entries: &'a mut [Entry],
    seed: &'a std::hash::RandomState,
}

static ZONES: Mutex<Vec<(String, u64, Weak<Zone>)>> = Mutex::new(Vec::new());

#[cfg(test)]
pub fn holding() -> impl Sized {
    ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn zone(name: &str, size: u64) -> Result<(), String> {
    let mut zones = ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let known = zones.iter().filter(|z| z.0 == name && z.1 == size).find_map(|z| z.2.upgrade());
    let zone = match known {
        Some(zone) => zone,
        None => Arc::new(Zone { lock: crate::shm::Lock::shared(name)?, memory: crate::shm::Trial::new(memory(size) as usize)?, n: memory(size) as usize / size_of::<Entry>(), seed: std::hash::RandomState::new() }),
    };
    zones.retain(|z| z.2.strong_count() > 0 && !z.2.ptr_eq(&Arc::downgrade(&zone)));
    zones.push((name.to_string(), size, Arc::downgrade(&zone)));
    crate::shm::hold(zone);
    Ok(())
}

impl Zone {
    fn find(name: &str) -> Option<Arc<Zone>> {
        ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().rev().filter(|z| z.0 == name).find_map(|z| z.2.upgrade())
    }

    fn locked<R>(&self, f: impl FnOnce(Table) -> R) -> R {
        let _locked = self.lock.lock();
        let entries = self.memory.start().cast::<Entry>();
        f(Table { entries: unsafe { std::slice::from_raw_parts_mut(entries, self.n) }, seed: &self.seed })
    }

    fn lookup(&self, key: &[u8], now: i64) -> Option<Status> {
        self.locked(|mut table| table.lookup(key, now))
    }

    fn store(&self, key: &[u8], status: Status, valid: i64, now: i64) {
        if valid < now || key.len() > 128 { return }
        self.locked(|mut table| table.store(key, status, valid));
    }
}

const NEWEST: usize = 0;
const USED: usize = 1;

fn followed(link: u32) -> Option<usize> {
    link.checked_sub(1).map(|i| i as usize)
}

impl Table<'_> {
    fn bucket(&self, key: &[u8]) -> usize {
        use std::hash::BuildHasher;
        ((u128::from(self.seed.hash_one(key)) * self.entries.len() as u128) >> 64) as usize
    }

    fn key(&self, i: usize) -> &[u8] {
        &self.entries[i].key[..usize::from(self.entries[i].len)]
    }

    fn chain(&self, bucket: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(followed(self.entries[bucket].head), |&i| followed(self.entries[i].next)).take(self.entries.len())
    }

    fn find(&self, key: &[u8]) -> Option<usize> {
        self.chain(self.bucket(key)).find(|&i| self.key(i) == key)
    }

    fn unlink(&mut self, i: usize) {
        let (bucket, this) = (self.bucket(self.key(i)), i as u32 + 1);
        let before = self.chain(bucket).find(|&j| self.entries[j].next == this);
        let next = std::mem::take(&mut self.entries[i].next);
        match before {
            Some(j) => self.entries[j].next = next,
            None => self.entries[bucket].head = next,
        }
        self.entries[i].len = 0;
    }

    fn link(&mut self, i: usize, key: &[u8]) {
        let bucket = self.bucket(key);
        self.entries[i].key[..key.len()].copy_from_slice(key);
        self.entries[i].len = key.len() as u8;
        self.entries[i].next = self.entries[bucket].head;
        self.entries[bucket].head = i as u32 + 1;
    }

    fn detach(&mut self, i: usize) {
        let (newer, older) = (self.entries[i].newer, self.entries[i].older);
        self.entries[newer as usize].older = older;
        self.entries[older as usize].newer = newer;
        if self.entries[NEWEST].root == i as u32 + 1 { self.entries[NEWEST].root = if older == i as u32 { 0 } else { older + 1 } }
    }

    fn attach(&mut self, i: usize, newest: bool) {
        let this = i as u32;
        let last = followed(self.entries[NEWEST].root);
        let (older, newer) = last.map_or((this, this), |l| (l as u32, self.entries[l].newer));
        self.entries[i].older = older;
        self.entries[i].newer = newer;
        self.entries[older as usize].newer = this;
        self.entries[newer as usize].older = this;
        if newest || last.is_none() { self.entries[NEWEST].root = this + 1 }
    }

    fn lookup(&mut self, key: &[u8], now: i64) -> Option<Status> {
        let i = self.find(key)?;
        let e = &self.entries[i];
        if e.valid > now { return Some([Status::Good, Status::Revoked, Status::Unknown][usize::from(e.status)]) }
        self.unlink(i);
        self.detach(i);
        self.attach(i, false);
        None
    }

    fn place(&mut self) -> usize {
        let oldest = followed(self.entries[NEWEST].root).map(|l| self.entries[l].newer as usize);
        let used = self.entries[USED].root as usize;
        match oldest {
            Some(i) if self.entries[i].len == 0 || used == self.entries.len() => {
                if self.entries[i].len > 0 { self.unlink(i) }
                self.detach(i);
                i
            }
            _ => {
                self.entries[USED].root += 1;
                used
            }
        }
    }

    fn store(&mut self, key: &[u8], status: Status, valid: i64) {
        if self.entries.len() <= USED { return }
        let i = match self.find(key) {
            Some(i) => {
                self.detach(i);
                i
            }
            None => {
                let i = self.place();
                self.link(i, key);
                i
            }
        };
        self.entries[i].status = status as u8;
        self.entries[i].valid = valid;
        self.attach(i, true);
    }
}

const TIMEOUT: Duration = Duration::from_secs(60);
const ANSWER: usize = 16384;
const INVALID: &str = "OCSP responder sent invalid response";
const CLOSED: &str = "OCSP responder prematurely closed connection";
const ABOUT: &str = " while requesting certificate status, responder: ";

pub type Line = (&'static str, String, String);
pub type Names<'a> = Option<(&'a Arc<crate::resolver::Resolver>, Duration)>;
pub type Logs<'a> = (&'a [(Arc<crate::log::Log>, usize)], u64);

pub fn log((logs, number): Logs, lines: &[Line], certificate: Option<&str>) {
    let certificate = certificate.map_or_else(String::new, |c| format!(", certificate: \"{c}\""));
    for (severity, said, about) in lines { crate::http::log_about(logs, severity, said, (number, &format!("{about}{certificate}\n"))) }
}

pub fn check(ocsp: &Ocsp, chain: &[X509Certificate], names: Names, lines: &mut Vec<Line>) -> Result<(), &'static str> {
    let n = if ocsp.leaf { chain.len().min(2) } else { chain.len() };
    for pair in chain[..n].windows(2) {
        match status(ocsp, &pair[0], &pair[1], names, lines).ok_or("certificate status request failed")? { Status::Good => {} Status::Revoked => return Err("certificate revoked"), Status::Unknown => return Err("certificate status unknown") }
    }
    Ok(())
}

fn status(ocsp: &Ocsp, cert: &X509Certificate, issuer: &X509Certificate, names: Names, lines: &mut Vec<Line>) -> Option<Status> {
    let (id, now) = (cert_id(cert, issuer), chrono::Utc::now().timestamp());
    let zone = ocsp.cache.as_deref().and_then(Zone::find);
    if let Some(status) = zone.as_ref().and_then(|z| z.lookup(&id, now)) { return Some(status) }
    let (url, addrs) = match ocsp.responder.clone().filter(|u| !u.is_empty()) {
        Some(url) => (url, ocsp.addrs.clone()),
        None => { let url = responder(cert)?; let addrs = located(&url, names, lines)?; (url, addrs) }
    };
    let (body, about) = fetch(&url, &addrs, &request(&id), TIMEOUT, lines)?;
    let (status, next) = verify(&body, &id, issuer, now, true).map_err(|said| lines.push(("error", said, about))).ok()?;
    if let Some(z) = zone { z.store(&id, status, next.unwrap_or(now + 3600), now) }
    Some(status)
}

fn located(url: &str, names: Names, lines: &mut Vec<Line>) -> Option<Vec<SocketAddr>> {
    if let Some(addr) = responder_literal(url) { return Some(vec![addr]) }
    split(url)?;
    let rest = &url[7..];
    if twinx_engine::addr::unix_url(rest).is_some() || twinx_engine::addr::url_error(rest, true, false).is_some() { return None }
    let (name, port) = twinx_engine::tls_keys::name_and_port(rest);
    let found = match names {
        Some((resolver, timeout)) => tokio::runtime::Handle::current().block_on(resolver.resolve(name, timeout)).ok_or_else(|| format!("{name} could not be resolved (3: Host not found)")),
        None => Err(format!("no resolver defined to resolve {name}")),
    };
    let addrs = found.map_err(|said| lines.push(("error", said, format!("{ABOUT}{name}")))).ok()?;
    Some(addrs.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
}

pub fn relocated(url: &str, found: &[SocketAddr], names: Names, lines: &mut Vec<Line>) -> Option<Vec<SocketAddr>> {
    if names.is_some() || found.is_empty() || responder_literal(url).is_some() { return located(url, names, lines) }
    let name = twinx_engine::tls_keys::name_and_port(split(url)?.0).0;
    lines.push(("warn", format!("no resolver defined to resolve {name}"), format!("{ABOUT}{name}")));
    Some(found.to_vec())
}

pub fn request(id: &[u8]) -> Vec<u8> {
    der(0x30, &der(0x30, &der(0x30, &der(0x30, id))))
}

pub type Source = (String, Vec<SocketAddr>, Vec<u8>, Vec<u8>, Vec<u8>);

pub fn stapled(chain: &[rustls::pki_types::CertificateDer], trusted: &[rustls::pki_types::CertificateDer], responder_url: Option<&str>, host: &dyn twinx_engine::host::Host) -> Result<Option<Source>, String> {
    let Some((_, cert)) = chain.first().and_then(|d| X509Certificate::from_der(d).ok()) else { return Ok(None) };
    let issued = |d: &&rustls::pki_types::CertificateDer| X509Certificate::from_der(d).is_ok_and(|(_, c)| c.subject().as_raw() == cert.issuer().as_raw() && cert.verify_signature(Some(c.public_key())).is_ok());
    let issuer_der = chain[1..].iter().chain(trusted).find(issued).ok_or_else(|| "issuer certificate not found for certificate".to_string())?;
    let Ok((_, issuer)) = X509Certificate::from_der(issuer_der) else { return Ok(None) };
    let configured = responder_url.filter(|u| !u.is_empty());
    let url = configured.map(str::to_string).or_else(|| responder(&cert)).ok_or_else(|| "no OCSP responder URL in the certificate".to_string())?;
    let found = responder_addrs(&url, host).map_err(|e| format!("{e} in the certificate"))?;
    let id = cert_id(&cert, &issuer);
    Ok(Some((url, found, request(&id), id, issuer_der.to_vec())))
}

pub fn staple((url, addrs): (&str, &[SocketAddr]), (request, id, issuer): (&[u8], &[u8], &[u8]), check: bool, now: i64, lines: &mut Vec<Line>) -> Option<(Vec<u8>, Option<i64>)> {
    let (body, about) = fetch(url, addrs, request, TIMEOUT, lines)?;
    let issuer = X509Certificate::from_der(issuer).ok()?.1;
    let checked = verify(&body, id, &issuer, now, check).and_then(|(status, next)| match status {
        Status::Good => Ok(next),
        Status::Revoked => Err("certificate status \"revoked\" in the OCSP response".to_string()),
        Status::Unknown => Err("certificate status \"unknown\" in the OCSP response".to_string()),
    });
    let next = checked.map_err(|said| lines.push(("error", said, about))).ok()?;
    Some((body, next))
}

fn sha1(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len().to_be_bytes();
    let len: Vec<u8> = if content.len() < 128 { vec![content.len() as u8] } else { let l: Vec<u8> = len.into_iter().skip_while(|b| *b == 0).collect(); [vec![0x80 | l.len() as u8], l].concat() };
    [&[tag][..], &len, content].concat()
}

pub fn length(answer: &[u8]) -> Option<usize> {
    tlv(answer).filter(|_| answer[1] != 0x80).map(|(_, _, whole, _)| whole.len())
}

fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (&tag, rest) = d.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let n = if first < 0x80 { 0 } else { usize::from(first & 0x7f) };
    let len = if first < 0x80 { usize::from(first) } else { rest.get(..n).filter(|_| n <= 4)?.iter().fold(0, |l, b| l << 8 | usize::from(*b)) };
    let content = rest.get(n..n + len)?;
    Some((tag, content, &d[..2 + n + len], &rest[n + len..]))
}

fn items(mut d: &[u8]) -> Option<Vec<(u8, &[u8], &[u8])>> {
    let mut out = Vec::new();
    while let Some((tag, content, whole, rest)) = tlv(d).filter(|_| !d.is_empty()) { out.push((tag, content, whole)); d = rest; }
    d.is_empty().then_some(out)
}

fn cert_id(cert: &X509Certificate, issuer: &X509Certificate) -> Vec<u8> {
    const SHA1: &[u8] = &[0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
    let key = sha1(&issuer.public_key().subject_public_key.data);
    der(0x30, &[SHA1, &der(0x04, &sha1(cert.issuer().as_raw())), &der(0x04, &key), &der(0x02, cert.raw_serial())].concat())
}

fn responder(cert: &X509Certificate) -> Option<String> {
    let ocsp = |d: &AccessDescription| match &d.access_location { GeneralName::URI(u) if d.access_method == oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP => Some(u.to_string()), _ => None };
    cert.extensions().iter().find_map(|e| match e.parsed_extension() { ParsedExtension::AuthorityInfoAccess(a) => a.accessdescs.iter().find_map(ocsp), _ => None })
}

fn split(url: &str) -> Option<(&str, &str)> {
    let rest = url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &url[7..])?;
    Some(rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len())))
}

fn left(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
}

fn fetch(url: &str, addrs: &[SocketAddr], request: &[u8], time: Duration, lines: &mut Vec<Line>) -> Option<(Vec<u8>, String)> {
    let (host, path) = split(url)?;
    let slash = if path.ends_with('/') { "" } else { "/" };
    let name = twinx_engine::tls_keys::name_and_port(host).0;
    let request = format!("GET {path}{slash}{} HTTP/1.0\r\nHost: {name}\r\n\r\n", crate::tls::escape(&crate::tls::base64(request)));
    for addr in addrs {
        let about = format!("{ABOUT}{name}, peer: {addr}");
        match ask(addr, &request, time) {
            Ok(body) => return body.map(|b| (b, about)),
            Err(said) => lines.extend(said.into_iter().map(|(severity, said)| (severity, said, about.clone()))),
        }
    }
    None
}

type Said = Vec<(&'static str, String)>;

fn error(said: impl Into<String>) -> Said {
    vec![("error", said.into())]
}

fn timed_out() -> Said {
    error("OCSP responder timed out (110: Connection timed out)")
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn received(e: &std::io::Error) -> Said {
    error(format!("recv() failed {}", crate::http::os_error(e)))
}

fn unconnected(addr: &SocketAddr, e: &std::io::Error) -> Said {
    match e.kind() {
        _ if is_timeout(e) => timed_out(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset | ErrorKind::HostUnreachable => [received(e), error(CLOSED)].concat(),
        kind => vec![(if kind == ErrorKind::NetworkUnreachable { "error" } else { "crit" }, format!("connect() to {addr} failed {}", crate::http::os_error(e)))],
    }
}

fn code(status: &str) -> Option<&str> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (version, rest) = status.strip_prefix("HTTP/")?.split_once(' ')?;
    let (major, minor) = version.split_once('.')?;
    rest.split(' ').find(|w| !w.is_empty()).filter(|c| digits(major) && digits(minor) && digits(c) && c.len() == 3)
}

fn ask(addr: &SocketAddr, request: &str, time: Duration) -> Result<Option<Vec<u8>>, Said> {
    let end = Instant::now() + time;
    let mut s = TcpStream::connect_timeout(addr, time).map_err(|e| unconnected(addr, &e))?;
    let mut unsent = request.as_bytes();
    while !unsent.is_empty() {
        let sent = s.set_write_timeout(Some(left(end).ok_or_else(timed_out)?)).and_then(|()| s.write(unsent));
        match sent {
            Ok(0) => return Err(Vec::new()),
            Ok(n) => unsent = &unsent[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => return Err(timed_out()),
            Err(e) => return Err(error(format!("send() failed {}", crate::http::os_error(&e)))),
        }
    }
    let mut answer = vec![0; ANSWER];
    let mut len = 0;
    let mut broken = None;
    loop {
        s.set_read_timeout(Some(left(end).ok_or_else(timed_out)?)).map_err(|e| received(&e))?;
        let read = if len == ANSWER { s.peek(&mut [0]).map(|_| 0) } else { s.read(&mut answer[len..]) };
        match read {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => return Err(timed_out()),
            Err(e) => { broken = Some(received(&e)); break }
        }
    }
    answer.truncate(len);
    let mut lines = Vec::new();
    let (mut at, mut ended) = (0, false);
    while let Some(n) = answer[at..].iter().position(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(&answer[at..at + n]).trim_end_matches('\r').to_string();
        at += n + 1;
        if line.is_empty() { ended = true; break }
        lines.push(line);
    }
    let kind = lines.iter().filter_map(|l| l.split_once(':')).find(|(n, _)| n.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.trim());
    let typed = kind.is_some_and(|v| v.eq_ignore_ascii_case("application/ocsp-response"));
    let fault = match (lines.first(), kind) {
        (Some(status), _) if code(status).is_none() => Some(INVALID.to_string()),
        (None, _) if ended || !answer.iter().zip(b"HTTP/").all(|(a, b)| a == b) => Some(INVALID.to_string()),
        (_, Some(kind)) if !typed => Some(format!("OCSP responder sent invalid \"Content-Type\" header: \"{kind}\"")),
        _ if !ended => Some(CLOSED.to_string()),
        _ => None,
    };
    if broken.is_some() || fault.is_some() { return Err([broken.unwrap_or_default(), fault.map(error).unwrap_or_default()].concat()) }
    let ok = lines.first().and_then(|l| code(l)) == Some("200");
    Ok((ok && typed).then(|| answer[at..].to_vec()))
}

fn unread(body: &[u8]) -> String {
    let nested = |e: &str| format!("d2i_OCSP_RESPONSE() failed (SSL: {e} error:0688010A:asn1 encoding routines::nested asn1 error:Type=OCSP_RESPONSE)");
    match (body, tlv(body)) {
        ([], _) => "d2i_OCSP_RESPONSE() failed (SSL: error:068000E0:asn1 encoding routines::too small)".to_string(),
        (_, None) => nested("error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header"),
        (_, Some((tag, ..))) if tag != 0x30 => nested("error:068000A8:asn1 encoding routines::wrong tag"),
        _ => "d2i_OCSP_RESPONSE() failed".to_string(),
    }
}

fn unsuccessful(status: &[u8]) -> String {
    let n = status.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let name = match n { 1 => "malformedrequest", 2 => "internalerror", 3 => "trylater", 5 => "sigrequired", 6 => "unauthorized", _ => "(UNKNOWN)" };
    format!("OCSP response not successful ({n}: {name})")
}

fn verify(body: &[u8], id: &[u8], issuer: &X509Certificate, now: i64, check: bool) -> Result<(Status, Option<i64>), String> {
    let response = tlv(body).filter(|r| r.0 == 0x30).and_then(|r| items(r.1)).filter(|r| r.first().is_some_and(|s| s.0 == 0x0a)).ok_or_else(|| unread(body))?;
    if response[0].1 != [0] { return Err(unsuccessful(response[0].1)) }
    let Some(bytes) = response.get(1) else { return Err("OCSP_response_get1_basic() failed (SSL: error:1380006C:OCSP routines::no response data)".to_string()) };
    let basic = basic(bytes.1).ok_or("OCSP_response_get1_basic() failed")?;
    let responses = signed(&basic, issuer, now, check).ok_or("OCSP_basic_verify() failed")?;
    let single = responses.iter().filter_map(|r| items(r.1)).find(|r| r.first().is_some_and(|c| c.2 == id)).ok_or("certificate status not found in the OCSP response")?;
    Ok(valid(&single, now).ok_or("OCSP_check_validity() failed")?)
}

type Item<'a> = (u8, &'a [u8], &'a [u8]);

fn basic(bytes: &[u8]) -> Option<Vec<Item<'_>>> {
    const BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
    let bytes = items(tlv(bytes)?.1)?;
    if bytes.first()?.1 != BASIC { return None }
    items(tlv(bytes.get(1)?.1)?.1).filter(|b| b.len() > 2)
}

fn signed<'a>(basic: &[Item<'a>], issuer: &X509Certificate, now: i64, check: bool) -> Option<Vec<Item<'a>>> {
    let (tbs, alg, sig) = (basic.first()?, basic.get(1)?, basic.get(2)?);
    let sent = basic.get(3).and_then(|c| items(tlv(c.1)?.1)).unwrap_or_default();
    let certs: Vec<X509Certificate> = sent.iter().filter_map(|c| X509Certificate::from_der(c.2).ok().map(|c| c.1)).collect();
    let data: Vec<_> = items(tbs.1)?.into_iter().filter(|e| e.0 != 0xa0).collect();
    let (id_of, responses) = (data.first()?, items(data.get(2)?.1)?);
    let names = |c: &&X509Certificate| match id_of.0 { 0xa1 => c.subject().as_raw() == id_of.1, _ => tlv(id_of.1).is_some_and(|k| k.1 == sha1(&c.public_key().subject_public_key.data)) };
    let signer = certs.iter().chain([issuer]).find(names)?;
    let (alg, bits) = (AlgorithmIdentifier::from_der(alg.2).ok()?.1, sig.1.split_first()?);
    x509_parser::verify::verify_signature(signer.public_key(), &alg, &x509_parser::asn1_rs::BitString::new(*bits.0, bits.1), tbs.2).ok()?;
    let itself = signer.subject().as_raw() == issuer.subject().as_raw() && signer.public_key().raw == issuer.public_key().raw;
    let dates = signer.validity();
    let current = dates.not_before.timestamp() <= now && now < dates.not_after.timestamp();
    let delegated = current && signer.issuer().as_raw() == issuer.subject().as_raw() && signer.verify_signature(Some(issuer.public_key())).is_ok() && signer.extended_key_usage().ok().flatten().is_some_and(|e| e.value.ocsp_signing);
    (!check || itself || delegated).then_some(responses)
}

fn valid(single: &[Item], now: i64) -> Option<(Status, Option<i64>)> {
    let status = match single.get(1)?.0 { 0x80 => Status::Good, 0xa1 => Status::Revoked, _ => Status::Unknown };
    let time = |d: &[u8]| chrono::NaiveDateTime::parse_from_str(std::str::from_utf8(d).ok()?, "%Y%m%d%H%M%SZ").ok().map(|t| t.and_utc().timestamp());
    let this = time(single.get(2)?.1)?;
    let next = match single.get(3).filter(|e| e.0 == 0xa0) { Some(e) => Some(time(tlv(e.1)?.1)?), None => None };
    (this <= now + 300 && next.is_none_or(|n| n >= now - 300)).then_some((status, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;

    #[test]
    fn a_zone_drops_its_oldest_answer_when_full() {
        for n in [2, 3, 16, 64] {
            let mut entries: Vec<Entry> = (0..n).map(|_| Entry { valid: 0, head: 0, next: 0, newer: 0, older: 0, root: 0, key: [0; 128], len: 0, status: 0 }).collect();
            let seed = std::hash::RandomState::new();
            let mut table = Table { entries: &mut entries, seed: &seed };
            let mut expected: Vec<(Vec<u8>, Status, i64)> = Vec::new();
            let mut random = 1u64;
            for now in 0..20_000 {
                random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let pick = random >> 33;
                let number = pick % (2 * n as u64);
                let key = vec![number as u8 + 1; 1 + number as usize % 128];
                let at = expected.iter().position(|e| e.0 == key);
                if pick & 0x1000 == 0 {
                    let status = [Status::Good, Status::Revoked, Status::Unknown][(pick >> 13) as usize % 3];
                    let valid = now + (pick >> 16) as i64 % (8 * n as i64);
                    table.store(&key, status, valid);
                    if let Some(at) = at { expected.remove(at); } else if expected.len() == n { expected.remove(0); }
                    expected.push((key, status, valid));
                } else {
                    let found = at.filter(|&at| expected[at].2 > now).map(|at| expected[at].1);
                    if let (Some(at), None) = (at, found) { expected.remove(at); }
                    assert_eq!(table.lookup(&key, now), found, "{n} entries, step {now}");
                }
                assert_eq!((0..n).map(|b| table.chain(b).count()).sum::<usize>(), expected.len(), "{n} entries, step {now}");
            }
        }
    }

    #[test]
    fn reads_and_writes_der() {
        assert_eq!(der(0x04, b"ab"), b"\x04\x02ab");
        let long = der(0x04, &[7; 200]);
        assert_eq!(&long[..3], &[0x04, 0x81, 200]);
        let (tag, content, whole, rest) = tlv(&[&long[..], b"\x05\x00"].concat()).map(|(t, c, w, r)| (t, c.to_vec(), w.to_vec(), r.to_vec())).unwrap();
        assert_eq!((tag, content, whole, rest), (0x04, vec![7; 200], long.clone(), b"\x05\x00".to_vec()));
        assert_eq!(items(b"\x02\x01\x05\x05\x00").unwrap(), vec![(0x02, &[5][..], &[2, 1, 5][..]), (0x05, &[][..], &[5, 0][..])]);
        assert!(items(b"\x02\x05\x01").is_none());
        assert!(tlv(b"\x02\x85\x01\x01\x01\x01\x01").is_none());
    }

    #[test]
    fn checks_nothing_of_a_lone_certificate_and_fails_without_a_responder() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ocsp.pem")).unwrap();
        let ders: Vec<Vec<u8>> = rustls::pki_types::CertificateDer::pem_slice_iter(text.as_bytes()).map(|c| c.unwrap().to_vec()).collect();
        let certs: Vec<X509Certificate> = ders.iter().map(|d| X509Certificate::from_der(d).unwrap().1).collect();
        let ocsp = Ocsp { leaf: true, responder: None, addrs: Vec::new(), cache: None };
        assert_eq!(check(&ocsp, &certs[1..], None, &mut Vec::new()), Ok(()));
        assert_eq!(responder(&certs[0]).as_deref(), Some("http://127.0.0.1:1"));
        let mut lines = Vec::new();
        assert_eq!(check(&ocsp, &certs, None, &mut lines), Err("certificate status request failed"));
        let about = " while requesting certificate status, responder: 127.0.0.1, peer: 127.0.0.1:1";
        assert_eq!(lines, [("error", "recv() failed (111: Connection refused)".into(), about.into()), ("error", CLOSED.to_string(), about.into())]);
        let id = cert_id(&certs[0], &certs[1]);
        assert_eq!(&id[..13], &[0x30, id.len() as u8 - 2, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]);
        let unverified = |body: &[u8]| verify(body, &id, &certs[1], 0, true).unwrap_err();
        assert_eq!(unverified(b"\x30\x03\x0a\x01\x01"), "OCSP response not successful (1: malformedrequest)");
        assert!(unverified(b"").ends_with("::too small)"));
        assert!(unverified(b"garbage").starts_with("d2i_OCSP_RESPONSE() failed (SSL: error:0680009B:"));
        assert!(unverified(b"\x30\x03\x0a\x01\x00").ends_with("::no response data)"));
        assert!(fetch("https://127.0.0.1/", &["127.0.0.1:1".parse().unwrap()], b"", TIMEOUT, &mut Vec::new()).is_none());
        assert_eq!(split("HTTP://127.0.0.1:8081/ocsp"), Some(("127.0.0.1:8081", "/ocsp")));
        assert_eq!(split("Http://127.0.0.1"), Some(("127.0.0.1", "")));
        assert_eq!(split("https://127.0.0.1/"), None);
    }

    #[test]
    fn a_responder_named_in_the_certificate_needs_a_resolver() {
        let mut lines = Vec::new();
        assert_eq!(located("http://127.0.0.1:81/", None, &mut lines), Some(at("http://127.0.0.1:81/")));
        for url in ["https://ocsp.example/", "http://", "http:///ocsp", "http://ocsp.example:0/", "http://unix:/ocsp"] { assert_eq!(located(url, None, &mut lines), None, "{url}") }
        assert_eq!(lines, []);
        assert_eq!(located("http://ocsp.example:81/ocsp", None, &mut lines), None);
        assert_eq!(lines, [("error", "no resolver defined to resolve ocsp.example".into(), " while requesting certificate status, responder: ocsp.example".into())]);
        let (found, mut lines) = (vec!["127.0.0.2:81".parse().unwrap()], Vec::new());
        assert_eq!(relocated("http://ocsp.example:81/ocsp", &found, None, &mut lines), Some(found.clone()));
        assert_eq!(lines, [("warn", "no resolver defined to resolve ocsp.example".into(), " while requesting certificate status, responder: ocsp.example".into())]);
        assert_eq!(relocated("http://127.0.0.1:81/", &found, None, &mut lines), Some(at("http://127.0.0.1:81/")));
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn finds_what_stapling_asks() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ocsp.pem")).unwrap();
        let ders: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(text.as_bytes()).map(|c| c.unwrap()).collect();
        let certs: Vec<X509Certificate> = ders.iter().map(|d| X509Certificate::from_der(d).unwrap().1).collect();
        let id = cert_id(&certs[0], &certs[1]);
        let os = crate::host::Os;
        assert_eq!(stapled(&ders, &[], None, &os), Ok(Some(("http://127.0.0.1:1".to_string(), vec!["127.0.0.1:1".parse().unwrap()], request(&id), id.clone(), ders[1].to_vec()))));
        assert_eq!(stapled(&ders[..1], &ders[1..], Some("http://127.0.0.1:2/"), &os).unwrap().unwrap().0, "http://127.0.0.1:2/");
        assert_eq!(stapled(&ders, &[], Some(""), &os).unwrap().unwrap().0, "http://127.0.0.1:1");
        assert_eq!(stapled(&ders[..1], &[], None, &os), Err("issuer certificate not found for certificate".into()));
        assert_eq!(stapled(&ders[..1], &[], Some("https://127.0.0.1/"), &os), Err("issuer certificate not found for certificate".into()));
        let declined = |url: &str| stapled(&ders, &[], Some(url), &os).unwrap_err();
        assert_eq!(declined("https://127.0.0.1/"), "invalid URL prefix in OCSP responder \"https://127.0.0.1/\" in the certificate");
        assert_eq!(declined("http://"), "invalid URL prefix in OCSP responder \"http://\" in the certificate");
        assert_eq!(declined("http://127.0.0.1:0/"), "invalid port in OCSP responder \"127.0.0.1:0/\" in the certificate");
        assert_eq!(declined("http:///ocsp"), "no host in OCSP responder \"/ocsp\" in the certificate");
        assert_eq!(declined("http://unix:"), "no path in the unix domain socket in OCSP responder \"unix:\" in the certificate");
        assert_eq!(declined("http://[x]/"), "invalid IPv6 address in OCSP responder \"[x]/\" in the certificate");
        assert_eq!(stapled(&ders, &[], Some("HTTP://127.0.0.1:2"), &os).unwrap().unwrap().0, "HTTP://127.0.0.1:2");
        assert!(staple(("http://127.0.0.1:1", &["127.0.0.1:1".parse().unwrap()]), (&request(&id), &id, &ders[1]), true, 0, &mut Vec::new()).is_none());
    }

    fn at(url: &str) -> Vec<SocketAddr> {
        responder_literal(url).into_iter().collect()
    }

    fn responder_at(serve: impl FnOnce(TcpStream) + Send + 'static) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        (url, std::thread::spawn(move || serve(listener.accept().unwrap().0)))
    }

    #[test]
    fn asks_the_next_address_until_one_answers() {
        let unlistened = tokio::net::TcpSocket::new_v4().unwrap();
        unlistened.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let closed = unlistened.local_addr().unwrap();
        let answering = |text: &'static str| responder_at(move |mut s| {
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") {
                let mut b = [0; 512];
                let n = s.read(&mut b).unwrap();
                assert!(n > 0);
                asked.extend_from_slice(&b[..n]);
            }
            assert!(String::from_utf8(asked).unwrap().ends_with("\r\nHost: ocsp.example\r\n\r\n"));
            s.write_all(text.as_bytes()).unwrap();
        });
        let good = "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n\r\nanswer";
        for (first, second, said) in [("HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\nno", Some(&b"answer"[..]), vec!["OCSP responder sent invalid \"Content-Type\" header: \"text/html\""]), ("HTTP/1.0 200 OK\r\n", Some(b"answer"), vec![CLOSED]), ("garbage\r\n\r\n", Some(b"answer"), vec![INVALID]), ("HTTP/1.0 404 Not Found\r\n\r\n", None, Vec::new())] {
            let ((bad, one), (last, two)) = (answering(first), answering(good));
            let addrs = [vec![closed], at(&bad), at(&last)].concat();
            let mut lines = Vec::new();
            let fetched = fetch("http://ocsp.example:8081/", &addrs, b"request", Duration::from_secs(10), &mut lines);
            assert_eq!(fetched.as_ref().map(|f| &f.0[..]), second, "{first}");
            assert_eq!(lines.iter().map(|l| l.1.as_str()).skip(2).collect::<Vec<_>>(), said);
            if second.is_none() { assert!(fetch("http://ocsp.example/", &at(&last), b"request", Duration::from_secs(10), &mut Vec::new()).is_some()) }
            one.join().unwrap();
            two.join().unwrap();
        }
    }

    #[test]
    fn a_request_ends_after_its_time_although_bytes_keep_coming() {
        let (url, served) = responder_at(|mut s| {
            for _ in 0..60 {
                if s.write_all(b"H").is_err() { break }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let mut lines = Vec::new();
        assert!(fetch(&url, &at(&url), b"request", Duration::from_millis(500), &mut lines).is_none());
        assert_eq!(lines[0].1, "OCSP responder timed out (110: Connection timed out)");
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(500) && took < Duration::from_secs(2), "{took:?}");
        served.join().unwrap();
    }

    #[test]
    fn a_request_ends_after_its_time_when_the_responder_does_not_read() {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let (url, served) = responder_at(move |s| {
            let _ = wait.recv_timeout(Duration::from_secs(5));
            drop(s);
        });
        let start = Instant::now();
        assert!(fetch(&(url.clone() + &"a".repeat(16 << 20)), &at(&url), b"request", Duration::from_millis(500), &mut Vec::new()).is_none());
        let took = start.elapsed();
        assert!(took < Duration::from_secs(4), "{took:?}");
        drop(done);
        served.join().unwrap();
    }

    #[test]
    fn takes_an_answer_in_pieces_within_the_time() {
        let (url, served) = responder_at(|mut s| {
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") {
                let mut b = [0; 512];
                let n = s.read(&mut b).unwrap();
                assert!(n > 0);
                asked.extend_from_slice(&b[..n]);
            }
            for piece in [&b"HTTP/1.0 200 OK\r\nContent-"[..], b"Type: application/ocsp-response\r\n\r\nan", b"sw", b"er"] {
                s.write_all(piece).unwrap();
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        assert_eq!(fetch(&url, &at(&url), b"request", Duration::from_secs(10), &mut Vec::new()).map(|f| f.0).as_deref(), Some(&b"answer"[..]));
        served.join().unwrap();
    }
}
