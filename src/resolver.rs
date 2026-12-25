use std::collections::{BTreeMap, HashMap};
use std::future::poll_fn;
use std::hash::Hash;
use std::io::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

pub use twinx_engine::resolver::*;

const RESEND: Duration = Duration::from_secs(5);
const UNUSED: Duration = Duration::from_secs(30);
const EMPTY: Duration = Duration::from_secs(10);
const STEPS: usize = 128;
const NOT_FOUND: u16 = 3;
const TIMED_OUT: u16 = 110;
const FOREVER: Duration = Duration::from_secs(u32::MAX as u64);

const PTR: u16 = 12;
const SRV: u16 = 33;

#[derive(Debug)]
pub struct Resolver {
    servers: Vec<SocketAddr>,
    valid: Option<Duration>,
    types: Vec<u16>,
    next: AtomicUsize,
    cache: Mutex<Kept<String, Vec<IpAddr>>>,
    names: Mutex<Kept<IpAddr, String>>,
    asking: Mutex<HashMap<String, watch::Receiver<Option<Step>>>>,
    services: Mutex<Kept<String, Vec<Record>>>,
    asking_services: Mutex<HashMap<String, watch::Receiver<Option<Records>>>>,
    pub(crate) logs: OnceLock<Vec<(Arc<crate::log::Log>, usize)>>,
}

#[derive(Debug)]
struct Kept<K, V> {
    found: HashMap<K, (V, Instant, u64)>,
    used: BTreeMap<u64, (K, Instant)>,
    uses: u64,
}

impl<K: Clone + Eq + Hash, V: Clone> Kept<K, V> {
    fn new() -> Kept<K, V> {
        Kept { found: HashMap::new(), used: BTreeMap::new(), uses: 0 }
    }

    fn get<Q: Eq + Hash + ?Sized>(&mut self, key: &Q, now: Instant) -> Option<(V, Instant)> where K: std::borrow::Borrow<Q> {
        let valid = self.found.get_mut(key).filter(|(_, until, _)| *until > now).map(|(value, until, at)| {
            if let Some((key, _)) = self.used.remove(at) {
                self.uses += 1;
                *at = self.uses;
                self.used.insert(*at, (key, now + UNUSED));
            }
            (value.clone(), *until)
        });
        self.expire(now);
        valid
    }

    fn insert(&mut self, key: K, value: V, until: Instant, now: Instant) {
        self.uses += 1;
        self.used.insert(self.uses, (key.clone(), now + UNUSED));
        if let Some((_, _, at)) = self.found.insert(key, (value, until, self.uses)) { self.used.remove(&at); }
    }

    fn expire(&mut self, now: Instant) {
        for _ in 0..2 {
            let Some(oldest) = self.used.first_entry().filter(|e| now > e.get().1) else { return };
            let (key, _) = oldest.remove();
            self.found.remove(&key);
        }
    }
}

type Step = Result<(Vec<IpAddr>, Option<String>, Instant), u16>;

type Records = Result<(Vec<Record>, Instant), u16>;

type Asking<T> = Mutex<HashMap<String, watch::Receiver<Option<T>>>>;

struct InFlight<'a, T> {
    asking: &'a Asking<T>,
    name: &'a str,
    answer: watch::Sender<Option<T>>,
}

impl<T> Drop for InFlight<'_, T> {
    fn drop(&mut self) {
        let mut asking = self.asking.lock().unwrap();
        if asking.get(self.name).is_some_and(|rx| rx.same_channel(&self.answer.subscribe())) { asking.remove(self.name); }
    }
}

async fn shared<T: Clone, F: Future<Output = T>>(asking: &Asking<T>, name: &str, deadline: Instant, ask: impl Fn() -> F) -> Option<T> {
    loop {
        let waiting = {
            let mut map = asking.lock().unwrap();
            match map.get(name).filter(|rx| rx.has_changed().is_ok()) {
                Some(rx) => Err(rx.clone()),
                None => {
                    let (tx, rx) = watch::channel(None);
                    map.insert(name.to_string(), rx);
                    Ok(InFlight { asking, name, answer: tx })
                }
            }
        };
        match waiting {
            Ok(inflight) => {
                let answer = ask().await;
                inflight.answer.send_replace(Some(answer.clone()));
                return Some(answer);
            }
            Err(mut rx) => match tokio::time::timeout_at(deadline.into(), rx.wait_for(Option::is_some)).await {
                Err(_) => return None,
                Ok(Ok(answer)) => return answer.clone(),
                Ok(Err(_)) => continue,
            },
        }
    }
}

fn after(valid: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(valid).unwrap_or_else(|| now + FOREVER)
}

#[derive(Debug, PartialEq)]
enum Reply {
    Ignore,
    Truncated,
    Failed(u16),
    NotFound,
    Found(Vec<IpAddr>, Option<String>, u32),
    Named(String, u32),
    Services(Vec<Record>, Option<String>, u32),
}

type Record = (u16, u16, u16, String);

pub type Service = (SocketAddr, u16, u16);

impl Resolver {
    pub fn new(Params { servers, valid, types }: Params) -> Resolver {
        Resolver { servers, valid, types, next: AtomicUsize::new(0), cache: Mutex::new(Kept::new()), names: Mutex::new(Kept::new()), asking: Mutex::new(HashMap::new()), services: Mutex::new(Kept::new()), asking_services: Mutex::new(HashMap::new()), logs: OnceLock::new() }
    }

    pub async fn resolve(&self, name: &str, timeout: Duration) -> Option<Vec<IpAddr>> {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        if !queried(&name) { return None; }
        self.lookup(&name, Instant::now() + timeout, 0).await.ok().map(|(addrs, _)| addrs).filter(|addrs| !addrs.is_empty())
    }

    pub async fn renew(&self, name: &str, timeout: Duration, log: bool) -> (Option<Vec<IpAddr>>, Instant) {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let found = if queried(&name) { self.lookup(&name, Instant::now() + timeout, 0).await } else { Err(NOT_FOUND) };
        if let Some(state) = state(&found).filter(|_| log) { self.unresolved(&name, state, "") }
        match found {
            Ok((addrs, until)) => (Some(addrs), until),
            Err(_) => (None, after(self.valid.unwrap_or(EMPTY))),
        }
    }

    fn unresolved(&self, what: &str, state: u16, about: &str) {
        let msg = format!("{what} could not be resolved ({state}: {})", reason(state));
        crate::http::log_about(self.logs.get().map_or(&[], Vec::as_slice), "error", &msg, (0, &format!("{about}\n")));
    }

    pub async fn service(&self, name: &str, timeout: Duration, log: Option<(&str, &str)>) -> (Option<Vec<Service>>, Instant) {
        let failed = (None, after(self.valid.unwrap_or(EMPTY)));
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let log = log.map(|(service, host)| (service, host.strip_suffix('.').unwrap_or(host)));
        let unresolved = |state| if let Some((service, host)) = log { self.unresolved(&format!("service {service} of {host}"), state, "") };
        let cached = self.services.lock().unwrap().get(&name, Instant::now());
        let (mut records, mut until) = match cached {
            Some(found) => found,
            None => match shared(&self.asking_services, &name, Instant::now() + timeout, || self.ask_service(&name, timeout)).await.unwrap_or(Err(TIMED_OUT)) {
                Ok(found) => {
                    self.services.lock().unwrap().insert(name.clone(), found.0.clone(), found.1, Instant::now());
                    found
                }
                Err(state) => { unresolved(state); return failed }
            },
        };
        if records.is_empty() { unresolved(NOT_FOUND); return (Some(Vec::new()), until) }
        records.sort_by_key(|r| r.0);
        let (mut found, mut states) = (Vec::new(), Vec::new());
        for (_, _, _, target) in &records {
            let target = target.to_ascii_lowercase();
            let answer = if queried(&target) { self.lookup(&target, Instant::now() + timeout, 0).await } else { Err(NOT_FOUND) };
            let state = state(&answer);
            if let (Some(state), Some((service, host))) = (state, log) { self.unresolved(&target, state, &format!(" while resolving service {service} of {host}")) }
            states.extend(state);
            found.push(answer.ok().map(|(a, u)| { if !a.is_empty() { until = until.min(u) } a }));
        }
        if found.iter().all(|f| f.as_ref().is_none_or(Vec::is_empty)) {
            unresolved(if states.contains(&NOT_FOUND) { NOT_FOUND } else { states[0] });
            return (found.iter().any(Option::is_some).then(Vec::new), until)
        }
        let mut random = [0u8; 8];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
        (Some(ordered(&records, &found, u64::from_le_bytes(random))), until)
    }

    async fn ask_service(&self, name: &str, timeout: Duration) -> Records {
        let mut asked = name.to_string();
        let mut depth = 0;
        loop {
            if !queried(&asked) { return Err(NOT_FOUND) }
            let first = self.next.fetch_add(1, Ordering::Relaxed);
            match self.query(&asked, &[SRV], first, Instant::now() + timeout).await.pop() {
                Some(Reply::Services(records, Some(alias), _)) if records.is_empty() && depth < 10 => { asked = alias; depth += 1 }
                Some(Reply::Services(records, _, ttl)) => return Ok((records, after(self.valid.unwrap_or(if ttl == u32::MAX { EMPTY } else { Duration::from_secs(ttl as u64) })))),
                Some(Reply::NotFound) => return Ok((Vec::new(), after(self.valid.unwrap_or(EMPTY)))),
                Some(Reply::Failed(state)) => return Err(state),
                _ => return Err(TIMED_OUT),
            }
        }
    }

    pub async fn reverse(&self, ip: IpAddr, timeout: Duration) -> Result<String, bool> {
        let cached = self.names.lock().unwrap().get(&ip, Instant::now());
        if let Some((name, _)) = cached { return Ok(name) }
        let first = self.next.fetch_add(1, Ordering::Relaxed);
        match self.query(&arpa(ip), &[PTR], first, Instant::now() + timeout).await.pop() {
            Some(Reply::Named(name, ttl)) => {
                let until = after(self.valid.unwrap_or(Duration::from_secs(ttl as u64)));
                self.names.lock().unwrap().insert(ip, name.clone(), until, Instant::now());
                Ok(name)
            }
            Some(Reply::NotFound) => Err(true),
            _ => Err(false),
        }
    }

    async fn lookup(&self, name: &str, deadline: Instant, depth: usize) -> Result<(Vec<IpAddr>, Instant), u16> {
        if depth > 10 { return Err(NOT_FOUND); }
        let cached = self.cache.lock().unwrap().get(name, Instant::now());
        if let Some((addrs, until)) = cached { return Ok((rotated(addrs, random()), until)) }
        let (addrs, cname, until) = shared(&self.asking, name, deadline, || self.ask(name, deadline)).await.unwrap_or(Err(TIMED_OUT))?;
        let (addrs, until) = match cname.filter(|_| addrs.is_empty()) {
            Some(alias) => Box::pin(self.lookup(&alias, deadline, depth + 1)).await.map(|(a, u)| (a, u.min(until)))?,
            None if addrs.is_empty() => return Ok((addrs, until)),
            None => (addrs, until),
        };
        self.cache.lock().unwrap().insert(name.to_string(), addrs.clone(), until, Instant::now());
        Ok((addrs, until))
    }

    async fn ask(&self, name: &str, deadline: Instant) -> Step {
        let first = self.next.fetch_add(1, Ordering::Relaxed);
        let replies = self.query(name, &self.types, first, deadline).await;
        let last = replies.iter().rev().find_map(|r| match r { Reply::Failed(state) => Some(*state), Reply::NotFound => Some(NOT_FOUND), _ => None }).unwrap_or(TIMED_OUT);
        let (mut addrs, mut cname, mut ttl) = (Vec::new(), None, u32::MAX);
        for reply in replies {
            let (found, alias, t) = match reply { Reply::Found(found, alias, t) => (found, alias, t), Reply::NotFound => (Vec::new(), None, u32::MAX), _ => return Err(last) };
            cname = alias.filter(|_| found.is_empty());
            ttl = if found.is_empty() && cname.is_none() { ttl } else { ttl.min(t) };
            addrs.extend(found);
        }
        addrs.sort_by_key(IpAddr::is_ipv6);
        let valid = if ttl == u32::MAX { EMPTY } else { Duration::from_secs(ttl as u64) };
        Ok((addrs, cname, after(self.valid.unwrap_or(valid))))
    }

    async fn query(&self, name: &str, types: &[u16], first: usize, deadline: Instant) -> Vec<Reply> {
        let Some(ids) = ids(types.len()) else { return types.iter().map(|_| Reply::Failed(TIMED_OUT)).collect() };
        let queries: Vec<_> = types.iter().zip(ids).map(|(&qtype, id)| (qtype, id, encode(id, name, qtype))).collect();
        let (mut replies, mut waiting) = (Vec::new(), (0..queries.len()).collect::<Vec<_>>());
        let mut sockets: Vec<Option<UdpSocket>> = self.servers.iter().map(|_| None).collect();
        let mut buf = [0u8; 4096];
        let mut retry = true;
        for (at, server) in self.servers.iter().enumerate().cycle().skip(first % self.servers.len()) {
            let sent = send(&mut sockets[at], server, waiting.iter().map(|&i| &queries[i].2[..])).await;
            if let Err((severity, said)) = &sent {
                let about = format!(" while resolving, resolver: {server}\n");
                crate::http::log_about(self.logs.get().map_or(&[], Vec::as_slice), severity, said, (0, &about));
            }
            if std::mem::take(&mut retry) && sent.is_err() { continue }
            let resend = (Instant::now() + RESEND).min(deadline);
            while let Some(left) = resend.checked_duration_since(Instant::now()).filter(|d| !d.is_zero() && !waiting.is_empty()) {
                let Ok(n) = tokio::time::timeout(left, receive(&mut sockets, &mut buf)).await else { break };
                let Some((at, reply)) = waiting.iter().enumerate().map(|(at, &i)| (at, decode(&buf[..n], queries[i].1, name, queries[i].0))).find(|(_, r)| *r != Reply::Ignore) else { continue };
                let (qtype, id, query) = &queries[waiting.remove(at)];
                let reply = if reply == Reply::Truncated { tcp(server, query, deadline).await.map_or(Reply::Failed(TIMED_OUT), |a| decode(&a, *id, name, *qtype)) } else { reply };
                replies.push(reply);
            }
            if waiting.is_empty() || Instant::now() >= deadline { break; }
        }
        replies.resize_with(queries.len(), || Reply::Failed(TIMED_OUT));
        replies
    }
}

type Unsent = (&'static str, String);

fn unsent(severity: &'static str, call: &str, error: &Error) -> Unsent {
    (severity, format!("{call} failed {}", crate::http::os_error(error)))
}

fn send_severity(error: &Error) -> &'static str {
    match error.raw_os_error() {
        Some(libc::ECONNRESET | libc::EPIPE | libc::ENOTCONN | libc::ETIMEDOUT | libc::ECONNREFUSED | libc::ENETDOWN | libc::ENETUNREACH | libc::EHOSTDOWN | libc::EHOSTUNREACH) => "error",
        _ => "alert",
    }
}

fn connect(server: &SocketAddr) -> Result<UdpSocket, Unsent> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(*server), socket2::Type::DGRAM, None).map_err(|e| unsent("alert", "socket()", &e))?;
    socket.set_nonblocking(true).map_err(|e| unsent("alert", "ioctl(FIONBIO)", &e))?;
    socket.connect(&(*server).into()).map_err(|e| unsent("crit", "connect()", &e))?;
    UdpSocket::from_std(socket.into()).map_err(|e| unsent("alert", "epoll_ctl()", &e))
}

async fn send<'a>(socket: &mut Option<UdpSocket>, server: &SocketAddr, queries: impl Iterator<Item = &'a [u8]>) -> Result<(), Unsent> {
    let connected = match socket.take() {
        Some(connected) => connected,
        None => connect(server)?,
    };
    for query in queries { connected.send(query).await.map_err(|e| unsent(send_severity(&e), "send()", &e))?; }
    *socket = Some(connected);
    Ok(())
}

async fn receive(sockets: &mut [Option<UdpSocket>], buf: &mut [u8]) -> usize {
    poll_fn(|cx| {
        for socket in sockets.iter_mut() {
            let Some(connected) = socket else { continue };
            let mut read = ReadBuf::new(buf);
            match connected.poll_recv(cx, &mut read) {
                Poll::Ready(Ok(())) => return Poll::Ready(read.filled().len()),
                Poll::Ready(Err(_)) => *socket = None,
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }).await
}

async fn tcp(server: &SocketAddr, query: &[u8], deadline: Instant) -> Option<Vec<u8>> {
    let exchange = async {
        let mut s = TcpStream::connect(server).await.ok()?;
        let mut len = (query.len() as u16).to_be_bytes().to_vec();
        len.extend_from_slice(query);
        s.write_all(&len).await.ok()?;
        let mut n = [0u8; 2];
        s.read_exact(&mut n).await.ok()?;
        let mut answer = vec![0u8; u16::from_be_bytes(n) as usize];
        s.read_exact(&mut answer).await.ok()?;
        Some(answer)
    };
    tokio::time::timeout_at(deadline.into(), exchange).await.ok()?
}

fn ordered(records: &[Record], found: &[Option<Vec<IpAddr>>], random: u64) -> Vec<Service> {
    let addrs = |k: usize| found[k].as_deref().unwrap_or_default();
    let mut out = Vec::new();
    let mut i = 0;
    while i < records.len() {
        let j = i + records[i..].iter().take_while(|r| r.0 == records[i].0).count();
        let share = |k: usize| addrs(k).len() as u64 * u64::from(records[k].1);
        let total: u64 = (i..j).map(share).sum();
        if total > 0 {
            let (mut w, mut k) = (random % total, i);
            while w >= share(k) { w -= share(k); k += 1 }
            for _ in i..j {
                out.extend(addrs(k).iter().map(|&ip| (SocketAddr::new(ip, records[k].2), records[k].1, records[k].0)));
                k = if k + 1 == j { i } else { k + 1 };
            }
        }
        i = j;
    }
    out
}

fn random() -> [u32; 3] {
    let mut bytes = [0u8; 12];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
    std::array::from_fn(|i| u32::from_le_bytes(std::array::from_fn(|j| bytes[i * 4 + j])))
}

fn rotated(addrs: Vec<IpAddr>, [all, four, six]: [u32; 3]) -> Vec<IpAddr> {
    let by = |random: u32, len: usize| (random as usize).checked_rem(len).unwrap_or(0);
    let (mut v4, mut v6): (Vec<_>, Vec<_>) = addrs.into_iter().partition(IpAddr::is_ipv4);
    let (fours, sixes) = (v4.len(), v6.len());
    v4.rotate_left(by(four, fours));
    v6.rotate_left(by(six, sixes));
    v4.append(&mut v6);
    v4.rotate_right(by(all, fours + sixes));
    v4
}

fn arpa(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => { let [a, b, c, d] = v4.octets(); format!("{d}.{c}.{b}.{a}.in-addr.arpa") }
        IpAddr::V6(v6) => v6.octets().iter().rev().map(|b| format!("{:x}.{:x}.", b & 0xf, b >> 4)).collect::<String>() + "ip6.arpa",
    }
}

pub fn service_name(service: &str, host: &str) -> String {
    if service.starts_with('_') { format!("{service}.{host}") } else { format!("_{service}._tcp.{host}") }
}

fn state(found: &Result<(Vec<IpAddr>, Instant), u16>) -> Option<u16> {
    match found {
        Ok((addrs, _)) => addrs.is_empty().then_some(NOT_FOUND),
        Err(state) => Some(*state),
    }
}

fn reason(state: u16) -> &'static str {
    match state {
        1 => "Format error",
        2 => "Server failure",
        NOT_FOUND => "Host not found",
        4 => "Unimplemented",
        5 => "Operation refused",
        TIMED_OUT => "Operation timed out",
        _ => "Unknown error",
    }
}

fn queried(name: &str) -> bool {
    name.split('.').all(|l| (1..=255).contains(&l.len()))
}

fn ids(count: usize) -> Option<Vec<u16>> {
    let random = ring::rand::SystemRandom::new();
    let mut ids = Vec::with_capacity(count);
    while ids.len() < count {
        let mut id = [0u8; 2];
        ring::rand::SecureRandom::fill(&random, &mut id).ok()?;
        let id = u16::from_be_bytes(id);
        if !ids.contains(&id) { ids.push(id) }
    }
    Some(ids)
}

fn encode(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    name.split('.').filter(|l| !l.is_empty()).for_each(|l| { q.push(l.len() as u8); q.extend_from_slice(l.as_bytes()); });
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

fn name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut labels, mut end) = (Vec::new(), None);
    for _ in 0..STEPS {
        let len = *msg.get(at)? as usize;
        if len & 0xc0 == 0xc0 {
            end = end.or(Some(at + 2));
            at = ((len & 0x3f) << 8) | *msg.get(at + 1)? as usize;
            continue;
        }
        if len == 0 { return Some((labels.join(".").to_ascii_lowercase(), end.unwrap_or(at + 1))); }
        labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).into_owned());
        at += 1 + len;
    }
    None
}

fn skip(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)? as usize;
        if len & 0xc0 != 0 { return Some(at + 2) }
        if len == 0 { return Some(at + 1) }
        at += 1 + len;
    }
}

fn decode(msg: &[u8], id: u16, asked: &str, qtype: u16) -> Reply {
    answer(msg, id, asked, qtype).unwrap_or(Reply::Ignore)
}

fn answer(msg: &[u8], id: u16, asked: &str, qtype: u16) -> Option<Reply> {
    let word = |at: usize| msg.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let flags = word(2)?;
    if word(0)? != id || flags & 0x8000 == 0 || word(4)? != 1 { return Some(Reply::Ignore); }
    let (question, at) = name(msg, 12)?;
    let rcode = flags & 0xf;
    if question != asked || rcode == 1 { return Some(Reply::Ignore); }
    if rcode == 3 { return Some(Reply::NotFound); }
    if rcode != 0 { return Some(Reply::Failed(if rcode > 5 { TIMED_OUT } else { rcode })); }
    if flags & 0x0200 != 0 { return Some(Reply::Truncated); }
    if qtype == PTR { return Some(pointer(msg, at + 4, word(6)?)) }
    let (mut at, mut addrs, mut alias, mut ttl) = (at + 4, Vec::new(), None, u32::MAX);
    let mut records = Vec::new();
    for _ in 0..word(6)? {
        let next = skip(msg, at)?;
        let (kind, len) = (word(next)?, word(next + 8)? as usize);
        let rdata = msg.get(next + 10..next + 10 + len)?;
        let record_ttl = u32::from_be_bytes(msg.get(next + 4..next + 8)?.try_into().ok()?);
        match kind {
            A if qtype == A => addrs.push(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).ok()?))),
            AAAA if qtype == AAAA => addrs.push(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?))),
            5 => alias = Some(next + 10),
            SRV if qtype == SRV && len >= 7 => records.push((word(next + 10)?, word(next + 12)?.max(1), word(next + 14)?, name(msg, next + 16)?.0)),
            _ => {}
        }
        ttl = if [qtype, 5].contains(&kind) { ttl.min(record_ttl) } else { ttl };
        at = next + 10 + len;
    }
    let cname = match alias.filter(|_| addrs.is_empty() && records.is_empty()) { Some(at) => Some(name(msg, at)?.0), None => None };
    if qtype == SRV { return Some(Reply::Services(records, cname, ttl)) }
    Some(Reply::Found(addrs, cname, ttl))
}

fn pointer(msg: &[u8], mut at: usize, count: u16) -> Reply {
    let word = |at: usize| msg.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    for _ in 0..count {
        let Some(next) = skip(msg, at) else { return Reply::Failed(TIMED_OUT) };
        let (Some(kind), Some(len), Some(ttl)) = (word(next), word(next + 8), msg.get(next + 4..next + 8)) else { return Reply::Failed(TIMED_OUT) };
        if kind == PTR {
            let found = (len > 0).then(|| name(msg, next + 10)).flatten();
            return found.map_or(Reply::Failed(TIMED_OUT), |(host, _)| Reply::Named(host, u32::from_be_bytes([ttl[0], ttl[1], ttl[2], ttl[3]])));
        }
        at = next + 10 + usize::from(len);
    }
    Reply::Failed(TIMED_OUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::block_on;

    fn reply(flags: u16, records: &[(u16, u32, &[u8])]) -> Vec<u8> {
        let mut m = vec![0, 7];
        m.extend_from_slice(&flags.to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, records.len() as u8, 0, 0, 0, 0, 1, b'a', 1, b'b', 0, 0, 1, 0, 1]);
        for (kind, ttl, rdata) in records {
            m.extend_from_slice(&[0xc0, 12]);
            m.extend_from_slice(&kind.to_be_bytes());
            m.extend_from_slice(&[0, 1]);
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(rdata);
        }
        m
    }

    #[test]
    fn names_queried() {
        assert!(queried("a.example.com") && queried(&"d".repeat(255)));
        for name in ["", "a.example.com.", ".a.b", "a..b", &"d".repeat(256)] { assert!(!queried(name), "{name}"); }
    }

    #[test]
    fn encodes_queries() {
        assert_eq!(encode(0x1234, "a.bc", A), vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 2, b'b', b'c', 0, 0, 1, 0, 1]);
        assert_eq!(&encode(0x1234, "a.bc", AAAA)[18..], &[0, 28, 0, 1]);
    }

    #[test]
    fn decodes_answers() {
        let a = reply(0x8180, &[(1, 30, &[127, 0, 0, 1]), (1, 20, &[127, 0, 0, 2])]);
        assert_eq!(decode(&a, 7, "a.b", A), Reply::Found(vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()], None, 20));
        assert_eq!(decode(&a, 7, "a.b", AAAA), Reply::Found(vec![], None, u32::MAX));
        let six = reply(0x8180, &[(28, 5, &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]);
        assert_eq!(decode(&six, 7, "a.b", AAAA), Reply::Found(vec!["fe80::1".parse().unwrap()], None, 5));
        let alias = reply(0x8180, &[(39, 1, &[0]), (5, 9, &[1, b'c', 0xc0, 14])]);
        assert_eq!(decode(&alias, 7, "a.b", A), Reply::Found(vec![], Some("c.b".into()), 9));
        assert_eq!(decode(&a, 8, "a.b", A), Reply::Ignore);
        assert_eq!(decode(&a, 7, "x.b", A), Reply::Ignore);
        assert_eq!(decode(&a[..a.len() - 1], 7, "a.b", A), Reply::Ignore);
        assert_eq!(decode(&reply(0x8181, &[]), 7, "a.b", A), Reply::Ignore);
        assert_eq!(decode(&reply(0x8182, &[]), 7, "a.b", A), Reply::Failed(2));
        assert_eq!(decode(&reply(0x8380, &[]), 7, "a.b", A), Reply::Truncated);
        assert_eq!(decode(&reply(0x8180, &[(1, 1, &[1, 2])]), 7, "a.b", A), Reply::Ignore);
        assert_eq!(decode(&reply(0x8183, &[]), 7, "a.b", PTR), Reply::NotFound);
        assert_eq!(decode(&reply(0x8180, &[(5, 1, &[1, b'c', 0xc0, 14]), (12, 60, &[1, b'h', 0])]), 7, "a.b", PTR), Reply::Named("h".into(), 60));
        assert_eq!(decode(&reply(0x8180, &[(12, 60, &[])]), 7, "a.b", PTR), Reply::Failed(TIMED_OUT));
        assert_eq!(decode(&reply(0x8180, &[(39, 60, &[1, b'h', 0])]), 7, "a.b", PTR), Reply::Failed(TIMED_OUT));
        assert_eq!(arpa("127.0.0.1".parse().unwrap()), "1.0.0.127.in-addr.arpa");
        assert!(arpa("::1".parse().unwrap()).starts_with("1.0.0.0.") && arpa("::1".parse().unwrap()).ends_with(".0.ip6.arpa"));
    }

    fn chained(hops: usize, label: usize) -> Vec<u8> {
        let mut m = reply(0x8180, &[]);
        let run_at = m.len();
        let room = 0x3fff - run_at - 64 - 2 * hops;
        let mut run = Vec::new();
        while run.len() + 1 + label < room { run.push(label as u8); run.extend(std::iter::repeat_n(b'a', label)); }
        let record = |owner: &[u8], kind: u16, rdata: &[u8]| [owner, &kind.to_be_bytes(), &[0, 1, 0, 0, 0, 60], &(rdata.len() as u16).to_be_bytes(), rdata].concat();
        let ptr = |at: usize| (0xc000 | at as u16).to_be_bytes();
        m.extend(record(&[&run[..], &[0]].concat(), 16, &[0]));
        let chain_at = m.len() + 12;
        let mut chain = ptr(run_at).to_vec();
        for i in 1..hops - 1 { chain.extend(ptr(chain_at + 2 * (i - 1))); }
        let last = chain_at + chain.len() - 2;
        m.extend(record(&ptr(run_at), 65280, &chain));
        let found = record(&ptr(12), 1, &[127, 0, 0, 1]);
        let filler = record(&ptr(last), 65280, &[]);
        let count = (65535 - m.len() - found.len()) / filler.len();
        for _ in 0..count { m.extend_from_slice(&filler); }
        m.extend(found);
        m[6..8].copy_from_slice(&((2 + count + 1) as u16).to_be_bytes());
        m
    }

    #[test]
    fn decodes_a_long_answer_of_compressed_names_quickly() {
        for (hops, label) in [(64, 1), (64, 63), (128, 1), (128, 63)] {
            let msg = chained(hops, label);
            let started = Instant::now();
            assert_eq!(decode(&msg, 7, "a.b", A), Reply::Found(vec!["127.0.0.1".parse().unwrap()], None, 60), "{hops} hops, {label}-byte labels");
            assert!(started.elapsed() < Duration::from_millis(50), "{hops} hops, {label}-byte labels took {:?}", started.elapsed());
        }
    }

    #[test]
    fn pointer_loops_end() {
        assert_eq!(name(&[0xc0, 0], 0), None);
        assert_eq!(name(&[1, b'A', 0xc0, 4, 0], 0), Some(("a".into(), 4)));
    }

    fn labels(count: usize) -> Vec<u8> {
        [1, b'c'].repeat(count).into_iter().chain([0]).collect()
    }

    fn target(name: &[u8]) -> Vec<u8> {
        [&[0, 1, 0, 5, 0, 80], name].concat()
    }

    #[test]
    fn names_have_at_most_the_labels_and_pointers_nginx_takes() {
        let named = |n: usize| vec!["c"; n].join(".");
        assert_eq!(name(&labels(127), 0), Some((named(127), 255)));
        assert_eq!(name(&labels(128), 0), None);
        let pointed = |n: usize| [labels(n), vec![0xc0, 0]].concat();
        assert_eq!(name(&pointed(126), 253), Some((named(126), 255)));
        assert_eq!(name(&pointed(127), 255), None);
        let pointers = |n: usize| (0..n).fold(vec![0, 0], |m, i| [m, vec![0xc0, 2 * i as u8]].concat());
        assert_eq!(name(&pointers(127), 254), Some((String::new(), 256)));
        assert_eq!(name(&pointers(128), 256), None);
        assert_eq!(name(&[63; 64 * 127], 0), None);
        let long = [[&[63][..], &[b'c'; 63]].concat().repeat(127), vec![0]].concat();
        assert_eq!(name(&long, 0).map(|(n, end)| (n.len(), end)), Some((64 * 127 - 1, long.len())));
        assert_eq!(name(&long[..long.len() - 1], 0), None);
    }

    #[test]
    fn an_answer_with_a_name_of_too_many_labels_is_ignored() {
        let services = |rdata: &[u8]| decode(&reply(0x8180, &[(SRV, 30, &srv(1, 5, 80)), (SRV, 30, rdata)]), 7, "a.b", SRV);
        assert!(matches!(services(&target(&labels(127))), Reply::Services(r, None, 30) if r.len() == 2));
        assert_eq!(services(&target(&labels(128))), Reply::Ignore);
        let compressed = services(&target(&[1, b't', 0xc0, 14]));
        assert_eq!(compressed, Reply::Services(vec![(1, 5, 80, "a.b".into()), (1, 5, 80, "t.b".into())], None, 30));
        let alias = labels(128);
        assert_eq!(decode(&reply(0x8180, &[(5, 30, &alias)]), 7, "a.b", A), Reply::Ignore);
        assert_eq!(decode(&reply(0x8180, &[(5, 30, &alias), (A, 30, &[127, 0, 0, 1])]), 7, "a.b", A), Reply::Found(vec!["127.0.0.1".parse().unwrap()], None, 30));
        assert!(matches!(decode(&reply(0x8180, &[(5, 30, &alias), (SRV, 30, &srv(1, 5, 80))]), 7, "a.b", SRV), Reply::Services(r, None, 30) if r.len() == 1));
    }

    #[test]
    fn services_that_point_into_one_long_chain_of_labels_are_ignored() {
        let chain = labels(8000);
        let to = |at: usize| target(&(0xc000 | at as u16).to_be_bytes());
        let answer = |at: usize| {
            let mut records: Vec<(u16, u32, &[u8])> = vec![(16, 30, &chain)];
            let rdata = to(at);
            records.extend(std::iter::repeat_n((SRV, 30, &rdata[..]), 200));
            decode(&reply(0x8180, &records), 7, "a.b", SRV)
        };
        let start = reply(0x8180, &[]).len() + 12;
        assert_eq!(answer(start), Reply::Ignore);
        assert_eq!(answer(start + 2 * (8000 - 127)), Reply::Ignore);
        assert!(matches!(answer(start + 2 * (8000 - 126)), Reply::Services(r, None, 30) if r.len() == 200));
    }

    fn checked(args: &[String]) -> Result<Params, String> {
        Params::parse(args, "", &crate::host::Os, false, &mut crate::config::Notes::default())
    }

    struct Asking(Resolver, SocketAddr);

    impl std::ops::Deref for Asking {
        type Target = Resolver;
        fn deref(&self) -> &Resolver { &self.0 }
    }

    impl Drop for Asking {
        fn drop(&mut self) { let _ = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(&[], self.1)); }
    }

    fn server(answer: fn(u16) -> Vec<u8>) -> Asking { server_with(answer, &[]) }

    fn server_with(answer: fn(u16) -> Vec<u8>, params: &[&str]) -> Asking {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let mut args = vec![addr.to_string()];
        args.extend(params.iter().map(|p| p.to_string()));
        let r = Resolver::new(checked(&args).unwrap());
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n @ 1.., from)) = server.recv_from(&mut buf) {
                let mut reply = answer(u16::from_be_bytes([buf[n - 4], buf[n - 3]]));
                reply[..2].copy_from_slice(&buf[..2]);
                reply[17..19].copy_from_slice(&buf[n - 4..n - 2]);
                server.send_to(&reply[..], from).unwrap();
            }
        });
        Asking(r, addr)
    }

    #[test]
    fn the_socket_has_the_family_of_the_server() {
        let path = std::env::temp_dir().join(format!("twinx-resolver-ipv6-{}", std::process::id()));
        let log = Arc::new(crate::log::Log::file(std::fs::File::create(&path).unwrap()));
        let six = std::net::UdpSocket::bind("[::1]:0");
        let addr = six.as_ref().map_or("[::1]:53".parse().unwrap(), |s| s.local_addr().unwrap());
        let r = Resolver::new(checked(&[addr.to_string()]).unwrap());
        r.logs.set(vec![(log, 4)]).unwrap();
        assert_eq!(block_on(r.resolve("a.b", Duration::from_millis(50))), None);
        let said = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        match six {
            Ok(six) => {
                six.set_nonblocking(true).unwrap();
                assert!(six.recv(&mut [0; 512]).is_ok() && said.is_empty(), "{said}");
            }
            Err(_) => {
                let end = format!(" [alert] {}#0: socket() failed (97: Address family not supported by protocol) while resolving, resolver: [::1]:53", crate::log::pid());
                assert!(said.lines().count() == 2 && said.lines().all(|l| l.ends_with(&end)), "{said}");
            }
        }
    }

    #[test]
    fn a_query_that_cannot_be_sent_goes_to_the_next_server_at_once() {
        let mut r = server(|t| if t == A { reply(0x8180, &[(1, 60, &[127, 0, 0, 9])]) } else { reply(0x8180, &[]) });
        r.0.servers.insert(0, "255.255.255.255:53".parse().unwrap());
        let path = std::env::temp_dir().join(format!("twinx-resolver-unsent-{}", std::process::id()));
        r.logs.set(vec![(Arc::new(crate::log::Log::file(std::fs::File::create(&path).unwrap())), 4)]).unwrap();
        let found = block_on(r.resolve("a.b", Duration::from_secs(3)));
        let said = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(found, Some(vec!["127.0.0.9".parse().unwrap()]));
        assert!(said.lines().count() == 1 && said.contains(" [crit] ") && said.contains("#0: connect() failed (") && said.ends_with(") while resolving, resolver: 255.255.255.255:53\n"), "{said}");
    }

    #[test]
    fn resolves_from_a_server_and_keeps_the_answer() {
        let r = server(|t| if t == A { reply(0x8180, &[(1, 60, &[127, 0, 0, 9])]) } else { reply(0x8180, &[]) });
        let found = block_on(r.resolve("A.b", Duration::from_secs(5)));
        assert_eq!(found, Some(vec!["127.0.0.9".parse().unwrap()]));
        assert_eq!(block_on(r.resolve("a.b", Duration::from_millis(1))), found);
    }

    #[test]
    fn an_answer_is_kept_for_the_longest_time_a_configuration_can_give() {
        let r = server_with(|t| if t == A { reply(0x8180, &[(1, 60, &[127, 0, 0, 9])]) } else { reply(0x8180, &[]) }, &["valid=9223372036854775807s"]);
        assert_eq!(r.0.valid, Some(Duration::from_secs(i64::MAX as u64)));
        let (found, until) = block_on(r.renew("a.b", Duration::from_secs(5), false));
        assert_eq!(found, Some(vec!["127.0.0.9".parse().unwrap()]));
        assert!(until > Instant::now() + Duration::from_secs(1 << 31));
        assert_eq!(block_on(r.resolve("a.b", Duration::from_millis(1))), found);
        assert!(block_on(r.service("a.b", Duration::from_millis(1), None)).1 > Instant::now() + Duration::from_secs(1 << 31));
    }

    #[test]
    fn renewing_tells_an_empty_answer_from_a_failed_one() {
        let empty = server(|_| reply(0x8180, &[]));
        let (addrs, until) = block_on(empty.renew("a.b", Duration::from_secs(5), false));
        assert_eq!(addrs, Some(Vec::new()));
        assert!(until > Instant::now() + Duration::from_secs(9));
        let gone = server(|_| reply(0x8183, &[]));
        assert_eq!(block_on(gone.renew("a.b", Duration::from_secs(5), false)).0, Some(Vec::new()));
        let failed = server(|_| reply(0x8182, &[]));
        assert_eq!(block_on(failed.renew("a.b", Duration::from_secs(5), false)).0, None);
        let found = server(|t| if t == A { reply(0x8180, &[(1, 3, &[127, 0, 0, 9])]) } else { reply(0x8180, &[]) });
        let (addrs, until) = block_on(found.renew("a.b", Duration::from_secs(5), false));
        assert_eq!(addrs, Some(vec!["127.0.0.9".parse().unwrap()]));
        assert!(until <= Instant::now() + Duration::from_secs(3));
    }

    fn srv(priority: u16, weight: u16, port: u16) -> Vec<u8> {
        [priority.to_be_bytes(), weight.to_be_bytes(), port.to_be_bytes()].concat().into_iter().chain([0xc0, 12]).collect()
    }

    #[test]
    fn decodes_services() {
        let r = reply(0x8180, &[(SRV, 30, &srv(1, 0, 80)), (SRV, 20, &srv(2, 5, 81))]);
        assert_eq!(decode(&r, 7, "a.b", SRV), Reply::Services(vec![(1, 1, 80, "a.b".into()), (2, 5, 81, "a.b".into())], None, 20));
        assert_eq!(decode(&reply(0x8180, &[(5, 30, &[0xc0, 12])]), 7, "a.b", SRV), Reply::Services(Vec::new(), Some("a.b".into()), 30));
    }

    #[test]
    fn orders_services_by_priority_from_a_record_picked_by_weight() {
        let records: Vec<Record> = vec![(2, 1, 82, "c".into()), (1, 1, 80, "a".into()), (1, 3, 81, "b".into())];
        let ip = |d: u8| IpAddr::from([127, 0, 0, d]);
        let mut sorted = records.clone();
        sorted.sort_by_key(|r| r.0);
        let found = vec![Some(vec![ip(1)]), Some(vec![ip(2)]), Some(vec![ip(3), ip(4)])];
        let ports = |random| ordered(&sorted, &found, random).iter().map(|s| (s.0.port(), s.0.ip())).collect::<Vec<_>>();
        assert_eq!(ports(0), [(80, ip(1)), (81, ip(2)), (82, ip(3)), (82, ip(4))]);
        assert_eq!(ports(1), [(81, ip(2)), (80, ip(1)), (82, ip(3)), (82, ip(4))]);
        assert_eq!(ordered(&sorted, &[None, Some(Vec::new()), Some(vec![ip(3)])], 0).len(), 1);
    }

    #[test]
    fn resolves_a_service_and_its_targets() {
        let found = server(|t| match t {
            SRV => reply(0x8180, &[(SRV, 30, &srv(1, 5, 80))]),
            A => reply(0x8180, &[(A, 30, &[127, 0, 0, 9])]),
            _ => reply(0x8180, &[]),
        });
        let (services, until) = block_on(found.service("a.b", Duration::from_secs(5), None));
        assert_eq!(services, Some(vec![("127.0.0.9:80".parse().unwrap(), 5, 1)]));
        assert!(until > Instant::now() + Duration::from_secs(25));
        let none = server(|t| if t == SRV { reply(0x8180, &[]) } else { reply(0x8182, &[]) });
        assert_eq!(block_on(none.service("a.b", Duration::from_secs(5), None)).0, Some(Vec::new()));
        let failed = server(|t| if t == SRV { reply(0x8182, &[]) } else { reply(0x8180, &[]) });
        assert_eq!(block_on(failed.service("a.b", Duration::from_secs(5), None)).0, None);
        let targets_failed = server(|t| if t == SRV { reply(0x8180, &[(SRV, 30, &srv(1, 5, 80))]) } else { reply(0x8182, &[]) });
        assert_eq!(block_on(targets_failed.service("a.b", Duration::from_secs(5), None)).0, None);
        let targets_empty = server(|t| if t == SRV { reply(0x8180, &[(SRV, 30, &srv(1, 5, 80))]) } else { reply(0x8180, &[]) });
        assert_eq!(block_on(targets_empty.service("a.b", Duration::from_secs(5), None)).0, Some(Vec::new()));
    }

    #[test]
    fn takes_both_answers_together() {
        let six: &[u8] = &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let both = server(|t| if t == A { reply(0x8180, &[(1, 60, &[127, 0, 0, 9])]) } else { reply(0x8180, &[(28, 60, &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]) });
        assert_eq!(block_on(both.resolve("a.b", Duration::from_secs(5))), Some(vec!["127.0.0.9".parse().unwrap(), IpAddr::from(<[u8; 16]>::try_from(six).unwrap())]));
        let error = server(|t| if t == A { reply(0x8180, &[(1, 60, &[127, 0, 0, 9])]) } else { reply(0x8182, &[]) });
        assert_eq!(block_on(error.resolve("a.b", Duration::from_secs(5))), None);
        let empty = server(|_| reply(0x8180, &[]));
        assert_eq!(block_on(empty.resolve("a.b", Duration::from_secs(5))), None);
        let alias = server(|t| if t == A { reply(0x8180, &[(5, 60, &[1, b'c', 0xc0, 14])]) } else { reply(0x8180, &[]) });
        assert_eq!(block_on(alias.resolve("a.b", Duration::from_secs(5))), None);
    }

    #[test]
    fn cached_addresses_rotate_in_each_family_and_together() {
        let ips = |text: &str| text.split(' ').map(|a| a.parse().unwrap()).collect::<Vec<IpAddr>>();
        let kept = ips("127.0.0.1 127.0.0.2 127.0.0.3 ::1 ::2");
        assert_eq!(rotated(kept.clone(), [0, 0, 0]), kept);
        assert_eq!(rotated(kept.clone(), [5, 4, 3]), ips("127.0.0.2 127.0.0.3 127.0.0.1 ::2 ::1"));
        assert_eq!(rotated(kept.clone(), [3, 1, 0]), ips("127.0.0.1 ::1 ::2 127.0.0.2 127.0.0.3"));
        assert_eq!(rotated(ips("::1 ::2"), [0, 7, 1]), ips("::2 ::1"));
        assert_eq!(rotated(Vec::new(), [1, 2, 3]), Vec::<IpAddr>::new());
    }

    #[test]
    fn asks_only_for_the_types_turned_on() {
        let answer = |t| if t == A { reply(0x8180, &[(1, 60, &[127, 0, 0, 9])]) } else { reply(0x8180, &[(28, 60, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]) };
        assert_eq!(block_on(server_with(answer, &["ipv6=off"]).resolve("a.b", Duration::from_secs(5))), Some(vec!["127.0.0.9".parse().unwrap()]));
        assert_eq!(block_on(server_with(answer, &["ipv4=off"]).resolve("a.b", Duration::from_secs(5))), Some(vec!["::1".parse().unwrap()]));
        let error = server_with(|t| if t == A { reply(0x8182, &[]) } else { reply(0x8180, &[(28, 60, &[0; 16])]) }, &["ipv6=off"]);
        assert_eq!(block_on(error.resolve("a.b", Duration::from_secs(5))), None);
    }

    fn counting(delay: Duration) -> (Asking, std::sync::Arc<AtomicUsize>) {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let r = Resolver::new(checked(&[addr.to_string()]).unwrap());
        let counter = count.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n @ 1.., from)) = server.recv_from(&mut buf) {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(delay);
                let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
                let mut reply = match qtype { A => reply(0x8180, &[(A, 60, &[127, 0, 0, 9])]), SRV => reply(0x8180, &[(SRV, 60, &srv(1, 5, 80))]), _ => reply(0x8180, &[]) };
                reply[..2].copy_from_slice(&buf[..2]);
                reply[17..19].copy_from_slice(&buf[n - 4..n - 2]);
                let _ = server.send_to(&reply[..], from);
            }
        });
        (Asking(r, addr), count)
    }

    #[test]
    fn ids_of_queries_are_random() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let r = Asking(Resolver::new(checked(&[addr.to_string()]).unwrap()), addr);
        let (seen, asked) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n @ 1.., from)) = server.recv_from(&mut buf) {
                let _ = seen.send((u16::from_be_bytes([buf[n - 4], buf[n - 3]]), u16::from_be_bytes([buf[0], buf[1]])));
                let mut reply = reply(0x8180, &[]);
                reply[..2].copy_from_slice(&buf[..2]);
                reply[17..19].copy_from_slice(&buf[n - 4..n - 2]);
                let _ = server.send_to(&reply, from);
            }
        });
        let (mut four, mut six) = (Vec::new(), Vec::new());
        for _ in 0..300 {
            assert_eq!(block_on(r.renew("a.b", Duration::from_secs(5), false)).0, Some(Vec::new()));
            for (qtype, id) in asked.try_iter() { if qtype == A { four.push(id) } else { six.push(id) } }
        }
        assert_eq!((four.len(), six.len()), (300, 300));
        assert!(four.iter().zip(&six).all(|(a, b)| a != b));
        let between: Vec<u16> = four.iter().zip(&six).map(|(a, b)| a ^ b).collect();
        for ids in [&four, &six, &between] {
            assert_eq!(ids.iter().fold(0, |bits, id| bits | id), 0xffff);
            assert_eq!(ids.iter().fold(0xffff, |bits, id| bits & id), 0);
        }
        assert!(four.iter().chain(&six).collect::<std::collections::HashSet<_>>().len() > 550);
    }

    #[test]
    fn a_service_is_asked_once_and_kept() {
        let (r, count) = counting(Duration::from_millis(200));
        let (one, two) = block_on(async { tokio::join!(r.service("a.b", Duration::from_secs(5), None), r.service("a.b", Duration::from_secs(5), None)) });
        assert_eq!(one.0, Some(vec![("127.0.0.9:80".parse().unwrap(), 5, 1)]));
        assert_eq!(two.0, one.0);
        assert_eq!(count.load(Ordering::SeqCst), 3);
        assert_eq!(block_on(r.service("a.b.", Duration::from_secs(5), None)).0, one.0);
        assert_eq!(count.load(Ordering::SeqCst), 3);
        assert!(r.asking_services.lock().unwrap().is_empty());
        r.services.lock().unwrap().found.values_mut().for_each(|v| v.1 = Instant::now());
        block_on(r.service("a.b", Duration::from_secs(5), None));
        assert_eq!(count.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn a_name_being_asked_for_is_asked_once() {
        let (r, count) = counting(Duration::from_millis(200));
        let (one, two) = block_on(async { tokio::join!(r.resolve("a.b", Duration::from_secs(5)), r.resolve("a.b", Duration::from_secs(5))) });
        assert_eq!((one.clone(), two), (Some(vec!["127.0.0.9".parse().unwrap()]), one));
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert!(r.asking.lock().unwrap().is_empty());
    }

    #[test]
    fn a_waiter_asks_itself_when_the_asker_goes_away() {
        let (r, count) = counting(Duration::from_millis(300));
        let (first, second) = block_on(async {
            let first = tokio::time::timeout(Duration::from_millis(100), r.resolve("a.b", Duration::from_secs(5)));
            let second = async { tokio::time::sleep(Duration::from_millis(20)).await; r.resolve("a.b", Duration::from_secs(5)).await };
            tokio::join!(first, second)
        });
        assert!(first.is_err());
        assert_eq!(second, Some(vec!["127.0.0.9".parse().unwrap()]));
        assert_eq!(count.load(Ordering::SeqCst), 4);
        assert!(r.asking.lock().unwrap().is_empty());
    }

    #[test]
    fn a_waiter_gets_the_same_failure() {
        let r = server(|_| reply(0x8182, &[]));
        let (one, two) = block_on(async { tokio::join!(r.resolve("a.b", Duration::from_secs(5)), r.resolve("a.b", Duration::from_secs(5))) });
        assert_eq!((one, two), (None, None));
        assert!(r.asking.lock().unwrap().is_empty());
    }

    fn kept(names: &[&str], until: Instant, now: Instant) -> Kept<String, u8> {
        let mut kept = Kept::new();
        for name in names { kept.insert(name.to_string(), 1, until, now); }
        kept
    }

    fn left(kept: &Kept<String, u8>) -> Vec<&str> {
        assert_eq!(kept.found.len(), kept.used.len());
        kept.used.iter().map(|(at, (name, _))| { assert_eq!(kept.found[name].2, *at); name.as_str() }).collect()
    }

    #[test]
    fn names_not_used_for_30_seconds_are_removed_two_at_a_lookup() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut names = kept(&["a", "b", "c", "d", "e"], at(3600), start);
        assert_eq!(names.get("x", at(30)), None);
        assert_eq!(left(&names), ["a", "b", "c", "d", "e"]);
        assert_eq!(names.get("x", at(31)), None);
        assert_eq!(left(&names), ["c", "d", "e"]);
        assert_eq!(names.get("a", at(31)), None);
        assert_eq!(left(&names), ["e"]);
        assert_eq!(names.get("x", at(31)), None);
        assert!(left(&names).is_empty());
        assert_eq!(names.get("x", at(31)), None);
    }

    #[test]
    fn a_name_in_use_stays() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut names = kept(&["a", "b", "c"], at(3600), start);
        for s in [20, 40, 60, 80] { assert_eq!(names.get("a", at(s)), Some((1, at(3600)))); }
        assert_eq!(left(&names), ["a"]);
        names.insert("a".into(), 2, at(7200), at(100));
        assert_eq!(names.get("x", at(130)), None);
        assert_eq!(names.get("a", at(130)), Some((2, at(7200))));
        assert_eq!(left(&names), ["a"]);
    }

    #[test]
    fn a_name_no_longer_valid_is_not_found_and_is_removed_after_its_last_use() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut names = kept(&["a"], at(5), start);
        assert_eq!(names.get("a", at(4)), Some((1, at(5))));
        assert_eq!(names.get("a", at(5)), None);
        assert_eq!(names.get("a", at(34)), None);
        assert_eq!(left(&names), ["a"]);
        assert_eq!(names.get("a", at(35)), None);
        assert!(left(&names).is_empty());
    }

    #[test]
    fn a_lookup_removes_names_and_services_not_used() {
        let (r, count) = counting(Duration::ZERO);
        let past = Instant::now().checked_sub(Duration::from_secs(31)).unwrap();
        let until = Instant::now() + Duration::from_secs(3600);
        for name in ["c.d", "e.f"] {
            r.cache.lock().unwrap().insert(name.into(), Vec::new(), until, past);
            r.services.lock().unwrap().insert(name.into(), Vec::new(), until, past);
        }
        assert!(block_on(r.service("a.b", Duration::from_secs(5), None)).0.is_some());
        assert_eq!(r.cache.lock().unwrap().found.keys().collect::<Vec<_>>(), ["a.b"]);
        assert_eq!(r.services.lock().unwrap().found.keys().collect::<Vec<_>>(), ["a.b"]);
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_lookup_removes_names_of_addresses_not_used() {
        let r = server(|_| reply(0x8182, &[]));
        let past = Instant::now().checked_sub(Duration::from_secs(31)).unwrap();
        let until = Instant::now() + Duration::from_secs(3600);
        let ip = |n: u8| IpAddr::from([127, 0, 0, n]);
        for n in 1..=4 { r.names.lock().unwrap().insert(ip(n), format!("{n}.a.b"), until, past); }
        let left = || r.names.lock().unwrap().used.values().map(|(ip, _)| *ip).collect::<Vec<_>>();
        assert_eq!(block_on(r.reverse(ip(1), Duration::from_secs(5))), Ok("1.a.b".into()));
        assert_eq!(left(), [ip(4), ip(1)]);
        assert_eq!(block_on(r.reverse(ip(2), Duration::from_secs(5))), Err(false));
        assert_eq!(left(), [ip(1)]);
        assert_eq!(r.names.lock().unwrap().found.keys().collect::<Vec<_>>(), [&ip(1)]);
    }
}
