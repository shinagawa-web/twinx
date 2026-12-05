use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::Interest;

use crate::stream::Stream;
use crate::vars::Template;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
/// Name is a host name kept as it is, unresolved: only reading a configuration for checking and explaining makes one.
pub enum Addr { Inet(SocketAddr), Unix(Arc<std::path::Path>), Name(Arc<str>, u16) }

impl From<SocketAddr> for Addr {
    fn from(a: SocketAddr) -> Addr { Addr::Inet(a) }
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { Addr::Inet(a) => a.fmt(f), Addr::Unix(path) => write!(f, "unix:{}", path.display()), Addr::Name(name, port) => write!(f, "{name}:{port}") }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    pub addr: Addr,
    pub name: Arc<str>,
    pub route: Option<String>,
    pub weight: i64,
    pub max_fails: u64,
    pub fail_timeout: u64,
    pub backup: bool,
    pub down: bool,
    pub drain: bool,
    pub max_conns: u64,
}

impl Peer {
    pub fn new(addr: impl Into<Addr>) -> Peer {
        let addr = addr.into();
        Peer { name: addr.to_string().into(), addr, route: None, weight: 1, max_fails: 1, fail_timeout: 10, backup: false, down: false, drain: false, max_conns: 0 }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Balance { #[default] RoundRobin, IpHash, LeastConn, Random(bool), Hash(Template), Consistent(Template, Vec<(u32, usize)>) }

#[derive(Debug)]
pub struct Hashed { addr: Vec<u8>, hash: u64, rehash: u64, tries: u32, hint: Option<String>, pub session: Option<String> }

impl Hashed {
    pub fn new(client: IpAddr) -> Hashed {
        let addr = match client { IpAddr::V4(a) => a.octets()[..3].to_vec(), IpAddr::V6(a) => a.octets().to_vec() };
        Hashed { addr, hash: 89, rehash: 0, tries: 0, hint: None, session: None }
    }
}

impl Peer {
    pub fn sticky_id(&self) -> String {
        use md5::Digest;
        self.route.clone().unwrap_or_else(|| md5::Md5::digest(self.addr.to_string()).iter().map(|b| format!("{b:02x}")).collect())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expires { Max, In(i64) }

#[derive(Debug, Clone, PartialEq)]
pub struct StickyCookie {
    pub name: String,
    pub expires: Option<Expires>,
    pub domain: Option<Template>,
    pub path: Option<String>,
    pub samesite: Option<Template>,
    pub secure: bool,
    pub httponly: bool,
}

impl StickyCookie {
    pub fn parse(args: &[String]) -> Result<StickyCookie, String> {
        let mut c = StickyCookie { name: args[0].clone(), expires: None, domain: None, path: None, samesite: None, secure: false, httponly: false };
        let mut seen: Vec<&str> = Vec::new();
        for a in &args[1..] {
            let (key, value) = a.split_once('=').map_or((a.as_str(), None), |(k, v)| (k, Some(v)));
            let flag = matches!(key, "secure" | "httponly");
            if !matches!(key, "expires" | "domain" | "path" | "samesite" | "secure" | "httponly") || flag == value.is_some() { return Err(format!("unknown parameter \"{a}\"")) }
            if seen.contains(&key) { return Err(format!("\"sticky\" directive parameter \"{key}\" is duplicate")) }
            seen.push(key);
            let value = value.unwrap_or_default();
            if value.is_empty() && !flag { return Err(format!("\"sticky\" directive no value for \"{key}\"")) }
            let invalid = || format!("\"sticky\" directive invalid \"{key}\" parameter value");
            match key {
                "expires" if value == "max" => c.expires = Some(Expires::Max),
                "expires" => c.expires = Some(Expires::In(crate::expires::parse_time(value).filter(|t| *t >= 0).ok_or_else(invalid)?)),
                "domain" => c.domain = Some(Template::parse(value)?),
                "path" => c.path = Some(value.to_string()),
                "samesite" => {
                    let t = Template::parse(value)?;
                    if t.fixed().is_some_and(|f| samesite(f).is_none()) { return Err(invalid()) }
                    c.samesite = Some(t)
                }
                "secure" => c.secure = true,
                _ => c.httponly = true,
            }
        }
        Ok(c)
    }

    pub fn header(&self, value: &str, render: impl Fn(&Template) -> String, now: i64) -> String {
        let mut out = format!("{}={value}", self.name);
        match self.expires {
            Some(Expires::Max) => out += "; expires=Thu, 31-Dec-37 23:55:55 GMT; max-age=315360000",
            Some(Expires::In(t)) => out += &format!("; expires={}; max-age={t}", cookie_time(now.saturating_add(t))),
            None => {}
        }
        if let Some(domain) = self.domain.as_ref().map(&render).filter(|d| !d.is_empty()) { out += &format!("; domain={domain}") }
        if self.httponly { out += "; httponly" }
        if self.secure { out += "; secure" }
        if let Some(given) = self.samesite.as_ref().map(&render).filter(|s| !s.is_empty()) { out += &format!("; samesite={}", samesite(&given).unwrap_or("strict")) }
        if let Some(path) = &self.path { out += &format!("; path={path}") }
        out
    }
}

#[derive(Debug, Clone)]
pub struct Learn {
    pub lookup: Vec<Template>,
    pub create: Vec<Template>,
    pub zone: (String, u64),
    pub timeout: u64,
    pub header: bool,
    pub memory: Option<&'static crate::shm::Zone>,
}

impl PartialEq for Learn {
    fn eq(&self, other: &Learn) -> bool {
        (&self.lookup, &self.create, &self.zone, self.timeout, self.header) == (&other.lookup, &other.create, &other.zone, other.timeout, other.header)
    }
}

impl Learn {
    pub fn parse(args: &[String]) -> Result<Learn, String> {
        let (mut lookup, mut create, mut zone, mut timeout, mut header) = (Vec::new(), Vec::new(), None, None, false);
        for a in args {
            let var = |v: &str, name: &str| match v.strip_prefix('$') {
                Some(_) => Template::parse(v),
                None => Err(format!("\"sticky\" directive missing variable in the \"{name}\" parameter")),
            };
            if let Some(z) = a.strip_prefix("zone=") {
                if zone.is_some() { return Err("\"sticky\" directive duplicate zone".into()) }
                let Some((name, size)) = z.split_once(':') else { return Err("\"sticky\" directive zone size is not specified".into()) };
                if name.is_empty() { return Err("\"sticky\" directive zone name is not specified".into()) }
                let size = crate::conf::size(size).map_err(|_| "\"sticky\" directive invalid zone size")?;
                if size < 8 * crate::conf::page_size() { return Err("\"sticky\" directive zone is too small".into()) }
                zone = Some((name.to_string(), size));
            } else if let Some(t) = a.strip_prefix("timeout=") {
                if timeout.is_some() { return Err("\"sticky\" directive duplicate timeout".into()) }
                timeout = Some(crate::conf::millis(t).ok().map(|t| t.as_millis() as u64).filter(|t| *t > 0).ok_or("\"sticky\" directive invalid timeout")?);
            } else if let Some(v) = a.strip_prefix("create=") {
                create.push(var(v, "create")?);
            } else if let Some(v) = a.strip_prefix("lookup=") {
                lookup.push(var(v, "lookup")?);
            } else if a == "header" {
                header = true;
            } else {
                return Err(format!("unknown parameter \"{a}\""))
            }
        }
        if lookup.is_empty() { return Err("\"sticky\" directive \"lookup\" parameter is not specified".into()) }
        if create.is_empty() { return Err("\"sticky\" directive \"create\" parameter is not specified".into()) }
        let zone = zone.ok_or("\"sticky\" directive \"zone\" parameter is not specified")?;
        Ok(Learn { lookup, create, zone, timeout: timeout.unwrap_or(600_000), header, memory: None })
    }

    pub fn server(&self, session: &str) -> Option<String> {
        String::from_utf8(self.memory?.get(session.as_bytes(), crate::clock::msec()).filter(|v| !v.is_empty())?).ok()
    }

    pub fn learn(&self, session: &str, create: bool, server: &str) {
        let Some(memory) = self.memory else { return };
        let now = crate::clock::msec();
        if create || memory.get(session.as_bytes(), now).is_some_and(|v| !v.is_empty()) { memory.put(session.as_bytes(), server.as_bytes(), now + self.timeout); }
    }
}

fn samesite(v: &str) -> Option<&str> {
    ["strict", "lax", "none"].iter().any(|s| v.eq_ignore_ascii_case(s)).then_some(v)
}

pub fn cookie_time(t: i64) -> String {
    use chrono::Datelike;
    let t = chrono::DateTime::from_timestamp(t, 0).unwrap_or_default();
    t.format(if t.year() > 2037 { "%a, %d-%b-%Y %H:%M:%S GMT" } else { "%a, %d-%b-%y %H:%M:%S GMT" }).to_string()
}

#[derive(Debug, Default, Clone, Copy)]
struct State {
    current: i64,
    effective: i64,
    fails: u64,
    accessed: u64,
    checked: u64,
    conns: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Keepalive {
    pub max: usize,
    pub local: bool,
    pub requests: u64,
    pub time: Duration,
    pub timeout: Duration,
}

impl Default for Keepalive {
    fn default() -> Keepalive {
        Keepalive { max: 32, local: true, requests: 1000, time: Duration::from_secs(3600), timeout: Duration::from_secs(60) }
    }
}

#[derive(Debug)]
pub struct Conn {
    pub stream: Stream,
    pub h2: Option<Box<crate::h2::Session>>,
    opened: Instant,
    requests: u64,
    pub slot: Option<crate::h2::Slot>,
    pub seat: Option<crate::http::Seat>,
}

impl Conn {
    pub fn new(stream: Stream, opened: Instant) -> Conn {
        Conn { stream, h2: None, opened, requests: 1, slot: None, seat: None }
    }

    /// The socket itself is peeked, as tokio may not have seen yet what came.
    fn quiet(&mut self) -> bool {
        self.stream.drained() && matches!(self.peek(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    }

    fn peek(&self) -> std::io::Result<usize> {
        socket2::SockRef::from(self.stream.tcp().expect("a proxied server is connected over TCP")).peek(&mut [MaybeUninit::uninit()])
    }

    /// Tokio may take it for readable still after what was read last: a peek that would block corrects that.
    fn register(&self, waker: &Waker) -> bool {
        let tcp = self.stream.tcp().expect("a proxied server is connected over TCP");
        loop {
            match tcp.poll_read_ready(&mut Context::from_waker(waker)) {
                Poll::Pending => return true,
                Poll::Ready(Err(_)) => return false,
                Poll::Ready(Ok(())) => {}
            }
            let peeked = tcp.try_io(Interest::READABLE, || self.peek());
            if !matches!(peeked, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock) { return false }
        }
    }
}

#[derive(Debug)]
struct Idle {
    conn: Conn,
    addr: Addr,
    tag: usize,
    until: Option<Instant>,
}

impl Idle {
    fn fresh(&self, now: Instant) -> bool {
        self.until.is_none_or(|t| now < t)
    }
}

#[derive(Debug, Default)]
struct Cache {
    idle: VecDeque<Idle>,
    waker: Option<Waker>,
}

impl Drop for Cache {
    fn drop(&mut self) {
        if let Some(w) = self.waker.take() { w.wake() }
    }
}

thread_local! {
    static CLOSING: Cell<bool> = const { Cell::new(false) };
    static CACHES: RefCell<Vec<Weak<Upstream>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    static POLLS: Cell<usize> = const { Cell::new(0) };
}

pub fn close_idle() {
    CLOSING.set(true);
    let caches: Vec<Arc<Upstream>> = CACHES.with_borrow(|c| c.iter().filter_map(Weak::upgrade).collect());
    for u in caches {
        let mut cache = u.cache.lock().unwrap();
        cache.idle.clear();
        let waker = cache.waker.clone();
        drop(cache);
        if let Some(w) = waker { w.wake() }
    }
}

async fn watch(upstream: Weak<Upstream>) {
    let mut sleep = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    std::future::poll_fn(|cx| {
        #[cfg(test)]
        POLLS.set(POLLS.get() + 1);
        loop {
            let Some(until) = upstream.upgrade().and_then(|u| u.sweep(cx.waker())) else { return Poll::Ready(()) };
            let Some(until) = until else { return Poll::Pending };
            sleep.as_mut().reset(until.into());
            std::task::ready!(sleep.as_mut().poll(cx));
        }
    }).await;
    CACHES.with_borrow_mut(|c| c.retain(|u| !u.ptr_eq(&upstream)));
}

#[derive(Debug)]
pub struct Upstream {
    pub name: String,
    pub sticky_route: Vec<Template>,
    pub sticky_cookie: Option<StickyCookie>,
    pub sticky_learn: Option<Arc<Learn>>,
    pub peers: Vec<Peer>,
    pub keepalive: Option<Keepalive>,
    pub balance: Balance,
    pub resolving: Vec<Resolving>,
    pub resolver: Option<(Arc<crate::resolver::Resolver>, Duration)>,
    pub memory: Option<&'static crate::shm::Zone>,
    resolved: RwLock<Option<Arc<Upstream>>>,
    state: Mutex<Vec<State>>,
    zone: Option<Zone>,
    cache: Mutex<Cache>,
}

#[derive(Debug, Clone)]
pub struct Resolving {
    pub peer: Peer,
    pub host: String,
    pub port: u16,
    pub service: Option<String>,
}

type Found = (SocketAddr, i64, bool);

fn same(a: &[Found], b: &[Found]) -> bool {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort();
    b.sort();
    a == b
}

#[derive(Debug)]
struct Zone(&'static AtomicU32, *mut State);

// SAFETY: the states it points to are read and written only while its lock is held.
unsafe impl Send for Zone {}
unsafe impl Sync for Zone {}

struct Locked<'a>(&'a Upstream, MutexGuard<'a, Vec<State>>);

impl std::ops::Deref for Locked<'_> {
    type Target = Vec<State>;
    fn deref(&self) -> &Vec<State> { &self.1 }
}

impl std::ops::DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut Vec<State> { &mut self.1 }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        let Some(Zone(lock, states)) = &self.0.zone else { return };
        // SAFETY: the mapping holds one state per peer and its lock is held.
        unsafe { std::ptr::copy_nonoverlapping(self.1.as_ptr(), *states, self.1.len()) }
        lock.store(0, Ordering::Release);
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Upstream {
    pub fn new(peers: Vec<Peer>) -> Upstream {
        let state = peers.iter().map(|p| State { effective: p.weight, ..State::default() }).collect();
        Upstream { name: String::new(), sticky_route: Vec::new(), sticky_cookie: None, sticky_learn: None, peers, keepalive: None, balance: Balance::RoundRobin, resolving: Vec::new(), resolver: None, memory: None, resolved: RwLock::default(), state: Mutex::new(state), zone: None, cache: Mutex::default() }
    }

    pub fn now(self: &Arc<Self>) -> Arc<Upstream> {
        self.resolved.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone().unwrap_or_else(|| self.clone())
    }

    fn with(&self, resolved: &[Vec<Found>]) -> Upstream {
        let mut peers = self.peers.clone();
        for (r, found) in self.resolving.iter().zip(resolved) {
            peers.extend(found.iter().map(|&(addr, weight, backup)| Peer { name: addr.to_string().into(), addr: addr.into(), weight, backup, ..r.peer.clone() }));
        }
        let mut up = Upstream::new(peers);
        (up.name, up.sticky_route, up.sticky_cookie, up.sticky_learn, up.keepalive) = (self.name.clone(), self.sticky_route.clone(), self.sticky_cookie.clone(), self.sticky_learn.clone(), self.keepalive.clone());
        up.balance = match &self.balance {
            Balance::Consistent(key, _) => Balance::Consistent(key.clone(), crate::stream_proxy::chash_points(up.peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, &*p.name, p.weight as u64)))),
            b => b.clone(),
        };
        up
    }

    pub async fn keep_resolved(self: Arc<Self>) {
        let Some((resolver, timeout)) = self.resolver.clone() else { return };
        let mut known: Vec<Option<Vec<Found>>> = self.resolving.iter().map(|r| self.remembered(r)).collect();
        if known.iter().any(Option::is_some) { self.publish(&known) }
        loop {
            let mut next = Instant::now() + Duration::from_secs(3600);
            let mut changed = false;
            for (i, r) in self.resolving.iter().enumerate() {
                let (found, until) = self.lookup(&resolver, r, timeout).await;
                if let Some(found) = found.filter(|f| known[i].as_deref().is_none_or(|k| !same(k, f))) {
                    self.remember(r, &found);
                    known[i] = Some(found);
                    changed = true
                }
                next = next.min(until);
            }
            if changed { self.publish(&known) }
            tokio::time::sleep_until(next.max(Instant::now() + Duration::from_millis(1)).into()).await;
        }
    }

    async fn lookup(&self, resolver: &crate::resolver::Resolver, r: &Resolving, timeout: Duration) -> (Option<Vec<Found>>, Instant) {
        let Some(name) = &r.service else {
            let (addrs, until) = resolver.renew(&r.host, timeout).await;
            return (addrs.map(|a| a.into_iter().map(|ip| (SocketAddr::new(ip, r.port), r.peer.weight, false)).collect()), until)
        };
        let (services, until) = resolver.service(name, timeout).await;
        (services.map(|s| self.served(r, s)), until)
    }

    fn served(&self, r: &Resolving, services: Vec<crate::resolver::Service>) -> Vec<Found> {
        let backups = matches!(self.balance, Balance::RoundRobin | Balance::LeastConn);
        let first = services.iter().map(|s| s.2).min().unwrap_or_default();
        let weight = |w: u16| if r.peer.weight != 1 { r.peer.weight } else { i64::from(w) };
        services.into_iter().filter(|s| backups || s.2 == first).map(|(addr, w, priority)| (addr, weight(w), priority != first)).collect()
    }

    fn publish(&self, known: &[Option<Vec<Found>>]) {
        let resolved: Vec<Vec<Found>> = known.iter().map(|a| a.clone().unwrap_or_default()).collect();
        *self.resolved.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(self.with(&resolved)));
    }

    fn memory_key(&self, r: &Resolving) -> Vec<u8> {
        format!("{}\0{}\0{}", self.name, r.host, r.service.as_deref().unwrap_or_default()).into_bytes()
    }

    fn remembered(&self, r: &Resolving) -> Option<Vec<Found>> {
        let value = String::from_utf8(self.memory?.get(&self.memory_key(r), 0)?).ok()?;
        value.split_whitespace().map(|e| {
            let mut parts = e.split(',');
            let (addr, weight, backup) = (parts.next()?.parse::<SocketAddr>().ok()?, parts.next()?.parse().ok()?, parts.next()? == "1");
            Some(match r.service { None => (SocketAddr::new(addr.ip(), r.port), r.peer.weight, false), Some(_) => (addr, weight, backup) })
        }).collect()
    }

    fn remember(&self, r: &Resolving, found: &[Found]) {
        let Some(memory) = self.memory else { return };
        let value = found.iter().map(|(addr, weight, backup)| format!("{addr},{weight},{}", u8::from(*backup))).collect::<Vec<_>>().join(" ");
        memory.put(&self.memory_key(r), value.as_bytes(), u64::MAX);
    }

    pub fn share(&mut self) -> Result<(), String> {
        let state = self.state.get_mut().unwrap();
        if state.is_empty() { return Ok(()) }
        let p = crate::shm::zeroed(8 + state.len() * size_of::<State>())?;
        // SAFETY: a new zero filled mapping, aligned to a page, with room for the lock and one state per peer, kept for the life of the process.
        unsafe {
            let states = p.cast::<u8>().add(8).cast::<State>();
            std::ptr::copy_nonoverlapping(state.as_ptr(), states, state.len());
            self.zone = Some(Zone(&*p.cast::<AtomicU32>(), states));
        }
        Ok(())
    }

    fn lock(&self) -> Locked<'_> {
        let mut state = self.state.lock().unwrap();
        if let Some(Zone(lock, states)) = &self.zone {
            while lock.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() { std::thread::yield_now() }
            // SAFETY: the mapping holds one state per peer and its lock is held.
            unsafe { std::ptr::copy_nonoverlapping(*states, state.as_mut_ptr(), state.len()) }
        }
        Locked(self, state)
    }

    pub fn tries(&self) -> usize {
        self.peers.iter().filter(|p| !p.down).count()
    }

    pub fn pick(&self, tried: &mut [bool]) -> Option<usize> {
        self.pick_stuck(tried, None)
    }

    fn pick_stuck(&self, tried: &mut [bool], hint: Option<&str>) -> Option<usize> {
        let mut state = self.lock();
        let single = self.peers.len() == 1;
        let now = now();
        [false, true].into_iter().find_map(|backup| {
            let stuck = hint.and_then(|h| self.peers.iter().position(|p| p.backup == backup && p.sticky_id() == h)).filter(|&i| !tried[i] && self.stickable(i, &state[i], now));
            if let Some(i) = stuck {
                let weights: i64 = self.peers.iter().filter(|p| p.backup == backup).map(|p| p.weight).sum();
                if single || state[i].current <= self.peers[i].weight - weights { return self.chosen(i, &mut state, tried, now) }
            }
            let (mut best, mut total): (Option<(usize, i64)>, i64) = (None, 0);
            for (i, p) in self.peers.iter().enumerate().filter(|(i, p)| p.backup == backup && !p.down && (single || !tried[*i])) {
                let s = &mut state[i];
                if !single && p.max_fails > 0 && s.fails >= p.max_fails && now - s.checked <= p.fail_timeout { continue; }
                if p.max_conns > 0 && s.conns >= p.max_conns { continue; }
                s.current += s.effective;
                total += s.effective;
                s.effective += (s.effective < p.weight) as i64;
                if best.is_none_or(|(_, current)| s.current > current) { best = Some((i, s.current)); }
            }
            let b = stuck.or(best.map(|b| b.0))?;
            (state[b].current, state[b].conns) = (state[b].current - total, state[b].conns + 1);
            if now - state[b].checked > self.peers[b].fail_timeout { state[b].checked = now; }
            tried[b] = true;
            Some(b)
        })
    }

    pub fn hashed(&self, client: IpAddr, headers: &[(String, String)], key: impl Fn(&Template) -> String) -> Hashed {
        let cookie = self.sticky_cookie.as_ref().and_then(|c| crate::vars::cookie(headers, &c.name));
        let first = |vars: &[Template]| vars.iter().map(&key).find(|v| !v.is_empty());
        let session = self.sticky_learn.as_ref().and_then(|l| first(&l.lookup));
        let learned = self.sticky_learn.as_ref().zip(session.as_deref()).and_then(|(l, id)| l.server(id));
        let hint = first(&self.sticky_route).or(cookie).or(learned);
        let hashed = match &self.balance {
            Balance::Hash(k) => Hashed { addr: key(k).into_bytes(), hash: 0, rehash: 0, tries: 0, hint: None, session: None },
            Balance::Consistent(k, points) => {
                let addr = key(k).into_bytes();
                let hash = points.partition_point(|p| p.0 < crc32fast::hash(&addr)) as u64;
                Hashed { addr, hash, rehash: 0, tries: 0, hint: None, session: None }
            }
            _ => Hashed::new(client),
        };
        Hashed { hint, session, ..hashed }
    }

    pub fn choose(&self, tried: &mut [bool], hashed: &mut Hashed) -> Option<usize> {
        if let Some(hint) = hashed.hint.as_deref() {
            if matches!(self.balance, Balance::RoundRobin) { return self.pick_stuck(tried, Some(hint)) }
            let found = self.peers.iter().position(|p| !p.backup && p.sticky_id() == hint);
            let (mut state, now) = (self.lock(), now());
            if let Some(i) = found.filter(|&i| !tried[i] && !self.peers[i].backup && self.stickable(i, &state[i], now)) { return self.chosen(i, &mut state, tried, now) }
        }
        match self.balance { Balance::IpHash => self.ip_hash(tried, hashed), Balance::LeastConn => self.least_conn(tried), Balance::RoundRobin => self.pick(tried), Balance::Random(two) => self.random(tried, hashed, two), Balance::Hash(_) | Balance::Consistent(..) => self.hash(tried, hashed) }
    }

    fn usable(&self, i: usize, s: &State, now: u64) -> bool {
        let p = &self.peers[i];
        !p.down && self.stickable(i, s, now)
    }

    fn stickable(&self, i: usize, s: &State, now: u64) -> bool {
        let p = &self.peers[i];
        (!p.down || p.drain) && !(p.max_fails > 0 && s.fails >= p.max_fails && now - s.checked <= p.fail_timeout) && !(p.max_conns > 0 && s.conns >= p.max_conns)
    }

    fn chosen(&self, i: usize, state: &mut [State], tried: &mut [bool], now: u64) -> Option<usize> {
        state[i].conns += 1;
        if now - state[i].checked > self.peers[i].fail_timeout { state[i].checked = now; }
        tried[i] = true;
        Some(i)
    }

    fn ip_hash(&self, tried: &mut [bool], h: &mut Hashed) -> Option<usize> {
        let primary: Vec<usize> = (0..self.peers.len()).filter(|i| !self.peers[*i].backup).collect();
        if primary.len() < 2 { return self.pick(tried) } let total = primary.iter().map(|i| self.peers[*i].weight).sum::<i64>() as u64;
        let (mut state, now) = (self.lock(), now());
        loop {
            if h.tries > 20 { drop(state); return self.pick(tried) } h.hash = h.addr.iter().fold(h.hash, |hash, b| (hash * 113 + u64::from(*b)) % 6271);
            let mut w = (h.hash % total) as i64;
            let i = primary.iter().copied().find(|i| { w -= self.peers[*i].weight; w < 0 }).unwrap_or(primary[0]);
            if !tried[i] && self.usable(i, &state[i], now) { return self.chosen(i, &mut state, tried, now) } h.tries += 1;
        }
    }

    fn hash(&self, tried: &mut [bool], h: &mut Hashed) -> Option<usize> {
        let primary: Vec<usize> = (0..self.peers.len()).filter(|i| !self.peers[*i].backup).collect();
        let total = primary.iter().map(|i| self.peers[*i].weight).sum::<i64>() as u64;
        if h.tries > 20 || primary.len() < 2 || h.addr.is_empty() || total == 0 { return self.pick(tried) }
        let (mut state, now) = (self.lock(), now());
        loop {
            match &self.balance {
                Balance::Consistent(_, points) if !points.is_empty() => {
                    let name = &self.peers[points[(h.hash % points.len() as u64) as usize].1].name;
                    let (mut best, mut sum): (Option<(usize, i64)>, i64) = (None, 0);
                    for &i in primary.iter().filter(|&&i| !tried[i] && self.peers[i].name == *name) {
                        if !self.usable(i, &state[i], now) { continue }
                        let (p, s) = (&self.peers[i], &mut state[i]);
                        (s.current, sum) = (s.current + s.effective, sum + s.effective);
                        s.effective += (s.effective < p.weight) as i64;
                        if best.is_none_or(|(_, current)| s.current > current) { best = Some((i, s.current)) }
                    }
                    if let Some((b, _)) = best { state[b].current -= sum; return self.chosen(b, &mut state, tried, now) }
                    h.hash = h.hash.wrapping_add(1);
                }
                _ => {
                    let mut crc = crc32fast::Hasher::new();
                    if h.rehash > 0 { crc.update(h.rehash.to_string().as_bytes()) }
                    crc.update(&h.addr);
                    h.hash = h.hash.wrapping_add(u64::from((crc.finalize() >> 16) & 0x7fff));
                    h.rehash += 1;
                    let mut w = (h.hash % total) as i64;
                    let i = primary.iter().copied().find(|i| { w -= self.peers[*i].weight; w < 0 }).unwrap_or(primary[0]);
                    if !tried[i] && self.usable(i, &state[i], now) { return self.chosen(i, &mut state, tried, now) }
                }
            }
            h.tries += 1;
            if h.tries > 20 { drop(state); return self.pick(tried) }
        }
    }

    fn random(&self, tried: &mut [bool], h: &mut Hashed, two: bool) -> Option<usize> {
        let total = self.peers.iter().map(|p| p.weight).sum::<i64>().max(0) as u64;
        if h.tries > 20 || total == 0 || (if two { self.peers.len() < 2 } else { self.peers.len() == 1 }) { return self.pick(tried) }
        let (mut state, now) = (self.lock(), now());
        let mut prev = None;
        loop {
            let mut random = [0u8; 4];
            let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
            let mut w = (u64::from(u32::from_le_bytes(random)) % total) as i64;
            let i = (0..self.peers.len()).find(|&i| { w -= self.peers[i].weight; w < 0 }).unwrap_or(0);
            if !tried[i] && self.usable(i, &state[i], now) && prev != Some(i) {
                match prev {
                    None if two => prev = Some(i),
                    Some(q) if i128::from(state[i].conns as i64) * i128::from(self.peers[q].weight) > i128::from(state[q].conns as i64) * i128::from(self.peers[i].weight) => return self.chosen(q, &mut state, tried, now),
                    _ => return self.chosen(i, &mut state, tried, now),
                }
            }
            h.tries += 1;
            if h.tries > 20 { drop(state); return self.pick(tried) }
        }
    }

    fn least_conn(&self, tried: &mut [bool]) -> Option<usize> {
        if self.peers.len() == 1 { return self.pick(tried) } let (mut state, now) = (self.lock(), now());
        [false, true].into_iter().find_map(|backup| {
            let candidates: Vec<usize> = (0..self.peers.len()).filter(|&i| self.peers[i].backup == backup && !tried[i] && self.usable(i, &state[i], now)).collect();
            let load = |i: usize, of: usize| state[i].conns as i64 * self.peers[of].weight;
            let first = *candidates.iter().min_by(|&&a, &&b| load(a, b).cmp(&load(b, a)))?;
            let ties: Vec<usize> = candidates.into_iter().filter(|&i| load(i, first) == load(first, i)).collect();
            let (mut best, mut total) = (first, 0);
            for &i in ties.iter().filter(|_| ties.len() > 1) {
                let (p, s) = (&self.peers[i], &mut state[i]);
                (s.current, total) = (s.current + s.effective, total + s.effective);
                s.effective += (s.effective < p.weight) as i64;
                if state[i].current > state[best].current { best = i; }
            }
            state[best].current -= total;
            self.chosen(best, &mut state, tried, now)
        })
    }

    pub fn held(self: &Arc<Self>, i: usize) -> Held {
        Held(self.clone(), i, None)
    }

    pub fn learn(&self, i: usize, created: Option<String>, looked_up: Option<&str>, held: &mut Held) {
        let Some(l) = &self.sticky_learn else { return };
        let Some((id, create)) = created.map(|c| (c, true)).or(looked_up.map(|s| (s.to_string(), false))) else { return };
        let sid = self.peers[i].sticky_id();
        if l.header { l.learn(&id, create, &sid) } else { held.2 = Some((id, create, sid)) }
    }

    pub fn done(&self, i: usize, failed: bool) -> bool {
        let mut state = self.lock();
        let (p, s) = (&self.peers[i], &mut state[i]);
        if !failed {
            if s.accessed < s.checked { s.fails = 0; }
            return false;
        }
        let now = now();
        (s.fails, s.accessed, s.checked) = (s.fails + 1, now, now);
        if p.max_fails > 0 { s.effective = (s.effective - p.weight / p.max_fails as i64).max(0); }
        self.peers.len() > 1 && p.max_fails > 0 && s.fails >= p.max_fails
    }

    pub fn take_for(&self, addr: &Addr, tag: usize, h2: bool) -> Option<Conn> {
        let keepalive = self.keepalive.as_ref()?;
        let (mut cache, now) = (self.cache.lock().unwrap(), Instant::now());
        let mut from = 0;
        loop {
            from += cache.idle.iter().skip(from).position(|i| i.addr == *addr && (!keepalive.local || i.tag == tag) && i.conn.h2.is_some() == h2)?;
            let mut idle = cache.idle.remove(from)?;
            if !idle.fresh(now) || !idle.conn.quiet() { continue }
            idle.conn.requests += 1;
            return Some(idle.conn);
        }
    }

    pub fn put(self: &Arc<Self>, mut conn: Conn, addr: Addr, tag: usize) {
        let Some(keepalive) = &self.keepalive else { return };
        let now = Instant::now();
        if conn.requests >= keepalive.requests || now.duration_since(conn.opened) > keepalive.time { return }
        if CLOSING.get() || !conn.stream.drained() { return }
        let mut cache = self.cache.lock().unwrap();
        if cache.waker.as_ref().is_some_and(|w| !conn.register(w)) { return }
        if cache.idle.len() >= keepalive.max { cache.idle.pop_back(); }
        cache.idle.push_front(Idle { conn, addr, tag, until: now.checked_add(keepalive.timeout) });
        if cache.waker.is_some() { return }
        cache.waker = Some(Waker::noop().clone());
        drop(cache);
        CACHES.with_borrow_mut(|c| c.push(Arc::downgrade(self)));
        tokio::task::spawn_local(watch(Arc::downgrade(self)));
    }

    fn sweep(&self, waker: &Waker) -> Option<Option<Instant>> {
        let (mut cache, now) = (self.cache.lock().unwrap(), Instant::now());
        cache.idle.retain(|i| i.fresh(now) && i.conn.register(waker));
        // All have the same timeout.
        let first = cache.idle.back().map(|i| i.until);
        cache.waker = first.map(|_| waker.clone());
        first
    }
}

#[derive(Debug)]
pub struct Held(Arc<Upstream>, usize, Option<(String, bool, String)>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.lock()[self.1].conns -= 1;
        if let (Some(l), Some((id, create, sid))) = (&self.0.sticky_learn, self.2.take()) { l.learn(&id, create, &sid) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::block_on;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    impl Upstream {
        pub(crate) fn take(&self, addr: &SocketAddr, tag: usize) -> Option<Conn> {
            self.take_for(&(*addr).into(), tag, false)
        }
    }

    fn peers(n: usize, max_fails: u64) -> Upstream {
        let peers = (0..n).map(|i| Peer { max_fails, ..Peer::new(SocketAddr::from(([127, 0, 0, 1], 1000 + i as u16))) });
        Upstream::new(peers.collect())
    }

    #[test]
    fn a_hash_key_keeps_its_peer_and_rehashes_past_a_tried_or_failed_one() {
        let points = |u: &Upstream| crate::stream_proxy::chash_points(u.peers.iter().enumerate().map(|(i, p)| (i, &*p.name, p.weight as u64)));
        for consistent in [false, true] {
            let mut u = peers(3, 1);
            let key = Template::parse("k").unwrap();
            u.balance = if consistent { Balance::Consistent(key, points(&u)) } else { Balance::Hash(key) };
            let pick = |u: &Upstream, k: &str, tried: &mut [bool]| { u.choose(tried, &mut u.hashed([127, 0, 0, 1].into(), &[], |_| k.into())) };
            let first = pick(&u, "a", &mut [false; 3]).unwrap();
            assert!((0..5).all(|_| pick(&u, "a", &mut [false; 3]) == Some(first)));
            let mut tried = [false; 3];
            tried[first] = true;
            let other = pick(&u, "a", &mut tried).unwrap();
            assert_ne!(other, first);
            u.done(first, true);
            assert_eq!(pick(&u, "a", &mut [false; 3]), Some(other));
            assert_eq!([(); 3].map(|_| pick(&u, "", &mut [false; 3])).iter().filter(|i| **i == Some(first)).count(), 0);
        }
    }

    #[test]
    fn consistent_hash_moves_only_the_keys_of_a_removed_peer() {
        let up = |n: usize| { let mut u = peers(n, 1); let p = crate::stream_proxy::chash_points(u.peers.iter().enumerate().map(|(i, p)| (i, &*p.name, 1))); u.balance = Balance::Consistent(Template::default(), p); u };
        let (three, two) = (up(3), up(2));
        let addr = |u: &Upstream, k: usize| { let i = u.choose(&mut vec![false; u.peers.len()], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| k.to_string())).unwrap(); u.peers[i].addr.clone() };
        assert!((0..50).all(|k| { let a = addr(&three, k); a == three.peers[2].addr || a == addr(&two, k) }));
    }

    #[test]
    fn a_drained_server_takes_only_sticky_requests() {
        let mut u = peers(3, 1);
        for (i, p) in u.peers.iter_mut().enumerate() { p.route = Some(i.to_string()) }
        (u.peers[0].down, u.peers[0].drain) = (true, true);
        u.sticky_route = vec![Template::parse("$x").unwrap()];
        let pick = |u: &Upstream, route: &str| u.choose(&mut [false; 3], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| route.into()));
        assert!((0..6).all(|_| pick(&u, "") != Some(0)));
        assert_eq!([(); 3].map(|_| pick(&u, "0")), [Some(0); 3]);
        assert_eq!(u.tries(), 2);
        u.peers[0].drain = false;
        assert_ne!(pick(&u, "0"), Some(0));
        let mut one = peers(1, 1);
        (one.peers[0].route, one.peers[0].down, one.peers[0].drain) = (Some("a".into()), true, true);
        one.sticky_route = u.sticky_route.clone();
        assert_eq!((pick_one(&one, "a"), pick_one(&one, "")), (Some(0), None));
    }

    fn pick_one(u: &Upstream, route: &str) -> Option<usize> {
        u.choose(&mut [false], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| route.into()))
    }

    #[test]
    fn a_sticky_server_id_is_its_route_or_the_md5_of_its_address() {
        let mut p = Peer::new(SocketAddr::from(([127, 0, 0, 1], 8081)));
        assert_eq!(p.sticky_id(), "df2b80dc43705d28db9be6f29fe58da3");
        p.route = Some("a".into());
        assert_eq!(p.sticky_id(), "a");
    }

    #[test]
    fn a_sticky_peer_in_round_robin_counts_once_in_a_row_against_the_weights() {
        let mut u = peers(4, 1);
        for (i, p) in u.peers.iter_mut().enumerate() { p.weight = i as i64 + 1 }
        let mut u = Arc::new(Upstream::new(u.peers));
        let first = u.peers[0].sticky_id();
        let count = |u: &Arc<Upstream>, n| { let mut c = [0; 4]; for _ in 0..n { let i = u.choose(&mut [false; 4], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| String::new())).unwrap(); c[i] += 1; drop(u.held(i)) } c };
        assert_eq!(count(&u, 100), [10, 20, 30, 40]);
        let cookie = vec![("Cookie".to_string(), "s=x; sticky=".to_string() + &first)];
        let mut stuck = u.hashed([127, 0, 0, 1].into(), &cookie, |_| String::new());
        assert_eq!(stuck.hint, None);
        Arc::get_mut(&mut u).unwrap().sticky_cookie = Some(StickyCookie::parse(&["sticky".into()]).unwrap());
        for _ in 0..100 {
            stuck = u.hashed([127, 0, 0, 1].into(), &cookie, |_| String::new());
            let i = u.choose(&mut [false; 4], &mut stuck).unwrap();
            assert_eq!(i, 0);
            drop(u.held(i));
        }
        assert_eq!(count(&u, 100), [9, 20, 30, 41]);
        let mut gone = u.hashed([127, 0, 0, 1].into(), &cookie, |_| String::new());
        assert_eq!(u.choose(&mut [true, false, false, false], &mut gone).map(|i| i != 0), Some(true));
    }

    #[test]
    fn a_learned_session_sends_its_requests_to_the_server_that_answered_it() {
        let args = |a: &str| a.split(' ').map(String::from).collect::<Vec<_>>();
        let mut learn = Learn::parse(&args("lookup=$arg_x create=$arg_y zone=learn_test:1m timeout=5")).unwrap();
        learn.memory = Some(crate::shm::zone("learn test", 1 << 20).unwrap());
        let mut u = Upstream::new(vec![Peer::new(SocketAddr::from(([127, 0, 0, 1], 1))), Peer::new(SocketAddr::from(([127, 0, 0, 1], 2)))]);
        u.sticky_learn = Some(Arc::new(learn));
        let u = Arc::new(u);
        let pick = |v: &str| { let mut h = u.hashed([127, 0, 0, 1].into(), &[], |_| v.into()); (u.choose(&mut [false; 2], &mut h), h.session) };
        assert_eq!(pick("s"), (Some(0), Some("s".to_string())));
        let mut held = u.held(0);
        u.learn(1, Some("s".into()), None, &mut held);
        assert_eq!(pick("s").0, Some(1));
        drop(held);
        assert_eq!([(); 3].map(|_| pick("s").0), [Some(1); 3]);
        let mut held = u.held(1);
        u.learn(0, None, Some("t"), &mut held);
        drop(held);
        assert_eq!(u.sticky_learn.as_ref().unwrap().server("t"), None);
        let mut held = u.held(1);
        u.learn(0, None, Some("s"), &mut held);
        drop(held);
        assert_eq!(u.sticky_learn.as_ref().unwrap().server("s"), Some(u.peers[0].sticky_id()));
        let err = |a: &str| Learn::parse(&args(a)).unwrap_err();
        assert_eq!(err("create=$a zone=z:1m"), "\"sticky\" directive \"lookup\" parameter is not specified");
        assert_eq!(err("lookup=$a zone=z:1m"), "\"sticky\" directive \"create\" parameter is not specified");
        assert_eq!(err("lookup=$a create=$b"), "\"sticky\" directive \"zone\" parameter is not specified");
        assert_eq!(err("lookup=a create=$b zone=z:1m"), "\"sticky\" directive missing variable in the \"lookup\" parameter");
        assert_eq!(err("lookup=$a create=$b zone=z:1k"), "\"sticky\" directive zone is too small");
        assert_eq!(err("lookup=$a create=$b zone=z"), "\"sticky\" directive zone size is not specified");
        assert_eq!(err("lookup=$a create=$b zone=z:1m timeout=0"), "\"sticky\" directive invalid timeout");
        assert_eq!(err("lookup=$a create=$b zone=z:1m bad"), "unknown parameter \"bad\"");
        let expiring = Learn { timeout: 1, ..u.sticky_learn.as_deref().unwrap().clone() };
        expiring.learn("e", true, "x");
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(expiring.server("e"), None);
    }

    #[test]
    fn a_sticky_cookie_is_read_and_written_as_nginx_does() {
        let args = |a: &str| a.split(' ').map(String::from).collect::<Vec<_>>();
        let c = StickyCookie::parse(&["s".into(), "domain=$x".into(), "path=/".into(), "expires=1h 3m".into(), "secure".into(), "httponly".into(), "samesite=$y".into()]).unwrap();
        let header = |x: &str, y: &str| c.header("id", |t| if t == &Template::parse("$x").unwrap() { x.into() } else { y.into() }, 0);
        assert_eq!(header("a.b", "LAX"), "s=id; expires=Thu, 01-Jan-70 01:03:00 GMT; max-age=3780; domain=a.b; httponly; secure; samesite=LAX; path=/");
        assert_eq!(header("", "bogus"), "s=id; expires=Thu, 01-Jan-70 01:03:00 GMT; max-age=3780; httponly; secure; samesite=strict; path=/");
        assert_eq!(header("", ""), "s=id; expires=Thu, 01-Jan-70 01:03:00 GMT; max-age=3780; httponly; secure; path=/");
        let max = StickyCookie::parse(&args("s expires=max")).unwrap();
        assert_eq!(max.header("r1", |_| String::new(), 0), "s=r1; expires=Thu, 31-Dec-37 23:55:55 GMT; max-age=315360000");
        assert_eq!(cookie_time(4_102_444_800), "Fri, 01-Jan-2100 00:00:00 GMT");
        let err = |a: &str| StickyCookie::parse(&args(a)).unwrap_err();
        assert_eq!(err("s foo"), "unknown parameter \"foo\"");
        assert_eq!(err("s secure=1"), "unknown parameter \"secure=1\"");
        assert_eq!(err("s expires=-1"), "\"sticky\" directive invalid \"expires\" parameter value");
        assert_eq!(err("s samesite=bad"), "\"sticky\" directive invalid \"samesite\" parameter value");
        assert_eq!(err("s domain="), "\"sticky\" directive no value for \"domain\"");
        assert_eq!(err("s secure secure"), "\"sticky\" directive parameter \"secure\" is duplicate");
    }

    #[test]
    fn a_sticky_route_picks_its_server_while_it_can_take_the_request() {
        let mut u = peers(3, 1);
        (u.peers[1].route, u.peers[2].route, u.peers[2].max_conns) = (Some("b".into()), Some("c".into()), 1);
        u.sticky_route = vec![Template::parse("$x").unwrap(), Template::parse("$y").unwrap()];
        let pick = |u: &Upstream, values: [&str; 2], tried: &mut [bool]| u.choose(tried, &mut u.hashed([127, 0, 0, 1].into(), &[], |t| values[(t != &u.sticky_route[0]) as usize].into()));
        assert_eq!([(); 3].map(|_| pick(&u, ["", "b"], &mut [false; 3])), [Some(1); 3]);
        assert_eq!(pick(&u, ["c", "b"], &mut [false; 3]), Some(2));
        assert_ne!(pick(&u, ["c", ""], &mut [false; 3]), Some(2));
        assert_ne!(pick(&u, ["b", ""], &mut [false, true, false]), Some(1));
        u.done(1, true);
        assert_ne!(pick(&u, ["b", ""], &mut [false; 3]), Some(1));
    }

    #[test]
    fn a_sticky_route_reaches_a_backup_server_once_the_primary_ones_are_tried() {
        let mut u = peers(4, 1);
        (u.peers[2].backup, u.peers[3].backup) = (true, true);
        (u.peers[0].route, u.peers[2].route, u.peers[3].route) = (Some("a".into()), Some("b".into()), Some("a".into()));
        u.sticky_route = vec![Template::parse("$x").unwrap()];
        let mut h = u.hashed([127, 0, 0, 1].into(), &[], |_| "b".into());
        let mut tried = [false; 4];
        let first = u.choose(&mut tried, &mut h).unwrap();
        let second = u.choose(&mut tried, &mut h).unwrap();
        assert_eq!(([first, second].contains(&0), [first, second].contains(&1), u.choose(&mut tried, &mut h)), (true, true, Some(2)));
        let mut h = u.hashed([127, 0, 0, 1].into(), &[], |_| "a".into());
        let mut tried = [false; 4];
        assert_eq!(u.choose(&mut tried, &mut h), Some(0));
        let next = u.choose(&mut tried, &mut h);
        assert_eq!((next, u.choose(&mut tried, &mut h)), (Some(1), Some(3)));
    }

    #[test]
    fn ip_hash() {
        let mut u = peers(3, 1);
        u.balance = Balance::IpHash;
        let client = |a: [u8; 4]| Hashed::new(IpAddr::from(a));
        let first = u.choose(&mut [false; 3], &mut client([10, 0, 0, 1])).unwrap();
        assert_eq!(u.choose(&mut [false; 3], &mut client([10, 0, 0, 2])), Some(first));
        assert_eq!(u.choose(&mut [false; 3], &mut client([127, 0, 0, 1])), Some(2));
        let (mut tried, mut h) = ([false, false, true], client([127, 0, 0, 1]));
        assert_eq!((u.choose(&mut tried, &mut h), tried, h.hash, h.tries), (Some(1), [false, true, true], 4957, 2));
        let v6 = Hashed::new("::1".parse().unwrap());
        assert_eq!((v6.addr.len(), v6.hash), (16, 89));
        let mut h = client([127, 0, 0, 1]);
        h.tries = 21;
        assert!(u.choose(&mut [false; 3], &mut h).is_some());
        let mut one = peers(1, 1);
        one.balance = Balance::IpHash;
        assert_eq!(one.choose(&mut [false], &mut client([1, 2, 3, 4])), Some(0));
    }

    #[test]
    fn random_picks_usable_servers_and_two_takes_the_less_loaded() {
        let mut h = Hashed::new([127, 0, 0, 1].into());
        let mut u = peers(3, 1);
        (u.balance, u.peers[2].down) = (Balance::Random(false), true);
        let u = Arc::new(u);
        for _ in 0..50 { let i = u.choose(&mut [false; 3], &mut h).unwrap(); assert!(i < 2); drop(u.held(i)); h.tries = 0 }
        assert_eq!(u.choose(&mut [true, false, false], &mut h), Some(1));
        let mut two = peers(2, 1);
        two.balance = Balance::Random(true);
        let two = Arc::new(two);
        let held = two.held(two.choose(&mut [false; 2], &mut h).unwrap());
        h.tries = 0;
        for _ in 0..20 { let i = two.choose(&mut [false; 2], &mut h).unwrap(); assert_ne!(i, held.1); drop(two.held(i)); h.tries = 0 }
        let mut one = peers(1, 1);
        one.balance = Balance::Random(true);
        assert_eq!([(); 2].map(|_| one.choose(&mut [false], &mut h)), [Some(0); 2]);
    }

    #[test]
    fn a_zone_shares_the_state_of_its_servers_between_processes() {
        let mut u = peers(2, 1);
        u.balance = Balance::LeastConn;
        u.share().unwrap();
        let u = Arc::new(u);
        let mut h = Hashed::new([127, 0, 0, 1].into());
        match unsafe { libc::fork() } {
            0 => { std::mem::forget(u.held(u.choose(&mut [false; 2], &mut h).unwrap())); unsafe { libc::_exit(0) } }
            child => { let mut status = 0; unsafe { libc::waitpid(child, &mut status, 0) }; }
        }
        assert_eq!(u.lock().iter().map(|s| s.conns).collect::<Vec<_>>(), [1, 0]);
        assert_eq!(u.choose(&mut [false; 2], &mut h), Some(1));
    }

    #[test]
    fn resolved_names_join_the_static_servers() {
        let mut u = peers(1, 1);
        u.balance = Balance::LeastConn;
        let template = Peer { max_fails: 0, weight: 3, ..Peer::new(SocketAddr::from(([0, 0, 0, 0], 80))) };
        u.resolving = vec![Resolving { peer: template, host: "example.net".into(), port: 80, service: None }];
        let u = Arc::new(u);
        assert!(Arc::ptr_eq(&u.now(), &u));
        u.publish(&[Some(vec![("127.0.0.5:80".parse().unwrap(), 3, false), ("[::1]:80".parse().unwrap(), 3, true)])]);
        let now = u.now();
        assert_eq!(now.peers.iter().map(|p| (&*p.name, p.weight, p.max_fails, p.backup)).collect::<Vec<_>>(), [("127.0.0.1:1000", 1, 1, false), ("127.0.0.5:80", 3, 0, false), ("[::1]:80", 3, 0, true)]);
        assert!(matches!(now.balance, Balance::LeastConn) && now.resolving.is_empty());
        u.publish(&[None]);
        assert_eq!(u.now().peers.len(), 1);
        let served = u.served(&u.resolving[0], vec![("127.0.0.6:81".parse().unwrap(), 5, 10), ("127.0.0.7:82".parse().unwrap(), 5, 20)]);
        assert_eq!(served, [("127.0.0.6:81".parse().unwrap(), 3, false), ("127.0.0.7:82".parse().unwrap(), 3, true)]);
    }

    #[test]
    fn least_conn() {
        let mut u = peers(3, 1);
        u.balance = Balance::LeastConn;
        let u = Arc::new(u);
        let mut h = Hashed::new([127, 0, 0, 1].into());
        let picks: Vec<usize> = (0..3).map(|_| { let i = u.choose(&mut [false; 3], &mut h).unwrap(); drop(u.held(i)); i }).collect();
        assert_eq!(picks, [0, 1, 2]);
        let held = [u.held(u.choose(&mut [false; 3], &mut h).unwrap()), u.held(u.choose(&mut [false; 3], &mut h).unwrap())];
        assert_eq!(u.choose(&mut [false; 3], &mut h), Some(2));
        drop(held);
        let mut tried = [true, true, true];
        assert_eq!(u.choose(&mut tried, &mut h), None);
        let mut b = peers(2, 1);
        (b.balance, b.peers[1].backup) = (Balance::LeastConn, true);
        assert_eq!(b.choose(&mut [true, false], &mut h), Some(1));
        let mut one = peers(1, 1);
        one.balance = Balance::LeastConn;
        assert_eq!([(); 2].map(|_| one.choose(&mut [false], &mut h)), [Some(0); 2]);
    }

    #[test]
    fn round_robin() {
        let u = peers(2, 1);
        let picks: Vec<usize> = (0..4).map(|_| u.pick(&mut [false, false]).unwrap()).collect();
        assert_eq!(picks, vec![0, 1, 0, 1]);
    }

    #[test]
    fn failed_servers_rest_and_backups_come_last() {
        let mut u = peers(2, 1);
        u.peers[1].backup = true;
        let u = Upstream::new(u.peers.clone());
        let mut tried = [false, false];
        assert_eq!(u.pick(&mut tried), Some(0));
        u.done(0, true);
        assert_eq!(u.pick(&mut tried), Some(1));
        assert_eq!(u.pick(&mut tried), None);
        assert_eq!(u.pick(&mut [false, false]), Some(1));
        u.done(1, false);
    }

    #[test]
    fn down_servers_are_never_tried() {
        let mut u = peers(2, 1);
        u.peers[0].down = true;
        let u = Upstream::new(u.peers.clone());
        assert_eq!(u.tries(), 1);
        assert_eq!(u.pick(&mut [false, false]), Some(1));
        assert_eq!(u.pick(&mut [false, true]), None);
    }

    #[test]
    fn a_single_server_is_picked_again() {
        let (one, two) = (peers(1, 1), peers(2, 1));
        let (mut tried, mut both) = ([false], [false, false]);
        assert_eq!([(); 3].map(|_| one.pick(&mut tried)), [Some(0); 3]);
        assert_eq!([(); 3].map(|_| two.pick(&mut both)), [Some(0), Some(1), None]);
    }

    fn keeping(keepalive: Keepalive) -> Arc<Upstream> {
        let mut u = peers(1, 1);
        u.keepalive = Some(keepalive);
        Arc::new(u)
    }

    #[test]
    fn max_conns_keeps_servers_from_more() {
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let peers = vec![Peer { max_conns: 1, ..Peer::new(addr(1)) }, Peer { backup: true, ..Peer::new(addr(2)) }];
        let u = Arc::new(Upstream::new(peers));
        let held = u.held(u.pick(&mut [false; 2]).unwrap());
        let mut tried = [false; 2];
        assert_eq!((u.pick(&mut tried), u.pick(&mut tried)), (Some(1), None));
        drop(held);
        assert_eq!(u.pick(&mut [false; 2]), Some(0));
        assert_eq!(Addr::Unix(std::path::Path::new("/s").into()).to_string(), "unix:/s");
        assert_eq!(Addr::Name("app".into(), 8080).to_string(), "app:8080");
    }

    fn server() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        (l, addr)
    }

    async fn open(l: &TcpListener) -> (Conn, TcpStream, u16) {
        let s = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (other, from) = l.accept().unwrap();
        other.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (Conn::new(Stream::Tcp(s), Instant::now()), other, from.port())
    }

    fn port(conn: &Option<Conn>) -> Option<u16> {
        conn.as_ref().map(|c| c.stream.tcp().unwrap().local_addr().unwrap().port())
    }

    fn closed(mut other: &TcpStream) -> bool {
        match other.read(&mut [0]) {
            Ok(n) => n == 0,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }

    fn idle(u: &Upstream) -> usize {
        u.cache.lock().unwrap().idle.len()
    }

    fn tasks(u: &Arc<Upstream>) -> usize {
        CACHES.with_borrow(|c| c.iter().filter(|w| w.ptr_eq(&Arc::downgrade(u))).count())
    }

    async fn wait(done: impl Fn() -> bool) {
        for _ in 0..500 {
            if done() { return }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("it did not happen");
    }

    async fn run(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    async fn exchange(conn: &mut Conn, mut other: &TcpStream) {
        conn.stream.write_all(b"q").await.unwrap();
        other.read_exact(&mut [0]).unwrap();
        other.write_all(b"a").unwrap();
        conn.stream.read_exact(&mut [0]).await.unwrap();
    }

    const ACTS: [fn(&TcpStream); 2] = [|s| s.shutdown(std::net::Shutdown::Write).unwrap(), |mut s| s.write_all(b"x").unwrap()];

    fn pause(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    #[test]
    fn last_kept_is_first_used_and_the_oldest_makes_room() {
        block_on(async {
            let (u, (l, addr)) = (keeping(Keepalive { max: 2, ..Keepalive::default() }), server());
            let ((a, a_other, _), (b, _b, b_port), (c, _c, c_port)) = (open(&l).await, open(&l).await, open(&l).await);
            for conn in [a, b, c] { u.put(conn, addr.into(), 0); }
            assert_eq!((idle(&u), tasks(&u)), (2, 1));
            assert!(closed(&a_other));
            assert_eq!(port(&u.take(&addr, 0)), Some(c_port));
            assert_eq!(port(&u.take(&addr, 0)), Some(b_port));
            assert!(u.take(&addr, 0).is_none());
        });
    }

    #[test]
    fn connections_are_of_a_server_and_a_location() {
        block_on(async {
            for local in [true, false] {
                let (u, (l, addr), (l2, addr2)) = (keeping(Keepalive { local, ..Keepalive::default() }), server(), server());
                let ((a, _a, a_port), (b, _b, b_port)) = (open(&l).await, open(&l2).await);
                u.put(a, addr.into(), 1);
                u.put(b, addr2.into(), 1);
                assert_eq!(port(&u.take(&addr, 2)), (!local).then_some(a_port));
                assert_eq!(port(&u.take(&addr, 1)), local.then_some(a_port));
                assert!(u.take(&addr, 1).is_none());
                assert_eq!(port(&u.take(&addr2, 1)), Some(b_port));
            }
        });
    }

    #[test]
    fn a_connection_is_of_http2_or_not() {
        block_on(async {
            let (u, (l, addr)) = (keeping(Keepalive { local: false, ..Keepalive::default() }), server());
            let ((mut a, _a, a_port), (b, _b, b_port)) = (open(&l).await, open(&l).await);
            a.h2 = Some(Box::new(crate::h2::Session::default()));
            u.put(a, addr.into(), 0);
            u.put(b, addr.into(), 0);
            assert_eq!(port(&u.take_for(&addr.into(), 0, true)), Some(a_port));
            assert!(u.take_for(&addr.into(), 0, true).is_none());
            assert_eq!(port(&u.take(&addr, 0)), Some(b_port));
        });
    }

    #[test]
    fn a_connection_has_so_many_requests_and_so_much_time() {
        block_on(async {
            let (l, addr) = server();
            let u = keeping(Keepalive { requests: 1, ..Keepalive::default() });
            let (conn, other, _) = open(&l).await;
            u.put(conn, addr.into(), 0);
            assert!(idle(&u) == 0 && tasks(&u) == 0 && closed(&other));

            let u = keeping(Keepalive { requests: 2, ..Keepalive::default() });
            let (conn, other, _) = open(&l).await;
            u.put(conn, addr.into(), 0);
            let conn = u.take(&addr, 0).unwrap();
            assert_eq!(conn.requests, 2);
            u.put(conn, addr.into(), 0);
            assert!(idle(&u) == 0 && closed(&other));

            let u = keeping(Keepalive { time: Duration::from_secs(5), ..Keepalive::default() });
            let (mut conn, _other, _) = open(&l).await;
            conn.opened -= Duration::from_secs(1);
            u.put(conn, addr.into(), 0);
            let mut conn = u.take(&addr, 0).unwrap();
            conn.opened -= Duration::from_secs(5);
            u.put(conn, addr.into(), 0);
            assert_eq!(idle(&u), 0);
        });
    }

    #[test]
    fn a_connection_is_idle_for_so_long() {
        block_on(async {
            let (u, (l, addr)) = (keeping(Keepalive { timeout: Duration::from_millis(50), ..Keepalive::default() }), server());
            let ((a, a_other, _), (b, b_other, _)) = (open(&l).await, open(&l).await);
            u.put(a, addr.into(), 0);
            pause(60);
            assert!(u.take(&addr, 0).is_none());
            assert!(idle(&u) == 0 && closed(&a_other));
            u.put(b, addr.into(), 0);
            assert_eq!(idle(&u), 1);
            wait(|| idle(&u) == 0).await;
            assert!(closed(&b_other));

            let u = keeping(Keepalive { timeout: Duration::MAX, ..Keepalive::default() });
            let (conn, _other, _) = open(&l).await;
            u.put(conn, addr.into(), 0);
            run(250).await;
            assert!(u.take(&addr, 0).is_some());
        });
    }

    #[test]
    fn a_connection_the_server_closes_or_sends_on_is_not_used() {
        block_on(async {
            for act in ACTS {
                let (u, (l, addr)) = (keeping(Keepalive::default()), server());
                let ((a, _a, a_port), (b, b_other, _)) = (open(&l).await, open(&l).await);
                u.put(a, addr.into(), 0);
                u.put(b, addr.into(), 0);
                act(&b_other);
                pause(20);
                assert_eq!(idle(&u), 2);
                let a = u.take(&addr, 0);
                assert_eq!((port(&a), idle(&u)), (Some(a_port), 0));
                assert!(closed(&b_other));
                let (b, b_other, _) = open(&l).await;
                act(&b_other);
                pause(20);
                u.put(b, addr.into(), 0);
                wait(|| idle(&u) == 0).await;
                assert!(closed(&b_other));
                let (b, b_other, _) = open(&l).await;
                u.put(a.unwrap(), addr.into(), 0);
                u.put(b, addr.into(), 0);
                act(&b_other);
                wait(|| idle(&u) == 1).await;
                assert!(closed(&b_other));
                assert_eq!(port(&u.take(&addr, 0)), Some(a_port));
            }
        });
    }

    #[test]
    fn a_worker_shutting_down_keeps_none() {
        // On a thread of its own, as nothing is kept on it from then on.
        std::thread::spawn(|| block_on(async {
            let (u, u2, (l, addr)) = (keeping(Keepalive::default()), keeping(Keepalive::default()), server());
            let ((a, a_other, _), (b, b_other, _), (c, c_other, _)) = (open(&l).await, open(&l).await, open(&l).await);
            u.put(a, addr.into(), 0);
            run(20).await;
            u2.put(b, addr.into(), 0);
            close_idle();
            assert_eq!((idle(&u), idle(&u2)), (0, 0));
            assert!(closed(&a_other) && closed(&b_other));
            u.put(c, addr.into(), 0);
            assert!(idle(&u) == 0 && closed(&c_other));
            wait(|| tasks(&u) + tasks(&u2) == 0).await;
        })).join().unwrap();
    }

    #[test]
    fn without_keepalive_none_is_kept() {
        block_on(async {
            let (u, (l, addr)) = (Arc::new(peers(1, 1)), server());
            let (conn, other, _) = open(&l).await;
            u.put(conn, addr.into(), 0);
            assert!(idle(&u) == 0 && tasks(&u) == 0 && closed(&other));
            assert!(u.take(&addr, 0).is_none());
        });
    }

    #[test]
    fn the_task_ends_and_starts_again() {
        block_on(async {
            let (u, (l, addr)) = (keeping(Keepalive::default()), server());
            let ((a, _a, _), (b, b_other, _)) = (open(&l).await, open(&l).await);
            u.put(a, addr.into(), 0);
            let a = u.take(&addr, 0).unwrap();
            u.put(a, addr.into(), 0);
            assert_eq!(tasks(&u), 1);
            let _a = u.take(&addr, 0).unwrap();
            wait(|| tasks(&u) == 0).await;
            assert!(!u.cache.lock().unwrap().waker.is_some());
            u.put(b, addr.into(), 0);
            assert_eq!(tasks(&u), 1);
            drop(b_other);
            wait(|| idle(&u) == 0 && tasks(&u) == 0).await;

            for ms in [0, 20] {
                let u = keeping(Keepalive { timeout: Duration::MAX, ..Keepalive::default() });
                let (c, c_other, _) = open(&l).await;
                u.put(c, addr.into(), 0);
                if ms > 0 { run(ms).await }
                let weak = Arc::downgrade(&u);
                drop(u);
                assert!(weak.upgrade().is_none() && closed(&c_other));
                wait(|| CACHES.with_borrow(|c| !c.iter().any(|w| w.ptr_eq(&weak)))).await;
            }
        });
    }

    #[test]
    fn the_task_sees_what_comes() {
        block_on(async {
            for act in ACTS {
                let (u, (l, addr)) = (keeping(Keepalive::default()), server());
                let ((a, a_other, _), (b, b_other, _)) = (open(&l).await, open(&l).await);
                u.put(a, addr.into(), 0);
                run(20).await;
                u.put(b, addr.into(), 0);
                run(20).await;
                assert_eq!((idle(&u), tasks(&u)), (2, 1));
                act(&b_other);
                wait(|| idle(&u) == 1).await;
                assert!(closed(&b_other));
                act(&a_other);
                wait(|| idle(&u) == 0 && tasks(&u) == 0).await;
                assert!(closed(&a_other));
            }
        });
    }

    #[test]
    fn the_task_waits_for_the_first_that_is_left() {
        block_on(async {
            let timeout = Duration::from_millis(300);
            let (u, (l, addr)) = (keeping(Keepalive { timeout, ..Keepalive::default() }), server());
            let ((a, _a, a_port), (b, b_other, _), (c, _c, c_port)) = (open(&l).await, open(&l).await, open(&l).await);
            u.put(a, addr.into(), 0);
            run(100).await;
            let kept = Instant::now();
            u.put(b, "127.0.0.1:1".parse::<SocketAddr>().unwrap().into(), 0);
            let a = u.take(&addr, 0);
            assert_eq!((port(&a), idle(&u), tasks(&u)), (Some(a_port), 1, 1));
            wait(|| idle(&u) == 0).await;
            assert!((timeout..Duration::from_secs(2)).contains(&kept.elapsed()) && closed(&b_other));
            wait(|| tasks(&u) == 0).await;

            u.put(c, addr.into(), 0);
            run(20).await;
            let c = u.take(&addr, 0);
            assert_eq!((port(&c), idle(&u), tasks(&u)), (Some(c_port), 0, 1));
            wait(|| tasks(&u) == 0).await;
        });
    }

    #[test]
    fn a_connection_kept_again_is_watched() {
        block_on(async {
            for act in ACTS {
                let (u, (l, addr)) = (keeping(Keepalive::default()), server());
                let (conn, other, _) = open(&l).await;
                u.put(conn, addr.into(), 0);
                run(20).await;
                let mut conn = u.take(&addr, 0).unwrap();
                exchange(&mut conn, &other).await;
                u.put(conn, addr.into(), 0);
                run(20).await;
                assert_eq!((idle(&u), tasks(&u)), (1, 1));
                act(&other);
                wait(|| idle(&u) == 0 && tasks(&u) == 0).await;
                assert!(closed(&other));
            }
        });
    }

    #[test]
    fn the_task_does_not_run_while_nothing_happens() {
        block_on(async {
            let (u, (l, addr)) = (keeping(Keepalive::default()), server());
            let ((a, _a, _), (b, b_other, _)) = (open(&l).await, open(&l).await);
            u.put(a, addr.into(), 0);
            u.put(b, addr.into(), 0);
            run(20).await;
            let polls = POLLS.get();
            assert!(polls > 0);
            run(300).await;
            assert_eq!(POLLS.get(), polls);
            for _ in 0..100 {
                let mut b = u.take(&addr, 0).unwrap();
                exchange(&mut b, &b_other).await;
                u.put(b, addr.into(), 0);
                run(1).await;
            }
            assert_eq!((POLLS.get(), idle(&u), tasks(&u)), (polls, 2, 1));
        });
    }
}
