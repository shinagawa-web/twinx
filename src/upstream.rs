use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::Interest;

pub use twinx_engine::upstream::{Addr, Balance, Expires, Keepalive, LearnPlain, Peer, Resolving, StickyCookie, samesite};

use crate::resolved::{Name, Resolved};
use crate::stream::Stream;
use crate::vars::Template;

#[derive(Debug)]
pub struct Hashed { addr: Vec<u8>, hash: u64, rehash: u64, tries: u32, hint: Option<String>, pub session: Option<String> }

impl Hashed {
    pub fn new(client: IpAddr) -> Hashed {
        let addr = match client { IpAddr::V4(a) => a.octets()[..3].to_vec(), IpAddr::V6(a) => a.octets().to_vec() };
        Hashed { addr, hash: 89, rehash: 0, tries: 0, hint: None, session: None }
    }
}

pub fn sticky_id(peer: &Peer) -> String {
    use md5::Digest;
    peer.route.clone().unwrap_or_else(|| md5::Md5::digest(peer.addr.to_string()).iter().map(|b| format!("{b:02x}")).collect())
}

pub fn cookie_header(c: &StickyCookie, value: &str, render: impl Fn(&Template) -> String, now: i64) -> String {
    let mut out = format!("{}={value}", c.name);
    match c.expires {
        Some(Expires::Max) => out += "; expires=Thu, 31-Dec-37 23:55:55 GMT; max-age=315360000",
        Some(Expires::In(t)) => out += &format!("; expires={}; max-age={t}", cookie_time(now.saturating_add(t))),
        None => {}
    }
    if let Some(domain) = c.domain.as_ref().map(&render).filter(|d| !d.is_empty()) { out += &format!("; domain={domain}") }
    if c.httponly { out += "; httponly" }
    if c.secure { out += "; secure" }
    if let Some(given) = c.samesite.as_ref().map(&render).filter(|s| !s.is_empty()) { out += &format!("; samesite={}", samesite(&given).unwrap_or("strict")) }
    if let Some(path) = &c.path { out += &format!("; path={path}") }
    out
}

#[derive(Debug, Clone)]
pub struct Learn {
    pub plain: LearnPlain,
    pub memory: OnceLock<Arc<crate::shm::Zone>>,
}

impl Learn {
    pub fn new(plain: LearnPlain) -> Learn {
        Learn { plain, memory: OnceLock::new() }
    }

    pub fn server(&self, session: &str) -> Option<String> {
        String::from_utf8(self.memory.get()?.get(session.as_bytes(), crate::clock::msec()).filter(|v| !v.is_empty())?).ok()
    }

    pub fn learn(&self, session: &str, create: bool, server: &str) {
        let Some(memory) = self.memory.get() else { return };
        let now = crate::clock::msec();
        if create || memory.get(session.as_bytes(), now).is_some_and(|v| !v.is_empty()) { memory.put(session.as_bytes(), server.as_bytes(), now + self.plain.timeout); }
    }
}

pub fn cookie_time(t: i64) -> String {
    use chrono::Datelike;
    let t = chrono::DateTime::from_timestamp(t, 0).unwrap_or_default();
    t.format(if t.year() > 2037 { "%a, %d-%b-%Y %H:%M:%S GMT" } else { "%a, %d-%b-%y %H:%M:%S GMT" }).to_string()
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct State {
    pub current: i64,
    pub effective: i64,
    pub fails: u64,
    pub accessed: u64,
    pub checked: u64,
    pub conns: u64,
}

#[derive(Debug)]
pub struct Conn {
    pub stream: Stream,
    pub h2: Option<Box<crate::h2::Session>>,
    opened: Instant,
    requests: u32,
    pub slot: Option<crate::h2::Slot>,
    pub seat: Option<crate::http::Seat>,
    pub timer: crate::stream::Timer,
    pub nodelay: bool,
    limited: bool,
    pub ahead: Option<Box<Sent>>,
}

#[derive(Debug)]
pub struct Sent { pub answer: Vec<u8>, pub went: usize, pub rest: Vec<u8>, pub start: Instant, pub at: Instant, pub failed: Option<std::io::Error> }

impl Conn {
    pub fn new(stream: Stream, opened: Instant) -> Conn {
        Conn { stream, h2: None, opened, requests: 1, slot: None, seat: None, timer: Default::default(), nodelay: false, limited: false, ahead: None }
    }

    pub fn set_nodelay(&mut self) {
        if self.nodelay { return }
        let Some(tcp) = self.stream.tcp() else { return };
        self.nodelay = tcp.set_nodelay(true).is_ok();
        #[cfg(test)]
        NODELAYS.set(NODELAYS.get() + usize::from(self.nodelay));
    }

    pub fn limit(&mut self) {
        if self.limited { return }
        let Some(tcp) = self.stream.tcp() else { return };
        crate::conduit::limit(tcp);
        self.limited = true;
    }

    fn unlimit(&mut self) -> bool {
        self.limited = self.limited && !self.stream.tcp().is_some_and(crate::conduit::unlimit);
        !self.limited
    }

    fn quiet(&mut self) -> bool {
        self.stream.drained() && matches!(self.peek(), Err(e) if e.raw_os_error() == Some(libc::EAGAIN))
    }

    fn peek(&self) -> std::io::Result<usize> {
        socket2::SockRef::from(self.stream.tcp().expect("a proxied server is connected over TCP")).peek(&mut [MaybeUninit::uninit()])
    }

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

#[derive(Debug)]
struct Waiter {
    id: u64,
    addr: Addr,
    tag: usize,
    waker: Waker,
    conn: Option<Conn>,
}

#[derive(Debug, Default)]
struct Cache {
    idle: VecDeque<Idle>,
    waiters: VecDeque<Waiter>,
    last_waiter: u64,
    waker: Option<Waker>,
    crowded: Option<Instant>,
}

impl Cache {
    fn sweep(&mut self, waker: &Waker) -> Option<Option<Instant>> {
        let now = Instant::now();
        self.idle.retain(|i| i.fresh(now) && i.conn.register(waker));
        let first = self.idle.back().map(|i| i.until);
        self.waker = first.map(|_| waker.clone());
        first
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        if let Some(w) = self.waker.take() { w.wake() }
    }
}

thread_local! {
    static CLOSING: Cell<bool> = const { Cell::new(false) };
    static CACHES: RefCell<Vec<Weak<Mutex<Cache>>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    static POLLS: Cell<usize> = const { Cell::new(0) };
    pub(crate) static NODELAYS: Cell<usize> = const { Cell::new(0) };
}

pub fn close_idle() {
    CLOSING.set(true);
    let caches: Vec<Arc<Mutex<Cache>>> = CACHES.with_borrow(|c| c.iter().filter_map(Weak::upgrade).collect());
    for shared in caches {
        let mut cache = shared.lock().unwrap();
        cache.idle.clear();
        let waker = cache.waker.clone();
        drop(cache);
        if let Some(w) = waker { w.wake() }
    }
}

async fn watch(cache: Weak<Mutex<Cache>>) {
    let mut sleep = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    std::future::poll_fn(|cx| {
        #[cfg(test)]
        POLLS.set(POLLS.get() + 1);
        loop {
            let Some(until) = cache.upgrade().and_then(|c| c.lock().unwrap().sweep(cx.waker())) else { return Poll::Ready(()) };
            let Some(until) = until else { return Poll::Pending };
            sleep.as_mut().reset(until.into());
            std::task::ready!(sleep.as_mut().poll(cx));
        }
    }).await;
    CACHES.with_borrow_mut(|c| c.retain(|w| !w.ptr_eq(&cache)));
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
    pub memory: OnceLock<Arc<crate::shm::Zone>>,
    addrs: Vec<Box<str>>,
    resolved: RwLock<Option<Arc<Upstream>>>,
    state: Arc<Shared>,
    placed: Option<Vec<Placed<Found>>>,
    cache: Arc<Mutex<Cache>>,
    out: AtomicUsize,
}

type Found = crate::resolved::Found<i64>;
pub type Placed<F> = (usize, F, Arc<usize>);

#[derive(Debug)]
struct Zone(Arc<crate::shm::Owned>, *mut State, #[expect(dead_code)] crate::shm::Trial);

static LOCKS: Mutex<Vec<(String, Weak<crate::shm::Owned>)>> = Mutex::new(Vec::new());

fn lock_of(name: &str) -> Result<Arc<crate::shm::Owned>, String> {
    let mut locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(known) = locks.iter().filter(|l| l.0 == name).find_map(|l| l.1.upgrade()) { return Ok(known) }
    let lock = Arc::new(crate::shm::Lock::shared(name)?);
    locks.retain(|l| l.1.strong_count() > 0);
    locks.push((name.to_string(), Arc::downgrade(&lock)));
    Ok(lock)
}

unsafe impl Send for Zone {}
unsafe impl Sync for Zone {}

const COUNTS: usize = 7 * size_of::<u64>();

impl State {
    fn bytes(&self, holders: u64) -> [u8; COUNTS] {
        let words = [self.current as u64, self.effective as u64, self.fails, self.accessed, self.checked, self.conns, holders];
        let mut bytes = [0; COUNTS];
        for (to, word) in bytes.chunks_exact_mut(8).zip(words) { to.copy_from_slice(&word.to_le_bytes()) }
        bytes
    }

    fn read(bytes: &[u8; COUNTS]) -> (State, u64) {
        let word = |i: usize| bytes[i * 8..][..8].iter().rev().fold(0, |n, &b| n << 8 | u64::from(b));
        (State { current: word(0) as i64, effective: word(1) as i64, fails: word(2), accessed: word(3), checked: word(4), conns: word(5) }, word(6))
    }
}

#[derive(Debug)]
struct Counts {
    lock: Arc<crate::shm::Owned>,
    memory: Arc<crate::shm::Zone>,
    prefix: String,
}

static LOADED: AtomicU64 = AtomicU64::new(0);

impl Counts {
    fn change(&self, key: &str, change: impl FnOnce(Option<(State, u64)>) -> Option<(State, u64)>) {
        let held = |bytes: &[u8; COUNTS]| Some(State::read(bytes)).filter(|c| c.1 > 0);
        let idle = |bytes: &[u8]| bytes.try_into().is_ok_and(|b| held(b).is_none());
        self.memory.update(key.as_bytes(), |b| change(b.as_ref().and_then(held)).map(|(s, holders)| s.bytes(holders)), idle);
    }

    fn get(&self, key: &str) -> Option<State> {
        let mut found = None;
        self.change(key, |c| { found = c.map(|c| c.0); None });
        found
    }

    fn hold(&self, key: &str, fresh: State) -> State {
        let mut state = fresh;
        self.change(key, |c| { let (s, holders) = c.unwrap_or((fresh, 0)); state = s; Some((s, holders + 1)) });
        state
    }
}

#[derive(Debug, Default)]
struct Slot(Weak<usize>, Option<String>);

#[derive(Debug)]
pub struct Shared {
    state: Mutex<Vec<State>>,
    zone: OnceLock<Zone>,
    fixed: usize,
    slots: Mutex<Vec<Slot>>,
    counts: OnceLock<Counts>,
}

pub struct Locked<'a>(&'a Shared, #[expect(dead_code)] Option<crate::shm::Locked<'a>>, MutexGuard<'a, Vec<State>>, Vec<(usize, State)>);

impl std::ops::Deref for Locked<'_> {
    type Target = Vec<State>;
    fn deref(&self) -> &Vec<State> { &self.2 }
}

impl std::ops::DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut Vec<State> { &mut self.2 }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.0.write_placed(&self.2, &self.3);
        let Some(Zone(_, states, _)) = self.0.zone.get() else { return };
        unsafe { std::ptr::copy_nonoverlapping(self.2.as_ptr(), *states, self.0.fixed) }
    }
}

pub fn now() -> u64 {
    crate::clock::seconds() as u64
}

impl Shared {
    pub fn new(weights: impl Iterator<Item = i64>) -> Shared {
        let state: Vec<State> = weights.map(|effective| State { effective, ..State::default() }).collect();
        Shared { fixed: state.len(), state: Mutex::new(state), zone: OnceLock::new(), slots: Mutex::default(), counts: OnceLock::new() }
    }

    pub fn share(&self, name: &str) -> Result<(), String> {
        let state = self.state.lock().unwrap();
        if state.is_empty() { return Ok(()) }
        let lock = lock_of(name)?;
        let memory = crate::shm::Trial::new(8 + state.len() * size_of::<State>())?;
        let p = memory.start();
        unsafe {
            let states = p.cast::<u8>().add(8).cast::<State>();
            std::ptr::copy_nonoverlapping(state.as_ptr(), states, state.len());
            let _ = self.zone.set(Zone(lock, states, memory));
        }
        Ok(())
    }

    pub fn share_placed(&self, name: &str, memory: Arc<crate::shm::Zone>) -> Result<(), String> {
        let prefix = format!("{name}\0{}", LOADED.fetch_add(1, Ordering::Relaxed));
        let _ = self.counts.set(Counts { lock: lock_of(name)?, memory, prefix });
        Ok(())
    }

    fn read_placed(&self, state: &mut [State]) -> Vec<(usize, State)> {
        let Some(counts) = self.counts.get() else { return Vec::new() };
        let mut read = Vec::new();
        for (i, slot) in self.slots.lock().unwrap().iter_mut().enumerate() {
            let Some(key) = &slot.1 else { continue };
            if slot.0.strong_count() == 0 {
                counts.change(key, |c| c.map(|(s, holders)| (s, holders - 1)));
                slot.1 = None;
                continue
            }
            let at = self.fixed + i;
            if let Some(s) = counts.get(key) { state[at] = s }
            read.push((at, state[at]));
        }
        read
    }

    fn write_placed(&self, state: &[State], read: &[(usize, State)]) {
        let Some(counts) = self.counts.get().filter(|_| read.iter().any(|&(at, was)| state[at] != was)) else { return };
        let slots = self.slots.lock().unwrap();
        for &(at, was) in read {
            let Some(key) = slots[at - self.fixed].1.as_ref().filter(|_| state[at] != was) else { continue };
            counts.change(key, |c| Some((state[at], c.map_or(1, |c| c.1))));
        }
    }

    pub fn lock(&self) -> Locked<'_> {
        let mut state = self.state.lock().unwrap();
        let held = self.zone.get().map(|Zone(lock, states, _)| {
            let held = lock.lock();
            unsafe { std::ptr::copy_nonoverlapping(*states, state.as_mut_ptr(), self.fixed) }
            held
        }).or_else(|| self.counts.get().map(|c| c.lock.lock()));
        let read = self.read_placed(&mut state);
        Locked(self, held, state, read)
    }

    pub fn place<F: Copy + PartialEq + std::fmt::Debug>(&self, previous: Option<&[Placed<F>]>, resolved: &[Vec<F>], weight: impl Fn(&F) -> i64) -> Vec<Placed<F>> {
        let mut left = previous.unwrap_or_default().to_vec();
        let (mut state, mut slots) = (self.lock(), self.slots.lock().unwrap());
        let found = resolved.iter().enumerate().flat_map(|(r, found)| found.iter().enumerate().map(move |(i, &f)| (r, f, found[..i].iter().filter(|&&g| g == f).count())));
        found.map(|(r, f, twins)| {
            if let Some(at) = left.iter().position(|p| (p.0, p.1) == (r, f)) { return left.swap_remove(at) }
            let free = slots.iter().position(|s| s.0.strong_count() == 0 && s.1.is_none()).unwrap_or(slots.len());
            let slot = Arc::new(self.fixed + free);
            let fresh = State { effective: weight(&f), ..State::default() };
            let shared = self.counts.get().map(|c| (c, format!("{}\0{r}\0{twins}\0{f:?}", c.prefix)));
            let first = shared.as_ref().map_or(fresh, |(c, key)| c.hold(key, fresh));
            let taken = Slot(Arc::downgrade(&slot), shared.map(|s| s.1));
            if free == slots.len() {
                slots.push(taken);
                state.push(first);
            } else {
                (slots[free], state[*slot]) = (taken, first);
            }
            (r, f, slot)
        }).collect()
    }

    pub fn slot<F>(&self, placed: Option<&[Placed<F>]>, i: usize) -> usize {
        match placed {
            Some(placed) if i >= self.fixed => *placed[i - self.fixed].2,
            _ => i,
        }
    }
}

impl Resolved for Upstream {
    type Weight = i64;

    fn name(&self) -> &str {
        &self.name
    }

    fn names(&self) -> Vec<Name<'_, i64>> {
        self.resolving.iter().map(|r| Name { host: &r.host, port: r.port, service: r.service.as_deref(), weight: r.peer.weight }).collect()
    }

    fn resolver(&self) -> Option<(Arc<crate::resolver::Resolver>, Duration)> {
        self.resolver.clone()
    }

    fn memory(&self) -> Option<&crate::shm::Zone> {
        self.memory.get().map(|m| &**m)
    }

    fn resolved(&self) -> &RwLock<Option<Arc<Upstream>>> {
        &self.resolved
    }

    fn has_backups(&self) -> bool {
        matches!(self.balance, Balance::RoundRobin | Balance::LeastConn)
    }

    fn with(&self, resolved: &[Vec<Found>]) -> Upstream {
        let mut peers = self.peers.clone();
        for (r, found) in self.resolving.iter().zip(resolved) {
            peers.extend(found.iter().map(|&(addr, weight, backup)| Peer { name: addr.to_string().into(), addr: addr.into(), weight, backup, ..r.peer.clone() }));
        }
        let mut up = Upstream::new(peers);
        (up.name, up.sticky_route, up.sticky_cookie, up.sticky_learn, up.keepalive) = (self.name.clone(), self.sticky_route.clone(), self.sticky_cookie.clone(), self.sticky_learn.clone(), self.keepalive.clone());
        up.cache = self.cache.clone();
        up.state = self.state.clone();
        up.placed = Some(self.place(resolved));
        up.balance = match &self.balance {
            Balance::Consistent(key, _) => Balance::Consistent(key.clone(), crate::stream_proxy::chash_points(up.peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, &*p.name, p.weight as u64))).unwrap_or_default()),
            b => b.clone(),
        };
        up
    }
}

impl Upstream {
    pub fn new(peers: Vec<Peer>) -> Upstream {
        let state = Arc::new(Shared::new(peers.iter().map(|p| p.weight)));
        let addrs = peers.iter().map(|p| p.addr.to_string().into()).collect();
        Upstream { addrs, name: String::new(), sticky_route: Vec::new(), sticky_cookie: None, sticky_learn: None, peers, keepalive: None, balance: Balance::RoundRobin, resolving: Vec::new(), resolver: None, memory: OnceLock::new(), resolved: RwLock::default(), out: AtomicUsize::new(0), state, placed: None, cache: Arc::default() }
    }

    pub fn addr_text(&self, i: usize) -> &str {
        &self.addrs[i]
    }

    pub fn now(self: &Arc<Self>) -> Arc<Upstream> {
        self.renewed().unwrap_or_else(|| self.clone())
    }

    pub fn renewed(&self) -> Option<Arc<Upstream>> {
        if self.resolving.is_empty() { return None }
        self.resolved.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn place(&self, resolved: &[Vec<Found>]) -> Vec<Placed<Found>> {
        let previous = self.renewed();
        self.state.place(previous.as_ref().and_then(|u| u.placed.as_deref()), resolved, |f| f.1)
    }

    fn slot(&self, i: usize) -> usize {
        self.state.slot(self.placed.as_deref(), i)
    }

    pub fn share(&self) -> Result<(), String> {
        self.state.share(&self.name)
    }

    pub fn share_placed(&self, memory: Arc<crate::shm::Zone>) -> Result<(), String> {
        self.state.share_placed(&self.name, memory)
    }

    fn lock(&self) -> Locked<'_> {
        self.state.lock()
    }

    // At least one, for the sticky request of an upstream whose servers all drain.
    pub fn tries(&self) -> usize {
        self.peers.iter().filter(|p| !p.down).count().max(1)
    }

    fn lone(&self) -> bool {
        let sticky = !self.sticky_route.is_empty() || self.sticky_cookie.is_some() || self.sticky_learn.is_some();
        self.peers.len() == 1 && !sticky && matches!(self.balance, Balance::RoundRobin)
    }

    pub fn uncounted(&self) -> bool {
        self.lone() && self.peers[0].max_conns == 0 && self.state.zone.get().is_none() && self.state.counts.get().is_none()
    }

    pub fn pick(&self, tried: &mut [bool]) -> Option<usize> {
        if self.uncounted() {
            tried[0] |= !self.peers[0].down;
            return Some(0).filter(|_| !self.peers[0].down)
        }
        self.pick_stuck(tried, None)
    }

    fn pick_stuck(&self, tried: &mut [bool], hint: Option<&str>) -> Option<usize> {
        let mut state = self.lock();
        let single = self.peers.len() == 1;
        let now = now();
        [false, true].into_iter().find_map(|backup| {
            let stuck = hint.and_then(|h| self.peers.iter().position(|p| p.backup == backup && sticky_id(p) == h)).filter(|&i| !tried[i] && self.stickable(i, &state[self.slot(i)], now));
            if let Some(i) = stuck {
                let weights: i64 = self.peers.iter().filter(|p| p.backup == backup).map(|p| p.weight).sum();
                if single || state[self.slot(i)].current <= self.peers[i].weight - weights { return self.chosen(i, &mut state, tried, now) }
            }
            let (mut best, mut total): (Option<(usize, i64)>, i64) = (None, 0);
            for (i, p) in self.peers.iter().enumerate().filter(|(i, p)| p.backup == backup && !p.down && (single || !tried[*i])) {
                let s = &mut state[self.slot(i)];
                if !single && p.max_fails > 0 && s.fails >= p.max_fails && now.saturating_sub(s.checked) <= p.fail_timeout { continue; }
                if p.max_conns > 0 && s.conns >= p.max_conns { continue; }
                s.current += s.effective;
                total += s.effective;
                s.effective += (s.effective < p.weight) as i64;
                if best.is_none_or(|(_, current)| s.current > current) { best = Some((i, s.current)); }
            }
            let b = stuck.or(best.map(|b| b.0))?;
            (state[self.slot(b)].current, state[self.slot(b)].conns) = (state[self.slot(b)].current - total, state[self.slot(b)].conns + 1);
            if now.saturating_sub(state[self.slot(b)].checked) > self.peers[b].fail_timeout { state[self.slot(b)].checked = now; }
            tried[b] = true;
            Some(b)
        })
    }

    pub fn missing_points(&self) -> Option<String> {
        let Balance::Consistent(_, points) = &self.balance else { return None };
        crate::stream_proxy::missing_points(points, self.peers.iter().filter(|p| !p.backup).map(|p| p.weight as u64))
    }

    pub fn hashed(&self, client: IpAddr, headers: &[(String, String)], key: impl Fn(&Template) -> String) -> Hashed {
        let cookie = self.sticky_cookie.as_ref().and_then(|c| crate::vars::cookie(headers, &c.name));
        let first = |vars: &[Template]| vars.iter().map(&key).find(|v| !v.is_empty());
        let session = self.sticky_learn.as_ref().and_then(|l| first(&l.plain.lookup));
        let learned = self.sticky_learn.as_ref().zip(session.as_deref()).and_then(|(l, id)| l.server(id));
        let hint = first(&self.sticky_route).or(cookie).or(learned);
        let hashed = match &self.balance {
            Balance::Hash(k) => Hashed { addr: crate::vars::into_bytes(key(k)), hash: 0, rehash: 0, tries: 0, hint: None, session: None },
            Balance::Consistent(k, points) => {
                let addr = crate::vars::into_bytes(key(k));
                let hash = points.partition_point(|p| p.0 < crc32fast::hash(&addr)) as u64;
                Hashed { addr, hash, rehash: 0, tries: 0, hint: None, session: None }
            }
            Balance::IpHash => Hashed::new(client),
            _ => Hashed { addr: Vec::new(), hash: 0, rehash: 0, tries: 0, hint: None, session: None },
        };
        Hashed { hint, session, ..hashed }
    }

    pub fn choose(&self, tried: &mut [bool], hashed: &mut Hashed) -> Option<usize> {
        if let Some(hint) = hashed.hint.as_deref() {
            if matches!(self.balance, Balance::RoundRobin) { return self.pick_stuck(tried, Some(hint)) }
            let found = self.peers.iter().position(|p| !p.backup && sticky_id(p) == hint);
            let (mut state, now) = (self.lock(), now());
            if let Some(i) = found.filter(|&i| !tried[i] && !self.peers[i].backup && self.stickable(i, &state[self.slot(i)], now)) { return self.chosen(i, &mut state, tried, now) }
        }
        match self.balance { Balance::IpHash => self.ip_hash(tried, hashed), Balance::LeastConn => self.least_conn(tried), Balance::RoundRobin => self.pick(tried), Balance::Random(two) => self.random(tried, hashed, two), Balance::Hash(_) | Balance::Consistent(..) => self.hash(tried, hashed) }
    }

    fn usable(&self, i: usize, s: &State, now: u64) -> bool {
        let p = &self.peers[i];
        !p.down && self.stickable(i, s, now)
    }

    fn stickable(&self, i: usize, s: &State, now: u64) -> bool {
        let p = &self.peers[i];
        (!p.down || p.drain) && !(self.peers.len() > 1 && p.max_fails > 0 && s.fails >= p.max_fails && now.saturating_sub(s.checked) <= p.fail_timeout) && !(p.max_conns > 0 && s.conns >= p.max_conns)
    }

    fn chosen(&self, i: usize, state: &mut [State], tried: &mut [bool], now: u64) -> Option<usize> {
        state[self.slot(i)].conns += 1;
        if now.saturating_sub(state[self.slot(i)].checked) > self.peers[i].fail_timeout { state[self.slot(i)].checked = now; }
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
            if !tried[i] && self.usable(i, &state[self.slot(i)], now) { return self.chosen(i, &mut state, tried, now) } h.tries += 1;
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
                        if !self.usable(i, &state[self.slot(i)], now) { continue }
                        let (p, s) = (&self.peers[i], &mut state[self.slot(i)]);
                        (s.current, sum) = (s.current + s.effective, sum + s.effective);
                        s.effective += (s.effective < p.weight) as i64;
                        if best.is_none_or(|(_, current)| s.current > current) { best = Some((i, s.current)) }
                    }
                    if let Some((b, _)) = best { state[self.slot(b)].current -= sum; return self.chosen(b, &mut state, tried, now) }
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
                    if !tried[i] && self.usable(i, &state[self.slot(i)], now) { return self.chosen(i, &mut state, tried, now) }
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
            if !tried[i] && self.usable(i, &state[self.slot(i)], now) && prev != Some(i) {
                match prev {
                    None if two => prev = Some(i),
                    Some(q) if i128::from(state[self.slot(i)].conns as i64) * i128::from(self.peers[q].weight) > i128::from(state[self.slot(q)].conns as i64) * i128::from(self.peers[i].weight) => return self.chosen(q, &mut state, tried, now),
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
            let candidates: Vec<usize> = (0..self.peers.len()).filter(|&i| self.peers[i].backup == backup && !tried[i] && self.usable(i, &state[self.slot(i)], now)).collect();
            let load = |i: usize, of: usize| state[self.slot(i)].conns as i64 * self.peers[of].weight;
            let first = *candidates.iter().min_by(|&&a, &&b| load(a, b).cmp(&load(b, a)))?;
            let ties: Vec<usize> = candidates.into_iter().filter(|&i| load(i, first) == load(first, i)).collect();
            let (mut best, mut total) = (first, 0);
            for &i in ties.iter().filter(|_| ties.len() > 1) {
                let (p, s) = (&self.peers[i], &mut state[self.slot(i)]);
                (s.current, total) = (s.current + s.effective, total + s.effective);
                s.effective += (s.effective < p.weight) as i64;
                if state[self.slot(i)].current > state[self.slot(best)].current { best = i; }
            }
            state[self.slot(best)].current -= total;
            self.chosen(best, &mut state, tried, now)
        })
    }

    pub fn held(self: &Arc<Self>, i: usize) -> Held {
        self.out.fetch_add(1, Ordering::Relaxed);
        Held(self.clone(), i, None)
    }

    pub fn learn(&self, i: usize, created: Option<String>, looked_up: Option<&str>, held: &mut Held) {
        let Some(l) = &self.sticky_learn else { return };
        let Some((id, create)) = created.map(|c| (c, true)).or(looked_up.map(|s| (s.to_string(), false))) else { return };
        let sid = sticky_id(&self.peers[i]);
        if l.plain.header { l.learn(&id, create, &sid) } else { held.2 = Some((id, create, sid)) }
    }

    pub fn done(&self, i: usize, failed: bool) -> bool {
        if self.peers.len() == 1 && (self.placed.is_some() || !self.resolving.is_empty()) {
            self.lock()[self.slot(i)].fails = 0;
            return false
        }
        if !failed && self.lone() { return false }
        let mut state = self.lock();
        let (p, s) = (&self.peers[i], &mut state[self.slot(i)]);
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
        let (mut cache, now) = (self.cache.lock().unwrap(), crate::clock::tick_instant());
        let mut from = 0;
        loop {
            from += cache.idle.iter().skip(from).position(|i| i.addr == *addr && (!keepalive.local || i.tag == tag) && i.conn.h2.is_some() == h2)?;
            let mut idle = cache.idle.remove(from)?;
            if !idle.fresh(now) || !idle.conn.quiet() { continue }
            idle.conn.requests = idle.conn.requests.saturating_add(1);
            if let Some(seat) = &idle.conn.seat { seat.keep(false) }
            return Some(idle.conn);
        }
    }

    pub async fn take_in_turn(&self, addr: &Addr, tag: usize, h2: bool, waited: &mut bool) -> Option<Conn> {
        if let Some(conn) = self.take_for(addr, tag, h2) { return Some(conn) }
        if h2 || *waited || !self.crowded() { return None }
        *waited = true;
        let waker = std::future::poll_fn(|cx| Poll::Ready(cx.waker().clone())).await;
        let waiting = Waiting::new(self, addr.clone(), tag, waker);
        let mut turn = std::pin::pin!(tokio::task::yield_now());
        let mut conn = std::future::poll_fn(|cx| match waiting.handed() {
            Some(conn) => Poll::Ready(Some(conn)),
            None => turn.as_mut().poll(cx).map(|()| None),
        }).await?;
        if !conn.quiet() { return None }
        conn.requests = conn.requests.saturating_add(1);
        Some(conn)
    }

    pub fn crowded(&self) -> bool {
        let Some(keepalive) = &self.keepalive else { return false };
        let others = (self.out.load(Ordering::Relaxed) as u64).saturating_sub(1);
        others >= keepalive.max
            && self.cache.lock().unwrap().crowded.is_some_and(|at| crate::clock::since(at) < CROWDED)
    }

    pub fn put(&self, mut conn: Conn, addr: Addr, tag: usize) {
        let Some(keepalive) = &self.keepalive else { return };
        let now = crate::clock::tick_instant();
        if u64::from(conn.requests) >= keepalive.requests || now.duration_since(conn.opened) > keepalive.time { return }
        if CLOSING.get() || !conn.stream.drained() || !conn.unlimit() { return }
        let mut cache = self.cache.lock().unwrap();
        let fits = |w: &&mut Waiter| w.conn.is_none() && w.addr == addr && (!keepalive.local || w.tag == tag);
        if let Some(waiter) = cache.waiters.iter_mut().filter(|_| conn.h2.is_none()).find(fits) {
            let waker = waiter.waker.clone();
            waiter.conn = Some(conn);
            drop(cache);
            return waker.wake();
        }
        if cache.waker.as_ref().is_some_and(|w| !conn.register(w)) { return }
        if cache.idle.len() as u64 >= keepalive.max {
            cache.idle.pop_back();
            cache.crowded = Some(now);
        }
        if let Some(seat) = &conn.seat { seat.keep(true) }
        cache.idle.push_front(Idle { conn, addr, tag, until: now.checked_add(keepalive.timeout.saturating_add(Duration::from_millis(1))) });
        if cache.waker.is_some() { return }
        cache.waker = Some(Waker::noop().clone());
        drop(cache);
        CACHES.with_borrow_mut(|c| c.push(Arc::downgrade(&self.cache)));
        crate::clock::spawn_local(watch(Arc::downgrade(&self.cache)));
    }
}

const CROWDED: Duration = Duration::from_secs(1);

struct Waiting<'a>(&'a Upstream, u64);

impl Waiting<'_> {
    fn new(up: &Upstream, addr: Addr, tag: usize, waker: Waker) -> Waiting<'_> {
        up.out.fetch_sub(1, Ordering::Relaxed);
        let mut cache = up.cache.lock().unwrap();
        cache.last_waiter += 1;
        let id = cache.last_waiter;
        cache.waiters.push_back(Waiter { id, addr, tag, waker, conn: None });
        Waiting(up, id)
    }

    fn handed(&self) -> Option<Conn> {
        let mut cache = self.0.cache.lock().unwrap();
        let at = cache.waiters.iter().position(|w| w.id == self.1 && w.conn.is_some())?;
        cache.waiters.remove(at)?.conn
    }

    fn leave(&self) -> Option<Waiter> {
        let mut cache = self.0.cache.lock().unwrap();
        let at = cache.waiters.iter().position(|w| w.id == self.1)?;
        cache.waiters.remove(at)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.out.fetch_add(1, Ordering::Relaxed);
        if let Some(Waiter { addr, tag, conn: Some(conn), .. }) = self.leave() { self.0.put(conn, addr, tag) }
    }
}

#[derive(Debug)]
pub struct Held(Arc<Upstream>, usize, Option<(String, bool, String)>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.out.fetch_sub(1, Ordering::Relaxed);
        if !self.0.uncounted() {
            let (mut state, i) = (self.0.lock(), self.0.slot(self.1));
            state[i].conns = state[i].conns.saturating_sub(1);
        }
        if let (Some(l), Some((id, create, sid))) = (&self.0.sticky_learn, self.2.take()) { l.learn(&id, create, &sid) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::block_on;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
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
        let points = |u: &Upstream| crate::stream_proxy::chash_points(u.peers.iter().enumerate().map(|(i, p)| (i, &*p.name, p.weight as u64))).unwrap();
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
        let up = |n: usize| { let mut u = peers(n, 1); let p = crate::stream_proxy::chash_points(u.peers.iter().enumerate().map(|(i, p)| (i, &*p.name, 1))).unwrap(); u.balance = Balance::Consistent(Template::default(), p); u };
        let (three, two) = (up(3), up(2));
        let addr = |u: &Upstream, k: usize| { let i = u.choose(&mut vec![false; u.peers.len()], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| k.to_string())).unwrap(); u.peers[i].addr.clone() };
        assert!((0..50).all(|k| { let a = addr(&three, k); a == three.peers[2].addr || a == addr(&two, k) }));
    }

    fn declared() -> crate::vars::Names {
        crate::vars::Names { user: ["a", "b", "x", "y"].map(String::from).to_vec(), ..Default::default() }
    }

    #[test]
    fn a_drained_server_takes_only_sticky_requests() {
        let mut u = peers(3, 1);
        for (i, p) in u.peers.iter_mut().enumerate() { p.route = Some(i.to_string()) }
        (u.peers[0].down, u.peers[0].drain) = (true, true);
        u.sticky_route = vec![Template::parse_in(&declared(), "$x").unwrap()];
        let pick = |u: &Upstream, route: &str| u.choose(&mut [false; 3], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| route.into()));
        assert!((0..6).all(|_| pick(&u, "") != Some(0)));
        assert_eq!([(); 3].map(|_| pick(&u, "0")), [Some(0); 3]);
        assert_eq!(u.tries(), 2);
        u.peers[0].drain = false;
        assert_ne!(pick(&u, "0"), Some(0));
        let mut one = peers(1, 1);
        (one.peers[0].route, one.peers[0].down, one.peers[0].drain) = (Some("a".into()), true, true);
        one.sticky_route = u.sticky_route.clone();
        assert_eq!((pick_one(&one, "a"), pick_one(&one, ""), one.tries()), (Some(0), None, 1));
        one.done(0, true);
        assert_eq!((pick_one(&one, "a"), pick_one(&one, "")), (Some(0), None));
    }

    fn pick_one(u: &Upstream, route: &str) -> Option<usize> {
        u.choose(&mut [false], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| route.into()))
    }

    #[test]
    fn a_sticky_server_id_is_its_route_or_the_md5_of_its_address() {
        let mut p = Peer::new(SocketAddr::from(([127, 0, 0, 1], 8081)));
        assert_eq!(sticky_id(&p), "df2b80dc43705d28db9be6f29fe58da3");
        p.route = Some("a".into());
        assert_eq!(sticky_id(&p), "a");
    }

    #[test]
    fn a_server_alone_is_counted_only_for_its_limit_and_always_chosen_without_one() {
        for (max_conns, down, picks) in [(0, false, [Some(0); 3]), (2, false, [Some(0), Some(0), None]), (0, true, [None; 3])] {
            let mut u = peers(1, 1);
            (u.peers[0].max_conns, u.peers[0].down) = (max_conns, down);
            let u = Arc::new(u);
            for _ in 0..2 {
                let mut held = Vec::new();
                assert_eq!([(); 3].map(|_| { let i = u.pick(&mut [false]); held.extend(i.map(|i| u.held(i))); assert!(i.is_none_or(|i| !u.done(i, true))); i }), picks);
            }
            assert_eq!(u.lock()[0].conns, 0);
        }
    }

    #[test]
    fn a_sticky_peer_in_round_robin_counts_once_in_a_row_against_the_weights() {
        let mut u = peers(4, 1);
        for (i, p) in u.peers.iter_mut().enumerate() { p.weight = i as i64 + 1 }
        let mut u = Arc::new(Upstream::new(u.peers));
        let first = sticky_id(&u.peers[0]);
        let count = |u: &Arc<Upstream>, n| { let mut c = [0; 4]; for _ in 0..n { let i = u.choose(&mut [false; 4], &mut u.hashed([127, 0, 0, 1].into(), &[], |_| String::new())).unwrap(); c[i] += 1; drop(u.held(i)) } c };
        assert_eq!(count(&u, 100), [10, 20, 30, 40]);
        let cookie = vec![("Cookie".to_string(), "s=x; sticky=".to_string() + &first)];
        let mut stuck = u.hashed([127, 0, 0, 1].into(), &cookie, |_| String::new());
        assert_eq!(stuck.hint, None);
        Arc::get_mut(&mut u).unwrap().sticky_cookie = Some(StickyCookie::parse(&crate::vars::Names::default(), &["sticky".into()]).unwrap());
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
        let learn = Learn::new(LearnPlain::parse(&crate::host::Os, &crate::vars::Names::default(), &args("lookup=$arg_x create=$arg_y zone=learn_test:1m timeout=5")).unwrap());
        let _ = learn.memory.set(crate::shm::zone("learn test", 1 << 20).unwrap());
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
        assert_eq!(u.sticky_learn.as_ref().unwrap().server("s"), Some(sticky_id(&u.peers[0])));
        let err = |a: &str| LearnPlain::parse(&crate::host::Os, &declared(), &args(a)).unwrap_err();
        assert_eq!(err("create=$a zone=z:1m"), "\"sticky\" directive \"lookup\" parameter is not specified");
        assert_eq!(err("lookup=$a zone=z:1m"), "\"sticky\" directive \"create\" parameter is not specified");
        assert_eq!(err("lookup=$a create=$b"), "\"sticky\" directive \"zone\" parameter is not specified");
        assert_eq!(err("lookup=a create=$b zone=z:1m"), "\"sticky\" directive missing variable in the \"lookup\" parameter");
        assert_eq!(err("lookup=$a create=$b zone=z:1k"), "\"sticky\" directive zone is too small");
        assert_eq!(err("lookup=$a create=$b zone=z"), "\"sticky\" directive zone size is not specified");
        assert_eq!(err("lookup=$a create=$b zone=z:1m timeout=0"), "\"sticky\" directive invalid timeout");
        assert_eq!(err("lookup=$a create=$b zone=z:1m bad"), "unknown parameter \"bad\"");
        let mut expiring = u.sticky_learn.as_deref().unwrap().clone();
        expiring.plain.timeout = 1;
        expiring.learn("e", true, "x");
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(expiring.server("e"), None);
    }

    #[test]
    fn a_sticky_cookie_is_read_and_written_as_nginx_does() {
        let args = |a: &str| a.split(' ').map(String::from).collect::<Vec<_>>();
        let c = StickyCookie::parse(&declared(), &["s".into(), "domain=$x".into(), "path=/".into(), "expires=1h 3m".into(), "secure".into(), "httponly".into(), "samesite=$y".into()]).unwrap();
        let header = |x: &str, y: &str| cookie_header(&c, "id", |t| if t == &Template::parse_in(&declared(), "$x").unwrap() { x.into() } else { y.into() }, 0);
        assert_eq!(header("a.b", "LAX"), "s=id; expires=Thu, 01-Jan-70 01:03:00 GMT; max-age=3780; domain=a.b; httponly; secure; samesite=LAX; path=/");
        assert_eq!(header("", "bogus"), "s=id; expires=Thu, 01-Jan-70 01:03:00 GMT; max-age=3780; httponly; secure; samesite=strict; path=/");
        assert_eq!(header("", ""), "s=id; expires=Thu, 01-Jan-70 01:03:00 GMT; max-age=3780; httponly; secure; path=/");
        let max = StickyCookie::parse(&crate::vars::Names::default(), &args("s expires=max")).unwrap();
        assert_eq!(cookie_header(&max, "r1", |_| String::new(), 0), "s=r1; expires=Thu, 31-Dec-37 23:55:55 GMT; max-age=315360000");
        assert_eq!(cookie_time(4_102_444_800), "Fri, 01-Jan-2100 00:00:00 GMT");
    }

    #[test]
    fn a_sticky_route_picks_its_server_while_it_can_take_the_request() {
        let mut u = peers(3, 1);
        (u.peers[1].route, u.peers[2].route, u.peers[2].max_conns) = (Some("b".into()), Some("c".into()), 1);
        u.sticky_route = vec![Template::parse_in(&declared(), "$x").unwrap(), Template::parse_in(&declared(), "$y").unwrap()];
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
        u.sticky_route = vec![Template::parse_in(&declared(), "$x").unwrap()];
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
        let served = u.served(&u.names()[0], vec![("127.0.0.6:81".parse().unwrap(), 5, 10), ("127.0.0.7:82".parse().unwrap(), 5, 20)]);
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
    fn a_failed_server_rests_when_its_check_is_later_than_now() {
        let points = |u: &Upstream| crate::stream_proxy::chash_points(u.peers.iter().enumerate().map(|(i, p)| (i, &*p.name, p.weight as u64))).unwrap();
        let key = || Template::parse("k").unwrap();
        let consistent = Balance::Consistent(key(), points(&peers(3, 1)));
        let kinds = [(Balance::RoundRobin, false), (Balance::LeastConn, false), (Balance::IpHash, false), (Balance::Hash(key()), false), (consistent, false), (Balance::Random(false), false), (Balance::Random(true), false), (Balance::RoundRobin, true), (Balance::LeastConn, true)];
        for (balance, sticky) in kinds {
            let mut u = peers(3, 1);
            u.balance = balance;
            if sticky { u.sticky_route = vec![key()] }
            let later = now() + 60;
            for failed in 0..3 {
                for (i, s) in u.lock().iter_mut().enumerate() { (s.fails, s.accessed, s.checked) = (u64::from(i == failed), later, later) }
                for k in 0..30u8 {
                    let value = if sticky { sticky_id(&u.peers[failed]) } else { k.to_string() };
                    let picked = u.choose(&mut [false; 3], &mut u.hashed([10, 0, k, 1].into(), &[], |_| value.clone()));
                    assert!(picked.is_some_and(|i| i != failed), "{:?} {sticky} {failed} {picked:?}", u.balance);
                }
                assert!(u.lock().iter().all(|s| s.checked == later), "{:?} {sticky}", u.balance);
            }
        }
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
        CACHES.with_borrow(|c| c.iter().filter(|w| w.ptr_eq(&Arc::downgrade(&u.cache))).count())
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
            tokio::task::yield_now().await;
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

    fn waits(u: &Upstream, addr: SocketAddr, waited: &mut bool) -> bool {
        std::pin::pin!(u.take_in_turn(&addr.into(), 0, false, waited)).poll(&mut Context::from_waker(Waker::noop())).is_pending()
    }

    async fn overflowed(l: &TcpListener, addr: SocketAddr, local: bool) -> Arc<Upstream> {
        let u = keeping(Keepalive { max: 1, local, ..Keepalive::default() });
        let ((one, _a, _), (two, _b, _)) = (open(l).await, open(l).await);
        u.put(one, addr.into(), 0);
        u.put(two, addr.into(), 0);
        assert!(u.take(&addr, 0).is_some());
        u
    }

    fn waiters(u: &Upstream) -> usize {
        u.cache.lock().unwrap().waiters.len()
    }

    #[test]
    fn a_request_waits_a_turn_after_a_full_pool_closed_one_with_its_size_out() {
        block_on(async {
            let (l, addr) = server();
            let u = overflowed(&l, addr, false).await;
            let (_held, one_more, mut waited) = (u.held(0), u.held(0), false);
            assert!(u.take_in_turn(&addr.into(), 0, false, &mut waited).await.is_none());
            assert!(waited && !waits(&u, addr, &mut waited));
            assert!(waits(&u, addr, &mut false));
            assert_eq!((u.out.load(Ordering::Relaxed), waiters(&u)), (2, 0));
            drop(one_more);
            assert!(!waits(&u, addr, &mut false));
        });
    }

    #[test]
    fn a_waiter_gets_the_connection_given_back_later_in_the_same_turn() {
        block_on(async {
            let (l, addr) = server();
            let u = overflowed(&l, addr, false).await;
            let (three, _c, three_port) = open(&l).await;
            let (turned, seen) = (std::rc::Rc::new(Cell::new(false)), std::rc::Rc::new(Cell::new(false)));
            let (up, after) = (u.clone(), turned.clone());
            let waiter = crate::clock::spawn_local(async move {
                let _held = [up.held(0), up.held(0)];
                let conn = up.take_in_turn(&addr.into(), 0, false, &mut false).await;
                (port(&conn), conn.map(|c| c.requests), after.get())
            });
            crate::clock::spawn_local(async move {
                tokio::task::yield_now().await;
                turned.set(true);
            });
            let (up, found) = (u.clone(), seen.clone());
            crate::clock::spawn_local(async move {
                found.set(waiters(&up) == 1);
                up.put(three, addr.into(), 0);
            });
            assert_eq!(waiter.await.unwrap(), (Some(three_port), Some(2), false));
            assert!(seen.get());
            assert_eq!((idle(&u), waiters(&u), u.out.load(Ordering::Relaxed)), (0, 0, 0));
        });
    }

    #[test]
    fn the_first_waiter_that_a_connection_fits_gets_it() {
        block_on(async {
            for local in [true, false] {
                let ((l, addr), (l2, addr2)) = (server(), server());
                let u = overflowed(&l, addr, local).await;
                let _held = [u.held(0), u.held(0), u.held(0), u.held(0)];
                let ((mut a, _a, _), (b, _b, _), (c, _c, c_port), (d, _d, d_port)) = (open(&l).await, open(&l2).await, open(&l).await, open(&l).await);
                let (here, mut cx) = (Addr::from(addr), Context::from_waker(Waker::noop()));
                let (mut w1, mut w2) = (false, false);
                let mut first = Box::pin(u.take_in_turn(&here, 1, false, &mut w1));
                let mut second = Box::pin(u.take_in_turn(&here, 2, false, &mut w2));
                assert!(first.as_mut().poll(&mut cx).is_pending() && second.as_mut().poll(&mut cx).is_pending());
                a.h2 = Some(Box::new(crate::h2::Session::default()));
                u.put(a, addr.into(), 1);
                assert_eq!(idle(&u), 1);
                u.put(b, addr2.into(), 1);
                assert_eq!(idle(&u), 1);
                u.put(c, addr.into(), 2);
                u.put(d, addr.into(), 1);
                let ports = if local { (Some(d_port), Some(c_port)) } else { (Some(c_port), Some(d_port)) };
                assert_eq!((port(&first.await), port(&second.await)), ports);
                assert_eq!(waiters(&u), 0);
            }
        });
    }

    #[test]
    fn a_waiter_dropped_leaves_and_gives_its_connection_back() {
        block_on(async {
            let (l, addr) = server();
            let u = overflowed(&l, addr, false).await;
            let _held = [u.held(0), u.held(0), u.held(0)];
            let (three, _c, three_port) = open(&l).await;
            let (here, mut cx) = (Addr::from(addr), Context::from_waker(Waker::noop()));
            let (mut w1, mut w2) = (false, false);
            let mut first = Box::pin(u.take_in_turn(&here, 0, false, &mut w1));
            let mut second = Box::pin(u.take_in_turn(&here, 0, false, &mut w2));
            assert!(first.as_mut().poll(&mut cx).is_pending() && second.as_mut().poll(&mut cx).is_pending());
            u.put(three, addr.into(), 0);
            assert_eq!((idle(&u), waiters(&u)), (0, 2));
            drop(first);
            assert_eq!((idle(&u), waiters(&u)), (0, 1));
            drop(second);
            assert_eq!((idle(&u), waiters(&u), u.out.load(Ordering::Relaxed)), (1, 0, 3));
            let conn = u.take(&addr, 0);
            assert_eq!((port(&conn), conn.map(|c| c.requests)), (Some(three_port), Some(2)));
        });
    }

    #[test]
    fn a_waiter_does_not_get_a_connection_the_server_closed() {
        block_on(async {
            let (l, addr) = server();
            let u = overflowed(&l, addr, false).await;
            let _held = [u.held(0), u.held(0)];
            let (three, other, _) = open(&l).await;
            let (here, mut waited) = (Addr::from(addr), false);
            let mut waiting = Box::pin(u.take_in_turn(&here, 0, false, &mut waited));
            assert!(waiting.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
            u.put(three, addr.into(), 0);
            drop(other);
            assert!(waiting.await.is_none());
            assert_eq!((idle(&u), waiters(&u)), (0, 0));
        });
    }

    #[test]
    fn a_waiter_ends_when_the_worker_shuts_down() {
        std::thread::spawn(|| block_on(async {
            let (l, addr) = server();
            let u = overflowed(&l, addr, false).await;
            let (three, other, _) = open(&l).await;
            let up = u.clone();
            let waiter = crate::clock::spawn_local(async move {
                let _held = [up.held(0), up.held(0)];
                up.take_in_turn(&addr.into(), 0, false, &mut false).await.is_none()
            });
            let up = u.clone();
            crate::clock::spawn_local(async move {
                assert_eq!(waiters(&up), 1);
                close_idle();
                up.put(three, addr.into(), 0);
            }).await.unwrap();
            assert!(waiter.await.unwrap() && closed(&other));
            assert_eq!(waiters(&u), 0);
        })).join().unwrap();
    }

    #[test]
    fn a_request_connects_at_once_when_no_full_pool_closed_one_lately() {
        block_on(async {
            let (l, addr) = server();
            let u = keeping(Keepalive { max: 1, ..Keepalive::default() });
            let _held = [u.held(0), u.held(0), u.held(0), u.held(0)];
            assert!(!waits(&u, addr, &mut false));
            let (one, _a, _) = open(&l).await;
            u.put(one, addr.into(), 0);
            assert!(u.take(&addr, 0).is_some());
            assert!(!waits(&u, addr, &mut false));
            u.cache.lock().unwrap().crowded = crate::clock::tick_instant().checked_sub(CROWDED);
            assert!(!waits(&u, addr, &mut false));
        });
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
                let weak = Arc::downgrade(&u.cache);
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
