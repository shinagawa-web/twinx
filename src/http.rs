use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::rc::Rc;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::body::{Body, Buffers, Came, Sizes};
use crate::coding::Coder;
use crate::conf::{Config, CookieFlags, CookiePattern, CookieRewrite, Fallback, Level, LevelMethods, Match, Op, Proxy, Server, SslToMethods, TryFiles};
use crate::conf::kind::{Kind, Plain, Runtime};
use twinx_engine::conf::{ConfigOf, LevelOf, OpOf, ServerOf};
use twinx_engine::pass::PlainPass;
use twinx_engine::backtrack::Steps;
use twinx_engine::pattern::Failed;
use twinx_engine::request::{Authority, Head, NameFlags, decode, http11, lent, valid_host};
use twinx_engine::location::{ErrorPageTarget, error_page_allowed, error_page_for, error_page_status, error_page_target};
use twinx_engine::route;
use twinx_engine::script::{At, Env, Scripted, Stop as Ran, Value, Values, joined_or_only, render, store};
pub(crate) use twinx_engine::script::Script;
#[cfg(test)]
use twinx_engine::script::{escape_args, unescape_redirect};
use twinx_engine::script::escape_uri;
use crate::vars::{Evaluate, Part, Render, Template};
use crate::expires;
use crate::shm::{Counted, Phase, Stat};
use crate::upstream::{Addr, Conn, Held, Peer, Upstream};
use crate::vars::{Field, Request, Sent, Text};
use crate::spool::{Spool, open_new};
use crate::stream::{Flush, Pipe, Stream, Writing, at_once, body_buffer, buffer, read_into, read_more, read_until, recycle, recycle_body, unless_closed, within, write_all};

pub const NAME: &str = concat!("twinx/", env!("CARGO_PKG_VERSION"));
const SERVER_LINE: &str = concat!("Server: twinx/", env!("CARGO_PKG_VERSION"), "\r\n");

const REASONS: &[(u16, &str)] = &[
    (200, "OK"), (201, "Created"), (202, "Accepted"), (204, "No Content"), (206, "Partial Content"),
    (301, "Moved Permanently"), (302, "Moved Temporarily"), (303, "See Other"), (304, "Not Modified"),
    (307, "Temporary Redirect"), (308, "Permanent Redirect"), (400, "Bad Request"), (401, "Unauthorized"), (402, "Payment Required"),
    (403, "Forbidden"), (404, "Not Found"), (405, "Not Allowed"), (406, "Not Acceptable"), (407, "Proxy Authentication Required"),
    (408, "Request Time-out"), (409, "Conflict"), (410, "Gone"), (411, "Length Required"),
    (412, "Precondition Failed"), (413, "Request Entity Too Large"), (414, "Request-URI Too Large"),
    (415, "Unsupported Media Type"), (416, "Requested Range Not Satisfiable"), (421, "Misdirected Request"), (429, "Too Many Requests"),
    (500, "Internal Server Error"), (501, "Not Implemented"), (502, "Bad Gateway"),
    (503, "Service Temporarily Unavailable"), (504, "Gateway Time-out"), (505, "HTTP Version Not Supported"),
    (507, "Insufficient Storage"),
];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Module { Http, Stream, Mail }

pub type Listener = (TcpListener, SocketAddr, Module);

pub fn module(config: &Config, addr: SocketAddr) -> Module {
    if config.mail.iter().any(|s| s.listen.contains(&addr)) { Module::Mail } else if config.stream.iter().any(|s| s.listen.contains(&addr)) { Module::Stream } else { Module::Http }
}

pub fn bind(config: &Config, open: &[Listener], mut busy: impl FnMut(Option<&str>)) -> Result<Vec<Listener>, String> {
    let mut addrs = distinct(config.servers.iter().flat_map(|s| &s.sockets).filter(|a| !a.1).map(|a| a.0));
    let binds: HashSet<SocketAddr> = config.servers.iter().flat_map(|s| &s.binds).copied().collect();
    fold(&mut addrs, |a| binds.contains(a));
    let taken: HashSet<SocketAddr> = addrs.iter().copied().collect();
    let mut mail = distinct(config.mail.iter().flat_map(|s| &s.listen).copied().filter(|a| !taken.contains(a)));
    let binds: HashSet<SocketAddr> = config.mail.iter().flat_map(|s| &s.binds).copied().collect();
    fold(&mut mail, |a| binds.contains(a));
    let mut stream = distinct(config.stream.iter().flat_map(|s| &s.listen).copied().filter(|a| !taken.contains(a)));
    let binds: HashSet<SocketAddr> = config.stream.iter().flat_map(|s| &s.binds).filter(|b| !b.1).map(|b| b.0).collect();
    fold(&mut stream, |a| binds.contains(a));
    let addrs: Vec<(SocketAddr, Module)> = addrs.into_iter().map(|a| (a, Module::Http)).chain(mail.into_iter().map(|a| (a, Module::Mail))).chain(stream.into_iter().map(|a| (a, Module::Stream))).collect();
    let given = first(config.mail.iter().flat_map(|s| &s.sockets).chain(config.stream.iter().flat_map(|s| &s.sockets)));
    let listening = |addr: SocketAddr| given.get(&addr).copied().unwrap_or_default();
    let backlogs = first(config.servers.iter().flat_map(|s| &s.backlogs));
    let backlog = |addr| backlogs.get(&addr).copied().or(listening(addr).backlog).unwrap_or(crate::conf::LISTEN_BACKLOG);
    let ipv6only_off: HashSet<SocketAddr> = config.servers.iter().flat_map(|s| &s.ipv6only_off).copied().collect();
    let ipv6only = |addr| !ipv6only_off.contains(&addr) && !listening(addr).ipv6only_off;
    let sizes = first(config.servers.iter().flat_map(|s| &s.buffers));
    let buffers = |addr| sizes.get(&addr).copied().unwrap_or_else(|| listening(addr).buffers.map(|n| n.map(|n| n as usize)));
    let reused: HashSet<SocketAddr> = config.servers.iter().flat_map(|s| &s.reuseport).filter(|r| !r.1).map(|r| r.0).collect();
    let reuseport = |addr: SocketAddr| crate::unix::path(&addr).is_none() && (reused.contains(&addr) || listening(addr).reuseport);
    let clones = |addr: SocketAddr| if reuseport(addr) && config.master_process { config.workers.max(1) } else { 1 };
    let options = first(config.servers.iter().flat_map(|s| &s.sockopts));
    let sockopts = |addr| options.get(&addr).copied().unwrap_or_else(|| listening(addr).opts);
    let places = places(open.iter().map(|o| (o.1, o.2)));
    let get = |addr: SocketAddr, module: Module, n: usize| places.get(&(addr, module)).and_then(|p| p.get(n)).map(|&i| &open[i]).map_or_else(|| listen(addr, backlog(addr), ipv6only(addr), buffers(addr), reuseport(addr), sockopts(addr), &config.alert_logs), |o| -> std::io::Result<TcpListener> {
        if reuseport(addr) { socket2::SockRef::from(&o.0).set_reuse_port(true)? }
        alert(&config.alert_logs, configure(&o.0, addr, backlog(addr), buffers(addr), sockopts(addr)));
        o.0.try_clone()
    });
    let plan: Vec<(SocketAddr, Module, usize)> = addrs.into_iter().flat_map(|(addr, module)| (0..clones(addr)).map(move |n| (addr, module, n))).collect();
    let mut bound: Vec<Option<TcpListener>> = plan.iter().map(|_| None).collect();
    let in_use = os_error(&std::io::Error::from_raw_os_error(libc::EADDRINUSE));
    let mut datagram = false;
    for _ in 0..5 {
        let mut failed = false;
        if !datagram {
            match crate::h3::bind(config).and_then(|()| crate::stream_udp::bind(config)) {
                Ok(()) => datagram = true,
                Err(e) if e.ends_with(&in_use) => { busy(Some(&e)); failed = true }
                Err(e) => return Err(e),
            }
        }
        for (slot, &(addr, module, n)) in bound.iter_mut().zip(&plan).filter(|(slot, _)| slot.is_none()) {
            match get(addr, module, n) {
                Ok(l) => *slot = Some(l),
                Err(e) => {
                    let msg = format!("bind() to {addr} failed {}", os_error(&e));
                    if e.raw_os_error() != Some(libc::EADDRINUSE) { return Err(msg) }
                    busy(Some(&msg));
                    failed = true;
                }
            }
        }
        if !failed { return Ok(bound.into_iter().zip(plan).filter_map(|(l, (addr, module, _))| l.map(|l| (l, addr, module))).collect()) }
        busy(None);
    }
    Err("still could not bind()".to_string())
}

pub(crate) fn distinct(addrs: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    addrs.filter(|a| seen.insert(*a)).collect()
}

fn first<'a, T: Copy + 'a>(given: impl Iterator<Item = &'a (SocketAddr, T)>) -> HashMap<SocketAddr, T> {
    let mut out = HashMap::new();
    for (addr, value) in given { out.entry(*addr).or_insert(*value); }
    out
}

pub(crate) fn places<K: std::hash::Hash + Eq>(keys: impl Iterator<Item = K>) -> HashMap<K, Vec<usize>> {
    let mut out: HashMap<K, Vec<usize>> = HashMap::new();
    for (i, key) in keys.enumerate() { out.entry(key).or_default().push(i) }
    out
}

pub(crate) fn fold(addrs: &mut Vec<SocketAddr>, bound: impl Fn(&SocketAddr) -> bool) {
    let wild = |a: &SocketAddr| a.ip().is_unspecified() && !crate::unix::is(a);
    let wilds: HashSet<(u16, bool)> = addrs.iter().filter(|a| wild(a)).map(|w| (w.port(), w.is_ipv4())).collect();
    addrs.retain(|a| wild(a) || crate::unix::is(a) || bound(a) || !wilds.contains(&(a.port(), a.is_ipv4())));
    let port = |a: &SocketAddr| (a.port(), a.is_ipv4(), crate::unix::is(a));
    let mut ports = HashMap::new();
    for (i, a) in addrs.iter().enumerate() { ports.entry(port(a)).or_insert(i); }
    addrs.sort_by_key(|a| (ports[&port(a)], wild(a)));
}

pub fn addresses(listeners: &[Listener]) -> Vec<SocketAddr> {
    listeners.iter().map(|l| l.1).collect()
}

pub fn own(listeners: Vec<Listener>, worker: usize) -> (Vec<Listener>, Vec<Listener>) {
    let places = places(listeners.iter().map(|l| (l.1, l.2)));
    let (mine, others): (Vec<_>, Vec<_>) = listeners.into_iter().enumerate().partition(|(i, (_, addr, module))| {
        let clones = &places[&(*addr, *module)];
        clones.len() == 1 || clones.get(worker % clones.len()) == Some(i)
    });
    (mine.into_iter().map(|(_, l)| l).collect(), others.into_iter().map(|(_, l)| l).collect())
}

fn listen(addr: SocketAddr, backlog: i32, ipv6only: bool, [rcvbuf, sndbuf]: [Option<usize>; 2], reuseport: bool, opts: crate::conf::SockOpts, alerts: &[Arc<crate::log::Log>]) -> std::io::Result<TcpListener> {
    if let Some(path) = crate::unix::path(&addr) { return crate::unix::bind(&path, backlog) }
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, opts.multipath.then_some(socket2::Protocol::from(libc::IPPROTO_MPTCP)))?;
    socket.set_reuse_address(true)?;
    if reuseport { socket.set_reuse_port(true)?; }
    if let Some(n) = rcvbuf { socket.set_recv_buffer_size(n)?; }
    if let Some(n) = sndbuf { socket.set_send_buffer_size(n)?; }
    if addr.is_ipv6() { socket.set_only_v6(ipv6only)?; }
    socket.bind(&addr.into())?;
    socket.listen(backlog)?;
    alert(alerts, sockopts(&socket, addr, opts, false));
    Ok(socket.into())
}

fn alert(alerts: &[Arc<crate::log::Log>], failed: Vec<String>) {
    for msg in failed {
        let line = format!("{} [alert] {}#0: {msg}\n", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id());
        alerts.iter().for_each(|l| { let _ = l.write_all(line.as_bytes()); });
    }
}

fn configure(listener: &TcpListener, addr: SocketAddr, backlog: i32, [rcvbuf, sndbuf]: [Option<usize>; 2], opts: crate::conf::SockOpts) -> Vec<String> {
    use std::os::fd::AsRawFd;
    let socket = socket2::SockRef::from(listener);
    let mut failed = Vec::new();
    let tcp = crate::unix::path(&addr).is_none();
    for (label, n, set) in [("SO_RCVBUF", rcvbuf.filter(|_| tcp), libc::SO_RCVBUF), ("SO_SNDBUF", sndbuf.filter(|_| tcp), libc::SO_SNDBUF)] {
        let Some(n) = n else { continue };
        let value = n as libc::c_int;
        if unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, set, (&value as *const libc::c_int).cast(), size_of::<libc::c_int>() as libc::socklen_t) } == -1 {
            failed.push(format!("setsockopt({label}, {n}) {addr} failed, ignored {}", os_error(&std::io::Error::last_os_error())));
        }
    }
    if unsafe { libc::listen(socket.as_raw_fd(), backlog) } == -1 {
        failed.push(format!("listen() to {addr}, backlog {backlog} failed, ignored {}", os_error(&std::io::Error::last_os_error())));
    }
    if tcp { failed.extend(sockopts(&socket, addr, opts, deferred(&socket))) }
    failed
}

fn deferred(socket: &socket2::Socket) -> bool {
    use std::os::fd::AsRawFd;
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    let got = unsafe { libc::getsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, (&mut value as *mut libc::c_int).cast(), &mut len) };
    got == 0 && value != 0
}

fn sockopts(socket: &socket2::Socket, addr: SocketAddr, opts: crate::conf::SockOpts, deferred: bool) -> Vec<String> {
    use std::os::fd::AsRawFd;
    let mut failed = Vec::new();
    let mut set = |level: i32, name: i32, label: &str, value: libc::c_int, at: &str| {
        if unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, (&value as *const libc::c_int).cast(), size_of::<libc::c_int>() as libc::socklen_t) } == -1 {
            failed.push(format!("setsockopt({label}, {value}) {at}{addr} failed, ignored {}", os_error(&std::io::Error::last_os_error())));
        }
    };
    if let Some((on, [idle, intvl, cnt])) = opts.keepalive {
        set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, "SO_KEEPALIVE", on.into(), "");
        if idle > 0 { set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, "TCP_KEEPIDLE", idle as libc::c_int, ""); }
        if intvl > 0 { set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, "TCP_KEEPINTVL", intvl as libc::c_int, ""); }
        if cnt > 0 { set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, "TCP_KEEPCNT", cnt as libc::c_int, ""); }
    }
    if let Some(n) = opts.fastopen { set(libc::IPPROTO_TCP, libc::TCP_FASTOPEN, "TCP_FASTOPEN", n, ""); }
    if opts.deferred != deferred { set(libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, "TCP_DEFER_ACCEPT", opts.deferred.into(), "for "); }
    failed
}

static SHUTTING: AtomicBool = AtomicBool::new(false);
pub(crate) static SHUTDOWN: tokio::sync::Notify = tokio::sync::Notify::const_new();
static HALTED: AtomicBool = AtomicBool::new(false);
static HALT: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) async fn halted() {
    let mut halt = std::pin::pin!(HALT.notified());
    std::future::poll_fn(|cx| {
        if HALTED.load(Ordering::SeqCst) { return Poll::Ready(()) }
        SEAT.try_with(|s| s.0.halts(cx)).unwrap_or_else(|_| halt.as_mut().poll(cx))
    }).await
}

pub(crate) fn shutting() -> bool {
    SHUTTING.load(Ordering::SeqCst)
}

pub(crate) async fn shut() {
    loop {
        let notified = SHUTDOWN.notified();
        if shutting() { return }
        notified.await;
    }
}

thread_local! {
    static BUSY: Cell<usize> = const { Cell::new(0) };
}

pub(crate) struct Busy(std::marker::PhantomData<*const ()>);

impl Busy {
    pub(crate) fn new() -> Busy {
        BUSY.set(BUSY.get() + 1);
        Busy(std::marker::PhantomData)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.set(BUSY.get() - 1);
    }
}

struct Places {
    total: usize,
    free: usize,
    waiting: Waiting,
    warned: i64,
    logs: Vec<Arc<crate::log::Log>>,
    retired: bool,
}

#[derive(Default)]
struct Place {
    freed: std::cell::Cell<bool>,
    waker: std::cell::OnceCell<RefCell<std::task::Waker>>,
    at: usize,
    halt: RefCell<Option<Halting>>,
    timer: std::cell::Cell<crate::stream::Timer>,
}

type Halting = (std::pin::Pin<Box<tokio::sync::futures::Notified<'static>>>, std::task::Waker);

impl Place {
    fn halts(&self, cx: &mut std::task::Context) -> Poll<()> {
        let mut halt = self.halt.borrow_mut();
        if halt.as_ref().is_some_and(|(_, waker)| waker.will_wake(cx.waker())) { return Poll::Pending }
        let (notified, waker) = halt.get_or_insert_with(|| (Box::pin(HALT.notified()), cx.waker().clone()));
        waker.clone_from(cx.waker());
        if notified.as_mut().poll(cx).is_ready() || HALTED.load(Ordering::SeqCst) {
            *halt = None;
            return Poll::Ready(())
        }
        Poll::Pending
    }

    fn wake(&self) {
        if let Some(w) = self.waker.get() { w.borrow().wake_by_ref() }
    }

    fn wakes(&self, waker: &std::task::Waker) {
        self.waker.get_or_init(|| RefCell::new(waker.clone())).borrow_mut().clone_from(waker)
    }
}

struct Waiting {
    links: Vec<Link>,
    places: Vec<Option<std::rc::Rc<Place>>>,
    unused: Vec<usize>,
    len: usize,
}

#[derive(Clone, Copy)]
struct Link { before: u32, after: u32 }

impl Link {
    fn alone(at: usize) -> Link {
        Link { before: at as u32, after: at as u32 }
    }
}

impl Default for Waiting {
    fn default() -> Waiting {
        Waiting { links: vec![Link::alone(0)], places: vec![None], unused: Vec::new(), len: 0 }
    }
}

impl Waiting {
    fn enter(&mut self) -> std::rc::Rc<Place> {
        let at = self.unused.pop().unwrap_or_else(|| {
            self.links.push(Link::alone(self.links.len()));
            self.places.push(None);
            self.places.len() - 1
        });
        let place = std::rc::Rc::new(Place { at, ..Place::default() });
        self.places[at] = Some(place.clone());
        place
    }

    fn leave(&mut self, place: &Place) {
        self.remove(place);
        self.places[place.at] = None;
        self.unused.push(place.at);
    }

    fn push_last(&mut self, place: &Place) {
        self.remove(place);
        let last = self.links[0].before;
        self.links[last as usize].after = place.at as u32;
        self.links[place.at] = Link { before: last, after: 0 };
        self.links[0].before = place.at as u32;
        self.len += 1;
    }

    fn remove(&mut self, place: &Place) {
        let Link { before, after } = self.links[place.at];
        if after as usize == place.at { return }
        self.links[before as usize].after = after;
        self.links[after as usize].before = before;
        self.links[place.at] = Link::alone(place.at);
        self.len -= 1;
    }

    fn listed(&self) -> impl Iterator<Item = &std::rc::Rc<Place>> {
        let next = |at: usize| Some(self.links[at].after as usize).filter(|&at| at != 0);
        std::iter::successors(next(0), move |&at| next(at)).filter_map(|at| self.places[at].as_ref())
    }

    fn wake_all(&self) {
        self.listed().for_each(|place| place.wake());
    }

    fn pop_first(&mut self) -> Option<std::rc::Rc<Place>> {
        let place = self.listed().next()?.clone();
        self.remove(&place);
        Some(place)
    }
}

pub(crate) struct Seat(std::rc::Rc<Place>);

impl std::fmt::Debug for Seat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seat").field("freed", &self.0.freed.get()).finish_non_exhaustive()
    }
}

thread_local! {
    static PLACES: RefCell<Places> = RefCell::new(Places { total: 512, free: usize::MAX, waiting: Default::default(), warned: 0, logs: Vec::new(), retired: false });
}

tokio::task_local! {
    static SEAT: Seat;
}

pub(crate) fn seat() -> Result<Seat, usize> {
    PLACES.with_borrow_mut(|p| {
        if p.retired { return Err(p.total) }
        if p.free <= p.total / 16 && p.waiting.len > 0 {
            let now = crate::clock::local();
            if p.warned != now.timestamp() {
                p.warned = now.timestamp();
                let line = format!("{} [warn] {}#0: {} worker_connections are not enough, reusing connections\n", now.format("%Y/%m/%d %H:%M:%S"), std::process::id(), p.total);
                p.logs.iter().for_each(|f| { let _ = (&**f).write_all(line.as_bytes()); });
            }
            for _ in 0..(p.waiting.len / 8).clamp(1, 32) {
                let Some(place) = p.waiting.pop_first() else { break };
                place.freed.set(true);
                place.wake();
                p.free += 1;
            }
        }
        if p.free == 0 { return Err(p.total) }
        p.free -= 1;
        Ok(Seat(p.waiting.enter()))
    })
}

impl Seat {
    pub(crate) fn idle(&self, idle: bool) {
        Seat::waiting(&self.0, idle)
    }

    pub(crate) fn reused(&self) -> impl Future<Output = ()> {
        std::future::poll_fn(|cx| {
            if self.0.freed.get() { return Poll::Ready(()) }
            self.0.wakes(cx.waker());
            Poll::Pending
        })
    }

    fn waiting(place: &Place, waiting: bool) {
        PLACES.with_borrow_mut(|p| {
            if waiting && !place.freed.get() { p.waiting.push_last(place) } else { p.waiting.remove(place) }
        })
    }
}

fn lend_timer(timer: &mut crate::stream::Timer) {
    let _ = SEAT.try_with(|s| s.0.timer.set(std::mem::take(timer)));
}

fn borrow_timer(timer: &mut crate::stream::Timer) {
    let _ = SEAT.try_with(|s| *timer = s.0.timer.take());
}

impl Drop for Seat {
    fn drop(&mut self) {
        PLACES.with_borrow_mut(|p| {
            p.waiting.leave(&self.0);
            if !self.0.freed.replace(true) { p.free += 1 }
        })
    }
}

pub async fn shut_down(accepting: Vec<JoinHandle<()>>, timeout: Option<Duration>) {
    let start = Instant::now();
    SHUTTING.store(true, Ordering::SeqCst);
    SHUTDOWN.notify_waiters();
    PLACES.with_borrow(|p| p.waiting.wake_all());
    crate::upstream::close_idle();
    accepting.iter().for_each(JoinHandle::abort);
    for task in accepting { let _ = task.await; }
    while BUSY.get() > 0 && timeout.is_none_or(|t| start.elapsed() < t) { tokio::time::sleep(Duration::from_millis(10)).await; }
    if BUSY.get() == 0 { return }
    HALTED.store(true, Ordering::SeqCst);
    HALT.notify_waiters();
    for _ in 0..100 { if BUSY.get() == 0 { break } tokio::task::yield_now().await; }
}

fn number() -> u64 {
    crate::shm::connection_number()
}

pub fn accept(config: Arc<Config>, listeners: Vec<Listener>, worker: usize) -> Result<Vec<JoinHandle<()>>, String> {
    PLACES.with_borrow_mut(|p| (p.total, p.free, p.logs) = (config.connections, config.connections.saturating_sub(listeners.len() + 1), config.warn_logs.clone()));
    let tls: HashSet<SocketAddr> = config.servers.iter().flat_map(|s| &s.ssl).copied().collect();
    let addrs: Vec<(SocketAddr, bool, Module)> = listeners.iter().map(|(_, a, m)| (*a, tls.contains(a), *m)).collect();
    let mut listening = Listening::new(listeners).map_err(|e| e.to_string())?;
    crate::h3::serve(&config, worker);
    let mut quic = crate::stream_udp::serve(&config, worker);
    quic.extend(crate::stream_proxy::resolving(&config, worker == 0));
    quic.extend(config.upstreams.iter().filter(|u| !u.resolving.is_empty()).flat_map(|u| u.keep_resolved(worker == 0)));
    Ok(quic.into_iter().chain([crate::clock::spawn_local(async move {
        loop {
            let (i, accepted) = listening.next().await;
            let (addr, tls, module) = addrs[i];
            if accepted.is_ok() { crate::shm::count(Stat::Accepted) }
            let Ok((stream, peer)) = accepted.and_then(|(s, peer)| TcpStream::from_std(s).map(|s| (s, peer))) else { tokio::time::sleep(Duration::from_millis(10)).await; continue };
            let seat = match seat() {
                Ok(seat) => seat,
                Err(n) if retired() => { if let Ok(s) = stream.into_std() { let _ = std::io::Write::write(&mut &s, not_enough(n).as_bytes()); } continue }
                Err(n) => { drop(stream); refused(&config, addr, n); continue }
            };
            crate::shm::count(Stat::Handled);
            if let (Module::Mail, Some(server)) = (module, config.mail.iter().find(|s| s.listen.contains(&addr))) {
                let local = if addr.ip().is_unspecified() { stream.local_addr().map_or(addr, |a| SocketAddr::new(a.ip(), addr.port())) } else { addr };
                let (server, addr) = config.mail.iter().find(|s| local != addr && s.listen.contains(&local)).map_or((server, addr), |s| (s, local));
                crate::clock::spawn_local(SEAT.scope(seat, crate::mail::serve(server.clone(), stream, (peer, addr, number()))));
                continue
            }
            if module == Module::Stream {
                let local = if addr.ip().is_unspecified() { stream.local_addr().unwrap_or(addr) } else { addr };
                let found = SocketAddr::new(local.ip(), addr.port());
                let addr = if found != addr && config.stream.on(&found).is_some() { found } else { addr };
                crate::clock::spawn_local(SEAT.scope(seat, crate::stream_proxy::serve_in(config.clone(), stream, (addr, peer, local))));
                continue
            }
            let (config, fresh) = (config.clone(), Busy::new());
            let local = if addr.ip().is_unspecified() { stream.local_addr().unwrap_or(addr) } else { addr };
            let (addr, tls) = if local != addr && let Some(on) = route::on_address(&config, &local) { (local, on.ssl) } else { (addr, tls) };
            crate::clock::spawn_local(SEAT.scope(seat, Box::pin(serving(config, stream, tls, (addr, local, (peer, number())), fresh))));
        }
    })]).collect())
}

pub fn listener(config: &Config, to: SocketAddr) -> Option<SocketAddr> {
    let sockets = || config.servers.iter().flat_map(|s| &s.sockets).filter(|a| !a.1).map(|a| a.0);
    sockets().find(|a| *a == to).or_else(|| sockets().find(|a| a.ip().is_unspecified() && a.port() == to.port() && a.is_ipv4() == to.is_ipv4() && !crate::unix::is(a)))
}

pub async fn handed(config: Arc<Config>, client: Stream, addr: SocketAddr, (local, peer, number): (SocketAddr, SocketAddr, u64)) {
    let tls = config.servers.iter().any(|s| s.ssl.contains(&addr));
    match client {
        Stream::Tcp(tcp) => serving(config, tcp, tls, (addr, local, (peer, number)), Busy::new()).await,
        stream => {
            let _active = Counted::new(Stat::Active);
            connection(config, stream, (addr, local, (peer, number), None), Busy::new(), None, Vec::new(), None).await
        }
    }
}

struct Listening {
    epoll: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    sockets: Vec<(mio::net::TcpListener, u64, bool)>,
}

impl Listening {
    fn new(listeners: Vec<Listener>) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 { return Err(std::io::Error::last_os_error()) }
        let epoll = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let sockets = listeners.into_iter().map(|(l, a, _)| l.set_nonblocking(true).map(|()| (mio::net::TcpListener::from_std(l), 0, crate::unix::is(&a)))).collect::<std::io::Result<Vec<_>>>()?;
        for (i, (l, ..)) in sockets.iter().enumerate() { watch(&epoll, l, i, libc::EPOLL_CTL_ADD)? }
        let epoll = unsafe { tokio::io::unix::AsyncFd::register_with_interest(epoll, tokio::io::Interest::READABLE) }.map_err(|e| e.into_parts().1)?;
        Ok(Self { epoll, sockets })
    }

    async fn next(&mut self) -> (usize, std::io::Result<(std::net::TcpStream, SocketAddr)>) {
        use std::os::fd::AsRawFd;
        loop {
            let Ok(mut ready) = self.epoll.readable().await else { return std::future::pending().await };
            let mut event = libc::epoll_event { events: 0, u64: 0 };
            if unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), &mut event, 1, 0) } < 1 { ready.clear_ready(); continue }
            let i = event.u64 as usize;
            let (listener, accepts, unix) = &mut self.sockets[i];
            match if *unix { crate::unix::accept(listener).and_then(|(s, peer)| s.set_nonblocking(true).map(|()| (s, peer))) } else { listener.accept().map(|(s, peer)| (s.into(), peer)) } {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return (i, Err(e)),
                Ok(got) => {
                    *accepts += 1;
                    if *accepts % 16 == 1 && watch(self.epoll.get_ref(), listener, i, libc::EPOLL_CTL_DEL).is_ok() { let _ = watch(self.epoll.get_ref(), listener, i, libc::EPOLL_CTL_ADD); }
                    return (i, Ok(got))
                }
            }
        }
    }
}

fn watch(epoll: &std::os::fd::OwnedFd, listener: &mio::net::TcpListener, i: usize, op: i32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut event = libc::epoll_event { events: (libc::EPOLLIN | libc::EPOLLEXCLUSIVE) as u32, u64: i as u64 };
    if unsafe { libc::epoll_ctl(epoll.as_raw_fd(), op, listener.as_raw_fd(), &mut event) } < 0 { return Err(std::io::Error::last_os_error()) }
    Ok(())
}

fn broken(config: &Config, addr: SocketAddr, (peer, number): (SocketAddr, u64), line: &str) {
    let line = format!("{} [error] {}#0: *{number} broken header: \"{line}\" while reading PROXY protocol, client: {}, server: {addr}\n", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id(), peer.ip());
    let error = crate::conf::LEVELS.iter().position(|l| *l == "error");
    default_server(config, addr).level.error_log.iter().filter(|l| error >= Some(l.1)).for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

pub fn retire(connections: usize) {
    PLACES.with_borrow_mut(|p| (p.total, p.retired) = (connections, true))
}

fn retired() -> bool {
    PLACES.with_borrow(|p| p.retired)
}

pub(crate) fn not_enough(n: usize) -> String {
    format!("{} [alert] {}#0: {n} worker_connections are not enough\n", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id())
}

pub(crate) fn refused(config: &Config, addr: SocketAddr, n: usize) {
    let Some(on) = route::on_address(config, &addr) else { return };
    let line = not_enough(n);
    let alert = crate::conf::LEVELS.iter().position(|l| *l == "alert");
    config.servers[on.default].level.error_log.iter().filter(|l| alert >= Some(l.1)).for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

fn serving(config: Arc<Config>, stream: TcpStream, tls: bool, (addr, local, peer): (SocketAddr, SocketAddr, (SocketAddr, u64)), fresh: Busy) -> impl Future<Output = ()> {
    async move {
        let _active = Counted::new(Stat::Active);
        let mut stream = stream;
        let arrived = crate::clock::tick_instant();
        let mut ahead = Vec::new();
        let proxied = if config.servers.iter().any(|s| s.proxy_protocol.contains(&addr)) {
            let begun = Instant::now();
            let level = &default_server(&config, addr).level;
            let read = async { if tls { crate::proxy_protocol::read(&mut stream).await.map(|p| (p, Vec::new())) } else { crate::proxy_protocol::read_ahead(&mut stream, level.header_buffer).await } };
            let read = tokio::time::timeout(level.client_header_timeout, read).await.map_err(|_| String::new()).and_then(|r| r);
            match read {
                Ok((p, rest)) => { ahead = rest; Some(crate::proxy_protocol::keep(peer.1, p, begun)) }
                Err(line) => { if !line.is_empty() { broken(&config, addr, peer, &line) } return }
            }
        } else { None };
        let _proxied = proxied;
        let left = || default_server(&config, addr).level.client_header_timeout.saturating_sub(arrived.elapsed());
        let plain = if tls { Box::pin(tokio::time::timeout(left(), crate::tls::plain(&stream))).await } else { Ok(Some(true)) };
        if plain.is_err() { crate::tls::timed_out(default_server(&config, addr), peer, addr); }
        let Ok(Some(plain)) = plain else { return };
        if !plain && !crate::unix::is(&addr) && nodelay_settled(&config, addr, true) { let _ = stream.set_nodelay(true); }
        let accepted = if !plain { Box::pin(crate::tls::accept(stream, &config, addr, peer, left())).await.map(|(s, mut ssl)| (s, std::mem::take(&mut ssl.early_data), Some(Arc::new(ssl)))) } else { Some((Stream::Tcp(stream), ahead, None)) };
        let Some((stream, early, ssl)) = accepted else { return };
        connection(config, stream, (addr, local, peer, ssl), fresh, None, early, Some(arrived)).await
    }
}

pub(crate) fn nodelay_settled(config: &Config, listen: SocketAddr, tls: bool) -> bool {
    crate::unix::is(&listen) || tls && default_server(config, listen).level.tcp_nodelay
}

#[derive(Default)]
struct Ends { noted: usize, at: [u16; 24] }

impl Ends {
    fn note(&mut self, end: usize) {
        if let (Some(at), Ok(end)) = (self.at.get_mut(self.noted), u16::try_from(end)) { (*at, self.noted) = (end, self.noted + 1) }
    }

    fn noted(&self) -> &[u16] {
        &self.at[..self.noted]
    }
}

#[cfg(test)]
fn head_end(buf: &[u8]) -> Option<usize> {
    noted_end(buf, &mut Ends::default())
}

fn noted_end(buf: &[u8], ends: &mut Ends) -> Option<usize> {
    ends.noted = 0;
    let mut at = line_end(buf)?;
    ends.note(at);
    if http09(&buf[..at]) { return Some(at) }
    loop {
        let blank = match buf[at..] { [b'\n', ..] => 1, [b'\r', b'\n', ..] => 2, _ => 0 };
        at += if blank > 0 { blank } else { line_end(&buf[at..])? };
        ends.note(at);
        if blank > 0 { return Some(at) }
    }
}

fn lines_end(buf: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match buf[at..] {
            [b'\n', ..] => return Some(at + 1),
            [b'\r', b'\n', ..] => return Some(at + 2),
            _ => at += line_end(&buf[at..])?,
        }
    }
}

fn status_line(answer: &[u8]) -> &[u8] {
    let line = &answer[..line_end(answer).unwrap_or(answer.len())];
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let after = line.get("HTTP/1.x".len()..).unwrap_or_default();
    &after[after.iter().take_while(|&&b| b == b' ').count()..]
}

fn usual(line: &[u8], status: u16) -> bool {
    line.strip_prefix(digits(&mut [0; 20], status.into())).and_then(|l| l.strip_prefix(b" ")) == Some(reason(status).as_bytes())
}

type Tries = (String, String, Vec<[Option<u128>; 3]>, Vec<[u64; 3]>);

thread_local! {
    static TRIES: RefCell<Vec<Tries>> = const { RefCell::new(Vec::new()) };
    static ASKED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn no_tries() -> Tries {
    TRIES.with_borrow_mut(Vec::pop).unwrap_or_else(|| (String::new(), String::new(), Vec::with_capacity(1), Vec::with_capacity(1)))
}

fn recycle_tries((addrs, statuses, times, bytes): (Option<String>, Option<String>, Option<Vec<[Option<u128>; 3]>>, Option<Vec<[u64; 3]>>)) {
    let (Some(mut addrs), Some(mut statuses), Some(mut times), Some(mut bytes)) = (addrs, statuses, times, bytes) else { return };
    if addrs.capacity() > 128 || statuses.capacity() > 128 || times.capacity() > 4 || bytes.capacity() > 4 { return }
    (addrs.clear(), statuses.clear(), times.clear(), bytes.clear());
    TRIES.with_borrow_mut(|spare| if spare.len() < 32 { spare.push((addrs, statuses, times, bytes)) });
}

fn asking(room: usize) -> String {
    let mut req = String::from_utf8(ASKED.with_borrow_mut(Vec::pop).unwrap_or_default()).unwrap_or_default();
    req.reserve_exact(room);
    req
}

fn recycle_asked(mut req: Vec<u8>) {
    req.clear();
    ASKED.with_borrow_mut(|spare| if (1..=2048).contains(&req.capacity()) && spare.len() < 32 { spare.push(req) });
}

fn status_code(answer: &[u8]) -> Option<u16> {
    let line = &answer[..line_end(answer).unwrap_or(answer.len())];
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let rest = line.strip_prefix(b"HTTP/")?;
    let digits = |b: &[u8]| b.iter().take_while(|c| c.is_ascii_digit()).count();
    let major = digits(rest);
    if !(1..=2).contains(&major) || rest[0] == b'0' || rest.get(major) != Some(&b'.') { return None }
    let rest = &rest[major + 1..];
    let minor = digits(rest);
    if !(1..=2).contains(&minor) || rest.get(minor) != Some(&b' ') { return None }
    let rest = &rest[minor..];
    let rest = &rest[rest.iter().take_while(|&&c| c == b' ').count()..];
    if digits(rest) < 3 || !matches!(rest.get(3), None | Some(b' ' | b'.')) { return None }
    std::str::from_utf8(&rest[..3]).ok()?.parse().ok()
}

fn line_end(buf: &[u8]) -> Option<usize> {
    let lf = unsafe { libc::memchr(buf.as_ptr().cast(), b'\n'.into(), buf.len()) };
    (!lf.is_null()).then(|| lf as usize - buf.as_ptr() as usize + 1)
}

fn http09(line: &[u8]) -> bool {
    let asked = line.strip_suffix(b" HTTP/1.1\r\n").unwrap_or_default();
    let method = asked.iter().take_while(|c| !c.is_ascii_whitespace()).count();
    if method > 0 && asked.get(method + 1).is_some_and(|c| !c.is_ascii_whitespace()) { return false }
    line.split(u8::is_ascii_whitespace).filter(|w| !w.is_empty()).take(3).count() == 2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading { Buffered, Unbuffered, Discarded }

pub(crate) struct Origin {
    pub connected: Instant,
    pub number: u64,
    pub made: usize,
    pub authority: Option<Authority>,
    pub length: usize,
    pub reading: Option<Box<dyn FnOnce(Reading, Duration, usize, bool) -> Option<Box<dyn FnOnce()>>>>,
    pub held: Rc<RefCell<Vec<crate::limit::Held>>>,
    pub refuse: Option<u16>,
    pub expired: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub received: Option<Rc<std::cell::Cell<usize>>>,
    pub fields: Option<crate::h2::AskedHead>,
    pub sending: Option<Arc<std::sync::OnceLock<Answering>>>,
}

#[derive(Debug)]
pub struct Answering { pub timeout: Option<Duration>, logs: Vec<(Arc<crate::log::Log>, usize)>, number: u64, about: String }

impl Answering {
    fn new(level: &Level, r: &Request) -> Self {
        let info = crate::conf::LEVELS.iter().position(|l| *l == "info");
        let logs: Vec<_> = level.error_log.iter().filter(|l| info >= Some(l.1)).cloned().collect();
        let about = if logs.is_empty() { String::new() } else { About(r, "", None).to_string() };
        Self { timeout: send_timeout(level), logs, number: r.shared.number, about }
    }

    pub fn timed_out(&self, named: bool) {
        if self.logs.is_empty() { return }
        let about = self.about.rsplit_once(", host: \"").filter(|_| !named).map_or_else(|| self.about.clone(), |(about, _)| format!("{about}\n"));
        log_about(&self.logs, "info", "client timed out (110: Connection timed out) while sending response to client", (self.number, &about));
    }
}

struct Client {
    config: Arc<Config>,
    stream: Stream,
    buf: Vec<u8>,
    addrs: crate::h2::Addrs,
    fresh: Option<Busy>,
    origin: Option<Box<Origin>>,
    connected: Instant,
    requests: u64,
    piped: bool,
    nodelay: bool,
    to_https: bool,
    idle: Option<Duration>,
    min_idle: Duration,
}

struct Asked {
    default: usize,
    end: usize,
    ends: Ends,
    overflowed: Option<u16>,
    room: u32,
    timed_out: Option<bool>,
    started: crate::clock::Stamp,
    pipelined: bool,
    phase: Phase,
}

#[derive(Default)]
struct Spare {
    shared: Option<Rc<crate::vars::Shared>>,
    headers: Option<crate::vars::Headers>,
}

impl Spare {
    fn lend(&mut self, config: &Arc<Config>, number: u64, fd: Option<i32>, nodelay: bool, held: crate::vars::Lent<RefCell<Vec<crate::limit::Held>>>) -> Rc<crate::vars::Shared> {
        let mut shared = self.shared.take().unwrap_or_default();
        if let Some(s) = Rc::get_mut(&mut shared) { s.begin(config, number, fd, nodelay, held); }
        shared
    }

    fn give_back(&mut self, mut shared: Rc<crate::vars::Shared>) {
        if let Some(s) = Rc::get_mut(&mut shared) {
            s.next();
            self.shared = Some(shared);
        }
    }
}

enum Step { Asked(Client, Asked), Answered(Option<Client>) }

type Handover = Rc<Cell<Option<Step>>>;

struct Turns {
    steps: Handover,
    future: std::pin::Pin<Box<dyn Future<Output = ()>>>,
}

const SPARE_TURNS: usize = 8;

thread_local! {
    static TURNS: RefCell<Vec<Turns>> = const { RefCell::new(Vec::new()) };
}

impl Turns {
    fn new() -> Turns {
        let steps = Handover::default();
        Turns { future: Box::pin(turns(steps.clone())), steps }
    }

    fn begin(client: Client, asked: Asked) -> Turns {
        let turns = TURNS.with_borrow_mut(Vec::pop).unwrap_or_else(Turns::new);
        turns.steps.set(Some(Step::Asked(client, asked)));
        turns
    }

    async fn answer(mut self) -> Option<Client> {
        let client = std::future::poll_fn(|cx| {
            let _ = self.future.as_mut().poll(cx);
            match self.steps.take() {
                Some(Step::Answered(client)) => Poll::Ready(client),
                other => { self.steps.set(other); Poll::Pending }
            }
        }).await;
        TURNS.with_borrow_mut(|t| if t.len() < SPARE_TURNS { t.push(self) });
        client
    }
}

async fn turns(steps: Handover) {
    let mut spare = Spare::default();
    loop {
        let client = turn(&steps, &mut spare).await;
        steps.set(Some(Step::Answered(client)));
    }
}

pub(crate) async fn connection(config: Arc<Config>, stream: Stream, (listen, local, peer, ssl): crate::h2::Addrs, fresh: Busy, mut origin: Option<Box<Origin>>, early: Vec<u8>, arrived: Option<Instant>) {
    let (mut stream, mut ssl) = (stream, ssl);
    let mut fresh = Some(fresh);
    let mut buf = early;
    let ((connected, mut requests), mut idle) = (origin.as_ref().map_or((crate::clock::tick_instant(), 0), |o| (o.connected, o.number - 1)), None);
    let mut min_idle = Duration::ZERO;
    let (mut piped, mut nodelay) = (false, nodelay_settled(&config, listen, ssl.is_some()));
    let mut owned = config;
    let (mut timer, mut scan) = (crate::stream::Timer::default(), Scan::default());
    let to_https = ssl.is_none() && !matches!(stream, Stream::Pipe(_)) && owned.servers.iter().any(|s| s.ssl.contains(&listen));
    if ssl.as_ref().is_some_and(|s| s.alpn == "h2") && !matches!(stream, Stream::Pipe(_)) {
        return Box::pin(crate::h2::serve(owned, stream, buf, (listen, local, peer, ssl), fresh.take())).await;
    }
    let at = default_at(&owned, listen);
    let seat = SEAT.try_with(|s| s.0.clone()).ok();
    loop {
        let config = &owned;
        let pipelined = !buf.is_empty() && requests > 0;
        let mut started = crate::clock::Stamp::now();
        piped |= pipelined;
        requests += 1;
        let mut phase = Phase::default();
        let default = &config.servers[at];
        let known = std::sync::Mutex::new(None::<Box<(String, (usize, usize))>>);
        let h3 = ssl.as_ref().is_some_and(|s| s.alpn == "h3");
        let sni = ssl.as_deref().filter(|_| h3 || !matches!(stream, Stream::Pipe(_)));
        let buffers = |host: Option<&str>| {
            let mut known = known.lock().unwrap();
            if let Some(k) = known.as_ref().filter(|k| Some(&*k.0) == host) { return k.1 }
            let steps = Steps::default();
            let Some(name) = host.filter(|_| !h3) else { return server_when_read(config, listen, sni, None).level.large_header_buffers };
            let found = server(config, listen, Some(name), &steps).0.level.large_header_buffers;
            if steps.left() < twinx_engine::backtrack::STEPS { *known = Some(Box::new((name.to_string(), found))) }
            found
        };
        let (mut timed_out, mut ends) = (None, Ends::default());
        scan = Scan::default();
        if let Some(f) = origin.as_mut().and_then(|o| o.fields.take()) { buf = f.text() }
        let (end, overflowed, room) = loop {
            let begun = !buf.is_empty() && !(requests == 1 && crate::h2::PREFACE.starts_with(&buf[..buf.len().min(crate::h2::PREFACE.len())]));
            let empty = buf.iter().take_while(|&&c| c == b'\r' || c == b'\n').count();
            buf.drain(..empty);
            if empty > 0 { scan = Scan::default() }
            let preface = requests == 1 && ssl.is_none() && !to_https && !buf.is_empty() && buf.len() < crate::h2::PREFACE.len() && crate::h2::PREFACE.starts_with(&buf) && http2(config, listen, default) && !matches!(stream, Stream::Pipe(_));
            let end = if preface { None } else { noted_end(&buf, &mut ends) };
            let max = match (overflow(&buf[..end.unwrap_or(buf.len())], default.level.header_buffer, &mut scan, buffers), end) {
                (Err((status, at)), _) => break (at, Some(status), 0),
                (Ok(limit), Some(end)) => break (end, None, u32::try_from(limit.saturating_sub(end)).unwrap_or(u32::MAX)),
                (Ok(_), None) if bad_method(&buf) => break (buf.len(), None, 0),
                (Ok(limit), None) => limit.saturating_sub(buf.len()),
            };
            if begun { phase.reading() }
            let first = buf.is_empty();
            if !first && fresh.is_none() { fresh = Some(Busy::new()) }
            let wait = idle.filter(|_| first);
            let kept = wait.is_some() && !matches!(stream, Stream::Pipe(_));
            let held = Some(min_idle).filter(|m| kept && !m.is_zero()).map(|m| m.min(wait.unwrap_or(m)));
            let early = match held {
                Some(m) => {
                    let (_busy, _waiting) = (Busy::new(), Counted::new(Stat::Waiting));
                    tokio::time::timeout(m, read_until(&mut stream, &mut buf, max, &mut timer, || None)).await.ok()
                }
                None => None,
            };
            let wait = wait.map(|w| w.saturating_sub(held.unwrap_or_default()));
            let pipe = matches!(stream, Stream::Pipe(_));
            let head_by = (!pipe && !(first && requests > 1)).then(|| (if requests == 1 { head_from(config, listen, peer.1, arrived.unwrap_or(connected)) } else { started.instant() }).checked_add(header_timeout(config, listen, ssl.as_deref(), default, requests))).flatten();
            let got = if let Some(n) = early { n } else {
                let counted = first && !matches!(stream, Stream::Pipe(_));
                let place = seat.as_ref().filter(|_| counted);
                let mut waiting = None;
                let mut read = std::pin::pin!(read_until(&mut stream, &mut buf, max, &mut timer, || head_by.or_else(|| wait.and_then(|t| crate::clock::tick_instant().checked_add(t)))));
                let mut shut = std::pin::pin!(async { if kept && place.is_none() { shut().await } else { std::future::pending().await } });
                let got = std::future::poll_fn(|cx| {
                    if let Poll::Ready(n) = read.as_mut().poll(cx) { return Poll::Ready(n) }
                    if counted && waiting.is_none() {
                        if let Some(p) = place { Seat::waiting(p, true); }
                        waiting = Some(Counted::new(Stat::Waiting));
                    }
                    let Some(p) = place else { return shut.as_mut().poll(cx).map(|()| 0) };
                    if p.freed.get() || kept && shutting() { return Poll::Ready(0) }
                    p.wakes(cx.waker());
                    Poll::Pending
                }).await;
                if let Some(p) = place.filter(|_| waiting.is_some()) { Seat::waiting(p, false); }
                drop(waiting);
                got
            };
            if got == 0 {
                if !buf.is_empty() && !preface && head_by.is_some_and(|d| Instant::now() >= d) {
                    timed_out = Some(buf.contains(&b'\n'));
                    break (buf.len(), Some(408), 0);
                }
                if (buf.is_empty() || preface) && head_by.is_some_and(|d| Instant::now() >= d) {
                    log_connection(&default.level.error_log, "info", "client timed out (110: Connection timed out) while waiting for request", peer, listen);
                }
                return;
            }
            if first { started = crate::clock::Stamp::now(); }
        };
        if requests == 1 && ssl.is_none() && !to_https && http2(config, listen, default) && buf.starts_with(crate::h2::PREFACE) && !matches!(stream, Stream::Pipe(_)) {
            return Box::pin(crate::h2::serve(config.clone(), stream, buf, (listen, local, peer, None), fresh.take())).await;
        }
        drop(known);
        let client = Client { config: owned, stream, buf, addrs: (listen, local, peer, ssl), fresh, origin, connected, requests, piped, nodelay, to_https, idle, min_idle };
        let asked = Asked { default: at, end, ends, overflowed, room, timed_out, started, pipelined, phase };
        lend_timer(&mut timer);
        let Some(client) = Turns::begin(client, asked).answer().await else { return };
        borrow_timer(&mut timer);
        (owned, stream, buf, ssl, fresh, origin) = (client.config, client.stream, client.buf, client.addrs.3, client.fresh, client.origin);
        (nodelay, idle, min_idle) = (client.nodelay, client.idle, client.min_idle);
    }
}

fn begun(config: Arc<Config>, mut stream: Stream, addrs: crate::h2::Addrs, origin: Box<Origin>) -> Result<Turns, impl Future<Output = ()>> {
    let listen = addrs.0;
    let at = default_at(&config, listen);
    let sni = addrs.3.as_deref().filter(|s| s.alpn == "h3");
    let buffers = |host: Option<&str>| if sni.is_some() { server_when_read(&config, listen, sni, None) } else { server(&config, listen, host, &Steps::default()).0 }.level.large_header_buffers;
    let room = origin.fields.as_ref().and_then(|f| Some((spare_room(f, config.servers[at].level.header_buffer, buffers)?, f.ended)));
    let Some((room, ended)) = room else { return Err(Box::pin(connection(config, stream, addrs, Busy::new(), Some(origin), Vec::new(), None))) };
    let (started, phase, mut buf) = (crate::clock::Stamp::now(), Phase::default(), Vec::new());
    if room > 0 && !ended { crate::stream::read_ready(&mut stream, &mut buf, room); }
    let asked = Asked { default: at, end: 0, ends: Ends::default(), overflowed: None, room: 0, timed_out: None, started, pipelined: false, phase };
    let (connected, requests, nodelay) = (origin.connected, origin.number, nodelay_settled(&config, listen, addrs.3.is_some()));
    Ok(Turns::begin(Client { config, stream, buf, addrs, fresh: Some(Busy::new()), origin: Some(origin), connected, requests, piped: false, nodelay, to_https: false, idle: None, min_idle: Duration::ZERO }, asked))
}

pub(crate) async fn asked(config: Arc<Config>, stream: Stream, addrs: crate::h2::Addrs, origin: Box<Origin>) {
    match begun(config, stream, addrs, origin) {
        Ok(turns) => drop(turns.answer().await),
        Err(connection) => connection.await,
    }
}

async fn turn(steps: &Handover, spare: &mut Spare) -> Option<Client> {
    let (
        Client { config: owned, mut stream, mut buf, addrs: (listen, local, peer, mut ssl), mut fresh, mut origin, connected, requests, piped, nodelay: undelayed, to_https, .. },
        Asked { default, end, ends, overflowed, mut room, timed_out, started, pipelined, mut phase },
    ) = std::future::poll_fn(|_| match steps.take() {
        Some(Step::Asked(client, asked)) => Poll::Ready((client, asked)),
        other => { steps.set(other); Poll::Pending }
    }).await;
    let _busy = fresh.take().unwrap_or_else(Busy::new);
    let (idle, min_idle, nodelay);
    {
        let config = &owned;
        let default = &config.servers[default];
        let mut r = Request {
            method: String::new(),
            uri: String::new(),
            target: String::new(),
            line: String::new(),
            headers: spare.headers.take().unwrap_or_default().roomy(),
            host: None,
            server_name: default.name.clone(),
            peer: Cell::new(peer.0),
            local,
            started,
            pipelined,
            connected,
            requests,
            length: origin.as_ref().map_or(end, |o| o.length),
            body: Default::default(),
            body_file: None,
            upstream_past: None,
            upstream: Default::default(),
            captures: Vec::new(),
            shared: spare.lend(config, peer.1, stream.tcp().map(std::os::fd::AsRawFd::as_raw_fd), undelayed, origin.as_ref().map(|o| o.held.clone().into()).unwrap_or_default()),
            ssl: None,
        };
        let authority = origin.as_ref().and_then(|o| o.authority);
        let flags_for = |host: Option<&str>| name_flags(config, listen, ssl.as_deref(), host);
        let merges_for = |host: Option<&str>| merges_slashes(config, listen, ssl.as_deref(), host);
        let parsed = match origin.as_mut().and_then(|o| o.fields.take()) {
            Some(f) => twinx_engine::request::parse_fields(head_of(&mut r), f.line(), f.headers(), merges_for, authority, flags_for),
            None => twinx_engine::request::parse_at_ends(head_of(&mut r), &buf[..end], ends.noted(), merges_for, matches!(stream, Stream::Pipe(_)), authority, flags_for),
        };
        r.ssl = ssl.take();
        phase.writing();
        buf.drain(..end);
        let parsed = overflowed.map_or(parsed, Err);
        let parsed = origin.as_ref().and_then(|o| o.refuse).map_or(parsed, Err);
        if let Some(line_read) = timed_out {
            r.shared.timedout.set(true);
            let action = if line_read { "request headers" } else if pipelined { "pipelined request line" } else { "request line" };
            log_at(&default.level, &r, "info", &format!("client timed out (110: Connection timed out) while reading client {action}"), "");
        }
        let (server, captures, failed) = server(config, listen, r.host.as_deref(), &r.shared.steps);
        let server = if r.host.is_none() && origin.as_ref().is_some_and(|o| o.refuse == Some(408)) { server_when_read(config, listen, r.ssl.as_deref(), None) } else { server };
        name_captures(&mut r, captures);
        let parsed = if let Some(failed) = failed.filter(|_| parsed.is_ok()) { log_at(&server.level, &r, "alert", &failed.0, ""); Err(CLOSED) } else { parsed };
        let parsed = parsed.and_then(|()| if r.headers.len().saturating_sub(origin.as_ref().map_or(0, |o| o.made)) > server.level.max_headers { Err(400) } else { Ok(()) });
        let parsed = parsed.and_then(|()| if to_https { Err(497) } else { Ok(()) });
        let parsed = parsed.and_then(|()| if misdirected(config, listen, r.ssl.as_deref(), r.host.as_deref(), server.level.ssl_verify_client) { log_misdirected(config, listen, &mut r); Err(421) } else { Ok(()) });
        let parsed = parsed.and_then(|()| if matches!(stream, Stream::Pipe(_)) && !r.line.ends_with(" HTTP/3.0") && r.ssl.as_ref().is_none_or(|s| s.alpn != "hq-interop") && !http2(config, listen, server) { Err(421) } else { Ok(()) });
        let parsed = parsed.and_then(|()| cert_error(server.level.ssl_verify_client, r.ssl.as_deref()));
        if !Arc::ptr_eq(&r.server_name, &server.name) { r.server_name = server.name.clone(); }
        let found = located(server, &r, &r.uri);
        let level = found.1;
        let framing = parsed.and_then(|()| framing(&r));
        if framing.is_ok() { realip(&server.level, &r); }
        let framing = framing.and_then(|n| if n.unwrap_or(0) > level.max_body { Err(413) } else { Ok(n) });
        let expect = framing.is_ok() && http11(&r.line) && header(&r, "expect").is_some_and(|e| e.eq_ignore_ascii_case("100-continue"));
        let reading = if !(reads_body(level, &server.level.script) || r.method == "PUT" && level.dav_methods & 1 != 0) { Reading::Discarded } else if !mirrored(level) && (level.proxy.is_some() && (level.grpc || streams_body(level, (level.scgi || level.uwsgi) && matches!(framing, Ok(None)))) || level.fastcgi.is_some() && !level.fastcgi_request_buffering) { Reading::Unbuffered } else { Reading::Buffered };
        let mut widen = framing.as_ref().ok().and_then(|_| origin.as_mut()?.reading.take()).and_then(|tell| tell(reading, level.client_body_timeout, level.http2_chunk_size, level.limit_req.is_empty() && level.limit_conn.is_empty() && level.access.is_empty() && level.auth_basic.is_none() && level.auth_request.is_none()));
        let discarded = origin.is_some() && reading == Reading::Discarded;
        if reading == Reading::Unbuffered {
            let buffer = usize::try_from(level.body_buffer).unwrap_or(usize::MAX);
            let want = match framing {
                Ok(Some(n)) => usize::try_from(n).unwrap_or(usize::MAX).min(buf.len().saturating_add(buffer)),
                Ok(None) if matches!(dechunk(&buf, level.max_body), Ok(None)) => buf.len().saturating_add(buffer),
                _ => 0,
            };
            while let Some(left) = want.checked_sub(buf.len()).filter(|&n| n > 0) { if crate::stream::read_ready(&mut stream, &mut buf, left) == 0 { break } }
        }
        let limited = framing.is_ok_and(|n| expect || matches!(take_body(&buf, n, level.max_body), Ok(None))) && preaccess(server, found, &mut r, &stream).await;
        if expect && !limited && r.shared.limited.borrow().as_ref().is_none_or(|resp| error_page_for(&level.error_page, resp.status, true).is_some_and(|p| matches!(p.status, Some(0 | 200)))) {
            write_all(&mut stream, b"HTTP/1.1 100 Continue\r\n\r\n", send_timeout(level)).await;
        }
        let late = origin.is_none() && (limited || reading == Reading::Discarded);
        let between = (!matches!(stream, Stream::Pipe(_))).then_some(level.client_body_timeout);
        let parsed = match framing {
            Ok(_) if discarded || limited && origin.is_some() => Ok(()),
            Ok(Some(n)) if late && (buf.len() as u64) < n => {
                r.length += buf.len();
                *r.shared.unread.borrow_mut() = Some(Unread { left: n - buf.len() as u64, chunked: None, rest: Vec::new(), cut: false, wait: None, expired: None });
                buf.clear();
                Ok(())
            }
            Ok(None) if late && matches!(dechunk(&buf, level.max_body), Ok(None)) => {
                *r.shared.unread.borrow_mut() = Some(Unread { left: 0, chunked: Some(Chunked::new(std::mem::take(&mut buf))), rest: Vec::new(), cut: false, wait: None, expired: None });
                Ok(())
            }
            Err(status) => Err(status),
            Ok(Some(n)) if (n > 0 || origin.is_some()) && !mirrored(level) && (level.proxy.is_some() && (level.grpc || streams_body(level, false)) && (buf.len() as u64) < n || level.fastcgi.is_some() && !level.fastcgi_request_buffering && ((buf.len() as u64) < n || origin.is_some() && buf.len() as u64 == n)) => {
                r.length += n as usize;
                r.body = std::mem::take(&mut buf).into();
                *r.shared.unread.borrow_mut() = Some(Unread { left: n - r.body.len() as u64, chunked: None, rest: Vec::new(), cut: false, wait: between, expired: origin.as_ref().and_then(|o| o.expired.clone()) });
                Ok(())
            }
            Ok(None) if !mirrored(level) && (level.proxy.is_some() && (level.grpc || streams_body(level, true)) || level.fastcgi.is_some() && !level.fastcgi_request_buffering) && matches!(dechunk(&buf, level.max_body), Ok(None)) => {
                let (body, chunked) = Chunked::after(std::mem::take(&mut buf), level.max_body);
                r.body = body.into();
                *r.shared.unread.borrow_mut() = Some(Unread { left: 0, chunked: Some(chunked), rest: Vec::new(), cut: false, wait: between, expired: origin.as_ref().and_then(|o| o.expired.clone()) });
                Ok(())
            }
            Ok(length) => {
                if let Some(widen) = widen.take() { widen(); }
                room = if origin.is_some() { u32::MAX } else {
                    let room = room as usize;
                    u32::try_from(in_memory(level.body_buffer, length.is_none(), buf.len().min(room), room)).unwrap_or(u32::MAX)
                };
                let spills = length.filter(|&n| n > 0 && !unbuffered(level, false) && (level.body_in_file_only || n > room as u64 || (origin.is_some() && n > level.body_buffer)));
                let mut spill: Option<Spill> = None;
                let mut decoded = Decoded::default();
                loop {
                    if let Some(s) = spill.as_mut() {
                        match s.write(&r, level, &mut buf) {
                            Ok(false) => {}
                            Ok(true) => if let Some(s) = spill.take() { r.length += s.length as usize; break s.done(&mut r); },
                            Err(status) => { if let Some(s) = spill.take() { s.remove(level); } break Err(status); }
                        }
                    } else if let Some(n) = spills.filter(|&n| buf.len() as u64 > level.body_buffer && (buf.len() as u64) < n) {
                        spill = Some(Spill::open(&r, level, Some(n)));
                        continue;
                    } else { match if length.is_none() { decoded.take(&buf, level.max_body) } else { take_body(&buf, length, level.max_body) } {
                        Ok(None) if length.is_none() && buf.len() as u64 > level.body_buffer && !unbuffered(level, true) && (level.body_in_file_only || buf.len() as u64 > room as u64
                            || (origin.is_some() && decoded.body.len() as u64 > level.body_buffer)) => {
                            let mut s = Spill::open(&r, level, None);
                            s.resume(&r, level, &mut buf, std::mem::take(&mut decoded));
                            spill = Some(s);
                            continue;
                        }
                        Ok(None) => {}
                        Ok(Some((body, used))) => {
                            r.length += used;
                            buf.drain(..used);
                            if !body.is_empty() && unbuffered(level, length.is_none()) { r.body = body.into(); break Ok(()); }
                            let fits = used as u64 <= room as u64 && (origin.is_none() || body.len() as u64 <= level.body_buffer);
                            break keep_body(&mut r, level, body, fits);
                        }
                        Err(status) => break Err(status),
                    } }
                    let (asked, wait) = (Instant::now(), (!matches!(stream, Stream::Pipe(_))).then_some(level.client_body_timeout));
                    if read_into(&mut stream, &mut buf, wait).await == 0 {
                        let spilled = spill.as_ref().map_or(0, |s| s.length - s.left);
                        if let Some(s) = spill.take() { s.remove(level); }
                        if !origin.as_ref().and_then(|o| o.expired.as_ref()).is_some_and(|e| e.load(Ordering::Relaxed)) && wait.is_none_or(|w| asked.elapsed() < w) {
                            r.length += match &origin {
                                None => spilled as usize + buf.len(),
                                Some(o) => o.received.as_ref()?.get(),
                            };
                            break Err(LEFT);
                        }
                        r.shared.timedout.set(true);
                        break Err(408);
                    }
                }
            }
        };
        if buf.is_empty() { recycle(std::mem::take(&mut buf)); }
        r.shared.reset_timedout.set(level.reset_timedout_connection);
        idle = exchange(&mut stream, server, &r, parsed, found, local, &buf).await;
        min_idle = level.keepalive_min_timeout;
        nodelay = r.shared.nodelay.get();
        let background = r.shared.background.borrow_mut().take();
        if let Some(update) = background { let _ = update.await; }
        let mirrors = std::mem::take(&mut *r.shared.mirrors.borrow_mut());
        for m in mirrors { let _ = m.await; }
        let unread = r.shared.unread.borrow_mut().take();
        let (unbuffered, cut) = (unread.is_some(), unread.as_ref().is_some_and(|u| u.cut));
        let closing = idle.is_none() || SHUTTING.load(Ordering::SeqCst);
        let reset = r.shared.reset_timedout.get() && idle.is_none() && r.shared.timedout.get() && stream.tcp().is_some();
        if let Some(mut u) = unread.filter(|u| !u.cut && !(late && closing) && !reset) {
            let drained = if late { Box::pin(discard(&mut u, &mut stream, level.max_body, lingering(level))).await } else { Box::pin(pass_body(&mut u, &mut stream, level.max_body, (&mut tokio::io::sink(), None), None)).await.is_ok() };
            if !drained { return None; }
            buf = u.rest;
        }
        if let Some(file) = r.body_file.take().filter(|_| !level.body_in_file_only || level.body_clean) { file.remove(); }
        if reset {
            if let Some(tcp) = stream.tcp() { let _ = socket2::SockRef::from(tcp).set_linger(Some(Duration::ZERO)); }
            return None;
        }
        r.recycle();
        if idle.is_none() || cut || SHUTTING.load(Ordering::SeqCst) || matches!(stream, Stream::Pipe(_)) {
            let lingers = match level.lingering_close {
                Some(false) => !discarded && (parsed.is_err() || unbuffered || piped || !buf.is_empty() || stream.waiting()),
                always => always.is_some(),
            };
            recycle(std::mem::take(&mut buf));
            close(&mut stream, lingers.then(|| lingering(level))).await;
            spare.headers = r.headers.emptied();
            spare.give_back(r.shared);
            return None;
        }
        ssl = r.ssl;
        spare.headers = r.headers.emptied();
        spare.give_back(r.shared);
        if buf.is_empty() { recycle(std::mem::take(&mut buf)); }
    }
    Some(Client { config: owned, stream, buf, addrs: (listen, local, peer, ssl), fresh, origin, connected, requests, piped, nodelay, to_https, idle, min_idle })
}

#[derive(Default)]
struct Scan {
    start: usize,
    cap: usize,
    used: usize,
    host: Option<(usize, usize)>,
    line: usize,
    searched: usize,
}

fn overflow(head: &[u8], first: usize, scan: &mut Scan, buffers: impl Fn(Option<&str>) -> (usize, usize)) -> Result<usize, (u16, usize)> {
    let Scan { start, cap, used, host, line, searched } = scan;
    if *cap == 0 { *cap = first }
    if head.len() < *start + *cap { return Ok(*start + *cap) }
    while *line < head.len() {
        let from = (*searched).max(*line);
        let end = line_end(&head[from..]).map(|i| from + i);
        if end.is_none() { *searched = head.len() }
        if end.unwrap_or(head.len()) <= *start + *cap && (end.is_some() || head.len() < *start + *cap) {
            let Some(end) = end else { return Ok(*start + *cap) };
            let text = &head[*line..end];
            if let Some(colon) = text.iter().position(|&c| c == b':').filter(|_| *line > 0) {
                if text[..colon].eq_ignore_ascii_case(b"host") {
                    *host = Some((*line + colon + 1, end));
                }
            }
            *line = end;
            continue;
        }
        let named = host.and_then(|(from, to)| valid_host(crate::vars::as_text(&head[from..to]).trim_matches([' ', '\t', '\r', '\n'])));
        let (number, size) = buffers(named.as_deref());
        if *start + *cap - *line >= size || *used >= number { return Err((if *line == 0 { 414 } else { 494 }, *line)); }
        (*start, *cap, *used) = (*line, size, *used + 1);
    }
    Ok(*start + *cap)
}

fn spare_room(fields: &crate::h2::AskedHead, first: usize, buffers: impl Fn(Option<&str>) -> (usize, usize)) -> Option<usize> {
    let (mut start, mut cap, mut used, mut at, mut host) = (0, first, 0, 0, None);
    let headers = fields.headers().map(|(n, v)| (n.len() + v.len() + 4, Some(v).filter(|_| n == "host")));
    for (len, named) in std::iter::once((fields.line().len() + 2, None)).chain(headers).chain([(2, None)]) {
        while at + len > start + cap {
            let (number, size) = buffers(host.and_then(|h: &str| valid_host(h.trim_matches([' ', '\t']))).as_deref());
            if start + cap - at >= size || used >= number { return None }
            (start, cap, used) = (at, size, used + 1);
        }
        host = named.or(host);
        at += len;
    }
    Some(start + cap - at)
}

fn framing(r: &Request) -> Result<Option<u64>, u16> {
    let te: Vec<&String> = r.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding")).map(|(_, v)| v).collect();
    let length = header(r, "content-length");
    let digits = |v: &str| v.bytes().all(|c| c.is_ascii_digit()).then(|| v.parse::<i64>().ok()).flatten().map(|n| n as u64);
    if te.is_empty() { return length.map_or(Ok(Some(0)), |v| digits(v).map(Some).ok_or(400)); }
    if te.len() > 1 || length.is_some() || !(http11(&r.line) || multiplexed(&r.line)) { return Err(400); }
    if te[0].eq_ignore_ascii_case("chunked") { Ok(None) } else { Err(501) }
}

fn take_body(buf: &[u8], length: Option<u64>, max: u64) -> Result<Option<(Vec<u8>, usize)>, u16> {
    match length {
        Some(n) => Ok((buf.len() as u64 >= n).then(|| (buf[..n as usize].to_vec(), n as usize))),
        None => dechunk(buf, max),
    }
}

fn dechunk(buf: &[u8], max: u64) -> Result<Option<(Vec<u8>, usize)>, u16> {
    decode_chunked(buf, max).map(|(body, used)| used.map(|used| (body, used)))
}

fn decode_chunked(buf: &[u8], max: u64) -> Result<(Vec<u8>, Option<usize>), u16> {
    let (body, used, ended) = chunks(buf, &mut Dechunk::default(), 0, max)?;
    Ok((body, ended.then_some(used)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ChunkPart { #[default] Start, Size, Extension, ExtensionLf, Data, AfterData, AfterDataLf, LastExtension, LastExtensionLf, Trailer, TrailerLf, TrailerHeader, TrailerHeaderLf }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Dechunk { part: ChunkPart, size: u64 }

#[derive(Default)]
struct Decoded { dechunk: Dechunk, at: usize, body: Vec<u8> }

impl Decoded {
    fn take(&mut self, buf: &[u8], max: u64) -> Result<Option<(Vec<u8>, usize)>, u16> {
        let (used, ended) = chunks_onto(&mut self.body, &buf[self.at..], &mut self.dechunk, 0, max)?;
        self.at += used;
        Ok(ended.then(|| (std::mem::take(&mut self.body), self.at)))
    }
}

fn chunks(buf: &[u8], d: &mut Dechunk, had: u64, max: u64) -> Result<(Vec<u8>, usize, bool), u16> {
    let mut body = Vec::new();
    chunks_onto(&mut body, buf, d, had, max).map(|(used, ended)| (body, used, ended))
}

fn chunks_onto(body: &mut Vec<u8>, buf: &[u8], d: &mut Dechunk, had: u64, max: u64) -> Result<(usize, bool), u16> {
    let mut at = 0;
    while at < buf.len() {
        if d.part == ChunkPart::Data {
            let n = d.size.min((buf.len() - at) as u64) as usize;
            body.extend_from_slice(&buf[at..at + n]);
            (at, d.size) = (at + n, d.size - n as u64);
            if d.size == 0 { d.part = ChunkPart::AfterData; }
            continue;
        }
        let c = buf[at];
        at += 1;
        let hex = (c as char).to_digit(16).map(u64::from);
        d.part = match (d.part, c) {
            (ChunkPart::Start, _) => { d.size = hex.ok_or(400u16)?; ChunkPart::Size }
            (ChunkPart::Size, _) if d.size > i64::MAX as u64 / 16 => return Err(400),
            (ChunkPart::Size, _) if hex.is_some() => { d.size = d.size * 16 + hex.unwrap_or(0); ChunkPart::Size }
            (ChunkPart::Size, b'\r') if d.size == 0 => ChunkPart::LastExtensionLf,
            (ChunkPart::Size, b';' | b' ' | b'\t') if d.size == 0 => ChunkPart::LastExtension,
            (ChunkPart::Size, b'\r') => ChunkPart::ExtensionLf,
            (ChunkPart::Size, b';' | b' ' | b'\t') => ChunkPart::Extension,
            (ChunkPart::Extension, b'\r') => ChunkPart::ExtensionLf,
            (ChunkPart::LastExtension, b'\r') => ChunkPart::LastExtensionLf,
            (ChunkPart::TrailerHeader, b'\r') => ChunkPart::TrailerHeaderLf,
            (ChunkPart::Extension | ChunkPart::LastExtension | ChunkPart::Trailer | ChunkPart::TrailerHeader, b'\n') => return Err(400),
            (p @ (ChunkPart::Extension | ChunkPart::LastExtension | ChunkPart::TrailerHeader), _) => p,
            (ChunkPart::ExtensionLf, b'\n') => {
                if (had + body.len() as u64).saturating_add(d.size) > max { return Err(413); }
                ChunkPart::Data
            }
            (ChunkPart::AfterData, b'\r') => ChunkPart::AfterDataLf,
            (ChunkPart::AfterDataLf, b'\n') => ChunkPart::Start,
            (ChunkPart::LastExtensionLf, b'\n') | (ChunkPart::TrailerHeaderLf, b'\n') => ChunkPart::Trailer,
            (ChunkPart::Trailer, b'\r') => ChunkPart::TrailerLf,
            (ChunkPart::Trailer, _) => ChunkPart::TrailerHeader,
            (ChunkPart::TrailerLf, b'\n') => { *d = Dechunk::default(); return Ok((at, true)) }
            _ => return Err(400),
        };
    }
    Ok((at, false))
}

pub(crate) fn lingering(level: &Level) -> (Duration, Duration) {
    (level.lingering_timeout, level.lingering_time)
}

async fn discard(u: &mut Unread, stream: &mut Stream, max: u64, (timeout, time): (Duration, Duration)) -> bool {
    let end = Instant::now() + time;
    if u.chunked.is_some() { return within(Some(time), pass_body(u, stream, max, (&mut tokio::io::sink(), None), None)).await.is_some_and(|r| r.is_ok()); }
    let mut buf = Vec::new();
    while u.left > 0 {
        let wait = end.saturating_duration_since(Instant::now()).min(timeout);
        buf.clear();
        let got = if wait.is_zero() { 0 } else { read_into(stream, &mut buf, Some(wait)).await } as u64;
        if got == 0 { return false }
        let used = got.min(u.left);
        u.left -= used;
        u.rest = buf[used as usize..].to_vec();
    }
    true
}

pub(crate) async fn close(stream: &mut Stream, lingers: Option<(Duration, Duration)>) {
    let wait = Some(Duration::from_secs(5));
    if lingers.is_some() || !matches!(stream, Stream::Tcp(_)) { let _ = within(wait, tokio::io::AsyncWriteExt::shutdown(stream)).await; }
    let Some((timeout, time)) = lingers else { return };
    let end = Instant::now() + time;
    let mut buf = Vec::new();
    loop {
        let wait = end.saturating_duration_since(Instant::now()).min(timeout);
        if wait.is_zero() || read_into(stream, &mut buf, Some(wait)).await == 0 { return }
        buf.clear();
    }
}

pub fn send_timeout(level: &Level) -> Option<Duration> {
    Some(level.send_timeout).filter(|t| !t.is_zero())
}

fn keep_body(r: &mut Request, level: &Level, body: Vec<u8>, fits: bool) -> Result<(), u16> {
    let framed = || header(r, "content-length").is_some() || header(r, "transfer-encoding").is_some();
    let to_file = (level.body_in_file_only || !fits) && (!body.is_empty() || framed());
    if !to_file { r.body = body.into(); return Ok(()); }
    let written = open_new(&level.body_temp_path, &level.body_temp_levels).and_then(|(mut file, path)| match file.write_all(&body) {
        Ok(()) => Ok((path, file)),
        Err(e) => Err(crate::spool::failed("write()", &path, &e)),
    });
    match written {
        Ok(kept) => r.body_file = Some(kept.into()),
        Err(e) => { error_log(level, r, &e); return Err(500); }
    }
    Ok(())
}

struct Spill {
    path: PathBuf,
    file: Option<std::fs::File>,
    length: u64,
    left: u64,
    chunked: Option<u64>,
    dechunk: Dechunk,
}

impl Spill {
    fn open(r: &Request, level: &Level, length: Option<u64>) -> Spill {
        let (file, path) = match open_new(&level.body_temp_path, &level.body_temp_levels) {
            Ok((file, path)) => (Some(file), path),
            Err(e) => { error_log(level, r, &e); (None, PathBuf::new()) }
        };
        let n = length.unwrap_or(0);
        Spill { path, file, length: n, left: n, chunked: length.is_none().then_some(0), dechunk: Dechunk::default() }
    }

    fn resume(&mut self, r: &Request, level: &Level, buf: &mut Vec<u8>, decoded: Decoded) {
        self.put(r, level, &decoded.body);
        buf.drain(..decoded.at);
        (self.length, self.chunked, self.dechunk) = (decoded.at as u64, Some(decoded.body.len() as u64), decoded.dechunk);
    }

    fn write(&mut self, r: &Request, level: &Level, buf: &mut Vec<u8>) -> Result<bool, u16> {
        let Some(had) = self.chunked else {
            let n = self.left.min(buf.len() as u64) as usize;
            self.put(r, level, &buf[..n]);
            buf.drain(..n);
            self.left -= n as u64;
            return Ok(self.left == 0);
        };
        let (body, used, ended) = chunks(buf, &mut self.dechunk, had, level.max_body)?;
        self.put(r, level, &body);
        buf.drain(..used);
        (self.length, self.chunked) = (self.length + used as u64, Some(had + body.len() as u64));
        Ok(ended)
    }

    fn put(&mut self, r: &Request, level: &Level, data: &[u8]) {
        if let Some(Err(e)) = self.file.as_mut().map(|f| f.write_all(data)) {
            error_log(level, r, &format!("open() \"{}\" failed ({e})", path_text(&self.path)));
            self.file = None;
        }
    }

    fn done(self, r: &mut Request) -> Result<(), u16> {
        let Some(file) = self.file else { let _ = std::fs::remove_file(&self.path); return Err(500) };
        r.body_file = Some((self.path, file).into());
        Ok(())
    }

    fn remove(self, level: &Level) {
        if !level.body_in_file_only || level.body_clean { let _ = std::fs::remove_file(&self.path); }
    }
}

fn in_memory(buffer: u64, chunked: bool, preread: usize, room: usize) -> u64 {
    let preread = preread as u64;
    if chunked { return preread + buffer }
    let head = if preread > 0 { room as u64 } else { 0 };
    (preread + (buffer + buffer / 4).saturating_sub(1)).max(head)
}

fn mirrored(level: &Level) -> bool {
    !level.mirror.is_empty() && level.mirror_request_body
}

fn unbuffered(level: &Level, chunked: bool) -> bool {
    let pass_body = if level.scgi { level.scgi_pass_request_body } else if level.uwsgi { level.uwsgi_pass_request_body } else { level.proxy_pass_request_body };
    !mirrored(level) && level.proxy.is_some() && pass_body && level.proxy_set_body.is_none() && streams_body(level, chunked)
}

fn streams_body(level: &Level, chunked: bool) -> bool {
    if level.scgi { return !level.scgi_request_buffering && !chunked }
    if level.uwsgi { return !level.uwsgi_request_buffering && !chunked }
    !level.proxy_request_buffering && (!chunked || level.proxy_http_11)
}

fn body_came_apart(level: &Level, r: &Request) -> bool {
    r.line.ends_with(" HTTP/2.0") && !mirrored(level) && framing(r).is_ok_and(|n| n != Some(0) && streams_body(level, n.is_none()))
}

fn bad_method(buf: &[u8]) -> bool {
    let Some(start) = buf.iter().position(|c| !matches!(c, b'\r' | b'\n')) else { return false };
    let line = &buf[start..];
    let method = &line[..line.iter().position(|c| *c == b' ').unwrap_or(line.len())];
    method.is_empty() || method.iter().any(|c| !(c.is_ascii_uppercase() || matches!(c, b'_' | b'-')))
}

fn reads_body(level: &Level, server: &[Op]) -> bool {
    let returns = matches!(level.script.first(), Some(Op::Return(..))) && server.is_empty();
    !returns && (level.proxy.is_some() || level.fastcgi.is_some() || !level.script.is_empty() || !server.is_empty() || level.try_files.is_some() || level.post_action.is_some() || mirrored(level))
}

fn header<'a>(r: &'a Request, name: &str) -> Option<&'a str> {
    r.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

#[derive(Debug)]
enum Goal {
    Named,
    Uri(String),
}

fn goal(target: String) -> Option<Box<(String, Goal)>> {
    let to = if target.starts_with('@') { Goal::Named } else { Goal::Uri(target.split('?').next().unwrap_or_default().to_string()) };
    Some(Box::new((target, to)))
}

#[derive(Debug, Default)]
pub(crate) struct Response {
    status: u16,
    ctype: Option<Cow<'static, str>>,
    headers: Vec<Field>,
    body: Vec<u8>,
    cached: Option<Arc<Vec<u8>>>,
    file: Option<Box<FileBody>>,
    lead: Vec<u8>,
    parts: Vec<(Vec<u8>, u64, u64)>,
    from_cache: bool,
    vary: bool,
    tunnel: Option<Box<(Stream, String, Instant)>>,
    generated: bool,
    upstream: crate::vars::Lines,
    internal: Option<Box<(String, Goal)>>,
    upstream_addr: Option<String>,
    upstream_status: Option<String>,
    upstream_time: Option<Vec<[Option<u128>; 3]>>,
    upstream_bytes: Option<Vec<[u64; 3]>>,
    proxy_host: Option<String>,
    as_get: bool,
    rewritten: bool,
    unknown_length: bool,
    proxied: bool,
    fastcgi: bool,
    unconditional: bool,
    ranges: bool,
    single_range: bool,
    content_ranges: u32,
    relative: bool,
    rest: Option<Box<Rest>>,
    cut: Option<Box<Cut>>,
    told: Option<Option<usize>>,
    unbuffered: bool,
    http09: bool,
    status_line: Option<Box<Box<[u8]>>>,
    pool_missing: Option<String>,
    logged: Option<u16>,
    slices: Option<Box<Slices>>,
}

#[derive(Debug)]
struct Slices { prefix: String, next: u64, end: u64, window: (u64, u64), etag: Option<String>, coders: Vec<Coder> }

impl Response {
    fn len(&self) -> usize {
        self.file.as_ref().map_or(self.bytes().len(), |f| self.lead.len() + f.len as usize + self.parts.iter().map(|p| p.0.len() + p.2 as usize).sum::<usize>())
    }

    fn bytes(&self) -> &[u8] {
        self.cached.as_deref().unwrap_or(&self.body)
    }
}

const PIECE: u64 = 32768;

#[derive(Debug)]
struct FileBody { file: crate::ofc::Handle, path: PathBuf, start: u64, len: u64, coder: Option<Box<Coder>>, directio: usize }

impl FileBody {
    fn read(&self, at: u64, buf: &mut [u8], asked: (&Request, &Level)) -> bool {
        if self.directio > 0 { return self.got(self.read_direct(self.start + at, buf, asked), buf.len(), asked) }
        self.got(self.file.read_at(buf, self.start + at), buf.len(), asked)
    }

    fn read_direct(&self, from: u64, buf: &mut [u8], (r, level): (&Request, &Level)) -> std::io::Result<usize> {
        let align = self.directio;
        if from.is_multiple_of(align as u64) && buf.len().is_multiple_of(align) {
            let mut room = vec![0u8; buf.len() + align];
            let skip = room.as_ptr().align_offset(align);
            let aligned = &mut room[skip..skip + buf.len()];
            let got = self.file.read_at(aligned, from);
            if let Ok(n) = got { buf[..n].copy_from_slice(&aligned[..n]); }
            return got
        }
        let path = path_text(&self.path);
        if let Err(e) = directio_set(&self.file, false) { log_at(level, r, "alert", &format!("fcntl(!O_DIRECT) \"{path}\" failed {}", os_error(&e)), ""); }
        let got = self.file.read_at(buf, from);
        if let Err(e) = directio_set(&self.file, true) { log_at(level, r, "alert", &format!("fcntl(O_DIRECT) \"{path}\" failed {}", os_error(&e)), ""); }
        got
    }

    fn read_spare(&self, at: u64, buf: &mut Vec<u8>, len: usize, asked: (&Request, &Level)) -> bool {
        if self.directio > 0 {
            let mut part = vec![0; len];
            let read = self.read(at, &mut part, asked);
            if read { buf.extend_from_slice(&part); }
            return read
        }
        let spare = buf.spare_capacity_mut()[..len].as_mut_ptr().cast();
        let got = usize::try_from(unsafe { libc::pread(std::os::fd::AsRawFd::as_raw_fd(&self.file), spare, len, (self.start + at) as libc::off_t) });
        let got = got.map_err(|_| std::io::Error::last_os_error());
        if let Ok(n) = got { unsafe { buf.set_len(buf.len() + n) } }
        self.got(got, len, asked)
    }

    fn got(&self, got: std::io::Result<usize>, len: usize, (r, level): (&Request, &Level)) -> bool {
        let path = path_text(&self.path);
        match got {
            Ok(n) if n == len => return true,
            Ok(n) => log_at(level, r, "alert", &format!("pread() read only {n} of {len} from \"{path}\" while sending response to client"), ""),
            Err(e) => log_at(level, r, "crit", &format!("pread() \"{path}\" failed {} while sending response to client", os_error(&e)), ""),
        }
        false
    }
}

fn from_cache(e: &mut crate::cache::Found) -> (Option<Arc<Vec<u8>>>, Option<Box<FileBody>>) {
    match e.source.take() {
        Some(crate::cache::Source { file, path, start, len }) => (None, Some(Box::new(FileBody { file: file.into(), path, start, len, coder: None, directio: 0 }))),
        None => (Some(e.body.clone()), None),
    }
}

fn load(r: &Request, level: &Level, resp: &mut Response) {
    let length = resp.len();
    let Some(mut file) = resp.file.take() else { return };
    let mut body = if length as u64 <= PIECE / 2 && file.coder.is_none() { buffer() } else { Vec::new() };
    let (lead, parts) = (std::mem::take(&mut resp.lead), std::mem::take(&mut resp.parts));
    let several = !parts.is_empty();
    body.reserve_exact(length);
    let read = std::iter::once((lead, file.start, file.len)).chain(parts).all(|(lead, start, len)| {
        (file.start, file.len) = (start, len);
        let from = if several { body.len() + lead.len() } else { body.len() };
        body.extend_from_slice(&lead);
        let read = (0..len).step_by(1 << 30).all(|at| file.read_spare(at, &mut body, (len - at).min(1 << 30) as usize, (r, level)));
        let Some(coder) = file.coder.as_mut().filter(|_| read) else { return read };
        code_whole(coder, &body[from..]).map(|coded| { body.truncate(from); body.extend(coded); }).is_some()
    });
    match read {
        true => resp.body = body,
        false => resp.cut = Some(Box::new(Cut { length: None, malformed: true, failed: None })),
    }
}

fn code_whole(coder: &mut Coder, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let all = coder.code(data, false, false).ok()?;
        if all { coder.end().ok()?; }
        out.extend_from_slice(coder.ready());
        coder.written();
        if all { return Some(out) }
    }
}

async fn send_file<E: FnOnce(&Response, &mut Vec<u8>) -> Vec<(String, String)>>(stream: &mut Stream, mut file: Box<FileBody>, resp: &Response, (mut head, chunked): (&[u8], bool), mut pace: Pace, asked: (&Request, &Level), ending: E) -> (bool, (usize, usize), Vec<(String, String)>) {
    let direct = asked.1.sendfile && file.coder.is_none() && file.directio == 0 && sends_files(stream);
    let (mut buf, mut size, mut tail, mut passed, mut trailers) = (vec![0; if direct { 0 } else { resp.parts.iter().map(|p| p.2).fold(file.len, u64::max).min(PIECE) as usize }], Vec::new(), Vec::new(), 0, Vec::new());
    let (time, mut ending, length) = (send_timeout(asked.1), Some(ending), resp.lead.len() + file.len as usize + resp.parts.iter().map(|p| p.0.len() + p.2 as usize).sum::<usize>());
    let (mut parts, none) = (resp.parts.iter(), &[][..]);
    let (mut lead, mut raw) = if resp.parts.is_empty() { (&resp.lead[..], none) } else { (none, &resp.lead[..]) };
    let written = async {
        if direct {
            in_chunk(chunked, length, &mut size, &mut tail);
            if let Some(ending) = ending.take().filter(|_| chunked) { trailers = ending(resp, &mut tail); }
            let sent = send_direct(stream, (&[head, &size, &resp.lead], &tail), &mut file, parts, &mut pace, asked).await;
            passed = pace.sent.saturating_sub(head.len() + size.len()).min(length);
            return sent
        }
        loop {
            if raw.is_empty() && file.len == 0 && let Some((head, start, len)) = parts.next() { (raw, file.start, file.len) = (head, *start, *len); }
            let align = file.directio as u64;
            let n = if align > 0 && !file.start.is_multiple_of(align) { (align - file.start % align).min(file.len).min(PIECE) } else { file.len.min(PIECE) };
            let piece = if lead.is_empty() {
                let piece = &mut buf[..n as usize];
                if !file.read(0, piece, asked) { return false }
                (file.start, file.len) = (file.start + n, file.len - n);
                &*piece
            } else { std::mem::take(&mut lead) };
            loop {
                let (mut part, mut all) = (piece, true);
                if let Some(c) = &mut file.coder {
                    let Ok(is) = c.code(piece, false, false) else { return false };
                    all = is;
                    if all && file.len == 0 && parts.len() == 0 && c.end().is_err() { return false }
                    part = c.ready();
                }
                let last = all && file.len == 0 && parts.len() == 0;
                in_chunk(chunked, raw.len() + part.len(), &mut size, &mut tail);
                if let Some(ending) = ending.take_if(|_| chunked && last) { trailers = ending(resp, &mut tail); }
                if last || !raw.is_empty() || !part.is_empty() {
                    if let Some(tcp) = stream.tcp().filter(|_| last && asked.1.tcp_nodelay) { set_nodelay(tcp, asked.0); }
                    let (before, sent) = (pace.sent, send_watched(stream, &[head, &size, raw, part, &tail], &mut pace, time).await);
                    passed += (pace.sent - before).saturating_sub(head.len() + size.len()).min(raw.len() + part.len());
                    if !sent || last { return sent }
                    (head, raw) = (&[], &[]);
                }
                if let Some(c) = &mut file.coder { c.written(); }
                if all { break }
            }
        }
    };
    let written = tokio::select! { biased; written = written => written, () = halted() => false };
    (written, (pace.sent, passed), trailers)
}

async fn send_direct(stream: &Stream, (before, after): (&[&[u8]; 3], &[u8]), file: &mut FileBody, mut parts: std::slice::Iter<'_, (Vec<u8>, u64, u64)>, pace: &mut Pace, (r, level): (&Request, &Level)) -> bool {
    let (tcp, ssl) = match stream { Stream::Tcp(tcp) => (tcp, ""), Stream::Ktls(k) => (k.tcp(), "SSL_"), _ => return false };
    let sent = async {
        if !send_part((tcp, ssl), (before, if parts.len() == 0 { after } else { &[] }), file, pace, (r, level)).await { return false }
        while let Some((lead, start, len)) = parts.next() {
            (file.start, file.len) = (*start, *len);
            if !send_part((tcp, ssl), (&[lead, &[], &[]], if parts.len() == 0 { after } else { &[] }), file, pace, (r, level)).await { return false }
        }
        true
    };
    let socket = socket2::SockRef::from(tcp);
    if level.tcp_nopush { let _ = socket.set_tcp_cork(true); }
    let sent = tokio::select! { biased; sent = sent => sent, () = crate::stream::closed(tcp) => false };
    if level.tcp_nopush { let _ = socket.set_tcp_cork(false); }
    if level.tcp_nodelay { set_nodelay(tcp, r); }
    sent
}

async fn send_part((tcp, ssl): (&TcpStream, &str), (before, after): (&[&[u8]; 3], &[u8]), file: &FileBody, pace: &mut Pace, (r, level): (&Request, &Level)) -> bool {
    let lead = before.iter().map(|b| b.len()).sum::<usize>();
    let (end, total) = (lead + file.len as usize, lead + file.len as usize + after.len());
    let chunk = if level.sendfile_max_chunk == 0 { usize::MAX } else { level.sendfile_max_chunk as usize };
    let mut at = 0;
    while at < total {
        let (from, to) = (at, at + pace.allowed(total - at).await.min(chunk));
        let failed = loop {
            if at >= to { break None }
            let sent = if at < lead {
                let mut past = 0;
                tcp.try_write_vectored(&before.map(|b| {
                    let within = |n: usize| n.saturating_sub(past).min(b.len());
                    let part = &b[within(at)..within(to)];
                    past += b.len();
                    std::io::IoSlice::new(part)
                }))
            } else if at < end {
                let start = file.start as usize + at - lead;
                let n = ((start + to.min(end) - at).next_multiple_of(4096) - start).min(end - at);
                crate::stream::sendfile(tcp, &file.file, start as u64, n)
            } else {
                tcp.try_write(&after[at - end..to - end])
            };
            match sent {
                Ok(0) => break Some(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => at += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Some(e),
            }
        };
        pace.wrote(at - from);
        match failed {
            None if at < total => tokio::task::yield_now().await,
            None => {}
            Some(e) if e.raw_os_error() == Some(libc::EBUSY) && !ssl.is_empty() => tokio::task::yield_now().await,
            Some(e) if e.kind() == std::io::ErrorKind::WouldBlock => if !matches!(within(send_timeout(level), tcp.writable()).await, Some(Ok(()))) { return false },
            Some(e) => {
                let path = path_text(&file.path);
                match (e.raw_os_error(), ssl) {
                    (None, _) => log_at(level, r, "alert", &format!("{ssl}sendfile() reported that \"{path}\" was truncated at {} while sending response to client", file.start + at.saturating_sub(lead) as u64), ""),
                    (Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN | libc::ETIMEDOUT | libc::EHOSTUNREACH | libc::ENETUNREACH | libc::ENETDOWN | libc::EHOSTDOWN), "") => {}
                    (Some(_), "") => log_at(level, r, "alert", &format!("sendfile() failed {} while sending response to client", os_error(&e)), ""),
                    (Some(n), _) => log_at(level, r, ssl_sendfile_severity(n), &format!("SSL_sendfile() failed {} while sending response to client", os_error(&e)), ""),
                }
                return false
            }
        }
    }
    true
}

fn sends_files(stream: &Stream) -> bool {
    matches!(stream, Stream::Tcp(_) | Stream::Ktls(_))
}

fn ssl_sendfile_severity(errno: i32) -> &'static str {
    match errno {
        libc::ECONNRESET | libc::ECONNABORTED | libc::EPIPE | libc::ENOTCONN | libc::ETIMEDOUT | libc::ECONNREFUSED | libc::ENETDOWN | libc::ENETUNREACH | libc::EHOSTDOWN | libc::EHOSTUNREACH => "info",
        _ => "crit",
    }
}

fn set_nodelay(tcp: &TcpStream, r: &Request) {
    if !r.shared.nodelay.get() && tcp.set_nodelay(true).is_ok() { r.shared.nodelay.set(true); }
}

#[derive(Debug)]
struct Cut { length: Option<usize>, malformed: bool, failed: Option<String> }

#[derive(Debug)]
struct Raw { came: Arc<std::sync::atomic::AtomicU64>, before: u64, start: Instant }

#[derive(Debug)]
struct Rest { conn: Option<Conn>, answer: Vec<u8>, end: usize, length: Option<usize>, chunked: bool, rate: u64, started: Instant, wait: Option<Duration>, keep: bool, home: Option<(Arc<Upstream>, Addr, usize)>, held: Option<Held>, trailers: Option<Trailers>, slot: Option<crate::h2::Slot>, sizes: Result<Sizes, usize>, coder: Option<Box<Coder>>, part: Option<(usize, usize)>, to: Option<(String, Addr, String)>, store: Option<Box<Store>>, raw: Option<Raw> }

#[derive(Debug)]
struct Store { file: Option<Box<StoreFile>>, zone: Option<Arc<crate::cache::Zone>>, keys: (String, String, [u8; 16]), head: (u16, Option<String>, Vec<(String, String)>), told: (Option<usize>, Option<String>, crate::vars::Lines), times: (i64, i64, i64), vary: (Vec<String>, Vec<(String, String)>), raw: Kept, lock: Option<crate::cache::Held>, refreshed: Option<crate::cache::Refreshed>, temp: Option<crate::cache::Temp>, filling: Option<Result<crate::cache::Filling, String>>, log: Logged }

type Logged = (Vec<(Arc<crate::log::Log>, usize)>, u64, String);

#[derive(Debug, Default)]
struct Kept { body: Option<Body>, data: Vec<u8>, file: Option<Spooled>, seen: usize, failed: bool, ended: bool }

#[derive(Debug)]
struct Spooled(std::fs::File, Option<PathBuf>);

impl Drop for Spooled {
    fn drop(&mut self) {
        if let Some(path) = self.1.take() { let _ = std::fs::remove_file(path); }
    }
}

#[derive(Debug)]
struct StoreFile { path: PathBuf, temp: (PathBuf, Vec<usize>), access: u32, mtime: Option<i64> }

impl StoreFile {
    fn open(&self) -> std::io::Result<Spooled> {
        crate::spool::open_new(&self.temp.0, &self.temp.1).map(|(file, temp)| Spooled(file, Some(temp))).map_err(std::io::Error::other)
    }

    fn place(&self, spooled: Spooled, log: &Logged) {
        let mut spooled = spooled;
        let temp = spooled.1.take().unwrap_or_default();
        drop(spooled);
        let placed = crate::dav::chmod(&temp, self.access).map_err(|e| crate::dav::Failed::Os(format!("chmod() \"{}\"", path_text(&temp)), e))
            .and_then(|()| { if let Some(t) = self.mtime { let _ = crate::dav::set_mtime(&temp, t); } crate::dav::rename(&temp, &self.path, self.access, true) });
        let Err(failed) = placed else { return };
        let _ = std::fs::remove_file(&temp);
        let (severity, msg) = match failed {
            crate::dav::Failed::Os(what, e) => ("crit", format!("{what} failed {}", os_error(&e))),
            crate::dav::Failed::Told(severity, msg) => (severity, msg),
        };
        log_about(&log.0, severity, &msg, (log.1, &log.2));
    }
}

impl Kept {
    fn take(&mut self, piece: &[u8], to: Option<&StoreFile>) -> Came {
        self.seen += piece.len();
        let Some(body) = self.body.as_mut() else { return Came::More };
        let came = body.take(piece, &mut self.data);
        self.ended |= came != Came::More;
        let Some(to) = to.filter(|_| !self.failed && !self.data.is_empty()) else { return came };
        if self.file.is_none() {
            match to.open() { Ok(f) => self.file = Some(f), Err(_) => self.failed = true }
        }
        if let Some(f) = self.file.as_mut() { self.failed |= f.0.write_all(&self.data).is_err(); }
        self.data.clear();
        came
    }

    fn more(&self) -> bool {
        self.body.is_some() && !self.ended
    }

    fn cut(&self, failed: bool) -> bool {
        self.body.as_ref().is_none_or(|b| b.cut(failed))
    }
}

impl Store {
    fn file(file: StoreFile) -> Self {
        Store { file: Some(Box::new(file)), zone: None, keys: Default::default(), head: Default::default(), told: Default::default(), times: Default::default(), vary: Default::default(), raw: Kept::default(), lock: None, refreshed: None, temp: None, filling: None, log: Default::default() }
    }

    fn put_body(mut self, body: &[u8]) {
        self.raw.body = Some(Body::new(None, false));
        for piece in body.chunks(65536) { self.keep(piece); }
        self.put();
    }

    fn put(mut self) {
        if let Some(f) = &self.file {
            if self.raw.failed { return }
            let spooled = match self.raw.file.take() { Some(s) => Ok(s), None => f.open() };
            if let Ok(s) = spooled { f.place(s, &self.log); }
            return;
        }
        let Some(zone) = &self.zone else { return };
        let (status, ctype, headers) = self.head;
        let body = std::mem::take(&mut self.raw.data);
        let failed = if let Some(filling) = self.filling { filling.map_or_else(Some, |f| zone.finish(f)) } else { zone.put(crate::cache::At(&self.keys.0, &self.keys.1, Some(self.keys.2)), (status, ctype, headers, body), self.told, self.times, (self.vary.0, &self.vary.1), self.temp) };
        drop(self.lock);
        if let Some(msg) = failed { log_about(&self.log.0, "crit", &msg, (self.log.1, &self.log.2)); }
    }
}

#[derive(Debug)]
struct Trailers { slot: crate::h2::Slot, hide: Vec<String>, pass: Vec<String>, to: Rc<crate::vars::Shared> }

impl Trailers {
    async fn take(&self, s: &mut Stream, wait: Option<Duration>) -> bool {
        while read_into(s, &mut Vec::new(), wait).await > 0 {}
        let mut ending = self.slot.lock().unwrap();
        let whole = ending.end == crate::h2::End::Whole;
        let passed: Vec<_> = std::mem::take(&mut ending.trailers).into_iter().filter(|(n, _)| whole && !hidden(&self.hide, &self.pass, n)).collect();
        let any = !passed.is_empty();
        *self.to.trailers.borrow_mut() = passed;
        any
    }
}

async fn finish(resp: &mut Response, at: (&Level, &Request)) {
    finish_with(resp, at, (true, usize::MAX)).await;
}

async fn finish_discarding(resp: &mut Response, at: (&Level, &Request)) {
    finish_with(resp, at, (false, usize::MAX)).await;
}

async fn finish_within(resp: &mut Response, at: (&Level, &Request), max: usize) {
    finish_with(resp, at, (true, max)).await;
}

async fn finish_with(resp: &mut Response, (level, r): (&Level, &Request), (keep, max): (bool, usize)) {
    let Some(mut rest) = resp.rest.take() else { return };
    if !keep && rest.store.is_some() { return store_discarding(resp, rest, (level, r)).await }
    let (read, ended, why);
    let (keep, max) = if rest.store.is_some() { (true, usize::MAX) } else { (keep, max) };
    let framed = rest.framed();
    (resp.body, read, ended, resp.cut, why) = read_body(&mut rest.conn.as_mut().unwrap().stream, &rest.answer[rest.end..], (framed, rest.chunked, keep, max), rest.rate, rest.wait, rest.slot.as_ref()).await;
    if let Some(cut) = &mut resp.cut { cut.length = rest.length; }
    if let Some(t) = rest.trailers.as_ref().filter(|_| resp.cut.is_none()) {
        let any = t.take(&mut rest.conn.as_mut().unwrap().stream, Some(rest.wait.unwrap_or_default())).await;
        resp.unknown_length |= any && rest.length.is_none();
    }
    if resp.cut.is_none() && (resp.proxied || resp.fastcgi) && rest.sizes.is_ok() && rest.slot.is_none() { hold(resp, (level, r), (&rest.url(), rest.length)); }
    if let Some(store) = rest.store.take().filter(|_| resp.cut.is_none()) && store.over(rest.conn.as_mut()).await { store.put_body(&resp.body); }
    note(resp, &mut rest, read);
    if !why.is_empty() { log_at(level, r, "error", &why, &rest.url()); }
    rest.give_back(ended, resp.cut.is_none());
}

async fn discarded(mut resp: Response, at: (&Level, &Request)) -> Response {
    finish_discarding(&mut resp, at).await;
    resp
}

async fn store_discarding(resp: &mut Response, mut rest: Box<Rest>, (level, r): (&Level, &Request)) {
    let mut read = rest.answer.len() - rest.end;
    let (mut intake, mut chunk, mut failed, mut why) = (Intake::new(rest.rate, read), Vec::new(), false, PREMATURE.to_string());
    let mut came = rest.keep(&[]);
    while came == Came::More {
        match read_piece(&mut rest.conn.as_mut().unwrap().stream, &mut chunk, 4096, (&mut intake, read), rest.wait, rest.slot.as_ref()).await {
            Ok(0) => {
                if let Some(slot) = rest.slot.as_ref() { (failed, _) = ended_over_h2(slot); }
                break;
            }
            Ok(n) => { read += n; came = rest.keep(&chunk[..n]); }
            Err(e) => { (failed, why) = (true, read_failed("readv", &e)); break }
        }
    }
    let store = rest.store.take();
    let cut = store.as_ref().is_none_or(|s| s.raw.cut(failed));
    resp.cut = cut.then(|| Box::new(Cut { length: rest.length, malformed: came == Came::Malformed, failed: None }));
    if let Some(t) = rest.trailers.as_ref().filter(|_| !cut) { t.take(&mut rest.conn.as_mut().unwrap().stream, Some(rest.wait.unwrap_or_default())).await; }
    if let Some(store) = store.filter(|_| !cut) && store.over(rest.conn.as_mut()).await { store.put(); }
    note(resp, &mut rest, read);
    if came == Came::Malformed { why = "upstream sent invalid chunked response".to_string(); }
    if cut && !why.is_empty() { log_at(level, r, "error", &format!("{why} while reading upstream"), &rest.url()); }
    rest.give_back(came == Came::Whole { followed: false }, !cut);
}

fn hold(resp: &mut Response, (level, r): (&Level, &Request), (url, length): (&str, Option<usize>)) {
    let (buffers, max, write, temp) = buffering(level, resp);
    let memory = buffers.0 * buffers.1;
    if resp.body.len() <= memory || max == 0 { return }
    let mut spool = crate::spool::Spool::new((temp.0.as_path(), temp.1.as_slice()), max, write.unwrap_or(2 * buffers.1));
    let end = memory + (spool.room() as usize).min(resp.body.len() - memory);
    let failed = match spool.write(&resp.body[memory..end], 1) {
        Ok(path) => {
            if let Some(path) = path { log_at(level, r, "warn", &format!("an upstream response is buffered to a temporary file {} while reading upstream", path_text(&path)), url); }
            let (mut at, mut piece) = (memory, Vec::new());
            loop {
                if let Err(msg) = spool.read(&mut piece) { break Some(msg) }
                if piece.is_empty() { break None }
                resp.body[at..at + piece.len()].copy_from_slice(&piece);
                at += piece.len();
            }
        }
        Err(msg) => Some(msg),
    };
    if let Some(msg) = failed {
        log_at(level, r, "crit", &format!("{msg} while reading upstream"), url);
        resp.body.truncate(memory);
        resp.cut = Some(Box::new(Cut { length, malformed: false, failed: None }));
    }
}

type Buffering<'a> = ((usize, usize), usize, Option<usize>, (&'a std::path::PathBuf, &'a Vec<usize>));

fn buffering<'a>(level: &'a Level, resp: &Response) -> Buffering<'a> {
    match (resp.fastcgi, level.scgi) {
        (true, _) => (level.fastcgi_buffers, level.fastcgi_max_temp_file_size, level.fastcgi_temp_file_write_size, (&level.fastcgi_temp_path, &level.fastcgi_temp_levels)),
        (_, true) => (level.scgi_buffers, level.scgi_max_temp_file_size, level.scgi_temp_file_write_size, (&level.scgi_temp_path, &level.scgi_temp_levels)),
        _ if level.uwsgi => (level.uwsgi_buffers, level.uwsgi_max_temp_file_size, level.uwsgi_temp_file_write_size, (&level.uwsgi_temp_path, &level.uwsgi_temp_levels)),
        _ => (level.proxy_buffers, level.proxy_max_temp_file_size, level.proxy_temp_file_write_size, (&level.proxy_temp_path, &level.proxy_temp_levels)),
    }
}

fn held_up(level: &Level, resp: &Response) -> Option<(Duration, usize)> {
    let (buffers, max, ..) = buffering(level, resp);
    let wait = match (resp.fastcgi, level.scgi) { (true, _) => level.fastcgi_read_timeout, (_, true) => level.scgi_timeouts[1], _ if level.uwsgi => level.uwsgi_timeouts[1], _ => level.proxy_read_timeout };
    let memory = buffers.0 * buffers.1;
    (level.ssi_ignore_recycled_buffers && resp.proxied && !resp.unbuffered && !resp.from_cache && resp.cut.is_none() && max == 0 && resp.bytes().len() > memory).then_some((wait, memory))
}

fn note(resp: &mut Response, rest: &mut Rest, read: usize) {
    if rest.store.is_none() && let Some(Conn { stream: Stream::Fastcgi(stdout), .. }) = &mut rest.conn { stdout.settle(); }
    let (start, before, after) = rest.raw.as_ref().map_or((rest.started, rest.end as u64, read as u64), |raw| (raw.start, raw.before, raw.came.load(Ordering::Relaxed)));
    if let Some(t) = resp.upstream_time.as_mut().and_then(|t| t.last_mut()) { t[2] = Some(crate::clock::since(start).as_millis()); }
    if let Some(b) = resp.upstream_bytes.as_mut().and_then(|b| b.last_mut()) {
        (b[0], b[1]) = (after, before + after);
        b[2] += rest.slot.as_ref().map_or(0, |slot| std::mem::take(&mut slot.lock().unwrap().passed));
    }
}

impl Rest {
    fn url(&self) -> String {
        self.to.as_ref().map_or_else(String::new, |(scheme, addr, uri)| format!("{scheme}://{}", addr.with_uri(uri)))
    }

    fn only(&mut self, start: usize, end: usize) {
        if !matches!(self.conn, Some(Conn { stream: Stream::Memcached(_), .. })) {
            self.part = self.length.map(|whole| (start, whole));
            self.length = Some(end - start);
            return
        }
        let here = self.answer.len() - self.end;
        let (from, to) = (start.min(here), end.min(here));
        self.answer.truncate(self.end + to);
        self.answer.drain(self.end..self.end + from);
        self.length = Some(end - start);
        if let Some(Conn { stream: Stream::Memcached(value), .. }) = &mut self.conn { value.only(start - from, end - start - (to - from)); }
    }

    fn whole(&self) -> Option<usize> {
        self.part.map(|(_, whole)| whole).or(self.length)
    }

    fn framed(&self) -> Option<usize> {
        self.whole().filter(|_| self.slot.is_none() && !matches!(self.conn, Some(Conn { stream: Stream::Memcached(_), .. })))
    }

    fn whole_store(&mut self) -> Option<Box<Store>> {
        let store = self.store.take()?;
        let Some(Conn { stream: Stream::Fastcgi(stdout), .. }) = &mut self.conn else { return Some(store) };
        if store.zone.is_none() { return Some(store) }
        if stdout.settle() { return Some(store).filter(|_| stdout.whole()) }
        let mut conn = self.conn.take();
        if !store.raw.cut(false) { crate::clock::spawn_local(async move { if store.over(conn.as_mut()).await { store.put(); } }); }
        None
    }

    fn all_here(&self) -> bool {
        let here = !self.chunked && self.length.is_some_and(|n| n > 0 && self.answer.len() - self.end == n);
        let ended = || self.slot.as_ref().map_or_else(|| self.conn.as_ref().is_some_and(|c| c.stream.tcp().is_some()), |slot| slot.lock().unwrap().end == crate::h2::End::Whole);
        here && self.part.is_none() && self.coder.is_none() && self.store.is_none() && self.trailers.is_none() && ended()
    }

    fn give_back(mut self, ended: bool, whole: bool) {
        if self.store.is_none() { recycle(std::mem::take(&mut self.answer)); }
        match (self.home.take(), &self.slot) {
            (Some((up, addr, tag)), Some(slot)) if whole => crate::h2::give_back(slot, (up, addr, tag, self.wait)),
            (Some((up, addr, tag)), None) if self.keep && ended => if let Some(conn) = self.conn.take() { up.put(conn, addr, tag) },
            _ => {}
        }
    }
}

impl Drop for Rest {
    fn drop(&mut self) {
        if self.store.is_none() { return }
        self.keep(&[]);
        let Some(mut store) = self.store.take() else { return };
        let mut conn = self.conn.take();
        let (rate, wait, slot) = (self.rate, self.wait, self.slot.clone());
        crate::clock::spawn_local(async move {
            let (mut intake, mut chunk, mut failed) = (Intake::new(rate, store.raw.seen), Vec::new(), false);
            while store.raw.more() {
                let Some(conn) = conn.as_mut() else { break };
                match read_piece(&mut conn.stream, &mut chunk, 4096, (&mut intake, store.raw.seen), wait, slot.as_ref()).await {
                    Ok(0) => { failed = slot.as_ref().is_some_and(|s| ended_over_h2(s).0); break }
                    Ok(n) => { store.keep(&chunk[..n]); }
                    Err(_) => { failed = true; break }
                }
            }
            if !store.raw.cut(failed) && store.over(conn.as_mut()).await { store.put(); }
        });
    }
}

impl Store {
    async fn over(&self, conn: Option<&mut Conn>) -> bool {
        match conn { Some(Conn { stream: Stream::Fastcgi(stdout), .. }) if self.zone.is_some() => stdout.over().await, _ => true }
    }

    fn keep(&mut self, piece: &[u8]) -> Came {
        let came = self.raw.take(piece, self.file.as_deref());
        if !self.raw.data.is_empty() { self.fill(); }
        came
    }

    fn fill(&mut self) {
        let Some(zone) = &self.zone else { return };
        let data = &self.raw.data;
        match (&mut self.filling, self.temp.take()) {
            (Some(Ok(f)), _) => if let Err(msg) = f.write(data) { self.filling = Some(Err(msg)); },
            (Some(Err(_)), _) => {}
            (None, Some(temp)) => {
                let (keys, vary) = (&self.keys, std::mem::take(&mut self.vary));
                self.filling = Some(zone.start(crate::cache::At(&keys.0, &keys.1, Some(keys.2)), std::mem::take(&mut self.head), std::mem::take(&mut self.told), self.times, (vary.0, &vary.1), temp, data));
            }
            (None, None) => return,
        }
        self.raw.data.clear();
    }
}

impl Rest {
    fn keep(&mut self, piece: &[u8]) -> Came {
        let length = self.length.filter(|_| self.slot.is_none()).map(|n| n as u64);
        let Some(store) = self.store.as_mut() else { return Came::More };
        if store.raw.body.is_none() {
            store.raw.body = Some(Body::new(length, self.chunked));
            store.keep(&self.answer[self.end..]);
        }
        store.keep(piece)
    }
}

fn negotiated<'a>(config: &'a Config, listen: SocketAddr, sni: &str) -> Option<&'a Server> {
    let name = sni.strip_suffix('.').unwrap_or(sni).to_ascii_lowercase();
    route::named(config, &listen, Some(&name), &Steps::default()).ok().flatten().map(|(server, ..)| server)
}

fn name_flags(config: &Config, listen: SocketAddr, ssl: Option<&crate::tls::Session>, host: Option<&str>) -> NameFlags {
    if let Some(flags) = route::on_address(config, &listen).and_then(|on| on.name_flags) { return flags }
    NameFlags::of(&server_when_read(config, listen, ssl, host).level)
}

fn merges_slashes(config: &Config, listen: SocketAddr, ssl: Option<&crate::tls::Session>, host: Option<&str>) -> bool {
    let agreed = route::on_address(config, &listen).and_then(|on| on.merge_slashes);
    agreed.unwrap_or_else(|| server_when_read(config, listen, ssl, host).level.merge_slashes)
}

pub(crate) fn server_when_read<'a>(config: &'a Config, listen: SocketAddr, ssl: Option<&crate::tls::Session>, host: Option<&str>) -> &'a Server {
    match host {
        Some(host) => server(config, listen, valid_host(host).as_deref(), &Steps::default()).0,
        None => ssl.filter(|s| !s.server_name.is_empty()).and_then(|s| negotiated(config, listen, &s.server_name)).unwrap_or_else(|| default_server(config, listen)),
    }
}

fn misdirected(config: &Config, listen: SocketAddr, ssl: Option<&crate::tls::Session>, host: Option<&str>, verify: u8) -> bool {
    let Some(sni) = ssl.map(|s| s.server_name.as_str()).filter(|n| !n.is_empty() && verify > 0) else { return false };
    match host {
        Some(host) => !sni.eq_ignore_ascii_case(host),
        None => {
            let mut here = config.servers.iter().filter(|s| s.listen.contains(&listen));
            let captures = here.next().is_some_and(|s| s.names.iter().any(|n| matches!(n, twinx_engine::server_name::ServerName::Regex(re) if re.groups() > 1)));
            (captures || here.next().is_some()) && negotiated(config, listen, sni).is_some()
        }
    }
}

fn log_misdirected(config: &Config, listen: SocketAddr, r: &mut Request) {
    let server = r.ssl.as_ref().and_then(|s| negotiated(config, listen, &s.server_name)).unwrap_or_else(|| default_server(config, listen));
    let headers = r.line.contains(" HTTP/") && r.line.split(' ').filter(|w| !w.is_empty()).nth(1).is_some_and(|t| t.starts_with('/'));
    let action = if headers { "request headers" } else { "request line" };
    r.server_name = server.name.clone();
    log_at(&server.level, r, "info", &format!("client attempted to request the server name different from the one that was negotiated while reading client {action}"), "");
}

pub fn cert_error(mode: u8, ssl: Option<&crate::tls::Session>) -> Result<(), u16> {
    const OPTIONAL: &[&str] = &["self-signed certificate", "self-signed certificate in certificate chain", "unable to get issuer certificate", "unable to get local issuer certificate", "unable to verify the first certificate"];
    let Some(verify) = ssl.filter(|_| mode > 0).map(|s| s.verify.as_str()) else { return Ok(()) };
    match verify.strip_prefix("FAILED:") {
        Some(e) if !(mode == 3 && OPTIONAL.contains(&e)) => Err(495),
        _ if mode == 1 && verify == "NONE" => Err(496),
        _ => Ok(()),
    }
}

fn special(status: u16) -> Response {
    let ctype = Some("text/html".into());
    let (status, body) = match status {
        494 => (400, page_with(400, "Request Header Or Cookie Too Large", "<center>Request Header Or Cookie Too Large</center>\r\n")),
        495..=497 => { let text = ["The SSL certificate error", "No required SSL certificate was sent", TO_HTTPS][usize::from(status - 495)]; (status, page_with(400, text, &format!("<center>{text}</center>\r\n"))) }
        498 => (498, page(404)),
        301..=303 | 307 | 308 | 400..=416 | 421 | 429 | 500..=505 | 507 => (status, page(status)),
        _ => return Response { status, generated: true, ..Response::default() },
    };
    Response { status, ctype, body: body.into_bytes(), generated: true, ..Response::default() }
}

const REDIRECTS: &[u16] = &[301, 302, 303, 307, 308];
const CLOSED: u16 = 444;
const LEFT: u16 = 499;
const TO_HTTPS: &str = "The plain HTTP request was sent to HTTPS port";

fn redirect(status: u16, location: String) -> Response {
    let mut resp = special(status);
    resp.headers.push(("Location".into(), location.into()));
    resp
}

pub(crate) trait Run: Scripted {
    fn log_at(level: &LevelOf<Self>, r: &Request, severity: &str, msg: &str);
    fn tested(level: &LevelOf<Self>, r: &Request, p: &std::path::Path) -> std::io::Result<std::fs::Metadata>;
}

impl Scripted for Runtime {
    fn passes(level: &Level) -> bool { level.proxy.is_some() }
}

impl Run for Runtime {
    fn log_at(level: &Level, r: &Request, severity: &str, msg: &str) { log_at(level, r, severity, msg, "") }
    fn tested(level: &Level, r: &Request, p: &std::path::Path) -> std::io::Result<std::fs::Metadata> { tested(level, r, p) }
}

impl Run for Plain {
    fn log_at(_: &LevelOf<Plain>, _: &Request, _: &str, _: &str) {}
    fn tested(level: &LevelOf<Plain>, r: &Request, p: &std::path::Path) -> std::io::Result<std::fs::Metadata> {
        match level.open_file_cache_params {
            None => stated(level, r, p),
            Some(_) => nonblocking(p, walk(level, r, p)).map(|o| o.1),
        }
    }
}

pub(crate) enum Stop<'a> {
    No,
    Yes,
    Return(u16, &'a Template),
    Answer(Box<Response>),
}

pub(crate) fn script<'a, K: Run>(to: &mut Cow<'_, Request>, ops: &'a [OpOf<K>], s: &mut Script<'a, K>) -> Stop<'a> {
    let (level, shared) = (s.level, to.shared.clone());
    let stop = twinx_engine::script::run(&mut Scope { to, level, now: crate::vars::Now::default() }, ops, s, &shared.steps);
    match stop {
        Ran::No => Stop::No,
        Ran::Yes => Stop::Yes,
        Ran::Return(code, text) => Stop::Return(code, text),
        Ran::Redirect(status, location) => Stop::Answer(Box::new(redirect(status, location))),
        Ran::Fail => Stop::Answer(Box::new(special(500))),
    }
}

fn prepare(server: &Server, level: &Level, prefix: &str, r: &Request) {
    r.shared.referers.set(level.referers.as_ref());
    r.shared.browser.set(level.browser.as_ref());
    uninitialized_warn(r, server, level);
    r.shared.secure_link.set(level.secure_link.as_ref());
    r.shared.userid.set(Some(&level.userid));
    keep_files(server, level, prefix, r);
}

fn keep_files(server: &Server, level: &Level, prefix: &str, r: &Request) {
    if server.tables.names.files_used() { *r.shared.files.borrow_mut() = Some(crate::vars::Files::of(level, prefix)); }
}

async fn respond<'a>(server: &'a Server, r: &Request, parsed: Result<(), u16>, (prefix, level, auto): Found<'a>, client: Option<&mut Stream>) -> (Box<Response>, &'a Level, Option<Request>) {
    let unlocated = r.shared.unlocated.replace(false);
    let decided = r.shared.accessed.take().then(|| r.shared.limited.take());
    match parsed {
        Err(CLOSED) => return (Box::new(Response { logged: Some(500), ..special(CLOSED) }), level, None),
        Err(LEFT) => return (Box::new(Response { status: LEFT, logged: Some(400), ..Response::default() }), level, None),
        Err(status) => return (Box::new(special(status)), level, None),
        Ok(()) if unlocated => return (Box::new(special(500)), level, None),
        Ok(()) if level.internal && !r.internal() => return (Box::new(special(404)), level, None),
        Ok(()) if auto => return (Box::new(redirect(301, format!("{}/{}", escape_uri(&r.uri), args(r)))), level, None),
        Ok(()) => {}
    }
    r.shared.rewritten.set(false);
    prepare(server, level, prefix, r);
    let mut to = Cow::Borrowed(r);
    let mut s = Script::new(level, false);
    let scripted = !level.script.is_empty();
    let stop = if scripted { script(&mut to, &level.script, &mut s) } else { Stop::No };
    let (level, moved) = (s.level, s.moved);
    if scripted { uninitialized_warn(r, server, level); }
    if s.proxied && level.proxy.is_none() { log_at(level, r, "alert", "no upstream configuration", ""); return (Box::new(special(500)), level, None); }
    if let Some(resp) = ended(&to, level, stop) { return (resp, level, owned(to)); }
    if s.changed {
        let mut to = to.into_owned();
        let internal = Some(Box::new((std::mem::take(&mut to.target), Goal::Uri(std::mem::take(&mut to.uri)))));
        return (Box::new(Response { internal, rewritten: true, ..Response::default() }), level, Some(to));
    }
    if !level.unguarded {
        let denied = if let Some(denied) = decided { denied } else {
            realip(level, &to);
            if let Some(resp) = limit_req(level, &to, client.as_deref()).await.or_else(|| limit_conn(level, &to)) { return (resp, level, owned(to)); }
            access(server, level, &mut to).await
        };
        if let Some(resp) = denied {
            if resp.status == 401 && !level.auth_delay.is_zero() { Box::pin(tokio::time::sleep(level.auth_delay)).await; }
            return (resp, level, owned(to));
        }
        mirror(server, level, &to);
    }
    let resp = match level.proxy.as_deref().filter(|p| moved && p.uri.is_some() && level.try_files.is_none()) {
        Some(p) => {
            let (p, own) = (Box::new(Proxy { uri: None, ..p.clone() }), own_level(level));
            Box::new(Box::pin(proxy(&p, own.as_ref().map_or_else(|own| &**own, |level| level), &to, prefix, client)).await)
        }
        None => {
            let (resp, found) = serve(&to, level, prefix, client).await;
            if let Some(found) = found { to = Cow::Owned(found); }
            resp
        }
    };
    (resp, level, owned(to))
}

pub(crate) fn unguarded(level: &Level) -> bool {
    level.real_ip_from.is_empty() && level.limit_req.is_empty() && level.limit_conn.is_empty()
        && level.access.is_empty() && level.auth_basic.is_none() && level.auth_request.is_none() && level.mirror.is_empty()
}

fn realip(level: &Level, to: &Request) {
    if level.real_ip_from.is_empty() && to.shared.realip.get().is_none() { return }
    let peer = to.shared.realip.get().map_or(to.peer.get(), |a| a.0);
    let trusted = || level.real_ip_from.iter().any(|n| n.matches(crate::geo::mapped(peer.ip())));
    let sent = || match level.real_ip_header.as_str() {
        "X-Forwarded-For" => joined_or_only(&to.headers, "X-Forwarded-For", ", "),
        name => header(to, name).map(Cow::Borrowed),
    };
    let found = match to.shared.realip.get() {
        Some(a) => Some(a.1),
        None if level.real_ip_header.eq_ignore_ascii_case("proxy_protocol") => crate::proxy_protocol::of(to.shared.number).and_then(|p| p.src).filter(|a| trusted() && !crate::geo::stand_in(a.ip())),
        None => sent().and_then(|list| crate::geo::forwarded_from(peer.ip(), &list, &level.real_ip_from, level.real_ip_recursive)).map(|ip| SocketAddr::new(ip, 0)),
    };
    let Some(addr) = found else { return };
    let _ = to.shared.realip.set((peer, addr));
    to.peer.set(addr);
}

fn limit_conn(level: &Level, r: &Request) -> Option<Box<Response>> {
    if r.shared.limit_conn.get().is_some() { return r.shared.limited.borrow_mut().take() }
    let dry = level.limit_conn_dry_run;
    let status = match crate::limit::hold(&level.limit_conn, r)? {
        Ok(held) => { *r.shared.held.borrow_mut() = held; "PASSED" }
        Err(zone) => {
            log_to(&level.error_log, r, crate::conf::LEVELS[level.limit_conn_log_level], &format_args!("limiting connections{} by zone \"{zone}\"", if dry { ", dry run" } else { "" }), "");
            if dry { "REJECTED_DRY_RUN" } else { "REJECTED" }
        }
    };
    let _ = r.shared.limit_conn.set(status);
    (status == "REJECTED").then(|| Box::new(special(level.limit_conn_status)))
}

async fn preaccess(server: &Server, (prefix, level, auto): Found<'_>, r: &mut Request, client: &Stream) -> bool {
    let checked = !(level.access.is_empty() && level.auth_basic.is_none() && level.auth_request.is_none());
    if auto || !checked && level.limit_req.is_empty() && level.limit_conn.is_empty() || level.internal && !r.internal() || !level.script.is_empty() || !server.level.script.is_empty() { return false }
    prepare(server, level, prefix, r);
    realip(level, r);
    let mut refused = limit_req(level, r, Some(client)).await.or_else(|| limit_conn(level, r));
    if refused.is_none() && checked {
        let mut to = Cow::Borrowed(&*r);
        refused = Box::pin(access(server, level, &mut to)).await;
        if let Some(changed) = owned(to) { *r = changed; }
        r.shared.accessed.set(true);
    }
    let Some(resp) = refused else { return false };
    let unread = !page_reads_body(server, level, r, resp.status);
    *r.shared.limited.borrow_mut() = Some(resp);
    unread
}

fn page_reads_body(server: &Server, level: &Level, r: &Request, status: u16) -> bool {
    let Some(page) = error_page_for(&level.error_page, status, true) else { return false };
    let url = page.url.render(r, &Sent::default());
    let named = server.locations.iter().find(|l| matches!(l.kind, Match::Named) && l.path == url);
    let to = match error_page_target(page, &url, named.is_some()) {
        ErrorPageTarget::Failed | ErrorPageTarget::Redirect(_) => return false,
        _ => named.map_or_else(|| route::search(server, url.split('?').next().unwrap_or_default(), &r.shared.steps).0.1, |l| &l.level),
    };
    reads_body(to, &server.level.script)
}

async fn limit_req(level: &Level, r: &Request, client: Option<&Stream>) -> Option<Box<Response>> {
    if r.shared.limit_req.get().is_some() { return r.shared.limited.borrow_mut().take() }
    let (dry, severity) = (if level.limit_req_dry_run { ", dry run" } else { "" }, level.limit_req_log_level);
    let status = match crate::limit::verdict(&level.limit_req, r)? {
        crate::limit::Verdict::Pass(0, ..) => "PASSED",
        crate::limit::Verdict::Pass(ms, e, zone) => {
            log_to(&level.error_log, r, crate::conf::LEVELS[severity.saturating_sub(1).max(1)], &format_args!("delaying request{dry}, excess: {}.{:03}, by zone \"{zone}\"", e / 1000, e % 1000), "");
            if !level.limit_req_dry_run && !Box::pin(delayed(Duration::from_millis(ms), client)).await {
                let _ = r.shared.limit_req.set("DELAYED");
                log_at(level, r, "info", "client prematurely closed connection", "");
                return Some(Box::new(Response { status: 499, ..Response::default() }));
            }
            if level.limit_req_dry_run { "DELAYED_DRY_RUN" } else { "DELAYED" }
        }
        crate::limit::Verdict::Reject(e, zone) => {
            log_to(&level.error_log, r, crate::conf::LEVELS[severity], &format_args!("limiting requests{dry}, excess: {}.{:03} by zone \"{zone}\"", e / 1000, e % 1000), "");
            if level.limit_req_dry_run { "REJECTED_DRY_RUN" } else { "REJECTED" }
        }
        crate::limit::Verdict::Full(zone) => {
            alert(zone.alerts.get().map_or(&[], Vec::as_slice), vec![format!("could not allocate node in limit_req zone \"{}\"", zone.name)]);
            if level.limit_req_dry_run { "REJECTED_DRY_RUN" } else { "REJECTED" }
        }
    };
    let _ = r.shared.limit_req.set(status);
    (status == "REJECTED").then(|| Box::new(special(level.limit_req_status)))
}

async fn delayed(delay: Duration, client: Option<&Stream>) -> bool {
    let sleep = tokio::time::sleep(delay);
    match client {
        Some(c) => crate::stream::unless_closed(c, sleep).await.is_some(),
        None => { sleep.await; true }
    }
}

pub fn denied<K: Kind>(level: &LevelOf<K>, ip: std::net::IpAddr) -> bool {
    crate::geo::denied(&level.access, ip)
}

async fn access(server: &Server, level: &Level, to: &mut Cow<'_, Request>) -> Option<Box<Response>> {
    if to.shared.subrequest { return None }
    let mut kept: Option<Box<Response>> = None;
    for step in 0..3 {
        let (on, resp) = match step {
            0 => { let verdict = crate::geo::verdict(&level.access, to.peer.get().ip()); (verdict.is_some(), access_rules(level, to, verdict)) }
            1 => (level.auth_basic.as_ref().is_some_and(|t| t.render(to, &Sent::default()) != "off") && level.auth_basic_user_file.is_some(), auth_basic(level, to)),
            _ if level.auth_request.is_some() => (true, Box::pin(auth_request(server, level, to)).await),
            _ => (false, None),
        };
        match resp {
            None if on && level.satisfy_any => return None,
            Some(resp) if !level.satisfy_any || !matches!(resp.status, 401 | 403) => return Some(resp),
            Some(resp) => match kept.as_mut().filter(|k| k.status == 401) {
                Some(first) => first.headers.extend(resp.headers),
                None => kept = Some(resp),
            },
            None => {}
        }
    }
    if kept.as_ref().is_some_and(|k| k.status == 403) { error_log(level, to, "access forbidden by rule"); }
    kept
}

fn access_rules(level: &Level, r: &Request, verdict: Option<bool>) -> Option<Box<Response>> {
    if verdict != Some(false) { return None }
    if !level.satisfy_any { error_log(level, r, "access forbidden by rule"); }
    Some(Box::new(special(403)))
}

fn auth_basic(level: &Level, r: &Request) -> Option<Box<Response>> {
    let realm = level.auth_basic.as_ref()?.render(r, &Sent::default());
    let (file, prefix) = level.auth_basic_user_file.as_ref()?;
    if realm == "off" { return None }
    let challenge = || {
        let mut resp = special(401);
        resp.headers.push(("WWW-Authenticate".into(), format!("Basic realm=\"{realm}\"").into()));
        Some(Box::new(resp))
    };
    let Some((user, key)) = crate::vars::basic_credentials(r) else {
        log_at(level, r, "info", "no user/password was provided for basic authentication", "");
        return challenge();
    };
    let path = prefix.join(os_path(&file.render(r, &Sent::default())));
    let mut text = Vec::new();
    let mut opened = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) => {
            let missing = e.kind() == std::io::ErrorKind::NotFound;
            log_at(level, r, if missing { "error" } else { "crit" }, &format!("open() \"{}\" failed {}", path_text(&path), os_error(&e)), "");
            return Some(Box::new(special(if missing { 403 } else { 500 })));
        }
    };
    if let Err(e) = std::io::Read::read_to_end(&mut opened, &mut text) {
        log_at(level, r, "crit", &format!("pread() \"{}\" failed {}", path_text(&path), os_error(&e)), "");
        return Some(Box::new(special(500)));
    }
    let user_text = crate::vars::as_text(&user);
    match crate::auth::password(&text, &user) {
        Some(stored) if crate::auth::verify(&key, stored) => None,
        Some(_) => { error_log(level, r, &format!("user \"{user_text}\": password mismatch")); challenge() }
        None => { error_log(level, r, &format!("user \"{user_text}\" was not found in \"{}\"", path_text(&path))); challenge() }
    }
}

async fn auth_request(server: &Server, level: &Level, to: &mut Cow<'_, Request>) -> Option<Box<Response>> {
    let uri = level.auth_request.as_ref()?;
    let mut sub = subrequest_of(to, uri, uri);
    let (mut resp, at, mut moved) = run_subrequest(server, &mut sub).await;
    if let Some(late) = sub_line(at, moved.as_deref().unwrap_or(&sub), &to.method, &mut resp, true) { late.write(0); }
    if !level.auth_request_set.is_empty() {
        note_subrequest(&mut resp, true);
        let done = moved.as_deref_mut().unwrap_or(&mut sub);
        pass_states(&mut resp, done);
        let mut done = Cow::Borrowed(&*done);
        for op in &level.auth_request_set {
            if let Op::Set(name, value) = op {
                let value = render(value, &Scope { to: &mut done, level, now: crate::vars::Now::default() });
                store(&mut Scope { to, level, now: crate::vars::Now::default() }, name, value);
            }
        }
    }
    if let Some(moved) = moved.as_mut() { moved.recycle(); }
    sub.recycle();
    recycle_tries((resp.upstream_addr.take(), resp.upstream_status.take(), resp.upstream_time.take(), resp.upstream_bytes.take()));
    let status = match resp.status { 200..300 => None, 401 | 403 => Some(resp.status), status => { error_log(level, to, &format!("auth request unexpected status: {status}")); Some(500) } };
    let headers = resp.headers.iter().filter(|h| resp.status == 401 && h.0.eq_ignore_ascii_case("www-authenticate")).cloned().collect();
    status.map(|status| Box::new(Response { headers, ..special(status) }))
}

#[cfg(test)]
async fn subrequest<'a>(server: &'a Server, to: &Request, uri: &str) -> (Box<Response>, &'a Level, Request) {
    subrequest_at(server, to, uri, uri).await
}

fn mirror(server: &Server, level: &Level, r: &Request) {
    let Some(config) = r.shared.config.get().filter(|_| !level.mirror.is_empty()) else { return };
    let Some(at) = config.servers.iter().position(|s| std::ptr::eq(s, server)) else { return };
    for uri in &level.mirror {
        let mut sub = subrequest_of(r, uri, &format!("{uri}{}", args(r)));
        sub.method.clone_from(&r.method);
        if level.mirror_request_body { (sub.body, sub.body_file) = (r.body.clone(), r.body_file.clone()); }
        let (config, main) = (config.clone(), r.shared.clone());
        let handle = crate::clock::spawn_local(async move {
            let server = &config.servers[at];
            let method = sub.method.clone();
            let (mut resp, at, moved) = run_subrequest(server, &mut sub).await;
            let done = moved.as_deref().unwrap_or(&sub);
            let head_only = resp.rest.as_ref().is_some_and(|rest| rest.store.is_none());
            if head_only && let Some(late) = sub_line(at, done, &method, &mut resp, true) { late.write(main.sent.get()); }
            finish_discarding(&mut resp, (at, done)).await;
            drain_slices(at, done, &mut resp).await;
            if !head_only && let Some(late) = sub_line(at, done, &method, &mut resp, true) { late.write(main.sent.get()); }
        });
        r.shared.mirrors.borrow_mut().push(handle);
    }
}

async fn subrequest_at<'a>(server: &'a Server, to: &Request, uri: &str, target: &str) -> (Box<Response>, &'a Level, Request) {
    let mut sub = subrequest_of(to, uri, target);
    let (resp, at, moved) = run_subrequest(server, &mut sub).await;
    (resp, at, moved.map_or(sub, |m| *m))
}

fn subrequest_of(to: &Request, uri: &str, target: &str) -> Request {
    let shared = crate::vars::Shared { number: to.shared.number, fd: to.shared.fd, limit_req: to.shared.limit_req.clone(), limit_conn: to.shared.limit_conn.clone(), id: to.shared.id.clone(), vars: to.shared.vars.clone(), subrequest: true, depth: to.shared.depth.saturating_add(1), ..Default::default() };
    let sub = Request {
        line: lent(&to.line), method: lent("GET"), host: to.host.as_deref().map(lent), target: lent(target), uri: lent(uri), headers: to.headers.clone(),
        server_name: to.server_name.clone(), peer: to.peer.clone(), local: to.local, started: to.started, pipelined: to.pipelined, connected: to.connected, requests: to.requests,
        length: 0, body: Default::default(), body_file: None, upstream_past: None, upstream: Default::default(), captures: to.captures.clone(), shared: Rc::new(shared), ssl: to.ssl.clone(),
    };
    sub.clear_captures();
    sub.shared.unparsed.get_or_init(|| lent(to.request_uri()));
    sub.set_internal();
    sub
}

async fn run_subrequest<'a>(server: &'a Server, sub: &mut Request) -> (Box<Response>, &'a Level, Option<Box<Request>>) {
    let named = server.locations.iter().find(|l| matches!(l.kind, Match::Named) && l.path == sub.uri);
    let found = named.map_or_else(|| located(server, sub, &sub.uri), |l| (l.path.as_str(), &l.level, false));
    let (resp, at, mut moved) = answer(server, sub, Ok(()), found, None).await;
    let done = moved.as_deref_mut().unwrap_or(sub);
    done.upstream = resp.upstream.clone();
    (resp, at, moved)
}

fn note_subrequest(resp: &mut Response, head_only: bool) {
    if let Some(mut rest) = resp.rest.take() {
        let came = rest.answer.len() - rest.end;
        note(resp, &mut rest, came);
        if head_only && rest.store.is_none() && let Some(b) = resp.upstream_bytes.as_mut().and_then(|b| b.last_mut()) { b[0] = 0; }
        resp.rest = Some(rest);
    }
}

struct SubLine<'a> { at: &'a Level, logged: Request, sent: Sent, held: crate::clock::Held }

impl SubLine<'_> {
    fn write(mut self, bytes: usize) {
        (self.sent.bytes, self.sent.body) = (bytes, bytes);
        self.held.during(|| self.at.access_log.iter().for_each(|log| log.write(self.at, &self.logged, &self.sent)));
    }
}

fn sub_line<'a>(at: &'a Level, done: &Request, method: &str, resp: &mut Response, head_only: bool) -> Option<Box<SubLine<'a>>> {
    if !at.log_subrequest || at.access_log.is_empty() { return None }
    note_subrequest(resp, head_only);
    let logged = Request { method: method.to_string(), ..done.clone() };
    let sent = Sent {
        status: resp.logged.unwrap_or(resp.status), ctype: resp.ctype.clone(), headers: resp.headers.clone(), upstream: resp.upstream.clone(),
        upstream_addr: resp.upstream_addr.clone(), upstream_status: resp.upstream_status.clone(), upstream_time: resp.upstream_time.clone(), upstream_bytes: resp.upstream_bytes.clone(),
        proxy_host: resp.proxy_host.clone(), ..Sent::default()
    };
    Some(Box::new(SubLine { at, logged, sent, held: crate::clock::Held::now() }))
}

enum Passing<'a> { Out(usize), Log(Box<SubLine<'a>>), Sub(Flow<'a>), Unsent(Flow<'a>) }

type Passings<'a> = RefCell<Vec<Passing<'a>>>;

type Flow<'a> = Rc<Passings<'a>>;

struct Flushed { total: usize, sent: usize, postpone: u64, chunked: bool, held: bool }

impl Flushed {
    fn add(&mut self, length: usize) {
        self.total += length;
        if !self.held && (self.total - self.sent) as u64 >= self.postpone { self.sent = self.total; }
    }

    fn follow(&mut self, flow: &Passings, unsent: bool) {
        for step in flow.take() {
            match step {
                Passing::Out(n) if n > 0 && !unsent => {
                    let (mut size, mut tail) = (Vec::new(), Vec::new());
                    in_chunk(self.chunked, n, &mut size, &mut tail);
                    self.add(size.len() + n + tail.len());
                }
                Passing::Out(_) => {}
                Passing::Log(late) => late.write(self.sent),
                Passing::Sub(flow) => self.follow(&flow, unsent),
                Passing::Unsent(flow) => self.follow(&flow, true),
            }
        }
    }
}

fn flushed((level, r): (&Level, &Request), resp: &Response, (chunked, h2): (bool, bool), head: usize, total: usize) -> Flushed {
    let named = if h2 { "Transfer-Encoding: chunked\r\n".len() } else { 0 };
    let mut flushed = Flushed { total: 0, sent: 0, postpone: level.postpone_output, chunked: chunked && !h2, held: false };
    flushed.add(total.saturating_sub(named));
    if multiplexed(&r.line) { flushed.sent = flushed.sent.max(head.saturating_sub(named)); }
    flushed.held = resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-encoding"));
    flushed
}

async fn sub_body<'a>(server: &'a Server, r: &Request, (uri, target): (&str, &str), vars: &RefCell<crate::ssi::Vars>, flow: &Passings<'a>) -> Option<Vec<u8>> {
    match sub_answer(server, r, (uri, target), vars, false, flow).await.0 { Err(None) => None, got => Some(got.unwrap_or_default()) }
}

async fn sub_answer<'a>(server: &'a Server, r: &Request, (uri, target): (&str, &str), vars: &RefCell<crate::ssi::Vars>, in_memory: bool, flow: &Passings<'a>) -> (Result<Vec<u8>, Failure>, bool, usize) {
    let (mut resp, at, done) = subrequest_at(server, r, uri, target).await;
    let sliced = resp.slices.is_some();
    let mut logged = if sliced { sub_line(at, &done, &r.method, &mut resp, false) } else { None };
    let got = sub_read(server, (at, &done), &mut resp, vars, in_memory, flow).await;
    if !sliced { logged = sub_line(at, &done, &r.method, &mut resp, false); }
    flow.borrow_mut().extend(logged.map(Passing::Log));
    got
}

async fn sub_read<'a>(server: &'a Server, (at, done): (&Level, &Request), resp: &mut Response, vars: &RefCell<crate::ssi::Vars>, in_memory: bool, flow: &Passings<'a>) -> (Result<Vec<u8>, Failure>, bool, usize) {
    let limit = at.subrequest_output_buffer_size;
    let gzipped = at.gunzip && resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-encoding") && h.1.eq_ignore_ascii_case("gzip"));
    let held = if in_memory && !gzipped && !subs(at, resp) && !ssis(at, resp) { limit as u64 + 1 } else { u64::MAX };
    held_slices(at, done, resp, held).await;
    if resp.slices.take().is_some() {
        return (Err(Some(TOO_BIG.to_string())), false, limit);
    }
    if let Some(name) = resp.pool_missing.take().filter(|_| [200, 206].contains(&resp.status)) {
        error_log(at, done, &format!("thread pool \"{name}\" not found"));
        return (Err(None), false, limit);
    }
    let failed = resp.status >= 300 && !resp.proxied && !resp.fastcgi;
    if gzipped {
        finish(resp, (at, done)).await;
        load(done, at, resp);
        if let Err(why) = gunzip(resp) && ![204, 304].contains(&resp.status) {
            error_log(at, done, &why);
            return (Err(None), false, limit);
        }
    }
    let (subbing, nested) = (if subs(at, resp) { patterns(at, done, resp) } else { None }, ssis(at, resp));
    let plain = in_memory && !gzipped && subbing.is_none() && !nested;
    let stored = resp.rest.as_ref().is_some_and(|rest| rest.store.is_some());
    if let Some(n) = told_length(resp).filter(|&n| plain && n > limit) {
        if stored { finish_discarding(resp, (at, done)).await; }
        return (Err(Some(format!("{TOO_BIG}: {n}"))), failed, limit);
    }
    finish_within(resp, (at, done), if plain { limit } else { usize::MAX }).await;
    load(done, at, resp);
    let body = match subbing { Some(m) => { sub_clears(at, resp); substituted(at, done, resp, &m) }, None => resp.bytes().to_vec() };
    if !nested { flow.borrow_mut().push(Passing::Out(body.len())); }
    match if nested { Box::pin(ssi_answered(server, (at, done), resp, body, vars, flow)).await } else { Ok(body) } {
        Ok(body) if in_memory && body.len() > limit => (Err(Some(TOO_BIG.to_string())), failed, limit),
        got => (got, failed, limit),
    }
}

const MAX_SUBREQUESTS: u8 = 50;

const TOO_BIG: &str = "too big subrequest response";

type Failure = Option<String>;

fn told_length(resp: &Response) -> Option<usize> {
    match (&resp.rest, &resp.file) {
        (Some(rest), _) => rest.length,
        (_, Some(_)) => Some(resp.len()),
        _ => resp.told.flatten(),
    }
}

fn ssis(level: &Level, resp: &Response) -> bool {
    level.ssi && !bodiless(resp) && typed(&level.ssi_types, resp)
}

async fn ssi<'a>(server: &'a Server, level: &Level, r: &Request, resp: &mut Response, flow: &Passings<'a>) {
    let kept = |name: &str| !["content-length", "accept-ranges"].iter().chain(if level.ssi_last_modified { &[][..] } else { &["last-modified", "etag"][..] }).any(|n| name.eq_ignore_ascii_case(n));
    resp.headers.retain(|h| kept(&h.0));
    resp.headers.retain_mut(|h| !h.0.eq_ignore_ascii_case("etag") || h.1.starts_with("W/") || h.1.starts_with('"') && { h.1 = format!("W/{}", h.1).into(); true });
    (resp.told, resp.unknown_length, resp.ranges) = (None, true, false);
    if r.method == "HEAD" { return; }
    let url = resp.rest.as_ref().map(|rest| rest.url());
    finish(resp, (level, r)).await;
    load(r, level, resp);
    if let Some((wait, memory)) = held_up(level, resp) {
        tokio::time::sleep(wait).await;
        log_at(level, r, "error", &format!("{TIMED_OUT} while reading upstream"), &url.unwrap_or_default());
        (resp.body, resp.cached) = (resp.bytes()[..memory].to_vec(), None);
        resp.cut = Some(Box::new(Cut { length: None, malformed: false, failed: None }));
    }
    let body = resp.bytes().to_vec();
    match ssi_answered(server, (level, r), resp, body, &RefCell::default(), flow).await {
        Ok(body) => (resp.body, resp.cached) = (body, None),
        Err(why) => {
            if let Some(why) = why { log_at(level, r, "error", &format!("{why} while sending to client"), ""); }
            *resp = special(444);
        }
    }
}

type Included<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, Failure>> + 'a>>;

struct Include<'a, 's> { body: Included<'a>, set: Option<String>, wait: bool, steps: Flow<'s> }

async fn ssi_answered<'a>(server: &'a Server, at: (&Level, &Request), resp: &mut Response, body: Vec<u8>, vars: &RefCell<crate::ssi::Vars>, flow: &Passings<'a>) -> Result<Vec<u8>, Failure> {
    let lent = lend(resp);
    let got = ssi_body(server, at, &lent.0, body, vars, flow).await;
    give_back(resp, lent);
    got
}

async fn ssi_body<'a>(server: &'a Server, (level, r): (&Level, &Request), sent: &Sent, body: Vec<u8>, vars: &RefCell<crate::ssi::Vars>, flow: &Passings<'a>) -> Result<Vec<u8>, Failure> {
    let (mut out, mut pending, mut passed) = (Vec::new(), Vec::new(), 0);
    let (mut timefmt, mut errmsg) = (crate::ssi::TIMEFMT.to_string(), crate::ssi::ERROR.to_vec());
    let mut state = Conditional { output: true, chosen: false, open: false };
    let (mut blocks, mut block) = (std::collections::HashMap::new(), None::<(String, Vec<u8>)>);
    for piece in crate::ssi::parse(&body, level.ssi_value_length) {
        let in_block = block.is_some();
        let sink = match &mut block { Some((_, b)) => b, None => &mut out };
        let done = match piece {
            crate::ssi::Piece::Text(t) => { if state.output { sink.extend(t) } Ok(()) }
            crate::ssi::Piece::Invalid if !state.output => Ok(()),
            crate::ssi::Piece::Invalid => Err(()),
            crate::ssi::Piece::Command(name, params) if ["if", "elif", "else", "endif"].contains(&name.as_str()) => state.apply(&name, &params, |e| {
                let (matched, captures) = crate::ssi::test(e, &r.shared.steps, |n| ssi_variable(server, (r, sent), vars, n, &timefmt))?;
                if matched { vars.borrow_mut().extend(captures) }
                Ok(matched)
            }),
            crate::ssi::Piece::Command(..) if !state.output => Ok(()),
            crate::ssi::Piece::Command(name, params) if name == "config" => params.into_iter().try_for_each(|(k, v)| match k.as_str() {
                "errmsg" => { errmsg = crate::vars::into_bytes(v); Ok(()) }
                "timefmt" => { timefmt = v; Ok(()) }
                _ => Err(()),
            }),
            crate::ssi::Piece::Command(name, params) if name == "block" => match &params[..] {
                [(k, v)] if k == "name" && !in_block => { block = Some((v.clone(), Vec::new())); Ok(()) }
                _ => Err(()),
            },
            crate::ssi::Piece::Command(name, params) if name == "endblock" => match block.take() {
                Some((name, body)) if params.is_empty() => { blocks.insert(name, body); Ok(()) }
                _ => Err(()),
            },
            crate::ssi::Piece::Command(name, params) if in_block => match name.as_str() {
                "echo" | "set" => ssi_command(server, (level, r, sent), (&name, &params), (vars, &timefmt, &blocks), sink).map(drop),
                _ => Err(()),
            },
            crate::ssi::Piece::Command(name, params) => match ssi_command(server, (level, r, sent), (&name, &params), (vars, &timefmt, &blocks), &mut out) {
                Ok(Some(Include { body, set: None, wait: false, steps })) => {
                    flow.borrow_mut().extend([Passing::Out(out.len() - passed), Passing::Sub(steps)]);
                    passed = out.len();
                    pending.push((out.len(), body));
                    Ok(())
                }
                Ok(Some(Include { body, set, steps, .. })) => {
                    flow.borrow_mut().extend([Passing::Out(out.len() - passed), if set.is_some() { Passing::Unsent(steps) } else { Passing::Sub(steps) }]);
                    pending.push((usize::MAX, body));
                    let got = settle(&mut out, std::mem::take(&mut pending)).await?;
                    match set { Some(v) => { vars.borrow_mut().insert(v, got); } None => out.extend(got) }
                    passed = out.len();
                    Ok(())
                }
                Ok(None) => Ok(()),
                Err(()) => Err(()),
            },
        };
        if done.is_err() && !level.ssi_silent_errors { block.as_mut().map_or(&mut out, |b| &mut b.1).extend_from_slice(&errmsg) }
    }
    flow.borrow_mut().push(Passing::Out(out.len() - passed));
    settle(&mut out, pending).await?;
    Ok(out)
}

struct Conditional { output: bool, chosen: bool, open: bool }

impl Conditional {
    fn apply(&mut self, name: &str, params: &[(String, String)], test: impl FnOnce(&str) -> Result<bool, ()>) -> Result<(), ()> {
        let expr = || match params { [(k, e)] if k == "expr" => Ok(e.as_str()), _ => Err(()) };
        if (name == "if") == self.open || matches!(name, "else" | "endif") && !params.is_empty() { return Err(()) }
        match name {
            "if" => { let matched = test(expr()?)?; (self.output, self.chosen, self.open) = (matched, matched, true) }
            "elif" if self.chosen => self.output = false,
            "elif" => { let matched = test(expr()?)?; (self.output, self.chosen) = (matched, matched) }
            "else" => (self.output, self.chosen) = (!self.chosen, true),
            _ => (self.output, self.open) = (true, false),
        }
        Ok(())
    }
}

async fn settle(out: &mut Vec<u8>, pending: Vec<(usize, Included<'_>)>) -> Result<Vec<u8>, Failure> {
    use std::task::Poll;
    let (at, mut subs): (Vec<_>, Vec<_>) = pending.into_iter().unzip();
    let mut bodies: Vec<Option<Result<Vec<u8>, Failure>>> = subs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut ready = true;
        for (sub, body) in subs.iter_mut().zip(bodies.iter_mut()).filter(|(_, b)| b.is_none()) {
            match sub.as_mut().poll(cx) { Poll::Ready(got) => *body = Some(got), Poll::Pending => ready = false }
        }
        if ready { Poll::Ready(()) } else { Poll::Pending }
    }).await;
    let mut bodies = bodies.into_iter().map(|b| b.unwrap_or(Ok(Vec::new()))).collect::<Result<Vec<_>, Failure>>()?;
    let last = if at.last() == Some(&usize::MAX) { bodies.pop().unwrap_or_default() } else { Vec::new() };
    for (&at, body) in at.iter().zip(bodies).rev() { out.splice(at..at, body); }
    Ok(last)
}

fn ssi_variable(server: &Server, (r, sent): (&Request, &Sent), vars: &RefCell<crate::ssi::Vars>, name: &str, timefmt: &str) -> Option<Vec<u8>> {
    let name = &*twinx_engine::template::lowered(name);
    vars.borrow().get(name).cloned().or_else(|| match name {
        "date_gmt" | "date_local" => crate::ssi::date(name == "date_gmt", timefmt),
        _ => crate::vars::Var::named_in(&server.tables.names, name)?.value(r, sent, &crate::vars::Now::default()),
    })
}

fn ssi_command<'a, 's: 'a>(server: &'s Server, (level, r, sent): (&Level, &'a Request, &Sent), (name, params): (&str, &[(String, String)]), (vars, timefmt, blocks): (&'a RefCell<crate::ssi::Vars>, &str, &std::collections::HashMap<String, Vec<u8>>), out: &mut Vec<u8>) -> Result<Option<Include<'a, 's>>, ()> {
    let allowed: &[&str] = match name { "echo" => &["var", "default", "encoding"], "set" => &["var", "value"], "include" => &["virtual", "file", "set", "wait", "stub"], _ => return Err(()) };
    if params.iter().any(|p| !allowed.contains(&p.0.as_str())) { return Err(()) }
    let param = |k: &str| params.iter().find(|p| p.0 == k).map(|p| p.1.as_str());
    match name {
        "echo" => {
            let value = ssi_variable(server, (r, sent), vars, param("var").ok_or(())?, timefmt).or_else(|| param("default").map(crate::vars::bytes)).unwrap_or_else(|| b"(none)".to_vec());
            out.extend(crate::ssi::encode(&value, param("encoding").unwrap_or("entity")).ok_or(())?);
        }
        "set" => {
            let value = crate::ssi::evaluate(param("value").ok_or(())?, |n| ssi_variable(server, (r, sent), vars, n, timefmt))?;
            vars.borrow_mut().insert(param("var").ok_or(())?.to_ascii_lowercase(), value);
        }
        _ => {
            let given = match (param("virtual"), param("file")) { (Some(v), None) | (None, Some(v)) => v, _ => return Err(()) };
            let mut target = crate::vars::text(&crate::ssi::evaluate(given, |n| ssi_variable(server, (r, sent), vars, n, timefmt))?);
            if !target.starts_with('/') { target.insert_str(0, &r.uri[..r.uri.rfind('/').map_or(0, |i| i + 1)]) }
            let wait = match param("wait") { None => false, Some(w) if w.eq_ignore_ascii_case("no") => false, Some(w) if w.eq_ignore_ascii_case("yes") => true, Some(_) => return Err(()) };
            let (uri, args) = unsafe_uri(&target).ok_or(())?;
            let target = args.map_or_else(|| uri.clone(), |a| format!("{uri}?{a}"));
            let stub = param("stub").map(|name| blocks.get(name).cloned().ok_or(())).transpose()?;
            let in_memory = param("set").is_some();
            if r.shared.depth > MAX_SUBREQUESTS {
                if let Some(name) = param("set") { vars.borrow_mut().entry(name.to_ascii_lowercase()).or_default(); }
                log_line(&level.error_log, "error", r.shared.number, format_args!("subrequests cycle while processing \"{uri}\" while sending response to client{}", About(r, "", Some(&r.uri))));
                return Err(());
            }
            let steps = Flow::default();
            let flow = steps.clone();
            let body = Box::pin(async move {
                let (body, failed, limit) = sub_answer(server, r, (&uri, &target), vars, in_memory, &flow).await;
                let body = body.and_then(|b| if in_memory && b.len() > limit { Err(Some(TOO_BIG.to_string())) } else { Ok(b) })?;
                let Some(stub) = stub.filter(|_| failed) else { return Ok(body) };
                let mut steps = flow.borrow_mut();
                steps.retain(|s| !matches!(s, Passing::Out(_)));
                steps.insert(0, Passing::Out(stub.len()));
                Ok(stub)
            });
            return Ok(Some(Include { body, set: param("set").map(str::to_ascii_lowercase), wait, steps }));
        }
    }
    Ok(None)
}

fn typed(types: &[String], resp: &Response) -> bool {
    let ctype = resp.ctype.as_deref().unwrap_or_default().split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    ctype == "text/html" || types.iter().any(|t| t == "*" || *t == ctype)
}

fn adds(level: &Level, resp: &Response) -> bool {
    resp.status == 200 && level.addition.iter().any(|u| !u.is_empty()) && typed(&level.addition_types, resp)
}

fn bodiless(resp: &Response) -> bool {
    match (&resp.rest, &resp.file) {
        (Some(rest), _) => rest.length == Some(0),
        (_, Some(_)) => resp.len() == 0,
        _ => resp.told.map_or(resp.bytes().is_empty(), |told| told == Some(0)),
    }
}

fn subs(level: &Level, resp: &Response) -> bool {
    level.sub_filter.iter().any(|(m, _)| m.fixed() != Some("")) && !bodiless(resp) && typed(&level.sub_filter_types, resp)
}

fn patterns(level: &Level, r: &Request, resp: &mut Response) -> Option<Box<crate::sub::Matches>> {
    let pattern = |(i, (m, _)): (usize, &(Template, Template))| Some((crate::vars::bytes(&rendered(m, r, resp)).to_ascii_lowercase(), i)).filter(|p| !p.0.is_empty());
    crate::sub::Matches::new(level.sub_filter.iter().enumerate().filter_map(pattern).collect()).map(Box::new)
}

fn substituted(level: &Level, r: &Request, resp: &mut Response, m: &crate::sub::Matches) -> Vec<u8> {
    let lent = lend(resp);
    let body = m.replace(resp.bytes(), level.sub_filter_once, |i| crate::vars::bytes(&level.sub_filter[i].1.render(r, &lent.0)));
    give_back(resp, lent);
    body
}

fn sub_clears(level: &Level, resp: &mut Response) {
    let proxied = resp.proxied;
    let dropped = |name: &str| name.eq_ignore_ascii_case("content-length") || !proxied && name.eq_ignore_ascii_case("accept-ranges")
        || !level.sub_filter_last_modified && (name.eq_ignore_ascii_case("last-modified") || name.eq_ignore_ascii_case("etag"));
    resp.headers.retain(|h| !dropped(&h.0));
    resp.headers.retain_mut(|h| !h.0.eq_ignore_ascii_case("etag") || h.1.starts_with("W/") || h.1.starts_with('"') && { h.1 = format!("W/{}", h.1).into(); true });
}

fn sub_filter(level: &Level, r: &Request, resp: &mut Response, ctype: Option<Cow<'static, str>>, streamed: bool) {
    let charset = std::mem::replace(&mut resp.ctype, ctype);
    let matches = patterns(level, r, resp);
    resp.ctype = charset;
    let Some(m) = matches else { return };
    sub_clears(level, resp);
    (resp.told, resp.unknown_length, resp.ranges) = (None, true, false);
    if r.method == "HEAD" { return; }
    if streamed {
        let values = level.sub_filter.iter().map(|(_, v)| crate::vars::bytes(&rendered(v, r, resp))).collect();
        return code_with(resp, Coder::sub(crate::sub::Streaming::new(m, values, level.sub_filter_once)));
    }
    (resp.body, resp.cached) = (substituted(level, r, resp, &m), None);
}

async fn addition<'a>(server: &'a Server, level: &Level, r: &Request, resp: &mut Response, streamed: bool, flow: &Passings<'a>) -> Option<Vec<u8>> {
    resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("content-length") && !h.0.eq_ignore_ascii_case("accept-ranges"));
    resp.headers.retain_mut(|h| !h.0.eq_ignore_ascii_case("etag") || h.1.starts_with("W/") || h.1.starts_with('"') && { h.1 = format!("W/{}", h.1).into(); true });
    (resp.told, resp.unknown_length, resp.ranges) = (None, true, false);
    if r.method == "HEAD" { return None; }
    let before = if level.addition[0].is_empty() { Some(Vec::new()) } else { sub_body(server, r, (&level.addition[0], &level.addition[0]), &RefCell::default(), flow).await };
    let Some(mut body) = before else { *resp = special(444); return None };
    if streamed { return Some(body); }
    finish(resp, (level, r)).await;
    load(r, level, resp);
    body.extend_from_slice(resp.bytes());
    flow.borrow_mut().push(Passing::Out(resp.bytes().len()));
    if !level.addition[1].is_empty() && resp.cut.is_none() {
        let Some(after) = sub_body(server, r, (&level.addition[1], &level.addition[1]), &RefCell::default(), flow).await else { *resp = special(444); return None };
        body.extend(after);
    }
    (resp.body, resp.cached) = (body, None);
    None
}

fn owned(to: Cow<'_, Request>) -> Option<Request> {
    match to { Cow::Borrowed(_) => None, Cow::Owned(to) => Some(to) }
}

fn returned(r: &Request, level: &Level, code: u16, text: &Template) -> Response {
    if REDIRECTS.contains(&code) { return redirect(code, text.render(r, &Sent::default())) }
    if text.0.is_empty() && code >= 400 { return special(code) }
    let (ctype, body) = ((code != 204).then(|| content_type(level, exten(&r.uri))), crate::vars::bytes(&text.value(r, &Sent::default())));
    Response { status: code, ctype, told: (code == 304).then_some(Some(body.len())), body, ..Response::default() }
}

async fn serve(r: &Request, level: &Level, prefix: &str, client: Option<&mut Stream>) -> (Box<Response>, Option<Request>) {
    let resp = match level.try_files.as_deref() {
        Some(tf) => {
            let (resp, found) = Box::pin(try_files(tf, level, r, prefix, client)).await;
            return (Box::new(resp), found);
        }
        None if in_slices(level) => Box::pin(sliced(level, r, prefix)).await,
        None => handled(level, r, prefix, client, || dav(level, r, prefix).or_else(|| mp4(level, r, prefix)).or_else(|| flv(level, r, prefix)).unwrap_or_else(|| file(level, r, prefix))).await,
    };
    (Box::new(resp), None)
}

fn in_slices(level: &Level) -> bool {
    level.slice > 0 && (level.proxy.is_some() || level.fastcgi.is_some())
}

async fn upstream(level: &Level, r: &Request, prefix: &str, client: Option<&mut Stream>, otherwise: impl FnOnce() -> Response) -> Response {
    if in_slices(level) { return Box::pin(sliced(level, r, prefix)).await }
    handled(level, r, prefix, client, otherwise).await
}

async fn fastcgi_answer(f: &Proxy, level: &Level, r: &Request, prefix: &str, client: Option<&mut Stream>) -> Response {
    let mut resp = fastcgi(f, level, r, client).await;
    fastcgi_store(level, r, prefix, &mut resp);
    resp.headers.retain(|h| !fastcgi_hidden(level, &h.0));
    if fastcgi_hidden(level, "content-type") && !resp.generated { resp.ctype = None; }
    if level.fastcgi_force_ranges && !resp.ranges {
        Box::pin(force_ranges(&mut resp, (level, r))).await;
    }
    resp
}

async fn handled(level: &Level, r: &Request, prefix: &str, client: Option<&mut Stream>, otherwise: impl FnOnce() -> Response) -> Response {
    match (&level.proxy, &level.fastcgi, &level.memcached) {
        (Some(p), ..) => {
            let own = own_level(level);
            Box::pin(proxy(p, own.as_ref().map_or_else(|own| &**own, |level| level), r, prefix, client)).await
        }
        (None, Some(f), _) => Box::pin(fastcgi_answer(f, level, r, prefix, client)).await,
        (None, None, Some(m)) => Box::pin(memcached(m, level, r)).await,
        _ if level.stub_status => stub_status(r),
        _ if level.empty_gif => empty_gif(r),
        _ => otherwise(),
    }
}

async fn slice_at(level: &Level, r: &Request, prefix: &str, start: u64) -> Response {
    *r.shared.slice_range.borrow_mut() = Some(format!("bytes={start}-{}", start + level.slice - 1));
    let mut resp = Box::pin(handled(level, r, prefix, None, || special(404))).await;
    finish(&mut resp, (level, r)).await;
    load(r, level, &mut resp);
    resp
}

fn slice_start(r: &Request) -> u64 {
    if header(r, "if-range").is_some() { return 0 }
    let Some(spec) = header(r, "range").filter(|v| v.len() > 6 && v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("bytes="))).map(|v| &v[6..]) else { return 0 };
    let spec = spec.trim_start_matches(' ');
    if spec.contains(',') || spec.starts_with('-') { return 0 }
    let digits = &spec[..spec.bytes().position(|c| !c.is_ascii_digit()).unwrap_or(spec.len())];
    digits.parse::<i64>().map_or(0, |n| n as u64)
}

fn content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let mut p = value.strip_prefix("bytes ")?.as_bytes();
    let spaces = |p: &mut &[u8]| while p.first() == Some(&b' ') { *p = &p[1..] };
    let number = |p: &mut &[u8]| {
        let n = p.iter().position(|c| !c.is_ascii_digit()).unwrap_or(p.len());
        let value = std::str::from_utf8(&p[..n]).ok().filter(|_| n > 0)?.parse::<i64>().ok()? as u64;
        *p = &p[n..];
        Some(value)
    };
    let sign = |p: &mut &[u8], c: u8| { let ok = p.first() == Some(&c); if ok { *p = &p[1..] } ok };
    spaces(&mut p);
    let start = number(&mut p)?;
    spaces(&mut p);
    if !sign(&mut p, b'-') { return None }
    spaces(&mut p);
    let end = number(&mut p)? + 1;
    spaces(&mut p);
    if !sign(&mut p, b'/') { return None }
    spaces(&mut p);
    let complete = if sign(&mut p, b'*') { None } else { Some(number(&mut p)?) };
    spaces(&mut p);
    p.is_empty().then_some((start, end, complete))
}

fn slice_checked(level: &Level, r: &Request, resp: &Response, (start, etag): (u64, Option<&str>)) -> Result<(u64, u64), ()> {
    let fail = |msg: String| { error_log(level, r, &msg); Err(()) };
    if resp.status != 206 { return fail(format!("unexpected status code {} in slice response", resp.status)) }
    let sent = |name: &str| resp.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.as_str());
    if etag.is_some_and(|e| sent("etag") != Some(e)) { return fail("etag mismatch in slice response".into()) }
    let Some((from, end, complete)) = sent("content-range").and_then(content_range) else { return fail("invalid range in slice response".into()) };
    let Some(complete) = complete else { return fail("no complete length in slice response".into()) };
    if from != start || end != (start + level.slice).min(complete) { return fail(format!("unexpected range in slice response: {from}-{end}")) }
    if resp.cut.is_some() { return Err(()) }
    Ok((end, complete))
}

async fn sliced(level: &Level, r: &Request, prefix: &str) -> Response {
    let size = level.slice;
    let start = size * (slice_start(r) / size);
    let mut first = slice_at(level, r, prefix, start).await;
    if first.status != 206 { return first }
    let etag = first.headers.iter().find(|h| h.0.eq_ignore_ascii_case("etag")).map(|h| h.1.to_string());
    let Ok((mut next, complete)) = slice_checked(level, r, &first, (start, None)) else { return special(444) };
    first.headers.retain(|h| !h.0.eq_ignore_ascii_case("content-range") && !h.0.eq_ignore_ascii_case("accept-ranges"));
    (first.status, first.status_line, first.told, first.ranges, first.single_range) = (200, None, None, true, true);
    not_modified(r, level, &mut first);
    if first.status != 200 { return first }
    let probe = Response { status: 200, headers: first.headers.clone(), told: Some(Some(complete as usize)), ranges: true, single_range: true, ..Response::default() };
    let wanted = match ranges_asked(r, &probe) {
        Some((_, Ok(Some(ranges)))) if ranges.len() == 1 && level.max_ranges.is_none_or(|m| m > 0) => Some(ranges[0]),
        Some((_, Err(()))) => return first,
        _ => None,
    };
    let got = first.cached.take().map_or_else(|| std::mem::take(&mut first.body), |c| c.to_vec());
    if r.method == "HEAD" {
        first.body = got;
        return first
    }
    let end = wanted.map_or(complete, |w| w.1);
    let mut at = start;
    if let Some((from, _)) = wanted.filter(|w| next + size <= w.0) { (next, at) = (size * (from / size), size * (from / size)); }
    let window = wanted.unwrap_or((at, end));
    first.body = if at == start { windowed(got, start, window) } else { Vec::new() };
    if let Some((from, to)) = wanted {
        first.headers.push(("Content-Range".into(), format!("bytes {from}-{}/{complete}", to - 1).into()));
        (first.status, first.ranges) = (206, false);
    }
    if next < end {
        first.told = Some(Some((window.1 - window.0) as usize));
        first.slices = Some(Box::new(Slices { prefix: prefix.to_string(), next, end, window, etag, coders: Vec::new() }));
    }
    first
}

fn through(coders: &mut [Coder], mut piece: Vec<u8>, last: bool) -> Vec<u8> {
    for c in coders {
        let mut out = Vec::new();
        loop {
            let all = c.code(&piece, false, false).unwrap_or(true);
            if all && last { let _ = c.end(); }
            out.extend_from_slice(c.ready());
            c.written();
            if all { break }
        }
        piece = out;
    }
    piece
}

fn slice_coded(body: &mut Vec<u8>, s: &mut Slices, coder: Coder) {
    s.coders.push(coder);
    let n = s.coders.len() - 1;
    *body = through(&mut s.coders[n..], std::mem::take(body), false);
}

fn windowed(mut got: Vec<u8>, at: u64, (lo, hi): (u64, u64)) -> Vec<u8> {
    let len = got.len() as u64;
    let (from, to) = (lo.saturating_sub(at).min(len) as usize, hi.saturating_sub(at).min(len) as usize);
    got.truncate(to.max(from));
    got.drain(..from);
    got
}

fn slice_of(r: &Request) -> Request {
    let mut sub = subrequest_of(r, &r.uri, &r.target);
    sub.method.clone_from(&r.method);
    (sub.length, sub.body, sub.body_file) = (r.length, r.body.clone(), r.body_file.clone());
    if let Some(shared) = Rc::get_mut(&mut sub.shared) {
        (shared.unparsed, shared.realip, shared.rewritten) = (r.shared.unparsed.clone(), r.shared.realip.clone(), r.shared.rewritten.clone());
        (shared.vars, shared.geo) = (r.shared.vars.clone(), r.shared.geo.clone());
        shared.tables.set(r.shared.tables.get().as_ref());
        shared.referers.set(r.shared.referers.get().as_ref());
        shared.browser.set(r.shared.browser.get().as_ref());
        shared.secure_link.set(r.shared.secure_link.get().as_ref());
        shared.userid.set(r.shared.userid.get().as_ref());
    }
    sub
}

async fn next_slice(level: &Level, r: &Request, s: &mut Slices) -> Result<Vec<u8>, ()> {
    let sub = slice_of(r);
    let at = s.next;
    let mut resp = slice_at(level, &sub, &s.prefix, at).await;
    (s.next, _) = slice_checked(level, r, &resp, (at, s.etag.as_deref()))?;
    let got = resp.cached.take().map_or_else(|| std::mem::take(&mut resp.body), |c| c.to_vec());
    let piece = windowed(got, at, s.window);
    if piece.len() as u64 == s.next.min(s.window.1).saturating_sub(at.max(s.window.0)) { Ok(piece) } else { Err(()) }
}

async fn drain_slices(level: &Level, r: &Request, resp: &mut Response) {
    let Some(mut s) = resp.slices.take() else { return };
    while s.next < s.end && next_slice(level, r, &mut s).await.is_ok() {}
}

async fn held_slices(level: &Level, r: &Request, resp: &mut Response, held: u64) {
    let Some(mut s) = resp.slices.take() else { return };
    while s.next < s.end && (resp.body.len() as u64) < held {
        match next_slice(level, r, &mut s).await {
            Ok(piece) => resp.body.extend_from_slice(&piece),
            Err(()) => { *resp = special(444); return }
        }
    }
    if s.next < s.end { resp.slices = Some(s) } else { resp.told = None }
}

async fn sent_slices(stream: &mut Stream, mut s: Box<Slices>, chunked: bool, pace: &mut Pace, (level, r): (&Level, &Request), (written, cut): (&mut bool, &mut bool)) -> (usize, usize) {
    let (mut bytes, mut data) = (0, 0);
    while s.next < s.end && *written {
        let Ok(piece) = next_slice(level, r, &mut s).await else { *cut = true; break };
        let piece = through(&mut s.coders, piece, s.next >= s.end);
        if piece.is_empty() { continue }
        let (mut size, mut tail) = (Vec::new(), Vec::new());
        in_chunk(chunked, piece.len(), &mut size, &mut tail);
        *written = send_watched(stream, &[&size, &piece, &tail], pace, send_timeout(level)).await;
        (bytes, data) = (bytes + size.len() + piece.len() + tail.len(), data + piece.len());
    }
    (bytes, data)
}

fn grpc_level(level: &Level) -> Cow<'_, Level> {
    match &level.passed {
        Some(passed) => Cow::Borrowed(&passed.0),
        None => passed_level(level).map_or(Cow::Borrowed(level), Cow::Owned),
    }
}

fn own_level(level: &Level) -> Result<&Level, Box<Level>> {
    if !level.grpc && !level.scgi && !level.uwsgi { return Ok(level) }
    match grpc_level(level) {
        Cow::Borrowed(level) => Ok(level),
        Cow::Owned(own) => Err(Box::new(own)),
    }
}

fn te_trailers(level: &Level, r: &Request) -> bool {
    level.grpc && !level.scgi && !level.uwsgi
        && header(r, "te").is_some_and(|te| te.split(',').any(|t| t.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("trailers")))
        && !level.proxy_set_header.iter().any(|h| h.0.eq_ignore_ascii_case("te"))
}

pub(crate) fn passed_level(level: &Level) -> Option<Level> {
    if level.scgi {
        return Some(Level {
            proxy_h2: false, proxy_http_11: false, proxy_set_header: Vec::new(), proxy_method: None, proxy_set_body: None, proxy_redirect: None,
            proxy_pass_request_headers: level.scgi_pass_request_headers, proxy_pass_request_body: level.scgi_pass_request_body, proxy_store: level.scgi_store.clone(), proxy_store_access: level.scgi_store_access,
            proxy_hide_header: level.scgi_hide_header.clone(), proxy_pass_header: level.scgi_pass_header.clone(), proxy_ignore_headers: level.scgi_ignore_headers.clone(), proxy_intercept_errors: level.scgi_intercept_errors,
            proxy_force_ranges: level.scgi_force_ranges, proxy_ignore_client_abort: level.scgi_ignore_client_abort,
            proxy_cache: level.scgi_cache.clone(), proxy_cache_key: level.scgi_cache_key.clone(), proxy_cache_valid: level.scgi_cache_valid.clone(), proxy_buffering: level.scgi_buffering,
            proxy_cache_bypass: level.scgi_cache_bypass.clone(), proxy_no_cache: level.scgi_no_cache.clone(), proxy_cache_post: level.scgi_cache_post, proxy_cache_min_uses: level.scgi_cache_min_uses, proxy_cache_revalidate: level.scgi_cache_revalidate,
            proxy_cache_use_stale: level.scgi_cache_use_stale.clone(), proxy_cache_background_update: level.scgi_cache_background_update, proxy_cache_lock: level.scgi_cache_lock,
            proxy_cache_lock_timeout: level.scgi_cache_lock_timeout, proxy_cache_lock_age: level.scgi_cache_lock_age, proxy_cache_max_range_offset: level.scgi_cache_max_range_offset,
            proxy_bind: level.scgi_bind.clone(), proxy_socket_keepalive: level.scgi_socket_keepalive, proxy_connect_timeout: level.scgi_timeouts[0], proxy_read_timeout: level.scgi_timeouts[1], proxy_send_timeout: level.scgi_timeouts[2],
            proxy_next_upstream: level.scgi_next_upstream.0.clone(), proxy_next_upstream_tries: level.scgi_next_upstream.1, proxy_next_upstream_timeout: level.scgi_next_upstream.2,
            proxy_buffer_size: level.scgi_buffer_size, proxy_buffers: level.scgi_buffers, proxy_busy_buffers_size: level.scgi_busy_buffers_size, proxy_temp_file_write_size: level.scgi_temp_file_write_size,
            proxy_max_temp_file_size: level.scgi_max_temp_file_size, proxy_temp_path: level.scgi_temp_path.clone(), proxy_temp_levels: level.scgi_temp_levels.clone(), proxy_limit_rate: level.scgi_limit_rate.clone(),
            passed: None, ..level.clone()
        })
    }
    if level.uwsgi {
        return Some(Level {
            proxy_h2: false, proxy_http_11: false, proxy_set_header: Vec::new(), proxy_method: None, proxy_set_body: None, proxy_redirect: None,
            proxy_cache: level.uwsgi_cache.clone(), proxy_cache_key: level.uwsgi_cache_key.clone(), proxy_cache_valid: level.uwsgi_cache_valid.clone(),
            proxy_cache_bypass: level.uwsgi_cache_bypass.clone(), proxy_no_cache: level.uwsgi_no_cache.clone(), proxy_cache_post: level.uwsgi_cache_post, proxy_cache_min_uses: level.uwsgi_cache_min_uses, proxy_cache_revalidate: level.uwsgi_cache_revalidate,
            proxy_cache_use_stale: level.uwsgi_cache_use_stale.clone(), proxy_cache_background_update: level.uwsgi_cache_background_update, proxy_cache_lock: level.uwsgi_cache_lock,
            proxy_cache_lock_timeout: level.uwsgi_cache_lock_timeout, proxy_cache_lock_age: level.uwsgi_cache_lock_age, proxy_cache_max_range_offset: level.uwsgi_cache_max_range_offset,
            proxy_hide_header: level.uwsgi_hide_header.clone(), proxy_pass_header: level.uwsgi_pass_header.clone(), proxy_ignore_headers: level.uwsgi_ignore_headers.clone(), proxy_intercept_errors: level.uwsgi_intercept_errors,
            proxy_force_ranges: level.uwsgi_force_ranges, proxy_ignore_client_abort: level.uwsgi_ignore_client_abort,
            proxy_bind: level.uwsgi_bind.clone(), proxy_socket_keepalive: level.uwsgi_socket_keepalive, proxy_connect_timeout: level.uwsgi_timeouts[0], proxy_read_timeout: level.uwsgi_timeouts[1], proxy_send_timeout: level.uwsgi_timeouts[2],
            proxy_next_upstream: level.uwsgi_next_upstream.0.clone(), proxy_next_upstream_tries: level.uwsgi_next_upstream.1, proxy_next_upstream_timeout: level.uwsgi_next_upstream.2,
            proxy_pass_request_headers: level.uwsgi_pass_request_headers, proxy_pass_request_body: level.uwsgi_pass_request_body, proxy_ssl: level.uwsgi_ssl.clone(), proxy_store: level.uwsgi_store.clone(), proxy_store_access: level.uwsgi_store_access,
            proxy_buffering: level.uwsgi_buffering, proxy_request_buffering: level.uwsgi_request_buffering,
            proxy_buffer_size: level.uwsgi_buffer_size, proxy_buffers: level.uwsgi_buffers, proxy_busy_buffers_size: level.uwsgi_busy_buffers_size, proxy_temp_file_write_size: level.uwsgi_temp_file_write_size,
            proxy_max_temp_file_size: level.uwsgi_max_temp_file_size, proxy_temp_path: level.uwsgi_temp_path.clone(), proxy_temp_levels: level.uwsgi_temp_levels.clone(), proxy_limit_rate: level.uwsgi_limit_rate.clone(),
            passed: None, ..level.clone()
        })
    }
    if !level.grpc { return None }
    let [connect, read, send] = level.grpc_timeouts;
    Some(Level {
        proxy_h2: true, proxy_http_11: true, proxy_set_header: level.grpc_set_header.clone(), proxy_buffer_size: level.grpc_buffer_size, proxy_buffering: false, proxy_request_buffering: false,
        proxy_pass_trailers: true, proxy_connect_timeout: connect, proxy_read_timeout: read, proxy_send_timeout: send, proxy_cache: None, proxy_method: None, proxy_set_body: None,
        proxy_pass_request_headers: true, proxy_pass_request_body: true, proxy_redirect: None, proxy_hide_header: level.grpc_hide_header.clone(), proxy_pass_header: level.grpc_pass_header.clone(), proxy_intercept_errors: level.grpc_intercept_errors,
        proxy_ignore_headers: level.grpc_ignore_headers.clone(), proxy_bind: level.grpc_bind.clone(), proxy_socket_keepalive: level.grpc_socket_keepalive,
        proxy_ssl: level.grpc_ssl.clone(), proxy_next_upstream: level.grpc_next_upstream.0.clone(), proxy_next_upstream_tries: level.grpc_next_upstream.1, proxy_next_upstream_timeout: level.grpc_next_upstream.2, proxy_store: None, proxy_limit_rate: Default::default(), proxy_force_ranges: false,
        passed: None, ..level.clone()
    })
}

fn stub_status(r: &Request) -> Response {
    if r.method != "GET" && r.method != "HEAD" { return special(405) }
    Response { status: 200, ctype: Some("text/plain".into()), body: crate::shm::status_page().into_bytes(), ..Response::default() }
}

const GIF: [u8; 43] = *b"GIF89a\x01\x00\x01\x00\x80\x01\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x01\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02L\x01\x00;";

fn empty_gif(r: &Request) -> Response {
    if r.method != "GET" && r.method != "HEAD" { return special(405) }
    let headers = vec![("Last-Modified".to_string(), expires::http_date(23_349_600))];
    Response { status: 200, ctype: Some("image/gif".into()), headers: headers.into_iter().map(field).collect(), body: GIF.to_vec(), ..Response::default() }
}

async fn send_within<W: AsyncWrite + Unpin>(to: &mut W, mut data: &[u8], wait: Duration, sent: &Cell<u64>) -> std::io::Result<()> {
    while !data.is_empty() {
        let n = within(Some(wait), tokio::io::AsyncWriteExt::write(to, data)).await.ok_or(std::io::ErrorKind::TimedOut)??;
        if n == 0 { return Err(std::io::ErrorKind::WriteZero.into()) }
        sent.set(sent.get() + n as u64);
        data = &data[n..];
    }
    Ok(())
}

#[derive(Debug)]
enum Unsent { Client(u16), Server(std::io::Error), File(crate::spool::Cut) }

fn broken_body(r: &Request, status: u16) -> Response {
    match status {
        408 => { r.shared.timedout.set(true); Response { status, ..Response::default() } }
        LEFT => Response { status, logged: Some(400), ..Response::default() },
        _ => special(status),
    }
}

fn stdin_piece(file: &std::fs::File, (at, len): (u64, u64), ends: bool, out: &mut Vec<u8>) -> Result<u64, crate::spool::Cut> {
    const PIECE: u64 = 32768;
    let mut piece = vec![0u8; PIECE.min(len - at) as usize];
    let to = at + piece.len() as u64;
    let read = crate::spool::read_piece(file, &mut piece, at, (at, to));
    crate::fastcgi::stdin(&piece, ends && to == len, out);
    read.map(|()| to)
}

async fn send_stdin_file<W: AsyncWrite + Unpin>(file: &std::fs::File, (mut at, len): (u64, u64), ends: bool, to: &mut W, (send, count, reads): (Duration, &Cell<u64>, crate::spool::Reads)) -> Result<(), Unsent> {
    let mut out = Vec::new();
    while at < len {
        out.clear();
        let read = stdin_piece(file, (at, len), ends, &mut out);
        if let Err(cut) = &read { out.truncate(8 + cut.goes(reads)); }
        send_within(to, &out, send, count).await.map_err(Unsent::Server)?;
        at = read.map_err(Unsent::File)?;
    }
    Ok(())
}

async fn stream_stdin<W: AsyncWrite + Unpin>(u: &mut Unread, client: &mut Stream, to: &mut W, max: u64, (send, count): (Duration, &Cell<u64>)) -> Result<(), Unsent> {
    let (mut buf, wait) = (vec![0u8; 16384], u.wait);
    if u.chunked.is_some() {
        loop {
            let Some(c) = &mut u.chunked else { return Ok(()) };
            let (data, ended) = match c.decode(max) { Ok(got) => got, Err(status) => return Err(Unsent::Client(u.fail(status))) };
            let mut out = Vec::new();
            crate::fastcgi::stdin(&data, ended, &mut out);
            send_within(to, &out, send, count).await.map_err(Unsent::Server)?;
            if ended { u.rest = std::mem::take(&mut c.tail); u.chunked = None; return Ok(()) }
            let got = match u.came(within(wait, client.read(&mut buf)).await) { Ok(got) => got, Err(status) => return Err(Unsent::Client(status)) };
            let Some(c) = &mut u.chunked else { return Ok(()) };
            c.tail.extend_from_slice(&buf[..got]);
        }
    }
    let (streamed, mut out) = (matches!(client, Stream::Pipe(_)), Vec::new());
    while u.left > 0 || streamed {
        let waiting = u.left == 0 && !out.is_empty();
        let got = tokio::select! {
            biased;
            got = within(wait, client.read(&mut buf[..u.left.clamp(1, 16384) as usize])) => if u.left == 0 && matches!(got, Some(Ok(0))) { 0 } else { u.came(got).map_err(Unsent::Client)? },
            () = std::future::ready(()), if waiting => { send_within(to, &std::mem::take(&mut out), send, count).await.map_err(Unsent::Server)?; continue }
        };
        if got == 0 && u.left == 0 { break }
        if u.left == 0 { return Err(Unsent::Client(u.fail(400))) }
        u.left -= got as u64;
        crate::fastcgi::stdin(&buf[..got], u.left == 0 && !streamed, &mut out);
        if u.left > 0 || !streamed { send_within(to, &std::mem::take(&mut out), send, count).await.map_err(Unsent::Server)? }
    }
    crate::fastcgi::stdin(&[], streamed, &mut out);
    send_within(to, &out, send, count).await.map_err(Unsent::Server)
}

async fn fastcgi(f: &Proxy, level: &Level, r: &Request, client: Option<&mut Stream>) -> Response {
    let get = matches!(r.method.as_str(), "GET" | "HEAD") || r.method == "POST" && level.fastcgi_cache_post;
    let Ok(zone) = cache_zone(level.fastcgi_cache.as_ref().filter(|_| get), level, r) else { return special(500) };
    let main = zone.and(level.fastcgi_cache_key.as_ref()).map_or_else(String::new, |k| k.render(r, &Sent::default()));
    let bypass = zone.is_some() && any_set(&level.fastcgi_cache_bypass, r, &Sent::default());
    let (key, found, looked) = cache_look(zone.filter(|_| !bypass), &main, r);
    let noted = |status| { if zone.is_some() { *r.shared.cache_status.borrow_mut() = Some(status); } };
    let mut stale = match found { Some(e) if e.fresh() => { noted("HIT"); return fastcgi_hit(e) } found => found };
    let updating = |e: &crate::cache::Entry| e.updating() || level.fastcgi_cache_use_stale.iter().any(|c| c == "updating");
    let refresh = zone.filter(|_| stale.is_some() && !r.shared.updater).map(|z| z.refresh(&key));
    if let Some(e) = stale.take_if(|e| matches!(refresh, Some(None)) && updating(e)) { noted("UPDATING"); return fastcgi_hit(e) }
    if let Some(e) = stale.take_if(|e| level.fastcgi_cache_background_update && !r.shared.updater && updating(e)) {
        noted("STALE");
        let (f, tag, level, mut update) = (f.clone(), level as *const Level as usize, level.clone(), updater(r));
        if let Some(shared) = Rc::get_mut(&mut update.shared) { shared.updated = Some(tag); }
        let refreshed = refresh.flatten().map(crate::cache::Refresh::keep);
        *r.shared.background.borrow_mut() = Some(crate::clock::spawn_local(async move {
            Box::pin(fastcgi(&f, &level, &update, None)).await;
            drop(refreshed);
        }));
        return fastcgi_hit(e);
    }
    noted(if bypass { "BYPASS" } else if stale.is_some() { "EXPIRED" } else { "MISS" });
    let uses = zone.filter(|_| !bypass).map_or(0, |z| z.used(&looked));
    let locked = match zone.filter(|_| level.fastcgi_cache_lock && !bypass && stale.is_none()) {
        Some(z) => Some(Box::pin(z.lock(&key, level.fastcgi_cache_lock_timeout, level.fastcgi_cache_lock_age)).await),
        None => None,
    };
    if let Some(e) = zone.filter(|_| locked.is_some()).and_then(|z| z.get_open(&key)) { noted("HIT"); return fastcgi_hit(e) }
    let scarce = zone.is_some() && !bypass && uses < level.fastcgi_cache_min_uses;
    let far = zone.is_some() && !bypass && !scarce && !range_cacheable(r, level.fastcgi_cache_max_range_offset);
    let revalidate = stale.as_ref().filter(|_| level.fastcgi_cache_revalidate && !scarce && !far);
    let stored = zone.filter(|_| !scarce && !far && !matches!(locked, Some(None)));
    let failed = Cell::new(Cause::Named("error"));
    let mut resp = Box::pin(fastcgi_fetch(f, level, r, client, (zone, (&main, (!bypass).then_some(&*key)), stored, revalidate), &failed)).await;
    if let Some(store) = resp.rest.as_mut().and_then(|rest| rest.store.as_mut()) {
        store.lock = locked.flatten();
        store.refreshed = refresh.flatten().map(crate::cache::Refresh::keep);
    }
    let failed = if resp.generated { failed.get() } else { Cause::Answered(resp.status) };
    stale = stale.filter(|e| failed.among(&level.fastcgi_cache_use_stale) || resp.generated && e.erring());
    if (stale.is_some() || r.shared.updater) && resp.rest.as_ref().is_some_and(|rest| rest.store.is_some()) { resp = Box::pin(discarded(resp, (level, r))).await; }
    if let Some(e) = stale {
        noted("STALE");
        return Response { upstream_addr: resp.upstream_addr, upstream_status: resp.upstream_status, upstream_time: resp.upstream_time, upstream_bytes: resp.upstream_bytes, ..fastcgi_hit(e) }
    }
    resp
}

fn fastcgi_hidden(level: &Level, name: &str) -> bool {
    const HIDDEN: &[&str] = &["status", "x-accel-expires", "x-accel-redirect", "x-accel-limit-rate", "x-accel-buffering", "x-accel-charset"];
    let is = |h: &String| h.eq_ignore_ascii_case(name);
    (HIDDEN.iter().any(|h| h.eq_ignore_ascii_case(name)) || level.fastcgi_hide_header.iter().any(is)) && !level.fastcgi_pass_header.iter().any(is)
}

fn fastcgi_store(level: &Level, r: &Request, prefix: &str, resp: &mut Response) {
    let Some(to) = level.fastcgi_store.as_ref().filter(|_| level.fastcgi_cache.is_none() && r.method == "GET" && resp.status == 200 && resp.internal.is_none() && !resp.unbuffered && !resp.generated && !resp.from_cache) else { return };
    let path = to.as_ref().map_or_else(|| file_path(level, r, prefix), |t| os_path(&t.render(r, &Sent::default())));
    let mtime = resp.upstream.iter().find(|h| h.0.eq_ignore_ascii_case("last-modified")).and_then(|h| expires::http_time(&h.1));
    let store = Store { log: (level.error_log.clone(), r.shared.number, About(r, "", None).to_string()), ..Store::file(StoreFile { path, temp: (level.fastcgi_temp_path.clone(), level.fastcgi_temp_levels.clone()), access: level.fastcgi_store_access, mtime }) };
    if let Some(rest) = resp.rest.as_mut() { rest.store = Some(Box::new(store)); } else if resp.cut.is_none() { store.put_body(&resp.body); }
}

fn fastcgi_length(headers: &crate::vars::Lines) -> Option<usize> {
    headers.iter().rev().find(|h| h.0.eq_ignore_ascii_case("content-length")).and_then(|h| h.1.trim().parse().ok())
}

fn fastcgi_hit(mut e: crate::cache::Found) -> Response {
    let told = [204, 304].contains(&e.status).then(|| fastcgi_length(&e.upstream));
    let (cached, file) = if told.is_some() { (None, None) } else { from_cache(&mut e) };
    Response { status: e.status, ctype: e.ctype.clone().map(Into::into), headers: e.headers.iter().cloned().map(field).collect(), cached, file, told, from_cache: true, upstream: e.upstream.clone(), fastcgi: true, ..Response::default() }
}

struct Seen { addrs: String, statuses: String, last: usize, times: Vec<[Option<u128>; 3]>, bytes: Vec<[u64; 3]>, start: Instant }

impl Seen {
    fn new() -> Seen {
        let (addrs, statuses, times, bytes) = no_tries();
        Seen { addrs, statuses, last: 0, times, bytes, start: crate::clock::tick_instant() }
    }

    fn begin(&mut self, addr: &str) {
        self.start = crate::clock::tick_instant();
        listed(&mut self.addrs, addr);
        listed(&mut self.statuses, "-");
        self.last = self.statuses.len() - 1;
        self.times.push([None; 3]);
        self.bytes.push([0; 3]);
    }

    fn mark(&mut self, which: usize) {
        let since = crate::clock::since(self.start).as_millis();
        if let Some(t) = self.times.last_mut() { t[which] = Some(since); }
    }

    fn head_at(&mut self, at: Option<Instant>) {
        let since = at.map_or_else(|| crate::clock::since(self.start), |at| at.saturating_duration_since(self.start)).as_millis();
        if let Some(t) = self.times.last_mut() { t[1] = Some(since); }
    }

    fn end(&mut self, status: Option<u16>) {
        self.mark(2);
        if let Some(status) = status.filter(|_| !self.times.is_empty()) {
            self.statuses.truncate(self.last);
            self.statuses.push_str(decimal(&mut [0; 20], status.into()));
        }
    }

    fn count(&mut self, bytes: [u64; 3]) {
        if let Some(b) = self.bytes.last_mut() { *b = bytes; }
    }

    fn on(&mut self, resp: Response) -> Response {
        if self.times.is_empty() { return resp }
        use std::mem::take;
        Response { upstream_addr: Some(take(&mut self.addrs)), upstream_status: Some(take(&mut self.statuses)), upstream_time: Some(take(&mut self.times)), upstream_bytes: Some(take(&mut self.bytes)), ..resp }
    }
}

fn pass_states(resp: &mut Response, to: &mut Request) {
    if resp.upstream_addr.is_none() { return }
    let now = Sent { upstream_addr: resp.upstream_addr.take(), upstream_status: resp.upstream_status.take(), upstream_time: resp.upstream_time.take(), upstream_bytes: resp.upstream_bytes.take(), ..Sent::default() };
    to.keep_states(&now);
}

#[derive(Clone, Copy)]
enum Cause { Named(&'static str), Answered(u16) }

impl Cause {
    fn among(self, list: &[String]) -> bool {
        match self {
            Cause::Named(name) => list.iter().any(|c| c == name),
            Cause::Answered(status) => list.iter().any(|c| c.strip_prefix("http_") == Some(decimal(&mut [0; 20], status.into()))),
        }
    }
}

fn fastcgi_fields(lines: &crate::vars::Lines) -> Vec<Field> {
    let kept = |name: &str| !["status", "content-type", "content-length", "transfer-encoding", "connection", "keep-alive"].iter().any(|n| name.eq_ignore_ascii_case(n));
    let (mut shared, mut fields) = (None, Vec::new());
    for (i, _) in lines.iter().enumerate().filter(|(_, h)| kept(h.0)) {
        let shared = shared.get_or_insert_with(|| {
            fields.reserve(lines.len() - i);
            Rc::new(lines.clone())
        });
        fields.push(Text::line(shared, i));
    }
    fields
}

fn came_with(at: usize, opening: Option<(usize, usize)>, parts: &[(usize, usize)]) -> usize {
    parts.iter().rev().chain(&opening).find(|p| p.0 < at).map_or(0, |p| p.1 + at - p.0)
}

type FastcgiCache<'a> = (Option<&'a Arc<crate::cache::Zone>>, (&'a str, Option<&'a str>), Option<&'a Arc<crate::cache::Zone>>, Option<&'a crate::cache::Found>);

async fn fastcgi_fetch(f: &Proxy, level: &Level, r: &Request, mut client: Option<&mut Stream>, (zone, key, stored, revalidate): FastcgiCache<'_>, failed: &Cell<Cause>) -> Response {
    let fail = |cause: &'static str| failed.set(Cause::Named(cause));
    body_read(r);
    let path = r.body_file.as_ref().filter(|_| level.fastcgi_pass_request_body);
    let reads = file_reads(level, false);
    let unreadable = |e: std::io::Error| {
        log_at(level, r, "crit", &format!("fstat() \"{}\" failed {}", path.map(|p| p.as_ref().display().to_string()).unwrap_or_default(), os_error(&e)), "");
        special(500)
    };
    let short = |cut: &crate::spool::Cut, url: &str| {
        let (severity, why) = cut.reason(path.map_or(std::path::Path::new(""), AsRef::as_ref), reads);
        log_at(level, r, severity, &format!("{why} while {SENDING}"), url);
    };
    let file = match path.map(crate::vars::BodyFile::opened).transpose() { Ok(file) => file, Err(e) => return unreadable(e) };
    let body = if level.fastcgi_pass_request_body && file.is_none() { &r.body[..] } else { &[] };
    let mut unread = Lent::from(&r.shared.unread);
    let streams = level.fastcgi_pass_request_body && unread.as_ref().is_some_and(|u| !u.broken());
    let params = crate::params::Params { set: &level.fastcgi_param, headers: level.fastcgi_pass_request_headers, cached: level.fastcgi_cache.is_some(), conditions: revalidate.map(|e| e.conditions()).unwrap_or_default() };
    let mut req = ASKED.with_borrow_mut(Vec::pop).unwrap_or_default();
    params.fastcgi(&mut req, r, &Sent::default(), level.fastcgi_keep_conn, body.len());
    let rest = match &file {
        Some((len, file)) => match stdin_piece(file, (0, *len), !streams, &mut req) { Ok(at) => Some((file, (at, *len))).filter(|_| at < *len), Err(cut) => { short(&cut, ""); return special(502) } },
        None => { crate::fastcgi::stdin(body, !streams, &mut req); None }
    };
    let tag = r.shared.updated.unwrap_or(level as *const Level as usize);
    let (host, up) = match &f.url {
        None => (Cow::Borrowed(f.host.as_str()), f.upstream.renewed()),
        Some(_) => match Box::pin(async { let (host, uri, _) = upstream_uri(f.into(), r, "").map_err(|_| 500u16)?; resolved(&host, uri, f, level).await }).await { Ok(t) => (Cow::Owned(t.0), Some(t.2)), Err(status) => return special(status) },
    };
    let up = up.as_ref().unwrap_or(&f.upstream);
    let bind = level.fastcgi_bind.as_ref().map(|(a, t)| (a.render(r, &Sent::default()), *t)).filter(|(a, _)| !a.is_empty());
    let Some(bind) = bind.map(|(a, t)| crate::conf::local_addr(&a).map(|a| (a, t))).map_or(Some(None), |b| b.map(Some)) else { return special(500) };
    let limit = level.fastcgi_next_upstream_tries;
    let (mut few, mut many) = ([false; 16], Vec::new());
    let tried = match few.get_mut(..up.peers.len()) {
        Some(tried) => tried,
        None => { many.resize(up.peers.len(), false); &mut many[..] }
    };
    let (mut tries, mut timed, mut seen, first) = (if limit > 0 { up.tries().min(limit) } else { up.tries() }, false, Seen::new(), crate::clock::tick_instant());
    if let Some(e) = up.missing_points() { log_at(level, r, "emerg", &e, ""); return special(500) }
    let mut hashed = up.hashed(r.peer.get().ip(), &r.headers, |k| k.render(r, &Sent::default()));
    let gave = |status: u16, seen: &mut Seen| seen.on(special(status));
    let listed = |cond: &str| level.fastcgi_next_upstream.iter().any(|c| c == cond);
    let within = || level.fastcgi_next_upstream_timeout.is_zero() || crate::clock::since(first) < level.fastcgi_next_upstream_timeout;
    let next = |cond: &str, sent: bool| listed(cond) && within() && !(sent && (streams || matches!(r.method.as_str(), "POST" | "LOCK" | "PATCH") && !listed("non_idempotent")));
    let ignored = |name: &str| level.fastcgi_ignore_headers.iter().any(|i| i == name);
    let unbuffered = |head: &crate::vars::Lines| head.iter().rev().filter(|_| !ignored("x-accel-buffering")).find(|h| h.0.eq_ignore_ascii_case("x-accel-buffering")).and_then(|h| match h.1.to_ascii_lowercase().as_str() { "yes" => Some(false), "no" => Some(true), _ => None }).unwrap_or(!level.fastcgi_buffering);
    let rate = if level.fastcgi_limit_rate.0.is_empty() { 0 } else { crate::conf::size(&level.fastcgi_limit_rate.render(r, &Sent::default())).unwrap_or(0) };
    let watch = !level.fastcgi_ignore_client_abort && stored.is_none();
    let (mut feeding, watching) = if streams { (client.as_deref_mut(), None) } else { (None, client.as_deref().filter(|_| watch)) };
    let mut stalled;
    let mut torn;
    let mut broken = None;
    let refuses = |(headers, _, status): &(crate::vars::Lines, usize, u16), seen: &Seen| !level.fastcgi_no_cache.is_empty() && {
        let statuses = format!("{}{status}", &seen.statuses[..seen.last]);
        any_set(&level.fastcgi_no_cache, r, &Sent { status: *status, upstream: headers.clone(), upstream_addr: Some(seen.addrs.clone()), upstream_status: Some(statuses), ..Sent::default() })
    };
    let redirects = |head: &crate::vars::Lines| !ignored("x-accel-redirect") && head.iter().any(|h| h.0.eq_ignore_ascii_case("x-accel-redirect"));
    let mut refused;
    let url_of = |i: usize| format!("fastcgi://{}", up.peers[i].addr.with_uri(""));
    let (mut out, headers, (at, status), i, streamed, invalid) = loop {
        let Some(i) = up.choose(tried, &mut hashed).filter(|_| tries > 0) else {
            if tries > 0 || !tried.contains(&true) {
                log_at(level, r, "error", "no live upstreams while connecting to upstream", &format!("fastcgi://{}", if up.name.is_empty() { host.as_ref() } else { &up.name }));
                if !up.name.is_empty() { seen.begin(&up.name); seen.end(Some(502)); }
            }
            let late = timed && tries == 0;
            if late { fail("timeout") }
            return gave(if late { 504 } else { 502 }, &mut seen)
        };
        let (url, _held) = (|| url_of(i), up.held(i));
        seen.begin(up.addr_text(i));
        tries -= 1;
        let disabled = |failed| if up.done(i, failed) { log_at(level, r, "warn", &format!("upstream server temporarily disabled while {READING_HEAD}"), &url()) };
        let taken = up.take_for(&up.peers[i].addr, tag, false).filter(|_| level.fastcgi_keep_conn);
        let kept = taken.is_some();
        let socket = bind.filter(|_| taken.is_none()).and_then(|b| if let Addr::Inet(a) = &up.peers[i].addr { Some(bound(a, b)) } else { None });
        if socket.as_ref().is_some_and(Option::is_none) { return gave(500, &mut seen) }
        let mut s = match taken { Some(c) => c, None => match Box::pin(connect_within(&up.peers[i].addr, socket.flatten(), level, level.fastcgi_connect_timeout)).await {
            Ok(s) => { if level.fastcgi_socket_keepalive { let _ = socket2::SockRef::from(&s).set_keepalive(true); } let mut conn = Conn::new(Stream::Tcp(s), Instant::now()); conn.nodelay = matches!(up.peers[i].addr, Addr::Unix(_)); conn }
            Err(e) => {
                let late = matches!(e, NoAnswer::TimedOut(_));
                match e { NoAnswer::Unconnected(severity, m) => log_at(level, r, severity, &m, &url()), _ => log_at(level, r, "error", &format!("{TIMED_OUT} while {CONNECTING}"), &format!("fastcgi://{}", up.peers[i].addr)) }
                disabled(true);
                let cause = if late { "timeout" } else { "error" };
                timed = late;
                seen.end(Some(if late { 504 } else { 502 }));
                fail(cause);
                if next(cause, false) { continue }
                return gave(if late { 504 } else { 502 }, &mut seen)
            }
        } };
        if (streams || rest.is_some()) && level.tcp_nodelay { s.set_nodelay(); }
        let (mut buf, mut out, mut caught, mut headed, mut big, mut late) = (Vec::new(), Vec::new(), false, false, false, false);
        seen.mark(0);
        let (mut received, mut emptied, mut body_from, wrote) = (0usize, 0usize, None, Cell::new(0));
        let (mut drained, mut opening, mut parts, mut headed_at, mut invalid, mut parsed) = (0, None, Vec::new(), None, None, None);
        let (mut whole, mut lost, mut owed, mut client_failed, mut unread_file) = (false, None, (0, 0), None, None);
        refused = None;
        let held = level.fastcgi_buffer_size + level.fastcgi_buffers.0 * level.fastcgi_buffers.1;
        borrow_timer(&mut s.timer);
        let ended = {
            let Conn { stream, timer, .. } = &mut s;
            let mut read = std::pin::pin!(async {
                let link = RefCell::new(stream);
                let mut from = Writing(&link);
                let went = crate::stream::at_once(send_within(&mut from, &req, level.fastcgi_send_timeout, &wrote)).await.transpose()?.is_some();
                whole = went && !streams && rest.is_none();
                let (mut sending, mut over) = (!went || rest.is_some() || streams && feeding.is_some(), false);
                let mut upload = std::pin::pin!(async {
                    if !went { Box::pin(send_within(&mut Writing(&link), &req[wrote.get() as usize..], level.fastcgi_send_timeout, &wrote)).await.map_err(Unsent::Server)?; }
                    if let Some((file, left)) = rest { Box::pin(send_stdin_file(file, left, !streams, &mut Writing(&link), (level.fastcgi_send_timeout, &wrote, reads))).await?; }
                    let (Some(u), Some(c)) = (unread.as_mut(), feeding.as_deref_mut()) else { return Ok(()) };
                    Box::pin(stream_stdin(u, c, &mut Writing(&link), level.max_body, (level.fastcgi_send_timeout, &wrote))).await
                });
                let asked = Cell::new(None);
                let by = || {
                    let from = asked.get().unwrap_or_else(Instant::now);
                    asked.set(Some(from));
                    from.checked_add(level.fastcgi_read_timeout)
                };
                loop {
                    while !over {
                        let (from, record) = if owed != (0, 0) { (0, None) } else {
                            let record = match crate::fastcgi::next(&buf) { Ok(record) => record, Err(why) => { invalid = Some(why); break } };
                            match crate::fastcgi::stdout(&buf) {
                                Some(sizes) => {
                                    owed = sizes;
                                    if headed_at.is_none() {
                                        let part = (out.len(), drained + 8);
                                        if opening.is_none() { opening = Some(part); } else { parts.push(part); }
                                    }
                                    (8, None)
                                }
                                None if record.is_none() => break,
                                None => (0, record),
                            }
                        };
                        let Some((kind, content, total)) = record else {
                            let end = from + owed.0.min(buf.len() - from);
                            let next = end + owed.1.min(buf.len() - end);
                            if out.capacity() == 0 { out = crate::stream::buffer(); }
                            out.extend_from_slice(&buf[from..end]);
                            owed = (owed.0 + from - end, owed.1 + end - next);
                            drained += next;
                            buf.drain(..next);
                            if owed != (0, 0) { break }
                            continue
                        };
                        drained += total;
                        if kind == crate::fastcgi::STDERR { log_at(level, r, "error", &format!("FastCGI sent in stderr: \"{}\" while reading response header from upstream", crate::vars::as_text(&buf[content.clone()]).trim_end()), &url()); }
                        caught = kind == crate::fastcgi::STDERR && level.fastcgi_catch_stderr.iter().any(|c| buf[content.clone()].windows(crate::vars::raw(c).len()).any(|w| w == &*crate::vars::raw(c)));
                        if caught { return Ok::<bool, std::io::Error>(false) }
                        buf.drain(..total);
                        over = kind == crate::fastcgi::END_REQUEST;
                    }
                    let waits = |out: &[u8]| !level.fastcgi_keep_conn && matches!(crate::fastcgi::head(out), Ok(Some(h)) if !unbuffered(&h.0));
                    if over && !(sending && waits(&out)) { headed = false; return Ok(true) }
                    if out.is_empty() && buf.is_empty() && owed == (0, 0) { emptied = received; }
                    if parsed.is_none() { let Ok(head) = crate::fastcgi::head(&out) else { return Ok(false) }; parsed = head; }
                    let head = &parsed;
                    if let Some(h) = head.as_ref().filter(|_| stored.is_some() && refused.is_none()) { refused = Some(refuses(h, &seen)); }
                    let unstored = stored.is_none() || refused == Some(true);
                    if invalid.is_some() && head.is_none() { return Ok(false) }
                    let room = if head.is_some() { 16384 } else { header_room(level.fastcgi_buffer_size, received - emptied, 16384) };
                    big = head.as_ref().map_or(out.len(), |h| h.1) + 8 > level.fastcgi_buffer_size || room == 0;
                    if big { return Ok(false) }
                    if let Some(h) = head {
                        asked.set(None);
                        headed_at.get_or_insert_with(crate::clock::tick_instant);
                        if rate > 0 { body_from.get_or_insert_with(|| (Instant::now(), came_with(h.1, opening, &parts))); }
                    }
                    headed = head.as_ref().is_some_and(|h| r.method != "HEAD" && (unstored || !(revalidate.is_some() && h.2 == 304 || redirects(&h.0))) || unbuffered(&h.0));
                    if headed && (!sending || invalid.is_some()) { return Ok(false) }
                    if invalid.is_some() && (level.fastcgi_keep_conn || r.method == "HEAD" && unstored || received >= crate::fastcgi::filled(drained, (level.fastcgi_buffer_size, level.fastcgi_buffers.1))) { return Ok(false) }
                    let before = buf.len();
                    let n = if sending {
                        let full = headed && out.len() + buf.len() >= held;
                        tokio::select! {
                            biased;
                            n = crate::stream::lend(&mut from, &mut buf, room), if !full => n,
                            sent = &mut upload => {
                                sending = false;
                                asked.set(None);
                                match sent {
                                    Ok(()) => whole = true,
                                    Err(Unsent::Client(status)) => { client_failed = Some(status); return Ok(false) }
                                    Err(Unsent::File(cut)) => { unread_file = Some(cut); return Err(std::io::ErrorKind::Other.into()) }
                                    Err(Unsent::Server(e)) if head.is_none() && e.kind() == std::io::ErrorKind::TimedOut => return Err(e),
                                    Err(Unsent::Server(e)) => lost = Some(e),
                                }
                                continue
                            }
                        }
                    } else {
                        let Some(n) = crate::stream::reset_until(timer, by, crate::stream::lend(&mut from, &mut buf, room)).await else { late = true; return Ok(false) };
                        n
                    };
                    let n = match n {
                        Err(_) if !whole && head.is_some() => 0,
                        Err(e) => return Err(lost.take().unwrap_or(e)),
                        Ok(n) => n,
                    };
                    if over && n > 0 { buf.truncate(before); continue }
                    if n == 0 { headed &= !over; return Ok(over) }
                    received += n;
                    if let Some((from, header)) = body_from.filter(|_| rate > 0 && !sending) { Box::pin(tokio::time::sleep_until((from + Duration::from_millis((received.saturating_sub(header) as u64).saturating_mul(1000) / rate)).into())).await }
                }
            });
            let mut gone = std::pin::pin!(async { match watching { Some(c) => crate::stream::gone(c).await, None => std::future::pending().await } });
            tokio::select! { biased; () = &mut gone => None, ended = &mut read => Some(ended) }
        };
        lend_timer(&mut s.timer);
        seen.count([0, received as u64, wrote.get()]);
        seen.end(None);
        let Some(ended) = ended else {
            if let Some(why) = watching.and_then(|c| client_gone(c, READING_HEAD)) { log_at(level, r, "info", &why, &url()) }
            return seen.on(Response { status: 499, ..Response::default() });
        };
        if let Some(status) = client_failed {
            disabled(false);
            return seen.on(broken_body(r, status));
        }
        if let Some(u) = unread.as_mut().filter(|_| !whole && (ended.is_ok() || lost.is_some())) { u.cut = true; }
        stalled = late && headed_at.is_some();
        torn = level.fastcgi_keep_conn && !stalled && owed != (0, 0);
        if late && !stalled { log_at(level, r, "error", &format!("{TIMED_OUT} while {READING_HEAD}"), &format!("fastcgi://{}", up.peers[i].addr)); timed = true; seen.end(Some(504)); disabled(true); fail("timeout"); if next("timeout", true) { continue } return gave(504, &mut seen) }
        if ended.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut) { log_at(level, r, "error", &format!("{TIMED_OUT} while {SENDING}"), &format!("fastcgi://{}", up.peers[i].addr)); timed = true; seen.end(Some(504)); disabled(true); fail("timeout"); if next("timeout", true) { continue } return gave(504, &mut seen) }
        let (head, malformed) = match parsed.map_or_else(|| crate::fastcgi::head(&out), |h| Ok(Some(h))) { Ok(h) => { let why = invalid.as_ref().filter(|_| h.is_none()).map(|i| i.0.clone()); (h, why) } Err(why) => (None, Some(why).filter(|_| ended.is_ok() && !caught)) };
        let big = big || head.as_ref().is_some_and(|h| h.1 + 8 > level.fastcgi_buffer_size);
        let head = head.filter(|_| ended.is_ok() && !caught && !big);
        if let Some(cut) = &unread_file { short(cut, &url()) }
        else if big { log_at(level, r, "error", "upstream sent too big header while reading response header from upstream", &url()) }
        else if let Some(why) = &malformed { log_at(level, r, "error", &format!("{why} while {READING_HEAD}"), &url()); }
        else if head.is_none() && !caught {
            let why = match &ended {
                Ok(true) => "upstream prematurely closed FastCGI stdout".to_string(),
                Err(e) if e.raw_os_error().is_some() => read_failed(if e.kind() == std::io::ErrorKind::BrokenPipe { "writev" } else { "recv" }, e),
                _ => PREMATURE.to_string(),
            };
            let action = if why.starts_with("writev") { SENDING } else { READING_HEAD };
            log_at(level, r, "error", &format!("{why} while {action}"), &url());
        }
        let status = head.as_ref().map(|h| h.2);
        seen.end(Some(status.unwrap_or(502)));
        if status.is_some() { seen.head_at(headed_at); }
        let again = status.filter(|&s| tries > 0 && !streams && Cause::Answered(s).among(&level.fastcgi_next_upstream));
        disabled(status.is_none() || again.is_some_and(|s| !matches!(s, 403 | 404)));
        if let Some(s) = again { failed.set(Cause::Answered(s)); if next(&format!("http_{s}"), true) { continue } return gave(s, &mut seen) }
        if let Some(h) = head.as_ref().filter(|_| stored.is_some() && refused.is_none()) { refused = Some(refuses(h, &seen)); }
        let Some((headers, at, status)) = head else {
            let cause = if big || caught || malformed.is_some() || matches!(ended, Ok(true)) { "invalid_header" } else { "error" };
            fail(cause);
            timed = false;
            if kept && cause == "error" { tries += 1; }
            if next(cause, true) { continue }
            return gave(502, &mut seen)
        };
        let before = came_with(at, opening, &parts) as u64;
        let after = (received as u64).saturating_sub(before);
        if headed { break (out, headers, (at, status), i, Some((s, (buf, owed), up.peers[i].addr.clone(), (before, after), whole)), invalid) }
        if r.method != "HEAD" && !headers.iter().any(|h| h.0.eq_ignore_ascii_case("x-accel-redirect") && !ignored("x-accel-redirect")) { seen.count([after, received as u64, wrote.get()]); }
        if level.fastcgi_keep_conn && whole && matches!(ended, Ok(true)) && buf.is_empty() && r.method != "HEAD" { up.put(s, up.peers[i].addr.clone(), tag) }
        broken = invalid.filter(|_| !stalled && (r.method != "HEAD" || stored.is_some() && refused != Some(true))).map(|why| (why, drained));
        break (out, headers, (at, status), i, None, None);
    };
    recycle_asked(req);
    let url = || url_of(i);
    let ctype = headers.iter().find(|h| h.0.eq_ignore_ascii_case("content-type")).map(|h| h.1.to_string());
    let buffered = !unbuffered(&headers);
    if let (Some(z), Some(e), 304) = (zone, revalidate, status) {
        *r.shared.cache_status.borrow_mut() = Some("REVALIDATED");
        let vary = headers.iter().any(|h| h.0.eq_ignore_ascii_case("vary")).then(|| crate::cache::vary(&headers)).flatten().filter(|_| !ignored("vary"));
        if let Some(valid) = crate::cache::validity(&level.fastcgi_cache_valid, e.status) { z.renew(key.1.unwrap_or(key.0), e, (crate::clock::seconds() + valid.as_secs() as i64, 0), vary.map(|v| (v, &r.headers[..]))); }
        return seen.on(fastcgi_hit(e.again()));
    }
    let accel = |name: &str| headers.iter().filter(|_| !ignored(name)).find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.to_string());
    if let Some(rate) = accel("x-accel-limit-rate").and_then(|v| v.parse().ok()) { r.shared.limit_rate.set(rate); }
    if let Some(to) = accel("x-accel-redirect") {
        return accel_redirect(seen.on(Response { status, ctype: ctype.map(Into::into), headers: fastcgi_fields(&headers), upstream: headers, fastcgi: true, ..Response::default() }), to);
    }
    let length = fastcgi_length(&headers);
    let told = [204, 304].contains(&status).then_some(length);
    let length = if told.is_some() { Some(0) } else { length };
    if let Some((conn, held, addr, (before, after), whole)) = streamed {
        let raw = Raw { came: Arc::new(std::sync::atomic::AtomicU64::new(after)), before, start: seen.start };
        if let Some(why) = invalid.filter(|_| r.method != "HEAD" && (level.fastcgi_keep_conn || !buffered)) {
            log_at(level, r, "error", &format!("{why} while {}", if buffered { "reading upstream" } else { READING_HEAD }), &url());
            return seen.on(Response { status, ctype: ctype.map(Into::into), headers: fastcgi_fields(&headers), upstream: headers, cut: Some(Box::new(Cut { length, malformed: true, failed: None })), fastcgi: true, ..Response::default() });
        }
        let home = Some((up.clone(), addr.clone(), tag)).filter(|_| level.fastcgi_keep_conn && whole);
        let logs: Vec<_> = level.error_log.iter().filter(|l| crate::conf::LEVELS.iter().position(|v| *v == "error") >= Some(l.1)).cloned().collect();
        let stderr = (!logs.is_empty()).then(|| {
            let (number, about) = (r.shared.number, About(r, &url(), None).to_string());
            Box::new(move |said: &[u8]| log_about(&logs, "error", &format!("FastCGI sent in stderr: \"{}\" while reading upstream", crate::vars::as_text(said).trim_end()), (number, &about))) as Box<dyn Fn(&[u8])>
        });
        let stdout = crate::fastcgi::Stdout::new(conn, held, level.fastcgi_read_timeout, (home, stderr), buffered.then_some((level.fastcgi_buffer_size, level.fastcgi_buffers.1)), (raw.came.clone(), before as usize));
        let sizes = fastcgi_sizes(level, buffered);
        let store = match stored.filter(|_| refused != Some(true) && buffered && r.method != "HEAD").map_or(Ok(None), |z| fastcgi_entry((z, key), (level, r), (status, ctype.as_deref(), &headers), length)) {
            Err(msg) => {
                log_at(level, r, "crit", &msg, "");
                return seen.on(Response { fastcgi: true, logged: Some(status), ..special(444) });
            }
            Ok(store) => store.map(Box::new),
        };
        let rest = Rest { conn: Some(Conn::new(Stream::Fastcgi(stdout), Instant::now())), answer: out, end: at, length, chunked: false, rate: if buffered { rate } else { 0 }, started: crate::clock::tick_instant(), wait: None, keep: false, home: None, held: None, trailers: None, slot: None, sizes, coder: None, part: None, to: Some(("fastcgi".into(), addr, String::new())), store, raw: Some(raw) };
        return seen.on(Response { status, ctype: ctype.map(Into::into), headers: fastcgi_fields(&headers), upstream: headers, rest: Some(Box::new(rest)), told, unbuffered: !buffered, fastcgi: true, ..Response::default() });
    }
    let mut body = out.split_off(at);
    recycle(out);
    let short = length.filter(|n| *n > body.len());
    if stalled && r.method != "HEAD" { log_at(level, r, "error", &format!("{TIMED_OUT} while reading upstream"), &url()); }
    if let Some((why, _)) = &broken { log_at(level, r, "error", &format!("{why} while reading upstream"), &url()); }
    match length {
        Some(n) if body.len() > n => { body.truncate(n); log_at(level, r, "warn", &format!("{MORE} while reading upstream"), &url()) }
        _ if (short.is_some() || torn && length.is_none()) && !stalled && broken.is_none() => log_at(level, r, "error", &format!("{PREMATURE} while reading upstream"), &url()),
        _ => {}
    }
    let open = (stalled || torn) && length.is_none() && r.method != "HEAD";
    let cut = (short.is_some() || open || broken.is_some()).then(|| Box::new(Cut { length: if broken.is_some() { length } else { short }, malformed: broken.is_some_and(|b| b.1 < level.fastcgi_buffer_size), failed: None }));
    if let Some(z) = stored.filter(|_| refused != Some(true) && !stalled && cut.is_none()) {
        match fastcgi_entry((z, key), (level, r), (status, ctype.as_deref(), &headers), Some(body.len())) {
            Err(msg) => {
                log_at(level, r, "crit", &msg, "");
                return seen.on(Response { fastcgi: true, logged: Some(status), ..special(444) });
            }
            Ok(store) => if let Some(store) = store { store.put_body(&body); },
        }
    }
    let mut resp = seen.on(Response { status, ctype: ctype.map(Into::into), headers: fastcgi_fields(&headers), upstream: headers, body, cut, told, fastcgi: true, ..Response::default() });
    if resp.cut.is_none() && resp.body.len() > level.fastcgi_buffers.0 * level.fastcgi_buffers.1 { hold(&mut resp, (level, r), (&url(), length)); }
    resp
}

fn fastcgi_entry((zone, (main, key)): (&Arc<crate::cache::Zone>, (&str, Option<&str>)), (level, r): (&Level, &Request), (status, ctype, headers): (u16, Option<&str>, &crate::vars::Lines), length: Option<usize>) -> Result<Option<Store>, String> {
    let now = crate::clock::seconds();
    let valid = crate::cache::said(headers, &level.fastcgi_ignore_headers, now).and_then(|(until, updating)| until.or_else(|| crate::cache::validity(&level.fastcgi_cache_valid, status).map(|t| now.saturating_add(t.as_secs() as i64))).map(|u| (u, updating)));
    let vary = if level.fastcgi_ignore_headers.iter().any(|i| i == "vary") { Some(Vec::new()) } else { crate::cache::vary(headers) };
    let Some(((until, updating), vary)) = valid.zip(vary) else { return Ok(None) };
    let key = key.map_or_else(|| { let (key, looked) = zone.resolved(main, &r.headers); zone.used(&looked); key }, Cow::Borrowed).into_owned();
    let md5 = crate::cache::digest(&key);
    let temp = if zone.use_temp { zone.temp_open((level.fastcgi_temp_path.as_path(), level.fastcgi_temp_levels.as_slice())) } else { zone.temp_beside(crate::cache::At(main, &key, Some(md5)), (&vary, &r.headers)) }?;
    let fields = fastcgi_fields(headers).iter().map(|h| (h.0.to_string(), h.1.to_string())).collect();
    let times = (until, updating, crate::cache::stale_if_error(headers, &level.fastcgi_ignore_headers));
    Ok(Some(Store { file: None, zone: Some(zone.clone()), keys: (main.to_string(), key, md5), head: (status, ctype.map(str::to_string), fields), told: (length, None, headers.clone()), times, vary: if vary.is_empty() { Default::default() } else { (vary, r.headers.to_vec()) }, raw: Kept::default(), lock: None, refreshed: None, temp, filling: None, log: (level.error_log.clone(), r.shared.number, About(r, "", None).to_string()) }))
}

async fn memcached(m: &Proxy, level: &Level, r: &Request) -> Response {
    let set = r.shared.vars.borrow().get("memcached_key").map(crate::vars::bytes);
    let Some(key) = set else { error_log(level, r, "the \"$memcached_key\" variable is not set"); return special(500) };
    let key = crate::memcached::escape(&key);
    let req = crate::memcached::request(&key);
    let (up, tag) = (m.upstream.now(), level as *const Level as usize);
    let bind = level.memcached_bind.as_ref().map(|(a, t)| (a.render(r, &Sent::default()), *t)).filter(|(a, _)| !a.is_empty());
    let Some(bind) = bind.map(|(a, t)| crate::conf::local_addr(&a).map(|a| (a, t))).map_or(Some(None), |b| b.map(Some)) else { return special(500) };
    let limit = level.memcached_next_upstream_tries;
    let mut seen = Seen::new();
    let (mut tried, mut tries, mut timed, first) = (vec![false; up.peers.len()], if limit > 0 { up.tries().min(limit) } else { up.tries() }, false, Instant::now());
    if let Some(e) = up.missing_points() { log_at(level, r, "emerg", &e, ""); return special(500) }
    let mut hashed = up.hashed(r.peer.get().ip(), &r.headers, |k| k.render(r, &Sent::default()));
    let [connect_timeout, send_timeout, read_timeout] = level.memcached_timeouts;
    let within = || level.memcached_next_upstream_timeout.is_zero() || first.elapsed() < level.memcached_next_upstream_timeout;
    let next = |cond: &str| level.memcached_next_upstream.iter().any(|c| c == cond) && within();
    loop {
        let Some(i) = up.choose(&mut tried, &mut hashed).filter(|_| tries > 0) else {
            if tries > 0 || !tried.contains(&true) {
                log_at(level, r, "error", "no live upstreams while connecting to upstream", &format!("memcached://{}", if up.name.is_empty() { &m.host } else { &up.name }));
                if !up.name.is_empty() { seen.begin(&up.name); seen.end(Some(502)); }
            }
            return seen.on(special(if timed && tries == 0 { 504 } else { 502 }))
        };
        seen.begin(&up.peers[i].addr.to_string());
        let (addr, held) = (up.peers[i].addr.clone(), up.held(i));
        let url = format!("memcached://{}", addr.with_uri(""));
        tries -= 1;
        let more = tries > 0;
        let disabled = |failed| if up.done(i, failed) { log_at(level, r, "warn", &format!("upstream server temporarily disabled while {READING_HEAD}"), &url) };
        let taken = up.take_for(&addr, tag, false);
        let kept = taken.is_some();
        let socket = bind.filter(|_| taken.is_none()).and_then(|b| if let Addr::Inet(a) = &addr { Some(bound(a, b)) } else { None });
        if socket.as_ref().is_some_and(Option::is_none) { return special(500) }
        let mut s = match taken {
            Some(c) => c,
            None => match connect_within(&addr, socket.flatten(), level, connect_timeout).await {
                Ok(s) => { if level.memcached_socket_keepalive { let _ = socket2::SockRef::from(&s).set_keepalive(true); } Conn::new(Stream::Tcp(s), Instant::now()) }
                Err(e) => {
                    let late = matches!(e, NoAnswer::TimedOut(_));
                    match e { NoAnswer::Unconnected(severity, m) => log_at(level, r, severity, &m, &url), _ => log_at(level, r, "error", &format!("{TIMED_OUT} while {CONNECTING}"), &format!("memcached://{addr}")) }
                    disabled(true);
                    timed = late;
                    seen.end(Some(if late { 504 } else { 502 }));
                    if more && next(if late { "timeout" } else { "error" }) { continue }
                    return seen.on(special(if late { 504 } else { 502 }))
                }
            },
        };
        seen.mark(0);
        if tokio::time::timeout(send_timeout, tokio::io::AsyncWriteExt::write_all(&mut s.stream, &req)).await.is_err() {
            log_at(level, r, "error", &format!("{TIMED_OUT} while {SENDING}"), &format!("memcached://{addr}"));
            timed = true;
            seen.end(Some(504));
            disabled(true);
            if more && next("timeout") { continue }
            return seen.on(special(504))
        }
        let (mut buf, mut chunk, mut headed_at) = (Vec::new(), vec![0; 16384], None);
        let read = async {
            let asked = Instant::now();
            loop {
                let head = crate::memcached::head(&buf, &key);
                if head.is_some() { headed_at = Some(Instant::now()); }
                let head_length = match head {
                    Some(crate::memcached::Head::Value { at, .. } | crate::memcached::Head::NotFound { at }) => at,
                    Some(crate::memcached::Head::Invalid(_)) => 0,
                    None => buf.len() + 1,
                };
                if head_length > level.memcached_buffer_size { return Err(std::io::Error::other(BIG_HEADER)) }
                if head.is_some() { return Ok(true) }
                let Some(n) = crate::stream::within(Some(read_timeout.saturating_sub(asked.elapsed())), s.stream.read(&mut chunk)).await else { return Err(std::io::ErrorKind::TimedOut.into()) };
                let n = n?;
                if n == 0 { return Ok::<bool, std::io::Error>(false) }
                buf.extend_from_slice(&chunk[..n]);
            }
        };
        let ended = read.await;
        seen.count([0, buf.len() as u64, req.len() as u64]);
        seen.end(Some(502));
        match ended {
            Err(e) if e.to_string() == BIG_HEADER => { log_at(level, r, "error", &format!("{BIG_HEADER} while {READING_HEAD}"), &url); disabled(true); if more && next("invalid_response") { continue } return seen.on(special(502)) }
            Err(e) if e.raw_os_error().is_none() && e.kind() == std::io::ErrorKind::TimedOut => { log_at(level, r, "error", &format!("{TIMED_OUT} while {READING_HEAD}"), &format!("memcached://{addr}")); timed = true; seen.end(Some(504)); disabled(true); if more && next("timeout") { continue } return seen.on(special(504)) }
            _ => {}
        }
        match crate::memcached::head(&buf, &key) {
            None => { log_at(level, r, "error", "upstream prematurely closed connection while reading response header from upstream", &url); disabled(true); tries += usize::from(kept); if (more || kept) && next("error") { continue } return seen.on(special(502)) }
            Some(crate::memcached::Head::Invalid(e)) => { log_at(level, r, "error", &e, &url); disabled(true); if more && next("invalid_response") { continue } return seen.on(special(502)) }
            Some(crate::memcached::Head::NotFound { at }) => {
                log_at(level, r, "info", &format!("key: \"{}\" was not found by memcached while {READING_HEAD}", crate::vars::as_text(&key)), &url);
                seen.end(Some(404));
                seen.head_at(headed_at);
                disabled(false);
                if buf.len() == at && r.method != "HEAD" { up.put(s, addr, tag) }
                if more && next("not_found") { continue }
                return seen.on(special(404));
            }
            Some(crate::memcached::Head::Value { flags, length, at }) => {
                seen.end(Some(200));
                seen.head_at(headed_at);
                if r.method != "HEAD" { seen.count([(buf.len() - at) as u64, buf.len() as u64, req.len() as u64]); }
                disabled(false);
                let mut headers = Vec::new();
                if flags & level.memcached_gzip_flag != 0 { headers.push(("Content-Encoding".into(), "gzip".into())) }
                headers.push(("Accept-Ranges".into(), "bytes".into()));
                let ctype = Some(content_type(level, exten(&r.uri)));
                if r.method == "HEAD" { return seen.on(Response { status: 200, ctype, headers, ranges: true, single_range: true, told: Some(Some(length)), ..Response::default() }) }
                let end = at + length;
                if buf.len() < end + crate::memcached::TRAILER.len() {
                    let raw = Raw { came: Arc::new(std::sync::atomic::AtomicU64::new((buf.len() - at) as u64)), before: at as u64, start: seen.start };
                    let (logs, number, about) = (level.error_log.clone(), r.shared.number, About(r, &url, None).to_string());
                    let log = Box::new(move |e: Option<&std::io::Error>| {
                        let msg = e.map_or_else(|| INVALID_TRAILER.to_string(), |e| format!("{} while reading upstream", read_failed("recv", e)));
                        log_about(&logs, "error", &msg, (number, &about));
                    });
                    let tail = buf.split_off(end.min(buf.len()));
                    let value = crate::memcached::Value::new(s, (end - buf.len(), tail), read_timeout, (up.clone(), addr.clone(), tag), log, raw.came.clone());
                    let rest = Rest { conn: Some(Conn::new(Stream::Memcached(value), Instant::now())), answer: buf, end: at, length: Some(length), chunked: false, rate: 0, started: seen.start, wait: None, keep: false, home: None, held: Some(held), trailers: None, slot: None, sizes: Err(level.memcached_buffer_size), coder: None, part: None, to: Some(("memcached".into(), addr, String::new())), store: None, raw: Some(raw) };
                    return seen.on(Response { status: 200, ctype, headers, ranges: true, single_range: true, rest: Some(Box::new(rest)), unbuffered: true, ..Response::default() });
                }
                let body = buf[at..end].to_vec();
                if buf[end..] == *crate::memcached::TRAILER { up.put(s, addr, tag) } else { log_at(level, r, "error", INVALID_TRAILER, &url) }
                return seen.on(Response { status: 200, ctype, headers, ranges: true, single_range: true, body, ..Response::default() });
            }
        }
    }
}

fn header_room(size: usize, held: usize, chunk: usize) -> usize {
    size.saturating_sub(held).min(chunk)
}

fn fastcgi_sizes(level: &Level, buffered: bool) -> Result<Sizes, usize> {
    let (first, (count, size)) = (level.fastcgi_buffer_size, level.fastcgi_buffers);
    if buffered { Ok(Sizes { first, count, size, busy: level.fastcgi_busy_buffers_size.unwrap_or(2 * first.max(size)) }) } else { Err(first) }
}

async fn try_files(tf: &TryFiles, level: &Level, r: &Request, prefix: &str, client: Option<&mut Stream>) -> (Response, Option<Request>) {
    if let Some(refused) = alias_refused(level, r, prefix) { return (refused, None) }
    if let Some((uri, path, is_dir)) = tried_file(tf, level, r) {
        let to = Request { uri, ..r.clone() };
        let resp = upstream(level, &to, prefix, client, || if to.uri.ends_with('/') { index(level, &to, &path) } else { file_at(level, &to, path) }).await;
        return (resp, Some(found_request(level, r, to, is_dir)));
    }
    let resp = match &tf.fallback {
        Fallback::Status(code) => special(*code),
        Fallback::Uri(uri) => Response { internal: goal(try_files_name(uri, level, r)), ..Response::default() },
    };
    (resp, None)
}

fn found_request(level: &Level, r: &Request, mut to: Request, is_dir: bool) -> Request {
    if level.alias.is_some() && level.alias_len.is_none() && !is_dir {
        if let Some(files) = r.shared.files.borrow_mut().as_mut() { files.alias_len = Some(0); }
    }
    if to.args_at() != r.args_at() { to.target = r.args_at().map_or_else(|| to.uri.clone(), |at| to.uri.clone() + &r.target[at..]); }
    to
}

fn try_files_name(t: &Template, level: &Level, r: &Request) -> String {
    let measured = crate::vars::bytes(&t.render(r, &Sent::default())).len();
    let name = t.render(r, &Sent::default());
    let alias = level.alias.as_ref().and(level.alias_len).filter(|_| t.0.iter().any(|p| matches!(p, Part::Var(_))));
    twinx_engine::try_files::unaliased(&name, measured, alias, &r.uri).1
}

fn tried_file(tf: &TryFiles, level: &Level, r: &Request) -> Option<(String, PathBuf, bool)> {
    twinx_engine::try_files::tried(tf, level, &r.uri, |t| t.render(r, &Sent::default()), |p| tested(level, r, p).ok().map(|m| m.is_dir()))
}

fn nonblocking(p: &std::path::Path, walk: Option<crate::symlinks::Walk>) -> crate::ofc::Fresh {
    if let Some(walk) = walk { return walk.open(p, libc::O_RDONLY | libc::O_NONBLOCK) }
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(p).and_then(|f| f.metadata().map(|m| (f, m)))
}

fn opened(level: &Level, r: &Request, p: &std::path::Path) -> crate::ofc::Opened {
    let walk = walk(level, r, p);
    match &level.open_file_cache {
        None => nonblocking(p, walk).map(|(file, meta)| (file.into(), meta)),
        Some(cache) => cache.open_walked(p, level.open_file_cache_use, crate::clock::seconds() as u64, walk, |p| nonblocking(p, walk)),
    }
}

pub(crate) fn tested(level: &Level, r: &Request, p: &std::path::Path) -> std::io::Result<std::fs::Metadata> {
    match level.open_file_cache {
        None => stated(level, r, p),
        Some(_) => opened(level, r, p).map(|o| o.1),
    }
}

fn stated<K: Kind>(level: &LevelOf<K>, r: &Request, p: &std::path::Path) -> std::io::Result<std::fs::Metadata> {
    match walk(level, r, p) {
        None => std::fs::metadata(p),
        Some(walk) => walk.open(p, libc::O_PATH).map(|o| o.1),
    }
}

fn walk<K: Kind>(level: &LevelOf<K>, r: &Request, p: &std::path::Path) -> Option<crate::symlinks::Walk> {
    use std::os::unix::ffi::OsStrExt;
    let (mode, from) = &level.disable_symlinks;
    if *mode == crate::symlinks::OFF { return None }
    let b = p.as_os_str().as_bytes();
    let from = from.as_ref().and_then(|t| crate::symlinks::from(b, &crate::vars::bytes(&t.render(r, &Sent::default()))));
    (from != Some(b.len())).then_some(crate::symlinks::Walk { mode: *mode, from: from.filter(|&n| n > 0) })
}

fn args(r: &Request) -> &str {
    r.args_at().map(|i| &r.target[i..]).filter(|a| a.len() > 1).unwrap_or_default()
}

type Masked = (Option<Option<u128>>, Option<(u64, u64)>);

fn lend(resp: &mut Response) -> (Sent, Masked) {
    let mut sent = Sent {
        status: resp.status, ctype: resp.ctype.take(), headers: std::mem::take(&mut resp.headers), upstream: std::mem::take(&mut resp.upstream),
        upstream_addr: resp.upstream_addr.take(), upstream_status: resp.upstream_status.take(), upstream_time: resp.upstream_time.take(), upstream_bytes: resp.upstream_bytes.take(),
        proxy_host: resp.proxy_host.take(), ..Sent::default()
    };
    if resp.generated { return (sent, (None, None)) }
    let time = sent.upstream_time.as_mut().and_then(|t| t.last_mut()).map(|t| t[2].take());
    let bytes = sent.upstream_bytes.as_mut().and_then(|b| b.last_mut()).map(|b| (std::mem::take(&mut b[0]), std::mem::take(&mut b[2])));
    (sent, (time, bytes))
}

fn give_back(resp: &mut Response, (mut sent, (time, bytes)): (Sent, Masked)) {
    if let Some((t, time)) = sent.upstream_time.as_mut().and_then(|t| t.last_mut()).zip(time) { t[2] = time; }
    if let Some((b, bytes)) = sent.upstream_bytes.as_mut().and_then(|b| b.last_mut()).zip(bytes) { (b[0], b[2]) = bytes; }
    (resp.ctype, resp.headers, resp.upstream, resp.proxy_host) = (sent.ctype, sent.headers, sent.upstream, sent.proxy_host);
    (resp.upstream_addr, resp.upstream_status, resp.upstream_time, resp.upstream_bytes) = (sent.upstream_addr, sent.upstream_status, sent.upstream_time, sent.upstream_bytes);
}

fn rendered<'a>(value: &'a Template, r: &Request, resp: &mut Response) -> Cow<'a, str> {
    if let Some(text) = value.fixed() { return Cow::Borrowed(text) }
    let lent = lend(resp);
    let text = value.render(r, &lent.0);
    give_back(resp, lent);
    Cow::Owned(text)
}

fn add_headers(level: &Level, r: &Request, resp: &mut Response, added: bool, replaces: bool) {
    let mut lent = None;
    for (name, value, ..) in level.add_header.iter().filter(|h| h.2 || added) {
        let value = match value.fixed() {
            Some(text) => text.to_string(),
            None => value.render(r, &lent.get_or_insert_with(|| lend(resp)).0),
        };
        let headers = lent.as_mut().map_or(&mut resp.headers, |l| &mut l.0.headers);
        if replaces && ["etag", "last-modified"].iter().any(|n| name.eq_ignore_ascii_case(n)) { headers.retain(|h| !h.0.eq_ignore_ascii_case(name)); }
        if !value.is_empty() { headers.push((name.clone().into(), value.into())); }
    }
    if let Some(lent) = lent { give_back(resp, lent); }
}

fn header_filters(level: &Level, r: &Request, resp: &mut Response, added: bool, subbing: Option<bool>) {
    let uncharset = subbing.map(|streamed| (resp.ctype.clone(), streamed));
    if let Some(to) = resp.ctype.as_deref().and_then(|t| overriding(level, r, &resp.upstream).unwrap_or_else(|| destination(level, r, t))) { set_charset(level, r, resp, to); }
    resp.content_ranges = resp.headers.iter().filter(|h| h.0.eq_ignore_ascii_case("content-range")).count() as u32;
    add_headers(level, r, resp, added, true);
    if level.userid.enable >= crate::userid::Enable::V1 {
        let (cookie, logs) = crate::userid::headers(&level.userid, r);
        logs.iter().for_each(|(severity, msg)| log_at(level, r, severity, msg, ""));
        resp.headers.extend(cookie.into_iter().map(field));
    }
    if let Some((ctype, streamed)) = uncharset { sub_filter(level, r, resp, ctype, streamed); }
}

async fn exchange(stream: &mut Stream, server: &Server, r: &Request, parsed: Result<(), u16>, found: Found<'_>, local: SocketAddr, ahead: &[u8]) -> Option<Duration> {
    let mut redirected: Option<Box<Request>> = None;
    let (mut resp, mut level, mut last) = answer(server, r, parsed, found, Some(&mut *stream)).await;
    if precondition_fails(r, &resp) { *resp = special(412); }
    let mut pages = 0;
    let mut own = false;
    loop {
        let from = redirected.as_deref().unwrap_or(r);
        let intercepted = if resp.fastcgi { level.fastcgi_intercept_errors } else { !resp.proxied || if level.grpc { level.grpc_intercept_errors } else if level.scgi { level.scgi_intercept_errors } else if level.uwsgi { level.uwsgi_intercept_errors } else { level.proxy_intercept_errors } };
        let Some(ep) = error_page_for(&level.error_page, resp.status, intercepted && (resp.status, resp.logged) != (LEFT, Some(400))) else { break };
        own |= matches!(resp.status, 400 | 413 | 414 | 495..=497 | 500 | 501);
        let recursive = level.recursive_error_pages;
        let auth = |h: &&Field| resp.proxied && resp.status == 401 && h.0.eq_ignore_ascii_case("www-authenticate");
        let kept: Vec<_> = resp.headers.iter().filter(|h| auth(h) || !resp.proxied && h.0.eq_ignore_ascii_case("location")).cloned().collect();
        if !resp.generated { resp.upstream_bytes.iter_mut().filter_map(|b| b.last_mut()).for_each(|b| b[0] = 0); }
        if let Some(known) = from.shared.realip.get() { from.peer.set(known.1); }
        let url = ep.url.render(from, &Sent::default());
        let named = server.locations.iter().find(|l| matches!(l.kind, Match::Named) && l.path == url);
        let target = error_page_target(ep, &url, named.is_some());
        if let ErrorPageTarget::Failed | ErrorPageTarget::Redirect(_) = target {
            let page = if let ErrorPageTarget::Redirect(status) = target { redirect(status, url) } else { special(500) };
            *resp = Response { upstream_addr: resp.upstream_addr.take(), upstream_status: resp.upstream_status.take(), upstream_time: resp.upstream_time.take(), upstream_bytes: resp.upstream_bytes.take(), ..page };
            break;
        }
        pages += 1;
        if !error_page_allowed(pages) {
            error_log(level, from, &format!("rewrite or internal redirection cycle while internally redirecting to \"{url}\""));
            *resp = special(500);
            break;
        }
        let mut to = Box::new(match named {
            Some(_) => from.clone(),
            None => from.redirected(url.split('?').next().unwrap_or_default().to_string(), url),
        });
        if let Some(last) = &last { to.upstream_past.clone_from(&last.upstream_past); }
        pass_states(&mut resp, &mut to);
        to.upstream = std::mem::take(&mut resp.upstream);
        if named.is_none() && !["HEAD", "GET"].contains(&to.method.as_str()) { to.method = "GET".to_string(); }
        let status = error_page_status(ep, resp.status);
        to.shared.err_status.set(status);
        to.set_internal();
        let found = named.map_or_else(|| located(server, &to, &to.uri), |l| (l.path.as_str(), &l.level, false));
        (resp, level, last) = Box::pin(answer(server, &to, Ok(()), found, Some(&mut *stream))).await;
        redirected = Some(to);
        if !resp.generated && status != 0 { (resp.status, resp.status_line) = (status, None); }
        if !resp.proxied { resp.headers.retain(|h| !(h.0.eq_ignore_ascii_case("last-modified") && ![200, 206, 304].contains(&resp.status) || h.0.eq_ignore_ascii_case("accept-ranges") && resp.status != 200)); }
        let own = resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("location"));
        resp.headers.splice(0..0, kept.into_iter().filter(|h| !own || !h.0.eq_ignore_ascii_case("location")));
        if !recursive { break }
    }
    let base = redirected.as_deref().unwrap_or(r);
    own |= resp.generated;
    if (495..=497).contains(&resp.status) && resp.generated { resp.status = 400; }
    let r = last.as_deref().unwrap_or(base);
    if level.msie_refresh && resp.generated && [301, 302].contains(&resp.status) && header(r, "user-agent").is_some_and(crate::browser::msie) { refresh(&mut resp); }
    not_modified(r, level, &mut resp);
    let absolute = level.absolute_redirect && !resp.relative;
    if let Some(h) = resp.headers.iter_mut().find(|h| h.0.eq_ignore_ascii_case("location") && h.1.starts_with('/')).filter(|_| absolute) {
        let host = if level.server_name_in_redirect { r.server_name.to_string() } else { r.host.clone().unwrap_or_else(|| local.ip().to_string()) };
        let (scheme, default) = if r.ssl.is_some() { ("https", 443) } else { ("http", 80) };
        let port = if level.port_in_redirect && local.port() != default { format!(":{}", local.port()) } else { String::new() };
        h.1 = format!("{scheme}://{host}{port}{}", h.1).into();
    }
    let (adding, subbing, including) = (adds(level, &resp), subs(level, &resp), ssis(level, &resp));
    let encoded = subbing && resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-encoding") && !h.1.is_empty());
    let recharsets = resp.ctype.as_deref().and_then(|t| overriding(level, r, &resp.upstream).unwrap_or_else(|| destination(level, r, t)).filter(|to| charset_from(level, r, t, to).is_some())).is_some();
    let gzipped = |resp: &Response| resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-encoding") && h.1.eq_ignore_ascii_case("gzip"));
    let piecewise = [200, 206].contains(&resp.status) && !adding && !subbing && !including && !(level.gunzip && gzipped(&resp));
    if resp.slices.is_some() {
        let held = if piecewise && (resp.status == 206 || header(r, "range").is_none()) { level.postpone_output } else { u64::MAX };
        Box::pin(held_slices(level, r, &mut resp, held)).await;
    }
    let large = resp.file.is_some() && resp.len() as u64 > PIECE && r.method != "HEAD";
    let streamed_sub = subbing && !including && (large || streams(r, &resp)) && !encoded && !recharsets && !gzips(level, &resp);
    let streamed_add = adding && !including && (large && resp.pool_missing.is_none() || streams(r, &resp)) && (!subbing || streamed_sub) && !(recharsets && level.gunzip && gzipped(&resp)) && !gzips(level, &resp);
    if (adding && !streamed_add || subbing && !streamed_sub || including) && r.method != "HEAD" {
        finish(&mut resp, (level, r)).await;
        load(r, level, &mut resp);
    }
    let gzipped = level.gunzip && gzipped(&resp);
    let streams = streams(r, &resp);
    if gzipped {
        resp.vary = true;
        if !streams { finish(&mut resp, (level, r)).await; }
        if !gzip_ok(r, level, Some(&resp)) {
            if streams || resp.told.is_some() || resp.file.is_some() { coded(&mut resp, Coder::gunzip()); }
            else if let Err(why) = gunzip(&mut resp) && r.method != "HEAD" && ![204, 304].contains(&resp.status) {
                error_log(level, r, &why);
                resp.cut = Some(Box::new(Cut { length: None, malformed: true, failed: None }));
            }
        }
    }
    const ADDED: &[u16] = &[200, 201, 204, 206, 301, 302, 303, 304, 307, 308];
    let added = ADDED.contains(&resp.status);
    let expires = level.expires.as_ref().filter(|_| added).and_then(|e| expires::parse(&rendered(e, r, &mut resp)));
    let modified = |resp: &Response| resp.headers.iter().find(|h| h.0.eq_ignore_ascii_case("last-modified")).and_then(|h| chrono::DateTime::parse_from_rfc2822(&h.1).ok()).map(|t| t.timestamp());
    if let Some((e, cc)) = expires.and_then(|e| expires::headers(e, modified(&resp))) {
        resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("expires") && !h.0.eq_ignore_ascii_case("cache-control"));
        resp.headers.extend([("Expires".into(), e.into()), ("Cache-Control".into(), cc.into())]);
    }
    let so_far = |resp: Response, trailers: Vec<(String, String)>| {
        Sent { status: resp.status, ctype: resp.ctype, headers: resp.headers, upstream: resp.upstream, trailers, upstream_addr: resp.upstream_addr, upstream_status: resp.upstream_status, upstream_time: resp.upstream_time, upstream_bytes: resp.upstream_bytes, proxy_host: resp.proxy_host, ..Sent::default() }
    };
    let copy = |resp: &Response| Response { status: resp.status, ctype: resp.ctype.clone(), headers: resp.headers.clone(), upstream: resp.upstream.clone(), upstream_addr: resp.upstream_addr.clone(), upstream_status: resp.upstream_status.clone(), upstream_time: resp.upstream_time.clone(), upstream_bytes: resp.upstream_bytes.clone(), proxy_host: resp.proxy_host.clone(), ..Response::default() };
    header_filters(level, r, &mut resp, added, subbing.then_some(streamed_sub));
    let flow = (adding || including).then(Box::<Passings>::default);
    let before = match &flow { Some(flow) if adding => Box::pin(addition(server, level, r, &mut resp, streamed_add, flow)).await.map(Box::new), _ => None };
    if let Some(flow) = flow.as_deref().filter(|_| including) {
        if adding { flow.replace_with(|added| vec![Passing::Unsent(Flow::new(std::mem::take(added).into()))]); }
        Box::pin(ssi(server, level, r, &mut resp, flow)).await;
    }
    if resp.status == 304 && resp.told.is_none() { resp.told = resp.rest.as_ref().map(|rest| rest.length); }
    if !streams { finish(&mut resp, (level, r)).await; }
    if resp.generated && !level.server_tokens {
        resp.body = String::from_utf8_lossy(&resp.body).replace(&format!("<hr><center>{NAME}</center>"), "<hr><center>twinx</center>").into_bytes();
    }
    if resp.generated && resp.status >= 400 && !resp.body.is_empty() && level.msie_padding && header(r, "user-agent").is_some_and(|ua| crate::browser::msie(ua) || crate::browser::chrome(ua)) {
        resp.body.extend("<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n".repeat(6).bytes());
    }
    match resp.rest.as_ref().map(|rest| rest.length).or(resp.told) {
        Some(length) => if length.is_none_or(|n| n as u64 >= level.gzip_min_length) && gzips(level, &resp) {
            resp.vary = true;
            if gzip_ok(r, level, Some(&resp)) {
                coded(&mut resp, Coder::gzip_at(Some(r.shared.clone()), level.gzip_deflate(), length.map(|n| n as u64)).shaped((level.postpone_gzipping, level.gzip_no_buffer, level.gzip_buffers)));
                resp.headers.push(("Content-Encoding".into(), "gzip".into()));
            }
        },
        None => {
            if resp.file.is_some() && resp.len() as u64 >= level.gzip_min_length && gzips(level, &resp) {
                resp.vary = true;
                if gzip_ok(r, level, Some(&resp)) {
                    if resp.len() as u64 > PIECE || r.method == "HEAD" {
                        let length = resp.len() as u64;
                        coded(&mut resp, Coder::gzip_at(Some(r.shared.clone()), level.gzip_deflate(), Some(length)).shaped((level.postpone_gzipping, level.gzip_no_buffer, level.gzip_buffers)));
                        resp.headers.push(("Content-Encoding".into(), "gzip".into()));
                    } else { load(r, level, &mut resp); }
                }
            }
            gzip(r, level, &mut resp);
        }
    }
    let ranged = resp.status;
    range(r, level, &mut resp);
    let mut headed = false;
    if let Some(name) = resp.pool_missing.take().filter(|_| [200, 206].contains(&resp.status)) {
        error_log(level, r, &format!("thread pool \"{name}\" not found"));
        headed = level.sendfile && sends_files(stream) && resp.file.as_ref().is_some_and(|f| f.coder.is_none() && f.directio == 0);
        if !headed { *resp = special(444); }
    }
    if ranged != 416 && resp.status == 416 {
        add_headers(level, r, &mut resp, false, false);
    }
    if [204, 304].contains(&resp.status) { without_body(&mut resp); }
    let once = if level.sendfile && sends_files(stream) { PIECE / 2 } else { PIECE };
    let coded = resp.file.as_ref().is_some_and(|f| f.coder.is_some());
    if r.method != "HEAD" && resp.len() as u64 <= once && !coded && !headed { load(r, level, &mut resp); }
    let status = resp.status;
    let silent = [408, 444, 499].contains(&status);
    let mut cut = resp.cut.is_some() && r.method != "HEAD" && !silent && ![204, 304].contains(&status);
    let silent = silent || cut && resp.cut.as_ref().is_some_and(|c| c.malformed);
    let whole = || resp.cut.as_ref().filter(|_| cut).map_or(Some(resp.len()), |c| c.length);
    let length = resp.told.unwrap_or_else(|| resp.rest.as_ref().map_or_else(whole, |rest| rest.length)).filter(|_| !resp.unknown_length);
    let unknown = length.is_none() && r.method != "HEAD" && ![204, 304].contains(&status);
    let trailing = level.add_trailer.iter().any(|t| t.2 || added) && r.method != "HEAD" && ![204, 304].contains(&status);
    let upgraded = resp.tunnel.is_some();
    let passed = resp.proxied && (!r.shared.trailers.borrow().is_empty() || resp.rest.as_ref().is_some_and(|rest| rest.trailers.is_some() || rest.slot.is_some())) && r.method != "HEAD" && ![204, 304].contains(&status);
    let h2 = (unknown || trailing || passed) && !upgraded && multiplexed(&r.line);
    let chunked = (unknown || trailing) && http11(&r.line) && level.chunked && !upgraded && !resp.http09 && status >= 200 || h2;
    let keepalive = parsed.is_ok() && keepalive(r) && keeps_alive(r, level) && !shutting() && !(own && [400, 413, 414, 500, 501].contains(&status)) && (chunked || !unknown) && !upgraded && !r.shared.unread.borrow().as_ref().is_some_and(Unread::broken);
    let mut out = buffer();
    if !silent && !http09(r.line.as_bytes()) && !resp.http09 {
        let line = resp.status_line.as_deref().map(|l| &**l).filter(|line| line.starts_with(&[100, 10, 1].map(|d| b'0' + (status / d % 10) as u8)));
        let handing = stream.handing().filter(|_| line.is_none_or(|l| l.get(3).is_none_or(|&c| c == b' ') && !l.contains(&b'\n')));
        let mut fields = handing.is_some().then(|| crate::h2::Answered::new(status));
        match line {
            Some(line) => { out.extend_from_slice(b"HTTP/1.1 "); out.extend_from_slice(line); out.extend_from_slice(b"\r\n"); }
            None if status == 200 => out.extend_from_slice(b"HTTP/1.1 200 OK\r\n"),
            None => [b"HTTP/1.1 ", digits(&mut [0; 20], status as u64), b" ", reason(status).as_bytes(), b"\r\n"].iter().for_each(|p| out.extend_from_slice(p)),
        }
        let lines = out.len();
        let mut to = HeadLines { out: &mut out, fields: &mut fields };
        let (server, date) = if !resp.proxied || level.proxy_pass_header.is_empty() { (true, true) } else {
            let adds = level.proxy_h2 && !level.grpc && !level.scgi && !level.uwsgi;
            let passes = |name: &str| level.proxy_pass_header.iter().any(|p| p == name) && !(adds && resp.upstream.named(name).next().is_none());
            (!passes("server"), !passes("date"))
        };
        if server { to.ready("Server".len(), if level.server_tokens { SERVER_LINE } else { "Server: twinx\r\n" }); }
        if date { crate::clock::date_line(|line| to.ready("Date".len(), line)); }
        if let Some(ctype) = &resp.ctype { to.add("Content-Type", ctype.as_bytes()); }
        if chunked { to.ready("Transfer-Encoding".len(), "Transfer-Encoding: chunked\r\n"); }
        if let Some(n) = length.filter(|_| (!chunked || h2) && (![204, 304].contains(&status) || resp.told.is_some() && (status == 304 || !multiplexed(&r.line))) && !upgraded) { to.add("Content-Length", digits(&mut [0; 20], n as u64)); }
        to.ready("Connection".len(), if upgraded || status == 101 { "Connection: upgrade\r\n" } else if keepalive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
        if let Some(t) = level.keepalive_header.filter(|_| keepalive) { to.add("Keep-Alive", format!("timeout={t}").as_bytes()); }
        if resp.vary && level.gzip_vary { to.ready("Vary".len(), "Vary: Accept-Encoding\r\n"); }
        resp.headers.iter().for_each(|(n, v)| to.add(n, v.as_bytes()));
        match (fields, handing) {
            (Some(f), Some(Some(handing))) if f.sound() && crate::vars::plain(&out) => {
                let length = out.len() + f.length();
                out.resize(length, 0);
                handing.head = Some((f, length));
            }
            (Some(f), _) => f.text(&mut out),
            _ => out.extend_from_slice(b"\r\n"),
        }
        if !crate::vars::plain(&out[lines..]) {
            let text = String::from_utf8(out.split_off(lines)).unwrap_or_default();
            out.extend(crate::vars::bytes(&text));
        }
    }
    let head_len = out.len();
    if let Some(flow) = &flow { flushed((level, r), &resp, (chunked, h2), head_len, head_len).follow(flow, false); }
    let body_len = if r.method == "HEAD" || silent { 0 } else { resp.bytes().len() };
    if chunked && body_len > 0 { out.extend_from_slice(format!("{body_len:x}\r\n").as_bytes()); }
    let ending = |resp: &Response, to: &mut Vec<u8>| {
        let mut trailers = if resp.proxied { r.shared.trailers.borrow().clone() } else { Vec::new() };
        let mut view = None;
        for (name, value, ..) in level.add_trailer.iter().filter(|t| t.2 || added) {
            let value = match value.fixed() {
                Some(text) => text.to_string(),
                None => {
                    let sent = view.get_or_insert_with(|| so_far(copy(resp), Vec::new()));
                    std::mem::swap(&mut sent.trailers, &mut trailers);
                    let value = value.render(r, sent);
                    std::mem::swap(&mut sent.trailers, &mut trailers);
                    value
                }
            };
            if !value.is_empty() { trailers.push((name.clone(), value)); }
        }
        to.extend_from_slice(b"0\r\n");
        trailers.iter().for_each(|(n, v)| to.extend(crate::vars::bytes(&format!("{n}: {v}\r\n"))));
        to.extend_from_slice(b"\r\n");
        trailers
    };
    let pace = {
        let size = |t: &Template| if t.0.is_empty() { 0 } else { crate::conf::size(&t.value(r, &Sent::default())).unwrap_or(0) };
        let rate = if resp.unbuffered { 0 } else { r.shared.limit_rate.get().unwrap_or_else(|| size(&level.limit_rate)) };
        Pace::new(rate, size(&level.limit_rate_after), r.started.sec)
    };
    stream.sending(|| Answering::new(level, r));
    let (mut written, mut bytes, mut body, mut trailers, mut data);
    let before = before.filter(|_| !silent);
    let lead = before.as_ref().map_or(0, |b| b.len());
    if let Some(before) = before.as_ref().filter(|b| !b.is_empty()) {
        let (mut size, mut tail) = (Vec::new(), Vec::new());
        in_chunk(chunked, lead, &mut size, &mut tail);
        out.extend([&size[..], &before[..], &tail].concat());
    }
    let ended = |resp: &Response, to: &mut Vec<u8>| if before.is_some() { Vec::new() } else { ending(resp, to) };
    let mut after_pace = pace.clone();
    if let Some(rest) = resp.rest.take() {
        (written, (bytes, data), trailers) = if !chunked && rest.all_here() {
            let (written, bytes) = pass_whole(stream, rest, &mut resp, &out, pace, level).await;
            (written, bytes, Vec::new())
        } else {
            Box::pin(pass(stream, rest, &mut resp, (&out, chunked), pace, (level, r), ended)).await
        };
        (body, cut) = (bytes.saturating_sub(head_len), resp.cut.is_some());
        if let Some(failed) = resp.cut.as_ref().and_then(|c| c.failed.as_ref()) { error_log(level, r, failed); }
    } else if let Some(file) = resp.file.take().filter(|_| r.method != "HEAD" && !silent && !headed) {
        (written, (bytes, data), trailers) = Box::pin(send_file(stream, file, &resp, (&out, chunked), pace, (r, level), ended)).await;
        body = bytes.saturating_sub(head_len);
    } else {
        let mut tail = Vec::new();
        if chunked && body_len > 0 { tail.extend_from_slice(b"\r\n"); }
        let slices = resp.slices.take().filter(|_| r.method != "HEAD" && !silent && !headed && !cut);
        trailers = if chunked && !cut && slices.is_none() { ending(&resp, &mut tail) } else { Vec::new() };
        (bytes, body) = (out.len() + body_len + tail.len(), body_len + if cut { out.len() - head_len + tail.len() } else { 0 });
        let mut pace = pace;
        written = send_watched(stream, &[&out, &resp.bytes()[..body_len], &tail], &mut pace, send_timeout(level)).await;
        data = body_len;
        if let Some(s) = slices.filter(|_| written) {
            let (window, coded) = (s.window.1 - s.window.0, !s.coders.is_empty());
            let (more, piece) = Box::pin(sent_slices(stream, s, chunked, &mut pace, (level, r), (&mut written, &mut cut))).await;
            (bytes, body, data) = (bytes + more, body + piece, data + piece);
            cut |= written && !coded && data as u64 != window;
            if written && !cut && chunked {
                let mut tail = Vec::new();
                trailers = ending(&resp, &mut tail);
                written = send_watched(stream, &[&tail], &mut pace, send_timeout(level)).await;
                bytes += tail.len();
            }
        }
    }
    if before.is_some() {
        data += lead.min(body);
        if written && !cut {
            let after = match &flow { Some(flow) if !level.addition[1].is_empty() => Box::pin(sub_body(server, r, (&level.addition[1], &level.addition[1]), &RefCell::default(), flow)).await, _ => Some(Vec::new()) };
            if let Some(flow) = &flow { flushed((level, r), &resp, (chunked, h2), head_len, bytes).follow(flow, false); }
            if let Some(after) = after {
                let (mut size, mut tail) = (Vec::new(), Vec::new());
                in_chunk(chunked, after.len(), &mut size, &mut tail);
                if chunked { trailers = ending(&resp, &mut tail); }
                after_pace.sent = bytes;
                if size.len() + after.len() + tail.len() > 0 { written = send_watched(stream, &[&size, &after, &tail], &mut after_pace, send_timeout(level)).await; }
                let sent = after_pace.sent - bytes;
                (bytes, body, data) = (bytes + sent, body + sent, data + sent.saturating_sub(size.len()).min(after.len()));
            } else { cut = true; }
        }
    }
    if h2 { (bytes, body) = (bytes.min(head_len).saturating_sub("Transfer-Encoding: chunked\r\n".len()) + data + trailers.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>(), data); }
    if let Some(up) = resp.tunnel.take().filter(|_| written) {
        let (up, url, start) = *up;
        if let Some(tcp) = stream.tcp().filter(|_| level.tcp_nodelay) { set_nodelay(tcp, r); }
        let times = [level.proxy_read_timeout, level.proxy_send_timeout, level.send_timeout].map(|t| Some(t).filter(|t| !t.is_zero()));
        let (passed, late, [received, sent]) = Box::pin(tunnel(stream, up, ahead, times)).await;
        if let Some(t) = resp.upstream_time.as_mut().and_then(|t| t.last_mut()) { t[2] = Some(crate::clock::since(start).as_millis()); }
        if let Some(b) = resp.upstream_bytes.as_mut().and_then(|b| b.last_mut()) { (b[1], b[2]) = (b[1] + received, b[2] + sent); }
        if late { log_at(level, r, "info", &format!("{TIMED_OUT} while proxying upgraded connection"), &url); }
        (bytes, body) = (bytes + passed, body + passed);
    }
    r.shared.sent.set(bytes);
    if written && level.post_action.is_some() { Box::pin(post_action(server, r, level, Some(stream))).await; }
    if resp.body.capacity() >= 1024 { recycle(std::mem::take(&mut resp.body)); }
    if !level.access_log.is_empty() {
        let status = if resp.http09 { 9 } else { resp.logged.unwrap_or(resp.status) };
        let connection = (!multiplexed(&r.line)).then_some(if resp.status == 101 { "upgrade" } else if keepalive { "keep-alive" } else { "close" });
        let sent = Sent { status, bytes, body, complete: written && !cut && !silent && !headed, connection, ..so_far(*resp, trailers) };
        level.access_log.iter().for_each(|log| log.write(level, r, &sent));
        recycle_tries((sent.upstream_addr, sent.upstream_status, sent.upstream_time, sent.upstream_bytes));
    } else { recycle_tries((resp.upstream_addr, resp.upstream_status, resp.upstream_time, resp.upstream_bytes)); }
    if status == 444 || !written && !cut { r.shared.timedout.set(true); }
    r.shared.reset_timedout.set(level.reset_timedout_connection);
    recycle(out);
    let kept = written && keepalive && !silent && !cut && !headed;
    if let Some(tcp) = stream.tcp().filter(|_| kept && level.tcp_nodelay) { set_nodelay(tcp, r); }
    kept.then_some(level.keepalive_timeout)
}

fn without_body(resp: &mut Response) {
    if resp.told.is_none() {
        if resp.status == 204 { resp.ctype = None; }
        else if resp.file.is_some() || resp.len() > 0 { resp.told = Some(Some(resp.len())); }
    }
    resp.body.clear();
    (resp.cached, resp.file, resp.slices) = (None, None, None);
}

struct HeadLines<'a> { out: &'a mut Vec<u8>, fields: &'a mut Option<crate::h2::Answered> }

impl HeadLines<'_> {
    fn add(&mut self, name: &str, value: &[u8]) {
        if let Some(fields) = &mut self.fields { return fields.add(name, value) }
        self.out.reserve(name.len() + value.len() + 4);
        self.out.extend_from_slice(name.as_bytes());
        self.out.extend_from_slice(b": ");
        self.out.extend_from_slice(value);
        self.out.extend_from_slice(b"\r\n");
    }

    fn ready(&mut self, named: usize, line: &str) {
        match &mut self.fields {
            Some(fields) => fields.add(&line[..named], &line.as_bytes()[named + 2..line.len() - 2]),
            None => self.out.extend_from_slice(line.as_bytes()),
        }
    }
}

fn decimal(space: &mut [u8; 20], n: u64) -> &str {
    std::str::from_utf8(digits(space, n)).unwrap_or_default()
}

fn digits(space: &mut [u8; 20], mut n: u64) -> &[u8] {
    let mut at = space.len();
    loop {
        at -= 1;
        space[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break }
    }
    &space[at..]
}

async fn tunnel(client: &mut Stream, mut up: Stream, ahead: &[u8], [read, send_up, send]: [Option<Duration>; 3]) -> (usize, bool, [u64; 2]) {
    let (mut passed, mut late, last) = (0, false, std::cell::Cell::new(Some(Instant::now())));
    let (mut received, sent) = (0, std::cell::Cell::new(0));
    {
        let ((mut from_client, mut to_client), (mut from_up, mut to_up)) = (tokio::io::split(&mut *client), tokio::io::split(&mut up));
        let upward = async {
            let mut buf = vec![0u8; 16384];
            if let Some(late) = send_on(&mut to_up, ahead, send_up, (&last, &sent)).await { return late }
            while let Ok(n @ 1..) = from_client.read(&mut buf).await {
                if last.get().is_some() { last.set(Some(Instant::now())); }
                if let Some(late) = send_on(&mut to_up, &buf[..n], send_up, (&last, &sent)).await { return late }
            }
            false
        };
        let downward = async {
            let mut buf = vec![0u8; 16384];
            while let Ok(n @ 1..) = from_up.read(&mut buf).await {
                last.set(None);
                received += n as u64;
                if !write_all(&mut to_client, &buf[..n], send).await { return }
                passed += n;
                last.set(Some(Instant::now()));
            }
        };
        let silent = async {
            let Some(time) = read else { return std::future::pending().await };
            loop {
                let left = last.get().map_or(time, |at| time.saturating_sub(at.elapsed()));
                if left.is_zero() { return }
                tokio::time::sleep(left).await;
            }
        };
        tokio::select! { l = upward => late = l, () = downward => {} () = silent => late = true }
    }
    client.close();
    up.close();
    (passed, late, [received, sent.get()])
}

async fn send_on<W: AsyncWrite + Unpin>(to: &mut W, mut data: &[u8], time: Option<Duration>, (last, sent): (&std::cell::Cell<Option<Instant>>, &std::cell::Cell<u64>)) -> Option<bool> {
    let mut moved = Instant::now();
    while !data.is_empty() {
        let idle = move || last.get().map_or(moved, |at| at.max(moved)).elapsed();
        match within(time.map(|t| t.saturating_sub(idle())), tokio::io::AsyncWriteExt::write(to, data)).await {
            Some(Ok(n @ 1..)) => { data = &data[n..]; sent.set(sent.get() + n as u64); moved = Instant::now(); if last.get().is_some() { last.set(Some(moved)); } }
            Some(_) => return Some(false),
            None if time.is_some_and(|t| idle() >= t) => return Some(true),
            None => {}
        }
    }
    match within(time, tokio::io::AsyncWriteExt::flush(to)).await { Some(Ok(())) => None, Some(Err(_)) => Some(false), None => Some(true) }
}

async fn post_action(server: &Server, r: &Request, level: &Level, client: Option<&mut Stream>) {
    let Some(url) = &level.post_action else { return };
    let named = server.locations.iter().find(|l| matches!(l.kind, Match::Named) && &l.path == url);
    let mut to = r.clone();
    if named.is_none() { to.redirect(url.split('?').next().unwrap_or_default().to_string(), url.clone()); }
    to.set_internal();
    let found = named.map_or_else(|| located(server, &to, &to.uri), |l| (l.path.as_str(), &l.level, false));
    let (mut resp, at, last) = answer(server, &to, Ok(()), found, client).await;
    drain_slices(at, last.as_deref().unwrap_or(&to), &mut resp).await;
}

fn not_modified(r: &Request, level: &Level, resp: &mut Response) {
    const CONDITIONS: &[&str] = &["if-match", "if-modified-since", "if-none-match", "if-unmodified-since"];
    if resp.status != 200 || resp.unconditional || !r.headers.iter().any(|h| CONDITIONS.iter().any(|c| h.0.eq_ignore_ascii_case(c))) { return; }
    if precondition_fails(r, resp) { return *resp = special(412); }
    let sent = |name: &str| resp.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.clone());
    let (modified, etag) = (sent("last-modified").and_then(|t| expires::http_time(&t)), sent("etag"));
    let (ims, inm) = (header(r, "if-modified-since"), header(r, "if-none-match"));
    let same = |t: &str| level.if_modified_since.zip(modified).is_some_and(|(before, m)| expires::http_time(t).is_some_and(|t| t == m || before && t > m));
    if (ims.is_none() && inm.is_none()) || ims.is_some_and(|t| !same(t)) || inm.is_some_and(|v| !etag_match(v, etag.as_deref(), true)) { return; }
    (resp.status, resp.ctype, resp.body, resp.cached, resp.file, resp.rest, resp.cut, resp.told) = (304, None, Vec::new(), None, None, None, None, None);
    resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("accept-ranges") && !h.0.eq_ignore_ascii_case("content-encoding"));
}

fn precondition_fails(r: &Request, resp: &Response) -> bool {
    if resp.status != 200 || resp.unconditional { return false; }
    let sent = |name: &str| resp.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.as_str());
    header(r, "if-unmodified-since").is_some_and(|t| !sent("last-modified").and_then(expires::http_time).zip(expires::http_time(t)).is_some_and(|(m, t)| t >= m))
        || header(r, "if-match").is_some_and(|v| !etag_match(v, sent("etag"), false))
}

fn range(r: &Request, level: &Level, resp: &mut Response) {
    let ok = resp.status == 200 && resp.ranges && resp.cut.is_none() && !resp.unknown_length && !http09(r.line.as_bytes()) && !resp.http09;
    if !ok { return }
    if level.max_ranges == Some(0) { resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("accept-ranges")); return; }
    let Some((len, asked)) = ranges_asked(r, resp) else { return };
    let ranges = match asked {
        Ok(Some(ranges)) if !(resp.single_range && ranges.len() > 1) && level.max_ranges.is_none_or(|max| ranges.len() <= max) => ranges,
        Ok(_) => return,
        Err(()) => {
            let mut headers = std::mem::take(&mut resp.headers);
            headers.retain(|h| !["etag", "last-modified", "accept-ranges", "content-range"].contains(&h.0.to_ascii_lowercase().as_str()));
            headers.push(("Content-Range".into(), format!("bytes */{len}").into()));
            *resp = Response { headers, ..special(416) };
            return
        }
    };
    resp.status = 206;
    resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("accept-ranges"));
    let given = resp.content_ranges.checked_sub(1).and_then(|n| resp.headers.iter().enumerate().filter(|h| h.1.0.eq_ignore_ascii_case("content-range")).nth(n as usize).map(|h| h.0));
    if let Some(i) = given { resp.headers.remove(i); }
    if let [(start, end)] = ranges[..] {
        resp.headers.insert(given.unwrap_or(resp.headers.len()), ("Content-Range".into(), format!("bytes {start}-{}/{len}", end - 1).into()));
        match &mut resp.file {
            Some(file) => {
                let lead = resp.lead.len() as u64;
                (file.start, file.len) = (file.start + start.saturating_sub(lead), end.saturating_sub(lead) - start.saturating_sub(lead));
                resp.lead.truncate(end.min(lead) as usize);
                resp.lead.drain(..start.min(lead) as usize);
            }
            None if resp.told.is_some() => resp.told = Some(Some((end - start) as usize)),
            None if resp.rest.is_some() => if let Some(rest) = &mut resp.rest { rest.only(start as usize, end as usize); },
            None => (resp.body, resp.cached) = (resp.bytes()[start as usize..end as usize].to_vec(), None),
        }
        return;
    }
    let boundary = format!("{:020}", crate::shm::temp_number(1));
    let ctype = resp.ctype.as_ref().map_or_else(String::new, |t| format!("Content-Type: {t}\r\n"));
    let head = |start: u64, end: u64| format!("\r\n--{boundary}\r\n{ctype}Content-Range: bytes {start}-{}/{len}\r\n\r\n", end - 1);
    if let Some(file) = &mut resp.file {
        let (from, lead) = (file.start, std::mem::take(&mut resp.lead));
        let past = |at: u64| at.saturating_sub(lead.len() as u64);
        let mut parts = ranges.into_iter().map(|(start, end)| ([head(start, end).as_bytes(), &lead[(start - past(start)) as usize..(end - past(end)) as usize]].concat(), from + past(start), past(end) - past(start)));
        if let Some(first) = parts.next() { (resp.lead, file.start, file.len) = first; }
        resp.parts = parts.chain([(format!("\r\n--{boundary}--\r\n").into_bytes(), 0, 0)]).collect();
        resp.ctype = Some(format!("multipart/byteranges; boundary={boundary}").into());
        return;
    }
    let mut body = Vec::new();
    for (start, end) in ranges {
        body.extend_from_slice(head(start, end).as_bytes());
        body.extend_from_slice(resp.bytes().get(start as usize..end as usize).unwrap_or_default());
    }
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (resp.body, resp.cached, resp.ctype) = (body, None, Some(format!("multipart/byteranges; boundary={boundary}").into()));
}

fn ranges_asked(r: &Request, resp: &Response) -> Option<(u64, Result<Option<Vec<(u64, u64)>>, ()>)> {
    let spec = header(r, "range").filter(|v| v.len() > 6 && v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("bytes="))).map(|v| v[6..].trim())?;
    let sent = |name: &str| resp.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.clone());
    let same = |v: &str| if v.len() >= 2 && v.ends_with('"') { sent("etag").as_deref() == Some(v) } else { sent("last-modified").and_then(|t| expires::http_time(&t)).is_some_and(|t| expires::http_time(v) == Some(t)) };
    if !header(r, "if-range").is_none_or(same) { return None; }
    let len = resp.told.flatten().or(resp.rest.as_ref().and_then(|rest| rest.length)).unwrap_or(resp.len()) as u64;
    Some((len, byte_ranges(spec, len)))
}

fn byte_ranges(spec: &str, len: u64) -> Result<Option<Vec<(u64, u64)>>, ()> {
    let b = spec.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let spaces = |i: &mut usize| while at(*i) == b' ' { *i += 1 };
    let number = |i: &mut usize| {
        if !at(*i).is_ascii_digit() { return Err(()) }
        let mut n: u64 = 0;
        while at(*i).is_ascii_digit() {
            n = n.checked_mul(10).and_then(|n| n.checked_add(u64::from(at(*i) - b'0'))).filter(|&n| n <= i64::MAX as u64).ok_or(())?;
            *i += 1;
        }
        Ok(n)
    };
    let (mut i, mut ranges, mut size) = (0, Vec::new(), 0u64);
    loop {
        spaces(&mut i);
        let suffix = at(i) == b'-';
        let mut start = 0;
        if suffix { i += 1 } else {
            start = number(&mut i)?;
            spaces(&mut i);
            if at(i) != b'-' { return Err(()) }
            i += 1;
            spaces(&mut i);
        }
        let end = if !suffix && matches!(at(i), b',' | 0) { len } else {
            let n = number(&mut i)?;
            spaces(&mut i);
            if !matches!(at(i), b',' | 0) { return Err(()) }
            if suffix { start = len.saturating_sub(n); len } else { n.saturating_add(1).min(len) }
        };
        if start < end { ranges.push((start, end)); size += end - start; } else if start == 0 { return Ok(None) }
        if at(i) != b',' { break }
        i += 1;
    }
    if ranges.is_empty() { return Err(()) }
    let parts = 256 * ranges.len() as u64;
    Ok(Some(ranges).filter(|_| size <= len && size.saturating_add(parts) <= len.saturating_add(4096)))
}

fn etag_match(list: &str, etag: Option<&str>, weak: bool) -> bool {
    if list == "*" { return true; }
    let Some(etag) = etag else { return false };
    let bare = |v: &[u8]| if weak && v.len() > 2 && v.starts_with(b"W/") { 2 } else { 0 };
    let etag = &etag.as_bytes()[bare(etag.as_bytes())..];
    let mut rest = list.as_bytes();
    while !rest.is_empty() {
        rest = &rest[bare(rest)..];
        if etag.len() > rest.len() { return false; }
        if let Some(after) = rest.strip_prefix(etag) {
            rest = &after[after.iter().take_while(|&&c| matches!(c, b' ' | b'\t')).count()..];
            if matches!(rest.first(), None | Some(b',')) { return true; }
        }
        let next = rest.iter().skip_while(|&&c| c != b',').skip_while(|&&c| matches!(c, b' ' | b'\t' | b',')).count();
        rest = &rest[rest.len() - next..];
    }
    false
}

fn streams(r: &Request, resp: &Response) -> bool {
    resp.rest.is_some() && r.method != "HEAD" && ![204, 304, 444, 499].contains(&resp.status)
}

fn coded(resp: &mut Response, coder: Coder) {
    recoded(resp);
    resp.unknown_length = true;
    code_with(resp, coder);
}

fn code_with(resp: &mut Response, coder: Coder) {
    match (&mut resp.rest, &mut resp.file, &mut resp.slices) { (Some(rest), ..) => rest.coder = Some(Box::new(coder)), (_, Some(file), _) => file.coder = Some(Box::new(coder)), (_, _, Some(s)) => slice_coded(&mut resp.body, s, coder), _ => {} }
}

async fn pass<E: FnOnce(&Response, &mut Vec<u8>) -> Vec<(String, String)>>(stream: &mut Stream, rest: Box<Rest>, resp: &mut Response, head: (&[u8], bool), mut pace: Pace, of: (&Level, &Request), ending: E) -> (bool, (usize, usize), Vec<(String, String)>) {
    let (mut rest, mut read, mut passed, mut trailers) = (Some(rest), 0, 0, Vec::new());
    let ending = |resp: &Response, to: &mut Vec<u8>| trailers = ending(resp, to);
    let written = tokio::select! {
        biased;
        written = pass_pieces(stream, (&mut rest, &mut read, &mut passed), resp, head, &mut pace, of, ending) => written.unwrap_or_else(|| {
            if pace.sent == 0 { resp.status = 499; }
            let action = |rest: &Rest| if rest.sizes.is_err() && pace.sent > 0 { "sending to client" } else { "reading upstream" };
            if let Some((rest, gone)) = rest.as_ref().and_then(|rest| Some((rest, client_gone(stream, action(rest))?))) { log_at(of.0, of.1, "info", &gone, &rest.url()); }
            false
        }),
        () = halted() => false,
    };
    if let Some(mut rest) = rest { note(resp, &mut rest, read); }
    (written, (pace.sent, passed), trailers)
}

async fn pass_whole(stream: &mut Stream, mut rest: Box<Rest>, resp: &mut Response, head: &[u8], mut pace: Pace, level: &Level) -> (bool, (usize, usize)) {
    let (answer, end) = (std::mem::take(&mut rest.answer), rest.end);
    note(resp, &mut rest, answer.len() - end);
    resp.cut = None;
    rest.give_back(true, true);
    let parts = [head, &answer[end..]];
    let written = match send_now(stream, &parts, &mut pace).await {
        Some(sent) => sent,
        None => Box::pin(send_the_rest(stream, &parts, &mut pace, send_timeout(level))).await.unwrap_or_else(|| {
            if pace.sent == 0 { resp.status = 499; }
            false
        }),
    };
    recycle(answer);
    (written, (pace.sent, pace.sent.saturating_sub(head.len())))
}

async fn send_the_rest<const N: usize>(stream: &mut Stream, parts: &[&[u8]; N], pace: &mut Pace, time: Option<Duration>) -> Option<bool> {
    let client = RefCell::new(stream);
    let (mut to, watched) = (Writing(&client), Writing(&client));
    tokio::select! {
        biased;
        sent = send_from(&mut to, parts, pace.sent, pace, time) => Some(sent),
        () = watched.gone() => None,
        () = halted() => Some(false),
    }
}

struct Late(Option<Box<Store>>);

impl Late {
    fn put(&mut self) {
        if let Some(store) = self.0.take() { store.put(); }
    }
}

impl Drop for Late {
    fn drop(&mut self) {
        self.put();
    }
}

struct Incoming<'a> { rest: &'a mut Option<Box<Rest>>, read: &'a mut usize, resp: &'a mut Response, buffers: Buffers, spool: Spool<'a>, of: (&'a Level, &'a Request), buf: Vec<u8>, intake: Intake, came: bool, ended: bool, failed: bool, malformed: bool, unbuffered: bool, why: String, late: Late }

impl Incoming<'_> {
    async fn next(&mut self, waits: bool) -> bool {
        let Some(from) = self.rest.as_mut() else { return false };
        let size = from.sizes.map_or_else(|n| n, |s| 65536.min(s.first.saturating_add(s.count.saturating_mul(s.size)))).max(1);
        let part = if self.intake.rate > 0 { self.buffers.at_once() } else { self.buffers.room() }.min(size);
        self.buf.clear();
        if self.buf.capacity() == 0 { self.buf = body_buffer(); }
        let got = if waits {
            read_piece(&mut from.conn.as_mut().unwrap().stream, &mut self.buf, part, (&mut self.intake, *self.read), from.wait, from.slot.as_ref()).await
        } else {
            match at_once(read_more(&mut from.conn.as_mut().unwrap().stream, &mut self.buf, part)).await { Some(got) => got, None => return false }
        };
        let part = &self.buf[..];
        self.ended = !matches!(got, Ok(1..));
        let closed = got.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof) && matches!(from.conn, Some(Conn { stream: Stream::Fastcgi(_), .. }));
        let all = got.is_ok() || self.came || closed;
        self.failed = got.is_err();
        self.malformed |= got.as_ref().is_err_and(crate::fastcgi::Invalid::is);
        if let Err(e) = &got { self.why = read_failed(if self.unbuffered { "recv" } else { "readv" }, e); }
        let n = got.unwrap_or(0);
        *self.read += n;
        if from.store.is_some() { from.keep(&part[..n]); }
        self.buffers.take(&part[..n]);
        self.came = true;
        if let Some(slot) = from.slot.as_ref().filter(|_| self.ended && !self.failed) { (self.failed, self.malformed) = ended_over_h2(slot); }
        if self.ended && all { self.buffers.let_go(); }
        if self.ended && !all {
            self.buffers.drop_held(self.spool.left() == 0);
            self.spool.drop_unseen();
        }
        true
    }

    fn pause(&mut self) -> bool {
        if !self.ended { self.buffers.pause(); self.stand(); }
        self.malformed |= self.buffers.came() == Came::Malformed;
        self.ended |= self.buffers.came() != Came::More;
        self.came = false;
        self.ended
    }

    fn stand(&mut self) {
        let Some(Conn { stream: Stream::Fastcgi(stdout), .. }) = self.rest.as_ref().and_then(|from| from.conn.as_ref()) else { return };
        if let Some(standing) = stdout.standing() { self.buffers.stand(standing); }
    }

    async fn finish(&mut self) {
        let Some(from) = self.rest.as_mut() else { return };
        self.resp.cut = self.buffers.cut(self.failed).then(|| Box::new(Cut { length: from.length, malformed: self.malformed, failed: None }));
        if let Some(t) = from.trailers.as_ref().filter(|_| self.resp.cut.is_none()) { t.take(&mut from.conn.as_mut().unwrap().stream, Some(from.wait.unwrap_or_default())).await; }
        let (level, r) = self.of;
        let kept = self.buffers.trailers();
        if !kept.is_empty() { *r.shared.trailers.borrow_mut() = kept.into_iter().filter(|(n, _)| !hidden(&level.proxy_hide_header, &level.proxy_pass_header, n)).collect(); }
        if self.resp.cut.is_none() { from.keep(&[]); }
        self.late.0 = from.whole_store().filter(|_| self.resp.cut.is_none());
        note(self.resp, from, *self.read);
        self.log();
        if let Some(rest) = self.rest.take() { rest.give_back(self.buffers.came() == Came::Whole { followed: false }, self.resp.cut.is_none()); }
        recycle_body(std::mem::take(&mut self.buf));
    }

    fn log(&self) {
        let Some(from) = self.rest.as_ref() else { return };
        let failed = from.slot.as_ref().filter(|slot| slot.lock().unwrap().end == crate::h2::End::Failed).map(failed_over_h2);
        let (severity, msg) = match self.buffers.came() {
            _ if failed.is_some() => ("error", failed.as_deref().unwrap_or_default()),
            _ if self.malformed && self.why.is_empty() => ("error", "upstream sent invalid chunked response"),
            Came::Whole { followed: true } if from.slot.is_none() => ("warn", if from.chunked { "upstream sent data after final chunk" } else { MORE }),
            _ if self.resp.cut.is_none() => return,
            _ if self.why.is_empty() => ("error", PREMATURE),
            _ => ("error", self.why.as_str()),
        };
        let with_head = self.unbuffered && *self.read == from.answer.len() - from.end && (self.malformed && self.why.is_empty() || severity == "warn");
        log_at(self.of.0, self.of.1, severity, &format!("{msg} while {}", if with_head { READING_HEAD } else { "reading upstream" }), &from.url());
    }

    async fn ahead(&mut self) -> Result<(), Option<bool>> {
        if self.ended { self.finish().await; self.late.put(); }
        if self.ended || self.unbuffered { std::future::pending::<()>().await; }
        let paced = self.intake.rate > 0;
        while self.buffers.came() == Came::More && !self.ended {
            if self.buffers.room() == 0 && !self.to_file()? {
                if self.came { break }
                std::future::pending::<()>().await;
            }
            if self.came && paced || !self.next(!self.came).await { break }
        }
        if self.pause() { self.finish().await; self.late.put(); }
        if self.malformed { Err(Some(true)) } else { Ok(()) }
    }

    fn to_file(&mut self) -> Result<bool, Option<bool>> {
        let (end, buffers) = self.buffers.for_file(self.spool.room().min(self.spool.at_once as u64));
        if end == 0 { return Ok(false) }
        let (severity, msg) = match self.spool.write(&self.buffers.data[..end], buffers) {
            Ok(None) => ("", String::new()),
            Ok(Some(path)) => ("warn", format!("an upstream response is buffered to a temporary file {}", path_text(&path))),
            Err(msg) => ("crit", msg),
        };
        if !severity.is_empty() {
            let url = self.rest.as_ref().map_or_else(String::new, |rest| rest.url());
            log_at(self.of.0, self.of.1, severity, &format!("{msg} while reading upstream"), &url);
        }
        if severity == "crit" { return Err(Some(false)) }
        self.buffers.in_file(end);
        Ok(true)
    }
}

async fn behind<const N: usize>(stream: &mut Stream, parts: &[&[u8]; N], mut from: usize, pace: &mut Pace, incoming: &mut Incoming<'_>) -> Result<(), Option<bool>> {
    let (total, time) = (parts.iter().map(|p| p.len()).sum::<usize>(), send_timeout(incoming.of.0));
    let client = RefCell::new(stream);
    let (mut to, watched) = (Writing(&client), Writing(&client));
    let mut gone = std::pin::pin!(watched.gone());
    loop {
        let before = pace.sent;
        let wrote = tokio::select! {
            biased;
            wrote = write_some(&mut to, parts, from, pace, time) => { if !wrote { return Err(Some(false)) } true }
            read = incoming.ahead() => { read?; false }
            () = &mut gone => return Err(None),
        };
        from += pace.sent - before;
        if wrote && from >= total { return Ok(()) }
    }
}

async fn pass_pieces(stream: &mut Stream, (rest, read, passed): (&mut Option<Box<Rest>>, &mut usize, &mut usize), resp: &mut Response, (mut head, chunked): (&[u8], bool), pace: &mut Pace, of: (&Level, &Request), ending: impl FnOnce(&Response, &mut Vec<u8>)) -> Option<bool> {
    let Some(from) = rest.as_mut() else { return Some(true) };
    let (level, time) = (of.0, send_timeout(of.0));
    let (mut size, mut tail, mut lent, mut ending) = (Vec::new(), Vec::new(), Vec::new(), Some(ending));
    let body = Body::new(from.framed().map(|n| n as u64), from.chunked).keep_trailers(level.proxy_pass_trailers);
    let whole_at = from.whole().filter(|_| from.slot.is_some());
    let mut buffers = Buffers::new(body, from.slot.is_some(), from.sizes.ok(), from.end, body_buffer());
    if let Some(((start, _), length)) = from.part.zip(from.length) { buffers.only(start, length); }
    let (mut coder, unbuffered, rate) = (from.coder.take(), from.sizes.is_err(), from.rate);
    let came = from.answer.len() > from.end;
    let alone = unbuffered && !came;
    *read = from.answer.len() - from.end;
    buffers.late = rate > 0;
    buffers.take(&from.answer[from.end..]);
    let spool = match (level.scgi, level.uwsgi) {
        _ if resp.fastcgi => Spool::new((&level.fastcgi_temp_path, &level.fastcgi_temp_levels), level.fastcgi_max_temp_file_size, level.fastcgi_temp_file_write_size.unwrap_or(2 * level.fastcgi_buffer_size.max(level.fastcgi_buffers.1))),
        (true, _) => Spool::new((&level.scgi_temp_path, &level.scgi_temp_levels), level.scgi_max_temp_file_size, level.scgi_temp_file_write_size.unwrap_or(2 * level.scgi_buffer_size.max(level.scgi_buffers.1))),
        (_, true) => Spool::new((&level.uwsgi_temp_path, &level.uwsgi_temp_levels), level.uwsgi_max_temp_file_size, level.uwsgi_temp_file_write_size.unwrap_or(2 * level.uwsgi_buffer_size.max(level.uwsgi_buffers.1))),
        _ => Spool::new((&level.proxy_temp_path, &level.proxy_temp_levels), level.proxy_max_temp_file_size, level.proxy_temp_file_write_size.unwrap_or(2 * level.proxy_buffer_size.max(level.proxy_buffers.1))),
    };
    let intake = Intake::new(rate, *read);
    let mut incoming = Incoming { rest, read, resp, buffers, spool, of, buf: Vec::new(), intake, came, ended: false, failed: false, malformed: false, unbuffered, why: String::new(), late: Late(None) };
    incoming.stand();
    let postponed = !matches!(stream, Stream::Pipe(_)) && (head.len() as u64) < level.postpone_output && (!unbuffered || came);
    while incoming.rest.is_some() {
        while incoming.buffers.came() == Came::More && !incoming.ended {
            if incoming.buffers.room() == 0 || incoming.came && (unbuffered || rate > 0 || whole_at.is_some_and(|n| *incoming.read >= n)) { break }
            if incoming.came {
                if !incoming.next(false).await { break }
                continue
            }
            if !postponed && !head.is_empty() {
                let mut part: &[u8] = &[];
                if let Some(c) = coder.as_mut().filter(|_| alone) {
                    let _ = c.code(&[], true, false);
                    part = c.ready();
                }
                in_chunk(chunked, part.len(), &mut size, &mut tail);
                if !send(stream, &[head, &size, part, &tail], pace, time).await { return Some(false) }
                *passed += part.len();
                if let Some(c) = &mut coder { c.written(); }
                if let Some(tcp) = stream.tcp().filter(|_| level.tcp_nodelay) { set_nodelay(tcp, of.1); }
                head = &[];
            }
            unless_aborted(level, stream, std::pin::pin!(incoming.next(true))).await?;
        }
        if incoming.pause() { unless_aborted(level, stream, std::pin::pin!(incoming.finish())).await?; }
        if incoming.malformed { return Some(true) }
        while !lent.is_empty() || incoming.spool.left() > 0 || incoming.buffers.ready > 0 || incoming.ended && ending.is_some() {
            if pace.until.is_some_and(|until| !incoming.ended && !unbuffered && until > Instant::now()) {
                if let Err(written) = Box::pin(behind(stream, &[], 0, pace, &mut incoming)).await { return written }
                continue
            }
            if lent.is_empty() && incoming.spool.left() > 0 {
                if let Err(msg) = incoming.spool.read(&mut lent) {
                    log_at(level, of.1, "crit", &format!("{msg} while sending to client"), "");
                    return Some(false)
                }
            }
            let mut owned = !lent.is_empty();
            let end = if owned { 0 } else { incoming.buffers.part(incoming.ended || !chunked && pace.rate == 0) };
            let mut part: &[u8] = if owned { &lent } else { &incoming.buffers.data[..end] };
            let (mut goes, mut last) = (true, incoming.ended && incoming.spool.left() == 0 && (!owned || incoming.buffers.ready == 0));
            if let Some(c) = &mut coder {
                let failed = |error| Some(Box::new(Cut { length: None, malformed: false, failed: Some(error) }));
                let flush = unbuffered && !part.is_empty();
                let all = match c.code(part, flush, last && incoming.resp.cut.is_some()) {
                    Ok(all) => all,
                    Err(error) => {
                        incoming.resp.cut = failed(error);
                        return Some(!matches!(stream, Stream::Pipe(_)) || send(stream, &[head], pace, time).await);
                    }
                };
                if all { release(&mut incoming.buffers, &mut lent, owned, end); } else if !owned { incoming.buffers.lend(end, &mut lent); }
                last &= all;
                goes = last;
                if last && incoming.resp.cut.is_none() { if let Err(error) = c.end() { (incoming.resp.cut, goes) = (failed(error), matches!(stream, Stream::Pipe(_))); } }
                part = c.ready();
                goes |= !part.is_empty() || all && flush && !head.is_empty();
            }
            in_chunk(chunked, part.len(), &mut size, &mut tail);
            if let Some(ending) = ending.take_if(|_| last) { if chunked && incoming.resp.cut.is_none() { ending(incoming.resp, &mut tail); } }
            if goes {
                let (before, lead, mut length) = (pace.sent, head.len() + size.len(), part.len());
                if last && ends_after_the_store(!tail.is_empty(), lead + length, level.postpone_output) { incoming.late.put(); }
                let sent = {
                    let (parts, late) = ([head, &size, part, &tail], &mut incoming.late);
                    let mut sending = std::pin::pin!(send_now(stream, &parts, pace));
                    std::future::poll_fn(|cx| { let sent = sending.as_mut().poll(cx); late.put(); sent }).await
                };
                let written = match sent {
                    Some(sent) => if sent { Ok(()) } else { Err(Some(false)) },
                    None => {
                        let (mut done, mut first) = (pace.sent - before, [head, size.as_slice()]);
                        let part = if let Some(c) = &coder { c.ready() } else {
                            if !owned {
                                let (data, mut whole) = (done.saturating_sub(lead).min(end), 0);
                                length = if incoming.ended { end } else { incoming.buffers.part_of(data).min(end) };
                                if !incoming.ended { whole = incoming.buffers.whole(data); }
                                if whole > 0 {
                                    incoming.buffers.written(whole);
                                    (done, first) = (done - lead - whole, [&[][..]; 2]);
                                }
                                if lent.capacity() == 0 { lent = body_buffer(); }
                                incoming.buffers.lend(length - whole, &mut lent);
                                owned = true;
                            }
                            &lent
                        };
                        Box::pin(behind(stream, &[first[0], first[1], part, &tail], done, pace, &mut incoming)).await
                    }
                };
                *passed += (pace.sent - before).saturating_sub(lead).min(length);
                if let Err(written) = written { return written }
                if let Some(tcp) = stream.tcp().filter(|_| level.tcp_nodelay && !head.is_empty() && !last) { set_nodelay(tcp, of.1); }
                head = &[];
            }
            match &mut coder { Some(c) => c.written(), None => release(&mut incoming.buffers, &mut lent, owned, end) }
        }
    }
    recycle_body(std::mem::take(&mut incoming.buffers.data));
    recycle_body(lent);
    Some(true)
}

fn ends_after_the_store(chunked: bool, unsent: usize, postponed: u64) -> bool {
    chunked || (unsent as u64) < postponed
}

async fn unless_aborted<F: Future>(level: &Level, client: &Stream, f: F) -> Option<F::Output> {
    if ignores_client_abort(level) { return Some(f.await) }
    unless_closed(client, f).await
}

fn ignores_client_abort(level: &Level) -> bool {
    if level.memcached.is_some() { false } else if level.fastcgi.is_some() { level.fastcgi_ignore_client_abort } else if level.scgi { level.scgi_ignore_client_abort } else if level.uwsgi { level.uwsgi_ignore_client_abort } else { level.proxy_ignore_client_abort }
}

fn release(buffers: &mut Buffers, lent: &mut Vec<u8>, owned: bool, end: usize) {
    if owned {
        lent.clear();
        buffers.returned();
    } else {
        buffers.written(end);
    }
}

fn in_chunk(chunked: bool, length: usize, before: &mut Vec<u8>, after: &mut Vec<u8>) {
    before.clear();
    after.clear();
    if chunked && length > 0 {
        let _ = write!(before, "{length:x}\r\n");
        after.extend_from_slice(b"\r\n");
    }
}

#[derive(Clone)]
struct Pace { rate: i64, after: i64, start: i64, sent: usize, until: Option<Instant> }

impl Pace {
    fn new(rate: u64, after: u64, start: i64) -> Pace {
        let start = if rate == 0 { 0 } else { start };
        Pace { rate: rate as i64, after: after as i64, start, sent: 0, until: None }
    }

    async fn allowed(&mut self, left: usize) -> usize {
        while self.rate != 0 {
            if let Some(until) = self.until {
                tokio::time::sleep_until(until.into()).await;
                self.until = None;
            } else {
                let limit = self.rate * (seconds() - self.start + 1) - (self.sent as i64 - self.after);
                if limit > 0 || left == 0 { return left.min(limit.max(0) as usize) }
                self.until = Some(Instant::now() + Duration::from_millis((-limit * 1000 / self.rate + 1) as u64));
            }
        }
        left
    }

    fn wrote(&mut self, n: usize) {
        let paced = |sent: usize| (sent as i64 - self.after).max(0);
        let before = paced(self.sent);
        self.sent += n;
        if self.rate != 0 {
            let delay = (paced(self.sent) - before) * 1000 / self.rate;
            if delay > 0 { self.until = Some(Instant::now() + Duration::from_millis(delay as u64)); }
        }
    }
}

fn now() -> Duration {
    crate::clock::now()
}

fn seconds() -> i64 {
    now().as_secs() as i64
}

async fn send<const N: usize>(stream: &mut Stream, parts: &[&[u8]; N], pace: &mut Pace, time: Option<Duration>) -> bool {
    send_from(stream, parts, 0, pace, time).await
}

async fn send_from<S: AsyncWrite + Unpin + Flush, const N: usize>(stream: &mut S, parts: &[&[u8]; N], mut from: usize, pace: &mut Pace, time: Option<Duration>) -> bool {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    loop {
        let before = pace.sent;
        if !write_some(stream, parts, from, pace, time).await { return false }
        from += pace.sent - before;
        if from >= total { return true }
    }
}

async fn write_some<S: AsyncWrite + Unpin + Flush, const N: usize>(stream: &mut S, parts: &[&[u8]; N], from: usize, pace: &mut Pace, time: Option<Duration>) -> bool {
    let total = parts.iter().map(|p| p.len()).sum::<usize>();
    let to = if from < total || total == 0 { from + pace.allowed(total - from).await } else { total };
    if from < to {
        let (mut at, mut used, mut bufs) = (0, 0, [std::io::IoSlice::new(&[]); N]);
        for p in parts {
            let (start, end) = (from.max(at), to.min(at + p.len()));
            if start < end {
                bufs[used] = std::io::IoSlice::new(&p[start - at..end - at]);
                used += 1;
            }
            at += p.len();
        }
        let Some(n) = crate::stream::write_once(stream, &bufs[..used], time).await else { return false };
        pace.wrote(n);
        if from + n < total && pace.rate == 0 { return true }
    }
    !stream.needs_flush() || matches!(within(time, tokio::io::AsyncWriteExt::flush(stream)).await, Some(Ok(())))
}

async fn send_watched<const N: usize>(stream: &mut Stream, parts: &[&[u8]; N], pace: &mut Pace, time: Option<Duration>) -> bool {
    let start = pace.sent;
    if let Some(sent) = send_now(stream, parts, pace).await { return sent }
    let client = RefCell::new(stream);
    let (mut to, watched) = (Writing(&client), Writing(&client));
    tokio::select! { biased; sent = send_from(&mut to, parts, pace.sent - start, pace, time) => sent, () = watched.gone() => false }
}

fn poll_parts<const N: usize>(stream: &mut Stream, cx: &mut std::task::Context, parts: &[&[u8]; N]) -> Poll<std::io::Result<usize>> {
    let (mut used, mut bufs) = (0, [std::io::IoSlice::new(&[]); N]);
    for p in parts.iter().filter(|p| !p.is_empty()) {
        bufs[used] = std::io::IoSlice::new(p);
        used += 1;
    }
    std::pin::Pin::new(stream).poll_write_vectored(cx, &bufs[..used])
}

async fn send_now<const N: usize>(stream: &mut Stream, parts: &[&[u8]; N], pace: &mut Pace) -> Option<bool> {
    let start = pace.sent;
    if pace.rate == 0 && !stream.needs_flush() {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let first = std::future::poll_fn(|cx| Poll::Ready(if total == 0 { Poll::Pending } else { poll_parts(stream, cx, parts) })).await;
        match first {
            Poll::Ready(Ok(0)) => return Some(false),
            Poll::Ready(Ok(n)) => {
                pace.sent += n;
                if n == total { return Some(true) }
            }
            Poll::Ready(Err(e)) if e.kind() != std::io::ErrorKind::Interrupted => return Some(false),
            _ => {}
        }
    }
    loop {
        let sent = at_once(std::pin::pin!(send_from(stream, parts, pace.sent - start, pace, None))).await;
        if sent.is_some() || tokio::task::coop::has_budget_remaining() { return sent }
        tokio::task::yield_now().await;
    }
}

fn keeps_alive(r: &Request, level: &Level) -> bool {
    let (post, safari) = (r.method == "POST" && level.keepalive_disable_msie6, level.keepalive_disable_safari);
    let limits = !level.keepalive_timeout.is_zero() && r.requests < level.keepalive_requests && crate::clock::since(r.connected) <= level.keepalive_time;
    limits && (!post && !safari || { let is = browser(header(r, "user-agent").unwrap_or_default()); !(post && is.0) && !(safari && is.1) })
}

fn refresh(resp: &mut Response) {
    let Some(at) = resp.headers.iter().position(|h| h.0.eq_ignore_ascii_case("location")) else { return };
    let location = resp.headers.remove(at).1;
    const ESCAPED: [u32; 8] = [0xffffffff, 0x50000085, 0x50000000, 0xd8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
    let mut body = b"<html><head><meta http-equiv=\"Refresh\" content=\"0; URL=".to_vec();
    for c in location.bytes() {
        if ESCAPED[usize::from(c >> 5)] & (1 << (c & 0x1f)) != 0 { body.extend_from_slice(format!("%{c:02X}").as_bytes()) } else { body.push(c) }
    }
    body.extend_from_slice(b"\"></head><body></body></html>\r\n");
    resp.headers.retain(|h| !["accept-ranges", "last-modified", "etag", "content-length"].iter().any(|n| h.0.eq_ignore_ascii_case(n)));
    (resp.status, resp.ctype, resp.body, resp.cached, resp.status_line) = (200, Some("text/html".into()), body, None, None);
}

fn browser(ua: &str) -> (bool, bool) {
    let b = ua.as_bytes();
    let has = |h: &[u8], n: &[u8]| h.windows(n.len()).any(|w| w == n);
    let msie = b.windows(5).position(|w| w == b"MSIE ").filter(|i| i + 7 < b.len());
    let opera = has(b, b"Opera");
    let msie6 = !opera && msie.is_some_and(|i| b[i + 6] == b'.' && (matches!(b[i + 5], b'4' | b'5') || b[i + 5] == b'6' && !has(&b[i + 8..], b"SV1")));
    let other = has(b, b"Gecko/") || has(b, b"Chrome/");
    (msie6, msie.is_none() && !opera && !other && has(b, b"Safari/") && has(b, b"Mac OS X"))
}

async fn answer<'a, 'r>(server: &'a Server, r: &'r Request, parsed: Result<(), u16>, found: Found<'a>, mut client: Option<&mut Stream>) -> (Box<Response>, &'a Level, Option<Box<Request>>) {
    let mut to = Cow::Borrowed(r);
    let rewrite = !server.level.script.is_empty() && !(server.named && server.locations.iter().any(|l| matches!(l.kind, Match::Named) && std::ptr::eq(&l.level, found.1)));
    let (mut resp, mut level, moved) = match parsed {
        Ok(()) if rewrite => match server_rewrite(server, &mut to, found) {
            Ok(found) => Box::pin(respond(server, &to, parsed, found, client.as_deref_mut())).await,
            Err((resp, level)) => (resp, level, None),
        },
        _ => Box::pin(respond(server, &to, parsed, found, client.as_deref_mut())).await,
    };
    if let Some(moved) = moved { to = Cow::Owned(moved); }
    let mut redirects = 0;
    while let Some(internal) = resp.internal.take() {
        let (target, goal) = *internal;
        redirects += 1;
        to.set_internal();
        let proxied = resp.proxied;
        if resp.upstream_addr.is_some() { pass_states(&mut resp, to.to_mut()); }
        if proxied { to.to_mut().upstream = std::mem::take(&mut resp.upstream); }
        let kept = (proxied || !resp.headers.is_empty() || resp.ctype.is_some()).then(|| (std::mem::take(&mut resp.headers), resp.ctype.take()));
        let to_named = matches!(goal, Goal::Named);
        let named = server.locations.iter().find(|l| to_named && matches!(l.kind, Match::Named) && l.path == target);
        let rewritten = std::mem::take(&mut resp.rewritten);
        let unnamed = named.is_none() && to_named;
        let found = if let Some(l) = named { Ok((l.path.as_str(), &l.level, false)) } else {
            let next = to.to_mut();
            if resp.as_get && next.method != "HEAD" { next.method = "GET".to_string(); }
            let uri = match goal { Goal::Uri(uri) => uri, Goal::Named => target.split('?').next().unwrap_or_default().to_string() };
            next.redirect(uri, target);
            let found = located(server, &to, &to.uri);
            if rewritten || redirects > 10 { Ok(found) } else { server_rewrite(server, &mut to, found) }
        };
        let moved;
        (resp, level, moved) = match found {
            _ if redirects > 10 || unnamed => (Box::new(special(500)), level, None),
            Ok(found) => Box::pin(respond(server, &to, Ok(()), found, client.as_deref_mut())).await,
            Err((resp, level)) => (resp, level, None),
        };
        if let Some(moved) = moved { to = Cow::Owned(moved); }
        if let Some((headers, ctype)) = kept {
            resp.headers.splice(0..0, headers);
            if let Some(ctype) = ctype.filter(|_| resp.status < 300) { resp.ctype = Some(ctype); }
            if proxied || resp.upstream.is_empty() { resp.upstream = to.upstream.clone(); }
        }
    }
    (resp, level, match to { Cow::Borrowed(_) => None, Cow::Owned(to) => Some(Box::new(to)) })
}

fn server_rewrite<'a>(server: &'a Server, to: &mut Cow<'_, Request>, found: Found<'a>) -> Result<Found<'a>, (Box<Response>, &'a Level)> {
    if server.level.script.is_empty() { return Ok(found); }
    to.shared.referers.set(server.level.referers.as_ref());
    to.shared.browser.set(server.level.browser.as_ref());
    uninitialized_warn(&**to, server, &server.level);
    to.shared.secure_link.set(server.level.secure_link.as_ref());
    to.shared.userid.set(Some(&server.level.userid));
    keep_files(server, &server.level, "", to);
    let mut s = Script { proxied: false, ..Script::new(&server.level, false) };
    let stop = script(to, &server.level.script, &mut s);
    match ended(to, s.level, stop) {
        Some(resp) => { to.shared.unlocated.set(false); Err((resp, s.level)) }
        None if s.moved => Ok(located(server, to, &to.uri)),
        None => Ok(found),
    }
}

fn ended(to: &Request, level: &Level, stop: Stop<'_>) -> Option<Box<Response>> {
    match stop {
        Stop::Return(code, text) => Some(Box::new(returned(to, level, code, text))),
        Stop::Answer(resp) => Some(resp),
        Stop::No | Stop::Yes => None,
    }
}

pub(crate) struct Scope<'l, 'a, 'b, K: Run> {
    pub to: &'a mut Cow<'b, Request>,
    pub level: &'l LevelOf<K>,
    pub now: crate::vars::Now,
}

impl<'l, K: Run> At<'l, K> for Scope<'l, '_, '_, K> {
    fn enter(&mut self, level: &'l LevelOf<K>) {
        self.level = level;
    }
}

impl<K: Run> Values for Scope<'_, '_, '_, K> {
    fn value(&self, var: &crate::vars::Var) -> Value {
        var.value(self.to, &Sent::default(), &self.now).map_or(Value::NotFound, Value::Known)
    }

    fn put(&self, var: &crate::vars::Var, out: &mut String) -> bool {
        crate::vars::put(var, self.to, out)
    }
}

impl<K: Run> Env for Scope<'_, '_, '_, K> {
    fn set_var(&mut self, name: &str, value: Value) {
        let value = match value { Value::Known(b) => crate::vars::text(&b), Value::NotFound | Value::Unknown => String::new() };
        match name {
            "limit_rate" => if let Ok(rate) = crate::conf::size(&value) { self.to.shared.limit_rate.set(rate); },
            _ => self.to.set_var(name, value),
        }
    }

    fn set_text(&mut self, name: &str, value: String) {
        if name == "limit_rate" || !crate::vars::plain(value.as_bytes()) { return self.set_var(name, Value::Known(crate::vars::bytes(&value))) }
        self.to.set_var(name, value);
    }

    fn matched(&mut self, re: &twinx_engine::pattern::Regex, caps: &twinx_engine::pattern::Captures) {
        self.to.set_captures(re, caps);
    }

    fn matches(&mut self, re: &twinx_engine::pattern::Regex, steps: &Steps) -> Result<bool, Failed> {
        let caps = re.captures(&self.to.uri, steps)?;
        match &caps { Some(caps) => self.to.set_captures(re, caps), None => self.to.clear_captures() }
        Ok(caps.is_some())
    }

    fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>) {
        self.to.clear_captures();
        captures.iter().for_each(|(name, value)| self.to.set_var(name, crate::vars::text(value)));
    }

    fn clear_captures(&mut self) {
        self.to.clear_captures();
    }

    fn redirect(&mut self, uri: String, target: String) {
        match self.to {
            Cow::Borrowed(r) => *self.to = Cow::Owned(r.redirected(uri, target)),
            Cow::Owned(to) => to.redirect(uri, target),
        }
    }

    fn set_method(&mut self, method: &str) {
        self.to.to_mut().method = method.to_string();
    }

    fn set_internal(&mut self) {
        self.to.set_internal();
        self.to.shared.rewritten.set(true);
    }

    fn internal(&self) -> bool {
        self.to.internal()
    }

    fn file(&self, path: &str, op: char) -> Option<bool> {
        use std::os::unix::fs::PermissionsExt;
        let path = os_path(path);
        let meta = stated(self.level, self.to, &path);
        Some(meta.is_ok_and(|m| match op { 'f' => m.is_file(), 'd' => m.is_dir(), 'x' => m.permissions().mode() & 0o111 != 0, _ => true }))
    }

    fn log(&mut self, severity: &str, message: &str) {
        K::log_at(self.level, self.to, severity, message);
    }

    fn uri(&self) -> Cow<'_, str> {
        self.to.uri.as_str().into()
    }

    fn request_uri(&self) -> Cow<'_, str> {
        self.to.request_uri().into()
    }

    fn args(&self) -> Cow<'_, str> {
        args(self.to).into()
    }
}

use twinx_engine::try_files::{os_path, path_text, under};

fn root<'a, K: Kind>(level: &'a LevelOf<K>, r: &Request) -> Cow<'a, std::path::Path> {
    twinx_engine::try_files::dir(level, |t| t.render(r, &Sent::default()))
}

fn dav(level: &Level, r: &Request, prefix: &str) -> Option<Response> {
    let method = crate::dav::method(&r.method).filter(|m| level.dav_methods & m != 0)?;
    let resp = match method { 1 => dav_put(level, r, prefix).inspect_err(|_| if let Some(file) = &r.body_file { file.moved(); let _ = std::fs::remove_file(file); }), 2 => dav_delete(level, r, prefix), 4 => dav_mkcol(level, r, prefix), _ => dav_copy(level, r, prefix, method == 16) };
    Some(resp.unwrap_or_else(special))
}

fn dav_failed(level: &Level, r: &Request, (what, e): (String, std::io::Error), missing: u16) -> u16 {
    let (status, severity) = crate::dav::status(&e, missing);
    log_at(level, r, severity, &format!("{what} failed {}", os_error(&e)), "");
    status
}

fn rename_failed(level: &Level, r: &Request, failed: crate::dav::Failed) -> u16 {
    match failed {
        crate::dav::Failed::Os(what, e) => dav_failed(level, r, (what, e), 500),
        crate::dav::Failed::Told(severity, msg) => { log_at(level, r, severity, &msg, ""); 500 }
    }
}

fn has_body(r: &Request) -> bool {
    header(r, "content-length").is_some_and(|n| n.trim().parse::<u64>().is_ok_and(|n| n > 0)) || header(r, "transfer-encoding").is_some()
}

fn depth(level: &Level, r: &Request, default: u8) -> u8 {
    match header(r, "depth") {
        None => default,
        Some("0") => 0,
        Some("1") => 1,
        Some("infinity") => 2,
        Some(d) => { error_log(level, r, &format!("client sent invalid \"Depth\" header: \"{d}\"")); 3 }
    }
}

fn created(r: &Request) -> Response {
    Response { status: 201, headers: vec![("Location".into(), escape_uri(&r.uri).into())], ..Response::default() }
}

fn no_content() -> Response {
    Response { status: 204, ..Response::default() }
}

fn dav_put(level: &Level, r: &Request, prefix: &str) -> Result<Response, u16> {
    if r.uri.ends_with('/') { error_log(level, r, "cannot PUT to a collection"); return Err(409); }
    if header(r, "content-range").is_some() { error_log(level, r, "PUT with range is unsupported"); return Err(501); }
    let path = file_path(level, r, prefix);
    let exists = std::fs::metadata(&path).ok();
    if exists.as_ref().is_some_and(|m| m.is_dir()) { log_at(level, r, "error", &format!("\"{}\" could not be created (21: Is a directory)", path_text(&path)), ""); return Err(409); }
    let undo = |temp: &std::path::Path, what: String, e: std::io::Error| { if r.body_file.is_none() { let _ = std::fs::remove_file(temp); } dav_failed(level, r, (what, e), 500) };
    let temp = match &r.body_file {
        Some(from) => { from.moved(); std::path::PathBuf::from(from.as_ref()) }
        None => {
            let (mut file, temp) = crate::spool::open_new(&level.body_temp_path, &level.body_temp_levels).map_err(|e| { log_at(level, r, "crit", &e, ""); 500u16 })?;
            file.write_all(&r.body).map_err(|e| undo(&temp, format!("write() \"{}\"", path_text(&temp)), e))?;
            temp
        }
    };
    crate::dav::chmod(&temp, level.dav_access).map_err(|e| undo(&temp, format!("chmod() \"{}\"", path_text(&temp)), e))?;
    if let Some(time) = header(r, "date").and_then(expires::http_time) { let _ = crate::dav::set_mtime(&temp, time); }
    crate::dav::rename(&temp, &path, level.dav_access, level.create_full_put_path).map_err(|failed| {
        if r.body_file.is_none() { let _ = std::fs::remove_file(&temp); }
        rename_failed(level, r, failed)
    })?;
    Ok(if exists.is_some() { no_content() } else { created(r) })
}

fn dav_delete(level: &Level, r: &Request, prefix: &str) -> Result<Response, u16> {
    if has_body(r) { error_log(level, r, "DELETE with body is unsupported"); return Err(415); }
    if level.min_delete_depth > 0 {
        let deep = r.uri.char_indices().filter(|c| c.1 == '/').enumerate().any(|(d, (i, _))| d + 1 >= level.min_delete_depth && i + 1 < r.uri.len());
        if !deep { error_log(level, r, &format!("insufficient URI depth:{} to DELETE", r.uri.matches('/').count())); return Err(409); }
    }
    let path = file_path(level, r, prefix);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| {
        let missing = if e.raw_os_error() == Some(libc::ENOTDIR) { 409 } else { 404 };
        dav_failed(level, r, (format!("lstat() \"{}\"", path_text(&path)), e), missing)
    })?;
    let failed = |what: &str, p: &std::path::Path, e| dav_failed(level, r, (format!("{what}() \"{}\"", path_text(&p)), e), 404);
    if meta.is_dir() {
        if !r.uri.ends_with('/') { log_at(level, r, "error", &format!("DELETE \"{}\" failed (21: Is a directory)", path_text(&path)), ""); return Err(409); }
        if depth(level, r, 2) != 2 { error_log(level, r, "\"Depth\" header must be infinity"); return Err(400); }
        crate::dav::delete_tree(&path, &mut |what, e| { dav_failed(level, r, (what, e), 0); }).map_err(|e| failed("rmdir", &path, e))?;
    } else {
        if ![0, 2].contains(&depth(level, r, 0)) { error_log(level, r, "\"Depth\" header must be 0 or infinity"); return Err(400); }
        std::fs::remove_file(&path).map_err(|e| failed("unlink", &path, e))?;
    }
    Ok(no_content())
}

fn dav_mkcol(level: &Level, r: &Request, prefix: &str) -> Result<Response, u16> {
    if has_body(r) { error_log(level, r, "MKCOL with body is unsupported"); return Err(415); }
    if !r.uri.ends_with('/') { error_log(level, r, "MKCOL can create a collection only"); return Err(409); }
    let path = file_path(level, r, prefix);
    let made = std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), crate::dav::dir_access(level.dav_access)).create(&path);
    made.map_err(|e| dav_failed(level, r, (format!("mkdir() \"{}\"", path_text(&path)), e), 409))?;
    Ok(created(r))
}

fn dav_copy(level: &Level, r: &Request, prefix: &str, moving: bool) -> Result<Response, u16> {
    if has_body(r) { error_log(level, r, "COPY and MOVE with body are unsupported"); return Err(415); }
    let Some(dest) = header(r, "destination") else { error_log(level, r, "client sent no \"Destination\" header"); return Err(400) };
    let invalid = || { error_log(level, r, &format!("client sent invalid \"Destination\" header: \"{dest}\"")); 400u16 };
    let duri = if dest.starts_with('/') { dest } else {
        let Some(host) = r.host.as_deref().filter(|h| !h.is_empty()) else { error_log(level, r, "client sent no \"Host\" header"); return Err(400) };
        let rest = dest.strip_prefix(if r.ssl.is_some() { "https://" } else { "http://" }).ok_or_else(invalid)?;
        if !rest.as_bytes().starts_with(host.as_bytes()) {
            error_log(level, r, &format!("\"Destination\" URI \"{dest}\" is handled by different repository than the source URI"));
            return Err(400);
        }
        &rest[rest[host.len()..].find('/').ok_or_else(invalid)? + host.len()..]
    };
    let (duri, _) = unsafe_uri(duri).ok_or_else(invalid)?;
    if r.uri.ends_with('/') != dest.ends_with('/') {
        error_log(level, r, &format!("both URI \"{}\" and \"Destination\" URI \"{dest}\" should be either collections or non-collections", r.uri));
        return Err(409);
    }
    let within = |n: usize| duri.as_bytes().get(..n).is_some_and(|d| r.uri.as_bytes().get(..n) == Some(d));
    if level.alias.as_ref().and(level.alias_len).is_some_and(|n| !within(n)) {
        error_log(level, r, &format!("\"Destination\" URI \"{dest}\" must be within location prefix when using \"alias\""));
        return Err(400);
    }
    match depth(level, r, 2) {
        2 => {}
        0 if !moving => {}
        _ => { error_log(level, r, if moving { "\"Depth\" header must be infinity" } else { "\"Depth\" header must be 0 or infinity" }); return Err(400) }
    }
    let mut overwrite = match header(r, "overwrite") {
        None | Some("T" | "t") => true,
        Some("F" | "f") => false,
        Some(o) => { error_log(level, r, &format!("client sent invalid \"Overwrite\" header: \"{o}\"")); return Err(400) }
    };
    let path = file_path(level, r, prefix);
    let to = file_path(level, &Request { uri: duri, ..r.clone() }, prefix);
    let slash = to.as_os_str().as_encoded_bytes().ends_with(b"/");
    let to = if slash { os_path(path_text(&to).trim_end_matches('/')) } else { to };
    let lstat = |p: &std::path::Path| std::fs::symlink_metadata(p).map_err(|e| (format!("lstat() \"{}\"", path_text(&p)), e));
    let dir = match lstat(&to) {
        Err((_, e)) if e.raw_os_error() == Some(libc::ENOENT) => { overwrite = false; false }
        Err(failed) => return Err(dav_failed(level, r, failed, 404)),
        Ok(meta) => {
            if meta.is_dir() && !slash {
                error_log(level, r, &format!("\"{}\" could not be {}ed to collection \"{dest}\"", r.uri, r.method));
                return Err(409);
            }
            if !overwrite { log_at(level, r, "error", &format!("\"{}\" could not be created (17: File exists)", path_text(&to)), ""); return Err(412); }
            meta.is_dir()
        }
    };
    let meta = lstat(&path).map_err(|failed| dav_failed(level, r, failed, 404))?;
    if meta.is_dir() {
        if !r.uri.ends_with('/') { error_log(level, r, &format!("\"{}\" is collection", r.uri)); return Err(400); }
        if overwrite {
            let deleted = if dir { crate::dav::delete_tree(&to, &mut |what, e| { dav_failed(level, r, (what, e), 0); }) } else { std::fs::remove_file(&to) };
            deleted.map_err(|e| dav_failed(level, r, (format!("delete \"{}\"", path_text(&to)), e), 404))?;
        }
        let path = os_path(path_text(&path).trim_end_matches('/'));
        if moving && std::fs::rename(&path, &to).is_ok() { return Ok(Response { status: 201, ..Response::default() }); }
        let made = std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), std::os::unix::fs::MetadataExt::mode(&meta) & 0o7777).create(&to);
        made.map_err(|e| dav_failed(level, r, (format!("mkdir() \"{}\"", path_text(&to)), e), 404))?;
        crate::dav::copy_tree(&path, &to, &mut |what, e| { dav_failed(level, r, (what, e), 0); }).map_err(|_| 500u16)?;
        if moving { crate::dav::delete_tree(&path, &mut |what, e| { dav_failed(level, r, (what, e), 0); }).map_err(|e| dav_failed(level, r, (format!("rmdir() \"{}\"", path_text(&path)), e), 404))?; }
        return Ok(Response { status: 201, ..Response::default() });
    }
    if moving {
        crate::dav::rename(&path, &to, level.dav_access, true).map_err(|failed| { rename_failed(level, r, failed); 500u16 })?;
        return Ok(no_content());
    }
    let done = crate::dav::copy_file(&path, &to, std::os::unix::fs::MetadataExt::mode(&meta) & 0o7777, std::os::unix::fs::MetadataExt::mtime(&meta));
    done.map_err(|failed| { dav_failed(level, r, failed, 500); 500u16 })?;
    Ok(no_content())
}

fn alias_refused(level: &Level, r: &Request, prefix: &str) -> Option<Response> {
    if !twinx_engine::try_files::alias_refused(level, r.rewritten()) { return None }
    log_at(level, r, "alert", &format!("\"alias\" cannot be used in location \"{prefix}\" where URI was rewritten"), "");
    Some(special(500))
}

fn file(level: &Level, r: &Request, prefix: &str) -> Response {
    if !matches!(r.method.as_str(), "GET" | "HEAD" | "POST") { return special(405); }
    if let Some(refused) = alias_refused(level, r, prefix) { return refused }
    let path = file_path(level, r, prefix);
    if r.uri.ends_with('/') { return random_index(level, r, &path).unwrap_or_else(|| index(level, r, &path)); }
    file_at(level, r, path)
}

fn random_index(level: &Level, r: &Request, dir: &std::path::Path) -> Option<Response> {
    if !level.random_index { return None }
    let dir = std::path::Path::new(dir.as_os_str().to_str().map_or(dir.as_os_str(), |d| std::ffi::OsStr::new(d.trim_end_matches('/'))));
    let failed = |what: &str, at: &std::path::Path, e: &std::io::Error| log_at(level, r, "crit", &format!("{what} \"{}\" failed {}", path_text(&at), os_error(e)), "");
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            let (status, at) = match e.raw_os_error() { Some(libc::ENOENT | libc::ENOTDIR | libc::ENAMETOOLONG) => (404, "error"), Some(libc::EACCES) => (403, "error"), _ => (500, "crit") };
            log_at(level, r, at, &format!("opendir() \"{}\" failed {}", path_text(&dir), os_error(&e)), "");
            return Some(special(status));
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { return Some(special(500)) };
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b".") { continue }
        let path = dir.join(&name);
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::symlink_metadata(&path) {
                Ok(_) => continue,
                Err(e) => { failed("lstat()", &path, &e); return Some(special(500)) }
            },
            Err(e) => { failed("stat()", &path, &e); return Some(special(500)) }
        };
        if meta.is_file() { names.push(name) }
    }
    if names.is_empty() { return None }
    let mut random = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    let name = names[u32::from_le_bytes(random) as usize % names.len()].as_encoded_bytes();
    Some(Response { internal: beneath(r, &crate::vars::as_text(name)), ..Response::default() })
}

fn beneath(r: &Request, name: &str) -> Option<Box<(String, Goal)>> {
    let uri = format!("{}{name}", r.uri);
    Some(Box::new((format!("{uri}{}", args(r)), Goal::Uri(uri))))
}

fn mp4(level: &Level, r: &Request, prefix: &str) -> Option<Response> {
    if !level.mp4 { return None }
    if r.method != "GET" && r.method != "HEAD" { return Some(special(405)) }
    if r.uri.ends_with('/') { return None }
    let path = file_path(level, r, prefix);
    let (file, meta) = match media_file(level, r, &path)? { Ok(opened) => opened, Err(resp) => return Some(resp) };
    let arg = |name: &str| Template::requested(r, &format!("$arg_{name}")).map(|t| t.render(r, &Sent::default())).ok().and_then(|v| crate::mp4::atofp(&v, 3));
    let mut start = if args(r).is_empty() { None } else { arg("start") };
    let mut length = 0;
    if let Some(end) = arg("end").filter(|e| *e > 0 && !args(r).is_empty()) {
        let from = *start.get_or_insert(0);
        if end > from { length = end - from }
    }
    start = start.filter(|s| *s >= 0);
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let (mut lead, mut data) = (Vec::new(), (0, meta.len()));
    if let Some(start) = start {
        let asked = crate::mp4::Asked { start: start as u64, length: length as u64, buffer_size: level.mp4_buffer_size, max_buffer_size: level.mp4_max_buffer_size, start_key_frame: level.mp4_start_key_frame };
        match crate::mp4::cut(&file, meta.len(), &path_text(&path), &asked) {
            Ok(None) => {}
            Ok(Some(cut)) => (lead, data) = (cut.head, cut.data),
            Err(msg) => {
                error_log(level, r, &msg);
                return Some(special(500));
            }
        }
    }
    let (from, to) = data;
    let len = lead.len() as u64 + to - from;
    let ctype = content_type(level, path.extension().and_then(|e| e.to_str()).unwrap_or_default());
    let mut headers = vec![("Last-Modified".to_string(), expires::http_date(mtime as i64))];
    if level.etag { headers.push(("ETag".to_string(), format!("\"{mtime:x}-{len:x}\""))) }
    headers.push(("Accept-Ranges".to_string(), "bytes".to_string()));
    let file = Some(Box::new(FileBody { file, path, start: from, len: to - from, coder: None, directio: 0 }));
    Some(Response { status: 200, ctype: Some(ctype), headers: headers.into_iter().map(field).collect(), file, lead, ranges: true, single_range: start.is_some(), ..Response::default() })
}

fn media_file(level: &Level, r: &Request, path: &std::path::Path) -> Option<Result<(crate::ofc::Handle, std::fs::Metadata), Response>> {
    match opened(level, r, path) {
        Ok((file, meta)) => meta.is_file().then_some(Ok((file, meta))),
        Err(e) => {
            let (code, severity) = match e.raw_os_error().unwrap_or(0) {
                libc::ENOENT | libc::ENOTDIR | libc::ENAMETOOLONG => (404, "error"),
                libc::EACCES | libc::EMLINK | libc::ELOOP => (403, "error"),
                _ => (500, "crit"),
            };
            if code != 404 || level.log_not_found { log_at(level, r, severity, &format!("open() \"{}\" failed {}", path_text(&path), os_error(&e)), ""); }
            Some(Err(special(code)))
        }
    }
}

const FLV_HEADER: &[u8] = b"FLV\x01\x05\0\0\0\x09\0\0\0\0";

fn flv(level: &Level, r: &Request, prefix: &str) -> Option<Response> {
    if !level.flv { return None }
    if r.method != "GET" && r.method != "HEAD" { return Some(special(405)) }
    if r.uri.ends_with('/') { return None }
    let path = file_path(level, r, prefix);
    let (file, meta) = match media_file(level, r, &path)? { Ok(opened) => opened, Err(resp) => return Some(resp) };
    let size = meta.len();
    let start = if args(r).is_empty() { None } else { Template::requested(r, "$arg_start").ok().map(|t| t.render(r, &Sent::default())) };
    let start = start.filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).and_then(|v| v.parse::<u64>().ok()).filter(|s| (1..size).contains(s));
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let (lead, from) = start.map_or((Vec::new(), 0), |start| (FLV_HEADER.to_vec(), start));
    let len = lead.len() as u64 + size - from;
    let ctype = content_type(level, path.extension().and_then(|e| e.to_str()).unwrap_or_default());
    let mut headers = vec![("Last-Modified".to_string(), expires::http_date(mtime as i64))];
    if level.etag { headers.push(("ETag".to_string(), format!("\"{mtime:x}-{len:x}\""))) }
    headers.push(("Accept-Ranges".to_string(), "bytes".to_string()));
    let file = Some(Box::new(FileBody { file, path, start: from, len: size - from, coder: None, directio: 0 }));
    Some(Response { status: 200, ctype: Some(ctype), headers: headers.into_iter().map(field).collect(), file, lead, ranges: true, ..Response::default() })
}

pub(crate) fn file_path<K: Kind>(level: &LevelOf<K>, r: &Request, prefix: &str) -> PathBuf {
    match &level.alias {
        Some(_) if level.alias_len.is_none() => root(level, r).into_owned(),
        Some(_) => under(&root(level, r), r.uri.get(level.alias_len.unwrap_or(prefix.len())..).unwrap_or_default()),
        None => under(&root(level, r), &r.uri),
    }
}

fn index(level: &Level, r: &Request, dir: &std::path::Path) -> Response {
    use std::io::ErrorKind::{InvalidFilename, NotADirectory, NotFound, PermissionDenied};
    let mut dir_tested = false;
    for name in level.index.iter().map(|t| t.render(r, &Sent::default())) {
        if name.starts_with('/') { return Response { internal: goal(format!("{name}{}", args(r))), ..Response::default() }; }
        let file = dir.join(os_path(&name));
        let err = match tested(level, r, &file) {
            Ok(_) => return Response { internal: beneath(r, &name), ..Response::default() },
            Err(e) => e,
        };
        if matches!(err.kind(), NotADirectory | InvalidFilename | PermissionDenied) { return index_error(level, r, &file, &err); }
        let skipped = err.kind() == NotFound && (dir_tested || tested(level, r, dir).is_ok_and(|m| m.is_dir()));
        if !skipped { return if err.kind() == NotFound { index_error(level, r, &file, &err) } else { special(500) }; }
        dir_tested = true;
    }
    if level.autoindex && r.method != "POST" { return autoindex(level, r, dir); }
    error_log(level, r, &format!("directory index of \"{}/\" is forbidden", path_text(&dir).trim_end_matches('/')));
    special(403)
}

fn autoindex(level: &Level, r: &Request, dir: &std::path::Path) -> Response {
    use crate::autoindex::Format;
    let callback = Template::requested(r, "$arg_callback").map(|t| t.render(r, &Sent::default())).unwrap_or_default();
    let callback = if level.autoindex_format == Format::Jsonp { callback } else { String::new() };
    if !crate::autoindex::valid_callback(&callback) { log_at(level, r, "info", &format!("client sent invalid callback name: \"{callback}\""), ""); return special(400); }
    let ctype = match level.autoindex_format { Format::Html => "text/html", Format::Xml => "text/xml; charset=utf-8", Format::Jsonp if !callback.is_empty() => "application/javascript", _ => "application/json" };
    let utf8 = destination(level, r, ctype).is_some_and(|c| c.eq_ignore_ascii_case("utf-8"));
    let offset = if level.autoindex_localtime { i64::from(crate::clock::local().offset().local_minus_utc()) } else { 0 };
    let html = crate::autoindex::Html { utf8, exact_size: level.autoindex_exact_size, offset };
    let listed = crate::autoindex::list(dir, &crate::vars::bytes(&r.uri), level.autoindex_format, html, &callback).map_err(|e| { log_at(level, r, "error", &format!("opendir() \"{}\" failed {}", path_text(&dir), os_error(&e)), ""); special(if e.kind() == std::io::ErrorKind::PermissionDenied { 403 } else { 404 }) });
    listed.map(|body| Response { status: 200, ctype: Some(ctype.into()), body, unknown_length: true, generated: true, ..Response::default() }).unwrap_or_else(|e| e)
}

fn destination(level: &Level, r: &Request, ctype: &str) -> Option<String> {
    use crate::charset::{lowered_is, mime, param, TYPES};
    let charset = level.charset.as_ref()?;
    let set = if param(ctype).is_some() { level.override_charset } else {
        let mime = mime(ctype);
        level.charset_types.as_ref().map_or_else(|| TYPES.iter().any(|t| lowered_is(mime, t)), |t| lowered_is(mime, "text/html") || t.iter().any(|t| t == "*" || lowered_is(mime, t)))
    };
    set.then(|| charset.render(r, &Sent::default()))
}

fn overriding(level: &Level, r: &Request, upstream: &crate::vars::Lines) -> Option<Option<String>> {
    if level.proxy_ignore_headers.iter().any(|i| i == "x-accel-charset") { return None }
    let to = upstream.named("x-accel-charset").rev().find(|v| !v.is_empty())?.to_string();
    if !crate::charset::known(&level.charset_maps, &to) { error_log(level, r, &format!("unknown charset \"{to}\" to override")); return Some(None) }
    Some(Some(to))
}

fn charset_from(level: &Level, r: &Request, ctype: &str, to: &str) -> Option<String> {
    crate::charset::param(ctype).map(str::to_string).or_else(|| level.source_charset.as_ref().map(|t| t.render(r, &Sent::default()))).filter(|from| !from.eq_ignore_ascii_case(to))
}

fn set_charset(level: &Level, r: &Request, resp: &mut Response, to: String) {
    let ctype = resp.ctype.as_deref().unwrap_or_default();
    let from = charset_from(level, r, ctype, &to);
    let table = from.as_ref().map(|from| crate::charset::table(&level.charset_maps, from, &to).ok_or(from));
    if let Some(Err(from)) = table { return error_log(level, r, &format!("no \"charset_map\" between the charsets \"{from}\" and \"{to}\"")) }
    let coded = resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-encoding") && !h.1.is_empty());
    if coded && table.is_some() { return }
    let mime = crate::charset::mime(ctype).to_ascii_lowercase();
    resp.ctype = Some(if [301, 302].contains(&resp.status) { mime } else { format!("{mime}; charset={to}") }.into());
    let Some(Ok(table)) = table else { return };
    let coder = Some(Box::new(Coder::recode(table)));
    match (&mut resp.rest, &mut resp.file, &mut resp.slices) { (Some(rest), ..) => rest.coder = coder, (_, Some(file), _) => file.coder = coder, (_, _, Some(s)) => slice_coded(&mut resp.body, s, Coder::recode(table)), _ => (resp.body, resp.cached) = (resp.bytes().iter().map(|&c| table[usize::from(c)]).collect(), None) }
}

fn index_error(level: &Level, r: &Request, path: &std::path::Path, err: &std::io::Error) -> Response {
    let reason = os_error(err);
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        error_log(level, r, &format!("\"{}\" is forbidden {reason}", path_text(&path)));
        return special(403);
    }
    if level.log_not_found { error_log(level, r, &format!("\"{}\" is not found {reason}", path_text(&path))); }
    special(404)
}

pub(crate) fn os_error(err: &std::io::Error) -> String {
    format!("({}: {})", err.raw_os_error().unwrap_or(0), err.to_string().split(" (os error").next().unwrap_or_default())
}

fn cache_zone<'a>(zone: Option<&'a crate::conf::CacheZone>, level: &Level, r: &Request) -> Result<Option<&'a Arc<crate::cache::Zone>>, ()> {
    match zone {
        Some(crate::conf::CacheZone::Named(name, tag, zones)) => match name.render(r, &Sent::default()) {
            n if n.is_empty() || n == "off" => Ok(None),
            n => match zones.get(&n).filter(|z| z.tag == *tag) { Some(z) => Ok(Some(z)), None => { error_log(level, r, &format!("cache \"{n}\" not found")); Err(()) } },
        },
        Some(crate::conf::CacheZone::Fixed(z)) => Ok(Some(z)),
        None => Ok(None),
    }
}

fn any_set(templates: &[Template], r: &Request, sent: &Sent) -> bool {
    templates.iter().any(|t| !matches!(t.render(r, sent).as_str(), "" | "0"))
}

fn proxy_no_cache(level: &Level, r: &Request, resp: &mut Response) -> bool {
    if level.proxy_no_cache.is_empty() { return false }
    use std::mem::take;
    let sent = Sent { status: resp.status, upstream: take(&mut resp.upstream), upstream_addr: resp.upstream_addr.take(), upstream_status: resp.upstream_status.take(), upstream_time: resp.upstream_time.take(), upstream_bytes: resp.upstream_bytes.take(), proxy_host: resp.proxy_host.take(), ..Sent::default() };
    let set = any_set(&level.proxy_no_cache, r, &sent);
    (resp.upstream, resp.upstream_addr, resp.upstream_status, resp.upstream_time, resp.upstream_bytes, resp.proxy_host) = (sent.upstream, sent.upstream_addr, sent.upstream_status, sent.upstream_time, sent.upstream_bytes, sent.proxy_host);
    set
}

fn cache_look<'a>(zone: Option<&Arc<crate::cache::Zone>>, main: &'a str, r: &Request) -> (Cow<'a, str>, Option<crate::cache::Found>, crate::cache::Looked) {
    match zone {
        Some(z) => z.look(main, &r.headers),
        None => (Cow::Borrowed(""), None, crate::cache::Looked::default()),
    }
}

fn error_log(level: &Level, r: &Request, msg: &str) {
    log_at(level, r, "error", msg, "")
}

fn uninitialized_warn(r: &Request, server: &Server, level: &Level) {
    r.shared.tables.set(Some(&server.tables));
    r.shared.errors.set((level.secure_link.is_some() || server.tables.names.files_used()).then_some(&level.error_log));
    if !server.tables.set.is_empty() { r.shared.uninitialized.set(level.uninitialized_variable_warn.then_some(&level.error_log)); }
}

fn log_at(level: &Level, r: &Request, severity: &str, msg: &str, upstream: &str) {
    log_to(&level.error_log, r, severity, &msg, upstream)
}

pub(crate) fn log_to(logs: &[(Arc<crate::log::Log>, usize)], r: &Request, severity: &str, msg: &dyn std::fmt::Display, upstream: &str) {
    let least = crate::conf::LEVELS.iter().position(|l| *l == severity);
    if !logs.iter().any(|l| least >= Some(l.1)) { return }
    log_line(logs, severity, r.shared.number, format_args!("{msg}{}", About(r, upstream, None)))
}

struct About<'a>(&'a Request, &'a str, Option<&'a str>);

impl std::fmt::Display for About<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let About(r, upstream, subrequest) = self;
        write!(f, ", client: {}, server: {}, request: \"{}\"", r.peer.get().ip(), r.server_name, r.line)?;
        if let Some(uri) = subrequest { write!(f, ", subrequest: \"{uri}\"")?; }
        if !upstream.is_empty() { write!(f, ", upstream: \"{upstream}\"")?; }
        if let Some(host) = header(r, "host") { write!(f, ", host: \"{host}\"")?; }
        f.write_str("\n")
    }
}

pub(crate) fn log_about(logs: &[(Arc<crate::log::Log>, usize)], severity: &str, msg: &str, (number, about): (u64, &str)) {
    log_line(logs, severity, number, format_args!("{msg}{about}"))
}

fn log_line(logs: &[(Arc<crate::log::Log>, usize)], severity: &str, number: u64, text: std::fmt::Arguments) {
    use std::fmt::Write;
    thread_local! { static LINE: Cell<String> = const { Cell::new(String::new()) } }
    let least = crate::conf::LEVELS.iter().position(|l| *l == severity);
    let mut line = LINE.take();
    crate::clock::log_time(&mut line);
    let _ = write!(line, " [{severity}] {}#0: ", crate::log::pid());
    if number > 0 { let _ = write!(line, "*{number} "); }
    let _ = line.write_fmt(text);
    let said = crate::vars::raw(&line);
    logs.iter().filter(|l| least >= Some(l.1)).for_each(|l| { let _ = l.0.write_all(&said); });
    drop(said);
    if line.capacity() > 4096 { return }
    line.clear();
    LINE.set(line);
}

pub(crate) fn log_connection(logs: &[(Arc<crate::log::Log>, usize)], severity: &str, msg: &str, (peer, number): (SocketAddr, u64), listen: SocketAddr) {
    let least = crate::conf::LEVELS.iter().position(|l| *l == severity);
    let mut logs = logs.iter().filter(|l| least >= Some(l.1)).peekable();
    if logs.peek().is_none() { return }
    let time = crate::clock::local().format("%Y/%m/%d %H:%M:%S");
    let number = if number > 0 { format!("*{number} ") } else { String::new() };
    let line = format!("{time} [{severity}] {}#0: {number}{msg}, client: {}, server: {}\n", std::process::id(), crate::unix::ip(&peer), crate::unix::show(&listen));
    logs.for_each(|l| { let _ = l.0.write_all(line.as_bytes()); });
}

fn file_at(level: &Level, r: &Request, path: PathBuf) -> Response {
    let open = |p: &std::path::Path| opened(level, r, p);
    let gz = level.gzip_static.filter(|_| r.method != "POST").and_then(|always| {
        let path = path.with_added_extension("gz");
        open(&path).ok().filter(|f| f.1.is_file()).map(|open| (always, open, path))
    });
    let vary = gz.is_some();
    let (opened, gz) = match gz.filter(|(always, ..)| *always || gzip_ok(r, level, None)) {
        Some((_, open, path)) => (Ok(open), Some(path)),
        None => (open(&path), None),
    };
    let (file, meta) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            let (code, severity) = match e.raw_os_error().unwrap_or(0) {
                libc::ENOENT | libc::ENOTDIR | libc::ENAMETOOLONG => (404, "error"),
                libc::EACCES | libc::EMLINK | libc::ELOOP => (403, "error"),
                _ => (500, "crit"),
            };
            if code != 404 || level.log_not_found { log_at(level, r, severity, &format!("open() \"{}\" failed {}", path_text(&path), os_error(&e)), ""); }
            return special(code);
        }
    };
    if meta.is_dir() && !r.uri.ends_with('/') { return redirect(301, format!("{}/{}", escape_uri(&r.uri), args(r))); }
    if !meta.is_file() { return special(404); }
    if r.method == "POST" { return special(405); }
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let modified = expires::http_date(mtime as i64);
    let ctype = content_type(level, path.extension().and_then(|e| e.to_str()).unwrap_or_default());
    let mut headers = Vec::with_capacity(4);
    headers.push(("Last-Modified".into(), modified.into()));
    headers.extend(gz.as_ref().map(|_| ("Content-Encoding".into(), "gzip".into())));
    if level.etag {
        let mut etag = String::with_capacity(36);
        let _ = std::fmt::Write::write_fmt(&mut etag, format_args!("\"{mtime:x}-{:x}\"", meta.len()));
        headers.push(("ETag".into(), etag.into()));
    }
    headers.push(("Accept-Ranges".into(), "bytes".into()));
    let path = gz.unwrap_or(path);
    let (file, directio) = match level.directio.filter(|&size| size <= meta.len()).map(|_| direct(&file)) {
        Some(Ok(own)) => (own.into(), (level.directio_alignment.max(1) as usize).next_power_of_two()),
        Some(Err(e)) => { log_at(level, r, "alert", &format!("fcntl(O_DIRECT) \"{}\" failed {}", path_text(&path), os_error(&e)), ""); (file, 0) }
        None => (file, 0),
    };
    let pool_missing = level.aio_pool.as_ref().filter(|_| r.method != "HEAD" && meta.len() > 0).map(|(pool, pools)| (pool.render(r, &Sent::default()), pools)).filter(|(name, pools)| !pools.iter().any(|p| p == name)).map(|(name, _)| name);
    let file = Some(Box::new(FileBody { file, path, start: 0, len: meta.len(), coder: None, directio }));
    Response { status: 200, ctype: Some(ctype), headers, file, vary, ranges: true, pool_missing, ..Response::default() }
}

#[cfg(target_os = "linux")]
fn direct(file: &std::fs::File) -> std::io::Result<std::fs::File> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT | libc::O_NONBLOCK).open(format!("/proc/self/fd/{fd}"))
}

#[cfg(not(target_os = "linux"))]
fn direct(file: &std::fs::File) -> std::io::Result<std::fs::File> {
    file.try_clone()
}

fn directio_set(file: &std::fs::File, on: bool) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let fd = std::os::fd::AsRawFd::as_raw_fd(file);
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 { return Err(std::io::Error::last_os_error()) }
        let flags = if on { flags | libc::O_DIRECT } else { flags & !libc::O_DIRECT };
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } == -1 { return Err(std::io::Error::last_os_error()) }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, on);
    Ok(())
}

fn content_type(level: &Level, ext: &str) -> Cow<'static, str> {
    const TYPES: &[(&str, &str)] = &[("html", "text/html"), ("gif", "image/gif"), ("jpg", "image/jpeg")];
    let ctype = match &level.types {
        Some(types) => types.get(ext).or_else(|| types.get(&ext.to_ascii_lowercase())).map(|t| t.clone().into()),
        None => TYPES.iter().find(|t| t.0.eq_ignore_ascii_case(ext)).map(|t| t.1.into()),
    };
    ctype.filter(|_| !ext.is_empty()).unwrap_or_else(|| level.default_type.clone().into())
}

fn exten(uri: &str) -> &str {
    uri.rsplit('/').next().and_then(|last| last.rsplit_once('.')).map_or("", |(_, ext)| ext)
}

fn gzip_ok(r: &Request, level: &Level, resp: Option<&Response>) -> bool {
    let gzip = |c: &str| {
        let (name, q) = c.split_once(';').unwrap_or((c, ""));
        name.trim().eq_ignore_ascii_case("gzip") && q.trim().strip_prefix("q=").is_none_or(|q| q.parse::<f64>() != Ok(0.0))
    };
    let accepts = header(r, "accept-encoding").is_some_and(|v| v.split(',').any(gzip));
    let ua = header(r, "user-agent");
    if !accepts || level.gzip_disable_msie6 && ua.is_some_and(|ua| browser(ua).0) { return false; }
    if !(http11(&r.line) || multiplexed(&r.line) || !level.gzip_http_11) { return false; }
    let disabled = || ua.is_some_and(|ua| level.gzip_disable.iter().any(|re| re.is_match(ua, &r.shared.steps).unwrap_or_else(|failed| { log_at(level, r, "alert", &failed.0, ""); true })));
    if header(r, "via").is_none() { return !disabled(); }
    let p = |name: &str| crate::conf::GZIP_PROXIED.iter().find(|m| m.0 == name).is_some_and(|m| level.gzip_proxied & m.1 != 0);
    if p("off") { return false; }
    if p("any") || header(r, "authorization").is_some() && p("auth") { return !disabled(); }
    let sent = |name: &str| resp.and_then(|resp| resp.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name))).map(|h| h.1.as_str());
    if let Some(e) = sent("expires") {
        if !p("expired") { return false; }
        let Some(expires) = expires::http_time(e) else { return false };
        let date = match sent("date") { Some(d) => match expires::http_time(d) { Some(d) => d, None => return false }, None => crate::clock::seconds() };
        return expires < date && !disabled();
    }
    let controls = resp.map(|resp| resp.headers.iter().filter(|h| h.0.eq_ignore_ascii_case("cache-control")).collect::<Vec<_>>()).unwrap_or_default();
    if !controls.is_empty() {
        let has = |token: &str| controls.iter().any(|h| h.1.split([',', ';']).any(|t| t.trim().split('=').next().is_some_and(|t| t.trim().eq_ignore_ascii_case(token))));
        return ["no-cache", "no-store", "private"].iter().any(|t| p(t) && has(t)) && !disabled();
    }
    if p("no_last_modified") && resp.is_some_and(|resp| resp.proxied) && sent("last-modified").is_some() { return false; }
    if p("no_etag") && sent("etag").is_some() { return false; }
    !disabled()
}

fn recoded(resp: &mut Response) {
    resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("content-encoding") && !h.0.eq_ignore_ascii_case("accept-ranges"));
    resp.headers.retain_mut(|h| !h.0.eq_ignore_ascii_case("etag") || h.1.starts_with("W/") || h.1.starts_with('"') && { h.1 = format!("W/{}", h.1).into(); true });
}

fn gzip(r: &Request, level: &Level, resp: &mut Response) {
    if (resp.bytes().len() as u64) < level.gzip_min_length || !gzips(level, resp) { return; }
    resp.vary = true;
    if !gzip_ok(r, level, Some(resp)) { return; }
    recoded(resp);
    resp.headers.push(("Content-Encoding".into(), "gzip".into()));
    let (mut coder, mut body) = (Coder::gzip_at(Some(r.shared.clone()), level.gzip_deflate(), Some(resp.bytes().len() as u64)).shaped((level.postpone_gzipping, level.gzip_no_buffer, level.gzip_buffers)), Vec::new());
    loop {
        let all = coder.code(resp.bytes(), false, false).unwrap_or(true);
        if all { let _ = coder.end(); }
        body.extend_from_slice(coder.ready());
        coder.written();
        if all { break }
    }
    (resp.body, resp.cached, resp.unknown_length) = (body, None, true);
}

fn gzips(level: &Level, resp: &Response) -> bool {
    if !level.gzip || ![200, 403, 404].contains(&resp.status) { return false; }
    let ctype = resp.ctype.as_deref().unwrap_or_default().split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let typed = ctype == "text/html" || level.gzip_types.iter().any(|t| t == "*" || *t == ctype);
    typed && !resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case("content-encoding") && !h.1.is_empty())
}

fn gunzip(resp: &mut Response) -> Result<(), String> {
    recoded(resp);
    let (mut coder, mut body) = (Coder::gunzip(), Vec::new());
    let read = loop {
        let all = coder.code(resp.bytes(), false, false);
        body.extend_from_slice(coder.ready());
        coder.written();
        match all { Ok(false) => {} Ok(true) => break if resp.cut.is_none() { coder.end() } else { Ok(()) }, Err(why) => break Err(why) }
    };
    (resp.body, resp.cached) = (body, None);
    if let Some(cut) = &mut resp.cut { cut.length = None; }
    read
}

fn passed(r: &Request) -> String {
    if r.shared.unparsed.get().is_none() { r.target.clone() } else { format!("{}{}", escape_uri(&r.uri), args(r)) }
}

fn body_read(r: &Request) {
    if r.shared.unread.borrow().is_none() { r.shared.body_read.set(true) }
}

async fn proxy(p: &Proxy, level: &Level, r: &Request, prefix: &str, mut client: Option<&mut Stream>) -> Response {
    body_read(r);
    let (host, uri, ssl) = match upstream_uri(Pass { args: !p.grpc, ..p.into() }, r, prefix) { Ok(t) => t, Err(e) => { error_log(level, r, &e); return special(500) } };
    let secured = (ssl != p.ssl).then(|| Box::new(Proxy { ssl, ..p.clone() }));
    let p = secured.as_deref().unwrap_or(p);
    let (host, mut uri, up) = match &p.url {
        None => (host, uri, p.upstream.renewed()),
        Some(_) => match Box::pin(resolved(&host, uri, p, level)).await {
            Ok((host, uri, up)) => (host, uri, Some(up)),
            Err(status) => return special(status),
        },
    };
    let up = up.as_ref().unwrap_or(&p.upstream);
    let get = matches!(r.method.as_str(), "GET" | "HEAD") || r.method == "POST" && level.proxy_cache_post;
    let Ok(cache) = cache_zone(level.proxy_cache.as_ref().filter(|_| get), level, r) else { return special(500) };
    let mut sent = Sent { proxy_host: Some(host), ..Sent::default() };
    let host = sent.proxy_host.as_deref().unwrap_or_default();
    let main = if cache.is_some() { level.proxy_cache_key.as_ref().map_or_else(|| [p.scheme(), "://", host, uri.as_str()].concat(), |k| k.render(r, &sent)) } else { String::new() };
    let bypass = cache.is_some() && any_set(&level.proxy_cache_bypass, r, &sent);
    let (mut key, found, looked) = cache_look(cache.filter(|_| !bypass), &main, r);
    let ignored = |name: &str| level.proxy_ignore_headers.iter().any(|i| i == name);
    let hit = |mut e: crate::cache::Found| {
        let status_line = e.line.as_ref().map(|l| Box::new(crate::vars::bytes(l).into_boxed_slice()));
        let (cached, file) = from_cache(&mut e);
        let mut resp = Response { status: e.status, ctype: e.ctype.clone().map(Into::into), headers: e.headers.iter().cloned().map(field).collect(), cached, file, from_cache: true, proxied: true, proxy_host: Some(host.to_string()), status_line, upstream: e.upstream.clone(), ..Response::default() };
        location_headers(r, level, &mut resp);
        if let Some(n) = e.length.filter(|&n| n != resp.len()) { load(r, level, &mut resp); resp.told = Some(Some(n)); }
        resp.unknown_length = e.length.is_none();
        if level.proxy_force_ranges || has_header(&resp, "accept-ranges") { allow_ranges(&mut resp, false, e.length.is_some()); }
        if let Some(rate) = resp.upstream.iter().filter(|_| !ignored("x-accel-limit-rate")).find(|h| h.0.eq_ignore_ascii_case("x-accel-limit-rate")).and_then(|h| h.1.parse().ok()) { r.shared.limit_rate.set(rate); }
        resp
    };
    let noted = |status| { if cache.is_some() { *r.shared.cache_status.borrow_mut() = Some(status); } };
    let mut stale = match found { Some(e) if e.fresh() => { noted("HIT"); return hit(e) } found => found };
    let updating = |e: &crate::cache::Entry| e.updating() || level.proxy_cache_use_stale.iter().any(|c| c == "updating");
    let refresh = cache.filter(|_| stale.is_some() && !r.shared.updater).map(|z| z.refresh(&key));
    if let Some(e) = stale.take_if(|e| matches!(refresh, Some(None)) && updating(e)) { noted("UPDATING"); return hit(e) }
    if let Some(e) = stale.take_if(|e| level.proxy_cache_background_update && !r.shared.updater && updating(e)) {
        noted("STALE");
        let (p, tag, level, mut update, prefix) = (p.clone(), level as *const Level as usize, level.clone(), updater(r), prefix.to_string());
        if let Some(shared) = Rc::get_mut(&mut update.shared) { shared.updated = Some(tag); }
        let refreshed = refresh.flatten().map(crate::cache::Refresh::keep);
        *r.shared.background.borrow_mut() = Some(crate::clock::spawn_local(async move {
            Box::pin(proxy(&p, &level, &update, &prefix, None)).await;
            drop(refreshed);
        }));
        return hit(e);
    }
    noted(if bypass { "BYPASS" } else if stale.is_some() { "EXPIRED" } else { "MISS" });
    let (mut uses, mut md5) = (cache.filter(|_| !bypass).map_or(0, |z| z.used(&looked)), looked.md5);
    let locked = match cache.filter(|_| level.proxy_cache_lock && !bypass && stale.is_none()) {
        Some(zone) => Some(Box::pin(zone.lock(&key, level.proxy_cache_lock_timeout, level.proxy_cache_lock_age)).await),
        None => None,
    };
    if let Some(e) = cache.filter(|_| locked.is_some()).and_then(|z| z.get_open(&key)) { noted("HIT"); return hit(e) }
    let scarce = cache.is_some() && !bypass && uses < level.proxy_cache_min_uses;
    let far = cache.is_some() && !bypass && !scarce && !range_cacheable(r, level.proxy_cache_max_range_offset);
    let cacheable = cache.is_some() && !bypass && !scarce && !far && !matches!(locked, Some(None));
    let set_body = level.proxy_set_body.as_ref().map(|b| crate::vars::into_bytes(b.render(r, &sent)));
    let pass_body = level.proxy_pass_request_body && set_body.is_none();
    let file = match r.body_file.as_ref().filter(|_| pass_body).map(|f| f.opened().map_err(|e| crate::spool::failed("fstat()", f.as_ref(), &e))).transpose() {
        Ok(file) => file,
        Err(e) => { log_at(level, r, "crit", &e, ""); return special(500) }
    };
    let body: &[u8] = match &set_body {
        Some(b) => b,
        None if pass_body && r.body_file.is_none() => &r.body[..],
        None => &[],
    };
    let revalidate = stale.is_some() && level.proxy_cache_revalidate && !bypass && !scarce && !far;
    let mut unread = Lent::from(&r.shared.unread);
    let chunked = unread.as_ref().is_some_and(|u| u.chunked.is_some());
    let length = match &set_body {
        Some(b) => Some(b.len() as u64),
        None => {
            let had = if pass_body { body.len() as u64 + file.as_ref().map_or(0, |f| f.0) } else { r.body_file.as_ref().map_or(r.body.len() as u64, crate::vars::BodyFile::len) };
            (!chunked && (pass_body || !level.proxy_h2) && (framing(r) != Ok(Some(0)) || header(r, "content-length").is_some())).then(|| had + unread.as_ref().map_or(0, |u| u.left))
        }
    };
    let mut sending = crate::h2::Framing { authority: true, chunked: pass_body && chunked, length: length.unwrap_or(0) };
    let body = if pass_body && chunked && !body.is_empty() { Cow::Owned(chunk(body)) } else { Cow::Borrowed(body) };
    let mut asked = None;
    let mut req = if level.uwsgi || level.scgi {
        let (set, headers) = if level.uwsgi { (&level.uwsgi_param, level.uwsgi_pass_request_headers) } else { (&level.scgi_param, level.scgi_pass_request_headers) };
        let params = crate::params::Params { set, headers, cached: level.proxy_cache.is_some(), conditions: stale.iter().filter(|_| revalidate).flat_map(|e| e.conditions()).collect() };
        if level.uwsgi {
            let mut packet = match params.uwsgi(r, &sent, level.uwsgi_modifier, body.len()) {
                Ok(packet) => packet,
                Err(n) => { error_log(level, r, &format!("uwsgi request is too big: {n}")); return special(500) }
            };
            if let Some(t) = &level.uwsgi_string { packet.extend_from_slice(&crate::vars::raw(t)) }
            packet
        } else {
            params.scgi(r, &sent, if pass_body { length.unwrap_or(0) } else { 0 }, body.len())
        }
    } else {
        let lines = level.proxy_set_header.iter().map(|(n, v, _)| (n.as_str(), v.value(r, &sent))).chain(te_trailers(level, r).then(|| ("TE", "trailers".into())));
        let (mut few, mut many): ([(&str, Cow<str>); 8], Vec<_>) = Default::default();
        let set = if level.proxy_set_header.len() < few.len() {
            let mut count = 0;
            for (to, line) in few.iter_mut().zip(lines) { (*to, count) = (line, count + 1); }
            &few[..count]
        } else { many.extend(lines); &many[..] };
        let is_set = |name: &str| set.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
        sending.authority = !is_set("host");
        let method = level.proxy_method.as_ref().map_or_else(|| Cow::Borrowed(if cache.is_some() && level.proxy_cache_convert_head && r.method == "HEAD" { "GET" } else { &r.method }), |m| m.value(r, &sent));
        let room = method.len() + uri.len() + host.len() + body.len() + 128 + set.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>() + r.headers.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>();
        const WHOLE: &[&str] = &["if-modified-since", "if-unmodified-since", "if-none-match", "if-match", "range", "if-range"];
        let among = |names: &[&str], n: &str| names.iter().any(|d| d.eq_ignore_ascii_case(n));
        let dropped = |n: &str| among(PROXY_DROPPED, n) || cache.is_some() && !scarce && !far && among(WHOLE, n);
        let fields = |put: &mut dyn FnMut(&str, &str)| {
            set.iter().filter(|h| !h.1.is_empty()).for_each(|(n, v)| put(n, v));
            if !is_set("host") { put("Host", host); }
            stale.iter().filter(|_| revalidate).flat_map(|e| e.conditions()).filter(|(n, _)| !is_set(n)).for_each(|(n, v)| put(n, v.as_str()));
            if pass_body && chunked && !is_set("transfer-encoding") && !level.proxy_h2 { put("Transfer-Encoding", "chunked"); }
            if let Some(n) = length.filter(|_| !is_set("content-length")) { put("Content-Length", &n.to_string()); }
            let passed = r.headers.iter().filter(|_| level.proxy_pass_request_headers).filter(|(n, _)| !dropped(n) && !is_set(n));
            passed.for_each(|(n, v)| put(n, v));
        };
        if level.proxy_h2 && crate::h2::hands_heads() {
            let mut head = crate::h2::AskedUp::new(&method, if p.ssl { "https" } else { "http" }, uri.as_str(), sending.authority.then_some(host), room);
            fields(&mut |n, v| head.add(n, v));
            asked = head.sound().map(Arc::new);
        }
        let too_long = |what: &str| { error_log(level, r, &format!("too long http2 {what}")); special(500) };
        if let Some(asked) = &asked {
            if let Some(what) = asked.long { return too_long(what) }
            Vec::with_capacity(body.len())
        } else {
            let mut req = asking(room);
            req.extend([&*method, " ", uri.as_str(), if level.proxy_http_11 { " HTTP/1.1\r\n" } else { " HTTP/1.0\r\n" }]);
            fields(&mut |n, v| req.extend([n, ": ", v, "\r\n"]));
            req.push_str("\r\n");
            let req = if crate::vars::plain(req.as_bytes()) { req.into_bytes() } else { crate::vars::bytes(&req) };
            if let Some(what) = level.proxy_h2.then(|| crate::h2::too_long(&req, sending.authority)).flatten() { return too_long(what) }
            req
        }
    };
    req.extend_from_slice(&body);
    if let Some((n, _)) = file.as_ref().filter(|f| chunked && f.0 > 0) { req.extend_from_slice(format!("{n:x}\r\n").as_bytes()); }
    let bind = level.proxy_bind.as_ref().map(|(a, t)| (a.render(r, &Sent::default()), *t)).filter(|(a, _)| !a.is_empty());
    let Some(bind) = bind.map(|(a, t)| crate::conf::local_addr(&a).map(|a| (a, t))).map_or(Some(None), |b| b.map(Some)) else { return special(500) };
    let rate = |resp: &Response| if level.proxy_limit_rate.0.is_empty() { 0 } else { crate::conf::size(&level.proxy_limit_rate.fixed().map_or_else(|| Cow::Owned(level.proxy_limit_rate.render(r, &Sent { upstream: resp.upstream.clone(), ..Sent::default() })), Cow::Borrowed)).unwrap_or(0) };
    let (mut few, mut many) = ([false; 16], Vec::new());
    let tried = match few.get_mut(..up.peers.len()) {
        Some(tried) => tried,
        None => { many.resize(up.peers.len(), false); &mut many[..] }
    };
    let (mut addrs, mut statuses, mut times, mut bytes) = no_tries();
    let (limit, first, mut failed) = (level.proxy_next_upstream_tries, crate::clock::tick_instant(), "error");
    let (mut tries, next) = (if limit > 0 { up.tries().min(limit) } else { up.tries() }, |cond: &str| level.proxy_next_upstream.iter().any(|c| c == cond));
    let next_status = |status: u16| level.proxy_next_upstream.iter().any(|c| c.strip_prefix("http_").is_some_and(|c| c.parse() == Ok(status)));
    let resend = !(pass_body && unread.is_some()) && (!matches!(r.method.as_str(), "POST" | "LOCK" | "PATCH") || next("non_idempotent"));
    let upgrade = r.headers.iter().any(|h| h.0.eq_ignore_ascii_case("upgrade"));
    let hints = (http11(&r.line) || multiplexed(&r.line)) && level.early_hints.iter().any(|t| !matches!(t.render(r, &sent).as_str(), "" | "0"));
    let name = ((level.proxy_ssl.verify || level.proxy_ssl.server_name) && p.ssl).then(|| ssl_name(&level.proxy_ssl.name.as_ref().map_or(Cow::Borrowed(host), |t| t.value(r, &sent))).to_string());
    let tag = r.shared.updated.unwrap_or(level as *const Level as usize);
    if let Some(e) = up.missing_points() { log_at(level, r, "emerg", &e, ""); return special(500) }
    let mut hashed = up.hashed(r.peer.get().ip(), &r.headers, |k| k.render(r, &sent));
    let (mut last, mut waited, mut left) = (None, false, false);
    let scheme = match (level.scgi, level.uwsgi, level.grpc) {
        (true, ..) => "scgi",
        (_, true, _) => if p.ssl { "suwsgi" } else { "uwsgi" },
        (.., true) => if p.ssl { "grpcs" } else { "grpc" },
        _ => p.scheme(),
    };
    let named = !(level.scgi || level.uwsgi || level.proxy_h2 && cache.is_none());
    let url = |peer: &Addr, uri: &str| format!("{scheme}://{}", peer.with_uri(if named { uri } else { "" }));
    let unmarked = |peer: &dyn std::fmt::Display, uri: &str| format!("{scheme}://{peer}{}", if named { uri } else { "" });
    let got = loop {
        let Some(i) = up.choose(tried, &mut hashed) else {
            log_at(level, r, "error", "no live upstreams while connecting to upstream", &unmarked(&host, &uri));
            listed(&mut addrs, if up.name.is_empty() { host } else { &up.name });
            (listed(&mut statuses, "502"), times.push([None, None, Some(0)]), bytes.push([0; 3]));
            break None
        };
        let (addr, mut held) = (up.peers[i].addr.clone(), Some(up.held(i)));
        last = Some(i);
        listed(&mut addrs, up.addr_text(i));
        let (taken, cached, handshake) = {
            let taken = up.take_in_turn(&addr, tag, level.proxy_h2, &mut waited).await;
            let (cached, handshake) = (taken.is_some(), p.ssl && taken.as_ref().is_none_or(|c| matches!(c.stream, Stream::Tcp(_))));
            (taken, cached, handshake)
        };
        let socket = bind.filter(|_| !cached).and_then(|b| if let Addr::Inet(a) = &addr { Some(bound(a, b)) } else { None });
        if socket.as_ref().is_some_and(Option::is_none) { return special(500); }
        let (start, mut time, mut counted) = (crate::clock::tick_instant(), [None; 3], [0; 3]);
        let names = level.proxy_ssl.certificate_vars.as_ref().filter(|_| handshake).map(|(c, k, prefix)| (c.render(r, &Sent::default()), k.render(r, &Sent::default()), prefix));
        let tls = match (names.filter(|(c, ..)| !c.is_empty()), level.proxy_ssl.client().filter(|_| handshake)) {
            (Some((c, k, prefix)), Some(base)) => match crate::tls::client_cert(base, (&crate::tls::certificate_path(prefix, &c), &crate::tls::key_path(prefix, &k), level.proxy_ssl.passwords()), level.proxy_ssl.certificate_cache.as_deref()) {
                Ok(tls) => Some(tls),
                Err(e) => { error_log(level, r, &e); return special(500) }
            },
            (_, tls) => tls.cloned(),
        };
        let connecting = crate::clock::tick_instant();
        let conn = match (taken, &tls) {
            (Some(conn), None) => Ok(conn),
            (taken, tls) => {
                let seat = match (!cached).then(seat).transpose() {
                    Ok(seat) => seat,
                    Err(n) => { log_at(level, r, "alert", &format!("{n} worker_connections are not enough while {CONNECTING}"), &url(&addr, &uri)); return special(500) }
                };
                Box::pin(opened_to(taken, &addr, (socket.flatten(), seat, connecting), (tls.as_ref(), name.as_deref()), level)).await
            }
        };
        let slot = level.proxy_h2.then(|| crate::h2::slot_for(asked.clone()));
        let all_here = !(pass_body && unread.is_some());
        let in_memory = all_here && file.as_ref().is_none_or(|f| f.0 == 0);
        let handed = file.as_ref().filter(|f| all_here && slot.is_some() && asked.is_some() && f.0 > 0 && f.0 == sending.length && req.is_empty()).map(|f| &f.1);
        let conn = conn.map(|mut c| {
            if level.tcp_nodelay && !c.nodelay && (!all_here || pass_body && body_came_apart(level, r)) { c.set_nodelay(); }
            let Some(slot) = &slot else { return c };
            let stream = match asked.as_ref().filter(|_| handed.is_some() || in_memory && crate::h2::goes_at_once(&c, req.len())) {
                Some(asked) => {
                    let polled = crate::h2::Polled::new(c, asked, level.proxy_buffer_size, slot.clone(), sending);
                    Stream::Http2(match handed { Some(file) => polled.with_file(file.clone(), file_reads(level, p.ssl)), None => polled })
                }
                None => {
                    let (ours, theirs) = tokio::io::duplex(65536);
                    let asking = (!all_here).then(|| slot.lock().unwrap().passes_on());
                    crate::clock::spawn_local(crate::h2::upstream(c, theirs, if p.ssl { "https" } else { "http" }, level.proxy_buffer_size, slot.clone(), sending));
                    Stream::Pipe(Pipe::Duplex(ours, asking))
                }
            };
            let mut c = Conn::new(stream, connecting);
            c.slot = Some(slot.clone());
            c
        });
        let begun = conn.is_ok();
        let fetched = match conn {
            Ok(conn) => {
                time[0] = Some(crate::clock::since(connecting).as_millis());
                if handed.is_some() { counted[2] = sending.length; }
                fetch(conn, connecting, (&req, file.as_ref().filter(|_| handed.is_none()).map(|(n, f)| (&**f, *n, chunked, file_reads(level, p.ssl)))), level, client.as_deref_mut(), (&mut time, &mut counted), &rate, unread.as_mut().filter(|_| pass_body), level.max_body, (upgrade, hints, !cacheable && !level.proxy_ignore_client_abort)).await
            }
            Err(e) => Err(e),
        };
        let mut fetched = fetched;
        if cacheable && !level.proxy_ignore_client_abort && fetched.is_ok() && client.as_deref().is_some_and(went) { fetched = Err(NoAnswer::Gone(String::new())); }
        let trailers = slot.as_ref().filter(|_| level.proxy_pass_trailers).map(|slot| Trailers { slot: slot.clone(), hide: level.proxy_hide_header.clone(), pass: level.proxy_pass_header.clone(), to: r.shared.clone() });
        if let (Some(t), Ok((_, Some(c)))) = (&trailers, &mut fetched) { Box::pin(t.take(&mut c.stream, Some(level.proxy_read_timeout))).await; }
        let closed = matches!(fetched, Err(NoAnswer::Closed(_)));
        let unanswered = matches!(fetched, Err(NoAnswer::Gone(_)));
        left = unanswered;
        let stream_failed = slot.as_ref().is_some_and(|slot| slot.lock().unwrap().end == crate::h2::End::Failed);
        let failure = if stream_failed || matches!(fetched, Err(NoAnswer::Other(_))) { "invalid_header" } else { "error" };
        failed = failure;
        let (mut kept, mut why, mut severity) = (None, String::new(), "error");
        let mut answer = match fetched {
            Ok((resp, conn)) => {
                if resp.http09 { log_at(level, r, "error", &format!("upstream sent no valid HTTP/1.0 header while {READING_HEAD}"), &url(&addr, &uri)); }
                kept = Some(conn);
                Some(resp)
            }
            Err(NoAnswer::Gone(gone)) => {
                if !gone.is_empty() { log_at(level, r, "info", &gone, &url(&addr, &uri)); }
                Some(Response { status: 499, ..Response::default() })
            }
            Err(NoAnswer::TimedOut(action)) => { why = format!("{TIMED_OUT} while {action}"); Some(special(504)) }
            Err(NoAnswer::Client(status)) => {
                time[2] = Some(crate::clock::since(start).as_millis());
                times.push(time);
                bytes.push(counted);
                listed(&mut statuses, "-");
                up.done(i, false);
                return Response { upstream_addr: Some(addrs), upstream_status: Some(statuses), upstream_time: Some(times), upstream_bytes: Some(bytes), ..broken_body(r, status) };
            }
            Err(NoAnswer::Closed(msg) | NoAnswer::Other(msg)) => { why = msg; None }
            Err(NoAnswer::Unread(cut)) => {
                let (how, msg) = cut.reason(r.body_file.as_ref().map_or(std::path::Path::new(""), AsRef::as_ref), file_reads(level, p.ssl));
                (severity, why) = (how, format!("{msg} while {SENDING}"));
                None
            }
            Err(NoAnswer::Unconnected(how, msg)) => { (severity, why) = (how, msg); None }
        };
        if let Some(slot) = slot.as_ref().filter(|_| stream_failed && !why.is_empty()) { why = format!("{} while {READING_HEAD}", failed_over_h2(slot)); }
        if !why.is_empty() {
            let late = answer.as_ref().is_some_and(|a| a.generated);
            log_at(level, r, severity, &why, &if late { unmarked(&addr, &uri) } else { url(&addr, &uri) });
        }
        if counted[0] > 0 && r.method != "HEAD" && answer.as_ref().is_some_and(|a| a.rest.is_none() && (ignored("x-accel-redirect") || a.upstream.named("x-accel-redirect").next().is_none())) {
            log_at(level, r, "warn", &format!("{MORE} while {}", if level.proxy_buffering { "reading upstream" } else { READING_HEAD }), &url(&addr, &uri));
        }
        time[2] = Some(crate::clock::since(start).as_millis());
        times.push(time);
        bytes.push(counted);
        if !(cached && closed && failure == "error") { tries -= 1; }
        let status = answer.as_ref().map(|a| a.status);
        if unanswered { listed(&mut statuses, "-") } else { listed(&mut statuses, decimal(&mut [0; 20], status.unwrap_or(502).into())) }
        let timeout = level.proxy_next_upstream_timeout;
        let timed_out = answer.as_ref().is_some_and(|a| a.generated);
        let again = if timed_out { next("timeout") } else { status.map_or(next(failure), |s| tries > 0 && next_status(s)) } && (timeout.is_zero() || crate::clock::since(first) < timeout) && (resend || !begun);
        match kept.filter(|_| !again) {
            Some(conn) if level.proxy_h2 => if let Some(slot) = slot.as_ref().filter(|slot| answer.as_ref().is_some_and(|a| a.rest.is_none()) && (conn.is_some() || slot.lock().unwrap().bodiless)) {
                crate::h2::give_back(slot, (up.clone(), addr.clone(), tag, Some(level.proxy_read_timeout).filter(|t| !t.is_zero())));
            }
            conn => if let Some(conn) = conn.flatten() { up.put(conn, addr.clone(), tag) },
        }
        if let (Some(a), Some(h)) = (answer.as_ref().filter(|a| up.sticky_learn.is_some() && !again && !a.generated && a.status != 499), held.as_mut()) {
            let created = up.sticky_learn.iter().flat_map(|l| &l.plain.create).map(|t| t.render(r, &Sent { upstream: a.upstream.clone(), ..Sent::default() })).find(|v| !v.is_empty());
            up.learn(i, created, hashed.session.as_deref(), h);
        }
        if let Some(up) = answer.as_mut().and_then(|a| a.tunnel.as_mut()) { (up.1, up.2) = (url(&addr, &uri), start); }
        if let Some(rest) = answer.as_mut().and_then(|a| a.rest.as_mut()).filter(|_| !again) {
            (rest.started, rest.trailers, rest.to) = (start, trailers, Some((scheme.to_string(), addr.clone(), if named { std::mem::take(&mut uri) } else { String::new() })));
            (rest.slot, rest.home, rest.held) = (slot, Some((up.clone(), addr.clone(), tag)), held.take());
        }
        if up.done(i, answer.is_none() || timed_out || again && !matches!(status, Some(403 | 404))) {
            let action = why.rsplit_once(" while ").map_or(READING_HEAD, |w| w.1);
            log_at(level, r, "warn", &format!("upstream server temporarily disabled while {action}"), &url(&addr, &uri));
        }
        if !again || tries == 0 { break answer }
    };
    let answer = got;
    recycle_asked(req);
    if let (Some(zone), Some(a), Some(e)) = (cache, answer.as_ref().filter(|a| a.status == 304 && !a.generated), stale.as_ref().filter(|_| revalidate)) {
        noted("REVALIDATED");
        let now = crate::clock::seconds();
        let said = |headers: &crate::vars::Lines| crate::cache::said(headers, &level.proxy_ignore_headers, now).and_then(|(until, updating)| until.map(|u| (u, updating)));
        let valid = said(&a.upstream).or_else(|| said(&e.upstream)).or_else(|| crate::cache::validity(&level.proxy_cache_valid, e.status).map(|t| (now.saturating_add(t.as_secs() as i64), 0)));
        let vary = a.upstream.iter().any(|h| h.0.eq_ignore_ascii_case("vary")).then(|| crate::cache::vary(&a.upstream)).flatten().filter(|_| !level.proxy_ignore_headers.iter().any(|i| i == "vary"));
        if let Some(valid) = valid { zone.renew(&key, e, valid, vary.map(|v| (v, &r.headers[..]))); }
        let mut kept = hit(e.again());
        (kept.upstream_addr, kept.upstream_status, kept.upstream_time, kept.upstream_bytes) = (Some(addrs), Some(statuses), Some(times), Some(bytes));
        return kept;
    }
    let usable = |e: &crate::cache::Entry| {
        let condition = answer.as_ref().map_or(Cow::Borrowed(failed), |a| if a.generated { "timeout".into() } else { format!("http_{}", a.status).into() });
        level.proxy_cache_use_stale.iter().any(|c| *c == condition) || answer.as_ref().is_none_or(|a| a.generated) && e.erring()
    };
    if let Some(e) = stale.filter(|e| usable(e)) {
        noted("STALE");
        let mut kept = hit(e);
        (kept.upstream_addr, kept.upstream_status, kept.upstream_time, kept.upstream_bytes) = (Some(addrs), Some(statuses), Some(times), Some(bytes));
        return kept;
    }
    let (upstream_addr, upstream_status, upstream_time, upstream_bytes, proxy_host) = (Some(addrs), Some(statuses), Some(times), Some(bytes), sent.proxy_host.take());
    let Some(mut resp) = answer else { return Response { upstream_addr, upstream_status, upstream_time, upstream_bytes, proxy_host, ..special(502) } };
    (resp.upstream_addr, resp.upstream_status, resp.upstream_time, resp.upstream_bytes, resp.proxy_host) = (upstream_addr, upstream_status, upstream_time, upstream_bytes, proxy_host);
    if left { return resp }
    let accel = |name: &str| resp.upstream.named(name).next().filter(|_| !ignored(name)).map(str::to_string);
    if let Some(rate) = accel("x-accel-limit-rate").and_then(|v| v.parse().ok()) { r.shared.limit_rate.set(rate); }
    if let Some(to) = accel("x-accel-redirect") { return accel_redirect(resp, to) }
    let untouched = cache.is_some() && !resp.headers.iter().any(|h| ["set-cookie", "location", "refresh"].iter().any(|n| h.0.eq_ignore_ascii_case(n)));
    let early = untouched.then(|| proxy_no_cache(level, r, &mut resp));
    let kept = cache.map(|_| if early == Some(true) { Unmasked::default() } else { (resp.ctype.as_deref().map(str::to_string), resp.headers.clone()) });
    if up.sticky_cookie.is_some() { sent.proxy_host.clone_from(&resp.proxy_host); }
    location_headers(r, level, &mut resp);
    if let (Some(c), Some(i)) = (&up.sticky_cookie, last) { resp.headers.insert(0, ("Set-Cookie".into(), crate::upstream::cookie_header(c, &crate::upstream::sticky_id(&up.peers[i]), |t| t.render(r, &sent), crate::clock::seconds()).into())) }
    resp.unconditional = cache.is_none() || scarce;
    let no_cache = early.unwrap_or_else(|| cache.is_some() && proxy_no_cache(level, r, &mut resp));
    let discarded = if cache.is_some() { no_cache } else { level.proxy_store.is_none() };
    if discarded && !r.shared.updater && !level.proxy_force_ranges { return resp }
    if let Some(zone) = cache.filter(|_| bypass && !no_cache) {
        let (name, looked) = zone.resolved(&main, &r.headers);
        (key, uses, md5) = (name, zone.used(&looked), looked.md5);
    }
    let keys = (key.into_owned(), main, md5);
    Box::pin(kept_answer(resp, (level, r, prefix), cache.zip(kept), keys, (locked, uses, far, no_cache))).await
}

type Unmasked = (Option<String>, Vec<Field>);

async fn kept_answer(mut resp: Response, (level, r, prefix): (&Level, &Request, &str), cache: Option<(&Arc<crate::cache::Zone>, Unmasked)>, (key, main, md5): (String, String, [u8; 16]), (locked, uses, far, no_cache): (Option<Option<crate::cache::Held>>, u64, bool, bool)) -> Response {
    let ignored = |name: &str| level.proxy_ignore_headers.iter().any(|i| i == name);
    let (cache, kept) = cache.unzip();
    let vary = if ignored("vary") { Some(Vec::new()) } else { crate::cache::vary(&resp.upstream) };
    let cacheable = !matches!(locked, Some(None)) && uses >= level.proxy_cache_min_uses && !far && !no_cache && vary.is_some() && !resp.unbuffered;
    let now = crate::clock::seconds();
    let said = cache.filter(|_| cacheable).and_then(|_| crate::cache::said(&resp.upstream, &level.proxy_ignore_headers, now));
    let valid = said.and_then(|(until, updating)| until.or_else(|| crate::cache::validity(&level.proxy_cache_valid, resp.status).map(|t| now.saturating_add(t.as_secs() as i64))).map(|u| (u, updating)));
    if let Some(((zone, valid), kept)) = cache.zip(valid).zip(kept).filter(|_| !precondition_fails(r, &resp)) {
        if header(r, "range").is_some() { finish(&mut resp, (level, r)).await; }
        let length = resp.upstream.iter().find(|h| h.0.eq_ignore_ascii_case("content-length")).and_then(|h| h.1.parse().ok());
        if has_header(&resp, "accept-ranges") { allow_ranges(&mut resp, true, length.is_some()); }
        resp.unknown_length |= length.is_none();
        let unsatisfiable = resp.ranges && resp.status == 200 && ranges_asked(r, &resp).is_some_and(|(_, asked)| asked.is_err());
        let line = resp.status_line.as_deref().map(|l| crate::vars::text(l));
        let lock = locked.flatten();
        let temp = match if unsatisfiable { Ok(None) } else if zone.use_temp {
            let to = buffering(level, &resp).3;
            zone.temp_open((to.0.as_path(), to.1.as_slice()))
        } else { zone.temp_beside(crate::cache::At(&main, &key, Some(md5)), (vary.as_deref().unwrap_or_default(), &r.headers)) } {
            Err(msg) => {
                log_at(level, r, "crit", &msg, "");
                return Response { upstream_addr: resp.upstream_addr.take(), upstream_status: resp.upstream_status.take(), upstream_time: resp.upstream_time.take(), upstream_bytes: resp.upstream_bytes.take(), logged: Some(resp.status), ..special(444) };
            }
            Ok(t) => t,
        };
        let store = Store { file: None, zone: Some(zone.clone()), keys: (main, key, md5), head: (resp.status, kept.0, kept.1.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()), told: (length, line, resp.upstream.clone()), times: (valid.0, valid.1, crate::cache::stale_if_error(&resp.upstream, &level.proxy_ignore_headers)), vary: vary.filter(|names| !names.is_empty()).map_or_else(Default::default, |names| (names, r.headers.to_vec())), raw: Kept::default(), lock, refreshed: None, temp, filling: None, log: (level.error_log.clone(), r.shared.number, About(r, "", None).to_string()) };
        if unsatisfiable {} else if let Some(rest) = resp.rest.as_mut() { rest.store = Some(Box::new(store)); } else if resp.cut.is_none() { store.put_body(&resp.body); }
    } else if let Some(to) = level.proxy_store.as_ref().filter(|_| cache.is_none() && r.method == "GET" && resp.status == 200 && !resp.unbuffered && !resp.generated) {
        let path = to.as_ref().map_or_else(|| file_path(level, r, prefix), |t| os_path(&t.render(r, &Sent::default())));
        let mtime = resp.upstream.iter().find(|h| h.0.eq_ignore_ascii_case("last-modified")).and_then(|h| expires::http_time(&h.1));
        let store = Store { log: (level.error_log.clone(), r.shared.number, About(r, "", None).to_string()), ..Store::file(StoreFile { path, temp: (level.proxy_temp_path.clone(), level.proxy_temp_levels.clone()), access: level.proxy_store_access, mtime }) };
        if let Some(rest) = resp.rest.as_mut() { rest.store = Some(Box::new(store)); } else if resp.cut.is_none() { store.put_body(&resp.body); }
    }
    if r.shared.updater { finish_discarding(&mut resp, (level, r)).await; }
    if level.proxy_force_ranges && !resp.ranges {
        force_ranges(&mut resp, (level, r)).await;
    }
    resp
}

fn listed(list: &mut String, item: &str) {
    if !list.is_empty() { list.push_str(", "); }
    list.push_str(item);
}

fn accel_redirect(mut resp: Response, to: String) -> Response {
    const KEPT: &[&str] = &["set-cookie", "content-disposition", "cache-control", "expires", "accept-ranges"];
    resp.headers.retain(|h| KEPT.contains(&h.0.to_ascii_lowercase().as_str()));
    let named = to.starts_with('@');
    let Some((uri, args)) = (if named { Some((to, None)) } else { unsafe_uri(&to) }) else { return Response { headers: resp.headers, ..special(404) } };
    let target = args.map_or_else(|| uri.clone(), |a| format!("{uri}?{a}"));
    Response { internal: Some(Box::new((target, if named { Goal::Named } else { Goal::Uri(uri) }))), as_get: !named, ..resp }
}

fn updater(r: &Request) -> Request {
    let shared = crate::vars::Shared { number: r.shared.number, updater: true, vars: r.shared.vars.borrow().clone().into(), id: r.shared.id.clone(), ..Default::default() };
    Request { shared: Rc::new(shared), ..r.clone() }
}

fn location_headers(r: &Request, level: &Level, resp: &mut Response) {
    let hidden = |name: &str| hidden(&level.proxy_hide_header, &level.proxy_pass_header, name);
    resp.headers.retain(|h| !hidden(&h.0));
    if hidden("content-type") && !resp.generated { resp.ctype = None; }
    for h in resp.headers.iter_mut().filter(|h| h.0.eq_ignore_ascii_case("set-cookie")) {
        match rewrite_cookie(r, &h.1, level) {
            Ok(cookie) => if let Some(cookie) = cookie { h.1 = cookie.into(); },
            Err(failed) => {
                log_at(level, r, "alert", &failed.0, "");
                *resp = Response { upstream: std::mem::take(&mut resp.upstream), logged: Some(resp.status), ..special(CLOSED) };
                return
            }
        }
    }
    resp.relative = !rewrite_redirect(r, level, &mut resp.headers);
}

fn field((name, value): (String, String)) -> Field { (name.into(), value.into()) }

fn has_header(resp: &Response, name: &str) -> bool {
    resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case(name))
}

async fn force_ranges(resp: &mut Response, at: (&Level, &Request)) {
    let known = resp.rest.as_ref().is_none_or(|rest| rest.length.is_some());
    let passes = |resp: &Response| resp.rest.as_ref().is_some_and(|rest| rest.store.is_none()) && (!known || matches!(ranges_asked(at.1, resp), Some((_, Ok(Some(ranges)))) if ranges.len() == 1));
    if resp.status == 200 && header(at.1, "range").is_some() && !passes(resp) { finish(resp, at).await; }
    allow_ranges(resp, true, known);
}

fn allow_ranges(resp: &mut Response, single: bool, known: bool) {
    resp.headers.retain(|h| !h.0.eq_ignore_ascii_case("accept-ranges"));
    if !known { return; }
    if resp.status == 200 { resp.headers.push(("Accept-Ranges".into(), "bytes".into())); }
    (resp.ranges, resp.single_range) = (true, single);
}

fn range_cacheable(r: &Request, max: Option<u64>) -> bool {
    let (Some(max), Some(v)) = (max, header(r, "range")) else { return true };
    if max == 0 { return false }
    let Some(spec) = v.get(..6).filter(|p| p.eq_ignore_ascii_case("bytes=")).map(|_| v[6..].trim_start_matches(' ')) else { return true };
    if spec.starts_with('-') { return false }
    let digits = &spec[..spec.find(|c: char| !c.is_ascii_digit()).unwrap_or(spec.len())];
    digits.parse::<u64>().ok().filter(|&o| o <= i64::MAX as u64).is_none_or(|o| o < max)
}

fn rewrite_redirect(r: &Request, level: &Level, headers: &mut [Field]) -> bool {
    let rules = level.proxy_redirect.as_deref().unwrap_or_default();
    if rules.is_empty() { return false }
    let mut changed = false;
    for (name, value) in headers.iter_mut() {
        let location = name.eq_ignore_ascii_case("location");
        let start = if location { Some(0) } else if name.eq_ignore_ascii_case("refresh") { value.to_ascii_lowercase().find("url=").map(|i| i + 4) } else { None };
        let Some(start) = start else { continue };
        if let Some(new) = rules.iter().find_map(|rw| cookie_value(r, level, rw, value.split_at(start), false)) {
            *value = new.into();
            changed |= location;
        }
    }
    changed
}

type Attribute<'a> = (&'a str, Option<Cow<'a, str>>);

fn rewrite_cookie(r: &Request, cookie: &str, level: &Level) -> Result<Option<String>, Failed> {
    if level.proxy_cookie_domain.is_none() && level.proxy_cookie_path.is_none() && level.proxy_cookie_flags.is_none() { return Ok(None) }
    let mut attrs: Vec<Attribute> = Vec::with_capacity(12);
    for a in cookie.split(';') {
        let a = a.trim_start_matches(' ');
        let attr = a.split_once('=').map_or((a.trim_end_matches(' '), None), |(n, v)| (n.trim_end_matches(' '), Some(Cow::Borrowed(v.trim_matches(' ')))));
        if attrs.is_empty() && attr.1.is_none() { return Ok(None) }
        attrs.push(attr);
    }
    let mut changed = false;
    for (name, value) in attrs.iter_mut().skip(1) {
        let (domain, rules) = if name.eq_ignore_ascii_case("domain") { (true, &level.proxy_cookie_domain) } else if name.eq_ignore_ascii_case("path") { (false, &level.proxy_cookie_path) } else { continue };
        let (Some(rules), Some(v)) = (rules, value.as_mut()) else { continue };
        if let Some(new) = rules.iter().find_map(|rw| cookie_value(r, level, rw, ("", v), domain)) { (*v, changed) = (new.into(), true); }
    }
    if let Some(rules) = &level.proxy_cookie_flags { changed |= cookie_flags(r, rules, level, &mut attrs)?; }
    if !changed { return Ok(None) }
    let mut new = String::with_capacity(attrs.iter().map(|(n, v)| n.len() + v.as_ref().map_or(0, |v| v.len() + 1) + 2).sum());
    for (i, (name, value)) in attrs.iter().enumerate() {
        if i > 0 { new.push_str("; "); }
        new.push_str(name);
        if let Some(value) = value { new.push('='); new.push_str(value); }
    }
    Ok(Some(new))
}

fn cookie_flags(r: &Request, rules: &[CookieFlags], level: &Level, attrs: &mut Vec<Attribute>) -> Result<bool, Failed> {
    let name = attrs[0].0;
    let matches = |rule: &CookieFlags| Ok(match &rule.cookie { CookiePattern::Regex(re) => re.captures(name, &r.shared.steps)?.map(|c| r.set_captures(re, &c)).is_some(), CookiePattern::Text(t) => unsent(t, r).eq_ignore_ascii_case(name) });
    let mut found = None;
    for rule in rules { if matches(rule)? { found = Some(rule); break } }
    let Some(rule) = found else { return Ok(false) };
    let mut bits = 0;
    for f in rule.flags.iter().map(|f| unsent(f, r)).filter(|f| !f.is_empty()) {
        match crate::conf::COOKIE_FLAGS.iter().position(|k| k.eq_ignore_ascii_case(&f)) { Some(i) => bits |= 1 << i, None => error_log(level, r, &format!("invalid proxy_cookie_flags flag \"{f}\"")) }
    }
    let samesite = [6, 5, 4].into_iter().find(|i| bits & 1 << i != 0).map(|i| ["None", "Lax", "Strict"][i - 4]);
    let (mut set, removed) = ([bits & 1 != 0, bits & 2 != 0, samesite.is_some()], [bits & 4 != 0, bits & 8 != 0, bits & 128 != 0]);
    attrs.retain_mut(|(name, value)| {
        let Some(k) = ["secure", "httponly", "samesite"].iter().position(|k| k.eq_ignore_ascii_case(name)) else { return true };
        if k == 2 && set[k] { *value = samesite.map(Cow::Borrowed); }
        std::mem::take(&mut set[k]) || !removed[k]
    });
    attrs.extend((0..3).filter(|&k| set[k]).map(|k| (["Secure", "HttpOnly", "SameSite"][k], samesite.filter(|_| k == 2).map(Cow::Borrowed))));
    Ok(bits != 0)
}

fn unsent<'a>(text: &'a Template, r: &Request) -> Cow<'a, str> {
    text.fixed().map_or_else(|| Cow::Owned(text.render(r, &Sent::default())), Cow::Borrowed)
}

fn cookie_value(r: &Request, level: &Level, rw: &CookieRewrite, (before, value): (&str, &str), domain: bool) -> Option<String> {
    let replacement = || unsent(&rw.replacement, r);
    match &rw.pattern {
        CookiePattern::Regex(re) => {
            let caps = re.captures(value, &r.shared.steps).unwrap_or_else(|failed| { log_at(level, r, "alert", &failed.0, ""); None });
            r.set_captures(re, &caps?);
            Some([before, &replacement()].concat())
        }
        CookiePattern::Text(p) if domain => {
            let (dot, rest) = value.strip_prefix('.').map_or(("", value), |rest| (".", rest));
            rest.eq_ignore_ascii_case(&unsent(p, r)).then(|| [before, dot, &replacement()].concat())
        }
        CookiePattern::Text(p) => value.strip_prefix(&*unsent(p, r)).map(|rest| [before, &replacement(), rest].concat()),
    }
}

pub const PROXY_DROPPED: &[&str] = &["host", "connection", "content-length", "transfer-encoding", "keep-alive", "te", "expect", "upgrade"];

pub fn proxy_set_headers<'a, K: Kind>(level: &'a LevelOf<K>, r: &Request, sent: &Sent) -> Vec<(&'a String, String)> {
    level.proxy_set_header.iter().map(|(n, v, _)| (n, v.render(r, sent))).collect()
}

#[derive(Clone, Copy)]
pub struct Pass<'a> {
    pub host: &'a str,
    pub ssl: bool,
    pub uri: Option<&'a str>,
    pub url: Option<&'a Template>,
    pub grpc: bool,
    pub args: bool,
}

impl<'a> From<&'a Proxy> for Pass<'a> {
    fn from(p: &'a Proxy) -> Pass<'a> {
        Pass { host: &p.host, ssl: p.ssl, uri: p.uri.as_deref(), url: p.url.as_ref(), grpc: p.grpc, args: false }
    }
}

impl<'a> From<&'a PlainPass> for Pass<'a> {
    fn from(p: &'a PlainPass) -> Pass<'a> {
        Pass { host: &p.host, ssl: p.ssl, uri: p.uri.as_deref(), url: p.url.as_ref(), grpc: p.grpc, args: false }
    }
}

pub fn upstream_uri(p: Pass<'_>, r: &Request, prefix: &str) -> Result<(String, String, bool), String> {
    let Some(url) = p.url else {
        let rest = || escape_uri(r.uri.get(prefix.len()..).unwrap_or_default());
        return Ok((p.host.to_string(), p.uri.map_or_else(|| passed(r), |u| format!("{u}{}{}", rest(), args(r))), p.ssl));
    };
    let url = url.render(r, &Sent::default());
    let schemes: &[(&str, bool)] = if p.grpc { &[("grpc://", false), ("grpcs://", true), ("", false)] } else { &[("http://", false), ("https://", true)] };
    let scheme = schemes.iter().find(|(s, _)| url.get(..s.len()).is_some_and(|u| u.eq_ignore_ascii_case(s)));
    let Some((rest, ssl)) = scheme.map(|(s, ssl)| (&url[s.len()..], *ssl)) else { return Err(format!("invalid URL prefix in \"{url}\"")) };
    let rooted = |uri: &str| if p.args && uri.starts_with('?') { format!("/{uri}") } else { uri.to_string() };
    if let Some((path, uri)) = crate::conf::unix_url(rest) { return Ok((format!("unix:{path}"), uri.map_or_else(|| passed(r), |u| rooted(&u)), ssl)) }
    let args = p.args && !rest.starts_with('[');
    let (host, uri) = rest.find(|c| c == '/' || args && c == '?').map_or((rest, None), |i| (&rest[..i], Some(rooted(&rest[i..]))));
    if host.is_empty() { return Err(format!("no host in upstream \"{rest}\"")) }
    Ok((host.to_string(), uri.unwrap_or_else(|| passed(r)), ssl))
}

async fn resolved(host: &str, uri: String, p: &Proxy, level: &Level) -> Result<(String, String, Arc<Upstream>), u16> {
    if let Some(path) = host.strip_prefix("unix:") { return Ok(("localhost".into(), uri, Arc::new(Upstream::new(vec![Peer::new(Addr::Unix(os_path(path).into()))])))) }
    if let Some(up) = p.groups.iter().find(|g| g.0.eq_ignore_ascii_case(host) && !twinx_engine::addr::has_port(host)).map(|g| g.1) { return Ok((host.to_string(), uri, up.now())); }
    let (name, port) = crate::conf::host_port(host, if p.ssl { 443 } else { 80 }).ok_or(500u16)?;
    let implicit = p.implicit.lock().unwrap().get(&format!("{}:{port}", name.to_ascii_lowercase())).cloned();
    if let Some(up) = implicit { return Ok((host.to_string(), uri, up)); }
    let addrs = match name.parse::<IpAddr>() {
        Ok(a) => vec![a],
        Err(_) => level.resolver.as_ref().ok_or(502u16)?.resolve(name, level.resolver_timeout).await.ok_or(502u16)?,
    };
    let peers = addrs.into_iter().map(|a| Peer::new(SocketAddr::new(a, port))).collect();
    Ok((host.to_string(), uri, Arc::new(Upstream::new(peers))))
}

fn ssl_name(name: &str) -> &str {
    let bracket = if name.starts_with('[') { name.find(']').unwrap_or(0) } else { 0 };
    let host = name[bracket..].find(':').map_or(name, |i| &name[..bracket + i]);
    host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host)
}

async fn connect(peer: &Addr, socket: Option<socket2::Socket>, level: &Level) -> Result<TcpStream, NoAnswer> {
    connect_within(peer, socket, level, level.proxy_connect_timeout).await
}

async fn connect_within(peer: &Addr, socket: Option<socket2::Socket>, level: &Level, wait: Duration) -> Result<TcpStream, NoAnswer> {
    number();
    let connect = async {
        match (peer, socket) {
            (Addr::Unix(path), _) => unix(path).await,
            (Addr::Inet(a), Some(socket)) => { socket.set_nonblocking(true)?; tokio::net::TcpSocket::from_std_stream(socket.into()).connect(*a).await }
            (Addr::Inet(a), None) => TcpStream::connect(a).await,
            (Addr::Name(..), _) => Err(std::io::Error::other("host not resolved")),
        }
    };
    let connect = async { let s = connect.await?; if level.proxy_socket_keepalive { socket2::SockRef::from(&s).set_keepalive(true)?; } Ok::<_, std::io::Error>(s) };
    tokio::time::timeout(wait, connect).await.map_err(|_| NoAnswer::TimedOut(CONNECTING))?.map_err(|e: std::io::Error| {
        let (severity, msg) = connect_failed(peer, matches!(peer, Addr::Unix(_)), &e);
        NoAnswer::Unconnected(severity, msg)
    })
}

pub(crate) fn connect_error(unix: bool, e: &std::io::Error) -> (&'static str, bool) {
    use libc::{EAGAIN, ECONNREFUSED, ECONNRESET, EHOSTDOWN, EHOSTUNREACH, ENETDOWN, ENETUNREACH, ETIMEDOUT};
    let common = matches!(e.raw_os_error(), None | Some(EAGAIN | ECONNREFUSED | ECONNRESET | EHOSTDOWN | EHOSTUNREACH | ENETDOWN | ENETUNREACH | ETIMEDOUT));
    (if common { "error" } else { "crit" }, unix || !common || e.raw_os_error() == Some(ENETUNREACH))
}

pub(crate) fn connect_failed(peer: &dyn std::fmt::Display, unix: bool, e: &std::io::Error) -> (&'static str, String) {
    let (severity, at_once) = connect_error(unix, e);
    let to = if at_once { format!(" to {peer}") } else { String::new() };
    (severity, format!("connect(){to} failed {} while {CONNECTING}", os_error(e)))
}

pub async fn unix(path: &std::path::Path) -> std::io::Result<TcpStream> {
    use std::os::fd::{FromRawFd, IntoRawFd};
    let s = tokio::net::UnixStream::connect(path).await?.into_std()?;
    TcpStream::from_std(unsafe { std::net::TcpStream::from_raw_fd(s.into_raw_fd()) })
}

async fn opened_to(taken: Option<Conn>, peer: &Addr, (socket, seat, connecting): (Option<socket2::Socket>, Option<Seat>, Instant), (tls, name): (Option<&Arc<rustls::ClientConfig>>, Option<&str>), level: &Level) -> Result<Conn, NoAnswer> {
    let mut conn = match taken {
        Some(conn) => conn,
        None => {
            let mut conn = Conn::new(Stream::Tcp(connect(peer, socket, level).await?), connecting);
            (conn.seat, conn.nodelay) = (seat, matches!(peer, Addr::Unix(_)));
            conn
        }
    };
    if tls.is_some() && level.tcp_nodelay && matches!(conn.stream, Stream::Tcp(_)) { conn.set_nodelay(); }
    match tls {
        Some(tls) if level.proxy_h2 => secure(conn, peer, (&crate::tls::h2(tls), name), level).await,
        Some(tls) => secure(conn, peer, (tls, name), level).await,
        None => Ok(conn),
    }
}

async fn secure(mut conn: Conn, peer: &Addr, (tls, name): (&Arc<rustls::ClientConfig>, Option<&str>), level: &Level) -> Result<Conn, NoAnswer> {
    use std::io::ErrorKind::{UnexpectedEof, WouldBlock};
    if let Stream::Tcp(s) = conn.stream {
        conn.stream = crate::tls::connect(s, (if let Addr::Inet(a) = peer { a.ip() } else { [127, 0, 0, 1].into() }, name), level.proxy_connect_timeout, tls).await.map_err(|e| match e.kind() {
            WouldBlock => NoAnswer::TimedOut(HANDSHAKING),
            UnexpectedEof => NoAnswer::Closed(format!("peer closed connection in SSL handshake while {HANDSHAKING}")),
            _ if e.raw_os_error().is_some() => NoAnswer::Closed(format!("peer closed connection in SSL handshake {} while {HANDSHAKING}", os_error(&e))),
            _ => NoAnswer::Closed(format!("SSL_do_handshake() failed (SSL: {e}) while {HANDSHAKING}")),
        })?;
    }
    Ok(conn)
}

enum NoAnswer {
    Closed(String),
    Unconnected(&'static str, String),
    Unread(Box<crate::spool::Cut>),
    TimedOut(&'static str),
    Gone(String),
    Other(String),
    Client(u16),
}

const CONNECTING: &str = "connecting to upstream";
const HANDSHAKING: &str = "SSL handshaking to upstream";
const READING_HEAD: &str = "reading response header from upstream";
const TIMED_OUT: &str = "upstream timed out (110: Connection timed out)";
const INVALID_TRAILER: &str = "memcached sent invalid trailer while reading upstream";
const PREMATURE: &str = "upstream prematurely closed connection";
const SENDING: &str = "sending request to upstream";
const BIG_HEADER: &str = "upstream sent too big header";
const MORE: &str = "upstream sent more data than specified in \"Content-Length\" header";

fn read_failed(call: &str, e: &std::io::Error) -> String {
    match (e.raw_os_error(), e.kind()) {
        (Some(_), _) => format!("{call}() failed {}", os_error(e)),
        (None, std::io::ErrorKind::TimedOut) => TIMED_OUT.to_string(),
        (None, std::io::ErrorKind::UnexpectedEof) => PREMATURE.to_string(),
        _ if crate::fastcgi::Invalid::is(e) => e.to_string(),
        (None, _) => format!("SSL_read() failed (SSL: {e})"),
    }
}

fn went(client: &Stream) -> bool {
    std::pin::pin!(crate::stream::gone(client)).as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())).is_ready()
}

fn client_gone(client: &Stream, action: &str) -> Option<String> {
    let error = client.tcp()?.take_error().ok().flatten().map_or_else(String::new, |e| format!(" {}", os_error(&e)));
    Some(format!("epoll_wait() reported that client prematurely closed connection, so upstream connection is closed too{error} while {action}"))
}

fn invalid_header(line: &str) -> String {
    let name = line.find(':').unwrap_or(line.len());
    let at = line.bytes().enumerate().position(|(i, c)| if i < name { c <= 0x20 || c == 0x7f } else { name == 0 || i > name && matches!(c, 0 | b'\r') }).unwrap_or(0);
    format!("upstream sent invalid header: \"{}\\x{:02x}...\"", &line[..at], line.as_bytes().get(at).unwrap_or(&b'\r'))
}

pub fn invalid_length(headers: &crate::vars::Lines) -> String {
    let (mut length, mut coding): (Option<(&str, &str)>, Option<(&str, &str)>) = (None, None);
    for h in headers.iter() {
        let is_length = h.0.eq_ignore_ascii_case("content-length");
        if !is_length && !h.0.eq_ignore_ascii_case("transfer-encoding") { continue }
        let (same, other) = if is_length { (&mut length, coding) } else { (&mut coding, length) };
        if let Some(before) = same { return format!("upstream sent duplicate header line: \"{}: {}\", previous value: \"{}: {}\"", h.0, h.1, before.0, before.1) }
        if other.is_some() { return "upstream sent \"Content-Length\" and \"Transfer-Encoding\" headers at the same time".to_string() }
        if is_length && h.1.parse::<usize>().is_err() { return format!("upstream sent invalid \"Content-Length\" header: \"{}: {}\"", h.0, h.1) }
        if !is_length && !h.1.eq_ignore_ascii_case("chunked") { return format!("upstream sent unknown \"Transfer-Encoding\": \"{}\"", h.1) }
        *same = Some(h);
    }
    String::new()
}

#[allow(clippy::too_many_arguments)]
fn fetch(mut conn: Conn, start: Instant, (req, file): (&[u8], Option<Whole<'_>>), level: &Level, mut client: Option<&mut Stream>, (time, bytes): (&mut [Option<u128>; 3], &mut [u64; 3]), rate: &dyn Fn(&Response) -> u64, unread: Option<&mut Unread>, max: u64, (upgrade, hints, watch): (bool, bool, bool)) -> impl Future<Output = Result<(Response, Option<Conn>), NoAnswer>> {
    let (wait, send) = (Some(level.proxy_read_timeout).filter(|t| !t.is_zero()), Some(level.proxy_send_timeout).filter(|t| !t.is_zero()));
    async move {
        use NoAnswer::{Closed, Gone, Other, TimedOut};
        let invalid = |msg: &str| Other(format!("{msg} while {READING_HEAD}"));
        let ended = conn.slot.as_ref().filter(|_| unread.is_some()).map(|slot| slot.lock().unwrap().ended());
        let s = &mut conn.stream;
        let mut answer = Vec::new();
        let handed = conn.slot.as_ref().and_then(|slot| slot.lock().unwrap().asked.as_ref().map(|h| (h.head_method, h.length)));
        let head_method = handed.map_or_else(|| req.starts_with(b"HEAD "), |h| h.0);
        let mut cut = false;
        if conn.slot.is_some() {
            let head = handed.map_or(0, |h| h.1 as u64);
            let sent;
            (sent, cut) = Box::pin(async {
                let headed = conn.slot.as_ref().map(|slot| slot.lock().unwrap().headed.clone()).unwrap_or_default();
                let (sent, answered) = send_until_headed(s, (req, file), send, headed, unread.is_none() && file.is_none()).await?;
                let cut = match unread {
                    Some(u) if answered => { u.cut |= u.left > 0 || u.chunked.is_some(); true }
                    Some(u) => pass_body_over_h2(u, client.as_deref_mut().ok_or(Other(String::new()))?, max, (s, send), ended, conn.slot.as_ref(), watch).await?,
                    None => answered,
                };
                Ok((sent, cut))
            }).await?;
            bytes[2] += head + sent;
            bytes[2] += conn.slot.as_ref().map_or(0, |slot| std::mem::take(&mut slot.lock().unwrap().passed));
        } else {
            let alone = unread.is_none() && file.is_none_or(|f| f.1 == 0);
            let went = if alone { send_at_once(s, req).await? } else { Some(0) };
            bytes[2] += went.unwrap_or(req.len()) as u64;
            if let Some(went) = went {
                let body = match unread { Some(u) => Some((u, client.as_deref_mut().ok_or(Other(String::new()))?, max)), None => None };
                let sent;
                (sent, cut) = Box::pin(send_until_answered(s, (&req[went..], file, body), send, (&mut answer, level.proxy_buffer_size, level.scgi || level.uwsgi))).await?;
                bytes[2] += sent;
                bytes[1] = answer.len() as u64;
            }
        }
        let begun = std::cell::OnceCell::new();
        let passed = || *begun.get_or_init(Instant::now);
        if conn.slot.is_some() { passed(); }
        let timer = || {
            let state = conn.slot.as_ref().map(|slot| { let e = slot.lock().unwrap(); (e.sent, e.moved) });
            let left = |from: Instant, time: Option<Duration>| time.map(|t| t.saturating_sub(from.elapsed()));
            match state {
                None => (left(passed(), wait), READING_HEAD),
                Some((Some(at), _)) => (left(at, wait), READING_HEAD),
                Some((None, moved)) => (left(moved.map_or(passed(), |m| m.max(passed())), send), SENDING),
            }
        };
        borrow_timer(&mut conn.timer);
        let (head, given, end, (status, code)) = loop {
            let (end, code) = loop {
                let buf = &answer[..answer.len().min(level.proxy_buffer_size)];
                let given = conn.slot.as_ref().filter(|_| !buf.is_empty()).and_then(|slot| slot.lock().unwrap().answered.as_ref().map(|a| a.length));
                if let Some(end) = given.filter(|&n| n <= buf.len()) { break (Some(end), None) }
                if let Some(at) = line_end(buf).filter(|_| given.is_none()) {
                    let code = status_code(&buf[..at]);
                    if code.is_none() && !(level.scgi || level.uwsgi) { break (None, None) }
                    if let Some(end) = lines_end(buf, at) { break (Some(end), code) }
                }
                if answer.len() >= level.proxy_buffer_size { return Err(invalid("upstream sent too big header")); }
                let room = (level.proxy_buffer_size - answer.len()).min(4096);
                let watched = client.as_deref().filter(|_| watch);
                let mut closed = std::pin::pin!(async { match watched { Some(c) => crate::stream::gone(c).await, None => std::future::pending().await } });
                let mut halt = std::pin::pin!(halted());
                tokio::select! {
                    biased;
                    () = &mut closed => {
                        let action = if answer.is_empty() { "sending request to upstream" } else { READING_HEAD };
                        return Err(Gone(watched.and_then(|c| client_gone(c, action)).unwrap_or_default()))
                    }
                    () = std::future::poll_fn(|_| if HALTED.load(Ordering::SeqCst) { Poll::Ready(()) } else { Poll::Pending }) => return Err(Gone(String::new())),
                    n = async { loop {
                        if conn.slot.is_none() {
                            let by = || wait.and_then(|t| passed().checked_add(t));
                            break crate::stream::reset_until(&mut conn.timer, by, crate::stream::lend(s, &mut answer, room)).await.ok_or(READING_HEAD)
                        }
                        let (left, action) = timer();
                        let time = if action == SENDING { left.into_iter().chain(wait).min() } else { left };
                        if let Some(n) = within(time, crate::stream::lend(s, &mut answer, room)).await { break Ok(n) }
                        let (left, action) = timer();
                        if conn.slot.is_none() || left.is_some_and(|t| t.is_zero()) { break Err(action) }
                    } } => match n.map_err(TimedOut)? {
                        Ok(0) => return Err(match conn.slot.as_ref().and_then(|slot| slot.lock().unwrap().unreadable.take()) {
                            Some(cut) => NoAnswer::Unread(Box::new(cut)),
                            None => Closed(format!("{PREMATURE} while {READING_HEAD}")),
                        }),
                        Ok(_) => {}
                        Err(e) => return Err(Closed(format!("{} while {READING_HEAD}", read_failed("recv", &e)))),
                    },
                    () = &mut halt => return Err(Gone(String::new())),
                }
                bytes[1] = answer.len() as u64;
            };
            let Some(end) = end else {
                time[1] = Some(crate::clock::since(start).as_millis());
                let rest = Rest { conn: Some(conn), answer, end: 0, length: None, chunked: false, rate: 0, started: start, wait, keep: false, home: None, held: None, trailers: None, slot: None, sizes: Err(level.proxy_buffer_size), coder: None, part: None, to: None, store: None, raw: None };
                return Ok((Response { status: 200, proxied: true, http09: true, unbuffered: true, rest: Some(Box::new(rest)), ..Response::default() }, None));
            };
            if let Some(given) = conn.slot.as_ref().and_then(|slot| slot.lock().unwrap().answered.take()) { break (Cow::Borrowed("HTTP/1.1"), Some(given.fields), end, (given.status, status_code(&answer))) }
            let mut head = crate::vars::as_text(&answer[..end]);
            if code.is_none() { head = cgi_head(&head, crate::fastcgi::head(&answer[..end]).map_err(|why| invalid(&why))?.map_or(200, |h| h.2)).into() }
            let status = code.or_else(|| status_code(head.as_bytes())).unwrap_or_default();
            if status != 103 { break (head, None, end, (status, code)) }
            if head.starts_with("HTTP/1.0") { return Err(invalid("upstream sent HTTP/1.0 response with early hints")) }
            let fields = upstream_lines(&head).map(|l| upstream_header(l).ok_or_else(|| invalid(&invalid_header(l)))).collect::<Result<Vec<_>, _>>()?;
            let lines: String = fields.iter().filter(|(n, _)| !hidden(&level.proxy_hide_header, &level.proxy_pass_header, n)).map(|(n, v)| format!("{n}: {v}\r\n")).collect();
            if let Some(c) = client.as_deref_mut().filter(|c| hints && !lines.is_empty() && !matches!(c, Stream::Pipe(Pipe::Duplex(..)))) {
                if let Some(handing) = c.handing() { *handing = None; }
                Box::pin(write_all(c, &crate::vars::raw(&format!("HTTP/1.1 103 Early Hints\r\n{lines}\r\n")), send_timeout(level))).await;
            }
            answer.drain(..end);
        };
        lend_timer(&mut conn.timer);
        time[1] = Some(crate::clock::since(start).as_millis());
        let version = &head[..head.bytes().position(|b| matches!(b, b'\r' | b'\n' | b' ')).unwrap_or(head.len())];
        let mut resp = Response { status, proxied: true, status_line: (!level.proxy_h2 && code.is_some()).then(|| status_line(&answer)).filter(|l| !usual(l, status)).map(|l| Box::new(l.into())), ..Response::default() };
        const HOP: &[&str] = &["connection", "keep-alive", "transfer-encoding", "content-length"];
        resp.upstream = if let Some(given) = given { given.into() } else {
            let mut lines = crate::vars::Head::with_room(head.len());
            for line in upstream_lines(&head) {
                let (name, value) = upstream_header(line).ok_or_else(|| invalid(&invalid_header(line)))?;
                lines.push(name, value);
            }
            lines.into()
        };
        let mut shared = None;
        for (i, (name, value)) in resp.upstream.iter().enumerate() {
            if name.eq_ignore_ascii_case("content-type") { resp.ctype = Some(value.to_string().into()); continue; }
            if level.proxy_cache.is_none() && hidden(&[], &level.proxy_pass_header, name) { continue; }
            let again = ["expires", "etag", "last-modified"].iter().any(|h| name.eq_ignore_ascii_case(h)) && resp.headers.iter().any(|h| h.0.eq_ignore_ascii_case(name));
            if !again && !HOP.iter().any(|h| name.eq_ignore_ascii_case(h)) {
                let shared = shared.get_or_insert_with(|| {
                    resp.headers.reserve(resp.upstream.len() - i);
                    Rc::new(resp.upstream.clone())
                });
                resp.headers.push(Text::line(shared, i));
            }
        }
        if status == 101 && upgrade {
            if level.tcp_nodelay { conn.set_nodelay(); }
            return Ok((Response { body: answer[end..].to_vec(), tunnel: Some(Box::new((conn.stream, String::new(), start))), ..resp }, None));
        }
        let values = |name: &'static str| resp.upstream.named(name);
        let two = |name: &'static str| { let mut found = values(name); [found.next(), found.next()] };
        let (length, chunked) = match (two("content-length"), two("transfer-encoding")) {
            ([None, _], [None, _]) => (None, false),
            ([Some(l), None], [None, _]) => (Some(l.bytes().all(|b| b.is_ascii_digit()).then(|| l.parse::<usize>().ok()).flatten().ok_or_else(|| invalid(&invalid_length(&resp.upstream)))?), false),
            ([None, _], [Some(c), None]) if c.eq_ignore_ascii_case("chunked") => (None, !level.proxy_h2),
            _ => return Err(invalid(&invalid_length(&resp.upstream))),
        };
        let accel = values("x-accel-redirect").next().is_some() && !level.proxy_ignore_headers.iter().any(|i| i == "x-accel-redirect");
        let no_body = head_method || [204, 304].contains(&status);
        let skipped = accel && !no_body && length != Some(0);
        let keep = status >= 200 && !closes(version, values("connection")) && !skipped && !cut;
        let told = no_body.then_some(length);
        let headers_only = level.proxy_h2 && conn.slot.as_ref().is_some_and(|s| s.lock().unwrap().bodiless);
        let (length, chunked) = if no_body || accel || headers_only { (Some(0), false) } else { (length, chunked) };
        if length == Some(0) && (no_body || accel || headers_only || !level.proxy_h2) {
            (bytes[0], bytes[1]) = ((answer.len() - end) as u64, answer.len() as u64);
            let whole = answer.len() == end;
            recycle(answer);
            return Ok((Response { told, ..resp }, Some(conn).filter(|_| keep && whole)));
        }
        let buffering = values("x-accel-buffering").filter(|_| !level.proxy_ignore_headers.iter().any(|i| i == "x-accel-buffering")).rev().find_map(|v| match v.to_ascii_lowercase().as_str() { "yes" => Some(true), "no" => Some(false), _ => None }).unwrap_or(level.proxy_buffering);
        let (first, (count, size)) = (level.proxy_buffer_size, level.proxy_buffers);
        let sizes = if buffering { Ok(Sizes { first, count, size, busy: level.proxy_busy_buffers_size.unwrap_or(2 * first.max(size)) }) } else { Err(first) };
        let rate = if buffering { rate(&resp) } else { 0 };
        Ok((Response { rest: Some(Box::new(Rest { conn: Some(conn), answer, end, length, chunked, rate, started: start, wait, keep, home: None, held: None, trailers: None, slot: None, sizes, coder: None, part: None, to: None, store: None, raw: None })), unbuffered: !buffering, ..resp }, None))
    }
}

fn hidden(hide: &[String], pass: &[String], name: &str) -> bool {
    const HIDDEN: &[&str] = &["date", "server", "x-pad", "x-accel-expires", "x-accel-redirect", "x-accel-limit-rate", "x-accel-buffering", "x-accel-charset"];
    let is = |h: &String| h.eq_ignore_ascii_case(name);
    (HIDDEN.iter().any(|h| h.eq_ignore_ascii_case(name)) || hide.iter().any(is)) && !pass.iter().any(is)
}

fn upstream_lines(head: &str) -> impl Iterator<Item = &str> {
    let mut rest = head;
    std::iter::from_fn(move || {
        let (line, after) = rest.split_at(line_end(rest.as_bytes()).unwrap_or(rest.len()));
        rest = after;
        (!line.is_empty()).then(|| line.strip_suffix('\n').unwrap_or(line))
    }).skip(1).take_while(|l| !matches!(*l, "" | "\r")).filter(|l| !l.starts_with("HTTP/")).map(|l| l.trim_end_matches('\r'))
}

fn cgi_head(head: &str, status: u16) -> String {
    let lines = head.split_inclusive('\n').filter(|l| !upstream_header(l.trim_end_matches(['\r', '\n'])).is_some_and(|(n, _)| n.eq_ignore_ascii_case("status")));
    format!("HTTP/1.0 {status}\r\n{}", lines.collect::<String>())
}

fn upstream_header(line: &str) -> Option<(&str, &str)> {
    let named = line.bytes().position(|c| c == b':' || c <= 0x20 || c == 0x7f).unwrap_or(line.len());
    let (name, value) = line.split_at(named);
    let mut value = match value.as_bytes() { [] => value, [b':', ..] => &value[1..], _ => return None };
    if name.is_empty() || value.bytes().fold(false, |bad, c| bad | (c == 0) | (c == b'\r')) { return None }
    while let Some(rest) = value.strip_prefix(' ') { value = rest; }
    while let Some(rest) = value.strip_suffix(' ') { value = rest; }
    Some((name, value))
}

async fn read_body(s: &mut Stream, after: &[u8], (length, chunked, keep, max): (Option<usize>, bool, bool, usize), rate: u64, wait: Option<Duration>, slot: Option<&crate::h2::Slot>) -> (Vec<u8>, usize, bool, Option<Box<Cut>>, String) {
    let (mut intake, mut chunk, mut failed, mut malformed, mut why) = (Intake::new(rate, after.len()), Vec::new(), false, false, PREMATURE.to_string());
    let (mut body, mut data, mut read, mut got) = (Body::new(length.filter(|_| slot.is_none()).map(|n| n as u64), chunked), Vec::new(), after.len(), false);
    let (mut came, mut over) = (body.take(after, &mut data), false);
    while came == Came::More {
        if data.len() > max { over = true; break }
        if !keep { got |= !data.is_empty(); data.clear(); }
        let n = match read_piece(s, &mut chunk, 4096, (&mut intake, read), wait, slot).await {
            Ok(n) => n,
            Err(e) => {
                malformed = crate::fastcgi::Invalid::is(&e) && data.is_empty() && !got;
                (failed, why) = (true, read_failed("readv", &e));
                break
            }
        };
        if n == 0 {
            if let Some(slot) = slot {
                (failed, malformed) = ended_over_h2(slot);
                if malformed { why = failed_over_h2(slot); }
            }
            malformed &= data.is_empty() && !got;
            break;
        }
        read += n;
        came = body.take(&chunk[..n], &mut data);
    }
    if !keep { data.clear(); }
    let cut = (over || body.cut(failed)).then(|| Box::new(Cut { length, malformed: malformed || came == Came::Malformed, failed: None }));
    if came == Came::Malformed { why = "upstream sent invalid chunked response".to_string(); }
    let why = if cut.is_none() || why.is_empty() { String::new() } else { format!("{why} while reading upstream") };
    (data, read, came == Came::Whole { followed: false }, cut, why)
}

struct Intake { rate: i64, start: i64, until: Option<Instant> }

impl Intake {
    fn new(rate: u64, read: usize) -> Intake {
        let mut intake = Intake { rate: rate as i64, start: if rate == 0 { 0 } else { seconds() }, until: None };
        intake.took(read);
        intake
    }

    fn took(&mut self, n: usize) {
        let delay = if self.rate == 0 { 0 } else { (n as i64).saturating_mul(1000) / self.rate };
        if delay > 0 { self.until = Some(Instant::now() + Duration::from_millis(delay as u64)); }
    }

    async fn limit(&mut self, read: usize) -> usize {
        if self.rate == 0 { return usize::MAX }
        loop {
            if let Some(until) = self.until { tokio::time::sleep_until(until.into()).await; }
            let limit = self.rate.saturating_mul(seconds() - self.start + 1) - read as i64;
            self.until = (limit <= 0).then(|| Instant::now() + Duration::from_millis((-limit * 1000 / self.rate + 1) as u64));
            if limit > 0 { return limit as usize }
        }
    }
}

async fn read_piece(s: &mut Stream, buf: &mut Vec<u8>, max: usize, (intake, read): (&mut Intake, usize), wait: Option<Duration>, slot: Option<&crate::h2::Slot>) -> std::io::Result<usize> {
    let limit = intake.limit(read).await.min(max);
    buf.clear();
    let mut left = wait;
    let got = loop {
        if let Some(got) = within(left, std::pin::pin!(read_more(s, buf, limit))).await { break got }
        let heard = slot.and_then(|slot| slot.lock().unwrap().heard);
        left = wait.zip(heard).map(|(t, at)| t.saturating_sub(at.elapsed())).filter(|t| !t.is_zero());
        if left.is_none() { break Err(std::io::ErrorKind::TimedOut.into()) }
    };
    if let Ok(n) = got { intake.took(n); }
    got
}

fn failed_over_h2(slot: &crate::h2::Slot) -> String {
    slot.lock().unwrap().why.clone()
}

fn ended_over_h2(slot: &crate::h2::Slot) -> (bool, bool) {
    let end = slot.lock().unwrap().end;
    (end != crate::h2::End::Whole, end == crate::h2::End::Failed)
}

fn closes<'a>(version: &str, mut connection: impl Iterator<Item = &'a str>) -> bool {
    !matches!(version.strip_prefix("HTTP/1.").map(str::as_bytes), Some([b'1'..=b'9'])) || connection.any(|v| v.as_bytes().windows(5).any(|w| w.eq_ignore_ascii_case(b"close")))
}

pub fn bound(peer: &SocketAddr, (local, transparent): (SocketAddr, bool)) -> Option<socket2::Socket> {
    use std::os::fd::AsRawFd;
    let s = socket2::Socket::new(socket2::Domain::for_address(*peer), socket2::Type::STREAM, None).ok()?;
    let set = |level: i32, name: i32| {
        let on: libc::c_int = 1;
        unsafe { libc::setsockopt(s.as_raw_fd(), level, name, (&on as *const libc::c_int).cast(), size_of::<libc::c_int>() as libc::socklen_t) == 0 }
    };
    let v4 = local.is_ipv4();
    if transparent && !(if v4 { set(libc::IPPROTO_IP, libc::IP_TRANSPARENT) } else { set(libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT) }) { return None; }
    let _ = if local.port() == 0 { set(libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT) } else { set(libc::SOL_SOCKET, libc::SO_REUSEADDR) };
    s.bind(&local.into()).ok()?;
    Some(s)
}

struct Lent<'a, T> { home: &'a RefCell<Option<T>>, out: Option<T> }

impl<'a, T> From<&'a RefCell<Option<T>>> for Lent<'a, T> {
    fn from(home: &'a RefCell<Option<T>>) -> Self { Lent { out: home.take(), home } }
}

impl<T> std::ops::Deref for Lent<'_, T> {
    type Target = Option<T>;
    fn deref(&self) -> &Option<T> { &self.out }
}

impl<T> std::ops::DerefMut for Lent<'_, T> {
    fn deref_mut(&mut self) -> &mut Option<T> { &mut self.out }
}

impl<T> Drop for Lent<'_, T> {
    fn drop(&mut self) { if self.out.is_some() || self.home.borrow().is_some() { self.home.replace(self.out.take()); } }
}

#[derive(Debug)]
pub struct Unread { left: u64, chunked: Option<Chunked>, rest: Vec<u8>, cut: bool, wait: Option<Duration>, expired: Option<Arc<std::sync::atomic::AtomicBool>> }

impl Unread {
    fn fail(&mut self, status: u16) -> u16 {
        (self.left, self.chunked, self.cut) = (0, None, true);
        status
    }

    fn broken(&self) -> bool { self.cut && self.left == 0 && self.chunked.is_none() }

    fn came(&mut self, got: Option<std::io::Result<usize>>) -> Result<usize, u16> {
        match got {
            Some(Ok(got)) if got > 0 => Ok(got),
            Some(_) if !self.expired.as_ref().is_some_and(|e| e.load(Ordering::Relaxed)) => Err(self.fail(LEFT)),
            _ => Err(self.fail(408)),
        }
    }
}

#[derive(Debug)]
pub struct Chunked { tail: Vec<u8>, dechunk: Dechunk, had: u64 }

impl Chunked {
    fn new(tail: Vec<u8>) -> Chunked {
        Chunked { tail, dechunk: Dechunk::default(), had: 0 }
    }

    fn after(raw: Vec<u8>, max: u64) -> (Vec<u8>, Chunked) {
        let mut c = Chunked::new(raw);
        let body = c.decode(max).map_or_else(|_| Vec::new(), |(body, _)| body);
        (body, c)
    }

    fn decode(&mut self, max: u64) -> Result<(Vec<u8>, bool), u16> {
        let (body, used, ended) = chunks(&self.tail, &mut self.dechunk, self.had, max)?;
        self.tail.drain(..used);
        self.had += body.len() as u64;
        Ok((body, ended))
    }
}

fn chunk(data: &[u8]) -> Vec<u8> {
    [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat()
}

async fn send_with<W: AsyncWrite + Unpin>(to: &mut W, head: &[u8], file: Option<Whole<'_>>, send: Option<Duration>) -> Result<u64, NoAnswer> {
    if let Some(file) = file.filter(|f| f.1 > 0) { return Box::pin(send_with_file(to, head, file, send)).await }
    send_up(to, head, send).await?;
    Ok(head.len() as u64)
}

async fn send_with_file<W: AsyncWrite + Unpin>(to: &mut W, head: &[u8], (file, len, chunked, reads): Whole<'_>, send: Option<Duration>) -> Result<u64, NoAnswer> {
    const PIECE: usize = 65536;
    let (mut buf, mut at, mut sent) = (Vec::with_capacity(head.len() + PIECE + 2), 0, 0);
    buf.extend_from_slice(head);
    while at < len {
        let from = buf.len();
        buf.resize(from + PIECE.min((len - at) as usize), 0);
        let read = crate::spool::read_piece(file, &mut buf[from..], at, (0, len));
        if let Err(cut) = read {
            buf.truncate(from + cut.goes(reads));
            send_up(to, &buf, send).await?;
            return Err(NoAnswer::Unread(Box::new(cut)))
        }
        at += (buf.len() - from) as u64;
        if chunked && at == len { buf.extend_from_slice(b"\r\n"); }
        send_up(to, &buf, send).await?;
        sent += buf.len() as u64;
        buf.clear();
    }
    Ok(sent)
}

async fn send_up<W: AsyncWrite + Unpin>(to: &mut W, mut data: &[u8], send: Option<Duration>) -> Result<(), NoAnswer> {
    let failed = |e: std::io::Error| NoAnswer::Closed(format!("writev() failed {} while {SENDING}", os_error(&e)));
    while !data.is_empty() { data = &data[within(send, tokio::io::AsyncWriteExt::write(to, data)).await.ok_or(NoAnswer::TimedOut(SENDING))?.map_err(failed)?..]; }
    within(send, tokio::io::AsyncWriteExt::flush(to)).await.ok_or(NoAnswer::TimedOut(SENDING))?.map_err(failed)
}

async fn send_at_once(to: &mut Stream, data: &[u8]) -> Result<Option<usize>, NoAnswer> {
    let failed = |e: std::io::Error| NoAnswer::Closed(format!("writev() failed {} while {SENDING}", os_error(&e)));
    let went = crate::stream::at_once(tokio::io::AsyncWriteExt::write(to, data)).await.transpose().map_err(failed)?.unwrap_or(0);
    if went < data.len() { return Ok(Some(went)) }
    Ok(crate::stream::at_once(tokio::io::AsyncWriteExt::flush(to)).await.transpose().map_err(failed)?.is_none().then_some(went))
}

struct Sending<'a, 'b> { to: Writing<'a, 'b>, sent: &'a Cell<u64>, failed: &'a Cell<bool> }

impl AsyncWrite for Sending<'_, '_> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let wrote = Pin::new(&mut self.to).poll_write(cx, buf);
        match &wrote { Poll::Ready(Ok(n)) => self.sent.set(self.sent.get() + *n as u64), Poll::Ready(Err(_)) => self.failed.set(true), Poll::Pending => {} }
        wrote
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context) -> Poll<std::io::Result<()>> {
        let flushed = Pin::new(&mut self.to).poll_flush(cx);
        if matches!(flushed, Poll::Ready(Err(_))) { self.failed.set(true); }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.to).poll_shutdown(cx)
    }
}

fn head_came(mut buf: &[u8], cgi: bool) -> bool {
    loop {
        let Some(at) = line_end(buf) else { return false };
        let code = status_code(&buf[..at]);
        if code.is_none() && !cgi { return true }
        let Some(end) = lines_end(buf, at) else { return false };
        if code != Some(103) { return true }
        buf = &buf[end..];
    }
}

fn file_reads(level: &Level, ssl: bool) -> crate::spool::Reads {
    crate::spool::Reads { sendfile: level.sendfile && !ssl, size: u32::try_from(level.body_buffer).unwrap_or(u32::MAX) }
}

type Whole<'a> = (&'a std::fs::File, u64, bool, crate::spool::Reads);

type Upload<'a> = (&'a [u8], Option<Whole<'a>>, Option<(&'a mut Unread, &'a mut Stream, u64)>);

async fn send_until_headed(s: &mut Stream, (req, file): (&[u8], Option<Whole<'_>>), send: Option<Duration>, headed: Arc<tokio::sync::Notify>, whole: bool) -> Result<(u64, bool), NoAnswer> {
    let (sent, failed) = (Cell::new(0), Cell::new(false));
    let went = {
        let link = RefCell::new(&mut *s);
        let mut to = Sending { to: Writing(&link), sent: &sent, failed: &failed };
        tokio::select! {
            biased;
            went = send_with(&mut to, req, file, send) => Some(went),
            () = headed.notified(), if whole => None,
        }
    };
    match went {
        Some(Ok(_)) => return Ok((sent.get(), false)),
        Some(Err(e)) => if !failed.get() || crate::stream::at_once(headed.notified()).await.is_none() { return Err(e) },
        None => if let Some((mut to, asking)) = s.split_off() {
            let rest = req[sent.get() as usize..].to_vec();
            s.pumped(crate::clock::spawn_local(async move {
                let _ = tokio::io::AsyncWriteExt::write_all(&mut to, &rest).await;
                let _held = (to, asking);
                std::future::pending().await
            }));
        },
    }
    Ok((sent.get(), true))
}

async fn send_until_answered(s: &mut Stream, (head, file, mut body): Upload<'_>, send: Option<Duration>, (answer, most, cgi): (&mut Vec<u8>, usize, bool)) -> Result<(u64, bool), NoAnswer> {
    let (link, sent, failed) = (RefCell::new(s), Cell::new(0), Cell::new(false));
    let answered = {
        let mut sending = std::pin::pin!(async {
            let mut to = Sending { to: Writing(&link), sent: &sent, failed: &failed };
            send_with(&mut to, head, file, send).await?;
            if let Some((u, client, max)) = &mut body { pass_body(u, *client, *max, (&mut to, send), None).await?; }
            Ok(())
        });
        let mut reading = std::pin::pin!(async {
            let mut from = Writing(&link);
            while answer.len() < most && !head_came(answer, cgi) {
                let room = (most - answer.len()).min(4096);
                match crate::stream::lend(&mut from, answer, room).await {
                    Ok(0) => return Err(NoAnswer::Closed(format!("{PREMATURE} while {READING_HEAD}"))),
                    Ok(_) => {}
                    Err(e) => return Err(NoAnswer::Closed(format!("{} while {READING_HEAD}", read_failed("recv", &e)))),
                }
            }
            Ok(())
        });
        tokio::select! {
            biased;
            done = &mut sending => match done {
                Ok(()) => return Ok((sent.get(), false)),
                Err(e) if failed.get() => if matches!(within(send, &mut reading).await, Some(Ok(()))) { Ok(()) } else { return Err(e) },
                Err(e) => return Err(e),
            },
            read = &mut reading => read,
        }
    };
    if let Some((u, ..)) = body { u.cut |= u.left > 0 || u.chunked.is_some(); }
    answered.map(|()| (sent.get(), true))
}

async fn pass_body<C: AsyncRead + Unpin, W: AsyncWrite + Unpin>(u: &mut Unread, client: &mut C, max: u64, to: (&mut W, Option<Duration>), ended: Option<Arc<tokio::sync::Notify>>) -> Result<u64, NoAnswer> {
    pass_body_while(u, client, max, to, ended, None, async |_: &C| std::future::pending().await).await
}

async fn pass_body_over_h2(u: &mut Unread, client: &mut Stream, max: u64, (s, send): (&mut Stream, Option<Duration>), ended: Option<Arc<tokio::sync::Notify>>, slot: Option<&crate::h2::Slot>, watch: bool) -> Result<bool, NoAnswer> {
    if let Some(parts) = client.take_parts() {
        return pass_beside(u, (parts, client), max, (s, send), ended, slot, watch).await
    }
    pass_body_while(u, client, max, (s, send), ended, slot, async |c: &Stream| {
        let stuck = slot.map(|slot| slot.lock().unwrap().stuck.clone()).unwrap_or_default();
        tokio::select! { () = crate::stream::gone(c), if watch => true, () = stuck.notified() => false }
    }).await?;
    Ok(u.cut)
}

async fn pass_beside(u: &mut Unread, (mut parts, client): (crate::stream::Parts, &mut Stream), max: u64, (s, send): (&mut Stream, Option<Duration>), ended: Option<Arc<tokio::sync::Notify>>, slot: Option<&crate::h2::Slot>, watch: bool) -> Result<bool, NoAnswer> {
    let (Some(slot), Some((mut to, asking))) = (slot.cloned(), s.split_off()) else { return Err(NoAnswer::Other(String::new())) };
    let (headed, failing) = (slot.lock().unwrap().headed.clone(), slot.clone());
    let mut own = std::mem::replace(u, Unread { left: 0, chunked: None, rest: Vec::new(), cut: true, wait: None, expired: None });
    let mut pump = Box::pin(async move {
        let sent = pass_body_while(&mut own, &mut parts, max, (&mut to, send), ended, Some(&slot), async |_: &crate::stream::Parts| std::future::pending().await).await;
        (sent, own, parts, to, asking)
    });
    let done = tokio::select! {
        biased;
        done = &mut pump => Some(done),
        () = headed.notified() => None,
        () = crate::stream::gone(client), if watch => return Err(NoAnswer::Client(LEFT)),
    };
    if let Some((sent, own, parts, to, asking)) = done {
        *u = own;
        client.put_parts(parts);
        s.pumped(crate::clock::spawn_local(async move { let _held = (to, asking); std::future::pending().await }));
        return sent.map(|_| u.cut)
    }
    s.pumped(crate::clock::spawn_local(async move {
        let (sent, _own, _parts, mut to, asking) = pump.await;
        let Err(e) = sent else { return std::future::pending().await };
        let why = match e {
            NoAnswer::TimedOut(_) => TIMED_OUT,
            NoAnswer::Client(408) => "client timed out",
            NoAnswer::Client(413) => "client intended to send too large chunked body",
            NoAnswer::Client(_) => "client prematurely closed connection",
            _ => PREMATURE,
        };
        {
            let mut ending = failing.lock().unwrap();
            if ending.end == crate::h2::End::Closed { (ending.end, ending.why) = (crate::h2::End::Failed, why.to_string()); }
        }
        drop(asking);
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut to).await;
    }));
    Ok(false)
}

async fn pass_body_while<C: AsyncRead + Unpin, W: AsyncWrite + Unpin>(u: &mut Unread, client: &mut C, max: u64, (to, send): (&mut W, Option<Duration>), ended: Option<Arc<tokio::sync::Notify>>, slot: Option<&crate::h2::Slot>, gone: impl AsyncFn(&C) -> bool) -> Result<u64, NoAnswer> {
    let (mut buf, mut written) = (vec![0u8; 4096], 0);
    let quiet = |e: NoAnswer| if matches!(e, NoAnswer::TimedOut(_)) { e } else { NoAnswer::Other(String::new()) };
    let early = || async { match &ended { Some(n) => n.notified().await, None => std::future::pending().await } };
    let fed = Cell::new(Instant::now());
    let stalled = || async {
        let (Some(slot), Some(send)) = (slot, send) else { return std::future::pending().await };
        let blocks = slot.lock().unwrap().blocks.clone();
        loop {
            let since = { let e = slot.lock().unwrap(); e.blocked.then(|| e.moved.map_or(fed.get(), |m| m.max(fed.get()))) };
            match since.map(|at| send.saturating_sub(at.elapsed())) {
                None => blocks.notified().await,
                Some(left) if left.is_zero() => return,
                Some(left) => tokio::time::sleep(left).await,
            }
        }
    };
    let mut pass = async |client: &C, data: &[u8]| {
        fed.set(Instant::now());
        let sent = tokio::select! { biased; sent = send_up(to, data, send.filter(|_| slot.is_none())) => sent, () = early() => return Ok(false), () = stalled() => Err(NoAnswer::TimedOut(SENDING)), left = gone(client) => return if left { Err(NoAnswer::Client(LEFT)) } else { Ok(false) } };
        match sent {
            Err(NoAnswer::Closed(_)) if crate::stream::at_once(early()).await.is_some() => Ok(false),
            Ok(()) => {
                if let Some(slot) = slot { slot.lock().unwrap().passed += data.len() as u64; }
                Ok(true)
            }
            Err(e) => Err(quiet(e)),
        }
    };
    let wait = u.wait;
    if u.chunked.is_none() {
        while u.left > 0 {
            let got = tokio::select! { biased; got = within(wait, client.read(&mut buf[..u.left.min(4096) as usize])) => got, () = early() => { u.cut = true; return Ok(written) }, () = stalled() => return Err(NoAnswer::TimedOut(SENDING)) };
            let got = u.came(got).map_err(NoAnswer::Client)?;
            u.left -= got as u64;
            if !pass(client, &buf[..got]).await.inspect_err(|e| if matches!(e, NoAnswer::Client(_)) { u.fail(LEFT); })? { u.cut = true; return Ok(written) }
            written += got as u64;
        }
        return Ok(written);
    }
    loop {
        let Some(c) = &mut u.chunked else { return Ok(written) };
        let (data, ended) = match c.decode(max) { Ok(got) => got, Err(status) => return Err(NoAnswer::Client(u.fail(status))) };
        let mut out = if data.is_empty() { Vec::new() } else { chunk(&data) };
        if ended { out.extend_from_slice(b"0\r\n\r\n"); }
        let tail = if ended { std::mem::take(&mut c.tail) } else { Vec::new() };
        if !pass(client, &out).await.inspect_err(|e| if matches!(e, NoAnswer::Client(_)) { u.fail(LEFT); })? { u.cut = true; return Ok(written) }
        written += out.len() as u64;
        if ended { (u.rest, u.chunked) = (tail, None); return Ok(written); }
        let got = tokio::select! { biased; got = within(wait, client.read(&mut buf)) => got, () = early() => { u.cut = true; return Ok(written) }, () = stalled() => return Err(NoAnswer::TimedOut(SENDING)) };
        let got = u.came(got).map_err(NoAnswer::Client)?;
        if let Some(c) = &mut u.chunked { c.tail.extend_from_slice(&buf[..got]); }
    }
}

fn parse<K: Kind>(r: &mut Request, head: &[u8], level: &LevelOf<K>, h2: bool) -> Result<(), u16> {
    twinx_engine::request::parse(head_of(r), head, level, h2)
}

fn head_of(r: &mut Request) -> Head<'_> {
    Head { method: &mut r.method, uri: &mut r.uri, target: &mut r.target, line: &mut r.line, headers: &mut r.headers, host: &mut r.host }
}

fn multiplexed(line: &str) -> bool {
    line.ends_with(" HTTP/2.0") || line.ends_with(" HTTP/3.0")
}

fn unsafe_uri(value: &str) -> Option<(String, Option<String>)> {
    let (path, args) = value.split_once('?').map_or((value, None), |(p, a)| (p, Some(a.to_string())));
    let safe = |p: &str| !p.is_empty() && !p.contains('\0') && !p.split('/').any(|s| s == "..");
    let decoded = decode(path).unwrap_or_else(|| path.to_string());
    (safe(path) && safe(&decoded)).then_some((decoded, args))
}

pub fn name_captures(r: &mut Request, captures: Vec<(String, String)>) {
    let (numbered, named): (Vec<_>, _) = captures.into_iter().partition(|c| c.0.bytes().all(|b| b.is_ascii_digit()));
    numbered.into_iter().for_each(|(n, v)| r.set_var(&n, v));
    r.captures = named;
}

pub fn server<'a>(config: &'a Config, listen: SocketAddr, host: Option<&str>, steps: &Steps) -> (&'a Server, Vec<(String, String)>, Option<Failed>) {
    route::server(config, &listen, host, steps)
}

pub fn unread(server_name: Arc<str>, local: SocketAddr, length: usize) -> Request {
    Request {
        method: String::new(), uri: String::new(), target: String::new(), line: String::new(), headers: Default::default(), host: None,
        server_name, peer: Cell::new(SocketAddr::from(([127, 0, 0, 1], 1))), local, started: crate::clock::Stamp::now(),
        pipelined: false, connected: Instant::now(), requests: 1, length, body: Default::default(), body_file: None,
        upstream_past: None, upstream: Default::default(), captures: Vec::new(), shared: Default::default(), ssl: None,
    }
}

pub fn route<'a, K: Kind>(config: &'a ConfigOf<K>, listen: &K::Addr, local: SocketAddr, head: &str) -> Result<(&'a ServerOf<K>, Option<usize>, Request), u16> {
    let default = route::default_server(config, listen);
    let mut r = unread(default.name.clone(), local, head.len());
    parse(&mut r, head.as_bytes(), &default.level, false)?;
    let (server, captures, failed) = route::server(config, listen, r.host.as_deref(), &r.shared.steps);
    if failed.is_some() { return Err(500) }
    name_captures(&mut r, captures);
    r.server_name = server.name.clone();
    let found = relocated(server, &r).map_err(|_| 500u16)?;
    Ok((server, found, r))
}

pub fn relocated<K: Kind>(server: &ServerOf<K>, r: &Request) -> Result<Option<usize>, Failed> {
    let twinx_engine::follow::Located { found, captures, .. } = twinx_engine::follow::located(server, &r.uri, &r.shared.steps)?;
    if let Some(captures) = captures {
        r.clear_captures();
        captures.iter().for_each(|(name, value)| r.set_var(name, crate::vars::text(value)));
    }
    Ok(found)
}

fn location_captures<K: Kind>(server: &ServerOf<K>, regex: Option<route::Hit>, r: &Request, uri: &str) {
    let Some((i, spans)) = regex else { return };
    if let Match::Regex(re) = &server.locations[i].kind && let Some(caps) = re.found(&crate::vars::raw(uri), spans) { r.set_byte_captures(re, &caps) }
}

pub fn http2(config: &Config, listen: SocketAddr, server: &Server) -> bool {
    server.level.http2 || route::on_address(config, &listen).is_some_and(|on| on.http2)
}

fn default_at(config: &Config, listen: SocketAddr) -> usize {
    route::on_address(config, &listen).map_or(0, |on| on.default)
}

pub fn default_server(config: &Config, listen: SocketAddr) -> &Server {
    route::default_server(config, &listen)
}

fn head_from(config: &Config, listen: SocketAddr, number: u64, connected: Instant) -> Instant {
    if !route::on_address(config, &listen).is_some_and(|on| on.proxy_protocol) { return connected }
    crate::proxy_protocol::accepted(number).unwrap_or(connected)
}

fn header_timeout(config: &Config, listen: SocketAddr, ssl: Option<&crate::tls::Session>, default: &Server, requests: u64) -> Duration {
    let sni = ssl.map(|s| s.server_name.trim_end_matches('.').to_ascii_lowercase()).filter(|n| !n.is_empty() && requests > 1);
    sni.map_or(default, |n| server(config, listen, Some(&n), &Default::default()).0).level.client_header_timeout
}

fn keepalive(r: &Request) -> bool {
    let http11 = http11(&r.line);
    let said = r.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("connection")).map(|(_, v)| v.to_ascii_lowercase())
        .filter_map(|c| if c.contains("close") { Some(false) } else { c.contains("keep-alive").then_some(true) }).last();
    said.unwrap_or(http11)
}

type Found<'a> = route::Found<'a, Runtime>;

fn located<'a>(server: &'a Server, r: &Request, uri: &str) -> Found<'a> {
    let (found, _, regex, failed) = route::search(server, uri, &r.shared.steps);
    location_captures(server, regex, r, uri);
    r.shared.unlocated.set(failed.is_some());
    if let Some(failed) = failed { log_at(found.1, r, "alert", &failed.0, ""); }
    (found.0, route::limited(found.1, &r.method).unwrap_or(found.1), found.2)
}

#[cfg(test)]
fn location<'a>(server: &'a Server, uri: &str) -> Found<'a> {
    route::search(server, uri, &Default::default()).0
}

fn page(status: u16) -> String {
    thread_local! { static PAGES: RefCell<Vec<(u16, String)>> = const { RefCell::new(Vec::new()) } }
    PAGES.with_borrow_mut(|pages| {
        if let Some((_, page)) = pages.iter().find(|p| p.0 == status) { return page.clone() }
        let page = page_with(status, page_reason(status), "");
        pages.push((status, page.clone()));
        page
    })
}

fn page_reason(status: u16) -> &'static str {
    if status == 401 { "Authorization Required" } else { reason(status) }
}

fn reason(status: u16) -> &'static str {
    REASONS.iter().find(|(c, _)| *c == status).map_or("", |(_, r)| r)
}

fn page_with(status: u16, title: &str, more: &str) -> String {
    let reason = page_reason(status);
    format!(
        "<html>\r\n<head><title>{status} {title}</title></head>\r\n<body>\r\n\
         <center><h1>{status} {reason}</h1></center>\r\n{more}<hr><center>{NAME}</center>\r\n</body>\r\n</html>\r\n"
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use twinx_engine::request::{dots, http_version, merge_slashes};
    use crate::stream::block_on;
    use std::net::TcpStream;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use std::thread;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_location_without_directio_reads_a_cached_file_without_o_direct() {
        let d = std::env::temp_dir().join(format!("twinx-directio-ofc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("big");
        std::fs::write(&path, vec![b'x'; 5000]).unwrap();
        let cache = Some(std::sync::Arc::new(crate::ofc::Cache::new(10, 60)));
        let with = Level { open_file_cache: cache.clone(), directio: Some(4096), directio_alignment: 512, ..Level::default() };
        let without = Level { open_file_cache: cache, ..Level::default() };
        let r = request("GET /big HTTP/1.0\n\n").1;
        let seen = |resp: &Response| {
            let f = resp.file.as_ref().unwrap();
            (f.directio, unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&f.file), libc::F_GETFL) } & libc::O_DIRECT)
        };
        let first = file_at(&with, &r, path.clone());
        assert_eq!(seen(&first).0, 512);
        assert_ne!(seen(&first).1, 0);
        let second = file_at(&without, &r, path.clone());
        assert_eq!(seen(&second), (0, 0));
        let mut buf = [0u8; 1000];
        assert_eq!(std::os::unix::fs::FileExt::read_at(&*second.file.as_ref().unwrap().file, &mut buf, 1001).unwrap(), 1000);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn with_disable_symlinks_the_file_of_the_walk_is_the_one_used() {
        use crate::symlinks::{IF_NOT_OWNER, ON};
        use std::os::unix::fs::MetadataExt;
        let d = std::env::temp_dir().join(format!("twinx-walked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("f"), "walked").unwrap();
        let ino = std::fs::metadata(d.join("f")).unwrap().ino();
        let only_walked = PathBuf::from(format!("{}/{}f", d.display(), "./".repeat(libc::PATH_MAX as usize)));
        assert_eq!(std::fs::metadata(&only_walked).unwrap_err().raw_os_error(), Some(libc::ENAMETOOLONG));
        let r = request("GET /f HTTP/1.0\n\n").1;
        for mode in [ON, IF_NOT_OWNER] {
            for cache in [None, Some(std::sync::Arc::new(crate::ofc::Cache::new(10, 60)))] {
                let level = Level { disable_symlinks: (mode, None), open_file_cache: cache, ..Level::default() };
                for _ in 0..2 {
                    let (file, meta) = super::opened(&level, &r, &only_walked).unwrap();
                    assert_eq!((file.metadata().unwrap().ino(), meta.ino()), (ino, ino));
                    assert_eq!(super::tested(&level, &r, &only_walked).unwrap().ino(), ino);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_cached_file_is_used_for_the_disable_symlinks_it_was_opened_with() {
        use crate::symlinks::{IF_NOT_OWNER, ON};
        use std::os::unix::fs::MetadataExt;
        let d = std::env::temp_dir().join(format!("twinx-walked-ofc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("f");
        std::fs::write(&path, "first").unwrap();
        std::fs::write(d.join("other"), "other").unwrap();
        let cache = Some(std::sync::Arc::new(crate::ofc::Cache::new(10, 60)));
        let level = |mode, valid| Level { disable_symlinks: (mode, None), open_file_cache: cache.clone(), open_file_cache_use: crate::ofc::Use { valid, min_uses: 1, errors: false }, ..Level::default() };
        let r = request("GET /f HTTP/1.0\n\n").1;
        let first = super::opened(&level(ON, 3600), &r, &path).unwrap().1.ino();
        std::fs::rename(&path, d.join("moved")).unwrap();
        std::os::unix::fs::symlink("other", &path).unwrap();
        assert_eq!(super::opened(&level(ON, 3600), &r, &path).unwrap().0.metadata().unwrap().ino(), first);
        let other = std::fs::metadata(d.join("other")).unwrap().ino();
        assert_eq!(super::opened(&level(IF_NOT_OWNER, 3600), &r, &path).unwrap().0.metadata().unwrap().ino(), other);
        assert_eq!(super::opened(&level(ON, 3600), &r, &path).unwrap_err().raw_os_error(), Some(libc::ELOOP));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ssi_conditionals_choose_one_branch() {
        let expr = |e: &str| vec![("expr".to_string(), e.to_string())];
        let run = |truths: [bool; 2]| {
            let mut c = Conditional { output: true, chosen: false, open: false };
            let mut shown = Vec::new();
            for (name, params, text) in [("if", expr("0"), "IF"), ("elif", expr("1"), "ELIF"), ("else", vec![], "ELSE"), ("endif", vec![], "END")] {
                c.apply(name, &params, |e| Ok(truths[e.parse::<usize>().unwrap()])).unwrap();
                if c.output { shown.push(text) }
            }
            shown
        };
        assert_eq!(run([true, true]), ["IF", "END"]);
        assert_eq!(run([false, true]), ["ELIF", "END"]);
        assert_eq!(run([false, false]), ["ELSE", "END"]);
        let mut c = Conditional { output: true, chosen: false, open: false };
        assert!(c.apply("else", &[], |_| Ok(true)).is_err() && c.apply("if", &[], |_| Ok(true)).is_err());
        assert!(c.apply("if", &expr("x"), |_| Ok(true)).is_ok() && c.apply("if", &expr("x"), |_| Ok(true)).is_err());
    }

    #[test]
    fn realip_sets_the_address_where_a_request_is_answered() {
        let text = "events { } http { server { real_ip_header X-Real-IP; location / { set_real_ip_from 127.0.0.1; return 200 \"$remote_addr $realip_remote_addr\"; }
            location /d { set_real_ip_from 127.0.0.1; deny all; error_page 403 =200 /p?$remote_addr; }
            location /e { set_real_ip_from 127.0.0.1; error_page 404 =200 /p?$remote_addr; return 404; } location /p { return 200 \"$args $remote_addr $realip_remote_addr\"; }
            location /r { set_real_ip_from 127.0.0.1; rewrite ^ /p?r last; } } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let asked = |target: &str| request(&format!("GET {target} HTTP/1.0\nX-Real-IP: 192.0.2.1\n\n")).1;
        for (target, body) in [("/", "127.0.0.1 127.0.0.1"), ("/d", "192.0.2.1 192.0.2.1 127.0.0.1"), ("/e", "127.0.0.1 127.0.0.1 127.0.0.1"), ("/r", "r 127.0.0.1 127.0.0.1"), ("/p?x", "x 127.0.0.1 127.0.0.1")] {
            let got = block_on(async {
                let (mut stream, mut out) = pair().await;
                let r = asked(target);
                exchange(&mut stream, s, &r, Ok(()), location(s, &r.uri), "127.0.0.1:8080".parse().unwrap(), &[]).await;
                drop(stream);
                let mut got = String::new();
                out.read_to_string(&mut got).await.unwrap();
                got
            });
            assert!(got.ends_with(&format!("\r\n\r\n{body}")), "{target} {got}");
        }
        let r = asked("/r");
        let kept = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).2.unwrap();
        assert_eq!((kept.uri.as_str(), kept.target.as_str(), kept.request_uri(), kept.peer.get().to_string()), ("/p", "/p?r", "/r", "127.0.0.1:1".into()));
        let r = asked("/r");
        assert!(block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0.internal.is_some());
        assert_eq!((r.peer.get().to_string(), r.shared.realip.get()), ("127.0.0.1:1".into(), None));
    }

    #[test]
    fn a_subrequest_shares_the_headers_and_variables_and_leaves_the_body_and_numbered_captures() {
        let mut r = request("POST /a?b=1 HTTP/1.1\nHost: h\nX-A: 1\n\n").1;
        (r.body, r.length, r.captures) = (b"body".to_vec().into(), 4, vec![("n".into(), "v".into())]);
        let re = twinx_engine::pattern::Regex::new("/(?<m>a)", false).unwrap();
        r.set_captures(&re, &re.captures("/a", &Default::default()).unwrap().unwrap());
        r.set_var("v", "1".to_string());
        r.peer.set("192.0.2.1:0".parse().unwrap());
        let mut sub = subrequest_of(&r, "/s", "/s?c=2");
        let shown = |r: &Request, t: &str| crate::vars::Template::parse(t).unwrap().render(r, &Sent::default());
        assert_eq!(shown(&sub, "$request_method $uri $args $request_uri $http_x_a $host $remote_addr [$request_body] $request"), "GET /s c=2 /a?b=1 1 h 192.0.2.1 [] POST /a?b=1 HTTP/1.1");
        assert!(std::ptr::eq(&sub.headers[..], &r.headers[..]));
        assert!(sub.internal() && !r.internal() && sub.captures == r.captures && sub.length == 0);
        let vars = sub.shared.vars.borrow().clone();
        assert_eq!((vars.get("v"), vars.get("m"), vars.get("1"), r.shared.vars.borrow().get("1")), (Some("1"), Some("a"), None, Some("a")));
        sub.headers.push(("X-B".into(), "2".into()));
        sub.peer.set("192.0.2.2:0".parse().unwrap());
        assert_eq!((r.headers.len(), sub.headers.len(), shown(&r, "$remote_addr")), (2, 3, "192.0.2.1".into()));
    }

    #[test]
    fn a_slice_keeps_the_variables_captures_and_raw_uri() {
        let r = request("POST /a%2Fb?c=1 HTTP/1.1\nHost: h\n\n").1;
        let r = Request { uri: "/a/b".into(), body: b"body".to_vec().into(), captures: vec![("n".into(), "v".into())], ..r };
        let re = twinx_engine::pattern::Regex::new("/(a)", false).unwrap();
        r.set_captures(&re, &re.captures("/a", &Default::default()).unwrap().unwrap());
        r.set_var("v", "1".to_string());
        let sub = slice_of(&r);
        let vars = sub.shared.vars.borrow().clone();
        assert_eq!((vars.get("1"), vars.get("v"), sub.captures.as_slice()), (Some("a"), Some("1"), r.captures.as_slice()));
        assert_eq!((passed(&sub), sub.request_uri(), sub.method.as_str(), &sub.body[..]), ("/a%2Fb?c=1".into(), "/a%2Fb?c=1", "POST", &b"body"[..]));
        r.shared.unparsed.set("/raw".into()).unwrap();
        r.shared.rewritten.set(true);
        let sub = slice_of(&r);
        assert_eq!((passed(&sub), sub.request_uri()), ("/a/b?c=1".into(), "/raw"));
        assert!(sub.rewritten() && sub.internal() && !Rc::ptr_eq(&sub.shared, &r.shared));
    }

    #[test]
    fn subrequests_and_cache_updaters_share_the_request_id_of_their_request() {
        let id = || crate::vars::Template::parse("$request_id").unwrap();
        let r = crate::vars::tests::request();
        let sub = subrequest_of(&r, "/body", "/body");
        let first = id().render(&sub, &Sent::default());
        assert_eq!(first.len(), 32);
        assert_eq!(id().render(&r, &Sent::default()), first);
        assert_eq!(id().render(&updater(&r), &Sent::default()), first);
        assert_ne!(id().render(&crate::vars::tests::request(), &Sent::default()), first);
    }

    #[test]
    fn bodies_held_whole_go_to_the_temporary_file_beyond_the_buffers() {
        let dir = std::env::temp_dir().join(format!("twinx-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let r = request("GET / HTTP/1.1\n\n").1;
        let body: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        let level = Level { proxy_buffers: (4, 1024), proxy_max_temp_file_size: 1 << 30, proxy_temp_path: dir.join("t"), proxy_temp_levels: vec![1], ..Level::default() };
        let mut resp = Response { body: body.clone(), proxied: true, ..Response::default() };
        hold(&mut resp, (&level, &r), ("", None));
        assert!(resp.body == body && resp.cut.is_none());
        std::fs::write(dir.join("f"), "").unwrap();
        let unwritable = Level { proxy_temp_path: dir.join("f"), ..level.clone() };
        hold(&mut resp, (&unwritable, &r), ("", Some(100_000)));
        assert!(resp.body == body[..4096] && resp.cut.as_ref().is_some_and(|c| c.length == Some(100_000)));
        let mut small = Response { body: body[..4096].to_vec(), proxied: true, ..Response::default() };
        hold(&mut small, (&unwritable, &r), ("", None));
        assert!(small.cut.is_none() && small.body.len() == 4096);
        let mut kept = Response { body: body.clone(), proxied: true, ..Response::default() };
        hold(&mut kept, (&Level { proxy_max_temp_file_size: 0, ..unwritable }, &r), ("", None));
        assert!(kept.cut.is_none() && kept.body == body);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_discarded_body_with_a_store_goes_to_the_store_as_it_streams() {
        let dir = std::env::temp_dir().join(format!("twinx-store-discard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("temp")).unwrap();
        let total = 300_000;
        let r = request("GET / HTTP/1.1\n\n").1;
        let (len, capacity, cut) = block_on(async {
            let (mine, theirs) = tokio::io::duplex(65536);
            let writer = crate::clock::spawn_local(async move {
                let mut mine = mine;
                for _ in 0..total / 10_000 - 1 { mine.write_all(&[b'x'; 10_000]).await.unwrap(); }
                mine.write_all(&[b'x'; 9_996]).await.unwrap();
                mine
            });
            let store = Store::file(StoreFile { path: dir.join("f"), temp: (dir.join("temp"), vec![1]), access: 0o600, mtime: None });
            let rest = Rest { conn: Some(Conn::new(Stream::Pipe(theirs.into()), Instant::now())), answer: b"HTTP/1.1 200 OK\r\n\r\nxxxx".to_vec(), end: 19, length: Some(total), chunked: false, rate: 0, started: Instant::now(), wait: None, keep: false, home: None, held: None, trailers: None, slot: None, sizes: Err(4096), coder: None, part: None, to: None, store: Some(Box::new(store)), raw: None };
            let mut resp = Response { rest: Some(Box::new(rest)), proxied: true, ..Response::default() };
            finish_discarding(&mut resp, (&Level::default(), &r)).await;
            drop(writer.await.unwrap());
            (resp.body.len(), resp.body.capacity(), resp.cut.is_some())
        });
        assert_eq!((len, capacity, cut), (0, 0, false));
        assert_eq!(std::fs::read(dir.join("f")).unwrap(), vec![b'x'; total]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stored_files_are_moved_into_place_from_the_temporary_directory() {
        let dir = std::env::temp_dir().join(format!("twinx-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("temp")).unwrap();
        let file = StoreFile { path: dir.join("a/b/f.html"), temp: (dir.join("temp"), vec![1]), access: 0o640, mtime: Some(1_000_000_000) };
        let mut store = Store::file(file);
        store.raw.body = Some(Body::new(None, true));
        store.keep(b"2\r\nbo\r\n");
        assert!(std::fs::read_dir(dir.join("temp")).unwrap().flatten().any(|d| std::fs::read_dir(d.path()).unwrap().next().is_some()));
        store.keep(b"2\r\ndy\r\n0\r\n\r\n");
        assert!(!store.raw.more() && store.raw.data.is_empty());
        store.put();
        let meta = std::fs::metadata(dir.join("a/b/f.html")).unwrap();
        assert_eq!(std::fs::read(dir.join("a/b/f.html")).unwrap(), b"body");
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777, 0o640);
        assert_eq!(std::os::unix::fs::MetadataExt::mtime(&meta), 1_000_000_000);
        assert!(std::fs::read_dir(dir.join("temp")).unwrap().flatten().all(|d| std::fs::read_dir(d.path()).unwrap().next().is_none()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    static SERVING: std::sync::RwLock<()> = std::sync::RwLock::new(());

    #[test]
    fn realip_takes_the_address_given_by_trusted_proxies() {
        let level = Level { real_ip_from: vec![crate::geo::net("127.0.0.1/32").unwrap(), crate::geo::net("10.0.0.0/8").unwrap()], real_ip_header: "X-Forwarded-For".into(), real_ip_recursive: true, ..Level::default() };
        let mut r = crate::vars::tests::request();
        r.headers = vec![("X-Forwarded-For".into(), "192.0.2.1, 10.0.0.1".into()), ("X-Forwarded-For".into(), "127.0.0.1".into())].into();
        realip(&level, &r);
        assert_eq!((r.peer.get().to_string(), r.shared.realip.get().unwrap().0.to_string()), ("192.0.2.1:0".into(), "127.0.0.1:1234".into()));
        realip(&Level::default(), &r);
        assert_eq!(r.peer.get().to_string(), "192.0.2.1:0");
        let untrusted = Level { real_ip_from: vec![crate::geo::net("10.0.0.0/8").unwrap()], ..Level::default() };
        let r = crate::vars::tests::request();
        realip(&untrusted, &r);
        assert!(r.peer.get().port() == 1234 && r.shared.realip.get().is_none());
        let six = Level { real_ip_from: vec![crate::geo::net("::/0").unwrap()], real_ip_header: "X-Forwarded-For".into(), ..Level::default() };
        let ten = Level { real_ip_from: vec![crate::geo::net("10.0.0.0/8").unwrap()], real_ip_header: "X-Forwarded-For".into(), ..Level::default() };
        let cases = [
            (&six, "[::ffff:127.0.0.1]:1234", "10.1.1.1", None),
            (&six, "[::1]:1234", "10.1.1.1", Some("10.1.1.1:0")),
            (&ten, "10.0.0.2:1234", "::ffff:192.0.2.9", Some("[::ffff:192.0.2.9]:0")),
            (&ten, "[::ffff:10.0.0.1]:1234", "10.0.0.1", Some("10.0.0.1:0")),
        ];
        for (level, peer, xff, expected) in cases.into_iter().map(|(l, p, x, e)| (l, p.parse().unwrap(), x, e)).chain([(&six, crate::unix::PEER, "10.1.1.1", None)]) {
            let mut r = crate::vars::tests::request();
            r.headers = vec![("X-Forwarded-For".into(), xff.into())].into();
            r.peer = Cell::new(peer);
            realip(level, &r);
            assert_eq!(r.shared.realip.get().map(|a| a.1.to_string()), expected.map(String::from), "{peer} {xff}");
            if let Some(e) = expected { assert_eq!(r.peer.get().to_string(), e) }
        }
    }

    #[test]
    fn a_lent_value_goes_back_changed_and_leaves_its_cell_free() {
        let home = RefCell::new(Some(4));
        let mut lent = Lent::from(&home);
        assert!(home.try_borrow_mut().is_ok_and(|h| h.is_none()));
        if let Some(n) = lent.as_mut() { *n -= 1; }
        drop(lent);
        assert_eq!(home.take(), Some(3));
        let mut waiting = Box::pin(async { let _lent = Lent::from(&home); std::future::pending::<()>().await });
        home.replace(Some(5));
        assert!(waiting.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())).is_pending() && home.borrow().is_none());
        drop(waiting);
        assert_eq!(home.take(), Some(5));
    }

    #[test]
    fn a_background_update_keeps_the_captures_and_variables() {
        let r = crate::vars::tests::request();
        let re = twinx_engine::pattern::Regex::new("/(reg)(?P<name>exp)", false).unwrap();
        r.set_captures(&re, &re.captures("/regexp.html", &Default::default()).unwrap().unwrap());
        r.set_var("v", "1".to_string());
        let u = updater(&r);
        assert!(u.shared.updater && !Rc::ptr_eq(&u.shared, &r.shared));
        let vars = u.shared.vars.borrow().clone();
        for (n, v) in [("1", "reg"), ("name", "exp"), ("v", "1")] { assert_eq!(vars.get(n), Some(v), "{n}"); }
    }

    pub(crate) fn serving_on() -> std::sync::RwLockReadGuard<'static, ()> {
        std::fs::create_dir_all(std::env::temp_dir().join("proxy_temp")).unwrap();
        SERVING.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) struct Alone(#[expect(dead_code)] std::sync::RwLockWriteGuard<'static, ()>);

    pub(crate) fn alone() -> Alone {
        Alone(SERVING.write().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    impl Drop for Alone {
        fn drop(&mut self) {
            SHUTTING.store(false, Ordering::SeqCst);
            HALTED.store(false, Ordering::SeqCst);
        }
    }

    pub(crate) struct Told<T> { told: Arc<Mutex<T>>, addr: SocketAddr, over: Arc<AtomicBool> }

    impl<T> std::ops::Deref for Told<T> {
        type Target = Mutex<T>;
        fn deref(&self) -> &Mutex<T> { &self.told }
    }

    impl<T> Drop for Told<T> {
        fn drop(&mut self) {
            self.over.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
        }
    }

    pub(crate) fn listening<T: Default + Send + 'static>(mut each: impl FnMut(usize, TcpStream, &Arc<Mutex<T>>) + Send + 'static) -> (SocketAddr, Told<T>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, told, over) = (listener.local_addr().unwrap(), Arc::<Mutex<T>>::default(), Arc::<AtomicBool>::default());
        let (all, ended) = (told.clone(), over.clone());
        thread::spawn(move || for (i, s) in listener.incoming().enumerate() {
            if ended.load(Ordering::SeqCst) { return }
            each(i, s.unwrap(), &all);
        });
        (addr, Told { told, addr, over })
    }

    pub(crate) fn at_once<T: Send>(cases: impl IntoIterator<Item = T>, each: impl Fn(T) + Sync) {
        thread::scope(|s| cases.into_iter().for_each(|case| drop(s.spawn(|| each(case)))));
    }

    #[test]
    fn a_discarded_upstream_body_is_read_to_the_end_without_being_kept() {
        let total = 300_000;
        let read = |keep: bool, chunked: bool| block_on(async move {
            let (mine, theirs) = tokio::io::duplex(65536);
            let writer = crate::clock::spawn_local(async move {
                let mut mine = mine;
                let piece = vec![b'x'; 10_000];
                for _ in 0..total / piece.len() {
                    if chunked { mine.write_all(format!("{:x}\r\n", piece.len()).as_bytes()).await.unwrap(); }
                    mine.write_all(&piece).await.unwrap();
                    if chunked { mine.write_all(b"\r\n").await.unwrap(); }
                }
                if chunked { mine.write_all(b"0\r\n\r\n").await.unwrap(); }
                mine
            });
            let mut s = Stream::Pipe(theirs.into());
            let length = (!chunked).then_some(total);
            let got = read_body(&mut s, b"", (length, chunked, keep, usize::MAX), 0, None, None).await;
            drop(writer.await.unwrap());
            (got.0.len(), got.0.capacity(), got.2, got.3.is_none())
        });
        for chunked in [false, true] {
            let (len, _, ended, whole) = read(true, chunked);
            assert_eq!((len, ended, whole), (total, true, true));
            let (len, capacity, ended, whole) = read(false, chunked);
            assert_eq!((len, ended, whole), (0, true, true));
            assert!(capacity <= 8192, "{capacity}");
        }
    }

    #[test]
    fn accepts_from_the_socket_epoll_reports() {
        let (a, b) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let addrs = [a.local_addr().unwrap(), b.local_addr().unwrap()];
        block_on(async {
            let mut listening = Listening::new(vec![(a, addrs[0], Module::Http), (b, addrs[1], Module::Http)]).unwrap();
            let client = TcpStream::connect(addrs[1]).unwrap();
            let (i, got) = listening.next().await;
            assert_eq!((i, got.unwrap().1), (1, client.local_addr().unwrap()));
            for _ in 0..17 {
                let client = TcpStream::connect(addrs[0]).unwrap();
                let (i, got) = listening.next().await;
                let (accepted, peer) = got.unwrap();
                assert_eq!((i, peer), (0, client.local_addr().unwrap()));
                assert!(socket2::SockRef::from(&accepted).nonblocking().unwrap());
            }
        });
    }

    #[test]
    fn listens_with_the_backlog() {
        let l = listen("127.0.0.1:0".parse().unwrap(), 511, true, [None; 2], false, Default::default(), &[]).unwrap();
        let addr = l.local_addr().unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        assert_eq!(l.accept().unwrap().1.ip(), addr.ip());
        assert!(listen(addr, 511, true, [None; 2], false, Default::default(), &[]).is_err());
        let sized = socket2::Socket::from(listen("127.0.0.1:0".parse().unwrap(), 511, true, [Some(16384), Some(32768)], false, Default::default(), &[]).unwrap());
        assert_eq!((sized.recv_buffer_size().unwrap(), sized.send_buffer_size().unwrap()), (32768, 65536));
    }

    #[test]
    fn roots_with_variables() {
        let config = crate::conf::build(&crate::config::parse("events { } http { server { location /a { root /r/$arg_x; } location /b { root /s; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (_, r) = request("GET /a?x=y HTTP/1.0\n\n");
        let level = |i: usize| &config.servers[0].locations[i].level;
        assert_eq!((root(level(0), &r).into_owned(), root(level(1), &r).into_owned()), (PathBuf::from("/r/y"), PathBuf::from("/s")));
        assert!(level(1).root_vars.is_none());
    }

    #[test]
    fn roots_and_aliases_that_start_with_a_variable() {
        let config = crate::conf::build(&crate::config::parse("events { } http { server { location /a { root $arg_x/; } location /b { alias $arg_x; } location ~ ^/c(.*) { alias $arg_x; } location /d { alias /r/$arg_x; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), std::path::Path::new("/p")).unwrap();
        for (i, uri, value, path) in [
            (0, "/a/f", "/w", "/w/a/f"), (0, "/a/f", "w", "/p/w/a/f"), (0, "/a/f", "", "/p//a/f"),
            (1, "/b/f", "/w", "/w/f"), (1, "/b/f", "w", "/p/w/f"), (2, "/c/f", "/w", "/w"), (2, "/c/f", "w", "/p/w"), (3, "/d/f", "y", "/r/y/f"),
        ] {
            let (_, r) = request(&format!("GET {uri}?x={value} HTTP/1.0\n\n"));
            assert_eq!(file_path(&config.servers[0].locations[i].level, &r, "").display().to_string(), path);
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "holds only with optimization")]
    fn the_future_of_a_connection_is_small() {
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", "http { server { } }"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        block_on(async {
            let Stream::Tcp(stream) = pair().await.0 else { unreachable!() };
            let addr = "127.0.0.1:80".parse().unwrap();
            let future = std::mem::ManuallyDrop::new(serving(Arc::new(config), stream, false, (addr, addr, (addr, 0)), Busy(std::marker::PhantomData)));
            let size = size_of_val(&*future);
            assert!(size < 1536, "{size} bytes");
        });
    }

    #[test]
    fn a_closed_connection_leaves_its_room_and_nothing_else_to_the_next() {
        let _busy = serving_on();
        let config = "server { location / { return 200 \"[$http_x] [$http_y] $connection_requests\"; } }";
        block_on(async {
            for (ask, want) in [("X: one\r\nY: two", "[one] [two] 1"), ("Y: three", "[] [three] 1"), ("Z: z", "[] [] 1")] {
                let (mut client, task) = served_by(config).await;
                client.write_all(format!("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n{ask}\r\n\r\n").as_bytes()).await.unwrap();
                let mut got = String::new();
                client.read_to_string(&mut got).await.unwrap();
                assert!(got.ends_with(&format!("\r\n\r\n{want}")), "{got}");
                task.await.unwrap();
                let room = crate::stream::buffer();
                assert!(room.is_empty() && room.capacity() > 0);
                crate::stream::recycle(room);
            }
        });
    }

    #[test]
    fn a_turn_lent_to_another_connection_shows_nothing_of_the_one_before() {
        let _busy = serving_on();
        let text = "events { } http { server { client_body_buffer_size 1k; location /a { set $v $arg_v; return 200 \"$connection [$v] [$http_x]\"; } location /b { return 200 \"$connection [$v] [$http_x]\"; } location /c { proxy_pass http://127.0.0.1:1; } } }";
        let configs = [(); 2].map(|()| Arc::new(crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()));
        let addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        block_on(async {
            let mut clients = Vec::new();
            for number in 1..=2 {
                let (Stream::Tcp(stream), client) = pair().await else { unreachable!() };
                let config = configs[number as usize - 1].clone();
                clients.push((client, crate::clock::spawn_local(serving(config, stream, false, (addr, addr, (addr, number)), Busy::new()))));
            }
            for (at, ask, want) in [(0, "/a?v=one HTTP/1.1\r\nX: x", "1 [one] [x]"), (1, "/b HTTP/1.1", "2 [] []"), (1, "/a?v=two HTTP/1.1", "2 [two] []"), (0, "/b HTTP/1.1", "1 [] []")] {
                let client = &mut clients[at].0;
                client.write_all(format!("GET {ask}\r\nHost: h\r\n\r\n").as_bytes()).await.unwrap();
                let mut got = Vec::new();
                while !got.ends_with(want.as_bytes()) { assert!(client.read_buf(&mut got).await.unwrap() > 0, "{}", String::from_utf8_lossy(&got)); }
                tokio::task::yield_now().await;
                assert_eq!(TURNS.with_borrow(Vec::len), 1);
            }
            let (mut client, task) = clients.remove(0);
            client.write_all(b"POST /c HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nabc").await.unwrap();
            while TURNS.with_borrow(Vec::len) == 1 { tokio::time::sleep(Duration::from_millis(1)).await; }
            task.abort();
            assert!(task.await.is_err());
            assert_eq!(TURNS.with_borrow(Vec::len), 0);
        });
    }

    #[test]
    fn a_request_waiting_for_its_upstream_leaves_the_room_of_its_head_to_others() {
        let _busy = serving_on();
        block_on(async {
            let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, _task) = served(&format!("location / {{ proxy_pass http://{}; }}", upstream.local_addr().unwrap())).await;
            let mut room = Vec::new();
            room.reserve_exact(5000);
            while crate::stream::buffer().capacity() > 0 {}
            crate::stream::recycle(room);
            client.write_all(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
            let (mut up, _) = upstream.accept().await.unwrap();
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") { assert!(up.read_buf(&mut asked).await.unwrap() > 0); }
            tokio::task::yield_now().await;
            assert_eq!([(); 2].map(|()| crate::stream::buffer().capacity()), [5000, 0]);
            up.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\nok") { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
        });
    }

    #[test]
    fn the_future_of_an_answer_is_small() {
        let config = crate::conf::build(&crate::config::parse("events { } http { server { } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (_, r) = request("GET / HTTP/1.0\n\n");
        let server = &config.servers[0];
        let size = size_of_val(&respond(server, &r, Ok(()), located(server, &r, &r.uri), None));
        assert!(size < 1024, "{size} bytes");
        let size = size_of_val(&turns(Handover::default()));
        assert!(size < 2816, "{size} bytes");
    }

    #[test]
    fn the_future_of_a_proxied_answer_is_small() {
        let config = crate::conf::build(&crate::config::parse("events { } http { server { location / { proxy_pass http://127.0.0.1:1; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (_, r) = request("GET / HTTP/1.0\n\n");
        let level = &config.servers[0].locations[0].level;
        let size = size_of_val(&proxy(level.proxy.as_ref().unwrap(), level, &r, "/", None));
        assert!(size < 3072, "{size} bytes");
        let size = size_of_val(&handled(level, &r, "/", None, || special(404)));
        assert!(size < 256, "{size} bytes");
    }

    #[test]
    fn the_future_of_a_fastcgi_answer_is_small() {
        let config = crate::conf::build(&crate::config::parse("events { } http { server { location / { fastcgi_pass 127.0.0.1:1; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (_, r) = request("GET / HTTP/1.0\n\n");
        let level = &config.servers[0].locations[0].level;
        let size = size_of_val(&fastcgi_answer(level.fastcgi.as_ref().unwrap(), level, &r, "/", None));
        assert!(size < 4096, "{size} bytes");
    }

    #[test]
    fn ranges_replace_the_content_range_of_the_proxied_server() {
        let ranged = |h: &str| {
            let headers = [("Content-Range", "stub"), ("X", "1"), ("Content-Range", "added")].map(|(n, v)| (n.to_string(), v.to_string())).to_vec();
            let mut resp = Response { status: 200, body: b"0123456789".to_vec(), ranges: true, headers: headers.into_iter().map(field).collect(), content_ranges: 1, ..Response::default() };
            range(&request(&format!("GET / HTTP/1.0\nRange: {h}\n\n")).1, &Level::default(), &mut resp);
            (resp.status, resp.headers.into_iter().map(|h| h.1.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(ranged("bytes=0-1"), (206, vec!["bytes 0-1/10".to_string(), "1".into(), "added".into()]));
        assert_eq!(ranged("bytes=0-1,3-4"), (206, vec!["1".to_string(), "added".into()]));
    }

    #[test]
    fn too_many_ranges_for_the_length_give_the_whole() {
        let singles = |n: u64| (0..n).map(|i| format!("{i}-{i}")).collect::<Vec<_>>().join(",");
        assert_eq!(byte_ranges(&singles(16), 100).map(|r| r.map(|r| r.len())), Ok(Some(16)));
        assert_eq!(byte_ranges(&singles(17), 100), Ok(None));
        assert_eq!(byte_ranges(&singles(54), 10000).map(|r| r.map(|r| r.len())), Ok(Some(54)));
        assert_eq!(byte_ranges(&singles(55), 10000), Ok(None));
    }

    #[test]
    fn max_ranges_limits_ranges() {
        let ranged = |max, h: &str| {
            let mut resp = Response { status: 200, body: b"0123456789".to_vec(), ranges: true, headers: vec![("Accept-Ranges".into(), "bytes".into())], ..Response::default() };
            range(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, &Level { max_ranges: max, ..Level::default() }, &mut resp);
            (resp.status, resp.headers.len())
        };
        assert_eq!(ranged(Some(0), "Range: bytes=1-2"), (200, 0));
        assert_eq!(ranged(Some(1), "Range: bytes=1-2,4-5"), (200, 1));
        assert_eq!(ranged(Some(2), "Range: bytes=1-2,4-5").0, 206);
        assert_eq!(ranged(None, "Range: bytes=1-2").0, 206);
    }

    #[test]
    fn header_buffers_overflow() {
        let four = |_: Option<&str>| (4, 16);
        assert_eq!(overflow(b"GET / HTTP/1.0\r\nA: b\r\n\r\n", 8, &mut Scan::default(), four), Ok(32));
        assert_eq!(overflow(b"GET /12345678901 HTTP/1.0\r\n", 8, &mut Scan::default(), four), Err((414, 0)));
        assert_eq!(overflow(b"GET / HTTP/1.0\r\nX: 123456789012345\r\n", 32, &mut Scan::default(), four), Err((494, 16)));
        assert_eq!(overflow(b"GET / HTTP/1.0\r\nX: 12", 32, &mut Scan::default(), four), Ok(32));
        let one = |_: Option<&str>| (1, 16);
        assert_eq!(overflow(b"GET / HTTP/1.0\r\nA: 1234567\r\nB: 1234567\r\n", 8, &mut Scan::default(), one), Err((494, 16)));
        let by_host = |h: Option<&str>| if h == Some("big") { (4, 64) } else { (4, 16) };
        assert_eq!(overflow(b"GET / HTTP/1.0\r\nHost: big\r\nX: 123456789012345\r\n", 8, &mut Scan::default(), by_host), Ok(91));
        for (head, first) in [(&b"GET / HTTP/1.0\r\nHost: big\r\nX: 123456789012345\r\nY: 1234567890123456789012345678901234567890"[..], 8), (b"GET /12345678901 HTTP/1.0\r\n", 8), (b"GET / HTTP/1.0\r\nA: 1234567\r\nB: 1234567\r\n", 8)] {
            let mut scan = Scan::default();
            for n in 0..=head.len() {
                let (fresh, kept) = (overflow(&head[..n], first, &mut Scan::default(), by_host), overflow(&head[..n], first, &mut scan, by_host));
                assert_eq!(kept, fresh, "{n}");
                if fresh.is_err() { break }
            }
        }
        let page = String::from_utf8(special(494).body).unwrap();
        assert_eq!(special(494).status, 400);
        assert!(page.starts_with("<html>\r\n<head><title>400 Request Header Or Cookie Too Large</title></head>\r\n<body>\r\n\
            <center><h1>400 Bad Request</h1></center>\r\n<center>Request Header Or Cookie Too Large</center>\r\n<hr>"));
    }

    fn exchanged(s: &Server, target: &str) -> String {
        String::from_utf8(exchanged_bytes(s, target)).unwrap()
    }

    fn exchanged_bytes(s: &Server, target: &str) -> Vec<u8> {
        block_on(async {
            let (mut stream, mut out) = pair().await;
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            exchange(&mut stream, s, &r, Ok(()), location(s, &r.uri), "127.0.0.1:8080".parse().unwrap(), &[]).await;
            drop(stream);
            let mut got = Vec::new();
            out.read_to_end(&mut got).await.unwrap();
            got
        })
    }

    #[test]
    fn writes_the_head() {
        let byte = "/\u{10FFFF}";
        let text = format!("http {{ server {{ keepalive_timeout 5 9; location / {{ add_header X \"\u{e9}\"; return 302 {byte}; }} location /a {{ return 200 ok; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got = exchanged_bytes(&config.servers[0], "/");
        let has = |part: &[u8]| got.windows(part.len()).any(|w| w == part);
        assert!(has(b"HTTP/1.1 302 Moved Temporarily\r\nServer: ") && has(b":8080/\xf4\x8f\xbf\xbf\r\n") && has("X: \u{e9}\r\n\r\n".as_bytes()), "{}", String::from_utf8_lossy(&got));
        let got = exchanged(&config.servers[0], "/a");
        let (head, date) = got.split_once("Date: ").unwrap();
        assert_eq!((head, &date[29..]), (format!("HTTP/1.1 200 OK\r\nServer: {NAME}\r\n").as_str(), "\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"));
    }

    #[test]
    fn return_types_by_the_extension_of_the_uri() {
        assert_eq!([exten("/a.html"), exten("/a.b/c"), exten("/a/b.tar.GZ"), exten("/")], ["html", "", "GZ", ""]);
        let text = "http { server { location / { return 200 ok; } location /t/ { types { text/x x; } default_type a/b; return 200 ok; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        for (uri, ctype) in [("/a.html", "text/html"), ("/a.HTML", "text/html"), ("/a", "text/plain"), ("/t/a.x", "text/x"), ("/t/a.html", "a/b")] {
            assert!(exchanged(&config.servers[0], uri).contains(&format!("Content-Type: {ctype}\r\n")), "{uri}");
        }
    }

    #[test]
    fn addition_puts_subrequests_around_the_body() {
        let text = "http { server { add_before_body /b; location / { add_after_body /a; return 200 body; } location /b { return 200 B; } \
            location /a { return 404; } location /p/ { addition_types text/plain; add_before_body \"\"; add_after_body /a.html; return 200 body; } \
            location /c.html { return 202 body; } location /a.html { return 200 A; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let body = |uri: &str| { let got = exchanged(&config.servers[0], uri); (got.contains("Content-Length"), got.split_once("\r\n\r\n").unwrap().1.to_string()) };
        assert_eq!(body("/x.html"), (false, format!("Bbody{}", page(404))));
        assert_eq!(body("/x"), (true, "body".to_string()));
        assert_eq!(body("/p/x"), (false, "bodyA".to_string()));
        assert_eq!(body("/c.html"), (true, "body".to_string()));
        assert_eq!(body("/a.html"), (false, "BA".to_string()));
    }

    #[test]
    fn ssi_includes_sets_and_echoes() {
        let page = r#"<!--#include virtual="/i?a=1" set="x" -->[<!--#echo var="x" -->]<!--#set var="v" value="<b>" --><!--#echo var="v" --><!--#echo var="v" encoding="none" --><!--#echo var="no" --><!--#include virtual="/i" --><!--#bad -->"#;
        let text = format!("http {{ server {{ location /s {{ ssi on; return 200 '{page}'; }} location /q {{ ssi on; ssi_silent_errors on; return 200 '<!--#echo -->q'; }} location /i {{ return 200 'i$arg_a'; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let body = |uri: &str| { let got = exchanged(&config.servers[0], uri); (got.contains("Content-Length"), got.split_once("\r\n\r\n").unwrap().1.to_string()) };
        assert_eq!(body("/s.html"), (false, "[i1]&lt;b&gt;<b>(none)i[an error occurred while processing the directive]".to_string()));
        assert_eq!(body("/s.txt"), (true, page.to_string()));
        assert_eq!(body("/q.html"), (false, "q".to_string()));
    }

    #[test]
    fn ssi_stubs_stand_for_failed_includes() {
        let page = |e: &str| format!(r#"<!--#block name="one" --><!--#if expr="{e}" -->A<!--#else -->B<!--#endif --><!--#endblock -->[<!--#include virtual="/404" stub="one" -->][<!--#include virtual="/i" stub="one" -->]<!--#include virtual="/i" stub="two" -->"#);
        let text = format!("http {{ server {{ location /s {{ ssi on; return 200 '{}'; }} location /t {{ ssi on; return 200 '{}'; }} location /i {{ return 200 'i'; }} location /404 {{ return 404; }} }} }}", page("a = a"), page("a != a"));
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let body = |uri: &str| exchanged(&config.servers[0], uri).split_once("\r\n\r\n").unwrap().1.to_string();
        assert_eq!(body("/s.html"), "[A][i][an error occurred while processing the directive]");
        assert_eq!(body("/t.html"), "[B][i][an error occurred while processing the directive]");
    }

    #[test]
    fn ssi_in_memory_includes_end_the_response_past_the_buffer_size() {
        let page = r#"<!--#include virtual="/i" set="x" --><!--#echo var="x" -->|<!--#include virtual="/i" -->"#;
        let text = format!("http {{ server {{ location /s {{ ssi on; return 200 '{page}'; }} location /i {{ subrequest_output_buffer_size 3; return 200 'iii'; }} location /t {{ ssi on; return 200 '<!--#include virtual=\"/u\" set=\"x\" -->'; }} location /u {{ subrequest_output_buffer_size 2; return 200 'uuu'; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        assert_eq!(exchanged(&config.servers[0], "/s.html").split_once("\r\n\r\n").unwrap().1, "iii|iii");
        assert!(!exchanged(&config.servers[0], "/t.html").contains("200 OK"));
    }

    #[test]
    fn ssi_in_memory_includes_stop_reading_the_upstream_past_the_buffer_size() {
        let heads = ["HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n", "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"];
        for (i, head) in heads.into_iter().enumerate() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let upstream = thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut seen = [0; 4096];
                let _ = std::io::Read::read(&mut conn, &mut seen);
                let _ = std::io::Write::write_all(&mut conn, head.as_bytes());
                let piece = if i == 2 { format!("4000\r\n{}\r\n", "x".repeat(0x4000)) } else { "x".repeat(0x4000) };
                if i > 0 { let _ = std::io::Write::write_all(&mut conn, piece.as_bytes()); }
                let _ = std::io::Read::read(&mut conn, &mut seen);
            });
            let text = format!("http {{ server {{ location /t {{ ssi on; return 200 'a<!--#include virtual=\"/u\" set=\"x\" -->b'; }} location /u {{ subrequest_output_buffer_size 4k; proxy_read_timeout 5s; proxy_pass http://127.0.0.1:{port}; }} }} }}");
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let started = Instant::now();
            let got = exchanged(&config.servers[0], "/t.html");
            assert!(started.elapsed() < Duration::from_secs(3), "{head:?}: {:?}", started.elapsed());
            assert!(!got.contains("200 OK"), "{head:?}: {got:?}");
            upstream.join().unwrap();
        }
    }

    #[test]
    fn ssi_in_memory_includes_cap_the_output_after_filters() {
        let set = |v: &str| format!(r#"<!--#set var="v" value="{v}" --><!--#echo var="v" -->"#);
        let text = format!("http {{ default_type text/html; server {{ location /t {{ ssi on; return 200 '<!--#include virtual=\"/u\" set=\"x\" -->[<!--#echo var=\"x\" default=\"none\" -->]'; }} location /p {{ ssi on; return 200 '<!--#include virtual=\"/n\" set=\"x\" -->[<!--#echo var=\"x\" -->]'; }} location /q {{ ssi on; return 200 '<!--#include virtual=\"/m\" set=\"x\" -->'; }} location /u {{ subrequest_output_buffer_size 3; sub_filter u vv; sub_filter_once off; return 200 'uu'; }} location /n {{ ssi on; subrequest_output_buffer_size 8; return 200 '{}'; }} location /m {{ ssi on; subrequest_output_buffer_size 8; return 200 '{}'; }} }} }}", set("ab"), set("abcdefghij"));
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        assert!(!exchanged(&config.servers[0], "/t.html").contains("200 OK"));
        assert_eq!(exchanged(&config.servers[0], "/p.html").split_once("\r\n\r\n").unwrap().1, "[ab]");
        assert!(!exchanged(&config.servers[0], "/q.html").contains("200 OK"));
    }

    #[test]
    fn ssi_in_memory_includes_past_the_buffer_size_are_still_cached() {
        let _busy = serving_on();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut seen = [0; 4096];
            let _ = std::io::Read::read(&mut conn, &mut seen);
            let _ = std::io::Write::write_all(&mut conn, format!("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}", "x".repeat(100)).as_bytes());
        });
        let dir = std::env::temp_dir().join(format!("twinx-ssi-set-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let text = format!("http {{ proxy_cache_path {} keys_zone=z:1m; server {{ location /t {{ ssi on; return 200 '<!--#include virtual=\"/u\" set=\"x\" -->'; }} location /u {{ subrequest_output_buffer_size 10; proxy_cache z; proxy_cache_valid 200 1m; proxy_read_timeout 5s; proxy_pass http://127.0.0.1:{port}; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        assert!(!exchanged(&config.servers[0], "/t.html").contains("200 OK"));
        upstream.join().unwrap();
        let cached = exchanged(&config.servers[0], "/u");
        assert!(cached.starts_with("HTTP/1.1 200") && cached.ends_with(&"x".repeat(100)), "{cached:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_upstream_body_is_read_only_up_to_the_cap() {
        for chunked in [false, true] {
            let (len, ended, cut) = block_on(async move {
                let (mine, theirs) = tokio::io::duplex(65536);
                let writer = crate::clock::spawn_local(async move {
                    let mut mine = mine;
                    let piece = vec![b'x'; 10_000];
                    for _ in 0..30 {
                        if chunked && mine.write_all(format!("{:x}\r\n", piece.len()).as_bytes()).await.is_err() { break }
                        if mine.write_all(&piece).await.is_err() { break }
                        if chunked && mine.write_all(b"\r\n").await.is_err() { break }
                    }
                });
                let mut s = Stream::Pipe(theirs.into());
                let got = read_body(&mut s, b"", ((!chunked).then_some(300_000), chunked, true, 4096), 0, None, None).await;
                drop(s);
                writer.await.unwrap();
                (got.0.len(), got.2, got.3.is_some())
            });
            assert!((4097..=8192).contains(&len), "{chunked}: {len}");
            assert_eq!((ended, cut), (false, true));
        }
    }

    #[test]
    fn ssi_relative_includes_are_under_the_uri_of_the_page() {
        let page = r#"<!--#include virtual="i" -->,<!--#include virtual="/i" -->,<!--#include file="i" -->"#;
        let text = format!("http {{ server {{ location /d/s {{ ssi on; return 200 '{page}'; }} location /d/i {{ return 200 'di'; }} location /d/i/i {{ return 200 'x'; }} location /i {{ return 200 'i'; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got = exchanged(&config.servers[0], "/d/s.html");
        assert_eq!(got.split_once("\r\n\r\n").unwrap().1, "di,i,di");
    }

    #[test]
    fn ssi_includes_are_gunzipped() {
        let dir = std::env::temp_dir().join(format!("twinx-ssi-gunzip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, b"inner").unwrap();
        std::fs::write(dir.join("g"), b"plain").unwrap();
        std::fs::write(dir.join("g.gz"), gz.finish().unwrap()).unwrap();
        let text = format!("http {{ server {{ location /s {{ ssi on; return 200 'a<!--#include virtual=\"/g\" -->b'; }} location /g {{ root {}; gzip_static always; gunzip on; }} location /z/ {{ alias {}/; gzip_static always; }} location /t {{ ssi on; return 200 '<!--#include virtual=\"/z/g\" -->'; }} }} }}", dir.display(), dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let body = |uri: &str| { let got = exchanged_bytes(&config.servers[0], uri); got[got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..].to_vec() };
        assert_eq!(body("/s.html"), b"ainnerb");
        assert!(body("/t.html").starts_with(&[0x1f, 0x8b]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn grpc_proxies_over_http2_with_its_own_settings() {
        let c = crate::conf::build(&crate::config::parse("events { } http { proxy_set_header X a; server { location / { grpc_pass 127.0.0.1:1; grpc_set_header Y b; grpc_buffer_size 8k; } location /p { proxy_pass http://127.0.0.1:1; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (grpc, plain) = (&c.servers[0].locations[0].level, &c.servers[0].locations[1].level);
        let mut r = crate::vars::tests::request();
        r.headers = vec![("TE".into(), "deflate, trailers".into())].into();
        assert!(te_trailers(&grpc_level(grpc), &r) && !te_trailers(&grpc_level(plain), &r));
        let l = grpc_level(grpc);
        assert!(l.proxy_h2 && !l.proxy_buffering && !l.proxy_request_buffering && l.proxy_pass_trailers && l.proxy_buffer_size == 8 << 10);
        assert_eq!(l.proxy_set_header.iter().map(|h| h.0.as_str()).collect::<Vec<_>>(), ["Y"]);
        let own = Level { proxy_set_header: vec![("te".into(), Template::default(), crate::conf::Written::default())], ..Level::clone(&l) };
        assert!(!te_trailers(&own, &r));
        r.headers.clear();
        assert!(!te_trailers(&l, &r));
        assert!(matches!(grpc_level(grpc), Cow::Borrowed(l) if !std::ptr::eq(l, grpc)));
        assert!(matches!(grpc_level(plain), Cow::Borrowed(l) if std::ptr::eq(l, plain)));
        let c = crate::conf::build(&crate::config::parse("events { } http { proxy_ssl_server_name on; grpc_ssl_name n; server { location / { grpc_pass grpcs://127.0.0.1:1; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert!(!l.proxy_ssl.server_name && l.proxy_ssl.name.is_some());
    }

    #[test]
    fn only_a_level_without_rules_limits_mirrors_and_real_addresses_is_unguarded() {
        let text = "events { } http { limit_req_zone $uri zone=r:64k rate=1r/s; limit_conn_zone $uri zone=c:64k; server { \
            location /none { satisfy any; auth_basic_user_file f; limit_req_status 429; real_ip_header X; mirror off; if ($arg_a) { return 204; } limit_except GET { deny all; } } \
            location /access { allow all; location /access/in { } } location /basic { auth_basic off; } location /request { auth_request /a; } \
            location /req { limit_req zone=r; } location /conn { limit_conn c 1; } location /mirror { mirror /m; } location /real { set_real_ip_from 127.0.0.1; if ($arg_a) { return 204; } } } \
            server { deny all; location / { } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let level = |path: &str| &c.servers[0].locations.iter().find(|l| l.path == path).unwrap().level;
        let inner = |path: &str| match level(path).script.first() { Some(crate::conf::Op::If(_, _, inner, _)) => inner.unguarded, _ => panic!("{path}") };
        assert!(c.servers[0].level.unguarded && level("/none").unguarded && inner("/none"));
        assert!(!level("/none").limit_except.as_ref().unwrap().1.unguarded && !inner("/real"));
        for path in ["/access", "/access/in", "/request", "/req", "/conn", "/mirror", "/real"] { assert!(!level(path).unguarded, "{path}"); }
        assert_eq!(level("/basic").unguarded, level("/basic").auth_basic.is_none());
        assert!(!c.servers[1].level.unguarded && !c.servers[1].locations[0].level.unguarded);
    }

    #[test]
    fn a_passed_level_is_made_once_for_each_level_with_the_settings_of_that_level() {
        let text = "events { } http { uwsgi_read_timeout 3s; grpc_read_timeout 4s; scgi_read_timeout 5s; server { \
            location /u { uwsgi_pass 127.0.0.1:1; if ($arg_a) { uwsgi_pass 127.0.0.1:2; } limit_except GET { deny all; } location /u/in { uwsgi_read_timeout 8s; uwsgi_pass 127.0.0.1:3; } } \
            location /g { grpc_ssl_name n; grpc_pass grpcs://127.0.0.1:1; } location /s { scgi_pass 127.0.0.1:1; } location /f { fastcgi_pass 127.0.0.1:1; } location /p { proxy_pass http://127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let level = |path: &str| &c.servers[0].locations.iter().find(|l| l.path == path).unwrap().level;
        let same = |level: &Level, secs: u64| {
            let (first, again) = (grpc_level(level), grpc_level(level));
            assert!(matches!((&first, &again), (Cow::Borrowed(a), Cow::Borrowed(b)) if std::ptr::eq(*a, *b) && !std::ptr::eq(*a, level)));
            assert_eq!(first.proxy_read_timeout, Duration::from_secs(secs));
            assert_eq!(format!("{first:?}"), format!("{:?}", passed_level(level).unwrap()));
        };
        same(level("/u"), 3);
        same(level("/u/in"), 8);
        same(level("/g"), 4);
        same(level("/s"), 5);
        let Some(crate::conf::Op::If(_, _, inner, _)) = level("/u").script.first() else { panic!() };
        let limited = &level("/u").limit_except.as_ref().unwrap().1;
        for (own, host) in [(&**inner, "127.0.0.1:2"), (&**limited, "127.0.0.1:1")] {
            same(own, 3);
            assert_eq!(grpc_level(own).proxy.as_ref().unwrap().host, host);
        }
        assert!(level("/g").passed.as_ref().unwrap().0.proxy_ssl.client().is_some());
        for path in ["/f", "/p"] { assert!(level(path).passed.is_none() && std::ptr::eq(&*grpc_level(level(path)), level(path))); }
    }

    #[test]
    fn uwsgi_buffering_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_buffers 16 8k; proxy_buffering off; uwsgi_temp_path /u 1 2; server { location / { uwsgi_pass 127.0.0.1:1; uwsgi_buffer_size 2k; uwsgi_buffers 4 4k; uwsgi_busy_buffers_size 8k; uwsgi_temp_file_write_size 16k; uwsgi_max_temp_file_size 0; uwsgi_limit_rate 40k; uwsgi_request_buffering off; } location /p { proxy_pass http://127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let level = &c.servers[0].locations[0].level;
        let l = grpc_level(level);
        assert_eq!((l.proxy_buffer_size, l.proxy_buffers, l.proxy_busy_buffers_size, l.proxy_temp_file_write_size, l.proxy_max_temp_file_size), (2 << 10, (4, 4 << 10), Some(8 << 10), Some(16 << 10), 0));
        assert_eq!((l.proxy_temp_path.as_path(), l.proxy_temp_levels.as_slice()), (std::path::Path::new("/u"), &[1, 2][..]));
        assert_eq!((l.proxy_limit_rate.fixed().as_deref(), l.proxy_buffering, l.proxy_request_buffering), (Some("40k"), true, false));
        assert!(streams_body(level, false) && !streams_body(level, true));
        let other = &c.servers[0].locations[1].level;
        assert_eq!((other.proxy_buffers, other.proxy_buffering, other.uwsgi_buffers, other.uwsgi_buffering, other.uwsgi_request_buffering), ((16, 8 << 10), false, (8, 4 << 10), true, true));
    }

    #[test]
    fn scgi_buffering_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_buffers 16 8k; scgi_temp_path /s 1 2; server { location / { scgi_pass 127.0.0.1:1; scgi_buffer_size 2k; scgi_buffers 4 4k; scgi_busy_buffers_size 8k; scgi_temp_file_write_size 16k; scgi_max_temp_file_size 0; scgi_limit_rate 40k; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_buffer_size, l.proxy_buffers, l.proxy_busy_buffers_size, l.proxy_temp_file_write_size, l.proxy_max_temp_file_size), (2 << 10, (4, 4 << 10), Some(8 << 10), Some(16 << 10), 0));
        assert_eq!((l.proxy_temp_path.as_path(), l.proxy_temp_levels.as_slice()), (std::path::Path::new("/s"), &[1, 2][..]));
        assert_eq!(l.proxy_limit_rate.fixed().as_deref(), Some("40k"));
    }

    #[test]
    fn ssi_holds_up_a_proxied_answer_only_past_its_buffers_without_a_temp_file() {
        let level = Level { ssi_ignore_recycled_buffers: true, proxy_buffers: (4, 1024), proxy_read_timeout: Duration::from_secs(7), ..Level::default() };
        let resp = |n: usize| Response { proxied: true, body: vec![b'x'; n], ..Response::default() };
        assert_eq!(held_up(&level, &resp(4097)), Some((Duration::from_secs(7), 4096)));
        assert_eq!(held_up(&level, &resp(4096)), None);
        assert_eq!(held_up(&Level { proxy_max_temp_file_size: 1 << 20, ..level.clone() }, &resp(4097)), None);
        assert_eq!(held_up(&Level { ssi_ignore_recycled_buffers: false, ..level.clone() }, &resp(4097)), None);
        assert_eq!(held_up(&level, &Response { proxied: false, ..resp(4097) }), None);
        assert_eq!(held_up(&level, &Response { unbuffered: true, ..resp(4097) }), None);
    }

    #[test]
    fn scgi_cache_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_cache_bypass $arg_p; proxy_cache_min_uses 3; proxy_cache_revalidate on; proxy_cache_methods POST; server { location / { scgi_pass 127.0.0.1:1; scgi_cache_bypass $arg_a $arg_b; scgi_no_cache $arg_n; scgi_cache_min_uses 2; scgi_cache_methods GET; } location /r { scgi_pass 127.0.0.1:1; scgi_cache_revalidate on; scgi_cache_methods POST; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_cache_bypass.len(), l.proxy_no_cache.len(), l.proxy_cache_min_uses, l.proxy_cache_post, l.proxy_cache_revalidate), (2, 1, 2, false, false));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_cache_bypass.len(), l.proxy_no_cache.len(), l.proxy_cache_min_uses, l.proxy_cache_post, l.proxy_cache_revalidate), (0, 0, 1, true, true));
    }

    #[test]
    fn uwsgi_cache_settings_are_apart_from_proxy() {
        let dir = std::env::temp_dir().join(format!("twinx-uwsgi-level-{}", std::process::id()));
        let text = format!("events {{ }} http {{ uwsgi_cache_path {}/u keys_zone=u:1m; proxy_cache_path {}/p keys_zone=p:1m; proxy_cache p; proxy_cache_min_uses 3; proxy_cache_revalidate on; proxy_cache_lock on; proxy_cache_use_stale error; \
            server {{ location / {{ uwsgi_pass 127.0.0.1:1; uwsgi_cache u; uwsgi_cache_key $uri; uwsgi_cache_valid 1m; uwsgi_cache_bypass $arg_a $arg_b; uwsgi_no_cache $arg_n; uwsgi_cache_min_uses 2; uwsgi_cache_methods POST; }} location /o {{ uwsgi_pass 127.0.0.1:1; }} }} }}", dir.display(), dir.display());
        let c = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert!(l.proxy_cache.is_some() && l.proxy_cache_key.is_some() && l.proxy_cache_valid.len() == 3);
        assert_eq!((l.proxy_cache_bypass.len(), l.proxy_no_cache.len(), l.proxy_cache_min_uses, l.proxy_cache_post, l.proxy_cache_revalidate, l.proxy_cache_lock, l.proxy_cache_use_stale.len()), (2, 1, 2, true, false, false, 0));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert!(l.proxy_cache.is_none() && l.proxy_cache_key.is_none());
        assert_eq!((l.proxy_cache_min_uses, l.proxy_cache_post), (1, false));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_streamed_scgi_answer_ignores_the_client_abort_by_scgi_ignore_client_abort() {
        let text = "events { } http { proxy_ignore_client_abort on; server { location /a { scgi_pass 127.0.0.1:1; scgi_ignore_client_abort on; proxy_ignore_client_abort off; } location /b { scgi_pass 127.0.0.1:1; } location /c { proxy_pass http://127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| ignores_client_abort(&l.level)).collect::<Vec<_>>(), [true, false, true]);
    }

    #[test]
    fn uwsgi_header_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_hide_header X-P; proxy_force_ranges on; proxy_ignore_client_abort on; proxy_intercept_errors on; uwsgi_hide_header X-A; server { location / { uwsgi_pass 127.0.0.1:1; uwsgi_pass_header X-Accel-Expires; uwsgi_ignore_headers X-Accel-Redirect; uwsgi_intercept_errors on; uwsgi_force_ranges on; uwsgi_ignore_client_abort on; uwsgi_string $uri; } location /d { uwsgi_pass 127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_hide_header.as_slice(), l.proxy_pass_header.as_slice(), l.proxy_ignore_headers.as_slice()), (&["x-a".to_string()][..], &["x-accel-expires".to_string()][..], &["x-accel-redirect".to_string()][..]));
        assert_eq!((l.proxy_intercept_errors, l.proxy_force_ranges, l.proxy_ignore_client_abort, l.uwsgi_string.as_deref()), (true, true, true, Some("$uri")));
        assert!(ignores_client_abort(&c.servers[0].locations[0].level));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_hide_header.as_slice(), l.proxy_pass_header.len(), l.proxy_ignore_headers.len()), (&["x-a".to_string()][..], 0, 0));
        assert_eq!((l.proxy_intercept_errors, l.proxy_force_ranges, l.proxy_ignore_client_abort, l.uwsgi_string.is_none()), (false, false, false, true));
        assert!(!ignores_client_abort(&c.servers[0].locations[1].level));
    }

    #[test]
    fn scgi_header_and_store_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_hide_header X-P; proxy_store on; proxy_force_ranges on; proxy_ignore_client_abort on; scgi_hide_header X-A; server { location / { scgi_pass 127.0.0.1:1; scgi_pass_header X-Accel-Expires; scgi_ignore_headers X-Accel-Redirect; scgi_intercept_errors on; scgi_force_ranges on; scgi_ignore_client_abort on; scgi_store on; scgi_store_access user:rw group:r; } location /d { scgi_pass 127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_hide_header.as_slice(), l.proxy_pass_header.as_slice(), l.proxy_ignore_headers.as_slice()), (&["x-a".to_string()][..], &["x-accel-expires".to_string()][..], &["x-accel-redirect".to_string()][..]));
        assert_eq!((l.proxy_intercept_errors, l.proxy_force_ranges, l.proxy_ignore_client_abort, l.proxy_store.is_some(), l.proxy_store_access), (true, true, true, true, 0o640));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_hide_header.as_slice(), l.proxy_pass_header.len(), l.proxy_ignore_headers.len()), (&["x-a".to_string()][..], 0, 0));
        assert_eq!((l.proxy_intercept_errors, l.proxy_force_ranges, l.proxy_ignore_client_abort, l.proxy_store.is_none(), l.proxy_store_access), (false, false, false, true, 0o600));
    }

    #[test]
    fn uwsgi_store_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_store on; proxy_store_access all:rw; server { location / { uwsgi_pass 127.0.0.1:1; uwsgi_store /s$uri; uwsgi_store_access user:rw group:rw all:r; } location /d { uwsgi_pass 127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((matches!(l.proxy_store, Some(Some(_))), l.proxy_store_access), (true, 0o664));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_store.is_none(), l.proxy_store_access), (true, 0o600));
    }

    #[test]
    fn scgi_connection_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_read_timeout 5s; proxy_next_upstream off; proxy_socket_keepalive on; proxy_bind 127.0.0.2; server { location / { scgi_pass 127.0.0.1:1; scgi_bind 127.0.0.3; scgi_socket_keepalive on; scgi_connect_timeout 1s; scgi_read_timeout 2s; scgi_send_timeout 3s; scgi_next_upstream http_500 non_idempotent; scgi_next_upstream_tries 2; scgi_next_upstream_timeout 4s; } location /d { scgi_pass 127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_connect_timeout, l.proxy_read_timeout, l.proxy_send_timeout, l.proxy_next_upstream_timeout), (Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(3), Duration::from_secs(4)));
        assert_eq!((l.proxy_next_upstream.as_slice(), l.proxy_next_upstream_tries, l.proxy_socket_keepalive), (&["http_500".to_string(), "non_idempotent".to_string()][..], 2, true));
        assert_eq!(l.proxy_bind.as_ref().and_then(|b| b.0.fixed()).as_deref(), Some("127.0.0.3"));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_read_timeout, l.proxy_next_upstream.len(), l.proxy_socket_keepalive, l.proxy_bind.is_none()), (Duration::from_secs(60), 2, false, true));
    }

    #[test]
    fn uwsgi_connection_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_read_timeout 5s; proxy_next_upstream off; proxy_socket_keepalive on; proxy_bind 127.0.0.2; scgi_read_timeout 7s; server { location / { uwsgi_pass 127.0.0.1:1; uwsgi_bind 127.0.0.3; uwsgi_socket_keepalive on; uwsgi_connect_timeout 1s; uwsgi_read_timeout 2s; uwsgi_send_timeout 3s; uwsgi_next_upstream http_500 non_idempotent; uwsgi_next_upstream_tries 2; uwsgi_next_upstream_timeout 4s; } location /d { uwsgi_pass 127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_connect_timeout, l.proxy_read_timeout, l.proxy_send_timeout, l.proxy_next_upstream_timeout), (Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(3), Duration::from_secs(4)));
        assert_eq!((l.proxy_next_upstream.as_slice(), l.proxy_next_upstream_tries, l.proxy_socket_keepalive), (&["http_500".to_string(), "non_idempotent".to_string()][..], 2, true));
        assert_eq!(l.proxy_bind.as_ref().and_then(|b| b.0.fixed()).as_deref(), Some("127.0.0.3"));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_read_timeout, l.proxy_next_upstream.len(), l.proxy_socket_keepalive, l.proxy_bind.is_none()), (Duration::from_secs(60), 2, false, true));
    }

    #[test]
    fn scgi_stale_and_lock_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_cache_use_stale error; proxy_cache_lock on; proxy_cache_max_range_offset 9; server { location / { scgi_pass 127.0.0.1:1; scgi_cache_use_stale updating http_500; scgi_cache_background_update on; scgi_cache_lock_timeout 300ms; scgi_cache_lock_age 2s; scgi_cache_max_range_offset 2; } location /l { scgi_pass 127.0.0.1:1; scgi_cache_lock on; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_cache_use_stale.as_slice(), l.proxy_cache_background_update, l.proxy_cache_lock, l.proxy_cache_max_range_offset), (&["updating".to_string(), "http_500".to_string()][..], true, false, Some(2)));
        assert_eq!((l.proxy_cache_lock_timeout, l.proxy_cache_lock_age), (Duration::from_millis(300), Duration::from_secs(2)));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_cache_use_stale.len(), l.proxy_cache_background_update, l.proxy_cache_lock, l.proxy_cache_max_range_offset), (0, false, true, None));
        assert_eq!(l.proxy_cache_lock_timeout, crate::cache::LOCK_TIMEOUT);
    }

    #[test]
    fn uwsgi_stale_lock_and_revalidate_settings_are_apart_from_proxy() {
        let text = "events { } http { proxy_cache_use_stale error; proxy_cache_lock on; proxy_cache_max_range_offset 9; proxy_cache_revalidate on; server { location / { uwsgi_pass 127.0.0.1:1; uwsgi_cache_use_stale updating http_500; uwsgi_cache_background_update on; uwsgi_cache_lock_timeout 300ms; uwsgi_cache_lock_age 2s; uwsgi_cache_max_range_offset 2; uwsgi_cache_revalidate on; } location /l { uwsgi_pass 127.0.0.1:1; uwsgi_cache_lock on; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let l = grpc_level(&c.servers[0].locations[0].level);
        assert_eq!((l.proxy_cache_use_stale.as_slice(), l.proxy_cache_background_update, l.proxy_cache_lock, l.proxy_cache_max_range_offset, l.proxy_cache_revalidate), (&["updating".to_string(), "http_500".to_string()][..], true, false, Some(2), true));
        assert_eq!((l.proxy_cache_lock_timeout, l.proxy_cache_lock_age), (Duration::from_millis(300), Duration::from_secs(2)));
        let l = grpc_level(&c.servers[0].locations[1].level);
        assert_eq!((l.proxy_cache_use_stale.len(), l.proxy_cache_background_update, l.proxy_cache_lock, l.proxy_cache_max_range_offset, l.proxy_cache_revalidate), (0, false, true, None, false));
        assert_eq!(l.proxy_cache_lock_timeout, crate::cache::LOCK_TIMEOUT);
    }

    #[test]
    fn a_head_has_come_after_its_empty_line_and_early_hints() {
        for (buf, cgi, came) in [("HTTP/1.1 200 OK\r\n", false, false), ("HTTP/1.1 200 OK\r\nA: b\r\n\r\n", false, true), ("hello\n", false, true),
            ("Status: 413\r\n", true, false), ("Status: 413\r\n\r\n", true, true), ("HTTP/1.1 103 Early Hints\r\nA: b\r\n\r\n", false, false),
            ("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", false, true)] {
            assert_eq!(head_came(buf.as_bytes(), cgi), came, "{buf}");
        }
    }

    #[test]
    fn an_answer_ends_the_sending_of_a_body_the_server_does_not_read() {
        crate::stream::block_on(async {
            let body = vec![b'x'; 1 << 20];
            for (said, sent) in [("HTTP/1.1 413 X\r\n\r\n", true), ("HTTP/1.1 413 X\r\n", false)] {
                let (ours, mut theirs) = tokio::io::duplex(4096);
                let mut s = Stream::Pipe(ours.into());
                tokio::io::AsyncWriteExt::write_all(&mut theirs, said.as_bytes()).await.unwrap();
                if !sent { drop(theirs); }
                let mut answer = Vec::new();
                let went = send_until_answered(&mut s, (&body, None, None), Some(Duration::from_secs(5)), (&mut answer, 4096, false)).await;
                assert_eq!(answer, said.as_bytes());
                match went { Ok(went) => assert!(sent && went == (4096, true)), Err(e) => assert!(!sent && matches!(e, NoAnswer::Closed(_))) }
            }
        });
    }

    #[test]
    fn a_body_stops_when_the_http2_answer_has_ended() {
        crate::stream::block_on(async {
            let (mut client, mut from) = tokio::io::duplex(64);
            let ended = Arc::new(tokio::sync::Notify::new());
            ended.notify_one();
            let mut u = Unread { left: 10, chunked: None, rest: Vec::new(), cut: false, wait: None, expired: None };
            tokio::io::AsyncWriteExt::write_all(&mut client, b"ab").await.unwrap();
            let sent = pass_body(&mut u, &mut from, 100, (&mut tokio::io::sink(), None), Some(ended)).await;
            assert!(sent.is_ok() && u.cut);
        });
    }

    #[test]
    fn fastcgi_header_reads_stop_at_the_buffer_size() {
        assert_eq!(header_room(4096, 0, 16384), 4096);
        assert_eq!(header_room(4096, 4000, 16384), 96);
        assert_eq!(header_room(4096, 4096, 16384), 0);
        assert_eq!(header_room(65536, 100, 16384), 16384);
    }

    #[test]
    fn sub_filter_replaces_in_the_body_and_in_added_bodies_by_their_own_locations() {
        let text = "http { server { sub_filter_types text/plain; location / { sub_filter $arg_a X; sub_filter b $arg_b; sub_filter_once off; return 200 aAbB; } \
            location /add.html { sub_filter a Y; add_before_body /in; add_after_body /out.html; return 200 a; } location /in { return 200 a; } \
            location /out.html { sub_filter a Z; return 200 a; } location /e { sub_filter a Z; return 200 \"\"; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let body = |uri: &str| { let got = exchanged(&config.servers[0], uri); (got.contains("Content-Length"), got.split_once("\r\n\r\n").unwrap().1.to_string()) };
        assert_eq!(body("/?a=A&b=-"), (false, "XX--".to_string()));
        assert_eq!(body("/?b="), (false, "aA".to_string()));
        assert_eq!(body("/add.html"), (false, "aYZ".to_string()));
        assert_eq!(body("/e"), (true, String::new()));
        let built = |text: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).err();
        assert_eq!(built("http { sub_filter \"\" x; }").as_deref(), Some("empty search pattern in t:1"));
        assert!(built("http { sub_filter_once on; sub_filter_once on; }").is_some());
    }

    #[test]
    fn dav_puts_moves_copies_and_deletes() {
        let dir = std::env::temp_dir().join(format!("twinx-dav-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!("http {{ server {{ root {0}; client_body_temp_path {0}; location / {{ dav_methods PUT DELETE MKCOL COPY MOVE; dav_access group:rw; }} location /m/ {{ dav_methods off; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let send = |head: &str, body: &[u8]| -> String {
            block_on(async {
                let (mut stream, mut out) = pair().await;
                let (_, mut r) = request(&format!("{head}\n\n"));
                r.body = body.to_vec().into();
                let s = &config.servers[0];
                exchange(&mut stream, s, &r, Ok(()), location(s, &r.uri), "127.0.0.1:8080".parse().unwrap(), &[]).await;
                drop(stream);
                let mut got = Vec::new();
                out.read_to_end(&mut got).await.unwrap();
                String::from_utf8_lossy(&got).split("\r\n").next().unwrap().to_string()
            })
        };
        assert_eq!(send("PUT /a%20b HTTP/1.0", b"x"), "HTTP/1.1 201 Created");
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(dir.join("a b")).unwrap()) & 0o777, 0o660);
        assert_eq!(send("PUT /a%20b HTTP/1.0", b"yz"), "HTTP/1.1 204 No Content");
        assert_eq!(send("PUT /d/ HTTP/1.0", b""), "HTTP/1.1 409 Conflict");
        assert_eq!(send("MKCOL /d/ HTTP/1.0", b""), "HTTP/1.1 201 Created");
        assert_eq!(send("MKCOL /d/ HTTP/1.0", b""), "HTTP/1.1 405 Not Allowed");
        assert_eq!(send("COPY /a%20b HTTP/1.0\nDestination: /d/c", b""), "HTTP/1.1 204 No Content");
        assert_eq!(send("COPY /a%20b HTTP/1.0\nDestination: /d/c\nOverwrite: F", b""), "HTTP/1.1 412 Precondition Failed");
        assert_eq!(send("COPY /a%20b HTTP/1.0\nDestination: http://elsewhere/c\nHost: here", b""), "HTTP/1.1 400 Bad Request");
        assert_eq!(send("MOVE /d/ HTTP/1.0\nDestination: /e/", b""), "HTTP/1.1 201 Created");
        assert_eq!(std::fs::read_to_string(dir.join("e/c")).unwrap(), "yz");
        assert_eq!(send("DELETE /e HTTP/1.0", b""), "HTTP/1.1 409 Conflict");
        assert_eq!(send("DELETE /e/ HTTP/1.0\nDepth: 0", b""), "HTTP/1.1 400 Bad Request");
        assert_eq!(send("DELETE /e/ HTTP/1.0\nContent-Length: 1", b""), "HTTP/1.1 415 Unsupported Media Type");
        assert_eq!(send("DELETE /e/ HTTP/1.0", b""), "HTTP/1.1 204 No Content");
        assert_eq!(send("DELETE /m/x HTTP/1.0", b""), "HTTP/1.1 405 Not Allowed");
        assert!(!dir.join("e").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    async fn pair() -> (Stream, tokio::net::TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (Stream::Tcp(l.accept().await.unwrap().0), other)
    }

    async fn served(directives: &str) -> (tokio::net::TcpStream, JoinHandle<()>) {
        served_by(&format!("server {{ {directives} }}")).await
    }

    pub(crate) async fn served_by(directives: &str) -> (tokio::net::TcpStream, JoinHandle<()>) {
        let text = format!("http {{ {directives} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (Stream::Tcp(stream), client) = pair().await else { unreachable!() };
        let addr = "127.0.0.1:80".parse().unwrap();
        (client, crate::clock::spawn_local(serving(Arc::new(config), stream, false, (addr, addr, (addr, 0)), Busy::new())))
    }

    async fn nodelay_after(directives: &str, tls: bool, sent: &[u8]) -> bool {
        let text = format!("events {{ }} http {{ {directives} }}");
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (Stream::Tcp(stream), mut client) = pair().await else { unreachable!() };
        let socket = socket2::SockRef::from(&stream).try_clone().unwrap();
        let addr = "127.0.0.1:80".parse().unwrap();
        let task = crate::clock::spawn_local(serving(Arc::new(config), stream, tls, (addr, addr, (addr, 0)), Busy::new()));
        client.write_all(sent).await.unwrap();
        client.shutdown().await.unwrap();
        within(Some(Duration::from_secs(5)), task).await.unwrap().unwrap();
        std::net::TcpStream::from(socket).nodelay().unwrap()
    }

    #[test]
    fn tcp_nodelay_is_set_before_a_tls_handshake_and_when_a_connection_is_kept_or_upgraded() {
        let _busy = serving_on();
        const KEPT: &[u8] = b"GET /l HTTP/1.1\r\nHost: a\r\n\r\n";
        const CLOSED: &[u8] = b"GET /l HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        const HELLO: &[u8] = b"\x16\x03\x01\x00\x01\x00";
        const UPGRADE: &[u8] = b"GET /up HTTP/1.1\r\nHost: a\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n";
        let (up, told) = plays(&vec![(0, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n".to_vec())], true);
        block_on(async {
            for (server, location, tls, sent, set) in [
                ("", "", false, KEPT, true),
                ("tcp_nodelay off;", "", false, KEPT, false),
                ("tcp_nodelay off;", "tcp_nodelay on;", false, KEPT, true),
                ("", "tcp_nodelay off;", false, KEPT, false),
                ("", "", false, CLOSED, false),
                ("", "tcp_nodelay off;", true, HELLO, true),
                ("tcp_nodelay off;", "tcp_nodelay on;", true, HELLO, false),
                ("", "", false, UPGRADE, true),
                ("tcp_nodelay off;", "", false, UPGRADE, false),
            ] {
                let directives = format!("server {{ {server} location /l {{ {location} return 200 a; }} location /up {{ proxy_pass http://{up}; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade; proxy_ignore_client_abort on; }} }}");
                assert_eq!(nodelay_after(&directives, tls, sent).await, set, "{server} {location} {tls} {}", String::from_utf8_lossy(sent));
            }
        });
        assert_eq!(told.lock().unwrap()[0], 2);
    }

    #[test]
    fn tcp_nodelay_is_set_once_on_connections_to_upstreams_over_tls_of_unbuffered_bodies_and_upgraded() {
        let _busy = serving_on();
        const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        const PART: &str = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n12345";
        const WHOLE: &str = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n12345";
        const UPGRADE: &str = "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n";
        let (closing, asked) = listening(|_, mut s, asked: &Arc<Mutex<usize>>| { let _ = s.read(&mut [0; 4096]); *asked.lock().unwrap() += 1; });
        let (up, _up) = plays(&vec![(0, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n".to_vec())], true);
        let path = std::env::temp_dir().join(format!("twinx-nodelay-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let unix = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let told = asked.told.clone();
        thread::spawn(move || { let _ = unix.accept().unwrap().0.read(&mut [0; 4096]); *told.lock().unwrap() += 1; });
        let upgrading = format!("proxy_pass http://{up}; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade;");
        let cases = [
            (format!("proxy_pass http://{closing};"), GET, 0),
            (format!("proxy_pass http://{closing}; proxy_request_buffering off;"), WHOLE, 0),
            (format!("proxy_pass http://{closing}; proxy_request_buffering off;"), PART, 1),
            (format!("proxy_pass http://{closing}; proxy_request_buffering off; tcp_nodelay off;"), PART, 0),
            (format!("proxy_pass http://unix:{}:/; proxy_request_buffering off;", path.display()), PART, 0),
            (format!("proxy_pass https://{closing};"), GET, 1),
            (format!("proxy_pass https://{closing}; proxy_http_version 2;"), GET, 1),
            (format!("proxy_pass https://{closing}; tcp_nodelay off;"), GET, 0),
            (format!("grpc_pass grpc://{closing};"), GET, 0),
            (format!("grpc_pass grpc://{closing};"), PART, 1),
            (format!("grpc_pass grpc://{closing}; tcp_nodelay off;"), PART, 0),
            (format!("fastcgi_pass {closing}; fastcgi_request_buffering off;"), PART, 1),
            (format!("fastcgi_pass {closing}; fastcgi_request_buffering off; tcp_nodelay off;"), PART, 0),
            (format!("uwsgi_pass {closing}; uwsgi_request_buffering off;"), PART, 1),
            (format!("scgi_pass {closing}; scgi_request_buffering off;"), PART, 1),
            (upgrading.clone(), UPGRADE, 1),
            (format!("{upgrading} tcp_nodelay off;"), UPGRADE, 0),
        ];
        block_on(async {
            for (location, sent, times) in cases {
                let (before, came) = (crate::upstream::NODELAYS.get(), *asked.lock().unwrap());
                let (mut client, task) = served(&format!("location / {{ {location} }}")).await;
                client.write_all(sent.as_bytes()).await.unwrap();
                let seen = within(Some(Duration::from_secs(5)), async {
                    if sent == UPGRADE { return client.read_exact(&mut [0; 12]).await.is_ok() }
                    while *asked.lock().unwrap() == came { tokio::time::sleep(Duration::from_millis(1)).await }
                    true
                }).await;
                assert_eq!(seen, Some(true), "{location} {sent}");
                assert_eq!(crate::upstream::NODELAYS.get() - before, times, "{location} {sent}");
                task.abort();
            }
            const NO_BODY: &[u8] = &[0, 0, 6, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x84, 0x41, 1, b'a'];
            const BODY: &[u8] = &[0, 0, 6, 1, 4, 0, 0, 0, 1, 0x83, 0x86, 0x84, 0x41, 1, b'a', 0, 0, 5, 0, 1, 0, 0, 0, 1, b'1', b'2', b'3', b'4', b'5'];
            for (location, frames, times) in [
                (format!("grpc_pass grpc://{closing};"), BODY, 1),
                (format!("grpc_pass grpc://{closing};"), NO_BODY, 0),
                (format!("grpc_pass grpc://{closing}; tcp_nodelay off;"), BODY, 0),
                (format!("proxy_pass http://{closing};"), BODY, 0),
                (format!("proxy_pass http://{closing}; proxy_http_version 1.1; proxy_request_buffering off;"), BODY, 1),
            ] {
                let (before, came) = (crate::upstream::NODELAYS.get(), *asked.lock().unwrap());
                let (mut client, task) = served(&format!("http2 on; location / {{ {location} }}")).await;
                client.write_all(&[&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0"[..], frames].concat()).await.unwrap();
                let seen = within(Some(Duration::from_secs(5)), async { while *asked.lock().unwrap() == came { tokio::time::sleep(Duration::from_millis(1)).await } }).await;
                assert_eq!(seen, Some(()), "{location} {frames:?}");
                assert_eq!(crate::upstream::NODELAYS.get() - before, times, "{location} {frames:?}");
                task.abort();
            }
            let (stream, _other) = pair().await;
            let (mut conn, before) = (Conn::new(stream, Instant::now()), crate::upstream::NODELAYS.get());
            for _ in 0..2 { conn.set_nodelay(); }
            assert!(conn.stream.tcp().unwrap().nodelay().unwrap());
            assert_eq!(crate::upstream::NODELAYS.get() - before, 1);
        });
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tcp_nodelay_is_left_alone_on_unix_sockets() {
        let unix = crate::unix::addr(std::path::Path::new("/tmp/twinx-nodelay.sock"));
        for (flag, on) in [("on", true), ("off", false)] {
            let text = format!("events {{ }} http {{ server {{ listen 127.0.0.1:80; listen unix:/tmp/twinx-nodelay.sock; tcp_nodelay {flag}; }} }}");
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let settled = |addr, tls| nodelay_settled(&config, addr, tls);
            assert_eq!([settled(unix, false), settled(unix, true)], [true; 2]);
            assert_eq!([false, true].map(|tls| settled("127.0.0.1:80".parse().unwrap(), tls)), [false, on]);
        }
    }

    #[test]
    fn lingers_only_when_told_to_with_nothing_unread() {
        let _busy = serving_on();
        for (directive, lingers) in [("", false), ("lingering_close on;", false), ("lingering_close off;", false), ("lingering_close always;", true)] {
            block_on(async {
                let (mut client, mut task) = served(&format!("{directive} location / {{ return 200 ok; }}")).await;
                client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").await.unwrap();
                let mut text = String::new();
                client.read_to_string(&mut text).await.unwrap();
                assert!(text.starts_with("HTTP/1.1 200 ") && text.ends_with("\r\n\r\nok"), "{text}");
                let ended = within(Some(Duration::from_secs(1)), &mut task).await;
                assert_eq!(ended.is_none(), lingers, "{directive}");
                drop(client);
                if lingers { within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap(); }
            });
        }
    }

    fn answered_while_sending(directives: &str, start: &str, (status, end): (u16, &str)) {
        let _busy = serving_on();
        block_on(async {
            let (mut client, task) = served(directives).await;
            client.write_all(start.as_bytes()).await.unwrap();
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                client.write_all(&[b'x'; 16384]).await.unwrap();
            }
            let mut text = String::new();
            client.read_to_string(&mut text).await.unwrap();
            assert!(text.starts_with(&format!("HTTP/1.1 {status} ")) && text.ends_with(end), "{text}");
            drop(client);
            within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        });
    }

    #[test]
    fn body_timeout_resets_with_reset_timedout_connection() {
        let _busy = serving_on();
        for (flag, reset) in [("on", true), ("off", false)] {
            block_on(async {
                let (mut client, task) = served(&format!("client_body_timeout 1s; reset_timedout_connection {flag}; location / {{ proxy_pass http://127.0.0.1:9; }}")).await;
                client.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n12345").await.unwrap();
                let read = client.read_to_end(&mut Vec::new()).await;
                assert_eq!(matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset), reset, "{flag}: {read:?}");
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
        }
    }

    #[test]
    fn unbuffered_body_times_out_between_reads() {
        let _busy = serving_on();
        for (flag, reset) in [("on", true), ("off", false)] {
            block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let upstream = crate::clock::spawn_local(async move {
                    let (mut conn, _) = listener.accept().await.unwrap();
                    let mut seen = Vec::new();
                    let _ = conn.read_to_end(&mut seen).await;
                    seen
                });
                let (mut client, task) = served(&format!("client_body_timeout 1s; reset_timedout_connection {flag}; proxy_request_buffering off; location / {{ proxy_pass http://127.0.0.1:{port}; }}")).await;
                let started = Instant::now();
                client.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n12345").await.unwrap();
                let mut got = Vec::new();
                let read = client.read_to_end(&mut got).await;
                assert!(started.elapsed() < Duration::from_secs(3), "{flag}: {:?}", started.elapsed());
                assert_eq!(matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset), reset, "{flag}: {read:?}");
                assert!(got.is_empty(), "{flag}: {got:?}");
                let seen = within(Some(Duration::from_secs(2)), upstream).await.unwrap().unwrap();
                assert!(seen.ends_with(b"\r\n\r\n12345"), "{flag}: {:?}", String::from_utf8_lossy(&seen));
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
        }
    }

    #[test]
    fn an_unbuffered_body_past_the_header_buffer_reaches_the_request_body() {
        let _busy = serving_on();
        block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let body = "0123456789".repeat(128);
            let upstream = crate::clock::spawn_local(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut seen = Vec::new();
                let mut chunk = [0u8; 4096];
                while !seen.windows(4).position(|w| w == b"\r\n\r\n").is_some_and(|at| seen.len() >= at + 4 + 1280) {
                    let n = conn.read(&mut chunk).await.unwrap();
                    if n == 0 { break }
                    seen.extend_from_slice(&chunk[..n]);
                }
                conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                seen
            });
            let (mut client, task) = served(&format!("client_header_buffer_size 1k; proxy_request_buffering off; location / {{ add_header X-Body $request_body; proxy_pass http://127.0.0.1:{port}; }}")).await;
            client.write_all(format!("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 1280\r\n\r\n{body}").as_bytes()).await.unwrap();
            let mut got = Vec::new();
            within(Some(Duration::from_secs(5)), client.read_to_end(&mut got)).await.unwrap().unwrap();
            let got = String::from_utf8_lossy(&got);
            assert!(got.contains(&format!("X-Body: {body}\r\n")), "{got}");
            let seen = within(Some(Duration::from_secs(2)), upstream).await.unwrap().unwrap();
            assert!(seen.ends_with(body.as_bytes()));
            within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        });
    }

    #[test]
    fn refusing_a_body_resets_nothing() {
        answered_while_sending("client_max_body_size 1k;", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 491520\r\n\r\n", (413, "</html>\r\n"));
    }

    #[test]
    fn refusing_a_head_resets_nothing() {
        answered_while_sending("", "GET / HTTP/1.1\r\nNo-Host: a\r\n\r\n", (400, "</html>\r\n"));
    }

    #[test]
    fn refusing_a_long_line_resets_nothing() {
        answered_while_sending("", &format!("GET /{}", "a".repeat(10000)), (414, "</html>\r\n"));
    }

    #[test]
    fn closing_with_pipelined_data_resets_nothing() {
        answered_while_sending("location / { return 200 ok; }", "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\nextra", (200, "\r\n\r\nok"));
    }

    #[test]
    fn closing_with_data_on_the_socket_resets_nothing() {
        let body = "b".repeat(1000);
        answered_while_sending(&format!("location / {{ limit_rate 500; return 200 {body}; }}"), "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", (200, &body));
    }

    #[test]
    fn answers_before_a_body_it_does_not_read() {
        let _busy = serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-discard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "file").unwrap();
        for target in ["/f", "/r"] {
            block_on(async {
                let (mut client, task) = served(&format!("location / {{ root {}; }} location /r {{ return 200 ok; }}", dir.display())).await;
                client.write_all(format!("GET {target} HTTP/1.0\r\nContent-Length: 10\r\n\r\n").as_bytes()).await.unwrap();
                let mut text = String::new();
                within(Some(Duration::from_secs(1)), client.read_to_string(&mut text)).await.expect("no EOF within 1 s").unwrap();
                assert!(text.starts_with("HTTP/1.1 200 "), "{text}");
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
            block_on(async {
                let (mut client, task) = served(&format!("location / {{ root {}; }} location /r {{ return 200 ok; }}", dir.display())).await;
                client.write_all(format!("GET {target} HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n").as_bytes()).await.unwrap();
                let mut got = vec![0; 4096];
                let n = within(Some(Duration::from_secs(1)), client.read(&mut got)).await.expect("no answer within 1 s").unwrap();
                assert!(got[..n].starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&got[..n]));
                client.write_all(format!("0123456789GET {target} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                let mut text = String::new();
                within(Some(Duration::from_secs(1)), client.read_to_string(&mut text)).await.unwrap().unwrap();
                assert!(text.starts_with("HTTP/1.1 200 "), "{text}");
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn timed(name: &str, parts: &[(u64, &str)]) -> (Vec<f64>, Duration) {
        let log = std::env::temp_dir().join(format!("twinx-timed-{name}-{}", std::process::id()));
        let (file, body) = (log.display(), "b".repeat(2500));
        let (mut client, task) = served_by(&format!("log_format f $request_time; server {{ access_log {file} f; location / {{ return 200 ok; }} location /slow {{ limit_rate 1000; return 200 {body}; }} }}")).await;
        let mut sent = Instant::now();
        for (wait, part) in parts {
            tokio::time::sleep(Duration::from_millis(*wait)).await;
            client.write_all(part.as_bytes()).await.unwrap();
            sent = Instant::now();
        }
        client.read_to_end(&mut Vec::new()).await.unwrap();
        let took = sent.elapsed();
        drop(client);
        task.await.unwrap();
        let times = std::fs::read_to_string(&log).unwrap().lines().map(|l| l.parse().unwrap()).collect();
        std::fs::remove_file(log).unwrap();
        (times, took)
    }

    #[test]
    fn the_clock_of_a_request_starts_at_its_first_bytes() {
        let _busy = serving_on();
        const KEPT: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        const LAST: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        block_on(async {
            let piped = format!("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n{LAST}");
            let parts = [(0, KEPT), (700, &LAST[..20]), (550, &LAST[20..])];
            let piped = [(0, piped.as_str())];
            let (first, idle, parts, piped) = tokio::join!(
                timed("first", &[(700, LAST)]),
                timed("idle", &[(0, KEPT), (1200, LAST)]),
                timed("parts", &parts),
                timed("piped", &piped),
            );
            assert!(matches!(first.0[..], [a] if a < 0.2), "{first:?}");
            assert!(matches!(idle.0[..], [a, b] if a < 0.2 && b < 0.2), "{idle:?}");
            assert!(matches!(parts.0[..], [a, b] if a < 0.2 && (0.5..0.9).contains(&b)), "{parts:?}");
            assert!(matches!(piped.0[..], [a, b] if a >= 0.9 && b < 0.2), "{piped:?}");
        });
    }

    #[test]
    fn limit_rate_does_not_count_the_idle_wait() {
        let _busy = serving_on();
        const SLOW: &str = "GET /slow HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        block_on(async {
            let (first, idle) = tokio::join!(
                timed("paced", &[(0, SLOW)]),
                timed("paced-idle", &[(0, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), (2200, SLOW)]),
            );
            assert!(first.1 >= Duration::from_millis(900) && idle.1 >= Duration::from_millis(900), "{first:?} {idle:?}");
        });
    }

    #[test]
    fn tunnel_passes_data_both_ways() {
        block_on(async {
            let ((mut accepted, mut client), (up, mut server)) = (pair().await, pair().await);
            let t = crate::clock::spawn_local(async move { tunnel(&mut accepted, up, b"early", [Some(Duration::from_secs(5)), None, None]).await });
            let mut buf = [0u8; 4];
            let mut early = [0u8; 5];
            server.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"early");
            client.write_all(b"ping").await.unwrap();
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            drop(server);
            assert_eq!(client.read(&mut buf).await.unwrap(), 0);
            assert_eq!(t.await.unwrap(), (4, false, [4, 9]));
            let ((mut accepted, _client), (up, mut server)) = (pair().await, pair().await);
            assert_eq!(tunnel(&mut accepted, up, b"", [Some(Duration::from_millis(50)), None, None]).await, (0, true, [0, 0]));
            assert_eq!(server.read(&mut buf).await.unwrap(), 0);
        });
    }

    #[test]
    fn the_log_counts_the_upgraded_part_of_a_connection() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, log) = (listener.local_addr().unwrap(), log_path("upgraded"));
        let head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n";
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (mut asked, mut buf) = (Vec::new(), [0u8; 1024]);
            while !asked.ends_with(b"\r\n\r\n") { let n = s.read(&mut buf).unwrap(); assert!(n > 0); asked.extend_from_slice(&buf[..n]); }
            s.write_all(format!("{head}early").as_bytes()).unwrap();
            s.read_exact(&mut buf[..300]).unwrap();
            thread::sleep(Duration::from_millis(300));
            s.write_all(&[b'z'; 1000]).unwrap();
            asked.len()
        });
        let http = format!("log_format f '$status $upstream_bytes_received $upstream_bytes_sent $upstream_response_length $upstream_response_time'; access_log {} f; \
                            server {{ location / {{ proxy_pass http://{addr}; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade; }} }}", log.display());
        block_on(async {
            let (mut client, task) = served_by(&http).await;
            client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n").await.unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
            while !got.ends_with(b"early") { let n = client.read(&mut buf).await.unwrap(); assert!(n > 0); got.extend_from_slice(&buf[..n]); }
            client.write_all(&[b'c'; 300]).await.unwrap();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest.len(), 1000);
            drop(client);
            within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        });
        let (asked, line) = (server.join().unwrap(), logged(&log));
        let (counts, time) = line.trim_end().rsplit_once(' ').unwrap();
        assert_eq!(counts, format!("101 {} {} 0", head.len() + 5 + 1000, asked + 300));
        assert!(time.parse::<f64>().unwrap() >= 0.3, "{line}");
    }

    #[test]
    fn bind_keeps_open_sockets() {
        let open = vec![(TcpListener::bind("127.0.0.1:0").unwrap(), "0.0.0.0:0".parse::<SocketAddr>().unwrap(), Module::Http)];
        let addr = open[0].0.local_addr().unwrap();
        let text = format!("http {{ server {{ listen {addr}; }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let mut failed = Vec::new();
        assert_eq!(bind(&config, &[], |e| failed.push(e.map(str::to_string))).unwrap_err(), "still could not bind()");
        assert_eq!(failed.len(), 10);
        assert!(failed[0].as_deref().unwrap().starts_with(&format!("bind() to {addr} failed")));
        let open = vec![(open.into_iter().next().unwrap().0, addr, Module::Http)];
        assert_eq!(bind(&config, &open, |_| {}).unwrap()[0].0.local_addr().unwrap(), addr);
    }

    #[test]
    fn bind_retries_only_the_busy_sockets_and_reports_each() {
        let mut held = Some([TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap()]);
        let [a, b] = held.as_ref().unwrap().each_ref().map(|l| l.local_addr().unwrap());
        let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let text = format!("http {{ server {{ listen {a}; listen {free}; listen {b}; }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let mut seen = Vec::new();
        let bound = bind(&config, &[], |e| {
            seen.push(e.map(|e| e.split(" failed").next().unwrap().to_string()));
            if e.is_none() { held = None }
        }).unwrap();
        assert_eq!(seen, [Some(format!("bind() to {a}")), Some(format!("bind() to {b}")), None]);
        assert_eq!(bound.iter().map(|l| l.1).collect::<Vec<_>>(), [a, free, b]);
    }

    #[test]
    fn failed_listen_sockopt_is_reported_and_ignored() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        socket.bind(&addr.into()).unwrap();
        socket.listen(16).unwrap();
        let opts = crate::conf::SockOpts { keepalive: Some((true, [0, 0, 1000])), ..Default::default() };
        let failed = sockopts(&socket, addr, opts, false);
        assert_eq!(failed.len(), 1);
        assert!(failed[0].starts_with("setsockopt(TCP_KEEPCNT, 1000) 127.0.0.1:0 failed, ignored (22: "), "{failed:?}");
        assert!(socket.keepalive().unwrap());
        let listener: TcpListener = socket.into();
        assert!(listener.local_addr().is_ok());
    }

    #[test]
    fn a_reload_applies_the_listen_options_to_a_kept_socket() {
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = |options: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} http {{ server {{ listen {addr}{options}; }} }}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let first = bind(&config(""), &[], |_| {}).unwrap();
        let socket = socket2::SockRef::from(&first[0].0);
        assert!(!socket.keepalive().unwrap() && !deferred(&socket));
        let second = bind(&config(" so_keepalive=on rcvbuf=16k sndbuf=32k deferred backlog=64"), &first, |_| {}).unwrap();
        let socket = socket2::SockRef::from(&second[0].0);
        assert!(socket.keepalive().unwrap() && deferred(&socket));
        assert_eq!((socket.recv_buffer_size().unwrap(), socket.send_buffer_size().unwrap()), (32768, 65536));
        let third = bind(&config(" so_keepalive=off"), &second, |_| {}).unwrap();
        let socket = socket2::SockRef::from(&third[0].0);
        assert!(!socket.keepalive().unwrap() && !deferred(&socket));
        let _client = TcpStream::connect(addr).unwrap();
        assert!(third[0].0.accept().is_ok());
    }

    #[test]
    fn binds_a_socket_for_each_worker_with_reuseport() {
        let addr = TcpListener::bind("127.0.0.84:0").unwrap().local_addr().unwrap();
        let bound = |conf: &str, option: &str| {
            let text = format!("{conf} events {{ }} http {{ server {{ listen {addr} {option}; }} }}");
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let listeners = bind(&config, &[], |_| {}).unwrap();
            let reuse: Vec<bool> = listeners.iter().map(|l| socket2::SockRef::from(&l.0).reuse_port().unwrap()).collect();
            assert_eq!(bind(&config, &listeners, |_| {}).unwrap().len(), listeners.len());
            reuse
        };
        assert_eq!(bound("worker_processes 2;", "reuseport"), [true, true]);
        assert_eq!(bound("worker_processes 1;", "reuseport"), [true]);
        assert_eq!(bound("worker_processes 2; master_process off;", "reuseport"), [true]);
        assert_eq!(bound("worker_processes 2;", ""), [false]);
    }

    #[test]
    fn each_worker_owns_the_listeners_of_one_address_in_two_modules() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        for worker in 0..2 {
            let listeners: Vec<Listener> = [Module::Mail, Module::Stream].into_iter().map(|m| (TcpListener::bind(addr).unwrap(), addr, m)).collect();
            assert_eq!(own(listeners, worker).0.iter().map(|l| l.2).collect::<Vec<_>>(), [Module::Mail, Module::Stream]);
        }
    }

    #[test]
    fn mail_and_stream_on_one_address_without_a_port_bind_a_socket_each() {
        let text = "events { } mail { auth_http 127.0.0.1:9000; server { listen 127.0.0.1; protocol smtp; } } stream { server { listen 127.0.0.1; return x; } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let bound = bind(&config, &[], |_| {}).unwrap();
        assert_eq!(bound.iter().map(|l| l.2).collect::<Vec<_>>(), [Module::Mail, Module::Stream]);
        assert_ne!(bound[0].0.local_addr().unwrap(), bound[1].0.local_addr().unwrap());
    }

    #[test]
    fn binds_each_address_once_and_finds_its_default_server() {
        let (a, b) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let (a, b) = ((a.local_addr().unwrap(), a), (b.local_addr().unwrap(), b));
        let text = format!("http {{ server {{ listen {}; listen {}; server_name one; }} server {{ listen {}; listen {} default_server; server_name two; }} }}", a.0, b.0, a.0, b.0);
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let open = vec![(a.1, a.0, Module::Http), (b.1, b.0, Module::Http)];
        assert_eq!(bind(&config, &open, |_| {}).unwrap().iter().map(|l| l.1).collect::<Vec<_>>(), [a.0, b.0]);
        assert_eq!((&*default_server(&config, a.0).name, &*default_server(&config, b.0).name), ("one", "two"));
        assert_eq!(&*server(&config, b.0, Some("other"), &Default::default()).0.name, "two");
    }

    #[test]
    fn shutting_down_answers_connections_already_accepted_in_its_own_process() {
        let _busy = alone();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let text = format!("http {{ server {{ listen {addr}; location / {{ return 200 done; }} }} }}");
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        let mut client = TcpStream::connect(addr).unwrap();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
            let mut text = String::new();
            client.read_to_string(&mut text).unwrap();
            text
        });
        block_on(async {
            let accepting = accept(config, vec![(l, addr, Module::Http)], 0).unwrap();
            while BUSY.get() == 0 { tokio::time::sleep(Duration::from_millis(1)).await; }
            let started = Instant::now();
            shut_down(accepting, None).await;
            assert!(started.elapsed() >= Duration::from_millis(200));
        });
        let text = writer.join().unwrap();
        assert!(text.starts_with("HTTP/1.1 200 ") && text.contains("\r\nConnection: close\r\n") && text.ends_with("done"), "{text}");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", format!("http {{ server {{ listen {addr}; }} }}")), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        let _idle = TcpStream::connect(addr).unwrap();
        block_on(async {
            let accepting = accept(config, vec![(l, addr, Module::Http)], 0).unwrap();
            while BUSY.get() == 0 { tokio::time::sleep(Duration::from_millis(1)).await; }
            let started = Instant::now();
            shut_down(accepting, Some(Duration::from_millis(100))).await;
            assert!(started.elapsed() < Duration::from_secs(2));
            assert!(tokio::time::timeout(Duration::from_secs(1), halted()).await.is_ok());
        });
    }

    #[test]
    fn a_client_closing_during_a_limit_req_delay_ends_the_request_with_499_in_its_own_process() {
        let _busy = alone();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let log = std::env::temp_dir().join(format!("twinx-limit-req-gone-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let text = format!("http {{ limit_req_zone $binary_remote_addr zone=http_test_gone:1m rate=1r/m; log_format s '$status $limit_req_status'; server {{ listen {addr}; access_log {} s; location / {{ limit_req zone=http_test_gone burst=2; root {}; }} }} }}", log.display(), std::env::temp_dir().display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        let client = thread::spawn(move || {
            let mut first = TcpStream::connect(addr).unwrap();
            first.write_all(b"GET /twinx-none HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").unwrap();
            first.read_to_string(&mut String::new()).unwrap();
            let mut delayed = TcpStream::connect(addr).unwrap();
            delayed.write_all(b"GET /twinx-none HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        block_on(async {
            let accepting = accept(config, vec![(l, addr, Module::Http)], 0).unwrap();
            while !client.is_finished() { tokio::time::sleep(Duration::from_millis(10)).await; }
            let started = Instant::now();
            shut_down(accepting, None).await;
            assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
            assert_eq!(BUSY.get(), 0);
        });
        client.join().unwrap();
        let logged = std::fs::read_to_string(&log).unwrap();
        let _ = std::fs::remove_file(&log);
        assert_eq!(logged, "404 PASSED\n499 DELAYED\n");
    }

    #[test]
    fn stub_status_answers_get_and_head() {
        let mut r = crate::vars::tests::request();
        for (method, status) in [("GET", 200), ("HEAD", 200), ("POST", 405)] {
            r.method = method.into();
            let resp = stub_status(&r);
            assert_eq!(resp.status, status);
            if status == 200 { assert!(resp.body.starts_with(b"Active connections: ") && resp.ctype.as_deref() == Some("text/plain")); }
        }
    }

    #[test]
    fn included_bodies_run_at_once_and_land_where_their_includes_were() {
        let started = &std::cell::Cell::new(0);
        let wait = |text: &'static [u8], ms: u64| -> Included<'_> { Box::pin(async move { started.set(started.get() + 1); tokio::time::sleep(Duration::from_millis(ms)).await; Ok(text.to_vec()) }) };
        let (mut out, now) = (b"ab".to_vec(), std::time::Instant::now());
        let last = crate::stream::block_on(settle(&mut out, vec![(0, wait(b"1", 200)), (1, wait(b"2", 200)), (usize::MAX, wait(b"3", 200))]));
        assert!(now.elapsed() < Duration::from_millis(500) && started.get() == 3);
        assert_eq!((out, last), (b"1a2b".to_vec(), Ok(b"3".to_vec())));
    }

    #[test]
    fn msie_refresh_turns_a_redirect_into_a_page_with_the_escaped_location() {
        assert!(crate::browser::msie("Mozilla/4.0 (compatible; MSIE 6.0)") && crate::browser::msie("MSIE foo") && !crate::browser::msie("MSIE 6") && !crate::browser::msie("MSIE 6.0 Opera"));
        let mut resp = redirect(301, "/a b\"%'?x=1".into());
        resp.headers.push(("ETag".into(), "\"1\"".into()));
        refresh(&mut resp);
        assert_eq!((resp.status, resp.headers.len(), resp.ctype.as_deref()), (200, 0, Some("text/html")));
        assert_eq!(String::from_utf8_lossy(&resp.body), "<html><head><meta http-equiv=\"Refresh\" content=\"0; URL=/a%20b%22%%27?x=1\"></head><body></body></html>\r\n");
    }

    #[test]
    fn empty_gif_answers_get_and_head_with_a_dated_gif() {
        let mut r = crate::vars::tests::request();
        for (method, status) in [("GET", 200), ("HEAD", 200), ("PUT", 405)] {
            r.method = method.into();
            let resp = empty_gif(&r);
            assert_eq!(resp.status, status);
            if status == 200 {
                assert_eq!((resp.ctype.as_deref(), resp.body.len(), &resp.body[..6]), (Some("image/gif"), 43, &b"GIF89a"[..]));
                assert_eq!(resp.headers, [("Last-Modified".into(), "Mon, 28 Sep 1970 06:00:00 GMT".into())]);
            }
        }
    }

    fn request(head: &str) -> (Result<(), u16>, Request) {
        let mut r = Request {
            method: String::new(),
            uri: String::new(),
            target: String::new(),
            line: String::new(),
            headers: Default::default(),
            host: None,
            server_name: "localhost".into(),
            peer: Cell::new("127.0.0.1:1".parse().unwrap()),
            local: "127.0.0.1:8080".parse().unwrap(),
            started: crate::clock::Stamp::now(),
            pipelined: false,
            connected: Instant::now(),
            requests: 1,
            length: 0,
            body: Default::default(),
            body_file: None,
            upstream_past: None,
            upstream: Default::default(),
            captures: Vec::new(),
            shared: Default::default(),
            ssl: None,
        };
        (parse(&mut r, head.as_bytes(), &Level::default(), false), r)
    }

    #[test]
    fn fields_of_http2_and_http3_are_read_as_their_text_is() {
        let base = [(":method", "GET"), (":scheme", "https"), (":path", "/a//b/../c%20d?e=%2f"), (":authority", "Host:443")];
        let path = |path| vec![base[0], base[1], (":path", path), base[3]];
        let with = |more: &[(&'static str, &'static str)]| [&base[..], more].concat();
        let long = "123456789012345678901234567890";
        let cases = [
            with(&[]), with(&[("x-a", "  b\t "), ("x_b", "1"), ("x.c", "2"), ("é", "ü"), ("cookie", "a=b"), ("cookie", "c=d")]), with(&[("x-a", ""), ("x-b", "   ")]),
            with(&[("accept", long), ("user-agent", long), ("x-long", long), ("cookie", long)]), with(&[("range", "bytes=0-1"), ("if-match", "a"), ("if-match", "b")]),
            with(&[("content-length", "3")]), with(&[("content-length", "x")]), with(&[("transfer-encoding", "gzip")]),
            path("/%zz"), path("/../a"), path("*"), path("/a#b"), path("/%00"), path("http://other/x"), path(long), path("/123456789012345678901234567890"),
            vec![(":method", "CONNECT"), base[1], base[2], base[3]], vec![(":method", "TRACE"), base[1], base[2], base[3]], vec![(":method", "A-_"), base[1], base[2], base[3]],
            vec![base[0], base[1], base[2], (":authority", "a b")], vec![base[0], base[1], base[2], ("host", " big "), ("x-a", long)], vec![base[0], base[1], base[2], ("host", "a"), ("host", "b")],
        ];
        let sizes = |h: Option<&str>| if h == Some("big") { (4, 64) } else { (3, 40) };
        for minor in ["1.20", "1.21", "1.28", "1.31"] {
            twinx_engine::nginx_version::with(Some(twinx_engine::nginx_version::NginxVersion::find(minor).unwrap()), || for case in &cases {
                for (version, ended, flags) in [("HTTP/2.0", true, 0), ("HTTP/2.0", false, 1), ("HTTP/3.0", false, 2), ("HTTP/3.0", true, 3)] {
                    let Some(crate::h2::Decoded { asked: crate::h2::Asked::Fields(fields), .. }) = crate::h2::request(case.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())), ended, version.as_bytes()) else { continue };
                    let level = Level { ignore_invalid_headers: flags & 1 == 0, underscores_in_headers: flags & 2 != 0, merge_slashes: flags != 1, ..Level::default() };
                    let text = fields.text();
                    for first in [8, 32, 64, 1024] {
                        assert_eq!(spare_room(&fields, first, sizes), overflow(&text, first, &mut Scan::default(), sizes).ok().map(|limit| limit - text.len()), "{first} {case:?}");
                    }
                    let (mut a, mut b) = (request("").1, request("").1);
                    let read = (parse(&mut a, &text, &level, true), twinx_engine::request::parse_fields(head_of(&mut b), fields.line(), fields.headers(), |_| level.merge_slashes, None, |_| NameFlags::of(&level)));
                    assert_eq!(read.0, read.1, "{minor} {case:?}");
                    let all = |r: Request| (r.method, r.uri, r.target, r.line, r.headers, r.host);
                    assert_eq!(all(a), all(b), "{minor} {case:?}");
                }
            });
        }
    }

    #[test]
    fn ignores_invalid_headers() {
        let names = |head: &str, ignore: bool, underscores: bool| {
            let level = Level { ignore_invalid_headers: ignore, underscores_in_headers: underscores, ..Level::default() };
            let mut r = request("GET / HTTP/1.0\n\n").1;
            parse(&mut r, head.as_bytes(), &level, false).map(|()| r.headers.iter().map(|h| h.0.clone()).collect::<Vec<_>>())
        };
        let head = "GET / HTTP/1.0\nx_foo: a\n_y: b\nx.z: c\nA-1: d\n\n";
        assert_eq!(names(head, true, false), Ok(vec!["A-1".to_string()]));
        assert_eq!(names(head, true, true), Ok(vec!["x_foo".to_string(), "_y".to_string(), "A-1".to_string()]));
        assert_eq!(names(head, false, false).unwrap().len(), 4);
        for bad in [":a: b", " a: b", "a\x02: b", "a b: c"] {
            assert_eq!(names(&format!("GET / HTTP/1.0\n{bad}\n\n"), false, false), Err(400));
        }
    }

    #[test]
    fn cgi_heads_become_status_lines() {
        assert_eq!(cgi_head("Location: /x\nX: y\n\n", 302), "HTTP/1.0 302\r\nLocation: /x\nX: y\n\n");
        assert_eq!(cgi_head("X: y\r\nstatus: 404 Not Found\r\n\r\n", 404), "HTTP/1.0 404\r\nX: y\r\n\r\n");
        assert_eq!(cgi_head("Content-Type: text/html\n\n", 200), "HTTP/1.0 200\r\nContent-Type: text/html\n\n");
    }

    #[test]
    fn upstream_header_lines() {
        assert_eq!(upstream_header("X-A:  a b \t "), Some(("X-A", "a b \t")));
        assert_eq!(upstream_header("X_a!b"), Some(("X_a!b", "")));
        for bad in [" Folded: yes", ": a", "X a: 1", "X-A: a\rB: c", "X-A: a\0b", "X\x7f: a"] { assert_eq!(upstream_header(bad), None, "{bad:?}"); }
        assert_eq!(upstream_lines("HTTP/1.1 200\r\nA: b\r\r\nHTTP/1.1 301 x: \0\r\n\r\r\nC\n\r\n").collect::<Vec<_>>(), ["A: b", "", "C"]);
        assert_eq!(upstream_lines("HTTP/1.1 200\nHTTP: b\n\n").collect::<Vec<_>>(), ["HTTP: b"]);
        assert_eq!(upstream_lines("HTTP/1.1 200\r\nA: \u{e9}\nB").collect::<Vec<_>>(), ["A: \u{e9}", "B"]);
        assert_eq!(upstream_header("X-\u{e9}:  \u{e9}:  "), Some(("X-\u{e9}", "\u{e9}:")));
        assert_eq!((upstream_header("A:"), upstream_header("A:   "), upstream_header("")), (Some(("A", "")), Some(("A", "")), None));
    }

    #[test]
    fn status_line_of_a_proxied_answer() {
        let line = |answer: &[u8]| status_line(answer).to_vec();
        assert_eq!(line(b"HTTP/1.1 200 Fine\r\nA: b\r\n\r\n"), b"200 Fine");
        assert_eq!(line(b"HTTP/1.0  404  Two  spaces \n\n"), b"404  Two  spaces ");
        assert_eq!(line(b"HTTP/1.1 200\r\n\r\n"), b"200");
        assert_eq!(line(b"HTTP/1.1 200 \xff\r\n\r\n"), b"200 \xff");
    }

    #[test]
    fn status_codes_of_proxied_answers() {
        for (line, code) in [("HTTP/1.1 200 OK\r\n", Some(200)), ("HTTP/1.0  404\n", Some(404)), ("HTTP/1.1 403.1 x\r\n", Some(403)), ("HTTP/2.0 204", Some(204)),
            ("HTTP/1.1 abc X\r\n", None), ("HTTP/1.1 2000\r\n", None), ("HTTP/1.1 20\r\n", None), ("HTTP/0.9 200\r\n", None), ("HTTP/1 200\r\n", None),
            ("HTTP/1.123 200\r\n", None), ("http/1.1 200\r\n", None), ("HTTP/1.1200\r\n", None)] {
            assert_eq!(status_code(line.as_bytes()), code, "{line}");
        }
    }

    #[test]
    fn versions_as_nginx_reads_them() {
        for (version, read) in [("HTTP/1.0", Ok((1, 0))), ("HTTP/1.2", Ok((1, 2))), ("HTTP/1.99", Ok((1, 99))), ("HTTP/1.01", Ok((1, 1))),
            ("HTTP/2.0", Err(505)), ("HTTP/10.0", Err(505)), ("HTTP/3", Err(505)), ("HTTP/2x", Err(505)), ("HTTP/x", Err(400)), ("HTTP/1x", Err(400)), ("HTTP/1.", Err(400)), ("HTTP/01.1", Err(400)), ("HTTP/1.100", Err(400)), ("HTTP/1", Err(400)),
            ("HTTP/1.", Err(400)), ("HTTP/1.x", Err(400)), ("HTTX/1.1", Err(400)), ("HTTP/100.0", Err(505))] {
            assert_eq!(http_version(version), read, "{version}");
        }
        assert!(http11("GET / HTTP/1.1") && http11("GET / HTTP/1.2") && !http11("GET / HTTP/1.0") && !http11("GET /") && !http11("GET / HTTP/2.0"));
    }

    #[test]
    fn fastcgi_hides_its_own_headers() {
        let level = Level { fastcgi_hide_header: vec!["x-b".into()], fastcgi_pass_header: vec!["x-accel-buffering".into()], ..Level::default() };
        assert_eq!(["Status", "X-Accel-Redirect", "X-Accel-Buffering", "X-B", "Date", "Server", "X-Pad"].map(|n| fastcgi_hidden(&level, n)), [true, true, false, true, false, false, false]);
    }

    #[test]
    fn paths_keep_bytes() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(os_path(&crate::vars::text(b"/a/f\xff")).as_os_str().as_bytes(), b"/a/f\xff");
        assert_eq!(os_path("/a/\u{e9}").as_os_str().as_bytes(), "/a/\u{e9}".as_bytes());
        for base in ["", "/", "/r", "/r/", "/r\u{e9}", &crate::vars::text(b"/r\xff")] {
            for rest in ["", "/", "/a//b/", "/\u{1f600}", &crate::vars::text(b"/f\xfe")] {
                assert_eq!(under(std::path::Path::new(base), rest).as_os_str(), os_path(&format!("{}{rest}", path_text(std::path::Path::new(base)))).as_os_str());
            }
        }
        let raw = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/r\xff"));
        assert_eq!(under(raw, "/f").as_os_str().as_bytes(), b"/r\xff/f");
        assert_eq!(under(raw, &crate::vars::text(b"/\xf4\x8f\xbc\xae")).as_os_str().as_bytes(), b"/r\xff/\xf4\x8f\xbc\xae");
    }

    #[test]
    fn a_head_is_read_the_same_with_its_line_ends_noted() {
        let long = |lines: usize, width: usize| format!("GET /a HTTP/1.1\r\nHost: a\r\n{}\r\n", (0..lines).map(|i| format!("X-{i}: {}\r\n", "v".repeat(width))).collect::<String>());
        let (many, wide) = (long(40, 3), long(3, 30000));
        let heads: [&[u8]; 12] = [b"GET / HTTP/1.1\r\nHost: a\r\nX: \xff\xfe b\r\nY: c\r\n\r\n", b"GET / HTTP/1.0\nHost: a\nA:  b \n\nrest", b"GET /\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nbad\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nA: b\rc\r\n\r\n", b"GET HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\n", b"GET  / HTTP/1.1\r\nHost: \xc3\xa9\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nA: b\n\r\n", many.as_bytes(), wide.as_bytes()];
        for head in heads {
            let mut ends = Ends::default();
            let end = noted_end(head, &mut ends).unwrap();
            let read = |ends: &[u16], end: usize| {
                let mut r = crate::vars::tests::request();
                r.headers = Default::default();
                let parsed = twinx_engine::request::parse_at_ends(head_of(&mut r), &head[..end], ends, |_| true, false, None, |_| NameFlags::of(&Level::default()));
                (parsed, r.line.clone(), r.uri.clone(), r.headers.iter().cloned().collect::<Vec<_>>())
            };
            assert!(!ends.noted().is_empty());
            assert_eq!(read(ends.noted(), end), read(&[], end));
            let first = usize::from(ends.noted()[0]);
            assert_eq!(read(ends.noted(), first), read(&[], first));
        }
    }

    #[test]
    fn a_line_of_two_words_is_http_0_9() {
        for (line, short) in [("GET /\r\n", true), ("GET / HTTP/1.1\r\n", false), ("GET HTTP/1.1\r\n", true), ("GET  HTTP/1.1\r\n", true), (" GET HTTP/1.1\r\n", true),
            (" GET / HTTP/1.1\r\n", false), ("GET  / HTTP/1.1\r\n", false), (" HTTP/1.1\r\n", false), ("GET / HTTP/1.1\n", false), ("GET \t HTTP/1.1\r\n", true), ("GET /a b HTTP/1.1\r\n", false)] {
            assert_eq!(http09(line.as_bytes()), short, "{line:?}");
        }
    }

    #[test]
    fn head_end_with_lf_and_crlf() {
        assert_eq!(head_end(b"GET / HTTP/1.0\nHost: a\n\nrest"), Some(24));
        assert_eq!(head_end(b"GET / HTTP/1.0\r\n\r\n"), Some(18));
        let level = Level { proxy_hide_header: vec!["x-b".into()], ..Level::default() };
        assert_eq!(["Date", "X-Accel-Redirect", "x-pad", "X-B", "Link", "X-Accel-A"].map(|n| hidden(&level.proxy_hide_header, &[], n)), [true, true, true, true, false, false]);
        let pass = ["date".to_string(), "x-b".into()];
        assert_eq!(["Date", "Server", "X-B"].map(|n| hidden(&level.proxy_hide_header, &pass, n)), [false, true, false]);
        let answer = b"HTTP/1.1 103 \r\nLink: a\r\n\r\nHTTP/1.1 200 \r\n";
        assert_eq!((head_end(answer), line_end(answer).and_then(|at| lines_end(answer, at))), (Some(15), Some(26)));
        assert_eq!(head_end(b"GET / HTTP/1.0\r\n"), None);
        assert_eq!(head_end(b"GET /\r\nextra"), Some(7));
        assert_eq!(head_end(b"GET / HTTP/1.0\r\nA: b\n\r\n\n\n"), Some(23));
        assert_eq!((head_end(b"\nGET / HTTP/1.0\n\nx"), head_end(b"\r\n\r\n"), head_end(b"GET / HTTP/1.0\n\r")), (Some(17), Some(4), None));
    }

    #[test]
    fn parses_http09_requests_of_get_only() {
        let (res, r) = request("GET /a\r\n");
        assert_eq!((res, r.uri.as_str(), keepalive(&r)), (Ok(()), "/a", false));
        assert_eq!(request("POST /a\r\n").0, Err(400));
    }

    #[test]
    fn parses_requests() {
        let (res, r) = request("GET /a?b HTTP/1.1\nHost: Example.COM.:80\nConnection: close\n\n");
        assert_eq!(res, Ok(()));
        assert_eq!((r.uri.as_str(), r.host.as_deref()), ("/a", Some("example.com")));
        assert!(!keepalive(&r));
        let (_, r) = request("GET http://[::1]:8/x HTTP/1.0\nHost: a\nConnection: keep-alive\n\n");
        assert_eq!((r.uri.as_str(), r.host.as_deref()), ("/x", Some("[::1]")));
        assert!(keepalive(&r));
        for (version, connection, kept) in [("1.1", "te, close", false), ("1.0", "Keep-Alive, te", true), ("1.0", "keep-alive, close", false), ("1.0", "te", false), ("1.1", "te", true)] {
            let (_, r) = request(&format!("GET / HTTP/{version}\nHost: a\nConnection: {connection}\n\n"));
            assert_eq!(keepalive(&r), kept, "{version} {connection}");
        }
        for (lines, kept) in [(["keep-alive", "close"], false), (["foo", "close"], false), (["close", "keep-alive"], true), (["keep-alive", "foo"], true)] {
            let (_, r) = request(&format!("GET / HTTP/1.0\nConnection: {}\nConnection: {}\n\n", lines[0], lines[1]));
            assert_eq!(keepalive(&r), kept, "{lines:?}");
        }
    }

    #[test]
    fn values_of_header_lines() {
        let (res, r) = request("GET / HTTP/1.0\nX-A:   a\tb  \nX-B:\tc\t\n\n");
        assert_eq!((res, header(&r, "x-a"), header(&r, "x-b")), (Ok(()), Some("a\tb"), Some("\tc\t")));
        assert_eq!(request("GET / HTTP/1.1\nHost:\ta\n\n").0, Err(400));
        for bad in ["X-A: a\rb", "X-A: \rb", "X-A: a\0b", "X-A: \0"] {
            assert_eq!(request(&format!("GET / HTTP/1.0\n{bad}\r\n\n")).0, Err(400), "{bad:?}");
        }
        assert_eq!(request("GET / HTTP/1.0\nX-A: a\x01\x7f\"b\r\n\n").0, Ok(()));
    }

    #[test]
    fn refuses_bad_requests() {
        assert_eq!(request("GET / HTTP/1.1\n\n").0, Err(400));
        assert_eq!(request("GET\n\n").0, Err(400));
        assert_eq!(request("TRACE / HTTP/1.0\n\n").0, Err(405));
        assert_eq!(request("CONNECT a:1 HTTP/1.0\n\n").0, Err(405));
        assert_eq!(request("CONNECT a HTTP/1.0\n\n").0, Err(400));
        assert_eq!(request("GET /a%00b HTTP/1.0\n\n").0, Err(400));
        assert_eq!(request("GET /a%2500 HTTP/1.0\n\n").0, Ok(()));
        let over_h2 = |head: &str| parse(&mut request("GET / HTTP/1.0\n\n").1, head.as_bytes(), &Level::default(), true);
        assert_eq!(over_h2("CONNECT / HTTP/2.0\nHost: a\n\n"), Err(405));
        assert_eq!(over_h2("GET http://a/ HTTP/2.0\nHost: a\n\n"), Err(400));
        assert_eq!(over_h2("GET / HTTP/2.0\nHost: a\n\n"), Ok(()));
        assert_eq!(request("GET / HTTP/1.0\nHost: a\nHost: b\n\n").0, Err(400));
        assert_eq!(request("GET / HTTP/1.0\nb\x01d\n\n").0, Err(400));
        assert_eq!(request("GET / HTTP/1.0\nIf-Range: a\nAccept: b\nAccept: c\n\n").0, Ok(()));
        assert_eq!(request("GET / HTTP/1.0\nIf-Range: a\nif-range: b\n\n").0, Err(400));
        assert_eq!(request("GET / HTTP/1.0 x\n\n").0, Err(400));
        assert_eq!(request("GET x HTTP/1.0\n\n").0, Err(400));
    }

    #[test]
    fn hosts() {
        for bad in ["", ".", "a..b", "a..", "a/b", "a:1.2", "a:123456", "x[::1]", "[::1", "[::1].", "a:1:2", "u@a", "@a", "a@", "a?b", "a#b"] {
            assert_eq!(valid_host(bad), None, "{bad}");
        }
        assert_eq!(valid_host("A.b.:"), Some("a.b".into()));
        assert_eq!(valid_host("[::1]:80"), Some("[::1]".into()));
    }

    #[test]
    fn takes_the_host_of_ssl_names() {
        assert_eq!(ssl_name("example.com"), "example.com");
        assert_eq!(ssl_name("127.0.0.1:8081"), "127.0.0.1");
        assert_eq!(ssl_name("[::1]:8081"), "::1");
        assert_eq!(ssl_name("[::1]"), "::1");
        assert_eq!(ssl_name("::1"), "");
    }

    async fn fetched(addr: &SocketAddr, socket: Option<socket2::Socket>, level: &Level, (time, bytes): (&mut [Option<u128>; 3], &mut [u64; 3]), rate: &dyn Fn(&Response) -> u64) -> Option<Response> {
        let start = Instant::now();
        let s = connect(&(*addr).into(), socket, level).await.ok()?;
        time[0] = Some(start.elapsed().as_millis());
        fetch(Conn::new(Stream::Tcp(s), start), start, (b"GET / HTTP/1.0\r\n\r\n", None), level, None, (time, bytes), rate, None, 0, (false, false, true)).await.ok().map(|(resp, _)| resp)
    }

    #[test]
    fn fetches_from_a_server() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 201 Created\r\nServer: x\r\nContent-Type: a/b\r\nX-A: 1\r\nX-Accel-Charset: 2\r\n\r\nbody").unwrap();
        });
        let level = Level { proxy_pass_header: vec!["server".into()], proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        let (mut time, mut bytes) = ([None; 3], [0; 3]);
        let resp = block_on(async {
            let mut resp = fetched(&addr, None, &level, (&mut time, &mut bytes), &|_| 0).await.unwrap();
            resp.upstream_bytes = Some(vec![bytes]);
            finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
            resp
        });
        assert!(time[0].is_some() && time[1].is_some());
        assert_eq!(resp.upstream_bytes.unwrap(), [[4, 86, 18]]);
        assert_eq!((resp.status, resp.ctype.as_deref(), resp.body.as_slice()), (201, Some("a/b"), &b"body"[..]));
        assert_eq!(resp.headers.iter().map(|h| h.0.as_str()).collect::<Vec<_>>(), ["Server", "X-A"]);
        assert_eq!(resp.upstream.iter().map(|h| h.0).collect::<Vec<_>>(), ["Server", "Content-Type", "X-A", "X-Accel-Charset"]);
        let mut sent = Response { headers: resp.headers.clone(), ctype: resp.ctype.clone(), ..Response::default() };
        location_headers(&request("GET / HTTP/1.1\n\n").1, &level, &mut sent);
        assert_eq!((sent.headers, sent.ctype.as_deref()), (vec![("Server".into(), "x".into()), ("X-A".into(), "1".into())], Some("a/b")));
        let passing = Level { proxy_hide_header: vec!["x-a".into(), "content-type".into()], ..level };
        let mut sent = Response { headers: resp.headers, ctype: resp.ctype, ..Response::default() };
        location_headers(&request("GET / HTTP/1.1\n\n").1, &passing, &mut sent);
        assert_eq!((sent.headers, sent.ctype), (vec![("Server".into(), "x".into())], None));
    }

    #[test]
    fn upstream_times_in_one_poll_are_equal_after_a_busy_wait() {
        let _busy = serving_on();
        let level = Level { proxy_buffer_size: 4096, proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (time, took, fetched) = crate::clock::block_on(&runtime, async move {
            crate::clock::spawn_local(async move {
                let (ours, mut theirs) = tokio::io::duplex(65536);
                tokio::io::AsyncWriteExt::write_all(&mut theirs, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                let (start, real) = (crate::clock::tick_instant(), Instant::now());
                while real.elapsed() < Duration::from_millis(30) { std::hint::spin_loop() }
                let (mut time, mut bytes) = ([None; 3], [0; 3]);
                time[0] = Some(crate::clock::since(start).as_millis());
                let fetched = fetch(Conn::new(Stream::Pipe(ours.into()), start), start, (b"GET / HTTP/1.0\r\n\r\n", None), &level, None, (&mut time, &mut bytes), &|_| 0, None, 0, (false, false, true)).await.is_ok();
                time[2] = Some(crate::clock::since(start).as_millis());
                (time, real.elapsed(), fetched)
            }).await.unwrap()
        });
        assert!(fetched && took >= Duration::from_millis(30));
        assert_eq!(time, [Some(0); 3]);
    }

    #[test]
    fn a_kept_timer_of_a_connection_does_not_shorten_proxy_read_timeout() {
        let _busy = serving_on();
        let level = Level { proxy_buffer_size: 4096, proxy_read_timeout: Duration::from_millis(60), ..Level::default() };
        block_on(async {
            for armed in [0, 20] {
                let (ours, _theirs) = tokio::io::duplex(65536);
                let start = Instant::now();
                let mut conn = Conn::new(Stream::Pipe(ours.into()), start);
                let by = || Some(start + Duration::from_millis(armed));
                {
                    let mut waits = std::pin::pin!(crate::stream::reset_until(&mut conn.timer, by, std::future::pending::<()>()));
                    if armed == 0 { assert!(waits.as_mut().await.is_none()) } else { assert!(crate::stream::at_once(waits.as_mut()).await.is_none()) }
                }
                let asked = Instant::now();
                let fetched = fetch(conn, start, (b"GET / HTTP/1.0\r\n\r\n", None), &level, None, (&mut [None; 3], &mut [0; 3]), &|_| 0, None, 0, (false, false, true)).await;
                assert!(matches!(fetched, Err(NoAnswer::TimedOut(READING_HEAD))) && asked.elapsed() >= Duration::from_millis(60));
            }
        });
    }

    #[test]
    fn intercepts_errors_of_proxied_servers() {
        let _busy = serving_on();
        let (addr, _told) = listening(|_, mut s, _: &Arc<Mutex<()>>| {
            let _ = s.read(&mut [0u8; 1024]).unwrap();
            s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: a\r\nX-A: 1\r\nWWW-Authenticate: b\r\n\r\nupstream").unwrap();
        });
        let text = format!("http {{ server {{ error_page 401 /e; location /on {{ proxy_pass http://{addr}; proxy_intercept_errors on; }} \
                            location /off {{ proxy_pass http://{addr}; }} location /e {{ return 200 e; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| exchanged(s, target);
        let on = answer("/on");
        assert!(on.starts_with("HTTP/1.1 401 ") && on.ends_with("\r\n\r\ne"), "{on}");
        assert!(on.contains("WWW-Authenticate: a\r\nWWW-Authenticate: b\r\n") && !on.contains("X-A"), "{on}");
        let off = answer("/off");
        assert!(off.starts_with("HTTP/1.1 401 ") && off.contains("X-A: 1") && off.ends_with("upstream"), "{off}");
    }

    #[test]
    fn fastcgi_answers() {
        let (addr, told) = listening(|_, mut s, got: &Arc<Mutex<Vec<u8>>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let n = s.read(&mut chunk).unwrap();
                assert!(n > 0);
                req.extend_from_slice(&chunk[..n]);
            }
            got.lock().unwrap().extend_from_slice(&req);
            let mut out = Vec::new();
            let mut record = |kind: u8, content: &[u8]| { out.extend_from_slice(&[1, kind, 0, 1, 0, content.len() as u8, 0, 0]); out.extend_from_slice(content); };
            record(7, b"oops\n");
            record(6, b"Status: 404 Not Found\r\nX-A: 1\r\nContent-Type: text/x\r\n\r\nfound");
            record(6, b" not");
            record(3, &[0; 8]);
            s.write_all(&out).unwrap();
        });
        let text = format!("http {{ server {{ error_page 404 /e; location /f {{ fastcgi_pass {addr}; fastcgi_pass_request_body off; }} location /g {{ fastcgi_pass 127.0.0.1:1; fastcgi_keep_conn on; }} \
                            location /i {{ fastcgi_pass {addr}; fastcgi_intercept_errors on; fastcgi_request_buffering off; }} location /e {{ return 200 e; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let f = exchanged(s, "/f");
        assert!(f.starts_with("HTTP/1.1 404 ") && f.contains("Content-Type: text/x\r\n") && f.contains("X-A: 1\r\n") && f.ends_with("\r\n\r\nfound not"), "{f}");
        assert!(!f.contains("Status:"), "{f}");
        assert_eq!(&told.told.lock().unwrap()[..8], &[1, 1, 0, 1, 0, 8, 0, 0]);
        assert!(exchanged(s, "/g").starts_with("HTTP/1.1 502 "));
        assert!(!s.locations[0].level.fastcgi_pass_request_body && s.locations[1].level.fastcgi_pass_request_body);
        assert!(!s.locations[0].level.fastcgi_keep_conn && s.locations[1].level.fastcgi_keep_conn);
        let i = exchanged(s, "/i");
        assert!(i.starts_with("HTTP/1.1 404 ") && i.ends_with("\r\n\r\ne"), "{i}");
        assert!(s.locations[0].level.fastcgi_request_buffering && !s.locations[2].level.fastcgi_request_buffering);
    }

    #[test]
    fn fastcgi_buffered_answers_go_through_the_buffers_of_their_directives() {
        let level = Level { fastcgi_buffer_size: 1 << 10, fastcgi_buffers: (3, 2 << 10), fastcgi_busy_buffers_size: Some(5 << 10), ..Level::default() };
        assert_eq!(fastcgi_sizes(&level, false).err(), Some(1 << 10));
        let Ok(s) = fastcgi_sizes(&level, true) else { panic!() };
        assert_eq!((s.first, s.count, s.size, s.busy), (1 << 10, 3, 2 << 10, 5 << 10));
        let Ok(s) = fastcgi_sizes(&Level { fastcgi_busy_buffers_size: None, ..level }, true) else { panic!() };
        assert_eq!(s.busy, 4 << 10);
        let text = "events { } http { server { location / { fastcgi_pass 127.0.0.1:1; fastcgi_busy_buffers_size 8k; fastcgi_ignore_client_abort on; } location /p { proxy_pass http://127.0.0.1:1; } } }";
        let c = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        assert_eq!(c.servers[0].locations.iter().map(|l| ignores_client_abort(&l.level)).collect::<Vec<_>>(), [true, false]);
    }

    #[test]
    fn fastcgi_answers_after_the_head_are_streamed_whole_through_small_buffers() {
        let body: Vec<u8> = (0..60_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let sent = body.clone();
        let (addr, _told) = listening(move |_, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, b"Content-Type: text/plain\n\n", &mut out);
            s.write_all(&out).unwrap();
            thread::sleep(Duration::from_millis(100));
            let mut out = Vec::new();
            for piece in sent.chunks(30_000) { crate::fastcgi::record(crate::fastcgi::STDOUT, piece, &mut out); }
            crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut out);
            let _ = s.write_all(&out);
        });
        let text = format!("events {{ }} http {{ server {{ location / {{ fastcgi_pass {addr}; fastcgi_buffer_size 1k; fastcgi_buffers 2 1k; fastcgi_busy_buffers_size 1k; fastcgi_max_temp_file_size 0; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let level = &s.locations[0].level;
        let resp = block_on(fastcgi(level.fastcgi.as_ref().unwrap(), level, &request("GET / HTTP/1.1\n\n").1, None));
        let rest = resp.rest.as_ref().expect("a buffered answer read on after its head");
        assert!(!resp.unbuffered && resp.body.is_empty(), "{resp:?}");
        let Ok(sizes) = rest.sizes else { panic!() };
        assert_eq!((sizes.first, sizes.count, sizes.size, sizes.busy), (1 << 10, 2, 1 << 10, 1 << 10));
        drop(resp);
        let got = exchanged_bytes(s, "/");
        let at = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(got.starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&got[..at]));
        assert!(got[at..] == body[..], "{} of {} bytes", got.len() - at, body.len());
    }

    #[test]
    fn fastcgi_records_with_an_invalid_header_end_the_answer() {
        let _busy = serving_on();
        let good = |content: &[u8]| { let mut out = Vec::new(); crate::fastcgi::record(crate::fastcgi::STDOUT, content, &mut out); out };
        let with = |at: usize, byte: u8| { let mut out = good(b"Content-Type: text/plain\n\nbad"); out[at] = byte; out };
        let (first, long) = (good(b"Content-Type: text/plain\n\npart"), [with(0, 2), vec![b'z'; 5000]].concat());
        let http = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab".to_vec();
        let zone = std::env::temp_dir().join(format!("twinx-fastcgi-invalid-{}", std::process::id()));
        let cache = "fastcgi_cache z; fastcgi_cache_key k; fastcgi_cache_valid 1m;";
        let (unbuffered, keep) = ("fastcgi_buffering off;", "fastcgi_keep_conn on;");
        let mut cases = Vec::new();
        for directives in ["", unbuffered, keep, cache] {
            for bad in [http.clone(), with(0, 2), with(1, 9), with(2, 1), with(3, 2)] { cases.push((vec![bad], directives, Some("HTTP/1.1 502 "), "")); }
        }
        for directives in ["", keep, cache] { cases.push((vec![first.clone(), long.clone()], directives, None, "")); }
        for directives in [unbuffered, keep] { cases.push((vec![[&first[..], &with(0, 2)].concat()], directives, None, "")); }
        for bad in [http, with(0, 2), with(1, 9), with(2, 1), with(3, 2)] {
            cases.push((vec![first.clone(), bad.clone()], unbuffered, Some("HTTP/1.1 200 "), "\r\n\r\npart"));
            cases.push((vec![first.clone(), bad], keep, None, ""));
        }
        for (pieces, directives, start, end) in cases {
            let sent = pieces.clone();
            let (addr, _told) = listening(move |_, mut s, _: &Arc<Mutex<()>>| {
                let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
                while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                    let k = s.read(&mut chunk).unwrap();
                    if k == 0 { return }
                    req.extend_from_slice(&chunk[..k]);
                }
                for (i, piece) in sent.iter().enumerate() {
                    if i > 0 { thread::sleep(Duration::from_millis(100)); }
                    let _ = s.write_all(piece);
                }
                let _ = s.read(&mut chunk);
            });
            let text = format!("events {{ }} http {{ fastcgi_cache_path {} keys_zone=z:1m; server {{ location / {{ fastcgi_pass {addr}; fastcgi_buffer_size 4k; fastcgi_buffers 8 4k; {directives} }} }} }}", zone.display());
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let begun = Instant::now();
            let got = String::from_utf8(exchanged_bytes(&config.servers[0], "/")).unwrap();
            assert!(begun.elapsed() < Duration::from_secs(20), "{directives} {pieces:?}");
            match start { Some(start) => assert!(got.starts_with(start) && got.ends_with(end), "{directives} {pieces:?} {got}"), None => assert_eq!(got, "", "{directives} {pieces:?}") }
        }
        let _ = std::fs::remove_dir_all(&zone);
    }

    #[test]
    fn uwsgi_answers_without_a_status_line_are_cgi_like() {
        let _busy = serving_on();
        let (addr, _told) = listening(|_, mut s, _: &Arc<Mutex<()>>| {
            let mut head = [0u8; 4];
            s.read_exact(&mut head).unwrap();
            let mut vars = vec![0; usize::from(u16::from_le_bytes([head[1], head[2]]))];
            s.read_exact(&mut vars).unwrap();
            s.write_all(b"Status: 404 Not Found\r\nX-A: 1\r\nContent-Type: text/x\r\n\r\nbody").unwrap();
        });
        let text = format!("events {{ }} http {{ server {{ location / {{ uwsgi_pass {addr}; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got = exchanged(&config.servers[0], "/");
        assert!(got.starts_with("HTTP/1.1 404 ") && got.contains("X-A: 1\r\n") && got.contains("Content-Type: text/x\r\n") && got.ends_with("\r\n\r\nbody"), "{got}");
        assert!(!got.contains("Status:"), "{got}");
    }

    #[test]
    fn fastcgi_answers_whose_connection_fails_are_cut_off_as_nginx_cuts_them() {
        let _busy = serving_on();
        let upstream = |resets: bool| listening(move |_, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, b"Content-Type: text/plain\n\n", &mut out);
            s.write_all(&out).unwrap();
            thread::sleep(Duration::from_millis(100));
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, b"partial", &mut out);
            s.write_all(&out).unwrap();
            thread::sleep(Duration::from_millis(100));
            if resets { socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO)).unwrap(); }
        });
        let ((reset, _r), (closed, _c)) = (upstream(true), upstream(false));
        for (addr, directives, cut) in [
            (reset, "", true), (reset, "fastcgi_buffering off;", true), (reset, "fastcgi_keep_conn on;", true), (reset, "fastcgi_keep_conn on; fastcgi_buffering off;", true),
            (closed, "", false), (closed, "fastcgi_buffering off;", false), (closed, "fastcgi_keep_conn on;", true), (closed, "fastcgi_keep_conn on; fastcgi_buffering off;", false),
        ] {
            let text = format!("events {{ }} http {{ server {{ location / {{ fastcgi_pass {addr}; {directives} }} }} }}");
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let s = &config.servers[0];
            let got = block_on(async {
                let (mut stream, mut out) = pair().await;
                let (_, r) = request("GET / HTTP/1.1\nHost: a\nConnection: close\n\n");
                exchange(&mut stream, s, &r, Ok(()), location(s, &r.uri), "127.0.0.1:8080".parse().unwrap(), &[]).await;
                drop(stream);
                let mut got = Vec::new();
                out.read_to_end(&mut got).await.unwrap();
                String::from_utf8(got).unwrap()
            });
            assert!(got.starts_with("HTTP/1.1 200 ") && got.contains("Transfer-Encoding: chunked\r\n"), "{directives} {got}");
            assert_eq!(!got.ends_with("\r\n0\r\n\r\n"), cut, "{addr} {directives} {got}");
            if !cut { assert!(got.ends_with("\r\n\r\n7\r\npartial\r\n0\r\n\r\n"), "{directives} {got}") }
        }
    }

    #[test]
    fn a_kept_fastcgi_connection_is_used_again_when_its_answer_ends_after_the_body() {
        let (addr, told) = listening(|_, mut s, came: &Arc<Mutex<usize>>| {
            *came.lock().unwrap() += 1;
            thread::spawn(move || loop {
                let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
                while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                    let Ok(k @ 1..) = s.read(&mut chunk) else { return };
                    req.extend_from_slice(&chunk[..k]);
                }
                for (kind, content) in [(crate::fastcgi::STDOUT, &b"Content-Length: 5\n\n"[..]), (crate::fastcgi::STDOUT, b"hello"), (crate::fastcgi::END_REQUEST, &[0; 8])] {
                    let mut out = Vec::new();
                    crate::fastcgi::record(kind, content, &mut out);
                    let _ = s.write_all(&out);
                    thread::sleep(Duration::from_millis(20));
                }
            });
        });
        let text = format!("events {{ }} http {{ upstream u {{ server {addr}; keepalive 4; }} server {{ fastcgi_keep_conn on; location / {{ fastcgi_pass u; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        block_on(async {
            for _ in 0..3 {
                let (mut stream, mut out) = pair().await;
                let (_, r) = request("GET / HTTP/1.1\nHost: a\nConnection: close\n\n");
                exchange(&mut stream, s, &r, Ok(()), location(s, &r.uri), "127.0.0.1:8080".parse().unwrap(), &[]).await;
                drop(stream);
                let mut got = Vec::new();
                out.read_to_end(&mut got).await.unwrap();
                assert!(got.ends_with(b"\r\n\r\nhello"), "{}", String::from_utf8_lossy(&got));
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        });
        assert_eq!(*told.lock().unwrap(), 1);
    }

    #[test]
    fn fastcgi_bodies_end_at_their_content_length() {
        let (addr, _told) = listening(|i, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, format!("Content-Type: text/html\nContent-Length: {}\n\nabc", if i == 0 { 2 } else { 9 }).as_bytes(), &mut out);
            crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut out);
            s.write_all(&out).unwrap();
        });
        let text = format!("http {{ server {{ location /p {{ fastcgi_pass {addr}; }} location /x {{ fastcgi_pass {addr}; add_after_body /after; }} \
            location /u {{ fastcgi_pass {addr}; fastcgi_buffering off; add_after_body /after; }} location /after {{ return 200 :after; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let extra = exchanged(s, "/p");
        assert!(extra.contains("Content-Length: 2\r\n") && extra.ends_with("\r\n\r\nab"), "{extra}");
        for uri in ["/x", "/u"] {
            let short = exchanged(s, uri);
            assert!(short.contains("abc") && !short.contains(":after"), "{uri} {short}");
        }
    }

    #[test]
    fn fastcgi_buffer_size_limits_the_header_and_limit_rate_paces_the_answer() {
        let (addr, _told) = listening(|_, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, format!("Content-Type: text/plain\nX-Big: {}\n\n", "h".repeat(2000)).as_bytes(), &mut out);
            crate::fastcgi::record(crate::fastcgi::STDOUT, &[b'x'; 10000], &mut out);
            crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut out);
            s.write_all(&out).unwrap();
        });
        let dir = std::env::temp_dir().join(format!("twinx-fastcgi-hold-{}", std::process::id()));
        let text = format!("http {{ server {{ location /small {{ fastcgi_pass {addr}; fastcgi_buffer_size 1k; }} location /fits {{ fastcgi_pass {addr}; }} \
            location /slow {{ fastcgi_pass {addr}; fastcgi_limit_rate 8k; }} location /held {{ fastcgi_pass {addr}; fastcgi_buffers 2 4k; fastcgi_busy_buffers_size 4k; fastcgi_temp_path {}; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        assert!(exchanged(s, "/small").starts_with("HTTP/1.1 502 "));
        let fits = exchanged(s, "/fits");
        assert!(fits.starts_with("HTTP/1.1 200 ") && fits.ends_with(&"x".repeat(10000)), "{fits}");
        let start = Instant::now();
        assert!(exchanged(s, "/slow").ends_with(&"x".repeat(10000)));
        assert!(start.elapsed() >= Duration::from_millis(900), "{:?}", start.elapsed());
        assert!(exchanged(s, "/held").ends_with(&"x".repeat(10000)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fastcgi_heads_are_read_from_the_part_of_a_record_that_has_come() {
        let _busy = serving_on();
        let zone = std::env::temp_dir().join(format!("twinx-fastcgi-part-{}", std::process::id()));
        let long = format!("Content-Type: text/plain\nX-Big: {}\n\n", "h".repeat(5000));
        let body = "b".repeat(6000);
        let short = format!("Content-Type: text/plain\n\n{body}");
        let exact = format!("Content-Type: text/plain\n\n{}", "b".repeat(4089 - 26));
        for (pieces, good) in [(vec![short.as_str()], true), (vec!["Content-", &short[8..]], true), (vec![exact.as_str()], true), (vec![long.as_str()], false), (vec![&long[..3000], &long[3000..]], false)] {
            let mut sent = Vec::new();
            for piece in &pieces { crate::fastcgi::record(crate::fastcgi::STDOUT, piece.as_bytes(), &mut sent); }
            crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut sent);
            for directives in ["", "fastcgi_buffering off;", "fastcgi_keep_conn on;", "fastcgi_cache z; fastcgi_cache_key k; fastcgi_cache_valid 1m;"] {
                let sent = sent.clone();
                let (addr, _told) = listening(move |_, mut s, _: &Arc<Mutex<()>>| {
                    let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
                    while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                        let k = s.read(&mut chunk).unwrap();
                        if k == 0 { return }
                        req.extend_from_slice(&chunk[..k]);
                    }
                    let _ = s.write_all(&sent);
                });
                let text = format!("events {{ }} http {{ fastcgi_cache_path {} keys_zone=z:1m; server {{ location / {{ fastcgi_pass {addr}; fastcgi_buffer_size 4k; fastcgi_buffers 8 4k; {directives} }} }} }}", zone.display());
                let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
                let got = String::from_utf8(exchanged_bytes(&config.servers[0], "/")).unwrap();
                let about = format!("{directives} {} {got}", pieces.len());
                if !good { assert!(got.starts_with("HTTP/1.1 502 "), "{about}"); continue }
                let all = pieces.concat();
                assert!(got.starts_with("HTTP/1.1 200 ") && got.split_once("\r\n\r\n").map(|g| g.1) == all.split_once("\n\n").map(|a| a.1), "{about}");
                let _ = std::fs::remove_dir_all(&zone);
            }
        }
        let _ = std::fs::remove_dir_all(&zone);
    }

    #[test]
    fn fastcgi_answers_cut_inside_a_record_on_a_kept_connection_are_not_stored() {
        let _busy = serving_on();
        let zone = std::env::temp_dir().join(format!("twinx-fastcgi-torn-{}", std::process::id()));
        let (addr, told) = listening(|_, mut s, asked: &Arc<Mutex<usize>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            *asked.lock().unwrap() += 1;
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, b"Content-Type: text/plain\n\npartial", &mut out);
            let _ = s.write_all(&out[..35]);
        });
        let text = format!("events {{ }} http {{ fastcgi_cache_path {} keys_zone=z:1m; server {{ location / {{ fastcgi_pass {addr}; fastcgi_keep_conn on; fastcgi_cache z; fastcgi_cache_key k; fastcgi_cache_valid 1m; }} }} }}", zone.display());
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        for asked in [1, 2] {
            exchanged_bytes(&config.servers[0], "/");
            assert_eq!(*told.told.lock().unwrap(), asked);
        }
        let _ = std::fs::remove_dir_all(&zone);
    }

    #[test]
    fn invalid_cgi_heads_answer_502_with_the_words_of_nginx() {
        const HEADS: [(&str, &str, &str); 6] = [
            ("PHP Warning something\r\n", "502", "upstream sent invalid header: \"PHP\\x20...\""),
            ("nocolon\r\n", "502", "upstream sent invalid header: \"nocolon\\x0d...\""),
            ("Status: abc\r\n", "502", "upstream sent invalid status \"abc\""),
            ("Status: 404 Not Found\r\n", "404", ""),
            ("Status: abc\r\nLocation: /x\r\n", "502", "upstream sent invalid status \"abc\""),
            ("Status: 40\r\n", "502", "upstream sent invalid status \"40\""),
        ];
        let page = |i: usize| format!("{}Content-Type: text/plain\r\n\r\nthe page", HEADS[i % HEADS.len()].0);
        let (fastcgi, _f) = listening(move |i, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let n = s.read(&mut chunk).unwrap();
                if n == 0 { return }
                req.extend_from_slice(&chunk[..n]);
            }
            let mut out = Vec::new();
            crate::fastcgi::record(crate::fastcgi::STDOUT, page(i).as_bytes(), &mut out);
            crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut out);
            s.write_all(&out).unwrap();
        });
        let (uwsgi, _u) = listening(move |i, mut s, _: &Arc<Mutex<()>>| {
            let mut head = [0u8; 4];
            s.read_exact(&mut head).unwrap();
            s.read_exact(&mut vec![0; usize::from(u16::from_le_bytes([head[1], head[2]]))]).unwrap();
            s.write_all(page(i).as_bytes()).unwrap();
        });
        let log = std::env::temp_dir().join(format!("twinx-invalid-cgi-heads-{}", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let text = format!("events {{ }} http {{ error_log {}; server {{ location /f {{ fastcgi_pass {fastcgi}; }} location /u {{ uwsgi_pass {uwsgi}; }} }} }}", log.display());
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        for target in ["/f", "/u"] {
            for (head, status, why) in HEADS {
                let before = std::fs::read_to_string(&log).unwrap_or_default().len();
                let got = exchanged(&config.servers[0], target);
                assert!(got.starts_with(&format!("HTTP/1.1 {status} ")) && got.contains("the page") == why.is_empty(), "{target} {head:?}: {got}");
                let logged = std::fs::read_to_string(&log).unwrap_or_default().split_off(before);
                assert_eq!(logged.lines().count(), usize::from(!why.is_empty()), "{target} {head:?}: {logged}");
                assert!(why.is_empty() || logged.contains(&format!("{why} while reading response header from upstream")), "{target} {head:?}: {logged}");
            }
        }
        let _ = std::fs::remove_file(&log);
    }

    #[test]
    fn fastcgi_next_upstream_moves_on_as_told() {
        let answering = |stdout: &'static [u8]| listening(move |_, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let n = s.read(&mut chunk).unwrap();
                if n == 0 { return }
                req.extend_from_slice(&chunk[..n]);
            }
            let mut out = vec![1, 6, 0, 1, 0, stdout.len() as u8, 0, 0];
            out.extend_from_slice(stdout);
            out.extend_from_slice(&[1, 6, 0, 1, 0, 0, 0, 0, 1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            s.write_all(&out).unwrap();
        });
        let ((bad, _b), (failing, _f), (good, _g)) = (answering(b"BAD"), answering(b"Status: 500 Oops\r\n\r\nfailed"), answering(b"Good: header\r\n\r\nok"));
        let text = format!("http {{ upstream b {{ server {bad}; server {good}; }} upstream f {{ server {failing}; server {good}; }} upstream l {{ server {good}; server {failing}; }} upstream c {{ server {bad}; server {good}; }} server {{ \
                            location /b {{ fastcgi_pass b; fastcgi_next_upstream invalid_header; }} location /c {{ fastcgi_pass c; fastcgi_next_upstream error; }} \
                            location /f {{ fastcgi_pass f; fastcgi_next_upstream http_500; }} location /l {{ fastcgi_pass l; fastcgi_next_upstream http_500; }} location /o {{ fastcgi_pass {failing}; fastcgi_next_upstream off; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        for (target, want) in [("/b", "Good: header"), ("/f", "Good: header"), ("/f", "Good: header"), ("/o", "HTTP/1.1 500 ")] {
            let got = exchanged(s, target);
            assert!(got.contains(want), "{target}: {got}");
        }
        let c = [exchanged(s, "/c"), exchanged(s, "/c")];
        assert!(c.iter().any(|c| c.starts_with("HTTP/1.1 502 ")), "{c:?}");
        let l = [exchanged(s, "/l"), exchanged(s, "/l")];
        assert!(l.iter().all(|l| l.contains("Good: header")), "{l:?}");
        assert!(s.locations[4].level.fastcgi_next_upstream.is_empty() && s.locations[0].level.fastcgi_next_upstream == ["invalid_header"]);
        let refused = crate::conf::build(&crate::config::parse("events { } http { server { location / { fastcgi_next_upstream http_502; } } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir());
        assert!(refused.is_err_and(|e| e.contains("invalid value \"http_502\"")));
    }

    #[test]
    fn fastcgi_params_variables_and_caught_stderr() {
        let (addr, told) = listening(|_, mut s, got: &Arc<Mutex<Vec<Vec<u8>>>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let n = s.read(&mut chunk).unwrap();
                if n == 0 { return }
                req.extend_from_slice(&chunk[..n]);
            }
            got.lock().unwrap().push(req);
            let mut out = Vec::new();
            let mut record = |kind: u8, content: &[u8]| { out.extend_from_slice(&[1, kind, 0, 1, 0, content.len() as u8, 0, 0]); out.extend_from_slice(content); };
            record(7, b"a sample line");
            record(6, b"Content-Type: text/x\r\n\r\nbody");
            record(3, &[0; 8]);
            s.write_all(&out).unwrap();
        });
        let text = format!("http {{ upstream u {{ server {addr}; }} fastcgi_param OUTER 1; server {{ fastcgi_catch_stderr nothing; \
            location /p {{ fastcgi_param HTTP_X_A forced; fastcgi_param EMPTY $arg_none if_not_empty; fastcgi_param KEPT $arg_none; fastcgi_param URI $request_uri; fastcgi_pass {addr}; }} \
            location /c {{ fastcgi_catch_stderr sample; fastcgi_pass {addr}; }} location /o {{ fastcgi_pass {addr}; }} location /v {{ fastcgi_pass $arg_b; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let got = block_on(async {
            let (mut stream, mut out) = pair().await;
            let (_, r) = request("GET /p?x HTTP/1.0\nX-A: sent\nX-B: b\n\n");
            exchange(&mut stream, s, &r, Ok(()), location(s, &r.uri), "127.0.0.1:8080".parse().unwrap(), &[]).await;
            drop(stream);
            let mut got = Vec::new();
            out.read_to_end(&mut got).await.unwrap();
            String::from_utf8(got).unwrap()
        });
        assert!(got.starts_with("HTTP/1.1 200 ") && got.ends_with("body"), "{got}");
        let sent = told.told.lock().unwrap()[0].clone();
        let (_, content, _) = crate::fastcgi::whole(&sent[16..]).unwrap();
        assert_eq!(&sent[16..][content], b"\x08\x06HTTP_X_Aforced\x04\x00KEPT\x03\x04URI/p?x\x09\x09HTTP_HOSTlocalhost\x08\x01HTTP_X_Bb");
        assert!(exchanged(s, "/o").starts_with("HTTP/1.1 200 "));
        assert!(told.told.lock().unwrap()[1].windows(7).any(|w| w == b"\x05\x01OUTER"[..7].as_ref()));
        assert!(exchanged(s, "/c").starts_with("HTTP/1.1 502 "));
        assert!(exchanged(s, &format!("/v?b={addr}")).starts_with("HTTP/1.1 200 "));
        assert!(exchanged(s, "/v?b=u").starts_with("HTTP/1.1 200 "));
        assert!(exchanged(s, "/v").starts_with("HTTP/1.1 500 "));
        assert_eq!(s.level.fastcgi_catch_stderr, ["nothing"]);
        assert_eq!(s.locations[1].level.fastcgi_catch_stderr, ["sample"]);
        assert_eq!(s.locations[2].level.fastcgi_param.len(), 1);
        let refused = crate::conf::build(&crate::config::parse("events { } http { server { fastcgi_param A b if_empty; } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir());
        assert_eq!(refused.err().as_deref(), Some("invalid parameter \"if_empty\" in t:1"));
    }

    #[test]
    fn fastcgi_read_timeout_passes_to_the_next_server() {
        let (silent, _held) = listening(|_, s, kept: &Arc<Mutex<Vec<TcpStream>>>| kept.lock().unwrap().push(s));
        let (answering, _answering) = listening(|_, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let n = s.read(&mut chunk).unwrap();
                if n == 0 { return }
                req.extend_from_slice(&chunk[..n]);
            }
            s.write_all(&[1, 6, 0, 1, 0, 4, 0, 0, b'\n', b'o', b'k', b'\n', 1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let text = format!("http {{ upstream u {{ server {silent}; server {answering} backup; }} upstream all {{ server {silent}; }} server {{ fastcgi_read_timeout 200ms; \
            location /u {{ fastcgi_pass u; }} location /all {{ fastcgi_pass all; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        assert_eq!(s.level.fastcgi_read_timeout, Duration::from_millis(200));
        let u = exchanged(s, "/u");
        assert!(u.starts_with("HTTP/1.1 200 ") && u.ends_with("ok\n"), "{u}");
        assert!(exchanged(s, "/all").starts_with("HTTP/1.1 504 "));
    }

    #[test]
    fn fastcgi_cache_keeps_valid_answers() {
        let (addr, told) = listening(|i, mut s, n: &Arc<Mutex<usize>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            *n.lock().unwrap() += 1;
            let body = format!("Location: /r\nContent-Type: text/x\n\n{i}\n");
            let mut out = vec![1, 6, 0, 1, 0, body.len() as u8, 0, 0];
            out.extend_from_slice(body.as_bytes());
            out.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            s.write_all(&out).unwrap();
        });
        let dir = std::env::temp_dir().join(format!("twinx-fastcgi-cache-{}", std::process::id()));
        let text = format!("http {{ fastcgi_cache_path {} keys_zone=F:1m; proxy_cache_path {}-p keys_zone=P:1m; server {{ fastcgi_cache_key $uri; \
            location /c {{ fastcgi_cache F; fastcgi_cache_valid 302 1m; fastcgi_pass {addr}; }} location /n {{ fastcgi_cache F; fastcgi_cache_valid 200 1m; fastcgi_pass {addr}; }} \
            location /v {{ fastcgi_cache $arg_z; fastcgi_cache_valid 1m; fastcgi_pass {addr}; }} location /o {{ fastcgi_cache off; fastcgi_pass {addr}; }} }} }}", dir.display(), dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        crate::spool::make_dirs(&config.temp_paths, None).unwrap();
        let s = &config.servers[0];
        let first = exchanged(s, "/c");
        assert!(first.starts_with("HTTP/1.1 302 ") && first.ends_with("\r\n\r\n0\n"), "{first}");
        let cached = exchanged(s, "/c");
        assert!(cached.starts_with("HTTP/1.1 302 ") && cached.contains("Location: ") && cached.ends_with("\r\n\r\n0\n"), "{cached}");
        assert_eq!(*told.told.lock().unwrap(), 1);
        exchanged(s, "/n");
        exchanged(s, "/n");
        assert_eq!(*told.told.lock().unwrap(), 3);
        exchanged(s, "/v?z=F");
        exchanged(s, "/v?z=F");
        assert_eq!(*told.told.lock().unwrap(), 4);
        let other = exchanged(s, "/v?z=P");
        assert!(other.starts_with("HTTP/1.1 500 "), "{other}");
        assert_eq!(*told.told.lock().unwrap(), 4);
        assert!(s.locations[3].level.fastcgi_cache.is_none());
        assert_eq!(s.locations[1].level.fastcgi_cache_valid, [(Some(200), Duration::from_secs(60))]);
        let unknown = crate::conf::build(&crate::config::parse("events { } http { server { fastcgi_cache X; } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir());
        assert_eq!(unknown.err().as_deref(), Some("\"fastcgi_cache\" zone \"X\" is unknown in t:1"));
        let _ = std::fs::remove_dir_all(format!("{}-p", dir.display()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sends_within_the_timeout_between_writes() {
        block_on(async {
            let (mut to, mut other) = pair().await;
            let data = vec![b'x'; 64 << 20];
            let err = send_within(&mut to, &data, Duration::from_millis(100), &Cell::new(0)).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            let (mut to, _) = pair().await;
            send_within(&mut to, b"short", Duration::from_millis(100), &Cell::new(0)).await.unwrap();
            let mut got = [0u8; 1];
            other.read_exact(&mut got).await.unwrap();
        });
    }

    #[test]
    fn fastcgi_tries_as_many_servers_as_allowed_and_names_them() {
        let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (a, b) = (free(), free());
        let text = format!("http {{ upstream u {{ server {a}; server {b}; }} upstream v {{ server {a}; server {b}; }} server {{ add_header X-Addr $upstream_addr always; \
            location /one {{ fastcgi_pass u; fastcgi_next_upstream_tries 1; }} location /all {{ fastcgi_pass v; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let one = exchanged(s, "/one");
        assert!(one.starts_with("HTTP/1.1 502 ") && one.contains(&format!("X-Addr: {a}\r\n")), "{one}");
        let all = exchanged(s, "/all");
        assert!(all.starts_with("HTTP/1.1 502 ") && all.contains(&format!("X-Addr: {a}, {b}\r\n")), "{all}");
    }

    #[test]
    fn fastcgi_cache_answers_with_a_stale_entry_on_listed_failures() {
        let (addr, _told) = listening(|i, mut s, _: &Arc<Mutex<usize>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            if i % 3 == 2 { return }
            let body = if i % 3 == 0 { format!("X-Accel-Expires: @1\nContent-Type: text/x\n\n{i}\n") } else { format!("Status: 500\nContent-Type: text/x\n\n{i}\n") };
            let mut out = vec![1, 6, 0, 1, 0, body.len() as u8, 0, 0];
            out.extend_from_slice(body.as_bytes());
            out.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            s.write_all(&out).unwrap();
        });
        let dir = std::env::temp_dir().join(format!("twinx-fastcgi-cache-stale-{}", std::process::id()));
        let text = format!("http {{ fastcgi_cache_path {} keys_zone=F:1m; server {{ fastcgi_cache_key $uri; fastcgi_cache F; fastcgi_cache_valid 1m; \
            location /s {{ fastcgi_cache_use_stale http_500 error; fastcgi_pass {addr}; }} location /p {{ fastcgi_pass {addr}; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        crate::spool::make_dirs(&config.temp_paths, None).unwrap();
        let s = &config.servers[0];
        assert!(exchanged(s, "/s").ends_with("\r\n\r\n0\n"));
        let stale = exchanged(s, "/s");
        assert!(stale.starts_with("HTTP/1.1 200 ") && stale.ends_with("\r\n\r\n0\n"), "{stale}");
        let closed = exchanged(s, "/s");
        assert!(closed.starts_with("HTTP/1.1 200 ") && closed.ends_with("\r\n\r\n0\n"), "{closed}");
        assert!(exchanged(s, "/p").ends_with("\r\n\r\n3\n"));
        assert!(exchanged(s, "/p").starts_with("HTTP/1.1 500 "));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fastcgi_cache_bypasses_skips_and_waits_for_uses() {
        let (addr, told) = listening(|i, mut s, n: &Arc<Mutex<usize>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(&[1, 5, 0, 1, 0, 0, 0, 0]) {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            *n.lock().unwrap() += 1;
            let body = format!("Content-Type: text/x\n\n{i}\n");
            let mut out = vec![1, 6, 0, 1, 0, body.len() as u8, 0, 0];
            out.extend_from_slice(body.as_bytes());
            out.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            s.write_all(&out).unwrap();
        });
        let dir = std::env::temp_dir().join(format!("twinx-fastcgi-cache-uses-{}", std::process::id()));
        let text = format!("http {{ fastcgi_cache_path {} keys_zone=F:1m; server {{ fastcgi_cache_key $uri; fastcgi_cache F; fastcgi_cache_valid 1m; \
            location /m {{ fastcgi_cache_min_uses 2; fastcgi_cache_bypass $arg_b; fastcgi_no_cache $arg_n; fastcgi_pass {addr}; }} location /b {{ fastcgi_cache_bypass $arg_b; fastcgi_pass {addr}; }} \
            location /n {{ fastcgi_no_cache $arg_n; fastcgi_pass {addr}; }} location /u {{ fastcgi_no_cache $upstream_http_content_type; fastcgi_pass {addr}; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        crate::spool::make_dirs(&config.temp_paths, None).unwrap();
        let s = &config.servers[0];
        let count = || *told.told.lock().unwrap();
        exchanged(s, "/m");
        exchanged(s, "/m");
        exchanged(s, "/m");
        assert_eq!(count(), 2);
        exchanged(s, "/b");
        exchanged(s, "/b?b=1");
        let stored = exchanged(s, "/b");
        assert_eq!(count(), 4);
        assert!(stored.ends_with("\r\n\r\n3\n"), "{stored}");
        exchanged(s, "/n?n=1");
        exchanged(s, "/n");
        exchanged(s, "/n");
        assert_eq!(count(), 6);
        exchanged(s, "/u");
        exchanged(s, "/u");
        assert_eq!(count(), 8);
        exchanged(s, "/m2?b=1&n=1");
        exchanged(s, "/m2");
        exchanged(s, "/m2");
        exchanged(s, "/m2");
        assert_eq!(count(), 11);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn proxied_answers_bypassed_and_not_stored_leave_the_zone_alone() {
        let (addr, told) = listening(|i, mut s, n: &Arc<Mutex<usize>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.ends_with(b"\r\n\r\n") {
                let k = s.read(&mut chunk).unwrap();
                if k == 0 { return }
                req.extend_from_slice(&chunk[..k]);
            }
            *n.lock().unwrap() += 1;
            let more = if req.starts_with(b"GET /c") { "Set-Cookie: a=1; path=/x\r\n" } else if req.starts_with(b"GET /v") { "Vary: X-A\r\n" } else if req.starts_with(b"GET /u?x") { "X-No: 1\r\n" } else { "" };
            s.write_all(format!("HTTP/1.0 200 OK\r\n{more}\r\n{i}\n").as_bytes()).unwrap();
        });
        let dir = log_path("proxy-bypass");
        let text = format!("events {{ }} http {{ proxy_cache_path {} keys_zone=B:1m; server {{ proxy_cache B; proxy_cache_key $uri; proxy_cache_valid 1m; \
            proxy_cache_bypass $arg_b; proxy_no_cache $arg_n $arg_m; add_header X-S $upstream_cache_status; \
            location / {{ proxy_pass http://{addr}; }} location /m {{ proxy_cache_min_uses 2; proxy_pass http://{addr}; }} \
            location /u {{ proxy_no_cache $upstream_http_x_no; proxy_pass http://{addr}; }} \
            location /c {{ proxy_no_cache $1; proxy_cookie_path ~^/(x)$ /y; proxy_pass http://{addr}; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        crate::spool::make_dirs(&config.temp_paths, None).unwrap();
        let s = &config.servers[0];
        for (target, status, body) in [
            ("/a", "MISS", 0), ("/a?b=1&n=1", "BYPASS", 1), ("/a?b=1&n=0&m=1", "BYPASS", 2), ("/a", "HIT", 0),
            ("/a?b=1&n=0", "BYPASS", 3), ("/a", "HIT", 3), ("/a?b=0", "HIT", 3),
            ("/v", "MISS", 4), ("/v?b=1", "BYPASS", 5), ("/v", "HIT", 5),
            ("/m?b=1&n=1", "BYPASS", 6), ("/m", "MISS", 7), ("/m?b=1", "BYPASS", 8), ("/m", "HIT", 8),
            ("/c", "MISS", 9), ("/c", "MISS", 10), ("/u?x", "MISS", 11), ("/u", "MISS", 12), ("/u?x", "HIT", 12),
        ] {
            let got = exchanged(s, target);
            assert!(got.contains(&format!("\r\nX-S: {status}\r\n")) && got.ends_with(&format!("\r\n\r\n{body}\n")), "{target} {got}");
        }
        assert_eq!(*told.told.lock().unwrap(), 13);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn answers_certificate_errors() {
        let ssl = |verify: &str| Some(crate::tls::Session { verify: verify.to_string(), ..Default::default() });
        assert_eq!(cert_error(1, ssl("FAILED:certificate revoked").as_ref()), Err(495));
        assert_eq!(cert_error(3, ssl("FAILED:self-signed certificate").as_ref()), Ok(()));
        assert_eq!(cert_error(3, ssl("FAILED:certificate has expired").as_ref()), Err(495));
        assert_eq!(cert_error(1, ssl("NONE").as_ref()), Err(496));
        assert_eq!(cert_error(2, ssl("NONE").as_ref()), Ok(()));
        assert_eq!(cert_error(0, ssl("FAILED:certificate revoked").as_ref()), Ok(()));
        assert_eq!(cert_error(1, None), Ok(()));
        assert_eq!(special(495).status, 495);
        assert!(String::from_utf8(special(495).body).unwrap().starts_with("<html>\r\n<head><title>400 The SSL certificate error</title>"));
        assert!(String::from_utf8(special(496).body).unwrap().contains("<center>No required SSL certificate was sent</center>"));
    }

    #[test]
    fn speaks_http2_where_the_address_or_the_server_says_so() {
        let text = "events {} http { server { listen 127.0.0.1:8080; server_name one; } server { listen 127.0.0.1:8080 http2; server_name two; } server { listen 127.0.0.1:8081; server_name three; } server { listen 127.0.0.1:8081; server_name four; http2 on; } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let on = |addr: &str, name: &str| http2(&config, addr.parse().unwrap(), server(&config, addr.parse().unwrap(), Some(name), &Default::default()).0);
        assert!(on("127.0.0.1:8080", "one") && on("127.0.0.1:8080", "two"));
        assert!(!on("127.0.0.1:8081", "three") && on("127.0.0.1:8081", "four"));
    }

    #[test]
    fn finds_misdirected_requests() {
        let text = "events {} http { server { listen 127.0.0.1:8080; server_name a; } server { listen 127.0.0.1:8080; server_name b; } server { listen 127.0.0.1:8081; server_name a; } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let ssl = |name: &str| Some(crate::tls::Session { server_name: name.to_string(), ..Default::default() });
        let on = |addr: &str, ssl: Option<crate::tls::Session>, host, verify| misdirected(&config, addr.parse().unwrap(), ssl.as_ref(), host, verify);
        let (two, one) = ("127.0.0.1:8080", "127.0.0.1:8081");
        assert!(on(two, ssl("a"), Some("b"), 2));
        assert!(!on(two, ssl("A"), Some("a"), 2));
        assert!(!on(two, ssl("a"), Some("b"), 0));
        assert!(!on(two, ssl(""), Some("b"), 1));
        assert!(!on(two, None, Some("b"), 1));
        assert!(on(two, ssl("a"), None, 1) && on(two, ssl("B."), None, 1));
        assert!(!on(two, ssl("a"), None, 0) && !on(two, ssl("c"), None, 1) && !on(two, ssl(""), None, 1) && !on(two, None, None, 1));
        assert!(!on(one, ssl("a"), None, 1));
        assert!(String::from_utf8(special(421).body).unwrap().contains("<title>421 Misdirected Request</title>"));
    }

    #[test]
    fn server_tokens() {
        let text = "http { server { location /a { return 404; } location /b { server_tokens off; return 404; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| exchanged(s, target);
        let a = get("/a");
        assert!(a.contains(&format!("Server: {NAME}\r\n")) && a.contains(&format!("<center>{NAME}</center>")), "{a}");
        let b = get("/b");
        assert!(b.contains("Server: twinx\r\n") && b.contains("<center>twinx</center>"), "{b}");
        let refused = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", "http { server_tokens x; }"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err();
        assert_eq!(refused, "invalid value \"x\" in t:1");
    }

    #[test]
    fn error_pages_keep_the_status_and_location() {
        let text = "http { server { location /a { error_page 405 /n; return 405; } location /b { error_page 302 /t; return 302 x; } \
                    location /c { error_page 302 /r; return 302 x; } location /d { error_page 405 = /n; return 405; } \
                    location /n { return 204; } location /t { return 200 t; } location /r { return 302 y; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| exchanged(s, target);
        assert!(get("/a").starts_with("HTTP/1.1 405 "));
        assert!(get("/d").starts_with("HTTP/1.1 204 "));
        let b = get("/b");
        assert!(b.starts_with("HTTP/1.1 302 ") && b.contains("Location: x\r\n") && b.ends_with("\r\n\r\nt"), "{b}");
        let c = get("/c");
        assert!(c.contains("Location: y\r\n") && !c.contains("Location: x"), "{c}");
    }

    #[test]
    fn error_pages_are_followed_again_only_when_recursive() {
        let text = "http { server { location /r/ { recursive_error_pages on; error_page 404 /r/2; location = /r/2 { error_page 404 = /f; return 404; } } \
                    location /n/ { error_page 404 /n/2; location = /n/2 { error_page 404 = /f; return 404; } } location = /f { return 200 f; } \
                    location /loop/ { recursive_error_pages on; error_page 404 /loop/x; return 404; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let r = exchanged(s, "/r/x");
        assert!(r.starts_with("HTTP/1.1 200 ") && r.ends_with("\r\n\r\nf"), "{r}");
        assert!(exchanged(s, "/n/x").starts_with("HTTP/1.1 404 "));
        assert!(exchanged(s, "/loop/x").starts_with("HTTP/1.1 500 "));
    }

    #[test]
    fn error_pages_are_padded_for_msie_and_chrome() {
        let text = "http { server { location / { return 404; } location /off/ { msie_padding off; return 404; } location /text/ { return 404 t; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let padding = "<!-- a padding to disable MSIE and Chrome friendly error page -->\r\n";
        let as_ = |target: &str, ua: &str| exchanged(s, &format!("{target} HTTP/1.0\nUser-Agent: {ua}\nX: x"));
        let padded = as_("/a", "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)");
        assert!(padded.ends_with(&format!("</html>\r\n{}", padding.repeat(6))), "{padded}");
        assert!(as_("/a", "Mozilla/5.0 AppleWebKit (KHTML, like Gecko) Chrome/120.0").contains(padding));
        assert!(!as_("/a", "curl/8.0").contains(padding));
        assert!(!as_("/off/", "MSIE 8.0; X").contains(padding));
        assert!(!as_("/text/", "MSIE 8.0; X").contains(padding));
    }

    #[test]
    fn internal_locations_answer_only_redirected_requests() {
        let text = "http { server { rewrite ^/s/ /i/s; error_page 404 /p/404; location /i/ { internal; return 200 i; } \
                    location /p/ { internal; return 200 p; location /p/n/ { return 200 n; } } \
                    location /e/ { error_page 403 = /i/e; return 403; } location /r/ { rewrite ^ /i/r last; } location /a/ { set $args x; return 200 a; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| exchanged(s, target);
        let i = get("/i/a");
        assert!(i.starts_with("HTTP/1.1 404 ") && i.ends_with("\r\n\r\np"), "{i}");
        assert!(get("/p/n/a").starts_with("HTTP/1.1 404 "));
        for (target, body) in [("/e/a", "i"), ("/r/a", "i"), ("/s/a", "i"), ("/a/a", "a")] {
            let got = get(target);
            assert!(got.starts_with("HTTP/1.1 200 ") && got.ends_with(&format!("\r\n\r\n{body}")), "{target}: {got}");
        }
    }

    #[test]
    fn files_given_with_an_error_status_lose_last_modified_and_accept_ranges() {
        let dir = std::env::temp_dir().join(format!("twinx-error-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("page.html"), "page").unwrap();
        let text = format!("http {{ server {{ root {}; location / {{ error_page 404 /page.html; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got = exchanged(&config.servers[0], "/nx");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(got.starts_with("HTTP/1.1 404 ") && got.contains("\r\nETag: ") && got.ends_with("page"), "{got}");
        assert!(!got.contains("Last-Modified") && !got.contains("Accept-Ranges"), "{got}");
    }

    #[test]
    fn connects_from_the_bound_address() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let from = thread::spawn(move || {
            let (mut s, from) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 1024]).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
            from
        });
        let level = Level { proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        let socket = bound(&addr, ("127.0.0.2:0".parse().unwrap(), false));
        assert_eq!(block_on(fetched(&addr, socket, &level, (&mut [None; 3], &mut [0; 3]), &|_| 0)).unwrap().status, 200);
        assert_eq!(from.join().unwrap().ip().to_string(), "127.0.0.2");
        let taken = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert!(bound(&addr, (taken, false)).is_some());
        assert!(bound(&addr, ("192.0.2.1:0".parse().unwrap(), false)).is_none());
    }

    #[test]
    fn reads_proxied_answers_at_the_rate() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 1024]).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12000\r\nX-Rate: 4000\r\n\r\n").unwrap();
            s.write_all(&[b'x'; 12000]).unwrap();
        });
        let level = Level { proxy_buffering: true, proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(5), ..Level::default() };
        let rate = |resp: &Response| resp.upstream.iter().find(|h| h.0 == "X-Rate").map_or(0, |h| h.1.parse().unwrap());
        block_on(async {
            let mut resp = fetched(&addr, None, &level, (&mut [None; 3], &mut [0; 3]), &rate).await.unwrap();
            assert!(resp.body.is_empty() && resp.rest.is_some());
            resp.upstream_time = Some(vec![[None; 3]]);
            let started = Instant::now();
            finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
            assert!(started.elapsed() >= Duration::from_millis(1900));
            assert_eq!((resp.body.len(), resp.rest.is_none()), (12000, true));
            assert!(resp.upstream_time.unwrap()[0][2].is_some());
        });
    }

    #[test]
    fn passes_status_lines_of_three_digits_and_says_101_upgrades() {
        let text = |answer: &str, directives: &str, request: &str| String::from_utf8_lossy(&passed_on(answer, directives, request).0).into_owned();
        let got = text("HTTP/1.1 099 X\r\n\r\nBODY", "", "GET / HTTP/1.0\r\n\r\n");
        assert!(got.starts_with("HTTP/1.1 099 X\r\n") && got.ends_with("\r\n\r\nBODY"), "{got}");
        let got = text("HTTP/1.1 101 X\r\n\r\n", "", "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        assert!(got.starts_with("HTTP/1.1 101 X\r\n") && got.contains("\r\nConnection: upgrade\r\n") && !got.contains("chunked"), "{got}");
        let log = log_path("http09-status");
        let got = text("HTTP/1.1 99 X\r\n\r\nBODY", &format!("access_log {};", log.display()), "GET / HTTP/1.0\r\n\r\n");
        assert_eq!(got, "HTTP/1.1 99 X\r\n\r\nBODY");
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(logged.contains("\" 009 "), "{logged}");
        let _ = std::fs::remove_file(&log);
    }

    fn passed_on(answer: &str, directives: &str, requests: &str) -> (Vec<u8>, usize) {
        let _busy = serving_on();
        let (addr, came) = closing(answer.to_string().leak());
        let text = block_on(received(&format!("server {{ location /e {{ return 200 e; }} location / {{ proxy_pass http://{addr}; {directives} }} }}"), requests));
        let came = *came.lock().unwrap();
        (text, came)
    }

    async fn received(directives: &str, requests: &str) -> Vec<u8> {
        let (mut client, task) = served_by(directives).await;
        client.write_all(requests.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        within(Some(Duration::from_secs(4)), client.read_to_end(&mut got)).await.unwrap().unwrap();
        drop(client);
        within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        let mut text = Vec::new();
        for line in got.split_inclusive(|&c| c == b'\n').filter(|l| !l.starts_with(b"Date: ")) { text.extend_from_slice(line); }
        text
    }

    pub(crate) const LENGTH: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 30000\r\n\r\n";
    pub(crate) const CHUNKED: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n";

    const RATES: [&str; 2] = ["", "proxy_limit_rate 1m;"];

    fn head(line: &str, connection: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nServer: {NAME}\r\nContent-Type: text/html\r\n{line}Connection: {connection}\r\n\r\n")
    }

    #[test]
    fn passes_the_lines_of_an_answer_on_as_they_were() {
        let _busy = serving_on();
        let dir = std::env::temp_dir().join(format!("twinx-lines-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        const MANY: &str = "HTTP/1.1 200 OK\r\nServer: up\r\nX-Pad: p\r\nx-ODD-Case:   a  b  \r\nX-Empty:\r\nContent-Type: text/plain\r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nETag: \"f\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: caf\u{e9}\r\nKeep-Alive: timeout=5\r\nX_Under: u\nLink: </a>; rel=x\r\nX-Accel-Limit-Rate: 0\r\nX-Colon: a:b: c\r\nX-Tab:\t1\t\r\nContent-Length: 2\r\n\r\nok";
        const MOVED: &str = "HTTP/1.1 302 Found\r\nLocation: http://u/x/y\r\nRefresh: 5; url=http://u/x/z\r\nSet-Cookie: a=1; Domain=u; Path=/x\r\nSet-Cookie: b=2\r\nset-cookie: c=3; path=/x/d\r\nContent-Length: 0\r\n\r\n";
        const TO: &str = "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /e\r\nSet-Cookie: a=1\r\nX-A: 1\r\nCache-Control: no-cache\r\nContent-Type: a/b\r\nContent-Length: 0\r\n\r\n";
        const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        let twice = format!("GET / HTTP/1.1\r\nHost: a\r\n\r\n{GET}");
        let shown = "add_header X-Up \"$upstream_http_x_a|$upstream_http_server|$upstream_http_etag|$upstream_cookie_b\" always; add_header X-Sent \"$sent_http_x_a|$sent_http_etag|$sent_http_content_type|$sent_http_location\" always;";
        let cases: Vec<(&str, String, &str, &str)> = vec![
            (MANY, String::new(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\n\r\nok"),
            (MANY, shown.to_string(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nX-Up: 1, café|up|\"e\", \"f\"|\r\nX-Sent: 1, café|\"e\"|text/plain|\r\n\r\nok"),
            (MANY, format!("{shown} proxy_hide_header X-A; proxy_hide_header Content-Type; proxy_pass_header Server; proxy_pass_header X-Accel-Limit-Rate;"), GET, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\nServer: up\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Accel-Limit-Rate: 0\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nX-Up: 1, café|up|\"e\", \"f\"|\r\nX-Sent: |\"e\"||\r\n\r\nok"),
            (MANY, "expires epoch; etag off; gzip on; gzip_types text/plain; gzip_min_length 1; add_header ETag new;".into(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nExpires: Thu, 01 Jan 1970 00:00:01 GMT\r\nCache-Control: no-cache\r\nETag: new\r\n\r\nok"),
            (MANY, format!("{shown} proxy_cache lines; proxy_cache_valid 1m; add_header X-Cache $upstream_cache_status;"), &twice, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nX-Up: 1, café|up|\"e\", \"f\"|\r\nX-Sent: 1, café|\"e\"|text/plain|\r\nX-Cache: MISS\r\n\r\nokHTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nX-Up: 1, café|up|\"e\", \"f\"|\r\nX-Sent: 1, café|\"e\"|text/plain|\r\nX-Cache: HIT\r\n\r\nok"),
            (MANY, "auth_request /in/; auth_request_set $got \"$upstream_http_x_a $upstream_http_x_odd_case\"; add_header X-Got $got;".into(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nX-Got: 1, café a  b\r\n\r\nok"),
            (MANY, "proxy_force_ranges on;".into(), "GET / HTTP/1.1\r\nHost: a\r\nRange: bytes=1-1\r\nConnection: close\r\n\r\n", "HTTP/1.1 206 Partial Content\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 1\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\nContent-Range: bytes 1-1/2\r\n\r\nk"),
            (MANY, "proxy_intercept_errors on; proxy_buffering off;".into(), "HEAD / HTTP/1.0\r\n\r\n", "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\nx-ODD-Case: a  b\r\nX-Empty: \r\nCache-Control: max-age=60\r\nEtag: \"e\"\r\nExpires: Thu, 31 Dec 2037 23:55:55 GMT\r\nLast-Modified: Mon, 28 Sep 1970 06:00:00 GMT\r\nX-A: 1\r\nx-a: café\r\nX_Under: u\r\nLink: </a>; rel=x\r\nX-Colon: a:b: c\r\nX-Tab: \t1\t\r\n\r\n"),
            (MOVED, shown.to_string(), GET, "HTTP/1.1 302 Found\r\nServer: NAME\r\nContent-Length: 0\r\nConnection: close\r\nLocation: http://u/x/y\r\nRefresh: 5; url=http://u/x/z\r\nSet-Cookie: a=1; Domain=u; Path=/x\r\nSet-Cookie: b=2\r\nset-cookie: c=3; path=/x/d\r\nX-Up: |||2\r\nX-Sent: |||http://u/x/y\r\n\r\n"),
            (MOVED, format!("{shown} proxy_redirect http://u/x/ /n/; proxy_cookie_domain u v; proxy_cookie_path /x /p; proxy_cookie_flags b secure;"), GET, "HTTP/1.1 302 Found\r\nServer: NAME\r\nContent-Length: 0\r\nConnection: close\r\nLocation: http://a/n/y\r\nRefresh: 5; url=/n/z\r\nSet-Cookie: a=1; Domain=v; Path=/p\r\nSet-Cookie: b=2; Secure\r\nset-cookie: c=3; path=/p/d\r\nX-Up: |||2\r\nX-Sent: |||http://a/n/y\r\n\r\n"),
            (TO, shown.to_string(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: a/b\r\nContent-Length: 1\r\nConnection: close\r\nSet-Cookie: a=1\r\nCache-Control: no-cache\r\n\r\ne"),
            (TO, format!("{shown} proxy_ignore_headers X-Accel-Redirect; proxy_pass_header X-Accel-Redirect;"), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Type: a/b\r\nContent-Length: 0\r\nConnection: close\r\nX-Accel-Redirect: /e\r\nSet-Cookie: a=1\r\nX-A: 1\r\nCache-Control: no-cache\r\nX-Up: 1|||\r\nX-Sent: 1||a/b|\r\n\r\n"),
            ("HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\nX-B: 2\r\nContent-Length: 0\r\n\r\n", String::new(), GET, "HTTP/1.1 502 Bad Gateway\r\nServer: NAME\r\nContent-Type: text/html\r\nContent-Length: 157\r\nConnection: close\r\n\r\n<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>NAME</center>\r\n</body>\r\n</html>\r\n"),
            ("HTTP/1.1 200 OK\r\nX-A: 1\r\nfolded\r\nHTTP/1.1 201 Again\r\nX-B: 2\r\nContent-Length: 0\r\n\r\n", shown.to_string(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nContent-Length: 0\r\nConnection: close\r\nX-A: 1\r\nfolded: \r\nX-B: 2\r\nX-Up: 1|||\r\nX-Sent: 1|||\r\n\r\n"),
            ("HTTP/1.1 200 OK\r\nX A: 1\r\nContent-Length: 0\r\n\r\n", shown.to_string(), GET, "HTTP/1.1 502 Bad Gateway\r\nServer: NAME\r\nContent-Type: text/html\r\nContent-Length: 157\r\nConnection: close\r\nX-Up: |||\r\nX-Sent: ||text/html|\r\n\r\n<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>NAME</center>\r\n</body>\r\n</html>\r\n"),
            ("HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", String::new(), GET, "HTTP/1.1 502 Bad Gateway\r\nServer: NAME\r\nContent-Type: text/html\r\nContent-Length: 157\r\nConnection: close\r\n\r\n<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>NAME</center>\r\n</body>\r\n</html>\r\n"),
            ("HTTP/1.1 401 No\r\nWWW-Authenticate: Basic\r\nX-A: 1\r\nContent-Length: 0\r\n\r\n", "proxy_intercept_errors on; error_page 401 /e;".into(), GET, "HTTP/1.1 401 Unauthorized\r\nServer: NAME\r\nContent-Type: text/plain\r\nContent-Length: 1\r\nConnection: close\r\nWWW-Authenticate: Basic\r\n\r\ne"),
            ("HTTP/1.1 200 OK\r\n\r\nab", shown.to_string(), GET, "HTTP/1.1 200 OK\r\nServer: NAME\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nX-Up: |||\r\nX-Sent: |||\r\n\r\n2\r\nab\r\n0\r\n\r\n"),
        ];
        for (answer, directives, requests, want) in cases {
            let (addr, _came) = closing(answer.to_string().leak());
            let conf = format!("proxy_cache_path {} keys_zone=lines:1m; server {{ location /e {{ return 200 e; }} location /in/ {{ proxy_pass http://{addr}; }} location / {{ proxy_pass http://{addr}; {directives} }} }}", dir.display());
            let got = block_on(received(&conf, requests));
            assert_eq!(String::from_utf8_lossy(&got).replace(NAME, "NAME"), want, "{answer} {directives}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn answers_cut_off_are_sent_so() {
        let big = "x".repeat(20000);
        let (http11, http10, keep) = ("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.0\r\n\r\n", "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
        let (length, chunked) = (head("Content-Length: 30000\r\n", "keep-alive"), head("Transfer-Encoding: chunked\r\n", "keep-alive"));
        for (answer, directives, request, want) in [
            (format!("{CHUNKED}2\r\nab\r\n"), "", http11, format!("{chunked}2\r\nab\r\n")),
            (format!("{CHUNKED}4e20\r\n{big}\r\n"), "", http11, format!("{chunked}4e20\r\n{big}\r\n")),
            (format!("{LENGTH}ab"), "", http11, format!("{length}ab")),
            (format!("{LENGTH}{big}"), "", http11, format!("{length}{big}")),
            (format!("{CHUNKED}2\r\nab\r\n5\r\ncd"), "", http11, format!("{chunked}4\r\nabcd\r\n")),
            (CHUNKED.to_string(), "", http11, chunked.clone()),
            (format!("{CHUNKED}2\r\nab\r\n0\r\n"), "", http11, format!("{chunked}2\r\nab\r\n")),
            (format!("{CHUNKED}2\r\nab\r\n"), "", http10, format!("{}ab", head("", "close"))),
            (format!("{CHUNKED}2\r\nab\r\n"), "", keep, format!("{}ab", head("", "close"))),
            (format!("{CHUNKED}2\r\nab\r\n"), "chunked_transfer_encoding off;", http11, format!("{}ab", head("", "close"))),
            (format!("{LENGTH}ab"), "", keep, format!("{length}ab")),
            (format!("{LENGTH}ab"), "add_trailer X 1;", http11, format!("{chunked}2\r\nab\r\n")),
            (format!("{LENGTH}ab").replace("Content-Length", "Content-Encoding: gzip\r\nContent-Length"), "gunzip on;", http11, String::new()),
        ] {
            for (requests, rate) in [request.to_string(), request.repeat(2)].iter().flat_map(|r| RATES.map(|rate| (r, rate))) {
                let (got, came) = passed_on(&answer, &format!("{directives} {rate}"), requests);
                assert_eq!((joined(&got), came), (want.clone(), 1), "{answer} {directives} {rate} {requests}");
            }
        }
    }

    fn joined(got: &[u8]) -> String {
        let text = std::str::from_utf8(got).unwrap();
        let Some((head, mut rest)) = text.split_once("\r\n\r\n").filter(|(head, _)| head.contains("Transfer-Encoding: chunked")) else { return text.to_string() };
        let mut data = String::new();
        while let Some((n, after)) = rest.split_once("\r\n").map(|(size, after)| (usize::from_str_radix(size, 16).unwrap(), after)).filter(|(n, _)| *n > 0) {
            assert_eq!(&after[n..n + 2], "\r\n", "{text}");
            data += &after[..n];
            rest = &after[n + 2..];
        }
        let data = if data.is_empty() { data } else { format!("{:x}\r\n{data}\r\n", data.len()) };
        format!("{head}\r\n\r\n{data}{rest}")
    }

    #[test]
    fn whole_answers_stay_so() {
        let (http11, two) = ("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(2));
        let whole = head("Content-Length: 2\r\n", "close") + "ab";
        let chunked = head("Transfer-Encoding: chunked\r\n", "close") + "2\r\nab\r\n0\r\n\r\n";
        let length = LENGTH.replace("30000", "2");
        for (answer, want) in [
            (format!("{length}ab"), &whole), (format!("{length}abc"), &whole), (LENGTH.replace("Content-Length: 30000\r\n", "") + "ab", &chunked),
            (format!("{CHUNKED}2\r\nab\r\n0\r\n\r\n"), &chunked), (format!("{CHUNKED}2\r\nab\r\n0\r\nX: 1\r\n\r\n"), &chunked),
        ] {
            for rate in RATES {
                let (got, _) = passed_on(&answer, rate, http11);
                assert_eq!(String::from_utf8(got).unwrap(), *want, "{answer} {rate}");
            }
        }
        let error = format!("{LENGTH}ab").replace("200 OK", "404 Not Found");
        let malformed = format!("{CHUNKED}2\r\nab\r\nzz\r\n");
        for (answer, directives, requests, status, ends) in [
            (format!("{length}ab"), "", two.as_str(), 200, "\r\n\r\nab"),
            (error, "proxy_intercept_errors on; error_page 404 /e;", &two, 404, "\r\n\r\ne"),
            (format!("{CHUNKED}2\r\nab\r\n"), "proxy_method GET;", &two.replace("GET", "HEAD"), 200, "\r\n\r\n"),
            (LENGTH.replace("\r\n\r\n", "\r\nX-Accel-Redirect: /e\r\n\r\n"), "", &two, 200, "\r\n\r\ne"),
            (malformed.replace("200 OK", "404 Not Found"), "proxy_intercept_errors on; error_page 404 /e;", &two, 404, "\r\n\r\ne"),
            (malformed.clone(), "proxy_method GET;", &two.replace("GET", "HEAD"), 200, "\r\n\r\n"),
            (malformed.replace("\r\n\r\n", "\r\nX-Accel-Redirect: /e\r\n\r\n"), "", &two, 200, "\r\n\r\ne"),
        ] {
            for rate in RATES {
                let (got, came) = passed_on(&answer, &format!("{directives} {rate}"), &(requests.to_string() + "GET /e HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"));
                let got = String::from_utf8(got).unwrap();
                let answers: Vec<_> = got.split("HTTP/1.1 ").collect();
                assert_eq!((answers.len(), came), (4, 2), "{got}");
                for a in &answers[1..3] { assert!(a.starts_with(&status.to_string()) && a.contains("Connection: keep-alive") && !a.contains("chunked") && a.ends_with(ends), "{got}"); }
            }
        }
    }

    const MALFORMED: [&str; 13] = [
        "2\r\nab\r\nzz\r\nab\r\n0\r\n\r\n", "2\r\nab\r\nzz", "zz\r\n", "\r\n", "+2\r\nab\r\n0\r\n\r\n", "2\rx",
        "ffffffffffffffff\nab\n0\n\n", "2\r\nab\r\nffffffffffffffff\r\nab\r\n0\r\n\r\n", "7fffffffffffffff\r\nab\r\n0\r\n\r\n", "2\r\nab\r\n10000000000000002\r\nab\r\n0\r\n\r\n",
        "2\r\nabcd\r\n0\r\n\r\n", "2\r\nab2\r\ncd\r\n0\r\n\r\n", "2\r\nab\r\n0\r\nX\r: 1\r\n\r\n",
    ];

    #[test]
    fn nothing_is_sent_of_malformed_chunks() {
        let (http11, http10) = ("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.0\r\n\r\n");
        let takes_gzip = "GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n";
        let big = format!("4e20\r\n{}\r\nzz\r\n", "x".repeat(20000));
        let answer = format!("{CHUNKED}{}", MALFORMED[0]);
        let encoded = answer.replacen("\r\n\r\n", "\r\nContent-Encoding: gzip\r\n\r\n", 1);
        let mut cases: Vec<_> = MALFORMED.into_iter().map(|body| (format!("{CHUNKED}{body}"), "", http11)).collect();
        cases.extend([
            (answer.clone(), "", http10), (answer.clone(), "add_trailer X 1 always; add_header X 1 always;", http11),
            (answer.clone(), "chunked_transfer_encoding off;", http11), (encoded, "gunzip on;", http11),
            (format!("{CHUNKED}{big}"), "gzip on;", takes_gzip), (answer.replace("200 OK", "404 Not Found"), "error_page 404 /e;", http11),
        ]);
        for (answer, directives, request) in &cases {
            for rate in RATES {
                let (got, came) = passed_on(answer, &format!("{directives} {rate}"), &request.repeat(2));
                assert_eq!((String::from_utf8(got).unwrap(), came), (String::new(), 1), "{answer} {directives} {rate} {request}");
            }
        }
    }

    #[test]
    fn servers_that_send_malformed_chunks_have_not_failed() {
        let _busy = serving_on();
        for (body, rate) in [MALFORMED[0], "zz\r\nz", "2\r\nab\r\n0\r\nX\r: 1\r\n\r\n"].into_iter().flat_map(|body| RATES.map(|rate| (body, rate))) {
            let answer = format!("{CHUNKED}{body}");
            let servers = [failing(&answer, false), failing(&answer, false)];
            let text = format!("http {{ upstream u {{ server {}; server {}; keepalive 2; }} server {{ proxy_read_timeout 1s; proxy_next_upstream error timeout invalid_header http_502 non_idempotent; \
                                location / {{ proxy_pass http://u; {rate} }} }} }}", servers[0].0, servers[1].0);
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            for want in [[1, 0], [1, 1], [2, 1], [2, 2]] {
                assert_eq!(exchanged(&config.servers[0], "/"), "", "{answer} {rate}");
                assert_eq!([0, 1].map(|i| *servers[i].1.lock().unwrap()), want, "{answer} {rate}");
            }
        }
    }

    #[test]
    fn malformed_chunks_are_logged() {
        let log = std::env::temp_dir().join(format!("twinx-malformed-{}", std::process::id()));
        for (body, rate) in [MALFORMED[0], "zz\r\n"].into_iter().flat_map(|body| RATES.map(|rate| (body, rate))) {
            let _ = std::fs::remove_file(&log);
            for status in ["200 OK", "404 Not Found"] {
                passed_on(&format!("{CHUNKED}{body}").replace("200 OK", status), &format!("access_log {}; {rate}", log.display()), "GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            }
            let lines = std::fs::read_to_string(&log).unwrap();
            assert_eq!(lines.lines().map(|l| l.split(' ').skip(8).take(2).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>(), ["200 0", "404 0"], "{body} {rate} {lines}");
        }
    }

    #[test]
    fn answers_cut_off_are_compressed_as_far_as_they_came() {
        let body = "x".repeat(64);
        for answer in [format!("{CHUNKED}40\r\n{body}\r\n"), format!("{LENGTH}{body}")] {
            let (got, _) = passed_on(&answer, "gzip on;", "GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
            let start = head_end(&got).unwrap();
            let text = String::from_utf8_lossy(&got[..start]);
            assert!(text.contains("Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n") && text.contains("Content-Encoding: gzip\r\n") && !text.contains("Content-Length"), "{text}");
            let n = got[start..].iter().position(|&c| c == b'\n').unwrap() + start + 1;
            let size = usize::from_str_radix(std::str::from_utf8(&got[start..n - 2]).unwrap(), 16).unwrap();
            assert_eq!(&got[n + size - 4..], b"\0\0\xff\xff\r\n");
            let (mut plain, mut inflate) = (Vec::with_capacity(100), flate2::Decompress::new(false));
            inflate.decompress_vec(&got[n + 10..n + size], &mut plain, flate2::FlushDecompress::None).unwrap();
            assert_eq!(plain, body.as_bytes());
        }
    }

    #[test]
    fn answers_cut_off_are_logged_as_sent() {
        let log = std::env::temp_dir().join(format!("twinx-cut-{}", std::process::id()));
        let _ = std::fs::remove_file(&log);
        let directives = format!("access_log {};", log.display());
        for answer in [format!("{CHUNKED}2\r\nab\r\n"), format!("{LENGTH}ab"), format!("{CHUNKED}2\r\nab\r\n0\r\n\r\n")] {
            passed_on(&answer, &directives, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        }
        let lines = std::fs::read_to_string(&log).unwrap();
        assert_eq!(lines.lines().map(|l| l.split(' ').skip(8).take(2).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>(), ["200 7", "200 2", "200 12"], "{lines}");
    }

    pub(crate) type Pieces = Vec<(u64, Vec<u8>)>;

    pub(crate) fn plays(pieces: &Pieces, closes: bool) -> (SocketAddr, Told<[usize; 3]>) {
        let pieces = pieces.clone();
        listening(move |_, mut s, counts: &Arc<Mutex<[usize; 3]>>| {
            counts.lock().unwrap()[0] += 1;
            let (counts, pieces) = (counts.clone(), pieces.clone());
            s.set_nodelay(true).unwrap();
            thread::spawn(move || {
                let mut got = Vec::new();
                loop {
                    while head_end(&got).is_none() {
                        let mut part = [0; 1024];
                        match s.read(&mut part) {
                            Ok(n @ 1..) => got.extend_from_slice(&part[..n]),
                            _ => { counts.lock().unwrap()[1] += 1; return }
                        }
                    }
                    got.clear();
                    let taken = pieces.iter().all(|(ms, piece)| {
                        thread::sleep(Duration::from_millis(*ms));
                        s.write_all(piece).is_ok()
                    });
                    if taken { counts.lock().unwrap()[2] += 1; }
                    if closes { return }
                }
            });
        })
    }

    pub(crate) fn passing(addr: SocketAddr, directives: &str) -> String {
        format!("log_format f '$status $body_bytes_sent $bytes_sent $upstream_status $upstream_response_length $upstream_bytes_received $sent_trailer_x'; access_log off; upstream u {{ server {addr}; keepalive 4; }} \
                 server {{ location / {{ proxy_pass http://u; {directives} }} }}")
    }

    async fn arrivals(http: &str, request: &str) -> Vec<(u128, String)> {
        arrivals_on(served_by(http).await, request).await
    }

    async fn arrivals_on((mut client, task): (tokio::net::TcpStream, JoinHandle<()>), request: &str) -> Vec<(u128, String)> {
        client.write_all(request.as_bytes()).await.unwrap();
        let (started, mut all, mut buf) = (Instant::now(), Vec::new(), [0; 16384]);
        while let n @ 1.. = within(Some(Duration::from_secs(4)), client.read(&mut buf)).await.unwrap().unwrap() {
            all.push((started.elapsed().as_millis(), undated(&buf[..n])));
        }
        drop(client);
        within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        all
    }

    fn undated(text: &[u8]) -> String {
        String::from_utf8_lossy(text).split_inclusive('\n').filter(|l| !l.starts_with("Date: ")).collect()
    }

    pub(crate) fn logged(log: &std::path::Path) -> String {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        let _ = std::fs::remove_file(log);
        text
    }

    pub(crate) fn log_path(name: &str) -> PathBuf {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let log = std::env::temp_dir().join(format!("twinx-{name}-{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_file(&log);
        log
    }

    const OFF: &str = "proxy_buffering off;";
    pub(crate) const DELIMITED: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    const HTTP11: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    const HTTP10: &str = "GET / HTTP/1.0\r\n\r\n";

    fn chunk_of(data: &str) -> String {
        format!("{:x}\r\n{data}\r\n", data.len())
    }

    pub(crate) fn after_head(head: &str, pieces: &[&str], ms: u64) -> Pieces {
        pieces.iter().enumerate().map(|(i, p)| if i == 0 { (0, format!("{head}{p}").into_bytes()) } else { (ms, p.as_bytes().to_vec()) }).collect()
    }

    #[test]
    fn answers_are_sent_as_they_come() {
        let _busy = serving_on();
        let parts = ["one--", "two--", "three", "four-", "five-", "six--"];
        let chunks: Vec<String> = parts.iter().map(|p| chunk_of(p)).collect();
        let chunks: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let length = LENGTH.replace("30000", "30");
        let chunked = [&chunks[..], &["0\r\n\r\n"]].concat();
        let (with_length, in_chunks, plain) = (head("Content-Length: 30\r\n", "close"), head("Transfer-Encoding: chunked\r\n", "close"), head("", "close"));
        let cases = [
            (&length, &parts[..], false, HTTP11, OFF, &with_length, &parts[..]), (&length, &parts, false, HTTP10, OFF, &with_length, &parts),
            (&CHUNKED.to_string(), &chunked, false, HTTP11, "", &in_chunks, &chunked), (&CHUNKED.to_string(), &chunked, false, HTTP10, "", &plain, &parts),
            (&CHUNKED.to_string(), &chunked, false, HTTP11, OFF, &in_chunks, &chunked), (&CHUNKED.to_string(), &chunked, false, HTTP10, OFF, &plain, &parts),
            (&DELIMITED.to_string(), &parts, true, HTTP11, OFF, &in_chunks, &chunked), (&DELIMITED.to_string(), &parts, true, HTTP10, OFF, &plain, &parts),
            (&CHUNKED.to_string(), &chunked, false, HTTP11, "chunked_transfer_encoding off;", &plain, &parts),
            (&CHUNKED.to_string(), &chunked, false, HTTP11, "proxy_limit_rate 1m;", &in_chunks, &chunked),
        ];
        block_on(async {
            let all = cases.map(|(head, pieces, closes, request, directives, sent_head, want)| {
                let (addr, count) = plays(&after_head(head, pieces, 200), closes);
                let (http, mut want) = (passing(addr, directives), want.iter().map(|p| p.to_string()).collect::<Vec<_>>());
                want[0].insert_str(0, sent_head);
                crate::clock::spawn_local(async move {
                    let (_count, mut got) = (count, arrivals(&http, request).await);
                    let end = got.pop_if(|g| g.1 == "0\r\n\r\n").map(|g| g.1);
                    if let Some(end) = end { got.last_mut().unwrap().1 += &end; }
                    let last = want.pop_if(|w| w == "0\r\n\r\n").unwrap_or_default();
                    *want.last_mut().unwrap() += &last;
                    assert_eq!(got.iter().map(|g| &g.1).collect::<Vec<_>>(), want.iter().collect::<Vec<_>>(), "{http} {request}");
                    for (i, g) in got.iter().enumerate() { assert!(g.0 + 20 >= i as u128 * 200 && g.0 < i as u128 * 200 + 190, "{i} {got:?}"); }
                })
            });
            for task in all { task.await.unwrap(); }
        });
    }

    type Steps = (String, Vec<String>, bool, &'static str, &'static str, Vec<(u128, usize)>);

    async fn asked_through(directives: &str, request: &str) -> (tokio::net::TcpStream, JoinHandle<()>, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, task) = served_by(&passing(listener.local_addr().unwrap(), directives)).await;
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut server, mut got) = (listener.accept().await.unwrap().0, Vec::new());
        while head_end(&got).is_none() { assert!(server.read_buf(&mut got).await.unwrap() > 0); }
        (client, task, server)
    }

    fn arrived(server: &tokio::net::TcpStream) -> bool {
        let mut waiting: libc::c_int = 0;
        assert_eq!(unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(server), libc::TIOCOUTQ, &mut waiting) }, 0);
        waiting == 0
    }

    async fn comes(client: &tokio::net::TcpStream, server: &tokio::net::TcpStream, last: bool, due: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        let (mut text, mut idle) = (Vec::new(), 0);
        while idle < 5 {
            match client.try_read_buf(&mut text) {
                Ok(0) if last => break,
                Ok(n) => { assert!(n > 0, "closed"); idle = 0 }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => idle = if !last && due(&text) && arrived(server) { idle + 1 } else { 0 },
                Err(e) => panic!("{e}"),
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        text
    }

    fn steps(cases: Vec<Steps>) {
        let _busy = serving_on();
        block_on(async {
            let all: Vec<_> = cases.into_iter().map(|(head, pieces, closes, directives, request, want)| {
                let name = format!("{head} {:?} {directives} {request}", pieces.iter().map(String::len).collect::<Vec<_>>());
                crate::clock::spawn_local(async move {
                    let (client, task, mut server) = asked_through(directives, request).await;
                    let mut steps: Vec<(u128, usize)> = Vec::new();
                    let pieces = after_head(&head, &pieces.iter().map(String::as_str).collect::<Vec<_>>(), 0);
                    for (i, (_, piece)) in (0..).zip(&pieces) {
                        let last = i as usize + 1 == pieces.len();
                        server.write_all(piece).await.unwrap();
                        if last && closes { server.shutdown().await.unwrap(); }
                        let body = |text: &[u8]| if steps.is_empty() { head_end(text).map(|end| text.len() - end) } else { Some(text.len()) };
                        let due = |text: &[u8]| want.iter().find(|w| w.0 == i).is_none_or(|w| body(text).is_some_and(|n| n >= w.1));
                        let text = within(Some(Duration::from_secs(30)), comes(&client, &server, last, due)).await.unwrap_or_else(|| panic!("{name} {i} {steps:?}"));
                        let n = body(&text);
                        if !text.is_empty() { steps.push((i, n.unwrap())); }
                    }
                    assert_eq!(steps, want, "{name}");
                    drop(client);
                    within(Some(Duration::from_secs(10)), task).await.unwrap().unwrap();
                })
            }).collect();
            for task in all { task.await.unwrap(); }
        });
    }

    #[test]
    fn what_came_goes_on_when_a_buffer_is_full_or_at_the_end() {
        let x = "x".repeat(8192);
        let (parts, whole, each) = (vec!["part-"; 6], [(5, 30)], [0, 1, 2, 3, 4, 5].map(|i| (i, 5)));
        let of = |n: usize, more: &str| LENGTH.replace("30000\r\n", &format!("{n}\r\n{more}"));
        let c = |n: usize| n + format!("{n:x}").len() + 4;
        let chunks = [["5\r\npart-\r\n"; 3].as_slice(), &["0\r\n\r\n"]].concat();
        let on = |head: String, pieces: &[&'static str], want: &[(u128, usize)]| (head, pieces.iter().map(|p| p.to_string()).collect(), false, "", HTTP11, want.to_vec());
        let xs = |sizes: &[usize]| sizes.iter().map(|n| x[..*n].to_string()).collect::<Vec<_>>();
        let (long, ten, six) = (of(20000, ""), of(10000, ""), of(6000, ""));
        let (room, of_ten) = (4096 - long.len(), 4096 - ten.len());
        let mut cases: Vec<Steps> = vec![
            on(of(30, ""), &parts, &whole),
            (of(30, ""), xs(&[5; 6]), false, "", HTTP10, whole.to_vec()),
            (of(30, ""), xs(&[5; 6]), false, "proxy_limit_rate 1m;", HTTP11, whole.to_vec()),
            (DELIMITED.into(), xs(&[5; 6]), true, "", HTTP11, vec![(5, c(30) + 5)]),
            (DELIMITED.into(), xs(&[5; 6]), true, "", HTTP10, whole.to_vec()),
            on(CHUNKED.into(), &chunks, &[(0, 10), (1, 10), (2, 10), (3, 5)]),
            on(CHUNKED.into(), &["a\r\nhello", "world\r\n", "a\r\nhello", "world\r\n", "0\r\n\r\n"], &[(0, c(5)), (2, c(10)), (4, c(5) + 5)]),
            on(CHUNKED.into(), &["5\r\n", "abcde", "\r\n", "2", "\r\nhe\r\n", "0\r\n\r\n"], &[(1, c(5)), (4, c(2)), (5, 5)]),
            on(CHUNKED.into(), &["5\r\nabcde\r\n", "3\r\na", "b", "c\r\n", "0\r\n\r\n"], &[(0, c(5)), (2, c(2)), (4, c(1) + 5)]),
            (CHUNKED.into(), [vec!["2710\r\n".to_string()], xs(&[4000, 4000, 2000]), vec!["\r\n0\r\n\r\n".into()]].concat(), false, "", HTTP11, vec![(2, c(4096)), (3, c(4096)), (4, c(1808) + 5)]),
            (long.clone(), xs(&[room - 1, 1, 4095, 1, 8191, 1, 20000 - room - 3 * 4096]), false, "", HTTP11, vec![(1, room), (3, 4096), (4, 4096), (5, 4096), (6, 20000 - room - 3 * 4096)]),
            (ten.clone(), xs(&[1000; 10]), false, "", HTTP11, vec![(4, of_ten), (8, 4096), (9, 10000 - of_ten - 4096)]),
            (DELIMITED.into(), xs(&[1000; 10]), true, "", HTTP10, vec![(4, 4096 - DELIMITED.len()), (8, 4096), (9, 10000 - 2 * 4096 + DELIMITED.len())]),
            (six.clone(), xs(&[1000; 6]), false, "proxy_buffer_size 1k; proxy_buffers 4 1k;", HTTP11, vec![(0, 1024 - six.len()), (1, 1024), (3, 1024), (4, 1024), (5, 6000 - 4096 + six.len())]),
            on(of(30, ""), &["", "part-", "part-part-part-part-part-"], &[(2, 30)]),
            on(of(30, &format!("X-Big: {}\r\n", &x[..1500])), &["", "part-", "part-part-part-part-part-"], &[(0, 0), (2, 30)]),
            (of(30, ""), xs(&[0, 10, 20]), false, OFF, HTTP11, vec![(0, 0), (1, 10), (2, 20)]),
            (CHUNKED.into(), ["", "5\r\npart-\r\n", "0\r\n\r\n"].map(String::from).to_vec(), false, OFF, HTTP11, vec![(0, 0), (1, 10), (2, 5)]),
            (CHUNKED.into(), ["5\r\n", "part-\r\n", "0\r\n\r\n"].map(String::from).to_vec(), false, OFF, HTTP11, vec![(1, 10), (2, 5)]),
            (long.clone(), xs(&[2000, 3000]), false, "proxy_read_timeout 1s;", HTTP11, vec![(1, room)]),
            (long.clone(), xs(&[2000, 3000]), false, "proxy_read_timeout 1s; proxy_buffering off;", HTTP11, vec![(0, 2000), (1, 3000)]),
            (long.clone(), xs(&[2000, 3000, 0]), true, "", HTTP11, vec![(1, room), (2, 5000 - room)]),
            (long, xs(&[2000, 3000, 0]), true, OFF, HTTP11, vec![(0, 2000), (1, 3000)]),
        ];
        for (value, passes) in [("no", Some(true)), ("No", Some(true)), ("yes", Some(false)), ("YES", Some(false)), ("off", None), ("", None), ("no\r\nX-Accel-Buffering: yes", Some(false)), ("yes\r\nx-accel-buffering: no", Some(true)), ("no\r\nX-Accel-Buffering: x", Some(true))] {
            for (directives, off) in [("", false), (OFF, true)] {
                cases.push((of(30, &format!("X-Accel-Buffering: {value}\r\n")), xs(&[5; 6]), false, directives, HTTP11, if passes.unwrap_or(off) { each.to_vec() } else { whole.to_vec() }));
            }
        }
        steps(cases);
    }

    #[test]
    fn small_answers_are_written_at_once() {
        let _busy = serving_on();
        let (length, chunked) = (LENGTH.replace("30000", "2"), format!("{CHUNKED}2\r\nab\r\n0\r\n\r\n"));
        for (answer, request, want) in [
            (format!("{length}ab"), HTTP11, head("Content-Length: 2\r\n", "close") + "ab"),
            (format!("{length}ab"), HTTP10, head("Content-Length: 2\r\n", "close") + "ab"),
            (chunked.clone(), HTTP11, head("Transfer-Encoding: chunked\r\n", "close") + "2\r\nab\r\n0\r\n\r\n"),
            (chunked, HTTP10, head("", "close") + "ab"),
            (format!("{CHUNKED}0\r\n\r\n"), HTTP11, head("Transfer-Encoding: chunked\r\n", "close") + "0\r\n\r\n"),
        ] {
            let (addr, _count) = plays(&vec![(0, answer.into_bytes())], false);
            let got = block_on(arrivals(&passing(addr, ""), request));
            assert_eq!(got.iter().map(|g| &g.1).collect::<Vec<_>>(), [&want]);
        }
        let pieces = |last: &str| vec![(0, length.clone().into_bytes()), (200, last.as_bytes().to_vec())];
        for (last, closes, want) in [("ab", false, "ab"), ("", true, "")] {
            let (addr, _count) = plays(&pieces(last), closes);
            let got = block_on(arrivals(&passing(addr, ""), HTTP11));
            assert_eq!(got.iter().map(|g| g.1.as_str()).collect::<Vec<_>>(), [head("Content-Length: 2\r\n", "close") + want]);
            assert!(got[0].0 >= 190);
        }
    }

    #[test]
    fn large_answers_are_the_same_byte_for_byte() {
        let _busy = serving_on();
        let data: Vec<u8> = (0..5usize << 20).map(|i| (i * 7 + i / 251) as u8).collect();
        let mut chunks: Vec<u8> = data.chunks(50_000).flat_map(chunk).collect();
        chunks.extend_from_slice(b"0\r\n\r\n");
        let length = LENGTH.replace("30000", &data.len().to_string());
        for (answer, closes, request) in [
            ([length.as_bytes(), &data].concat(), false, HTTP11), ([CHUNKED.as_bytes(), &chunks].concat(), false, HTTP11),
            ([CHUNKED.as_bytes(), &chunks].concat(), false, HTTP10), ([DELIMITED.as_bytes(), &data].concat(), true, HTTP11),
        ] {
            let (addr, _count) = plays(&vec![(0, answer)], closes);
            block_on(async {
                let (mut client, task) = served_by(&passing(addr, "")).await;
                client.write_all(request.as_bytes()).await.unwrap();
                let (mut got, mut buf) = (Vec::new(), vec![0; 65536]);
                while let n @ 1.. = within(Some(Duration::from_secs(4)), client.read(&mut buf)).await.unwrap().unwrap() {
                    got.extend_from_slice(&buf[..n]);
                    if got.len() % 3 == 0 { tokio::time::sleep(Duration::from_millis(2)).await; }
                }
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
                let start = head_end(&got).unwrap();
                let chunked = got[..start].windows(7).any(|w| w == b"chunked");
                assert_eq!(chunked, request == HTTP11 && !answer_has_length(&got[..start]));
                let body = if chunked { dechunk(&got[start..], u64::MAX).unwrap().map(|(body, used)| { assert_eq!(used, got.len() - start); body }).unwrap() } else { got[start..].to_vec() };
                assert!(body == data);
            });
        }
    }

    fn answer_has_length(head: &[u8]) -> bool {
        head.windows(16).any(|w| w == b"Content-Length: ")
    }

    #[test]
    fn connections_are_used_again_after_answers_sent_as_they_come() {
        let _busy = serving_on();
        let request = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let length = LENGTH.replace("30000", "4");
        for (pieces, connections, want) in [
            (after_head(&length, &["ab", "cd"], 30), 1, head("Content-Length: 4\r\n", "keep-alive") + "abcd"),
            (after_head(CHUNKED, &["2\r\nab\r\n", "2\r\ncd\r\n", "0\r\n\r\n"], 30), 1, head("Transfer-Encoding: chunked\r\n", "keep-alive") + "4\r\nabcd\r\n0\r\n\r\n"),
            (after_head(&length, &["ab", "cde"], 30), 2, head("Content-Length: 4\r\n", "keep-alive") + "abcd"),
            (after_head(&length, &["abcde"], 30), 2, head("Content-Length: 4\r\n", "keep-alive") + "abcd"),
        ] {
            let (addr, count) = plays(&pieces, false);
            block_on(async {
                let (mut client, _task) = served_by(&passing(addr, "")).await;
                for _ in 0..2 {
                    client.write_all(request.as_bytes()).await.unwrap();
                    let mut got = Vec::new();
                    let ends = |got: &[u8]| head_end(got).is_some_and(|end| if answer_has_length(&got[..end]) { got.len() - end >= 4 } else { got.ends_with(b"0\r\n\r\n") });
                    while !ends(&got) { assert!(read_into(&mut client, &mut got, Some(Duration::from_secs(2))).await > 0); }
                    assert_eq!(joined(undated(&got).as_bytes()), want);
                }
            });
            assert_eq!(count.lock().unwrap()[0], connections, "{pieces:?}");
        }
        let (addr, count) = plays(&after_head(&length, &["ab", "cd"], 30), false);
        let got = block_on(received(&passing(addr, ""), &(request.to_string() + HTTP11)));
        assert_eq!(String::from_utf8(got).unwrap(), head("Content-Length: 4\r\n", "keep-alive") + "abcd" + &head("Content-Length: 4\r\n", "close") + "abcd");
        assert_eq!(count.lock().unwrap()[0], 1);
    }

    #[test]
    fn answers_cut_off_or_malformed_later_end_there() {
        let _busy = serving_on();
        let (with_length, in_chunks, plain) = (head("Content-Length: 30000\r\n", "close"), head("Transfer-Encoding: chunked\r\n", "close"), head("", "close"));
        let counted = |head: &str, body: usize| format!("200 {body} {} 200", head.len() + 37 + body);
        at_once([
            (LENGTH, &["ab", "cd", ""][..], true, HTTP11, "", vec![with_length.clone() + "abcd"], 4),
            (LENGTH, &["ab", "cd", ""], true, HTTP11, OFF, vec![with_length.clone() + "ab", "cd".into()], 4),
            (LENGTH, &["ab", ""], true, HTTP11, "", vec![with_length.clone() + "ab"], 2),
            (LENGTH, &["", ""], true, HTTP11, "", vec![with_length.clone()], 0),
            (CHUNKED, &["2\r\nab\r\n", "3\r\ncd", ""], true, HTTP11, "", vec![in_chunks.clone() + "2\r\nab\r\n", "2\r\ncd\r\n".into()], 12),
            (CHUNKED, &["2\r\nab\r\n", "0\r\n", ""], true, HTTP10, "", vec![plain.clone() + "ab"], 10),
            (CHUNKED, &["", ""], true, HTTP11, "", vec![in_chunks.clone()], 0),
            (CHUNKED, &["2\r\nab\r\n", "zz\r\nz"], false, HTTP11, "", vec![in_chunks.clone() + "2\r\nab\r\n"], 12),
            (CHUNKED, &["2\r\nab\r\n", "zz"], false, HTTP11, OFF, vec![in_chunks.clone() + "2\r\nab\r\n"], 9),
            (CHUNKED, &["2\r\nab\r\n", "2\r\ncd\r\nzz"], false, HTTP11, "", vec![in_chunks.clone() + "2\r\nab\r\n"], 16),
            (CHUNKED, &["2\r\nab\r\n", "2\r\ncd\r\nzz"], false, HTTP11, OFF, vec![in_chunks.clone() + "2\r\nab\r\n"], 16),
            (CHUNKED, &["2\r\nab\r\n", "zz"], false, HTTP10, OFF, vec![plain.clone() + "ab"], 9),
            (CHUNKED, &["", "2\r\nab\r\nzz"], false, HTTP11, "", vec![], 9),
            (CHUNKED, &["2\r\nab\r\nzz"], false, HTTP11, "", vec![], 9),
            (CHUNKED, &["2\r\nab\r\n", "zz", ""], true, HTTP11, "", vec![in_chunks.clone() + "2\r\nab\r\n"], 9),
        ], |(head, pieces, closes, request, directives, want, received)| {
            let log = log_path("later");
            let (addr, count) = plays(&after_head(head, pieces, 60), closes);
            let got = block_on(arrivals(&passing(addr, &format!("{directives} access_log {} f;", log.display())), request));
            assert_eq!(got.iter().map(|g| &g.1).collect::<Vec<_>>(), want.iter().collect::<Vec<_>>(), "{head} {pieces:?}");
            let sent: usize = want.iter().map(String::len).sum();
            let start = want.first().map_or(0, |w| head_end(w.as_bytes()).unwrap());
            let line = if want.is_empty() { "200 0 0 200".to_string() } else { counted(&want[0][..start], sent - start) };
            assert_eq!(logged(&log), format!("{line} {received} {} -\n", head.len() + received), "{head} {pieces:?}");
            assert_eq!(count.lock().unwrap()[0], 1);
        });
        at_once([("", ""), (OFF, "abcd")], |(directives, want)| {
            let (addr, count) = plays(&after_head(LENGTH, &["ab", "cd"], 60), false);
            let got = block_on(arrivals(&passing(addr, &format!("proxy_read_timeout 1s; {directives}")), HTTP11));
            assert_eq!(got.iter().map(|g| g.1.as_str()).collect::<String>(), with_length.clone() + want);
            while count.lock().unwrap()[1] == 0 { thread::sleep(Duration::from_millis(1)); }
        });
    }

    #[test]
    fn answers_sent_as_they_come_are_sent_at_the_rate() {
        let _busy = serving_on();
        let length = LENGTH.replace("30000", "3000");
        let data = "x".repeat(1500);
        let pieces = after_head(&length, &[&data, &data], 100);
        let (addr, _count) = plays(&pieces, false);
        let run = |directives: &str| block_on(async {
            let served = served_by(&passing(addr, directives)).await;
            while !(50..=600).contains(&std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_millis()) { tokio::time::sleep(Duration::from_millis(1)).await; }
            arrivals_on(served, HTTP11).await
        });
        let got = run("limit_rate 2000;");
        assert_eq!(got.iter().map(|g| g.1.as_str()).collect::<String>(), head("Content-Length: 3000\r\n", "close") + &data + &data);
        assert!((600..2000).contains(&got.last().unwrap().0), "{:?}", got.iter().map(|g| g.0).collect::<Vec<_>>());
        let got = run("limit_rate 100; limit_rate_after 10000;");
        assert!(got.len() == 1 && got[0].0 < 600, "{:?}", got.iter().map(|g| g.0).collect::<Vec<_>>());
        let length = LENGTH.replacen("30000\r\n", "3000\r\nX-Accel-Limit-Rate: 100\r\n", 1);
        let (addr, _count) = plays(&after_head(&length, &[&data, &data], 100), false);
        let got = block_on(arrivals(&passing(addr, "proxy_buffering off; limit_rate 100; proxy_limit_rate 100;"), HTTP11));
        assert!(got.len() == 2 && got[0].0 < 90 && got[1].0 < 600, "{:?}", got.iter().map(|g| g.0).collect::<Vec<_>>());
    }

    #[test]
    fn a_request_read_just_after_a_second_turns_is_paced_from_that_second() {
        let _busy = serving_on();
        let length = LENGTH.replace("30000", "3000");
        let data = "x".repeat(1500);
        let (addr, _count) = plays(&after_head(&length, &[&data, &data], 100), false);
        let got = block_on(async {
            let served = served_by(&passing(addr, "limit_rate 2000;")).await;
            let ms = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_millis();
            while ms() < 900 { tokio::time::sleep(Duration::from_millis(1)).await; }
            while ms() >= 900 { tokio::time::sleep(Duration::from_millis(1)).await; }
            arrivals_on(served, HTTP11).await
        });
        assert_eq!(got.iter().map(|g| g.1.as_str()).collect::<String>(), head("Content-Length: 3000\r\n", "close") + &data + &data);
        assert!(got.len() > 1 && (600..2000).contains(&got.last().unwrap().0), "{:?}", got.iter().map(|g| g.0).collect::<Vec<_>>());
    }

    #[test]
    fn reads_are_paced_by_the_time_they_are_worth() {
        let _busy = serving_on();
        let data = "x".repeat(9000);
        let length = LENGTH.replace("30000", "9000") + &data;
        let chunks = CHUNKED.to_string() + &chunk_of(&data) + "0\r\n\r\n";
        at_once([(&length, ""), (&chunks, ""), (&length, "limit_rate 100k;"), (&length, "limit_rate 10000; limit_rate_after 1000;")], |(answer, directives)| {
            let (addr, _count) = plays(&vec![(0, answer.clone().into_bytes())], false);
            let got = block_on(arrivals(&passing(addr, &format!("proxy_limit_rate 10000; {directives}")), HTTP11));
            let all = got.iter().map(|g| g.1.as_str()).collect::<String>();
            assert!(all.matches('x').count() >= 9000 && got[0].1.matches('x').count() <= 4096 && got.last().unwrap().0 >= 450, "{directives} {:?}", got.iter().map(|g| (g.0, g.1.len())).collect::<Vec<_>>());
        });
        block_on(async {
            let mut intake = Intake::new(1000, 0);
            let started = Instant::now();
            assert!(intake.limit(0).await >= 1000);
            intake.took(0);
            assert!(intake.limit(0).await >= 1000 && Intake::new(0, 5000).limit(5000).await == usize::MAX);
            intake.took(100);
            assert!(within(Some(Duration::from_millis(1)), intake.limit(100)).await.is_none() && intake.until.is_some());
            intake.limit(100).await;
            assert!(started.elapsed() >= Duration::from_millis(100));
        });
    }

    #[test]
    fn clients_may_go_away_at_any_point() {
        let _busy = serving_on();
        let length = LENGTH.replace("30000", "60000000");
        let big = "x".repeat(8 << 20);
        at_once([false, true], |resets| {
            at_once([
                (vec![(0, length.clone().into_bytes())], "", 0, "499"),
                (vec![(0, length.clone().into_bytes())], OFF, 1, "200"),
                (after_head(&length, &["ab"], 0), "", 0, "499"),
                (after_head(&length, &["ab"], 0), OFF, 1, "200"),
                (after_head(&length, &["ab", "cd", "ef"], 60), OFF, 2, "200"),
                (after_head(&length, &["ab", &"x".repeat(5000)], 0), "limit_rate 500;", 1, "200"),
                (after_head(&length, &["ab", &big, &big], 0), "proxy_max_temp_file_size 0;", 1, "200"),
                (after_head(CHUNKED, &["2\r\nab\r\n"], 0), "", 1, "200"),
            ], |(pieces, directives, reads, status)| {
                let log = log_path("gone");
                let (addr, count) = plays(&pieces, false);
                block_on(async {
                    let (mut client, task) = served_by(&passing(addr, &format!("{directives} access_log {} f;", log.display()))).await;
                    client.write_all(HTTP11.as_bytes()).await.unwrap();
                    let (mut came, mut buf) = (0, [0; 512]);
                    if reads == 0 {
                        let asked = Instant::now();
                        while count.lock().unwrap()[2] == 0 { assert!(asked.elapsed() < Duration::from_secs(8)); tokio::time::sleep(Duration::from_millis(1)).await; }
                        for _ in 0..32 { tokio::task::yield_now().await; }
                    }
                    for _ in 0..reads { came += client.read(&mut buf).await.unwrap(); }
                    if pieces.len() == 3 { tokio::time::sleep(Duration::from_millis(60)).await; }
                    if resets { socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap(); }
                    drop(client);
                    within(Some(Duration::from_secs(1)), task).await.unwrap().unwrap();
                    let text = logged(&log);
                    let line: Vec<usize> = text.split(' ').take(6).map(|n| n.parse().unwrap_or_else(|e| panic!("{e}: {reads} {directives} {text}"))).collect();
                    assert!(text.starts_with(&format!("{status} ")) && line[2] >= came && (reads > 0 || line[2] == 0) && line[1] <= line[2] && line[4] < 2 * big.len(), "{pieces:.0?} {text}");
                });
                let started = Instant::now();
                while count.lock().unwrap()[1] == 0 { assert!(started.elapsed() < Duration::from_secs(2)); thread::sleep(Duration::from_millis(1)); }
            });
        });
        let (addr, count) = plays(&after_head(&length, &["ab"], 0), false);
        block_on(async {
            let (mut client, _task) = served_by(&passing(addr, OFF)).await;
            client.write_all(HTTP11.as_bytes()).await.unwrap();
            assert!(client.read(&mut [0; 512]).await.unwrap() > 0);
            client.shutdown().await.unwrap();
            assert_eq!(within(Some(Duration::from_secs(1)), client.read(&mut [0; 512])).await.unwrap().unwrap(), 0);
        });
        let (stuck, stuck_count) = plays(&after_head(&length, &[&big, &big], 0), false);
        block_on(async {
            let (mut client, task) = served_by(&passing(stuck, "send_timeout 1s;")).await;
            client.write_all(HTTP11.as_bytes()).await.unwrap();
            within(Some(Duration::from_secs(3)), task).await.unwrap().unwrap();
        });
        while count.lock().unwrap()[1] + stuck_count.lock().unwrap()[1] < 2 { thread::sleep(Duration::from_millis(1)); }
    }

    async fn got_late(http: &str, request: &str, until: impl Fn() -> bool) -> Vec<u8> {
        let (mut client, task) = served_by(http).await;
        client.write_all(request.as_bytes()).await.unwrap();
        let (started, mut got) = (Instant::now(), Vec::new());
        while !until() {
            assert!(started.elapsed() < Duration::from_secs(8), "{http}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let _ = within(Some(Duration::from_secs(8)), client.read_to_end(&mut got)).await.unwrap();
        drop(client);
        within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        got
    }

    fn data_of(got: &[u8]) -> (Vec<u8>, bool) {
        let end = head_end(got).unwrap();
        let (head, mut data, mut whole) = (String::from_utf8_lossy(&got[..end]).to_string(), Vec::new(), true);
        if head.contains("chunked") { whole = matches!(Body::new(None, true).take(&got[end..], &mut data), Came::Whole { .. }); } else { data = got[end..].to_vec(); }
        if head.contains("gzip") {
            let (mut coder, mut plain) = (Coder::gunzip(), Vec::new());
            while !coder.code(&data, false, false).unwrap() {
                plain.extend_from_slice(coder.ready());
                coder.written();
            }
            plain.extend_from_slice(coder.ready());
            data = plain;
        }
        (data, whole)
    }

    fn much() -> Vec<u8> {
        (0..1_500_000).flat_map(|i| format!("{i:010}\n").into_bytes()).collect()
    }

    #[test]
    fn slow_clients_do_not_hold_servers_back() {
        let _busy = serving_on();
        let (log, data) = (log_path("behind"), much());
        let dir = std::env::temp_dir().join(format!("twinx-behind-files-{}", std::process::id()));
        let length = LENGTH.replace("30000", &data.len().to_string());
        let chunks: Vec<u8> = data.chunks(10_000).flat_map(|d| [format!("{:x}\r\n", d.len()).as_bytes(), d, b"\r\n"].concat()).chain(*b"0\r\n\r\n").collect();
        let (with_length, in_chunks, to_end) = ([length.as_bytes(), &data].concat(), [CHUNKED.as_bytes(), &chunks].concat(), [DELIMITED.as_bytes(), &data].concat());
        let gzip = HTTP11.replacen("\r\n\r\n", "\r\nAccept-Encoding: gzip\r\n\r\n", 1);
        for (answer, closes, directives, request) in [
            (&with_length, false, "", HTTP11),
            (&with_length, false, "proxy_buffers 4 16k; proxy_buffer_size 2k;", HTTP11),
            (&with_length, false, "proxy_temp_file_write_size 4k; add_trailer X 1;", HTTP11),
            (&with_length, false, "limit_rate 100; limit_rate_after 4m; send_timeout 1s;", HTTP10),
            (&in_chunks, false, "", HTTP11),
            (&in_chunks, false, "proxy_limit_rate 100m;", HTTP10),
            (&to_end, true, "", HTTP11),
            (&with_length, false, "gzip on;", &gzip),
        ] {
            let (addr, count) = plays(&vec![(0, answer.clone())], closes);
            let http = passing(addr, &format!("proxy_temp_path {} 1 2; access_log {} f; {directives}", dir.display(), log.display()));
            let paced = directives.starts_with("limit");
            block_on(async {
                let got = if paced {
                    let (mut client, _task) = served_by(&http).await;
                    client.write_all(request.as_bytes()).await.unwrap();
                    while count.lock().unwrap()[2] == 0 { tokio::time::sleep(Duration::from_millis(2)).await; }
                    return
                } else {
                    got_late(&http, request, || count.lock().unwrap()[2] == 1).await
                };
                let (got, whole) = data_of(&got);
                assert!(whole && got == data, "{directives} {} {}", got.len(), data.len());
                let received = answer.len() - head_end(answer).unwrap();
                assert!(logged(&log).contains(&format!(" 200 {received} {} ", answer.len())));
            });
            assert_eq!(count.lock().unwrap()[0], 1);
        }
        let long: String = (0..120_000).map(|i| format!("{:-<300}{i}\n", "")).collect();
        let parts: Vec<&str> = long.as_bytes().chunks(100_000).map(|c| std::str::from_utf8(c).unwrap()).collect();
        let one = member(&parts).concat();
        assert!(one.len() > 300_000 && one.len() * 30 < long.len(), "{} {}", one.len(), long.len());
        let coded = LENGTH.replace("30000", &one.len().to_string()).replace("Content-Type", "Content-Encoding: gzip\r\nContent-Type");
        let (addr, _count) = plays(&vec![(0, [coded.as_bytes(), &one].concat())], false);
        let http = passing(addr, &format!("proxy_temp_path {}; proxy_max_temp_file_size 4k; gunzip on; limit_rate 100m;", dir.display()));
        let (got, whole) = data_of(&block_on(got_late(&http, HTTP11, || true)));
        assert!(got == long.as_bytes() && whole, "{} {} {:?}", got.len(), long.len(), got.iter().zip(long.as_bytes()).position(|(a, b)| a != b));
        at_once(["proxy_max_temp_file_size 0;", "proxy_max_temp_file_size 16k;", OFF], |directives| {
            let (addr, count) = plays(&vec![(0, with_length.clone())], false);
            let http = passing(addr, &format!("proxy_temp_path {}; {directives}", dir.display()));
            let started = Instant::now();
            let got = block_on(got_late(&http, HTTP11, || started.elapsed() > Duration::from_millis(400) && count.lock().unwrap()[0] == 1));
            assert!(data_of(&got) == (data.clone(), true) && count.lock().unwrap()[2] == 1);
            let (addr, count) = plays(&vec![(0, with_length.clone())], false);
            block_on(async {
                let (mut client, _task) = served_by(&passing(addr, directives)).await;
                client.write_all(HTTP11.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert_eq!(*count.lock().unwrap(), [1, 0, 0], "{directives}");
            });
        });
        assert!(dir.exists());
        fn files(dir: &std::path::Path) -> usize {
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()).map(|e| if e.file_type().unwrap().is_dir() { files(&e.path()) } else { 1 }).sum()
        }
        assert_eq!(files(&dir), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn answers_that_fail_while_the_client_is_behind() {
        let _busy = serving_on();
        let data = much();
        let length = LENGTH.replace("30000", "60000000");
        let big = [length.as_bytes(), &data].concat();
        let chunk = [CHUNKED.as_bytes(), format!("{:x}\r\n", data.len()).as_bytes(), &data, b"\r\n"].concat();
        at_once([
            (vec![(0, big.clone()), (50, Vec::new())], true, true),
            (vec![(0, chunk.clone()), (50, Vec::new())], true, true),
            (vec![(0, big.clone())], false, false),
            (vec![(0, chunk.clone())], false, false),
            (vec![(0, chunk.clone()), (50, b"zz\r\nzzzz".to_vec())], false, false),
        ], |(pieces, closes, all)| {
            let log = log_path("behind-cut");
            let malformed = pieces.last().unwrap().1.starts_with(b"zz");
            let (addr, count) = plays(&pieces, closes);
            let http = passing(addr, &format!("proxy_read_timeout 1s; access_log {} f;", log.display()));
            let done = || { let c = count.lock().unwrap(); c[2] == 1 && (all || c[1] == 1) };
            let got = block_on(async {
                let (mut client, task) = served_by(&http).await;
                client.write_all(HTTP11.as_bytes()).await.unwrap();
                let (started, mut got) = (Instant::now(), Vec::new());
                while !done() {
                    assert!(started.elapsed() < Duration::from_secs(8));
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                if all { tokio::time::sleep(Duration::from_millis(150)).await; }
                if malformed { while !task.is_finished() { tokio::time::sleep(Duration::from_millis(2)).await; } }
                let _ = client.read_to_end(&mut got).await;
                got
            });
            let (got, _) = data_of(&got);
            assert!(data.starts_with(&got) && (got.len() == data.len()) == all, "{} {} {all}", got.len(), data.len());
            let text = logged(&log);
            assert!(text.starts_with("200 ") && text.contains(&format!(" 200 {} ", pieces.iter().map(|p| p.1.len()).sum::<usize>() - head_end(&pieces[0].1).unwrap())), "{text}");
        });
    }

    #[test]
    fn files_of_answers_are_logged() {
        let _busy = serving_on();
        let (errors, data) = (log_path("spool-errors"), much());
        let dir = std::env::temp_dir().join(format!("twinx-logged-{}", std::process::id()));
        let length = LENGTH.replace("30000", &data.len().to_string());
        let request = "GET /a?b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        let run = |level: &str, fails: bool| {
            let (addr, count) = plays(&vec![(0, [length.as_bytes(), &data].concat())], false);
            let http = passing(addr, &format!("proxy_temp_path {}; error_log {} {level};", dir.display(), errors.display()));
            let got = block_on(got_late(&http, request, || count.lock().unwrap()[if fails { 1 } else { 2 }] == 1));
            let (got, _) = data_of(&got);
            assert!(data.starts_with(&got) && (got.len() < data.len()) == fails);
            (addr, logged(&errors))
        };
        let (addr, text) = run("warn", false);
        let start = format!(" [warn] {}#0: an upstream response is buffered to a temporary file {}/00", std::process::id(), dir.display());
        let end = format!(", request: \"GET /a?b HTTP/1.1\", upstream: \"http://{addr}/a?b\", host: \"h\"\n");
        assert!(text.lines().count() == 1 && text.contains(&start) && text.contains(" while reading upstream, client: 127.0.0.1, server: ") && text.ends_with(&end), "{text}");
        assert_eq!(run("error", false).1, "");
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, "").unwrap();
        for level in ["", "crit"] {
            let text = run(level, true).1;
            assert!(text.lines().count() == 1 && text.contains(&format!(" [crit] {}#0: open() \"{}/00", std::process::id(), dir.display())) && text.contains("\" failed (20: Not a directory) while reading upstream, client: 127.0.0.1"), "{text}");
        }
        assert_eq!(run("alert", true).1, "");
        std::fs::remove_file(&dir).unwrap();
    }

    fn messages(log: &std::path::Path) -> Vec<String> {
        logged(log).lines().map(|l| {
            let (level, msg) = (l.split(['[', ']']).nth(1).unwrap(), l.split_once("#0: ").unwrap().1);
            format!("{level} {}", msg.split(", client: 127.0.0.1, server: ").next().unwrap())
        }).collect()
    }

    #[test]
    fn failures_of_servers_are_logged() {
        let _busy = serving_on();
        let errors = log_path("failures");
        const HEAD: &str = "HTTP/1.1 200 OK\r\n";
        let head = |headers: &str| format!("{HEAD}{headers}\r\n\r\n");
        for (pieces, directives, want) in [
            (vec![], "", "error upstream prematurely closed connection while reading response header from upstream"),
            (vec![HEAD.to_string()], "", "error upstream prematurely closed connection while reading response header from upstream"),
            (vec![head(&format!("X: {}", "a".repeat(5000)))], "", "error upstream sent too big header while reading response header from upstream"),
            (vec![head(" Bad: x")], "", "error upstream sent invalid header: \"\\x20...\" while reading response header from upstream"),
            (vec![head("Good: x\r\nB\u{1}d: x")], "", "error upstream sent invalid header: \"B\\x01...\" while reading response header from upstream"),
            (vec![head("\r")], "", "error upstream sent invalid header: \"\\x0d...\" while reading response header from upstream"),
            (vec!["HTTP/1.1 103 E\r\nA\u{1}: b\r\n\r\n".to_string() + &head("X: a")], "", "error upstream sent invalid header: \"A\\x01...\" while reading response header from upstream"),
            (vec!["HTTP/1.0 103 E\r\n\r\n".to_string() + &head("X: a")], "", "error upstream sent HTTP/1.0 response with early hints while reading response header from upstream"),
            (vec![head("X: a\0b")], "", "error upstream sent invalid header: \"X: a\\x00...\" while reading response header from upstream"),
            (vec!["HTTP/1.1 abc\r\n\r\n".to_string()], "", "error upstream sent no valid HTTP/1.0 header while reading response header from upstream"),
            (vec![head("Content-Length: 5\r\ncontent-length: 6")], "", "error upstream sent duplicate header line: \"content-length: 6\", previous value: \"Content-Length: 5\" while reading response header from upstream"),
            (vec![head("Transfer-Encoding: chunked\r\nContent-Length: 5")], "", "error upstream sent \"Content-Length\" and \"Transfer-Encoding\" headers at the same time while reading response header from upstream"),
            (vec![head("Content-Length: 5x")], "", "error upstream sent invalid \"Content-Length\" header: \"Content-Length: 5x\" while reading response header from upstream"),
            (vec![head("Transfer-Encoding: gzip")], "", "error upstream sent unknown \"Transfer-Encoding\": \"gzip\" while reading response header from upstream"),
            (vec![head("Content-Length: 10"), "ab".to_string()], "", "error upstream prematurely closed connection while reading upstream"),
            (vec![head("Content-Length: 10"), "ab".to_string()], OFF, "error upstream prematurely closed connection while reading upstream"),
            (vec![CHUNKED.to_string(), chunk_of("ab")], "proxy_limit_rate 1m;", "error upstream prematurely closed connection while reading upstream"),
            (vec![CHUNKED.to_string() + "zz\r\n"], "", "error upstream sent invalid chunked response while reading upstream"),
            (vec![CHUNKED.to_string() + "zz\r\n"], OFF, "error upstream sent invalid chunked response while reading response header from upstream"),
            (vec![CHUNKED.to_string(), chunk_of("ab"), "zz\r\n".to_string()], OFF, "error upstream sent invalid chunked response while reading upstream"),
            (vec![head("Content-Length: 2") + "abc"], "", "warn upstream sent more data than specified in \"Content-Length\" header while reading upstream"),
            (vec![head("Content-Length: 2") + "abc"], OFF, "warn upstream sent more data than specified in \"Content-Length\" header while reading response header from upstream"),
            (vec![head("Content-Length: 0") + "abc"], "", "warn upstream sent more data than specified in \"Content-Length\" header while reading upstream"),
            (vec![CHUNKED.to_string() + &chunk_of("ab") + "0\r\n\r\nx"], "", "warn upstream sent data after final chunk while reading upstream"),
            (vec![head("Content-Length: 2") + "ab"], "", ""),
            (vec![head("Content-Length: 2") + "ab"], OFF, ""),
            (vec![CHUNKED.to_string() + &chunk_of("ab") + "0\r\n\r\n"], "", ""),
            (vec!["HTTP/1.1 204 No Content\r\n\r\n".to_string()], "", ""),
        ] {
            let pieces = pieces.into_iter().enumerate().map(|(i, p)| (if i > 0 { 60 } else { 0 }, p.into_bytes())).collect();
            let (addr, count) = plays(&pieces, true);
            block_on(arrivals(&passing(addr, &format!("{directives} error_log {} info;", errors.display())), HTTP11));
            let got = messages(&errors);
            assert_eq!(got, if want.is_empty() { vec![] } else { vec![want.to_string()] }, "{pieces:?} {directives}");
            assert_eq!(count.lock().unwrap()[0], 1);
        }
        let (addr, _count) = plays(&vec![], true);
        block_on(arrivals(&passing(addr, &format!("error_log {};", errors.display())), "GET /a?b HTTP/1.0\r\nHost: h:81\r\n\r\n"));
        let text = logged(&errors);
        assert!(text.ends_with(&format!(", client: 127.0.0.1, server: , request: \"GET /a?b HTTP/1.0\", upstream: \"http://{addr}/a?b\", host: \"h:81\"\n")), "{text}");
    }

    #[test]
    fn failures_to_reach_servers_are_logged() {
        let _busy = serving_on();
        let bound = [(); 2].map(|_| socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap());
        let [a, b] = [0, 1].map(|i| {
            bound[i].bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
            bound[i].local_addr().unwrap().as_socket().unwrap()
        });
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}", "x".repeat(10));
        let ((silent, _one), (resets, _two), (late, _three)) = (failing("", false), failing("", true), failing(&answer, false));
        let refused = "error connect() failed (111: Connection refused) while connecting to upstream";
        let disabled = "warn upstream server temporarily disabled while connecting to upstream";
        at_once([
            (format!("server {a};"), vec![refused]),
            (format!("server {a}; server {b};"), vec![refused, disabled, refused, disabled]),
            (format!("server {a} max_fails=0; server {b} max_fails=0;"), vec![refused, refused]),
            (format!("server {a} down;"), vec!["error no live upstreams while connecting to upstream"]),
            (format!("server {silent};"), vec!["error upstream timed out (110: Connection timed out) while reading response header from upstream"]),
            (format!("server {resets};"), vec!["error recv() failed (104: Connection reset by peer) while reading response header from upstream"]),
            (format!("server {late};"), vec!["error upstream timed out (110: Connection timed out) while reading upstream"]),
        ], |(servers, want)| {
            let errors = log_path("unreached");
            let http = format!("upstream u {{ {servers} }} server {{ proxy_read_timeout 1s; location / {{ proxy_pass http://u/x/; error_log {} warn; }} }}", errors.display());
            block_on(arrivals(&http, HTTP11));
            let text = std::fs::read_to_string(&errors).unwrap();
            if want[0].contains("no live") { assert!(text.contains(", upstream: \"http://u/x/\", host: "), "{text}"); }
            assert_eq!(messages(&errors), want, "{servers}");
        });
    }

    #[test]
    fn fastcgi_and_memcached_log_that_no_server_is_live() {
        let _busy = serving_on();
        let bound = [(); 2].map(|_| socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap());
        let [a, b] = [0, 1].map(|i| {
            bound[i].bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
            bound[i].local_addr().unwrap().as_socket().unwrap()
        });
        let refused = "error connect() failed (111: Connection refused) while connecting to upstream";
        let none = "error no live upstreams while connecting to upstream";
        let refusing = format!("server {a} max_fails=0; server {b} max_fails=0;");
        for (pass, scheme) in [("fastcgi_pass u;", "fastcgi"), ("set $to u; fastcgi_pass $to;", "fastcgi"), ("set $memcached_key k; memcached_pass u;", "memcached")] {
            for (servers, more, want) in [
                (&format!("server {a} down; server {b} down;"), String::new(), vec![none]),
                (&refusing, String::new(), vec![refused, refused]),
                (&refusing, format!("{scheme}_next_upstream_tries 1;"), vec![refused]),
            ] {
                let errors = log_path("none-live");
                let http = format!("upstream u {{ {servers} }} server {{ location / {{ {pass} {more} error_log {} error; }} }}", errors.display());
                let got = block_on(arrivals(&http, HTTP11));
                assert!(got[0].1.starts_with("HTTP/1.1 502 "), "{got:?}");
                let text = std::fs::read_to_string(&errors).unwrap();
                assert_eq!(messages(&errors), want, "{pass} {servers} {more}");
                assert_eq!(text.contains(&format!(", upstream: \"{scheme}://u\", host: ")), want == [none], "{text}");
            }
        }
    }

    #[test]
    fn clients_that_send_nothing_until_the_header_timeout_are_logged() {
        let _busy = serving_on();
        let errors = log_path("waiting");
        block_on(async {
            let (client, task) = served_by(&format!("client_header_timeout 200ms; error_log {} info; server {{ location / {{ return 200; }} }}", errors.display())).await;
            within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            drop(client);
        });
        let text = logged(&errors);
        assert!(text.contains(" [info] ") && text.ends_with("#0: client timed out (110: Connection timed out) while waiting for request, client: 127.0.0.1, server: 127.0.0.1:80\n"), "{text}");
        assert_eq!(text.lines().count(), 1, "{text}");
    }

    #[test]
    fn proxy_protocol_headers_and_first_request_heads_share_one_header_timeout() {
        let _busy = serving_on();
        block_on(async {
            let begun = Instant::now();
            let (mut client, task) = served_by("client_header_timeout 2s; server { listen 127.0.0.1:80 proxy_protocol; location / { return 200; } }").await;
            for (after, piece) in [(0, &b"PROXY TCP4 "[..]), (1400, &b"192.0.2.1 192.0.2.2 1 2\r\n"[..]), (100, &b"GET / HTTP/1.1\r\n"[..]), (100, &b"Host: a\r\n"[..])] {
                tokio::time::sleep(Duration::from_millis(after)).await;
                client.write_all(piece).await.unwrap();
            }
            let mut answer = Vec::new();
            let closed = within(Some(Duration::from_secs(3)), client.read_to_end(&mut answer)).await.is_some();
            let took = begun.elapsed();
            drop(client);
            within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            assert!(closed && !String::from_utf8_lossy(&answer).contains(" 200 "), "{}", String::from_utf8_lossy(&answer));
            assert!(took >= Duration::from_millis(1800) && took < Duration::from_millis(3000), "{took:?}");
        });
    }

    #[test]
    fn proxy_protocol_headers_split_at_any_byte_are_read_before_plain_and_tls_requests() {
        let _busy = serving_on();
        let dir = crate::tls::tests::dir();
        const HEAD: &[u8] = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n";
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        block_on(async {
            for ssl in ["", "ssl"] {
                let text = format!("events {{ }} http {{ server {{ listen 127.0.0.1:80 proxy_protocol {ssl}; ssl_certificate c.pem; ssl_certificate_key k.pem; location / {{ return 200 \"$proxy_protocol_addr $request_length $pipe $connection_requests\"; }} }} }}");
                let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap());
                let mut tasks = Vec::new();
                for at in 0..=HEAD.len() {
                    let config = config.clone();
                    tasks.push(crate::clock::spawn_local(async move {
                        let (Stream::Tcp(stream), mut client) = pair().await else { unreachable!() };
                        let addr = "127.0.0.1:80".parse().unwrap();
                        let task = crate::clock::spawn_local(serving(config, stream, !ssl.is_empty(), (addr, addr, (addr, 1 << 40 | at as u64)), Busy::new()));
                        client.write_all(&HEAD[..at]).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        let mut answer = Vec::new();
                        if ssl.is_empty() {
                            client.write_all(&[&HEAD[at..], REQUEST].concat()).await.unwrap();
                            client.read_to_end(&mut answer).await.unwrap();
                        } else {
                            client.write_all(&HEAD[at..]).await.unwrap();
                            let tls = crate::tls::client((true, false, [true, true]), None, None).unwrap();
                            let mut client = crate::tls::connect(client, (addr.ip(), Some("localhost")), Duration::from_secs(5), &tls).await.unwrap();
                            client.write_all(REQUEST).await.unwrap();
                            let _ = client.read_to_end(&mut answer).await;
                        }
                        task.await.unwrap();
                        String::from_utf8(answer).unwrap()
                    }));
                }
                for (at, task) in tasks.into_iter().enumerate() {
                    let answer = task.await.unwrap();
                    assert!(answer.ends_with(&format!("\r\n\r\n192.0.2.1 {} . 1", REQUEST.len())), "{ssl} {at} {answer}");
                }
            }
        });
    }

    #[test]
    fn an_http2_preface_may_follow_a_proxy_protocol_header_at_once() {
        let _busy = serving_on();
        block_on(async {
            let (mut client, task) = served_by("server { listen 127.0.0.1:80 proxy_protocol; http2 on; location / { return 200; } }").await;
            client.write_all(&[b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n", crate::h2::PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0]].concat()).await.unwrap();
            let mut frame = [0; 9];
            within(Some(Duration::from_secs(5)), client.read_exact(&mut frame)).await.unwrap().unwrap();
            assert_eq!(frame[3], 4);
            drop(client);
            within(Some(Duration::from_secs(5)), task).await.unwrap().unwrap();
        });
    }

    #[test]
    fn later_request_heads_are_timed_by_the_server_sni_chose() {
        let _busy = serving_on();
        for (default, sni, keepalive) in [("200ms", "10s", false), ("10s", "200ms", true)] {
            block_on(async {
                let text = format!("events {{ }} http {{ server {{ listen 127.0.0.1:8443; client_header_timeout {default}; location / {{ return 200; }} }} server {{ listen 127.0.0.1:8443; server_name sni; client_header_timeout {sni}; location / {{ return 200; }} }} }}");
                let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                let (stream, mut client) = pair().await;
                let (addr, ssl) = ("127.0.0.1:8443".parse().unwrap(), Arc::new(crate::tls::Session { server_name: "sni".into(), ..Default::default() }));
                let task = crate::clock::spawn_local(async move { connection(config, stream, (addr, addr, (addr, 0), Some(ssl)), Busy::new(), None, Vec::new(), None).await });
                if keepalive { client.write_all(b"GET / HTTP/1.1\r\nHost: sni\r\n\r\n").await.unwrap(); }
                client.write_all(b"GET /x").await.unwrap();
                let mut answer = Vec::new();
                let closed = within(Some(Duration::from_secs(3)), client.read_to_end(&mut answer)).await.is_some();
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
                assert!(closed, "{default} {sni}");
                assert_eq!(String::from_utf8_lossy(&answer).matches("HTTP/1.1 200").count(), usize::from(keepalive), "{default} {sni}");
            });
        }
    }

    #[test]
    fn header_timeouts_on_pipelined_request_lines_say_pipelined() {
        let _busy = serving_on();
        for (sent, action) in [(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /x"[..], "pipelined request line"), (&b"GET /x"[..], "request line")] {
            let errors = log_path("pipelined");
            block_on(async {
                let (mut client, task) = served_by(&format!("client_header_timeout 200ms; error_log {} info; server {{ location / {{ return 200; }} }}", errors.display())).await;
                client.write_all(sent).await.unwrap();
                let mut answer = Vec::new();
                let _ = within(Some(Duration::from_secs(2)), client.read_to_end(&mut answer)).await;
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
            let text = logged(&errors);
            assert!(text.contains(&format!("#0: client timed out (110: Connection timed out) while reading client {action}, client: 127.0.0.1, ")), "{text}");
            assert_eq!(text.matches("client timed out").count(), 1, "{text}");
        }
    }

    #[test]
    fn clients_that_go_away_are_logged() {
        let _busy = serving_on();
        let errors = log_path("gone-errors");
        let gone = "info epoll_wait() reported that client prematurely closed connection, so upstream connection is closed too while ";
        let answer = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        for (answer, action) in [("", "sending request to upstream"), ("HTTP/1.1", "reading response header from upstream"), (answer, "reading upstream")] {
            let (addr, _count) = failing(answer, false);
            block_on(async {
                let (mut client, task) = served_by(&passing(addr, &format!("error_log {} info;", errors.display()))).await;
                client.write_all(HTTP11.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
            assert_eq!(messages(&errors), [format!("{gone}{action}")]);
        }
    }

    #[test]
    fn clients_of_what_may_be_cached_do_not_end_the_wait() {
        let _busy = serving_on();
        let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_bytes().to_vec();
        for (cache, at_least) in [(true, 400), (false, 0)] {
            let (addr, _counts) = plays(&vec![(400, answer.clone())], true);
            let dir = log_path("gone-cache");
            let directives = if cache { "proxy_cache z; proxy_cache_valid 200 1m;" } else { "" };
            let http = format!("proxy_cache_path {} keys_zone=z:1m; {}", dir.display(), passing(addr, directives));
            let took = block_on(async {
                let (mut client, task) = served_by(&http).await;
                let started = Instant::now();
                client.write_all(HTTP11.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
                started.elapsed().as_millis()
            });
            assert!(took >= at_least && (cache || took < 400), "{cache} {took}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn only_requests_that_may_be_cached_lose_their_conditions() {
        let _busy = serving_on();
        let (addr, came) = answering("");
        let dir = log_path("methods-cache");
        let text = format!("http {{ proxy_cache_path {} keys_zone=z:1m; proxy_cache z; proxy_cache_valid 200 1m; server {{ location / {{ proxy_pass http://{addr}; }} }} }}", dir.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = listener.local_addr().unwrap();
            let tasks = accept(config, vec![(listener, to, Module::Http)], 0).unwrap();
            for method in ["POST", "GET"] {
                let mut client = tokio::net::TcpStream::connect(to).await.unwrap();
                let req = format!("{method} /{method} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nIf-Match: \"d\"\r\nRange: bytes=0-1\r\nContent-Length: 0\r\n\r\n");
                client.write_all(req.as_bytes()).await.unwrap();
                within(Some(Duration::from_secs(2)), client.read_to_end(&mut Vec::new())).await.unwrap().unwrap();
            }
            tasks.iter().for_each(JoinHandle::abort);
        });
        let _ = std::fs::remove_dir_all(&dir);
        let came = came.lock().unwrap();
        assert!(came[0].1.starts_with("POST ") && came[0].1.contains("\r\nIf-Match: \"d\"\r\n") && came[0].1.contains("\r\nRange: bytes=0-1\r\n"), "{}", came[0].1);
        assert!(came[1].1.starts_with("GET ") && !came[1].1.contains("If-Match") && !came[1].1.contains("Range"), "{}", came[1].1);
    }

    fn cached_as_asked(addr: SocketAddr, name: &str, uris: &[&str]) -> Vec<(u128, String)> {
        let dir = log_path(name);
        let text = format!("http {{ proxy_cache_path {} keys_zone=z:1m; proxy_cache z; proxy_cache_valid 200 1m; server {{ location / {{ proxy_pass http://{addr}; }} }} }}", dir.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        let got = block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = listener.local_addr().unwrap();
            let tasks = accept(config, vec![(listener, to, Module::Http)], 0).unwrap();
            let mut got = Vec::new();
            for uri in uris {
                let mut client = tokio::net::TcpStream::connect(to).await.unwrap();
                client.write_all(format!("GET {} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", uri.trim_end_matches('!')).as_bytes()).await.unwrap();
                let (started, mut text, mut buf) = (Instant::now(), Vec::new(), [0; 4096]);
                let first = |text: &[u8]| text.windows(2).any(|w| w == b"ab");
                while !(uri.ends_with('!') && first(&text)) {
                    match within(Some(Duration::from_secs(4)), client.read(&mut buf)).await.unwrap().unwrap() { 0 => break, n => text.extend_from_slice(&buf[..n]) }
                    if first(&text) && got.is_empty() { got.push((started.elapsed().as_millis(), String::new())); }
                }
                got.push((started.elapsed().as_millis(), undated(&text)));
                if uri.ends_with('!') { drop(client); tokio::time::sleep(Duration::from_millis(800)).await; }
            }
            tasks.iter().for_each(JoinHandle::abort);
            got
        });
        let _ = std::fs::remove_dir_all(&dir);
        got
    }

    #[test]
    fn answers_nginx_holds_to_their_end_are_stored_before_it() {
        assert!(ends_after_the_store(false, 1459, 1460) && ends_after_the_store(true, 100_000, 1460) && ends_after_the_store(true, 5, 0));
        assert!(!ends_after_the_store(false, 1460, 1460) && !ends_after_the_store(false, 1, 0));
    }

    #[test]
    fn answers_being_cached_are_sent_as_they_come() {
        let _busy = serving_on();
        let (addr, counts) = plays(&after_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &["2\r\nab\r\n", "2\r\ncd\r\n0\r\n\r\n"], 500), true);
        let got = cached_as_asked(addr, "streamed-cache", &["/", "/"]);
        assert!(got[0].0 < 400 && got[1].0 >= 500 && got[1].1.ends_with("\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"), "{got:?}");
        assert!(got[2].1.ends_with("\r\n\r\n4\r\nabcd\r\n0\r\n\r\n") && got[2].0 < 400, "{got:?}");
        assert_eq!(counts.lock().unwrap()[0], 1);
    }

    #[test]
    fn answers_being_cached_are_kept_when_the_client_goes_away() {
        let _busy = serving_on();
        let (addr, counts) = plays(&after_head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &["2\r\nab\r\n", "2\r\ncd\r\n0\r\n\r\n"], 300), true);
        let got = cached_as_asked(addr, "gone-cache-body", &["/!", "/"]);
        assert!(got[2].1.contains("\r\n\r\n4\r\nabcd\r\n0\r\n\r\n"), "{got:?}");
        assert_eq!(counts.lock().unwrap()[0], 1);
    }

    #[test]
    fn second_etags_and_last_modified_times_are_ignored() {
        let _busy = serving_on();
        let (addr, _counts) = plays(&vec![(0, b"HTTP/1.1 200 OK\r\nETag: \"e\"\r\nETag: \"f\"\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\nLast-Modified: Mon, 07 Nov 1994 08:49:37 GMT\r\nContent-Length: 2\r\n\r\nab".to_vec())], true);
        let got = cached_as_asked(addr, "etags-cache", &["/", "/"]);
        for (_, text) in &got[1..] {
            assert!(text.contains("\r\nETag: \"e\"\r\n") && !text.contains("\"f\"") && text.contains("06 Nov") && !text.contains("07 Nov"), "{text}");
        }
    }

    #[test]
    fn kept_answers_are_sent_at_their_x_accel_limit_rate() {
        let _busy = serving_on();
        let body = "x".repeat(2000);
        let (addr, counts) = plays(&vec![(0, format!("HTTP/1.1 200 OK\r\nX-Accel-Limit-Rate: 1000\r\nContent-Length: 2000\r\n\r\nab{}", &body[2..]).into_bytes())], true);
        let got = cached_as_asked(addr, "rate-cache", &["/", "/"]);
        let hit = got.last().unwrap();
        assert!(hit.0 >= 700 && hit.1.ends_with(&body[2..]), "{:?}", got.iter().map(|g| g.0).collect::<Vec<_>>());
        assert_eq!(counts.lock().unwrap()[0], 1);
    }

    #[test]
    fn locations_passing_to_the_same_url_share_what_is_kept() {
        let _busy = serving_on();
        let (addr, counts) = plays(&vec![(0, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec())], true);
        let dir = log_path("key-cache");
        let at = |l: &str| format!("location /{l}/ {{ proxy_pass http://{addr}/x/; }}");
        let text = format!("http {{ proxy_cache_path {} keys_zone=z:1m; proxy_cache z; proxy_cache_valid 200 1m; server {{ {} {} location / {{ proxy_pass http://{addr}; }} }} }}", dir.display(), at("one"), at("two"));
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = listener.local_addr().unwrap();
            let tasks = accept(config, vec![(listener, to, Module::Http)], 0).unwrap();
            for uri in ["/one/a", "/two/a", "/x/a", "/two/a?b", "/one/a?b"] {
                let mut client = tokio::net::TcpStream::connect(to).await.unwrap();
                client.write_all(format!("GET {uri} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                within(Some(Duration::from_secs(2)), client.read_to_end(&mut Vec::new())).await.unwrap().unwrap();
            }
            tasks.iter().for_each(JoinHandle::abort);
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(counts.lock().unwrap()[0], 2);
    }

    #[test]
    fn what_is_kept_is_given_as_it_came() {
        let _busy = serving_on();
        let (addr, _counts) = plays(&vec![(0, format!("HTTP/1.1 200 All Fine\r\nX-A: a\r\nTransfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n", chunk_of("ok")).into_bytes())], true);
        let dir = log_path("unknown-cache");
        let text = format!("http {{ proxy_cache_path {} keys_zone=z:1m; {} }}", dir.display(), passing(addr, "proxy_cache z; proxy_cache_valid 200 1m; add_header X-U $upstream_http_x_a;"));
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        let answers = block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = listener.local_addr().unwrap();
            let tasks = accept(config, vec![(listener, to, Module::Http)], 0).unwrap();
            let mut answers = Vec::new();
            for _ in 0..2 {
                let mut client = tokio::net::TcpStream::connect(to).await.unwrap();
                client.write_all(HTTP11.as_bytes()).await.unwrap();
                let mut text = Vec::new();
                within(Some(Duration::from_secs(2)), client.read_to_end(&mut text)).await.unwrap().unwrap();
                answers.push(undated(&text));
            }
            tasks.iter().for_each(JoinHandle::abort);
            answers
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert!(answers.iter().all(|a| a.starts_with("HTTP/1.1 200 All Fine\r\n") && a.contains("X-U: a\r\n") && a.contains("Transfer-Encoding: chunked\r\n") && !a.contains("Content-Length") && a.ends_with(&format!("{}0\r\n\r\n", chunk_of("ok")))), "{answers:?}");
    }

    #[test]
    fn connections_have_numbers_in_the_log_in_its_own_process() {
        let _alone = alone();
        let errors = log_path("numbers");
        let (addr, _count) = plays(&vec![], true);
        let text = format!("http {{ error_log {}; server {{ location / {{ proxy_pass http://{addr}; }} }} }}", errors.display());
        let config = Arc::new(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = listener.local_addr().unwrap();
            let tasks = accept(config, vec![(listener, to, Module::Http)], 0).unwrap();
            for _ in 0..2 {
                let mut client = tokio::net::TcpStream::connect(to).await.unwrap();
                client.write_all(HTTP11.as_bytes()).await.unwrap();
                let _ = within(Some(Duration::from_secs(2)), client.read_to_end(&mut Vec::new())).await.unwrap();
            }
            tasks.iter().for_each(JoinHandle::abort);
        });
        let failed = "upstream prematurely closed connection while reading response header from upstream";
        let got = messages(&errors);
        let numbers: Vec<u64> = got.iter().map(|g| g.split(['*', ' ']).nth(2).unwrap().parse().unwrap()).collect();
        assert_eq!(got, numbers.iter().map(|n| format!("error *{n} {failed}")).collect::<Vec<_>>());
        assert_eq!(numbers.len(), 2, "{got:?}");
        assert!(numbers[1] >= numbers[0] + 2, "{numbers:?}");
    }

    #[test]
    fn clients_that_are_behind_may_go_away() {
        let _busy = serving_on();
        let log = log_path("behind-gone");
        let big = [LENGTH.replace("30000", "60000000").as_bytes(), &much()].concat();
        let whole = [LENGTH.replace("30000", &much().len().to_string()).as_bytes(), &much()].concat();
        for (answer, directives, done) in [(&big, "", 2), (&big, "proxy_max_temp_file_size 0;", 0), (&big, OFF, 0), (&big, "limit_rate 1;", 2), (&whole, "", 2)] {
            for half in [false, true] {
                let (addr, count) = plays(&vec![(0, answer.clone())], false);
                block_on(async {
                    let (mut client, task) = served_by(&passing(addr, &format!("access_log {} f; {directives}", log.display()))).await;
                    client.write_all(HTTP11.as_bytes()).await.unwrap();
                    assert!(client.read(&mut [0; 100]).await.unwrap() > 0);
                    while count.lock().unwrap()[done] == 0 { tokio::time::sleep(Duration::from_millis(2)).await; }
                    if done == 0 { tokio::time::sleep(Duration::from_millis(50)).await; }
                    if half { client.shutdown().await.unwrap(); } else { drop(std::mem::replace(&mut client, tokio::net::TcpStream::connect(addr).await.unwrap())); }
                    let started = Instant::now();
                    while !task.is_finished() && started.elapsed() < Duration::from_secs(5) { tokio::time::sleep(Duration::from_millis(2)).await; }
                    assert!(task.is_finished() && logged(&log).starts_with("200 "), "{directives} {half}");
                });
                let started = Instant::now();
                while answer.len() == big.len() && count.lock().unwrap()[1] == 0 { assert!(started.elapsed() < Duration::from_secs(2)); thread::sleep(Duration::from_millis(1)); }
            }
        }
    }

    #[test]
    fn answers_sent_as_they_come_have_trailers_and_are_logged() {
        let _busy = serving_on();
        let log = log_path("passed");
        let length = LENGTH.replace("30000", "4");
        let in_chunks = head("Transfer-Encoding: chunked\r\n", "close");
        let trailer = "0\r\nX: 4-200\r\n\r\n";
        for (answer, pieces, directives, request, want, body, read) in [
            (&length, &["ab", "cd"][..], "add_trailer X $upstream_response_length-$upstream_status;", HTTP11, in_chunks.clone() + "4\r\nabcd\r\n" + trailer, 24, "4 4-200"),
            (&length, &["ab", "cd"], "proxy_buffering off; add_trailer X $upstream_response_length-$upstream_status;", HTTP11, in_chunks.clone() + "4\r\nabcd\r\n" + trailer, 29, "4 4-200"),
            (&length, &["ab", "cd"], "add_trailer X 1;", HTTP10, head("Content-Length: 4\r\n", "close") + "abcd", 4, "4 -"),
            (&CHUNKED.to_string(), &["2\r\nab\r\n", "2\r\ncd\r\n", "0\r\n\r\n"], "", HTTP11, in_chunks.clone() + "4\r\nabcd\r\n0\r\n\r\n", 19, "19 -"),
            (&CHUNKED.to_string(), &["2\r\nab\r\n", "2\r\ncd\r\n", "0\r\n\r\n"], "", HTTP10, head("", "close") + "abcd", 4, "19 -"),
        ] {
            let (addr, _count) = plays(&after_head(answer, pieces, 40), false);
            let got = block_on(arrivals(&passing(addr, &format!("{directives} access_log {} f;", log.display())), request));
            let got: String = got.into_iter().map(|g| g.1).collect();
            assert_eq!(joined(got.as_bytes()), want);
            let start = head_end(want.as_bytes()).unwrap();
            let (length, trailer) = read.split_once(' ').unwrap();
            assert_eq!(logged(&log), format!("200 {body} {} 200 {length} {} {trailer}\n", start + 37 + body, answer.len() + length.parse::<usize>().unwrap()));
        }
    }

    async fn bytes_arriving(http: &str, request: &str) -> Vec<Vec<u8>> {
        let (mut client, task) = served_by(http).await;
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut all, mut buf) = (Vec::new(), vec![0; 1 << 20]);
        while let n @ 1.. = within(Some(Duration::from_secs(4)), client.read(&mut buf)).await.unwrap().unwrap() { all.push(buf[..n].to_vec()); }
        drop(client);
        within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
        all
    }

    fn opened(got: &[u8]) -> (String, String, bool) {
        if got.is_empty() { return (String::new(), String::new(), false) }
        let (head, mut rest) = got.split_at(head_end(got).unwrap());
        let (head, mut data, mut last) = (undated(head), rest.to_vec(), false);
        if head.contains("Transfer-Encoding: chunked") {
            data.clear();
            while !rest.is_empty() && !last {
                let at = rest.iter().position(|&c| c == b'\n').unwrap() + 1;
                let n = usize::from_str_radix(std::str::from_utf8(&rest[..at - 2]).unwrap(), 16).unwrap();
                data.extend_from_slice(&rest[at..at + n]);
                rest = &rest[at + n + 2..];
                last = n == 0;
            }
        }
        if head.contains("Content-Encoding: gzip") && !data.is_empty() {
            let mut plain = Vec::with_capacity(1 << 20);
            flate2::Decompress::new(false).decompress_vec(&data[10..], &mut plain, flate2::FlushDecompress::None).unwrap();
            data = plain;
        }
        (head, String::from_utf8(data).unwrap(), last)
    }

    pub(crate) const GZ: &str = "Content-Encoding: gzip\r\n";
    const GZIP11: &str = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: gzip\r\n\r\n";

    pub(crate) fn with_length(length: usize, more: &str) -> String {
        LENGTH.replace("30000", &length.to_string()).replacen("\r\n\r\n", &format!("\r\n{more}\r\n"), 1)
    }

    pub(crate) fn member(parts: &[&str]) -> Vec<Vec<u8>> {
        let mut coder = Coder::gzip(None);
        let mut gz: Vec<Vec<u8>> = parts.iter().map(|p| {
            coder.code(p.as_bytes(), true, false).unwrap();
            let part = coder.ready().to_vec();
            coder.written();
            part
        }).collect();
        coder.end().unwrap();
        gz.last_mut().unwrap().extend(coder.ready());
        gz
    }

    pub(crate) fn pieces_after(head: &str, pieces: &[Vec<u8>]) -> Pieces {
        pieces.iter().enumerate().map(|(i, p)| if i == 0 { (0, [head.as_bytes(), p].concat()) } else { (100, p.clone()) }).collect()
    }

    #[test]
    fn what_gzip_changes_is_sent_as_it_comes() {
        let _busy = serving_on();
        let strong = "ETag: \"1-2\"\r\nAccept-Ranges: bytes\r\n";
        let parts = ["one-one-one-one-", "two-two-two-two-", "three-three-threeee"].map(|p| p.repeat(2));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let (plain, raw) = (parts.concat(), parts.iter().map(|p| p.as_bytes().to_vec()).collect::<Vec<_>>());
        let gz = member(&parts);
        let gz_len = gz.iter().map(Vec::len).sum();
        let chunks = |pieces: &[Vec<u8>]| pieces.iter().map(|p| [format!("{:x}\r\n", p.len()).as_bytes(), p, b"\r\n"].concat()).chain([b"0\r\n\r\n".to_vec()]).collect::<Vec<_>>();
        let http10 = GZIP11.replace("1.1", "1.0");
        let in_chunks = head("Transfer-Encoding: chunked\r\n", "close").replace("\r\n\r\n", "\r\nVary: Accept-Encoding\r\n");
        let (recoded, kept) = ("ETag: W/\"1-2\"\r\n", head(&format!("Content-Length: {}\r\n", plain.len()), "close").replace("\r\n\r\n", "\r\nVary: Accept-Encoding\r\n"));
        let css = plain.len().to_string();
        let gzip = "gzip on; gzip_vary on;";
        let gunzip = "gunzip on; gzip_vary on;";
        let (length, chunked) = (with_length(plain.len(), strong), CHUNKED.to_string());
        let (gz_length, gz_chunked) = (with_length(gz_len, &format!("{GZ}{strong}")), CHUNKED.replacen("\r\n\r\n", &format!("\r\n{GZ}\r\n"), 1));
        let delimited = DELIMITED.to_string();
        let none = String::new();
        at_once([
            (&length, raw.clone(), false, format!("{gzip} {OFF}"), GZIP11, format!("{in_chunks}{recoded}{GZ}\r\n"), &[32, 32, 38][..]),
            (&chunked, chunks(&raw), false, format!("{gzip} {OFF}"), GZIP11, format!("{in_chunks}{GZ}\r\n"), &[32, 32, 38]),
            (&delimited, raw.clone(), true, format!("{gzip} {OFF}"), GZIP11, format!("{in_chunks}{GZ}\r\n"), &[32, 32, 38]),
            (&length, raw.clone(), false, gzip.to_string(), GZIP11, format!("{in_chunks}{recoded}{GZ}\r\n"), &[102]),
            (&chunked, chunks(&raw), false, gzip.to_string(), GZIP11, format!("{in_chunks}{GZ}\r\n"), &[102]),
            (&length, raw.clone(), false, format!("gzip on; gzip_http_version 1.0; {OFF}"), &http10, head("", "close").replace("\r\n\r\n", &format!("\r\n{recoded}{GZ}\r\n")), &[32, 32, 38]),
            (&chunked, [vec![Vec::new()], chunks(&raw)].concat(), false, format!("{gzip} {OFF}"), GZIP11, format!("{in_chunks}{GZ}\r\n"), &[0, 32, 32, 38]),
            (&length, raw.clone(), false, format!("{gzip} {OFF}"), HTTP11, format!("{kept}{strong}\r\n"), &[32, 32, 38]),
            (&with_length(plain.len(), "").replace("html", "css"), raw.clone(), false, format!("{gzip} {OFF}"), GZIP11, head(&format!("Content-Length: {css}\r\n"), "close").replace("html", "css"), &[32, 32, 38]),
            (&with_length(19, ""), vec![b"x".repeat(10), b"y".repeat(9)], false, format!("{gzip} {OFF}"), GZIP11, head("Content-Length: 19\r\n", "close"), &[10, 9]),
            (&gz_length, gz.clone(), false, format!("{gunzip} {OFF}"), HTTP11, format!("{in_chunks}{recoded}\r\n"), &[32, 32, 38]),
            (&gz_chunked, chunks(&gz), false, gunzip.to_string(), HTTP11, format!("{in_chunks}\r\n"), &[32, 32, 38]),
            (&gz_length, gz.clone(), false, gunzip.to_string(), HTTP11, format!("{in_chunks}{recoded}\r\n"), &[102]),
            (&gz_length, gz.clone(), false, format!("gunzip on; {OFF}"), HTTP10, head("", "close").replace("\r\n\r\n", &format!("\r\n{recoded}\r\n")), &[32, 32, 38]),
            (&gz_length, gz.clone(), false, format!("{gunzip} {OFF}"), GZIP11, none.clone(), &[]),
        ], |(answer, pieces, closes, directives, request, want, came)| {
            let (addr, _count) = plays(&pieces_after(answer, &pieces), closes);
            let got = block_on(bytes_arriving(&passing(addr, &directives), request));
            let (head, data, last) = opened(&got.concat());
            if want.is_empty() {
                assert!(head.contains("Content-Length") && head.contains(GZ) && head.contains("Vary") && head.contains(strong), "{head}");
                assert_eq!(got.concat()[got[0].len() - gz[0].len()..], gz.concat(), "{head}");
                return;
            }
            assert_eq!((&head, last), (&want, head.contains("chunked")), "{directives} {request}");
            let all = if came.iter().sum::<usize>() == 19 { "x".repeat(10) + &"y".repeat(9) } else { plain.clone() };
            assert_eq!(data, all);
            let (mut sum, mut whole, mut is) = (0, Vec::new(), Vec::new());
            for part in &got {
                whole.extend_from_slice(part);
                let n = opened(&whole).1.len();
                if n > sum || is.is_empty() { is.push(n - sum); }
                sum = n;
            }
            assert_eq!(is, came, "{answer} {directives} {request}");
        });
    }

    #[test]
    fn what_gzip_changes_ends_where_the_answer_does() {
        let _busy = serving_on();
        let (a, b) = ("a".repeat(50), "b".repeat(50));
        let gz = member(&[&a, &b]);
        let whole = gz.concat();
        let (one, two) = (gz[0].clone(), gz[1].clone());
        let bad = [&two[..two.len() - 8], b"12345678"].concat();
        let (long, gz_long) = (with_length(30000, ""), with_length(30000, GZ));
        let exact = |n: usize| with_length(n, GZ);
        let response_end = "inflate() returned -5 on response end";
        let in_chunks = head("Transfer-Encoding: chunked\r\n", "close");
        let compressed = in_chunks.replace("\r\n\r\n", &format!("\r\n{GZ}\r\n"));
        let (half, half_bad) = (exact(one.len() + 1), exact(one.len() + bad.len()));
        let (alone, junk) = (exact(5), exact(whole.len() + 4));
        let raw = [a.as_bytes().to_vec(), b.as_bytes().to_vec(), Vec::new()];
        at_once([
            (&long, raw.to_vec(), true, "gzip on;", GZIP11, &compressed, a.clone() + &b, ""),
            (&long, raw.to_vec(), true, "gzip on; proxy_buffering off;", GZIP11, &compressed, a.clone() + &b, ""),
            (&long, raw[..2].to_vec(), false, "gzip on; proxy_read_timeout 1s;", GZIP11, &compressed, String::new(), ""),
            (&long, raw[..2].to_vec(), false, "gzip on; proxy_read_timeout 1s; proxy_buffering off;", GZIP11, &compressed, a.clone() + &b, ""),
            (&gz_long, vec![one.clone(), Vec::new()], true, "gunzip on;", HTTP11, &in_chunks, a.clone(), ""),
            (&gz_long, vec![one.clone(), Vec::new()], true, "gunzip on; proxy_buffering off;", HTTP11, &in_chunks, a.clone(), ""),
            (&gz_long, vec![one.clone()], false, "gunzip on; proxy_read_timeout 1s;", HTTP11, &in_chunks, String::new(), ""),
            (&half, vec![one.clone(), two[..1].to_vec()], false, "gunzip on;", HTTP11, &in_chunks, a.clone(), response_end),
            (&half, vec![one.clone(), two[..1].to_vec()], false, "gunzip on; proxy_buffering off;", HTTP11, &in_chunks, a.clone(), response_end),
            (&alone, vec![whole[..5].to_vec()], false, "gunzip on;", HTTP11, &String::new(), String::new(), response_end),
            (&alone, vec![whole[..5].to_vec()], false, "gunzip on; proxy_buffering off;", HTTP11, &in_chunks, String::new(), response_end),
            (&half_bad, vec![one.clone(), bad.clone()], false, "gunzip on;", HTTP11, &String::new(), String::new(), "inflate() failed: 0, -3"),
            (&half_bad, vec![one.clone(), bad.clone()], false, "gunzip on; proxy_buffering off;", HTTP11, &in_chunks, a.clone(), "inflate() failed: 2, -3"),
            (&gz_long, vec![[&one[..], &bad].concat()], false, "gunzip on; proxy_buffering off;", HTTP11, &String::new(), String::new(), "inflate() failed: 2, -3"),
            (&junk, vec![[&whole[..], b"junk"].concat()], false, "gunzip on;", HTTP11, &String::new(), String::new(), "inflate() failed: 0, -3"),
            (&junk, vec![[&whole[..], b"junk"].concat()], false, "gunzip on; proxy_buffering off;", HTTP11, &in_chunks, a.clone() + &b, "inflate() failed: 0, -3"),
        ], |(answer, pieces, closes, directives, request, want, data, error)| {
            let log = log_path("coded");
            let errors = log_path("coded-errors");
            let (addr, count) = plays(&pieces_after(answer, &pieces), closes);
            let request = request.replace("Connection: close\r\n", "");
            let got = block_on(bytes_arriving(&passing(addr, &format!("{directives} access_log {} f; error_log {};", log.display(), errors.display())), &request)).concat();
            let want = want.replace("Connection: close", "Connection: keep-alive");
            assert_eq!(opened(&got), (want, data, false), "{directives} {pieces:?}");
            let start = if got.is_empty() { 0 } else { head_end(&got).unwrap() };
            let line = logged(&log);
            assert!(line.starts_with(&format!("200 {} {} 200 ", got.len() - start, got.len())), "{line}");
            let line = logged(&errors).lines().filter(|l| !l.contains(" while reading upstream")).collect::<String>();
            assert!(if error.is_empty() { line.is_empty() } else { line.contains(&format!(": {error}, client: ")) }, "{directives} {line}");
            assert_eq!(count.lock().unwrap()[0], 1);
        });
    }

    #[test]
    fn what_becomes_much_is_not_held() {
        let _busy = serving_on();
        let data = "x".repeat(10 << 20);
        let bomb = member(&[&data]).concat();
        let (addr, _count) = plays(&pieces_after(&with_length(bomb.len(), GZ), &[bomb]), false);
        let got = block_on(bytes_arriving(&passing(addr, "gunzip on;"), HTTP11)).concat();
        let start = head_end(&got).unwrap();
        assert!(got[start..].starts_with(b"20000\r\n"));
        let (_, plain, last) = opened(&got);
        assert!(plain == data && last);
    }

    #[test]
    fn answers_changed_by_gzip_leave_the_connections_open() {
        let _busy = serving_on();
        let data = "abc".repeat(30);
        let gz = member(&[&data]).concat();
        for (pieces, request, directives) in [
            (pieces_after(&with_length(90, ""), &[data.as_bytes().to_vec()]), GZIP11, "gzip on; add_trailer X 1;"),
            (pieces_after(&with_length(gz.len(), GZ), &[gz.clone()]), HTTP11, "gunzip on; add_trailer X 1;"),
            (pieces_after(&with_length(gz.len(), GZ), &[gz.clone()]), HTTP11, "gunzip on; add_trailer X 1; proxy_buffering off;"),
        ] {
            let (addr, count) = plays(&pieces, false);
            let requests = request.replace("Connection: close\r\n", "") + request;
            let got = block_on(bytes_arriving(&passing(addr, directives), &requests)).concat();
            let text = String::from_utf8_lossy(&got);
            assert_eq!((text.matches("HTTP/1.1 200 OK\r\n").count(), text.matches("0\r\nX: 1\r\n\r\n").count()), (2, 2), "{text}");
            assert_eq!((opened(&got).1, count.lock().unwrap()[0]), (data.clone(), 1));
        }
    }

    #[test]
    fn answers_being_passed_end_when_the_time_to_shut_down_has_passed_in_its_own_process() {
        let _busy = alone();
        let log = log_path("halted");
        let with_body = format!("{LENGTH}ab");
        for (answer, directives, line) in [(&*with_body, OFF, "200 2 "), (&*with_body, "", "200 0 0 "), (LENGTH, "", "200 0 0 ")] {
            block_on(async {
                let (client, task, mut server) = asked_through(&format!("{directives} access_log {} f;", log.display()), HTTP11).await;
                server.write_all(answer.as_bytes()).await.unwrap();
                within(Some(Duration::from_secs(30)), comes(&client, &server, false, |text| directives != OFF || text.ends_with(b"ab"))).await.unwrap();
                HALTED.store(true, Ordering::SeqCst);
                HALT.notify_waiters();
                within(Some(Duration::from_secs(10)), task).await.unwrap().unwrap();
                HALTED.store(false, Ordering::SeqCst);
                let closed = within(Some(Duration::from_secs(10)), server.read(&mut [0; 1])).await.unwrap();
                assert!(!closed.is_ok_and(|n| n > 0));
            });
            let text = logged(&log);
            assert!(text.starts_with(line), "{text}");
        }
    }

    fn failing(answer: &str, resets: bool) -> (SocketAddr, Told<usize>) {
        let answer = answer.to_string();
        listening(move |_, mut s, came: &Arc<Mutex<usize>>| {
            *came.lock().unwrap() += 1;
            assert!(s.read(&mut [0u8; 1024]).unwrap() > 0);
            s.write_all(answer.as_bytes()).unwrap();
            if resets {
                thread::sleep(Duration::from_millis(50));
                socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO)).unwrap();
            } else {
                let _ = s.read(&mut [0u8; 1]);
            }
        })
    }

    fn h2_frame(kind: u8, flags: u8, sid: u8, payload: &[u8]) -> Vec<u8> {
        [&(payload.len() as u32).to_be_bytes()[1..], &[kind, flags, 0, 0, 0, sid], payload].concat()
    }

    pub(crate) fn sends(pieces: &[Vec<u8>], closes: bool) -> (SocketAddr, Told<usize>) {
        let pieces = pieces.to_vec();
        listening(move |_, mut s, came: &Arc<Mutex<usize>>| {
            *came.lock().unwrap() += 1;
            let mut got = Vec::new();
            while got.len() < 24 + 27 + 13 + 9 { let mut part = [0; 1024]; let n = s.read(&mut part).unwrap(); assert!(n > 0); got.extend_from_slice(&part[..n]); }
            for (i, piece) in pieces.iter().enumerate() {
                if i > 0 { thread::sleep(Duration::from_millis(50)); }
                if s.write_all(piece).is_err() { break }
            }
            if !closes { while s.read(&mut [0; 1024]).is_ok_and(|n| n > 0) {} }
        })
    }

    fn over_h2(pieces: &[Vec<u8>], closes: bool, directives: &str, request: &str) -> (String, usize) {
        let _busy = serving_on();
        let ((a, came_a), (b, came_b)) = (sends(pieces, closes), sends(pieces, closes));
        let http = format!("access_log off; upstream u {{ server {a}; server {b}; }} server {{ proxy_read_timeout 1s; location / {{ proxy_http_version 2; proxy_pass http://u; {directives} }} }}");
        let got = String::from_utf8(block_on(received(&http, request))).unwrap();
        let came = *came_a.lock().unwrap() + *came_b.lock().unwrap();
        (got, came)
    }

    #[test]
    fn answers_over_http2_end_as_their_streams_do() {
        let request = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        let head = h2_frame(1, 4, 1, &[0x88]);
        let length = h2_frame(1, 4, 1, b"\x88\x0f\x0d\x0210");
        let data = h2_frame(0, 0, 1, b"abcde");
        let text = |framing: &str, body: &str| format!("HTTP/1.1 200 OK\r\nServer: {NAME}\r\n{framing}\r\nConnection: close\r\n\r\n{body}");
        let cut = |head: &Vec<u8>, body: &str| if *head == length { text("Content-Length: 10", body) } else if body.is_empty() { text("Transfer-Encoding: chunked", "") } else { text("Transfer-Encoding: chunked", &format!("5\r\n{body}\r\n")) };
        let fails = [h2_frame(3, 0, 1, &[0, 0, 0, 2]), h2_frame(3, 0, 1, &[0; 4]), h2_frame(7, 0, 0, &[0; 8]), h2_frame(8, 0, 0, &[0; 3])];
        let going = h2_frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
        at_once([&head, &length], |head| {
            at_once(&fails, |fail| {
                assert_eq!(over_h2(&[head.clone(), data.clone(), fail.clone()], false, "", request), (cut(head, "abcde"), 1), "{fail:?}");
                assert_eq!(over_h2(&[head.clone(), fail.clone()], false, "", request), (String::new(), 1), "{fail:?}");
                assert_eq!(over_h2(&[[&head[..], &data, fail].concat()], false, "", request), (String::new(), 1), "{fail:?}");
            });
            at_once([Vec::new(), going.clone()], |closing| {
                assert_eq!(over_h2(&[head.clone(), data.clone(), closing.clone()], true, "", request), (cut(head, "abcde"), 1));
                assert_eq!(over_h2(&[head.clone(), closing], true, "", request), (cut(head, ""), 1));
            });
            let (whole, came) = over_h2(&[head.clone(), data.clone(), going.clone(), h2_frame(0, 1, 1, b"fghij")], false, "", request);
            let want = if *head == length { text("Content-Length: 10", "abcdefghij") } else { text("Transfer-Encoding: chunked", "a\r\nabcdefghij\r\n0\r\n\r\n") };
            assert_eq!((joined(whole.as_bytes()), came), (want, 1));
        });
        let head_only = "HEAD / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        let (got, came) = over_h2(&[[&length[..], &fails[0]].concat()], false, "", head_only);
        assert!(got.starts_with("HTTP/1.1 200 ") && came == 1, "{got}");
        at_once(&fails, |fail| {
            for (next, want) in [("", 1), ("proxy_next_upstream error;", 1), ("proxy_next_upstream invalid_header;", 2)] {
                let (got, came) = over_h2(&[Vec::new(), fail.clone()], false, next, request);
                assert!(got.starts_with("HTTP/1.1 502 ") && came == want, "{fail:?} {next} {came} {got}");
            }
        });
        at_once([Vec::new(), going], |closing| {
            for (next, want) in [("", 2), ("proxy_next_upstream error;", 2), ("proxy_next_upstream invalid_header;", 1)] {
                let (got, came) = over_h2(&[Vec::new(), closing.clone()], true, next, request);
                assert!(got.starts_with("HTTP/1.1 502 ") && came == want, "{closing:?} {next} {came} {got}");
            }
        });
    }

    #[test]
    fn trailers_over_http2_are_passed_once_the_stream_ends() {
        let (request, old) = ("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "GET / HTTP/1.0\r\nHost: a\r\n\r\n");
        let head = h2_frame(1, 4, 1, &[0x88]);
        let length = h2_frame(1, 4, 1, b"\x88\x0f\x0d\x015");
        let data = h2_frame(0, 0, 1, b"abcde");
        let trailer = |flags: u8| h2_frame(1, flags, 1, b"\x00\x03x-t\x011");
        let (on, added) = ("proxy_pass_trailers on;", "proxy_pass_trailers on; add_trailer X-A b;");
        let body = |got: &(String, usize)| got.0.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        for apart in [false, true] {
            let pieces = |parts: [&[u8]; 3]| if apart { parts.iter().map(|p| p.to_vec()).collect() } else { vec![parts.concat()] };
            let get = |head: &[u8], trailer: &[u8], directives: &str, request: &str| body(&over_h2(&pieces([head, &data, trailer]), false, directives, request));
            assert_eq!(get(&head, &trailer(5), on, request), "5\r\nabcde\r\n0\r\nx-t: 1\r\n\r\n");
            assert_eq!(get(&head, &trailer(5), added, request), "5\r\nabcde\r\n0\r\nx-t: 1\r\nX-A: b\r\n\r\n");
            assert_eq!(get(&length, &trailer(5), added, request), "5\r\nabcde\r\n0\r\nx-t: 1\r\nX-A: b\r\n\r\n");
            assert_eq!(get(&length, &trailer(5), on, request), "abcde");
            assert_eq!(get(&head, &trailer(5), on, old), "abcde");
            assert!(!get(&head, &[trailer(5), h2_frame(3, 0, 1, &[0, 0, 0, 2])].concat(), on, request).contains("x-t"));
            assert!(!get(&head, &trailer(4), on, request).contains("x-t"));
        }
        let close = h2_frame(1, 4, 1, b"\x88\x00\x0aconnection\x05close");
        assert_eq!(body(&over_h2(&[[&close[..], &data, &trailer(5)].concat()], false, on, request)), "5\r\nabcde\r\n0\r\nx-t: 1\r\n\r\n");
    }

    async fn failed_on(answer: &str, resets: bool, directives: &str, request: &str) -> String {
        let ((a, came_a), (b, came_b)) = (failing(answer, resets), failing(answer, resets));
        let http = format!("log_format f '$status $upstream_status $upstream_bytes_received $upstream_response_length'; access_log off; upstream u {{ server {a}; server {b}; }} \
                            server {{ proxy_read_timeout 1s; proxy_next_upstream error timeout; {directives} location / {{ proxy_pass http://u; }} }}");
        let got = received(&http, request).await;
        assert_eq!((*came_a.lock().unwrap(), *came_b.lock().unwrap()), (1, 0), "{answer} {resets} {directives}");
        String::from_utf8(got).unwrap()
    }

    #[test]
    fn answers_whose_reading_fails_are_cut_off() {
        let (http11, http10) = ("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.0\r\n\r\n");
        let (length, chunked) = (head("Content-Length: 30000\r\n", "keep-alive"), head("Transfer-Encoding: chunked\r\n", "keep-alive"));
        let _busy = serving_on();
        let (big, delimited) = ("x".repeat(20000), LENGTH.replace("Content-Length: 30000\r\n", ""));
        let full = "x".repeat(4 * 4096 - LENGTH.len());
        let cases = [
            (format!("{LENGTH}ab"), http11, "", length.clone()),
            (format!("{LENGTH}ab"), http11, OFF, format!("{length}ab")),
            (LENGTH.to_string(), http11, "", length.clone()),
            (format!("{LENGTH}{big}"), http11, "", format!("{length}{full}")),
            (format!("{LENGTH}{big}"), http11, OFF, format!("{length}{big}")),
            (format!("{CHUNKED}2\r\nab\r\n"), http11, "", format!("{chunked}2\r\nab\r\n")),
            (format!("{CHUNKED}2\r\nab\r\n5\r\ncd"), http11, "", format!("{chunked}4\r\nabcd\r\n")),
            (CHUNKED.to_string(), http11, "", chunked.clone()),
            (format!("{CHUNKED}2\r\nab\r\n0\r\n"), http11, "", format!("{chunked}2\r\nab\r\n")),
            (format!("{CHUNKED}2\r\nab\r\n"), http10, "", format!("{}ab", head("", "close"))),
            (format!("{CHUNKED}2\r\nab\r\nzz"), http11, "", String::new()),
            (format!("{delimited}ab"), http11, "", chunked.clone()),
            (format!("{delimited}ab"), http11, OFF, format!("{chunked}2\r\nab\r\n")),
            (format!("{delimited}ab"), http10, "", head("", "close")),
            (format!("{delimited}ab"), http10, OFF, format!("{}ab", head("", "close"))),
            (format!("{}ab", LENGTH.replace("30000", "2")), http10, "", format!("{}ab", head("Content-Length: 2\r\n", "close"))),
        ];
        at_once(RATES, |rate| block_on(async {
            let all: Vec<_> = [false, true].into_iter().flat_map(|resets| cases.iter().cloned().map(move |c| (c, resets))).map(|((answer, request, directives, want), resets)| crate::clock::spawn_local(async move {
                let directives = format!("{directives} {rate}");
                assert_eq!(failed_on(&answer, resets, &directives, request).await, want, "{answer} {resets} {directives}");
            })).collect();
            for task in all { task.await.unwrap(); }
        }));
    }

    #[test]
    fn answers_whose_reading_fails_are_logged() {
        let _busy = serving_on();
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n{}", "x".repeat(100));
        at_once([false, true].into_iter().flat_map(|resets| [RATES[0], RATES[1], OFF].map(|rate| (resets, rate))), |(resets, rate)| {
            let log = log_path("failed");
            let got = block_on(failed_on(&answer, resets, &format!("access_log {} f; {rate}", log.display()), "GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
            assert!(got.ends_with(&if rate == OFF { "x".repeat(100) } else { "\r\n\r\n".into() }), "{got}");
            assert_eq!(logged(&log), "200 200 142 100\n");
        });
    }

    #[test]
    fn servers_that_close() {
        for (version, connection, is) in [
            ("HTTP/1.1", &[][..], false), ("HTTP/1.2", &[], false), ("HTTP/1.1", &["keep-alive"], false), ("HTTP/1.1", &["clos"], false),
            ("HTTP/1.0", &[], true), ("HTTP/1.0", &["keep-alive"], true), ("HTTP/2.0", &[], true), ("HTTP/1.x", &[], true), ("HTTP/1.1\t200", &[], true),
            ("HTTP/1.1", &["close"], true), ("HTTP/1.1", &["Close"], true), ("HTTP/1.1", &["keep-alive, CLOSE"], true), ("HTTP/1.1", &["disclosed"], true),
            ("HTTP/1.1", &["keep-alive", "close"], true),
        ] {
            assert_eq!(closes(version, connection.iter().copied()), is, "{version} {connection:?}");
        }
    }

    #[test]
    fn connections_that_may_be_used_again() {
        let _busy = serving_on();
        let answers: [(&str, &str, bool, bool); 19] = [
            ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab", false, true),
            ("GET", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nab", false, false),
            ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: Close\r\n\r\nab", false, false),
            ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc", false, false),
            ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na", true, false),
            ("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n", false, true),
            ("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n", false, false),
            ("GET", "HTTP/1.1 200 OK\r\n\r\nab", true, false),
            ("GET", "HTTP/1.1 204 No Content\r\n\r\n", false, true),
            ("GET", "HTTP/1.1 204 No Content\r\n\r\nab", false, false),
            ("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", false, true),
            ("GET", "HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n", false, false),
            ("HEAD", "HTTP/1.1 102 Processing\r\n\r\n", false, false),
            ("HEAD", "HTTP/1.1 103 \r\nLink: a\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", false, true),
            ("GET", "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /a\r\nContent-Length: 2\r\n\r\nab", false, false),
            ("GET", "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /a\r\nContent-Length: 2\r\n\r\n", false, false),
            ("GET", "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /a\r\nTransfer-Encoding: chunked\r\n\r\n", false, false),
            ("GET", "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /a\r\nContent-Length: 0\r\n\r\n", false, true),
            ("HEAD", "HTTP/1.1 200 OK\r\nX-Accel-Redirect: /a\r\nContent-Length: 2\r\n\r\n", false, true),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut open = Vec::new();
            for (_, answer, close, _) in answers {
                let (mut s, _) = listener.accept().unwrap();
                let _ = s.read(&mut [0u8; 1024]).unwrap();
                s.write_all(answer.as_bytes()).unwrap();
                if !close { open.push(s); }
            }
            for mut s in open { let _ = s.read(&mut [0u8; 1]); }
        });
        let level = Level { proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        for (method, answer, _, kept) in answers {
            let req = format!("{method} / HTTP/1.1\r\n\r\n");
            let back = block_on(async {
                let s = connect(&addr.into(), None, &level).await.ok()?;
                let (mut resp, conn) = fetch(Conn::new(Stream::Tcp(s), Instant::now()), Instant::now(), (req.as_bytes(), None), &level, None, (&mut [None; 3], &mut [0; 3]), &|_| 0, None, 0, (false, false, true)).await.ok()?;
                let mut up = Upstream::new(vec![crate::upstream::Peer::new(addr)]);
                up.keepalive = Some(Default::default());
                let up = Arc::new(up);
                if let Some(rest) = &mut resp.rest { rest.home = Some((up.clone(), addr.into(), 0)); }
                finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
                Some(conn.is_some() || up.take(&addr, 0).is_some())
            }).unwrap();
            assert_eq!(back, kept, "{method} {answer}");
        }
    }

    fn answering(lines: &'static str) -> (SocketAddr, Told<Vec<(usize, String)>>) {
        listening(move |i, mut s, came: &Arc<Mutex<Vec<(usize, String)>>>| {
            let came = came.clone();
            thread::spawn(move || {
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 1024]);
                loop {
                    let whole = head_end(&buf).filter(|end| {
                        let head = String::from_utf8_lossy(&buf[..*end]);
                        let length = head.split_once("Content-Length: ").map_or(0, |(_, l)| l.lines().next().unwrap().parse().unwrap());
                        buf.len() - end >= length
                    });
                    if whole.is_none() {
                        let Ok(n @ 1..) = s.read(&mut chunk) else { return };
                        buf.extend_from_slice(&chunk[..n]);
                        continue;
                    }
                    let req = String::from_utf8(std::mem::take(&mut buf)).unwrap();
                    let line = req.lines().next().unwrap().to_string();
                    came.lock().unwrap().push((i, req));
                    s.write_all(format!("HTTP/1.1 200 OK\r\n{lines}Content-Length: {}\r\n\r\n{line}", line.len()).as_bytes()).unwrap();
                }
            });
        })
    }

    fn proxied(settings: &str, lines: &'static str, requests: &[(&str, &str)]) -> (Vec<String>, Vec<(usize, String)>) {
        let (addr, came) = answering(lines);
        let text = format!("http {{ upstream u {{ server {addr}; {settings} }} server {{ location /a {{ proxy_pass http://u; }} location /b {{ proxy_pass http://u; }} location /c {{ proxy_pass http://u; proxy_limit_rate 1m; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let bodies = block_on(async {
            let mut bodies = Vec::new();
            for (head, body) in requests {
                let (parsed, mut r) = request(head);
                r.body = body.as_bytes().to_vec().into();
                let found = located(&config.servers[0], &r, &r.uri);
                let (mut resp, _, _) = answer(&config.servers[0], &r, parsed, found, None).await;
                assert_eq!((resp.status, resp.rest.is_some()), (200, true));
                finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
                assert!(resp.upstream_time.unwrap()[0].iter().all(Option::is_some));
                bodies.push(String::from_utf8(resp.body).unwrap());
            }
            bodies
        });
        let came = came.lock().unwrap().clone();
        (bodies, came)
    }

    #[test]
    fn proxied_connections_are_kept() {
        let _busy = serving_on();
        let (a, b) = (("GET /a HTTP/1.0\n\n", ""), ("GET /b HTTP/1.0\n\n", ""));
        for (settings, lines, requests, connections) in [
            ("keepalive 2;", "", [a, a], [0, 0]),
            ("keepalive 0;", "", [a, a], [0, 1]),
            ("keepalive 2;", "Connection: close\r\n", [a, a], [0, 1]),
            ("keepalive 2 local;", "", [a, a], [0, 0]),
            ("keepalive 2 local;", "", [a, b], [0, 1]),
            ("keepalive 2;", "", [a, b], [0, 0]),
        ] {
            let (_, came) = proxied(settings, lines, &requests);
            assert_eq!(came.iter().map(|c| c.0).collect::<Vec<_>>(), connections, "{settings} {lines}");
        }
    }

    #[test]
    fn proxy_pass_header_passes_what_is_hidden() {
        let _busy = serving_on();
        let (addr, _came) = answering("Date: then\r\nX-Pad: pad\r\nX-Accel-Charset: a\r\n");
        let text = format!("http {{ proxy_hide_header X-A; server {{ location /a {{ proxy_pass http://{addr}; }} location /b {{ proxy_pass http://{addr}; proxy_pass_header Date; proxy_pass_header Server; proxy_pass_header X-Pad; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (a, b) = (exchanged(&config.servers[0], "/a"), exchanged(&config.servers[0], "/b"));
        assert!(a.contains(&format!("Server: {NAME}\r\n")) && a.contains("Date: ") && !a.contains("then") && !a.contains("X-Pad") && !a.contains("X-Accel"), "{a}");
        assert!(!b.contains("Server: ") && b.contains("\r\nDate: then\r\n") && b.contains("X-Pad: pad\r\n") && !b.contains("X-Accel"), "{b}");
    }

    #[test]
    fn a_cached_answer_keeps_what_is_hidden_where_it_was_fetched() {
        let _busy = serving_on();
        let (addr, _came) = answering("Date: then\r\nX-Pad: pad\r\nX-Accel-Charset: a\r\n");
        let dir = std::env::temp_dir().join(format!("twinx-cached-hidden-{}", std::process::id()));
        let text = format!("http {{ proxy_cache_path {} keys_zone=z:1m; proxy_cache z; proxy_cache_key k; proxy_cache_valid 200 1m; server {{ add_header X-U $upstream_http_x_pad; add_header X-C $upstream_cache_status; location /a {{ proxy_pass http://{addr}; }} location /b {{ proxy_pass http://{addr}; proxy_pass_header Date; proxy_pass_header X-Pad; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (a, b) = (exchanged(&config.servers[0], "/a"), exchanged(&config.servers[0], "/b"));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(a.contains("X-C: MISS\r\n") && a.contains("X-U: pad\r\n") && !a.contains("then") && !a.contains("X-Pad") && !a.contains("X-Accel"), "{a}");
        assert!(b.contains("X-C: HIT\r\n") && b.contains("X-U: pad\r\n") && b.contains("\r\nDate: then\r\n") && b.contains("X-Pad: pad\r\n") && !b.contains("X-Accel"), "{b}");
    }

    #[test]
    fn connections_of_answers_read_at_the_rate_are_kept() {
        let _busy = serving_on();
        let long = "x".repeat(6000);
        let (one, two) = (format!("GET /c?1{long} HTTP/1.0\n\n"), format!("GET /c?2{long} HTTP/1.0\n\n"));
        for (lines, connections) in [("", [0, 0]), ("Connection: close\r\n", [0, 1])] {
            let (bodies, came) = proxied("keepalive 2;", lines, &[(&one, ""), (&two, "")]);
            assert_eq!(bodies, [format!("GET /c?1{long} HTTP/1.1"), format!("GET /c?2{long} HTTP/1.1")]);
            assert_eq!(came.iter().map(|c| c.0).collect::<Vec<_>>(), connections, "{lines}");
        }
        let (addr, came) = closing("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab");
        let text = format!("http {{ upstream u {{ server {addr}; keepalive 2; }} server {{ location / {{ proxy_pass http://u; proxy_limit_rate 1m; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        block_on(async {
            for connections in 1..3 {
                let mut resp = answered(&config.servers[0], "GET / HTTP/1.0\n\n").await;
                assert!(resp.rest.is_some());
                finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
                assert_eq!((resp.body.as_slice(), resp.upstream_status.as_deref()), (&b"ab"[..], Some("200")));
                assert_eq!(*came.lock().unwrap(), connections);
            }
        });
    }

    #[test]
    fn requests_on_kept_connections() {
        let _busy = serving_on();
        let requests = [("GET /a?1 HTTP/1.0\nX: 1\n\n", ""), ("POST /a/b HTTP/1.0\nContent-Length: 3\nX: 2\n\n", "xyz"), ("GET /a?3 HTTP/1.0\n\n", "")];
        let (bodies, came) = proxied("keepalive 1;", "", &requests);
        assert_eq!(bodies, ["GET /a?1 HTTP/1.1", "POST /a/b HTTP/1.1", "GET /a?3 HTTP/1.1"]);
        assert_eq!(came, [
            (0, "GET /a?1 HTTP/1.1\r\nHost: u\r\nX: 1\r\n\r\n".to_string()),
            (0, "POST /a/b HTTP/1.1\r\nHost: u\r\nContent-Length: 3\r\nX: 2\r\n\r\nxyz".to_string()),
            (0, "GET /a?3 HTTP/1.1\r\nHost: u\r\n\r\n".to_string()),
        ]);
    }

    fn closing(answer: &'static str) -> (SocketAddr, Told<usize>) {
        listening(move |_, mut s, came: &Arc<Mutex<usize>>| {
            *came.lock().unwrap() += 1;
            let (mut req, mut chunk) = (String::new(), [0u8; 1024]);
            let whole = |req: &str| req.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                if head.contains("chunked") { body.ends_with("0\r\n\r\n") } else { !head.contains("Content-Length") || !body.is_empty() }
            });
            while !whole(&req) {
                let n = s.read(&mut chunk).unwrap();
                assert!(n > 0, "{req}");
                req += std::str::from_utf8(&chunk[..n]).unwrap();
            }
            s.write_all(answer.as_bytes()).unwrap();
        })
    }

    fn passed_to(servers: [SocketAddr; 2], directives: &str, head: &str, rest: Option<Unread>) -> u16 {
        let [first, second] = servers;
        let text = format!("http {{ upstream u {{ server {first}; server {second}; }} proxy_read_timeout 1s; server {{ location / {{ proxy_pass http://u; {directives} }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        block_on(async {
            let (mut client, mut out) = pair().await;
            if let Some(u) = &rest { out.write_all(if u.chunked.is_some() { b"1\r\nc\r\n0\r\n\r\n" } else { b"c" }).await.unwrap(); }
            let (parsed, r) = request(head);
            *r.shared.unread.borrow_mut() = rest;
            let found = located(&config.servers[0], &r, &r.uri);
            answer(&config.servers[0], &r, parsed, found, Some(&mut client)).await.0.status
        })
    }

    #[test]
    fn requests_sent_are_not_sent_again() {
        let _busy = serving_on();
        const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        const UNAVAILABLE: &str = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
        let (error, any) = ("proxy_next_upstream error;", "proxy_next_upstream error non_idempotent;");
        let (status, status_any) = ("proxy_next_upstream http_503;", "proxy_next_upstream http_503 non_idempotent;");
        for (first, directives, method, want) in [
            ("", "", "GET", 200), ("", "", "PUT", 200),
            ("", "", "POST", 502), ("", error, "LOCK", 502), ("", error, "PATCH", 502),
            ("", any, "POST", 200),
            ("", "proxy_method GET;", "POST", 502), ("", "proxy_method POST;", "GET", 200),
            (UNAVAILABLE, status, "GET", 200), (UNAVAILABLE, status, "POST", 503), (UNAVAILABLE, status_any, "POST", 200),
        ] {
            let ((a, sent), (b, again)) = (closing(first), closing(OK));
            assert_eq!(passed_to([a, b], directives, &format!("{method} / HTTP/1.0\n\n"), None), want, "{method} {directives}");
            assert_eq!((*sent.lock().unwrap(), *again.lock().unwrap()), (1, (want == 200) as usize), "{method} {directives}");
        }
        let hints = |fields: &str| format!("HTTP/1.1 103 E\r\n{fields}\r\n{OK}");
        let ((b, again), invalid) = (closing(OK), "proxy_next_upstream invalid_header;");
        for (first, directives, want) in [
            (OK.replace("0\r", "x\r"), "", 502), (OK.replace("0\r", "0\r\nA: b\0\r"), invalid, 200), (OK.replace("0\r", "0\r\n\r\r"), invalid, 200),
            (hints("A: b\0\r\n"), invalid, 200), (hints("A: b\r\n").replacen("1.1", "1.0", 1), invalid, 200),
            (hints("A: b\r\n").replace("OK\r\n", "OK\r\nHTTP/1.1 301 x\r\n").replace(" OK", ""), "", 200),
        ] {
            let ((a, _sent), before) = (closing(first.clone().leak()), *again.lock().unwrap());
            assert_eq!((passed_to([a, b], directives, "GET / HTTP/1.0\n\n", None), *again.lock().unwrap() - before), (want, !directives.is_empty() as usize), "{first:?} {directives}");
        }
        let refusing = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        refusing.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
        let a = refusing.local_addr().unwrap().as_socket().unwrap();
        let (b, again) = closing(OK);
        assert_eq!((passed_to([a, b], "", "POST / HTTP/1.0\n\n", None), *again.lock().unwrap()), (200, 1));
        for (first, directives, want) in [("", any, 502), (UNAVAILABLE, status_any, 503)] {
            for (framing, left, chunked) in [("Content-Length: 1", 1, None), ("Transfer-Encoding: chunked", 0, Some(Chunked::new(Vec::new())))] {
                let ((a, sent), (b, again)) = (closing(first), closing(OK));
                let directives = format!("proxy_request_buffering off; {directives}");
                assert_eq!(passed_to([a, b], &directives, &format!("PUT / HTTP/1.1\nHost: h\n{framing}\n\n"), Some(Unread { left, chunked, rest: Vec::new(), cut: false, wait: None, expired: None })), want, "{framing}");
                assert_eq!((*sent.lock().unwrap(), *again.lock().unwrap()), (1, 0), "{framing}");
            }
        }
    }

    fn dropping(answers: &'static [usize]) -> (SocketAddr, Told<usize>) {
        listening(move |i, mut s, came: &Arc<Mutex<usize>>| {
            let (came, mut left) = (came.clone(), answers.get(i).copied());
            thread::spawn(move || {
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 1024]);
                loop {
                    while head_end(&buf).is_none() {
                        let Ok(n @ 1..) = s.read(&mut chunk) else { return };
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    buf.clear();
                    *came.lock().unwrap() += 1;
                    if left == Some(0) { return }
                    left = left.map(|n| n - 1);
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
                }
            });
        })
    }

    async fn answered(server: &Server, head: &str) -> Response {
        let (parsed, r) = request(head);
        *answer(server, &r, parsed, located(server, &r, &r.uri), None).await.0
    }

    #[test]
    fn kept_connections_that_are_closed_use_up_no_try() {
        let _busy = serving_on();
        let (any, off, once) = ("proxy_next_upstream error non_idempotent;", "proxy_next_upstream off;", "proxy_next_upstream_tries 1;");
        let one: &[&[usize]] = &[&[1]];
        let cases: [(&[&'static [usize]], usize, &str, &str, &[(usize, u16)]); 13] = [
            (one, 1, "", "GET", &[(0, 502), (0, 200)]),
            (one, 1, once, "GET", &[(0, 502), (0, 200)]),
            (one, 1, "", "POST", &[(0, 502)]),
            (one, 1, any, "POST", &[(0, 502), (0, 200)]),
            (one, 1, off, "GET", &[(0, 502)]),
            (&[&[1, 1]], 2, "", "GET", &[(0, 502), (0, 502), (0, 200)]),
            (&[&[0]], 0, "", "GET", &[(0, 502)]),
            (&[&[1, 0]], 1, "", "GET", &[(0, 502), (0, 502)]),
            (&[&[1], &[]], 2, "", "GET", &[(0, 502), (1, 200)]),
            (&[&[1], &[]], 2, once, "GET", &[(0, 502), (1, 200)]),
            (&[&[0], &[]], 0, "", "GET", &[(0, 502), (1, 200)]),
            (&[&[0], &[]], 0, once, "GET", &[(0, 502)]),
            (&[&[1], &[1]], 2, "", "GET", &[(0, 502), (1, 502), (usize::MAX, 502)]),
        ];
        for (answers, kept, directives, method, want) in cases {
            let servers: Vec<_> = answers.iter().map(|a| dropping(a)).collect();
            let list: String = servers.iter().map(|s| format!("server {}; ", s.0)).collect();
            let text = format!("http {{ upstream u {{ {list}keepalive 2; }} proxy_read_timeout 1s; server {{ location / {{ proxy_pass http://u; {directives} }} }} }}");
            let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let server = &config.servers[0];
            let resp = block_on(async {
                let get = || answered(server, "GET / HTTP/1.0\n\n");
                let statuses = match kept {
                    0 => Vec::new(),
                    1 => vec![get().await.status],
                    _ => <[Response; 2]>::from(tokio::join!(get(), get())).map(|r| r.status).to_vec(),
                };
                assert_eq!(statuses, vec![200; kept]);
                answered(server, &format!("{method} / HTTP/1.0\n\n")).await
            });
            let joined = |f: &dyn Fn(&(usize, u16)) -> String| Some(want.iter().map(f).collect::<Vec<_>>().join(", "));
            let case = format!("{answers:?} {method} {directives}");
            assert_eq!(Some(resp.status), want.last().map(|w| w.1), "{case}");
            assert_eq!(resp.upstream_status, joined(&|w| w.1.to_string()), "{case}");
            assert_eq!(resp.upstream_addr, joined(&|w| servers.get(w.0).map_or("u".into(), |s| s.0.to_string())), "{case}");
            for (i, (_, came)) in servers.iter().enumerate() {
                assert_eq!(*came.lock().unwrap(), kept / servers.len() + want.iter().filter(|w| w.0 == i).count(), "{case}");
            }
        }
    }

    fn silent(answers: &'static [&str]) -> (SocketAddr, Told<usize>) {
        listening(move |_, mut s, came: &Arc<Mutex<usize>>| {
            *came.lock().unwrap() += 1;
            for answer in answers {
                if request_line(&mut s).is_none() { break }
                s.write_all(answer.as_bytes()).unwrap();
            }
            let _ = s.read_to_end(&mut Vec::new());
        })
    }

    fn passing_to(servers: &[SocketAddr], directives: &str) -> crate::conf::Config {
        let list: String = servers.iter().map(|s| format!("server {s}; ")).collect();
        let text = format!("http {{ upstream u {{ {list}keepalive 2; }} proxy_connect_timeout 1s; proxy_read_timeout 1s; \
                            server {{ location / {{ proxy_pass http://u; {directives} }} }} }}");
        crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()
    }

    #[test]
    fn servers_that_do_not_answer_in_time() {
        const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        const NEVER: &[&str] = &[];
        const PARTIAL: &[&str] = &["HTTP/1.1 200 OK\r\nX: 1\r\n"];
        let (error, timeout, off, any) = ("proxy_next_upstream error;", "proxy_next_upstream timeout;", "proxy_next_upstream off;", "proxy_next_upstream timeout non_idempotent;");
        let cases: [(&[&'static [&str]], &str, &str, u16, &str); 15] = [
            (&[NEVER], "", "GET", 504, "504"),
            (&[PARTIAL], "", "GET", 504, "504"),
            (&[NEVER, &[OK]], "", "GET", 200, "504, 200"),
            (&[PARTIAL, &[OK]], "", "GET", 200, "504, 200"),
            (&[NEVER, NEVER], "", "GET", 504, "504, 504"),
            (&[NEVER, &[OK]], timeout, "GET", 200, "504, 200"),
            (&[NEVER, &[OK]], error, "GET", 504, "504"),
            (&[NEVER, &[OK]], off, "GET", 504, "504"),
            (&[NEVER, &[OK]], "proxy_next_upstream http_504;", "GET", 504, "504"),
            (&[NEVER, &[OK]], "proxy_next_upstream_tries 1;", "GET", 504, "504"),
            (&[NEVER, &[OK]], "", "POST", 504, "504"),
            (&[NEVER, &[OK]], "", "LOCK", 504, "504"),
            (&[NEVER, &[OK]], "", "PATCH", 504, "504"),
            (&[NEVER, &[OK]], any, "POST", 200, "504, 200"),
            (&[NEVER], "proxy_hide_header Content-Type;", "GET", 504, "504"),
        ];
        let _busy = serving_on();
        block_on(async {
            let all: Vec<_> = cases.into_iter().map(|(answers, directives, method, status, statuses)| crate::clock::spawn_local(async move {
                let servers: Vec<_> = answers.iter().map(|a| silent(a)).collect();
                let config = passing_to(&servers.iter().map(|s| s.0).collect::<Vec<_>>(), directives);
                let resp = answered(&config.servers[0], &format!("{method} / HTTP/1.0\n\n")).await;
                let case = format!("{answers:?} {method} {directives}");
                assert_eq!((resp.status, resp.upstream_status.as_deref()), (status, Some(statuses)), "{case}");
                assert_eq!(resp.ctype.as_deref(), (status != 200).then_some("text/html"), "{case}");
                let tried = statuses.split(", ").count();
                for (i, (_, came)) in servers.iter().enumerate() { assert_eq!(*came.lock().unwrap(), (i < tried) as usize, "{case}"); }
            })).collect();
            for task in all { task.await.unwrap(); }
        });
        let error_page = || {
            let (addr, _came) = silent(NEVER);
            let http = format!("server {{ proxy_read_timeout 1s; location / {{ proxy_pass http://{addr}; error_page 504 = /e; }} location = /e {{ return 403; }} }}");
            let got = block_on(received(&http, "GET / HTTP/1.0\r\n\r\n"));
            assert!(got.starts_with(b"HTTP/1.1 403 "), "{got:?}");
        };
        let body = || {
            let ((a, sent), (b, again)) = (silent(NEVER), silent(&[OK]));
            let body = Unread { left: 1, chunked: None, rest: Vec::new(), cut: false, wait: None, expired: None };
            assert_eq!(passed_to([a, b], "proxy_request_buffering off;", "PUT / HTTP/1.1\nHost: h\nContent-Length: 1\n\n", Some(body)), 504);
            assert_eq!((*sent.lock().unwrap(), *again.lock().unwrap()), (1, 0));
        };
        let kept = || {
            let (a, came) = silent(&[OK]);
            let config = passing_to(&[a], "");
            block_on(async {
                for want in [200, 504] {
                    let resp = answered(&config.servers[0], "GET / HTTP/1.0\n\n").await;
                    assert_eq!((resp.status, resp.upstream_status), (want, Some(want.to_string())));
                }
            });
            assert_eq!(*came.lock().unwrap(), 1);
        };
        let failed = || {
            let ((b, sent), (c, _came)) = (silent(NEVER), silent(&[OK, OK]));
            let two = passing_to(&[b, c], off);
            block_on(async { for want in [504, 200, 200] { assert_eq!(answered(&two.servers[0], "GET / HTTP/1.0\n\n").await.status, want); } });
            assert_eq!(*sent.lock().unwrap(), 1);
        };
        at_once([&error_page as &(dyn Fn() + Sync), &body, &kept, &failed], |each| each());
    }

    #[test]
    fn servers_that_take_no_connection_in_time() {
        let full = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        full.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
        full.listen(0).unwrap();
        let a = full.local_addr().unwrap().as_socket().unwrap();
        let mut queue = Vec::new();
        while let Ok(s) = std::net::TcpStream::connect_timeout(&a, Duration::from_millis(200)) { queue.push(s); }
        let _busy = serving_on();
        at_once([
            ("", "GET", 200, "504, 200"), ("proxy_next_upstream error;", "GET", 504, "504"), ("proxy_next_upstream timeout;", "GET", 200, "504, 200"),
            ("", "POST", 200, "504, 200"),
        ], |(directives, method, status, statuses)| {
            let (b, came) = silent(&["HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"]);
            let config = passing_to(&[a, b], directives);
            let resp = block_on(answered(&config.servers[0], &format!("{method} / HTTP/1.0\n\n")));
            assert_eq!((resp.status, resp.upstream_status.as_deref()), (status, Some(statuses)), "{directives} {method}");
            assert_eq!(*came.lock().unwrap(), (status == 200) as usize, "{directives} {method}");
        });
    }

    pub(crate) const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIABI8p3dtZAQNO9IIpddv0KdrpTZgBtF07GcXXMRAqlr\n-----END PRIVATE KEY-----\n";
    pub(crate) const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBMDCB46ADAgECAhQw6INwvSpRntD3tYuScAjkJthNEDAFBgMrZXAwDTELMAkG
A1UEAwwCZWQwIBcNMjYxMTIyMTE0MTE3WhgPMjEyNjEwMjkxMTQxMTdaMA0xCzAJ
BgNVBAMMAmVkMCowBQYDK2VwAyEAL8XKbEjgrlhEUcjM4UHN6toe66wfOnYQD/ra
ShFX2D6jUzBRMB0GA1UdDgQWBBRx0M5Y4lwOex/ffMorAD1tsQoe8TAfBgNVHSME
GDAWgBRx0M5Y4lwOex/ffMorAD1tsQoe8TAPBgNVHRMBAf8EBTADAQH/MAUGAytl
cANBAI+4pL55PDAZuSVQBnX+wbeY2bLsGvIt8cw+b8Ugbunb6nN+nFiEuOXlpGgT
4q04yOy8aX97GVjXKn4C5xldyA0=
-----END CERTIFICATE-----
";

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Act {
        Answer,
        Notify,
        More(usize),
        Close,
        End(&'static str),
    }

    fn request_line(s: &mut impl Read) -> Option<String> {
        let (mut buf, mut chunk) = (Vec::new(), [0u8; 1024]);
        while head_end(&buf).is_none() {
            let n = s.read(&mut chunk).ok().filter(|n| *n > 0)?;
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf).unwrap().lines().next().map(str::to_string)
    }

    fn echo(line: &str, act: Act) -> String {
        let answer = |pad: usize| format!("HTTP/1.1 200 OK\r\nX: {}\r\nContent-Length: {}\r\n\r\n{line}", "x".repeat(pad), line.len());
        let Act::More(size) = act else { return answer(1) };
        answer(size.saturating_sub(answer(0).len())) + "more"
    }

    fn securing(version: &'static rustls::SupportedProtocolVersion, act: fn(usize, usize) -> Act) -> (SocketAddr, Told<Vec<(usize, String)>>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap()];
        let config = Arc::new(rustls::ServerConfig::builder_with_protocol_versions(&[version]).with_no_client_auth().with_single_cert(chain, key).unwrap());
        listening(move |i, mut s, came: &Arc<Mutex<Vec<(usize, String)>>>| {
            let (came, config, mut tls) = (came.clone(), config.clone(), None);
            thread::spawn(move || {
                let mut first = [0];
                for n in 0.. {
                    if s.peek(&mut first).ok() != Some(1) { return }
                    let act = act(i, n);
                    if act == Act::Close {
                        came.lock().unwrap().push((i, "closed".to_string()));
                        let _ = s.read(&mut [0u8; 4096]);
                        return;
                    }
                    if tls.is_none() && first[0] == 22 { tls = Some(rustls::ServerConnection::new(config.clone()).unwrap()); }
                    let Some(tls) = &mut tls else {
                        let Some(line) = request_line(&mut s) else { return };
                        let answer = echo(&line, act);
                        came.lock().unwrap().push((i, line));
                        s.write_all(answer.as_bytes()).unwrap();
                        continue;
                    };
                    let Some(line) = request_line(&mut rustls::Stream::new(tls, &mut s)) else { return };
                    let answer = if let Act::End(answer) = act { answer.to_string() } else { echo(&line, act) };
                    tls.writer().write_all(answer.as_bytes()).unwrap();
                    if act == Act::Notify { tls.send_close_notify(); }
                    came.lock().unwrap().push((i, line));
                    while tls.wants_write() { tls.write_tls(&mut s).unwrap(); }
                    if matches!(act, Act::End(_)) { return }
                }
            });
        })
    }

    fn secured(settings: &str, addr: SocketAddr, requests: &[&str]) -> Vec<(String, String)> {
        let text = format!("http {{ upstream u {{ server {addr}; {settings} }} server {{ location /s {{ proxy_pass https://u; }} location /p {{ proxy_pass http://u; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        block_on(async {
            let mut answers = Vec::new();
            for target in requests {
                let mut resp = answered(&config.servers[0], &format!("GET {target} HTTP/1.0\n\n")).await;
                finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
                let times = resp.upstream_time.unwrap();
                assert!(times.last().unwrap()[0].is_some(), "{times:?}");
                answers.push((String::from_utf8(resp.body).unwrap(), resp.upstream_status.unwrap()));
            }
            answers
        })
    }

    #[test]
    fn an_end_without_close_notify_is_an_end() {
        let _busy = serving_on();
        const CASES: [(&str, &str, bool, &str); 7] = [
            ("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody", "body", true, "200 200 4"),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nbody", "body", false, "200 200 4"),
            ("HTTP/1.1 200 OK\r\n\r\nbody", "4\r\nbody\r\n0\r\n\r\n", true, "200 200 14"),
            ("HTTP/1.1 200 OK\r\n\r\n", "0\r\n\r\n", true, "200 200 5"),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n", "4\r\nbody\r\n", false, "200 200 9"),
            ("HTTP/1.1 200 OK\r\nX: ", "", true, "502 502"),
            ("", "", true, "502 502"),
        ];
        let act = |i, _| Act::End(CASES.iter().flat_map(|c| vec![c.0; 1 + c.2 as usize]).cycle().nth(i).unwrap());
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let (addr, _came) = securing(version, act);
            for directives in ["", OFF] {
                for (_, body, stays, log) in CASES {
                    let path = log_path("tls-end");
                    let http = format!("log_format f '$status $upstream_status $body_bytes_sent'; access_log {} f; server {{ location / {{ proxy_pass https://{addr}; {directives} }} }}", path.display());
                    let got = block_on(async {
                        let (mut client, task) = served_by(&http).await;
                        client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").await.unwrap();
                        let mut got = Vec::new();
                        within(Some(Duration::from_secs(4)), client.read_to_end(&mut got)).await.unwrap().unwrap();
                        drop(client);
                        within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
                        String::from_utf8(got).unwrap()
                    });
                    let (logged, status) = (logged(&path), format!("HTTP/1.1 {} ", &log[..3]));
                    assert_eq!((got.matches(&status).count(), logged.lines().count()), if stays { (2, 2) } else { (1, 1) }, "{got}");
                    assert!(got.starts_with(&status) && logged.starts_with(log), "{got} {logged}");
                    if !body.is_empty() { assert!(got.split_once("\r\n\r\n").unwrap().1.starts_with(body) && got.ends_with(body), "{got}"); }
                }
            }
        }
    }

    #[test]
    fn connections_over_tls_are_kept() {
        let _busy = serving_on();
        let all = |_, _| Act::Answer;
        let second = |i, n| if (i, n) == (0, 1) { Act::Close } else { Act::Answer };
        let (one, local) = ("keepalive 5;", "keepalive 5 local;");
        let cases: [(&str, fn(usize, usize) -> Act, &[&str], &[usize]); 11] = [
            (one, all, &["/s?1", "/s?2"], &[0, 0]),
            ("keepalive 0;", all, &["/s?1", "/s?2"], &[0, 1]),
            (one, |_, _| Act::Notify, &["/s?1", "/s?2"], &[0, 1]),
            (one, |_, _| Act::More(0), &["/s?1", "/s?2"], &[0, 1]),
            (one, |_, _| Act::More(4096), &["/s?1", "/s?2"], &[0, 1]),
            (one, second, &["/s?1", "/s?2", "/s?3"], &[0, 1, 1]),
            (one, all, &["/p?1", "/s?2", "/s?3"], &[0, 0, 0]),
            (one, second, &["/p?1", "/s?2", "/s?3"], &[0, 1, 1]),
            (one, all, &["/s?1", "/p?2"], &[0, 0]),
            (local, all, &["/p?1", "/s?2"], &[0, 1]),
            (local, all, &["/s?1", "/p?2", "/s?3"], &[0, 1, 0]),
        ];
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            for (case, (settings, act, requests, connections)) in cases.iter().enumerate() {
                let (addr, came) = securing(version, *act);
                let answers = secured(settings, addr, requests);
                let mut want = Vec::new();
                for (n, (target, i)) in requests.iter().zip(*connections).enumerate() {
                    let again = (n, act(0, 1)) == (1, Act::Close);
                    if again { want.push((0, "closed".to_string())); }
                    want.push((*i, format!("GET {target} HTTP/1.1")));
                    assert_eq!(answers[n], (format!("GET {target} HTTP/1.1"), if again { "502, 200" } else { "200" }.to_string()), "{version:?} {case}");
                }
                assert_eq!(*came.lock().unwrap(), want, "{version:?} {case}");
            }
        }
    }

    #[test]
    fn checks_the_length_of_answers() {
        let _busy = serving_on();
        let answers: [&[u8]; 4] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nExpires: a\r\nExpires: b\r\n\r\nabcd",
            b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        ];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for answer in answers {
                let (mut s, _) = listener.accept().unwrap();
                let _ = s.read(&mut [0u8; 1024]).unwrap();
                s.write_all(answer).unwrap();
                thread::spawn(move || s.read(&mut [0u8; 1]));
            }
        });
        let level = Level { proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        let resp = block_on(async {
            let mut resp = fetched(&addr, None, &level, (&mut [None; 3], &mut [0; 3]), &|_| 0).await.unwrap();
            finish(&mut resp, (&Level::default(), &request("GET / HTTP/1.1\n\n").1)).await;
            resp
        });
        assert_eq!((resp.body.as_slice(), resp.headers), (&b"ab"[..], vec![("Expires".into(), "a".into())]));
        for _ in 1..answers.len() {
            assert!(block_on(fetched(&addr, None, &level, (&mut [None; 3], &mut [0; 3]), &|_| 0)).is_none());
        }
    }

    #[test]
    fn unsafe_uris() {
        assert_eq!(unsafe_uri("/a%20b?c=1"), Some(("/a b".into(), Some("c=1".into()))));
        assert_eq!(unsafe_uri("/a%3Fd?c"), Some(("/a?d".into(), Some("c".into()))));
        assert_eq!(unsafe_uri("/a%253F%2Fb?c%2F?d"), Some(("/a%3F/b".into(), Some("c%2F?d".into()))));
        assert_eq!(unsafe_uri("/a?"), Some(("/a".into(), Some(String::new()))));
        for u in ["", "?a", "..", "../a", "/a/..", "/a/../b", "/a/.%2e", "/a\0"] { assert_eq!(unsafe_uri(u), None, "{u}"); }
    }

    #[test]
    fn accel_headers_redirect_and_set_the_rate() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nX-Accel-Redirect: /b?c=1\r\nX-Accel-Limit-Rate: 13000\r\n\r\nxy").unwrap();
            let _ = s.read(&mut buf);
        });
        let upstream = Arc::new(crate::upstream::Upstream::new(vec![crate::upstream::Peer::new(addr)]));
        let p = Proxy { host: "h".into(), scheme: String::new(), ssl: false, upstream, uri: None, url: None, grpc: false, groups: Default::default(), implicit: Default::default() };
        let level = Level { proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        let (_, r) = request("POST /a HTTP/1.0\n\n");
        let resp = block_on(proxy(&p, &level, &r, "", None));
        assert_eq!((resp.internal.as_ref().map(|i| i.0.as_str()), resp.as_get, r.shared.limit_rate.get()), (Some("/b?c=1"), true, Some(13000)));
        assert!(resp.upstream_time.unwrap()[0][2].unwrap() < 1000);
    }

    #[test]
    fn range_offset() {
        let ranged = |h: &str, max| range_cacheable(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, max);
        assert!(ranged("Range: bytes=1-", Some(2)) && ranged("Range: bytes=  1-1,3-", Some(2)) && ranged("Range: bytes=9-", None));
        assert!(!ranged("Range: bytes=2-", Some(2)) && !ranged("Range: BYTES=-1", Some(2)) && !ranged("Range: bytes=0-0", Some(0)));
        assert!(ranged("Accept: a", Some(0)) && ranged("Range: items=5-", Some(2)) && ranged("Range: bytes=x", Some(2)) && ranged("Range: bytes=99999999999999999999-", Some(2)));
    }

    #[test]
    fn ranges_of_head_and_unsatisfiable() {
        let ranged = |resp: &mut Response, h: &str| range(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, &Level::default(), resp);
        let mut resp = Response { status: 200, ranges: true, told: Some(Some(10)), ..Response::default() };
        ranged(&mut resp, "Range: bytes=2-4");
        assert_eq!((resp.status, resp.told, resp.headers.last().map(|h| h.1.as_str())), (206, Some(Some(3)), Some("bytes 2-4/10")));
        let headers = ["X-Foo", "ETag", "Last-Modified", "Accept-Ranges", "Content-Range"].map(|n| (n.to_string(), "v".to_string())).to_vec();
        let mut resp = Response { status: 200, ranges: true, body: b"0123".to_vec(), headers: headers.into_iter().map(field).collect(), ..Response::default() };
        ranged(&mut resp, "Range: bytes=9-");
        assert_eq!((resp.status, resp.headers), (416, vec![("X-Foo".into(), "v".into()), ("Content-Range".into(), "bytes */4".into())]));
        let file = Response { status: 200, body: b"0123".to_vec(), headers: vec![("ETag".into(), "\"e\"".into())], ..Response::default() };
        let asked = |h: &str| ranges_asked(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, &file);
        assert_eq!(asked("Range: bytes=1-2"), Some((4, Ok(Some(vec![(1, 3)])))));
        assert_eq!(asked("Range: bytes=x"), Some((4, Err(()))));
        assert_eq!(asked("Range: bytes=1-2\nIf-Range: \"x\""), None);
        assert_eq!(asked("Accept: a"), None);
        let raw = |v: &[u8]| { let mut r = request("GET / HTTP/1.0\n\n").1; r.headers.push(("Range".into(), crate::vars::text(v))); ranges_asked(&r, &file) };
        assert_eq!((raw(b"bytes\xff=0-3"), raw(b"bytes\xc3\xa9=0-3"), raw(b"\xff\xff")), (None, None, None));
        assert_eq!(raw(b"bytes=\xff"), Some((4, Err(()))));
    }

    #[test]
    fn preconditions() {
        let answer = || Response { status: 200, headers: vec![("ETag".into(), "\"e\"".into()), ("Last-Modified".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into())], ..Response::default() };
        let resp = answer();
        let fails = |h: &str, resp: &Response| precondition_fails(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, resp);
        assert!(fails("If-Match: \"x\"", &resp) && fails("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:36 GMT", &resp));
        assert!(!fails("If-Match: \"e\"", &resp) && !fails("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT", &resp) && !fails("Accept: a", &resp));
        assert!(!fails("If-Match: \"x\"", &Response { status: 404, ..answer() }) && !fails("If-Match: \"x\"", &Response { unconditional: true, ..answer() }));
    }

    #[test]
    fn allows_ranges() {
        let mut resp = Response { status: 200, headers: vec![("Accept-Ranges".into(), "none".into()), ("ETag".into(), "\"e\"".into())], ..Response::default() };
        assert!(has_header(&resp, "ACCEPT-RANGES") && !has_header(&resp, "vary"));
        allow_ranges(&mut resp, true, true);
        assert_eq!((resp.headers, resp.ranges, resp.single_range), (vec![("ETag".into(), "\"e\"".into()), ("Accept-Ranges".into(), "bytes".into())], true, true));
        let mut resp = Response { status: 404, headers: vec![("Accept-Ranges".into(), "bytes".into())], ..Response::default() };
        allow_ranges(&mut resp, false, true);
        assert_eq!((resp.headers.len(), resp.ranges, resp.single_range), (0, true, false));
        let mut resp = Response { status: 200, headers: vec![("Accept-Ranges".into(), "bytes".into())], ..Response::default() };
        allow_ranges(&mut resp, true, false);
        assert_eq!((resp.headers.len(), resp.ranges), (0, false));
    }

    #[test]
    fn range_filter() {
        let file = || Response { status: 200, body: b"0123456789".to_vec(), ranges: true, headers: vec![
            ("Last-Modified".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into()), ("ETag".into(), "\"e\"".into()), ("Accept-Ranges".into(), "bytes".into())], ..Response::default() };
        let ranged = |h: &str| { let mut resp = file(); range(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, &Level::default(), &mut resp); resp };
        let part = |resp: Response| (resp.status, String::from_utf8_lossy(&resp.body).into_owned(), resp.headers.last().map(|h| h.1.to_string()).unwrap_or_default());
        assert_eq!(part(ranged("Range: bytes=2-4")), (206, "234".into(), "bytes 2-4/10".into()));
        assert_eq!(part(ranged("Range: BYTES=7-")), (206, "789".into(), "bytes 7-9/10".into()));
        assert_eq!(part(ranged("Range: bytes=-3")), (206, "789".into(), "bytes 7-9/10".into()));
        assert_eq!(part(ranged("Range: bytes=8-20\nIf-Range: \"e\"")), (206, "89".into(), "bytes 8-9/10".into()));
        assert_eq!(part(ranged("Range: bytes=0-0\nIf-Range: Sun, 06 Nov 1994 08:49:37 GMT")).0, 206);
        let single = |h: &str| { let mut resp = Response { single_range: true, ..file() }; range(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, &Level::default(), &mut resp); (resp.status, resp.body) };
        assert_eq!(single("Range: bytes=0-1,4-5"), (200, b"0123456789".to_vec()));
        assert_eq!(single("Range: bytes=4-5"), (206, b"45".to_vec()));
        assert_eq!(part(ranged("Range: bytes=10-")).2, "bytes */10");
        assert_eq!(ranged("Range: bytes=5-3").status, 416);
        assert!(!ranged("Range: bytes=1-2").headers.iter().any(|h| h.0.as_str() == "Accept-Ranges"));
        for h in ["Range: bytes=a-2", "Range: bytes=12", "Range: bytes=1-2x", "Range: bytes=99999999999999999999-"] {
            assert_eq!(ranged(h).status, 416, "{h}");
        }
        for h in ["Range: bytes=1-2\nIf-Range: \"x\"", "Range: bytes=1-2\nIf-Range: wrong", "Range: bytes=0-,1-", "Range: items=1-2", "X: y"] {
            assert_eq!(ranged(h).status, 200, "{h}");
        }
        let multi = ranged("Range: bytes=1-2, 4-4,20-");
        let boundary = multi.ctype.as_deref().unwrap().strip_prefix("multipart/byteranges; boundary=").unwrap().to_string();
        assert_eq!(boundary.len(), 20);
        let want = format!("\r\n--{boundary}\r\nContent-Range: bytes 1-2/10\r\n\r\n12\r\n--{boundary}\r\nContent-Range: bytes 4-4/10\r\n\r\n4\r\n--{boundary}--\r\n");
        assert_eq!((multi.status, String::from_utf8_lossy(&multi.body).into_owned()), (206, want));
        let typed = { let mut resp = Response { ctype: Some("text/plain".into()), ..file() }; range(&request("GET / HTTP/1.0\nRange: bytes=-1,0-0\n\n").1, &Level::default(), &mut resp); resp };
        assert!(String::from_utf8_lossy(&typed.body).contains("\r\nContent-Type: text/plain\r\nContent-Range: bytes 9-9/10\r\n\r\n9\r\n"));
        let mut resp = Response { ranges: false, ..file() };
        range(&request("GET / HTTP/1.0\nRange: bytes=1-2\n\n").1, &Level::default(), &mut resp);
        assert_eq!(resp.status, 200);
    }

    #[test]
    fn ranges_of_a_recoded_file_are_recoded() {
        let path = std::env::temp_dir().join(format!("twinx-recoded-range-{}", std::process::id()));
        std::fs::write(&path, b"X000XXXXXXX001XXXXXX").unwrap();
        let mut table: [u8; 256] = std::array::from_fn(|i| i as u8);
        table[usize::from(b'X')] = b'Y';
        let coder = Some(Box::new(Coder::recode(&table)));
        let file = Some(Box::new(FileBody { file: std::fs::File::open(&path).unwrap().into(), path: path.clone(), start: 0, len: 20, coder, directio: 0 }));
        let mut resp = Response { status: 200, ranges: true, file, ..Response::default() };
        let r = request("GET / HTTP/1.0\nRange: bytes=0-9, 10-19\n\n").1;
        range(&r, &Level::default(), &mut resp);
        let length = resp.len();
        load(&r, &Level::default(), &mut resp);
        assert_eq!(resp.body.len(), length);
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        assert!(resp.status == 206 && body.contains("\r\n\r\nY000YYYYYY\r\n") && body.contains("\r\n\r\nY001YYYYYY\r\n"), "{body}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ranges_count_the_bytes_before_the_file() {
        let path = std::env::temp_dir().join(format!("twinx-lead-range-{}", std::process::id()));
        std::fs::write(&path, b"..0123456789").unwrap();
        for (asked, wanted) in [("0-1,3-6", ["ab", "d012"]), ("5-6,1-2", ["12", "bc"]), ("4-4,0-12", ["0", "abcd012345678"])] {
            let file = Some(Box::new(FileBody { file: std::fs::File::open(&path).unwrap().into(), path: path.clone(), start: 2, len: 10, coder: None, directio: 0 }));
            let mut resp = Response { status: 200, ranges: true, lead: b"abcd".to_vec(), file, ..Response::default() };
            let r = request(&format!("GET / HTTP/1.0\nRange: bytes={asked}\n\n")).1;
            range(&r, &Level::default(), &mut resp);
            let length = resp.len();
            load(&r, &Level::default(), &mut resp);
            let body = String::from_utf8_lossy(&resp.body).into_owned();
            let parts: Vec<_> = body.split("\r\n\r\n").skip(1).map(|p| p.split("\r\n").next().unwrap()).collect();
            assert_eq!((resp.status, resp.body.len(), parts), (206, length, wanted.to_vec()), "{body}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn etag_match_compares_the_whole_etag_at_each_position() {
        for (list, etag, weak, strong) in [
            ("\"a,b\"", "\"a,b\"", true, true),
            ("\"x\", \"a,b\"", "\"a,b\"", true, true),
            ("\"a,b\" \t, \"x\"", "\"a,b\"", true, true),
            ("\"x\",,\t ,\"a,b\"", "\"a,b\"", true, true),
            ("\"x,\"a,b\"", "\"a,b\"", true, true),
            ("\"a,b\"x, \"a,b\"", "\"a,b\"", true, true),
            ("\"a,b\"x", "\"a,b\"", false, false),
            ("\"a, b\"", "\"a,b\"", false, false),
            ("\"x\", \"a,b", "\"a,b\"", false, false),
            ("\"x\",", "\"a,b\"", false, false),
            ("", "\"a,b\"", false, false),
            ("*, \"x\"", "\"a,b\"", false, false),
            ("W/\"a,b\"", "\"a,b\"", true, false),
            ("\"x\", W/\"a,b\"", "\"a,b\"", true, false),
            ("\"a,b\"", "W/\"a,b\"", true, false),
            ("W/\"a,b\"", "W/\"a,b\"", true, true),
            ("W/ \"a\"", "\"a\"", false, false),
            ("W/W/\"a\"", "\"a\"", false, false),
            ("W/", "W/", true, true),
        ] {
            assert_eq!((etag_match(list, Some(etag), true), etag_match(list, Some(etag), false)), (weak, strong), "{list} {etag}");
        }
    }

    #[test]
    fn not_modified_filter() {
        let level = Level { if_modified_since: Some(false), ..Level::default() };
        let before = Level { if_modified_since: Some(true), ..Level::default() };
        let ok = || Response { status: 200, ctype: Some("t/p".into()), body: b"x".to_vec(), headers: vec![
            ("Last-Modified".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into()), ("ETag".into(), "\"e\"".into()), ("Accept-Ranges".into(), "bytes".into())], ..Response::default() };
        let status = |h: &str, level: &Level| {
            let mut resp = ok();
            not_modified(&request(&format!("GET / HTTP/1.0\n{h}\n\n")).1, level, &mut resp);
            resp.status
        };
        assert_eq!(status("If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT", &level), 304);
        assert_eq!(status("If-Modified-Since: Sun, 06 Nov 1994 08:49:38 GMT", &level), 200);
        assert_eq!(status("If-Modified-Since: Sun, 06 Nov 1994 08:49:38 GMT", &before), 304);
        assert_eq!(status("If-Modified-Since: x", &before), 200);
        assert_eq!(status("If-None-Match: \"a\",\tW/\"e\"", &level), 304);
        assert_eq!(status("If-Match: W/\"e\"", &level), 412);
        assert_eq!(status("If-Match: *", &level), 200);
        assert_eq!(status("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT", &level), 200);
        assert_eq!(status("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:38 GMT", &level), 200);
        assert_eq!(status("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:36 GMT", &level), 412);
        assert_eq!(status("If-Unmodified-Since: x", &level), 412);
        let mut resp = Response { headers: Vec::new(), ..ok() };
        not_modified(&request("GET / HTTP/1.0\nIf-Unmodified-Since: Sun, 06 Nov 1994 08:49:38 GMT\n\n").1, &level, &mut resp);
        assert_eq!(resp.status, 412);
        let mut resp = Response { unconditional: true, ..ok() };
        not_modified(&request("GET / HTTP/1.0\nIf-None-Match: *\nIf-Match: \"x\"\n\n").1, &level, &mut resp);
        assert_eq!(resp.status, 200);
        let mut resp = ok();
        not_modified(&request("GET / HTTP/1.0\nIf-None-Match: *\n\n").1, &level, &mut resp);
        assert_eq!((resp.ctype, resp.body.len(), resp.headers.len()), (None, 0, 2));
        assert!(etag_match("*", None, true) && etag_match("*", None, false) && !etag_match("\"x\"", None, false));
    }

    #[test]
    fn a_ready_line_is_the_header_added_in_parts() {
        let text = |handed: bool, ready: bool| {
            let (mut out, mut fields) = (Vec::new(), handed.then(|| crate::h2::Answered::new(200)));
            let mut to = HeadLines { out: &mut out, fields: &mut fields };
            if ready {
                to.ready("Server".len(), SERVER_LINE);
                to.ready("Vary".len(), "Vary: Accept-Encoding\r\n");
            } else {
                to.add("Server", NAME.as_bytes());
                to.add("Vary", b"Accept-Encoding");
            }
            match fields { Some(f) => f.text(&mut out), None => out.extend_from_slice(b"\r\n") }
            String::from_utf8(out).unwrap()
        };
        let want = format!("Server: {NAME}\r\nVary: Accept-Encoding\r\n\r\n");
        for (handed, ready) in [(false, false), (false, true), (true, false), (true, true)] { assert_eq!(text(handed, ready), want); }
    }

    #[test]
    fn sends_now_what_fits_and_nothing_when_nothing_is_there() {
        block_on(async {
            let (mut s, mut client) = pair().await;
            let mut pace = Pace::new(0, 0, 0);
            assert_eq!(send_now(&mut s, &[b"", b"ab", b"", b"cd"], &mut pace).await, Some(true));
            assert_eq!((send_now(&mut s, &[b"", b""], &mut pace).await, pace.sent), (Some(true), 4));
            let mut got = [0; 4];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"abcd");
            assert_eq!(send_now(&mut s, &[b"x", &vec![b'x'; 1 << 24]], &mut pace).await, None);
            assert!((5..1 << 24).contains(&pace.sent));
        });
    }

    #[test]
    fn sends_at_the_rate() {
        block_on(async {
            let (mut s, mut client) = pair().await;
            let (started, second) = (Instant::now(), seconds());
            let pace = |rate, after| Pace::new(rate, after, second);
            assert!(send(&mut s, &[&[b'x'; 1000], &[b'y'; 2000], &[]], &mut pace(0, 0), None).await);
            assert!(send(&mut s, &[&[b'z'; 700], &[b'w'; 1800]], &mut pace(1000, 1000), None).await);
            assert!((1000..1900).contains(&started.elapsed().as_millis()));
            let (started, mut pace) = (Instant::now(), Pace::new(1000, 1000, seconds()));
            for part in [&[b'z'; 900][..], &[b'w'; 100], &[b'w'; 1000], &[b'w'; 500]] {
                let before = started.elapsed();
                assert!(send(&mut s, &[part], &mut pace, None).await);
                assert!(part.len() == 500 || started.elapsed() - before < Duration::from_millis(500));
            }
            assert!(pace.sent == 2500 && (1000..1900).contains(&started.elapsed().as_millis()));
            let mut got = vec![0u8; 8000];
            client.read_exact(&mut got).await.unwrap();
            let want = [vec![b'x'; 1000], vec![b'y'; 2000], vec![b'z'; 700], vec![b'w'; 1800], vec![b'z'; 900], vec![b'w'; 1600]].concat();
            assert!(got == want);
            drop(client);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!send(&mut s, &[&vec![b'x'; 1 << 22]], &mut Pace::new(1 << 20, 0, seconds()), None).await);
            let (mut s, _client) = pair().await;
            let mut pace = Pace::new(0, 0, seconds());
            assert!(!send(&mut s, &[&vec![b'x'; 1 << 24]], &mut pace, Some(Duration::from_millis(200))).await);
            assert!((1..1 << 24).contains(&pace.sent));
        });
    }

    #[test]
    fn added_headers_see_the_answer_and_the_lines_before_them() {
        let text = "events { } http { server { add_header X-A fixed; add_header X-B \"$sent_http_x_a $sent_http_content_type $sent_http_etag $upstream_addr $upstream_response_time $upstream_bytes_received $upstream_bytes_sent\" always; \
            add_header Content-Type b/c; add_header ETag \"$sent_http_etag+\"; add_header last-modified \"\"; add_header X-C \"$sent_http_x_b;$sent_http_content_type;$sent_http_etag;$sent_http_last_modified\"; add_header X-D $sent_http_none always; } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), std::path::Path::new("/")).unwrap();
        let (_, r) = request("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        let answered = |generated| Response {
            status: 200, generated, ctype: Some("a/b".into()), headers: vec![("ETag".into(), "e".into()), ("Last-Modified".into(), "m".into())],
            upstream_addr: Some("u".into()), upstream_time: Some(vec![[Some(1), Some(2), Some(3)]]), upstream_bytes: Some(vec![[4, 5, 6]]), ..Response::default()
        };
        for (generated, seen) in [(false, "u - 5 0"), (true, "u 0.003 5 6")] {
            let level = &config.servers[0].level;
            let mut resp = answered(generated);
            let kept = |resp: &Response| (resp.ctype.clone(), resp.upstream_addr.clone(), resp.upstream_time.clone(), resp.upstream_bytes.clone());
            let before = kept(&resp);
            add_headers(level, &r, &mut resp, true, true);
            assert_eq!(kept(&resp), before);
            let lines: Vec<String> = resp.headers.iter().map(|(n, v)| format!("{n}: {v}")).collect();
            let b = format!("fixed a/b e {seen}");
            assert_eq!(lines, ["X-A: fixed", &format!("X-B: {b}"), "Content-Type: b/c", "ETag: e+", &format!("X-C: {b};a/b, b/c;e+;")]);
            let mut resp = answered(generated);
            add_headers(level, &r, &mut resp, false, false);
            let names: Vec<_> = resp.headers.iter().map(|h| h.0.as_str()).collect();
            assert_eq!(names, ["ETag", "Last-Modified", "X-B"]);
        }
    }

    #[test]
    fn decimal_digits() {
        assert_eq!([0, 7, 200, u64::MAX].map(|n| decimal(&mut [0; 20], n).to_string()), ["0", "7", "200", "18446744073709551615"]);
    }

    #[test]
    fn hides_proxied_headers() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\nX-Location: 1\r\nX-B: 2\r\n\r\n").unwrap();
        });
        let upstream = Arc::new(crate::upstream::Upstream::new(vec![crate::upstream::Peer::new(addr)]));
        let p = Proxy { host: "h".into(), scheme: String::new(), ssl: false, upstream, uri: None, url: None, grpc: false, groups: Default::default(), implicit: Default::default() };
        let level = Level { proxy_hide_header: vec!["x-location".into(), "content-type".into()], proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), ..Level::default() };
        let (_, r) = request("GET / HTTP/1.0\n\n");
        let resp = block_on(proxy(&p, &level, &r, "/", None));
        assert_eq!(resp.upstream_addr, Some(addr.to_string()));
        assert_eq!((resp.ctype, resp.headers), (None, vec![("X-B".into(), "2".into())]));
    }

    async fn resolved_url(url: &str, p: &Proxy, level: &Level, r: &Request) -> Result<(String, String, Arc<Upstream>), u16> {
        let p = Proxy { url: Some(crate::vars::Template::new(vec![crate::vars::Part::Text(url.into())])), ..p.clone() };
        let (host, uri, _) = upstream_uri((&p).into(), r, "").map_err(|_| 500u16)?;
        resolved(&host, uri, &p, level).await
    }

    #[test]
    fn urls_with_variables() {
        let (_, r) = request("GET /a?b HTTP/1.0\n\n");
        let group = Arc::new(Upstream::new(Vec::new()));
        let p = Proxy { host: String::new(), scheme: String::new(), ssl: false, upstream: group.clone(), uri: None, url: None, grpc: false, groups: Arc::new([("u".to_string(), group)].into()), implicit: Default::default() };
        assert_eq!(block_on(resolved_url("http://u/y", &p, &Level::default(), &r)).map(|t| (t.0, t.1)), Ok(("u".into(), "/y".into())));
        assert_eq!(block_on(resolved_url("HTTP://u", &p, &Level::default(), &r)).map(|t| (t.0, t.1)), Ok(("u".into(), "/a?b".into())));
        for url in ["ftp://u/", "u/x", "http://", "http:///x", "", "http://a:b/"] {
            assert_eq!(block_on(resolved_url(url, &p, &Level::default(), &r)).err(), Some(500), "{url}");
        }
        let (host, uri, up) = block_on(resolved_url("http://unix:/s.sock:/x", &p, &Level::default(), &r)).unwrap();
        assert_eq!((host.as_str(), uri.as_str(), up.peers[0].addr.to_string()), ("localhost", "/x", "unix:/s.sock".to_string()));
        assert_eq!(block_on(resolved_url("http://unix:/s.sock", &p, &Level::default(), &r)).unwrap().1, "/a?b");
        let (host, uri, up) = block_on(resolved_url("http://127.0.0.2:81/x", &p, &Level::default(), &r)).unwrap();
        assert_eq!((host.as_str(), uri.as_str(), up.peers[0].addr.to_string()), ("127.0.0.2:81", "/x", "127.0.0.2:81".to_string()));
        assert_eq!(block_on(resolved_url("http://127.0.0.2", &p, &Level::default(), &r)).map(|t| (t.0, t.1)), Ok(("127.0.0.2".into(), "/a?b".into())));
        assert_eq!(block_on(resolved_url("http://example.net/x", &p, &Level::default(), &r)).err(), Some(502));
        let (_, _, up) = block_on(resolved_url("http://[::1]:82/x", &p, &Level::default(), &r)).unwrap();
        assert_eq!(up.peers[0].addr.to_string(), "[::1]:82");
        let target = |p: &Proxy, url: &str| upstream_uri((&Proxy { url: Some(crate::vars::Template::new(vec![crate::vars::Part::Text(url.into())])), ..p.clone() }).into(), &r, "");
        assert_eq!(target(&p, "HTTPS://u/y"), Ok(("u".into(), "/y".into(), true)));
        assert!(target(&p, "grpc://u").is_err());
        let grpc = Proxy { grpc: true, ..p.clone() };
        assert_eq!(target(&grpc, "grpc://u"), Ok(("u".into(), "/a?b".into(), false)));
        assert_eq!(target(&grpc, "grpcs://127.0.0.1:1"), Ok(("127.0.0.1:1".into(), "/a?b".into(), true)));
        assert_eq!(target(&grpc, "127.0.0.1:1"), Ok(("127.0.0.1:1".into(), "/a?b".into(), false)));
        let (_, _, up) = block_on(resolved("127.0.0.2", String::new(), &Proxy { ssl: true, ..p.clone() }, &Level::default())).unwrap();
        assert_eq!(up.peers[0].addr.to_string(), "127.0.0.2:443");
    }

    #[test]
    fn grpc_urls_with_variables() {
        let (_, r) = request("GET /a?b HTTP/1.0\n\n");
        let group = Arc::new(Upstream::new(Vec::new()));
        let p = |url: &str| Proxy { host: String::new(), scheme: String::new(), ssl: false, upstream: group.clone(), uri: None, url: Some(Template::new(vec![Part::Text(url.into())])), grpc: true, groups: Arc::new([("u".to_string(), group.clone())].into()), implicit: Default::default() };
        let to = |url: &str| upstream_uri((&p(url)).into(), &r, "").unwrap();
        assert_eq!(to("grpc://u"), ("u".into(), "/a?b".into(), false));
        assert_eq!(to("GRPCS://127.0.0.1:1"), ("127.0.0.1:1".into(), "/a?b".into(), true));
        assert_eq!(to("127.0.0.1:2"), ("127.0.0.1:2".into(), "/a?b".into(), false));
        assert_eq!(to("grpc://unix:/s.sock").0, "unix:/s.sock");
        let ssl = Proxy { ssl: true, ..p("grpcs://127.0.0.2") };
        let (host, uri, _) = upstream_uri((&ssl).into(), &r, "").unwrap();
        assert_eq!(block_on(resolved(&host, uri, &ssl, &Level::default())).unwrap().2.peers[0].addr.to_string(), "127.0.0.2:443");
        assert_eq!(block_on(resolved("u", "/".into(), &p("u"), &Level::default())).unwrap().0, "u");
    }

    #[test]
    fn keeps_large_bodies_in_files() {
        let dir = std::env::temp_dir().join(format!("twinx-body-{}", std::process::id()));
        let level = Level { body_buffer: 4, body_temp_path: dir, ..Level::default() };
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        keep_body(&mut r, &level, b"abc".to_vec(), true).unwrap();
        assert_eq!((&r.body[..], r.body_file.is_none()), (&b"abc"[..], true));
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        keep_body(&mut r, &level, b"abcde".to_vec(), false).unwrap();
        assert_eq!(std::fs::read(r.body_file.unwrap()).unwrap(), b"abcde");
        let level = Level { body_buffer: 4, body_temp_path: std::env::current_exe().unwrap(), ..Level::default() };
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        assert_eq!(keep_body(&mut r, &level, b"abcde".to_vec(), false), Err(500));
    }

    #[test]
    fn writes_bodies_to_files_as_they_come() {
        let dir = std::env::temp_dir().join(format!("twinx-spill-{}", std::process::id()));
        let level = Level { body_buffer: 4, body_temp_path: dir, ..Level::default() };
        let (_, mut r) = request("POST / HTTP/1.0\nContent-Length: 8\n\n");
        let (mut s, mut buf) = (Spill::open(&r, &level, Some(8)), b"abcde".to_vec());
        assert_eq!(s.write(&r, &level, &mut buf), Ok(false));
        buf.extend_from_slice(b"fghGET");
        assert_eq!(s.write(&r, &level, &mut buf), Ok(true));
        assert_eq!((buf.as_slice(), s.left), (&b"GET"[..], 0));
        s.done(&mut r).unwrap();
        assert_eq!(std::fs::read(r.body_file.unwrap()).unwrap(), b"abcdefgh");
        let level = Level { body_buffer: 4, body_temp_path: std::env::current_exe().unwrap(), ..Level::default() };
        let (_, mut r) = request("POST / HTTP/1.0\nContent-Length: 3\n\n");
        let (mut s, mut buf) = (Spill::open(&r, &level, Some(3)), b"abc".to_vec());
        assert_eq!(s.write(&r, &level, &mut buf), Ok(true));
        assert_eq!((buf.len(), s.done(&mut r), r.body_file.is_none()), (0, Err(500), true));
    }

    #[test]
    fn writes_chunked_bodies_to_files_as_they_come() {
        let dir = std::env::temp_dir().join(format!("twinx-spill-chunked-{}", std::process::id()));
        let level = Level { body_buffer: 4, body_temp_path: dir, max_body: 100, ..Level::default() };
        let (_, mut r) = request("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n");
        let mut s = Spill::open(&r, &level, None);
        let mut buf = Vec::new();
        for part in [&b"3\r\nab"[..], b"c", b"\r", b"\n5;x\r\nde", b"fgh\r\n0\r\nA: b\r\n", b"\r\nGET"] {
            assert_eq!(s.write(&r, &level, &mut buf), Ok(false));
            buf.extend_from_slice(part);
        }
        assert_eq!(s.write(&r, &level, &mut buf), Ok(true));
        assert_eq!((buf.as_slice(), s.length), (&b"GET"[..], 31));
        s.done(&mut r).unwrap();
        assert_eq!(std::fs::read(r.body_file.unwrap()).unwrap(), b"abcdefgh");
        let data = |size: u64| Dechunk { part: ChunkPart::Data, size };
        assert_eq!(chunks(b"3\r\nabcX", &mut Dechunk::default(), 0, 100), Err(400));
        assert_eq!(chunks(b"\rX", &mut Dechunk { part: ChunkPart::AfterData, size: 0 }, 0, 100), Err(400));
        assert_eq!(chunks(b"c\r\n", &mut Dechunk::default(), 90, 100), Err(413));
        let mut d = data(2);
        assert_eq!(chunks(b"bc\r\n2\r\nd", &mut d, 1, 100), Ok((b"bcd".to_vec(), 8, false)));
        assert_eq!(d, data(1));
    }

    #[test]
    fn bodies_go_past_files_that_are_there() {
        let dir = std::env::temp_dir().join(format!("twinx-body-taken-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let next: u32 = crate::spool::temp_path(&dir, &[]).file_name().unwrap().to_str().unwrap().parse().unwrap();
        let taken: Vec<_> = (next + 1..next + 100).map(|n| dir.join(format!("{n:010}"))).collect();
        for p in &taken { std::fs::write(p, "x").unwrap(); }
        let level = Level { body_buffer: 4, body_temp_path: dir.clone(), ..Level::default() };
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        keep_body(&mut r, &level, b"abcde".to_vec(), false).unwrap();
        let kept = r.body_file.unwrap().as_ref().to_path_buf();
        let (_, mut r) = request("POST / HTTP/1.0\nContent-Length: 3\n\n");
        let (mut s, mut buf) = (Spill::open(&r, &level, Some(3)), b"abc".to_vec());
        assert_eq!(s.write(&r, &level, &mut buf), Ok(true));
        s.done(&mut r).unwrap();
        let spilled = r.body_file.unwrap().as_ref().to_path_buf();
        assert_eq!((std::fs::read(&kept).unwrap(), std::fs::read(&spilled).unwrap()), (b"abcde".to_vec(), b"abc".to_vec()));
        assert!(!taken.contains(&kept) && !taken.contains(&spilled));
        for p in &taken { assert_eq!(std::fs::read(p).unwrap(), b"x"); }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_unbuffered_as_the_proxy_handler_decides() {
        let text = "http { server { proxy_request_buffering off; \
                    location /a { proxy_pass http://127.0.0.1:1; } \
                    location /b { proxy_pass http://127.0.0.1:1; proxy_http_version 1.0; } \
                    location /c { proxy_pass http://127.0.0.1:1; proxy_set_body x; } \
                    location /d { proxy_pass http://127.0.0.1:1; proxy_pass_request_body off; } \
                    location /e { proxy_pass http://127.0.0.1:1; proxy_request_buffering on; } \
                    location /f { } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got: Vec<_> = config.servers[0].locations.iter().map(|l| (unbuffered(&l.level, false), unbuffered(&l.level, true))).collect();
        assert_eq!(got, [(true, true), (true, false), (false, false), (false, false), (false, false), (false, false)]);
    }

    #[test]
    fn slices_start_where_a_single_range_starts() {
        let start = |h: &str| slice_start(&request(&format!("GET / HTTP/1.1\n{h}\n\n")).1);
        assert_eq!([start("Range: bytes=5-9"), start("Range: BYTES= 7-"), start("Range: bytes=-3"), start("Range: bytes=1-2,4-5")], [5, 7, 0, 0]);
        assert_eq!([start("Range: bytes=5-9\nIf-Range: \"x\""), start("Range: items=5-9"), start("X: y"), start("Range: bytes=99999999999999999999-")], [0, 0, 0, 0]);
    }

    #[test]
    fn a_bad_second_slice_sends_nothing_while_output_is_postponed() {
        let _busy = serving_on();
        for (directive, head) in [("", false), ("postpone_output 0;", true)] {
            block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let upstream = crate::clock::spawn_local(async move {
                    for status in ["206 Partial Content", "200 OK"] {
                        let (mut conn, _) = listener.accept().await.unwrap();
                        let mut seen = Vec::new();
                        while !seen.ends_with(b"\r\n\r\n") {
                            let mut byte = [0; 1];
                            if conn.read(&mut byte).await.unwrap() == 0 { break }
                            seen.push(byte[0]);
                        }
                        let answer = format!("HTTP/1.1 {status}\r\nContent-Range: bytes 0-1/100\r\nContent-Length: 2\r\nConnection: close\r\n\r\nfo");
                        conn.write_all(answer.as_bytes()).await.unwrap();
                    }
                });
                let (mut client, task) = served(&format!("{directive} location / {{ slice 2; proxy_pass http://127.0.0.1:{port}; proxy_set_header Range $slice_range; }}")).await;
                client.write_all(b"GET /f HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").await.unwrap();
                let mut got = Vec::new();
                let _ = client.read_to_end(&mut got).await;
                assert_eq!(got.starts_with(b"HTTP/1.1 200 "), head, "{directive}: {:?}", String::from_utf8_lossy(&got));
                assert!(head || got.is_empty(), "{directive}: {:?}", String::from_utf8_lossy(&got));
                within(Some(Duration::from_secs(2)), upstream).await.unwrap().unwrap();
                drop(client);
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
            });
        }
    }

    #[test]
    fn slice_pieces_go_through_coders_one_at_a_time() {
        let mut coders = vec![Coder::gzip(None)];
        let mut out = through(&mut coders, b"0123".to_vec(), false);
        out.extend(through(&mut coders, b"4567".to_vec(), true));
        let mut got = Vec::new();
        flate2::read::MultiGzDecoder::new(&out[..]).read_to_end(&mut got).unwrap();
        assert_eq!(got, b"01234567");
    }

    #[test]
    fn slice_pieces_keep_only_the_asked_window() {
        let piece = |at, window| windowed(b"0123".to_vec(), at, window);
        assert_eq!(piece(0, (0, 20)), b"0123");
        assert_eq!(piece(4, (6, 14)), b"23");
        assert_eq!(piece(12, (6, 14)), b"01");
        assert_eq!(piece(8, (9, 10)), b"1");
        assert_eq!(piece(16, (6, 14)), b"");
        assert_eq!(piece(0, (6, 14)), b"");
    }

    #[test]
    fn content_ranges_of_slices() {
        assert_eq!(content_range("bytes 0-1/100"), Some((0, 2, Some(100))));
        assert_eq!(content_range("bytes  2 - 3 / * "), Some((2, 4, None)));
        assert!(["bytes", "bytes 0-1", "bytes 0-1/1x", "bytes -1/10", "items 0-1/10", "bytes 0-1/"].iter().all(|v| content_range(v).is_none()));
    }

    #[test]
    fn ssi_in_memory_includes_stop_fetching_slices_past_the_buffer_size() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = served.clone();
        thread::spawn(move || {
            let whole = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
            while let Ok((mut conn, _)) = listener.accept() {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut seen = [0; 4096];
                let n = std::io::Read::read(&mut conn, &mut seen).unwrap_or(0);
                let head = String::from_utf8_lossy(&seen[..n]).to_ascii_lowercase();
                let start: usize = head.split("range: bytes=").nth(1).and_then(|v| v.split('-').next()).and_then(|v| v.parse().ok()).unwrap_or(0);
                let end = (start + 4).min(whole.len());
                let answer = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", end - 1, whole.len(), end - start, String::from_utf8_lossy(&whole[start..end]));
                let _ = std::io::Write::write_all(&mut conn, answer.as_bytes());
            }
        });
        let text = format!("http {{ server {{ location /t {{ ssi on; return 200 '<!--#include virtual=\"/u\" set=\"x\" -->'; }} location /a {{ ssi on; return 200 '<!--#include virtual=\"/u\" -->'; }} location /u {{ subrequest_output_buffer_size 5; slice 4; proxy_set_header Range $slice_range; proxy_read_timeout 5s; proxy_pass http://127.0.0.1:{port}; }} }} }}");
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got = exchanged(&config.servers[0], "/t.html");
        assert!(!got.contains("200 OK"), "{got:?}");
        assert!(served.load(std::sync::atomic::Ordering::SeqCst) <= 2, "{}", served.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(exchanged(&config.servers[0], "/a.html").split_once("\r\n\r\n").unwrap().1, "0123456789abcdefghijklmnopqrstuvwxyzABCD");
        assert!(served.load(std::sync::atomic::Ordering::SeqCst) >= 11, "{}", served.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn reads_unbuffered_for_scgi_only_with_a_known_length() {
        let text = "http { server { proxy_request_buffering off; \
                    location /a { scgi_pass 127.0.0.1:1; scgi_request_buffering off; } \
                    location /b { scgi_pass 127.0.0.1:1; } \
                    location /c { scgi_pass 127.0.0.1:1; scgi_request_buffering off; scgi_pass_request_body off; } \
                    location /d { uwsgi_pass 127.0.0.1:1; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let got: Vec<_> = config.servers[0].locations.iter().map(|l| (unbuffered(&l.level, false), unbuffered(&l.level, true))).collect();
        assert_eq!(got, [(true, false), (false, false), (false, false), (false, false)]);
    }

    #[test]
    fn keeps_empty_framed_bodies_in_files() {
        let dir = std::env::temp_dir().join(format!("twinx-empty-body-{}", std::process::id()));
        let level = Level { body_in_file_only: true, body_buffer: 4, body_temp_path: dir, ..Level::default() };
        let (_, mut r) = request("POST / HTTP/1.0\nContent-Length: 0\n\n");
        keep_body(&mut r, &level, Vec::new(), true).unwrap();
        assert_eq!(std::fs::read(r.body_file.unwrap()).unwrap(), b"");
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        keep_body(&mut r, &level, Vec::new(), true).unwrap();
        assert!(r.body_file.is_none());
    }

    #[test]
    fn bodies_read_in_memory() {
        assert_eq!(in_memory(1024, false, 0, 900), 1279);
        assert_eq!(in_memory(1024, false, 900, 900), 2179);
        assert_eq!(in_memory(1024, false, 100, 6000), 6000);
        assert_eq!(in_memory(1024, true, 900, 900), 1924);
    }

    #[test]
    fn request_lines_that_cannot_be() {
        for good in [&b""[..], b"\r\n", b"GE", b"GET", b"GET /", b"\r\nM-SEARCH_X *"] { assert!(!bad_method(good), "{good:?}"); }
        for bad in [&b"\0"[..], b" ", b"\r\n ", b"get /", b"\x7f", b"\x15\x03", b"GET\0"] { assert!(bad_method(bad), "{bad:?}"); }
    }

    #[test]
    fn locations_that_read_bodies() {
        assert!(!reads_body(&Level::default(), &[]));
        assert!(reads_body(&Level { try_files: Some(Arc::new(TryFiles { files: Vec::new(), fallback: Fallback::Status(404), at: String::new(), written: String::new() })), ..Level::default() }, &[]));
        assert!(reads_body(&Level { post_action: Some("/a".into()), ..Level::default() }, &[]));
        let returns = Level { script: vec![Op::Return(204, Template::default(), String::new())], ..Level::default() };
        assert!(!reads_body(&returns, &[]));
        assert!(reads_body(&returns, &[Op::Break]));
    }

    #[test]
    fn chunk_sizes() {
        let chunk_size = |line: &str| {
            let mut d = Dechunk::default();
            chunks(format!("{line}\r\n").as_bytes(), &mut d, 0, u64::MAX).ok().map(|_| if d.part == ChunkPart::Trailer { 0 } else { d.size })
        };
        assert_eq!((chunk_size("a"), chunk_size("00"), chunk_size("5;x=1"), chunk_size("5 ")), (Some(10), Some(0), Some(5), Some(5)));
        assert_eq!((chunk_size("7ffffffffffffff"), chunk_size("07ffffffffffffff"), chunk_size("800000000000000")), (Some(i64::MAX as u64 / 16), Some(i64::MAX as u64 / 16), None));
        assert_eq!((chunk_size("7fffffffffffffff"), chunk_size("10000000000000000")), (None, None));
        assert_eq!((chunk_size("+5"), chunk_size(" 5"), chunk_size(""), chunk_size("5x")), (None, None, None, None));
    }

    #[test]
    fn content_length_digits_only() {
        let length = |v: &str| framing(&request(&format!("POST / HTTP/1.0\nContent-Length: {v}\n\n")).1);
        assert_eq!(length("9223372036854775807"), Ok(Some(i64::MAX as u64)));
        assert_eq!((length("+0"), length("9223372036854775808"), length("")), (Err(400), Err(400), Err(400)));
    }

    #[test]
    fn decodes_and_escapes_uris() {
        assert_eq!(decode("/a%20b%2fc").as_deref(), Some("/a b/c"));
        assert_eq!(decode("/a%2"), None);
        assert_eq!(decode("/a%zz"), None);
        assert_eq!(decode("/a%+1"), None);
        assert_eq!(escape_uri("/a b\"#%<>?\\^`{|}~\u{7f}"), "/a%20b%22%23%25%3C%3E%3F%5C%5E%60%7B%7C%7D~%7F");
        let (res, r) = request("GET /d%20s?a=b HTTP/1.0\n\n");
        assert_eq!((res, r.uri.as_str(), args(&r)), (Ok(()), "/d s", "?a=b"));
        assert_eq!(request("GET /%g HTTP/1.0\n\n").0, Err(400));
        assert_eq!(merge_slashes("//a///b/%2F/"), "/a/b/%2F/");
        let mut r = request("GET / HTTP/1.0\n\n").1;
        let level = Level { merge_slashes: true, ..Level::default() };
        assert_eq!((parse(&mut r, b"GET /foo//../b%2F/c HTTP/1.0\r\n\r\n", &level, false), r.uri.as_str()), (Ok(()), "/b/c"));
        let (_, r) = request("GET /foo///../bar HTTP/1.0\n\n");
        assert_eq!(r.uri, "/foo//bar");
        assert_eq!(request("GET /\x02 HTTP/1.0\n\n").0, Err(400));
        let (res, r) = request("GET /a/%2e/b/..?x#f HTTP/1.0\n\n");
        assert_eq!((res, r.uri.as_str(), args(&r)), (Ok(()), "/a/", "?x"));
        let (res, r) = request("GET http://h:80?x#f HTTP/1.0\n\n");
        assert_eq!((res, r.uri.as_str(), args(&r), r.host.as_deref()), (Ok(()), "/", "?x", Some("h")));
        assert_eq!([dots("/a/./b/."), dots("/a/b/../c/.."), dots("/a//.x"), dots("/a/../..")], [Some("/a/b/".into()), Some("/a/".into()), Some("/a//.x".into()), None]);
    }

    #[test]
    fn server_names() {
        let text = "http { server { listen 127.0.0.1:8080; server_name a; } server { listen 127.0.0.1:8080; server_name \"\"; } \
                    server { listen 127.0.0.1:8080; server_name *.b.c; } server { listen 127.0.0.1:8080; server_name *.x.b.c .d.e; } \
                    server { listen 127.0.0.1:8080; server_name f.*; server_name f.g.*; } \
                    server { listen 127.0.0.1:8080; server_name \"~^(?P<n1>[a-z]+)\\Q.h\\E$\"; } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let listen = "127.0.0.1:8080".parse().unwrap();
        let name = |host: Option<&str>| server(&config, listen, host, &Default::default()).0.name.clone();
        let cases = [(Some("zz"), "a"), (None, ""), (Some("y.b.c"), "*.b.c"), (Some("y.x.b.c"), "*.x.b.c"), (Some("d.e"), "*.x.b.c"), (Some("y.d.e"), "*.x.b.c"),
                     (Some("f.z"), "f.*"), (Some("f.g.z"), "f.*"), (Some("xyz.h"), "~^(?P<n1>[a-z]+)\\Q.h\\E$"), (Some("xyzah"), "a")];
        for (host, expected) in cases { assert_eq!(&*name(host), expected, "{host:?}"); }
        let captures = server(&config, listen, Some("xyz.h"), &Default::default()).1;
        assert_eq!(captures, [("0", "xyz.h"), ("1", "xyz"), ("n1", "xyz")].map(|(n, v)| (n.to_string(), v.to_string())));
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        name_captures(&mut r, captures);
        let names = crate::vars::Names { captures: vec!["n1".into()], ..Default::default() };
        assert_eq!(Template::parse_in(&names, "$0 $1 $n1").unwrap().render(&r, &Sent::default()), "xyz.h xyz xyz");
        let (_, mut r) = request("GET / HTTP/1.0\n\n");
        r.captures = vec![("n1".into(), "v".into())];
        assert_eq!(Template::parse_in(&names, "[$n1]").unwrap().render(&r, &Sent::default()), "[v]");
    }

    #[test]
    fn finds_servers_and_auto_redirects() {
        let text = "http { server { listen 127.0.0.1:8080; server_name a; location /p/ { proxy_pass http://127.0.0.1:8081; } \
                    location /q { } location /q/ { proxy_pass http://127.0.0.1:8081; } \
                    location /f/ { fastcgi_pass 127.0.0.1:8081; } location /m/ { set $memcached_key $uri; memcached_pass 127.0.0.1:8081; } } \
                    server { listen 127.0.0.1:8080; server_name b; } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let listen = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(&*server(&config, listen, Some("b"), &Default::default()).0.name, "b");
        assert_eq!(&*server(&config, listen, Some("c"), &Default::default()).0.name, "a");
        let s = &config.servers[0];
        assert_eq!((location(s, "/p").0, location(s, "/p").2), ("/p/", true));
        assert_eq!((location(s, "/p/x").0, location(s, "/p/x").2), ("/p/", false));
        assert_eq!((location(s, "/q").0, location(s, "/q").2), ("/q", false));
        assert_eq!((location(s, "/f").0, location(s, "/f").2), ("/f/", true));
        assert_eq!((location(s, "/m").0, location(s, "/m").2), ("/m/", true));
        assert!(!location(s, "").2);
    }

    #[test]
    fn regex_locations_set_their_captures() {
        let dir = std::env::temp_dir().join(format!("twinx-captures-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/f.txt"), "F").unwrap();
        let text = format!("http {{ server {{ location ~ ^/c/(\\w+)$ {{ return 200 $1; }} location ~ ^/a/(.+)$ {{ alias {}/sub/$1; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
        let s = &config.servers[0];
        let body = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let (mut resp, level, _) = block_on(answer(s, &r, Ok(()), located(s, &r, &r.uri), None));
            load(&r, level, &mut resp);
            String::from_utf8(resp.body).unwrap()
        };
        assert_eq!(body("/c/xyz"), "xyz");
        assert_eq!(body("/a/f.txt"), "F");
    }

    #[test]
    fn limit_except_and_proxy_pass_in_if() {
        let text = "http { server { location /lg { limit_except GET { proxy_pass http://127.0.0.1:1; } } \
                    location /i { set $t 1; if ($t) { proxy_pass http://127.0.0.1:1; } if ($t) { } } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let status = |line: &str| {
            let (_, r) = request(&format!("{line} HTTP/1.0\n\n"));
            let found = located(s, &r, &r.uri);
            (block_on(answer(s, &r, Ok(()), found, None)).0.status, found.1.proxy.is_some())
        };
        assert_eq!(status("HEAD /lg"), (404, false));
        assert_eq!(status("PUT /lg").1, true);
        assert_eq!(status("GET /i"), (500, false));
    }

    #[test]
    fn rewrites_redirect_with_the_arguments() {
        let text = "http { server { location /a { rewrite ^ http://e/$arg_x; } location /b { rewrite ^ http://e/?y=1; } \
                    location /c { rewrite ^/c http://e/? permanent; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let resp = block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0;
            (resp.status, resp.headers[0].1.to_string())
        };
        assert_eq!(answer("/a?x=1"), (302, "http://e/1?x=1".to_string()));
        assert_eq!(answer("/b?x=1"), (302, "http://e/?y=1&x=1".to_string()));
        assert_eq!(answer("/b"), (302, "http://e/?y=1".to_string()));
        assert_eq!(answer("/c?x=1"), (301, "http://e/".to_string()));
        assert_eq!(answer("/a?x=%2Fa%0D%3Fb%3D?c%3D"), (302, "http://e//a%0D?b%3D?c%3D?x=%2Fa%0D%3Fb%3D?c%3D".to_string()));
        assert_eq!(unescape_redirect("/%zz/%4z/%41%3d?%41"), "/zz//A=?%41");
        assert_eq!(unescape_redirect("/%4"), "/");
    }

    #[test]
    fn rewrites_to_uris() {
        let text = "http { server { location /a { rewrite ^/a(.*) /b$1?c=$1; rewrite ^/b /c; return 200 $uri:$args; } \
                    location /l { rewrite ^ /n last; return 403; } location /n { return 200 n$uri; } \
                    location /k { break; return 403; } location /r { rewrite ^/r(.*) http://e$1?$1 redirect; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let resp = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0;
            (resp.status, String::from_utf8(resp.body).unwrap(), resp.headers.first().map(|h| h.1.to_string()))
        };
        assert_eq!(get("/a/%25?x=1").1, "/c:c=/%25&x=1");
        assert_eq!(get("/a/x").1, "/c:c=/x");
        assert_eq!(get("/l?x=1").1, "n/n");
        assert_eq!(get("/k").0, 404);
        assert_eq!(get("/r/a+b").2.unwrap(), "http://e/a+b?/a%2Bb");
        assert_eq!(escape_args("a b#%&+;?\x7f"), "a%20b%23%25%26%2B%3B%3F%7F");
        assert_eq!(escape_args("\"<>\\^`{|}'\u{10FFFF}"), "%22%3C%3E%5C%5E%60%7B%7C%7D'%FF");
    }

    #[test]
    fn rewrites_keep_a_question_mark_of_the_uri() {
        let text = "http { server { location /a { rewrite ^/a(.*) /s$1 last; } location /e { rewrite ^/e(.*) $1; return 200 x; } \
                    location /s { return 200 $uri:$args; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let resp = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0;
            (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
        };
        assert_eq!(get("/a/b%3Fc"), (200, "/s/b?c:".to_string()));
        assert_eq!(get("/a/b%3Fc?d=e"), (200, "/s/b?c:d=e".to_string()));
        assert_eq!(get("/e").0, 500);
        assert_eq!(get("/e/").1, "x");
        assert_eq!(crate::vars::bytes(&decode("/%C3%A9%FF").unwrap()), b"/\xc3\xa9\xff");
        assert_eq!(crate::vars::bytes(&decode(&crate::vars::text(b"/\xff%41\xf4\x8f\xbc\xae%F4%8F%BC%AF")).unwrap()), b"/\xffA\xf4\x8f\xbc\xae\xf4\x8f\xbc\xaf");
    }

    #[test]
    fn named_captures_and_set_args() {
        let text = "http { server { location /r { rewrite ^/r/(?<a>\\w+)/(?P<b>\\w+)$ /s/$b/$a last; } location /s { return 200 \"$uri $a $b\"; } \
                    location /set { set $args \"x=y&$args\"; return 200 \"$args $arg_x $request_uri\"; } location /none { set $args \"\"; return 200 \"[$args]\"; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            String::from_utf8(block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0.body).unwrap()
        };
        assert_eq!(get("/r/p/q"), "/s/q/p p q");
        assert_eq!(get("/set?a=b"), "x=y&a=b y /set?a=b");
        assert_eq!(get("/none?a=b"), "[]");
    }

    #[test]
    fn regular_expressions_that_do_not_match_drop_the_numbered_captures() {
        let text = "http { server { location /if { if ($arg_v ~ (x)) { set $z 1; } if ($arg_v ~ (y)) { set $z 2; } return 200 \"$z [$1]\"; } \
                    location /rw { if ($arg_v ~ (?<a>x)) { set $q 1; } rewrite ^/none(y) /z; return 200 \"[$1] [$a]\"; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            String::from_utf8(block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0.body).unwrap()
        };
        assert_eq!(get("/if?v=x"), "1 []");
        assert_eq!(get("/if?v=xy"), "2 [y]");
        assert_eq!(get("/rw?v=x"), "[] [x]");
    }

    #[test]
    fn rewrite_directives_run_in_order() {
        let text = "http { server { listen 127.0.0.1:8080; set $x 1; rewrite ^/a /b; set $y $uri; rewrite ^/l /last last; \
                    if ($arg_r) { return 200 server; } if ($arg_b) { break; } set $x ${x}2; \
                    location / { return 200 \"$uri x=$x y=$y\"; } } \
                    server { listen 127.0.0.1:8081; location /t { if ($arg_a) { return 200 first; } set $z 1; if ($arg_c) { set $z 2; } \
                    if ($arg_b) { return 200 z=$z; } return 200 after; break; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let get = |i: usize, target: &str| {
            let s = &config.servers[i];
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            String::from_utf8(block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0.body).unwrap()
        };
        assert_eq!(get(0, "/a"), "/b x=12 y=/b");
        assert_eq!(get(0, "/l"), "/last x=1 y=/l");
        assert_eq!(get(0, "/x?r=1"), "server");
        assert_eq!(get(0, "/x?b=1"), "/x x=1 y=/x");
        assert_eq!(get(1, "/t?a=1&b=1"), "first");
        assert_eq!(get(1, "/t?b=1&c=1"), "z=2");
        assert_eq!(get(1, "/t?b=1"), "z=1");
        assert_eq!(get(1, "/t"), "after");
    }

    #[test]
    fn auth_request_lets_through_or_denies() {
        let text = "http { server { location /a { auth_request /x/a; auth_request_set $who $uri; } location /b { auth_request @n; } \
                    location /c { auth_request /missing; } location /d { auth_request off; } location = /x/a { return 204; } location @n { return 401; } \
                    location /e { auth_request /x/e; auth_request_set $who '$uri $request_uri $request_method $request'; } location = /x/e { rewrite ^ /x/moved last; } location = /x/moved { return 204; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let status = block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0.status;
            (status, r.shared.vars.borrow().clone())
        };
        for target in ["/e?a=1", "/e/longer/than/the/one/before"] {
            assert_eq!(answer(target).1.get("who"), Some(format!("/x/moved {target} GET GET {target} HTTP/1.0").as_str()));
            assert_eq!(answer("/a").1.get("who"), Some("/x/a"));
        }
        assert_eq!(answer("/b").0, 401);
        assert_eq!(answer("/c").0, 500);
        assert_eq!(answer("/d").0, 404);
        assert_eq!(s.locations[1].level.auth_request.as_deref(), Some("@n"));
        assert!(s.locations[3].level.auth_request.is_none());
    }

    #[test]
    fn access_rules_and_satisfy() {
        let text = "http { server { location /a { deny 127.0.0.2; allow 127.0.0.0/8; deny all; } location /b { deny all; } location /c { allow ::1; deny all; } \
                    location /d { satisfy any; deny all; auth_request /x/401; } location /e { satisfy any; deny all; auth_request /x/204; } \
                    location /f { satisfy all; allow all; auth_request /x/403; } location /g { satisfy any; auth_request /x/500; } \
                    location /h { satisfy any; auth_basic off; auth_basic_user_file /dev/null; deny all; } location = /x/401 { return 401; } location = /x/403 { return 403; } \
                    location = /x/204 { return 204; } location = /x/500 { return 500; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let status = |target: &str| { let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n")); block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0.status };
        assert_eq!(["/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h"].map(status), [404, 403, 403, 401, 404, 403, 500, 403]);
        assert!(s.locations[3].level.satisfy_any && !s.locations[5].level.satisfy_any);
        assert!(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", "http { allow 1.2.3; }"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err().starts_with("invalid parameter \"1.2.3\""));
        assert!(crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", "http { satisfy some; }"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err().starts_with("invalid value \"some\" in t:"));
    }

    #[test]
    fn a_subrequest_skips_the_access_phase_and_the_main_request_does_not() {
        let text = "events { } http { server { location /a { auth_request /deny; } location = /deny { deny all; return 204; } location = /closed { deny all; } location = /basic { auth_basic r; auth_basic_user_file /none; } \
                    location /named { try_files /none @n; } location @n { deny all; } } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let of = |target: &str| request(&format!("GET {target} HTTP/1.0\n\n")).1;
        let main = |target: &str| { let r = of(target); block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0.status };
        let sub = |target: &str| block_on(subrequest(s, &of("/a"), target)).0.status;
        assert_eq!(["/a", "/closed", "/basic", "/named"].map(main), [404, 403, 401, 403]);
        assert_eq!(["/a", "/closed", "/basic", "/named"].map(sub), [404; 4]);
        for target in ["/closed", "/basic"] {
            let mut to: Cow<'_, Request> = Cow::Owned(of(target));
            to.set_internal();
            assert!(block_on(access(s, location(s, target).1, &mut to)).is_some());
        }
    }

    #[test]
    fn satisfy_any_logs_a_final_403() {
        let log = log_path("satisfy-any");
        let text = format!("events {{ }} http {{ error_log {}; satisfy any; server {{ location /mixed {{ deny all; auth_request /401; }} location /deny {{ deny all; }} location = /401 {{ return 401; }} }} }}", log.display());
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let refused = |target: &str| { let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n")); block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0 };
        let logged = || std::fs::read_to_string(&log).unwrap_or_default().matches("access forbidden by rule").count();
        assert_eq!((refused("/mixed").status, logged()), (401, 0));
        assert_eq!((refused("/deny").status, logged()), (403, 1));
        std::fs::remove_file(&log).unwrap();
    }

    #[test]
    fn a_user_file_that_is_a_directory_is_refused_at_the_read() {
        let (log, dir) = (log_path("user-file"), std::env::temp_dir());
        let text = format!("events {{ }} http {{ error_log {}; auth_basic r; server {{ location /d {{ auth_basic_user_file {}; }} location /n {{ auth_basic_user_file /none/users; }} }} }}", log.display(), dir.display());
        let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &dir).unwrap();
        let s = &config.servers[0];
        for (target, status, said) in [("/d", 500, format!(" [crit] {}#0: pread() \"{}\" failed (21: Is a directory)", std::process::id(), dir.display())), ("/n", 403, format!(" [error] {}#0: open() \"/none/users\" failed (2: No such file or directory)", std::process::id()))] {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\nAuthorization: Basic YTpi\n\n"));
            assert_eq!(block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0.status, status);
            let text = std::fs::read_to_string(&log).unwrap();
            assert!(text.contains(&said), "{text}");
        }
        std::fs::remove_file(&log).unwrap();
    }

    #[test]
    fn rewrites_with_break_and_named_locations() {
        let text = "http { server { location /a { rewrite ^/a(.*) /b break; return 403; } location @n { return 200 n$uri; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        assert!(location(s, "@n").0.is_empty());
        let (_, r) = request("GET /a?x=1 HTTP/1.0\n\n");
        assert_eq!(block_on(respond(s, &r, Ok(()), location(s, &r.uri), None)).0.status, 404);
        let named = (s.locations[1].path.as_str(), &s.locations[1].level, false);
        assert_eq!(block_on(respond(s, &r, Ok(()), named, None)).0.body, b"n/a");
    }

    #[test]
    fn sets_limit_rate() {
        let text = "http { server { set $limit_rate 1k; location /a { set $limit_rate $arg_l; return 200 $limit_rate; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let rate = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            String::from_utf8(block_on(super::answer(s, &r, Ok(()), location(s, &r.uri), None)).0.body).unwrap()
        };
        assert_eq!(rate("/a?l=40k"), "40960");
        assert_eq!(rate("/a?l=2M"), "2097152");
        assert_eq!(rate("/a?l=x"), "1024");
        assert_eq!(rate("/a"), "1024");
    }

    #[test]
    fn set_of_changeable_variables() {
        let text = "http { map $uri $cm { default from-map; } geo $cg { default from-geo; } server {
            location /before { return 200 \"$cm $cg\"; }
            location /after { set $cm from-set; set $cg set-geo; return 200 \"$cm $cg\"; }
            location /both { set $cx $cm; set $cm from-set; return 200 \"$cx $cm\"; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let body = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            String::from_utf8(block_on(super::answer(s, &r, Ok(()), location(s, &r.uri), None)).0.body).unwrap()
        };
        assert_eq!(body("/before"), "from-map from-geo");
        assert_eq!(body("/after"), "from-set set-geo");
        assert_eq!(body("/both"), "from-map from-set");
        let text = "events { } http { server { set $proxy_host h; set $proxy_port 1; } }";
        let built = crate::conf::analyze(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir(), &crate::host::Os, Vec::new()).0.map(drop).map_err(|r| r.error);
        assert_eq!(built, Ok(()));
    }

    #[test]
    fn set_and_if() {
        let text = "http { server { set $s srv; if ($s) { set $t x; } location / { if ($arg_a) { set $v \"[$arg_a]\"; add_header X-If $s; } set $w $v$t; return 200 $v$w; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let (resp, level, _) = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None));
            (String::from_utf8(resp.body).unwrap(), level.add_header.len())
        };
        assert_eq!(answer("/?a=1"), ("[1][1]x".to_string(), 1));
        assert_eq!(answer("/?a=0"), ("x".to_string(), 0));
        assert_eq!(answer("/"), ("x".to_string(), 0));
        let text = "http { server { if ($arg_r) { return 200 r; } location / { return 200 l; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let body = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            String::from_utf8(block_on(super::answer(s, &r, Ok(()), location(s, &r.uri), None)).0.body).unwrap()
        };
        assert_eq!((body("/?r=1"), body("/")), ("r".to_string(), "l".to_string()));
        let refused = |text: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err();
        assert_eq!(refused("http { server { set $uri x; } }"), "the duplicate \"uri\" variable in t:1");
        assert_eq!(refused("http { server { set $proxy_host x; } }"), "\"set\" of the \"$proxy_host\" variable is not implemented by twinx in t:1");
        assert_eq!(refused("http { server { if $a { } } }"), "invalid condition \"$a\" in t:1");
        assert_eq!(refused("http { server { if ($arg_a <> b) { } } }"), "unexpected \"<>\" in condition in t:1");
        assert_eq!(refused("http { server { if ($arg_a ~ a( ) { } } }").split(" in t").next().unwrap(), "pcre2_compile() failed: missing closing parenthesis in \"a(\"");
        assert_eq!(refused("http { server { location / { if ($arg_a) { listen 80; } } } }"), "\"listen\" directive is not allowed here in t:1");
    }

    #[test]
    fn if_conditions() {
        let dir = std::env::temp_dir().join(format!("twinx-if-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("f"), "").unwrap();
        let text = format!("http {{ server {{ location /eq {{ if ( $arg_c != 1 ) {{ return 204; }} }} \
                            location /re {{ if ($arg_c ~* ^F(o+)) {{ return 200 $1; }} }} \
                            location /f {{ if (!-f {d}/$arg_c) {{ return 204; }} }} location /x {{ if (-x {d}/$arg_c) {{ return 204; }} }} \
                            location /e {{ if (-e {d}/$arg_c) {{ return 204; }} }} location /d {{ if (-d {d}/$arg_c) {{ return 204; }} }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let get = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let resp = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0;
            (resp.status, String::from_utf8(resp.body).unwrap())
        };
        assert_eq!((get("/eq?c=2").0, get("/eq?c=1").0), (204, 404));
        assert_eq!(get("/re?c=fOOd"), (200, "OO".to_string()));
        assert_eq!(get("/re?c=bar").0, 404);
        assert_eq!((get("/f?c=d").0, get("/f?c=f").0), (204, 404));
        assert_eq!((get("/x?c=d").0, get("/x?c=f").0), (204, 404));
        assert_eq!((get("/e?c=f").0, get("/e?c=n").0), (204, 404));
        assert_eq!((get("/d?c=d").0, get("/d?c=f").0), (204, 404));
    }

    #[test]
    fn rewrites_cookies() {
        let text = "http { server { proxy_cookie_domain .a.org b.org; proxy_cookie_domain ~^(.+)\\.com$ $1.net; proxy_cookie_path /p/ /$server_name/; proxy_cookie_path ~*^/R/(.*) /$1; \
                    location /off/ { proxy_cookie_domain off; proxy_cookie_path off; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (on, off) = (&config.servers[0].level, &config.servers[0].locations[0].level);
        let (_, r) = request("GET / HTTP/1.0\n\n");
        let rw = |cookie: &str, level: &Level| rewrite_cookie(&r, cookie, level).unwrap();
        assert_eq!(rw("v=1;domain=.A.org", on).as_deref(), Some("v=1; domain=.b.org"));
        assert_eq!(rw("v=1; Domain = x.COM ;Secure", on).as_deref(), Some("v=1; Domain=x.net; Secure"));
        assert_eq!(rw("v=1; Path=/p/x; Domain=c.org", on).as_deref(), Some("v=1; Path=/localhost/x; Domain=c.org"));
        assert_eq!(rw("v=1; Path=/r/x", on).as_deref(), Some("v=1; Path=/x"));
        assert_eq!(rw("v=1; Path=/q/; Domain=c.org; Max-Age=1", on), None);
        assert_eq!(rw("v; Path=/p/", on), None);
        assert_eq!(rw(" v = 1 = 2 ;; PATH = /p/a=b ; Domain", on).as_deref(), Some("v=1 = 2; ; PATH=/localhost/a=b; Domain"));
        assert_eq!(rw("=1; Path=/p/; path=/R/\u{e9}", on).as_deref(), Some("=1; Path=/localhost/; path=/\u{e9}"));
        assert_eq!(rw("v=1; Path=/p/", off), None);
        let refused = |text: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err();
        assert_eq!(refused("http { proxy_cookie_path off; proxy_cookie_path /a /b; }"), "\"proxy_cookie_path\" directive is duplicate in t:1");
        assert_eq!(refused("http { proxy_cookie_path on; }"), "invalid parameter \"on\" in t:1");
    }

    #[test]
    fn sets_the_body_sent_to_proxied_servers() {
        let _busy = serving_on();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let got = thread::spawn(move || {
            (0..3).map(|_| {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap();
                s.write_all(b"HTTP/1.0 204 No Content\r\n\r\n").unwrap();
                String::from_utf8_lossy(&buf[..n]).into_owned()
            }).collect::<Vec<_>>()
        });
        let upstream = Arc::new(crate::upstream::Upstream::new(vec![crate::upstream::Peer::new(addr)]));
        let p = Proxy { host: "h".into(), scheme: String::new(), ssl: false, upstream, uri: None, url: None, grpc: false, groups: Default::default(), implicit: Default::default() };
        let set = Some(Template::parse("b=$arg_a").unwrap());
        let level = Level { proxy_buffer_size: 4096, proxy_connect_timeout: Duration::from_secs(1), proxy_read_timeout: Duration::from_secs(1), proxy_set_body: set, ..Level::default() };
        let (_, mut r) = request("POST /a?a=1 HTTP/1.0\nContent-Length: 3\n\n");
        r.body = b"xyz".to_vec().into();
        assert_eq!(block_on(proxy(&p, &level, &r, "", None)).status, 204);
        assert!(crate::stream::buffer().capacity() >= 4096);
        let level = Level { proxy_set_body: None, proxy_pass_request_body: true, proxy_set_header: vec![("Content-Length".into(), Template::parse("7").unwrap(), crate::conf::Written { value: "7".into(), at: "t:1".into() })], ..level };
        assert_eq!(block_on(proxy(&p, &level, &r, "", None)).status, 204);
        let level = Level { proxy_pass_request_body: false, proxy_set_header: Vec::new(), ..level };
        assert_eq!(block_on(proxy(&p, &level, &r, "", None)).status, 204);
        let sent = got.join().unwrap();
        assert!(sent[2].contains("Content-Length: 3\r\n") && sent[2].ends_with("\r\n\r\n"), "{sent:?}");
        assert!(sent[0].contains("Content-Length: 3\r\n") && sent[0].ends_with("\r\n\r\nb=1"), "{sent:?}");
        assert!(sent[1].contains("Content-Length: 7\r\n") && !sent[1].contains("Content-Length: 3") && sent[1].ends_with("\r\n\r\nxyz"), "{sent:?}");
    }

    #[test]
    fn requests_of_one_connection_share_nothing_but_their_buffers() {
        let _busy = serving_on();
        let lines = ["200 OK", "200 Fine", "404 Not Found", "299 ", "299 Odd", "200 OK"];
        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let asked = thread::spawn(move || {
                let ((mut s, _), mut b) = (listener.accept().unwrap(), [0; 4096]);
                lines.map(|line| {
                    let n = s.read(&mut b).unwrap();
                    s.write_all(format!("HTTP/1.1 {line}\r\nX-A: {line}\r\nContent-Length: 5\r\n\r\nhello").as_bytes()).unwrap();
                    String::from_utf8_lossy(&b[..n]).into_owned()
                })
            });
            let set: String = (0..9).map(|i| format!("proxy_set_header X-{i} $request_uri-{i};")).collect();
            let (mut c, _task) = served_by(&format!("upstream u {{ server {addr}; keepalive 2; }} server {{ location / {{ proxy_pass http://u/v/; proxy_http_version 1.1; proxy_set_header Connection ''; {set} add_header X-U '$upstream_addr $upstream_status' always; }} }}")).await;
            for (i, line) in lines.iter().enumerate() {
                c.write_all(format!("GET /{}%20b HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(6 - i)).as_bytes()).await.unwrap();
                let mut got = Vec::new();
                while !got.ends_with(b"hello") { assert!(c.read_buf(&mut got).await.unwrap() > 0) }
                let got = String::from_utf8(got).unwrap();
                assert!(got.starts_with(&format!("HTTP/1.1 {line}\r\n")) && got.contains(&format!("\r\nX-A: {}\r\n", line.trim())), "{got}");
                assert!(got.contains(&format!("\r\nX-U: {addr} {}\r\n", &line[..3])), "{got}");
            }
            for (i, asked) in asked.join().unwrap().iter().enumerate() {
                let path = format!("{}%20b", "a".repeat(6 - i));
                let set: String = (0..9).map(|n| format!("X-{n}: /{path}-{n}\r\n")).collect();
                assert_eq!(*asked, format!("GET /v/{path} HTTP/1.1\r\n{set}Host: u\r\n\r\n"));
            }
        });
    }

    #[test]
    fn an_http2_answer_is_all_here_once_its_stream_ended_whole() {
        use crate::h2::End;
        for (end, length, trailers, here) in [(End::Whole, 5, false, true), (End::Closed, 5, false, false), (End::Failed, 5, false, false), (End::Whole, 6, false, false), (End::Whole, 5, true, false)] {
            let slot = crate::h2::slot_for(None);
            slot.lock().unwrap().end = end;
            let trailers = trailers.then(|| Trailers { slot: slot.clone(), hide: Vec::new(), pass: Vec::new(), to: Rc::default() });
            let conn = Conn::new(Stream::Pipe(tokio::io::duplex(1).0.into()), Instant::now());
            let rest = Rest { conn: Some(conn), answer: b"head hello".to_vec(), end: 5, length: Some(length), chunked: false, rate: 0, started: Instant::now(), wait: None, keep: true, home: None, held: None, trailers, slot: Some(slot), sizes: Err(4096), coder: None, part: None, to: None, store: None, raw: None };
            assert_eq!(rest.all_here(), here, "{end:?} {length}");
        }
    }

    #[test]
    fn a_whole_answer_waits_for_a_slow_client_and_ends_with_499_for_one_that_left() {
        let level = Level::default();
        for leaves in [false, true] {
            block_on(async {
                let (mut to, mut client) = pair().await;
                let mut filled = 0;
                while let Ok(n) = to.tcp().unwrap().try_write(&[b'-'; 65536]) { filled += n; }
                let rest = Rest { conn: Some(Conn::new(pair().await.0, Instant::now())), answer: b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec(), end: 19, length: Some(5), chunked: false, rate: 0, started: Instant::now(), wait: None, keep: false, home: None, held: None, trailers: None, slot: None, sizes: Err(4096), coder: None, part: None, to: None, store: None, raw: None };
                assert!(rest.all_here());
                let mut resp = Response { status: 200, upstream_bytes: Some(vec![[0; 3]]), ..Response::default() };
                let passing = pass_whole(&mut to, Box::new(rest), &mut resp, b"head ", Pace::new(0, 0, 0), &level);
                let reading = async {
                    tokio::task::yield_now().await;
                    if leaves { client.shutdown().await.unwrap(); return Vec::new() }
                    let mut got = Vec::new();
                    while got.len() < filled + 10 { assert!(client.read_buf(&mut got).await.unwrap() > 0); }
                    got.split_off(filled)
                };
                let (passed, got) = tokio::join!(passing, reading);
                assert_eq!((passed, &got[..], resp.status), if leaves { ((false, (0, 0)), &b""[..], 499) } else { ((true, (10, 5)), &b"head hello"[..], 200) });
                assert_eq!(resp.upstream_bytes, Some(vec![[5, 24, 0]]));
            });
        }
    }

    #[test]
    fn refusals_of_one_connection_are_answered_and_logged_each_for_itself() {
        let _busy = serving_on();
        let errors = std::env::temp_dir().join(format!("twinx-refused-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&errors);
        let limit = "limit_req zone=http_test_refused;";
        let http = format!("limit_req_zone $binary_remote_addr zone=http_test_refused:1m rate=1r/m; error_log {}; server {{ server_name s; root /twinx-none; log_not_found off; \
            location / {{ {limit} limit_req_status 429; error_page 429 =200 /busy; }} location = /busy {{ add_header X-L \"$limit_req_status $request_uri $uri $args $request_method\"; return 200 ok; }} \
            location /page {{ {limit} }} location /quiet {{ {limit} limit_req_log_level warn; }} location /dry {{ {limit} limit_req_dry_run on; }} location /named {{ {limit} error_page 503 @n; }} location @n {{ return 503 \"n $uri\"; }} }}", errors.display());
        let (long, page) = ("h".repeat(300), page(503));
        let cases = [
            ("GET", "/page", "a", 404, ""), ("GET", "/x?b=1", "a", 200, "ok"), ("GET", "/page/2", long.as_str(), 503, page.as_str()), ("GET", "/quiet", "a", 503, page.as_str()),
            ("POST", "/y", "b", 200, "ok"), ("GET", "/named/1", "a", 503, "n /named/1"), ("GET", "/dry", "c", 404, ""), ("GET", "/page", "a", 503, page.as_str()),
        ];
        block_on(async {
            let (mut c, _task) = served_by(&http).await;
            for (method, target, host, status, body) in cases {
                c.write_all(format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
                let whole = |got: &[u8]| {
                    let (head, body) = std::str::from_utf8(got).unwrap().split_once("\r\n\r\n")?;
                    let length: usize = head.split("Content-Length: ").nth(1)?.lines().next()?.parse().unwrap();
                    (body.len() == length).then(|| (head.to_string(), body.to_string()))
                };
                let mut got = Vec::new();
                let (head, sent) = loop {
                    if let Some(whole) = whole(&got) { break whole }
                    assert!(c.read_buf(&mut got).await.unwrap() > 0);
                };
                assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{target}: {head}");
                if status != 404 { assert_eq!(sent, body, "{target}"); }
                let told = (body == "ok").then(|| format!("REJECTED {target} /busy  GET"));
                assert_eq!(head.split("X-L: ").nth(1), told.as_deref(), "{head}");
            }
        });
        let logged = std::fs::read_to_string(&errors).unwrap();
        let _ = std::fs::remove_file(&errors);
        let refused = cases[1..].iter().filter(|c| c.1 != "/quiet");
        assert_eq!(logged.lines().count(), refused.clone().count(), "{logged}");
        for (line, (method, target, host, ..)) in logged.lines().zip(refused) {
            let (time, rest) = line.split_at("2026/12/23 01:00:00".len());
            assert!(chrono::NaiveDateTime::parse_from_str(time, "%Y/%m/%d %H:%M:%S").is_ok(), "{line}");
            let dry = if *target == "/dry" { ", dry run" } else { "" };
            let excess = line.split("excess: ").nth(1).and_then(|l| l.split(' ').next()).unwrap();
            assert!(excess.len() == 5 && excess.parse::<f64>().is_ok_and(|e| (0.5..=1.0).contains(&e)), "{line}");
            assert_eq!(rest, format!(" [error] {}#0: limiting requests{dry}, excess: {excess} by zone \"http_test_refused\", client: 127.0.0.1, server: s, request: \"{method} {target} HTTP/1.1\", host: \"{host}\"", std::process::id()));
        }
    }

    #[test]
    fn requests_of_one_fastcgi_connection_share_nothing_but_their_buffers() {
        let _busy = serving_on();
        let long = "e".repeat(200);
        let answers: [(String, bool, u16); 7] = [
            ("X-A: 1\r\nContent-Type: a/b\r\n\r\nhello".into(), false, 200),
            ("Status: 404 Gone\r\nX-A: 2\r\nX-A: 3\r\n\r\nhello".into(), true, 404),
            ("Location: /x\r\nX-A: \r\n\r\nhello".into(), false, 302),
            (format!("X-A: {long}\nContent-Length: 5\n\nhello"), true, 200),
            ("Status: 200\nX-B:  b \n\nhello".into(), false, 200),
            ("X-A: 6\n\nhello".into(), true, 200),
            ("X-A: 7\n\nhello".into(), false, 200),
        ];
        block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let sends = answers.clone();
            let asked = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                s.set_nodelay(true).unwrap();
                sends.map(|(answer, apart, _)| {
                    let (mut b, mut got) = ([0; 4096], Vec::new());
                    while !got.ends_with(&[1, crate::fastcgi::STDIN, 0, 1, 0, 0, 0, 0]) { let n = s.read(&mut b).unwrap(); assert!(n > 0); got.extend_from_slice(&b[..n]); }
                    let (mut out, mut end) = (Vec::new(), Vec::new());
                    crate::fastcgi::record(crate::fastcgi::STDOUT, answer.as_bytes(), &mut out);
                    crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut end);
                    if apart { s.write_all(&out).unwrap(); thread::sleep(Duration::from_millis(5)); s.write_all(&end).unwrap(); } else { s.write_all(&[out, end].concat()).unwrap(); }
                    got
                })
            });
            let (mut c, _task) = served_by(&format!("upstream u {{ server {addr}; keepalive 2; }} server {{ location / {{ fastcgi_pass u; fastcgi_keep_conn on; fastcgi_param U $request_uri; add_header X-U '$upstream_addr $upstream_status' always; }} }}")).await;
            for (i, (answer, apart, status)) in answers.iter().enumerate() {
                let sent = format!("GET /{} HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(7 - i));
                c.write_all(sent.as_bytes()).await.unwrap();
                let mut got = Vec::new();
                while !got.ends_with(b"\r\n\r\nhello") && !got.ends_with(b"0\r\n\r\n") { assert!(c.read_buf(&mut got).await.unwrap() > 0) }
                let got = String::from_utf8(got).unwrap();
                assert!(got.starts_with(&format!("HTTP/1.1 {status} ")) && got.contains(&format!("\r\nX-U: {addr} {status}\r\n")), "{got}");
                let given = |text: &str| text.lines().filter_map(|l| l.strip_prefix("X-A:")).map(|v| v.trim().to_string()).collect::<Vec<_>>();
                assert_eq!(given(&got), given(answer));
                if *apart { tokio::time::sleep(Duration::from_millis(20)).await; }
            }
            for (i, asked) in asked.join().unwrap().iter().enumerate() {
                let path = "a".repeat(7 - i);
                let mut want = Vec::new();
                crate::fastcgi::record(crate::fastcgi::BEGIN_REQUEST, &[0, 1, 1, 0, 0, 0, 0, 0], &mut want);
                let pairs = [&[1, 1 + path.len() as u8][..], format!("U/{path}").as_bytes(), &[9, 1], b"HTTP_HOSTa"].concat();
                for kind in [&pairs[..], &[]] { crate::fastcgi::record(crate::fastcgi::PARAMS, kind, &mut want); }
                crate::fastcgi::stdin(&[], true, &mut want);
                assert_eq!(*asked, want, "{i}");
            }
        });
    }

    #[test]
    fn writes_the_same_request_to_proxied_servers() {
        let _busy = serving_on();
        let head = "Host: h\nUser-Agent: t\nConnection: close\nAccept: */*\nX-A: 1\nX-A: caf\u{e9}\n";
        let cases: [(&str, String, &str, &str); 6] = [
            ("proxy_pass http://ADDR;", format!("GET /a/b%20c?x=1 HTTP/1.1\n{head}\n"), "", "GET /a/b%20c?x=1 HTTP/1.1\r\nHost: ADDR\r\nUser-Agent: t\r\nAccept: */*\r\nX-A: 1\r\nX-A: café\r\n\r\n"),
            ("proxy_pass http://u; proxy_http_version 1.0;", format!("HEAD /a/b HTTP/1.1\n{head}\n"), "", "HEAD /a/b HTTP/1.0\r\nHost: u\r\nUser-Agent: t\r\nAccept: */*\r\nX-A: 1\r\nX-A: café\r\n\r\n"),
            ("proxy_pass http://u/up/; proxy_method PUT; proxy_set_header X-B $uri; proxy_set_header X-C $proxy_host; proxy_set_header Accept ''; proxy_set_header x-a fixed;", format!("POST /a/b%20c?x=1 HTTP/1.1\n{head}Content-Length: 3\n\n"), "xyz", "PUT /up/b%20c?x=1 HTTP/1.1\r\nX-B: /a/b c\r\nX-C: u\r\nx-a: fixed\r\nHost: u\r\nContent-Length: 3\r\nUser-Agent: t\r\n\r\nxyz"),
            ("proxy_pass http://u; proxy_set_header Host $host; proxy_set_body b=$arg_x;", format!("POST /a/b?x=1 HTTP/1.1\n{head}Content-Length: 3\n\n"), "xyz", "POST /a/b?x=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nUser-Agent: t\r\nAccept: */*\r\nX-A: 1\r\nX-A: café\r\n\r\nb=1"),
            ("proxy_pass http://u; proxy_pass_request_headers off;", format!("POST /a/b HTTP/1.1\n{head}Content-Length: 0\n\n"), "", "POST /a/b HTTP/1.1\r\nHost: u\r\nContent-Length: 0\r\n\r\n"),
            ("proxy_pass http://$arg_to/v;", format!("GET /a/b?to=u HTTP/1.1\n{head}\n"), "", "GET /v HTTP/1.1\r\nHost: u\r\nUser-Agent: t\r\nAccept: */*\r\nX-A: 1\r\nX-A: café\r\n\r\n"),
        ];
        for (directives, head, body, want) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let got = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let (mut buf, mut chunk) = (Vec::new(), [0; 1024]);
                while !(buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.ends_with(body.as_bytes()) || buf.ends_with(b"\r\n\r\nb=1")) {
                    let Ok(n @ 1..) = s.read(&mut chunk) else { break };
                    buf.extend_from_slice(&chunk[..n]);
                }
                s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
                crate::vars::text(&buf).to_string()
            });
            let text = format!("events {{ }} http {{ upstream u {{ server {addr}; }} server {{ location /a/ {{ {} }} }} }}", directives.replace("ADDR", &addr.to_string()));
            let config = crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
            let server = &config.servers[0];
            let resp = block_on(async {
                let (parsed, mut r) = request(&head);
                r.body = body.as_bytes().to_vec().into();
                *answer(server, &r, parsed, located(server, &r, &r.uri), None).await.0
            });
            let host = if directives.contains("ADDR") { addr.to_string() } else { "u".to_string() };
            assert_eq!((resp.status, resp.upstream_addr, resp.upstream_status, resp.proxy_host), (204, Some(addr.to_string()), Some("204".to_string()), Some(host)), "{directives}");
            assert_eq!(got.join().unwrap().replace(&addr.to_string(), "ADDR"), want, "{directives}");
        }
    }

    #[test]
    fn sends_fastcgi_stdin_of_a_file_in_pieces() {
        let path = std::env::temp_dir().join(format!("twinx-stdin-pieces-{}", std::process::id()));
        for len in [0, 1000, 32768, 65535, 65536, 100_000] {
            let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            std::fs::write(&path, &body).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            for ends in [true, false] {
                let (mut at, mut got, mut want) = (0, Vec::new(), Vec::new());
                loop {
                    let mut out = Vec::new();
                    at = stdin_piece(&file, (at, len), ends, &mut out).unwrap();
                    assert!(out.len() <= 32768 + 16);
                    got.extend(out);
                    if at == len { break }
                }
                crate::fastcgi::stdin(&body, ends, &mut want);
                assert!(got == want, "{len} {ends}");
            }
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn streams_chunked_bodies_to_fastcgi_stdin() {
        block_on(async {
            let ((mut client, mut out), (mut to, mut up)) = (pair().await, pair().await);
            out.write_all(b"c\r\n3\r\nabc\r\n0\r\n\r\nNEXT").await.unwrap();
            let mut u = Unread { left: 0, chunked: Some(Chunked::after(b"2\r\nxy\r\n2\r\nz".to_vec(), 100).1), rest: Vec::new(), cut: false, wait: None, expired: None };
            stream_stdin(&mut u, &mut client, &mut to, 100, (Duration::from_secs(5), &Cell::new(0))).await.unwrap();
            drop(to);
            let mut got = Vec::new();
            up.read_to_end(&mut got).await.unwrap();
            let mut want = Vec::new();
            crate::fastcgi::stdin(b"cabc", true, &mut want);
            assert_eq!((got, u.rest.as_slice(), u.chunked.is_none()), (want, &b"NEXT"[..], true));
            let mut u = Unread { left: 0, chunked: Some(Chunked::new(b"zz\r\n".to_vec())), rest: Vec::new(), cut: false, wait: None, expired: None };
            assert!(stream_stdin(&mut u, &mut client, &mut pair().await.0, 100, (Duration::from_secs(5), &Cell::new(0))).await.is_err());
        });
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Responds { Closes, ReadsOn, Stderr, HeadFirst }

    async fn responds(mut conn: tokio::net::TcpStream, how: Responds) -> usize {
        use crate::fastcgi::{END_REQUEST, STDERR, STDOUT, record};
        let sent = |parts: &[(u8, &[u8])]| { let mut out = Vec::new(); parts.iter().for_each(|p| record(p.0, p.1, &mut out)); out };
        let (head, end) = (&b"Content-Type: text/plain\nContent-Length: 5\n\n"[..], [0; 8]);
        let whole = [head, b"early"].concat();
        let (mut buf, mut got) = (Vec::new(), 0);
        loop {
            while let Some((kind, content, total)) = crate::fastcgi::whole(&buf) {
                let length = content.len();
                buf.drain(..total);
                let now = match (kind, length, how) {
                    (4, 0, Responds::Closes | Responds::ReadsOn) | (5, 0, Responds::Stderr) => sent(&[(STDOUT, &whole), (END_REQUEST, &end)]),
                    (4, 0, Responds::Stderr) => sent(&[(STDERR, b"noise")]),
                    (4, 0, Responds::HeadFirst) => sent(&[(STDOUT, head)]),
                    (5, 0, Responds::HeadFirst) => sent(&[(STDOUT, b"early"), (END_REQUEST, &end)]),
                    _ => Vec::new(),
                };
                conn.write_all(&now).await.unwrap();
                if kind == 5 { got += length; }
                if (kind, length, how) == (4, 0, Responds::Closes) || (kind, length) == (5, 0) && how != Responds::ReadsOn { return got }
            }
            if !matches!(conn.read_buf(&mut buf).await, Ok(n) if n > 0) { return got }
        }
    }

    async fn uploads(how: Responds, directives: &str, stalls: bool) -> (String, bool, usize) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let responder = crate::clock::spawn_local(async move { responds(listener.accept().await.unwrap().0, how).await });
        let (client, task) = served(&format!("client_body_timeout 400ms; fastcgi_request_buffering off; {directives} location / {{ fastcgi_pass {addr}; }}")).await;
        let (mut from, mut to) = client.into_split();
        let done = Cell::new(false);
        let sends = async {
            to.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 40000\r\n\r\n").await.unwrap();
            for i in 0..10 {
                if to.write_all(&[b'x'; 4000]).await.is_err() { break }
                tokio::time::sleep(Duration::from_millis(if stalls && i == 1 { 800 } else { 30 })).await;
            }
            done.set(true);
        };
        let reads = async {
            let (mut got, mut early) = (Vec::new(), false);
            while matches!(from.read_buf(&mut got).await, Ok(n) if n > 0) { early |= !done.get(); }
            (String::from_utf8_lossy(&got).into_owned(), early)
        };
        let ((answer, early), ()) = tokio::join!(reads, sends);
        drop((from, to));
        within(Some(Duration::from_secs(5)), task).await.unwrap().unwrap();
        (answer, early, within(Some(Duration::from_secs(5)), responder).await.unwrap().unwrap())
    }

    #[test]
    fn an_early_fastcgi_answer_ends_the_upload() {
        let _busy = serving_on();
        block_on(async {
            for how in [Responds::Closes, Responds::ReadsOn] {
                for directives in ["fastcgi_buffering off;", "fastcgi_keep_conn on;"] {
                    for stalls in [false, true] {
                        let (answer, early, got) = uploads(how, directives, stalls).await;
                        assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("\r\n\r\nearly"), "{how:?} {directives} {stalls}: {answer}");
                        assert!(early && got < 40000, "{how:?} {directives} {stalls}: {got}");
                    }
                }
            }
            let (answer, early, got) = uploads(Responds::Closes, "", false).await;
            assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("\r\n\r\nearly") && early && got < 40000, "{got} {answer}");
        });
    }

    #[test]
    fn a_fastcgi_upload_goes_on_until_the_answer_has_ended() {
        let _busy = serving_on();
        block_on(async {
            for how in [Responds::Stderr, Responds::HeadFirst] {
                for directives in ["", "fastcgi_buffering off;", "fastcgi_keep_conn on;"] {
                    let (answer, _, got) = uploads(how, directives, false).await;
                    assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("\r\n\r\nearly"), "{how:?} {directives}: {answer}");
                    assert_eq!(got, 40000, "{how:?} {directives}");
                }
            }
            let (answer, _, got) = uploads(Responds::ReadsOn, "", false).await;
            assert!(answer.ends_with("\r\n\r\nearly") && got == 40000, "{got} {answer}");
            for (how, directives) in [(Responds::Stderr, "fastcgi_buffering off;"), (Responds::ReadsOn, "")] {
                let (answer, _, got) = uploads(how, directives, true).await;
                assert_eq!((answer.as_str(), got), ("", 8000), "{how:?} {directives}");
            }
        });
    }

    #[test]
    fn the_fastcgi_read_timeout_starts_after_the_upload() {
        let _busy = serving_on();
        block_on(async {
            let (answer, _, got) = uploads(Responds::Stderr, "fastcgi_read_timeout 150ms;", false).await;
            assert!(answer.starts_with("HTTP/1.1 200") && got == 40000, "{got} {answer}");
        });
    }

    #[test]
    fn a_fastcgi_connection_with_a_cut_upload_is_not_kept() {
        let _busy = serving_on();
        block_on(async {
            for (how, connections) in [(Responds::ReadsOn, 2), (Responds::Stderr, 1)] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let accepted = std::rc::Rc::new(Cell::new(0));
                let count = accepted.clone();
                let responder = crate::clock::spawn_local(async move {
                    while let Ok((mut conn, _)) = listener.accept().await {
                        count.set(count.get() + 1);
                        crate::clock::spawn_local(async move {
                            let (mut buf, mut out) = (Vec::new(), Vec::new());
                            crate::fastcgi::record(crate::fastcgi::STDOUT, b"Content-Length: 2\n\nok", &mut out);
                            crate::fastcgi::record(crate::fastcgi::END_REQUEST, &[0; 8], &mut out);
                            loop {
                                while let Some((kind, content, total)) = crate::fastcgi::whole(&buf) {
                                    buf.drain(..total);
                                    if content.is_empty() && kind == if how == Responds::ReadsOn { 4 } else { 5 } { let _ = conn.write_all(&out).await; }
                                }
                                if !matches!(conn.read_buf(&mut buf).await, Ok(n) if n > 0) { return }
                            }
                        });
                    }
                });
                let text = format!("events {{ }} http {{ upstream u {{ server {addr}; keepalive 4; }} server {{ fastcgi_request_buffering off; fastcgi_keep_conn on; location / {{ fastcgi_pass u; }} }} }}");
                let config = Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
                for _ in 0..2 {
                    let (Stream::Tcp(stream), mut client) = pair().await else { unreachable!() };
                    let addr = "127.0.0.1:80".parse().unwrap();
                    let task = crate::clock::spawn_local(serving(config.clone(), stream, false, (addr, addr, (addr, 0)), Busy::new()));
                    client.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 4\r\n\r\nab").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = client.write_all(b"cd").await;
                    let mut got = Vec::new();
                    let _ = client.read_to_end(&mut got).await;
                    assert!(got.ends_with(b"\r\n\r\nok"), "{how:?}: {}", String::from_utf8_lossy(&got));
                    drop(client);
                    within(Some(Duration::from_secs(5)), task).await.unwrap().unwrap();
                }
                assert_eq!(accepted.get(), connections, "{how:?}");
                responder.abort();
            }
        });
    }

    #[test]
    fn ends_fastcgi_stdin_of_an_http2_body_with_the_stream() {
        block_on(async {
            let stdin = |data: &[u8], ended: bool| { let mut out = Vec::new(); crate::fastcgi::stdin(data, ended, &mut out); out };
            for (sent, slow, more, ok) in [(&b"abc"[..], false, &b""[..], true), (b"abc", true, b"", true), (b"abc", true, b"d", false)] {
                let ((ours, theirs), (mut to, mut up)) = (tokio::io::duplex(64), pair().await);
                let (mut client, mut u) = (Stream::Pipe(theirs.into()), Unread { left: 3, chunked: None, rest: Vec::new(), cut: false, wait: None, expired: None });
                let mut ours = Some(ours);
                let writes = async {
                    let mut o = ours.take().unwrap();
                    o.write_all(sent).await.unwrap();
                    if slow { tokio::time::sleep(Duration::from_millis(50)).await }
                    o.write_all(more).await.unwrap();
                    drop(o);
                };
                let count = Cell::new(0);
                let (done, ()) = tokio::join!(stream_stdin(&mut u, &mut client, &mut to, 100, (Duration::from_secs(5), &count)), writes);
                drop(to);
                let mut got = Vec::new();
                up.read_to_end(&mut got).await.unwrap();
                assert_eq!(done.is_ok(), ok);
                assert_eq!(got, if ok { [stdin(b"abc", false), stdin(b"", true)].concat() } else { stdin(b"abc", false) });
            }
        });
    }

    #[test]
    fn decodes_chunked_bodies_once_and_keeps_only_the_undecoded_tail() {
        let raw = [(0..200).map(|i| format!("{:x};ext=1\r\n{}\r\n", 5 + i % 7, &"abcdefghijk"[..5 + i % 7])).collect::<String>(), "0\r\nX-T: 1\r\n\r\nNEXT".into()].concat();
        let want: Vec<u8> = (0..200).flat_map(|i| "abcdefghijk"[..5 + i % 7].bytes().collect::<Vec<_>>()).collect();
        for step in [1, 3, 7, 64, raw.len()] {
            let (mut c, mut got, mut ended, mut fed) = (Chunked::new(Vec::new()), Vec::new(), false, 0);
            for piece in raw.as_bytes().chunks(step) {
                assert!(!ended);
                c.tail.extend_from_slice(piece);
                fed += piece.len();
                let (data, done) = c.decode(10_000).unwrap();
                got.extend_from_slice(&data);
                ended = done;
                assert!(ended || c.tail.len() < 16, "{step} {}", c.tail.len());
                if ended { break }
            }
            assert!(ended);
            assert_eq!((got, [&c.tail[..], &raw.as_bytes()[fed..]].concat(), c.had), (want.clone(), b"NEXT".to_vec(), want.len() as u64));
        }
        let mut c = Chunked::new(b"5\r\nabcde\r\n5\r\n".to_vec());
        assert_eq!(c.decode(9), Err(413));
        let (body, mut c) = Chunked::after(b"3\r\nabc\r\n4\r\nde".to_vec(), 100);
        assert_eq!((body.as_slice(), c.tail.len(), c.had), (&b"abcde"[..], 0, 5));
        c.tail.extend_from_slice(b"fg\r\n0\r\n\r\n");
        assert_eq!(c.decode(100), Ok((b"fg".to_vec(), true)));
    }

    #[test]
    fn passes_bodies_as_they_come() {
        block_on(async {
            let (mut client, mut out) = pair().await;
            let unread = |left: u64, chunked: Option<&[u8]>| Unread { left, chunked: chunked.map(|c| Chunked::after(c.to_vec(), 100).1), rest: Vec::new(), cut: false, wait: None, expired: None };
            out.write_all(b"abcdef").await.unwrap();
            let (mut to, mut u) = (Vec::new(), unread(4, None));
            assert_eq!(pass_body(&mut u, &mut client, 100, (&mut to, None), None).await.ok(), Some(4));
            assert_eq!((to.as_slice(), u.left), (&b"abcd"[..], 0));
            let (mut to, mut u) = (Vec::new(), unread(0, Some(b"3\r\nx")));
            out.write_all(b"\r\n4\r\nmany\r\n0\r\n\r\nGET").await.unwrap();
            assert_eq!(pass_body(&mut u, &mut client, 100, (&mut to, None), None).await.ok(), Some(16));
            assert_eq!((String::from_utf8_lossy(&to), u.rest.as_slice()), ("6\r\nefmany\r\n0\r\n\r\n".into(), &b"GET"[..]));
            for (raw, status) in [(&b"z\r\n"[..], 400), (b"65\r\n", 413)] {
                let mut u = unread(0, None);
                u.chunked = Some(Chunked::new(raw.to_vec()));
                assert!(matches!(pass_body(&mut u, &mut client, 100, (&mut to, None), None).await, Err(NoAnswer::Client(s)) if s == status));
                assert!(u.broken() && u.rest.is_empty());
            }
            drop(out);
            let mut u = unread(5, None);
            assert_eq!(pass_body(&mut u, &mut client, 100, (&mut to, None), None).await.ok(), None);
            assert!(u.broken());
            let (mut client, _out) = pair().await;
            let ended = || { let n = Arc::new(tokio::sync::Notify::new()); n.notify_one(); Some(n) };
            let mut u = unread(5, None);
            assert_eq!(pass_body(&mut u, &mut client, 100, (&mut to, None), ended()).await.ok(), Some(0));
            assert!(u.cut && u.left == 5);
            let mut u = unread(0, Some(b"3\r\nx"));
            assert_eq!(pass_body(&mut u, &mut client, 100, (&mut to, None), ended()).await.ok(), Some(0));
            assert!(u.cut && u.chunked.is_some());
            let ((mut client, mut out), (mut up, _held)) = (pair().await, tokio::io::duplex(2));
            out.write_all(b"abcd").await.unwrap();
            let sent = pass_body(&mut unread(4, None), &mut client, 100, (&mut up, Some(Duration::from_millis(50))), None).await;
            assert!(matches!(sent, Err(NoAnswer::TimedOut(SENDING))));
            let (mut up, held) = tokio::io::duplex(2);
            drop(held);
            out.write_all(b"abcd").await.unwrap();
            assert!(matches!(send_up(&mut up, b"ab", None).await, Err(NoAnswer::Closed(_))));
            let sent = pass_body(&mut unread(4, None), &mut client, 100, (&mut up, None), None).await;
            assert!(matches!(sent, Err(NoAnswer::Other(m)) if m.is_empty()));
        });
    }

    #[test]
    fn decodes_chunks_that_have_come() {
        assert_eq!(decode_chunked(b"3\r\nabc\r\n2\r\nde", 100), Ok((b"abcde".to_vec(), None)));
        assert_eq!(decode_chunked(b"3\r\nabc\r\n0\r\n\r\nX", 100), Ok((b"abc".to_vec(), Some(13))));
        assert_eq!(decode_chunked(b"3\r\nabc\r\n0\r\n", 100), Ok((b"abc".to_vec(), None)));
        assert_eq!(decode_chunked(b"3\r\nabc\r\n", 2), Err(413));
        assert_eq!(decode_chunked(b"3\r\nabc\r", 100), Ok((b"abc".to_vec(), None)));
        assert_eq!(decode_chunked(b"3\r\nabc\r\n0\r\nA: b\r", 100), Ok((b"abc".to_vec(), None)));
    }

    #[test]
    fn chunked_bodies_cut_anywhere_decode_as_the_whole() {
        let small: String = (0..60).map(|i| format!("{:x}{}\r\n{}\r\n", 1 + i % 17, [";e=1", "", " "][i % 3], &"abcdefghijklmnopq"[..1 + i % 17])).collect();
        let mut bodies: Vec<Vec<u8>> = ["0\r\n\r\nNEXT", "0;x\r\nA: b\r\nC: d\r\n\r\nNEXT", "0\r\nA: b\rc\r\n\r\n", "0\r\n\n", "z\r\n", "3\nabc", "3\r\nabcd\r\n", "3\r\nabc\rx", "ffffffffffffffff\r\n", "7fffffffffffffff\r\n", "3\r\nab"]
            .iter().flat_map(|end| [end.to_string(), format!("{small}{end}")]).map(String::into_bytes).collect();
        bodies.push([b"1000\r\n".to_vec(), vec![b'x'; 4096], b"\r\n0\r\n\r\n".to_vec()].concat());
        let mut seed = 1u64;
        let mut random = |n: usize| { seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); 1 + (seed >> 33) as usize % n };
        for raw in &bodies {
            for max in [0, 2, 3, 100, 520, 4095, 4096, u64::MAX] {
                let whole: Vec<_> = (0..=raw.len()).map(|n| decode_chunked(&raw[..n], max)).collect();
                for cut in 0..8 {
                    let (mut decoded, mut end) = (Decoded::default(), 0);
                    while end < raw.len() {
                        end = raw.len().min(end + match cut { 0 => 1, 1 => 2, n => random(1 << n) });
                        let got = decoded.take(&raw[..end], max);
                        match &whole[end] {
                            Err(status) => assert_eq!(got, Err(*status)),
                            Ok((body, Some(used))) => assert_eq!(got, Ok(Some((body.clone(), *used)))),
                            Ok((body, None)) => assert_eq!((got, &decoded.body, decoded.at), (Ok(None), body, end)),
                        }
                        if !matches!(whole[end], Ok((_, None))) { break }
                    }
                }
            }
        }
    }

    #[test]
    fn chunk_lines_end_with_crlf_only() {
        for bad in [&b"3\nabc\r\n0\r\n\r\n"[..], b"3\r\nabc\n0\r\n\r\n", b"3\r\nabc\r\n0\r\n\n", b"3;a\rb\r\nabc\r\n0\r\n\r\n", b"3\r\nabc\r\n0\r\nA: b\rc\r\n\r\n", b"3\r\nabc\rx"] {
            assert_eq!(decode_chunked(bad, 100), Err(400), "{:?}", String::from_utf8_lossy(bad));
        }
        assert_eq!(decode_chunked(b"1\r\nb\r\n0\r\n\r", 100), Ok((b"b".to_vec(), None)));
    }

    #[test]
    fn chunk_extensions_and_trailers_are_skipped_as_they_come() {
        let (mut c, long) = (Chunked::new(b"3;".to_vec()), vec![b'x'; 4096]);
        for _ in 0..256 {
            c.tail.extend_from_slice(&long);
            assert_eq!(c.decode(100), Ok((Vec::new(), false)));
            assert!(c.tail.is_empty());
        }
        c.tail.extend_from_slice(b"\r\nabc\r\n0;");
        assert_eq!(c.decode(100), Ok((b"abc".to_vec(), false)));
        for _ in 0..256 {
            c.tail.extend_from_slice(&long);
            assert_eq!(c.decode(100), Ok((Vec::new(), false)));
        }
        c.tail.extend_from_slice(b"\r\n");
        for _ in 0..256 {
            c.tail.extend_from_slice(b"X-Trailer: ");
            c.tail.extend_from_slice(&long);
            c.tail.extend_from_slice(b"\r\n");
            assert_eq!(c.decode(100), Ok((Vec::new(), false)));
            assert!(c.tail.is_empty());
        }
        c.tail.extend_from_slice(b"\r\nGET");
        assert_eq!((c.decode(100), c.tail.as_slice(), c.had), (Ok((Vec::new(), true)), &b"GET"[..], 3));
        let dir = std::env::temp_dir().join(format!("twinx-spill-extension-{}", std::process::id()));
        let level = Level { body_buffer: 4, body_temp_path: dir, max_body: 100, ..Level::default() };
        let (_, mut r) = request("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n");
        let (mut s, mut buf) = (Spill::open(&r, &level, None), b"2;".to_vec());
        for _ in 0..256 {
            buf.extend_from_slice(&long);
            assert_eq!(s.write(&r, &level, &mut buf), Ok(false));
            assert!(buf.is_empty());
        }
        buf.extend_from_slice(b"\r\nab\r\n0\r\nA: b\r\n\r\n");
        assert_eq!(s.write(&r, &level, &mut buf), Ok(true));
        s.done(&mut r).unwrap();
        assert_eq!(std::fs::read(r.body_file.unwrap()).unwrap(), b"ab");
        let mut c = Chunked::new(b"3;a\nb".to_vec());
        assert_eq!(c.decode(100), Err(400));
    }

    #[test]
    fn rewrites_redirects() {
        let text = "http { server { location /d/ { proxy_pass http://127.0.0.1:1/u/; } location /n/ { proxy_pass http://127.0.0.1:1; \
                    proxy_redirect http://a/$server_name/ /x/; proxy_redirect ~*^(.+)/RE/ $1/y/; location /n/i/ { proxy_pass http://127.0.0.1:2; } } \
                    location /o/ { proxy_pass http://127.0.0.1:1; proxy_redirect off; location /o/i/ { } } location /p/ { proxy_pass http://127.0.0.1:1; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let level = |i: usize| &config.servers[0].locations[i].level;
        let (_, r) = request("GET / HTTP/1.0\n\n");
        let rw = |i: usize, name: &str, value: &str| {
            let mut headers = vec![field((name.to_string(), value.to_string()))];
            (rewrite_redirect(&r, level(i), &mut headers), headers.remove(0).1.to_string())
        };
        assert_eq!(rw(0, "Location", "http://127.0.0.1:1/u/a"), (true, "/d/a".into()));
        assert_eq!(rw(5, "location", "http://127.0.0.1:1/a"), (true, "/a".into()));
        assert_eq!(rw(1, "Location", "http://a/localhost/b"), (true, "/x/b".into()));
        assert_eq!(rw(1, "Location", "http://b/re/c"), (true, "http://b/y/".into()));
        assert_eq!(rw(1, "Refresh", "7; URL=http://a/localhost/b"), (false, "7; URL=/x/b".into()));
        assert_eq!(rw(1, "refresh", "7; url=http://b/re/c"), (false, "7; url=http://b/y/".into()));
        assert_eq!(rw(2, "Location", "http://a/localhost/"), (true, "/x/".into()));
        assert_eq!(rw(1, "Location", "/c"), (false, "/c".into()));
        assert_eq!(rw(1, "Refresh", "7"), (false, "7".into()));
        assert_eq!(rw(3, "Location", "http://127.0.0.1:1/a"), (false, "http://127.0.0.1:1/a".into()));
        assert_eq!(level(4).proxy_redirect.as_ref().map(Vec::len), None);
        let refused = |text: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err();
        assert_eq!(refused("http { server { location / { proxy_redirect default; } } }"), "\"proxy_redirect default\" should be placed after the \"proxy_pass\" directive in t:1");
        assert_eq!(refused("http { server { location / { proxy_pass http://$host; proxy_redirect default; } } }"), "\"proxy_redirect default\" cannot be used with \"proxy_pass\" directive with variables in t:1");
        assert_eq!(refused("http { proxy_redirect off; proxy_redirect /a /b; }"), "\"proxy_redirect\" directive is duplicate in t:1");
        assert_eq!(refused("http { proxy_redirect on; }"), "invalid parameter \"on\" in t:1");
    }

    #[test]
    fn sets_cookie_flags() {
        let text = "http { server { proxy_cookie_flags a secure SameSite=Lax samesite=strict; proxy_cookie_flags ~^B nosecure nosamesite $arg_f; \
                    proxy_cookie_flags c foo; location /off/ { proxy_cookie_flags off; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let (on, off) = (&config.servers[0].level, &config.servers[0].locations[0].level);
        let (_, r) = request("GET /?f=httponly HTTP/1.0\n\n");
        let rw = |cookie: &str, level: &Level| rewrite_cookie(&r, cookie, level).unwrap();
        assert_eq!(rw("A=1;HttpOnly;samesite", on).as_deref(), Some("A=1; HttpOnly; samesite=Strict; Secure"));
        assert_eq!(rw("bb=1; Secure; HttpOnly; SameSite=None", on).as_deref(), Some("bb=1; HttpOnly"));
        assert_eq!(rw("bb=1", on).as_deref(), Some("bb=1; HttpOnly"));
        assert_eq!(rw("a=1; SameSite=None; secure; SECURE", on).as_deref(), Some("a=1; SameSite=Strict; secure; SECURE"));
        assert_eq!(rw("c=1;Secure", on), None);
        assert_eq!(rw("d=1;Secure", on), None);
        assert_eq!(rw("a=1", off), None);
        let refused = |text: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap_err();
        assert_eq!(refused("http { proxy_cookie_flags a secure; proxy_cookie_flags off; }"), "\"proxy_cookie_flags\" directive is duplicate in t:1");
        assert_eq!(refused("http { proxy_cookie_flags off; proxy_cookie_flags a secure; }"), "\"proxy_cookie_flags\" directive is duplicate in t:1");
        assert_eq!(refused("http { proxy_cookie_flags sure; }"), "invalid parameter \"sure\" in t:1");
    }

    #[test]
    fn gzip_ok_and_gunzip() {
        let level = Level { gzip_http_11: true, gzip_proxied: crate::conf::GZIP_PROXIED[0].1, ..Level::default() };
        let ok = |head: &str, level: &Level| gzip_ok(&request(head).1, level, None);
        let proxied = |p: &str| Level { gzip_proxied: crate::conf::GZIP_PROXIED.iter().find(|m| m.0 == p).unwrap().1, ..level.clone() };
        assert!(ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\nVia: x\n\n", &proxied("any")));
        assert!(ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\nVia: x\n\n", &proxied("expired")));
        let disabled = Level { gzip_disable: vec![twinx_engine::pattern::Regex::new("^curl/", true).unwrap()], gzip_disable_msie6: true, ..level.clone() };
        assert!(!ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\nUser-Agent: CURL/8\n\n", &disabled));
        assert!(!ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)\n\n", &disabled));
        assert!(ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)\n\n", &disabled));
        assert!(ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: deflate, GZIP;q=0.5\n\n", &level));
        assert!(!ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip;q=0\n\n", &level));
        assert!(!ok("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\nVia: x\n\n", &level));
        assert!(!ok("GET / HTTP/1.0\nAccept-Encoding: gzip\n\n", &level));
        assert!(ok("GET / HTTP/1.0\nAccept-Encoding: gzip\n\n", &Level::default()));
        assert!(gzip_ok(&Request { line: "GET / HTTP/2.0".to_string(), ..request("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\n").1 }, &level, None));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"abc").unwrap();
        let member = gz.finish().unwrap();
        let headers = [("Content-Encoding", "gzip"), ("ETag", "\"1-2\""), ("Accept-Ranges", "bytes"), ("X", "y")];
        let mut resp = Response { body: [member.clone(), member].concat(), ..Response::default() };
        resp.headers = headers.iter().map(|(n, v)| field((n.to_string(), v.to_string()))).collect();
        assert_eq!(gunzip(&mut resp), Ok(()));
        assert_eq!(resp.body, b"abcabc");
        assert_eq!(resp.headers, vec![("ETag".into(), "W/\"1-2\"".into()), ("X".into(), "y".into())]);
        let ended = Err("inflate() returned -5 on response end".to_string());
        assert_eq!(gunzip(&mut Response::default()), ended);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"abc").unwrap();
        let member = gz.finish().unwrap();
        let read = |body: &[u8]| gunzip(&mut Response { body: body.to_vec(), ..Response::default() });
        assert_eq!(read(&member[..member.len() - 3]), ended);
        let failed = Err("inflate() failed: 0, -3".to_string());
        for at in [0, 10, member.len() - 8, member.len() - 4] {
            let mut changed = member.clone();
            changed[at] ^= 0x55;
            assert_eq!(read(&changed), failed, "{at}");
        }
        assert_eq!(read(b"not gzip"), failed);
    }

    #[test]
    fn gzip_compresses_what_it_may() {
        let level = Level { gzip: true, gzip_http_11: true, gzip_min_length: 20, gzip_types: vec!["text/plain".to_string()], ..Level::default() };
        let (_, r) = request("GET / HTTP/1.1\nHost: a\nAccept-Encoding: gzip\n\n");
        let make = |status, ctype: &str, len| {
            let headers = vec![("ETag".to_string(), "\"1-2\"".to_string()), ("Accept-Ranges".to_string(), "bytes".to_string())];
            Response { status, ctype: Some(ctype.to_string().into()), headers: headers.into_iter().map(field).collect(), body: vec![b'X'; len], ..Response::default() }
        };
        let mut resp = make(404, "text/plain; charset=utf-8", 64);
        gzip(&r, &level, &mut resp);
        assert!(resp.vary && resp.unknown_length);
        assert_eq!(&resp.body[..10], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 3]);
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(resp.body.as_slice()).read_to_end(&mut plain).unwrap();
        assert_eq!(plain, vec![b'X'; 64]);
        let etag = ("ETag".to_string(), "W/\"1-2\"".to_string());
        assert_eq!(resp.headers, vec![field(etag), ("Content-Encoding".into(), "gzip".into())]);
        for (mut resp, level) in [(make(200, "text/html", 19), &level), (make(200, "image/gif", 64), &level),
                                  (make(301, "text/html", 64), &level), (make(200, "text/html", 64), &Level::default())] {
            gzip(&r, level, &mut resp);
            assert!(!resp.unknown_length && !resp.vary && resp.body.iter().all(|&c| c == b'X'));
        }
        let mut empty = make(200, "text/html", 0);
        gzip(&r, &Level { gzip_min_length: 0, ..level.clone() }, &mut empty);
        assert_eq!(empty.body.len(), 20);
        let (_, r) = request("GET / HTTP/1.1\nHost: a\n\n");
        let mut resp = make(200, "text/html", 64);
        gzip(&r, &level, &mut resp);
        assert!(resp.vary && !resp.unknown_length);
    }

    #[test]
    fn index_redirects_internally() {
        let dir = std::env::temp_dir().join(format!("twinx-index-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a/empty")).unwrap();
        std::fs::write(dir.join("a/index.html"), "hi").unwrap();
        let text = format!("http {{ server {{ root {}; location /a/ {{ }} location = /a/index.html {{ return 200 i$uri; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let status = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let (resp, _, _) = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None));
            (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
        };
        assert_eq!(status("/a/?x"), (200, "i/a/index.html".to_string()));
        assert_eq!(status("/a/empty/").0, 403);
        assert_eq!(status("/a/none/").0, 404);
    }

    #[test]
    fn charset_recodes() {
        let dir = std::env::temp_dir().join(format!("twinx-charset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!("http {{ charset_map B A {{ 58 59; }} server {{ error_log {d}/e.log; location /r {{ charset A; source_charset B; }} \
                            location /o {{ charset B; override_charset on; }} location /t {{ charset A; charset_types text/foo; }} location /n {{ charset $arg_c; source_charset B; }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let run = |target: &str, ctype: &str, status: u16, headers: Vec<(String, String)>| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let level = location(s, &r.uri).1;
            let mut resp = Response { status, ctype: Some(ctype.to_string().into()), body: b"XYZ".to_vec(), headers: headers.into_iter().map(field).collect(), ..Response::default() };
            if let Some(to) = destination(level, &r, ctype) { set_charset(level, &r, &mut resp, to); }
            (resp.ctype.unwrap_or_default().into_owned(), String::from_utf8(resp.body).unwrap())
        };
        assert_eq!(run("/r", "text/html", 200, vec![]), ("text/html; charset=A".into(), "YYZ".into()));
        assert_eq!(run("/r", "text/html", 302, vec![]), ("text/html".into(), "YYZ".into()));
        assert_eq!(run("/r", "text/html", 200, vec![("Content-Encoding".into(), "gzip".into())]), ("text/html".into(), "XYZ".into()));
        assert_eq!(run("/r", "image/gif", 200, vec![]), ("image/gif".into(), "XYZ".into()));
        assert_eq!(run("/r", "text/html; charset=A", 200, vec![]), ("text/html; charset=A".into(), "XYZ".into()));
        assert_eq!(run("/o", "text/html; charset=\"A\"", 200, vec![]), ("text/html; charset=B".into(), "XXZ".into()));
        assert_eq!(run("/t", "text/foo", 200, vec![]), ("text/foo; charset=A".into(), "XYZ".into()));
        assert_eq!(run("/t", "text/html", 200, vec![]), ("text/html; charset=A".into(), "XYZ".into()));
        assert_eq!(run("/t", "text/plain", 200, vec![]), ("text/plain".into(), "XYZ".into()));
        assert_eq!(run("/n?c=C", "text/html", 200, vec![]), ("text/html".into(), "XYZ".into()));
        assert!(std::fs::read_to_string(dir.join("e.log")).unwrap().contains("no \"charset_map\" between the charsets \"B\" and \"C\""));
        let (_, r) = request("GET /x HTTP/1.0\n\n");
        let accel = |v: &str| vec![("X-Accel-Charset".to_string(), v.to_string())];
        assert_eq!([overriding(&s.level, &r, &accel("A").into()), overriding(&s.level, &r, &accel("").into()), overriding(&s.level, &r, &accel("D").into())], [Some(Some("A".into())), None, Some(None)]);
        assert!(std::fs::read_to_string(dir.join("e.log")).unwrap().contains("unknown charset \"D\" to override"));
        let ignoring = crate::conf::build(&crate::config::parse("events { } http { charset_map B A { } proxy_ignore_headers X-Accel-Charset; server { } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        assert_eq!(overriding(&ignoring.servers[0].level, &r, &accel("A").into()), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rewrite_log_writes_each_rewrite_at_notice() {
        let dir = std::env::temp_dir().join(format!("twinx-rewrite-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!("http {{ server {{ location /on/ {{ error_log {d}/on.log notice; rewrite_log on; rewrite ^/on/x(.*)$ /on/y$1?a=1; rewrite ^/on/q /on/z; rewrite ^/on/y(.*) http://h/r$1 permanent; }} \
                            location /off/ {{ error_log {d}/off.log notice; rewrite ^/off/x(.*)$ /off/y$1; }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        for target in ["/on/x/b?c=2", "/off/x/b"] {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let level = location(s, &r.uri).1;
            let mut to = Cow::Borrowed(&r);
            let _ = script(&mut to, &level.script, &mut Script::new(level, false));
        }
        let on = std::fs::read_to_string(dir.join("on.log")).unwrap();
        let notices: Vec<&str> = on.lines().map(|l| l.split_once("[notice] ").unwrap().1.split_once(": ").unwrap().1.split(", client:").next().unwrap()).collect();
        assert_eq!(notices, [
            "\"^/on/x(.*)$\" matches \"/on/x/b\"",
            "rewritten data: \"/on/y/b\", args: \"a=1&c=2\"",
            "\"^/on/q\" does not match \"/on/y/b\"",
            "\"^/on/y(.*)\" matches \"/on/y/b\"",
            "rewritten redirect: \"http://h/r/b?a=1&c=2\"",
        ]);
        assert_eq!(std::fs::read_to_string(dir.join("off.log")).unwrap_or_default(), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rewrite_changes_the_uri_and_keeps_the_rest_of_the_request() {
        let text = "events { } http { server { rewrite ^/s/(.*)$ /l/$1?s=1; location /l/ { rewrite ^/l/(.*)$ /e/$1?l=$1 last; } location /e/ { return 200 \"$uri|$args|$request_uri|$request_body|$request\"; }
            location /q { rewrite ^ /e/q? last; } location /set { set $args z=9; rewrite ^ /e/set last; } location /loop { rewrite ^ /loop last; } location /at { rewrite ^ @n last; } location /none { rewrite ^ @none last; }
            location @n { return 200 \"$uri|$request_uri\"; } } }";
        let config = crate::conf::build(&crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        for (target, status, body) in [
            ("/s/a+b?x=1", 200, "/e/a+b|l=a%2Bb&s=1&x=1|/s/a+b?x=1|body|POST /s/a+b?x=1 HTTP/1.0"), ("/l/a?x=1", 200, "/e/a|l=a&x=1|/l/a?x=1|body|POST /l/a?x=1 HTTP/1.0"),
            ("/q?x=1", 200, "/e/q||/q?x=1|body|POST /q?x=1 HTTP/1.0"), ("/set?x=1", 200, "/e/set|z=9|/set?x=1|body|POST /set?x=1 HTTP/1.0"),
            ("/loop", 500, ""), ("/at", 404, ""), ("/at?x=1", 404, ""), ("/none", 404, ""),
        ] {
            let mut r = request(&format!("POST {target} HTTP/1.0\n\n")).1;
            r.body = b"body".to_vec().into();
            let resp = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0;
            assert_eq!((resp.status, r.target.as_str(), r.body.len()), (status, target, 4));
            if status == 200 { assert_eq!(String::from_utf8_lossy(resp.bytes()), body); }
        }
    }

    #[test]
    fn autoindex_and_charset() {
        let dir = std::env::temp_dir().join(format!("twinx-autoindex-http-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("\u{444}"), "").unwrap();
        let text = format!("http {{ server {{ root {d}; error_log {d}/e.log info; autoindex on; location /u/ {{ alias {d}/; charset utf-8; }} \
                            location /j/ {{ alias {d}/; autoindex_format jsonp; }} location /n/ {{ autoindex off; }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str, method: &str| {
            let (_, r) = request(&format!("{method} {target} HTTP/1.0\n\n"));
            let (resp, level, _) = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None));
            let utf8 = destination(level, &r, resp.ctype.as_deref().unwrap_or_default());
            (resp.status, resp.ctype.unwrap_or_default().into_owned(), String::from_utf8_lossy(&resp.body).into_owned(), utf8)
        };
        let (status, ctype, body, utf8) = answer("/u/", "GET");
        assert_eq!((status, ctype.as_str(), utf8.as_deref()), (200, "text/html", Some("utf-8")));
        assert!(body.contains("<a href=\"d/\">d/</a>") && body.contains("<a href=\"%D1%84\">\u{444}</a>"));
        assert_eq!(answer("/j/?callback=f", "GET").1, "application/javascript");
        assert!(answer("/j/?callback=f", "GET").2.starts_with("/* callback */\r\nf(["));
        assert_eq!(answer("/j/", "GET").1, "application/json");
        assert_eq!(answer("/j/?callback=a-b", "GET").0, 400);
        assert_eq!(answer("/j/nope/", "GET").0, 404);
        assert_eq!(answer("/n/", "GET").0, 404);
        assert_eq!(answer("/", "POST").0, 403);
        assert_eq!(answer("/", "GET").3, None);
        let log = std::fs::read_to_string(dir.join("e.log")).unwrap();
        assert!(log.contains("client sent invalid callback name: \"a-b\""));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn index_directive_and_error_log() {
        let dir = std::env::temp_dir().join(format!("twinx-indices-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("m")).unwrap();
        std::fs::write(dir.join("m/two.html"), "2").unwrap();
        std::fs::write(dir.join("f"), "").unwrap();
        let text = format!("http {{ server {{ root {d}; error_log {d}/e.log; location /m/ {{ index one.html two.html; }} \
                            location /abs/ {{ index /m/$server_name; }} location /q/ {{ log_not_found off; }} \
                            location /c/ {{ error_log {d}/c.log crit; }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let (resp, _, last) = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None));
            (resp.status, last.map_or(r.target, |to| to.target))
        };
        assert_eq!(answer("/m/?a"), (200, "/m/two.html?a".to_string()));
        assert_eq!(answer("/abs/").1, "/m/localhost");
        assert_eq!(answer("/f/").0, 404);
        assert_eq!(answer("/q/").0, 404);
        assert_eq!(answer("/c/").0, 404);
        assert_eq!(answer("/").0, 403);
        let log = std::fs::read_to_string(dir.join("e.log")).unwrap();
        assert!(log.contains(&format!("[error] {}#0: \"{}/f/index.html\" is not found (20: Not a directory), client: 127.0.0.1, server: localhost", std::process::id(), dir.display())));
        assert!(log.contains("directory index of \""));
        assert!(log.contains(&format!("open() \"{}/m/localhost\" failed (2: No such file or directory)", dir.display())));
        assert_eq!(log.lines().count(), 3);
        assert_eq!(std::fs::read_to_string(dir.join("c.log")).unwrap(), "");
    }

    #[test]
    fn flv_sends_from_start_after_a_header() {
        let dir = std::env::temp_dir().join(format!("twinx-flv-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("v.flv"), "0123456789").unwrap();
        let text = format!("http {{ server {{ root {d}; location / {{ flv; }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |line: &str| {
            let (_, r) = request(&format!("{line} HTTP/1.0\n\n"));
            block_on(answer(s, &r, Ok(()), location(s, &r.uri), None)).0
        };
        let cut = answer("GET /v.flv?start=7");
        assert_eq!((cut.status, &cut.lead[..], cut.file.as_ref().map(|f| (f.start, f.len))), (200, FLV_HEADER, Some((7, 3))));
        for whole in ["GET /v.flv", "GET /v.flv?start=10", "GET /v.flv?start=x", "GET /v.flv?start=0"] {
            let resp = answer(whole);
            assert_eq!((resp.status, resp.file.as_ref().map(|f| f.len)), (200, Some(10)), "{whole}");
        }
        assert_eq!(answer("POST /v.flv").status, 405);
        assert_eq!(answer("GET /none.flv").status, 404);
    }

    #[test]
    fn random_index_picks_a_file_of_the_directory() {
        let dir = std::env::temp_dir().join(format!("twinx-random-index-{}", std::process::id()));
        for d in ["x/d", "e/d", "n"] { std::fs::create_dir_all(dir.join(d)).unwrap(); }
        std::fs::write(dir.join("t"), "").unwrap();
        std::fs::write(dir.join("x/.hidden"), "").unwrap();
        std::os::unix::fs::symlink(dir.join("x/d"), dir.join("x/dl")).unwrap();
        std::os::unix::fs::symlink(dir.join("t"), dir.join("x/tl")).unwrap();
        std::os::unix::fs::symlink(dir.join("none"), dir.join("x/gone")).unwrap();
        std::fs::write(dir.join("e/index.html"), "").unwrap();
        let text = format!("http {{ server {{ root {d}; error_log {d}/e.log; location / {{ random_index on; location /e/ {{ random_index off; }} }} location /n/ {{ }} }} }}", d = dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let (resp, _, last) = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None));
            (resp.status, last.map_or(r.target, |to| to.target))
        };
        assert_eq!(answer("/x/?a").1, "/x/tl?a");
        assert_eq!(answer("/e/").1, "/e/index.html");
        assert_eq!(answer("/x/d/").0, 403);
        assert_eq!(answer("/none/").0, 404);
        assert_eq!(answer("/n/").0, 403);
        assert!(std::fs::read_to_string(dir.join("e.log")).unwrap().contains(&format!("[error] {}#0: opendir() \"{}/none\" failed (2: No such file or directory)", std::process::id(), dir.display())));
        assert!(crate::conf::build(&crate::config::parse("events { } http { server { random_index on; } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).is_err());
    }

    #[test]
    fn try_files() {
        let dir = std::env::temp_dir().join(format!("twinx-try-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("f.html"), "f").unwrap();
        std::fs::write(dir.join("d/r.html"), "r").unwrap();
        std::fs::create_dir_all(dir.join("w/e")).unwrap();
        std::fs::write(dir.join("w/index.html"), "w").unwrap();
        let text = format!(
            "http {{ server {{ root {0}; location / {{ try_files $uri /x/ /back?a=1; }} location /back {{ return 200 $uri:$args; }} \
             location /w/ {{ try_files $uri $uri/ =404; }} \
             location /s/ {{ try_files /f.html/ =410; }} location /t/ {{ try_files /d/ =404; }} location ~ /r.html {{ alias {0}/d; try_files $uri =404; }} \
             location /n/ {{ alias {0}/; try_files $uri =404; }} }} }}",
            dir.display()
        );
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let answer = |target: &str| {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            let (mut resp, level, _) = block_on(answer(s, &r, Ok(()), location(s, &r.uri), None));
            load(&r, level, &mut resp);
            (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
        };
        assert_eq!(answer("/f.html"), (200, "f".to_string()));
        assert_eq!(answer("/r.html"), (200, "r".to_string()));
        assert_eq!(answer("/n/f.html"), (200, "f".to_string()));
        assert_eq!(answer("/none"), (200, "/back:a=1".to_string()));
        assert_eq!(answer("/s/").0, 410);
        assert_eq!(answer("/t/").0, 301);
        let (_, r) = request("GET /w/ HTTP/1.0\n\n");
        let level = location(s, &r.uri).1;
        assert_eq!(block_on(super::try_files(level.try_files.as_deref().unwrap(), level, &r, "/w/", None)).0.internal.map(|i| i.0), Some("/w/index.html".to_string()));
        assert_eq!(answer("/w/e/").0, 403);
    }

    #[test]
    fn a_try_files_fallback_with_a_variable_loses_the_alias_prefix() {
        let text = "http { server { location /c/ { alias /none/; try_files $uri $uri/fbc; } location /d { alias /none; try_files $uri $uri/fbd; } \
             location /n/ { alias /none/; location ~ ^/n/([a-e]+)$ { try_files $uri /n/fbn$1; } } \
             location /o/ { alias /none/; try_files $uri /other$uri; } location /p/ { alias /none/; try_files $uri /p/fbp; } \
             location /r/ { root /none; try_files $uri $uri/fbr; } location ~ ^/x/ { alias /none/; try_files $uri $uri/fbx; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        for (uri, to) in [("/c/abc", "abc/fbc"), ("/d/abc", "/abc/fbd"), ("/n/abc", "fbnabc"), ("/o/abc", "/other/o/abc"), ("/p/abc", "/p/fbp"), ("/r/abc", "/r/abc/fbr"), ("/x/abc", "/x/abc/fbx")] {
            let (_, r) = request(&format!("GET {uri} HTTP/1.0\n\n"));
            let (prefix, level, _) = located(s, &r, uri);
            let (resp, _) = block_on(super::try_files(level.try_files.as_deref().unwrap(), level, &r, prefix, None));
            assert_eq!(resp.internal.map(|i| i.0).as_deref(), Some(to), "{uri}");
        }
    }

    #[test]
    fn finds_nested_locations() {
        let text = "http { server { location /a { location /ab { } } location /abc { } \
             location /n { location /n/ { location /n/o { } } location = /n/e { } location ~ \\.php$ { } } \
             location ~ ^/r { location ~ ^/r/(.) { } } location /p { location ^~ /p/q { } } \
             location ~ \\.php$ { } location ~ /p/q { } location / { } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        let found = |uri: &str| {
            let (_, r) = request(&format!("GET {uri} HTTP/1.0\n\n"));
            let (path, level, _) = located(s, &r, uri);
            let i = s.locations.iter().position(|l| std::ptr::eq(&l.level, level)).unwrap();
            let capture = r.shared.vars.borrow().get("1").map(str::to_string);
            (path.to_string(), i, capture)
        };
        let path = |uri: &str| found(uri).0;
        assert_eq!([path("/ab"), path("/abc"), path("/abd"), path("/a")], ["/ab", "/abc", "/ab", "/a"]);
        assert_eq!([path("/n/o"), path("/n/x"), path("/n/e"), path("/n")], ["/n/o", "/n/", "/n/e", "/n"]);
        assert_eq!((found("/n/x.php").1, found("/n.php").1), (7, 7));
        assert_eq!(found("/r/x"), ("^/r/(.)".to_string(), 9, Some("x".to_string())));
        assert_eq!(found("/r").1, 8);
        assert_eq!([found("/p/q").1, found("/p/r.php").1], [13, 12]);
    }

    #[test]
    fn keepalive_limits_and_browsers() {
        assert_eq!(browser("Mozilla/4.0 (compatible; MSIE 5.0; Windows)"), (true, false));
        assert_eq!(browser("MSIE 6.0; SV1"), (false, false));
        assert_eq!(browser("MSIE 6.0; X"), (true, false));
        assert_eq!(browser("MSIE 7.0"), (false, false));
        assert_eq!(browser("MSIE 5.0 Opera"), (false, false));
        assert_eq!(browser("Mac OS X Safari/7534.48.3"), (false, true));
        assert_eq!(browser("Mac OS X Chrome/1 Safari/1"), (false, false));
        let level = Level { keepalive_requests: 2, keepalive_timeout: Duration::from_secs(1), keepalive_time: Duration::from_secs(60), keepalive_disable_msie6: true, ..Level::default() };
        let (_, mut r) = request("POST / HTTP/1.1\nHost: a\nUser-Agent: MSIE 5.0\n\n");
        assert!(!keeps_alive(&r, &level));
        r.method = "GET".into();
        assert!(keeps_alive(&r, &level));
        r.requests = 2;
        assert!(!keeps_alive(&r, &level));
        r.requests = 1;
        assert!(!keeps_alive(&r, &Level { keepalive_timeout: Duration::ZERO, ..level }));
    }

    #[test]
    fn refuses_second_unique_headers() {
        assert_eq!(request("GET / HTTP/1.0\nIf-Match: a\nif-match: b\n\n").0, Err(400));
        assert_eq!(request("GET / HTTP/1.0\nAuthorization: a\nAuthorization: a\n\n").0, Err(400));
        assert_eq!(request("GET / HTTP/1.0\nCookie: a\nCookie: b\nVia: x\nVia: y\n\n").0, Ok(()));
    }

    #[test]
    fn request_uri_is_that_of_the_request_line_after_redirects() {
        let _busy = serving_on();
        let (addr, _told) = listening(|_, mut s, _: &Arc<Mutex<()>>| {
            let (mut req, mut chunk) = (Vec::new(), [0u8; 1024]);
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut chunk).unwrap();
                assert!(n > 0);
                req.extend_from_slice(&chunk[..n]);
            }
            let req = String::from_utf8(req).unwrap();
            let to = if req.contains(" /xa") { "X-Accel-Redirect: /out?x=1\r\n" } else { "" };
            let of = req.split("\r\n").find_map(|l| l.strip_prefix("X-Of: ")).unwrap_or_default();
            let line = req.split(" HTTP/").next().unwrap();
            s.write_all(format!("HTTP/1.1 200 OK\r\n{to}\r\n{line}|{of}").as_bytes()).unwrap();
        });
        let dir = files("request-uri");
        std::fs::create_dir_all(dir.join("i")).unwrap();
        std::fs::write(dir.join("i/index.html"), "").unwrap();
        let text = format!("http {{ server {{ root {}; proxy_set_header X-Of $request_uri; location /out {{ return 200 \"$request_uri $uri $args\"; }} \
            location /rw {{ rewrite ^ /out?x=1 last; }} location /two {{ rewrite ^ /ep?y=2 last; }} location /break {{ rewrite ^ /out; return 200 \"$request_uri $uri $args\"; }} \
            location /ep {{ error_page 404 = /out; }} location /tf {{ try_files /none /out; }} location /en {{ error_page 404 = @n; }} location /tn {{ try_files /none @n; }} \
            location @n {{ proxy_pass http://{addr}; }} location = /i/index.html {{ return 200 \"$request_uri $uri $args\"; }} location /xa {{ proxy_pass http://{addr}; }} \
            location /if {{ rewrite ^ /fi?x=1 last; }} location /fi {{ set $was no; if ($request_uri ~ ^/if) {{ set $was if; }} return 200 $was; }} \
            location /px/ {{ proxy_pass http://{addr}; }} location /pu/ {{ proxy_pass http://{addr}/base/; }} location /pv/ {{ set $to {addr}; proxy_pass http://$to; }} \
            location /rx/ {{ rewrite ^/rx(/(.|\\n)*)$ /px$1?x=1 last; }} location /ru/ {{ rewrite ^/ru(.*)$ /pu$1 last; }} location /rv/ {{ rewrite ^/rv(.*)$ /pv$1 last; }} \
            location /rn/ {{ rewrite ^/rn(.*)$ /tn$1 last; }} location /bx/ {{ rewrite ^/bx(.*)$ /b$1 break; proxy_pass http://{addr}; }} \
            location /ta {{ try_files /none /px/t?$args; }} location /q/ {{ rewrite ^/q/(.*)$ /r/$1 last; }} location /p/ {{ rewrite ^/p/(.*)$ /r/+$1 last; }} \
            location /r/ {{ rewrite ^/r/(.*)$ /out?z=$1 last; }} }} }}", dir.display());
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        for (target, body) in [
            ("/rw", "/rw /out x=1"), ("/rw?q=2", "/rw?q=2 /out x=1&q=2"), ("/two?q=2", "/two?q=2 /out "), ("/break?q=2", "/break?q=2 /out q=2"),
            ("/ep?q=2", "/ep?q=2 /out "), ("/tf?q=2", "/tf?q=2 /out "), ("/i/?q=2", "/i/?q=2 /i/index.html q=2"), ("/xa?q=2", "/xa?q=2 /out x=1"), ("/if", "if"),
            ("/en/%61?q=2", "GET /en/%61?q=2|/en/%61?q=2"), ("/tn/%61?", "GET /tn/%61?|/tn/%61?"), ("/px/%61?", "GET /px/%61?|/px/%61?"),
            ("/rx/a%20b%0D%0AX:%201?q=2", "GET /px/a%20b%0D%0AX:%201?x=1&q=2|/rx/a%20b%0D%0AX:%201?q=2"), ("/ru/a%20b?q=2", "GET /base/a%20b?q=2|/ru/a%20b?q=2"),
            ("/rv/a%20b", "GET /pv/a%20b|/rv/a%20b"), ("/rn/a%20b", "GET /tn/a%20b|/rn/a%20b"), ("/bx/a%20b?", "GET /b/a%20b|/bx/a%20b?"),
            ("/ta", "GET /px/t|/ta"), ("/ta?", "GET /px/t|/ta?"), ("/ta?q=2", "GET /px/t?q=2|/ta?q=2"), ("/pu/a?", "GET /base/a|/pu/a?"),
            ("/q/a%26b?q=2", "/q/a%26b?q=2 /out z=a%26b&q=2"), ("/p/a", "/p/a /out z=+a"),
        ] {
            let got = exchanged(&config.servers[0], target);
            assert_eq!(got.split_once("\r\n\r\n").map(|a| a.1), Some(body), "{target}");
        }
        assert_eq!(escape_uri(&crate::vars::text(b"/\xff\xc3\xa9")), "/%FF%C3%A9");
    }

    #[test]
    fn post_action_answers_in_the_background() {
        let text = "http { server { location / { post_action @n; } location @n { return 204; } location /u { post_action /x?a; } } }";
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", text), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let s = &config.servers[0];
        for target in ["/", "/u"] {
            let (_, r) = request(&format!("GET {target} HTTP/1.0\n\n"));
            block_on(post_action(s, &r, location(s, &r.uri).1, None));
        }
        assert_eq!(location(s, "/").1.post_action.as_deref(), Some("@n"));
    }

    pub(crate) fn letters(n: usize) -> Vec<u8> {
        (0..n).map(|i| b'a' + ((i + i / 26 + i / 32768 * 7) % 26) as u8).collect()
    }

    pub(crate) fn files(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("twinx-files-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(crate) fn serves_files(dir: &std::path::Path, directives: &str) -> String {
        format!("log_format f '$status $bytes_sent $body_bytes_sent'; access_log {0}/log f; error_log {0}/errors; server {{ root {0}; {directives} }}", dir.display())
    }

    fn parted(answer: &[u8]) -> (String, Vec<u8>, Vec<usize>) {
        let end = head_end(answer).unwrap();
        let (head, mut left, mut body, mut sizes) = (undated(&answer[..end]), &answer[end..], Vec::new(), Vec::new());
        if !head.contains("Transfer-Encoding: chunked") { return (head, left.to_vec(), sizes) }
        loop {
            let line = line_end(left).unwrap();
            let size = usize::from_str_radix(std::str::from_utf8(&left[..line - 2]).unwrap(), 16).unwrap();
            if size == 0 { return (head, body, sizes) }
            sizes.push(size);
            body.extend_from_slice(&left[line..line + size]);
            left = &left[line + size + 2..];
        }
    }

    #[test]
    fn files_are_sent_piece_by_piece() {
        let _busy = serving_on();
        let dir = files("pieces");
        let directives = "location /t { alias DIR/f; add_trailer X-T v; } location /g { gzip_static always; alias DIR/f; } location /e { error_page 404 /f; return 404; }
            location /x { try_files /none /f =404; } location /i/ { alias DIR/; index f; } location /r { rewrite . /f; } location /z { alias DIR/f; gzip on; gzip_types *; }".replace("DIR", &dir.display().to_string());
        const SENDFILE: [&str; 5] = ["", "sendfile on;", "sendfile on; sendfile_max_chunk 100;", "sendfile on; sendfile_max_chunk 0; tcp_nopush on; tcp_nodelay off;", "sendfile on; tcp_nopush on; limit_rate 100m;"];
        for (n, sendfile) in [0, 1, 20, 16384, 16385, 32767, 32768, 32769, 65535, 65536, 65537, 100_000, 300_001].into_iter().flat_map(|n| SENDFILE.map(|s| (n, s))) {
            let directives = format!("{sendfile} {directives}");
            let data = letters(n);
            std::fs::write(dir.join("f"), &data).unwrap();
            std::fs::write(dir.join("f.gz"), &data).unwrap();
            let got = |requests: &str| block_on(received(&serves_files(&dir, &directives), requests));
            let ask = |uri: &str| parted(&got(&format!("GET {uri} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")));
            let pieces: Vec<usize> = if n <= 32768 || !sendfile.is_empty() { [n].into_iter().filter(|&n| n > 0).collect() } else { data.chunks(32768).map(<[u8]>::len).collect() };
            for (uri, status) in [("/f", 200), ("/e", 404), ("/x", 200), ("/i/", 200), ("/r", 200), ("/g", 200)] {
                let (head, body, _) = ask(uri);
                assert!(head.starts_with(&format!("HTTP/1.1 {status} ")) && head.contains(&format!("\r\nContent-Length: {n}\r\n")) && body == data, "{uri} {n} {head}");
                assert_eq!(head.contains("Content-Encoding: gzip"), uri == "/g");
            }
            let (head, body, sizes) = ask("/t");
            assert!(body == data && sizes == pieces, "{n} {head} {sizes:?}");
            let (head, body, _) = parted(&got("GET /z HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: gzip\r\n\r\n"));
            let mut plain = Vec::new();
            if n >= 20 { flate2::read::GzDecoder::new(body.as_slice()).read_to_end(&mut plain).unwrap() } else { plain = body; n };
            assert!(plain == data && head.contains("Content-Encoding: gzip") == (n >= 20), "{n} {head}");
            assert!(ask("/z").1 == data);
            let _ = std::fs::remove_file(dir.join("log"));
            let head = format!("HTTP/1.1 200 OK\r\nServer: {NAME}\r\nContent-Type: text/plain\r\nContent-Length: {n}\r\nConnection: CONNECTION\r\nLAST");
            let text = got("GET /f HTTP/1.1\r\nHost: a\r\n\r\nHEAD /f HTTP/1.1\r\nHost: a\r\n\r\nGET /f HTTP/1.0\r\n\r\n");
            let modified = String::from_utf8_lossy(&text).split_once("Last-Modified").unwrap().1.split_once("\r\n\r\n").unwrap().0.to_string();
            let head = |connection: &str| head.replace("CONNECTION", connection).replace("LAST", &format!("Last-Modified{modified}\r\n\r\n")).into_bytes();
            let want = [head("keep-alive"), data.clone(), head("keep-alive"), head("close"), data.clone()].concat();
            assert!(String::from_utf8_lossy(&text) == String::from_utf8_lossy(&want), "{n} {}", text.len());
            let log = std::fs::read_to_string(dir.join("log")).unwrap();
            let date = "Date: Mon, 23 Nov 2026 00:00:00 GMT\r\n".len();
            let line = |head: usize, body: usize| format!("200 {} {body}\n", head + date + body);
            assert_eq!(log, [line(head("keep-alive").len(), n), line(head("keep-alive").len(), 0), line(head("close").len(), n)].concat());
            assert!(got("GET /f\r\n") == data);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn files_gunzipped_are_sent_as_they_are_decompressed() {
        let _busy = serving_on();
        let dir = files("gunzipped");
        let directives = "location / { gunzip on; gzip_static always; alias DIR/; }".replace("DIR", &dir.display().to_string());
        let data: Vec<u8> = (0..3000).flat_map(|i| format!("line {i}\n").into_bytes()).collect();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&data).unwrap();
        let gz = gz.finish().unwrap();
        std::fs::write(dir.join("whole.gz"), &gz).unwrap();
        std::fs::write(dir.join("short.gz"), &gz[..gz.len() / 2]).unwrap();
        std::fs::write(dir.join("empty.gz"), b"").unwrap();
        let get = |uri: &str| block_on(received(&serves_files(&dir, &directives), &format!("GET {uri} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")));
        let (head, body, _) = parted(&get("/whole"));
        assert!(head.contains("\r\nTransfer-Encoding: chunked\r\n") && !head.contains("Content-Length") && body == data, "{head}");
        for uri in ["/short", "/empty"] { assert!(!get(uri).ends_with(b"0\r\n\r\n"), "{uri}"); }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn alias_is_refused_once_the_uri_was_rewritten() {
        let _busy = serving_on();
        let dir = files("alias-rewritten");
        std::fs::write(dir.join("ab"), b"F").unwrap();
        let directives = "location /b/ { alias DIR/; rewrite ^/b/(.*)$ /a$1 break; } location /n/ { alias DIR/; rewrite ^/n/(.*)$ /a$1; return 200 f=$request_filename; }
            location /a { alias DIR/a; } location /k/ { alias DIR/; } location /q/ { rewrite ^ /ab?; return 200 [$args][$is_args]; }".replace("DIR", &dir.display().to_string());
        let get = |uri: &str| parted(&block_on(received(&serves_files(&dir, &directives), &format!("GET {uri} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"))));
        assert!(get("/b/b").0.starts_with("HTTP/1.1 500 "));
        assert_eq!(get("/n/b").1, b"f=");
        assert_eq!(get("/k/ab").1, b"F");
        assert_eq!((get("/q/x?b=1").1, get("/q/x").1), (b"[][]".to_vec(), b"[][]".to_vec()));
        assert!(std::fs::read_to_string(dir.join("errors")).unwrap().contains("[alert] ") && std::fs::read_to_string(dir.join("errors")).unwrap().contains("\"alias\" cannot be used in location \"/b/\" where URI was rewritten"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn try_files_refuses_alias_once_the_uri_was_rewritten() {
        let _busy = serving_on();
        let dir = files("alias-rewritten-try-files");
        std::fs::write(dir.join("ab"), b"F").unwrap();
        let directives = "location /b/ { alias DIR/; rewrite ^/b/(.*)$ /$1 break; try_files $uri =404; } location /r/ { alias DIR/; rewrite ^/r/(.*)$ $1 break; try_files $uri =404; }
            location /u/ { alias DIR/; rewrite ^/u/(.*)$ /../$1 break; try_files $uri $uri/ =404; } location /f/ { alias DIR/; rewrite ^ /x break; try_files /none /k/ab; }
            location ~ ^/c/(.*)$ { alias DIR/$1; rewrite ^/c/(.*)$ /$1 break; try_files $uri =404; } location /l/ { rewrite ^/l/(.*)$ /k/$1 last; }
            location /k/ { alias DIR/; try_files $uri =404; } location /m/ { alias DIR/; rewrite ^/none/(.*)$ /$1 break; try_files $uri =404; }
            location /o/ { root DIR; rewrite ^/o/(.*)$ /$1 break; try_files $uri =404; }".replace("DIR", &dir.display().to_string());
        let get = |uri: &str| parted(&block_on(received(&serves_files(&dir, &directives), &format!("GET {uri} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"))));
        for uri in ["/b/ab", "/b/none", "/r/ab", "/u/ab", "/f/ab", "/c/ab"] { assert!(get(uri).0.starts_with("HTTP/1.1 500 "), "{uri}"); }
        let errors = std::fs::read_to_string(dir.join("errors")).unwrap();
        for location in ["/b/", "/r/", "/u/", "/f/", "^/c/(.*)$"] {
            assert!(errors.contains(&format!("\"alias\" cannot be used in location \"{location}\" where URI was rewritten")), "{location}: {errors}");
        }
        for uri in ["/k/ab", "/l/ab", "/m/ab", "/o/ab"] { assert_eq!(get(uri).1, b"F", "{uri}"); }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn answers_without_their_body_have_its_length() {
        let _busy = serving_on();
        let gz = "gzip on; gunzip on; gzip_vary on;";
        for (method, status, more, directives, want) in [
            ("HEAD", "200 OK", "Content-Length: 1234\r\n", "", "Content-Length: 1234\r\n"),
            ("HEAD", "404 Not Found", "Content-Length: 77\r\n", "", "Content-Length: 77\r\n"),
            ("HEAD", "200 OK", "", "", ""),
            ("HEAD", "200 OK", "Content-Length: 0\r\n", "", "Content-Length: 0\r\n"),
            ("HEAD", "200 OK", "Transfer-Encoding: chunked\r\n", "", ""),
            ("HEAD", "200 OK", "Content-Length: 1234\r\n", "add_trailer X 1;", "Content-Length: 1234\r\n"),
            ("HEAD", "200 OK", "Content-Length: 1234\r\n", gz, "Vary: Accept-Encoding\r\nContent-Encoding: gzip\r\n"),
            ("HEAD", "200 OK", "", gz, "Vary: Accept-Encoding\r\nContent-Encoding: gzip\r\n"),
            ("HEAD", "200 OK", "Content-Length: 19\r\n", gz, "Content-Length: 19\r\n"),
            ("HEAD", "201 Created", "Content-Length: 1234\r\n", gz, "Content-Length: 1234\r\n"),
            ("HEAD", "200 OK", "Content-Length: 1234\r\nContent-Encoding: gzip\r\n", "gunzip on; gzip_http_version 1.1; proxy_set_header X 1;", "Content-Length: 1234\r\nContent-Encoding: gzip\r\n"),
            ("GET", "204 No Content", "", "", ""), ("GET", "204 No Content", "Content-Length: 5\r\n", gz, "Content-Length: 5\r\n"),
            ("GET", "304 Not Modified", "", "", ""), ("GET", "304 Not Modified", "Content-Length: 1234\r\n", gz, "Content-Length: 1234\r\n"),
            ("HEAD", "304 Not Modified", "Content-Length: 1234\r\n", "", "Content-Length: 1234\r\n"),
            ("GET", "200 OK", "Content-Length: 4\r\n\r\nabcd", "return 204;", ""),
        ] {
            let head = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{more}\r\n");
            let (addr, _count) = plays(&vec![(0, head.into_bytes())], false);
            let requests = format!("{method} / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
            let got = String::from_utf8(block_on(received(&passing(addr, directives), &format!("{requests}{}", requests.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n"))))).unwrap();
            let lines = |part: &str| part.split("\r\n").skip(1).filter(|l| ["content-length", "content-encoding", "transfer-encoding", "vary"].iter().any(|n| l.to_ascii_lowercase().starts_with(n))).map(|l| format!("{l}\r\n")).collect::<String>();
            let parts: Vec<_> = got.split_inclusive("\r\n\r\n").map(lines).collect();
            assert_eq!(parts, [want, want], "{method} {status} {more} {directives} {got}");
        }
    }

    #[test]
    fn files_are_compressed_piece_by_piece() {
        let _busy = serving_on();
        let dir = files("coded");
        let mut x = 1u32;
        let data: Vec<u8> = (0..300_001).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
        std::fs::write(dir.join("f"), &data).unwrap();
        let http = serves_files(&dir, "gzip on; gzip_types *; location /t { alias DIR/f; add_trailer X-T v; }".replace("DIR", &dir.display().to_string()).as_str());
        let got = |line: &str, more: &str| block_on(received(&http, &format!("{line}\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: gzip\r\n{more}\r\n")));
        for (line, trailer) in [("GET /f HTTP/1.1", false), ("GET /t HTTP/1.1", true)] {
            let answer = got(line, "");
            let (head, body, sizes) = parted(&answer);
            assert!(head.contains("\r\nContent-Encoding: gzip\r\n") && head.contains("ETag: W/") && !head.contains("Content-Length") && !head.contains("Accept-Ranges"), "{head}");
            let mut plain = Vec::new();
            flate2::read::GzDecoder::new(body.as_slice()).read_to_end(&mut plain).unwrap();
            assert!(plain == data && sizes.len() > 4 && sizes.iter().all(|n| *n <= 1 << 17), "{sizes:?}");
            assert_eq!(answer.ends_with(b"0\r\nX-T: v\r\n\r\n"), trailer);
        }
        assert!(parted(&got("GET /f HTTP/1.1", "Range: bytes=1-2\r\n")).0.starts_with("HTTP/1.1 200 "));
        let heads = ["GET", "HEAD"].map(|m| { let answer = got(&format!("{m} /f HTTP/1.1"), ""); undated(&answer[..head_end(&answer).unwrap()]) });
        assert_eq!(heads[1], heads[0].replace("Transfer-Encoding: chunked\r\n", ""));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parts_of_files_are_sent() {
        let _busy = serving_on();
        let (dir, data) = (files("parts"), letters(100_000));
        std::fs::write(dir.join("f"), &data).unwrap();
        for directives in ["", "sendfile on;", "sendfile on; sendfile_max_chunk 5k; tcp_nopush on;"] {
            let get = |more: &str| parted(&block_on(received(&serves_files(&dir, directives), &format!("GET /f HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{more}\r\n"))));
            for (range, from, to) in [("0-0", 0, 1), ("0-32767", 0, 32768), ("0-32768", 0, 32769), ("32767-32768", 32767, 32769), ("32768-65535", 32768, 65536), ("10-99998", 10, 99999), ("0-", 0, 100_000),
                                      ("99999-", 99999, 100_000), ("-1", 99999, 100_000), ("-40000", 60000, 100_000), ("-200000", 0, 100_000), ("50000-200000", 50000, 100_000)] {
                let (head, body, _) = get(&format!("Range: bytes={range}\r\n"));
                assert!(head.starts_with("HTTP/1.1 206 ") && head.contains(&format!("\r\nContent-Length: {}\r\n", to - from)) && head.contains(&format!("\r\nContent-Range: bytes {from}-{}/100000\r\n", to - 1)), "{range} {head}");
                assert!(body == data[from..to], "{range}");
            }
            let etag = get("").0.split_once("ETag: ").unwrap().1.split_once("\r\n").unwrap().0.to_string();
            assert!(etag.ends_with("-186a0\""));
            for (more, status, length, has) in [("Range: bytes=100000-\r\n".to_string(), "416", None, "bytes */100000"), ("If-None-Match: *\r\n".into(), "304", Some(0), ""), ("If-Match: \"x\"\r\n".into(), "412", None, ""),
                                                (format!("If-Range: {etag}\r\nRange: bytes=1-40000\r\n"), "206", Some(40000), ""), ("If-Range: \"x\"\r\nRange: bytes=1-2\r\n".into(), "200", Some(100_000), "")] {
                let (head, body, _) = get(&more);
                assert!(head.starts_with(&format!("HTTP/1.1 {status} ")) && head.contains(has) && length.is_none_or(|n| body.len() == n), "{more} {head}");
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn unread(dir: &std::path::Path, head: &str) -> (Config, Request, Response) {
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }} {}", format!("http {{ {} }}", serves_files(dir, ""))), std::path::Path::new("t"), &crate::disk::Disk).unwrap(), dir).unwrap();
        let (_, r) = request(head);
        let resp = block_on(answered(&config.servers[0], head));
        (config, r, resp)
    }

    #[test]
    fn files_are_opened_and_nothing_is_read() {
        let dir = files("opened");
        std::fs::create_dir(dir.join("d")).unwrap();
        for (name, n) in [("small", 100), ("large", 100_000)] {
            std::fs::write(dir.join(name), letters(n)).unwrap();
            let head = format!("HEAD /{name} HTTP/1.1\nHost: a\nIf-None-Match: *\nRange: bytes=10-29\n\n");
            let (config, r, mut resp) = unread(&dir, &head);
            assert!(resp.body.is_empty() && resp.len() == n);
            range(&r, &Level::default(), &mut resp);
            let file = resp.file.as_ref().unwrap();
            assert!((resp.status, file.start, file.len, resp.len(), resp.body.len()) == (206, 10, 20, 20, 0));
            load(&r, &config.servers[0].level, &mut resp);
            assert!(resp.file.is_none() && resp.body == letters(n)[10..30]);
            let (config, r, mut resp) = unread(&dir, &head);
            not_modified(&r, &config.servers[0].level, &mut resp);
            assert!((resp.status, resp.file.is_none(), resp.len()) == (304, true, 0));
        }
        let fifo = std::ffi::CString::new(dir.join("p").display().to_string()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for (target, method, status) in [("/p", "GET", 404), ("/none", "GET", 404), ("/d", "GET", 301), ("/d", "POST", 301), ("/small", "POST", 405), ("/small/x", "GET", 404)] {
            let (.., resp) = unread(&dir, &format!("{method} {target} HTTP/1.0\n\n"));
            assert_eq!((resp.status, resp.file.is_none()), (status, true), "{method} {target}");
        }
        std::fs::set_permissions(dir.join("small"), std::os::unix::fs::PermissionsExt::from_mode(0)).unwrap();
        if std::fs::File::open(dir.join("small")).is_err() { assert_eq!(unread(&dir, "GET /small HTTP/1.0\n\n").2.status, 403); }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn files_that_become_shorter_or_longer_meanwhile() {
        let _busy = serving_on();
        let (dir, data) = (files("shorter"), letters(200_000));
        let path = dir.join("f");
        let length = |n| std::fs::File::options().write(true).open(&path).unwrap().set_len(n).unwrap();
        let shorter = |of: usize| format!(" [alert] {}#0: pread() read only NUMBER of {of} from \"{}\" while sending response to client, client: ", std::process::id(), path.display());
        for (n, to, got) in [(200_000, 0, 0), (20_000, 19_999, 19_999), (40_000, 32767, 32767), (200_000, 32768, 0)] {
            std::fs::write(&path, &data[..n]).unwrap();
            let (config, r, resp) = unread(&dir, "GET /f HTTP/1.0\n\n");
            length(to);
            let sent = block_on(async {
                let (mut s, mut client) = pair().await;
                let mut file = resp.file.unwrap();
                file.start += if got == 0 && to > 0 { to } else { 0 };
                file.len -= file.start;
                let level = &config.servers[0].level;
                let sent = send_file(&mut s, file, &Response::default(), (b"head", false), Pace::new(0, 0, seconds()), (&r, level), |_, _| Vec::new()).await;
                drop(s);
                assert_eq!(client.read_to_end(&mut Vec::new()).await.unwrap(), 0);
                sent
            });
            assert_eq!((sent.0, sent.1), (false, (0, 0)));
            let log = std::fs::read_to_string(dir.join("errors")).unwrap();
            assert!(log.contains(&shorter(n.min(32768)).replace("NUMBER", &got.to_string())), "{log}");
        }
        for (requested, to) in [("GET /f HTTP/1.1\r\nHost: a\r\n\r\n", 70_000), ("GET /f HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", 400_000)] {
            std::fs::write(&path, &data).unwrap();
            let _ = std::fs::remove_file(dir.join("log"));
            block_on(async {
                let (mut client, task) = served_by(&serves_files(&dir, "limit_rate 200k; limit_rate_after 1;")).await;
                client.write_all(requested.as_bytes()).await.unwrap();
                let mut got = vec![0; 1];
                client.read_exact(&mut got).await.unwrap();
                length(to);
                within(Some(Duration::from_secs(4)), client.read_to_end(&mut got)).await.unwrap().unwrap();
                within(Some(Duration::from_secs(2)), task).await.unwrap().unwrap();
                let (head, body, _) = parted(&got);
                assert!(head.contains("\r\nContent-Length: 200000\r\n") && body == data[..if to < 200_000 { 65536 } else { 200_000 }], "{} {to}", body.len());
                let log = std::fs::read_to_string(dir.join("log")).unwrap();
                assert_eq!(log, format!("200 {} {}\n", got.len(), body.len()));
            });
        }
        assert!(std::fs::read_to_string(dir.join("errors")).unwrap().contains(&shorter(32768).replace("NUMBER", "4464")));
        let log = std::fs::read_to_string(dir.join("errors")).unwrap().len();
        for (n, to, kept) in [(200_000, 0, 0), (200_000, 70_000, 70_000), (40_000, 39_999, 39_999), (200_000, 400_000, 200_000)] {
            std::fs::write(&path, &data[..n]).unwrap();
            let (mut config, r, resp) = unread(&dir, "GET /f HTTP/1.0\n\n");
            config.servers[0].level.sendfile = true;
            length(to);
            block_on(async {
                let (mut s, mut client) = pair().await;
                let sent = send_file(&mut s, resp.file.unwrap(), &Response::default(), (b"head", false), Pace::new(0, 0, seconds()), (&r, &config.servers[0].level), |_, _| Vec::new()).await;
                drop(s);
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                assert!((sent.0, sent.1) == (kept == n, (4 + kept, kept)) && got[..4] == *b"head" && got[4..] == data[..kept], "{n} {to} {}", got.len());
            });
        }
        let log = std::fs::read_to_string(dir.join("errors")).unwrap().split_off(log);
        let said: Vec<_> = log.lines().map(|l| l.split_once("#0: ").unwrap().1.split_once(", client: ").unwrap().0).collect();
        assert_eq!(said, [0, 70_000, 39_999].map(|n| format!("sendfile() reported that \"{}\" was truncated at {n} while sending response to client", path.display())));
        let (config, r, mut resp) = unread(&dir, "GET /f HTTP/1.0\n\n");
        length(100);
        load(&r, &config.servers[0].level, &mut resp);
        assert!(resp.body.is_empty() && resp.cut.unwrap().malformed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn files_over_kernel_tls_go_through_sendfile_and_say_ssl_sendfile() {
        let _busy = serving_on();
        let (dir, data) = (files("ktls-sendfile"), letters(200_000));
        let path = dir.join("f");
        for (n, to) in [(200_000, 200_000), (200_000, 70_000)] {
            std::fs::write(&path, &data[..n]).unwrap();
            let (mut config, r, resp) = unread(&dir, "GET /f HTTP/1.0\n\n");
            config.servers[0].level.sendfile = true;
            std::fs::File::options().write(true).open(&path).unwrap().set_len(to).unwrap();
            block_on(async {
                let (s, mut client) = pair().await;
                let Stream::Tcp(tcp) = s else { unreachable!() };
                let mut s = Stream::Ktls(Box::new(crate::ktls::Ktls::new(tcp, Vec::new())));
                let file = resp.file.unwrap();
                assert!(sends_files(&s) && file.coder.is_none() && file.directio == 0);
                let sent = send_file(&mut s, file, &Response::default(), (b"head", false), Pace::new(0, 0, seconds()), (&r, &config.servers[0].level), |_, _| Vec::new()).await;
                drop(s);
                let mut got = Vec::new();
                client.read_to_end(&mut got).await.unwrap();
                assert!((sent.0, sent.1) == (to == n as u64, (4 + to as usize, to as usize)) && got[..4] == *b"head" && got[4..] == data[..to as usize], "{n} {to} {}", got.len());
            });
        }
        let log = std::fs::read_to_string(dir.join("errors")).unwrap();
        assert!(log.contains(&format!(" [alert] {}#0: SSL_sendfile() reported that \"{}\" was truncated at 70000 while sending response to client", std::process::id(), path.display())), "{log}");
        assert!(!log.contains(" pread() ") && [ssl_sendfile_severity(libc::EPIPE), ssl_sendfile_severity(libc::EIO)] == ["info", "crit"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clients_may_go_away_while_files_are_sent() {
        let _busy = serving_on();
        sent_until("gone", &[("", "close"), ("", "reset"), ("limit_rate 40k;", "close"), ("limit_rate 40k;", "reset"), ("limit_rate 40k;", "shut"), ("send_timeout 1s;", "wait"),
                             ("sendfile on;", "close"), ("sendfile on;", "reset"), ("sendfile on; sendfile_max_chunk 0;", "shut"), ("sendfile on; tcp_nopush on; limit_rate 40k;", "close"), ("sendfile on; limit_rate 40k;", "reset"),
                             ("sendfile on; send_timeout 1s;", "wait")]);
    }

    #[test]
    fn files_are_sent_until_the_time_to_shut_down_has_passed_in_its_own_process() {
        let _busy = alone();
        sent_until("halted-files", &[("", "halt"), ("limit_rate 40k;", "halt"), ("sendfile on; tcp_nopush on;", "halt"), ("sendfile on; limit_rate 40k;", "halt")]);
    }

    fn sent_until(name: &str, cases: &[(&str, &str)]) {
        let (all, data) = (files(name), letters(16 << 20));
        std::fs::write(all.join("f"), &data).unwrap();
        let one = |(i, &(directives, ends)): (usize, &(&str, &str))| {
            let dir = all.join(i.to_string());
            std::fs::create_dir(&dir).unwrap();
            std::fs::hard_link(all.join("f"), dir.join("f")).unwrap();
            block_on(async {
                let (mut client, task) = served_by(&serves_files(&dir, directives)).await;
                client.write_all(b"GET /f HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
                let came = client.read(&mut [0; 1000]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(60)).await;
                let started = Instant::now();
                match ends {
                    "reset" => { socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap(); drop(client) }
                    "close" => drop(client),
                    "shut" => client.shutdown().await.unwrap(),
                    "halt" => { HALTED.store(true, Ordering::SeqCst); HALT.notify_waiters() }
                    _ => {}
                }
                within(Some(Duration::from_secs(3)), task).await.expect(ends).unwrap();
                HALTED.store(false, Ordering::SeqCst);
                let took = started.elapsed().as_millis();
                assert!(if ends == "wait" { (800..2500).contains(&took) } else { took < 500 }, "{directives} {ends} {took}");
                let log = std::fs::read_to_string(dir.join("log")).unwrap();
                let line: Vec<usize> = log.trim_end().split(' ').map(|n| n.parse().unwrap()).collect();
                assert!(line[0] == 200 && line[1] >= came && line[2] < line[1] && line[1] < data.len(), "{directives} {ends} {log}");
            });
        };
        if cases[0].1 == "halt" { cases.iter().enumerate().for_each(one) } else { at_once(cases.iter().enumerate(), one) }
        std::fs::remove_dir_all(all).unwrap();
    }

    #[test]
    fn files_are_sent_at_the_rate() {
        let _busy = serving_on();
        let (dir, data) = (files("rate"), letters(150_000));
        std::fs::write(dir.join("f"), &data).unwrap();
        at_once([("limit_rate 100k;", 500..1800), ("limit_rate 50k; limit_rate_after 100k;", 400..1800), ("sendfile on; limit_rate 100k;", 500..1800), ("sendfile on; tcp_nopush on; limit_rate 50k; limit_rate_after 50k;", 500..1800)], |(directives, ms)| {
            let started = Instant::now();
            let got = block_on(received(&serves_files(&dir, directives), "GET /f HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"));
            assert!(parted(&got).1 == data && ms.contains(&started.elapsed().as_millis()), "{directives} {:?}", started.elapsed());
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn error_page() {
        assert!(page(404).contains("<title>404 Not Found</title>"));
        assert!(page(401).contains("<title>401 Authorization Required</title></head>\r\n<body>\r\n<center><h1>401 Authorization Required</h1>"));
        assert_eq!(reason(401), "Unauthorized");
        for (status, title) in [(402, "402 Payment Required"), (407, "407 Proxy Authentication Required"), (507, "507 Insufficient Storage"), (498, "404 Not Found")] {
            let resp = special(status);
            assert_eq!((resp.status, resp.ctype.as_deref()), (status, Some("text/html")));
            assert!(String::from_utf8(resp.body).unwrap().contains(&format!("<title>{title}</title>")), "{status}");
        }
        for status in [417, 418, 422, 506, 508, 599, 999] {
            let resp = special(status);
            assert_eq!((resp.status, resp.ctype, resp.body.len(), reason(status)), (status, None, 0, ""));
        }
    }

    fn places(total: usize, free: usize) {
        PLACES.with_borrow_mut(|p| *p = Places { total, free, waiting: Default::default(), warned: 0, logs: Vec::new(), retired: false });
    }

    fn listed() -> Vec<*const Place> {
        PLACES.with_borrow(|p| {
            let found: Vec<_> = p.waiting.listed().map(std::rc::Rc::as_ptr).collect();
            let (mut back, mut at) = (Vec::new(), p.waiting.links[0].before as usize);
            while at != 0 {
                back.push(std::rc::Rc::as_ptr(p.waiting.places[at].as_ref().unwrap()));
                at = p.waiting.links[at].before as usize;
            }
            back.reverse();
            assert_eq!(found, back);
            assert_eq!(p.waiting.len, found.len());
            found
        })
    }

    #[test]
    fn frees_the_longest_waiting_connections_first() {
        places(16, 24);
        let seats: Vec<Seat> = (0..24).map(|_| seat().unwrap()).collect();
        let freed = || (0..24).filter(|i| seats[*i].0.freed.get()).collect::<Vec<_>>();
        assert_eq!(seat().unwrap_err(), 16);
        for s in &seats { Seat::waiting(&s.0, true) }
        Seat::waiting(&seats[0].0, true);
        Seat::waiting(&seats[2].0, false);
        let _a = seat().unwrap();
        assert_eq!(freed(), [1, 3]);
        assert_eq!(PLACES.with_borrow(|p| p.free), 1);
        Seat::waiting(&seats[1].0, true);
        assert!(!listed().contains(&std::rc::Rc::as_ptr(&seats[1].0)));
        let _b = seat().unwrap();
        assert_eq!(freed(), [1, 3, 4, 5]);
    }

    #[test]
    fn removes_a_waiting_connection_from_anywhere() {
        places(512, 512);
        let mut seats: Vec<Seat> = (0..5).map(|_| seat().unwrap()).collect();
        let at: Vec<_> = seats.iter().map(|s| std::rc::Rc::as_ptr(&s.0)).collect();
        for s in &seats { Seat::waiting(&s.0, true) }
        Seat::waiting(&seats[2].0, false);
        Seat::waiting(&seats[2].0, false);
        assert_eq!(listed(), [at[0], at[1], at[3], at[4]]);
        let place = seats[1].0.clone();
        drop(seats.remove(1));
        assert_eq!(listed(), [at[0], at[3], at[4]]);
        assert_eq!(std::rc::Rc::strong_count(&place), 1);
        assert_eq!(PLACES.with_borrow(|p| p.free), 508);
        Seat::waiting(&seats[0].0, false);
        Seat::waiting(&seats[3].0, false);
        assert_eq!(listed(), [at[3]]);
        drop(seats);
        assert!(listed().is_empty());
        assert_eq!(PLACES.with_borrow(|p| p.free), 512);
    }

    async fn kept_open(config: &Arc<Config>, addr: SocketAddr) -> (tokio::task::JoinHandle<()>, tokio::net::TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (stream, peer) = l.accept().await.unwrap();
        let (config, seat) = (config.clone(), seat().unwrap());
        let task = crate::clock::spawn_local(SEAT.scope(seat, async move {
            connection(config.clone(), Stream::Tcp(stream), (addr, addr, (peer, 1), None), Busy::new(), None, Vec::new(), None).await
        }));
        (task, client)
    }

    async fn asked(client: &mut tokio::net::TcpStream) {
        client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
        let mut text = Vec::new();
        while !text.ends_with(b"done") { assert!(client.read_buf(&mut text).await.unwrap() > 0); }
    }

    fn keeping(timeouts: &str) -> (Arc<Config>, SocketAddr) {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let text = format!("events {{ }} http {{ server {{ listen {addr}; {timeouts} location / {{ return 200 done; }} }} }}");
        (Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()), addr)
    }

    async fn ends(task: tokio::task::JoinHandle<()>) {
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
    }

    #[test]
    fn a_kept_connection_closes_when_its_place_is_taken() {
        let _on = serving_on();
        places(64, 64);
        let (config, addr) = keeping("");
        block_on(async {
            let (first, mut a) = kept_open(&config, addr).await;
            let (second, mut b) = kept_open(&config, addr).await;
            for _ in 0..3 { asked(&mut a).await; }
            asked(&mut b).await;
            while listed().len() < 2 { tokio::time::sleep(Duration::from_millis(1)).await; }
            PLACES.with_borrow_mut(|p| p.free = 4);
            let _new = seat().unwrap();
            ends(first).await;
            asked(&mut b).await;
            assert!(!second.is_finished());
        });
    }

    #[test]
    fn a_kept_connection_closes_at_shutdown_and_a_new_one_is_answered_in_its_own_process() {
        let _busy = alone();
        places(64, 64);
        let (config, addr) = keeping("");
        block_on(async {
            let (kept, mut a) = kept_open(&config, addr).await;
            let (new, mut b) = kept_open(&config, addr).await;
            asked(&mut a).await;
            while listed().len() < 2 { tokio::time::sleep(Duration::from_millis(1)).await; }
            let answered = async { ends(kept).await; assert!(!new.is_finished()); asked(&mut b).await; ends(new).await };
            tokio::join!(shut_down(Vec::new(), None), answered);
        });
    }

    async fn proxying(directives: &str) -> (Arc<Config>, SocketAddr, tokio::net::TcpListener) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let text = format!("events {{ }} http {{ upstream u {{ server {}; keepalive 4; }} server {{ listen {addr}; {directives} location / {{ proxy_pass http://u; }} }} }}", l.local_addr().unwrap());
        (Arc::new(crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap()), addr, l)
    }

    async fn answers_once(server: &mut tokio::net::TcpStream) {
        assert!(server.read(&mut [0; 4096]).await.unwrap() > 0);
        server.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone").await.unwrap();
    }

    #[test]
    fn the_wait_for_an_answer_ends_after_proxy_read_timeout_whatever_the_client_waited_for_before() {
        let _on = serving_on();
        places(64, 64);
        block_on(async {
            for keepalive in ["150ms", "75s"] {
                let (config, addr, l) = proxying(&format!("keepalive_timeout {keepalive}; proxy_read_timeout 300ms;")).await;
                let (_first, mut a) = kept_open(&config, addr).await;
                let (_second, mut b) = kept_open(&config, addr).await;
                let mut server = tokio::join!(asked(&mut a), async { let mut s = l.accept().await.unwrap().0; answers_once(&mut s).await; s }).1;
                tokio::time::sleep(Duration::from_millis(20)).await;
                tokio::join!(asked(&mut b), answers_once(&mut server));
                tokio::time::sleep(Duration::from_millis(20)).await;
                let start = Instant::now();
                b.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
                let mut text = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), b.read_buf(&mut text)).await.unwrap().unwrap();
                assert!(text.starts_with(b"HTTP/1.1 504 ") && start.elapsed() >= Duration::from_millis(300), "{:?}", start.elapsed());
            }
        });
    }

    #[test]
    fn a_wait_for_an_answer_after_others_ends_when_the_time_to_shut_down_has_passed_in_its_own_process() {
        let _busy = alone();
        places(64, 64);
        block_on(async {
            let (config, addr, l) = proxying("").await;
            let (task, mut a) = kept_open(&config, addr).await;
            let mut server = tokio::join!(asked(&mut a), async { let mut s = l.accept().await.unwrap().0; answers_once(&mut s).await; s }).1;
            tokio::join!(asked(&mut a), answers_once(&mut server));
            a.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await.unwrap();
            assert!(server.read(&mut [0; 4096]).await.unwrap() > 0);
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!task.is_finished());
            HALTED.store(true, Ordering::SeqCst);
            HALT.notify_waiters();
            ends(task).await;
            HALTED.store(false, Ordering::SeqCst);
        });
    }

    #[test]
    fn a_connection_registers_once_for_the_time_to_shut_down() {
        let _on = serving_on();
        places(64, 64);
        block_on(SEAT.scope(seat().unwrap(), async {
            let at = || SEAT.with(|s| s.0.halt.borrow().as_ref().map(|(n, _)| std::ptr::from_ref(&**n)));
            assert!(at().is_none() && crate::stream::at_once(halted()).await.is_none());
            let first = at();
            assert!(first.is_some() && crate::stream::at_once(halted()).await.is_none());
            assert_eq!(at(), first);
        }));
    }

    #[test]
    fn a_kept_connection_closes_when_its_time_is_over() {
        let _on = serving_on();
        places(64, 64);
        let (config, addr) = keeping("keepalive_timeout 300ms;");
        block_on(async {
            let (task, mut a) = kept_open(&config, addr).await;
            for _ in 0..3 { asked(&mut a).await; tokio::time::sleep(Duration::from_millis(120)).await; }
            let asked_at = Instant::now();
            asked(&mut a).await;
            ends(task).await;
            assert!(asked_at.elapsed() >= Duration::from_millis(280));
            let (config, addr) = keeping("client_header_timeout 100ms;");
            let (task, mut a) = kept_open(&config, addr).await;
            asked(&mut a).await;
            a.write_all(b"GET / HT").await.unwrap();
            let mut text = Vec::new();
            tokio::time::timeout(Duration::from_secs(4), a.read_to_end(&mut text)).await.unwrap().unwrap();
            drop(a);
            ends(task).await;
        });
    }

    #[test]
    fn waiting_connections_keep_the_order_of_a_plain_list() {
        places(64, 64);
        let (mut seats, mut plain, mut free, mut seed) = (Vec::<Seat>::new(), Vec::<*const Place>::new(), 64usize, 1u64);
        let mut random = |n: usize| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; (seed % n as u64) as usize };
        let mut reused = 0;
        for _ in 0..5000 {
            let kind = random(8);
            if kind < 3 || seats.is_empty() {
                if free <= 4 && !plain.is_empty() {
                    let n = (plain.len() / 8).clamp(1, 32);
                    for place in plain.drain(..n) {
                        let s = seats.iter().find(|s| std::rc::Rc::as_ptr(&s.0) == place).unwrap();
                        assert!(!s.0.freed.get());
                        reused += 1;
                    }
                    free += n;
                }
                match seat() {
                    Ok(s) => { assert!(free > 0); free -= 1; seats.push(s) }
                    Err(_) => assert_eq!(free, 0),
                }
            } else {
                let i = random(seats.len());
                let at = std::rc::Rc::as_ptr(&seats[i].0);
                plain.retain(|p| *p != at);
                if kind == 7 {
                    let s = seats.swap_remove(i);
                    if !s.0.freed.get() { free += 1 }
                } else {
                    if kind < 6 && !seats[i].0.freed.get() { plain.push(at) }
                    Seat::waiting(&seats[i].0, kind < 6);
                }
            }
            assert_eq!(listed(), plain);
            assert_eq!(PLACES.with_borrow(|p| p.free), free);
        }
        assert!(reused > 100);
    }
}
