use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::pipe::{PipeFlags, SpliceFlags};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::TcpStream;

use twinx_engine::addr::Socket;
use twinx_engine::backtrack::Steps;
use twinx_engine::by_name::ByName;
pub use twinx_engine::piece::{Format, Piece};
#[cfg(test)]
pub use twinx_engine::piece::template_with;
use twinx_engine::server_name::ServerName;
pub use twinx_engine::stream_upstream::{Balance, Maps, Peer, Resolving, chash_points, missing_points, points};

use crate::http::Module;
use crate::resolved::{Name, Resolved};
use crate::upstream::{Placed, Shared, State, now};
use crate::vars::Escape;

const BUFFER: usize = 16384;
const THRESHOLD: u64 = 256 * 1024;
const PIPE_SIZE: usize = 256 * 1024;
const PIPE_LEAST: usize = 64 * 1024;
const TURN: usize = 1024 * 1024;
const RETURN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum Target {
    File(Arc<crate::log::Log>),
    Path(Vec<Piece>),
}

#[derive(Debug)]
pub struct AccessLog {
    pub target: Target,
    pub format: Arc<Format>,
    pub condition: Option<Vec<Piece>>,
    pub gzip: Option<u32>,
    pub buffer: Option<Arc<crate::log::Buffer>>,
    pub failures: crate::log::Failures,
}

pub fn built(peer: Peer<Socket>) -> Peer {
    let Peer { name, addr, weight, down, backup, max_fails, fail_timeout, max_conns } = peer;
    Peer { name, addr: crate::unix::of(&addr), weight, down, backup, max_fails, fail_timeout, max_conns }
}

pub fn built_resolving(r: Resolving<Socket>) -> Resolving {
    Resolving { peer: built(r.peer), host: r.host, port: r.port, service: r.service }
}

type Found = crate::resolved::Found<u64>;

#[derive(Debug)]
pub struct Group {
    pub name: String,
    pub peers: Vec<Peer>,
    pub balance: Balance,
    pub resolving: Vec<Resolving>,
    pub resolver: Option<(Arc<crate::resolver::Resolver>, Duration)>,
    pub memory: std::sync::OnceLock<Arc<crate::shm::Zone>>,
    resolved: std::sync::RwLock<Option<Arc<Group>>>,
    sessions: Box<[Arc<rustls::client::ClientSessionMemoryCache>]>,
    state: Arc<Shared>,
    placed: Option<Vec<Placed<Found>>>,
}

struct Held(Arc<Group>, usize);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(s) = self.0.state.lock().get_mut(self.0.slot(self.1)) { s.conns = s.conns.saturating_sub(1) }
    }
}

#[derive(Debug)]
pub struct Hashing {
    key: Vec<u8>,
    hash: u64,
    rehash: u64,
    tries: u32,
}

fn whole(peer: &Peer) -> i64 {
    signed(peer.weight)
}

fn signed(weight: u64) -> i64 {
    i64::try_from(weight).unwrap_or(i64::MAX)
}

impl Resolved for Group {
    type Weight = u64;

    fn name(&self) -> &str {
        &self.name
    }

    fn names(&self) -> Vec<Name<'_, u64>> {
        self.resolving.iter().map(|r| Name { host: &r.host, port: r.port, service: r.service.as_deref(), weight: r.peer.weight }).collect()
    }

    fn resolver(&self) -> Option<(Arc<crate::resolver::Resolver>, Duration)> {
        self.resolver.clone()
    }

    fn memory(&self) -> Option<&crate::shm::Zone> {
        self.memory.get().map(|m| &**m)
    }

    fn resolved(&self) -> &std::sync::RwLock<Option<Arc<Group>>> {
        &self.resolved
    }

    fn has_backups(&self) -> bool {
        matches!(self.balance, Balance::RoundRobin | Balance::LeastConn)
    }

    fn with(&self, resolved: &[Vec<Found>]) -> Group {
        let mut peers = self.peers.clone();
        for (r, found) in self.resolving.iter().zip(resolved) {
            peers.extend(found.iter().map(|&(addr, weight, backup)| Peer { name: addr.to_string(), addr, weight, backup, ..r.peer.clone() }));
        }
        let mut group = Group::new(self.name.clone(), peers);
        group.state = self.state.clone();
        group.placed = Some(self.place(resolved));
        group.balance = match &self.balance { Balance::Consistent(key, _) => Balance::Consistent(key.clone(), points(&group.peers).unwrap_or_default()), b => b.clone() };
        group
    }
}

impl Group {
    pub fn new(name: String, peers: Vec<Peer>) -> Group {
        let state = Arc::new(Shared::new(peers.iter().map(whole)));
        let sessions = peers.iter().map(|_| Arc::new(rustls::client::ClientSessionMemoryCache::new(1))).collect();
        Group { name, peers, balance: Balance::RoundRobin, resolving: Vec::new(), resolver: None, memory: std::sync::OnceLock::new(), resolved: std::sync::RwLock::default(), sessions, state, placed: None }
    }

    pub fn now(self: &Arc<Self>) -> Arc<Group> {
        self.resolved.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone().unwrap_or_else(|| self.clone())
    }

    fn place(&self, resolved: &[Vec<Found>]) -> Vec<Placed<Found>> {
        let previous = self.resolved.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        self.state.place(previous.as_ref().and_then(|g| g.placed.as_deref()), resolved, |f| signed(f.1))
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

    pub fn key(&self) -> Option<&[Piece]> {
        match &self.balance { Balance::RoundRobin | Balance::LeastConn => None, Balance::Random(_) => Some(&[]), Balance::Hash(k) | Balance::Consistent(k, _) => Some(k) }
    }

    fn missing_points(&self) -> Option<String> {
        let Balance::Consistent(_, points) = &self.balance else { return None };
        missing_points(points, self.peers.iter().filter(|p| !p.backup).map(|p| p.weight))
    }

    pub fn hashing(&self, key: Vec<u8>) -> Hashing {
        let hash = match &self.balance { Balance::Consistent(_, points) => points.partition_point(|p| p.0 < crc32fast::hash(&key)) as u64, _ => 0 };
        Hashing { key, hash, rehash: 0, tries: 0 }
    }

    fn choose(self: &Arc<Self>, tried: &[usize], hashing: Option<&mut Hashing>) -> Option<Held> {
        let i = match (hashing, &self.balance) {
            (Some(h), Balance::Random(two)) => self.pick_random(tried, h, *two),
            (_, _) if self.single() => self.pick_single(tried),
            (Some(h), _) => self.pick_hashed(tried, h),
            (None, Balance::LeastConn) => self.pick_least(tried),
            (None, _) => self.pick(tried),
        }?;
        Some(Held(self.clone(), i))
    }

    fn pick_single(&self, tried: &[usize]) -> Option<usize> {
        if !tried.is_empty() || self.peers[0].down { return None }
        let mut state = self.state.lock();
        let s = &mut state[self.slot(0)];
        if self.full(0, s) { return None }
        s.conns += 1;
        Some(0)
    }

    fn full(&self, i: usize, s: &State) -> bool {
        self.peers[i].max_conns > 0 && s.conns >= self.peers[i].max_conns
    }

    fn usable(&self, i: usize, s: &State, now: u64) -> bool {
        let p = &self.peers[i];
        !p.down && !(p.max_fails > 0 && s.fails >= p.max_fails && now.saturating_sub(s.checked) <= p.fail_timeout.as_secs()) && !self.full(i, s)
    }

    fn chosen(&self, i: usize, s: &mut State, now: u64) -> Option<usize> {
        if now.saturating_sub(s.checked) > self.peers[i].fail_timeout.as_secs() { s.checked = now }
        s.conns += 1;
        Some(i)
    }

    fn turn(&self, live: &[usize], state: &mut [State]) -> Option<usize> {
        let mut total = 0;
        for &i in live {
            let s = &mut state[self.slot(i)];
            s.current += s.effective;
            total += s.effective;
            s.effective += i64::from(s.effective < whole(&self.peers[i]));
        }
        let best = *live.iter().rev().max_by_key(|&&i| state[self.slot(i)].current)?;
        state[self.slot(best)].current -= total;
        Some(best)
    }

    fn pick_least(&self, tried: &[usize]) -> Option<usize> {
        let (mut state, now) = (self.state.lock(), now());
        let ratio = |a: usize, b: usize| u128::from(state[self.slot(a)].conns) * u128::from(self.peers[b].weight);
        for backup in [false, true] {
            let live: Vec<usize> = (0..self.peers.len()).filter(|&i| self.peers[i].backup == backup && !tried.contains(&i) && self.usable(i, &state[self.slot(i)], now)).collect();
            let Some(&first) = live.first() else { continue };
            let least = live.iter().copied().fold(first, |best, i| if ratio(i, best) < ratio(best, i) { i } else { best });
            let tied: Vec<usize> = live.into_iter().filter(|&i| ratio(i, least) == ratio(least, i)).collect();
            let best = if tied.len() < 2 { least } else { self.turn(&tied, &mut state)? };
            return self.chosen(best, &mut state[self.slot(best)], now)
        }
        None
    }

    fn pick_random(&self, tried: &[usize], h: &mut Hashing, two: bool) -> Option<usize> {
        let primary: Vec<usize> = (0..self.peers.len()).filter(|&i| !self.peers[i].backup).collect();
        let total: u64 = primary.iter().map(|&i| self.peers[i].weight).sum();
        if h.tries > 20 || primary.len() < 2 || total == 0 { return self.pick(tried) }
        let (mut state, now) = (self.state.lock(), now());
        let mut prev = None;
        let best = loop {
            let mut random = [0u8; 4];
            let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
            let mut w = u64::from(u32::from_le_bytes(random)) % total;
            let p = *primary.iter().find(|&&i| { let found = w < self.peers[i].weight; if !found { w -= self.peers[i].weight } found })?;
            if !tried.contains(&p) && self.usable(p, &state[self.slot(p)], now) && prev != Some(p) {
                match prev {
                    None if two => prev = Some(p),
                    Some(q) if u128::from(state[self.slot(p)].conns) * u128::from(self.peers[q].weight) > u128::from(state[self.slot(q)].conns) * u128::from(self.peers[p].weight) => break q,
                    _ => break p,
                }
            }
            h.tries += 1;
            if h.tries > 20 { drop(state); return self.pick(tried) }
        };
        self.chosen(best, &mut state[self.slot(best)], now)
    }

    fn pick_hashed(&self, tried: &[usize], h: &mut Hashing) -> Option<usize> {
        let primary: Vec<usize> = (0..self.peers.len()).filter(|&i| !self.peers[i].backup).collect();
        let total: u64 = primary.iter().map(|&i| self.peers[i].weight).sum();
        if h.tries > 20 || primary.len() < 2 || h.key.is_empty() || total == 0 { return self.pick(tried) }
        let (mut state, now) = (self.state.lock(), now());
        let best = loop {
            match &self.balance {
                Balance::Consistent(_, points) if !points.is_empty() => {
                    let name = &self.peers[points[(h.hash % points.len() as u64) as usize].1].name;
                    let live: Vec<usize> = primary.iter().copied().filter(|&i| self.peers[i].name == *name && !tried.contains(&i) && self.usable(i, &state[self.slot(i)], now)).collect();
                    if let Some(best) = self.turn(&live, &mut state) { break best }
                    h.hash = h.hash.wrapping_add(1);
                }
                _ => {
                    let mut crc = crc32fast::Hasher::new();
                    if h.rehash > 0 { crc.update(h.rehash.to_string().as_bytes()) }
                    crc.update(&h.key);
                    h.hash = h.hash.wrapping_add(u64::from((crc.finalize() >> 16) & 0x7fff));
                    h.rehash += 1;
                    let mut w = h.hash % total;
                    let p = *primary.iter().find(|&&i| { let found = w < self.peers[i].weight; if !found { w -= self.peers[i].weight } found })?;
                    if !tried.contains(&p) && self.usable(p, &state[self.slot(p)], now) { break p }
                }
            }
            h.tries += 1;
            if h.tries > 20 { drop(state); return self.pick(tried) }
        };
        self.chosen(best, &mut state[self.slot(best)], now)
    }

    fn pick(&self, tried: &[usize]) -> Option<usize> {
        let (mut state, now) = (self.state.lock(), now());
        let usable = |backup: bool| (0..self.peers.len()).filter(|&i| self.peers[i].backup == backup && !tried.contains(&i) && self.usable(i, &state[self.slot(i)], now)).collect::<Vec<_>>();
        let primary = usable(false);
        let live = if primary.is_empty() { usable(true) } else { primary };
        let best = self.turn(&live, &mut state)?;
        self.chosen(best, &mut state[self.slot(best)], now)
    }

    fn resuming(&self, i: usize, base: &Arc<rustls::ClientConfig>) -> Arc<rustls::ClientConfig> {
        let mut c = (**base).clone();
        c.resumption = rustls::client::Resumption::store(self.sessions[i].clone());
        Arc::new(c)
    }

    fn single(&self) -> bool {
        self.peers.len() == 1 && !self.peers[0].backup
    }

    fn free(&self, i: usize, failure: bool) {
        if self.single() {
            if self.placed.is_some() { self.state.lock()[self.slot(i)].fails = 0 }
            return
        }
        let (mut state, now) = (self.state.lock(), now());
        let Some(s) = state.get_mut(self.slot(i)) else { return };
        if failure {
            (s.fails, s.accessed, s.checked) = (s.fails + 1, now, now);
            let p = &self.peers[i];
            if p.max_fails > 0 { s.effective = (s.effective - whole(p) / i64::try_from(p.max_fails).unwrap_or(i64::MAX)).max(0) }
        } else if s.accessed < s.checked {
            s.fails = 0;
        }
    }
}

#[derive(Debug, Clone)]
pub struct Server {
    pub listen: Vec<SocketAddr>,
    pub sockets: Vec<(SocketAddr, crate::conf::Listening)>,
    pub udp_listen: Vec<SocketAddr>,
    pub udp_sockets: Vec<(SocketAddr, crate::conf::Listening)>,
    pub binds: Vec<(SocketAddr, bool)>,
    pub requests: usize,
    pub responses: Option<usize>,
    pub proxy_protocol_listen: Vec<SocketAddr>,
    pub pass: Option<SocketAddr>,
    pub group: Option<Arc<Group>>,
    pub error_log: Vec<(Arc<crate::log::Log>, usize)>,
    pub ret: Option<Vec<Piece>>,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub proxy_protocol: bool,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub access: Vec<(Option<crate::geo::Net>, bool)>,
    pub maps: Arc<Maps<crate::geoip::Conf>>,
    pub logs: Vec<Arc<AccessLog>>,
    pub log_cache: Option<Arc<crate::log::Cache>>,
    pub download_rate: Vec<Piece>,
    pub upload_rate: Vec<Piece>,
    pub conn_limits: Vec<crate::limit::ConnLimit<Vec<Piece>>>,
    pub conn_dry_run: bool,
    pub conn_log_level: usize,
    pub names: Vec<String>,
    pub ssl_listen: Vec<SocketAddr>,
    pub defaults: Vec<SocketAddr>,
    pub udp_defaults: Vec<SocketAddr>,
    pub certificates: Vec<std::path::PathBuf>,
    pub keys: Vec<std::path::PathBuf>,
    pub password_file: Option<std::path::PathBuf>,
    pub certificate_cache: Option<Arc<crate::tls::CertCache>>,
    pub protocols: [bool; 2],
    pub ciphers: Option<(String, String)>,
    pub prefer: bool,
    pub conf_commands: Vec<(String, String)>,
    pub verify: u8,
    pub verify_depth: usize,
    pub client_certificate: Option<std::path::PathBuf>,
    pub trusted_certificate: Option<std::path::PathBuf>,
    pub crl: Option<std::path::PathBuf>,
    pub ocsp: Option<bool>,
    pub ocsp_responder: Option<String>,
    pub ocsp_cache: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub cert_vars: Option<(Vec<(Vec<Piece>, Vec<Piece>)>, std::path::PathBuf)>,
    pub tls: Option<Arc<crate::tls::ServerTls>>,
    pub preread: bool,
    pub reject_handshake: bool,
    pub stapling: (bool, crate::tls::Stapling),
    pub preread_buffer: usize,
    pub preread_timeout: Duration,
    pub proxy_protocol_timeout: Duration,
    pub ssl_handshake_timeout: Duration,
    pub pass_to: Option<Vec<Piece>>,
    pub bind: Option<(Vec<Piece>, bool)>,
    pub pass_var: Option<Vec<Piece>>,
    pub groups: Arc<Vec<Arc<Group>>>,
    pub half_close: bool,
    pub buffer: usize,
    pub nodelay: bool,
    pub next_upstream: bool,
    pub next_upstream_tries: usize,
    pub next_upstream_timeout: Duration,
    pub proxy_ssl: Option<Arc<std::sync::OnceLock<crate::tls::Client>>>,
    pub proxy_ssl_reuse: bool,
    pub proxy_ssl_files: (Option<Vec<Piece>>, Option<Vec<Piece>>, Option<std::path::PathBuf>),
    pub proxy_ssl_vars: Option<(Vec<Piece>, Vec<Piece>, std::path::PathBuf)>,
    pub proxy_ssl_cache: Option<Arc<crate::tls::CertCache>>,
    pub proxy_ssl_commands: Vec<(String, String)>,
    pub proxy_ssl_server_name: bool,
    pub proxy_ssl_protocols: [bool; 2],
    pub proxy_ssl_ciphers: Option<String>,
    pub socket_keepalive: bool,
    pub proxy_ssl_name: Option<Vec<Piece>>,
    pub pass_name: Option<String>,
    pub proxy_ssl_verify: (bool, Option<std::path::PathBuf>, Option<std::path::PathBuf>, usize),
    pub resolver: Option<Arc<crate::resolver::Resolver>>,
    pub resolver_timeout: Duration,
    pub name_regexes: Vec<twinx_engine::pattern::Regex>,
    pub server_name: String,
    pub sessions: crate::tls::Sessions,
    pub compress: bool,
    pub dhparam: Option<std::path::PathBuf>,
    pub curves: Option<String>,
    pub ticket_keys: Vec<std::path::PathBuf>,
    pub sets: Vec<(String, Vec<Piece>)>,
}

impl Default for Server {
    fn default() -> Server {
        Server { listen: Vec::new(), sockets: Vec::new(), udp_listen: Vec::new(), udp_sockets: Vec::new(), binds: Vec::new(), requests: 0, responses: None, proxy_protocol_listen: Vec::new(), pass: None, group: None, error_log: Vec::new(), ret: None, real_ip_from: Vec::new(), proxy_protocol: false, connect_timeout: Duration::from_secs(60), timeout: Duration::from_secs(600), access: Vec::new(), maps: Arc::default(), logs: Vec::new(), log_cache: None, download_rate: Vec::new(), upload_rate: Vec::new(), conn_limits: Vec::new(), conn_dry_run: false, conn_log_level: ERROR, names: Vec::new(), ssl_listen: Vec::new(), defaults: Vec::new(), udp_defaults: Vec::new(), certificates: Vec::new(), keys: Vec::new(), password_file: None, certificate_cache: None, protocols: [true, true], ciphers: None, prefer: false, conf_commands: Vec::new(), verify: 0, verify_depth: 1, client_certificate: None, trusted_certificate: None, crl: None, ocsp: None, ocsp_responder: None, ocsp_cache: None, alpn: Vec::new(), cert_vars: None, tls: None, preread: false, reject_handshake: false, stapling: Default::default(), preread_buffer: 16384, preread_timeout: Duration::from_secs(30), proxy_protocol_timeout: Duration::from_secs(30), ssl_handshake_timeout: Duration::from_secs(60), pass_to: None, bind: None, pass_var: None, groups: Arc::default(), half_close: false, buffer: BUFFER, nodelay: true, next_upstream: true, next_upstream_tries: 0, next_upstream_timeout: Duration::ZERO, proxy_ssl: None, proxy_ssl_reuse: true, proxy_ssl_files: (None, None, None), proxy_ssl_vars: None, proxy_ssl_cache: None, proxy_ssl_commands: Vec::new(), proxy_ssl_server_name: false, proxy_ssl_protocols: [true, true], proxy_ssl_ciphers: None, socket_keepalive: false, proxy_ssl_name: None, pass_name: None, proxy_ssl_verify: (false, None, None, 1), resolver: None, resolver_timeout: Duration::from_secs(30), name_regexes: Vec::new(), server_name: String::new(), sessions: crate::tls::Sessions::default(), compress: false, dhparam: None, curves: None, ticket_keys: Vec::new(), sets: Vec::new() }
    }
}

#[derive(Default)]
struct Upstream {
    addr: Option<SocketAddr>,
    connect: Option<Duration>,
    first_byte: Option<Duration>,
    session: Option<Duration>,
}

#[derive(Default)]
pub struct Traffic {
    pub received: Cell<u64>,
    pub sent: Cell<u64>,
    pub upstream_sent: Cell<u64>,
    pub upstream_received: Cell<u64>,
    pub first_byte: Cell<Option<Instant>>,
}

struct Session<'a> {
    remote: SocketAddr,
    peer: SocketAddr,
    local: SocketAddr,
    proxied: Option<crate::proxy_protocol::Proxied>,
    number: u64,
    start: Instant,
    maps: &'a Maps<crate::geoip::Conf>,
    traffic: Traffic,
    upstream: RefCell<Upstream>,
    tries: RefCell<Vec<Upstream>>,
    evaluating: RefCell<Vec<String>>,
    listen: SocketAddr,
    upstream_name: RefCell<Option<String>>,
    conn_status: Cell<Option<&'static str>>,
    captures: RefCell<Vec<(String, Vec<u8>)>>,
    status: Cell<u16>,
    ssl_reused: Cell<bool>,
    ssl_server_name: RefCell<Option<String>>,
    ssl_alpn: RefCell<Option<String>>,
    ssl_protocol: RefCell<Option<String>>,
    ssl_session_id: RefCell<Option<String>>,
    ssl_cipher: RefCell<Option<String>>,
    ssl_client: RefCell<Option<crate::tls::Session>>,
    preread: RefCell<Option<crate::tls::Hello>>,
    server_name: RefCell<String>,
    sets: RefCell<Vec<(String, Vec<u8>)>>,
    udp: bool,
    picked: RefCell<Option<(Arc<Group>, usize)>>,
    resumed: RefCell<Option<(Arc<Group>, usize)>>,
    held: RefCell<Option<Held>>,
    owner: RefCell<Option<Arc<Server>>>,
    path: RefCell<Option<crate::unix::Held>>,
    steps: Steps,
    passes: usize,
    doing: Cell<&'static str>,
}

const MAX_PASSES: usize = 10;

struct Carried {
    number: u64,
    passes: usize,
    proxied: Option<crate::proxy_protocol::Proxied>,
    ssl_reused: Cell<bool>,
    ssl_server_name: RefCell<Option<String>>,
    ssl_alpn: RefCell<Option<String>>,
    ssl_protocol: RefCell<Option<String>>,
    ssl_session_id: RefCell<Option<String>>,
    ssl_cipher: RefCell<Option<String>>,
    ssl_client: RefCell<Option<crate::tls::Session>>,
}

impl Carried {
    fn new() -> Carried {
        Carried { number: crate::shm::connection_number(), passes: 0, proxied: None, ssl_reused: Cell::default(), ssl_server_name: RefCell::default(), ssl_alpn: RefCell::default(), ssl_protocol: RefCell::default(), ssl_session_id: RefCell::default(), ssl_cipher: RefCell::default(), ssl_client: RefCell::default() }
    }
}

impl From<Session<'_>> for Carried {
    fn from(s: Session<'_>) -> Carried {
        Carried { number: s.number, passes: s.passes + 1, proxied: s.proxied, ssl_reused: s.ssl_reused, ssl_server_name: s.ssl_server_name, ssl_alpn: s.ssl_alpn, ssl_protocol: s.ssl_protocol, ssl_session_id: s.ssl_session_id, ssl_cipher: s.ssl_cipher, ssl_client: s.ssl_client }
    }
}

impl<'a> Session<'a> {
    fn free(&self, failure: bool) {
        if let Some((group, i)) = self.picked.borrow_mut().take() { group.free(i, failure) }
    }

    fn new(maps: &'a Maps<crate::geoip::Conf>, (listen, peer, local): (SocketAddr, SocketAddr, SocketAddr), udp: bool, carried: Carried) -> Session<'a> {
        let Carried { number, passes, proxied, ssl_reused, ssl_server_name, ssl_alpn, ssl_protocol, ssl_session_id, ssl_cipher, ssl_client } = carried;
        Session { remote: peer, peer, local, proxied, number, start: Instant::now(), maps, traffic: Traffic::default(), upstream: RefCell::default(), tries: RefCell::default(), evaluating: RefCell::default(), listen, upstream_name: RefCell::default(), conn_status: Cell::default(), captures: RefCell::default(), status: Cell::new(200), ssl_reused, ssl_server_name, ssl_alpn, ssl_protocol, ssl_session_id, ssl_cipher, ssl_client, preread: RefCell::default(), server_name: RefCell::default(), sets: RefCell::default(), udp, picked: RefCell::default(), resumed: RefCell::default(), held: RefCell::default(), owner: RefCell::default(), path: RefCell::default(), steps: Steps::default(), passes, doing: Cell::new(" while initializing session") }
    }
}

fn seconds(d: Duration) -> String {
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

impl Session<'_> {
    fn info(&self, logs: &[(Arc<crate::log::Log>, usize)], text: impl FnOnce() -> String, context: bool) {
        if logs.iter().any(|l| l.1 <= INFO) { self.error(logs, INFO, &text(), context) }
    }

    fn error(&self, logs: &[(Arc<crate::log::Log>, usize)], level: usize, text: &str, context: bool) {
        if !logs.iter().any(|l| l.1 <= level) { return }
        let mut line = format!("{} [{}] {}#0: *{} {text}", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), crate::conf::LEVELS[level], std::process::id(), self.number);
        if context {
            line += &format!(", {}client: {}, server: {}", if self.udp { "udp " } else { "" }, crate::unix::ip(&self.remote), crate::unix::show(&self.listen));
            if let Some(name) = &*self.upstream_name.borrow() {
                let t = &self.traffic;
                line += &format!(", upstream: \"{name}\", bytes from/to client:{}/{}, bytes from/to upstream:{}/{}", t.received.get(), t.sent.get(), t.upstream_received.get(), t.upstream_sent.get());
            }
        }
        line.push('\n');
        logs.iter().filter(|l| l.1 <= level).for_each(|l| drop(l.0.write_all(line.as_bytes())));
    }

    fn unconnected(&self, server: &Server, addr: &SocketAddr, e: &std::io::Error) {
        let (severity, msg) = crate::http::connect_failed(&crate::unix::show(addr), crate::unix::path(addr).is_some(), e);
        self.error(&server.error_log, if severity == "crit" { ERROR + 1 } else { ERROR }, &msg, true);
    }

    fn each(&self, up: &Upstream, f: impl Fn(&Upstream, bool) -> Option<String>) -> Option<String> {
        up.addr?;
        let tries = self.tries.borrow();
        let values = tries.iter().map(|u| f(u, false)).chain(std::iter::once(f(up, true))).collect::<Option<Vec<_>>>()?;
        Some(values.join(", "))
    }

    fn value(&self, name: &str, now: &crate::vars::Now) -> Option<Vec<u8>> {
        let port = |a: &SocketAddr| if a.port() == 0 { String::new() } else { a.port().to_string() };
        if let Some(v) = self.sets.borrow().iter().rev().find(|v| v.0 == name) { return Some(v.1.clone()) }
        let pp = self.proxied.as_ref();
        let up = self.upstream.borrow();
        Some(match name {
            "remote_addr" => crate::unix::ip(&self.remote),
            "remote_port" => port(&self.remote),
            "status" => format!("{:03}", self.status.get()),
            "protocol" => if self.udp { "UDP" } else { "TCP" }.to_string(),
            "binary_remote_addr" => return Some(match self.remote.ip() { _ if crate::unix::is(&self.remote) => crate::unix::ip(&self.remote).into_bytes(), IpAddr::V4(a) => a.octets().to_vec(), IpAddr::V6(a) => a.octets().to_vec() }),
            "server_addr" => crate::unix::ip(&self.local),
            "server_port" => port(&self.local),
            "proxy_protocol_addr" => pp.and_then(|p| p.src).map(|a| a.ip().to_string()).unwrap_or_default(),
            "proxy_protocol_port" => pp.and_then(|p| p.src).map(|a| a.port().to_string()).unwrap_or_default(),
            "proxy_protocol_server_addr" => pp.and_then(|p| p.dst).map(|a| a.ip().to_string()).unwrap_or_default(),
            "proxy_protocol_server_port" => pp.and_then(|p| p.dst).map(|a| a.port().to_string()).unwrap_or_default(),
            "realip_remote_addr" => crate::unix::ip(&self.peer),
            "realip_remote_port" => port(&self.peer),
            "connection" => self.number.to_string(),
            "nginx_version" => env!("CARGO_PKG_VERSION").to_string(),
            "hostname" => crate::vars::hostname().to_string(),
            "pid" => std::process::id().to_string(),
            "msec" => { let t = now.get(); format!("{}.{:03}", t.timestamp(), t.timestamp_subsec_millis()) }
            "time_local" => return Some(now.text(false)),
            "time_iso8601" => return Some(now.text(true)),
            "bytes_received" => self.traffic.received.get().to_string(),
            "bytes_sent" => self.traffic.sent.get().to_string(),
            "session_time" => seconds(self.start.elapsed()),
            "upstream_addr" => match self.each(&up, |u, _| Some(crate::unix::show(&u.addr?))) {
                Some(addrs) => addrs,
                None => self.upstream_name.borrow().clone()?,
            },
            "upstream_bytes_sent" => self.each(&up, |_, last| Some(if last { self.traffic.upstream_sent.get() } else { 0 }.to_string()))?,
            "upstream_bytes_received" => self.each(&up, |_, last| Some(if last { self.traffic.upstream_received.get() } else { 0 }.to_string()))?,
            "upstream_connect_time" => self.each(&up, |u, _| Some(u.connect.map_or_else(|| "-".into(), seconds)))?,
            "upstream_first_byte_time" => self.each(&up, |u, _| Some(u.first_byte.map_or_else(|| "-".into(), seconds)))?,
            "upstream_session_time" => self.each(&up, |u, _| u.session.map(seconds))?,
            "limit_conn_status" => self.conn_status.get()?.to_string(),
            "ssl_session_reused" => { self.ssl_session_id.borrow().as_ref()?; if self.ssl_reused.get() { "r" } else { "." }.to_string() }
            "ssl_server_name" => self.ssl_server_name.borrow().clone()?,
            "ssl_alpn_protocol" => self.ssl_alpn.borrow().clone()?,
            "ssl_protocol" => self.ssl_protocol.borrow().clone()?,
            "ssl_session_id" => self.ssl_session_id.borrow().clone()?,
            "ssl_cipher" => self.ssl_cipher.borrow().clone()?,
            "ssl_client_verify" => self.ssl_client.borrow().as_ref()?.verify.clone(),
            "ssl_client_s_dn" => self.ssl_client.borrow().as_ref()?.subject.clone().unwrap_or_default(),
            _ if name.starts_with("ssl_client_") => self.ssl_client.borrow().as_ref()?.client_var(&name["ssl_client_".len()..]),
            "ssl_preread_server_name" => self.preread.borrow().as_ref()?.server_name.clone().unwrap_or_default(),
            "ssl_preread_alpn_protocols" => self.preread.borrow().as_ref()?.alpn.clone().unwrap_or_default(),
            "ssl_preread_protocol" => self.preread.borrow().as_ref()?.protocol().to_string(),
            "server_name" => self.server_name.borrow().clone(),
            _ if crate::geoip::VARIABLES.iter().any(|v| *v == name) => {
                drop(up);
                return crate::geoip::stream_value(self.maps.3.as_ref(), name, if crate::unix::is(&self.remote) { 0 } else { crate::geo::mapped(self.remote.ip()) })
            }
            _ if name.starts_with("proxy_protocol_tlv_") => { drop(up); return pp?.tlv(&name["proxy_protocol_tlv_".len()..]) }
            _ => {
                drop(up);
                let map = self.maps.0.iter().rev().find(|m| m.0 == name).map(|m| &m.1);
                let geo = self.maps.1.iter().rev().find(|g| g.0 == name);
                let split = self.maps.2.iter().rev().find(|g| g.0 == name);
                if map.is_none() && geo.is_none() && split.is_none() { return self.captures.borrow().iter().rev().find(|c| c.0 == name).map(|c| c.1.clone()) }
                if self.evaluating.borrow().iter().any(|n| n == name) { return None }
                self.evaluating.borrow_mut().push(name.to_string());
                let value = match (map, geo) {
                    _ if let Some((_, source, parts)) = split => crate::vars::bytes(crate::split::pick(parts, crate::split::murmur2(&self.eval(source, now)))),
                    (Some(map), _) => {
                        let key = self.eval(&map.source, now);
                        match map.lookup(&crate::vars::as_text(&key), &Default::default(), &mut |failed| if let Some(s) = &*self.owner.borrow() { self.error(&s.error_log, ALERT, &failed.0, true) }) {
                            Some((v, captures)) => {
                                if !captures.is_empty() { *self.captures.borrow_mut() = captures.into_iter().map(|(n, c)| (n, if crate::vars::plain(c.as_bytes()) { c.into_bytes() } else { crate::vars::bytes(&c) })).collect() }
                                self.eval(v, now)
                            }
                            None => Vec::new(),
                        }
                    }
                    (None, Some((_, source, geo))) => crate::vars::bytes(geo.lookup(self.geo_addr(source.as_deref(), now))),
                    (None, None) => Vec::new(),
                };
                self.evaluating.borrow_mut().retain(|n| n != name);
                return Some(value)
            }
        }.into_bytes())
    }

    fn geo_addr(&self, source: Option<&[Piece]>, now: &crate::vars::Now) -> u128 {
        match source {
            Some(source) => crate::geo::addr(&String::from_utf8_lossy(&self.eval(source, now))),
            None if crate::unix::is(&self.remote) => crate::geo::addr(""),
            None => crate::geo::mapped(self.remote.ip()),
        }
    }

    fn eval(&self, pieces: &[Piece], now: &crate::vars::Now) -> Vec<u8> {
        pieces.iter().flat_map(|p| match p { Piece::Text(t) => crate::vars::bytes(t), Piece::Var(v) => self.value(v, now).unwrap_or_default() }).collect()
    }

    fn line(&self, format: &Format, now: &crate::vars::Now) -> Vec<u8> {
        let mut out = Vec::new();
        for p in &format.line {
            let value = match p { Piece::Text(t) => { out.extend_from_slice(&crate::vars::raw(t)); continue } Piece::Var(v) => self.value(v, now) };
            match (value, format.escape) {
                (None, Escape::Default) => out.push(b'-'),
                (None, _) => {}
                (Some(v), Escape::Default) => v.iter().for_each(|&b| crate::vars::escape_default(b, &mut out)),
                (Some(v), Escape::Json) => v.iter().for_each(|&b| crate::vars::escape_json(b, &mut out)),
                (Some(v), Escape::None) => out.extend(v),
            }
        }
        out.push(b'\n');
        out
    }

    fn log(&self, server: &Server) {
        let now = crate::vars::Now::default();
        for log in &server.logs {
            let skip = log.condition.as_ref().map(|c| self.eval(c, &now)).is_some_and(|c| c.is_empty() || c == b"0");
            if skip || log.failures.full() { continue }
            let mut line = self.line(&log.format, &now);
            let buffer = log.buffer.as_ref();
            if let (None, Some(level)) = (buffer, log.gzip) { line = crate::log::gzip(&line, level) }
            let mut lost = |l| log.failures.note(l, |severity, text| self.error(&server.error_log, crate::conf::LEVELS.iter().position(|l| *l == severity).unwrap_or(ALERT), &format!("{text}{}", self.doing.get()), true));
            match (&log.target, buffer) {
                (Target::File(_), Some(buffer)) => buffer.write(&line, &mut lost),
                (Target::File(file), None) => if let Some(l) = file.put(&line, log.gzip.is_some()) { lost(l) },
                (Target::Path(path), _) => {
                    let path = twinx_engine::try_files::os_path(&crate::vars::as_text(&self.eval(path, &now)));
                    if let Some(l) = crate::log::write_path(server.log_cache.as_deref(), &path, &line) { lost(l) }
                }
            }
        }
    }
}

pub fn pass_addr(value: &str) -> Result<(SocketAddr, Option<crate::unix::Held>), String> {
    if let Some(held) = crate::unix::Held::read(value) {
        return held.map(|h| (h.addr(), Some(h))).map_err(|e| format!("{e} in pass \"{value}\""))
    }
    let refused = |e: &str| format!("{e} in pass \"{value}\"");
    if let Some(e) = twinx_engine::addr::url_error(value, false, false) { return Err(refused(e)) }
    let (host, port) = match value.strip_prefix('[').and_then(|v| v.split_once(']')) {
        Some((host, port)) => (host.parse().ok().map(IpAddr::V6), port.strip_prefix(':')),
        None => {
            let (host, port) = value.split_once(':').map_or((value, None), |(h, p)| (h, Some(p)));
            (crate::geo::inet_addr(host).map(|a| IpAddr::V4(a.into())), port)
        }
    };
    let host = host.ok_or_else(|| refused("no addresses"))?;
    let port = port.and_then(|p| p.parse().ok()).ok_or_else(|| refused("no port"))?;
    Ok((SocketAddr::new(host, port), None))
}

type Captures = Vec<(String, Vec<u8>)>;

#[derive(Debug)]
pub struct Named {
    servers: Vec<Arc<Server>>,
    default: usize,
    names: Vec<Vec<ServerName>>,
    by_name: ByName,
}

impl Named {
    fn new((servers, default): On) -> Named {
        let names: Vec<Vec<ServerName>> = servers.iter().map(|s| {
            let named = s.names.iter().filter_map(|n| twinx_engine::server_name::server_name(n).ok()).flatten();
            named.chain(s.name_regexes.iter().cloned().map(ServerName::Regex)).collect()
        }).collect();
        let by_name = ByName::new(names.iter().enumerate().map(|(i, names)| (i, &names[..])));
        Named { servers, default, names, by_name }
    }

    pub(crate) fn default(&self) -> &Arc<Server> {
        &self.servers[self.default]
    }

    fn named(&self, name: &str, steps: &Steps) -> Result<Option<(&Arc<Server>, Captures)>, twinx_engine::pattern::Failed> {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let found = self.by_name.search(|i| &self.names[i], Some(&name), steps)?;
        Ok(found.map(|(i, _, captures)| (&self.servers[i], captures.into_iter().map(|(n, c)| (n, crate::vars::bytes(&c))).collect())))
    }
}

#[derive(Debug)]
pub struct ByAddress {
    tcp: HashMap<SocketAddr, Arc<Named>>,
    udp: HashMap<SocketAddr, Arc<Server>>,
}

#[derive(Debug, Default)]
pub struct Servers {
    all: Vec<Arc<Server>>,
    by_address: OnceLock<ByAddress>,
}

impl From<Vec<Arc<Server>>> for Servers {
    fn from(all: Vec<Arc<Server>>) -> Servers { Servers { all, by_address: OnceLock::new() } }
}

impl std::ops::Deref for Servers {
    type Target = Vec<Arc<Server>>;
    fn deref(&self) -> &Vec<Arc<Server>> { &self.all }
}

impl std::ops::DerefMut for Servers {
    fn deref_mut(&mut self) -> &mut Vec<Arc<Server>> {
        self.by_address.take();
        &mut self.all
    }
}

type On = (Vec<Arc<Server>>, usize);

fn grouped(servers: &[Arc<Server>], listen: fn(&Server) -> &[SocketAddr], defaults: fn(&Server) -> &[SocketAddr]) -> HashMap<SocketAddr, On> {
    let mut on: HashMap<SocketAddr, Vec<Arc<Server>>> = HashMap::new();
    for s in servers {
        for addr in listen(s) {
            let on = on.entry(*addr).or_default();
            if on.last().is_none_or(|last| !Arc::ptr_eq(last, s)) { on.push(s.clone()) }
        }
    }
    on.into_iter().map(|(addr, on)| {
        let default = on.iter().position(|s| defaults(s).contains(&addr)).unwrap_or(0);
        (addr, (on, default))
    }).collect()
}

impl Servers {
    pub fn by_address(&self) -> &ByAddress {
        self.by_address.get_or_init(|| ByAddress {
            tcp: grouped(&self.all, |s| &s.listen, |s| &s.defaults).into_iter().map(|(addr, on)| (addr, Arc::new(Named::new(on)))).collect(),
            udp: grouped(&self.all, |s| &s.udp_listen, |s| &s.udp_defaults).into_iter().map(|(addr, (mut on, default))| (addr, on.swap_remove(default))).collect(),
        })
    }

    pub fn on(&self, addr: &SocketAddr) -> Option<&Arc<Named>> {
        self.by_address().tcp.get(addr)
    }
}

#[cfg(test)]
pub async fn serve(server: Arc<Server>, client: TcpStream, addrs: (SocketAddr, SocketAddr, SocketAddr)) {
    serve_with(Arc::new(Named::new((vec![server], 0))), None, crate::stream::Stream::Tcp(client), addrs, (crate::http::Busy::new(), Carried::new())).await
}

pub fn serve_in(config: Arc<crate::conf::Config>, client: TcpStream, addrs: (SocketAddr, SocketAddr, SocketAddr)) -> impl Future<Output = ()> {
    let busy = crate::http::Busy::new();
    async move {
        let Some(on) = config.stream.on(&addrs.0).cloned() else { return };
        serve_with(on, Some(config), crate::stream::Stream::Tcp(client), addrs, (busy, Carried::new())).await
    }
}

async fn serve_with(on: Arc<Named>, config: Option<Arc<crate::conf::Config>>, client: crate::stream::Stream, (addr, peer, local): (SocketAddr, SocketAddr, SocketAddr), (busy, carried): (crate::http::Busy, Carried)) {
    let first = on.default();
    let mut session = Session::new(&first.maps, (addr, peer, local), false, carried);
    *session.owner.borrow_mut() = Some(first.clone());
    *session.server_name.borrow_mut() = first.server_name.clone();
    session.error(&first.error_log, INFO, &format!("client {} connected to {}", crate::unix::show(&peer), crate::unix::show(&addr)), false);
    let mut server = first.clone();
    let (mut client, end) = tokio::select! {
        biased;
        ended = session_with(&on, config.as_deref(), &mut server, client, addr, &mut session) => ended,
        () = crate::http::halted() => {
            session.error(&server.error_log, INFO, "shutdown timeout", true);
            (None, End::Done)
        }
    };
    if let End::Pass(to, _) = &end && let (Some(stream), Some(config)) = (client.take(), config) {
        if to.1 == Module::Stream {
            let remote = session.remote;
            passed(config, stream, to.0, (remote, local), (busy, session.into())).await;
            return
        }
        let number = session.number;
        if to.1 == Module::Mail {
            let (cipher, protocol) = (session.ssl_cipher.take().unwrap_or_default(), session.ssl_protocol.take().unwrap_or_default());
            let ssl = session.ssl_client.take().map(|s| Box::new(crate::tls::Session { cipher, protocol, ..s }));
            let remote = session.remote;
            drop((session, busy));
            mailed(config, stream, ssl, to.0, (remote, local, number)).await;
            return
        }
        drop((session, busy));
        Box::pin(crate::http::handed(config, stream, to.0, (local, peer, number))).await;
        return
    }
    session.log(&server);
    tokio::join!(
        async { if let End::Up(mut up) = end { up.close().await } },
        async { if let Some(mut client) = client { close(&mut client).await } },
    );
}

fn passed(config: Arc<crate::conf::Config>, client: crate::stream::Stream, to: SocketAddr, (peer, local): (SocketAddr, SocketAddr), carried: (crate::http::Busy, Carried)) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async move {
        let connected = client.tcp().and_then(|t| t.local_addr().ok()).unwrap_or(local);
        let local = if to.ip().is_unspecified() { connected } else { to };
        let listening = listener(&config, to).map_or(to, |on| on.0);
        let found = SocketAddr::new(local.ip(), to.port());
        let addr = if listening.ip().is_unspecified() && config.stream.on(&found).is_some() { found } else { listening };
        let Some(on) = config.stream.on(&addr).cloned() else { return };
        serve_with(on, Some(config), client, (addr, peer, local), carried).await
    })
}

async fn mailed(config: Arc<crate::conf::Config>, client: crate::stream::Stream, ssl: Option<Box<crate::tls::Session>>, to: SocketAddr, (peer, local, number): (SocketAddr, SocketAddr, u64)) {
    let connected = client.tcp().and_then(|t| t.local_addr().ok()).unwrap_or(local);
    let local = if to.ip().is_unspecified() { connected } else { to };
    let on = |addr: SocketAddr| config.mail.iter().find(|s| s.listen.contains(&addr)).map(|s| (s.clone(), addr));
    let Some((server, addr)) = on(SocketAddr::new(local.ip(), to.port())).or_else(|| on(to)) else { return };
    Box::pin(crate::mail::serve(server, client, ssl, (peer, addr, local, number))).await
}

fn listener(config: &crate::conf::Config, to: SocketAddr) -> Option<(SocketAddr, Module)> {
    let stream = |a: SocketAddr| config.stream.on(&a).map(|_| (a, Module::Stream));
    let mail = |a: SocketAddr| config.mail.iter().any(|s| s.listen.contains(&a));
    let http = crate::http::listener(config, to).map(|a| (a, Module::Http));
    let any: IpAddr = if to.is_ipv4() { std::net::Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
    let wildcard = Some(SocketAddr::new(any, to.port())).filter(|_| !crate::unix::is(&to));
    stream(to).or_else(|| http.filter(|on| on.0 == to)).or_else(|| wildcard.and_then(stream)).or(http).or_else(|| (mail(to) && !wildcard.is_some_and(|a| a != to && mail(a))).then_some((to, Module::Mail)))
}

fn unverified(session: &Session<'_>, owner: &Server) -> bool {
    let ssl = session.ssl_client.borrow();
    let Some(ssl) = ssl.as_ref().filter(|ssl| crate::http::cert_error(owner.verify, Some(ssl)).is_err()) else { return false };
    let text = ssl.verify.strip_prefix("FAILED:").map_or_else(|| "client sent no required SSL certificate".to_string(), |e| format!("client SSL certificate verify error: {}", crate::tls::numbered(e)));
    session.error(&owner.error_log, INFO, &text, true);
    session.status.set(500);
    true
}

const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

async fn close(stream: &mut crate::stream::Stream) {
    if !stream.buffered() { let _ = tokio::time::timeout(CLOSE_TIMEOUT, stream.shutdown()).await; }
}

enum End {
    Up(Up),
    Pass((SocketAddr, Module), Option<Vec<crate::limit::Held>>),
    Done,
}

enum Up {
    Tcp(TcpStream),
    Unix(tokio::net::UnixStream),
    Tls(Box<crate::stream::Stream>),
    Udp(tokio::net::UdpSocket, crate::http::Seat),
}

impl Up {
    async fn close(&mut self) {
        match self { Up::Tcp(s) => { let _ = s.shutdown().await; } Up::Unix(s) => { let _ = s.shutdown().await; } Up::Tls(s) => close(s).await, Up::Udp(..) => {} }
    }
}

enum Preread {
    Read(Vec<u8>, Option<crate::tls::Hello>),
    Full,
    Ended(Option<std::io::Error>),
}

async fn closed_at_next_event(tcp: &TcpStream, deadline: Instant) -> bool {
    let readable = tokio::io::Interest::READABLE;
    let _ = tcp.try_io(readable, || Err::<(), _>(std::io::ErrorKind::WouldBlock.into()));
    matches!(tokio::time::timeout_at(deadline.into(), tcp.ready(readable)).await, Ok(Ok(ready)) if ready.is_read_closed())
}

async fn preread(client: &mut crate::stream::Stream, size: usize, timeout: Duration) -> Preread {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let (mut closed, mut failed) = (false, None);
    loop {
        let more = match &mut *client {
            crate::stream::Stream::Tcp(tcp) => {
                let mut peeked = vec![0; size];
                let before = buf.len();
                let n = loop {
                    match tokio::time::timeout_at(deadline.into(), tcp.peek(&mut peeked)).await {
                        Ok(Ok(n)) if n > before || n == 0 || n == size => break n,
                        Ok(Ok(_)) if !closed && Instant::now() < deadline => closed = closed_at_next_event(tcp, deadline).await,
                        Ok(Err(e)) => { failed = Some(e); break 0 }
                        _ => break 0,
                    }
                };
                peeked.truncate(n);
                buf = if n == 0 { buf } else { peeked };
                n > before
            }
            other => {
                let left = deadline.saturating_duration_since(Instant::now());
                crate::stream::read_more_within(other, &mut buf, size, left).await > 0
            }
        };
        let read = if matches!(*client, crate::stream::Stream::Tcp(_)) { Vec::new() } else { buf.clone() };
        if let Some(found) = crate::tls::preread(&buf) { return Preread::Read(read, found) }
        if buf.len() >= size { return Preread::Full }
        if !more { return Preread::Ended(failed) }
    }
}

async fn session_with(on: &Named, config: Option<&crate::conf::Config>, server: &mut Arc<Server>, mut client: crate::stream::Stream, addr: SocketAddr, session: &mut Session<'_>) -> (Option<crate::stream::Stream>, End) {
    if server.proxy_protocol_listen.contains(&addr) {
        let crate::stream::Stream::Tcp(tcp) = &mut client else { return (Some(client), End::Done) };
        session.doing.set(" while reading PROXY protocol");
        let proxied = match tokio::time::timeout(server.proxy_protocol_timeout, crate::proxy_protocol::read(tcp)).await {
            Ok(Ok(proxied)) => proxied,
            Ok(Err(line)) if !line.is_empty() => {
                session.error(&server.error_log, ERROR, &format!("broken header: \"{line}\" while reading PROXY protocol"), true);
                session.status.set(400);
                return (Some(client), End::Done)
            }
            _ => return (Some(client), End::Done),
        };
        session.proxied = Some(proxied);
        session.doing.set(" while initializing session");
    }
    if let Some(proxied) = &session.proxied {
        let trusted = server.real_ip_from.iter().any(|n| n.matches(crate::geo::mapped(session.peer.ip())));
        if let Some(src) = proxied.src.filter(|a| trusted && !crate::geo::stand_in(a.ip())) { session.remote = src }
    }
    for (name, value) in &server.sets {
        let value = session.eval(value, &crate::vars::Now::default());
        session.sets.borrow_mut().push((name.clone(), value));
    }
    let held = match crate::limit::hold_with(&server.conn_limits, |key| session.eval(key, &crate::vars::Now::default())) {
        None => None,
        Some(Ok(held)) => { session.conn_status.set(Some("PASSED")); Some(held) }
        Some(Err(zone)) => {
            let dry = if server.conn_dry_run { ", dry run," } else { "" };
            session.error(&server.error_log, server.conn_log_level, &format!("limiting connections{dry} by zone \"{zone}\""), true);
            if !server.conn_dry_run { session.conn_status.set(Some("REJECTED")); session.status.set(503); return (Some(client), End::Done) }
            session.conn_status.set(Some("REJECTED_DRY_RUN"));
            None
        }
    };
    if denied(&server.access, session.remote) {
        session.error(&server.error_log, ERROR, "access forbidden by rule", true);
        session.status.set(403);
        return (Some(client), End::Done)
    }
    let ssl = server.ssl_listen.contains(&addr);
    if ssl && !matches!(client, crate::stream::Stream::Tcp(_)) && unverified(session, server) { return (Some(client), End::Done) }
    let mut client = match client {
        crate::stream::Stream::Tcp(tcp) if ssl => {
            session.doing.set(" while SSL handshaking");
            let logs = Cell::new(&server.error_log);
            let failed = |text: &str| session.error(logs.get(), INFO, &format!("{text} while SSL handshaking"), true);
            let choose = |name: Option<&str>| {
                let found = match name.and_then(twinx_engine::request::valid_host).map_or(Ok(None), |n| on.named(&n, &session.steps)) {
                    Ok(found) => found,
                    Err(failed) => { session.error(&server.error_log, ALERT, &format!("{} while SSL handshaking", failed.0), true); return None }
                };
                let (chosen, captures) = found.unwrap_or((on.default(), Vec::new()));
                logs.set(&chosen.error_log);
                *session.server_name.borrow_mut() = chosen.server_name.clone();
                if chosen.reject_handshake { return Some(None) }
                *session.ssl_server_name.borrow_mut() = name.map(str::to_string);
                let owner = if chosen.tls.is_some() { chosen } else { on.default() };
                let tls = owner.tls.as_ref()?;
                let config = match &owner.cert_vars {
                    Some((files, prefix)) => {
                        let now = crate::vars::Now::default();
                        let value = |p: &[Piece]| crate::vars::text(&session.eval(p, &now));
                        match tls.with_files(&files.iter().map(|(c, k)| (crate::tls::certificate_path(prefix, &value(c)), crate::tls::key_path(prefix, &value(k)))).collect::<Vec<_>>())? {
                            Ok(config) => config,
                            Err(crate::tls::Unloaded::File(e)) => { session.error(&server.error_log, ERROR, &format!("{e} while SSL handshaking"), true); return None }
                            Err(crate::tls::Unloaded::OtherKey(e)) => {
                                session.error(logs.get(), ERROR, &format!("{e} while SSL handshaking"), true);
                                failed(crate::tls::CERT_CB_ERROR);
                                return None
                            }
                        }
                    }
                    None => tls.config.clone(),
                };
                Some(Some((config, (chosen.clone(), captures))))
            };
            match crate::tls::accept_choosing(tcp, server.ssl_handshake_timeout, failed, choose).await {
                Some((stream, (chosen, captures), id)) => {
                    *session.ssl_session_id.borrow_mut() = Some(id);
                    if !captures.is_empty() { *session.captures.borrow_mut() = captures }
                    if let crate::stream::Stream::Server(s, _) = &stream {
                        session.ssl_reused.set(s.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed));
                        *session.ssl_protocol.borrow_mut() = s.get_ref().1.protocol_version().map(|v| format!("{v:?}").replace('_', "."));
                        *session.ssl_cipher.borrow_mut() = s.get_ref().1.negotiated_cipher_suite().map(|c| crate::tls_names::cipher(u16::from(c.suite())));
                        *session.ssl_alpn.borrow_mut() = Some(String::from_utf8_lossy(s.get_ref().1.alpn_protocol().unwrap_or_default()).into_owned());
                    }
                    let owner = if chosen.tls.is_some() { &chosen } else { on.default() };
                    if let Some(tls) = owner.tls.as_ref() {
                        let verify = crate::tls::client_verify(&stream, tls, owner.resolver.as_ref().map(|r| (r, owner.resolver_timeout)), (&chosen.error_log, session.number)).await;
                        let cert = match &stream { crate::stream::Stream::Server(s, _) => s.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| c.clone().into_owned()), _ => None };
                        let ssl = crate::tls::Session { verify, subject: cert.as_deref().and_then(crate::tls::subject), cert, ..crate::tls::Session::default() };
                        *session.ssl_client.borrow_mut() = Some(ssl);
                        if unverified(session, owner) { return (Some(stream), End::Done) }
                    }
                    let ktls = owner.tls.as_ref().is_some_and(|t| t.ktls);
                    let Some(stream) = crate::tls::to_kernel(stream, ktls) else { session.status.set(500); return (None, End::Done) };
                    *server = chosen;
                    stream
                }
                None => { session.status.set(500); return (None, End::Done) }
            }
        }
        client => client,
    };
    let mut read = Vec::new();
    if server.preread {
        session.doing.set(" while prereading client data");
        let (got, hello) = match preread(&mut client, server.preread_buffer, server.preread_timeout).await {
            Preread::Read(got, hello) => (got, hello),
            Preread::Full => {
                session.error(&server.error_log, ERROR, "preread buffer full", true);
                session.status.set(400);
                return (Some(client), End::Done)
            }
            Preread::Ended(failed) => {
                if let Some(e) = failed { session.error(&server.error_log, INFO, &format!("recv() failed {} while prereading client data", crate::http::os_error(&e)), true) }
                return (Some(client), End::Done)
            }
        };
        read = got;
        let name = hello.as_ref().and_then(|h| h.server_name.clone()).filter(|n| !n.is_empty());
        *session.preread.borrow_mut() = hello;
        let found = match name.map_or(Ok(None), |n| on.named(&n, &session.steps)) {
            Ok(found) => found,
            Err(failed) => {
                session.error(&server.error_log, ALERT, &failed.0, true);
                session.status.set(500);
                return (Some(client), End::Done)
            }
        };
        if let Some((chosen, captures)) = found {
            *server = chosen.clone();
            if !captures.is_empty() { *session.captures.borrow_mut() = captures }
        }
    }
    let server = &**server;
    session.doing.set("");
    *session.server_name.borrow_mut() = server.server_name.clone();
    if let Some(to) = &server.pass_to {
        session.doing.set(" while passing connection to port");
        session.status.set(500);
        if !read.is_empty() {
            session.error(&server.error_log, ERROR, "cannot pass connection with preread data while passing connection to port", true);
            return (Some(client), End::Done)
        }
        let value = String::from_utf8_lossy(&session.eval(to, &crate::vars::Now::default())).into_owned();
        let (target, _held) = match pass_addr(&value) {
            Ok(target) => target,
            Err(e) => {
                session.error(&server.error_log, ERROR, &format!("{e} while passing connection to port"), true);
                return (Some(client), End::Done)
            }
        };
        if session.passes >= MAX_PASSES {
            session.error(&server.error_log, ERROR, "stream pass cycle while passing connection to port", true);
            return (Some(client), End::Done)
        }
        session.status.set(200);
        let Some((listen, module)) = config.and_then(|c| listener(c, target)) else {
            let name = if crate::unix::is(&target) { value } else { target.to_string() };
            session.error(&server.error_log, ERROR, &format!("port not found for \"{name}\" while passing connection to port"), true);
            return (Some(client), End::Done)
        };
        return (Some(client), End::Pass((if module == Module::Http { listen } else { target }, module), held))
    }
    if let Some(ret) = &server.ret {
        session.doing.set(" while returning text");
        let text = session.eval(ret, &crate::vars::Now::default());
        if !write_text(&mut client, &text, &session.traffic.sent).await {
            session.error(&server.error_log, INFO, "connection timed out (110: Connection timed out) while returning text", true);
        }
        return (Some(client), End::Done)
    }
    if server.pass.is_none() && server.group.is_none() && server.pass_var.is_none() {
        session.status.set(500);
        return (Some(client), End::Done)
    }
    if let Some(tcp) = client.tcp().filter(|_| server.nodelay) { let _ = tcp.set_nodelay(true); }
    let rate = |pieces: &[Piece]| crate::conf::size(&String::from_utf8_lossy(&session.eval(pieces, &crate::vars::Now::default()))).unwrap_or(0);
    let rates = (rate(&server.upload_rate), rate(&server.download_rate));
    let Some((mut up, started)) = connect(server, session).await else { if session.status.get() == 200 { session.status.set(502) } return (Some(client), End::Done) };
    let head = (server.proxy_protocol && !matches!(up, Up::Tls(_))).then(|| crate::proxy_protocol::header(session.remote, session.local));
    let first = [head.unwrap_or_default(), read].concat();
    let traffic = &session.traffic;
    let piped = match &mut up {
        Up::Tcp(s) => {
            if !first.is_empty() && s.write_all(&first).await.is_err() { return (Some(client), End::Up(up)) }
            until_halted(pipe_by((plain, |s| Some(s)), &mut client, s, server.timeout, rates, traffic, (server.half_close, server.buffer))).await
        }
        Up::Unix(s) => {
            if !first.is_empty() && s.write_all(&first).await.is_err() { return (Some(client), End::Up(up)) }
            until_halted(pipe(&mut client, s, server.timeout, rates, traffic, (server.half_close, server.buffer))).await
        }
        Up::Tls(s) => {
            if !first.is_empty() && (s.write_all(&first).await.is_err() || s.flush().await.is_err()) { return (Some(client), End::Up(up)) }
            until_halted(pipe(&mut client, &mut **s, server.timeout, rates, traffic, (server.half_close, server.buffer))).await
        }
        Up::Udp(..) => return (Some(client), End::Up(up)),
    };
    let t = traffic;
    let ended = |upstream| format!("{} disconnected, bytes from/to client:{}/{}, bytes from/to upstream:{}/{}", if upstream { "upstream" } else { "client" }, t.received.get(), t.sent.get(), t.upstream_received.get(), t.upstream_sent.get());
    match piped {
        Some(piped) => session.error(&server.error_log, INFO, &ended(matches!(piped, Piped::Ended(true) | Piped::Broken(true))), false),
        None => session.error(&server.error_log, INFO, "shutdown timeout", true),
    }
    let mut u = session.upstream.borrow_mut();
    u.first_byte = traffic.first_byte.get().map(|t| t - started);
    u.session = Some(started.elapsed());
    (Some(client), End::Up(up))
}

async fn write_text(client: &mut crate::stream::Stream, text: &[u8], sent: &Cell<u64>) -> bool {
    let plain = matches!(client, crate::stream::Stream::Tcp(_));
    let mut writing = std::pin::pin!(async {
        let mut left = text;
        while !left.is_empty() {
            let Some(n) = crate::stream::write_once(client, &[std::io::IoSlice::new(left)], None).await else { return };
            left = &left[n..];
            if plain { sent.set((text.len() - left.len()) as u64) }
        }
        if client.flush().await.is_ok() { sent.set(text.len() as u64) }
    });
    let mut timer = std::pin::pin!(tokio::time::sleep(RETURN_TIMEOUT));
    std::future::poll_fn(|cx| {
        if timer.as_mut().poll(cx).is_ready() { return std::task::Poll::Ready(false) }
        if writing.as_mut().poll(cx).is_ready() { return std::task::Poll::Ready(true) }
        timer.as_mut().reset(tokio::time::Instant::now() + RETURN_TIMEOUT);
        timer.as_mut().poll(cx).map(|()| false)
    }).await
}

pub async fn until_halted(piping: impl Future<Output = Piped>) -> Option<Piped> {
    tokio::select! { biased; ended = piping => Some(ended), () = crate::http::halted() => None }
}

pub fn resolving(config: &crate::conf::Config, log: bool) -> Vec<tokio::task::JoinHandle<()>> {
    let mut groups: Vec<&Arc<Group>> = Vec::new();
    for g in config.stream.iter().flat_map(|s| s.group.iter().chain(s.groups.iter())).filter(|g| !g.resolving.is_empty()) {
        if !groups.iter().any(|known| Arc::ptr_eq(known, g)) { groups.push(g) }
    }
    groups.into_iter().flat_map(|g| g.keep_resolved(log)).collect()
}

async fn resolve(server: &Server, session: &Session<'_>, value: &str) -> Option<Vec<SocketAddr>> {
    let port = value.rsplit_once(':').filter(|(h, _)| !h.ends_with(']') || h.starts_with('[')).and_then(|(h, p)| p.parse::<u16>().ok().filter(|p| *p > 0).map(|p| (h, p)));
    let Some((host, port)) = port else {
        session.error(&server.error_log, ERROR, &format!("no port in upstream \"{value}\""), true);
        session.status.set(500);
        return None
    };
    let Some(resolver) = &server.resolver else {
        session.error(&server.error_log, ERROR, &format!("no resolver defined to resolve {host}"), true);
        session.status.set(500);
        return None
    };
    match resolver.resolve(host, server.resolver_timeout).await {
        Some(addrs) => Some(addrs.into_iter().map(|a| SocketAddr::new(a, port)).collect()),
        None => { session.error(&server.error_log, ERROR, &format!("{host} could not be resolved (3: Host not found)"), true); None }
    }
}

fn ssl_name(name: &str) -> &str {
    let bracket = if name.starts_with('[') { name.find(']').unwrap_or(0) } else { 0 };
    let host = name[bracket..].find(':').map_or(name, |i| &name[..bracket + i]);
    host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host)
}

const INFO: usize = 1;
const ERROR: usize = 4;
const ALERT: usize = 6;
const EMERG: usize = 7;

fn tcp_up(s: TcpStream, server: &Server) -> Up {
    let _ = s.set_nodelay(true);
    if server.socket_keepalive { let _ = socket2::SockRef::from(&s).set_keepalive(true); }
    Up::Tcp(s)
}

enum Unsecured {
    Next,
    End,
}

async fn secure(server: &Server, session: &Session<'_>, up: Up) -> Result<Up, Unsecured> {
    let (mut s, (base, passwords)) = match (up, server.proxy_ssl.as_ref().and_then(|s| s.get())) {
        (Up::Tcp(s), Some((base, passwords))) => (s, (base, passwords)),
        (up, _) => return Ok(up),
    };
    if server.proxy_protocol && s.write_all(&crate::proxy_protocol::header(session.remote, session.local)).await.is_err() { return Err(Unsecured::End) }
    let now = crate::vars::Now::default();
    let names = server.proxy_ssl_vars.as_ref().map(|(c, k, prefix)| (crate::vars::text(&session.eval(c, &now)), crate::vars::text(&session.eval(k, &now)), prefix));
    let tls = match names.filter(|(c, ..)| !c.is_empty()) {
        Some((c, k, prefix)) => match crate::tls::client_cert(base, (&crate::tls::certificate_path(prefix, &c), &crate::tls::key_path(prefix, &k), passwords.as_deref()), server.proxy_ssl_cache.as_deref()) {
            Ok(tls) => tls,
            Err(e) => { session.error(&server.error_log, ERROR, &e, true); session.status.set(500); return Err(Unsecured::End) }
        },
        None => base.clone(),
    };
    let tls = match session.resumed.borrow().as_ref().filter(|_| server.proxy_ssl_reuse) {
        Some((group, i)) => group.resuming(*i, &tls),
        None => tls,
    };
    let ip = session.upstream.borrow().addr.map_or([127, 0, 0, 1].into(), |a| a.ip());
    let name = (server.proxy_ssl_server_name || server.proxy_ssl_verify.0).then(|| match (&server.proxy_ssl_name, &server.pass_var) {
        (Some(pieces), _) | (None, Some(pieces)) => String::from_utf8_lossy(&session.eval(pieces, &now)).into_owned(),
        (None, None) => server.pass_name.clone().unwrap_or_default(),
    });
    let name = name.as_deref().map(ssl_name).filter(|n| !n.is_empty() && n.parse::<IpAddr>().is_err());
    let e = match crate::tls::connect(s, (ip, name), server.connect_timeout, &tls).await {
        Ok(s) => return Ok(Up::Tls(Box::new(s))),
        Err(e) => e,
    };
    let text = match e.kind() {
        std::io::ErrorKind::WouldBlock => return Err(Unsecured::Next),
        std::io::ErrorKind::UnexpectedEof => "peer closed connection in SSL handshake".to_string(),
        _ if e.raw_os_error().is_some() => format!("peer closed connection in SSL handshake {}", crate::http::os_error(&e)),
        _ => {
            let text = e.to_string();
            match text.strip_prefix("unexpected error: ").filter(|t| t.starts_with("upstream SSL certificate ")) {
                Some(refused) => refused.to_string(),
                None => format!("SSL_do_handshake() failed (SSL: {text})"),
            }
        }
    };
    session.error(&server.error_log, ERROR, &format!("{text} while SSL handshaking to upstream"), true);
    Err(Unsecured::Next)
}

async fn connect(server: &Server, session: &Session<'_>) -> Option<(Up, Instant)> {
    let (group, addrs) = match &server.pass_var {
        None => (server.group.clone(), server.pass.into_iter().collect()),
        Some(pieces) => {
            let value = String::from_utf8_lossy(&session.eval(pieces, &crate::vars::Now::default())).into_owned();
            match server.groups.iter().find(|g| g.name.eq_ignore_ascii_case(&value) && !twinx_engine::addr::has_port(&value)) {
                Some(group) => (Some(group.clone()), Vec::new()),
                None => match crate::unix::Held::read(&value) {
                    Some(Ok(held)) => {
                        let addr = held.addr();
                        *session.path.borrow_mut() = Some(held);
                        (None, vec![addr])
                    }
                    Some(Err(e)) => {
                        session.error(&server.error_log, ERROR, &format!("{e} in upstream \"{value}\""), true);
                        session.status.set(500);
                        return None
                    }
                    None => match value.parse() {
                        Ok(addr) => (None, vec![addr]),
                        Err(_) => (None, resolve(server, session, &value).await?),
                    },
                },
            }
        }
    };
    session.doing.set(" while connecting to upstream");
    let group = group.map(|g| g.now());
    if let Some(e) = group.as_ref().and_then(|g| g.missing_points()) {
        session.error(&server.error_log, EMERG, &e, true);
        session.status.set(500);
        return None
    }
    let mut hashing = group.as_ref().and_then(|g| Some(g.hashing(session.eval(g.key()?, &crate::vars::Now::default()))));
    let mut tried = Vec::new();
    let first = Instant::now();
    let mut begun = first;
    loop {
        if !tried.is_empty() && (!server.next_upstream || tried.len() == server.next_upstream_tries || (!server.next_upstream_timeout.is_zero() && first.elapsed() >= server.next_upstream_timeout)) { return None }
        let addr = match &group {
            Some(group) => match group.choose(&tried, hashing.as_mut()) {
                Some(held) => { let i = held.1; tried.push(i); *session.picked.borrow_mut() = Some((group.clone(), i)); *session.resumed.borrow_mut() = Some((group.clone(), i)); *session.held.borrow_mut() = Some(held); group.peers[i].addr }
                None => {
                    if tried.is_empty() {
                        *session.upstream_name.borrow_mut() = Some(group.name.clone());
                        session.error(&server.error_log, ERROR, "no live upstreams while connecting to upstream", true);
                    }
                    return None
                }
            },
            None => { let addr = *addrs.get(tried.len())?; tried.push(0); addr }
        };
        {
            let mut up = session.upstream.borrow_mut();
            if up.addr.is_some() {
                let mut prior = std::mem::take(&mut *up);
                prior.session.get_or_insert(begun.elapsed());
                session.tries.borrow_mut().push(prior);
            }
            up.addr = Some(addr);
        }
        *session.upstream_name.borrow_mut() = Some(crate::unix::show(&addr));
        let started = Instant::now();
        begun = started;
        let bind = server.bind.as_ref().map(|(pieces, transparent)| (String::from_utf8_lossy(&session.eval(pieces, &crate::vars::Now::default())).into_owned(), *transparent)).filter(|(a, _)| !a.is_empty());
        if session.udp {
            let socket = match bind {
                None => None,
                Some((a, transparent)) => match crate::conf::local_addr(&a).filter(|_| crate::unix::path(&addr).is_none()).and_then(|local| crate::http::bound_as(socket2::Type::DGRAM, &addr, (local, transparent))) {
                    Some(socket) => Some(socket),
                    None => { session.error(&server.error_log, ERROR, &format!("bind({a}) failed while connecting to upstream"), true); return None }
                },
            };
            let seat = match crate::http::seat() {
                Ok(seat) => seat,
                Err(n) => {
                    session.error(&server.error_log, ALERT, &format!("{n} worker_connections are not enough while connecting to upstream"), true);
                    session.status.set(500);
                    session.free(false);
                    return None
                }
            };
            match udp_to(addr, socket) {
                Ok(s) => {
                    session.upstream.borrow_mut().connect = Some(started.elapsed());
                    session.info(&server.error_log, || {
                        let local = if crate::unix::is(&addr) { "unix:".into() } else { s.local_addr().map(|a| a.to_string()).unwrap_or_default() };
                        format!("udp proxy {local} connected to {}", crate::unix::show(&addr))
                    }, true);
                    return Some((Up::Udp(s, seat), started))
                }
                Err(e) => { session.unconnected(server, &addr, &e); session.free(true); continue }
            }
        }
        let socket = match bind.filter(|_| crate::unix::path(&addr).is_none()) {
            None => None,
            Some((a, transparent)) => match crate::conf::local_addr(&a).and_then(|local| crate::http::bound(&addr, (local, transparent))) {
                Some(socket) => Some(socket),
                None => { session.error(&server.error_log, ERROR, &format!("bind({a}) failed while connecting to upstream"), true); return None }
            },
        };
        let tcp = async {
            match socket {
                Some(socket) => { socket.set_nonblocking(true)?; tokio::net::TcpSocket::from_std_stream(socket.into()).connect(addr).await }
                None => TcpStream::connect(addr).await,
            }
        };
        let up = match crate::unix::path(&addr) {
            Some(path) if server.proxy_ssl.is_some() => tokio::time::timeout(server.connect_timeout, crate::http::unix(&path)).await.map(|r| r.map(Up::Tcp)),
            Some(path) => tokio::time::timeout(server.connect_timeout, tokio::net::UnixStream::connect(path)).await.map(|r| r.map(Up::Unix)),
            None => tokio::time::timeout(server.connect_timeout, tcp).await.map(|r| r.map(|s| tcp_up(s, server))),
        };
        match up {
            Ok(Ok(up)) => {
                let up = match secure(server, session, up).await {
                    Ok(up) => up,
                    Err(Unsecured::Next) => { session.free(true); continue }
                    Err(Unsecured::End) => { session.free(false); return None }
                };
                session.free(false);
                session.doing.set(" while proxying connection");
                session.upstream.borrow_mut().connect = Some(started.elapsed());
                session.info(&server.error_log, || {
                    let tcp = match &up { Up::Tcp(s) => Some(s), Up::Tls(s) => s.tcp(), Up::Unix(_) | Up::Udp(..) => None };
                    let local = tcp.map_or_else(|| "unix:".into(), |s| s.local_addr().map(|a| a.to_string()).unwrap_or_default());
                    format!("proxy {local} connected to {}", crate::unix::show(&addr))
                }, true);
                return Some((up, started))
            }
            Ok(Err(e)) => { session.unconnected(server, &addr, &e); session.free(true) }
            Err(_) => { session.error(&server.error_log, ERROR, "upstream timed out (110: Connection timed out) while connecting to upstream", true); session.free(true) }
        }
    }
}

fn udp_to(addr: SocketAddr, bound: Option<socket2::Socket>) -> std::io::Result<tokio::net::UdpSocket> {
    let to = crate::unix::path(&addr).map_or_else(|| Ok(addr.into()), socket2::SockAddr::unix)?;
    let socket = bound.map_or_else(|| socket2::Socket::new(to.domain(), socket2::Type::DGRAM, None), Ok)?;
    socket.set_nonblocking(true)?;
    socket.connect(&to)?;
    tokio::net::UdpSocket::from_std(socket.into())
}

async fn shut_down() {
    let mut notified = std::pin::pin!(crate::http::SHUTDOWN.notified());
    notified.as_mut().enable();
    if !crate::http::shutting() { notified.await }
}

pub struct Datagrams {
    pub socket: std::rc::Rc<tokio::net::UdpSocket>,
    pub first: Vec<u8>,
    pub inbox: std::rc::Rc<crate::stream_udp::Inbox>,
    pub detach: Option<Box<dyn FnOnce()>>,
    pub source: Option<std::net::IpAddr>,
}

impl Datagrams {
    async fn send(&self, data: &[u8], peer: SocketAddr) -> std::io::Result<usize> {
        crate::stream_udp::send(&self.socket, data, peer, self.source).await
    }

    async fn pass(&self, up: &tokio::net::UdpSocket, data: &[u8], (buffer, timeout): (usize, Duration)) -> bool {
        match socket2::SockRef::from(up).send(data) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                self.inbox.hold(Some(buffer.saturating_sub(data.len())));
                let sent = matches!(tokio::time::timeout(timeout, up.send(data)).await, Ok(Ok(_)));
                self.inbox.hold(None);
                sent
            }
            sent => sent.is_ok(),
        }
    }

    fn detach(&mut self) {
        if let Some(detach) = self.detach.take() { detach() }
    }
}

impl Drop for Datagrams {
    fn drop(&mut self) { self.detach() }
}

thread_local! {
    static DATAGRAM: RefCell<Box<[u8]>> = RefCell::new(vec![0; 65536].into());
}

#[derive(Debug, PartialEq)]
enum Sent {
    Whole,
    Failed,
    Waiting(Vec<u8>),
}

async fn pass_back(up: &tokio::net::UdpSocket, client: &tokio::net::UdpSocket, (peer, source): (SocketAddr, Option<std::net::IpAddr>)) -> std::io::Result<(usize, Sent)> {
    let readable = tokio::io::Interest::READABLE | tokio::io::Interest::ERROR;
    let got = up.async_io(readable, || DATAGRAM.with_borrow_mut(|buf| {
        let n = std::io::Read::read(&mut &*socket2::SockRef::from(up), buf)?;
        let sent = match crate::stream_udp::try_send(client, &buf[..n], peer, source) {
            Ok(_) => Sent::Whole,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Sent::Waiting(buf[..n].to_vec()),
            Err(_) => Sent::Failed,
        };
        Ok((n, sent))
    })).await;
    if got.is_err() { let _ = up.try_io(readable, || Err::<(), _>(std::io::ErrorKind::WouldBlock.into())); }
    got
}

pub fn refused_udp(config: &crate::conf::Config, addr: &SocketAddr, n: usize) {
    let Some(server) = config.stream.by_address().udp.get(addr) else { return };
    let line = crate::http::not_enough(n);
    server.error_log.iter().filter(|l| l.1 <= ALERT).for_each(|l| drop(l.0.write_all(line.as_bytes())));
}

pub async fn serve_udp(config: Arc<crate::conf::Config>, datagrams: Datagrams, (addr, peer, local): (SocketAddr, SocketAddr, SocketAddr)) {
    let Some(server) = config.stream.by_address().udp.get(&addr) else { return };
    let session = Session::new(&server.maps, (addr, peer, local), true, Carried::new());
    *session.owner.borrow_mut() = Some(Arc::clone(server));
    *session.server_name.borrow_mut() = server.server_name.clone();
    let _busy = crate::http::Busy::new();
    session.info(&server.error_log, || format!("udp client {} connected to {}", crate::unix::show(&peer), crate::unix::show(&addr)), false);
    udp_session(server, &session, datagrams).await;
    session.log(server);
}

async fn udp_session(server: &Server, session: &Session<'_>, mut d: Datagrams) {
    let now = crate::vars::Now::default();
    let t = &session.traffic;
    t.received.set(d.first.len() as u64);
    d.inbox.hold(Some(server.buffer));
    for (name, value) in &server.sets {
        let value = session.eval(value, &now);
        session.sets.borrow_mut().push((name.clone(), value));
    }
    let _held = match crate::limit::hold_with(&server.conn_limits, |key| session.eval(key, &now)) {
        None => None,
        Some(Ok(held)) => { session.conn_status.set(Some("PASSED")); Some(held) }
        Some(Err(zone)) => {
            let dry = if server.conn_dry_run { ", dry run," } else { "" };
            session.error(&server.error_log, server.conn_log_level, &format!("limiting connections{dry} by zone \"{zone}\""), true);
            if !server.conn_dry_run { session.conn_status.set(Some("REJECTED")); session.status.set(503); return }
            session.conn_status.set(Some("REJECTED_DRY_RUN"));
            None
        }
    };
    if denied(&server.access, session.remote) {
        session.error(&server.error_log, ERROR, "access forbidden by rule", true);
        session.status.set(403);
        return
    }
    if let Some(ret) = &server.ret {
        session.doing.set(" while returning text");
        let text = session.eval(ret, &now);
        if d.send(&text, session.peer).await.is_ok() { t.sent.set(text.len() as u64) }
        return
    }
    if server.pass_to.is_some() {
        session.doing.set(" while passing connection to port");
        session.status.set(500);
        session.error(&server.error_log, ERROR, "cannot pass udp connection while passing connection to port", true);
        return
    }
    if server.pass.is_none() && server.group.is_none() && server.pass_var.is_none() {
        session.status.set(500);
        return
    }
    let Some((Up::Udp(up, _seat), started)) = connect(server, session).await else {
        t.received.set(t.received.get() + d.inbox.bytes() as u64);
        if session.status.get() == 200 { session.status.set(502) }
        return
    };
    let (mut requests, mut responses) = (1usize, 0usize);
    let mut failed = false;
    d.inbox.hold(None);
    let mut first = if server.proxy_protocol { crate::proxy_protocol::header(session.remote, session.local) } else { Vec::new() };
    let buffer = server.buffer + first.len();
    first.extend_from_slice(&d.first);
    if d.pass(&up, &first, (buffer, server.timeout)).await { t.upstream_sent.set(first.len() as u64) }
    let (client, to) = (d.socket.clone(), (session.peer, d.source));
    let rate = |pieces: &[Piece]| crate::conf::size(&String::from_utf8_lossy(&session.eval(pieces, &now))).unwrap_or(0);
    let mut download = Pace::new(rate(&server.download_rate));
    d.inbox.limit(rate(&server.upload_rate));
    let mut waiting: Option<Vec<u8>> = None;
    let mut idle = tokio::time::Instant::now();
    let counts = |requests: usize, responses: usize| format!("packets from/to client:{requests}/{responses}, bytes from/to client:{}/{}, bytes from/to upstream:{}/{}", t.received.get(), t.sent.get(), t.upstream_received.get(), t.upstream_sent.get());
    loop {
        while let Some(data) = d.inbox.take() {
            requests += 1;
            t.received.set(t.received.get() + data.len() as u64);
            if d.pass(&up, &data, (server.buffer, server.timeout)).await { t.upstream_sent.set(t.upstream_sent.get() + data.len() as u64) }
        }
        if server.requests > 0 && requests >= server.requests { d.detach() }
        let answered = |responses: usize| server.responses.is_none_or(|n| responses >= n.saturating_mul(requests));
        if (server.requests == 0 || requests >= server.requests) && server.responses.is_some() && answered(responses) && waiting.is_none() {
            session.info(&server.error_log, || format!("udp done, {}", counts(requests, responses)), false);
            break
        }
        tokio::select! {
            () = d.inbox.more() => {}
            sent = async { d.send(waiting.as_deref().unwrap_or_default(), session.peer).await }, if waiting.is_some() => {
                let n = waiting.take().map_or(0, |data| data.len());
                if sent.is_ok() { t.sent.set(t.sent.get() + n as u64) }
            }
            got = async { download.allow(1).await; pass_back(&up, &client, to).await }, if waiting.is_none() => {
                responses += 1;
                match got {
                    Ok((n, sent)) => {
                        download.read(n);
                        if t.first_byte.get().is_none() { t.first_byte.set(Some(Instant::now())) }
                        t.upstream_received.set(t.upstream_received.get() + n as u64);
                        match sent {
                            Sent::Whole => t.sent.set(t.sent.get() + n as u64),
                            Sent::Failed => {}
                            Sent::Waiting(data) => waiting = Some(data),
                        }
                    }
                    Err(e) => {
                        failed = true;
                        session.error(&server.error_log, ERROR, &format!("recv() failed {} while proxying and reading from upstream", crate::http::os_error(&e)), true);
                    }
                }
            },
            () = shut_down() => {
                session.error(&server.error_log, INFO, "disconnected on shutdown", false);
                break
            }
            () = tokio::time::sleep_until(after(idle, server.timeout)) => {
                if let Some(end) = download.ready.max(d.inbox.pause()).filter(|end| *end > idle) {
                    idle = end;
                    continue
                }
                if !d.inbox.is_empty() {
                    idle = tokio::time::Instant::now();
                    continue
                }
                if answered(responses) {
                    session.info(&server.error_log, || format!("udp timed out, {}", counts(requests, responses)), false);
                } else {
                    session.error(&server.error_log, ERROR, "upstream timed out (110: Connection timed out) while proxying connection", true);
                    session.status.set(502);
                    failed = true;
                }
                break
            }
        }
        idle = tokio::time::Instant::now();
    }
    session.free(failed);
    let mut u = session.upstream.borrow_mut();
    u.first_byte = t.first_byte.get().map(|at| at - started);
    u.session = Some(started.elapsed());
}

fn denied(access: &[(Option<crate::geo::Net>, bool)], remote: SocketAddr) -> bool {
    crate::geo::denied(access, remote.ip())
}

pub struct Pace {
    pub rate: u64,
    start: u64,
    done: u64,
    pub ready: Option<tokio::time::Instant>,
}

fn wall_seconds() -> u64 {
    crate::clock::seconds() as u64
}

impl Pace {
    pub fn new(rate: u64) -> Pace {
        Pace { rate, start: wall_seconds(), done: 0, ready: None }
    }

    async fn allow(&mut self, want: usize) -> usize {
        if self.rate == 0 { return want }
        loop {
            if let Some(at) = self.ready {
                tokio::time::sleep_until(at).await;
            }
            if let Some(n) = self.left() { return want.min(n) }
        }
    }

    pub fn left(&mut self) -> Option<usize> {
        if self.rate == 0 { return Some(usize::MAX) }
        if self.ready.is_some_and(|at| tokio::time::Instant::now() < at) { return None }
        let limit = i128::from(self.rate) * i128::from(wall_seconds() - self.start + 1) - i128::from(self.done);
        if limit > 0 { return Some(usize::try_from(limit).unwrap_or(usize::MAX)) }
        let wait = u64::try_from(-limit * 1000 / i128::from(self.rate) + 1).unwrap_or(u64::MAX);
        self.ready = Some(tokio::time::Instant::now() + Duration::from_millis(wait));
        None
    }

    pub fn read(&mut self, n: usize) {
        self.done += n as u64;
        if self.rate == 0 { return }
        let wait = n as u64 * 1000 / self.rate;
        if wait > 0 { self.ready = Some(tokio::time::Instant::now() + Duration::from_millis(wait)) }
    }
}

enum Reading {
    Open,
    Eof,
    Failed,
    Done,
}

struct Conduit {
    out: OwnedFd,
    into: OwnedFd,
    held: usize,
}

impl Conduit {
    fn new() -> Option<Conduit> {
        let (out, into) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).ok()?;
        let _ = rustix::pipe::fcntl_setpipe_size(&into, PIPE_SIZE);
        Conduit::of(out, into)
    }

    fn of(out: OwnedFd, into: OwnedFd) -> Option<Conduit> {
        rustix::pipe::fcntl_getpipe_size(&into).is_ok_and(|size| size >= PIPE_LEAST).then_some(Conduit { out, into, held: 0 })
    }

    fn fill(&mut self, from: &TcpStream) -> Result<usize, Errno> {
        let n = rustix::pipe::splice(from, None, &self.into, None, PIPE_SIZE, SpliceFlags::MOVE | SpliceFlags::NONBLOCK)?;
        self.held += n;
        #[cfg(test)]
        tests::SPLICED.set(tests::SPLICED.get() + n as u64);
        Ok(n)
    }

    fn drain(&mut self, to: &TcpStream) -> std::io::Result<usize> {
        let n = to.try_io(Interest::WRITABLE, || Ok(rustix::pipe::splice(&self.out, None, to, None, self.held, SpliceFlags::MOVE | SpliceFlags::NONBLOCK)?))?;
        self.held -= n;
        Ok(n)
    }
}

enum Road {
    Copy,
    Undecided,
    Splice(Conduit),
}

fn again(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted)
}

struct Way {
    buffer: Vec<u8>,
    size: usize,
    pos: usize,
    flush: bool,
    end: Reading,
    pace: Pace,
    road: Road,
    turn: usize,
}

impl Way {
    fn new(rate: u64, size: usize) -> Way {
        Way { buffer: Vec::new(), size, pos: 0, flush: false, end: Reading::Open, pace: Pace::new(rate), road: Road::Copy, turn: 0 }
    }

    fn switch(&mut self, from: Option<&TcpStream>, to: Option<&TcpStream>) {
        if !matches!(self.road, Road::Undecided) || self.pace.done < THRESHOLD || self.flush || !matches!(self.end, Reading::Open) { return }
        let tcp = [from, to].into_iter().all(|s| s.is_some_and(|s| s.local_addr().is_ok()));
        self.road = tcp.then(Conduit::new).flatten().map_or(Road::Copy, Road::Splice);
        if matches!(self.road, Road::Splice(_)) { crate::stream::recycle(std::mem::take(&mut self.buffer)); }
    }

    fn poll_in<F: AsyncRead + Unpin>(&mut self, cx: &mut Context<'_>, from: &mut F, plain: Plain<F>) -> Option<usize> {
        let (Road::Splice(conduit), Some(tcp)) = (&mut self.road, plain(from)) else { return self.poll_read(cx, from) };
        if !matches!(self.end, Reading::Open) || self.flush { return None }
        let Poll::Ready(ready) = tcp.poll_read_ready(cx) else { return None };
        match ready.map_or(Err(Errno::AGAIN), |()| conduit.fill(tcp)) {
            Ok(0) | Err(Errno::AGAIN | Errno::INTR) => return self.poll_read(cx, from),
            Err(Errno::INVAL | Errno::NOSYS | Errno::PERM) => {
                self.road = Road::Copy;
                return self.poll_read(cx, from);
            }
            Ok(n) => {
                self.pace.read(n);
                self.turn += n;
                self.flush = true;
                Some(n)
            }
            Err(_) => {
                (self.end, self.flush) = (Reading::Failed, true);
                Some(0)
            }
        }
    }

    fn poll_out<T: AsyncWrite + Unpin>(&mut self, cx: &mut Context<'_>, to: &mut T, plain: Plain<T>, sent: &Cell<u64>) -> std::io::Result<bool> {
        let mut moved = false;
        if let (Road::Splice(conduit), Some(tcp)) = (&mut self.road, plain(to)) {
            while conduit.held > 0 {
                let Poll::Ready(ready) = tcp.poll_write_ready(cx) else { return Ok(moved) };
                ready?;
                match conduit.drain(tcp) {
                    Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Ok(n) => {
                        sent.set(sent.get() + n as u64);
                        moved = true;
                    }
                    Err(e) if again(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(self.poll_write(cx, to, sent)? || moved)
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, from: &mut (impl AsyncRead + Unpin)) -> Option<usize> {
        let read = self.poll_fill(cx, from);
        if self.buffer.is_empty() { crate::stream::recycle(std::mem::take(&mut self.buffer)); }
        read
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>, from: &mut (impl AsyncRead + Unpin)) -> Option<usize> {
        if !matches!(self.end, Reading::Open) || self.buffer.len() == self.size { return None }
        let room = self.pace.left()?.min(self.size - self.buffer.len());
        if self.buffer.capacity() == 0 {
            self.buffer = crate::stream::buffer();
            self.buffer.reserve_exact(self.size);
        }
        let Poll::Ready(got) = std::pin::pin!(crate::stream::lend(from, &mut self.buffer, room)).poll(cx) else { return None };
        let n = got.as_ref().map_or(0, |n| *n);
        if n > 0 {
            self.pace.read(n);
        } else {
            self.end = if got.is_ok() { Reading::Eof } else { Reading::Failed };
        }
        self.flush = true;
        Some(n)
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, to: &mut (impl AsyncWrite + Unpin), sent: &Cell<u64>) -> std::io::Result<bool> {
        let mut moved = false;
        while self.pos < self.buffer.len() {
            match Pin::new(&mut *to).poll_write(cx, &self.buffer[self.pos..]) {
                Poll::Pending => return Ok(moved),
                Poll::Ready(Ok(0)) => return Err(std::io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    self.pos += n;
                    sent.set(sent.get() + n as u64);
                    moved = true;
                }
                Poll::Ready(Err(e)) => return Err(e),
            }
        }
        if !self.flush { return Ok(moved) }
        match Pin::new(to).poll_flush(cx) {
            Poll::Pending => return Ok(moved),
            Poll::Ready(Err(e)) if matches!(self.end, Reading::Open) => return Err(e),
            Poll::Ready(_) => {}
        }
        self.buffer.clear();
        (self.pos, self.flush) = (0, false);
        Ok(true)
    }

    fn poll_end(&mut self, cx: &mut Context<'_>, to: &mut (impl AsyncWrite + Unpin), other: &Reading, half_close: bool) -> Option<bool> {
        if self.flush || matches!(self.end, Reading::Open | Reading::Done) { return None }
        let shut = half_close && matches!(self.end, Reading::Eof) && !matches!(other, Reading::Done);
        if !shut && matches!(other, Reading::Open | Reading::Done) { return Some(true) }
        if shut && Pin::new(to).poll_shutdown(cx).is_pending() { return None }
        self.end = Reading::Done;
        Some(false)
    }
}

#[derive(Debug, PartialEq)]
pub enum Piped {
    Ended(bool),
    Broken(bool),
    TimedOut,
}

fn after(from: tokio::time::Instant, timeout: Duration) -> tokio::time::Instant {
    from.checked_add(timeout).unwrap_or(from + Duration::from_secs(86400 * 365 * 30))
}

type Plain<S> = fn(&S) -> Option<&TcpStream>;

fn plain(client: &crate::stream::Stream) -> Option<&TcpStream> {
    match client { crate::stream::Stream::Tcp(s) => Some(s), _ => None }
}

pub async fn pipe(client: &mut (impl AsyncRead + AsyncWrite + Unpin), up: &mut (impl AsyncRead + AsyncWrite + Unpin), timeout: Duration, rates: (u64, u64), traffic: &Traffic, how: (bool, usize)) -> Piped {
    pipe_by((|_| None, |_| None), client, up, timeout, rates, traffic, how).await
}

async fn pipe_by<C: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>((plain_client, plain_up): (Plain<C>, Plain<U>), client: &mut C, up: &mut U, timeout: Duration, (upload, download): (u64, u64), traffic: &Traffic, (half_close, buffer): (bool, usize)) -> Piped {
    let (mut upward, mut downward) = (Way::new(upload, buffer), Way::new(download, buffer));
    if (upload, download) == (0, 0) { (upward.road, downward.road) = (Road::Undecided, Road::Undecided) }
    let add = |c: &Cell<u64>, n: usize| c.set(c.get() + n as u64);
    let mut deadline = after(tokio::time::Instant::now(), timeout);
    let mut timer = std::pin::pin!(tokio::time::sleep_until(deadline));
    loop {
        let ended = std::future::poll_fn(|cx| {
            let polled = tokio::time::Instant::now();
            let mut moved = false;
            upward.switch(plain_client(client), plain_up(up));
            if let Some(n) = upward.poll_in(cx, client, plain_client) {
                add(&traffic.received, n);
                moved = true;
            }
            match upward.poll_out(cx, up, plain_up, &traffic.upstream_sent) {
                Ok(wrote) => moved |= wrote,
                Err(_) => return Poll::Ready(Some(Piped::Broken(true))),
            }
            match upward.poll_end(cx, up, &downward.end, half_close) {
                Some(true) => return Poll::Ready(Some(Piped::Ended(false))),
                Some(false) => moved = true,
                None => {}
            }
            downward.switch(plain_up(up), plain_client(client));
            if let Some(n) = downward.poll_in(cx, up, plain_up) {
                add(&traffic.upstream_received, n);
                if n > 0 && traffic.first_byte.get().is_none() { traffic.first_byte.set(Some(Instant::now())) }
                moved = true;
            }
            match downward.poll_out(cx, client, plain_client, &traffic.sent) {
                Ok(wrote) => moved |= wrote,
                Err(_) => return Poll::Ready(Some(Piped::Broken(false))),
            }
            match downward.poll_end(cx, client, &upward.end, half_close) {
                Some(true) => return Poll::Ready(Some(Piped::Ended(true))),
                Some(false) => moved = true,
                None => {}
            }
            if moved {
                deadline = after(tokio::time::Instant::now(), timeout);
                return Poll::Ready(None);
            }
            let pauses = [upward.pace.ready, downward.pace.ready];
            deadline = pauses.into_iter().flatten().fold(deadline, |a, b| a.max(after(b, timeout)));
            let pause = pauses.into_iter().flatten().filter(|at| *at > polled).min();
            let next = pause.unwrap_or(deadline);
            if timer.deadline() != next { timer.as_mut().reset(next) }
            match timer.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(()) if pause.is_none() => Poll::Ready(Some(Piped::TimedOut)),
                Poll::Ready(()) => {
                    timer.as_mut().reset(deadline);
                    Poll::Ready(None)
                }
            }
        }).await;
        if let Some(ended) = ended { return ended }
        if upward.turn + downward.turn >= TURN {
            (upward.turn, downward.turn) = (0, 0);
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn an_upstream_connection_has_so_keepalive_with_proxy_socket_keepalive() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for on in [false, true] {
            let server = Server { socket_keepalive: on, ..Server::default() };
            let Up::Tcp(s) = tcp_up(TcpStream::connect(l.local_addr().unwrap()).await.unwrap(), &server) else { panic!() };
            assert_eq!(socket2::SockRef::from(&s).keepalive().unwrap(), on);
            assert!(s.nodelay().unwrap());
        }
    }

    #[test]
    fn a_server_is_named_exactly_then_by_the_longest_wildcard() {
        let server = |names: &[&str]| Arc::new(Server { names: names.iter().map(|n| n.to_string()).collect(), ..Server::default() });
        let servers = [server(&["default", ".example.net"]), server(&["*.example.com", "www.*"]), server(&["*.b.example.com", "a.example.com"]), server(&[".example.org", "example.net", "default"])];
        let on = Named::new((servers.to_vec(), 0));
        let found = |name: &str| on.named(name, &Steps::default()).unwrap().map(|(s, _)| servers.iter().position(|t| Arc::ptr_eq(s, t)).unwrap());
        assert_eq!([found("Default."), found("a.example.com"), found("x.b.example.com"), found("c.example.com"), found("www.x.net"), found("example.org"), found("x.example.org"), found("other")], [Some(0), Some(2), Some(2), Some(1), Some(1), Some(3), Some(3), None]);
        assert_eq!([found("example.net"), found("x.example.net"), found(".example.org"), found("*.example.com")], [Some(0), Some(0), Some(3), Some(1)]);
        assert_eq!(pass_addr("127.0.0.1:8080").unwrap().0, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(pass_addr("unix:/tmp/s").unwrap().0, crate::unix::addr(std::path::Path::new("/tmp/s")));
        assert_eq!(pass_addr("[0:0::1]:8080").unwrap().0, "[::1]:8080".parse().unwrap());
        for (value, e) in [("localhost:8080", "no addresses"), ("localhost", "no addresses"), ("255.255.255.255:80", "no addresses"), ("127.0.0.1", "no port"), ("[::1]", "no port"), ("127.0.0.1:x", "invalid port"), ("::1", "invalid port"), ("", "no host"), ("[x]:80", "invalid IPv6 address"), ("127.0.0.1:80/", "invalid host")] {
            assert_eq!(pass_addr(value).unwrap_err(), format!("{e} in pass \"{value}\""));
        }
        let long = format!("unix:/{}", "a".repeat(107));
        assert_eq!(pass_addr(&long).unwrap_err(), format!("too long path in the unix domain socket in pass \"{long}\""));
    }

    #[test]
    fn the_servers_of_an_address_are_shared_in_the_written_order_with_its_default() {
        let [a, b, c]: [SocketAddr; 3] = ["127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"].map(|a| a.parse().unwrap());
        let mut servers = Servers::from(vec![
            Arc::new(Server { listen: vec![a, a, b], udp_listen: vec![a], names: vec!["same".into()], ..Server::default() }),
            Arc::new(Server { listen: vec![a], udp_listen: vec![a], defaults: vec![a], udp_defaults: vec![b], names: vec!["same".into()], ..Server::default() }),
            Arc::new(Server { listen: vec![b], udp_listen: vec![b, a], udp_defaults: vec![a], ..Server::default() }),
        ]);
        let order = |servers: &Servers, addr| servers.on(addr).map(|on| on.servers.iter().map(|s| servers.iter().position(|t| Arc::ptr_eq(s, t)).unwrap()).collect::<Vec<_>>());
        assert_eq!([order(&servers, &a), order(&servers, &b), order(&servers, &c)], [Some(vec![0, 1]), Some(vec![0, 2]), None]);
        let on = servers.on(&a).unwrap();
        assert!(Arc::ptr_eq(on.default(), &servers[1]));
        assert!(Arc::ptr_eq(on.named("same", &Steps::default()).unwrap().unwrap().0, &servers[0]));
        assert!([a, b].iter().all(|addr| Arc::ptr_eq(&servers.by_address().udp[addr], &servers[2])));
        servers.push(Arc::new(Server { listen: vec![c], ..Server::default() }));
        assert_eq!(order(&servers, &c), Some(vec![3]));
    }

    #[test]
    fn a_proxy_pass_with_variables_names_a_group_or_an_address() {
        crate::stream::block_on(async {
            let backends = [tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()];
            let peers = backends.iter().map(|b| Peer { name: String::new(), addr: b.local_addr().unwrap(), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 }).collect();
            let groups = Arc::new(vec![Arc::new(Group::new("Twins".into(), peers))]);
            let maps = Maps::default();
            let mut session = session(&maps);
            let server = Server { pass_var: Some(vec![Piece::Text("twins".into())]), groups: groups.clone(), ..Server::default() };
            for b in [&backends[0], &backends[1]] {
                assert!(connect(&server, &session).await.is_some());
                assert_eq!(session.upstream.borrow().addr, Some(b.local_addr().unwrap()));
            }
            let server = Server { pass_var: Some(vec![Piece::Var("server_addr".into()), Piece::Text(format!(":{}", backends[1].local_addr().unwrap().port()))]), ..Server::default() };
            session.local = "127.0.0.1:1".parse().unwrap();
            assert!(connect(&server, &session).await.is_some());
            assert_eq!(session.upstream.borrow().addr, Some(backends[1].local_addr().unwrap()));
            let server = Server { pass_var: Some(vec![Piece::Text("localhost:1".into())]), ..Server::default() };
            assert!(connect(&server, &session).await.is_none());
        });
    }

    #[test]
    fn the_next_upstream_is_tried_only_when_on_and_within_the_tries_and_the_timeout() {
        crate::stream::block_on(async {
            let closed = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = |addr, backup| Peer { name: String::new(), addr, weight: 1, down: false, backup, max_fails: 0, fail_timeout: Duration::from_secs(10), max_conns: 0 };
            let group = Arc::new(Group::new("u".into(), vec![peer(closed(), false), peer(closed(), false), peer(live.local_addr().unwrap(), true)]));
            let maps = Maps::default();
            let session = session(&maps);
            let server = |next_upstream, next_upstream_tries, next_upstream_timeout| Server { group: Some(group.clone()), next_upstream, next_upstream_tries, next_upstream_timeout, ..Server::default() };
            assert!(connect(&server(true, 0, Duration::ZERO), &session).await.is_some());
            assert!(connect(&server(true, 3, Duration::ZERO), &session).await.is_some());
            assert!(connect(&server(false, 0, Duration::ZERO), &session).await.is_none());
            assert!(connect(&server(true, 2, Duration::ZERO), &session).await.is_none());
            assert!(connect(&server(true, 0, Duration::from_nanos(1)), &session).await.is_none());
        });
    }

    #[test]
    fn a_half_closed_side_is_shut_down_on_the_other_and_the_rest_still_flows() {
        crate::stream::block_on(async {
            let ((mut client, mut client_end), (mut up, mut up_end)) = (tokio::io::duplex(64), tokio::io::duplex(64));
            let piping = crate::clock::spawn_local(async move { pipe(&mut client, &mut up, Duration::from_secs(5), (0, 0), &Traffic::default(), (true, BUFFER)).await });
            client_end.shutdown().await.unwrap();
            let mut got = Vec::new();
            assert_eq!(up_end.read_to_end(&mut got).await.unwrap(), 0);
            up_end.write_all(b"SEE").await.unwrap();
            let mut seen = [0; 3];
            client_end.read_exact(&mut seen).await.unwrap();
            assert_eq!(&seen, b"SEE");
            drop(up_end);
            assert_eq!(piping.await.unwrap(), Piped::Ended(true));
        });
    }

    #[test]
    fn a_udp_session_ends_when_the_responses_are_in_or_on_the_timeout() {
        crate::stream::block_on(async {
            let backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let front = std::rc::Rc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (listen, peer) = (front.local_addr().unwrap(), client.local_addr().unwrap());
            let maps = Maps::default();
            let run = |responses, requests, sent: Option<&'static [u8]>| {
                let inbox = std::rc::Rc::new(crate::stream_udp::Inbox::new(1));
                let datagrams = Datagrams { socket: front.clone(), first: b"1".to_vec(), inbox: inbox.clone(), detach: Some(Box::new(|| {})), source: None };
                let server = Server { pass: Some(backend.local_addr().unwrap()), responses, requests, timeout: Duration::from_millis(200), ..Server::default() };
                if let Some(data) = sent { assert!(inbox.offer(data)) }
                let session = Session::new(&maps, (listen, peer, listen), true, Carried::new());
                async move { udp_session(&server, &session, datagrams).await; (session.status.get(), session.traffic.received.get(), session.value("protocol", &crate::vars::Now::default())) }
            };
            let answer = async {
                let mut buf = [0u8; 16];
                for _ in 0..2 {
                    let (n, from) = backend.recv_from(&mut buf).await.unwrap();
                    backend.send_to(&buf[..n], from).await.unwrap();
                }
            };
            let (ended, ()) = tokio::join!(run(Some(1), 0, Some(b"22")), answer);
            assert_eq!(ended, (200, 3, Some(b"UDP".to_vec())));
            let mut got = [0u8; 16];
            assert_eq!(client.recv(&mut got).await.unwrap(), 1);
            assert_eq!(client.recv(&mut got).await.unwrap(), 2);
            let started = Instant::now();
            assert_eq!(run(Some(1), 0, None).await.0, 502);
            assert!(started.elapsed() >= Duration::from_millis(200));
            assert_eq!(run(None, 0, None).await.0, 200);
        });
    }

    #[test]
    fn a_datagram_of_the_largest_size_goes_back_whole_and_waits_as_a_copy() {
        crate::stream::block_on(async {
            let bound = || async { tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap() };
            let (backend, up, client) = (bound().await, bound().await, bound().await);
            up.connect(backend.local_addr().unwrap()).await.unwrap();
            let (to, peer) = (up.local_addr().unwrap(), client.local_addr().unwrap());
            let datagrams = |front| Datagrams { socket: std::rc::Rc::new(front), first: Vec::new(), inbox: std::rc::Rc::new(crate::stream_udp::Inbox::new(0)), detach: None, source: None };
            let ready = datagrams(bound().await);
            ready.socket.writable().await.unwrap();
            let large: Vec<u8> = (0..65507u32).map(|i| (i % 251) as u8).collect();
            let mut got = vec![0; 65536];

            backend.send_to(&large, to).await.unwrap();
            assert_eq!(pass_back(&up, &ready.socket, (peer, None)).await.unwrap(), (65507, Sent::Whole));
            assert_eq!(client.recv(&mut got).await.unwrap(), 65507);
            assert!(got[..65507] == large);

            backend.send_to(b"held", to).await.unwrap();
            backend.send_to(b"next", to).await.unwrap();
            up.readable().await.unwrap();
            let unready = datagrams(bound().await);
            let (n, Sent::Waiting(held)) = pass_back(&up, &unready.socket, (peer, None)).await.unwrap() else { panic!("sent at once") };
            assert_eq!(pass_back(&up, &ready.socket, (peer, None)).await.unwrap(), (4, Sent::Whole));
            assert_eq!(client.recv(&mut got).await.unwrap(), 4);
            assert_eq!(&got[..4], b"next");
            assert_eq!((n, &held[..]), (4, &b"held"[..]));
            unready.send(&held, peer).await.unwrap();
            assert_eq!(client.recv(&mut got).await.unwrap(), 4);
            assert_eq!(&got[..4], b"held");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_refused_datagram_ends_the_wait_with_the_error() {
        crate::stream::block_on(async {
            let bound = || async { tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap() };
            let (closed, up, client) = (bound().await, bound().await, bound().await);
            up.connect(closed.local_addr().unwrap()).await.unwrap();
            drop(closed);
            up.send(b"x").await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), pass_back(&up, &client, (client.local_addr().unwrap(), None))).await.unwrap();
            assert_eq!(got.unwrap_err().kind(), std::io::ErrorKind::ConnectionRefused);
        });
    }

    #[test]
    fn an_info_line_is_made_only_for_a_log_that_takes_it() {
        let path = std::env::temp_dir().join(format!("twinx-stream-info-{}", std::process::id()));
        let log = Arc::new(crate::log::Log::file(std::fs::File::create(&path).unwrap()));
        let maps = Maps::default();
        let addr: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let session = Session::new(&maps, (addr, addr, addr), true, Carried::new());
        session.info(&[(log.clone(), INFO + 1)], || panic!("made for no log"), false);
        session.info(&[(log.clone(), ERROR), (log, INFO)], || "udp done".into(), false);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains(" [info] ") && text.ends_with(" udp done\n"), "{text}");
    }

    #[test]
    fn a_udp_upload_rate_counts_the_first_datagram_and_drops_what_comes_in_the_pause() {
        crate::stream::block_on(async {
            let backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let front = std::rc::Rc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let listen = front.local_addr().unwrap();
            let maps = Maps::default();
            let inbox = std::rc::Rc::new(crate::stream_udp::Inbox::new(1000));
            let datagrams = Datagrams { socket: front.clone(), first: vec![b'x'; 1000], inbox: inbox.clone(), detach: Some(Box::new(|| {})), source: None };
            let server = Server { pass: Some(backend.local_addr().unwrap()), responses: Some(0), requests: 2, upload_rate: vec![Piece::Text("500".into())], ..Server::default() };
            let session = Session::new(&maps, (listen, listen, listen), true, Carried::new());
            let ((), ()) = tokio::join!(udp_session(&server, &session, datagrams), async {
                let mut buf = [0u8; 2000];
                assert_eq!(backend.recv(&mut buf).await.unwrap(), 1000);
                assert!(!inbox.offer(b"y"));
                tokio::time::sleep(Duration::from_millis(3100)).await;
                assert!(inbox.offer(b"z"));
                assert_eq!((backend.recv(&mut buf).await.unwrap(), buf[0]), (1, b'z'));
            });
        });
    }

    #[test]
    fn a_session_that_is_not_connected_takes_what_its_buffer_holds() {
        let inbox = crate::stream_udp::Inbox::new(5);
        inbox.hold(Some(8));
        assert_eq!([&b"12345"[..], b"67890", b"x"].map(|data| inbox.offer(data)), [true, true, false]);
        inbox.hold(None);
        assert!(inbox.offer(b"y"));
        assert_eq!(std::iter::from_fn(|| inbox.take()).collect::<Vec<_>>(), [&b"12345"[..], b"678", b"y"]);
    }

    #[test]
    fn a_connection_is_passed_on_from_the_bound_address() {
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = front.local_addr().unwrap();
            let bind = Some((vec![Piece::Text("127.0.0.2".into())], false));
            let server = Arc::new(Server { listen: vec![local], pass: Some(backend.local_addr().unwrap()), bind, ..Server::default() });
            let _client = TcpStream::connect(local).await.unwrap();
            let (accepted, peer) = front.accept().await.unwrap();
            crate::clock::spawn_local(serve(server, accepted, (local, peer, local)));
            assert_eq!(backend.accept().await.unwrap().1.ip().to_string(), "127.0.0.2");
        });
    }

    #[test]
    fn preread_peeks_at_a_plain_connection_and_reads_from_one_in_tls() {
        let read = |p: Preread| match p { Preread::Read(got, hello) => Some((got, hello)), _ => None };
        crate::stream::block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let mut s = crate::stream::Stream::Tcp(l.accept().await.unwrap().0);
            other.write_all(b"GET / HTTP/1.0\r\n").await.unwrap();
            assert_eq!(read(preread(&mut s, 16384, Duration::from_secs(5)).await), Some((Vec::new(), None)));
            let mut got = [0; 3];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"GET");
            let (a, mut b) = tokio::io::duplex(64);
            let mut s = crate::stream::Stream::Pipe(a.into());
            b.write_all(b"plain").await.unwrap();
            assert_eq!(read(preread(&mut s, 16384, Duration::from_secs(5)).await), Some((b"plain".to_vec(), None)));
            let mut partial = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let mut s = crate::stream::Stream::Tcp(l.accept().await.unwrap().0);
            partial.write_all(&[0x16, 3, 1, 0, 200, 1, 0, 0, 196]).await.unwrap();
            assert!(matches!(preread(&mut s, 8, Duration::from_secs(5)).await, Preread::Full));
            assert!(matches!(preread(&mut s, 16384, Duration::from_millis(50)).await, Preread::Ended(None)));
        });
    }

    #[test]
    fn preread_waits_for_the_rest_of_a_hello_and_ends_when_the_client_closes() {
        crate::stream::block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let mut s = crate::stream::Stream::Tcp(l.accept().await.unwrap().0);
            let hello = [0x16, 3, 1, 0, 4, 2, 0, 0, 0];
            let (got, ()) = tokio::join!(preread(&mut s, 16384, Duration::from_secs(5)), async {
                for piece in hello.chunks(3) {
                    other.write_all(piece).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            });
            assert!(matches!(got, Preread::Read(read, None) if read.is_empty()));
            let mut whole = [0; 9];
            s.read_exact(&mut whole).await.unwrap();
            assert_eq!(whole, hello);
            other.write_all(&hello[..6]).await.unwrap();
            other.shutdown().await.unwrap();
            let begun = Instant::now();
            assert!(matches!(preread(&mut s, 16384, Duration::from_secs(5)).await, Preread::Ended(None)));
            let mut other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let mut s = crate::stream::Stream::Tcp(l.accept().await.unwrap().0);
            let (got, ()) = tokio::join!(preread(&mut s, 16384, Duration::from_secs(5)), async {
                other.write_all(&hello[..6]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
                other.write_all(&hello[6..]).await.unwrap();
                other.shutdown().await.unwrap();
            });
            assert!(matches!(got, Preread::Read(_, None)));
            let other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let mut s = crate::stream::Stream::Tcp(l.accept().await.unwrap().0);
            let (got, ()) = tokio::join!(preread(&mut s, 16384, Duration::from_secs(5)), async {
                tokio::time::sleep(Duration::from_millis(2)).await;
                other.set_zero_linger().unwrap();
                drop(other);
            });
            assert!(matches!(got, Preread::Ended(Some(e)) if e.kind() == std::io::ErrorKind::ConnectionReset));
            assert!(begun.elapsed() < Duration::from_secs(4));
        });
    }

    #[test]
    fn a_connection_is_passed_on_with_a_proxy_protocol_header() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (pass, local) = (backend.local_addr().unwrap(), front.local_addr().unwrap());
            let server = Arc::new(Server { listen: vec![local], pass: Some(pass), proxy_protocol: true, ..Server::default() });
            let mut client = TcpStream::connect(local).await.unwrap();
            let (accepted, peer) = front.accept().await.unwrap();
            crate::clock::spawn_local(serve(server, accepted, (local, peer, local)));
            let (mut theirs, _) = backend.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let head = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\nping", peer.port(), local.port());
            let mut got = vec![0; head.len()];
            theirs.read_exact(&mut got).await.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), head);
            theirs.write_all(b"pong").await.unwrap();
            drop(theirs);
            let mut back = Vec::new();
            client.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, b"pong");
        });
    }

    #[test]
    fn a_proxy_protocol_header_split_at_any_byte_takes_nothing_from_what_is_passed_on() {
        const HEAD: &[u8] = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n";
        crate::stream::block_on(async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (pass, local) = (backend.local_addr().unwrap(), front.local_addr().unwrap());
            let server = Arc::new(Server { listen: vec![local], proxy_protocol_listen: vec![local], pass: Some(pass), ..Server::default() });
            for at in 0..=HEAD.len() {
                let mut client = TcpStream::connect(local).await.unwrap();
                let (accepted, peer) = front.accept().await.unwrap();
                crate::clock::spawn_local(serve(server.clone(), accepted, (local, peer, local)));
                client.write_all(&HEAD[..at]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
                client.write_all(&[&HEAD[at..], b"ping"].concat()).await.unwrap();
                let mut got = [0; 4];
                backend.accept().await.unwrap().0.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"ping", "{at}");
            }
        });
    }

    #[test]
    fn a_connection_is_passed_on_in_tls_after_a_plain_proxy_protocol_header() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let key = PrivateKeyDer::from_pem_slice(crate::http::tests::KEY.as_bytes()).unwrap();
        let chain = vec![CertificateDer::from_pem_slice(crate::http::tests::CERT.as_bytes()).unwrap()];
        let tls = Arc::new(rustls::ServerConfig::builder_with_provider(crate::tls::provider()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(chain, key).unwrap());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (pass, local) = (backend.local_addr().unwrap(), front.local_addr().unwrap());
            let proxy_ssl = Some(Arc::new(std::sync::OnceLock::from((crate::tls::client((true, false, [true, true]), None, None).unwrap(), None))));
            let server = Arc::new(Server { listen: vec![local], pass: Some(pass), proxy_protocol: true, proxy_ssl, ..Server::default() });
            let mut client = TcpStream::connect(local).await.unwrap();
            let (accepted, peer) = front.accept().await.unwrap();
            crate::clock::spawn_local(serve(server, accepted, (local, peer, local)));
            let (mut theirs, _) = backend.accept().await.unwrap();
            let head = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\n", peer.port(), local.port());
            let mut got = vec![0; head.len()];
            theirs.read_exact(&mut got).await.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), head);
            let mut theirs = tokio_rustls::TlsAcceptor::from(tls).accept(theirs).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut got = [0; 4];
            theirs.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
            theirs.write_all(b"pong").await.unwrap();
            theirs.shutdown().await.unwrap();
            drop(theirs);
            let mut back = Vec::new();
            client.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, b"pong");
        });
    }

    #[test]
    fn the_first_rule_that_holds_the_client_decides() {
        let rules = |r: &[(&str, bool)]| r.iter().map(|(n, a)| (crate::geo::net(n), *a)).collect::<Vec<_>>();
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let unix = vec![(Some(crate::geo::unix()), false)];
        assert!(denied(&unix, crate::unix::PEER));
        assert!(!denied(&unix, at("[::1]:1")));
        assert!(!denied(&rules(&[("ff00::/64", false)]), crate::unix::PEER));
        assert!(denied(&rules(&[("100::/64", false)]), at("[100::5]:1")) && !denied(&unix, at("[100::5]:1")));
        let inet = rules(&[("127.0.0.1", false)]);
        assert!(denied(&inet, at("127.0.0.1:1")));
        assert!(denied(&inet, at("[::ffff:127.0.0.1]:1")));
        assert!(!denied(&inet, at("[::1]:1")));
        assert!(!denied(&inet, crate::unix::PEER));
        let six = rules(&[("::1", false)]);
        assert!(denied(&six, at("[::1]:1")) && !denied(&six, at("127.0.0.1:1")));
        let first = vec![(crate::geo::net("10.0.0.1"), true), (None, false)];
        assert!(!denied(&first, at("10.0.0.1:1")) && denied(&first, at("10.0.0.2:1")) && denied(&first, crate::unix::PEER));
        assert!(!denied(&[], at("10.0.0.2:1")));
    }

    fn session<'a>(maps: &'a Maps<crate::geoip::Conf>) -> Session<'a> {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        Session { remote: at("127.0.0.1:5000"), peer: at("127.0.0.1:5000"), local: at("127.0.0.1:9000"), proxied: None, number: 7, start: Instant::now(), maps, traffic: Traffic::default(), upstream: RefCell::default(), tries: RefCell::default(), evaluating: RefCell::default(), listen: at("127.0.0.1:9000"), upstream_name: RefCell::default(), conn_status: Cell::default(), captures: RefCell::default(), status: Cell::new(200), ssl_reused: Cell::new(false), ssl_server_name: RefCell::default(), ssl_alpn: RefCell::default(), ssl_protocol: RefCell::default(), ssl_session_id: RefCell::default(), ssl_cipher: RefCell::default(), ssl_client: RefCell::default(), preread: RefCell::default(), server_name: RefCell::default(), sets: RefCell::default(), udp: false, picked: RefCell::default(), resumed: RefCell::default(), held: RefCell::default(), owner: RefCell::default(), path: RefCell::default(), steps: Steps::default(), passes: 0, doing: Cell::default() }
    }

    #[test]
    fn ssl_variables_are_empty_without_tls() {
        let maps = Maps::default();
        let s = session(&maps);
        let now = crate::vars::Now::default();
        assert!(["ssl_session_reused", "ssl_session_id", "ssl_cipher", "ssl_protocol"].iter().all(|n| s.value(n, &now).is_none()));
        *s.ssl_session_id.borrow_mut() = Some("ab".into());
        *s.ssl_cipher.borrow_mut() = Some("TLS_AES_256_GCM_SHA384".into());
        s.ssl_reused.set(true);
        let get = |n: &str| String::from_utf8(s.value(n, &now).unwrap()).unwrap();
        assert_eq!((get("ssl_session_reused"), get("ssl_session_id"), get("ssl_cipher")), ("r".into(), "ab".into(), "TLS_AES_256_GCM_SHA384".into()));
    }

    #[test]
    fn client_certificate_variables_come_from_the_tls_session() {
        let maps = Maps::default();
        let s = session(&maps);
        let now = crate::vars::Now::default();
        assert!(["ssl_client_verify", "ssl_client_cert", "ssl_client_s_dn"].iter().all(|n| s.value(n, &now).is_none()));
        *s.ssl_client.borrow_mut() = Some(crate::tls::Session { verify: "SUCCESS".into(), subject: Some("CN=a".into()), ..crate::tls::Session::default() });
        let get = |n: &str| String::from_utf8(s.value(n, &now).unwrap()).unwrap();
        assert_eq!((get("ssl_client_verify"), get("ssl_client_s_dn"), get("ssl_client_cert"), get("ssl_client_serial")), ("SUCCESS".into(), "CN=a".into(), String::new(), String::new()));
    }

    #[test]
    fn geo_looks_up_the_client_or_its_source_and_unix_clients_as_the_broadcast_address() {
        let names = ["peer".to_string(), "from".to_string(), "port".to_string()];
        let geo = |args: &[&str], text: &str| {
            let block = crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap();
            crate::geo::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &block, "t:0", true).unwrap().1
        };
        let port = crate::map::parse("$server_port", &crate::config::parse("9000 192.0.2.1;", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &|v| Ok(template_with(v, &names).unwrap())).unwrap();
        let peer = geo(&["$peer"], "volatile; default d; 127.0.0.0/8 lo; 255.255.255.255 none;");
        let from = geo(&["$from"], "ranges; default d; 192.0.2.0-192.0.2.255 test;");
        let maps = Maps(vec![("port".into(), port)], vec![("peer".into(), None, peer), ("from".into(), Some(template_with("$port", &names).unwrap()), from)], Vec::new(), None);
        let mut s = session(&maps);
        let now = crate::vars::Now::default();
        let get = |s: &Session, n: &str| String::from_utf8(s.value(n, &now).unwrap()).unwrap();
        assert_eq!((get(&s, "peer"), get(&s, "from")), ("lo".into(), "test".into()));
        s.remote = crate::unix::PEER;
        assert_eq!(get(&s, "peer"), "none");
        let block = crate::config::parse("proxy 127.0.0.1;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        assert_eq!(crate::geo::parse(&["$g".to_string()], &block, "t:0", true).unwrap_err(), "invalid network \"proxy\" in t:1");
        let block = crate::config::parse("default d;\nranges;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        assert_eq!(crate::geo::parse(&["$g".to_string()], &block, "t:0", true).unwrap_err(), "the \"ranges\" directive must be the first directive inside \"geo\" block in t:2");
    }

    #[test]
    fn a_split_clients_value_is_chosen_by_the_murmur2_hash_of_its_source() {
        let block = crate::config::parse("51.2% first; 10% second; * third;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let parts = crate::split::parts("$remote_addr", &block, "t:0").unwrap();
        let maps = Maps(Vec::new(), Vec::new(), vec![("v".into(), template_with("$connection", &[]).unwrap(), parts)], None);
        let mut s = session(&maps);
        let now = crate::vars::Now::default();
        let mut seen = std::collections::BTreeMap::new();
        for n in 1..=20 {
            s.number = n;
            *seen.entry(String::from_utf8(s.value("v", &now).unwrap()).unwrap()).or_insert(0) += 1;
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), [("first".into(), 12), ("second".into(), 2), ("third".into(), 6)]);
    }

    #[test]
    fn a_set_variable_takes_the_place_of_a_map_and_is_not_found_until_set() {
        let names = ["m".to_string(), "v".to_string()];
        let m = crate::map::parse("0", &crate::config::parse("default original;", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &|v| Ok(template_with(v, &names).unwrap())).unwrap();
        let maps = Maps(vec![("m".into(), m)], Vec::new(), Vec::new(), None);
        let s = session(&maps);
        let now = crate::vars::Now::default();
        assert_eq!(s.value("v", &now), None);
        let v = s.eval(&template_with("$m", &names).unwrap(), &now);
        s.sets.borrow_mut().push(("v".into(), v));
        s.sets.borrow_mut().push(("m".into(), b"new".to_vec()));
        assert_eq!(s.eval(&template_with("$m:$v", &names).unwrap(), &now), b"new:original");
        for name in ["ssl_cipher", "geoip_city"] {
            s.sets.borrow_mut().push((name.into(), b"set".to_vec()));
            assert_eq!(s.value(name, &now), Some(b"set".to_vec()), "{name}");
        }
    }

    #[test]
    fn a_map_value_reads_the_captures_of_its_regex() {
        let names = ["x".to_string(), "ncap".to_string()];
        let block = crate::config::parse("~^(9)0(?P<ncap>0)0$ $1-$ncap-$10; default d;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let x = crate::map::parse("$server_port", &block, &|v| Ok(template_with(v, &names).unwrap())).unwrap();
        let maps = Maps(vec![("x".into(), x)], Vec::new(), Vec::new(), None);
        let s = session(&maps);
        let now = crate::vars::Now::default();
        assert_eq!(s.eval(&template_with("$x:${x}:$1", &names).unwrap(), &now), b"9-0-90:9-0-90:9");
        assert_eq!(template_with("$12", &[]).unwrap(), [Piece::Var("1".into()), Piece::Text("2".into())]);
    }

    #[test]
    fn a_log_line_is_escaped_and_upstream_values_are_missing_without_one() {
        let names = ["port".to_string(), "self".to_string()];
        let block = crate::config::parse("9000 yes; default no;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let port = crate::map::parse("$server_port", &block, &|v| Ok(template_with(v, &names).unwrap())).unwrap();
        let itself = crate::map::parse("$self", &[], &|v| Ok(template_with(v, &names).unwrap())).unwrap();
        let maps = Maps(vec![("port".into(), port), ("self".into(), itself)], Vec::new(), Vec::new(), None);
        let s = session(&maps);
        s.traffic.received.set(8);
        let format = |t: &str, escape| Format { line: template_with(t, &names).unwrap(), escape };
        let now = crate::vars::Now::default();
        let line = |t: &str| String::from_utf8(s.line(&format(t, Escape::Default), &now)).unwrap();
        assert_eq!(line("$binary_remote_addr|$connection|$bytes_received|$upstream_addr|$port|$self|"), "\\x7F\\x00\\x00\\x01|7|8|-|yes||\n");
        assert_eq!(String::from_utf8(s.line(&format("$upstream_addr$binary_remote_addr", Escape::None), &now)).unwrap(), "\x7f\0\0\x01\n");
        s.upstream.borrow_mut().addr = Some("127.0.0.1:8080".parse().unwrap());
        assert_eq!(line("$upstream_addr $upstream_bytes_sent $upstream_connect_time $upstream_session_time"), "127.0.0.1:8080 0 - -\n");
        s.tries.borrow_mut().push(Upstream { addr: Some("127.0.0.1:8081".parse().unwrap()), session: Some(Duration::from_millis(3)), ..Upstream::default() });
        s.traffic.upstream_received.set(4);
        s.upstream.borrow_mut().session = Some(Duration::from_millis(1200));
        assert_eq!(line("$upstream_addr!$upstream_bytes_received!$upstream_connect_time!$upstream_session_time"), "127.0.0.1:8081, 127.0.0.1:8080!0, 4!-, -!0.003, 1.200\n");
    }

    fn look(g: &Arc<Group>, tried: &[usize], hashing: Option<&mut Hashing>) -> Option<usize> {
        g.choose(tried, hashing).map(|held| held.1)
    }

    fn hold(g: &Arc<Group>, i: usize) -> Held {
        g.state.lock()[g.slot(i)].conns += 1;
        Held(g.clone(), i)
    }

    #[test]
    fn a_chosen_peer_is_counted_until_it_is_dropped() {
        let peer = |port: u16| Peer { max_conns: 1, addr: SocketAddr::from(([127, 0, 0, 1], port)), ..template(1) };
        let found = |port: u16| (SocketAddr::from(([127, 0, 0, 1], port)), 1, false);
        for balance in [Balance::RoundRobin, Balance::LeastConn, Balance::Hash(Vec::new()), Balance::Random(false), Balance::Random(true)] {
            for (fixed, names) in [(1, 0), (2, 0), (0, 1), (0, 2), (1, 1)] {
                let mut g = Group::new("c".into(), (0..fixed).map(|i| peer(i + 1)).collect());
                g.balance = balance.clone();
                g.resolving = vec![Resolving { peer: peer(0), host: "example.net".into(), port: 80, service: None }];
                let g = if names == 0 { g } else { g.with(&[(0..names).map(|i| found(i + 8)).collect()]) };
                let g = Arc::new(g);
                let conns = || (0..g.peers.len()).map(|i| g.state.lock()[g.slot(i)].conns).collect::<Vec<_>>();
                let take = || { let mut h = g.hashing(b"key".to_vec()); g.choose(&[], g.key().is_some().then_some(&mut h)) };
                for _ in 0..2 {
                    let held: Vec<Held> = g.peers.iter().map(|_| take().unwrap()).collect();
                    assert_eq!(conns(), vec![1; g.peers.len()]);
                    assert!(take().is_none());
                    assert_eq!(conns(), vec![1; g.peers.len()]);
                    drop(held);
                    assert_eq!(conns(), vec![0; g.peers.len()]);
                }
            }
        }
    }

    #[test]
    fn a_peer_at_max_conns_is_passed_over_by_every_balancer_until_a_session_ends() {
        let peer = |port: u16, max_conns, backup| Peer { name: format!("127.0.0.1:{port}"), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight: 1, down: false, backup, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns };
        for balance in [Balance::RoundRobin, Balance::LeastConn] {
            let mut g = Group::new("m".into(), vec![peer(1, 2, false), peer(2, 0, true)]);
            g.balance = balance;
            let g = Arc::new(g);
            let held = [g.choose(&[], None).unwrap(), g.choose(&[], None).unwrap()];
            assert_eq!(held.iter().map(|h| h.1).collect::<Vec<_>>(), [0, 0]);
            assert_eq!(look(&g, &[], None), Some(1));
            drop(held);
            assert_eq!(look(&g, &[], None), Some(0));
        }
        let mut g = Group::new("h".into(), vec![peer(1, 1, false), peer(2, 1, false)]);
        g.balance = Balance::Hash(Vec::new());
        let g = Arc::new(g);
        let pick = || g.pick_hashed(&[], &mut g.hashing(b"127.0.0.1".to_vec()));
        let first = Held(g.clone(), pick().unwrap());
        let second = Held(g.clone(), pick().unwrap());
        assert_eq!((first.1, second.1), (1, 0));
        assert_eq!(pick(), None);
    }

    #[test]
    fn random_picks_a_usable_peer_and_two_keeps_the_less_loaded_one() {
        let peer = |port: u16, down| Peer { name: String::new(), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight: 1, down, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        for two in [false, true] {
            let mut g = Group::new("r".into(), vec![peer(1, false), peer(2, true), peer(3, false)]);
            g.balance = Balance::Random(two);
            let g = Arc::new(g);
            let mut h = g.hashing(Vec::new());
            assert!([(); 20].iter().all(|_| look(&g, &[], Some(&mut g.hashing(Vec::new()))) != Some(1)));
            assert_eq!(look(&g, &[0], Some(&mut h)), Some(2));
            assert_eq!(look(&g, &[0, 2], Some(&mut h)), None);
        }
        let mut g = Group::new("t".into(), vec![peer(1, false), peer(2, false)]);
        g.balance = Balance::Random(true);
        let g = Arc::new(g);
        let _held = hold(&g, 0);
        assert!([(); 20].iter().all(|_| look(&g, &[], Some(&mut g.hashing(Vec::new()))) == Some(1)));
        let z = Group::new("z".into(), vec![peer(1, false), peer(2, false)]);
        z.share().unwrap();
        let z = Arc::new(z);
        let held = hold(&z, 1);
        assert_eq!(z.state.lock().iter().map(|s| s.conns).collect::<Vec<_>>(), [0, 1]);
        drop(held);
        assert_eq!(z.state.lock().iter().map(|s| s.conns).collect::<Vec<_>>(), [0, 0]);
        let mut one = Group::new("o".into(), vec![peer(1, false)]);
        one.balance = Balance::Random(true);
        assert_eq!(look(&Arc::new(one), &[], Some(&mut g.hashing(Vec::new()))), Some(0));
    }

    #[test]
    fn resolved_names_join_the_static_peers_in_a_new_group() {
        let peer = |name: &str, port: u16| Peer { name: name.into(), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight: 2, down: false, backup: false, max_fails: 0, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let mut g = Group::new("u".into(), vec![peer("127.0.0.1:1", 1)]);
        g.balance = Balance::LeastConn;
        g.resolving = vec![Resolving { peer: peer("example.net:80", 0), host: "example.net".into(), port: 80, service: None }];
        let g = Arc::new(g);
        assert!(Arc::ptr_eq(&g.now(), &g));
        let resolved = g.with(&[vec![("127.0.0.5:80".parse().unwrap(), 2, false), ("[::1]:80".parse().unwrap(), 3, true)]]);
        assert_eq!(resolved.peers.iter().map(|p| (p.name.as_str(), p.weight, p.backup)).collect::<Vec<_>>(), [("127.0.0.1:1", 2, false), ("127.0.0.5:80", 2, false), ("[::1]:80", 3, true)]);
        assert!(matches!(resolved.balance, Balance::LeastConn) && resolved.resolving.is_empty());
        *g.resolved.write().unwrap() = Some(Arc::new(g.with(&[Vec::new()])));
        assert_eq!(g.now().peers.len(), 1);
    }

    #[test]
    fn each_peer_resumes_its_own_sessions() {
        let peer = Peer { name: String::new(), addr: SocketAddr::from(([127, 0, 0, 1], 1)), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let (g, other) = (Group::new("u".into(), vec![peer.clone(), peer.clone()]), Group::new("u2".into(), vec![peer]));
        assert!(!Arc::ptr_eq(&g.sessions[0], &g.sessions[1]) && !Arc::ptr_eq(&g.sessions[0], &other.sessions[0]));
        let base = crate::tls::client((true, false, [true, true]), None, None).unwrap();
        assert!(!Arc::ptr_eq(&g.resuming(0, &base), &base));
    }

    #[test]
    fn a_lone_server_is_tried_however_often_it_failed() {
        let peer = Peer { name: String::new(), addr: SocketAddr::from(([127, 0, 0, 1], 1)), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let g = Arc::new(Group::new("u".into(), vec![peer.clone()]));
        g.free(0, true);
        g.free(0, true);
        assert_eq!((look(&g, &[], None), look(&g, &[0], None)), (Some(0), None));
        let mut hashed = Group::new("u".into(), vec![peer.clone()]);
        hashed.balance = Balance::LeastConn;
        let hashed = Arc::new(hashed);
        hashed.free(0, true);
        assert_eq!(look(&hashed, &[], None), Some(0));
        let down = Arc::new(Group::new("u".into(), vec![Peer { down: true, ..peer.clone() }]));
        assert_eq!(look(&down, &[], None), None);
        let two = Arc::new(Group::new("u".into(), vec![peer.clone(), Peer { backup: true, ..peer }]));
        two.free(0, true);
        assert_eq!(look(&two, &[], None), Some(1));
    }

    fn template(weight: u64) -> Peer {
        Peer { name: String::new(), addr: SocketAddr::from(([0, 0, 0, 0], 0)), weight, down: false, backup: false, max_fails: 0, fail_timeout: Duration::from_secs(10), max_conns: 0 }
    }

    #[test]
    fn resolved_names_outlive_the_group_in_its_zone() {
        let zone = crate::shm::zone("stream upstream remembered", 64 << 10).unwrap();
        let named = |port, service| Name { host: "example.net", port, service, weight: 1 };
        let (a, b): (SocketAddr, SocketAddr) = ("127.0.0.1:80".parse().unwrap(), "[::1]:80".parse().unwrap());
        let g = Group::new("u".into(), Vec::new());
        let _ = g.memory.set(zone.clone());
        assert_eq!(g.remembered(&named(80, None)), None);
        g.remember(&named(80, None), &[(a, 1, false), (b, 1, false)]);
        let again = Group::new("u".into(), Vec::new());
        let _ = again.memory.set(zone);
        assert_eq!(again.remembered(&named(81, None)), Some(vec![("127.0.0.1:81".parse().unwrap(), 1, false), ("[::1]:81".parse().unwrap(), 1, false)]));
        assert_eq!(again.remembered(&named(0, Some("http"))), None);
        again.remember(&named(0, Some("http")), &[(a, 5, false), (b, 7, true)]);
        assert_eq!(g.remembered(&named(0, Some("http"))), Some(vec![(a, 5, false), (b, 7, true)]));
        assert_eq!(Group::new("u2".into(), Vec::new()).remembered(&named(80, None)), None);
        again.remember(&named(80, None), &[]);
        assert_eq!(g.remembered(&named(80, None)), Some(Vec::new()));
    }

    #[test]
    fn services_of_a_later_priority_are_backups_where_the_balancer_has_them() {
        let (a, b): (SocketAddr, SocketAddr) = ("127.0.0.1:80".parse().unwrap(), "127.0.0.2:81".parse().unwrap());
        let r = Name { host: "example.net", port: 0, service: Some("http"), weight: 1 };
        let mut g = Group::new("u".into(), Vec::new());
        assert_eq!(g.served(&r, vec![(a, 5, 1), (b, 6, 2)]), [(a, 5, false), (b, 6, true)]);
        assert_eq!(g.served(&Name { weight: 3, ..r }, vec![(a, 5, 1)]), [(a, 3, false)]);
        g.balance = Balance::Random(false);
        assert_eq!(g.served(&r, vec![(a, 5, 1), (b, 6, 2)]), [(a, 5, false)]);
        let same = crate::resolved::same::<u64>;
        assert!(same(&[(a, 1, false), (b, 1, false)], &[(b, 1, false), (a, 1, false)]) && !same(&[(a, 1, false)], &[(a, 2, false)]));
    }

    #[test]
    fn upstream_addr_is_the_group_name_when_no_peer_was_tried() {
        let maps = Maps::default();
        let s = session(&maps);
        assert_eq!(s.value("upstream_addr", &crate::vars::Now::default()), None);
        *s.upstream_name.borrow_mut() = Some("u".into());
        assert_eq!(s.value("upstream_addr", &crate::vars::Now::default()), Some(b"u".to_vec()));
    }

    #[test]
    fn least_conn_picks_the_peer_with_fewest_held_sessions_and_round_robin_among_ties() {
        let peer = |port: u16, weight, backup| Peer { name: String::new(), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight, down: false, backup, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let mut g = Group::new("l".into(), vec![peer(1, 1, false), peer(2, 1, false), peer(3, 1, true)]);
        g.balance = Balance::LeastConn;
        let g = Arc::new(g);
        assert_eq!([(); 4].map(|_| look(&g, &[], None)), [Some(0), Some(1), Some(0), Some(1)]);
        let held = hold(&g, 0);
        assert_eq!([(); 3].map(|_| look(&g, &[], None)), [Some(1); 3]);
        let other = hold(&g, 1);
        let more = hold(&g, 1);
        assert_eq!(look(&g, &[], None), Some(0));
        drop((held, other, more));
        assert_eq!(look(&g, &[0, 1], None), Some(2));
        let mut w = Group::new("w".into(), vec![peer(1, 1, false), peer(2, 3, false)]);
        w.balance = Balance::LeastConn;
        let w = Arc::new(w);
        let _held = [hold(&w, 0), hold(&w, 1), hold(&w, 1)];
        assert_eq!(look(&w, &[], None), Some(1));
    }

    #[test]
    fn a_hash_key_picks_one_peer_and_rehashes_past_a_tried_or_down_one() {
        let peer = |port: u16, down| Peer { name: format!("127.0.0.1:{port}"), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight: 1, down, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let group = |peers, consistent| {
            let mut g = Group::new("h".into(), peers);
            g.balance = if consistent { Balance::Consistent(Vec::new(), points(&g.peers).unwrap()) } else { Balance::Hash(Vec::new()) };
            g
        };
        let pick = |g: &Group, key: &str, tried: &[usize]| g.pick_hashed(tried, &mut g.hashing(key.into()));
        let g = group(vec![peer(1, false), peer(2, false)], false);
        assert_eq!([(); 3].map(|_| pick(&g, "127.0.0.1", &[])), [Some(1); 3]);
        assert_eq!(pick(&g, "127.0.0.1", &[1]), Some(0));
        assert_eq!(pick(&g, "", &[]), Some(0));
        let g = group(vec![peer(1, false), peer(2, true)], false);
        assert!(["a", "b", "c", "d"].iter().all(|k| pick(&g, k, &[]) == Some(0)));
        let g = group(vec![peer(1, false), peer(2, false)], true);
        let Balance::Consistent(_, points) = &g.balance else { unreachable!() };
        assert_eq!(points.len(), 320);
        assert!(points.windows(2).all(|w| w[0].0 < w[1].0));
        let first = pick(&g, "127.0.0.1", &[]).unwrap();
        assert_eq!([(); 3].map(|_| pick(&g, "127.0.0.1", &[])), [Some(first); 3]);
        assert_eq!(pick(&g, "127.0.0.1", &[first]), Some(1 - first));
    }

    #[test]
    fn a_paced_direction_reads_its_rate_each_second() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut pace = Pace::new(2);
            assert_eq!(pace.allow(10).await, 2);
            let wait = |pace: &Pace| pace.ready.unwrap().duration_since(tokio::time::Instant::now()).as_millis();
            pace.read(2);
            assert!((900..=1000).contains(&wait(&pace)));
            pace.read(1);
            assert!((400..=500).contains(&wait(&pace)) && pace.done == 3);
            assert_eq!(Pace::new(0).allow(10).await, 10);
        });
    }

    #[test]
    fn peers_are_picked_by_weight_and_backups_only_when_no_primary_is_left() {
        let peer = |port: u16, weight, down, backup| Peer { name: String::new(), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight, down, backup, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let g = Group::new("u".into(), vec![peer(1, 2, false, false), peer(2, 1, false, false), peer(3, 5, true, false), peer(4, 1, false, true)]);
        let picks: Vec<usize> = (0..6).map(|_| g.pick(&[]).unwrap()).collect();
        assert_eq!(picks, [0, 1, 0, 0, 1, 0]);
        assert_eq!(g.pick(&[0, 1]), Some(3));
        assert_eq!(g.pick(&[0, 1, 3]), None);
        assert_eq!(Group::new("d".into(), vec![peer(1, 1, true, false)]).pick(&[]), None);
    }

    #[test]
    fn a_failed_peer_rests_for_fail_timeout_after_max_fails() {
        let peer = |port: u16, max_fails, secs| Peer { name: String::new(), addr: SocketAddr::from(([127, 0, 0, 1], port)), weight: 1, down: false, backup: false, max_fails, fail_timeout: Duration::from_secs(secs), max_conns: 0 };
        let g = Group::new("u".into(), vec![peer(1, 1, 10), peer(2, 2, 10)]);
        assert_eq!(g.pick(&[]), Some(0));
        g.free(0, true);
        assert_eq!([g.pick(&[]), g.pick(&[])], [Some(1), Some(1)]);
        g.free(1, true);
        assert_eq!(g.pick(&[]), Some(1));
        g.free(1, true);
        assert_eq!([g.pick(&[]), g.pick(&[])], [None, None]);
        let g = Group::new("z".into(), vec![peer(1, 1, 0), peer(2, 0, 10)]);
        g.free(1, true);
        g.free(1, true);
        assert_eq!([g.pick(&[]), g.pick(&[])], [Some(0), Some(1)]);
    }

    #[test]
    fn errors_go_to_the_logs_of_their_level_with_the_session_context() {
        let dir = std::env::temp_dir().join(format!("twinx-stream-error-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let open = |name: &str| Arc::new(crate::log::Log::file(std::fs::OpenOptions::new().create(true).append(true).open(dir.join(name)).unwrap()));
        let logs = [(open("info.log"), INFO), (open("error.log"), ERROR)];
        let maps = Maps::default();
        let s = session(&maps);
        s.error(&logs, INFO, "client disconnected", false);
        *s.upstream_name.borrow_mut() = Some("u".into());
        s.traffic.received.set(5);
        s.error(&logs, ERROR, "no live upstreams while connecting to upstream", true);
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        let (info, error) = (read("info.log"), read("error.log"));
        assert_eq!(info.lines().count(), 2);
        assert!(info.contains(" [info] ") && info.contains(": *7 client disconnected\n"));
        assert_eq!(error.lines().count(), 1);
        assert!(error.contains(&format!("[error] {}#0: *7 no live upstreams while connecting to upstream, client: 127.0.0.1, server: 127.0.0.1:9000, upstream: \"u\", bytes from/to client:5/0, bytes from/to upstream:0/0\n", std::process::id())));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn values_are_read_into_pieces() {
        assert_eq!(template_with("a$remote_addr-${SERVER_PORT}b$", &[]).unwrap_err(), "");
        assert_eq!(template_with("a$remote_addr-${SERVER_PORT}b", &[]).unwrap(), [Piece::Text("a".into()), Piece::Var("remote_addr".into()), Piece::Text("-".into()), Piece::Var("server_port".into()), Piece::Text("b".into())]);
        assert_eq!(template_with("$nosuch", &[]).unwrap_err(), "nosuch");
        assert_eq!(template_with("plain", &[]).unwrap(), [Piece::Text("plain".into())]);
    }

    #[test]
    fn a_server_is_named_by_a_regex_last_with_its_captures() {
        let regex = |r: &str| twinx_engine::pattern::Regex::new(r, true).unwrap();
        let servers = [Arc::new(Server { names: vec!["*.example.com".into()], ..Server::default() }), Arc::new(Server { name_regexes: vec![regex("^EXAMPLE\\.COM$"), regex("^(?P<name>[a-z]+)\\.example\\.net$")], ..Server::default() })];
        let on = Named::new((servers.to_vec(), 0));
        assert!(on.named("a.example.com", &Steps::default()).unwrap().is_some_and(|(s, c)| Arc::ptr_eq(s, &servers[0]) && c.is_empty()));
        assert!(on.named("Example.com", &Steps::default()).unwrap().is_some_and(|(s, _)| Arc::ptr_eq(s, &servers[1])));
        let (_, captures) = on.named("BLAH.example.net", &Steps::default()).unwrap().unwrap();
        assert!(captures.contains(&("name".into(), b"blah".to_vec())) && captures.contains(&("1".into(), b"blah".to_vec())));
        assert!(on.named("other", &Steps::default()).unwrap().is_none());
    }

    #[test]
    fn the_upstream_name_has_no_port() {
        assert_eq!(ssl_name("example.com:123"), "example.com");
        assert_eq!(ssl_name("u"), "u");
        assert_eq!(ssl_name("[::1]:8081"), "::1");
    }

    #[test]
    fn ssl_server_name_is_the_name_the_client_sent() {
        let maps = Maps::default();
        let s = session(&maps);
        assert_eq!(s.eval(&template_with("[$ssl_server_name]", &[]).unwrap(), &crate::vars::Now::default()), b"[]");
        assert_eq!(s.value("ssl_alpn_protocol", &crate::vars::Now::default()), None);
        *s.ssl_alpn.borrow_mut() = Some(String::new());
        assert_eq!(s.eval(&template_with("[$ssl_alpn_protocol]", &[]).unwrap(), &crate::vars::Now::default()), b"[]");
        *s.ssl_server_name.borrow_mut() = Some("a.example.com".into());
        assert_eq!(s.eval(&template_with("$ssl_server_name.crt", &[]).unwrap(), &crate::vars::Now::default()), b"a.example.com.crt");
    }

    #[test]
    fn proxy_protocol_tlvs_are_read_by_name_or_type() {
        let pieces = template_with("$proxy_protocol_tlv_alpn|$proxy_protocol_tlv_0x0ae|$proxy_protocol_tlv_ssl_cn|$proxy_protocol_tlv_ssl_verify|$proxy_protocol_tlv_netns", &[]).unwrap();
        let maps = Maps::default();
        let mut s = session(&maps);
        assert_eq!(s.eval(&pieces, &crate::vars::Now::default()), b"||||");
        let reused = template_with("$ssl_session_reused", &[]).unwrap();
        assert_eq!(s.eval(&reused, &crate::vars::Now::default()), b"");
        *s.ssl_session_id.borrow_mut() = Some(String::new());
        assert_eq!(s.eval(&reused, &crate::vars::Now::default()), b".");
        s.ssl_reused.set(true);
        assert_eq!(s.eval(&reused, &crate::vars::Now::default()), b"r");
        let ssl = [&[1, 0, 0, 0, 7][..], &[0x22, 0, 2], b"cn"].concat();
        let tlvs = [&[1, 0, 2][..], b"h2", &[0xae, 0, 1], b"x", &[0x20, 0, u8::try_from(ssl.len()).unwrap()], &ssl].concat();
        s.proxied = Some(crate::proxy_protocol::Proxied { src: None, dst: None, tlvs });
        assert_eq!(s.eval(&pieces, &crate::vars::Now::default()), b"h2|x|cn|7|");
    }

    #[test]
    fn a_unix_client_is_answered_with_the_proxied_address_when_trusted() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let dir = std::env::temp_dir().join(format!("twinx-stream-unix-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("s.sock");
            let addr = crate::unix::addr(&path);
            let listener = crate::unix::bind(&path, 16).unwrap();
            let answer = |trusted: bool| {
                let ret = Some(template_with("$remote_addr:$proxy_protocol_addr:$realip_remote_addr:$server_port", &[]).unwrap());
                let real_ip_from = if trusted { vec![crate::geo::unix()] } else { Vec::new() };
                Arc::new(Server { listen: vec![addr], proxy_protocol_listen: vec![addr], ret, real_ip_from, ..Server::default() })
            };
            for (trusted, expected) in [(false, "unix::10.0.0.1:unix::"), (true, "10.0.0.1:10.0.0.1:unix::")] {
                let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
                let (accepted, peer) = crate::unix::accept(&listener).unwrap();
                accepted.set_nonblocking(true).unwrap();
                crate::clock::spawn_local(serve(answer(trusted), TcpStream::from_std(accepted).unwrap(), (addr, peer, addr)));
                client.write_all(b"PROXY TCP4 10.0.0.1 10.0.0.2 1 2\r\n").await.unwrap();
                let mut got = String::new();
                client.read_to_string(&mut got).await.unwrap();
                assert_eq!(got, expected);
            }
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn a_connection_is_passed_to_a_unix_socket_with_an_unknown_proxy_protocol_header() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let dir = std::env::temp_dir().join(format!("twinx-stream-pass-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("up.sock");
            let backend = tokio::net::UnixListener::bind(&path).unwrap();
            let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = front.local_addr().unwrap();
            let server = Arc::new(Server { listen: vec![local], pass: Some(crate::unix::addr(&path)), proxy_protocol: true, ..Server::default() });
            let mut client = TcpStream::connect(local).await.unwrap();
            let (accepted, peer) = front.accept().await.unwrap();
            crate::clock::spawn_local(serve(server, accepted, (local, peer, local)));
            let (mut theirs, _) = backend.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let head = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {}\r\nping", peer.port(), local.port());
            let mut got = vec![0; head.len()];
            theirs.read_exact(&mut got).await.unwrap();
            assert_eq!(String::from_utf8(got).unwrap(), head);
            assert_eq!(crate::proxy_protocol::header(crate::unix::PEER, local), b"PROXY UNKNOWN\r\n");
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn a_way_holds_a_buffer_only_while_it_has_bytes_to_read_or_write() {
        crate::stream::block_on(async {
            let ((mut from, mut from_end), (mut to, mut to_end)) = (tokio::io::duplex(64), tokio::io::duplex(4));
            let (mut way, sent) = (Way::new(0, 8), Cell::new(0));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert_eq!((way.poll_read(&mut cx, &mut from), way.buffer.capacity()), (None, 0));
            from_end.write_all(b"abcdefghij").await.unwrap();
            assert_eq!(way.poll_read(&mut cx, &mut from), Some(8));
            assert!(way.poll_write(&mut cx, &mut to, &sent).unwrap());
            assert_eq!((way.poll_read(&mut cx, &mut from), &way.buffer[way.pos..], sent.get()), (None, &b"efgh"[..], 4));
            let mut got = [0; 4];
            to_end.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"abcd");
            assert!(way.poll_write(&mut cx, &mut to, &sent).unwrap());
            to_end.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"efgh");
            assert_eq!(way.poll_read(&mut cx, &mut from), Some(2));
            assert!(way.poll_write(&mut cx, &mut to, &sent).unwrap());
            assert_eq!((way.poll_read(&mut cx, &mut from), way.buffer.capacity(), sent.get()), (None, 0, 10));
        });
    }

    #[test]
    fn a_silent_connection_is_closed_after_the_timeout() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (mut client, _ours) = tokio::io::duplex(64);
            let (mut up, _theirs) = tokio::io::duplex(64);
            let started = Instant::now();
            assert_eq!(pipe(&mut client, &mut up, Duration::from_millis(50), (0, 0), &Traffic::default(), (false, BUFFER)).await, Piped::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(5));
        });
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    thread_local! { pub(super) static SPLICED: Cell<u64> = const { Cell::new(0) } }

    fn byte(at: usize, seed: usize) -> u8 { ((at + seed) * 31 + (at >> 8) * 7 + (at >> 16)) as u8 }

    const SIZE: usize = 8_000_000;

    async fn send(mut to: tokio::net::tcp::OwnedWriteHalf, seed: usize) {
        let mut at = 0;
        while at < SIZE {
            let part: Vec<u8> = (at..SIZE.min(at + 100_003)).map(|i| byte(i, seed)).collect();
            to.write_all(&part).await.unwrap();
            at += part.len();
        }
        to.shutdown().await.unwrap();
    }

    async fn take(mut from: tokio::net::tcp::OwnedReadHalf, seed: usize) -> usize {
        let (mut at, mut reads, mut part) = (0, 0, vec![0; 70_001]);
        loop {
            let n = from.read(&mut part).await.unwrap();
            if n == 0 { return at }
            assert!(part[..n].iter().enumerate().all(|(i, b)| *b == byte(at + i, seed)));
            at += n;
            reads += 1;
            if reads % 16 == 0 { tokio::time::sleep(Duration::from_millis(1)).await }
        }
    }

    #[test]
    fn a_session_passes_both_ways_by_splice_unless_a_rate_is_set() {
        crate::stream::block_on(async {
            for (rate, splices) in [("0", true), ("999m", false)] {
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let local = front.local_addr().unwrap();
                let server = Arc::new(Server { listen: vec![local], pass: Some(backend.local_addr().unwrap()), half_close: true, upload_rate: vec![Piece::Text(rate.into())], ..Server::default() });
                let client = TcpStream::connect(local).await.unwrap();
                let (accepted, peer) = front.accept().await.unwrap();
                SPLICED.set(0);
                let serving = serve(server, accepted, (local, peer, local));
                let ends = async {
                    let ((client_read, client_write), (up_read, up_write)) = (client.into_split(), backend.accept().await.unwrap().0.into_split());
                    tokio::join!(send(client_write, 1), send(up_write, 2), take(client_read, 2), take(up_read, 1))
                };
                let ((), ((), (), down, upward)) = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(serving, ends) }).await.unwrap();
                assert_eq!((down, upward), (SIZE, SIZE));
                let spliced = SPLICED.take();
                assert!(if splices { spliced > SIZE as u64 } else { spliced == 0 }, "{rate} {spliced}");
            }
        });
    }

    #[test]
    fn eight_megabytes_each_way_pass_a_slow_reader_whole_and_end_by_fin() {
        crate::stream::block_on(async {
            let ((client_end, client), (mut up, up_end)) = (tcp_pair().await, tcp_pair().await);
            let mut client = crate::stream::Stream::Tcp(client);
            let ((client_read, client_write), (up_read, up_write)) = (client_end.into_split(), up_end.into_split());
            let traffic = Traffic::default();
            let counted = &traffic;
            let piping = async move { pipe_by((plain, |s| Some(s)), &mut client, &mut up, Duration::from_secs(30), (0, 0), counted, (true, BUFFER)).await };
            let (piped, (), (), down, upward) = tokio::join!(piping, send(client_write, 1), send(up_write, 2), take(client_read, 2), take(up_read, 1));
            assert!(matches!(piped, Piped::Ended(_)));
            assert_eq!((down, upward), (SIZE, SIZE));
            let counts = [&traffic.received, &traffic.sent, &traffic.upstream_received, &traffic.upstream_sent].map(Cell::get);
            assert_eq!(counts, [SIZE as u64; 4]);
            assert!(traffic.first_byte.get().is_some());
        });
    }

    #[test]
    fn a_way_goes_on_by_splice_after_the_threshold_and_reads_nothing_while_the_pipe_holds_bytes() {
        crate::stream::block_on(async {
            let ((mut from_end, mut from), (mut to, mut to_end)) = (tcp_pair().await, tcp_pair().await);
            let feeding = crate::clock::spawn_local(async move {
                let _ = from_end.write_all(&vec![7; 64_000_000]).await;
                from_end
            });
            let (mut way, sent, whole) = (Way::new(0, BUFFER), Cell::new(0), |s: &TcpStream| s.local_addr().is_ok());
            assert!(whole(&from) && whole(&to));
            way.road = Road::Undecided;
            way.switch(Some(&from), Some(&to));
            assert!(matches!(way.road, Road::Undecided));
            let held = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let (more, wrote) = std::future::poll_fn(|cx| {
                        way.switch(Some(&from), Some(&to));
                        let more = way.poll_in(cx, &mut from, |s| Some(s));
                        Poll::Ready((more, way.poll_out(cx, &mut to, |s| Some(s), &sent).unwrap()))
                    }).await;
                    if let Road::Splice(c) = &way.road && c.held > 0 && more.is_none() && !wrote { break c.held }
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            assert!(way.pace.done >= THRESHOLD && way.buffer.capacity() == 0);
            assert_eq!(way.pace.done, sent.get() + held as u64);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert_eq!(way.poll_in(&mut cx, &mut from, |s| Some(s)), None);
            let mut rest = vec![0; sent.get() as usize];
            to_end.read_exact(&mut rest).await.unwrap();
            assert!(rest.iter().all(|b| *b == 7));
            feeding.abort();
        });
    }

    #[test]
    fn a_way_to_a_unix_socket_is_never_spliced() {
        crate::stream::block_on(async {
            let (from, _from_end) = tcp_pair().await;
            let mut way = Way::new(0, BUFFER);
            (way.road, way.pace.done) = (Road::Undecided, THRESHOLD);
            let (near, _far) = std::os::unix::net::UnixStream::pair().unwrap();
            near.set_nonblocking(true).unwrap();
            let unix = TcpStream::from_std(std::net::TcpStream::from(OwnedFd::from(near))).unwrap();
            way.switch(Some(&from), Some(&unix));
            assert!(matches!(way.road, Road::Copy));
        });
    }

    async fn passed(way: &mut Way, from: &mut TcpStream, to: &mut TcpStream, sent: &Cell<u64>) -> usize {
        std::future::poll_fn(|cx| {
            way.switch(Some(from), Some(to));
            let read = way.poll_in(cx, from, |s| Some(s));
            way.poll_out(cx, to, |s| Some(s), sent).unwrap();
            read.map_or(Poll::Pending, Poll::Ready)
        }).await
    }

    fn spliced() -> Way {
        let mut way = Way::new(0, BUFFER);
        (way.road, way.pace.done) = (Road::Undecided, THRESHOLD);
        way
    }

    #[test]
    fn a_way_that_cannot_splice_goes_back_to_reading_and_loses_nothing() {
        crate::stream::block_on(async {
            let ((mut from_end, mut from), (mut to, mut to_end), (other, _other_end)) = (tcp_pair().await, tcp_pair().await, tcp_pair().await);
            let (mut way, sent) = (spliced(), Cell::new(0));
            let (out, _) = rustix::pipe::pipe().unwrap();
            way.road = Road::Splice(Conduit { out, into: OwnedFd::from(other.into_std().unwrap()), held: 0 });
            from_end.write_all(b"after the way back").await.unwrap();
            assert_eq!(passed(&mut way, &mut from, &mut to, &sent).await, 18);
            assert!(matches!(way.road, Road::Copy));
            let mut got = [0; 18];
            to_end.read_exact(&mut got).await.unwrap();
            assert_eq!((&got, sent.get()), (b"after the way back", 18));
        });
    }

    #[test]
    fn bytes_behind_urgent_data_pass_a_spliced_way_and_come_before_the_end() {
        crate::stream::block_on(async {
            let ((from_end, mut from), (mut to, mut to_end)) = (tcp_pair().await, tcp_pair().await);
            let (mut way, sent) = (spliced(), Cell::new(0));
            let sock = socket2::SockRef::from(&from_end);
            sock.send(b"one").unwrap();
            sock.send_out_of_band(b"!").unwrap();
            sock.send(b"two").unwrap();
            sock.shutdown(std::net::Shutdown::Write).unwrap();
            let all = async { while passed(&mut way, &mut from, &mut to, &sent).await > 0 {} };
            tokio::time::timeout(Duration::from_secs(5), all).await.unwrap();
            assert!(matches!((&way.road, &way.end), (Road::Splice(_), Reading::Eof)));
            drop(to);
            let mut got = [0; 6];
            to_end.read_exact(&mut got).await.unwrap();
            assert_eq!((&got, sent.get()), (b"onetwo", 6));
        });
    }

    #[test]
    fn a_spliced_way_fails_on_a_reset_and_waits_when_nothing_comes() {
        crate::stream::block_on(async {
            let ((from_end, mut from), (mut to, _to_end)) = (tcp_pair().await, tcp_pair().await);
            let (mut way, sent) = (spliced(), Cell::new(0));
            assert!(tokio::time::timeout(Duration::from_millis(20), passed(&mut way, &mut from, &mut to, &sent)).await.is_err());
            assert!(matches!(way.road, Road::Splice(_)));
            socket2::SockRef::from(&from_end).set_linger(Some(Duration::ZERO)).unwrap();
            drop(from_end);
            assert_eq!(passed(&mut way, &mut from, &mut to, &sent).await, 0);
            assert!(matches!((&way.road, &way.end), (Road::Splice(_), Reading::Failed)));
        });
    }

    #[test]
    fn a_pipe_under_64_kb_is_not_used_and_is_closed() {
        let (out, into) = rustix::pipe::pipe().unwrap();
        let far = out.try_clone().unwrap();
        rustix::pipe::fcntl_setpipe_size(&into, 4096).unwrap();
        assert!(Conduit::of(out, into).is_none());
        assert_eq!(rustix::io::read(&far, &mut [0; 1]).unwrap(), 0);
        assert!(Conduit::new().is_some());
    }

    #[test]
    fn a_spliced_session_gives_way_after_a_turn() {
        use std::io::Read;
        const SIZE: usize = 64_000_000;
        crate::stream::block_on(async {
            let ((client_end, client), (mut up, up_end)) = (tcp_pair().await, tcp_pair().await);
            let [mut client_end, mut up_end] = [client_end, up_end].map(|s| { let s = s.into_std().unwrap(); s.set_nonblocking(false).unwrap(); s });
            let sending = std::thread::spawn(move || { for _ in 0..SIZE / 1_000_000 { client_end.write_all(&[7; 1_000_000]).unwrap() } });
            let taking = std::thread::spawn(move || { let (mut part, mut all) = (vec![0; 1 << 20], 0); while let Ok(n @ 1..) = up_end.read(&mut part) { all += n } all });
            let (mut client, traffic, most) = (crate::stream::Stream::Tcp(client), Traffic::default(), Cell::new(0));
            {
                let piping = pipe_by((plain, |s| Some(s)), &mut client, &mut up, Duration::from_secs(30), (0, 0), &traffic, (false, BUFFER));
                let mut piping = std::pin::pin!(piping);
                std::future::poll_fn(|cx| {
                    let before = traffic.received.get();
                    let polled = piping.as_mut().poll(cx).map(|_| ());
                    most.set(most.get().max(traffic.received.get() - before));
                    polled
                }).await;
            }
            drop(up);
            sending.join().unwrap();
            assert_eq!(taking.join().unwrap(), SIZE);
            assert!(most.get() < (TURN + PIPE_SIZE) as u64 + THRESHOLD, "{}", most.get());
        });
    }
}
