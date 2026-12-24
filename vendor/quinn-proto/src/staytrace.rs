use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Trace {
    pub made: Instant,
    pub state: &'static str,
    pub remote: SocketAddr,
    pub received: Option<Instant>,
    pub sent: Option<Instant>,
    pub authed_at: Option<Instant>,
    pub authed: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub local: u64,
    pub peer: u64,
    pub negotiated: Option<Duration>,
    pub idle: Option<Instant>,
    pub close: Option<Instant>,
    pub next: Option<Instant>,
    pub rtt: Duration,
    pub pto: Duration,
    pub pto_count: u32,
    pub blocked: bool,
    pub space: String,
    pub handshaking: bool,
    pub last_in: usize,
    pub in_flight: u64,
    pub noted: Option<Instant>,
    pub timers: Vec<(String, Instant)>,
}

static ALL: Mutex<BTreeMap<u64, Trace>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU64 = AtomicU64::new(0);

pub fn all() -> Vec<(u64, Trace)> {
    ALL.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect()
}

pub(crate) struct Guard(u64);

impl Guard {
    pub(crate) fn new(remote: SocketAddr) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let t = Trace { made: Instant::now(), state: "new", remote, received: None, sent: None, authed_at: None, authed: 0, packets_in: 0, packets_out: 0, local: 0, peer: 0, negotiated: None, idle: None, close: None, next: None, rtt: Duration::ZERO, pto: Duration::ZERO, pto_count: 0, blocked: false, space: String::new(), handshaking: true, last_in: 0, in_flight: 0, noted: None, timers: Vec::new() };
        ALL.lock().unwrap().insert(id, t);
        Self(id)
    }

    pub(crate) fn with(&self, f: impl FnOnce(&mut Trace)) {
        if let Some(t) = ALL.lock().unwrap().get_mut(&self.0) { f(t) }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        ALL.lock().unwrap().remove(&self.0);
    }
}
