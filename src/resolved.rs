use std::cell::RefCell;
use std::fmt::Display;
use std::net::SocketAddr;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use crate::resolver::{Resolver, Service};

pub type Found<W> = (SocketAddr, W, bool);
type Known<W> = Vec<Option<Vec<Found<W>>>>;

pub trait Weight: Copy + Ord + Display + FromStr + From<u16> + 'static {}

impl Weight for i64 {}
impl Weight for u64 {}

#[derive(Clone, Copy)]
pub struct Name<'a, W> {
    pub host: &'a str,
    pub port: u16,
    pub service: Option<&'a str>,
    pub weight: W,
}

pub fn same<W: Weight>(a: &[Found<W>], b: &[Found<W>]) -> bool {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort();
    b.sort();
    a == b
}

pub trait Resolved: Sized + 'static {
    type Weight: Weight;

    fn name(&self) -> &str;
    fn names(&self) -> Vec<Name<'_, Self::Weight>>;
    fn resolver(&self) -> Option<(Arc<Resolver>, Duration)>;
    fn memory(&self) -> Option<&crate::shm::Zone>;
    fn resolved(&self) -> &RwLock<Option<Arc<Self>>>;
    fn has_backups(&self) -> bool;
    fn with(&self, resolved: &[Vec<Found<Self::Weight>>]) -> Self;

    fn keep_resolved(self: &Arc<Self>, log: bool) -> Vec<tokio::task::JoinHandle<()>> {
        let Some((resolver, timeout)) = self.resolver() else { return Vec::new() };
        let known: Known<Self::Weight> = self.names().iter().map(|r| self.remembered(r)).collect();
        if known.iter().any(Option::is_some) { self.publish(&known) }
        let count = known.len();
        let known = Rc::new(RefCell::new(known));
        (0..count).map(|i| crate::clock::spawn_local(self.clone().keep_name(i, (resolver.clone(), timeout, log), known.clone()))).collect()
    }

    async fn keep_name(self: Arc<Self>, i: usize, (resolver, timeout, log): (Arc<Resolver>, Duration, bool), known: Rc<RefCell<Known<Self::Weight>>>) {
        let r = &self.names()[i];
        loop {
            let (found, until) = self.lookup(&resolver, r, timeout, log).await;
            if let Some(found) = found.filter(|f| known.borrow()[i].as_deref().is_none_or(|k| !same(k, f))) {
                self.remember(r, &found);
                known.borrow_mut()[i] = Some(found);
                self.publish(&known.borrow());
            }
            let next = until.min(Instant::now() + Duration::from_secs(3600));
            tokio::time::sleep_until(next.max(Instant::now() + Duration::from_secs(1)).into()).await;
        }
    }

    async fn lookup(&self, resolver: &Resolver, r: &Name<'_, Self::Weight>, timeout: Duration, log: bool) -> (Option<Vec<Found<Self::Weight>>>, Instant) {
        let Some(service) = r.service else {
            let (addrs, until) = resolver.renew(r.host, timeout, log).await;
            return (addrs.map(|a| a.into_iter().map(|ip| (SocketAddr::new(ip, r.port), r.weight, false)).collect()), until)
        };
        let (services, until) = resolver.service(&crate::resolver::service_name(service, r.host), timeout, log.then_some((service, r.host))).await;
        (services.map(|s| self.served(r, s)), until)
    }

    fn served(&self, r: &Name<'_, Self::Weight>, services: Vec<Service>) -> Vec<Found<Self::Weight>> {
        let backups = self.has_backups();
        let first = services.iter().map(|s| s.2).min().unwrap_or_default();
        let weight = |w: u16| if r.weight != Self::Weight::from(1u16) { r.weight } else { Self::Weight::from(w) };
        services.into_iter().filter(|s| backups || s.2 == first).map(|(addr, w, priority)| (addr, weight(w), priority != first)).collect()
    }

    fn publish(&self, known: &[Option<Vec<Found<Self::Weight>>>]) {
        let resolved: Vec<Vec<Found<Self::Weight>>> = known.iter().map(|a| a.clone().unwrap_or_default()).collect();
        *self.resolved().write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(self.with(&resolved)));
    }

    fn memory_key(&self, r: &Name<'_, Self::Weight>) -> Vec<u8> {
        format!("{}\0{}\0{}", self.name(), r.host, r.service.unwrap_or_default()).into_bytes()
    }

    fn remembered(&self, r: &Name<'_, Self::Weight>) -> Option<Vec<Found<Self::Weight>>> {
        let value = String::from_utf8(self.memory()?.get(&self.memory_key(r), 0)?).ok()?;
        value.split_whitespace().map(|e| {
            let mut parts = e.split(',');
            let (addr, weight, backup) = (parts.next()?.parse::<SocketAddr>().ok()?, parts.next()?.parse().ok()?, parts.next()? == "1");
            Some(match r.service { None => (SocketAddr::new(addr.ip(), r.port), r.weight, false), Some(_) => (addr, weight, backup) })
        }).collect()
    }

    fn remember(&self, r: &Name<'_, Self::Weight>, found: &[Found<Self::Weight>]) {
        let Some(memory) = self.memory() else { return };
        let value = found.iter().map(|(addr, weight, backup)| format!("{addr},{weight},{}", u8::from(*backup))).collect::<Vec<_>>().join(" ");
        memory.put(&self.memory_key(r), value.as_bytes(), u64::MAX);
    }
}
