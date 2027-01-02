use std::any::Any;
use std::sync::{Arc, OnceLock, Weak};
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

struct Counters {
    connections: AtomicU64,
    temp_numbers: AtomicU64,
    stats: [AtomicU64; 7],
}

static COUNTERS: OnceLock<&'static Counters> = OnceLock::new();

#[cfg(test)]
thread_local! {
    static OWN: [std::cell::Cell<i64>; 7] = const { [const { std::cell::Cell::new(0) }; 7] };
}

#[cfg(test)]
pub fn own(s: Stat) -> i64 {
    OWN.with(|own| own[s as usize].get())
}

#[cfg(test)]
fn note(s: Stat, by: i64) {
    let _ = OWN.try_with(|own| own[s as usize].set(own[s as usize].get() + by));
}

pub fn shared<T: Sync>(value: T) -> Result<&'static T, String> {
    let p = zeroed(size_of::<T>())?.cast::<T>();
    unsafe {
        p.write(value);
        Ok(&*p)
    }
}

pub fn zeroed(size: usize) -> Result<*mut libc::c_void, String> {
    let p = unsafe { libc::mmap(std::ptr::null_mut(), size.max(1), libc::PROT_READ | libc::PROT_WRITE, libc::MAP_ANONYMOUS | libc::MAP_SHARED, -1, 0) };
    if p == libc::MAP_FAILED { return Err(format!("mmap(MAP_ANON|MAP_SHARED, {size}) failed ({})", std::io::Error::last_os_error())) }
    Ok(p)
}

type Held = Vec<Arc<dyn Any + Send + Sync>>;

static HELD: std::sync::Mutex<(Held, Held)> = std::sync::Mutex::new((Vec::new(), Vec::new()));

pub fn hold(zone: Arc<dyn Any + Send + Sync>) {
    HELD.lock().unwrap_or_else(std::sync::PoisonError::into_inner).1.push(zone);
}

pub fn taken() {
    let mut held = HELD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    held.0 = std::mem::take(&mut held.1);
}

pub fn refused() {
    HELD.lock().unwrap_or_else(std::sync::PoisonError::into_inner).1.clear();
}

static LOCKS: std::sync::Mutex<Vec<(String, bool, &'static Lock)>> = std::sync::Mutex::new(Vec::new());

#[derive(Debug, Default)]
pub struct Lock {
    owner: AtomicU32,
    taken_from: AtomicU32,
}

pub struct Locked<'a>(&'a Lock);

#[derive(Debug)]
pub struct Owned(&'static Lock);

impl std::ops::Deref for Owned {
    type Target = Lock;
    fn deref(&self) -> &Lock { self.0 }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let mut locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(l) = locks.iter_mut().find(|l| std::ptr::eq(l.2, self.0)) { l.1 = false }
    }
}

impl Lock {
    pub fn shared(name: &str) -> Result<Owned, String> {
        let mut locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = locks.iter().position(|l| !l.1 && l.0 == name).or_else(|| locks.iter().position(|l| !l.1)) {
            locks[i] = (name.to_string(), true, locks[i].2);
            return Ok(Owned(locks[i].2))
        }
        let lock = shared(Lock::default())?;
        locks.push((name.to_string(), true, lock));
        Ok(Owned(lock))
    }

    #[inline]
    pub fn lock(&self) -> Locked<'_> {
        let pid = crate::log::pid();
        if self.owner.compare_exchange_weak(0, pid, Ordering::Acquire, Ordering::Relaxed).is_err() { self.wait(pid) }
        Locked(self)
    }

    #[cold]
    fn wait(&self, pid: u32) {
        for tried in 1u32.. {
            std::thread::yield_now();
            let owner = self.owner.load(Ordering::Relaxed);
            let dead = owner != 0 && tried.is_multiple_of(4096) && ended(owner);
            if (owner == 0 || dead) && self.owner.compare_exchange_weak(owner, pid, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                if dead { self.taken_from.store(owner, Ordering::Relaxed) }
                return
            }
        }
    }

    fn release(&self, pid: u32) -> bool {
        let held = self.owner.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok();
        self.taken_from.compare_exchange(pid, 0, Ordering::Relaxed, Ordering::Relaxed).is_ok() || held
    }
}

impl Drop for Locked<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.owner.store(0, Ordering::Release);
    }
}

fn ended(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
    let mut fields = stat.rsplit(')').next().unwrap_or_default().split_whitespace();
    fields.next() == Some("Z") && fields.nth(16) == Some("1")
}

pub fn release_locks(pid: u32) -> Vec<String> {
    let locks = LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.iter().filter(|(_, used, lock)| lock.release(pid) && *used).map(|(name, ..)| name.clone()).collect()
}

#[cfg(test)]
pub fn hold_locks(pid: u32) {
    for (_, _, lock) in LOCKS.lock().unwrap().iter() { lock.owner.store(pid, Ordering::Relaxed) }
}

#[derive(Debug)]
pub struct Trial(AtomicPtr<libc::c_void>, usize);

impl Trial {
    pub fn new(size: usize) -> Result<Trial, String> {
        Ok(Trial(AtomicPtr::new(zeroed(size)?), size.max(1)))
    }

    pub fn start(&self) -> *mut libc::c_void {
        self.0.load(Ordering::Relaxed)
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let start = self.start();
        unsafe { libc::munmap(start, self.1) };
    }
}

fn fresh() -> Counters {
    Counters { connections: AtomicU64::new(1), temp_numbers: AtomicU64::new(0), stats: Default::default() }
}

pub fn share_counters() -> Result<(), String> {
    let _ = COUNTERS.set(shared(fresh())?);
    Ok(())
}

fn counters() -> &'static Counters {
    COUNTERS.get_or_init(|| Box::leak(Box::new(fresh())))
}

pub fn connection_number() -> u64 {
    counters().connections.fetch_add(1, Ordering::Relaxed)
}

pub fn temp_number(add: u64) -> u64 {
    counters().temp_numbers.fetch_add(add, Ordering::Relaxed) + add
}

pub use twinx_engine::vars::Stat;

pub fn stat(s: Stat) -> u64 {
    counters().stats[s as usize].load(Ordering::Relaxed)
}

pub fn count(s: Stat) {
    counters().stats[s as usize].fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    note(s, 1);
}

pub struct Counted(Stat);

impl Counted {
    pub fn new(s: Stat) -> Counted {
        count(s);
        Counted(s)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        counters().stats[self.0 as usize].fetch_sub(1, Ordering::Relaxed);
        #[cfg(test)]
        note(self.0, -1);
    }
}

#[derive(Default)]
pub struct Phase(Option<Counted>);

impl Phase {
    pub fn reading(&mut self) {
        if self.0.is_none() {
            count(Stat::Requests);
            self.0 = Some(Counted::new(Stat::Reading));
        }
    }

    pub fn done(&mut self) {
        if self.0.take().is_none() { count(Stat::Requests); }
    }

    pub fn writing(&mut self) {
        if self.0.is_none() { count(Stat::Requests); }
        if self.0.as_ref().is_none_or(|h| h.0 == Stat::Reading) { self.0 = Some(Counted::new(Stat::Writing)) }
    }
}

pub fn status_page() -> String {
    let [accepted, handled, requests, active, reading, writing, waiting] = [Stat::Accepted, Stat::Handled, Stat::Requests, Stat::Active, Stat::Reading, Stat::Writing, Stat::Waiting].map(stat);
    format!("Active connections: {active} \nserver accepts handled requests\n {accepted} {handled} {requests} \nReading: {reading} Writing: {writing} Waiting: {waiting} \n")
}

#[cfg(test)]
pub fn last_temp_number() -> u64 {
    counters().temp_numbers.load(Ordering::Relaxed)
}

const SLOT: usize = 256;
pub const REQ_SLOT: usize = 120;
pub const CONN_SLOT: usize = 56;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawKey {
    expire: u64,
    bytes: [u8; 48],
}

#[repr(C)]
struct State {
    keys: [RawKey; 3],
    next: usize,
    used: usize,
    newest: u32,
    oldest: u32,
}

pub struct Zone {
    lock: Owned,
    base: *mut u8,
    #[expect(dead_code)]
    memory: Trial,
    slot: usize,
    slots: usize,
    seed: std::hash::RandomState,
}

struct Parts<'a> {
    state: &'a mut State,
    heads: &'a mut [u32],
    links: &'a mut [u32],
    data: &'a mut [u8],
    slot: usize,
    bucket: &'a dyn Fn(&[u8]) -> usize,
}

unsafe impl Sync for Zone {}
unsafe impl Send for Zone {}

impl std::fmt::Debug for Zone {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Zone({})", self.slots)
    }
}

const HEAD: usize = 64;
const DEAD: u32 = 0;
const LAST: u32 = 1;
const FIRST: u32 = 2;
const REST: u32 = u32::MAX;
const EVICTED: usize = 5;
const FORCED: usize = 2;

static ZONES: std::sync::Mutex<Vec<(String, u64, usize, Weak<Zone>)>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub fn holding() -> impl Sized {
    ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn zone(name: &str, size: u64) -> Result<Arc<Zone>, String> {
    zone_of(name, size, SLOT)
}

pub fn zone_of(name: &str, size: u64, slot: usize) -> Result<Arc<Zone>, String> {
    let mut zones = ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(z) = zones.iter().filter(|z| z.0 == name && z.1 == size && z.2 == slot).find_map(|z| z.3.upgrade()) {
        hold(z.clone());
        return Ok(z)
    }
    let len = size as usize;
    let slots = len.saturating_sub(HEAD + size_of::<State>()) / (slot + 8);
    let memory = Trial::new(len)?;
    let z = Arc::new(Zone { lock: Lock::shared(name.rsplit(' ').next().unwrap_or(name))?, base: memory.start().cast(), memory, slot, slots, seed: std::hash::RandomState::new() });
    zones.retain(|z| z.3.strong_count() > 0);
    zones.push((name.to_string(), size, slot, Arc::downgrade(&z)));
    hold(z.clone());
    Ok(z)
}

fn needed(slot: usize, key: &[u8], value: &[u8]) -> usize {
    (12 + key.len() + value.len()).div_ceil(slot)
}

fn followed(link: u32) -> Option<usize> {
    link.checked_sub(FIRST).map(|i| i as usize)
}

impl Parts<'_> {
    fn lengths(&self, i: usize) -> (usize, usize) {
        let e = &self.data[i * self.slot..];
        (usize::from(u16::from_le_bytes([e[8], e[9]])), usize::from(u16::from_le_bytes([e[10], e[11]])))
    }

    fn key(&self, i: usize) -> &[u8] {
        &self.data[i * self.slot + 12..][..self.lengths(i).0]
    }

    fn value(&self, i: usize) -> &[u8] {
        let (key, value) = self.lengths(i);
        &self.data[i * self.slot + 12 + key..][..value]
    }

    fn expire(&self, i: usize) -> u64 {
        u64::from_le_bytes(self.data[i * self.slot..][..8].try_into().unwrap())
    }

    fn find(&self, bucket: usize, key: &[u8]) -> Option<usize> {
        std::iter::successors(followed(*self.heads.get(bucket)?), |&i| followed(self.links[i])).find(|&i| self.key(i) == key)
    }

    fn unlink(&mut self, i: usize) {
        let bucket = (self.bucket)(self.key(i));
        let (this, next) = (i as u32 + FIRST, std::mem::replace(&mut self.links[i], DEAD));
        if self.heads[bucket] == this {
            self.heads[bucket] = next;
            return;
        }
        let mut at = followed(self.heads[bucket]);
        while let Some(j) = at {
            if self.links[j] == this {
                self.links[j] = next;
                return;
            }
            at = followed(self.links[j]);
        }
    }

    fn clear(&mut self, slots: std::ops::Range<usize>) {
        for i in slots {
            if self.links[i] != DEAD { self.unlink(i) }
        }
    }

    fn remove(&mut self, i: usize) {
        let n = self.held(i);
        self.unlink(i);
        self.links[i..i + n].fill(DEAD);
        self.state.used -= n;
        self.state.next = i;
    }

    fn write(&mut self, i: usize, key: &[u8], value: &[u8], expire: u64) {
        let e = &mut self.data[i * self.slot..];
        e[..8].copy_from_slice(&expire.to_le_bytes());
        e[8..10].copy_from_slice(&(key.len() as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(value.len() as u16).to_le_bytes());
        e[12..12 + key.len()].copy_from_slice(key);
        e[12 + key.len()..12 + key.len() + value.len()].copy_from_slice(value);
    }

    fn held(&self, i: usize) -> usize {
        needed(self.slot, self.key(i), self.value(i))
    }

    fn order(&mut self, i: usize) -> [&mut [u8]; 2] {
        let (newer, older) = self.data[i * self.slot..][..8].split_at_mut(4);
        [newer, older]
    }

    fn detach(&mut self, i: usize) {
        let [newer, older] = self.order(i).map(|b| u32::from_le_bytes((&*b).try_into().unwrap()));
        match followed(newer) {
            Some(j) => self.order(j)[1].copy_from_slice(&older.to_le_bytes()),
            None => self.state.newest = older,
        }
        match followed(older) {
            Some(j) => self.order(j)[0].copy_from_slice(&newer.to_le_bytes()),
            None => self.state.oldest = newer,
        }
    }

    fn attach(&mut self, i: usize) {
        let (this, older) = (i as u32 + FIRST, self.state.newest);
        let [a, b] = self.order(i);
        a.copy_from_slice(&DEAD.to_le_bytes());
        b.copy_from_slice(&older.to_le_bytes());
        match followed(older) {
            Some(j) => self.order(j)[0].copy_from_slice(&this.to_le_bytes()),
            None => self.state.oldest = this,
        }
        self.state.newest = this;
    }

    fn renew(&mut self, i: usize) {
        if self.state.newest != i as u32 + FIRST {
            self.detach(i);
            self.attach(i);
        }
    }

    fn room(&self, n: usize) -> Option<usize> {
        let (slots, next) = (self.links.len(), self.state.next);
        if self.state.used + n > slots { return None }
        let run = |range: std::ops::Range<usize>| {
            let mut free = 0;
            for i in range {
                free = if self.links[i] == DEAD { free + 1 } else { 0 };
                if free == n { return Some(i + 1 - n) }
            }
            None
        };
        run(next..slots).or_else(|| run(0..(next + n - 1).min(slots)))
    }

    fn beside(&self, i: usize, n: usize) -> Option<usize> {
        let start = i - self.links[..i].iter().rev().take(n).take_while(|&&l| l == DEAD).count();
        (self.links[start..].iter().take(n).take_while(|&&l| l == DEAD).count() == n).then_some(start)
    }

    fn evict(&mut self, n: usize, idle: impl Fn(&[u8]) -> bool) -> Option<usize> {
        for turn in 0..EVICTED {
            let i = followed(self.state.oldest)?;
            if turn != FORCED && !idle(self.value(i)) { continue }
            self.detach(i);
            self.remove(i);
            if let Some(at) = self.beside(i, n) { return Some(at) }
        }
        None
    }

    fn insert(&mut self, at: usize, bucket: usize, key: &[u8], value: &[u8]) {
        let n = needed(self.slot, key, value);
        self.write(at, key, value, 0);
        self.links[at] = self.heads[bucket].max(LAST);
        self.links[at + 1..at + n].fill(REST);
        self.heads[bucket] = at as u32 + FIRST;
        self.state.used += n;
        self.state.next = at + n;
    }

    fn stays(&self, i: usize, n: usize) -> bool {
        let (slots, held) = (self.links.len(), self.held(i));
        let age = (self.state.next + slots - i - 1) % slots + 1;
        n <= held && age <= held.max(slots / 16)
    }

    fn store(&mut self, found: Option<usize>, bucket: usize, (key, value, expire): (&[u8], &[u8], u64)) {
        let (n, slots) = (needed(self.slot, key, value), self.links.len());
        if let Some(i) = found {
            if self.stays(i, n) { return self.write(i, key, value, expire) }
            self.unlink(i);
        }
        if self.state.next + n > slots {
            self.clear(self.state.next..slots);
            self.state.next = 0;
        }
        let at = self.state.next;
        self.clear(at..at + n);
        self.write(at, key, value, expire);
        self.links[at] = self.heads[bucket].max(LAST);
        self.heads[bucket] = at as u32 + FIRST;
        self.state.next = at + n;
    }
}

impl Zone {
    fn bucket(&self, key: &[u8]) -> usize {
        use std::hash::BuildHasher;
        ((u128::from(self.seed.hash_one(key)) * self.slots as u128) >> 64) as usize
    }

    fn fits(&self, key: &[u8], value: &[u8]) -> bool {
        needed(self.slot, key, value) <= self.slots && key.len() <= usize::from(u16::MAX) && value.len() <= usize::from(u16::MAX)
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Parts) -> R) -> R {
        let _locked = self.lock.lock();
        unsafe {
            let index = self.base.add(HEAD + size_of::<State>()).cast::<u32>();
            f(&mut Parts {
                state: &mut *self.base.add(HEAD).cast::<State>(),
                heads: std::slice::from_raw_parts_mut(index, self.slots),
                links: std::slice::from_raw_parts_mut(index.add(self.slots), self.slots),
                data: std::slice::from_raw_parts_mut(index.add(2 * self.slots).cast::<u8>(), self.slot * self.slots),
                slot: self.slot,
                bucket: &|key| self.bucket(key),
            })
        }
    }

    pub fn put(&self, key: &[u8], value: &[u8], expire: u64) -> bool {
        if !self.fits(key, value) { return false }
        let bucket = self.bucket(key);
        self.locked(|p| p.store(p.find(bucket, key), bucket, (key, value, expire)));
        true
    }

    pub fn update<const N: usize>(&self, key: &[u8], change: impl FnOnce(Option<[u8; N]>) -> Option<[u8; N]>, idle: impl Fn(&[u8]) -> bool) -> bool {
        let bucket = self.bucket(key);
        self.locked(|p| {
            let found = p.find(bucket, key);
            if let Some(i) = found { p.renew(i) }
            let Some(value) = change(found.and_then(|i| p.value(i).try_into().ok())) else { return true };
            if let Some(i) = found {
                let at = i * p.slot + 12 + key.len();
                p.data[at..at + N].copy_from_slice(&value);
                return true;
            }
            let n = needed(self.slot, key, &value);
            let kept = if n > 1 { self.slots / 16 } else { 0 };
            let free = if p.state.used + kept > self.slots { p.beside(p.state.next, n) } else { p.room(n) };
            let Some(at) = free.or_else(|| p.evict(n, idle)) else { return false };
            p.insert(at, bucket, key, &value);
            p.attach(at);
            true
        })
    }

    pub fn count(&self, key: &[u8], up: bool, max: u32) -> bool {
        if !self.fits(key, &[0; 4]) { return false }
        let bucket = self.bucket(key);
        self.locked(|p| {
            let Some(i) = p.find(bucket, key) else {
                let at = if up && max > 0 { p.room(needed(self.slot, key, &[0; 4])) } else { None };
                if let Some(at) = at { p.insert(at, bucket, key, &1u32.to_le_bytes()) }
                return !up || at.is_some();
            };
            let n = u32::from_le_bytes(p.value(i).try_into().unwrap());
            if up && n >= max { return false }
            if !up && n <= 1 {
                p.remove(i);
                return true;
            }
            let at = i * p.slot + 12 + key.len();
            p.data[at..at + 4].copy_from_slice(&(if up { n + 1 } else { n - 1 }).to_le_bytes());
            true
        })
    }

    pub fn get(&self, key: &[u8], now: u64) -> Option<Vec<u8>> {
        let bucket = self.bucket(key);
        self.locked(|p| p.find(bucket, key).filter(|&i| p.expire(i) >= now).map(|i| p.value(i).to_vec()))
    }

    pub fn ticket_keys(&self, now: u64, expire: u64, fresh: impl Fn() -> Option<[u8; 48]>) -> Option<[[u8; 48]; 3]> {
        self.locked(|p| {
            let k = &mut p.state.keys;
            if k[0].expire == 0 {
                k[0] = RawKey { expire, bytes: fresh()? };
                k[2] = k[0];
            }
            if k[1].expire < now {
                k[1] = k[0];
                k[0] = k[2];
                k[2] = RawKey { expire: 0, bytes: fresh()? };
            }
            k[0].expire = k[0].expire.max(expire);
            Some(k.map(|k| k.bytes))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_reads_then_writes() {
        let mut phase = Phase::default();
        let state = |p: &Phase| p.0.as_ref().map(|c| c.0);
        assert_eq!(state(&phase), None);
        phase.reading();
        assert_eq!(state(&phase), Some(Stat::Reading));
        phase.reading();
        phase.writing();
        assert_eq!(state(&phase), Some(Stat::Writing));
        let mut direct = Phase::default();
        direct.writing();
        assert_eq!(state(&direct), Some(Stat::Writing));
    }

    #[test]
    fn status_page_lists_every_counter() {
        let page = status_page();
        let lines: Vec<&str> = page.split_inclusive('\n').collect();
        assert_eq!(lines.len(), 4, "{page:?}");
        assert!(lines[0].starts_with("Active connections: ") && lines[0].ends_with(" \n"));
        assert_eq!(lines[1], "server accepts handled requests\n");
        assert_eq!(lines[2].split(' ').filter(|n| n.parse::<u64>().is_ok()).count(), 3);
        let words: Vec<&str> = lines[3].split(' ').collect();
        assert_eq!((words[0], words[2], words[4], words[6]), ("Reading:", "Writing:", "Waiting:", "\n"));
    }

    fn made(name: &str, slots: usize) -> Arc<Zone> {
        let z = zone(name, (HEAD + size_of::<State>() + slots * (SLOT + 8)) as u64).unwrap();
        assert_eq!(z.slots, slots);
        z
    }

    fn check(z: &Zone) {
        z.locked(|p| {
            let mut reached = 0;
            for bucket in 0..p.heads.len() {
                let mut at = followed(p.heads[bucket]);
                while let Some(i) = at {
                    assert_eq!((p.bucket)(p.key(i)), bucket);
                    let n = p.held(i);
                    assert!(i + n <= p.links.len() && p.links[i + 1..i + n].iter().all(|&l| l == DEAD));
                    reached += 1;
                    assert!(reached <= p.links.len());
                    at = followed(p.links[i]);
                }
            }
            assert_eq!(reached, p.links.iter().filter(|&&l| l != DEAD).count());
        });
    }

    fn next(z: &Zone) -> usize {
        z.locked(|p| p.state.next)
    }

    #[test]
    fn a_wrapped_ring_drops_the_entries_it_overwrites() {
        let z = made("zone wrap", 8);
        for i in 0..8u8 { assert!(z.put(&[i], &[i], 9)) }
        assert!((0..8u8).all(|i| z.get(&[i], 9) == Some(vec![i])));
        assert!(z.put(b"new", b"n", 9));
        check(&z);
        assert_eq!((z.get(&[0], 9), z.get(&[1], 9), z.get(b"new", 9), z.get(b"new", 10)), (None, Some(vec![1]), Some(b"n".to_vec()), None));
        assert!(z.put(b"wide", &[7; 3 * SLOT], 9));
        check(&z);
        assert_eq!([1, 2, 3, 4, 5].map(|i| z.get(&[i], 9).is_some()), [false, false, false, false, true]);
        assert!(z.put(b"end", &[8; 3 * SLOT], 9));
        check(&z);
        assert_eq!((next(&z), z.get(b"wide", 9), z.get(b"end", 9).map(|v| v.len()), z.get(&[5], 9)), (4, None, Some(3 * SLOT), None));
        assert!(!z.put(b"big", &[0; 8 * SLOT], 9));
        assert!(z.put(b"all", &[1; 8 * SLOT - 15], 9));
        check(&z);
        assert_eq!((z.get(b"all", 9).map(|v| v.len()), z.get(b"end", 9)), (Some(8 * SLOT - 15), None));
    }

    #[test]
    fn an_entry_is_updated_in_place_while_it_is_recent() {
        let z = made("zone place", 64);
        for i in 0..200u32 { assert!(z.put(b"k", &i.to_le_bytes(), 9)) }
        assert_eq!(next(&z), 1);
        assert!(z.put(b"w", &[1; 600], 9) && z.put(b"w", &[2; 10], 9));
        assert_eq!((next(&z), z.get(b"w", 9)), (4, Some(vec![2; 10])));
        assert!(z.put(b"w", &[3; 600], 9));
        assert_eq!((next(&z), z.get(b"w", 9)), (7, Some(vec![3; 600])));
        assert!(z.put(b"k", b"moved", 9));
        assert_eq!((next(&z), z.get(b"k", 9)), (8, Some(b"moved".to_vec())));
        for i in 0..1000u32 { assert!(z.put(&i.to_le_bytes(), b"x", 9) && z.put(b"k", b"moved", 9)) }
        assert_eq!(z.get(b"k", 9), Some(b"moved".to_vec()));
        check(&z);
    }

    #[test]
    fn keys_of_one_bucket_are_told_apart() {
        let z = made("zone bucket", 32);
        let keys: Vec<[u8; 4]> = (0u32..).map(u32::to_le_bytes).filter(|k| z.bucket(k) == 5).take(6).collect();
        for k in &keys { assert!(z.put(k, k, 9)) }
        assert!(z.put(b"other", b"", 9));
        for gone in [2, 0, 5] {
            z.locked(|p| { let i = p.find(5, &keys[gone]).unwrap(); p.unlink(i) });
            check(&z);
            assert_eq!(z.get(&keys[gone], 9), None);
        }
        assert_eq!([1, 3, 4].map(|i| z.get(&keys[i], 9)), [1, 3, 4].map(|i| Some(keys[i].to_vec())));
    }

    fn limits(name: &str, slot: usize, slots: usize) -> Arc<Zone> {
        let z = zone_of(name, (HEAD + size_of::<State>() + slots * (slot + 8)) as u64, slot).unwrap();
        assert_eq!(z.slots, slots);
        z
    }

    fn check_limits(z: &Zone, ordered: bool) {
        z.locked(|p| {
            let mut covered = vec![false; p.links.len()];
            let mut entries = 0;
            for bucket in 0..p.heads.len() {
                let mut at = followed(p.heads[bucket]);
                while let Some(i) = at {
                    assert_eq!((p.bucket)(p.key(i)), bucket);
                    for (j, c) in covered[i..i + p.held(i)].iter_mut().enumerate() {
                        assert!(!std::mem::replace(c, true) && (j == 0 || p.links[i + j] == REST));
                    }
                    entries += 1;
                    at = followed(p.links[i]);
                }
            }
            assert!(covered.iter().zip(p.links.iter()).all(|(&c, &l)| c == (l != DEAD)));
            assert_eq!(p.state.used, covered.iter().filter(|&&c| c).count());
            if !ordered { return }
            let (mut at, mut last, mut listed) = (p.state.newest, DEAD, 0);
            while let Some(i) = followed(at) {
                let [newer, older] = p.order(i).map(|b| u32::from_le_bytes((&*b).try_into().unwrap()));
                assert_eq!(newer, last);
                (last, at, listed) = (at, older, listed + 1);
                assert!(listed <= entries);
            }
            assert_eq!((listed, p.state.oldest), (entries, last));
        });
    }

    #[test]
    fn a_count_lives_while_it_is_held_and_a_full_zone_refuses() {
        let z = limits("zone count", CONN_SLOT, 8);
        assert_eq!([(true, 2), (true, 2), (true, 2)].map(|(up, max)| z.count(b"a", up, max)), [true, true, false]);
        for i in 0..200u32 {
            assert!(z.count(&i.to_le_bytes(), true, 1) && !z.count(&i.to_le_bytes(), true, 1));
            assert!(i == 0 || z.count(&(i - 1).to_le_bytes(), false, 0));
            check_limits(&z, false);
        }
        assert!(!z.count(b"a", true, 2) && z.count(&199u32.to_le_bytes(), false, 0));
        assert!((0..7u8).all(|i| z.count(&[i], true, 1)) && !z.count(b"new", true, 1));
        assert!(z.count(&[3], false, 0) && z.count(&[5], false, 0) && !z.count(&[9; 60], true, 1) && z.count(b"new", true, 1));
        assert!(z.count(&[4], false, 0) && z.count(&[9; 60], true, 1) && !z.count(b"a", true, 2));
        check_limits(&z, false);
        assert!(z.count(b"a", false, 0) && z.count(b"a", false, 0) && z.count(b"a", false, 0));
        assert_eq!(z.get(b"a", 0), None);
        let none = zone("zone of no slots", 300).unwrap();
        assert!(!none.count(b"a", true, 1) && !none.put(b"a", b"", 0) && none.get(b"a", 0).is_none());
        assert!(!none.update::<1>(b"a", |v| { assert_eq!(v, None); Some([1]) }, |_| false));
    }

    #[test]
    fn a_full_zone_forgets_the_entry_used_longest_ago() {
        let z = limits("zone oldest", REQ_SLOT, 8);
        let set = |k: &[u8]| z.update::<16>(k, |_| Some([1; 16]), |_| false);
        for i in 0..8u8 { assert!(set(&[i])) }
        for i in 8..200u8 {
            z.update::<16>(&[0], |v| { assert_eq!(v, Some([1; 16])); None }, |_| false);
            assert!(set(&[i]));
            check_limits(&z, true);
            assert!(z.get(&[i - 6], 0).is_some() && z.get(&[i - 7], 0).is_none());
        }
    }

    #[test]
    fn a_full_zone_removes_a_few_entries_at_most_for_a_new_key() {
        let z = limits("zone few", REQ_SLOT, 32);
        let set = |k: &[u8], idle: bool| z.update::<16>(k, |_| Some([1; 16]), |_| idle);
        let held = |k: u8| z.get(&[k], 0).is_some();
        let used: Vec<u8> = (0..32u8).map(|i| i * 5 % 32).collect();
        for i in 0..32u8 { assert!(set(&[i], false)) }
        for &i in &used { assert!(set(&[i], false)) }
        assert!(!set(&[7; 1000], false) && z.get(&[7; 1000], 0).is_none());
        check_limits(&z, true);
        assert_eq!(used.iter().map(|&i| held(i)).collect::<Vec<_>>(), (0..32).map(|n| n >= 1).collect::<Vec<_>>());
        assert!(set(b"short", false) && used[1..].iter().all(|&i| held(i)));
        assert!(set(b"other", false) && !held(used[1]) && used[2..].iter().all(|&i| held(i)));
        check_limits(&z, true);
        assert!(!set(&[7; 1000], true));
        check_limits(&z, true);
        assert_eq!(used.iter().map(|&i| held(i)).collect::<Vec<_>>(), (0..32).map(|n| n >= 2 + EVICTED).collect::<Vec<_>>());
        assert!(!set(&[7; 32 * REQ_SLOT], false) && !held(used[7]) && used[8..].iter().all(|&i| held(i)));
        check_limits(&z, true);
    }

    #[test]
    fn a_long_key_takes_the_room_of_the_oldest_long_key() {
        let z = limits("zone long", REQ_SLOT, 32);
        for i in 0..100u8 {
            assert!(z.update::<16>(&[i; 300], |_| Some([1; 16]), |_| false));
            check_limits(&z, true);
        }
        assert!((92..100u8).all(|i| z.get(&[i; 300], 0).is_some()));
    }

    #[test]
    fn limits_are_kept_as_a_map_keeps_them_while_there_is_room() {
        let (counts, rates) = (limits("zone random counts", CONN_SLOT, 600), limits("zone random rates", REQ_SLOT, 600));
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n };
        let mut model = std::collections::HashMap::<Vec<u8>, u32>::new();
        for step in 0..6000u32 {
            let id = random(200);
            let key = [&id.to_le_bytes()[..], &vec![b'k'; if id % 9 == 0 { 100 } else { 0 }]].concat();
            let (up, n) = (random(2) == 0, model.get(&key).copied().unwrap_or(0));
            assert_eq!(counts.count(&key, up, 3), !up || n < 3, "step {step}");
            let n = if up { (n + 1).min(3) } else { n.saturating_sub(1) };
            if n == 0 { model.remove(&key); } else { model.insert(key.clone(), n); }
            assert_eq!(counts.get(&key, 0), (n > 0).then(|| n.to_le_bytes().to_vec()));
            assert!(rates.update::<16>(&key, |_| Some([step as u8; 16]), |_| false));
            assert_eq!(rates.get(&key, 0), Some(vec![step as u8; 16]));
            if step % 16 == 0 {
                check_limits(&counts, false);
                check_limits(&rates, true);
                assert!(model.iter().all(|(k, n)| counts.get(k, 0) == Some(n.to_le_bytes().to_vec()) && rates.get(k, 0).is_some()));
            }
        }
    }

    #[test]
    fn a_zone_answers_as_a_map_does_until_the_ring_comes_round() {
        for (name, slots, keys) in [("zone random few", 8192usize, 40u64), ("zone random many", 64, 200)] {
            let z = made(name, slots);
            let mut seed = 0x9e37_79b9_7f4a_7c15u64;
            let mut random = |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n };
            let mut model = std::collections::HashMap::<Vec<u8>, (Vec<u8>, usize)>::new();
            let (mut stored, mut forgotten) = (0usize, 0);
            for step in 0..6000 {
                let id = random(keys);
                let key = [&id.to_le_bytes()[..], &vec![b'k'; if id % 9 == 0 { 300 } else { 0 }]].concat();
                let got = z.get(&key, 0);
                if got.is_none() {
                    if let Some((_, at)) = model.remove(&key) {
                        forgotten += 1;
                        assert!(stored - at > slots - slots / 16 - 8, "{name}: step {step} lost an entry after {} slots", stored - at);
                    }
                }
                assert_eq!(got.as_ref(), model.get(&key).map(|m| &m.0), "{name}: step {step}");
                let value = vec![step as u8; random(if id % 5 == 0 { 700 } else { 30 }) as usize];
                assert!(z.put(&key, &value, 1));
                stored += needed(SLOT, &key, &value);
                model.insert(key, (value, stored));
                if step % 16 == 0 { check(&z) }
            }
            check(&z);
            assert_eq!(forgotten > 0, slots == 64, "{name}");
        }
    }

    fn zombie() -> std::process::Child {
        let child = std::process::Command::new("true").spawn().unwrap();
        while !ended(child.id()) { std::thread::yield_now() }
        child
    }

    #[test]
    fn the_lock_of_a_dead_process_is_released_when_it_is_reaped() {
        let z = limits("zone reaped", CONN_SLOT, 8);
        let mut dead = zombie();
        z.lock.owner.store(dead.id(), Ordering::Relaxed);
        dead.wait().unwrap();
        assert!(release_locks(dead.id() ^ 1 << 30).is_empty());
        assert_eq!(z.lock.owner.load(Ordering::Relaxed), dead.id());
        assert_eq!(release_locks(dead.id()), ["reaped"]);
        assert!(z.count(b"a", true, 1) && release_locks(dead.id()).is_empty());
    }

    #[test]
    fn the_lock_of_a_dead_process_is_taken_over_before_it_is_reaped() {
        let z = limits("zone taken over", CONN_SLOT, 8);
        let mut dead = zombie();
        z.lock.owner.store(dead.id(), Ordering::Relaxed);
        assert!(z.count(b"a", true, 1));
        assert_eq!(z.lock.owner.load(Ordering::Relaxed), 0);
        dead.wait().unwrap();
        assert_eq!(release_locks(dead.id()), ["over"]);
        assert!(!ended(std::process::id()));
    }

    #[test]
    fn processes_share_the_counts_of_a_zone() {
        let z = limits("zone processes", CONN_SLOT, 32);
        let children: Vec<libc::pid_t> = (0..3u8).map(|c| match unsafe { libc::fork() } {
            0 => {
                for i in 0..2000u32 {
                    z.count(b"all", true, u32::MAX);
                    z.count(&[c, i as u8 % 4], true, 9);
                    z.count(&[c, i as u8 % 4], false, 0);
                }
                unsafe { libc::_exit(0) }
            }
            pid => pid,
        }).collect();
        for pid in children {
            let mut status = 1;
            assert_eq!((unsafe { libc::waitpid(pid, &mut status, 0) }, status), (pid, 0));
        }
        assert_eq!(z.get(b"all", 0), Some(6000u32.to_le_bytes().to_vec()));
        check_limits(&z, false);
    }
}
