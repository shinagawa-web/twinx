use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

struct Counters {
    connections: AtomicU64,
    temp_numbers: AtomicU64,
    stats: [AtomicU64; 7],
}

static COUNTERS: OnceLock<&'static Counters> = OnceLock::new();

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

pub struct Trial(*mut libc::c_void, usize);

impl Trial {
    pub fn new(size: usize) -> Result<Trial, String> {
        Ok(Trial(zeroed(size)?, size.max(1)))
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0, self.1) };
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
}

pub struct Zone {
    base: *mut u8,
    slots: usize,
    seed: std::hash::RandomState,
}

struct Parts<'a> {
    state: &'a mut State,
    heads: &'a mut [u32],
    links: &'a mut [u32],
    data: &'a mut [u8],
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

static ZONES: std::sync::Mutex<Vec<(String, u64, &'static Zone)>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub fn holding() -> impl Sized {
    ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn zone(name: &str, size: u64) -> Result<&'static Zone, String> {
    let mut zones = ZONES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(z) = zones.iter().find(|z| z.0 == name && z.1 == size) { return Ok(z.2) }
    let len = size as usize;
    let slots = len.saturating_sub(HEAD + size_of::<State>()) / (SLOT + 8);
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_ANONYMOUS | libc::MAP_SHARED, -1, 0) };
    if p == libc::MAP_FAILED { return Err(format!("mmap(MAP_ANON|MAP_SHARED, {len}) failed ({})", std::io::Error::last_os_error())) }
    let z: &'static Zone = Box::leak(Box::new(Zone { base: p.cast(), slots, seed: std::hash::RandomState::new() }));
    zones.push((name.to_string(), size, z));
    Ok(z)
}

fn needed(key: &[u8], value: &[u8]) -> usize {
    (12 + key.len() + value.len()).div_ceil(SLOT)
}

fn followed(link: u32) -> Option<usize> {
    link.checked_sub(FIRST).map(|i| i as usize)
}

impl Parts<'_> {
    fn lengths(&self, i: usize) -> (usize, usize) {
        let e = &self.data[i * SLOT..];
        (usize::from(u16::from_le_bytes([e[8], e[9]])), usize::from(u16::from_le_bytes([e[10], e[11]])))
    }

    fn key(&self, i: usize) -> &[u8] {
        &self.data[i * SLOT + 12..][..self.lengths(i).0]
    }

    fn value(&self, i: usize) -> &[u8] {
        let (key, value) = self.lengths(i);
        &self.data[i * SLOT + 12 + key..][..value]
    }

    fn expire(&self, i: usize) -> u64 {
        u64::from_le_bytes(self.data[i * SLOT..][..8].try_into().unwrap())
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
        let n = needed(self.key(i), self.value(i));
        self.unlink(i);
        if i + n == self.state.next { self.state.next = i }
    }

    fn write(&mut self, i: usize, key: &[u8], value: &[u8], expire: u64) {
        let e = &mut self.data[i * SLOT..];
        e[..8].copy_from_slice(&expire.to_le_bytes());
        e[8..10].copy_from_slice(&(key.len() as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(value.len() as u16).to_le_bytes());
        e[12..12 + key.len()].copy_from_slice(key);
        e[12 + key.len()..12 + key.len() + value.len()].copy_from_slice(value);
    }

    fn stays(&self, i: usize, n: usize) -> bool {
        let (slots, held) = (self.links.len(), needed(self.key(i), self.value(i)));
        let age = (self.state.next + slots - i - 1) % slots + 1;
        n <= held && age <= held.max(slots / 16)
    }

    fn store(&mut self, found: Option<usize>, bucket: usize, (key, value, expire): (&[u8], &[u8], u64)) {
        let (n, slots) = (needed(key, value), self.links.len());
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
        needed(key, value) <= self.slots && key.len() <= usize::from(u16::MAX) && value.len() <= usize::from(u16::MAX)
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Parts) -> R) -> R {
        unsafe {
            let lock = &*self.base.cast::<AtomicU32>();
            while lock.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() { std::thread::yield_now() }
            let index = self.base.add(HEAD + size_of::<State>()).cast::<u32>();
            let r = f(&mut Parts {
                state: &mut *self.base.add(HEAD).cast::<State>(),
                heads: std::slice::from_raw_parts_mut(index, self.slots),
                links: std::slice::from_raw_parts_mut(index.add(self.slots), self.slots),
                data: std::slice::from_raw_parts_mut(index.add(2 * self.slots).cast::<u8>(), SLOT * self.slots),
                bucket: &|key| self.bucket(key),
            });
            lock.store(0, Ordering::Release);
            r
        }
    }

    pub fn put(&self, key: &[u8], value: &[u8], expire: u64) -> bool {
        if !self.fits(key, value) { return false }
        let bucket = self.bucket(key);
        self.locked(|p| p.store(p.find(bucket, key), bucket, (key, value, expire)));
        true
    }

    pub fn update<const N: usize>(&self, key: &[u8], change: impl FnOnce(Option<[u8; N]>) -> Option<[u8; N]>) {
        let bucket = self.bucket(key);
        self.locked(|p| {
            let found = p.find(bucket, key);
            let Some(value) = change(found.and_then(|i| p.value(i).try_into().ok())) else { return };
            if self.fits(key, &value) { p.store(found, bucket, (key, &value, u64::MAX)) }
        });
    }

    pub fn count(&self, key: &[u8], up: bool, max: u32) -> bool {
        if 16 + key.len() > SLOT * self.slots { return true }
        let bucket = self.bucket(key);
        self.locked(|p| {
            let found = p.find(bucket, key);
            let n = found.map_or(0, |i| u32::from_le_bytes(p.value(i).try_into().unwrap()));
            if up && n >= max { return false }
            match (if up { n + 1 } else { n.saturating_sub(1) }, found) {
                (0, Some(i)) => p.remove(i),
                (0, None) => {}
                (n, _) => p.store(found, bucket, (key, &n.to_le_bytes(), u64::MAX)),
            }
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

    fn made(name: &str, slots: usize) -> &'static Zone {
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
                    let n = needed(p.key(i), p.value(i));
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
        check(z);
        assert_eq!((z.get(&[0], 9), z.get(&[1], 9), z.get(b"new", 9), z.get(b"new", 10)), (None, Some(vec![1]), Some(b"n".to_vec()), None));
        assert!(z.put(b"wide", &[7; 3 * SLOT], 9));
        check(z);
        assert_eq!([1, 2, 3, 4, 5].map(|i| z.get(&[i], 9).is_some()), [false, false, false, false, true]);
        assert!(z.put(b"end", &[8; 3 * SLOT], 9));
        check(z);
        assert_eq!((next(z), z.get(b"wide", 9), z.get(b"end", 9).map(|v| v.len()), z.get(&[5], 9)), (4, None, Some(3 * SLOT), None));
        assert!(!z.put(b"big", &[0; 8 * SLOT], 9));
        assert!(z.put(b"all", &[1; 8 * SLOT - 15], 9));
        check(z);
        assert_eq!((z.get(b"all", 9).map(|v| v.len()), z.get(b"end", 9)), (Some(8 * SLOT - 15), None));
    }

    #[test]
    fn an_entry_is_updated_in_place_while_it_is_recent() {
        let z = made("zone place", 64);
        for i in 0..200u32 { z.update::<4>(b"k", |v| { assert_eq!(v.map(u32::from_le_bytes), i.checked_sub(1)); Some(i.to_le_bytes()) }) }
        assert_eq!(next(z), 1);
        assert!(z.put(b"w", &[1; 600], 9) && z.put(b"w", &[2; 10], 9));
        assert_eq!((next(z), z.get(b"w", 9)), (4, Some(vec![2; 10])));
        assert!(z.put(b"w", &[3; 600], 9));
        assert_eq!((next(z), z.get(b"w", 9)), (7, Some(vec![3; 600])));
        assert!(z.put(b"k", b"moved", 9));
        assert_eq!((next(z), z.get(b"k", 9)), (8, Some(b"moved".to_vec())));
        z.update::<5>(b"k", |v| { assert_eq!(v, Some(*b"moved")); None });
        assert_eq!(z.get(b"k", 9), Some(b"moved".to_vec()));
        for i in 0..1000u32 { assert!(z.put(&i.to_le_bytes(), b"x", 9) && z.put(b"k", b"moved", 9)) }
        assert_eq!(z.get(b"k", 9), Some(b"moved".to_vec()));
        check(z);
    }

    #[test]
    fn keys_of_one_bucket_are_told_apart() {
        let z = made("zone bucket", 32);
        let keys: Vec<[u8; 4]> = (0u32..).map(u32::to_le_bytes).filter(|k| z.bucket(k) == 5).take(6).collect();
        for k in &keys { assert!(z.put(k, k, 9)) }
        assert_eq!(z.count(b"other", true, 1), true);
        for gone in [2, 0, 5] {
            z.locked(|p| { let i = p.find(5, &keys[gone]).unwrap(); p.remove(i) });
            check(z);
            assert_eq!(z.get(&keys[gone], 9), None);
        }
        assert_eq!([1, 3, 4].map(|i| z.get(&keys[i], 9)), [1, 3, 4].map(|i| Some(keys[i].to_vec())));
    }

    #[test]
    fn a_count_that_falls_to_0_frees_its_slot() {
        let z = made("zone count", 8);
        assert_eq!([(true, 2), (true, 2), (true, 2)].map(|(up, max)| z.count(b"a", up, max)), [true, true, false]);
        for _ in 0..50 { assert!(z.count(b"b", true, 1) && !z.count(b"b", true, 1) && z.count(b"b", false, 0)) }
        assert_eq!((next(z), z.get(b"b", 0)), (1, None));
        assert!(!z.count(b"a", true, 2) && z.count(b"a", false, 0) && z.count(b"a", false, 0) && z.count(b"a", false, 0));
        assert_eq!((next(z), z.get(b"a", 0)), (0, None));
        check(z);
        let none = zone("zone of no slots", 300).unwrap();
        assert!(none.count(b"a", true, 1) && !none.put(b"a", b"", 0) && none.get(b"a", 0).is_none());
        none.update::<1>(b"a", |v| { assert_eq!(v, None); Some([1]) });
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
                let kind = random(4);
                let id = random(keys);
                let key = [&[kind as u8 / 2][..], &id.to_le_bytes(), &vec![b'k'; if id % 9 == 0 { 300 } else { 0 }]].concat();
                let got = z.get(&key, 0);
                if got.is_none() {
                    if let Some((_, at)) = model.remove(&key) {
                        forgotten += 1;
                        assert!(stored - at > slots - slots / 16 - 8, "{name}: step {step} lost an entry after {} slots", stored - at);
                    }
                }
                assert_eq!(got.as_ref(), model.get(&key).map(|m| &m.0), "{name}: step {step}");
                let value = if kind < 2 {
                    let value = vec![step as u8; random(if id % 5 == 0 { 700 } else { 30 }) as usize];
                    assert!(z.put(&key, &value, 1));
                    Some(value)
                } else {
                    let old = got.map_or(0, |v| u32::from_le_bytes(v.try_into().unwrap()));
                    let up = kind == 2;
                    assert_eq!(z.count(&key, up, 3), !up || old < 3);
                    let n = if up { (old + 1).min(3) } else { old.saturating_sub(1) };
                    if up && old == 3 { continue }
                    (n > 0).then(|| n.to_le_bytes().to_vec())
                };
                match value {
                    Some(value) => { stored += needed(&key, &value); model.insert(key, (value, stored)); }
                    None => { model.remove(&key); }
                }
                if step % 16 == 0 { check(z) }
            }
            check(z);
            assert_eq!(forgotten > 0, slots == 64, "{name}");
        }
    }

    #[test]
    fn processes_share_the_counts_of_a_zone() {
        let z = made("zone processes", 32);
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
        check(z);
    }
}
