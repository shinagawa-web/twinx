use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Entry {
    pub status: u16,
    pub ctype: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Arc<Vec<u8>>,
    pub length: Option<usize>,
    pub line: Option<String>,
    pub upstream: Vec<(String, String)>,
    until: i64,
    updating: i64,
    error: i64,
    vary: Vec<String>,
    variant: String,
    stamp: Option<(u64, i64, i64, u64)>,
}

impl Entry {
    pub fn conditions(&self) -> Vec<(&'static str, String)> {
        if !matches!(self.status, 200 | 206) { return Vec::new(); }
        let header = |name: &str| self.headers.iter().rev().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.clone());
        let modified = header("last-modified").and_then(|v| crate::expires::http_time(&v)).map(|t| ("If-Modified-Since", crate::expires::http_date(t)));
        modified.into_iter().chain(header("etag").filter(|e| !e.is_empty()).map(|e| ("If-None-Match", e))).collect()
    }

    pub fn erring(&self) -> bool {
        self.until.saturating_add(self.error) >= crate::clock::seconds()
    }

    pub fn updating(&self) -> bool {
        self.until.saturating_add(self.updating) >= crate::clock::seconds()
    }
}

pub fn said(headers: &[(String, String)], ignored: &[String], now: i64) -> Option<(Option<i64>, i64)> {
    let (mut valid, mut updating, mut accel, mut no_cache, mut expired) = (None, 0, false, false, false);
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        if ignored.contains(&name) { continue; }
        let lower = value.to_ascii_lowercase();
        match name.as_str() {
            "set-cookie" => return None,
            "x-accel-expires" if !accel => {
                accel = true;
                let number = |v: &str| v.bytes().all(|c| c.is_ascii_digit()).then(|| v.parse::<i64>().ok()).flatten();
                let n = match value.strip_prefix('@') {
                    Some(at) => number(at),
                    None => match number(value) { Some(0) => return None, n => n.map(|n| now.saturating_add(n)) },
                };
                if let Some(n) = n { (valid, no_cache, expired) = (Some(n), false, false); }
            }
            "cache-control" => {
                if !(valid.is_some_and(|v| v != 0) && accel) {
                    if ["no-cache", "no-store", "private"].iter().any(|d| lower.contains(d)) { no_cache = true; continue; }
                    let age = lower.find("s-maxage=").map(|i| i + 9).or_else(|| lower.find("max-age=").map(|i| i + 8));
                    match age.map(|age| seconds(&lower[age..])) { Some(None) => return None, Some(Some(0)) => { no_cache = true; continue } Some(Some(n)) => (valid, expired) = (Some(now.saturating_add(n)), false), None => {} }
                }
                match lower.find("stale-while-revalidate=").map(|i| seconds(&lower[i + 23..])) { Some(None) => return None, Some(Some(n)) => updating = n, None => {} }
                if let Some(None) = lower.find("stale-if-error=").map(|i| seconds(&lower[i + 15..])) { return None; }
            }
            "expires" if valid.is_none() => match crate::expires::http_time(value).filter(|t| *t >= now) {
                Some(t) => valid = Some(t),
                None => expired = true,
            },
            _ => {}
        }
    }
    (!no_cache && !expired).then_some((valid.filter(|&v| v != 0), updating))
}

pub fn stale_if_error(headers: &[(String, String)], ignored: &[String]) -> i64 {
    let controls = headers.iter().filter(|h| h.0.eq_ignore_ascii_case("cache-control") && !ignored.iter().any(|i| i == "cache-control"));
    controls.filter_map(|h| { let lower = h.1.to_ascii_lowercase(); lower.find("stale-if-error=").and_then(|i| seconds(&lower[i + 15..])) }).last().unwrap_or(0)
}

fn seconds(s: &str) -> Option<i64> {
    let digits = s.find([',', ';', ' ']).map_or(s, |end| &s[..end]);
    digits.bytes().try_fold(0i64, |n, c| c.is_ascii_digit().then(|| n.saturating_mul(10).saturating_add((c - b'0') as i64)))
}

pub fn vary(headers: &[(String, String)]) -> Option<Vec<String>> {
    let lines: Vec<&str> = headers.iter().filter(|h| h.0.eq_ignore_ascii_case("vary")).map(|h| h.1.as_str()).collect();
    let all = lines.join(", ");
    if lines.contains(&"*") || all.len() > 128 { return None }
    Some(words(&all).map(str::to_ascii_lowercase).collect())
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', ',']).filter(|w| !w.is_empty())
}

pub fn variant(names: &[String], request: &[(String, String)]) -> String {
    names.iter().map(|n| {
        let values = request.iter().filter(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str());
        let values: Vec<&str> = if ["accept-charset", "accept-encoding", "accept-language"].contains(&n.as_str()) { values.flat_map(words).collect() } else { values.collect() };
        format!("{n}:{}\n", values.join(","))
    }).collect()
}

/// What nginx's cache manager reads from the manager_files=, manager_sleep= and
/// manager_threshold= parameters of proxy_cache_path: at most how many entries one run removes,
/// how long it sleeps after a run so cut short, and at most how long one run lasts. The cache
/// loader reads the same from loader_files=, loader_sleep= and loader_threshold=, with the same
/// defaults: at most how many files it adds before it sleeps, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manager {
    pub files: u64,
    pub sleep: Duration,
    pub threshold: Duration,
}

impl Default for Manager {
    fn default() -> Manager {
        Manager { files: 100, sleep: Duration::from_millis(50), threshold: Duration::from_millis(200) }
    }
}

#[derive(Debug)]
pub struct Zone {
    dir: Option<std::path::PathBuf>,
    levels: Vec<usize>,
    inactive: i64,
    /// max_size= and min_free=, in bytes: past them the manager removes the least recently used entries.
    limits: (u64, u64),
    manager: Manager,
    loader: Manager,
    /// The files the cache loader has yet to add, once it has walked the cache directory.
    pending: Mutex<Option<Vec<std::path::PathBuf>>>,
    /// use_temp_path=: on, a response is written in the location's *_temp_path before it moves
    /// into the cache; off, in the cache's own directory.
    pub use_temp: bool,
    entries: Mutex<HashMap<String, Entry>>,
    keys: Keys,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    taken: bool,
    md5: [u8; 16],
    uses: u64,
    held: bool,
    since: i64,
    refreshing: bool,
    accessed: i64,
    /// What the entry's file takes on disk, in blocks of the file system.
    blocks: u64,
    /// Whether the entry's file was written, read or found by the cache loader, as nginx's
    /// fcn->exists: once the loader has run, nginx reads the file only of such an entry.
    exists: bool,
    /// The slots used just after and just before this one, as indexes plus one; 0 is none.
    newer: usize,
    older: usize,
}

impl Slot {
    /// Whether a request is using the entry, which nginx's cache manager then leaves.
    fn busy(&self) -> bool {
        self.held || self.refreshing
    }
}

/// What the zone keeps besides its entries, as nginx's ngx_http_file_cache_sh_t does.
#[derive(Clone, Copy, Default)]
struct Head {
    count: usize,
    /// Set when the zone was last full, to seven eighths of the entries it held: the manager
    /// removes entries until fewer are left. 0 until then.
    watermark: usize,
    /// The blocks of all entries' files.
    size: u64,
    /// The most and the least recently used slots, as indexes plus one; 0 is none.
    newest: usize,
    oldest: usize,
    /// Set when the cache loader has added the files of the cache directory; until then the
    /// cache is cold, as nginx's sh->cold says, and a request reads the file of any key.
    warm: bool,
}

#[derive(Debug, Clone, Copy)]
struct Keys {
    lock: &'static AtomicBool,
    head: *mut Head,
    slots: *mut Slot,
    n: usize,
    /// How many entries fit in the zone.
    capacity: usize,
}

// SAFETY: the head and the slots are only touched while the lock is held.
unsafe impl Send for Keys {}
unsafe impl Sync for Keys {}

static TABLES: Mutex<Vec<(String, Keys)>> = Mutex::new(Vec::new());

/// How many entries nginx keeps in a keys zone of size bytes: the pages its slab allocator makes
/// of the zone (ngx_slab_init: a 200-byte pool, then for each size class below a page a slot and
/// its statistics, then a descriptor for each page), less one page for the zone's name in log
/// lines, at 128 bytes an entry, less one for the zone's header (ngx_http_file_cache_init).
fn capacity(size: u64, page: u64) -> usize {
    let pool = 200 + u64::from(page.trailing_zeros()).saturating_sub(3) * (24 + 32);
    let pages = size.saturating_sub(pool) / (page + 24);
    let start = (pool + pages * 24).next_multiple_of(page);
    let pages = pages.min(size.saturating_sub(start) / page);
    usize::try_from((pages.saturating_sub(1) * (page / 128)).saturating_sub(1)).unwrap_or(usize::MAX).max(1)
}

fn digest(key: &str) -> [u8; 16] {
    use md5::Digest;
    md5::Md5::digest(key.as_bytes()).into()
}

impl Keys {
    /// Made while the master reads the configuration, so that the workers it forks next share it.
    fn shared(dir: &std::path::Path, name: &str, size: u64) -> Result<Keys, String> {
        let (id, mut tables) = (format!("{name}:{size}:{}", dir.display()), TABLES.lock().unwrap());
        if let Some(t) = tables.iter().find(|t| t.0 == id) { return Ok(t.1) }
        let keys = Keys::new(size)?;
        tables.push((id, keys));
        Ok(keys)
    }

    fn new(size: u64) -> Result<Keys, String> {
        let capacity = capacity(size, crate::conf::page_size());
        // Twice the slots that may be taken, so that a key finds a free one near its own place.
        let n = capacity.saturating_mul(2);
        let memory = crate::shm::zeroed(size_of::<Head>().saturating_add(n.saturating_mul(size_of::<Slot>())))?;
        // SAFETY: the mapping holds the head and then the slots; both are 8-byte aligned.
        let slots = unsafe { memory.cast::<u8>().add(size_of::<Head>()) }.cast();
        Ok(Keys { lock: crate::shm::shared(AtomicBool::new(false))?, head: memory.cast(), slots, n, capacity })
    }

    fn locked<R>(self, f: impl FnOnce(&mut Table) -> R) -> R {
        while self.lock.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() { std::thread::yield_now() }
        // SAFETY: zeroed memory is an empty table, and the lock gives this thread the only access to it.
        let mut table = unsafe { Table { head: &mut *self.head, slots: std::slice::from_raw_parts_mut(self.slots, self.n), capacity: self.capacity } };
        let r = f(&mut table);
        self.lock.store(false, Ordering::Release);
        r
    }

    /// Runs f on the key's slot, if the key has one.
    fn existing(self, key: &str, f: impl FnOnce(&mut Slot)) {
        let md5 = digest(key);
        self.locked(|t| if let Some(i) = t.find(&md5) { f(&mut t.slots[i]) });
    }
}

struct Table<'a> {
    head: &'a mut Head,
    slots: &'a mut [Slot],
    capacity: usize,
}

impl Table<'_> {
    /// The slots a key may take: from its own place on, at most 64.
    fn window(&self, md5: &[u8; 16]) -> impl Iterator<Item = usize> + use<> {
        let (n, home) = (self.slots.len(), u64::from_le_bytes(md5[..8].try_into().unwrap()) as usize);
        (0..n.min(64)).map(move |i| (home % n + i) % n)
    }

    fn find(&self, md5: &[u8; 16]) -> Option<usize> {
        self.window(md5).find(|&i| self.slots[i].taken && self.slots[i].md5 == *md5)
    }

    fn unlink(&mut self, i: usize) {
        let Slot { newer, older, .. } = self.slots[i];
        if newer == 0 { self.head.newest = older } else { self.slots[newer - 1].older = older }
        if older == 0 { self.head.oldest = newer } else { self.slots[older - 1].newer = newer }
        (self.slots[i].newer, self.slots[i].older) = (0, 0);
    }

    /// Makes the taken slot the most recently used.
    fn push(&mut self, i: usize) {
        self.unlink(i);
        self.link(i);
    }

    /// Puts a slot that is not in the order of use first in it.
    fn link(&mut self, i: usize) {
        let newest = self.head.newest;
        self.slots[i].older = newest;
        if newest == 0 { self.head.oldest = i + 1 } else { self.slots[newest - 1].newer = i + 1 }
        self.head.newest = i + 1;
    }

    /// Frees the slot, and gives the name of the entry it held.
    fn forget(&mut self, i: usize) -> [u8; 16] {
        self.unlink(i);
        self.head.count = self.head.count.saturating_sub(1);
        self.head.size = self.head.size.saturating_sub(self.slots[i].blocks);
        std::mem::take(&mut self.slots[i]).md5
    }

    fn set_blocks(&mut self, i: usize, blocks: u64) {
        self.head.size = self.head.size.saturating_sub(self.slots[i].blocks).saturating_add(blocks);
        self.slots[i].blocks = blocks;
    }
}

#[derive(Debug)]
pub struct Held(Keys, String);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.existing(&self.1, |s| s.held = false);
    }
}

pub struct Refresh<'a>(&'a Zone, String);

impl Drop for Refresh<'_> {
    fn drop(&mut self) {
        self.0.release(&self.1);
    }
}

impl Refresh<'_> {
    pub fn hand_over(self) {
        std::mem::forget(self);
    }
}

pub const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

impl Zone {
    pub fn at(dir: std::path::PathBuf, levels: &[usize], (name, size): (&str, u64), inactive: i64, limits: (u64, u64), (manager, loader, use_temp): (Manager, Manager, bool)) -> Result<Zone, String> {
        Ok(Zone { keys: Keys::shared(&dir, name, size)?, dir: Some(dir), levels: levels.to_vec(), inactive, limits, manager, loader, pending: Mutex::default(), use_temp, entries: Mutex::default() })
    }

    /// One run of nginx's cache loader on the zone (ngx_http_file_cache_loader), which walks the
    /// cache directory once and adds each entry's file to the zone, so that the cache manager
    /// holds them against max_size and removes them when inactive. After loader_files files, or
    /// about loader_threshold, it sleeps for loader_sleep: gives how long, or None when it is
    /// done. A zone kept warm across a reload is not loaded again.
    pub fn load(&self) -> Option<Duration> {
        let dir = self.dir.as_ref()?;
        if self.keys.locked(|t| t.head.warm) { return None }
        let mut pending = self.pending.lock().unwrap();
        let files = pending.get_or_insert_with(|| { let mut files = Vec::new(); walk(dir, &mut files); files.reverse(); files });
        let (start, mut n) = (Instant::now(), 0);
        while let Some(file) = files.pop() {
            self.add_file(&file);
            n += 1;
            if !files.is_empty() && (n >= self.loader.files || start.elapsed() >= self.loader.threshold) { return Some(self.loader.sleep) }
        }
        *pending = None;
        self.keys.locked(|t| t.head.warm = true);
        None
    }

    /// Adds a file of the cache directory to the zone, as ngx_http_file_cache_add_file does:
    /// a temporary file is left; a file whose name is not an entry's, or too small to be one, or
    /// one the zone has no room for, is removed.
    fn add_file(&self, file: &std::path::Path) {
        if file.extension().is_some_and(|e| e == "tmp") { return }
        let Some(md5) = loaded_key(file) else { return };
        let Ok(meta) = std::fs::symlink_metadata(file) else { return };
        let bsize = self.dir.as_deref().and_then(fs).map_or(512, |f| f.0);
        let added = md5.filter(|_| meta.len() >= 8).is_some_and(|md5| self.keys.locked(|t| {
            let now = crate::clock::seconds();
            if let Some(i) = t.find(&md5) { t.slots[i].accessed = now; t.push(i); return true }
            if t.head.count >= t.capacity { t.head.watermark = t.head.count - t.head.count / 8; return false }
            let Some(i) = t.window(&md5).find(|&i| !t.slots[i].taken) else { return false };
            t.slots[i] = Slot { taken: true, md5, accessed: now, exists: true, ..Slot::default() };
            t.head.count += 1;
            t.link(i);
            t.set_blocks(i, blocks(&meta, bsize));
            true
        }));
        if !added { let _ = std::fs::remove_file(file); }
    }

    /// Runs f on the key's slot, made if the key has none. A zone that is full first loses its
    /// least recently used entry, and sets the watermark the cache manager removes entries
    /// down to, as nginx does when it cannot allocate a node (ngx_http_file_cache_exists).
    fn with<R>(&self, key: &str, f: impl FnOnce(&mut Table, usize) -> R) -> R {
        let md5 = digest(key);
        self.keys.locked(|t| {
            let i = match t.find(&md5) {
                Some(i) => i,
                None => {
                    if t.head.count >= t.capacity {
                        t.head.watermark = t.head.count - t.head.count / 8;
                        self.forced(t);
                    }
                    let free = t.window(&md5).find(|&i| !t.slots[i].taken);
                    // With no free slot near the key's place, the key takes over its first one.
                    let i = free.unwrap_or_else(|| { let home = t.window(&md5).next().unwrap_or(0); self.remove(t, home); home });
                    t.slots[i] = Slot { taken: true, md5, accessed: crate::clock::seconds(), ..Slot::default() };
                    t.head.count += 1;
                    t.link(i);
                    i
                }
            };
            f(t, i)
        })
    }

    /// Frees the slot and removes its entry's file.
    fn remove(&self, t: &mut Table, i: usize) {
        let md5 = t.forget(i);
        if let Some(dir) = &self.dir { let _ = std::fs::remove_file(self.named(dir, &md5)); }
    }

    /// Removes the least recently used entry that no request is using, as nginx's
    /// ngx_http_file_cache_forced_expire does. Gives the seconds the manager waits after:
    /// 0 when an entry was removed, 1 when the 20 least recently used are all in use, 10 when
    /// the zone is empty.
    fn forced(&self, t: &mut Table) -> u64 {
        let (mut at, mut tries) = (t.head.oldest, 0);
        while let Some(i) = at.checked_sub(1) {
            if !t.slots[i].busy() { self.remove(t, i); return 0 }
            tries += 1;
            if tries == 20 { return 1 }
            at = t.slots[i].newer;
        }
        10
    }

    /// One run of nginx's cache manager on the zone (ngx_http_file_cache_manager): it removes
    /// the entries not used for inactive, then the least recently used ones while the cache is
    /// past max_size or min_free, or the zone holds as many entries as its watermark. A run
    /// removes at most manager_files entries and lasts at most about manager_threshold; then
    /// the manager sleeps for manager_sleep. Gives how long until the next run.
    pub fn manage(&self) -> Duration {
        let (start, mut files) = (Instant::now(), 0);
        let mut paced = || { files += 1; files >= self.manager.files || start.elapsed() >= self.manager.threshold };
        let now = crate::clock::seconds();
        let wait = loop {
            let wait = self.keys.locked(|t| {
                let Some(i) = t.head.oldest.checked_sub(1) else { return Some(10) };
                let left = t.slots[i].accessed.saturating_add(self.inactive).saturating_sub(now);
                if left > 0 { return Some(left.min(10) as u64) }
                // An entry still in use counts as used now.
                if t.slots[i].busy() { t.slots[i].accessed = now; t.push(i) } else { self.remove(t, i) }
                None
            });
            if let Some(wait) = wait { break wait }
            if paced() { break 0 }
        };
        if wait == 0 { return self.manager.sleep }
        let bsize = self.dir.as_deref().and_then(fs).map_or(512, |f| f.0);
        loop {
            let (size, count, watermark) = self.keys.locked(|t| (t.head.size, t.head.count, t.head.watermark));
            if size < self.limits.0 / bsize && (watermark == 0 || count < watermark) {
                let free = self.dir.as_deref().and_then(fs).map(|f| f.1);
                if self.limits.1 == 0 || free.is_none_or(|free| free > self.limits.1) { break }
            }
            let wait = self.keys.locked(|t| self.forced(t));
            if wait > 0 { return Duration::from_secs(wait) }
            if paced() { return self.manager.sleep }
        }
        Duration::from_secs(wait)
    }

    /// Notes a use of the key, and whether it was used within inactive before: as nginx's
    /// cache manager does, what is not used for that long is removed.
    fn touched(&self, key: &str) -> bool {
        let now = crate::clock::seconds();
        // A key not seen yet, such as one read from the cache directory at start, counts as used now.
        self.with(key, |t, i| { t.push(i); let before = std::mem::replace(&mut t.slots[i].accessed, now); before == 0 || now - before <= self.inactive })
    }

    fn file(&self, dir: &std::path::Path, key: &str) -> std::path::PathBuf {
        self.named(dir, &digest(key))
    }

    fn named(&self, dir: &std::path::Path, md5: &[u8; 16]) -> std::path::PathBuf {
        let name = md5.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let (mut path, mut end) = (dir.to_path_buf(), name.len());
        for &l in &self.levels { path.push(&name[end - l..end]); end -= l; }
        path.join(name)
    }

    fn kept<'a>(&self, entries: &'a mut HashMap<String, Entry>, key: &str) -> Option<&'a Entry> {
        if !self.touched(key) {
            entries.remove(key);
            self.with(key, |t, i| { t.slots[i].exists = false; t.set_blocks(i, 0) });
            if let Some(dir) = &self.dir { let _ = std::fs::remove_file(self.file(dir, key)); }
            return None;
        }
        let Some(dir) = &self.dir else { return entries.get(key) };
        // Once the cache is warm, a key the zone holds no file for is not looked for on disk, as
        // in nginx's ngx_http_file_cache_open; while it is cold, any key's file is read.
        let md5 = digest(key);
        if !self.keys.locked(|t| !t.head.warm || t.find(&md5).is_some_and(|i| t.slots[i].exists)) { entries.remove(key); return None }
        let file = std::fs::File::open(self.file(dir, key)).ok();
        let stamp = file.as_ref().and_then(|f| f.metadata().ok()).map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()));
        if stamp.is_none() || entries.get(key).and_then(|e| e.stamp) != stamp {
            entries.remove(key);
            let read = file.and_then(|mut f| { let mut b = Vec::new(); f.read_to_end(&mut b).ok().map(|_| b) });
            if let Some((k, e)) = read.and_then(|b| decode(&b)).filter(|(k, _)| k == key) { entries.insert(k, Entry { stamp, ..e }); self.record(key); }
        }
        entries.get(key)
    }

    pub fn resolve(&self, key: &str, request: &[(String, String)]) -> String {
        match self.kept(&mut self.entries.lock().unwrap(), key).map(|e| (variant(&e.vary, request), e)) {
            Some((v, e)) if !e.vary.is_empty() && v != e.variant => format!("{key}\n{v}"),
            _ => key.to_string(),
        }
    }

    fn save(&self, key: &str, e: &Entry) {
        let Some(dir) = &self.dir else { return };
        let file = self.file(dir, key);
        let temp = file.with_extension("tmp");
        let _ = std::fs::create_dir_all(file.parent().unwrap_or(dir)).and_then(|()| std::fs::write(&temp, encode(key, e))).and_then(|()| std::fs::rename(&temp, &file));
    }

    /// Writes a new entry as nginx does with use_temp_path=on: into a temporary file in the
    /// *_temp_path, then moved (or copied, across file systems) into the cache. When the
    /// temporary file cannot be made, nothing is cached and the error is given back.
    fn save_through(&self, key: &str, e: &Entry, (temp_dir, levels): (&std::path::Path, &[usize])) -> Result<(), String> {
        let Some(dir) = &self.dir else { return Ok(()) };
        // As ngx_create_temp_file: only the levels are made, never the temp directory itself.
        if !temp_dir.is_dir() {
            let at = crate::spool::temp_path(temp_dir, levels);
            let first = at.strip_prefix(temp_dir).ok().and_then(|p| p.components().next()).map_or_else(|| at.clone(), |c| temp_dir.join(c));
            let call = if levels.is_empty() { "open()" } else { "mkdir()" };
            return Err(crate::spool::failed(call, &first, &std::io::Error::from_raw_os_error(2)));
        }
        let (mut f, temp) = crate::spool::open_new(temp_dir, levels)?;
        let file = self.file(dir, key);
        let moved = std::io::Write::write_all(&mut f, &encode(key, e)).and_then(|()| { drop(f); std::fs::create_dir_all(file.parent().unwrap_or(dir)) })
            .and_then(|()| std::fs::rename(&temp, &file).or_else(|_| {
                // As ngx_ext_rename_file across file systems: copied beside the entry, then
                // renamed, so that a reader never sees a partly copied file.
                let part = file.with_extension("tmp");
                let copied = std::fs::copy(&temp, &part).and_then(|_| std::fs::rename(&part, &file));
                if copied.is_err() { let _ = std::fs::remove_file(&part); }
                copied
            }));
        let _ = std::fs::remove_file(&temp);
        moved.map_err(|err| crate::spool::failed("rename()", &temp, &err))
    }

    pub fn get(&self, key: &str) -> Option<Entry> {
        self.kept(&mut self.entries.lock().unwrap(), key).filter(|e| e.until >= crate::clock::seconds()).cloned()
    }

    pub fn stale(&self, key: &str) -> Option<Entry> {
        self.kept(&mut self.entries.lock().unwrap(), key).cloned()
    }

    pub fn refresh(&self, key: &str) -> Option<Refresh<'_>> {
        self.with(key, |t, i| !std::mem::replace(&mut t.slots[i].refreshing, true)).then(|| Refresh(self, key.to_string()))
    }

    pub fn release(&self, key: &str) {
        self.keys.existing(key, |s| s.refreshing = false);
    }

    pub fn used(&self, key: &str) -> u64 {
        self.with(key, |t, i| { t.slots[i].uses += 1; t.slots[i].uses })
    }

    pub fn renew(&self, key: &str, (until, updating): (i64, i64), vary: Option<(Vec<String>, &[(String, String)])>) {
        let mut entries = self.entries.lock().unwrap();
        let Some(e) = entries.get_mut(key) else { return };
        (e.until, e.updating) = (until, updating);
        if let Some((names, request)) = vary { e.variant = variant(&names, request); e.vary = names; }
        self.save(key, e);
    }

    pub fn put(&self, (key, at): (&str, &str), (status, ctype, headers, body): (u16, Option<String>, Vec<(String, String)>, Vec<u8>), (length, line, upstream): (Option<usize>, Option<String>, Vec<(String, String)>), (until, updating, error): (i64, i64, i64), (vary, request): (Vec<String>, &[(String, String)]), temp: Option<(&std::path::Path, &[usize])>) -> Option<String> {
        let variant = variant(&vary, request);
        let key = if at == key || (!vary.is_empty() && at == format!("{key}\n{variant}")) { at } else { key };
        let e = Entry { status, ctype, headers, body: Arc::new(body), length, line, upstream, until, updating, error, vary, variant, stamp: None };
        match temp {
            Some(temp) => if let Err(msg) = self.save_through(key, &e, temp) { return Some(msg) },
            None => self.save(key, &e),
        }
        self.touched(key);
        self.entries.lock().unwrap().insert(key.to_string(), e);
        self.record(key);
        None
    }

    /// Notes what the key's file takes on disk, in blocks of the file system, which the cache
    /// manager holds against max_size.
    fn record(&self, key: &str) {
        let Some(dir) = &self.dir else { return };
        let Some((bsize, _)) = fs(dir) else { return };
        let blocks = std::fs::metadata(self.file(dir, key)).map_or(0, |m| blocks(&m, bsize));
        self.with(key, |t, i| { t.slots[i].exists = true; t.set_blocks(i, blocks) });
    }

    pub async fn lock(&self, key: &str, wait: Duration, age: Duration) -> Option<Option<Held>> {
        let (deadline, age) = (Instant::now() + wait, i64::try_from(age.as_millis()).unwrap_or(i64::MAX));
        loop {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
            let (took, since) = self.with(key, |t, i| {
                let s = &mut t.slots[i];
                let took = if !s.held { s.held = true; Some(true) } else { (s.since.saturating_add(age) <= now).then_some(false) };
                if took.is_some() { s.since = now }
                (took, s.since)
            });
            match took {
                Some(true) => return Some(Some(Held(self.keys, key.to_string()))),
                Some(false) => return Some(None),
                None if Instant::now() >= deadline => return None,
                None => {}
            }
            let aged = Duration::from_millis(u64::try_from(since.saturating_add(age) - now).unwrap_or(0));
            tokio::time::sleep(aged.min(deadline.saturating_duration_since(Instant::now())).min(Duration::from_millis(500))).await;
        }
    }
}

/// What a file takes on disk, in blocks of bsize bytes, as nginx counts it (ngx_file_fs_size).
fn blocks(m: &std::fs::Metadata, bsize: u64) -> u64 {
    let on_disk = m.blocks() * 512;
    let size = if on_disk > m.len() && on_disk < m.len() + 8 * m.blksize() { on_disk } else { m.len() };
    size.div_ceil(bsize)
}

/// The key the cache loader reads from a file's path, as ngx_http_file_cache_add_file does:
/// None for a temporary file of nginx's, whose path ends in a dot and 10 more characters, which
/// is left; Some(None) for a path shorter than 32 bytes or whose last 32 are not hex digits,
/// which is removed; else the key, from the last 32 bytes of the path.
fn loaded_key(file: &std::path::Path) -> Option<Option<[u8; 16]>> {
    use std::os::unix::ffi::OsStrExt;
    let path = file.as_os_str().as_bytes();
    if path.len() < 32 { return Some(None) }
    if path.len() >= 32 + 1 + 10 && path[path.len() - 11] == b'.' { return None }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let tail = &path[path.len() - 32..];
    let mut md5 = [0; 16];
    for (i, b) in md5.iter_mut().enumerate() {
        let (Some(hi), Some(lo)) = (hex(tail[2 * i]), hex(tail[2 * i + 1])) else { return Some(None) };
        *b = (hi << 4) | lo;
    }
    Some(Some(md5))
}

/// The files under dir, as nginx's cache loader walks them (ngx_walk_tree): what is neither a
/// file nor a directory is removed, and a directory whose path ends in "/temp" is not walked
/// (ngx_http_file_cache_manage_directory), as it may hold the temporary files of a
/// *_temp_path.
fn walk(dir: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let Ok(kind) = e.file_type() else { continue };
        let path = e.path();
        if kind.is_dir() {
            if !path.as_os_str().as_bytes().ends_with(b"/temp") { walk(&path, files) }
        } else if kind.is_file() { files.push(path) } else { let _ = std::fs::remove_file(path); }
    }
}

/// The block size of the file system that holds dir, and the bytes left on it, as nginx counts them.
#[allow(clippy::unnecessary_cast)] // the types of statvfs differ between systems
fn fs(dir: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills the zeroed struct it is given, and path is a C string.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 { return None }
    let bsize = st.f_bsize as u64;
    let bsize = if bsize == 0 || bsize % 512 != 0 || bsize > crate::conf::page_size() { 512 } else { bsize };
    Some((bsize, (st.f_bavail as u64).saturating_mul(st.f_bsize as u64)))
}

fn encode(key: &str, e: &Entry) -> Vec<u8> {
    let mut fields = vec![key.to_string(), e.status.to_string(), e.until.to_string(), e.updating.to_string(), e.error.to_string(), e.vary.join(","), e.variant.clone(), e.ctype.is_some().to_string(), e.ctype.clone().unwrap_or_default(), e.length.map_or_else(String::new, |n| n.to_string()), e.line.is_some().to_string(), e.line.clone().unwrap_or_default(), e.headers.len().to_string()];
    fields.extend(e.headers.iter().chain(&e.upstream).flat_map(|(n, v)| [n.clone(), v.clone()]));
    let mut out = (fields.len() as u64).to_le_bytes().to_vec();
    for f in fields.iter().map(String::as_bytes).chain([e.body.as_slice()]) {
        out.extend_from_slice(&(f.len() as u64).to_le_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn decode(b: &[u8]) -> Option<(String, Entry)> {
    let count = u64::from_le_bytes(b.get(..8)?.try_into().ok()?) as usize;
    let mut at = 8;
    let mut field = || { let n = u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?) as usize; let f = b.get(at + 8..(at + 8).checked_add(n)?)?; at += 8 + n; Some(f) };
    let strings = (0..count).map(|_| field().and_then(|f| String::from_utf8(f.to_vec()).ok())).collect::<Option<Vec<String>>>()?;
    let body = Arc::new(field()?.to_vec());
    let [key, status, until, updating, error, vary, variant, typed, ctype, length, lined, line, count] = <[String; 13]>::try_from(strings.get(..13)?.to_vec()).ok()?;
    let mut headers: Vec<(String, String)> = strings[13..].chunks_exact(2).map(|h| (h[0].clone(), h[1].clone())).collect();
    let upstream = headers.split_off(count.parse::<usize>().ok()?.min(headers.len()));
    let vary = vary.split(',').filter(|n| !n.is_empty()).map(str::to_string).collect();
    Some((key, Entry { status: status.parse().ok()?, ctype: (typed == "true").then_some(ctype), headers, body, length: length.parse().ok(), line: (lined == "true").then_some(line), upstream, until: until.parse().ok()?, updating: updating.parse().ok()?, error: error.parse().ok()?, vary, variant, stamp: None }))
}

pub fn valid(args: &[String], time: Duration) -> Result<Vec<(Option<u16>, Duration)>, String> {
    if args.is_empty() { return Ok([200, 301, 302].map(|s| (Some(s), time)).to_vec()); }
    args.iter().map(|a| match a.as_str() {
        "any" => Ok((None, time)),
        code => code.parse().ok().filter(|c| (100..=599).contains(c)).map(|c| (Some(c), time)).ok_or_else(|| format!("invalid status \"{code}\"")),
    }).collect()
}

pub fn validity(valid: &[(Option<u16>, Duration)], status: u16) -> Option<Duration> {
    valid.iter().find(|v| v.0.is_none_or(|s| s == status)).map(|v| v.1).filter(|t| !t.is_zero())
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Default for Zone {
        fn default() -> Zone {
            Zone { dir: None, levels: Vec::new(), inactive: 600, limits: (u64::MAX, 0), manager: Manager::default(), loader: Manager::default(), pending: Mutex::default(), use_temp: false, entries: Mutex::default(), keys: Keys::new(1 << 20).unwrap() }
        }
    }

    fn strings(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn valid_statuses() {
        let m = Duration::from_secs(60);
        let v = valid(&[], m).unwrap();
        assert_eq!(validity(&v, 200), Some(m));
        assert_eq!(validity(&v, 302), Some(m));
        assert_eq!(validity(&v, 404), None);
        let any = valid(&strings(&["404", "any"]), m).unwrap();
        assert_eq!(validity(&any, 500), Some(m));
        let zero = Duration::ZERO;
        assert_eq!(validity(&[(None, m), (Some(404), zero)], 404), Some(m));
        assert_eq!(validity(&[(Some(404), zero), (None, m)], 404), None);
        assert_eq!(validity(&[(None, zero), (Some(200), m)], 200), None);
        assert!(valid(&strings(&["abc"]), m).is_err());
    }

    #[test]
    fn one_request_refreshes_a_key() {
        let z = Zone::default();
        let held = z.refresh("k").unwrap();
        assert!(z.refresh("k").is_none() && z.refresh("other").is_some());
        drop(held);
        assert!(z.refresh("k").is_some());
    }

    #[test]
    fn one_request_at_a_time_holds_a_key() {
        let z = Zone::default();
        crate::stream::block_on(async {
            let (ms, long) = (Duration::from_millis, LOCK_TIMEOUT);
            let held = z.lock("k", long, long).await.unwrap().unwrap();
            assert!(z.lock("other", ms(50), long).await.unwrap().is_some());
            assert!(z.lock("k", ms(50), long).await.is_none());
            assert!(z.lock("k", long, ms(100)).await.unwrap().is_none());
            let start = Instant::now();
            assert!(z.lock("k", long, ms(100)).await.unwrap().is_none());
            assert!(start.elapsed() >= ms(90));
            assert!(z.lock("k", ms(50), ms(100)).await.is_none());
            drop(held);
            assert!(z.lock("k", ms(50), long).await.unwrap().is_some());
        });
    }

    fn h(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
    }

    #[test]
    fn headers_say_how_long() {
        let none: &[String] = &[];
        let said = |list: &[(&str, &str)]| said(&h(list), none, 1000);
        assert_eq!(said(&[]), Some((None, 0)));
        assert_eq!(said(&[("Cache-Control", "max-age=60")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("Cache-Control", "s-maxage=5, max-age=60")]), Some((Some(1005), 0)));
        assert_eq!(said(&[("Cache-Control", "max-age=9223372036854775808")]), Some((Some(i64::MAX), 0)));
        assert_eq!(said(&[("Cache-Control", "max-age=6x")]), None);
        assert_eq!(said(&[("Cache-Control", "max-age=60, stale-while-revalidate=x")]), None);
        assert_eq!(said(&[("Cache-Control", "max-age=60, stale-if-error=x")]), None);
        assert_eq!(said(&[("Cache-Control", "max-age=60, stale-if-error=1")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("X-Accel-Expires", "@0"), ("Cache-Control", "max-age=60")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("Cache-Control", "max-age=60"), ("X-Accel-Expires", "@0")]), Some((None, 0)));
        assert_eq!(said(&[("X-Accel-Expires", "@0"), ("Cache-Control", "no-cache")]), None);
        assert_eq!(said(&[("Cache-Control", "max-age=0")]), None);
        assert_eq!(said(&[("Cache-Control", "no-cache, max-age=60")]), None);
        assert_eq!(said(&[("Cache-Control", "no-cache"), ("Cache-Control", "max-age=60")]), None);
        assert_eq!(said(&[("Expires", "Thu, 01 Jan 1970 00:00:01 GMT")]), None);
        assert_eq!(said(&[("Expires", "Thu, 01 Jan 1970 00:00:01 GMT"), ("Cache-Control", "max-age=60")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("Cache-Control", "max-age=60"), ("Expires", "Thu, 01 Jan 1970 00:00:01 GMT")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("X-Accel-Expires", "60"), ("X-Accel-Expires", "0")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("X-Accel-Expires", "@60")]), Some((Some(60), 0)));
        assert_eq!(said(&[("X-Accel-Expires", "x")]), Some((None, 0)));
        assert_eq!(said(&[("Cache-Control", "max-age=60"), ("X-Accel-Expires", "0")]), None);
        assert_eq!(said(&[("Expires", "Thu, 01 Jan 1970 00:00:01 GMT"), ("Cache-Control", "no-cache"), ("X-Accel-Expires", "60")]), Some((Some(1060), 0)));
        assert_eq!(said(&[("X-Accel-Expires", "@1"), ("Cache-Control", "no-cache, stale-while-revalidate=50")]), Some((Some(1), 50)));
        assert_eq!(said(&[("Cache-Control", "stale-while-revalidate=50"), ("X-Accel-Expires", "@1")]), Some((Some(1), 50)));
        assert_eq!(said(&[("Set-Cookie", "a"), ("Cache-Control", "max-age=60")]), None);
        assert_eq!(stale_if_error(&h(&[("Cache-Control", "max-age=1, stale-if-error=60")]), none), 60);
        assert_eq!(stale_if_error(&h(&[("Cache-Control", "stale-if-error=60")]), &["cache-control".to_string()]), 0);
        assert_eq!(stale_if_error(&h(&[("Expires", "0")]), none), 0);
        let ignored = ["set-cookie".to_string(), "cache-control".to_string()];
        assert_eq!(super::said(&h(&[("Set-Cookie", "a"), ("Cache-Control", "no-cache")]), &ignored, 1000), Some((None, 0)));
    }

    #[test]
    fn conditions_of_what_is_kept() {
        let entry = |status, headers: &[(&str, &str)]| Entry { status, ctype: None, headers: h(headers), body: Arc::default(), length: None, line: None, upstream: Vec::new(), until: 0, updating: 0, error: 0, vary: Vec::new(), variant: String::new(), stamp: None };
        let both = [("Last-Modified", "Mon, 02 Mar 2015 17:20:58 GMT"), ("ETag", "\"x\"")];
        assert_eq!(entry(200, &both).conditions(), [("If-Modified-Since", "Mon, 02 Mar 2015 17:20:58 GMT".to_string()), ("If-None-Match", "\"x\"".to_string())]);
        assert_eq!(entry(206, &both[1..]).conditions(), [("If-None-Match", "\"x\"".to_string())]);
        assert!(entry(201, &both).conditions().is_empty());
        assert!(entry(200, &[("Last-Modified", "never")]).conditions().is_empty());
        assert!(entry(200, &[("ETag", "")]).conditions().is_empty());
        let z = Zone::default();
        z.put(("k", "k"), (200, None, Vec::new(), Vec::new()), (None, None, Vec::new()), (0, 0, 0), (Vec::new(), &[]), None);
        assert!(z.get("k").is_none());
        z.renew("k", (crate::clock::seconds() + 60, 0), None);
        z.renew("other", (0, 0), None);
        assert!(z.get("k").is_some() && z.stale("other").is_none());
        z.renew("k", (crate::clock::seconds() + 60, 0), Some((vec!["foo".into()], &h(&[("Foo", "a")]))));
        assert_eq!((z.resolve("k", &h(&[("Foo", "a")])), z.resolve("k", &[])), ("k".to_string(), "k\nfoo:\n".to_string()));
    }

    #[test]
    fn variants_by_vary() {
        assert_eq!(vary(&h(&[("Vary", ",, Accept-encoding , ,"), ("vary", "Foo")])), Some(vec!["accept-encoding".to_string(), "foo".to_string()]));
        assert_eq!(vary(&h(&[("Vary", "Foo, *")])), Some(vec!["foo".to_string(), "*".to_string()]));
        assert_eq!(vary(&h(&[("Vary", "*"), ("Vary", "Foo")])), None);
        assert_eq!(vary(&h(&[("Vary", "Foo Bar\t,\tBaz")])), Some(vec!["foo".to_string(), "bar\t".to_string(), "\tbaz".to_string()]));
        assert!(vary(&h(&[("Vary", "Foo"), ("Vary", &"a".repeat(123))])).is_some());
        assert_eq!(vary(&h(&[("Vary", "Foo"), ("Vary", &"a".repeat(124))])), None);
        assert_eq!(vary(&[]), Some(Vec::new()));
        let foo = vec!["foo".to_string()];
        assert_ne!(variant(&foo, &h(&[("Foo", "a, b")])), variant(&foo, &h(&[("Foo", "a,b")])));
        assert_eq!(variant(&foo, &h(&[("Foo", "a"), ("Foo", "b")])), variant(&foo, &h(&[("Foo", "a,b")])));
        assert_eq!(variant(&foo, &h(&[("Foo", "")])), variant(&foo, &[]));
        let names = vec!["accept-encoding".to_string()];
        let v = |value| variant(&names, &h(&[("Accept-Encoding", value)]));
        assert_eq!(v("foo, bar"), v("foo,,  ,bar , "));
        assert_ne!(v("foo, bar"), v("foobar"));
        assert_eq!(variant(&names, &h(&[("Accept-Encoding", "a"), ("accept-encoding", "b")])), v("a,b"));
        let z = Zone::default();
        let (gzip, deflate) = (h(&[("Accept-Encoding", "gzip")]), h(&[("Accept-Encoding", "deflate")]));
        let answer = |body: &str| (200, None, Vec::new(), body.as_bytes().to_vec());
        let valid = (crate::clock::seconds() + 60, 0, 0);
        assert_eq!(z.resolve("k", &gzip), "k");
        z.put(("k", "k"), answer("g"), (None, None, Vec::new()), valid, (names.clone(), &gzip), None);
        assert_eq!(z.resolve("k", &gzip), "k");
        let other = z.resolve("k", &deflate);
        assert_ne!(other, "k");
        z.put(("k", &other), answer("d"), (None, None, Vec::new()), valid, (names.clone(), &deflate), None);
        assert_eq!((&**z.get("k").unwrap().body, &**z.get(&other).unwrap().body), (b"g".as_slice(), b"d".as_slice()));
        z.put(("k", &other), answer("n"), (None, None, Vec::new()), valid, (Vec::new(), &deflate), None);
        assert_eq!((z.resolve("k", &deflate), &**z.get("k").unwrap().body), ("k".to_string(), b"n".as_slice()));
    }

    #[test]
    fn kept_in_files() {
        let dir = std::env::temp_dir().join(format!("twinx-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let z = Zone::at(dir.clone(), &[1, 2], ("t", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let valid = (crate::clock::seconds() + 60, 5, 7);
        let headers = h(&[("ETag", "\"x\""), ("Vary", "Foo")]);
        z.put(("k", "k"), (200, Some("text/plain".into()), headers.clone(), b"body".to_vec()), (None, None, Vec::new()), valid, (vec!["foo".into()], &h(&[("Foo", "1")])), None);
        z.put(("n", "n"), (404, None, Vec::new(), Vec::new()), (Some(3), Some("404 Gone".into()), h(&[("X-A", "a"), ("X-A", "b")])), valid, (Vec::new(), &[]), None);
        z.renew("n", (valid.0 + 1, 0), None);
        std::fs::write(dir.join("junk"), b"x").unwrap();
        let again = Zone::at(dir.clone(), &[1, 2], ("t", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let e = again.get("k").unwrap();
        assert_eq!((e.status, e.ctype.as_deref(), e.headers.clone(), (*e.body).clone(), e.updating, e.error), (200, Some("text/plain"), headers, b"body".to_vec(), 5, 7));
        assert_eq!(again.resolve("k", &h(&[("Foo", "2")])), "k\nfoo:2\n");
        assert_eq!(again.get("n").map(|e| (e.status, e.ctype, e.until, e.length)), Some((404, None, valid.0 + 1, Some(3))));
        assert_eq!(again.get("n").map(|e| (e.line, e.upstream)), Some((Some("404 Gone".into()), h(&[("X-A", "a"), ("X-A", "b")]))));
        assert_eq!(e.length, None);
        assert!(decode(&encode("k", &e)[..20]).is_none());
        let file = dir.join("1/3a/7b8b965ad4bca0e41ab51de7b31363a1");
        assert!(file.is_file() && again.file(&dir, "n") == file);
        std::fs::write(&file, b"garbage").unwrap();
        assert!(again.get("n").is_none() && again.stale("n").is_none());
        again.put(("c", "c"), (200, None, Vec::new(), b"cut".to_vec()), (None, None, Vec::new()), valid, (Vec::new(), &[]), None);
        let whole = std::fs::read(again.file(&dir, "c")).unwrap();
        assert!(again.get("c").is_some());
        std::fs::write(again.file(&dir, "c"), &whole[..whole.len() - 1]).unwrap();
        assert!(again.stale("c").is_none());
        std::fs::remove_file(again.file(&dir, "k")).unwrap();
        assert!(again.stale("k").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refreshes_handed_over_last_until_released() {
        let z = Zone::default();
        let first = z.refresh("k").unwrap();
        assert!(z.refresh("k").is_none());
        drop(first);
        z.refresh("k").unwrap().hand_over();
        assert!(z.refresh("k").is_none());
        z.release("k");
        assert!(z.refresh("k").is_some());
    }

    #[test]
    fn uses_counted_by_key() {
        let z = Zone::default();
        assert_eq!((z.used("k"), z.used("k"), z.used("other")), (1, 2, 1));
    }

    #[test]
    fn kept_while_valid() {
        let z = Zone::default();
        let now = crate::clock::seconds();
        z.put(("k", "k"), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (now + 60, 0, 0), (Vec::new(), &[]), None);
        assert_eq!(*z.get("k").unwrap().body, b"x");
        z.put(("k", "k"), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (now - 10, 0, 0), (Vec::new(), &[]), None);
        assert!(z.get("k").is_none());
        assert_eq!(*z.stale("k").unwrap().body, b"x");
        assert!(!z.stale("k").unwrap().updating());
        z.put(("k", "k"), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (now - 10, 60, 0), (Vec::new(), &[]), None);
        assert!(z.stale("k").unwrap().updating() && !z.stale("k").unwrap().erring());
        z.put(("k", "k"), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (now - 10, 0, 60), (Vec::new(), &[]), None);
        assert!(z.stale("k").unwrap().erring() && !z.stale("k").unwrap().updating());
        assert!(z.stale("other").is_none());
        assert!(z.get("other").is_none());
    }

    #[test]
    fn removed_when_inactive() {
        let z = Zone::default();
        let now = crate::clock::seconds();
        z.put(("k", "k"), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (now + 3600, 0, 0), (Vec::new(), &[]), None);
        z.with("k", |t, i| t.slots[i].accessed -= 600);
        assert!(z.get("k").is_some());
        z.with("k", |t, i| t.slots[i].accessed -= 601);
        assert!(z.get("k").is_none());
        assert!(z.stale("k").is_none());
    }
    #[test]
    fn capacity_as_nginx_slabs() {
        assert_eq!(capacity(16 << 10, 4096), 63);
        assert_eq!(capacity(1 << 20, 4096), 8095);
        assert_eq!(capacity(8 << 10, 4096), 1);
    }

    fn zone(name: &str, size: u64, limits: (u64, u64), manager: Manager) -> (Zone, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("twinx-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Zone::at(dir.clone(), &[], (name, size), 600, limits, (manager, Manager::default(), false)).unwrap(), dir)
    }

    fn store(z: &Zone, key: &str) {
        let until = crate::clock::seconds() + 60;
        z.put((key, key), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (until, 0, 0), (Vec::new(), &[]), None);
    }

    fn files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |d| d.count())
    }

    #[test]
    fn full_zone_loses_least_recently_used() {
        let (z, dir) = zone("full", 16 << 10, (u64::MAX, 0), Manager::default());
        (0..63).for_each(|n| store(&z, &n.to_string()));
        assert!(z.get("0").is_some());
        store(&z, "63");
        assert_eq!(files(&dir), 63);
        assert!(z.file(&dir, "0").exists() && !z.file(&dir, "1").exists());
        (64..100).for_each(|n| store(&z, &n.to_string()));
        assert_eq!(files(&dir), 63);
        // The manager then removes entries until fewer than seven eighths are left.
        assert_eq!(z.manage(), Duration::from_secs(10));
        assert_eq!(files(&dir), 55);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manager_paced() {
        let manager = Manager { files: 2, sleep: Duration::from_secs(5), threshold: Duration::from_secs(10) };
        let (z, dir) = zone("paced", 1 << 20, (0, 0), manager);
        assert_eq!(z.manage(), Duration::from_secs(10));
        ["a", "b", "c", "d", "e"].iter().for_each(|k| store(&z, k));
        assert!(z.get("a").is_some());
        assert_eq!(z.manage(), Duration::from_secs(5));
        assert_eq!(files(&dir), 3);
        assert!(!z.file(&dir, "b").exists() && !z.file(&dir, "c").exists() && z.file(&dir, "a").exists());
        let held = z.refresh("d").unwrap();
        assert_eq!(z.manage(), Duration::from_secs(5));
        assert_eq!(files(&dir), 1);
        assert!(z.file(&dir, "d").exists());
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manager_removes_inactive() {
        let (z, dir) = zone("inactive", 1 << 20, (u64::MAX, 0), Manager::default());
        store(&z, "old");
        store(&z, "new");
        z.with("old", |t, i| t.slots[i].accessed -= 600);
        z.with("new", |t, i| t.slots[i].accessed -= 595);
        assert_eq!(z.manage(), Duration::from_secs(5));
        assert_eq!(files(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loader_adds_files() {
        let (z, dir) = zone("load", 1 << 20, (u64::MAX, 0), Manager::default());
        ["a", "b", "c"].iter().for_each(|k| store(&z, k));
        std::fs::write(dir.join("junk"), b"x").unwrap();
        std::fs::write(z.file(&dir, "d").with_extension("tmp"), b"x").unwrap();
        // A zone of another name has fresh keys, as after a restart.
        let loader = Manager { files: 2, sleep: Duration::from_secs(5), threshold: Duration::from_secs(10) };
        let again = Zone::at(dir.clone(), &[], ("load2", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), loader, false)).unwrap();
        // While cold, the file of a key the zone does not hold yet is read.
        assert!(again.get("a").is_some());
        assert_eq!(again.load(), Some(Duration::from_secs(5)));
        assert_eq!(again.load(), Some(Duration::from_secs(5)));
        assert_eq!(again.load(), None);
        assert!(!dir.join("junk").exists() && z.file(&dir, "d").with_extension("tmp").exists());
        assert_eq!(again.keys.locked(|t| (t.head.count, t.head.warm, t.head.size > 0)), (3, true, true));
        assert!(again.get("b").is_some() && again.get("c").is_some());
        // Once warm, a file the zone holds no entry for is not read.
        store(&z, "e");
        assert!(z.get("e").is_some() && again.get("e").is_none());
        assert_eq!(again.load(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loader_reads_keys_as_nginx() {
        let md5 = "0123456789abcdefABCDEF0123456789";
        let key = |p: &str| loaded_key(std::path::Path::new(p));
        let want = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89];
        assert_eq!(key(&format!("/c/{md5}")), Some(Some(want)));
        // The key is the last 32 characters of the path, whatever comes before them.
        assert_eq!(key(&format!("/c/x-{md5}")), Some(Some(want)));
        // nginx's temporary files, a dot and 10 digits after the name, are left.
        assert_eq!(key(&format!("/c/{md5}.0000000001")), None);
        // Too short, or not hex digits in the last 32: removed.
        assert_eq!(key("/c/0123"), Some(None));
        assert_eq!(key(&format!("/c/{}", "g".repeat(32))), Some(None));
        assert_eq!(key(&format!("/c/+1{}", &md5[2..])), Some(None));
    }

    #[test]
    fn loader_skips_temp_directories() {
        let (z, dir) = zone("loadtemp", 1 << 20, (u64::MAX, 0), Manager::default());
        let temp = dir.join("temp");
        std::fs::create_dir_all(&temp).unwrap();
        std::fs::write(temp.join("0000000001"), b"x").unwrap();
        std::fs::create_dir_all(dir.join("ab")).unwrap();
        std::fs::write(dir.join("ab").join("junk"), b"x").unwrap();
        let nginx_temp = dir.join(format!("{}.0000000002", "0".repeat(32)));
        std::fs::write(&nginx_temp, b"x").unwrap();
        assert_eq!(z.load(), None);
        assert!(temp.join("0000000001").exists() && nginx_temp.exists());
        assert!(!dir.join("ab").join("junk").exists());
        assert_eq!(z.keys.locked(|t| t.head.count), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
