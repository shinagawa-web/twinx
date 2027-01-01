use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

pub use twinx_engine::cache::*;

use crate::vars::Lines;

#[derive(Debug, Clone)]
pub struct Entry {
    pub status: u16,
    pub ctype: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Arc<Vec<u8>>,
    pub length: Option<usize>,
    pub line: Option<String>,
    pub upstream: Lines,
    until: i64,
    updating: i64,
    error: i64,
    vary: Vec<String>,
    variant: String,
    stamp: Option<(u64, i64, i64, u64)>,
    at: u64,
}

#[derive(Debug)]
pub struct Source {
    pub file: std::fs::File,
    pub path: std::path::PathBuf,
    pub start: u64,
    pub len: u64,
}

#[derive(Debug)]
pub struct Found {
    entry: Arc<Entry>,
    pub source: Option<Source>,
}

impl std::ops::Deref for Found {
    type Target = Entry;

    fn deref(&self) -> &Entry {
        &self.entry
    }
}

impl Found {
    pub fn again(&self) -> Found {
        let source = self.source.as_ref().and_then(|s| s.file.try_clone().ok().map(|file| Source { file, path: s.path.clone(), ..*s }));
        Found { entry: self.entry.clone(), source }
    }
}

impl Entry {
    pub fn conditions(&self) -> Vec<(&'static str, String)> {
        if !matches!(self.status, 200 | 206) { return Vec::new(); }
        let header = |name: &str| self.headers.iter().rev().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.clone());
        let modified = header("last-modified").and_then(|v| crate::expires::http_time(&v)).map(|t| ("If-Modified-Since", crate::expires::http_date(t)));
        modified.into_iter().chain(header("etag").filter(|e| !e.is_empty()).map(|e| ("If-None-Match", e))).collect()
    }

    pub fn intercepted(&self) -> bool {
        self.line.as_deref() == Some("")
    }

    pub fn fresh(&self) -> bool {
        self.until >= crate::clock::seconds()
    }

    fn other_key(&self, key: &str, md5: &[u8; 16], request: &[(String, String)]) -> Option<String> {
        if self.vary.is_empty() { return None }
        let v = variant(md5, &self.vary, request);
        (v != self.variant).then(|| variant_key(key, &v))
    }

    pub fn erring(&self) -> bool {
        self.until.saturating_add(self.error) >= crate::clock::seconds()
    }

    pub fn updating(&self) -> bool {
        self.until.saturating_add(self.updating) >= crate::clock::seconds()
    }
}

pub fn said(headers: &Lines, ignored: &[String], now: i64) -> Option<(Option<i64>, i64)> {
    let (cacheable, valid, updating) = times(headers, ignored, now);
    cacheable.then_some((valid, updating))
}

pub fn renews(headers: &Lines, ignored: &[String], now: i64) -> Option<(i64, i64)> {
    let (_, valid, updating) = times(headers, ignored, now);
    valid.map(|v| (v, updating))
}

fn times(headers: &Lines, ignored: &[String], now: i64) -> (bool, Option<i64>, i64) {
    let (mut cacheable, mut valid, mut updating, mut accel, mut no_cache, mut expired) = (true, None, 0, false, false, false);
    for (name, value) in headers.iter() {
        let name = name.to_ascii_lowercase();
        if ignored.contains(&name) { continue; }
        let lower = value.to_ascii_lowercase();
        match name.as_str() {
            "set-cookie" => cacheable = false,
            "x-accel-expires" if !accel => {
                accel = true;
                let number = |v: &str| v.bytes().all(|c| c.is_ascii_digit()).then(|| v.parse::<i64>().ok()).flatten();
                let n = match value.strip_prefix('@') {
                    Some(at) => number(at),
                    None => match number(value) { Some(0) => { cacheable = false; continue } n => n.map(|n| now.saturating_add(n)) },
                };
                if let Some(n) = n { (valid, no_cache, expired) = (Some(n), false, false); }
            }
            "cache-control" => {
                if !(valid.is_some_and(|v| v != 0) && accel) {
                    if ["no-cache", "no-store", "private"].iter().any(|d| lower.contains(d)) { no_cache = true; continue; }
                    let age = lower.find("s-maxage=").map(|i| i + 9).or_else(|| lower.find("max-age=").map(|i| i + 8));
                    match age.map(|age| seconds(&lower[age..])) { Some(None) => { cacheable = false; continue } Some(Some(0)) => { no_cache = true; continue } Some(Some(n)) => (valid, expired) = (Some(now.saturating_add(n)), false), None => {} }
                }
                match lower.find("stale-while-revalidate=").map(|i| seconds(&lower[i + 23..])) { Some(None) => { cacheable = false; continue } Some(Some(n)) => updating = n, None => {} }
                if let Some(None) = lower.find("stale-if-error=").map(|i| seconds(&lower[i + 15..])) { cacheable = false; }
            }
            "expires" if valid.is_none() => match crate::expires::http_time(value).filter(|t| *t >= now) {
                Some(t) => valid = Some(t),
                None => expired = true,
            },
            _ => {}
        }
    }
    (cacheable && !no_cache && !expired, valid.filter(|&v| v != 0), updating)
}

pub fn stale_if_error(headers: &Lines, ignored: &[String]) -> i64 {
    if_error(headers, ignored, &[]).unwrap_or(0)
}

pub fn stale_if_error_kept(renewal: &Lines, stored: &Lines, ignored: &[String]) -> i64 {
    if_error(stored, ignored, &[]).or_else(|| if_error(renewal, ignored, &["no-cache", "no-store", "private", "s-maxage=", "max-age="])).unwrap_or(0)
}

fn if_error(headers: &Lines, ignored: &[String], ending: &[&str]) -> Option<i64> {
    let controls = headers.iter().filter(|h| h.0.eq_ignore_ascii_case("cache-control") && !ignored.iter().any(|i| i == "cache-control"));
    controls.map(|h| h.1.to_ascii_lowercase()).filter(|lower| !ending.iter().any(|d| lower.contains(d))).filter_map(|lower| {
        let value = |name: &str| lower.find(name).map(|i| seconds(&lower[i + name.len()..]));
        match value("stale-while-revalidate=") { Some(None) => None, updating => value("stale-if-error=").flatten().or(updating.flatten()) }
    }).last()
}

fn seconds(s: &str) -> Option<i64> {
    let digits = s.find([',', ';', ' ']).map_or(s, |end| &s[..end]);
    digits.bytes().try_fold(0i64, |n, c| c.is_ascii_digit().then(|| n.saturating_mul(10).saturating_add((c - b'0') as i64)))
}

pub fn vary(headers: &Lines) -> Option<Vec<String>> {
    let lines: Vec<&str> = headers.iter().filter(|h| h.0.eq_ignore_ascii_case("vary")).map(|h| h.1).collect();
    let all = lines.join(", ");
    if lines.contains(&"*") || all.len() > 128 { return None }
    Some(words(&all).map(str::to_ascii_lowercase).collect())
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', ',']).filter(|w| !w.is_empty())
}

const VARIANT: char = '\u{10FF00}';

fn variant_key(key: &str, variant: &str) -> String {
    format!("{key}{VARIANT}{variant}")
}

fn main_key(key: &str) -> (&str, Option<&str>) {
    key.split_once(VARIANT).map_or((key, None), |(main, variant)| (main, Some(variant)))
}

fn variant(main: &[u8; 16], names: &[String], request: &[(String, String)]) -> String {
    use md5::Digest;
    if names.is_empty() { return String::new() }
    let md5 = md5::Md5::new().chain_update(main).chain_update(crate::vars::raw(&varied(names, request))).finalize().into();
    std::str::from_utf8(&hex(&md5)).unwrap_or_default().to_string()
}

fn varied(names: &[String], request: &[(String, String)]) -> String {
    names.iter().map(|n| {
        let values = request.iter().filter(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str());
        let values: Vec<&str> = if ["accept-charset", "accept-encoding", "accept-language"].contains(&n.as_str()) { values.flat_map(words).collect() } else { values.collect() };
        format!("{n}:{}\n", values.join(","))
    }).collect()
}

const RECENT: usize = 4096;
const RECENT_BYTES: usize = 4 << 20;

#[derive(Debug, Default)]
struct Recent {
    new: HashMap<String, Arc<Entry>>,
    old: HashMap<String, Arc<Entry>>,
    bytes: usize,
}

impl Recent {
    fn get(&mut self, key: &str) -> Option<Arc<Entry>> {
        if let Some(e) = self.new.get(key) { return Some(e.clone()) }
        let (key, e) = self.old.remove_entry(key)?;
        self.push(key, e.clone());
        Some(e)
    }

    fn insert(&mut self, key: String, e: Arc<Entry>) {
        self.remove(&key);
        self.push(key, e);
    }

    fn push(&mut self, key: String, e: Arc<Entry>) {
        self.bytes += weight(&key, &e);
        self.new.insert(key, e);
        if self.new.len() >= RECENT || self.bytes >= RECENT_BYTES {
            self.old = std::mem::take(&mut self.new);
            self.bytes = 0;
        }
    }

    fn remove(&mut self, key: &str) {
        if let Some(e) = self.new.remove(key) { self.bytes -= weight(key, &e); }
        self.old.remove(key);
    }
}

fn weight(key: &str, e: &Entry) -> usize {
    size_of::<Entry>() + key.len() + 2 * e.at as usize
}

#[derive(Debug)]
pub struct Zone {
    dir: Option<std::path::PathBuf>,
    levels: Vec<usize>,
    inactive: i64,
    limits: (u64, u64),
    manager: Manager,
    loader: Manager,
    pending: Mutex<Option<Vec<std::fs::ReadDir>>>,
    pub use_temp: bool,
    pub tag: &'static str,
    entries: Mutex<Recent>,
    shared: OnceLock<(String, u64)>,
    keys: OnceLock<Arc<Keys>>,
    bsize: OnceLock<u64>,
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
    blocks: u64,
    exists: bool,
    newer: usize,
    older: usize,
}

impl Slot {
    fn busy(&self) -> bool {
        self.held || self.refreshing
    }
}

#[derive(Clone, Copy, Default)]
struct Head {
    count: usize,
    watermark: usize,
    size: u64,
    newest: usize,
    oldest: usize,
    warm: bool,
    reach: usize,
}

const _: () = assert!(size_of::<Head>() == HEAD && size_of::<Slot>() == SLOT);

#[derive(Debug)]
struct Keys {
    lock: crate::shm::Owned,
    #[expect(dead_code)]
    memory: crate::shm::Trial,
    head: *mut Head,
    slots: *mut Slot,
    n: usize,
    capacity: usize,
}

unsafe impl Send for Keys {}
unsafe impl Sync for Keys {}

static TABLES: Mutex<Vec<(String, Weak<Keys>)>> = Mutex::new(Vec::new());

#[cfg(test)]
pub fn holding() -> impl Sized {
    TABLES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Looked {
    pub md5: [u8; 16],
    uses: Option<u64>,
}

pub struct At<'k>(pub &'k str, pub &'k str, pub Option<[u8; 16]>);

impl<'k> From<(&'k str, &'k str)> for At<'k> {
    fn from((key, at): (&'k str, &'k str)) -> At<'k> {
        At(key, at, None)
    }
}

fn aimed<'k>(At(key, at, md5): At<'k>, vary: &[String], request: &[(String, String)]) -> (&'k str, [u8; 16], String) {
    let main = md5.filter(|_| at == key).unwrap_or_else(|| digest(key));
    let variant = variant(&main, vary, request);
    if !vary.is_empty() && main_key(at) == (key, Some(&variant)) { (at, digest(at), variant) } else { (key, main, variant) }
}

fn hex(md5: &[u8; 16]) -> [u8; 32] {
    let mut hex = [0; 32];
    for (two, b) in hex.chunks_exact_mut(2).zip(md5) {
        two.copy_from_slice(&[b"0123456789abcdef"[usize::from(b >> 4)], b"0123456789abcdef"[usize::from(b & 15)]]);
    }
    hex
}

fn unhex(hex: &[u8]) -> Option<[u8; 16]> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut md5 = [0; 16];
    if hex.len() != 32 { return None }
    for (b, two) in md5.iter_mut().zip(hex.chunks_exact(2)) { *b = (digit(two[0])? << 4) | digit(two[1])?; }
    Some(md5)
}

pub fn digest(key: &str) -> [u8; 16] {
    use md5::Digest;
    if let Some(md5) = main_key(key).1.and_then(|v| unhex(v.as_bytes())) { return md5 }
    md5::Md5::digest(crate::vars::raw(key)).into()
}

impl Keys {
    fn shared(dir: &std::path::Path, name: &str, size: u64) -> Result<Arc<Keys>, String> {
        let (id, mut tables) = (format!("{name}:{size}:{}", dir.display()), TABLES.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        if let Some(keys) = tables.iter().filter(|t| t.0 == id).find_map(|t| t.1.upgrade()) {
            crate::shm::hold(keys.clone());
            return Ok(keys)
        }
        let keys = Arc::new(Keys::new(name, size)?);
        tables.retain(|t| t.1.strong_count() > 0);
        tables.push((id, Arc::downgrade(&keys)));
        crate::shm::hold(keys.clone());
        Ok(keys)
    }

    fn new(name: &str, size: u64) -> Result<Keys, String> {
        let page = crate::conf::page_size();
        let (capacity, n) = (capacity(size, page), slots(size, page));
        let map = crate::shm::Trial::new(memory(size, page) as usize)?;
        let memory = map.start();
        let slots = unsafe { memory.cast::<u8>().add(size_of::<Head>()) }.cast();
        Ok(Keys { lock: crate::shm::Lock::shared(name)?, memory: map, head: memory.cast(), slots, n, capacity })
    }

    fn locked<R>(&self, f: impl FnOnce(&mut Table) -> R) -> R {
        let _locked = self.lock.lock();
        let mut table = unsafe { Table { head: &mut *self.head, slots: std::slice::from_raw_parts_mut(self.slots, self.n), capacity: self.capacity } };
        f(&mut table)
    }

    fn existing(&self, key: &str, f: impl FnOnce(&mut Slot)) {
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
    fn window(&self, md5: &[u8; 16]) -> impl Iterator<Item = usize> + use<> {
        let (n, home) = (self.slots.len(), u64::from_le_bytes(md5[..8].try_into().unwrap()) as usize);
        (0..n.min(self.head.reach.max(64))).map(move |i| (home % n + i) % n)
    }

    fn free(&mut self, md5: &[u8; 16]) -> Option<usize> {
        let (n, home) = (self.slots.len(), u64::from_le_bytes(md5[..8].try_into().unwrap()) as usize);
        let d = (0..n).find(|&d| !self.slots[(home % n + d) % n].taken)?;
        self.head.reach = self.head.reach.max(d + 1);
        Some((home % n + d) % n)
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

    fn push(&mut self, i: usize) {
        self.unlink(i);
        self.link(i);
    }

    fn link(&mut self, i: usize) {
        let newest = self.head.newest;
        self.slots[i].older = newest;
        if newest == 0 { self.head.oldest = i + 1 } else { self.slots[newest - 1].newer = i + 1 }
        self.head.newest = i + 1;
    }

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
pub struct Held(Arc<Keys>, String, i64);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.existing(&self.1, |s| if s.since == self.2 { s.held = false });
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

    pub fn keep(mut self) -> Refreshed {
        let kept = Refreshed(self.0.keys().clone(), std::mem::take(&mut self.1));
        self.hand_over();
        kept
    }
}

#[derive(Debug)]
pub struct Refreshed(Arc<Keys>, String);

impl Drop for Refreshed {
    fn drop(&mut self) {
        self.0.existing(&self.1, |s| s.refreshing = false);
    }
}

pub fn moved(old: &[Arc<Zone>], new: &[Arc<Zone>]) -> Option<String> {
    let mut new: Vec<&Arc<Zone>> = new.iter().collect();
    new.sort_by_key(|z| z.shared.get());
    new.into_iter().find_map(|z| old.iter().find_map(|o| z.moved_from(o)))
}

impl Zone {
    pub fn at(dir: std::path::PathBuf, levels: &[usize], (name, size): (&str, u64), inactive: i64, limits: (u64, u64), (manager, loader, use_temp): (Manager, Manager, bool)) -> Result<Zone, String> {
        let zone = Zone::unshared(dir, levels, inactive, limits, (manager, loader, use_temp));
        zone.share(name, size)?;
        Ok(zone)
    }

    pub fn unshared(dir: std::path::PathBuf, levels: &[usize], inactive: i64, limits: (u64, u64), (manager, loader, use_temp): (Manager, Manager, bool)) -> Zone {
        Zone { shared: OnceLock::new(), keys: OnceLock::new(), bsize: OnceLock::new(), dir: Some(dir), levels: levels.to_vec(), inactive, limits, manager, loader, pending: Mutex::default(), use_temp, tag: "", entries: Mutex::default() }
    }

    pub fn share(&self, name: &str, size: u64) -> Result<(), String> {
        let keys = Keys::shared(self.dir.as_deref().unwrap_or(std::path::Path::new("")), name, size)?;
        let _ = self.keys.set(keys);
        let _ = self.shared.set((name.to_string(), size));
        Ok(())
    }

    fn moved_from(&self, old: &Zone) -> Option<String> {
        let (name, _) = self.shared.get().filter(|s| old.shared.get() == Some(s) && old.tag == self.tag)?;
        let (new, was) = (self.dir.as_deref()?, old.dir.as_deref()?);
        if new.as_os_str() != was.as_os_str() {
            return Some(format!("cache \"{name}\" uses the \"{}\" cache path while previously it used the \"{}\" cache path", new.display(), was.display()))
        }
        (self.levels != old.levels).then(|| format!("cache \"{name}\" had previously different levels"))
    }

    fn keys(&self) -> &Arc<Keys> {
        self.keys.get().expect("a cache zone is used before it is shared")
    }

    fn block_size(&self) -> Option<u64> {
        if let Some(&bsize) = self.bsize.get() { return Some(bsize) }
        let bsize = fs(self.dir.as_deref()?)?.0;
        Some(*self.bsize.get_or_init(|| bsize))
    }

    pub fn load(&self) -> Option<Duration> {
        let dir = self.dir.as_ref()?;
        if self.keys().locked(|t| t.head.warm) { return None }
        let mut pending = self.pending.lock().unwrap();
        let dirs = pending.get_or_insert_with(|| std::fs::read_dir(dir).into_iter().collect());
        let (start, mut n) = (Instant::now(), 0);
        while let Some(file) = next_file(dirs) {
            self.add_file(&file);
            n += 1;
            if n >= self.loader.files || start.elapsed() >= self.loader.threshold { return Some(self.loader.sleep) }
        }
        *pending = None;
        self.keys().locked(|t| t.head.warm = true);
        None
    }

    fn add_file(&self, file: &std::path::Path) {
        let Some(md5) = loaded_key(file) else { return };
        let Ok(meta) = std::fs::symlink_metadata(file) else { return };
        let bsize = self.block_size().unwrap_or(512);
        let added = md5.filter(|_| meta.len() >= 8).is_some_and(|md5| self.keys().locked(|t| {
            let now = crate::clock::seconds();
            if let Some(i) = t.find(&md5) { t.slots[i].accessed = now; t.push(i); return true }
            if t.head.count >= t.capacity { t.head.watermark = t.head.count - t.head.count / 8; return false }
            let Some(i) = t.free(&md5) else { return false };
            t.slots[i] = Slot { taken: true, md5, accessed: now, exists: true, ..Slot::default() };
            t.head.count += 1;
            t.link(i);
            t.set_blocks(i, blocks(&meta, bsize));
            true
        }));
        if !added { let _ = std::fs::remove_file(file); }
    }

    fn with<R>(&self, key: &str, f: impl FnOnce(&mut Table, usize) -> R) -> R {
        self.with_digest(digest(key), f)
    }

    fn with_digest<R>(&self, md5: [u8; 16], f: impl FnOnce(&mut Table, usize) -> R) -> R {
        self.keys().locked(|t| {
            let i = match t.find(&md5) {
                Some(i) => i,
                None => {
                    if t.head.count >= t.capacity {
                        t.head.watermark = t.head.count - t.head.count / 8;
                        self.forced(t);
                    }
                    let free = t.window(&md5).find(|&i| !t.slots[i].taken);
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

    fn remove(&self, t: &mut Table, i: usize) {
        let md5 = t.forget(i);
        if let Some(dir) = &self.dir { let _ = std::fs::remove_file(self.named(dir, &md5)); }
    }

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

    pub fn manage(&self) -> Duration {
        let (start, mut files) = (Instant::now(), 0);
        let mut paced = || { files += 1; files >= self.manager.files || start.elapsed() >= self.manager.threshold };
        let now = crate::clock::seconds();
        let wait = loop {
            let wait = self.keys().locked(|t| {
                let Some(i) = t.head.oldest.checked_sub(1) else { return Some(10) };
                let left = t.slots[i].accessed.saturating_add(self.inactive).saturating_sub(now);
                if left > 0 { return Some(left.min(10) as u64) }
                if t.slots[i].busy() { t.slots[i].accessed = now; t.push(i) } else { self.remove(t, i) }
                None
            });
            if let Some(wait) = wait { break wait }
            if paced() { break 0 }
        };
        if wait == 0 { return self.manager.sleep }
        let bsize = self.block_size().unwrap_or(512);
        loop {
            let (size, count, watermark) = self.keys().locked(|t| (t.head.size, t.head.count, t.head.watermark));
            if size < self.limits.0 / bsize && (watermark == 0 || count < watermark) {
                let free = self.dir.as_deref().and_then(fs).map(|f| f.1);
                if self.limits.1 == 0 || free.is_none_or(|free| free > self.limits.1) { break }
            }
            let wait = self.keys().locked(|t| self.forced(t));
            if wait > 0 { return Duration::from_secs(wait) }
            if paced() { return self.manager.sleep }
        }
        Duration::from_secs(wait)
    }

    fn touched(&self, md5: [u8; 16], counts: bool) -> (bool, Option<u64>) {
        let now = crate::clock::seconds();
        self.with_digest(md5, |t, i| {
            t.push(i);
            t.slots[i].accessed = now;
            let there = !t.head.warm || t.slots[i].exists;
            (there, (counts && !there).then(|| { t.slots[i].uses += 1; t.slots[i].uses }))
        })
    }

    fn file(&self, dir: &std::path::Path, key: &str) -> std::path::PathBuf {
        self.named(dir, &digest(key))
    }

    fn named(&self, dir: &std::path::Path, md5: &[u8; 16]) -> std::path::PathBuf {
        let hex = hex(md5);
        let name = std::str::from_utf8(&hex).unwrap_or_default();
        let mut path = std::path::PathBuf::with_capacity(dir.as_os_str().len() + 1 + self.levels.iter().map(|l| l + 1).sum::<usize>() + name.len());
        path.push(dir);
        let mut end = name.len();
        for &l in &self.levels { path.push(&name[end - l..end]); end -= l; }
        path.push(name);
        path
    }

    fn kept(&self, key: &str) -> Option<Kept> {
        let md5 = digest(key);
        self.kept_at(key, md5, self.touched(md5, false).0)
    }

    fn looked(&self, key: &str) -> (Looked, Option<Kept>) {
        let md5 = digest(key);
        let (there, uses) = self.touched(md5, self.dir.is_some());
        (Looked { md5, uses }, self.kept_at(key, md5, there))
    }

    fn kept_at(&self, key: &str, md5: [u8; 16], there: bool) -> Option<Kept> {
        let Some(dir) = &self.dir else { return self.entries.lock().unwrap().get(key).map(|e| (e, None)) };
        let opened = there.then(|| self.named(dir, &md5)).and_then(|path| { let file = std::fs::File::open(&path).ok()?; Some((stamped(&file)?, file, path)) });
        let stamp = opened.as_ref().map(|o| o.0);
        let known = {
            let mut entries = self.entries.lock().unwrap();
            let known = entries.get(key).filter(|e| stamp.is_some() && e.stamp == stamp);
            if known.is_none() { entries.remove(key); }
            known
        };
        let (stamp, file, path) = opened?;
        let e = match known {
            Some(e) => e,
            None => {
                let (e, at, _) = located(&file, key, stamp.3)?;
                let e = Arc::new(Entry { stamp: Some(stamp), at, ..e });
                self.entries.lock().unwrap().insert(key.to_string(), e.clone());
                self.record(key);
                e
            }
        };
        Some((e, Some((file, path))))
    }

    #[cfg(test)]
    fn filled(&self, key: &str, e: Entry) -> Option<Entry> {
        let (Some(dir), Some(stamp)) = (&self.dir, e.stamp) else { return Some(e) };
        let mut f = std::fs::File::open(self.file(dir, key)).ok()?;
        if stamped(&f) != Some(stamp) { return None }
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(e.at)).ok()?;
        let len = stamp.3.checked_sub(e.at)?;
        let mut body = Vec::new();
        f.take(len).read_to_end(&mut body).ok()?;
        (body.len() as u64 == len).then(|| Entry { body: Arc::new(body), ..e })
    }

    #[cfg(test)]
    fn resolve<'k>(&self, key: &'k str, request: &[(String, String)]) -> Cow<'k, str> {
        self.resolved(key, request).0
    }

    pub fn resolved<'k>(&self, key: &'k str, request: &[(String, String)]) -> (Cow<'k, str>, Looked) {
        let (looked, found) = self.looked(key);
        match found.and_then(|(e, _)| e.other_key(key, &looked.md5, request)) {
            None => (Cow::Borrowed(key), looked),
            Some(other) => {
                let md5 = digest(&other);
                (Cow::Owned(other), Looked { md5, uses: None })
            }
        }
    }

    pub fn look<'k>(&self, key: &'k str, request: &[(String, String)]) -> (Cow<'k, str>, Option<Found>, Looked) {
        let (looked, found) = self.looked(key);
        match found.as_ref().and_then(|(e, _)| e.other_key(key, &looked.md5, request)) {
            None => (Cow::Borrowed(key), found.and_then(opened), looked),
            Some(other) => {
                drop(found);
                let (looked, e) = self.looked(&other);
                (Cow::Owned(other), e.and_then(opened), looked)
            }
        }
    }

    pub fn renew(&self, key: &str, found: &Found, (until, updating, error): (i64, i64, i64), vary: Option<(Vec<String>, &[(String, String)])>) {
        let Some(dir) = &self.dir else { return };
        let Ok(old) = std::fs::OpenOptions::new().read(true).write(true).open(self.file(dir, key)) else { return };
        let Some((ino, _, _, size)) = stamped(&old) else { return };
        if found.stamp.is_none_or(|s| (s.0, s.3) != (ino, size)) { return }
        let Some((mut e, at, len)) = located(&old, key, size) else { return };
        if (at, e.status, &e.headers) != (found.at, found.status, &found.headers) { return }
        (e.until, e.updating, e.error) = (until, updating, error);
        if let Some((names, request)) = vary { e.variant = variant(&digest(main_key(key).0), &names, request); e.vary = names; }
        let mut head = encode(key, &e);
        let end = head.len();
        head[end - 8..].copy_from_slice(&len.to_le_bytes());
        if end as u64 != at || std::os::unix::fs::FileExt::write_all_at(&old, &head, 0).is_err() { return }
        self.entries.lock().unwrap().remove(key);
    }

    fn move_to(&self, file: &std::path::Path, mut temp: Temp) -> Result<Option<std::fs::Metadata>, String> {
        let copied = |_| {
            let part = numbered(file, 1);
            let copied = std::fs::copy(&temp.1, &part).and_then(|_| std::fs::rename(&part, file));
            if copied.is_err() { let _ = std::fs::remove_file(&part); }
            copied.map(|()| false)
        };
        let renamed = || std::fs::rename(&temp.1, file).map(|()| true);
        let moved = match renamed() {
            Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => copied(err),
            Err(_) => owner_dirs(file.parent().unwrap_or(file)).and_then(|()| renamed().or_else(copied)),
            done => done,
        };
        let renamed = moved.map_err(|err| crate::spool::failed(&format!("rename() \"{}\" to", temp.1.display()), file, &err))?;
        if renamed { temp.1.clear(); }
        Ok(temp.0.metadata().ok().filter(|_| renamed))
    }

    #[cfg(test)]
    pub fn get(&self, key: &str) -> Option<Entry> {
        let e = self.kept(key).map(|k| Entry::clone(&k.0)).filter(Entry::fresh)?;
        self.filled(key, e)
    }

    #[cfg(test)]
    pub fn stale(&self, key: &str) -> Option<Entry> {
        let e = self.kept(key).map(|k| Entry::clone(&k.0))?;
        self.filled(key, e)
    }

    pub fn get_open(&self, key: &str) -> Option<Found> {
        self.kept(key).filter(|k| k.0.fresh()).and_then(opened)
    }

    pub fn refresh(&self, key: &str) -> Option<Refresh<'_>> {
        self.with(key, |t, i| !std::mem::replace(&mut t.slots[i].refreshing, true)).then(|| Refresh(self, key.to_string()))
    }

    pub fn release(&self, key: &str) {
        self.keys().existing(key, |s| s.refreshing = false);
    }

    pub fn used(&self, looked: &Looked) -> u64 {
        looked.uses.unwrap_or_else(|| self.with_digest(looked.md5, |t, i| { t.slots[i].uses += 1; t.slots[i].uses }))
    }

    pub fn temp_open(&self, (temp_dir, levels): (&std::path::Path, &[usize])) -> Result<Option<Temp>, String> {
        if self.dir.is_none() { return Ok(None) }
        crate::spool::open_new_if(temp_dir, levels, |at| temp_dir_there(temp_dir, levels, at)).map(|(file, path)| Some(Temp(file, path)))
    }

    pub fn temp_beside(&self, at: At, (vary, request): (&[String], &[(String, String)])) -> Result<Option<Temp>, String> {
        let Some(dir) = &self.dir else { return Ok(None) };
        self.beside(dir, &self.named(dir, &aimed(at, vary, request).1)).map(Some)
    }

    fn beside(&self, dir: &std::path::Path, file: &std::path::Path) -> Result<Temp, String> {
        let mut temp = numbered(file, 1);
        loop {
            match std::os::unix::fs::OpenOptionsExt::mode(std::fs::OpenOptions::new().write(true).create_new(true), 0o600).open(&temp) {
                Ok(f) => return Ok(Temp(f, temp)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => temp = numbered(file, std::process::id().into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !self.levels.is_empty() => {
                    let mut level = dir.to_path_buf();
                    for name in file.strip_prefix(dir).unwrap_or(file).iter().take(self.levels.len()) {
                        level.push(name);
                        match std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&level) {
                            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(crate::spool::failed("mkdir()", &level, &e)),
                            _ => {}
                        }
                    }
                }
                Err(e) => return Err(crate::spool::failed("open()", &temp, &e)),
            }
        }
    }

    pub fn put<'k, U: Into<Lines>>(&self, key: impl Into<At<'k>>, (status, ctype, headers, body): (u16, Option<String>, Vec<(String, String)>, Vec<u8>), (length, line, upstream): (Option<usize>, Option<String>, U), (until, updating, error): (i64, i64, i64), (vary, request): (Vec<String>, &[(String, String)]), temp: Option<Temp>) -> Option<String> {
        let (key, md5, variant) = aimed(key.into(), &vary, request);
        let e = Entry { status, ctype, headers, body: Arc::new(body), length, line, upstream: upstream.into(), until, updating, error, vary, variant, stamp: None, at: 0 };
        let Some(dir) = &self.dir else {
            self.touched(md5, false);
            self.entries.lock().unwrap().insert(key.to_string(), Arc::new(e));
            return None;
        };
        let file = self.named(dir, &md5);
        let temp = temp.map_or_else(|| self.beside(dir, &file), Ok);
        match temp.and_then(|temp| Filling::new(temp, (key, md5), &encode(key, &e), e.body.len())) { Ok(filling) => self.finish(filling), Err(msg) => Some(msg) }
    }

    pub fn start(&self, key: At, (status, ctype, headers): (u16, Option<String>, Vec<(String, String)>), (length, line, upstream): (Option<usize>, Option<String>, Lines), (until, updating, error): (i64, i64, i64), (vary, request): (Vec<String>, &[(String, String)]), temp: Temp, piece: &[u8]) -> Result<Filling, String> {
        let (key, md5, variant) = aimed(key, &vary, request);
        let e = Entry { status, ctype, headers, body: Arc::new(piece.to_vec()), length, line, upstream, until, updating, error, vary, variant, stamp: None, at: 0 };
        Filling::new(temp, (key, md5), &encode(key, &e), piece.len())
    }

    pub fn finish(&self, filling: Filling) -> Option<String> {
        let dir = self.dir.as_ref()?;
        let Filling { temp, key, md5, .. } = match filling.whole() { Ok(filling) => filling, Err(msg) => return Some(msg) };
        let file = self.named(dir, &md5);
        let saved = match self.move_to(&file, temp) { Ok(saved) => saved, Err(msg) => return Some(msg) };
        self.entries.lock().unwrap().remove(&key);
        let blocks = self.blocks_of(dir, &file, saved);
        let now = crate::clock::seconds();
        self.with_digest(md5, |t, i| {
            t.push(i);
            t.slots[i].accessed = now;
            if let Some(blocks) = blocks { t.slots[i].exists = true; t.set_blocks(i, blocks); }
        });
        None
    }

    fn blocks_of(&self, dir: &std::path::Path, file: &std::path::Path, known: Option<std::fs::Metadata>) -> Option<u64> {
        let bsize = self.block_size()?;
        match known.or_else(|| std::fs::metadata(file).ok()) {
            Some(m) => Some(blocks(&m, bsize)),
            None => fs(dir).map(|_| 0),
        }
    }

    fn record(&self, key: &str) {
        let Some(dir) = &self.dir else { return };
        let md5 = digest(key);
        let Some(blocks) = self.blocks_of(dir, &self.named(dir, &md5), None) else { return };
        self.with_digest(md5, |t, i| { t.slots[i].exists = true; t.set_blocks(i, blocks) });
    }

    pub async fn lock(&self, key: &str, wait: Duration, age: Duration) -> Option<Held> {
        let (deadline, age) = (Instant::now() + wait, i64::try_from(age.as_millis()).unwrap_or(i64::MAX));
        loop {
            let now = crate::clock::now().as_millis() as i64;
            let (took, since) = self.with(key, |t, i| {
                let s = &mut t.slots[i];
                let took = !s.held || s.since.saturating_add(age) <= now;
                if took { (s.held, s.since) = (true, now) }
                (took, s.since)
            });
            if took { return Some(Held(self.keys().clone(), key.to_string(), since)) }
            if Instant::now() >= deadline { return None }
            let aged = Duration::from_millis(u64::try_from(since.saturating_add(age) - now).unwrap_or(0));
            tokio::time::sleep(aged.min(deadline.saturating_duration_since(Instant::now())).min(Duration::from_millis(500))).await;
        }
    }
}

#[derive(Debug)]
pub struct Temp(std::fs::File, std::path::PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        if !self.1.as_os_str().is_empty() { let _ = std::fs::remove_file(&self.1); }
    }
}

#[derive(Debug)]
pub struct Filling { temp: Temp, key: String, md5: [u8; 16], at: u64, first: u64, len: u64 }

impl Filling {
    fn new(temp: Temp, (key, md5): (&str, [u8; 16]), data: &[u8], body: usize) -> Result<Filling, String> {
        let mut filling = Filling { temp, key: key.to_string(), md5, at: (data.len() - body - 8) as u64, first: body as u64, len: 0 };
        filling.write(data)?;
        filling.len = filling.first;
        Ok(filling)
    }

    pub fn write(&mut self, piece: &[u8]) -> Result<(), String> {
        std::io::Write::write_all(&mut &self.temp.0, piece).map_err(|e| crate::spool::failed("write()", &self.temp.1, &e))?;
        self.len += piece.len() as u64;
        Ok(())
    }

    fn whole(self) -> Result<Filling, String> {
        if self.len != self.first {
            std::os::unix::fs::FileExt::write_all_at(&self.temp.0, &self.len.to_le_bytes(), self.at).map_err(|e| crate::spool::failed("pwrite()", &self.temp.1, &e))?;
        }
        Ok(self)
    }
}

fn temp_dir_there(temp_dir: &std::path::Path, levels: &[usize], at: &std::path::Path) -> Result<(), String> {
    if temp_dir.is_dir() { return Ok(()) }
    let first = at.strip_prefix(temp_dir).ok().and_then(|p| p.components().next()).map_or_else(|| at.to_path_buf(), |c| temp_dir.join(c));
    let call = if levels.is_empty() { "open()" } else { "mkdir()" };
    Err(crate::spool::failed(call, &first, &std::io::Error::from_raw_os_error(2)))
}

pub fn numbered(file: &std::path::Path, add: u64) -> std::path::PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(format!(".{:010}", crate::shm::temp_number(add) as u32));
    name.into()
}

type Kept = (Arc<Entry>, Option<(std::fs::File, std::path::PathBuf)>);

fn opened((entry, file): Kept) -> Option<Found> {
    let source = match (file, entry.stamp) {
        (Some((file, path)), Some(stamp)) => Some(Source { file, path, start: entry.at, len: stamp.3.checked_sub(entry.at)? }),
        _ => None,
    };
    Some(Found { entry, source })
}

fn stamped(f: &std::fs::File) -> Option<(u64, i64, i64, u64)> {
    f.metadata().ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
}

fn located(f: impl Read, key: &str, size: u64) -> Option<(Entry, u64, u64)> {
    let (k, e, at, len) = head(&mut std::io::BufReader::new(f))?;
    let (main, variant) = main_key(key);
    let same = k == main && variant.is_none_or(|v| e.vary.is_empty() || e.variant == v);
    (same && at.checked_add(len)? == size).then_some((e, at, len))
}

fn owner_dirs(dir: &std::path::Path) -> std::io::Result<()> {
    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700).create(dir)
}

fn blocks(m: &std::fs::Metadata, bsize: u64) -> u64 {
    let on_disk = m.blocks() * 512;
    let size = if on_disk > m.len() && on_disk < m.len() + 8 * m.blksize() { on_disk } else { m.len() };
    size.div_ceil(bsize)
}

fn loaded_key(file: &std::path::Path) -> Option<Option<[u8; 16]>> {
    use std::os::unix::ffi::OsStrExt;
    let path = file.as_os_str().as_bytes();
    if path.len() < 32 { return Some(None) }
    if path.len() >= 32 + 1 + 10 && path[path.len() - 11] == b'.' { return None }
    Some(unhex(&path[path.len() - 32..]))
}

fn next_file(dirs: &mut Vec<std::fs::ReadDir>) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    while let Some(entries) = dirs.last_mut() {
        let Some(e) = entries.next() else { dirs.pop(); continue };
        let Ok(e) = e else { continue };
        let Ok(kind) = e.file_type() else { continue };
        let path = e.path();
        if kind.is_dir() {
            if !path.as_os_str().as_bytes().ends_with(b"/temp") && let Ok(d) = std::fs::read_dir(&path) { dirs.push(d) }
        } else if kind.is_file() { return Some(path) } else { let _ = std::fs::remove_file(path); }
    }
    None
}

#[allow(clippy::unnecessary_cast)]
fn fs(dir: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 { return None }
    let bsize = st.f_bsize as u64;
    let bsize = if bsize == 0 || bsize % 512 != 0 || bsize > crate::conf::page_size() { 512 } else { bsize };
    Some((bsize, (st.f_bavail as u64).saturating_mul(st.f_bsize as u64)))
}

fn encode(key: &str, e: &Entry) -> Vec<u8> {
    let headers = || e.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).chain(e.upstream.iter());
    let (count, size) = headers().fold((13, 0), |(count, size), (n, v)| (count + 2, size + n.len() + v.len()));
    let (ctype, line) = (e.ctype.as_deref().unwrap_or_default(), e.line.as_deref().unwrap_or_default());
    let mut out = Vec::with_capacity(8 * (count + 2) + size + key.len() + ctype.len() + line.len() + e.body.len() + 256);
    out.extend_from_slice(&(count as u64).to_le_bytes());
    let mut field = |f: &[u8]| {
        out.extend_from_slice(&(f.len() as u64).to_le_bytes());
        out.extend_from_slice(f);
    };
    field(e.status.to_string().as_bytes());
    for n in [e.until, e.updating, e.error] { field(format!("{n:020}").as_bytes()); }
    field(format!("{:,<128}", e.vary.join(",")).as_bytes());
    field(format!("{:32}", e.variant).as_bytes());
    field(main_key(key).0.as_bytes());
    field(e.ctype.is_some().to_string().as_bytes());
    field(ctype.as_bytes());
    field(e.length.map_or_else(String::new, |n| n.to_string()).as_bytes());
    field(e.line.is_some().to_string().as_bytes());
    field(line.as_bytes());
    field(e.headers.len().to_string().as_bytes());
    for (n, v) in headers() { field(n.as_bytes()); field(v.as_bytes()); }
    field(&e.body);
    out
}

#[cfg(test)]
fn decode(b: &[u8]) -> Option<(String, Entry)> {
    let count = u64::from_le_bytes(b.get(..8)?.try_into().ok()?) as usize;
    let mut at = 8;
    let mut field = || { let n = u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?) as usize; let f = b.get(at + 8..(at + 8).checked_add(n)?)?; at += 8 + n; Some(f) };
    let strings = (0..count).map(|_| field().and_then(|f| String::from_utf8(f.to_vec()).ok())).collect::<Option<Vec<String>>>()?;
    let body = Arc::new(field()?.to_vec());
    entry(strings, body)
}

fn head(r: &mut impl Read) -> Option<(String, Entry, u64, u64)> {
    fn number(r: &mut impl Read) -> Option<u64> { let mut n = [0; 8]; r.read_exact(&mut n).ok().map(|()| u64::from_le_bytes(n)) }
    let count = number(r)?;
    let mut at = 8u64;
    let mut strings = Vec::new();
    for _ in 0..count {
        let n = number(r)?;
        let mut f = Vec::new();
        r.by_ref().take(n).read_to_end(&mut f).ok()?;
        if f.len() as u64 != n { return None }
        strings.push(String::from_utf8(f).ok()?);
        at = at.checked_add(8)?.checked_add(n)?;
    }
    let length = number(r)?;
    let (key, e) = entry(strings, Arc::default())?;
    Some((key, e, at.checked_add(8)?, length))
}

fn entry(strings: Vec<String>, body: Arc<Vec<u8>>) -> Option<(String, Entry)> {
    let [status, until, updating, error, vary, variant, key, typed, ctype, length, lined, line, count] = <[String; 13]>::try_from(strings.get(..13)?.to_vec()).ok()?;
    let mut headers: Vec<(String, String)> = strings[13..].chunks_exact(2).map(|h| (h[0].clone(), h[1].clone())).collect();
    let upstream = headers.split_off(count.parse::<usize>().ok()?.min(headers.len()));
    let vary = vary.split(',').filter(|n| !n.is_empty()).map(str::to_string).collect();
    Some((key, Entry { status: status.parse().ok()?, ctype: (typed == "true").then_some(ctype), headers, body, length: length.parse().ok(), line: (lined == "true").then_some(line), upstream: upstream.into(), until: until.parse().ok()?, updating: updating.parse().ok()?, error: error.parse().ok()?, vary, variant: variant.trim_end().to_string(), stamp: None, at: 0 }))
}

pub fn validity(valid: &[(Option<u16>, Duration)], status: u16) -> Option<Duration> {
    valid.iter().find(|v| v.0.is_none_or(|s| s == status)).map(|v| v.1).filter(|t| !t.is_zero())
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Default for Zone {
        fn default() -> Zone {
            Zone { dir: None, levels: Vec::new(), inactive: 600, limits: (u64::MAX, 0), manager: Manager::default(), loader: Manager::default(), pending: Mutex::default(), use_temp: false, tag: "", entries: Mutex::default(), shared: OnceLock::new(), keys: OnceLock::from(Arc::new(Keys::new("test", 1 << 20).unwrap())), bsize: OnceLock::new() }
        }
    }

    fn strings(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    fn foo(value: &str) -> String {
        variant(&digest("k"), &strings(&["foo"]), &h(&[("Foo", value)]))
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
            let (none, age, long) = (Duration::ZERO, Duration::from_millis(100), Duration::from_secs(600));
            let first = z.lock("k", long, long).await.unwrap();
            assert!(z.lock("other", none, long).await.is_some());
            assert!(z.lock("k", none, long).await.is_none());
            let start = Instant::now();
            let second = z.lock("k", long, age).await.unwrap();
            let third = z.lock("k", long, age).await.unwrap();
            assert!(start.elapsed() >= age * 9 / 10);
            drop(first);
            assert!(z.lock("k", none, long).await.is_none());
            drop(third);
            let fourth = z.lock("k", none, long).await.unwrap();
            drop(second);
            assert!(z.lock("k", none, long).await.is_none());
            drop(fourth);
            assert!(z.lock("k", none, long).await.is_some());
        });
    }

    fn h(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
    }

    #[test]
    fn headers_say_how_long() {
        let none: &[String] = &[];
        let said = |list: &[(&str, &str)]| said(&h(list).into(), none, 1000);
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
        assert_eq!(stale_if_error(&h(&[("Cache-Control", "max-age=1, stale-if-error=60")]).into(), none), 60);
        assert_eq!(stale_if_error(&h(&[("Cache-Control", "stale-if-error=60")]).into(), &["cache-control".to_string()]), 0);
        assert_eq!(stale_if_error(&h(&[("Expires", "0")]).into(), none), 0);
        let error = |value: &str| stale_if_error(&h(&[("Cache-Control", value)]).into(), none);
        assert_eq!(error("max-age=1, stale-while-revalidate=60"), 60);
        assert_eq!(error("stale-if-error=5, stale-while-revalidate=60"), 5);
        assert_eq!(error("stale-while-revalidate=60, stale-if-error=0"), 0);
        assert_eq!(error("stale-while-revalidate=x, stale-if-error=5"), 0);
        let kept = |renewal: &str, stored: &str| stale_if_error_kept(&h(&[("Cache-Control", renewal)]).into(), &h(&[("Cache-Control", stored)]).into(), none);
        assert_eq!(kept("public", "stale-if-error=60"), 60);
        assert_eq!(kept("stale-if-error=5", "stale-if-error=0"), 0);
        assert_eq!(kept("stale-if-error=5", "max-age=1"), 5);
        assert_eq!(kept("max-age=0, stale-if-error=5", "max-age=1"), 0);
        let renews = |list: &[(&str, &str)]| renews(&h(list).into(), none, 1000);
        assert_eq!(renews(&[("Set-Cookie", "a"), ("Cache-Control", "max-age=60, stale-while-revalidate=5")]), Some((1060, 5)));
        assert_eq!(renews(&[("Cache-Control", "max-age=60"), ("X-Accel-Expires", "0")]), Some((1060, 0)));
        assert_eq!(renews(&[("Cache-Control", "max-age=60"), ("Cache-Control", "no-cache")]), Some((1060, 0)));
        assert_eq!(renews(&[("Cache-Control", "max-age=60, stale-while-revalidate=x")]), Some((1060, 0)));
        assert_eq!(renews(&[("Set-Cookie", "a"), ("Cache-Control", "no-cache")]), None);
        let ignored = ["set-cookie".to_string(), "cache-control".to_string()];
        assert_eq!(super::said(&h(&[("Set-Cookie", "a"), ("Cache-Control", "no-cache")]).into(), &ignored, 1000), Some((None, 0)));
    }

    #[test]
    fn conditions_of_what_is_kept() {
        let entry = |status, headers: &[(&str, &str)]| Entry { status, ctype: None, headers: h(headers), body: Arc::default(), length: None, line: None, upstream: Lines::default(), until: 0, updating: 0, error: 0, vary: Vec::new(), variant: String::new(), stamp: None, at: 0 };
        let both = [("Last-Modified", "Mon, 02 Mar 2015 17:20:58 GMT"), ("ETag", "\"x\"")];
        assert_eq!(entry(200, &both).conditions(), [("If-Modified-Since", "Mon, 02 Mar 2015 17:20:58 GMT".to_string()), ("If-None-Match", "\"x\"".to_string())]);
        assert_eq!(entry(206, &both[1..]).conditions(), [("If-None-Match", "\"x\"".to_string())]);
        assert!(entry(201, &both).conditions().is_empty());
        assert!(entry(200, &[("Last-Modified", "never")]).conditions().is_empty());
        assert!(entry(200, &[("ETag", "")]).conditions().is_empty());
        let (z, dir) = zone("conditions", 1 << 20, (u64::MAX, 0), Manager::default());
        z.put(("k", "k"), (200, None, Vec::new(), Vec::new()), (None, None, Vec::new()), (0, 0, 0), (Vec::new(), &[]), None);
        assert!(z.get("k").is_none());
        let e = z.look("k", &[]).1.unwrap();
        z.renew("k", &e, (crate::clock::seconds() + 60, 0, 0), None);
        z.renew("other", &e, (0, 0, 0), None);
        assert!(z.get("k").is_some() && z.stale("other").is_none());
        z.renew("k", &e, (crate::clock::seconds() + 60, 0, 0), Some((vec!["foo".into()], &h(&[("Foo", "a")]))));
        assert_eq!((z.resolve("k", &h(&[("Foo", "a")])), z.resolve("k", &[])), ("k".into(), variant_key("k", &foo("")).into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn variants_by_vary() {
        let variant = |names: &[String], request: &[(String, String)]| variant(&digest("k"), names, request);
        assert_eq!(vary(&h(&[("Vary", ",, Accept-encoding , ,"), ("vary", "Foo")]).into()), Some(vec!["accept-encoding".to_string(), "foo".to_string()]));
        assert_eq!(vary(&h(&[("Vary", "Foo, *")]).into()), Some(vec!["foo".to_string(), "*".to_string()]));
        assert_eq!(vary(&h(&[("Vary", "*"), ("Vary", "Foo")]).into()), None);
        assert_eq!(vary(&h(&[("Vary", "Foo Bar\t,\tBaz")]).into()), Some(vec!["foo".to_string(), "bar\t".to_string(), "\tbaz".to_string()]));
        assert!(vary(&h(&[("Vary", "Foo"), ("Vary", &"a".repeat(123))]).into()).is_some());
        assert_eq!(vary(&h(&[("Vary", "Foo"), ("Vary", &"a".repeat(124))]).into()), None);
        assert_eq!(vary(&Lines::default()), Some(Vec::new()));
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
        z.put(("k", &*other), answer("d"), (None, None, Vec::new()), valid, (names.clone(), &deflate), None);
        assert_eq!((&**z.get("k").unwrap().body, &**z.get(&other).unwrap().body), (b"g".as_slice(), b"d".as_slice()));
        z.put(("k", &*other), answer("n"), (None, None, Vec::new()), valid, (Vec::new(), &deflate), None);
        assert_eq!((z.resolve("k", &deflate), &**z.get("k").unwrap().body), ("k".into(), b"n".as_slice()));
    }

    #[test]
    fn kept_in_files() {
        let dir = std::env::temp_dir().join(format!("twinx-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let z = Zone::at(dir.clone(), &[1, 2], ("t", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let valid = (crate::clock::seconds() + 60, 5, 7);
        let headers = h(&[("ETag", "\"x\""), ("Vary", "Foo")]);
        z.put(("k", "k"), (200, Some("text/plain".into()), headers.clone(), b"body".to_vec()), (None, None, Vec::new()), valid, (vec!["foo".into()], &h(&[("Foo", "1")])), None);
        z.put(("n", "n"), (404, None, Vec::new(), Vec::new()), (Some(3), Some("404 Gone".into()), h(&[("X-A", "a"), ("X-A", "b")])), valid, (Vec::new(), &[]), None);
        z.renew("n", &z.look("n", &[]).1.unwrap(), (valid.0 + 1, 0, 0), None);
        std::fs::write(dir.join("junk"), b"x").unwrap();
        let again = Zone::at(dir.clone(), &[1, 2], ("t", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let e = again.get("k").unwrap();
        assert_eq!((e.status, e.ctype.as_deref(), e.headers.clone(), (*e.body).clone(), e.updating, e.error), (200, Some("text/plain"), headers, b"body".to_vec(), 5, 7));
        assert_eq!(again.resolve("k", &h(&[("Foo", "2")])), variant_key("k", &foo("2")));
        assert_eq!(again.get("n").map(|e| (e.status, e.ctype, e.until, e.length)), Some((404, None, valid.0 + 1, Some(3))));
        assert_eq!(again.get("n").map(|e| (e.line, e.upstream)), Some((Some("404 Gone".into()), h(&[("X-A", "a"), ("X-A", "b")]).into())));
        assert_eq!(e.length, None);
        assert!(decode(&encode("k", &e)[..20]).is_none());
        let whole = encode("k", &e);
        let (key, read, at, length) = head(&mut whole.as_slice()).unwrap();
        assert_eq!((key.as_str(), at, length, read.body.len()), ("k", whole.len() as u64 - 4, 4, 0));
        assert_eq!(&whole[at as usize..], b"body");
        assert!(head(&mut &whole[..20]).is_none());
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
    fn renewed_in_place() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("twinx-cache-renew-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let open = || Zone::at(dir.clone(), &[1, 2], ("r", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let z = open();
        let now = crate::clock::seconds();
        let body: Vec<u8> = (0..(3 << 20) + 7).map(|i: usize| (i * 31 % 251) as u8).collect();
        let headers = h(&[("ETag", "\"x\"")]);
        z.put(("k", "k"), (200, Some("text/plain".into()), headers.clone(), body.clone()), (Some(body.len()), None, Vec::new()), (now - 10, 0, 7), (Vec::new(), &[]), None);
        let file = z.file(&dir, "k");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let kept = || { let m = std::fs::metadata(&file).unwrap(); (m.ino(), m.mode(), m.len()) };
        let before = kept();
        let e = z.look("k", &[]).1.unwrap();
        assert!(!e.fresh());
        let long = "x".repeat(128);
        for (until, updating, error, names) in [(now + 60, 5, 9, vec!["foo"]), (i64::MAX, i64::MAX, i64::MAX, vec![long.as_str()]), (7, -1, -1, vec![]), (i64::MIN, 0, 0, vec!["foo", "bar"]), (now + 90, 12345, 7, vec!["foo"])] {
            let (names, request) = (strings(&names), h(&[("Foo", "1")]));
            let v = variant(&digest("k"), &names, &request);
            z.renew("k", &e, (until, updating, error), Some((names.clone(), &request)));
            assert_eq!(kept(), before);
            let (key, e) = decode(&std::fs::read(&file).unwrap()).unwrap();
            assert_eq!((key.as_str(), e.until, e.updating, e.error), ("k", until, updating, error));
            assert_eq!((&e.vary, &e.variant, &e.headers, e.length), (&names, &v, &headers, Some(body.len())));
            assert!(*e.body == body);
            for zone in [&z, &open()] {
                let e = zone.stale("k").unwrap();
                assert_eq!((e.until, e.updating, e.error, &e.vary, &e.variant), (until, updating, error, &names, &v));
                assert!(*e.body == body);
            }
        }
        assert_eq!(std::fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
        std::fs::write(&file, b"garbage").unwrap();
        z.renew("k", &e, (now + 90, 0, 0), None);
        assert_eq!(std::fs::read(&file).unwrap(), b"garbage");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn head_leaves_the_body_unread() {
        struct Counted(std::fs::File, u64);
        impl Read for Counted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1 += n as u64;
                Ok(n)
            }
        }
        let dir = std::env::temp_dir().join(format!("twinx-cache-head-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let z = Zone::at(dir.clone(), &[1, 2], ("head", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let valid = (crate::clock::seconds() + 60, 5, 7);
        let body = vec![b'x'; 8 << 20];
        let headers = h(&[("ETag", "\"x\""), ("Vary", "Foo")]);
        z.put(("k", "k"), (200, Some("text/plain".into()), headers.clone(), body.clone()), (Some(body.len()), None, h(&[("X-A", "a")])), valid, (vec!["foo".into()], &h(&[("Foo", "1")])), None);
        let path = z.file(&dir, "k");
        let size = std::fs::metadata(&path).unwrap().len();
        let mut file = Counted(std::fs::File::open(&path).unwrap(), 0);
        let (key, e, at, length) = head(&mut file).unwrap();
        assert_eq!((key.as_str(), length, at + length, file.1), ("k", body.len() as u64, size, at));
        assert!(at < 4096 && e.body.is_empty());
        assert_eq!((e.status, e.ctype.as_deref(), e.headers, e.upstream, e.length), (200, Some("text/plain"), headers, h(&[("X-A", "a")]).into(), Some(body.len())));
        assert_eq!((e.until, e.updating, e.error, e.vary, e.variant), (valid.0, 5, 7, vec!["foo".to_string()], foo("1")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_reads_only_the_head() {
        struct Counted(std::fs::File, u64);
        impl Read for Counted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1 += n as u64;
                Ok(n)
            }
        }
        let dir = std::env::temp_dir().join(format!("twinx-cache-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let z = Zone::at(dir.clone(), &[1, 2], ("resolve", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let valid = (crate::clock::seconds() + 60, 0, 0);
        let body: Vec<u8> = (0..8 << 20).map(|i: usize| (i % 251) as u8).collect();
        z.put(("k", "k"), (200, None, h(&[("Vary", "Foo")]), body.clone()), (Some(body.len()), None, Vec::new()), valid, (vec!["foo".into()], &h(&[("Foo", "1")])), None);
        *z.entries.lock().unwrap() = Recent::default();
        assert_eq!(z.resolve("k", &h(&[("Foo", "2")])), variant_key("k", &foo("2")));
        assert_eq!(z.resolve("k", &h(&[("Foo", "1")])), "k");
        assert!(z.entries.lock().unwrap().get("k").unwrap().body.is_empty());
        let path = z.file(&dir, "k");
        let size = std::fs::metadata(&path).unwrap().len();
        let mut file = Counted(std::fs::File::open(&path).unwrap(), 0);
        let (_, at, len) = located(&mut file, "k", size).unwrap();
        assert!(len == body.len() as u64 && file.1 <= at + 8192);
        assert!(located(Counted(std::fs::File::open(&path).unwrap(), 0), "k", size - 1).is_none());
        assert!(located(Counted(std::fs::File::open(&path).unwrap(), 0), "j", size).is_none());
        assert!(*z.get("k").unwrap().body == body);
        assert!(z.entries.lock().unwrap().get("k").unwrap().body.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hits_open_the_file_at_the_body() {
        let dir = std::env::temp_dir().join(format!("twinx-cache-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let z = Zone::at(dir.clone(), &[1, 2], ("open", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let body: Vec<u8> = (0..1 << 20).map(|i: usize| (i % 251) as u8).collect();
        z.put(("k", "k"), (200, None, Vec::new(), body.clone()), (Some(body.len()), None, Vec::new()), (crate::clock::seconds() - 1, 0, 0), (Vec::new(), &[]), None);
        *z.entries.lock().unwrap() = Recent::default();
        assert!(z.get_open("k").is_none());
        let (key, e, _) = z.look("k", &[]);
        let e = e.unwrap();
        assert!(key == "k" && !e.fresh());
        let source = e.source.as_ref().unwrap();
        assert!(e.body.is_empty() && source.len == body.len() as u64);
        let mut read = vec![0; body.len()];
        std::os::unix::fs::FileExt::read_exact_at(&source.file, &mut read, source.start).unwrap();
        assert!(read == body && source.path == z.file(&dir, "k"));
        let next = z.look("k", &[]).1.unwrap();
        assert!(Arc::ptr_eq(&e.entry, &next.entry));
        let until = e.until;
        z.renew("k", &e, (until + 60, 5, 0), None);
        assert!(e.until == until && sent(&next.again()) == body);
        let renewed = z.look("k", &[]).1.unwrap();
        assert!(renewed.until == until + 60 && sent(&renewed) == body);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn held(z: &Zone) -> usize {
        let entries = z.entries.lock().unwrap();
        entries.new.len() + entries.old.len()
    }

    #[test]
    fn stored_answers_leave_the_memory() {
        let (z, dir) = zone("stored", 1 << 20, (u64::MAX, 0), Manager::default());
        (0..100).for_each(|n| store(&z, &n.to_string()));
        assert_eq!(held(&z), 0);
        assert!(z.look("7", &[]).1.is_some() && held(&z) == 1);
        store(&z, "7");
        assert!(held(&z) == 0 && z.look("7", &[]).1.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn heads_in_memory_are_bounded() {
        let z = Zone::default();
        store(&z, "k");
        let entry = |at| Arc::new(Entry { at, ..z.get("k").unwrap() });
        let (small, large) = (entry(100), entry(64 << 10));
        let mut r = Recent::default();
        for n in 0..3 * RECENT {
            r.insert(n.to_string(), small.clone());
            assert!(r.get("0").is_some() && r.new.len() + r.old.len() <= 2 * RECENT);
        }
        assert!(r.get("1").is_none() && r.get(&(3 * RECENT - 1).to_string()).is_some());
        let mut r = Recent::default();
        for n in 0..200 {
            r.insert(n.to_string(), large.clone());
            assert!(r.bytes < RECENT_BYTES && (r.new.len() + r.old.len()) * weight("", &large) <= 2 * RECENT_BYTES + weight("199", &large));
        }
        (0..200).for_each(|n| r.remove(&n.to_string()));
        assert_eq!((r.new.len(), r.old.len(), r.bytes), (0, 0, 0));
    }

    #[test]
    fn answers_right_after_another_worker_evicts() {
        let (z, dir) = zone("evicted", 16 << 10, (u64::MAX, 0), Manager::default());
        let other = Zone::at(dir.clone(), &[], ("evicted", 16 << 10), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        store(&z, "k");
        assert!(z.look("k", &[]).1.is_some() && held(&z) == 1);
        (0..63).for_each(|n| store(&other, &n.to_string()));
        assert!(!z.file(&dir, "k").exists());
        assert!(z.look("k", &[]).1.is_none() && held(&z) == 0);
        store(&other, "k");
        assert_eq!(sent(&z.look("k", &[]).1.unwrap()), b"x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renew_leaves_a_file_stored_in_between_alone() {
        let (z, dir) = zone("between", 1 << 20, (u64::MAX, 0), Manager::default());
        let other = Zone::at(dir.clone(), &[], ("between", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let now = crate::clock::seconds();
        let put = |z: &Zone, body: &str| assert!(z.put(("k", "k"), (200, None, h(&[("ETag", body)]), body.as_bytes().to_vec()), (Some(body.len()), None, Vec::new()), (now - 1, 0, 0), (Vec::new(), &[]), None).is_none());
        let file = z.file(&dir, "k");
        put(&z, "first");
        for (by, body) in [(&z, "the second"), (&other, "third"), (&other, "3rd..")] {
            let old = z.look("k", &[]).1.unwrap();
            put(by, body);
            let stored = std::fs::read(&file).unwrap();
            for _ in 0..2 {
                z.renew("k", &old, (now + 60, 0, 0), None);
                assert!(std::fs::read(&file).unwrap() == stored);
            }
            let e = z.look("k", &[]).1.unwrap();
            assert!(!e.fresh() && sent(&e) == body.as_bytes());
            assert_eq!((e.headers.clone(), e.length), (h(&[("ETag", body)]), Some(body.len())));
            for (by, until) in [(&other, now + 60), (&z, now + 90)] {
                by.renew("k", &e, (until, 0, 0), None);
                assert_eq!(z.look("k", &[]).1.map(|e| (e.until, sent(&e))), Some((until, body.as_bytes().to_vec())));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sent(e: &Found) -> Vec<u8> {
        let source = e.source.as_ref().unwrap();
        let mut read = vec![0; source.len as usize];
        std::os::unix::fs::FileExt::read_exact_at(&source.file, &mut read, source.start).unwrap();
        read
    }

    #[test]
    fn one_look_finds_the_variant() {
        let (z, dir) = zone("look", 1 << 20, (u64::MAX, 0), Manager::default());
        let valid = (crate::clock::seconds() + 60, 0, 0);
        let (one, two, three) = (h(&[("Foo", "1")]), h(&[("Foo", "2")]), h(&[("Foo", "3")]));
        let put = |at: &str, body: &str, request: &[(String, String)]| assert!(z.put(("k", at), (200, None, Vec::new(), body.as_bytes().to_vec()), (None, None, Vec::new()), valid, (vec!["foo".into()], request), None).is_none());
        let (key, none, _) = z.look("k", &one);
        assert!(key == "k" && none.is_none());
        put("k", "one", &one);
        let (second, third) = (variant_key("k", &foo("2")), variant_key("k", &foo("3")));
        put(&second, "two", &two);
        for (request, at, body) in [(&one, "k", Some("one")), (&two, &*second, Some("two")), (&three, &*third, None)] {
            let (key, e, _) = z.look("k", request);
            assert_eq!((key.as_ref(), e.as_ref().map(sent)), (at, body.map(|b| b.as_bytes().to_vec())));
            assert!(key == z.resolve("k", request) && e.is_none_or(|e| e.fresh()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_main_key_names_a_variant() {
        let (z, dir) = zone("variant", 1 << 20, (u64::MAX, 0), Manager::default());
        let valid = (crate::clock::seconds() + 60, 0, 0);
        let (one, two) = (h(&[("Foo", "1")]), h(&[("Foo", "2")]));
        let put = |main: &str, at: &str, body: &str, request: &[(String, String)]| assert!(z.put((main, at), (200, None, Vec::new(), body.as_bytes().to_vec()), (None, None, Vec::new()), valid, (vec!["foo".into()], request), None).is_none());
        put("k", "k", "one", &one);
        let second = z.resolve("k", &two).into_owned();
        put("k", &second, "two", &two);
        let hashed = crate::vars::text(&[&digest("k")[..], b"foo:2\n"].concat());
        assert_eq!(digest(&hashed), digest(&second));
        for main in ["k\nfoo:2\n", &crate::vars::text(second.as_bytes()), &hashed] {
            assert!(z.look(main, &two).1.is_none(), "{main:?}");
            put(main, main, "main", &two);
            assert_eq!(sent(&z.look(main, &two).1.unwrap()), b"main");
            assert_eq!(z.look("k", &two).1.as_ref().map(sent), (main != hashed).then(|| b"two".to_vec()));
        }
        put("k", &second, "two", &two);
        assert_eq!(decode(&std::fs::read(z.file(&dir, &second)).unwrap()).unwrap().0, "k");
        let again = Zone::at(dir.clone(), &[], ("variant again", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        while again.load().is_some() {}
        assert_eq!(again.look("k", &two).1.as_ref().map(sent), Some(b"two".to_vec()));
        z.renew(&second, &z.look("k", &two).1.unwrap(), (valid.0, 0, 0), Some((vec!["foo".into()], &one)));
        assert!(z.look("k", &two).1.is_none());
        let former = Entry { status: 200, ctype: None, headers: Vec::new(), body: Arc::new(b"former".to_vec()), length: None, line: None, upstream: Lines::default(), until: valid.0, updating: 0, error: 0, vary: vec!["foo".into()], variant: "foo:2\n".into(), stamp: None, at: 0 };
        for key in ["k", "k\nfoo:2\n"] {
            std::fs::write(z.file(&dir, key), encode(key, &former)).unwrap();
            assert!(z.look(key, &two).1.is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn found_file_outlives_its_replacement() {
        let (z, dir) = zone("replaced", 1 << 20, (u64::MAX, 0), Manager::default());
        let other = Zone::at(dir.clone(), &[], ("replaced", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let put = |z: &Zone, body: &str| assert!(z.put(("k", "k"), (200, None, Vec::new(), body.as_bytes().to_vec()), (None, None, Vec::new()), (crate::clock::seconds() + 60, 0, 0), (Vec::new(), &[]), None).is_none());
        put(&z, "first");
        let first = z.look("k", &[]).1.unwrap();
        put(&other, "the second");
        assert_eq!((sent(&first), sent(&z.look("k", &[]).1.unwrap())), (b"first".to_vec(), b"the second".to_vec()));
        let second = z.look("k", &[]).1.unwrap();
        other.with("k", |t, i| other.remove(t, i));
        assert!(z.look("k", &[]).1.is_none() && held(&z) == 0);
        assert_eq!(sent(&second), b"the second");
        put(&z, "third");
        std::fs::copy(z.file(&dir, "k"), z.file(&dir, "j")).unwrap();
        z.with("j", |t, i| t.slots[i].exists = true);
        assert!(z.look("j", &[]).1.is_none() && z.look("k", &[]).1.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn level_directories_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("twinx-cache-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("temp")).unwrap();
        let z = Zone::at(dir.clone(), &[1, 2], ("mode", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), Manager::default(), false)).unwrap();
        let valid = (crate::clock::seconds() + 60, 0, 0);
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let temp_dir = dir.join("temp");
        for (key, through) in [("a", false), ("b", true)] {
            let temp = through.then(|| z.temp_open((temp_dir.as_path(), [1, 2].as_slice())).unwrap()).flatten();
            assert_eq!(temp.is_some(), through);
            assert!(z.put((key, key), (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), valid, (Vec::new(), &[]), temp).is_none());
            let file = z.file(&dir, key);
            assert!(file.is_file());
            assert_eq!((mode(file.parent().unwrap()), mode(file.parent().unwrap().parent().unwrap())), (0o700, 0o700));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stored_answer_leaves_no_temporary_file_and_counts_its_blocks() {
        let (z, dir) = zone("stored-once", 1 << 20, (u64::MAX, 0), Manager::default());
        let temp_dir = dir.join("temp");
        let at = (temp_dir.as_path(), [1usize, 2].as_slice());
        assert!(z.temp_open(at).unwrap_err().starts_with(&format!("mkdir() \"{}/", temp_dir.display())));
        assert!(!temp_dir.exists());
        std::fs::create_dir_all(&temp_dir).unwrap();
        let valid = (crate::clock::seconds() + 60, 0, 0);
        for (through, key, n) in [(true, "a", 9000), (false, "b", 9000), (true, "a", 1), (false, "b", 1)] {
            let temp = through.then(|| z.temp_open(at).unwrap()).flatten();
            let temp_path = temp.as_ref().map(|t| t.1.clone());
            assert!(z.put((key, key), (200, None, Vec::new(), vec![b'x'; n]), (None, None, Vec::new()), valid, (Vec::new(), &[]), temp).is_none());
            assert!(temp_path.is_none_or(|p| !p.exists()));
            let file = z.file(&dir, key);
            let (meta, bsize) = (std::fs::metadata(&file).unwrap(), fs(&dir).unwrap().0);
            assert_eq!(z.with(key, |t, i| (t.slots[i].exists, t.slots[i].blocks)), (true, blocks(&meta, bsize)));
            let name = file.file_name().unwrap().to_string_lossy();
            assert_eq!(std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&*name)).count(), 1);
            assert_eq!(z.get(key).unwrap().body.len(), n);
        }
        let blocked = z.file(&dir, "c");
        std::fs::create_dir(&blocked).unwrap();
        let temp = z.temp_open(at).unwrap().unwrap();
        let temp_path = temp.1.clone();
        let msg = z.put(("c", "c"), (200, None, Vec::new(), Vec::new()), (None, None, Vec::new()), valid, (Vec::new(), &[]), Some(temp)).unwrap();
        assert!(msg.starts_with(&format!("rename() \"{}\" to \"{}\" failed (", temp_path.display(), blocked.display())) && !temp_path.exists());
        let full = Temp(std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap(), dir.join("full"));
        let msg = z.put(("d", "d"), (200, None, Vec::new(), Vec::new()), (None, None, Vec::new()), valid, (Vec::new(), &[]), Some(full)).unwrap();
        assert_eq!(msg, format!("write() \"{}\" failed (28: No space left on device)", dir.join("full").display()));
        assert!(!z.file(&dir, "d").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_answer_written_in_pieces_makes_the_same_file() {
        let (z, dir) = zone("pieces", 1 << 20, (u64::MAX, 0), Manager::default());
        let valid = (crate::clock::seconds() + 60, 0, 0);
        let start = |piece: &[u8]| {
            let temp = z.temp_beside(("k", "k").into(), (&[], &[])).unwrap().unwrap();
            let path = temp.1.clone();
            (z.start(("k", "k").into(), (200, None, h(&[("X", "1")])), (None, None, Vec::new().into()), valid, (Vec::new(), &[]), temp, piece).unwrap(), path)
        };
        let (mut filling, temp) = start(b"one");
        let before = std::fs::metadata(&temp).unwrap().len();
        filling.write(b", two").unwrap();
        assert_eq!(std::fs::metadata(&temp).unwrap().len(), before + 5);
        assert!(z.finish(filling).is_none() && !temp.exists());
        let file = z.file(&dir, "k");
        let pieces = std::fs::read(&file).unwrap();
        assert_eq!(*z.get("k").unwrap().body, b"one, two");
        assert!(z.put(("k", "k"), (200, None, h(&[("X", "1")]), b"one, two".to_vec()), (None, None, Vec::new()), valid, (Vec::new(), &[]), None).is_none());
        assert_eq!(std::fs::read(&file).unwrap(), pieces);
        let (filling, temp) = start(b"cut");
        drop(filling);
        assert!(!temp.exists() && std::fs::read(&file).unwrap() == pieces);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_head_of_a_stored_file_keeps_its_form() {
        let e = Entry { status: 200, ctype: Some("a/b".into()), headers: h(&[("X", "1")]), body: Arc::new(b"body".to_vec()), length: Some(4), line: None, upstream: h(&[("Y", "2")]).into(), until: 7, updating: 0, error: -1, vary: vec!["a".into(), "b".into()], variant: "v".into(), stamp: None, at: 0 };
        let vary = format!("a,b{}", ",".repeat(125));
        let variant = format!("v{}", " ".repeat(31));
        let fields = ["200", "00000000000000000007", "00000000000000000000", "-0000000000000000001", &vary, &variant, "k", "true", "a/b", "4", "false", "", "1", "X", "1", "Y", "2"];
        let mut form = 17u64.to_le_bytes().to_vec();
        for f in fields.into_iter().chain(["body"]) { form.extend((f.len() as u64).to_le_bytes()); form.extend(f.as_bytes()); }
        assert_eq!(encode("k", &e), form);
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
        let used = |key: &str| z.used(&z.look(key, &[]).2);
        assert_eq!((used("k"), used("k"), used("other")), (1, 2, 1));
    }

    #[test]
    fn a_look_counts_a_use_only_of_a_key_known_to_have_no_file() {
        let (z, dir) = zone("counted", 1 << 20, (u64::MAX, 0), Manager::default());
        let slot = |key: &str| z.with(key, |t, i| t.slots[i].uses);
        let (key, none, cold) = z.look("k", &[]);
        assert!(key == "k" && none.is_none() && cold.uses.is_none() && slot("k") == 0);
        assert_eq!((z.used(&cold), slot("k")), (1, 1));
        while z.load().is_some() {}
        let (_, none, miss) = z.look("k", &[]);
        assert!(none.is_none() && miss.md5 == digest("k") && slot("k") == 2);
        assert_eq!((z.used(&miss), slot("k")), (2, 2));
        assert_eq!((z.used(&z.resolved("k", &[]).1), slot("k")), (3, 3));
        let put = |at: At, request: &[(String, String)]| assert!(z.put(at, (200, None, Vec::new(), b"x".to_vec()), (None, None, Vec::new()), (crate::clock::seconds() + 60, 0, 0), (vec!["foo".into()], request), None).is_none());
        let (one, two) = (h(&[("Foo", "1")]), h(&[("Foo", "2")]));
        put(At("k", "k", Some(miss.md5)), &one);
        let (_, found, hit) = z.look("k", &one);
        assert!(found.is_some() && hit.uses.is_none() && z.get_open("k").is_some() && slot("k") == 3);
        let (key, none, miss) = z.look("k", &two);
        assert_eq!((key.to_string(), none.is_none(), z.used(&miss), slot("k"), slot(&key)), (variant_key("k", &foo("2")), true, 1, 3, 1));
        put(At("k", &key, Some(miss.md5)), &two);
        assert!(z.look("k", &two).1.is_some() && z.file(&dir, &key).exists());
        put(At("k", &variant_key("gone", &foo("2")), Some(digest("gone"))), &one);
        assert!(z.look("k", &one).1.is_some() && !z.file(&dir, "gone").exists());
        let _ = std::fs::remove_dir_all(&dir);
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
    fn inactive_removed_by_manager_only() {
        let (z, dir) = zone("lookup", 1 << 20, (u64::MAX, 0), Manager::default());
        assert_eq!(z.manage(), Duration::from_secs(10));
        store(&z, "k");
        z.with("k", |t, i| t.slots[i].accessed -= 601);
        assert!(z.get("k").is_some());
        assert_eq!(z.manage(), Duration::from_secs(10));
        assert_eq!(files(&dir), 1);
        z.with("k", |t, i| t.slots[i].accessed -= 601);
        assert!(z.stale("k").is_some());
        assert_eq!(files(&dir), 1);
        z.with("k", |t, i| t.slots[i].accessed -= 601);
        assert_eq!(z.manage(), Duration::from_secs(10));
        assert_eq!(files(&dir), 0);
        assert!(z.get("k").is_none() && z.stale("k").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn zone(name: &str, size: u64, limits: (u64, u64), manager: Manager) -> (Zone, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("twinx-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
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
        crate::clock::Held::now().during(|| {
            store(&z, "old");
            store(&z, "new");
            z.with("old", |t, i| t.slots[i].accessed -= 600);
            z.with("new", |t, i| t.slots[i].accessed -= 595);
            assert_eq!(z.manage(), Duration::from_secs(5));
        });
        assert_eq!(files(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loader_adds_files() {
        let (z, dir) = zone("load", 1 << 20, (u64::MAX, 0), Manager::default());
        ["a", "b", "c"].iter().for_each(|k| store(&z, k));
        std::fs::write(dir.join("junk"), b"x").unwrap();
        std::fs::write(z.file(&dir, "d").with_extension("tmp"), b"x").unwrap();
        let crashed = numbered(&z.file(&dir, "d"), 1);
        std::fs::write(&crashed, b"x").unwrap();
        let loader = Manager { files: 2, sleep: Duration::from_secs(5), threshold: Duration::from_secs(10) };
        let again = Zone::at(dir.clone(), &[], ("load2", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), loader, false)).unwrap();
        assert!(again.get("a").is_some());
        assert_eq!(again.load(), Some(Duration::from_secs(5)));
        assert_eq!(again.load(), Some(Duration::from_secs(5)));
        assert_eq!(again.load(), Some(Duration::from_secs(5)));
        assert_eq!(again.load(), None);
        assert!(!dir.join("junk").exists() && !z.file(&dir, "d").with_extension("tmp").exists() && crashed.exists());
        assert_eq!(again.keys().locked(|t| (t.head.count, t.head.warm, t.head.size > 0)), (3, true, true));
        assert!(again.get("b").is_some() && again.get("c").is_some());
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
        assert_eq!(key(&format!("/c/x-{md5}")), Some(Some(want)));
        assert_eq!(key(&format!("/c/{md5}.0000000001")), None);
        assert_eq!(key("/c/0123"), Some(None));
        assert_eq!(key(&format!("/c/{}", "g".repeat(32))), Some(None));
        assert_eq!(key(&format!("/c/+1{}", &md5[2..])), Some(None));
    }

    #[test]
    fn temp_names_as_nginx() {
        use std::os::unix::ffi::OsStrExt;
        let (z, dir) = zone("tempnames", 1 << 20, (u64::MAX, 0), Manager::default());
        store(&z, "k");
        let file = z.file(&dir, "k");
        let left: Vec<_> = std::fs::read_dir(file.parent().unwrap()).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(left, vec![file.clone()]);
        let temp = numbered(&file, 1);
        let name = temp.file_name().unwrap().as_bytes();
        let (entry, number) = name.split_at(name.len() - 11);
        assert_eq!((temp.parent(), entry), (file.parent(), file.file_name().unwrap().as_bytes()));
        assert!(number[0] == b'.' && number[1..].iter().all(u8::is_ascii_digit));
        assert_eq!(loaded_key(&temp), None);
        let written = z.beside(&dir, &file).unwrap();
        assert!(written.1 != temp && written.1.as_os_str().len() == temp.as_os_str().len() && written.1.exists());
        drop(written);
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_eq!(z.keys().locked(|t| t.head.count), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loader_walks_the_tree_as_it_goes() {
        let (_z, dir) = zone("pace", 1 << 20, (u64::MAX, 0), Manager::default());
        let md5 = |d: u8, i: u8| { let mut m = [0u8; 16]; m[14] = d; m[15] = i; m };
        let path = |sub: &str, m: &[u8; 16]| dir.join(sub).join(m.iter().map(|b| format!("{b:02x}")).collect::<String>());
        for (d, sub) in [(1, "x"), (2, "y")] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            for i in 0..3 { std::fs::write(path(sub, &md5(d, i)), b"12345678").unwrap() }
        }
        let loader = Manager { files: 2, sleep: Duration::from_secs(5), threshold: Duration::from_secs(10) };
        let paced = Zone::at(dir.clone(), &[], ("pace2", 1 << 20), 600, (u64::MAX, 0), (Manager::default(), loader, false)).unwrap();
        assert_eq!(paced.load(), Some(Duration::from_secs(5)));
        assert_eq!(paced.keys().locked(|t| t.head.count), 2);
        let first = if paced.keys().locked(|t| t.find(&md5(1, 0)).is_some() || t.find(&md5(1, 1)).is_some()) { 1 } else { 2 };
        let (rest, sub) = if first == 1 { (2, "y") } else { (1, "x") };
        std::fs::write(path(sub, &md5(rest, 9)), b"12345678").unwrap();
        let mut runs = 1;
        while paced.load().is_some() { runs += 1; assert!(runs < 10) }
        assert_eq!(paced.keys().locked(|t| (t.head.count, t.head.warm)), (7, true));
        assert!(paced.keys().locked(|t| t.find(&md5(rest, 9)).is_some()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loader_adds_a_file_past_a_full_window() {
        let (z, dir) = zone("fullwindow", 1 << 20, (u64::MAX, 0), Manager::default());
        std::fs::create_dir_all(&dir).unwrap();
        let md5 = |i: u8| { let mut m = [0u8; 16]; m[15] = i; m };
        let path = |m: &[u8; 16]| dir.join(m.iter().map(|b| format!("{b:02x}")).collect::<String>());
        for i in 0..=64 { std::fs::write(path(&md5(i)), b"12345678").unwrap() }
        assert_eq!(z.load(), None);
        assert_eq!(z.keys().locked(|t| t.head.count), 65);
        assert!(z.keys().locked(|t| t.find(&md5(64)).is_some()));
        assert!((0..=64).all(|i| path(&md5(i)).is_file()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
