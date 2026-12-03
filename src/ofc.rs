//! open_file_cache, as nginx's src/core/ngx_open_file_cache.c keeps it: by path, the open file
//! with its size, mtime and inode as they were when it was last checked, or the error of the open
//! with open_file_cache_errors. Within open_file_cache_valid an entry answers as it is, so a file
//! appended to, replaced or deleted on disk is still served as it was; after it, the name is
//! checked again and a new inode opens the file again. The body is read from the cached
//! descriptor, up to the cached size.

use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub type Opened = std::io::Result<(File, Metadata)>;

/// The settings of the location that uses the cache: open_file_cache_valid (seconds),
/// open_file_cache_min_uses and open_file_cache_errors.
#[derive(Debug, Clone, Copy, Default)]
pub struct Use { pub valid: u64, pub min_uses: u64, pub errors: bool }

#[derive(Debug)]
pub struct Cache { max: usize, inactive: u64, files: Mutex<Files> }

#[derive(Debug, Default)]
struct Files { map: HashMap<PathBuf, Entry>, tick: u64 }

#[derive(Debug)]
struct Entry { state: State, created: u64, accessed: u64, uses: u64, order: u64 }

#[derive(Debug)]
enum State {
    Open(File, Metadata),
    /// The errno of a failed open, kept with open_file_cache_errors.
    Failed(i32),
    /// Not used open_file_cache_min_uses times yet, so the descriptor was not kept.
    Closed,
}

/// What an open gives to the entry: an error nginx caches only with open_file_cache_errors is
/// one of the system's; any other stops the cache from keeping the entry.
fn state(got: &Opened, errors: bool) -> Option<State> {
    match got {
        Ok((f, m)) => Some(State::Open(f.try_clone().ok()?, m.clone())),
        Err(e) => e.raw_os_error().filter(|_| errors).map(State::Failed),
    }
}

impl Cache {
    pub fn new(max: usize, inactive: u64) -> Cache {
        Cache { max, inactive, files: Mutex::new(Files::default()) }
    }

    /// Opens path through the cache at the time now (seconds), with open for a real open.
    pub fn open(&self, path: &Path, u: Use, now: u64, open: impl Fn(&Path) -> Opened) -> Opened {
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        files.tick += 1;
        let tick = files.tick;
        match files.map.get_mut(path) {
            Some(e) => {
                e.uses += 1;
                let got = match &e.state {
                    State::Closed => Some(open(path)),
                    _ if now.saturating_sub(e.created) < u.valid => None,
                    // Checked again: the same inode keeps the descriptor, with the size and mtime
                    // of now.
                    State::Open(file, meta) => Some(match std::fs::metadata(path) {
                        Ok(m) if m.ino() == meta.ino() => file.try_clone().map(|f| (f, m)),
                        Ok(_) => open(path),
                        Err(e) => Err(e),
                    }),
                    State::Failed(_) => Some(open(path)),
                };
                if let Some(got) = got {
                    match state(&got, u.errors) {
                        None => { files.map.remove(path); return got }
                        Some(s) => (e.state, e.created) = (s, now),
                    }
                }
            }
            None => {
                let got = open(path);
                let Some(s) = state(&got, u.errors) else { return got };
                if files.map.len() >= self.max { self.expire(&mut files, now, 0) }
                files.map.insert(path.to_path_buf(), Entry { state: s, created: now, accessed: now, uses: 1, order: tick });
            }
        }
        let e = files.map.get_mut(path).expect("the entry just used");
        (e.accessed, e.order) = (now, tick);
        let got = match &e.state {
            State::Open(f, m) => f.try_clone().map(|f| (f, m.clone())),
            State::Failed(errno) => Err(std::io::Error::from_raw_os_error(*errno)),
            State::Closed => unreachable!("an entry used is open or failed"),
        };
        // As the request ends: the descriptor is kept once the file was used min_uses times.
        if e.uses < u.min_uses && matches!(e.state, State::Open(..)) { e.state = State::Closed }
        self.expire(&mut files, now, 1);
        got
    }

    /// nginx's ngx_expire_old_cached_files: with n 0, drops the least recently used entry, then
    /// up to two more not used for open_file_cache's inactive; with n 1, up to two such.
    fn expire(&self, files: &mut Files, now: u64, mut n: u32) {
        while n < 3 {
            let Some((path, accessed)) = files.map.iter().min_by_key(|e| e.1.order).map(|(p, e)| (p.clone(), e.accessed)) else { return };
            if n != 0 && now.saturating_sub(accessed) <= self.inactive { return }
            n += 1;
            files.map.remove(&path);
        }
    }

    #[cfg(test)]
    fn cached(&self) -> Vec<(PathBuf, &'static str)> {
        let files = self.files.lock().unwrap();
        let mut all: Vec<_> = files.map.iter().map(|(p, e)| (p.clone(), match e.state { State::Open(..) => "open", State::Failed(_) => "failed", State::Closed => "closed" })).collect();
        all.sort();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::FileExt;

    fn plain(p: &Path) -> Opened { File::open(p).and_then(|f| f.metadata().map(|m| (f, m))) }

    fn body(got: &Opened) -> String {
        let (f, m) = got.as_ref().unwrap();
        let mut buf = vec![0; m.len() as usize];
        f.read_exact_at(&mut buf, 0).unwrap();
        String::from_utf8(buf).unwrap()
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("twinx-ofc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const ON: Use = Use { valid: 60, min_uses: 1, errors: false };

    #[test]
    fn within_valid_answers_as_cached() {
        let d = dir("valid");
        let (a, b, c) = (d.join("a"), d.join("b"), d.join("c"));
        for p in [&a, &b, &c] { std::fs::write(p, "old").unwrap() }
        let cache = Cache::new(10, 60);
        for p in [&a, &b, &c] { assert_eq!(body(&cache.open(p, ON, 100, plain)), "old") }
        std::fs::OpenOptions::new().append(true).open(&a).unwrap().write_all(b" more").unwrap();
        std::fs::write(d.join("new"), "new body").unwrap();
        std::fs::rename(d.join("new"), &b).unwrap();
        std::fs::remove_file(&c).unwrap();
        // Within valid: the old length, the old file, the deleted file.
        for p in [&a, &b, &c] { assert_eq!(body(&cache.open(p, ON, 159, plain)), "old") }
        // After it: checked again.
        assert_eq!(body(&cache.open(&a, ON, 160, plain)), "old more");
        assert_eq!(body(&cache.open(&b, ON, 160, plain)), "new body");
        assert_eq!(cache.open(&c, ON, 160, plain).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert!(!cache.cached().iter().any(|e| e.0 == c), "an error is not kept without errors");
    }

    #[test]
    fn errors_are_kept_with_errors_on() {
        let d = dir("errors");
        let a = d.join("a");
        let cache = Cache::new(10, 60);
        let on = Use { errors: true, ..ON };
        assert!(cache.open(&a, on, 100, plain).is_err());
        std::fs::write(&a, "now").unwrap();
        assert_eq!(cache.open(&a, on, 159, plain).unwrap_err().raw_os_error(), Some(libc::ENOENT));
        assert_eq!(body(&cache.open(&a, on, 160, plain)), "now");
        // Without errors, a missing file is not kept, so a file created since is found.
        let b = d.join("b");
        assert!(cache.open(&b, ON, 100, plain).is_err());
        std::fs::write(&b, "b").unwrap();
        assert_eq!(body(&cache.open(&b, ON, 101, plain)), "b");
    }

    #[test]
    fn min_uses_keeps_the_descriptor_after_that_many_uses() {
        let d = dir("min");
        let a = d.join("a");
        std::fs::write(&a, "one").unwrap();
        let cache = Cache::new(10, 60);
        let twice = Use { min_uses: 2, ..ON };
        assert_eq!(body(&cache.open(&a, twice, 100, plain)), "one");
        assert_eq!(cache.cached(), [(a.clone(), "closed")]);
        std::fs::write(&a, "two").unwrap();
        // Not kept yet, so opened again.
        assert_eq!(body(&cache.open(&a, twice, 100, plain)), "two");
        assert_eq!(cache.cached(), [(a.clone(), "open")]);
        std::fs::remove_file(&a).unwrap();
        assert_eq!(body(&cache.open(&a, twice, 100, plain)), "two");
    }

    #[test]
    fn max_drops_the_least_recently_used_and_inactive_drops_the_unused() {
        let d = dir("max");
        let p: Vec<_> = (0..4).map(|i| { let p = d.join(i.to_string()); std::fs::write(&p, "x").unwrap(); p }).collect();
        let cache = Cache::new(2, 10);
        cache.open(&p[0], ON, 100, plain).unwrap();
        cache.open(&p[1], ON, 100, plain).unwrap();
        cache.open(&p[0], ON, 100, plain).unwrap();
        cache.open(&p[2], ON, 100, plain).unwrap();
        assert_eq!(cache.cached(), [(p[0].clone(), "open"), (p[2].clone(), "open")]);
        // Full again: the least recently used goes, and with it one not used for more than inactive.
        cache.open(&p[3], ON, 111, plain).unwrap();
        assert_eq!(cache.cached(), [(p[3].clone(), "open")]);
    }
}
