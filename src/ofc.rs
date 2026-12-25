use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::symlinks::Walk;

pub use twinx_engine::ofc::*;

pub type Fresh = std::io::Result<(File, Metadata)>;
pub type Opened = std::io::Result<(Handle, Metadata)>;

#[derive(Debug)]
pub enum Handle { Own(File), Shared(Arc<File>) }

impl std::ops::Deref for Handle {
    type Target = File;

    fn deref(&self) -> &File {
        match self { Handle::Own(file) => file, Handle::Shared(file) => file }
    }
}

impl std::os::fd::AsRawFd for Handle {
    fn as_raw_fd(&self) -> std::os::fd::RawFd { (**self).as_raw_fd() }
}

impl From<File> for Handle {
    fn from(file: File) -> Handle { Handle::Own(file) }
}

#[derive(Debug)]
pub struct Cache { max: usize, inactive: u64, files: Mutex<Files> }

#[derive(Debug, Default)]
struct Files { map: HashMap<Arc<OsStr>, Entry>, order: BTreeMap<u64, Arc<OsStr>>, tick: u64, due: u64 }

#[derive(Debug)]
struct Entry { state: State, walk: Option<Walk>, created: u64, accessed: u64, uses: u64, order: u64 }

#[derive(Debug)]
enum State {
    Open(Arc<File>, Metadata),
    Failed(i32),
    Closed,
}

fn state(got: &std::io::Result<(Arc<File>, Metadata)>, errors: bool) -> Option<State> {
    match got {
        Ok((f, m)) => Some(State::Open(f.clone(), m.clone())),
        Err(e) => e.raw_os_error().filter(|_| errors).map(State::Failed),
    }
}

impl Files {
    fn insert(&mut self, path: &OsStr, entry: Entry) {
        let path: Arc<OsStr> = path.into();
        self.order.insert(entry.order, path.clone());
        self.map.insert(path, entry);
    }

    fn remove(&mut self, path: &OsStr) {
        if let Some(e) = self.map.remove(path) { self.order.remove(&e.order); }
    }
}

impl Entry {
    fn used(&mut self, order: &mut BTreeMap<u64, Arc<OsStr>>, now: u64, tick: u64) {
        self.accessed = now;
        if self.order == tick { return }
        if let Some(path) = order.remove(&self.order) { order.insert(tick, path); }
        self.order = tick;
    }
}

impl Cache {
    pub fn new(max: usize, inactive: u64) -> Cache {
        Cache { max, inactive, files: Mutex::new(Files::default()) }
    }

    pub fn open_walked(&self, path: &Path, u: Use, now: u64, walk: Option<Walk>, open: impl Fn(&Path) -> Fresh) -> Opened {
        let open = |p: &Path| open(p).map(|(file, meta)| (Arc::new(file), meta));
        let shared = |(file, meta)| (Handle::Shared(file), meta);
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let files = &mut *files;
        files.tick += 1;
        let tick = files.tick;
        match files.map.get_mut(path.as_os_str()) {
            Some(e) => {
                e.uses += 1;
                let valid = now.saturating_sub(e.created) < u.valid && e.walk == walk;
                if let State::Open(file, meta) = &e.state && valid && e.uses >= u.min_uses {
                    let got = shared((file.clone(), meta.clone()));
                    e.used(&mut files.order, now, tick);
                    if now > files.due { self.expire(files, now, 1) }
                    return Ok(got)
                }
                let got = match &e.state {
                    State::Closed => Some(open(path)),
                    _ if valid => None,
                    State::Open(file, meta) if walk.is_some() => Some(open(path).map(|(new, m)| (if m.ino() == meta.ino() { file.clone() } else { new }, m))),
                    State::Open(file, meta) => Some(match std::fs::metadata(path) {
                        Ok(m) if m.ino() == meta.ino() => Ok((file.clone(), m)),
                        Ok(_) => open(path),
                        Err(e) => Err(e),
                    }),
                    State::Failed(_) => Some(open(path)),
                };
                if let Some(got) = got {
                    match state(&got, u.errors) {
                        None => { files.remove(path.as_os_str()); return got.map(shared) }
                        Some(s) => (e.state, e.created, e.walk) = (s, now, walk),
                    }
                }
            }
            None => {
                let got = open(path);
                let Some(s) = state(&got, u.errors) else { return got.map(shared) };
                if files.map.len() >= self.max { self.expire(files, now, 0) }
                files.insert(path.as_os_str(), Entry { state: s, walk, created: now, accessed: now, uses: 1, order: tick });
            }
        }
        let e = files.map.get_mut(path.as_os_str()).expect("the entry just used");
        e.used(&mut files.order, now, tick);
        let got = match &e.state {
            State::Open(f, m) => Ok(shared((f.clone(), m.clone()))),
            State::Failed(errno) => Err(std::io::Error::from_raw_os_error(*errno)),
            State::Closed => unreachable!("an entry used is open or failed"),
        };
        if e.uses < u.min_uses && matches!(e.state, State::Open(..)) { e.state = State::Closed }
        if now > files.due { self.expire(files, now, 1) }
        got
    }

    fn expire(&self, files: &mut Files, now: u64, mut n: u32) {
        while n < 3 {
            let Some(oldest) = files.order.first_entry() else { return };
            let accessed = files.map[oldest.get()].accessed;
            if n != 0 && now.saturating_sub(accessed) <= self.inactive { files.due = accessed.saturating_add(self.inactive); return }
            n += 1;
            files.map.remove(&oldest.remove());
        }
    }

    #[cfg(test)]
    fn open(&self, path: &Path, u: Use, now: u64, open: impl Fn(&Path) -> Fresh) -> Opened { self.open_walked(path, u, now, None, open) }

    #[cfg(test)]
    fn cached(&self) -> Vec<(std::path::PathBuf, &'static str)> {
        let files = self.files.lock().unwrap();
        let mut all: Vec<_> = files.map.iter().map(|(p, e)| (p.as_ref().into(), match e.state { State::Open(..) => "open", State::Failed(_) => "failed", State::Closed => "closed" })).collect();
        all.sort();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::path::PathBuf;

    fn plain(p: &Path) -> Fresh { File::open(p).and_then(|f| f.metadata().map(|m| (f, m))) }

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
        for p in [&a, &b, &c] { assert_eq!(body(&cache.open(p, ON, 159, plain)), "old") }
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
        cache.open(&p[3], ON, 111, plain).unwrap();
        assert_eq!(cache.cached(), [(p[3].clone(), "open")]);
    }

    #[test]
    fn a_hit_shares_the_descriptor_and_still_drops_what_became_inactive() {
        use std::os::fd::AsRawFd;
        let d = dir("hit");
        let p: Vec<_> = (0..3).map(|i| { let p = d.join(i.to_string()); std::fs::write(&p, "x").unwrap(); p }).collect();
        let cache = Cache::new(10, 10);
        let first = cache.open(&p[0], ON, 100, plain).unwrap().0;
        cache.open(&p[1], ON, 103, plain).unwrap();
        cache.open(&p[2], ON, 104, plain).unwrap();
        assert_eq!(cache.open(&p[0], ON, 105, plain).unwrap().0.as_raw_fd(), first.as_raw_fd());
        cache.open(&p[0], ON, 113, plain).unwrap();
        assert_eq!(cache.cached().len(), 3);
        cache.open(&p[0], ON, 114, plain).unwrap();
        assert_eq!(cache.cached(), [(p[0].clone(), "open"), (p[2].clone(), "open")]);
        cache.open(&p[0], ON, 115, plain).unwrap();
        assert_eq!(cache.cached(), [(p[0].clone(), "open")]);
        cache.open(&p[1], ON, 126, plain).unwrap();
        assert_eq!(cache.cached(), [(p[1].clone(), "open")]);
        assert_eq!(body(&Ok((first, std::fs::metadata(&p[0]).unwrap()))), "x");
    }

    fn in_step(cache: &Cache) {
        let files = cache.files.lock().unwrap();
        assert_eq!(files.map.len(), files.order.len());
        for (order, path) in &files.order {
            let (key, e) = files.map.get_key_value(path).expect("an entry for each path in the order");
            assert_eq!(e.order, *order);
            assert!(Arc::ptr_eq(key, path));
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Kept { Open(u64), Failed(i32), Closed }

    struct Listed { path: PathBuf, kept: Kept, created: u64, accessed: u64, uses: u64, order: u64 }

    struct Model { max: usize, inactive: u64, due: u64, tick: u64, list: Vec<Listed> }

    impl Model {
        fn open(&mut self, path: &Path, u: Use, now: u64) -> Result<u64, i32> {
            self.tick += 1;
            let fresh = std::fs::metadata(path).map(|m| m.ino()).map_err(|e| e.raw_os_error().unwrap());
            let at = self.list.iter().position(|e| e.path == path);
            let held = at.map(|i| &self.list[i]).filter(|e| now - e.created < u.valid);
            let (got, renewed) = match held.map(|e| e.kept) {
                Some(Kept::Open(ino)) => (Ok(ino), false),
                Some(Kept::Failed(errno)) => (Err(errno), false),
                Some(Kept::Closed) | None => (fresh, true),
            };
            if renewed && got.is_err() && !u.errors {
                if let Some(i) = at { self.list.remove(i); }
                return got
            }
            let i = at.unwrap_or_else(|| {
                if self.list.len() >= self.max { self.expire(now, 0) }
                self.list.push(Listed { path: path.into(), kept: Kept::Closed, created: now, accessed: now, uses: 0, order: 0 });
                self.list.len() - 1
            });
            let e = &mut self.list[i];
            e.uses += 1;
            (e.accessed, e.order) = (now, self.tick);
            if renewed { e.created = now }
            e.kept = match got {
                Err(errno) => Kept::Failed(errno),
                Ok(_) if e.uses < u.min_uses => Kept::Closed,
                Ok(ino) => Kept::Open(ino),
            };
            if now > self.due { self.expire(now, 1) }
            got
        }

        fn expire(&mut self, now: u64, from: u32) {
            for n in from..3 {
                let Some(i) = (0..self.list.len()).min_by_key(|&i| self.list[i].order) else { return };
                let accessed = self.list[i].accessed;
                if n != 0 && now - accessed <= self.inactive { self.due = accessed + self.inactive; return }
                self.list.remove(i);
            }
        }

        fn cached(&self) -> Vec<(PathBuf, &'static str)> {
            let mut all: Vec<_> = self.list.iter().map(|e| (e.path.clone(), match e.kept { Kept::Open(_) => "open", Kept::Failed(_) => "failed", Kept::Closed => "closed" })).collect();
            all.sort();
            all
        }
    }

    fn against_the_model(name: &str, max: usize, inactive: u64, seed: u64) -> Cache {
        let d = dir(name);
        let names: Vec<_> = (0..300).map(|i| d.join(i.to_string())).collect();
        for p in names.iter().step_by(2) { std::fs::write(p, "x").unwrap() }
        let mut state = seed;
        let mut random = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let cache = Cache::new(max, inactive);
        let mut model = Model { max, inactive, due: 0, tick: 0, list: Vec::new() };
        let mut now = 100;
        for _ in 0..10_000 {
            if random(4) == 0 { now += random(4) }
            let among = if random(2) == 0 { 30 } else { 300 };
            let p = &names[random(among) as usize];
            if random(8) == 0 && std::fs::remove_file(p).is_err() { std::fs::write(p, "x").unwrap() }
            let u = Use { valid: 20, min_uses: 1 + random(2), errors: random(2) == 0 };
            let got = cache.open(p, u, now, plain).map(|(_, m)| m.ino()).map_err(|e| e.raw_os_error().unwrap());
            assert_eq!(got, model.open(p, u, now));
            assert_eq!(cache.cached(), model.cached());
        }
        std::fs::remove_dir_all(&d).unwrap();
        cache
    }

    #[test]
    fn random_uses_keep_what_a_search_of_the_whole_list_keeps() {
        against_the_model("model-max", 50, 1000, 1);
        against_the_model("model-inactive", 1000, 25, 2);
        against_the_model("model-both", 60, 40, 3);
    }

    #[test]
    fn the_entries_and_their_order_hold_the_same_paths() {
        in_step(&against_the_model("step-max", 50, 1000, 4));
        in_step(&against_the_model("step-inactive", 1000, 25, 5));
        let one = against_the_model("step-one", 1, 40, 6);
        in_step(&one);
        assert!(one.cached().len() <= 1);
    }
}
