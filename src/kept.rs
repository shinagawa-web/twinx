use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const ALL: usize = 16 << 20;
const ONE: usize = 1 << 20;
const BESIDE: usize = 512;
const SETTLED: Duration = Duration::from_millis(20);
const SETTLED_IN_SECONDS: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct State { device: u64, inode: u64, size: u64, modified: (i64, i64), changed: (i64, i64) }

impl State {
    pub fn of(meta: &Metadata) -> State {
        State { device: meta.dev(), inode: meta.ino(), size: meta.len(), modified: (meta.mtime(), meta.mtime_nsec()), changed: (meta.ctime(), meta.ctime_nsec()) }
    }

    fn settled(&self) -> bool {
        let changed = Duration::new(self.changed.0.max(0) as u64, self.changed.1 as u32);
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH + changed).is_ok_and(|since| since >= if self.changed.1 == 0 { SETTLED_IN_SECONDS } else { SETTLED })
    }

    pub fn still(&self, file: &std::fs::File) -> bool {
        file.metadata().is_ok_and(|meta| State::of(&meta) == *self)
    }
}

pub type Shape = (usize, bool, (usize, usize));

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key { pub state: State, pub deflate: (u32, u8, u8), pub shape: Shape }

#[derive(Debug)]
pub struct Filling { key: Key, out: Vec<u8> }

#[derive(Debug, Default)]
pub struct Keep { pub state: Option<State>, filling: Option<Box<Filling>> }

impl Keep {
    pub fn of(meta: &Metadata) -> Keep {
        Keep { state: Some(State::of(meta)), filling: None }
    }

    pub fn begin(&mut self, key: Key) {
        self.filling = key.state.settled().then(|| Box::new(Filling { key, out: Vec::new() }));
    }

    pub fn add(&mut self, part: &[u8]) {
        let Some(filling) = &mut self.filling else { return };
        if filling.out.len() + part.len() > ONE { self.filling = None; } else { filling.out.extend_from_slice(part); }
    }

    pub fn end(&mut self, file: &std::fs::File) -> Option<Arc<Vec<u8>>> {
        let Filling { key, mut out } = *self.filling.take()?;
        if !key.state.still(file) { return None }
        out.shrink_to_fit();
        let out = Arc::new(out);
        KEPT.with_borrow_mut(|kept| kept.insert(key, out.clone()));
        Some(out)
    }
}

#[derive(Default)]
struct Kept { map: HashMap<Key, (Arc<Vec<u8>>, u64)>, order: BTreeMap<u64, Key>, tick: u64, size: usize }

thread_local! { static KEPT: RefCell<Kept> = RefCell::default(); }

pub fn find(key: &Key) -> Option<Arc<Vec<u8>>> {
    let found = KEPT.with_borrow_mut(|kept| kept.find(key));
    #[cfg(test)]
    USED.set(USED.get() + found.is_some() as u32);
    found
}

#[cfg(test)]
thread_local! { pub(crate) static USED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) } }

impl Kept {
    fn find(&mut self, key: &Key) -> Option<Arc<Vec<u8>>> {
        let (out, order) = self.map.get_mut(key)?;
        self.order.remove(order);
        self.tick += 1;
        *order = self.tick;
        self.order.insert(self.tick, *key);
        Some(out.clone())
    }

    fn insert(&mut self, key: Key, out: Arc<Vec<u8>>) {
        self.tick += 1;
        self.size += out.len() + BESIDE;
        if let Some((old, order)) = self.map.insert(key, (out, self.tick)) {
            self.order.remove(&order);
            self.size -= old.len() + BESIDE;
        }
        self.order.insert(self.tick, key);
        while self.size > ALL {
            let Some((_, key)) = self.order.pop_first() else { break };
            if let Some((old, _)) = self.map.remove(&key) { self.size -= old.len() + BESIDE; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_least_recently_used_goes_first() {
        let key = |inode| Key { state: State { device: 1, inode, size: 1, modified: (0, 0), changed: (0, 0) }, deflate: (1, 15, 8), shape: (0, false, (0, 0)) };
        let one = Arc::new(vec![0; ONE - BESIDE]);
        let mut kept = Kept::default();
        for inode in 0..16 { kept.insert(key(inode), one.clone()); }
        kept.insert(key(3), one.clone());
        assert_eq!((kept.size, kept.map.len(), kept.order.len()), (ALL, 16, 16));
        assert!(kept.find(&key(0)).is_some());
        kept.insert(key(16), one.clone());
        assert_eq!((kept.size, kept.map.len(), kept.order.len()), (ALL, 16, 16));
        assert!(kept.find(&key(0)).is_some() && kept.find(&key(1)).is_none() && kept.find(&key(2)).is_some());
    }

    fn file(name: &str) -> (std::path::PathBuf, std::fs::File) {
        let path = std::env::temp_dir().join(format!("twinx-kept-{name}-{}", std::process::id()));
        std::fs::write(&path, "abc").unwrap();
        (path.clone(), std::fs::File::open(path).unwrap())
    }

    fn settled_key(file: &std::fs::File) -> Key {
        let state = State::of(&file.metadata().unwrap());
        while !state.settled() { std::thread::sleep(SETTLED); }
        Key { state, deflate: (1, 15, 8), shape: (0, false, (0, 0)) }
    }

    fn filled(key: Key, file: &std::fs::File, parts: &[usize]) -> Option<usize> {
        let mut keep = Keep::default();
        keep.begin(key);
        for &len in parts { keep.add(&vec![0; len]); }
        let out = keep.end(file).map(|out| out.len());
        assert_eq!(find(&key).map(|out| out.len()), out);
        out
    }

    #[test]
    fn a_file_that_has_only_just_changed_is_not_settled() {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap();
        for (ago, whole, settled) in [(1, false, true), (0, true, false), (4, true, true), (-60, false, false), (-60, true, false)] {
            let changed = (now.as_secs() as i64 - ago, if whole { 0 } else { now.subsec_nanos().max(1).into() });
            let state = State { device: 1, inode: 1, size: 1, modified: (0, 0), changed };
            let mut keep = Keep::default();
            keep.begin(Key { state, deflate: (1, 15, 8), shape: (0, false, (0, 0)) });
            assert_eq!((state.settled(), keep.filling.is_some()), (settled, settled), "{ago} {whole}");
        }
    }

    #[test]
    fn a_result_is_not_kept_when_the_file_changes_meanwhile() {
        let (path, file) = file("still");
        let key = settled_key(&file);
        assert!(key.state.still(&file));
        assert_eq!(filled(key, &file, &[3]), Some(3));
        let key = Key { deflate: (2, 15, 8), ..key };
        std::fs::write(&path, "abcd").unwrap();
        assert!(!key.state.still(&file));
        assert_eq!(filled(key, &file, &[3]), None);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_result_past_one_mebibyte_is_not_kept() {
        let (path, file) = file("limit");
        let key = settled_key(&file);
        for (level, parts, kept) in [(1, &[ONE][..], Some(ONE)), (2, &[ONE + 1], None), (3, &[ONE - 1, 1], Some(ONE)), (4, &[ONE, 1], None), (5, &[ONE, 1, 5], None)] {
            assert_eq!(filled(Key { deflate: (level, 15, 8), ..key }, &file, parts), kept, "{parts:?}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_result_is_found_only_for_the_same_file_and_the_same_settings() {
        let (path, file) = file("key");
        let key = settled_key(&file);
        filled(key, &file, &[3]).unwrap();
        for other in [Key { shape: (1, false, (0, 0)), ..key }, Key { shape: (0, true, (0, 0)), ..key }, Key { shape: (0, false, (1, 0)), ..key }, Key { shape: (0, false, (0, 1)), ..key }, Key { deflate: (2, 15, 8), ..key }, Key { state: State { inode: key.state.inode + 1, ..key.state }, ..key }] {
            assert!(find(&other).is_none(), "{other:?}");
        }
        std::fs::remove_file(path).unwrap();
    }
}
