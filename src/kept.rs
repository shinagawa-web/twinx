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
    KEPT.with_borrow_mut(|kept| kept.find(key))
}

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
}
