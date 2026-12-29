use std::collections::HashMap;
use std::fs::Metadata;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;

use super::*;

const MOST: usize = 128;
const SETTLED: i64 = 3;

thread_local! { static KEPT: RefCell<Kept> = RefCell::new(Kept::default()) }

#[derive(Default)]
struct Kept { files: HashMap<PathBuf, Entry>, tick: u64 }

struct Entry { file: Arc<std::fs::File>, meta: Metadata, body: Option<Arc<[u8]>>, used: u64 }

pub(super) struct Found { pub file: Arc<std::fs::File>, pub meta: Metadata, pub body: Option<Arc<[u8]>> }

fn same(a: &Metadata, b: &Metadata) -> bool {
    let of = |m: &Metadata| (m.dev(), m.ino(), m.mode(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    of(a) == of(b)
}

impl Entry {
    fn read(&mut self, now: i64) {
        if self.body.is_some() || self.meta.len() == 0 || now.saturating_sub(self.meta.ctime().max(self.meta.mtime())) < SETTLED { return }
        let mut body = vec![0; self.meta.len() as usize];
        if self.file.read_exact_at(&mut body, 0).is_ok() { self.body = Some(body.into()) }
    }
}

impl Kept {
    fn open(&mut self, path: &Path, most: u64, now: i64) -> std::io::Result<Found> {
        self.tick += 1;
        if let Some(e) = self.files.get_mut(path) {
            if std::fs::metadata(path).is_ok_and(|m| same(&m, &e.meta)) {
                e.used = self.tick;
                if e.meta.len() <= most { e.read(now) }
                return Ok(Found { file: e.file.clone(), meta: e.meta.clone(), body: e.body.clone() })
            }
            self.files.remove(path);
        }
        let (file, meta) = nonblocking(path, None)?;
        let file = Arc::new(file);
        if meta.is_file() {
            if self.files.len() >= MOST && let Some(oldest) = self.files.iter().min_by_key(|(_, e)| e.used).map(|(p, _)| p.clone()) { self.files.remove(&oldest); }
            self.files.insert(path.into(), Entry { file: file.clone(), meta: meta.clone(), body: None, used: self.tick });
        }
        Ok(Found { file, meta, body: None })
    }
}

pub(super) fn open(path: &Path, most: u64) -> std::io::Result<Found> {
    KEPT.with_borrow_mut(|kept| kept.open(path, most, crate::clock::seconds()))
}
