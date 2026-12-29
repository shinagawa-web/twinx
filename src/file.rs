use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;

use rustix::buffer::spare_capacity;
use rustix::fs::{self, FileType, Mode, OFlags, Stat};
use rustix::io::{Errno, read};

use crate::answer::{SERVER, http_date};

const KEEP: bool = cfg!(feature = "keep-files");
const MAX_KEPT: usize = 1024;

struct Kept {
    file: OwnedFd,
    stat: Stat,
    second: i64,
    answers: [Vec<u8>; 2],
    heads: [usize; 2],
}

pub struct Files {
    root: Vec<u8>,
    path: Vec<u8>,
    out: Vec<u8>,
    second: i64,
    date: String,
    modified: (i64, String),
    kept: HashMap<Vec<u8>, Kept>,
}

fn open(path: &[u8]) -> Option<(OwnedFd, Stat)> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = fs::open(OsStr::from_bytes(path), flags, Mode::empty()).ok()?;
    let stat = fs::fstat(&file).ok()?;
    FileType::from_raw_mode(stat.st_mode).is_file().then_some((file, stat))
}

fn read_body(file: &OwnedFd, size: usize, out: &mut Vec<u8>) -> Option<()> {
    let end = out.len() + size;
    out.reserve(size);
    while out.len() < end {
        match read(file, spare_capacity(out)) {
            Ok(0) => return None,
            Ok(_) | Err(Errno::INTR) => {}
            Err(_) => return None,
        }
    }
    out.truncate(end);
    Some(())
}

fn same(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino, a.st_size, a.st_mtime, a.st_mtime_nsec, a.st_ctime, a.st_ctime_nsec)
        == (b.st_dev, b.st_ino, b.st_size, b.st_mtime, b.st_mtime_nsec, b.st_ctime, b.st_ctime_nsec)
}

impl Files {
    pub fn new(root: Vec<u8>, second: i64) -> Self {
        Files {
            root,
            path: Vec::new(),
            out: Vec::new(),
            second,
            date: http_date(second),
            modified: (0, http_date(0)),
            kept: HashMap::new(),
        }
    }

    pub fn renew(&mut self, second: i64) {
        if second != self.second {
            self.second = second;
            self.date = http_date(second);
        }
    }

    fn head(&mut self, stat: &Stat, close: bool) -> Option<usize> {
        if self.modified.0 != stat.st_mtime {
            self.modified = (stat.st_mtime, http_date(stat.st_mtime));
        }
        let (date, modified, size) = (&self.date, &self.modified.1, stat.st_size);
        let connection = if close { "close" } else { "keep-alive" };
        self.out.clear();
        write!(
            self.out,
            "HTTP/1.1 200 OK\r\nServer: {SERVER}\r\nDate: {date}\r\nContent-Type: text/plain\r\n\
             Content-Length: {size}\r\nLast-Modified: {modified}\r\nConnection: {connection}\r\n\
             ETag: \"{:x}-{size:x}\"\r\nAccept-Ranges: bytes\r\n\r\n",
            stat.st_mtime
        )
        .ok()?;
        Some(self.out.len())
    }

    pub fn get(&mut self, path: &[u8], close: bool, head_only: bool) -> Option<&[u8]> {
        if KEEP {
            return self.get_kept(path, close, head_only);
        }
        self.path.clear();
        self.path.extend_from_slice(&self.root);
        self.path.extend_from_slice(path);
        let (file, stat) = open(&self.path)?;
        self.head(&stat, close)?;
        if !head_only {
            read_body(&file, usize::try_from(stat.st_size).ok()?, &mut self.out)?;
        }
        Some(&self.out)
    }

    fn get_kept(&mut self, path: &[u8], close: bool, head_only: bool) -> Option<&[u8]> {
        if self.kept.get(path).is_none_or(|k| k.second != self.second) {
            let fresh = self.look(path);
            if self.kept.len() >= MAX_KEPT {
                self.kept.clear();
            }
            self.kept.insert(path.to_vec(), fresh?);
        }
        let kept = self.kept.get(path)?;
        let i = usize::from(close);
        Some(if head_only { &kept.answers[i][..kept.heads[i]] } else { &kept.answers[i] })
    }

    fn look(&mut self, path: &[u8]) -> Option<Kept> {
        let old = self.kept.remove(path);
        let full = [&self.root, path].concat();
        let unchanged = old.filter(|k| fs::stat(OsStr::from_bytes(&full)).is_ok_and(|s| same(&s, &k.stat)));
        let (file, stat, body) = match unchanged {
            Some(mut k) => (k.file, k.stat, k.answers[0].split_off(k.heads[0])),
            None => {
                let (file, stat) = open(&full)?;
                let mut body = Vec::new();
                read_body(&file, usize::try_from(stat.st_size).ok()?, &mut body)?;
                (file, stat, body)
            }
        };
        let mut heads = [0; 2];
        let mut answers = [Vec::new(), Vec::new()];
        for (i, close) in [false, true].into_iter().enumerate() {
            heads[i] = self.head(&stat, close)?;
            answers[i] = [self.out.as_slice(), &body].concat();
        }
        Some(Kept { file, stat, second: self.second, answers, heads })
    }
}
