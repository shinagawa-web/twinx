use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{IoSlice, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::rc::Rc;

use rustix::buffer::spare_capacity;
use rustix::fs::{self, FileType, Mode, OFlags, Stat, sendfile};
use rustix::io::{Errno, pread};
use rustix::net::{self, SendAncillaryBuffer, SendFlags};

use crate::answer::{SERVER, http_date};

const MAX_KEPT: usize = 1024;
const ZEROCOPY: SendFlags = SendFlags::from_bits_retain(0x0400_0000);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Way {
    ReadOpened,
    ReadKept,
    Memory,
    Zerocopy,
    SendfileKept,
    SendfileOpened,
}

impl Way {
    pub fn named() -> Result<Self, String> {
        Ok(match std::env::var("WAY").as_deref() {
            Err(_) | Ok("read-opened") => Way::ReadOpened,
            Ok("read-kept") => Way::ReadKept,
            Ok("memory") => Way::Memory,
            Ok("zerocopy") => Way::Zerocopy,
            Ok("sendfile-kept") => Way::SendfileKept,
            Ok("sendfile-opened") => Way::SendfileOpened,
            Ok(other) => return Err(format!("no such WAY: {other}")),
        })
    }
}

#[derive(Clone)]
enum Body {
    Read(Rc<OwnedFd>),
    Memory(Rc<Vec<u8>>),
    Zerocopy(Rc<Vec<u8>>),
    Sendfile(Rc<OwnedFd>),
}

#[derive(Clone)]
pub struct FileAnswer {
    head: Vec<u8>,
    head_at: usize,
    body: Body,
    at: usize,
    size: usize,
    stops_when_short: bool,
}

struct Kept {
    stat: Stat,
    second: i64,
    answers: [FileAnswer; 2],
}

pub struct Files {
    way: Way,
    stops_when_short: bool,
    root: Vec<u8>,
    path: Vec<u8>,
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

fn read_body(file: &OwnedFd, at: usize, size: usize, out: &mut Vec<u8>) -> Result<(), Errno> {
    let start = out.len();
    out.reserve(size - at);
    while out.len() - start < size - at {
        let offset = (at + out.len() - start) as u64;
        match pread(file, spare_capacity(out), offset) {
            Ok(0) => return Err(Errno::IO),
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    out.truncate(start + size - at);
    Ok(())
}

fn same(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino, a.st_size, a.st_mtime, a.st_mtime_nsec, a.st_ctime, a.st_ctime_nsec)
        == (b.st_dev, b.st_ino, b.st_size, b.st_mtime, b.st_mtime_nsec, b.st_ctime, b.st_ctime_nsec)
}

impl FileAnswer {
    fn sent(&mut self, n: usize) {
        let head = n.min(self.head.len() - self.head_at);
        self.head_at += head;
        self.at += n - head;
    }

    fn step(&mut self, socket: &OwnedFd, scratch: &mut Vec<u8>) -> Result<(), Errno> {
        let head = &self.head[self.head_at..];
        let n = match &self.body {
            _ if self.at == self.size => net::send(socket, head, SendFlags::NOSIGNAL)?,
            Body::Read(file) => {
                scratch.clear();
                scratch.extend_from_slice(head);
                read_body(file, self.at, self.size, scratch)?;
                net::send(socket, scratch, SendFlags::NOSIGNAL)?
            }
            Body::Memory(bytes) if !head.is_empty() => {
                let parts = [IoSlice::new(head), IoSlice::new(&bytes[self.at..])];
                net::sendmsg(socket, &parts, &mut SendAncillaryBuffer::default(), SendFlags::NOSIGNAL)?
            }
            Body::Memory(bytes) => net::send(socket, &bytes[self.at..], SendFlags::NOSIGNAL)?,
            _ if !head.is_empty() => net::send(socket, head, SendFlags::NOSIGNAL | SendFlags::MORE)?,
            Body::Zerocopy(bytes) => net::send(socket, &bytes[self.at..], SendFlags::NOSIGNAL | ZEROCOPY)?,
            Body::Sendfile(file) => {
                let mut offset = self.at as u64;
                match sendfile(socket, file, Some(&mut offset), self.size - self.at)? {
                    0 => return Err(Errno::IO),
                    n => n,
                }
            }
        };
        self.sent(n);
        Ok(())
    }

    pub fn send(&mut self, socket: &OwnedFd, scratch: &mut Vec<u8>) -> Result<(), Errno> {
        while self.head_at < self.head.len() || self.at < self.size {
            let before = self.at;
            match self.step(socket, scratch) {
                Ok(()) if self.stops_when_short && self.at > before && self.at < self.size => return Err(Errno::AGAIN),
                Ok(()) | Err(Errno::INTR) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn pinned(&self) -> Option<Rc<Vec<u8>>> {
        match &self.body {
            Body::Zerocopy(bytes) => Some(bytes.clone()),
            _ => None,
        }
    }
}

impl Files {
    pub fn new(way: Way, root: Vec<u8>, second: i64) -> Self {
        Files {
            way,
            stops_when_short: std::env::var_os("SHORT_STOPS").is_some(),
            root,
            path: Vec::new(),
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

    fn head(&mut self, stat: &Stat, close: bool) -> Vec<u8> {
        if self.modified.0 != stat.st_mtime {
            self.modified = (stat.st_mtime, http_date(stat.st_mtime));
        }
        let (date, modified, size) = (&self.date, &self.modified.1, stat.st_size);
        let connection = if close { "close" } else { "keep-alive" };
        let mut out = Vec::with_capacity(512);
        let _ = write!(
            out,
            "HTTP/1.1 200 OK\r\nServer: {SERVER}\r\nDate: {date}\r\nContent-Type: text/plain\r\n\
             Content-Length: {size}\r\nLast-Modified: {modified}\r\nConnection: {connection}\r\n\
             ETag: \"{:x}-{size:x}\"\r\nAccept-Ranges: bytes\r\n\r\n",
            stat.st_mtime
        );
        out
    }

    pub fn get(&mut self, path: &[u8], close: bool, head_only: bool) -> Option<FileAnswer> {
        let mut answer = if matches!(self.way, Way::ReadOpened | Way::SendfileOpened) {
            self.path.clear();
            self.path.extend_from_slice(&self.root);
            self.path.extend_from_slice(path);
            let (file, stat) = open(&self.path)?;
            let file = Rc::new(file);
            let body = if self.way == Way::ReadOpened { Body::Read(file) } else { Body::Sendfile(file) };
            FileAnswer { head: self.head(&stat, close), head_at: 0, body, at: 0, size: usize::try_from(stat.st_size).ok()?, stops_when_short: self.stops_when_short }
        } else {
            self.get_kept(path, close)?
        };
        if head_only {
            answer.at = answer.size;
        }
        Some(answer)
    }

    fn get_kept(&mut self, path: &[u8], close: bool) -> Option<FileAnswer> {
        if self.kept.get(path).is_none_or(|k| k.second != self.second) {
            let fresh = self.look(path);
            if self.kept.len() >= MAX_KEPT {
                self.kept.clear();
            }
            self.kept.insert(path.to_vec(), fresh?);
        }
        Some(self.kept.get(path)?.answers[usize::from(close)].clone())
    }

    fn look(&mut self, path: &[u8]) -> Option<Kept> {
        let old = self.kept.remove(path);
        let full = [&self.root, path].concat();
        let unchanged = old.filter(|k| fs::stat(OsStr::from_bytes(&full)).is_ok_and(|s| same(&s, &k.stat)));
        let (stat, body) = match unchanged {
            Some(k) => (k.stat, k.answers[0].body.clone()),
            None => {
                let (file, stat) = open(&full)?;
                let size = usize::try_from(stat.st_size).ok()?;
                let mut bytes = Vec::new();
                if matches!(self.way, Way::Memory | Way::Zerocopy) {
                    read_body(&file, 0, size, &mut bytes).ok()?;
                }
                let body = match self.way {
                    Way::Memory => Body::Memory(Rc::new(bytes)),
                    Way::Zerocopy => Body::Zerocopy(Rc::new(bytes)),
                    Way::SendfileKept => Body::Sendfile(Rc::new(file)),
                    _ => Body::Read(Rc::new(file)),
                };
                (stat, body)
            }
        };
        let size = usize::try_from(stat.st_size).ok()?;
        let answers =
            [false, true].map(|close| FileAnswer { head: self.head(&stat, close), head_at: 0, body: body.clone(), at: 0, size, stops_when_short: self.stops_when_short });
        Some(Kept { stat, second: self.second, answers })
    }
}
