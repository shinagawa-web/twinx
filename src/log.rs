use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use twinx_engine::log::*;

use crate::conf::Level;
use crate::vars::{Brief, Part, Render, Request, Sent, Template};

#[derive(Debug)]
pub struct Log {
    pub file: std::sync::OnceLock<File>,
    pub syslog: Option<Syslog>,
    pub unix: std::sync::OnceLock<(std::os::unix::net::UnixDatagram, PathBuf)>,
    pub alerts: std::sync::OnceLock<Vec<std::sync::Weak<Log>>>,
    pub path: std::sync::OnceLock<PathBuf>,
}

#[derive(Debug)]
pub struct Lost {
    full: bool,
    severity: &'static str,
    text: String,
}

fn unopened(call: &str, path: &Path, e: &std::io::Error) -> Lost {
    let path = twinx_engine::try_files::path_text(path);
    Lost { full: false, severity: "crit", text: format!("{call} \"{path}\" failed {}", crate::http::os_error(e)) }
}

fn untested(root: &Path) -> Option<Lost> {
    let e = match std::fs::metadata(root) {
        Ok(meta) if meta.is_dir() => return None,
        Ok(_) => std::io::Error::from_raw_os_error(libc::ENOTDIR),
        Err(e) => e,
    };
    let path = twinx_engine::try_files::path_text(root);
    Some(Lost { full: false, severity: "error", text: format!("testing \"{path}\" existence failed {}", crate::http::os_error(&e)) })
}

fn put(mut file: &File, path: &Path, data: &[u8], gzip: bool) -> Option<Lost> {
    let (full, why) = match file.write(data) {
        Ok(n) if n == data.len() => return None,
        Ok(_) if gzip => (false, "failed".into()),
        Ok(n) => (false, format!("was incomplete: {n} of {}", data.len())),
        Err(e) => (e.raw_os_error() == Some(libc::ENOSPC), format!("failed {}", crate::http::os_error(&e))),
    };
    Some(Lost { full, severity: "alert", text: format!("write() to \"{}\" {why}", twinx_engine::try_files::path_text(path)) })
}

#[derive(Debug, Default)]
pub struct Failures {
    full: std::sync::atomic::AtomicI64,
    told: std::sync::atomic::AtomicI64,
}

impl Failures {
    pub fn full(&self) -> bool {
        let at = self.full.load(std::sync::atomic::Ordering::Relaxed);
        at != 0 && at == crate::clock::seconds()
    }

    pub fn note(&self, lost: Lost, tell: impl FnOnce(&str, &str)) {
        use std::sync::atomic::Ordering::Relaxed;
        if lost.severity != "alert" { return tell(lost.severity, &lost.text) }
        let now = crate::clock::seconds();
        if lost.full { self.full.store(now, Relaxed) }
        if self.told.try_update(Relaxed, Relaxed, |at| (now - at > 59).then_some(now)).is_ok() { tell(lost.severity, &lost.text) }
    }
}

static PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn keep_pid() {
    PID.store(std::process::id(), std::sync::atomic::Ordering::Relaxed);
}

pub fn pid() -> u32 {
    match PID.load(std::sync::atomic::Ordering::Relaxed) { 0 => std::process::id(), kept => kept }
}

thread_local! {
    static BUSY: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
impl Log {
    pub fn file(file: File) -> Log {
        Log { file: file.into(), syslog: None, unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new(), path: std::sync::OnceLock::new() }
    }
}

fn message(syslog: &Syslog, line: &[u8]) -> Vec<u8> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let level = || std::str::from_utf8(line.get(20..)?).ok()?.strip_prefix('[')?.split(']').next();
    let severity = syslog.severity.or_else(|| Some(7 - crate::conf::LEVELS.iter().position(|l| Some(*l) == level())?)).unwrap_or(3);
    let host = syslog.hostname.as_ref().map(|h| format!("{h} ")).unwrap_or_default();
    let head = format!("<{}>{} {host}{}: ", syslog.facility * 8 + severity, crate::clock::local().format("%b %e %H:%M:%S"), syslog.tag);
    [head.as_bytes(), line].concat()
}

impl Log {
    pub fn write_all(&self, line: &[u8]) -> std::io::Result<()> {
        if let (Some((socket, path)), Some(s)) = (self.unix.get(), &self.syslog) {
            let sent = socket.send_to(&message(s, line), path).map(drop);
            if let Err(e) = &sent && e.kind() != std::io::ErrorKind::WouldBlock { self.alert(&format!("connect() failed {} while logging to syslog, server: unix:{}", crate::http::os_error(e), path.display())) }
            return sent
        }
        let Some(mut file) = self.file.get() else { return Ok(()) };
        match &self.syslog {
            Some(s) => file.write(&message(s, line)).map(drop),
            None => file.write_all(line),
        }
    }

    pub fn put(&self, data: &[u8], gzip: bool) -> Option<Lost> {
        if self.syslog.is_some() {
            let _ = self.write_all(data);
            return None
        }
        put(self.file.get()?, self.path.get().map_or(Path::new(""), PathBuf::as_path), data, gzip)
    }

    fn alert(&self, msg: &str) {
        let me = self as *const Log as usize;
        if BUSY.with_borrow(|b| b.contains(&me)) { return }
        BUSY.with_borrow_mut(|b| b.push(me));
        let line = format!("{} [alert] {}#0: {msg}\n", crate::clock::local().format("%Y/%m/%d %H:%M:%S"), std::process::id());
        for log in self.alerts.get().into_iter().flatten().filter_map(std::sync::Weak::upgrade) {
            if !std::ptr::eq(&*log, self) { let _ = log.write_all(line.as_bytes()); }
        }
        BUSY.with_borrow_mut(|b| b.retain(|&p| p != me));
    }
}

#[derive(Debug)]
pub enum Target {
    File(Arc<Log>),
    Path(Template),
}

#[derive(Debug)]
pub struct AccessLog {
    pub target: Target,
    pub format: Arc<Format>,
    pub condition: Option<Template>,
    pub gzip: Option<u32>,
    pub buffer: Option<Arc<Buffer>>,
    pub failures: Failures,
}

#[derive(Debug)]
pub struct Buffer {
    file: Arc<Log>,
    pub size: usize,
    pub flush: Option<Duration>,
    pub gzip: Option<u32>,
    held: Mutex<(Vec<u8>, Option<Instant>)>,
    known: std::sync::atomic::AtomicBool,
}

static BUFFERS: Mutex<Vec<std::sync::Weak<Buffer>>> = Mutex::new(Vec::new());
static TIMER: std::sync::Once = std::sync::Once::new();

impl Buffer {
    pub fn new(file: Arc<Log>, size: usize, flush: Option<Duration>, gzip: Option<u32>) -> Buffer {
        Buffer { file, size, flush, gzip, held: Mutex::new((Vec::new(), None)), known: false.into() }
    }

    pub fn write(self: &Arc<Self>, line: &[u8], lost: &mut dyn FnMut(Lost)) {
        if !self.known.swap(true, std::sync::atomic::Ordering::Relaxed) { self.register() }
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.0.len() + line.len() > self.size && let Some(l) = self.out(&mut held) { lost(l) }
        if line.len() > self.size {
            if let Some(l) = self.put(line) { lost(l) }
            return
        }
        if held.0.is_empty() { held.1 = self.flush.map(|f| Instant::now() + f) }
        held.0.extend_from_slice(line);
    }

    fn out(&self, held: &mut (Vec<u8>, Option<Instant>)) -> Option<Lost> {
        let lost = if held.0.is_empty() { None } else { self.put(&held.0) };
        held.0.clear();
        held.1 = None;
        lost
    }

    fn put(&self, data: &[u8]) -> Option<Lost> {
        self.file.put(&self.pack(data), self.gzip.is_some())
    }

    fn flush(&self, held: &mut (Vec<u8>, Option<Instant>)) {
        if let Some(l) = self.out(held) { self.file.alert(&l.text) }
    }

    fn pack<'a>(&self, data: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        match self.gzip {
            Some(level) => gzip(data, level).into(),
            None => data.into(),
        }
    }

    fn register(self: &Arc<Self>) {
        BUFFERS.lock().unwrap_or_else(|e| e.into_inner()).push(Arc::downgrade(self));
        if self.flush.is_none() { return }
        TIMER.call_once(|| {
            std::thread::spawn(|| loop {
                std::thread::sleep(Duration::from_millis(50));
                let now = Instant::now();
                each(|b| {
                    let mut held = b.held.lock().unwrap_or_else(|e| e.into_inner());
                    if held.1.is_some_and(|d| d <= now) { b.flush(&mut held) }
                });
            });
        });
    }
}

fn each(f: impl Fn(&Buffer)) {
    let all: Vec<_> = {
        let mut all = BUFFERS.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|w| w.strong_count() > 0);
        all.iter().filter_map(std::sync::Weak::upgrade).collect()
    };
    all.iter().for_each(|b| f(b));
}

pub fn gzip(data: &[u8], level: u32) -> Vec<u8> {
    crate::coding::member(data, level).unwrap_or_default()
}

pub fn flush_all() {
    each(|b| b.flush(&mut b.held.lock().unwrap_or_else(|e| e.into_inner())));
}

thread_local! { static LINE: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) }; }

impl AccessLog {
    pub fn write(&self, level: &Level, r: &Request, s: &Sent) {
        let skip = self.condition.as_ref().map(|c| c.render(r, s)).is_some_and(|c| c.is_empty() || c == "0");
        if skip { return }
        self.pass(|line| self.format.line.log_line(r, s, self.format.escape, line), |severity, text| crate::http::log_lost(level, r, severity, text), |path, line| {
            let root = if r.shared.root_tested.get() { None } else { untested(&twinx_engine::try_files::dir(level, |t| t.render(r, s))) };
            root.or_else(|| write_path(level.log_cache.as_deref(), &twinx_engine::try_files::os_path(&path.render(r, s)), line))
        });
    }

    pub fn brief(&self, kept: impl Fn(&Part) -> bool) -> bool {
        let file = matches!(&self.target, Target::File(log) if log.syslog.is_none());
        file && self.condition.is_none() && self.gzip.is_none() && Brief::knows(&self.format.line, kept)
    }

    pub fn write_brief(&self, asked: &Brief, tell: impl Fn(&str, &str)) {
        self.pass(|line| asked.log_line(&self.format.line, self.format.escape, line), tell, |_, _| None);
    }

    fn pass(&self, fill: impl FnOnce(&mut Vec<u8>), tell: impl Fn(&str, &str), write: impl FnOnce(&Template, &[u8]) -> Option<Lost>) {
        if self.failures.full() { return }
        let mut line = LINE.take();
        line.clear();
        fill(&mut line);
        line.push(b'\n');
        let buffer = self.buffer.as_ref();
        if let (None, Some(level)) = (buffer, self.gzip) { line = gzip(&line, level) }
        let mut lost = |l| self.failures.note(l, &tell);
        match (&self.target, buffer) {
            (Target::File(_), Some(buffer)) => buffer.write(&line, &mut lost),
            (Target::File(file), None) => if let Some(l) = file.put(&line, self.gzip.is_some()) { lost(l) },
            (Target::Path(path), _) => if let Some(l) = write(path, &line) { lost(l) },
        }
        if line.capacity() <= 4096 { LINE.set(line) }
    }
}

pub fn creating() -> OpenOptions {
    let mut options = OpenOptions::new();
    std::os::unix::fs::OpenOptionsExt::mode(options.create(true), 0o644);
    options
}

pub fn open(path: &Path) -> std::io::Result<File> {
    creating().append(true).open(path)
}

pub fn write_path(cache: Option<&Cache>, path: &Path, line: &[u8]) -> Option<Lost> {
    match cache {
        Some(cache) => cache.write(path, line),
        None => match open(path) {
            Ok(file) => put(&file, path, line, false),
            Err(e) => Some(unopened("open()", path, &e)),
        },
    }
}

#[derive(Debug)]
pub struct Cache {
    pub max: usize,
    pub inactive: Duration,
    pub min_uses: u32,
    pub valid: Duration,
    entries: Mutex<Vec<Entry>>,
}

#[derive(Debug)]
struct Entry {
    path: PathBuf,
    file: Option<File>,
    uses: u32,
    opened: Instant,
    used: Instant,
}

impl Cache {
    pub fn new(max: usize, inactive: Duration, min_uses: u32, valid: Duration) -> Cache {
        Cache { max, inactive, min_uses, valid, entries: Mutex::new(Vec::new()) }
    }

    fn write(&self, path: &Path, data: &[u8]) -> Option<Lost> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| now - e.used <= self.inactive);
        let found = entries.iter().position(|e| e.path == path).map(|i| entries.remove(i));
        let new = found.is_none();
        let mut e = found.unwrap_or(Entry { path: path.to_path_buf(), file: None, uses: 0, opened: now, used: now });
        if e.file.is_none() || now - e.opened >= self.valid {
            if e.file.is_some() && let Err(e) = std::fs::metadata(path) { return Some(unopened("stat()", path, &e)) }
            (e.file, e.opened) = match open(path) {
                Ok(file) => (Some(file), now),
                Err(e) => return Some(unopened("open()", path, &e)),
            };
        }
        let lost = put(e.file.as_ref()?, path, data, false);
        (e.uses, e.used) = (e.uses + 1, now);
        if e.uses < self.min_uses { e.file = None; }
        if new && entries.len() >= self.max { entries.pop(); }
        entries.insert(0, e);
        lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_syslog_messages_with_the_level_of_the_line() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let out = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        out.connect(socket.local_addr().unwrap()).unwrap();
        let syslog = |severity, hostname: Option<&str>| Syslog { facility: 1, severity, tag: "t".into(), hostname: hostname.map(str::to_string) };
        let log = Log { file: File::from(std::os::fd::OwnedFd::from(out.try_clone().unwrap())).into(), syslog: Some(syslog(None, Some("h"))), unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new(), path: std::sync::OnceLock::new() };
        let mut buf = [0u8; 512];
        for (line, pri) in [("2026/12/03 01:00:00 [warn] 1#0: x\n", "<12>"), ("2026/12/03 01:00:00 [bogus] 1#0: x\n", "<11>"), ("short", "<11>")] {
            log.write_all(line.as_bytes()).unwrap();
            let n = socket.recv(&mut buf).unwrap();
            let got = String::from_utf8(buf[..n].to_vec()).unwrap();
            assert!(got.starts_with(pri) && got.ends_with(&format!(" h t: {}", line.trim_end())), "{got}");
        }
        assert!(String::from_utf8(message(&syslog(Some(6), None), b"a\n")).unwrap().starts_with("<14>"));
        let bare = String::from_utf8(message(&syslog(Some(6), None), b"a\n")).unwrap();
        assert!(bare.ends_with(" t: a") && bare.len() == "<14>Dec  3 01:00:00 t: a".len(), "{bare}");
        let file = Log::file(OpenOptions::new().write(true).open("/dev/null").unwrap());
        file.write_all(b"line\n").unwrap();
    }

    #[test]
    fn missing_unix_syslog_socket_logs_an_alert_to_the_main_logs() {
        let dir = std::env::temp_dir().join(format!("twinx-syslog-alert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("error.log");
        let main = Arc::new(Log::file(OpenOptions::new().create(true).append(true).open(&out).unwrap()));
        let syslog = Arc::new(Log { file: std::sync::OnceLock::new(), syslog: Some(Syslog { facility: 23, severity: None, tag: "nginx".into(), hostname: None }), unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new(), path: std::sync::OnceLock::new() });
        let missing = dir.join("missing.sock");
        syslog.unix.set((std::os::unix::net::UnixDatagram::unbound().unwrap(), missing.clone())).unwrap();
        syslog.alerts.set(vec![Arc::downgrade(&main), Arc::downgrade(&syslog)]).unwrap();
        assert!(syslog.write_all(b"2026/12/19 01:00:00 [error] 1#0: x\n").is_err());
        let got = std::fs::read_to_string(&out).unwrap();
        assert_eq!(got.lines().count(), 1, "{got}");
        assert!(got.ends_with(&format!(" [alert] {}#0: connect() failed (2: No such file or directory) while logging to syslog, server: unix:{}\n", std::process::id(), missing.display())), "{got}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cache_keeps_descriptors_of_paths_used_often() {
        let dir = std::env::temp_dir().join(format!("twinx-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cache = Cache::new(2, Duration::from_secs(20), 2, Duration::from_secs(60));
        for name in ["a", "a", "b", "c"] { cache.write(&dir.join(name), b"x\n"); }
        let kept: Vec<_> = cache.entries.lock().unwrap().iter().map(|e| (e.path.clone(), e.file.is_some())).collect();
        assert_eq!(kept, vec![(dir.join("c"), false), (dir.join("b"), false)]);
        cache.write(&dir.join("c"), b"x\n");
        std::fs::remove_file(dir.join("c")).unwrap();
        cache.write(&dir.join("c"), b"y\n");
        cache.write(&dir.join("missing/d"), b"y\n");
        assert_eq!(cache.entries.lock().unwrap().len(), 2);
        assert_eq!(std::fs::read(dir.join("a")).unwrap(), b"x\nx\n");
    }

    #[test]
    fn gzip_buffer_writes_one_member_per_flush_and_counts_plain_bytes() {
        let path = std::env::temp_dir().join(format!("twinx-log-gzip-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let buffer = Arc::new(Buffer::new(Arc::new(Log::file(open(&path).unwrap())), 64, None, Some(1)));
        let short = [vec![b'a'; 29], b"\n".to_vec()].concat();
        let long = [vec![b'b'; 99], b"\n".to_vec()].concat();
        let mut plain = Vec::new();
        for line in [&short, &short, &short, &long, &short] {
            buffer.write(line, &mut |l| panic!("{l:?}"));
            plain.extend_from_slice(line);
        }
        assert!(!std::fs::read(&path).unwrap().is_empty());
        assert!(buffer.out(&mut buffer.held.lock().unwrap()).is_none());
        assert!(buffer.out(&mut buffer.held.lock().unwrap()).is_none());
        let data = std::fs::read(&path).unwrap();
        let (mut rest, mut members, mut out) = (&data[..], Vec::new(), Vec::new());
        while !rest.is_empty() {
            let mut member = Vec::new();
            let mut d = flate2::bufread::GzDecoder::new(rest);
            std::io::Read::read_to_end(&mut d, &mut member).unwrap();
            rest = d.into_inner();
            out.extend_from_slice(&member);
            members.push(member);
        }
        assert_eq!(members.iter().map(Vec::as_slice).collect::<Vec<_>>(), vec![&short.repeat(2)[..], &short[..], &long[..], &short[..]]);
        assert_eq!(out, plain);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn gzip_gives_the_bytes_of_zlib() {
        let lines = |n: u32| (0..n).flat_map(|i| format!("127.0.0.{} - - \"GET /{} HTTP/1.1\" 200 {}\n", i % 7, i * 7919 % 1000, i * 31).into_bytes()).collect::<Vec<u8>>();
        let known = [
            (1, [(54, 0xd0ad57f0), (54, 0xf4fa3ffd), (54, 0xf4fa3ffd), (54, 0xf4fa3ffd), (54, 0xf4fa3ffd), (54, 0xf4fa3ffd), (54, 0xf4fa3ffd), (54, 0xf4fa3ffd), (54, 0x0b6908db)]),
            (20, [(212, 0x3f90de18), (212, 0xcb748e75), (212, 0xcb748e75), (210, 0xdb6bda1a), (198, 0xfab390e8), (198, 0xfab390e8), (198, 0x1f8136aa), (198, 0x1f8136aa), (198, 0x64034fb3)]),
            (2000, [(16755, 0x63e0df5e), (15770, 0x9960334a), (14965, 0xb74f639c), (14132, 0x42be5a8a), (13320, 0xd7b02ca9), (13096, 0xde498cb4), (12694, 0x0e038fae), (12546, 0xbbac6db5), (12546, 0xef1c8303)]),
        ];
        for (n, want) in known {
            let plain = lines(n);
            for (level, (len, sum)) in (1..).zip(want) {
                let got = gzip(&plain, level);
                let mut crc = flate2::Crc::new();
                crc.update(&got);
                assert_eq!((got.len(), crc.sum()), (len, sum), "{n} lines, level {level}");
            }
        }
    }
}
