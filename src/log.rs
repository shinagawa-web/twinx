use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;

pub use twinx_engine::log::*;

use crate::conf::Level;
use crate::vars::{Render, Request, Sent, Template};

#[derive(Debug)]
pub struct Log {
    pub file: std::sync::OnceLock<File>,
    pub syslog: Option<Syslog>,
    pub unix: std::sync::OnceLock<(std::os::unix::net::UnixDatagram, PathBuf)>,
    pub alerts: std::sync::OnceLock<Vec<std::sync::Weak<Log>>>,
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
        Log { file: file.into(), syslog: None, unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new() }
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

    pub fn write(self: &Arc<Self>, line: &[u8]) {
        if !self.known.swap(true, std::sync::atomic::Ordering::Relaxed) { self.register() }
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.0.len() + line.len() > self.size { self.out(&mut held) }
        if line.len() > self.size { drop(self.file.write_all(&self.pack(line))); return }
        if held.0.is_empty() { held.1 = self.flush.map(|f| Instant::now() + f) }
        held.0.extend_from_slice(line);
    }

    fn out(&self, held: &mut (Vec<u8>, Option<Instant>)) {
        if !held.0.is_empty() { drop(self.file.write_all(&self.pack(&held.0))) }
        held.0.clear();
        held.1 = None;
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
                    if held.1.is_some_and(|d| d <= now) { b.out(&mut held) }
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
    let mut gz = GzEncoder::new(Vec::new(), Compression::new(level));
    gz.write_all(data).and_then(|()| gz.finish()).unwrap_or_default()
}

pub fn flush_all() {
    each(|b| b.out(&mut b.held.lock().unwrap_or_else(|e| e.into_inner())));
}

thread_local! { static LINE: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) }; }

impl AccessLog {
    pub fn write(&self, level: &Level, r: &Request, s: &Sent) {
        let skip = self.condition.as_ref().map(|c| c.render(r, s)).is_some_and(|c| c.is_empty() || c == "0");
        if skip { return; }
        let mut line = LINE.take();
        line.clear();
        self.format.line.log_line(r, s, self.format.escape, &mut line);
        line.push(b'\n');
        let buffer = self.buffer.as_ref();
        if let (None, Some(level)) = (buffer, self.gzip) { line = gzip(&line, level) }
        match (&self.target, buffer) {
            (Target::File(_), Some(buffer)) => buffer.write(&line),
            (Target::File(file), None) => drop(file.write_all(&line)),
            (Target::Path(_), _) if !level.alias.as_deref().unwrap_or(&level.root).is_dir() => {}
            (Target::Path(path), _) => {
                let path = twinx_engine::try_files::os_path(&path.render(r, s));
                match &level.log_cache {
                    Some(cache) => cache.write(&path, &line),
                    None => drop(open(&path).and_then(|mut f| f.write_all(&line))),
                }
            }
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

    pub(crate) fn write(&self, path: &Path, data: &[u8]) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|e| now - e.used <= self.inactive);
        let found = entries.iter().position(|e| e.path == path).map(|i| entries.remove(i));
        let new = found.is_none();
        let mut e = found.unwrap_or(Entry { path: path.to_path_buf(), file: None, uses: 0, opened: now, used: now });
        if e.file.is_none() || now - e.opened >= self.valid { (e.file, e.opened) = (open(path).ok(), now); }
        let Some(file) = &mut e.file else { return };
        let _ = file.write_all(data);
        (e.uses, e.used) = (e.uses + 1, now);
        if e.uses < self.min_uses { e.file = None; }
        if new && entries.len() >= self.max { entries.pop(); }
        entries.insert(0, e);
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
        let log = Log { file: File::from(std::os::fd::OwnedFd::from(out.try_clone().unwrap())).into(), syslog: Some(syslog(None, Some("h"))), unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new() };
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
        let syslog = Arc::new(Log { file: std::sync::OnceLock::new(), syslog: Some(Syslog { facility: 23, severity: None, tag: "nginx".into(), hostname: None }), unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new() });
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
            buffer.write(line);
            plain.extend_from_slice(line);
        }
        assert!(!std::fs::read(&path).unwrap().is_empty());
        buffer.out(&mut buffer.held.lock().unwrap());
        buffer.out(&mut buffer.held.lock().unwrap());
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
}
