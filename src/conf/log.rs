use super::*;

pub(super) const LOG_DIRECTIVES: &[Spec] = &[
    ("error_log", MAIN | HSL, 1, usize::MAX, false),
    ("log_not_found", HSL, 1, 1, false),
    ("log_format", STREAM, 2, usize::MAX, false),
    ("access_log", SSM, 1, usize::MAX, false),
    ("error_log", SSM, 1, usize::MAX, false),
    ("error_log", MSM, 1, usize::MAX, false),
    ("log_format", HTTP, 2, usize::MAX, false),
    ("access_log", HSL | LIF | LMT, 1, usize::MAX, false),
    ("log_subrequest", HSL, 1, 1, false),
];

macro_rules! log_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub access_log: K::AccessLog,
    pub access_log_id: Option<usize>,
    pub error_log: K::ErrorLog,
    pub error_log_id: Option<usize>,
    pub log_not_found: bool = true,
    pub log_subrequest: bool,
} } }

const FACILITIES: &[&str] = &["kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv", "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];

pub(super) fn syslog(host: &dyn Host, params: &str, access: bool, analysis: bool) -> Result<(crate::log::Syslog, Open), String> {
    let mut s = crate::log::Syslog { facility: 23, severity: access.then_some(6), tag: "nginx".into(), hostname: host.hostname().map(|h| h.to_lowercase()) };
    let mut server = None;
    for p in params.split_terminator(',') {
        let (name, value) = p.split_once('=').unwrap_or((p, ""));
        match name {
            "server" => server = Some(value),
            "facility" => s.facility = FACILITIES.iter().position(|f| *f == value).ok_or_else(|| format!("unknown syslog facility \"{value}\""))?,
            "severity" => s.severity = Some(LEVELS.iter().position(|l| *l == value).map(|i| 7 - i).ok_or_else(|| format!("unknown syslog severity \"{value}\""))?).filter(|_| access).or(s.severity),
            "tag" if value.len() > 32 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => return Err(format!("syslog \"tag\" {}", if value.len() > 32 { "length exceeds 32" } else { "only allows alphanumeric characters and underscore" })),
            "tag" => s.tag = value.to_string(),
            "nohostname" => s.hostname = None,
            _ => return Err(format!("unknown syslog parameter \"{p}\"")),
        }
    }
    let server = server.ok_or("no syslog server specified")?;
    let named = if server.rsplit_once(':').is_some_and(|(h, _)| !h.contains(':') || h.ends_with(']')) { server.to_string() } else { format!("{server}:514") };
    let addr = if analysis { None } else { socket_addrs(host, &named).ok().and_then(|a| a.into_iter().next()) };
    if addr.is_none() && !analysis { return Err(format!("host not found in syslog server \"{server}\"")) }
    Ok((s, Open::Syslog(addr, server.to_string())))
}

fn connect(addr: SocketAddr) -> Option<File> {
    let socket = std::net::UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.connect(addr).ok()?;
    Some(File::from(std::os::fd::OwnedFd::from(socket)))
}

pub(super) fn log_level(args: &[String], at: &str) -> Result<Option<usize>, String> {
    const DEBUG: &[&str] = &["debug_core", "debug_alloc", "debug_mutex", "debug_event", "debug_http", "debug_mail", "debug_stream"];
    let (mut level, mut debug) = (None, false);
    for a in &args[1..] {
        if let Some(l) = LEVELS.iter().position(|v| v == a) {
            if level.is_some() || debug { return Err(format!("duplicate log level \"{a}\" in {at}")); }
            level = Some(l);
        } else if DEBUG.contains(&a.as_str()) && level.is_none() {
            debug = true;
        } else {
            return Err(format!("invalid log level \"{a}\" in {at}"));
        }
    }
    Ok(level.or(debug.then_some(0)))
}

pub(super) fn log_parameters(args: &[String]) -> Result<LogParameters, String> {
    let (mut buffer, mut flush, mut gzip, mut condition) = (None, None, None, None);
    for a in args.iter().skip(2) {
        match a.split_once('=').unwrap_or((a, "")) {
            ("buffer", v) => buffer = Some(size(v).map_err(|_| format!("invalid buffer size \"{v}\""))?).filter(|s| *s > 0),
            ("flush", v) => flush = Some(millis(v).map_err(|_| format!("invalid flush time \"{v}\""))?),
            ("gzip", v) => gzip = Some(if v.is_empty() { 1 } else { v.parse().ok().filter(|l| (1..=9).contains(l)).ok_or_else(|| format!("invalid compression level \"{v}\""))? }),
            ("if", v) => condition = Some(v.to_string()),
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    if flush.is_some() && buffer.is_none() && gzip.is_none() { return Err(format!("no buffer is defined for access_log \"{}\"", args[0])); }
    let buffer = buffer.or(gzip.map(|_| 64 * 1024));
    Ok(LogParameters { buffer: buffer.map(|b| (b as usize, flush)), gzip, condition })
}

pub(super) type BufferPlain = (usize, Option<Duration>, Option<u32>);

#[derive(Debug, Default, PartialEq)]
pub(super) struct LogPlain {
    pub(super) syslog: Option<crate::log::Syslog>,
    pub(super) buffer: Option<BufferPlain>,
}

pub(super) type ErrorPlain = (usize, usize);

#[derive(Debug, PartialEq)]
pub(super) enum TargetPlain<T> {
    Log(usize),
    Path(T),
}

impl<T> TargetPlain<T> {
    fn log(&self) -> Option<usize> {
        match self { TargetPlain::Log(i) => Some(*i), TargetPlain::Path(_) => None }
    }
}

#[derive(Debug)]
pub(super) struct AccessPlain<T> {
    pub(super) target: TargetPlain<T>,
    pub(super) format: String,
    pub(super) condition: Option<T>,
    pub(super) gzip: Option<u32>,
}

#[derive(Debug, Default)]
pub(super) struct AccessList {
    pub(super) off: bool,
    pub(super) list: Vec<usize>,
}

impl AccessList {
    pub(super) fn written(&self) -> Vec<usize> {
        if self.off { Vec::new() } else { self.list.clone() }
    }
}

pub(super) fn access_off(args: &[String]) -> Result<bool, String> {
    if args[0] != "off" { return Ok(false) }
    args.get(1).map_or(Ok(true), |a| Err(format!("invalid parameter \"{a}\"")))
}

#[derive(Debug, Default)]
pub(super) struct Logs {
    pub(super) list: Vec<LogPlain>,
    pub(super) paths: HashMap<PathBuf, usize>,
    pub(super) main: Vec<(usize, Option<usize>)>,
    pub(super) access: Vec<AccessPlain<Template>>,
}

impl Logs {
    fn buffer(&mut self, name: &str, log: Option<usize>, buffer: Option<(usize, Option<Duration>)>, gzip: Option<u32>) -> Result<(), String> {
        let Some((size, flush)) = buffer else { return Ok(()) };
        let Some(log) = log else { return Err("buffered logs cannot have variables in name".into()) };
        let log = &mut self.list[log];
        if log.syslog.is_some() { return Err("logs to syslog cannot be buffered".into()) }
        if *log.buffer.get_or_insert((size, flush, gzip)) != (size, flush, gzip) { return Err(format!("access_log \"{name}\" already defined with conflicting parameters")); }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct BuiltLogs {
    pub(super) files: Vec<Arc<crate::log::Log>>,
    buffers: Vec<Option<Arc<crate::log::Buffer>>>,
}

pub(super) fn build_logs(list: Vec<LogPlain>) -> BuiltLogs {
    let mut built = BuiltLogs::default();
    for LogPlain { syslog, buffer } in list {
        let file = Arc::new(crate::log::Log { file: std::sync::OnceLock::new(), syslog });
        built.buffers.push(buffer.map(|(size, flush, gzip)| Arc::new(crate::log::Buffer::new(file.clone(), size, flush, gzip))));
        built.files.push(file);
    }
    built
}

impl BuiltLogs {
    pub(super) fn errors(&self, plain: &[ErrorPlain]) -> Vec<(Arc<crate::log::Log>, usize)> {
        plain.iter().map(|&(log, level)| (Arc::clone(&self.files[log]), level)).collect()
    }

    pub(super) fn buffer<T>(&self, target: &TargetPlain<T>) -> Option<Arc<crate::log::Buffer>> {
        target.log().and_then(|i| self.buffers[i].clone())
    }

    pub(super) fn access(&self, plain: Vec<AccessPlain<Template>>, formats: HashMap<String, Format>) -> Vec<Arc<AccessLog>> {
        let formats: HashMap<String, Arc<Format>> = formats.into_iter().map(|(name, format)| (name, Arc::new(format))).collect();
        plain.into_iter().map(|AccessPlain { target, format, condition, gzip }| {
            let buffer = self.buffer(&target);
            let target = match target { TargetPlain::Log(i) => Target::File(Arc::clone(&self.files[i])), TargetPlain::Path(path) => Target::Path(path) };
            Arc::new(AccessLog { target, format: Arc::clone(&formats[&format]), condition, gzip, buffer })
        }).collect()
    }

    pub(super) fn install_main(&self, config: &mut Config, paths: HashMap<PathBuf, usize>, main: &[(usize, Option<usize>)]) {
        config.logs = paths.into_iter().map(|(path, log)| (path, Arc::clone(&self.files[log]))).collect();
        for &(log, level) in main {
            let file = &self.files[log];
            config.emerg_logs.push(file.clone());
            if level.is_none_or(|l| l <= 6) { config.alert_logs.push(file.clone()) }
            if level.is_none_or(|l| l <= 5) { config.crit_logs.push(file.clone()) }
            if level.is_some_and(|l| l <= 3) { config.warn_logs.push(file.clone()) }
            if level.is_none_or(|l| l <= 2) { config.notice_logs.push(file.clone()) }
        }
    }
}

pub(super) fn log_escape(e: &str) -> Result<Escape, String> {
    let modes = [("default", Escape::Default), ("json", Escape::Json), ("none", Escape::None)];
    modes.into_iter().find(|m| m.0 == e).map(|m| m.1).ok_or_else(|| format!("unknown log format escaping \"{e}\""))
}

pub(super) type LogCachePlain = (usize, Duration, u32, Duration);

pub(super) fn log_cache_of((max, inactive, min_uses, valid): LogCachePlain) -> Arc<Cache> {
    Arc::new(Cache::new(max, inactive, min_uses, valid))
}

pub(super) fn log_cache_params(args: &[String]) -> Result<Option<LogCachePlain>, String> {
    if args[0] == "off" { return Ok(None); }
    let mut values = [("max", 0), ("inactive", 10), ("min_uses", 1), ("valid", 60)];
    for a in args {
        let invalid = format!("invalid \"open_log_file_cache\" parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or(invalid.clone())?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or(invalid.clone())?;
        slot.1 = if ["max", "min_uses"].contains(&name) { value.parse().ok() } else { crate::expires::parse_time(value) }.filter(|v| *v >= 0).ok_or(invalid)?;
    }
    let [max, inactive, min_uses, valid] = values.map(|v| v.1);
    if max == 0 { return Err("\"open_log_file_cache\" must have \"max\" parameter".into()); }
    let secs = |s: i64| Duration::from_secs(s as u64);
    Ok(Some((max as usize, secs(inactive), min_uses as u32, secs(valid))))
}

impl Builder<'_> {
    pub(super) fn log_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { logs, errors, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "log_format" => {
                if self.formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                let escape = d.args[1].strip_prefix("escape=").map(|e| log_escape(e).map_err(at)).transpose()?;
                let line = self.template(&d.args[1 + escape.is_some() as usize..].concat()).map_err(at)?;
                self.formats.insert(d.args[0].clone(), Format { line, escape: escape.unwrap_or(Escape::Default) });
            }
            "access_log" => {
                let logs = logs.get_or_insert_default();
                if access_off(&d.args).map_err(at)? { logs.off = true } else { logs.list.push(self.access_log(&d.args, &d.at).map_err(at)?) }
                self.access_logs.insert(std::ptr::from_ref(d) as usize, logs.written());
                level.access_log_id = Some(std::ptr::from_ref(d) as usize);
            }
            "log_not_found" => level.log_not_found = flag(d).map_err(at)?,
            "error_log" => {
                let errors = errors.get_or_insert_default();
                errors.push(self.error_log(&d.args, &d.at)?);
                self.error_logs.insert(std::ptr::from_ref(d) as usize, errors.clone());
                level.error_log_id = Some(std::ptr::from_ref(d) as usize);
            }
            "log_subrequest" => level.log_subrequest = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl Builder<'_> {
    fn add_log(&mut self, open: Open, syslog: Option<crate::log::Syslog>, at: &str) -> usize {
        let phase = if matches!(open, Open::Syslog(..)) { super::journal::Phase::Directive } else { super::journal::Phase::CycleEnd };
        let log = self.logs.list.len();
        self.logs.list.push(LogPlain { syslog, buffer: None });
        self.journal.push(super::journal::Event::Load(phase, super::journal::Load::Log(Load { log, open, at: at.to_string(), analysis: self.analysis })));
        log
    }

    fn log_file(&mut self, p: &str, at: &str) -> usize {
        let path = self.path(p);
        if let Some(&log) = self.logs.paths.get(&path) { return log }
        let log = self.add_log(Open::Path(path.clone()), None, at);
        self.logs.paths.insert(path, log);
        log
    }

    fn syslog_log(&mut self, params: &str, access: bool, at: &str) -> Result<usize, String> {
        let (syslog, open) = syslog(self.host, params, access, self.analysis)?;
        Ok(self.add_log(open, Some(syslog), at))
    }

    fn error_log_file(&mut self, p: &str, at: &str) -> Result<usize, String> {
        if p == "stderr" { return Ok(self.add_log(Open::Stderr, None, at)) }
        if p.starts_with("memory:") { return Err(format!("nginx was built without debug support in {at}")); }
        if let Some(params) = p.strip_prefix("syslog:") { return self.syslog_log(params, false, at).map_err(|e| format!("{e} in {at}")); }
        Ok(self.log_file(p, at))
    }

    pub(super) fn error_log(&mut self, args: &[String], at: &str) -> Result<ErrorPlain, String> {
        let level = log_level(args, at)?;
        Ok((self.error_log_file(&args[0], at)?, level.unwrap_or(4)))
    }

    pub(super) fn stream_access_log(&mut self, args: &[String], at: &str) -> Result<Option<usize>, Result<String, String>> {
        let Some(name) = args.get(1) else { return Err(Err("invalid number of arguments in \"access_log\" directive".into())) };
        if !self.stream_logs.formats.contains_key(name) {
            if self.analysis { return Ok(None) }
            return Err(Err(format!("unknown log format \"{name}\"")));
        }
        let LogParameters { buffer, gzip, condition } = log_parameters(args).map_err(Err)?;
        let template = |v: &str| crate::stream_proxy::template_with(v, &self.stream_maps).map_err(Ok);
        let condition = condition.map(|c| template(&c)).transpose()?;
        let path = template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.iter().all(|p| matches!(p, crate::stream_proxy::Piece::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") {
            TargetPlain::Log(self.syslog_log(params, true, at).map_err(Err)?)
        } else if literal {
            TargetPlain::Log(self.log_file(&args[0], at))
        } else {
            TargetPlain::Path(path)
        };
        self.logs.buffer(&args[0], target.log(), buffer, gzip).map_err(Err)?;
        self.stream_logs.access.push(AccessPlain { target, format: name.clone(), condition, gzip });
        Ok(Some(self.stream_logs.access.len() - 1))
    }

    fn access_log(&mut self, args: &[String], at: &str) -> Result<usize, String> {
        let mut name = args.get(1).map_or("combined", |n| n.as_str());
        if !self.formats.contains_key(name) {
            if !self.analysis { return Err(format!("unknown log format \"{name}\"")) }
            self.note(at, format!("unknown log format \"{name}\", read as \"combined\""));
            name = "combined";
        }
        let LogParameters { buffer, gzip, condition } = log_parameters(args)?;
        let condition = condition.map(|c| self.template(&c)).transpose()?;
        let path = self.template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.0.iter().all(|p| matches!(p, Part::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") { TargetPlain::Log(self.syslog_log(params, true, at)?) } else if literal { TargetPlain::Log(self.log_file(&args[0], at)) } else { TargetPlain::Path(path) };
        self.logs.buffer(&args[0], target.log(), buffer, gzip)?;
        self.logs.access.push(AccessPlain { target, format: name.to_string(), condition, gzip });
        Ok(self.logs.access.len() - 1)
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Open {
    Path(PathBuf),
    Stderr,
    Syslog(Option<SocketAddr>, String),
}

#[derive(Debug, PartialEq)]
pub(super) struct Load {
    pub(super) log: usize,
    pub(super) open: Open,
    pub(super) at: String,
    pub(super) analysis: bool,
}

impl Load {
    pub(super) fn run(self, logs: &[Arc<crate::log::Log>]) -> Result<(), String> {
        let analyzing = self.analysis;
        let file = match self.open {
            Open::Stderr => {
                use std::os::fd::AsFd;
                std::io::stderr().as_fd().try_clone_to_owned().map(File::from).map_err(|e| format!("dup() failed ({e})"))
            }
            Open::Path(path) => {
                let target = if analyzing { Path::new("/dev/null") } else { path.as_path() };
                OpenOptions::new().create(true).append(true).open(target).map_err(|e| format!("open() \"{}\" failed ({e})", path.display()))
            }
            Open::Syslog(_, _) if analyzing => File::open("/dev/null").map_err(|e| e.to_string()),
            Open::Syslog(addr, server) => addr.and_then(connect).ok_or_else(|| format!("host not found in \"{server}\"")),
        };
        let file = file.map_err(|e| format!("{e} in {}", self.at))?;
        if let Some(log) = logs.get(self.log) { let _ = log.file.set(file); }
        Ok(())
    }
}
