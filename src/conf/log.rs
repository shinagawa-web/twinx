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
    pub error_log: K::ErrorLog,
    pub log_not_found: bool = true,
    pub log_subrequest: bool,
} } }

const FACILITIES: &[&str] = &["kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv", "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];

pub(super) fn syslog(host: &dyn Host, params: &str, access: bool, analysis: bool) -> Result<(Arc<crate::log::Log>, Open), String> {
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
    Ok((Arc::new(crate::log::Log { file: std::sync::OnceLock::new(), syslog: Some(s) }), Open::Syslog(addr, server.to_string())))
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

pub(super) fn log_buffer(slots: &mut HashMap<usize, crate::log::Slot>, name: &str, file: &Option<Arc<crate::log::Log>>, buffer: Option<(usize, Option<Duration>)>, gzip: Option<u32>) -> Result<Option<crate::log::Slot>, String> {
    let file = match (file, buffer) {
        (None, None) => return Ok(None),
        (None, Some(_)) => return Err("buffered logs cannot have variables in name".into()),
        (Some(f), Some(_)) if f.syslog.is_some() => return Err("logs to syslog cannot be buffered".into()),
        (Some(f), None) if f.syslog.is_some() => return Ok(None),
        (Some(f), _) => f,
    };
    let slot = slots.entry(Arc::as_ptr(file) as usize).or_default().clone();
    let Some((size, flush)) = buffer else { return Ok(Some(slot)) };
    let made = slot.get_or_init(|| Arc::new(crate::log::Buffer::new(file.clone(), size, flush, gzip)));
    if (made.size, made.flush, made.gzip) != (size, flush, gzip) { return Err(format!("access_log \"{name}\" already defined with conflicting parameters")); }
    Ok(Some(slot))
}

pub(super) fn log_escape(e: &str) -> Result<Escape, String> {
    let modes = [("default", Escape::Default), ("json", Escape::Json), ("none", Escape::None)];
    modes.into_iter().find(|m| m.0 == e).map(|m| m.1).ok_or_else(|| format!("unknown log format escaping \"{e}\""))
}

pub(super) fn log_cache(args: &[String]) -> Result<Option<Arc<Cache>>, String> {
    Ok(log_cache_params(args)?.map(|(max, inactive, min_uses, valid)| Arc::new(Cache::new(max, inactive, min_uses, valid))))
}

pub(super) fn log_cache_params(args: &[String]) -> Result<Option<(usize, Duration, u32, Duration)>, String> {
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
                self.formats.insert(d.args[0].clone(), Arc::new(Format { line, escape: escape.unwrap_or(Escape::Default) }));
            }
            "access_log" => {
                let logs = logs.get_or_insert_default();
                logs.extend(self.runtime_access_log(&vec![d.args.clone()], &d.at).map_err(at)?);
                self.access_logs.insert(std::ptr::from_ref(d) as usize, logs.clone());
            }
            "log_not_found" => level.log_not_found = flag(d).map_err(at)?,
            "error_log" => {
                let errors = errors.get_or_insert_default();
                errors.extend(self.runtime_error_log(&vec![d.args.clone()], &d.at)?);
                self.error_logs.insert(std::ptr::from_ref(d) as usize, errors.clone());
            }
            "log_subrequest" => level.log_subrequest = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl Builder<'_> {
    fn load(&mut self, open: Open, log: &Arc<crate::log::Log>, at: &str) {
        let phase = if matches!(open, Open::Syslog(..)) { super::journal::Phase::Directive } else { super::journal::Phase::CycleEnd };
        self.journal.push(super::journal::Event::Load(phase, super::journal::Load::Log(Load { log: log.clone(), open, at: at.to_string(), analysis: self.analysis })));
    }

    pub(super) fn open(&mut self, p: &str, at: &str) -> Arc<crate::log::Log> {
        let path = self.path(p);
        if let Some(f) = self.logs.get(&path) { return f.clone(); }
        let file = Arc::new(crate::log::Log { file: std::sync::OnceLock::new(), syslog: None });
        self.load(Open::Path(path.clone()), &file, at);
        self.logs.insert(path, file.clone());
        file
    }

    fn syslog_log(&mut self, params: &str, access: bool, at: &str) -> Result<Arc<crate::log::Log>, String> {
        let (file, open) = syslog(self.host, params, access, self.analysis)?;
        self.load(open, &file, at);
        Ok(file)
    }

    fn error_log_file(&mut self, args: &[String], at: &str) -> Result<Arc<crate::log::Log>, String> {
        let p = &args[0];
        if p == "stderr" {
            let file = Arc::new(crate::log::Log { file: std::sync::OnceLock::new(), syslog: None });
            self.load(Open::Stderr, &file, at);
            return Ok(file);
        }
        if p.starts_with("memory:") { return Err(format!("nginx was built without debug support in {at}")); }
        if let Some(params) = p.strip_prefix("syslog:") { return self.syslog_log(params, false, at).map_err(|e| format!("{e} in {at}")); }
        Ok(self.open(p, at))
    }

    fn error_log(&mut self, args: &[String], at: &str) -> Result<(Arc<crate::log::Log>, usize), String> {
        let level = log_level(args, at)?;
        let file = self.error_log_file(args, at)?;
        Ok((file, level.unwrap_or(4)))
    }

    pub(super) fn runtime_error_log(&mut self, plain: &<kind::Plain as kind::Kind>::ErrorLog, at: &str) -> Result<<kind::Runtime as kind::Kind>::ErrorLog, String> {
        let mut logs = Vec::new();
        for args in plain { logs.push(self.error_log(args, at)?); }
        Ok(logs)
    }

    pub(super) fn stream_access_log(&mut self, args: &[String], at: &str) -> Result<Option<Arc<crate::stream_proxy::AccessLog>>, Result<String, String>> {
        if args[0] == "off" { return Ok(None) }
        let Some(name) = args.get(1) else { return Err(Err("invalid number of arguments in \"access_log\" directive".into())) };
        let format = match self.stream_formats.get(name) {
            Some(format) => format.clone(),
            None if self.analysis => return Ok(None),
            None => return Err(Err(format!("unknown log format \"{name}\""))),
        };
        let LogParameters { buffer, gzip, condition } = log_parameters(args).map_err(Err)?;
        let template = |v: &str| crate::stream_proxy::template_with(v, &self.stream_maps).map_err(Ok);
        let condition = condition.map(|c| template(&c)).transpose()?;
        let path = template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.iter().all(|p| matches!(p, crate::stream_proxy::Piece::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") {
            crate::stream_proxy::Target::File(self.syslog_log(params, true, at).map_err(Err)?)
        } else if literal {
            crate::stream_proxy::Target::File(self.open(&args[0], at))
        } else {
            crate::stream_proxy::Target::Path(path)
        };
        let buffer = log_buffer(&mut self.buffers, &args[0], &target_file(&target), buffer, gzip).map_err(Err)?;
        Ok(Some(Arc::new(crate::stream_proxy::AccessLog { target, format, condition, gzip, buffer })))
    }

    pub(super) fn runtime_access_log(&mut self, plain: &<kind::Plain as kind::Kind>::AccessLog, at: &str) -> Result<<kind::Runtime as kind::Kind>::AccessLog, String> {
        let mut logs = Vec::new();
        for args in plain { logs.extend(self.access_log(args, at)?); }
        Ok(logs)
    }

    pub(super) fn access_log(&mut self, args: &[String], at: &str) -> Result<Option<Arc<AccessLog>>, String> {
        if args[0] == "off" { return Ok(None); }
        let name = args.get(1).map_or("combined", |n| n.as_str());
        let format = match self.formats.get(name) {
            Some(format) => format.clone(),
            None if self.analysis => {
                self.note(at, format!("unknown log format \"{name}\", read as \"combined\""));
                self.formats["combined"].clone()
            }
            None => return Err(format!("unknown log format \"{name}\"")),
        };
        let LogParameters { buffer, gzip, condition } = log_parameters(args)?;
        let condition = condition.map(|c| self.template(&c)).transpose()?;
        let path = self.template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.0.iter().all(|p| matches!(p, Part::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") { Target::File(self.syslog_log(params, true, at)?) } else if literal { Target::File(self.open(&args[0], at)) } else { Target::Path(path) };
        let file = match &target { Target::File(f) => Some(f.clone()), Target::Path(_) => None };
        let buffer = log_buffer(&mut self.buffers, &args[0], &file, buffer, gzip)?;
        Ok(Some(Arc::new(AccessLog { target, format, condition, gzip, buffer })))
    }
}

pub(super) enum Open {
    Path(PathBuf),
    Stderr,
    Syslog(Option<SocketAddr>, String),
}

pub(super) struct Load {
    pub(super) log: Arc<crate::log::Log>,
    pub(super) open: Open,
    pub(super) at: String,
    pub(super) analysis: bool,
}

impl Load {
    pub(super) fn run(self) -> Result<(), String> {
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
        let _ = self.log.file.set(file.map_err(|e| format!("{e} in {}", self.at))?);
        Ok(())
    }
}
