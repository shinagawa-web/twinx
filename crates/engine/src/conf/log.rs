use super::*;

pub const LOG_DIRECTIVES: &[Spec] = &[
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

const FACILITIES: &[&str] = &["kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv", "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];

pub fn syslog(host: &dyn Host, params: &str, access: bool, analysis: bool, noted: bool) -> Result<(crate::log::Syslog, Open), String> {
    let mut s = crate::log::Syslog { facility: 23, severity: access.then_some(6), tag: "nginx".into(), hostname: host.hostname().map(|h| h.to_lowercase()) };
    let mut server = None;
    for p in params.split_terminator(',') {
        let (name, value) = p.split_once('=').unwrap_or((p, ""));
        match name {
            "server" => {
                if let Some(e) = crate::addr::url_error(value, false, false).or_else(|| crate::addr::unix_error(value, false)) { return Err(format!("{e} in syslog server \"{value}\"")) }
                server = Some(value);
            }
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
    let skipped = noted || analysis && unix_url(server).is_some();
    let addr = if skipped { None } else { socket_addrs(host, &named).ok().and_then(|a| a.into_iter().next()) };
    if addr.is_none() && !skipped { return Err(format!("host not found in syslog server \"{server}\"")) }
    Ok((s, Open::Syslog(addr, server.to_string())))
}

pub fn log_level(args: &[String], at: &str) -> Result<Option<usize>, String> {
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

pub fn log_parameters(args: &[String]) -> Result<LogParameters, String> {
    let (mut buffer, mut flush, mut gzip, mut condition) = (None, None, None, None);
    for a in args.iter().skip(2) {
        match a.split_once('=').unwrap_or((a, "")) {
            ("buffer", v) => buffer = Some(size(v).ok().filter(|s| *s > 0).ok_or_else(|| format!("invalid buffer size \"{v}\""))?),
            ("flush", v) => flush = Some(millis(v).ok().filter(|t| !t.is_zero()).ok_or_else(|| format!("invalid flush time \"{v}\""))?),
            ("gzip", v) => gzip = Some(if v.is_empty() { 1 } else { v.parse().ok().filter(|l| (1..=9).contains(l)).ok_or_else(|| format!("invalid compression level \"{v}\""))? }),
            ("if", v) => condition = Some(v.to_string()),
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    if flush.is_some() && buffer.is_none() && gzip.is_none() { return Err(format!("no buffer is defined for access_log \"{}\"", args[0])); }
    let buffer = buffer.or(gzip.map(|_| 64 * 1024));
    Ok(LogParameters { buffer: buffer.map(|b| (b, flush)), gzip, condition })
}

pub type BufferPlain = (u64, Option<Duration>, Option<u32>);

#[derive(Debug, Default, PartialEq)]
pub struct LogPlain {
    pub syslog: Option<crate::log::Syslog>,
    pub buffer: Option<BufferPlain>,
}

pub type ErrorPlain = (usize, usize);

#[derive(Debug, PartialEq)]
pub enum TargetPlain<T> {
    Log(usize),
    Path(T),
}

impl<T> TargetPlain<T> {
    pub fn log(&self) -> Option<usize> {
        match self { TargetPlain::Log(i) => Some(*i), TargetPlain::Path(_) => None }
    }
}

#[derive(Debug)]
pub struct AccessPlain<T> {
    pub target: TargetPlain<T>,
    pub format: String,
    pub condition: Option<T>,
    pub gzip: Option<u32>,
}

#[derive(Debug, Default)]
pub struct AccessList {
    pub off: bool,
    pub list: Vec<usize>,
}

impl AccessList {
    pub fn written(&self) -> Vec<usize> {
        if self.off { Vec::new() } else { self.list.clone() }
    }
}

pub fn access_off(args: &[String]) -> Result<bool, String> {
    if args[0] != "off" { return Ok(false) }
    args.get(1).map_or(Ok(true), |a| Err(format!("invalid parameter \"{a}\"")))
}

#[derive(Debug, Default)]
pub struct Logs {
    pub list: Vec<LogPlain>,
    pub paths: HashMap<PathBuf, usize>,
    pub main: Vec<(usize, Option<usize>)>,
    pub access: Vec<AccessPlain<Template>>,
}

impl Logs {
    fn buffer(&mut self, name: &str, log: Option<usize>, buffer: Option<(u64, Option<Duration>)>, gzip: Option<u32>) -> Result<(), String> {
        let Some((size, flush)) = buffer else { return Ok(()) };
        let Some(log) = log else { return Err("buffered logs cannot have variables in name".into()) };
        let log = &mut self.list[log];
        if log.syslog.is_some() { return Err("logs to syslog cannot be buffered".into()) }
        if *log.buffer.get_or_insert((size, flush, gzip)) != (size, flush, gzip) { return Err(format!("access_log \"{name}\" already defined with conflicting parameters")); }
        Ok(())
    }
}

pub fn log_escape(e: &str) -> Result<Escape, String> {
    let modes = [("default", Escape::Default), ("json", Escape::Json), ("none", Escape::None)];
    modes.into_iter().find(|m| m.0 == e).map(|m| m.1).ok_or_else(|| format!("unknown log format escaping \"{e}\""))
}

pub use crate::log::LogCachePlain;

pub fn log_cache_params(args: &[String]) -> Result<Option<LogCachePlain>, String> {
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
    Ok(Some((max as u64, secs(inactive), min_uses as u32, secs(valid))))
}

impl Builder<'_> {
    pub fn log_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { logs, errors, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "log_format" => {
                if self.formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                let escape = d.args[1].strip_prefix("escape=").map(|e| log_escape(e).map_err(at)).transpose()?;
                let line = self.template(&d.args[1 + escape.is_some() as usize..].concat()).map_err(at)?;
                self.format_names.entry(d.args[0].to_ascii_lowercase()).or_insert_with(|| d.args[0].clone());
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
        let (syslog, open) = syslog(self.host, params, access, self.analysis, self.names_noted())?;
        if let Open::Syslog(_, server) = &open && let Some(name) = not_looked_up(self.host, server) { self.note(at, unchecked_host(name, "syslog:server")) }
        if let Open::Syslog(_, server) = &open && unix_url(server).is_some() { self.note(at, format!("syslog server \"{server}\" on a unix socket is not implemented by twinx")) }
        Ok(self.add_log(open, Some(syslog), at))
    }

    fn error_log_file(&mut self, p: &str, at: &str) -> Result<usize, String> {
        if p == "stderr" { return Ok(self.add_log(Open::Stderr, None, at)) }
        if p.starts_with("memory:") { return Err(format!("nginx was built without debug support in {at}")); }
        if let Some(params) = p.strip_prefix("syslog:") { return self.syslog_log(params, false, at).map_err(|e| format!("{e} in {at}")); }
        Ok(self.log_file(p, at))
    }

    pub fn error_log(&mut self, args: &[String], at: &str) -> Result<ErrorPlain, String> {
        let level = log_level(args, at)?;
        Ok((self.error_log_file(&args[0], at)?, level.unwrap_or(4)))
    }

    pub fn stream_access_log(&mut self, args: &[String], at: &str) -> Result<Option<usize>, Result<String, String>> {
        let Some(name) = args.get(1) else { return Err(Err("log format is not specified".into())) };
        let Some(format) = self.stream_logs.names.get(&name.to_ascii_lowercase()).cloned().filter(|_| !self.format_later(name)) else {
            let what = format!("unknown log format \"{name}\"");
            if !self.analysis { return Err(Err(what)) }
            self.note_refusal(at, what.clone(), what, self.all_read(&[Context::Stream]));
            return Ok(None);
        };
        if !self.stream_logs.formats.contains_key(&format) { return Ok(None) }
        let LogParameters { buffer, gzip, condition } = log_parameters(args).map_err(Err)?;
        let template = |v: &str| crate::piece::template_with(v, &self.stream_maps).map_err(Ok);
        let condition = condition.map(|c| template(&c)).transpose()?;
        let path = template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.iter().all(|p| matches!(p, crate::piece::Piece::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") {
            TargetPlain::Log(self.syslog_log(params, true, at).map_err(Err)?)
        } else if literal {
            TargetPlain::Log(self.log_file(&args[0], at))
        } else {
            TargetPlain::Path(path)
        };
        self.logs.buffer(&args[0], target.log(), buffer, gzip).map_err(Err)?;
        self.stream_logs.access.push(AccessPlain { target, format, condition, gzip });
        Ok(Some(self.stream_logs.access.len() - 1))
    }

    fn access_log(&mut self, args: &[String], at: &str) -> Result<usize, String> {
        let name = args.get(1).map_or("combined", |n| n.as_str());
        let known = self.format_names.get(&name.to_ascii_lowercase()).cloned().filter(|f| f == "combined" || !self.format_later(name));
        if known.is_none() {
            let what = format!("unknown log format \"{name}\"");
            if !self.analysis { return Err(what) }
            self.note_refusal(at, format!("{what}, read as \"combined\""), what, self.all_read(&[Context::Http]));
        }
        let format = known.unwrap_or_else(|| "combined".to_string());
        let LogParameters { buffer, gzip, condition } = log_parameters(args)?;
        let condition = condition.map(|c| self.template(&c)).transpose()?;
        let path = self.template(&self.path(&args[0]).to_string_lossy())?;
        let literal = path.0.iter().all(|p| matches!(p, Part::Text(_)));
        let target = if let Some(params) = args[0].strip_prefix("syslog:") { TargetPlain::Log(self.syslog_log(params, true, at)?) } else if literal { TargetPlain::Log(self.log_file(&args[0], at)) } else { TargetPlain::Path(path) };
        self.logs.buffer(&args[0], target.log(), buffer, gzip)?;
        self.logs.access.push(AccessPlain { target, format, condition, gzip });
        Ok(self.logs.access.len() - 1)
    }
}

#[derive(Debug, PartialEq)]
pub enum Open {
    Path(PathBuf),
    Stderr,
    Syslog(Option<SocketAddr>, String),
}

#[derive(Debug, PartialEq)]
pub struct Load {
    pub log: usize,
    pub open: Open,
    pub at: String,
    pub analysis: bool,
}

macro_rules! log_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub access_log: K::AccessLog,
    pub access_log_id: Option<usize>,
    pub error_log: K::ErrorLog,
    pub error_log_id: Option<usize>,
    pub log_not_found: bool = true,
    pub log_subrequest: bool,
} } }
