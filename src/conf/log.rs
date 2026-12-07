//! The log module: the free functions that read error_log, access_log and their parameters.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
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

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! log_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub access_log: Vec<Arc<AccessLog>>,
    pub error_log: Vec<(Arc<crate::log::Log>, usize)>,
    pub log_not_found: bool = true,
    /// log_subrequest: a subrequest answered at this level is also written to its access logs.
    pub log_subrequest: bool,
} } }

const FACILITIES: &[&str] = &["kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv", "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];

/// A syslog target: severity= counts only for access logs, an error log line goes with its own level.
pub(super) fn syslog(params: &str, access: bool) -> Result<Arc<crate::log::Log>, String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is writable and its length is given.
    let host = (unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0).then(|| String::from_utf8_lossy(buf.split(|&b| b == 0).next().unwrap_or_default()).to_lowercase());
    let mut s = crate::log::Syslog { facility: 23, severity: access.then_some(6), tag: "nginx".into(), hostname: host };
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
    // Read for checking and explaining, nothing is resolved and the log goes nowhere.
    let file = if crate::config::analyzing() { File::open("/dev/null").map_err(|e| e.to_string())? } else { connect(&named).ok_or_else(|| format!("host not found in \"{server}\""))? };
    Ok(Arc::new(crate::log::Log { file, syslog: Some(s) }))
}

fn connect(server: &str) -> Option<File> {
    use std::net::ToSocketAddrs;
    let addr = server.to_socket_addrs().ok()?.next()?;
    let socket = std::net::UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.connect(addr).ok()?;
    Some(File::from(std::os::fd::OwnedFd::from(socket)))
}

/// The level an error_log directive names, if any. A debug_* word, which only a build with
/// debug support writes for, reads as debug.
pub(super) fn log_level(d: &Directive) -> Result<Option<usize>, String> {
    const DEBUG: &[&str] = &["debug_core", "debug_alloc", "debug_mutex", "debug_event", "debug_http", "debug_mail", "debug_stream"];
    let (mut level, mut debug) = (None, false);
    for a in &d.args[1..] {
        if let Some(l) = LEVELS.iter().position(|v| v == a) {
            if level.is_some() || debug { return Err(format!("duplicate log level \"{a}\" in {}", d.at)); }
            level = Some(l);
        } else if DEBUG.contains(&a.as_str()) && level.is_none() {
            debug = true;
        } else {
            return Err(format!("invalid log level \"{a}\" in {}", d.at));
        }
    }
    Ok(level.or(debug.then_some(0)))
}

/// The `buffer=`, `flush=`, `gzip` and `if=` parameters of an access_log. As nginx does, `gzip`
/// without `buffer=` buffers 64k.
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

/// The buffer of an access log to a file; lines to a syslog server or to a path with variables
/// are written as they come.
pub(super) fn log_buffer(file: &Option<Arc<crate::log::Log>>, buffer: Option<(usize, Option<Duration>)>) -> Option<Arc<crate::log::Buffer>> {
    let file = file.as_ref().filter(|f| f.syslog.is_none())?;
    buffer.map(|(size, flush)| Arc::new(crate::log::Buffer::new(file.clone(), size, flush)))
}

pub(super) fn log_escape(e: &str) -> Result<Escape, String> {
    let modes = [("default", Escape::Default), ("json", Escape::Json), ("none", Escape::None)];
    modes.into_iter().find(|m| m.0 == e).map(|m| m.1).ok_or_else(|| format!("unknown log format escaping \"{e}\""))
}

pub(super) fn log_cache(args: &[String]) -> Result<Option<Arc<Cache>>, String> {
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
    Ok(Some(Arc::new(Cache::new(max as usize, secs(inactive), min_uses as u32, secs(valid)))))
}

impl Builder<'_> {
    pub(super) fn log_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { logs, errors, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "log_format" => {
                if self.formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                let escape = d.args[1].strip_prefix("escape=").map(|e| log_escape(e).map_err(at)).transpose()?;
                let line = Template::parse(&d.args[1 + escape.is_some() as usize..].concat()).map_err(at)?;
                self.formats.insert(d.args[0].clone(), Arc::new(Format { line, escape: escape.unwrap_or(Escape::Default) }));
            }
            "access_log" => logs.get_or_insert_default().extend(self.access_log(&d.args, &d.at).map_err(at)?),
            "log_not_found" => level.log_not_found = flag(d).map_err(at)?,
            "error_log" => errors.get_or_insert_default().push(self.error_log(d)?),
            "log_subrequest" => level.log_subrequest = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
