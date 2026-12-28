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

pub fn syslog(host: &dyn Host, params: &str, access: bool, noted: bool) -> Result<(crate::log::Syslog, Open), String> {
    let mut s = crate::log::Syslog { facility: 23, severity: access.then_some(6), tag: "nginx".into(), hostname: host.hostname().map(|h| h.to_lowercase()) };
    let mut server = None;
    let mut given = Vec::new();
    for p in params.split(',') {
        let Some((name, value)) = p.split_once('=').filter(|(n, _)| ["server", "facility", "severity", "tag"].contains(n)) else {
            if p != "nohostname" { return Err(format!("unknown syslog parameter \"{p}\"")) }
            s.hostname = None;
            continue
        };
        if given.contains(&name) { return Err(format!("duplicate syslog \"{name}\"")) }
        given.push(name);
        match name {
            "server" => {
                if let Some(e) = crate::addr::url_error(value, false, false).or_else(|| crate::addr::unix_error(value, false)) { return Err(format!("{e} in syslog server \"{value}\"")) }
                server = Some(value);
            }
            "facility" => s.facility = FACILITIES.iter().position(|f| *f == value).ok_or_else(|| format!("unknown syslog facility \"{value}\""))?,
            "severity" => s.severity = Some(LEVELS.iter().position(|l| *l == value).map(|i| 7 - i).ok_or_else(|| format!("unknown syslog severity \"{value}\""))?).filter(|_| access).or(s.severity),
            _ if value.len() > 32 => return Err("syslog tag length exceeds 32".into()),
            _ if !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => return Err("syslog \"tag\" only allows alphanumeric characters and underscore".into()),
            _ => s.tag = value.to_string(),
        }
    }
    let server = server.ok_or("no syslog server specified")?;
    let named = if server.rsplit_once(':').is_some_and(|(h, _)| !h.contains(':') || h.ends_with(']')) { server.to_string() } else { format!("{server}:514") };
    let noted = noted && !listen_name(server).is_some_and(|name| crate::addr::not_found(host, name));
    let skipped = noted || unix_url(server).is_some();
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
            ("gzip", _) if a == "gzip" => gzip = Some(1),
            ("gzip", v) => gzip = Some(crate::units::num(v).ok().filter(|l| (1..=9).contains(l)).map(|l| l as u32).ok_or_else(|| format!("invalid compression level \"{v}\""))?),
            ("if", v) if a.starts_with("if=") => condition = Some(v.to_string()),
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

pub fn log_format_args(args: &[String]) -> Result<(Escape, &[String]), String> {
    let escape = args[1].strip_prefix("escape=").map(log_escape).transpose()?;
    let texts = &args[1 + escape.is_some() as usize..];
    for text in texts { log_format_syntax(text)? }
    Ok((escape.unwrap_or(Escape::Default), texts))
}

fn log_format_syntax(text: &str) -> Result<(), String> {
    let mut rest = text;
    while let Some(i) = rest.find('$') {
        let from = &rest[i..];
        let braced = from.starts_with("${");
        let body = &from[1 + braced as usize..];
        let invalid = || format!("invalid parameter \"{from}\"");
        if body.is_empty() { return Err(invalid()) }
        let len = body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(body.len());
        if braced && !body[len..].starts_with('}') { return Err(format!("the closing bracket in \"{}\" variable is missing", &body[..len])) }
        if len == 0 { return Err(invalid()) }
        rest = &body[len + braced as usize..];
    }
    Ok(())
}

pub use crate::log::LogCachePlain;

pub fn log_cache_params(args: &[String]) -> Result<Option<LogCachePlain>, String> {
    if args[0] == "off" { return Ok(None); }
    let mut values = [("max", 0), ("inactive", 10), ("min_uses", 1), ("valid", 60)];
    for a in args {
        let invalid = format!("invalid \"open_log_file_cache\" parameter \"{a}\"");
        let (name, value) = a.split_once('=').ok_or(invalid.clone())?;
        let slot = values.iter_mut().find(|v| v.0 == name).ok_or(invalid.clone())?;
        slot.1 = if ["max", "min_uses"].contains(&name) { crate::units::num(value).ok().map(|n| n as i64) } else { crate::expires::parse_time(value) }.filter(|v| *v >= 0).ok_or(invalid)?;
    }
    let [max, inactive, min_uses, valid] = values.map(|v| v.1);
    if max == 0 { return Err("\"open_log_file_cache\" must have \"max\" parameter".into()); }
    let secs = |s: i64| Duration::from_secs(s as u64);
    Ok(Some((max as u64, secs(inactive), min_uses as u32, secs(valid))))
}

impl Builder<'_> {
    pub fn log_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { logs, errors, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        match d.name.as_str() {
            "log_format" => {
                if self.formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                let (escape, texts) = log_format_args(&d.args).map_err(at)?;
                let parts = texts.iter().map(|t| Ok(self.template(t)?.0)).collect::<Result<Vec<_>, String>>().map_err(at)?;
                let line = Template::new(parts.concat());
                self.format_names.entry(d.args[0].to_ascii_lowercase()).or_insert_with(|| d.args[0].clone());
                self.formats.insert(d.args[0].clone(), Format { line, escape });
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

    pub fn default_access_log(&mut self, servers: &[ReadServer]) {
        if !servers.iter().any(|s| s.level.access_log_id == Some(DEFAULT_ACCESS_LOG_ID)) { return }
        let log = self.log_file(self.host.default_access_log(), "");
        self.logs.access.push(AccessPlain { target: TargetPlain::Log(log), format: "combined".to_string(), condition: None, gzip: None });
        self.access_logs.insert(DEFAULT_ACCESS_LOG_ID, vec![self.logs.access.len() - 1]);
    }

    fn syslog_log(&mut self, params: &str, access: bool, at: &str) -> Result<usize, String> {
        let (syslog, open) = syslog(self.host, params, access, self.names_noted())?;
        if let Open::Syslog(_, server) = &open && let Some(name) = not_looked_up(self.host, server) { self.note(at, unchecked_host(name, "syslog:server")) }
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

#[derive(Clone, Copy, PartialEq)]
enum Made {
    Pid,
    File,
    Directory,
}

struct Opened {
    path: PathBuf,
    default: bool,
    made: Made,
}

pub struct Opens(Vec<Opened>);

pub const DEFAULT_ACCESS_LOG_ID: usize = 0;

const DEFAULT_ERROR_LOG: &str = "/var/log/nginx/error.log";
pub const DEFAULT_ACCESS_LOG: &str = "/var/log/nginx/access.log";

fn default_pid() -> &'static str {
    if crate::nginx_version::since("1.27") { "/run/nginx.pid" } else { "/var/run/nginx.pid" }
}

impl Opens {
    pub fn written(main: &[Directive], prefix: &Path, host: &dyn Host, defaults: bool) -> Opens {
        fn has_access_log(block: &[Directive]) -> bool {
            block.iter().any(|d| d.name == "access_log")
        }
        fn logs<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, bool)>) {
            for d in block {
                let name = d.args.first().map_or("", String::as_str);
                let file = !name.is_empty() && !name.starts_with("syslog:") && match d.name.as_str() {
                    "error_log" => name != "stderr",
                    "access_log" => name != "off" && !name.contains('$'),
                    _ => false,
                };
                if file { out.push((name, false)) }
                let inside = d.block.as_deref().unwrap_or_default();
                if !crate::check::DATA_BLOCKS.contains(&d.name.as_str()) { logs(inside, out) }
                if d.name == "http" && !has_access_log(inside) && inside.iter().any(|s| s.name == "server" && !has_access_log(s.block.as_deref().unwrap_or_default())) {
                    out.push((DEFAULT_ACCESS_LOG, true));
                }
            }
        }
        let pid = main.iter().filter(|d| d.name == "pid").filter_map(|d| d.args.first()).find(|name| !name.is_empty());
        let mut names = vec![pid.map_or((default_pid(), true), |name| (name.as_str(), false))];
        logs(main, &mut names);
        if !main.iter().any(|d| d.name == "error_log" && d.args.first().is_some_and(|name| !name.starts_with("syslog:"))) {
            names.push((DEFAULT_ERROR_LOG, true));
        }
        let file = |(name, default): (&str, bool)| Opened { path: prefix.join(name), default, made: Made::File };
        let mut files = names.into_iter().map(file);
        let pid = files.next().map(|pid| Opened { made: Made::Pid, ..pid });
        let directories = super::cache::directories(host, prefix, main).into_iter().map(|(path, default)| Opened { path, default, made: Made::Directory });
        Opens(pid.into_iter().chain(directories).chain(files).filter(|o| defaults || !o.default).collect())
    }

    pub fn check(&self, host: &dyn Host) -> Result<(), String> {
        let refused = |o: &Opened, path: &Path| if o.default { host.cannot_open_default(path) } else { host.cannot_open(path) };
        let mut created: Vec<&Path> = Vec::new();
        let pid: Vec<&Path> = self.0.iter().filter(|o| o.made == Made::Pid).map(|o| o.path.as_path()).collect();
        let not_a_directory = (20, "Not a directory");
        for o in &self.0 {
            let beside = o.path.parent().is_some_and(|dir| created.contains(&dir));
            let failed = |call: &str, (code, text): (i32, &str)| Err(format!("{call}() \"{}\" failed ({code}: {text})", o.path.display()));
            match o.made {
                Made::Pid | Made::File if created.contains(&o.path.as_path()) => return failed("open", (21, "Is a directory")),
                Made::Pid | Made::File => if let Some(e) = refused(o, &o.path).filter(|e| !beside || e.0 == 21) { return failed("open", e) },
                Made::Directory => {
                    let is_pid = pid.contains(&o.path.as_path());
                    if !is_pid && pid.iter().any(|pid| o.path.starts_with(pid)) { return failed("mkdir", not_a_directory) }
                    if let Some(e) = refused(o, &o.path).filter(|e| !beside && e.0 != 21) { return failed("mkdir", e) }
                    match is_pid.then_some(not_a_directory).or_else(|| refused(o, &o.path.join("file")).filter(|e| e.0 == 20)) {
                        Some(e) if host.root() && o.path.as_os_str().as_encoded_bytes().ends_with(b"/") => return failed("stat", e),
                        Some(_) => {}
                        None if !o.default && host.dangles(&o.path, &created) => {
                            if host.root() && host.dangles(&o.path, &pid) { return failed("stat", (2, "No such file or directory")) }
                        }
                        None => created.push(&o.path),
                    }
                }
            }
        }
        Ok(())
    }
}

macro_rules! log_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub access_log: K::AccessLog,
    pub access_log_id: Option<usize>,
    pub error_log: K::ErrorLog,
    pub error_log_id: Option<usize>,
    pub log_not_found: bool = true,
    pub log_subrequest: bool,
} } }

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::conf::tests::Literals;
    use crate::config::tests::Mem;
    use crate::host::Host;

    fn error(minor: &str, text: &str) -> Option<String> {
        let main = crate::config::parse(text, Path::new("t.conf"), &crate::config::tests::Mem(Vec::new())).unwrap();
        let version = crate::nginx_version::NginxVersion::find(minor).ok();
        crate::nginx_version::with(version, || crate::conf::check(&main, Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.err().map(|r| r.error))
    }

    #[test]
    fn log_format_names_the_text_from_a_broken_variable_on() {
        let bracket = |name: &str| format!("the closing bracket in \"{name}\" variable is missing");
        for minor in ["1.18", "1.31"] {
            for (args, message) in [
                ("\"$\"", "invalid parameter \"$\"".to_string()),
                ("\"a $\" b", "invalid parameter \"$\"".to_string()),
                ("\"a $-b\"", "invalid parameter \"$-b\"".to_string()),
                ("\"${\"", "invalid parameter \"${\"".to_string()),
                ("\"${}c\"", "invalid parameter \"${}c\"".to_string()),
                ("\"${x\"", bracket("x")),
                ("\"${x-y}\"", bracket("x")),
                ("$nosuch \"$\"", "invalid parameter \"$\"".to_string()),
                ("escape=x \"$\"", "unknown log format escaping \"x\"".to_string()),
            ] {
                let http = format!("events {{ }} http {{\nlog_format a {args};\naccess_log /tmp/a nosuch; server {{ listen 8080; }} }}");
                assert_eq!(error(minor, &http), Some(format!("{message} in t.conf:2")), "{minor} {args}");
                let stream = format!("events {{ }} stream {{\nlog_format a {args};\naccess_log /tmp/a nosuch; server {{ listen 9000; return a; }} }}");
                assert_eq!(error(minor, &stream), Some(format!("{message} in t.conf:2")), "{minor} stream {args}");
            }
            let twice = "events { } stream {\nlog_format a b;\nlog_format a \"$\";\nserver { listen 9000; return a; } }";
            assert_eq!(error(minor, twice), Some("duplicate \"log_format\" name \"a\" in t.conf:3".into()));
        }
    }

    #[test]
    fn log_format_variables_end_with_their_argument() {
        for block in ["http { log_format a $status x; server { listen 8080; } }", "stream { log_format a $status x; server { listen 9000; return a; } }"] {
            assert_eq!(error("1.31", &format!("events {{ }} {block}")), None, "{block}");
        }
    }

    #[test]
    fn syslog_parameters_are_checked_in_order_and_given_once() {
        let long = "a".repeat(33);
        for minor in ["1.18", "1.31"] {
            for (params, message) in [
                ("server=127.0.0.1,server=127.0.0.2", "duplicate syslog \"server\""),
                ("server=127.0.0.1,facility=user,facility=nosuch", "duplicate syslog \"facility\""),
                ("server=127.0.0.1,severity=info,severity=info", "duplicate syslog \"severity\""),
                ("server=127.0.0.1,tag=a,tag=-", "duplicate syslog \"tag\""),
                ("", "unknown syslog parameter \"\""),
                ("server=127.0.0.1,", "unknown syslog parameter \"\""),
                ("server=127.0.0.1,facility", "unknown syslog parameter \"facility\""),
                ("server=127.0.0.1,nohostname=1", "unknown syslog parameter \"nohostname=1\""),
                ("nohostname", "no syslog server specified"),
                (&format!("server=127.0.0.1,tag={long}"), "syslog tag length exceeds 32"),
                (&format!("server=127.0.0.1,tag={}", &long[1..]), ""),
                ("server=127.0.0.1,nohostname,nohostname", ""),
            ] {
                let expected = (!message.is_empty()).then(|| format!("{message} in t.conf:2"));
                assert_eq!(error(minor, &format!("events {{ }}\nerror_log syslog:{params};")), expected, "{minor} {params}");
            }
        }
    }

    struct Bare(Mem);

    impl Host for Bare {
        fn asks_system(&self) -> bool { false }
        fn cannot_open(&self, path: &Path) -> Option<(i32, &'static str)> {
            if path != Path::new("/file") && path.starts_with("/file") { return Some((20, "Not a directory")) }
            (path != Path::new("/none") && path.starts_with("/none")).then_some((2, "No such file or directory"))
        }
        fn root(&self) -> bool { true }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
        fn files(&self) -> &dyn crate::config::Files { &self.0 }
    }

    #[test]
    fn the_pid_file_then_the_logs_are_opened_in_the_order_written_after_the_configuration_is_read() {
        let server = "server { listen 8080; }";
        let opened = |path: &str| Some(format!("open() \"{path}\" failed (2: No such file or directory)"));
        for minor in ["1.18", "1.31"] {
            for (text, message) in [
                (format!("http {{ access_log /none/a; {server} }} error_log /none/e; pid /none/p;"), opened("/none/p")),
                (format!("http {{ access_log /none/a; error_log /none/h; {server} }} error_log /none/e;"), opened("/none/a")),
                ("http { server { listen 8080; location / { access_log /none/in; } } access_log /none/out; }".into(), opened("/none/in")),
                (format!("error_log /none/$x; http {{ {server} }}"), opened("/none/$x")),
                (format!("error_log e; http {{ {server} }}"), None),
                ("stream { log_format f x; access_log /none/s f; server { listen 9000; return a; } }".into(), opened("/none/s")),
                ("mail { error_log /none/m; server { listen 143; protocol imap; auth_http 127.0.0.1:1; } }".into(), opened("/none/m")),
                (format!("error_log stderr; http {{ access_log /none/$host; access_log off; {server} }}"), None),
                (format!("http {{ map $host $a {{ access_log /none/a; }} {server} }}"), None),
                (format!("error_log /none/e; http {{ limit_conn_zone $host zone=c:900000000000000; {server} }}"), opened("/none/e")),
                ("error_log /none/e; pid /none/p; http { server { listen 8080 nosuch; } }".into(), Some("invalid parameter \"nosuch\" in t.conf:1".into())),
            ] {
                let text = format!("events {{ }} {text}");
                let main = crate::config::parse(&text, Path::new("t.conf"), &Mem(Vec::new())).unwrap();
                let version = crate::nginx_version::NginxVersion::find(minor).ok();
                let check = |host: &dyn Host| crate::nginx_version::with(version, || crate::conf::check(&main, Path::new("/p"), host, Vec::new()).0.err().map(|r| r.error));
                assert_eq!(check(&Bare(Mem(Vec::new()))), message, "{minor} {text}");
            }
        }
    }

    #[test]
    fn cache_and_temp_directories_are_created_after_the_pid_file_and_before_the_logs() {
        let server = "server { listen 8080; }";
        let made = |path: &str| Some(format!("mkdir() \"{path}\" failed (2: No such file or directory)"));
        let opened = |path: &str, why: &str| Some(format!("open() \"{path}\" failed ({why})"));
        let mut cases = vec![
            (format!("http {{ proxy_cache_path /none/c {KEYS}; {server} }} pid /none/p;"), opened("/none/p", "2: No such file or directory")),
            (format!("error_log /none/e; http {{ access_log /none/a; proxy_cache_path /none/c {KEYS}; {server} }}"), made("/none/c")),
            (format!("http {{ proxy_temp_path /none/1; proxy_cache_path /none/2 {KEYS}; {server} }}"), made("/none/1")),
            (format!("http {{ server {{ listen 8080; location / {{ scgi_temp_path /none/1; }} client_body_temp_path /none/2; }} proxy_cache_path /none/3 {KEYS}; }}"), made("/none/1")),
            ("http { proxy_temp_path /none/1; }".into(), made("/none/1")),
            (format!("http {{ proxy_cache_path /none/c/ {KEYS}; {server} }}"), made("/none/c/")),
            (format!("http {{ proxy_temp_path /none/$host; {server} }}"), made("/none/$host")),
            (format!("http {{ proxy_cache_path /none {KEYS}; proxy_temp_path /none/t; access_log /none/a; {server} }}"), None),
            (format!("http {{ proxy_temp_path /none/t; proxy_cache_path /none {KEYS}; {server} }}"), made("/none/t")),
            (format!("error_log /none; http {{ proxy_cache_path /none {KEYS}; {server} }}"), opened("/none", "21: Is a directory")),
            (format!("pid /none/p; http {{ proxy_cache_path /none {KEYS}; {server} }}"), opened("/none/p", "2: No such file or directory")),
            (format!("http {{ proxy_cache_path /d {KEYS}; {server} }}"), None),
            (format!("http {{ proxy_cache_path /none/c keys_zone=a:900000000000000; {server} }}"), made("/none/c")),
            (format!("http {{ proxy_cache_path /none/c {KEYS}; proxy_cache_path /none/d {KEYS}; {server} }}"), Some("duplicate zone \"a\" in t.conf:1".into())),
            (format!("http {{ proxy_cache_path /file/c {KEYS}; {server} }}"), Some("mkdir() \"/file/c\" failed (20: Not a directory)".into())),
            (format!("error_log /file; http {{ proxy_temp_path /file; {server} }}"), None),
            (format!("http {{ proxy_temp_path /file/; {server} }}"), Some("stat() \"/file/\" failed (20: Not a directory)".into())),
        ];
        cases.extend(["proxy", "fastcgi", "scgi", "uwsgi"].map(|m| (format!("http {{ {m}_cache_path /none/c {KEYS}; {server} }}"), made("/none/c"))));
        cases.extend(["client_body", "proxy", "fastcgi", "scgi", "uwsgi"].map(|m| (format!("http {{ {m}_temp_path /none/t; {server} }}"), made("/none/t"))));
        for v in crate::nginx_version::VERSIONS {
            for (text, message) in &cases {
                let text = format!("events {{ }} {text}");
                assert_eq!(refused(v, &text, &Bare(Mem(Vec::new()))), *message, "{} {text}", v.minor);
            }
        }
    }

    const KEYS: &str = "keys_zone=a:1m";

    fn refused(v: &'static crate::nginx_version::NginxVersion, text: &str, host: &dyn Host) -> Option<String> {
        let main = crate::config::parse(text, Path::new("t.conf"), &Mem(Vec::new())).unwrap();
        crate::nginx_version::with(Some(v), || crate::conf::check(&main, Path::new("/p"), host, Vec::new()).0.err().map(|r| r.error))
    }

    #[test]
    fn the_default_temp_directories_come_after_the_written_ones_module_by_module() {
        let server = "server { listen 8080; }";
        let made = |path: &str| Some(format!("mkdir() \"{path}\" failed (2: No such file or directory)"));
        let written = ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"].map(|m| format!("{m}_temp_path /w/{m};"));
        for v in crate::nginx_version::VERSIONS {
            let first = |n: usize| format!("events {{ }} error_log /none/e; http {{ {} {server} }}", written[..n].concat());
            for (n, module) in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"].iter().enumerate() {
                assert_eq!(refused(v, &first(n), &Target(Mem(Vec::new()), "/p /none")), made(&format!("/p/{module}_temp")), "{} {n}", v.minor);
                assert_eq!(refused(v, &first(n), &Bare(Mem(Vec::new()))), Some("open() \"/none/e\" failed (2: No such file or directory)".into()), "{} {n}", v.minor);
            }
            for (http, message) in [
                (format!("scgi_temp_path /none/s; {server}"), made("/none/s")),
                ("server { listen 8080; location / { client_body_temp_path /w/b; } }".into(), made("/p/client_body_temp")),
                ("server { listen 8080; client_body_temp_path /w/b; } server { listen 8081; proxy_temp_path /w/p; }".into(), made("/p/client_body_temp")),
                (format!("proxy_cache_path /p {KEYS}; {server}"), None),
                (String::new(), None),
            ] {
                let text = format!("events {{ }} http {{ {http} }}");
                assert_eq!(refused(v, &text, &Target(Mem(Vec::new()), "/p /none")), message, "{} {text}", v.minor);
            }
        }
    }

    struct Links(Mem, bool);

    impl Host for Links {
        fn asks_system(&self) -> bool { false }
        fn cannot_open(&self, path: &Path) -> Option<(i32, &'static str)> {
            let inside = ["/none", "/w/p", "/w/a", "/w/link", "/w/to-a", "/w/to-p"].iter().any(|dir| path != Path::new(dir) && path.starts_with(dir));
            inside.then_some((2, "No such file or directory"))
        }
        fn dangles(&self, path: &Path, made: &[&Path]) -> bool {
            [("/w/link", "/w/none"), ("/w/to-a", "/w/a"), ("/w/to-p", "/w/p")].iter().any(|(link, to)| path == Path::new(link) && !made.contains(&Path::new(to)))
        }
        fn root(&self) -> bool { self.1 }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
        fn files(&self) -> &dyn crate::config::Files { &self.0 }
    }

    #[test]
    fn a_directory_that_is_a_link_to_nothing_or_in_the_new_pid_file_is_refused() {
        let failed = |call: &str, path: &str, why: &str| Some(format!("{call}() \"{path}\" failed ({why})"));
        let (missing, file) = ("2: No such file or directory", "20: Not a directory");
        let cases = [
            (format!("proxy_cache_path /w/link {KEYS};"), failed("stat", "/w/link", missing), None),
            ("proxy_temp_path /w/link;".into(), failed("stat", "/w/link", missing), None),
            ("proxy_temp_path /w/link/;".into(), failed("stat", "/w/link/", missing), None),
            ("proxy_temp_path /w/link/c;".into(), failed("mkdir", "/w/link/c", missing), failed("mkdir", "/w/link/c", missing)),
            (format!("proxy_cache_path /w/link {KEYS}; proxy_temp_path /w/link/t;"), failed("stat", "/w/link", missing), failed("mkdir", "/w/link/t", missing)),
            (format!("proxy_cache_path /w/a {KEYS}; proxy_temp_path /w/to-a;"), None, None),
            (format!("proxy_cache_path /w/to-a {KEYS}; proxy_temp_path /w/a;"), failed("stat", "/w/to-a", missing), None),
            ("proxy_temp_path /w/to-p;".into(), None, None),
            (format!("proxy_cache_path /w/p/c {KEYS};"), failed("mkdir", "/w/p/c", file), failed("mkdir", "/w/p/c", file)),
            ("proxy_temp_path /w/p/c;".into(), failed("mkdir", "/w/p/c", file), failed("mkdir", "/w/p/c", file)),
            ("proxy_temp_path /w/p/c/d;".into(), failed("mkdir", "/w/p/c/d", file), failed("mkdir", "/w/p/c/d", file)),
            ("proxy_temp_path /w/p;".into(), None, None),
            ("proxy_temp_path /w/p/;".into(), failed("stat", "/w/p/", file), None),
            (format!("proxy_cache_path /w/p {KEYS}; proxy_temp_path /w/p/t;"), failed("mkdir", "/w/p/t", file), failed("mkdir", "/w/p/t", file)),
            (format!("proxy_temp_path /w/a/t; proxy_cache_path /w/p/c {KEYS};"), failed("mkdir", "/w/a/t", missing), failed("mkdir", "/w/a/t", missing)),
        ];
        for v in crate::nginx_version::VERSIONS {
            for (http, as_root, as_user) in &cases {
                let text = format!("events {{ }} pid /w/p; http {{ {http} server {{ listen 8080; }} }}");
                for (root, message) in [(true, as_root), (false, as_user)] {
                    assert_eq!(refused(v, &text, &Links(Mem(Vec::new()), root)), *message, "{} root {root} {text}", v.minor);
                }
            }
        }
    }

    struct Target(Mem, &'static str);

    impl Host for Target {
        fn asks_system(&self) -> bool { false }
        fn cannot_open(&self, path: &Path) -> Option<(i32, &'static str)> {
            if self.1.split(' ').any(|dir| path == Path::new(dir)) { return Some((21, "Is a directory")) }
            self.1.split(' ').any(|dir| path.starts_with(dir)).then_some((2, "No such file or directory"))
        }
        fn cannot_open_default(&self, path: &Path) -> Option<(i32, &'static str)> { self.cannot_open(path) }
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
        fn files(&self) -> &dyn crate::config::Files { &self.0 }
    }

    #[test]
    fn the_default_pid_and_logs_are_opened_where_none_is_written_and_only_for_a_host_that_names_its_files() {
        const LOGS: &str = "/var/log/nginx /none";
        let server = "server { listen 8080; }";
        let stream = "stream { error_log /none/s; server { listen 9000; return a; } }";
        let missing = |path: &str| Some(format!("open() \"{path}\" failed (2: No such file or directory)"));
        let directory = |path: &str| Some(format!("open() \"{path}\" failed (21: Is a directory)"));
        let (access, error) = (missing("/var/log/nginx/access.log"), missing("/var/log/nginx/error.log"));
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            let pid = if v.number() >= (1, 27) { "/run/nginx.pid" } else { "/var/run/nginx.pid" };
            for (text, absent, message) in [
                (format!("error_log /none/e; http {{ {server} }}"), "/run/nginx.pid /var/run/nginx.pid /none", directory(pid)),
                (format!("pid \"\"; http {{ {server} }}"), "/run/nginx.pid /var/run/nginx.pid", directory(pid)),
                (format!("pid /d/p; http {{ {server} }}"), "/run/nginx.pid /var/run/nginx.pid", None),
                (format!("http {{ {server} }}"), LOGS, access.clone()),
                (format!("http {{ {server} }}"), "/var/log/nginx/access.log", directory("/var/log/nginx/access.log")),
                (format!("http {{ error_log /none/h; {server} }}"), LOGS, missing("/none/h")),
                (format!("http {{ {server} }} error_log /none/e;"), LOGS, access.clone()),
                (format!("http {{ {server} }} {stream}"), LOGS, access.clone()),
                (format!("{stream} http {{ {server} }}"), LOGS, missing("/none/s")),
                (format!("error_log /d/e; http {{ server {{ listen 81; access_log off; }} {server} }}"), LOGS, access.clone()),
                ("error_log /d/e; http { server { listen 81; location / { access_log off; } } }".into(), LOGS, access.clone()),
                (format!("error_log stderr; http {{ access_log off; {server} }}"), LOGS, None),
                (format!("error_log stderr; http {{ access_log syslog:server=127.0.0.1; {server} }}"), LOGS, None),
                ("error_log stderr; http { }".into(), LOGS, None),
                (format!("http {{ access_log off; {server} }}"), LOGS, error.clone()),
                (format!("http {{ access_log /d/$host; error_log /d/h; {server} }}"), LOGS, error.clone()),
                (format!("error_log syslog:server=127.0.0.1; http {{ access_log off; {server} }}"), LOGS, error.clone()),
                (format!("error_log syslog:server=127.0.0.1; error_log /d/e; http {{ access_log off; {server} }}"), LOGS, None),
                (String::new(), LOGS, error.clone()),
            ] {
                let text = format!("events {{ }} {text}");
                let main = crate::config::parse(&text, Path::new("t.conf"), &Mem(Vec::new())).unwrap();
                let target = Target(Mem(Vec::new()), absent);
                let check = crate::nginx_version::with(Some(v), || crate::conf::check(&main, Path::new("/p"), &target, Vec::new()).0.err().map(|r| r.error));
                assert_eq!(check, message, "{minor} {text}");
            }
        }
        for text in ["server { listen 8080; }", "events { } http { include /c/not-given.conf; server { listen 8080; } }"] {
            let target = Target(Mem(Vec::new()), LOGS);
            let report = crate::report::check(text.as_bytes(), Path::new("/c/t.conf"), &target.0, &target);
            assert!(!report.error.is_some_and(|e| e.message.starts_with("open() \"/var/log")), "{text}");
        }
        let main = crate::config::parse("events { }", Path::new("t.conf"), &Mem(Vec::new())).unwrap();
        struct Own(Target);
        impl Host for Own {
            fn asks_system(&self) -> bool { false }
            fn cannot_open(&self, path: &Path) -> Option<(i32, &'static str)> { self.0.cannot_open(path) }
            fn root(&self) -> bool { Literals.root() }
            fn cpus(&self) -> usize { Literals.cpus() }
            fn page_size(&self) -> u64 { Literals.page_size() }
            fn cacheline(&self) -> u64 { Literals.cacheline() }
            fn hostname(&self) -> Option<String> { Literals.hostname() }
            fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
            fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
            fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
            fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
            fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
            fn files(&self) -> &dyn crate::config::Files { &self.0.0 }
        }
        assert!(crate::conf::check(&main, Path::new("/p"), &Own(Target(Mem(Vec::new()), LOGS)), Vec::new()).0.is_ok());
    }

    #[test]
    fn a_refusal_while_reading_comes_before_a_log_that_cannot_be_opened() {
        let bare = Bare(Mem(Vec::new()));
        let opened = |path: &str| format!("open() \"{path}\" failed (2: No such file or directory)");
        for (text, message) in [
            ("events { } http { access_log /none/a m; log_format m x; }", "unknown log format \"m\" in /c/t.conf:1".to_string()),
            ("events { } stream { access_log /none/a m; log_format m x; }", "unknown log format \"m\" in /c/t.conf:1".into()),
            ("events { } error_log /none/e; nosuch on;", "unknown directive \"nosuch\" in /c/t.conf:1".into()),
            ("events { } error_log /none/e; http { xslt_last_modified on; }", "unknown directive \"xslt_last_modified\" in /c/t.conf:1".into()),
            ("events { } http { log_format m x; access_log /none/a m; }", opened("/none/a")),
            ("server { listen 8080; access_log /none/a main; }", opened("/none/a")),
        ] {
            let report = crate::report::check(text.as_bytes(), Path::new("/c/t.conf"), &bare.0, &bare);
            assert_eq!(report.error.map(|e| e.to_string()), Some(message), "{text}");
        }
    }
}
