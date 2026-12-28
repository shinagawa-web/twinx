use std::collections::BTreeSet;
use std::path::Path;

use crate::browser::REFUSED_SILENTLY;
use crate::conf;
use crate::config::{Directive, Files, Note, NoteKind, Notes, Unread, level, read_noting, read_parameter};
use crate::directive_checks::{Refusal, nginx_command, nginx_has};
use crate::host::Host;
use crate::nginx_directives::Context;
use crate::place;
use crate::refused::Refused;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub message: String,
    pub at: Option<(String, u64)>,
}

impl From<String> for Said {
    fn from(text: String) -> Said {
        let placed = place::line(&text).map(|(message, file, line)| Said { message: message.to_string(), at: Some((file.to_string(), line)) });
        placed.unwrap_or(Said { message: text, at: None })
    }
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.at {
            Some((file, line)) => write!(f, "{} in {file}:{line}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub included: usize,
    pub wrapped: Option<&'static str>,
    pub error: Option<Said>,
    pub notes: Vec<Note>,
    pub ignored: Vec<Said>,
    pub warnings: Vec<Said>,
    pub conflicts: Vec<Said>,
    pub advice: Vec<Said>,
    pub start: Vec<Said>,
    pub refused: bool,
    pub read: BTreeSet<String>,
}

pub struct Analysis<T> {
    pub included: usize,
    pub wrapped: Option<&'static str>,
    pub answer: Result<T, Refused>,
    pub notes: Vec<Note>,
    pub warnings: Vec<String>,
    pub read: BTreeSet<String>,
}

pub fn check(text: &[u8], file: &Path, files: &impl Files, host: &dyn Host) -> Report {
    check_given("", text, file, files, host)
}

pub fn check_given(globals: &str, text: &[u8], file: &Path, files: &impl Files, host: &dyn Host) -> Report {
    reported(analyze_given(globals, text, file, files, host, |main, dir, host, notes| starting(conf::check(main, dir, host, notes), main, dir, host)), file)
}

pub fn check_loading(text: &[u8], file: &Path, files: &impl Files, host: &dyn Host, tls: conf::journal::TlsLoader<'_>) -> Report {
    reported(analyze(text, file, files, host, |main, dir, host, notes| starting(conf::check_loading(main, dir, host, notes, tls), main, dir, host)), file)
}

fn starting((answer, notes): (Result<conf::Checked, Refused>, Vec<Note>), main: &[Directive], dir: &Path, host: &dyn Host) -> (Result<(conf::Checked, Vec<String>), Refused>, Vec<Note>) {
    let before = unknown_first(&notes).and_then(|e| crate::check::warnings_before(main, &e, (host, dir)));
    (answer.map(|mut c| {
        if let Some(before) = before {
            c.conflicts.retain(|(_, w)| before.contains(w));
            c.warnings = before.into_iter().filter(|w| c.conflicts.iter().all(|(_, conflict)| conflict != w)).collect();
        }
        let stopped = std::mem::take(&mut c.stopped);
        let lines = if stopped.is_empty() { start(main, host) } else { stopped };
        (c, lines)
    }), notes)
}

fn unknown_first(notes: &[Note]) -> Option<String> {
    if conf::unread_includes(notes) || notes.iter().any(|n| matches!(n.kind, NoteKind::Partial { .. })) { return None }
    let first = notes.iter().find(|n| matches!(n.kind, NoteKind::Refused { .. }) || refuses(n))?;
    refuses(first).then(|| format!("{} in {}", first.what, first.at))
}

const MAX_PROCESSES: usize = 1024;
const CACHE_PATHS: [&str; 4] = ["proxy_cache_path", "fastcgi_cache_path", "uwsgi_cache_path", "scgi_cache_path"];

pub fn start(main: &[Directive], host: &dyn Host) -> Vec<String> {
    let value = |name: &str| main.iter().rfind(|d| d.name == name).and_then(|d| d.args.first()).map(String::as_str);
    let method = main.iter().filter(|d| d.name == "events").flat_map(|d| d.block.iter().flatten()).rfind(|d| d.name == "use").and_then(|d| d.args.first()).map_or("epoll", String::as_str);
    let mut lines = vec![format!("using the \"{method}\" event method"), format!("nginx/{}", crate::nginx_version::chosen().tag.trim_start_matches("release-"))];
    if value("master_process").is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        if host.control_api() && crate::nginx_version::since("1.31") { lines.push("control API unavailable in single process mode".to_string()) }
        lines.extend(unsendable_names(main, host));
        return lines
    }
    let workers = match value("worker_processes") {
        None => 1,
        Some("auto") => host.cpus(),
        Some(n) => n.parse().unwrap_or(MAX_PROCESSES),
    };
    lines.push("start worker processes".to_string());
    let cached = main.iter().filter(|d| d.name == "http").flat_map(|d| d.block.iter().flatten()).any(|d| CACHE_PATHS.contains(&d.name.as_str()));
    let cache: &[&str] = if cached { &["cache manager process", "cache loader process"] } else { &[] };
    let workers = workers.min(MAX_PROCESSES);
    let affinity = main.iter().rfind(|d| d.name == "worker_cpu_affinity").and_then(|d| conf::cpu_affinity(host, d).ok());
    let chdir = value("working_directory").and_then(|dir| chdir_alert(dir, host));
    let stopped = |name: &str, respawned: bool| {
        let exit = respawned.then(|| conf::fatal_exit(name, "<pid>"));
        chdir.iter().cloned().chain(exit.filter(|_| chdir.is_some())).collect::<Vec<_>>()
    };
    for n in 0..workers {
        lines.push("start worker process <pid>".to_string());
        if let Some(cpus) = conf::worker_cpus(affinity.as_ref(), n) { lines.extend(affinity_lines(&cpus, host.cpus())) }
        lines.extend(stopped("worker process", true));
        if n == 0 && chdir.is_none() { lines.extend(unsendable_names(main, host)) }
    }
    for (i, name) in cache.iter().take(MAX_PROCESSES - workers).enumerate() {
        lines.push(format!("start {name} <pid>"));
        lines.extend(stopped(name, i == 0));
    }
    lines
}

fn unsendable_names(main: &[Directive], host: &dyn Host) -> Vec<String> {
    let blocks = |module: &'static str| main.iter().filter(move |d| d.name == module).flat_map(|d| d.block.iter().flatten()).filter(|d| d.name == "upstream").filter_map(move |d| Some((module, d.block.as_ref()?)));
    blocks("http").chain(blocks("stream")).flat_map(|(module, block)| {
        let servers = block.iter().filter(|d| d.name == "server" && d.args.iter().skip(1).any(|a| a == "resolve"));
        let (backup, primary): (Vec<_>, Vec<_>) = servers.partition(|d| d.args[1..].iter().any(|a| a == "backup"));
        primary.into_iter().chain(backup).filter_map(move |d| unsendable_name(module, &d.args, host))
    }).collect()
}

fn unsendable_name(module: &str, args: &[String], host: &dyn Host) -> Option<String> {
    let resolving = if module == "http" { conf::upstream::http_peer(host, args, false).ok()?.0 } else { conf::stream::stream_peer(host, args).ok()?.ok()?.1 };
    let (name, _, _) = resolving?;
    let name = name.strip_suffix('.').unwrap_or(&name);
    let service = args[1..].iter().rev().find_map(|a| a.strip_prefix("service="));
    let query = match service {
        None => name.to_string(),
        Some(s) if s.contains('.') => format!("{s}.{name}"),
        Some(s) => format!("_{s}._tcp.{name}"),
    };
    if query.split('.').all(|label| (1..=255).contains(&label.len())) { return None }
    let what = service.map_or_else(|| name.to_ascii_lowercase(), |s| format!("service {s} of {name}"));
    Some(format!("{what} could not be resolved (3: Host not found)"))
}

fn chdir_alert(dir: &str, host: &dyn Host) -> Option<String> {
    if dir.is_empty() || crate::nginx_version::since("1.31") { return None }
    match conf::is_dir(host.files(), Path::new(dir)) {
        Ok(true) | Err(Unread::NotGiven) => None,
        Ok(false) => Some(conf::chdir_failed(dir, "(20: Not a directory)")),
        Err(Unread::Open(code, text) | Unread::Read(code, text)) => Some(conf::chdir_failed(dir, format!("({code}: {text})"))),
    }
}

fn affinity_lines(cpus: &[usize], present: usize) -> impl Iterator<Item = String> {
    let failed = cpus.iter().all(|&c| c >= present).then(|| format!("{} (22: Invalid argument)", conf::AFFINITY_FAILED));
    cpus.iter().map(|&c| conf::affinity_notice(c)).chain(failed)
}

fn reported(analysis: Analysis<(conf::Checked, Vec<String>)>, file: &Path) -> Report {
    let Analysis { included, wrapped, answer, mut notes, warnings: read_warnings, read } = analysis;
    let _among = place::among(read.clone());
    let said = |list: Vec<String>| list.into_iter().map(Said::from).collect::<Vec<_>>();
    let placed = |list: Vec<(String, String)>| list.into_iter().map(|(at, what)| Said::from(if at.is_empty() { what } else { format!("{what} in {at}") })).collect::<Vec<_>>();
    let (mut error, ignored, warnings, conflicts, advice, mut start) = match answer {
        Ok((c, start)) => (None, said(c.ignored), said(c.warnings), placed(c.conflicts), placed(c.advice), said(start)),
        Err(r) => (Some(Said::from(r.error)), Vec::new(), said(r.warnings), Vec::new(), Vec::new(), Vec::new()),
    };
    let notices = read_warnings.iter().filter(|w| level(w) == "notice").cloned().collect();
    start.splice(..0, said(notices));
    let warnings = said(read_warnings).into_iter().chain(warnings).collect();
    if let Some(block) = wrapped && error.as_ref().is_some_and(|e| e.message.ends_with("\" directive is not allowed here")) {
        notes.insert(0, Note::new(format!("{}:1", file.display()), read_inside(block)));
    }
    if let Some(e) = &error { notes.retain(|n| !(refuses(n) && Said::from(format!("{} in {}", n.what, n.at)) == *e)) }
    if wrapped.is_none() && error.is_none() && let Some(i) = notes.iter().position(|n| matches!(n.kind, NoteKind::Refused { .. }) || refuses(n)) {
        if let NoteKind::Refused { error: e } = &notes[i].kind {
            error = Some(Said::from(conf::unplaced(format!("{e} in {}", notes[i].at))));
            notes.remove(i);
        } else if let NoteKind::Unknown { name } = &notes[i].kind {
            let message = Refusal::Unknown.text(name);
            error = Some(Said::from(format!("{message} in {}", notes[i].at)));
            if notes[i].what == message { notes.remove(i); }
        }
    }
    let silent = error.take_if(|e| e.message == REFUSED_SILENTLY);
    if let Some(e) = &silent { notes.push(Note::new(e.at.as_ref().map_or(String::new(), |(file, line)| format!("{file}:{line}")), e.message.as_str())) }
    let refused = error.is_some() || silent.is_some() || notes.iter().any(refuses);
    if refused { start.clear() }
    Report { included, wrapped, error, notes, ignored, warnings, conflicts, advice, start, refused, read }
}

pub fn read_inside(block: &str) -> String {
    format!("read as the inside of \"{block}\": the file has no http, events, stream or mail block")
}

fn wrapping(main: &[Directive]) -> Option<&'static str> {
    if main.iter().any(|d| ["http", "events", "stream", "mail"].contains(&d.name.as_str())) { return None }
    let in_server = |d: &Directive| !nginx_has(&d.name) || nginx_command(&d.name, Context::HttpServer).is_some();
    Some(if main.iter().any(|d| d.name == "location") && main.iter().all(in_server) { "server" } else { "http" })
}

fn refuses(note: &Note) -> bool {
    matches!(note.kind, NoteKind::Unknown { .. })
}

pub fn refused_in(notes: &[Note]) -> bool {
    !notes.iter().any(|n| matches!(n.kind, NoteKind::Partial { .. })) && notes.iter().any(|n| matches!(n.kind, NoteKind::Refused { .. }) || refuses(n))
}

fn missing_module(main: &[Directive], error: Option<&str>, notes: &[Note]) -> Option<(String, Vec<String>)> {
    let unread = |main_only: bool| notes.iter().any(|n| matches!(n.kind, NoteKind::Unread { inside, .. } if !main_only || matches!(inside, None | Some(Context::Main))));
    if unread(true) { return None }
    crate::missing_module::first(main, error, !unread(false))
}

pub fn analyze<T>(text: &[u8], file: &Path, files: &impl Files, host: &dyn Host, read: impl FnOnce(&[Directive], &Path, &dyn Host, Vec<Note>) -> (Result<T, Refused>, Vec<Note>)) -> Analysis<T> {
    analyze_given("", text, file, files, host, read)
}

pub fn analyze_given<T>(globals: &str, text: &[u8], file: &Path, files: &impl Files, host: &dyn Host, read: impl FnOnce(&[Directive], &Path, &dyn Host, Vec<Note>) -> (Result<T, Refused>, Vec<Note>)) -> Analysis<T> {
    let dir = file.parent().unwrap_or(Path::new(""));
    let (globals, error) = read_parameter(globals, dir, files);
    let mut names: BTreeSet<String> = globals.read.iter().map(|(file, _)| file.display().to_string()).chain([file.display().to_string()]).collect();
    if let Some(e) = error {
        let _among = place::among(names.clone());
        let mut warnings = Vec::new();
        let e = crate::check::refusal_noting(&globals.directives, Context::Main, Some((host, dir)), &mut warnings).unwrap_or(e);
        return Analysis { included: 0, wrapped: None, answer: Err(e.into()), notes: Vec::new(), warnings, read: names }
    }
    let after_globals = |main: Vec<Directive>| globals.directives.iter().cloned().chain(main).collect::<Vec<_>>();
    let mut notes = Notes::taking();
    let parsed = read_noting(text, file, dir, files, &mut notes);
    names.extend(std::mem::take(&mut notes.read));
    let _among = place::among(names.clone());
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => {
            let (read, _) = crate::config::read_up_to_error_by_first_word(text, file, dir, files);
            let mut warnings = Vec::new();
            let e = wrapping(&read.directives).map_or_else(|| crate::check::refusal_noting(&after_globals(read.directives.clone()), Context::Main, Some((host, dir)), &mut warnings), |_| None).unwrap_or(e);
            let main = after_globals(read.directives);
            let notes = notes.into_vec();
            let e = Some(&main).filter(|m| wrapping(m).is_none()).and_then(|m| missing_module(m, Some(&e), &notes)).map_or(e, |(e, earlier)| { warnings = earlier; e });
            return Analysis { included: 0, wrapped: None, answer: Err(e.into()), notes, warnings, read: names }
        }
    };
    let included = globals.read.len() + parsed.read.len();
    let warnings = parsed.warnings;
    let mut main = parsed.directives;
    let wrapped = wrapping(&main);
    if let Some(inside) = wrapped {
        let at = format!("{}:1", file.display());
        let block = |name: &str, inner| Directive { name: name.into(), args: Vec::new(), block: Some(inner), at: at.clone(), end: at.clone() };
        let http = if inside == "server" { vec![block("server", main)] } else { main };
        main = vec![block("events", Vec::new()), block("http", http)];
    }
    let main = after_globals(main);
    let mut notes = notes.into_vec();
    let partial: &[Context] = match wrapped {
        Some("server") => &[Context::Http, Context::HttpServer],
        Some(_) => &[Context::Http],
        None => &[],
    };
    notes.extend(partial.iter().map(|&inside| Note { kind: NoteKind::Partial { inside }, ..Note::new("", "") }));
    let (mut answer, mut notes) = read(&main, dir, host, notes);
    notes.retain(|n| !matches!(n.kind, NoteKind::Partial { .. }));
    if wrapped.is_none() {
        let noted = || notes.iter().find_map(|n| match &n.kind {
            NoteKind::Refused { error } => Some(format!("{error} in {}", n.at)),
            _ => refuses(n).then(|| format!("{} in {}", n.what, n.at)),
        });
        let mut error = answer.as_ref().err().map(|r| r.error.clone()).or_else(noted);
        let first = error.as_deref().filter(|_| !conf::unread_includes(&notes)).and_then(|e| crate::check::before_later(&main, e, Some((host, dir))));
        if let Some((e, warnings)) = first {
            error = Some(e.clone());
            answer = Err(Refused { error: e, warnings });
        }
        if let Some((error, warnings)) = missing_module(&main, error.as_deref(), &notes) { answer = Err(Refused { error, warnings }) }
    }
    Analysis { included, wrapped, answer, notes, warnings, read: names }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::conf::tests::Literals;
    use crate::config::tests::{Mem, Timed, geo_base};

    struct Holding<'a>(&'a dyn crate::config::Files, usize);

    impl crate::host::Host for Holding<'_> {
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { self.1 }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
        fn files(&self) -> &dyn crate::config::Files { self.0 }
    }

    pub(crate) fn checked(text: &str, files: Vec<(&'static str, &'static str)>) -> Report {
        let files = Mem(files);
        check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Holding(&files, Literals.cpus()))
    }

    struct Uploaded(Mem);

    impl crate::config::Files for Uploaded {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> { self.0.read(path) }
        fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> { self.0.bytes(path, limit).map_err(|_| crate::config::Unread::NotGiven) }
        fn glob(&self, pattern: &Path) -> Option<Vec<std::path::PathBuf>> { self.0.glob(pattern) }
        fn complete(&self) -> bool { false }
    }

    pub(crate) fn checked_uploaded(text: &str, files: Vec<(&'static str, &'static str)>) -> Report {
        let files = Uploaded(Mem(files));
        check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Holding(&files, Literals.cpus()))
    }

    pub(crate) struct Unresolved<'a>(&'a [String], Uploaded);

    pub(crate) fn unresolved(names: &[String]) -> Unresolved<'_> { Unresolved(names, Uploaded(Mem(Vec::new()))) }

    pub(crate) fn checked_unresolved(text: &str, files: Vec<(&'static str, &'static str)>, names: &[String]) -> Report {
        let host = Unresolved(names, Uploaded(Mem(files)));
        check(text.as_bytes(), Path::new("/c/t.conf"), &host.1, &host)
    }

    impl crate::host::Host for Unresolved<'_> {
        fn asks_system(&self) -> bool { false }
        fn unresolved(&self) -> &[String] { self.0 }
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, _: &str) -> Vec<core::net::IpAddr> { Vec::new() }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
        fn files(&self) -> &dyn crate::config::Files { &self.1 }
    }

    fn said(message: &str, file: &str, line: u64) -> Said {
        Said { message: message.into(), at: Some((file.into(), line)) }
    }

    #[test]
    fn a_file_without_http_or_events_is_read_as_an_http_block() {
        let site = "server {\nlisten 127.0.0.1:8080;\n}\n";
        let clean = Report { included: 0, wrapped: Some("http"), error: None, notes: Vec::new(), ignored: Vec::new(), warnings: Vec::new(), conflicts: Vec::new(), advice: Vec::new(), start: started("1.30.6", 1), refused: false, read: ["/c/t.conf".to_string()].into() };
        assert_eq!(checked(site, Vec::new()), clean);
        assert_eq!(checked("events { }\nhttp {\ninclude a.conf;\n}\n", vec![("/c/a.conf", site)]), Report { included: 1, wrapped: None, read: ["/c/t.conf", "/c/a.conf"].map(String::from).into(), ..clean });
        let refused = checked("server {\nlisten 127.0.0.1:8080;\n}\nproxy_timeout 1s;\n", Vec::new());
        assert_eq!((refused.wrapped, refused.refused, refused.error), (Some("http"), true, Some(said("\"proxy_timeout\" directive is not allowed here", "/c/t.conf", 4))));
        assert_eq!(refused.notes, [Note::new("/c/t.conf:1", "read as the inside of \"http\": the file has no http, events, stream or mail block")]);
    }

    #[test]
    fn a_file_of_locations_is_read_as_a_server_block() {
        let report = checked("location / {\nreturn 204;\n}\nclient_max_body_size 1m;\n", Vec::new());
        assert_eq!((report.wrapped, report.error, report.notes), (Some("server"), None, Vec::new()));
        let mixed = checked("location / {\nreturn 204;\n}\nserver {\nlisten 127.0.0.1:8080;\n}\n", Vec::new());
        assert_eq!((mixed.wrapped, mixed.error, mixed.notes.len()), (Some("http"), Some(said("\"location\" directive is not allowed here", "/c/t.conf", 1)), 1));
    }

    #[test]
    fn a_file_with_stream_or_mail_is_a_main_file_and_needs_events() {
        for text in ["stream {\nserver {\nlisten 127.0.0.1:9000;\nreturn a;\n}\n}\n", "mail {\nserver_name a;\n}\n"] {
            let report = checked(text, Vec::new());
            assert_eq!((report.wrapped, report.error, report.refused), (None, Some(Said::from("no \"events\" section in configuration".to_string())), true), "{text}");
            let whole = checked(&format!("events {{ }}\n{text}"), Vec::new());
            assert_eq!((whole.wrapped, whole.error, whole.refused), (None, None, false), "{text}");
            let included = checked("include events.conf;\ninclude rest.conf;\n", vec![("/c/events.conf", "events { }\n"), ("/c/rest.conf", text)]);
            assert_eq!((included.wrapped, included.error, included.refused), (None, None, false), "{text}");
        }
    }

    #[test]
    fn a_syntax_error_is_given_with_its_file_and_line() {
        let report = checked("server {\ninclude a.conf;\n}\n", vec![("/c/a.conf", "\n;\n")]);
        assert_eq!((report.refused, report.error), (true, Some(said("unexpected \";\"", "/c/a.conf", 2))));
    }

    #[test]
    fn a_duplicate_or_refused_directive_comes_before_a_later_syntax_error() {
        for (text, want) in [
            ("events { }\nhttp {\n server {\n  root /a;\n  root /b;\n }\n}\n}\n", said("\"root\" directive is duplicate", "/c/t.conf", 5)),
            ("events { }\nhttp {\n server { listen 80 default_server; }\n server { listen 80 default_server; }\n}\nerror_log \"a;\n", said("a duplicate default server for 0.0.0.0:80", "/c/t.conf", 4)),
            ("events { }\nhttp {\n server {\n  nosuch;\n }\n}\n}\n", said("unknown directive \"nosuch\"", "/c/t.conf", 4)),
            ("events { }\nhttp {\n server {\n  server_name a;\n  server_name a;\n }\n}\n}\n", said("unexpected \"}\"", "/c/t.conf", 8)),
        ] {
            assert_eq!(checked(text, Vec::new()).error, Some(want), "{text}");
        }
    }

    #[test]
    fn an_http_end_error_before_a_later_main_error_names_the_end_of_http() {
        for (inside, message, line) in [
            ("proxy_cache nosuch;", "\"proxy_cache\" zone \"nosuch\" is unknown", 8),
            ("secure_link_secret s;\n   secure_link $arg_h;", "\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\"", 9),
        ] {
            let text = format!("events {{ }}\nhttp {{\n server {{\n  location / {{\n   {inside}\n  }}\n }}\n}}\nworker_processes abc;\n");
            assert_eq!(checked(&text, Vec::new()).error, Some(said(message, "/c/t.conf", line)), "{text}");
        }
        let site = checked("location / {\nsecure_link_secret s;\nsecure_link $arg_h;\n}\n", Vec::new());
        assert_eq!((site.wrapped, site.error), (Some("server"), Some(said("\"secure_link_secret\" cannot be mixed with \"secure_link\" and \"secure_link_md5\"", "/c/t.conf", 2))));
    }

    #[test]
    fn notes_of_unknown_and_lua_directives_refuse() {
        for (line, what, refused) in [
            ("more_set_headers \"X: y\";", "unknown directive \"more_set_headers\", perhaps from a third-party module", true),
            ("access_by_lua_file x.lua;", "\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run", true),
            ("include missing.conf;", "include \"/c/missing.conf\" not read: open() \"/c/missing.conf\" failed (2: No such file or directory)", false),
        ] {
            let report = checked(&format!("server {{\nlisten 127.0.0.1:8080;\n{line}\n}}\n"), Vec::new());
            assert_eq!(report.notes.iter().map(Note::to_string).collect::<Vec<_>>(), [format!("/c/t.conf:3: {what}")]);
            assert_eq!((report.error, report.refused), (None, refused), "{line}");
        }
    }

    #[test]
    fn a_modern_browser_without_a_version_is_refused_with_a_note_and_no_error() {
        let report = checked("events { }\nhttp {\nserver {\nmodern_browser msie;\n}\n}\n", Vec::new());
        assert_eq!(report.notes.iter().map(Note::to_string).collect::<Vec<_>>(), [format!("/c/t.conf:4: {REFUSED_SILENTLY}")]);
        assert_eq!((report.error, report.refused, report.start), (None, true, Vec::new()));
        let version = checked("events { }\nhttp {\nserver {\nmodern_browser msie x;\n}\n}\n", Vec::new());
        assert_eq!(version.error, Some(said("invalid browser version \"x\"", "/c/t.conf", 4)));
    }

    #[test]
    fn an_unknown_directive_in_a_main_file_is_the_error_nginx_gives() {
        let report = checked("events { }\nhttp {\nserver {\nlisten 127.0.0.1:8080;\nsend_file on;\n}\n}\n", Vec::new());
        assert_eq!((report.refused, report.error), (true, Some(said("unknown directive \"send_file\"", "/c/t.conf", 5))));
        assert_eq!(report.notes.iter().map(Note::to_string).collect::<Vec<_>>(), ["/c/t.conf:5: unknown directive \"send_file\"; did you mean \"sendfile\"?"]);
        let lua = checked("events { }\nhttp {\naccess_by_lua_file x.lua;\n}\n", Vec::new());
        assert_eq!(lua.error, Some(said("unknown directive \"access_by_lua_file\"", "/c/t.conf", 3)));
    }

    #[test]
    fn an_unknown_directive_is_named_whole_with_a_quote_or_a_space_in_its_name() {
        for (line, name) in [
            ("add_header\"X-A\" b;", "add_header\"X-A\""),
            ("more\"x\" \"y\" z;", "more\"x\""),
            ("\"a b\" c;", "a b"),
            ("\"a in b\" c;", "a in b"),
            ("'a\"b' c;", "a\"b"),
            ("\"a\\\"b\" c;", "a\"b"),
            ("a\\\"b c;", "a\"b"),
            ("a\\ b c;", "a\\ b"),
            ("\"\" c;", ""),
        ] {
            let report = checked(&format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\n{line}\n}}\n}}\n"), Vec::new());
            assert_eq!((report.refused, report.error), (true, Some(said(&format!("unknown directive \"{name}\""), "/c/t.conf", 5))), "{line}");
            assert_eq!(report.notes.iter().map(Note::to_string).collect::<Vec<_>>(), [format!("/c/t.conf:5: unknown directive \"{name}\", perhaps from a third-party module")], "{line}");
        }
    }

    #[test]
    fn a_wrong_directive_over_several_lines_is_at_its_first_word_with_and_without_a_later_syntax_error() {
        let error = |text: &str, files| checked(text, files).error.unwrap().to_string();
        let errors = ["", "}\n", "root \"/a;\n", "root /a\n", "http {\n"];
        for (wrong, message) in [
            ("nosuch\n1\n;\n", "unknown directive \"nosuch\""),
            ("nosuch\n1\n{ }\n", "unknown directive \"nosuch\""),
            ("proxy_pass\nhttp://127.0.0.1:1\n;\n", "\"proxy_pass\" directive is not allowed here"),
            ("sendfile\non\noff;\n", "invalid number of arguments in \"sendfile\" directive"),
            ("sendfile\nmaybe\n;\n", "invalid value \"maybe\" in \"sendfile\" directive, it must be \"on\" or \"off\""),
            ("access_log\n/a.log\nnosuch;\n", "unknown log format \"nosuch\""),
        ] {
            for later in errors {
                let inside = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\n{wrong}}}\n}}\n{later}");
                assert_eq!(error(&inside, Vec::new()), format!("{message} in /c/t.conf:5"), "{inside}");
                let text: &'static str = format!("\n{wrong}").leak();
                let including = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\ninclude a.conf;\n}}\n}}\n{later}");
                let line = if message.starts_with("invalid number") { 4 } else { 2 };
                assert_eq!(error(&including, vec![("/c/a.conf", text)]), format!("{message} in /c/a.conf:{line}"), "{wrong} {including}");
            }
            for open in ["", "root \"/a;\n", "root }\n"] {
                let text = format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8080;\n{wrong}{open}");
                assert_eq!(error(&text, Vec::new()), format!("{message} in /c/t.conf:5"), "{text}");
            }
        }
        for later in errors {
            let main = format!("events {{ }}\nnosuch\n1\n;\n{later}");
            assert_eq!(error(&main, Vec::new()), "unknown directive \"nosuch\" in /c/t.conf:2", "{main}");
        }
    }

    #[test]
    fn an_unclosed_lua_block_is_an_unknown_directive_where_its_brace_is() {
        for (text, name, line) in [
            ("events { }\nhttp {\nserver {\nlocation / {\ncontent_by_lua_block {\nngx.say('hi')\n", "content_by_lua_block", 5),
            ("events { }\nhttp {\nserver {\nlocation / {\ncontent_by_lua_block\n{\nngx.say('}')\n", "content_by_lua_block", 6),
            ("events { }\nhttp {\nserver {\nlocation / {\naccess_by_lua_block { f( 'a'..b)\n}\nlocation /x { return 200; }\n}\n}\n", "access_by_lua_block", 5),
            ("events { }\nhttp {\nlog_by_lua_block {\nlocal t = {\n}\nnope;\n}\n", "log_by_lua_block", 3),
        ] {
            let report = checked(text, Vec::new());
            assert_eq!((report.refused, report.error), (true, Some(said(&format!("unknown directive \"{name}\""), "/c/t.conf", line))), "{text:?}");
        }
    }

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIOmISslSmDgyD0kbQPv/fvEM/0TDsalj7YHlTgstZ97S\n-----END PRIVATE KEY-----\n";
    const NO_CERTIFICATE: &str = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";

    fn noted(report: &Report) -> Vec<&str> {
        report.notes.iter().map(|n| n.what.as_str()).filter(|n| !n.starts_with("include \"") && !n.contains("\" not loaded") && !n.contains("\" not resolved")).collect()
    }

    #[test]
    fn what_no_unseen_file_can_complete_is_refused() {
        for (text, message, line) in [
            ("http {\nserver {\nlisten 443 ssl;\n}\n}", NO_CERTIFICATE, 2),
            ("http {\nserver {\nlisten a.example:443 ssl;\n}\n}", NO_CERTIFICATE, 2),
            ("http {\ninclude site.conf;\n}", NO_CERTIFICATE, 1),
            ("include missing.conf;\nhttp {\nserver {\nlisten 443 ssl;\nlocation / {\ninclude missing.conf;\n}\n}\n}", NO_CERTIFICATE, 3),
            ("http {\ninclude missing.conf;\n}\nstream {\nserver {\nlisten 443 ssl;\nreturn a;\n}\n}", NO_CERTIFICATE, 5),
            ("stream {\ninclude missing.conf;\n}\nmail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 993 ssl;\n}\n}", NO_CERTIFICATE, 7),
            ("mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 993 ssl;\nssl_certificate a.crt;\n}\n}", "no \"ssl_certificate_key\" is defined for the \"listen ... ssl\" directive", 4),
            ("http {\nserver {\ninclude missing.conf;\naccess_log a.log main;\n}\n}", "unknown log format \"main\"", 4),
            ("stream {\nserver {\nlisten 9000;\nreturn a;\naccess_log a.log main;\n}\n}", "unknown log format \"main\"", 5),
            ("http {\nserver {\nlisten 80;\naccess_log a.log m;\n}\nlog_format m '$status';\n}", "unknown log format \"m\"", 4),
            ("http {\nserver {\nlisten 80;\nlocation / {\naccess_log a.log m;\n}\n}\nlog_format M '$status';\n}", "unknown log format \"m\"", 5),
            ("http {\nserver {\nlisten 80;\naccess_log a.log m;\n}\ninclude formats.conf;\n}", "unknown log format \"m\"", 4),
            ("stream {\nserver {\nlisten 9000;\nreturn a;\naccess_log a.log m;\n}\nlog_format m '$status';\n}", "unknown log format \"m\"", 5),
            ("stream {\ninclude missing.conf;\nupstream u {\n}\n}", "no servers are inside upstream", 4),
            ("stream {\nserver {\nlisten 9000;\nproxy_pass nosuch;\n}\n}", "no port in upstream \"nosuch\"", 4),
            ("http {\nserver {\nlisten 443 ssl;\nlisten 443 quic;\n}\n}", NO_CERTIFICATE, 2),
            ("stream {\nserver {\nlisten 443 ssl;\nlisten 443 udp;\nreturn a;\n}\n}", NO_CERTIFICATE, 2),
            ("http {\ninclude missing.conf;\nupstream u {\n}\n}", "no servers are inside upstream", 4),
            ("http {\ninclude missing.conf;\nupstream u {\nserver 127.0.0.1:1 backup;\n}\n}", "no servers in upstream \"u\"", 3),
            ("http {\nserver {\nlisten 80;\nproxy_cache z;\nlocation / {\ninclude missing.conf;\n}\n}\n}", "\"proxy_cache\" zone \"z\" is unknown", 9),
        ] {
            let report = checked(&format!("{text}\nevents {{ }}\n"), vec![("/c/site.conf", "server {\nlisten 443 ssl;\n}\n"), ("/c/formats.conf", "log_format m '$status';\n")]);
            let file = if text.contains("site.conf") { "/c/site.conf" } else { "/c/t.conf" };
            assert_eq!((report.refused, &report.error, noted(&report)), (true, &Some(said(message, file, line)), Vec::new()), "{text}");
        }
    }

    #[test]
    fn what_an_unseen_file_or_name_can_complete_is_a_note() {
        for (text, what) in [
            ("server {\nlisten 443 ssl;\n}", NO_CERTIFICATE),
            ("listen 443 ssl;\nlocation / {\n}", NO_CERTIFICATE),
            ("server {\nlisten 80;\naccess_log a.log main;\n}", "unknown log format \"main\", read as \"combined\""),
            ("events { }\nhttp {\ninclude missing.conf;\nserver {\nlisten 443 ssl;\n}\n}", NO_CERTIFICATE),
            ("events { }\nhttp {\nserver {\nlisten 443 ssl;\ninclude missing.conf;\n}\n}", NO_CERTIFICATE),
            ("events { }\nhttp {\ninclude given.conf;\nserver {\nlisten 443 ssl;\n}\n}", NO_CERTIFICATE),
            ("events { }\nhttp {\nserver {\nlisten a.example:443 ssl;\n}\nserver {\nlisten a.example:443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n}\n}", NO_CERTIFICATE),
            ("events { }\nhttp {\ninclude missing.conf;\naccess_log a.log main;\n}", "unknown log format \"main\", read as \"combined\""),
            ("events { } stream {\nserver {\nlisten 443 ssl;\nreturn a;\ninclude missing.conf;\n}\n}", NO_CERTIFICATE),
            ("events { } stream {\ninclude missing.conf;\nserver {\nlisten 9000;\nreturn a;\naccess_log a.log main;\n}\n}", "unknown log format \"main\""),
            ("server {\nlisten 80;\naccess_log a.log m;\n}\nlog_format m '$status';", "unknown log format \"m\", read as \"combined\""),
            ("events { }\nhttp {\ninclude missing.conf;\nserver {\nlisten 80;\naccess_log a.log m;\n}\nlog_format m '$status';\n}", "unknown log format \"m\", read as \"combined\""),
            ("events { } stream {\ninclude missing.conf;\nserver {\nlisten 9000;\nreturn a;\naccess_log a.log m;\n}\nlog_format m '$status';\n}", "unknown log format \"m\""),
            ("events { } stream {\nupstream u {\ninclude missing.conf;\n}\n}", "no servers are inside upstream"),
            ("events { } stream {\ninclude missing.conf;\nserver {\nlisten 9000;\nproxy_pass nosuch;\n}\n}", "no port in upstream \"nosuch\""),
            ("events { } stream {\nserver {\nlisten 9000;\nproxy_pass a.example:9001;\n}\n}", "host not found in upstream \"a.example\""),
            ("events { } stream {\nlog_format tls '$ssl_curve';\nserver {\nlisten 9000;\nreturn a;\naccess_log a.log TLS;\n}\n}", "the value of $ssl_curve is not known: twinx does not provide it"),
            ("events { } mail {\nauth_http 127.0.0.1:1;\ninclude missing.conf;\nserver {\nlisten 993 ssl;\n}\n}", NO_CERTIFICATE),
            ("events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 993 ssl;\nssl_certificate a.crt;\ninclude missing.conf;\n}\n}", "no \"ssl_certificate_key\" is defined for the \"listen ... ssl\" directive"),
            ("events { }\nhttp {\nupstream u {\ninclude missing.conf;\n}\n}", "no servers are inside upstream"),
            ("upstream u {\nserver 127.0.0.1:1 backup;\ninclude missing.conf;\n}", "no servers in upstream \"u\""),
            ("events { }\nhttp {\ninclude missing.conf;\nserver {\nlisten 80;\nproxy_cache z;\n}\n}", "\"proxy_cache\" zone \"z\" is unknown"),
            ("events { }\nhttp {\ninclude missing.conf;\nfastcgi_cache z;\nserver {\nlisten 80;\n}\n}", "\"fastcgi_cache\" zone \"z\" is unknown"),
            ("listen 80;\nscgi_cache z;\nlocation / {\n}", "\"scgi_cache\" zone \"z\" is unknown"),
            ("uwsgi_cache z;\nserver {\nlisten 80;\n}", "\"uwsgi_cache\" zone \"z\" is unknown"),
        ] {
            let report = checked(text, vec![("/c/given.conf", "include missing.conf;\n"), ("/c/a.crt", CERT), ("/c/a.key", KEY)]);
            assert_eq!((report.refused, &report.error, noted(&report)), (false, &None, vec![what]), "{text}");
        }
    }

    #[test]
    fn a_quic_default_server_does_not_decide_the_certificates_of_tcp_servers() {
        let text = "events { }\nhttp {\nserver {\nlisten 443 quic;\nssl_reject_handshake on;\n}\nserver {\nlisten 443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n}\nserver {\nlisten 443 ssl;\nserver_name b;\n}\n}";
        let report = {
            let modules = ["/c/modules/ngx_http_geoip_module.so", "/c/modules/ngx_http_image_filter_module.so", "/c/modules/ngx_http_xslt_filter_module.so", "/c/modules/ngx_stream_geoip_module.so"];
            checked(text, [("/c/a.crt", CERT), ("/c/a.key", KEY)].into_iter().chain(modules.map(|m| (m, MODULE))).collect())
        };
        assert_eq!((report.refused, &report.error, noted(&report)), (false, &None, Vec::<&str>::new()), "{text}");
    }

    #[test]
    fn a_pass_to_a_name_that_an_unseen_upstream_can_hold_is_a_note_when_loading() {
        let loading = |text: &str| check_loading(text.as_bytes(), Path::new("/c/t.conf"), &Mem(Vec::new()), &Literals, &mut |_: conf::ssl::Load, _: &str| Ok(()));
        for text in [
            "server {\nlisten 80;\nlocation / {\nproxy_pass http://backend;\n}\n}",
            "location / {\nfastcgi_pass backend:9000;\n}",
            "events { }\nhttp {\ninclude missing.conf;\nserver {\nlisten 80;\nlocation / {\nproxy_pass http://backend;\n}\n}\n}",
        ] {
            let report = loading(text);
            assert_eq!((report.refused, report.error), (false, None), "{text}");
        }
        let report = loading("events { }\nhttp {\nserver {\nlisten 80;\nlocation / {\nproxy_pass http://backend;\n}\n}\n}");
        assert_eq!((report.refused, report.error), (true, Some(said("host not found in upstream \"backend\"", "/c/t.conf", 6))));
    }

    #[test]
    fn a_mail_server_without_tls_needs_no_certificate_key() {
        for text in [
            "events { } mail {\nauth_http 127.0.0.1:1;\nssl_certificate a.crt;\nserver {\nlisten 143;\nprotocol imap;\n}\n}",
            "events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 143;\nprotocol imap;\nstarttls off;\nssl_certificate a.crt;\n}\n}",
            "events { } mail {\nauth_http 127.0.0.1:1;\nstarttls on;\nssl_certificate a.crt;\nserver {\nlisten 143;\nprotocol imap;\nstarttls off;\nssl_verify_client on;\n}\n}",
        ] {
            let report = checked(text, Vec::new());
            assert_eq!((report.refused, &report.error, noted(&report)), (false, &None, Vec::<&str>::new()), "{text}");
        }
        for (text, mode, line) in [
            ("events { } mail {\nauth_http 127.0.0.1:1;\nssl_certificate a.crt;\nserver {\nlisten 143;\nprotocol imap;\nstarttls on;\n}\n}", "starttls", 7),
            ("events { } mail {\nauth_http 127.0.0.1:1;\nssl_certificate a.crt;\nssl_verify_client on;\nserver {\nlisten 993 ssl;\nprotocol imap;\n}\n}", "listen ... ssl", 6),
        ] {
            let report = checked(text, Vec::new());
            assert_eq!((report.refused, &report.error), (true, &Some(said(&format!("no \"ssl_certificate_key\" is defined for the \"{mode}\" directive"), "/c/t.conf", line))), "{text}");
        }
    }

    #[test]
    fn a_missing_certificate_key_names_the_last_certificate() {
        let of = |cert: &str| format!("no \"ssl_certificate_key\" is defined for certificate \"{cert}\"");
        let certs = "ssl_certificate a.crt;\nssl_certificate b.crt;\nssl_certificate c.crt;\n";
        let key = "ssl_certificate_key a.key;\n";
        let http = |inner: &str| format!("events {{ }}\nhttp {{\nserver {{\nlisten 443 ssl;\n{inner}}}\n}}");
        let stream = |inner: &str| format!("events {{ }}\nstream {{\nserver {{\nlisten 443 ssl;\nreturn a;\n{inner}}}\n}}");
        for text in [http(certs), http(&format!("{certs}{key}")), stream(certs), stream(&format!("{certs}{key}"))] {
            let report = checked(&text, Vec::new());
            assert_eq!((report.refused, report.error.map(|e| e.message)), (true, Some(of("c.crt"))), "{text}");
        }
        let text = http(&format!("{certs}{key}include missing.conf;\n"));
        let report = checked(&text, Vec::new());
        let notes: Vec<_> = report.notes.iter().filter(|n| n.what == of("c.crt")).map(|n| n.at.as_str()).collect();
        assert_eq!((report.refused, notes), (false, vec!["/c/t.conf:7"]), "{text}");
        let old = |text: &str| checked_at("1.18", text).error;
        let ssl_on = format!("{} and the \"ssl\" directive", of("c.crt"));
        assert_eq!(old(&format!("events {{ }}\nhttp {{\nserver {{\nlisten 443;\nssl on;\n{certs}{key}}}\n}}")), Some(said(&ssl_on, "/c/t.conf", 5)));
        assert_eq!(old(&format!("events {{ }}\nmail {{\nauth_http 127.0.0.1:1;\nserver {{\nlisten 993;\nssl on;\n{certs}{key}}}\n}}")), Some(said(&ssl_on, "/c/t.conf", 6)));
    }

    #[test]
    fn a_missing_mail_certificate_key_is_placed_at_the_directive_that_turns_tls_on() {
        let mail = |inner: &str| format!("events {{ }}\nmail {{\nauth_http 127.0.0.1:1;\nserver {{\nprotocol imap;\n{inner}}}\n}}");
        let certs = "ssl_certificate a.crt;\nssl_certificate b.crt;\nssl_certificate c.crt;\n";
        for minor in ["1.18", "1.31"] {
            for (inner, message, line) in [
                ("listen 993 ssl;\nssl_certificate a.crt;\n".to_string(), "no \"ssl_certificate_key\" is defined for the \"listen ... ssl\" directive", 6),
                ("listen 993 ssl;\nlisten 994 ssl;\nlisten 143;\nssl_certificate a.crt;\n".to_string(), "no \"ssl_certificate_key\" is defined for the \"listen ... ssl\" directive", 7),
                ("listen 993 ssl;\nlisten 994 ssl;\n".to_string(), NO_CERTIFICATE, 7),
                (format!("{certs}listen 143;\nstarttls on;\n"), "no \"ssl_certificate_key\" is defined for the \"starttls\" directive", 10),
                (format!("{certs}ssl_certificate_key a.key;\nlisten 993 ssl;\n"), "no \"ssl_certificate_key\" is defined for certificate \"c.crt\" and the \"listen ... ssl\" directive", 10),
                (format!("{certs}ssl_certificate_key a.key;\nlisten 143;\nstarttls only;\n"), "no \"ssl_certificate_key\" is defined for certificate \"c.crt\" and the \"starttls\" directive", 11),
            ] {
                let text = mail(&inner);
                assert_eq!(checked_at(minor, &text).error, Some(said(message, "/c/t.conf", line)), "{minor} {text}");
            }
        }
    }

    #[test]
    fn a_certificate_key_is_missing_for_sure_only_when_no_unread_file_can_hold_it() {
        let what = "no \"ssl_certificate_key\" is defined for certificate \"a.crt\"";
        for (text, at) in [
            ("events { }\nhttp {\nserver {\nlisten 443 ssl;\nssl_certificate a.crt;\nlocation / {\ninclude missing.conf;\n}\n}\n}", None),
            ("events { } stream {\nserver {\nlisten 443 ssl;\nreturn a;\nssl_certificate a.crt;\n}\n}", None),
            ("events { }\nhttp {\ninclude missing.conf;\nserver {\nlisten 443 ssl;\nssl_certificate a.crt;\n}\n}", Some("/c/t.conf:6")),
            ("events { }\nhttp {\nssl_certificate a.crt;\nserver {\nlisten 443 ssl;\ninclude missing.conf;\n}\nserver {\nlisten 8443 ssl;\n}\n}", None),
            ("listen 443 ssl;\nssl_certificate a.crt;\nlocation / {\n}", Some("/c/t.conf:2")),
            ("events { } stream {\ninclude missing.conf;\nserver {\nlisten 443 ssl;\nreturn a;\nssl_certificate a.crt;\n}\n}", Some("/c/t.conf:6")),
        ] {
            let report = checked(text, Vec::new());
            let notes: Vec<String> = report.notes.iter().filter(|n| n.what == what).map(|n| n.at.clone()).collect();
            match at {
                None => assert_eq!((report.refused, report.error.map(|e| e.message), notes), (true, Some(what.to_string()), Vec::new()), "{text}"),
                Some(at) => assert_eq!((report.refused, report.error, notes), (false, None, vec![at.to_string()]), "{text}"),
            }
        }
    }

    #[test]
    fn an_unread_include_counts_only_for_the_block_it_stands_in() {
        let keyless = "no \"ssl_certificate_key\" is defined for certificate \"a.crt\"";
        let mail_keyless = "no \"ssl_certificate_key\" is defined for the \"listen ... ssl\" directive";
        let ssl_on = "no \"ssl_certificate\" is defined for the \"ssl\" directive";
        let empty = "no servers are inside upstream";
        for (minor, text, what, refused) in [
            ("1.30", "http { ssl_certificate a.crt; server { listen 443 ssl; include missing.conf; } server { listen 8443 ssl; } }", keyless, true),
            ("1.30", "http { ssl_certificate a.crt; server { listen 443 ssl; } server { listen 8443 ssl; include missing.conf; } }", keyless, true),
            ("1.30", "http { ssl_certificate a.crt; include given.conf; server { listen 8443 ssl; } }", keyless, true),
            ("1.30", "http { server { listen 443 ssl; ssl_certificate b.crt; include missing.conf; } server { listen 8443 ssl; ssl_certificate a.crt; } }", keyless, true),
            ("1.30", "http { ssl_certificate a.crt; include missing.conf; server { listen 443 ssl; } server { listen 8443 ssl; } }", keyless, false),
            ("1.30", "http { ssl_certificate a.crt; server { listen 443 ssl; include missing.conf; } }", keyless, false),
            ("1.30", "http { ssl_certificate a.crt; server { listen 443 ssl; include missing.conf; } server { listen 8443 ssl; include missing.conf; } }", keyless, false),
            ("1.30", "http { server { listen 80; include missing.conf; } server { listen 443 ssl; } }", NO_CERTIFICATE, false),
            ("1.30", "http { server { listen 80; include missing.conf; } server { listen 443 ssl default_server; } }", NO_CERTIFICATE, true),
            ("1.30", "http { server { listen 80; } server { listen 443 ssl default_server; include missing.conf; } }", NO_CERTIFICATE, false),
            ("1.30", "http { server { listen 443 ssl default_server; ssl_reject_handshake on; include missing.conf; } server { listen 443 ssl; server_name b; } }", NO_CERTIFICATE, false),
            ("1.18", "http { server { listen 80; include missing.conf; } server { listen 443; ssl on; } }", ssl_on, true),
            ("1.18", "http { server { listen 80; } server { listen 443; ssl on; include missing.conf; } }", ssl_on, false),
            ("1.30", "http { upstream a { include missing.conf; } upstream b { } }", empty, true),
            ("1.30", "stream { upstream a { include missing.conf; } upstream b { } }", empty, true),
            ("1.30", "stream { ssl_certificate a.crt; server { listen 443 ssl; return a; include missing.conf; } server { listen 8443 ssl; return a; } }", keyless, true),
            ("1.30", "stream { server { listen 80; return a; include missing.conf; } server { listen 443 ssl; return a; } }", NO_CERTIFICATE, false),
            ("1.30", "stream { server { listen 80; return a; include missing.conf; } server { listen 443 ssl default_server; return a; } }", NO_CERTIFICATE, true),
            ("1.24", "stream { server { listen 80; return a; include missing.conf; } server { listen 443 ssl; return a; } }", NO_CERTIFICATE, true),
            ("1.30", "mail { auth_http 127.0.0.1:1; ssl_certificate a.crt; server { listen 993 ssl; include missing.conf; } server { listen 995 ssl; } }", mail_keyless, true),
            ("1.30", "mail { auth_http 127.0.0.1:1; server { listen 993 ssl; include missing.conf; } server { listen 995 ssl; } }", NO_CERTIFICATE, true),
        ] {
            let text = format!("events {{ }} {text}");
            let given = vec![("/c/given.conf", "server { listen 443 ssl; include missing.conf; }")];
            let report = crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || checked(&text, given));
            let listed = report.notes.iter().any(|n| n.what == what);
            assert_eq!((report.refused, report.error.map(|e| e.message)), (refused, refused.then(|| what.to_string())), "{minor} {text}");
            assert!(refused || listed, "{minor} {text}");
        }
    }

    #[test]
    fn a_certain_missing_certificate_in_stream_is_refused_after_an_uncertain_one() {
        let text = "events { } stream {\nserver {\nlisten 443 ssl;\nreturn a;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n}\nserver {\nlisten 443 udp default_server;\nlisten 443 ssl;\nserver_name b;\nreturn a;\n}\nserver {\nlisten 8443 ssl;\nreturn a;\n}\n}";
        let report = checked(text, Vec::new());
        assert_eq!((report.refused, report.error), (true, Some(said(NO_CERTIFICATE, "/c/t.conf", 14))));
        assert_eq!(report.notes.iter().filter(|n| n.what == NO_CERTIFICATE).count(), 0);
    }

    #[test]
    fn a_udp_default_server_does_not_decide_the_certificates_of_tcp_servers() {
        let text = "events { } stream {\nserver {\nlisten 443 ssl;\nreturn a;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n}\nserver {\nlisten 443 udp default_server;\nlisten 443 ssl;\nserver_name b;\nreturn a;\n}\n}";
        let report = checked(text, Vec::new());
        assert_eq!((report.refused, report.error), (false, None));
        assert_eq!(report.notes.iter().filter(|n| n.what == NO_CERTIFICATE).count(), 0);
        let text = "events { } stream {\nserver {\nlisten 443 udp default_server;\nreturn a;\n}\nserver {\nlisten 443 ssl default_server;\nreturn a;\n}\n}";
        let report = checked(text, Vec::new());
        assert_eq!((report.refused, report.error), (true, Some(said(NO_CERTIFICATE, "/c/t.conf", 6))));
    }

    #[test]
    fn log_formats_are_found_without_case() {
        for text in [
            "events { }\nhttp {\nlog_format Main '$uri';\naccess_log a.log main;\naccess_log b.log COMBINED;\n}",
            "events { }\nhttp {\nlog_format main '$uri $ssl_curve $ssl_sigalg';\naccess_log a.log Main;\n}",
            "events { } stream {\nlog_format Main '$status';\naccess_log a.log main;\n}",
        ] {
            let report = checked(text, Vec::new());
            assert_eq!((report.refused, &report.error), (false, &None), "{text}");
            assert!(!noted(&report).iter().any(|n| n.starts_with("unknown log format")), "{text}");
        }
    }

    #[test]
    fn only_log_formats_before_the_access_log_count() {
        for text in [
            "events { }\nhttp {\ninclude formats.conf;\nlog_format Early '$uri';\nserver {\nlisten 80;\naccess_log a.log M;\naccess_log b.log early;\naccess_log c.log combined;\n}\nlog_format early '$status';\nlog_format Combined '$status';\n}",
            "stream {\nserver {\nlisten 9000;\nreturn a;\n}\nlog_format m '$status';\n}\nevents { }\nhttp {\nlog_format m '$uri';\naccess_log a.log m;\nserver {\nlisten 80;\naccess_log b.log m;\n}\n}",
            "events { } stream {\ninclude formats.conf;\nserver {\nlisten 9000;\nreturn a;\naccess_log a.log M;\n}\nlog_format M '$status';\n}",
        ] {
            let report = checked(text, vec![("/c/formats.conf", "log_format m '$status';\n")]);
            assert_eq!((report.refused, &report.error), (false, &None), "{text}");
            assert!(!noted(&report).iter().any(|n| n.starts_with("unknown log format")), "{text}");
        }
    }

    #[test]
    fn a_mail_certificate_needs_no_key_without_tls() {
        let report = checked("events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 143;\nssl_certificate a.crt;\n}\n}", Vec::new());
        assert_eq!((report.refused, &report.error, noted(&report)), (false, &None, Vec::new()));
    }

    #[test]
    fn a_configuration_that_is_refused_for_its_certificate_is_still_accepted_to_explain() {
        let text = b"events { }\nhttp {\nserver {\nlisten 443 ssl;\n}\n}\n";
        let analysis = analyze(text, Path::new("/c/t.conf"), &Mem(Vec::new()), &Literals, conf::accept);
        assert_eq!(analysis.answer.map(|a| a.config.servers.len()).map_err(|r| r.error), Ok(1));
        assert_eq!(analysis.notes.iter().map(Note::to_string).collect::<Vec<_>>(), [format!("/c/t.conf:3: {NO_CERTIFICATE}")]);
    }

    #[test]
    fn warnings_ignored_parameters_and_conflicts_do_not_refuse() {
        let report = checked("server {\nlisten 127.0.0.1:8080 http2 accept_filter=x;\nserver_name a;\n}\nserver {\nlisten 127.0.0.1:8080;\nserver_name a;\n}\n", Vec::new());
        assert_eq!(report.error, None);
        assert_eq!(report.warnings, [said("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead", "/c/t.conf", 2)]);
        assert_eq!(report.ignored, [said("accept filters \"accept_filter=x\" are not supported on this platform, ignored", "/c/t.conf", 2)]);
        assert_eq!(report.conflicts, [Said::from("conflicting server name \"a\" on 127.0.0.1:8080, ignored".to_string())]);
        assert!(!report.refused);
    }

    fn started(version: &str, workers: usize) -> Vec<Said> {
        let mut lines = vec!["using the \"epoll\" event method".to_string(), format!("nginx/{version}"), "start worker processes".to_string()];
        lines.extend(vec!["start worker process <pid>".to_string(); workers]);
        lines.into_iter().map(Said::from).collect()
    }

    #[test]
    fn the_start_list_holds_no_worker_lines_when_master_process_is_off() {
        let start = |text: &str| checked(text, Vec::new()).start;
        assert_eq!(start("events { }\n"), started("1.30.6", 1));
        assert_eq!(start("master_process on;\nevents { }\n"), started("1.30.6", 1));
        for off in ["off", "OFF"] {
            assert_eq!(start(&format!("master_process {off};\nworker_processes 3;\nevents {{ }}\n")), started("1.30.6", 0)[..2]);
        }
        assert_eq!(start("events { }\nhttp {\nproxy_timeout 1s;\n}\n"), Vec::<Said>::new());
    }

    #[test]
    fn the_start_list_begins_with_the_binary_geo_bases_in_use() {
        let start = |module: &str, time: i64, listens: &str| {
            let files = Timed(vec![("/c/r.conf", b"10.0.0.0-10.0.0.255 t;\n".to_vec(), 100), ("/c/r.conf.bin", geo_base(&[], 0), time)]);
            let geo = |name: &str| format!("geo ${name} {{\nranges;\ninclude r.conf;\n}}\n");
            let text = format!("events {{ }}\n{module} {{\n{}{}{listens}}}\n", geo("a"), geo("b"));
            check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Literals).start
        };
        let using = |line: u64| said("using binary geo range base \"/c/r.conf.bin\"", "/c/t.conf", line);
        for module in ["http", "stream"] {
            assert_eq!(start(module, 100, ""), [vec![using(5), using(9)], started("1.30.6", 1)].concat(), "{module}");
            assert_eq!(start(module, 99, ""), started("1.30.6", 1), "{module}");
            assert_eq!(start(module, 100, "unknown;\n"), Vec::<Said>::new(), "{module}");
        }
        let clash = start("stream", 100, "server { listen 9000; return a; }\nserver { listen 127.0.0.1:9000 bind; return a; }\n");
        assert_eq!(clash[..2], [using(5), using(9)]);
        assert_eq!(clash.last().map(|s| s.message.as_str()), Some("still could not bind()"));
    }

    #[test]
    fn two_listens_the_kernel_refuses_together_are_the_whole_start_list() {
        let start = |text: &str| {
            let report = checked(&format!("worker_processes 2;\nevents {{ }}\n{text}\n"), Vec::new());
            assert_eq!(report.error, None, "{text}");
            report.start
        };
        let servers = |listens: &[&str], rest: &str| listens.iter().map(|l| format!("server {{ listen {l}; {rest} }}\n")).collect::<String>();
        let stream = |listens: &[&str]| format!("stream {{\n{}}}\n", servers(listens, "return a;"));
        let http = |listens: &[&str]| format!("http {{\n{}}}\n", servers(listens, ""));
        let mail = |listens: &[&str]| format!("mail {{\nauth_http 127.0.0.1:1;\n{}}}\n", servers(listens, "protocol imap;"));
        let refused = |round: &[&str]| {
            let round: Vec<String> = round.iter().map(|a| format!("bind() to {a} failed (98: Address already in use)")).chain(["try again to bind() after 500ms".to_string()]).collect();
            vec![round; 5].concat().into_iter().chain(["still could not bind()".to_string()]).map(Said::from).collect::<Vec<_>>()
        };
        for (text, round) in [
            (stream(&["localhost:9000 bind", "*:9000 bind"]), &["0.0.0.0:9000"][..]),
            (stream(&["9000", "127.0.0.1:9000 bind"]), &["0.0.0.0:9000"]),
            (stream(&["127.0.0.1:9000 bind", "127.0.0.2:9000 bind", "9000"]), &["0.0.0.0:9000"]),
            (stream(&["127.0.0.1:9000 reuseport", "9000"]), &["0.0.0.0:9000"]),
            (stream(&["127.0.0.1:9000 bind", "9000 reuseport"]), &["0.0.0.0:9000", "0.0.0.0:9000"]),
            (stream(&["9000", "[::]:9000 ipv6only=off"]), &["[::]:9000"]),
            (http(&["127.0.0.1:9000 bind", "9000"]), &["0.0.0.0:9000"]),
            (http(&["127.0.0.1:9000 backlog=5", "9000"]), &["0.0.0.0:9000"]),
            (http(&["127.0.0.1:9000-9001 bind", "9000-9001"]), &["0.0.0.0:9000", "0.0.0.0:9001"]),
            (mail(&["127.0.0.1:9000 bind", "9000"]), &["0.0.0.0:9000"]),
            (http(&["9000"]) + &stream(&["9000"]), &["0.0.0.0:9000"]),
            (stream(&["9000"]) + &http(&["127.0.0.1:9000"]), &["127.0.0.1:9000"]),
            (http(&["unix:/tmp/a.sock"]) + &stream(&["unix:/tmp/a.sock"]), &["unix:/tmp/a.sock"]),
            (format!("master_process off;\n{}", stream(&["127.0.0.1:9000 bind", "9000 reuseport"])), &["0.0.0.0:9000"]),
        ] {
            assert_eq!(start(&text), refused(round), "{text}");
        }
        for text in [
            stream(&["127.0.0.1:9000", "9000 bind"]),
            stream(&["127.0.0.1:9000 bind", "127.0.0.2:9000 bind"]),
            stream(&["127.0.0.1:9000 udp bind", "9000 udp"]),
            stream(&["127.0.0.1:9000 reuseport", "9000 reuseport"]),
            stream(&["9000", "[::]:9000"]),
            stream(&["a.example:9000 bind", "9000"]),
            http(&["localhost:9000 default_server", "*:9000 default_server"]),
            http(&["9000 reuseport"]) + &stream(&["9000 reuseport"]),
            http(&["9000"]) + &stream(&["9000 udp"]),
        ] {
            assert_eq!(start(&text), started("1.30.6", 2), "{text}");
        }
    }

    struct Controlled<'a>(&'a Mem);

    impl crate::host::Host for Controlled<'_> {
        fn control_api(&self) -> bool { true }
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { Literals.trial_map(size) }
        fn files(&self) -> &dyn Files { self.0 }
    }

    #[test]
    fn the_start_list_has_the_control_api_warning_without_a_master_process_from_1_31() {
        let files = Mem(Vec::new());
        let start = |minor: &str, master: &str| {
            let text = format!("master_process {master};\nevents {{ }}\n");
            let report = crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Controlled(&files)));
            report.start.into_iter().skip(2).map(|s| s.message).collect::<Vec<_>>()
        };
        for v in crate::nginx_version::VERSIONS {
            let warning: &[&str] = if v.minor == "1.31" { &["control API unavailable in single process mode"] } else { &[] };
            assert_eq!(start(v.minor, "off"), warning, "{}", v.minor);
            assert_eq!(start(v.minor, "on"), ["start worker processes", "start worker process <pid>"], "{}", v.minor);
        }
        assert_eq!(checked_at("1.31", "master_process off;\nevents { }\n").start.len(), 2);
    }

    #[test]
    fn the_start_list_has_the_stream_upstream_names_no_query_can_carry_after_the_http_ones_from_1_27() {
        let http = "http {\nresolver 127.0.0.1;\nupstream a {\nzone a 64k;\nserver h..example.com:81 resolve;\n}\n}\n";
        let stream = "stream {\nresolver 127.0.0.1;\nupstream b {\nzone b 64k;\nserver Third..example.com:81 backup resolve;\nserver First..example.com:81 resolve;\nserver ok.example.com:81 resolve;\nserver second..example.com service=dns resolve;\n}\nserver {\nlisten 9000;\nproxy_pass b;\n}\n}\n";
        let named = |names: &[&str]| names.iter().map(|n| format!("{n} could not be resolved (3: Host not found)")).collect::<Vec<_>>();
        let of_http = named(&["h..example.com"]);
        let of_stream = named(&["first..example.com", "service dns of second..example.com", "third..example.com"]);
        let both = [of_http.clone(), of_stream.clone()].concat();
        let start = |minor: &str, text: &str| {
            let report = checked_at(minor, text);
            (report.error.is_some(), report.start.into_iter().map(|s| s.message).skip(2).collect::<Vec<_>>())
        };
        for v in crate::nginx_version::VERSIONS {
            for (blocks, lines) in [(stream.to_string(), &of_stream), (format!("{http}{stream}"), &both), (format!("{stream}{http}"), &both)] {
                let two = start(v.minor, &format!("worker_processes 2;\nevents {{ }}\n{blocks}"));
                let single = start(v.minor, &format!("master_process off;\nevents {{ }}\n{blocks}"));
                if v.number() < (1, 27) {
                    assert_eq!((two, single), ((true, Vec::new()), (true, Vec::new())), "{} {blocks}", v.minor);
                    continue;
                }
                let worker = "start worker process <pid>".to_string();
                let want = [vec!["start worker processes".to_string(), worker.clone()], lines.clone(), vec![worker]].concat();
                assert_eq!((two, single), ((false, want), (false, lines.clone())), "{} {blocks}", v.minor);
            }
        }
    }

    struct Occupied<'a>(&'a Mem, &'a [u16]);

    impl crate::host::Host for Occupied<'_> {
        fn taken(&self) -> &[u16] { self.1 }
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { Literals.trial_map(size) }
        fn files(&self) -> &dyn Files { self.0 }
    }

    #[test]
    fn the_start_list_ends_at_a_port_another_process_holds() {
        let files = Mem(Vec::new());
        let start = |taken: &[u16], listens: &str| {
            let text = format!("worker_processes 2;\nevents {{ }}\nhttp {{ server {{ {listens} ssl_reject_handshake on; }} }}\n");
            check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Occupied(&files, taken)).start
        };
        let refused = |round: &[&str]| {
            let round: Vec<String> = round.iter().map(|a| format!("bind() to {a} failed (98: Address already in use)")).chain(["try again to bind() after 500ms".to_string()]).collect();
            vec![round; 5].concat().into_iter().chain(["still could not bind()".to_string()]).map(Said::from).collect::<Vec<_>>()
        };
        for (taken, listens, round) in [
            (&[8080][..], "listen 8080;", &["0.0.0.0:8080"][..]),
            (&[8080], "listen 127.0.0.1:8080; listen 8081;", &["127.0.0.1:8080"]),
            (&[8080], "listen 8080 reuseport;", &["0.0.0.0:8080", "0.0.0.0:8080"]),
            (&[8080], "listen [::]:8080 ipv6only=off;", &["[::]:8080"]),
            (&[8080], "listen [::]:8080 ssl ipv6only=off; listen [::]:8080 quic;", &["[::]:8080"]),
            (&[8080, 8081], "listen 8080; listen 8081;", &["0.0.0.0:8080", "0.0.0.0:8081"]),
        ] {
            assert_eq!(start(taken, listens), refused(round), "{listens}");
        }
        for (taken, listens) in [(&[][..], "listen 8080;"), (&[8081], "listen 8080;"), (&[8080], "listen [::]:8080;"), (&[8080], "listen 8080 quic;"), (&[8080], "listen [::]:8080 ssl; listen [::]:8080 quic ipv6only=off;"), (&[8080], "listen unix:/tmp/a.sock;")] {
            assert_eq!(start(taken, listens), started("1.30.6", 2), "{listens}");
        }
    }

    struct Unprivileged<'a>(&'a Mem);

    impl crate::host::Host for Unprivileged<'_> {
        fn bpf(&self) -> bool { false }
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { Literals.trial_map(size) }
        fn files(&self) -> &dyn Files { self.0 }
    }

    #[test]
    fn the_start_list_ends_at_the_bpf_map_without_the_right_to_make_one() {
        let files = Mem(Vec::new());
        let text = |bpf: &str, listens: &str| format!("worker_processes 2;\n{bpf}\nevents {{ }}\nhttp {{ server {{ ssl_reject_handshake on; {listens} }} }}\n");
        let start = |text: &str| check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Unprivileged(&files)).start;
        let messages = |text: &str| start(text).into_iter().map(|s| s.message).collect::<Vec<_>>();
        let refused = ["failed to create BPF map (1: Operation not permitted)", "ngx_quic_bpf_module failed to initialize, check limits"];
        for listens in ["listen 8080 quic reuseport;", "listen 8080 quic reuseport; listen 8081 quic reuseport;"] {
            let on = text("quic_bpf on;", listens);
            assert_eq!(messages(&on), refused, "{listens}");
            assert_eq!(checked(&on, Vec::new()).start, started("1.30.6", 2), "{listens}");
        }
        for (bpf, listens) in [("quic_bpf on;", "listen 8080 quic;"), ("quic_bpf on;", "listen 8080 quic; listen 8080 ssl reuseport;"), ("quic_bpf off;", "listen 8080 quic reuseport;"), ("", "listen 8080 quic reuseport;")] {
            assert_eq!(start(&text(bpf, listens)), started("1.30.6", 2), "{bpf} {listens}");
        }
        let clash = messages(&text("quic_bpf on;", "listen 8080 quic reuseport; listen 127.0.0.1:9000 bind; listen 9000;"));
        assert_eq!(clash.last().map(String::as_str), Some("still could not bind()"));
    }

    #[test]
    fn the_start_list_has_the_bpf_failure_only_from_1_25() {
        let files = Mem(Vec::new());
        let at = |minor: &str, text: &str| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Unprivileged(&files)));
        let text = |bpf: &str, listen: &str| format!("{bpf}\nevents {{ }}\nhttp {{\nserver {{\nlisten {listen};\nssl_reject_handshake on;\n}}\n}}\n");
        let steered = text("quic_bpf on;", "8080 quic reuseport");
        for v in crate::nginx_version::VERSIONS {
            let report = at(v.minor, &steered);
            let start: Vec<_> = report.start.iter().map(|s| s.message.as_str()).collect();
            if v.number() < (1, 25) {
                assert_eq!(report.error, Some(said("unknown directive \"quic_bpf\"", "/c/t.conf", 1)), "{}", v.minor);
                assert!(start.is_empty(), "{}", v.minor);
            } else {
                assert_eq!(report.error, None, "{}", v.minor);
                assert_eq!(start, ["failed to create BPF map (1: Operation not permitted)", "ngx_quic_bpf_module failed to initialize, check limits"], "{}", v.minor);
            }
        }
        let quic = text("", "8080 quic reuseport");
        let refused = at("1.24", &quic);
        assert_eq!(refused.error, Some(said("invalid parameter \"quic\"", "/c/t.conf", 5)));
        assert!(refused.start.is_empty());
        assert_eq!(at("1.25", &quic).start, started(crate::nginx_version::NginxVersion::find("1.25").unwrap().tag.trim_start_matches("release-"), 1));
    }

    #[test]
    fn the_start_list_has_a_line_for_each_worker() {
        let start = |text: &str| checked(text, Vec::new()).start;
        for (n, workers) in [("0", 0), ("1", 1), ("3", 3), ("1024", 1024), ("4000000000", 1024)] {
            assert_eq!(start(&format!("worker_processes {n};\nevents {{ }}\n")), started("1.30.6", workers), "{n}");
        }
        let files = Mem(Vec::new());
        for cpus in [1, 4] {
            let report = check(b"worker_processes auto;\nevents { }\n", Path::new("/c/t.conf"), &files, &Holding(&files, cpus));
            assert_eq!(report.start, started("1.30.6", cpus), "{cpus}");
        }
    }

    #[test]
    fn the_start_list_names_the_cpus_of_each_worker() {
        let files = Mem(Vec::new());
        let start = |cpus: usize, text: &str| {
            let report = check(format!("{text}\nevents {{ }}\n").as_bytes(), Path::new("/c/t.conf"), &files, &Holding(&files, cpus));
            assert_eq!(report.error, None, "{text}");
            report.start.into_iter().skip(3).map(|s| s.message).collect::<Vec<_>>()
        };
        let lines = |workers: &[(&[usize], bool)]| {
            let mut lines = Vec::new();
            for (cpus, failed) in workers {
                lines.push("start worker process <pid>".to_string());
                lines.extend(cpus.iter().map(|c| format!("sched_setaffinity(): using cpu #{c}")));
                if *failed { lines.push("sched_setaffinity() failed (22: Invalid argument)".to_string()) }
            }
            lines
        };
        type Workers<'a> = &'a [(&'a [usize], bool)];
        let cases: [(usize, &str, Workers); 12] = [
            (2, "worker_processes auto;\nworker_cpu_affinity auto;", &[(&[0], false), (&[1], false)]),
            (2, "worker_processes 3;\nworker_cpu_affinity auto;", &[(&[0], false), (&[1], false), (&[0], false)]),
            (4, "worker_processes 3;\nworker_cpu_affinity auto 1010;", &[(&[1], false), (&[3], false), (&[1], false)]),
            (2, "worker_processes 2;\nworker_cpu_affinity auto 1010;", &[(&[1], false), (&[3], true)]),
            (2, "worker_cpu_affinity auto 00;", &[(&[], false)]),
            (4, "worker_processes 2;\nworker_cpu_affinity 0101 1010;", &[(&[0, 2], false), (&[1, 3], false)]),
            (2, "worker_processes 3;\nworker_cpu_affinity 01 10;", &[(&[0], false), (&[1], false), (&[1], false)]),
            (2, "worker_cpu_affinity 0110;", &[(&[1, 2], false)]),
            (2, "worker_cpu_affinity 1100;", &[(&[2, 3], true)]),
            (2, "worker_cpu_affinity 00;", &[(&[], true)]),
            (2, "worker_processes 0;\nworker_cpu_affinity 01;", &[]),
            (2, "worker_processes 2;", &[(&[], false), (&[], false)]),
        ];
        for (cpus, text, workers) in cases { assert_eq!(start(cpus, text), lines(workers), "{cpus} {text}") }
        assert_eq!(start(2, "master_process off;\nworker_cpu_affinity auto;"), Vec::<String>::new());
    }

    #[test]
    fn the_start_list_ends_with_the_cache_manager_and_loader_when_a_cache_path_is_set() {
        let start = |text: &str| checked(text, Vec::new()).start;
        let cached = |workers: usize, helpers: usize| {
            let mut lines = started("1.30.6", workers);
            lines.extend(["start cache manager process <pid>", "start cache loader process <pid>"][..helpers].iter().map(|l| Said::from(l.to_string())));
            lines
        };
        for name in CACHE_PATHS {
            let path = format!("{name} /tmp/c keys_zone=z:1m;\n");
            assert_eq!(start(&format!("worker_processes 2;\nevents {{ }}\nhttp {{\n{path}}}\n")), cached(2, 2), "{name}");
            assert_eq!(start(&format!("master_process off;\nevents {{ }}\nhttp {{\n{path}}}\n")), started("1.30.6", 0)[..2], "{name}");
        }
        let path = "proxy_cache_path /tmp/c keys_zone=z:1m;\n";
        assert_eq!(start(&format!("events {{ }}\nhttp {{\n{path}fastcgi_cache_path /tmp/d keys_zone=y:1m;\n}}\n")), cached(1, 2));
        assert_eq!(checked("events { }\nhttp {\ninclude a.conf;\n}\n", vec![("/c/a.conf", path)]).start, cached(1, 2));
        assert_eq!(start(&format!("{path}server {{\nlisten 127.0.0.1:8080;\n}}\n")), cached(1, 2));
        assert_eq!(start("events { }\nhttp {\nproxy_temp_path /tmp/t;\n}\n"), cached(1, 0));
        for (workers, helpers) in [(1022, 2), (1023, 1), (1024, 0)] {
            assert_eq!(start(&format!("worker_processes {workers};\nevents {{ }}\nhttp {{\n{path}}}\n")), cached(workers, helpers), "{workers}");
        }
    }

    #[test]
    fn the_start_list_names_the_event_method_and_the_chosen_version() {
        assert_eq!(checked("events {\nuse epoll;\n}\n", Vec::new()).start, started("1.30.6", 1));
        for v in crate::nginx_version::VERSIONS {
            assert_eq!(checked_at(v.minor, "events { }\n").start, started(v.tag.strip_prefix("release-").unwrap(), 1), "{}", v.minor);
        }
    }

    const MODULE: &str = "\x7fELF\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    pub(crate) fn checked_at(minor: &str, text: &str) -> Report {
        let modules = ["/c/modules/ngx_http_geoip_module.so", "/c/modules/ngx_http_image_filter_module.so", "/c/modules/ngx_http_xslt_filter_module.so", "/c/modules/ngx_stream_geoip_module.so"];
        let files = [("/c/a.crt", CERT), ("/c/a.key", KEY)].into_iter().chain(modules.map(|m| (m, MODULE))).collect();
        crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || checked(text, files))
    }

    struct Unknowing<'a>(&'a dyn crate::config::Files);

    impl crate::host::Host for Unknowing<'_> {
        fn root(&self) -> bool { false }
        fn cpus(&self) -> usize { 1 }
        fn page_size(&self) -> u64 { 4096 }
        fn cacheline(&self) -> u64 { 64 }
        fn hostname(&self) -> Option<String> { None }
        fn user(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::NotFound.into()) }
        fn group(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::NotFound.into()) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<core::net::IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { crate::host::sized_only(size) }
        fn files(&self) -> &dyn crate::config::Files { self.0 }
    }

    const ALL: [Context; 15] = [
        Context::Main, Context::Any, Context::Events, Context::Http, Context::HttpServer, Context::HttpLocation, Context::HttpUpstream, Context::HttpServerIf,
        Context::HttpLocationIf, Context::HttpLimitExcept, Context::Stream, Context::StreamServer, Context::StreamUpstream, Context::Mail, Context::MailServer,
    ];

    fn holding(ctx: Context, line: &str, beside: bool) -> String {
        let listen = if beside { "listen 8443 ssl;" } else { "" };
        let tls = if beside { "server { listen 8444 ssl; }" } else { "" };
        let http = |inside: String| format!("events {{ }}\nhttp {{ {inside} }}\n");
        let server = |inside: String| http(format!("server {{ {listen} {inside} }}"));
        let location = |inside: String| server(format!("location / {{ {inside} }}"));
        let stream = |inside: String| format!("events {{ }}\nstream {{ {inside} }}\n");
        let mail = |inside: String| format!("events {{ }}\nmail {{ {inside} }}\n");
        match ctx {
            Context::Main | Context::Any => format!("{line}\nevents {{ }}\nhttp {{ {tls} }}\n"),
            Context::Events => format!("events {{ {line} }}\nhttp {{ {tls} }}\n"),
            Context::Http => http(format!("{line} {tls}")),
            Context::HttpServer => server(line.into()),
            Context::HttpLocation => location(line.into()),
            Context::HttpUpstream => http(format!("upstream u {{ server 127.0.0.1; {line} }} {tls}")),
            Context::HttpServerIf => server(format!("if ($host) {{ {line} }}")),
            Context::HttpLocationIf => location(format!("if ($host) {{ {line} }}")),
            Context::HttpLimitExcept => location(format!("limit_except GET {{ {line} }}")),
            Context::Stream => stream(format!("{line} {tls}")),
            Context::StreamServer => stream(format!("server {{ {listen} {line} }}")),
            Context::StreamUpstream => stream(format!("upstream u {{ server 127.0.0.1:1; {line} }} {tls}")),
            Context::Mail => mail(format!("{line} {tls}")),
            Context::MailServer => mail(format!("server {{ {listen} {line} }}")),
        }
    }

    const SURROUNDING: [&str; 12] = ["events", "http", "if", "include", "limit_except", "listen", "load_module", "location", "mail", "server", "stream", "upstream"];

    fn knowing_only(version: &'static crate::nginx_version::NginxVersion, name: &str) -> &'static crate::nginx_version::NginxVersion {
        use crate::nginx_directives::Directive;
        if !version.directives.iter().any(|d| d.name == name) { return version }
        let kept = version.directives.iter().filter(|d| d.name == name || SURROUNDING.contains(&d.name));
        let directives: Vec<_> = kept.map(|&Directive { name, module, contexts, args, block }| Directive { name, module, contexts, args, block }).collect();
        Box::leak(Box::new(crate::nginx_version::NginxVersion { directives: directives.leak(), ..*version }))
    }

    #[test]
    fn no_directive_makes_the_check_panic_by_its_argument_count() {
        let modules = ["http_geoip", "http_image_filter", "http_xslt_filter", "stream_geoip"];
        let load: String = modules.iter().map(|m| format!("load_module modules/ngx_{m}_module.so;\n")).collect();
        let paths = ["/c/modules/ngx_http_geoip_module.so", "/c/modules/ngx_http_image_filter_module.so", "/c/modules/ngx_http_xslt_filter_module.so", "/c/modules/ngx_stream_geoip_module.so"];
        let sweep = |minor: &'static str| {
            let version = crate::nginx_version::NginxVersion::find(minor).unwrap();
            let nginx = version.directives.iter().map(|d| (d.name, d.contexts, d.block));
            let twinx = crate::twinx_directives::TWINX_DIRECTIVES.iter().map(|d| (d.0, d.1, d.4));
            let known: std::collections::BTreeSet<_> = nginx.chain(twinx).flat_map(|(name, contexts, block)| contexts.iter().map(move |&c| (name, format!("{c:?}"), block))).collect();
            let context = |shown: &str| ALL.into_iter().find(|c| format!("{c:?}") == shown).unwrap();
            let files = Mem(paths.map(|p| (p, MODULE)).to_vec());
            let mut panics = Vec::new();
            let mut table = ("", version);
            for (name, shown, block) in known {
                if table.0 != name { table = (name, knowing_only(version, name)) }
                for args in ["", " \"\"", " a a a a a a a a a a"] {
                    let line = format!("{name}{args}{}", if block { " { }" } else { ";" });
                    for (beside, missing) in [(true, false), (true, true)] {
                        let include = if missing { "include missing.conf;\n" } else { "" };
                        let text = format!("{load}{include}{}", holding(context(&shown), &line, beside));
                        let run = || crate::nginx_version::with(Some(table.1), || {
                            if missing {
                                let given = Uploaded(Mem(files.0.clone()));
                                check(text.as_bytes(), Path::new("/c/t.conf"), &given, &Unknowing(&given))
                            } else {
                                check(text.as_bytes(), Path::new("/c/t.conf"), &files, &Unknowing(&files))
                            }
                        });
                        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err() { panics.push(format!("{minor} {shown}: {}", text.strip_prefix(&load).unwrap())) }
                    }
                }
            }
            panics
        };
        let panics: Vec<String> = std::thread::scope(|s| {
            let runs = ["1.18", "1.24", "1.31"].map(|minor| s.spawn({ let sweep = &sweep; move || sweep(minor) }));
            runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
        });
        assert!(panics.is_empty(), "{} panics\n{}", panics.len(), panics.join("\n"));
    }

    #[test]
    fn stapling_with_certificate_compression_is_refused_from_1_29() {
        let text = |stapling: &str| format!("events {{ }}\nhttp {{\nserver {{\nlisten 443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\nssl_certificate_compression on;\nssl_stapling {stapling};\n}}\n}}\n");
        for minor in ["1.29", "1.30", "1.31"] {
            let report = checked_at(minor, &text("on"));
            assert_eq!((report.refused, report.error), (true, Some(Said { message: "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"".into(), at: None })), "{minor}");
            assert_eq!(checked_at(minor, &text("off")).error, None, "{minor}");
        }
        assert_eq!(checked_at("1.28", &text("on")).error, Some(said("unknown directive \"ssl_certificate_compression\"", "/c/t.conf", 7)));
    }

    #[test]
    fn an_xslt_flag_is_refused_as_each_minor_refuses_it() {
        let http = |body: &str| format!("load_module modules/ngx_http_xslt_filter_module.so; events {{ }}\nhttp {{\n{body}\n}}\n");
        let invalid = |value: &str, name: &str| format!("invalid value \"{value}\" in \"{name}\" directive, it must be \"on\" or \"off\"");
        let entities = http("xml_external_entities maybe;");
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            assert_eq!(checked_at(minor, &http("xslt_last_modified yes;")).error, Some(said(&invalid("yes", "xslt_last_modified"), "/c/t.conf", 3)), "{minor}");
            let twice = http("xslt_last_modified on;\nxslt_last_modified off;");
            assert_eq!(checked_at(minor, &twice).error, Some(said("\"xslt_last_modified\" directive is duplicate", "/c/t.conf", 4)), "{minor}");
            let levels = http("xslt_last_modified on;\nserver {\nxslt_last_modified off;\nlocation / {\nxslt_last_modified OFF;\n}\n}");
            assert_eq!(checked_at(minor, &levels).error, None, "{minor}");
            let refusal = if minor == "1.31" { invalid("maybe", "xml_external_entities") } else { "unknown directive \"xml_external_entities\"".to_string() };
            assert_eq!(checked_at(minor, &entities).error, Some(said(&refusal, "/c/t.conf", 3)), "{minor}");
        }
        let notes = checked_at("1.31", &http("xml_external_entities on;")).notes;
        assert!(notes.iter().any(|n| n.what == "\"xml_external_entities\" directive is not supported by twinx: it needs libxslt"), "{notes:?}");
    }

    #[test]
    fn a_stream_curve_openssl_lacks_is_refused_as_each_minor_refuses_it() {
        let text = |curves: &str| format!("events {{ }} stream {{\nserver {{\nlisten 8443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\nssl_ecdh_curve {curves};\nreturn ok;\n}}\n}}\n");
        for (minor, curves, error) in [
            ("1.18", "brainpoolP512r1x", "SSL_CTX_set1_curves_list(\"brainpoolP512r1x\") failed"),
            ("1.27", "prime256v1:brainpoolP512r1x:secp384r1", "SSL_CTX_set1_curves_list(\"prime256v1:brainpoolP512r1x:secp384r1\") failed (SSL: error:0A080106:SSL routines::passed invalid argument:group 'brainpoolP512r1x' cannot be set)"),
            ("1.31", "brainpoolP512r1x", "SSL_CTX_set1_curves_list(\"brainpoolP512r1x\") failed"),
        ] {
            let report = checked_at(minor, &text(curves));
            assert_eq!((report.refused, report.error.map(|e| e.message)), (true, Some(error.to_string())), "{minor}");
        }
        assert!(!checked_at("1.31", &text("X25519:prime256v1")).refused);
        assert!(!checked_at("1.31", "events { } stream {\nssl_ecdh_curve brainpoolP512r1x;\nserver {\nlisten 9000;\nreturn ok;\n}\n}\n").refused);
    }

    #[test]
    fn single_lines_follow_the_chosen_minor() {
        let charset = "events { }\nhttp {\ncharset_map utf-8 koi8-r { }\n}\n";
        assert_eq!(checked_at("1.29", charset).error, None);
        assert_eq!(checked_at("1.30", charset).error, Some(said("\"charset_map\" with \"utf-8\" charset should be given in the second column", "/c/t.conf", 3)));
        let recv = "events { }\nhttp {\nhttp2_recv_buffer_size 32;\n}\n";
        assert_eq!(checked_at("1.24", recv).error, Some(said("\"http2_recv_buffer_size\" directive value is too small", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.25", recv).error, None);
        assert_eq!(checked_at("1.25", "events { }\nhttp {\nhttp2_recv_buffer_size 16;\n}\n").error, Some(said("\"http2_recv_buffer_size\" directive value is too small", "/c/t.conf", 3)));
        let both_off = "events { }\nhttp {\nresolver 127.0.0.1 ipv4=off ipv6=off;\n}\n";
        assert_eq!(checked_at("1.23", both_off).error, Some(said("\"ipv4\" and \"ipv6\" cannot both be \"off\"", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.22", both_off).error, Some(said("host not found in resolver \"ipv4=off\"", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.22", "events { }\nhttp {\nresolver ns.example.com;\n}\n").error, None);
        let empty = "events { }\nhttp {\nserver {\nlocation / {\nproxy_pass https://127.0.0.1:1;\nproxy_ssl_certificate \"\";\n}\n}\n}\n";
        assert!(checked_at("1.22", empty).error.is_some_and(|e| e.message == "no \"proxy_ssl_certificate_key\" is defined for certificate \"\""));
        assert_eq!(checked_at("1.23", empty).error, None);
        assert_eq!(checked_at("1.20", empty).error, None);
    }

    #[test]
    fn quic_needs_tls13_in_ssl_protocols() {
        let quic = |protocols: &str| format!("events {{ }}\nhttp {{\nserver {{\nlisten 127.0.0.1:8443 quic;\nssl_certificate a.crt;\nssl_certificate_key a.key;\nssl_protocols {protocols};\n}}\n}}\n");
        let refused = Some(said("\"ssl_protocols\" must enable TLSv1.3 for the \"listen ... quic\" directive", "/c/t.conf", 3));
        assert_eq!(checked_at("1.25", &quic("TLSv1.2")).error, refused);
        assert_eq!(checked_at("1.31", &quic("TLSv1.2")).error, refused);
        assert_eq!(checked_at("1.25", &quic("TLSv1.2 TLSv1.3")).error, None);
        assert_eq!(checked_at("1.24", &quic("TLSv1.2")).error, Some(said("invalid parameter \"quic\"", "/c/t.conf", 4)));
    }

    #[test]
    fn spdy_directives_warn_before_1_19() {
        let spdy = "events { }\nhttp {\nspdy_headers_comp 1;\nserver {\nlisten 127.0.0.1:8080;\nspdy_chunk_size 8k;\n}\n}\n";
        assert_eq!(checked_at("1.18", spdy).warnings, [said("invalid directive \"spdy_headers_comp\": ngx_http_spdy_module was superseded by ngx_http_v2_module", "/c/t.conf", 3), said("invalid directive \"spdy_chunk_size\": ngx_http_spdy_module was superseded by ngx_http_v2_module", "/c/t.conf", 6)]);
        assert_eq!(checked_at("1.18", spdy).error, None);
        assert_eq!(checked_at("1.19", spdy).error, Some(said("unknown directive \"spdy_headers_comp\"", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.18", "events { }\nhttp {\nserver {\nspdy_recv_buffer_size 1k;\n}\n}\n").error, Some(said("\"spdy_recv_buffer_size\" directive is not allowed here", "/c/t.conf", 4)));
    }

    #[test]
    fn listen_parameters_follow_the_chosen_version() {
        let spdy = "server {\nlisten 127.0.0.1:8080 spdy;\n}\n";
        assert_eq!(checked_at("1.18", spdy).warnings, [said("invalid parameter \"spdy\": ngx_http_spdy_module was superseded by ngx_http_v2_module", "/c/t.conf", 2)]);
        assert_eq!(checked_at("1.18", spdy).error, None);
        assert_eq!(checked_at("1.19", spdy).error, Some(said("invalid parameter \"spdy\"", "/c/t.conf", 2)));
        let http2 = "server {\nlisten 127.0.0.1:8080 http2;\n}\n";
        assert_eq!(checked_at("1.24", http2).warnings, []);
        assert_eq!(checked_at("1.25", http2).warnings, [said("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead", "/c/t.conf", 2)]);
        let quic = "server {\nlisten 127.0.0.1:8443 quic ssl;\n}\n";
        assert_eq!(checked_at("1.24", quic).error, Some(said("invalid parameter \"quic\"", "/c/t.conf", 2)));
        assert_eq!(checked_at("1.25", quic).error, Some(said("\"listen\" directive \"ssl\" parameter is incompatible with \"quic\"", "/c/t.conf", 2)));
        let multipath = "server {\nlisten 127.0.0.1:8080 multipath;\n}\n";
        assert_eq!(checked_at("1.28", multipath).error, Some(said("invalid parameter \"multipath\"", "/c/t.conf", 2)));
        assert_eq!(checked_at("1.29", multipath).error, None);
        let stream = |p: &str| format!("events {{ }} stream {{\nserver {{\nlisten 127.0.0.1:9000 {p};\nreturn a;\n}}\n}}\n");
        let message = |p: &str, before: &str| if before < "1.25" { format!("the invalid \"{p}\" parameter") } else { format!("invalid parameter \"{p}\"") };
        for (p, minor) in [("fastopen=5", "1.21"), ("deferred", "1.25"), ("default_server", "1.25"), ("multipath", "1.29")] {
            let before = format!("{}.{}", 1, minor[2..].parse::<u32>().unwrap() - 1);
            assert_eq!(checked_at(&before, &stream(p)).error, Some(said(&message(p, &before), "/c/t.conf", 3)), "{p}");
            assert_eq!(checked_at(minor, &stream(p)).error, None, "{p}");
        }
        assert_eq!(checked_at("1.24", &stream("setfib=1")).error, Some(said("the invalid \"setfib=1\" parameter", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.25", &stream("setfib=1")).error, Some(said("invalid parameter \"setfib=1\"", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.25", "server {\nlisten 127.0.0.1:8080 setfib=1;\n}\n").error, Some(said("invalid parameter \"setfib=1\"", "/c/t.conf", 2)));
        for minor in ["1.18", "1.30"] {
            assert_eq!(checked_at(minor, "server {\nlisten 127.0.0.1:8080 backlog=0;\n}\n").error, Some(said("invalid backlog \"backlog=0\"", "/c/t.conf", 2)));
            assert_eq!(checked_at(minor, &stream("backlog=0")).error, Some(said("invalid backlog \"backlog=0\"", "/c/t.conf", 3)));
        }
        for minor in ["1.18", "1.21", "1.30", "1.31"] {
            for p in ["fastopen=", "fastopen=x", "fastopen=-1", "fastopen=99999999999999999999"] {
                assert_eq!(checked_at(minor, &format!("server {{\nlisten 127.0.0.1:8080 {p};\n}}\n")).error, Some(said(&format!("invalid fastopen \"{p}\""), "/c/t.conf", 2)), "{minor} {p}");
                let refused = if minor < "1.21" { message(p, minor) } else { format!("invalid fastopen \"{p}\"") };
                assert_eq!(checked_at(minor, &stream(p)).error, Some(said(&refused, "/c/t.conf", 3)), "{minor} {p}");
            }
            for v in ["", "0:0:0", "::", "0", "x", "1ms", "1s:1s:x", "1:2:3:4"] {
                let refused = Some(said(&format!("invalid so_keepalive value: \"{v}\""), "/c/t.conf", 2));
                assert_eq!(checked_at(minor, &format!("server {{\nlisten 127.0.0.1:8080 so_keepalive={v};\n}}\n")).error, refused, "{minor} {v}");
                assert_eq!(checked_at(minor, &stream(&format!("so_keepalive={v}"))).error, Some(said(&format!("invalid so_keepalive value: \"{v}\""), "/c/t.conf", 3)), "{minor} {v}");
            }
            assert_eq!(checked_at(minor, &stream("so_keepalive=::5")).error, None, "{minor}");
        }
        let udp = stream("udp backlog=5 fastopen=5");
        assert_eq!(checked_at("1.24", &udp).error, Some(said("\"listen\" directive \"backlog\" parameter is incompatible with \"udp\"", "/c/t.conf", 3)));
        assert_eq!(checked_at("1.25", &udp).error, Some(said("\"listen\" directive \"fastopen\" parameter is incompatible with \"udp\"", "/c/t.conf", 3)));
        let mail = |p: &str| format!("events {{ }} mail {{\nauth_http 127.0.0.1:1;\nserver {{\nlisten 127.0.0.1:2525 {p};\nprotocol smtp;\n}}\n}}\n");
        let v2 = "events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten 127.0.0.1:2525;\nprotocol smtp;\nproxy_protocol v2;\n}\n}\n";
        assert_eq!(checked_at("1.18", v2).error, Some(said("\"proxy_protocol\" directive is not allowed here", "/c/t.conf", 6)));
        assert_eq!(checked_at("1.19", v2).error, Some(said("invalid value \"v2\" in \"proxy_protocol\" directive, it must be \"on\" or \"off\"", "/c/t.conf", 6)));
        for (p, before, minor) in [("proxy_protocol", "1.18", "1.19"), ("multipath", "1.28", "1.29")] {
            assert_eq!(checked_at(before, &mail(p)).error, Some(said(&message(p, before), "/c/t.conf", 4)), "{p}");
            assert_eq!(checked_at(minor, &mail(p)).error, None, "{p}");
        }
        let redefined = "server {\nlisten 127.0.0.1:8080 proxy_protocol;\nserver_name a;\n}\nserver {\nlisten 127.0.0.1:8080 backlog=10;\nserver_name b;\n}\n";
        assert_eq!(checked_at("1.22", redefined).warnings, []);
        assert_eq!(checked_at("1.23", redefined).warnings, [said("protocol options redefined for 127.0.0.1:8080", "/c/t.conf", 6)]);
    }

    #[test]
    fn obsolete_http2_directives_follow_the_chosen_version() {
        let push = "server {\nlisten 127.0.0.1:8080;\nhttp2_push_preload on;\nhttp2_max_concurrent_pushes 10;\nhttp2_push /a.css;\n}\n";
        assert_eq!((checked_at("1.24", push).warnings, checked_at("1.24", push).error), (Vec::new(), None));
        assert_eq!(checked_at("1.25", push).warnings.len(), 3);
        assert_eq!(checked_at("1.25", push).warnings[0], said("the \"http2_push_preload\" directive is obsolete, ignored", "/c/t.conf", 3));
        assert_eq!(checked_at("1.24", "server {\nhttp2_max_concurrent_pushes x;\n}\n").error, Some(said("\"http2_max_concurrent_pushes\" directive invalid number", "/c/t.conf", 2)));
        let field = "server {\nlisten 127.0.0.1:8080;\nhttp2_max_field_size 8k;\nhttp2_max_requests 100;\nhttp2_idle_timeout 3m;\n}\n";
        assert_eq!((checked_at("1.18", field).warnings, checked_at("1.18", field).error), (Vec::new(), None));
        assert_eq!(checked_at("1.19", field).warnings[0], said("the \"http2_max_field_size\" directive is obsolete, use the \"large_client_header_buffers\" directive instead", "/c/t.conf", 3));
        assert_eq!(checked_at("1.19", field).warnings.len(), 3);
    }

    #[test]
    fn proxy_rewrites_after_off_follow_the_chosen_version() {
        for name in ["proxy_redirect", "proxy_cookie_domain", "proxy_cookie_path"] {
            let after = format!("server {{\nlocation / {{\nproxy_pass http://127.0.0.1:8081;\n{name} off;\n{name} /a /b;\n}}\n}}\n");
            assert_eq!(checked_at("1.18", &after).error, None, "{name}");
            assert_eq!(checked_at("1.19", &after).error, Some(said(&format!("\"{name}\" directive is duplicate"), "/c/t.conf", 5)), "{name}");
            let before = format!("server {{\nlocation / {{\nproxy_pass http://127.0.0.1:8081;\n{name} /a /b;\n{name} off;\n}}\n}}\n");
            assert_eq!(checked_at("1.18", &before).error, None, "{name}");
            assert_eq!(checked_at("1.19", &before).error, Some(said(&format!("\"{name}\" directive is duplicate"), "/c/t.conf", 5)), "{name}");
        }
        let fals = "server {\nlocation / {\nproxy_pass http://127.0.0.1:8081;\nproxy_redirect false;\n}\n}\n";
        assert_eq!(checked_at("1.18", fals).warnings, [said("invalid parameter \"false\", use \"off\" instead", "/c/t.conf", 4)]);
        assert_eq!(checked_at("1.18", fals).error, None);
        assert_eq!(checked_at("1.19", fals).error, Some(said("invalid parameter \"false\"", "/c/t.conf", 4)));
    }

    #[test]
    fn cache_path_min_free_and_empty_store_follow_the_chosen_version() {
        let min_free = |minor| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || crate::conf::cache::cache_path(&crate::conf::tests::Literals, &["keys_zone=c:1m".into(), "min_free=1m".into()]).err());
        assert_eq!(min_free("1.18"), Some("invalid parameter \"min_free=1m\"".to_string()));
        assert_eq!(min_free("1.19"), None);
        let store = "server {\nlocation / {\nproxy_store \"\";\n}\n}\n";
        assert_eq!(checked_at("1.26", store).error, None);
        assert_eq!(checked_at("1.27", store).error, Some(said("empty path", "/c/t.conf", 3)));
    }

    #[test]
    fn a_store_and_a_cache_of_one_module_are_refused_at_the_later_one() {
        for (module, pass) in [("proxy", "http://127.0.0.1:1"), ("fastcgi", "127.0.0.1:1"), ("uwsgi", "127.0.0.1:1"), ("scgi", "127.0.0.1:1")] {
            let conf = |outer: &str, first: &str, second: &str| format!("{module}_cache_path /tmp/c keys_zone=z:1m;\nserver {{\n{outer}\nlocation / {{\n{module}_pass {pass};\n{module}_cache_key a;\n{module}_{first};\n{module}_{second};\n}}\n}}\n");
            for minor in ["1.18", "1.31"] {
                let error = |outer: &str, first: &str, second: &str| checked_at(minor, &conf(outer, first, second)).error;
                let refused = |name: &str, other: &str| Some(said(&format!("\"{module}_{name}\" directive is incompatible with \"{module}_{other}\""), "/c/t.conf", 8));
                assert_eq!(error("", "store on", "cache z"), refused("cache", "store"), "{module} {minor}");
                assert_eq!(error("", "store /d$uri", "cache unknown"), refused("cache", "store"), "{module} {minor}");
                assert_eq!(error("", "cache z", "store on"), refused("store", "cache"), "{module} {minor}");
                assert_eq!(error("", "cache z", "store off"), None, "{module} {minor}");
                assert_eq!(error("", "store on", "cache off"), None, "{module} {minor}");
                assert_eq!(error("", "cache off", "store on"), None, "{module} {minor}");
                assert_eq!(error(&format!("{module}_store on;"), "cache z", "cache_min_uses 1"), None, "{module} {minor}");
            }
            assert_eq!(checked_at("1.31", &conf("", "cache z", "store \"\"")).error, Some(said("empty path", "/c/t.conf", 8)), "{module}");
        }
    }

    #[test]
    fn a_bad_cache_time_and_use_temp_path_are_refused_in_nginx_words() {
        for module in ["proxy", "fastcgi", "uwsgi", "scgi"] {
            let error = |lines: &str| checked_at("1.31", &format!("server {{\nlocation / {{\n{lines}}}\n}}\n")).error;
            for (args, time) in [("200 x", "x"), ("any", "any"), ("600 x", "x")] {
                assert_eq!(error(&format!("{module}_cache_valid {args};\n")), Some(said(&format!("invalid time value \"{time}\""), "/c/t.conf", 3)), "{module} {args}");
            }
            assert_eq!(error(&format!("{module}_cache_valid 600 1m;\n")), Some(said("invalid status \"600\"", "/c/t.conf", 3)), "{module}");
            assert_eq!(error(&format!("{module}_cache_valid 200 1m;\n{module}_cache_min_uses x;\n{module}_cache_valid x;\n")), Some(said(&format!("\"{module}_cache_min_uses\" directive invalid number"), "/c/t.conf", 4)), "{module}");
            assert_eq!(error(&format!("{module}_cache_valid 200 1m;\n{module}_cache_valid x;\n")), Some(said("invalid time value \"x\"", "/c/t.conf", 4)), "{module}");
            let path = format!("{module}_cache_path /tmp/c keys_zone=z:1m use_temp_path=x;\n");
            assert_eq!(checked_at("1.31", &path).error, Some(said("invalid use_temp_path value \"use_temp_path=x\", it must be \"on\" or \"off\"", "/c/t.conf", 1)), "{module}");
        }
    }

    #[test]
    fn the_warnings_before_a_syntax_error_are_reported() {
        let report = checked("events { }\nhttp {\nsend_lowat 1k;\n;\nsend_lowat 1k;\n}\n", Vec::new());
        assert_eq!(report.warnings, [said("\"send_lowat\" is not supported, ignored", "/c/t.conf", 3)]);
        assert_eq!(report.error, Some(said("unexpected \";\"", "/c/t.conf", 4)));
    }

    #[test]
    fn the_ssl_directive_follows_the_chosen_minor() {
        let at = |minor| Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
        let deprecated = "the \"ssl\" directive is deprecated, use the \"listen ... ssl\" directive instead";
        for text in ["server {\nlisten 8080;\nssl off;\n}\n", "events { } mail {\nauth_http 127.0.0.1:1;\nssl off;\nserver {\nlisten 143;\nprotocol imap;\n}\n}\n"] {
            let report = crate::nginx_version::with(at("1.24"), || checked(text, Vec::new()));
            assert_eq!((report.refused, &report.error, report.warnings.len()), (false, &None, 1), "{text}");
            assert_eq!(report.warnings[0].message, deprecated);
            let report = crate::nginx_version::with(at("1.25"), || checked(text, Vec::new()));
            assert!(report.refused && report.error.as_ref().unwrap().message.starts_with("unknown directive \"ssl\""), "{text}");
        }
        let report = crate::nginx_version::with(at("1.18"), || checked("server {\nlisten 8080;\nssl on;\n}\n", Vec::new()));
        assert_eq!((report.refused, &report.error, &report.warnings), (false, &None, &vec![said(deprecated, "/c/t.conf", 3)]));
        assert!(report.notes.iter().any(|n| n.at == "/c/t.conf:3" && n.what == "no \"ssl_certificate\" is defined for the \"ssl\" directive"), "{:?}", report.notes);
        let full = |text: &str| crate::nginx_version::with(at("1.18"), || checked(&format!("events {{}}\nhttp {{\n{text}}}\n"), Vec::new()));
        let report = full("server {\nlisten 8080;\nssl on;\n}\n");
        assert_eq!(report.warnings, [said(deprecated, "/c/t.conf", 5)]);
        assert_eq!(report.error, Some(said("no \"ssl_certificate\" is defined for the \"ssl\" directive", "/c/t.conf", 5)));
        let report = full("ssl on;\nssl_certificate /certs/cert.pem;\nserver {\nlisten 8080;\n}\n");
        assert_eq!(report.error, Some(said("no \"ssl_certificate_key\" is defined for the \"ssl\" directive", "/c/t.conf", 3)));
        let report = full("server {\nlisten 8080;\nssl on;\nssl_certificate /certs/cert.pem;\nssl_certificate_key /certs/key.pem;\n}\n");
        assert_eq!((report.refused, &report.error, &report.warnings), (false, &None, &vec![said(deprecated, "/c/t.conf", 5)]));
        assert!(report.notes.iter().any(|n| n.at == "/c/t.conf:5" && n.what == "\"ssl on\" is accepted by nginx; twinx's server does not run it"), "{:?}", report.notes);
        let mail = |text: &str| crate::nginx_version::with(at("1.18"), || checked(&format!("events {{}}\nmail {{\nauth_http 127.0.0.1:1;\n{text}server {{\nlisten 143;\nprotocol imap;\n}}\n}}\n"), Vec::new()));
        let report = mail("ssl on;\n");
        assert_eq!(report.warnings, [said(deprecated, "/c/t.conf", 4)]);
        assert_eq!(report.error, Some(said("no \"ssl_certificate\" is defined for the \"ssl\" directive", "/c/t.conf", 4)));
        let report = mail("ssl on;\nssl_certificate /certs/cert.pem;\n");
        assert_eq!(report.error, Some(said("no \"ssl_certificate_key\" is defined for the \"ssl\" directive", "/c/t.conf", 4)));
        let report = mail("ssl on;\nssl_certificate /certs/cert.pem;\nssl_certificate_key /certs/key.pem;\n");
        assert_eq!((report.refused, &report.error, &report.warnings), (false, &None, &vec![said(deprecated, "/c/t.conf", 4)]));
        assert!(report.notes.iter().any(|n| n.at == "/c/t.conf:4" && n.what == "\"ssl on\" is accepted by nginx; twinx's server does not run it"), "{:?}", report.notes);
        let report = mail("starttls on;\nssl on;\n");
        assert_eq!(report.error, Some(said("\"starttls\" directive conflicts with \"ssl on\"", "/c/t.conf", 5)));
        let report = mail("ssl on;\nstarttls only;\n");
        assert_eq!(report.error, Some(said("\"ssl\" directive conflicts with \"starttls\"", "/c/t.conf", 5)));
        let report = crate::nginx_version::with(at("1.18"), || checked("server {\nlisten 8080;\nssl maybe;\n}\n", Vec::new()));
        assert_eq!(report.error, Some(said("invalid value \"maybe\" in \"ssl\" directive, it must be \"on\" or \"off\"", "/c/t.conf", 3)));
    }

    #[test]
    fn stream_listens_follow_the_chosen_minor() {
        let at = |minor| Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
        let twice = "events { } stream {\nserver {\nlisten 127.0.0.1:9000 proxy_protocol;\nreturn a;\n}\nserver {\nlisten 127.0.0.1:9000 backlog=10;\nreturn a;\n}\n}\n";
        let report = crate::nginx_version::with(at("1.25"), || checked(twice, Vec::new()));
        assert_eq!((report.refused, report.warnings), (false, vec![said("protocol options redefined for 127.0.0.1:9000", "/c/t.conf", 7)]));
        let report = crate::nginx_version::with(at("1.24"), || checked(twice, Vec::new()));
        assert_eq!(report.error, Some(said("duplicate \"127.0.0.1:9000\" address and port pair", "/c/t.conf", 7)));
        assert!(report.warnings.is_empty());
        let same = "events { } stream {\nserver {\nlisten 127.0.0.1:9000;\nlisten 127.0.0.1:9000;\nreturn a;\n}\n}\n";
        let report = crate::nginx_version::with(at("1.25"), || checked(same, Vec::new()));
        assert_eq!(report.error, Some(said("a duplicate listen 127.0.0.1:9000", "/c/t.conf", 4)));
        let report = crate::nginx_version::with(at("1.24"), || checked(same, Vec::new()));
        assert_eq!(report.error, Some(said("duplicate \"127.0.0.1:9000\" address and port pair", "/c/t.conf", 4)));
        let bare = "events { } stream {\nserver {\nlisten 127.0.0.1:9000;\n}\n}\n";
        let report = crate::nginx_version::with(at("1.26"), || checked(bare, Vec::new()));
        assert_eq!(report.error, Some(said("no handler for server", "/c/t.conf", 2)));
        let report = crate::nginx_version::with(at("1.27"), || checked(bare, Vec::new()));
        assert_eq!((report.refused, report.error), (false, None));
    }

    #[test]
    fn stream_conflicting_names_follow_the_chosen_minor() {
        let at = |minor| Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
        let named = "events { } stream {\nserver {\nlisten 127.0.0.1:9000;\nserver_name a;\nreturn a;\n}\nserver {\nlisten 127.0.0.1:9000;\nserver_name a;\nreturn a;\n}\n}\n";
        let report = crate::nginx_version::with(at("1.25"), || checked(named, Vec::new()));
        assert_eq!((report.refused, report.conflicts), (false, vec![Said::from("conflicting server name \"a\" on 127.0.0.1:9000, ignored".to_string())]));
    }

    #[test]
    fn stream_wildcards_nginx_cannot_hash_are_refused_on_the_address() {
        for minor in ["1.25", "1.31"] {
            for name in ["db*.example.com", "*.db.*", "db..example.com"] {
                let other = "server {\nlisten 127.0.0.1:9000;\nserver_name b;\nreturn b;\n}\n";
                let text = format!("events {{ }} stream {{\nserver {{\nlisten 127.0.0.1:9000;\nserver_name a {name};\nreturn a;\n}}\n{other}}}\n");
                let report = checked_at(minor, &text);
                assert_eq!(report.error, Some(Said { message: format!("invalid server name or wildcard \"{name}\" on 127.0.0.1:9000"), at: None }), "{minor} {name}");
                let text = format!("events {{ }} stream {{\nserver {{\nlisten 127.0.0.1:9000;\nserver_name ~^(?<x>.+)$ {name};\nreturn a;\n}}\n}}\n");
                assert!(checked_at(minor, &text).error.is_some(), "{minor} {name}");
                for alone in [format!("server_name a {name};"), format!("server_name ~^.+$ {name};")] {
                    let text = format!("events {{ }} stream {{\nserver {{\nlisten 127.0.0.1:9000;\n{alone}\nreturn a;\n}}\n}}\n");
                    assert_eq!(checked_at(minor, &text).error, None, "{minor} {alone}");
                }
            }
        }
    }

    #[test]
    fn certificate_compression_needs_no_platform_warning_from_1_29() {
        let at = |minor| Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
        let text = "ssl_certificate_compression on;\nserver {\nlisten 8080;\n}\n";
        let report = crate::nginx_version::with(at("1.29"), || checked(text, Vec::new()));
        assert_eq!((report.refused, report.warnings.len()), (false, 0));
    }

    #[test]
    fn a_long_header_both_hidden_and_passed_follows_the_chosen_minor() {
        let at = |minor| Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
        let name = format!("X-{}", "a".repeat(45));
        let text = format!("server {{\nlisten 8080;\nproxy_hide_header {name};\nproxy_pass_header {name};\n}}\n");
        let report = crate::nginx_version::with(at("1.21"), || checked(&text, Vec::new()));
        assert_eq!((report.refused, report.error), (false, None));
        let report = crate::nginx_version::with(at("1.20"), || checked(&text, Vec::new()));
        assert_eq!(report.error.map(|e| e.message).as_deref(), Some("could not build proxy_headers_hash, you should increase proxy_headers_hash_bucket_size: 64"));
        let report = crate::nginx_version::with(at("1.20"), || checked(&text.replace(&name, &name[..46]), Vec::new()));
        assert_eq!((report.refused, report.error), (false, None));
    }

    #[test]
    fn a_map_hash_error_comes_before_a_buffer_error_at_the_end_of_http() {
        let buffers = "server {\nlisten 8080;\nlocation / { proxy_pass http://127.0.0.1:9000; proxy_buffer_size 64k; proxy_buffers 2 4k; }\n}\n";
        let map = format!("map_hash_bucket_size 32;\nmap $host $x {{ {} 1; }}\n", "e".repeat(62));
        for text in [format!("{buffers}{map}"), format!("{map}{buffers}")] {
            let report = checked(&text, Vec::new());
            assert_eq!(report.error.map(|e| e.message).as_deref(), Some("could not build map_hash, you should increase map_hash_bucket_size: 64"));
        }
        let site = checked(&format!("variables_hash_max_size 0;\n{buffers}"), Vec::new());
        assert_eq!(site.error.map(|e| (e.message, e.at)), Some(("\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer".to_string(), None)));
        let report = checked(&format!("events {{ }}\nhttp {{\nvariables_hash_max_size 0;\n{buffers}}}\n"), Vec::new());
        let error = report.error.unwrap();
        assert_eq!((error.message.as_str(), error.at), ("\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer", Some(("/c/t.conf".to_string(), 8))));
    }

    #[test]
    fn geo_volatile_follows_the_chosen_minor() {
        let at = |minor| Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
        for text in ["geo $g {\nvolatile;\n}\nserver {\nlisten 8080;\n}\n", "events { } stream {\ngeo $g {\nvolatile;\n}\nserver {\nlisten 9000;\nreturn $g;\n}\n}\n"] {
            let report = crate::nginx_version::with(at("1.29"), || checked(text, Vec::new()));
            assert_eq!((report.refused, &report.error), (false, &None), "{text}");
            let report = crate::nginx_version::with(at("1.28"), || checked(text, Vec::new()));
            assert_eq!(report.error.map(|e| e.message).as_deref(), Some("invalid number of the geo parameters"), "{text}");
        }
    }

    #[test]
    fn warnings_before_an_error_are_kept() {
        let report = checked("server {\nlisten 127.0.0.1:8080 http2;\n}\nserver {\nlisten 127.0.0.1:8081 quic ssl;\n}\n", Vec::new());
        assert_eq!(report.warnings, [said("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead", "/c/t.conf", 2)]);
        assert_eq!(report.error, Some(said("\"listen\" directive \"ssl\" parameter is incompatible with \"quic\"", "/c/t.conf", 5)));
        assert!(report.refused);
    }

    #[test]
    fn a_place_is_split_off_without_changing_the_text() {
        for (text, at) in [
            ("a in t.conf:3", Some(("t.conf".to_string(), 3))),
            ("a in b in /x:y.conf:12", Some(("/x:y.conf".to_string(), 12))),
            ("a in t.conf:03", None),
            ("a in t.conf:+3", None),
            ("a in t.conf", None),
            ("no \"events\" section in configuration", None),
        ] {
            let said = Said::from(text.to_string());
            assert_eq!((said.to_string(), said.at), (text.to_string(), at));
        }
    }

    #[test]
    fn a_place_in_a_directory_with_in_in_its_name_is_whole() {
        const MAIN: &str = "/srv/sites in use/nginx.conf";
        const SITE: &str = "/srv/sites in use/more in it/a.conf";
        let error = |main: &str, text: &str, site: &'static str| {
            let files = Mem(vec![(SITE, site)]);
            let report = check(text.as_bytes(), Path::new(main), &files, &Holding(&files, Literals.cpus()));
            assert!(report.refused, "{main} {text}");
            (report.error, report.warnings)
        };
        let including = |main: &str, site| error(main, "events { }\nhttp {\ninclude \"/srv/sites in use/more in it/a.conf\";\n}\n", site);
        for main in [MAIN, "/c/t.conf", "sites in use/t.conf"] {
            for (name, message) in [("nosuch", "unknown directive \"nosuch\""), ("\"x in y:7\"", "unknown directive \"x in y:7\"")] {
                assert_eq!(error(main, &format!("events {{ }}\nhttp {{\n{name} on;\n}}\n"), "").0, Some(said(message, main, 3)), "{main}");
            }
            let map = "events { }\nhttp {\nmap $uri $a {\nhostnames;\n\"a in b:5\" 1;\n\"a in b:5\" 2;\n}\n}\n";
            assert_eq!(error(main, map, "").0, Some(said("conflicting parameter \"a in b:5\"", main, 6)), "{main}");
            assert_eq!(error(main, "events { }\nhttp {\n", "").0, Some(said("unexpected end of file, expecting \"}\"", main, 3)), "{main}");
            assert_eq!(including(main, "\nnosuch on;").0, Some(said("unknown directive \"nosuch\"", SITE, 2)), "{main}");
            assert_eq!(including(main, "\n\"x in y:7\" on;").0, Some(said("unknown directive \"x in y:7\"", SITE, 2)), "{main}");
            assert_eq!(including(main, "\n}").0, Some(said("unexpected \"}\"", SITE, 2)), "{main}");
            let http2 = "\nserver { listen 127.0.0.1:8080 http2; }\nnosuch on;";
            let deprecated = "the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead";
            assert_eq!(including(main, http2), (Some(said("unknown directive \"nosuch\"", SITE, 3)), vec![said(deprecated, SITE, 2)]), "{main}");
            let variable = Said { message: "unknown \"nosuch\" variable".into(), at: None };
            assert_eq!(including(main, "server { return 200 $nosuch; }").0, Some(variable), "{main}");
        }
    }

    #[test]
    fn an_error_without_a_place_keeps_an_in_with_digits_of_its_message() {
        let report = checked("events { }\nhttp {\ninclude \"/c/a in b:5\";\n}\n", vec![("/c/a in b:5", "server { return 200 $nosuch; }")]);
        assert_eq!(report.error, Some(Said { message: "unknown \"nosuch\" variable".into(), at: None }));
        let _among = place::among(["/c/t.conf".to_string()].into());
        let text = "host not found in upstream:80".to_string();
        assert_eq!(Said::from(text.clone()), Said { message: text, at: None });
    }

    #[test]
    fn an_image_filter_value_is_refused_as_each_minor_refuses_it() {
        let http = |body: &str| format!("load_module modules/ngx_http_image_filter_module.so; events {{ }}\nhttp {{\n{body}\n}}\n");
        let error = |minor: &str, body: &str| checked_at(minor, &http(body)).error;
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            let flag = "invalid value \"yes\" in \"image_filter_interlace\" directive, it must be \"on\" or \"off\"";
            assert_eq!(error(minor, "image_filter_interlace yes;"), Some(said(flag, "/c/t.conf", 3)), "{minor}");
            let twice = "image_filter_transparency on;\nimage_filter_transparency off;";
            assert_eq!(error(minor, twice), Some(said("\"image_filter_transparency\" directive is duplicate", "/c/t.conf", 4)), "{minor}");
            assert_eq!(error(minor, "image_filter_buffer 1x;"), Some(said("\"image_filter_buffer\" directive invalid value", "/c/t.conf", 3)), "{minor}");
            let buffers = "image_filter_buffer 1m;\nimage_filter_buffer 2m;";
            assert_eq!(error(minor, buffers), Some(said("\"image_filter_buffer\" directive is duplicate", "/c/t.conf", 4)), "{minor}");
            for value in ["0", "-", "abc", "+5"] {
                assert_eq!(error(minor, &format!("image_filter_jpeg_quality {value};")), Some(said(&format!("invalid value \"{value}\""), "/c/t.conf", 3)), "{minor} {value}");
            }
            assert_eq!(error(minor, "image_filter_webp_quality 0;"), Some(said("invalid value \"0\"", "/c/t.conf", 3)), "{minor}");
            assert_eq!(error(minor, "image_filter_sharpen -;"), Some(said("invalid value \"-\"", "/c/t.conf", 3)), "{minor}");
            let fine = "image_filter_interlace ON;\nimage_filter_jpeg_quality 95;\nimage_filter_jpeg_quality $arg_q;\nimage_filter_webp_quality 80;\nimage_filter_sharpen abc;\nserver {\nimage_filter_interlace off;\nimage_filter_buffer 2m;\nlocation / {\nimage_filter_buffer 1m;\n}\n}";
            assert_eq!(error(minor, fine), None, "{minor}");
        }
    }

    #[test]
    fn a_dav_value_is_refused_as_each_minor_refuses_it() {
        let http = |body: &str| format!("events {{ }}\nhttp {{\n{body}\n}}\n");
        let error = |minor: &str, body: &str| checked_at(minor, &http(body)).error;
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            let refused = [
                ("dav_methods PUT bad;", "invalid value \"bad\"", 3),
                ("dav_methods get;", "invalid value \"get\"", 3),
                ("dav_access bad;", "invalid value \"bad\"", 3),
                ("dav_access user:rw group:x;", "invalid value \"group:x\"", 3),
                ("dav_access user:w;", "invalid value \"user:w\"", 3),
                ("dav_access user:rw group:r all:r user:r;", "invalid number of arguments in \"dav_access\" directive", 3),
                ("dav_access user:rw;\ndav_access group:r;", "\"dav_access\" directive is duplicate", 4),
                ("create_full_put_path yes;", "invalid value \"yes\" in \"create_full_put_path\" directive, it must be \"on\" or \"off\"", 3),
                ("create_full_put_path on;\ncreate_full_put_path off;", "\"create_full_put_path\" directive is duplicate", 4),
                ("min_delete_depth two;", "\"min_delete_depth\" directive invalid number", 3),
                ("min_delete_depth -1;", "\"min_delete_depth\" directive invalid number", 3),
                ("min_delete_depth 1;\nmin_delete_depth 2;", "\"min_delete_depth\" directive is duplicate", 4),
            ];
            for (body, message, line) in refused {
                assert_eq!(error(minor, body), Some(said(message, "/c/t.conf", line)), "{minor} {body}");
            }
            let fine = "dav_methods off;\ndav_methods PUT put Delete MKCOL copy MOVE;\ndav_access all:r;\ncreate_full_put_path ON;\nmin_delete_depth 0;\nserver {\ndav_access user:r group:rw;\nmin_delete_depth 2;\nlocation / {\ndav_methods off;\ncreate_full_put_path off;\n}\n}";
            assert_eq!(error(minor, fine), None, "{minor}");
        }
    }

    #[test]
    fn a_slice_value_is_refused_as_each_minor_refuses_it() {
        let http = |body: &str| format!("events {{ }}\nhttp {{\n{body}\n}}\n");
        let error = |minor: &str, body: &str| checked_at(minor, &http(body)).error;
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            for value in ["1x", "-1", "1g", "k", "9007199254740992m"] {
                assert_eq!(error(minor, &format!("slice {value};")), Some(said("\"slice\" directive invalid value", "/c/t.conf", 3)), "{minor} {value}");
            }
            assert_eq!(error(minor, "slice 1m;\nslice 2m;"), Some(said("\"slice\" directive is duplicate", "/c/t.conf", 4)), "{minor}");
            let fine = "slice 0;\nserver {\nslice 1M;\nlocation / {\nslice 512k;\n}\n}";
            assert_eq!(error(minor, fine), None, "{minor}");
        }
    }
}
