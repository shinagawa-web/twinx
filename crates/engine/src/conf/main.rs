use super::*;

pub fn user(host: &dyn Host, d: &Directive) -> Result<User, String> {
    account(host, &d.args[0], d.args.get(1).unwrap_or(&d.args[0]), &format!(" in {}", d.at))
}

pub fn transparent(level: &[Directive]) -> bool {
    level.iter().any(|d| (d.name.ends_with("_bind") && d.args.get(1).is_some_and(|a| a == "transparent")) || d.block.as_deref().is_some_and(transparent))
}

pub fn default_user(host: &dyn Host) -> Result<User, String> {
    let group = if host.group("nobody").is_err() && host.group("nogroup").is_ok() { "nogroup" } else { "nobody" };
    account(host, "nobody", group, "")
}

pub fn account(host: &dyn Host, user: &str, group: &str, at: &str) -> Result<User, String> {
    let failed = |call: &str, name: &str, e: std::io::Error| {
        let text = e.to_string();
        let reason = match e.raw_os_error() { Some(0) | None => String::new(), Some(n) => format!(" ({n}: {})", text.split(" (os error").next().unwrap_or_default()) };
        format!("{call}(\"{name}\") failed{reason}{at}")
    };
    let (Ok(name), Ok(_)) = (std::ffi::CString::new(user), std::ffi::CString::new(group)) else { return Err(failed("getpwnam", user, std::io::Error::last_os_error())) };
    let uid = host.user(user).map_err(|e| failed("getpwnam", user, e))?;
    let gid = host.group(group).map_err(|e| failed("getgrnam", group, e))?;
    Ok(User { name, uid, gid })
}

pub fn cpu_affinity(host: &dyn Host, d: &Directive) -> Result<(bool, Vec<Vec<usize>>), String> {
    let auto = d.args[0] == "auto";
    let given = if auto { &d.args[1..] } else { &d.args[..] };
    if auto && given.len() > 1 { return Err(format!("invalid number of arguments in \"worker_cpu_affinity\" directive in {}", d.at)) }
    let mut masks = Vec::new();
    if auto {
        let ncpu = host.cpus().min(1024);
        masks.push((0..ncpu).collect());
    }
    for m in given {
        if m.len() > 1024 { return Err(format!("\"worker_cpu_affinity\" supports up to 1024 CPUs only in {}", d.at)) }
        if let Some(c) = m.chars().rev().find(|c| !matches!(c, '0' | '1' | ' ')) { return Err(format!("invalid character \"{c}\" in \"worker_cpu_affinity\" in {}", d.at)) }
        masks.push(m.bytes().rev().filter(|&c| c != b' ').enumerate().filter(|&(_, c)| c == b'1').map(|(i, _)| i).collect());
    }
    Ok((auto, masks))
}

pub fn worker_cpus(affinity: Option<&(bool, Vec<Vec<usize>>)>, n: usize) -> Option<Vec<usize>> {
    let (auto, masks) = affinity?;
    let last = masks.last()?;
    if !auto { return Some(masks.get(n).unwrap_or(last).clone()) }
    (!last.is_empty()).then(|| vec![last[n % last.len()]])
}

pub const AFFINITY_FAILED: &str = "sched_setaffinity() failed";

pub fn affinity_notice(cpu: usize) -> String {
    format!("sched_setaffinity(): using cpu #{cpu}")
}

pub fn is_dir(files: &dyn crate::config::Files, path: &Path) -> Result<bool, Unread> {
    files.is_dir(path).map_err(|e| if e == Unread::NotGiven && files.whole() { Unread::Open(2, "No such file or directory".into()) } else { e })
}

pub fn chdir_failed(dir: impl std::fmt::Display, reason: impl std::fmt::Display) -> String {
    format!("chdir(\"{dir}\") failed {reason}")
}

pub fn fatal_exit(name: &str, pid: impl std::fmt::Display) -> String {
    format!("{name} {pid} exited with fatal code 2 and cannot be respawned")
}

pub fn thread_pools(main: &[Directive]) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for d in main.iter().filter(|d| d.name == "thread_pool" && (2..=3).contains(&d.args.len())) {
        if names.contains(&d.args[0]) { return Err(format!("duplicate thread pool \"{}\" in {}", d.args[0], d.at)) }
        let number = |v: &str| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) && v.parse::<i64>().is_ok();
        let mut threads = false;
        for a in &d.args[1..] {
            if let Some(v) = a.strip_prefix("threads=") {
                if !number(v) || v.parse::<i64>() == Ok(0) { return Err(format!("invalid threads value \"{a}\" in {}", d.at)) }
                threads = true;
            } else if a.strip_prefix("max_queue=").is_some_and(|v| !number(v)) {
                return Err(format!("invalid max_queue value \"{a}\" in {}", d.at));
            }
        }
        if !threads { return Err(format!("\"thread_pool\" must have \"threads\" parameter in {}", d.at)) }
        names.push(d.args[0].clone());
    }
    fn default_used(ds: &[Directive]) -> bool {
        ds.iter().any(|d| (d.name == "aio" && d.args.first().is_some_and(|a| a == "threads" || a == "threads=default")) || d.block.as_deref().is_some_and(default_used))
    }
    if !names.iter().any(|n| n == "default") && default_used(main) { names.push("default".to_string()); }
    Ok(names)
}

pub fn load_module(files: &dyn crate::config::Files, before: &[Directive], d: &Directive, prefix: &Path, journal: &mut Vec<super::journal::Event>, analysis: bool) -> Result<(), String> {
    let file = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let name = file(&d.args[0]);
    if before.iter().any(|b| ["events", "http", "mail", "stream"].contains(&b.name.as_str())) {
        return Err(format!("\"load_module\" directive is specified too late in {}", d.at));
    }
    let load = Load { path: files.nginx_prefix().unwrap_or(prefix).join(crate::try_files::os_path(&d.args[0])), at: d.at.clone() };
    if analysis { journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::Module(load))) } else { load.run(files)?; }
    if before.iter().any(|b| b.name == "load_module" && file(&b.args[0]) == name) {
        return Err(format!("module \"{}\" is already loaded in {}", name.trim_end_matches(".so"), d.at));
    }
    Ok(())
}

pub struct Load {
    pub path: PathBuf,
    pub at: String,
}

pub struct Directory {
    pub path: PathBuf,
    pub at: String,
}

impl Directory {
    pub fn run(&self, files: &dyn crate::config::Files) -> Result<bool, String> {
        let path = self.path.display();
        match is_dir(files, &self.path) {
            Ok(true) => Ok(true),
            Ok(false) => Err(format!("\"{path}\" is not a directory")),
            Err(Unread::NotGiven) => Ok(false),
            Err(Unread::Open(code, text) | Unread::Read(code, text)) => Err(format!("stat() \"{path}\" failed ({code}: {text})")),
        }
    }
}

impl Load {
    pub fn check(&self, files: &dyn crate::config::Files) -> Result<bool, String> {
        let given = self.run(files)?;
        match files.bytes(&self.path, None).ok().and_then(|bytes| super::module::other_version(&bytes)) {
            Some((module, nginx)) => Err(format!("module \"{}\" version {module} instead of {nginx} in {}", self.path.display(), self.at)),
            None => Ok(given),
        }
    }

    pub fn run(&self, files: &dyn crate::config::Files) -> Result<bool, String> {
        use crate::config::Unread;
        let header = match files.bytes(&self.path, Some(64)) {
            Err(Unread::NotGiven) if files.whole() => Err("cannot open shared object file: No such file or directory".to_string()),
            Err(Unread::NotGiven) => Ok(false),
            Err(Unread::Open(_, text)) => Err(format!("cannot open shared object file: {text}")),
            Err(Unread::Read(_, text)) => Err(format!("cannot read file data: {text}")),
            Ok(head) if head.len() < 64 => Err("file too short".to_string()),
            Ok(head) if !head.starts_with(b"\x7fELF") => Err("invalid ELF header".to_string()),
            Ok(_) => Ok(true),
        };
        header.map_err(|e| {
            let full = self.path.display();
            format!("dlopen() \"{full}\" failed ({full}: {e}) in {}", self.at)
        })
    }
}
