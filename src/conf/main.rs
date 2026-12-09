use super::*;

pub(super) fn user(host: &dyn Host, d: &Directive) -> Result<User, String> {
    account(host, &d.args[0], d.args.get(1).unwrap_or(&d.args[0]), &format!(" in {}", d.at))
}

pub(super) fn transparent(level: &[Directive]) -> bool {
    level.iter().any(|d| (d.name.ends_with("_bind") && d.args.get(1).is_some_and(|a| a == "transparent")) || d.block.as_deref().is_some_and(transparent))
}

pub(super) fn default_user(host: &dyn Host) -> Result<User, String> {
    let group = if host.group("nobody").is_err() && host.group("nogroup").is_ok() { "nogroup" } else { "nobody" };
    account(host, "nobody", group, "")
}

pub(super) fn account(host: &dyn Host, user: &str, group: &str, at: &str) -> Result<User, String> {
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

pub(super) fn cpu_affinity(host: &dyn Host, d: &Directive) -> Result<(bool, Vec<Vec<usize>>), String> {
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

pub(super) fn thread_pools(main: &[Directive]) -> Result<Vec<String>, String> {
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

pub(super) fn load_module(before: &[Directive], d: &Directive, prefix: &Path, journal: &mut Vec<super::journal::Event>) -> Result<(), String> {
    let file = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let name = file(&d.args[0]);
    if before.iter().any(|b| ["events", "http", "mail", "stream"].contains(&b.name.as_str())) {
        return Err(format!("\"load_module\" directive is specified too late in {}", d.at));
    }
    let load = Load { path: prefix.join(&d.args[0]), at: d.at.clone() };
    if crate::config::analyzing() { journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::Module(load))) } else { load.run()? }
    if before.iter().any(|b| b.name == "load_module" && file(&b.args[0]) == name) {
        return Err(format!("module \"{}\" is already loaded in {}", name.trim_end_matches(".so"), d.at));
    }
    Ok(())
}

pub(super) struct Load {
    pub(super) path: PathBuf,
    pub(super) at: String,
}

impl Load {
    pub(super) fn run(self) -> Result<(), String> {
        let text = |e: std::io::Error| e.to_string().split(" (os error").next().unwrap_or_default().to_string();
        let header = std::fs::File::open(&self.path).map_err(|e| format!("cannot open shared object file: {}", text(e))).and_then(|f| {
            let mut head = Vec::with_capacity(64);
            std::io::Read::read_to_end(&mut std::io::Read::take(f, 64), &mut head).map_err(|e| format!("cannot read file data: {}", text(e)))?;
            match head.len() {
                0..64 => Err("file too short".to_string()),
                _ if !head.starts_with(b"\x7fELF") => Err("invalid ELF header".to_string()),
                _ => Ok(()),
            }
        });
        header.map_err(|e| {
            let full = self.path.display();
            format!("dlopen() \"{full}\" failed ({full}: {e}) in {}", self.at)
        })
    }
}
