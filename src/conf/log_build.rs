use std::fs::File;

use super::*;
use super::building::{AccessLog, Cache, Target};
use super::log::{AccessPlain, ErrorPlain, Load, LogCachePlain, LogPlain, Open, TargetPlain};

fn connect(addr: SocketAddr) -> Option<File> {
    let socket = std::net::UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    socket.connect(addr).ok()?;
    Some(File::from(std::os::fd::OwnedFd::from(socket)))
}

#[derive(Default)]
pub(super) struct BuiltLogs {
    pub(super) files: Vec<Arc<crate::log::Log>>,
    buffers: Vec<Option<Arc<crate::log::Buffer>>>,
}

pub(super) fn build_logs(list: Vec<LogPlain>) -> BuiltLogs {
    let mut built = BuiltLogs::default();
    for LogPlain { syslog, buffer } in list {
        let file = Arc::new(crate::log::Log { file: std::sync::OnceLock::new(), syslog, unix: std::sync::OnceLock::new(), alerts: std::sync::OnceLock::new(), path: std::sync::OnceLock::new() });
        built.buffers.push(buffer.map(|(size, flush, gzip)| Arc::new(crate::log::Buffer::new(file.clone(), size as usize, flush, gzip))));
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
            Arc::new(AccessLog { target, format: Arc::clone(&formats[&format]), condition, gzip, buffer, failures: Default::default() })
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
        for file in &self.files {
            let _ = file.alerts.set(config.alert_logs.iter().map(Arc::downgrade).collect());
        }
    }
}

pub(super) fn log_cache_of((max, inactive, min_uses, valid): LogCachePlain) -> Arc<Cache> {
    Arc::new(Cache::new(max as usize, inactive, min_uses, valid))
}

pub(super) fn run(load: Load, logs: &[Arc<crate::log::Log>]) -> Result<(), String> {
    let analyzing = load.analysis;
    let file = match load.open {
        Open::Stderr => {
            use std::os::fd::AsFd;
            std::io::stderr().as_fd().try_clone_to_owned().map(File::from).map_err(|e| format!("dup() failed ({e})"))
        }
        Open::Path(path) => {
            if let Some(log) = logs.get(load.log) { let _ = log.path.set(path.clone()); }
            let target = if analyzing { Path::new("/dev/null") } else { path.as_path() };
            crate::log::open(target).map_err(|e| {
                let why = if load.at.is_empty() { crate::http::os_error(&e) } else { format!("({e})") };
                format!("open() \"{}\" failed {why}", path.display())
            })
        }
        Open::Syslog(_, _) if analyzing => File::open("/dev/null").map_err(|e| e.to_string()),
        Open::Syslog(_, server) if twinx_engine::addr::unix_url(&server).is_some() => {
            let path = twinx_engine::addr::unix_url(&server).map_or("", |(p, _)| p);
            let socket = std::os::unix::net::UnixDatagram::unbound().and_then(|s| s.set_nonblocking(true).map(|()| s)).map_err(|e| format!("socket() failed ({e}) in {}", load.at))?;
            if let Some(log) = logs.get(load.log) { let _ = log.unix.set((socket, std::path::PathBuf::from(path))); }
            return Ok(())
        }
        Open::Syslog(addr, server) => addr.and_then(connect).ok_or_else(|| format!("host not found in \"{server}\"")),
    };
    let file = file.map_err(|e| if load.at.is_empty() { e } else { format!("{e} in {}", load.at) })?;
    if let Some(log) = logs.get(load.log) { let _ = log.file.set(file); }
    Ok(())
}
