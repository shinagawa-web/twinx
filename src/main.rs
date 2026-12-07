mod auth;
mod autoindex;
mod charset;
mod body;
mod cache;
mod clock;
mod coding;
mod conf;
mod dav;
mod expires;
mod fastcgi;
mod browser;
mod referer;
mod scgi;
mod secure_link;
mod uwsgi;
mod explain;
mod geo;
mod geoip;
mod map;
mod memcached;
mod split;
mod sub;
mod ssi;
mod limit;
mod proxy_protocol;
mod config;
mod h2;
mod h3;
mod http;
mod log;
mod lua_directives;
mod mail;
mod stream_proxy;
mod mp4;
// Only the names are read so far, not the contexts and arguments.
#[allow(dead_code)]
mod nginx_directives;
mod ofc;
#[allow(dead_code)]
mod nginx_variables;
mod ocsp;
mod resolver;
mod shm;
mod spool;
mod stream;
mod stream_udp;
mod symlinks;
mod tls;
mod unix;
mod upgrade;
mod upstream;
mod userid;
mod vars;

use std::fs::OpenOptions;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libc::{SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGWINCH, c_int, pid_t, sigset_t};

const CONFIGURE: &str = "--with-http_ssl_module --with-http_v2_module --with-http_v3_module \
--with-http_gunzip_module --with-http_gzip_static_module --with-http_addition_module --with-http_sub_module --with-http_dav_module --with-http_auth_request_module --with-http_realip_module --with-http_stub_status_module --with-http_mp4_module --with-http_flv_module --with-http_random_index_module --with-http_secure_link_module --with-http_slice_module \
--with-mail --with-mail_ssl_module --with-stream --with-stream_realip_module --with-stream_ssl_module --with-stream_ssl_preread_module";

/// nginx-tests reads "with OpenSSL <version>" to tell which TLS features there are.
const TLS_LIBRARY: &str = "built with TLS by rustls, compatible with OpenSSL 3.5.7\nTLS SNI support enabled";

const USAGE: &str = "usage: twinx [-h] [-v|-V] [-t|-T] [-q] [-s signal] [-p prefix] [-c filename] [-e filename] [-g directives]
       twinx check <file>
       twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]

Commands:
  check          read a configuration without side effects and say what was read and left out
  explain        say which server and location a request goes to, and what they do with it

Options, as nginx's:
  -h, --help     this help
  -v, -V         show the version and exit
  -t             test the configuration and exit
  -T             test the configuration, dump it and exit
  -q             suppress non-error messages while testing the configuration
  -s signal      send a signal to the master process: stop, quit, reopen, reload
  -p prefix      set the prefix path (default: /usr/local/twinx/)
  -c filename    set the configuration file (default: conf/nginx.conf)
  -e filename    set the error log file (default: logs/error.log)
  -g directives  set global directives out of the configuration file

Run \"twinx check -h\" or \"twinx explain -h\" for more.";

const CHECK_USAGE: &str = "usage: twinx check <file>

Reads <file> as nginx 1.30.6 would, without creating, resolving or loading
anything it names. It stops where nginx would refuse the configuration, with
nginx's own message, and otherwise says what it read and lists, one line each
with the file and line, what twinx leaves out. A file without an http or events
block is read as what an http block holds, as a site file of conf.d is.

The exit status is 0 when it reads to the end, 1 when nginx would refuse the
configuration or the file cannot be read, and 2 when it is not given one file.";

#[derive(Debug, PartialEq)]
struct Args {
    help: bool,
    prefix: PathBuf,
    conf: PathBuf,
    error_log: PathBuf,
    globals: String,
    version: bool,
    test: bool,
    dump: bool,
    quiet: bool,
    signal: Option<c_int>,
}

const SIGNALS: [(&str, c_int); 4] = [("stop", SIGTERM), ("quit", SIGQUIT), ("reopen", SIGUSR1), ("reload", SIGHUP)];

fn args(list: &[String]) -> Result<Args, String> {
    let mut values = [("-p", "/usr/local/twinx/"), ("-c", "conf/nginx.conf"), ("-e", "logs/error.log"), ("-g", "")].map(|(o, v)| (o, v.to_string()));
    let (mut help, mut version, mut test, mut dump, mut quiet, mut signal) = (false, false, false, false, false, None);
    let mut it = list.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "-?" | "--help" => help = true,
            "-V" | "-v" => version = true,
            "-t" => test = true,
            "-T" => (test, dump) = (true, true),
            "-q" => quiet = true,
            "-s" => {
                let name = it.next().ok_or("option \"-s\" requires parameter")?;
                signal = Some(SIGNALS.iter().find(|(n, _)| n == name).ok_or_else(|| format!("invalid option: \"-s {name}\""))?.1);
            }
            _ => {
                let slot = values.iter_mut().find(|(o, _)| o == arg).ok_or_else(|| format!("invalid option: \"{arg}\""))?;
                slot.1 = it.next().cloned().ok_or_else(|| format!("option \"{arg}\" requires an argument"))?;
            }
        }
    }
    let [p, c, e, g] = values.map(|(_, v)| v);
    Ok(Args { help, prefix: p.into(), conf: c.into(), error_log: e.into(), globals: g, version, test, dump, quiet, signal })
}

fn load(a: &Args) -> Result<conf::Config, String> {
    let file = a.prefix.join(&a.conf);
    let text = std::fs::read_to_string(&file).map_err(|e| format!("open() \"{}\" failed ({e})", file.display()))?;
    let mut main = config::parse_in(&a.globals, Path::new("command line"), file.parent().unwrap_or(Path::new("")))?;
    main.extend(config::parse(&text, &file)?);
    if !main.iter().any(|d| d.name == "error_log") { main.extend(config::parse(&format!("error_log \"{}\" error;", a.error_log.display()), &file)?); }
    let config = conf::build(&main, &a.prefix)?;
    config.ignored.iter().for_each(|w| report("emerg", w, Some(&a.prefix.join(&a.error_log))));
    let warnings = config.warnings.iter().chain(config.conflicts.iter().map(|(_, w)| w));
    warnings.for_each(|w| report("warn", w, Some(&a.prefix.join(&a.error_log))));
    spool::make_dirs(&config.temp_paths, config.user.as_ref().map(|u| u.uid))?;
    Ok(config)
}

fn signal_set() -> sigset_t {
    // SAFETY: the set is initialised by sigemptyset before it is used.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [SIGQUIT, SIGTERM, SIGINT, SIGHUP, SIGUSR1] { libc::sigaddset(&mut set, s); }
        set
    }
}

fn wait_signal(set: &sigset_t) -> c_int {
    let mut sig = 0;
    // SAFETY: set is a valid signal set and sig a valid place for the result.
    unsafe { libc::sigwait(set, &mut sig) };
    sig
}

/// What the master knows of a binary upgrade: the new binary's process while it runs, and whether
/// its own workers were let go by SIGWINCH (nginx's ngx_new_binary and ngx_noaccepting).
#[derive(Default)]
struct Upgrade {
    new_binary: pid_t,
    noaccepting: bool,
}

/// Waits for a signal of the set until the time given, if any: None when the time comes first.
fn wait_signal_until(set: &sigset_t, until: Option<Instant>) -> Option<c_int> {
    let Some(until) = until else { return Some(wait_signal(set)) };
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() { return None }
        let ts = libc::timespec { tv_sec: left.as_secs() as libc::time_t, tv_nsec: left.subsec_nanos() as libc::c_long };
        // SAFETY: set and ts are valid; no siginfo is asked for.
        let sig = unsafe { libc::sigtimedwait(set, std::ptr::null_mut(), &ts) };
        if sig > 0 { return Some(sig) }
    }
}

/// One run of nginx's cache manager over every cache (ngx_cache_manager_process_handler), which
/// twinx runs in the master between signals: gives how long until the next run.
fn manage(config: &conf::Config) -> Duration {
    let next = config.caches.iter().map(|z| z.manage()).min().unwrap_or(Duration::from_secs(3600));
    next.clamp(Duration::from_millis(1), Duration::from_secs(3600))
}

/// When nginx's cache manager process first runs: as it starts, with the master or after a
/// reload, if there are caches.
fn manager_start(config: &conf::Config) -> Option<Instant> {
    (!config.caches.is_empty()).then(Instant::now)
}

/// One run of nginx's cache loader over every cache that is still cold
/// (ngx_cache_loader_process_handler), which twinx runs in the master between signals: gives how
/// long until the next run, or None when every cache is loaded.
fn load_caches(config: &conf::Config) -> Option<Duration> {
    config.caches.iter().filter_map(|z| z.load()).min().map(|d| d.clamp(Duration::from_millis(1), Duration::from_secs(3600)))
}

/// When nginx's cache loader process runs: a minute after it starts, with the master or after a
/// reload, if there are caches.
fn loader_start(config: &conf::Config) -> Option<Instant> {
    (!config.caches.is_empty()).then(|| Instant::now() + Duration::from_secs(60))
}

fn run(a: &Args) -> Result<(), String> {
    let mut config = Arc::new(load(a)?);
    shm::share_counters()?;
    let mut notices = Vec::new();
    let inherited = upgrade::inherit(&mut notices);
    for (level, msg) in &notices {
        let logs = match *level { "notice" => &config.notice_logs, "emerg" => &config.emerg_logs, _ => &config.alert_logs };
        log(logs, level, msg)
    }
    if let Some(i) = &inherited { h3::inherit(&i.datagram); stream_udp::inherit(&i.datagram) }
    let mut listeners = http::bind(&config, inherited.as_ref().map_or(&[][..], |i| &i.stream))?;
    let inheriting = inherited.is_some();
    let taken = inherited.as_ref().map_or_else(Vec::new, upgrade::Inherited::unix);
    // The inherited sockets the configuration does not name are closed here, as in nginx.
    drop(inherited);
    let set = signal_set();
    let mut master = set;
    // SAFETY: the master is single-threaded here; blocking signals has no other effect on it.
    unsafe { for s in [SIGCHLD, SIGUSR2, SIGWINCH] { libc::sigaddset(&mut master, s); } libc::sigprocmask(libc::SIG_BLOCK, &master, std::ptr::null_mut()) };
    // As ngx_parent: a SIGUSR2 is ignored while this parent runs, which is the old master for a
    // new binary. A new binary does not become a daemon again, but counts as one, as in nginx.
    // SAFETY: getppid() has no preconditions.
    let mut parent = unsafe { libc::getppid() };
    let daemonized = inheriting || config.daemon;
    if config.daemon && !inheriting { parent = std::process::id() as pid_t; daemon()? }
    let pid = config.pid.clone();
    std::fs::write(&pid, format!("{}\n", std::process::id())).map_err(|e| format!("open() \"{}\" failed ({e})", pid.display()))?;
    // nginx names itself at startup ("nginx/x.y.z", ngx_os_status); twinx writes its own name.
    log(&config.notice_logs, "notice", http::NAME);
    if !config.master_process {
        set_environment(&config);
        serve(&config, &listeners, &set);
        remove_unix_sockets(&config, &listeners, &taken, parent);
        let _ = std::fs::remove_file(&pid);
        return Ok(())
    }
    let mut workers = spawn(&config, &listeners, &set)?;
    let mut old = Vec::new();
    let mut up = Upgrade::default();
    let mut managing = manager_start(&config);
    let mut loading = loader_start(&config);
    let sig = loop {
        let Some(sig) = wait_signal_until(&master, [managing, loading].into_iter().flatten().min()) else {
            let now = Instant::now();
            if loading.is_some_and(|t| t <= now) { loading = load_caches(&config).map(|d| Instant::now() + d) }
            if managing.is_some_and(|t| t <= now) { managing = Some(Instant::now() + manage(&config)) }
            continue
        };
        if sig == SIGCHLD { reap(&config, &listeners, &set, &mut workers, &mut old, &mut up); continue }
        if sig == SIGUSR1 {
            reopen(&config, config.user.as_ref().map(|u| u.uid));
            // SAFETY: a plain system call on the process ids of the workers.
            workers.iter().for_each(|&(w, _)| unsafe { libc::kill(w, SIGUSR1); });
            continue
        }
        if sig == SIGUSR2 {
            // nginx ignores it in a new binary while the old master runs, and in an old master
            // while its new binary runs.
            // SAFETY: getppid() has no preconditions.
            if unsafe { libc::getppid() } == parent || up.new_binary > 0 { continue }
            log(&config.notice_logs, "notice", "changing binary");
            let fds: Vec<_> = listeners.iter().map(|l| std::os::fd::AsRawFd::as_raw_fd(&l.0)).chain(h3::fds()).chain(stream_udp::fds()).collect();
            match upgrade::exec(&config, &fds) {
                Ok(p) => { log(&config.notice_logs, "notice", &format!("start new binary process {p}")); up.new_binary = p }
                Err(e) => alert(&config, &e),
            }
            continue
        }
        if sig == SIGWINCH {
            // Only a daemon lets its workers go on SIGWINCH, as in nginx; the master stays.
            if daemonized {
                up.noaccepting = true;
                // nginx's cache manager and loader go with the workers.
                (managing, loading) = (None, None);
                // SAFETY: a plain system call on the process ids of the workers.
                workers.iter().for_each(|&(w, _)| unsafe { libc::kill(w, SIGQUIT); });
                old.extend(workers.drain(..).map(|(w, _)| w));
            }
            continue
        }
        if sig != SIGHUP { break sig }
        if up.new_binary > 0 {
            // With a new binary running, a reload starts workers again on the configuration the
            // old master has, for going back to the old binary.
            workers.extend(spawn(&config, &listeners, &set)?);
            up.noaccepting = false;
            (managing, loading) = (manager_start(&config), loader_start(&config));
            continue
        }
        log(&config.notice_logs, "notice", "reconfiguring");
        let Ok((new, open)) = load(a).map(Arc::new).and_then(|c| Ok((c.clone(), http::bind(&c, &listeners)?))).map_err(|e| emerg(&e, Some(&a.prefix.join(&a.error_log)))) else { continue };
        let replaced = std::mem::replace(&mut workers, spawn(&new, &open, &set)?);
        (config, listeners) = (new, open);
        (managing, loading) = (manager_start(&config), loader_start(&config));
        // SAFETY: a plain system call on the process ids of the workers being replaced.
        replaced.iter().for_each(|&(w, _)| unsafe { libc::kill(w, SIGQUIT); });
        old.extend(replaced.into_iter().map(|(w, _)| w));
    };
    stop(&config, &workers.into_iter().map(|(w, _)| w).chain(old).collect::<Vec<_>>(), sig);
    if up.new_binary > 0 {
        // The new binary runs on with the sockets and the pid file; the old master's goes.
        let _ = std::fs::remove_file(upgrade::oldbin(&pid));
        return Ok(())
    }
    remove_unix_sockets(&config, &listeners, &taken, parent);
    let _ = std::fs::remove_file(&pid);
    Ok(())
}

/// nginx's master removes the files of its unix sockets on exit (ngx_close_listening_sockets),
/// but not those it took from an old master that still runs.
fn remove_unix_sockets(config: &conf::Config, listeners: &[(TcpListener, SocketAddr)], taken: &[SocketAddr], parent: pid_t) {
    // SAFETY: getppid() has no preconditions.
    let parent_runs = unsafe { libc::getppid() } == parent;
    for path in listeners.iter().filter(|l| !(parent_runs && taken.contains(&l.1))).filter_map(|l| unix::path(&l.1)) {
        if let Err(e) = std::fs::remove_file(&path) { log(&config.emerg_logs, "emerg", &format!("unlink() {} failed {}", path.display(), http::os_error(&e))) }
    }
}

fn daemon() -> Result<(), String> {
    let failed = |call: &str| format!("{call} failed ({})", std::io::Error::last_os_error());
    // SAFETY: the master has no other threads, and the parent only exits.
    match unsafe { libc::fork() } { -1 => return Err(failed("fork()")), 0 => {} _ => std::process::exit(0) }
    // SAFETY: plain system calls on this process and its standard descriptors.
    if unsafe { libc::setsid() } == -1 { return Err(failed("setsid()")) }
    let null = OpenOptions::new().read(true).write(true).open("/dev/null").map_err(|e| format!("open(\"/dev/null\") failed ({e})"))?;
    for (fd, name) in [(0, "STDIN"), (1, "STDOUT")] {
        if unsafe { libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&null), fd) } == -1 { return Err(failed(&format!("dup2({name})"))) }
    }
    Ok(())
}

/// Starts the workers, each with its number next to its pid: a worker that dies is started again
/// under the same number, whatever happened to the others (nginx's ngx_processes[i].data).
fn spawn(config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t) -> Result<Vec<(pid_t, usize)>, String> {
    log(&config.notice_logs, "notice", "start worker processes");
    let mut started = Vec::new();
    for n in 0..config.workers {
        let w = start(config, listeners, set, n).inspect_err(|_| stop(config, &started, SIGTERM))?;
        started.push(w);
    }
    Ok(started.into_iter().zip(0..).collect())
}

/// Starts worker `n` (counted from 0), the number its CPUs go by.
fn start(config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t, n: usize) -> Result<pid_t, String> {
    let mut gate = [-1; 2];
    // SAFETY: pipe() only writes the two descriptors it is given a place for.
    if unsafe { libc::pipe(gate.as_mut_ptr()) } == -1 { gate = [-1; 2] }
    // SAFETY: the master has no other threads, so the child starts in a consistent state.
    let child = unsafe { libc::fork() };
    if child == 0 { wait_for_master(gate) }
    let w = forked(child, config, listeners, set, n);
    if let Ok(w) = &w { log(&config.notice_logs, "notice", &format!("start worker process {w}")) }
    // SAFETY: both descriptors are this process's own and are not used again.
    gate.iter().filter(|&&fd| fd >= 0).for_each(|&fd| unsafe { libc::close(fd); });
    w
}

/// A worker answers only once the master has logged its start, so the log never lags its answers.
fn wait_for_master([read, write]: [i32; 2]) {
    if read < 0 { return }
    let mut byte = 0u8;
    // SAFETY: plain system calls on the pipe this process inherited, reading into a local byte.
    unsafe {
        libc::close(write);
        while libc::read(read, (&raw mut byte).cast(), 1) == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {}
        libc::close(read);
    }
}

fn reap(config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t, workers: &mut Vec<(pid_t, usize)>, old: &mut Vec<pid_t>, up: &mut Upgrade) {
    let mut status = 0;
    // SAFETY: waitpid() only writes the status it is given a place for.
    while let pid @ 1.. = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) } {
        if pid == up.new_binary {
            exited(config, "new binary process", pid, status);
            back_from_new_binary(config, listeners, set, workers, up);
            continue
        }
        exited(config, "worker process", pid, status);
        old.retain(|&w| w != pid);
        let Some(slot) = workers.iter().position(|&(w, _)| w == pid) else { continue };
        if libc::WEXITSTATUS(status) == 2 {
            alert(config, &format!("worker process {pid} exited with fatal code 2 and cannot be respawned"));
            workers.remove(slot);
            continue
        }
        match start(config, listeners, set, workers[slot].1) {
            Ok(w) => workers[slot].0 = w,
            Err(e) => { alert(config, &e); alert(config, "could not respawn worker process"); workers.remove(slot); }
        }
    }
}

/// The new binary is gone: the old master takes its pid file back and, if it let its workers go,
/// starts them again (ngx_reap_children).
fn back_from_new_binary(config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t, workers: &mut Vec<(pid_t, usize)>, up: &mut Upgrade) {
    let old = upgrade::oldbin(&config.pid);
    if let Err(e) = std::fs::rename(&old, &config.pid) {
        let binary = std::env::args().next().unwrap_or_default();
        alert(config, &format!("rename() {} back to {} failed {} after the new binary process \"{binary}\" exited", old.display(), config.pid.display(), http::os_error(&e)));
    }
    up.new_binary = 0;
    if std::mem::take(&mut up.noaccepting) {
        match spawn(config, listeners, set) {
            Ok(w) => workers.extend(w),
            Err(e) => alert(config, &e),
        }
    }
}

/// Passes `sig` on to the workers and waits for them to exit. A TERM or INT that arrives during a
/// graceful shutdown is passed on too, so that it cuts the shutdown short, as in nginx.
fn stop(config: &conf::Config, workers: &[pid_t], sig: c_int) {
    // SAFETY: a plain system call on the workers' process ids.
    let send = |left: &[pid_t], sig| left.iter().for_each(|&w| unsafe { libc::kill(w, sig); });
    send(workers, sig);
    let mut waiting = signal_set();
    // SAFETY: the set is initialised; it and SIGCHLD are blocked in the master from its start.
    unsafe { libc::sigaddset(&mut waiting, SIGCHLD) };
    let mut left = workers.to_vec();
    loop {
        // Checked before each wait: a worker that exits after this leaves a SIGCHLD pending.
        left.retain(|&w| {
            let mut status = 0;
            // SAFETY: waitpid() only writes the status it is given a place for.
            let done = unsafe { libc::waitpid(w, &mut status, libc::WNOHANG) };
            if done == w { exited(config, "worker process", w, status) }
            done == 0
        });
        if left.is_empty() { break }
        match wait_signal(&waiting) {
            s @ (SIGTERM | SIGINT) if sig == SIGQUIT => send(&left, s),
            _ => {}
        }
    }
}

fn exited(config: &conf::Config, name: &str, pid: pid_t, status: c_int) {
    if libc::WIFSIGNALED(status) {
        let core = if libc::WCOREDUMP(status) { " (core dumped)" } else { "" };
        alert(config, &format!("{name} {pid} exited on signal {}{core}", libc::WTERMSIG(status)))
    } else {
        log(&config.notice_logs, "notice", &format!("{name} {pid} exited with code {}", libc::WEXITSTATUS(status)))
    }
}

/// Not inlined, so that each process counts what it runs here in its own coverage profile.
#[inline(never)]
fn forked(child: pid_t, config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t, n: usize) -> Result<pid_t, String> {
    if child == 0 { worker(config, listeners, set, n) }
    (child > 0).then_some(child).ok_or_else(|| format!("fork() failed ({})", std::io::Error::last_os_error()))
}

fn worker(config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t, n: usize) -> ! {
    set_environment(config);
    let limit = config.rlimit_nofile.map(|n| libc::rlimit { rlim_cur: n, rlim_max: n });
    // SAFETY: setrlimit() only reads the structure it is given.
    if let Some(l) = limit { unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &l) }; }
    if let Some(n) = config.rlimit_core {
        let l = libc::rlimit { rlim_cur: n, rlim_max: n };
        // SAFETY: setrlimit() only reads the structure it is given.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &l) } == -1 { alert(config, &format!("setrlimit(RLIMIT_CORE, {n}) failed {}", http::os_error(&std::io::Error::last_os_error()))) }
    }
    // SAFETY: setpriority() changes only this process's nice value.
    if config.priority != 0 && unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, config.priority) } == -1 {
        alert(config, &format!("setpriority({}) failed {}", config.priority, http::os_error(&std::io::Error::last_os_error())));
    }
    if let Some(u) = &config.user { switch_user(config, u) }
    if let Some(cpus) = config.worker_cpus(n) { set_affinity(config, &cpus) }
    if let Some((dir, Err(e))) = config.working_directory.as_ref().map(|d| (d, std::env::set_current_dir(d))) {
        let reason = e.to_string().split(" (os error").next().unwrap_or_default().to_string();
        alert(config, &format!("chdir(\"{}\") failed ({}: {reason})", dir.display(), e.raw_os_error().unwrap_or(0)));
        std::process::exit(2)
    }
    let listeners = http::own(listeners, n).unwrap_or_else(|e| fail(&format!("dup() failed ({e})"), None));
    serve(config, &listeners, set);
    std::process::exit(0)
}

/// Binds this worker to `cpus`, as ngx_setaffinity: a notice for each CPU, then
/// sched_setaffinity(), whose failure (an empty mask, or no such CPU online) is an alert.
fn set_affinity(config: &conf::Config, cpus: &[usize]) {
    // SAFETY: an all-zero cpu_set_t is the empty set CPU_ZERO makes.
    let mut mask: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &c in cpus {
        log(&config.notice_logs, "notice", &format!("sched_setaffinity(): using cpu #{c}"));
        // SAFETY: CPU_SET only writes the bit for a CPU below CPU_SETSIZE (1024), as the masks are.
        unsafe { libc::CPU_SET(c, &mut mask) };
    }
    // SAFETY: sched_setaffinity() only reads the set it is given, for this process.
    if unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mask) } == -1 {
        alert(config, &format!("sched_setaffinity() failed {}", http::os_error(&std::io::Error::last_os_error())));
    }
}

/// What a worker (or the single process of "master_process off") runs with, as nginx's
/// ngx_set_environment: only what "env" names, and TZ. TZ keeps the value the process started
/// with, though: nginx's process has read its zone before the configuration
/// (ngx_timezone_update) and glibc's localtime_r() does not read TZ again, so "env TZ=..." changes
/// no time nginx writes, while chrono would read the new TZ on its next call.
fn set_environment(config: &conf::Config) {
    let started = std::env::var_os("TZ");
    let mut env = config.environment(std::env::vars_os());
    env.retain(|(k, _)| k != "TZ");
    env.extend(started.map(|tz| ("TZ".into(), tz)));
    // SAFETY: this process has no other threads yet (the master has none when it forks and the
    // runtime starts after this), so nothing reads the environment while it changes.
    unsafe {
        libc::clearenv();
        // A name set_var() refuses (empty, as of "env =x") is one nobody can look up anyway.
        env.iter().filter(|(k, _)| !k.is_empty()).for_each(|(k, v)| std::env::set_var(k, v));
    }
}

fn serve(config: &Arc<conf::Config>, listeners: &[(TcpListener, SocketAddr)], set: &sigset_t) {
    crate::clock::keep_for(config.timer_resolution);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| fail(&e.to_string(), None));
    tokio::task::LocalSet::new().block_on(&runtime, async {
        let accepting = http::accept(config.clone(), listeners).unwrap_or_else(|e| fail(&e, None));
        let signals = signal_fd(set).unwrap_or_else(|e| fail(&format!("signalfd() failed ({e})"), None));
        let mut sig = SIGHUP;
        while sig == SIGHUP || sig == SIGUSR1 {
            sig = next_signal(&signals).await;
            if sig == SIGUSR1 { reopen(config, None) }
        }
        if sig == SIGQUIT {
            log(&config.notice_logs, "notice", "gracefully shutting down");
            quit(config, &signals, http::shut_down(accepting, config.shutdown_timeout)).await
        }
    });
    // As nginx's worker does when it exits, on stop, quit and the end of a reload.
    crate::log::flush_all();
}

/// Runs a graceful shutdown, unless a TERM or INT comes first, whether it is pending already or
/// arrives later: nginx's worker checks for terminating before quitting on each pass, so TERM wins
/// over QUIT even when the kernel hands the lower-numbered QUIT over first.
async fn quit(config: &conf::Config, signals: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>, shutting: impl Future<Output = ()>) {
    let terminate = async {
        loop {
            match next_signal(signals).await {
                SIGTERM | SIGINT => break,
                SIGUSR1 => reopen(config, None),
                _ => {}
            }
        }
    };
    tokio::select! { biased; () = terminate => {}, () = shutting => {} }
}

fn reopen(config: &conf::Config, owner: Option<libc::uid_t>) {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    log(&config.notice_logs, "notice", "reopening logs");
    // Buffered lines go to the file they were logged for, as nginx's ngx_reopen_files flushes first.
    crate::log::flush_all();
    for (path, file) in &config.logs {
        let new = match OpenOptions::new().create(true).append(true).open(path) {
            Ok(new) => new,
            Err(e) => { log(&config.emerg_logs, "emerg", &spool::failed("open()", path, &e)); continue }
        };
        if let Some(uid) = owner {
            let owned = std::fs::metadata(path).map_err(|e| spool::failed("stat()", path, &e)).and_then(|m| {
                if m.uid() != uid { std::os::unix::fs::chown(path, Some(uid), None).map_err(|e| spool::failed("chown()", path, &e))? }
                if m.mode() & 0o600 != 0o600 { std::fs::set_permissions(path, std::fs::Permissions::from_mode(m.mode() | 0o600)).map_err(|e| spool::failed("chmod()", path, &e))? }
                Ok(())
            });
            if let Err(e) = owned { log(&config.emerg_logs, "emerg", &e); continue }
        }
        // SAFETY: both are open descriptors of this process; the one every holder of the file writes to now names the new file.
        unsafe { libc::dup3(new.as_raw_fd(), file.file.as_raw_fd(), libc::O_CLOEXEC) };
    }
}

fn switch_user(config: &conf::Config, u: &conf::User) {
    let failed = |call: String| {
        let e = std::io::Error::last_os_error();
        let text = e.to_string();
        log(&config.emerg_logs, "emerg", &format!("{call} failed ({}: {})", e.raw_os_error().unwrap_or(0), text.split(" (os error").next().unwrap_or_default()));
    };
    // SAFETY: plain system calls with ids, and a name ended by a zero byte, that the configuration holds.
    if unsafe { libc::setgid(u.gid) } == -1 { failed(format!("setgid({})", u.gid)); std::process::exit(2) }
    if unsafe { libc::initgroups(u.name.as_ptr(), u.gid) } == -1 { failed(format!("initgroups({}, {})", u.name.to_string_lossy(), u.gid)) }
    if unsafe { libc::setuid(u.uid) } == -1 { failed(format!("setuid({})", u.uid)); std::process::exit(2) }
}

fn signal_fd(set: &sigset_t) -> std::io::Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    use std::os::fd::FromRawFd;
    // SAFETY: set is a valid signal set; the descriptor returned is owned by nothing else.
    let fd = unsafe { libc::signalfd(-1, set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if fd < 0 { return Err(std::io::Error::last_os_error()) }
    // SAFETY: fd is a new descriptor of this process, which the AsyncFd owns and closes.
    unsafe { tokio::io::unix::AsyncFd::register_with_interest(std::os::fd::OwnedFd::from_raw_fd(fd), tokio::io::Interest::READABLE) }.map_err(|e| e.into_parts().1)
}

async fn next_signal(fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>) -> c_int {
    use std::os::fd::AsRawFd;
    loop {
        let Ok(mut ready) = fd.readable().await else { return SIGTERM };
        // SAFETY: an all-zero signalfd_siginfo is valid, and the read writes at most its size into it.
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        let n = unsafe { libc::read(fd.as_raw_fd(), (&mut info as *mut libc::signalfd_siginfo).cast(), size_of::<libc::signalfd_siginfo>()) };
        if n == size_of::<libc::signalfd_siginfo>() as isize { return info.ssi_signo as c_int }
        ready.clear_ready();
    }
}

fn main() {
    let list: Vec<String> = std::env::args().skip(1).collect();
    if list.first().is_some_and(|c| c == "check") { std::process::exit(check(&list[1..])) }
    if list.first().is_some_and(|c| c == "explain") { std::process::exit(explain(&list[1..])) }
    let a = args(&list).unwrap_or_else(|e| { eprintln!("twinx: {e}"); std::process::exit(1) });
    if a.help { println!("{USAGE}"); return }
    if a.version {
        eprintln!("twinx version: {}\n{TLS_LIBRARY}\nconfigure arguments: {CONFIGURE}", http::NAME);
        if !a.test { return }
    }
    if a.test { std::process::exit(test(&a)) }
    if let Some(sig) = a.signal { std::process::exit(signal(&a, sig)) }
    if let Err(e) = run(&a) { fail(&e, Some(&a.prefix.join(&a.error_log))) }
}

/// `twinx check <file>`: reads a configuration for checking and explaining, without creating,
/// resolving or loading anything it names, and says what it read and what it left out.
fn check(list: &[String]) -> i32 {
    if list.first().is_some_and(|a| a == "-h" || a == "--help") { println!("{CHECK_USAGE}"); return 0 }
    let [file] = list else { eprintln!("{}\nrun \"twinx check -h\" for more", CHECK_USAGE.lines().next().unwrap_or_default()); return 2 };
    let file = PathBuf::from(file);
    let (read, notes) = config::analysis(|| analyze(&file));
    if let Ok((files, wrapped, _)) = &read {
        let included = files - 1;
        println!("read {} and {included} included file{}", file.display(), if included == 1 { "" } else { "s" });
        if *wrapped { println!("read as what an http block holds: it has no http or events block") }
    }
    notes.iter().for_each(|n| println!("{n}"));
    if let Ok((_, _, config)) = &read {
        config.ignored.iter().chain(&config.warnings).for_each(|w| println!("warning: {w}"));
        config.conflicts.iter().for_each(|(at, w)| println!("warning: {w} in {at}"));
    }
    read.map_or_else(|e| { eprintln!("twinx: {e}"); 1 }, |_| 0)
}

/// `twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]`: reads the configuration as
/// `twinx check` does and says where the request goes; `explain::USAGE` tells the output.
fn explain(list: &[String]) -> i32 {
    if list.first().is_some_and(|a| a == "-h" || a == "--help") { println!("{}", explain::USAGE); return 0 }
    if list.len() < 3 { eprintln!("{}", explain::missing()); return 2 }
    let file = PathBuf::from(&list[0]);
    let ask = match explain::ask(&list[1..]) { Ok(a) => a, Err(e) => { eprintln!("twinx: {e}"); return 2 } };
    let (read, _) = config::analysis(|| analyze(&file));
    match read.and_then(|(_, _, config)| explain::explain(&config, &ask)) {
        Ok(lines) => { lines.iter().for_each(|l| println!("{l}")); 0 }
        Err(e) => { eprintln!("twinx: {e}"); 1 }
    }
}

/// Reads and builds `file`, returning how many files were read and whether the file was taken as
/// what an http block holds, as a site file of conf.d is, and what was built.
fn analyze(file: &Path) -> Result<(usize, bool, conf::Config), String> {
    let text = std::fs::read_to_string(file).map_err(|e| spool::failed("open()", file, &e))?;
    config::DUMP.set(Some(Vec::new()));
    let parsed = config::parse(&text, file);
    let files = 1 + config::DUMP.take().map_or(0, |d| d.len());
    let mut main = parsed?;
    let wrapped = !main.iter().any(|d| d.name == "http" || d.name == "events");
    if wrapped {
        let at = format!("{}:1", file.display());
        let http = config::Directive { name: "http".into(), args: Vec::new(), block: Some(main), at: at.clone() };
        main = vec![config::Directive { name: "events".into(), args: Vec::new(), block: Some(Vec::new()), at }, http];
    }
    let config = conf::build(&main, file.parent().unwrap_or(Path::new("")))?;
    Ok((files, wrapped, config))
}

fn test(a: &Args) -> i32 {
    let file = a.prefix.join(&a.conf);
    if a.dump { config::DUMP.set(Some(Vec::new())) }
    let checked = load(a).and_then(|config| {
        if !a.quiet { eprintln!("twinx: the configuration file {} syntax is ok", file.display()) }
        OpenOptions::new().create(true).write(true).open(&config.pid).map_err(|e| spool::failed("open()", &config.pid, &e))
    });
    if let Err(e) = checked {
        emerg(&e, Some(&a.prefix.join(&a.error_log)));
        eprintln!("twinx: configuration file {} test failed", file.display());
        return 1
    }
    if !a.quiet { eprintln!("twinx: configuration file {} test is successful", file.display()) }
    if a.dump {
        let mut files = vec![(file.clone(), std::fs::read_to_string(&file).unwrap_or_default())];
        files.extend(config::DUMP.take().unwrap_or_default());
        let mut out = std::io::stdout().lock();
        let mut seen = std::collections::HashSet::new();
        for (name, text) in files.iter().filter(|(name, _)| seen.insert(name.clone())) {
            let _ = write!(out, "# configuration file {}:\n{text}\n", name.display());
        }
        let _ = out.flush();
    }
    0
}

fn signal(a: &Args, sig: c_int) -> i32 {
    let log = a.prefix.join(&a.error_log);
    let config = load(a).unwrap_or_else(|e| fail(&e, Some(&log)));
    let pid = &config.pid;
    let text = match std::fs::read(pid) {
        Ok(text) => text,
        Err(e) => { report("error", &spool::failed("open()", pid, &e), Some(&log)); return 1 }
    };
    let text = String::from_utf8_lossy(&text);
    let text = text.trim_end_matches(['\r', '\n']);
    let Some(n) = text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse::<pid_t>().ok()).flatten() else {
        report("error", &format!("invalid PID number \"{text}\" in \"{}\"", pid.display()), Some(&log));
        return 1
    };
    // SAFETY: kill() takes plain numbers.
    if unsafe { libc::kill(n, sig) } == 0 { return 0 }
    let e = std::io::Error::last_os_error();
    let reason = e.to_string().split(" (os error").next().unwrap_or_default().to_string();
    report("alert", &format!("kill({n}, {sig}) failed ({}: {reason})", e.raw_os_error().unwrap_or(0)), Some(&log));
    1
}

fn fail(msg: &str, log: Option<&Path>) -> ! {
    emerg(msg, log);
    std::process::exit(1)
}

fn alert(config: &conf::Config, msg: &str) {
    log(&config.alert_logs, "alert", msg)
}

fn log(logs: &[Arc<crate::log::Log>], level: &str, msg: &str) {
    let time = chrono::Local::now().format("%Y/%m/%d %H:%M:%S");
    let line = format!("{time} [{level}] {}#0: {msg}\n", std::process::id());
    logs.iter().for_each(|f| { let _ = f.write_all(line.as_bytes()); });
}

fn emerg(msg: &str, log: Option<&Path>) {
    report("emerg", msg, log)
}

fn report(level: &str, msg: &str, log: Option<&Path>) {
    eprintln!("twinx: [{level}] {msg}");
    let time = chrono::Local::now().format("%Y/%m/%d %H:%M:%S");
    let line = format!("{time} [{level}] {}#0: {msg}\n", std::process::id());
    let file = log.and_then(|p| OpenOptions::new().create(true).append(true).open(p).ok());
    let _ = file.map(|mut f| f.write_all(line.as_bytes()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_goes_on_once_the_master_closes_the_gate() {
        let mut gate = [-1; 2];
        assert_eq!(unsafe { libc::pipe(gate.as_mut_ptr()) }, 0);
        wait_for_master(gate);
        assert_eq!(unsafe { libc::fcntl(gate[0], libc::F_GETFD) }, -1);
        wait_for_master([-1, -1]);
    }

    #[test]
    fn nginx_variables() {
        let find = |name: &str, protocol: &str| {
            let v = nginx_variables::NGINX_VARIABLES.iter().find(|v| v.name == name && v.protocol == protocol).unwrap();
            (v.module, v.prefix)
        };
        assert_eq!(find("remote_addr", "http"), ("core", false));
        assert_eq!(find("upstream_addr", "http"), ("upstream", false));
        assert_eq!(find("realip_remote_addr", "http"), ("realip", false));
        assert_eq!(find("geoip_country_code", "http"), ("geoip", false));
        assert_eq!(find("http_", "http"), ("core", true));
        assert_eq!(find("upstream_http_", "http"), ("upstream", true));
        assert_eq!(find("remote_addr", "stream"), ("core", false));
        assert_eq!(find("invalid_referer", "http"), ("referer", false));
        assert_eq!(find("secure_link_expires", "http"), ("secure_link", false));
        assert!(!nginx_variables::NGINX_VARIABLES.iter().any(|v| v.name == "proxy_add_via"));
        let names: Vec<_> = nginx_variables::NGINX_VARIABLES.iter().map(|v| (v.name, v.protocol)).collect();
        assert!(names.windows(2).all(|w| w[0] < w[1]));
    }

    fn strings(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn command_line() {
        let a = args(&strings(&["-p", "/t/", "-c", "nginx.conf", "-e", "error.log", "-g", "pid x;"])).unwrap();
        assert_eq!((a.prefix.to_str(), a.conf.to_str(), a.globals.as_str()), (Some("/t/"), Some("nginx.conf"), "pid x;"));
        assert!(args(&strings(&["-V"])).unwrap().version);
        assert!(["-h", "-?", "--help"].iter().all(|h| args(&strings(&[h])).unwrap().help));
        assert!(!args(&strings(&["-t"])).unwrap().help);
        assert!(USAGE.contains("\n       twinx check <file>\n") && USAGE.contains("\n       twinx explain <config> "));
        let a = args(&strings(&["-T", "-q", "-s", "reopen"])).unwrap();
        assert_eq!((a.test, a.dump, a.quiet, a.signal), (true, true, true, Some(SIGUSR1)));
        assert_eq!(args(&strings(&["-s", "x"])).unwrap_err(), "invalid option: \"-s x\"");
        assert_eq!(args(&strings(&["-s"])).unwrap_err(), "option \"-s\" requires parameter");
        assert_eq!(args(&strings(&["-x"])).unwrap_err(), "invalid option: \"-x\"");
        assert_eq!(args(&strings(&["-p"])).unwrap_err(), "option \"-p\" requires an argument");
    }

    #[test]
    fn subcommand_help_and_missing_arguments() {
        assert_eq!(check(&strings(&["-h"])), 0);
        assert_eq!(check(&strings(&["--help"])), 0);
        assert_eq!(check(&[]), 2);
        assert_eq!(explain(&strings(&["-h"])), 0);
        assert_eq!(explain(&strings(&["--help"])), 0);
        assert_eq!(explain(&[]), 2);
        assert_eq!(explain(&strings(&["t.conf"])), 2);
        assert_eq!(explain(&strings(&["t.conf", "GET"])), 2);
    }

    #[test]
    fn alert_goes_to_the_main_error_logs() {
        let dir = std::env::temp_dir().join(format!("twinx-alert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = config::parse("error_log a.log; error_log b.log emerg; events { }", Path::new("t.conf")).unwrap();
        alert(&conf::build(&main, &dir).unwrap(), "chdir(\"wd\") failed");
        let a = std::fs::read_to_string(dir.join("a.log")).unwrap();
        assert!(a.ends_with(&format!(" [alert] {}#0: chdir(\"wd\") failed\n", std::process::id())));
        assert_eq!(std::fs::read_to_string(dir.join("b.log")).unwrap(), "");
    }

    #[test]
    fn takes_blocked_signals() {
        let set = signal_set();
        assert!([SIGQUIT, SIGTERM, SIGINT].iter().all(|&s| unsafe { libc::sigismember(&set, s) } == 1));
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()); libc::raise(SIGINT) };
        assert_eq!(wait_signal(&set), SIGINT);
    }

    #[test]
    fn reads_blocked_signals_on_the_event_loop() {
        let set = signal_set();
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        stream::block_on(async {
            let fd = signal_fd(&set).unwrap();
            unsafe { libc::raise(SIGHUP) };
            assert_eq!(next_signal(&fd).await, SIGHUP);
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), next_signal(&fd)).await.is_err());
            unsafe { libc::raise(SIGQUIT) };
            assert_eq!(next_signal(&fd).await, SIGQUIT);
        });
    }

    #[test]
    fn term_wins_over_quit_while_shutting_down() {
        let set = signal_set();
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        let config = conf::build(&config::parse("events { }", Path::new("t.conf")).unwrap(), &std::env::temp_dir()).unwrap();
        let limit = std::time::Duration::from_secs(1);
        stream::block_on(async {
            let fd = signal_fd(&set).unwrap();
            // A request kept busy: the graceful shutdown never ends by itself.
            let busy = std::future::pending::<()>;
            // Both pending at once: the kernel hands over QUIT first.
            unsafe { libc::raise(SIGTERM); libc::raise(SIGQUIT) };
            assert_eq!(next_signal(&fd).await, SIGQUIT);
            assert!(tokio::time::timeout(limit, quit(&config, &fd, busy())).await.is_ok());
            // TERM arriving later, while the shutdown waits.
            unsafe { libc::raise(SIGQUIT) };
            assert_eq!(next_signal(&fd).await, SIGQUIT);
            let later = async { tokio::time::sleep(std::time::Duration::from_millis(50)).await; unsafe { libc::raise(SIGTERM) }; std::future::pending::<()>().await };
            let quitting = async { tokio::select! { () = quit(&config, &fd, busy()) => {}, () = later => {} } };
            assert!(tokio::time::timeout(limit, quitting).await.is_ok());
            // Without TERM, the shutdown waits for the request.
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), quit(&config, &fd, busy())).await.is_err());
        });
    }
}
