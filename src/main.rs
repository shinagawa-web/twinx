use twinx_engine::{browser, charset, nginx_directives, referer, report, tls_names};
use twinx_engine::nginx_version::{self, NginxVersion, VERSIONS};
#[cfg(test)]
use twinx_engine::{lua_directives, nginx_variables};

mod auth;
mod autoindex;
mod body;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod bpf;
mod cache;
mod clock;
mod coding;
mod conduit;
mod config;
mod conf;
mod dav;
mod disk;
mod expires;
mod fastcgi;
mod params;
mod secure_link;
mod explain;
mod geo;
mod geoip;
mod map;
mod memcached;
mod split;
mod sub;
mod ssi;
mod kept;
mod limit;
mod proxy_protocol;
mod h2;
mod h3;
mod host;
mod http;
#[allow(dead_code)]
mod ktls;
mod log;
mod mail;
mod stream_proxy;
mod mp4;
mod name_constraints;
mod ofc;
#[allow(dead_code)]
mod pkcs11;
mod ocsp;
#[allow(dead_code)]
mod openssl_conf;
mod resolved;
mod resolver;
mod rsa;
mod shm;
mod spool;
mod stream;
mod stream_udp;
mod symlinks;
mod tls;
mod trim;
mod unbuffered;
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

use conf::ConfigMethods;
use libc::{SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGWINCH, c_int, pid_t, sigset_t};

const CONFIGURE: &str = "--with-http_ssl_module --with-http_v2_module --with-http_v3_module \
--with-http_gunzip_module --with-http_gzip_static_module --with-http_addition_module --with-http_sub_module --with-http_dav_module --with-http_auth_request_module --with-http_realip_module --with-http_stub_status_module --with-http_mp4_module --with-http_flv_module --with-http_random_index_module --with-http_secure_link_module --with-http_slice_module \
--with-mail --with-mail_ssl_module --with-stream --with-stream_realip_module --with-stream_ssl_module --with-stream_ssl_preread_module";

const TLS_LIBRARY: &str = "built with TLS by rustls, compatible with OpenSSL 3.5.7\nTLS SNI support enabled";

const USAGE: &str = "usage: twinx [-h] [-v|-V] [-t|-T] [-q] [-s signal] [-p prefix] [-c filename] [-e filename] [-g directives]
       twinx check [--offline] [--nginx VERSION] [-p PREFIX] <file>
       twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...] [-s NAME]
                     [--http VERSION] [--unix PATH] [--client ADDRESS] [-g directives]
                     [--nginx VERSION] [-p PREFIX]
       twinx explain <config> stream|mail HOST:PORT [-s NAME] [--client ADDRESS]
                     [-g directives] [--nginx VERSION] [-p PREFIX]

Commands:
  check          read a configuration without side effects and say what was read and left out
  explain        say which server and location a request goes to, and what they do with it,
                 or which stream or mail server takes a connection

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

const PREFIX: &str = "/usr/local/twinx/";
const NGINX_PREFIX: &str = "/etc/nginx";

const CHECK_USAGE: &str = "usage: twinx check [--offline] [--nginx VERSION] [-p PREFIX] <file>

Reads <file> as nginx 1.30.6 would, or the version of --nginx, loads the certificates, keys and other
TLS files that nginx -t loads at start and resolves the host names of listen,
upstream servers, the *_pass directives, resolver, auth_http and syslog
servers as it does, and looks for the directories of the pid, error_log and access_log
files, without creating anything it names, such as log files, temporary
directories or shared memory. It stops where nginx would refuse the
configuration, with nginx's own message, and otherwise says what it read and
lists, one line each with the file and line, what twinx leaves out. A file
without an http, events, stream or mail block is read as what an http block
holds, as a site file of conf.d is, or as what a server block holds if it has
only locations and other directives of a server.

  --offline      load no TLS file, resolve none of these names and look for
                 none of these directories; in http,
                 the files and the names of listen, upstream servers and
                 proxy_pass are listed as not loaded or not resolved, as
                 the names of resolver are everywhere; names
                 in stream upstreams, stream proxy_pass and pass, and
                 set_real_ip_from are still resolved
  --nginx VERSION
                 the nginx version to answer for, from 1.18 to 1.31; only the
                 minor of a full version such as 1.24.0 counts (the default
                 is 1.30)
  -p PREFIX      the prefix nginx is started with, which a relative
                 root, alias, load_module, xslt_stylesheet, pid, error_log,
                 access_log, *_cache_path, *_temp_path and (from 1.31)
                 working_directory are resolved against (default: /etc/nginx,
                 as in nginx.org's packages and images, also when <file> is
                 elsewhere); other relative paths are resolved against the
                 directory of <file>

The exit status is 0 when it reads to the end, 1 when nginx would refuse the
configuration or the file cannot be read, and 2 when it is not given one file,
the version of --nginx is missing or out of range, or -p has no argument.";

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

const STDERR: &str = "stderr";

impl Args {
    fn log(&self) -> PathBuf {
        if self.error_log.as_os_str() == STDERR { STDERR.into() } else { self.prefix.join(&self.error_log) }
    }
}

const SIGNALS: [(&str, c_int); 4] = [("stop", SIGTERM), ("quit", SIGQUIT), ("reopen", SIGUSR1), ("reload", SIGHUP)];

fn args(list: &[String]) -> Result<Args, String> {
    let mut values = [('p', PREFIX, "directory name"), ('c', "conf/nginx.conf", "file name"), ('e', "logs/error.log", "file name"), ('g', "", "parameter")]
        .map(|(o, v, needs)| (o, v.to_string(), needs));
    let (mut help, mut version, mut test, mut dump, mut quiet, mut signal) = (false, false, false, false, false, None);
    let mut it = list.iter();
    while let Some(arg) = it.next() {
        if arg == "--help" { help = true; continue }
        let mut letters = arg.strip_prefix('-').ok_or_else(|| format!("invalid option: \"{arg}\""))?.chars();
        while let Some(letter) = letters.next() {
            let mut value = |needs: &str| {
                let joined = std::mem::replace(&mut letters, "".chars()).as_str();
                if joined.is_empty() { it.next().cloned().ok_or_else(|| format!("option \"-{letter}\" requires {needs}")) } else { Ok(joined.to_string()) }
            };
            match letter {
                'h' | '?' => help = true,
                'V' | 'v' => version = true,
                't' => test = true,
                'T' => (test, dump) = (true, true),
                'q' => quiet = true,
                's' => {
                    let name = value("parameter")?;
                    signal = Some(SIGNALS.iter().find(|(n, _)| *n == name).ok_or_else(|| format!("invalid option: \"-s {name}\""))?.1);
                }
                _ => {
                    let slot = values.iter_mut().find(|(o, ..)| *o == letter).ok_or_else(|| format!("invalid option: \"{letter}\""))?;
                    slot.1 = value(slot.2)?;
                }
            }
        }
    }
    let [p, c, e, g] = values.map(|(_, v, _)| v);
    Ok(Args { help, prefix: p.into(), conf: c.into(), error_log: e.into(), globals: g, version, test, dump, quiet, signal })
}

fn load(a: &Args) -> Result<conf::Config, String> {
    load_read(a).map(|(config, _)| config)
}

thread_local! { static CAUGHT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) } }

fn record_panics() {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let caught = CAUGHT.try_with(|c| {
                let mut c = c.borrow_mut();
                let Some(text) = c.as_mut() else { return false };
                if !text.is_empty() { return true }
                let why = info.payload().downcast_ref::<String>().map(String::as_str).or_else(|| info.payload().downcast_ref::<&str>().copied()).unwrap_or("unknown reason");
                *text = why.replace(char::is_control, " ");
                if let Some(at) = info.location() { *text += &format!(" at {at}") }
                true
            });
            if !caught.unwrap_or(false) { before(info) }
        }));
    });
}

fn guarded<T>(doing: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    record_panics();
    CAUGHT.set(Some(String::new()));
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    let why = CAUGHT.take().unwrap_or_default();
    done.unwrap_or_else(|_| Err(format!("panic while {doing}: {why}")))
}

fn load_read(a: &Args) -> Result<(conf::Config, Vec<(PathBuf, Vec<u8>)>), String> {
    shm::refused();
    guarded("loading the configuration", || load_unguarded(a)).inspect_err(|_| shm::refused())
}

fn load_unguarded(a: &Args) -> Result<(conf::Config, Vec<(PathBuf, Vec<u8>)>), String> {
    let file = a.prefix.join(&a.conf);
    let dir = file.parent().unwrap_or(Path::new(""));
    let host = host::Prefixed(host::Os, disk::Configured(dir));
    let refused = |main: &[config::Directive], error: String| twinx_engine::check::refusal_noting(main, nginx_directives::Context::Main, Some((&host, &a.prefix)), &mut Vec::new()).unwrap_or(error);
    let (globals, error) = config::read_parameter(&a.globals, dir, &disk::Disk);
    let names = |read: &[(PathBuf, Vec<u8>)]| read.iter().map(|(f, _)| f).chain([&file]).map(|f| f.display().to_string()).collect::<std::collections::BTreeSet<_>>();
    let mut named = names(&globals.read);
    let _globals = twinx_engine::place::among(named.clone());
    if let Some(e) = error { return Err(refused(&globals.directives, e)) }
    let (text, _) = disk::configuration(&file).map_err(|e| conf::command_line_error(&globals.directives, &a.prefix, &host).unwrap_or(e))?;
    #[cfg(test)]
    if text.starts_with(b"#panic") {
        let _held = (cache::holding(), ocsp::holding(), shm::holding(), tls::holding());
        panic!("asked for\nby a test")
    }
    let mut main = globals.directives;
    let (parsed, error) = config::read_up_to_error(&text, &file, dir, &disk::Disk);
    named.extend(names(&parsed.read));
    let _among = twinx_engine::place::among(named);
    main.extend(parsed.directives);
    if let Some(e) = error { return Err(refused(&main, e)) }
    parsed.warnings.iter().for_each(|w| report(config::level(w), w, Some(&a.log())));
    let mut read = vec![(file.clone(), text)];
    read.extend(globals.read.into_iter().chain(parsed.read));
    if !main.iter().any(|d| d.name == "error_log") { main.extend(config::parse(&format!("error_log \"{}\" error;", a.error_log.display()), &file, &disk::Disk)?); }
    let config = conf::build_refusing(&main, &a.prefix, &host).map_err(|r| {
        let first = twinx_engine::check::before_later(&main, &r.error, Some((&host, &a.prefix)));
        let r = first.map_or(r, |(error, warnings)| twinx_engine::refused::Refused { error, warnings });
        r.warnings.iter().for_each(|w| report("warn", w, Some(&a.log())));
        r.error
    })?;
    config.ignored.iter().for_each(|w| report("emerg", w, Some(&a.log())));
    let warnings = config.warnings.iter().chain(config.conflicts.iter().map(|(_, w)| w));
    warnings.for_each(|w| report("warn", w, Some(&a.log())));
    spool::make_dirs(&config.temp_paths, config.user.as_ref().map(|u| u.uid))?;
    Ok((config, read))
}

fn signal_set() -> sigset_t {
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [SIGQUIT, SIGTERM, SIGINT, SIGHUP, SIGUSR1] { libc::sigaddset(&mut set, s); }
        set
    }
}

fn wait_signal(set: &sigset_t) -> (c_int, pid_t) {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let sig = unsafe { libc::sigwaitinfo(set, &mut info) };
        if sig > 0 { return (sig, unsafe { info.si_pid() }) }
    }
}

const EVENT_METHOD: &str = "using the \"epoll\" event method";
const CHANGEBIN_IGNORED: &str = "the changing binary signal is ignored: you should shutdown or terminate before either old or new binary's process";

fn signal_name(sig: c_int) -> &'static str {
    match sig {
        SIGHUP => "SIGHUP",
        SIGUSR1 => "SIGUSR1",
        SIGWINCH => "SIGWINCH",
        SIGTERM => "SIGTERM",
        SIGQUIT => "SIGQUIT",
        SIGUSR2 => "SIGUSR2",
        libc::SIGALRM => "SIGALRM",
        SIGINT => "SIGINT",
        libc::SIGIO => "SIGIO",
        SIGCHLD => "SIGCHLD",
        _ => "",
    }
}

fn master_action(sig: c_int, daemonized: bool, ignored: bool) -> &'static str {
    match sig {
        SIGQUIT => ", shutting down",
        SIGTERM | SIGINT => ", exiting",
        SIGWINCH if daemonized => ", stop accepting connections",
        SIGHUP => ", reconfiguring",
        SIGUSR1 => ", reopening logs",
        SIGUSR2 if ignored => ", ignoring",
        SIGUSR2 => ", changing binary",
        _ => "",
    }
}

fn worker_action(sig: c_int, daemonized: bool) -> &'static str {
    match sig {
        SIGWINCH if daemonized => ", shutting down",
        SIGQUIT => ", shutting down",
        SIGTERM | SIGINT => ", exiting",
        SIGUSR1 => ", reopening logs",
        SIGHUP | SIGUSR2 | libc::SIGIO => ", ignoring",
        _ => "",
    }
}

static DAEMONIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn signal_line(sig: c_int, from: pid_t, action: &str) -> String {
    let from = if from != 0 { format!(" from {from}") } else { String::new() };
    format!("signal {sig} ({}) received{from}{action}", signal_name(sig))
}

fn received(config: &conf::Config, (sig, from): (c_int, pid_t), daemonized: bool, ignored: bool) {
    log(&config.notice_logs, "notice", &signal_line(sig, from, master_action(sig, daemonized, ignored)));
    if ignored { log(&config.crit_logs, "crit", CHANGEBIN_IGNORED) }
}

#[derive(Clone, Copy)]
enum Role {
    Worker(usize),
    CacheManager,
    CacheLoader,
}

impl Role {
    fn name(self) -> &'static str {
        match self { Role::Worker(_) => "worker process", Role::CacheManager => "cache manager process", Role::CacheLoader => "cache loader process" }
    }
}

type Child = (pid_t, Role);

fn roles(config: &conf::Config) -> impl Iterator<Item = Role> + use<> {
    let cache = (!config.caches.is_empty()).then_some([Role::CacheManager, Role::CacheLoader]);
    (0..config.workers).map(Role::Worker).chain(cache.into_iter().flatten())
}

fn has_worker(started: &[Child]) -> bool {
    started.iter().any(|&(_, role)| matches!(role, Role::Worker(_)))
}

fn dismiss(children: Vec<Child>, old: &mut Vec<Child>) {
    children.iter().for_each(|&(pid, _)| unsafe { libc::kill(pid, SIGQUIT); });
    old.extend(children);
}

#[derive(Default)]
struct Upgrade {
    pid: PathBuf,
    new_binary: pid_t,
    noaccepting: bool,
    lost: Vec<Role>,
}

#[derive(Default)]
struct Replaced {
    config: Option<Arc<conf::Config>>,
    listeners: Vec<http::Listener>,
    quic: Vec<(std::net::UdpSocket, SocketAddr)>,
    udp: Vec<(std::net::UdpSocket, SocketAddr)>,
}

fn wait_signal_until(set: &sigset_t, until: Option<Instant>) -> Option<(c_int, pid_t)> {
    let Some(until) = until else { return Some(wait_signal(set)) };
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() { return None }
        let ts = libc::timespec { tv_sec: left.as_secs() as libc::time_t, tv_nsec: left.subsec_nanos() as libc::c_long };
        let sig = unsafe { libc::sigtimedwait(set, &mut info, &ts) };
        if sig > 0 { return Some((sig, unsafe { info.si_pid() })) }
    }
}

fn manage(config: &conf::Config) -> Duration {
    let next = config.caches.iter().map(|z| z.manage()).min().unwrap_or(Duration::from_secs(3600));
    next.clamp(Duration::from_millis(1), Duration::from_secs(3600))
}

fn load_caches(config: &conf::Config) -> Option<Duration> {
    config.caches.iter().filter_map(|z| z.load()).min().map(|d| d.clamp(Duration::from_millis(1), Duration::from_secs(3600)))
}

fn run(a: &Args) -> Result<(), String> {
    let mut config = Arc::new(load(a)?);
    shm::taken();
    shm::share_counters()?;
    let mut notices = Vec::new();
    let inherited = upgrade::inherit(&config, &mut notices);
    for (level, msg) in &notices {
        let logs = match *level { "notice" => &config.notice_logs, "emerg" => &config.emerg_logs, _ => &config.alert_logs };
        log(logs, level, msg)
    }
    bpf::import(inherited.is_some()).map_err(|(level, msg)| {
        report(level, &msg, Some(&a.log()));
        "ngx_quic_bpf_module failed to initialize, check limits".to_string()
    })?;
    if let Some(i) = &inherited { h3::inherit(&i.datagram); stream_udp::inherit(&i.datagram) }
    let mut listeners = bind(&config, inherited.as_ref().map_or(&[][..], |i| &i.stream), true)?;
    open_files(&config, true);
    log(&config.notice_logs, "notice", EVENT_METHOD);
    bpf::build(&config, &h3::sockets()).map_err(|(level, msg)| {
        report(level, &msg, Some(&a.log()));
        "ngx_quic_bpf_module failed to initialize, check limits".to_string()
    })?;
    let inheriting = inherited.is_some();
    let taken = inherited.as_ref().map_or_else(Vec::new, upgrade::Inherited::unix);
    if let Some(i) = inherited { delete_unix_sockets(&config, i.stream.iter().map(|s| s.1).chain(i.datagram.iter().map(|s| s.1)), &listeners) }
    let set = signal_set();
    let mut master = set;
    unsafe { for s in [SIGCHLD, SIGUSR2, SIGWINCH] { libc::sigaddset(&mut master, s); } libc::sigprocmask(libc::SIG_BLOCK, &master, std::ptr::null_mut()) };
    let mut parent = unsafe { libc::getppid() };
    let daemonized = inheriting || config.daemon;
    DAEMONIZED.store(daemonized, std::sync::atomic::Ordering::Relaxed);
    if config.daemon && !inheriting { parent = std::process::id() as pid_t; daemon()? }
    log::keep_pid();
    write_pid(&config.pid)?;
    log(&config.notice_logs, "notice", http::NAME);
    if !config.master_process {
        set_environment(&config);
        let addrs = open_addresses(&listeners);
        let mut pid = config.pid.clone();
        serve(&config, (listeners, Vec::new()), &set, 0, Some((a, &mut pid)));
        remove_unix_sockets(&config, &addrs, &taken, parent);
        let _ = std::fs::remove_file(&pid);
        log(&config.notice_logs, "notice", "exit");
        return Ok(())
    }
    let mut children = spawn_first(&config, &mut listeners, &set)?;
    let mut old = Vec::new();
    let mut up = Upgrade { pid: config.pid.clone(), ..Upgrade::default() };
    let sig = loop {
        let got = wait_signal(&master);
        let sig = got.0;
        let ignored = sig == SIGUSR2 && (unsafe { libc::getppid() } == parent || up.new_binary > 0);
        received(&config, got, daemonized, ignored);
        if sig == SIGCHLD {
            reap(&config, &mut listeners, &set, &mut children, &mut old, &mut up);
            continue
        }
        if sig == SIGUSR1 {
            reopen(&config, config.user.as_ref().map(|u| u.uid));
            children.iter().chain(&old).for_each(|&(pid, _)| unsafe { libc::kill(pid, SIGUSR1); });
            continue
        }
        if sig == SIGUSR2 {
            if ignored { continue }
            log(&config.notice_logs, "notice", "changing binary");
            let fds: Vec<_> = listeners.iter().map(|l| std::os::fd::AsRawFd::as_raw_fd(&l.0)).chain(h3::sockets().into_iter().filter(|s| !bpf::grouped().contains(&s.1)).map(|s| s.0)).chain(stream_udp::fds()).collect();
            match upgrade::exec(&config, &up.pid, &fds) {
                Ok(p) => { log(&config.notice_logs, "notice", &format!("start new binary process {p}")); up.new_binary = p }
                Err(e) => alert(&config, &e),
            }
            continue
        }
        if sig == SIGWINCH {
            if daemonized {
                up.noaccepting = true;
                up.lost.clear();
                children.iter().for_each(|&(pid, _)| unsafe { libc::kill(pid, SIGQUIT); });
                old.append(&mut children);
            }
            continue
        }
        if sig != SIGHUP { break sig }
        if up.new_binary > 0 {
            let started = spawn(&config, &mut listeners, &set, &mut Replaced::default());
            if !has_worker(&started) {
                dismiss(started, &mut old);
                continue
            }
            children.extend(started);
            up.noaccepting = false;
            continue
        }
        log(&config.notice_logs, "notice", "reconfiguring");
        let mut before = Replaced { config: None, listeners: Vec::new(), quic: h3::copies(), udp: stream_udp::copies() };
        let Ok((new, open)) = load(a).map(|mut c| {
            if c.lock_file.as_os_str() != config.lock_file.as_os_str() { log(&config.emerg_logs, "emerg", "\"lock_file\" could not be changed, ignored") }
            c.lock_file = config.lock_file.clone();
            Arc::new(c)
        }).and_then(|c| {
            move_pid(&config, &up.pid, &c.pid)?;
            Ok(c)
        }).map_err(|e| emerg(&e, Some(&a.log()))).and_then(|c| {
            same_zones((&config.caches, &config.limit_zones), &c)?;
            let open = bind(&c, &listeners, false).map_err(|e| emerg(&e, Some(&a.log())))?;
            Ok((c, open))
        }) else {
            shm::refused();
            continue
        };
        up.pid.clone_from(&new.pid);
        open_files(&new, false);
        log(&new.notice_logs, "notice", EVENT_METHOD);
        group_quic(&new);
        before.config = Some(std::mem::replace(&mut config, new));
        before.listeners = std::mem::replace(&mut listeners, open);
        let started = spawn(&config, &mut listeners, &set, &mut before);
        if !has_worker(&started) {
            dismiss(started, &mut old);
            if let Some(kept) = before.config.take() {
                go_back(&listeners, &mut before);
                (config, listeners) = (kept, before.listeners);
                shm::refused();
                group_quic(&config);
            }
            continue
        }
        delete_unix_sockets(&config, before.listeners.iter().map(|l| l.1).chain(before.udp.iter().map(|s| s.1)), &listeners);
        drop(before);
        shm::taken();
        up.lost.clear();
        let replaced = std::mem::replace(&mut children, started);
        std::thread::sleep(Duration::from_millis(100));
        dismiss(replaced, &mut old);
    };
    let addrs = open_addresses(&listeners);
    if sig == SIGQUIT { listeners.clear() }
    children.append(&mut old);
    if sig == SIGQUIT { drop(stream_udp::swap(Vec::new())) }
    stop(&config, &children, sig, daemonized);
    if let Err(e) = bpf::exit() { log(&config.emerg_logs, "emerg", &e) }
    if up.new_binary > 0 {
        let _ = std::fs::remove_file(upgrade::oldbin(&up.pid));
        log(&config.notice_logs, "notice", "exit");
        return Ok(())
    }
    remove_unix_sockets(&config, &addrs, &taken, parent);
    let _ = std::fs::remove_file(&up.pid);
    log(&config.notice_logs, "notice", "exit");
    Ok(())
}

fn write_pid(pid: &Path) -> Result<(), String> {
    let mut file = log::creating().write(true).truncate(true).open(pid).map_err(|e| spool::failed("open()", pid, &e))?;
    file.write_all(format!("{}\n", std::process::id()).as_bytes()).map_err(|e| spool::failed("pwrite()", pid, &e))
}

fn same_zones((caches, limits): (&[Arc<cache::Zone>], &[limit::ZoneLoad]), new: &conf::Config) -> Result<(), ()> {
    cache::moved(caches, &new.caches).or_else(|| limit::rekeyed(limits, &new.limit_zones)).map_or(Ok(()), |e| Err(log(&new.emerg_logs, "emerg", &e)))
}

fn move_pid(config: &conf::Config, old: &Path, new: &Path) -> Result<(), String> {
    if new.as_os_str() == old.as_os_str() { return Ok(()) }
    write_pid(new)?;
    if let Err(e) = std::fs::remove_file(old) { alert(config, &spool::failed("unlink()", old, &e)) }
    Ok(())
}

fn group_quic(config: &conf::Config) {
    if let Err((level, msg)) = guarded("grouping the QUIC sockets", || Ok(bpf::build(config, &h3::sockets()))).unwrap_or_else(|e| Err(("emerg", e))) {
        log(if level == "emerg" { &config.emerg_logs } else { &config.alert_logs }, level, &msg);
        log(&config.emerg_logs, "emerg", bpf::RELOAD_FAILED);
    }
}

fn go_back(opened: &[http::Listener], before: &mut Replaced) {
    let kept: Vec<SocketAddr> = http::addresses(&before.listeners).into_iter().chain(before.udp.iter().map(|s| s.1)).collect();
    h3::swap(std::mem::take(&mut before.quic));
    let udp = stream_udp::swap(std::mem::take(&mut before.udp));
    for path in http::addresses(opened).iter().chain(udp.iter().map(|s| &s.1)).filter(|a| !kept.contains(a)).filter_map(unix::path) {
        let _ = std::fs::remove_file(path);
    }
}

fn open_addresses(listeners: &[http::Listener]) -> Vec<SocketAddr> {
    http::addresses(listeners).into_iter().chain(stream_udp::addresses()).collect()
}

fn remove_unix_sockets(config: &conf::Config, addrs: &[SocketAddr], taken: &[SocketAddr], parent: pid_t) {
    let parent_runs = unsafe { libc::getppid() } == parent;
    for path in addrs.iter().filter(|a| !(parent_runs && taken.contains(a))).filter_map(unix::path) {
        unlink(config, &path);
    }
}

fn delete_unix_sockets(config: &conf::Config, before: impl Iterator<Item = SocketAddr>, listeners: &[http::Listener]) {
    let open = open_addresses(listeners);
    for path in before.filter(|a| !open.contains(a)).filter_map(|a| unix::path(&a)) {
        log(&config.warn_logs, "warn", &format!("deleting socket {}", path.display()));
        unlink(config, &path);
    }
}

fn unlink(config: &conf::Config, path: &Path) {
    if let Err(e) = std::fs::remove_file(path) { log(&config.emerg_logs, "emerg", &format!("unlink() {} failed {}", path.display(), http::os_error(&e))) }
}

fn daemon() -> Result<(), String> {
    let failed = |call: &str| format!("{call} failed ({})", std::io::Error::last_os_error());
    match unsafe { libc::fork() } { -1 => return Err(failed("fork()")), 0 => {} _ => std::process::exit(0) }
    let session = unsafe {
        let session = libc::setsid();
        if session != -1 { libc::umask(0); }
        session
    };
    if session == -1 { return Err(failed("setsid()")) }
    let null = OpenOptions::new().read(true).write(true).open("/dev/null").map_err(|e| format!("open(\"/dev/null\") failed ({e})"))?;
    for (fd, name) in [(0, "STDIN"), (1, "STDOUT")] {
        if unsafe { libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&null), fd) } == -1 { return Err(failed(&format!("dup2({name})"))) }
    }
    Ok(())
}

fn spawn_first(config: &Arc<conf::Config>, listeners: &mut Vec<http::Listener>, set: &sigset_t) -> Result<Vec<Child>, String> {
    log(&config.notice_logs, "notice", "start worker processes");
    let mut started = Vec::new();
    for role in roles(config) {
        let pid = start(config, listeners, set, role, &mut Replaced::default()).inspect_err(|_| stop(config, &started, SIGTERM, false)).map_err(|e| format!("fork() failed ({e})"))?;
        started.push((pid, role));
    }
    Ok(started)
}

fn spawn(config: &Arc<conf::Config>, listeners: &mut Vec<http::Listener>, set: &sigset_t, before: &mut Replaced) -> Vec<Child> {
    log(&config.notice_logs, "notice", "start worker processes");
    roles(config).filter_map(|role| start(config, listeners, set, role, before).inspect_err(|e| alert(config, &not_forked(role, e))).ok().map(|pid| (pid, role))).collect()
}

fn not_forked(role: Role, e: &std::io::Error) -> String {
    format!("fork() failed while spawning \"{}\" {}", role.name(), http::os_error(e))
}

fn start(config: &Arc<conf::Config>, listeners: &mut Vec<http::Listener>, set: &sigset_t, role: Role, before: &mut Replaced) -> std::io::Result<pid_t> {
    let mut gate = [-1; 2];
    if unsafe { libc::pipe(gate.as_mut_ptr()) } == -1 { gate = [-1; 2] }
    let child = unsafe { libc::fork() };
    if child == 0 {
        wait_for_master(gate);
        if before.config.is_some() { shm::taken() }
        drop(std::mem::take(before))
    }
    let pid = forked(child, config, listeners, set, role);
    if let Ok(pid) = &pid { log(&config.notice_logs, "notice", &format!("start {} {pid}", role.name())) }
    gate.iter().filter(|&&fd| fd >= 0).for_each(|&fd| unsafe { libc::close(fd); });
    pid
}

fn wait_for_master([read, write]: [i32; 2]) {
    if read < 0 { return }
    let mut byte = 0u8;
    unsafe {
        libc::close(write);
        while libc::read(read, (&raw mut byte).cast(), 1) == -1 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {}
        libc::close(read);
    }
}

fn reap(config: &Arc<conf::Config>, listeners: &mut Vec<http::Listener>, set: &sigset_t, children: &mut Vec<Child>, old: &mut Vec<Child>, up: &mut Upgrade) {
    let mut status = 0;
    while let pid @ 1.. = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) } {
        if pid == up.new_binary {
            exited(config, "new binary process", pid, status);
            back_from_new_binary(config, listeners, set, children, up);
            continue
        }
        let name = children.iter().chain(&*old).find(|c| c.0 == pid).map_or("worker process", |c| c.1.name());
        exited(config, name, pid, status);
        old.retain(|c| c.0 != pid);
        let Some(slot) = children.iter().position(|c| c.0 == pid) else { continue };
        if libc::WEXITSTATUS(status) == 2 {
            alert(config, &twinx_engine::conf::fatal_exit(name, pid));
            children.remove(slot);
            continue
        }
        let role = children.remove(slot).1;
        if !matches!(role, Role::CacheLoader) { up.lost.push(role) }
    }
    for role in std::mem::take(&mut up.lost) {
        match start(config, listeners, set, role, &mut Replaced::default()) {
            Ok(pid) => children.push((pid, role)),
            Err(e) => { alert(config, &not_forked(role, &e)); alert(config, &format!("could not respawn {}", role.name())); up.lost.push(role) }
        }
    }
}

fn back_from_new_binary(config: &Arc<conf::Config>, listeners: &mut Vec<http::Listener>, set: &sigset_t, children: &mut Vec<Child>, up: &mut Upgrade) {
    let old = upgrade::oldbin(&up.pid);
    if let Err(e) = std::fs::rename(&old, &up.pid) {
        let binary = std::env::args().next().unwrap_or_default();
        alert(config, &format!("rename() {} back to {} failed {} after the new binary process \"{binary}\" exited", old.display(), up.pid.display(), http::os_error(&e)));
    }
    up.new_binary = 0;
    if let Err(e) = bpf::restore(&h3::sockets()) { alert(config, &e) }
    if std::mem::take(&mut up.noaccepting) {
        children.extend(spawn(config, listeners, set, &mut Replaced::default()));
    }
}

fn stop(config: &conf::Config, children: &[Child], sig: c_int, daemonized: bool) {
    let send = |left: &[Child], sig| left.iter().for_each(|&(pid, _)| unsafe { libc::kill(pid, sig); });
    let mut terminating = sig != SIGQUIT;
    let mut delay = Duration::from_millis(50);
    let mut sigio = if terminating { config.workers + 2 } else { 0 };
    send(children, if terminating { SIGTERM } else { SIGQUIT });
    let mut waiting = signal_set();
    unsafe { libc::sigaddset(&mut waiting, SIGCHLD) };
    let mut left = children.to_vec();
    while !left.is_empty() {
        let got = wait_signal_until(&waiting, terminating.then(|| Instant::now() + delay));
        let alarm = got.is_none();
        let got = got.unwrap_or((libc::SIGALRM, 0));
        received(config, got, daemonized, false);
        match got.0 {
            SIGCHLD => left.retain(|&(pid, role)| {
                let mut status = 0;
                let done = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if done == pid { exited(config, role.name(), pid, status) }
                done == 0
            }),
            SIGTERM | SIGINT => terminating = true,
            _ => {}
        }
        if !terminating { continue }
        if sigio > 0 {
            sigio -= 1;
        } else {
            sigio = config.workers + 2;
            send(&left, if delay > Duration::from_millis(1000) { libc::SIGKILL } else { SIGTERM });
        }
        if alarm {
            sigio = 0;
            delay *= 2;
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
    for zone in shm::release_locks(pid as u32) { alert(config, &format!("shared memory zone \"{zone}\" was locked by {pid}")) }
}

#[inline(never)]
fn forked(child: pid_t, config: &Arc<conf::Config>, listeners: &mut Vec<http::Listener>, set: &sigset_t, role: Role) -> std::io::Result<pid_t> {
    if child == 0 {
        match role {
            Role::Worker(n) => worker(config, std::mem::take(listeners), set, n),
            Role::CacheManager => cache_process(config, std::mem::take(listeners), set, Duration::ZERO, |c| Some(manage(c))),
            Role::CacheLoader => cache_process(config, std::mem::take(listeners), set, Duration::from_secs(60), load_caches),
        }
    }
    (child > 0).then_some(child).ok_or_else(std::io::Error::last_os_error)
}

fn prepare(config: &conf::Config, worker: Option<usize>) {
    log::keep_pid();
    set_environment(config);
    if worker.is_some() && config.priority != 0 && unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, config.priority) } == -1 {
        alert(config, &format!("setpriority({}) failed {}", config.priority, http::os_error(&std::io::Error::last_os_error())));
    }
    if let Some(n) = config.rlimit_nofile { set_limit(config, libc::RLIMIT_NOFILE, "RLIMIT_NOFILE", n) }
    if let Some(n) = config.rlimit_core { set_limit(config, libc::RLIMIT_CORE, "RLIMIT_CORE", n) }
    if let Some(u) = &config.user { switch_user(config, u) }
    if let Some(cpus) = worker.and_then(|n| config.worker_cpus(n)) { set_affinity(config, &cpus) }
    if let Err(e) = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::Dumpable) {
        alert(config, &format!("prctl(PR_SET_DUMPABLE) failed {}", http::os_error(&e.into())));
    }
    if !enter_working_directory(config) { std::process::exit(2) }
}

fn worker(config: &Arc<conf::Config>, listeners: Vec<http::Listener>, set: &sigset_t, n: usize) -> ! {
    prepare(config, Some(n));
    serve(config, http::own(listeners, n), set, n, None);
    std::process::exit(0)
}

fn cache_process(config: &conf::Config, listeners: Vec<http::Listener>, set: &sigset_t, delay: Duration, step: fn(&conf::Config) -> Option<Duration>) -> ! {
    drop((listeners, h3::swap(Vec::new()), stream_udp::swap(Vec::new())));
    prepare(config, None);
    let mut due = Instant::now() + delay;
    loop {
        let Some(got) = wait_signal_until(set, Some(due)) else {
            let Some(next) = step(config) else { std::process::exit(0) };
            due = Instant::now() + next;
            continue
        };
        heard_by_child(config, got);
        match got.0 {
            SIGUSR1 => reopen(config, None),
            SIGQUIT | SIGTERM | SIGINT => break,
            _ => {}
        }
    }
    log(&config.notice_logs, "notice", "exiting");
    std::process::exit(0)
}

fn set_limit(config: &conf::Config, resource: libc::__rlimit_resource_t, name: &str, n: u64) {
    let limit = libc::rlimit { rlim_cur: n, rlim_max: n };
    if unsafe { libc::setrlimit(resource, &limit) } == -1 {
        alert(config, &format!("setrlimit({name}, {n}) failed {}", http::os_error(&std::io::Error::last_os_error())));
    }
}

fn enter_working_directory(config: &conf::Config) -> bool {
    let Some(dir) = config.working_directory.as_ref().filter(|d| !d.as_os_str().is_empty()) else { return true };
    let Err(e) = std::env::set_current_dir(dir) else { return true };
    alert(config, &twinx_engine::conf::chdir_failed(dir.display(), http::os_error(&e)));
    false
}

fn set_affinity(config: &conf::Config, cpus: &[usize]) {
    let mut mask: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &c in cpus {
        log(&config.notice_logs, "notice", &twinx_engine::conf::affinity_notice(c));
        unsafe { libc::CPU_SET(c, &mut mask) };
    }
    if unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mask) } == -1 {
        alert(config, &format!("{} {}", twinx_engine::conf::AFFINITY_FAILED, http::os_error(&std::io::Error::last_os_error())));
    }
}

fn set_environment(config: &conf::Config) {
    crate::openssl_conf::load();
    let started = std::env::var_os("TZ");
    let mut env = config.environment(std::env::vars_os());
    env.retain(|(k, _)| k != "TZ");
    env.extend(started.map(|tz| ("TZ".into(), tz)));
    unsafe {
        libc::clearenv();
        env.iter().filter(|(k, _)| !k.is_empty()).for_each(|(k, v)| std::env::set_var(k, v));
    }
}

fn serve(config: &Arc<conf::Config>, (listeners, mut kept): (Vec<http::Listener>, Vec<http::Listener>), set: &sigset_t, worker: usize, mut single: Option<(&Args, &mut PathBuf)>) {
    crate::clock::keep_for(config.timer_resolution);
    crate::auth::start_worker();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| fail(&e.to_string(), None));
    crate::clock::block_on(&runtime, async {
        let addrs = http::addresses(&listeners);
        let accepting = http::accept(config.clone(), listeners, worker).unwrap_or_else(|e| fail(&e, None));
        let signals = signal_fd(set).unwrap_or_else(|e| fail(&format!("signalfd() failed ({e})"), None));
        let mut zones = (config.caches.clone(), config.limit_zones.clone());
        let mut sig = SIGHUP;
        while sig == SIGHUP || sig == SIGUSR1 {
            sig = heard(config, &signals, single.is_some()).await;
            if sig == SIGUSR1 { reopen(config, None) }
            if let (SIGHUP, Some((a, pid))) = (sig, &mut single) { reconfigure(a, config, (pid, &mut zones), &addrs, &mut kept) }
        }
        if sig == SIGQUIT {
            log(&config.notice_logs, "notice", "gracefully shutting down");
            drop(kept);
            quit(config, &signals, single.is_some(), http::shut_down(accepting, config.shutdown_timeout)).await
        }
    });
    crate::log::flush_all();
}

type Zones = (Vec<Arc<cache::Zone>>, Vec<limit::ZoneLoad>);

fn reconfigure(a: &Args, config: &conf::Config, (pid, zones): (&mut PathBuf, &mut Zones), addrs: &[SocketAddr], kept: &mut Vec<http::Listener>) {
    log(&config.notice_logs, "notice", "reconfiguring");
    let new = match load(a).and_then(|new| move_pid(config, pid, &new.pid).map(|()| new)) {
        Ok(new) => new,
        Err(e) => {
            shm::refused();
            return log(&config.emerg_logs, "emerg", &e)
        }
    };
    if same_zones((&zones.0, &zones.1), &new).is_err() { return shm::refused() }
    shm::taken();
    pid.clone_from(&new.pid);
    *zones = (new.caches.clone(), new.limit_zones.clone());
    open_files(&new, false);
    log(&new.notice_logs, "notice", EVENT_METHOD);
    http::retire(new.connections);
    let open: std::collections::HashSet<SocketAddr> = addrs.iter().copied().chain(kept.iter().map(|k| k.1)).collect();
    let fresh: Vec<SocketAddr> = new.servers.iter().flat_map(|s| &s.sockets).filter(|s| !s.1 && !crate::unix::is(&s.0)).map(|s| s.0).filter(|s| !open.contains(s)).collect();
    kept.extend(fresh.into_iter().filter_map(|s| Some((TcpListener::bind(s).ok()?, s, http::Module::Http))));
}

async fn quit(config: &conf::Config, signals: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>, single: bool, shutting: impl Future<Output = ()>) {
    let terminate = async {
        loop {
            match heard(config, signals, single).await {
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
    crate::log::flush_all();
    for (path, file) in &config.logs {
        let new = match crate::log::open(path) {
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
        if let Some(old) = file.file.get() { unsafe { libc::dup3(new.as_raw_fd(), old.as_raw_fd(), libc::O_CLOEXEC) }; }
    }
}

fn switch_user(config: &conf::Config, u: &conf::User) {
    let failed = |call: String| {
        let e = std::io::Error::last_os_error();
        let text = e.to_string();
        log(&config.emerg_logs, "emerg", &format!("{call} failed ({}: {})", e.raw_os_error().unwrap_or(0), text.split(" (os error").next().unwrap_or_default()));
    };
    if unsafe { libc::setgid(u.gid) } == -1 { failed(format!("setgid({})", u.gid)); std::process::exit(2) }
    if unsafe { libc::initgroups(u.name.as_ptr(), u.gid) } == -1 { failed(format!("initgroups({}, {})", u.name.to_string_lossy(), u.gid)) }
    let keep = config.transparent && u.uid != 0;
    if keep && unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) } == -1 { failed("prctl(PR_SET_KEEPCAPS, 1)".into()); std::process::exit(2) }
    if unsafe { libc::setuid(u.uid) } == -1 { failed(format!("setuid({})", u.uid)); std::process::exit(2) }
    let (header, data) = net_raw_only();
    if keep && unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } == -1 { failed("capset()".into()); std::process::exit(2) }
}

fn net_raw_only() -> ([u32; 2], [u32; 3]) {
    const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
    const CAP_NET_RAW: u32 = 13;
    ([LINUX_CAPABILITY_VERSION_1, 0], [1 << CAP_NET_RAW, 1 << CAP_NET_RAW, 0])
}

fn signal_fd(set: &sigset_t) -> std::io::Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::signalfd(-1, set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if fd < 0 { return Err(std::io::Error::last_os_error()) }
    unsafe { tokio::io::unix::AsyncFd::register_with_interest(std::os::fd::OwnedFd::from_raw_fd(fd), tokio::io::Interest::READABLE) }.map_err(|e| e.into_parts().1)
}

async fn heard(config: &conf::Config, signals: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>, single: bool) -> c_int {
    let (sig, from) = next_signal(signals).await;
    let daemonized = DAEMONIZED.load(std::sync::atomic::Ordering::Relaxed);
    if single {
        log(&config.notice_logs, "notice", &signal_line(sig, from, master_action(sig, daemonized, false)));
    } else {
        heard_by_child(config, (sig, from));
    }
    sig
}

fn heard_by_child(config: &conf::Config, (sig, from): (c_int, pid_t)) {
    if from == std::os::unix::process::parent_id() as pid_t { return }
    log(&config.notice_logs, "notice", &signal_line(sig, from, worker_action(sig, DAEMONIZED.load(std::sync::atomic::Ordering::Relaxed))));
}

async fn next_signal(fd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>) -> (c_int, pid_t) {
    use std::os::fd::AsRawFd;
    loop {
        let Ok(mut ready) = fd.readable().await else { return (SIGTERM, 0) };
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        let n = unsafe { libc::read(fd.as_raw_fd(), (&mut info as *mut libc::signalfd_siginfo).cast(), size_of::<libc::signalfd_siginfo>()) };
        if n == size_of::<libc::signalfd_siginfo>() as isize { return (info.ssi_signo as c_int, info.ssi_pid as pid_t) }
        ready.clear_ready();
    }
}

fn main() {
    command(&std::env::args().skip(1).collect::<Vec<String>>())
}

fn command(list: &[String]) {
    if list.first().is_some_and(|c| c == "check") { std::process::exit(check(&list[1..])) }
    if list.first().is_some_and(|c| c == "explain") { std::process::exit(explain(&list[1..])) }
    let a = args(list).unwrap_or_else(|e| { to_stderr(&format!("twinx: {e}\n")); std::process::exit(1) });
    if a.help { to_stdout(&format!("{USAGE}\n")); return }
    if a.version {
        to_stderr(&format!("twinx version: {}\n{TLS_LIBRARY}\nconfigure arguments: {CONFIGURE}\n", http::NAME));
        if !a.test { return }
    }
    if a.test { std::process::exit(test(&a)) }
    if let Some(sig) = a.signal { std::process::exit(signal(&a, sig)) }
    if let Err(e) = run(&a) { fail(&e, Some(&a.log())) }
}

fn check(list: &[String]) -> i32 {
    if list.first().is_some_and(|a| a == "-h" || a == "--help") { to_stdout(&format!("{CHECK_USAGE}\n")); return 0 }
    let (mut offline, mut version, mut prefix, mut list) = (false, None, PathBuf::from(NGINX_PREFIX), list);
    loop {
        list = match list {
            [first, rest @ ..] if first == "--offline" => { offline = true; rest }
            [first, given, rest @ ..] if first == "--nginx" => match nginx(given) {
                Ok(v) => { version = Some(v); rest }
                Err(e) => { to_stderr(&format!("twinx: {e}\n")); return 2 }
            },
            [first, given, rest @ ..] if first == "-p" => { prefix = given.into(); rest }
            [first] if first == "--nginx" || first == "-p" => { to_stderr(&format!("twinx: option \"{first}\" requires an argument\n")); return 2 }
            _ => break,
        };
    }
    if list.first().is_some_and(|a| a == "-h" || a == "--help") { to_stdout(&format!("{CHECK_USAGE}\n")); return 0 }
    let [file] = list else { to_stderr(&format!("{}\nrun \"twinx check -h\" for more\n", CHECK_USAGE.lines().next().unwrap_or_default())); return 2 };
    let file = PathBuf::from(file);
    let report = match read_main(&file) {
        Ok(text) => {
            let files = disk::Prefixed(prefix);
            nginx_version::with(version, || if offline {
                let host = host::Prefixed(host::Offline, files);
                report::check(&text, &file, &host.1, &host)
            } else {
                let host = host::Prefixed(host::Os, files);
                conf::check_loading(&text, &file, &host.1, &host)
            })
        }
        Err(e) => { to_stderr(&format!("twinx: {e}\n")); return 1 }
    };
    if report.error.is_none() {
        let included = report.included;
        to_stdout(&format!("read {} and {included} included file{}\n", file.display(), if included == 1 { "" } else { "s" }));
        if let Some(block) = report.wrapped { to_stdout(&format!("{}\n", report::read_inside(block))) }
    }
    report.notes.iter().for_each(|n| to_stdout(&format!("{n}\n")));
    warnings(&report).iter().for_each(|w| to_stdout(&format!("{w}\n")));
    if let Some(e) = &report.error { to_stderr(&format!("twinx: {e}\n")) }
    i32::from(report.refused)
}

fn nginx(given: &str) -> Result<&'static NginxVersion, String> {
    NginxVersion::find(given).map_err(|e| format!("{e}: give a version from {} to {}", VERSIONS[0].minor, VERSIONS[VERSIONS.len() - 1].minor))
}

fn read_main(file: &Path) -> Result<Vec<u8>, String> {
    disk::configuration(file).map(|(text, _)| text)
}

fn warnings(report: &report::Report) -> Vec<String> {
    report.ignored.iter().chain(&report.warnings).chain(&report.conflicts).map(|w| format!("{}: {w}", if config::level(&w.message) == "notice" { "notice" } else { "warning" }))
        .chain(report.advice.iter().map(|w| format!("twinx advice: {w}"))).collect()
}

fn explain(list: &[String]) -> i32 {
    if list.first().is_some_and(|a| a == "-h" || a == "--help") { to_stdout(&format!("{}\n", explain::USAGE)); return 0 }
    if list.len() < 3 { to_stderr(&format!("{}\n", explain::missing())); return 2 }
    match explained(list) {
        Ok(lines) => { lines.iter().for_each(|l| to_stdout(&format!("{}\n", one_line(l)))); 0 }
        Err((status, e)) => { to_stderr(&format!("twinx: {e}\n")); status }
    }
}

fn one_line(text: &str) -> String {
    text.chars().fold(String::with_capacity(text.len()), |mut out, c| {
        if c.is_ascii_control() { out.push_str(&format!("\\x{:02X}", u32::from(c))) } else { out.push(c) }
        out
    })
}

fn explained(list: &[String]) -> Result<Vec<String>, (i32, String)> {
    let file = PathBuf::from(&list[0]);
    let options = || {
        let (globals, rest) = explain::take(&list[1..], "-g")?;
        let (version, rest) = explain::take(&rest, "--nginx")?;
        let (prefix, rest) = explain::take(&rest, "-p")?;
        let prefix = prefix.map_or_else(|| NGINX_PREFIX.into(), PathBuf::from);
        Ok((globals.unwrap_or_default(), prefix, version.map(|v| nginx(&v)).transpose()?, explain::asked(&rest)?))
    };
    let (globals, prefix, version, ask) = options().map_err(|e| (2, e))?;
    let text = read_main(&file).map_err(|e| (1, e))?;
    let host = host::Prefixed(host::AsRoot, disk::Prefixed(prefix));
    nginx_version::with(version, || {
        let accepted = report::analyze_given(&globals, &text, &file, &host.1, &host, twinx_engine::conf::accept).answer.map_err(|r| r.error)?;
        explain::answer(&accepted, &ask)
    }).map_err(|e| (1, e))
}

fn test(a: &Args) -> i32 {
    let file = a.prefix.join(&a.conf);
    let mut logs = None;
    let checked = load_read(a).and_then(|(config, read)| {
        if !a.quiet { to_stderr(&format!("twinx: the configuration file {} syntax is ok\n", file.display())) }
        log::creating().write(true).open(&config.pid).map_err(|e| spool::failed("open()", &config.pid, &e))?;
        open_files(&config, true);
        guarded("opening the listening sockets", || http::test(&config)).inspect_err(|_| logs = Some(config.emerg_logs.clone()))?;
        Ok(read)
    });
    let files = match checked {
        Ok(files) => files,
        Err(e) => {
            match logs {
                Some(logs) => { log(&logs, "emerg", &e); to_stderr(&format!("twinx: [emerg] {e}\n")) }
                None => emerg(&e, Some(&a.log())),
            }
            to_stderr(&format!("twinx: configuration file {} test failed\n", file.display()));
            return 1
        }
    };
    if !a.quiet { to_stderr(&format!("twinx: configuration file {} test is successful\n", file.display())) }
    if a.dump {
        let mut out = std::io::stdout().lock();
        let mut seen = std::collections::HashSet::new();
        for (name, text) in files.iter().filter(|(name, _)| seen.insert(name.clone())) {
            let _ = writeln!(out, "# configuration file {}:", name.display()).and_then(|()| out.write_all(text)).and_then(|()| out.write_all(b"\n"));
        }
        let _ = out.flush();
    }
    0
}

fn signal(a: &Args, sig: c_int) -> i32 {
    let log = a.log();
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
    let time = crate::clock::local().format("%Y/%m/%d %H:%M:%S");
    let line = format!("{time} [{level}] {}#0: {msg}\n", std::process::id());
    logs.iter().for_each(|f| { let _ = f.write_all(line.as_bytes()); });
}

fn bind(config: &conf::Config, open: &[http::Listener], stderr: bool) -> Result<Vec<http::Listener>, String> {
    guarded("opening the listening sockets", || http::bind(config, open, |failed| match failed {
        Some(e) => {
            log(&config.emerg_logs, "emerg", e);
            if stderr { to_stderr(&format!("twinx: [emerg] {e}\n")) }
        }
        None => {
            log(&config.notice_logs, "notice", "try again to bind() after 500ms");
            std::thread::sleep(Duration::from_millis(500));
        }
    }))
}

fn open_files(config: &conf::Config, stderr: bool) {
    if config.warn_logs.is_empty() { return }
    let limit = host::Host::open_files(&host::Os);
    let Some(warning) = limit.and_then(|limit| twinx_engine::conf::analysis::open_files(config.connections as u64, config.rlimit_nofile, limit)) else { return };
    log(&config.warn_logs, "warn", &warning);
    if stderr { to_stderr(&format!("twinx: [warn] {warning}\n")) }
}

fn emerg(msg: &str, log: Option<&Path>) {
    report("emerg", msg, log)
}

fn report(level: &str, msg: &str, log: Option<&Path>) {
    let time = crate::clock::local().format("%Y/%m/%d %H:%M:%S");
    let line = format!("{time} [{level}] {}#0: {msg}\n", std::process::id());
    if log.is_some_and(|p| p.as_os_str() == STDERR) { return to_stderr(&line) }
    let file = log.and_then(|p| log::open(p).ok());
    let _ = file.map(|mut f| f.write_all(line.as_bytes()));
    to_stderr(&format!("twinx: [{level}] {msg}\n"));
}

fn to_stdout(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn to_stderr(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVED: &str = "TWINX_TEST_SERVED";

    struct Served {
        child: std::process::Child,
        dir: PathBuf,
        port: u16,
        mode: &'static str,
    }

    impl Served {
        fn start(test: &str, mode: &'static str, stderr: std::process::Stdio) -> Served {
            use std::os::unix::process::CommandExt;
            let dir = std::env::temp_dir().join(format!("twinx-{test}-{mode}-{}", std::process::id()));
            let name = format!("{}::{test}", module_path!().split_once("::").unwrap().1);
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", &name, "--test-threads=1", "--nocapture"]).env(SERVED, &dir).stdout(std::process::Stdio::null()).stderr(stderr).process_group(0);
            unsafe { command.pre_exec(|| {
                let mut set = signal_set();
                for s in [SIGCHLD, SIGUSR2, SIGWINCH] { libc::sigaddset(&mut set, s); }
                libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                Ok(())
            }) };
            let mut lost = Vec::new();
            while lost.len() < 5 {
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                Served::write(&dir, (mode, port), "", "error.log", "return 200 one;");
                let mut served = Served { child: command.spawn().unwrap(), dir: dir.clone(), port, mode };
                served.until("started", |s| s.port_taken() || s.logged(EVENT_METHOD) == 1 && s.get().ends_with("one"));
                if !served.port_taken() { return served }
                lost.push(served.log());
            }
            panic!("{mode}: every port was taken: {}", lost.concat())
        }

        fn port_taken(&self) -> bool {
            let in_use = http::os_error(&std::io::Error::from_raw_os_error(libc::EADDRINUSE));
            self.log().contains(&format!("bind() to 127.0.0.1:{} failed {in_use}", self.port))
        }

        fn write(dir: &Path, (mode, port): (&str, u16), first: &str, log: &str, server: &str) {
            std::fs::write(dir.join("t.conf"), format!("{first}\ndaemon off; master_process {mode}; pid t.pid; error_log {log} notice; events {{ }}\nhttp {{ access_log off; ssl_ocsp_cache shared:o:1m; limit_req_zone $uri zone=l:1m rate=1r/s; proxy_cache_path cache keys_zone=k:1m; server {{ listen 127.0.0.1:{port}; {server} }} }}\n")).unwrap()
        }

        fn reload(&self, first: &str, log: &str, server: &str) {
            Served::write(&self.dir, (self.mode, self.port), first, log, server);
            self.signal(SIGHUP)
        }

        fn signal(&self, sig: c_int) {
            unsafe { libc::kill(self.pid(), sig) };
        }

        fn pid(&self) -> pid_t {
            self.child.id() as pid_t
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.dir.join("error.log")).unwrap_or_default()
        }

        fn logged(&self, level: &str) -> usize {
            self.log().matches(level).count()
        }

        fn connect(&self) -> std::io::Result<std::net::TcpStream> {
            std::net::TcpStream::connect(("127.0.0.1", self.port)).inspect(|s| s.set_read_timeout(Some(Duration::from_secs(5))).unwrap())
        }

        fn get(&self) -> String {
            self.connect().map(|s| Served::answer(s, "GET / HTTP/1.0\r\n\r\n")).unwrap_or_default()
        }

        fn answer(mut s: std::net::TcpStream, rest: &str) -> String {
            let mut text = String::new();
            s.write_all(rest.as_bytes()).and_then(|()| std::io::Read::read_to_string(&mut s, &mut text)).map(|_| text).unwrap_or_default()
        }

        fn until(&mut self, what: &str, done: impl Fn(&Served) -> bool) {
            let end = Instant::now() + Duration::from_secs(20);
            while !done(self) {
                assert_eq!(self.child.try_wait().unwrap(), None, "{} exited before \"{what}\": {}", self.mode, self.log());
                assert!(Instant::now() < end, "{}: not {what}: {}", self.mode, self.log());
                std::thread::sleep(Duration::from_millis(20))
            }
        }

        fn stop(mut self) {
            assert_eq!(self.child.try_wait().unwrap(), None, "{}: {}", self.mode, self.log());
            self.signal(SIGTERM);
            let end = Instant::now() + Duration::from_secs(20);
            let status = loop {
                if let Some(status) = self.child.try_wait().unwrap() { break status }
                assert!(Instant::now() < end, "{}: not stopped: {}", self.mode, self.log());
                std::thread::sleep(Duration::from_millis(20))
            };
            assert!(status.success(), "{}: {}", self.mode, self.log());
        }
    }

    impl Drop for Served {
        fn drop(&mut self) {
            unsafe { libc::kill(-self.pid(), libc::SIGKILL) };
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn served() -> bool {
        let Some(dir) = std::env::var_os(SERVED) else { return false };
        let list = ["-p", dir.to_str().unwrap(), "-c", "t.conf", "-e", "error.log"].map(String::from);
        run(&args(&list).unwrap()).unwrap();
        true
    }

    #[test]
    fn the_event_method_is_noticed_at_start_and_on_each_reload() {
        if served() { return }
        for mode in ["on", "off"] {
            let mut s = Served::start("the_event_method_is_noticed_at_start_and_on_each_reload", mode, std::process::Stdio::null());
            let first = s.log().lines().find(|l| l.contains("[notice]")).unwrap_or_default().to_string();
            assert!(first.ends_with(&format!(" [notice] {}#0: using the \"epoll\" event method", s.pid())), "{mode}: {}", s.log());
            assert!(s.log().find(EVENT_METHOD) < s.log().find(http::NAME), "{mode}: {}", s.log());
            s.reload("", "error.log", "return 200 two;");
            s.until("reloaded", |s| s.logged(EVENT_METHOD) == 2);
            let log = s.log();
            let again = log.rfind(EVENT_METHOD).unwrap();
            assert!(log.rfind("reconfiguring").is_some_and(|r| r < again), "{mode}: {log}");
            s.stop();
        }
    }

    #[test]
    fn the_zones_a_killed_worker_had_locked_are_released() {
        if let Some(dir) = std::env::var_os(SERVED).map(PathBuf::from) {
            std::thread::spawn(move || loop {
                if let Some(pid) = std::fs::read_to_string(dir.join("hold")).ok().and_then(|p| p.trim_end_matches('.').parse().ok().filter(|_| p.ends_with('.'))) {
                    shm::hold_locks(pid);
                    return std::fs::write(dir.join("held"), "").unwrap()
                }
                std::thread::sleep(Duration::from_millis(5))
            });
            assert!(served());
            return
        }
        let mut s = Served::start("the_zones_a_killed_worker_had_locked_are_released", "on", std::process::Stdio::null());
        let log = s.log();
        let worker = log.split("start worker process ").nth(1).unwrap().lines().next().unwrap();
        std::fs::write(s.dir.join("hold"), format!("{worker}.")).unwrap();
        s.until("held", |s| s.dir.join("held").exists());
        assert!(std::process::Command::new("sh").args(["-c", &format!("kill -9 {worker}")]).status().unwrap().success());
        for zone in ["k", "l", "o"] {
            s.until("released", |s| s.logged(&format!("shared memory zone \"{zone}\" was locked by {worker}\n")) == 1);
        }
        s.until("answered", |s| s.get().ends_with("one"));
        s.stop();
    }

    #[test]
    fn a_running_server_survives_a_panic_while_loading() {
        if served() { return }
        for mode in ["on", "off"] {
            let mut s = Served::start("a_running_server_survives_a_panic_while_loading", mode, std::process::Stdio::null());
            let mut open = s.connect().unwrap();
            open.write_all(b"GET / HTTP/1.0\r\n").unwrap();
            for n in 1..=2 {
                s.reload("#panic", "error.log", "return 200 two;");
                s.until("logged", |s| s.logged("[emerg]") == n);
                assert!(s.log().contains(&format!("[emerg] {}#0: panic while loading the configuration: asked for by a test at src/main.rs:", s.pid())), "{}", s.log());
                assert!(s.get().ends_with("one"), "{mode}: {}", s.log());
            }
            assert!(Served::answer(open, "\r\n").ends_with("one"), "{mode}: {}", s.log());
            s.reload("", "new.log", "return 200 three;");
            s.until("loaded", |s| s.dir.join("new.log").exists());
            if mode == "on" { s.until("reloaded", |s| s.get().ends_with("three")) }
            assert_eq!(s.logged("[emerg]"), 2, "{mode}: {}", s.log());
            s.stop();
        }
    }

    #[test]
    fn a_running_server_survives_a_lost_stderr() {
        if served() { return }
        for mode in ["on", "off"] {
            let (reader, writer) = std::io::pipe().unwrap();
            let mut s = Served::start("a_running_server_survives_a_lost_stderr", mode, writer.into());
            drop(reader);
            s.reload("", "error.log", "limit_conn_zone;");
            s.until("refused", |s| s.logged("[emerg]") == 1);
            assert!(s.get().ends_with("one"), "{mode}: {}", s.log());
            s.reload("", "new.log", &format!("location / {{ return 200 three; }} }} server {{ listen 127.0.0.1:{};", s.port));
            s.until("warned", |s| s.logged("[warn]") == 1);
            s.until("loaded", |s| s.dir.join("new.log").exists());
            match mode {
                "on" => s.until("answered", |s| s.get().ends_with("three")),
                _ => s.until("retired", |s| s.connect().is_ok_and(|c| Served::answer(c, "").ends_with(" 512 worker_connections are not enough\n"))),
            }
            assert_eq!(s.logged("[emerg]"), 1, "{mode}: {}", s.log());
            s.stop();
        }
    }

    #[test]
    fn a_command_keeps_its_exit_code_when_stdout_and_stderr_are_closed_pipes() {
        const COMMAND: &str = "TWINX_TEST_COMMAND";
        if let Ok(list) = std::env::var(COMMAND) {
            use std::os::fd::AsRawFd;
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            for fd in [1, 2] { assert_eq!(unsafe { libc::dup2(writer.as_raw_fd(), fd) }, fd) }
            command(&list.split('\n').map(String::from).collect::<Vec<_>>());
            std::process::exit(0)
        }
        let dir = std::env::temp_dir().join(format!("twinx-closed-pipes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("good.conf"), "pid t.pid; events { } http { access_log off; }\n").unwrap();
        std::fs::write(dir.join("bad.conf"), "pid t.pid; events { } http { limit_conn_zone; }\n").unwrap();
        let at = dir.to_str().unwrap();
        let (good, bad) = (format!("{at}/good.conf"), format!("{at}/bad.conf"));
        let options = |first: &[&str], conf: &str| [first, &["-p", at, "-e", "error.log", "-c", conf][..]].concat().join("\n");
        let cases = [
            (options(&["-t"], "good.conf"), 0),
            (options(&["-t"], "bad.conf"), 1),
            (options(&["-T"], "good.conf"), 0),
            (options(&["-T"], "bad.conf"), 1),
            (options(&["-s", "reload"], "good.conf"), 1),
            (options(&["-s", "reload"], "bad.conf"), 1),
            (format!("check\n-p\n{at}\n{good}"), 0),
            (format!("check\n{bad}"), 1),
            ("check".into(), 2),
            ("check\n-h".into(), 0),
            (format!("explain\n{good}"), 2),
            (format!("explain\n{bad}\nGET\nhttp://localhost/"), 1),
            (format!("explain\n{good}\nGET\nhttp://localhost/\n-g\nabc x;"), 1),
            (format!("explain\n{good}\nGET\nhttp://localhost/\n-g"), 2),
            ("explain\n-h".into(), 0),
            ("-h".into(), 0),
            ("-V".into(), 0),
            ("-x".into(), 1),
        ];
        let name = format!("{}::a_command_keeps_its_exit_code_when_stdout_and_stderr_are_closed_pipes", module_path!().split_once("::").unwrap().1);
        for (list, code) in cases {
            let status = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", &name, "--test-threads=1", "--nocapture"])
                .env(COMMAND, &list).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().unwrap();
            assert_eq!(status.code(), Some(code), "{list:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_panic_is_an_error_with_its_message_and_place() {
        let held = || { let _held = (cache::holding(), ocsp::holding(), shm::holding(), tls::holding()); let none: [u8; 0] = []; Ok(none[std::hint::black_box(1)]) };
        let error = guarded("testing", held).unwrap_err();
        assert!(error.starts_with("panic while testing: index out of bounds: the len is 0 but the index is 1 at src/main.rs:"), "{error}");
        assert_eq!(guarded("testing", || Err::<(), _>("plain".into())), Err("plain".into()));
        assert_eq!(guarded("testing", || Ok(1)), Ok(1));
        assert!(shm::zone("after a panic", 8192).is_ok());
        assert!(ocsp::zone("after a panic", 8192).is_ok());
    }

    #[test]
    fn a_transparent_worker_keeps_only_net_raw() {
        assert_eq!(net_raw_only(), ([0x1998_0330, 0], [0x2000, 0x2000, 0]));
    }

    #[test]
    fn a_worker_goes_on_once_the_master_closes_the_gate() {
        use std::os::unix::fs::MetadataExt;
        let mut gate = [-1; 2];
        assert_eq!(unsafe { libc::pipe(gate.as_mut_ptr()) }, 0);
        let read_end = || std::fs::metadata(format!("/proc/self/fd/{}", gate[0])).ok().map(|m| (m.dev(), m.ino()));
        let pipe = read_end();
        assert!(pipe.is_some());
        wait_for_master(gate);
        assert_ne!(read_end(), pipe);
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
    fn command_line_errors_come_first_and_name_the_command_line() {
        let dir = std::env::temp_dir().join(format!("twinx-g-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ok.conf"), "events { }\n").unwrap();
        let load = |conf: &str, g: &str| load_unguarded(&args(&strings(&["-p", dir.to_str().unwrap(), "-c", conf, "-g", g])).unwrap()).err();
        let invalid = "\"worker_processes\" directive invalid value in command line";
        assert_eq!(load("ok.conf", "worker_processes abc;").as_deref(), Some(invalid));
        assert_eq!(load("missing.conf", "worker_processes abc;").as_deref(), Some(invalid));
        assert_eq!(load("missing.conf", "nosuch;").as_deref(), Some("unknown directive \"nosuch\" in command line"));
        assert_eq!(load("missing.conf", "}").as_deref(), Some("unexpected \"}\" in command line"));
        assert!(load("missing.conf", "pid x;").unwrap().starts_with("open() "));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn command_line() {
        let a = args(&strings(&["-p", "/t/", "-c", "nginx.conf", "-e", "error.log", "-g", "pid x;"])).unwrap();
        assert_eq!((a.prefix.to_str(), a.conf.to_str(), a.globals.as_str()), (Some("/t/"), Some("nginx.conf"), "pid x;"));
        assert!(args(&strings(&["-V"])).unwrap().version);
        assert!(["-h", "-?", "--help"].iter().all(|h| args(&strings(&[h])).unwrap().help));
        assert!(!args(&strings(&["-t"])).unwrap().help);
        assert!(USAGE.contains("\n       twinx check [--offline] [--nginx VERSION] [-p PREFIX] <file>\n") && USAGE.contains("\n       twinx explain <config> "));
        let a = args(&strings(&["-T", "-q", "-s", "reopen"])).unwrap();
        assert_eq!((a.test, a.dump, a.quiet, a.signal), (true, true, true, Some(SIGUSR1)));
        assert_eq!(args(&strings(&["-s", "x"])).unwrap_err(), "invalid option: \"-s x\"");
        assert_eq!(args(&strings(&["-s"])).unwrap_err(), "option \"-s\" requires parameter");
        assert_eq!(args(&strings(&["-x"])).unwrap_err(), "invalid option: \"x\"");
        assert_eq!(args(&strings(&["-p"])).unwrap_err(), "option \"-p\" requires directory name");
        let a = args(&strings(&["-tqp/t/", "-cnginx.conf", "-eerror.log", "-gpid x;", "-sreload", "-"])).unwrap();
        assert_eq!((a.test, a.quiet, a.signal, a.prefix.to_str(), a.conf.to_str()), (true, true, Some(SIGHUP), Some("/t/"), Some("nginx.conf")));
        assert_eq!((a.error_log.to_str(), a.globals.as_str()), (Some("error.log"), "pid x;"));
        assert_eq!(args(&strings(&["-tx"])).unwrap_err(), "invalid option: \"x\"");
        assert_eq!(args(&strings(&["x"])).unwrap_err(), "invalid option: \"x\"");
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
    fn a_line_of_explain_has_its_control_bytes_escaped() {
        for c in (0..0x20u8).chain([0x7f]) {
            assert_eq!(one_line(&format!("a{}b", char::from(c))), format!("a\\x{c:02X}b"));
        }
        let usual: String = (' '..='~').chain("\u{80}\u{e9}\u{65e5}\u{1f600}".chars()).collect();
        assert_eq!(one_line(&usual), usual);
        assert_eq!(one_line("a\\x0Ab\\"), "a\\x0Ab\\");
    }

    #[test]
    fn explain_keeps_a_uri_with_control_bytes_on_one_line() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-control-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("nginx.conf");
        std::fs::write(&file, "events { }\nhttp {\nserver {\nlisten 8080;\nroot /r;\nadd_header X-U $uri;\nlocation / { }\n}\n}\n").unwrap();
        let lines = explained(&strings(&[file.to_str().unwrap(), "GET", "http://a:8080/a%0Afile%0D%1B%5B31m%7F%E6%97%A5"])).unwrap();
        let said: Vec<String> = lines.iter().map(|l| one_line(l)).collect();
        let path = "/a\\x0Afile\\x0D\\x1B[31m\\x7F\u{65e5}";
        assert!(said.contains(&format!("file /r{path}")), "{said:?}");
        assert!(said.iter().any(|l| l.starts_with("header ") && l.ends_with(&format!(" X-U: {path}"))), "{said:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_refuses_an_unknown_directive() {
        let dir = std::env::temp_dir().join(format!("twinx-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let checked = |name: &str, text: &str| {
            let file = dir.join(name);
            std::fs::write(&file, text).unwrap();
            let notes: Vec<String> = report::check(text.as_bytes(), &file, &disk::Disk, &host::Os).notes.iter().map(|n| n.to_string()).collect();
            (check(&[file.display().to_string()]), notes, file.display().to_string())
        };
        let (status, notes, file) = checked("typo.conf", "server {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pas http://127.0.0.1:8081;\n}\n}\n");
        assert_eq!(notes, [format!("{file}:4: unknown directive \"proxy_pas\"; did you mean \"proxy_pass\"?")]);
        assert_eq!(status, 1);
        let (status, notes, file) = checked("module.conf", "server {\nlisten 127.0.0.1:8080;\nmore_set_headers \"X: y\";\n}\n");
        assert_eq!(notes, [format!("{file}:3: unknown directive \"more_set_headers\", perhaps from a third-party module")]);
        assert_eq!(status, 1);
        let (status, notes, file) = checked("lua.conf", "server {\nlisten 127.0.0.1:8080;\nlocation / {\ncontent_by_lua_block { ngx.say(\"hi\") }\n}\n}\n");
        assert_eq!(notes, [format!("{file}:4: \"content_by_lua_block\" is Lua (lua-nginx-module), which twinx does not run")]);
        assert_eq!(status, 1);
        let (status, notes, _) = checked("clean.conf", "server {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pass http://127.0.0.1:8081;\n}\n}\n");
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(status, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_and_explain_answer_for_the_nginx_version_given() {
        let dir = std::env::temp_dir().join(format!("twinx-nginx-version-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let written = |name: &str, text: &str| {
            let file = dir.join(name);
            std::fs::write(&file, text).unwrap();
            file.display().to_string()
        };
        let file = written("http2.conf", "server {\nlisten 127.0.0.1:8080;\nhttp2 on;\n}\n");
        for (options, status) in [
            (&["--nginx", "1.24"][..], 1), (&["--nginx", "1.24.0"], 1), (&["--offline", "--nginx", "1.24"], 1), (&["--nginx", "1.24", "--offline"], 1),
            (&["--nginx", "1.25"], 0), (&["--nginx", "1.25.3", "--offline"], 0), (&[], 0), (&["--nginx", "1.17"], 2), (&["--nginx", "1.32"], 2), (&["--nginx"], 2),
        ] {
            assert_eq!(check(&strings(&[options, &[&file]].concat())), status, "{options:?}");
        }
        assert_eq!(nginx("1.17").err().unwrap(), "unknown nginx version \"1.17\": give a version from 1.18 to 1.31");

        let file = written("predicate.conf", "events { }\nhttp {\nserver {\nlisten 8080;\nlocation / { }\nlocation $arg_a { }\n}\n}\n");
        let location = |options: &[&str]| explained(&strings(&[&[file.as_str(), "GET", "http://a:8080/?a=1"], options].concat())).map(|lines| lines.into_iter().find(|l| l.starts_with("location ")).unwrap());
        let (prefix, predicate) = (Ok(format!("location {file}:5 /")), Ok(format!("location {file}:6 $arg_a")));
        assert_eq!([location(&[]), location(&["--nginx", "1.30"]), location(&["--nginx", "1.18.0", "-H", "A: b"])], [prefix.clone(), prefix.clone(), prefix]);
        assert_eq!(location(&["-g", "worker_processes 1;", "--nginx", "1.31"]), predicate);
        assert_eq!(location(&["--nginx", "2.0"]), Err((2, "unknown nginx version \"2.0\": give a version from 1.18 to 1.31".into())));
        assert_eq!(location(&["--nginx"]), Err((2, "option \"--nginx\" requires an argument".into())));

        let file = written("ssl.conf", "events { }\nstream {\nserver {\nlisten 9000;\nserver_name b;\nreturn a;\n}\n}\n");
        let status = |list: &[&str]| explained(&strings(&[&[file.as_str()], list].concat())).map_err(|(status, _)| status).map(|_| ());
        assert_eq!([status(&["stream", "127.0.0.1:9000", "--nginx", "1.24"]), status(&["stream", "127.0.0.1:9000", "--nginx", "1.25"])], [Err(1), Ok(())]);
        let file = written("mail.conf", "events { }\nmail {\nserver {\nlisten 143;\nssl off;\nauth_http 127.0.0.1:1;\n}\n}\n");
        let status = |list: &[&str]| explained(&strings(&[&[file.as_str()], list].concat())).map_err(|(status, _)| status).map(|_| ());
        assert_eq!([status(&["mail", "127.0.0.1:143", "--nginx", "1.24"]), status(&["mail", "127.0.0.1:143"])], [Ok(()), Err(1)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_resolves_a_relative_load_module_against_the_prefix() {
        let dir = std::env::temp_dir().join(format!("twinx-check-prefix-{}", std::process::id()));
        let (conf, prefix) = (dir.join("conf"), dir.join("prefix"));
        for (at, name) in [(&conf, "beside.so"), (&prefix, "m.so")] {
            std::fs::create_dir_all(at.join("modules")).unwrap();
            std::fs::copy(std::env::current_exe().unwrap(), at.join("modules").join(name)).unwrap();
        }
        let written = |name: &str, module: &str| {
            let file = conf.join(name);
            std::fs::write(&file, format!("load_module {module};\nevents {{ }}\n")).unwrap();
            file
        };
        let (given, beside, absolute) = (written("given.conf", "modules/m.so"), written("beside.conf", "modules/beside.so"), written("absolute.conf", conf.join("modules/beside.so").to_str().unwrap()));
        let p = prefix.to_str().unwrap();
        for offline in [&[][..], &["--offline"]] {
            let status = |options: &[&str], file: &Path| check(&strings(&[offline, options, &[file.to_str().unwrap()]].concat()));
            assert_eq!([status(&["-p", p], &given), status(&["-p", p, "--nginx", "1.24"], &given), status(&["--nginx", "1.24", "-p", p], &given), status(&[], &given)], [0, 0, 0, 1], "{offline:?}");
            assert_eq!([status(&["-p", p], &beside), status(&[], &beside)], [1, 1], "{offline:?}");
            assert_eq!([status(&["-p", p], &absolute), status(&[], &absolute)], [0, 0], "{offline:?}");
        }
        for at in [p, "../p", NGINX_PREFIX] {
            let host = host::Prefixed(host::Os, disk::Prefixed(at.into()));
            let path = Path::new(at).join("modules/beside.so").display().to_string();
            let error = format!("dlopen() \"{path}\" failed ({path}: cannot open shared object file: No such file or directory) in {}:1", beside.display());
            let text = std::fs::read(&beside).unwrap();
            for report in [report::check(&text, &beside, &host.1, &host), conf::check_loading(&text, &beside, &host.1, &host)] {
                assert_eq!(report.error.map(|e| e.to_string()), Some(error.clone()));
            }
        }
        assert_eq!(check(&strings(&["-p"])), 2);
        assert_eq!(check(&strings(&["-p", p])), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_refuses_a_pid_or_log_file_whose_directory_is_missing_and_creates_none() {
        let dir = std::env::temp_dir().join(format!("twinx-check-open-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        let (file, p) = (dir.join("n.conf"), dir.to_str().unwrap());
        for (text, missing) in [
            ("pid none/p;", Some("none/p")),
            ("error_log none/e.log;", Some("none/e.log")),
            ("http { access_log none/a.log; }", Some("none/a.log")),
            ("stream { log_format f x; access_log none/s.log f; }", Some("none/s.log")),
            ("pid logs/p; error_log logs/e.log; http { access_log logs/a.log; }", None),
        ] {
            let text = format!("events {{ }}\n{text}\n");
            std::fs::write(&file, &text).unwrap();
            let host = host::Prefixed(host::Os, disk::Prefixed(p.into()));
            let error = conf::check_loading(text.as_bytes(), &file, &host.1, &host).error.map(|e| e.to_string());
            assert_eq!(error, missing.map(|m| format!("open() \"{p}/{m}\" failed (2: No such file or directory)")), "{text}");
            let status = |options: &[&str]| check(&strings(&[options, &["-p", p, file.to_str().unwrap()]].concat()));
            assert_eq!([status(&[]), status(&["--offline"])], [i32::from(missing.is_some()), 0], "{text}");
        }
        assert_eq!((std::fs::read_dir(&dir).unwrap().count(), std::fs::read_dir(dir.join("logs")).unwrap().count()), (2, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_directory_in_place_of_the_main_file_or_an_include_is_refused_at_the_read() {
        let dir = std::env::temp_dir().join(format!("twinx-read-directory-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        let (file, p) = (dir.join("n.conf"), dir.to_str().unwrap());
        let failed = format!("pread() \"{p}/d\" failed (21: Is a directory)");
        let load = |conf: &str, g: &str| load_unguarded(&args(&strings(&["-p", p, "-c", conf, "-g", g])).unwrap()).err();
        assert_eq!([read_main(&dir.join("d")).err(), load("d", "")], [Some(failed.clone()), Some(failed.clone())]);
        assert_eq!(load("d", "nosuch;").as_deref(), Some("unknown directive \"nosuch\" in command line"));
        assert_eq!(read_main(&dir.join("none")), Err(format!("open() \"{p}/none\" failed (2: No such file or directory)")));
        for (text, want) in [
            ("events { }\ninclude d;\n", failed.clone()),
            ("events { }\nhttp {\nserver {\ninclude d;\n}\n}\n", failed.clone()),
            ("events { }\nhttp {\ngeo $g {\ninclude d;\n}\n}\n", failed.clone()),
            ("events { }\nhttp {\ninclude [d];\n}\n", failed.clone()),
            ("events { }\nnosuch;\ninclude d;\n", format!("unknown directive \"nosuch\" in {p}/n.conf:2")),
        ] {
            std::fs::write(&file, text).unwrap();
            let host = host::Prefixed(host::Os, disk::Prefixed(p.into()));
            for report in [report::check(text.as_bytes(), &file, &host.1, &host), conf::check_loading(text.as_bytes(), &file, &host.1, &host)] {
                assert_eq!((report.error.map(|e| e.to_string()), report.refused), (Some(want.clone()), true), "{text}");
            }
            assert_eq!(load("n.conf", ""), Some(want), "{text}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_refuses_a_cache_or_temp_path_whose_parent_is_missing_and_creates_none() {
        let dir = std::env::temp_dir().join(format!("twinx-check-make-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("file"), "").unwrap();
        let (file, p) = (dir.join("n.conf"), dir.to_str().unwrap());
        for (http, failed) in [
            ("proxy_cache_path none/c keys_zone=a:1m;", Some(("none/c", "2: No such file or directory"))),
            ("scgi_temp_path none/t;", Some(("none/t", "2: No such file or directory"))),
            ("proxy_temp_path file/t;", Some(("file/t", "20: Not a directory"))),
            ("proxy_temp_path file;", None),
            ("proxy_cache_path c keys_zone=a:1m; proxy_temp_path c/t; access_log c/a.log;", None),
        ] {
            let text = format!("events {{ }}\nhttp {{ {http} }}\n");
            std::fs::write(&file, &text).unwrap();
            let host = host::Prefixed(host::Os, disk::Prefixed(p.into()));
            let error = conf::check_loading(text.as_bytes(), &file, &host.1, &host).error.map(|e| e.to_string());
            assert_eq!(error, failed.map(|(path, why)| format!("mkdir() \"{p}/{path}\" failed ({why})")), "{text}");
            let status = |options: &[&str]| check(&strings(&[options, &["-p", p, file.to_str().unwrap()]].concat()));
            assert_eq!([status(&[]), status(&["--offline"])], [i32::from(failed.is_some()), 0], "{text}");
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_joins_cache_temp_and_working_directory_paths_to_the_prefix() {
        let dir = std::env::temp_dir().join(format!("twinx-check-paths-{}", std::process::id()));
        let (conf, prefix) = (dir.join("conf"), dir.join("prefix"));
        std::fs::create_dir_all(conf.join("beside")).unwrap();
        std::fs::create_dir_all(prefix.join("under")).unwrap();
        let file = conf.join("n.conf");
        let (name, beside, p) = (file.display(), conf.to_str().unwrap(), prefix.to_str().unwrap());
        let error = |text: &str, at: Option<&str>, version: &str| {
            std::fs::write(&file, text).unwrap();
            let host = host::Prefixed(host::Os, disk::Prefixed(at.unwrap_or(NGINX_PREFIX).into()));
            let version = nginx(version).unwrap();
            let read = [report::check, conf::check_loading].map(|check| nginx_version::with(Some(version), || check(text.as_bytes(), &file, &host.1, &host)).error.map(|e| e.to_string()));
            let root = at.unwrap_or(NGINX_PREFIX);
            let unmade = read[0].is_none() && text.contains("_path ") && !std::path::Path::new(root).is_dir();
            let loaded = if unmade { Some(format!("mkdir() \"{root}/c\" failed (2: No such file or directory)")) } else { read[0].clone() };
            assert_eq!(read[1], loaded, "{text}");
            let options = at.map_or(vec![], |at| vec!["-p", at]);
            assert_eq!(check(&strings(&[&options[..], &[file.to_str().unwrap()]].concat())), i32::from(loaded.is_some()), "{text}");
            read[0].clone()
        };
        for version in ["1.30", "1.31"] {
            for (at, root) in [(None, NGINX_PREFIX), (Some(p), p)] {
                let caches = |first: &str, module: &str, second: &str| error(&format!("events {{ }}\nhttp {{\nproxy_cache_path {first} keys_zone=a:1m;\n{module}_cache_path {second} keys_zone=b:1m;\n}}\n"), at, version);
                let temps = |first: &str, module: &str, second: &str| error(&format!("events {{ }}\nhttp {{\nclient_body_temp_path {first} 1;\n{module}_temp_path {second} 2;\n}}\n"), at, version);
                let (same, other) = (format!("{root}/c"), format!("{beside}/c"));
                for module in ["proxy", "fastcgi", "scgi", "uwsgi"] {
                    let cache = Some(format!("the same path name \"{same}\" used in {name}:3 and in {name}:4"));
                    let temp = Some(format!("the same path name \"{same}\" in {name}:3 has the different levels than in {name}:4"));
                    assert_eq!([caches(&same, module, "c"), caches("c", module, &same), caches(&other, module, "c")], [cache.clone(), cache, None], "{module} {version} {root}");
                    assert_eq!([temps(&same, module, "c"), temps("c", module, &same), temps(&other, module, "c")], [temp.clone(), temp, None], "{module} {version} {root}");
                }
            }
        }
        let directory = |name: &str, at: Option<&str>, version: &str| {
            std::fs::write(&file, format!("working_directory {name};\nevents {{ }}\n")).unwrap();
            let host = host::Prefixed(host::Os, disk::Prefixed(at.unwrap_or(NGINX_PREFIX).into()));
            let version = nginx(version).unwrap();
            nginx_version::with(Some(version), || conf::check_loading(&std::fs::read(&file).unwrap(), &file, &host.1, &host)).error.map(|e| e.to_string())
        };
        let missing = |path: &str| Some(format!("stat() \"{path}\" failed (2: No such file or directory)"));
        assert_eq!([directory("under", Some(p), "1.31"), directory(&format!("{beside}/beside"), Some(p), "1.31")], [None, None]);
        assert_eq!(directory("beside", Some(p), "1.31"), missing(&format!("{p}/beside")));
        assert_eq!(directory("twinx-none", None, "1.31"), missing("/etc/nginx/twinx-none"));
        assert_eq!(directory("beside", Some(p), "1.30"), None);
        let status = |options: &[&str]| check(&strings(&[&["--nginx", "1.31"], options, &[file.to_str().unwrap()]].concat()));
        std::fs::write(&file, "working_directory under;\nevents { }\n").unwrap();
        assert_eq!([status(&["-p", p]), status(&["-p", beside])], [0, 1]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_error_is_named_by_nginx_text_when_a_path_holds_in() {
        let root = std::env::temp_dir().join(format!("twinx-path-in-{}", std::process::id()));
        let dir = root.join("sites in use");
        std::fs::create_dir_all(&dir).unwrap();
        let (file, inner) = (dir.join("nginx.conf"), dir.join("a in b.conf"));
        let (main, included) = (file.display(), inner.display());
        let two = "server {\nlisten 127.0.0.1:8080;\ngzip maybe;\nkeepalive_timeout x;\n";
        let unknown = "server {\nlisten 127.0.0.1:8080;\nreturn 200 $nosuch;\n}\n";
        let include = "include \"a in b.conf\";\n";
        let gzip = "invalid value \"maybe\" in \"gzip\" directive, it must be \"on\" or \"off\"";
        for (http, text, globals, error) in [
            (format!("{unknown}}}\n"), "", "", "unknown \"nosuch\" variable".to_string()),
            (format!("{two}}}\n}}\n"), "", "", format!("{gzip} in {main}:5")),
            (two.to_string(), "", "", format!("{gzip} in {main}:5")),
            (format!("{include}}}\n"), unknown, "", "unknown \"nosuch\" variable".to_string()),
            (format!("{include}keepalive_timeout x;\n}}\n"), "gzip maybe;\n", "", format!("{gzip} in {included}:1")),
            ("}\n".to_string(), "worker_priority x;\nfoo;\n", "include \"a in b.conf\"; bar;", format!("\"worker_priority\" directive invalid number in {included}:1")),
        ] {
            std::fs::write(&file, format!("events {{ }}\nhttp {{\n{http}")).unwrap();
            std::fs::write(&inner, text).unwrap();
            let given = args(&strings(&["-p", dir.to_str().unwrap(), "-c", "nginx.conf", "-e", "error.log", "-g", globals])).unwrap();
            assert_eq!(load(&given).err(), Some(error.clone()), "load {http} {text}");
            let asked = explained(&strings(&[file.to_str().unwrap(), "GET", "http://127.0.0.1:8080/", "-g", globals]));
            assert_eq!(asked, Err((1, error)), "explain {http} {text}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn explain_and_check_offline_read_a_file_without_its_user_or_group() {
        let dir = std::env::temp_dir().join(format!("twinx-no-account-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = host::Host::root(&host::Os);
        for (name, user, failed) in [("user", "twinx-no-user", "getpwnam(\"twinx-no-user\")"), ("group", "root twinx-no-group", "getgrnam(\"twinx-no-group\")")] {
            let path = dir.join(name);
            let text = format!("user {user};\nevents {{ }}\nhttp {{ access_log off; server {{ listen 127.0.0.1:8080; }} }}\n");
            std::fs::write(&path, &text).unwrap();
            let file = path.to_str().unwrap();
            assert!(explained(&strings(&[file, "GET", "http://127.0.0.1:8080/"])).is_ok(), "{name}");
            assert_eq!(check(&strings(&["--offline", file])), 0, "{name}");
            assert_eq!(check(&strings(&[file])), i32::from(root), "{name}");
            let plain = conf::check_loading(text.as_bytes(), &path, &disk::Disk, &host::Os);
            assert_eq!(plain.error.map(|e| e.message.starts_with(&format!("{failed} failed"))), root.then_some(true), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn explain_resolves_a_relative_load_module_against_the_prefix() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-prefix-{}", std::process::id()));
        let (conf, prefix) = (dir.join("conf"), dir.join("prefix"));
        for (at, name) in [(&conf, "twinx_beside.so"), (&prefix, "twinx_m.so")] {
            std::fs::create_dir_all(at.join("modules")).unwrap();
            std::fs::copy(std::env::current_exe().unwrap(), at.join("modules").join(name)).unwrap();
        }
        let blocks = "events { }\nhttp { server { listen 8080; } }\nstream { server { listen 9000; return a; } }\nmail { server { listen 143; auth_http 127.0.0.1:1; } }\n";
        let written = |name: &str, module: &str| {
            let file = conf.join(name);
            std::fs::write(&file, format!("{module}\n{blocks}")).unwrap();
            file.display().to_string()
        };
        let load = |module: &str| format!("load_module {module};");
        let absolute = conf.join("modules/twinx_beside.so").display().to_string();
        let (given, beside, absolute, plain) = (written("given.conf", &load("modules/twinx_m.so")), written("beside.conf", &load("modules/twinx_beside.so")), written("absolute.conf", &load(&absolute)), written("plain.conf", ""));
        let p = prefix.to_str().unwrap();
        let failed = |at: &str, name: &str, line: &str| {
            let path = format!("{at}/modules/{name}");
            Err((1, format!("dlopen() \"{path}\" failed ({path}: cannot open shared object file: No such file or directory) in {line}")))
        };
        for ask in [["GET", "http://a:8080/"], ["stream", "127.0.0.1:9000"], ["mail", "127.0.0.1:143"]] {
            let status = |file: &str, options: &[&str]| explained(&strings(&[&[file], &ask[..], options].concat())).map(|_| ());
            assert_eq!([status(&given, &["-p", p]), status(&given, &["-p", p, "--nginx", "1.24"]), status(&given, &["--nginx", "1.24", "-p", p])], [Ok(()), Ok(()), Ok(())], "{ask:?}");
            assert_eq!([status(&absolute, &["-p", p]), status(&absolute, &[])], [Ok(()), Ok(())], "{ask:?}");
            assert_eq!(status(&given, &[]), failed("/etc/nginx", "twinx_m.so", &format!("{given}:1")), "{ask:?}");
            assert_eq!(status(&beside, &["-p", p]), failed(p, "twinx_beside.so", &format!("{beside}:1")), "{ask:?}");
            assert_eq!(status(&plain, &["-g", "load_module modules/twinx_m.so;", "-p", p]), Ok(()), "{ask:?}");
            assert_eq!(status(&plain, &["-g", "load_module modules/twinx_m.so;"]), failed("/etc/nginx", "twinx_m.so", "command line"), "{ask:?}");
            assert_eq!(status(&given, &["-p"]), Err((2, "option \"-p\" requires an argument".into())), "{ask:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_and_explain_resolve_a_relative_root_and_alias_against_the_prefix() {
        let dir = std::env::temp_dir().join(format!("twinx-root-prefix-{}", std::process::id()));
        let conf = dir.join("conf");
        std::fs::create_dir_all(&conf).unwrap();
        let file = conf.join("nginx.conf");
        let text = "events { }\nhttp {\nserver {\nlisten 8080;\nlocation /r/ { root site; }\nlocation /a/ { alias files/; }\nlocation /d/ { }\n}\n}\n";
        std::fs::write(&file, text).unwrap();
        let (f, p) = (file.display().to_string(), dir.display().to_string());
        for (options, at) in [(&["-p", p.as_str()][..], p.as_str()), (&[], NGINX_PREFIX)] {
            let at = at.trim_end_matches('/');
            for (uri, root, served) in [("/r/x", format!("root {f}:5 site"), "site/r/x"), ("/a/x", format!("alias {f}:6 files/"), "files/x"), ("/d/x", format!("root default {at}/html"), "html/d/x")] {
                let url = format!("http://a:8080{uri}");
                let lines = explained(&strings(&[&[f.as_str(), "GET", url.as_str()], options].concat())).unwrap();
                let said: Vec<String> = lines.into_iter().filter(|l| ["root ", "alias ", "file "].iter().any(|n| l.starts_with(n))).collect();
                assert_eq!(said, [root, format!("file {at}/{served}")]);
            }
            let host = host::Prefixed(host::Os, disk::Prefixed(at.into()));
            let main = crate::config::parse(text, &file, &host.1).unwrap();
            let checked = twinx_engine::conf::accept(&main, &conf, &host, Vec::new()).0.unwrap();
            assert_eq!(checked.config.servers[0].level.root, Path::new(at).join("html"));
            assert_eq!(check(&strings(&[options, &[f.as_str()]].concat())), 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_loads_certificates_and_keys_unless_offline() {
        let dir = std::env::temp_dir().join(format!("twinx-check-loads-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("c.pem"), crate::tls::tests::CERT).unwrap();
        std::fs::write(dir.join("k.pem"), crate::tls::tests::KEY).unwrap();
        let d = dir.display().to_string();
        let missing = |f: &str| format!("BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory:calling fopen({d}/{f}, r) error:10000080:BIO routines::no such file)");
        let checked = |name: &str, text: &str, offline: bool| {
            let file = dir.join(name);
            std::fs::write(&file, text).unwrap();
            let report = if offline { report::check(text.as_bytes(), &file, &disk::Disk, &host::Os) } else { conf::check_loading(text.as_bytes(), &file, &disk::Disk, &host::Os) };
            let args: Vec<String> = offline.then(|| "--offline".to_string()).into_iter().chain([file.display().to_string()]).collect();
            (check(&args), report.error.map(|e| e.to_string()), report.notes.iter().map(|n| n.what.clone()).collect::<Vec<_>>())
        };
        let good = "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate c.pem;\nssl_certificate_key k.pem;\n}\n";
        assert_eq!(checked("good.conf", good, false), (0, None, Vec::new()));
        assert_eq!(checked("good.conf", good, true), (0, None, vec!["ssl_certificate \"c.pem\" not loaded".to_string(), "ssl_certificate_key \"k.pem\" not loaded".to_string()]));
        for (name, text, error) in [
            ("http.conf", "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate none.pem;\nssl_certificate_key k.pem;\n}\n", format!("cannot load certificate \"{d}/none.pem\": {}", missing("none.pem"))),
            ("stream.conf", "events { } stream {\nserver {\nlisten 127.0.0.1:8443 ssl;\nreturn x;\nssl_certificate c.pem;\nssl_certificate_key none.key;\n}\n}\n", format!("cannot load certificate key \"{d}/none.key\": {}", missing("none.key"))),
            ("mail.conf", "events { } mail {\nserver {\nlisten 127.0.0.1:8993 ssl;\nprotocol imap;\nauth_http 127.0.0.1:1;\nssl_certificate none.pem;\nssl_certificate_key k.pem;\n}\n}\n", format!("cannot load certificate \"{d}/none.pem\": {}", missing("none.pem"))),
        ] {
            assert_eq!(checked(name, text, false), (1, Some(error), Vec::new()), "{name}");
            let (status, error, _) = checked(name, text, true);
            assert_eq!((status, error), (0, None), "{name}");
        }
        if unsafe { libc::geteuid() } != 0 {
            std::fs::write(dir.join("locked.key"), crate::tls::tests::KEY).unwrap();
            std::fs::set_permissions(dir.join("locked.key"), <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o000)).unwrap();
            let text = "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate c.pem;\nssl_certificate_key locked.key;\n}\n";
            let denied = format!("cannot load certificate key \"{d}/locked.key\": BIO_new_file() failed (SSL: error:8000000D:system library::Permission denied:calling fopen({d}/locked.key, r) error:10080002:BIO routines::system lib)");
            assert_eq!(checked("locked.conf", text, false), (1, Some(denied), Vec::new()));
        }
        let plain_mail = "events { } mail {\nauth_http 127.0.0.1:1;\nssl_certificate none.pem;\nssl_certificate_key none.key;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n";
        assert_eq!(checked("plain-mail.conf", plain_mail, false), (0, None, Vec::new()));
        let rejecting = "server {\nlisten 127.0.0.1:8443 ssl default_server;\nssl_reject_handshake on;\nssl_session_ticket_key none.key;\n}\n";
        assert_eq!(checked("rejecting.conf", rejecting, false), (1, Some(format!("open() \"{d}/none.key\" failed (2: No such file or directory) in {d}/rejecting.conf:1")), Vec::new()));
        let ordered = "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate none.pem;\nssl_certificate_key k.pem;\n}\nserver {\nlisten 127.0.0.1:8444;\nlocation / {\nproxy_pass https://127.0.0.1:8445;\nproxy_ssl_certificate none2.pem;\nproxy_ssl_certificate_key k.pem;\n}\n}\n";
        let (status, error, _) = checked("ordered.conf", ordered, false);
        assert_eq!((status, error), (1, Some(format!("cannot load certificate \"{d}/none.pem\": {}", missing("none.pem")))));
        let stapled = "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate c.pem;\nssl_certificate_key k.pem;\nssl_stapling on;\n}\n";
        std::fs::write(dir.join("stapled.conf"), stapled).unwrap();
        let warned = |offline: bool| {
            let file = dir.join("stapled.conf");
            let report = if offline { report::check(stapled.as_bytes(), &file, &disk::Disk, &host::Os) } else { conf::check_loading(stapled.as_bytes(), &file, &disk::Disk, &host::Os) };
            warnings(&report)
        };
        assert_eq!(warned(false), [format!("warning: \"ssl_stapling\" ignored, issuer certificate not found for certificate \"{d}/c.pem\"")]);
        assert_eq!(warned(true), Vec::<String>::new());
        assert_eq!(check(&strings(&["--offline"])), 2);
        assert_eq!(check(&strings(&["--offline", "-h"])), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_reads_certificates_and_keys_given_as_data() {
        let file = std::env::temp_dir().join(format!("twinx-check-data-{}.conf", std::process::id()));
        let checked = |text: &str, offline: bool| {
            let report = if offline { report::check(text.as_bytes(), &file, &disk::Disk, &host::Os) } else { conf::check_loading(text.as_bytes(), &file, &disk::Disk, &host::Os) };
            (report.error.map(|e| e.to_string()), format!("{:?}", report.notes.iter().map(|n| &n.what).collect::<Vec<_>>()))
        };
        let (cert, key) = (crate::tls::tests::CERT, crate::tls::tests::KEY);
        let broken = key.replace("-----BEGIN", "-----BROKEN");
        let secret = key.lines().nth(1).unwrap();
        for (before, after) in [
            ("http {\nserver {\nlisten 127.0.0.1:8443 ssl;\nssl_", "}\n}\n"),
            ("stream {\nserver {\nlisten 127.0.0.1:8443 ssl;\nreturn x;\nssl_", "}\n}\n"),
            ("mail {\nserver {\nlisten 127.0.0.1:8993 ssl;\nprotocol imap;\nauth_http 127.0.0.1:1;\nssl_", "}\n}\n"),
            ("http {\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pass https://127.0.0.1:8445;\nproxy_ssl_", "}\n}\n}\n"),
            ("stream {\nserver {\nlisten 127.0.0.1:8080;\nproxy_pass 127.0.0.1:8445;\nproxy_ssl on;\nproxy_ssl_", "}\n}\n"),
        ] {
            let directive = before.lines().last().unwrap();
            let pair = |cert: &str, key: &str| format!("events {{ }}\n{before}certificate \"data:{cert}\";\n{directive}certificate_key \"data:{key}\";\n{after}");
            for offline in [false, true] {
                assert_eq!(checked(&pair(cert, key), offline).0, None, "{before}");
                let (error, notes) = checked(&pair(cert, &broken), offline);
                assert!(!format!("{error:?}{notes}").contains(secret), "{before}: {error:?} {notes}");
                assert!(offline || error.is_some_and(|e| e.starts_with("cannot load certificate key \"data:\"")), "{before}");
                let keyless = format!("events {{ }}\n{before}certificate \"data:{cert}{key}\";\n{after}");
                let (error, notes) = checked(&keyless, offline);
                assert!(!format!("{error:?}{notes}").contains(secret), "{before}: {error:?} {notes}");
            }
        }
    }

    #[test]
    fn check_refuses_a_password_file_line_too_long_for_nginx() {
        let dir = std::env::temp_dir().join(format!("twinx-check-password-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("c.pem"), crate::tls::tests::CERT).unwrap();
        std::fs::write(dir.join("k.pem"), crate::tls::tests::KEY).unwrap();
        std::fs::write(dir.join("e.pem"), "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAjFTCshcGXqRQICCAAw\nDAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEE4Q9tYczPUHfCtbunvgXjcEgZCF\nZEkeGhOhIcDghmEGcasLrWUT9mM7JCtGch9N9XhIdxCtpRVi7y7BdDoJx3qbbuL/\ns13ZM5I8hD8DXSitMu7hbJGEg332YbZ/h8qknf0owJaNNWwj2t2tiOT4gR6Ei9C4\n6HZM+qGHgPRfZoSlQpEBrlAJmGaXPXcBu3LZ1K5KmJbzaz9kp+jdx9GbkrYbH8g=\n-----END ENCRYPTED PRIVATE KEY-----\n").unwrap();
        std::fs::write(dir.join("long"), format!("{}\n", "a".repeat(5000))).unwrap();
        std::fs::write(dir.join("short"), format!("{}\n", "a".repeat(4095))).unwrap();
        let d = dir.display().to_string();
        let checked = |name: &str, text: &str, offline: bool| {
            let file = dir.join(name);
            std::fs::write(&file, text).unwrap();
            let report = if offline { report::check(text.as_bytes(), &file, &disk::Disk, &host::Os) } else { conf::check_loading(text.as_bytes(), &file, &disk::Disk, &host::Os) };
            let args: Vec<String> = offline.then(|| "--offline".to_string()).into_iter().chain([file.display().to_string()]).collect();
            (check(&args), report.error.map(|e| e.to_string()), report.notes.iter().any(|n| n.what.contains("password_file")))
        };
        for (name, text) in [
            ("plain.conf", "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate c.pem;\nssl_certificate_key k.pem;\nssl_password_file long;\n}\n"),
            ("encrypted.conf", "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate c.pem;\nssl_certificate_key e.pem;\nssl_password_file long;\n}\n"),
            ("certless.conf", "server {\nlisten 127.0.0.1:8080;\nssl_password_file long;\n}\n"),
            ("proxy.conf", "server {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pass https://127.0.0.1:8081;\nproxy_ssl_password_file long;\n}\n}\n"),
            ("stream.conf", "events { } stream {\nserver {\nlisten 127.0.0.1:8443;\nreturn x;\nssl_password_file long;\n}\n}\n"),
            ("mail.conf", "events { } mail {\nauth_http 127.0.0.1:1;\nssl_password_file long;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n"),
        ] {
            let at = text.lines().position(|l| l.contains("password_file")).unwrap() + 1;
            let error = format!("too long line in \"{d}/long\" in {d}/{name}:{at}");
            for offline in [false, true] {
                assert_eq!(checked(name, text, offline), (1, Some(error.clone()), false), "{name} {offline}");
            }
        }
        let short = "server {\nlisten 127.0.0.1:8443 ssl;\nssl_certificate c.pem;\nssl_certificate_key k.pem;\nssl_password_file short;\n}\n";
        assert_eq!(checked("short.conf", short, false), (0, None, false));
        assert_eq!(checked("short.conf", short, true), (0, None, false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_prints_the_warnings_before_a_refusal() {
        let dir = std::env::temp_dir().join(format!("twinx-check-refused-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let checked = |name: &str, text: &str| {
            let file = dir.join(name);
            std::fs::write(&file, text).unwrap();
            let report = report::check(text.as_bytes(), &file, &disk::Disk, &host::Os);
            (warnings(&report), report.error.map(|e| e.to_string()), file.display().to_string())
        };
        let deprecated = "warning: the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in";
        let (lines, err, file) = checked("loads.conf", "server {\nlisten 127.0.0.1:8080 http2;\n}\n");
        assert_eq!(lines, [format!("{deprecated} {file}:2")]);
        assert_eq!(err, None);
        let (lines, err, file) = checked("refused.conf", "server {\nlisten 127.0.0.1:8080 http2;\n}\nserver {\nlisten 127.0.0.1:8081 quic ssl;\n}\nserver {\nlisten 127.0.0.1:8082 http2;\n}\n");
        assert_eq!(lines, [format!("{deprecated} {file}:2")]);
        assert_eq!(err, Some(format!("\"listen\" directive \"ssl\" parameter is incompatible with \"quic\" in {file}:5")));
        let (lines, err, file) = checked("first.conf", "server {\nlisten 127.0.0.1:8081 quic ssl;\n}\nserver {\nlisten 127.0.0.1:8080 http2;\n}\n");
        assert_eq!(lines, Vec::<String>::new());
        assert_eq!(err, Some(format!("\"listen\" directive \"ssl\" parameter is incompatible with \"quic\" in {file}:2")));
        assert_eq!(check(&[file]), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn alert_goes_to_the_main_error_logs() {
        let dir = std::env::temp_dir().join(format!("twinx-alert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = config::parse("error_log a.log; error_log b.log emerg; events { }", Path::new("t.conf"), &crate::disk::Disk).unwrap();
        alert(&conf::build(&main, &dir).unwrap(), "chdir(\"wd\") failed");
        let a = std::fs::read_to_string(dir.join("a.log")).unwrap();
        assert!(a.ends_with(&format!(" [alert] {}#0: chdir(\"wd\") failed\n", std::process::id())));
        assert_eq!(std::fs::read_to_string(dir.join("b.log")).unwrap(), "");
    }

    fn alerts_of(name: &str, text: &str, act: impl FnOnce(&mut conf::Config)) -> Vec<String> {
        let dir = std::env::temp_dir().join(format!("twinx-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = config::parse(&format!("error_log a.log; {text} events {{ }}"), Path::new("t.conf"), &crate::disk::Disk).unwrap();
        act(&mut conf::build(&main, &dir).unwrap());
        let log = std::fs::read_to_string(dir.join("a.log")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        log.lines().filter_map(|l| l.split_once("#0: ").map(|(_, message)| message.to_string())).collect()
    }

    #[test]
    fn a_limit_that_cannot_be_set_is_an_alert() {
        let n = i64::MAX as u64;
        let lines = alerts_of("rlimit", &format!("worker_rlimit_nofile {n};"), |c| set_limit(c, libc::RLIMIT_NOFILE, "RLIMIT_NOFILE", c.rlimit_nofile.unwrap()));
        assert_eq!(lines, [format!("setrlimit(RLIMIT_NOFILE, {n}) failed (1: Operation not permitted)")]);
    }

    #[test]
    fn an_empty_working_directory_is_ignored() {
        let lines = alerts_of("workdir-empty", "working_directory \"\";", |c| {
            assert_eq!(c.working_directory.as_deref(), Some(Path::new("")));
            assert!(enter_working_directory(c));
        });
        assert_eq!(lines, Vec::<String>::new());
    }

    #[test]
    fn a_working_directory_that_cannot_be_entered_is_an_alert() {
        let lines = alerts_of("workdir-missing", "", |c| {
            assert!(enter_working_directory(c));
            c.working_directory = Some("/nonexistent/twinx".into());
            assert!(!enter_working_directory(c));
        });
        assert_eq!(lines, ["chdir(\"/nonexistent/twinx\") failed (2: No such file or directory)"]);
    }

    #[test]
    fn formats_signal_lines_as_nginx() {
        assert_eq!(signal_line(SIGHUP, 42, master_action(SIGHUP, false, false)), "signal 1 (SIGHUP) received from 42, reconfiguring");
        assert_eq!(signal_line(SIGUSR1, 42, master_action(SIGUSR1, false, false)), "signal 10 (SIGUSR1) received from 42, reopening logs");
        assert_eq!(signal_line(SIGQUIT, 0, master_action(SIGQUIT, false, false)), "signal 3 (SIGQUIT) received, shutting down");
        assert_eq!(signal_line(SIGTERM, 7, master_action(SIGTERM, false, false)), "signal 15 (SIGTERM) received from 7, exiting");
        assert_eq!(signal_line(SIGINT, 7, master_action(SIGINT, false, false)), "signal 2 (SIGINT) received from 7, exiting");
        assert_eq!(signal_line(SIGUSR2, 7, master_action(SIGUSR2, false, false)), "signal 12 (SIGUSR2) received from 7, changing binary");
        assert_eq!(signal_line(SIGUSR2, 7, master_action(SIGUSR2, false, true)), "signal 12 (SIGUSR2) received from 7, ignoring");
        assert_eq!(signal_line(SIGWINCH, 7, master_action(SIGWINCH, true, false)), "signal 28 (SIGWINCH) received from 7, stop accepting connections");
        assert_eq!(signal_line(SIGWINCH, 7, master_action(SIGWINCH, false, false)), "signal 28 (SIGWINCH) received from 7");
        assert_eq!(signal_line(SIGCHLD, 99, master_action(SIGCHLD, false, false)), "signal 17 (SIGCHLD) received from 99");
    }

    #[test]
    fn formats_worker_signal_lines_as_nginx() {
        assert_eq!(signal_line(SIGQUIT, 42, worker_action(SIGQUIT, false)), "signal 3 (SIGQUIT) received from 42, shutting down");
        assert_eq!(signal_line(SIGTERM, 42, worker_action(SIGTERM, false)), "signal 15 (SIGTERM) received from 42, exiting");
        assert_eq!(signal_line(SIGINT, 0, worker_action(SIGINT, false)), "signal 2 (SIGINT) received, exiting");
        assert_eq!(signal_line(SIGUSR1, 42, worker_action(SIGUSR1, false)), "signal 10 (SIGUSR1) received from 42, reopening logs");
        assert_eq!(signal_line(SIGHUP, 42, worker_action(SIGHUP, false)), "signal 1 (SIGHUP) received from 42, ignoring");
        assert_eq!(signal_line(SIGUSR2, 42, worker_action(SIGUSR2, false)), "signal 12 (SIGUSR2) received from 42, ignoring");
        assert_eq!(signal_line(libc::SIGIO, 42, worker_action(libc::SIGIO, false)), "signal 29 (SIGIO) received from 42, ignoring");
        assert_eq!(signal_line(SIGWINCH, 42, worker_action(SIGWINCH, true)), "signal 28 (SIGWINCH) received from 42, shutting down");
        assert_eq!(signal_line(SIGWINCH, 42, worker_action(SIGWINCH, false)), "signal 28 (SIGWINCH) received from 42");
        assert_eq!(signal_line(SIGCHLD, 42, worker_action(SIGCHLD, false)), "signal 17 (SIGCHLD) received from 42");
    }

    #[test]
    fn logs_signals_heard_by_a_worker_or_a_single_process() {
        let dir = std::env::temp_dir().join(format!("twinx-heard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = conf::build(&config::parse("error_log a.log notice; events { }", Path::new("t.conf"), &crate::disk::Disk).unwrap(), &dir).unwrap();
        let mut set = unsafe { std::mem::zeroed() };
        unsafe { libc::sigemptyset(&mut set); libc::sigaddset(&mut set, SIGHUP); libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        stream::block_on(async {
            let fd = signal_fd(&set).unwrap();
            unsafe { libc::raise(SIGHUP) };
            assert_eq!(heard(&config, &fd, false).await, SIGHUP);
            unsafe { libc::raise(SIGHUP) };
            assert_eq!(heard(&config, &fd, true).await, SIGHUP);
        });
        let pid = std::process::id();
        let a = std::fs::read_to_string(dir.join("a.log")).unwrap();
        assert!(a.contains(&format!(" [notice] {pid}#0: signal 1 (SIGHUP) received from {pid}, ignoring\n")), "{a}");
        assert!(a.contains(&format!(" [notice] {pid}#0: signal 1 (SIGHUP) received from {pid}, reconfiguring\n")), "{a}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logs_the_ignored_changing_binary_signal_at_crit() {
        let dir = std::env::temp_dir().join(format!("twinx-changebin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = config::parse("error_log a.log crit; error_log b.log notice; events { }", Path::new("t.conf"), &crate::disk::Disk).unwrap();
        let config = conf::build(&main, &dir).unwrap();
        received(&config, (SIGUSR2, 5), false, true);
        let pid = std::process::id();
        let a = std::fs::read_to_string(dir.join("a.log")).unwrap();
        assert!(a.ends_with(&format!(" [crit] {pid}#0: {CHANGEBIN_IGNORED}\n")), "{a}");
        assert!(!a.contains("[notice]"));
        let b = std::fs::read_to_string(dir.join("b.log")).unwrap();
        assert!(b.contains(&format!(" [notice] {pid}#0: signal 12 (SIGUSR2) received from 5, ignoring\n")), "{b}");
        assert!(b.contains("[crit]"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn takes_blocked_signals() {
        let set = signal_set();
        assert!([SIGQUIT, SIGTERM, SIGINT].iter().all(|&s| unsafe { libc::sigismember(&set, s) } == 1));
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()); libc::raise(SIGINT) };
        assert_eq!(wait_signal(&set), (SIGINT, std::process::id() as pid_t));
    }

    #[test]
    fn reads_blocked_signals_on_the_event_loop() {
        let set = signal_set();
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        stream::block_on(async {
            let fd = signal_fd(&set).unwrap();
            unsafe { libc::raise(SIGHUP) };
            assert_eq!(next_signal(&fd).await.0, SIGHUP);
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), next_signal(&fd)).await.is_err());
            unsafe { libc::raise(SIGQUIT) };
            assert_eq!(next_signal(&fd).await.0, SIGQUIT);
        });
    }

    #[test]
    fn term_wins_over_quit_while_shutting_down() {
        let set = signal_set();
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        let config = conf::build(&config::parse("events { }", Path::new("t.conf"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap();
        let limit = std::time::Duration::from_secs(1);
        stream::block_on(async {
            let fd = signal_fd(&set).unwrap();
            let busy = std::future::pending::<()>;
            unsafe { libc::raise(SIGTERM); libc::raise(SIGQUIT) };
            assert_eq!(next_signal(&fd).await.0, SIGQUIT);
            assert!(tokio::time::timeout(limit, quit(&config, &fd, false, busy())).await.is_ok());
            unsafe { libc::raise(SIGQUIT) };
            assert_eq!(next_signal(&fd).await.0, SIGQUIT);
            let later = async { tokio::time::sleep(std::time::Duration::from_millis(50)).await; unsafe { libc::raise(SIGTERM) }; std::future::pending::<()>().await };
            let quitting = async { tokio::select! { () = quit(&config, &fd, false, busy()) => {}, () = later => {} } };
            assert!(tokio::time::timeout(limit, quitting).await.is_ok());
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), quit(&config, &fd, false, busy())).await.is_err());
        });
    }
}
