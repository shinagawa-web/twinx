use super::*;

#[test]
fn working_directory_and_alert_logs() {
    let c = build_text("working_directory wd; error_log a.log; error_log b.log emerg; error_log c.log alert; http { }").unwrap();
    assert_eq!(c.working_directory, Some(PathBuf::from("wd")));
    assert_eq!((c.alert_logs.len(), c.notice_logs.len()), (2, 1));
    assert_eq!(build_text("ssl_object_cache_inheritable x;").unwrap_err(), "invalid value \"x\" in \"ssl_object_cache_inheritable\" directive, it must be \"on\" or \"off\" in t.conf:1");
    assert_eq!(build_text("http { }").unwrap().working_directory, None);
    assert!(build_text("working_directory;").is_err());
    assert!(build_text("http { working_directory wd; }").is_err());
}

#[test]
fn main_context_directives_are_taken() {
    let c = build_text("worker_priority -5; worker_rlimit_core 1m; master_process off; lock_file logs/nginx.lock; debug_points abort; pcre_jit on; http { }").unwrap();
    assert!(build_text("debug_points STOP; http { }").is_ok());
    assert_eq!((c.priority, c.rlimit_core, c.master_process), (-5, Some(1 << 20), false));
    let c = build_text("worker_priority +10; http { }").unwrap();
    assert_eq!((c.priority, c.rlimit_core, c.master_process), (10, None, true));
    for (conf, err) in [
        ("worker_priority x;", "\"worker_priority\" directive invalid number in t.conf:1"),
        ("worker_priority 1; worker_priority 2;", "\"worker_priority\" directive is duplicate in t.conf:1"),
        ("worker_rlimit_core x;", "\"worker_rlimit_core\" directive invalid value in t.conf:1"),
        ("master_process no;", "invalid value \"no\" in \"master_process\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("debug_points x;", "invalid value \"x\" in t.conf:1"),
        ("debug_points stop; debug_points abort;", "\"debug_points\" directive is duplicate in t.conf:1"),
        ("pcre_jit x;", "invalid value \"x\" in \"pcre_jit\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("http { pcre_jit on; }", "\"pcre_jit\" directive is not allowed here in t.conf:1"),
    ] {
        assert_eq!(build_text(conf).unwrap_err(), err, "{conf}");
    }
}

#[test]
fn worker_rlimit_nofile() {
    assert_eq!(build_text("worker_rlimit_nofile 32; http { }").unwrap().rlimit_nofile, Some(32));
    assert_eq!(build_text("http { }").unwrap().rlimit_nofile, None);
    assert_eq!(build_text("worker_rlimit_nofile x;").unwrap_err(), "\"worker_rlimit_nofile\" directive invalid number in t.conf:1");
}

#[test]
fn user() {
    if unsafe { libc::geteuid() } == 0 { return }
    let c = build_text("user nobody;\nuser nosuchuser nosuchgroup; http { }").unwrap();
    let warning = "the \"user\" directive makes sense only if the master process runs with super-user privileges, ignored in t.conf:";
    assert_eq!(c.warnings, [format!("{warning}1"), format!("{warning}2")]);
    assert!(c.user.is_none());
    assert!(build_text("http { }").unwrap().user.is_none());
}

#[test]
fn user_when_analyzing() {
    for root in [false, true] {
        let c = analyzed_as("user nobody; http { }", &Accounts(root)).0.unwrap();
        assert_eq!(c.warnings.is_empty(), root);
        assert!(c.user.is_none());
    }
}

struct NotRoot;

impl Host for NotRoot {
    fn root(&self) -> bool { false }
    fn cpus(&self) -> usize { Fake.cpus() }
    fn page_size(&self) -> u64 { Fake.page_size() }
    fn cacheline(&self) -> u64 { Fake.cacheline() }
    fn hostname(&self) -> Option<String> { Fake.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> { Fake.user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { Fake.group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> { Fake.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> { Fake.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { Fake.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { &FakeFiles }
}

#[test]
fn check_as_non_root_warns_that_user_is_ignored_as_nginx_does() {
    let text = b"user nosuchuser;\nuser www nosuchgroup;\nevents { }\n";
    let warning = "the \"user\" directive makes sense only if the master process runs with super-user privileges, ignored";
    let report = twinx_engine::report::check(text, Path::new("/c/t.conf"), &FakeFiles, &NotRoot);
    let warnings: Vec<(String, Option<(String, u64)>)> = report.warnings.into_iter().map(|w| (w.message, w.at)).collect();
    assert_eq!((report.error.is_none(), warnings), (true, vec![(warning.to_string(), Some(("/c/t.conf".to_string(), 1))), (warning.to_string(), Some(("/c/t.conf".to_string(), 2)))]));
    let root = twinx_engine::report::check(b"user www;\nevents { }\n", Path::new("/c/t.conf"), &FakeFiles, &Fake);
    assert!(root.error.is_none() && root.warnings.is_empty());
    let root = twinx_engine::report::check(b"user nosuchuser;\nevents { }\n", Path::new("/c/t.conf"), &FakeFiles, &Fake);
    assert_eq!(root.error.map(|e| e.message), Some("getpwnam(\"nosuchuser\") failed".to_string()));
}

#[test]
fn default_user() {
    let u = super::default_user(&crate::host::Os).unwrap();
    let nobody = unsafe { &*libc::getpwnam(c"nobody".as_ptr()) };
    assert_eq!((u.name.as_c_str(), u.uid), (c"nobody", nobody.pw_uid));
    assert_eq!(account(&crate::host::Os, "nosuchuser", "nogroup", "").unwrap_err(), "getpwnam(\"nosuchuser\") failed");
    assert_eq!(account(&crate::host::Os, "nobody", "nosuchgroup", "").unwrap_err(), "getgrnam(\"nosuchgroup\") failed");
}

#[test]
fn loading_settles_the_default_server_of_a_listened_name() {
    let text = "events { }\nhttp {\nserver {\nlisten backend:8443 ssl;\n}\nserver {\nlisten 10.0.0.1:9443 ssl;\nssl_reject_handshake on;\n}\n}\n";
    let what = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
    let offline = twinx_engine::report::check(text.as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake);
    assert_eq!((offline.error, offline.notes.iter().any(|n| n.what == what)), (None, true));
    let loading = twinx_engine::report::check_loading(text.as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake, &mut |_: twinx_engine::conf::ssl::Load, _: &str| Ok(()));
    assert_eq!(loading.error.map(|e| (e.message, e.at)), Some((what.to_string(), Some(("/c/t.conf".to_string(), 3)))));
}

#[test]
fn check_loading_warns_of_worker_connections_over_the_open_file_limit() {
    let warned = |text: &str| -> Vec<String> {
        let report = twinx_engine::report::check_loading(text.as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake, &mut |_: twinx_engine::conf::ssl::Load, _: &str| Ok(()));
        report.warnings.into_iter().chain(report.conflicts).map(|w| w.message).collect()
    };
    assert_eq!(warned("error_log stderr warn;\nevents { worker_connections 2048; }\n"), ["2048 worker_connections exceed open file resource limit: 1024"]);
    assert_eq!(warned("error_log stderr notice;\nworker_rlimit_nofile 1000;\nevents { worker_connections 2048; }\n"), ["2048 worker_connections exceed open file resource limit: 1000"]);
    assert!(warned("error_log stderr warn;\nworker_rlimit_nofile 4096;\nevents { worker_connections 2048; }\n").is_empty());
    assert!(warned("error_log stderr;\nevents { worker_connections 2048; }\n").is_empty());
    assert!(warned("events { worker_connections 2048; }\n").is_empty());
    assert!(warned("error_log stderr warn;\nevents { worker_connections 1024; }\n").is_empty());
    let text = "error_log stderr warn;\nevents { worker_connections 2048; }\nhttp {\nserver { listen 8080; }\nserver { listen 8080; }\n}\n";
    let report = twinx_engine::report::check_loading(text.as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake, &mut |_: twinx_engine::conf::ssl::Load, _: &str| Ok(()));
    let conflicts: Vec<(String, Option<(String, u64)>)> = report.conflicts.into_iter().map(|w| (w.message, w.at)).collect();
    assert_eq!(conflicts, [
        ("conflicting server name \"\" on 0.0.0.0:8080, ignored".to_string(), None),
        ("2048 worker_connections exceed open file resource limit: 1024".to_string(), None),
    ]);
    let offline = twinx_engine::report::check(b"error_log stderr warn;\nevents { worker_connections 2048; }\n", Path::new("/c/t.conf"), &FakeFiles, &Fake);
    assert!(offline.warnings.is_empty() && offline.conflicts.is_empty());
}

#[test]
fn a_server_without_listen_takes_port_80_as_root() {
    let main = crate::config::parse("events { }\nhttp { server { return 200; } }\n", Path::new("/c/t.conf"), &crate::disk::Disk).unwrap();
    let read = twinx_engine::conf::read(&main, Path::new("/c"), &Fake, None).unwrap_or_else(|r| panic!("{}", r.error)).config;
    let addr = twinx_engine::addr::Socket::from(SocketAddr::from(([0, 0, 0, 0], 80)));
    assert_eq!((read.servers[0].listen.clone(), read.servers[0].sockets.clone()), (vec![addr.clone()], vec![(addr, false)]));
}

struct Fake;

impl Host for Fake {
    fn default_access_log(&self) -> &str { "/dev/null" }
    fn open_files(&self) -> Option<u64> { Some(1024) }
    fn root(&self) -> bool { true }
    fn cpus(&self) -> usize { 6 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { Some("Fake".into()) }
    fn user(&self, name: &str) -> std::io::Result<u32> {
        match name { "www" => Ok(33), "nobody" => Ok(65534), _ => Err(std::io::Error::from_raw_os_error(0)) }
    }
    fn group(&self, name: &str) -> std::io::Result<u32> {
        match name { "www" => Ok(34), "nogroup" => Ok(65534), _ => Err(std::io::Error::from_raw_os_error(0)) }
    }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        match host { "backend" => Ok(vec![SocketAddr::from(([10, 0, 0, 1], port)), SocketAddr::from(([10, 0, 0, 2], port))]), _ => Err(std::io::Error::from_raw_os_error(0)) }
    }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> {
        match name { "backend" => vec!["::2".parse().unwrap(), "10.0.0.1".parse().unwrap()], _ => Vec::new() }
    }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> { crate::host::Os.trial_map(size) }
    fn files(&self) -> &dyn crate::config::Files { &FakeFiles }
}

struct FakeFiles;

impl crate::config::Files for FakeFiles {
    fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> { Err::<(Vec<u8>, ()), _>("read".into()) }
    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> {
        let bytes = match path.to_str() {
            Some("/fake/m.so") => [b"\x7fELF".as_slice(), &[0; 96]].concat(),
            Some("/fake/host.key") => b"key".to_vec(),
            Some("/fake/country.dat") => vec![0; 12],
            Some("/fake/directory") => return Err(crate::config::Unread::Read(21, "Is a directory".into())),
            _ => return Err(crate::config::Unread::Open(2, "No such file or directory".into())),
        };
        Ok(crate::config::first(bytes, limit))
    }
    fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> { None }
    fn is_dir(&self, path: &Path) -> Result<bool, crate::config::Unread> {
        match path.to_str() {
            Some("/fake/directory") => Ok(true),
            Some("/fake/host.key") => Ok(false),
            _ => Err(crate::config::Unread::Open(2, "No such file or directory".into())),
        }
    }
}

#[test]
fn working_directory_must_be_a_directory_from_1_31() {
    let error = |minor: &str, dir: &str| {
        let text = format!("working_directory {dir};\nevents {{ }}\n");
        twinx_engine::nginx_version::with(twinx_engine::nginx_version::NginxVersion::find(minor).ok(), || twinx_engine::report::check(text.as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake).error.map(|e| e.message))
    };
    assert_eq!(error("1.31", "/fake/host.key"), Some("\"/fake/host.key\" is not a directory".into()));
    assert_eq!(error("1.31", "/fake/none"), Some("stat() \"/fake/none\" failed (2: No such file or directory)".into()));
    assert_eq!(error("1.31", "/fake/directory"), None);
    assert_eq!(error("1.31", "/fake/none; working_directory /fake/none"), Some("\"working_directory\" directive is duplicate".into()));
    assert_eq!(error("1.31", "/fake/none; error_log /fake/none/e.log; worker_processes many"), Some("\"worker_processes\" directive invalid value".into()));
    assert_eq!(error("1.31", "/fake/none; error_log /fake/none/e.log"), Some("stat() \"/fake/none\" failed (2: No such file or directory)".into()));
    assert_eq!(error("1.30", "/fake/host.key"), None);
    assert_eq!(error("1.30", "/fake/none"), None);
}

#[test]
fn the_start_list_has_the_chdir_alert_of_each_process_before_1_31() {
    let start = |minor: &str, text: &str| {
        let report = twinx_engine::nginx_version::with(twinx_engine::nginx_version::NginxVersion::find(minor).ok(), || twinx_engine::report::check(format!("{text}\nevents {{ }}\n").as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake));
        report.start.into_iter().skip(3).map(|s| s.message).collect::<Vec<_>>()
    };
    let missing = "chdir(\"/fake/none\") failed (2: No such file or directory)";
    let fatal = "worker process <pid> exited with fatal code 2 and cannot be respawned";
    let worker = "start worker process <pid>";
    for minor in ["1.18", "1.30"] {
        assert_eq!(start(minor, "worker_processes 2;\nworking_directory /fake/none;"), [worker, missing, fatal, worker, missing, fatal], "{minor}");
        assert_eq!(start(minor, "working_directory /fake/host.key;"), [worker, "chdir(\"/fake/host.key\") failed (20: Not a directory)", fatal], "{minor}");
        assert_eq!(start(minor, "worker_cpu_affinity 1;\nworking_directory /fake/none;"), [worker, "sched_setaffinity(): using cpu #0", missing, fatal], "{minor}");
        assert_eq!(start(minor, "working_directory /fake/none;\nhttp {\nproxy_cache_path /tmp/c keys_zone=z:1m;\n}"), [
            worker, missing, fatal,
            "start cache manager process <pid>", missing, "cache manager process <pid> exited with fatal code 2 and cannot be respawned",
            "start cache loader process <pid>", missing,
        ], "{minor}");
        for fine in ["working_directory /fake/directory;", "working_directory \"\";"] {
            assert_eq!(start(minor, fine), [worker], "{minor} {fine}");
        }
        assert_eq!(start(minor, "master_process off;\nworking_directory /fake/none;"), Vec::<String>::new(), "{minor}");
    }
    assert_eq!(start("1.31", "working_directory /fake/none;"), Vec::<String>::new());
    assert_eq!(start("1.31", "working_directory /fake/directory;"), [worker]);
}

#[test]
fn the_start_list_has_the_upstream_names_no_query_can_carry_from_1_27() {
    let check = |minor: &str, text: &str| twinx_engine::nginx_version::with(twinx_engine::nginx_version::NginxVersion::find(minor).ok(), || twinx_engine::report::check(text.as_bytes(), Path::new("/c/t.conf"), &FakeFiles, &Fake));
    let conf = |top: &str, servers: &str| format!("{top}\nevents {{ }}\nhttp {{\nresolver 127.0.0.1;\nupstream u {{\nzone z 1m;\n{servers}\n}}\n}}\n");
    let start = |minor: &str, top: &str, servers: &str| {
        let report = check(minor, &conf(top, servers));
        assert_eq!(report.error, None, "{minor} {servers}");
        report.start.into_iter().skip(2).map(|s| s.message).collect::<Vec<_>>()
    };
    let (master, worker) = ("start worker processes", "start worker process <pid>");
    let empty = "a..b could not be resolved (3: Host not found)";
    let refused = check("1.26", &conf("", "server a..b:80 resolve;"));
    assert_eq!(refused.error.map(|e| e.message).as_deref(), Some("invalid parameter \"resolve\""));
    assert!(refused.start.is_empty());
    let long = "x".repeat(256);
    for minor in ["1.27", "1.31"] {
        assert_eq!(start(minor, "worker_processes 2;", "server A..b:80 resolve;"), [master, worker, empty, worker], "{minor}");
        assert_eq!(start(minor, "master_process off;", "server a..b:80 resolve;"), [empty], "{minor}");
        assert_eq!(start(minor, "", "server c..d resolve backup;\nserver A..b service=http resolve;\nserver a..b resolve;"), [
            master, worker, "service http of A..b could not be resolved (3: Host not found)", empty, "c..d could not be resolved (3: Host not found)",
        ], "{minor}");
        assert_eq!(start(minor, "", &format!("server {long}.b resolve;\nserver a.b.. resolve;\nserver a.b service=x..y resolve;")), [
            master, worker, &format!("{long}.b could not be resolved (3: Host not found)"), "a.b. could not be resolved (3: Host not found)", "service x..y of a.b could not be resolved (3: Host not found)",
        ], "{minor}");
        for sent in ["server a.b resolve;", "server a.b. resolve;", "server a.b service=http resolve;", "server 127.0.0.1:80 resolve;"] {
            assert_eq!(start(minor, "", sent), [master, worker], "{minor} {sent}");
        }
        let none = check(minor, &conf("", "server a..b resolve;").replace("resolver 127.0.0.1;", ""));
        assert_eq!(none.error.map(|e| e.message).as_deref(), Some("no resolver defined to resolve names at run time in upstream \"u\""), "{minor}");
        assert!(none.start.is_empty(), "{minor}");
    }
    assert_eq!(start("1.30", "working_directory /fake/none;", "server a..b resolve;").len(), 4);
}

fn build_fake(text: &str) -> Result<Config, String> {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    build_with(&parse(&format!("events {{ }} {text}"), Path::new("t.conf")).unwrap(), &dir, &Fake)
}

#[test]
fn host_lookups() {
    assert_eq!(build_fake("user nosuchuser;").unwrap_err(), "getpwnam(\"nosuchuser\") failed in t.conf:1");
    assert_eq!(build_fake("user www nosuchgroup;").unwrap_err(), "getgrnam(\"nosuchgroup\") failed in t.conf:1");
    let u = build_fake("user www;").unwrap().user.unwrap();
    assert_eq!((u.name.as_c_str(), u.uid, u.gid), (c"www", 33, 34));
    let u = build_fake("").unwrap().user.unwrap();
    assert_eq!((u.name.as_c_str(), u.uid, u.gid), (c"nobody", 65534, 65534));
    assert_eq!(build_fake("worker_processes auto;").unwrap().workers, 6);
    assert_eq!(build_fake("worker_cpu_affinity auto;").unwrap().worker_cpus(7), Some(vec![1]));
}

#[test]
fn reading_http_stream_and_mail_takes_machine_facts_from_the_host_only() {
    let text = "load_module /fake/m.so;\nevents { }\nuser www;\nworker_processes auto;\nerror_log syslog:server=backend;\nhttp { geoip_country /fake/country.dat; quic_host_key /fake/host.key; upstream u { server backend:8081; } server { listen backend:8080; location / { proxy_pass http://u; } location /b { proxy_pass http://backend:8082; } } }\nstream { geoip_country /fake/country.dat; upstream s { server backend:9001; } server { listen backend:9000; pass 10.0.0.1:9002; } server { listen backend:9003; proxy_pass s; } }\nmail { auth_http backend:81/auth; server { listen backend:25; } server { listen backend:26; protocol smtp; server_name mx; } }";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, Path::new("/p"), &Fake, None).unwrap_or_else(|r| panic!("{}", r.error));
    let addr = |port: u16| SocketAddr::from(([10, 0, 0, 1], port));
    let both = |port: u16| vec![addr(port), SocketAddr::from(([10, 0, 0, 2], port))];
    let sockets = |port: u16| both(port).into_iter().map(Into::into).collect::<Vec<twinx_engine::addr::Socket>>();
    let pass = || Some(vec![crate::stream_proxy::Piece::Text("10.0.0.1:9002".into())]);
    assert_eq!(read.error, Ok(()));
    assert_eq!((read.config.workers, read.config.user.as_ref().map(|u| (u.uid, u.gid))), (6, Some((33, 34))));
    assert_eq!(read.quic_keys.values().map(|(path, key)| (path.as_path(), key.as_deref())).collect::<Vec<_>>(), [(Path::new("/fake/host.key"), Some(&b"key"[..]))]);
    assert_eq!(read.logs.list.iter().filter_map(|l| l.syslog.as_ref()?.hostname.as_deref()).collect::<Vec<_>>(), ["fake"]);
    assert_eq!(&read.config.servers[0].listen, &both(8080).into_iter().map(Into::into).collect::<Vec<twinx_engine::addr::Socket>>());
    assert_eq!(read.upstreams["u"].peers.iter().map(|p| (&*p.name, p.addr.clone())).collect::<Vec<_>>(), both(8081).into_iter().map(|a| ("backend:8081", Addr::Inet(a))).collect::<Vec<_>>());
    assert_eq!(read.implicit.values().map(|(_, a)| a.clone()).collect::<Vec<_>>(), [[Addr::Inet(addr(8082)), Addr::Inet("[::2]:8082".parse().unwrap())]]);
    assert_eq!((&read.stream[0].server.listen, &read.stream[0].level.pass_to), (&both(9000).into_iter().map(Into::into).collect::<Vec<twinx_engine::addr::Socket>>(), &pass()));
    assert_eq!(read.stream_groups[0].peers.iter().map(|p| (&*p.name, p.addr.clone())).collect::<Vec<_>>(), both(9001).into_iter().map(|a| ("backend:9001", a.into())).collect::<Vec<_>>());
    assert_eq!(read.mail.iter().map(|m| (m.server.name.as_str(), m.server.listen.clone(), m.server.auth_http.as_ref().map(|a| crate::unix::of(&a.addr)))).collect::<Vec<_>>(), [("fake", sockets(25), Some(addr(81))), ("mx", sockets(26), Some(addr(81)))]);
    let analyzed = super::super::read(&main, Path::new("/p"), &Fake, Some(&mut Vec::new())).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(analyzed.error, Ok(()));
    assert_eq!((analyzed.mail[0].server.name.as_str(), &analyzed.stream[0].level.pass_to), ("fake", &pass()));
    for (text, error) in [
        ("http { geoip_country /fake/none; }", "GeoIP_open(\"/fake/none\") failed in t.conf:1"),
        ("stream { geoip_org /fake/directory; }", "GeoIP_open(\"/fake/directory\") failed in t.conf:1"),
        ("http { quic_host_key /fake/none; }", "open() \"/fake/none\" failed (2: No such file or directory) in t.conf:1"),
        ("http { quic_host_key /fake/directory; }", "pread() \"/fake/directory\" failed (21: Is a directory) in t.conf:1"),
    ] { assert_eq!(build_fake(text).unwrap_err(), error, "{text}") }
}

#[test]
fn name_lookups_go_through_host() {
    assert_eq!(addresses(&Fake, "backend", 81), ["10.0.0.1:81".parse::<SocketAddr>().unwrap(), "[::2]:81".parse().unwrap()]);
    assert_eq!(addresses(&Fake, "missing", 81), []);
    assert_eq!(listen(&Fake, "backend:82"), Ok("10.0.0.1:82".parse().unwrap()));
    assert_eq!(listen(&Fake, "backend"), Ok("10.0.0.1:80".parse().unwrap()));
    assert_eq!(listen(&Fake, "missing:82").unwrap_err(), "host not found in \"missing:82\" of the \"listen\" directive");
    assert_eq!(stream_upstream_addrs(&Fake, "backend:83"), Ok(["10.0.0.1:83", "10.0.0.2:83"].map(|a| Socket::Inet(a.parse().unwrap())).to_vec()));
    assert_eq!(stream_upstream_addrs(&Fake, "missing:83").unwrap_err(), "host not found in upstream \"missing:83\"");
    assert_eq!(real_ip_from(&Fake, "backend"), Ok(vec![crate::geo::net("10.0.0.1").unwrap(), crate::geo::net("10.0.0.2").unwrap()]));
    assert_eq!(real_ip_from(&Fake, "missing").unwrap_err(), "host not found in set_real_ip_from \"missing\"");
    assert_eq!(real_ip_from(&Fake, "255.255.255.255"), Ok(vec![crate::geo::host_net([255, 255, 255, 255].into())]));
    assert_eq!(build_fake("http { server { listen missing:80; } }").unwrap_err(), "host not found in \"missing:80\" of the \"listen\" directive in t.conf:1");
    assert!(build_fake("http { server { listen 80; location / { proxy_pass http://missing; } } }").unwrap_err().starts_with("host not found in upstream \"missing\""));
    assert!(build_fake("http { server { listen 80; location / { proxy_pass http://backend:8080; } } }").is_ok());
}

#[test]
fn worker_processes() {
    assert_eq!(build_text("worker_processes 2; events { }").unwrap().workers, 2);
    assert!(build_text("worker_processes auto; events { }").unwrap().workers >= 1);
    for bad in ["x", "many", "+2", "-1", "\"\""] {
        assert_eq!(build_text(&format!("worker_processes {bad};")).unwrap_err(), "\"worker_processes\" directive invalid value in t.conf:1", "{bad}");
    }
}

#[test]
fn worker_cpu_affinity() {
    let c = build_text("worker_processes 3; worker_cpu_affinity 0101 10 10; events { }").unwrap();
    assert_eq!((c.worker_cpus(0), c.worker_cpus(1), c.worker_cpus(2)), (Some(vec![0, 2]), Some(vec![1]), Some(vec![1])));
    assert!(c.warnings.is_empty());
    let c = build_text("worker_processes 4; worker_cpu_affinity \"1 0\" 0001; events { }").unwrap();
    assert_eq!((c.worker_cpus(0), c.worker_cpus(3)), (Some(vec![1]), Some(vec![0])));
    assert_eq!(c.warnings, ["the number of \"worker_processes\" is not equal to the number of \"worker_cpu_affinity\" masks, using last mask for remaining worker processes"]);
    assert!(build_text("worker_processes 4; worker_cpu_affinity 11; events { }").unwrap().warnings.is_empty());
    let c = build_text("worker_processes 4; worker_cpu_affinity auto 1010; events { }").unwrap();
    assert_eq!([0, 1, 2, 3].map(|n| c.worker_cpus(n)), [Some(vec![1]), Some(vec![3]), Some(vec![1]), Some(vec![3])]);
    assert!(c.warnings.is_empty());
    assert_eq!(build_text("worker_cpu_affinity auto 0000; events { }").unwrap().worker_cpus(0), None);
    assert_eq!(build_text("worker_cpu_affinity auto; events { }").unwrap().worker_cpus(0), Some(vec![0]));
    assert_eq!(build_text("events { }").unwrap().worker_cpus(0), None);
}

#[test]
fn tuning() {
    let ok = "worker_cpu_affinity auto 0011; events { multi_accept on; accept_mutex off; use epoll; } http { gzip_comp_level 9; gzip_buffers 16 8k; reset_timedout_connection on; aio threads=default; aio_write off; ssl_buffer_size 0; ssl_early_data off; ssl_dhparam nosuch.pem; open_file_cache off; open_file_cache_valid 60s; open_file_cache_min_uses 3; open_file_cache_errors on; server { listen 80; location / { open_file_cache max=10 off; } } }";
    assert!(build_text(ok).is_ok());
    let config = build_text("events { } http { open_file_cache max=10 inactive=30s; open_file_cache_valid 2m; open_file_cache_min_uses 3; open_file_cache_errors on; server { listen 127.0.0.1:8080; location / { } location /off/ { open_file_cache off; } } }").unwrap();
    let server = &config.servers[0];
    let u = server.level.open_file_cache_use;
    assert_eq!((u.valid, u.min_uses, u.errors), (120, 3, true));
    assert!(server.level.open_file_cache.is_some());
    let of = |at: usize| server.locations[at].level.open_file_cache.clone();
    let shared = server.locations.iter().position(|l| l.level.open_file_cache.is_some()).expect("a location with the cache");
    assert!(Arc::ptr_eq(&of(shared).unwrap(), server.level.open_file_cache.as_ref().unwrap()), "a location shares the cache it inherits");
    assert!(server.locations.iter().any(|l| l.level.open_file_cache.is_none()));
    let ok = "worker_cpu_affinity auto 0011; events { multi_accept on; accept_mutex off; use epoll; } http { gzip_comp_level 9; gzip_buffers 16 8k; reset_timedout_connection on; aio threads=default; aio_write off; ssl_buffer_size 0; ssl_early_data off; ssl_dhparam nosuch.pem; uninitialized_variable_warn off; server { listen 80; location / { if ($uri) { uninitialized_variable_warn on; } } } }";
    assert!(build_text(ok).is_ok());
    let c = build_text("events { } http { http2_max_field_size x; server { http2_max_header_size 1k;\nhttp2_max_requests 1; http2_max_requests 2; } }").unwrap();
    assert_eq!(c.warnings, [
        "the \"http2_max_field_size\" directive is obsolete, use the \"large_client_header_buffers\" directive instead in t.conf:1",
        "the \"http2_max_header_size\" directive is obsolete, use the \"large_client_header_buffers\" directive instead in t.conf:1",
        "the \"http2_max_requests\" directive is obsolete, use the \"keepalive_requests\" directive instead in t.conf:2",
        "the \"http2_max_requests\" directive is obsolete, use the \"keepalive_requests\" directive instead in t.conf:2",
    ]);
    let c = build_text("events { } http { http2_idle_timeout x; http2_idle_timeout 1s; server { http2_recv_timeout 1s; http2_max_concurrent_pushes x; location / { http2_push /a; http2_push_preload yes; } } }").unwrap();
    assert_eq!(c.warnings, [
        "the \"http2_idle_timeout\" directive is obsolete, use the \"keepalive_timeout\" directive instead in t.conf:1",
        "the \"http2_idle_timeout\" directive is obsolete, use the \"keepalive_timeout\" directive instead in t.conf:1",
        "the \"http2_recv_timeout\" directive is obsolete, use the \"client_header_timeout\" directive instead in t.conf:1",
        "the \"http2_max_concurrent_pushes\" directive is obsolete, ignored in t.conf:1",
        "the \"http2_push\" directive is obsolete, ignored in t.conf:1",
        "the \"http2_push_preload\" directive is obsolete, ignored in t.conf:1",
    ]);
    assert!(build_text("events { } http { http2_recv_buffer_size 17; http2_pool_size 4k; server { http2_streams_index_size 64; } }").is_ok());
    for (conf, err) in [
        ("http2_recv_buffer_size 16;", "\"http2_recv_buffer_size\" directive value is too small in t.conf:1"),
        ("http2_recv_buffer_size x;", "\"http2_recv_buffer_size\" directive invalid value in t.conf:1"),
        ("server { http2_recv_buffer_size 64; }", "\"http2_recv_buffer_size\" directive is not allowed here in t.conf:1"),
        ("http2_pool_size 64;", "the pool size must be no less than 112 in t.conf:1"),
        ("http2_pool_size 1000;", "the pool size must be a multiple of 16 in t.conf:1"),
        ("http2_pool_size 1k; http2_pool_size 1k;", "\"http2_pool_size\" directive is duplicate in t.conf:1"),
        ("http2_streams_index_size 3;", "\"http2_streams_index_size\" directive must be a power of two in t.conf:1"),
        ("http2_streams_index_size 0;", "\"http2_streams_index_size\" directive must be a power of two in t.conf:1"),
        ("http2_streams_index_size x;", "\"http2_streams_index_size\" directive invalid number in t.conf:1"),
        ("http2_streams_index_size +4;", "\"http2_streams_index_size\" directive invalid number in t.conf:1"),
        ("http2_streams_index_size 9223372036854775808;", "\"http2_streams_index_size\" directive invalid number in t.conf:1"),
        ("output_buffers +2 32k;", "\"output_buffers\" directive invalid value in t.conf:1"),
        ("output_buffers 2 0;", "\"output_buffers\" directive invalid value in t.conf:1"),
        ("large_client_header_buffers +4 8k;", "\"large_client_header_buffers\" directive invalid value in t.conf:1"),
        ("client_body_in_single_buffer yes;", "invalid value \"yes\" in \"client_body_in_single_buffer\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("client_body_in_single_buffer on; client_body_in_single_buffer on;", "\"client_body_in_single_buffer\" directive is duplicate in t.conf:1"),
        ("server { location / { http2_idle_timeout 1s; } }", "\"http2_idle_timeout\" directive is not allowed here in t.conf:1"),
    ] {
        assert_eq!(build_text(&format!("events {{ }} http {{ {conf} }}")).unwrap_err(), err, "{conf}");
    }
    for (conf, err) in [
        ("events { use kqueue; }", "invalid event type \"kqueue\" in t.conf:1"),
        ("events { use epoll; use epoll; }", "\"use\" directive is duplicate in t.conf:1"),
        ("events { use poll; }", "invalid event type \"poll\" in t.conf:1"),
        ("events { multi_accept yes; }", "invalid value \"yes\" in \"multi_accept\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("worker_cpu_affinity 0102; events { }", "invalid character \"2\" in \"worker_cpu_affinity\" in t.conf:1"),
        ("worker_cpu_affinity auto 01 10; events { }", "invalid number of arguments in \"worker_cpu_affinity\" directive in t.conf:1"),
        ("events { } http { gzip_comp_level 10; }", "value must be between 1 and 9 in t.conf:1"),
        ("events { } http { gzip_comp_level x; }", "\"gzip_comp_level\" directive invalid number in t.conf:1"),
        ("events { } http { gzip_buffers 0 8k; }", "\"gzip_buffers\" directive invalid value in t.conf:1"),
        ("events { } http { gzip_buffers 16 x; }", "\"gzip_buffers\" directive invalid value in t.conf:1"),
        ("events { } http { aio sendfile; }", "\"aio\" directive invalid value in t.conf:1"),
        ("events { } http { aio threads=nosuch; }", "unknown thread pool \"nosuch\" in t.conf:1"),
        ("events { } http { aio_write yes; }", "invalid value \"yes\" in \"aio_write\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("events { } http { ssl_buffer_size 1g; }", "\"ssl_buffer_size\" directive invalid value in t.conf:1"),
        ("events { } http { ssl_buffer_size -1; }", "\"ssl_buffer_size\" directive invalid value in t.conf:1"),
        ("events { } http { ssl_early_data yes; }", "invalid value \"yes\" in \"ssl_early_data\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("events { } http { open_file_cache max=0; }", "invalid \"open_file_cache\" parameter \"max=0\" in t.conf:1"),
        ("events { } http { open_file_cache max=+5; }", "invalid \"open_file_cache\" parameter \"max=+5\" in t.conf:1"),
        ("events { } http { open_file_cache inactive=10s; }", "\"open_file_cache\" must have the \"max\" parameter in t.conf:1"),
        ("events { } http { open_file_cache max=10 foo=1; }", "invalid \"open_file_cache\" parameter \"foo=1\" in t.conf:1"),
        ("events { } http { open_file_cache off inactive=x; }", "invalid \"open_file_cache\" parameter \"inactive=x\" in t.conf:1"),
        ("events { } http { open_file_cache off; open_file_cache off; }", "\"open_file_cache\" directive is duplicate in t.conf:1"),
        ("events { } http { open_file_cache_valid x; }", "\"open_file_cache_valid\" directive invalid value in t.conf:1"),
        ("events { } http { open_file_cache_min_uses x; }", "\"open_file_cache_min_uses\" directive invalid number in t.conf:1"),
        ("events { } http { open_file_cache_errors maybe; }", "invalid value \"maybe\" in \"open_file_cache_errors\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("events { } http { uninitialized_variable_warn yes; }", "invalid value \"yes\" in \"uninitialized_variable_warn\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("events { } http { http2_max_requests 1 2; }", "invalid number of arguments in \"http2_max_requests\" directive in t.conf:1"),
        ("events { } http { server { location / { http2_max_field_size 8k; } } }", "\"http2_max_field_size\" directive is not allowed here in t.conf:1"),
    ] {
        assert_eq!(build_text(conf).err().as_deref(), Some(err), "{conf}");
    }
}

#[test]
fn worker_connections() {
    assert_eq!(build_text("events { worker_connections 3; } http { server { listen 127.0.0.1:1; } server { listen 127.0.0.1:2; } }").unwrap().connections, 3);
    assert_eq!(build_text("events { worker_connections 2; } http { server { listen 127.0.0.1:1; } server { listen 127.0.0.1:2; } }").unwrap_err(), "2 worker_connections are not enough for 2 listening sockets");
    assert_eq!(build_text("events { worker_connections 2; } mail { auth_http 127.0.0.1:1; server { listen 127.0.0.1:2525; protocol smtp; } } stream { server { listen 127.0.0.1:2525; return x; } }").unwrap_err(), "2 worker_connections are not enough for 2 listening sockets");
    assert_eq!(build_text("events { worker_connections 2; } mail { auth_http 127.0.0.1:1; server { listen 127.0.0.1; protocol smtp; } } stream { server { listen 127.0.0.1; return x; } }").unwrap_err(), "2 worker_connections are not enough for 2 listening sockets");
    assert_eq!(build_text("events { worker_connections 0; }").unwrap_err(), "0 worker_connections are not enough for 0 listening sockets");
    assert_eq!(build_text("events { worker_connections -1; }").unwrap_err(), "invalid number \"-1\" in t.conf:1");
    assert_eq!(build_text("events { worker_connections 1; worker_connections 1; }").unwrap_err(), "\"worker_connections\" directive is duplicate in t.conf:1");
    assert_eq!(build_text("http { }").unwrap().connections, 512);
}

#[test]
fn worker_shutdown_timeout() {
    assert_eq!(build_text("worker_shutdown_timeout 10ms; http { }").unwrap().shutdown_timeout, Some(Duration::from_millis(10)));
    assert_eq!(build_text("worker_shutdown_timeout x;").unwrap_err(), "\"worker_shutdown_timeout\" directive invalid value in t.conf:1");
}

#[test]
fn events_and_thread_pools() {
    let c = build_text("thread_pool p threads=2 max_queue=16; timer_resolution 100ms; events { epoll_events 1; worker_aio_requests 16; accept_mutex on; accept_mutex_delay 100ms; } http { aio threads=p; server { location / { aio threads=default; } } } thread_pool q threads=1;").unwrap();
    assert_eq!(c.timer_resolution, Duration::from_millis(100));
    assert_eq!(build_text("events { }").unwrap().timer_resolution, Duration::ZERO);
    assert!(build_text("events { } http { aio threads=$host; server { location / { aio threads=pool_${uri}; } } }").is_ok());
    assert!(build_text("events { } http { aio threads=$nope; }").unwrap_err().starts_with("unknown \"nope\" variable"));
    for (conf, err) in [
        ("thread_pool p threads=2; thread_pool p threads=3; events { }", "duplicate thread pool \"p\""),
        ("thread_pool p threads=0; events { }", "invalid threads value \"threads=0\""),
        ("thread_pool p max_queue=x threads=1; events { }", "invalid max_queue value \"max_queue=x\""),
        ("thread_pool p max_queue=1; events { }", "\"thread_pool\" must have \"threads\" parameter"),
        ("thread_pool p threads=1; events { } http { aio threads=q; }", "unknown thread pool \"q\""),
        ("events { epoll_events x; }", "\"epoll_events\" directive invalid number"),
        ("events { worker_aio_requests -1; }", "\"worker_aio_requests\" directive invalid number"),
        ("events { epoll_events +1; }", "\"epoll_events\" directive invalid number"),
        ("events { accept_mutex_delay x; }", "\"accept_mutex_delay\" directive invalid value"),
        ("events { epoll_events 1; epoll_events 1; }", "\"epoll_events\" directive is duplicate"),
        ("timer_resolution x; events { }", "\"timer_resolution\" directive invalid value"),
        ("events { timer_resolution 1s; }", "\"timer_resolution\" directive is not allowed here"),
    ] {
        assert_eq!(build_text(conf).unwrap_err(), format!("{err} in t.conf:1"), "{conf}");
    }
    assert!(build_text("thread_pool p threads=1 foo=1; events { }").is_ok());
}

#[test]
fn quic_bpf_is_accepted_as_a_no_op() {
    let server = "http { server { listen 127.0.0.1:8080; } }";
    for value in ["on", "off"] {
        assert!(build_text(&format!("quic_bpf {value};\n{server}")).is_ok(), "{value}");
        let (built, notes) = analyzed(&format!("quic_bpf {value};\n{server}"));
        assert!(built.is_ok() && notes.is_empty(), "{value}: {built:?} {notes:?}");
    }
    for (text, error) in [
        ("http { quic_bpf on; }", "\"quic_bpf\" directive is not allowed here in t.conf:1"),
        ("quic_bpf yes;", "invalid value \"yes\" in \"quic_bpf\" directive, it must be \"on\" or \"off\" in t.conf:1"),
        ("quic_bpf;", "invalid number of arguments in \"quic_bpf\" directive in t.conf:1"),
        ("quic_bpf on off;", "invalid number of arguments in \"quic_bpf\" directive in t.conf:1"),
        ("quic_bpf on;\nquic_bpf off;", "\"quic_bpf\" directive is duplicate in t.conf:2"),
    ] {
        assert_eq!(build_text(text).unwrap_err(), error, "{text}");
    }
}

#[test]
fn load_module_is_checked_as_nginx_does_and_loads_nothing() {
    let dir = analysis_dir("load_module");
    std::fs::create_dir_all(dir.join("modules")).unwrap();
    let elf = [b"\x7fELF".as_slice(), &[0; 60]].concat();
    for name in ["ngx_http_geoip_module.so", "ngx_stream_geoip_module.so", "ngx_http_image_filter_module.so"] {
        std::fs::write(dir.join("modules").join(name), &elf).unwrap();
    }
    std::fs::write(dir.join("short.so"), &elf[..63]).unwrap();
    std::fs::write(dir.join("text.so"), [b'#'; 64]).unwrap();
    let prefix = dir.parent().unwrap();
    let server = "events { }\nhttp { server { listen 127.0.0.1:8080; } }";
    let absolute = dir.join("modules/ngx_stream_geoip_module.so").display().to_string();
    for path in ["load_module/modules/ngx_http_geoip_module.so", &absolute, "load_module/modules/ngx_http_image_filter_module.so"] {
        assert!(build_text(&format!("load_module {path};\n{server}")).is_ok(), "{path}");
        let (built, notes) = analyzed(&format!("load_module {path};\n{server}"));
        assert!(built.is_ok(), "{path}: {built:?}");
        assert!(notes.is_empty(), "{notes:?}");
    }
    assert!(build_text(&format!("load_module load_module/modules/ngx_http_geoip_module.so;\nload_module {absolute};\n{server}")).is_ok());
    assert_eq!(build_text("load_module load_module/modules/ngx_http_image_filter_module.so;\nevents { }\nhttp { image_filter_buffer 1m; }").unwrap_err(),
        "\"image_filter_buffer\" directive is not supported by twinx: it needs libgd in t.conf:3");
    let failed = |name: &str, why: &str| {
        let full = prefix.join(name).display().to_string();
        format!("dlopen() \"{full}\" failed ({full}: {why}) in t.conf:1")
    };
    let refused = [
        ("load_module load_module/missing.so;\nevents { }".to_string(), failed("load_module/missing.so", "cannot open shared object file: No such file or directory")),
        ("load_module load_module/missing.so;\nevents { }\nhttp { quic_retry maybe; }".to_string(), failed("load_module/missing.so", "cannot open shared object file: No such file or directory")),
        ("load_module load_module/modules;\nevents { }".to_string(), failed("load_module/modules", "cannot read file data: Is a directory")),
        ("load_module load_module/short.so;\nevents { }".to_string(), failed("load_module/short.so", "file too short")),
        ("load_module load_module/text.so;\nevents { }".to_string(), failed("load_module/text.so", "invalid ELF header")),
        ("load_module load_module/modules/ngx_http_geoip_module.so;\nload_module load_module/../load_module/modules/ngx_http_geoip_module.so;\nevents { }".to_string(), "module \"ngx_http_geoip_module\" is already loaded in t.conf:2".to_string()),
    ];
    for (text, error) in refused {
        assert_eq!(build_text(&text).unwrap_err(), error, "{text}");
        assert_eq!(analyzed(&text).0.unwrap_err(), error, "{text}");
    }
    let refused = [
        ("events { }\nload_module modules/ngx_http_geoip_module.so;", "\"load_module\" directive is specified too late in t.conf:2"),
        ("load_module;\nevents { }", "invalid number of arguments in \"load_module\" directive in t.conf:1"),
        ("load_module a b;\nevents { }", "invalid number of arguments in \"load_module\" directive in t.conf:1"),
        ("http { load_module modules/ngx_http_geoip_module.so; }\nevents { }", "\"load_module\" directive is not allowed here in t.conf:1"),
    ];
    for (text, error) in refused {
        assert_eq!(build_text(text).unwrap_err(), error, "{text}");
        assert_eq!(analyzed(text).0.unwrap_err(), error, "{text}");
    }
}

#[test]
fn env_keeps_and_sets_variables_as_nginx_does() {
    let c = build_text("env A;\nenv B=1;\nenv C=x=y;\nenv A=2;\nenv MISSING;\nevents { }").unwrap();
    assert_eq!(c.env, ["A", "B=1", "C=x=y", "A=2", "MISSING"]);
    let pairs = |v: Vec<(std::ffi::OsString, std::ffi::OsString)>| v.into_iter().map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy())).collect::<Vec<_>>();
    let parent = [("PATH", "/bin"), ("A", "a"), ("TZ", "UTC"), ("HOME", "/h")];
    let env = |c: &Config, parent: &[(&str, &str)]| pairs(c.environment(parent.iter().map(|(k, v)| ((*k).into(), (*v).into()))));
    assert_eq!(env(&c, &parent), ["A=a", "B=1", "C=x=y", "TZ=UTC"]);
    assert_eq!(env(&c, &[("PATH", "/bin")]), ["B=1", "C=x=y", "A=2"]);
    let tz = build_text("env TZ=JST-9;\nevents { }").unwrap();
    assert_eq!(env(&tz, &parent), ["TZ=JST-9"]);
    assert_eq!(env(&build_text("events { }").unwrap(), &parent), ["TZ=UTC"]);
    assert!(build_text("env =x;\nevents { }").is_ok());
    assert_eq!(build_text("events { }\nhttp { env A; }").unwrap_err(), "\"env\" directive is not allowed here in t.conf:2");
}

#[test]
fn debug_connection_is_ignored_with_nginx_warning_as_in_a_build_without_debug() {
    let c = build_text("events {\ndebug_connection 127.0.0.1;\ndebug_connection unix:;\ndebug_connection not-an-address.invalid;\n}").unwrap();
    let warning = |line: usize| format!("\"debug_connection\" is ignored, you need to rebuild nginx using --with-debug option to enable it in t.conf:{line}");
    assert_eq!(c.warnings, [warning(2), warning(3), warning(4)]);
    let (built, notes) = analyzed("events {\ndebug_connection 10.0.0.1/8;\n}");
    assert_eq!(built.unwrap().warnings, [warning(2)]);
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(build_text("debug_connection 127.0.0.1;\nevents { }").unwrap_err(), "\"debug_connection\" directive is not allowed here in t.conf:1");
}

#[test]
fn a_transparent_bind_anywhere_marks_the_configuration() {
    for (conf, transparent) in [
        ("http { }", false),
        ("http { server { location / { proxy_bind 127.0.0.2; } } }", false),
        ("http { server { location / { proxy_bind 127.0.0.2 transparent; } } }", true),
        ("http { server { location / { fastcgi_bind $remote_addr transparent; } } }", true),
        ("http { proxy_bind 127.0.0.2 transparent; server { proxy_bind off; } }", true),
        ("stream { server { listen 127.0.0.1:8080; proxy_pass 127.0.0.1:8081; proxy_bind 127.0.0.2 transparent; } }", true),
    ] {
        assert_eq!(build_text(conf).unwrap().transparent, transparent, "{conf}");
    }
}

#[test]
fn listen_http2_is_deprecated_with_a_warning_and_kept_before_a_refusal() {
    let warning = "the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in t.conf:2";
    let c = build_text("events { } http { server {\nlisten 127.0.0.1:80 http2; } }").unwrap();
    assert_eq!(c.warnings, [warning]);
    let text = "events { } http { server {\nlisten 127.0.0.1:80 http2; }\nserver { listen 127.0.0.1:81 quic ssl; }\nserver { listen 127.0.0.1:82 http2; } }";
    let refused = Refused { error: "\"listen\" directive \"ssl\" parameter is incompatible with \"quic\" in t.conf:3".to_string(), warnings: vec![warning.to_string()] };
    assert_eq!(refuse_text(text), refused);
    assert_eq!(refuse_text(text), refused);
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(move || refuse_text(text))).collect();
    threads.into_iter().for_each(|t| assert_eq!(t.join().unwrap(), refused));
    assert!(refuse_text("events { } http { server {\nlisten 127.0.0.1:80 nosuch http2; } }").warnings.is_empty());
}
