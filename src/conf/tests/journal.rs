use super::*;
use super::super::journal::{replay, Block, Event, Load, Phase};
use super::super::{log, main, quic, shm, ssl};

#[test]
fn replay_stops_at_the_first_failing_load() {
    let file = |name: &str, at: &str| Load::File(quic::Load { path: PathBuf::from(format!("/nonexistent/twinx-journal/{name}")), at: at.to_string(), id: 0 });
    let journal = vec![
        Event::Load(Phase::Directive, Load::Log(log::Load { log: Arc::new(crate::log::Log { file: Default::default(), syslog: None }), open: log::Open::Stderr, at: "a.conf:2".to_string(), analysis: false })),
        Event::Load(Phase::BlockEnd(Block::Http), Load::Tls(ssl::Load::Ciphers { list: "HIGH:!aNULL:!MD5".to_string(), protocols: [true, true], at: "a.conf:2".to_string() })),
        Event::End(Block::Http),
        Event::Load(Phase::Directive, file("first", "a.conf:3")),
        Event::Load(Phase::CycleEnd, file("second", "a.conf:4")),
        Event::Refused { at: "a.conf:5".to_string(), message: "refused".to_string() },
    ];
    let e = replay(journal, Ok(())).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/first") && e.ends_with(" in a.conf:3"), "{e}");
}

#[test]
fn replay_runs_every_load_and_returns_a_refusal_at_its_place() {
    let module = std::env::temp_dir().join(format!("twinx-journal-{}.so", std::process::id()));
    std::fs::write(&module, [b"\x7fELF".as_slice(), &[0; 60]].concat()).unwrap();
    let journal = vec![
        Event::Load(Phase::Directive, Load::Shm(shm::Load(Box::new(|| Ok(()))))),
        Event::Load(Phase::BlockEnd(Block::Stream), Load::Shm(shm::Load(Box::new(|| Ok(()))))),
        Event::Load(Phase::BlockEnd(Block::Mail), Load::Module(main::Load { path: module.clone(), at: "a.conf:4".to_string() })),
        Event::Refused { at: "a.conf:5".to_string(), message: "refused".to_string() },
        Event::Load(Phase::Directive, Load::File(quic::Load { path: PathBuf::from("/nonexistent/twinx-journal/x"), at: "a.conf:6".to_string(), id: 0 })),
    ];
    assert_eq!(replay(journal, Ok(())).unwrap_err(), "refused in a.conf:5");
    assert_eq!(replay(Vec::new(), Ok(())), Ok(()));
    let _ = std::fs::remove_file(&module);
}

#[test]
fn a_later_reading_error_wins_over_a_failing_zone() {
    let e = build_text("http { limit_req_zone $uri zone=huge:1000000000m rate=1r/s; log_not_found bogus; }").unwrap_err();
    assert_eq!(e, "invalid value \"bogus\" in \"log_not_found\" directive, it must be \"on\" or \"off\" in t.conf:1");
}

#[test]
fn a_later_reading_error_wins_over_a_failing_upstream_zone() {
    let e = build_text("http { upstream u { server 127.0.0.1:1; sticky learn create=$cookie_a lookup=$cookie_b zone=huge:1000000000m; } log_not_found bogus; }").unwrap_err();
    assert_eq!(e, "invalid value \"bogus\" in \"log_not_found\" directive, it must be \"on\" or \"off\" in t.conf:1");
}

#[test]
fn a_failing_log_open_wins_over_a_failing_zone() {
    let e = build_text("http {\nlimit_req_zone $uri zone=huge:1000000000m rate=1r/s;\naccess_log /nonexistent/twinx-journal/a.log;\n}").unwrap_err();
    assert!(e.starts_with("open() \"/nonexistent/twinx-journal/a.log\" failed (") && e.ends_with(" in t.conf:3"), "{e}");
    let e = build_text("http {\nlimit_req_zone $uri zone=huge:1000000000m rate=1r/s;\n}").unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" in t.conf:2"), "{e}");
}

#[test]
fn block_end_loads_run_at_their_end_marker() {
    let file = |name: &str, at: &str| Load::File(quic::Load { path: PathBuf::from(format!("/nonexistent/twinx-journal/{name}")), at: at.to_string(), id: 0 });
    let journal = || vec![
        Event::Load(Phase::BlockEnd(Block::Http), file("block", "a.conf:2")),
        Event::Load(Phase::Directive, file("directive", "a.conf:3")),
        Event::End(Block::Http),
    ];
    let e = replay(journal(), Ok(())).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/directive"), "{e}");
    let unended = vec![Event::Load(Phase::BlockEnd(Block::Http), file("block", "a.conf:2"))];
    assert_eq!(replay(unended, Err("reading".to_string())), Err("reading".to_string()));
    let ended = vec![Event::Load(Phase::BlockEnd(Block::Http), file("block", "a.conf:2")), Event::End(Block::Http)];
    let e = replay(ended, Err("reading".to_string())).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/block"), "{e}");
}

const BOGUS: &str = "invalid value \"bogus\" in \"log_not_found\" directive, it must be \"on\" or \"off\" in t.conf:1";

#[test]
fn a_reading_error_later_in_http_wins_over_a_failing_certificate() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; } server { listen 127.0.0.1:8080; log_not_found bogus; } }").unwrap_err();
    assert_eq!(e, BOGUS);
}

#[test]
fn a_failing_certificate_wins_over_a_reading_error_in_a_later_block() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; } } stream { server { listen 127.0.0.1:8082 ipv6only=bad; proxy_pass 127.0.0.1:8081; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/a.crt"), "{e}");
}

#[test]
fn a_failing_certificate_wins_over_a_failing_dhparam_in_the_same_server() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_dhparam /nonexistent/twinx-journal/dh.pem; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/a.crt"), "{e}");
}

#[test]
fn every_server_certificate_loads_before_proxy_certificates() {
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; proxy_ssl_trusted_certificate /nonexistent/twinx-journal/ca.crt; } } server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/a.crt"), "{e}");
}

#[test]
fn a_reading_error_later_in_http_wins_over_a_failing_proxy_trusted_certificate() {
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; proxy_ssl_trusted_certificate /nonexistent/twinx-journal/ca.crt; } } server { listen 127.0.0.1:8082; log_not_found bogus; } }").unwrap_err();
    assert_eq!(e, BOGUS);
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; proxy_ssl_trusted_certificate /nonexistent/twinx-journal/ca.crt; } } }").unwrap_err();
    assert_eq!(e, "cannot load certificate \"/nonexistent/twinx-journal/ca.crt\": BIO_new_file() failed");
}

#[test]
fn a_reading_error_later_in_mail_wins_over_a_failing_mail_certificate() {
    let e = build_text("mail { auth_http 127.0.0.1:9000; server { listen 127.0.0.1:8993 ssl; protocol imap; ssl_certificate /nonexistent/twinx-journal/m.crt; ssl_certificate_key /nonexistent/twinx-journal/m.key; } server { listen 127.0.0.1:8143 ipv6only=bad; protocol imap; } }").unwrap_err();
    assert!(!e.contains("/nonexistent/twinx-journal/m.crt") && e.contains("ipv6only"), "{e}");
    let e = build_text("mail { auth_http 127.0.0.1:9000; server { listen 127.0.0.1:8993 ssl; protocol imap; ssl_certificate /nonexistent/twinx-journal/m.crt; ssl_certificate_key /nonexistent/twinx-journal/m.key; } } http { server { listen 127.0.0.1:8080; log_not_found bogus; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/m.crt"), "{e}");
}

#[test]
fn a_reading_error_later_in_stream_wins_over_a_failing_stream_certificate() {
    let e = build_text("stream { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/s.crt; ssl_certificate_key /nonexistent/twinx-journal/s.key; proxy_pass 127.0.0.1:8081; } server { listen 127.0.0.1:8082 ipv6only=bad; proxy_pass 127.0.0.1:8081; } }").unwrap_err();
    assert!(!e.contains("/nonexistent/twinx-journal/s.crt") && e.contains("ipv6only"), "{e}");
}

#[test]
fn stream_proxy_certificates_load_before_stream_server_certificates() {
    let e = build_text("stream { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/s.crt; ssl_certificate_key /nonexistent/twinx-journal/s.key; proxy_pass 127.0.0.1:8081; } server { listen 127.0.0.1:8082; proxy_pass 127.0.0.1:8081; proxy_ssl on; proxy_ssl_verify on; proxy_ssl_trusted_certificate /nonexistent/twinx-journal/sca.crt; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/sca.crt"), "{e}");
}

#[test]
fn a_failing_stream_zone_is_mapped_with_its_own_error() {
    let e = build_text("stream {\nresolver 127.0.0.1:5353;\nupstream u { zone huge 1000000000m; server example.net:80 resolve; }\nserver { listen 127.0.0.1:9000; proxy_pass u; }\n}").unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" for zone \"huge\""), "{e}");
    let e = build_text("stream {\nssl_session_cache shared:huge:1000000000m;\nserver { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; }\n}").unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" in t.conf:2"), "{e}");
}

#[test]
fn a_failing_server_conf_command_wins_over_a_reading_error_in_a_later_block() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; ssl_conf_command NumTickets 1; } } stream { server { listen 127.0.0.1:8082 ipv6only=bad; proxy_pass 127.0.0.1:8081; } }").unwrap_err();
    assert_eq!(e, "\"NumTickets\" in \"ssl_conf_command\" is not implemented by twinx");
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/s.crt; ssl_certificate_key /nonexistent/twinx-journal/s.key; ssl_conf_command NumTickets 1; } server { listen 127.0.0.1:8082; log_not_found bogus; } }").unwrap_err();
    assert_eq!(e, BOGUS);
}

#[test]
fn a_failing_certificate_wins_over_a_failing_server_conf_command() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/s.crt; ssl_certificate_key /nonexistent/twinx-journal/s.key; ssl_conf_command NumTickets 1; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/s.crt"), "{e}");
}

#[test]
fn a_failing_dhparam_wins_over_a_failing_server_conf_command() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_reject_handshake on; ssl_conf_command NumTickets 1; ssl_dhparam /nonexistent/twinx-journal/dh.pem; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/dh.pem"), "{e}");
}

#[test]
fn a_failing_directive_load_stops_reading() {
    let later = "server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; location / { send_lowat 1k; } }";
    for (text, error) in [
        (format!("http {{ server {{ access_log syslog:server=host.invalid; }} {later} }}"), "host not found in syslog server \"host.invalid\" in t.conf:1"),
        (format!("http {{ server {{ quic_host_key /nonexistent/twinx-journal/host.key; }} {later} }}"), "/nonexistent/twinx-journal/host.key"),
        (format!("load_module /nonexistent/twinx-journal/m.so; events {{ }} http {{ {later} }}"), "dlopen() \"/nonexistent/twinx-journal/m.so\" failed"),
    ] {
        let refused = refuse_text(&text);
        assert!(refused.error.contains(error) && !refused.error.contains("a.crt"), "{refused:?}");
        assert!(refused.warnings.is_empty(), "{refused:?}");
    }
}

fn names_config(tag: &str, n: usize, tail: &str) -> String {
    format!("http {{ map $uri $tw1577{tag}_map{n} {{ default 1; }} geo $tw1577{tag}_geo{n} {{ default 1; }} split_clients $uri $tw1577{tag}_split{n} {{ * a; }} server {{ listen 127.0.0.1:8080; set $tw1577{tag}_set{n} 1; location ~ (?<tw1577{tag}_cap{n}>.+) {{ }} }} {tail} }}")
}

fn tables_show(config: &Config, tag: &str, n: usize) -> [bool; 4] {
    let tables = &config.servers[0].tables;
    let name = |kind: &str| format!("tw1577{tag}_{kind}{n}");
    [crate::map::find_in(&tables.names.maps, &name("map")).is_some(), crate::geo::find_in(&tables.names.geos, &name("geo")).is_some(), crate::split::find_in(&tables.names.splits, &name("split")).is_some(), tables.set.contains(&name("set"))]
}

#[test]
fn each_built_config_owns_its_variable_tables() {
    let runs: Vec<_> = (0..4).map(|n| std::thread::spawn(move || {
        let a = build_text(&names_config("a", n, "")).unwrap();
        build_text(&names_config("b", n, "server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; }")).unwrap_err();
        build_text(&names_config("c", n, "server { listen 127.0.0.1:8081; log_not_found bogus; }")).unwrap_err();
        let b = build_text("http { server { listen 127.0.0.1:8080; } }").unwrap();
        assert_eq!(tables_show(&a, "a", n), [true; 4]);
        assert_eq!(tables_show(&b, "a", n), [false; 4]);
        for kind in ["map", "geo", "split", "set", "cap"] {
            let name = format!("tw1577a_{kind}{n}");
            assert!(crate::vars::Var::named_in(&a.servers[0].tables.names, &name).is_some() || ["set", "cap"].contains(&kind), "{name}");
            assert!(crate::vars::Var::named_in(&b.servers[0].tables.names, &name).is_none(), "{name}");
            assert!(crate::vars::Var::named(&name).is_none(), "{name}");
        }
    })).collect();
    runs.into_iter().for_each(|r| r.join().unwrap());
}

struct Unasked;

impl Host for Unasked {
    fn root(&self) -> bool { panic!("root") }
    fn cpus(&self) -> usize { panic!("cpus") }
    fn page_size(&self) -> u64 { panic!("page_size") }
    fn cacheline(&self) -> u64 { panic!("cacheline") }
    fn hostname(&self) -> Option<String> { panic!("hostname") }
    fn user(&self, _: &str) -> std::io::Result<libc::uid_t> { panic!("user") }
    fn group(&self, _: &str) -> std::io::Result<libc::gid_t> { panic!("group") }
    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { panic!("resolve") }
    fn addrinfo(&self, _: &str) -> Vec<std::net::IpAddr> { panic!("addrinfo") }
}

#[test]
fn reading_asks_the_host_nothing() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse("events { worker_connections 64; } worker_processes 2; pid logs/a.pid; error_log stderr;", Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &Unasked, Some(&mut Vec::new()));
    let read = read.unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    assert_eq!((read.config.workers, read.config.connections), (2, 64));
}

#[test]
fn reading_keeps_unprovided_names_plain_and_building_hands_them_to_the_caller() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse("events { } http { server { return 200 \"$upstream_cache_etag $upstream_cache_etag $grpc_internal_trailers\"; } }", Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, Some(&mut Vec::new())).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.unprovided, ["upstream_cache_etag", "grpc_internal_trailers"]);
    assert!(read.names.unprovided.lock().unwrap().is_empty());
    let unprovided: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let config = super::super::build_read(read, &unprovided).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(*unprovided.lock().unwrap(), ["upstream_cache_etag", "grpc_internal_trailers"]);
    assert!(std::sync::Arc::ptr_eq(&config.servers[0].tables.names.unprovided, &unprovided));
}
