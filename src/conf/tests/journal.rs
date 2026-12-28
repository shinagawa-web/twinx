use super::*;
use super::super::journal::{Block, Event, Load, Phase};
use super::super::journal_build::replay;
use super::super::{log, main, quic, ssl, stream, stream_build, upstream, zone};

#[test]
fn replay_stops_at_the_first_failing_load() {
    let file = |name: &str, at: &str| Load::File(quic::Load { path: PathBuf::from(format!("/nonexistent/twinx-journal/{name}")), at: at.to_string(), id: 0 });
    let journal = vec![
        Event::Load(Phase::Directive, Load::Log(log::Load { log: 0, open: log::Open::Stderr, at: "a.conf:2".to_string(), analysis: false })),
        Event::Load(Phase::BlockEnd(Block::Http), Load::Tls(ssl::Load::Ciphers { list: "HIGH:!aNULL:!MD5".to_string(), protocols: [true, true], at: "a.conf:2".to_string() })),
        Event::End(Block::Http, "a.conf:9".to_string()),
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
        Event::Load(Phase::Directive, Load::Session(zone::SessionLoad { name: "d7b_replay".to_string(), size: 1 << 16, at: "a.conf:2".to_string() })),
        Event::Load(Phase::BlockEnd(Block::Stream), Load::Session(zone::SessionLoad { name: "d7b_replay".to_string(), size: 1 << 16, at: "a.conf:2".to_string() })),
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
        Event::End(Block::Http, "a.conf:9".to_string()),
    ];
    let e = replay(journal(), Ok(())).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/directive"), "{e}");
    let unended = vec![Event::Load(Phase::BlockEnd(Block::Http), file("block", "a.conf:2"))];
    assert_eq!(replay(unended, Err("reading".to_string())), Err("reading".to_string()));
    let ended = vec![Event::Load(Phase::BlockEnd(Block::Http), file("block", "a.conf:2")), Event::End(Block::Http, "a.conf:9".to_string())];
    let e = replay(ended, Err("reading".to_string())).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/block"), "{e}");
}

#[test]
fn a_password_file_that_cannot_be_read_names_its_line() {
    let dir = std::env::temp_dir();
    let missing = "open() \"/nonexistent/twinx-journal/p\" failed (2: No such file or directory)".to_string();
    let directory = format!("read() \"{}\" failed (21: Is a directory)", dir.display());
    for (path, error) in [("/nonexistent/twinx-journal/p", missing), (dir.to_str().unwrap(), directory)] {
        for (text, line) in [
            (format!("http {{\nssl_password_file {path};\nserver {{ listen 127.0.0.1:8080; }}\n}}"), 2),
            (format!("http {{\nserver {{\nlisten 127.0.0.1:8080;\nssl_password_file {path};\n}}\n}}"), 4),
            (format!("mail {{\nauth_http 127.0.0.1:80;\nssl_password_file {path};\nserver {{ listen 127.0.0.1:8143; protocol imap; }}\n}}"), 3),
            (format!("stream {{\nssl_password_file {path};\nserver {{ listen 127.0.0.1:9000; return ok; }}\n}}"), 2),
            (format!("stream {{\nserver {{\nlisten 127.0.0.1:9000;\nssl_password_file {path};\nreturn ok;\n}}\n}}"), 4),
        ] {
            assert_eq!(build_text(&text).unwrap_err(), format!("{error} in t.conf:{line}"), "{text}");
        }
    }
}

#[test]
fn a_password_file_that_is_a_pipe_is_left_for_the_key() {
    let pipe = std::env::temp_dir().join(format!("twinx-conf-password-pipe-{}", std::process::id()));
    let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let (path, (done, replayed)) = (pipe.clone(), std::sync::mpsc::channel());
    std::thread::spawn(move || {
        let files = vec![(twinx_engine::tls_files::Kind::Password, path, "a.conf:2".to_string())];
        let load = twinx_engine::tls_files::Load { prefix: PathBuf::from("/p"), module: "", files, passwords: None, stapling: None };
        done.send(replay(vec![Event::Load(Phase::Directive, Load::TlsFiles(load))], Ok(())))
    });
    let got = replayed.recv_timeout(std::time::Duration::from_secs(10));
    std::fs::remove_file(&pipe).unwrap();
    assert_eq!(got, Ok(Ok(())));
}

#[test]
fn a_ticket_key_that_cannot_be_loaded_names_the_end_of_its_block() {
    let dir = std::env::temp_dir().join(format!("twinx-conf-ticket-place-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.crt"), crate::http::tests::CERT).unwrap();
    std::fs::write(dir.join("a.key"), crate::http::tests::KEY).unwrap();
    std::fs::write(dir.join("short"), [7u8; 20]).unwrap();
    let d = dir.display();
    let certificate = format!("ssl_certificate {d}/a.crt; ssl_certificate_key {d}/a.key;");
    let mut said = Vec::new();
    for (block, inner) in [("http", ""), ("stream", "return ok;"), ("mail", "protocol imap; auth_http 127.0.0.1:80;")] {
        for (file, error) in [("none", format!("open() \"{d}/none\" failed (2: No such file or directory)")), ("short", format!("\"{d}/short\" must be 48 or 80 bytes"))] {
            let text = format!("{block} {{\nserver {{\nlisten 127.0.0.1:8443 ssl; {inner} {certificate}\nssl_session_ticket_key {d}/{file};\n}}\n}}");
            said.push((build_text(&text).err().unwrap_or_default(), format!("{error} in t.conf:6")));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    for (got, want) in said { assert_eq!(got, want) }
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
    assert_eq!(e, "cannot load certificate \"/nonexistent/twinx-journal/ca.crt\": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/nonexistent/twinx-journal/ca.crt, r) error:10000080:BIO routines::no such file)");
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
fn a_mail_conf_command_fails_after_the_other_tls_errors_of_its_server() {
    let dir = std::env::temp_dir().join(format!("twinx-mail-commands-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.pem"), crate::tls::tests::CERT).unwrap();
    std::fs::write(dir.join("k.pem"), crate::tls::tests::KEY).unwrap();
    let good = format!("ssl_certificate {0}/c.pem; ssl_certificate_key {0}/k.pem;", dir.display());
    let bad = "ssl_certificate /nonexistent/twinx-journal/m.crt; ssl_certificate_key /nonexistent/twinx-journal/m.key;";
    let fails = |tls: &str| build_text(&format!("mail {{ auth_http 127.0.0.1:9000; ssl_conf_command Nope on; server {{ listen 127.0.0.1:8993 ssl; protocol imap; {tls} }} }}")).unwrap_err();
    for (tls, error) in [
        (bad.to_string(), "/nonexistent/twinx-journal/m.crt"),
        (format!("{good} ssl_ecdh_curve nope;"), "SSL_CTX_set1_curves_list(\"nope\") failed"),
        (format!("{good} ssl_dhparam /nonexistent/twinx-journal/dh.pem;"), "/nonexistent/twinx-journal/dh.pem"),
        (format!("{good} ssl_session_ticket_key /nonexistent/twinx-journal/t.key;"), "/nonexistent/twinx-journal/t.key"),
        (good.clone(), "SSL_CONF_cmd(\"Nope\", \"on\") failed"),
    ] {
        let e = fails(&tls);
        assert!(e.contains(error), "{tls}: {e}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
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
    fn user(&self, _: &str) -> std::io::Result<u32> { panic!("user") }
    fn group(&self, _: &str) -> std::io::Result<u32> { panic!("group") }
    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { panic!("resolve") }
    fn addrinfo(&self, _: &str) -> Vec<std::net::IpAddr> { panic!("addrinfo") }
    fn trial_map(&self, _: u64) -> Result<Box<dyn std::any::Any>, String> { panic!("trial_map") }
    fn files(&self) -> &dyn crate::config::Files { panic!("files") }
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

const GROUP: &str = "events { }\nhttp {\nresolver 127.0.0.1:5353;\nupstream u {\nzone d7a_u 1m;\nserver 127.0.0.1:8081;\nserver example.net:80 resolve;\nsticky learn create=$cookie_a lookup=$cookie_b zone=d7a_s:1m;\n}\nserver { listen 127.0.0.1:8080; location /a { proxy_pass http://u; } location /b { proxy_pass http://U/b; } location /v { proxy_pass http://$host; } }\n}";

fn read_group(notes: Option<&mut Vec<crate::config::Note>>) -> super::super::Read {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse(GROUP, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, notes).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    read
}

fn upstream_loads(journal: Vec<Event>) -> Vec<upstream::Load> {
    journal.into_iter().filter_map(|e| match e { Event::Load(Phase::CycleEnd, Load::Upstream(l)) => Some(l), _ => None }).collect()
}

#[test]
fn http_upstream_loads_name_their_group() {
    let expected = [
        upstream::Load::Zone { group: "u".into(), at: "t.conf:4".into() },
        upstream::Load::Resolve { group: "u".into(), zone: "d7a_u".into(), size: 1 << 20 },
        upstream::Load::Learn { group: "u".into(), at: "t.conf:8".into() },
    ];
    assert_eq!(upstream_loads(read_group(None).journal), expected);
    assert!(upstream_loads(read_group(Some(&mut Vec::new())).journal).is_empty());
}

#[test]
fn an_http_upstream_load_fills_only_the_group_it_names() {
    let plain = read_group(None).upstreams.remove("u").unwrap();
    let groups = super::super::build_upstreams(HashMap::from([("u".to_string(), plain.clone()), ("v".to_string(), plain)]), &Default::default());
    let filled = |name: &str| (format!("{:?}", groups[name]).contains("zone: OnceLock(Zone("), groups[name].memory.get().is_some(), groups[name].sticky_learn.as_ref().unwrap().memory.get().is_some());
    assert_eq!((filled("u"), filled("v")), ((false, false, false), (false, false, false)));
    upstream_build::run(upstream::Load::Zone { group: "u".into(), at: "t.conf:4".into() }, &groups).unwrap();
    assert_eq!(filled("u"), (true, false, false));
    upstream_build::run(upstream::Load::Resolve { group: "u".into(), zone: "d7a_u".into(), size: 1 << 20 }, &groups).unwrap();
    assert_eq!(filled("u"), (true, true, false));
    upstream_build::run(upstream::Load::Learn { group: "u".into(), at: "t.conf:8".into() }, &groups).unwrap();
    assert_eq!((filled("u"), filled("v")), ((true, true, true), (false, false, false)));
    assert_eq!(upstream_build::run(upstream::Load::Zone { group: "none".into(), at: "t.conf:4".into() }, &groups), Ok(()));
}

#[test]
fn the_config_passes_and_loads_share_one_http_upstream() {
    let Ok(config) = super::super::build_read(read_group(None), &Default::default()) else { panic!("the group is refused") };
    assert_eq!(config.upstreams.len(), 1);
    let up = &config.upstreams[0];
    let passes: Vec<_> = config.servers[0].locations.iter().map(|l| l.level.proxy.clone().unwrap()).collect();
    assert_eq!(passes.len(), 3);
    assert!(Arc::ptr_eq(&passes[0].upstream, up) && Arc::ptr_eq(&passes[1].upstream, up) && Arc::ptr_eq(&passes[2].groups["u"], up));
    assert!(format!("{up:?}").contains("zone: OnceLock(Zone("));
    assert!(up.memory.get().is_some() && up.sticky_learn.as_ref().unwrap().memory.get().is_some());
}

#[test]
fn failing_http_upstream_zones_keep_their_errors_and_order() {
    let e = build_text("http {\nresolver 127.0.0.1:5353;\nupstream u {\nzone huge 1000000000m;\nserver example.net:80 resolve;\nsticky learn create=$cookie_a lookup=$cookie_b zone=big:1000000000m;\n}\n}").unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" for zone \"huge\""), "{e}");
    let e = build_text("http {\nupstream u {\nserver 127.0.0.1:1;\nsticky learn create=$cookie_a lookup=$cookie_b zone=big:1000000000m;\n}\nlimit_req_zone $uri zone=huge:1000000000m rate=1r/s;\n}").unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" in t.conf:4"), "{e}");
}

#[test]
fn an_http_upstream_defined_after_its_use_is_shared_and_keeps_its_zones_on_a_reload() {
    let text = "http { resolver 127.0.0.1:5353; server { listen 127.0.0.1:8080; location /a { proxy_pass http://late; } location /v { proxy_pass http://$host; } } upstream Late { zone d7a_late 1m; hash $uri consistent; server 127.0.0.1:8081; server example.net:80 resolve; sticky learn create=$cookie_a lookup=$cookie_b zone=d7a_late_s:1m; } }";
    let (first, second) = (build_text(text).unwrap(), build_text(text).unwrap());
    for config in [&first, &second] {
        let (up, locations) = (&config.upstreams[0], &config.servers[0].locations);
        assert!(Arc::ptr_eq(&locations[0].level.proxy.as_ref().unwrap().upstream, up));
        assert!(Arc::ptr_eq(&locations[1].level.proxy.as_ref().unwrap().groups["Late"], up));
        assert!(matches!(up.balance, crate::upstream::Balance::Consistent(..)));
    }
    let (a, b) = (&first.upstreams[0], &second.upstreams[0]);
    assert!(!Arc::ptr_eq(a, b));
    assert!(std::ptr::eq(*a.memory.get().unwrap(), *b.memory.get().unwrap()));
    assert!(std::ptr::eq(*a.sticky_learn.as_ref().unwrap().memory.get().unwrap(), *b.sticky_learn.as_ref().unwrap().memory.get().unwrap()));
}

fn plain_loads<T>(text: &str, notes: Option<&mut Vec<crate::config::Note>>, pick: fn(Load) -> Option<T>) -> Vec<T> {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, notes).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    read.journal.into_iter().filter_map(|e| match e { Event::Load(Phase::CycleEnd, load) => pick(load), _ => None }).collect()
}

#[test]
fn limit_zone_loads_name_their_zone() {
    use crate::limit::{Kind, ZoneLoad};
    let text = "events { } http {\nlimit_conn_zone $uri zone=c:1m;\nlimit_req_zone $uri zone=r:2m rate=1r/s;\nlimit_req_zone $uri zone=q:1m rate=1r/s;\nserver { listen 127.0.0.1:8080; }\n}\nstream {\nlimit_conn_zone $remote_addr zone=d:3m;\nserver { listen 127.0.0.1:9000; return a; }\n}";
    let load = |kind, zone: &str, size: u64, line: usize| ZoneLoad { kind, zone: zone.into(), key: if kind == Kind::StreamConn { "$remote_addr" } else { "$uri" }.into(), size: size << 20, at: format!("t.conf:{line}") };
    let expected = [load(Kind::Req, "r", 2, 3), load(Kind::Req, "q", 1, 4), load(Kind::Conn, "c", 1, 2), load(Kind::StreamConn, "d", 3, 8)];
    let pick = |l: Load| if let Load::Limit(l) = l { Some(l) } else { None };
    assert_eq!(plain_loads(text, None, pick), expected);
    assert_eq!(plain_loads(text, Some(&mut Vec::new()), pick), expected);
}

#[test]
fn failing_limit_zones_keep_their_errors_and_order() {
    for (text, line) in [
        ("http {\nlimit_conn_zone $uri zone=huge:1000000000m;\nlimit_req_zone $uri zone=huge_req:1000000000m rate=1r/s;\n}", 3),
        ("http {\nlimit_conn_zone $uri zone=huge:1000000000m;\n}\nstream {\nlimit_conn_zone $remote_addr zone=huge_stream:1000000000m;\n}", 2),
        ("stream {\nlimit_conn_zone $remote_addr zone=huge_stream:1000000000m;\n}\nhttp {\nlimit_conn_zone $uri zone=huge:1000000000m;\n}", 2),
    ] {
        let e = build_text(text).unwrap_err();
        assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(&format!(" in t.conf:{line}")), "{e}");
    }
}

#[test]
fn limit_zones_share_their_memory_between_levels_and_keep_it_on_a_reload_of_the_same_size() {
    use crate::limit::{hold, hold_with, verdict, Verdict};
    let text = |size: &str| format!("http {{ limit_req_zone $remote_addr zone=d7b_req:{size} rate=1r/m; limit_conn_zone $remote_addr zone=d7b_zone:{size}; limit_req zone=d7b_req; limit_conn d7b_zone 1; server {{ listen 127.0.0.1:8080; location /a {{ limit_req zone=d7b_req; limit_conn d7b_zone 1; }} }} }} \
        stream {{ limit_conn_zone $remote_addr zone=d7b_stream:{size}; limit_conn d7b_stream 1; server {{ listen 127.0.0.1:9000; return a; }} server {{ listen 127.0.0.1:9001; limit_conn d7b_stream 1; return a; }} }}");
    let [first, second, resized] = ["1m", "1m", "2m"].map(|size| build_text(&text(size)).unwrap());
    let r = crate::vars::tests::request();
    let key = |_: &Vec<crate::stream_proxy::Piece>| b"k".to_vec();
    let conn = hold(&first.servers[0].level.limit_conn, &r).unwrap().unwrap();
    let stream = hold_with(&first.stream[0].conn_limits, key).unwrap().unwrap();
    assert!(matches!(verdict(&first.servers[0].level.limit_req, &r), Some(Verdict::Pass(..))));
    for c in [&first, &second] {
        assert!(hold(&c.servers[0].locations[0].level.limit_conn, &r).unwrap().is_err());
        assert!(hold_with(&c.stream[1].conn_limits, key).unwrap().is_err());
        assert!(matches!(verdict(&c.servers[0].locations[0].level.limit_req, &r), Some(Verdict::Reject(..))));
    }
    assert!(hold(&resized.servers[0].level.limit_conn, &r).unwrap().is_ok());
    assert!(hold_with(&resized.stream[0].conn_limits, key).unwrap().is_ok());
    assert!(matches!(verdict(&resized.servers[0].level.limit_req, &r), Some(Verdict::Pass(..))));
    drop((conn, stream));
    assert!(hold(&second.servers[0].level.limit_conn, &r).unwrap().is_ok());
    assert!(hold_with(&second.stream[0].conn_limits, key).unwrap().is_ok());
}

#[test]
fn session_cache_loads_name_their_zone() {
    let text = "events { } http {\nssl_session_cache shared:S:1m;\nserver { listen 127.0.0.1:8080;\nssl_session_cache shared:T:2m shared:S:1m; }\n}\nstream {\nssl_session_cache shared:U:1m;\nserver { listen 127.0.0.1:9000; return a; }\n}\nmail {\nauth_http 127.0.0.1:1;\nssl_session_cache shared:V:1m;\nserver { listen 127.0.0.1:8143; protocol imap; }\n}";
    let load = |name: &str, size: u64, line: usize| zone::SessionLoad { name: name.into(), size: size << 20, at: format!("t.conf:{line}") };
    let expected = [load("S", 1, 2), load("T", 2, 4), load("S", 1, 4), load("U", 1, 7), load("V", 1, 12)];
    let pick = |l: Load| if let Load::Session(l) = l { Some(l) } else { None };
    assert_eq!(plain_loads(text, None, pick), expected);
    assert_eq!(plain_loads(text, Some(&mut Vec::new()), pick), expected);
}

#[test]
fn failing_session_cache_zones_keep_their_errors_and_order() {
    for (text, line) in [
        ("http {\nssl_session_cache shared:huge:1000000000m;\nserver { listen 127.0.0.1:8080;\nssl_session_cache shared:huge:1000000000m; }\n}", 2),
        ("http {\nssl_session_cache shared:huge:1000000000m;\nlimit_req_zone $uri zone=huge_req:1000000000m rate=1r/s;\n}", 3),
        ("mail {\nauth_http 127.0.0.1:1;\nssl_session_cache shared:huge:1000000000m;\n}\nhttp {\nlimit_req_zone $uri zone=huge_req:1000000000m rate=1r/s;\n}", 3),
    ] {
        let e = build_text(text).unwrap_err();
        assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(&format!(" in t.conf:{line}")), "{e}");
    }
}

#[test]
fn http_stream_and_mail_each_have_a_session_cache_and_keep_it_on_a_reload_of_the_same_size() {
    let dir = std::env::temp_dir().join(format!("twinx-session-zones-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.pem"), crate::tls::tests::CERT).unwrap();
    std::fs::write(dir.join("k.pem"), crate::tls::tests::KEY).unwrap();
    let files = format!("ssl_certificate {0}/c.pem; ssl_certificate_key {0}/k.pem;", dir.display());
    let text = |size: &str| {
        let [http, stream, mail] = ["sessions", "stream_sessions", "mail_sessions"].map(|zone| format!("{files} ssl_session_cache shared:d7b_{zone}:{size};"));
        format!("http {{ {http} server {{ listen 127.0.0.1:8443 ssl; location / {{ }} }} server {{ listen 127.0.0.1:8444 ssl; ssl_session_cache shared:d7b_sessions:{size}; }} }} \
            stream {{ {stream} server {{ listen 127.0.0.1:9443 ssl; return a; }} }} mail {{ auth_http 127.0.0.1:1; {mail} server {{ listen 127.0.0.1:8993 ssl; protocol imap; }} }}")
    };
    let [first, second, resized] = ["1m", "1m", "2m"].map(|size| build_text(&text(size)).unwrap());
    for c in [&first, &second, &resized] {
        let slot = c.stream[0].sessions.zone.as_ref().unwrap();
        assert!(slot.get().is_some());
        for level in [&c.servers[0].level, &c.servers[0].locations[0].level, &c.servers[1].level] { assert_eq!(level.ssl_sessions.zone.as_deref(), Some("d7b_sessions")) }
    }
    let stores = |c: &Config| [c.servers[0].tls.as_ref().unwrap(), c.servers[1].tls.as_ref().unwrap(), c.stream[0].tls.as_deref().unwrap(), c.mail[0].tls.as_deref().unwrap()].map(|t| t.config.session_storage.clone());
    for (i, session) in [(0, "http"), (2, "stream"), (3, "mail")] { assert!(stores(&first)[i].put(b"id".to_vec(), session.into())) }
    for c in [&first, &second] { assert_eq!(stores(c).map(|s| s.get(b"id")), ["http", "http", "stream", "mail"].map(|session| Some(session.into()))) }
    for store in &stores(&resized) { assert_eq!(store.get(b"id"), None) }
    std::fs::remove_dir_all(&dir).unwrap();
}

const STREAM_GROUPS: &str = "events { }\nstream {\nresolver 127.0.0.1:5353;\nserver { listen 127.0.0.1:9000; proxy_pass late; }\nserver { listen 127.0.0.1:9001; proxy_pass LATE; }\nserver { listen 127.0.0.1:9002; proxy_pass $server_port; }\nserver { listen 127.0.0.1:9003; proxy_pass $server_addr; }\nserver { listen 127.0.0.1:9004; proxy_pass 127.0.0.1:1; }\nupstream Late {\nzone d9e_late 1m;\nhash $remote_addr consistent;\nserver 127.0.0.1:8081;\nserver example.net:80 resolve;\n}\nupstream plain {\nzone d9e_plain 1m;\nleast_conn;\nserver 127.0.0.1:8082;\n}\nupstream unshared {\nrandom two;\nserver 127.0.0.1:8083;\n}\n}";

fn read_stream_groups(notes: Option<&mut Vec<crate::config::Note>>) -> super::super::Read {
    let dir = std::env::temp_dir().join(format!("twinx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let main = parse(STREAM_GROUPS, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, &dir, &crate::host::Os, notes).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    read
}

fn stream_group_loads(journal: Vec<Event>) -> Vec<stream::GroupLoad> {
    journal.into_iter().filter_map(|e| match e { Event::Load(Phase::CycleEnd, Load::StreamGroup(l)) => Some(l), _ => None }).collect()
}

fn stream_group_filled(g: &crate::stream_proxy::Group) -> (bool, bool) {
    (format!("{g:?}").contains("zone: OnceLock(Zone("), g.memory.get().is_some())
}

#[test]
fn stream_upstream_loads_name_their_group() {
    let expected = [
        stream::GroupLoad::Zone { group: "Late".into(), at: "t.conf:9".into() },
        stream::GroupLoad::Zone { group: "plain".into(), at: "t.conf:15".into() },
        stream::GroupLoad::Resolve { group: "Late".into(), zone: "d9e_late".into(), size: 1 << 20 },
    ];
    let read = read_stream_groups(None);
    assert_eq!(read.stream_groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["Late", "plain", "unshared"]);
    assert_eq!(read.stream.iter().map(|s| s.level.pass_group.as_deref()).collect::<Vec<_>>(), [Some("Late"), Some("Late"), None, None, None]);
    assert_eq!(stream_group_loads(read.journal), expected);
    assert!(stream_group_loads(read_stream_groups(Some(&mut Vec::new())).journal).is_empty());
}

#[test]
fn a_stream_upstream_load_fills_only_the_group_it_names() {
    let groups = stream_build::build_groups(read_stream_groups(None).stream_groups, &Default::default());
    let filled = || groups.iter().map(|g| stream_group_filled(g)).collect::<Vec<_>>();
    assert_eq!(filled(), [(false, false), (false, false), (false, false)]);
    stream_build::run(stream::GroupLoad::Zone { group: "plain".into(), at: "t.conf:15".into() }, &groups).unwrap();
    assert_eq!(filled(), [(false, false), (true, false), (false, false)]);
    stream_build::run(stream::GroupLoad::Resolve { group: "Late".into(), zone: "d9e_late".into(), size: 1 << 20 }, &groups).unwrap();
    assert_eq!(filled(), [(false, true), (true, false), (false, false)]);
    assert_eq!(stream_build::run(stream::GroupLoad::Zone { group: "none".into(), at: "t.conf:9".into() }, &groups), Ok(()));
}

#[test]
fn stream_servers_variable_passes_and_loads_share_one_group_and_a_second_build_keeps_its_memory() {
    let build = || super::super::build_read(read_stream_groups(None), &Default::default()).unwrap_or_else(|r| panic!("{}", r.error));
    let (first, second) = (build(), build());
    for config in [&first, &second] {
        let s = &config.stream;
        let group = s[0].group.as_ref().unwrap();
        assert!(Arc::ptr_eq(group, s[1].group.as_ref().unwrap()) && Arc::ptr_eq(group, &s[2].groups[0]));
        assert!(Arc::ptr_eq(&s[2].groups, &s[3].groups));
        assert!(s[2].group.is_none() && s[0].groups.is_empty() && s[4].group.is_none() && s[4].groups.is_empty());
        assert_eq!(s[2].groups.iter().map(|g| stream_group_filled(g)).collect::<Vec<_>>(), [(true, true), (true, false), (false, false)]);
        assert!(matches!(&group.balance, crate::stream_proxy::Balance::Consistent(_, points) if points.len() == 160));
        assert!(matches!(s[2].groups[1].balance, crate::stream_proxy::Balance::LeastConn) && matches!(s[2].groups[2].balance, crate::stream_proxy::Balance::Random(true)));
        assert!(group.resolver.is_some() && s[2].groups[1].resolver.is_none());
    }
    let (a, b) = (first.stream[0].group.as_ref().unwrap(), second.stream[0].group.as_ref().unwrap());
    assert!(!Arc::ptr_eq(a, b));
    assert!(std::ptr::eq(*a.memory.get().unwrap(), *b.memory.get().unwrap()));
}

#[test]
fn failing_stream_upstream_zones_keep_their_errors_and_order() {
    let groups = "upstream u {\nzone d9e_huge 1000000000m;\nserver example.net:80 resolve;\n}\nupstream v {\nzone d9e_big 1000000000m;\nserver example.net:80 resolve;\n}\n";
    let e = build_text(&format!("stream {{\nresolver 127.0.0.1:5353;\n{groups}}}")).unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" for zone \"d9e_huge\""), "{e}");
    let e = build_text(&format!("stream {{\nresolver 127.0.0.1:5353;\n{groups}limit_conn_zone $remote_addr zone=d9e_conn:1000000000m;\n}}")).unwrap_err();
    assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" in t.conf:11"), "{e}");
    let e = build_text(&format!("stream {{\nresolver 127.0.0.1:5353;\n{groups}server {{ listen 127.0.0.1:9000;\nproxy_pass U:81; }}\n}}")).unwrap_err();
    assert_eq!(e, "upstream \"U\" may not have port 81 in t.conf:12");
}

fn client_loads(text: &str, notes: Option<&mut Vec<crate::config::Note>>) -> Vec<(Phase, ssl::ClientLoad, usize, Option<usize>)> {
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, notes).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    read.journal.into_iter().filter_map(|e| match e { Event::Load(phase, Load::Tls(ssl::Load::Client { load, id, after })) => Some((phase, *load, id, after)), _ => None }).collect()
}

const CLIENTS: &str = "events { } http { server { listen 127.0.0.1:8080; location /a { proxy_pass https://127.0.0.1:8081; } location /b { proxy_pass https://127.0.0.1:8081; proxy_ssl_server_name on; proxy_ssl_ciphers HIGH; if ($arg_a) { proxy_pass https://127.0.0.1:8082; } limit_except GET { proxy_pass https://127.0.0.1:8083; } } location /c { grpc_pass grpcs://127.0.0.1:8081; } location /d { } } }";

#[test]
fn client_tls_loads_name_the_slot_they_fill_and_the_one_they_follow() {
    let plain = |module: &str, analyzing| ssl::ClientLoad { commands: Vec::new(), protocols: [true, true], fixed: None, keyless: None, password: None, verify: (false, None, None, 1), ciphers: None, reuse: true, server_name: false, used: true, module: module.into(), analyzing };
    let own = |analyzing| ssl::ClientLoad { ciphers: Some("HIGH".into()), server_name: true, ..plain("proxy", analyzing) };
    let end = Phase::BlockEnd(Block::Http);
    assert_eq!(client_loads(CLIENTS, None), [
        (end, plain("proxy", false), 0, None), (end, plain("proxy", false), 1, Some(0)), (end, own(false), 2, None),
        (end, own(false), 3, Some(2)), (end, own(false), 4, Some(2)), (end, plain("grpc", false), 5, Some(0)),
    ]);
    assert_eq!(client_loads(CLIENTS, Some(&mut Vec::new())), [(Phase::Directive, plain("proxy", true), 0, None), (Phase::Directive, own(true), 1, None)]);
    let text = "events { } http { server { listen 127.0.0.1:8080; location / { proxy_ssl_certificate c.crt; proxy_ssl_certificate_key c.key; proxy_ssl_password_file p; proxy_ssl_verify on; proxy_ssl_trusted_certificate ca.crt; proxy_ssl_crl crl.pem; proxy_ssl_verify_depth 3; proxy_ssl_protocols TLSv1.3; proxy_ssl_session_reuse off; proxy_ssl_conf_command Options -SessionTicket; } } }";
    let path = |name: &str| Path::new("/p").join(name);
    let expected = ssl::ClientLoad { commands: vec![("Options".into(), "-SessionTicket".into())], protocols: [false, true], fixed: Some((path("c.crt"), path("c.key"))), password: Some(path("p")), verify: (true, Some(path("ca.crt")), Some(path("crl.pem")), 3), reuse: false, used: false, ..plain("proxy", false) };
    assert_eq!(client_loads(text, None)[1..], [(end, expected, 1, None)]);
}

#[test]
fn levels_share_the_client_tls_they_inherit() {
    let config = build_text(CLIENTS).unwrap();
    let (server, locations) = (&config.servers[0].level, &config.servers[0].locations);
    let shared = server.proxy_ssl.client().unwrap();
    for to in [&server.grpc_ssl, &server.uwsgi_ssl, &locations[0].level.proxy_ssl, &locations[1].level.grpc_ssl, &locations[2].level.grpc_ssl, &locations[3].level.proxy_ssl] { assert!(Arc::ptr_eq(to.client().unwrap(), shared)) }
    let level = &locations[1].level;
    let own = level.proxy_ssl.client().unwrap();
    assert!(!Arc::ptr_eq(own, shared) && own.enable_sni && !shared.enable_sni);
    let inner = level.script.iter().find_map(|op| if let Op::If(_, _, inner, _) = op { Some(inner) } else { None }).unwrap();
    for to in [&inner.proxy_ssl, &level.limit_except.as_ref().unwrap().1.proxy_ssl] { assert!(Arc::ptr_eq(to.client().unwrap(), own)) }
    let config = analyzed(CLIENTS).0.unwrap();
    assert!(config.servers[0].level.proxy_ssl.client().is_none() && config.servers[0].locations.iter().all(|l| l.level.proxy_ssl.client().is_none()));
}

#[test]
fn a_client_tls_load_is_built_again_when_the_one_it_follows_left_its_slot_empty() {
    let text = |pass: &str| format!("events {{ }} http {{ server {{ listen 127.0.0.1:8080; proxy_ssl_certificate /nonexistent/twinx-journal/c.crt; proxy_ssl_certificate_key /nonexistent/twinx-journal/c.key; location / {{ {pass} }} }} }}");
    let config = build_text(&text("")).unwrap();
    assert!(config.servers[0].level.proxy_ssl.client().is_none() && config.servers[0].locations[0].level.proxy_ssl.client().is_none());
    let loads = client_loads(&text("proxy_pass https://127.0.0.1:8081;"), None);
    assert_eq!(loads.iter().map(|l| (l.1.used, l.2, l.3)).collect::<Vec<_>>(), [(true, 0, None), (false, 1, None), (true, 2, Some(1))]);
    let e = build_text(&text("proxy_pass https://127.0.0.1:8081;")).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/c.crt"), "{e}");
}

#[test]
fn a_client_tls_setting_is_refused_when_http_ends_in_both_modes() {
    let text = "http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_conf_command NumTickets -1; } location /b { log_not_found bogus; } } }";
    let failed = "SSL_CONF_cmd(\"NumTickets\", \"-1\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=NumTickets, value=-1)";
    let alone = text.replace("log_not_found bogus;", "");
    for (both, alone) in [(build_text(text), build_text(&alone)), (analyzed(text).0, analyzed(&alone).0)] {
        assert_eq!(both.unwrap_err(), BOGUS);
        assert_eq!(alone.unwrap_err(), failed);
    }
}

const STREAM_CLIENTS: &str = "events { } stream { proxy_ssl on; server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; } server { listen 127.0.0.1:9001; proxy_pass 127.0.0.1:1; } server { listen 127.0.0.1:9002; proxy_pass 127.0.0.1:1; proxy_ssl_server_name on; proxy_ssl_session_reuse off; proxy_ssl_ciphers HIGH; } server { listen 127.0.0.1:9003; proxy_pass 127.0.0.1:1; proxy_ssl off; } }";

#[test]
fn stream_client_tls_loads_name_the_slot_they_fill() {
    let main = parse(STREAM_CLIENTS, Path::new("t.conf")).unwrap();
    for analyzing in [false, true] {
        let mut notes = Vec::new();
        let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, analyzing.then_some(&mut notes)).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!((&read.error, read.stream_clients), (&Ok(()), 2));
        assert_eq!(read.stream.iter().map(|r| r.level.proxy_tls.slot).collect::<Vec<_>>(), [Some(0), Some(0), Some(1), None]);
        let loads: Vec<_> = read.journal.into_iter().filter_map(|e| match e { Event::Load(phase, Load::Tls(ssl::Load::StreamClient { load, id })) => Some((phase, *load, id)), _ => None }).collect();
        let plain = ssl::StreamClientLoad { commands: Vec::new(), protocols: [true, true], fixed: None, keyless: None, password: None, verify: (false, None, None, 1), ciphers: None, reuse: true, server_name: false, analyzing };
        let own = ssl::StreamClientLoad { ciphers: Some("HIGH".into()), reuse: false, server_name: true, ..plain.clone() };
        assert_eq!(loads, [(Phase::BlockEnd(Block::Stream), plain.clone(), 0), (Phase::BlockEnd(Block::Stream), plain, 0), (Phase::BlockEnd(Block::Stream), own, 1)]);
    }
}

#[test]
fn stream_servers_share_the_client_tls_they_inherit() {
    let config = build_text(STREAM_CLIENTS).unwrap();
    let client = |i: usize| config.stream[i].proxy_ssl.as_ref().map(|s| &s.get().unwrap().0);
    assert!(Arc::ptr_eq(client(0).unwrap(), client(1).unwrap()) && !Arc::ptr_eq(client(0).unwrap(), client(2).unwrap()));
    assert!(client(2).unwrap().enable_sni && !client(0).unwrap().enable_sni && client(3).is_none());
    let config = analyzed(STREAM_CLIENTS).0.unwrap();
    assert!(config.stream.iter().all(|s| s.proxy_ssl.as_ref().is_none_or(|s| s.get().is_none())));
}

const SERVER_TLS: &str = "ssl_certificate c.crt; ssl_certificate_key c.key; ssl_password_file p; ssl_protocols TLSv1.2; ssl_ciphers HIGH; ssl_prefer_server_ciphers on; ssl_ecdh_curve X25519; ssl_session_cache shared:d10d:1m; ssl_session_timeout 7s; ssl_session_tickets off; ssl_session_ticket_key t.key; ssl_verify_client on; ssl_verify_depth 3; ssl_client_certificate ca.crt; ssl_crl crl.pem; ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256; ssl_conf_command Options KTLS; ssl_conf_command Certificate d.crt; ssl_conf_command PrivateKey d.key;";

fn server_loads(text: &str) -> Vec<ssl::Load> {
    let main = parse(text, Path::new("t.conf")).unwrap();
    let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(read.error, Ok(()));
    read.journal.into_iter().filter_map(|e| match e { Event::Load(Phase::BlockEnd(_), Load::Tls(l)) => Some(l), _ => None }).collect()
}

#[test]
fn server_tls_loads_hold_plain_options_in_http_stream_and_mail() {
    let path = |name: &str| Path::new("/p").join(name);
    let command = |name: &str, value: &str| (name.to_string(), value.to_string());
    let commands = [command("Ciphersuites", "TLS_AES_128_GCM_SHA256"), command("Options", "KTLS"), command("Certificate", "/p/d.crt"), command("PrivateKey", "/p/d.key")];
    let sessions = ssl::SessionOptions { tickets: false, cache: true, builtin: crate::tls::BUILTIN, zone: Some("d10d".into()), timeout: 7, early_data: false };
    let options = ssl::ServerOptions { verify: true, sessions, compress: false, ciphers: Some("HIGH".into()), protocols: [true, false], prefer: true, curves: Some("X25519".into()), crl: Some(path("crl.pem")), depth: 3, ocsp: None, ticket_keys: vec![path("t.key")], stapling: None, client_ca: Some(path("ca.crt")) };
    let expected = ssl::ServerLoad { files: vec![(path("c.crt"), path("c.key"))], passwords: Some(path("p")), named: None, trust: vec![path("ca.crt")], options };

    let http = server_loads(&format!("events {{ }} http {{ server {{ listen 127.0.0.1:8443 ssl; {SERVER_TLS} }} }}"));
    let http: Vec<_> = http.into_iter().filter_map(|l| match l { ssl::Load::Server { load, commands, .. } => Some((*load, commands)), _ => None }).collect();
    assert_eq!(http, [(ssl::ServerLoad { named: Some(PathBuf::from("/p")), ..expected.clone() }, commands.to_vec())]);

    let stream = server_loads(&format!("events {{ }} stream {{ server {{ listen 127.0.0.1:8443 ssl; return a; {SERVER_TLS} }} }}"));
    let stream: Vec<_> = stream.into_iter().filter_map(|l| match l { ssl::Load::Stream(l) => Some((l.server, l.commands)), _ => None }).collect();
    assert_eq!(stream, [(ssl::ServerLoad { named: Some(PathBuf::from("/p")), ..expected.clone() }, commands.to_vec())]);

    let mail = server_loads(&format!("events {{ }} mail {{ auth_http 127.0.0.1:80; server {{ listen 127.0.0.1:8993 ssl; protocol imap; {SERVER_TLS} }} }}"));
    let mail: Vec<_> = mail.into_iter().filter_map(|l| match l { ssl::Load::Mail(l) => Some((l.server, l.commands, l.ciphers)), _ => None }).collect();
    let plain = ssl::ServerLoad { options: ssl::ServerOptions { ciphers: None, ..expected.options.clone() }, ..expected };
    assert_eq!(mail, [(plain, commands.to_vec(), Some(("HIGH".to_string(), "t.conf:1".to_string())))]);
}

#[test]
fn plain_server_options_build_the_session_zone_they_name() {
    let sessions = ssl::SessionOptions { zone: Some("d10d".into()), ..Default::default() };
    let options = ssl::ServerOptions { verify: false, sessions, compress: false, ciphers: None, protocols: [true, true], prefer: false, curves: None, crl: None, depth: 1, ocsp: None, ticket_keys: Vec::new(), stapling: None, client_ca: None };
    let zones = HashMap::from([("d10d".to_string(), crate::tls::SessionZone::default()), ("other".to_string(), crate::tls::SessionZone::default())]);
    let built = ssl_build::built_options(options.clone(), &zones);
    assert!(built.sessions.zone.is_some_and(|z| Arc::ptr_eq(&z, &zones["d10d"])));
    assert!(built.sessions.tickets && !built.sessions.cache && built.sessions.timeout == 300 && built.tls13.is_none() && !built.ktls);
    assert!(ssl_build::built_options(options, &HashMap::new()).sessions.zone.is_none());
}

const STREAM_CERT: &str = "ssl_certificate /nonexistent/twinx-journal/s.crt; ssl_certificate_key /nonexistent/twinx-journal/s.key;";

#[test]
fn a_wrong_stream_cipher_is_reported_when_stream_ends() {
    let cipher = format!("server {{ listen 127.0.0.1:8443 ssl; return a; {STREAM_CERT} ssl_verify_client on;\nssl_ciphers NOSUCH-CIPHER; }}");
    let wrong = "SSL_CTX_set_cipher_list(\"NOSUCH-CIPHER\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)";
    let fails = |rest: &str| build_text(&format!("stream {{ {cipher} {rest}")).unwrap_err();
    assert_eq!(fails("}"), wrong);
    let good = cipher.replace("ssl_verify_client on;", "");
    let fails = |rest: &str| build_text(&format!("stream {{ {good} {rest}")).unwrap_err();
    for rest in ["}", "server { listen 127.0.0.1:8444 ssl; return a; ssl_certificate c.crt; } }", "server { listen 127.0.0.1:8444 ssl; return a; } }", "} http { log_not_found bogus; }"] { assert_eq!(fails(rest), wrong, "{rest}") }
    let e = fails("server { listen 127.0.0.1:8082 ipv6only=bad; return a; } }");
    assert!(e.contains("ipv6only"), "{e}");
    assert_eq!(fails("\nmap_hash_max_size bad; }"), "\"map_hash_max_size\" directive invalid number in t.conf:3");
}

#[test]
fn a_failing_stream_certificate_wins_over_a_stream_conf_command_and_a_later_cipher() {
    for rest in ["ssl_conf_command NumTickets 1; }", "} server { listen 127.0.0.1:8444 ssl; return a; ssl_certificate c.crt; ssl_certificate_key c.key; ssl_ciphers NOSUCH-CIPHER; }"] {
        let e = build_text(&format!("stream {{ server {{ listen 127.0.0.1:8443 ssl; return a; {STREAM_CERT} {rest} }}")).unwrap_err();
        assert!(e.contains("/nonexistent/twinx-journal/s.crt"), "{e}");
    }
}

#[test]
fn a_wrong_stream_conf_command_is_refused_with_certificates_in_variables() {
    let variable = "listen 127.0.0.1:8443 ssl; return a; ssl_certificate $ssl_server_name.crt; ssl_certificate_key $ssl_server_name.key;";
    for (command, error) in [("Protocol TLSv1.4", "SSL_CONF_cmd(\"Protocol\", \"TLSv1.4\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=Protocol, value=TLSv1.4)"), ("NumTickets 1", "\"NumTickets\" in \"ssl_conf_command\" is not implemented by twinx")] {
        assert_eq!(build_text(&format!("stream {{ server {{ {variable} ssl_conf_command {command}; }} }}")).unwrap_err(), error);
    }
    let c = build_text(&format!("stream {{ server {{ {variable} ssl_conf_command certificate d.crt; ssl_conf_command privatekey d.key; }} }}")).unwrap();
    assert_eq!(c.stream[0].cert_vars.as_ref().unwrap().0.len(), 2);
    assert!(c.stream[0].tls.is_some());
}

#[test]
fn ocsp_cache_zones_are_recorded_at_their_directive_in_both_modes() {
    for text in ["events { } http {\nssl_ocsp_cache shared:d10d:1m; server { listen 127.0.0.1:8080; } }", "events { } stream {\nssl_ocsp_cache shared:d10d:1m; server { listen 127.0.0.1:9000; return a; } }"] {
        let main = parse(text, Path::new("t.conf")).unwrap();
        for analyzing in [false, true] {
            let mut notes = Vec::new();
            let read = super::super::read(&main, Path::new("/p"), &crate::host::Os, analyzing.then_some(&mut notes)).unwrap_or_else(|r| panic!("{}", r.error));
            let zones: Vec<_> = read.journal.into_iter().filter_map(|e| match e { Event::Load(phase, Load::Tls(ssl::Load::OcspZone { name, size, at })) => Some((phase, name, size, at)), _ => None }).collect();
            assert_eq!(zones, [(Phase::Directive, "d10d".to_string(), 1 << 20, "t.conf:2".to_string())]);
        }
    }
    for block in ["http", "stream"] {
        let text = format!("{block} {{\nssl_ocsp_cache shared:huge:1000000000m;\n}}");
        for e in [build_text(&text).unwrap_err(), analyzed(&text).0.unwrap_err()] { assert!(e.starts_with("mmap(MAP_ANON|MAP_SHARED, ") && e.ends_with(" in t.conf:2"), "{e}") }
    }
}

#[test]
fn ciphers_and_commands_are_checked_without_a_certificate_when_handshakes_are_rejected() {
    for (block, end, cipher) in [("http", "", "SSL_CTX_set_cipher_list(\"NOSUCH-CIPHER\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)"), ("stream", "return a;", "SSL_CTX_set_cipher_list(\"NOSUCH-CIPHER\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)")] {
        let text = |tls: &str| format!("{block} {{ server {{ listen 127.0.0.1:8443 ssl; {end} ssl_reject_handshake on; {tls} }} }}");
        for (tls, error) in [("ssl_ciphers NOSUCH-CIPHER;", cipher), ("ssl_conf_command NoSuchCommand 1;", "SSL_CONF_cmd(\"NoSuchCommand\", \"1\") failed (SSL: error:0A000182:SSL routines::unknown cmd name:cmd=NoSuchCommand)"), ("ssl_conf_command NoSuchCommand 1; ssl_ciphers NOSUCH-CIPHER;", cipher)] {
            assert_eq!(build_text(&text(tls)).unwrap_err(), error, "{block} {tls}");
        }
        assert_eq!(analyzed(&text("ssl_ciphers NOSUCH-CIPHER;")).0.unwrap_err(), cipher);
        assert_eq!(analyzed(&text("ssl_conf_command NoSuchCommand 1;")).0.unwrap_err(), "SSL_CONF_cmd(\"NoSuchCommand\", \"1\") failed (SSL: error:0A000182:SSL routines::unknown cmd name:cmd=NoSuchCommand)");
        let (built, notes) = analyzed(&text("ssl_protocols TLSv1.2; ssl_ciphers AES128-SHA;"));
        assert!(built.is_ok(), "{built:?}");
        assert_eq!(notes, ["t.conf:1: \"ssl_ciphers\" value \"AES128-SHA\" is not implemented by twinx"]);
        assert!(build_text(&text("ssl_ciphers HIGH; ssl_conf_command Options KTLS;")).is_ok());
        let off = text("ssl_ciphers NOSUCH-CIPHER; ssl_conf_command NoSuchCommand 1;").replace(" ssl;", ";").replace("ssl_reject_handshake on;", "");
        assert!(build_text(&off).is_ok() && analyzed(&off).0.is_ok());
    }
}

#[test]
fn stream_tls_conflicts_are_reported_when_stream_ends_in_both_modes() {
    let tls = "listen 127.0.0.1:8443 ssl; return a; ssl_reject_handshake on;";
    let proxy = "listen 127.0.0.1:8443; proxy_pass 127.0.0.1:1; proxy_ssl on; proxy_ssl_verify on;";
    for (server, error) in [
        ("listen 127.0.0.1:8443 ssl; return a; ssl_certificate c.crt;".to_string(), "no \"ssl_certificate_key\" is defined for certificate \"c.crt\""),
        ("listen 127.0.0.1:8443 ssl; return a;".to_string(), "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1"),
        (format!("{tls} ssl_verify_client on;"), "no ssl_client_certificate or ssl_trusted_certificate for ssl_verify_client"),
        (format!("{tls} ssl_verify_client optional_no_ca; ssl_ocsp on;"), "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\""),
        (format!("{tls} ssl_stapling on; ssl_certificate_compression on;"), "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\""),
        (proxy.to_string(), "no proxy_ssl_trusted_certificate for proxy_ssl_verify"),
    ] {
        let alone = format!("stream {{ server {{ {server} }} }} http {{ log_not_found bogus; }}");
        let later = format!("stream {{ server {{ {server} }} server {{ listen 127.0.0.1:8082; return a; tcp_nodelay bogus; }} }}");
        for (alone, later) in [(build_text(&alone), build_text(&later)), (analyzed(&alone).0, analyzed(&later).0)] {
            assert_eq!(alone.unwrap_err(), error);
            assert!(later.unwrap_err().contains("\"bogus\" in \"tcp_nodelay\""), "{server}");
        }
    }
}

#[test]
fn a_failing_stream_certificate_wins_over_a_missing_ca_in_the_same_server() {
    let e = build_text(&format!("stream {{ server {{ listen 127.0.0.1:8443 ssl; return a; {STREAM_CERT} ssl_verify_client on; }} }}")).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/s.crt"), "{e}");
}

const PROXIED: [(&str, &str, [&str; 2]); 4] = [
    ("proxy", "stream { @outer server { listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_ssl on; @inner } }", ["proxy_ssl on;", ""]),
    ("proxy", "http { server { listen 127.0.0.1:8080; @outer location / { proxy_pass https://127.0.0.1:1; @inner } } }", ["https:", "http:"]),
    ("grpc", "http { server { listen 127.0.0.1:8080; @outer location / { grpc_pass grpcs://127.0.0.1:1; @inner } } }", ["grpcs:", "grpc:"]),
    ("uwsgi", "http { server { listen 127.0.0.1:8080; @outer location / { uwsgi_pass suwsgi://127.0.0.1:1; @inner } } }", ["suwsgi:", "uwsgi:"]),
];

fn proxied(text: &str, place: &str, settings: &[&str], module: &str) -> String {
    let settings: String = settings.iter().map(|s| format!("{module}_ssl_{s}; ")).collect();
    text.replace(place, &settings).replace("@outer", "").replace("@inner", "")
}

#[test]
fn client_tls_settings_are_checked_in_the_order_of_nginx_in_both_modes() {
    let settings = ["conf_command NoSuchCommand 1", "verify on", "certificate c.crt", "ciphers NOSUCH-CIPHER"];
    for (module, text, [on, off]) in PROXIED {
        let errors = ["SSL_CONF_cmd(\"NoSuchCommand\", \"1\") failed (SSL: error:0A000182:SSL routines::unknown cmd name:cmd=NoSuchCommand)".to_string(), format!("no {module}_ssl_trusted_certificate for {module}_ssl_verify"),
            format!("no \"{module}_ssl_certificate_key\" is defined for certificate \"c.crt\""), "SSL_CTX_set_cipher_list(\"NOSUCH-CIPHER\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)".to_string()];
        for place in ["@outer", "@inner"] {
            for (n, error) in errors.iter().enumerate() {
                let text = proxied(text, place, &settings[..=n], module);
                assert_eq!((&build_text(&text).unwrap_err(), &analyzed(&text).0.unwrap_err()), (error, error), "{text}");
            }
            let off = proxied(text, place, &settings, module).replace(on, off);
            assert!(build_text(&off).is_ok() && analyzed(&off).0.is_ok(), "{off}");
        }
    }
}

#[test]
fn client_tls_names_are_checked_alike_in_both_modes() {
    for (module, text, [on, off]) in PROXIED {
        let refused = |what: &str| format!("\"{what}\" in \"{module}_ssl_conf_command\" is not implemented by twinx");
        for (setting, error) in [
            ("protocols TLSv1", "unexpected error: no usable cipher suites configured".to_string()),
            ("conf_command MaxProtocol TLSv1.1", "unexpected error: no usable cipher suites configured".to_string()),
            ("conf_command Groups nope", "SSL_CONF_cmd(\"Groups\", \"nope\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=Groups, value=nope)".to_string()),
            ("conf_command Ciphersuites TLS_NOTHING", "SSL_CONF_cmd(\"Ciphersuites\", \"TLS_NOTHING\") failed (SSL: error:0A0000B9:SSL routines::no cipher match error:0A000180:SSL routines::bad value:cmd=Ciphersuites, value=TLS_NOTHING)".to_string()),
            ("conf_command Ciphersuites TLS_AES_128_CCM_SHA256", refused("Ciphersuites TLS_AES_128_CCM_SHA256")),
            ("conf_command CipherString AES128-SHA", refused("CipherString AES128-SHA")),
        ] {
            let text = proxied(text, "@inner", &[setting], module);
            assert_eq!((&build_text(&text).unwrap_err(), &analyzed(&text).0.unwrap_err()), (&error, &error), "{text}");
            let off = text.replace(on, off);
            assert!(build_text(&off).is_ok() && analyzed(&off).0.is_ok(), "{off}");
        }
    }
}

#[test]
fn client_ciphers_twinx_does_not_have_are_refused_only_when_loading() {
    for (module, text, _) in PROXIED {
        for list in ["AES128-SHA", "NULL-SHA"] {
            let text = proxied(text, "@inner", &[&format!("ciphers {list}")], module);
            assert_eq!(build_text(&text).unwrap_err(), format!("\"{module}_ssl_ciphers\" value \"{list}\" is not implemented by twinx"));
            assert!(analyzed(&text).0.is_ok(), "{text}");
        }
    }
}

#[test]
fn a_client_certificate_in_a_variable_needs_a_key_too() {
    for (module, text, _) in PROXIED {
        let name = if text.starts_with("stream") { "$ssl_server_name.crt" } else { "$host.crt" };
        let alone = proxied(text, "@inner", &[&format!("certificate {name}")], module);
        let error = format!("no \"{module}_ssl_certificate_key\" is defined for certificate \"{name}\"");
        assert_eq!((build_text(&alone).unwrap_err(), analyzed(&alone).0.unwrap_err()), (error.clone(), error));
        for settings in [vec![format!("certificate {name}"), "certificate_key c.key".to_string()], vec!["certificate \"\"".to_string()], vec!["certificate_key c.key".to_string()]] {
            let settings: Vec<&str> = settings.iter().map(String::as_str).collect();
            let text = proxied(text, "@inner", &settings, module);
            assert!(build_text(&text).is_ok() && analyzed(&text).0.is_ok(), "{text}");
        }
    }
}

#[test]
fn client_files_load_in_the_order_of_nginx() {
    let dir = "/nonexistent/twinx-journal";
    let (cert, key, ca) = (format!("certificate {dir}/c.crt"), format!("certificate_key {dir}/c.key"), format!("trusted_certificate {dir}/ca.crt"));
    for (module, text, _) in PROXIED {
        let refused = |settings: &[&str]| build_text(&proxied(text, "@outer", settings, module)).unwrap_err();
        for rest in [vec!["verify on"], vec!["verify on", &ca], vec!["conf_command NoSuchCommand 1"]] {
            let settings: Vec<&str> = [cert.as_str(), key.as_str()].into_iter().chain(rest).collect();
            assert!(refused(&settings).contains("/c.crt"), "{settings:?}");
        }
        assert!(refused(&["verify on", &ca, "conf_command NoSuchCommand 1"]).contains("/ca.crt"));
        assert!(refused(&["verify on", "trusted_certificate \"\""]).ends_with(&format!("no {module}_ssl_trusted_certificate for {module}_ssl_verify")));
    }
}

#[test]
fn client_tls_settings_of_a_level_without_a_pass_are_not_checked() {
    let dir = "/nonexistent/twinx-journal";
    for text in [
        format!("stream {{ proxy_ssl on; proxy_ssl_certificate c.crt; proxy_ssl_verify on; proxy_ssl_trusted_certificate {dir}/ca.crt; server {{ listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_ssl off; }} }}"),
        format!("stream {{ proxy_ssl on; proxy_ssl_verify on; proxy_ssl_trusted_certificate {dir}/ca.crt; server {{ listen 127.0.0.1:9000; proxy_pass 127.0.0.1:1; proxy_ssl_verify off; }} }}"),
        format!("http {{ server {{ listen 127.0.0.1:8080; proxy_ssl_verify on; proxy_ssl_trusted_certificate {dir}/ca.crt; location / {{ proxy_pass http://127.0.0.1:1; }} }} }}"),
        "http { server { listen 127.0.0.1:8080; proxy_ssl_ciphers NOSUCH-CIPHER; location / { set $p 127.0.0.1:1; scgi_pass $p; } } }".to_string(),
    ] {
        assert_eq!(build_text(&text).err(), None, "{text}");
        assert_eq!(analyzed(&text).0.err(), None, "{text}");
    }
}

#[test]
fn a_pass_with_variables_checks_its_client_tls_settings() {
    for (module, pass) in [("proxy", "proxy_pass http://$host;"), ("grpc", "grpc_pass $host;"), ("uwsgi", "uwsgi_pass $host;")] {
        let text = |settings: &str| format!("http {{ server {{ listen 127.0.0.1:8080; location / {{ {pass} {settings} }} }} }}");
        let wrong = text(&format!("{module}_ssl_ciphers NOSUCH-CIPHER;"));
        for e in [build_text(&wrong).unwrap_err(), analyzed(&wrong).0.unwrap_err()] { assert_eq!(e, "SSL_CTX_set_cipher_list(\"NOSUCH-CIPHER\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)") }
        assert!(build_text(&text("")).is_ok());
    }
}

#[test]
fn proxy_settings_are_checked_before_those_of_uwsgi_and_grpc() {
    let location = |module: &str, pass: &str| format!("location /{module} {{ {module}_pass {pass}://127.0.0.1:1; {module}_ssl_verify on; }}");
    let (grpc, uwsgi, proxy) = (location("grpc", "grpcs"), location("uwsgi", "suwsgi"), location("proxy", "https"));
    for (locations, first) in [(format!("{grpc} {uwsgi} {proxy}"), "proxy"), (format!("{grpc} {uwsgi}"), "uwsgi"), (grpc.clone(), "grpc")] {
        let text = format!("http {{ server {{ listen 127.0.0.1:8080; {locations} }} }}");
        let error = format!("no {first}_ssl_trusted_certificate for {first}_ssl_verify");
        assert_eq!((build_text(&text).unwrap_err(), analyzed(&text).0.unwrap_err()), (error.clone(), error));
    }
}

struct Mapping {
    sizes: std::cell::RefCell<Vec<u64>>,
    held: std::rc::Rc<std::cell::Cell<usize>>,
    most: usize,
}

struct Held(std::rc::Rc<std::cell::Cell<usize>>);

impl Drop for Held {
    fn drop(&mut self) { self.0.set(self.0.get() - 1) }
}

impl Host for Mapping {
    fn root(&self) -> bool { crate::host::Os.root() }
    fn cpus(&self) -> usize { crate::host::Os.cpus() }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { crate::host::Os.cacheline() }
    fn hostname(&self) -> Option<String> { crate::host::Os.hostname() }
    fn user(&self, name: &str) -> std::io::Result<u32> { crate::host::Os.user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { crate::host::Os.group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> { crate::host::Os.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<std::net::IpAddr> { crate::host::Os.addrinfo(name) }
    fn trial_map(&self, size: u64) -> Result<Box<dyn std::any::Any>, String> {
        if self.held.get() == self.most { return Err("full".into()) }
        self.sizes.borrow_mut().push(size);
        self.held.set(self.held.get() + 1);
        Ok(Box::new(Held(self.held.clone())))
    }
    fn files(&self) -> &dyn crate::config::Files { &crate::disk::Disk }
}

#[test]
fn a_check_maps_each_zone_once_and_holds_them_together_until_it_ends() {
    let text = "events { }\nhttp {\nssl_ocsp_cache shared:c_o:1m;\nssl_session_cache shared:c_s:1m;\nlimit_req_zone $uri zone=c_l:2m rate=1r/s;\nproxy_cache_path c_cache keys_zone=c_k:3m;\nserver { listen 127.0.0.1:8080; ssl_session_cache shared:c_s:1m; }\n}\nstream {\nlimit_conn_zone $remote_addr zone=c_c:4m;\n}";
    let main = parse(text, Path::new("t.conf")).unwrap();
    let checked = |most: usize| {
        let host = Mapping { sizes: Default::default(), held: Default::default(), most };
        let error = check(&main, &std::env::temp_dir(), &host, Vec::new()).0.err().map(|r| r.error);
        assert_eq!(host.held.get(), 0);
        (host.sizes.take(), error)
    };
    let (mut sizes, error) = checked(usize::MAX);
    assert_eq!(error, None);
    sizes.sort();
    let mut expected = [crate::ocsp::memory(1 << 20), 1 << 20, 2 << 20, crate::cache::memory(3 << 20, 4096), 4 << 20];
    expected.sort();
    assert_eq!(sizes, expected);
    assert_eq!(checked(0), (Vec::new(), Some("full in t.conf:3".to_string())));
    let (sizes, error) = checked(4);
    assert!(sizes.len() == 4 && error.is_some_and(|e| e.starts_with("full")));
}

#[test]
fn a_trial_map_fails_as_a_zone_does_and_leaves_no_memory() {
    let size = (37 << 20) + 5 * 4096;
    let mapped = || std::fs::read_to_string("/proc/self/maps").unwrap().lines().filter(|l| {
        let (from, to) = l.split(' ').next().unwrap().split_once('-').unwrap();
        usize::from_str_radix(to, 16).unwrap() - usize::from_str_radix(from, 16).unwrap() == size
    }).count();
    let trial = crate::host::Os.trial_map(size as u64).unwrap();
    assert_eq!(mapped(), 1);
    drop(trial);
    assert_eq!(mapped(), 0);
    let huge = 1_000_000_000u64 << 20;
    assert_eq!(crate::host::Os.trial_map(huge).err(), crate::shm::zone("c_huge", huge).err());
}
