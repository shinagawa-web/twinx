use super::*;

pub(crate) struct Literals;

static NO_FILES: crate::config::tests::Mem = crate::config::tests::Mem(Vec::new());

impl Host for Literals {
    fn root(&self) -> bool { false }
    fn cpus(&self) -> usize { 1 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { None }
    fn user(&self, _: &str) -> std::io::Result<u32> { panic!("user") }
    fn group(&self, _: &str) -> std::io::Result<u32> { panic!("group") }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(host.parse().map_err(std::io::Error::other)?, port)])
    }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> { name.parse().into_iter().collect() }
    fn trial_map(&self, _: u64) -> Result<Box<dyn core::any::Any>, String> { panic!("trial_map") }
    fn files(&self) -> &dyn crate::config::Files { &NO_FILES }
}

#[test]
fn a_server_without_listen_takes_port_8000_when_not_root() {
    let main = crate::config::parse("events { }\nhttp { server { return 200; } }\n", Path::new("t.conf"), &NO_FILES).unwrap();
    let read = read(&main, Path::new("/p"), &Literals, None).unwrap_or_else(|r| panic!("{}", r.error)).config;
    let addr = Socket::from(SocketAddr::from(([0, 0, 0, 0], 8000)));
    assert_eq!((read.servers[0].listen.clone(), read.servers[0].sockets.clone()), (vec![addr.clone()], vec![(addr, false)]));
}

#[test]
fn the_last_stream_geo_map_or_split_clients_defines_a_name() {
    let main = crate::config::parse("events { }\nstream { geo $Pick { default geo; } map $remote_addr $pick { default map; } split_clients $remote_addr $other { * split; } geo $OTHER { default geo; } map $remote_addr $other { default map; } server { listen 5432; return $pick$other; } }\n", Path::new("t.conf"), &NO_FILES).unwrap();
    let read = read(&main, Path::new("/p"), &Literals, None).unwrap_or_else(|r| panic!("{}", r.error));
    assert_eq!(format!("{:?}", read.stream_maps), r#"["pick", "other"]"#);
}

#[test]
fn passes_are_recorded_by_directive() {
    let mut b = Builder { prefix: Path::new("/p"), host: &Literals, analysis: false, loading: false, unread: Vec::new(), unread_blocks: Default::default(), not_given: Vec::new(), partial: Vec::new(), notes: Default::default(), formats: HashMap::new(), format_names: HashMap::new(), logs: Default::default(), upstreams: HashMap::new(), upstream_names: HashMap::from([("grp".into(), "grp".into())]), zones: HashMap::new(), implicit: Default::default(), errors: Vec::new(), temp_paths: Vec::new(), location: "/l/".into(), location_no_uri: false, location_named: false, listens: HashMap::new(), ssl_zones: HashMap::new(), zone_clash: None, declared_zones: Vec::new(), limit_zones: Vec::new(), conn_zones: Vec::new(), ignored: Vec::new(), obsolete: Vec::new(), stream_logs: Default::default(), stream_maps: Vec::new(), stream_tables: Default::default(), stream_groups: Vec::new(), stream_group_names: HashMap::new(), stream_conn_zones: Vec::new(), streams: Vec::new(), mails: Vec::new(), resolvers: HashMap::new(), quic_keys: HashMap::new(), passes: HashMap::new(), limits: Default::default(), access_logs: HashMap::new(), error_logs: HashMap::new(), cert_caches: HashMap::new(), clients: Vec::new(), stream_clients: 0, names: crate::vars::Names::default(), set: Vec::new(), skips: Skips::new(), geoip: None, journal: Vec::new(), thread_pools: Vec::new(), later: Later::default(), raised_at_http_end: None, failed_at_http_end: false, sheet: None, before_http: 0, pass_ports: Default::default(), unknown_zones: Vec::new(), zero_zones: Vec::new(), ssl_on_in_http: false, block_end: String::new() };
    b.upstreams.insert("grp".into(), upstream::HttpUpstream::default());
    let directive = |target: &str| Directive { name: "x_pass".into(), args: vec![target.to_string()], block: None, at: "t.conf:1".into(), end: "t.conf:1".into() };
    let targets = [(PassModule::Proxy, "http://grp/a"), (PassModule::Proxy, "https://127.0.0.1:8081"), (PassModule::Proxy, "http://unix:/tmp/s:/x"), (PassModule::Proxy, "http://$host"), (PassModule::Grpc, "grpcs://127.0.0.1:8082"), (PassModule::Grpc, "$host"), (PassModule::Uwsgi, "suwsgi://127.0.0.1:8083"), (PassModule::Scgi, "127.0.0.1:8084"), (PassModule::Fastcgi, "127.0.0.1:9000"), (PassModule::Memcached, "127.0.0.1:11211")];
    let mut groups = Vec::new();
    for (module, target) in targets {
        let old = b.pass(module, target);
        let d = directive(target);
        let built = b.record_pass(module, &d);
        assert_eq!(format!("{built:?}"), format!("{old:?}"));
        let id = std::ptr::from_ref(&d) as usize;
        groups.push(b.passes[&id].group.clone());
        assert_eq!(format!("{:?}", b.default_redirect(&PassFacts::of(&built.unwrap()), target)), format!("{:?}", b.default_redirect(&PassFacts::of(&old.unwrap()), target)));
    }
    let implicit = |key: &str| PassGroup::Implicit(key.into());
    assert_eq!(groups, [PassGroup::Named("grp".into()), implicit("127.0.0.1:8081"), PassGroup::Unix(Addr::Unix(Path::new("/tmp/s").into())), PassGroup::Variable, implicit("127.0.0.1:8082"), PassGroup::Variable, implicit("127.0.0.1:8083"), implicit("127.0.0.1:8084"), implicit("127.0.0.1:9000"), implicit("127.0.0.1:11211")]);
    let errors = [(PassModule::Proxy, "ftp://x", "invalid URL prefix"), (PassModule::Proxy, "http://127.0.0.1:0", "invalid port in upstream \"127.0.0.1:0\""), (PassModule::Grpc, "127.0.0.1:1/x", "invalid host in upstream \"127.0.0.1:1/x\"")];
    for (module, target, error) in errors {
        assert_eq!(b.pass(module, target).unwrap_err(), error);
        assert_eq!(b.record_pass(module, &directive(target)).unwrap_err(), error);
    }
}

#[test]
fn configured_numbers_have_the_limits_of_64_bits() {
    for row in include_str!("../../tests/numbers.tsv").lines() {
        let (text, error) = row.split_once('\t').unwrap();
        let report = crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals);
        assert_eq!(report.error.map_or(String::new(), |e| e.message), error, "{text}");
    }
}

struct Alone;

impl Host for Alone {
    fn asks_system(&self) -> bool { false }
    fn only_checks(&self) -> bool { true }
    fn root(&self) -> bool { true }
    fn cpus(&self) -> usize { 1 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { None }
    fn user(&self, _: &str) -> std::io::Result<u32> { panic!("user") }
    fn group(&self, _: &str) -> std::io::Result<u32> { panic!("group") }
    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn addrinfo(&self, _: &str) -> Vec<IpAddr> { Vec::new() }
    fn trial_map(&self, _: u64) -> Result<Box<dyn core::any::Any>, String> { Ok(Box::new(())) }
    fn files(&self) -> &dyn crate::config::Files { &Nothing }
}

struct Nothing;

impl crate::config::Files for Nothing {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> { Err::<(Vec<u8>, ()), _>(format!("\"{}\" was not given", path.display())) }
    fn bytes(&self, _: &Path, _: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> { Err(crate::config::Unread::NotGiven) }
    fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> { Some(Vec::new()) }
    fn complete(&self) -> bool { false }
}

pub(super) fn checked_alone(text: &str) -> (Result<Checked, String>, Vec<String>) {
    let mut notes = crate::config::Notes::taking();
    let parsed = crate::config::read_noting(text, Path::new("t.conf"), Path::new("/p"), &Nothing, &mut notes).unwrap();
    let (checked, notes) = check(&parsed.directives, Path::new("/p"), &Alone, notes.into_vec());
    (checked.map_err(|r| r.error), notes.iter().map(ToString::to_string).collect())
}

#[test]
fn what_a_caller_without_files_or_dns_cannot_check_is_a_note() {
    let file = |directive: &str, path: &str| format!("file \"{path}\" in \"{directive}\" was not given");
    let host = |directive: &str, name: &str| format!("host \"{name}\" in \"{directive}\" cannot be looked up here");
    let cases = [
        ("load_module modules/a.so;", file("load_module", "/p/modules/a.so")),
        ("http { server { quic_host_key /k/host.key; } }", file("quic_host_key", "/k/host.key")),
        ("http { geoip_country /g/c.dat; }", file("geoip_country", "/g/c.dat")),
        ("http { server { location / { proxy_ssl_password_file /t/passwords; } } }", file("proxy_ssl_password_file", "/t/passwords")),
        ("http { server { location / { grpc_pass grpcs://127.0.0.1:9000; grpc_ssl_verify on; grpc_ssl_trusted_certificate /t/ca.pem; } } }", file("grpc_ssl_trusted_certificate", "/t/ca.pem")),
        ("stream { proxy_ssl_password_file /t/passwords; }", file("proxy_ssl_password_file", "/t/passwords")),
        ("stream { server { listen 5432; proxy_pass 127.0.0.1:5433; proxy_ssl on; proxy_ssl_verify on; proxy_ssl_trusted_certificate /t/ca.pem; } }", file("proxy_ssl_trusted_certificate", "/t/ca.pem")),
        ("http { geoip_city /g/c.dat utf8; }", file("geoip_city", "/g/c.dat")),
        ("http { geoip_org /g/o.dat; }", file("geoip_org", "/g/o.dat")),
        ("stream { geoip_country /g/c.dat; }", file("geoip_country", "/g/c.dat")),
        ("stream { geoip_city /g/c.dat; }", file("geoip_city", "/g/c.dat")),
        ("stream { geoip_org /g/o.dat; }", file("geoip_org", "/g/o.dat")),
        ("http { set_real_ip_from lb.example; }", host("set_real_ip_from", "lb.example")),
        ("stream { set_real_ip_from lb.example; }", host("set_real_ip_from", "lb.example")),
        ("mail { set_real_ip_from lb.example; }", host("set_real_ip_from", "lb.example")),
        ("mail { auth_http http://auth.example:9000/auth; }", host("auth_http", "auth.example")),
        ("mail { auth_http 127.0.0.1:9000; server { listen mx.example:25; } }", host("listen", "mx.example")),
        ("stream { server { listen db.example:5432; return x; } }", host("listen", "db.example")),
        ("stream { server { listen 127.0.0.1:5432; proxy_pass db.example:5432; } }", host("proxy_pass", "db.example")),
        ("stream { upstream u { server db.example:5432; } }", host("server", "db.example")),
        ("http { server { location / { fastcgi_pass php.example:9000; } } }", host("fastcgi_pass", "php.example")),
        ("http { server { location / { grpc_pass grpc://g.example:9000; } } }", host("grpc_pass", "g.example")),
        ("error_log syslog:server=logs.example;", host("syslog:server", "logs.example")),
        ("user www staff;", "user \"www\" and group \"staff\" cannot be looked up here".to_string()),
        ("worker_processes auto; worker_cpu_affinity 01 10 11;", "the number of \"worker_cpu_affinity\" masks, the number of CPUs is not known here".to_string()),
    ];
    for (text, what) in cases {
        let want = [format!("t.conf:1: not checked: {what}")];
        let unchecked = |notes: Vec<String>| notes.into_iter().filter(|n| n.contains(": not checked: ")).collect::<Vec<_>>();
        let (checked, notes) = checked_alone(&format!("{text}\nevents {{ }}\n"));
        assert_eq!(checked.map(|c| c.warnings), Ok(Vec::new()), "{text}");
        assert_eq!(unchecked(notes), want, "{text}");
        let (checked, notes) = checked_alone(&format!("{text}\nevents {{ }}\nworker_priority x;\n"));
        assert_eq!(checked.map(|c| c.warnings), Err("\"worker_priority\" directive invalid number in t.conf:3".to_string()), "{text}");
        assert_eq!(unchecked(notes), want, "{text}");
    }
}

#[test]
fn a_name_that_is_not_looked_up_causes_no_false_error_and_hides_none() {
    let error = |text: &str| checked_alone(&format!("{text}\nevents {{ }}\n")).0.map(|c| c.conflicts).map_err(|e| e.split(" in t.conf").next().unwrap_or_default().to_string());
    for text in [
        "mail { auth_http 127.0.0.1:9000; server { listen a.example:25; } server { listen b.example:25; } server { listen 25; } }",
        "stream { server { listen a.example:53; listen b.example:53; listen 53; return x; } }",
        "http { server { listen a.example:80 default_server; } server { listen b.example:80 default_server; } server { listen 80 default_server; } }",
    ] {
        assert_eq!(error(text), Ok(Vec::new()), "{text}");
    }
    assert_eq!(error("http { set_real_ip_from 1/8; }"), Err("host not found in set_real_ip_from \"1/8\"".into()));
    assert_eq!(error("http { geoip_country /g/c.dat latin1; }"), Err("invalid parameter \"latin1\"".into()));
    assert_eq!(error("stream { upstream u { server db.example:0; } }"), Err("invalid port in upstream \"db.example:0\"".into()));
}

#[test]
fn loading_resolves_the_names_that_offline_leaves() {
    let said = |r: crate::report::Report| (r.error.map(|e| (e.message, e.at.map_or(0, |a| a.1))), r.notes.iter().filter(|n| n.what.ends_with("\" not resolved")).count());
    let cases = [
        ("server {\nlisten a.invalid:8080;\n}\n", "host not found in \"a.invalid:8080\" of the \"listen\" directive", 2, 1),
        ("upstream u {\nserver b.invalid;\n}\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pass http://u;\n}\n}\n", "host not found in upstream \"b.invalid\"", 2, 1),
        ("events { }\nhttp {\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pass http://c.invalid:8081/x;\n}\n}\n}\n", "host not found in upstream \"c.invalid\"", 6, 1),
        ("events { }\nhttp {\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nfastcgi_pass d.invalid:9000;\n}\n}\n}\n", "host not found in upstream \"d.invalid\"", 6, 0),
        ("events { } stream {\nserver {\nlisten 127.0.0.1:8081;\nproxy_pass f.invalid:9000;\n}\n}\n", "host not found in upstream \"f.invalid\"", 4, 0),
        ("events { } stream {\nserver {\nlisten e.invalid:8081;\nreturn x;\n}\n}\n", "host not found in \"e.invalid:8081\" of the \"listen\" directive", 3, 0),
        ("server {\nlisten g.invalid:8080-8090;\n}\n", "host not found in \"g.invalid:8080-8090\" of the \"listen\" directive", 2, 1),
        ("events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten h.invalid:8143;\nprotocol imap;\n}\n}\n", "host not found in \"h.invalid:8143\" of the \"listen\" directive", 4, 0),
        ("events { } mail {\nauth_http http://i.invalid:9000/auth;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n", "host not found in auth_http \"i.invalid:9000/auth\"", 2, 0),
        ("server {\nlisten 127.0.0.1:8080;\naccess_log syslog:server=j.invalid:5140;\n}\n", "host not found in syslog server \"j.invalid:5140\"", 3, 0),
        ("events { }\nerror_log syslog:server=k.invalid,tag=t;\n", "host not found in syslog server \"k.invalid\"", 2, 0),
        ("events { } stream {\nlog_format s '$status';\nserver {\nlisten 127.0.0.1:8081;\nreturn x;\naccess_log syslog:server=l.invalid s;\n}\n}\n", "host not found in syslog server \"l.invalid\"", 6, 0),
        ("events { } mail {\nauth_http 127.0.0.1:1;\nerror_log syslog:server=m.invalid;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n", "host not found in syslog server \"m.invalid\"", 3, 0),
        ("events { } mail {\nserver {\nlisten n.invalid:8143;\nprotocol imap;\nauth_http o.invalid/auth;\n}\n}\n", "host not found in \"n.invalid:8143\" of the \"listen\" directive", 3, 0),
        ("events { } mail {\nserver {\nauth_http p.invalid/auth;\nlisten q.invalid:8143;\nprotocol imap;\n}\n}\n", "host not found in auth_http \"p.invalid/auth\"", 3, 0),
        ("events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten r.invalid:8143;\nerror_log syslog:server=s.invalid;\nprotocol imap;\n}\n}\n", "host not found in \"r.invalid:8143\" of the \"listen\" directive", 4, 0),
        ("events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nerror_log syslog:server=t.invalid;\nlisten u.invalid:8143;\nprotocol imap;\n}\n}\n", "host not found in syslog server \"t.invalid\"", 4, 0),
    ];
    for (text, error, line, noted) in cases {
        let offline = crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals);
        assert_eq!(said(offline), (None, noted), "{text}");
        let loading = crate::report::check_loading(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals, &mut |_: ssl::Load, _: &str| Ok(()));
        assert_eq!(said(loading), (Some((error.to_string(), line)), 0), "{text}");
    }
    let resolved = "upstream u {\nserver 127.0.0.1:1;\n}\nserver {\nlisten 127.0.0.1:8080;\nlocation / {\nproxy_pass http://u;\n}\nlocation /f {\nfastcgi_pass 127.0.0.1:9000;\n}\n}\n";
    assert_eq!(said(crate::report::check_loading(resolved.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals, &mut |_: ssl::Load, _: &str| Ok(()))), (None, 0));
    let unix = [
        "events { }\nerror_log syslog:server=unix:/dev/log;\n",
        "server {\nlisten 127.0.0.1:8080;\naccess_log syslog:server=UNIX:/var/run/log.sock;\n}\n",
        "events { } mail {\nauth_http unix:/run/auth.sock:/auth;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n",
    ];
    for text in unix {
        let offline = crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals);
        let loading = crate::report::check_loading(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals, &mut |_: ssl::Load, _: &str| Ok(()));
        for r in [offline, loading] {
            assert_eq!(r.error.map(|e| e.message), None, "{text}");
            assert!(!r.notes.iter().any(|n| n.to_string().contains("unix")), "{text}");
        }
    }
    let long = format!("/{}", "a".repeat(107));
    let refused = [
        ("events { }\nerror_log syslog:server=unix:;\n".to_string(), "no path in the unix domain socket in syslog server \"unix:\"".to_string(), 2),
        (format!("events {{ }}\nerror_log syslog:server=unix:{long};\n"), format!("too long path in the unix domain socket in syslog server \"unix:{long}\""), 2),
        ("events { } mail {\nauth_http unix:;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n".to_string(), "no path in the unix domain socket in auth_http \"unix:\"".to_string(), 2),
        (format!("events {{ }} mail {{\nauth_http unix:{long}:/auth;\nserver {{\nlisten 127.0.0.1:8143;\nprotocol imap;\n}}\n}}\n"), format!("too long path in the unix domain socket in auth_http \"unix:{long}:/auth\""), 2),
        ("server {\nlisten unix:;\n}\n".to_string(), "no path in the unix domain socket in \"unix:\" of the \"listen\" directive".to_string(), 2),
        (format!("events {{ }} stream {{\nserver {{\nlisten unix:{long};\nreturn x;\n}}\n}}\n"), format!("too long path in the unix domain socket in \"unix:{long}\" of the \"listen\" directive"), 3),
        ("events { } mail {\nauth_http 127.0.0.1:1;\nserver {\nlisten unix:;\nprotocol imap;\n}\n}\n".to_string(), "no path in the unix domain socket in \"unix:\" of the \"listen\" directive".to_string(), 4),
    ];
    for (text, error, line) in refused {
        let offline = crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals);
        let loading = crate::report::check_loading(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals, &mut |_: ssl::Load, _: &str| Ok(()));
        for r in [offline, loading] { assert_eq!(said(r).0, Some((error.clone(), line)), "{text}"); }
    }
    let ipv6 = "events { } mail {\nauth_http http://[::1]/auth;\nserver {\nlisten 127.0.0.1:8143;\nprotocol imap;\n}\n}\n";
    assert_eq!(said(crate::report::check_loading(ipv6.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals, &mut |_: ssl::Load, _: &str| Ok(()))), (None, 0));
}

#[test]
fn an_include_without_a_given_file_is_a_note() {
    let (checked, notes) = checked_alone("events { }\ninclude conf.d/*.conf;\ninclude a.conf;\n");
    assert!(checked.is_ok());
    assert_eq!(notes, ["t.conf:2: include \"/p/conf.d/*.conf\" not read: no matching file was given", "t.conf:3: include \"/p/a.conf\" not read: \"/p/a.conf\" was not given"]);
}

struct Counted<'a>(usize, &'a std::cell::Cell<usize>);

impl PartialEq for Counted<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.1.set(self.1.get() + 1);
        self.0 == other.0
    }
}

impl Eq for Counted<'_> {}

impl std::hash::Hash for Counted<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state)
    }
}

#[test]
fn servers_are_grouped_by_address_without_comparing_all_pairs() {
    let (n, compared) = (4000, std::cell::Cell::new(0));
    let servers: Vec<Vec<Counted>> = (0..n).map(|i| [i, n, i].map(|a| Counted(a, &compared)).into()).collect();
    let grouped: Vec<(usize, Vec<usize>)> = by_address(servers.iter().map(|s| &s[..])).into_iter().map(|(a, on)| (a.0, on)).collect();
    assert!(compared.get() < 100 * n, "{} comparisons for {n} servers", compared.get());
    assert_eq!(grouped[..3], [(0, vec![0]), (n, (0..n).collect()), (1, vec![1])]);
    assert_eq!(grouped.len(), n + 1);
}

pub(super) fn at_minor(minor: &str) -> Option<&'static crate::nginx_version::NginxVersion> {
    Some(crate::nginx_version::NginxVersion::find(minor).unwrap())
}

fn args(line: &str) -> Vec<String> {
    line.split(' ').map(String::from).collect()
}

#[test]
fn upstream_server_resolve_and_service_are_parameters_from_1_27() {
    use crate::nginx_version::with;
    let http = |line: &str| upstream::http_peer(&Literals, &args(line), true).map(|(r, _)| r.is_some());
    let stream = |line: &str| stream::stream_peer(&Literals, &args(line)).map(|r| r.is_ok());
    assert_eq!(with(at_minor("1.26"), || http("backend.example:80 resolve")), Err("invalid parameter \"resolve\"".into()));
    assert_eq!(with(at_minor("1.26"), || http("backend.example service=http resolve")), Err("invalid parameter \"service=http\"".into()));
    assert_eq!(with(at_minor("1.27"), || http("backend.example:80 resolve")), Ok(true));
    assert_eq!(with(at_minor("1.26"), || stream("backend.example:80 resolve").map(|_| ())), Err("invalid parameter \"resolve\"".into()));
    assert_eq!(with(at_minor("1.26"), || stream("backend.example service=http resolve").map(|_| ())), Err("invalid parameter \"service=http\"".into()));
    assert!(with(at_minor("1.27"), || stream("backend.example:80 resolve")).is_ok());
}

#[test]
fn upstream_server_resolve_without_port_uses_port_80() {
    use crate::nginx_version::with;
    let http = |line: &str| upstream::http_peer(&Literals, &args(line), true).map(|(r, _)| r.map(|(name, port, _)| (name, port)));
    assert_eq!(with(at_minor("1.27"), || http("backend.example resolve")), Ok(Some(("backend.example".into(), 80))));
    assert_eq!(with(at_minor("1.27"), || http("backend.example:8080 resolve")), Ok(Some(("backend.example".into(), 8080))));
}

#[test]
fn upstream_server_unix_prefix_with_resolve_matches_in_any_case() {
    use crate::nginx_version::with;
    let http = |line: &str| upstream::http_peer(&Literals, &args(line), true).map(|(r, p)| (r.is_some(), p[0].addr.clone()));
    let lower = with(at_minor("1.27"), || http("unix:/tmp/a.sock resolve"));
    assert_eq!(lower, Ok((false, Addr::Unix(Path::new("/tmp/a.sock").into()))));
    assert_eq!(with(at_minor("1.27"), || http("UNIX:/tmp/a.sock resolve")), lower);
}

#[test]
fn upstream_server_drain_and_route_are_parameters_from_1_29() {
    use crate::nginx_version::with;
    let peer = |line: &str| upstream::peer(&Literals, &args(line), true).map(|p| (p.drain, p.route));
    assert_eq!(with(at_minor("1.28"), || peer("127.0.0.1:80 drain")), Err("invalid parameter \"drain\"".into()));
    assert_eq!(with(at_minor("1.28"), || peer("127.0.0.1:80 route=a")), Err("invalid parameter \"route=a\"".into()));
    assert_eq!(with(at_minor("1.29"), || peer("127.0.0.1:80 drain")), Ok((true, None)));
    assert_eq!(with(at_minor("1.29"), || peer("127.0.0.1:80 route=a")), Ok((false, Some("a".into()))));
}

#[test]
fn upstream_server_route_must_be_1_to_32_bytes() {
    use crate::nginx_version::with;
    let peer = |line: &str| upstream::peer(&Literals, &args(line), true).map(|p| p.route);
    let long = format!("127.0.0.1:80 route={}", "a".repeat(33));
    assert_eq!(with(at_minor("1.29"), || peer("127.0.0.1:80 route=")), Err("route is empty".into()));
    assert_eq!(with(at_minor("1.29"), || peer(&long)), Err("route is longer than 32".into()));
    assert_eq!(with(at_minor("1.29"), || peer(&format!("127.0.0.1:80 route={}", "a".repeat(32)))), Ok(Some("a".repeat(32))));
    assert_eq!(with(at_minor("1.28"), || peer("127.0.0.1:80 route=")), Err("invalid parameter \"route=\"".into()));
}

#[test]
fn upstream_server_unix_paths_are_refused_as_nginx_refuses_them() {
    let long = format!("unix:/{}", "a".repeat(107));
    let peer = |line: &str| upstream::peer(&Literals, &args(line), true).map(|p| p.addr.to_string());
    assert_eq!(peer("unix:"), Err("no path in the unix domain socket in upstream \"unix:\"".into()));
    assert_eq!(peer(&long), Err(format!("too long path in the unix domain socket in upstream \"{long}\"")));
    assert!(peer(&long[..long.len() - 1]).is_ok());
}

#[test]
fn upstream_keepalive_0_is_accepted_from_1_29() {
    use crate::nginx_version::with;
    let block = [crate::config::Directive { name: "keepalive".into(), args: vec!["0".into()], block: None, at: "t.conf:3".into(), end: String::new() }];
    assert_eq!(with(at_minor("1.28"), || upstream::upstream_keepalive(&block).map(|k| k.is_some())), Err("invalid value \"0\" in \"keepalive\" directive in t.conf:3".into()));
    assert_eq!(with(at_minor("1.29"), || upstream::upstream_keepalive(&block).map(|k| k.is_some())), Ok(false));
}

#[test]
fn stream_proxy_ssl_files_are_read_with_proxy_ssl_on_in_nginx_order_at_every_edge_minor() {
    use crate::nginx_version::with;
    let file = |directive: &str, path: &str| format!("t.conf:1: not checked: file \"{path}\" in \"{directive}\" was not given");
    let unchecked = |minor: &str, server: &str| {
        let (checked, notes) = with(at_minor(minor), || checked_alone(&format!("events {{ }} stream {{ server {{ listen 5432; proxy_pass 127.0.0.1:5433; {server} }} }}")));
        (checked.err(), notes.into_iter().filter(|n| n.contains(": not checked: ")).collect::<Vec<_>>())
    };
    let pair = "proxy_ssl_certificate /t/c.pem; proxy_ssl_certificate_key /t/c.key;";
    let cas = "proxy_ssl_verify on; proxy_ssl_trusted_certificate /t/ca.pem; proxy_ssl_crl /t/crl.pem;";
    let both = vec![file("proxy_ssl_certificate", "/t/c.pem"), file("proxy_ssl_certificate_key", "/t/c.key")];
    let all = [both.clone(), vec![file("proxy_ssl_trusted_certificate", "/t/ca.pem"), file("proxy_ssl_crl", "/t/crl.pem")]].concat();
    for minor in ["1.18", "1.20", "1.21", "1.31"] {
        assert_eq!(unchecked(minor, &format!("proxy_ssl on; {pair} {cas}")), (None, all.clone()), "{minor}");
        assert_eq!(unchecked(minor, &format!("{pair} {cas}")), (None, Vec::new()), "{minor}");
        assert_eq!(unchecked(minor, &format!("proxy_ssl on; {pair} proxy_ssl_trusted_certificate /t/ca.pem;")), (None, both.clone()), "{minor}");
        let early = ["1.18", "1.20"].contains(&minor);
        let (error, notes) = unchecked(minor, &format!("proxy_ssl on; proxy_ssl_ciphers NOSUCH-CIPHER; {pair}"));
        assert!(error.as_deref().is_some_and(|e| e.contains("NOSUCH-CIPHER")), "{minor}: {error:?}");
        assert_eq!(notes, if early { both.clone() } else { Vec::new() }, "{minor}");
    }
}

#[test]
fn proxy_ssl_certificate_takes_variables_from_1_21() {
    use crate::nginx_version::with;
    let conf = "events {} http { server { listen 8080; location / { proxy_pass https://127.0.0.1:9; proxy_ssl_certificate $nope; proxy_ssl_certificate_key k.pem; } } }";
    let error = |minor: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    assert_eq!(error("1.20"), None);
    assert!(error("1.21").is_some_and(|e| e.contains("nope")));
}

#[test]
fn predicate_locations_are_read_from_1_31() {
    use crate::nginx_version::with;
    let conf = |inner: &str| format!("events {{}} http {{ map $arg_a $p {{ 1 1; }} server {{ listen 8080; {inner} }} }}");
    let error = |minor: &str, inner: &str| with(at_minor(minor), || checked_alone(&conf(inner)).0.err());
    let predicate = |minor: &str| with(at_minor(minor), || matches!(crate::location::location(&["$p".into()]).unwrap().0, crate::location::Match::Predicate(_)));
    assert!(!predicate("1.30") && predicate("1.31"));
    assert_eq!(error("1.31", "location $nope { }"), Some("unknown \"nope\" variable".into()));
    assert_eq!(error("1.30", "location $nope { }"), None);
    assert_eq!(error("1.31", "location $1 { }"), Some("unknown \"1\" variable".into()));
    assert_eq!(error("1.31", "location ~ (.) { location $12 { } }"), Some("unknown \"12\" variable".into()));
    assert_eq!(error("1.30", "location $1 { }"), None);
    assert_eq!(error("1.31", "location $ { }"), Some("invalid variable name \"$\" in t.conf:1".into()));
    assert_eq!(error("1.31", "location /a/ { location $p { location /b/ { } } }"), None);
    assert_eq!(error("1.30", "location /a/ { location $p { } }"), Some("location \"$p\" is outside location \"/a/\" in t.conf:1".into()));
    assert_eq!(error("1.31", "location $p { location @n { } }"), Some("named location \"@n\" can be on the server level only in t.conf:1".into()));
    assert_eq!(error("1.31", "location $p { } location $p { }"), None);
    assert_eq!(error("1.30", "location $p { } location $p { }"), Some("duplicate location \"$p\" in t.conf:1".into()));
    assert_eq!(error("1.31", "location $p { proxy_pass http://127.0.0.1:8081/x; }"), Some("\"proxy_pass\" cannot have URI part in location given by regular expression, or inside predicate location, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block in t.conf:1".into()));
    assert_eq!(error("1.31", "location $p { proxy_pass http://127.0.0.1:8081; }"), None);
    assert_eq!(error("1.30", "location ~ x { proxy_pass http://127.0.0.1:8081/x; }"), Some("\"proxy_pass\" cannot have URI part in location given by regular expression, or inside named location, or inside \"if\" statement, or inside \"limit_except\" block in t.conf:1".into()));
}

#[test]
fn an_unknown_predicate_variable_is_reported_without_a_place_as_nginx_init_vars_does() {
    use crate::nginx_version::with;
    let conf = "events {} http { map $arg_beta $beta { 1 1; } server { listen 8080; location $gamma { return 204; } } }";
    assert_eq!(with(at_minor("1.31"), || checked_alone(conf).0.err()), Some("unknown \"gamma\" variable".into()));
}

#[test]
fn buffer_sizes_refuse_0_from_1_31() {
    use crate::nginx_version::with;
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    let http = |inner: &str| format!("events {{}} http {{ server {{ listen 8080; location / {{ {inner} }} }} }}");
    for line in ["client_body_buffer_size 0;", "proxy_buffer_size 0k;", "fastcgi_buffer_size 0;", "subrequest_output_buffer_size 0m;"] {
        let name = line.split(' ').next().unwrap();
        assert_eq!(error("1.30", &http(line)), None, "{line}");
        assert_eq!(error("1.31", &http(line)), Some(format!("\"{name}\" directive value must be nonzero in t.conf:1")), "{line}");
    }
    assert_eq!(error("1.31", &http("client_body_buffer_size 1;")), None);
    assert_eq!(error("1.31", "events {} http { client_header_buffer_size 0; server { listen 8080; } }"), Some("\"client_header_buffer_size\" directive value must be nonzero in t.conf:1".into()));
    let stream = |line: &str| format!("events {{}} stream {{ server {{ listen 8080; {line} proxy_pass 127.0.0.1:8081; }} }}");
    assert_eq!(error("1.30", &stream("preread_buffer_size 0;")), None);
    assert_eq!(error("1.31", &stream("preread_buffer_size 0;")), Some("\"preread_buffer_size\" directive value must be nonzero in t.conf:1".into()));
    assert_eq!(error("1.31", &stream("proxy_buffer_size 0;")), Some("\"proxy_buffer_size\" directive value must be nonzero in t.conf:1".into()));
}

#[test]
fn proxy_protocol_v2_is_a_value_from_1_31() {
    use crate::nginx_version::with;
    let pp = |value: &str| crate::units::proxy_protocol(&crate::config::Directive { name: "proxy_protocol".into(), args: vec![value.into()], block: None, at: "t.conf:3".into(), end: String::new() });
    assert_eq!(with(at_minor("1.30"), || pp("v2")), Err("invalid value \"v2\" in \"proxy_protocol\" directive, it must be \"on\" or \"off\"".into()));
    assert_eq!(with(at_minor("1.30"), || pp("on")), Ok(true));
    assert_eq!(with(at_minor("1.31"), || pp("v2")), Ok(true));
    assert_eq!(with(at_minor("1.31"), || pp("OFF")), Ok(false));
    assert_eq!(with(at_minor("1.31"), || pp("v1")), Err("invalid value \"v1\"".into()));
}

#[test]
fn least_time_is_checked_from_1_31() {
    use crate::nginx_version::with;
    let http = |line: &str| format!("events {{}} http {{ upstream u {{ {line} server 127.0.0.1:1; }} server {{ listen 8080; location / {{ proxy_pass http://u; }} }} }}");
    let stream = |line: &str| format!("events {{}} stream {{ upstream u {{ {line} server 127.0.0.1:1; }} server {{ listen 8080; proxy_pass u; }} }}");
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    let notes = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).1);
    let warnings = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.map(|c| c.warnings).unwrap_or_default());
    let n = notes("1.31", &http("least_time header;"));
    assert!(n.iter().any(|n| n.contains("twinx's server does not run it")), "{n:?}");
    assert_eq!(error("1.31", &http("least_time header;")), None);
    assert_eq!(error("1.31", &http("least_time last_byte inflight;")), None);
    assert_eq!(error("1.31", &http("least_time connect;")), Some("invalid value \"connect\" in t.conf:1".into()));
    assert_eq!(error("1.31", &http("least_time header always;")), Some("invalid parameter \"always\" in t.conf:1".into()));
    assert_eq!(error("1.31", &http("least_time header; least_time header;")), Some("\"least_time\" directive is duplicate in t.conf:1".into()));
    assert!(warnings("1.31", &http("least_conn; least_time header;")).iter().any(|n| n.contains("load balancing method redefined")));
    assert!(warnings("1.31", &stream("least_conn; least_time connect;")).iter().any(|n| n.contains("load balancing method redefined")));
    assert_eq!(error("1.30", &http("least_time connect;")), Some("unknown directive \"least_time\" in t.conf:1".into()));
    assert_eq!(error("1.31", &stream("least_time first_byte inflight;")), None);
    assert_eq!(error("1.31", &stream("least_time header;")), Some("invalid value \"header\" in t.conf:1".into()));
    assert_eq!(error("1.30", &stream("least_time header;")), Some("unknown directive \"least_time\" in t.conf:1".into()));
}

#[test]
fn quic_listen_needs_a_certificate_from_1_25() {
    use crate::nginx_version::with;
    let checked = |minor: &str, inner: &str| with(at_minor(minor), || checked_alone(&format!("events {{}} http {{ server {{ listen 8443 quic; {inner} }} }}")));
    let what = "no \"ssl_certificate\" is defined for the \"listen ... quic\" directive";
    assert_eq!(checked("1.24", "").0.err(), Some("invalid parameter \"quic\" in t.conf:1".into()));
    assert!(checked("1.25", "").1.iter().any(|n| n.contains(what)));
    assert!(!checked("1.30", "ssl_reject_handshake on;").1.iter().any(|n| n.contains(what)));
}

#[test]
fn quic_and_tcp_on_one_address_have_their_own_default_server() {
    use crate::nginx_version::with;
    let notes = |servers: &str| with(at_minor("1.31"), || checked_alone(&format!("events {{}} http {{ {servers} }}")).1);
    let tls = "ssl_certificate a.crt; ssl_certificate_key a.key;";
    let ssl = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
    let quic = "no \"ssl_certificate\" is defined for the \"listen ... quic\" directive";
    let listed = notes(&format!("server {{ listen 8443 quic; ssl_reject_handshake on; }} server {{ listen 8443 ssl; {tls} }} server {{ listen 8443 ssl; }}"));
    assert!(!listed.iter().any(|n| n.contains(ssl) || n.contains(quic)), "{listed:?}");
    let listed = notes(&format!("server {{ listen 8443 quic; {tls} }} server {{ listen 8443 ssl; ssl_reject_handshake on; }} server {{ listen 8443 ssl; }}"));
    assert!(listed.iter().any(|n| n.contains(ssl)), "{listed:?}");
    let listed = notes(&format!("server {{ listen 8443 ssl; {tls} }} server {{ listen 8443 quic default_server; ssl_reject_handshake on; listen 8443 ssl; }} server {{ listen 8443 quic; }}"));
    assert!(listed.iter().any(|n| n.contains(quic)) && !listed.iter().any(|n| n.contains(ssl)), "{listed:?}");
}

#[test]
fn tcp_certificate_is_refused_with_a_quic_listen_on_the_address() {
    use crate::nginx_version::with;
    let text = "events {}\nhttp {\nserver {\nlisten 8443 ssl;\n}\nserver {\nlisten 8443 ssl;\nlisten 8443 quic;\nssl_reject_handshake on;\n}\n}\n";
    let refused = |minor: &str| with(at_minor(minor), || crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals).error.map(|e| (e.message, e.at)));
    let want = Some(("no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive".to_string(), Some(("t.conf".to_string(), 3))));
    assert_eq!(refused("1.25"), want);
    assert_eq!(refused("1.31"), want);
}

#[test]
fn conflicting_names_are_not_reported_after_a_missing_certificate() {
    use crate::nginx_version::with;
    let conflicts = |servers: &str| {
        let text = format!("events {{}}\nhttp {{\n{servers}\n}}\n");
        let report = with(at_minor("1.30"), || crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals));
        (report.refused, report.conflicts.len())
    };
    assert_eq!(conflicts("server { listen 8443 ssl; } server { listen 8443 ssl; ssl_reject_handshake on; }"), (true, 0));
    assert_eq!(conflicts("server { listen 8443 quic; } server { listen 8443 quic; }"), (true, 0));
    assert_eq!(conflicts("server { listen 8443 ssl; } server { listen 8080; } server { listen 8080; }"), (true, 0));
    assert_eq!(conflicts("server { listen 8443 ssl; ssl_reject_handshake on; } server { listen 8443 ssl; ssl_reject_handshake on; }"), (false, 1));
}

#[test]
fn json_set_is_checked_from_1_31() {
    use crate::nginx_version::with;
    let http = |lines: &str| format!("events {{}} http {{ {lines} server {{ listen 8080; return 200 $v; }} }}");
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    assert_eq!(error("1.31", &http("json_set $v $arg_data user.name;")), None);
    assert_eq!(error("1.31", &http("json_set $v $arg_data 'obj[\"a.b\"].c[2]';")), None);
    assert_eq!(error("1.31", &http("json_set $v $arg_data [0];")), None);
    assert_eq!(error("1.30", &http("json_set $v $arg_data user.name;")), Some("unknown directive \"json_set\" in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_set v $arg_data a;")), Some("invalid variable name \"v\" in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_set $v arg_data a;")), Some("invalid variable name \"arg_data\" in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_set $host $arg_data a; json_set $v $arg_data a;")), Some("the duplicate \"host\" variable in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_set $v $arg_data a; json_set $V $arg_data b;")), Some("json_set variable \"V\" is already defined in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_set $v $arg_data '';")), Some("empty json_set path in t.conf:1".into()));
    for bad in ["a..b", ".a", "a[x]", "a[0", "a.", "a[\"b\"]c", "a[\"\\q\"]", "$a"] {
        assert_eq!(error("1.31", &http(&format!("json_set $v $arg_data '{bad}';"))), Some(format!("invalid json_set path \"{bad}\" in t.conf:1")), "{bad}");
    }
}

#[test]
fn json_max_depth_is_checked_from_1_31() {
    use crate::nginx_version::with;
    let http = |lines: &str| format!("events {{}} http {{ {lines} server {{ listen 8080; return 204; }} }}");
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    assert_eq!(error("1.31", &http("json_max_depth 256;")), None);
    assert_eq!(error("1.31", &http("json_max_depth 0;")), Some("value must be between 1 and 256 in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_max_depth 257;")), Some("value must be between 1 and 256 in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_max_depth deep;")), Some("\"json_max_depth\" directive invalid number in t.conf:1".into()));
    assert_eq!(error("1.31", &http("json_max_depth 8; json_max_depth 9;")), Some("\"json_max_depth\" directive is duplicate in t.conf:1".into()));
    assert_eq!(error("1.30", &http("json_max_depth 8;")), Some("unknown directive \"json_max_depth\" in t.conf:1".into()));
}

#[test]
fn a_directive_the_chosen_minor_lacks_is_refused_as_its_nginx_refuses() {
    use crate::nginx_version::with;
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    let http = |line: &str| format!("events {{}} http {{ server {{ listen 8080; {line} return 204; }} }}");
    let stream = |line: &str| format!("events {{}} stream {{ server {{ listen 8080; {line} proxy_pass 127.0.0.1:8081; }} }}");
    assert_eq!(error("1.28", &http("ssl_certificate_compression on;")), Some("unknown directive \"ssl_certificate_compression\" in t.conf:1".into()));
    assert_eq!(error("1.18", &http("ssl_ocsp on;")), Some("unknown directive \"ssl_ocsp\" in t.conf:1".into()));
    assert_eq!(error("1.24", &stream("server_name a.example;")), Some("\"server_name\" directive is not allowed here in t.conf:1".into()));
    assert_eq!(error("1.25", &stream("server_name a.example;")), None);
    let warnings = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.map(|c| c.warnings));
    let suspicious = stream("server_name a.example/x;");
    for minor in ["1.18", "1.19", "1.20", "1.21", "1.22", "1.23", "1.24"] {
        assert_eq!(error(minor, &suspicious), Some("\"server_name\" directive is not allowed here in t.conf:1".into()), "{minor}");
    }
    for minor in ["1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"] {
        assert_eq!(warnings(minor, &suspicious), Ok(vec!["server name \"a.example/x\" has suspicious symbols in t.conf:1".to_string()]), "{minor}");
    }
    assert_eq!(error("1.30", &http("tunnel_pass;")), Some("unknown directive \"tunnel_pass\" in t.conf:1".into()));
    let (result, notes) = with(at_minor("1.31"), || checked_alone(&http("tunnel_pass;")));
    assert_eq!(result.err(), None);
    assert!(notes.iter().any(|n| n.contains("\"tunnel_pass\"")), "{notes:?}");
}

#[test]
fn json_set_source_and_path_keys_follow_nginx_1_31() {
    use crate::nginx_version::with;
    let http = |lines: &str| format!("events {{}} http {{ {lines} server {{ listen 8080; return 200 $v; }} }}");
    let error = |conf: &str| with(at_minor("1.31"), || checked_alone(conf).0.err());
    assert_eq!(error(&http("json_set $v $nosuch a;")), Some("unknown \"nosuch\" variable".into()));
    assert_eq!(error(&http("map $uri $body { default x; } json_set $v $body a;")), None);
    assert_eq!(error(&http("json_set $w $arg_data a; json_set $v $w b;")), None);
    assert_eq!(error(&http(r#"json_set $v $arg_data '["\ud83d\ude00"]';"#)), None);
    assert_eq!(error(&http(r#"json_set $v $arg_data '["\ud83d"]';"#)), Some(r#"invalid json_set path "["\ud83d"]" in t.conf:1"#.into()));
    assert_eq!(error(&http(r#"json_set $v $arg_data '["\ude00"]';"#)), Some(r#"invalid json_set path "["\ude00"]" in t.conf:1"#.into()));
    assert_eq!(error(&http(r#"json_set $v $arg_data '["\ud83d\u0041"]';"#)), Some(r#"invalid json_set path "["\ud83d\u0041"]" in t.conf:1"#.into()));
    let n = with(at_minor("1.31"), || checked_alone(&http("json_set $v $arg_data a;")).1);
    assert!(n.iter().any(|n| n.contains("\"json_set\" is accepted by nginx; twinx's server does not run it")), "{n:?}");
}

#[test]
fn stream_proxy_ssl_alpn_is_checked_from_1_31() {
    use crate::nginx_version::with;
    let stream = |line: &str| format!("events {{}} stream {{ server {{ listen 8080; proxy_pass 127.0.0.1:1; proxy_ssl on; {line} }} }}");
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    let notes = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).1);
    let long = "a".repeat(256);
    assert_eq!(error("1.31", &stream("proxy_ssl_alpn h2 http/1.1;")), None);
    assert!(notes("1.31", &stream("proxy_ssl_alpn h2;")).iter().any(|n| n.contains("twinx's server does not send it")));
    assert_eq!(error("1.31", &stream(&format!("proxy_ssl_alpn {};", "a".repeat(255)))), None);
    assert_eq!(error("1.31", &stream(&format!("proxy_ssl_alpn h2 {long};"))), Some("\"proxy_ssl_alpn\" directive protocol too long in t.conf:1".into()));
    assert_eq!(error("1.31", &stream(&format!("proxy_ssl_alpn ${long};"))).filter(|e| e.contains("too long")), None);
    assert_eq!(error("1.31", &stream("proxy_ssl_alpn h2; proxy_ssl_alpn h2;")), Some("\"proxy_ssl_alpn\" directive is duplicate in t.conf:1".into()));
    assert_eq!(error("1.30", &stream("proxy_ssl_alpn h2;")), Some("unknown directive \"proxy_ssl_alpn\" in t.conf:1".into()));
}

#[test]
fn tunnel_is_checked_from_1_31() {
    use crate::nginx_version::with;
    let http = |line: &str| format!("events {{}} http {{ resolver 127.0.0.1; server {{ listen 8080; {line} }} }}");
    let error = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.err());
    let notes = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).1);
    let warnings = |minor: &str, conf: &str| with(at_minor(minor), || checked_alone(conf).0.map(|c| c.warnings).unwrap_or_default());
    assert_eq!(error("1.31", &http("tunnel_pass;")), None);
    assert!(notes("1.31", &http("tunnel_pass;")).iter().any(|n| n.contains("twinx's server does not open tunnels")));
    assert_eq!(error("1.31", &http("location / { tunnel_pass 127.0.0.1:3128; }")), None);
    assert_eq!(error("1.31", &http("location / { if ($host) { tunnel_pass $host:443; } }")), None);
    assert_eq!(error("1.31", &http("tunnel_pass; tunnel_pass;")), Some("\"tunnel_pass\" directive is duplicate in t.conf:1".into()));
    assert_eq!(error("1.31", &http("tunnel_pass a b;")), Some("invalid number of arguments in \"tunnel_pass\" directive in t.conf:1".into()));
    assert_eq!(error("1.31", &http("tunnel_connect_timeout 5s; tunnel_read_timeout 1m; tunnel_send_timeout 30s; tunnel_next_upstream_timeout 0;")), None);
    assert_eq!(error("1.31", &http("tunnel_connect_timeout 5s; tunnel_connect_timeout 5s;")), Some("\"tunnel_connect_timeout\" directive is duplicate in t.conf:1".into()));
    assert!(error("1.31", &http("tunnel_read_timeout soon;")).is_some());
    assert_eq!(error("1.31", &http("tunnel_next_upstream error timeout; tunnel_next_upstream off;")), None);
    assert_eq!(error("1.31", &http("tunnel_next_upstream http_502;")), Some("invalid value \"http_502\" in t.conf:1".into()));
    assert_eq!(error("1.31", &http("tunnel_next_upstream_tries x;")), Some("\"tunnel_next_upstream_tries\" directive invalid number in t.conf:1".into()));
    assert_eq!(error("1.31", &http("tunnel_buffer_size 0;")), Some("\"tunnel_buffer_size\" directive value must be nonzero in t.conf:1".into()));
    assert_eq!(error("1.31", &http("tunnel_buffer_size 8k; tunnel_socket_rcvbuf 64k; tunnel_socket_sndbuf 64k; tunnel_socket_keepalive on; tunnel_bind 127.0.0.1;")), None);
    assert!(error("1.31", &http("tunnel_socket_keepalive maybe;")).is_some());
    assert!(warnings("1.31", &http("tunnel_send_lowat 4k;")).iter().any(|w| w.contains("\"tunnel_send_lowat\" is not supported, ignored")));
    assert_eq!(error("1.31", &http("location / { tunnel_bind 127.0.0.1 transparent; }")), None);
    assert_eq!(error("1.31", &format!("events {{}} http {{ tunnel_pass; server {{ listen 8080; }} }}")), Some("\"tunnel_pass\" directive is not allowed here in t.conf:1".into()));
    assert_eq!(error("1.30", &http("tunnel_pass;")), Some("unknown directive \"tunnel_pass\" in t.conf:1".into()));
    assert_eq!(error("1.30", &http("tunnel_buffer_size 8k;")), Some("unknown directive \"tunnel_buffer_size\" in t.conf:1".into()));
}

#[test]
fn stream_listen_ssl_is_checked_per_server_before_1_25() {
    use crate::nginx_version::with;
    let conf = |inner: &str| format!("events {{}} stream {{ server {{\nlisten 9443 ssl;\n{inner}\nreturn x;\n}} }}");
    let error = |minor: &str, inner: &str| with(at_minor(minor), || checked_alone(&conf(inner)).0.err());
    let listen = "the \"listen ... ssl\" directive in t.conf:2";
    assert_eq!(error("1.24", ""), Some(format!("no \"ssl_certificate\" is defined for {listen}")));
    assert_eq!(error("1.24", "ssl_certificate c.pem;"), Some(format!("no \"ssl_certificate_key\" is defined for {listen}")));
    assert_eq!(error("1.24", "ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_certificate d.pem;"), Some(format!("no \"ssl_certificate_key\" is defined for certificate \"d.pem\" and {listen}")));
    assert_eq!(error("1.25", "ssl_certificate c.pem;"), Some("no \"ssl_certificate_key\" is defined for certificate \"c.pem\"".into()));
    assert_eq!(error("1.25", ""), Some("no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive in t.conf:1".into()));
    let plain = "events {} stream { server { listen 9000; ssl_certificate c.pem; return x; } }";
    assert_eq!(with(at_minor("1.24"), || checked_alone(plain).0.err()), None);
    assert!(with(at_minor("1.25"), || checked_alone(plain).0.err()).is_some());
}

#[test]
fn a_bad_size_or_time_value_names_the_directive_as_nginx_does() {
    let http = |line: &str| format!("events {{}} http {{ server {{ listen 8080; {line} }} }}");
    let error = |conf: &str| checked_alone(conf).0.err();
    let invalid = |name: &str| Some(format!("\"{name}\" directive invalid value in t.conf:1"));
    assert_eq!(error(&http("client_max_body_size 10q;")), invalid("client_max_body_size"));
    assert_eq!(error(&http("client_body_buffer_size 1g;")), invalid("client_body_buffer_size"));
    assert_eq!(error(&http("send_timeout 1.5s;")), invalid("send_timeout"));
    assert_eq!(error(&http("keepalive_timeout 1x;")), invalid("keepalive_timeout"));
    assert_eq!(error("events {} stream { server { listen 9000; proxy_timeout 1.5s; proxy_pass 127.0.0.1:1; } }"), invalid("proxy_timeout"));
    assert_eq!(error("events {} mail { server { listen 2525; protocol smtp; smtp_client_buffer 4q; } }"), invalid("smtp_client_buffer"));
}

struct Resolving;

impl Host for Resolving {
    fn root(&self) -> bool { false }
    fn cpus(&self) -> usize { 1 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { None }
    fn user(&self, _: &str) -> std::io::Result<u32> { panic!("user") }
    fn group(&self, _: &str) -> std::io::Result<u32> { panic!("group") }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        let ips: &[[u8; 4]] = match host {
            "twice.example" => &[[127, 0, 0, 1], [127, 0, 0, 1]],
            "both.example" => &[[127, 0, 0, 1], [127, 0, 0, 2]],
            _ => return Literals.resolve(host, port),
        };
        Ok(ips.iter().map(|ip| SocketAddr::new(IpAddr::from(*ip), port)).collect())
    }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> { Literals.addrinfo(name) }
    fn trial_map(&self, _: u64) -> Result<Box<dyn core::any::Any>, String> { panic!("trial_map") }
    fn files(&self) -> &dyn crate::config::Files { &NO_FILES }
}

#[test]
fn listen_takes_every_resolved_address_and_drops_repeats_from_1_23() {
    use crate::nginx_version::with;
    let ports = |arg: &str| crate::listen::listen_ports(&Resolving, arg, false, 80).map(|a| a.iter().map(ToString::to_string).collect::<Vec<_>>());
    assert_eq!(with(at_minor("1.22"), || ports("twice.example:8080")), Ok(vec!["127.0.0.1:8080".to_string(), "127.0.0.1:8080".to_string()]));
    assert_eq!(with(at_minor("1.23"), || ports("twice.example:8080")), Ok(vec!["127.0.0.1:8080".to_string()]));
    for minor in ["1.22", "1.23"] {
        assert_eq!(with(at_minor(minor), || ports("both.example:8080")), Ok(vec!["127.0.0.1:8080".to_string(), "127.0.0.2:8080".to_string()]), "{minor}");
        assert_eq!(with(at_minor(minor), || ports("both.example:80-81")).map(|a| a.len()), Ok(4), "{minor}");
    }
    let stream = |arg: &str| {
        let d = crate::config::Directive { name: "server".into(), args: Vec::new(), block: Some(vec![
            crate::config::Directive { name: "listen".into(), args: vec![arg.into()], block: None, at: "t.conf:2".into(), end: String::new() },
        ]), at: "t.conf:1".into(), end: String::new() };
        stream::stream_server(&Resolving, &d, &HashSet::new(), &mut HashMap::new(), &mut Vec::new(), &mut Vec::new(), false).map(|s| s.listen.len())
    };
    assert_eq!(with(at_minor("1.22"), || stream("twice.example:9000")), Err("duplicate \"127.0.0.1:9000\" address and port pair in t.conf:2".into()));
    assert_eq!(with(at_minor("1.23"), || stream("twice.example:9000")), Ok(1));
    assert_eq!(with(at_minor("1.22"), || stream("both.example:9000")), Ok(2));
}

#[test]
fn offline_names_do_not_share_one_wildcard_address() {
    let error = |text: &str| crate::report::check(format!("{text}\nevents {{ }}\n").as_bytes(), Path::new("t.conf"), &NO_FILES, &Resolving).error.map(|e| e.message);
    for text in [
        "stream { server { listen a.example:53 bind; return x; } server { listen b.example:53 bind; return x; } }",
        "stream { server { listen a.example:53 default_server; return x; } server { listen 53 default_server; return x; } }",
        "http { server { listen a.example:80 backlog=10; } server { listen b.example:80 backlog=10; } }",
        "http { server { listen a.example:80 default_server; } server { listen 80 default_server; } }",
        "mail { auth_http 127.0.0.1:9000; server { listen a.example:25; listen 25; } }",
    ] {
        assert_eq!(error(text), None, "{text}");
    }
    assert_eq!(error("http { server { listen a.example:80; listen a.example:80; } }").map(|e| e.split(" in ").next().unwrap_or_default().to_string()), Some("a duplicate listen a.example:80".into()));
}

#[test]
fn listen_reads_ipv4_parts_with_leading_zeros_as_decimal() {
    let error = |text: &str| crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals).error.map(|e| e.message);
    assert_eq!(error("events { } http { server { listen 127.0.0.1:8080; listen 0127.0.0.1:8080; } }"), Some("a duplicate listen 127.0.0.1:8080".into()));
    assert_eq!(crate::addr::ip_literal("010.0.0.1"), Some(IpAddr::from([10, 0, 0, 1])));
    assert_eq!(crate::addr::name_stand_in("010.0.0.1"), None);
}

fn refusal(text: &str) -> String {
    checked_alone(text).0.map(drop).unwrap_err()
}

#[test]
fn a_limit_zone_declared_again_conflicts_in_size_or_is_already_bound() {
    let conf = |second: &str| format!("events {{ }}\nhttp {{\n    limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;\n    limit_req_zone $server_name zone=perip:{second} rate=100r/s;\n}}\n");
    assert_eq!(refusal(&conf("20m")), "the size 20971520 of shared memory zone \"perip\" conflicts with already declared size 10485760 in t.conf:4");
    assert_eq!(refusal(&conf("10m")), "limit_req_zone \"perip\" is already bound to key \"$binary_remote_addr\" in t.conf:4");
}

#[test]
fn a_limit_zone_never_declared_is_refused_without_a_place() {
    let text = "events { }\nhttp {\n    server {\n        listen 8080;\n        location /api/ { limit_req zone=api burst=5 nodelay; }\n    }\n}\n";
    assert_eq!(refusal(text), "zero size shared memory zone \"api\"");
}

#[test]
fn a_zone_never_sized_is_refused_after_a_later_error() {
    let text = "events { }\nhttp {\n    server {\n        listen 8080;\n        location /api/ { limit_req zone=api; }\n    }\n    server {\n        listen 8081;\n        client_max_body_size abc;\n    }\n}\n";
    assert_eq!(refusal(text), "\"client_max_body_size\" directive invalid value in t.conf:9");
    let stream = "events { }\nstream {\n    upstream u { zone z; server 127.0.0.1:1; }\n    server { listen 9000; limit_conn x 1; proxy_timeout abc; }\n}\n";
    assert_eq!(refusal(stream), "\"proxy_timeout\" directive invalid value in t.conf:4");
}

struct Accounts(bool);

impl Host for Accounts {
    fn root(&self) -> bool { self.0 }
    fn cpus(&self) -> usize { 1 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { None }
    fn user(&self, name: &str) -> std::io::Result<u32> { if name == "www" { Ok(33) } else { Err(std::io::Error::from_raw_os_error(0)) } }
    fn group(&self, name: &str) -> std::io::Result<u32> { if name == "www" { Ok(33) } else { Err(std::io::Error::from_raw_os_error(0)) } }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> { Literals.resolve(host, port) }
    fn addrinfo(&self, name: &str) -> Vec<IpAddr> { Literals.addrinfo(name) }
    fn trial_map(&self, _: u64) -> Result<Box<dyn core::any::Any>, String> { Ok(Box::new(())) }
    fn files(&self) -> &dyn crate::config::Files { &NO_FILES }
}

#[test]
fn check_as_root_looks_up_the_user_and_group_as_nginx_does() {
    let checked = |text: &str, host: &Accounts| {
        let mut notes = crate::config::Notes::taking();
        let parsed = crate::config::read_noting(text, Path::new("t.conf"), Path::new("/p"), &NO_FILES, &mut notes).unwrap();
        check(&parsed.directives, Path::new("/p"), host, notes.into_vec()).0.map(|_| ()).map_err(|r| r.error)
    };
    assert_eq!(checked("user deploybot;\nevents { }\n", &Accounts(true)), Err("getpwnam(\"deploybot\") failed in t.conf:1".into()));
    assert_eq!(checked("user www deploybot;\nevents { }\n", &Accounts(true)), Err("getgrnam(\"deploybot\") failed in t.conf:1".into()));
    assert_eq!(checked("user www;\nevents { }\n", &Accounts(true)), Ok(()));
    assert_eq!(checked("user deploybot;\nevents { }\n", &Accounts(false)), Ok(()));
}

#[test]
fn http_listen_on_a_name_resolved_twice_is_refused_before_1_23() {
    use crate::nginx_version::with;
    let error = |minor: &str, listen: &str| with(at_minor(minor), || crate::report::check_loading(format!("events {{ }} http {{ server {{ listen {listen}; }} }}\n").as_bytes(), Path::new("t.conf"), &NO_FILES, &Resolving, &mut |_: ssl::Load, _: &str| Ok(())).error.map(|e| e.message));
    for minor in ["1.18", "1.20", "1.22"] {
        assert_eq!(error(minor, "twice.example:8080"), Some("a duplicate listen 127.0.0.1:8080".into()), "{minor}");
        assert_eq!(error(minor, "twice.example:8080 backlog=10"), Some("a duplicate listen 127.0.0.1:8080".into()), "{minor}");
        assert_eq!(error(minor, "both.example:8080"), None, "{minor}");
    }
    for minor in ["1.23", "1.24"] {
        assert_eq!(error(minor, "twice.example:8080"), None, "{minor}");
        assert_eq!(error(minor, "twice.example:8080 backlog=10"), None, "{minor}");
    }
}

#[test]
fn mail_set_real_ip_from_warns_of_low_address_bits_from_1_19() {
    use crate::nginx_version::with;
    let conf = "events {}\nmail {\nauth_http 127.0.0.1:9001/auth;\nset_real_ip_from 10.0.0.1/8;\nserver { listen 8143; protocol imap; }\n}";
    let checked = |minor: &str| with(at_minor(minor), || checked_alone(conf).0.map(|c| c.warnings));
    assert_eq!(checked("1.18").err(), Some("\"set_real_ip_from\" directive is not allowed here in t.conf:4".into()));
    for minor in ["1.19", "1.31"] {
        let warnings = checked(minor).unwrap();
        assert!(warnings.iter().any(|w| w == "low address bits of 10.0.0.1/8 are meaningless in t.conf:4"), "{minor}: {warnings:?}");
    }
}

#[test]
fn stream_realip_and_access_warn_of_low_address_bits_at_every_minor() {
    use crate::nginx_version::with;
    let conf = "events {}\nstream {\nset_real_ip_from 10.20.0.1/16;\nserver { listen 9000;\nallow 192.168.2.1/24;\ndeny 2001:db8::1/64;\nallow 127.0.0.1;\nreturn x; }\n}";
    let low = |arg: &str, line: u32| format!("low address bits of {arg} are meaningless in t.conf:{line}");
    for minor in ["1.18", "1.24", "1.31"] {
        let warnings = with(at_minor(minor), || checked_alone(conf).0.map(|c| c.warnings)).unwrap();
        let found: Vec<_> = warnings.into_iter().filter(|w| w.starts_with("low address bits")).collect();
        assert_eq!(found, [low("10.20.0.1/16", 3), low("192.168.2.1/24", 5), low("2001:db8::1/64", 6)], "{minor}");
    }
}

#[test]
fn logs_without_arguments_are_refused_at_every_level() {
    let levels = [
        ("events { }\n", "", true, false),
        ("events { }\nhttp {\n", "}\n", true, true),
        ("events { }\nhttp {\nserver {\n", "}\n}\n", true, true),
        ("events { }\nhttp {\nserver {\nlocation / {\n", "}\n}\n}\n", true, true),
        ("events { }\nhttp {\nserver {\nlocation / {\nif ($host) {\n", "}\n}\n}\n}\n", false, true),
        ("events { }\nhttp {\nserver {\nlocation / {\nlimit_except GET {\n", "}\n}\n}\n}\n", false, true),
        ("events { }\nstream {\n", "}\n", true, true),
        ("events { }\nstream {\nserver {\n", "}\n}\n", true, true),
        ("events { }\nmail {\n", "}\n", true, false),
        ("events { }\nmail {\nserver {\n", "}\n}\n", true, false),
    ];
    for (open, close, error_log, access_log) in levels {
        for (name, allowed) in [("error_log", error_log), ("access_log", access_log)] {
            let line = open.lines().count() + 1;
            let want = if allowed { format!("invalid number of arguments in \"{name}\" directive in t.conf:{line}") } else { format!("\"{name}\" directive is not allowed here in t.conf:{line}") };
            assert_eq!(checked_alone(&format!("{open}{name} ;\n{close}")).0.err(), Some(want), "{open}{name}");
        }
    }
}

fn read_at(minor: &str, conf: &str) -> Read {
    let main = crate::config::parse(conf, Path::new("t.conf"), &NO_FILES).unwrap();
    crate::nginx_version::with(at_minor(minor), || read(&main, Path::new("/p"), &Literals, Some(&mut Vec::new()))).unwrap_or_else(|r| panic!("{}", r.error))
}

fn said(written: &[(&'static str, Written)]) -> Vec<String> {
    written.iter().map(|(name, w)| format!("{} {name} {}", w.at, w.value)).collect()
}

#[test]
fn stream_servers_keep_their_places_names_and_written_settings() {
    let read = read_at("1.31", r"events { }
stream {
ssl_preread on;
server {
listen 127.0.0.1:9000;
server_name A.test *.b.test .c.test d.* ~^e;
return $remote_addr;
}
server {
listen 127.0.0.1:9000 default_server;
listen 127.0.0.1:9000 udp default_server;
ssl_preread off;
proxy_pass 127.0.0.1:9001;
}
}
").stream;
    assert_eq!(read.iter().map(|s| s.at.as_str()).collect::<Vec<_>>(), ["t.conf:4", "t.conf:9"]);
    assert_eq!(read[0].names.iter().map(crate::explain::name).collect::<Vec<_>>(), ["a.test", "*.b.test", "c.test", "*.c.test", "d.*", "~^e"]);
    assert!(read[1].names.is_empty() && read[0].server.defaults_at.is_empty());
    let addr = Socket::from(SocketAddr::from(([127, 0, 0, 1], 9000)));
    assert_eq!(read[1].server.defaults_at, [((addr.clone(), false), "t.conf:10".to_string()), ((addr, true), "t.conf:11".to_string())]);
    assert_eq!(said(&read[0].written), ["t.conf:5 listen 127.0.0.1:9000", "t.conf:3 ssl_preread on", "t.conf:7 return $remote_addr"]);
    assert_eq!(said(&read[1].written), ["t.conf:10 listen 127.0.0.1:9000 default_server", "t.conf:11 listen 127.0.0.1:9000 udp default_server", "t.conf:12 ssl_preread off", "t.conf:13 proxy_pass 127.0.0.1:9001"]);
}

#[test]
fn mail_servers_keep_their_places_and_written_settings() {
    let read = read_at("1.31", r"events { }
mail {
auth_http 127.0.0.1:9000/a;
starttls off;
server {
listen 127.0.0.1:143;
}
server {
listen 127.0.0.1:2525;
protocol smtp;
auth_http 127.0.0.1:9000/b;
}
}
").mail;
    assert_eq!(read.iter().map(|s| s.at.as_str()).collect::<Vec<_>>(), ["t.conf:5", "t.conf:8"]);
    assert_eq!(said(&read[0].written), ["t.conf:6 listen 127.0.0.1:143", "t.conf:4 starttls off", "t.conf:3 auth_http 127.0.0.1:9000/a"]);
    assert_eq!(said(&read[1].written), ["t.conf:9 listen 127.0.0.1:2525", "t.conf:10 protocol smtp", "t.conf:4 starttls off", "t.conf:11 auth_http 127.0.0.1:9000/b"]);
}

#[test]
fn a_mail_server_lists_ssl_only_when_it_is_on() {
    let read = read_at("1.24", r"events { }
mail {
auth_http 127.0.0.1:9000;
ssl on;
ssl_certificate c;
ssl_certificate_key k;
server {
listen 127.0.0.1:143;
}
server {
listen 127.0.0.1:110;
ssl off;
}
}
").mail;
    assert_eq!(said(&read[0].written), ["t.conf:8 listen 127.0.0.1:143", "t.conf:4 ssl on", "t.conf:3 auth_http 127.0.0.1:9000"]);
    assert_eq!(said(&read[1].written), ["t.conf:11 listen 127.0.0.1:110", "t.conf:3 auth_http 127.0.0.1:9000"]);
}

#[test]
fn a_pass_without_a_port_is_refused_at_its_line() {
    let error = |lines: &str| checked_alone(&format!("events {{}}\nhttp {{\nserver {{\n{lines}\n}}\n}}\n")).0.err();
    for (lines, message) in [
        ("location / { fastcgi_pass 127.0.0.1; }", "no port in upstream \"127.0.0.1\" in t.conf:4"),
        ("location / { uwsgi_pass 127.0.0.1; }", "no port in upstream \"127.0.0.1\" in t.conf:4"),
        ("location / { scgi_pass 127.0.0.1; }", "no port in upstream \"127.0.0.1\" in t.conf:4"),
        ("location / { memcached_pass 127.0.0.1; }", "no port in upstream \"127.0.0.1\" in t.conf:4"),
        ("location / { grpc_pass 127.0.0.1; }", "no port in upstream \"127.0.0.1\" in t.conf:4"),
        ("location / { grpc_pass grpcs://[::1]; }", "no port in upstream \"[::1]\" in t.conf:4"),
        ("location / { fastcgi_pass localhost; }", "no port in upstream \"localhost\" in t.conf:4"),
        ("location / {\nfastcgi_pass a; }\nlocation /b { grpc_pass b; }", "no port in upstream \"a\" in t.conf:5"),
        ("location / { fastcgi_pass 127.0.0.1; }\nlocation /b { fastcgi_pass 127.0.0.1:9000; }", "no port in upstream \"127.0.0.1\" in t.conf:4"),
        ("location / { fastcgi_pass 127.0.0.1; }\nroot a; root b;", "\"root\" directive is duplicate in t.conf:5"),
        ("location / { fastcgi_pass unix:; }", "no path in the unix domain socket in upstream \"unix:\" in t.conf:4"),
    ] {
        assert_eq!(error(lines).as_deref(), Some(message), "{lines}");
    }
    assert_eq!(error("location / { fastcgi_pass 127.0.0.1:9000; }\nlocation /b { fastcgi_pass 127.0.0.1; }"), None);
    assert_eq!(error("location / { proxy_pass http://127.0.0.1; }\nlocation /b { grpc_pass 127.0.0.1; }"), None);
    assert_eq!(error("location / { fastcgi_pass u; }\n}\nupstream U {\nserver 127.0.0.1:9000;"), None);
    assert_eq!(error("location / { fastcgi_pass $host; }"), None);
}

#[test]
fn a_tunnel_pass_address_is_read() {
    let error = |to: &str| crate::nginx_version::with(at_minor("1.31"), || checked_alone(&format!("events {{}} http {{ upstream u {{ server 127.0.0.1:1; }} server {{ location / {{ tunnel_pass {to}; }} }} }}")).0.err());
    assert_eq!(error("127.0.0.1").as_deref(), Some("no port in upstream \"127.0.0.1\" in t.conf:1"));
    assert_eq!(error("http://a").as_deref(), Some("invalid host in upstream \"http://a\" in t.conf:1"));
    assert_eq!(error("127.0.0.1:99999").as_deref(), Some("invalid port in upstream \"127.0.0.1:99999\" in t.conf:1"));
    assert_eq!(error("u:1").as_deref(), Some("upstream \"u\" may not have port 1 in t.conf:1"));
    for to in ["u", "127.0.0.1:3128", "unix:/tmp/s", "$host"] { assert_eq!(error(to), None, "{to}") }
}

#[test]
fn a_proxy_pass_url_is_refused_as_nginx_refuses_it() {
    let error = |to: &str| checked_alone(&format!("events {{}} http {{ server {{ location / {{ proxy_pass {to}; }} }} }}")).0.err();
    for to in ["ftp://a", "127.0.0.1:1"] { assert_eq!(error(to).as_deref(), Some("invalid URL prefix in t.conf:1"), "{to}") }
    for to in ["http://unix:", "http://unix::/a", "https://unix:"] {
        assert_eq!(error(to), Some(format!("no path in the unix domain socket in upstream \"{}\" in t.conf:1", to.split_once("//").unwrap().1)), "{to}");
    }
    assert_eq!(error("http://unix:/tmp/s:/a"), None);
}

#[test]
fn an_invalid_listen_parameter_before_an_unknown_directive_is_refused_first() {
    use crate::nginx_version::with;
    let error = |minor: &str, block: &str, lines: &[&str]| {
        let text = format!("events {{ }}\n{block} {{ server {{\n{}\n}} }}\n", lines.join("\n"));
        with(at_minor(minor), || crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals)).error.map(|e| e.to_string())
    };
    let rows = [
        ("http", "listen 8443 quic;", "ssl_reject_handshake on;", "invalid parameter \"quic\""),
        ("http", "listen 8080 bogus;", "http2 on;", "invalid parameter \"bogus\""),
        ("http", "listen 8080 multipath;", "ssl_reject_handshake on;", "invalid parameter \"multipath\""),
        ("http", "listen 8080 backlog=x bogus;", "ssl_reject_handshake on;", "invalid backlog \"backlog=x\""),
        ("http", "listen 8080 so_keepalive=x;", "ssl_reject_handshake on;", "invalid so_keepalive value: \"x\""),
        ("http", "listen 99999 bogus;", "ssl_reject_handshake on;", "invalid port in \"99999\" of the \"listen\" directive"),
        ("http", "listen 8080 bogus;", "nosuch on;", "invalid parameter \"bogus\""),
        ("stream", "listen 8080 bogus;", "ssl_alpn h2;", "the invalid \"bogus\" parameter"),
        ("stream", "listen 8080 udp ssl;", "ssl_alpn h2;", "\"listen\" directive \"ssl\" parameter is incompatible with \"udp\""),
        ("mail", "listen 8080 bogus;", "max_errors 3;", "the invalid \"bogus\" parameter"),
    ];
    for (block, listen, unknown, refusal) in rows {
        let name = unknown.split(' ').next().unwrap();
        assert_eq!(error("1.18", block, &[listen, unknown]), Some(format!("{refusal} in t.conf:3")), "{listen} {unknown}");
        assert_eq!(error("1.18", block, &[unknown, listen]), Some(format!("unknown directive \"{name}\" in t.conf:3")), "{unknown} {listen}");
    }
    assert_eq!(error("1.18", "http", &["listen 8080 bogus;", "}", "server {", "ssl_reject_handshake on;"]), Some("invalid parameter \"bogus\" in t.conf:3".into()));
    assert_eq!(error("1.18", "http", &["listen 8080;", "ssl_reject_handshake on;"]), Some("unknown directive \"ssl_reject_handshake\" in t.conf:4".into()));
    assert_eq!(error("1.18", "http", &["listen 8443 quic; ssl_reject_handshake on;"]), Some("invalid parameter \"quic\" in t.conf:3".into()));
    assert_eq!(error("1.30", "http", &["nosuch on;", "listen 8080 bogus;"]), Some("unknown directive \"nosuch\" in t.conf:3".into()));
    assert_eq!(error("1.30", "http", &["listen 8080 backlog=x bogus;"]), Some("invalid backlog \"backlog=x\" in t.conf:3".into()));
}

#[test]
fn a_map_hash_error_is_ordered_with_the_refusals_around_it() {
    let error = |text: String| crate::report::check(text.as_bytes(), Path::new("t.conf"), &NO_FILES, &Literals).error.map(|e| e.to_string());
    let map = format!("map $uri $m {{\n/{} 1;\n}}", "a".repeat(100));
    let hash = Some("could not build map_hash, you should increase map_hash_bucket_size: 64".to_string());
    let listen = Some("invalid parameter \"bogus\" in t.conf:4".to_string());
    assert_eq!(error(format!("events {{ }}\nhttp {{\n{map}\nserver {{\nkeepalive_requests x;\n}}\n}}\n")), hash);
    assert_eq!(error(format!("events {{ }}\nhttp {{\n{map}\nserver {{\nlisten 8080 bogus;\n}}\n}}\n")), hash);
    assert_eq!(error(format!("events {{ }}\nhttp {{\n{map}\n}}\nstream {{\nserver {{\nlisten 8080 bogus;\n}}\n}}\n")), hash);
    assert_eq!(error(format!("events {{ }}\nhttp {{\nserver {{ listen 8080;\n}}\n{map}\nserver {{\nlisten 8081 bogus;\n}}\n}}\n")), hash);
    assert_eq!(error(format!("events {{ }}\nhttp {{\nserver {{\nlisten 8080 bogus;\n}}\n{map}\n}}\n")), listen);
}

#[test]
fn upstream_refusals_are_nginx_messages_at_nginx_lines() {
    use crate::nginx_version::with;
    let error = |minor: &str, lines: &str| {
        let conf = format!("events {{ }}\nhttp {{\nupstream b {{\n{lines}\n}}\nserver {{ listen 8080; location / {{ proxy_pass http://b; }} }}\n}}\n");
        with(at_minor(minor), || checked_alone(&conf).0.err())
    };
    let backup = |line: u32| Some(format!("balancing method does not support parameter \"backup\" in t.conf:{line}"));
    for minor in ["1.18", "1.31"] {
        assert_eq!(error(minor, "ip_hash;\nserver 127.0.0.1:1;\nserver 127.0.0.1:2 backup;"), backup(6));
        assert_eq!(error(minor, "ip_hash;\nserver 127.0.0.1:1 backup;\nserver 127.0.0.1:2;"), backup(5));
        assert_eq!(error(minor, "ip_hash;\nserver 127.0.0.1:x backup weight=0;"), backup(5));
        assert_eq!(error(minor, "ip_hash;\nserver 127.0.0.1:1 weight=0 backup;"), Some("invalid parameter \"weight=0\" in t.conf:5".into()));
        assert_eq!(error(minor, "server 127.0.0.1:1;\nserver 127.0.0.1:2 backup;\nip_hash;"), None);
        assert_eq!(error(minor, "hash $uri;\nleast_conn;\nserver 127.0.0.1:1;\nserver 127.0.0.1:2 backup;"), None);
        assert_eq!(error(minor, "foo;"), Some("unknown directive \"foo\" in t.conf:4".into()));
        for (host, why) in [("http://127.0.0.1:1", "invalid host"), ("127.0.0.1/x", "invalid host"), ("[::1", "invalid host"), ("[zz]:1", "invalid IPv6 address"), (":1", "no host")] {
            assert_eq!(error(minor, &format!("server {host};")), Some(format!("{why} in upstream \"{host}\" in t.conf:4")), "{minor}");
        }
    }
}

#[test]
fn sticky_route_takes_only_variables() {
    use crate::nginx_version::with;
    let error = |route: &str| {
        let conf = format!("events {{ }}\nhttp {{\nupstream b {{\nsticky route {route};\nserver 127.0.0.1:1;\n}}\nserver {{ listen 8080; location / {{ proxy_pass http://b; }} }}\n}}\n");
        with(at_minor("1.31"), || checked_alone(&conf).0.err())
    };
    assert_eq!(error("$cookie_a $uri"), None);
    for (route, bad) in [("abc", "abc"), ("$uri abc", "abc"), ("a$uri", "a$uri"), ("$", "$"), ("\"\"", "")] {
        assert_eq!(error(route), Some(format!("invalid variable name \"{bad}\" in t.conf:4")));
    }
    assert_eq!(error("${uri}"), Some("unknown \"{uri}\" variable".into()));
    assert_eq!(error("$uri$args"), Some("unknown \"uri$args\" variable".into()));
}
