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
    fn trial_map(&self, _: usize) -> Result<Box<dyn core::any::Any>, String> { panic!("trial_map") }
    fn files(&self) -> &dyn crate::config::Files { &NO_FILES }
}

#[test]
fn passes_are_recorded_by_directive() {
    let mut b = Builder { prefix: Path::new("/p"), host: &Literals, analysis: false, unread: false, notes: Default::default(), formats: HashMap::new(), logs: Default::default(), upstreams: HashMap::new(), zones: HashMap::new(), implicit: Default::default(), errors: Vec::new(), temp_paths: Vec::new(), location: "/l/".into(), location_no_uri: false, listens: HashMap::new(), ssl_zones: HashMap::new(), limit_zones: Vec::new(), conn_zones: Vec::new(), ignored: Vec::new(), obsolete: Vec::new(), stream_logs: Default::default(), stream_maps: Vec::new(), stream_tables: Default::default(), stream_groups: Vec::new(), stream_conn_zones: Vec::new(), streams: Vec::new(), mails: Vec::new(), resolvers: HashMap::new(), quic_keys: HashMap::new(), passes: HashMap::new(), limits: Default::default(), access_logs: HashMap::new(), error_logs: HashMap::new(), cert_caches: HashMap::new(), clients: Vec::new(), stream_clients: 0, names: crate::vars::Names::default(), set: Vec::new(), skips: Skips::new(), geoip: None, journal: Vec::new(), thread_pools: Vec::new(), later: Vec::new(), raised_at_http_end: None, unknown_zones: Vec::new() };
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
        assert_eq!(format!("{:?}", b.default_redirect(&PassFacts::of(&built.unwrap()))), format!("{:?}", b.default_redirect(&PassFacts::of(&old.unwrap()))));
    }
    let implicit = |key: &str| PassGroup::Implicit(key.into());
    assert_eq!(groups, [PassGroup::Named("grp".into()), implicit("127.0.0.1:8081"), PassGroup::Unix(Addr::Unix(Path::new("/tmp/s").into())), PassGroup::Variable, implicit("127.0.0.1:8082"), PassGroup::Variable, implicit("127.0.0.1:8083"), implicit("127.0.0.1:8084"), implicit("127.0.0.1:9000"), implicit("127.0.0.1:11211")]);
    let errors = [(PassModule::Proxy, "ftp://x", "invalid URL prefix in \"ftp://x\""), (PassModule::Proxy, "http://127.0.0.1:0", "invalid port in upstream \"127.0.0.1:0\""), (PassModule::Grpc, "127.0.0.1:1/x", "invalid host in upstream \"127.0.0.1:1/x\"")];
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
