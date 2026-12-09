use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct PlainServer {
    pub(super) level: LevelOf<kind::Plain>,
    pub(super) locations: Vec<LevelOf<kind::Plain>>,
}

pub(super) fn plain_servers(main: &[Directive]) -> Vec<PlainServer> {
    let mut servers = Vec::new();
    for http in main.iter().filter(|d| d.name == "http") {
        let block = http.block.as_deref().unwrap_or_default();
        let mut level = LevelOf::<kind::Plain> { error_log: main.iter().filter(|d| d.name == "error_log").map(|d| d.args.clone()).collect(), ..Default::default() };
        plain_level(block, &mut level);
        for s in block.iter().filter(|d| d.name == "server") {
            let inner = s.block.as_deref().unwrap_or_default();
            let mut server = PlainServer { level: level.clone(), locations: Vec::new() };
            plain_level(inner, &mut server.level);
            let parent = server.level.clone();
            plain_locations(inner, &parent, &mut server.locations);
            servers.push(server);
        }
    }
    servers
}

pub(super) fn install(servers: &mut [Server], plain: &[PlainServer]) {
    let mut built: HashMap<usize, <kind::Runtime as kind::Kind>::FileCache> = HashMap::new();
    let mut file_cache = |p: &<kind::Plain as kind::Kind>::FileCache| p.as_ref().and_then(|(id, args)| built.entry(*id).or_insert_with(|| cache::file_cache(args).ok().flatten()).clone());
    for (s, p) in servers.iter_mut().zip(plain) {
        set_file_cache(&mut s.level, file_cache(&p.level.open_file_cache));
        for (l, p) in s.locations.iter_mut().zip(&p.locations) {
            set_file_cache(&mut l.level, file_cache(&p.open_file_cache));
        }
    }
}

fn set_file_cache(level: &mut Level, value: <kind::Runtime as kind::Kind>::FileCache) {
    for op in &mut level.script {
        if let Op::If(_, _, inner, _) = op { set_file_cache(Arc::make_mut(inner), value.clone()) }
    }
    if let Some((_, inner, _)) = &mut level.limit_except { set_file_cache(Arc::make_mut(inner), value.clone()) }
    level.open_file_cache = value;
}

fn plain_locations(block: &[Directive], parent: &LevelOf<kind::Plain>, out: &mut Vec<LevelOf<kind::Plain>>) {
    for d in block.iter().filter(|d| d.name == "location") {
        let inner = d.block.as_deref().unwrap_or_default();
        let mut level = LevelOf::<kind::Plain> { proxy: None, fastcgi: None, memcached: None, ..parent.clone() };
        plain_level(inner, &mut level);
        out.push(level.clone());
        plain_locations(inner, &level, out);
    }
}

fn plain_level(block: &[Directive], level: &mut LevelOf<kind::Plain>) {
    let listed = |name: &str| block.iter().filter(|d| d.name == name).map(|d| d.args.clone()).collect::<Vec<_>>();
    for (name, field) in [("limit_req", &mut level.limit_req), ("limit_conn", &mut level.limit_conn), ("access_log", &mut level.access_log), ("error_log", &mut level.error_log)] {
        let own = listed(name);
        if !own.is_empty() { *field = own }
    }
    let pass = |module, d: &Directive| Some(Box::new(Pass { module, target: d.args[0].clone() }));
    for d in block {
        match d.name.as_str() {
            "proxy_pass" => level.proxy = pass(PassModule::Proxy, d),
            "grpc_pass" => level.proxy = pass(PassModule::Grpc, d),
            "uwsgi_pass" => level.proxy = pass(PassModule::Uwsgi, d),
            "scgi_pass" => level.proxy = pass(PassModule::Scgi, d),
            "fastcgi_pass" => level.fastcgi = pass(PassModule::Fastcgi, d),
            "memcached_pass" => level.memcached = pass(PassModule::Memcached, d),
            "open_log_file_cache" => level.log_cache = Some(d.args.clone()),
            "open_file_cache" => level.open_file_cache = Some((std::ptr::from_ref(d) as usize, d.args.clone())),
            "proxy_cache" => level.proxy_cache = Some(d.args[0].clone()),
            "fastcgi_cache" => level.fastcgi_cache = Some(d.args[0].clone()),
            "scgi_cache" => level.scgi_cache = Some(d.args[0].clone()),
            "uwsgi_cache" => level.uwsgi_cache = Some(d.args[0].clone()),
            "resolver" => level.resolver = Some(d.args.clone()),
            "quic_host_key" => level.quic_host_key = Some(std::path::PathBuf::from(&d.args[0])),
            "ssl_certificate_cache" => level.ssl_certificate_cache = Some(d.args.clone()),
            _ => {}
        }
    }
}
