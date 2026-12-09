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
        let mut level = LevelOf::<kind::Plain>::default();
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

fn plain_locations(block: &[Directive], parent: &LevelOf<kind::Plain>, out: &mut Vec<LevelOf<kind::Plain>>) {
    for d in block.iter().filter(|d| d.name == "location") {
        let inner = d.block.as_deref().unwrap_or_default();
        let mut level = parent.clone();
        plain_level(inner, &mut level);
        out.push(level.clone());
        plain_locations(inner, &level, out);
    }
}

fn plain_level(block: &[Directive], level: &mut LevelOf<kind::Plain>) {
    for d in block {
        match d.name.as_str() {
            "open_log_file_cache" => level.log_cache = Some(d.args.clone()),
            "open_file_cache" => level.open_file_cache = Some(d.args.clone()),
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
