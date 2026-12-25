use super::Builder;
use crate::addr::{unix_error, unix_path, url_error};
use crate::check::DATA_BLOCKS;
use crate::config::Directive;
use crate::nginx_directives::Context;
use crate::pass::PassModule;

#[derive(Default)]
pub struct PassPorts {
    taken: std::collections::HashMap<usize, Option<u16>>,
    pub missing: Option<String>,
}

impl PassPorts {
    pub fn of(&self, d: &Directive) -> Option<Option<u16>> {
        self.taken.get(&(std::ptr::from_ref(d) as usize)).copied()
    }
}

fn module(name: &str) -> Option<PassModule> {
    Some(match name {
        "proxy_pass" => PassModule::Proxy,
        "grpc_pass" => PassModule::Grpc,
        "uwsgi_pass" => PassModule::Uwsgi,
        "scgi_pass" => PassModule::Scgi,
        "fastcgi_pass" => PassModule::Fastcgi,
        "memcached_pass" => PassModule::Memcached,
        "tunnel_pass" => PassModule::Tunnel,
        _ => return None,
    })
}

pub fn takes_variables(module: PassModule, a: &str) -> bool {
    module != PassModule::Memcached && a.contains('$')
}

pub fn strip_scheme<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    url.get(..scheme.len()).filter(|s| s.eq_ignore_ascii_case(scheme)).map(|s| &url[s.len()..])
}

pub fn address(module: PassModule, a: &str) -> &str {
    let schemes: &[&str] = match module { PassModule::Proxy => &["http://", "https://"], PassModule::Grpc => &["grpc://", "grpcs://"], PassModule::Uwsgi => &["uwsgi://", "suwsgi://"], _ => &[] };
    schemes.iter().find_map(|s| strip_scheme(a, s)).unwrap_or(a)
}

pub fn address_error(rest: &str, uri_part: bool) -> Option<String> {
    url_error(rest, uri_part, false).or_else(|| unix_error(rest, uri_part)).map(|e| format!("{e} in upstream \"{rest}\""))
}

fn host_and_port(rest: &str) -> (&str, Option<u16>) {
    let host = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    let end = if host.starts_with('[') { host.find(']').map_or(host.len(), |i| i + 1) } else { host.find(':').unwrap_or(host.len()) };
    (&host[..end], host[end..].strip_prefix(':').and_then(|p| p.parse().ok()))
}

fn passes<'a>(block: &'a [Directive], out: &mut Vec<(PassModule, &'a Directive)>) {
    for d in block {
        if let Some(m) = module(&d.name).filter(|m| d.args.len() == 1 && !takes_variables(*m, &d.args[0])) { out.push((m, d)) }
        if !DATA_BLOCKS.contains(&d.name.as_str()) { passes(d.block.as_deref().unwrap_or_default(), out) }
    }
}

pub fn tunnels(block: &[Directive]) -> bool {
    block.iter().any(|d| d.name == "tunnel_pass" || !DATA_BLOCKS.contains(&d.name.as_str()) && tunnels(d.block.as_deref().unwrap_or_default()))
}

impl Builder<'_> {
    pub fn pass_ports(&mut self, http: &[Directive]) {
        let mut found = Vec::new();
        passes(http, &mut found);
        let mut ports = PassPorts::default();
        let mut implicit: Vec<(String, Option<u16>)> = Vec::new();
        for (module, d) in found {
            let rest = address(module, &d.args[0]);
            if unix_path(rest).is_some() || address_error(rest, module == PassModule::Proxy).is_some() { continue }
            let (host, written) = host_and_port(rest);
            let host = host.to_ascii_lowercase();
            if self.upstream_names.contains_key(&host) { continue }
            let port = written.or(match module { PassModule::Proxy if strip_scheme(&d.args[0], "https://").is_some() => Some(443), PassModule::Proxy => Some(80), _ => None });
            let earlier = implicit.iter().find(|(h, p)| *h == host && (p.is_none() || port.is_none() || *p == port)).map(|(_, p)| *p);
            if earlier.is_none() { implicit.push((host, port)) }
            let reached = earlier.unwrap_or(port);
            if port.is_none() || reached.is_none() { ports.taken.insert(std::ptr::from_ref(d) as usize, reached); }
            if earlier.is_some() || port.is_some() { continue }
            let message = format!("no port in upstream \"{}\"", host_and_port(rest).0);
            if self.analysis && !self.all_read(&[Context::Http]) { self.note(&d.at, message); continue }
            ports.missing.get_or_insert_with(|| format!("{message} in {}", d.at));
        }
        self.pass_ports = ports;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnel_pass_anywhere_in_the_server_is_found() {
        let found = |text: &str| tunnels(&crate::config::parse(text, std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap());
        for text in ["tunnel_pass;", "location / { tunnel_pass a:1; }", "location / { location /a { if ($arg_a) { tunnel_pass a:1; } } }"] {
            assert!(found(text), "{text}");
        }
        for text in ["", "location / { proxy_pass http://a:1; }", "location / { types { tunnel_pass a; } }"] {
            assert!(!found(text), "{text}");
        }
    }
}
