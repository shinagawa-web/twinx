use crate::config::Directive;
use crate::vars::{Names, Template};

#[derive(Debug)]
pub struct ReqZonePlain {
    pub name: String,
    pub key: Template,
    pub rate: u64,
}

#[derive(Debug)]
pub struct ConnZonePlain<K = Template> {
    pub name: String,
    pub key: K,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReqPlain {
    pub zone: String,
    pub burst: u64,
    pub delay: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnPlain {
    pub zone: String,
    pub max: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Req,
    Conn,
    StreamConn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneLoad {
    pub kind: Kind,
    pub zone: String,
    pub key: String,
    pub size: u64,
    pub at: String,
}

impl ZoneLoad {
    pub fn name(&self) -> String {
        let tag = match self.kind { Kind::Req => "limit_req", Kind::Conn => "limit_conn", Kind::StreamConn => "stream limit_conn" };
        format!("{tag} {}", self.zone)
    }

    fn rekeyed_from(&self, old: &ZoneLoad) -> Option<String> {
        if (self.kind, &self.zone, self.size) != (old.kind, &old.zone, old.size) || self.key == old.key { return None }
        let what = match self.kind { Kind::Req => "limit_req", Kind::Conn | Kind::StreamConn => "limit_conn_zone" };
        Some(format!("{what} \"{}\" uses the \"{}\" key while previously it used the \"{}\" key", self.zone, self.key, old.key))
    }
}

pub fn rekeyed(old: &[ZoneLoad], new: &[ZoneLoad]) -> Option<String> {
    new.iter().find_map(|z| old.iter().find_map(|o| z.rekeyed_from(o)))
}

fn redeclared(declared: &mut Vec<(String, u64, String)>, d: &Directive, name: &str, size: u64) -> Result<(), String> {
    let Some((_, first, key)) = declared.iter().find(|z| z.0 == name) else {
        declared.push((name.to_string(), size, d.args[0].clone()));
        return Ok(())
    };
    let message = if size != *first { format!("the size {size} of shared memory zone \"{name}\" conflicts with already declared size {first}") } else { format!("{} \"{name}\" is already bound to key \"{key}\"", d.name) };
    Err(crate::units::at(d, message))
}

pub fn declare_plain(block: &[Directive], names: &Names, min_size: u64, record: &mut dyn FnMut(ZoneLoad)) -> Result<Vec<ReqZonePlain>, String> {
    let (mut zones, mut declared): (Vec<ReqZonePlain>, Vec<(String, u64, String)>) = (Vec::new(), Vec::new());
    for d in block.iter().filter(|d| d.name == "limit_req_zone") {
        let (at, mut zone, mut rate) = (|e: String| crate::units::at(d, e), None, None);
        for a in &d.args[1..] {
            let Some((key, value)) = a.split_once('=').filter(|(k, _)| ["zone", "rate"].contains(k)) else { return Err(at(format!("invalid parameter \"{a}\""))) };
            if key == "zone" {
                zone = Some(sized(a, value, min_size).map_err(at)?);
            } else {
                let (n, scale) = value.strip_suffix("r/s").map(|n| (n, 1)).or_else(|| value.strip_suffix("r/m").map(|n| (n, 60))).unwrap_or((value, 1));
                rate = Some(crate::units::num(n).ok().filter(|&n| n > 0 && n < u64::MAX / 1000).ok_or_else(|| at(format!("invalid rate \"{a}\"")))? * 1000 / scale);
            }
        }
        let (name, size) = zone.filter(|(name, _)| !name.is_empty()).ok_or_else(|| at("\"limit_req_zone\" must have \"zone\" parameter".into()))?;
        redeclared(&mut declared, d, &name, size)?;
        record(ZoneLoad { kind: Kind::Req, zone: name.clone(), key: d.args[0].clone(), size, at: d.at.clone() });
        zones.push(ReqZonePlain { name, key: Template::parse_in(names, &d.args[0]).map_err(at)?, rate: rate.unwrap_or(1000) });
    }
    Ok(zones)
}

pub fn declare_conn_plain(block: &[Directive], names: &Names, min_size: u64, record: &mut dyn FnMut(ZoneLoad)) -> Result<Vec<ConnZonePlain>, String> {
    conn_zones(block, min_size, Kind::Conn, |k| Template::parse_in(names, k), record)
}

pub fn declare_conn_plain_with<K>(block: &[Directive], min_size: u64, kind: Kind, key: impl Fn(&str) -> Result<K, String>, record: &mut dyn FnMut(ZoneLoad)) -> Result<Vec<ConnZonePlain<K>>, String> {
    conn_zones(block, min_size, kind, key, record)
}

fn conn_zones<K>(block: &[Directive], min_size: u64, kind: Kind, key: impl Fn(&str) -> Result<K, String>, record: &mut dyn FnMut(ZoneLoad)) -> Result<Vec<ConnZonePlain<K>>, String> {
    let (mut zones, mut declared): (Vec<ConnZonePlain<K>>, Vec<(String, u64, String)>) = (Vec::new(), Vec::new());
    for d in block.iter().filter(|d| d.name == "limit_conn_zone") {
        let (at, value) = (|e: String| crate::units::at(d, e), &d.args[1]);
        let (name, size) = value.strip_prefix("zone=").ok_or_else(|| format!("invalid parameter \"{value}\"")).and_then(|z| sized(value, z, min_size)).map_err(at)?;
        if name.is_empty() { return Err(at("\"limit_conn_zone\" must have \"zone\" parameter".into())) }
        redeclared(&mut declared, d, &name, size)?;
        record(ZoneLoad { kind, zone: name.clone(), key: d.args[0].clone(), size, at: d.at.clone() });
        zones.push(ConnZonePlain { name, key: key(&d.args[0]).map_err(at)? });
    }
    Ok(zones)
}

fn sized(a: &str, zone: &str, min_size: u64) -> Result<(String, u64), String> {
    let (name, size) = zone.split_once(':').unwrap_or((zone, ""));
    let size = crate::units::size(size).ok().ok_or_else(|| format!("invalid zone size \"{a}\""))?;
    Some((name.to_string(), size)).filter(|_| size >= min_size).ok_or_else(|| format!("zone \"{a}\" is too small"))
}

pub type Declared = (String, &'static str, Option<u64>);

fn declared_zones(d: &Directive, names: Option<&Names>, min_size: u64) -> Result<Vec<Declared>, String> {
    let one = std::slice::from_ref(d);
    Ok(match d.name.as_str() {
        "limit_req_zone" => names.map_or(Ok(Vec::new()), |n| declare_plain(one, n, min_size, &mut |_| {}))?.into_iter().map(|z| (z.name, "limit_req", None)).collect(),
        "limit_conn_zone" => conn_zones(one, min_size, Kind::Conn, |k| names.map_or(Ok(()), |n| Template::parse_in(n, k).map(drop)), &mut |_| {})?.into_iter().map(|z| (z.name, "limit_conn", None)).collect(),
        "ssl_session_cache" => crate::conf::stream::session_zones(d, min_size)?.into_iter().map(|(name, size)| (name, "ssl_session", Some(size))).collect(),
        "ssl_ocsp_cache" => crate::conf::ssl::ocsp_zone(d.args.first().map_or("", String::as_str), min_size / 8)?.into_iter().map(|(name, size)| (name, "ssl_ocsp", Some(size))).collect(),
        name if name.ends_with("_cache_path") => d.args.iter().rev().find_map(|a| a.strip_prefix("keys_zone=")).and_then(|z| z.split(':').next()).map(|z| (z.to_string(), "cache", None)).into_iter().collect(),
        _ => Vec::new(),
    })
}

fn upstream_zone(d: &Directive) -> Option<Declared> {
    match d.name.as_str() {
        "zone" => d.args.first().map(|name| (name.clone(), "upstream", None)),
        "sticky" if d.args.first().is_some_and(|a| a == "learn") => d.args.iter().find_map(|a| a.strip_prefix("zone=")?.split_once(':')).map(|(name, _)| (name.to_string(), "sticky", None)),
        _ => None,
    }
}

pub fn zone_clash(block: &[Directive], names: Option<&Names>, min_size: u64, other_blocks: &mut Vec<Declared>) -> Result<Option<(usize, String)>, String> {
    match different_use(block, names, min_size, other_blocks) {
        Some((d, e)) if ["ssl_session_cache", "ssl_ocsp_cache"].contains(&d.name.as_str()) => Ok(Some((std::ptr::from_ref(d) as usize, e))),
        Some((_, e)) => Err(e),
        None => Ok(None),
    }
}

fn different_use<'a>(block: &'a [Directive], names: Option<&Names>, min_size: u64, other_blocks: &mut Vec<Declared>) -> Option<(&'a Directive, String)> {
    let mut declared: Vec<Declared> = Vec::new();
    for d in block {
        let inner = d.block.iter().flatten();
        let found: Vec<(&Directive, Declared)> = match d.name.as_str() {
            "upstream" => inner.filter_map(|z| Some((z, upstream_zone(z)?))).collect(),
            "server" => {
                let mut found = Vec::new();
                for s in inner.filter(|s| s.name.starts_with("ssl_")) { found.extend(declared_zones(s, names, min_size).ok()?.into_iter().map(|z| (s, z))) }
                found
            }
            _ => declared_zones(d, names, min_size).ok()?.into_iter().map(|z| (d, z)).collect(),
        };
        for (at, zone) in found {
            let elsewhere = other_blocks.iter().any(|z| z.0 == zone.0);
            match declared.iter().find(|z| z.0 == zone.0) {
                first if elsewhere || first.is_some_and(|f| f.1 != zone.1) => return Some((at, crate::units::at(at, format!("the shared memory zone \"{}\" is already declared for a different use", zone.0)))),
                Some(first) if first.2 != zone.2 || ["limit_req", "limit_conn", "cache"].contains(&zone.1) => return None,
                Some(_) => {}
                None => declared.push(zone),
            }
        }
    }
    other_blocks.append(&mut declared);
    None
}

pub fn conn_plain(args: &[String], limits: &[ConnPlain]) -> Result<ConnPlain, String> {
    let zone = args[0].clone();
    if limits.iter().any(|l| l.zone == zone) { return Err("\"limit_conn\" directive is duplicate".into()) }
    let n = crate::units::num(&args[1]).ok().filter(|&n| n > 0).ok_or_else(|| format!("invalid number of connections \"{}\"", args[1]))?;
    let max = u32::try_from(n).ok().filter(|&n| n < 65536).ok_or("connection limit must be less 65536")?;
    Ok(ConnPlain { zone, max })
}

pub fn req_plain(args: &[String], limits: &[ReqPlain]) -> Result<ReqPlain, String> {
    let (mut zone, mut burst, mut delay) = (None, 0, 0);
    let number = |a: &str, v: &str, what: &str| crate::units::num(v).ok().filter(|&n| n > 0 && n < u64::MAX / 1000).ok_or_else(|| format!("invalid {what} \"{a}\""));
    for a in args {
        let Some((key, value)) = a.split_once('=').filter(|(k, _)| ["zone", "burst", "delay"].contains(k)).or((a == "nodelay").then_some(("nodelay", ""))) else { return Err(format!("invalid parameter \"{a}\"")) };
        match key {
            "zone" => zone = Some(value.to_string()),
            "burst" => burst = number(a, value, "burst value")? * 1000,
            "delay" => delay = number(a, value, "delay value")? * 1000,
            _ => delay = u64::MAX,
        }
    }
    let zone = zone.ok_or("\"limit_req\" must have \"zone\" parameter")?;
    if limits.iter().any(|l| l.zone == zone) { return Err("\"limit_req\" directive is duplicate".into()) }
    Ok(ReqPlain { zone, burst, delay })
}

#[cfg(test)]
mod tests {
    use crate::conf::{read, tests::Literals};
    use std::path::Path;

    fn error(text: &str) -> String {
        let main = crate::config::parse(text, Path::new("t.conf"), &crate::config::tests::Mem(Vec::new())).unwrap();
        read(&main, Path::new("/p"), &Literals, None).map_or_else(|r| r.error, |r| r.error.unwrap_err())
    }

    fn refused(http: &str) -> String {
        error(&format!("events {{ }} http {{\n{http}\nserver {{ listen 127.0.0.1:8080; }}\n}}"))
    }

    #[test]
    fn a_zone_declared_for_a_different_use_is_refused_at_the_later_line() {
        let (req, conn, cache) = ("limit_req_zone $uri zone=z:1m rate=1r/s;", "limit_conn_zone $uri zone=z:1m;", "proxy_cache_path c keys_zone=z:1m;");
        for (first, second) in [(req, conn), (conn, req), (cache, req), (req, cache), (cache, conn), (conn, cache)] {
            assert_eq!(refused(&format!("{first}\n{second}")), "the shared memory zone \"z\" is already declared for a different use in t.conf:3", "{first} {second}");
        }
        assert_eq!(refused(&format!("{req}\nlimit_conn_zone $uri zone=z:2m;")), "the shared memory zone \"z\" is already declared for a different use in t.conf:3");
    }

    #[test]
    fn a_zone_of_an_upstream_or_a_session_cache_is_a_use_of_its_own() {
        let (up, ssl, req) = ("upstream u { server 127.0.0.1:1; zone z 1m; }", "ssl_session_cache shared:z:1m;", "limit_req_zone $uri zone=z:1m rate=1r/s;");
        for (first, second) in [(up, ssl), (ssl, up), (up, req), (req, up), (ssl, req), (req, ssl)] {
            assert_eq!(refused(&format!("{first}\n{second}")), "the shared memory zone \"z\" is already declared for a different use in t.conf:3", "{first} {second}");
        }
        assert_eq!(refused(&format!("ssl_session_cache shared:z:1k;\n{req}")), "session cache \"shared:z:1k\" is too small in t.conf:2");
    }

    #[test]
    fn a_zone_of_stream_has_one_use() {
        let (up, ssl, conn) = ("upstream u { server 127.0.0.1:1; zone z 1m; }", "ssl_session_cache shared:z:1m;", "limit_conn_zone $protocol zone=z:1m;");
        let server = format!("server {{ listen 127.0.0.1:8081; {ssl} return 1; }}");
        for (first, second) in [(up, ssl), (ssl, up), (up, conn), (conn, up), (ssl, conn), (conn, ssl), (up, &server), (&server, conn)] {
            assert_eq!(error(&format!("events {{ }} stream {{\n{first}\n{second}\n}}")), "the shared memory zone \"z\" is already declared for a different use in t.conf:3", "{first} {second}");
        }
    }

    #[test]
    fn an_earlier_zone_error_comes_before_a_different_use() {
        assert_eq!(refused("limit_req_zone $uri zone=z:x rate=1r/s;\nlimit_req_zone $uri zone=y:1m rate=1r/s;\nlimit_conn_zone $uri zone=y:1m;"), "invalid zone size \"zone=z:x\" in t.conf:2");
        assert_eq!(refused("limit_req_zone $uri zone=z:1m rate=1r/s;\nlimit_req_zone $uri zone=z:1m rate=1r/s;\nlimit_conn_zone $uri zone=z:1m;"), "limit_req_zone \"z\" is already bound to key \"$uri\" in t.conf:3");
    }

    #[test]
    fn a_bad_delay_is_named_as_nginx_names_it() {
        for delay in ["x", "0"] {
            assert_eq!(refused(&format!("limit_req_zone $uri zone=z:1m rate=1r/s;\nlimit_req zone=z delay={delay};")), format!("invalid delay value \"delay={delay}\" in t.conf:3"));
        }
    }

    #[test]
    fn a_zone_with_an_empty_name_is_a_missing_zone() {
        assert_eq!(refused("limit_conn_zone $uri zone=:1m;"), "\"limit_conn_zone\" must have \"zone\" parameter in t.conf:2");
        assert_eq!(refused("limit_req_zone $uri zone=:1m rate=1r/s;"), "\"limit_req_zone\" must have \"zone\" parameter in t.conf:2");
        assert_eq!(refused("limit_req_zone $uri zone=:1m rate=x;"), "invalid rate \"rate=x\" in t.conf:2");
        assert_eq!(refused("limit_conn_zone $uri zone=:1k;"), "zone \"zone=:1k\" is too small in t.conf:2");
        assert_eq!(refused("limit_conn_zone $uri zone=:;"), "invalid zone size \"zone=:\" in t.conf:2");
        let stream = error("events { } stream {\nlimit_conn_zone $remote_addr zone=:1m;\nserver { listen 127.0.0.1:9000; return a; }\n}");
        assert_eq!(stream, "\"limit_conn_zone\" must have \"zone\" parameter in t.conf:2");
    }
}
