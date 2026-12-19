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

#[derive(Debug, PartialEq, Eq)]
pub struct ZoneLoad {
    pub kind: Kind,
    pub zone: String,
    pub size: u64,
    pub at: String,
}

impl ZoneLoad {
    pub fn name(&self) -> String {
        let tag = match self.kind { Kind::Req => "limit_req", Kind::Conn => "limit_conn", Kind::StreamConn => "stream limit_conn" };
        format!("{tag} {}", self.zone)
    }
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
                rate = Some(n.parse::<u64>().ok().filter(|&n| n > 0 && n < u64::MAX / 1000).ok_or_else(|| at(format!("invalid rate \"{a}\"")))? * 1000 / scale);
            }
        }
        let (name, size) = zone.ok_or_else(|| at("\"limit_req_zone\" must have \"zone\" parameter".into()))?;
        redeclared(&mut declared, d, &name, size)?;
        record(ZoneLoad { kind: Kind::Req, zone: name.clone(), size, at: d.at.clone() });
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
        redeclared(&mut declared, d, &name, size)?;
        record(ZoneLoad { kind, zone: name.clone(), size, at: d.at.clone() });
        zones.push(ConnZonePlain { name, key: key(&d.args[0]).map_err(at)? });
    }
    Ok(zones)
}

fn sized(a: &str, zone: &str, min_size: u64) -> Result<(String, u64), String> {
    let (name, size) = zone.split_once(':').unwrap_or((zone, ""));
    let size = crate::units::size(size).ok().filter(|_| !name.is_empty()).ok_or_else(|| format!("invalid zone size \"{a}\""))?;
    Some((name.to_string(), size)).filter(|_| size >= min_size).ok_or_else(|| format!("zone \"{a}\" is too small"))
}

pub fn conn_plain(args: &[String], limits: &[ConnPlain], has: impl Fn(&str) -> bool) -> Result<ConnPlain, String> {
    let zone = Some(args[0].clone()).filter(|z| has(z.as_str())).ok_or_else(|| format!("zero size shared memory zone \"{}\"", args[0]))?;
    let max = args[1].parse::<u32>().ok().filter(|n| (1..65536).contains(n)).ok_or_else(|| format!("invalid number of connections \"{}\"", args[1]))?;
    if limits.iter().any(|l| l.zone == zone) { return Err("\"limit_conn\" directive is duplicate".into()) }
    Ok(ConnPlain { zone, max })
}

pub fn req_plain(args: &[String], limits: &[ReqPlain], has: impl Fn(&str) -> bool) -> Result<ReqPlain, String> {
    let (mut zone, mut burst, mut delay) = (None, 0, 0);
    let number = |a: &str, v: &str, what: &str| v.parse::<u64>().ok().filter(|&n| n > 0 && n < u64::MAX / 1000).ok_or_else(|| format!("invalid {what} \"{a}\""));
    for a in args {
        let Some((key, value)) = a.split_once('=').filter(|(k, _)| ["zone", "burst", "delay"].contains(k)).or((a == "nodelay").then_some(("nodelay", ""))) else { return Err(format!("invalid parameter \"{a}\"")) };
        match key {
            "zone" => zone = Some(Some(value.to_string()).filter(|z| has(z.as_str())).ok_or_else(|| format!("zero size shared memory zone \"{value}\""))?),
            "burst" => burst = number(a, value, "burst value")? * 1000,
            "delay" => delay = number(a, value, "delay")? * 1000,
            _ => delay = u64::MAX,
        }
    }
    let zone = zone.ok_or("\"limit_req\" must have \"zone\" parameter")?;
    if limits.iter().any(|l| l.zone == zone) { return Err("\"limit_req\" directive is duplicate".into()) }
    Ok(ReqPlain { zone, burst, delay })
}
