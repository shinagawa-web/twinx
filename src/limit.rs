use std::sync::{Arc, OnceLock};

use crate::config::Directive;
use crate::vars::{Request, Sent, Template};

#[derive(Debug)]
pub struct Zone {
    name: String,
    key: Template,
    rate: u64,
    shm: Shm,
}

#[derive(Debug, Clone)]
pub struct Limit {
    zone: Arc<Zone>,
    burst: u64,
    delay: u64,
}

#[derive(Debug)]
pub struct ConnZone<K = Template> {
    name: String,
    key: K,
    shm: Shm,
}

#[derive(Debug)]
pub struct ConnLimit<K = Template> {
    zone: Arc<ConnZone<K>>,
    max: u32,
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

impl Zone {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl<K> ConnZone<K> {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl Limit {
    pub(crate) fn zone(&self) -> &Arc<Zone> {
        &self.zone
    }
}

impl<K> ConnLimit<K> {
    pub(crate) fn zone(&self) -> &Arc<ConnZone<K>> {
        &self.zone
    }
}

impl<K> Clone for ConnLimit<K> {
    fn clone(&self) -> Self {
        ConnLimit { zone: self.zone.clone(), max: self.max }
    }
}

#[derive(Debug)]
pub struct Held {
    shm: &'static crate::shm::Zone,
    key: Vec<u8>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.shm.count(&self.key, false, 0);
    }
}

pub type Load = Box<dyn FnOnce() -> Result<(), String>>;

type Shm = Arc<OnceLock<&'static crate::shm::Zone>>;

fn attach(name: String, size: u64, at: &str, record: &mut dyn FnMut(Load)) -> Shm {
    let (slot, at) = (Shm::default(), at.to_string());
    let filled = Arc::clone(&slot);
    record(Box::new(move || {
        let _ = filled.set(crate::shm::zone(&name, size).map_err(|e| format!("{e} in {at}"))?);
        Ok(())
    }));
    slot
}

fn shm(slot: &Shm) -> &'static crate::shm::Zone {
    slot.get().expect("a shared memory zone is used before it is created")
}

pub enum Verdict<'a> {
    Pass(u64, u64, &'a str),
    Reject(u64, &'a str),
}

#[cfg(test)]
pub fn declare(block: &[Directive], names: &crate::vars::Names, min_size: u64, record: &mut dyn FnMut(Load)) -> Result<Vec<Arc<Zone>>, String> {
    Ok(declare_plain(block, names, min_size, record)?.into_iter().map(Arc::new).collect())
}

pub fn declare_plain(block: &[Directive], names: &crate::vars::Names, min_size: u64, record: &mut dyn FnMut(Load)) -> Result<Vec<Zone>, String> {
    let mut zones: Vec<Zone> = Vec::new();
    for d in block.iter().filter(|d| d.name == "limit_req_zone") {
        let (at, mut zone, mut rate) = (|e: String| format!("{e} in {}", d.at), None, None);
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
        if zones.iter().any(|z| z.name == name) { return Err(at(format!("duplicate zone \"{name}\""))) }
        let shm = attach(format!("limit_req {name}"), size, &d.at, record);
        zones.push(Zone { name, key: Template::parse_in(names, &d.args[0]).map_err(at)?, rate: rate.unwrap_or(1000), shm });
    }
    Ok(zones)
}

#[cfg(test)]
pub fn declare_conn(block: &[Directive], names: &crate::vars::Names, min_size: u64, record: &mut dyn FnMut(Load)) -> Result<Vec<Arc<ConnZone>>, String> {
    declare_conn_with(block, min_size, "limit_conn", |k| Template::parse_in(names, k), record)
}

pub fn declare_conn_plain(block: &[Directive], names: &crate::vars::Names, min_size: u64, record: &mut dyn FnMut(Load)) -> Result<Vec<ConnZone>, String> {
    conn_zones(block, min_size, "limit_conn", |k| Template::parse_in(names, k), record)
}

pub fn declare_conn_with<K>(block: &[Directive], min_size: u64, tag: &str, key: impl Fn(&str) -> Result<K, String>, record: &mut dyn FnMut(Load)) -> Result<Vec<Arc<ConnZone<K>>>, String> {
    Ok(conn_zones(block, min_size, tag, key, record)?.into_iter().map(Arc::new).collect())
}

fn conn_zones<K>(block: &[Directive], min_size: u64, tag: &str, key: impl Fn(&str) -> Result<K, String>, record: &mut dyn FnMut(Load)) -> Result<Vec<ConnZone<K>>, String> {
    let mut zones: Vec<ConnZone<K>> = Vec::new();
    for d in block.iter().filter(|d| d.name == "limit_conn_zone") {
        let (at, value) = (|e: String| format!("{e} in {}", d.at), &d.args[1]);
        let (name, size) = value.strip_prefix("zone=").ok_or_else(|| format!("invalid parameter \"{value}\"")).and_then(|z| sized(value, z, min_size)).map_err(at)?;
        if zones.iter().any(|z| z.name == name) { return Err(at(format!("duplicate zone \"{name}\""))) }
        let shm = attach(format!("{tag} {name}"), size, &d.at, record);
        zones.push(ConnZone { name, key: key(&d.args[0]).map_err(at)?, shm });
    }
    Ok(zones)
}

fn sized(a: &str, zone: &str, min_size: u64) -> Result<(String, u64), String> {
    let (name, size) = zone.split_once(':').unwrap_or((zone, ""));
    let size = crate::conf::size(size).ok().filter(|_| !name.is_empty()).ok_or_else(|| format!("invalid zone size \"{a}\""))?;
    Some((name.to_string(), size)).filter(|_| size >= min_size).ok_or_else(|| format!("zone \"{a}\" is too small"))
}

pub fn conn_limit<K>(args: &[String], limits: &[ConnLimit<K>], zones: &[Arc<ConnZone<K>>]) -> Result<ConnLimit<K>, String> {
    let plain: Vec<ConnPlain> = limits.iter().map(|l| ConnPlain { zone: l.zone.name.clone(), max: l.max }).collect();
    let checked = conn_plain(args, &plain, |n| zones.iter().any(|z| z.name == n))?;
    Ok(built_conn(&[checked], zones).remove(0))
}

pub fn conn_plain(args: &[String], limits: &[ConnPlain], has: impl Fn(&str) -> bool) -> Result<ConnPlain, String> {
    let zone = Some(args[0].clone()).filter(|z| has(z.as_str())).ok_or_else(|| format!("zero size shared memory zone \"{}\"", args[0]))?;
    let max = args[1].parse::<u32>().ok().filter(|n| (1..65536).contains(n)).ok_or_else(|| format!("invalid number of connections \"{}\"", args[1]))?;
    if limits.iter().any(|l| l.zone == zone) { return Err("\"limit_conn\" directive is duplicate".into()) }
    Ok(ConnPlain { zone, max })
}

pub fn built_conn<K>(plain: &[ConnPlain], zones: &[Arc<ConnZone<K>>]) -> Vec<ConnLimit<K>> {
    plain.iter().filter_map(|p| zones.iter().find(|z| z.name == p.zone).map(|zone| ConnLimit { zone: Arc::clone(zone), max: p.max })).collect()
}

pub fn hold<'a>(limits: &'a [ConnLimit], r: &Request) -> Option<Result<Vec<Held>, &'a str>> {
    hold_with(limits, |k| crate::vars::bytes(&k.render(r, &Sent::default())))
}

pub fn hold_with<'a, K>(limits: &'a [ConnLimit<K>], key: impl Fn(&K) -> Vec<u8>) -> Option<Result<Vec<Held>, &'a str>> {
    let (mut held, mut any) = (Vec::new(), false);
    for limit in limits {
        let key = key(&limit.zone.key);
        if key.is_empty() || key.len() > 255 { continue }
        any = true;
        if !shm(&limit.zone.shm).count(&key, true, limit.max) { return Some(Err(&limit.zone.name)) }
        held.push(Held { shm: shm(&limit.zone.shm), key });
    }
    any.then_some(Ok(held))
}

#[cfg(test)]
pub fn limit(args: &[String], limits: &[Limit], zones: &[Arc<Zone>]) -> Result<Limit, String> {
    let plain: Vec<ReqPlain> = limits.iter().map(|l| ReqPlain { zone: l.zone.name.clone(), burst: l.burst, delay: l.delay }).collect();
    let checked = req_plain(args, &plain, |n| zones.iter().any(|z| z.name == n))?;
    Ok(built(&[checked], zones).remove(0))
}

pub fn built(plain: &[ReqPlain], zones: &[Arc<Zone>]) -> Vec<Limit> {
    plain.iter().filter_map(|p| zones.iter().find(|z| z.name == p.zone).map(|zone| Limit { zone: Arc::clone(zone), burst: p.burst, delay: p.delay })).collect()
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

fn excess(limit: &Limit, key: &[u8], now: u64) -> u64 {
    let Some(v) = shm(&limit.zone.shm).get(key, 0) else { return 0 };
    let (excess, last) = (u64::from_le_bytes(v[..8].try_into().unwrap()), u64::from_le_bytes(v[8..16].try_into().unwrap()));
    (excess + 1000).saturating_sub(limit.zone.rate.saturating_mul(now.saturating_sub(last)) / 1000)
}

pub fn verdict<'a>(limits: &'a [Limit], r: &Request) -> Option<Verdict<'a>> {
    let now = crate::clock::tick_msec();
    let mut found = Vec::new();
    for limit in limits {
        let key = crate::vars::bytes(&limit.zone.key.render(r, &Sent::default()));
        if key.is_empty() || key.len() > usize::from(u16::MAX) { continue }
        let excess = excess(limit, &key, now);
        if excess > limit.burst { return Some(Verdict::Reject(excess, &limit.zone.name)) }
        found.push((limit, key, excess));
    }
    for (limit, key, excess) in &found {
        shm(&limit.zone.shm).put(key, &[excess.to_le_bytes(), now.to_le_bytes()].concat(), u64::MAX);
    }
    let delay = |(l, _, e): &&(&Limit, Vec<u8>, u64)| e.saturating_sub(l.delay) * 1000 / l.zone.rate;
    let last = found.last()?;
    let most = found.iter().rev().fold(last, |most, f| if delay(&f) > delay(&most) { f } else { most });
    Some(Verdict::Pass(delay(&most), most.2, &most.0.zone.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(load: Load) {
        load().unwrap()
    }

    fn directive(args: &[&str]) -> Directive {
        Directive { name: "limit_req_zone".into(), args: args.iter().map(|a| a.to_string()).collect(), block: None, at: "t.conf:1".into() }
    }

    #[test]
    fn zones_and_limits_are_read() {
        let block = [directive(&["$uri", "zone=limit_test_a:64k", "rate=2r/m"]), directive(&["$args", "zone=limit_test_b:64k", "rate=5r/s"])];
        let zones = declare(&block, &crate::vars::Names::default(), 32 << 10, &mut run).unwrap();
        let limit = |args: &[String], limits: &[Limit]| limit(args, limits, &zones);
        let a = limit(&["zone=limit_test_a".into(), "burst=3".into()], &[]).unwrap();
        assert_eq!((a.zone.rate, a.burst, a.delay), (33, 3000, 0));
        let b = limit(&["zone=limit_test_b".into(), "nodelay".into()], std::slice::from_ref(&a)).unwrap();
        assert_eq!((b.zone.rate, b.delay), (5000, u64::MAX));
        assert_eq!(limit(&["zone=limit_test_a".into(), "delay=2".into()], &[]).unwrap().delay, 2000);
        assert_eq!(limit(&["zone=limit_test_a".into()], &[a]).unwrap_err(), "\"limit_req\" directive is duplicate");
        assert_eq!(limit(&["zone=none".into()], &[]).unwrap_err(), "zero size shared memory zone \"none\"");
        assert_eq!(limit(&["zone=limit_test_a".into(), "burst=0".into()], &[]).unwrap_err(), "invalid burst value \"burst=0\"");
        assert_eq!(limit(&["zone=limit_test_a".into(), "x".into()], &[]).unwrap_err(), "invalid parameter \"x\"");
        assert_eq!(limit(&["burst=1".into()], &[]).unwrap_err(), "\"limit_req\" must have \"zone\" parameter");
        let bad = |args: &[&str]| declare(&[directive(args)], &crate::vars::Names::default(), 32 << 10, &mut run).unwrap_err();
        assert_eq!(bad(&["$uri", "zone=x:1k", "rate=1r/s"]), "zone \"zone=x:1k\" is too small in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:y", "rate=1r/s"]), "invalid zone size \"zone=x:y\" in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:1m", "rate=0r/s"]), "invalid rate \"rate=0r/s\" in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:1m", "x"]), "invalid parameter \"x\" in t.conf:1");
        assert_eq!(bad(&["$uri", "rate=1r/s"]), "\"limit_req_zone\" must have \"zone\" parameter in t.conf:1");
        assert_eq!(declare(&[directive(&["$uri", "zone=x:1m"]), directive(&["$uri", "zone=x:1m"])], &crate::vars::Names::default(), 0, &mut run).unwrap_err(), "duplicate zone \"x\" in t.conf:1");
    }

    #[test]
    fn connections_are_counted_while_held() {
        let zones = declare_conn(&[Directive { name: "limit_conn_zone".into(), args: vec!["$remote_addr".into(), "zone=conn_test:64k".into()], block: None, at: "t.conf:1".into() }], &crate::vars::Names::default(), 32 << 10, &mut run).unwrap();
        let limit = conn_limit(&["conn_test".into(), "2".into()], &[], &zones).unwrap();
        assert_eq!(conn_limit(&["conn_test".into(), "1".into()], std::slice::from_ref(&limit), &zones).unwrap_err(), "\"limit_conn\" directive is duplicate");
        assert_eq!(conn_limit(&["conn_test".into(), "0".into()], &[], &zones).unwrap_err(), "invalid number of connections \"0\"");
        assert_eq!(conn_limit(&["none".into(), "1".into()], &[], &zones).unwrap_err(), "zero size shared memory zone \"none\"");
        let bad = |arg: &str| declare_conn(&[Directive { name: "limit_conn_zone".into(), args: vec!["$uri".into(), arg.into()], block: None, at: "t.conf:2".into() }], &crate::vars::Names::default(), 32 << 10, &mut run).unwrap_err();
        assert_eq!(bad("x=1"), "invalid parameter \"x=1\" in t.conf:2");
        assert_eq!(bad("zone=a:1k"), "zone \"zone=a:1k\" is too small in t.conf:2");
        let r = crate::vars::tests::request();
        let limits = [limit];
        let first = hold(&limits, &r).unwrap().unwrap();
        let second = hold(&limits, &r).unwrap().unwrap();
        assert_eq!(hold(&limits, &r).unwrap().unwrap_err(), "conn_test");
        drop(first);
        let third = hold(&limits, &r).unwrap().unwrap();
        drop((second, third));
        assert_eq!(hold(&limits, &r).unwrap().unwrap().len(), 1);
    }

    #[test]
    fn zones_take_keys_of_any_kind_and_a_rejection_lets_go_of_what_was_held() {
        let zone = |name: &str, key: &str| Directive { name: "limit_conn_zone".into(), args: vec![key.into(), format!("zone={name}:64k")], block: None, at: "t.conf:1".into() };
        let zones = declare_conn_with(&[zone("a", "x"), zone("b", "")], 32 << 10, "conn_with test", |k| Ok(k.as_bytes().to_vec()), &mut run).unwrap();
        assert_eq!(declare_conn_with(&[zone("a", "x"), zone("a", "y")], 32 << 10, "conn_with test", |k| Ok(k.to_string()), &mut run).unwrap_err(), "duplicate zone \"a\" in t.conf:1");
        let a = conn_limit(&["a".into(), "1".into()], &[], &zones).unwrap();
        let empty = conn_limit(&["b".into(), "1".into()], &[], &zones).unwrap();
        assert!(hold_with(std::slice::from_ref(&empty), |k| k.clone()).is_none());
        let held = hold_with(std::slice::from_ref(&a), |k| k.clone()).unwrap().unwrap();
        let other = conn_limit(&["a".into(), "2".into()], &[], &zones).unwrap();
        assert_eq!(hold_with(&[other.clone(), a.clone()], |k| k.clone()).unwrap().unwrap_err(), "a");
        drop(held);
        let both = [other, a.clone()];
        assert_eq!(hold_with(&both, |k| k.clone()).unwrap().unwrap_err(), "a");
        let held = hold_with(std::slice::from_ref(&a), |k| k.clone()).unwrap().unwrap();
        assert_eq!(held.len(), 1);
    }

    #[test]
    fn requests_over_the_rate_wait_then_are_rejected() {
        let shm: Shm = Arc::new(OnceLock::from(crate::shm::zone("limit_req test", 64 << 10).unwrap()));
        let zone = Arc::new(Zone { name: "z".into(), key: Template::parse("$remote_addr").unwrap(), rate: 16, shm: shm.clone() });
        let limits = [Limit { zone, burst: 2000, delay: 1000 }];
        let r = crate::vars::tests::request();
        let verdicts: Vec<_> = (0..4).map(|_| match verdict(&limits, &r).unwrap() { Verdict::Pass(d, e, z) => (d, e, z.to_string()), Verdict::Reject(e, z) => (u64::MAX, e, z.to_string()) }).collect();
        assert_eq!(verdicts.iter().map(|v| (v.0, v.1)).collect::<Vec<_>>(), [(0, 0), (0, 1000), (62500, 2000), (u64::MAX, 3000)]);
        assert_eq!(verdicts[3].2, "z");
        let none = [Limit { zone: Arc::new(Zone { name: "n".into(), key: Template::parse("$arg_none").unwrap(), rate: 1000, shm }), burst: 0, delay: 0 }];
        assert!(verdict(&none, &r).is_none());
    }
}
