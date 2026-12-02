use std::sync::Arc;

use crate::config::Directive;
use crate::vars::{Request, Sent, Template};

#[derive(Debug)]
pub struct Zone {
    name: String,
    key: Template,
    rate: u64,
    shm: &'static crate::shm::Zone,
}

#[derive(Debug, Clone)]
pub struct Limit {
    zone: Arc<Zone>,
    burst: u64,
    delay: u64,
}

pub enum Verdict<'a> {
    Pass(u64, u64, &'a str),
    Reject(u64, &'a str),
}

pub fn declare(block: &[Directive], min_size: u64) -> Result<Vec<Arc<Zone>>, String> {
    let mut zones = Vec::new();
    for d in block.iter().filter(|d| d.name == "limit_req_zone") {
        let (at, mut zone, mut rate) = (|e: String| format!("{e} in {}", d.at), None, None);
        for a in &d.args[1..] {
            let Some((key, value)) = a.split_once('=').filter(|(k, _)| ["zone", "rate"].contains(k)) else { return Err(at(format!("invalid parameter \"{a}\""))) };
            if key == "zone" {
                let (name, size) = value.split_once(':').unwrap_or((value, ""));
                let size = crate::conf::size(size).ok().filter(|_| !name.is_empty()).ok_or_else(|| at(format!("invalid zone size \"{a}\"")))?;
                zone = Some(Some((name.to_string(), size)).filter(|_| size >= min_size).ok_or_else(|| at(format!("zone \"{a}\" is too small")))?);
            } else {
                let (n, scale) = value.strip_suffix("r/s").map(|n| (n, 1)).or_else(|| value.strip_suffix("r/m").map(|n| (n, 60))).unwrap_or((value, 1));
                rate = Some(n.parse::<u64>().ok().filter(|&n| n > 0 && n < u64::MAX / 1000).ok_or_else(|| at(format!("invalid rate \"{a}\"")))? * 1000 / scale);
            }
        }
        let (name, size) = zone.ok_or_else(|| at("\"limit_req_zone\" must have \"zone\" parameter".into()))?;
        if zones.iter().any(|z: &Arc<Zone>| z.name == name) { return Err(at(format!("duplicate zone \"{name}\""))) }
        let shm = crate::shm::zone(&format!("limit_req {name}"), size).map_err(at)?;
        zones.push(Arc::new(Zone { name, key: Template::parse(&d.args[0]).map_err(at)?, rate: rate.unwrap_or(1000), shm }));
    }
    Ok(zones)
}

pub fn limit(args: &[String], limits: &[Limit], zones: &[Arc<Zone>]) -> Result<Limit, String> {
    let (mut zone, mut burst, mut delay) = (None, 0, 0);
    let number = |a: &str, v: &str, what: &str| v.parse::<u64>().ok().filter(|&n| n > 0 && n < u64::MAX / 1000).ok_or_else(|| format!("invalid {what} \"{a}\""));
    for a in args {
        let Some((key, value)) = a.split_once('=').filter(|(k, _)| ["zone", "burst", "delay"].contains(k)).or((a == "nodelay").then_some(("nodelay", ""))) else { return Err(format!("invalid parameter \"{a}\"")) };
        match key {
            "zone" => zone = Some(zones.iter().find(|z| z.name == value).cloned().ok_or_else(|| format!("zero size shared memory zone \"{value}\""))?),
            "burst" => burst = number(a, value, "burst value")? * 1000,
            "delay" => delay = number(a, value, "delay")? * 1000,
            _ => delay = u64::MAX,
        }
    }
    let zone = zone.ok_or("\"limit_req\" must have \"zone\" parameter")?;
    if limits.iter().any(|l| Arc::ptr_eq(&l.zone, &zone)) { return Err("\"limit_req\" directive is duplicate".into()) }
    Ok(Limit { zone, burst, delay })
}

fn excess(limit: &Limit, key: &[u8], now: u64) -> u64 {
    let Some(v) = limit.zone.shm.get(key, 0) else { return 0 };
    let (excess, last) = (u64::from_le_bytes(v[..8].try_into().unwrap()), u64::from_le_bytes(v[8..16].try_into().unwrap()));
    (excess + 1000).saturating_sub(limit.zone.rate.saturating_mul(now.saturating_sub(last)) / 1000)
}

pub fn verdict<'a>(limits: &'a [Limit], r: &Request) -> Option<Verdict<'a>> {
    let now = crate::clock::msec();
    let mut found = Vec::new();
    for limit in limits {
        let key = crate::vars::bytes(&limit.zone.key.render(r, &Sent::default()));
        if key.is_empty() || key.len() > usize::from(u16::MAX) { continue }
        let excess = excess(limit, &key, now);
        if excess > limit.burst { return Some(Verdict::Reject(excess, &limit.zone.name)) }
        found.push((limit, key, excess));
    }
    for (limit, key, excess) in &found {
        limit.zone.shm.put(key, &[excess.to_le_bytes(), now.to_le_bytes()].concat(), u64::MAX);
    }
    let delay = |(l, _, e): &&(&Limit, Vec<u8>, u64)| e.saturating_sub(l.delay) * 1000 / l.zone.rate;
    let last = found.last()?;
    let most = found.iter().rev().fold(last, |most, f| if delay(&f) > delay(&most) { f } else { most });
    Some(Verdict::Pass(delay(&most), most.2, &most.0.zone.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directive(args: &[&str]) -> Directive {
        Directive { name: "limit_req_zone".into(), args: args.iter().map(|a| a.to_string()).collect(), block: None, at: "t.conf:1".into() }
    }

    #[test]
    fn zones_and_limits_are_read() {
        let block = [directive(&["$uri", "zone=limit_test_a:64k", "rate=2r/m"]), directive(&["$args", "zone=limit_test_b:64k", "rate=5r/s"])];
        let zones = declare(&block, 32 << 10).unwrap();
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
        let bad = |args: &[&str]| declare(&[directive(args)], 32 << 10).unwrap_err();
        assert_eq!(bad(&["$uri", "zone=x:1k", "rate=1r/s"]), "zone \"zone=x:1k\" is too small in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:y", "rate=1r/s"]), "invalid zone size \"zone=x:y\" in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:1m", "rate=0r/s"]), "invalid rate \"rate=0r/s\" in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:1m", "x"]), "invalid parameter \"x\" in t.conf:1");
        assert_eq!(bad(&["$uri", "rate=1r/s"]), "\"limit_req_zone\" must have \"zone\" parameter in t.conf:1");
        assert_eq!(declare(&[directive(&["$uri", "zone=x:1m"]), directive(&["$uri", "zone=x:1m"])], 0).unwrap_err(), "duplicate zone \"x\" in t.conf:1");
    }

    #[test]
    fn requests_over_the_rate_wait_then_are_rejected() {
        let shm = crate::shm::zone("limit_req test", 64 << 10).unwrap();
        let zone = Arc::new(Zone { name: "z".into(), key: Template::parse("$remote_addr").unwrap(), rate: 16, shm });
        let limits = [Limit { zone, burst: 2000, delay: 1000 }];
        let r = crate::vars::tests::request();
        let verdicts: Vec<_> = (0..4).map(|_| match verdict(&limits, &r).unwrap() { Verdict::Pass(d, e, z) => (d, e, z.to_string()), Verdict::Reject(e, z) => (u64::MAX, e, z.to_string()) }).collect();
        assert_eq!(verdicts.iter().map(|v| (v.0, v.1)).collect::<Vec<_>>(), [(0, 0), (0, 1000), (62500, 2000), (u64::MAX, 3000)]);
        assert_eq!(verdicts[3].2, "z");
        let none = [Limit { zone: Arc::new(Zone { name: "n".into(), key: Template::parse("$arg_none").unwrap(), rate: 1000, shm }), burst: 0, delay: 0 }];
        assert!(verdict(&none, &r).is_none());
    }
}
