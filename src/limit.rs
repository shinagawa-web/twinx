use std::sync::{Arc, OnceLock};

pub use twinx_engine::limit::*;

use crate::vars::{Evaluate, Now, Part, Render, Request, Sent, Template};

#[derive(Debug)]
pub struct Zone {
    pub name: String,
    key: Template,
    rate: u64,
    shm: Shm,
    pub(crate) alerts: OnceLock<Vec<Arc<crate::log::Log>>>,
}

#[derive(Debug, Clone)]
pub struct Limit {
    zone: Arc<Zone>,
    burst: u64,
    delay: u64,
}

#[derive(Debug)]
pub struct ConnZone<K = Template> {
    pub name: String,
    key: K,
    shm: Shm,
}

#[derive(Debug)]
pub struct ConnLimit<K = Template> {
    zone: Arc<ConnZone<K>>,
    max: u32,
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
    shm: Arc<crate::shm::Zone>,
    key: Vec<u8>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.shm.count(&self.key, false, 0);
    }
}

type Shm = OnceLock<Arc<crate::shm::Zone>>;

#[derive(Debug, Default)]
pub struct Zones {
    pub req: Vec<Arc<Zone>>,
    pub conn: Vec<Arc<ConnZone>>,
    pub stream_conn: Vec<Arc<ConnZone<Vec<crate::stream_proxy::Piece>>>>,
}

fn memory(load: &ZoneLoad) -> Result<Arc<crate::shm::Zone>, String> {
    let slot = match load.kind { Kind::Req => crate::shm::REQ_SLOT, Kind::Conn | Kind::StreamConn => crate::shm::CONN_SLOT };
    crate::shm::zone_of(&load.name(), load.size, slot).map_err(|e| format!("{e} in {}", load.at))
}

pub trait Fill {
    fn run(self, zones: &Zones) -> Result<(), String>;
}

impl Fill for ZoneLoad {
    fn run(self, zones: &Zones) -> Result<(), String> {
        let memory = memory(&self)?;
        let slot = match self.kind {
            Kind::Req => zones.req.iter().find(|z| z.name == self.zone).map(|z| &z.shm),
            Kind::Conn => zones.conn.iter().find(|z| z.name == self.zone).map(|z| &z.shm),
            Kind::StreamConn => zones.stream_conn.iter().find(|z| z.name == self.zone).map(|z| &z.shm),
        };
        if let Some(slot) = slot { let _ = slot.set(memory); }
        Ok(())
    }
}

pub fn build_zones(plain: Vec<ReqZonePlain>) -> Vec<Arc<Zone>> {
    plain.into_iter().map(|ReqZonePlain { name, key, rate }| Arc::new(Zone { name, key, rate, shm: Shm::new(), alerts: OnceLock::new() })).collect()
}

pub fn build_conn_zones<K>(plain: Vec<ConnZonePlain<K>>) -> Vec<Arc<ConnZone<K>>> {
    plain.into_iter().map(|ConnZonePlain { name, key }| Arc::new(ConnZone { name, key, shm: Shm::new() })).collect()
}

fn shm(slot: &Shm) -> &Arc<crate::shm::Zone> {
    slot.get().expect("a shared memory zone is used before it is created")
}

pub enum Verdict<'a> {
    Pass(u64, u64, &'a str),
    Reject(u64, &'a str),
    Full(&'a Zone),
}

pub fn built_conn<K>(plain: &[ConnPlain], zones: &[Arc<ConnZone<K>>]) -> Vec<ConnLimit<K>> {
    plain.iter().filter_map(|p| zones.iter().find(|z| z.name == p.zone).map(|zone| ConnLimit { zone: Arc::clone(zone), max: p.max })).collect()
}

fn key(of: &Template, r: &Request) -> Vec<u8> {
    let sent = Sent::default();
    let [Part::Var(var)] = of.0.as_slice() else { return crate::vars::into_bytes(of.render(r, &sent)) };
    var.value(r, &sent, &Now::default()).unwrap_or_default()
}

pub fn hold<'a>(limits: &'a [ConnLimit], r: &Request) -> Option<Result<Vec<Held>, &'a str>> {
    hold_with(limits, |k| key(k, r))
}

pub fn hold_with<'a, K>(limits: &'a [ConnLimit<K>], key: impl Fn(&K) -> Vec<u8>) -> Option<Result<Vec<Held>, &'a str>> {
    let (mut held, mut any) = (Vec::new(), false);
    for limit in limits {
        let key = key(&limit.zone.key);
        if key.is_empty() || key.len() > 255 { continue }
        any = true;
        if !shm(&limit.zone.shm).count(&key, true, limit.max) { return Some(Err(&limit.zone.name)) }
        held.push(Held { shm: Arc::clone(shm(&limit.zone.shm)), key });
    }
    any.then_some(Ok(held))
}

pub fn built(plain: &[ReqPlain], zones: &[Arc<Zone>]) -> Vec<Limit> {
    plain.iter().filter_map(|p| zones.iter().find(|z| z.name == p.zone).map(|zone| Limit { zone: Arc::clone(zone), burst: p.burst, delay: p.delay })).collect()
}

fn stored(excess: u64, now: u64) -> [u8; 16] {
    (u128::from(now) << 64 | u128::from(excess)).to_le_bytes()
}

fn idle(limit: &Limit, v: &[u8], now: u64) -> bool {
    let Ok(v) = v.try_into().map(u128::from_le_bytes) else { return false };
    let (excess, passed) = (v as u64, now.abs_diff((v >> 64) as u64));
    passed >= 60000 && excess <= limit.zone.rate.saturating_mul(passed) / 1000
}

fn account(limit: &Limit, value: [u8; 16], now: u64) -> (u64, u64) {
    let v = u128::from_le_bytes(value);
    let (excess, last) = (v as u64, (v >> 64) as u64);
    let passed = match now.wrapping_sub(last) as i64 {
        ..-60000 => 1,
        ms => ms.max(0) as u64,
    };
    let excess = (excess + 1000).saturating_sub(limit.zone.rate.saturating_mul(passed) / 1000);
    (excess, if passed == 0 { last } else { now })
}

struct Found<'a> {
    limit: &'a Limit,
    key: Vec<u8>,
    excess: u64,
    last: bool,
}

pub fn verdict<'a>(limits: &'a [Limit], r: &Request) -> Option<Verdict<'a>> {
    let now = crate::clock::tick_msec();
    match look_up(limits, r, now) {
        Ok(found) => settle(found, now),
        Err(verdict) => Some(verdict),
    }
}

fn look_up<'a>(limits: &'a [Limit], r: &Request, now: u64) -> Result<Vec<Found<'a>>, Verdict<'a>> {
    let mut found = Vec::new();
    for (i, limit) in limits.iter().enumerate() {
        let key = key(&limit.zone.key, r);
        if key.is_empty() || key.len() > usize::from(u16::MAX) { continue }
        let (mut over, last) = (0, i + 1 == limits.len());
        let kept = shm(&limit.zone.shm).update(&key, |v| {
            let (excess, time) = v.map_or((0, now), |v| account(limit, v, now));
            over = excess;
            if !last { return v.is_none().then(|| stored(0, 0)) }
            (over <= limit.burst).then(|| stored(over, time))
        }, |v| idle(limit, v, now));
        if !kept { return Err(Verdict::Full(&limit.zone)) }
        if over > limit.burst { return Err(Verdict::Reject(over, &limit.zone.name)) }
        found.push(Found { limit, key, excess: over, last });
    }
    Ok(found)
}

fn settle(mut found: Vec<Found>, now: u64) -> Option<Verdict> {
    for Found { limit, key, excess, .. } in found.iter_mut().filter(|f| !f.last) {
        shm(&limit.zone.shm).update(key, |v| {
            let (over, last) = v.map_or((*excess, now), |v| account(limit, v, now));
            *excess = over;
            Some(stored(over, last))
        }, |v| idle(limit, v, now));
    }
    let delay = |f: &Found| f.excess.saturating_sub(f.limit.delay) * 1000 / f.limit.zone.rate;
    let last = found.last()?;
    let most = found.iter().rev().fold(last, |most, f| if delay(f) > delay(most) { f } else { most });
    Some(Verdict::Pass(delay(most), most.excess, &most.limit.zone.name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Directive;

    fn skip(_: ZoneLoad) {}

    fn filled<K>(declare: impl FnOnce(&mut dyn FnMut(ZoneLoad)) -> Result<Vec<ConnZonePlain<K>>, String>) -> Vec<Arc<ConnZone<K>>> {
        let mut loads = Vec::new();
        let zones = build_conn_zones(declare(&mut |l| loads.push(l)).unwrap());
        assert_eq!(zones.len(), loads.len());
        for (zone, load) in zones.iter().zip(&loads) { zone.shm.set(memory(load).unwrap()).unwrap() }
        zones
    }

    fn directive(args: &[&str]) -> Directive {
        Directive { name: "limit_req_zone".into(), args: args.iter().map(|a| a.to_string()).collect(), block: None, at: "t.conf:1".into(), end: "t.conf:1".into() }
    }

    #[test]
    fn zones_and_limits_are_read() {
        let block = [directive(&["$uri", "zone=limit_test_a:64k", "rate=2r/m"]), directive(&["$args", "zone=limit_test_b:64k", "rate=5r/s"])];
        let zones = build_zones(declare_plain(&block, &crate::vars::Names::default(), 32 << 10, &mut skip).unwrap());
        let limit = |args: &[String], limits: &[ReqPlain]| req_plain(args, limits);
        let rate = |p: &ReqPlain| built(std::slice::from_ref(p), &zones)[0].zone.rate;
        let a = limit(&["zone=limit_test_a".into(), "burst=3".into()], &[]).unwrap();
        assert_eq!((rate(&a), a.burst, a.delay), (33, 3000, 0));
        let b = limit(&["zone=limit_test_b".into(), "nodelay".into()], std::slice::from_ref(&a)).unwrap();
        assert_eq!((rate(&b), b.delay), (5000, u64::MAX));
        assert_eq!(limit(&["zone=limit_test_a".into(), "delay=2".into()], &[]).unwrap().delay, 2000);
        assert_eq!(limit(&["zone=limit_test_a".into()], &[a]).unwrap_err(), "\"limit_req\" directive is duplicate");
        assert_eq!(limit(&["zone=none".into()], &[]).unwrap().zone, "none");
        assert_eq!(limit(&["zone=limit_test_a".into(), "burst=0".into()], &[]).unwrap_err(), "invalid burst value \"burst=0\"");
        assert_eq!(limit(&["zone=limit_test_a".into(), "x".into()], &[]).unwrap_err(), "invalid parameter \"x\"");
        assert_eq!(limit(&["burst=1".into()], &[]).unwrap_err(), "\"limit_req\" must have \"zone\" parameter");
        let bad = |args: &[&str]| declare_plain(&[directive(args)], &crate::vars::Names::default(), 32 << 10, &mut skip).unwrap_err();
        assert_eq!(bad(&["$uri", "zone=x:1k", "rate=1r/s"]), "zone \"zone=x:1k\" is too small in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:y", "rate=1r/s"]), "invalid zone size \"zone=x:y\" in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:1m", "rate=0r/s"]), "invalid rate \"rate=0r/s\" in t.conf:1");
        assert_eq!(bad(&["$uri", "zone=x:1m", "x"]), "invalid parameter \"x\" in t.conf:1");
        assert_eq!(bad(&["$uri", "rate=1r/s"]), "\"limit_req_zone\" must have \"zone\" parameter in t.conf:1");
        assert_eq!(declare_plain(&[directive(&["$uri", "zone=x:1m"]), directive(&["$uri", "zone=x:1m"])], &crate::vars::Names::default(), 0, &mut skip).unwrap_err(), "limit_req_zone \"x\" is already bound to key \"$uri\" in t.conf:1");
    }

    #[test]
    fn connections_are_counted_while_held() {
        let zones = filled(|record| declare_conn_plain(&[Directive { name: "limit_conn_zone".into(), args: vec!["$remote_addr".into(), "zone=conn_test:64k".into()], block: None, at: "t.conf:1".into(), end: "t.conf:1".into() }], &crate::vars::Names::default(), 32 << 10, record));
        let plain = |args: [&str; 2], limits: &[ConnPlain]| conn_plain(&args.map(String::from), limits);
        let limit = [plain(["conn_test", "2"], &[]).unwrap()];
        assert_eq!(plain(["conn_test", "1"], &limit).unwrap_err(), "\"limit_conn\" directive is duplicate");
        assert_eq!(plain(["conn_test", "0"], &[]).unwrap_err(), "invalid number of connections \"0\"");
        assert_eq!(plain(["conn_test", "x"], &[]).unwrap_err(), "invalid number of connections \"x\"");
        assert_eq!(plain(["conn_test", "-1"], &[]).unwrap_err(), "invalid number of connections \"-1\"");
        assert_eq!(plain(["conn_test", "9223372036854775808"], &[]).unwrap_err(), "invalid number of connections \"9223372036854775808\"");
        assert_eq!(plain(["conn_test", "65535"], &[]).unwrap().max, 65535);
        assert_eq!(plain(["conn_test", "65536"], &[]).unwrap_err(), "connection limit must be less 65536");
        assert_eq!(plain(["conn_test", "70000"], &[]).unwrap_err(), "connection limit must be less 65536");
        assert_eq!(plain(["conn_test", "9223372036854775807"], &[]).unwrap_err(), "connection limit must be less 65536");
        assert_eq!(plain(["conn_test", "70000"], &limit).unwrap_err(), "\"limit_conn\" directive is duplicate");
        assert_eq!(plain(["none", "1"], &[]).unwrap().zone, "none");
        let bad = |arg: &str| declare_conn_plain(&[Directive { name: "limit_conn_zone".into(), args: vec!["$uri".into(), arg.into()], block: None, at: "t.conf:2".into(), end: "t.conf:2".into() }], &crate::vars::Names::default(), 32 << 10, &mut skip).unwrap_err();
        assert_eq!(bad("x=1"), "invalid parameter \"x=1\" in t.conf:2");
        assert_eq!(bad("zone=a:1k"), "zone \"zone=a:1k\" is too small in t.conf:2");
        let r = crate::vars::tests::request();
        let limits = built_conn(&limit, &zones);
        assert_eq!(limits.len(), 1);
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
        let zone = |name: &str, key: &str| Directive { name: "limit_conn_zone".into(), args: vec![key.into(), format!("zone={name}:64k")], block: None, at: "t.conf:1".into(), end: "t.conf:1".into() };
        let zones: Vec<Arc<ConnZone<Vec<u8>>>> = filled(|record| declare_conn_plain_with(&[zone("conn_with_a", "x"), zone("conn_with_b", "")], 32 << 10, Kind::StreamConn, |k| Ok(k.as_bytes().to_vec()), record));
        assert_eq!(declare_conn_plain_with(&[zone("a", "x"), zone("a", "y")], 32 << 10, Kind::StreamConn, |k| Ok(k.to_string()), &mut skip).unwrap_err(), "limit_conn_zone \"a\" is already bound to key \"x\" in t.conf:1");
        let limit = |args: [&str; 2]| built_conn(&[conn_plain(&args.map(String::from), &[]).unwrap()], &zones).remove(0);
        let a = limit(["conn_with_a", "1"]);
        let empty = limit(["conn_with_b", "1"]);
        assert!(hold_with(std::slice::from_ref(&empty), |k| k.clone()).is_none());
        let held = hold_with(std::slice::from_ref(&a), |k| k.clone()).unwrap().unwrap();
        let other = limit(["conn_with_a", "2"]);
        assert_eq!(hold_with(&[other.clone(), a.clone()], |k| k.clone()).unwrap().unwrap_err(), "conn_with_a");
        drop(held);
        let both = [other, a.clone()];
        assert_eq!(hold_with(&both, |k| k.clone()).unwrap().unwrap_err(), "conn_with_a");
        let held = hold_with(std::slice::from_ref(&a), |k| k.clone()).unwrap().unwrap();
        assert_eq!(held.len(), 1);
    }

    #[test]
    fn a_key_is_what_its_template_renders() {
        let mut r = crate::vars::tests::request();
        r.shared = Default::default();
        for ip in ["192.168.0.1", "244.143.188.128", "1.2.3.4", "0.0.0.0", "f48f:bc80::1", "2001:db8::f4"] {
            r.peer.set((ip.parse::<std::net::IpAddr>().unwrap(), 1).into());
            for text in ["$binary_remote_addr", "$remote_addr", "$uri", "$arg_none", "$arg_b", "$limit_req_status", "a", "$uri$binary_remote_addr"] {
                let of = Template::parse(text).unwrap();
                assert_eq!(key(&of, &r), crate::vars::bytes(&of.render(&r, &Sent::default())), "{text} {ip}");
            }
        }
    }

    #[test]
    fn requests_over_the_rate_wait_then_are_rejected() {
        let shm = Shm::from(crate::shm::zone("limit_req test", 64 << 10).unwrap());
        let zone = Arc::new(Zone { name: "z".into(), key: Template::parse("$remote_addr").unwrap(), rate: 16, shm: shm.clone(), alerts: OnceLock::new() });
        let limits = [Limit { zone, burst: 2000, delay: 1000 }];
        let r = crate::vars::tests::request();
        let verdicts: Vec<_> = (0..4).map(|_| match verdict(&limits, &r).unwrap() { Verdict::Pass(d, e, z) => (d, e, z.to_string()), Verdict::Reject(e, z) => (u64::MAX, e, z.to_string()), Verdict::Full(z) => (u64::MAX, 0, z.name.clone()) }).collect();
        assert_eq!(verdicts.iter().map(|v| (v.0, v.1)).collect::<Vec<_>>(), [(0, 0), (0, 1000), (62500, 2000), (u64::MAX, 3000)]);
        assert_eq!(verdicts[3].2, "z");
        let none = [Limit { zone: Arc::new(Zone { name: "n".into(), key: Template::parse("$arg_none").unwrap(), rate: 1000, shm, alerts: OnceLock::new() }), burst: 0, delay: 0 }];
        assert!(verdict(&none, &r).is_none());
    }

    #[test]
    fn a_request_refused_by_one_zone_counts_in_none() {
        let limit = |name: &str, key: &str, burst: u64| Limit { zone: Arc::new(Zone { name: name.into(), key: Template::parse(key).unwrap(), rate: 1, shm: Shm::from(crate::shm::zone(name, 64 << 10).unwrap()), alerts: OnceLock::new() }), burst, delay: burst };
        let (a, b, none) = (limit("req_two_a", "$remote_addr", 5000), limit("req_two_b", "$remote_addr", 1000), limit("req_two_none", "$arg_none", 0));
        let r = crate::vars::tests::request();
        let key = crate::vars::bytes(&a.zone.key.render(&r, &Sent::default()));
        let kept = |l: &Limit| l.zone.shm.get().unwrap().get(&key, 0).map(|v| account(l, v.try_into().unwrap(), 0).0 - 1000);
        let both = [a.clone(), b.clone()];
        assert!(matches!(verdict(&both, &r), Some(Verdict::Pass(0, 0, _))) && matches!(verdict(&both, &r), Some(Verdict::Pass(..))));
        let before = (kept(&a), kept(&b));
        assert!(before.0.is_some_and(|e| e > 0) && before.1.is_some_and(|e| e > 0));
        assert!(matches!(verdict(&both, &r), Some(Verdict::Reject(_, "req_two_b"))));
        assert_eq!((kept(&a), kept(&b)), before);
        assert!(matches!(verdict(&[a.clone(), none], &r), Some(Verdict::Pass(..))));
        assert!(kept(&a) > before.0);
        assert_eq!(kept(&b), before.1);
    }

    #[test]
    fn a_full_zone_refuses_a_key_it_has_no_room_for() {
        let limit = |name: &str, key: &str| Limit { zone: Arc::new(Zone { name: name.into(), key: Template::parse(key).unwrap(), rate: 1, shm: Shm::from(crate::shm::zone_of(name, 2048, crate::shm::REQ_SLOT).unwrap()), alerts: OnceLock::new() }), burst: 0, delay: 0 };
        let r = crate::vars::tests::request();
        let (long, short) = (limit("req_full", &"k".repeat(3000)), limit("req_other", "short"));
        let both = [long.clone(), short.clone()];
        assert!(matches!(verdict(&both, &r), Some(Verdict::Full(z)) if z.name == "req_full"));
        assert_eq!(short.zone.shm.get().unwrap().get(b"short", 0), None);
        let both = [short.clone(), long];
        assert!(matches!(verdict(&both, &r), Some(Verdict::Full(z)) if z.name == "req_full"));
        assert_eq!(short.zone.shm.get().unwrap().get(b"short", 0), Some(stored(0, 0).to_vec()));
    }

    #[test]
    fn requests_whose_steps_are_interleaved_are_all_counted() {
        let zone = |name: &str| crate::shm::zone_of(name, 32 << 10, crate::shm::REQ_SLOT).unwrap();
        let limit = |name: &str, rate, delay| {
            let shm = Shm::new();
            shm.set(zone(name)).unwrap();
            Limit { zone: Arc::new(Zone { name: name.into(), key: Template::parse("k").unwrap(), rate, shm, alerts: OnceLock::new() }), burst: 5000, delay }
        };
        let limits = [limit("req_interleaved_a", 1000, 0), limit("req_interleaved_b", 1000000, u64::MAX)];
        let r = crate::vars::tests::request();
        let now = 1_000_000;
        let step = |now| look_up(&limits, &r, now).ok().unwrap();
        let (first, second, third) = (step(now), step(now), step(now - 5));
        let passed = |found, now| match settle(found, now) {
            Some(Verdict::Pass(delay, excess, name)) => (delay, excess, name.to_string()),
            _ => panic!("not passed"),
        };
        assert_eq!(passed(first, now).0, 0);
        assert_eq!(passed(second, now), (1000, 1000, "req_interleaved_a".into()));
        assert_eq!(passed(third, now - 5), (2000, 2000, "req_interleaved_a".into()));
        assert_eq!(limits[0].zone.shm.get().unwrap().get(b"k", 0), Some(stored(2000, now).to_vec()));
    }

    #[test]
    fn the_last_zone_keeps_its_time_when_a_clock_is_behind() {
        let limit = Limit { zone: Arc::new(Zone { name: "req_behind".into(), key: Template::parse("k").unwrap(), rate: 1000000, shm: Shm::from(crate::shm::zone_of("req_behind", 32 << 10, crate::shm::REQ_SLOT).unwrap()), alerts: OnceLock::new() }), burst: 5000, delay: 0 };
        let r = crate::vars::tests::request();
        let kept = [1_000_000, 999_995, 1_000_000].map(|now| {
            assert!(look_up(std::slice::from_ref(&limit), &r, now).is_ok());
            limit.zone.shm.get().unwrap().get(b"k", 0)
        });
        assert_eq!(kept, [0, 1000, 2000].map(|excess| Some(stored(excess, 1_000_000).to_vec())));
    }

    #[test]
    fn the_second_step_takes_the_time_passed_as_nginx_does() {
        let limit = Limit { zone: Arc::new(Zone { name: "account".into(), key: Template::parse("k").unwrap(), rate: 1000, shm: Shm::new(), alerts: OnceLock::new() }), burst: 0, delay: 0 };
        let at = |now| account(&limit, stored(3000, 100_000), now);
        assert_eq!([100_000, 100_500, 104_000, 99_999, 40_000, 39_999].map(at), [(4000, 100_000), (3500, 100_500), (0, 104_000), (4000, 100_000), (4000, 100_000), (3999, 39_999)]);
    }

    #[test]
    fn an_entry_is_idle_after_a_minute_once_its_excess_is_gone() {
        let limit = Limit { zone: Arc::new(Zone { name: "idle".into(), key: Template::parse("k").unwrap(), rate: 10, shm: Shm::new(), alerts: OnceLock::new() }), burst: 0, delay: 0 };
        assert_eq!([(0, 59999), (0, 60000), (600, 60000), (601, 60000), (601, 60100)].map(|(e, now)| idle(&limit, &stored(e, 0), now)), [false, true, true, false, true]);
    }
}
