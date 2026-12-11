use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::collections::HashMap;
use std::sync::Arc;

use crate::config::Directive;
use crate::vars::{Names, Template};

pub const UNIX: Ipv6Addr = Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    addr: u128,
    len: u32,
}

impl Net {
    pub fn holds(&self, addr: u128) -> bool {
        self.len == 0 || (self.addr ^ addr) >> (128 - self.len) == 0
    }
}

#[derive(Debug, PartialEq)]
enum Kind {
    Nets(Vec<(bool, Net, String)>),
    Ranges(Vec<(u128, u128, Arc<str>)>),
}

#[derive(Debug, PartialEq)]
pub struct Geo {
    pub source: Option<Template>,
    pub proxies: Vec<Net>,
    pub recursive: bool,
    pub volatile: bool,
    default: Option<String>,
    kind: Kind,
}

pub type Declared = Vec<(String, Arc<Geo>)>;

pub fn find_in(declared: &Declared, name: &str) -> Option<Arc<Geo>> {
    declared.iter().find(|g| g.0 == name).map(|g| g.1.clone())
}

pub fn unix() -> Net {
    Net { addr: mapped(IpAddr::V6(UNIX)), len: 64 }
}

pub fn takes(rule: Option<&Net>, addr: u128) -> bool {
    rule.is_none_or(|n| n.holds(addr) && (*n == unix()) == unix().holds(addr))
}

pub fn mapped(ip: IpAddr) -> u128 {
    match ip { IpAddr::V4(a) => u128::from(a.to_ipv6_mapped()), IpAddr::V6(a) => u128::from(a) }
}

pub fn ip(s: &str) -> Option<u128> {
    s.parse::<IpAddr>().or_else(|_| s.parse::<SocketAddr>().map(|a| a.ip())).ok().map(mapped)
}

pub fn net(s: &str) -> Option<Net> {
    let (addr, len) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
    let ip = addr.parse::<IpAddr>().ok()?;
    let (max, extra) = if ip.is_ipv4() { (32, 96) } else { (128, 0) };
    let len = len.map_or(Some(max), |l| l.parse::<u32>().ok().filter(|n| *n <= max))? + extra;
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    Some(Net { addr: mapped(ip) & mask, len })
}

pub fn low_bits(s: &str, at: &str) -> Option<String> {
    let ip = s.split_once('/').map_or(s, |(a, _)| a).parse::<IpAddr>().ok()?;
    net(s).filter(|n| n.addr != mapped(ip)).map(|_| format!("low address bits of {s} are meaningless in {at}"))
}

fn v4(s: &str) -> Option<u32> {
    s.parse::<Ipv4Addr>().ok().map(u32::from).filter(|a| *a != u32::MAX)
}

type Key = (bool, Net);

fn cidr_key(s: &str, at: &str) -> Result<Key, String> {
    let n = net(s).ok_or_else(|| format!("invalid network \"{s}\" in {at}"))?;
    Ok((s.split_once('/').map_or(s, |(a, _)| a).contains(':'), n))
}

#[derive(Default)]
struct Nets {
    given: Vec<Option<(Key, String)>>,
    places: HashMap<Key, usize>,
}

impl Nets {
    fn add(&mut self, key: Key, value: &str, net: &str, at: &str, warnings: &mut Vec<String>) {
        if let Some(i) = self.places.remove(&key) {
            let old = self.given.iter().flatten().filter(|((v6, n), _)| *v6 == key.0 && n.holds(key.1.addr)).max_by_key(|((_, n), _)| n.len).map_or("", |e| e.1.as_str());
            warnings.push(format!("duplicate network \"{net}\", value: \"{value}\", old value: \"{old}\" in {at}"));
            self.given[i] = None;
        }
        self.places.insert(key, self.given.len());
        self.given.push(Some((key, value.to_string())));
    }

    fn delete(&mut self, key: Key) -> bool {
        let Some(i) = self.places.remove(&key) else { return false };
        self.given[i] = None;
        true
    }
}

type Chunks = std::collections::BTreeMap<u32, Vec<(u32, u32, Arc<str>)>>;

fn chunks(start: u32, end: u32) -> impl Iterator<Item = (u32, u32, u32)> {
    let mut n = Some(start);
    std::iter::from_fn(move || {
        let at = n.filter(|n| *n <= end)?;
        let (h, s, e) = (at >> 16, if at == start { at & 0xffff } else { 0 }, if (at | 0xffff) > end { end & 0xffff } else { 0xffff });
        n = (h != 0xffff).then(|| (at + 0x10000) & 0xffff_0000);
        Some((h, s, e))
    })
}

fn add_range(all: &mut Chunks, (start, end): (u32, u32), value: &str, net: &str, at: &str, warnings: &mut Vec<String>) -> Result<(), String> {
    let shared: Arc<str> = value.into();
    for (h, s, e) in chunks(start, end) {
        let a = all.entry(h).or_default();
        let mut i = a.len();
        let placed = loop {
            if i == 0 { break false }
            i -= 1;
            let (rs, re) = (a[i].0, a[i].1);
            if e < rs { continue }
            if s > re {
                a.insert(i + 1, (s, e, shared.clone()));
            } else if s == rs && e == re {
                warnings.push(format!("duplicate range \"{net}\", value: \"{value}\", old value: \"{}\" in {at}", a[i].2));
                a[i].2 = shared.clone();
            } else if s > rs && e < re {
                let old = a[i].2.clone();
                a.insert(i + 1, (s, e, shared.clone()));
                a.insert(i + 2, (e + 1, re, old));
                a[i].1 = s - 1;
            } else if s == rs && e < re {
                a.insert(i, (s, e, shared.clone()));
                a[i + 1].0 = e + 1;
            } else if s > rs && e == re {
                a.insert(i + 1, (s, e, shared.clone()));
                a[i].1 = s - 1;
            } else {
                return Err(format!("range \"{net}\" overlaps \"{}.{}.{}.{}-{}.{}.{}.{}\" in {at}", h >> 8, h & 0xff, rs >> 8, rs & 0xff, h >> 8, h & 0xff, re >> 8, re & 0xff));
            }
            break true
        };
        if !placed { a.insert(0, (s, e, shared.clone())) }
    }
    Ok(())
}

fn delete_range(all: &mut Chunks, (start, end): (u32, u32)) -> bool {
    let mut found = true;
    for (h, s, e) in chunks(start, end) {
        found &= all.get_mut(&h).and_then(|a| a.iter().position(|r| r.0 == s && r.1 == e).map(|i| a.remove(i))).is_some();
    }
    found
}

pub fn parse(args: &[String], block: &[Directive], at: &str, stream: bool) -> Result<(String, Geo), String> {
    parse_in(&Names::default(), args, block, at, stream, &mut Vec::new())
}

pub fn parse_in(names: &Names, args: &[String], block: &[Directive], at: &str, stream: bool, warnings: &mut Vec<String>) -> Result<(String, Geo), String> {
    let name = args.last().and_then(|a| a.strip_prefix('$')).ok_or_else(|| format!("invalid variable name \"{}\" in {at}", args.last().map_or("", |a| a.as_str())))?;
    let source = args.get(..args.len() - 1).and_then(|a| a.first()).map(|a| Template::parse_in(names, a)).transpose().map_err(|e| format!("{e} in {at}"))?;
    let ranges = block.iter().any(|d| d.name == "ranges" && d.args.is_empty());
    let mut geo = Geo { source, proxies: Vec::new(), recursive: false, volatile: false, default: None, kind: Kind::Nets(Vec::new()) };
    let (mut nets, mut all) = (Nets::default(), Chunks::new());
    for d in block {
        let at = &d.at;
        if d.args.is_empty() && (d.name == "ranges" || !stream && matches!(d.name.as_str(), "proxy_recursive" | "volatile")) { geo.recursive |= d.name == "proxy_recursive"; geo.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid number of the geo parameters in {at}")) }
        let (key, value) = (d.name.as_str(), &d.args[0]);
        if key == "proxy" && !stream {
            geo.proxies.push(net(value).ok_or_else(|| format!("invalid network \"{value}\" in {at}"))?);
            warnings.extend(low_bits(value, at));
            continue
        }
        if key == "default" && ranges {
            if let Some(old) = &geo.default { warnings.push(format!("duplicate default geo range value: \"{value}\", old value: \"{old}\" in {at}")) }
            geo.default = Some(value.clone());
            continue
        }
        if key == "default" {
            nets.add((false, Net { addr: mapped(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), len: 96 }), value, key, at, warnings);
            nets.add((true, Net { addr: 0, len: 0 }), value, key, at, warnings);
            continue
        }
        let (target, delete) = if key == "delete" { (value.as_str(), true) } else { (key, false) };
        if ranges {
            let range = target.split_once('-').and_then(|(a, b)| Some((v4(a)?, v4(b)?))).filter(|(a, b)| a <= b).ok_or_else(|| format!("invalid range \"{target}\" in {at}"))?;
            if !delete { add_range(&mut all, range, value, target, at, warnings)? } else if !delete_range(&mut all, range) { warnings.push(format!("no address range \"{target}\" to delete in {at}")) }
            continue
        }
        let k = cidr_key(target, at)?;
        warnings.extend(low_bits(target, at));
        if !delete { nets.add(k, value, target, at, warnings) } else if !nets.delete(k) { warnings.push(format!("no network \"{target}\" to delete in {at}")) }
    }
    let base = |h: u32, low: u32| mapped(IpAddr::V4(Ipv4Addr::from(h << 16 | low)));
    geo.kind = if ranges {
        let mut merged: Vec<(u128, u128, Arc<str>)> = Vec::new();
        for (start, end, v) in all.into_iter().flat_map(|(h, a)| a.into_iter().map(move |(s, e, v)| (base(h, s), base(h, e), v))) {
            match merged.last_mut() {
                Some(last) if last.1 + 1 == start && last.2 == v => last.1 = end,
                _ => merged.push((start, end, v)),
            }
        }
        Kind::Ranges(merged)
    } else {
        Kind::Nets(nets.given.into_iter().flatten().map(|((v6, n), v)| (v6, n, v)).collect())
    };
    Ok((name.to_ascii_lowercase(), geo))
}

pub fn addr(text: &str) -> u128 {
    ip(text).unwrap_or(mapped(IpAddr::V4(Ipv4Addr::BROADCAST)))
}

pub fn declare(declared: &mut Declared, name: String, geo: Geo) {
    declared.retain(|g| g.0 != name);
    declared.push((name, Arc::new(geo)));
}

pub fn forwarded(mut addr: u128, mut xff: &str, proxies: &[Net], recursive: bool) -> u128 {
    while proxies.iter().any(|p| p.holds(addr)) {
        let list = xff.trim_end_matches([' ', ',']);
        let (head, last) = list.rfind([' ', ',']).map_or(("", list), |i| (&list[..i], &list[i + 1..]));
        let Some(next) = ip(last) else { break };
        addr = next;
        if !recursive || head.is_empty() { break }
        xff = head;
    }
    addr
}

impl Geo {
    pub fn lookup(&self, addr: u128) -> String {
        let found = match &self.kind {
            Kind::Nets(nets) => {
                let v6 = addr >> 32 != 0xffff;
                nets.iter().filter(|e| e.0 == v6 && e.1.holds(addr)).max_by_key(|e| e.1.len).map(|e| e.2.clone())
            }
            Kind::Ranges(ranges) => {
                let addr = if addr >> 32 == 0xffff { addr } else { self::addr("") };
                ranges.get(ranges.partition_point(|e| e.1 < addr)).filter(|e| e.0 <= addr).map(|e| e.2.to_string())
            }
        };
        found.or_else(|| self.default.clone()).unwrap_or_default()
    }
}
