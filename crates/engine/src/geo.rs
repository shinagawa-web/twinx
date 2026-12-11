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
    Nets(Vec<(Net, String)>),
    Ranges(Vec<(u128, u128, Option<String>)>),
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

fn v4(s: &str) -> Option<u128> {
    s.parse::<Ipv4Addr>().ok().map(|a| mapped(IpAddr::V4(a)))
}

pub fn parse(args: &[String], block: &[Directive], at: &str, stream: bool) -> Result<(String, Geo), String> {
    parse_in(&Names::default(), args, block, at, stream)
}

pub fn parse_in(names: &Names, args: &[String], block: &[Directive], at: &str, stream: bool) -> Result<(String, Geo), String> {
    let name = args.last().and_then(|a| a.strip_prefix('$')).ok_or_else(|| format!("invalid variable name \"{}\" in {at}", args.last().map_or("", |a| a.as_str())))?;
    let source = args.get(..args.len() - 1).and_then(|a| a.first()).map(|a| Template::parse_in(names, a)).transpose().map_err(|e| format!("{e} in {at}"))?;
    let ranges = block.iter().any(|d| d.name == "ranges" && d.args.is_empty());
    let mut geo = Geo { source, proxies: Vec::new(), recursive: false, volatile: false, default: None, kind: if ranges { Kind::Ranges(Vec::new()) } else { Kind::Nets(Vec::new()) } };
    let (mut given, mut places): (Vec<Option<(Net, String)>>, HashMap<Net, usize>) = Default::default();
    for d in block {
        let at = &d.at;
        if d.args.is_empty() && (d.name == "ranges" || !stream && matches!(d.name.as_str(), "proxy_recursive" | "volatile")) { geo.recursive |= d.name == "proxy_recursive"; geo.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid number of the geo parameters in {at}")) }
        let (key, value) = (d.name.as_str(), &d.args[0]);
        if key == "default" { geo.default = Some(value.clone()); continue }
        if key == "proxy" && !stream { geo.proxies.push(net(value).ok_or_else(|| format!("invalid network \"{value}\" in {at}"))?); continue }
        let (target, delete) = if key == "delete" { (value.as_str(), true) } else { (key, false) };
        match &mut geo.kind {
            Kind::Nets(_) => {
                let n = net(target).ok_or_else(|| format!("invalid network \"{target}\" in {at}"))?;
                if let Some(i) = places.remove(&n) { given[i] = None }
                if !delete { places.insert(n, given.len()); given.push(Some((n, value.clone()))) }
            }
            Kind::Ranges(ranges) => {
                let range = target.split_once('-').and_then(|(a, b)| Some((v4(a)?, v4(b)?))).filter(|(a, b)| a <= b);
                let (start, end) = range.ok_or_else(|| format!("invalid range \"{target}\" in {at}"))?;
                ranges.push((start, end, (!delete).then(|| value.clone())));
            }
        }
    }
    if let Kind::Nets(nets) = &mut geo.kind { *nets = given.into_iter().flatten().collect() }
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
            Kind::Nets(nets) => nets.iter().rev().filter(|e| e.0.holds(addr)).max_by_key(|e| e.0.len).map(|e| Some(e.1.clone())),
            Kind::Ranges(ranges) => {
                let addr = if addr >> 32 == 0xffff { addr } else { self::addr("") };
                ranges.iter().rev().find(|e| e.0 <= addr && addr <= e.1).map(|e| e.2.clone())
            }
        };
        found.flatten().or_else(|| self.default.clone()).unwrap_or_default()
    }
}
