use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use crate::config::Directive;
use crate::vars::{Names, Template};

pub const UNIX: Ipv6Addr = Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Family {
    V4,
    V6,
    Unix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    addr: u128,
    len: u32,
    family: Family,
}

impl Net {
    pub fn holds(&self, addr: u128) -> bool {
        self.len == 0 || (self.addr ^ addr) >> (128 - self.len) == 0
    }

    fn end(&self) -> u128 {
        self.addr | u128::MAX.checked_shr(self.len).unwrap_or(0)
    }

    pub fn matches(&self, addr: u128) -> bool {
        self.family == family_of(addr) && (self.family == Family::Unix || self.holds(addr))
    }
}

fn family_of(addr: u128) -> Family {
    if unix().holds(addr) { Family::Unix } else if addr >> 32 == 0xffff { Family::V4 } else { Family::V6 }
}

#[derive(Debug, PartialEq)]
enum Kind {
    Nets(Segments<u32>, Segments<u128>),
    Ranges(Vec<(u128, u128, Arc<str>)>),
}

#[derive(Debug, PartialEq)]
struct Segments<A> {
    starts: Vec<A>,
    values: Vec<Option<Arc<str>>>,
}

impl<A: Ord> Segments<A> {
    fn new(mut nets: Vec<(Net, Arc<str>)>, last: u128, address: impl Fn(u128) -> A) -> Self {
        nets.sort_by_key(|(n, _)| (n.addr, n.len));
        let mut found: Vec<(u128, Option<Arc<str>>)> = Vec::new();
        let mut set = |start: u128, value: Option<Arc<str>>| match found.last_mut() {
            Some(end) if end.0 == start => end.1 = value,
            _ => found.push((start, value)),
        };
        let mut open: Vec<(u128, Arc<str>)> = Vec::new();
        for (net, value) in nets {
            while let Some((end, _)) = open.pop_if(|o| o.0 < net.addr) {
                set(end + 1, open.last().map(|o| o.1.clone()));
            }
            set(net.addr, Some(value.clone()));
            open.push((net.end(), value));
        }
        while let Some((end, _)) = open.pop() {
            if end < last { set(end + 1, open.last().map(|o| o.1.clone())) }
        }
        found.dedup_by(|next, before| next.1 == before.1);
        let (starts, values) = found.into_iter().map(|(start, value)| (address(start), value)).unzip();
        Segments { starts, values }
    }

    fn find(&self, addr: A) -> Option<&str> {
        let after = self.starts.partition_point(|s| *s <= addr);
        self.values[after.checked_sub(1)?].as_deref()
    }
}

#[derive(Default)]
struct Source(OnceLock<Template>);

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Source")
    }
}

impl PartialEq for Source {
    fn eq(&self, other: &Source) -> bool {
        std::ptr::eq(self, other) || self.0.get().is_none() && other.0.get().is_none()
    }
}

#[derive(Debug, PartialEq)]
pub struct Geo {
    source: Source,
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
    Net { addr: mapped(IpAddr::V6(UNIX)), len: 64, family: Family::Unix }
}

pub fn stand_in(ip: IpAddr) -> bool {
    unix().holds(mapped(ip))
}

pub fn denied(rules: &[(Option<Net>, bool)], ip: IpAddr) -> bool {
    verdict(rules, ip) == Some(false)
}

pub fn verdict(rules: &[(Option<Net>, bool)], ip: IpAddr) -> Option<bool> {
    let addr = mapped(ip);
    let listed = |f: Family| rules.iter().any(|(n, _)| n.is_none_or(|n| n.family == f));
    let family = match (family_of(addr), ip) {
        (Family::V4, IpAddr::V6(_)) if !listed(Family::V4) => Family::V6,
        (f, _) => f,
    };
    rules.iter().filter(|(n, _)| n.is_none_or(|n| n.family == family)).find(|(n, _)| n.is_none_or(|n| family == Family::Unix || n.holds(addr))).map(|(_, allow)| *allow)
}

pub fn mapped(ip: IpAddr) -> u128 {
    match ip { IpAddr::V4(a) => u128::from(a.to_ipv6_mapped()), IpAddr::V6(a) => u128::from(a) }
}

pub fn inet_addr(s: &str) -> Option<u32> {
    let (mut addr, mut octet, mut dots) = (0u32, 0u32, 0usize);
    for c in s.bytes() {
        match c {
            b'0'..=b'9' => {
                octet = octet * 10 + u32::from(c - b'0');
                if octet > 255 { return None }
            }
            b'.' => (addr, octet, dots) = ((addr << 8) + octet, 0, dots + 1),
            _ => return None,
        }
    }
    (dots == 3).then(|| (addr << 8) + octet).filter(|a| *a != u32::MAX)
}

pub fn inet6_addr(s: &str) -> Option<Ipv6Addr> {
    let p = s.as_bytes();
    let p = if p.first() == Some(&b':') { &p[1..] } else if p.is_empty() { return None } else { p };
    let mut out = [0u8; 16];
    let (mut at, mut zero, mut digit, mut nibbles, mut word, mut n) = (0usize, None, None, 0, 0u32, 8usize);
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        i += 1;
        if c == b':' {
            if nibbles > 0 {
                digit = Some(i);
                out[at..at + 2].copy_from_slice(&(word as u16).to_be_bytes());
                at += 2;
                n -= 1;
                if n > 0 {
                    (nibbles, word) = (0, 0);
                    continue
                }
            } else if zero.is_none() {
                (digit, zero) = (Some(i), Some(at));
                continue
            }
            return None
        }
        if c == b'.' && nibbles > 0 {
            let d = digit.filter(|_| n >= 2)?;
            word = inet_addr(std::str::from_utf8(&p[d..]).ok()?)?;
            out[at..at + 2].copy_from_slice(&((word >> 16) as u16).to_be_bytes());
            at += 2;
            n -= 1;
            break
        }
        nibbles += 1;
        if nibbles > 4 { return None }
        word = word * 16 + char::from(c).to_digit(16)?;
    }
    if nibbles == 0 && zero.is_none() { return None }
    out[at..at + 2].copy_from_slice(&(word as u16).to_be_bytes());
    at += 2;
    n -= 1;
    match (n, zero) {
        (0, None) => {}
        (1.., Some(z)) => {
            out.copy_within(z..at, z + n * 2);
            out[z..z + n * 2].fill(0);
        }
        _ => return None,
    }
    Some(Ipv6Addr::from(out))
}

pub fn parse_addr(s: &str) -> Option<IpAddr> {
    inet_addr(s).map(|a| IpAddr::V4(a.into())).or_else(|| inet6_addr(s).map(IpAddr::V6))
}

fn atoi(s: &str) -> Option<i64> {
    s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse().ok()).flatten()
}

pub fn parse_addr_port(s: &str) -> Option<SocketAddr> {
    let bare = |a: &str| parse_addr(a).map(|ip| SocketAddr::new(ip, 0));
    if let Some(addr) = bare(s) { return Some(addr) }
    let (host, port) = match s.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((host, "")) => return bare(host),
            Some((host, port)) => (host, port.strip_prefix(':')?),
            None => return None,
        },
        None => s.split_once(':')?,
    };
    let port = atoi(port).filter(|p| (1..=65535).contains(p))?;
    parse_addr(host).map(|ip| SocketAddr::new(ip, port as u16))
}

pub fn ip(s: &str) -> Option<u128> {
    parse_addr(s).map(mapped)
}

pub fn net(s: &str) -> Option<Net> {
    let (addr, len) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
    let ip = parse_addr(addr)?;
    let (max, extra) = if ip.is_ipv4() { (32, 96) } else { (128, 0) };
    let len = len.map_or(Some(max), |l| atoi(l).filter(|n| *n <= i64::from(max)).map(|n| n as u32))? + extra;
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    Some(Net { addr: mapped(ip) & mask, len, family: if ip.is_ipv6() { Family::V6 } else { Family::V4 } })
}

pub fn host_net(ip: IpAddr) -> Net {
    Net { addr: mapped(ip), len: 128, family: if ip.is_ipv6() { Family::V6 } else { Family::V4 } }
}

pub fn cidr(s: &str) -> Option<Net> {
    if s == "255.255.255.255" { Some(host_net(IpAddr::V4(Ipv4Addr::BROADCAST))) } else { net(s) }
}

pub fn low_bits(s: &str, at: &str) -> Option<String> {
    let ip = parse_addr(s.split_once('/').map_or(s, |(a, _)| a))?;
    net(s).filter(|n| n.addr != mapped(ip)).map(|_| format!("low address bits of {s} are meaningless in {at}"))
}

fn v4(s: &str) -> Option<u32> {
    inet_addr(s)
}

type Key = (bool, Net);

fn cidr_key(s: &str, at: &str) -> Result<Key, String> {
    let n = cidr(s).ok_or_else(|| format!("invalid network \"{s}\" in {at}"))?;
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
    let (name, geo) = parse_in(args, block, at, stream, &mut Vec::new())?;
    define(&Names::default(), &geo, args, at)?;
    Ok((name, geo))
}

fn variable<'a>(arg: &'a str, at: &str) -> Result<&'a str, String> {
    arg.strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{arg}\" in {at}"))
}

pub fn define(names: &Names, geo: &Geo, args: &[String], at: &str) -> Result<(), String> {
    let [source, _] = args else { return Ok(()) };
    let var = crate::vars::indexed_in(names, &crate::template::lowered(variable(source, at)?)).map_err(|e| format!("{e} in {at}"))?;
    let _ = geo.source.0.set(crate::template::Template(vec![crate::vars::Part::Var(var)]));
    Ok(())
}

pub fn parse_in(args: &[String], block: &[Directive], at: &str, stream: bool, warnings: &mut Vec<String>) -> Result<(String, Geo), String> {
    if let [source, _] = args { variable(source, at)?; }
    let name = args.last().and_then(|a| a.strip_prefix('$')).ok_or_else(|| format!("invalid variable name \"{}\" in {at}", args.last().map_or("", |a| a.as_str())))?;
    crate::vars::definable(name, if stream { "stream" } else { "http" }).map_err(|e| format!("{e} in {at}"))?;
    let (mut ranges, mut tree) = (false, false);
    let mut geo = Geo { source: Source::default(), proxies: Vec::new(), recursive: false, volatile: !stream && crate::vars::uncached(name), default: None, kind: Kind::Ranges(Vec::new()) };
    let (mut nets, mut all) = (Nets::default(), Chunks::new());
    for d in block {
        let at = &d.at;
        if d.name == "include" && let Some(refusal) = d.args.first() { return Err(format!("{refusal} in {at}")) }
        if d.args.is_empty() && d.name == "ranges" {
            if tree { return Err(format!("the \"ranges\" directive must be the first directive inside \"geo\" block in {at}")) }
            ranges = true;
            continue
        }
        if d.args.is_empty() && (d.name == "volatile" && crate::nginx_version::since("1.29") || !stream && d.name == "proxy_recursive") { geo.recursive |= d.name == "proxy_recursive"; geo.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid number of the geo parameters in {at}")) }
        let (key, value) = (d.name.as_str(), &d.args[0]);
        if key == "proxy" && !stream {
            geo.proxies.push(cidr(value).ok_or_else(|| format!("invalid network \"{value}\" in {at}"))?);
            warnings.extend(low_bits(value, at));
            continue
        }
        if key == "default" && ranges {
            if let Some(old) = &geo.default { warnings.push(format!("duplicate default geo range value: \"{value}\", old value: \"{old}\" in {at}")) }
            geo.default = Some(value.clone());
            continue
        }
        tree |= !ranges;
        if key == "default" {
            nets.add((false, Net { addr: mapped(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), len: 96, family: Family::V4 }), value, key, at, warnings);
            nets.add((true, Net { addr: 0, len: 0, family: Family::V6 }), value, key, at, warnings);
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
        let (v6, v4): (Vec<_>, Vec<_>) = nets.given.into_iter().flatten().partition(|((v6, _), _)| *v6);
        let plain = |nets: Vec<(Key, String)>| nets.into_iter().map(|((_, n), v)| (n, v.into())).collect();
        Kind::Nets(Segments::new(plain(v4), mapped(IpAddr::V4(Ipv4Addr::BROADCAST)), |a| a as u32), Segments::new(plain(v6), u128::MAX, |a| a))
    };
    Ok((name.to_ascii_lowercase(), geo))
}

pub fn octets(ip: IpAddr) -> Vec<u8> {
    match ip { IpAddr::V4(a) => a.octets().to_vec(), IpAddr::V6(a) => a.octets().to_vec() }
}

pub fn addr(text: &str) -> u128 {
    ip(text).unwrap_or(mapped(IpAddr::V4(Ipv4Addr::BROADCAST)))
}

pub fn declare(declared: &mut Declared, name: String, geo: Geo) -> Arc<Geo> {
    let geo = Arc::new(geo);
    declared.retain(|g| g.0 != name);
    declared.push((name, geo.clone()));
    geo
}

pub fn forwarded(addr: u128, xff: &str, proxies: &[Net], recursive: bool) -> u128 {
    forwarded_from(IpAddr::V6(Ipv6Addr::from(addr)), xff, proxies, recursive).map_or(addr, mapped)
}

pub fn forwarded_from(mut ip: IpAddr, mut xff: &str, proxies: &[Net], recursive: bool) -> Option<IpAddr> {
    let mut found = None;
    while proxies.iter().any(|p| p.matches(mapped(ip))) {
        let sep = |c: &u8| *c == b' ' || *c == b',';
        let bytes = xff.as_bytes();
        let end = bytes.len() - bytes.iter().skip(1).rev().take_while(|c| sep(c)).count();
        let list = &xff[..end];
        let split = list.as_bytes().iter().skip(1).rposition(sep).map(|i| i + 1);
        let (head, last) = split.map_or(("", list), |i| (&list[..i], &list[i + 1..]));
        let Some(next) = parse_addr_port(last).map(|a| a.ip()).filter(|a| !stand_in(*a)) else { break };
        (ip, found) = (next, Some(next));
        if !recursive || split.is_none() { break }
        xff = head;
    }
    found
}

thread_local! {
    static EVALUATING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

pub fn once<T>(geo: &Geo, read: impl FnOnce() -> T) -> Option<T> {
    let key = std::ptr::from_ref(geo) as usize;
    if EVALUATING.with_borrow(|e| e.contains(&key)) { return None }
    EVALUATING.with_borrow_mut(|e| e.push(key));
    let value = read();
    EVALUATING.with_borrow_mut(|e| e.retain(|&k| k != key));
    Some(value)
}

pub fn evaluate(geo: &Geo, env: &impl crate::script::Values) -> crate::script::Value {
    use crate::script::Value;
    let source = match geo.source() {
        Some(source) => once(geo, || crate::script::render(source, env).known().map(str::to_string)).unwrap_or_else(|| Some(String::new())),
        None => match env.value(&crate::vars::Var::RemoteAddr) { Value::Known(v) => String::from_utf8(v).ok(), _ => None },
    };
    let Some(key) = source else { return Value::Unknown };
    let xff = match env.value(&crate::vars::Var::Http("x-forwarded-for".into())) {
        Value::Known(v) => String::from_utf8_lossy(&v).into_owned(),
        Value::NotFound => String::new(),
        Value::Unknown => return Value::Unknown,
    };
    let addr = ip(&key).map_or_else(|| addr(""), |a| forwarded(a, &xff, &geo.proxies, geo.recursive));
    Value::Known(crate::vars::bytes(&geo.lookup(addr)))
}

impl Geo {
    pub fn source(&self) -> Option<&Template> {
        self.source.0.get()
    }

    pub fn lookup(&self, addr: u128) -> String {
        let found = match &self.kind {
            Kind::Nets(v4, v6) => if addr >> 32 == 0xffff { v4.find(addr as u32) } else { v6.find(addr) }.map(str::to_string),
            Kind::Ranges(ranges) => {
                let addr = if addr >> 32 == 0xffff { addr } else { self::addr("") };
                ranges.get(ranges.partition_point(|e| e.1 < addr)).filter(|e| e.0 <= addr).map(|e| e.2.to_string())
            }
        };
        found.or_else(|| self.default.clone()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_geo_source_is_one_known_variable() {
        let error = |minor: &str, block: String| {
            let version = crate::nginx_version::NginxVersion::find(minor).unwrap();
            crate::nginx_version::with(Some(version), || {
                let main = crate::config::parse(&format!("events {{ }}\n{block}"), std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
                crate::conf::read(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, None).map_or_else(|r| Some(r.error), |r| r.error.err())
            })
        };
        for minor in ["1.18", "1.31"] {
            for (source, refused) in [
                ("$m", None), ("$IP", None), ("$1", Some("unknown \"1\" variable")), ("$nosuch", Some("unknown \"nosuch\" variable")),
                ("$", Some("invalid variable name \"$\" in t:3")), ("address", Some("invalid variable name \"address\" in t:3")),
                ("$remote_addr$m", Some("unknown \"remote_addr$m\" variable")),
            ] {
                let tables = format!("geo {source} $g {{ default 1; }} map $remote_addr $m {{ ~(?<ip>.*) x; }}");
                assert_eq!(error(minor, format!("http {{\n{tables} server {{ listen 1; return 200 $g; }} }}")).as_deref(), refused, "{minor} http {source}");
                assert_eq!(error(minor, format!("stream {{\n{tables} server {{ listen 1; return $g; }} }}")).as_deref(), refused, "{minor} stream {source}");
            }
            assert_eq!(error(minor, "http { geo $1 $g { default 1; } server { listen 1; location ~ ^/(.*)$ { return 200 $g; } } }".into()).as_deref(), Some("unknown \"1\" variable"));
        }
    }

    #[test]
    fn a_geo_of_a_builtin_variable_is_refused() {
        let refused = |name: &str, stream: bool| parse(&[format!("${name}")], &[], "t:1", stream).err();
        let duplicate = |name: &str| Some(format!("the duplicate \"{name}\" variable in t:1"));
        for stream in [false, true] {
            assert_eq!(refused("remote_addr", stream), duplicate("remote_addr"));
            assert_eq!(refused("Remote_Addr", stream), duplicate("Remote_Addr"));
            for name in ["x", "ssl_cipher", "geoip_city"] { assert_eq!(refused(name, stream), None, "{name}") }
        }
        assert_eq!((refused("uri", false), refused("uri", true)), (duplicate("uri"), None));
        assert_eq!((refused("ssl_preread_protocol", false), refused("ssl_preread_protocol", true)), (None, duplicate("ssl_preread_protocol")));
    }

    fn built(lines: &[String]) -> Geo {
        let block = crate::config::parse(&lines.join("\n"), std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        parse(&["$g".to_string()], &block, "t:1", false).unwrap().1
    }

    #[test]
    fn a_lookup_finds_what_going_through_every_network_finds() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |n: u128| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u128::from(state >> 16) % n
        };
        let mut kinds = [0; 2];
        for round in 0..300 {
            let (mut lines, mut nets) = (Vec::new(), Nets::default());
            let mut edges = vec![0, 1, u128::MAX, mapped(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), mapped(IpAddr::V4(Ipv4Addr::BROADCAST)), 0xffff << 32 | 0x0a00_0001, 0xfffe_ffff_ffff, 1 << 48];
            if round % 3 == 0 {
                lines.push("default d;".to_string());
                for net in ["0.0.0.0/0", "::/0"] { nets.add(cidr_key(net, "t").unwrap(), "d", net, "t", &mut Vec::new()) }
            }
            for i in 0..random(40) {
                let text = if random(2) == 0 {
                    let octet = [0, 10, 128, 255][random(4) as usize];
                    format!("{octet}.{}.{}.{}/{}", random(2) * 255, random(4), random(256), random(33))
                } else {
                    let head = ["::", "2001:db8::", "::ffff:", "ffff:ffff:ffff:ffff:ffff:ffff:"][random(4) as usize];
                    format!("{head}{:x}:{:x}/{}", random(4) * 0x5555, random(0x10000), random(129))
                };
                let key = cidr_key(&text, "t").unwrap();
                edges.extend([key.1.addr, key.1.addr.wrapping_sub(1), key.1.end(), key.1.end().wrapping_add(1)]);
                if random(6) == 0 {
                    lines.push(format!("delete {text};"));
                    nets.delete(key);
                } else {
                    let value = format!("v{}", i % 7);
                    lines.push(format!("{text} {value};"));
                    nets.add(key, &value, &text, "t", &mut Vec::new());
                }
            }
            let geo = built(&lines);
            for addr in edges {
                let v6 = addr >> 32 != 0xffff;
                let scanned = nets.given.iter().flatten().filter(|((six, n), _)| *six == v6 && n.holds(addr)).max_by_key(|((_, n), _)| n.len).map_or("", |e| e.1.as_str());
                assert_eq!(geo.lookup(addr), scanned, "{} in {lines:?}", Ipv6Addr::from(addr));
                kinds[usize::from(v6)] += 1;
            }
        }
        assert!(kinds.iter().all(|n| *n > 1000), "{kinds:?}");
    }

    #[test]
    fn a_range_holds_both_its_ends_and_nothing_beside() {
        let geo = built(&["ranges; default d; 10.0.0.5-10.2.0.9 a; 10.0.1.0-10.0.1.255 b;".to_string()]);
        for (text, value) in [("10.0.0.4", "d"), ("10.0.0.5", "a"), ("10.0.1.0", "b"), ("10.0.1.255", "b"), ("10.0.2.0", "a"), ("10.2.0.9", "a"), ("10.2.0.10", "d"), ("::1", "d")] {
            assert_eq!(geo.lookup(addr(text)), value, "{text}");
        }
    }
}
