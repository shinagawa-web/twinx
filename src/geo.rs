use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use crate::config::Directive;
use crate::vars::{Request, Sent, Template};

#[derive(Debug, Clone, Copy, PartialEq)]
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
    source: Option<Template>,
    proxies: Vec<Net>,
    recursive: bool,
    volatile: bool,
    default: Option<String>,
    kind: Kind,
}

static GEOS: Mutex<Vec<(String, Arc<Geo>)>> = Mutex::new(Vec::new());

thread_local! {
    static READING: std::cell::RefCell<Vec<(String, Arc<Geo>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub type Declared = Vec<(String, Arc<Geo>)>;

pub fn find(name: &str) -> Option<Arc<Geo>> {
    let read = READING.with_borrow(|r| r.iter().find(|g| g.0 == name).map(|g| g.1.clone()));
    read.or_else(|| GEOS.lock().unwrap().iter().find(|g| g.0 == name).map(|g| g.1.clone()))
}

pub fn find_in(declared: &Declared, name: &str) -> Option<Arc<Geo>> {
    declared.iter().find(|g| g.0 == name).map(|g| g.1.clone()).or_else(|| find(name))
}

pub fn unix() -> Net {
    Net { addr: mapped(crate::unix::PEER.ip()), len: 64 }
}

pub fn takes(rule: Option<&Net>, addr: u128) -> bool {
    rule.is_none_or(|n| n.holds(addr) && (*n == unix()) == unix().holds(addr))
}

pub fn mapped(ip: IpAddr) -> u128 {
    match ip { IpAddr::V4(a) => u128::from(a.to_ipv6_mapped()), IpAddr::V6(a) => u128::from(a) }
}

fn ip(s: &str) -> Option<u128> {
    s.parse::<IpAddr>().or_else(|_| s.parse::<std::net::SocketAddr>().map(|a| a.ip())).ok().map(mapped)
}

pub fn net(s: &str) -> Option<Net> {
    let (addr, len) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
    let ip = addr.parse::<IpAddr>().ok()?;
    let (max, extra) = if ip.is_ipv4() { (32, 96) } else { (128, 0) };
    let len = len.map_or(Some(max), |l| l.parse::<u32>().ok().filter(|n| *n <= max))? + extra;
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    Some(Net { addr: mapped(ip) & mask, len })
}

fn v4(s: &str) -> Option<u128> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|a| mapped(IpAddr::V4(a)))
}

pub fn parse(args: &[String], block: &[Directive], at: &str, stream: bool) -> Result<(String, Geo), String> {
    let name = args.last().and_then(|a| a.strip_prefix('$')).ok_or_else(|| format!("invalid variable name \"{}\" in {at}", args.last().map_or("", |a| a.as_str())))?;
    let source = args.get(..args.len() - 1).and_then(|a| a.first()).map(|a| Template::parse(a)).transpose().map_err(|e| format!("{e} in {at}"))?;
    let ranges = block.iter().any(|d| d.name == "ranges" && d.args.is_empty());
    let mut geo = Geo { source, proxies: Vec::new(), recursive: false, volatile: false, default: None, kind: if ranges { Kind::Ranges(Vec::new()) } else { Kind::Nets(Vec::new()) } };
    for d in block {
        let at = &d.at;
        if d.args.is_empty() && (d.name == "ranges" || !stream && matches!(d.name.as_str(), "proxy_recursive" | "volatile")) { geo.recursive |= d.name == "proxy_recursive"; geo.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid number of the geo parameters in {at}")) }
        let (key, value) = (d.name.as_str(), &d.args[0]);
        if key == "default" { geo.default = Some(value.clone()); continue }
        if key == "proxy" && !stream { geo.proxies.push(net(value).ok_or_else(|| format!("invalid network \"{value}\" in {at}"))?); continue }
        let (target, delete) = if key == "delete" { (value.as_str(), true) } else { (key, false) };
        match &mut geo.kind {
            Kind::Nets(nets) => {
                let n = net(target).ok_or_else(|| format!("invalid network \"{target}\" in {at}"))?;
                nets.retain(|e| e.0 != n);
                if !delete { nets.push((n, value.clone())) }
            }
            Kind::Ranges(ranges) => {
                let range = target.split_once('-').and_then(|(a, b)| Some((v4(a)?, v4(b)?))).filter(|(a, b)| a <= b);
                let (start, end) = range.ok_or_else(|| format!("invalid range \"{target}\" in {at}"))?;
                ranges.push((start, end, (!delete).then(|| value.clone())));
            }
        }
    }
    Ok((name.to_string(), geo))
}

pub fn addr(text: &str) -> u128 {
    ip(text).unwrap_or(mapped(IpAddr::V4(std::net::Ipv4Addr::BROADCAST)))
}

pub fn declare(declared: &mut Declared, name: String, geo: Geo) {
    declared.retain(|g| g.0 != name);
    declared.push((name, Arc::new(geo)));
    READING.with_borrow_mut(|r| r.clone_from(declared));
}

pub fn install(declared: Declared) {
    READING.with_borrow_mut(Vec::clear);
    let mut geos = GEOS.lock().unwrap();
    for (name, geo) in declared {
        geos.retain(|g| g.0 != name);
        geos.push((name, geo));
    }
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
    pub fn cached(&self, r: &Request, s: &Sent) -> String {
        let key = std::ptr::from_ref(self) as usize;
        if let Some(v) = r.shared.geo.lock().unwrap().iter().find(|v| v.0 == key && !self.volatile) { return v.1.clone() }
        let value = self.value(r, s);
        if !self.volatile { r.shared.geo.lock().unwrap().push((key, value.clone())) }
        value
    }

    pub fn value(&self, r: &Request, s: &Sent) -> String {
        let found = match &self.source {
            Some(t) => ip(&t.render(r, s)),
            None => Some(mapped(r.peer.ip())).filter(|a| !unix().holds(*a)),
        };
        let addr = match found {
            Some(a) => forwarded(a, &crate::vars::header(r, "x-forwarded-for").unwrap_or_default(), &self.proxies, self.recursive),
            None => addr(""),
        };
        self.lookup(addr)
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    fn geo(args: &[&str], text: &str) -> Result<Geo, String> {
        let block = crate::config::parse(&format!("geo {{ {text} }}"), std::path::Path::new("t"), &crate::disk::Disk).unwrap().remove(0).block.unwrap();
        parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &block, "t:0", false).map(|g| g.1)
    }

    fn at(g: &Geo, addr: &str) -> String {
        let mut r = crate::vars::tests::request();
        r.peer = std::net::SocketAddr::new(addr.parse().unwrap(), 1);
        g.value(&r, &Sent::default())
    }

    #[test]
    fn networks() {
        let g = geo(&["$g"], "127.0.0.0/8 lo; 127.0.0.1 one; 10.0.0.0/8 ten; delete 10.0.0.0/8; ::1/128 six; 0.0.0.0/0 world;").unwrap();
        assert_eq!([at(&g, "127.0.0.1"), at(&g, "127.0.0.2"), at(&g, "10.0.0.1"), at(&g, "::1"), at(&g, "::2")], ["one", "lo", "world", "six", ""]);
        let g = geo(&["$g"], "default d; 192.0.2.0/24 t;").unwrap();
        assert_eq!([at(&g, "192.0.2.9"), at(&g, "::ffff:192.0.2.9"), at(&g, "::3")], ["t", "t", "d"]);
        assert_eq!(geo(&["$g"], "1.2.3.4/33 x;").unwrap_err(), "invalid network \"1.2.3.4/33\" in t:1");
        assert_eq!(geo(&["$g"], "a b c;").unwrap_err(), "invalid number of the geo parameters in t:1");
        assert_eq!(geo(&["g"], "").unwrap_err(), "invalid variable name \"g\" in t:0");
    }

    #[test]
    fn cached_unless_volatile() {
        let (cached, volatile) = (geo(&["$arg_ip", "$g"], "1.1.1.1 a;").unwrap(), geo(&["$arg_ip", "$g"], "volatile; 1.1.1.1 a;").unwrap());
        let mut r = crate::vars::tests::request();
        r.target = "/?ip=1.1.1.1".into();
        assert_eq!((cached.cached(&r, &Sent::default()), volatile.cached(&r, &Sent::default())), ("a".into(), "a".into()));
        r.target = "/?ip=2.2.2.2".into();
        assert_eq!((cached.cached(&r, &Sent::default()), volatile.cached(&r, &Sent::default())), ("a".into(), "".into()));
    }

    #[test]
    fn ranges() {
        let g = geo(&["$g"], "ranges; default d; 127.0.0.0-127.0.0.255 a; 127.0.0.1-127.0.0.2 b; delete 127.0.0.2-127.0.0.2;").unwrap();
        assert_eq!([at(&g, "127.0.0.0"), at(&g, "127.0.0.1"), at(&g, "127.0.0.2"), at(&g, "127.0.1.0")], ["a", "b", "d", "d"]);
        assert_eq!(geo(&["$g"], "ranges; 2.0.0.0-1.0.0.0 x;").unwrap_err(), "invalid range \"2.0.0.0-1.0.0.0\" in t:1");
    }

    #[test]
    fn a_unix_client_or_a_source_that_is_no_address_is_255_255_255_255() {
        let unix = crate::unix::PEER.ip().to_string();
        let g = geo(&["$g"], "default d; 255.255.255.255 none; proxy 0.0.0.0/0;").unwrap();
        let mut r = crate::vars::tests::request();
        r.peer = crate::unix::PEER;
        r.headers.push(("X-Forwarded-For".into(), "192.0.2.1".into()));
        assert_eq!(g.value(&r, &Sent::default()), "none");
        let g = geo(&["$remote_addr", "$g"], "default d; 255.255.255.255 none;").unwrap();
        assert_eq!((g.value(&r, &Sent::default()), at(&g, "10.0.0.1")), ("none".into(), "d".into()));
        let g = geo(&["$g"], "ranges; 0.0.0.0-255.255.255.254 test; default none;").unwrap();
        assert_eq!([at(&g, &unix), at(&g, "::1"), at(&g, "10.0.0.1")], ["none", "none", "test"]);
        let g = geo(&["$g"], "ranges; 255.255.255.0-255.255.255.255 top; default d;").unwrap();
        assert_eq!([at(&g, &unix), at(&g, "::1")], ["top", "top"]);
    }

    #[test]
    fn rules_take_unix_clients_only_as_all_or_unix() {
        let (unix, six, lo) = (mapped(crate::unix::PEER.ip()), ip("::1").unwrap(), ip("127.0.0.1").unwrap());
        assert!(takes(None, unix) && takes(None, six) && takes(None, lo));
        assert!(takes(Some(&super::unix()), unix) && !takes(Some(&super::unix()), six) && !takes(Some(&super::unix()), lo));
        let any6 = net("::/0").unwrap();
        assert!(!takes(Some(&any6), unix) && takes(Some(&any6), six));
        assert!(takes(Some(&net("127.0.0.1").unwrap()), lo) && !takes(Some(&net("127.0.0.1").unwrap()), unix));
    }

    #[test]
    fn forwarded_addresses() {
        let proxies = [net("127.0.0.1").unwrap()];
        let (lo, a, b) = (ip("127.0.0.1").unwrap(), ip("192.0.2.1").unwrap(), ip("10.0.0.1").unwrap());
        assert_eq!(forwarded(lo, "10.0.0.1, 192.0.2.1", &proxies, false), a);
        assert_eq!(forwarded(lo, "192.0.2.1, 127.0.0.1", &proxies, false), lo);
        assert_eq!(forwarded(lo, "192.0.2.1, 127.0.0.1, ", &proxies, true), a);
        assert_eq!(forwarded(lo, "10.0.0.1,127.0.0.1", &proxies, true), b);
        assert_eq!(forwarded(lo, "junk", &proxies, true), lo);
        assert_eq!(forwarded(a, "10.0.0.1", &proxies, true), a);
        assert_eq!(forwarded(lo, "127.0.0.1:80", &proxies, false), lo);
    }
}
