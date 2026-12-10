use std::collections::HashMap;
use std::sync::OnceLock;

pub use twinx_engine::geoip::*;
pub use twinx_engine::vars::GEOIP as VARIABLES;

use crate::vars::Request;

const RECORD: usize = 50;

struct Country { code: Vec<u8>, code3: Vec<u8>, continent: Vec<u8>, name: Vec<u8>, utf8: Vec<u8> }

fn countries() -> &'static [Country] {
    static TABLE: OnceLock<Vec<Country>> = OnceLock::new();
    TABLE.get_or_init(|| include_bytes!("geoip_countries.tsv").split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| {
        let f: Vec<Vec<u8>> = l.split(|b| *b == b'\t').map(<[u8]>::to_vec).collect();
        Country { code: f[0].clone(), code3: f[1].clone(), continent: f[2].clone(), name: f[3].clone(), utf8: f[4].clone() }
    }).collect())
}

fn regions() -> &'static HashMap<(Vec<u8>, i32), Vec<u8>> {
    static TABLE: OnceLock<HashMap<(Vec<u8>, i32), Vec<u8>>> = OnceLock::new();
    TABLE.get_or_init(|| include_bytes!("geoip_regions.tsv").split(|b| *b == b'\n').filter(|l| !l.is_empty()).filter_map(|l| {
        let f: Vec<&[u8]> = l.splitn(3, |b| *b == b'\t').collect();
        Some(((f[0].to_vec(), std::str::from_utf8(f[1]).ok()?.parse().ok()?), f[2].to_vec()))
    }).collect())
}

pub fn region_name(country: &[u8], region: &[u8]) -> Option<Vec<u8>> {
    let (a, b) = (i32::from(*region.first()?), i32::from(region.get(1).copied().unwrap_or(0)));
    let digit = |c: i32| (48..58).contains(&c);
    let alnum = |c: i32| digit(c) || (65..91).contains(&c);
    let code = if digit(a) && digit(b) { (a - 48) * 10 + b - 48 } else if alnum(a) && alnum(b) { (a - 48) * (65 + 26 - 48) + b - 48 + 100 } else { return None };
    regions().get(&(country.to_vec(), code)).cloned()
}

fn latin1_to_utf8(s: &[u8]) -> Vec<u8> {
    s.iter().flat_map(|&c| if c < 0x80 { vec![c] } else { vec![0xc0 | c >> 6, 0x80 | (c & 0x3f)] }).collect()
}

fn cstr(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|b| *b == 0).unwrap_or(s.len())]
}

#[derive(Debug, Default, PartialEq)]
pub struct Record { id: u8, region: Option<Vec<u8>>, city: Option<Vec<u8>>, postal: Option<Vec<u8>>, latitude: f32, longitude: f32, metro: i32, area: i32 }

trait Lookup {
    fn v6(&self) -> bool;
    fn seek(&self, addr: u128, bits: u32) -> u32;
    fn find(&self, addr: u128) -> u32;
    fn country(&self, addr: u128) -> Option<&'static Country>;
    fn pointer(&self, addr: u128) -> Option<usize>;
    fn record(&self, addr: u128) -> Option<Record>;
    fn name(&self, addr: u128) -> Option<Vec<u8>>;
}

impl Lookup for Db {
    fn v6(&self) -> bool {
        matches!(self.kind, 12 | 18 | 21..=25 | 27 | 29..=31 | 33 | 38)
    }

    fn seek(&self, addr: u128, bits: u32) -> u32 {
        let (pair, mut offset) = (2 * self.length, 0usize);
        for depth in (0..bits).rev() {
            let at = pair * offset;
            if at + pair > self.data.len() { break }
            let side = if addr >> depth & 1 == 1 { self.length } else { 0 };
            let x = self.data[at + side..at + side + self.length].iter().rev().fold(0, |x, b| x << 8 | u32::from(*b));
            if x >= self.segments { return x }
            offset = x as usize;
        }
        0
    }

    fn find(&self, addr: u128) -> u32 {
        if self.v6() { return self.seek(addr, 128) }
        self.seek(u128::from(v4(addr)), 32)
    }

    fn country(&self, addr: u128) -> Option<&'static Country> {
        if !self.v6() && v4(addr) == 0 { return None }
        let id = i64::from(self.find(addr)) - i64::from(self.segments);
        countries().get(usize::try_from(id).ok().filter(|i| *i > 0)?)
    }

    fn pointer(&self, addr: u128) -> Option<usize> {
        let seek = self.find(addr);
        (seek != self.segments).then(|| seek as usize + (2 * self.length - 1) * self.segments as usize)
    }

    fn record(&self, addr: u128) -> Option<Record> {
        let at = self.pointer(addr).filter(|p| *p < self.data.len())?;
        let mut buf = self.data[at..self.data.len().min(at + RECORD)].to_vec();
        buf.resize(2 * RECORD, 0);
        let mut rest = &buf[1..];
        let mut text = |utf8: bool| { let s = cstr(rest); rest = &rest[s.len() + 1..]; Some(if utf8 { latin1_to_utf8(s) } else { s.to_vec() }).filter(|s| !s.is_empty()) };
        let (region, city, postal) = (text(false), text(self.utf8), text(false));
        let number = |s: &[u8]| s[..3].iter().rev().fold(0, |x, b| x << 8 | i32::from(*b));
        let coordinate = |s: &[u8]| (f64::from(number(s)) / 10000.0 - 180.0) as f32;
        let mut record = Record { id: buf[0], region, city, postal, latitude: coordinate(rest), longitude: coordinate(&rest[3..]), ..Record::default() };
        if matches!(self.kind, 2 | 30) && countries()[usize::from(buf[0])].code == b"US" {
            let combo = number(&rest[6..]);
            (record.metro, record.area) = (combo / 1000, combo % 1000);
        }
        Some(record)
    }

    fn name(&self, addr: u128) -> Option<Vec<u8>> {
        let at = self.pointer(addr)?;
        let s = cstr(self.data.get(at..)?);
        Some(if self.utf8 { latin1_to_utf8(s) } else { s.to_vec() })
    }
}

fn v4(addr: u128) -> u32 {
    if addr >> 32 == 0xffff { addr as u32 } else { u32::MAX }
}

fn float(v: f32) -> Vec<u8> {
    let mut f = f64::from(v);
    let sign = if f < 0.0 { f = -f; "-" } else { "" };
    let mut whole = f as u64;
    let mut frac = ((f - whole as f64) * 10000.0 + 0.5) as u64;
    if frac == 10000 { (whole, frac) = (whole + 1, 0) }
    format!("{sign}{whole}.{frac:04}").into_bytes()
}

pub fn value(name: &str, r: &Request) -> Option<Vec<u8>> {
    let conf = r.shared.tables.lock().unwrap().as_ref()?.geoip.clone()?;
    let peer = crate::geo::mapped(r.peer.ip());
    let addr = match crate::vars::header(r, "x-forwarded-for") { Some(xff) if !conf.proxies.is_empty() => crate::geo::forwarded(peer, &xff, &conf.proxies, conf.recursive), _ => peer };
    lookup(&conf, name, addr)
}

pub fn stream_value(conf: Option<&Conf>, name: &str, addr: u128) -> Option<Vec<u8>> {
    lookup(conf?, name, addr)
}

fn lookup(conf: &Conf, name: &str, addr: u128) -> Option<Vec<u8>> {
    let name = name.strip_prefix("geoip_")?;
    if let Some(field) = name.strip_prefix("country_") {
        let country = conf.country.as_ref()?;
        let c = country.country(addr)?;
        return Some(match field { "code" => c.code.clone(), "code3" => c.code3.clone(), _ => if country.utf8 { c.utf8.clone() } else { c.name.clone() } });
    }
    if name == "org" { return conf.org.as_ref()?.name(addr) }
    let db = conf.city.as_ref()?;
    let g = db.record(addr)?;
    let c = &countries()[usize::from(g.id)];
    match name {
        "city_continent_code" => Some(c.continent.clone()),
        "city_country_code" => Some(c.code.clone()),
        "city_country_code3" => Some(c.code3.clone()),
        "city_country_name" => (g.id > 0).then(|| if db.utf8 { c.utf8.clone() } else { c.name.clone() }),
        "region" => g.region,
        "region_name" => region_name(&c.code, g.region.as_deref()?),
        "city" => g.city,
        "postal_code" => g.postal,
        "latitude" => Some(float(g.latitude)),
        "longitude" => Some(float(g.longitude)),
        "dma_code" => Some(g.metro.to_string().into_bytes()),
        _ => Some(g.area.to_string().into_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn node(n: u32) -> Vec<u8> {
        n.to_le_bytes()[..3].to_vec()
    }

    fn city() -> Db {
        Db::new(city_data(), false)
    }

    fn city_data() -> Vec<u8> {
        let mut data = Vec::new();
        for i in 0..32 {
            let (l, r) = match i { 4 | 6 => (32, i + 1), 31 => (32, i + 2), _ => (i + 1, 32) };
            data.extend(node(l).into_iter().chain(node(r)));
        }
        data.extend([42, 185]);
        data.extend(b"48\0Moscow\x00119034\0");
        data.extend(node(((55.7543 + 180.0) * 10000.0) as u32));
        data.extend(node(((37.6202 + 180.0) * 10000.0) as u32));
        data.extend([0, 0, 0, 255, 255, 255, 2]);
        data.extend(node(32));
        data
    }

    #[test]
    fn city_records_are_read_as_libgeoip_reads_them() {
        let db = city();
        let at = |a: [u8; 4]| crate::geo::mapped(std::net::IpAddr::from(a));
        let r = db.record(at([10, 0, 0, 1])).unwrap();
        assert_eq!((r.id, r.region.as_deref(), r.city.as_deref(), r.postal.as_deref()), (185, Some(&b"48"[..]), Some(&b"Moscow"[..]), Some(&b"119034"[..])));
        assert_eq!((float(r.latitude), float(r.longitude), r.metro, r.area), (b"55.7543".to_vec(), b"37.6202".to_vec(), 0, 0));
        assert_eq!(db.record(at([10, 0, 0, 2])), None);
        assert_eq!(db.record(u128::from(std::net::Ipv6Addr::LOCALHOST)), None);
    }

    #[test]
    fn stream_variables_look_up_the_connection_address() {
        let conf = Conf { city: Some(city()), ..Conf::default() };
        let at = |a: [u8; 4]| crate::geo::mapped(std::net::IpAddr::from(a));
        let get = |name: &str, addr: u128| lookup(&conf, name, addr);
        assert_eq!(get("geoip_city", at([10, 0, 0, 1])).as_deref(), Some(&b"Moscow"[..]));
        assert_eq!(get("geoip_city_country_code", at([10, 0, 0, 1])).as_deref(), Some(&b"RU"[..]));
        assert_eq!(get("geoip_region_name", at([10, 0, 0, 1])).as_deref(), Some(&b"Moscow City"[..]));
        assert_eq!(get("geoip_latitude", at([10, 0, 0, 1])).as_deref(), Some(&b"55.7543"[..]));
        assert_eq!(get("geoip_city", at([10, 0, 0, 2])), None);
        assert_eq!(get("geoip_city", 0), None);
        assert_eq!(get("geoip_country_code", at([10, 0, 0, 1])), None);
        assert_eq!(get("geoip_org", at([10, 0, 0, 1])), None);
    }

    #[test]
    fn each_built_config_owns_its_geoip_databases() {
        let runs: Vec<_> = (0..4).map(|n| std::thread::spawn(move || {
            let dir = std::env::temp_dir().join(format!("twinx-geoip-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("city.dat");
            std::fs::write(&path, city_data()).unwrap();
            let build = |text: &str| crate::conf::build(&crate::config::parse(&format!("events {{ }} {text}"), Path::new("t.conf"), &crate::disk::Disk).unwrap(), &dir);
            let (server, stream) = ("server { listen 127.0.0.1:8080; }", "server { listen 9000; return $geoip_city; }");
            let a = build(&format!("http {{ geoip_city {0}; {server} }} stream {{ geoip_city {0}; {stream} }}", path.display())).unwrap();
            let b = build(&format!("http {{ {server} }} stream {{ {stream} }}")).unwrap();
            let addr = crate::geo::mapped(std::net::IpAddr::from([10, 0, 0, 1]));
            let http = |c: &crate::conf::Config| c.servers[0].tables.geoip.as_deref().and_then(|g| lookup(g, "geoip_city", addr));
            let stream = |c: &crate::conf::Config| stream_value(c.stream[0].maps.3.as_ref(), "geoip_city", addr);
            assert_eq!((http(&b), stream(&b)), (None, None));
            assert_eq!((http(&a).as_deref(), stream(&a).as_deref()), (Some(&b"Moscow"[..]), Some(&b"Moscow"[..])));
            std::fs::remove_dir_all(&dir).unwrap();
        })).collect();
        runs.into_iter().for_each(|r| r.join().unwrap());
    }

    #[test]
    fn countries_regions_and_numbers_are_libgeoip_s() {
        let ru = &countries()[185];
        assert_eq!((&ru.code[..], &ru.code3[..], &ru.continent[..], &ru.name[..]), (&b"RU"[..], &b"RUS"[..], &b"EU"[..], &b"Russian Federation"[..]));
        assert_eq!(region_name(b"RU", b"48").as_deref(), Some(&b"Moscow City"[..]));
        assert_eq!(region_name(b"CA", b"AB").as_deref(), Some(&b"Alberta"[..]));
        assert_eq!(region_name(b"RU", b"4"), None);
        assert_eq!(latin1_to_utf8(b"a\xe9"), "a\u{e9}".as_bytes());
        assert_eq!([float(-0.00004), float(1.99996), float(-37.5)], [b"-0.0000".to_vec(), b"2.0000".to_vec(), b"-37.5000".to_vec()]);
    }
}
