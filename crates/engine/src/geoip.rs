use std::path::Path;

use crate::config::{Directive, Files, Notes, Unread};
use crate::geo::Net;

const COUNTRY_BEGIN: u32 = 16_776_960;
const LARGE_COUNTRY_BEGIN: u32 = 16_515_072;

pub struct Db { pub data: Vec<u8>, pub kind: u8, pub segments: u32, pub length: usize, pub utf8: bool }

impl Db {
    pub fn new(data: Vec<u8>, utf8: bool) -> Db {
        const TWO_SEGMENTS: &[u8] = &[6, 2, 5, 23, 11, 24, 4, 22, 26, 27, 28, 29, 9, 21, 32, 33, 13, 14, 38, 31, 30, 35, 34, 36, 37];
        let (mut kind, mut segments, mut length) = (1, None, 3);
        let mut offset = data.len().checked_sub(3);
        for _ in 0..20 {
            let Some(at) = offset else { break };
            if data[at..at + 3] == [255; 3] {
                let Some(&t) = data.get(at + 3) else { break };
                kind = if t >= 106 { t - 105 } else { t };
                match kind {
                    7 => segments = Some(16_700_000),
                    3 => segments = Some(16_000_000),
                    k if TWO_SEGMENTS.contains(&k) => {
                        segments = data.get(at + 4..at + 7).map(|s| s.iter().rev().fold(0, |x, b| x << 8 | u32::from(*b)));
                        if [5, 23, 11, 24, 4, 22].contains(&k) { length = 4 }
                    }
                    _ => {}
                }
                break;
            }
            offset = at.checked_sub(1);
        }
        let segments = match kind { 1 | 8 | 10 | 12 => COUNTRY_BEGIN, 17 | 18 => LARGE_COUNTRY_BEGIN, _ => segments.unwrap_or(0) };
        Db { data, kind, segments, length, utf8 }
    }
}

#[derive(Default)]
pub struct Conf { pub country: Option<Db>, pub city: Option<Db>, pub org: Option<Db>, pub proxies: Vec<Net>, pub recursive: bool }

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const METADATA_SEARCH: usize = 128 * 1024;

fn maxmind(data: &[u8]) -> bool {
    data[data.len().saturating_sub(METADATA_SEARCH)..].windows(METADATA_MARKER.len()).any(|w| w == METADATA_MARKER)
}

const INVALID_METADATA: &str = "The MaxMind DB file contains invalid metadata";
const UNKNOWN_FORMAT: &str = "The MaxMind DB file is in a format this library can't handle (unknown record size or binary format version)";
const INVALID_DATA: &str = "The MaxMind DB file's data section contains bad data (unknown data type or corrupt data)";
const NO_MATCH: &str = "The lookup path does not match the data (key that doesn't exist, array index bigger than the array, expected array or map where none exists)";

#[derive(Clone, Copy, PartialEq)]
enum Value { Pointer(usize), Text(usize, usize), Map(usize), Array(usize), U16(u64), U32(u64), U64(u64), Other }

fn decode(m: &[u8], at: usize) -> Result<(Value, usize), &'static str> {
    let byte = |i: usize| m.get(i).copied().map(usize::from).ok_or(INVALID_DATA);
    let ctrl = byte(at)?;
    let mut next = at + 1;
    let mut kind = ctrl >> 5;
    if kind == 0 {
        kind = 7 + byte(next)?;
        next += 1;
        if !(8..=15).contains(&kind) || kind == 12 || kind == 13 { return Err(INVALID_DATA) }
    }
    if kind == 1 {
        let size = (ctrl >> 3 & 3) + 1;
        let bytes = m.get(next..next + size).ok_or(INVALID_DATA)?;
        let tail = bytes.iter().fold(0, |x, b| x << 8 | usize::from(*b));
        let pointer = match size { 1 => (ctrl & 7) << 8 | tail, 2 => 2048 + ((ctrl & 7) << 16 | tail), 3 => 526_336 + ((ctrl & 7) << 24 | tail), _ => tail };
        return Ok((Value::Pointer(pointer), next + size));
    }
    let mut size = ctrl & 31;
    let extra = match size { 29 => 1, 30 => 2, 31 => 3, _ => 0 };
    if extra > 0 {
        let bytes = m.get(next..next + extra).ok_or(INVALID_DATA)?;
        size = [0, 29, 285, 65_821][extra] + bytes.iter().fold(0, |x, b| x << 8 | usize::from(*b));
        next += extra;
    }
    match kind {
        7 => return Ok((Value::Map(size), next)),
        11 => return Ok((Value::Array(size), next)),
        14 => return if size > 1 { Err(INVALID_DATA) } else { Ok((Value::Other, next)) },
        _ => {}
    }
    let bytes = m.get(next..next + size).ok_or(INVALID_DATA)?;
    let number = || bytes.iter().fold(0u64, |x, b| x << 8 | u64::from(*b));
    let value = match kind {
        2 => Value::Text(next, size),
        5 if size <= 2 => Value::U16(number()),
        6 if size <= 4 => Value::U32(number()),
        9 if size <= 8 => Value::U64(number()),
        8 if size <= 4 => Value::Other,
        10 if size <= 16 => Value::Other,
        15 if size == 4 => Value::Other,
        3 if size == 8 => Value::Other,
        4 => Value::Other,
        _ => return Err(INVALID_DATA),
    };
    Ok((value, next + size))
}

fn follow(m: &[u8], at: usize) -> Result<(Value, usize), &'static str> {
    match decode(m, at)? {
        (Value::Pointer(to), next) => match decode(m, to)? {
            (Value::Pointer(_), _) => Err(INVALID_DATA),
            (v @ (Value::Map(_) | Value::Array(_)), after) => Ok((v, after)),
            (v, _) => Ok((v, next)),
        },
        found => Ok(found),
    }
}

fn skip(m: &[u8], value: Value, mut next: usize, depth: usize) -> Result<usize, &'static str> {
    if depth >= 512 { return Err(INVALID_METADATA) }
    let (count, pairs) = match value { Value::Map(n) => (n, true), Value::Array(n) => (n, false), _ => return Ok(next) };
    for _ in 0..count {
        if pairs {
            let (key, after) = decode(m, next)?;
            if !matches!(key, Value::Text(..) | Value::Pointer(_)) { return Err(INVALID_DATA) }
            next = after;
        }
        let (v, after) = decode(m, next)?;
        next = skip(m, v, after, depth + 1)?;
    }
    Ok(next)
}

fn lookup(m: &[u8], key: &str) -> Result<(Value, usize), &'static str> {
    let (top, mut next) = follow(m, 0)?;
    let Value::Map(count) = top else { return Err(NO_MATCH) };
    for _ in 0..count {
        let (k, after) = follow(m, next)?;
        let Value::Text(at, len) = k else { return Err(INVALID_DATA) };
        if &m[at..at + len] == key.as_bytes() { return follow(m, after) }
        let (v, after) = decode(m, after)?;
        next = skip(m, v, after, 0)?;
    }
    Err(NO_MATCH)
}

fn number(m: &[u8], key: &str, want: fn(Value) -> Option<u64>) -> Result<u64, &'static str> {
    want(lookup(m, key)?.0).ok_or(INVALID_METADATA)
}

fn strings(m: &[u8], key: &str, map: bool) -> Result<(), &'static str> {
    let (v, mut next) = lookup(m, key)?;
    let count = match (v, map) { (Value::Array(n), false) | (Value::Map(n), true) => n, _ => return Err(INVALID_METADATA) };
    for _ in 0..count * if map { 2 } else { 1 } {
        let (member, after) = follow(m, next)?;
        if !matches!(member, Value::Text(..)) { return Err(if map { INVALID_DATA } else { INVALID_METADATA }) }
        next = after;
    }
    Ok(())
}

fn metadata(data: &[u8]) -> Result<(), &'static str> {
    let search = data.len().saturating_sub(METADATA_SEARCH);
    let marker = data[search..].windows(METADATA_MARKER.len()).rposition(|w| w == METADATA_MARKER).map(|at| search + at).ok_or(INVALID_METADATA)?;
    let m = &data[marker + METADATA_MARKER.len()..];
    if m.is_empty() { return Err(INVALID_METADATA) }
    let u16 = |v| if let Value::U16(n) = v { Some(n) } else { None };
    if let Ok(major) = number(m, "binary_format_major_version", u16) && major != 0 && major != 2 { return Err(UNKNOWN_FORMAT) }
    let nodes = number(m, "node_count", |v| if let Value::U32(n) = v { Some(n) } else { None })?;
    if nodes == 0 { return Err(INVALID_METADATA) }
    let record = number(m, "record_size", u16)?;
    if record == 0 { return Err(INVALID_METADATA) }
    if ![24, 28, 32].contains(&record) { return Err(UNKNOWN_FORMAT) }
    let ip = number(m, "ip_version", u16)?;
    if ip != 4 && ip != 6 { return Err(INVALID_METADATA) }
    if !matches!(lookup(m, "database_type")?.0, Value::Text(..)) { return Err(INVALID_METADATA) }
    strings(m, "languages", false)?;
    let major = number(m, "binary_format_major_version", u16)?;
    if major == 0 { return Err(INVALID_METADATA) }
    number(m, "binary_format_minor_version", u16)?;
    if number(m, "build_epoch", |v| if let Value::U64(n) = v { Some(n) } else { None })? == 0 { return Err(INVALID_METADATA) }
    strings(m, "description", true)?;
    if major != 2 { return Err(UNKNOWN_FORMAT) }
    if marker < 16 || nodes * (record / 4) > (marker - 16) as u64 { return Err(INVALID_METADATA) }
    Ok(())
}

fn open(files: &dyn Files, d: &Directive, kinds: &[u8], what: &str, notes: &mut Notes) -> Result<Option<Db>, String> {
    let path = &d.args[0];
    let data = match files.bytes(&crate::try_files::os_path(path), None) {
        Ok(data) => Some(data),
        Err(Unread::NotGiven) if notes.analyzing() => { notes.note(&d.at, crate::config::not_given(&d.name, Path::new(path))); None }
        Err(Unread::Open(code @ (2 | 20), text)) if crate::nginx_version::since("1.31") => return Err(format!("stat() \"{path}\" failed ({code}: {text}) in {}", d.at)),
        Err(Unread::Read(..)) if crate::nginx_version::since("1.31") => return Err(format!("MMDB_open(\"{path}\") failed: An attempt to read data from the MaxMind DB file failed in {}", d.at)),
        Err(_) => return Err(format!("GeoIP_open(\"{path}\") failed in {}", d.at)),
    };
    let utf8 = match d.args.get(1).map(String::as_str) { None => false, Some("utf8") => true, Some(p) => return Err(format!("invalid parameter \"{p}\" in {}", d.at)) };
    let Some(data) = data else { return Ok(None) };
    if crate::nginx_version::since("1.31") && maxmind(&data) {
        metadata(&data).map_err(|e| format!("MMDB_open(\"{path}\") failed: {e} in {}", d.at))?;
        return Ok(Some(Db { data, kind: 0, segments: 0, length: 0, utf8: true }));
    }
    let db = Db::new(data, utf8);
    if !kinds.contains(&db.kind) { return Err(format!("invalid GeoIP {what}database \"{path}\" type:{} in {}", db.kind, d.at)) }
    Ok(Some(db))
}

pub fn parse(files: &dyn Files, block: &[Directive], notes: &mut Notes, warnings: &mut Vec<String>) -> Result<Conf, String> {
    let mut conf = Conf::default();
    for d in block {
        match d.name.as_str() {
            "geoip_country" => conf.country = open(files, d, &[1, 12], "", notes)?,
            "geoip_city" => conf.city = open(files, d, &[6, 2, 31, 30], "City ", notes)?,
            "geoip_org" => conf.org = open(files, d, &[4, 5, 11, 9, 22, 23, 24, 21], "", notes)?,
            "geoip_proxy" => {
                conf.proxies.push(crate::geo::cidr(&d.args[0]).ok_or_else(|| format!("invalid network \"{}\" in {}", d.args[0], d.at))?);
                warnings.extend(crate::geo::low_bits(&d.args[0], &d.at));
            }
            "geoip_proxy_recursive" => conf.recursive = crate::units::flag(d)?,
            _ => {}
        }
    }
    Ok(conf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::Mem;

    struct Bytes(Vec<u8>);

    impl Files for Bytes {
        fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> { Ok((self.0.clone(), ())) }
        fn bytes(&self, _: &Path, _: Option<u64>) -> Result<Vec<u8>, Unread> { Ok(self.0.clone()) }
        fn glob(&self, _: &Path) -> Option<Vec<std::path::PathBuf>> { None }
    }

    #[test]
    fn configuration_is_parsed_into_its_own_conf() {
        let at = |name: &str, args: &[&str]| Directive { name: name.to_string(), args: args.iter().map(ToString::to_string).collect(), block: None, at: "t:1".to_string(), end: "t:1".to_string() };
        let parse = |files: &Mem, block: &[Directive]| super::parse(files, block, &mut Notes::default(), &mut Vec::new());
        let http = parse(&Mem(Vec::new()), &[at("geoip_proxy", &["10.0.0.0/8"]), at("geoip_proxy_recursive", &["on"])]).unwrap();
        assert_eq!((http.proxies.len(), http.recursive), (1, true));
        let stream = parse(&Mem(Vec::new()), &[at("geoip_proxy", &["192.0.2.0/24"])]).unwrap();
        assert_eq!((stream.proxies.len(), stream.recursive), (1, false));
        assert!(parse(&Mem(Vec::new()), &[at("geoip_proxy", &["bad"])]).is_err());
        assert!(parse(&Mem(Vec::new()), &[at("geoip_country", &["/nonexistent/GeoIP.dat"])]).is_err());
    }

    fn text(s: &str) -> Vec<u8> {
        let mut out = vec![0x40 | s.len() as u8];
        out.extend(s.as_bytes());
        out
    }

    fn valid_metadata() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("node_count", vec![0xc1, 1]),
            ("record_size", vec![0xa1, 24]),
            ("ip_version", vec![0xa1, 4]),
            ("database_type", text("GeoLite2-Country")),
            ("languages", [vec![0x01, 0x04], text("en")].concat()),
            ("binary_format_major_version", vec![0xa1, 2]),
            ("binary_format_minor_version", vec![0xa0]),
            ("build_epoch", vec![0x01, 0x02, 1]),
            ("description", [vec![0xe1], text("en"), text("test")].concat()),
        ]
    }

    fn mmdb(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0; 64];
        out.extend(METADATA_MARKER);
        out.push(0xe0 | pairs.len() as u8);
        for (key, value) in pairs {
            out.extend(text(key));
            out.extend(value);
        }
        out
    }

    fn opened(data: Vec<u8>) -> Result<bool, String> {
        let at = Directive { name: "geoip_country".to_string(), args: vec!["/g.mmdb".to_string()], block: None, at: "t:1".to_string(), end: "t:1".to_string() };
        let files = Bytes(data);
        crate::nginx_version::with(crate::nginx_version::NginxVersion::find("1.31").ok(), || super::parse(&files, &[at], &mut Notes::default(), &mut Vec::new()).map(|c| c.country.is_some()))
    }

    #[test]
    fn maxmind_metadata_is_checked_as_libmaxminddb_does_from_1_31() {
        let failed = |e: &str| Err(format!("MMDB_open(\"/g.mmdb\") failed: {e} in t:1"));
        assert_eq!(opened(mmdb(&valid_metadata())), Ok(true));
        let case = [vec![0; 64], b"\xab\xcd\xefMaxMind.com\xe0\x01\x02broken".to_vec()].concat();
        assert_eq!(opened(case), failed(NO_MATCH));
        let with = |key: &str, value: Vec<u8>| mmdb(&valid_metadata().into_iter().map(|(k, v)| (k, if k == key { value.clone() } else { v })).collect::<Vec<_>>());
        let without = |key: &str| mmdb(&valid_metadata().into_iter().filter(|(k, _)| *k != key).collect::<Vec<_>>());
        assert_eq!(opened(with("record_size", vec![0xa1, 20])), failed(UNKNOWN_FORMAT));
        assert_eq!(opened(with("binary_format_major_version", vec![0xa1, 3])), failed(UNKNOWN_FORMAT));
        assert_eq!(opened(with("node_count", vec![0xa1, 1])), failed(INVALID_METADATA));
        assert_eq!(opened(with("ip_version", vec![0xa1, 5])), failed(INVALID_METADATA));
        assert_eq!(opened(with("build_epoch", vec![0x00, 0x02])), failed(INVALID_METADATA));
        assert_eq!(opened(with("node_count", vec![0xc2, 1, 0])), failed(INVALID_METADATA));
        assert_eq!(opened(without("description")), failed(NO_MATCH));
        assert_eq!(opened(with("languages", [vec![0x01, 0x04], vec![0xa1, 1]].concat())), failed(INVALID_METADATA));
        assert_eq!(opened(with("database_type", vec![0x5f])), failed(INVALID_DATA));
        let mut marker_only = vec![0; 64];
        marker_only.extend(METADATA_MARKER);
        assert_eq!(opened(marker_only), failed(INVALID_METADATA));
    }

    #[test]
    fn maxmind_databases_are_accepted_from_1_31() {
        let at = |name: &str| Directive { name: name.to_string(), args: vec!["/g.mmdb".to_string()], block: None, at: "t:1".to_string(), end: "t:1".to_string() };
        let files = Bytes(mmdb(&valid_metadata()));
        let at_minor = |minor| crate::nginx_version::NginxVersion::find(minor).ok();
        let city = |minor| crate::nginx_version::with(at_minor(minor), || super::parse(&files, &[at("geoip_city")], &mut Notes::default(), &mut Vec::new()).map(|c| c.city.map(|db| db.kind)));
        assert_eq!(city("1.31"), Ok(Some(0)));
        assert_eq!(city("1.30"), Err("invalid GeoIP City database \"/g.mmdb\" type:1 in t:1".to_string()));
        let country = crate::nginx_version::with(at_minor("1.31"), || super::parse(&files, &[at("geoip_country")], &mut Notes::default(), &mut Vec::new()).map(|c| c.country.is_some()));
        assert_eq!(country, Ok(true));
    }

    #[test]
    fn a_missing_file_fails_stat_from_1_31() {
        struct Missing;
        impl Files for Missing {
            fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> { Err::<(Vec<u8>, ()), _>(String::new()) }
            fn bytes(&self, _: &Path, _: Option<u64>) -> Result<Vec<u8>, Unread> { Err(Unread::Open(2, "No such file or directory".to_string())) }
            fn glob(&self, _: &Path) -> Option<Vec<std::path::PathBuf>> { None }
        }
        let at = Directive { name: "geoip_country".to_string(), args: vec!["/g.dat".to_string()], block: None, at: "t:1".to_string(), end: "t:1".to_string() };
        let country = |minor| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || super::parse(&Missing, std::slice::from_ref(&at), &mut Notes::default(), &mut Vec::new()).map(|_| ()));
        assert_eq!(country("1.30"), Err("GeoIP_open(\"/g.dat\") failed in t:1".to_string()));
        assert_eq!(country("1.31"), Err("stat() \"/g.dat\" failed (2: No such file or directory) in t:1".to_string()));
    }

    #[test]
    fn a_directory_fails_mmdb_open_from_1_31() {
        struct Directory;
        impl Files for Directory {
            fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> { Err::<(Vec<u8>, ()), _>(String::new()) }
            fn bytes(&self, _: &Path, _: Option<u64>) -> Result<Vec<u8>, Unread> { Err(Unread::Read(21, "Is a directory".to_string())) }
            fn glob(&self, _: &Path) -> Option<Vec<std::path::PathBuf>> { None }
        }
        let at = Directive { name: "geoip_country".to_string(), args: vec!["/g".to_string()], block: None, at: "t:1".to_string(), end: "t:1".to_string() };
        let country = |minor| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || super::parse(&Directory, std::slice::from_ref(&at), &mut Notes::default(), &mut Vec::new()).map(|_| ()));
        assert_eq!(country("1.30"), Err("GeoIP_open(\"/g\") failed in t:1".to_string()));
        assert_eq!(country("1.31"), Err("MMDB_open(\"/g\") failed: An attempt to read data from the MaxMind DB file failed in t:1".to_string()));
    }

    #[test]
    fn database_types_come_from_the_structure_info() {
        let mut org = vec![0; 8];
        org.extend(b"\xff\xff\xff\x05\x20\x00\x00");
        let db = Db::new(org, false);
        assert_eq!((db.kind, db.segments, db.length), (5, 32, 4));
        let country = Db::new(vec![0; 12], false);
        assert_eq!((country.kind, country.segments, country.length), (1, COUNTRY_BEGIN, 3));
        assert_eq!(Db::new(b"\xff\xff\xff\x6a".to_vec(), false).kind, 1);
    }
}
