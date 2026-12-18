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

fn open(files: &dyn Files, d: &Directive, kinds: &[u8], what: &str, notes: &mut Notes) -> Result<Option<Db>, String> {
    let path = &d.args[0];
    let data = match files.bytes(Path::new(path), None) {
        Ok(data) => Some(data),
        Err(Unread::NotGiven) if notes.analyzing() => { notes.note(&d.at, crate::config::not_given(&d.name, Path::new(path))); None }
        Err(Unread::Open(code @ (2 | 20), text)) if crate::nginx_version::since("1.31") => return Err(format!("stat() \"{path}\" failed ({code}: {text}) in {}", d.at)),
        Err(Unread::Read(..)) if crate::nginx_version::since("1.31") => return Err(format!("MMDB_open(\"{path}\") failed: An attempt to read data from the MaxMind DB file failed in {}", d.at)),
        Err(_) => return Err(format!("GeoIP_open(\"{path}\") failed in {}", d.at)),
    };
    let utf8 = match d.args.get(1).map(String::as_str) { None => false, Some("utf8") => true, Some(p) => return Err(format!("invalid parameter \"{p}\" in {}", d.at)) };
    let Some(data) = data else { return Ok(None) };
    if crate::nginx_version::since("1.31") && maxmind(&data) { return Ok(Some(Db { data, kind: 0, segments: 0, length: 0, utf8: true })) }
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

    #[test]
    fn maxmind_databases_are_accepted_from_1_31() {
        let at = |name: &str| Directive { name: name.to_string(), args: vec!["/g.mmdb".to_string()], block: None, at: "t:1".to_string(), end: "t:1".to_string() };
        let mut mmdb = vec![0; 64];
        mmdb.extend(METADATA_MARKER);
        mmdb.extend([0xe0]);
        let files = Bytes(mmdb);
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
