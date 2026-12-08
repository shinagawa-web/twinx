use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::io::AsyncReadExt;

#[derive(Debug, PartialEq)]
pub struct Proxied {
    pub src: Option<SocketAddr>,
    pub dst: Option<SocketAddr>,
    pub tlvs: Vec<u8>,
}

const SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const TLVS: &[(&str, u8)] = &[("alpn", 0x01), ("authority", 0x02), ("unique_id", 0x05), ("ssl", 0x20), ("netns", 0x30)];
const SSL_TLVS: &[(&str, u8)] = &[("version", 0x21), ("cn", 0x22), ("cipher", 0x23), ("sig_alg", 0x24), ("key_alg", 0x25)];

impl Proxied {
    pub fn tlv(&self, name: &str) -> Option<Vec<u8>> {
        let (mut tlvs, mut name, mut known) = (&self.tlvs[..], name, TLVS);
        if let Some(rest) = name.strip_prefix("ssl_") {
            let ssl = lookup(tlvs, 0x20).filter(|s| s.len() >= 5)?;
            if rest == "verify" { return Some(u32::from_be_bytes([ssl[1], ssl[2], ssl[3], ssl[4]]).to_string().into_bytes()) }
            (tlvs, name, known) = (&ssl[5..], rest, SSL_TLVS);
        }
        let hex = |h: &str| u64::from_str_radix(h, 16).ok().filter(|_| h.bytes().all(|c| c.is_ascii_hexdigit()));
        let kind = match name.strip_prefix("0x") { Some(h) => u8::try_from(hex(h)?).ok()?, None => known.iter().find(|k| k.0 == name)?.1 };
        lookup(tlvs, kind).map(<[u8]>::to_vec)
    }
}

fn lookup(mut tlvs: &[u8], kind: u8) -> Option<&[u8]> {
    while let [t, hi, lo, rest @ ..] = tlvs {
        let (value, next) = rest.split_at_checked(usize::from(u16::from_be_bytes([*hi, *lo])))?;
        if *t == kind { return Some(value) }
        tlvs = next;
    }
    None
}

static CONNECTIONS: Mutex<BTreeMap<u64, (Arc<Proxied>, Instant)>> = Mutex::new(BTreeMap::new());

pub struct Kept(u64);

impl Drop for Kept {
    fn drop(&mut self) {
        CONNECTIONS.lock().unwrap().remove(&self.0);
    }
}

pub fn keep(number: u64, proxied: Proxied, accepted: Instant) -> Kept {
    CONNECTIONS.lock().unwrap().insert(number, (Arc::new(proxied), accepted));
    Kept(number)
}

pub fn of(number: u64) -> Option<Arc<Proxied>> {
    CONNECTIONS.lock().unwrap().get(&number).map(|p| p.0.clone())
}

pub fn accepted(number: u64) -> Option<Instant> {
    CONNECTIONS.lock().unwrap().get(&number).map(|p| p.1)
}

pub async fn read(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<Proxied, String> {
    let mut line = Vec::new();
    while line != SIGNATURE && (SIGNATURE.starts_with(&line) || !line.ends_with(b"\r\n") && line.len() < 107 && may_start(&line)) {
        line.push(stream.read_u8().await.map_err(|_| String::new())?);
    }
    if line == SIGNATURE {
        let mut head = [0; 4];
        stream.read_exact(&mut head).await.map_err(|_| String::new())?;
        let mut body = vec![0; usize::from(u16::from_be_bytes([head[2], head[3]]))];
        stream.read_exact(&mut body).await.map_err(|_| String::new())?;
        return parse_v2(head[0], head[1], body).ok_or_else(String::new);
    }
    parse(&line).ok_or_else(|| String::from_utf8_lossy(line.strip_suffix(b"\r\n").unwrap_or(&line)).into_owned())
}

fn may_start(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"PROXY ") else { return b"PROXY ".starts_with(line) };
    [&b"UNKNOWN"[..], b"TCP4 ", b"TCP6 "].iter().any(|f| f.starts_with(rest) || rest.starts_with(f))
}

pub fn header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    if crate::unix::is(&src) || crate::unix::is(&dst) || src.is_ipv4() != dst.is_ipv4() { return b"PROXY UNKNOWN\r\n".to_vec() }
    let family = if src.is_ipv4() { "TCP4" } else { "TCP6" };
    format!("PROXY {family} {} {} {} {}\r\n", src.ip(), dst.ip(), src.port(), dst.port()).into_bytes()
}

fn parse_v2(version: u8, family: u8, body: Vec<u8>) -> Option<Proxied> {
    if version & 0xf0 != 0x20 { return None }
    let none = Proxied { src: None, dst: None, tlvs: Vec::new() };
    if version & 0x0f != 1 { return Some(none) }
    let ip = |b: &[u8]| match b.len() { 4 => IpAddr::from(<[u8; 4]>::try_from(b).unwrap()), _ => IpAddr::from(<[u8; 16]>::try_from(b).unwrap()) };
    let half = match family >> 4 { 1 => 4, 2 => 16, _ => return Some(none) };
    if body.len() < 2 * half + 4 { return None }
    let (addrs, tlvs) = body.split_at(2 * half + 4);
    let port = |at: usize| u16::from_be_bytes([addrs[at], addrs[at + 1]]);
    let src = SocketAddr::new(ip(&addrs[..half]), port(2 * half));
    let dst = SocketAddr::new(ip(&addrs[half..2 * half]), port(2 * half + 2));
    Some(Proxied { src: Some(src), dst: Some(dst), tlvs: tlvs.to_vec() })
}

fn parse(line: &[u8]) -> Option<Proxied> {
    let text = std::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?.strip_prefix("PROXY ")?;
    if text.starts_with("UNKNOWN") { return Some(Proxied { src: None, dst: None, tlvs: Vec::new() }) }
    let words: Vec<&str> = text.split(' ').collect();
    let [family, src, dst, sport, dport] = words[..] else { return None };
    let addr = |a: &str, p: &str| Some(SocketAddr::new(a.parse::<IpAddr>().ok().filter(|ip| ip.is_ipv4() == (family == "TCP4"))?, p.parse().ok()?));
    if family != "TCP4" && family != "TCP6" { return None }
    Some(Proxied { src: Some(addr(src, sport)?), dst: Some(addr(dst, dport)?), tlvs: Vec::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_read_up_to_their_end() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let mut input: &[u8] = b"PROXY TCP4 192.0.2.1 192.0.2.2 1234 5678\r\nGET";
        let got = rt.block_on(read(&mut input)).unwrap();
        assert_eq!((got.src.unwrap().to_string(), got.dst.unwrap().to_string(), input), ("192.0.2.1:1234".into(), "192.0.2.2:5678".into(), &b"GET"[..]));
        assert_eq!(parse(b"PROXY TCP6 ::1 ::2 1 2\r\n").unwrap().src.unwrap().to_string(), "[::1]:1");
        assert_eq!(parse(b"PROXY UNKNOWN\r\n"), Some(Proxied { src: None, dst: None, tlvs: Vec::new() }));
        for bad in [&b"BOGUS TCP4 1.1.1.1 1.1.1.1 1 1\r\n"[..], b"PROXY TCP4 ::1 ::1 1 1\r\n", b"PROXY TCP5 1.1.1.1 1.1.1.1 1 1\r\n", b"PROXY TCP4 1.1.1.1 1.1.1.1 1\r\n"] { assert!(parse(bad).is_none()) }
        let mut short: &[u8] = b"BOGUS\r\n";
        assert_eq!(rt.block_on(read(&mut short)).unwrap_err(), "B");
        let mut invalid: &[u8] = b"PROXY INVALID";
        assert_eq!(rt.block_on(read(&mut invalid)).unwrap_err(), "PROXY I");
        let mut unknown: &[u8] = b"PROXY UNKNOWN 1 2\r\nrest";
        assert!(rt.block_on(read(&mut unknown)).is_ok_and(|p| p.src.is_none()) && unknown == b"rest");
        assert!(may_start(b"PROXY TCP") && may_start(b"PROXY TCP4 1.2") && !may_start(b"PROXY TCP5") && !may_start(b"PROXZ"));
        let _kept = keep(u64::MAX, Proxied { src: None, dst: None, tlvs: Vec::new() }, Instant::now());
        assert!(of(u64::MAX).is_some());
        drop(_kept);
        assert!(of(u64::MAX).is_none());
    }

    fn v2(version: u8, family: u8, body: &[u8]) -> Vec<u8> {
        [SIGNATURE, &[version, family], &u16::try_from(body.len()).unwrap().to_be_bytes(), body].concat()
    }

    #[test]
    fn version_2_headers_carry_addresses_and_tlvs() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let read_all = |bytes: Vec<u8>| { let mut input = &bytes[..]; let got = rt.block_on(read(&mut input)); (got, input.to_vec()) };
        let ssl = [&[1, 0, 0, 1, 0][..], &[0x22, 0, 2], b"cn"].concat();
        let tlvs = [&[1, 0, 2][..], b"h2", &[0x20, 0, u8::try_from(ssl.len()).unwrap()], &ssl, &[0xae, 0, 1], b"x"].concat();
        let body = [&[192, 0, 2, 1, 192, 0, 2, 2, 0, 123, 0x16, 0x2e][..], &tlvs].concat();
        let (got, rest) = read_all([v2(0x21, 0x11, &body), b"GET".to_vec()].concat());
        let got = got.unwrap();
        assert_eq!((got.src.unwrap().to_string(), got.dst.unwrap().to_string(), rest), ("192.0.2.1:123".into(), "192.0.2.2:5678".into(), b"GET".to_vec()));
        let tlv = |n: &str| got.tlv(n).map(|v| String::from_utf8_lossy(&v).into_owned());
        assert_eq!([tlv("alpn"), tlv("0x01"), tlv("0x000ae"), tlv("ssl_verify"), tlv("ssl_cn"), tlv("ssl_0x22")].map(Option::unwrap), ["h2", "h2", "x", "256", "cn", "cn"]);
        assert_eq!([tlv("netns"), tlv("0x"), tlv("0xzz"), tlv("0x100"), tlv("bogus"), tlv("ssl_version")], [None, None, None, None, None, None]);
        let six = [[0; 15].as_slice(), &[1], &[0; 15], &[2], &[0, 1, 0, 2]].concat();
        assert_eq!(read_all(v2(0x21, 0x21, &six)).0.unwrap().dst.unwrap().to_string(), "[::2]:2");
        for (version, family, body) in [(0x20, 0x11, &[][..]), (0x21, 0x31, &[]), (0x21, 0x00, &[])] { assert_eq!(read_all(v2(version, family, body)).0.unwrap(), Proxied { src: None, dst: None, tlvs: Vec::new() }) }
        assert!(read_all(v2(0x31, 0x11, &body)).0.is_err());
        assert!(read_all(v2(0x21, 0x11, &[0; 11])).0.is_err());
        assert_eq!(lookup(&[1, 0, 5, 0], 1), None);
    }
}
