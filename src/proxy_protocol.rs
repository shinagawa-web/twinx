use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::io::AsyncReadExt;

#[derive(Debug, PartialEq)]
pub struct Proxied {
    pub src: Option<SocketAddr>,
    pub dst: Option<SocketAddr>,
}

static CONNECTIONS: Mutex<BTreeMap<u64, Arc<Proxied>>> = Mutex::new(BTreeMap::new());

pub struct Kept(u64);

impl Drop for Kept {
    fn drop(&mut self) {
        CONNECTIONS.lock().unwrap().remove(&self.0);
    }
}

pub fn keep(number: u64, proxied: Proxied) -> Kept {
    CONNECTIONS.lock().unwrap().insert(number, Arc::new(proxied));
    Kept(number)
}

pub fn of(number: u64) -> Option<Arc<Proxied>> {
    CONNECTIONS.lock().unwrap().get(&number).cloned()
}

pub async fn read(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<Proxied, String> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") && line.len() < 107 {
        line.push(stream.read_u8().await.map_err(|_| String::new())?);
    }
    parse(&line).ok_or_else(|| String::from_utf8_lossy(line.strip_suffix(b"\r\n").unwrap_or(&line)).into_owned())
}

fn parse(line: &[u8]) -> Option<Proxied> {
    let text = std::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?.strip_prefix("PROXY ")?;
    if text.starts_with("UNKNOWN") { return Some(Proxied { src: None, dst: None }) }
    let words: Vec<&str> = text.split(' ').collect();
    let [family, src, dst, sport, dport] = words[..] else { return None };
    let addr = |a: &str, p: &str| Some(SocketAddr::new(a.parse::<IpAddr>().ok().filter(|ip| ip.is_ipv4() == (family == "TCP4"))?, p.parse().ok()?));
    if family != "TCP4" && family != "TCP6" { return None }
    Some(Proxied { src: Some(addr(src, sport)?), dst: Some(addr(dst, dport)?) })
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
        assert_eq!(parse(b"PROXY UNKNOWN\r\n"), Some(Proxied { src: None, dst: None }));
        for bad in [&b"BOGUS TCP4 1.1.1.1 1.1.1.1 1 1\r\n"[..], b"PROXY TCP4 ::1 ::1 1 1\r\n", b"PROXY TCP5 1.1.1.1 1.1.1.1 1 1\r\n", b"PROXY TCP4 1.1.1.1 1.1.1.1 1\r\n"] { assert!(parse(bad).is_none()) }
        let mut short: &[u8] = b"BOGUS\r\n";
        assert_eq!(rt.block_on(read(&mut short)).unwrap_err(), "BOGUS");
        let _kept = keep(u64::MAX, Proxied { src: None, dst: None });
        assert!(of(u64::MAX).is_some());
        drop(_kept);
        assert!(of(u64::MAX).is_none());
    }
}
