use core::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::vars::Template;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Addr { Inet(SocketAddr), Unix(Arc<std::path::Path>), Name(Arc<str>, u16) }

impl From<SocketAddr> for Addr {
    fn from(a: SocketAddr) -> Addr { Addr::Inet(a) }
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { Addr::Inet(a) => a.fmt(f), Addr::Unix(path) => write!(f, "unix:{}", path.display()), Addr::Name(name, port) => write!(f, "{name}:{port}") }
    }
}

impl Addr {
    pub fn with_uri(&self, uri: &str) -> String {
        format!("{self}{}{uri}", if matches!(self, Addr::Unix(_)) { ":" } else { "" })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    pub addr: Addr,
    pub name: Arc<str>,
    pub route: Option<String>,
    pub weight: i64,
    pub max_fails: u64,
    pub fail_timeout: u64,
    pub backup: bool,
    pub down: bool,
    pub drain: bool,
    pub max_conns: u64,
}

impl Peer {
    pub fn new(addr: impl Into<Addr>) -> Peer {
        let addr = addr.into();
        Peer { name: addr.to_string().into(), addr, route: None, weight: 1, max_fails: 1, fail_timeout: 10, backup: false, down: false, drain: false, max_conns: 0 }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Balance { #[default] RoundRobin, IpHash, LeastConn, Random(bool), Hash(Template), Consistent(Template, Vec<(u32, usize)>) }

#[derive(Debug, Clone, PartialEq)]
pub enum Expires { Max, In(i64) }

#[derive(Debug, Clone, PartialEq)]
pub struct StickyCookie {
    pub name: String,
    pub expires: Option<Expires>,
    pub domain: Option<Template>,
    pub path: Option<String>,
    pub samesite: Option<Template>,
    pub secure: bool,
    pub httponly: bool,
}

impl StickyCookie {
    pub fn parse(names: &crate::vars::Names, args: &[String]) -> Result<StickyCookie, String> {
        if args[0].is_empty() { return Err("\"sticky\" directive empty cookie name".into()) }
        let mut c = StickyCookie { name: args[0].clone(), expires: None, domain: None, path: None, samesite: None, secure: false, httponly: false };
        let mut seen: Vec<&str> = Vec::new();
        for a in &args[1..] {
            let (key, value) = a.split_once('=').map_or((a.as_str(), None), |(k, v)| (k, Some(v)));
            let flag = matches!(key, "secure" | "httponly");
            if !matches!(key, "expires" | "domain" | "path" | "samesite" | "secure" | "httponly") || flag == value.is_some() { return Err(format!("unknown parameter \"{a}\"")) }
            if seen.contains(&key) { return Err(format!("\"sticky\" directive parameter \"{key}\" is duplicate")) }
            seen.push(key);
            let value = value.unwrap_or_default();
            if value.is_empty() && matches!(key, "domain" | "path") { return Err(format!("\"sticky\" directive no value for \"{key}\"")) }
            let invalid = || format!("\"sticky\" directive invalid \"{key}\" parameter value");
            match key {
                "expires" if value == "max" => c.expires = Some(Expires::Max),
                "expires" => c.expires = Some(Expires::In(crate::expires::parse_time(value).filter(|t| *t >= 0).ok_or_else(invalid)?)),
                "domain" => c.domain = Some(Template::parse_in(names, value)?),
                "path" => c.path = Some(value.to_string()),
                "samesite" => {
                    let t = Template::parse_in(names, value)?;
                    if t.fixed().is_some_and(|f| samesite(f).is_none()) { return Err(invalid()) }
                    c.samesite = Some(t)
                }
                "secure" => c.secure = true,
                _ => c.httponly = true,
            }
        }
        Ok(c)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LearnPlain {
    pub lookup: Vec<Template>,
    pub create: Vec<Template>,
    pub zone: (String, u64),
    pub timeout: u64,
    pub header: bool,
}

impl LearnPlain {
    pub fn parse(host: &dyn crate::host::Host, names: &crate::vars::Names, args: &[String]) -> Result<LearnPlain, String> {
        let (mut lookup, mut create, mut zone, mut timeout, mut header) = (Vec::new(), Vec::new(), None, None, false);
        for a in args {
            let var = |v: &str, name: &str| match v.strip_prefix('$') {
                Some(_) => Template::parse_in(names, v),
                None => Err(format!("\"sticky\" directive missing variable in the \"{name}\" parameter")),
            };
            if let Some(z) = a.strip_prefix("zone=") {
                if zone.is_some() { return Err("\"sticky\" directive duplicate zone".into()) }
                let Some((name, size)) = z.split_once(':') else { return Err("\"sticky\" directive zone size is not specified".into()) };
                if name.is_empty() { return Err("\"sticky\" directive zone name is not specified".into()) }
                let size = crate::units::size(size).map_err(|_| "\"sticky\" directive invalid zone size")?;
                if size < 8 * host.page_size() { return Err("\"sticky\" directive zone is too small".into()) }
                zone = Some((name.to_string(), size));
            } else if let Some(t) = a.strip_prefix("timeout=") {
                if timeout.is_some() { return Err("\"sticky\" directive duplicate timeout".into()) }
                timeout = Some(crate::units::millis(t).ok().map(|t| t.as_millis() as u64).filter(|t| *t > 0).ok_or("\"sticky\" directive invalid timeout")?);
            } else if let Some(v) = a.strip_prefix("create=") {
                create.push(var(v, "create")?);
            } else if let Some(v) = a.strip_prefix("lookup=") {
                lookup.push(var(v, "lookup")?);
            } else if a == "header" {
                header = true;
            } else {
                return Err(format!("unknown parameter \"{a}\""))
            }
        }
        if lookup.is_empty() { return Err("\"sticky\" directive \"lookup\" parameter is not specified".into()) }
        if create.is_empty() { return Err("\"sticky\" directive \"create\" parameter is not specified".into()) }
        let zone = zone.ok_or("\"sticky\" directive \"zone\" parameter is not specified")?;
        Ok(LearnPlain { lookup, create, zone, timeout: timeout.unwrap_or(600_000), header })
    }
}

pub fn samesite(v: &str) -> Option<&str> {
    ["strict", "lax", "none"].iter().any(|s| v.eq_ignore_ascii_case(s)).then_some(v)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Keepalive {
    pub max: u64,
    pub local: bool,
    pub requests: u64,
    pub time: Duration,
    pub timeout: Duration,
}

impl Default for Keepalive {
    fn default() -> Keepalive {
        let since = crate::nginx_version::since;
        Keepalive { max: if since("1.29") { 32 } else { 0 }, local: since("1.29"), requests: if since("1.19") { 1000 } else { 100 }, time: Duration::from_secs(3600), timeout: Duration::from_secs(60) }
    }
}

#[derive(Debug, Clone)]
pub struct Resolving {
    pub peer: Peer,
    pub host: String,
    pub port: u16,
    pub service: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_parameters_of_a_sticky_cookie_are_refused() {
        let args = |a: &str| a.split(' ').map(String::from).collect::<Vec<_>>();
        let err = |a: &str| StickyCookie::parse(&crate::vars::Names::default(), &args(a)).unwrap_err();
        assert_eq!(err(""), "\"sticky\" directive empty cookie name");
        assert_eq!(err("s foo"), "unknown parameter \"foo\"");
        assert_eq!(err("s secure=1"), "unknown parameter \"secure=1\"");
        assert_eq!(err("s expires=-1"), "\"sticky\" directive invalid \"expires\" parameter value");
        assert_eq!(err("s samesite=bad"), "\"sticky\" directive invalid \"samesite\" parameter value");
        assert_eq!(err("s samesite="), "\"sticky\" directive invalid \"samesite\" parameter value");
        assert_eq!(err("s expires="), "\"sticky\" directive invalid \"expires\" parameter value");
        assert_eq!(err("s domain="), "\"sticky\" directive no value for \"domain\"");
        assert_eq!(err("s secure secure"), "\"sticky\" directive parameter \"secure\" is duplicate");
    }
}
