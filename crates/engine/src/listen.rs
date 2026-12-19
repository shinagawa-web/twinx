use core::net::{IpAddr, SocketAddr};

use crate::addr::{Socket, host_port, name_stand_in, socket_addrs, stand_in, unix_error, url_error};
use crate::host::Host;
use crate::units::{atoi, seconds, size};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SockOpts {
    pub keepalive: Option<(bool, [u32; 3])>,
    pub deferred: bool,
    pub fastopen: Option<i32>,
    pub multipath: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Listening {
    pub backlog: Option<i32>,
    pub buffers: [Option<u64>; 2],
    pub ipv6only_off: bool,
    pub reuseport: bool,
    pub opts: SockOpts,
}

pub const LISTEN_WORDS: &[&str] = &["default_server", "default", "ssl", "http2", "quic", "proxy_protocol", "deferred", "bind", "reuseport", "multipath"];
pub const LISTEN_VALUES: &[&str] = &["fastopen", "backlog", "rcvbuf", "sndbuf", "accept_filter", "ipv6only", "so_keepalive"];

pub const LISTEN_BACKLOG: i32 = 511;

pub fn so_keepalive(value: &str, earlier: Option<(bool, [u32; 3])>) -> Option<(bool, [u32; 3])> {
    let [old_idle, old_intvl, old_cnt] = earlier.map_or([0; 3], |(_, p)| p);
    if value == "on" || value == "off" { return Some((value == "on", [old_idle, old_intvl, old_cnt])) }
    let mut parts = value.splitn(3, ':');
    let (idle, intvl, cnt) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let time = |s: &str, old: u32| if s.is_empty() { Some(old) } else { seconds(s).ok().map(|t| t.as_secs() as u32) };
    let cnt = if cnt.is_empty() { Some(old_cnt) } else if atoi(cnt) { cnt.parse::<u64>().ok().map(|c| c as u32) } else { None };
    match (time(idle, old_idle), time(intvl, old_intvl), cnt) {
        (Some(i), Some(v), Some(c)) if i > 0 || v > 0 || c > 0 => Some((true, [i, v, c])),
        _ => None,
    }
}

fn invalid_parameter(a: &str, at: &str) -> String {
    if crate::nginx_version::before("1.25") { format!("the invalid \"{a}\" parameter in {at}") } else { format!("invalid parameter \"{a}\" in {at}") }
}

pub fn listening(args: &[String], at: &str, allowed: &[&str]) -> Result<Listening, String> {
    let mut l = Listening::default();
    for a in args {
        let (name, value) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        let key = if value.is_some() { format!("{name}=") } else { name.to_string() };
        if !allowed.contains(&key.as_str()) { return Err(invalid_parameter(a, at)) }
        let invalid = || format!("invalid {name} \"{a}\" in {at}");
        match (name, value) {
            ("backlog", Some(v)) => l.backlog = Some(v.parse::<i32>().ok().filter(|n| *n != 0 && atoi(v)).ok_or_else(invalid)?),
            ("rcvbuf", Some(v)) => l.buffers[0] = Some(size(v).map_err(|_| invalid())?),
            ("sndbuf", Some(v)) => l.buffers[1] = Some(size(v).map_err(|_| invalid())?),
            ("fastopen", Some(v)) => l.opts.fastopen = Some(v.parse::<i64>().ok().filter(|_| atoi(v)).ok_or_else(invalid)? as i32),
            ("so_keepalive", Some(v)) => l.opts.keepalive = Some(so_keepalive(v, l.opts.keepalive).ok_or_else(|| format!("invalid so_keepalive value: \"{v}\" in {at}"))?),
            ("ipv6only", Some("on")) => l.ipv6only_off = false,
            ("ipv6only", Some("off")) => l.ipv6only_off = true,
            ("ipv6only", Some(v)) if v.starts_with('o') => return Err(format!("invalid ipv6only flags \"{v}\" in {at}")),
            ("ipv6only", Some(_)) => return Err(invalid_parameter(a, at)),
            ("deferred", None) => l.opts.deferred = true,
            ("multipath", None) => l.opts.multipath = true,
            ("reuseport", None) => l.reuseport = true,
            _ => {}
        }
    }
    Ok(l)
}

pub fn listen_ports(host: &dyn Host, arg: &str, analysis: bool) -> Result<Vec<Socket>, String> {
    listen_url(arg)?;
    if let Some(socket) = Socket::unix(arg) { return Ok(vec![socket]) }
    let at = arg.rfind([':', ']']).map_or(0, |i| i + 1);
    let Some((from, to)) = arg[at..].split_once('-').filter(|_| arg[at..].bytes().all(|b| b.is_ascii_digit() || b == b'-')) else {
        let addrs = listen_addr(host, arg, analysis, 80)?;
        return if addrs.iter().any(|a| a.port() == 0) { Err(format!("invalid port in \"{arg}\" of the \"listen\" directive")) } else { Ok(addrs.into_iter().map(Socket::from).collect()) };
    };
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    let (from, to) = port(from).zip(port(to)).ok_or_else(|| format!("invalid port in \"{arg}\" of the \"listen\" directive"))?;
    let name = arg[..at].strip_suffix(':').unwrap_or(&arg[..at]);
    (from <= to).then_some(()).ok_or_else(|| format!("invalid port range in \"{arg}\" of the \"listen\" directive"))?;
    let first = if name.is_empty() { from.to_string() } else { format!("{name}:{from}") };
    let addrs = listen_addr(host, &first, analysis, 80).map_err(|e| e.replace(&format!("\"{first}\""), &format!("\"{arg}\"")))?;
    Ok((from..=to).flat_map(|p| addrs.iter().map(move |a| { let mut a = *a; a.set_port(p); Socket::from(a) })).collect())
}

pub fn listen_url(arg: &str) -> Result<(), String> {
    match url_error(arg, false, true).or_else(|| unix_error(arg, false)) {
        Some(e) => Err(format!("{e} in \"{arg}\" of the \"listen\" directive")),
        None => Ok(()),
    }
}

pub fn listen_addr(host: &dyn Host, arg: &str, analysis: bool, default_port: u16) -> Result<Vec<SocketAddr>, String> {
    listen_url(arg)?;
    let any = arg.strip_prefix('*').filter(|rest| rest.is_empty() || rest.starts_with(':'));
    let addr = any.map_or_else(|| arg.to_string(), |rest| format!("0.0.0.0{rest}"));
    if let Some((_, port)) = host_port(&addr, default_port).filter(|_| analysis && listen_name(&addr).is_some()) {
        let ip = listen_name(&addr).and_then(name_stand_in).unwrap_or(IpAddr::from([0, 0, 0, 0]));
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    listen_all(host, &addr, default_port).map_err(|_| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}

pub fn listen_name(arg: &str) -> Option<&str> {
    if crate::addr::unix_path(arg).is_some() { return None }
    let host = match arg.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => host,
        _ if arg.bytes().all(|b| b.is_ascii_digit() || b == b'-') => return None,
        _ => arg,
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    (!host.is_empty() && host != "*" && crate::addr::ip_literal(host).is_none()).then_some(host)
}

pub fn not_looked_up<'a>(host: &dyn Host, arg: &'a str) -> Option<&'a str> {
    listen_name(arg).filter(|name| stand_in(host, name).is_some())
}

#[derive(Debug, Default, Clone)]
pub struct Listened {
    pub default: bool,
    pub set: bool,
    text: String,
    options: u8,
    protocols: Option<u8>,
    changed: bool,
}

impl Listened {
    pub fn protocols(&mut self, text: String, options: u8, set: bool) -> Option<String> {
        if self.text.is_empty() {
            (self.text, self.options) = (text, options);
            return None;
        }
        if set { self.text = text }
        let prev = self.options;
        let unlike = self.protocols.is_some_and(|p| p != options);
        let redefined = if options | prev != prev {
            let warn = (self.set && !set) || self.changed || options | prev != options;
            (self.protocols, self.changed) = (Some(prev), true);
            warn
        } else if options | prev != options {
            let warn = set || unlike;
            (self.protocols, self.changed) = (Some(options), true);
            warn
        } else {
            let warn = (set && self.changed) || unlike;
            self.protocols = Some(options);
            warn
        };
        self.options |= options;
        redefined.then(|| format!("protocol options redefined for {}", self.text))
    }
}

pub fn shown(_host: &dyn Host, arg: &str, addr: &Socket) -> String {
    match (stood_in(arg, addr), addr) {
        (Some(name), Socket::Inet(a)) => format!("{name}:{}", a.port()),
        _ => addr.to_string(),
    }
}

pub fn stood_in<'a>(arg: &'a str, addr: &Socket) -> Option<&'a str> {
    listen_name(arg).filter(|name| matches!(addr, Socket::Inet(a) if Some(a.ip()) == name_stand_in(name)))
}

pub fn unchecked_host(name: &str, directive: &str) -> String {
    format!("not checked: host \"{name}\" in \"{directive}\" cannot be looked up here")
}

pub fn listen(host: &dyn Host, arg: &str) -> Result<SocketAddr, String> {
    listen_on(host, arg, 80)
}

fn listen_on(host: &dyn Host, arg: &str, default_port: u16) -> Result<SocketAddr, String> {
    listen_all(host, arg, default_port)?.into_iter().next().ok_or_else(|| format!("host not found in \"{arg}\" of the \"listen\" directive"))
}

fn listen_all(host: &dyn Host, arg: &str, default_port: u16) -> Result<Vec<SocketAddr>, String> {
    let with_port = if arg.parse::<u16>().is_ok() { format!("0.0.0.0:{arg}") } else if arg.contains(':') && !arg.ends_with(']') { arg.to_string() } else { format!("{arg}:{default_port}") };
    let mut addrs = socket_addrs(host, &with_port).unwrap_or_default();
    if crate::nginx_version::since("1.23") {
        let mut kept = Vec::new();
        addrs.retain(|a| if kept.contains(a) { false } else { kept.push(*a); true });
    }
    if addrs.is_empty() { Err(format!("host not found in \"{arg}\" of the \"listen\" directive")) } else { Ok(addrs) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_values() {
        assert_eq!(so_keepalive("::5", None), Some((true, [0, 0, 5])));
        for bad in ["::", "0:0:0", "x", "1s:1s:x"] { assert_eq!(so_keepalive(bad, None), None, "{bad}"); }
    }

    #[test]
    fn names_to_resolve() {
        assert_eq!(listen_name("unix:/tmp/d.sock"), None);
        assert_eq!(listen_name("*:80"), None);
        assert_eq!(listen_name("8000-8010"), None);
        assert_eq!(listen_name("[::1]"), None);
        assert_eq!(listen_name("localhost"), Some("localhost"));
        assert_eq!(listen_name("localhost:8000-8010"), Some("localhost"));
    }
}
