use core::net::{IpAddr, SocketAddr};

use crate::addr::{Socket, host_port, name_stand_in, not_found, socket_addrs, stand_in, unix_error, url_error};
use crate::config::Directive;
use crate::host::Host;
use crate::nginx_directives::Context;
use crate::nginx_version::{before, since};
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
    if before("1.25") { format!("the invalid \"{a}\" parameter in {at}") } else { format!("invalid parameter \"{a}\" in {at}") }
}

fn listening(args: &[String], at: &str, allowed: &[&str], invalid_parameter: fn(&str, &str) -> String) -> Result<Listening, (usize, String)> {
    let mut l = Listening::default();
    for (i, a) in args.iter().enumerate() {
        let (name, value) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        let key = if value.is_some() { format!("{name}=") } else { name.to_string() };
        if !allowed.contains(&key.as_str()) { return Err((i, invalid_parameter(a, at))) }
        let invalid = || (i, format!("invalid {name} \"{a}\" in {at}"));
        match (name, value) {
            ("backlog", Some(v)) => l.backlog = Some(v.parse::<i32>().ok().filter(|n| *n != 0 && atoi(v)).ok_or_else(invalid)?),
            ("rcvbuf", Some(v)) => l.buffers[0] = Some(size(v).map_err(|_| invalid())?),
            ("sndbuf", Some(v)) => l.buffers[1] = Some(size(v).map_err(|_| invalid())?),
            ("fastopen", Some(v)) => l.opts.fastopen = Some(v.parse::<i64>().ok().filter(|_| atoi(v)).ok_or_else(invalid)? as i32),
            ("so_keepalive", Some(v)) => l.opts.keepalive = Some(so_keepalive(v, l.opts.keepalive).ok_or_else(|| (i, format!("invalid so_keepalive value: \"{v}\" in {at}")))?),
            ("ipv6only", Some("on")) => l.ipv6only_off = false,
            ("ipv6only", Some("off")) => l.ipv6only_off = true,
            ("ipv6only", Some(v)) if v.starts_with('o') => return Err((i, format!("invalid ipv6only flags \"{v}\" in {at}"))),
            ("ipv6only", Some(_)) => return Err((i, invalid_parameter(a, at))),
            ("deferred", None) => l.opts.deferred = true,
            ("multipath", None) => l.opts.multipath = true,
            ("reuseport", None) => l.reuseport = true,
            _ => {}
        }
    }
    Ok(l)
}

pub fn http_listening(args: &[String], at: &str) -> Result<Listening, (usize, String)> {
    let allowed: Vec<&str> = ["default_server", "default", "ssl", "http2", "proxy_protocol", "deferred", "bind", "reuseport", "fastopen=", "backlog=", "rcvbuf=", "sndbuf=", "accept_filter=", "ipv6only=", "so_keepalive="].into_iter()
        .chain(before("1.19").then_some("spdy"))
        .chain(since("1.25").then_some("quic"))
        .chain(since("1.29").then_some("multipath"))
        .collect();
    listening(args, at, &allowed, |a, at| format!("invalid parameter \"{a}\" in {at}"))
}

pub fn superseded(param: &str, at: &str) -> Option<String> {
    match param {
        "http2" if since("1.25") => Some(format!("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead in {at}")),
        "spdy" if before("1.19") => Some(format!("invalid parameter \"spdy\": ngx_http_spdy_module was superseded by ngx_http_v2_module in {at}")),
        _ => None,
    }
}

pub fn stream_listening(args: &[String], at: &str) -> Result<Listening, String> {
    let allowed: Vec<&str> = ["udp", "bind", "backlog=", "rcvbuf=", "sndbuf=", "ipv6only=", "reuseport", "ssl", "so_keepalive=", "proxy_protocol"].into_iter()
        .chain(since("1.21").then_some("fastopen="))
        .chain(since("1.25").then_some(["default_server", "accept_filter=", "deferred"]).into_iter().flatten())
        .chain(since("1.29").then_some("multipath"))
        .collect();
    let params = listening(args, at, &allowed, invalid_parameter).map_err(|(_, e)| e)?;
    let has = |w: &str| args.iter().any(|a| a == w);
    let clashes = if since("1.25") {
        vec![("fastopen", params.opts.fastopen.is_some()), ("backlog", params.backlog.is_some()), ("deferred", params.opts.deferred), ("multipath", params.opts.multipath), ("ssl", has("ssl")), ("so_keepalive", params.opts.keepalive.is_some()), ("proxy_protocol", has("proxy_protocol"))]
    } else {
        vec![("backlog", params.backlog.is_some()), ("ssl", has("ssl")), ("so_keepalive", params.opts.keepalive.is_some()), ("proxy_protocol", has("proxy_protocol")), ("fastopen", params.opts.fastopen.is_some())]
    };
    if let Some((p, _)) = clashes.iter().find(|c| has("udp") && c.1) { return Err(format!("\"listen\" directive \"{p}\" parameter is incompatible with \"udp\" in {at}")) }
    Ok(params)
}

pub fn mail_listening(args: &[String], at: &str) -> Result<Listening, String> {
    let allowed: Vec<&str> = ["bind", "ssl", "backlog=", "rcvbuf=", "sndbuf=", "ipv6only=", "so_keepalive="].into_iter()
        .chain(since("1.19").then_some("proxy_protocol"))
        .chain(since("1.29").then_some("multipath"))
        .collect();
    listening(args, at, &allowed, invalid_parameter).map_err(|(_, e)| e)
}

pub fn listen_refusal(d: &Directive, ctx: Context) -> Option<String> {
    let (addr, params) = d.args.split_first().filter(|_| d.name == "listen")?;
    let read = match ctx {
        Context::HttpServer => |args: &[String], at: &str| http_listening(args, at).map_err(|(_, e)| e),
        Context::StreamServer => stream_listening,
        Context::MailServer => mail_listening,
        _ => return None,
    };
    listen_url(addr).map_err(|e| crate::units::at(d, e)).and_then(|()| read(params, &d.at)).err()
}

pub fn listen_ports(host: &dyn Host, arg: &str, analysis: bool, default_port: u16) -> Result<Vec<Socket>, String> {
    listen_url(arg)?;
    if let Some(socket) = Socket::unix(arg) { return Ok(vec![socket]) }
    let at = arg.rfind([':', ']']).map_or(0, |i| i + 1);
    let port = |p: &str| p.parse::<u16>().ok().filter(|_| atoi(p));
    let Some((from, to)) = arg[at..].split_once('-').and_then(|(from, to)| port(from).zip(port(to))) else {
        let addrs = listen_addr(host, arg, analysis, default_port)?;
        return if default_port > 0 && addrs.iter().any(|a| a.port() == 0) { Err(format!("invalid port in \"{arg}\" of the \"listen\" directive")) } else { Ok(addrs.into_iter().map(Socket::from).collect()) };
    };
    let name = arg[..at].strip_suffix(':').unwrap_or(&arg[..at]);
    let first = if name.is_empty() { from.to_string() } else { format!("{name}:{from}") };
    let addrs = listen_addr(host, &first, analysis, default_port).map_err(|e| e.replace(&format!("\"{first}\""), &format!("\"{arg}\"")))?;
    Ok((from..=to).flat_map(|p| addrs.iter().map(move |a| { let mut a = *a; a.set_port(p); Socket::from(a) })).collect())
}

pub fn mail_listen_ports(host: &dyn Host, arg: &str, analysis: bool) -> Result<Vec<SocketAddr>, String> {
    if crate::addr::unix_path(arg).is_some() { return listen_addr(host, arg, analysis, 0) }
    Ok(listen_ports(host, arg, analysis, 0)?.into_iter().filter_map(|s| match s { Socket::Inet(a) => Some(a), Socket::Unix(_) => None }).collect())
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
    if let Some((_, port)) = host_port(&addr, default_port).filter(|_| analysis && listen_name(&addr).is_some_and(|name| !not_found(host, name))) {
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

pub fn host_addrs(host: &dyn Host, arg: &str, default_port: u16) -> Vec<SocketAddr> {
    let with_port = if arg.parse::<u16>().is_ok() { format!("0.0.0.0:{arg}") } else if arg.contains(':') && !arg.ends_with(']') { arg.to_string() } else { format!("{arg}:{default_port}") };
    socket_addrs(host, &with_port).unwrap_or_default()
}

fn listen_all(host: &dyn Host, arg: &str, default_port: u16) -> Result<Vec<SocketAddr>, String> {
    let mut addrs = host_addrs(host, arg, default_port);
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
