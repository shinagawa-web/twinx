use core::net::IpAddr;

use crate::addr::Socket;
use crate::conf::ReadConfig;

pub fn listen<'a>(config: &'a ReadConfig, host: &str, port: u16) -> Result<&'a Socket, String> {
    let at = |a: &Socket, ip: &dyn Fn(IpAddr) -> bool| matches!(a, Socket::Inet(a) if ip(a.ip()));
    let on = || config.servers.iter().flat_map(|s| &s.listen).filter(|a| port == match a { Socket::Inet(a) => a.port(), Socket::Unix(_) => 0 });
    let ip = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
    let exact = ip.and_then(|ip| on().find(|a| at(a, &|own| own == ip)));
    exact.or_else(|| on().find(|a| at(a, &|own| own.is_unspecified()))).or_else(|| on().next()).ok_or_else(|| format!("no server listens on port {port}"))
}

pub fn head(method: &str, target: &str, authority: &str, headers: &[(String, String)]) -> String {
    let mut head = format!("{method} {target} HTTP/1.1\r\n");
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) { head += &format!("Host: {authority}\r\n") }
    headers.iter().for_each(|(n, v)| head += &format!("{n}: {v}\r\n"));
    head + "\r\n"
}
