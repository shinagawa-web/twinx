use core::net::IpAddr;

use crate::addr::Socket;
use crate::conf::mail::MailRead;
use crate::conf::stream::StreamRead;
use crate::conf::{Accepted, OpOf, ReadConfig, ReadLevel, ReadLocation, ReadServer, StreamMaps, Written};
use crate::location::Match;
use crate::piece::Piece;
use crate::request::{Head, NameFlags, authority, h2_header, h2_hop, h3_authority, parse_at_ends};
use crate::route;
use crate::server_name::ServerName;

pub fn listen<'a>(config: &'a ReadConfig, host: &str, port: u16, unix: Option<&str>, client: Option<IpAddr>) -> Result<&'a Socket, String> {
    listen_in(over_tcp(config), host, port, unix, client)
}

fn over_tcp(config: &ReadConfig) -> impl Iterator<Item = &Socket> + Clone {
    config.servers.iter().flat_map(|s| &s.sockets).filter(|(_, quic)| !quic).map(|(a, _)| a)
}

fn listen_in<'a>(sockets: impl Iterator<Item = &'a Socket> + Clone, host: &str, port: u16, unix: Option<&str>, client: Option<IpAddr>) -> Result<&'a Socket, String> {
    if let Some(path) = unix {
        let found = sockets.clone().find(|a| matches!(a, Socket::Unix(p) if p.as_os_str() == path));
        return found.ok_or_else(|| format!("no server listens on unix:{path}"));
    }
    let at = |a: &Socket, ip: &dyn Fn(IpAddr) -> bool| matches!(a, Socket::Inet(a) if ip(a.ip()));
    let on = || sockets.clone().filter(|a| port == match a { Socket::Inet(a) => a.port(), Socket::Unix(_) => 0 });
    let ip = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
    let exact = ip.and_then(|ip| on().find(|a| at(a, &|own| own == ip)));
    let of_family = |any: bool| {
        let v4 = ip.or(client)?.to_canonical().is_ipv4();
        on().find(|a| !a.is_stand_in() && at(a, &|own| own.is_ipv4() == v4 && (any || own.is_unspecified())))
    };
    let wildcard = || on().find(|a| at(a, &|own| own.is_unspecified()));
    exact.or_else(|| of_family(false)).or_else(|| of_family(true)).or_else(wildcard).or_else(|| on().next()).ok_or_else(|| format!("no server listens on port {port}"))
}

#[derive(Clone)]
pub struct Connect {
    pub host: String,
    pub port: u16,
    pub unix: Option<String>,
    pub udp: bool,
    pub sni: Option<String>,
    pub client: Option<IpAddr>,
}

#[derive(Debug)]
pub struct ChosenStream<'a> {
    pub on: &'a Socket,
    pub server: &'a StreamRead,
    default: &'a StreamRead,
    servers: &'a [StreamRead],
    pub named: Option<&'a ServerName>,
    pub default_at: Option<&'a str>,
    pub by_name: bool,
    pub rejects: bool,
    ssl: bool,
    prereads: bool,
    udp: bool,
    local: Option<Socket>,
    client: Option<IpAddr>,
    peer: Option<IpAddr>,
    pub access: Access,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Access {
    Allowed,
    Denied,
    Unevaluated,
}

impl Access {
    fn of(level: &crate::conf::stream::StreamLevel, peer: Option<IpAddr>) -> Self {
        let Some((net, _)) = level.access.first() else { return Self::Allowed };
        if net.is_some() && peer.is_none() { return Self::Unevaluated }
        if crate::geo::denied(&level.access, peer.unwrap_or(core::net::Ipv4Addr::LOCALHOST.into())) { Self::Denied } else { Self::Allowed }
    }

    pub fn line(self) -> Option<&'static str> {
        match self {
            Self::Allowed => None,
            Self::Denied => Some("access status=403"),
            Self::Unevaluated => Some("access unevaluated"),
        }
    }
}

pub const FORBIDDEN: &str = "access forbidden by rule";

fn client_on(on: &Socket, client: Option<IpAddr>) -> Option<IpAddr> {
    client.filter(|ip| matches!(on, Socket::Inet(a) if a.is_ipv4() == ip.is_ipv4()) && !on.is_stand_in())
}

fn trusted(from: &[crate::geo::Net], ip: &IpAddr) -> bool {
    from.iter().any(|n| n.matches(crate::geo::mapped(*ip)))
}

fn local(on: &Socket, to: &Connect) -> Option<Socket> {
    let Socket::Inet(a) = on else { return to.unix.is_some().then(|| on.clone()) };
    let ip = to.host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok()?;
    let own = a.ip() == ip || a.ip().is_unspecified() && a.is_ipv4() == ip.is_ipv4();
    let mapped = matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
    (own && !mapped && !ip.is_unspecified() && !on.is_stand_in()).then(|| Socket::Inet((ip, a.port()).into()))
}

pub fn choose_stream<'a>(servers: &'a [StreamRead], to: &Connect) -> Result<ChosenStream<'a>, String> {
    let sockets = |s: &'a StreamRead| if to.udp { &s.server.udp_listen } else { &s.server.listen };
    let on = listen_in(servers.iter().flat_map(sockets), &to.host, to.port, to.unix.as_deref(), to.client).map_err(|e| if to.udp { format!("{e} with udp") } else { e })?;
    serve(servers, on, to, peer_on(on, to))
}

fn peer_on(on: &Socket, to: &Connect) -> Option<IpAddr> {
    if matches!(on, Socket::Unix(_)) { Some(crate::geo::UNIX.into()) } else { client_on(on, to.client) }
}

fn serve<'a>(servers: &'a [StreamRead], on: &'a Socket, to: &Connect, peer: Option<IpAddr>) -> Result<ChosenStream<'a>, String> {
    let sockets = |s: &'a StreamRead| if to.udp { &s.server.udp_listen } else { &s.server.listen };
    let marked = servers.iter().find_map(|s| s.server.defaults_at.iter().find(|((a, udp), _)| a == on && *udp == to.udp).map(|(_, at)| (s, Some(at.as_str()))));
    let first = || servers.iter().find(|s| sockets(s).contains(on)).map(|s| (s, None));
    let (default, default_at) = marked.or_else(first).ok_or_else(|| format!("no server listens on {on}"))?;
    let peer = peer.filter(|ip| !trusted(&default.level.real_ip_from, ip));
    let access = Access::of(&default.level, peer);
    let by_name = !to.udp && access != Access::Denied && crate::nginx_version::since("1.25");
    let ssl = by_name && servers.iter().any(|s| s.server.ssl_listen.contains(on));
    let preread = by_name && !ssl && default.level.preread;
    let sni = to.sni.as_deref().filter(|_| ssl || preread).and_then(crate::request::valid_host);
    let on_address = servers.iter().filter(|s| s.server.listen.contains(on)).map(|s| (s, &s.names[..]));
    let found = match &sni {
        Some(sni) => route::name_search(on_address, Some(sni), &Default::default()).map_err(|e| e.0.to_string())?,
        None => None,
    };
    let (server, named, default_at) = found.map_or((default, None, default_at), |(s, n, _)| (s, Some(n), None));
    let client = client_on(on, to.client).filter(|ip| !trusted(&default.level.real_ip_from, ip));
    Ok(ChosenStream { on, server, default, servers, named, default_at, by_name: ssl || preread, rejects: ssl && server.level.tls.reject_handshake, ssl, prereads: ssl && server.level.preread, udp: to.udp, local: local(on, to), client, peer, access })
}

impl ChosenStream<'_> {
    pub fn server_reason(&self) -> &'static str {
        reason(self.named, self.default_at)
    }

    pub fn settings(&self) -> Vec<Setting> {
        settings_of(&self.server.written)
    }

    pub fn settings_with(&self, maps: &StreamMaps) -> Vec<Setting> {
        let mut out = self.settings();
        if let Some(to) = self.proxied_to(maps) { out.iter_mut().filter(|s| s.name == "proxy_pass").for_each(|s| s.value.clone_from(&to)) }
        out
    }

    pub fn unevaluated_access(&self) -> Vec<Setting> {
        if self.access == Access::Unevaluated { settings_of(&self.default.rules) } else { Vec::new() }
    }

    pub fn not_evaluated(&self, accepted: &Accepted, to: &Connect) -> Vec<Setting> {
        let servers = &accepted.stream;
        let written = |name: &'static str| self.settings().into_iter().filter(move |s| s.name == name);
        let mut out = self.unevaluated_access();
        if crate::nginx_version::since("1.25") && !to.udp {
            let ssl = servers.iter().any(|s| s.server.ssl_listen.contains(self.on));
            let named = || servers.iter().any(|s| !core::ptr::eq(s, self.server) && !s.names.is_empty() && s.server.listen.contains(self.on));
            if ssl && self.server.level.preread && named() { out.extend(written("ssl_preread")) }
        }
        out.extend(written("pass"));
        if self.text(&accepted.stream_maps).is_none() { out.extend(written("return")) }
        if self.server.level.pass_var.is_some() && self.proxied_to(&accepted.stream_maps).is_none() { out.extend(written("proxy_pass")) }
        out
    }

    pub fn text(&self, maps: &StreamMaps) -> Option<String> {
        self.value(maps, self.server.level.ret.as_ref()?)
    }

    fn proxied_to(&self, maps: &StreamMaps) -> Option<String> {
        self.value(maps, self.server.level.pass_var.as_ref()?)
    }

    fn value(&self, maps: &StreamMaps, pieces: &[Piece]) -> Option<String> {
        let level = &self.server.level;
        crate::stream_text::Connection { maps, level, default: &self.default.level, servers: self.servers, named: self.named, local: self.local.as_ref(), client: self.client, udp: self.udp }.text(pieces)
    }
}

fn settings_of(written: &[(&'static str, Written)]) -> Vec<Setting> {
    written.iter().map(|(name, w)| Setting { name, value: w.value.clone(), at: Some(w.at.clone()) }).collect()
}

fn reason(named: Option<&ServerName>, default_at: Option<&str>) -> &'static str {
    match named {
        Some(ServerName::Exact(_) | ServerName::Bare(_)) => "exact",
        Some(ServerName::Leading(_) | ServerName::Trailing(_)) => "wildcard",
        Some(ServerName::Regex(_)) => "regex",
        None if default_at.is_some() => "default_server",
        None => "first",
    }
}

#[derive(Debug)]
pub struct ChosenMail<'a> {
    pub on: Socket,
    pub server: &'a MailRead,
}

impl ChosenMail<'_> {
    pub fn settings(&self) -> Vec<Setting> {
        let mut out = settings_of(&self.server.written);
        if !out.iter().any(|s| s.name == "protocol") {
            let after = out.iter().take_while(|s| s.name == "listen").count();
            out.insert(after, Setting { name: "protocol", value: self.server.server.protocol.name().into(), at: None });
        }
        out
    }
}

const MAX_PASSES: usize = 10;

pub enum Taken<'a> {
    Stream(ChosenStream<'a>),
    Http(&'a Socket, &'a ReadServer),
    Mail(ChosenMail<'a>),
    Closed(String),
}

pub struct Passed<'a> {
    pub steps: Vec<String>,
    pub last: Taken<'a>,
    pub may_differ: bool,
}

fn pass_address(c: &ChosenStream<'_>) -> Option<Socket> {
    let [Piece::Text(text)] = c.server.level.pass_to.as_deref()? else { return None };
    Socket::unix(text).or_else(|| text.parse().ok().map(Socket::Inet))
}

fn wildcard_of(a: &Socket, to: &Socket) -> bool {
    matches!((a, to), (Socket::Inet(a), Socket::Inet(to)) if a.ip().is_unspecified() && a.is_ipv4() == to.is_ipv4() && a.port() == to.port())
}

fn same_port(a: &Socket, to: &Socket) -> bool {
    matches!((a, to), (Socket::Inet(a), Socket::Inet(to)) if a.port() == to.port())
}

fn stream_or_http(accepted: &Accepted) -> impl Iterator<Item = &Socket> {
    accepted.stream.iter().flat_map(|s| &s.server.listen).chain(over_tcp(&accepted.config))
}

pub fn follow_pass<'a>(accepted: &'a Accepted, first: ChosenStream<'a>, to: &Connect) -> Result<Passed<'a>, String> {
    let mail: Vec<(Socket, &MailRead)> = accepted.mail.iter().flat_map(|s| s.server.listen.iter().map(move |a| (a.clone(), s))).collect();
    let listening = |takes: &dyn Fn(&Socket) -> bool| stream_or_http(accepted).any(takes) || mail.iter().any(|(a, _)| takes(a));
    let stream = || accepted.stream.iter().flat_map(|s| &s.server.listen);
    let connected = first.local.clone();
    let (mut c, mut steps, mut may_differ, mut passes, mut secured) = (first, Vec::new(), false, 0, false);
    let last = loop {
        let Some(addr) = pass_address(&c).filter(|_| !c.rejects && c.access == Access::Allowed && c.not_evaluated(accepted, to).iter().all(|s| s.name == "pass")) else { break Taken::Stream(c) };
        let unspecified = matches!(&addr, Socket::Inet(a) if a.ip().is_unspecified());
        if unspecified && !to.udp && !c.prereads && listening(&|a| same_port(a, &addr) && *a != addr) { break Taken::Stream(c) }
        steps.push(format!("pass {addr}"));
        if to.udp { break Taken::Closed("cannot pass udp connection".into()) }
        if c.prereads { break Taken::Closed("cannot pass connection with preread data".into()) }
        passes += 1;
        if passes > MAX_PASSES { break Taken::Closed("stream pass cycle".into()) }
        let exact = listening(&|a| *a == addr);
        may_differ |= !exact && listening(&|a| a.is_stand_in() && same_port(a, &addr));
        let own_mail = |a: &Socket, s: &MailRead| *a == addr && (s.server.binds.contains(a) || !mail.iter().any(|(w, _)| w != a && wildcard_of(w, a)));
        let takes = |a: &Socket| if exact { *a == addr } else { wildcard_of(a, &addr) };
        secured |= c.ssl;
        if let Some(on) = stream().find(|a| takes(a)) {
            let sni = to.sni.clone().filter(|_| !secured);
            let (client, peer) = (c.client, c.peer);
            c = serve(&accepted.stream, on, &Connect { sni, ..to.clone() }, peer)?;
            c.rejects &= !secured;
            c.client = client.filter(|ip| !trusted(&c.default.level.real_ip_from, ip));
            c.local = if unspecified { connected.clone() } else { Some(addr.clone()).filter(|a| !a.is_stand_in()) };
            steps.push(format!("stream server {}", c.server.at));
        } else if let Some(on) = over_tcp(&accepted.config).find(|a| takes(a)) {
            let server = default_server(&accepted.config, on, false);
            steps.push(format!("http default server {}", server.at));
            break Taken::Http(on, server);
        } else if let Some((on, server)) = mail.iter().find(|(a, s)| own_mail(a, s)) {
            steps.push(format!("mail server {}", server.at));
            break Taken::Mail(ChosenMail { on: on.clone(), server });
        } else {
            break Taken::Closed(format!("port not found for \"{addr}\""));
        }
    };
    match &last {
        Taken::Closed(why) => steps.push(why.clone()),
        Taken::Stream(c) if c.access == Access::Denied => steps.push(FORBIDDEN.into()),
        _ => {}
    }
    Ok(Passed { steps, last, may_differ })
}

pub fn choose_mail<'a>(servers: &'a [MailRead], to: &Connect) -> Result<ChosenMail<'a>, String> {
    let sockets: Vec<(Socket, &MailRead)> = servers.iter().flat_map(|s| s.server.listen.iter().map(move |a| (a.clone(), s))).collect();
    let on = listen_in(sockets.iter().map(|(a, _)| a), &to.host, to.port, to.unix.as_deref(), to.client)?;
    let server = sockets.iter().find(|(a, _)| a == on).map(|(_, s)| *s).ok_or_else(|| format!("no server listens on {on}"))?;
    Ok(ChosenMail { on: on.clone(), server })
}

pub fn head(ask: &Ask) -> String {
    let Ask { method, target, authority, headers, version, .. } = ask;
    let mut head = format!("{method} {target} {version}\r\n");
    if ask.host_header && !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) { head += &format!("Host: {authority}\r\n") }
    headers.iter().for_each(|(n, v)| head += &format!("{n}: {v}\r\n"));
    ask.bare.iter().for_each(|n| head += &format!("{n}\r\n"));
    head + "\r\n"
}

pub fn name(n: &ServerName) -> String {
    match n {
        ServerName::Exact(n) if n.is_empty() => "\"\"".to_string(),
        ServerName::Exact(n) | ServerName::Bare(n) => n.clone(),
        ServerName::Leading(suffix) => format!("*{suffix}"),
        ServerName::Trailing(prefix) => format!("{prefix}*"),
        ServerName::Regex(re) => format!("~{}", re.as_str()),
    }
}

#[derive(Clone)]
pub struct Ask {
    pub method: String,
    pub host: String,
    pub authority: String,
    pub port: u16,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub bare: Vec<String>,
    pub version: String,
    pub host_header: bool,
    pub unix: Option<String>,
    pub files: Option<Vec<(String, bool)>>,
    pub sni: Option<String>,
    pub resumed_hostname: Option<String>,
    pub client: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Setting {
    pub name: &'static str,
    pub value: String,
    pub at: Option<String>,
}

pub struct Chosen<'a> {
    pub on: &'a Socket,
    pub h3: bool,
    pub server: &'a ReadServer,
    pub named: Option<&'a ServerName>,
    pub location: Option<&'a ReadLocation>,
    pub level: &'a ReadLevel,
    pub adds_slash: bool,
    pub uri: String,
    pub predicates: Vec<&'a ReadLocation>,
    pub status: Option<u16>,
    pub asked: crate::script::Asked,
}

pub const H2_RESET: &str = "nginx resets the HTTP/2 stream with PROTOCOL_ERROR and sends no status";

fn listen_quic<'a>(config: &'a ReadConfig, ask: &Ask) -> Result<&'a Socket, String> {
    let sockets = config.servers.iter().flat_map(|s| &s.sockets).filter(|(a, quic)| *quic && matches!(a, Socket::Inet(_))).map(|(a, _)| a);
    let found = listen_in(sockets, &ask.host, ask.port, None, ask.client).ok();
    found.filter(|_| ask.unix.is_none()).ok_or_else(|| format!("no server listens on port {} with quic", ask.port))
}

fn over_quic<'a>(config: &'a ReadConfig, on: &'a Socket) -> impl Iterator<Item = &'a ReadServer> + Clone {
    config.servers.iter().filter(move |s| s.sockets.iter().any(|(a, quic)| *quic && a == on))
}

fn default_server<'a>(config: &'a ReadConfig, on: &'a Socket, h3: bool) -> &'a ReadServer {
    if !h3 { return route::default_server(config, on, false) }
    over_quic(config, on).find(|s| s.quic_defaults.contains(on)).or_else(|| over_quic(config, on).next()).unwrap_or(&config.servers[0])
}

fn server_name_read<'a>(config: &ReadConfig, on: &Socket, ask: &'a Ask) -> Option<&'a str> {
    let sni = ask.sni.as_deref()?;
    let of_the_session = crate::nginx_version::before("1.20") || crate::nginx_version::before("1.29") && !default_server(config, on, false).level.ssl_protocols[1];
    Some(ask.resumed_hostname.as_deref().filter(|_| of_the_session && ask.version != "HTTP/3.0").unwrap_or(sni))
}

type Named<'a> = Result<Option<(&'a ReadServer, &'a ServerName, route::Captures)>, crate::pattern::Failed>;

fn named<'a>(config: &'a ReadConfig, on: &'a Socket, h3: bool, host: Option<&str>, steps: &crate::backtrack::Steps) -> Named<'a> {
    if h3 { route::named_in(over_quic(config, on), host, steps) } else { route::named(config, on, false, host, steps) }
}

struct Reading<'a, F> {
    first: Option<&'a ReadServer>,
    host_in_line: bool,
    server_of: F,
}

impl<'a, F: Fn(&str) -> Option<&'a ReadServer>> Reading<'a, F> {
    fn new(ask: &Ask, sni: Option<&str>, default: &'a ReadServer, server_of: F) -> Self {
        let in_line = if ask.method == "CONNECT" { Some(ask.target.as_str()) } else {
            ask.target.split_once("://").filter(|_| !ask.target.starts_with('/')).map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or_default())
        };
        let first = in_line.or(sni).map_or(Some(default), &server_of);
        Self { first, host_in_line: in_line.is_some(), server_of }
    }

    fn after_host(&self, host: &str) -> Option<&'a ReadServer> {
        if self.host_in_line { self.first } else { (self.server_of)(host) }
    }

    fn more_lines_than_max_headers(&self, headers: &[(String, String)]) -> bool {
        let mut server = self.first;
        for (i, (name, value)) in headers.iter().enumerate() {
            let Some(s) = server else { return false };
            if i >= s.level.max_headers as usize { return true }
            if name.eq_ignore_ascii_case("host") { server = self.after_host(value) }
        }
        false
    }
}

pub fn choose<'a>(config: &'a ReadConfig, ask: &Ask) -> Result<Result<Chosen<'a>, u16>, String> {
    let h3 = ask.version == "HTTP/3.0";
    let on = if h3 { listen_quic(config, ask)? } else { listen(config, &ask.host, ask.port, ask.unix.as_deref(), ask.client)? };
    let (default, named) = (default_server(config, on, h3), |host: Option<&str>, steps: &_| named(config, on, h3, host, steps));
    let (mut method, mut uri, mut target, mut line, mut headers, mut host) = Default::default();
    let to = Head { method: &mut method, uri: &mut uri, target: &mut target, line: &mut line, headers: &mut headers, host: &mut host };
    let http2 = ask.version == "HTTP/2.0";
    let h2 = http2 || h3;
    let speaks = |s: &ReadServer| s.level.http2 || config.servers.iter().any(|o| o.http2.contains(on));
    if http2 && !speaks(default) { return Ok(Err(400)) }
    let first = &default.level;
    let steps = Default::default();
    let level_of = |host: &str| crate::request::valid_host(host).and_then(|h| named(Some(&h), &steps).ok().flatten()).map_or(first, |f| &f.0.level);
    let mut reading = if h2 && ask.host_header { level_of(&ask.authority) } else { first };
    let mut kept = Ask { headers: Vec::new(), ..ask.clone() };
    for (n, v) in &ask.headers {
        let n = if h2 { n.to_ascii_lowercase() } else { n.clone() };
        match if h2 { h2_header(&n, v, reading.underscores_in_headers, reading.ignore_invalid_headers) } else { Ok(true) } {
            Ok(keep) => if keep && !(h2 && n.bytes().any(|c| c <= 0x20 || c == 0x7f)) { kept.headers.push((n, v.clone())) },
            Err(Some(status)) => return Ok(Err(status)),
            Err(None) => return Err(H2_RESET.into()),
        }
        if h2 {
            let counted = kept.headers.iter().filter(|(n, _)| n != "cookie").count();
            if crate::nginx_version::since("1.29") && counted > reading.max_headers as usize { return Ok(Err(400)) }
        }
        if h2 && !ask.host_header && kept.headers.last().is_some_and(|(n, _)| n == "host") { reading = level_of(v) }
    }
    let ask = &kept;
    let host_header = ask.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("host")).map(|(_, v)| v.as_str());
    if h2 && let Err(status) = h2_hop(&ask.headers) { return Ok(Err(status)) }
    let compare = if h3 { h3_authority } else { authority };
    let compared = if h2 { compare(ask.host_header.then_some(ask.authority.as_str()), host_header) } else { Ok(()) };
    if !h3 && let Err(status) = compared { return Ok(Err(status)) }
    let head = head(ask);
    let sni = server_name_read(config, on, ask).and_then(crate::request::valid_host).filter(|s| matches!(named(Some(s), &steps), Ok(Some(_))));
    let server_of = |host: &str| {
        let host = crate::request::valid_host(host)?;
        let server = named(Some(&host), &Default::default()).ok()?.map_or(default, |f| f.0);
        let refused = server.level.ssl_verify_client > 0 && sni.as_deref().is_some_and(|s| s != host);
        (!refused).then_some(server)
    };
    let reading = Reading::new(ask, sni.as_deref(), default, server_of);
    let flags_of = |s: Option<&ReadServer>| NameFlags::of(s.filter(|_| !h2).map_or(first, |s| &s.level));
    let merges_slashes = |_: Option<&str>| if http2 && ask.host_header { level_of(&ask.authority) } else { sni.as_deref().map_or(first, level_of) }.merge_slashes;
    let parsed = parse_at_ends(to, head.as_bytes(), &[], merges_slashes, h2, None, |host| flags_of(host.map_or(reading.first, |h| reading.after_host(h))));
    if let Err(status) = parsed && status != 405 { return Ok(Err(status)) }
    if h2 {
        headers.retain(|(n, _)| host_header.is_none() && n.eq_ignore_ascii_case("host"));
        headers.extend(ask.headers.iter().map(|(n, v)| (n.clone(), v.trim_matches(' ').to_string())));
    }
    if h3 && ask.host_header {
        host = crate::request::valid_host(&ask.authority);
        if host.is_none() { return Ok(Err(400)) }
    }
    if !h2 && crate::nginx_version::since("1.29") && reading.more_lines_than_max_headers(&headers) { return Ok(Err(400)) }
    let Ok(found) = named(host.as_deref(), &steps) else { return Ok(Err(parsed.err().unwrap_or(500))) };
    let server = found.as_ref().map_or_else(|| default, |f| f.0);
    if h3 && host.is_some() && !server.level.http3 { return Ok(Err(421)) }
    let tunnels = parsed == Err(405) && method == "CONNECT" && !h2 && server.allows_connect;
    let parsed = if tunnels { crate::request::connect_allowed(&line, &headers) } else {
        crate::request::body_headers(&method, line.trim_end_matches(' ').rsplit(' ').next().unwrap_or_default(), &headers).and(parsed)
    };
    if let Err(status) = compared.and(parsed) { return Ok(Err(status)) }
    if http2 && !speaks(server) { return Ok(Err(421)) }
    if sni.is_some_and(|s| host.as_deref().unwrap_or("") != s) && server.level.ssl_verify_client > 0 { return Ok(Err(421)) }
    let real_ip = |ip: &IpAddr| core::iter::once(&server.level).chain(server.locations.iter().map(|l| &l.level)).any(|l| trusted(&l.real_ip_from, ip));
    let mut asked = crate::script::Asked {
        client: client_on(on, ask.client).filter(|ip| !real_ip(ip)),
        method: method.clone(), uri: uri.clone(), target, line, headers, host,
        https: h3 || config.servers.iter().any(|s| s.ssl.contains(on)),
        server_name: server.names.first().map(name).unwrap_or_default(), server_port: ask.port, files: ask.files.clone(),
        nginx_version: crate::nginx_version::chosen().tag.trim_start_matches("release-").to_string(),
        ..Default::default()
    };
    let (named, captures) = found.map(|(_, name, captures)| (name, captures)).unzip();
    crate::script::Env::set_captures(&mut asked, captures.unwrap_or_default().into_iter().map(|(n, v)| (n, crate::vars::bytes(&v))).collect());
    let mut tried = crate::follow::Predicates::before(!server.level.script.is_empty());
    let Ok((found_location, adds_slash)) = crate::follow::relocated(server, &mut asked.clone(), &mut tried, &steps) else { return Ok(Err(500)) };
    let predicates = tried.unknown.into_iter().map(|i| &server.locations[i]).collect();
    let location = found_location.map(|i| &server.locations[i]);
    let level = location.map_or(&server.level, |l| route::limited(&l.level, &method).unwrap_or(&l.level));
    let status = location.filter(|l| l.level.internal && server.level.script.is_empty()).map(|_| 404);
    Ok(Ok(Chosen { on, h3, server, named, location, level, adds_slash, uri, predicates, status, asked }))
}

pub fn handshake(config: &ReadConfig, ask: &Ask) -> Result<Option<&'static str>, String> {
    let h3 = ask.version == "HTTP/3.0";
    if ask.sni.is_none() && !h3 { return Ok(None) }
    let on = if h3 { listen_quic(config, ask)? } else { listen(config, &ask.host, ask.port, ask.unix.as_deref(), ask.client)? };
    let sni = server_name_read(config, on, ask).unwrap_or_default();
    let found = crate::request::valid_host(sni).and_then(|s| named(config, on, h3, Some(&s), &Default::default()).ok().flatten()).map(|f| f.0);
    let resumed = ask.resumed_hostname.as_deref().is_some_and(|h| h != sni);
    if resumed && found.is_some_and(|s| s.level.ssl_verify_client > 0) && crate::nginx_version::since("1.26") && crate::nginx_version::before("1.29") { return Ok(Some("access_denied")) }
    let level = &found.unwrap_or_else(|| default_server(config, on, h3)).level;
    if level.ssl_reject_handshake { return Ok(Some("unrecognized_name")) }
    Ok((h3 && !level.http3).then_some("no_application_protocol"))
}

impl Chosen<'_> {
    pub fn server_reason(&self) -> &'static str {
        reason(self.named, self.default_at())
    }

    pub fn default_at(&self) -> Option<&str> {
        self.server.defaults_at.iter().find(|(a, _)| self.named.is_none() && a == self.on && (self.h3 || self.server.tcp_default(a))).map(|(_, at)| at.as_str())
    }

    pub fn settings(&self) -> Vec<Setting> {
        let l = self.level;
        let set = |name, value: String, at: &str| Setting { name, value, at: Some(at.to_string()) };
        let mut out = Vec::new();
        out.push(l.root_written.as_ref().map_or_else(|| Setting { name: "root", value: "html".into(), at: None }, |(name, w)| set(*name, w.value.clone(), &w.at)));
        out.push(l.index_written.as_ref().map_or_else(|| Setting { name: "index", value: "index.html".into(), at: None }, |w| set("index", w.value.clone(), &w.at)));
        out.extend(l.try_files.iter().map(|t| set("try_files", t.written.clone(), &t.at)));
        out.extend(self.location.and_then(|l| l.level.limit_except.as_ref()).filter(|(_, inner, _)| std::ptr::eq(&**inner, l)).map(|(_, _, w)| set("limit_except", w.value.clone(), &w.at)));
        if l.proxy_id.is_some() && !l.grpc && !l.uwsgi && !l.scgi {
            out.extend(l.proxy_pass.iter().map(|w| set("proxy_pass", w.value.clone(), &w.at)));
            out.extend(l.proxy_set_header.iter().map(|(n, _, w)| set("proxy_set_header", format!("{n} {}", w.value), &w.at)));
        }
        if l.proxy_id.is_some() && l.grpc { out.extend(l.grpc_set_header.iter().map(|(n, _, w)| set("grpc_set_header", format!("{n} {}", w.value), &w.at))) }
        if l.fastcgi_id.is_some() {
            let pass = l.skipped.iter().rposition(|s| s.name == "fastcgi_pass");
            for (i, s) in l.skipped.iter().enumerate() {
                let name = match s.name.as_str() {
                    "fastcgi_pass" if Some(i) == pass => "fastcgi_pass",
                    "fastcgi_param" => "fastcgi_param",
                    "fastcgi_index" => "fastcgi_index",
                    "fastcgi_split_path_info" => "fastcgi_split_path_info",
                    _ => continue,
                };
                out.push(set(name, s.args.join(" "), &format!("{}:{}", s.file, s.line)));
            }
        }
        let header = |always: bool| if always { " always" } else { "" };
        out.extend(l.add_header.iter().map(|(n, _, always, w)| set("add_header", format!("{n} {}{}", w.value, header(*always)), &w.at)));
        out.extend(l.add_trailer.iter().map(|(n, _, always, w)| set("add_trailer", format!("{n} {}{}", w.value, header(*always)), &w.at)));
        out
    }

    pub fn not_evaluated(&self) -> Vec<Setting> {
        let l = self.level;
        let mut out: Vec<Setting> = self.predicates.iter().map(|l| Setting { name: "location", value: l.path.clone(), at: Some(l.at.clone()) }).collect();
        out.extend(script(&self.server.level));
        if self.adds_slash || self.status.is_some() { return out }
        if let Some(own) = self.location { out.extend(script(route::limited(&own.level, &self.asked.method).unwrap_or(&own.level))) }
        out.extend(l.try_files.iter().map(|t| Setting { name: "try_files", value: t.written.clone(), at: Some(t.at.clone()) }));
        let answers = l.proxy_id.is_some() || l.fastcgi_id.is_some() || l.memcached_id.is_some() || l.stub_status || l.empty_gif;
        if self.uri.ends_with('/') && !answers { out.extend(self.settings().into_iter().filter(|s| s.name == "index")) }
        out
    }
}

fn script(level: &ReadLevel) -> Vec<Setting> {
    level.script.iter().filter_map(|op| {
        let (name, value, at) = match op {
            OpOf::Rewrite(rw) => ("rewrite", rw.written.value.clone(), &rw.written.at),
            OpOf::If(_, _, _, w) => ("if", w.value.clone(), &w.at),
            OpOf::Return(code, _, w) => ("return", code.to_string(), &w.at),
            OpOf::Set(..) | OpOf::Break => return None,
        };
        Some(Setting { name, value, at: Some(at.clone()) })
    }).collect()
}

pub fn location_reason(l: &ReadLocation) -> &'static str {
    match l.kind {
        Match::Exact => "exact",
        Match::Prefix => "prefix",
        Match::NoRegex => "prefix_no_regex",
        Match::Regex(_) => "regex",
        Match::Named => "named",
        Match::Predicate(_) => "predicate",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn accepted(http: &str) -> crate::conf::Accepted {
        let main = crate::config::parse(&format!("events {{ }}\nhttp {{\n{http}\n}}"), Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::conf::accept(&main, Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap()
    }

    fn accepted_at(minor: &str, text: &str) -> crate::conf::Accepted {
        let main = crate::config::parse(&format!("events {{ }}\n{text}"), Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || crate::conf::accept(&main, Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap())
    }

    fn streamed(a: &crate::conf::Accepted, host: &str, port: u16, udp: bool) -> Result<(String, String, Option<String>), String> {
        choose_stream(&a.stream, &Connect { host: host.into(), port, unix: None, udp, sni: None, client: None }).map(|c| (c.on.to_string(), c.server.at.clone(), c.default_at.map(Into::into)))
    }

    fn took(on: &str, at: &str, default_at: Option<&str>) -> Result<(String, String, Option<String>), String> {
        Ok((on.into(), at.into(), default_at.map(Into::into)))
    }

    #[test]
    fn a_stream_connection_takes_the_exact_address_then_the_wildcard() {
        for minor in ["1.18", "1.31"] {
            let a = accepted_at(minor, "stream {\nserver { listen 9000; return a; }\nserver { listen 127.0.0.1:9000; return b; }\nserver { listen [::1]:9000; return c; }\nserver { listen unix:/s; return d; }\n}");
            assert_eq!(streamed(&a, "127.0.0.1", 9000, false), took("127.0.0.1:9000", "t:4", None));
            assert_eq!(streamed(&a, "127.0.0.2", 9000, false), took("0.0.0.0:9000", "t:3", None));
            assert_eq!(streamed(&a, "[::1]", 9000, false), took("[::1]:9000", "t:5", None));
            assert_eq!(streamed(&a, "127.0.0.1", 9001, false), Err("no server listens on port 9001".into()));
            let unix = |path: &str| choose_stream(&a.stream, &Connect { host: String::new(), port: 0, unix: Some(path.into()), udp: false, sni: None, client: None }).map(|c| c.server.at.as_str());
            assert_eq!((unix("/s"), unix("/t")), (Ok("t:6"), Err("no server listens on unix:/t".into())));
        }
    }

    const FAMILIES: [(&str, &str, Option<&str>, &str); 40] = [
        ("90 [::]:90", "a", None, "0.0.0.0:90"),
        ("90 [::]:90", "a", Some("192.0.2.7"), "0.0.0.0:90"),
        ("90 [::]:90", "a", Some("2001:db8::1"), "[::]:90"),
        ("90 [::]:90", "127.0.0.1", None, "0.0.0.0:90"),
        ("90 [::]:90", "[::1]", None, "[::]:90"),
        ("90 [::]:90", "127.0.0.1", Some("2001:db8::1"), "0.0.0.0:90"),
        ("90 [::]:90", "[::1]", Some("192.0.2.7"), "[::]:90"),
        ("90 [::]:90", "[::ffff:127.0.0.1]", None, "0.0.0.0:90"),
        ("90 [::]:90", "a", Some("::ffff:192.0.2.7"), "0.0.0.0:90"),
        ("90 [::]:90", "[::]", None, "[::]:90"),
        ("[::]:90 90", "a", None, "[::]:90"),
        ("[::]:90 90", "a", Some("192.0.2.7"), "0.0.0.0:90"),
        ("[::]:90 90", "a", Some("2001:db8::1"), "[::]:90"),
        ("[::]:90 90", "127.0.0.1", None, "0.0.0.0:90"),
        ("[::]:90 90", "[::1]", None, "[::]:90"),
        ("[::]:90 90", "127.0.0.1", Some("2001:db8::1"), "0.0.0.0:90"),
        ("[::]:90 90", "[::1]", Some("192.0.2.7"), "[::]:90"),
        ("[::]:90 90", "[::ffff:127.0.0.1]", None, "0.0.0.0:90"),
        ("[::]:90 90", "a", Some("::ffff:192.0.2.7"), "0.0.0.0:90"),
        ("[::]:90 90", "[::]", None, "[::]:90"),
        ("90", "a", Some("192.0.2.7"), "0.0.0.0:90"),
        ("[::]:90", "a", Some("192.0.2.7"), "[::]:90"),
        ("90", "a", Some("2001:db8::1"), "0.0.0.0:90"),
        ("[::]:90", "a", Some("2001:db8::1"), "[::]:90"),
        ("90", "127.0.0.1", None, "0.0.0.0:90"),
        ("[::]:90", "127.0.0.1", None, "[::]:90"),
        ("90", "[::1]", None, "0.0.0.0:90"),
        ("[::]:90", "[::1]", None, "[::]:90"),
        ("127.0.0.1:90 90 [::]:90", "a", Some("192.0.2.7"), "0.0.0.0:90"),
        ("127.0.0.1:90 90 [::]:90", "127.0.0.1", Some("2001:db8::1"), "127.0.0.1:90"),
        ("[::1]:90 90 [::]:90", "a", Some("2001:db8::1"), "[::]:90"),
        ("[::1]:90 90 [::]:90", "[::1]", None, "[::1]:90"),
        ("90 [::1]:90", "a", Some("2001:db8::1"), "[::1]:90"),
        ("90 [::1]:90", "a", Some("192.0.2.7"), "0.0.0.0:90"),
        ("90 [::1]:90", "a", None, "0.0.0.0:90"),
        ("[::]:90 127.0.0.1:90", "a", Some("192.0.2.7"), "127.0.0.1:90"),
        ("[::]:90 127.0.0.1:90", "a", Some("2001:db8::1"), "[::]:90"),
        ("[::]:90 127.0.0.1:90", "a", None, "[::]:90"),
        ("127.0.0.1:90 [::1]:90", "a", Some("2001:db8::1"), "[::1]:90"),
        ("127.0.0.1:90 [::1]:90", "a", None, "127.0.0.1:90"),
    ];

    fn access_at(minor: &str, stream: &str, to: &Connect) -> Access {
        let main = crate::config::parse(&format!("events {{ }}\nstream {{\n{stream}\n}}"), std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || {
            let a = crate::conf::accept(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap();
            choose_stream(&a.stream, to).unwrap().access
        })
    }

    fn stream_from(client: Option<&str>) -> Connect {
        Connect { host: "10.0.0.7".into(), port: 9000, unix: None, udp: false, sni: None, client: client.map(|c| c.parse().unwrap()) }
    }

    #[test]
    fn the_rules_of_a_stream_server_replace_those_of_the_stream_level() {
        at_every_minor(|minor| {
            let access = |own: &str, client| access_at(minor, &format!("server {{ listen 9000; {own} return x; }}\ndeny 192.0.2.0/24;"), &stream_from(client));
            assert_eq!(access("", Some("192.0.2.7")), Access::Denied);
            assert_eq!(access("", Some("198.51.100.1")), Access::Allowed);
            assert_eq!(access("", None), Access::Unevaluated);
            assert_eq!(access("deny unix:;", Some("192.0.2.7")), Access::Allowed);
            assert_eq!(access("allow 192.0.2.7; deny all;", Some("192.0.2.7")), Access::Allowed);
            assert_eq!(access("allow 192.0.2.7; deny all;", Some("192.0.2.8")), Access::Denied);
            assert_eq!((access("deny all;", None), access("allow all;", None)), (Access::Denied, Access::Allowed));
            assert_eq!(access("set_real_ip_from 192.0.2.7;", Some("192.0.2.7")), Access::Unevaluated);
            assert_eq!(access("", Some("2001:db8::1")), Access::Unevaluated);
        });
    }

    #[test]
    fn a_stream_connection_to_a_unix_socket_is_held_to_the_unix_rules() {
        let to = Connect { host: String::new(), port: 0, unix: Some("/s".into()), ..stream_from(None) };
        let access = |own: &str| access_at("1.31", &format!("server {{ listen unix:/s; {own} return x; }}"), &to);
        assert_eq!((access("deny unix:;"), access("allow unix:; deny all;"), access("deny all;")), (Access::Denied, Access::Allowed, Access::Denied));
        assert_eq!((access("deny 127.0.0.1;"), access("deny unix:; set_real_ip_from unix:;")), (Access::Allowed, Access::Unevaluated));
    }

    #[test]
    fn the_rules_of_the_default_stream_server_hold_before_sni_names_another() {
        let to = Connect { sni: Some("a".into()), ..stream_from(None) };
        for listen in ["listen 9000; ssl_preread on;", "listen 9000 ssl; ssl_certificate c; ssl_certificate_key k;"] {
            let access = |default: &str, own: &str| access_at("1.31", &format!("server {{ {listen} {default} return d; }}\nserver {{ {listen} server_name a; {own} return a; }}"), &to);
            assert_eq!((access("deny all;", "allow all;"), access("allow all;", "deny all;"), access("", "deny all;")), (Access::Denied, Access::Allowed, Access::Allowed));
        }
    }

    fn at_every_minor(check: impl Fn(&str)) {
        for minor in (18..=31).map(|m| format!("1.{m}")) {
            crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(&minor).unwrap()), || check(&minor));
        }
    }

    #[test]
    fn a_connection_takes_the_wildcard_of_the_family_of_the_host_or_the_client() {
        at_every_minor(|minor| {
            for (listens, host, client, on) in FAMILIES {
                let client = client.map(|c| c.parse().unwrap());
                let servers = |options: &str| listens.split(' ').map(|l| format!("server {{ listen {l}{options}; }}\n")).collect::<String>();
                let http = accepted_at(minor, &format!("http {{\n{}}}", servers("")));
                assert_eq!(listen(&http.config, host, 90, None, client).unwrap().to_string(), on, "{minor} {listens} {host} {client:?}");
                if crate::nginx_version::since("1.25") {
                    let quic = accepted_at(minor, &format!("http {{\nssl_certificate c;\nssl_certificate_key k;\n{}}}", servers(" quic")));
                    let asked = Ask { port: 90, version: "HTTP/3.0".into(), client, ..ask(host, "GET", "/") };
                    assert_eq!(listen_quic(&quic.config, &asked).unwrap().to_string(), on, "{minor} quic {listens} {host} {client:?}");
                }
                for (options, udp) in [("", false), (" udp", true)] {
                    let stream = accepted_at(minor, &format!("stream {{\n{}}}", servers(&format!("{options}; return a"))));
                    let to = Connect { host: host.into(), port: 90, unix: None, udp, sni: None, client };
                    assert_eq!(choose_stream(&stream.stream, &to).unwrap().on.to_string(), on, "{minor} stream{options} {listens} {host} {client:?}");
                }
            }
        });
    }

    #[test]
    fn ipv6only_off_takes_ipv4_only_where_no_ipv4_address_listens() {
        at_every_minor(|minor| {
            let on = |listens: &str, client: &str| {
                let a = accepted_at(minor, &format!("http {{ server {{ {listens} }} }}"));
                listen(&a.config, "a", 90, None, Some(client.parse().unwrap())).unwrap().to_string()
            };
            for client in ["192.0.2.7", "2001:db8::1"] { assert_eq!(on("listen [::]:90 ipv6only=off;", client), "[::]:90") }
            assert_eq!(on("listen [::]:90 ipv6only=off reuseport; listen 90 reuseport;", "192.0.2.7"), "0.0.0.0:90");
        });
    }

    #[test]
    fn each_wildcard_has_its_own_default_server_and_names() {
        at_every_minor(|minor| {
            let text = "server { listen 90; listen [::]:90; server_name a; return 200; }\nserver { listen [::]:90 default_server; server_name b; return 200; }\nserver { listen 90; server_name c; return 200; }";
            let http = accepted_at(minor, &format!("http {{\n{text}\n}}"));
            for (client, name, at) in [("192.0.2.7", "x", "t:3"), ("2001:db8::1", "x", "t:4"), ("192.0.2.7", "b", "t:3"), ("2001:db8::1", "c", "t:4"), ("192.0.2.7", "c", "t:5"), ("2001:db8::1", "a", "t:3")] {
                let asked = Ask { port: 90, client: Some(client.parse().unwrap()), ..ask(name, "GET", "/") };
                assert_eq!(choose(&http.config, &asked).unwrap().unwrap().server.at, at, "{minor} {client} {name}");
            }
            if crate::nginx_version::before("1.25") { return }
            let stream = accepted_at(minor, &format!("stream {{\n{}\n}}", text.replace("return 200", "return a")));
            for (client, at) in [("192.0.2.7", "t:3"), ("2001:db8::1", "t:4")] {
                let to = Connect { host: "x".into(), port: 90, unix: None, udp: false, sni: None, client: Some(client.parse().unwrap()) };
                assert_eq!(choose_stream(&stream.stream, &to).unwrap().server.at, at, "{minor} {client}");
            }
        });
    }

    #[test]
    fn a_stream_name_is_ignored_when_an_earlier_server_has_it() {
        let text = "stream {
ssl_preread on;
server { listen 9000; server_name dup.a plain.a .dot.a *.star.a ~^x..r$; return a; }
server { listen 9000; server_name .wild.a .plain.a dot.a .star.a ~^y; return a; }
server { listen 9000 default_server; server_name dup.a b.wild.a ~^x ~^y; return a; }
server { listen 9000; server_name star.a; return a; }
}";
        for minor in ["1.26", "1.31"] {
            let a = accepted_at(minor, text);
            for (name, at) in [("dup.a", 4), ("b.wild.a", 6), ("c.wild.a", 5), (".wild.a", 5), ("plain.a", 4), ("c.plain.a", 6), ("dot.a", 4), ("c.dot.a", 4), ("c.star.a", 4), ("star.a", 6), ("xa.r", 4), ("y.r", 5)] {
                let to = Connect { sni: Some(name.into()), ..stream_from(None) };
                assert_eq!(choose_stream(&a.stream, &to).unwrap().server.at, format!("t:{at}"), "{minor} {name}");
            }
        }
    }

    #[test]
    fn a_stream_connection_takes_the_default_server_of_its_address_then_the_first() {
        let a = accepted_at("1.31", "stream {\nserver { listen 127.0.0.1:9000; listen 9000; server_name a; return a; }\nserver { listen 127.0.0.1:9000 default_server; server_name b; return b; }\nserver { listen 9000; server_name c; return c; }\n}");
        assert_eq!(streamed(&a, "127.0.0.1", 9000, false), took("127.0.0.1:9000", "t:4", Some("t:4")));
        assert_eq!(streamed(&a, "127.0.0.2", 9000, false), took("0.0.0.0:9000", "t:3", None));
    }

    #[test]
    fn tcp_and_udp_stream_connections_are_chosen_apart() {
        let a = accepted_at("1.31", "stream {\nserver { listen 9000; listen 9000 udp; server_name a; return a; }\nserver { listen 9000 udp default_server; server_name b; return b; }\nserver { listen 127.0.0.1:9000 udp; return c; }\nserver { listen 9001; return d; }\n}");
        assert_eq!(streamed(&a, "127.0.0.1", 9000, false), took("0.0.0.0:9000", "t:3", None));
        assert_eq!(streamed(&a, "127.0.0.1", 9000, true), took("127.0.0.1:9000", "t:5", None));
        assert_eq!(streamed(&a, "127.0.0.2", 9000, true), took("0.0.0.0:9000", "t:4", Some("t:4")));
        assert_eq!(streamed(&a, "127.0.0.1", 9001, true), Err("no server listens on port 9001 with udp".into()));
    }

    fn by_sni(minor: &str, a: &crate::conf::Accepted, port: u16, sni: Option<&str>) -> (String, &'static str, bool) {
        let to = Connect { host: "127.0.0.1".into(), port, unix: None, udp: false, sni: sni.map(Into::into), client: None };
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose_stream(&a.stream, &to).map(|c| (c.server.at.clone(), c.server_reason(), c.rejects)).unwrap())
    }

    #[test]
    fn a_stream_connection_over_tls_takes_the_server_named_by_sni() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let text = format!("stream {{\n{tls}\nserver {{ listen 9000 ssl; server_name a.b; return a; }}\nserver {{ listen 9000 default_server; server_name d; return d; }}\nserver {{ listen 9000; server_name ~^x ~^a; return x; }}\nserver {{ listen 9000; server_name *.b xy.*; return w; }}\nserver {{ listen 9001; server_name p; return p; }}\nserver {{ listen 9001; server_name q; return q; }}\nserver {{ listen 9000; return n; }}\n}}");
        for minor in ["1.25", "1.31"] {
            let a = accepted_at(minor, &text);
            for (sni, at, reason) in [
                (Some("a.b"), "t:4", "exact"), (Some("A.B."), "t:4", "exact"), (Some("c.b"), "t:7", "wildcard"), (Some("xy.z"), "t:7", "wildcard"), (Some("xz"), "t:6", "regex"),
                (Some("d"), "t:5", "exact"), (Some("p"), "t:5", "default_server"), (Some("a..b"), "t:5", "default_server"), (Some(""), "t:5", "default_server"), (None, "t:5", "default_server"),
            ] { assert_eq!(by_sni(minor, &a, 9000, sni), (at.into(), reason, false), "{minor} {sni:?}") }
            assert_eq!(by_sni(minor, &a, 9001, Some("q")), ("t:8".into(), "first", false));
        }
    }

    #[test]
    fn a_stream_server_rejects_the_handshake_after_the_choice_by_sni() {
        let a = accepted_at("1.31", "stream {\nserver { listen 9000 ssl default_server; server_name d; ssl_reject_handshake on; return d; }\nserver { listen 9000 ssl; server_name a; ssl_certificate c; ssl_certificate_key k; return a; }\nserver { listen 9000 ssl; server_name r; ssl_reject_handshake on; return r; }\nserver { listen 9001; ssl_reject_handshake on; return p; }\n}");
        assert_eq!(by_sni("1.31", &a, 9000, Some("a")), ("t:4".into(), "exact", false));
        assert_eq!(by_sni("1.31", &a, 9000, Some("r")), ("t:5".into(), "exact", true));
        for sni in [Some("x"), None] { assert_eq!(by_sni("1.31", &a, 9000, sni), ("t:3".into(), "default_server", true)) }
        assert_eq!(by_sni("1.31", &a, 9001, None), ("t:6".into(), "first", false));
    }

    #[test]
    fn a_stream_connection_takes_the_server_named_by_preread_when_the_default_server_prereads() {
        let text = "stream {\nserver { listen 9000; server_name d; ssl_preread on; return d; }\nserver { listen 9000; server_name a.b; ssl_reject_handshake on; return a; }\nserver { listen 9000; server_name ~^x *.b; return w; }\nserver { listen 9001; server_name e; return e; }\nserver { listen 9001; server_name f; ssl_preread on; return f; }\nserver { listen 9002; server_name g; return g; }\nserver { listen 9002 default_server; server_name h; ssl_preread on; return h; }\n}";
        for minor in ["1.25", "1.31"] {
            let a = accepted_at(minor, text);
            for (port, sni, at, reason) in [
                (9000, Some("a.b"), "t:4", "exact"), (9000, Some("A.B."), "t:4", "exact"), (9000, Some("c.b"), "t:5", "wildcard"), (9000, Some("xz"), "t:5", "regex"), (9000, Some("d"), "t:3", "exact"),
                (9000, Some("f"), "t:3", "first"), (9000, Some("a..b"), "t:3", "first"), (9000, Some(""), "t:3", "first"), (9000, None, "t:3", "first"),
                (9001, Some("f"), "t:6", "first"), (9001, None, "t:6", "first"),
                (9002, Some("g"), "t:8", "exact"), (9002, Some("z"), "t:9", "default_server"),
            ] { assert_eq!(by_sni(minor, &a, port, sni), (at.into(), reason, false), "{minor} {port} {sni:?}") }
        }
        let a = accepted_at("1.31", "stream {\nssl_preread on;\nserver { listen 9000 udp; server_name d; return d; }\nserver { listen 9000 udp; server_name a; return a; }\n}");
        let to = Connect { host: "127.0.0.1".into(), port: 9000, unix: None, udp: true, sni: Some("a".into()), client: None };
        assert_eq!(choose_stream(&a.stream, &to).map(|c| (c.server.at.as_str(), c.server_reason())), Ok(("t:4", "first")));
        let a = accepted_at("1.24", "stream {\nserver { listen 9000; ssl_preread on; return a; }\n}");
        assert_eq!(by_sni("1.24", &a, 9000, Some("a")), ("t:3".into(), "first", false));
    }

    fn passed(minor: &str, a: &crate::conf::Accepted, to: Connect) -> (Vec<String>, String) {
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || {
            let p = follow_pass(a, choose_stream(&a.stream, &to).unwrap(), &to).unwrap();
            let last = match p.last {
                Taken::Stream(c) => format!("stream {}{}", c.server.at, if c.rejects { " rejects" } else { "" }),
                Taken::Http(on, s) => format!("http {on} {}", s.at),
                Taken::Mail(c) => format!("mail {} {}", c.on, c.server.at),
                Taken::Closed(why) => why,
            };
            (p.steps, last)
        })
    }

    fn tcp(port: u16, sni: Option<&str>) -> Connect {
        Connect { host: "127.0.0.1".into(), port, unix: None, udp: false, sni: sni.map(Into::into), client: None }
    }

    #[test]
    fn a_passed_connection_is_taken_by_the_stream_http_or_mail_server_of_the_address() {
        let text = "stream {\nserver { listen 9000; pass 127.0.0.1:81; }\nserver { listen 9001; pass 127.0.0.2:81; }\nserver { listen 9002; pass 127.0.0.1:143; }\nserver { listen 9003; pass 127.0.0.1:9004; }\nserver { listen 9004; pass unix:/s; }\nserver { listen unix:/s; return s; }\nserver { listen 9005; pass [::1]:81; }\nserver { listen 9006; pass 127.0.0.1:9007; }\nserver { listen 9007 udp; return u; }\nserver { listen 9008; pass 0.0.0.0:81; }\nserver { listen 9009; return r; }\nserver { listen 9010; pass 127.0.0.1:25; }\nserver { listen 9011; pass 127.0.0.1:110; }\nserver { listen 9012; pass 0.0.0.0:143; } server { listen 9013; pass 127.0.0.1:995; }\n}\nhttp {\nserver { listen 81; }\nserver { listen 127.0.0.1:81; }\nserver { listen 81 default_server; server_name d; }\n}\nmail {\nauth_http 127.0.0.1:9;\nserver { listen 143; }\nserver { listen 127.0.0.1:25; }\nserver { listen 110; }\nserver { listen 127.0.0.1:110; }\nserver { listen 995; }\nserver { listen 127.0.0.1:995 bind; }\n}";
        for minor in ["1.25", "1.31"] {
            let a = accepted_at(minor, text);
            for (port, steps, last) in [
                (9000, &["pass 127.0.0.1:81", "http default server t:20"][..], "http 127.0.0.1:81 t:20"),
                (9001, &["pass 127.0.0.2:81", "http default server t:21"], "http 0.0.0.0:81 t:21"),
                (9002, &["pass 127.0.0.1:143", "port not found for \"127.0.0.1:143\""], "port not found for \"127.0.0.1:143\""),
                (9010, &["pass 127.0.0.1:25", "mail server t:26"], "mail 127.0.0.1:25 t:26"),
                (9011, &["pass 127.0.0.1:110", "port not found for \"127.0.0.1:110\""], "port not found for \"127.0.0.1:110\""),
                (9012, &["pass 0.0.0.0:143", "mail server t:25"], "mail 0.0.0.0:143 t:25"),
                (9013, &["pass 127.0.0.1:995", "mail server t:30"], "mail 127.0.0.1:995 t:30"),
                (9003, &["pass 127.0.0.1:9004", "stream server t:7", "pass unix:/s", "stream server t:8"], "stream t:8"),
                (9005, &["pass [::1]:81", "port not found for \"[::1]:81\""], "port not found for \"[::1]:81\""),
                (9006, &["pass 127.0.0.1:9007", "port not found for \"127.0.0.1:9007\""], "port not found for \"127.0.0.1:9007\""),
                (9008, &[], "stream t:12"),
                (9009, &[], "stream t:13"),
            ] { assert_eq!(passed(minor, &a, tcp(port, None)), (steps.iter().map(ToString::to_string).collect(), last.into()), "{minor} {port}") }
        }
    }

    #[test]
    fn a_connection_is_passed_ten_times_and_not_over_udp_or_after_preread_in_tls() {
        let chain = |n: u16| {
            let servers: String = (0..n).map(|i| format!("server {{ listen {}; pass 127.0.0.1:{}; }}\n", 9000 + i, 9001 + i)).collect();
            passed("1.31", &accepted_at("1.31", &format!("stream {{\n{servers}server {{ listen {}; return e; }}\n}}", 9000 + n)), tcp(9000, None)).1
        };
        assert_eq!((chain(10), chain(11)), ("stream t:13".into(), "stream pass cycle".into()));
        let a = accepted_at("1.31", "stream {\nserver { listen 9000; listen 9000 udp; pass 127.0.0.1:9001; }\nserver { listen 9001; ssl_preread on; server_name a; pass 127.0.0.1:9002; }\nserver { listen 9002; return r; }\nserver { listen 9003 ssl; ssl_certificate c; ssl_certificate_key k; ssl_preread on; pass 127.0.0.1:9002; }\n}");
        assert_eq!(passed("1.31", &a, Connect { udp: true, ..tcp(9000, None) }).1, "cannot pass udp connection");
        assert_eq!(passed("1.31", &a, tcp(9000, Some("a"))).1, "stream t:5");
        assert_eq!(passed("1.31", &a, tcp(9003, None)).1, "cannot pass connection with preread data");
    }

    #[test]
    fn a_passed_connection_is_chosen_by_sni_only_when_tls_has_not_started() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let a = accepted_at("1.31", &format!("stream {{\n{tls}\nserver {{ listen 9000; pass 127.0.0.1:9002; }}\nserver {{ listen 9001 ssl; pass 127.0.0.1:9002; }}\nserver {{ listen 9002 ssl; server_name d; ssl_reject_handshake on; return d; }}\nserver {{ listen 9002 ssl; server_name b; return b; }}\n}}"));
        assert_eq!(passed("1.31", &a, tcp(9000, Some("b"))).1, "stream t:7");
        assert_eq!(passed("1.31", &a, tcp(9000, None)).1, "stream t:6 rejects");
        assert_eq!(passed("1.31", &a, tcp(9001, Some("b"))).1, "stream t:6");
    }

    fn mailed(a: &crate::conf::Accepted, host: &str, port: u16) -> Result<(String, String), String> {
        choose_mail(&a.mail, &Connect { host: host.into(), port, unix: None, udp: false, sni: None, client: None }).map(|c| (c.on.to_string(), c.server.at.clone()))
    }

    #[test]
    fn a_mail_connection_takes_the_exact_address_then_the_wildcard() {
        for minor in ["1.18", "1.31"] {
            let a = accepted_at(minor, "mail {\nauth_http 127.0.0.1:9;\nserver { listen 143; }\nserver { listen 127.0.0.1:143; protocol pop3; }\nserver { listen [::1]:143; listen 127.0.0.1:2525; protocol smtp; }\n}\nstream { server { listen 9000; return a; } }");
            let took = |on: &str, at: &str| Ok((on.to_string(), at.to_string()));
            assert_eq!(mailed(&a, "127.0.0.1", 143), took("127.0.0.1:143", "t:5"));
            assert_eq!(mailed(&a, "127.0.0.2", 143), took("0.0.0.0:143", "t:4"));
            assert_eq!(mailed(&a, "[::1]", 143), took("[::1]:143", "t:6"));
            assert_eq!(mailed(&a, "127.0.0.1", 2525), took("127.0.0.1:2525", "t:6"));
            assert_eq!(mailed(&a, "127.0.0.1", 9000), Err("no server listens on port 9000".into()));
        }
    }

    #[test]
    fn a_mail_protocol_guessed_from_the_port_is_a_setting_without_a_place() {
        let a = accepted_at("1.31", "mail {\nauth_http 127.0.0.1:9;\nstarttls off;\nserver { listen 110; listen 2110; }\nserver { listen 143; protocol smtp; }\n}");
        let said = |port: u16| choose_mail(&a.mail, &Connect { host: "127.0.0.1".into(), port, unix: None, udp: false, sni: None, client: None }).unwrap().settings().into_iter().map(|s| format!("{} {} {}", s.at.unwrap_or_default(), s.name, s.value)).collect::<Vec<_>>();
        for port in [110, 2110] { assert_eq!(said(port), ["t:5 listen 110", "t:5 listen 2110", " protocol pop3", "t:4 starttls off", "t:3 auth_http 127.0.0.1:9"]) }
        assert_eq!(said(143), ["t:6 listen 143", "t:6 protocol smtp", "t:4 starttls off", "t:3 auth_http 127.0.0.1:9"]);
    }

    #[test]
    fn stream_and_mail_servers_reach_explain_apart_from_http() {
        let a = accepted_at("1.31", "stream { server { listen 9000; return a; } }\nmail { auth_http 127.0.0.1:9; server { listen 143; } }\nhttp { server { listen 80; } }");
        assert_eq!((a.stream[0].at.as_str(), a.mail[0].at.as_str()), ("t:2", "t:3"));
        assert_eq!(listen(&a.config, "127.0.0.1", 9000, None, None).unwrap_err(), "no server listens on port 9000");
        assert_eq!(streamed(&a, "127.0.0.1", 80, false), Err("no server listens on port 80".into()));
    }

    fn ask(host: &str, method: &str, target: &str) -> Ask {
        Ask { method: method.into(), host: host.into(), authority: host.into(), port: 80, target: target.into(), headers: Vec::new(), bare: Vec::new(), version: "HTTP/1.1".into(), host_header: true, unix: None, files: None, sni: None, resumed_hostname: None, client: None }
    }

    #[test]
    fn rejects_the_handshake_on_the_server_chosen_by_sni() {
        let a = accepted("server { listen 443 ssl default_server; server_name d; ssl_reject_handshake on; }\nserver { listen 443 ssl; server_name s; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 443 ssl; server_name r; ssl_reject_handshake on; }");
        let alert = |sni: Option<&str>, host: &str| handshake(&a.config, &Ask { port: 443, sni: sni.map(Into::into), ..ask(host, "GET", "/") }).unwrap();
        assert_eq!(alert(Some("s"), "d"), None);
        assert_eq!(alert(Some("S."), "r"), None);
        assert_eq!(alert(Some("r"), "s"), Some("unrecognized_name"));
        assert_eq!(alert(Some("x"), "s"), Some("unrecognized_name"));
        assert_eq!(alert(Some("d"), "s"), Some("unrecognized_name"));
        assert_eq!(alert(None, "d"), None);
        assert_eq!(handshake(&a.config, &Ask { port: 444, sni: Some("s".into()), ..ask("s", "GET", "/") }).unwrap_err(), "no server listens on port 444");
    }

    #[test]
    fn denies_a_resumed_session_for_another_hostname_from_1_26_to_1_28() {
        let a = accepted("server { listen 443 ssl default_server; server_name d; ssl_certificate c; ssl_certificate_key k; ssl_verify_client on; ssl_client_certificate ca; }\nserver { listen 443 ssl; server_name v; ssl_certificate c; ssl_certificate_key k; ssl_verify_client optional; ssl_client_certificate ca; }\nserver { listen 443 ssl; server_name s; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 443 ssl; server_name r; ssl_reject_handshake on; ssl_verify_client on; ssl_client_certificate ca; }");
        let alert = |sni: &str, resumed: Option<&str>| handshake(&a.config, &Ask { port: 443, sni: Some(sni.into()), resumed_hostname: resumed.map(Into::into), ..ask("v", "GET", "/") }).unwrap();
        let at = |minor: &str, f: &dyn Fn() -> Option<&'static str>| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), f);
        for minor in ["1.26", "1.27", "1.28"] {
            assert_eq!(at(minor, &|| alert("v", Some("s"))), Some("access_denied"));
            assert_eq!(at(minor, &|| alert("V", Some("v"))), Some("access_denied"));
            assert_eq!(at(minor, &|| alert("d", Some("v"))), Some("access_denied"));
            assert_eq!(at(minor, &|| alert("r", Some("v"))), Some("access_denied"));
            assert_eq!(at(minor, &|| alert("v", Some("v"))), None);
            assert_eq!(at(minor, &|| alert("v", None)), None);
            assert_eq!(at(minor, &|| alert("s", Some("v"))), None);
            assert_eq!(at(minor, &|| alert("x", Some("v"))), None);
        }
        for minor in ["1.25", "1.29", "1.31"] {
            assert_eq!(at(minor, &|| alert("v", Some("s"))), None);
            assert_eq!(at(minor, &|| alert("r", Some("v"))), Some("unrecognized_name"));
        }
    }

    #[test]
    fn takes_the_name_of_a_resumed_session_for_the_sni_with_tls_1_2_before_1_29_and_with_tls_1_3_before_1_20() {
        let conf = |default: &str, named: &str| accepted(&format!("server {{ listen 443 ssl default_server; server_name d; ssl_certificate c; ssl_certificate_key k; ssl_protocols {default}; }}\nserver {{ listen 443 ssl; server_name v; ssl_certificate c; ssl_certificate_key k; ssl_protocols {named}; ssl_verify_client optional; ssl_client_certificate ca; }}\nserver {{ listen 443 ssl; server_name s; ssl_certificate c; ssl_certificate_key k; ssl_protocols {named}; }}\nserver {{ listen 443 ssl; server_name r; ssl_reject_handshake on; }}"));
        let (old, both) = (conf("TLSv1.2", "TLSv1.2 TLSv1.3"), conf("TLSv1.2 TLSv1.3", "TLSv1.2"));
        for v in crate::nginx_version::VERSIONS {
            let answer = |a: &crate::conf::Accepted, resumed: &str, sni: &str, host: &str| crate::nginx_version::with(Some(v), || {
                let ask = Ask { port: 443, sni: Some(sni.into()), resumed_hostname: Some(resumed.into()), ..ask(host, "GET", "/") };
                if let Some(alert) = handshake(&a.config, &ask).unwrap() { return alert.to_string() }
                match choose(&a.config, &ask).unwrap() { Ok(c) => c.server.at.clone(), Err(s) => s.to_string() }
            });
            let minor = v.number().1;
            for (a, by_session) in [(&old, minor < 29), (&both, minor < 20)] {
                let denied = !by_session && (26..29).contains(&minor);
                assert_eq!(answer(a, "s", "v", "v"), if by_session { "421" } else if denied { "access_denied" } else { "t:4" }, "{}", v.minor);
                assert_eq!(answer(a, "x", "v", "v"), if denied { "access_denied" } else { "t:4" }, "{}", v.minor);
                assert_eq!(answer(a, "v", "s", "v"), if by_session { "t:4" } else { "421" }, "{}", v.minor);
                assert_eq!(answer(a, "s", "r", "s"), if by_session { "t:5" } else { "unrecognized_name" }, "{}", v.minor);
                assert_eq!(answer(a, "v", "v", "v"), "t:4", "{}", v.minor);
            }
        }
    }

    #[test]
    fn refuses_h3_in_alpn_when_the_server_chosen_by_sni_has_http3_off() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let verify = "ssl_verify_client on; ssl_client_certificate ca;";
        let a = accepted(&format!("server {{ listen 443 quic default_server; listen 443 ssl; server_name d; {tls} }}\nserver {{ listen 443 quic; listen 443 ssl; server_name off; http3 off; {tls} {verify} }}\nserver {{ listen 443 quic; server_name hq; http3 off; http3_hq on; {tls} }}\nserver {{ listen 443 quic; server_name both; http3_hq on; {tls} }}\nserver {{ listen 443 quic; server_name r; http3 off; ssl_reject_handshake on; }}"));
        let b = accepted(&format!("http3 off;\nserver {{ listen 443 quic default_server; server_name d; {tls} }}\nserver {{ listen 443 quic; server_name on; http3 on; {tls} }}"));
        let hq = accepted(&format!("server {{ listen 443 quic; http3 off; http3_hq on; {tls} }}"));
        let rejecting = accepted(&format!("server {{ listen 443 quic; listen 443 ssl; http3 off; ssl_reject_handshake on; }}\nserver {{ listen 443 quic; server_name on; {tls} }}"));
        let empty = accepted(&format!("server {{ listen 443 quic default_server; http3 off; server_name d; {tls} }}\nserver {{ listen 443 quic; server_name \"\"; {tls} }}"));
        let h3 = |sni: Option<&str>| Ask { version: "HTTP/3.0".into(), port: 443, sni: sni.map(Into::into), ..ask("d", "GET", "/") };
        let refused = Some("no_application_protocol");
        for minor in ["1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"] {
            let alert = |c: &crate::conf::Accepted, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || handshake(&c.config, r).unwrap());
            for (sni, expected) in [("off", refused), ("OFF", refused), ("hq", refused), ("both", None), ("d", None), ("x", None), ("r", Some("unrecognized_name"))] {
                assert_eq!(alert(&a, &h3(Some(sni))), expected, "{minor} {sni}");
            }
            assert_eq!(alert(&b, &h3(None)), refused, "{minor}");
            assert_eq!(alert(&b, &Ask { host: "on".into(), authority: "on".into(), ..h3(None) }), refused, "{minor}");
            assert_eq!(alert(&hq, &h3(None)), refused, "{minor}");
            assert_eq!(alert(&rejecting, &h3(None)), Some("unrecognized_name"), "{minor}");
            assert_eq!(alert(&empty, &h3(None)), refused, "{minor}");
            for version in ["HTTP/1.1", "HTTP/2.0"] {
                assert_eq!(alert(&rejecting, &Ask { version: version.into(), ..h3(None) }), None, "{minor} {version}");
            }
            for (sni, expected) in [("d", refused), ("x", refused), ("a/b", refused), ("on", None)] {
                assert_eq!(alert(&b, &h3(Some(sni))), expected, "{minor} {sni}");
            }
            assert_eq!(alert(&a, &h3(None)), None, "{minor}");
            for version in ["HTTP/1.1", "HTTP/2.0"] {
                assert_eq!(alert(&a, &Ask { version: version.into(), ..h3(Some("off")) }), None, "{minor} {version}");
            }
            let resumed = alert(&a, &Ask { resumed_hostname: Some("d".into()), ..h3(Some("off")) });
            assert_eq!(resumed, if matches!(minor, "1.26" | "1.27" | "1.28") { Some("access_denied") } else { refused }, "{minor}");
        }
    }

    #[test]
    fn follows_nginx_on_sni_and_host() {
        let a = accepted("server { listen 443 ssl default_server; server_name d; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 443 ssl; server_name s; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 443 ssl; server_name v; ssl_certificate c; ssl_certificate_key k; ssl_verify_client on; ssl_client_certificate ca; }");
        let at = |sni: Option<&str>, host: &str| match choose(&a.config, &Ask { port: 443, sni: sni.map(Into::into), ..ask(host, "GET", "/") }).unwrap() { Ok(c) => c.server.at.clone(), Err(s) => s.to_string() };
        assert_eq!(at(Some("s"), "s"), "t:4");
        assert_eq!(at(Some("S."), "s"), "t:4");
        assert_eq!(at(Some("v"), "v"), "t:5");
        assert_eq!(at(Some("v"), "s"), "t:4");
        assert_eq!(at(Some("v"), "x"), "t:3");
        assert_eq!(at(Some("s"), "v"), "421");
        assert_eq!(at(None, "v"), "t:5");
        assert_eq!(at(Some("x"), "v"), "t:5");
        assert_eq!(at(Some(""), "v"), "t:5");
    }

    #[test]
    fn absolute_uri_host_takes_the_place_of_host_against_sni() {
        let a = accepted("server { listen 443 ssl default_server; server_name d; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 443 ssl; server_name s; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 443 ssl; server_name v; ssl_certificate c; ssl_certificate_key k; ssl_verify_client on; ssl_client_certificate ca; }");
        let at = |sni: &str, target: &str, host: &str| match choose(&a.config, &Ask { port: 443, sni: Some(sni.into()), ..ask(host, "GET", target) }).unwrap() { Ok(c) => c.server.at.clone(), Err(s) => s.to_string() };
        assert_eq!(at("v", "http://v/", "s"), "t:5");
        assert_eq!(at("v", "http://V./", "x"), "t:5");
        assert_eq!(at("s", "http://v/", "s"), "421");
        assert_eq!(at("v", "http://s/", "v"), "t:4");
        assert_eq!(at("v", "http://x/", "v"), "t:3");
        assert_eq!(at("s", "http://x/", "s"), "t:3");
    }

    #[test]
    fn http10_without_host_rechooses_the_sni_server_by_the_empty_name() {
        let conf = |default_verify: &str, empty: &str| accepted(&format!("server {{ listen 443 ssl default_server; server_name d; ssl_certificate c; ssl_certificate_key k;{default_verify} }}\nserver {{ listen 443 ssl; server_name s; ssl_certificate c; ssl_certificate_key k; }}\nserver {{ listen 443 ssl; server_name v; ssl_certificate c; ssl_certificate_key k; ssl_verify_client on; ssl_client_certificate ca; }}{empty}"));
        let at = |a: &crate::conf::Accepted, sni: Option<&str>| match choose(&a.config, &Ask { port: 443, sni: sni.map(Into::into), version: "HTTP/1.0".into(), host_header: false, ..ask("", "GET", "/") }).unwrap() { Ok(c) => c.server.at.clone(), Err(s) => s.to_string() };
        let plain = conf("", "");
        assert_eq!(at(&plain, Some("v")), "t:3");
        assert_eq!(at(&plain, Some("s")), "t:3");
        assert_eq!(at(&plain, None), "t:3");
        let verifying = conf(" ssl_verify_client on; ssl_client_certificate ca;", "");
        assert_eq!(at(&verifying, Some("s")), "421");
        assert_eq!(at(&verifying, Some("v")), "421");
        assert_eq!(at(&verifying, None), "t:3");
        assert_eq!(at(&verifying, Some("x")), "t:3");
        let empty = conf(" ssl_verify_client on; ssl_client_certificate ca;", "\nserver { listen 443 ssl; server_name \"\"; ssl_certificate c; ssl_certificate_key k; }");
        assert_eq!(at(&empty, Some("s")), "t:6");
        assert_eq!(at(&empty, Some("v")), "t:6");
    }

    #[test]
    fn http2_authority_and_host_rules_follow_the_minor() {
        let a = accepted("server { listen 80 http2; server_name a; }\nserver { listen 80 default_server; server_name b; }");
        let h2 = |authority: bool, host: Option<&str>| Ask { version: "HTTP/2.0".into(), host_header: authority, headers: host.map(|h| vec![("Host".into(), h.into())]).unwrap_or_default(), ..ask("a", "GET", "/") };
        let status = |minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, r).unwrap().map(|c| c.server.at.clone()));
        for minor in ["1.18", "1.27", "1.28", "1.31"] {
            assert_eq!(status(minor, &h2(false, None)), Err(400), "{minor}");
            assert_eq!(status(minor, &h2(true, None)), Ok("t:3".into()), "{minor}");
            assert_eq!(status(minor, &h2(false, Some("a"))), Ok("t:3".into()), "{minor}");
            assert_eq!(status(minor, &h2(true, Some("b"))), Err(400), "{minor}");
            assert_eq!(status(minor, &Ask { version: "HTTP/1.1".into(), ..h2(true, Some("a")) }), Ok("t:3".into()), "{minor}");
        }
        assert_eq!(status("1.27", &h2(true, Some("a"))), Err(400));
        assert_eq!(status("1.28", &h2(true, Some("a"))), Ok("t:3".into()));
    }

    #[test]
    fn more_header_lines_than_max_headers_give_400_from_1_29() {
        let a = accepted("max_headers 3;\nserver { listen 80 http2; server_name a; }");
        let with = |n: usize, version: &str, cookies: usize| Ask { version: version.into(), headers: (0..n).map(|i| (format!("X-{i}"), "1".into())).chain((0..cookies).map(|_| ("Cookie".into(), "a=b".into()))).collect(), ..ask("a", "GET", "/") };
        let status = |minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, r).unwrap().err());
        assert_eq!(status("1.31", &with(2, "HTTP/1.1", 0)), None);
        assert_eq!(status("1.31", &with(3, "HTTP/1.1", 0)), Some(400));
        assert_eq!(status("1.29", &with(3, "HTTP/1.1", 0)), Some(400));
        assert_eq!(status("1.28", &with(3, "HTTP/1.1", 0)), None);
        assert_eq!(status("1.31", &with(3, "HTTP/2.0", 0)), None);
        assert_eq!(status("1.31", &with(3, "HTTP/2.0", 5)), None);
        assert_eq!(status("1.31", &with(4, "HTTP/2.0", 0)), Some(400));
        let off = accepted("max_headers 3;\nserver { listen 80; server_name b; http2 on; }\nserver { listen 80; server_name a; }");
        let off_status = |r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.31").unwrap()), || choose(&off.config, r).unwrap().err());
        assert_eq!(off_status(&with(3, "HTTP/2.0", 0)), Some(421));
        assert_eq!(off_status(&with(4, "HTTP/2.0", 0)), Some(400));
        let method = |m: &str, target: &str, r: Ask| Ask { method: m.into(), target: target.into(), ..r };
        for minor in ["1.29", "1.31"] {
            assert_eq!(status(minor, &method("TRACE", "/", with(2, "HTTP/1.1", 0))), Some(405), "{minor}");
            assert_eq!(status(minor, &method("TRACE", "/", with(3, "HTTP/1.1", 0))), Some(400), "{minor}");
            assert_eq!(status(minor, &method("TRACE", "/", with(3, "HTTP/2.0", 0))), Some(405), "{minor}");
            assert_eq!(status(minor, &method("TRACE", "/", with(4, "HTTP/2.0", 0))), Some(400), "{minor}");
            assert_eq!(status(minor, &method("CONNECT", "/", with(3, "HTTP/2.0", 0))), Some(405), "{minor}");
            assert_eq!(status(minor, &method("CONNECT", "a:443", with(3, "HTTP/2.0", 0))), Some(400), "{minor}");
            assert_eq!(status(minor, &method("CONNECT", "/", with(4, "HTTP/2.0", 0))), Some(400), "{minor}");
            assert_eq!(status(minor, &method("CONNECT", "a:443", with(3, "HTTP/1.1", 0))), Some(400), "{minor}");
        }
        assert_eq!(status("1.28", &method("TRACE", "/", with(3, "HTTP/1.1", 0))), Some(405));
        assert_eq!(status("1.28", &method("CONNECT", "/", with(4, "HTTP/2.0", 0))), Some(405));
    }

    #[test]
    fn http1_lines_count_toward_the_server_chosen_so_far_from_1_29() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let a = accepted(&format!("server {{ listen 80 ssl; server_name d; max_headers 3; {tls} }}\nserver {{ listen 80 ssl; server_name few; max_headers 1; {tls} }}\nserver {{ listen 80 ssl; server_name many; max_headers 5; {tls} }}\nserver {{ listen 80 ssl; server_name v; max_headers 1; ssl_verify_client optional; ssl_client_certificate c; {tls} }}"));
        let lines = |before: usize, host: &str, after: usize| {
            let x = |n: usize| (0..n).map(|i| (format!("X-{i}"), "1".to_string()));
            Ask { version: "HTTP/1.1".into(), host_header: false, headers: x(before).chain([("Host".to_string(), host.to_string())]).chain(x(after)).collect(), ..ask("d", "GET", "/") }
        };
        let status = |minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, r).unwrap().err());
        for minor in ["1.29", "1.30", "1.31"] {
            for (before, host, after, wanted) in [
                (0, "many", 4, None), (0, "many", 5, Some(400)), (2, "many", 2, None), (3, "many", 0, Some(400)),
                (0, "few", 0, None), (0, "few", 1, Some(400)), (2, "few", 0, None), (2, "few", 1, Some(400)), (3, "few", 0, Some(400)),
                (0, "other", 2, None), (0, "other", 3, Some(400)),
            ] {
                assert_eq!(status(minor, &lines(before, host, after)), wanted, "{minor} {before} {host} {after}");
            }
            let to = |target: &str, r: Ask| Ask { target: target.into(), ..r };
            assert_eq!(status(minor, &to("http://many/", lines(4, "few", 0))), None, "{minor}");
            assert_eq!(status(minor, &to("http://few/", lines(1, "many", 0))), Some(400), "{minor}");
            let connect = |target: &str, r: Ask| Ask { method: "CONNECT".into(), ..to(target, r) };
            assert_eq!(status(minor, &connect("many:443", lines(4, "few", 0))), Some(405), "{minor}");
            assert_eq!(status(minor, &connect("few:443", lines(1, "many", 0))), Some(400), "{minor}");
            let sni = |name: &str, r: Ask| Ask { sni: Some(name.into()), ..r };
            assert_eq!(status(minor, &sni("many", lines(4, "d", 0))), None, "{minor}");
            assert_eq!(status(minor, &sni("few", lines(1, "many", 0))), Some(400), "{minor}");
            assert_eq!(status(minor, &sni("many", lines(0, "v", 3))), Some(421), "{minor}");
        }
        assert_eq!(status("1.28", &lines(3, "few", 5)), None);
    }

    #[test]
    fn http1_header_names_are_read_with_the_flags_of_the_server_chosen_so_far() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let a = accepted(&format!("server {{ listen 80 ssl; server_name d; {tls} }}\nserver {{ listen 80 ssl; server_name u; underscores_in_headers on; {tls} }}\nserver {{ listen 80 ssl; server_name k; ignore_invalid_headers off; {tls} }}"));
        let lines = |host: &str| Ask {
            version: "HTTP/1.1".into(), host_header: false,
            headers: [("A_1", "1"), ("A.1", "1"), ("Host", host), ("B_1", "1"), ("B.1", "1")].map(|(n, v)| (n.to_string(), v.to_string())).to_vec(),
            ..ask("d", "GET", "/")
        };
        let to = |target: &str, r: Ask| Ask { target: target.into(), ..r };
        let sni = |name: &str, r: Ask| Ask { sni: Some(name.into()), ..r };
        for minor in ["1.18", "1.21", "1.31"] {
            let kept = |r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || {
                choose(&a.config, r).unwrap().ok().unwrap().asked.headers.into_iter().map(|(n, _)| n).filter(|n| n != "Host").collect::<Vec<_>>()
            });
            for (r, wanted) in [
                (lines("d"), &[][..]), (lines("other"), &[]), (lines("u"), &["B_1"]), (lines("k"), &["B_1", "B.1"]),
                (to("http://u/", lines("k")), &["A_1", "B_1"]), (to("http://d/", lines("k")), &[]),
                (sni("u", lines("d")), &["A_1"]), (sni("k", lines("u")), &["A_1", "A.1", "B_1"]), (sni("other", lines("u")), &["B_1"]),
            ] {
                assert_eq!(kept(&r), wanted, "{minor} {} {:?} {:?}", r.target, r.sni, r.headers[2]);
            }
        }
    }

    #[test]
    fn merge_slashes_is_that_of_the_server_when_the_uri_is_read() {
        let a = accepted("ssl_certificate c; ssl_certificate_key k; http2 on;\nserver { listen 80 ssl; listen 80 quic; server_name on; }\nserver { listen 80 ssl default_server; listen 80 quic default_server; server_name off; merge_slashes off; }");
        let uri = |version: &str, sni: Option<&str>, target: &str, host: &str| {
            let r = Ask { version: version.into(), sni: sni.map(Into::into), host_header: true, authority: host.into(), ..ask(host, "GET", target) };
            choose(&a.config, &r).unwrap().map(|c| c.uri)
        };
        for (version, sni, target, host, want) in [
            ("HTTP/1.1", None, "//a", "on", "//a"),
            ("HTTP/1.1", None, "http://on//a", "on", "//a"),
            ("HTTP/1.1", Some("on"), "//a", "off", "/a"),
            ("HTTP/2.0", None, "//a", "on", "/a"),
            ("HTTP/2.0", Some("on"), "//a", "off", "//a"),
            ("HTTP/3.0", Some("on"), "//a", "off", "/a"),
            ("HTTP/3.0", Some("off"), "//a", "on", "//a"),
        ] {
            assert_eq!(uri(version, sni, target, host), Ok(want.into()), "{version} {sni:?} {target} {host}");
        }
    }

    #[test]
    fn http3_authority_and_host_rules_follow_the_minor() {
        let a = accepted("server { listen 80; server_name a; }\nserver { listen 80 quic; server_name b; ssl_certificate c; ssl_certificate_key k; }\nserver { listen 80 quic default_server; server_name c; ssl_certificate c; ssl_certificate_key k; }");
        let h3 = |authority: Option<&str>, host: Option<&str>| Ask { version: "HTTP/3.0".into(), host_header: authority.is_some(), authority: authority.unwrap_or_default().into(), headers: host.map(|h| vec![("Host".into(), h.into())]).unwrap_or_default(), ..ask("b", "GET", "/") };
        let status = |minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, r).unwrap().map(|c| c.server.at.clone()));
        for minor in ["1.25", "1.27", "1.28", "1.31"] {
            assert_eq!(status(minor, &h3(None, None)), Err(400), "{minor}");
            assert_eq!(status(minor, &h3(Some("b"), None)), Ok("t:4".into()), "{minor}");
            assert_eq!(status(minor, &h3(None, Some("b"))), Ok("t:4".into()), "{minor}");
            assert_eq!(status(minor, &h3(Some("b"), Some("b"))), Ok("t:4".into()), "{minor}");
            assert_eq!(status(minor, &h3(Some("b"), Some("c"))), Err(400), "{minor}");
            assert_eq!(status(minor, &h3(Some("a"), None)), Ok("t:5".into()), "{minor}");
        }
        for (minor, same, stripped) in [("1.27", Err(400), Ok("t:4".to_string())), ("1.28", Ok("t:4".to_string()), Err(400))] {
            assert_eq!(status(minor, &h3(Some("b:80"), Some("b:80"))), same, "{minor}");
            assert_eq!(status(minor, &h3(None, Some("b:80"))), same, "{minor}");
            assert_eq!(status(minor, &h3(Some("b:80"), Some("b"))), stripped, "{minor}");
        }
        let elsewhere = accepted("server { listen 80; }");
        assert_eq!(choose(&elsewhere.config, &h3(Some("b"), None)).err(), Some("no server listens on port 80 with quic".into()));
    }

    #[test]
    fn captures_of_a_regex_server_name_reach_the_request() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let a = accepted(&format!("server {{ listen 80 quic default_server; listen 80 ssl; {tls} return 200 \"d[$1]\"; }}\nserver {{ listen 80 quic; listen 80 ssl; server_name ~^(?<tenant>[a-z]+)\\.(\\w+)$; {tls} location / {{ return 200 \"$tenant|$1|$2\"; }} location ~ ^/o/(.+)$ {{ return 200 \"$tenant|$1|$2\"; }} }}"));
        for (minor, version) in [("1.18", "HTTP/1.1"), ("1.25", "HTTP/1.1"), ("1.25", "HTTP/3.0"), ("1.31", "HTTP/3.0")] {
            let text = |host: &str, sni: Option<&str>, path: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || {
                let headers = if version == "HTTP/3.0" { Vec::new() } else { vec![("Host".into(), host.into())] };
                let mut c = choose(&a.config, &Ask { version: version.into(), sni: sni.map(Into::into), headers, ..ask(host, "GET", path) }).unwrap().ok().unwrap();
                let crate::follow::Answer::Return(200, t) = crate::follow::follow(c.server, &mut c.asked, &Default::default()).answer else { panic!("no text") };
                crate::script::render(t, &c.asked).text
            });
            assert_eq!(text("acme.shop", Some("acme.shop"), "/"), "acme|acme|shop", "{minor} {version}");
            assert_eq!(text("Acme.Shop:80", Some("ACME.shop"), "/"), "acme|acme|shop", "{minor} {version}");
            assert_eq!(text("acme.shop", Some("other.name"), "/"), "acme|acme|shop", "{minor} {version}");
            assert_eq!(text("acme.shop", None, "/o/7"), "acme|7|", "{minor} {version}");
            assert_eq!(text("plain", Some("acme.shop"), "/"), "d[]", "{minor} {version}");
        }
    }

    #[test]
    fn http3_off_on_the_server_of_the_authority_gives_421() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let a = accepted(&format!("max_headers 3;\nserver {{ listen 80 quic default_server; server_name d; {tls} }}\nserver {{ listen 80 quic; listen 80 ssl; server_name off; http3 off; {tls} }}\nserver {{ listen 80 quic; server_name on; {tls} }}"));
        let b = accepted(&format!("http3 off;\nserver {{ listen 80 quic default_server; server_name d; {tls} }}\nserver {{ listen 80 quic; server_name on; http3 on; {tls} }}"));
        let h3 = |method: &str, target: &str, authority: Option<&str>, headers: &[(&str, &str)]| Ask { version: "HTTP/3.0".into(), host_header: authority.is_some(), authority: authority.unwrap_or_default().into(), headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(), ..ask("d", method, target) };
        let status = |c: &crate::conf::Accepted, minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&c.config, r).unwrap().map(|c| c.server.at.clone()));
        for minor in ["1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"] {
            let get = |authority, headers: &[_]| status(&a, minor, &h3("GET", "/", authority, headers));
            assert_eq!(get(Some("off"), &[]), Err(421), "{minor}");
            assert_eq!(get(Some("OFF:80"), &[]), Err(421), "{minor}");
            assert_eq!(get(None, &[("Host", "off")]), Err(421), "{minor}");
            assert_eq!(get(Some("off"), &[("Host", "on")]), Err(421), "{minor}");
            assert_eq!(get(Some("on"), &[("Host", "off")]), Err(400), "{minor}");
            assert_eq!(get(Some("off"), &[("Host", "a/b")]), Err(400), "{minor}");
            assert_eq!(get(Some("a/b"), &[("Host", "off")]), Err(400), "{minor}");
            assert_eq!(get(Some("on"), &[]), Ok("t:6".into()), "{minor}");
            assert_eq!(get(Some("other"), &[]), Ok("t:4".into()), "{minor}");
            assert_eq!(get(None, &[]), Err(400), "{minor}");
            assert_eq!(status(&a, minor, &h3("TRACE", "/", Some("off"), &[])), Err(421), "{minor}");
            assert_eq!(status(&a, minor, &h3("TRACE", "/", Some("on"), &[])), Err(405), "{minor}");
            assert_eq!(status(&a, minor, &h3("GET", "/../x", Some("off"), &[])), Err(400), "{minor}");
            let many = get(Some("off"), &[("a", "1"), ("b", "1"), ("c", "1"), ("d", "1")]);
            assert_eq!(many, Err(if matches!(minor, "1.29" | "1.30" | "1.31") { 400 } else { 421 }), "{minor}");
            assert_eq!(status(&b, minor, &h3("GET", "/", Some("other"), &[])), Err(421), "{minor}");
            assert_eq!(status(&b, minor, &h3("GET", "/", Some("on"), &[])), Ok("t:5".into()), "{minor}");
            assert_eq!(status(&b, minor, &h3("GET", "/", None, &[])), Err(400), "{minor}");
        }
        let http2 = accepted(&format!("server {{ listen 80 quic; listen 80 ssl; http2 on; http3 off; {tls} }}"));
        assert_eq!(status(&http2, "1.31", &Ask { version: "HTTP/2.0".into(), ..ask("d", "GET", "/") }), Ok("t:3".into()));
    }

    #[test]
    fn http3_refusals_follow_the_minor_and_the_order_of_nginx() {
        let tls = "ssl_certificate c; ssl_certificate_key k;";
        let a = accepted(&format!("max_headers 3;\nserver {{ listen 80 quic default_server; server_name d; {tls} }}\nserver {{ listen 80 quic; server_name few; max_headers 1; {tls} }}\nserver {{ listen 80 quic; server_name many; max_headers 5; {tls} }}\nserver {{ listen 80 quic; server_name off; http3 off; {tls} }}"));
        for minor in ["1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"] {
            let sent = |method: &str, target: &str, authority: Option<&str>, headers: &[(&str, &str)]| {
                let r = Ask { version: "HTTP/3.0".into(), host_header: authority.is_some(), authority: authority.unwrap_or_default().into(), headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(), ..ask("d", method, target) };
                crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, &r).unwrap().map(|c| c.server.at.clone()))
            };
            for method in ["CONNECT", "TRACE"] {
                assert_eq!(sent(method, "/", Some("d"), &[]), Err(405), "{minor} {method}");
                assert_eq!(sent(method, "/", Some("off"), &[]), Err(421), "{minor} {method}");
                assert_eq!(sent(method, "/", Some("d"), &[("Host", "few")]), Err(400), "{minor} {method}");
                for target in ["d:80", "/../x", "/%zz"] { assert_eq!(sent(method, target, Some("d"), &[]), Err(400), "{minor} {method} {target}"); }
            }
            let hop = minor == "1.31";
            for (n, v) in [("Connection", "close"), ("Keep-Alive", "1"), ("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "gzip"), ("Upgrade", "h2c"), ("Proxy-Connection", "close"), ("TE", "gzip"), ("TE", ""), ("TE", "trailers, gzip")] {
                assert_eq!(sent("GET", "/", Some("d"), &[(n, v)]), if hop { Err(400) } else { Ok("t:4".into()) }, "{minor} {n} {v}");
                assert_eq!(sent("TRACE", "/", Some("d"), &[(n, v)]), Err(if hop { 400 } else { 405 }), "{minor} {n} {v}");
                assert_eq!(sent("GET", "/", Some("off"), &[(n, v)]), Err(if hop { 400 } else { 421 }), "{minor} {n} {v}");
            }
            assert_eq!(sent("GET", "/", Some("d"), &[("TE", "Trailers")]), Ok("t:4".into()), "{minor}");
            assert_eq!(sent("GET", "/", Some("d"), &[("te", "trailers"), ("TE", "trailers")]), if hop { Err(400) } else { Ok("t:4".into()) }, "{minor}");
            let limited = matches!(minor, "1.29" | "1.30" | "1.31");
            let over = |line: &str| if limited { Err(400) } else { Ok(line.to_string()) };
            let (one, two, three, four) = (("a", "1"), ("b", "1"), ("c", "1"), ("e", "1"));
            assert_eq!(sent("GET", "/", Some("d"), &[one, two, three, ("Cookie", "x=y")]), Ok("t:4".into()), "{minor}");
            assert_eq!(sent("GET", "/", Some("d"), &[one, two, three, four]), over("t:4"), "{minor}");
            assert_eq!(sent("TRACE", "/", Some("d"), &[one, two, three, four]), Err(if limited { 400 } else { 405 }), "{minor}");
            assert_eq!(sent("GET", "/", Some("few"), &[one]), Ok("t:5".into()), "{minor}");
            assert_eq!(sent("GET", "/", Some("few"), &[one, two]), over("t:5"), "{minor}");
            assert_eq!(sent("GET", "/", Some("many"), &[one, two, three, four]), Ok("t:6".into()), "{minor}");
            assert_eq!(sent("GET", "/", None, &[one, two, ("Host", "few")]), Ok("t:5".into()), "{minor}");
            assert_eq!(sent("GET", "/", None, &[("Host", "few"), one]), over("t:5"), "{minor}");
            assert_eq!(sent("GET", "/", None, &[one, two, three, ("Host", "many")]), over("t:6"), "{minor}");
            assert_eq!(sent("GET", "/", None, &[("Host", "many"), one, two, three, four]), Ok("t:6".into()), "{minor}");
        }
    }

    #[test]
    fn http2_fields_dropped_as_invalid_do_not_count_toward_max_headers() {
        let a = accepted("max_headers 3;\nserver { listen 80 http2 default_server; server_name a; }\nserver { listen 80 http2; server_name u; underscores_in_headers on; }\nserver { listen 80 http2; server_name k; ignore_invalid_headers off; }");
        let h2 = |host: &str, names: &[&str]| Ask { version: "HTTP/2.0".into(), headers: names.iter().map(|n| (n.to_string(), if *n == "Host" { host } else { "1" }.into())).collect(), host_header: !names.contains(&"Host"), ..ask(host, "GET", "/") };
        let sent = |minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, r).unwrap().map(|c| c.asked.headers.into_iter().map(|(n, _)| n).filter(|n| !n.eq_ignore_ascii_case("host")).collect::<Vec<_>>().join(" ")));
        for minor in ["1.29", "1.30", "1.31"] {
            assert_eq!(sent(minor, &h2("a", &["x-a", "x-b", "x-c", "x_d", "x.e"])), Ok("x-a x-b x-c".into()), "{minor}");
            assert_eq!(sent(minor, &h2("a", &["x_d", "x.e", "x-a", "x-b", "x-c", "x-f"])), Err(400), "{minor}");
            assert_eq!(sent(minor, &h2("u", &["x-a", "x-b", "x_d", "x.e"])), Ok("x-a x-b x_d".into()), "{minor}");
            assert_eq!(sent(minor, &h2("u", &["x-a", "x-b", "x-c", "x_d"])), Err(400), "{minor}");
            assert_eq!(sent(minor, &h2("k", &["x-a", "x-b", "x.e"])), Ok("x-a x-b x.e".into()), "{minor}");
            assert_eq!(sent(minor, &h2("k", &["x-a", "x-b", "x-c", "x.e"])), Err(400), "{minor}");
            assert_eq!(sent(minor, &h2("u", &["x_d", "Host", "x-a", "x-b"])), Ok("x-a x-b".into()), "{minor}");
            assert_eq!(sent(minor, &h2("u", &["Host", "x_d", "x-a", "x-b"])), Err(400), "{minor}");
        }
    }

    #[test]
    fn http2_header_names_with_control_characters_follow_the_minor() {
        let a = accepted("server { listen 80 http2; server_name a; }");
        let b = accepted("server { listen 80 http2; server_name a; ignore_invalid_headers off; }");
        let h2 = |name: &str| Ask { version: "HTTP/2.0".into(), headers: vec![(name.into(), "1".into())], ..ask("a", "GET", "/") };
        let status = |c: &crate::conf::Accepted, minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&c.config, r).map(|r| r.map(|c| c.server.at.clone())));
        for c in [&a, &b] {
            assert_eq!(status(c, "1.20", &h2("x\u{1}y")), Ok(Ok("t:3".into())));
            assert_eq!(status(c, "1.21", &h2("x\u{1}y")), Err(H2_RESET.into()));
            assert_eq!(status(c, "1.22", &h2("X\u{7f}")), Err(H2_RESET.into()));
            assert_eq!(status(c, "1.23", &h2("x y")), Ok(Err(400)));
            assert_eq!(status(c, "1.31", &h2("x\u{1}y")), Ok(Err(400)));
            assert_eq!(status(c, "1.31", &Ask { version: "HTTP/1.1".into(), ..h2("x_y") }), Ok(Ok("t:3".into())));
        }
        assert_eq!(status(&a, "1.31", &h2("x.y")), Ok(Ok("t:3".into())));
    }

    #[test]
    fn http2_is_accepted_by_the_address_or_by_the_server() {
        let h2 = |host: &str| Ask { version: "HTTP/2.0".into(), ..ask(host, "GET", "/") };
        let status = |text: &str, host: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.31").unwrap()), || { let a = accepted(text); choose(&a.config, &h2(host)).unwrap().map(|c| c.server.at.clone()) });
        let plain = "server { listen 80; server_name a; }\nserver { listen 80; server_name b; }";
        assert_eq!(status(plain, "a"), Err(400));
        assert_eq!(status(plain, "b"), Err(400));
        let first = "server { listen 80; server_name a; http2 on; }\nserver { listen 80; server_name b; }";
        assert_eq!(status(first, "a"), Ok("t:3".into()));
        assert_eq!(status(first, "b"), Err(421));
        let second = "server { listen 80; server_name a; }\nserver { listen 80; server_name b; http2 on; }";
        assert_eq!(status(second, "b"), Err(400));
        let all = "http2 on;\nserver { listen 80; server_name a; }\nserver { listen 80; server_name b; http2 off; }";
        assert_eq!(status(all, "a"), Ok("t:4".into()));
        assert_eq!(status(all, "b"), Err(421));
        let address = "server { listen 80; server_name a; http2 off; }\nserver { listen 80 http2; server_name b; }";
        assert_eq!(status(address, "a"), Ok("t:3".into()));
    }

    #[test]
    fn http2_hop_by_hop_headers_give_400_from_1_31() {
        let a = accepted("server { listen 80 http2; server_name a; }");
        let h2 = |method: &str, name: &str, value: &str| Ask { version: "HTTP/2.0".into(), headers: vec![(name.into(), value.into())], ..ask("a", method, "/") };
        let status = |minor: &str, r: &Ask| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || choose(&a.config, r).unwrap().map(|c| c.server.at.clone()));
        for minor in ["1.18", "1.30"] {
            assert_eq!(status(minor, &h2("GET", "connection", "close")), Ok("t:3".into()), "{minor}");
            assert_eq!(status(minor, &h2("GET", "te", "gzip")), Ok("t:3".into()), "{minor}");
            assert_eq!(status(minor, &h2("TRACE", "upgrade", "h2c")), Err(405), "{minor}");
        }
        assert_eq!(status("1.31", &h2("GET", "connection", "close")), Err(400));
        assert_eq!(status("1.31", &h2("GET", "te", "gzip")), Err(400));
        assert_eq!(status("1.31", &h2("GET", "te", "trailers")), Ok("t:3".into()));
        assert_eq!(status("1.31", &h2("TRACE", "upgrade", "h2c")), Err(400));
        assert_eq!(status("1.31", &Ask { version: "HTTP/1.1".into(), ..h2("GET", "connection", "close") }), Ok("t:3".into()));
    }

    #[test]
    fn says_why_a_server_and_a_location_are_chosen() {
        let a = accepted("server { listen 80; server_name a *.b ~^c\\d$; location / { } location = /e { } location ^~ /n/ { } location ~ \\.php$ { } }\nserver { listen 80 default_server; }\nserver { listen 127.0.0.1:80; }");
        let reasons = |host: &str, target: &str| { let c = choose(&a.config, &ask(host, "GET", target)).unwrap().ok().unwrap(); (c.server.at.clone(), c.server_reason(), c.location.map(location_reason)) };
        assert_eq!(reasons("a", "/x"), ("t:3".into(), "exact", Some("prefix")));
        assert_eq!(reasons("x.b", "/e"), ("t:3".into(), "wildcard", Some("exact")));
        assert_eq!(reasons("c1", "/n/a.php"), ("t:3".into(), "regex", Some("prefix_no_regex")));
        assert_eq!(reasons("A", "/%61/../x.php?q"), ("t:3".into(), "exact", Some("regex")));
        assert_eq!(reasons("other", "/"), ("t:4".into(), "default_server", None));
        assert_eq!(reasons("127.0.0.1", "/"), ("t:5".into(), "first", None));
        assert_eq!(choose(&a.config, &ask("a", "GET", "/../x")).unwrap().err(), Some(400));
        assert_eq!(choose(&a.config, &Ask { port: 81, ..ask("a", "GET", "/") }).err().unwrap(), "no server listens on port 81");
    }

    #[test]
    fn a_unix_socket_request_is_answered_by_the_servers_listening_on_that_path() {
        let a = accepted("server { listen 80; listen unix:/a.sock; server_name a; }\nserver { listen unix:/a.sock; server_name b; }\nserver { listen unix:/b.sock; server_name c; }\nserver { listen unix:/b.sock default_server; server_name d; }");
        let at = |path: &str, host: &str| { let c = choose(&a.config, &Ask { unix: Some(path.into()), ..ask(host, "GET", "/") }).unwrap().ok().unwrap(); (c.server.at.clone(), c.server_reason()) };
        assert_eq!(at("/a.sock", "b"), ("t:4".into(), "exact"));
        assert_eq!(at("/a.sock", "c"), ("t:3".into(), "first"));
        assert_eq!(at("/b.sock", "a"), ("t:6".into(), "default_server"));
        assert_eq!(at("/b.sock", "c"), ("t:5".into(), "exact"));
        assert_eq!(choose(&a.config, &ask("b", "GET", "/")).unwrap().ok().unwrap().server.at, "t:3");
        assert_eq!(choose(&a.config, &Ask { unix: Some("/c.sock".into()), ..ask("a", "GET", "/") }).err().unwrap(), "no server listens on unix:/c.sock");
    }

    #[test]
    fn says_the_settings_with_their_places_and_what_is_not_evaluated() {
        let a = accepted("root /r;\nadd_header X $uri always;\nserver {\nlisten 80;\nrewrite ^/o /n;\nlocation / {\nlimit_except GET {\nproxy_pass http://127.0.0.1:81;\n}\ntry_files $uri =404;\n}\nlocation /d/ { }\n}");
        let said = |list: Vec<Setting>| list.into_iter().map(|s| format!("{} {} {}", s.at.unwrap_or_default(), s.name, s.value)).collect::<Vec<_>>();
        let get = choose(&a.config, &ask("a", "GET", "/")).unwrap().ok().unwrap();
        assert_eq!(said(get.settings()), ["t:3 root /r", " index index.html", "t:12 try_files $uri =404", "t:4 add_header X $uri always"]);
        assert_eq!(said(get.not_evaluated()), ["t:7 rewrite ^/o /n", "t:12 try_files $uri =404", " index index.html"]);
        let post = choose(&a.config, &ask("a", "POST", "/")).unwrap().ok().unwrap();
        assert!(said(post.settings()).contains(&"t:9 limit_except GET".to_string()) && said(post.settings()).contains(&"t:10 proxy_pass http://127.0.0.1:81".to_string()), "{:?}", post.settings());
        assert!(!said(post.settings()).iter().chain(&said(post.not_evaluated())).any(|s| s.contains("try_files")), "{:?} {:?}", post.settings(), post.not_evaluated());
        let dir = choose(&a.config, &ask("a", "GET", "/d/x")).unwrap().ok().unwrap();
        assert_eq!(said(dir.not_evaluated()), ["t:7 rewrite ^/o /n"]);
    }

    #[test]
    fn leaves_no_index_open_where_stub_status_or_empty_gif_answers() {
        let a = accepted("server {\nlisten 80;\nlocation /s/ { stub_status; }\nlocation /g/ { empty_gif; }\nlocation /d/ { }\n}");
        let open = |target: &str| choose(&a.config, &ask("a", "GET", target)).unwrap().ok().unwrap().not_evaluated().len();
        assert_eq!([open("/s/"), open("/g/"), open("/d/")], [0, 0, 1]);
    }

    #[test]
    fn says_the_fastcgi_settings_of_a_limit_except_that_applies() {
        let a = accepted("server {\nlisten 80;\nfastcgi_param S server;\nlocation / {\nfastcgi_pass 127.0.0.1:81;\nlimit_except GET { allow all; }\nlocation /in/ { limit_except GET { allow all; } }\nlocation /own/ {\nfastcgi_pass 127.0.0.1:82;\nlimit_except GET { allow all; }\n}\n}\nlocation /p/ {\nfastcgi_pass 127.0.0.1:81;\nlimit_except GET { proxy_pass http://127.0.0.1:83; }\n}\n}");
        let said = |target: &str| choose(&a.config, &ask("a", "POST", target)).unwrap().ok().unwrap().settings().into_iter().filter(|s| s.name.starts_with("fastcgi")).map(|s| format!("{} {} {}", s.at.unwrap_or_default(), s.name, s.value)).collect::<Vec<_>>();
        assert_eq!(said("/x"), ["t:5 fastcgi_param S server", "t:7 fastcgi_pass 127.0.0.1:81"]);
        assert_eq!(said("/own/x"), ["t:5 fastcgi_param S server", "t:11 fastcgi_pass 127.0.0.1:82"]);
        assert!(said("/in/x").is_empty());
        assert!(said("/p/x").is_empty());
    }

    #[test]
    fn says_which_predicate_locations_are_not_evaluated_on_nginx_1_31() {
        let http = "server { listen 80; set $p 1; location / { } location = /e { } location ^~ /n/ { } location ~ \\.php$ { } location $p { } location $arg_q { } }";
        let chosen = |minor: &str, target: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || { let a = accepted(http); let c = choose(&a.config, &ask("a", "GET", target)).unwrap().ok().unwrap(); (c.location.map(location_reason), c.not_evaluated().into_iter().filter(|s| s.name == "location").map(|s| s.value).collect::<Vec<_>>()) });
        assert_eq!(chosen("1.31", "/x"), (Some("prefix"), vec!["$p".to_string(), "$arg_q".to_string()]));
        assert_eq!(chosen("1.31", "/e"), (Some("exact"), Vec::new()));
        assert_eq!(chosen("1.31", "/n/x"), (Some("prefix_no_regex"), Vec::new()));
        assert_eq!(chosen("1.31", "/a.php"), (Some("regex"), Vec::new()));
        assert_eq!(chosen("1.30", "/x"), (Some("prefix"), Vec::new()));
        let http = "server { listen 80; listen 443 ssl; ssl_certificate c; ssl_certificate_key k; location / { } location $connection { } location $arg_q { } location $https { } }";
        let chosen = |port: u16, target: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.31").unwrap()), || { let a = accepted(http); let c = choose(&a.config, &Ask { port, ..ask("a", "GET", target) }).unwrap().ok().unwrap(); (c.location.unwrap().path.clone(), c.not_evaluated().into_iter().map(|s| s.value).filter(|v| v.starts_with('$')).collect::<Vec<_>>()) });
        let unknown = vec!["$connection".to_string()];
        assert_eq!(chosen(80, "/x"), ("/".into(), unknown.clone()));
        assert_eq!(chosen(80, "/x?q=1"), ("$arg_q".into(), unknown.clone()));
        assert_eq!(chosen(443, "/x"), ("$https".into(), unknown));
    }

    #[test]
    fn says_when_the_answer_is_a_redirect_that_adds_a_slash() {
        let a = accepted("server { listen 80; location /p/ { rewrite ^ /x; proxy_pass http://127.0.0.1:81; } }");
        let to = |target: &str| { let c = choose(&a.config, &ask("a", "GET", target)).unwrap().ok().unwrap(); (c.adds_slash, c.location.is_some(), c.not_evaluated().len()) };
        assert_eq!([to("/p"), to("/p/"), to("/q")], [(true, true, 0), (false, true, 1), (false, false, 0)]);
    }

    #[test]
    fn each_pass_module_but_tunnel_adds_a_slash() {
        let adds = |inner: &str| {
            let a = accepted(&format!("server {{ listen 80; location /p/ {{ {inner} }} location = /e/ {{ {inner} }} location ~ ^/r/$ {{ {inner} }} }}"));
            ["/p", "/e", "/r", "/p/"].map(|target| choose(&a.config, &ask("a", "GET", target)).unwrap().ok().unwrap().adds_slash)
        };
        for inner in ["proxy_pass http://127.0.0.1:81;", "fastcgi_pass 127.0.0.1:81;", "fastcgi_pass $host;", "uwsgi_pass 127.0.0.1:81;", "scgi_pass 127.0.0.1:81;", "set $memcached_key $uri; memcached_pass 127.0.0.1:81;", "grpc_pass 127.0.0.1:81;"] {
            assert_eq!(adds(inner), [true, true, false, false], "{inner}");
        }
        for inner in ["if ($arg_a) { fastcgi_pass 127.0.0.1:81; }", "return 200;"] {
            assert_eq!(adds(inner), [false; 4], "{inner}");
        }
        let v = crate::nginx_version::NginxVersion::find("1.31").unwrap();
        assert_eq!(crate::nginx_version::with(Some(v), || adds("tunnel_pass 127.0.0.1:81;")), [false; 4]);
    }

    #[test]
    fn a_connect_goes_on_to_the_locations_of_a_server_with_tunnel_pass() {
        let a = accepted_at("1.31", "http {\nserver { listen 80; server_name plain; }\nserver { listen 80; server_name tunnel; location / { } location /t { tunnel_pass a:1; } }\n}");
        let to = |target: &str, version: &str, headers: &[(&str, &str)]| {
            let headers = [("Host", "plain")].iter().chain(headers).map(|(n, v)| (n.to_string(), v.to_string())).collect();
            let ask = Ask { version: version.into(), headers, ..ask("a", "CONNECT", target) };
            let v = crate::nginx_version::NginxVersion::find("1.31").unwrap();
            crate::nginx_version::with(Some(v), || choose(&a.config, &ask).unwrap().map(|c| (c.location.unwrap().path.clone(), c.uri, c.asked.target, c.asked.host)))
        };
        let through = Ok(("/".to_string(), "/".to_string(), "/".to_string(), Some("tunnel".to_string())));
        assert_eq!(to("tunnel:443", "HTTP/1.1", &[]), through);
        assert_eq!(to("tunnel:443", "HTTP/1.1", &[("Content-Length", "0")]), through);
        assert_eq!(to("tunnel:443", "HTTP/1.1", &[("Content-Length", "5")]), Err(400));
        assert_eq!(to("tunnel:443", "HTTP/1.1", &[("Transfer-Encoding", "chunked")]), Err(400));
        assert_eq!(to("tunnel:443", "HTTP/1.0", &[]), Err(405));
        assert_eq!(to("plain:443", "HTTP/1.1", &[("Content-Length", "5")]), Err(405));
        assert_eq!(to("plain:443", "HTTP/1.1", &[("Content-Length", "abc")]), Err(400));
        assert_eq!(to("plain:443", "HTTP/1.1", &[("Transfer-Encoding", "gzip")]), Err(501));
    }

    #[test]
    fn says_404_for_a_client_request_to_an_internal_location() {
        let a = accepted("server { listen 80; location /i/ { internal; try_files $uri =404; } location /p { internal; } location / { } }");
        let to = |target: &str| { let c = choose(&a.config, &ask("a", "GET", target)).unwrap().ok().unwrap(); (c.status, c.not_evaluated().len()) };
        assert_eq!([to("/i/x"), to("/p"), to("/x")], [(Some(404), 0), (Some(404), 0), (None, 0)]);
        let rewritten = accepted("server { listen 80; rewrite ^/o /i/x; location /i/ { internal; } }");
        assert_eq!(choose(&rewritten.config, &ask("a", "GET", "/i/x")).unwrap().ok().unwrap().status, None);
    }
}
