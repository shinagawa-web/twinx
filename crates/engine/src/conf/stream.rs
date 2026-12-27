use super::*;
use crate::nginx_version::{before, since};

pub fn check_stream_variables(block: &[Directive]) -> Result<(), String> {
    check_stream_variables_with(block, |name| crate::vars::nginx_has(name, "stream"))
}

pub fn check_stream_variables_with(block: &[Directive], builtin: impl Fn(&str) -> bool) -> Result<(), String> {
    let mut defined = Vec::new();
    stream_defined(block, &mut defined);
    let mut used = Vec::new();
    stream_used(block, &mut used)?;
    stream_certificates_used(block, &mut used)?;
    for (name, at) in used {
        let lower = name.to_ascii_lowercase();
        if !builtin(&lower) && !defined.contains(&lower) {
            return Err(format!("unknown \"{lower}\" variable in {at}"));
        }
    }
    Ok(())
}

fn stream_log_error(block: &[Directive]) -> Option<String> {
    let (mut formats, mut names) = (Vec::new(), Vec::new());
    let mut directives: Vec<&Directive> = Vec::new();
    for d in block {
        if d.name == "server" { directives.extend(d.block.iter().flatten().filter(|d| d.name == "access_log")) } else { directives.push(d) }
    }
    directives.into_iter().find_map(|d| {
        if d.name == "log_format" {
            if d.args.len() < 2 { return None }
            if names.contains(&&d.args[0]) { return Some(format!("duplicate \"log_format\" name \"{}\" in {}", d.args[0], d.at)) }
            names.push(&d.args[0]);
            formats.push(d.args[0].to_ascii_lowercase());
            return super::log::log_format_args(&d.args).err().map(|e| format!("{e} in {}", d.at))
        }
        if d.name != "access_log" || d.args.is_empty() { return None }
        let check = || -> Result<(), String> {
            if super::log::access_off(&d.args)? { return Ok(()) }
            let name = d.args.get(1).ok_or("log format is not specified")?;
            if !formats.contains(&name.to_ascii_lowercase()) { return Err(format!("unknown log format \"{name}\"")) }
            if super::log::log_parameters(&d.args)?.buffer.is_some() {
                if d.args[0].starts_with("syslog:") { return Err("logs to syslog cannot be buffered".into()) }
                if d.args[0].contains('$') { return Err("buffered logs cannot have variables in name".into()) }
            }
            Ok(())
        };
        check().err().map(|e| format!("{e} in {}", d.at))
    })
}

fn stream_defined(block: &[Directive], out: &mut Vec<String>) {
    for d in block {
        let var = match (d.name.as_str(), d.args.len()) {
            ("set", 2) | ("geo", 1) => d.args.first(),
            ("map" | "split_clients" | "geo", 2) => d.args.get(1),
            _ => None,
        };
        if let Some(v) = var.and_then(|v| v.strip_prefix('$')) {
            out.push(v.to_ascii_lowercase());
        }
        let regexes: Vec<&str> = match d.name.as_str() {
            "map" => d.block.iter().flatten().map(|e| e.name.as_str()).collect(),
            "server_name" => d.args.iter().map(String::as_str).collect(),
            _ => Vec::new(),
        };
        for r in regexes.into_iter().filter_map(|r| r.strip_prefix('~')) {
            named_captures(r, out);
        }
        if !DATA_BLOCKS.contains(&d.name.as_str()) {
            if let Some(inner) = &d.block { stream_defined(inner, out); }
        }
    }
}

pub fn named_captures(regex: &str, out: &mut Vec<String>) {
    let b = regex.as_bytes();
    for i in 0..b.len() {
        if b[i] != b'(' || b.get(i + 1) != Some(&b'?') { continue; }
        let mut j = i + 2;
        if b.get(j) == Some(&b'P') { j += 1; }
        let close = match b.get(j) { Some(b'<') => b'>', Some(b'\'') => b'\'', _ => continue };
        let start = j + 1;
        let len = b[start..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
        if len > 0 && b.get(start + len) == Some(&close) {
            out.push(regex[start..start + len].to_ascii_lowercase());
        }
    }
}

fn stream_used<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, &'a str)>) -> Result<(), String> {
    for d in block {
        let a = &d.args;
        let args: Vec<&str> = match d.name.as_str() {
            "set" => a.get(1).into_iter().map(String::as_str).collect(),
            "map" | "split_clients" | "return" | "pass" | "limit_conn_zone" | "hash" | "proxy_pass"
            | "proxy_ssl_name" | "proxy_upload_rate" | "proxy_download_rate" => a.first().into_iter().map(String::as_str).collect(),
            "proxy_ssl_certificate" | "proxy_ssl_certificate_key" if crate::nginx_version::since("1.21") => a.first().into_iter().map(String::as_str).collect(),
            "proxy_ssl_alpn" if since("1.31") => a.iter().map(String::as_str).collect(),
            "proxy_bind" => a.first().filter(|v| *v != "off").into_iter().map(String::as_str).collect(),
            "geo" if a.len() == 2 => {
                if let Some(name) = a[0].strip_prefix('$').filter(|n| !n.is_empty()) { out.push((name, &d.at)); }
                Vec::new()
            }
            "access_log" if a.first().is_some_and(|p| p != "off") => {
                let cond = a.iter().skip(2).filter_map(|v| v.strip_prefix("if="));
                std::iter::once(a[0].as_str()).chain(cond).collect()
            }
            "log_format" if a.len() > 1 => super::log::log_format_args(a).map_err(|e| format!("{e} in {}", d.at))?.1.iter().map(String::as_str).collect(),
            _ => Vec::new(),
        };
        for arg in args { script_variables(arg, &d.at, out)?; }
        match (d.name.as_str(), &d.block) {
            ("map", Some(entries)) => {
                for e in entries.iter().filter(|e| !matches!(e.name.as_str(), "hostnames" | "volatile" | "include")) {
                    if let Some(v) = e.args.first() { script_variables(v, &e.at, out)?; }
                }
            }
            (name, Some(inner)) if !DATA_BLOCKS.contains(&name) => stream_used(inner, out)?,
            _ => {}
        }
    }
    Ok(())
}

fn stream_certificates_used<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, &'a str)>) -> Result<(), String> {
    for server in block.iter().filter(|d| d.name == "server").filter_map(|d| d.block.as_deref()) {
        let ssl = server.iter().any(|d| d.name == "listen" && d.args.iter().skip(1).any(|a| a == "ssl"));
        if before("1.25") && !ssl { continue }
        let given = |name: &str| {
            let level = if server.iter().any(|d| d.name == name) { server } else { block };
            level.iter().filter(|d| d.name == name).collect::<Vec<_>>()
        };
        let (certificates, keys) = (given("ssl_certificate"), given("ssl_certificate_key"));
        if keys.len() < certificates.len() { continue }
        for d in certificates.into_iter().zip(keys).flat_map(|(certificate, key)| [certificate, key]) {
            if let Some(value) = d.args.first() { script_variables(value, &d.at, out)? }
        }
    }
    Ok(())
}

pub fn script_variables<'a>(value: &'a str, at: &'a str, out: &mut Vec<(&'a str, &'a str)>) -> Result<(), String> {
    let b = value.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' { i += 1; continue; }
        i += 1;
        if i == b.len() { return Err(format!("invalid variable name in {at}")); }
        if b.get(i).is_some_and(|c| (b'1'..=b'9').contains(c)) { i += 1; continue; }
        let bracket = b.get(i) == Some(&b'{');
        if bracket { i += 1; }
        if bracket && i == b.len() { return Err(format!("invalid variable name in {at}")); }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
        let closed = bracket && b.get(i) == Some(&b'}');
        if bracket && !closed { return Err(format!("the closing bracket in \"{}\" variable is missing in {at}", &value[start..i])); }
        if i == start { return Err(format!("invalid variable name in {at}")); }
        if i > start { out.push((&value[start..i], at)); }
        if closed { i += 1; }
    }
    Ok(())
}

pub fn stream_unimplemented(notes: &mut crate::config::Notes, at: &str, what: String) -> Result<(), String> {
    if notes.analyzing() { notes.note(at, what); Ok(()) } else { Err(format!("{what} in {at}")) }
}

fn unread_error(d: &Directive) -> String {
    format!("{} in {}", if nginx_has(&d.name) { not_implemented(&d.name) } else { Refusal::Unknown.text(&d.name) }, d.at)
}

pub fn stream_reads(d: &Directive, ctx: u16) -> bool {
    directives().any(|s| s.0 == d.name && s.1 & ctx != 0 && s.1 & (STREAM | SSRV) != 0)
}

pub fn stream_peer(host: &dyn Host, args: &[String]) -> Result<Result<(Vec<crate::stream_upstream::Peer<Socket>>, Resolving), String>, String> {
    let mut peer = crate::stream_upstream::Peer { name: args[0].clone(), addr: SocketAddr::from(([0, 0, 0, 0], 0)).into(), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
    let (mut resolve, mut service) = (false, None);
    for a in &args[1..] {
        let (name, value) = a.split_once('=').unwrap_or((a, ""));
        let number = || value.parse::<u64>().map_err(|_| format!("invalid parameter \"{a}\""));
        match name {
            "weight" => peer.weight = number().ok().filter(|w| (1..=i64::MAX as u64).contains(w)).ok_or_else(|| format!("invalid parameter \"{a}\""))?,
            "max_fails" => peer.max_fails = number()?,
            "max_conns" => peer.max_conns = number()?,
            "fail_timeout" => peer.fail_timeout = seconds(value).map_err(|_| format!("invalid parameter \"{a}\""))?,
            "down" if value.is_empty() => peer.down = true,
            "backup" if value.is_empty() => peer.backup = true,
            "resolve" if value.is_empty() && crate::nginx_version::since("1.27") => resolve = true,
            "service" if a.contains('=') && crate::nginx_version::since("1.27") => {
                if value.is_empty() { return Err("service is empty".into()) }
                service = Some(value.to_string())
            }
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    if let Some(service) = service {
        let host = &args[0];
        if !resolve { return Err(format!("service upstream \"{host}\" requires \"resolve\" parameter")) }
        if let Some(e) = url_error(host, false, false) { return Err(format!("{e} in upstream \"{host}\"")) }
        if host.parse::<SocketAddr>().is_ok() || !host.starts_with('[') && host.matches(':').count() == 1 { return Err(format!("service upstream \"{host}\" may not have port")) }
        if host.trim_start_matches('[').trim_end_matches(']').parse::<core::net::IpAddr>().is_ok() { return Err(format!("service upstream \"{host}\" requires domain name")) }
        return Ok(Ok((vec![peer], Some((host.clone(), 0, Some(service))))))
    }
    if let Some(e) = url_error(&args[0], false, false) { return Err(format!("{e} in upstream \"{}\"", args[0])) }
    if resolve && args[0].parse::<SocketAddr>().is_err() && unix_path(&args[0]).is_none() {
        let (host, port) = args[0].rsplit_once(':').filter(|(h, _)| !h.is_empty()).ok_or_else(|| format!("no port in upstream \"{}\"", args[0]))?;
        let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in upstream \"{}\"", args[0]))?;
        return Ok(Ok((vec![peer], Some((host.to_string(), port, None)))))
    }
    match stream_upstream_addrs(host, &args[0]) {
        Ok(addrs) => Ok(Ok((addrs.into_iter().map(|addr| crate::stream_upstream::Peer { addr, ..peer.clone() }).collect(), None))),
        Err(m) if m.contains("not implemented") => Err(format!("no port in upstream \"{}\"", args[0])),
        Err(m) => Err(m),
    }
}

pub fn stream_upstream_addrs(host: &dyn Host, arg: &str) -> Result<Vec<Socket>, String> {
    if let Some(socket) = Socket::unix(arg).filter(|_| !arg.contains('$')) { return Ok(vec![socket]) }
    if arg.contains('$') || unix_path(arg).is_some() { return Err(format!("\"proxy_pass\" to \"{arg}\" is not implemented by twinx")) }
    let port = arg.rsplit_once(':').filter(|(host, _)| !host.is_empty() && (!host.starts_with('[') || host.ends_with(']'))).map(|p| p.1);
    match port {
        Some(p) if p.parse::<u16>().is_ok_and(|p| p > 0) => socket_addrs(host, arg).ok().filter(|a| !a.is_empty()).map(|a| a.into_iter().map(Socket::from).collect()).ok_or_else(|| format!("host not found in upstream \"{arg}\"")),
        Some(_) => Err(format!("invalid port in upstream \"{arg}\"")),
        None => Err(format!("\"proxy_pass\" to the upstream \"{arg}\" is not implemented by twinx")),
    }
}

#[derive(Debug, Clone, Default)]
pub struct StreamServer {
    pub listen: Vec<Socket>,
    pub sockets: Vec<(Socket, Listening)>,
    pub udp_listen: Vec<Socket>,
    pub udp_sockets: Vec<(Socket, Listening)>,
    pub binds: Vec<(Socket, bool)>,
    pub proxy_protocol_listen: Vec<Socket>,
    pub ssl_listen: Vec<Socket>,
    pub defaults: Vec<Socket>,
    pub udp_defaults: Vec<Socket>,
    pub defaults_at: Vec<((Socket, bool), String)>,
}

#[derive(Debug, Clone)]
pub struct StreamLevel {
    pub requests: u64,
    pub responses: Option<u64>,
    pub pass: Vec<Socket>,
    pub pass_name: Option<String>,
    pub pass_group: Option<String>,
    pub pass_var: Option<Vec<crate::piece::Piece>>,
    pub pass_to: Option<Vec<crate::piece::Piece>>,
    pub ret: Option<Vec<crate::piece::Piece>>,
    pub bind: Option<(Vec<crate::piece::Piece>, bool)>,
    pub proxy_protocol: bool,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub preread_timeout: Duration,
    pub proxy_protocol_timeout: Duration,
    pub ssl_handshake_timeout: Duration,
    pub resolver_timeout: Duration,
    pub download_rate: Vec<crate::piece::Piece>,
    pub upload_rate: Vec<crate::piece::Piece>,
    pub conn_dry_run: bool,
    pub conn_log_level: usize,
    pub server_name: String,
    pub names: Vec<String>,
    pub name_regexes: Vec<Regex>,
    pub preread: bool,
    pub preread_buffer: u64,
    pub half_close: bool,
    pub buffer: u64,
    pub nodelay: bool,
    pub socket_keepalive: bool,
    pub next_upstream: bool,
    pub next_upstream_tries: u64,
    pub next_upstream_timeout: Duration,
    pub tls: StreamTls,
    pub proxy_tls: StreamProxyTls,
    pub sets: Vec<(String, Vec<crate::piece::Piece>)>,
    pub real_ip_from: Vec<crate::geo::Net>,
    pub access: Vec<(Option<crate::geo::Net>, bool)>,
    pub conn_limits: Vec<crate::limit::ConnPlain>,
    pub error_log: Vec<super::log::ErrorPlain>,
    pub access_log: Vec<usize>,
    pub open_log_file_cache: Option<(usize, super::log::LogCachePlain)>,
    pub cert_vars: Option<(Vec<(Vec<crate::piece::Piece>, Vec<crate::piece::Piece>)>, PathBuf)>,
    pub resolver: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct StreamTls {
    pub certificates: Vec<PathBuf>,
    pub keys: Vec<PathBuf>,
    pub password_file: Option<PathBuf>,
    pub certificate_cache: Option<usize>,
    pub protocols: [bool; 2],
    pub ciphers: Option<(String, String)>,
    pub prefer: bool,
    pub conf_commands: Vec<(String, String)>,
    pub verify: u8,
    pub verify_depth: u64,
    pub client_certificate: Option<PathBuf>,
    pub trusted_certificate: Option<PathBuf>,
    pub crl: Option<PathBuf>,
    pub ocsp: Option<bool>,
    pub ocsp_responder: Option<String>,
    pub ocsp_cache: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub reject_handshake: bool,
    pub compress: bool,
    pub dhparam: Option<PathBuf>,
    pub ech: bool,
    pub curves: Option<String>,
    pub ticket_keys: Vec<PathBuf>,
    pub tickets: bool,
    pub stapling: (bool, Stapling),
    pub session_cache: StreamSessionCache,
    pub session_timeout: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StreamSessionCache {
    pub on: bool,
    pub builtin: u64,
    pub shared: Option<(String, u64)>,
}

impl Default for StreamSessionCache {
    fn default() -> StreamSessionCache {
        StreamSessionCache { on: false, builtin: BUILTIN, shared: None }
    }
}

impl Default for StreamTls {
    fn default() -> StreamTls {
        StreamTls { certificates: Vec::new(), keys: Vec::new(), password_file: None, certificate_cache: None, protocols: crate::tls_names::default_protocols(), ciphers: None, prefer: false, conf_commands: Vec::new(), verify: 0, verify_depth: 1, client_certificate: None, trusted_certificate: None, crl: None, ocsp: None, ocsp_responder: None, ocsp_cache: None, alpn: Vec::new(), reject_handshake: false, compress: false, dhparam: None, ech: false, curves: None, ticket_keys: Vec::new(), tickets: SessionOptions::default().tickets, stapling: (false, Stapling::default()), session_cache: StreamSessionCache::default(), session_timeout: SessionOptions::default().timeout }
    }
}

#[derive(Debug, Clone)]
pub struct StreamProxyTls {
    pub slot: Option<usize>,
    pub reuse: bool,
    pub files: (Option<Vec<crate::piece::Piece>>, Option<Vec<crate::piece::Piece>>, Option<PathBuf>),
    pub certificate: String,
    pub vars: Option<(Vec<crate::piece::Piece>, Vec<crate::piece::Piece>, PathBuf)>,
    pub cache: Option<usize>,
    pub commands: Vec<(String, String)>,
    pub server_name: bool,
    pub protocols: [bool; 2],
    pub ciphers: Option<String>,
    pub name: Option<Vec<crate::piece::Piece>>,
    pub verify: (bool, Option<PathBuf>, Option<PathBuf>, u64),
    pub file_at: [String; 5],
}

impl Default for StreamProxyTls {
    fn default() -> StreamProxyTls {
        StreamProxyTls { slot: None, reuse: true, files: (None, None, None), certificate: String::new(), vars: None, cache: None, commands: Vec::new(), server_name: false, protocols: crate::tls_names::default_protocols(), ciphers: None, name: None, verify: (false, None, None, 1), file_at: Default::default() }
    }
}

impl Default for StreamLevel {
    fn default() -> StreamLevel {
        StreamLevel { requests: 0, responses: None, pass: Vec::new(), pass_name: None, pass_group: None, pass_var: None, pass_to: None, ret: None, bind: None, proxy_protocol: false, connect_timeout: Duration::from_secs(60), timeout: Duration::from_secs(600), preread_timeout: Duration::from_secs(30), proxy_protocol_timeout: Duration::from_secs(30), ssl_handshake_timeout: Duration::from_secs(60), resolver_timeout: Duration::from_secs(30), download_rate: Vec::new(), upload_rate: Vec::new(), conn_dry_run: false, conn_log_level: 4, server_name: String::new(), names: Vec::new(), name_regexes: Vec::new(), preread: false, preread_buffer: 16384, half_close: false, buffer: 16384, nodelay: true, socket_keepalive: false, next_upstream: true, next_upstream_tries: 0, next_upstream_timeout: Duration::ZERO, tls: StreamTls::default(), proxy_tls: StreamProxyTls::default(), sets: Vec::new(), real_ip_from: Vec::new(), access: Vec::new(), conn_limits: Vec::new(), error_log: Vec::new(), access_log: Vec::new(), open_log_file_cache: None, cert_vars: None, resolver: None }
    }
}

pub fn stream_conn_plain(args: &[Vec<String>]) -> Result<Vec<crate::limit::ConnPlain>, String> {
    args.iter().try_fold(Vec::new(), |mut limits, a| {
        let limit = crate::limit::conn_plain(a, &limits)?;
        limits.push(limit);
        Ok(limits)
    })
}

fn pass_to(host: &dyn Host, arg: &str) -> Option<Socket> {
    Socket::unix(arg).or_else(|| socket_addrs(host, arg).ok()?.into_iter().next().map(Socket::from))
}

fn pass_refusal(arg: &str) -> Option<&'static str> {
    if crate::addr::unix_path(arg).is_some() { return None }
    if let Some(rest) = arg.strip_prefix('[') {
        return rest.ends_with(']').then_some("has no port");
    }
    let (host, port) = arg.split_once(':').map_or((arg, None), |(h, p)| (h, Some(p)));
    if crate::geo::inet_addr(host).is_none() { return Some("has no addresses") }
    port.is_none().then_some("has no port")
}

pub fn stream_level_plain(host: &dyn Host, p: &mut StreamLevel, d: &Directive, maps: &[String], obsolete: &mut Vec<String>, notes: &mut crate::config::Notes) -> Result<bool, String> {
    let at = |m: String| crate::units::at(d, m);
    match d.name.as_str() {
        "pass" if !d.args[0].contains('$') && url_error(&d.args[0], false, false).is_some() => {
            let e = url_error(&d.args[0], false, false).unwrap_or_default();
            return Err(at(format!("{e} in \"{}\" of the \"pass\" directive", d.args[0])));
        }
        "pass" if !d.args[0].contains('$') && pass_refusal(&d.args[0]).is_some() => {
            return Err(at(format!("\"pass\" directive {}", pass_refusal(&d.args[0]).unwrap_or_default())));
        }
        "pass" => match crate::piece::template_with(&d.args[0], maps) {
            Ok(pieces) if pieces.iter().any(|p| matches!(p, crate::piece::Piece::Var(_))) => p.pass_to = Some(pieces),
            Ok(_) => match pass_to(host, &d.args[0]) {
                Some(addr) => {
                    if let Some(name) = not_looked_up(host, &d.args[0]) { notes.note(&d.at, unchecked_host(name, &d.name)) }
                    p.pass_to = Some(vec![crate::piece::Piece::Text(addr.to_string())]);
                }
                None => return Err(at(format!("invalid address \"{}\"", d.args[0]))),
            },
            Err(name) => stream_unimplemented(notes, &d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
        },
        "server_name" => {
            for n in &d.args {
                if let Some(e) = crate::server_name::invalid(n) { return Err(at(e)) }
                if n.contains('/') { obsolete.push(format!("server name \"{n}\" has suspicious symbols in {}", d.at)) }
                let named = crate::server_name::host_named(host, n);
                if p.server_name.is_empty() && p.names.is_empty() && p.name_regexes.is_empty() { p.server_name = named.strip_prefix('.').unwrap_or(&named).to_string() }
                if let Some(re) = n.strip_prefix('~') {
                    if re.is_empty() { return Err(at(format!("empty regex in server name \"{n}\""))) }
                    p.name_regexes.push(Regex::new(re, true).map_err(at)?);
                    continue
                }
                p.names.push(named.to_ascii_lowercase());
            }
        }
        "ssl_preread" => p.preread = flag(d).map_err(at)?,
        "preread_buffer_size" => p.preread_buffer = size(&d.args[0]).map_err(at)?,
        "preread_timeout" => p.preread_timeout = millis(&d.args[0]).map_err(at)?,
        "proxy_half_close" => p.half_close = flag(d).map_err(at)?,
        "proxy_buffer_size" => p.buffer = size(&d.args[0]).map_err(at)?,
        "proxy_downstream_buffer" | "proxy_upstream_buffer" => {
            p.buffer = size(&d.args[0]).map_err(at)?;
            obsolete.push(format!("the \"{}\" directive is deprecated, use the \"proxy_buffer_size\" directive instead in {}", d.name, d.at));
        }
        "proxy_protocol_timeout" => p.proxy_protocol_timeout = millis(&d.args[0]).map_err(at)?,
        "ssl_handshake_timeout" => p.ssl_handshake_timeout = millis(&d.args[0]).map_err(at)?,
        "tcp_nodelay" => p.nodelay = flag(d).map_err(at)?,
        "proxy_next_upstream" => p.next_upstream = flag(d).map_err(at)?,
        "proxy_socket_keepalive" => p.socket_keepalive = flag(d).map_err(at)?,
        "resolver_timeout" => p.resolver_timeout = millis(&d.args[0]).map_err(at)?,
        "proxy_next_upstream_tries" => p.next_upstream_tries = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
        "proxy_next_upstream_timeout" => p.next_upstream_timeout = millis(&d.args[0]).map_err(at)?,
        "proxy_bind" => {
            if d.args.len() == 1 && d.args[0] == "off" { p.bind = None; return Ok(true) }
            if let Some(a) = d.args.get(1).filter(|a| *a != "transparent") { return Err(at(format!("invalid parameter \"{a}\""))) }
            match crate::piece::template_with(&d.args[0], maps) {
                Ok(pieces) => {
                    let literal = pieces.iter().all(|p| matches!(p, crate::piece::Piece::Text(_)));
                    if literal && local_addr(&d.args[0]).is_none() { return Err(at(format!("invalid address \"{}\"", d.args[0]))) }
                    p.bind = Some((pieces, d.args.len() == 2));
                }
                Err(name) => stream_unimplemented(notes, &d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
            }
        }
        "return" => match crate::piece::template_with(&d.args[0], maps) {
            Ok(pieces) => p.ret = Some(pieces),
            Err(name) => stream_unimplemented(notes, &d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
        },
        "proxy_protocol" => p.proxy_protocol = crate::units::proxy_protocol(d).map_err(at)?,
        "proxy_timeout" => p.timeout = millis(&d.args[0]).map_err(at)?,
        "proxy_requests" => p.requests = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
        "proxy_responses" => p.responses = Some(crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?),
        "proxy_connect_timeout" => p.connect_timeout = millis(&d.args[0]).map_err(at)?,
        "proxy_download_rate" | "proxy_upload_rate" => {
            let rate = match crate::piece::template_with(&d.args[0], maps) {
                Ok(r) if r.iter().any(|r| matches!(r, crate::piece::Piece::Var(_))) => r,
                Ok(_) => vec![crate::piece::Piece::Text(size(&d.args[0]).map_err(at)?.to_string())],
                Err(name) => { stream_unimplemented(notes, &d.at, format!("the value of ${name} is not known: twinx does not provide it"))?; return Ok(true) }
            };
            if d.name == "proxy_download_rate" { p.download_rate = rate } else { p.upload_rate = rate }
        }
        "limit_conn_dry_run" => p.conn_dry_run = flag(d).map_err(at)?,
        "limit_conn_log_level" => p.conn_log_level = crate::units::word(&d.args[0], &[("info", 1), ("notice", 2), ("warn", 3), ("error", 4)]).map_err(at)?,
        _ => return Ok(false),
    }
    Ok(true)
}

#[derive(Debug, Default)]
pub struct StreamLogs {
    pub formats: HashMap<String, crate::piece::Format>,
    pub names: HashMap<String, String>,
    pub access: Vec<super::log::AccessPlain<Vec<crate::piece::Piece>>>,
}

fn stream_tls_conflict(tls: &StreamTls, host: &dyn Host, ocsp_addrs: &mut Vec<core::net::SocketAddr>) -> Option<(ssl::Conflict, String)> {
    if let Some(e) = ssl::verify_client_missing_ca(tls.verify, tls.client_certificate.is_some(), tls.trusted_certificate.is_some()) { return Some((ssl::Conflict::Verify, e.into())) }
    if tls.ocsp.is_some() && tls.verify == 3 { return Some((ssl::Conflict::Ocsp, "\"ssl_ocsp\" is incompatible with \"ssl_verify_client optional_no_ca\"".into())) }
    if tls.ocsp.is_some() {
        match ssl::ocsp_responder_addrs(tls.ocsp_responder.as_deref(), host) { Ok(addrs) => *ocsp_addrs = addrs, Err(e) => return Some((ssl::Conflict::Ocsp, e)) }
    }
    (tls.stapling.0 && tls.compress).then(|| (ssl::Conflict::Stapling, "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"".into()))
}

fn access_written(block: &[Directive]) -> Vec<(&'static str, Written)> {
    block.iter().flat_map(|d| ["allow", "deny"].into_iter().filter(|n| d.name == *n).flat_map(|n| all_written(core::slice::from_ref(d), n))).collect()
}

#[derive(Debug)]
pub struct StreamRead {
    pub server: StreamServer,
    pub level: StreamLevel,
    pub at: String,
    pub names: Vec<ServerName>,
    pub written: Vec<(&'static str, Written)>,
    pub rules: Vec<(&'static str, Written)>,
}

pub fn stream_server(host: &dyn Host, d: &Directive, defaults: &HashSet<(Socket, bool)>, listened: &mut HashMap<(Socket, bool), crate::listen::Listened>, obsolete: &mut Vec<String>, ignored: &mut Vec<String>, analysis: bool) -> Result<StreamServer, String> {
    let inner = d.block.as_deref().unwrap_or_default();
    let mut server = StreamServer::default();
    let mut seen: Vec<(Socket, bool)> = Vec::new();
    for e in inner.iter().filter(|e| e.name == "listen") {
        let udp = e.args[1..].iter().any(|p| p == "udp");
        let addrs = listen_ports(host, &e.args[0], analysis, 0).map_err(|m| crate::units::at(e, m))?;
        let params = stream_listening(&e.args[1..], &e.at)?;
        let has = |w: &str| e.args[1..].iter().any(|a| a == w);
        for a in e.args[1..].iter().filter(|a| a.starts_with("accept_filter=")) { ignored.push(format!("accept filters \"{a}\" are not supported on this platform, ignored in {}", e.at)) }
        for addr in addrs {
            if params != Listening::default() { if udp { server.udp_sockets.push((addr.clone(), params)) } else { server.sockets.push((addr.clone(), params)) } }
            let socket = (addr.clone(), udp);
            if seen.contains(&socket) && since("1.25") { return Err(format!("a duplicate listen {} in {}", shown(host, &e.args[0], &addr), e.at)) }
            if seen.contains(&socket) || before("1.25") && listened.contains_key(&socket) { return Err(format!("duplicate \"{}\" address and port pair in {}", shown(host, &e.args[0], &addr), e.at)) }
            let set = e.args[1..].iter().any(|p| !["default_server", "udp", "ssl", "proxy_protocol"].contains(&p.as_str()));
            if set && listened.get(&socket).is_some_and(|g| g.set) { return Err(format!("duplicate listen options for {} in {}", shown(host, &e.args[0], &addr), e.at)) }
            if udp { server.udp_listen.push(addr.clone()) } else { server.listen.push(addr.clone()) }
            if set { server.binds.push(socket.clone()) }
            seen.push(socket.clone());
            if has("proxy_protocol") { server.proxy_protocol_listen.push(addr.clone()) }
            if has("ssl") { server.ssl_listen.push(addr.clone()) }
            if has("default_server") {
                if defaults.contains(&(addr.clone(), udp)) { return Err(format!("a duplicate default server for {} in {}", shown(host, &e.args[0], &addr), e.at)) }
                if udp { server.udp_defaults.push(addr.clone()) } else { server.defaults.push(addr.clone()) }
                server.defaults_at.push((socket.clone(), e.at.clone()));
            }
            let protocols = u8::from(has("proxy_protocol")) | (u8::from(has("ssl")) << 1);
            let given = listened.entry(socket).or_default();
            given.set |= set;
            obsolete.extend(given.protocols(shown(host, &e.args[0], &addr), protocols, set).filter(|_| since("1.25")).map(|w| crate::units::at(e, w)));
        }
    }
    if !inner.iter().any(|e| e.name == "listen") { return Err(format!("no \"listen\" is defined for server in {}", d.at)) }
    Ok(server)
}

#[derive(Debug, Clone, Default)]
pub struct StreamUpstream {
    pub name: String,
    pub peers: Vec<crate::stream_upstream::Peer<Socket>>,
    pub resolving: Vec<(crate::stream_upstream::Resolving<Socket>, String)>,
    pub balance: crate::stream_upstream::Balance,
    pub zone: Option<(String, u64)>,
    pub resolver_timeout: Option<Duration>,
    pub resolver: Option<(usize, Duration)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GroupLoad {
    Zone { group: String, at: String },
    Resolve { group: String, zone: String, size: u64 },
}

pub fn stream_upstream_block(host: &dyn Host, d: &Directive, names: &[String], zones: &mut HashMap<String, u64>, notes: &mut crate::config::Notes, resolver: &mut dyn FnMut(&Directive) -> Result<(), String>) -> Result<StreamUpstream, String> {
    let inner = d.block.as_deref().unwrap_or_default();
    super::upstream::least_time(inner, true, notes)?;
    let mut upstream = StreamUpstream { name: d.args[0].clone(), ..StreamUpstream::default() };
    let mut hashed = false;
    for (i, e) in inner.iter().enumerate() {
        if e.name == "resolver" || e.name == "resolver_timeout" {
            check_directive(e, SUPS)?;
            once(&inner[..i], e)?;
            let at = |m: String| crate::units::at(e, m);
            if e.name == "resolver_timeout" { upstream.resolver_timeout = Some(millis(&e.args[0]).map_err(at)?) } else { resolver(e).map_err(at)? }
            continue
        }
        if e.name == "hash" {
            if !nginx_takes(&e.name, Some(Context::StreamUpstream), e.args.len()) { return Err(format!("{} in {}", Refusal::Arguments.text("hash"), e.at)) }
            let consistent = match e.args.get(1).map(String::as_str) {
                None => false,
                Some("consistent") => true,
                Some(a) => return Err(format!("invalid parameter \"{a}\" in {}", e.at)),
            };
            let key = match crate::piece::template_with(&e.args[0], names) {
                Ok(key) => key,
                Err(n) => { stream_unimplemented(notes, &e.at, format!("the value of ${n} is not known: twinx does not provide it"))?; Vec::new() }
            };
            upstream.balance = if consistent { crate::stream_upstream::Balance::Consistent(key, Vec::new()) } else { crate::stream_upstream::Balance::Hash(key) };
            hashed = true;
            continue
        }
        if e.name == "random" {
            if !nginx_takes(&e.name, Some(Context::StreamUpstream), e.args.len()) { return Err(format!("{} in {}", Refusal::Arguments.text("random"), e.at)) }
            if let Some(a) = e.args.first().filter(|a| *a != "two").or_else(|| e.args.get(1).filter(|a| *a != "least_conn")) { return Err(format!("invalid parameter \"{a}\" in {}", e.at)) }
            upstream.balance = crate::stream_upstream::Balance::Random(inner.iter().any(|r| r.name == "random" && !r.args.is_empty()));
            hashed = true;
            continue
        }
        if e.name == "zone" {
            if !nginx_takes(&e.name, Some(Context::StreamUpstream), e.args.len()) { return Err(format!("{} in {}", Refusal::Arguments.text("zone"), e.at)) }
            if e.args[0].is_empty() { return Err(format!("invalid zone name \"\" in {}", e.at)) }
            let size = match e.args.get(1) {
                None => 0,
                Some(a) => {
                    let n = size(a).map_err(|_| format!("invalid zone size \"{a}\" in {}", e.at))?;
                    if n < 8 * host.page_size() { return Err(format!("zone \"{}\" is too small in {}", e.args[0], e.at)) }
                    n
                }
            };
            let declared = zones.entry(e.args[0].clone()).or_insert(size);
            if *declared == 0 { *declared = size }
            if size != 0 && *declared != size { return Err(format!("the size {size} of shared memory zone \"{}\" conflicts with already declared size {declared} in {}", e.args[0], e.at)) }
            upstream.zone = Some((e.args[0].clone(), size));
            continue
        }
        if e.name == "least_conn" {
            if !nginx_takes(&e.name, Some(Context::StreamUpstream), e.args.len()) { return Err(format!("{} in {}", Refusal::Arguments.text("least_conn"), e.at)) }
            upstream.balance = crate::stream_upstream::Balance::LeastConn;
            hashed = false;
            continue
        }
        if e.name == "server" && hashed && e.args.iter().skip(1).any(|a| a == "backup") { return Err(format!("balancing method does not support parameter \"backup\" in {}", e.at)) }
        if e.name != "server" {
            note_inside(std::slice::from_ref(e), Some(Context::StreamUpstream), notes)?;
            if !notes.analyzing() { return Err(unread_error(e)) }
            continue
        }
        check_directive(e, SUPS)?;
        match stream_peer(host, &e.args) {
            Ok(Ok((mut peers, None))) => {
                if let Some(name) = not_looked_up(host, &e.args[0]) { notes.note(&e.at, unchecked_host(name, &e.name)) }
                upstream.peers.append(&mut peers)
            }
            Ok(Ok((mut peers, Some((name, port, service))))) => upstream.resolving.push((crate::stream_upstream::Resolving { peer: peers.swap_remove(0), host: name, port, service }, e.at.clone())),
            Ok(Err(m)) => stream_unimplemented(notes, &e.at, m)?,
            Err(m) => return Err(format!("{m} in {}", e.at)),
        }
    }
    if upstream.peers.is_empty() && upstream.resolving.is_empty() && !notes.analyzing() && !inner.iter().any(|e| e.name == "server") { return Err(format!("no servers are inside upstream in {}", d.end)) }
    if let (None, crate::stream_upstream::Balance::Consistent(_, points)) = (&upstream.zone, &mut upstream.balance) {
        if host.only_checks() { crate::stream_upstream::points_fit(upstream.peers.iter().filter(|p| !p.backup).map(|p| p.weight))? } else { *points = crate::stream_upstream::points(&upstream.peers)? }
    }
    Ok(upstream)
}

impl Builder<'_> {
    fn record_stream_group(&mut self, load: GroupLoad) {
        if self.analysis { return }
        self.journal.push(journal::Event::Load(journal::Phase::CycleEnd, journal::Load::StreamGroup(load)));
    }

    fn stream_tls_files(&mut self, load: crate::tls_files::Load) {
        self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Stream), journal::Load::TlsFiles(load)));
    }

    fn stream_proxy_files(&self, x: &StreamProxyTls, fixed: Option<(PathBuf, PathBuf)>, load: &ssl::StreamClientLoad) -> [[Option<crate::tls_files::Load>; 2]; 2] {
        use crate::tls_files::Kind;
        if !self.analysis || self.loading || self.host.files().complete() { return Default::default() }
        let certificate: Vec<(Kind, PathBuf, String)> = fixed.into_iter().flat_map(|(c, k)| [(Kind::Certificate, c, x.file_at[0].clone()), (Kind::Key, k, x.file_at[1].clone())]).collect();
        let mut cas: Vec<(Kind, PathBuf, String)> = if x.verify.0 && x.verify.1.is_some() {
            [(Kind::Trusted, x.verify.1.clone(), &x.file_at[2]), (Kind::Crl, x.verify.2.clone(), &x.file_at[3])].into_iter().filter_map(|(kind, path, at)| path.map(|p| (kind, p, at.clone()))).collect()
        } else { Vec::new() };
        cas.extend(crate::tls_files::conf_ca_files(&x.commands, &x.file_at[4]));
        let [certificate, cas] = [certificate, cas].map(|files| (!files.is_empty()).then(|| crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "proxy_", files, passwords: x.files.2.clone(), stapling: None }));
        let client: ssl::ClientLoad = load.clone().into();
        let reached = match ssl::planned(&client, || Ok(()), || Ok(())) {
            Ok(_) => 2,
            Err(_) => match ssl::planned(&client, || Err(String::new()), || Err::<(), _>(String::new())) {
                Err(e) if e.is_empty() => match ssl::planned(&client, || Ok(()), || Err::<(), _>(String::new())) {
                    Err(e) if e.is_empty() => 2,
                    _ => 1,
                },
                _ => 0,
            },
        };
        match reached {
            2 => [[certificate, cas], [None, None]],
            1 => [[certificate, None], [cas, None]],
            _ => [[None, None], [certificate, cas]],
        }
    }

    fn stream_tls(&mut self, load: ssl::Load) {
        self.journal.push(journal::Event::Load(journal::Phase::BlockEnd(journal::Block::Stream), journal::Load::Tls(load)));
    }

    pub fn stream(&mut self, block: &[Directive], geoip: bool) -> Result<Vec<StreamRead>, String> {
        let splits: Vec<&Directive> = block.iter().filter(|d| d.name == "split_clients" && stream_reads(d, STREAM)).collect();
        let refused_split = || splits.iter().find_map(|d| self.check(d, STREAM).and_then(|()| crate::split::read(d, "stream").map(drop)).err());
        check_stream_variables(block).map_err(|e| refused_split().or_else(|| stream_log_error(block)).unwrap_or(e))?;
        block.iter().filter(|d| (d.name.starts_with("geoip_") || ["geo", "map", "split_clients"].contains(&d.name.as_str())) && stream_reads(d, STREAM)).try_for_each(|d| self.check(d, STREAM))?;
        let maps: Vec<&Directive> = block.iter().filter(|d| d.name == "map" && stream_reads(d, STREAM)).collect();
        let geos: Vec<&Directive> = block.iter().filter(|d| d.name == "geo" && stream_reads(d, STREAM)).collect();
        let geo_names = geos.iter().filter_map(|d| d.args.last()?.strip_prefix('$'));
        let split_names = splits.iter().filter_map(|d| d.args.get(1)?.strip_prefix('$'));
        self.stream_maps = maps.iter().filter_map(|d| d.args.get(1)?.strip_prefix('$')).chain(geo_names).chain(split_names).map(str::to_ascii_lowercase).collect();
        for e in maps.iter().flat_map(|d| d.block.iter().flatten()) {
            if let Some(r) = e.name.strip_prefix('~') { named_captures(r, &mut self.stream_maps) }
        }
        let servers = block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten());
        for n in servers.filter(|e| e.name == "server_name").flat_map(|e| &e.args) {
            if let Some(r) = n.strip_prefix('~') { named_captures(r, &mut self.stream_maps) }
        }
        let geoip = geoip || block.iter().any(|d| d.name.starts_with("geoip_"));
        for d in block.iter().filter(|d| d.name == "server").flat_map(|d| d.block.iter().flatten()).filter(|e| e.name == "set" && e.args.len() == 2) {
            let name = d.args[0].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[0], d.at))?;
            crate::vars::definable(name, "stream").map_err(|e| crate::units::at(d, e))?;
            if geoip && crate::vars::GEOIP.iter().any(|v| v.eq_ignore_ascii_case(name)) { return Err(format!("the duplicate \"{name}\" variable in {}", d.at)) }
            self.stream_maps.push(name.to_string());
        }
        self.stream_maps.iter_mut().for_each(|n| n.make_ascii_lowercase());
        let mut parsed = crate::stream_upstream::Maps::default();
        let defined = |d: &Directive| match d.name.as_str() { "geo" => d.args.last(), "map" | "split_clients" => d.args.get(1), _ => None }.and_then(|a| a.strip_prefix('$')).map(str::to_ascii_lowercase);
        let definers: Vec<&Directive> = block.iter().filter(|d| ["geo", "map", "split_clients"].contains(&d.name.as_str()) && stream_reads(d, STREAM)).collect();
        let last = |d: &Directive| defined(d).is_none_or(|n| definers.iter().rfind(|e| defined(e).as_deref() == Some(n.as_str())).is_none_or(|e| std::ptr::eq(*e, d)));
        for d in geos {
            let (name, geo) = crate::geo::parse_in(&d.args, d.block.as_deref().unwrap_or_default(), &d.at, true, &mut self.obsolete)?;
            let source = match d.args.len() {
                2 => match crate::piece::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => Some(pieces),
                    Err(n) => { self.unimplemented_stream(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))?; continue }
                },
                _ => None,
            };
            if last(d) { parsed.1.push((name, source, geo)) }
        }
        for d in splits {
            let (name, parts) = crate::split::read(d, "stream")?;
            match crate::piece::template_with(&d.args[0], &self.stream_maps) {
                Ok(source) => if last(d) { parsed.2.push((name, source, parts)) },
                Err(n) => self.unimplemented_stream(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))?,
            }
        }
        for d in maps {
            let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
            crate::vars::definable(name, "stream").map_err(|e| crate::units::at(d, e))?;
            let names = self.stream_maps.clone();
            let unknown = std::cell::RefCell::new(None);
            let template = |v: &str| crate::piece::template_with(v, &names).map_err(|n| { unknown.borrow_mut().get_or_insert(n); String::new() });
            match crate::map::parse(&d.args[0], d.block.as_deref().unwrap_or_default(), &template) {
                Ok(map) => if last(d) { parsed.0.push((name.to_ascii_lowercase(), map)) },
                Err(_) if let Some(n) = unknown.take() => self.unimplemented_stream(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))?,
                Err(e) => return Err(if e.contains(" in ") { e } else { format!("{e} in {}", d.at) }),
            }
        }
        for d in block.iter().filter(|d| d.name == "limit_conn_zone" && stream_reads(d, STREAM)) {
            self.check(d, STREAM)?;
            if let Err(n) = crate::piece::template_with(&d.args[0], &self.stream_maps) { self.unimplemented_stream(&d.at, format!("the value of ${n} is not known: twinx does not provide it"))? }
        }
        let names = self.stream_maps.clone();
        let min = 8 * self.host.page_size();
        self.zone_clash = crate::limit::zone_clash(block, None, min, &mut self.declared_zones)?;
        let conn_zones = crate::limit::declare_conn_plain_with(block, min, crate::limit::Kind::StreamConn, |k| Ok(crate::piece::template_with(k, &names).unwrap_or_default()), &mut self.record_limit_zone())?;
        self.stream_conn_zones = conn_zones;
        let mut zones: HashMap<String, u64> = HashMap::new();
        for (nth, d) in block.iter().filter(|d| d.name == "upstream").enumerate().filter(|(_, d)| stream_reads(d, STREAM)) {
            self.check(d, STREAM)?;
            if self.stream_group_names.contains_key(&d.args[0].to_ascii_lowercase()) { return Err(format!("duplicate upstream \"{}\" in {}", d.args[0], d.at)) }
            let (host, names) = (self.host, self.stream_maps.clone());
            let mut resolver = None;
            self.obsolete.extend(super::upstream::balancing_redefined(d.block.as_deref().unwrap_or_default(), true));
            let mut notes = self.notes();
            let plain = stream_upstream_block(host, d, &names, &mut zones, &mut notes, &mut |e| { resolver = Some(self.resolver(e)?); Ok(()) });
            self.keep(notes);
            let mut plain = plain?;
            if self.analysis && !d.block.iter().flatten().any(|e| e.name == "server") {
                let what = "no servers are inside upstream";
                self.note_refusal(&d.end, what.into(), what.into(), self.block_read(&[], Context::StreamUpstream, nth));
            }
            if !plain.resolving.is_empty() {
                block.iter().filter(|r| ["resolver", "resolver_timeout"].contains(&r.name.as_str())).try_for_each(|r| self.check(r, STREAM))?;
                if plain.zone.is_none() { return Err(format!("resolving names at run time requires upstream \"{}\" in {} to be in shared memory", d.args[0], d.at)) }
                let resolver = match resolver {
                    Some(r) => Some(r),
                    None => block.iter().rfind(|r| r.name == "resolver" && r.args != ["off"]).map(|r| self.resolver(r).map_err(|m| crate::units::at(r, m))).transpose()?,
                };
                let mut resolver_timeout = plain.resolver_timeout.unwrap_or(Duration::from_secs(30));
                if let Some(t) = block.iter().rfind(|r| r.name == "resolver_timeout").filter(|_| plain.resolver_timeout.is_none()) { resolver_timeout = millis(&t.args[0]).map_err(|m| crate::units::at(t, m))? }
                let Some(resolver) = resolver else { return Err(format!("no resolver defined to resolve names at run time in upstream \"{}\" in {}", d.args[0], d.at)) };
                plain.resolver = Some((resolver, resolver_timeout));
            }
            if plain.zone.is_some() { self.record_stream_group(GroupLoad::Zone { group: plain.name.clone(), at: d.at.clone() }) }
            self.stream_group_names.insert(plain.name.to_ascii_lowercase(), plain.name.clone());
            self.stream_groups.push(plain);
        }
        for (name, _) in zones.iter().filter(|(_, size)| **size == 0) { self.zero_zone(name) }
        let remembering: Vec<_> = self.stream_groups.iter().filter(|g| !g.resolving.is_empty()).filter_map(|g| g.zone.as_ref().map(|(zone, _)| GroupLoad::Resolve { group: g.name.clone(), zone: zone.clone(), size: zones[zone] })).collect();
        for load in remembering { self.record_stream_group(load) }
        let mut notes = self.notes();
        let geoip = crate::geoip::parse(self.host.files(), &block.iter().filter(|d| d.name.starts_with("geoip_") && stream_reads(d, STREAM)).cloned().collect::<Vec<_>>(), &mut notes, &mut self.obsolete);
        self.keep(notes);
        let plain = StreamLevel { error_log: self.errors.clone(), ..StreamLevel::default() };
        let top = self.stream_level(block, STREAM, Context::Stream, plain)?;
        parsed.3 = Some(geoip?);
        self.stream_tables = parsed;
        let mut servers: Vec<StreamRead> = Vec::new();
        let mut ats = Vec::new();
        let mut defaults: HashSet<(Socket, bool)> = HashSet::new();
        let mut listened = HashMap::new();
        let mut inherited = false;
        let mut unhandled = None;
        self.later = Later::of(block);
        let mut read = Vec::new();
        for (nth, (i, d)) in block.iter().enumerate().filter(|(_, d)| d.name == "server").enumerate().filter(|(_, (_, d))| stream_reads(d, STREAM)) {
            let inner = d.block.as_deref().unwrap_or_default();
            let all_read = self.block_read(&[Context::Stream], Context::StreamServer, nth);
            self.later.after = i;
            let bad_name = inner.iter().position(|e| e.name == "server_name" && e.args.iter().any(|n| crate::server_name::invalid(n).is_some()));
            if let Some(early) = bad_name.map(|k| inner[..k].iter().filter(|e| e.name == "listen").cloned().collect::<Vec<_>>()).filter(|l| !l.is_empty()) {
                let early = Directive { block: Some(early), ..d.clone() };
                let noted = self.names_noted();
                stream_server(self.host, &early, &defaults, &mut listened.clone(), &mut Vec::new(), &mut Vec::new(), noted)?;
            }
            let mut level = self.stream_level(inner, SSRV, Context::StreamServer, top.clone())?;
            inner.iter().filter(|e| e.name == "listen").for_each(|e| self.note_host(e, &e.args[0]));
            let noted = self.names_noted();
            let plain = stream_server(self.host, d, &defaults, &mut listened, &mut self.obsolete, &mut self.ignored, noted)?;
            if plain.listen.is_empty() && plain.udp_listen.is_empty() { continue }
            let certified = !level.tls.certificates.is_empty();
            let mut used = certified || level.tls.reject_handshake;
            let keyless = level.tls.certificates.last().filter(|_| level.tls.keys.len() < level.tls.certificates.len()).map(|c| crate::tls::shown_in(self.conf_prefix(), c));
            if before("1.25") {
                let listen_ssl = inner.iter().filter(|e| e.name == "listen" && e.args.iter().skip(1).any(|a| a == "ssl")).last();
                let missing = match (certified, level.tls.keys.is_empty(), &keyless) {
                    (false, _, _) => Some("no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive".to_string()),
                    (true, true, _) => Some("no \"ssl_certificate_key\" is defined for the \"listen ... ssl\" directive".to_string()),
                    (true, false, Some(cert)) => Some(format!("no \"ssl_certificate_key\" is defined for certificate \"{cert}\" and the \"listen ... ssl\" directive")),
                    (true, false, None) => None,
                };
                used = listen_ssl.is_some() && missing.is_none();
                if let Some((e, what)) = listen_ssl.zip(missing) {
                    if self.analysis && !all_read { self.note(&e.at, what) } else { self.stream_tls(ssl::Load::Refused { error: format!("{what} in {}", e.at) }) }
                }
            } else if let Some(cert) = level.tls.certificates.last().filter(|_| level.tls.keys.len() < level.tls.certificates.len()) {
                if self.analysis && !all_read {
                    ssl::note_keyless(self, [block, inner], (level.tls.certificates.len() - 1, cert.as_path()), &mut inherited)
                } else {
                    self.stream_tls(ssl::Load::Refused { error: format!("no \"ssl_certificate_key\" is defined for certificate \"{}\"", crate::tls::shown_in(self.conf_prefix(), cert)) })
                }
            }
            if let Some((list, at)) = level.tls.ciphers.as_ref().filter(|_| used) {
                match self.analysis.then(|| crate::tls_names::unimplemented_ciphers(list, level.tls.protocols)).flatten() {
                    Some(e) => self.note(at, e),
                    None => self.stream_tls(ssl::Load::StreamCiphers { list: list.clone(), protocols: level.tls.protocols, at: at.clone() }),
                }
            }
            let mut ocsp_addrs = Vec::new();
            let conflict = stream_tls_conflict(&level.tls, self.host, &mut ocsp_addrs).filter(|_| used);
            let reads_files = used && self.analysis && !self.loading && !self.host.files().complete();
            let given = |name: &str| inner.iter().rfind(|e| e.name == name).or_else(|| block.iter().rfind(|e| e.name == name)).map_or(d.at.as_str(), |e| e.at.as_str()).to_string();
            let mut files = Vec::new();
            if reads_files && !level.tls.certificates.iter().chain(&level.tls.keys).any(|f| f.to_string_lossy().contains('$')) {
                for (cert, key) in level.tls.certificates.iter().zip(&level.tls.keys) {
                    files.extend([(crate::tls_files::Kind::Certificate, cert.clone(), given("ssl_certificate")), (crate::tls_files::Kind::Key, key.clone(), given("ssl_certificate_key"))]);
                }
            }
            if let Some((kind, error)) = conflict.clone().filter(|_| self.analysis && !self.loading) {
                if matches!(kind, ssl::Conflict::Verify) && !files.is_empty() { self.stream_tls_files(crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files: std::mem::take(&mut files), passwords: level.tls.password_file.clone(), stapling: None }) }
                self.stream_tls(ssl::Load::Refused { error })
            }
            if used && self.analysis && !self.loading { self.stream_tls(ssl::Load::Commands { commands: level.tls.conf_commands.clone(), protocols: level.tls.protocols }) }
            if reads_files {
                use crate::tls_files::Kind;
                let tls = &level.tls;
                let trust_files = tls.verify > 0 || crate::nginx_version::since("1.27");
                let cas = [(Kind::Client, tls.client_certificate.as_ref().filter(|_| tls.verify > 0)), (Kind::Trusted, tls.trusted_certificate.as_ref().filter(|_| trust_files)), (Kind::Crl, tls.crl.as_ref().filter(|_| trust_files))];
                files.extend(cas.into_iter().filter_map(|(kind, path)| path.map(|p| (kind, p.clone(), given(kind.directive())))));
                files.extend(tls.dhparam.iter().map(|f| (Kind::Dhparam, f.clone(), given("ssl_dhparam"))));
                files.extend(tls.ticket_keys.iter().map(|f| (Kind::TicketKey, f.clone(), self.block_end.clone())));
                files.extend(tls.stapling.1.file.iter().filter(|_| tls.stapling.0).map(|f| (Kind::Stapling, f.clone(), given("ssl_stapling_file"))));
                files.extend(crate::tls_files::conf_ca_files(&tls.conf_commands, &given("ssl_conf_command")));
                let stapling = (tls.stapling.0 && tls.stapling.1.file.is_none() && conflict.is_none()).then(|| tls.stapling.1.responder.clone());
                if !files.is_empty() { self.stream_tls_files(crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files, passwords: level.tls.password_file.clone(), stapling }) }
            }
            if used && level.tls.ech && conflict.is_none() { self.obsolete.push(ssl::ECH_IGNORED.into()) }
            if let Some(Err(error)) = level.tls.curves.as_deref().filter(|_| used && self.analysis && !self.loading).map(crate::tls_names::server_curves) {
                self.stream_tls(ssl::Load::Refused { error })
            }
            if used && (!self.analysis || self.loading) {
                let trust_files = level.tls.verify > 0 || crate::nginx_version::since("1.27");
                let ocsp = level.tls.ocsp.map(|leaf| Ocsp { leaf, responder: level.tls.ocsp_responder.clone(), addrs: ocsp_addrs, cache: level.tls.ocsp_cache.clone() });
                let options = ssl::ServerOptions { verify: level.tls.verify > 0, sessions: ssl::SessionOptions { tickets: level.tls.tickets, cache: level.tls.session_cache.on, builtin: level.tls.session_cache.builtin, zone: level.tls.session_cache.shared.as_ref().map(|s| s.0.clone()), timeout: level.tls.session_timeout, early_data: false }, compress: level.tls.compress, ciphers: level.tls.ciphers.as_ref().map(|c| c.0.clone()), protocols: level.tls.protocols, prefer: level.tls.prefer, curves: level.tls.curves.clone(), crl: level.tls.crl.clone().filter(|_| trust_files), depth: level.tls.verify_depth, ocsp, ticket_keys: level.tls.ticket_keys.clone(), stapling: level.tls.stapling.0.then(|| level.tls.stapling.1.clone()), client_ca: level.tls.client_certificate.clone() };
                let client_ca = level.tls.client_certificate.as_ref().filter(|_| level.tls.verify > 0);
                let trust: Vec<PathBuf> = [level.tls.trusted_certificate.as_ref().filter(|_| trust_files), client_ca].into_iter().flatten().cloned().collect();
                let files: Vec<(PathBuf, PathBuf)> = level.tls.certificates.iter().zip(&level.tls.keys).map(|(c, k)| (c.clone(), k.clone())).collect();
                let commanded = |name: &str| level.tls.conf_commands.iter().filter(|c| c.0.eq_ignore_ascii_case(name)).map(|c| PathBuf::from(&c.1)).collect::<Vec<_>>();
                let named: Vec<(PathBuf, PathBuf)> = files.iter().cloned().chain(commanded("Certificate").into_iter().zip(commanded("PrivateKey"))).collect();
                let server = ssl::ServerLoad { files, passwords: level.tls.password_file.clone(), named: Some(self.conf_prefix().to_path_buf()), trust, options };
                self.stream_tls(ssl::Load::Stream(Box::new(ssl::StreamLoad { index: servers.len(), alpn: level.tls.alpn.clone(), cache: level.tls.certificate_cache, commands: level.tls.conf_commands.clone(), dhparam: level.tls.dhparam.clone(), conflict, server })));
                if certified && !self.analysis && named.iter().any(|(c, k)| [c, k].iter().any(|p| p.to_string_lossy().contains('$'))) {
                    let template = |p: &Path| crate::piece::template_with(&p.to_string_lossy(), &self.stream_maps).map_err(|n| format!("the value of ${n} is not known: twinx does not provide it in {}", d.at));
                    let pieces = named.iter().map(|(c, k)| Ok((template(c)?, template(k)?))).collect::<Result<Vec<_>, String>>();
                    match pieces {
                        Ok(pieces) => level.cert_vars = Some((pieces, self.conf_prefix().to_path_buf())),
                        Err(error) => self.stream_tls(ssl::Load::Refused { error }),
                    }
                }
            }
            if before("1.27") && !inner.iter().any(|e| ["proxy_pass", "return", "pass"].contains(&e.name.as_str())) { unhandled.get_or_insert(&d.at); }
            defaults.extend(plain.defaults.iter().map(|a| (a.clone(), false)).chain(plain.udp_defaults.iter().map(|a| (a.clone(), true))));
            let names = inner.iter().filter(|e| e.name == "server_name").flat_map(|e| &e.args).filter_map(|n| crate::server_name::server_name(&crate::server_name::host_named(self.host, n)).ok()).flatten().collect();
            let mut written = all_written(inner, "listen");
            written.extend(last_written([block, inner], "ssl_preread"));
            written.extend(["proxy_pass", "pass", "return"].into_iter().flat_map(|name| all_written(inner, name)));
            let rules = [inner, block].into_iter().map(access_written).find(|r| !r.is_empty()).unwrap_or_default();
            servers.push(StreamRead { server: plain, level, at: d.at.clone(), names, written, rules });
            ats.push(&d.at);
            read.push(all_read);
        }
        self.later = Later::default();
        if let Some(at) = unhandled { return Err(format!("no handler for server in {at}")) }
        if before("1.25") { return Ok(servers) }
        let certified = |s: &StreamRead| !s.level.tls.certificates.is_empty();
        let tls = |s: &StreamRead| certified(s) || s.level.tls.reject_handshake;
        let one_default = !self.names_noted() || !ssl::listens_on_a_name(block) || !servers.iter().any(tls);
        let all_read = self.all_read(&[Context::Stream, Context::StreamServer]);
        let listening: HashMap<&Socket, Vec<usize>> = by_address(servers.iter().map(|s| &s.server.listen[..])).into_iter().collect();
        let marked: HashMap<&Socket, Vec<usize>> = by_address(servers.iter().map(|s| &s.server.defaults[..])).into_iter().collect();
        let what = "no \"ssl_certificate\" is defined for the \"listen ... ssl\" directive";
        let (mut unsure, mut refused) = (Vec::new(), None);
        for (addr, _) in by_address(servers.iter().map(|s| &s.server.ssl_listen[..])) {
            let on = &listening[addr];
            let explicit = marked.get(addr).and_then(|m| m.iter().copied().find(|i| on.binary_search(i).is_ok()));
            let default = explicit.unwrap_or(on[0]);
            if certified(&servers[default]) { continue }
            let Some(i) = (if tls(&servers[default]) { on.iter().copied().find(|&i| !tls(&servers[i])) } else { Some(default) }) else { continue };
            if !self.analysis || one_default && (all_read || explicit.is_some() && read[default] && read[i]) {
                refused = Some(i);
                break
            }
            unsure.push(i)
        }
        let mut noted: HashSet<usize> = refused.into_iter().collect();
        for i in unsure { if noted.insert(i) { self.note(ats[i], what.into()) } }
        if let Some(i) = refused { self.stream_tls(ssl::Load::Refused { error: format!("{what} in {}", ats[i]) }) }
        Ok(servers)
    }

    pub fn stream_level(&mut self, block: &[Directive], ctx: u16, context: Context, mut p: StreamLevel) -> Result<StreamLevel, String> {
        let mut access: Option<Vec<(Option<crate::geo::Net>, bool)>> = None;
        let mut real_from: Option<Vec<crate::geo::Net>> = None;
        let mut logs: Option<super::log::AccessList> = None;
        let mut errors: Option<Vec<super::log::ErrorPlain>> = None;
        let mut conns: Option<(Vec<Vec<String>>, Vec<crate::limit::ConnPlain>)> = None;
        let (mut certificates, mut keys): (Option<Vec<PathBuf>>, Option<Vec<PathBuf>>) = (None, None);
        let mut proxy_ssl = None;
        let mut commands: Option<Vec<(String, String)>> = None;
        let mut ssl_commands: Option<Vec<(String, String)>> = None;
        let mut ticket_keys: Option<Vec<PathBuf>> = None;
        for (i, d) in block.iter().enumerate() {
            if !stream_reads(d, ctx) {
                let mut notes = self.notes();
                let unread = note_inside(std::slice::from_ref(d), Some(context), &mut notes);
                self.keep(notes);
                unread?;
                if !self.analysis { return Err(unread_error(d)) }
                continue;
            }
            self.check(d, ctx)?;
            if let Some((_, e)) = self.zone_clash.as_ref().filter(|c| c.0 == std::ptr::from_ref(d) as usize) { return Err(e.clone()) }
            once_in(&block[..i], d, &["proxy_next_upstream", "return"])?;
            let mut notes = self.notes();
            let read = stream_level_plain(self.host, &mut p, d, &self.stream_maps, &mut self.obsolete, &mut notes);
            self.keep(notes);
            if read? { continue }
            let at = |m: String| crate::units::at(d, m);
            match d.name.as_str() {
                "proxy_pass" if d.args[0].contains('$') => match crate::piece::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => p.pass_var = Some(pieces),
                    Err(name) => self.unimplemented_stream(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "proxy_pass" => {
                    if let Some(e) = url_error(&d.args[0], false, false).or_else(|| crate::addr::unix_error(&d.args[0], false)) { return Err(at(format!("{e} in upstream \"{}\"", d.args[0]))) }
                    p.pass_name = Some(d.args[0].clone());
                    match self.stream_group_names.get(&d.args[0].to_ascii_lowercase()).filter(|_| !crate::addr::has_port(&d.args[0])) {
                        Some(group) => p.pass_group = Some(group.clone()),
                        None if d.args[0].rsplit_once(':').is_some_and(|(name, _)| self.stream_group_names.contains_key(&name.to_ascii_lowercase())) => {
                            let (name, port) = d.args[0].rsplit_once(':').unwrap_or_default();
                            return Err(at(port_refused(self.written(name), port)));
                        }
                        None => match stream_upstream_addrs(self.host, &d.args[0]).map_err(|m| if m.starts_with("host not found") { format!("host not found in upstream \"{}\"", host_port(&d.args[0], 0).map_or(d.args[0].as_str(), |(name, _)| name)) } else { m }) {
                            Ok(addrs) => { self.note_host(d, &d.args[0]); p.pass = addrs }
                            Err(m) if self.analysis && m.ends_with("is not implemented by twinx") => {
                                let what = format!("no port in upstream \"{}\"", d.args[0]);
                                self.note_refusal(&d.at, what.clone(), what, self.all_read(&[Context::Stream]))
                            }
                            Err(m) if self.names_noted() && !listen_name(&d.args[0]).is_some_and(|name| crate::addr::not_found(self.host, name)) => self.note(&d.at, m),
                            Err(m) => return Err(at(m)),
                        },
                    }
                }
                "error_log" => errors.get_or_insert_default().push(self.error_log(&d.args, &d.at)?),
                "upstream" => {}
                "ssl_reject_handshake" => p.tls.reject_handshake = flag(d).map_err(at)?,
                "ssl_stapling" => p.tls.stapling.0 = flag(d).map_err(at)?,
                "ssl_stapling_verify" => p.tls.stapling.1.verify = flag(d).map_err(at)?,
                "ssl_stapling_responder" => p.tls.stapling.1.responder = Some(d.args[0].clone()),
                "ssl_stapling_file" => p.tls.stapling.1.file = Some(self.conf_path(&d.args[0])),
                "proxy_ssl" => proxy_ssl = Some(flag(d).map_err(at)?),
                "proxy_ssl_session_reuse" => { p.proxy_tls.reuse = flag(d).map_err(at)?; proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some()); }
                "proxy_ssl_certificate" | "proxy_ssl_certificate_key" => {
                    let literal = crate::nginx_version::before("1.21").then(|| Ok(vec![crate::piece::Piece::Text(d.args[0].clone())]));
                    let pieces = match literal.unwrap_or_else(|| crate::piece::template_with(&d.args[0], &self.stream_maps)) {
                        Ok(pieces) => pieces,
                        Err(name) => { self.unimplemented_stream(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?; vec![crate::piece::Piece::Text(d.args[0].clone())] }
                    };
                    if d.name == "proxy_ssl_certificate" { (p.proxy_tls.files.0, p.proxy_tls.certificate, p.proxy_tls.file_at[0]) = (Some(pieces), d.args[0].clone(), d.at.clone()) } else { (p.proxy_tls.files.1, p.proxy_tls.file_at[1]) = (Some(pieces), d.at.clone()) }
                    proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some());
                }
                "proxy_ssl_password_file" => {
                    p.proxy_tls.files.2 = Some(self.conf_path(&d.args[0]));
                    proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some());
                    if self.analysis {
                        let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "proxy_", files: vec![(crate::tls_files::Kind::Password, self.conf_path(&d.args[0]), d.at.clone())], passwords: None, stapling: None };
                        self.journal.push(journal::Event::Load(journal::Phase::Directive, journal::Load::TlsFiles(load)));
                    }
                }
                "proxy_ssl_certificate_cache" => {
                    let id = std::ptr::from_ref(d) as usize;
                    self.cert_caches.insert(id, ssl::cert_cache_params(&d.name, &d.args).map_err(at)?);
                    p.proxy_tls.cache = Some(id);
                }
                "proxy_ssl_server_name" => { p.proxy_tls.server_name = flag(d).map_err(at)?; proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some()); }
                "proxy_ssl_protocols" => { p.proxy_tls.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?; proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some()); }
                "proxy_ssl_ciphers" => { p.proxy_tls.ciphers = Some(d.args[0].clone()); proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some()); }
                "server_names_hash_bucket_size" | "server_names_hash_max_size" | "variables_hash_bucket_size" | "variables_hash_max_size"
                | "map_hash_bucket_size" | "map_hash_max_size" => {}
                "resolver" if d.args == ["off"] => p.resolver = None,
                "resolver" => p.resolver = Some(self.resolver(d).map_err(at)?),
                "proxy_ssl_verify" | "proxy_ssl_trusted_certificate" | "proxy_ssl_crl" | "proxy_ssl_verify_depth" => {
                    let v = &mut p.proxy_tls.verify;
                    match d.name.as_str() {
                        "proxy_ssl_verify" => v.0 = flag(d).map_err(at)?,
                        "proxy_ssl_trusted_certificate" => (v.1, p.proxy_tls.file_at[2]) = ((!d.args[0].is_empty()).then(|| self.conf_path(&d.args[0])), d.at.clone()),
                        "proxy_ssl_crl" => (v.2, p.proxy_tls.file_at[3]) = ((!d.args[0].is_empty()).then(|| self.conf_path(&d.args[0])), d.at.clone()),
                        _ => v.3 = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"{}\" directive", d.args[0], d.name)))?,
                    }
                    proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some());
                }
                "proxy_ssl_name" => match crate::piece::template_with(&d.args[0], &self.stream_maps) {
                    Ok(pieces) => p.proxy_tls.name = Some(pieces),
                    Err(name) => self.unimplemented_stream(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "proxy_ssl_alpn" => {
                    if d.args.iter().any(|a| !a.contains('$') && a.len() > 255) { return Err(at("\"proxy_ssl_alpn\" directive protocol too long".into())) }
                    let mut notes = self.notes();
                    notes.note(&d.at, "\"proxy_ssl_alpn\" is accepted by nginx; twinx's server does not send it".into());
                    self.keep(notes);
                }
                "proxy_ssl_conf_command" => {
                    self.note_option(d);
                    let value = if conf_command_file(&d.args[0]) { self.conf_path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    commands.get_or_insert_default().push((d.args[0].clone(), value));
                    p.proxy_tls.file_at[4] = d.at.clone();
                    proxy_ssl.get_or_insert(p.proxy_tls.slot.is_some());
                }
                "ssl_session_cache" => {
                    let (on, builtin, zone) = self.session_cache(d)?;
                    let shared = zone.and_then(|name| self.ssl_zones.get(&name).copied().map(|size| (name, size)));
                    p.tls.session_cache = StreamSessionCache { on, builtin, shared };
                }
                "ssl_certificate" => certificates.get_or_insert_default().push(if d.args[0].contains('$') { PathBuf::from(&d.args[0]) } else { crate::tls::certificate_path(self.conf_prefix(), &d.args[0]) }),
                "ssl_certificate_key" => keys.get_or_insert_default().push(if d.args[0].contains('$') { PathBuf::from(&d.args[0]) } else { crate::tls::key_path(self.conf_prefix(), &d.args[0]) }),
                "ssl_session_tickets" => p.tls.tickets = flag(d).map_err(at)?,
                "ssl_session_timeout" => p.tls.session_timeout = seconds(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?.as_secs(),
                "ssl_session_ticket_key" => ticket_keys.get_or_insert_default().push(self.conf_path(&d.args[0])),
                "ssl_certificate_compression" => p.tls.compress = flag(d).map_err(at)?,
                "ssl_dhparam" => p.tls.dhparam = self.optional_path(&d.args[0]),
                "ssl_ech_file" => p.tls.ech = true,
                "ssl_ecdh_curve" => p.tls.curves = Some(d.args[0].clone()),
                "ssl_password_file" => {
                    p.tls.password_file = Some(self.conf_path(&d.args[0]));
                    let load = crate::tls_files::Load { prefix: self.conf_prefix().to_path_buf(), module: "", files: vec![(crate::tls_files::Kind::Password, self.conf_path(&d.args[0]), d.at.clone())], passwords: None, stapling: None };
                    self.journal.push(journal::Event::Load(journal::Phase::Directive, journal::Load::TlsFiles(load)));
                }
                "ssl_certificate_cache" => {
                    let id = std::ptr::from_ref(d) as usize;
                    self.cert_caches.insert(id, ssl::cert_cache_params(&d.name, &d.args).map_err(at)?);
                    p.tls.certificate_cache = Some(id);
                }
                "ssl_protocols" => p.tls.protocols = protocols_at(&block[..i], d, &mut self.obsolete).map_err(at)?,
                "ssl_ciphers" => p.tls.ciphers = Some((d.args[0].clone(), d.at.clone())),
                "ssl_prefer_server_ciphers" => p.tls.prefer = flag(d).map_err(at)?,
                "ssl_verify_client" => p.tls.verify = verify_client(&d.args[0]).map_err(at)?,
                "ssl_verify_depth" => p.tls.verify_depth = d.args[0].parse().map_err(|_| at(format!("invalid value \"{}\" in \"{}\" directive", d.args[0], d.name)))?,
                "ssl_client_certificate" => p.tls.client_certificate = self.optional_path(&d.args[0]),
                "ssl_trusted_certificate" => p.tls.trusted_certificate = self.optional_path(&d.args[0]),
                "ssl_crl" => p.tls.crl = self.optional_path(&d.args[0]),
                "ssl_ocsp" => p.tls.ocsp = crate::units::word(&d.args[0], &[("off", None), ("on", Some(false)), ("leaf", Some(true))]).map_err(at)?,
                "ssl_ocsp_responder" => p.tls.ocsp_responder = Some(d.args[0].clone()),
                "ssl_ocsp_cache" => {
                    let zone = ssl::ocsp_zone(&d.args[0], self.host.page_size()).map_err(at)?;
                    if let Some((name, size)) = zone.clone() {
                        let load = ssl::Load::OcspZone { name, size, at: d.at.clone() };
                        self.journal.push(journal::Event::Load(journal::Phase::Directive, journal::Load::Tls(load)));
                    }
                    p.tls.ocsp_cache = zone.map(|z| z.0);
                }
                "ssl_conf_command" => {
                    self.note_option(d);
                    let value = if conf_command_file(&d.args[0]) { self.conf_path(&d.args[1]).to_string_lossy().into_owned() } else { d.args[1].clone() };
                    ssl_commands.get_or_insert_default().push((d.args[0].clone(), value));
                }
                "ssl_alpn" => {
                    if d.args.iter().any(|a| a.len() > 255) { return Err(at("\"ssl_alpn\" directive protocol too long".into())) }
                    p.tls.alpn = d.args.iter().map(|a| a.as_bytes().to_vec()).collect();
                }
                "set" => match crate::piece::template_with(&d.args[1], &self.stream_maps) {
                    Ok(pieces) => p.sets.push((d.args[0][1..].to_ascii_lowercase(), pieces)),
                    Err(name) => self.unimplemented_stream(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                },
                "set_real_ip_from" => real_from.get_or_insert_default().extend(self.real_ip_from(d)?),
                "allow" | "deny" => {
                    access.get_or_insert_default().push((access_net(&d.args[0]).map_err(at)?, d.name == "allow"));
                    self.obsolete.extend(crate::geo::low_bits(&d.args[0], &d.at));
                }
                "map" | "geo" | "limit_conn_zone" => {}
                "limit_conn" => {
                    let l = conns.get_or_insert_default();
                    l.0.push(d.args.clone());
                    l.1 = stream_conn_plain(&l.0).map_err(at)?;
                    if let Some(c) = l.1.last().filter(|c| !self.stream_conn_zones.iter().any(|z| z.name == c.zone)) { let zone = c.zone.clone(); self.zero_zone(&zone) }
                }
                "open_log_file_cache" => p.open_log_file_cache = log_cache_params(&d.args).map_err(at)?.map(|params| (std::ptr::from_ref(d) as usize, params)),
                "log_format" => {
                    if self.stream_logs.formats.contains_key(&d.args[0]) { return Err(at(format!("duplicate \"log_format\" name \"{}\"", d.args[0]))); }
                    let (escape, texts) = super::log::log_format_args(&d.args).map_err(at)?;
                    self.stream_logs.names.entry(d.args[0].to_ascii_lowercase()).or_insert_with(|| d.args[0].clone());
                    match texts.iter().map(|t| crate::piece::template_with(t, &self.stream_maps)).collect::<Result<Vec<_>, _>>().map(|l| l.concat()) {
                        Ok(line) => { self.stream_logs.formats.insert(d.args[0].clone(), crate::piece::Format { line, escape }); }
                        Err(name) => self.unimplemented_stream(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                    }
                }
                "access_log" if super::log::access_off(&d.args).map_err(at)? => logs.get_or_insert_default().off = true,
                "access_log" => match self.stream_access_log(&d.args, &d.at) {
                    Ok(log) => logs.get_or_insert_default().list.extend(log),
                    Err(Ok(name)) => self.unimplemented_stream(&d.at, format!("the value of ${name} is not known: twinx does not provide it"))?,
                    Err(Err(m)) => return Err(at(m)),
                },
                _ => {}
            }
        }
        if let Some(access) = access { p.access = access }
        if let Some(from) = real_from { p.real_ip_from = from }
        if let Some((_, conns)) = conns { p.conn_limits = conns }
        if let Some(logs) = logs { p.access_log = logs.written() }
        if let Some(errors) = errors { p.error_log = errors }
        if let Some(certificates) = certificates { p.tls.certificates = certificates }
        if let Some(keys) = keys { p.tls.keys = keys }
        if let Some(commands) = commands { p.proxy_tls.commands = commands }
        if let Some(commands) = ssl_commands { p.tls.conf_commands = commands }
        if let Some(keys) = ticket_keys { p.tls.ticket_keys = keys }
        let literal = |p: &[crate::piece::Piece]| p.iter().map(|p| match p { crate::piece::Piece::Text(t) => Some(t.as_str()), _ => None }).collect::<Option<String>>();
        let names = p.proxy_tls.files.0.clone().zip(p.proxy_tls.files.1.clone()).filter(|(c, _)| !c.is_empty());
        let fixed = names.as_ref().and_then(|(c, k)| literal(c).zip(literal(k))).map(|(c, k)| (crate::tls::certificate_path(self.conf_prefix(), &c), crate::tls::key_path(self.conf_prefix(), &k)));
        if let Some(on) = proxy_ssl {
            p.proxy_tls.vars = names.filter(|_| fixed.is_none()).map(|(c, k)| (c, k, self.conf_prefix().to_path_buf()));
            p.proxy_tls.slot = on.then_some(self.stream_clients);
            self.stream_clients += usize::from(on);
        }
        if let Some(id) = p.proxy_tls.slot.filter(|_| ctx == SSRV) {
            let x = &p.proxy_tls;
            let keyless = x.files.0.as_ref().filter(|c| (!c.is_empty() && !x.certificate.is_empty() || (crate::nginx_version::since("1.21") && crate::nginx_version::before("1.23"))) && x.files.1.is_none()).map(|_| x.certificate.clone());
            let load = ssl::StreamClientLoad { commands: x.commands.clone(), protocols: x.protocols, fixed: fixed.clone(), keyless, password: x.files.2.clone(), verify: x.verify.clone(), ciphers: x.ciphers.clone(), reuse: x.reuse, server_name: x.server_name, analyzing: self.analysis && !self.loading };
            let [before, after] = self.stream_proxy_files(x, fixed, &load);
            for files in before.into_iter().flatten() { self.stream_tls_files(files) }
            self.stream_tls(ssl::Load::StreamClient { load: Box::new(load), id });
            for files in after.into_iter().flatten() { self.stream_tls_files(files) }
        }
        Ok(p)
    }

    pub fn session_cache(&mut self, d: &Directive) -> Result<(bool, u64, Option<String>), String> {
        let at = |m: String| crate::units::at(d, m);
        let mut zone = None;
        for (name, n) in session_zones(d, 8 * self.host.page_size())? {
            let declared = *self.ssl_zones.entry(name.clone()).or_insert(n);
            if declared != n { return Err(at(format!("the size {n} of shared memory zone \"{name}\" conflicts with already declared size {declared}"))); }
            self.record_session_zone(name.clone(), n, d.at.clone());
            zone = Some(name);
        }
        let cache = d.args.iter().all(|a| a != "off" && a != "none");
        let builtin = d.args.iter().rev().find_map(|a| if a == "builtin" { Some(BUILTIN) } else { a.strip_prefix("builtin:")?.parse().ok() });
        Ok((cache, builtin.unwrap_or(BUILTIN), zone.filter(|_| cache)))
    }
}

pub fn session_zones(d: &Directive, min_size: u64) -> Result<Vec<(String, u64)>, String> {
    let at = |m: String| crate::units::at(d, m);
    if let Some(a) = d.args.iter().find(|a| !(["off", "none", "builtin"].contains(&a.as_str()) || a.strip_prefix("builtin:").is_some_and(atoi) || a.starts_with("shared:") && a.matches(':').count() == 2)) { return Err(at(format!("invalid session cache \"{a}\""))); }
    d.args.iter().filter_map(|a| Some((a, a.strip_prefix("shared:")?.split_once(':')?))).map(|(a, (name, n))| {
        let n = size(n).map_err(|_| at(format!("invalid session cache \"{a}\"")))?;
        if n < min_size { return Err(at(format!("session cache \"{a}\" is too small"))); }
        Ok((name.to_string(), n))
    }).collect()
}

#[cfg(test)]
mod tests {
    use crate::nginx_version::{NginxVersion, VERSIONS, with};
    use crate::config::tests::Mem;
    use crate::conf::{Host, tests::Literals};
    use core::net::{IpAddr, SocketAddr};
    use std::path::Path;

    struct WithModules(Mem);

    impl Host for WithModules {
        fn root(&self) -> bool { Literals.root() }
        fn cpus(&self) -> usize { Literals.cpus() }
        fn page_size(&self) -> u64 { Literals.page_size() }
        fn cacheline(&self) -> u64 { Literals.cacheline() }
        fn hostname(&self) -> Option<String> { Literals.hostname() }
        fn user(&self, name: &str) -> std::io::Result<u32> { Literals.user(name) }
        fn group(&self, name: &str) -> std::io::Result<u32> { Literals.group(name) }
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> { Literals.resolve(host, port) }
        fn addrinfo(&self, name: &str) -> Vec<IpAddr> { Literals.addrinfo(name) }
        fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { Literals.trial_map(size) }
        fn files(&self) -> &dyn crate::config::Files { &self.0 }
    }

    #[test]
    fn set_takes_the_builtin_variables_nginx_lets_a_configuration_change() {
        let elf: &'static str = String::leak(format!("\x7fELF\x02\x01{}", "\0".repeat(58)));
        let host = WithModules(Mem(["/p/modules/ngx_stream_geoip_module.so", "/p/modules/ngx_http_geoip_module.so"].map(|path| (path, elf)).to_vec()));
        for version in VERSIONS.iter().filter(|v| v.number() >= (1, 19)) {
            let set = |load: &str, name: &str| {
                let text = format!("{load} events {{ }} stream {{ server {{ listen 9000; set ${name} x; return $server_port; }} }}");
                let main = crate::config::parse(&text, Path::new("t.conf"), &Mem(Vec::new())).unwrap();
                with(Some(version), || crate::conf::check(&main, Path::new("/p"), &host, Vec::new()).0.err().map(|r| r.error))
            };
            let duplicate = |name: &str| Some(format!("the duplicate \"{name}\" variable in t.conf:1"));
            let geoip = "load_module modules/ngx_stream_geoip_module.so;";
            for load in ["", geoip, "load_module modules/ngx_http_geoip_module.so;"] {
                for name in ["ssl_cipher", "SSL_Protocol", "ssl_client_s_dn", "own"] { assert_eq!(set(load, name), None, "{} {name}", version.minor) }
                for name in ["remote_addr", "Status", "ssl_preread_protocol", "ssl_preread_server_name"] { assert_eq!(set(load, name), duplicate(name), "{} {name}", version.minor) }
                for name in ["geoip_city", "GeoIP_Org"] { assert_eq!(set(load, name), duplicate(name).filter(|_| load == geoip), "{} {load} {name}", version.minor) }
                assert_eq!(set(load, "server_name"), duplicate("server_name").filter(|_| version.number() >= (1, 25)), "{}", version.minor);
            }
        }
    }

    fn stream_errors(body: &str) -> Vec<(&'static str, Option<String>)> {
        let text = format!("events {{ }}\nstream {{\n{body}\n}}\n");
        VERSIONS.iter().map(|v| (v.minor, crate::report::tests::checked_at(v.minor, &text).error.map(|e| e.to_string()))).collect()
    }

    #[test]
    fn a_proxy_pass_to_a_unix_socket_without_a_path_is_refused() {
        let long = format!("unix:/{}", "a".repeat(107));
        for (to, why) in [("unix:", Some("no path")), ("UNIX:", Some("no path")), (long.as_str(), Some("too long path")), (&long[..long.len() - 1], None), ("unix::/a", None)] {
            for (minor, error) in stream_errors(&format!("server {{ listen 9000; proxy_pass {to}; }}")) {
                let expected = why.map(|why| format!("{why} in the unix domain socket in upstream \"{to}\" in "));
                assert_eq!(error.is_some(), expected.is_some(), "{minor} {to}: {error:?}");
                assert!(expected.is_none_or(|e| error.as_ref().unwrap().starts_with(&e)), "{minor} {to}: {error:?}");
            }
        }
    }

    #[test]
    fn an_unknown_variable_in_a_stream_proxy_ssl_alpn_is_refused() {
        let server = |line: &str| format!("server {{ listen 9000; proxy_pass 127.0.0.1:1; {line} }}");
        for (body, refused) in [
            (server("proxy_ssl_alpn $nosuch;"), true), (server("proxy_ssl on; proxy_ssl_alpn h2 a${NoSuch};"), true),
            (format!("proxy_ssl_alpn $nosuch; {}", server("")), true), (server("proxy_ssl_alpn $remote_addr h2;"), false),
        ] {
            for (minor, error) in stream_errors(&body) {
                if minor != "1.31" { assert!(error.unwrap().starts_with("unknown directive \"proxy_ssl_alpn\""), "{minor} {body}"); continue }
                assert_eq!(error.as_deref(), Some("unknown \"nosuch\" variable").filter(|_| refused), "{body}");
            }
        }
    }

    #[test]
    fn a_variable_in_a_stream_certificate_is_looked_up_only_where_nginx_uses_the_certificate() {
        let (cert, key) = ("ssl_certificate $uri;", "ssl_certificate_key $uri;");
        let pair = format!("{cert} {key}");
        let good = "ssl_certificate $server_addr; ssl_certificate_key $server_addr;";
        for (outer, inner, uses) in [
            ("", pair.as_str(), true), (&pair, "", true), (cert, key, true), (&pair, good, false), ("", &format!("{good} {key}"), false), ("", key, false), (key, "", false),
        ] {
            let certified = format!("{outer} {inner}").contains("ssl_certificate ");
            for ssl in [false, true] {
                let listen = if ssl { "listen 9000 ssl;" } else { "listen 9000;" };
                for (minor, error) in stream_errors(&format!("{outer} server {{ {listen} proxy_pass 127.0.0.1:1; {inner} }}")) {
                    let context = format!("{minor} {listen} {outer} {inner}: {error:?}");
                    if ssl && !certified { assert!(error.unwrap().starts_with("no \"ssl_certificate\" is defined"), "{context}"); continue }
                    let since_1_25 = NginxVersion::find(minor).unwrap().number() >= (1, 25);
                    assert_eq!(error.as_deref(), Some("unknown \"uri\" variable").filter(|_| uses && (ssl || since_1_25)), "{context}");
                }
            }
        }
    }

    fn conf_command_notes(directive: &str) {
        for (command, what) in [("Options PrioritizeChaCha", Some("Options PrioritizeChaCha")), ("NumTickets 2", Some("NumTickets")), ("Options SessionTicket", None)] {
            let expected: Vec<String> = what.map(|w| format!("\"{w}\" in \"{directive}\" is not implemented by twinx")).into_iter().collect();
            let command = format!("{directive} {command};");
            for (outer, inner) in [(command.as_str(), ""), ("", command.as_str())] {
                let text = format!("events {{ }}\nstream {{\n{outer}\nserver {{\nlisten 8443 ssl; ssl_certificate a.crt; ssl_certificate_key a.key; proxy_ssl on; proxy_pass 127.0.0.1:8081;\n{inner}\n}}\n}}\n");
                let report = crate::report::tests::checked_at("1.31", &text);
                assert_eq!(report.error.map(|e| e.to_string()), None, "{text}");
                let notes: Vec<String> = report.notes.iter().map(|n| n.to_string()).filter(|n| n.contains("_conf_command")).collect();
                assert_eq!(notes.len(), expected.len(), "{text}: {notes:?}");
                assert!(notes.iter().zip(&expected).all(|(n, e)| n.ends_with(e)), "{text}: {notes:?}");
            }
        }
    }

    #[test]
    fn an_ssl_conf_command_twinx_does_not_implement_is_noted() {
        conf_command_notes("ssl_conf_command");
    }

    #[test]
    fn a_proxy_ssl_conf_command_twinx_does_not_implement_is_noted() {
        conf_command_notes("proxy_ssl_conf_command");
    }
}
