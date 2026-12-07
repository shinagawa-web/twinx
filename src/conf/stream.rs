//! The stream module: the free functions that read the stream block and its directives.

use super::*;

/// Refuses a variable that a stream block uses and nginx 1.30.6 does not know there, as
/// ngx_stream_variables_init_vars refuses it once the block is read: one is known if nginx has it
/// in stream (crate::vars::nginx_has) or if the block defines it, anywhere in it, with set, map,
/// geo, split_clients or a named capture of a regex, as these are registered while the block is
/// parsed. Only the arguments nginx compiles for variables are looked at; one a directive takes as
/// a plain string is left alone.
pub(super) fn check_stream_variables(block: &[Directive]) -> Result<(), String> {
    let mut defined = Vec::new();
    stream_defined(block, &mut defined);
    let mut used = Vec::new();
    stream_used(block, &mut used);
    for (name, at) in used {
        let lower = name.to_ascii_lowercase();
        if !crate::vars::nginx_has(&lower, "stream") && !defined.contains(&lower) {
            return Err(format!("unknown \"{name}\" variable in {at}"));
        }
    }
    Ok(())
}

/// The variables a stream block defines: with set, map, geo and split_clients, and by the named
/// captures of a regex in a map entry or in server_name.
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

/// The names of the named captures of a PCRE regex: (?<name>...), (?'name'...) and (?P<name>...).
pub(super) fn named_captures(regex: &str, out: &mut Vec<String>) {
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

/// The variables a stream block uses, with where, in the arguments that nginx 1.30.6 compiles
/// for variables: the complex values of set, map (its source and the values of its entries),
/// split_clients, return, pass, limit_conn_zone, hash, proxy_pass, proxy_bind, the proxy_ and
/// ssl_ certificates, proxy_ssl_name and the proxy rates; the source of geo; the path and the
/// if= condition of access_log; and the format of log_format.
fn stream_used<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, &'a str)>) {
    for d in block {
        let a = &d.args;
        let args: Vec<&str> = match d.name.as_str() {
            "set" => a.get(1).into_iter().map(String::as_str).collect(),
            "map" | "split_clients" | "return" | "pass" | "limit_conn_zone" | "hash" | "proxy_pass" | "ssl_certificate"
            | "ssl_certificate_key" | "proxy_ssl_certificate" | "proxy_ssl_certificate_key" | "proxy_ssl_name"
            | "proxy_upload_rate" | "proxy_download_rate" => a.first().into_iter().map(String::as_str).collect(),
            "proxy_bind" => a.first().filter(|v| *v != "off").into_iter().map(String::as_str).collect(),
            "geo" if a.len() == 2 => {
                // The source is a variable name after "$", as ngx_stream_geo_block takes it.
                if let Some(name) = a[0].strip_prefix('$') { out.push((name, &d.at)); }
                Vec::new()
            }
            "access_log" if a.first().is_some_and(|p| p != "off") => {
                let cond = a.iter().skip(2).filter_map(|v| v.strip_prefix("if="));
                std::iter::once(a[0].as_str()).chain(cond).collect()
            }
            "log_format" => a.iter().skip(1).filter(|v| !v.starts_with("escape=")).map(String::as_str).collect(),
            _ => Vec::new(),
        };
        for arg in args { script_variables(arg, &d.at, out); }
        match (d.name.as_str(), &d.block) {
            ("map", Some(entries)) => {
                for e in entries.iter().filter(|e| !matches!(e.name.as_str(), "hostnames" | "volatile" | "include")) {
                    if let Some(v) = e.args.first() { script_variables(v, &e.at, out); }
                }
            }
            (name, Some(inner)) if !DATA_BLOCKS.contains(&name) => stream_used(inner, out),
            _ => {}
        }
    }
}

/// The variable names in a value, as ngx_stream_script_compile reads them: "$" and then a name of
/// letters, digits and "_", or one in braces; "$1" to "$9" are captures, not variables.
fn script_variables<'a>(value: &'a str, at: &'a str, out: &mut Vec<(&'a str, &'a str)>) {
    let b = value.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' { i += 1; continue; }
        i += 1;
        if b.get(i).is_some_and(|c| (b'1'..=b'9').contains(c)) { i += 1; continue; }
        let bracket = b.get(i) == Some(&b'{');
        if bracket { i += 1; }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
        if i > start { out.push((&value[start..i], at)); }
        if bracket && b.get(i) == Some(&b'}') { i += 1; }
    }
}

pub(super) fn target_file(target: &crate::stream_proxy::Target) -> Option<Arc<crate::log::Log>> {
    match target { crate::stream_proxy::Target::File(f) => Some(f.clone()), crate::stream_proxy::Target::Path(_) => None }
}

pub(super) fn stream_unimplemented(at: &str, what: String) -> Result<(), String> {
    if crate::config::analyzing() { crate::config::note(at, what); Ok(()) } else { Err(format!("{what} in {at}")) }
}

pub(super) fn stream_reads(d: &Directive, ctx: u16) -> bool {
    DIRECTIVES.iter().any(|s| s.0 == d.name && s.1 & ctx != 0 && s.1 & (STREAM | SSRV) != 0)
}

pub(super) fn stream_peer(args: &[String]) -> Result<Result<(crate::stream_proxy::Peer, Resolving), String>, String> {
    let mut peer = crate::stream_proxy::Peer { name: args[0].clone(), addr: "0.0.0.0:0".parse().unwrap(), weight: 1, down: false, backup: false, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
    let (mut resolve, mut service) = (false, None);
    for a in &args[1..] {
        let (name, value) = a.split_once('=').unwrap_or((a, ""));
        let number = || value.parse::<u64>().map_err(|_| format!("invalid parameter \"{a}\""));
        match name {
            "weight" => peer.weight = number().ok().filter(|&w| w > 0).ok_or_else(|| format!("invalid parameter \"{a}\""))?,
            "max_fails" => peer.max_fails = number()?,
            "max_conns" => peer.max_conns = number()?,
            "fail_timeout" => peer.fail_timeout = seconds(value).map_err(|_| format!("invalid parameter \"{a}\""))?,
            "down" if value.is_empty() => peer.down = true,
            "backup" if value.is_empty() => peer.backup = true,
            "resolve" if value.is_empty() => resolve = true,
            "service" if a.contains('=') => {
                if value.is_empty() { return Err("service is empty".into()) }
                service = Some(value.to_string())
            }
            _ => return Err(format!("invalid parameter \"{a}\"")),
        }
    }
    if let Some(service) = service {
        let host = &args[0];
        if !resolve { return Err(format!("service upstream \"{host}\" requires \"resolve\" parameter")) }
        if host.parse::<SocketAddr>().is_ok() || !host.starts_with('[') && host.matches(':').count() == 1 { return Err(format!("service upstream \"{host}\" may not have port")) }
        if host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok() { return Err(format!("service upstream \"{host}\" requires domain name")) }
        let name = if service.starts_with('_') { format!("{service}.{host}") } else { format!("_{service}._tcp.{host}") };
        return Ok(Ok((peer, Some((host.clone(), 0, Some(name))))))
    }
    if resolve && args[0].parse::<SocketAddr>().is_err() && !args[0].starts_with("unix:") {
        let (host, port) = args[0].rsplit_once(':').filter(|(h, _)| !h.is_empty()).ok_or_else(|| format!("no port in upstream \"{}\"", args[0]))?;
        let port = port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("invalid port in upstream \"{}\"", args[0]))?;
        return Ok(Ok((peer, Some((host.to_string(), port, None)))))
    }
    match stream_upstream(&args[0]) {
        Ok(addr) => peer.addr = addr,
        Err(m) if m.contains("not implemented") => return Err(format!("no port in upstream \"{}\"", args[0])),
        Err(m) => return Err(m),
    }
    Ok(Ok((peer, None)))
}

pub(super) fn stream_upstream(arg: &str) -> Result<SocketAddr, String> {
    if let Some(path) = arg.strip_prefix("unix:").filter(|p| !p.contains('$')) { return Ok(crate::unix::addr(Path::new(path))) }
    if arg.contains('$') || arg.starts_with("unix:") { return Err(format!("\"proxy_pass\" to \"{arg}\" is not implemented by twinx")) }
    let port = arg.rsplit_once(':').filter(|(host, _)| !host.is_empty() && (!host.starts_with('[') || host.ends_with(']'))).map(|p| p.1);
    match port {
        Some(p) if p.parse::<u16>().is_ok_and(|p| p > 0) => arg.to_socket_addrs().ok().and_then(|mut a| a.next()).ok_or_else(|| format!("host not found in upstream \"{arg}\"")),
        Some(_) => Err(format!("invalid port in upstream \"{arg}\"")),
        None => Err(format!("\"proxy_pass\" to the upstream \"{arg}\" is not implemented by twinx")),
    }
}
