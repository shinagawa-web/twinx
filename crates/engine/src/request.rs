use std::borrow::Cow;

use crate::conf::LevelOf;
use crate::conf::kind::Kind;
use crate::vars::text;

pub struct Head<'a> {
    pub method: &'a mut String,
    pub uri: &'a mut String,
    pub target: &'a mut String,
    pub line: &'a mut String,
    pub headers: &'a mut Vec<(String, String)>,
    pub host: &'a mut Option<String>,
}

pub fn parse<K: Kind>(to: Head<'_>, head: &[u8], level: &LevelOf<K>, h2: bool) -> Result<(), u16> {
    let text = std::str::from_utf8(head).map_or_else(|_| Cow::Owned(text(head)), Cow::Borrowed);
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    *to.line = lines.next().unwrap_or_default().to_string();
    let mut words = to.line.split(' ').filter(|w| !w.is_empty());
    let (method, target, version) = match [(); 4].map(|()| words.next()) { [Some(m), Some(t), Some(v), None] => (m, t, v), [Some(m @ "GET"), Some(t), None, _] => (m, t, ""), _ => return Err(400) };
    *to.method = method.to_string();
    let valid_method = method.bytes().all(|c| c.is_ascii_uppercase() || c == b'_' || c == b'-');
    if !valid_method { return Err(400); }
    if method != "CONNECT" && !target.starts_with(|c: char| c == '/' || c.is_ascii_alphabetic()) { return Err(400); }
    if !(h2 && ["HTTP/2.0", "HTTP/3.0"].contains(&version) || version.is_empty()) { http_version(version)?; }
    for line in lines.filter(|l| !l.is_empty()) {
        let Some((name, value)) = header_line(line, level)? else { continue };
        to.headers.push((name.to_string(), value.trim_matches(' ').to_string()));
    }
    const UNIQUE: &[&str] = &["if-modified-since", "if-unmodified-since", "if-match", "if-none-match", "content-length",
                              "content-range", "if-range", "transfer-encoding", "expect", "authorization"];
    let mut seen = 0u16;
    for i in to.headers.iter().filter_map(|(n, _)| UNIQUE.iter().position(|u| n.eq_ignore_ascii_case(u))) {
        if seen & 1 << i != 0 { return Err(400); }
        seen |= 1 << i;
    }
    let mut hosts = to.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("host")).map(|(_, v)| v);
    let host = hosts.next();
    if hosts.next().is_some() || (host.is_none() && http11(&*to.line)) { return Err(400); }
    *to.host = host.map(|h| valid_host(h).ok_or(400u16)).transpose()?;
    if method == "CONNECT" { return Err(if !h2 && (target.starts_with('/') || !target.contains(':')) { 400 } else { 405 }); }
    if target.bytes().any(|c| c < 0x20 || c == 0x7f) { return Err(400); }
    let target = target.split('#').next().unwrap_or_default();
    if h2 && !target.starts_with('/') { return Err(400); }
    let path = match (!target.starts_with('/')).then(|| target.split_once("://")).flatten() {
        Some((_, rest)) => {
            let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
            *to.host = Some(valid_host(authority).ok_or(400u16)?);
            if path.starts_with('/') { path.to_string() } else { format!("/{path}") }
        }
        _ => target.to_string(),
    };
    if !path.starts_with('/') { return Err(400); }
    let mut uri = Cow::Borrowed(path.split('?').next().unwrap_or_default());
    let marks = |u: &str| u.bytes().fold((false, false, false, 0), |(p, s, d, b), c| (p || c == b'%', s || b == b'/' && c == b'/', d || b == b'/' && c == b'.', c));
    let (percent, mut slashes, mut dot, _) = marks(&uri);
    if percent { uri = decode(&uri).filter(|u| !u.contains('\0')).ok_or(400u16)?.into(); (_, slashes, dot, _) = marks(&uri); }
    if level.merge_slashes && slashes { uri = merge_slashes(&uri).into(); }
    if dot { uri = dots(&uri).ok_or(400u16)?.into(); }
    *to.uri = uri.into_owned();
    *to.target = path;
    if method == "TRACE" { return Err(405); }
    Ok(())
}

fn header_line<'a, K: Kind>(line: &'a str, level: &LevelOf<K>) -> Result<Option<(&'a str, &'a str)>, u16> {
    let (name, value) = line.split_once(':').ok_or(400u16)?;
    if name.is_empty() || name.bytes().any(|c| c <= 0x20 || c == 0x7f) || value.bytes().any(|c| c == b'\r' || c == 0) { return Err(400); }
    let valid = name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || (c == b'_' && level.underscores_in_headers));
    Ok((valid || !level.ignore_invalid_headers).then_some((name, value)))
}

pub fn http_version(version: &str) -> Result<(u32, u32), u16> {
    let v = version.strip_prefix("HTTP/").ok_or(400u16)?.as_bytes();
    if !matches!(v.first(), Some(b'1'..=b'9')) { return Err(400) }
    let mut major = 0;
    let mut i = 0;
    while let Some(c) = v.get(i).filter(|c| c.is_ascii_digit()) {
        major = major * 10 + u32::from(c - b'0');
        if major > 1 { return Err(505) }
        i += 1;
    }
    let minor = v.get(i).filter(|c| **c == b'.').map(|_| &v[i + 1..]).ok_or(400u16)?;
    let minor = (!minor.is_empty() && minor.iter().all(u8::is_ascii_digit)).then(|| std::str::from_utf8(minor).ok()?.parse::<u32>().ok().filter(|n| *n <= 99)).flatten().ok_or(400u16)?;
    Ok((major, minor))
}

pub fn http11(line: &str) -> bool {
    line.rsplit(' ').next().and_then(|v| http_version(v).ok()).is_some_and(|v| v.1 >= 1)
}

pub fn decode(s: &str) -> Option<String> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        let hex = |h: &str| h.bytes().all(|c| c.is_ascii_hexdigit()).then(|| u8::from_str_radix(h, 16).ok()).flatten();
        out.push(if b[i] == b'%' { i += 2; hex(s.get(i - 1..i + 1)?)? } else { b[i] });
        i += 1;
    }
    Some(text(&out))
}

pub fn merge_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() { if c != '/' || !out.ends_with('/') { out.push(c); } }
    out
}

pub fn dots(path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    let mut out = Vec::new();
    for (i, s) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        match *s {
            "." => {}
            ".." => drop(out.pop()?),
            _ => { out.push(*s); continue }
        }
        if last { out.push(""); }
    }
    Some(format!("/{}", out.join("/")))
}

pub fn valid_host(h: &str) -> Option<String> {
    let (host, port) = if h.starts_with('[') { h.split_at(h.find(']')? + 1) } else { h.split_at(h.find(':').unwrap_or(h.len())) };
    let port = if port.is_empty() { "" } else { port.strip_prefix(':')? };
    let port_ok = port.is_empty() || (port.len() <= 5 && port.bytes().all(|c| c.is_ascii_digit()) && port.parse::<u32>().ok()? <= 65535);
    let literal = host.starts_with('[');
    let bad = |c: u8| c <= 0x20 || c == 0x7f || b"/\\@?#".contains(&c) || (!literal && (c == b'[' || c == b']'));
    let ok = port_ok && !host.bytes().any(bad) && !host.contains("..") && !host.ends_with("].");
    let host = host.strip_suffix('.').unwrap_or(host);
    let ok = ok && !host.is_empty();
    ok.then(|| host.to_ascii_lowercase())
}
