use std::borrow::Cow;
use std::cell::Cell;

use crate::conf::LevelOf;
use crate::conf::kind::Kind;
use crate::nginx_version::{before, since};
use crate::vars::{as_text, raw, text};

pub struct Head<'a> {
    pub method: &'a mut String,
    pub uri: &'a mut String,
    pub target: &'a mut String,
    pub line: &'a mut String,
    pub headers: &'a mut Vec<(String, String)>,
    pub host: &'a mut Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NameFlags {
    pub underscores: bool,
    pub ignore_invalid: bool,
}

impl NameFlags {
    pub fn of<K: Kind>(level: &LevelOf<K>) -> Self {
        Self { underscores: level.underscores_in_headers, ignore_invalid: level.ignore_invalid_headers }
    }
}

thread_local! {
    static SPARE: Cell<Vec<String>> = const { Cell::new(Vec::new()) };
}

const SPARE_TEXTS: usize = 128;
const MOST_SPARE_TEXTS: usize = 8192;

pub struct Spare(Vec<String>);

impl Spare {
    #[inline]
    pub fn keep(&mut self, mut text: String) {
        if self.0.len() >= MOST_SPARE_TEXTS || !(24..=256).contains(&text.capacity()) { return }
        text.clear();
        self.0.push(text);
    }
}

#[inline]
pub fn recycle(give: impl FnOnce(&mut Spare)) {
    let mut spare = Spare(SPARE.take());
    give(&mut spare);
    SPARE.set(spare.0);
}

pub fn trim_spare() {
    let mut spare = SPARE.take();
    spare.truncate(SPARE_TEXTS);
    spare.shrink_to_fit();
    SPARE.set(spare);
}

pub fn lent(text: &str) -> String {
    let mut spare = SPARE.take();
    let own = copy(&mut spare, text);
    SPARE.set(spare);
    own
}

fn copy(spare: &mut Vec<String>, text: &str) -> String {
    if text.is_empty() { return String::new() }
    let mut own = spare.pop().unwrap_or_else(|| String::with_capacity(text.len().max(24)));
    own.push_str(text);
    own
}

#[derive(Debug, Clone, Copy)]
pub struct Authority {
    pub at: usize,
    pub after_kept: bool,
    pub before_path: bool,
}

fn when_uri_read<'a>(authority: Option<Authority>, host: Option<&'a str>) -> Option<&'a str> {
    host.filter(|_| authority.is_some_and(|from| from.before_path))
}

struct Reading<'a, F> {
    flags_for: F,
    host: Option<&'a str>,
    in_line: bool,
    authority: Option<Authority>,
    known: Option<NameFlags>,
}

impl<'a, F: Fn(Option<&str>) -> NameFlags> Reading<'a, F> {
    fn new(flags_for: F, in_line: Option<&'a str>, authority: Option<Authority>) -> Self {
        Self { flags_for, host: in_line, in_line: in_line.is_some(), authority, known: None }
    }

    fn flags(&mut self, at: usize, kept: bool, authority: impl FnOnce() -> Option<&'a str>) -> NameFlags {
        if self.authority.is_some_and(|from| from.at <= at || from.after_kept && kept) {
            self.authority = None;
            self.host = authority();
            self.known = None;
        }
        *self.known.get_or_insert_with(|| (self.flags_for)(self.host))
    }

    fn read(&mut self, name: &str, value: &'a str) {
        if self.in_line || !name.eq_ignore_ascii_case("host") { return }
        self.host = Some(value);
        self.known = None;
    }
}

pub fn parse<K: Kind>(to: Head<'_>, head: &[u8], level: &LevelOf<K>, h2: bool) -> Result<(), u16> {
    parse_at_ends(to, head, &[], |_| level.merge_slashes, h2, None, |_| NameFlags::of(level))
}

pub fn parse_fields<'a>(to: Head<'_>, line: &str, fields: impl Iterator<Item = (&'a str, &'a str)> + Clone, merges_slashes: impl FnOnce(Option<&str>) -> bool, authority: Option<Authority>, flags_for: impl Fn(Option<&str>) -> NameFlags) -> Result<(), u16> {
    let mut spare = SPARE.take();
    *to.line = copy(&mut spare, line);
    let parsed = parse_with(to, &mut spare, |host| merges_slashes(when_uri_read(authority, host)), true, authority, |headers, spare, in_line| {
        let mut reading = Reading::new(flags_for, in_line, authority);
        let host = || fields.clone().find(|(name, _)| name.eq_ignore_ascii_case("host")).map(|(_, value)| value.trim_matches(' '));
        for (at, (name, value)) in fields.clone().enumerate() {
            let value = value.trim_matches(' ');
            if !name.bytes().all(|c| NAME[usize::from(c)]) {
                let flags = reading.flags(at, !headers.is_empty(), host);
                if flags.ignore_invalid && !valid_name(name, flags) { continue }
            }
            headers.push((copy(spare, name), copy(spare, value)));
            reading.read(name, value);
        }
        Ok(())
    });
    SPARE.set(spare);
    parsed
}

fn split_lines<'a>(text: &'a str, ends: &'a [u16]) -> impl Iterator<Item = &'a str> + Clone {
    let ends = &ends[..ends.partition_point(|&end| usize::from(end) <= text.len())];
    let rest = &text[ends.last().map_or(0, |&end| end.into())..];
    let mut from = 0;
    let noted = ends.iter().map(move |&end| &text[std::mem::replace(&mut from, end.into())..usize::from(end) - 1]);
    noted.chain(rest.split('\n'))
}

pub fn parse_at_ends(to: Head<'_>, head: &[u8], ends: &[u16], merges_slashes: impl FnOnce(Option<&str>) -> bool, h2: bool, authority: Option<Authority>, flags_for: impl Fn(Option<&str>) -> NameFlags) -> Result<(), u16> {
    let text = as_text(head);
    let ends = if matches!(text, Cow::Borrowed(_)) { ends } else { &[] };
    let mut lines = split_lines(&text, ends).map(|l| l.strip_suffix('\r').unwrap_or(l));
    let mut spare = SPARE.take();
    *to.line = copy(&mut spare, lines.next().unwrap_or_default());
    let parsed = parse_with(to, &mut spare, |host| merges_slashes(when_uri_read(authority, host)), h2, authority, |headers, spare, in_line| {
        let mut reading = Reading::new(flags_for, in_line, authority);
        let lines = lines.filter(|l| !l.is_empty());
        let host = || lines.clone().filter_map(|l| l.split_once(':')).find(|(name, _)| name.eq_ignore_ascii_case("host")).map(|(_, value)| value.trim_matches(' '));
        for (at, line) in lines.clone().enumerate() {
            let Some((name, value)) = header_line(line, || reading.flags(at, !headers.is_empty(), host))? else { continue };
            let value = value.trim_matches(' ');
            headers.push((copy(spare, name), copy(spare, value)));
            reading.read(name, value);
        }
        Ok(())
    });
    SPARE.set(spare);
    parsed
}

pub fn absolute_refused(line: &[u8], ended: bool) -> bool {
    let skip = |b: &[u8], allowed: fn(u8) -> bool| b.iter().take_while(|c| allowed(**c)).count();
    let method = skip(line, |c| c.is_ascii_uppercase() || c == b'_' || c == b'-');
    let spaces = skip(&line[method..], |c| c == b' ');
    let rest = &line[method + spaces..];
    if method == 0 || spaces == 0 || !rest.first().is_some_and(u8::is_ascii_alphabetic) { return false }
    if &line[..method] == b"CONNECT" && since("1.29") { return false }
    let mut rest = &rest[skip(rest, |c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))..];
    for mark in b"://" {
        match rest.split_first() {
            None => return ended,
            Some((c, after)) if c == mark => rest = after,
            Some(_) => return true,
        }
    }
    if rest.first() == Some(&b'[') {
        rest = &rest[1 + skip(&rest[1..], |c| c.is_ascii_alphanumeric() || b":-._~!$&'()*+,;=".contains(&c))..];
        match rest.split_first() {
            None => return ended,
            Some((b']', after)) => rest = after,
            Some(_) => return true,
        }
    } else {
        rest = &rest[skip(rest, |c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')..];
    }
    if let Some((b':', after)) = rest.split_first() { rest = &after[skip(after, |c| c.is_ascii_digit())..]; }
    match rest.first() {
        None => ended,
        Some(b'/' | b' ') => false,
        Some(b'?') => before("1.19"),
        Some(_) => true,
    }
}

fn plain_line(line: &str) -> Option<(&str, &str, &str)> {
    let (method, target) = line.strip_suffix(" HTTP/1.1")?.split_once(' ')?;
    (!method.is_empty() && !target.is_empty() && !target.as_bytes().contains(&b' ')).then_some((method, target, "HTTP/1.1"))
}

fn plain_path(target: &str) -> Option<usize> {
    let refused = |c: u8| c <= 0x20 || c == 0x7f || c == b'#';
    let mut before = 0;
    for (i, c) in target.bytes().enumerate() {
        match c {
            b'?' if i > 0 => return (!target.as_bytes()[i..].iter().any(|&c| refused(c))).then_some(i),
            b'%' => return None,
            b'/' | b'.' if before == b'/' => return None,
            _ if refused(c) || i == 0 && c != b'/' => return None,
            _ => before = c,
        }
    }
    (!target.is_empty()).then_some(target.len())
}

fn parse_with(to: Head<'_>, spare: &mut Vec<String>, merges_slashes: impl FnOnce(Option<&str>) -> bool, h2: bool, authority: Option<Authority>, read: impl FnOnce(&mut Vec<(String, String)>, &mut Vec<String>, Option<&str>) -> Result<(), u16>) -> Result<(), u16> {
    if to.line.starts_with([' ', '\t']) || !h2 && absolute_refused(to.line.as_bytes(), true) { return Err(400); }
    let mut words = to.line.split(' ').filter(|w| !w.is_empty());
    let (method, target, version) = if let Some(plain) = plain_line(to.line) { plain } else if before("1.21") { space_in_uri(&to.line).ok_or(400u16)? } else {
        match [(); 4].map(|()| words.next()) { [Some(m), Some(t), Some(v), None] => (m, t, v), [Some(m @ "GET"), Some(t), None, _] => (m, t, ""), _ => return Err(400) }
    };
    let connect = method == "CONNECT" && !h2 && since("1.29");
    *to.method = copy(spare, method);
    let valid_method = method.bytes().all(|c| c.is_ascii_uppercase() || c == b'_' || c == b'-');
    if !valid_method { return Err(400); }
    if !connect && !target.starts_with(|c: char| c == '/' || c.is_ascii_alphabetic()) { return Err(400); }
    if !(h2 && ["HTTP/2.0", "HTTP/3.0"].contains(&version) || version.is_empty()) { http_version(version)?; }
    let in_line = if connect { Some(target) } else if h2 || target.starts_with('/') { None } else {
        target.split_once("://").map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or_default())
    };
    read(to.headers, spare, in_line)?;
    const UNIQUE: &[&str] = &["if-modified-since", "if-unmodified-since", "if-match", "if-none-match", "content-length",
                              "content-range", "if-range", "transfer-encoding", "expect", "authorization", "proxy-authorization"];
    const PROXY_AUTHORIZATION: usize = UNIQUE.len() - 1;
    let mut seen = 0u16;
    let mut second = None;
    for (at, i) in to.headers.iter().enumerate().filter(|(_, (n, _))| matches!(n.len(), 6 | 8 | 13 | 14 | 17 | 19)).filter_map(|(at, (n, _))| Some((at, UNIQUE.iter().position(|u| n.eq_ignore_ascii_case(u))?))) {
        if seen & 1 << i != 0 {
            if i != PROXY_AUTHORIZATION { return Err(400); }
            if before("1.29") { continue }
            second = Some(at);
            break;
        }
        seen |= 1 << i;
    }
    let authority_read = |at: usize| authority.is_some_and(|from| from.after_kept || from.at <= at);
    let headers_read = match second { Some(at) if !authority_read(at) => &to.headers[..at], _ => &to.headers[..] };
    let mut hosts = headers_read.iter().filter(|(n, _)| n.eq_ignore_ascii_case("host")).map(|(_, v)| v);
    let host = hosts.next();
    if hosts.next().is_some() || (host.is_none() && second.is_none() && http11(&*to.line)) { return Err(400); }
    *to.host = match host {
        Some(h) => {
            let mut name = copy(spare, &h[..host_length(h).ok_or(400u16)?]);
            name.make_ascii_lowercase();
            Some(name)
        }
        None => None,
    };
    if connect {
        if target.starts_with('/') || !target.contains(':') || since("1.31") && target.ends_with(':') { return Err(400); }
        *to.host = Some(valid_host(target).ok_or(400u16)?);
        *to.uri = "/".to_string();
        *to.target = "/".to_string();
        if let Some(at) = second { to.headers.truncate(at + 1); return Err(400); }
        return Err(405);
    }
    let refused = if second.is_some() { Err(400) } else if method == "TRACE" || method == "CONNECT" && since("1.21") { Err(405) } else { Ok(()) };
    if let Some(end) = plain_path(target) {
        *to.target = copy(spare, target);
        *to.uri = copy(spare, &target[..end]);
        if let Some(at) = second { to.headers.truncate(at + 1); }
        return refused;
    }
    let controls_refused = since("1.21");
    if target.bytes().any(|c| c == 0 || c == b'\r' || controls_refused && (c < 0x20 || c == 0x7f)) { return Err(400); }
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
    let mut uri = Cow::Borrowed(path.split(['?', '#']).next().unwrap_or_default());
    let marks = |u: &str| u.bytes().fold((false, false, false, 0), |(p, s, d, b), c| (p || c == b'%', s || b == b'/' && c == b'/', d || b == b'/' && c == b'.', c));
    let (percent, mut slashes, mut dot, _) = marks(&uri);
    if percent { uri = decode(&uri).filter(|u| !u.contains('\0')).ok_or(400u16)?.into(); (_, slashes, dot, _) = marks(&uri); }
    if slashes && merges_slashes(to.host.as_deref()) { uri = merge_slashes(&uri).into(); }
    if dot { uri = dots(&uri).ok_or(400u16)?.into(); }
    *to.uri = uri.into_owned();
    *to.target = path;
    if let Some(at) = second { to.headers.truncate(at + 1); }
    refused
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

pub fn second_proxy_authorization<'a>(uri: &str, headers: &'a [(String, String)]) -> Option<[&'a (String, String); 2]> {
    let named = |h: &&(String, String)| h.0.eq_ignore_ascii_case("proxy-authorization");
    let (last, earlier) = headers.split_last()?;
    if uri.is_empty() || !named(&last) || before("1.29") { return None }
    Some([earlier.iter().find(named)?, last])
}

pub fn body_headers(method: &str, version: &str, headers: &[(String, String)]) -> Result<(), u16> {
    if !version.starts_with("HTTP/") { return Ok(()); }
    let (length, encoding) = (header(headers, "content-length"), header(headers, "transfer-encoding"));
    if length.is_some_and(|l| !l.bytes().all(|c| c.is_ascii_digit()) || l.parse::<i64>().is_err()) { return Err(400); }
    let encoding_unread = match version { "HTTP/3.0" => true, "HTTP/2.0" => since("1.28"), _ => false };
    if encoding.is_none() || encoding_unread || method == "TRACE" && before("1.21") { return Ok(()); }
    if before("1.21") { return if encoding.is_some_and(|e| e.eq_ignore_ascii_case("chunked")) { Ok(()) } else { Err(501) }; }
    if !["HTTP/2.0", "HTTP/3.0"].contains(&version) && http_version(version)? < (1, 1) { return Err(400); }
    if encoding.is_some_and(|e| !e.eq_ignore_ascii_case("chunked")) { return Err(501); }
    if length.is_some() { return Err(400); }
    Ok(())
}

pub fn connect_allowed(line: &str, headers: &[(String, String)]) -> Result<(), u16> {
    let version = line.trim_end_matches(' ').rsplit(' ').next().unwrap_or_default();
    body_headers("CONNECT", version, headers)?;
    if http_version(version)? != (1, 1) { return Err(405); }
    let (length, encoding) = (header(headers, "content-length"), header(headers, "transfer-encoding"));
    if encoding.is_some() || length.is_some_and(|l| l.bytes().any(|c| c != b'0')) { return Err(400); }
    Ok(())
}

pub fn authority(authority: Option<&str>, host: Option<&str>) -> Result<(), u16> {
    match (authority, host) {
        (None, None) => Err(400),
        (Some(a), Some(h)) if before("1.28") || a != h => Err(400),
        _ => Ok(()),
    }
}

pub fn h3_authority(authority: Option<&str>, host: Option<&str>) -> Result<(), u16> {
    let Some(server) = authority.or(host) else { return Err(400) };
    let server = valid_host(server).ok_or(400u16)?;
    match (authority, host) {
        (_, Some(h)) if before("1.28") => if h == server { Ok(()) } else { Err(400) },
        (Some(a), Some(h)) if a != h => Err(400),
        _ => Ok(()),
    }
}

pub fn h2_header(name: &str, value: &str, underscores: bool, ignore: bool) -> Result<bool, Option<u16>> {
    let controls_refused = since("1.21");
    let refused = |c: u8| c == 0 || c == b'\n' || c == b'\r' || c == b':' || controls_refused && (c <= 0x20 || c == 0x7f);
    if name.bytes().any(refused) || value.bytes().any(|c| c == 0 || c == b'\n' || c == b'\r') { return Err(since("1.23").then_some(400)) }
    let valid = name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_' && underscores);
    Ok(valid || !ignore)
}

pub fn h2_hop(headers: &[(String, String)]) -> Result<(), u16> {
    if before("1.31") { return Ok(()) }
    let named = |name: &'static str| headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v);
    if ["connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection"].into_iter().any(|n| named(n).next().is_some()) { return Err(400) }
    let mut te = named("te");
    match (te.next(), te.next()) {
        (Some(v), None) if !v.eq_ignore_ascii_case("trailers") => Err(400),
        (Some(_), Some(_)) => Err(400),
        _ => Ok(()),
    }
}

fn space_in_uri(line: &str) -> Option<(&str, &str, &str)> {
    let (method, rest) = line.trim_start_matches(' ').split_once(' ')?;
    let rest = rest.trim_start_matches(' ');
    let mut from = 0;
    let (target, after) = loop {
        let Some(p) = rest[from..].find(' ') else { break (rest, "") };
        let after = rest[from + p..].trim_start_matches(' ');
        if after.is_empty() || after.starts_with('H') { break (&rest[..from + p], after) }
        from = rest.len() - after.len();
    };
    let version = after.trim_end_matches(' ');
    if target.is_empty() || version.contains(' ') || version.is_empty() && method != "GET" { return None }
    Some((method, target, version))
}

fn valid_name(name: &str, flags: NameFlags) -> bool {
    name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || (c == b'_' && flags.underscores))
}

const NAME: [bool; 256] = {
    let mut name = [false; 256];
    let mut c = 0;
    while c < 256 {
        name[c] = (c as u8).is_ascii_alphanumeric() || c as u8 == b'-';
        c += 1;
    }
    name
};

fn header_line(line: &str, flags: impl FnOnce() -> NameFlags) -> Result<Option<(&str, &str)>, u16> {
    let named = line.bytes().take_while(|&c| NAME[usize::from(c)]).count();
    if named > 0 && line.as_bytes().get(named) == Some(&b':') {
        let value = &line[named + 1..];
        return if value.bytes().fold(false, |found, c| found | (c == b'\r') | (c == 0)) { Err(400) } else { Ok(Some((&line[..named], value))) };
    }
    let before_1_21 = before("1.21");
    let after = usize::from(before_1_21 && line.starts_with(':'));
    let (name, value) = match line[after..].find(':') { Some(i) => (&line[..after + i], &line[after + i + 1..]), None if before("1.31") => (line, ""), None => return Err(400) };
    let refused = |c: u8| if before_1_21 { c == 0 || c == b'\r' } else { c <= 0x20 || c == 0x7f };
    if name.is_empty() || name.bytes().any(refused) || value.bytes().any(|c| c == b'\r' || c == 0) { return Err(400); }
    let flags = flags();
    Ok((valid_name(name, flags) || !flags.ignore_invalid).then_some((name, value)))
}

pub fn http_version(version: &str) -> Result<(u32, u32), u16> {
    if version == "HTTP/1.1" { return Ok((1, 1)) }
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
    line.ends_with(" HTTP/1.1") || line.rsplit(' ').next().and_then(|v| http_version(v).ok()).is_some_and(|v| v.1 >= 1)
}

pub fn decode(s: &str) -> Option<String> {
    let (b, mut out, mut i) = (raw(s), Vec::with_capacity(s.len()), 0);
    let hex = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        out.push(if b[i] == b'%' { i += 2; hex(*b.get(i - 1)?)? << 4 | hex(*b.get(i)?)? } else { b[i] });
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
    host_length(h).map(|len| h[..len].to_ascii_lowercase())
}

fn host_length(h: &str) -> Option<usize> {
    let b = h.as_bytes();
    let (mut len, dot) = if since("1.29") { host_end(b)? } else { host_end_before_1_29(b)? };
    if len > 0 && dot == len - 1 { len -= 1; }
    (len > 0).then_some(len)
}

fn host_end(b: &[u8]) -> Option<(usize, usize)> {
    #[derive(PartialEq)]
    enum State { Start, Host, Literal, End, Port }
    let (mut len, mut dot, mut port, mut state) = (b.len(), b.len(), 0u32, State::Start);
    let allowed = |c: u8| c.is_ascii_alphanumeric() || b"-_~!$&'()*+,;=".contains(&c);
    for (i, &c) in b.iter().enumerate() {
        match state {
            State::Start if c == b'[' => state = State::Literal,
            State::Start | State::Host => {
                state = State::Host;
                match c {
                    b':' => { len = i; state = State::Port }
                    b'.' => { if dot.wrapping_add(1) == i { return None } dot = i }
                    b'%' => {}
                    _ if allowed(c) => {}
                    _ => return None,
                }
            }
            State::Literal => match c {
                b':' => {}
                b']' => { len = i + 1; state = State::End }
                b'.' => { if dot.wrapping_add(1) == i { return None } dot = i }
                _ if allowed(c) => {}
                _ => return None,
            },
            State::End if c == b':' => state = State::Port,
            State::Port if c.is_ascii_digit() => {
                port = port * 10 + u32::from(c - b'0');
                if port > 65535 { return None }
            }
            State::End | State::Port => return None,
        }
    }
    (state != State::Literal).then_some((len, dot))
}

fn host_end_before_1_29(b: &[u8]) -> Option<(usize, usize)> {
    #[derive(PartialEq)]
    enum State { Usual, Literal, Rest }
    let (mut len, mut dot, mut state) = (b.len(), b.len(), State::Usual);
    let controls_refused = since("1.21");
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'.' => { if dot.wrapping_add(1) == i { return None } dot = i }
            b':' if state == State::Usual => { len = i; state = State::Rest }
            b'[' if i == 0 => state = State::Literal,
            b']' if state == State::Literal => { len = i + 1; state = State::Rest }
            b'\0' | b'/' => return None,
            _ if (c <= 0x20 || c == 0x7f) && controls_refused => return None,
            _ => {}
        }
    }
    Some((len, dot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{NginxVersion, with};

    fn at<R>(minor: &str, f: impl FnOnce() -> R) -> R {
        with(Some(NginxVersion::find(minor).unwrap()), f)
    }

    #[test]
    fn host_control_bytes_refused_from_1_21() {
        for bad in ["a\x01b", "a b", "a\x7fb"] {
            assert_eq!(at("1.20", || valid_host(bad)), Some(bad.to_string()), "{bad:?}");
            assert_eq!(at("1.21", || valid_host(bad)), None, "{bad:?}");
        }
        assert_eq!(at("1.20", || valid_host("a\0b")), None);
        assert_eq!(at("1.20", || valid_host("a/b")), None);
        assert_eq!(at("1.20", || valid_host("a..b")), None);
    }

    #[test]
    fn host_grammar_and_port_checked_from_1_29() {
        for bad in ["u@a", "a?b", "a#b", "a\\b", "x[::1]", "[::1].", "a:1:2", "a:1.2", "a:123456", "a:65536", "a:x"] {
            assert!(at("1.28", || valid_host(bad)).is_some(), "{bad:?}");
            assert_eq!(at("1.29", || valid_host(bad)), None, "{bad:?}");
        }
        assert_eq!(at("1.28", || valid_host("[::1")), Some("[::1".into()));
        assert_eq!(at("1.29", || valid_host("[::1")), None);
        assert_eq!(at("1.28", || valid_host("A.b:99999")), Some("a.b".into()));
        assert_eq!(at("1.29", || valid_host("a:65535")), Some("a".into()));
        assert_eq!(at("1.29", || valid_host("A.b.:")), Some("a.b".into()));
        assert_eq!(at("1.29", || valid_host("[::1]:80")), Some("[::1]".into()));
        assert_eq!(at("1.29", || valid_host("a%2eb")), Some("a%2eb".into()));
        for minor in ["1.18", "1.28", "1.29"] {
            for bad in ["", ".", "a..", "a/b"] {
                assert_eq!(at(minor, || valid_host(bad)), None, "{minor} {bad:?}");
            }
        }
    }

    #[test]
    fn a_plain_path_has_nothing_to_decode_merge_or_refuse() {
        let alphabet = b"/.%#?a\x01 ";
        let mut plain = 0;
        for mut n in 0..alphabet.len().pow(5) {
            let mut target = String::new();
            while n > 0 { target.push(alphabet[n % alphabet.len()] as char); n /= alphabet.len(); }
            let Some(end) = plain_path(&target) else { continue };
            plain += 1;
            let path = &target[..end];
            assert!(!target.contains(['#', '\x01', ' ']) && Some(path) == target.split('?').next(), "{target:?}");
            assert_eq!((decode(path).as_deref(), merge_slashes(path).as_str(), dots(path).as_deref()), (Some(path), path, Some(path)), "{target:?}");
        }
        assert!(plain > 100);
        assert_eq!((plain_path("/a?b//%2"), plain_path("/a?b#"), plain_path("/a/"), plain_path("?a"), plain_path("")), (Some(2), None, Some(3), None, None));
    }

    #[test]
    fn a_plain_line_is_split_as_any_other() {
        for line in ["GET / HTTP/1.1", "GET  / HTTP/1.1", " GET / HTTP/1.1", "GET /  HTTP/1.1", "GET /a b HTTP/1.1", "GET HTTP/1.1", "GET / HTTP/1.1 ", " HTTP/1.1", "a / HTTP/1.1", "GET / HTTP/1.0"] {
            let Some(plain) = plain_line(line) else { continue };
            assert_eq!(space_in_uri(line), Some(plain), "{line:?}");
            assert_eq!(line.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>(), [plain.0, plain.1, plain.2], "{line:?}");
        }
        assert_eq!(plain_line("GET /a HTTP/1.1"), Some(("GET", "/a", "HTTP/1.1")));
    }

    #[test]
    fn texts_used_again_keep_nothing_of_the_request_before() {
        let read = |head: &[u8]| {
            let (mut method, mut uri, mut target, mut line, mut headers, mut host) = Default::default();
            let to = Head { method: &mut method, uri: &mut uri, target: &mut target, line: &mut line, headers: &mut headers, host: &mut host };
            let flags = NameFlags { underscores: false, ignore_invalid: true };
            let status = parse_at_ends(to, head, &[], |_| true, false, None, |_| flags);
            (status, [method, uri, target, line, host.unwrap_or_default()], headers)
        };
        let heads: [&[u8]; 6] = [b"DELETE /a/long/path/of/some/file?with=arguments HTTP/1.1\r\nHost: WWW.Example.com:80\r\nX-Long-Name: a long value\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nE:\r\n\r\n",
            b"GET /%61//b/../c?d HTTP/1.0\r\n\r\n", b"GET http://B/x HTTP/1.1\r\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nA b: c\r\n\r\n", b"TRACE / HTTP/1.1\r\nHost: a\r\n\r\n"];
        let fresh = heads.map(|head| { SPARE.take(); read(head) });
        assert_eq!(fresh[1], (Ok(()), ["GET", "/", "/", "GET / HTTP/1.1", "a"].map(String::from), vec![("Host".into(), "a".into()), ("E".into(), String::new())]));
        assert_eq!((&fresh[2].1[1], fresh[4].0, fresh[5].0), (&"/a/c".to_string(), Err(400), Err(405)));
        for _ in 0..2 {
            for (head, fresh) in heads.into_iter().zip(&fresh) {
                let again = read(head);
                assert_eq!(&again, fresh);
                recycle(|spare| again.1.into_iter().chain(again.2.into_iter().flat_map(|(n, v)| [n, v])).for_each(|text| spare.keep(text)));
            }
        }
    }

    #[test]
    fn spare_texts_grow_with_a_crowd_up_to_a_limit_and_are_given_back() {
        let count = || { let spare = SPARE.take(); let count = spare.len(); SPARE.set(spare); count };
        let crowd = |of: usize| { let texts: Vec<_> = (0..of).map(|_| lent("text")).collect(); recycle(|spare| texts.into_iter().for_each(|text| spare.keep(text))) };
        for of in [1000, 100, 1500] { crowd(of); }
        assert_eq!(count(), 1500);
        crowd(MOST_SPARE_TEXTS + 1);
        assert_eq!(count(), MOST_SPARE_TEXTS);
        trim_spare();
        assert_eq!(count(), SPARE_TEXTS);
    }

    #[test]
    fn characters_of_an_absolute_uri_are_checked_as_they_come() {
        for minor in ["1.18", "1.20", "1.22", "1.28", "1.30", "1.31"] {
            at(minor, || {
                for bad in ["ht!tp://a/", "ht_tp://a/", "http:/a", "http:a", "http /", "http://a_b/", "http://a*b/", "http://a%62/", "http://u@a/", "http://a#b", "http://a:8x/", "http://[::1/", "http://[::1]a/", "http://[a%b]/"] {
                    assert!(absolute_refused(format!("GET {bad}").as_bytes(), false), "{minor} {bad}");
                }
                for good in ["/a_b", "http://a/_", "h+t-t.p2://A-b.c/", "http://a:/", "http://a:80 HTTP/1.1", "http://[::1]:8/", "http://[v1.a_~!$&'()*+,;=]/", "http:///", "*"] {
                    assert!(!absolute_refused(format!("GET {good}").as_bytes(), true), "{minor} {good}");
                }
                for part in ["ht", "http:", "http://", "http://a", "http://[:", "http://[::1]", "http://a:8"] {
                    assert_eq!([false, true].map(|ended| absolute_refused(format!("GET {part}").as_bytes(), ended)), [false, true], "{minor} {part}");
                }
            });
        }
        for (minor, refused) in [("1.28", true), ("1.29", false)] {
            assert_eq!(at(minor, || absolute_refused(b"CONNECT a:80 HTTP/1.1", true)), refused, "{minor}");
        }
    }

    #[test]
    fn absolute_form_with_empty_path_and_query_accepted_from_1_19() {
        let run = || {
            let (mut method, mut uri, mut target, mut line, mut headers, mut host) = Default::default();
            let to = Head { method: &mut method, uri: &mut uri, target: &mut target, line: &mut line, headers: &mut headers, host: &mut host };
            let level = crate::conf::LevelOf::<crate::conf::kind::Plain>::default();
            parse(to, b"GET http://a?x HTTP/1.0\r\n\r\n", &level, false).map(|()| (uri, target, host))
        };
        assert_eq!(at("1.18", run), Err(400));
        assert_eq!(at("1.19", run), Ok(("/".to_string(), "/?x".to_string(), Some("a".to_string()))));
    }

    fn run(head: &[u8]) -> Result<Vec<(String, String)>, u16> {
        let (mut method, mut uri, mut target, mut line, mut headers, mut host) = Default::default();
        let to = Head { method: &mut method, uri: &mut uri, target: &mut target, line: &mut line, headers: &mut headers, host: &mut host };
        let level = crate::conf::LevelOf::<crate::conf::kind::Plain>::default();
        parse(to, head, &level, false).map(|()| headers)
    }

    #[test]
    fn connect_without_port_refused_from_1_31() {
        let head = b"CONNECT a: HTTP/1.1\r\nHost: a\r\n\r\n";
        for minor in ["1.29", "1.30"] {
            assert_eq!(at(minor, || run(head)), Err(405), "{minor}");
        }
        assert_eq!(at("1.31", || run(head)), Err(400));
        for minor in ["1.29", "1.30", "1.31"] {
            assert_eq!(at(minor, || run(b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n")), Err(405), "{minor}");
        }
    }

    #[test]
    fn connect_takes_the_host_of_its_line_and_the_uri_slash() {
        let connect = |target: &str| {
            let (mut method, mut uri, mut target_read, mut line, mut headers, mut host) = Default::default();
            let to = Head { method: &mut method, uri: &mut uri, target: &mut target_read, line: &mut line, headers: &mut headers, host: &mut host };
            let level = crate::conf::LevelOf::<crate::conf::kind::Plain>::default();
            let status = parse(to, format!("CONNECT {target} HTTP/1.1\r\nHost: b\r\n\r\n").as_bytes(), &level, false);
            (status, uri, target_read, host)
        };
        for minor in ["1.29", "1.30", "1.31"] {
            assert_eq!(at(minor, || connect("A.x:443")), (Err(405), "/".into(), "/".into(), Some("a.x".into())), "{minor}");
            for bad in ["a:x", "a:65536", "a..b:443", ":443"] { assert_eq!(at(minor, || connect(bad)).0, Err(400), "{minor} {bad}"); }
        }
    }

    #[test]
    fn an_allowed_connect_is_refused_with_a_body_or_another_version() {
        let allowed = |version: &str, headers: &[(&str, &str)]| connect_allowed(&format!("CONNECT a:443 HTTP/{version}"), &headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>());
        for (headers, at_1_1, at_1_0) in [
            (&[][..], Ok(()), Err(405)),
            (&[("Content-Length", "0")], Ok(()), Err(405)),
            (&[("content-length", "5")], Err(400), Err(405)),
            (&[("Content-Length", "x")], Err(400), Err(400)),
            (&[("Transfer-Encoding", "Chunked")], Err(400), Err(400)),
            (&[("Transfer-Encoding", "gzip")], Err(501), Err(400)),
            (&[("Transfer-Encoding", "chunked"), ("Content-Length", "0")], Err(400), Err(400)),
        ] {
            assert_eq!((allowed("1.1", headers), allowed("1.0", headers)), (at_1_1, at_1_0), "{headers:?}");
        }
        assert_eq!(allowed("1.2", &[]), Err(405));
        assert_eq!(allowed("1.1 ", &[]), Ok(()));
    }

    #[test]
    fn a_length_or_encoding_that_cannot_be_read_is_refused_at_every_minor() {
        let read = |minor: &str, method: &str, version: &str, headers: &[(&str, &str)]| {
            let headers = headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
            at(minor, || body_headers(method, version, &headers))
        };
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            let from = |m: &str| at(minor, || since(m));
            for (method, version) in [("TRACE", "HTTP/1.0"), ("TRACE", "HTTP/1.1"), ("TRACE", "HTTP/2.0"), ("TRACE", "HTTP/3.0")] {
                for bad in ["abc", "", "-1", "+1", "9223372036854775808"] {
                    assert_eq!(read(minor, method, version, &[("content-length", bad)]), Err(400), "{minor} {method} {version} {bad}");
                }
                for good in ["0", "5", "0005", "9223372036854775807"] {
                    assert_eq!(read(minor, method, version, &[("Content-Length", good)]), Ok(()), "{minor} {method} {version} {good}");
                }
                let reads = from("1.21") && match version { "HTTP/3.0" => false, "HTTP/2.0" => !from("1.28"), _ => true };
                let old = version == "HTTP/1.0";
                let expected = |status| if reads { Err(if old { 400 } else { status }) } else { Ok(()) };
                assert_eq!(read(minor, method, version, &[("Transfer-Encoding", "gzip")]), expected(501), "{minor} {method} {version}");
                assert_eq!(read(minor, method, version, &[("Transfer-Encoding", "chunked"), ("Content-Length", "5")]), expected(400), "{minor} {method} {version}");
                assert_eq!(read(minor, method, version, &[("Transfer-Encoding", "Chunked")]), if reads && old { Err(400) } else { Ok(()) }, "{minor} {method} {version}");
            }
        }
    }

    #[test]
    fn an_encoding_is_read_for_every_method_and_checked_against_length_and_version_from_1_21() {
        for v in crate::nginx_version::VERSIONS {
            let minor = v.minor;
            let new = at(minor, || since("1.21"));
            for method in ["GET", "HEAD", "POST", "FOO", "CONNECT"] {
                for version in ["HTTP/1.0", "HTTP/1.1"] {
                    let read = |headers: &[(&str, &str)]| {
                        let headers = headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
                        at(minor, || body_headers(method, version, &headers))
                    };
                    let old = version == "HTTP/1.0";
                    for bad in ["abc", "", "-1", "9223372036854775808"] {
                        assert_eq!(read(&[("Content-Length", bad)]), Err(400), "{minor} {method} {version} {bad}");
                        assert_eq!(read(&[("Content-Length", bad), ("Transfer-Encoding", "chunked")]), Err(400), "{minor} {method} {version} {bad}");
                    }
                    assert_eq!(read(&[("Content-Length", "5")]), Ok(()), "{minor} {method} {version}");
                    for unknown in ["gzip", "identity", ""] {
                        assert_eq!(read(&[("Transfer-Encoding", unknown)]), Err(if new && old { 400 } else { 501 }), "{minor} {method} {version} {unknown}");
                    }
                    assert_eq!(read(&[("Transfer-Encoding", "Chunked")]), if new && old { Err(400) } else { Ok(()) }, "{minor} {method} {version}");
                    assert_eq!(read(&[("Transfer-Encoding", "chunked"), ("Content-Length", "5")]), if new { Err(400) } else { Ok(()) }, "{minor} {method} {version}");
                }
            }
        }
        assert_eq!(body_headers("GET", "/", &[("Content-Length".into(), "abc".into())]), Ok(()));
    }

    #[test]
    fn header_name_flags_switch_on_the_line_after_host() {
        let strict = NameFlags { underscores: false, ignore_invalid: true };
        let names = |head: &[u8], first: NameFlags, then: NameFlags| {
            let (mut method, mut uri, mut target, mut line, mut headers, mut host) = Default::default();
            let to = Head { method: &mut method, uri: &mut uri, target: &mut target, line: &mut line, headers: &mut headers, host: &mut host };
            parse_at_ends(to, head, &[], |_| true, false, None, |h| if h == Some("a") { then } else { first }).unwrap();
            headers.into_iter().map(|(n, _)| n).collect::<Vec<_>>()
        };
        let head = b"GET / HTTP/1.1\r\nA_1: 1\r\nA.1: 1\r\nhost:  a \r\nB_1: 1\r\nB.1: 1\r\n\r\n";
        for minor in ["1.18", "1.31"] {
            at(minor, || {
                let underscores = NameFlags { underscores: true, ignore_invalid: true };
                let keeps = NameFlags { underscores: false, ignore_invalid: false };
                assert_eq!(names(head, strict, strict), ["host"], "{minor}");
                assert_eq!(names(head, strict, underscores), ["host", "B_1"], "{minor}");
                assert_eq!(names(head, strict, keeps), ["host", "B_1", "B.1"], "{minor}");
                assert_eq!(names(head, underscores, strict), ["A_1", "host"], "{minor}");
                assert_eq!(names(head, keeps, strict), ["A_1", "A.1", "host"], "{minor}");
            });
        }
    }

    fn run_h2(head: &[u8]) -> Result<String, u16> {
        let (mut method, mut uri, mut target, mut line, mut headers, mut host) = Default::default();
        let to = Head { method: &mut method, uri: &mut uri, target: &mut target, line: &mut line, headers: &mut headers, host: &mut host };
        let level = crate::conf::LevelOf::<crate::conf::kind::Plain>::default();
        parse(to, head, &level, true).map(|()| uri)
    }

    #[test]
    fn http2_connect_refused_from_1_21() {
        let head = b"CONNECT /x HTTP/2.0\r\nHost: a\r\n\r\n";
        for minor in ["1.18", "1.19", "1.20"] {
            assert_eq!(at(minor, || run_h2(head)), Ok("/x".to_string()), "{minor}");
        }
        for minor in ["1.21", "1.22", "1.28", "1.29", "1.31"] {
            assert_eq!(at(minor, || run_h2(head)), Err(405), "{minor}");
        }
        for minor in ["1.20", "1.21", "1.28", "1.31"] {
            for head in [&b"CONNECT a:443 HTTP/2.0\r\nHost: a\r\n\r\n"[..], b"CONNECT /../x HTTP/2.0\r\nHost: a\r\n\r\n"] { assert_eq!(at(minor, || run_h2(head)), Err(400), "{minor}"); }
        }
    }

    #[test]
    fn header_line_without_colon_refused_from_1_31() {
        let head = b"GET / HTTP/1.1\r\nHost: a\r\nX-Bare\r\n\r\n";
        for minor in ["1.18", "1.21", "1.30"] {
            assert_eq!(at(minor, || run(head)), Ok(vec![("Host".into(), "a".into()), ("X-Bare".into(), String::new())]), "{minor}");
        }
        assert_eq!(at("1.31", || run(head)), Err(400));
        assert_eq!(at("1.30", || run(b"GET / HTTP/1.1\r\nHost: a\r\nX Bare\r\n\r\n")), Err(400));
        for (line, name, value) in [("X Bare", "X Bare", ""), ("X Y: 1", "X Y", "1"), (" X: 1", " X", "1"), (":X: 1", ":X", "1"), (": 1", ": 1", "")] {
            let head = format!("GET / HTTP/1.1\r\nHost: a\r\n{line}\r\n\r\n");
            for minor in ["1.18", "1.20"] { assert_eq!(at(minor, || run(head.as_bytes())), Ok(vec![("Host".into(), "a".into()), (name.into(), value.into())]), "{minor} {head}") }
            for minor in ["1.21", "1.31"] { assert_eq!(at(minor, || run(head.as_bytes())), Err(400), "{minor} {head}") }
        }
        for minor in ["1.18", "1.30"] {
            assert_eq!(at(minor, || run(b"GET / HTTP/1.1\r\nHost\r\n\r\n")), Err(400), "{minor}");
        }
    }

    #[test]
    fn http2_authority_and_host_with_the_same_value_accepted_from_1_28() {
        for minor in ["1.18", "1.25", "1.27", "1.28", "1.31"] {
            assert_eq!(at(minor, || authority(None, None)), Err(400), "{minor}");
            assert_eq!(at(minor, || authority(Some("a"), None)), Ok(()), "{minor}");
            assert_eq!(at(minor, || authority(None, Some("a"))), Ok(()), "{minor}");
            assert_eq!(at(minor, || authority(Some("a"), Some("b"))), Err(400), "{minor}");
        }
        assert_eq!(at("1.27", || authority(Some("a"), Some("a"))), Err(400));
        assert_eq!(at("1.28", || authority(Some("a"), Some("a"))), Ok(()));
    }

    #[test]
    fn http3_host_is_compared_with_authority_as_sent_from_1_28_and_without_its_port_before() {
        for minor in ["1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"] {
            let check = |a: Option<&str>, h: Option<&str>| at(minor, || h3_authority(a, h));
            assert_eq!(check(None, None), Err(400), "{minor}");
            assert_eq!(check(Some(""), None), Err(400), "{minor}");
            assert_eq!(check(Some(""), Some("a")), Err(400), "{minor}");
            assert_eq!(check(Some("a"), Some("b")), Err(400), "{minor}");
            for ok in [(Some("a"), None), (None, Some("a")), (Some("a"), Some("a")), (Some("a:8080"), None), (Some("A"), None)] {
                assert_eq!(check(ok.0, ok.1), Ok(()), "{minor} {ok:?}");
            }
            assert_eq!(check(Some("a"), Some("a:8080")), Err(400), "{minor}");
            assert_eq!(check(Some("a:8080"), Some("a:8081")), Err(400), "{minor}");
        }
        for minor in ["1.25", "1.26", "1.27"] {
            for same in ["a:8080", "A", "a."] {
                assert_eq!(at(minor, || h3_authority(Some(same), Some(same))), Err(400), "{minor} {same}");
                assert_eq!(at(minor, || h3_authority(None, Some(same))), Err(400), "{minor} {same}");
                assert_eq!(at(minor, || h3_authority(Some(same), Some("a"))), Ok(()), "{minor} {same}");
            }
        }
        for minor in ["1.28", "1.29", "1.30", "1.31"] {
            for same in ["a:8080", "A", "a."] {
                assert_eq!(at(minor, || h3_authority(Some(same), Some(same))), Ok(()), "{minor} {same}");
                assert_eq!(at(minor, || h3_authority(None, Some(same))), Ok(()), "{minor} {same}");
                assert_eq!(at(minor, || h3_authority(Some(same), Some("a"))), Err(400), "{minor} {same}");
            }
        }
    }

    #[test]
    fn http2_header_names_with_control_characters_refused_from_1_21_with_400_from_1_23() {
        for minor in ["1.18", "1.20"] {
            assert_eq!(at(minor, || h2_header("x\u{1}y", "1", false, true)), Ok(false), "{minor}");
            assert_eq!(at(minor, || h2_header("x y", "1", false, false)), Ok(true), "{minor}");
            assert_eq!(at(minor, || h2_header("x\u{7f}", "1", false, false)), Ok(true), "{minor}");
        }
        for minor in ["1.21", "1.22"] {
            for name in ["x\u{1}y", "x y", "x\u{7f}", "x\u{0}"] {
                assert_eq!(at(minor, || h2_header(name, "1", false, true)), Err(None), "{minor} {name:?}");
            }
        }
        for minor in ["1.23", "1.24", "1.31"] {
            for name in ["x\u{1}y", "x y", "x\u{7f}", "x\u{0}", "a:b"] {
                assert_eq!(at(minor, || h2_header(name, "1", false, false)), Err(Some(400)), "{minor} {name:?}");
            }
            assert_eq!(at(minor, || h2_header("x", "a\u{0}b", false, true)), Err(Some(400)), "{minor}");
        }
        for minor in ["1.18", "1.22", "1.31"] {
            assert_eq!(at(minor, || h2_header("x-a1", "1", false, true)), Ok(true), "{minor}");
            assert_eq!(at(minor, || h2_header("x_a", "1", false, true)), Ok(false), "{minor}");
            assert_eq!(at(minor, || h2_header("x_a", "1", true, true)), Ok(true), "{minor}");
            assert_eq!(at(minor, || h2_header("x.a", "1", false, false)), Ok(true), "{minor}");
        }
        assert_eq!(at("1.18", || h2_header("a:b", "1", false, true)), Err(None));
    }

    #[test]
    fn http2_hop_by_hop_headers_refused_from_1_31() {
        let h = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
        let refused = [h(&[("connection", "close")]), h(&[("keep-alive", "1")]), h(&[("transfer-encoding", "chunked")]), h(&[("upgrade", "h2c")]),
                       h(&[("proxy-connection", "close")]), h(&[("te", "gzip")]), h(&[("te", "trailers, gzip")]), h(&[("te", "trailers"), ("TE", "trailers")])];
        for minor in ["1.18", "1.24", "1.30"] {
            for r in &refused { assert_eq!(at(minor, || h2_hop(r)), Ok(()), "{minor} {r:?}"); }
        }
        for minor in ["1.31"] {
            for r in &refused { assert_eq!(at(minor, || h2_hop(r)), Err(400), "{minor} {r:?}"); }
            for r in [h(&[]), h(&[("te", "trailers")]), h(&[("te", "Trailers")]), h(&[("x-connection", "close")])] {
                assert_eq!(at(minor, || h2_hop(&r)), Ok(()), "{minor} {r:?}");
            }
        }
    }

    #[test]
    fn space_in_uri_before_1_21() {
        assert_eq!(space_in_uri("GET /a b HTTP/1.1"), Some(("GET", "/a b", "HTTP/1.1")));
        assert_eq!(space_in_uri("GET /a  b"), Some(("GET", "/a  b", "")));
        assert_eq!(space_in_uri("GET /a HTTP/1.0"), Some(("GET", "/a", "HTTP/1.0")));
        assert_eq!(space_in_uri("GET /a Hb HTTP/1.1"), None);
        assert_eq!(space_in_uri("POST /a b"), None);
    }
}
