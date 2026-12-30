use std::cell::RefCell;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};

use crate::fastcgi::{BEGIN_REQUEST, PARAMS, record};
use crate::vars::{Evaluate, Files, Now, Part, Request, Sent, Template, Var};

const CACHE_HIDDEN: [&str; 6] = ["HTTP_IF_MODIFIED_SINCE", "HTTP_IF_UNMODIFIED_SINCE", "HTTP_IF_NONE_MATCH", "HTTP_IF_MATCH", "HTTP_RANGE", "HTTP_IF_RANGE"];
const FASTCGI_PAIRS: usize = 24;
const FASTCGI_CONTENT: usize = 32768;

pub type Set = [(String, Template, bool)];

pub struct Params<'a> {
    pub set: &'a Set,
    pub headers: bool,
    pub cached: bool,
    pub conditions: Vec<(&'static str, String)>,
}

#[derive(Clone, Copy)]
enum Form { Fastcgi, Uwsgi, Scgi }

#[derive(Clone, Copy)]
enum Name<'a> { Given(&'a str), Header(&'a str) }

fn upper(name: &[u8]) -> impl Iterator<Item = u8> {
    name.iter().map(|&c| if c == b'-' { b'_' } else { c.to_ascii_uppercase() })
}

fn same(a: &str, b: &str) -> bool { a.len() == b.len() && upper(a.as_bytes()).eq(upper(b.as_bytes())) }

fn names(param: &str, header: &str) -> bool {
    param.strip_prefix("HTTP_").is_some_and(|p| p.len() == header.len() && p.bytes().eq(upper(header.as_bytes())))
}

fn push_text(text: &str, out: &mut Vec<u8>) {
    if crate::vars::plain(text.as_bytes()) { out.extend_from_slice(text.as_bytes()) } else { out.extend(crate::vars::bytes(text)) }
}

fn put<'a>(texts: impl IntoIterator<Item = &'a str>, out: &mut Vec<u8>) -> bool {
    let start = out.len();
    for text in texts {
        if !crate::vars::plain(text.as_bytes()) { out.truncate(start); return false }
        out.extend_from_slice(text.as_bytes());
    }
    true
}

fn put_header(headers: &[(String, String)], name: &str, out: &mut Vec<u8>) -> bool {
    let sep = if name.eq_ignore_ascii_case("cookie") { "; " } else { ", " };
    put(crate::vars::named(headers, name).enumerate().flat_map(|(i, v)| [if i == 0 { "" } else { sep }, v]), out)
}

fn put_file(var: &Var, files: &Files, r: &Request, out: &mut Vec<u8>) -> bool {
    match var {
        Var::FastcgiScriptName => files.fastcgi_split(r, |script, index, _| put([script, index], out)),
        Var::FastcgiPathInfo => files.fastcgi_split(r, |_, _, info| put([info], out)),
        Var::DocumentRoot => files.fixed_root().is_some_and(|root| put([root], out)),
        _ => files.below_root(r).is_none_or(|rest| files.fixed_root().is_some_and(|root| put([root, rest], out))),
    }
}

fn put_ip(ip: IpAddr, kept: &RefCell<Option<(IpAddr, String)>>, out: &mut Vec<u8>) -> bool {
    let mut kept = kept.borrow_mut();
    if kept.as_ref().is_some_and(|k| k.0 != ip) { *kept = None; }
    out.extend_from_slice(kept.get_or_insert_with(|| (ip, ip.to_string())).1.as_bytes());
    true
}

fn push_direct(var: &Var, r: &Request, out: &mut Vec<u8>) -> bool {
    let port = |port: u16, out: &mut Vec<u8>| port == 0 || write!(out, "{port}").is_ok();
    let ip = |addr: &SocketAddr, i: usize, out: &mut Vec<u8>| !crate::unix::is(addr) && put_ip(addr.ip(), &r.shared.texts[i], out);
    let args = || r.from_args().and_then(|a| a.get(1..)).unwrap_or_default();
    let text = match var {
        Var::Uri | Var::RequestMethod if r.method.is_empty() => "",
        Var::Uri => &r.uri,
        Var::RequestMethod => &r.method,
        Var::Request => &r.line,
        Var::RequestUri => r.request_uri(),
        Var::Args => args(),
        Var::IsArgs => if args().is_empty() { "" } else { "?" },
        Var::NginxVersion => env!("CARGO_PKG_VERSION"),
        Var::Host => r.host.as_deref().unwrap_or(&r.server_name),
        Var::ServerName => &r.server_name,
        Var::ServerProtocol => r.line.split(' ').filter(|w| !w.is_empty()).nth(2).unwrap_or_default(),
        Var::Scheme => if r.ssl.is_some() { "https" } else { "http" },
        Var::Https => if r.ssl.is_some() { "on" } else { "" },
        Var::RemotePort => return port(r.client(var).port(), out),
        Var::ServerPort => return port(r.local.port(), out),
        Var::RemoteAddr => return ip(&r.client(var), 0, out),
        Var::ServerAddr => return ip(&r.local, 1, out),
        Var::Http(name) => return put_header(&r.headers, name, out),
        Var::ContentLength if crate::vars::named(&r.headers, "content-length").next().is_some() => return put_header(&r.headers, "content-length", out),
        Var::ContentLength => return r.read_length().is_none_or(|n| write!(out, "{n}").is_ok()),
        Var::DocumentRoot | Var::RequestFilename | Var::FastcgiScriptName | Var::FastcgiPathInfo => return r.shared.files.borrow().as_ref().is_none_or(|files| put_file(var, files, r, out)),
        Var::User(name) => return r.shared.vars.borrow().get(name).is_some_and(|v| put([v], out)),
        _ => return false,
    };
    put([text], out)
}

fn push_value(value: &Template, r: &Request, sent: &Sent, out: &mut Vec<u8>) {
    let now = Now::default();
    for part in &value.0 {
        match part {
            Part::Text(t) => push_text(t, out),
            Part::Var(v) if push_direct(v, r, out) => {}
            Part::Var(v) => match v.value(r, sent, &now) {
                Some(v) => out.extend_from_slice(&v),
                None => {}
            },
        }
    }
}

impl Form {
    fn pair(self, name: Name, skip_empty: bool, out: &mut Vec<u8>, value: impl FnOnce(&mut Vec<u8>)) {
        let start = out.len();
        let written = crate::vars::raw(match name { Name::Given(n) | Name::Header(n) => n });
        let len = written.len() + if matches!(name, Name::Header(_)) { 5 } else { 0 };
        let long = |n: usize| (n as u32 | 0x8000_0000).to_be_bytes();
        match self {
            Form::Fastcgi if len < 128 => out.extend_from_slice(&[len as u8, 0]),
            Form::Fastcgi => { out.extend_from_slice(&long(len)); out.push(0) }
            Form::Uwsgi => out.extend_from_slice(&(len as u16).to_le_bytes()),
            Form::Scgi => {}
        }
        let named = out.len();
        match name {
            Name::Given(_) => out.extend_from_slice(&written),
            Name::Header(_) => { out.extend_from_slice(b"HTTP_"); out.extend(upper(&written)) }
        }
        match self { Form::Fastcgi => {} Form::Uwsgi => out.extend_from_slice(&[0, 0]), Form::Scgi => out.push(0) }
        let at = out.len();
        value(out);
        let len = out.len() - at;
        if skip_empty && len == 0 { return out.truncate(start) }
        match self {
            Form::Fastcgi if len < 128 => out[named - 1] = len as u8,
            Form::Fastcgi => { out.splice(named - 1..named, long(len)); }
            Form::Uwsgi => out[at - 2..at].copy_from_slice(&(len as u16).to_le_bytes()),
            Form::Scgi => out.push(0),
        }
    }
}

impl Params<'_> {
    fn room(&self, r: &Request) -> usize {
        256 + 48 * self.set.len() + if self.headers { r.headers.iter().map(|(n, v)| n.len() + v.len() + 13).sum() } else { 0 }
    }

    fn write(&self, form: Form, r: &Request, sent: &Sent, out: &mut Vec<u8>) {
        let is_host = |n: &str| n.eq_ignore_ascii_case("HTTP_HOST");
        for (n, t, skip) in self.set {
            form.pair(Name::Given(n), *skip, out, |out| push_value(t, r, sent, out));
        }
        if !self.set.iter().any(|p| is_host(&p.0)) {
            let port = crate::vars::request_port(r);
            form.pair(Name::Given("HTTP_HOST"), true, out, |out| [r.host.as_deref().unwrap_or(&r.server_name), if port.is_empty() { "" } else { ":" }, port].iter().for_each(|t| push_text(t, out)));
        }
        if self.headers { self.write_headers(form, &r.headers, out) }
        for (n, v) in self.conditions.iter().filter(|(n, _)| !self.set.iter().any(|p| names(&p.0, n))) {
            form.pair(Name::Header(n), false, out, |out| push_text(v, out));
        }
    }

    fn write_headers(&self, form: Form, headers: &[(String, String)], out: &mut Vec<u8>) {
        let host = !self.set.iter().any(|p| p.0.eq_ignore_ascii_case("HTTP_HOST") && !p.0.starts_with("HTTP_"));
        let hidden = |n: &str| host && n.eq_ignore_ascii_case("host") || self.set.iter().any(|p| names(&p.0, n)) || self.cached && CACHE_HIDDEN.iter().any(|p| names(p, n));
        for (i, (n, v)) in headers.iter().enumerate() {
            if headers[..i].iter().any(|h| same(&h.0, n)) || hidden(n) { continue }
            form.pair(Name::Header(n), false, out, |out| {
                push_text(v, out);
                for (_, v) in headers[i + 1..].iter().filter(|h| same(&h.0, n)) {
                    out.extend_from_slice(if n.eq_ignore_ascii_case("cookie") { b"; " } else { b", " });
                    push_text(v, out);
                }
            });
        }
    }

    pub fn fastcgi(&self, out: &mut Vec<u8>, r: &Request, sent: &Sent, keep: bool, body: usize) {
        out.reserve_exact(self.room(r) + body + body / FASTCGI_CONTENT * 8);
        record(BEGIN_REQUEST, &[0, 1, u8::from(keep), 0, 0, 0, 0, 0], out);
        let start = out.len();
        out.extend_from_slice(&[1, PARAMS, 0, 1, 0, 0, 0, 0]);
        self.write(Form::Fastcgi, r, sent, out);
        let len = out.len() - FASTCGI_PAIRS;
        if len == 0 || len > FASTCGI_CONTENT {
            let pairs = out.split_off(FASTCGI_PAIRS);
            out.truncate(start);
            pairs.chunks(FASTCGI_CONTENT).for_each(|c| record(PARAMS, c, out));
        } else {
            let pad = (8 - len % 8) % 8;
            out[start + 4..start + 7].copy_from_slice(&[(len >> 8) as u8, len as u8, pad as u8]);
            out.resize(out.len() + pad, 0);
        }
        record(PARAMS, &[], out);
    }

    pub fn uwsgi(&self, r: &Request, sent: &Sent, [modifier1, modifier2]: [u8; 2], body: usize) -> Result<Vec<u8>, usize> {
        let mut out = Vec::with_capacity(self.room(r) + body);
        out.extend_from_slice(&[modifier1, 0, 0, modifier2]);
        self.write(Form::Uwsgi, r, sent, &mut out);
        let size = out.len() - 4;
        let len = u16::try_from(size).map_err(|_| size)?;
        out[1..3].copy_from_slice(&len.to_le_bytes());
        Ok(out)
    }

    pub fn scgi(&self, r: &Request, sent: &Sent, length: u64, body: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.room(r) + body);
        let _ = write!(out, "CONTENT_LENGTH\0{length}\0");
        self.write(Form::Scgi, r, sent, &mut out);
        let size = out.len();
        let _ = write!(out, "{size}:");
        let prefix = out.len() - size;
        out.rotate_right(prefix);
        out.push(b',');
        out
    }
}

#[derive(Debug)]
enum Bit { Text(Vec<u8>), Path, Index(Vec<u8>), Line, Target, Args, IsArgs, Host, ServerName, RemoteAddr, RemotePort, ServerAddr, ServerPort, Scheme, Https, Header(String) }

#[derive(Debug)]
enum Piece { Fixed(Vec<u8>), Pair(String, bool, Vec<Bit>) }

#[derive(Debug)]
pub struct Ready { pieces: Vec<Piece>, hides: Vec<String>, own_host: bool, headers: bool }

pub struct Line<'a> {
    pub path: &'a str,
    pub target: &'a [u8],
    pub line: &'a [u8],
    pub host: &'a str,
    pub server_name: &'a str,
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub texts: &'a crate::vars::Texts,
    pub tls: bool,
}

fn same_name(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && upper(a).eq(upper(b)) }

impl Line<'_> {
    fn args(&self) -> &[u8] { self.target.iter().position(|&c| c == b'?').map_or(&[], |at| &self.target[at + 1..]) }

    fn header(&self, name: &str, out: &mut Vec<u8>) {
        let start = self.headers.iter().position(|h| same_name(h.0, name.as_bytes()));
        if let Some(at) = start { self.joined(at, out) }
    }

    fn joined(&self, at: usize, out: &mut Vec<u8>) {
        let (name, value) = self.headers[at];
        out.extend_from_slice(value);
        for (_, value) in self.headers[at + 1..].iter().filter(|h| same_name(h.0, name)) {
            out.extend_from_slice(if name.eq_ignore_ascii_case(b"cookie") { b"; " } else { b", " });
            out.extend_from_slice(value);
        }
    }

    fn put(&self, bit: &Bit, out: &mut Vec<u8>) {
        let text: &[u8] = match bit {
            Bit::Text(text) => text,
            Bit::Path => self.path.as_bytes(),
            Bit::Index(index) => if self.path.ends_with('/') { index } else { b"" },
            Bit::Line => self.line,
            Bit::Target => self.target,
            Bit::Args => self.args(),
            Bit::IsArgs => if self.args().is_empty() { b"" } else { b"?" },
            Bit::Host => self.host.as_bytes(),
            Bit::ServerName => return push_text(self.server_name, out),
            Bit::Scheme => if self.tls { b"https" } else { b"http" },
            Bit::Https => if self.tls { b"on" } else { b"" },
            Bit::Header(name) => return self.header(name, out),
            Bit::RemotePort => { let _ = write!(out, "{}", self.peer.port()); return }
            Bit::ServerPort => { let _ = write!(out, "{}", self.local.port()); return }
            Bit::RemoteAddr => { put_ip(self.peer.ip(), &self.texts[0], out); return }
            Bit::ServerAddr => { put_ip(self.local.ip(), &self.texts[1], out); return }
        };
        out.extend_from_slice(text);
    }
}

fn bits(value: &Template, files: &Files, out: &mut Vec<Bit>) -> Option<()> {
    let text = |t: &str| { let mut to = Vec::new(); push_text(t, &mut to); Bit::Text(to) };
    let root = || files.fixed_root().filter(|r| crate::vars::plain(r.as_bytes())).map(text);
    for part in &value.0 {
        let bit = match part {
            Part::Text(t) => text(t),
            Part::Var(var) => match var {
                Var::Uri => Bit::Path,
                Var::RequestMethod => text("GET"),
                Var::Request => Bit::Line,
                Var::RequestUri => Bit::Target,
                Var::Args => Bit::Args,
                Var::IsArgs => Bit::IsArgs,
                Var::NginxVersion => text(env!("CARGO_PKG_VERSION")),
                Var::Host => Bit::Host,
                Var::ServerName => Bit::ServerName,
                Var::ServerProtocol => text("HTTP/1.1"),
                Var::Scheme => Bit::Scheme,
                Var::Https => Bit::Https,
                Var::ContentLength => continue,
                Var::RemoteAddr => Bit::RemoteAddr,
                Var::RemotePort => Bit::RemotePort,
                Var::ServerAddr => Bit::ServerAddr,
                Var::ServerPort => Bit::ServerPort,
                Var::Http(name) => Bit::Header(name.to_string()),
                Var::DocumentRoot => root()?,
                Var::RequestFilename if files.alias.is_none() => { out.push(root()?); Bit::Path }
                Var::FastcgiScriptName if files.fastcgi_split.is_none() => { out.push(Bit::Path); Bit::Index(crate::vars::bytes(files.fastcgi_index.as_deref().unwrap_or_default()).into()) }
                Var::FastcgiPathInfo if files.fastcgi_split.is_none() => continue,
                _ => return None,
            },
        };
        out.push(bit);
    }
    Some(())
}

impl Ready {
    pub fn of(set: &Set, files: &Files, headers: bool) -> Option<Ready> {
        let is_host = |n: &str| n.eq_ignore_ascii_case("HTTP_HOST");
        if set.iter().any(|p| is_host(&p.0) && !p.0.starts_with("HTTP_")) { return None }
        let mut pieces = Vec::new();
        for (name, value, skip) in set {
            let mut parts = Vec::new();
            bits(value, files, &mut parts)?;
            if !parts.iter().all(|b| matches!(b, Bit::Text(_))) { pieces.push(Piece::Pair(name.clone(), *skip, parts)); continue }
            if !matches!(pieces.last(), Some(Piece::Fixed(_))) { pieces.push(Piece::Fixed(Vec::new())); }
            let Some(Piece::Fixed(out)) = pieces.last_mut() else { return None };
            Form::Fastcgi.pair(Name::Given(name), *skip, out, |out| parts.iter().for_each(|b| if let Bit::Text(t) = b { out.extend_from_slice(t) }));
        }
        let hides = set.iter().filter_map(|p| p.0.strip_prefix("HTTP_")).map(String::from).collect();
        Some(Ready { pieces, hides, own_host: set.iter().any(|p| is_host(&p.0)), headers })
    }

    pub fn write(&self, line: &Line, out: &mut Vec<u8>) -> Option<()> {
        record(BEGIN_REQUEST, &[0, 1, 1, 0, 0, 0, 0, 0], out);
        out.extend_from_slice(&[1, PARAMS, 0, 1, 0, 0, 0, 0]);
        for piece in &self.pieces {
            match piece {
                Piece::Fixed(text) => out.extend_from_slice(text),
                Piece::Pair(name, skip, parts) => Form::Fastcgi.pair(Name::Given(name), *skip, out, |out| parts.iter().for_each(|b| line.put(b, out))),
            }
        }
        if !self.own_host { Form::Fastcgi.pair(Name::Given("HTTP_HOST"), true, out, |out| line.header("host", out)); }
        for (at, (name, _)) in line.headers.iter().enumerate().filter(|_| self.headers) {
            if line.headers[..at].iter().any(|h| same_name(h.0, name)) || name.eq_ignore_ascii_case(b"host") || self.hides.iter().any(|h| h.len() == name.len() && h.bytes().eq(upper(name))) { continue }
            Form::Fastcgi.pair(Name::Header(std::str::from_utf8(name).ok()?), false, out, |out| line.joined(at, out));
        }
        let len = out.len() - FASTCGI_PAIRS;
        if len == 0 || len > FASTCGI_CONTENT { return None }
        let pad = (8 - len % 8) % 8;
        out[20..23].copy_from_slice(&[(len >> 8) as u8, len as u8, pad as u8]);
        out.resize(out.len() + pad, 0);
        record(PARAMS, &[], out);
        crate::fastcgi::stdin(&[], true, out);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fastcgi::{STDIN, stdin, whole};
    use crate::vars::Render;

    type Pairs = Vec<(String, Vec<u8>)>;

    fn header_params(headers: &[(String, String)], hidden: &[&str]) -> Vec<(String, Vec<u8>)> {
        let mut params: Vec<(String, Vec<u8>)> = Vec::new();
        for (n, v) in headers {
            let name = format!("HTTP_{}", n.to_ascii_uppercase().replace('-', "_"));
            if hidden.contains(&name.as_str()) { continue }
            match params.iter_mut().find(|p| p.0 == name) {
                Some(p) => { p.1.extend_from_slice(if name == "HTTP_COOKIE" { b"; " } else { b", " }); p.1.extend(crate::vars::bytes(v)) }
                None => params.push((name, crate::vars::bytes(v))),
            }
        }
        params
    }

    fn own_params(set: &[(String, Template, bool)], r: &Request, sent: &Sent) -> Vec<(String, Vec<u8>)> {
        let is_host = |n: &str| n.eq_ignore_ascii_case("HTTP_HOST");
        let given = set.iter().map(|(n, t, skip)| (n.clone(), crate::vars::bytes(&t.render(r, sent)), *skip));
        let mut own: Vec<_> = given.filter(|p| !(p.2 && p.1.is_empty())).map(|p| (p.0, p.1)).collect();
        if !set.iter().any(|p| is_host(&p.0)) {
            let port = crate::vars::request_port(r);
            let host = [r.host.as_deref().unwrap_or(&r.server_name), if port.is_empty() { "" } else { ":" }, port].concat();
            if !host.is_empty() { own.push(("HTTP_HOST".into(), crate::vars::bytes(&host))) }
        }
        own
    }

    fn hidden_params(set: &[(String, Template, bool)], cached: bool) -> Vec<&str> {
        let mut hidden: Vec<&str> = set.iter().map(|p| p.0.as_str()).collect();
        if !set.iter().any(|p| p.0.eq_ignore_ascii_case("HTTP_HOST") && !p.0.starts_with("HTTP_")) { hidden.push("HTTP_HOST") }
        if cached { hidden.extend(CACHE_HIDDEN) }
        hidden
    }

    fn old_length(n: usize, out: &mut Vec<u8>) {
        if n < 128 { out.push(n as u8) } else { out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes()) }
    }

    fn old_fastcgi(params: &Pairs, keep: bool) -> Vec<u8> {
        let mut out = Vec::new();
        record(BEGIN_REQUEST, &[0, 1, u8::from(keep), 0, 0, 0, 0, 0], &mut out);
        let mut pairs = Vec::new();
        for (name, value) in params {
            old_length(name.len(), &mut pairs);
            old_length(value.len(), &mut pairs);
            pairs.extend_from_slice(name.as_bytes());
            pairs.extend_from_slice(value);
        }
        pairs.chunks(32768).for_each(|c| record(PARAMS, c, &mut out));
        record(PARAMS, &[], &mut out);
        out
    }

    fn old_params(p: &Params, r: &Request, sent: &Sent) -> Pairs {
        let mut params = own_params(p.set, r, sent);
        if p.headers { params.extend(header_params(&r.headers, &hidden_params(p.set, p.cached))) }
        let asked = p.conditions.iter().map(|(n, v)| (format!("HTTP_{}", n.to_ascii_uppercase().replace('-', "_")), crate::vars::bytes(v)));
        params.extend(asked.filter(|(n, _)| !p.set.iter().any(|p| p.0 == *n)));
        params
    }

    fn packet(params: &[(String, Vec<u8>)], [modifier1, modifier2]: [u8; 2]) -> Result<Vec<u8>, usize> {
        let size: usize = params.iter().map(|(n, v)| 4 + n.len() + v.len()).sum();
        let len = u16::try_from(size).map_err(|_| size)?;
        let mut out = Vec::with_capacity(4 + size);
        out.push(modifier1);
        out.extend_from_slice(&len.to_le_bytes());
        out.push(modifier2);
        for (n, v) in params {
            let (Ok(nl), Ok(vl)) = (u16::try_from(n.len()), u16::try_from(v.len())) else { return Err(size) };
            out.extend_from_slice(&nl.to_le_bytes());
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(&vl.to_le_bytes());
            out.extend_from_slice(v);
        }
        Ok(out)
    }

    fn netstring(length: u64, params: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut headers = format!("CONTENT_LENGTH\0{length}\0").into_bytes();
        for (n, v) in params {
            headers.extend_from_slice(n.as_bytes());
            headers.push(0);
            headers.extend_from_slice(v);
            headers.push(0);
        }
        let mut out = format!("{}:", headers.len()).into_bytes();
        out.extend(headers);
        out.push(b',');
        out
    }

    fn params(set: &Set) -> Params<'_> { Params { set, headers: true, cached: false, conditions: Vec::new() } }

    fn set(name: &str, value: &str, skip: bool) -> (String, Template, bool) { twinx_engine::conf::backends::param(name, Template::parse(value).unwrap(), skip) }

    fn asked(p: &Params, r: &Request, sent: &Sent, keep: bool, body: usize) -> Vec<u8> {
        let mut out = Vec::new();
        p.fastcgi(&mut out, r, sent, keep, body);
        out
    }

    fn h(n: &str, v: &str) -> (String, String) { (n.into(), v.into()) }

    fn check(p: &Params, r: &Request) {
        let sent = Sent { proxy_host: Some(crate::vars::ProxyHost { host: "up:81".into(), ..Default::default() }), ..Sent::default() };
        let old = old_params(p, r, &sent);
        for keep in [false, true] { assert!(asked(p, r, &sent, keep, 0) == old_fastcgi(&old, keep), "{old:?}"); }
        assert!(p.uwsgi(r, &sent, [5, 1], 0) == packet(&old, [5, 1]), "{old:?}");
        for length in [0, 12345] { assert!(p.scgi(r, &sent, length, 0) == netstring(length, &old), "{old:?}"); }
    }

    fn requests() -> Vec<Request> {
        let mut all = Vec::new();
        for (host, headers) in [
            (None, vec![]),
            (Some("example.com"), vec![h("Host", "EXAMPLE.com:81"), h("Cookie", "a"), h("X-Foo", "1"), h("cookie", "b"), h("X_FOO", ""), h("If-Range", "x"), h("Range", "bytes=0-1"), h("x-foo", "3"), h("Empty", "")]),
            (Some("h"), vec![h("Content-Type", "text/\u{e9}"), h("X-Raw", "\u{10FFE9}\u{10FF80}\u{10ABCD}"), h("x-raw", "z"), h("Name-\u{e9}", "v"), h(&"N".repeat(122), "a"), h(&"M".repeat(123), &"v".repeat(127)), h("L", &"v".repeat(128)), h("X-Joined", &"j".repeat(100)), h("X-Joined", &"k".repeat(100))]),
            (Some("h"), vec![h("Big", &"v".repeat(40000))]),
            (Some("h"), vec![h("Big", &"v".repeat(40000)), h("More", &"w".repeat(30000))]),
        ] {
            for (method, line, target) in [("GET", "GET /a?b=c&none= HTTP/1.1", "/a?b=c&none="), ("", "", ""), ("POST", "POST http://x:82/\u{10FFE9}? HTTP/1.0", "/\u{10FFE9}?")] {
                let mut r = crate::vars::tests::request();
                (r.method, r.line, r.target, r.uri) = (method.into(), line.into(), target.into(), target.split('?').next().unwrap().into());
                (r.host, r.headers) = (host.map(String::from), headers.clone().into());
                all.push(r);
            }
        }
        all
    }

    #[test]
    fn the_bytes_are_those_of_the_old_way() {
        let long = "n".repeat(200);
        let sets = [
            vec![],
            vec![set("QUERY_STRING", "$query_string", false), set("CONTENT_TYPE", "$content_type", false), set("CONTENT_LENGTH", "$content_length", true), set("HTTPS", "$https", true), set("PORTS", "$remote_port-$server_port", false), set("GATEWAY_INTERFACE", "CGI/1.1", false), set("REDIRECT_STATUS", "200", false)],
            vec![set("A", "$request_method $uri $request_uri $request $host $server_name $server_protocol $scheme$is_args$args", false), set("A", "again", true), set(&long, &"v".repeat(300), false), set("\u{e9}", "\u{e9}\u{10FFE9}", false), set("RAW", "$http_x_raw", true), set("P", "$proxy_host", false)],
            vec![set("HTTP_X_FOO", "own", false), set("HTTP_COOKIE", "", true), set("http_empty", "x", false), set("HTTP_IF_NONE_MATCH", "", false)],
            vec![set("HTTP_HOST", "", false)],
            vec![set("HTTP_HOST", "$arg_none", true)],
            vec![set("HTTP_HOST", "$arg_none", false)],
            vec![set("Http_Host", "", false)],
        ];
        for r in &requests() {
            for set in &sets {
                for (headers, cached) in [(true, false), (true, true), (false, false)] {
                    for conditions in [vec![], vec![("If-Modified-Since", "Mon".to_string()), ("If-None-Match", "\"\u{10FFE9}\"".to_string())]] {
                        check(&Params { set, headers, cached, conditions }, r);
                    }
                }
            }
        }
    }

    #[test]
    fn variables_written_directly_have_their_usual_value() {
        for r in &requests() {
            for name in ["uri", "request_method", "request", "request_uri", "args", "host", "server_name", "server_protocol", "scheme", "https", "remote_port", "server_port", "is_args", "nginx_version", "remote_addr", "server_addr", "http_x_foo", "http_cookie", "http_x_raw", "http_none", "http_empty", "content_type", "content_length", "document_root", "request_filename", "fastcgi_script_name", "fastcgi_path_info"] {
                let t = Template::parse(&format!("${name}")).unwrap();
                let mut out = Vec::new();
                push_value(&t, r, &Sent::default(), &mut out);
                assert_eq!(out, crate::vars::bytes(&t.render(r, &Sent::default())), "{name}");
            }
        }
    }

    #[test]
    fn files_lengths_and_set_variables_have_their_usual_value() {
        let t = |v: &str| Some(Template::parse(v).unwrap());
        let split = |re: &str| twinx_engine::pattern::Regex::new(re, false).ok();
        let all = [
            Files { root: "/r".into(), fastcgi_index: Some("index.php".into()), ..Files::default() },
            Files { root: "/\u{10FFE9}".into(), fastcgi_split: split(r"^(.+\.php)(/.*)$"), fastcgi_index: Some("i\u{10FFE9}".into()), ..Files::default() },
            Files { root: "/r".into(), root_vars: t("/r/$host"), fastcgi_split: split(r"^(/a/)(.*)$"), fastcgi_index: Some("i".into()), ..Files::default() },
            Files { alias: Some("/al/".into()), alias_len: Some(3), ..Files::default() },
            Files { alias: Some("/al".into()), alias_len: Some(100), ..Files::default() },
            Files { alias: Some("/al".into()), ..Files::default() },
            Files { alias: Some("/al".into()), alias_vars: t("$host/x"), alias_len: Some(1), ..Files::default() },
        ];
        let same = |r: &Request, name: &str| {
            let t = Template { 0: vec![Part::Var(Var::named(name).unwrap_or(Var::User(name.into())))] };
            let mut out = b"before".to_vec();
            push_value(&t, r, &Sent::default(), &mut out);
            assert_eq!(out[6..], crate::vars::bytes(&t.render(r, &Sent::default())), "{name} {}", r.uri);
        };
        for files in all {
            for uri in ["/", "/a/", "/a/b.php/info", "/a/\u{10FFE9}.php/\u{10FFE9}", "/a.php"] {
                for rewritten in [false, true] {
                    let mut r = crate::vars::tests::request();
                    r.uri = uri.into();
                    r.shared.rewritten.set(rewritten);
                    *r.shared.files.borrow_mut() = Some(files.clone());
                    ["document_root", "request_filename", "fastcgi_script_name", "fastcgi_path_info"].iter().for_each(|name| same(&r, name));
                }
            }
        }
        let mut r = crate::vars::tests::request();
        (r.peer, r.local) = (std::cell::Cell::new("[::1]:5".parse().unwrap()), "[::ffff:1.2.3.4]:80".parse().unwrap());
        r.set_var("mine", "value".into());
        r.set_var("raw", "a\u{10FFE9}".into());
        r.body = b"12345".to_vec().into();
        r.headers = vec![h("Transfer-Encoding", "chunked")].into();
        ["remote_addr", "server_addr", "mine", "raw", "missing", "content_length"].iter().for_each(|name| same(&r, name));
        r.shared.body_read.set(true);
        same(&r, "content_length");
        r.headers.push(h("Content-Length", "7"));
        same(&r, "content_length");
        r.peer.set(SocketAddr::V6(std::net::SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, 0, 0, 0)));
        r.shared.client[0].set(None);
        same(&r, "remote_addr");
    }

    #[test]
    fn lengths_and_records_around_their_limits() {
        let mut r = crate::vars::tests::request();
        (r.host, r.server_name) = (None, "".into());
        for n in [0, 1, 127, 128, 32758, 32759, 32760, 32761, 32768, 65530, 65531, 65535, 70000] {
            r.headers = vec![h("X", &"v".repeat(n))].into();
            check(&params(&[]), &r);
        }
        r.headers.clear();
        assert_eq!(asked(&params(&[]), &r, &Sent::default(), true, 0), [1, BEGIN_REQUEST, 0, 1, 0, 8, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, PARAMS, 0, 1, 0, 0, 0, 0]);
        assert_eq!(params(&[]).uwsgi(&r, &Sent::default(), [0, 0], 0), Ok(vec![0, 0, 0, 0]));
        assert_eq!(params(&[]).scgi(&r, &Sent::default(), 0, 0), b"17:CONTENT_LENGTH\x000\x00,");
        let big = [set("A", &"x".repeat(70000), false)];
        assert_eq!(params(&big).uwsgi(&r, &Sent::default(), [0, 0], 0), Err(70005));
        let two = [set("A", "bc", false), set("QUERY_STRING", "", false)];
        assert_eq!(params(&two).uwsgi(&r, &Sent::default(), [5, 1], 0).unwrap(), b"\x05\x17\x00\x01\x01\x00A\x02\x00bc\x0c\x00QUERY_STRING\x00\x00");
        let four = [set("SCGI", "1", false), set("HTTP_X", "", false), set("HTTP_Y", "$arg_none", false), set("HTTP_", "", false)];
        assert_eq!(params(&four).scgi(&r, &Sent::default(), 12, 0), b"40:CONTENT_LENGTH\x0012\x00SCGI\x001\x00HTTP_Y\x00\x00HTTP_\x00\x00,");
    }

    #[test]
    fn records_are_padded_to_eight() {
        let mut r = crate::vars::tests::request();
        (r.host, r.headers) = (Some("localhost".into()), Vec::new().into());
        r.line = "GET / HTTP/1.0".into();
        let mut req = asked(&params(&[]), &r, &Sent::default(), false, 3);
        stdin(b"abc", true, &mut req);
        let (kind, content, total) = whole(&req).unwrap();
        assert_eq!((kind, &req[content], total), (BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0][..], 16));
        let (kind, content, total) = whole(&req[16..]).unwrap();
        assert_eq!((kind, &req[16..][content]), (PARAMS, &b"\x09\x09HTTP_HOSTlocalhost"[..]));
        assert_eq!(total, 8 + 20 + 4);
        assert_eq!(req.len() % 8, 0);
        assert_eq!(&req[req.len() - 8..], &[1, STDIN, 0, 1, 0, 0, 0, 0]);
        assert!(whole(&req[..10]).is_none());
        assert!(whole(&req[..3]).is_none());
    }

    #[test]
    fn header_params_join_repeated_headers() {
        let h = |n: &str, v: &str| (n.to_string(), v.to_string());
        let headers = [h("Cookie", "a"), h("X-Foo", "1"), h("cookie", "b"), h("X-Blah", "x"), h("x-foo", "2"), h("Cookie", "c")];
        let p = |n: &str, v: &str| (n.to_string(), v.as_bytes().to_vec());
        assert_eq!(header_params(&headers, &["HTTP_X_BLAH"]), [p("HTTP_COOKIE", "a; b; c"), p("HTTP_X_FOO", "1, 2")]);
        assert_eq!(header_params(&[h("If-Range", "x"), h("X-Blah", "y")], &CACHE_HIDDEN), [p("HTTP_X_BLAH", "y")]);
    }

    #[test]
    fn the_text_of_an_address_is_kept_until_the_address_changes() {
        let kept = RefCell::new(None);
        for ip in ["127.0.0.1", "127.0.0.1", "192.0.2.10", "2001:db8::1", "127.0.0.1"] {
            let mut out = b"=".to_vec();
            assert!(put_ip(ip.parse().unwrap(), &kept, &mut out));
            assert_eq!(out, format!("={ip}").into_bytes());
            assert_eq!(kept.borrow().as_ref().unwrap().1, ip);
        }
    }

    #[test]
    fn own_params_end_with_the_default_host() {
        let p = |n: &str, v: &str| (n.to_string(), v.as_bytes().to_vec());
        let own = |s: &[(String, Template, bool)], r: &Request| own_params(s, r, &Sent::default());
        let mut r = crate::vars::tests::request();
        (r.server_name, r.host) = ("name".into(), None);
        r.headers.retain(|h| !h.0.eq_ignore_ascii_case("host"));
        assert_eq!(own(&[set("A", "1", false)], &r), [p("A", "1"), p("HTTP_HOST", "name")]);
        r.host = Some("example.com".into());
        r.headers.push(("Host".into(), "EXAMPLE.com:81".into()));
        assert_eq!(own(&[], &r), [p("HTTP_HOST", "example.com:81")]);
        assert_eq!(own(&[set("HTTP_HOST", "own", false)], &r), [p("HTTP_HOST", "own")]);
        assert_eq!(own(&[set("Http_Host", "own", false)], &r), [p("Http_Host", "own")]);
        assert_eq!(own(&[set("HTTP_HOST", "", false)], &r), []);
        assert_eq!(own(&[set("HTTP_HOST", "$arg_none", false)], &r), [p("HTTP_HOST", "")]);
        assert_eq!(own(&[set("HTTP_HOST", "$arg_none", true)], &r), []);
        (r.server_name, r.host) = ("".into(), None);
        r.headers.pop();
        assert_eq!(own(&[], &r), []);
        assert_eq!(hidden_params(&[], false), ["HTTP_HOST"]);
        assert_eq!(hidden_params(&[set("Http_Host", "own", false)], false), ["Http_Host"]);
    }
}
