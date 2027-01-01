use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use crate::backtrack::Steps;
use crate::conf::OpOf;
use crate::conf::kind::{Kind, Plain};
use crate::conf::LevelOf;
use crate::pattern::{BytesCaptures, BytesRegex, Captures, Failed, Regex};
use crate::rewrite::{Condition, Flag, Rewrite};
use crate::vars::{Part, Template, Var, bytes, push_text, raw, text};
use crate::written::Written;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Known(Vec<u8>),
    NotFound,
    Unknown,
}

pub trait Values {
    fn value(&self, var: &Var) -> Value;
    fn evaluated(&self, var: &Var) -> Value { self.value(var) }
    fn put(&self, _: &Var, _: &mut String) -> bool { false }
}

pub trait Env: Values {
    fn set_var(&mut self, name: &str, value: Value);
    fn set_text(&mut self, name: &str, value: String) { self.set_var(name, Value::Known(bytes(&value))) }
    fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>);
    fn located(&mut self, re: &BytesRegex, caps: &BytesCaptures) { self.set_captures(caps.named(re)) }
    fn matched(&mut self, re: &Regex, caps: &Captures) {
        let at = |i: usize| bytes(&caps.get(i));
        let mut captures: Vec<(String, Vec<u8>)> = (0..caps.count()).map(|i| (i.to_string(), at(i))).collect();
        captures.extend(re.names().enumerate().filter_map(|(i, name)| Some((name?.to_string(), at(i)))));
        self.set_captures(captures);
    }
    fn matches(&mut self, re: &Regex, steps: &Steps) -> Result<bool, Failed> {
        let uri = self.uri().into_owned();
        let caps = re.captures(&uri, steps)?;
        match &caps { Some(caps) => self.matched(re, caps), None => self.clear_captures() }
        Ok(caps.is_some())
    }
    fn clear_captures(&mut self);
    fn redirect(&mut self, uri: String, target: String);
    fn set_method(&mut self, method: &str);
    fn set_internal(&mut self);
    fn internal(&self) -> bool;
    fn file(&self, path: &str, op: char) -> Option<bool>;
    fn tested(&self, path: &str, op: char) -> Option<bool> { self.file(path, op) }
    fn searched(&self, _: &std::path::Path) -> bool { self.file("/", 'e').is_some() }
    fn picked(&mut self, uri: String, target: String) { self.redirect(uri, target) }
    fn denied(&self) -> bool { false }
    fn access(&self) -> Vec<String> { Vec::new() }
    fn rewritten(&self) -> bool { false }
    fn searching(&mut self) {}
    fn log(&mut self, severity: &str, message: &str);
    fn uri(&self) -> Cow<'_, str>;
    fn request_uri(&self) -> Cow<'_, str>;
    fn args(&self) -> Cow<'_, str>;
}

pub trait At<'l, K: Kind>: Env {
    fn enter(&mut self, level: &'l LevelOf<K>);
}

pub trait Scripted: Kind + Sized {
    fn passes(level: &LevelOf<Self>) -> bool;
}

impl Scripted for Plain {
    fn passes(level: &LevelOf<Plain>) -> bool { level.proxy_id.is_some() }
}

pub struct Script<'a, K: Kind> {
    pub level: &'a LevelOf<K>,
    pub changed: bool,
    pub moved: bool,
    pub proxied: bool,
    pub said: Option<Vec<String>>,
    pub is_args: bool,
}

impl<'a, K: Scripted> Script<'a, K> {
    pub fn new(level: &'a LevelOf<K>, said: bool) -> Self {
        Script { level, changed: false, moved: false, proxied: K::passes(level), said: said.then(Vec::new), is_args: false }
    }
}

#[derive(Debug, PartialEq)]
pub enum Stop<'a> {
    No,
    Yes,
    Return(u16, &'a Template),
    Redirect(u16, String),
    Fail,
}

pub fn run<'l, K: Scripted, E: At<'l, K>>(env: &mut E, ops: &'l [OpOf<K>], s: &mut Script<'l, K>, steps: &Steps) -> Stop<'l> {
    for op in ops {
        let rw = match op {
            OpOf::Set(name, value) if s.is_args && crate::nginx_version::before("1.30") => { let v = stale_args(value, &*env); store(env, name, v); continue }
            OpOf::Set(name, value) => { assign(env, name, value); continue }
            OpOf::If(cond, body, level, written) => {
                match holds(env, cond, steps) {
                    Ok(Some(true)) => {}
                    Ok(Some(false)) => continue,
                    Ok(None) => {
                        if let Some(said) = &mut s.said { said.push(format!("if {} unevaluated {}", written.at, written.value)) }
                        continue
                    }
                    Err(failed) => { env.log("alert", &failed.0); return Stop::Fail }
                }
                if let Some(said) = &mut s.said { said.push(format!("if {} {}", written.at, written.value)) }
                s.level = level;
                env.enter(level);
                s.proxied |= K::passes(level);
                match run(env, body, s, steps) { Stop::No => continue, stop => return stop }
            }
            OpOf::Return(code, text, Written { value, at }) => {
                if let Some(said) = &mut s.said {
                    let shown = render(text, &*env);
                    said.push(match shown.known() {
                        None => format!("return {at} unevaluated {value}"),
                        Some("") => format!("return {at} {code}"),
                        Some(shown) => format!("return {at} {code} {shown}"),
                    });
                }
                return Stop::Return(*code, text);
            }
            OpOf::Break => { s.changed = false; return Stop::Yes }
            OpOf::Rewrite(rw) => rw,
        };
        let logged = s.level.rewrite_log;
        let matched = match env.matches(&rw.regex, steps) {
            Ok(matched) => matched,
            Err(failed) => { env.log("alert", &failed.0); return Stop::Fail }
        };
        if logged {
            let msg = format!("\"{}\" {} \"{}\"", rw.regex.as_str(), if matched { "matches" } else { "does not match" }, env.uri());
            env.log("notice", &msg);
        }
        if !matched { continue }
        let known = s.said.is_none() || render(&rw.url, &*env).unknown.is_empty();
        let (mut target, mut at) = replacement(rw, &env.request_uri(), |v, out| { render_var(v, &*env, out); });
        s.is_args |= at.is_some();
        if rw.redirect {
            let mut new = unescape_redirect(&target[..at.unwrap_or(target.len())]);
            if let Some(at) = &mut at { new.push_str(&target[*at..]); *at = new.len() - (target.len() - *at); }
            target = new;
        }
        let end = at.unwrap_or(target.len());
        let old = env.args();
        let old = old.get(1..).unwrap_or_default();
        if rw.add_args && !old.is_empty() {
            target.reserve(old.len() + 1);
            target.push(if at.is_some() { '&' } else { '?' });
            target.push_str(old);
        } else if at.is_none() && !rw.redirect && !old.is_empty() {
            target.push('?');
        }
        if let Some(said) = &mut s.said {
            let flag = match (rw.redirect, rw.flag) {
                (true, _) if rw.status == 301 => "permanent", (true, _) => "redirect",
                (_, Flag::Last) => "last", (_, Flag::Break) => "break", (_, Flag::Next) => "no flag",
            };
            said.push(match known {
                true => format!("rewrite {} {} -> {target} ({flag})", rw.written.at, env.uri()),
                false => format!("rewrite {} unevaluated {}", rw.written.at, rw.written.value),
            });
        }
        if rw.redirect {
            if logged { env.log("notice", &format!("rewritten redirect: \"{target}\"")); }
            return Stop::Redirect(rw.status, target);
        }
        if logged { env.log("notice", &format!("rewritten data: \"{}\", args: \"{}\"", &target[..end], target.get(end + 1..).unwrap_or_default())); }
        if end == 0 { env.log("error", "the rewritten URI has a zero length"); return Stop::Fail }
        env.redirect(target[..end].to_string(), target);
        env.set_internal();
        (s.changed, s.moved) = (rw.flag != Flag::Break, true);
        if rw.flag != Flag::Next { return Stop::Yes }
    }
    Stop::No
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Rendered {
    pub text: String,
    pub unknown: Vec<Var>,
}

impl Rendered {
    pub fn known(&self) -> Option<&str> {
        self.unknown.is_empty().then_some(self.text.as_str())
    }
}

pub fn render(t: &Template, env: &impl Values) -> Rendered {
    let mut out = Rendered::default();
    for part in &t.0 {
        match part {
            Part::Text(s) => out.text.push_str(s),
            Part::Var(v) => if !render_var(v, env, &mut out.text) { out.unknown.push(v.clone()) },
        }
    }
    out
}

fn render_var(v: &Var, env: &impl Values, out: &mut String) -> bool {
    if env.put(v, out) { return true }
    match env.value(v) {
        Value::Known(b) => push_text(out, b),
        Value::NotFound => {}
        Value::Unknown => return false,
    }
    true
}

pub fn named<'a>(headers: &'a [(String, String)], name: &str) -> impl Iterator<Item = &'a str> {
    let same = |n: &str| n.len() == name.len() && n.bytes().zip(name.bytes()).all(|(a, b)| a.eq_ignore_ascii_case(&b) || a == b'_' && b == b'-');
    headers.iter().filter(move |(n, _)| same(n)).map(|(_, v)| v.as_str())
}

pub fn joined(headers: &[(String, String)], name: &str, sep: &str) -> Option<String> {
    joined_or_only(headers, name, sep).map(Cow::into_owned)
}

pub fn joined_or_only<'a>(headers: &'a [(String, String)], name: &str, sep: &str) -> Option<Cow<'a, str>> {
    let mut values = named(headers, name);
    let mut all = Cow::Borrowed(values.next()?);
    values.for_each(|value| { let all = all.to_mut(); all.push_str(sep); all.push_str(value) });
    Some(all)
}

pub fn cookie(headers: &[(String, String)], name: &str) -> Option<String> {
    for (_, line) in headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("cookie")) {
        let (b, mut at) = (line.as_bytes(), 0);
        while at < b.len() {
            if b[at..].len() >= name.len() && b[at..at + name.len()].eq_ignore_ascii_case(name.as_bytes()) {
                at += name.len();
                while b.get(at) == Some(&b' ') { at += 1; }
                if b.get(at) == Some(&b'=') {
                    at += 1;
                    while b.get(at) == Some(&b' ') { at += 1; }
                    let end = b[at..].iter().position(|&c| c == b';').map_or(b.len(), |i| at + i);
                    return Some(String::from_utf8_lossy(&b[at..end]).into_owned());
                }
                at += 1;
            }
            while at < b.len() && { at += 1; b[at - 1] != b';' } {}
            while b.get(at) == Some(&b' ') { at += 1; }
        }
    }
    None
}

pub fn replacement(rw: &Rewrite, request_uri: &str, put: impl Fn(&Var, &mut String)) -> (String, Option<usize>) {
    let quoted = request_uri.split(['?', '#']).next().unwrap_or_default().contains(['%', '+']);
    let (mut target, mut at) = (String::new(), None);
    for part in &rw.url.0 {
        match part {
            Part::Text(t) => {
                if at.is_none() { at = t.find('?').map(|i| target.len() + i); }
                target.push_str(t);
            }
            Part::Var(v) => {
                let from = target.len();
                put(v, &mut target);
                if quoted && is_capture(v) && (at.is_some() || rw.redirect) && !target.as_bytes()[from..].iter().all(|&c| plain_in_args(c)) {
                    let value = target.split_off(from);
                    escape_into(&mut target, &value, plain_in_args);
                }
            }
        }
    }
    (target, at)
}

pub fn raw_args(target: &str) -> Option<core::ops::Range<usize>> {
    let end = target.find('#').unwrap_or(target.len());
    Some(target[..end].find('?')?..end)
}

fn is_capture(v: &Var) -> bool {
    matches!(v, Var::User(n) if n.bytes().all(|c| c.is_ascii_digit()))
}

pub fn stale_args(t: &Template, env: &impl Env) -> Rendered {
    let quoted = env.request_uri().split(['?', '#']).next().unwrap_or_default().contains(['%', '+']);
    let plain = render(t, env);
    if !quoted || !plain.unknown.is_empty() || !t.0.iter().any(|p| matches!(p, Part::Var(v) if is_capture(v))) { return plain }
    let escaped: String = t.0.iter().map(|p| {
        let one = render(&Template::new(vec![p.clone()]), env).text;
        if matches!(p, Part::Var(v) if is_capture(v)) { escape_args(&one) } else { one }
    }).collect();
    let mut b = bytes(&escaped);
    b.truncate(bytes(&plain.text).len());
    Rendered { text: text(&b), unknown: vec![] }
}

fn plain_in_args(c: u8) -> bool { c > 0x20 && c < 0x7f && !b"\"#%&+;<>?\\^`{|}".contains(&c) }

fn plain_in_uri(c: u8) -> bool { c > 0x20 && c < 0x7f && !b"\"#%<>?\\^`{|}".contains(&c) }

pub fn escape_args(s: &str) -> String { escaped(s, plain_in_args) }

pub fn has_escape(target: &str) -> bool { target[..target.find(['?', '#']).unwrap_or(target.len())].contains('%') }

pub fn escape_uri(s: &str) -> String { escaped(s, plain_in_uri) }

fn escaped(s: &str, plain: fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(s.len());
    escape_into(&mut out, s, plain);
    out
}

fn escape_into(out: &mut String, s: &str, plain: fn(u8) -> bool) {
    let hex = |n: u8| char::from(b"0123456789ABCDEF"[usize::from(n)]);
    for &c in raw(s).iter() {
        if plain(c) { out.push(char::from(c)) } else { out.extend(['%', hex(c >> 4), hex(c & 15)]) }
    }
}

pub fn unescape_redirect(url: &str) -> String {
    let (b, mut out, mut i) = (raw(url), Vec::new(), 0);
    let hex = |at: usize| b.get(at).and_then(|&c| (c as char).to_digit(16)).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'?' { break; }
        if b[i] != b'%' { out.push(b[i]); i += 1; continue; }
        let (c, n) = match (hex(i + 1), hex(i + 2)) { (Some(h), Some(l)) => (Some(h << 4 | l), 3), (Some(_), None) => (None, 3), (None, _) => (None, 2) };
        if c == Some(b'?') { out.push(b'?'); i += 3; break; }
        match c { Some(c) if c > b'%' && c < 0x7f => out.push(c), Some(_) => out.extend_from_slice(&b[i..i + 3]), None => out.extend(b.get(i + 1).filter(|_| n == 2)) }
        i = (i + n).min(b.len());
    }
    out.extend_from_slice(&b[i..]);
    text(&out)
}

pub fn assign(env: &mut impl Env, name: &str, value: &Template) {
    let value = render(value, &*env);
    store(env, name, value);
}

pub fn store(env: &mut impl Env, name: &str, value: Rendered) {
    if !value.unknown.is_empty() { return env.set_var(name, Value::Unknown) }
    match name {
        "args" => {
            let uri = match env.value(&Var::Uri) { Value::Known(b) => text(&b), Value::NotFound | Value::Unknown => String::new() };
            let target = if value.text.is_empty() { uri.clone() } else { format!("{uri}?{}", value.text) };
            env.redirect(uri, target);
        }
        _ => env.set_text(name, value.text),
    }
}

pub fn holds(env: &mut impl Env, cond: &Condition, steps: &Steps) -> Result<Option<bool>, Failed> {
    Ok(match cond {
        Condition::Var(var) => render(var, &*env).known().map(|value| !matches!(value, "" | "0")),
        Condition::Equal(var, to, not) => {
            let (value, to) = (render(var, &*env), render(to, &*env));
            value.known().zip(to.known()).map(|(value, to)| (value == to) != *not)
        }
        Condition::Match(var, re, not) => {
            let value = render(var, &*env);
            let Some(value) = value.known() else { return Ok(None) };
            match re.captures(value, steps)? {
                Some(c) => {
                    env.matched(re, &c);
                    Some(!*not)
                }
                None => { env.clear_captures(); Some(*not) }
            }
        }
        Condition::File(path, test, not) => env.file(&render(path, &*env).text, *test).map(|found| found != *not),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Access {
    #[default]
    Allowed,
    LetIn,
    Denied,
    Unevaluated,
}

impl Access {
    fn of<K: Kind>(level: &LevelOf<K>, client: Option<core::net::IpAddr>) -> Self {
        let rules = &level.access;
        let denies = rules.iter().any(|(_, allow)| !allow);
        let same = rules.first().is_some_and(|(net, _)| net.is_none()) || !denies && rules.iter().any(|(net, _)| net.is_none());
        let known = client.or(same.then_some(core::net::Ipv4Addr::LOCALHOST.into()));
        match known.map(|ip| crate::geo::verdict(rules, ip)) {
            Some(Some(true)) if level.satisfy_any => Self::LetIn,
            Some(Some(false)) if !level.satisfy_any => Self::Denied,
            None | Some(Some(false)) if denies => Self::Unevaluated,
            _ => Self::Allowed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Asked {
    pub method: String,
    pub uri: String,
    pub target: String,
    pub unparsed: Option<String>,
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub host: Option<String>,
    pub https: bool,
    pub server_name: String,
    pub server_port: u16,
    pub client: Option<core::net::IpAddr>,
    pub vars: RefCell<Vec<(String, Value)>>,
    pub kept: RefCell<Vec<(*const (), Value)>>,
    pub evaluating: Cell<u8>,
    pub document_root: Option<String>,
    pub nginx_version: String,
    pub internal: bool,
    pub files: Option<Vec<(String, bool)>>,
    pub logged: Vec<(String, String)>,
    pub invalid_referer: Option<bool>,
    pub access: Access,
    pub satisfy_any: bool,
    pub realm: Option<Template>,
    pub auth_request: bool,
}

static INVALID_REFERER: u8 = 0;

const DEPTH: u8 = 100;

impl Asked {
    fn args_at(&self) -> Option<usize> {
        if self.unparsed.is_none() { return raw_args(&self.target).map(|a| a.start) }
        match self.target.strip_prefix(self.uri.as_str()) { Some(a) if a.is_empty() || a.starts_with('?') => (!a.is_empty()).then_some(self.uri.len()), _ => self.target.find('?') }
    }

    fn from_args(&self) -> Option<&str> {
        if self.unparsed.is_none() { return self.target.get(raw_args(&self.target)?) }
        self.target.get(self.args_at()?..)
    }

    fn args(&self) -> Option<&str> {
        self.from_args()?.get(1..).filter(|a| !a.is_empty() || self.unparsed.is_some())
    }

    fn set(&self, name: &str) -> Option<Value> {
        self.vars.borrow().iter().rfind(|v| v.0 == name).map(|v| v.1.clone())
    }

    fn put(&self, name: &str, value: Value) {
        let mut vars = self.vars.borrow_mut();
        vars.retain(|v| v.0 != name);
        vars.push((name.to_string(), value));
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn mapped(&self, map: &crate::map::Map) -> Value {
        self.keep(std::ptr::from_ref(map).cast(), map.volatile, || {
            let (value, captures) = crate::map::evaluated(map, self, &Steps::default());
            if !captures.is_empty() {
                self.forget_captures();
                captures.into_iter().for_each(|(name, value)| self.put(&name, Value::Known(bytes(&value))));
            }
            value
        })
    }

    fn keep(&self, key: *const (), volatile: bool, evaluate: impl FnOnce() -> Value) -> Value {
        if volatile { return evaluate() }
        if let Some(kept) = self.kept.borrow().iter().find(|k| k.0 == key) { return kept.1.clone() }
        let value = evaluate();
        self.kept.borrow_mut().push((key, value.clone()));
        value
    }

    fn split(&self, split: &crate::split::Split) -> Value {
        let key = std::ptr::from_ref(split).cast();
        if let Some(kept) = self.kept.borrow().iter().find(|k| k.0 == key) { return kept.1.clone() }
        self.kept.borrow_mut().push((key, Value::Known(Vec::new())));
        let value = crate::split::evaluate(split, self);
        let mut kept = self.kept.borrow_mut();
        if split.volatile { kept.retain(|k| k.0 != key) } else if let Some(k) = kept.iter_mut().find(|k| k.0 == key) { k.1 = value.clone() }
        value
    }

    fn forget_captures(&self) {
        self.vars.borrow_mut().retain(|v| !v.0.bytes().all(|c| c.is_ascii_digit()));
    }
}

impl Values for Asked {
    fn value(&self, var: &Var) -> Value {
        let depth = self.evaluating.get();
        if depth == DEPTH { return Value::NotFound }
        self.evaluating.set(depth + 1);
        let value = self.evaluated(var);
        self.evaluating.set(depth);
        value
    }

    fn evaluated(&self, var: &Var) -> Value {
        let known = |s: &str| Value::Known(bytes(s));
        let found = |s: Option<String>| s.map_or(Value::NotFound, |s| Value::Known(bytes(&s)));
        match var {
            Var::Uri | Var::RequestMethod if self.method.is_empty() => Value::NotFound,
            Var::Uri => known(&self.uri),
            Var::RequestMethod => known(&self.method),
            Var::Args => found(self.args().map(str::to_string)),
            Var::Arg(name) => found(self.from_args().and_then(|a| a.get(1..))
                .and_then(|a| a.split('&').filter_map(|a| a.split_once('=')).find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_string()))),
            Var::IsArgs => known(if self.args().is_some_and(|a| !a.is_empty()) { "?" } else { "" }),
            Var::RequestUri => found(Some(self.unparsed.clone().unwrap_or_else(|| self.target.clone())).filter(|u| !u.is_empty())),
            Var::Request => known(&self.line),
            Var::ServerProtocol => known(self.line.split(' ').filter(|w| !w.is_empty()).nth(2).unwrap_or_default()),
            Var::Host => known(self.host.as_deref().unwrap_or(&self.server_name)),
            Var::Http(name) => found(joined(&self.headers, name, if name.eq_ignore_ascii_case("cookie") { "; " } else { ", " })),
            Var::Cookie(name) => found(cookie(&self.headers, name)),
            Var::Scheme => known(if self.https { "https" } else { "http" }),
            Var::Https => known(if self.https { "on" } else { "" }),
            Var::Http2 => known(if !self.line.ends_with(" HTTP/2.0") { "" } else if self.https { "h2" } else { "h2c" }),
            Var::Http3 => known(if self.line.ends_with(" HTTP/3.0") { "h3" } else { "" }),
            Var::RemoteUser => self.header("authorization").and_then(crate::vars::credentials).map_or(Value::NotFound, |(user, _)| Value::Known(user)),
            Var::ContentLength => found(self.header("content-length").filter(|_| self.header("transfer-encoding").is_none()).map(str::to_string)),
            Var::ServerName => known(&self.server_name),
            Var::ServerPort => known(&if self.server_port == 0 { String::new() } else { self.server_port.to_string() }),
            Var::RemoteAddr => self.client.map_or(Value::Unknown, |ip| known(&ip.to_string())),
            Var::BinaryRemoteAddr => self.client.map_or(Value::Unknown, |ip| Value::Known(crate::geo::octets(ip))),
            Var::Capture(name) => self.set(name).unwrap_or(Value::NotFound),
            Var::User(name) => self.set(name).unwrap_or(Value::NotFound),
            Var::Set(name, var) => self.set(name).unwrap_or_else(|| self.evaluated(var)),
            Var::DocumentRoot => self.document_root.as_deref().map_or(Value::Unknown, known),
            Var::NginxVersion => known(&self.nginx_version),
            Var::InvalidReferer => {
                let key = std::ptr::from_ref(&INVALID_REFERER).cast();
                if self.invalid_referer.is_none() && !self.kept.borrow().iter().any(|k| k.0 == key) { return Value::Unknown }
                self.keep(key, false, || known(if self.invalid_referer == Some(true) { "1" } else { "" }))
            }
            Var::Unprovided(_) => Value::NotFound,
            Var::Map(slot) => slot.0.get().map_or(Value::Unknown, |map| self.mapped(map)),
            Var::Split(slot) => slot.0.get().map_or(Value::Unknown, |split| self.split(split)),
            Var::Geo(geo) => self.keep(std::sync::Arc::as_ptr(geo).cast(), geo.volatile, || crate::geo::evaluate(geo, self)),
            _ => Value::Unknown,
        }
    }
}

impl Env for Asked {

    fn set_var(&mut self, name: &str, value: Value) {
        self.put(name, value);
    }

    fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>) {
        self.clear_captures();
        captures.into_iter().for_each(|(name, value)| self.set_var(&name, Value::Known(value)));
    }

    fn clear_captures(&mut self) {
        self.forget_captures();
    }

    fn redirect(&mut self, uri: String, target: String) {
        let old = std::mem::replace(&mut self.target, target);
        self.unparsed.get_or_insert(old);
        self.uri = uri;
    }

    fn picked(&mut self, uri: String, target: String) {
        if self.rewritten() { self.target = target }
        self.uri = uri;
    }

    fn set_method(&mut self, method: &str) {
        self.method = method.to_string();
    }

    fn set_internal(&mut self) {
        self.internal = true;
    }

    fn internal(&self) -> bool {
        self.internal
    }

    fn rewritten(&self) -> bool {
        self.unparsed.is_some()
    }

    fn denied(&self) -> bool {
        self.access == Access::Denied
    }

    fn access(&self) -> Vec<String> {
        let basic = || self.realm.as_ref().is_some_and(|t| render(t, self).known() != Some("off")).then_some("auth_basic unevaluated");
        let auth = || basic().or(self.auth_request.then_some("auth_request unevaluated"));
        let said = match self.access {
            Access::LetIn => None,
            Access::Denied => Some("access status=403"),
            Access::Unevaluated if self.satisfy_any => auth().or(Some("access unevaluated")),
            Access::Unevaluated => Some("access unevaluated"),
            Access::Allowed => auth(),
        };
        said.map(String::from).into_iter().collect()
    }

    fn searching(&mut self) {
        self.invalid_referer = None;
    }

    fn file(&self, path: &str, op: char) -> Option<bool> {
        let files = self.files.as_ref()?;
        let names = |p: &str| p.trim_end_matches('/').split('/').enumerate().filter(|(i, n)| *i == 0 || !n.is_empty()).map(|(_, n)| n.to_string()).collect::<Vec<_>>();
        let at = |p: &str| { let p = names(p); files.iter().find(|f| names(&f.0) == p).map(|f| f.1) };
        Some(match (op, at(path)) {
            ('f', Some(dir)) => !dir,
            ('d', Some(dir)) => dir,
            ('e', found) => found.is_some(),
            ('x', _) => return None,
            _ => false,
        })
    }

    fn log(&mut self, severity: &str, message: &str) {
        self.logged.push((severity.to_string(), message.to_string()));
    }

    fn uri(&self) -> Cow<'_, str> {
        self.uri.as_str().into()
    }

    fn request_uri(&self) -> Cow<'_, str> {
        self.unparsed.as_ref().unwrap_or(&self.target).into()
    }

    fn args(&self) -> Cow<'_, str> {
        self.from_args().filter(|a| a.len() > 1).unwrap_or_default().into()
    }
}

impl<'l, K: Kind> At<'l, K> for Asked {
    fn enter(&mut self, level: &'l LevelOf<K>) {
        let mut failed = false;
        let valid = level.referers.as_ref().is_none_or(|r| r.valid(self.header("referer"), &Steps::default(), &mut |_| failed = true));
        self.invalid_referer = (!failed).then_some(!valid);
        self.access = Access::of(level, self.client);
        self.satisfy_any = level.satisfy_any;
        self.realm = level.auth_basic.clone().filter(|_| level.auth_basic_user_file.is_some());
        self.auth_request = level.auth_request.is_some();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked() -> Asked {
        Asked {
            method: "GET".into(),
            uri: "/a b".into(),
            target: "/a%20b?x=1&Name=v".into(),
            line: "GET /a%20b?x=1&Name=v HTTP/1.1".into(),
            headers: vec![("Host".into(), "example.com".into()), ("X-Seen".into(), "1".into()), ("x-seen".into(), "2".into()), ("Cookie".into(), "a=1; sid = s2".into())],
            host: Some("example.com".into()),
            server_name: "example.com".into(),
            server_port: 8080,
            nginx_version: "1.31.4".into(),
            ..Asked::default()
        }
    }

    fn rendered(s: &str, env: &Asked) -> Rendered {
        render(&Template::parse(s).unwrap(), env)
    }

    #[test]
    fn the_user_the_length_and_http2_are_read_from_the_request() {
        let text = |line: &str, https: bool, headers: &[(&str, &str)]| {
            let env = Asked { line: line.into(), https, headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(), ..asked() };
            rendered("$http2|$remote_user|$content_length", &env).known().map(str::to_string)
        };
        assert_eq!(text("GET / HTTP/1.1", true, &[]), Some("||".into()));
        assert_eq!(text("GET / HTTP/2.0", false, &[("content-length", "05")]), Some("h2c||05".into()));
        assert_eq!(text("GET / HTTP/2.0", true, &[("authorization", "basic  dXNlcjpwYXNz")]), Some("h2|user|".into()));
        for bad in ["Basic", "Basic ", "Bearer dXNlcjpwYXNz", "Basic dXNlcg==", "Basic OnBhc3M=", "Basic !"] {
            assert_eq!(text("GET / HTTP/3.0", true, &[("Authorization", bad)]), Some("||".into()), "{bad}");
        }
    }

    #[test]
    fn known_request_variables_render_as_nginx_gives_them() {
        let r = rendered("$request_method $uri $args $arg_name $is_args $request_uri|$request|$server_protocol $host $http_x_seen $cookie_sid $scheme:$https:$server_name:$server_port $nginx_version", &asked());
        assert_eq!(r.unknown, []);
        assert_eq!(r.known(), Some("GET /a b x=1&Name=v v ? /a%20b?x=1&Name=v|GET /a%20b?x=1&Name=v HTTP/1.1|HTTP/1.1 example.com 1, 2 s2 http::example.com:8080 1.31.4"));
    }

    #[test]
    fn variables_not_found_render_empty_and_unknown_ones_are_named() {
        let r = rendered("<$arg_none$cookie_none$http_none>$remote_addr/$msec/$ssl_protocol", &asked());
        assert_eq!(r.text, "<>//");
        assert_eq!(r.unknown, [Var::RemoteAddr, Var::Msec, Var::SslProtocol]);
        assert_eq!(r.known(), None);
    }

    #[test]
    fn set_variables_and_captures_render_and_unknown_values_carry_over() {
        let mut env = asked();
        env.set_captures(vec![("1".into(), b"one".to_vec())]);
        env.set_var("s", Value::Known(b"seen".to_vec()));
        let mut names = crate::vars::Names::default();
        names.user = vec!["s".into(), "t".into()];
        names.captures = vec!["1".into()];
        let t = Template::parse_named(&names, "$1-$s-$t").unwrap();
        assert_eq!(render(&t, &env).known(), Some("one-seen-"));
        env.set_var("t", Value::Unknown);
        env.clear_captures();
        let r = render(&t, &env);
        assert_eq!((r.text.as_str(), r.unknown), ("-seen-", vec![Var::User("t".into())]));
    }

    #[test]
    fn args_follow_a_redirect_and_document_root_is_unknown_until_given() {
        let mut env = asked();
        env.redirect("/new".into(), "/new?".into());
        assert_eq!(rendered("[$args][$is_args][$request_uri][$document_root]", &env).text, "[][][/a%20b?x=1&Name=v][]");
        assert_eq!(rendered("$document_root", &env).unknown, [Var::DocumentRoot]);
        env.document_root = Some("/srv".into());
        assert_eq!(rendered("$document_root$uri", &env).known(), Some("/srv/new"));
    }

    #[test]
    fn file_tests_are_unknown_without_a_file_list() {
        let mut env = asked();
        assert_eq!(env.file("/srv/a", 'f'), None);
        env.files = Some(vec![("/srv/a".into(), false), ("/srv/d/".into(), true)]);
        assert_eq!([env.file("/srv/a", 'f'), env.file("/srv/d", 'd'), env.file("/srv/d", 'f'), env.file("/srv/b", 'e'), env.file("/srv/a", 'x')], [Some(true), Some(true), Some(false), Some(false), None]);
    }

    fn mapped(user: &[&str], maps: &str, t: &str, env: &Asked) -> Rendered {
        let mut names = crate::vars::Names { user: user.iter().map(|u| u.to_string()).collect(), ..Default::default() };
        let block = crate::config::parse(maps, std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::map::declare(&mut names, &block).unwrap();
        render(&Template::parse_in(&names, t).unwrap(), env)
    }

    #[test]
    fn a_map_is_evaluated_from_known_variables() {
        let maps = "map $arg_name $m_a { default d; v vee; ~^(?P<m_head>.)(.*)$ $m_head-$2; } map $host $m_b { hostnames; *.com com-$m_a; } map $m_c $m_c { } map $arg_none $m_d { x y; }";
        assert_eq!(mapped(&["m_head"], maps, "$m_a|$m_b|$m_c|$m_d", &asked()).known(), Some("vee|com-vee||"));
        let mut env = asked();
        env.target = "/?Name=wxyz".into();
        assert_eq!(mapped(&["m_head"], maps, "$m_a", &env).known(), Some("w-xyz"));
        env.target = "/?Name=".into();
        assert_eq!(mapped(&["m_head"], maps, "$m_a", &env).known(), Some("d"));
    }

    #[test]
    fn a_map_regex_over_the_match_limit_gives_the_default() {
        let mut env = asked();
        env.target = format!("/?Name={}!", "a".repeat(30));
        let maps = r"map $arg_name $m_a { default other; ~^(a+)+\1$ bad; ~^a later; }";
        assert_eq!(mapped(&[], maps, "$m_a", &env).known(), Some("other"));
    }

    #[test]
    fn a_return_or_rewrite_with_an_unknown_value_is_unevaluated() {
        assert_eq!(decided("", "return 200 \"$msec $uri\";", "/a", &[]).1, ["return t:3 unevaluated 200 $msec $uri"]);
        assert_eq!(decided("", "return https://$host/$request_id;", "/a", &[]).1, ["return t:3 unevaluated https://$host/$request_id"]);
        assert_eq!(decided("", "rewrite ^ /b/$request_id redirect;", "/a", &[]).1, ["rewrite t:3 unevaluated ^ /b/$request_id redirect"]);
        assert_eq!(decided("", "return 200 $arg_no;", "/a", &[]).1, ["return t:3 200"]);
    }

    #[test]
    fn a_map_from_an_unknown_variable_is_unknown() {
        let maps = "map $remote_addr $m_a { default d; } map $arg_name $m_b { default $msec; }";
        let r = mapped(&[], maps, "$m_a$m_b", &asked());
        assert_eq!(r.unknown.len(), 2);
        assert_eq!(r.known(), None);
    }

    fn server(script: &str) -> crate::conf::ReadConfig {
        server_in("", script)
    }

    fn server_in(http: &str, script: &str) -> crate::conf::ReadConfig {
        let path = std::path::Path::new("t");
        let main = crate::config::parse(&format!("events {{ }}\nhttp {{ {http}\nserver {{ listen 80; {script} }}\n}}"), path, &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::conf::accept(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap().config
    }

    fn ran(script: &str, uri: &str, target: &str) -> (String, Asked, Vec<String>, bool, bool) {
        let config = server(script);
        let level = &config.servers[0].level;
        let mut env = Asked { method: "GET".into(), uri: uri.into(), target: target.into(), ..Asked::default() };
        let mut s = Script::new(level, true);
        let stop = format!("{:?}", run(&mut env, &level.script, &mut s, &Steps::default()));
        (stop, env, s.said.unwrap_or_default(), s.changed, s.moved)
    }

    fn decided(http: &str, script: &str, target: &str, headers: &[(&str, &str)]) -> (String, Vec<String>) {
        let config = server_in(http, script);
        let level = &config.servers[0].level;
        let headers = headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
        let mut env = Asked { method: "GET".into(), uri: "/".into(), target: target.into(), headers, ..Asked::default() };
        let mut s = Script::new(level, true);
        let stop = format!("{:?}", run(&mut env, &level.script, &mut s, &Steps::default()));
        (stop, s.said.unwrap_or_default())
    }

    #[test]
    fn http3_is_h3_for_an_http3_request_only() {
        for (version, expected) in [("HTTP/1.1", "[]"), ("HTTP/2.0", "[]"), ("HTTP/3.0", "[h3]")] {
            let env = Asked { line: format!("GET / {version}"), https: true, ..asked() };
            assert_eq!(rendered("[$http3]", &env).known(), Some(expected), "{version}");
        }
    }

    #[test]
    fn geo_and_split_clients_keep_the_first_read_unless_volatile() {
        let http = |volatile: &str| format!("geo $arg_ip $g_v {{ {volatile} default no; 10.0.0.0/8 ten; }} split_clients $arg_k $s_v {{ 50% low; * high; }}");
        let last = |http: &str, script: &str| decided(http, script, "/?ip=10.0.0.1&k=a", &[]).1.pop().unwrap();
        let read = "if ($g_v$s_v) { } set $first $g_v-$s_v; set $args ip=1.1.1.1; return 200 $first:$g_v-$s_v;";
        assert_eq!(last(&http(""), read), "return t:3 200 ten-high:ten-high");
        assert_eq!(last(&http("volatile;"), read), "return t:3 200 ten-high:no-high");
        assert_eq!(last(&http(""), "set $args ip=1.1.1.1; return 200 $g_v-$s_v;"), "return t:3 200 no-low");
    }

    fn split_answer(http: &str, text: &str) -> String {
        decided(http, &format!("return 200 {text};"), "/?k=a", &[]).1.pop().unwrap()
    }

    #[test]
    fn a_split_clients_that_names_itself_reads_itself_as_empty() {
        for name in ["x", "args"] {
            assert_eq!(split_answer(&format!("split_clients ${name} ${name} {{ 50% low; * high; }}"), &format!("${name}-${name}")), "return t:3 200 low-low", "{name}");
            assert_eq!(split_answer(&format!("split_clients a${name} ${name} {{ 50% low; * high; }}"), &format!("${name}-${name}")), "return t:3 200 high-high", "{name}");
        }
    }

    #[test]
    fn split_clients_that_name_each_other_have_a_value() {
        let http = "split_clients $b $a { 50% low; * high; } split_clients a$a $b { 50% a; * abc; }";
        assert_eq!(split_answer(http, "$a-$b"), "return t:3 200 low-abc");
        assert_eq!(split_answer(http, "$b-$a"), "return t:3 200 a-low");
    }

    #[test]
    fn a_chain_of_split_clients_is_evaluated_to_a_depth_of_100() {
        let chain = |n: usize| (1..n).map(|i| format!("split_clients $s{} $s{i} {{ 50% \"\"; * a; }} ", i + 1)).collect::<String>() + &format!("split_clients $arg_k $s{n} {{ 50% \"\"; * a; }}");
        for (n, value) in [(1, "[a]"), (3, "[a]"), (99, "[a]"), (100, "[]"), (101, "[]")] {
            assert_eq!(split_answer(&chain(n), "[$s1]"), format!("return t:3 200 {value}"), "{n}");
        }
    }

    #[test]
    fn a_geo_at_the_last_depth_reads_the_address_of_the_client() {
        let chain: String = (1..99).map(|i| format!("split_clients $s{} $s{i} {{ 50% \"\"; * a; }} ", i + 1)).collect();
        let http = format!("{chain} split_clients $g $s99 {{ 50% \"\"; * a; }} geo $g {{ default \"\"; 10.0.0.0/8 a; }}");
        let config = server_in(&http, "return 200 [$s1];");
        let level = &config.servers[0].level;
        let mut env = Asked { client: Some([10, 0, 0, 1].into()), ..asked() };
        let mut s = Script::new(level, true);
        run(&mut env, &level.script, &mut s, &Steps::default());
        assert_eq!(s.said.unwrap(), ["return t:3 200 [a]"]);
    }

    #[test]
    fn split_clients_is_evaluated_from_its_source_when_an_if_uses_it() {
        let http = "split_clients $arg_k $s_v { 50% low; * high; }";
        let script = "if ($s_v = low) { return 204; } if ($s_v = high) { return 403; } return 200;";
        assert_eq!(decided(http, script, "/", &[]).0, "Return(204, Template([]))");
        assert_eq!(decided(http, script, "/?k=a", &[]).0, "Return(403, Template([]))");
        let (stop, said) = decided("split_clients $remote_addr $s_v { 50% low; * high; }", script, "/", &[]);
        assert!(stop.starts_with("Return(200, "));
        assert_eq!(said[0], "if t:3 unevaluated ($s_v = low)");
    }

    #[test]
    fn a_geo_reads_a_map_another_geo_or_a_named_capture_defined_after_it() {
        let answer = |http: &str, script: &str| decided(&http.replace("NETS", "{ default no; 10.0.0.0/8 ten; }"), script, "/?n=10.0.0.1", &[]).1.pop().unwrap();
        for http in ["geo $m $g NETS map $arg_n $m { 10.0.0.1 10.0.0.2; }", "geo $M $g NETS geo $arg_n $m { 10.0.0.1 10.0.0.2; }", "geo $m $g NETS split_clients $uri $m { * 10.0.0.2; }"] {
            assert_eq!(answer(http, "return 200 $g;"), "return t:3 200 ten", "{http}");
        }
        assert_eq!(answer("geo $ip $g NETS", "if ($arg_n ~ ^(?<ip>.*)$) { return 200 $g; }"), "return t:3 200 ten");
        assert_eq!(answer("geo $g $g NETS", "return 200 $g;"), "return t:3 200 no");
    }

    #[test]
    fn geo_from_a_variable_is_evaluated_and_from_the_client_address_is_not() {
        let http = "geo $arg_ip $g_v { default no; 10.0.0.0/8 ten; } geo $arg_ip $g_p { proxy 10.0.0.0/8; default no; 192.168.0.0/16 lan; }";
        let script = "if ($g_v = ten) { return 204; } if ($g_p = lan) { return 403; } return 200 $g_v;";
        assert_eq!(decided(http, script, "/?ip=10.1.2.3", &[]).0, "Return(204, Template([]))");
        assert_eq!(decided(http, script, "/?ip=10.1.2.3", &[("X-Forwarded-For", "192.168.1.1")]).0, "Return(204, Template([]))");
        assert_eq!(decided(http, script, "/?ip=10.1.2.3x", &[("X-Forwarded-For", "192.168.1.1")]).1.last().unwrap(), "return t:3 200 no");
        assert_eq!(decided(http, "if ($g_p = lan) { return 403; }", "/?ip=10.0.0.1", &[("X-Forwarded-For", "192.168.1.1")]).0, "Return(403, Template([]))");
        assert_eq!(decided(http, "if ($g_p = lan) { return 403; }", "/?ip=10.0.0.1", &[]), ("No".to_string(), Vec::new()));
        let (_, said) = decided("geo $g_c { default no; }", "if ($g_c = no) { return 403; }", "/", &[]);
        assert_eq!(said, ["if t:3 unevaluated ($g_c = no)"]);
    }

    #[test]
    fn rewrite_last_changes_the_uri_and_keeps_the_client_args() {
        let (stop, env, said, changed, moved) = ran("rewrite ^/a/(.*)$ /b/$1?y=2 last;", "/a/x", "/a/x?z=1");
        assert_eq!(stop, "Yes");
        assert!(changed && moved && env.internal);
        assert_eq!((env.uri.as_str(), env.target.as_str(), env.unparsed.as_deref()), ("/b/x", "/b/x?y=2&z=1", Some("/a/x?z=1")));
        assert_eq!(said, ["rewrite t:3 /a/x -> /b/x?y=2&z=1 (last)"]);
    }

    #[test]
    fn rewrite_break_stays_and_a_redirect_is_returned_with_its_location() {
        let (stop, env, _, changed, moved) = ran("rewrite ^/a$ /b break;", "/a", "/a");
        assert_eq!((stop.as_str(), changed, moved, env.uri.as_str()), ("Yes", false, true, "/b"));
        let (stop, env, said, ..) = ran("rewrite ^/a$ /b?c=1 permanent; rewrite ^ /x redirect;", "/a", "/a?d=2");
        assert_eq!(stop, "Redirect(301, \"/b?c=1&d=2\")");
        assert_eq!((env.uri.as_str(), said.len()), ("/a", 1));
        let (stop, ..) = ran("rewrite ^/a$ /b redirect;", "/a", "/a");
        assert_eq!(stop, "Redirect(302, \"/b\")");
    }

    #[test]
    fn rewrites_without_a_flag_go_on_and_rewrite_log_logs_notices() {
        let (stop, env, said, changed, _) = ran("rewrite_log on; rewrite ^/q$ /w; rewrite ^/z /y;", "/q", "/q");
        assert_eq!((stop.as_str(), changed, env.uri.as_str()), ("No", true, "/w"));
        assert_eq!(said, ["rewrite t:3 /q -> /w (no flag)"]);
        let notices: Vec<&str> = env.logged.iter().map(|l| l.1.as_str()).collect();
        assert_eq!(notices, ["\"^/q$\" matches \"/q\"", "rewritten data: \"/w\", args: \"\"", "\"^/z\" does not match \"/w\""]);
    }

    #[test]
    fn set_and_if_run_and_unknown_operands_leave_the_if_unevaluated() {
        let (stop, _, said, ..) = ran("set $v 1; if ($v) { return 204; } return 200;", "/", "/");
        assert_eq!(stop, "Return(204, Template([]))");
        assert_eq!(said, ["if t:3 ($v)", "return t:3 204"]);
        let (stop, _, said, ..) = ran("if ($status) { return 403; } if (-f /x) { return 404; } return 200 ok;", "/", "/");
        assert!(stop.starts_with("Return(200, "));
        assert_eq!(said, ["if t:3 unevaluated ($status)", "if t:3 unevaluated (-f /x)", "return t:3 200 ok"]);
        let (stop, _, said, ..) = ran("if ($uri ~ ^/(?<n>a)) { set $w $n; } return 200 $w$1;", "/ab", "/ab");
        assert!(stop.starts_with("Return(200, "));
        assert_eq!(said, ["if t:3 ($uri ~ ^/(?<n>a))", "return t:3 200 aa"]);
    }

    #[test]
    fn a_capture_set_after_a_rewrite_with_args_is_escaped_and_cut_before_1_30() {
        let script = "rewrite ^(.*) /new?c=1; set $v $1; set $w \"x$1y\";";
        let value = |minor: &str, target: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || {
            let env = ran(script, &target.replace("%20", " "), target).1;
            (env.set("v"), env.set("w"))
        });
        let known = |s: &str| Some(Value::Known(bytes(s)));
        assert_eq!(value("1.29", "/a+b"), (known("/a%2"), known("x/a%2B")));
        assert_eq!(value("1.18", "/a%20b"), (known("/a%2"), known("x/a%20")));
        assert_eq!(value("1.30", "/a+b"), (known("/a+b"), known("x/a+by")));
        assert_eq!(value("1.31", "/a%20b"), (known("/a b"), known("x/a by")));
        assert_eq!(value("1.29", "/ab"), (known("/ab"), known("x/aby")));
        let plain = crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.29").unwrap()), || ran("rewrite ^(.*) /new; set $v $1;", "/a+b", "/a+b").1.set("v"));
        assert_eq!(plain, known("/a+b"));
    }

    struct Counted {
        asked: Asked,
        files: Cell<usize>,
        values: Cell<usize>,
    }

    impl Values for Counted {
        fn value(&self, var: &Var) -> Value {
            self.values.set(self.values.get() + 1);
            self.asked.value(var)
        }
    }

    impl Env for Counted {
        fn set_var(&mut self, name: &str, value: Value) { self.asked.set_var(name, value) }
        fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>) { self.asked.set_captures(captures) }
        fn clear_captures(&mut self) { self.asked.clear_captures() }
        fn redirect(&mut self, uri: String, target: String) { self.asked.redirect(uri, target) }
        fn set_method(&mut self, method: &str) { self.asked.set_method(method) }
        fn set_internal(&mut self) { self.asked.set_internal() }
        fn internal(&self) -> bool { self.asked.internal() }
        fn file(&self, path: &str, op: char) -> Option<bool> {
            self.files.set(self.files.get() + 1);
            self.asked.file(path, op)
        }
        fn log(&mut self, severity: &str, message: &str) { self.asked.log(severity, message) }
        fn uri(&self) -> Cow<'_, str> { Env::uri(&self.asked) }
        fn request_uri(&self) -> Cow<'_, str> { Env::request_uri(&self.asked) }
        fn args(&self) -> Cow<'_, str> { Env::args(&self.asked) }
    }

    impl<'l, K: Kind> At<'l, K> for Counted {
        fn enter(&mut self, level: &'l LevelOf<K>) { self.asked.enter(level) }
    }

    #[test]
    fn an_if_asks_once_for_the_file_and_for_each_variable() {
        for (cond, files, values, said) in [
            ("$arg_a", 0, 1, Some("if t:3 ($arg_a)")),
            ("$arg_a = $arg_b", 0, 2, None),
            ("$arg_a != $arg_b", 0, 2, Some("if t:3 ($arg_a != $arg_b)")),
            ("$arg_a ~ ^1", 0, 1, Some("if t:3 ($arg_a ~ ^1)")),
            ("$arg_a !~ ^1", 0, 1, None),
            ("-f /srv$arg_c", 1, 1, Some("if t:3 (-f /srv$arg_c)")),
            ("!-e /srv$arg_c", 1, 1, None),
            ("-x /srv$arg_c", 1, 1, Some("if t:3 unevaluated (-x /srv$arg_c)")),
            ("$status", 0, 1, Some("if t:3 unevaluated ($status)")),
            ("$status !~ ^1", 0, 1, Some("if t:3 unevaluated ($status !~ ^1)")),
        ] {
            let config = server(&format!("if ({cond}) {{ }}"));
            let level = &config.servers[0].level;
            let asked = Asked { target: "/?a=1&b=2&c=/f".into(), files: Some(vec![("/srv/f".into(), false)]), ..asked() };
            let mut env = Counted { asked, files: Cell::new(0), values: Cell::new(0) };
            let mut s = Script::new(level, true);
            assert_eq!(run(&mut env, &level.script, &mut s, &Steps::default()), Stop::No);
            assert_eq!((env.files.get(), env.values.get()), (files, values), "{cond}");
            assert_eq!(s.said.unwrap(), said.into_iter().collect::<Vec<_>>(), "{cond}");
        }
    }
}
