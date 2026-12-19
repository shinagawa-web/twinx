use crate::backtrack::Steps;
use crate::pattern::Failed;
use crate::rewrite::{Condition, Rewrite};
use crate::vars::{Part, Template, Var, bytes, text};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Known(Vec<u8>),
    NotFound,
    Unknown,
}

pub trait Env {
    fn value(&self, var: &Var) -> Value;
    fn set_var(&mut self, name: &str, value: Value);
    fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>);
    fn clear_captures(&mut self);
    fn redirect(&mut self, uri: String, target: String);
    fn set_internal(&mut self);
    fn internal(&self) -> bool;
    fn file(&self, path: &str, op: char) -> Option<bool>;
    fn log(&mut self, severity: &str, message: &str);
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

pub fn render(t: &Template, env: &impl Env) -> Rendered {
    let mut out = Rendered::default();
    for part in &t.0 {
        match part {
            Part::Text(s) => out.text.push_str(s),
            Part::Var(v) => match env.value(v) {
                Value::Known(b) => out.text.push_str(&text(&b)),
                Value::NotFound => {}
                Value::Unknown => out.unknown.push(v.clone()),
            },
        }
    }
    out
}

pub fn joined(headers: &[(String, String)], name: &str, sep: &str) -> Option<String> {
    let same = |n: &str| n.len() == name.len() && n.bytes().zip(name.bytes()).all(|(a, b)| a.eq_ignore_ascii_case(&b) || a == b'_' && b == b'-');
    let values: Vec<&str> = headers.iter().filter(|(n, _)| same(n)).map(|(_, v)| v.as_str()).collect();
    (!values.is_empty()).then(|| values.join(sep))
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

pub fn replacement(rw: &Rewrite, request_uri: &str, render: impl Fn(&Part) -> String) -> (String, Option<String>) {
    let quoted = request_uri.split('?').next().unwrap_or_default().contains(['%', '+']);
    let (mut uri, mut args) = (String::new(), None::<String>);
    for part in &rw.url.0 {
        let value = match part {
            Part::Text(t) => match t.split_once('?').filter(|_| args.is_none()) {
                Some((u, a)) => { uri += u; args = Some(a.to_string()); continue }
                None => t.clone(),
            },
            Part::Var(v) => {
                let value = render(part);
                let capture = matches!(v, Var::User(n) if n.bytes().all(|c| c.is_ascii_digit()));
                if capture && quoted && (args.is_some() || rw.redirect) { escape_args(&value) } else { value }
            }
        };
        args.as_mut().unwrap_or(&mut uri).push_str(&value);
    }
    (uri, args)
}

pub fn escape_args(s: &str) -> String {
    let plain = |c: u8| c > 0x20 && c < 0x7f && !b"\"#%&+;<>?\\^`{|}".contains(&c);
    bytes(s).into_iter().map(|c| if plain(c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect()
}

pub fn unescape_redirect(url: &str) -> String {
    let (b, mut out, mut i) = (url.as_bytes(), Vec::new(), 0);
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
    String::from_utf8_lossy(&out).into_owned()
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
        _ => env.set_var(name, Value::Known(bytes(&value.text))),
    }
}

pub fn holds(env: &mut impl Env, cond: &Condition, steps: &Steps) -> Result<bool, Failed> {
    Ok(match cond {
        Condition::Var(var) => !matches!(render(var, &*env).text.as_str(), "" | "0"),
        Condition::Equal(var, to, not) => (render(var, &*env).text == render(to, &*env).text) != *not,
        Condition::Match(var, re, not) => {
            let value = render(var, &*env).text;
            match re.captures(&value, steps)? {
                Some(c) => {
                    let at = |i: usize| bytes(&c.get(i));
                    let mut captures: Vec<(String, Vec<u8>)> = (0..c.count()).map(|i| (i.to_string(), at(i))).collect();
                    captures.extend(re.names().enumerate().filter_map(|(i, name)| Some((name?.to_string(), at(i)))));
                    env.set_captures(captures);
                    !*not
                }
                None => { env.clear_captures(); *not }
            }
        }
        Condition::File(path, test, not) => env.file(&render(path, &*env).text, *test).unwrap_or_default() != *not,
    })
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
    pub captures: Vec<(String, Vec<u8>)>,
    pub vars: Vec<(String, Value)>,
    pub document_root: Option<String>,
    pub nginx_version: String,
    pub internal: bool,
    pub files: Option<Vec<(String, bool)>>,
    pub logged: Vec<(String, String)>,
}

impl Asked {
    fn args_at(&self) -> Option<usize> {
        let after = self.unparsed.as_ref().and(self.target.strip_prefix(self.uri.as_str()));
        match after { Some(a) if a.is_empty() || a.starts_with('?') => (!a.is_empty()).then_some(self.uri.len()), _ => self.target.find('?') }
    }

    fn args(&self) -> Option<&str> {
        self.target.get(self.args_at()? + 1..).filter(|a| !a.is_empty() || self.unparsed.is_some())
    }

    fn set(&self, name: &str) -> Option<&Value> {
        self.vars.iter().rfind(|v| v.0 == name).map(|v| &v.1)
    }
}

impl Env for Asked {
    fn value(&self, var: &Var) -> Value {
        let known = |s: &str| Value::Known(bytes(s));
        let found = |s: Option<String>| s.map_or(Value::NotFound, |s| Value::Known(bytes(&s)));
        match var {
            Var::Uri | Var::RequestMethod if self.method.is_empty() => Value::NotFound,
            Var::Uri => known(&self.uri),
            Var::RequestMethod => known(&self.method),
            Var::Args => found(self.args().map(str::to_string)),
            Var::Arg(name) => found(self.args_at().and_then(|i| self.target.get(i + 1..))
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
            Var::ServerName => known(&self.server_name),
            Var::ServerPort => known(&if self.server_port == 0 { String::new() } else { self.server_port.to_string() }),
            Var::Capture(name) => self.captures.iter().find(|c| c.0 == *name).map_or(Value::NotFound, |c| Value::Known(c.1.clone())),
            Var::User(name) => self.set(name).cloned().unwrap_or(Value::NotFound),
            Var::Set(name, var) => self.set(name).cloned().unwrap_or_else(|| self.value(var)),
            Var::DocumentRoot => self.document_root.as_deref().map_or(Value::Unknown, known),
            Var::NginxVersion => known(&self.nginx_version),
            Var::Unprovided(_) => Value::NotFound,
            _ => Value::Unknown,
        }
    }

    fn set_var(&mut self, name: &str, value: Value) {
        self.vars.retain(|v| v.0 != name);
        self.vars.push((name.to_string(), value));
    }

    fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>) {
        self.captures = captures;
    }

    fn clear_captures(&mut self) {
        self.captures.clear();
    }

    fn redirect(&mut self, uri: String, target: String) {
        let old = std::mem::replace(&mut self.target, target);
        self.unparsed.get_or_insert(old);
        self.uri = uri;
    }

    fn set_internal(&mut self) {
        self.internal = true;
    }

    fn internal(&self) -> bool {
        self.internal
    }

    fn file(&self, path: &str, op: char) -> Option<bool> {
        let files = self.files.as_ref()?;
        let at = |p: &str| files.iter().find(|f| f.0.trim_end_matches('/') == p.trim_end_matches('/')).map(|f| f.1);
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
}
