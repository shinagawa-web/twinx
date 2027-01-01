use std::cell::RefCell;

use crate::backtrack::Steps;
use crate::conf::kind::Kind;
use crate::conf::{LevelOf, Match, ServerOf};
use crate::index::Target;
use crate::location::{ErrorPageTarget, Fallback, error_page_for, error_page_status, error_page_target};
use crate::pattern::Failed;
use crate::route;
use crate::script::{At, Env, Script, Scripted, Stop, Value, run};
use crate::vars::{Part, Template, Var, bytes, raw, text};

pub const URI_CHANGES: usize = 11;

pub type Captures = Vec<(String, Vec<u8>)>;

pub struct Located {
    pub found: Option<usize>,
    pub captures: Option<Captures>,
    pub adds_slash: bool,
}

pub fn located<K: Kind>(server: &ServerOf<K>, uri: &str, steps: &Steps) -> Result<Located, Failed> {
    let ((_, _, adds_slash), found, regex, failed) = route::search(server, uri, steps);
    if let Some(failed) = failed { return Err(failed) }
    let plain = Located { found, captures: None, adds_slash };
    let captures = regex.and_then(|hit| captured(server, uri, hit));
    Ok(Located { captures, ..plain })
}

fn set_located<K: Kind>(server: &ServerOf<K>, uri: &str, (i, spans): route::Hit, env: &mut impl Env) {
    let Match::Regex(re) = &server.locations[i].kind else { return };
    let subject = raw(uri);
    if let Some(caps) = re.found(&subject, spans) { env.located(re, &caps) }
}

fn captured<K: Kind>(server: &ServerOf<K>, uri: &str, (i, spans): route::Hit) -> Option<Captures> {
    let Match::Regex(re) = &server.locations[i].kind else { return None };
    let subject = bytes(uri);
    let caps = re.found(&subject, spans)?;
    Some(caps.named(re))
}

#[derive(Default)]
pub struct Predicates {
    unscripted: bool,
    pub unknown: Vec<usize>,
}

impl Predicates {
    pub fn before(script: bool) -> Self {
        Predicates { unscripted: script, ..Default::default() }
    }

    fn holds(&mut self, i: usize, t: &Template, env: &impl Env) -> bool {
        let value = match &t.0[..] {
            _ if self.unscripted => Value::Unknown,
            [Part::Var(Var::Unprovided(_))] => Value::Unknown,
            [Part::Var(var)] => env.value(var),
            _ => Value::Unknown,
        };
        if value == Value::Unknown && !self.unknown.contains(&i) { self.unknown.push(i) }
        matches!(value, Value::Known(b) if !matches!(&b[..], b"" | b"0"))
    }
}

pub fn relocated<K: Kind>(server: &ServerOf<K>, env: &mut impl Env, predicates: &mut Predicates, steps: &Steps) -> Result<(Option<usize>, bool), Failed> {
    let uri = env.uri().into_owned();
    let state = RefCell::new((env, predicates, None));
    let ((_, _, adds_slash), found, regex, failed) = route::search_with(server, &uri, steps, &|i, t, hit| {
        let (env, predicates, set) = &mut *state.borrow_mut();
        if let Some(hit) = hit.filter(|hit| *set != Some(hit.0)) {
            *set = Some(hit.0);
            set_located(server, &uri, hit.clone(), *env);
        }
        Some(predicates.holds(i, t, *env))
    });
    if let Some(failed) = failed { return Err(failed) }
    let (env, _, set) = state.into_inner();
    if let Some(hit) = regex.filter(|hit| set != Some(hit.0)) { set_located(server, &uri, hit, env) }
    Ok((found, adds_slash))
}

fn slash_location(name: &str, args: &str) -> String {
    let plain = |c: u8| c > 0x20 && c < 0x7f && !b"\"#%<>?\\^`{|}".contains(&c);
    let path = if crate::nginx_version::since("1.21") { name.bytes().map(|c| if plain(c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect() } else { name.to_string() };
    if args.len() > 1 { format!("{path}{args}") } else { path }
}

#[derive(Debug, PartialEq)]
pub enum Step {
    Location(Option<usize>),
    Said(String),
}

#[derive(Debug, PartialEq)]
pub enum Answer<'l> {
    Location(Option<usize>),
    Return(u16, &'l Template),
    Redirect(u16, String),
    Status(u16),
}

pub struct Followed<'l, K: Kind> {
    pub steps: Vec<Step>,
    pub level: &'l LevelOf<K>,
    pub answer: Answer<'l>,
    pub status: Option<u16>,
    pub location: Option<String>,
    pub adds_slash: bool,
    pub predicates: Predicates,
    pub uri: Option<String>,
}

pub struct Going {
    changes: usize,
    named: Option<usize>,
    paged: bool,
    explained: bool,
    pub valid: bool,
    pub tried: bool,
    pub limited: bool,
    pub accessed: bool,
    pub server_moved: bool,
}

impl Default for Going {
    fn default() -> Self {
        Going { changes: URI_CHANGES, named: None, paged: false, explained: false, valid: true, tried: false, limited: false, accessed: false, server_moved: false }
    }
}

impl<'l, K: Kind> Followed<'l, K> {
    fn new(server: &'l ServerOf<K>) -> Self {
        Followed { steps: Vec::new(), level: &server.level, answer: Answer::Status(500), status: None, location: None, adds_slash: false, predicates: Predicates::default(), uri: None }
    }
}

pub fn explained<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps) -> (Followed<'l, K>, Going) {
    let mut out = Followed::new(server);
    let mut going = Going { explained: true, ..Going::default() };
    let ended = server_script(server, env, steps, &mut out, &mut going);
    let server_moved = going.server_moved;
    if !ended { search(server, env, steps, &mut out, &mut going) }
    (out, Going { server_moved, ..going })
}

pub fn follow<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps) -> Followed<'l, K> {
    let mut out = Followed::new(server);
    let mut going = Going::default();
    let mut ended = server_script(server, env, steps, &mut out, &mut going);
    loop {
        if !ended { search(server, env, steps, &mut out, &mut going) }
        match error_page(server, env, steps, &mut out, &mut going) {
            Some(answered) => ended = answered,
            None => break,
        }
    }
    if special(&out.answer).is_some() { out.status = None }
    if let Answer::Location(Some(i)) = out.answer { out.uri = passed_uri(&out, &server.locations[i].path, env, &going) }
    out
}

fn passed_uri<K: Kind>(out: &Followed<K>, prefix: &str, env: &impl Env, going: &Going) -> Option<String> {
    let level = out.level;
    let pass = level.pass_facts.as_ref().filter(|_| level.proxy_id.is_some() && !level.grpc && !level.uwsgi && !level.scgi)?;
    let client = match env.value(&Var::RemoteAddr) { Value::Known(b) => text(&b).parse().ok(), _ => None };
    let ruled = level.access.first().is_some_and(|(net, _)| net.is_none() || client.is_some()) && !level.satisfy_any;
    if ruled && crate::geo::denied(&level.access, client.unwrap_or(core::net::Ipv4Addr::LOCALHOST.into())) { return None }
    let unknown = |s: &Step| matches!(s, Step::Said(s) if (s.starts_with("rewrite ") || s.starts_with("try_files ")) && s.contains(" unevaluated "));
    let untried = level.try_files.is_some() && !going.tried && !going.limited;
    if pass.variable || untried || env.value(&Var::User("args".into())) == Value::Unknown || out.steps.iter().any(unknown) { return Some("unevaluated".into()) }
    let (uri, args) = (env.uri(), env.args());
    let escaped = crate::script::escape_uri;
    Some(match &pass.uri {
        Some(to) if going.valid => {
            let rest = uri.get(prefix.len()..).unwrap_or_default();
            let as_sent = !env.internal() && !env.rewritten() && !crate::script::has_escape(&env.request_uri());
            if as_sent { format!("{to}{rest}{args}") } else { format!("{to}{}{args}", escaped(rest)) }
        }
        _ if env.rewritten() => format!("{}{args}", escaped(&uri)),
        _ => env.request_uri().into_owned(),
    })
}

fn special(answer: &Answer) -> Option<u16> {
    match answer {
        Answer::Return(code @ (301 | 302 | 303 | 307 | 308), _) | Answer::Redirect(code, _) | Answer::Status(code) => Some(*code),
        Answer::Return(code, text) => Some(*code).filter(|c| *c >= 400 && text.0.is_empty()),
        Answer::Location(_) => None,
    }
}

fn error_page<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>, going: &mut Going) -> Option<bool> {
    if going.paged || going.changes == 0 { return None }
    let code = special(&out.answer).filter(|c| !matches!(c, 408 | 444 | 499))?;
    let page = error_page_for(&out.level.error_page, code, true)?;
    let url = crate::script::render(&page.url, env).known()?.to_string();
    let target = error_page_target(page, &url, named(server, &url).is_some());
    let said = format!("error_page {code} -> {url}");
    if let ErrorPageTarget::Redirect(status) = target {
        out.steps.push(Step::Said(said));
        (out.answer, out.location) = (Answer::Redirect(status, url), None);
        return None
    }
    going.paged = !out.level.recursive_error_pages;
    out.status = Some(error_page_status(page, code)).filter(|s| *s != 0);
    out.location = match &out.answer {
        Answer::Redirect(_, to) => Some(to.clone()),
        Answer::Return(300..=399, text) => Some(crate::script::render(text, env).text),
        _ => out.location.take(),
    };
    if target != ErrorPageTarget::Uri { return Some(!renamed(server, env, out, going, said, &url)) }
    if env.value(&Var::RequestMethod) != Value::Known(bytes("HEAD")) { env.set_method("GET") }
    let path = url.split_once('?').map_or(url.as_str(), |(p, _)| p).to_string();
    Some(redirected(server, env, steps, out, going, (said, path, url)))
}

fn named<K: Kind>(server: &ServerOf<K>, name: &str) -> Option<usize> {
    server.locations.iter().position(|l| matches!(l.kind, Match::Named) && l.path == name)
}

fn renamed<K: Kind>(server: &ServerOf<K>, env: &mut impl Env, out: &mut Followed<'_, K>, going: &mut Going, said: String, name: &str) -> bool {
    out.steps.push(Step::Said(said));
    out.answer = Answer::Status(500);
    going.changes -= 1;
    if going.changes == 0 {
        out.steps.push(Step::Said("rewrite cycles status=500".into()));
        env.log("error", &format!("rewrite or internal redirection cycle while redirect to named location \"{name}\""));
        return false
    }
    going.named = named(server, name);
    if going.named.is_none() {
        env.log("error", &format!("could not find named location \"{name}\""));
        return false
    }
    env.set_internal();
    true
}

fn search<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>, going: &mut Going) {
    loop {
        let (found, adds_slash) = match going.named.take() {
            Some(i) => (Some(i), false),
            None => match { env.searching(); relocated(server, env, &mut out.predicates, steps) } {
                Ok(found) => found,
                Err(failed) => {
                    env.log("alert", &failed.0);
                    out.steps.push(Step::Said(format!("{} status=500", failed.0)));
                    (out.level, out.answer) = (&server.level, Answer::Status(500));
                    return
                }
            },
        };
        out.steps.push(Step::Location(found));
        out.adds_slash = false;
        out.level = found.map_or(&server.level, |i| &server.locations[i].level);
        env.enter(out.level);
        if out.level.internal && !env.internal() {
            out.steps.push(Step::Said("internal status=404".into()));
            out.answer = Answer::Status(404);
            return
        }
        let Some(at) = found else { out.answer = Answer::Location(None); return };
        let mut limited = None;
        (going.tried, going.limited, going.accessed) = (false, false, false);
        if let Some((_, _, w)) = &out.level.limit_except {
            limited = match env.value(&Var::RequestMethod) {
                Value::Known(method) => route::limited(out.level, &text(&method)),
                _ => None,
            };
            out.steps.push(Step::Said(format!("limit_except {} ({}) {}", w.at, w.value, if limited.is_some() { "applies" } else { "not applied" })));
            if let Some(limited) = limited {
                going.limited = true;
                out.level = limited;
                env.enter(limited);
            }
        }
        if adds_slash {
            let to = slash_location(&server.locations[at].path, &env.args());
            out.steps.push(Step::Said(format!("adds slash status=301 {to}")));
            (out.answer, out.adds_slash) = (Answer::Redirect(301, to), true);
            return
        }
        let mut s = Script::new(out.level, true);
        let stop = run(env, &out.level.script, &mut s, steps);
        out.steps.extend(s.said.take().unwrap_or_default().into_iter().map(Step::Said));
        out.level = s.level;
        going.valid &= !s.moved || s.changed;
        out.answer = match stop {
            Stop::Return(code, text) => Answer::Return(code, text),
            Stop::Redirect(code, location) => Answer::Redirect(code, location),
            Stop::Fail => Answer::Status(500),
            Stop::No | Stop::Yes if s.changed => {
                going.changes -= 1;
                if going.changes == 0 {
                    out.steps.push(Step::Said("rewrite cycles status=500".into()));
                    env.log("error", &format!("rewrite or internal redirection cycle while processing \"{}\"", env.uri()));
                    out.answer = Answer::Status(500);
                    return
                }
                continue
            }
            Stop::No | Stop::Yes if going.explained && env.denied() => Answer::Location(found),
            Stop::No | Stop::Yes if !going.explained && server.locations[at].level.try_files.is_some() && !env.access().is_empty() => {
                out.steps.extend(env.access().into_iter().map(Step::Said));
                if env.denied() { Answer::Status(403) } else { Answer::Location(found) }
            }
            Stop::No | Stop::Yes => match limited.map_or_else(|| tried(out.level, env, going, &mut out.steps), |_| None) {
                Some(Tried::Rewritten) => {
                    rewritten(server, env, found);
                    Answer::Status(500)
                }
                Some(Tried::Status(code)) => Answer::Status(code),
                Some(Tried::Uri(said, name)) if name.starts_with('@') => {
                    if !renamed(server, env, out, going, said, &name) { return }
                    continue
                }
                Some(Tried::Uri(said, uri)) => {
                    let path = uri.split_once('?').map_or(uri.as_str(), |(p, _)| p).to_string();
                    if redirected(server, env, steps, out, going, (said, path, uri)) { return }
                    continue
                }
                Some(Tried::Unknown) => Answer::Location(found),
                None if going.explained && !going.tried => Answer::Location(found),
                None => match indexed(out.level, env, going.valid) {
                    Some(Indexed::Rewritten) => {
                        rewritten(server, env, found);
                        Answer::Status(500)
                    }
                    Some(Indexed::Uri(uri)) => {
                        let target = format!("{uri}{}", env.args());
                        if redirected(server, env, steps, out, going, (format!("index -> {target}"), uri, target)) { return }
                        continue
                    }
                    Some(Indexed::Missing(code, said)) if !going.explained => {
                        out.steps.push(Step::Said(said));
                        Answer::Status(code)
                    }
                    _ => Answer::Location(found),
                },
            },
        };
        return
    }
}

fn rewritten<K: Kind>(server: &ServerOf<K>, env: &mut impl Env, found: Option<usize>) {
    let name = found.map_or("", |i| server.locations[i].path.as_str());
    env.log("alert", &format!("\"alias\" cannot be used in location \"{name}\" where URI was rewritten"));
}

fn redirected<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>, going: &mut Going, (said, path, target): (String, String, String)) -> bool {
    out.steps.push(Step::Said(said));
    going.changes -= 1;
    if going.changes == 0 {
        out.steps.push(Step::Said("rewrite cycles status=500".into()));
        env.log("error", &format!("rewrite or internal redirection cycle while internally redirecting to \"{target}\""));
        out.answer = Answer::Status(500);
        return true
    }
    env.redirect(path, target);
    env.set_internal();
    going.valid = true;
    server_script(server, env, steps, out, going)
}

fn server_script<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>, going: &mut Going) -> bool {
    if server.level.script.is_empty() { return false }
    env.enter(&server.level);
    let mut s = Script { proxied: false, ..Script::new(&server.level, true) };
    let stop = run(env, &server.level.script, &mut s, steps);
    out.steps.extend(s.said.take().unwrap_or_default().into_iter().map(Step::Said));
    going.valid &= !s.moved || s.changed;
    going.server_moved |= s.moved;
    if !matches!(stop, Stop::No | Stop::Yes) { out.level = s.level }
    match stop {
        Stop::Return(code, text) => { out.answer = Answer::Return(code, text); true }
        Stop::Redirect(code, location) => { out.answer = Answer::Redirect(code, location); true }
        Stop::Fail => { out.answer = Answer::Status(500); true }
        Stop::No | Stop::Yes => false,
    }
}

enum Tried {
    Status(u16),
    Uri(String, String),
    Rewritten,
    Unknown,
}

enum Indexed {
    Uri(String),
    Missing(u16, String),
    Rewritten,
}

fn indexed<K: Kind>(level: &LevelOf<K>, env: &impl Env, valid: bool) -> Option<Indexed> {
    let Value::Known(method) = env.value(&Var::RequestMethod) else { return None };
    let (method, uri) = (text(&method), env.uri());
    let ends = crate::index::ends_static(level, &method, &uri);
    let known = |t: &Template| crate::script::render(t, env).known().map(str::to_string);
    let evaluated = |base: &std::path::Path, vars: &Option<Template>| vars.as_ref().map_or_else(|| Some(crate::try_files::path_text(base)), |t| known(t).map(|v| crate::try_files::full(base, t, v)));
    let path = match (&level.alias, level.alias_len) {
        (Some(alias), Some(n)) => evaluated(alias, &level.alias_vars).map(|dir| format!("{dir}{}", uri.get(n..).unwrap_or_default())),
        (Some(alias), None) => evaluated(alias, &level.alias_vars),
        (None, _) => evaluated(&level.root, &level.root_vars).map(|root| format!("{root}{uri}")),
    };
    let ask = |name: &str, op: char| env.tested(&format!("{}{name}", path.as_ref()?), op);
    let missing = |code: u16, what: &str| Some(Indexed::Missing(code, format!("{what} {} status={code}", path.as_ref()?))).filter(|_| ends);
    if !uri.ends_with('/') {
        if !ends { return None }
        if crate::try_files::alias_refused(level, !valid) { return env.tested("/", 'e').map(|_| Indexed::Rewritten) }
        return if ask("", 'e')? { None } else { missing(404, "no file") }
    }
    if !crate::index::handled(level, &method, &uri) { return None }
    let absolute = level.index.first().is_some_and(|t| matches!(t.0.first(), Some(Part::Text(s)) if s.starts_with('/')) && t.0.len() == 1);
    if crate::try_files::alias_refused(level, !valid) && !absolute { return Some(Indexed::Rewritten) }
    match crate::index::target(level.index.iter().map(known), &uri, |name| ask(name, 'e'), || ask("", 'd'))? {
        Target::Uri(uri) => Some(Indexed::Uri(uri)),
        Target::NoDirectory => missing(404, "no directory"),
        Target::NoIndex if level.autoindex && method != "POST" => None,
        Target::NoIndex => missing(403, "no index in"),
    }
}

fn tried<K: Kind>(level: &LevelOf<K>, env: &mut impl Env, going: &mut Going, said: &mut Vec<Step>) -> Option<Tried> {
    let tf = level.try_files.as_deref()?;
    if going.explained {
        going.accessed = true;
        said.extend(env.access().into_iter().map(Step::Said));
    }
    let mut say = |line: String| if going.explained { said.push(Step::Said(line)) };
    if crate::try_files::alias_refused(level, !going.valid) {
        say(format!("try_files {} status=500 alias where the URI was rewritten", tf.at));
        return Some(Tried::Rewritten)
    }
    if !env.searched(&crate::try_files::dir(level, |t| crate::script::render(t, env).text)) {
        say(format!("try_files {} unevaluated {}", tf.at, tf.written));
        return Some(Tried::Unknown)
    }
    going.tried = true;
    let head = format!("try_files {} {} ->", tf.at, tf.written);
    let mut read = Vec::new();
    for (t, wants_dir) in &tf.files {
        let Some((opened, _)) = name(t, level, env, &mut read) else { return Some(unevaluated(tf, going, said)) };
        let dir = crate::try_files::dir(level, |t| crate::script::render(t, env).text);
        let path = format!("{}{opened}", crate::try_files::path_text(&dir));
        if env.tested(&path, 'e') == Some(true) && env.tested(&path, 'd') == Some(*wants_dir) {
            let uri = crate::try_files::found(level, &env.uri(), &opened, *wants_dir);
            say(format!("{head} {uri} (file {path})"));
            if uri != env.uri() {
                let target = format!("{uri}{}", env.args());
                env.picked(uri, target);
            }
            return None
        }
    }
    Some(match &tf.fallback {
        Fallback::Status(code) => {
            say(format!("{head} ={code} (fallback)"));
            Tried::Status(*code)
        }
        Fallback::Uri(t) => {
            let Some((_, uri)) = name(t, level, env, &mut read) else { return Some(unevaluated(tf, going, said)) };
            Tried::Uri(format!("{head} {uri} (fallback)"), uri)
        }
    })
}

fn unevaluated(tf: &crate::location::TryFiles, going: &mut Going, said: &mut Vec<Step>) -> Tried {
    going.tried = false;
    said.push(Step::Said(format!("try_files {} unevaluated {}", tf.at, tf.written)));
    Tried::Unknown
}

type Volatile = Vec<(*const (), Value)>;

fn name<K: Kind>(t: &Template, level: &LevelOf<K>, env: &impl Env, read: &mut Volatile) -> Option<(String, String)> {
    let measured = bytes(&evaluated(t, env, read, true)?).len();
    let name = evaluated(t, env, read, false)?;
    let alias = level.alias.as_ref().and(level.alias_len).filter(|_| t.0.iter().any(|p| matches!(p, Part::Var(_))));
    Some(crate::try_files::unaliased(&name, measured, alias, &env.uri()))
}

fn evaluated(t: &Template, env: &impl Env, read: &mut Volatile, flush: bool) -> Option<String> {
    let mut out = String::new();
    for part in &t.0 {
        let value = match part {
            Part::Text(s) => { out.push_str(s); continue }
            Part::Var(var @ Var::Map(slot)) if let Some(map) = slot.0.get().filter(|m| m.volatile) => volatile(var, std::ptr::from_ref(map).cast(), env, read, flush),
            Part::Var(var @ Var::Geo(geo)) if geo.volatile => volatile(var, std::sync::Arc::as_ptr(geo).cast(), env, read, flush),
            Part::Var(var) => env.value(var),
        };
        match value {
            Value::Known(b) => out.push_str(&text(&b)),
            Value::Unknown => return None,
            Value::NotFound => {}
        }
    }
    Some(out)
}

fn volatile(var: &Var, key: *const (), env: &impl Env, read: &mut Volatile, flush: bool) -> Value {
    if flush { read.retain(|r| r.0 != key) }
    if let Some(r) = read.iter().find(|r| r.0 == key) { return r.1.clone() }
    let value = env.value(var);
    read.push((key, value.clone()));
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::Asked;

    fn config(locations: &str) -> crate::conf::ReadConfig {
        read(&format!("events {{ }}\nhttp {{\nserver {{ listen 80; {locations} }}\n}}"))
    }

    fn read(main: &str) -> crate::conf::ReadConfig {
        let path = std::path::Path::new("t");
        let main = crate::config::parse(main, path, &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::conf::accept(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap().config
    }

    fn followed(locations: &str, target: &str) -> (String, Vec<String>, Asked) {
        followed_with(locations, target, None)
    }

    fn followed_with(locations: &str, target: &str, files: Option<&[(&str, bool)]>) -> (String, Vec<String>, Asked) {
        followed_in(&config(locations), target, files)
    }

    fn followed_in(config: &crate::conf::ReadConfig, target: &str, files: Option<&[(&str, bool)]>) -> (String, Vec<String>, Asked) {
        followed_by("GET", config, target, files)
    }

    fn followed_by(method: &str, config: &crate::conf::ReadConfig, target: &str, files: Option<&[(&str, bool)]>) -> (String, Vec<String>, Asked) {
        let server = &config.servers[0];
        let uri = target.split('?').next().unwrap_or_default();
        let files = files.map(|f| f.iter().map(|(p, d)| (p.to_string(), *d)).collect());
        let mut env = Asked { method: method.into(), uri: uri.into(), target: target.into(), files, ..Asked::default() };
        let f = follow(server, &mut env, &Steps::default());
        let name = |i: Option<usize>| i.map_or("-".to_string(), |i| server.locations[i].path.clone());
        let steps = f.steps.iter().map(|s| match s { Step::Location(i) => format!("location {}", name(*i)), Step::Said(s) => s.clone() }).collect();
        let answer = match f.answer {
            Answer::Location(i) => format!("location {}", name(i)),
            Answer::Return(code, text) => format!("return {code} {}", crate::script::render(text, &env).text),
            Answer::Redirect(code, to) => format!("redirect {code} {to}"),
            Answer::Status(code) => format!("status {code}"),
        };
        let answer = f.status.map_or(answer.clone(), |s| format!("{answer} as {s}")) + &f.location.map_or(String::new(), |l| format!(" to {l}"));
        (answer, steps, env)
    }

    #[test]
    fn the_uri_part_of_proxy_pass_replaces_the_prefix_unless_a_break_rewrote_the_uri() {
        let conf = "rewrite ^/s/(.*)$ /b/$1 break; location /a/ { rewrite ^/a/(.*)$ /b/$1 last; } location /b/ { proxy_pass http://h/c/; } location /k/ { rewrite ^/k/(.*)$ /b/$1 break; proxy_pass http://h/c/; } location /t/ { try_files /none /b/x; } location /f/ { try_files $uri =404; proxy_pass http://h/c/; } location /g/ { rewrite ^/g/(.*)$ /f/$1 break; try_files $uri =404; proxy_pass http://h/c/; } location /e/ { error_page 404 /b/x; return 404; } location /n/ { proxy_pass http://h; } location /m/ { rewrite ^/m/(.*)$ /n/$1 last; } location /v/ { proxy_pass http://$arg_h/c/; } location /r/ { return 200; }";
        let config = config(conf);
        let sent = |target: &str, files: Option<Vec<(String, bool)>>| {
            let mut env = Asked { method: "GET".into(), uri: target.split('?').next().unwrap().replace("%20", " "), target: target.into(), files, ..Asked::default() };
            follow(&config.servers[0], &mut env, &Steps::default()).uri
        };
        let files = Some(vec![("/p/html/f/x".to_string(), false)]);
        for (target, uri) in [
            ("/b/x", "/c/x"), ("/a/x", "/c/x"), ("/a/x%20y?q=1", "/c/x%20y?q=1"), ("/k/x", "/b/x"), ("/s/x", "/b/x"),
            ("/t/y", "/c/x"), ("/e/y", "/c/x"), ("/f/x", "/c/x"), ("/g/x", "/f/x"), ("/n/x%20y?", "/n/x%20y?"), ("/m/x%20y?q", "/n/x%20y?q"), ("/v/x", "unevaluated"),
            ("/b/{x}?{=%7D", "/c/{x}?{=%7D"), ("/b/%20{x}", "/c/%20%7Bx%7D"), ("/a/{x}", "/c/%7Bx%7D"), ("/e/{x}", "/c/x"),
        ] {
            assert_eq!(sent(target, files.clone()).as_deref(), Some(uri), "{target}");
        }
        assert_eq!((sent("/r/", None), sent("/f/x", None).as_deref()), (None, Some("unevaluated")));
    }

    fn at_1_31(server: &str, http: &str, target: &str) -> (String, Vec<String>) {
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.31").unwrap()), || {
            let config = read(&format!("events {{ }}\nhttp {{\n{http}\nserver {{ listen 80; {server} }}\n}}"));
            let mut env = Asked { method: "GET".into(), uri: target.split('?').next().unwrap().into(), target: target.into(), ..Asked::default() };
            let f = follow(&config.servers[0], &mut env, &Steps::default());
            let path = |i: usize| config.servers[0].locations[i].path.clone();
            let Answer::Return(_, text) = f.answer else { panic!("{:?}", f.answer) };
            (crate::script::render(text, &env).text, f.predicates.unknown.iter().map(|&i| path(i)).collect())
        })
    }

    #[test]
    fn a_predicate_location_is_taken_when_its_variable_is_neither_empty_nor_0() {
        let server = "location / { return 200 root; } location $arg_a { return 200 a; } location $connection { return 200 c; } location $arg_b { return 200 b; }";
        let at = |target: &str| at_1_31(server, "", target);
        let unknown = vec!["$connection".to_string()];
        assert_eq!(at("/x?a=1"), ("a".into(), vec![]));
        assert_eq!(at("/x?a=00"), ("a".into(), vec![]));
        assert_eq!(at("/x?a=0&b=1"), ("b".into(), unknown.clone()));
        assert_eq!(at("/x?a="), ("root".into(), unknown));
    }

    #[test]
    fn a_predicate_sees_what_the_server_script_set_and_the_captures_of_the_regex_around_it() {
        let set = "set $p 0; if ($arg_a) { set $p 1; } location / { return 200 root; } location $p { return 200 p; }";
        assert_eq!([at_1_31(set, "", "/?a=1"), at_1_31(set, "", "/")], [("p".into(), vec![]), ("root".into(), vec![])]);
        let nested = "location ~ ^/r/(?<part>.*)$ { return 200 r; location $part { return 200 [$1]; } location $m { return 200 m[$1]; } }";
        let map = "map $1 $m { \"\" 1; }";
        assert_eq!([at_1_31(nested, map, "/r/v").0, at_1_31(nested, map, "/r/0").0, at_1_31(nested, map, "/r/").0], ["[v]", "r", "m[]"]);
    }

    #[test]
    fn a_map_read_by_a_predicate_keeps_its_value_after_a_rewrite_unless_volatile() {
        let server = "location / { return 200 root; } location $m { rewrite ^/a$ /b last; return 200 m; }";
        assert_eq!(at_1_31(server, "map $uri $m { /a 1; }", "/a").0, "m");
        assert_eq!(at_1_31(server, "map $uri $m { volatile; /a 1; }", "/a").0, "root");
    }

    #[test]
    fn a_map_read_by_an_if_of_the_server_keeps_its_value_for_the_predicate_unless_volatile() {
        let server = "if ($m) { rewrite ^/a$ /b; } location / { return 200 root; } location $m { return 200 m$uri; }";
        assert_eq!(at_1_31(server, "map $uri $m { /a 1; }", "/a").0, "m/b");
        assert_eq!(at_1_31(server, "map $uri $m { volatile; /a 1; }", "/a").0, "root");
        assert_eq!(at_1_31(server, "map $uri $m { /b 1; }", "/b").0, "m/b");
    }

    #[test]
    fn a_geo_and_a_split_clients_read_by_an_if_of_the_server_keep_their_value_for_the_predicate() {
        let server = "if ($v) { rewrite ^ /b?ip=1.1.1.1&k=; } location / { return 200 root; } location $v { return 200 v$uri; }";
        let geo = |volatile: &str| format!("geo $arg_ip $v {{ {volatile} default 0; 10.0.0.0/8 1; }}");
        assert_eq!(at_1_31(server, &geo(""), "/a?ip=10.0.0.1").0, "v/b");
        assert_eq!(at_1_31(server, &geo("volatile;"), "/a?ip=10.0.0.1").0, "root");
        assert_eq!(at_1_31(server, "split_clients $arg_k $v { 50% 0; * 1; }", "/a?k=a").0, "v/b");
    }

    #[test]
    fn invalid_referer_is_read_from_the_level_and_kept() {
        let config = read("events { }\nhttp {\nserver { listen 80; server_name own.example ~^re;\nlocation /no/ { return 200 [$invalid_referer]; }\nlocation /if/ { valid_referers none server_names; if ($arg_q) { return 200 [$invalid_referer]; } limit_except GET { deny all; } return 200 [$invalid_referer]; }\nlocation /outer/ { valid_referers none server_names ~outer; location /outer/a/ { valid_referers a.example; return 200 [$invalid_referer]; } }\nlocation /kept/ { valid_referers a.example; if ($invalid_referer) { rewrite ^ /b/ last; } return 200 kept; }\nlocation /later/ { valid_referers a.example; rewrite ^ /b/ last; }\nlocation /b/ { valid_referers b.example; return 200 [$invalid_referer]; }\nlocation /steps/ { valid_referers ~(a+)+\\1$; if ($invalid_referer) { return 403; } return 200 [$invalid_referer]; }\n} }");
        let steps = format!("http://{}!", "a".repeat(60));
        for (target, referer, said) in [
            ("/no/", None, "[]"), ("/no/", Some("http://x.example/"), "[]"),
            ("/if/", None, "[]"), ("/if/", Some("http://own.example/"), "[]"), ("/if/", Some("http://x.example/"), "[1]"),
            ("/if/?q=1", Some("http://own.example/"), "[]"), ("/if/?q=1", Some("http://re1/abcdef"), "[]"), ("/if/?q=1", Some("http://x.example/"), "[1]"),
            ("/outer/a/", None, "[1]"), ("/outer/a/", Some("http://outer.example/"), "[]"), ("/outer/a/", Some("http://re1/abcdef"), "[]"), ("/outer/a/", Some("http://own.example/"), "[1]"),
            ("/kept/", Some("http://b.example/"), "[1]"), ("/kept/", Some("http://a.example/"), "kept"),
            ("/later/", Some("http://b.example/"), "[]"), ("/later/", Some("http://a.example/"), "[1]"),
        ] {
            assert_eq!(referred(&config, "GET", target, referer).0, format!("return 200 {said}"), "{target} {referer:?}");
        }
        let level = &config.servers[0].locations.iter().find(|l| l.path == "/if/").unwrap().level;
        let limited = route::limited(level, "POST").unwrap().referers.as_ref().unwrap();
        assert!(limited.valid(Some("http://own.example/"), &Steps::default(), &mut |_| {}) && !limited.valid(Some("http://x.example/"), &Steps::default(), &mut |_| {}));
        assert!(referred(&config, "GET", "/steps/", Some(&steps)).1.iter().any(|s| s.contains("unevaluated")));
    }

    #[test]
    fn a_set_or_mapped_invalid_referer_replaces_the_value_read_from_the_level() {
        let config = read("events { }\nhttp {\nmap $uri $msie { default mapped; }\nserver { listen 80;\nlocation /set/ { valid_referers a.example; set $invalid_referer $arg_v; if ($invalid_referer) { return 403; } return 200 [$invalid_referer]; }\nlocation /unset/ { valid_referers a.example; return 200 [$invalid_referer]; }\nlocation /msie/ { return 200 [$msie]; }\n} }");
        for (target, said) in [("/set/", "return 200 []"), ("/set/?v=0", "return 200 [0]"), ("/set/?v=1", "return 403 "), ("/unset/", "return 200 [1]"), ("/msie/", "return 200 [mapped]")] {
            assert_eq!(referred(&config, "GET", target, Some("http://x.example/")).0, said, "{target}");
        }
    }

    fn referred(config: &crate::conf::ReadConfig, method: &str, target: &str, referer: Option<&str>) -> (String, Vec<String>) {
        let headers = referer.map(|r| ("referer".to_string(), r.to_string())).into_iter().collect();
        let mut env = Asked { method: method.into(), uri: target.split('?').next().unwrap().into(), target: target.into(), headers, ..Asked::default() };
        let f = follow(&config.servers[0], &mut env, &Steps::default());
        let answer = match f.answer { Answer::Return(code, text) => format!("return {code} {}", crate::script::render(text, &env).text), other => format!("{other:?}") };
        (answer, f.steps.into_iter().filter_map(|s| match s { Step::Said(s) => Some(s), Step::Location(_) => None }).collect())
    }

    #[test]
    fn a_location_without_a_script_is_the_answer() {
        let (answer, steps, _) = followed("location /a/ { } location / { }", "/a/x");
        assert_eq!((answer.as_str(), steps), ("location /a/", vec!["location /a/".to_string()]));
    }

    #[test]
    fn a_slash_is_added_to_the_location_found_after_the_rewrites() {
        let server = "rewrite ^/old$ /new; rewrite ^/args$ /new?b=2; rewrite ^/app$ /open; location /new/ { proxy_pass http://127.0.0.1:81; rewrite ^ /x; } location /app/ { proxy_pass http://127.0.0.1:81; } location /in/ { rewrite ^/in/(.*)$ /$1 last; } location / { return 200 $uri; }";
        let (answer, steps, _) = followed(server, "/old?a=1");
        assert_eq!(answer, "redirect 301 /new/?a=1");
        assert_eq!(steps, ["rewrite t:3 /old -> /new?a=1 (no flag)", "location /new/", "adds slash status=301 /new/?a=1"]);
        assert_eq!(followed(server, "/args?a=1").0, "redirect 301 /new/?b=2&a=1");
        assert_eq!(followed(server, "/app").0, "return 200 /open");
        assert_eq!(followed(server, "/in/new").0, "redirect 301 /new/");
        assert_eq!(followed(server, "/new?").0, "redirect 301 /new/");
    }

    #[test]
    fn a_slash_is_added_after_the_internal_check_and_before_an_error_page() {
        let server = "rewrite ^/o$ /i; location /i/ { internal; proxy_pass http://127.0.0.1:81; } location /e/ { error_page 301 =200 /page; proxy_pass http://127.0.0.1:81; } location /page { return 200 page; }";
        assert_eq!(followed(server, "/i").0, "status 404");
        assert_eq!(followed(server, "/o").0, "redirect 301 /i/");
        assert_eq!(followed(server, "/e").0, "return 200 page as 200 to /e/");
    }

    #[test]
    fn the_slash_redirect_names_the_location_escaped_from_1_21() {
        let at = |minor: &str, target: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || followed("rewrite ^/o$ \"/a b<c>\"; location \"/a b<c>/\" { proxy_pass http://127.0.0.1:81; }", target).0);
        assert_eq!(at("1.20", "/o"), "redirect 301 /a b<c>/");
        assert_eq!(at("1.21", "/o?x=1"), "redirect 301 /a%20b%3Cc%3E/?x=1");
    }

    #[test]
    fn last_searches_again_and_break_stays() {
        let (answer, steps, env) = followed("location /a/ { rewrite ^/a/(.*)$ /b/$1 last; } location /b/ { return 200 b$uri; }", "/a/x?q=1");
        assert_eq!(answer, "return 200 b/b/x");
        assert_eq!(steps, ["location /a/", "rewrite t:3 /a/x -> /b/x?q=1 (last)", "location /b/", "return t:3 200 b/b/x"]);
        assert!(env.internal);
        let (answer, steps, env) = followed("location /a/ { rewrite ^/a/(.*)$ /b/$1 break; } location /b/ { return 200 b; }", "/a/x");
        assert_eq!((answer.as_str(), steps.len(), env.uri.as_str()), ("location /a/", 2, "/b/x"));
    }

    #[test]
    fn rewrites_without_a_flag_search_again_after_the_script() {
        let (answer, steps, _) = followed("location /a { rewrite ^/a$ /b; set $x 1; } location /b { return 204; }", "/a");
        assert_eq!(answer, "return 204 ");
        assert_eq!(steps, ["location /a", "rewrite t:3 /a -> /b (no flag)", "location /b", "return t:3 204"]);
    }

    #[test]
    fn return_forms_keep_their_code_and_text() {
        let conf = "location /c { return 403; } location /t { return 404 \"gone $uri\"; } location /u { return https://b/y; } location /r { return 307 /x; }";
        assert_eq!(followed(conf, "/c").0, "return 403 ");
        assert_eq!(followed(conf, "/t").0, "return 404 gone /t");
        assert_eq!(followed(conf, "/u").0, "return 302 https://b/y");
        assert_eq!(followed(conf, "/r").0, "return 307 /x");
    }

    #[test]
    fn the_eleventh_uri_change_answers_500() {
        let (answer, steps, env) = followed("location / { rewrite ^(.*)$ $1x last; }", "/");
        assert_eq!(answer, "status 500");
        assert_eq!(steps.iter().filter(|s| s.starts_with("location")).count(), 11);
        assert_eq!(env.logged.last().map(|l| l.1.as_str()), Some("rewrite or internal redirection cycle while processing \"/xxxxxxxxxxx\""));
        let (answer, _, _) = followed("location ~ \"^/x{0,9}$\" { rewrite ^ ${uri}x last; } location / { return 200 $uri; }", "/");
        assert_eq!(answer, "return 200 /xxxxxxxxxx");
    }

    #[test]
    fn an_internal_location_answers_404_to_a_client_but_not_after_a_rewrite() {
        let (answer, steps, _) = followed("location /i/ { internal; return 200 i; } location /a { rewrite ^ /i/ last; }", "/i/");
        assert_eq!((answer.as_str(), steps), ("status 404", vec!["location /i/".to_string(), "internal status=404".to_string()]));
        let (answer, _, _) = followed("location /i/ { internal; return 200 i; } location /a { rewrite ^ /i/ last; }", "/a");
        assert_eq!(answer, "return 200 i");
    }

    #[test]
    fn an_internal_location_answers_after_each_internal_redirect() {
        let conf = "root /r; rewrite ^/s$ /i/s last; rewrite ^/sb$ /i/sb break; location /i/ { internal; return 200 $uri; } location /l { rewrite ^ /i/l last; } location /p { rewrite ^ /i/p; } location /b { rewrite ^ /i/b break; try_files /none /i/t; } location /t { try_files /none /i/t; } location /tn { try_files /none @n; } location /d/ { index x.txt; } location = /d/x.txt { internal; return 200 $uri; } location /e { error_page 404 =200 /i/e; return 404; } location /en { error_page 404 =200 @n; return 404; } location /h { try_files /none /l; } location @n { internal; return 200 n$uri; }";
        let files = [("/", true), ("/r/d/x.txt", false), ("/r/d/", true)];
        for (uri, answer) in [("/s", "return 200 /i/s"), ("/sb", "return 200 /i/sb"), ("/l", "return 200 /i/l"), ("/p", "return 200 /i/p"), ("/b", "return 200 /i/t"), ("/t", "return 200 /i/t"), ("/tn", "return 200 n/tn"), ("/d/", "return 200 /d/x.txt"), ("/e", "return 200 /i/e as 200"), ("/en", "return 200 n/en as 200"), ("/h", "return 200 /i/l")] {
            assert_eq!(followed_with(conf, uri, Some(&files)).0, answer, "{uri}");
        }
    }

    #[test]
    fn a_client_request_to_an_internal_location_is_404_and_its_error_page_may_be_internal() {
        let conf = "location /i/ { internal; return 200 $uri; } location = /d/x.txt { internal; return 200 x; } location /u { return 302 /i/u; } location /self/ { internal; error_page 404 =200 /self/page; return 200 $uri; }";
        for (uri, answer) in [("/i/x", "status 404"), ("/i/x?q=1", "status 404"), ("/d/x.txt", "status 404"), ("/u", "return 302 /i/u"), ("/self/x", "return 200 /self/page as 200")] {
            assert_eq!(followed(conf, uri).0, answer, "{uri}");
        }
    }

    #[test]
    fn the_limit_except_level_replaces_the_script_of_the_location() {
        let conf = config("location /a { return 200 a; limit_except GET { } } location /p { rewrite ^ /a last; limit_except GET POST { } } location /i { internal; return 200 i; limit_except GET { } }");
        let by = |method: &str, uri: &str| { let (answer, steps, _) = followed_by(method, &conf, uri, None); (answer, steps.join("; ")) };
        let is = |answer: &str, steps: &str| (answer.to_string(), steps.to_string());
        for method in ["GET", "HEAD"] {
            assert_eq!(by(method, "/a"), is("return 200 a", "location /a; limit_except t:3 (GET) not applied; return t:3 200 a"), "{method}");
        }
        assert_eq!(by("POST", "/a"), is("location /a", "location /a; limit_except t:3 (GET) applies"));
        assert_eq!(by("POST", "/p"), is("location /a", "location /p; limit_except t:3 (GET POST) not applied; rewrite t:3 /p -> /a (last); location /a; limit_except t:3 (GET) applies"));
        assert_eq!(by("PUT", "/p"), is("location /p", "location /p; limit_except t:3 (GET POST) applies"));
        assert_eq!(by("POST", "/i"), is("status 404", "location /i; internal status=404"));
    }

    #[test]
    fn the_limit_except_level_has_no_try_files_but_the_index_and_error_page_of_the_location() {
        let conf = config("root /r; index x; location /t/ { try_files /none /b; limit_except GET { } } location @n { return 200 n; limit_except GET { } } location /n/ { try_files /none @n; } location /b { return 200 b; } location ~ /x$ { return 200 $uri; } location /e { error_page 404 =200 /g; return 404; } location /g { return 200 g; limit_except GET { } }");
        let files = [("/", true), ("/r/t/", true), ("/r/t/x", false), ("/r/n/", true), ("/r/n/x", false)];
        for (method, uri, answer) in [("GET", "/t/", "return 200 b"), ("POST", "/t/", "return 200 /t/x"), ("GET", "/n/", "return 200 n"), ("POST", "/n/", "return 200 /n/x"), ("POST", "/e", "return 200 g as 200")] {
            assert_eq!(followed_by(method, &conf, uri, Some(&files)).0, answer, "{method} {uri}");
        }
    }

    #[test]
    fn a_root_or_alias_that_starts_with_a_variable_is_the_value_or_below_the_prefix() {
        let conf = config("root $arg_r/; index x; location /i/ { } location /t/ { try_files /f /none; } location /al/ { alias $arg_r; } location ~ ^/ar/(.*)$ { alias $arg_r$1; } location /m/ { alias /w/$arg_r/; } location = /none { return 200 none; } location ~ /x$ { return 200 $uri; }");
        let files = [("/", true), ("/w/", true), ("/w/i/", true), ("/w/i/x", false), ("/w/f", false), ("/p/", true), ("/p/f", false), ("/p/s/", true), ("/p/s/i/", true), ("/p/s/i/x", false)];
        for (uri, answer) in [
            ("/i/?r=/w", "return 200 /i/x"), ("/i/?r=s", "return 200 /i/x"), ("/i/?r=/no", "status 404"), ("/i/", "status 404"),
            ("/t/?r=/no", "return 200 none"), ("/t/?r=s", "return 200 none"),
            ("/al/?r=/w/i/", "return 200 /al/x"), ("/al/?r=s/i/", "return 200 /al/x"), ("/al/f?r=/w/", "location /al/"), ("/al/f", "location /al/"), ("/al/no", "status 404"),
            ("/ar/f?r=/w/", "location ^/ar/(.*)$"), ("/ar/f", "location ^/ar/(.*)$"), ("/ar/no", "status 404"), ("/m/?r=i", "return 200 /m/x"),
        ] {
            for minor in ["1.18", "1.31"] {
                let got = crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || followed_in(&conf, uri, Some(&files)).0);
                assert_eq!(got, answer, "{minor} {uri}");
            }
        }
    }

    #[test]
    fn a_missing_file_is_404_and_a_directory_without_an_index_403() {
        let conf = config("root /r; location / { } location /al/ { alias /s/; } location /auto/ { autoindex on; } location /br/ { rewrite ^/br/(.*)$ /d/$1 break; } location /mv/ { alias /s/; rewrite ^ /d/x break; }");
        let files = [("/", true), ("/r/", true), ("/r/a", false), ("/r/d/", true), ("/r/auto/", true), ("/s/", true), ("/s/b", false)];
        for (method, uri, answer) in [
            ("GET", "/a", "location /"), ("GET", "/no", "status 404"), ("HEAD", "/no", "status 404"), ("POST", "/no", "status 404"), ("GET", "/a/no", "status 404"), ("PUT", "/no", "location /"),
            ("GET", "/d/", "status 403"), ("POST", "/d/", "status 403"), ("GET", "/no/", "status 404"), ("GET", "/a/", "status 404"), ("GET", "/d", "location /"),
            ("GET", "/al/b", "location /al/"), ("GET", "/al/no", "status 404"), ("GET", "/al/", "status 403"),
            ("GET", "/auto/", "location /auto/"), ("POST", "/auto/", "status 403"), ("GET", "/auto/no/", "status 404"),
            ("GET", "/br/no", "status 404"), ("GET", "/br/", "status 403"), ("GET", "/mv/b", "status 500"),
        ] {
            assert_eq!(followed_by(method, &conf, uri, Some(&files)).0, answer, "{method} {uri}");
            if uri != "/br/" { assert!(followed_by(method, &conf, uri, None).0.starts_with("location "), "{method} {uri}") }
        }
        assert_eq!(followed_by("GET", &conf, "/no", Some(&files)).1, ["location /", "no file /r/no status=404"]);
        assert_eq!(followed_by("GET", &conf, "/d/", Some(&files)).1, ["location /", "no index in /r/d/ status=403"]);
        assert_eq!(followed_by("GET", &conf, "/no/", Some(&files)).1, ["location /", "no directory /r/no/ status=404"]);
    }

    #[test]
    fn a_missing_file_is_not_answered_when_another_handler_or_an_access_rule_may_answer() {
        for inner in ["proxy_pass http://127.0.0.1:81;", "fastcgi_pass 127.0.0.1:81;", "set $memcached_key $uri; memcached_pass 127.0.0.1:81;", "stub_status;", "empty_gif;", "flv;", "mp4;", "gzip_static on;", "deny all;", "auth_basic a; auth_basic_user_file f;", "root /$request_id;"] {
            assert_eq!(followed_with(&format!("location = /no {{ {inner} }}"), "/no", Some(&[("/", true)])).0, "location /no", "{inner}");
        }
        assert_eq!(followed_with("location / { random_index on; }", "/no/", Some(&[("/", true)])).0, "location /");
        assert_eq!(followed_with("location / { random_index on; }", "/no", Some(&[("/", true)])).0, "status 404");
    }

    #[test]
    fn the_error_page_of_a_missing_file_is_followed() {
        let conf = "root /r; error_page 404 /e; error_page 403 =200 @f; location / { } location /e { return 200 e; } location @f { return 200 f; } location /own/ { error_page 404 /none; }";
        let files: &[(&str, bool)] = &[("/", true), ("/r/", true), ("/r/d/", true)];
        assert_eq!(followed_with(conf, "/no", Some(files)).0, "return 200 e as 404");
        assert_eq!(followed_with(conf, "/d/", Some(files)).0, "return 200 f as 200");
        assert_eq!(followed_with(conf, "/own/no", Some(files)).0, "status 404");
    }

    #[test]
    fn the_steps_end_with_what_answers_500() {
        let last = |conf: &str, uri: &str| { let (answer, steps, _) = followed_with(conf, uri, Some(&[("/", true)])); (answer, steps.last().cloned().unwrap()) };
        let cycles = ("status 500".to_string(), "rewrite cycles status=500".to_string());
        assert_eq!(last("location / { rewrite ^(.*)$ $1x last; }", "/"), cycles);
        assert_eq!(last("location / { try_files /none /x; }", "/"), cycles);
        assert_eq!(last("location / { try_files /none @n; } location @n { try_files /none @n; }", "/"), cycles);
        let bad = format!("{}!", "a".repeat(60));
        assert_eq!(last("location /a/ { rewrite ^/a/(.*)$ /b/$1 last; } location ~ ^/b/(a+)+\\1$ { }", &format!("/a/{bad}")), ("status 500".to_string(), format!("pcre2_match() failed: -47 on \"/b/{bad}\" using \"^/b/(a+)+\\1$\" status=500")));
    }

    #[test]
    fn the_server_script_runs_once_before_the_search() {
        let server = "set $s 1; rewrite ^/old/(.*)$ /new/$1; location /new/ { return 200 $uri$s; } location /old/ { return 200 old; } location /n { rewrite ^ /old/q last; }";
        let (answer, steps, _) = followed(server, "/old/x");
        assert_eq!(answer, "return 200 /new/x1");
        assert_eq!(steps, ["rewrite t:3 /old/x -> /new/x (no flag)", "location /new/", "return t:3 200 /new/x1"]);
        let (answer, _, _) = followed(server, "/n");
        assert_eq!(answer, "return 200 old");
    }

    #[test]
    fn a_server_if_or_return_ends_before_the_search_and_no_location_runs_no_script() {
        let server = "if ($request_uri = /gone) { set $g 1; return 410; } rewrite ^/i/ /in/ last; location /in/ { internal; return 200 in; }";
        let (answer, steps, _) = followed(server, "/gone");
        assert_eq!((answer.as_str(), steps.len()), ("return 410 ", 2));
        let (answer, _, _) = followed(server, "/i/");
        assert_eq!(answer, "return 200 in");
        let (answer, steps, _) = followed(server, "/x");
        assert_eq!((answer.as_str(), steps), ("location -", vec!["location -".to_string()]));
    }

    #[test]
    fn regex_location_captures_are_set_and_redirects_and_failures_end() {
        let (answer, _, _) = followed("location ~ ^/(?<n>\\w+)/(\\d+)$ { return 200 $n-$2; }", "/ab/12");
        assert_eq!(answer, "return 200 ab-12");
        let (answer, _, _) = followed("location /r { rewrite ^ /s permanent; }", "/r?a=1");
        assert_eq!(answer, "redirect 301 /s?a=1");
        let (answer, _, _) = followed("location /e { set $e \"\"; rewrite ^ $e last; }", "/e");
        assert_eq!(answer, "status 500");
    }

    #[test]
    fn try_files_falls_back_to_a_uri_and_runs_the_server_script_again() {
        let server = "root /r; set $n $uri; location /a/ { try_files $uri /d /b$uri; } location /b/ { return 200 $uri:$n:$args; }";
        let files: &[(&str, bool)] = &[("/r/d", true), ("/r/a/x", true)];
        let (answer, steps, env) = followed_with(server, "/a/x?q=1", Some(files));
        assert_eq!(answer, "return 200 /b/a/x:/b/a/x:");
        assert_eq!(steps, ["location /a/", "try_files t:3 $uri /d /b$uri -> /b/a/x (fallback)", "location /b/", "return t:3 200 /b/a/x:/b/a/x:"]);
        assert!(env.internal);
        let (answer, _, _) = followed_with("location /a/ { try_files /none /b?z=2; } location /b { return 200 $uri:$args; }", "/a/?q=1", Some(&[]));
        assert_eq!(answer, "return 200 /b:z=2");
        let (answer, _, _) = followed_with(server, "/a/f", Some(&[("/r/a/f", false)]));
        assert_eq!(answer, "location /a/");
    }

    #[test]
    fn try_files_answers_its_code_and_is_skipped_without_files() {
        let conf = "root /h; location / { try_files $uri $uri/ =418; }";
        assert_eq!(followed_with(conf, "/x", Some(&[("/h/x/", true)])).0, "location /");
        assert_eq!(followed_with(conf, "/y", Some(&[("/h/x/", true)])).0, "status 418");
        assert_eq!(followed(conf, "/y").0, "location /");
    }

    #[test]
    fn try_files_with_an_unknown_variable_is_not_evaluated() {
        let conf = "root /h; location / { try_files $uri /x$pid /fb; } location /last { try_files /none /fb$pid; } location /args { try_files /none /fb?a=$pid; } location /named { try_files /none @n$pid; } location /code { try_files /x$pid =404; } location /empty { try_files /x$arg_a =404; } location @n { return 200 n; } location /fb { return 200 fb; }";
        let at = |target: &str, files: &[(&str, bool)]| { let (answer, steps, _) = followed_with(conf, target, Some(files)); (answer, steps[1..].join("|")) };
        let files = [("/h/x", false), ("/h/a", false)];
        for (target, location, written) in [
            ("/b", "/", "$uri /x$pid /fb"), ("/last", "/last", "/none /fb$pid"), ("/args", "/args", "/none /fb?a=$pid"),
            ("/named", "/named", "/none @n$pid"), ("/code", "/code", "/x$pid =404"),
        ] {
            assert_eq!(at(target, &files), (format!("location {location}"), format!("try_files t:3 unevaluated {written}")), "{target}");
        }
        assert_eq!(at("/a", &files), ("location /".into(), String::new()));
        assert_eq!(at("/empty", &files), ("location /empty".into(), String::new()));
        assert_eq!(at("/empty", &[]), ("status 404".into(), String::new()));
    }

    #[test]
    fn try_files_redirects_count_against_the_uri_changes() {
        let (answer, steps, env) = followed_with("location / { try_files /none /l$uri; }", "/", Some(&[]));
        assert_eq!(answer, "status 500");
        assert_eq!(steps.iter().filter(|s| s.starts_with("location")).count(), 11);
        assert!(env.logged.last().is_some_and(|l| l.1.starts_with("rewrite or internal redirection cycle while internally redirecting to")));
    }

    #[test]
    fn try_files_goes_on_in_a_named_location_without_the_server_script() {
        let server = "set $n $uri; rewrite ^/a/(.*)$ /b/$1; location ~ ^/b/(.*)$ { set $n kept; try_files /none @n; } location @n { internal; return 200 $uri:$args:$n:$1; }";
        let (answer, steps, env) = followed_with(server, "/a/x?q=1", Some(&[]));
        assert_eq!(answer, "return 200 /b/x:q=1:kept:x");
        assert_eq!(steps[2..], ["try_files t:3 /none @n -> @n (fallback)", "location @n", "return t:3 200 /b/x:q=1:kept:x"]);
        assert!(env.internal);
        let (answer, steps, _) = followed_with("location / { try_files /none @n; } location @n { }", "/x", Some(&[]));
        assert_eq!((answer.as_str(), steps.last().map(String::as_str)), ("status 404", Some("no file /p/html/x status=404")));
        let (answer, _, _) = followed_with("location / { try_files /none @n; } location @n { rewrite ^ /i/ last; } location /i/ { internal; return 200 $uri; }", "/x", Some(&[]));
        assert_eq!(answer, "return 200 /i/");
    }

    #[test]
    fn a_named_location_that_is_missing_or_loops_answers_500() {
        let (answer, _, env) = followed_with("location / { try_files /none @no; }", "/x", Some(&[]));
        assert_eq!((answer.as_str(), env.logged.last().map(|l| l.1.as_str())), ("status 500", Some("could not find named location \"@no\"")));
        let (answer, steps, env) = followed_with("location / { try_files /none @n; } location @n { try_files /none @n; }", "/x", Some(&[]));
        assert_eq!((answer.as_str(), steps.iter().filter(|s| s.starts_with("location")).count()), ("status 500", 11));
        assert_eq!(env.logged.last().map(|l| l.1.as_str()), Some("rewrite or internal redirection cycle while redirect to named location \"@n\""));
    }

    fn at(minor: &str, locations: &str, target: &str, files: &[(&str, bool)]) -> String {
        let version = crate::nginx_version::NginxVersion::find(minor).unwrap();
        crate::nginx_version::with(Some(version), || {
            let main = format!("events {{ }}\nhttp {{\nmap $uri $grow {{ ~^/./(.*)$ \"\"; }}\nserver {{ listen 80; {locations} }}\n}}");
            followed_in(&read(&main), target, Some(files)).0
        })
    }

    #[test]
    fn a_try_files_name_that_grows_under_an_alias_is_whole_from_1_31() {
        let conf = "location /l/ { alias /w/; try_files /l/$1$grow =404; } location /m/ { alias /w/; try_files /none /m//fb/$1$grow; } location /s/ { root /w; try_files /none /fb/$1$grow; } location /fb/ { return 200 $uri; }";
        let files = [("/w/file", false)];
        for minor in ["1.18", "1.29", "1.30"] {
            assert_eq!(at(minor, conf, "/l/file", &files), "status 404", "{minor}");
            assert_eq!(at(minor, conf, "/m/abcdef", &files), "return 200 /fb/ab/abc", "{minor}");
            assert_eq!(at(minor, conf, "/s/abcdef", &files), "return 200 /fb/abcdef", "{minor}");
        }
        assert_eq!(at("1.31", conf, "/l/file", &files), "location /l/");
        assert_eq!(at("1.31", conf, "/m/abcdef", &files), "return 200 /fb/abcdef");
        assert_eq!(at("1.31", conf, "/s/abcdef", &files), "return 200 /fb/abcdef");
    }

    #[test]
    fn a_volatile_geo_keeps_the_value_read_while_measuring_a_try_files_name() {
        let answer = |volatile: &str| {
            crate::nginx_version::with(crate::nginx_version::NginxVersion::find("1.31").ok(), || {
                let http = format!("map $uri $grow {{ ~^/./(.*)$ \"\"; }} map $1 $ip {{ {volatile} abcdef 10.0.0.1; }} geo $ip $g {{ {volatile} default no; 10.0.0.0/8 ten; }}");
                let main = format!("events {{ }}\nhttp {{\n{http}\nserver {{ listen 80; location /s/ {{ root /w; try_files /none /fb/$g$grow; }} location /fb/ {{ return 200 $uri; }} }}\n}}");
                followed_in(&read(&main), "/s/abcdef", Some(&[])).0
            })
        };
        assert_eq!([answer("volatile;"), answer("")], ["return 200 /fb/no", "return 200 /fb/no"]);
    }

    #[test]
    fn an_alias_prefix_is_cut_only_from_names_with_variables() {
        let conf = "location /u/ { alias /w/; try_files $uri /u//fb$uri; } location /p/ { alias /w/; try_files /p/file /q; } location /fb/ { return 200 $uri; } location /q { return 200 q; }";
        for minor in ["1.29", "1.30", "1.31"] {
            assert_eq!(at(minor, conf, "/u/file", &[("/w/file", false)]), "location /u/");
            assert_eq!(at(minor, conf, "/u/no", &[("/w/file", false)]), "return 200 /fb/u/no");
            assert_eq!(at(minor, conf, "/p/x", &[("/w/file", false)]), "return 200 q");
        }
    }

    #[test]
    fn try_files_under_an_alias_answers_500_after_a_rewrite_with_break() {
        let conf = "rewrite ^/z/(.*)$ /l/$1 break; rewrite ^/y/(.*)$ /l/$1; location /l/ { alias /w/; try_files $uri =404; } location /c/ { alias /w/; rewrite ^/c/(.*)$ /b/$1 break; try_files /none =410; } location /r/ { root /w; rewrite ^/r/(.*)$ /$1 break; try_files $uri =410; } location /i/ { rewrite ^ /none break; try_files /none /l/file; }";
        let files = [("/w/file", false)];
        for minor in ["1.18", "1.30", "1.31"] {
            assert_eq!(at(minor, conf, "/z/file", &files), "status 500");
            assert_eq!(at(minor, conf, "/y/file", &files), "location /l/");
            assert_eq!(at(minor, conf, "/c/x", &files), "status 500");
            assert_eq!(at(minor, conf, "/r/file", &files), "location /r/");
            assert_eq!(at(minor, conf, "/i/x", &files), "location /l/");
        }
        let (_, _, env) = followed("location /c/ { alias /w/; rewrite ^ /b break; try_files /none =410; }", "/c/x");
        assert_eq!(env.logged, [("alert".to_string(), "\"alias\" cannot be used in location \"/c/\" where URI was rewritten".to_string())]);
    }

    #[test]
    fn a_directory_uri_goes_on_at_its_index_file() {
        let server = "root /r; index a.htm b.html; set $n $uri; location /i/ { } location ~ \\.html$ { internal; return 200 $uri:$args:$n:$request_uri; } location /abs/ { index no /x.html; }";
        let files: &[(&str, bool)] = &[("/r/i/", true), ("/r/i/b.html", false), ("/r/abs/", true), ("/r/file", false)];
        let (answer, steps, _) = followed_with(server, "/i/?q=1", Some(files));
        assert_eq!(answer, "return 200 /i/b.html:q=1:/i/b.html:/i/?q=1");
        assert_eq!(steps[..3], ["location /i/", "index -> /i/b.html?q=1", "location ~ \\.html$"].map(|s| s.replace("~ \\.html$", &config(server).servers[0].locations[1].path)));
        assert_eq!(followed_with(server, "/abs/", Some(files)).0, "return 200 /x.html::/x.html:/abs/");
        assert_eq!(followed_with(server, "/i/none/", Some(files)).0, "status 404");
        assert_eq!(followed_with(server, "/abs/none/", Some(files)).0, "status 404");
        assert_eq!(followed(server, "/i/").0, "location /i/");
        assert_eq!(followed("index /x; location = /x { return 200 x; } location / { }", "/").0, "return 200 x");
    }

    #[test]
    fn index_is_left_to_other_handlers_and_methods() {
        let files: &[(&str, bool)] = &[("/r/", true), ("/r/index.html", false)];
        let conf = |inner: &str| format!("root /r; location = / {{ {inner} }} location / {{ return 200 $uri; }}");
        assert_eq!(followed_with(&conf(""), "/", Some(files)).0, "return 200 /index.html");
        for inner in ["proxy_pass http://127.0.0.1:81;", "fastcgi_pass 127.0.0.1:81;", "set $memcached_key $uri; memcached_pass 127.0.0.1:81;", "stub_status;", "empty_gif;", "random_index on;"] {
            assert_eq!(followed_with(&conf(inner), "/", Some(files)).0, "location /", "{inner}");
        }
        let config = config(&conf(""));
        let mut env = Asked { method: "PUT".into(), uri: "/".into(), target: "/".into(), files: Some(vec![("/r/index.html".into(), false)]), ..Asked::default() };
        assert_eq!(follow(&config.servers[0], &mut env, &Steps::default()).answer, Answer::Location(Some(0)));
    }

    #[test]
    fn index_follows_a_directory_found_by_try_files_and_an_alias() {
        let conf = "location /t/ { root /r; try_files $uri/ =404; } location /a/ { alias /w/; } location /b/ { alias /w/; rewrite ^ /b/s/ break; } location ~ html$ { return 200 $uri; } location ~ ^/v/ { alias /w/s/; }";
        let files: &[(&str, bool)] = &[("/r/t/", true), ("/r/t/index.html", false), ("/w/", true), ("/w/s/", true), ("/w/s/index.html", false)];
        assert_eq!(followed_with(conf, "/t/", Some(files)).0, "return 200 /t/index.html");
        assert_eq!(followed_with(conf, "/a/s/", Some(files)).0, "return 200 /a/s/index.html");
        assert_eq!(followed_with(conf, "/v/y/", Some(files)).0, "return 200 /v/y/index.html");
        let (answer, _, env) = followed_with(conf, "/b/x", Some(files));
        assert_eq!(answer, "status 500");
        assert_eq!(env.logged, [("alert".to_string(), "\"alias\" cannot be used in location \"/b/\" where URI was rewritten".to_string())]);
    }

    #[test]
    fn index_redirects_count_against_the_uri_changes() {
        let (answer, steps, env) = followed("location / { index /; }", "/");
        assert_eq!((answer.as_str(), steps.iter().filter(|s| s.starts_with("location")).count()), ("status 500", 11));
        assert_eq!(env.logged.last().map(|l| l.1.as_str()), Some("rewrite or internal redirection cycle while internally redirecting to \"/\""));
    }

    #[test]
    fn error_page_redirects_to_a_uri_and_runs_the_server_script_again() {
        let server = "set $n $uri; rewrite ^/old$ /e; error_page 404 /e?c=1; error_page 403 /p$uri?$args; location /a { return 404; } location /b { return 403; } location /o { error_page 404 /old; return 404; } location /t { return 404 text; } location /i/ { internal; } location / { return 200 $request_method:$uri:$args:$n; }";
        let (answer, steps, env) = followed(server, "/a?q=1");
        assert_eq!(answer, "return 200 GET:/e:c=1:/e as 404");
        assert_eq!(steps, ["location /a", "return t:3 404", "error_page 404 -> /e?c=1", "location /", "return t:3 200 GET:/e:c=1:/e"]);
        assert!(env.internal);
        assert_eq!(followed(server, "/b?q=1").0, "return 200 GET:/p/b:q=1:/p/b as 403");
        assert_eq!(followed(server, "/o").0, "return 200 GET:/e::/old as 404");
        assert_eq!(followed(server, "/t").0, "return 404 text");
        assert_eq!(followed(server, "/i/x").0, "return 200 GET:/e:c=1:/e as 404");
    }

    #[test]
    fn error_page_keeps_only_the_method_head() {
        let config = config("error_page 404 /e; error_page 403 @n; location /a { return 404; } location /b { return 403; } location / { return 200; } location @n { return 200; }");
        for (method, uri, after) in [("POST", "/a", "GET"), ("HEAD", "/a", "HEAD"), ("POST", "/b", "POST")] {
            let mut env = Asked { method: method.into(), uri: uri.into(), target: uri.into(), ..Asked::default() };
            follow(&config.servers[0], &mut env, &Steps::default());
            assert_eq!(env.method, after, "{method} {uri}");
        }
    }

    #[test]
    fn error_page_changes_the_status() {
        let conf = "location /a { error_page 404 =200 /e; return 404; } location /b { error_page 404 = /e; return 404; } location /c { error_page 404 =410 /e; return 404; } location /d { error_page 404 =200 /f; return 404; } location /g { error_page 497 /e; return 497; } location /r { error_page 302 /e; return 302 /to; } location /w { error_page 301 =200 /e; rewrite ^ /to permanent; } location /s { error_page 404 /static; return 404; } location /static { } location /e { return 200 e; } location /f { return 403; }";
        for (uri, answer) in [("/a", "return 200 e as 200"), ("/b", "return 200 e"), ("/c", "return 200 e as 410"), ("/d", "return 403 "), ("/g", "return 200 e as 400"), ("/r", "return 200 e as 302 to /to"), ("/w", "return 200 e as 200 to /to"), ("/s", "location /static as 404")] {
            assert_eq!(followed(conf, uri).0, answer, "{uri}");
        }
    }

    #[test]
    fn error_page_goes_on_in_a_named_location() {
        let server = "set $n $uri; location /a { set $n kept; error_page 404 = @n; return 404; } location /m { error_page 404 =200 @no; error_page 500 /a; return 404; } location /t { error_page 404 @n; try_files /none =404; } location @n { internal; return 200 $uri:$args:$n; }";
        let (answer, steps, _) = followed(server, "/a?q=1");
        assert_eq!((answer.as_str(), steps[2..4].join(" ")), ("return 200 /a:q=1:kept", "error_page 404 -> @n location @n".to_string()));
        let (answer, _, env) = followed(server, "/m");
        assert_eq!((answer.as_str(), env.logged.last().map(|l| l.1.as_str())), ("status 500", Some("could not find named location \"@no\"")));
        assert_eq!(followed_with(server, "/t", Some(&[])).0, "return 200 /t::/t as 404");
    }

    #[test]
    fn one_error_page_is_followed_and_none_after_the_uri_changes_end() {
        let once = "error_page 404 /e; error_page 403 /f; location /a { return 404; } location /e { return 403; } location /f { return 200 f; }";
        assert_eq!(followed(once, "/a").0, "return 403 ");
        let (answer, steps, _) = followed("error_page 500 /e; location / { rewrite ^(.*)$ $1x last; } location /e { return 200 e; }", "/");
        assert_eq!((answer.as_str(), steps.iter().any(|s| s.starts_with("error_page"))), ("status 500", false));
        let (answer, _, env) = followed("error_page 404 /e; location ~ \"^/x{0,9}$\" { rewrite ^ ${uri}x last; } location / { return 404; }", "/");
        assert_eq!((answer.as_str(), env.logged.last().map(|l| l.1.as_str())), ("status 500", Some("rewrite or internal redirection cycle while internally redirecting to \"/e\"")));
        for conf in ["location / { error_page 444 /e; return 444; } location /e { return 200 e; }", "location / { error_page 408 /e; return 408; } location /e { return 200 e; }"] {
            assert!(followed(conf, "/").0.starts_with("return 4"), "{conf}");
        }
    }

    #[test]
    fn a_server_script_after_a_redirect_uses_the_error_page_of_the_server() {
        let conf = "error_page 403 =200 /s; if ($uri = /x) { return 403; } location /a { error_page 403 =200 /l; try_files /none /x; } location /s { return 200 s; } location /l { return 200 l; }";
        assert_eq!(followed_with(conf, "/a", Some(&[])).0, "return 200 s as 200");
    }

    #[test]
    fn an_error_page_to_a_url_redirects() {
        for (code, status) in [("", 302), ("=", 302), ("=200", 302), ("=404", 302), ("=301", 301), ("=302", 302), ("=303", 303), ("=307", 307), ("=308", 308)] {
            let conf = format!("location / {{ error_page 404 {code} https://b$uri?$args; return 404; }}");
            let (answer, steps, _) = followed(&conf, "/x?q=1");
            assert_eq!(answer, format!("redirect {status} https://b/x?q=1"), "{code}");
            assert_eq!(steps.last().map(String::as_str), Some("error_page 404 -> https://b/x?q=1"));
        }
        let again = "error_page 302 /e; location /a { error_page 404 https://b/; return 404; } location /m { error_page 302 https://c/; return 302 /to; } location /e { return 200 e; }";
        assert_eq!(followed(again, "/a").0, "redirect 302 https://b/");
        assert_eq!(followed(again, "/m").0, "redirect 302 https://c/");
    }

    #[test]
    fn recursive_error_pages_follow_an_error_inside_the_page() {
        let conf = "recursive_error_pages on; error_page 404 /e; error_page 403 =410 /f; error_page 410 https://b/; location /a { return 404; } location /e { return 403; } location /f { return 200 f; } location /u { error_page 404 /g; return 404; } location /g { return 410; } location /m { error_page 302 /a; return 302 /to; } location /n { error_page 404 /o; return 404; } location /o { return 402; }";
        for (uri, answer) in [("/a", "return 200 f as 410"), ("/u", "redirect 302 https://b/"), ("/m", "return 200 f as 410 to /to"), ("/n", "return 402 ")] {
            assert_eq!(followed(conf, uri).0, answer, "{uri}");
        }
    }

    #[test]
    fn the_level_that_answers_says_whether_the_next_error_is_followed() {
        let conf = "error_page 403 /f; location /a { recursive_error_pages on; error_page 404 /e; return 404; } location /b { error_page 404 /r; return 404; } location /e { return 403; } location /r { recursive_error_pages on; return 403; } location /f { return 403; }";
        let (answer, steps, _) = followed(conf, "/a");
        assert_eq!((answer.as_str(), steps.iter().filter(|s| s.starts_with("error_page")).count()), ("return 403 ", 2));
        let (answer, steps, _) = followed(conf, "/b");
        assert_eq!((answer.as_str(), steps.iter().filter(|s| s.starts_with("error_page")).count()), ("return 403 ", 1));
    }

    #[test]
    fn recursive_error_pages_end_with_the_uri_changes() {
        for page in ["/l", "@l"] {
            let conf = format!("recursive_error_pages on; error_page 404 {page}; error_page 500 /e; location / {{ return 404; }} location @l {{ return 404; }} location /e {{ return 200 e; }}");
            let (answer, steps, env) = followed(&conf, "/");
            assert_eq!((answer.as_str(), steps.iter().filter(|s| s.starts_with("location")).count()), ("status 500", 11), "{page}");
            assert!(env.logged.last().is_some_and(|l| l.1.starts_with("rewrite or internal redirection cycle while")), "{page}");
        }
    }

    const RULED: &str = "location / { deny all; try_files $uri @app; } location /range { allow 10.0.0.0/8; deny all; try_files $uri @app; } location /allow { allow all; try_files $uri @app; } location /only { allow 10.0.0.0/8; try_files $uri @app; } location /any { satisfy any; deny all; try_files $uri @app; } location /anyone { satisfy any; allow all; try_files $uri @app; } location /limit { limit_except GET { deny all; } try_files $uri @app; } location /some { limit_except GET { allow 10.0.0.0/8; deny all; } try_files $uri @app; } location /page { deny all; error_page 403 = @app; try_files $uri =404; } location /if { if ($arg_a) { return 200 a; } deny all; try_files $uri @app; } location @app { return 200 app; }";

    fn from(method: &str, locations: &str, target: &str, client: Option<&str>) -> (String, Vec<String>) {
        let config = config(locations);
        let mut env = Asked { method: method.into(), uri: target.split('?').next().unwrap().into(), target: target.into(), files: Some(Vec::new()), client: client.map(|c| c.parse().unwrap()), ..Asked::default() };
        let f = follow(&config.servers[0], &mut env, &Steps::default());
        let answer = match f.answer {
            Answer::Return(code, text) => format!("{code} {}", crate::script::render(text, &env).text),
            Answer::Status(code) => code.to_string(),
            Answer::Location(_) => "open".into(),
            Answer::Redirect(code, to) => format!("{code} {to}"),
        };
        (answer, f.steps.into_iter().filter_map(|s| match s { Step::Said(s) if s.starts_with("access ") || s.starts_with("auth_") => Some(s), _ => None }).collect())
    }

    #[test]
    fn allow_and_deny_are_looked_at_before_try_files() {
        let (inside, outside) = (Some("10.0.0.1"), Some("192.0.2.7"));
        let (denied, open) = (&["access status=403"][..], &["access unevaluated"][..]);
        for (method, target, client, answer, access) in [
            ("GET", "/x", None, "403", denied), ("GET", "/x", inside, "403", denied),
            ("GET", "/range", None, "open", open), ("GET", "/range", inside, "200 app", &[]), ("GET", "/range", outside, "403", denied),
            ("GET", "/allow", None, "200 app", &[]), ("GET", "/allow", outside, "200 app", &[]),
            ("GET", "/only", None, "200 app", &[]), ("GET", "/only", outside, "200 app", &[]),
            ("GET", "/any", None, "open", open), ("GET", "/any", inside, "open", open), ("GET", "/anyone", None, "200 app", &[]),
            ("GET", "/limit", None, "200 app", &[]), ("POST", "/limit", None, "403", denied),
            ("POST", "/some", None, "open", open), ("POST", "/some", inside, "open", &[]), ("POST", "/some", outside, "403", denied),
            ("GET", "/page", None, "200 app", denied), ("GET", "/if?a=1", None, "200 a", &[]), ("GET", "/if", None, "403", denied),
        ] {
            let (said, steps) = from(method, RULED, target, client);
            assert_eq!((said.as_str(), steps.iter().map(String::as_str).collect::<Vec<_>>()), (answer, access.to_vec()), "{method} {target} {client:?}");
        }
    }

    #[test]
    fn auth_basic_and_auth_request_are_looked_at_before_try_files() {
        let (inside, outside) = (Some("10.0.0.1"), Some("192.0.2.7"));
        let (denied, open, basic, request) = (&["access status=403"][..], &["access unevaluated"][..], &["auth_basic unevaluated"][..], &["auth_request unevaluated"][..]);
        let (user, ask, range) = ("auth_basic r; auth_basic_user_file u;", "auth_request /auth;", "allow 10.0.0.0/8; deny all;");
        let app = |steps: &'static [&'static str]| if steps.is_empty() { "200 app" } else if steps == denied { "403" } else { "open" };
        for (outer, rules, client, steps) in [
            ("", user, None, basic), ("", ask, None, request), ("", &format!("{ask} {user}"), None, basic), (user, "", None, basic), (ask, "", None, request),
            ("", "auth_basic off; auth_basic_user_file u;", None, &[]), ("", "auth_request off;", None, &[]), ("", "auth_basic r;", None, &[]), ("", "auth_basic_user_file u;", None, &[]),
            (user, "auth_basic off;", None, &[]), (ask, "auth_request off;", None, &[]), (user, &format!("auth_basic off; {ask}"), None, request),
            ("", "set $r off; auth_basic $r; auth_basic_user_file u;", None, &[]), ("", "set $r on; auth_basic $r; auth_basic_user_file u;", None, basic), ("", "auth_basic $pid; auth_basic_user_file u;", None, basic),
            ("", &format!("{user} deny all;"), None, denied), ("", &format!("{ask} deny all;"), None, denied), ("", &format!("{user} allow all;"), None, basic),
            ("", &format!("{user} {range}"), None, open), ("", &format!("{user} {range}"), inside, basic), ("", &format!("{ask} {range}"), inside, request), ("", &format!("{user} {range}"), outside, denied),
            ("", &format!("satisfy any; {user} {range}"), None, basic), ("", &format!("satisfy any; {user} {range}"), inside, &[]), ("", &format!("satisfy any; {user} {range}"), outside, basic),
            ("", &format!("satisfy any; {ask} {range}"), None, request), ("", &format!("satisfy any; {ask} {range}"), inside, &[]), ("", &format!("satisfy any; {ask} {range}"), outside, request),
            ("", &format!("satisfy any; {user} allow 10.0.0.0/8;"), None, basic), ("", &format!("satisfy any; {user} allow 10.0.0.0/8;"), inside, &[]), ("", &format!("satisfy any; {user} allow 10.0.0.0/8;"), outside, basic),
            ("", &format!("satisfy any; {user} allow 10.0.0.0/8; allow all;"), None, &[]), ("", &format!("satisfy any; {user} deny all;"), None, basic), ("", &format!("satisfy any; {user}"), None, basic),
            ("", &format!("satisfy any; auth_basic off; auth_basic_user_file u; {range}"), outside, open),
        ] {
            let conf = format!("{outer} location / {{ {rules} try_files $uri @app; }} location @app {{ auth_basic off; auth_request off; return 200 app; }}");
            let (said, found) = from("GET", &conf, "/x", client);
            assert_eq!((said.as_str(), found.iter().map(String::as_str).collect::<Vec<_>>()), (app(steps), steps.to_vec()), "{conf} {client:?}");
        }
    }

    #[test]
    fn auth_basic_in_a_taken_limit_except_or_after_an_if_that_returns() {
        let conf = "location /limit { limit_except GET { auth_basic r; auth_basic_user_file u; } try_files $uri @app; } location /off { auth_basic r; auth_basic_user_file u; limit_except GET { auth_basic off; } try_files $uri @app; } location /if { if ($arg_a) { return 200 a; } auth_basic r; auth_basic_user_file u; auth_request /auth; try_files $uri @app; } location @app { return 200 app; }";
        let basic = &["auth_basic unevaluated"][..];
        for (method, target, answer, steps) in [
            ("GET", "/limit", "200 app", &[][..]), ("POST", "/limit", "open", basic), ("GET", "/off", "open", basic), ("POST", "/off", "open", &[]),
            ("GET", "/if?a=1", "200 a", &[]), ("GET", "/if", "open", basic),
        ] {
            let (said, found) = from(method, conf, target, None);
            assert_eq!((said.as_str(), found.iter().map(String::as_str).collect::<Vec<_>>()), (answer, steps.to_vec()), "{method} {target}");
        }
    }

    #[test]
    fn a_location_without_try_files_says_nothing_of_auth_basic_and_auth_request() {
        for rules in ["auth_basic r; auth_basic_user_file u;", "auth_request /auth;"] {
            assert_eq!(from("GET", &format!("location / {{ {rules} proxy_pass http://127.0.0.1:81; }}"), "/x", None), ("open".into(), Vec::new()), "{rules}");
        }
    }

    #[test]
    fn a_location_without_try_files_leaves_allow_and_deny_open() {
        for rules in ["deny all;", "allow 10.0.0.0/8; deny all;", "satisfy any; deny all;", "allow all;", "limit_except GET { deny all; }"] {
            for (method, client) in [("GET", None), ("GET", Some("192.0.2.7")), ("GET", Some("10.0.0.1")), ("POST", None)] {
                assert_eq!(from(method, &format!("location / {{ {rules} proxy_pass http://127.0.0.1:81; }}"), "/x", client), ("open".into(), Vec::new()), "{rules} {method} {client:?}");
            }
        }
    }
}
