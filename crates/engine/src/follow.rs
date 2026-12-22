use crate::backtrack::Steps;
use crate::conf::kind::Kind;
use crate::conf::{LevelOf, Match, ServerOf};
use crate::location::Fallback;
use crate::pattern::Failed;
use crate::route;
use crate::map::{Map, Picked};
use crate::script::{At, Env, Script, Scripted, Stop, Value, run};
use crate::vars::{Part, Template, Var, bytes, text};

pub const URI_CHANGES: usize = 11;

pub type Captures = Vec<(String, Vec<u8>)>;

pub fn located<K: Kind>(server: &ServerOf<K>, uri: &str, steps: &Steps) -> Result<(Option<usize>, Option<Captures>), Failed> {
    let (_, found, regex, failed) = route::search(server, uri, steps);
    if let Some(failed) = failed { return Err(failed) }
    let Some((i, spans)) = regex else { return Ok((found, None)) };
    let Match::Regex(re) = &server.locations[i].kind else { return Ok((found, None)) };
    let subject = crate::vars::bytes(uri);
    let Some(caps) = re.found(&subject, spans) else { return Ok((found, None)) };
    let at = |i: usize| caps.get(i).to_vec();
    let mut captures: Captures = (0..caps.count()).map(|i| (i.to_string(), at(i))).collect();
    captures.extend(re.names().enumerate().filter_map(|(i, name)| Some((name?.to_string(), at(i)))));
    Ok((found, Some(captures)))
}

pub fn relocated<K: Kind>(server: &ServerOf<K>, env: &mut impl Env, steps: &Steps) -> Result<Option<usize>, Failed> {
    let (found, captures) = located(server, &env.uri(), steps)?;
    if let Some(captures) = captures { env.set_captures(captures) }
    Ok(found)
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
}

pub fn follow<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps) -> Followed<'l, K> {
    let mut out = Followed { steps: Vec::new(), level: &server.level, answer: Answer::Status(500) };
    let mut changes = URI_CHANGES;
    let mut valid = true;
    if server_script(server, env, steps, &mut out, &mut valid) { return out }
    let mut named = None;
    loop {
        let found = match named.take() {
            Some(i) => Some(i),
            None => match relocated(server, env, steps) {
                Ok(found) => found,
                Err(failed) => { env.log("alert", &failed.0); return out }
            },
        };
        out.steps.push(Step::Location(found));
        out.level = found.map_or(&server.level, |i| &server.locations[i].level);
        if out.level.internal && !env.internal() { out.answer = Answer::Status(404); return out }
        if found.is_none() { out.answer = Answer::Location(None); return out }
        env.enter(out.level);
        let mut s = Script::new(out.level, true);
        let stop = run(env, &out.level.script, &mut s, steps);
        out.steps.extend(s.said.take().unwrap_or_default().into_iter().map(Step::Said));
        out.level = s.level;
        valid &= !s.moved || s.changed;
        out.answer = match stop {
            Stop::Return(code, text) => Answer::Return(code, text),
            Stop::Redirect(code, location) => Answer::Redirect(code, location),
            Stop::Fail => Answer::Status(500),
            Stop::No | Stop::Yes if s.changed => {
                changes -= 1;
                if changes == 0 {
                    env.log("error", &format!("rewrite or internal redirection cycle while processing \"{}\"", env.uri()));
                    out.answer = Answer::Status(500);
                    return out
                }
                continue
            }
            Stop::No | Stop::Yes => match tried(out.level, env, valid, steps) {
                Some(Tried::Rewritten) => {
                    rewritten(server, env, found);
                    Answer::Status(500)
                }
                Some(Tried::Status(code)) => Answer::Status(code),
                Some(Tried::Uri(said, name)) if name.starts_with('@') => {
                    out.steps.push(Step::Said(said));
                    out.answer = Answer::Status(500);
                    changes -= 1;
                    if changes == 0 {
                        env.log("error", &format!("rewrite or internal redirection cycle while redirect to named location \"{name}\""));
                        return out
                    }
                    named = server.locations.iter().position(|l| matches!(l.kind, Match::Named) && l.path == name);
                    if named.is_none() {
                        env.log("error", &format!("could not find named location \"{name}\""));
                        return out
                    }
                    env.set_internal();
                    continue
                }
                Some(Tried::Uri(said, uri)) => {
                    let path = uri.split_once('?').map_or(uri.as_str(), |(p, _)| p).to_string();
                    if redirected(server, env, steps, &mut out, (&mut changes, &mut valid), (said, path, uri)) { return out }
                    continue
                }
                Some(Tried::Unknown) => Answer::Location(found),
                None => match indexed(out.level, env, valid) {
                    Some(Indexed::Rewritten) => {
                        rewritten(server, env, found);
                        Answer::Status(500)
                    }
                    Some(Indexed::Uri(uri)) => {
                        let target = format!("{uri}{}", env.args());
                        if redirected(server, env, steps, &mut out, (&mut changes, &mut valid), (format!("index -> {target}"), uri, target)) { return out }
                        continue
                    }
                    None => Answer::Location(found),
                },
            },
        };
        return out
    }
}

fn rewritten<K: Kind>(server: &ServerOf<K>, env: &mut impl Env, found: Option<usize>) {
    let name = found.map_or("", |i| server.locations[i].path.as_str());
    env.log("alert", &format!("\"alias\" cannot be used in location \"{name}\" where URI was rewritten"));
}

fn redirected<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>, (changes, valid): (&mut usize, &mut bool), (said, path, target): (String, String, String)) -> bool {
    out.steps.push(Step::Said(said));
    *changes -= 1;
    if *changes == 0 {
        env.log("error", &format!("rewrite or internal redirection cycle while internally redirecting to \"{target}\""));
        out.answer = Answer::Status(500);
        return true
    }
    env.redirect(path, target);
    env.set_internal();
    *valid = true;
    server_script(server, env, steps, out, valid)
}

fn server_script<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>, valid: &mut bool) -> bool {
    if server.level.script.is_empty() { return false }
    env.enter(&server.level);
    let mut s = Script { proxied: false, ..Script::new(&server.level, true) };
    let stop = run(env, &server.level.script, &mut s, steps);
    out.steps.extend(s.said.take().unwrap_or_default().into_iter().map(Step::Said));
    *valid &= !s.moved || s.changed;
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
    Rewritten,
}

fn indexed<K: Kind>(level: &LevelOf<K>, env: &impl Env, valid: bool) -> Option<Indexed> {
    let Value::Known(method) = env.value(&Var::RequestMethod) else { return None };
    let (method, uri) = (text(&method), env.uri());
    let level = route::limited(level, &method).unwrap_or(level);
    if !crate::index::handled(level, &method, &uri) { return None }
    let known = |t: &Template| crate::script::render(t, env).known().map(str::to_string);
    let absolute = level.index.first().is_some_and(|t| matches!(t.0.first(), Some(Part::Text(s)) if s.starts_with('/')) && t.0.len() == 1);
    if level.alias.is_some() && !valid && !absolute { return Some(Indexed::Rewritten) }
    let dir = match (&level.alias, level.alias_len) {
        (Some(alias), Some(n)) => Some(format!("{}{}", alias.display(), uri.get(n..).unwrap_or_default())),
        (Some(alias), None) => level.alias_vars.as_ref().map_or_else(|| Some(alias.display().to_string()), known),
        (None, _) => level.root_vars.as_ref().map_or_else(|| Some(level.root.display().to_string()), known).map(|root| format!("{root}{uri}")),
    };
    let ask = |name: &str, op: char| env.file(&format!("{}{name}", dir.as_ref()?), op);
    crate::index::target(level.index.iter().map(known), &uri, |name| ask(name, 'e'), || ask("", 'd')).map(Indexed::Uri)
}

fn tried<K: Kind>(level: &LevelOf<K>, env: &mut impl Env, valid: bool, steps: &Steps) -> Option<Tried> {
    let tf = level.try_files.as_deref()?;
    if level.alias.is_some() && !valid { return Some(Tried::Rewritten) }
    if env.file("/", 'e').is_none() { return Some(Tried::Unknown) }
    let mut maps = Vec::new();
    for (t, wants_dir) in &tf.files {
        let (opened, _) = name(t, level, env, &mut maps, steps);
        let dir = crate::try_files::dir(level, |t| crate::script::render(t, env).text);
        let path = format!("{}{opened}", dir.display());
        if env.file(&path, 'e') == Some(true) && env.file(&path, 'd') == Some(*wants_dir) {
            let uri = match (&level.alias, level.alias_len) {
                (Some(_), Some(n)) => format!("{}{opened}", env.uri().get(..n).unwrap_or_default()),
                (Some(_), None) if *wants_dir => env.uri(),
                _ => opened,
            };
            if uri != env.uri() {
                let target = format!("{uri}{}", env.args());
                env.redirect(uri, target);
            }
            return None
        }
    }
    Some(match &tf.fallback {
        Fallback::Status(code) => Tried::Status(*code),
        Fallback::Uri(t) => {
            let (_, uri) = name(t, level, env, &mut maps, steps);
            Tried::Uri(format!("try_files {} {} -> {uri} (fallback)", tf.at, tf.written), uri)
        }
    })
}

type Maps = Vec<(*const Map, Value)>;

fn name<K: Kind>(t: &Template, level: &LevelOf<K>, env: &mut impl Env, maps: &mut Maps, steps: &Steps) -> (String, String) {
    let measured = bytes(&evaluated(t, env, maps, true, steps)).len();
    let name = evaluated(t, env, maps, false, steps);
    let alias = level.alias.as_ref().and(level.alias_len).filter(|_| t.0.iter().any(|p| matches!(p, Part::Var(_))));
    crate::try_files::unaliased(&name, measured, alias, &env.uri())
}

fn evaluated(t: &Template, env: &mut impl Env, maps: &mut Maps, flush: bool, steps: &Steps) -> String {
    let mut out = String::new();
    for part in &t.0 {
        let value = match part {
            Part::Text(s) => { out.push_str(s); continue }
            Part::Var(Var::Map(slot)) => slot.0.get().map_or(Value::Unknown, |map| mapped(map, env, maps, flush, steps)),
            Part::Var(var) => env.value(var),
        };
        if let Value::Known(b) = value { out.push_str(&text(&b)) }
    }
    out
}

fn mapped(map: &Map, env: &mut impl Env, maps: &mut Maps, flush: bool, steps: &Steps) -> Value {
    let key = std::ptr::from_ref(map);
    if flush && map.volatile { maps.retain(|m| m.0 != key) }
    if let Some(m) = maps.iter().find(|m| m.0 == key) { return m.1.clone() }
    let value = crate::map::evaluate(map, env, steps);
    if let Picked::Found(_, captures) = crate::map::pick(map, env, steps, &mut |_| {}) && !captures.is_empty() {
        env.set_captures(captures.into_iter().map(|(name, value)| (name, bytes(&value))).collect());
    }
    maps.push((key, value.clone()));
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
        let server = &config.servers[0];
        let uri = target.split('?').next().unwrap_or_default();
        let files = files.map(|f| f.iter().map(|(p, d)| (p.to_string(), *d)).collect());
        let mut env = Asked { method: "GET".into(), uri: uri.into(), target: target.into(), files, ..Asked::default() };
        let f = follow(server, &mut env, &Steps::default());
        let name = |i: Option<usize>| i.map_or("-".to_string(), |i| server.locations[i].path.clone());
        let steps = f.steps.iter().map(|s| match s { Step::Location(i) => format!("location {}", name(*i)), Step::Said(s) => s.clone() }).collect();
        let answer = match f.answer {
            Answer::Location(i) => format!("location {}", name(i)),
            Answer::Return(code, text) => format!("return {code} {}", crate::script::render(text, &env).text),
            Answer::Redirect(code, to) => format!("redirect {code} {to}"),
            Answer::Status(code) => format!("status {code}"),
        };
        (answer, steps, env)
    }

    #[test]
    fn a_location_without_a_script_is_the_answer() {
        let (answer, steps, _) = followed("location /a/ { } location / { }", "/a/x");
        assert_eq!((answer.as_str(), steps), ("location /a/", vec!["location /a/".to_string()]));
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
        assert_eq!((answer.as_str(), steps), ("status 404", vec!["location /i/".to_string()]));
        let (answer, _, _) = followed("location /i/ { internal; return 200 i; } location /a { rewrite ^ /i/ last; }", "/a");
        assert_eq!(answer, "return 200 i");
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
        assert_eq!((answer.as_str(), steps.last().map(String::as_str)), ("location @n", Some("location @n")));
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
        assert_eq!(followed_with(server, "/i/none/", Some(files)).0, "location /i/");
        assert_eq!(followed_with(server, "/abs/none/", Some(files)).0, "location /abs/");
        assert_eq!(followed(server, "/i/").0, "location /i/");
        assert_eq!(followed("index /x; location = /x { return 200 x; } location / { }", "/").0, "return 200 x");
    }

    #[test]
    fn index_is_left_to_other_handlers_and_methods() {
        let files: &[(&str, bool)] = &[("/r/", true), ("/r/index.html", false)];
        let conf = |inner: &str| format!("root /r; location = / {{ {inner} }} location / {{ return 200 $uri; }}");
        assert_eq!(followed_with(&conf(""), "/", Some(files)).0, "return 200 /index.html");
        for inner in ["proxy_pass http://127.0.0.1:81;", "fastcgi_pass 127.0.0.1:81;", "memcached_pass 127.0.0.1:81;", "stub_status;", "empty_gif;", "random_index on;"] {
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
}
