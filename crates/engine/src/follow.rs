use crate::backtrack::Steps;
use crate::conf::kind::Kind;
use crate::conf::{LevelOf, Match, ServerOf};
use crate::location::Fallback;
use crate::pattern::Failed;
use crate::route;
use crate::script::{At, Env, Script, Scripted, Stop, run};
use crate::vars::Template;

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
    if server_script(server, env, steps, &mut out) { return out }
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
            Stop::No | Stop::Yes => match tried(out.level, env) {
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
                    out.steps.push(Step::Said(said));
                    changes -= 1;
                    if changes == 0 {
                        env.log("error", &format!("rewrite or internal redirection cycle while internally redirecting to \"{uri}\""));
                        out.answer = Answer::Status(500);
                        return out
                    }
                    let path = uri.split_once('?').map_or(uri.as_str(), |(p, _)| p).to_string();
                    env.redirect(path, uri);
                    env.set_internal();
                    if server_script(server, env, steps, &mut out) { return out }
                    continue
                }
                None => Answer::Location(found),
            },
        };
        return out
    }
}

fn server_script<'l, K: Scripted, E: At<'l, K>>(server: &'l ServerOf<K>, env: &mut E, steps: &Steps, out: &mut Followed<'l, K>) -> bool {
    if server.level.script.is_empty() { return false }
    env.enter(&server.level);
    let mut s = Script { proxied: false, ..Script::new(&server.level, true) };
    let stop = run(env, &server.level.script, &mut s, steps);
    out.steps.extend(s.said.take().unwrap_or_default().into_iter().map(Step::Said));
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
}

fn tried<K: Kind>(level: &LevelOf<K>, env: &impl Env) -> Option<Tried> {
    let tf = level.try_files.as_deref()?;
    env.file("/", 'e')?;
    let render = |t: &Template| crate::script::render(t, env).text;
    let is_dir = |p: &std::path::Path| { let p = p.to_str()?; env.file(p, 'e')?.then(|| env.file(p, 'd')).flatten() };
    if crate::try_files::tried(tf, level, &env.uri(), render, is_dir).is_some() { return None }
    Some(match &tf.fallback {
        Fallback::Status(code) => Tried::Status(*code),
        Fallback::Uri(t) => {
            let uri = crate::try_files::name(t, render);
            Tried::Uri(format!("try_files {} {} -> {uri} (fallback)", tf.at, tf.written), uri)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::Asked;

    fn config(locations: &str) -> crate::conf::ReadConfig {
        let path = std::path::Path::new("t");
        let main = crate::config::parse(&format!("events {{ }}\nhttp {{\nserver {{ listen 80; {locations} }}\n}}"), path, &crate::config::tests::Mem(Vec::new())).unwrap();
        crate::conf::accept(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap().config
    }

    fn followed(locations: &str, target: &str) -> (String, Vec<String>, Asked) {
        followed_with(locations, target, None)
    }

    fn followed_with(locations: &str, target: &str, files: Option<&[(&str, bool)]>) -> (String, Vec<String>, Asked) {
        let config = config(locations);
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
}
