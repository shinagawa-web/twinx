use std::cmp::Ordering;

use crate::backtrack::{Spans, Steps};
use crate::by_name::{ByName, OnAddress, names_of};
use crate::conf::kind::Kind;
use crate::conf::{ConfigOf, LevelOf, LocationOf, ServerOf};
use crate::first_look::FirstLook;
use crate::loc_tree::{self, Kind as Tree, Loc, Node};
use crate::location::Match;
use crate::pattern::Failed;
use crate::server_name::ServerName;
use crate::vars::{Template, raw};

pub type Captures = Vec<(String, String)>;

pub type Found<'a, K> = (&'a str, &'a LevelOf<K>, bool);

pub fn server<'a, K: Kind>(config: &'a ConfigOf<K>, listen: &K::Addr, quic: bool, host: Option<&str>, steps: &Steps) -> (&'a ServerOf<K>, Captures, Option<Failed>) {
    let Some(on) = on_address(config, listen, quic) else { return (&config.servers[0], Vec::new(), None) };
    match on.by_name.search(|i| names_of(&config.servers[i]), host, steps) {
        Ok(Some((i, _, captures))) => (&config.servers[i], captures, None),
        found => (&config.servers[on.default], Vec::new(), found.err()),
    }
}

pub fn on_address<'a, K: Kind>(config: &'a ConfigOf<K>, listen: &K::Addr, quic: bool) -> Option<&'a OnAddress> {
    config.by_address.find(&config.servers, listen, quic)
}

pub type Named<'a, K> = Result<Option<(&'a ServerOf<K>, &'a ServerName, Captures)>, Failed>;

pub fn named<'a, K: Kind>(config: &'a ConfigOf<K>, listen: &K::Addr, quic: bool, host: Option<&str>, steps: &Steps) -> Named<'a, K> {
    let Some(on) = on_address(config, listen, quic) else { return Ok(None) };
    let found = on.by_name.search(|i| names_of(&config.servers[i]), host, steps)?;
    Ok(found.map(|(i, name, captures)| (&config.servers[i], name, captures)))
}

pub fn named_in<'a, K: Kind>(servers: impl Iterator<Item = &'a ServerOf<K>>, host: Option<&str>, steps: &Steps) -> Named<'a, K> {
    name_search(servers.map(|s| (s, names_of(s))), host, steps)
}

pub fn name_search<'a, T: Copy>(on: impl Iterator<Item = (T, &'a [ServerName])>, host: Option<&str>, steps: &Steps) -> Result<Option<(T, &'a ServerName, Captures)>, Failed> {
    let on: Vec<(T, &'a [ServerName])> = on.collect();
    let by_name = ByName::new(on.iter().enumerate().map(|(i, (_, names))| (i, *names)));
    Ok(by_name.search(|i| on[i].1, host, steps)?.map(|(i, name, captures)| (on[i].0, name, captures)))
}

pub fn default_server<'a, K: Kind>(config: &'a ConfigOf<K>, listen: &K::Addr, quic: bool) -> &'a ServerOf<K> {
    &config.servers[on_address(config, listen, quic).map_or(0, |on| on.default)]
}

pub fn limited<'a, K: Kind>(level: &'a LevelOf<K>, method: &str) -> Option<&'a LevelOf<K>> {
    level.limit_except.as_ref().filter(|(methods, ..)| !methods.iter().any(|m| m == method)).map(|(_, l, _)| &**l)
}

pub type Hit = (usize, Option<Spans>);

pub type Test<'t> = &'t dyn Fn(usize, &Template, Option<&Hit>) -> Option<bool>;

pub fn search<'a, K: Kind>(server: &'a ServerOf<K>, uri: &str, steps: &Steps) -> (Found<'a, K>, Option<usize>, Option<Hit>, Option<Failed>) {
    search_with(server, uri, steps, &|_, _, _| Some(false))
}

pub fn search_with<'a, K: Kind>(server: &'a ServerOf<K>, uri: &str, steps: &Steps, test: Test) -> (Found<'a, K>, Option<usize>, Option<Hit>, Option<Failed>) {
    let mut search = Search { steps, test, found: None, regex: None, failed: None };
    let redirect = search.level(&server.locations, &server.children, uri) == Ended::Redirect;
    let found = search.found.map_or(("", &server.level, false), |i| (server.locations[i].path.as_str(), &server.locations[i].level, redirect));
    (found, search.found, search.regex, search.failed)
}

#[derive(PartialEq)]
enum Ended { Exact, Redirect, Error, Other }

struct Search<'a> { steps: &'a Steps, test: Test<'a>, found: Option<usize>, regex: Option<Hit>, failed: Option<Failed> }

impl Search<'_> {
    fn level<K: Kind>(&mut self, locs: &[LocationOf<K>], inside: &Children, uri: &str) -> Ended {
        let found = static_location(locs, inside, uri);
        if let Static::Exact(i) | Static::Redirect(i) = found {
            self.found = Some(i);
            return if matches!(found, Static::Exact(_)) { Ended::Exact } else { Ended::Redirect };
        }
        let mut noregex = false;
        if let Static::Inclusive(i) = found {
            self.found = Some(i);
            noregex = matches!(locs[i].kind, Match::NoRegex);
            let step = self.level(locs, &locs[i].children, uri);
            if step != Ended::Other { return step; }
        }
        if noregex { return Ended::Other; }
        let subject = if inside.regexes.is_empty() { Default::default() } else { raw(uri) };
        for at in inside.first_look.left(&subject) {
            let i = inside.regexes[at];
            let Match::Regex(re) = &locs[i].kind else { continue };
            let spans = match re.search(&subject, self.steps) {
                Ok(None) => continue,
                Ok(Some(spans)) => spans,
                Err(failed) => { self.failed = Some(failed); return if crate::nginx_version::since("1.31") { Ended::Error } else { Ended::Other } }
            };
            (self.found, self.regex, self.failed) = (Some(i), Some((i, spans)), None);
            let step = self.level(locs, &locs[i].children, uri);
            return if step == Ended::Error { step } else if self.failed.is_some() { Ended::Other } else { Ended::Exact };
        }
        for &i in &inside.predicates {
            let Match::Predicate(t) = &locs[i].kind else { continue };
            match (self.test)(i, t, self.regex.as_ref()) {
                Some(false) => continue,
                Some(true) => {}
                None => { self.failed = Some(Failed(format!("location \"{}\" could not be evaluated", locs[i].path))); return Ended::Error }
            }
            (self.found, self.failed) = (Some(i), None);
            let step = self.level(locs, &locs[i].children, uri);
            return if matches!(step, Ended::Error | Ended::Redirect) || self.failed.is_some() { step } else { Ended::Exact };
        }
        Ended::Other
    }
}

enum Static { Exact(usize), Redirect(usize), Inclusive(usize), None }

#[derive(Debug, Default)]
pub struct Children {
    inside: Vec<usize>,
    regexes: Vec<usize>,
    first_look: FirstLook,
    predicates: Vec<usize>,
    tree: Option<Box<Node>>,
}

impl Children {
    pub fn new<K: Kind>(locs: &[LocationOf<K>], inside: Vec<usize>) -> Self {
        let names: Vec<Loc> = inside.iter().map(|&i| {
            let kind = match &locs[i].kind { Match::Exact => Tree::Exact, Match::Prefix | Match::NoRegex => Tree::Prefix, Match::Regex(_) => Tree::Regex, Match::Named => Tree::Named, Match::Predicate(_) => Tree::Predicate };
            Loc::new(kind, &locs[i].path)
        }).collect();
        let tree = loc_tree::build(&names).unwrap_or(None);
        let regexes: Vec<usize> = inside.iter().copied().filter(|&i| matches!(locs[i].kind, Match::Regex(_))).collect();
        let first_look = FirstLook::new(regexes.iter().map(|&i| match &locs[i].kind { Match::Regex(re) => re.plain_pattern(), _ => None }));
        let predicates = inside.iter().copied().filter(|&i| matches!(locs[i].kind, Match::Predicate(_))).collect();
        Children { inside, regexes, first_look, predicates, tree }
    }
}

impl std::ops::Deref for Children {
    type Target = [usize];

    fn deref(&self) -> &[usize] {
        &self.inside
    }
}

fn static_location<K: Kind>(locs: &[LocationOf<K>], inside: &Children, uri: &str) -> Static {
    let (mut node, mut uri, mut rv) = (inside.tree.as_deref(), uri.as_bytes(), Static::None);
    let empty = uri.is_empty();
    while let Some(n) = node {
        let name_len = n.compared_len();
        let len = uri.len().min(name_len);
        match loc_tree::filename_cmp(uri, &n.name, len) {
            Ordering::Less => { node = n.left.as_deref(); continue }
            Ordering::Greater => { node = n.right.as_deref(); continue }
            Ordering::Equal => {}
        }
        if uri.len() > name_len {
            if let Some(i) = n.inclusive {
                rv = Static::Inclusive(inside[i]);
                node = n.tree.as_deref();
                uri = &uri[len..];
            } else {
                node = n.right.as_deref();
            }
            continue;
        }
        if uri.len() == name_len {
            return match (n.exact, n.inclusive) { (Some(i), _) => Static::Exact(inside[i]), (None, Some(i)) => Static::Inclusive(inside[i]), (None, None) => rv };
        }
        let redirect = [n.exact, n.inclusive].into_iter().flatten().any(|i| locs[inside[i]].auto_redirect);
        if uri.len() + 1 == name_len && redirect && !empty {
            rv = Static::Redirect(inside[n.exact.or(n.inclusive).unwrap_or_default()]);
        }
        node = n.left.as_deref();
    }
    rv
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Socket;
    use crate::conf::ReadConfig;
    use std::path::Path;

    fn read(servers: &str) -> ReadConfig {
        let text = format!("events {{ }}\nhttp {{\n{servers}\n}}");
        let main = crate::config::parse(&text, Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        let read = crate::conf::read(&main, Path::new("/p"), &crate::conf::tests::Literals, None).unwrap_or_else(|r| panic!("{}", r.error));
        assert_eq!(read.error, Ok(()));
        read.config
    }

    #[test]
    fn a_server_is_chosen_from_what_was_read() {
        let config = read("server { listen 127.0.0.1:80; listen unix:/a.sock; server_name a *.b; }\nserver { listen 127.0.0.1:80 default_server; server_name b.* ~^(?<n>c)\\d$; }");
        let (inet, unix) = (Socket::Inet("127.0.0.1:80".parse().unwrap()), Socket::unix("unix:/a.sock").unwrap());
        let at = |on: &Socket, host: &str| server(&config, on, false, Some(host), &Default::default()).0.at.clone();
        assert_eq!(["a", "x.b", "b.x", "c1", "other"].map(|h| at(&inet, h)), ["t:3", "t:3", "t:4", "t:4", "t:4"]);
        assert_eq!(at(&unix, "b.x"), "t:3");
        assert_eq!(server(&config, &inet, false, Some("c1"), &Default::default()).1, [("0", "c1"), ("1", "c"), ("n", "c")].map(|(n, v)| (n.to_string(), v.to_string())));
        assert!(matches!(named(&config, &inet, false, None, &Default::default()), Ok(None)));
    }

    #[test]
    fn no_host_takes_the_first_server_with_an_empty_name_and_skips_regexes() {
        let config = read("server { listen 127.0.0.1:80 default_server; }\nserver { listen 127.0.0.1:80; server_name \"\"; }\nserver { listen 127.0.0.1:80; server_name ~^$; }");
        let inet = Socket::Inet("127.0.0.1:80".parse().unwrap());
        assert_eq!(server(&config, &inet, false, None, &Default::default()).0.at, "t:3");
        let config = read("server { listen 127.0.0.1:80 default_server; server_name a; }\nserver { listen 127.0.0.1:80; server_name ~^$; }\nserver { listen 127.0.0.1:80; server_name \"\"; }");
        assert_eq!(server(&config, &inet, false, None, &Default::default()).0.at, "t:5");
    }

    #[test]
    fn a_location_is_chosen_from_what_was_read() {
        let config = read("server {\nlisten 127.0.0.1:80;\nlocation = /x { }\nlocation /p/ { proxy_pass http://127.0.0.1:81; }\nlocation ^~ /n/ { limit_except GET { deny all; } }\nlocation ~ \\.php$ { }\n}");
        let s = &config.servers[0];
        let found = |uri: &str| { let ((path, _, redirect), i, regex, _) = search(s, uri, &Default::default()); (path, redirect, i.is_some(), regex.is_some()) };
        assert_eq!(found("/x"), ("/x", false, true, false));
        assert_eq!(found("/p"), ("/p/", true, true, false));
        assert_eq!(found("/p/a.php"), ("\\.php$", false, true, true));
        assert_eq!(found("/n/a.php"), ("/n/", false, true, false));
        assert_eq!(found("/y"), ("", false, false, false));
        let level = search(s, "/n/", &Default::default()).0.1;
        assert!(limited(level, "POST").is_some() && limited(level, "GET").is_none() && limited(level, "HEAD").is_none());
    }

    #[test]
    fn a_regex_over_the_limit_fails_the_search_unless_an_outer_one_matches() {
        let config = read("server {\nlisten 127.0.0.1:80;\nserver_name ~^(a+)+\\1$;\nlocation /p/ { location ~ ^/p/(a+)+\\1$ { } }\nlocation /q/ { location ~ ^/q/(a+)+\\1$ { } }\nlocation ~ ^/q { }\n}");
        let bad = format!("{}!", "a".repeat(60));
        let (s, inet) = (&config.servers[0], Socket::Inet("127.0.0.1:80".parse().unwrap()));
        let found = |uri: &str| { let ((path, _, _), _, _, failed) = search(s, uri, &Default::default()); (path, failed.is_some()) };
        assert_eq!(found(&format!("/p/{bad}")), ("/p/", true));
        assert_eq!(found(&format!("/q/{bad}")), ("^/q", false));
        assert_eq!(found("/p/aa"), ("^/p/(a+)+\\1$", false));
        assert!(server(&config, &inet, false, Some(&bad), &Default::default()).2.is_some() && server(&config, &inet, false, Some("aa"), &Default::default()).2.is_none());
    }

    #[test]
    fn a_nested_regex_over_the_limit_fails_the_search_at_once_on_nginx_1_31() {
        let text = "server {\nlisten 127.0.0.1:80;\nlocation /q/ { location ~ ^/q/(a+)+\\1$ { } }\nlocation ~ ^/r/ { location ~ ^/r/(a+)+\\1$ { } }\nlocation ~ ^/ { }\n}";
        let bad = "a".repeat(60) + "!";
        for (minor, outer) in [("1.18", true), ("1.30", true), ("1.31", false)] {
            let version = Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
            crate::nginx_version::with(version, || {
                let config = read(text);
                let found = |uri: &str| { let ((path, _, _), _, _, failed) = search(&config.servers[0], uri, &Default::default()); (path.to_string(), failed.is_some()) };
                assert_eq!(found(&format!("/q/{bad}")), if outer { ("^/".into(), false) } else { ("/q/".into(), true) }, "{minor}");
                assert_eq!(found(&format!("/r/{bad}")).1, true, "{minor}");
                assert_eq!(found("/q/aa"), ("^/q/(a+)+\\1$".into(), false), "{minor}");
            });
        }
    }

    #[test]
    fn a_predicate_location_is_chosen_after_prefix_and_regex_on_nginx_1_31() {
        let version = Some(crate::nginx_version::NginxVersion::find("1.31").unwrap());
        let config = crate::nginx_version::with(version, || read("server {\nlisten 127.0.0.1:80;\nlocation / { }\nlocation ^~ /n/ { }\nlocation ~ \\.php$ { }\nlocation $arg_a { }\nlocation $arg_b { location /p/ { } }\n}"));
        let s = &config.servers[0];
        let names = |i: usize| s.locations[i].path.clone();
        let found = |uri: &str, on: &[&str]| { let ((path, _, _), _, _, failed) = search_with(s, uri, &Default::default(), &|i, _, _| Some(on.contains(&names(i).as_str()))); (path.to_string(), failed.is_some()) };
        assert_eq!(found("/x", &["$arg_a", "$arg_b"]), ("$arg_a".into(), false));
        assert_eq!(found("/p/x", &["$arg_b"]), ("/p/".into(), false));
        assert_eq!(found("/x", &[]), ("/".into(), false));
        assert_eq!(found("/n/x", &["$arg_a"]), ("/n/".into(), false));
        assert_eq!(found("/a.php", &["$arg_a"]), ("\\.php$".into(), false));
        let ((_, _, _), _, _, failed) = search_with(s, "/x", &Default::default(), &|_, _, _| None);
        assert!(failed.is_some());
    }

    #[test]
    fn the_static_tree_walk_finds_the_longest_prefix_or_an_exact_match() {
        let long = "a".repeat(300);
        let config = read(&format!("server {{\nlisten 127.0.0.1:80;\nlocation / {{ }}\nlocation /x {{ }}\nlocation /x- {{ }}\nlocation /x/ {{ location /x/y {{ }} }}\nlocation = /x/ {{ }}\nlocation = /z {{ }}\nlocation /{long} {{ }}\n}}"));
        let s = &config.servers[0];
        let found = |uri: &str| search(s, uri, &Default::default()).0.0.to_string();
        assert_eq!(["/", "/x", "/x-1", "/x/", "/x/a", "/x/yz", "/z", "/za", "/xa"].map(found), ["/", "/x", "/x-", "/x/", "/x/", "/x/y", "/z", "/", "/x"]);
        assert_eq!(found(&format!("/{}b", "a".repeat(43))), "/");
        assert_eq!(found(&format!("/{long}b")), format!("/{long}"));
    }

    #[test]
    fn each_level_searches_its_own_tree() {
        let mut config = read("server {\nlisten 127.0.0.1:80;\nlocation /p/ { location /p/a { location /p/a/x { } } location /p/b/ { } location = /p/c { } }\nlocation /q { }\nlocation @n { }\n}\nserver {\nlisten 127.0.0.1:81;\n}");
        let found = |config: &ReadConfig, server: usize, uri: &str| { let ((path, _, redirect), ..) = search(&config.servers[server], uri, &Default::default()); (path.to_string(), redirect) };
        let paths = |config: &ReadConfig| ["/p/z", "/p/a/y", "/p/a/x", "/p/b", "/p/c", "/p/cc", "/q/a", "/z"].map(|uri| found(config, 0, uri).0);
        assert_eq!(paths(&config), ["/p/", "/p/a", "/p/a/x", "/p/", "/p/c", "/p/", "/q", ""]);
        assert_eq!(found(&config, 1, "/q"), (String::new(), false));
        config.servers[0].locations.iter_mut().find(|l| l.path == "/p/b/").unwrap().auto_redirect = true;
        assert_eq!(found(&config, 0, "/p/b"), ("/p/b/".to_string(), true));
    }

    #[test]
    fn a_long_location_name_is_compared_on_its_cut_length_before_1_23() {
        let (long, wrap) = (format!("/{}", "a".repeat(300)), format!("/{}", "w".repeat(256)));
        let config = read(&format!("server {{\nlisten 127.0.0.1:80;\nlocation / {{ }}\nlocation {long} {{ }}\nlocation {long}/c {{ }}\n}}\nserver {{\nlisten 127.0.0.1:81;\nlocation / {{ }}\nlocation {wrap} {{ }}\n}}"));
        for (minor, cut) in [("1.18", true), ("1.22", true), ("1.23", false), ("1.31", false)] {
            let version = Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
            crate::nginx_version::with(version, || {
                let found = |server: usize, uri: &str| search(&config.servers[server], uri, &Default::default()).0.0.to_string();
                let a = |n: usize, rest: &str| found(0, &format!("/{}{rest}", "a".repeat(n)));
                let short = if cut { long.as_str() } else { "/" };
                assert_eq!([a(43, ""), a(43, "b"), a(44, ""), a(44, "b")], ["/", "/", short, short], "{minor}");
                assert_eq!(a(300, "b"), long, "{minor}");
                let child = format!("{long}/c");
                assert_eq!(a(44, "/c"), if cut { child.as_str() } else { "/" }, "{minor}");
                assert_eq!(a(300, "/c"), if cut { &long } else { &child }.as_str(), "{minor}");
                assert_eq!(found(1, "/b"), if cut { wrap.as_str() } else { "/" }, "{minor}");
            });
        }
    }

    #[test]
    fn generated_locations_and_names_are_chosen_as_when_each_is_tried_in_order() {
        use crate::first_look::tests::Random;
        use crate::pattern::{Regex, bytes_regex};
        use crate::vars::text;
        let (mut random, mut seen) = (Random::new(), [0; 3]);
        let places: String = (0..150).map(|i| format!("location ~ x{i} {{ }}\n")).collect();
        let mut config = read(&format!("server {{\nlisten 127.0.0.1:80;\n{places}}}"));
        for round in 0..60 {
            let (count, s) = ([1, 20, 64, 65, 150][round % 5], &mut config.servers[0]);
            let mut names = Vec::new();
            while names.len() < count {
                let (pattern, caseless) = (random.pattern(), random.below(2) == 0);
                let (Ok(re), Ok(name)) = (bytes_regex(&pattern, caseless), Regex::new(&pattern, caseless)) else { continue };
                s.locations[names.len()].kind = Match::Regex(re);
                names.push(ServerName::Regex(name));
            }
            s.children = Children::new(&s.locations, (0..count).collect());
            let by_name = ByName::new([(0, &names[..])].into_iter());
            for _ in 0..60 {
                let subject = text(&random.subject());
                let (steps, looked) = (Random::steps(), Random::steps());
                let tried = s.locations[..count].iter().enumerate().find_map(|(i, l)| {
                    let Match::Regex(re) = &l.kind else { return None };
                    re.captures(&raw(&subject), &steps).map(|c| c.map(|c| (i, c.named(re)))).transpose()
                });
                let (_, found, hit, failed) = search(s, &subject, &looked);
                let chosen = hit.map(|(i, spans)| {
                    let Match::Regex(re) = &s.locations[i].kind else { panic!() };
                    assert_eq!(found, Some(i));
                    (i, re.found(&raw(&subject), spans).unwrap().named(re))
                });
                assert_eq!((failed.map_or(Ok(chosen), Err), looked.left()), (tried.transpose(), steps.left()), "{subject:?}");

                let (steps, looked) = (Random::steps(), Random::steps());
                let tried = names.iter().filter(|_| !subject.is_empty()).enumerate().find_map(|(i, n)| {
                    let ServerName::Regex(re) = n else { return None };
                    re.captures(&subject, &steps).map(|c| c.map(|c| (i, (0..c.count()).map(|g| c.get(g).to_string()).collect::<Vec<_>>()))).transpose()
                });
                seen[match &tried { None => 0, Some(Ok(_)) => 1, Some(Err(_)) => 2 }] += 1;
                let chosen = by_name.search(|_| &names, Some(&subject), &looked).map(|found| found.map(|(_, name, captures)| {
                    (names.iter().position(|n| std::ptr::eq(n, name)).unwrap(), captures.into_iter().filter(|c| c.0.parse::<usize>().is_ok()).map(|c| c.1).collect())
                }));
                assert_eq!((chosen, looked.left()), (tried.transpose(), steps.left()), "{subject:?}");
            }
        }
        assert!(seen.iter().all(|&n| n > 10), "{seen:?}");
    }
}
