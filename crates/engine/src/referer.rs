use crate::backtrack::Steps;
use crate::pattern::{Failed, Regex};
use crate::server_name::{ServerName, hash_declined};

#[derive(Debug, Clone, Default)]
pub struct Referers {
    pub none: bool,
    pub blocked: bool,
    pub server_names: bool,
    pub hosts: Vec<(ServerName, Option<String>)>,
    pub regexes: Vec<Regex>,
    pub name_regexes: Vec<Regex>,
    pub outer_name_regexes: bool,
}

impl Referers {
    pub fn parse(names: &mut crate::vars::Names, args: &[String]) -> Result<Referers, String> {
        let mut r = Referers::default();
        for a in args {
            match a.as_str() {
                "" => return Err("invalid referer \"\"".to_string()),
                "none" => r.none = true,
                "blocked" => r.blocked = true,
                "server_names" => r.server_names = true,
                _ => {
                    if let Some(re) = a.strip_prefix('~') {
                        if re.is_empty() { return Err("empty regex in \"~\"".to_string()) }
                        let re = Regex::new(re, true)?;
                        crate::vars::add_captures(names, &re);
                        r.regexes.push(re);
                        continue;
                    }
                    let (host, uri) = match a.find('/') { Some(at) => (&a[..at], Some(a[at..].to_string())), None => (a.as_str(), None) };
                    add_host(&mut r.hosts, host, uri)?;
                }
            }
        }
        Ok(r)
    }

    pub fn with_server_names<'a>(given: impl Iterator<Item = &'a str>, names: &'a [String]) -> Result<(), String> {
        let mut hosts = Vec::new();
        given.chain(names.iter().map(String::as_str)).try_for_each(|host| add_host(&mut hosts, host, None))
    }

    pub fn inside(mut self, outer: Option<&Referers>) -> Referers {
        let Some(outer) = outer else { return self };
        if self.regexes.is_empty() { self.regexes.clone_from(&outer.regexes) }
        self.outer_name_regexes = outer.server_names || outer.outer_name_regexes;
        self
    }

    pub fn add_server_names(&mut self, names: &[ServerName]) {
        if self.server_names && names.is_empty() { self.hosts.push((ServerName::Exact(String::new()), None)) }
        for n in names {
            match n {
                ServerName::Regex(re) => self.name_regexes.push(re.clone()),
                ServerName::Bare(name) if self.server_names => self.hosts.push((ServerName::Exact(name.clone()), None)),
                n if self.server_names => self.hosts.push((n.clone(), None)),
                _ => {}
            }
        }
    }

    fn uri(&self, host: &str) -> Option<&Option<String>> {
        let exact = self.hosts.iter().find(|(n, _)| matches!(n, ServerName::Exact(e) if e == host));
        let longest = |f: &dyn Fn(&ServerName) -> Option<usize>| self.hosts.iter().filter_map(|(n, u)| f(n).map(|l| (l, u))).max_by_key(|(l, _)| *l).map(|(_, u)| u);
        let head = || longest(&|n| match n { ServerName::Leading(s) if host.ends_with(s.as_str()) => Some(s.len()), _ => None });
        let tail = || longest(&|n| match n { ServerName::Trailing(p) if host.starts_with(p.as_str()) => Some(p.len()), _ => None });
        exact.map(|(_, u)| u).or_else(head).or_else(tail)
    }

    pub fn valid(&self, referer: Option<&str>, steps: &Steps, failed: &mut dyn FnMut(Failed)) -> bool {
        let Some(referer) = referer else { return self.none };
        let rest = (referer.len() >= "http://i.ru".len()).then(|| strip_scheme(referer)).flatten();
        let Some(rest) = rest else { return self.blocked };
        let end = rest.find(['/', ':']).unwrap_or(rest.len());
        if end > 256 { return false }
        let host = rest[..end].to_ascii_lowercase();
        if let Some(uri) = self.uri(&host) {
            let Some(uri) = uri else { return true };
            let path = &rest[rest[end..].find('/').map_or(rest.len(), |at| end + at)..];
            return path.as_bytes().starts_with(uri.as_bytes());
        }
        let mut valid = |re: &Regex, s: &str| re.is_match(s, steps).unwrap_or_else(|f| { failed(f); true });
        self.name_regexes.iter().any(|re| valid(re, &host)) || self.regexes.iter().any(|re| valid(re, rest))
    }
}

fn add_host(hosts: &mut Vec<(ServerName, Option<String>)>, host: &str, uri: Option<String>) -> Result<(), String> {
    if hash_declined(host) { return Err(format!("invalid hostname or wildcard \"{host}\"")) }
    let host = host.to_ascii_lowercase();
    let found = keys(&host);
    if found.iter().any(|n| hosts.iter().any(|(h, _)| same(h, n))) { return Err(format!("conflicting parameter \"{host}\"")) }
    hosts.extend(found.into_iter().map(|n| (n, uri.clone())));
    Ok(())
}

fn keys(host: &str) -> Vec<ServerName> {
    match (host.strip_prefix('.'), host.strip_prefix('*'), host.strip_suffix('*')) {
        (Some(name), _, _) if !name.is_empty() => vec![ServerName::Exact(name.to_string()), ServerName::Leading(host.to_string())],
        (_, Some(suffix), _) => vec![ServerName::Leading(suffix.to_string())],
        (_, _, Some(prefix)) => vec![ServerName::Trailing(prefix.to_string())],
        _ => vec![ServerName::Exact(host.to_string())],
    }
}

fn same(a: &ServerName, b: &ServerName) -> bool {
    match (a, b) {
        (ServerName::Exact(a), ServerName::Exact(b)) | (ServerName::Leading(a), ServerName::Leading(b)) | (ServerName::Trailing(a), ServerName::Trailing(b)) => a == b,
        _ => false,
    }
}

fn strip_scheme(referer: &str) -> Option<&str> {
    let lower = |n: usize| referer.get(..n).map(str::to_ascii_lowercase);
    if lower(7).as_deref() == Some("http://") { return Some(&referer[7..]) }
    if lower(8).as_deref() == Some("https://") { return Some(&referer[8..]) }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_name::server_name;

    fn referers(args: &str) -> Referers {
        Referers::parse(&mut crate::vars::Names::default(), &args.split(' ').map(String::from).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn hosts_wildcards_and_uris() {
        let r = referers("*.example.com www.example.* .example.net a.org/uri");
        for ok in ["http://x.example.com", "http://.example.com", "https://a.b.example.com:80/", "http://www.example.zz", "http://example.net", "http://x.example.net", "http://a.org/urii", "http://A.org:8/uri"] {
            assert!(r.valid(Some(ok), &Default::default(), &mut |_| {}), "{ok}");
        }
        for bad in ["http://example.com", "http://a.org/ur", "http://a.org/URI", "a.org/uri", "http://www.example", "ftp://x.example.com"] {
            assert!(!r.valid(Some(bad), &Default::default(), &mut |_| {}), "{bad}");
        }
        assert!(!r.valid(None, &Default::default(), &mut |_| {}));
        assert!(referers("none").valid(None, &Default::default(), &mut |_| {}) && !referers("none").valid(Some(""), &Default::default(), &mut |_| {}));
        assert!(referers("blocked x").valid(Some("foobar"), &Default::default(), &mut |_| {}) && !referers("blocked x").valid(Some("http://y.org"), &Default::default(), &mut |_| {}));
    }

    #[test]
    fn regexes_and_server_names() {
        let mut r = referers("~exa(?-i)mple ~/u$ server_names");
        r.add_server_names(&server_name("~^ba").unwrap().into_iter().chain(server_name("loc").unwrap()).collect::<Vec<_>>());
        for ok in ["http://EXAmple.org", "http://x.org/u", "http://BAr/x", "http://LOC:1"] { assert!(r.valid(Some(ok), &Default::default(), &mut |_| {}), "{ok}"); }
        for bad in ["http://exaMple.org", "http://foobar", "loc", &format!("http://{}", "e".repeat(257))] { assert!(!r.valid(Some(bad), &Default::default(), &mut |_| {}), "{bad}"); }
        assert!(Referers::parse(&mut crate::vars::Names::default(), &["ex*ample".to_string()]).unwrap_err().contains("invalid hostname or wildcard \"ex*ample\""));
    }

    #[test]
    fn server_names_that_repeat_a_host() {
        let with = |given: &[&str], names: &[&str]| Referers::with_server_names(given.iter().copied(), &names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        for (given, names, message) in [
            (&["a.com"][..], &["a.com"][..], "conflicting parameter \"a.com\""),
            (&["b.com"], &["c.com", "b.com"], "conflicting parameter \"b.com\""),
            (&["a.com"], &[".a.com"], "conflicting parameter \".a.com\""),
            (&["*.a.com"], &[".a.com"], "conflicting parameter \".a.com\""),
            (&[".a.com"], &["*.a.com"], "conflicting parameter \"*.a.com\""),
            (&["a.*"], &["a.*"], "conflicting parameter \"a.*\""),
            (&[""], &[""], "conflicting parameter \"\""),
            (&[], &["a.com", "a.com"], "conflicting parameter \"a.com\""),
            (&[], &["a..b"], "invalid hostname or wildcard \"a..b\""),
        ] {
            assert_eq!(with(given, names), Err(message.to_string()), "{given:?} {names:?}");
        }
        for (given, names) in [(&["a.com"][..], &["*.a.com", "a.com.*", "b.com"][..]), (&["*.a.com"], &["a.com"]), (&[], &[""])] {
            assert_eq!(with(given, names), Ok(()), "{given:?} {names:?}");
        }
    }

    #[test]
    fn refused_and_accepted_parameters() {
        let parse = |args: &[&str]| Referers::parse(&mut crate::vars::Names::default(), &args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).map(|_| ());
        for (args, message) in [
            (&["a.com", "a.com"][..], "conflicting parameter \"a.com\""),
            (&["a.com", "A.com"], "conflicting parameter \"a.com\""),
            (&["a.com/x", "a.com/y"], "conflicting parameter \"a.com\""),
            (&["*.a.com", "*.a.com"], "conflicting parameter \"*.a.com\""),
            (&["a.*", "b", "a.*"], "conflicting parameter \"a.*\""),
            (&[".a.com", "a.com"], "conflicting parameter \"a.com\""),
            (&["a.com", ".a.com"], "conflicting parameter \".a.com\""),
            (&["*.a.com", ".a.com"], "conflicting parameter \".a.com\""),
            (&["a..b"], "invalid hostname or wildcard \"a..b\""),
            (&["a*b.com/x"], "invalid hostname or wildcard \"a*b.com\""),
            (&["~"], "empty regex in \"~\""),
            (&["none", ""], "invalid referer \"\""),
        ] {
            assert_eq!(parse(args), Err(message.to_string()), "{args:?}");
        }
        for args in [&["a.com", "*.a.com"][..], &["a.com", "a.com.*"], &["none", "none", "blocked", "blocked"], &["~a", "~a"], &["/x"], &["."], &[".a.*"]] {
            assert_eq!(parse(args), Ok(()), "{args:?}");
        }
    }
}
