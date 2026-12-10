use crate::backtrack::Steps;
use crate::pattern::{Failed, Regex};
use crate::server_name::{ServerName, server_name};

#[derive(Debug, Clone, Default)]
pub struct Referers {
    pub none: bool,
    pub blocked: bool,
    pub server_names: bool,
    pub hosts: Vec<(ServerName, Option<String>)>,
    pub regexes: Vec<Regex>,
    pub name_regexes: Vec<Regex>,
}

impl Referers {
    pub fn parse(names: &mut crate::vars::Names, args: &[String]) -> Result<Referers, String> {
        let mut r = Referers::default();
        for a in args {
            match a.as_str() {
                "none" => r.none = true,
                "blocked" => r.blocked = true,
                "server_names" => r.server_names = true,
                _ => {
                    if let Some(re) = a.strip_prefix('~') {
                        let re = Regex::new(re, true)?;
                        crate::vars::add_captures(names, &re);
                        r.regexes.push(re);
                        continue;
                    }
                    let (host, uri) = match a.find('/') { Some(at) => (&a[..at], Some(a[at..].to_string())), None => (a.as_str(), None) };
                    let names = server_name(host).ok().filter(|n| !host.is_empty() && !n.iter().any(|n| matches!(n, ServerName::Regex(_))));
                    let names = names.ok_or_else(|| format!("invalid hostname or wildcard \"{a}\""))?;
                    r.hosts.extend(names.into_iter().map(|n| (n, uri.clone())));
                }
            }
        }
        Ok(r)
    }

    pub fn add_server_names(&mut self, names: &[ServerName]) {
        if !self.server_names { return }
        for n in names {
            match n {
                ServerName::Regex(re) => self.name_regexes.push(re.clone()),
                n => self.hosts.push((n.clone(), None)),
            }
        }
    }

    fn uri(&self, host: &str) -> Option<&Option<String>> {
        let exact = self.hosts.iter().find(|(n, _)| matches!(n, ServerName::Exact(e) if e == host));
        let longest = |f: &dyn Fn(&ServerName) -> Option<usize>| self.hosts.iter().filter_map(|(n, u)| f(n).map(|l| (l, u))).max_by_key(|(l, _)| *l).map(|(_, u)| u);
        let head = || longest(&|n| match n { ServerName::Leading(s) if host.len() > s.len() && host.ends_with(s.as_str()) => Some(s.len()), _ => None });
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

fn strip_scheme(referer: &str) -> Option<&str> {
    let lower = |n: usize| referer.get(..n).map(str::to_ascii_lowercase);
    if lower(7).as_deref() == Some("http://") { return Some(&referer[7..]) }
    if lower(8).as_deref() == Some("https://") { return Some(&referer[8..]) }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn referers(args: &str) -> Referers {
        Referers::parse(&mut crate::vars::Names::default(), &args.split(' ').map(String::from).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn hosts_wildcards_and_uris() {
        let r = referers("*.example.com www.example.* .example.net a.org/uri");
        for ok in ["http://x.example.com", "https://a.b.example.com:80/", "http://www.example.zz", "http://example.net", "http://x.example.net", "http://a.org/urii", "http://A.org:8/uri"] {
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
}
