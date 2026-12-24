use std::borrow::Cow;

use crate::host::Host;
use crate::pattern::Regex;
use crate::vars::{Names, add_captures};

#[derive(Debug, Clone)]
pub enum ServerName {
    Exact(String),
    Bare(String),
    Leading(String),
    Trailing(String),
    Regex(Regex),
}

pub fn regex_captures(names: &mut Names, found: &[ServerName]) {
    for n in found { if let ServerName::Regex(re) = n { add_captures(names, re) } }
}

pub fn host_named<'a>(host: &dyn Host, n: &'a str) -> Cow<'a, str> {
    if !n.eq_ignore_ascii_case("$hostname") { return Cow::Borrowed(n) }
    host.hostname().map_or(Cow::Borrowed(n), |h| Cow::Owned(h.to_ascii_lowercase()))
}

pub fn invalid(n: &str) -> Option<String> {
    (n.starts_with('*') && (n.len() < 3 || !n[1..].starts_with('.')) || n == ".").then(|| format!("server name \"{n}\" is invalid"))
}

pub fn hash_declined(n: &str) -> bool {
    let star = n.matches('*').count();
    star > 1 || n.contains("..") || n.contains('\0') || star == 1 && !(n.len() > 1 && n.starts_with('.') || n.len() > 2 && (n.starts_with("*.") || n.ends_with(".*")))
}

pub fn server_name(n: &str) -> Result<Vec<ServerName>, String> {
    if let Some(e) = invalid(n) { return Err(e); }
    if n == "~" { return Err(format!("empty regex in server name \"{n}\"")); }
    let star = n.matches('*').count();
    if !n.starts_with('~') && (star > 1 || star == 1 && !(n.len() > 1 && n.starts_with('.') || n.len() > 2 && (n.starts_with("*.") || n.ends_with(".*")))) { return Err(format!("invalid server name or wildcard \"{n}\"")); }
    let lower = n.to_lowercase();
    if let Some(re) = n.strip_prefix('~') {
        return Ok(vec![ServerName::Regex(Regex::new(re, true)?)]);
    }
    Ok(match (lower.strip_prefix('*'), lower.strip_suffix('*'), lower.strip_prefix('.')) {
        (Some(suffix), _, _) => vec![ServerName::Leading(suffix.to_string())],
        (_, Some(prefix), _) => vec![ServerName::Trailing(prefix.to_string())],
        (_, _, Some(name)) => vec![ServerName::Bare(name.to_string()), ServerName::Leading(lower.clone())],
        _ => vec![ServerName::Exact(lower)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Called(Option<&'static str>);

    impl Host for Called {
        fn root(&self) -> bool { true }
        fn cpus(&self) -> usize { 1 }
        fn page_size(&self) -> u64 { 4096 }
        fn cacheline(&self) -> u64 { 64 }
        fn hostname(&self) -> Option<String> { self.0.map(Into::into) }
        fn user(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::Unsupported.into()) }
        fn group(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::Unsupported.into()) }
        fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<core::net::SocketAddr>> { Err(std::io::ErrorKind::Unsupported.into()) }
        fn addrinfo(&self, _: &str) -> Vec<core::net::IpAddr> { Vec::new() }
        fn trial_map(&self, _: u64) -> Result<Box<dyn core::any::Any>, String> { Ok(Box::new(())) }
        fn files(&self) -> &dyn crate::config::Files { unreachable!() }
    }

    #[test]
    fn only_a_whole_hostname_variable_is_the_host_name_in_lower_case() {
        for n in ["$hostname", "$HOSTNAME"] {
            assert_eq!(host_named(&Called(Some("Web1.Example")), n), "web1.example");
            assert_eq!(host_named(&Called(None), n), n);
        }
        for n in ["$hostname.a", ".$hostname", "${hostname}", "~$hostname", "A"] { assert_eq!(host_named(&Called(Some("Web1.Example")), n), n) }
    }

    #[test]
    fn names_wildcards_and_regexes() {
        let named = |n: &str| format!("{:?}", server_name(n).unwrap());
        assert_eq!(named("WWW.a"), "[Exact(\"www.a\")]");
        assert_eq!(named("*.A"), "[Leading(\".a\")]");
        assert_eq!(named("a.*"), "[Trailing(\"a.\")]");
        assert_eq!(named(".a"), "[Bare(\"a\"), Leading(\".a\")]");
        assert_eq!(server_name("a*").unwrap_err(), "invalid server name or wildcard \"a*\"");
        assert!(["a*b", "*.a.*", "a..b", "a*"].iter().all(|n| hash_declined(n)));
        assert!(!["*.a", ".a", "a.*", "a.b", ""].iter().any(|n| hash_declined(n)));
        assert_eq!(server_name("~").unwrap_err(), "empty regex in server name \"~\"");
        for n in ["*/x", "*", "*.", "*a.b", "."] { assert_eq!(invalid(n), Some(format!("server name \"{n}\" is invalid"))) }
        for n in ["*.a", ".a", "a/b", "~*", ""] { assert_eq!(invalid(n), None) }
        let found = server_name("~^(?<who>.+)\\.a$").unwrap();
        assert!(matches!(&found[..], [ServerName::Regex(re)] if re.is_match("X.A", &Default::default()).unwrap()));
        let mut names = Names::default();
        regex_captures(&mut names, &found);
        assert_eq!(names.captures, ["who"]);
    }
}
