use crate::pattern::pcre;
use crate::vars::{Names, add_captures};

#[derive(Debug, Clone)]
pub enum ServerName {
    Exact(String),
    Leading(String),
    Trailing(String),
    Regex(regex::Regex),
}

pub fn regex_captures(names: &mut Names, found: &[ServerName]) {
    for n in found { if let ServerName::Regex(re) = n { add_captures(names, re) } }
}

pub fn server_name(n: &str) -> Result<Vec<ServerName>, String> {
    if n.starts_with('*') && (n.len() < 3 || !n[1..].starts_with('.')) || n == "." { return Err(format!("server name \"{n}\" is invalid")); }
    if n == "~" { return Err(format!("empty regex in server name \"{n}\"")); }
    let star = n.matches('*').count();
    if !n.starts_with('~') && (star > 1 || star == 1 && !(n.len() > 1 && n.starts_with('.') || n.len() > 2 && (n.starts_with("*.") || n.ends_with(".*")))) { return Err(format!("invalid server name or wildcard \"{n}\"")); }
    let lower = n.to_lowercase();
    if let Some(re) = n.strip_prefix('~') {
        let re = regex::Regex::new(&format!("(?i){}", pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
        return Ok(vec![ServerName::Regex(re)]);
    }
    Ok(match (lower.strip_prefix('*'), lower.strip_suffix('*'), lower.strip_prefix('.')) {
        (Some(suffix), _, _) => vec![ServerName::Leading(suffix.to_string())],
        (_, Some(prefix), _) => vec![ServerName::Trailing(prefix.to_string())],
        (_, _, Some(name)) => vec![ServerName::Exact(name.to_string()), ServerName::Leading(lower.clone())],
        _ => vec![ServerName::Exact(lower)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_wildcards_and_regexes() {
        let named = |n: &str| format!("{:?}", server_name(n).unwrap());
        assert_eq!(named("WWW.a"), "[Exact(\"www.a\")]");
        assert_eq!(named("*.A"), "[Leading(\".a\")]");
        assert_eq!(named("a.*"), "[Trailing(\"a.\")]");
        assert_eq!(named(".a"), "[Exact(\"a\"), Leading(\".a\")]");
        assert_eq!(server_name("a*").unwrap_err(), "invalid server name or wildcard \"a*\"");
        assert_eq!(server_name("~").unwrap_err(), "empty regex in server name \"~\"");
        let found = server_name("~^(?<who>.+)\\.a$").unwrap();
        assert!(matches!(&found[..], [ServerName::Regex(re)] if re.is_match("X.A")));
        let mut names = Names::default();
        regex_captures(&mut names, &found);
        assert_eq!(names.captures, ["who"]);
    }
}
