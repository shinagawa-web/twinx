use std::sync::Arc;

use crate::backtrack::{Backtrack, Spans};
use crate::vars::{bytes, text};

#[derive(Debug, Clone, PartialEq)]
pub struct Failed(pub String);

#[derive(Debug, Clone)]
pub enum Regex {
    Plain(regex::Regex),
    Back(Arc<Backtrack>),
}

#[derive(Debug, Clone)]
pub enum BytesRegex {
    Plain(regex::bytes::Regex),
    Back(Arc<Backtrack>),
}

fn choose<T>(plain: Result<T, regex::Error>, p: &str, caseless: bool, back: impl Fn(Arc<Backtrack>) -> T) -> Result<T, String> {
    let plain = match plain {
        Ok(plain) if !["*+", "++", "?+", "}+"].iter().any(|q| p.contains(q)) => return Ok(plain),
        plain => plain,
    };
    match (plain, Backtrack::new(p, caseless)) {
        (Ok(plain), Ok(b)) if !b.possessive => Ok(plain),
        (_, Ok(b)) => Ok(back(Arc::new(b))),
        (Ok(plain), Err(_)) => Ok(plain),
        (Err(_), Err(e)) => Err(e.shown(p)),
    }
}

fn find(b: &Backtrack, subject: &[u8]) -> Result<Option<Spans>, Failed> {
    b.find(subject).map_err(|_| Failed(format!("pcre2_match() failed: -47 on \"{}\" using \"{}\"", text(subject), b.as_str())))
}

impl Regex {
    pub fn new(p: &str, caseless: bool) -> Result<Regex, String> {
        choose(regex::Regex::new(&format!("{}{}", if caseless { "(?i)" } else { "" }, pcre(p))).map(Regex::Plain), p, caseless, Regex::Back)
    }

    pub fn as_str(&self) -> &str {
        match self { Regex::Plain(re) => re.as_str(), Regex::Back(b) => b.as_str() }
    }

    pub fn groups(&self) -> usize {
        match self { Regex::Plain(re) => re.captures_len(), Regex::Back(b) => b.names().len() }
    }

    pub fn named(&self) -> Vec<(usize, &str)> {
        match self {
            Regex::Plain(re) => re.capture_names().enumerate().filter_map(|(i, n)| Some((i, n?))).collect(),
            Regex::Back(b) => named(b),
        }
    }

    pub fn is_match(&self, s: &str) -> Result<bool, Failed> {
        match self { Regex::Plain(re) => Ok(re.is_match(s)), Regex::Back(b) => Ok(find(b, &bytes(s))?.is_some()) }
    }

    pub fn captures(&self, s: &str) -> Result<Option<Vec<String>>, Failed> {
        match self {
            Regex::Plain(re) => Ok(re.captures(s).map(|c| c.iter().map(|m| m.map_or("", |m| m.as_str()).to_string()).collect())),
            Regex::Back(b) => { let s = bytes(s); Ok(find(b, &s)?.map(|spans| spans.into_iter().map(|g| g.map_or_else(String::new, |g| text(&s[g]))).collect())) }
        }
    }
}

impl BytesRegex {
    pub fn as_written(p: &str) -> Result<BytesRegex, String> {
        choose(regex::bytes::Regex::new(p).map(BytesRegex::Plain), p, false, BytesRegex::Back)
    }

    pub fn named(&self) -> Vec<(usize, &str)> {
        match self {
            BytesRegex::Plain(re) => re.capture_names().enumerate().filter_map(|(i, n)| Some((i, n?))).collect(),
            BytesRegex::Back(b) => named(b),
        }
    }

    pub fn is_match(&self, s: &[u8]) -> Result<bool, Failed> {
        match self { BytesRegex::Plain(re) => Ok(re.is_match(s)), BytesRegex::Back(b) => Ok(find(b, s)?.is_some()) }
    }

    pub fn captures(&self, s: &[u8]) -> Result<Option<Vec<Vec<u8>>>, Failed> {
        match self {
            BytesRegex::Plain(re) => Ok(re.captures(s).map(|c| c.iter().map(|m| m.map_or(&b""[..], |m| m.as_bytes()).to_vec()).collect())),
            BytesRegex::Back(b) => Ok(find(b, s)?.map(|spans| spans.into_iter().map(|g| g.map_or_else(Vec::new, |g| s[g].to_vec())).collect())),
        }
    }
}

fn named(b: &Backtrack) -> Vec<(usize, &str)> {
    b.names().iter().enumerate().filter_map(|(i, n)| Some((i, n.as_deref()?))).collect()
}

pub fn pcre(p: &str) -> String {
    let (mut out, mut rest) = (String::new(), p);
    while let Some(i) = rest.find("\\Q") {
        let (quoted, next) = rest[i + 2..].split_once("\\E").unwrap_or((&rest[i + 2..], ""));
        out += &format!("{}{}", &rest[..i], regex::escape(quoted));
        rest = next;
    }
    out + rest
}

pub fn capture_names(p: &str) -> Vec<&str> {
    let starts = p.match_indices("(?<").map(|(i, _)| i + 3).chain(p.match_indices("(?P<").map(|(i, _)| i + 4)).map(|i| (i, '>')).chain(p.match_indices("(?'").map(|(i, _)| (i + 3, '\'')));
    let name = |(i, end): (usize, char)| p[i..].split_once(end).map(|(n, _)| n).filter(|n| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
    starts.filter_map(name).collect()
}

pub fn bytes_regex(p: &str, caseless: bool) -> Result<BytesRegex, String> {
    let (written, p, mut out, mut class, mut escaped) = (p, pcre(p), String::new(), false, false);
    for c in p.chars() {
        let opened = class && (out.ends_with('[') || out.ends_with("[^"));
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' if !opened => class = false,
            '$' if !class => { out += "(?:\\n?\\z)"; continue }
            _ => {}
        }
        out.push(c);
    }
    choose(regex::bytes::Regex::new(&format!("(?{}-u){out}", if caseless { "i" } else { "" })).map(BytesRegex::Plain), written, caseless, BytesRegex::Back)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_captures() {
        assert_eq!(capture_names("^/(?<a>x)(?P<b_1>y)(?<=z)(?<1c>w)(?<d"), ["a", "b_1"]);
        assert_eq!(capture_names("(?'a'x)(?'b"), ["a"]);
    }

    #[test]
    fn only_what_the_regex_crate_cannot_run_is_backtracked() {
        for p in ["^/a(b+)$", "[*+]", "[a++]", "\\Qa++\\E"] { assert!(matches!(Regex::new(p, true).unwrap(), Regex::Plain(_)) && matches!(bytes_regex(p, false).unwrap(), BytesRegex::Plain(_)), "{p}"); }
        for p in ["/(?!a)", "(a)\\1", "a++b", "(?>a)", "(?'n'a)", "a{X}"] { assert!(matches!(Regex::new(p, true).unwrap(), Regex::Back(_)) && matches!(bytes_regex(p, false).unwrap(), BytesRegex::Back(_)), "{p}"); }
        assert_eq!(Regex::new("/(?!a)(", false).unwrap_err(), "pcre2_compile() failed: missing closing parenthesis in \"/(?!a)(\"");
    }

    #[test]
    fn captures_keep_bytes_that_are_not_utf8() {
        let re = Regex::new("^/(?<n>.)(.)(?!x)", false).unwrap();
        let subject = text(b"/\xe9\xff");
        assert_eq!((re.named(), re.groups()), (vec![(1, "n")], 3));
        assert_eq!(re.captures(&subject).unwrap().unwrap().iter().map(|c| bytes(c)).collect::<Vec<_>>(), [&b"/\xe9\xff"[..], b"\xe9", b"\xff"]);
        assert_eq!(re.captures("/ax").unwrap(), Some(vec!["/ax".to_string(), "a".into(), "x".into()]));
        assert_eq!(re.captures("/axx").unwrap(), None);
    }

    #[test]
    fn a_match_over_the_limit_fails() {
        let re = Regex::new("^(a+)+(?!b)$", false).unwrap();
        let subject = format!("{}!", "a".repeat(100));
        assert_eq!(re.is_match(&subject).unwrap_err().0, format!("pcre2_match() failed: -47 on \"{subject}\" using \"^(a+)+(?!b)$\""));
    }

    #[test]
    fn bytes_and_the_last_newline() {
        let re = bytes_regex("^/[$]a.b$", false).unwrap();
        assert!(re.is_match(b"/$a\xffb").unwrap() && !re.is_match("/$a\u{e9}b".as_bytes()).unwrap());
        assert!(bytes_regex("^/[]$]$", false).unwrap().is_match(b"/$\n").unwrap() && bytes_regex("^/[^]]\\$", false).unwrap().is_match(b"/a$").unwrap());
    }
}
