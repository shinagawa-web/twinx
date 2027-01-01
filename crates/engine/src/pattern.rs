use std::borrow::Cow;
use std::sync::Arc;

use crate::backtrack::{Backtrack, Spans, Steps, braces};
use crate::vars::{as_text, bytes, raw, text};

#[derive(Debug, Clone, PartialEq)]
pub struct Failed(pub String);

#[derive(Debug, Clone)]
pub enum Regex {
    Plain(regex::bytes::Regex, Arc<[Option<String>]>, Arc<str>),
    Back(Arc<Backtrack>),
}

#[derive(Debug, Clone)]
pub enum BytesRegex {
    Plain(regex::bytes::Regex, Arc<[Option<String>]>),
    Back(Arc<Backtrack>),
}

fn choose<T>(plain: Result<T, regex::Error>, p: &str, caseless: bool, back: impl Fn(Arc<Backtrack>) -> T) -> Result<T, String> {
    match (plain, Backtrack::new(p, caseless)) {
        (Ok(plain), Ok(b)) if !b.possessive && !b.line_starts => Ok(plain),
        (_, Ok(b)) => Ok(back(Arc::new(b))),
        (Ok(plain), Err(e)) if e.of_twinx() => Ok(plain),
        (_, Err(e)) => Err(e.shown(p)),
    }
}

fn find(b: &Backtrack, subject: &[u8], steps: &Steps) -> Result<Option<Spans>, Failed> {
    b.find(subject, steps).map_err(|_| Failed(format!("pcre2_match() failed: -47 on \"{}\" using \"{}\"", text(subject), b.as_str())))
}

pub fn variable_names<'n>(names: impl Iterator<Item = Option<&'n str>>) -> Arc<[Option<String>]> {
    let names: Vec<Option<&str>> = names.collect();
    let hidden = |name: &str| names.iter().flatten().any(|n| *n > name && n.eq_ignore_ascii_case(name));
    names.iter().map(|n| n.filter(|n| !hidden(n)).map(str::to_ascii_lowercase)).collect()
}

fn plain_bytes(re: regex::bytes::Regex) -> BytesRegex {
    let names = variable_names(re.capture_names());
    BytesRegex::Plain(re, names)
}

pub enum Captures<'s> {
    Plain(regex::bytes::Captures<'s>),
    Back(Vec<u8>, Spans),
}

impl Captures<'_> {
    pub fn count(&self) -> usize {
        match self { Captures::Plain(c) => c.len(), Captures::Back(_, spans) => spans.len() }
    }

    pub fn get(&self, i: usize) -> Cow<'_, str> {
        match self {
            Captures::Plain(c) => c.get(i).map_or(Cow::Borrowed(""), |m| as_text(m.as_bytes())),
            Captures::Back(s, spans) => spans.get(i).cloned().flatten().map_or(Cow::Borrowed(""), |g| Cow::Owned(text(&s[g]))),
        }
    }
}

pub enum BytesCaptures<'s> {
    Plain(regex::bytes::Captures<'s>),
    Back(&'s [u8], Spans),
}

impl BytesCaptures<'_> {
    pub fn named(&self, re: &BytesRegex) -> Vec<(String, Vec<u8>)> {
        let at = |i: usize| self.get(i).to_vec();
        let numbered = (0..self.count()).map(|i| (i.to_string(), at(i)));
        numbered.chain(re.names().enumerate().filter_map(|(i, name)| Some((name?.to_string(), at(i))))).collect()
    }

    pub fn count(&self) -> usize {
        match self { BytesCaptures::Plain(c) => c.len(), BytesCaptures::Back(_, spans) => spans.len() }
    }

    pub fn get(&self, i: usize) -> &[u8] {
        match self {
            BytesCaptures::Plain(c) => c.get(i).map_or(&b""[..], |m| m.as_bytes()),
            BytesCaptures::Back(s, spans) => spans.get(i).cloned().flatten().map_or(&b""[..], |g| &s[g]),
        }
    }
}

impl Regex {
    pub fn new(p: &str, caseless: bool) -> Result<Regex, String> {
        Ok(match bytes_regex(p, caseless)? {
            BytesRegex::Plain(re, names) => Regex::Plain(re, names, p.into()),
            BytesRegex::Back(b) => Regex::Back(b),
        })
    }

    pub fn plain_pattern(&self) -> Option<&str> {
        match self { Regex::Plain(re, ..) => Some(re.as_str()), Regex::Back(_) => None }
    }

    pub fn as_str(&self) -> &str {
        match self { Regex::Plain(_, _, written) => written, Regex::Back(b) => b.as_str() }
    }

    pub fn groups(&self) -> usize {
        match self { Regex::Plain(re, ..) => re.captures_len(), Regex::Back(b) => b.names().len() }
    }

    pub fn names(&self) -> impl Iterator<Item = Option<&str>> {
        let names: &[Option<String>] = match self { Regex::Plain(_, names, _) => names, Regex::Back(b) => b.names() };
        names.iter().map(Option::as_deref)
    }

    pub fn is_match(&self, s: &str, steps: &Steps) -> Result<bool, Failed> {
        match self { Regex::Plain(re, ..) => Ok(re.is_match(&raw(s))), Regex::Back(b) => Ok(find(b, &raw(s), steps)?.is_some()) }
    }

    pub fn captures<'s>(&self, s: &'s str, steps: &Steps) -> Result<Option<Captures<'s>>, Failed> {
        match self {
            Regex::Plain(re, ..) => Ok(match raw(s) {
                Cow::Borrowed(s) => re.captures(s).map(Captures::Plain),
                Cow::Owned(s) => {
                    let spans = re.captures(&s).map(|c| c.iter().map(|m| m.map(|m| m.range())).collect());
                    spans.map(|spans| Captures::Back(s, spans))
                }
            }),
            Regex::Back(b) => { let s = bytes(s); Ok(find(b, &s, steps)?.map(|spans| Captures::Back(s, spans))) }
        }
    }
}

fn literal_escapes(p: &str) -> String {
    let (mut out, mut rest) = (String::new(), p);
    while let Some(i) = rest.find('\\') {
        let after = &rest[i + 1..];
        let border = ["b{start}", "b{end}", "b{start-half}", "b{end-half}"].iter().any(|b| after.starts_with(b));
        let (escape, len) = match after.chars().next() {
            Some('<') => ("\\x3c", 1),
            Some('>') => ("\\x3e", 1),
            Some('b') if border => ("\\b\\{", 2),
            c => (&rest[i..i + 1 + c.map_or(0, char::len_utf8)], c.map_or(0, char::len_utf8)),
        };
        out += &rest[..i];
        out += escape;
        rest = &after[len..];
    }
    out + rest
}

const POSIX_CLASSES: [&str; 14] = ["alpha", "lower", "upper", "alnum", "ascii", "blank", "cntrl", "digit", "graph", "print", "punct", "space", "word", "xdigit"];

pub(crate) fn posix_end(p: &[u8]) -> Option<usize> {
    let mark = *p.first().filter(|c| b":.=".contains(c))?;
    let mut i = 1;
    while i + 1 < p.len() {
        match (p[i], p[i + 1]) {
            (b'\\', b']' | b'\\') => i += 1,
            (b']', _) => return None,
            (b'[', next) if next == mark => return None,
            (c, b']') if c == mark => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn named_property(after: &str) -> Option<usize> {
    let name = after.strip_prefix(['p', 'P'])?;
    if name.starts_with('{') { name.find('}').map(|e| e + 2) } else { name.chars().next().map(|c| 1 + c.len_utf8()) }
}

fn class_item(p: &str) -> Option<(usize, bool)> {
    let first = p.chars().next()?;
    if first == '[' {
        let Some(end) = posix_end(&p.as_bytes()[1..]) else { return Some((1, false)) };
        let name = p[1..=end].strip_prefix(':')?;
        return POSIX_CLASSES.contains(&name.strip_prefix('^').unwrap_or(name)).then_some((end + 3, true));
    }
    if first != '\\' { return Some((first.len_utf8(), false)) }
    let after = &p[1..];
    if let Some(len) = named_property(after) { return Some((1 + len, true)) }
    let escaped = after.chars().next()?;
    let digits = match after.strip_prefix('x') {
        Some(code) if code.starts_with('{') => code.find('}')? + 1,
        Some(code) => code.bytes().take(2).take_while(u8::is_ascii_hexdigit).count(),
        None => 0,
    };
    Some((1 + escaped.len_utf8() + digits, "dDwWsShHvV".contains(escaped)))
}

fn vertical(escape: &str) -> Option<&'static str> {
    match escape {
        "\\v" => Some("\\x0a-\\x0d\\x85"),
        "\\V" => Some("\\x00-\\x09\\x0e-\\x84\\x86-\\xff"),
        _ => None,
    }
}

fn class(p: &str) -> Option<(String, &str)> {
    let (mut out, mut rest) = (String::from("["), p);
    if let Some(after) = rest.strip_prefix('^') { out.push('^'); rest = after }
    let (mut first, mut low, mut high, mut bytes) = (true, false, false, false);
    loop {
        if !first && let Some(after) = rest.strip_prefix(']') {
            out.push(']');
            return Some((if bytes { format!("(?-u:{out})") } else { out }, after));
        }
        first = false;
        let ranged = |p: &str| p.starts_with('-') && !p.starts_with("-]");
        if low && ranged(rest) {
            out.push('-');
            (rest, low, high) = (&rest[1..], false, true);
            continue;
        }
        let (len, set) = class_item(rest)?;
        if set && (high || ranged(&rest[len..])) { return None }
        if !set && rest.starts_with(['[', ']', '&', '~', '-']) { out.push('\\') }
        let bytes_of = vertical(&rest[..len]);
        bytes |= bytes_of.is_some();
        match rest.chars().next()? {
            c if c == '#' || c.is_ascii() && c.is_whitespace() => out += &format!("\\x{:02x}", u32::from(c)),
            c if c.is_whitespace() => return None,
            _ => out += bytes_of.unwrap_or(&rest[..len]),
        }
        (rest, low, high) = (&rest[len..], !set && !high, false);
    }
}

fn classes(p: &str, end: &str) -> Result<String, regex::Error> {
    let (mut out, mut rest, mut spaced, mut lines, mut outer) = (String::new(), p, false, false, Vec::new());
    while let Some(i) = rest.find(['\\', '[', '$', '(', ')', '#', '{']) {
        out += &rest[..i];
        let after = &rest[i + 1..];
        rest = match rest.as_bytes()[i] {
            b'[' => {
                let (class, next) = class(after).ok_or_else(|| regex::Error::Syntax("character class".into()))?;
                out += &class;
                next
            }
            b'$' => { out += if lines { "$" } else { end }; after }
            b'(' => {
                let flags = after.strip_prefix('?').unwrap_or_default();
                let (flags, next) = flags.split_at(flags.find(|c: char| !c.is_ascii_alphabetic() && !"^-".contains(c)).unwrap_or(flags.len()));
                if flags.contains('R') { return Err(regex::Error::Syntax("subpattern call".into())) }
                spaced |= flags.contains('x');
                let (on, off) = flags.split_once('-').unwrap_or((flags, ""));
                let set = (lines || on.contains('m')) && !off.contains('m');
                out.push('(');
                match next.strip_prefix(')') {
                    Some(next) => {
                        lines = set;
                        out += &after[..after.len() - next.len()];
                        next
                    }
                    None => {
                        outer.push(lines);
                        if next.starts_with(':') { lines = set }
                        after
                    }
                }
            }
            b')' => { lines = outer.pop().unwrap_or_default(); out.push(')'); after }
            b'{' => match braces(after.as_bytes()) {
                Some((low, high, end)) => {
                    out += &format!("{{{}", if low.is_empty() { "0".into() } else { text(low) });
                    if let Some(high) = high { out += &format!(",{}", text(high)) }
                    out.push('}');
                    &after[end + 1..]
                }
                None => {
                    let counts = after.trim_start_matches(|c: char| c.is_ascii_digit() || c.is_whitespace() || c == ',');
                    out += if counts.len() < after.len() && counts.starts_with('}') { "\\{" } else { "{" };
                    after
                }
            },
            b'#' if spaced => return Err(regex::Error::Syntax("comment".into())),
            b'#' => { out.push('#'); after }
            _ => {
                let len = after.chars().next().map_or(0, char::len_utf8);
                let escape = &rest[i..i + 1 + len];
                match vertical(escape) {
                    Some(set) => { out += "(?-u:["; out += set; out += "])" }
                    None => out += escape,
                }
                &after[len..]
            }
        };
    }
    Ok(out + rest)
}

fn new_bytes(p: &str) -> Result<BytesRegex, regex::Error> {
    let p = &literal_escapes(p);
    if crate::vars::plain(p.as_bytes()) { return regex::bytes::Regex::new(p).map(plain_bytes) }
    let p = String::from_utf8(bytes(p)).map_err(|e| regex::Error::Syntax(e.to_string()))?;
    regex::bytes::Regex::new(&p).map(plain_bytes)
}

impl BytesRegex {
    pub fn as_written(p: &str) -> Result<BytesRegex, String> {
        choose(classes(p, "$").and_then(|p| new_bytes(&format!("(?-u){}", properties(&p, false)))), p, false, BytesRegex::Back)
    }

    pub fn names(&self) -> impl Iterator<Item = Option<&str>> {
        let names: &[Option<String>] = match self { BytesRegex::Plain(_, names) => names, BytesRegex::Back(b) => b.names() };
        names.iter().map(Option::as_deref)
    }

    pub fn is_match(&self, s: &[u8], steps: &Steps) -> Result<bool, Failed> {
        match self { BytesRegex::Plain(re, _) => Ok(re.is_match(s)), BytesRegex::Back(b) => Ok(find(b, s, steps)?.is_some()) }
    }

    pub fn plain_pattern(&self) -> Option<&str> {
        match self { BytesRegex::Plain(re, _) => Some(re.as_str()), BytesRegex::Back(_) => None }
    }

    pub fn search(&self, s: &[u8], steps: &Steps) -> Result<Option<Option<Spans>>, Failed> {
        match self {
            BytesRegex::Plain(re, _) if re.captures_len() == 1 => Ok(re.find(s).map(|m| Some(vec![Some(m.range())]))),
            BytesRegex::Plain(re, _) => Ok(re.is_match(s).then_some(None)),
            BytesRegex::Back(b) => Ok(find(b, s, steps)?.map(Some)),
        }
    }

    pub fn found<'s>(&self, s: &'s [u8], spans: Option<Spans>) -> Option<BytesCaptures<'s>> {
        match (self, spans) {
            (_, Some(spans)) => Some(BytesCaptures::Back(s, spans)),
            (BytesRegex::Plain(re, _), None) => re.captures(s).map(BytesCaptures::Plain),
            (BytesRegex::Back(_), None) => None,
        }
    }

    pub fn captures<'s>(&self, s: &'s [u8], steps: &Steps) -> Result<Option<BytesCaptures<'s>>, Failed> {
        match self {
            BytesRegex::Plain(re, _) => Ok(re.captures(s).map(BytesCaptures::Plain)),
            BytesRegex::Back(b) => Ok(find(b, s, steps)?.map(|spans| BytesCaptures::Back(s, spans))),
        }
    }
}

pub fn pcre(p: &str) -> String {
    let (mut out, mut rest) = (String::new(), p);
    while let Some(i) = rest.find('\\') {
        let after = &rest[i + 1..];
        if let Some(quote) = after.strip_prefix('Q') {
            let (quoted, next) = quote.split_once("\\E").unwrap_or((quote, ""));
            out += &rest[..i];
            for c in regex::escape(quoted).chars() { if c.is_ascii() && c.is_whitespace() { out += &format!("\\x{:02x}", u32::from(c)) } else { out.push(c) } }
            rest = next;
        } else {
            let end = i + 1 + after.chars().next().map_or(0, char::len_utf8);
            out += &rest[..end];
            rest = &rest[end..];
        }
    }
    out + rest
}

pub(crate) fn property_bytes(token: &str, caseless: bool) -> Option<Vec<u8>> {
    let cased = caseless && ["{Lu}", "{Ll}", "{Lt}"].contains(&&token[2..]);
    let probe = match cased {
        true => format!("[{}\\p{{Lu}}\\p{{Ll}}\\p{{Lt}}]", if token.starts_with("\\P") { "^" } else { "" }),
        false => token.to_string(),
    };
    let re = regex::Regex::new(&format!("^{probe}$")).ok()?;
    Some((0..=255u8).filter(|&b| re.is_match(char::from(b).encode_utf8(&mut [0; 4]))).collect())
}

fn property(token: &str, caseless: bool) -> Option<String> {
    let found: String = property_bytes(token, caseless)?.iter().map(|b| format!("\\x{b:02x}")).collect();
    Some(if found.is_empty() { "[^\\x00-\\xff]".to_string() } else { format!("[{found}]") })
}

fn properties(p: &str, caseless: bool) -> String {
    let (mut out, mut rest) = (String::new(), p);
    while let Some(i) = rest.find('\\') {
        let after = &rest[i + 1..];
        let first = after.chars().next().map_or(0, char::len_utf8);
        let named = named_property(after);
        let end = i + 1 + named.unwrap_or(first);
        out += &rest[..i];
        match named.and_then(|_| property(&rest[i..end], caseless)) {
            Some(class) => out += &class,
            None => out += &rest[i..end],
        }
        rest = &rest[end..];
    }
    out + rest
}

pub fn capture_names(p: &str) -> Vec<&str> {
    let starts = p.match_indices("(?<").map(|(i, _)| i + 3).chain(p.match_indices("(?P<").map(|(i, _)| i + 4)).map(|i| (i, '>')).chain(p.match_indices("(?'").map(|(i, _)| (i + 3, '\'')));
    let name = |(i, end): (usize, char)| p[i..].split_once(end).map(|(n, _)| n).filter(|n| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
    starts.filter_map(name).collect()
}

pub fn bytes_regex(p: &str, caseless: bool) -> Result<BytesRegex, String> {
    let plain = classes(&pcre(p), "(?:\\n?\\z)").and_then(|out| new_bytes(&format!("(?{}-u){}", if caseless { "i" } else { "" }, properties(&out, caseless))));
    choose(plain, p, caseless, BytesRegex::Back)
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
    fn captures_are_named_in_lower_case() {
        for p in ["(?<Ab>x)(y)(?<c>z)", "(?<Ab>x)(y)(?<c>z)(?!w)"] {
            assert_eq!(Regex::new(p, false).unwrap().names().collect::<Vec<_>>(), [None, Some("ab"), None, Some("c")], "{p}");
            assert_eq!(bytes_regex(p, false).unwrap().names().collect::<Vec<_>>(), [None, Some("ab"), None, Some("c")], "{p}");
        }
        for p in ["(?<n>x)(?<N>y)", "(?<n>x)(?<N>y)(?!w)"] { assert_eq!(Regex::new(p, false).unwrap().names().collect::<Vec<_>>(), [None, Some("n"), None], "{p}"); }
        let re = Regex::new("(?<Q>.)\\k<Q>", false).unwrap();
        assert!(re.is_match("aa", &Steps::default()).unwrap() && !re.is_match("ab", &Steps::default()).unwrap());
    }

    #[test]
    fn recursion_is_refused() {
        for p in ["/A(?:(?R)|x)b", "a(?R)?", "(?i)a(?R)?b"] {
            for e in [bytes_regex(p, false).unwrap_err(), BytesRegex::as_written(p).unwrap_err()] { assert!(e.contains("a subpattern call is not supported by twinx in "), "{p}: {e}"); }
        }
        for p in ["\\p{L}(?R)?z", "(?U)a(?R)?z"] { assert!(bytes_regex(p, false).unwrap_err().contains(" is not supported by twinx in "), "{p}"); }
        for p in ["\\(?R", "[(?R)]", "(?<R>a)", "(?P<R>a)", "(?:R)", "\\Q(?R)\\E"] { assert!(bytes_regex(p, false).is_ok(), "{p}"); }
    }

    #[test]
    fn only_what_the_regex_crate_cannot_run_is_backtracked() {
        for p in ["^/a(b+)$", "[*+]", "[a++]", "\\Qa++\\E"] { assert!(matches!(Regex::new(p, true).unwrap(), Regex::Plain(..)) && matches!(bytes_regex(p, false).unwrap(), BytesRegex::Plain(..)), "{p}"); }
        for p in ["/(?!a)", "(a)\\1", "a++b", "(?>a)", "(?'n'a)", "a{X}"] { assert!(matches!(Regex::new(p, true).unwrap(), Regex::Back(_)) && matches!(bytes_regex(p, false).unwrap(), BytesRegex::Back(_)), "{p}"); }
        assert_eq!(Regex::new("/(?!a)(", false).unwrap_err(), "pcre2_compile() failed: missing closing parenthesis in \"/(?!a)(\"");
    }

    #[test]
    fn blanks_count_in_quotes_and_not_in_a_class_with_two_x() {
        let matches = |p: &str, text: &str| bytes_regex(p, false).unwrap().is_match(text.as_bytes(), &Steps::default()).unwrap();
        for p in ["(?x)^ \\Qc d\\E $", "(?x)^ \\Qc d\\E (?!x) $", "(?x)^c[\\Q \\E]d$", "(?xx)^c[\\Q \\E]d$"] { assert!(matches(p, "c d") && !matches(p, "cd"), "{p}"); }
        for (p, text, found) in [("(?xx)^[a - c]$", "b", true), ("(?xx)^[a - c]$", "-", false), ("(?xx)^[a - ]$", "-", true), ("(?xx)^[a - ]$", " ", false), ("(?xx)^[ ^a]$", "b", true), ("(?xx)^[ ]a]$", "]", true), ("(?xx)^[a\\ ]$", " ", true), ("(?xx)(?x)^[a b]$", " ", true), ("(?xx)(?-x)^[a b]$", " ", true), ("(?xx:^[a b])$", " ", false), ("(?:(?xx))^[a b]$", " ", true)] {
            assert_eq!(matches(p, text), found, "{p} {text}");
        }
        crate::nginx_version::with(crate::nginx_version::NginxVersion::find("1.20").ok(), || assert!(matches("(?xx)^[a b]$", " ")));
    }

    #[test]
    fn what_nginx_refuses_is_refused_and_what_it_takes_is_taken() {
        for p in ["^*.example.com$", "a**", "a{2}{3}", "a{2}*", "a+*", "$*a", "\\b+a", "(?u)", "(?-u)a", "[:alpha:]", "[=a=]", "a{99999}", "\\p{L}**", "\\p{L}^*", "(?U)a**", "(?x)a * *", "(?P<\u{e9}>a)"] {
            assert!(Regex::new(p, false).is_err_and(|e| e.starts_with("pcre2_compile() failed: ")) && BytesRegex::as_written(p).is_err(), "{p}");
        }
        for p in ["\\p{L}+", "[\\p{L}x]*", "\\pL*", "(?U)a+", "(?U:a+)b", "(a{1000}){1000}", "(a+)*", "(^)*a", "(?:^)*a", "a\\Q\\E*", "[:alpha]", "[^:alpha:]", "(?x)a+ ?", "a+(?#c)?", "\\Q**\\E", "a{65535}"] {
            assert!(Regex::new(p, false).is_ok(), "{p}");
        }
        for p in ["^(?x)a* +a$", "^a+(?#c)+a$", "^a+\\Q\\E+a$"] {
            assert!(!Regex::new(p, false).unwrap().is_match("aaa", &Steps::default()).unwrap(), "{p}");
        }
    }

    #[test]
    fn a_possessive_quantifier_beside_a_property_or_ungreedy_gives_nothing_back() {
        let group = |p: &str, text: &str| bytes_regex(p, false).unwrap().captures(text.as_bytes(), &Steps::default()).unwrap().map(|c| String::from_utf8_lossy(c.get(1)).into_owned());
        for (p, text, found) in [("^(\\p{L}++)q", "qqq", None), ("^(\\p{L}++)5", "qq5", Some("qq")), ("^([\\pL]?+)a", "a", None), ("^(\\p{Ll}++)", "abC", Some("ab")), ("(?U)^(a+)a*b++$", "aaab", Some("a")), ("(?U)^(a+?)a*b++$", "aaab", Some("aaa")), ("(?U)(?-U)^(a+)a*b++$", "aaab", Some("aaa")), ("(?:(?U)a+)(a+)b++$", "aaab", Some("aa"))] {
            assert_eq!(group(p, text).as_deref(), found, "{p}");
        }
        assert!(bytes_regex("\\p{Nope}a++", false).is_err());
    }

    #[test]
    fn braces_without_a_minimum_or_with_blanks_count_from_1_28() {
        for (braces, repeats) in [("{,3}", 0..=3), ("{ ,3 }", 0..=3), ("{ 1, 3 }", 1..=3), ("{\t2 , }", 2..=5), ("{ 2 }", 2..=2), ("{,3}+", 0..=3), ("{ 1, 3 }?", 1..=3)] {
            let pattern = format!("^a{braces}$");
            let text = format!("a{}", braces.trim_end_matches(['+', '?']));
            for minor in ["1.18", "1.21", "1.27", "1.28", "1.30"] {
                crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || {
                    let counted = crate::nginx_version::since("1.28");
                    let (all, bytes) = (Regex::new(&pattern, false).unwrap(), BytesRegex::as_written(&pattern).unwrap());
                    let found = |s: &str| {
                        let found = all.is_match(s, &Steps::default()).unwrap();
                        assert_eq!(bytes.is_match(s.as_bytes(), &Steps::default()).unwrap(), found, "{pattern} on {s} at {minor}");
                        found
                    };
                    for n in 2..=5 { assert_eq!(found(&"a".repeat(n)), counted && repeats.contains(&n), "{pattern} on {n} at {minor}"); }
                    assert_eq!(found(""), counted && repeats.contains(&0), "{pattern} at {minor}");
                    assert_eq!(found(&text), !counted, "{pattern} at {minor}");
                });
            }
        }
        for braces in ["{,}", "{ }", "{}", "{ , }", "{1 2}", "{\n1}", "[{,3}]{4}", "\\{,3}", "\\Q{,3}\\E"] {
            let text = match braces { "[{,3}]{4}" => "{,3}", b => b.trim_start_matches(['\\', 'Q']).trim_end_matches("\\E") };
            assert!(Regex::new(&format!("^a{braces}$"), false).unwrap().is_match(&format!("a{text}"), &Steps::default()).unwrap(), "{braces:?}");
        }
        assert!(Regex::new("^\\x{41}{2}$", false).unwrap().is_match("AA", &Steps::default()).unwrap());
    }

    #[test]
    fn quotes_start_only_at_an_unescaped_q() {
        assert_eq!(pcre("a\\\\Qb.\\Q.(\\E+\\d\\\\\\Q.\\\\"), "a\\\\Qb.\\.\\(+\\d\\\\\\.\\\\\\\\");
    }

    #[test]
    fn captures_keep_bytes_that_are_not_utf8() {
        let re = Regex::new("^/(?<n>.)(.)(?!x)", false).unwrap();
        let subject = text(b"/\xe9\xff");
        let all = |s: &str| re.captures(s, &Steps::default()).unwrap().map(|c| (0..c.count()).map(|i| bytes(&c.get(i))).collect::<Vec<_>>());
        assert_eq!((re.names().collect::<Vec<_>>(), re.groups()), (vec![None, Some("n"), None], 3));
        assert_eq!(all(&subject).unwrap(), [&b"/\xe9\xff"[..], b"\xe9", b"\xff"]);
        assert_eq!(all("/ax").unwrap(), [&b"/ax"[..], b"a", b"x"]);
        assert_eq!(all("/axx"), None);
    }

    #[test]
    fn a_match_over_the_limit_fails() {
        let re = Regex::new("^(a+)+\\1$", false).unwrap();
        let subject = format!("{}!", "a".repeat(100));
        assert_eq!(re.is_match(&subject, &Steps::default()).unwrap_err().0, format!("pcre2_match() failed: -47 on \"{subject}\" using \"^(a+)+\\1$\""));
    }

    #[test]
    fn bytes_and_the_last_newline() {
        let re = bytes_regex("^/[$]a.b$", false).unwrap();
        assert!(re.is_match(b"/$a\xffb", &Steps::default()).unwrap() && !re.is_match("/$a\u{e9}b".as_bytes(), &Steps::default()).unwrap());
        assert!(bytes_regex("^/[]$]$", false).unwrap().is_match(b"/$\n", &Steps::default()).unwrap() && bytes_regex("^/[^]]\\$", false).unwrap().is_match(b"/a$", &Steps::default()).unwrap());
    }

    #[test]
    fn regex_matches_the_bytes_that_bytes_regex_matches() {
        let patterns = ["\\.(bak|sql)$", "[\\x80-\\xff]", "\\W", "^\\w+$", "^/(..)", "^/(.)(.)?", "(?<n>\\S+)$", "[^a]", "k", "\u{e9}", "^/(..)(?!x)", "\\Q.\\E(.)$", "[$]$"];
        let subjects = [&b"/x.sql\n"[..], b"/x.SQL\n\n", b"/a.b", b"abc", b"", b"\n", b"/$\n", "\u{e9}".as_bytes(), "/\u{20ac}z".as_bytes(), "\u{212a}".as_bytes(), "/\u{1f600}".as_bytes(), "/\u{10ffff}".as_bytes(), b"/\xff\xc3", b"/a\xe9"];
        let steps = Steps::default();
        for p in patterns {
            for caseless in [false, true] {
                let (ours, theirs) = (Regex::new(p, caseless).unwrap(), bytes_regex(p, caseless).unwrap());
                assert_eq!((ours.as_str(), ours.names().collect::<Vec<_>>()), (p, theirs.names().collect()));
                for s in subjects {
                    let stored = text(s);
                    let found = ours.captures(&stored, &steps).unwrap().map(|c| (0..c.count()).map(|i| bytes(&c.get(i))).collect::<Vec<_>>());
                    let expected = theirs.captures(s, &steps).unwrap().map(|c| (0..c.count()).map(|i| c.get(i).to_vec()).collect::<Vec<_>>());
                    assert_eq!(found, expected, "{p} {caseless} {s:x?}");
                    assert_eq!(ours.is_match(&stored, &steps).unwrap(), expected.is_some(), "{p} {caseless} {s:x?}");
                }
            }
        }
    }

    #[test]
    fn a_capture_may_cut_a_character() {
        let re = Regex::new("^/(..)", false).unwrap();
        let caps = re.captures("/\u{20ac}z", &Steps::default()).unwrap().unwrap();
        assert_eq!(bytes(&caps.get(1)), b"\xe2\x82");
        assert!(Regex::new("^/x$", true).unwrap().is_match("/X\n", &Steps::default()).unwrap());
    }

    #[test]
    fn a_property_holds_for_the_code_of_a_byte() {
        let is = |p: &str, caseless: bool, s: &[u8]| {
            let found = bytes_regex(p, caseless).unwrap().is_match(s, &Steps::default()).unwrap();
            assert_eq!(Regex::new(p, caseless).unwrap().is_match(&text(s), &Steps::default()).unwrap(), found, "{p}");
            found
        };
        assert!(is("^\\p{N}+$", false, b"12\xb2") && !is("^\\pN$", false, b"a") && is("^[\\p{N}$_]+$", false, b"1$_"));
        assert!(is("^\\p{L}+$", false, b"a\xe9") && !is("^\\p{L}+$", false, "\u{e9}".as_bytes()) && is("^\\PL$", false, b"\xa9"));
        assert!(!is("^\\p{Lu}+$", false, b"A\xe9") && is("^\\p{Lu}+$", true, b"a\xe9") && !is("\\P{Lu}", true, b"aA"));
        assert!(!is("\\p{Lm}", false, b"a\xe9") && is("^\\\\p{2}$", false, b"\\pp"));
        assert!(Regex::new("\\p{Nope}", false).is_err() && Regex::new("\\p{L", false).is_err());
    }

    #[test]
    fn an_escaped_angle_bracket_is_that_character() {
        let patterns = [
            "\\<", "\\>", "\\<\\?php", "\\<!--", "\\</", "\\?\\>", "\\<script", "(\\<|%3C).*script.*(\\>|%3E)", "\\\\<", "\\\\\\<", "\\\\\\\\\\>", "[\\<]", "[^\\>a]", "[\\<-\\>]", "[]\\<]", "\\<+a", "\\>{2}",
            "\\Q\\<\\E", "\\Q<\\E\\>", "\\Q\\b{start}\\E", "(?i)\\<A", "(?i:\\<)a", "\\ba\\b", "\\Ba", "\\b{start}", "\\b{end}", "a\\b{start-half}", "\\b{end-half}", "\\\\b{2}", "\\b{start}{2}", "\\b\\Q{end}\\E", "[\\b]",
        ];
        let subjects = ["", "a", "A", "<a", "<A", "a>", "<", ">", ">>", "=", "]", "\\", "\\<", "\\\\>", "\\a", "\\bb", "b", "<<a", "<?php", "?php", "<!--", "a!--", "</", "a/", "?>", "?a", "<script", "<SCRIPT", "script", "q=description", "q=<script>", "q=%3Cscript%3e", "a{start}", "a{start}}", "{start}", "start", "a{end}", "a{start-half}", "a{end-half}", "\\b{start}", "\x08", "\u{e9}<a", "a b"];
        let steps = Steps::default();
        for p in patterns {
            for caseless in [false, true] {
                let own = Backtrack::new(p, caseless).unwrap_or_else(|e| panic!("{}", e.shown(p)));
                let re = bytes_regex(p, caseless).unwrap();
                assert!(matches!(re, BytesRegex::Plain(..)) || p == "[\\b]", "{p}");
                for s in subjects {
                    let spans = own.find(s.as_bytes(), &steps).unwrap();
                    let expected = spans.map(|spans| spans.into_iter().map(|r| r.map_or(&b""[..], |r| &s.as_bytes()[r]).to_vec()).collect::<Vec<_>>());
                    let all = |re: &BytesRegex| re.captures(s.as_bytes(), &steps).unwrap().map(|c| (0..c.count()).map(|i| c.get(i).to_vec()).collect::<Vec<_>>());
                    assert_eq!(all(&re), expected, "{p} {caseless} {s:?}");
                    if !caseless && s.is_ascii() { assert_eq!(all(&BytesRegex::as_written(p).unwrap()), expected, "{p} {s:?}"); }
                }
            }
        }
        assert!(bytes_regex("(?\\<n>a)", false).is_err());
    }

    #[test]
    fn a_class_holds_the_characters_it_names() {
        let patterns = [
            "[;|&&]", "[a&&b]", "[&&]", "[^&&a]", "[ --]", "[--a]", "[+--]", "[a-c--]", "[^--a]", "[a-]", "[-a]", "[a-c-e]", "[a~~b]", "[~~]", "[[a]b]", "[[a]", "[^[a]", "[a[]", "[a[]$", "[a[^]", "[[]", "[[-a]", "[Z-[]",
            "[]a]", "[^]a]", "[]-a]", "[]&&a]", "[][a]", "[[:digit:]&&a]", "[[:^digit:]]", "[[:digit:]-]", "[[:alpha:][:digit:]]", "[[:alpha]", "[[:a]:]", "[[.a]", "[[=]", "[\\d&&a]", "[\\]&&]", "[\\[a]", "[\\[]$",
            "[ -\\x2f-a]", "[ -\\x2f--]", "[\\x26&~]", "[\\x{26}-\\x{2d}--]", "[\\&&]", "[\\\\&&]", "[\\\\-a]", "[\\Q&&\\E]", "[\\Q[a]\\Eb]", "[\\Q]\\E&&]", "[a\\Q-\\Ez]", "[a-\\Qc\\E]", "[\\Q[:digit:]\\E]", "\\Q[a\\E&&b", "\\[a&&b", "\\[[a]b]",
            "(?i)[a&&b]", "(?i)[^a~~b]", "(?i)[[A]b]", "(?i)[[:upper:]&&]", "([;&&])([[a])", "[&&]+$", "[$&&]$", "[&&]|[~~]",
        ];
        let mut subjects: Vec<String> = (0..128u8).map(|c| char::from(c).to_string()).collect();
        subjects.extend(["", "ab]", "[b]", "[a]", "a]", "b]", "]]", "[a&&b", ":]", "[]", ";a", "&[", "a&&b"].map(String::from));
        let steps = Steps::default();
        for p in patterns {
            for caseless in [false, true] {
                let own = Backtrack::new(p, caseless).unwrap_or_else(|e| panic!("{}", e.shown(p)));
                let re = bytes_regex(p, caseless).unwrap();
                assert!(matches!(re, BytesRegex::Plain(..)), "{p}");
                for s in &subjects {
                    let expected = own.find(s.as_bytes(), &steps).unwrap().map(|spans| spans.into_iter().map(|r| r.map_or(&b""[..], |r| &s.as_bytes()[r]).to_vec()).collect::<Vec<_>>());
                    let all = |re: &BytesRegex| re.captures(s.as_bytes(), &steps).unwrap().map(|c| (0..c.count()).map(|i| c.get(i).to_vec()).collect::<Vec<_>>());
                    assert_eq!(all(&re), expected, "{p} {caseless} {s:?}");
                    if !caseless { assert_eq!(all(&BytesRegex::as_written(p).unwrap()), expected, "{p} {s:?}"); }
                }
            }
        }
        let is = |p: &str, s: &[u8]| bytes_regex(p, false).unwrap().is_match(s, &Steps::default()).unwrap();
        assert!(is("^[\\p{L}&&]+$", b"a&\xe9") && !is("[\\p{L}&&]", b"1") && is("^[[\\PL]+$", b"[1") && is("^[\\Qa\\E-c]$", b"b"));
        for p in ["[[:nope:]]", "[[.a.]]", "[[=a=]]", "[[.a.]](?!b)", "[A-[:digit:]]", "[[:digit:]-z]", "[\\d-z]", "[\\p{L}-z]", "[b-a]", "[a--b]", "[\\w--]", "[a", "[]", "[^]", "[a&&"] { assert!(bytes_regex(p, false).is_err(), "{p}"); }
    }

    #[test]
    fn white_space_and_a_hash_in_a_class_are_those_characters_when_extended() {
        let plain = [
            "(?x) a [ ] b", "(?x: a [ b])", "(?x: a [ b]) [ ]", "(?x)^/ [ \\#a]+ $", "(?x)^/ [ #a]+ $", "(?x) [^ ] b", "(?x) [^#] b", "(?x) [ -\\x23] b", "(?x) [\\x1f-#] b", "(?x) [\t] b", "(?x) [\n#] b", "(?x) [\x0b\x0c\r] b",
            "(?x) [] ] b", "(?x) [\\ ] b", "(?x) [\\d ] b", "(?x) [[:alpha:] #] b", "(?x) [ [] b", "(?x) [ &&#] b", "(?ix) A [ ] B", "(?x) a \\# [ ]", "(?x) a [ \\v] b", "(?-x)a[ ]b", "a[ #]b", "[ ]#", "(?x-i) a [ ] b", "(?x) a \\[ [ ]",
        ];
        let own = [
            "(?x) a # [\n b", "(?x) a # [ ]\n [ ] b", "(?x) a # \\\n b", "(?x) a # \\Q\n b+", "(?x) a # ]\n [#] b", "(?x) a [ ] b # [", "(?x: a # [\n ) [ ]", "(?x: a )#[ ]", "(?xx) a [b] b", "(?x) a [\u{a0}]",
        ];
        let mut subjects: Vec<Vec<u8>> = (0..=255u8).flat_map(|c| [vec![c], vec![b'a', c], vec![c, b'b'], vec![b'a', c, b'b'], vec![b'/', c]]).collect();
        subjects.extend([&b""[..], b"ab", b"abb", b"/a #a", b"/a #ab", b"a [", b"a[ ", b"a# ", b"b# [", b"a  ", b"a b ", b"ab  "].map(<[u8]>::to_vec));
        let steps = Steps::default();
        for p in plain.into_iter().chain(own) {
            for caseless in [false, true] {
                let parsed = Backtrack::new(p, caseless).unwrap_or_else(|e| panic!("{}", e.shown(p)));
                let re = bytes_regex(p, caseless).unwrap();
                assert_eq!(matches!(re, BytesRegex::Plain(..)), plain.contains(&p), "{p}");
                for s in &subjects {
                    let expected = parsed.find(s, &steps).unwrap().map(|spans| spans.into_iter().map(|r| r.map_or(&b""[..], |r| &s[r]).to_vec()).collect::<Vec<_>>());
                    let all = |re: &BytesRegex| re.captures(s, &steps).unwrap().map(|c| (0..c.count()).map(|i| c.get(i).to_vec()).collect::<Vec<_>>());
                    assert_eq!(all(&re), expected, "{p} {caseless} {s:x?}");
                    if !caseless && s.is_ascii() { assert_eq!(all(&BytesRegex::as_written(p).unwrap()), expected, "{p} {s:x?}"); }
                }
            }
        }
        let is = |p: &str, s: &[u8]| bytes_regex(p, false).unwrap().is_match(s, &Steps::default()).unwrap();
        assert!(is("(?x) a [ ] b", b"a b") && !is("(?x) a [ ] b", b"ab") && is("(?x)^/ [ #a]+ $", b"/a #") && is("(?x) a # [\n b", b"ab"));
    }

    #[test]
    fn vertical_space_is_a_set_of_bytes() {
        let patterns = [
            "\\v", "\\V", "^\\v$", "^\\V+$", "a\\vb", "a\\Vb", "\\v{2}", "\\v?b", "\\\\v", "\\\\\\v", "(\\v)(\\V)", "(?i)\\V", "[\\v]", "[\\V]", "[^\\v]", "[^\\V]", "[\\v\\V]", "[^\\v\\V]", "[a\\v]", "[\\va-c]", "[a-c\\V]", "[]\\v]",
            "[\\v-]", "[-\\v]", "[\\v&&a]", "[\\\\v]", "[\\d\\v]", "[^\\w\\v]", "[[:alpha:]\\v]", "(?i)[k\\v]", "[\\v]+$", "\\Q\\v\\E", "\\Q[\\v]\\E", "[\\Q\\v\\E]",
        ];
        let mut subjects: Vec<Vec<u8>> = (0..=255u8).flat_map(|c| [vec![c], vec![b'a', c, b'b']]).collect();
        subjects.extend([&b""[..], b"ab", b"\r\n", b"\\v", b"[\\v]", b"\xc2\x85", b"\n\x85b"].map(<[u8]>::to_vec));
        let steps = Steps::default();
        for p in patterns {
            for caseless in [false, true] {
                let own = Backtrack::new(p, caseless).unwrap_or_else(|e| panic!("{}", e.shown(p)));
                let re = bytes_regex(p, caseless).unwrap();
                assert!(matches!(re, BytesRegex::Plain(..)), "{p}");
                let whole = usize::from(p.ends_with('$'));
                for s in &subjects {
                    let expected = own.find(s, &steps).unwrap();
                    let all = |re: &BytesRegex| re.captures(s, &steps).unwrap().map(|c| (whole..c.count()).map(|i| c.get(i).to_vec()).collect::<Vec<_>>());
                    let expected = expected.map(|spans| spans.into_iter().skip(whole).map(|r| r.map_or(&b""[..], |r| &s[r]).to_vec()).collect::<Vec<_>>());
                    assert_eq!(all(&re), expected, "{p} {caseless} {s:x?}");
                    if !caseless && !(p.ends_with('$') && s.ends_with(b"\n")) { assert_eq!(all(&BytesRegex::as_written(p).unwrap()), expected, "{p} {s:x?}"); }
                }
            }
        }
        for p in ["[\\v-z]", "[\\V-z]", "[+-\\v]", "[+-\\V]"] {
            assert!(bytes_regex(p, false).is_err() && BytesRegex::as_written(p).is_err(), "{p}");
        }
    }

    #[test]
    fn a_line_starts_and_ends_at_each_newline_with_the_flag_m() {
        let plain = [
            "(?m)a$", "(?m:a$)", "(?im)A$", "(?mi:a$)", "(?m)$", "(?m)(a|b)$", "(?m)a$\n", "(?m)a$\nb$", "(?m)a(?-m)$", "(?m)a(?-m:$)", "(?m)(?-m:a$)|b$", "(?m:a$)|b$", "((?m)a$)|b$", "(?:(?m)a$)|b$", "a(?m)|b$", "(?i-m)a$",
            "(?m-i)a$", "(?s-m)a$", "(?m)(?i)a$", "(?m)(?i:a)$", "(?m)[(]?a$", "(?m)\\(?a$", "(?m)[$)]?a$", "(?m)(?<n>a)$", "(?<m>a)$", "(?m)a\\$?", "(?mx) a $ ", "(?m)(a(b)?)$", "(?m:(a))$", "(?i)^a$",
        ];
        let own = ["(?m-m)a$", "(?m)^", "(?m)^b", "(?m:^b)", "(?m)^$", "(?m)^a$", "(?im)^B$", "(?m)a\n^", "(?m)a\n(^|b)", "(?m)(^|a)$", "(?:(?m)^)|a", "(?m)(?-m:^)^b", "(?mx) a $ # [\n", "(?m)a(?!b)$", "(?^m)a$", "(?m)(?^:a$)"];
        let subjects = ["", "\n", "\n\n", "a", "b", "A", "a\n", "a\n\n", "a\nb", "a\nb\n", "b\na", "b\na\n", "\na", "\nb\n", "ab\nab", "a\n\nb", "(a\nb", "a$\n", "a\r\nb", "B\nc", "c\nB\nc", "a\nc", "b\nc"];
        let steps = Steps::default();
        for p in plain.into_iter().chain(own) {
            for caseless in [false, true] {
                let parsed = Backtrack::new(p, caseless).unwrap_or_else(|e| panic!("{}", e.shown(p)));
                let re = bytes_regex(p, caseless).unwrap();
                assert_eq!(matches!(re, BytesRegex::Plain(..)), plain.contains(&p), "{p}");
                for s in subjects {
                    let expected = parsed.find(s.as_bytes(), &steps).unwrap().map(|spans| spans.into_iter().map(|r| r.map_or("", |r| &s[r]).trim_end_matches('\n').as_bytes().to_vec()).collect::<Vec<_>>());
                    let all = |re: &BytesRegex| re.captures(s.as_bytes(), &steps).unwrap().map(|c| (0..c.count()).map(|i| c.get(i).strip_suffix(b"\n").unwrap_or(c.get(i)).to_vec()).collect::<Vec<_>>());
                    assert_eq!(all(&re), expected, "{p} {caseless} {s:?}");
                    if !caseless && !s.ends_with('\n') { assert_eq!(all(&BytesRegex::as_written(p).unwrap()), expected, "{p} {s:?}"); }
                }
            }
        }
        let is = |p: &str, s: &[u8]| bytes_regex(p, false).unwrap().is_match(s, &Steps::default()).unwrap();
        assert!(is("(?m)\\p{L}$", b"a\n1") && !is("(?m)\\p{L}(?-m)$", b"a\n1") && is("(?m)^\\p{L}$", b"1\na\n1") && is("(?m)a$", b"\xff\na\n\xff"));
        assert!(!is("(?m)a\n^", b"a\n") && is("(?m)a\n^", b"a\nb") && !is("a$", b"a\nb") && is("a$", b"a\n"));
        let written = |p: &str, s: &[u8]| BytesRegex::as_written(p).unwrap().is_match(s, &Steps::default()).unwrap();
        assert!(written("(?m)a$", b"a\n") && !written("(?m)a\n^", b"a\n"));
    }
}
