use std::collections::HashMap;

pub const ERROR: &[u8] = b"[an error occurred while processing the directive]";

#[derive(Debug, PartialEq)]
pub enum Piece {
    Text(Vec<u8>),
    Command(String, Vec<(String, String)>),
    Invalid,
}

#[derive(Default)]
pub struct Vars { named: HashMap<String, Vec<u8>>, captures: Vec<Vec<u8>> }

impl Vars {
    fn captured(&self, name: &str) -> Option<&Vec<u8>> {
        match name.as_bytes() { [c @ b'0'..=b'9'] => self.captures.get(usize::from(c - b'0')), _ => None }
    }

    pub fn get(&self, name: &str) -> Option<&Vec<u8>> {
        self.captured(name).or_else(|| self.named.get(name))
    }

    pub fn set(&mut self, name: &str, value: Vec<u8>) {
        let name = name.to_ascii_lowercase();
        if self.captured(&name).is_none() { self.named.insert(name, value); }
    }

    pub fn declare(&mut self, name: &str) {
        let name = name.to_ascii_lowercase();
        if self.captured(&name).is_none() { self.named.entry(name).or_default(); }
    }

    pub fn capture(&mut self, captures: Captures) {
        self.captures = captures.numbered;
        for (name, value) in captures.named { self.set(&name, value) }
    }
}

pub fn parse(body: &[u8], value_len: usize) -> Vec<Piece> {
    let (mut pieces, mut text, mut at) = (Vec::new(), Vec::new(), 0);
    while let Some(i) = find(&body[at..], b"<!--#") {
        text.extend_from_slice(&body[at..at + i]);
        let start = at + i + 5;
        match command(&body[start..], value_len) {
            Some((piece, used)) => {
                if !text.is_empty() { pieces.push(Piece::Text(std::mem::take(&mut text))) }
                pieces.push(piece);
                at = start + used;
            }
            None => match find(&body[start..], b"-->") {
                Some(end) => {
                    if !text.is_empty() { pieces.push(Piece::Text(std::mem::take(&mut text))) }
                    pieces.push(Piece::Invalid);
                    at = start + end + 3;
                }
                None => { text.extend_from_slice(&body[at + i..]); at = body.len() }
            },
        }
    }
    text.extend_from_slice(&body[at..]);
    if !text.is_empty() { pieces.push(Piece::Text(text)) }
    pieces
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn command(b: &[u8], value_len: usize) -> Option<(Piece, usize)> {
    let blank = |c: &u8| matches!(c, b' ' | b'\r' | b'\n' | b'\t');
    let space = |from: usize| from + b[from..].iter().take_while(|c| blank(c)).count();
    let name_end = |from: usize, equals: bool| Some(from + 1 + b.get(from + 1..)?.iter().take_while(|c| !blank(c) && **c != b'-' && !(equals && **c == b'=')).count());
    let start = space(0);
    let end = name_end(start, false)?;
    if end - start > 32 { return None }
    let name = String::from_utf8_lossy(&b[start..end]).into_owned();
    let (mut params, mut i) = (Vec::new(), end);
    loop {
        let after = space(i);
        if b[after..].starts_with(b"-->") { return Some((Piece::Command(name, params), after + 3)) }
        if after == i || b.get(after) == Some(&b'-') { return None }
        let key_end = name_end(after, true)?;
        let equals = space(key_end);
        if key_end - after > 32 || b.get(equals) != Some(&b'=') { return None }
        let open = space(equals + 1);
        let quote = *b.get(open).filter(|q| **q == b'"' || **q == b'\'')?;
        let (mut value, mut j, mut quoted) = (Vec::new(), open + 1, false);
        loop {
            match *b.get(j)? {
                c if c == quote && !quoted => break,
                _ if value.len() == value_len => return None,
                c => { quoted = c == b'\\' && !quoted; value.push(c); j += 1 }
            }
        }
        params.push((String::from_utf8_lossy(&b[after..key_end]).to_ascii_lowercase(), crate::vars::text(&value)));
        i = j + 1;
    }
}

pub fn evaluate(s: &str, lookup: impl Fn(&str) -> Option<Vec<u8>>) -> Result<Vec<u8>, ()> {
    expand(s, &lookup, true)
}

fn expand(s: &str, lookup: &impl Fn(&str) -> Option<Vec<u8>>, strict: bool) -> Result<Vec<u8>, ()> {
    let (b, mut out, mut i) = (crate::vars::raw(s), Vec::new(), 0);
    while i < b.len() {
        match b[i] {
            b'\\' => {
                match b.get(i + 1) {
                    Some(c @ (b'\\' | b'\'' | b'"' | b'$')) => out.push(*c),
                    Some(c) => out.extend([b'\\', *c]),
                    None => {}
                }
                i += 2;
            }
            b'$' => {
                let braced = b.get(i + 1) == Some(&b'{');
                let from = i + 1 + braced as usize;
                let to = from + b[from..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
                if !strict && to == from { out.push(b'$'); i += 1; continue }
                if to == from || braced && b.get(to) != Some(&b'}') { return Err(()) }
                out.extend(lookup(std::str::from_utf8(&b[from..to]).unwrap_or_default()).unwrap_or_default());
                i = to + braced as usize;
            }
            c => { out.push(c); i += 1 }
        }
    }
    Ok(out)
}

pub const TIMEFMT: &str = "%A, %d-%b-%Y %H:%M:%S %Z";

pub fn date(gmt: bool, format: &str) -> Option<Vec<u8>> {
    let now = crate::clock::seconds() as libc::time_t;
    if format == "%s" { return Some(now.to_string().into_bytes()) }
    let format = std::ffi::CString::new(format).ok()?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 2048];
    let len = unsafe {
        if gmt { libc::gmtime_r(&now, &mut tm) } else { libc::localtime_r(&now, &mut tm) };
        libc::strftime(buf.as_mut_ptr().cast(), buf.len(), format.as_ptr(), &tm)
    };
    (len > 0).then(|| buf[..len].to_vec())
}

#[derive(Debug, PartialEq)]
pub struct Captures { numbered: Vec<Vec<u8>>, named: Vec<(String, Vec<u8>)> }

#[derive(Debug, PartialEq)]
pub enum Fault { OpenPattern(String), BadPattern(String), Other }

impl From<()> for Fault {
    fn from((): ()) -> Fault { Fault::Other }
}

pub fn test(given: &str, steps: &twinx_engine::backtrack::Steps, lookup: impl Fn(&str) -> Option<Vec<u8>>) -> Result<(bool, Option<Captures>), Fault> {
    let expr = given.trim_start_matches([' ', '\t']);
    let end = expr.find([' ', '\t', '=', '!']).unwrap_or(expr.len());
    if end == 0 { return Err(Fault::Other) }
    let left = expand(&expr[..end], &lookup, true)?;
    let rest = expr[end..].trim_start_matches([' ', '\t']);
    if rest.is_empty() { return Ok((!left.is_empty(), None)) }
    let (negative, right) = match rest.strip_prefix("!=") { Some(r) => (true, r), None => (false, rest.strip_prefix('=').ok_or(())?) };
    let right = right.trim_start_matches([' ', '\t']);
    if right.len() > 1 && right.starts_with('/') && !right.ends_with('/') {
        let spaces = &given[..given.len() - expr.len()];
        return Err(Fault::OpenPattern(format!("{spaces}{}{}", expr[..end].to_ascii_lowercase(), &expr[end..])));
    }
    let (matched, captures) = match right.strip_prefix('/').and_then(|r| r.strip_suffix('/')) {
        Some(pattern) => {
            let pattern = crate::vars::text(&expand(pattern, &lookup, false)?);
            use twinx_engine::pattern::{BytesCaptures, BytesRegex};
            let re = BytesRegex::as_written(&pattern).map_err(Fault::BadPattern)?;
            let captures = re.captures(&left, steps).map_err(|_| ())?.map(|c| {
                let set = |i: &usize| match &c { BytesCaptures::Plain(c) => c.get(*i).is_some(), BytesCaptures::Back(_, spans) => spans[*i].is_some() };
                let count = (0..c.count()).rev().find(set).map_or(0, |last| last + 1);
                let named = re.names().enumerate().filter_map(|(i, n)| Some((n?.to_string(), c.get(i).to_vec())));
                Captures { numbered: (0..count).map(|i| c.get(i).to_vec()).collect(), named: named.collect() }
            });
            (captures.is_some(), captures)
        }
        None => (expand(right, &lookup, true)? == left, None),
    };
    Ok((matched != negative, captures))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Encoding { None, Url, Entity }

impl Encoding {
    pub fn named(name: &str) -> Option<Encoding> {
        match name {
            "none" => Some(Encoding::None),
            "url" => Some(Encoding::Url),
            "entity" => Some(Encoding::Entity),
            _ => None,
        }
    }
}

pub fn encode(value: &[u8], encoding: Encoding) -> Vec<u8> {
    match encoding {
        Encoding::None => value.to_vec(),
        Encoding::Entity => value.iter().flat_map(|&c| match c {
            b'<' => b"&lt;".to_vec(),
            b'>' => b"&gt;".to_vec(),
            b'&' => b"&amp;".to_vec(),
            b'"' => b"&quot;".to_vec(),
            c => vec![c],
        }).collect(),
        Encoding::Url => value.iter().flat_map(|&c| if c.is_ascii_graphic() && !b"\"#%'<>\\^`{|}".contains(&c) { vec![c] } else { format!("%{c:02X}").into_bytes() }).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_between_text() {
        let pieces = parse(b"a<!--#include virtual=\"/x$y\" set='v' -->b<!--#echo var=\"v\"-->", 256);
        assert_eq!(pieces, [
            Piece::Text(b"a".to_vec()),
            Piece::Command("include".into(), vec![("virtual".into(), "/x$y".into()), ("set".into(), "v".into())]),
            Piece::Text(b"b".to_vec()),
            Piece::Command("echo".into(), vec![("var".into(), "v".into())]),
        ]);
    }

    #[test]
    fn bad_commands_are_invalid_and_unended_ones_text() {
        assert_eq!(parse(b"<!--#echo var=v -->z", 256), [Piece::Invalid, Piece::Text(b"z".to_vec())]);
        assert_eq!(parse(b"<!--#echo var=\"a", 256), [Piece::Text(b"<!--#echo var=\"a".to_vec())]);
        assert_eq!(parse(b"<!--# \techo var=\"a\" -->", 256), [Piece::Command("echo".into(), vec![("var".into(), "a".into())])]);
        assert_eq!(parse(b"<!--#  -->", 256), [Piece::Invalid]);
        assert_eq!(parse(b"<!--#echo var=\"a\\\"b\" -->", 256), [Piece::Command("echo".into(), vec![("var".into(), "a\\\"b".into())])]);
    }

    #[test]
    fn values_longer_than_the_limit_are_invalid() {
        assert_eq!(parse(b"<!--#set var=\"v\" value=\"abcd\" -->", 4), [Piece::Command("set".into(), vec![("var".into(), "v".into()), ("value".into(), "abcd".into())])]);
        assert_eq!(parse(b"<!--#set var=\"v\" value=\"abcde\" -->x", 4), [Piece::Invalid, Piece::Text(b"x".to_vec())]);
    }

    #[test]
    fn evaluates_variables_and_encodes() {
        let lookup = |n: &str| (n == "a").then(|| b"1".to_vec());
        assert_eq!(evaluate("x$a${a}\\$a$b.", lookup).unwrap(), b"x11$a.");
        assert!(evaluate("${a", lookup).is_err());
        assert_eq!(encode(b"<a&\"b\">", Encoding::Entity), b"&lt;a&amp;&quot;b&quot;&gt;");
        assert_eq!(encode(b"a b", Encoding::Url), b"a%20b");
        assert!(Encoding::named("other").is_none());
    }

    #[test]
    fn tests_expressions() {
        let lookup = |n: &str| match n { "a" => Some(b"xreeegx".to_vec()), "b" => Some(b"eq".to_vec()), _ => None };
        assert_eq!(test("$a", &Default::default(), lookup), Ok((true, None)));
        assert_eq!(test("$c", &Default::default(), lookup), Ok((false, None)));
        assert_eq!(test("$b = eq", &Default::default(), lookup).unwrap().0, true);
        assert_eq!(test("e$b != $b", &Default::default(), lookup).unwrap().0, true);
        assert_eq!(test("$b=e", &Default::default(), lookup).unwrap().0, false);
        assert_eq!(test("$a != /re+g$/", &Default::default(), lookup).unwrap().0, true);
        let (matched, captures) = test("$a = /(r)(?P<n>e+)/", &Default::default(), lookup).unwrap();
        assert!(matched);
        assert_eq!(captures, Some(Captures { numbered: vec![b"reee".to_vec(), b"r".to_vec(), b"eee".to_vec()], named: vec![("n".into(), b"eee".to_vec())] }));
        assert!(test("", &Default::default(), lookup).is_err() && test("$a ~ b", &Default::default(), lookup).is_err() && test("$a = /(/", &Default::default(), lookup).is_err());
        assert_eq!(test("$A != /X", &Default::default(), lookup), Err(Fault::OpenPattern("$a != /X".into())));
        assert_eq!(test("$a = /", &Default::default(), lookup), Ok((false, None)));
        assert_eq!(test("$a = /(e)\\1(?!e)/", &Default::default(), lookup).unwrap().1.unwrap().numbered[0], b"ee");
    }

    #[test]
    fn url_encoding_escapes_the_bytes_of_the_html_table() {
        let table: [u32; 8] = [0xffffffff, 0x500000ad, 0x50000000, 0xb8000001, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
        for c in 0..=255u8 {
            let escaped = table[usize::from(c >> 5)] >> (c & 31) & 1 == 1;
            let expected = if escaped { format!("%{c:02X}").into_bytes() } else { vec![c] };
            assert_eq!(encode(&[c], Encoding::Url), expected, "{c:#04x}");
        }
    }

    #[test]
    fn formats_dates() {
        assert_eq!(date(true, "IF").unwrap(), b"IF");
        assert!(date(true, "%s").unwrap().iter().all(u8::is_ascii_digit));
        assert!(String::from_utf8(date(true, TIMEFMT).unwrap()).unwrap().ends_with(" GMT"));
        assert!(date(false, "").is_none());
        assert_eq!(date(true, &"x".repeat(2047)).unwrap().len(), 2047);
        assert!(date(true, &"x".repeat(2048)).is_none());
    }
}
