use std::collections::HashMap;

pub const ERROR: &[u8] = b"[an error occurred while processing the directive]";

#[derive(Debug, PartialEq)]
pub enum Piece {
    Text(Vec<u8>),
    Command(String, Vec<(String, String)>),
    Invalid(Option<String>),
}

type Names = &'static [&'static str];

fn parameters(command: &str) -> Option<(Names, Names)> {
    Some(match command {
        "include" => (&["virtual", "file", "wait", "set", "stub"], &[]),
        "echo" => (&["var", "default", "encoding"], &["var"]),
        "config" => (&["errmsg", "timefmt"], &[]),
        "set" => (&["var", "value"], &["var", "value"]),
        "if" | "elif" => (&["expr"], &["expr"]),
        "block" => (&["name"], &["name"]),
        "else" | "endif" | "endblock" => (&[], &[]),
        _ => return None,
    })
}

pub fn known(command: &str) -> bool { parameters(command).is_some() }

const MAX_PARAMS: usize = 16;

pub fn misused(command: &str, params: &[(String, String)]) -> Option<String> {
    let (names, needed) = parameters(command)?;
    if params.len() > MAX_PARAMS { return Some(format!("too many SSI command parameters: \"{command}\"")) }
    for (i, (key, _)) in params.iter().enumerate() {
        if !names.contains(&key.as_str()) { return Some(format!("invalid parameter name: \"{key}\" in \"{command}\" SSI command")) }
        if params[..i].iter().any(|p| p.0 == *key) { return Some(format!("duplicate \"{key}\" parameter in \"{command}\" SSI command")) }
    }
    let param = |k: &str| params.iter().find(|p| p.0 == k).map(|p| p.1.as_str());
    if let Some(absent) = needed.iter().find(|n| param(n).is_none()) { return Some(format!("mandatory \"{absent}\" parameter is absent in \"{command}\" SSI command")) }
    if command != "include" { return None }
    match (param("virtual"), param("file"), param("wait")) {
        (Some(uri), Some(file), _) => Some(format!("inclusion may be either virtual=\"{uri}\" or file=\"{file}\"")),
        (None, None, _) => Some("no parameter in \"include\" SSI command".to_string()),
        _ if param("set").is_some() && param("stub").is_some() => Some("\"set\" and \"stub\" cannot be used together in \"include\" SSI command".to_string()),
        (None, Some(file), Some(_)) => Some(format!("\"wait\" cannot be used with file=\"{file}\"")),
        (_, _, Some(wait)) if !["no", "yes"].iter().any(|w| wait.eq_ignore_ascii_case(w)) => Some(format!("invalid value \"{wait}\" in the \"wait\" parameter")),
        _ => None,
    }
}

#[derive(Default)]
pub struct Vars { named: HashMap<String, Vec<u8>>, captures: Vec<Vec<u8>>, blocks: Vec<(String, Vec<u8>)> }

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

    pub fn open_block(&mut self, name: String) { self.blocks.push((name, Vec::new())) }

    pub fn keep(&mut self, text: &[u8]) {
        if let Some((_, block)) = self.blocks.last_mut() { block.extend_from_slice(text) }
    }

    pub fn block(&self, name: &str) -> Option<Vec<u8>> {
        self.blocks.iter().find(|b| b.0 == name).map(|b| b.1.clone())
    }

    pub fn capture(&mut self, captures: Captures) {
        self.captures = captures.numbered;
        for (name, value) in captures.named { self.set(&name, value) }
    }
}

const OPEN: &[u8] = b"<!--#";
const CLOSE: &[u8] = b"-->";
const NAME_LEN: usize = 32;

enum Step { Start, Name, After { spaced: bool }, Dash, Dashes, Key, Equals, Quote, Value { quote: u8, quoted: bool }, Broken(String) }

struct Command { step: Step, word: Vec<u8>, name: String, key: String, params: Vec<(String, String)>, close: Option<usize> }

impl Command {
    fn new() -> Command {
        Command { step: Step::Start, word: Vec::new(), name: String::new(), key: String::new(), params: Vec::new(), close: None }
    }

    fn word(&mut self) -> String { crate::vars::text(&std::mem::take(&mut self.word)).to_string() }

    fn take(&mut self, c: u8, value_len: usize) -> Result<bool, String> {
        use crate::vars::text;
        let blank = matches!(c, b' ' | b'\r' | b'\n' | b'\t');
        let symbol = || format!("unexpected \"{}\" symbol", text(&[c]));
        match self.step {
            Step::Start | Step::Equals | Step::Quote if blank => {}
            Step::Start => { self.word.push(c); self.step = Step::Name }
            Step::Name if blank || c == b'-' => {
                self.name = self.word();
                self.step = Step::After { spaced: false };
                return self.take(c, value_len);
            }
            Step::Name => {
                self.word.push(c);
                if self.word.len() > NAME_LEN { return Err(format!("the \"{}...\" SSI command is too long", text(&self.word))) }
            }
            Step::After { .. } if blank => self.step = Step::After { spaced: true },
            Step::After { .. } if c == b'-' => self.step = Step::Dash,
            Step::After { spaced: false } => {
                let last = self.params.last().map(|(key, value)| format!(" after \"{value}\" value of \"{key}\" parameter")).unwrap_or_default();
                return Err(format!("{}{last} in \"{}\" SSI command", symbol(), self.name));
            }
            Step::After { spaced: true } => { self.word.push(c); self.step = Step::Key }
            Step::Dash if c == b'-' => self.step = Step::Dashes,
            Step::Dashes if c == b'>' => return Ok(true),
            Step::Dash | Step::Dashes => return Err(format!("{} in \"{}\" SSI command", symbol(), self.name)),
            Step::Key if blank || c == b'-' || c == b'=' => {
                self.key = self.word();
                self.step = Step::Equals;
                return self.take(c, value_len);
            }
            Step::Key => {
                self.word.push(c);
                if self.word.len() > NAME_LEN { return Err(format!("too long \"{}...\" parameter in \"{}\" SSI command", text(&self.word), self.name)) }
            }
            Step::Equals if c == b'=' => self.step = Step::Quote,
            Step::Equals => return Err(format!("{} after \"{}\" parameter in \"{}\" SSI command", symbol(), self.key, self.name)),
            Step::Quote if c == b'"' || c == b'\'' => self.step = Step::Value { quote: c, quoted: false },
            Step::Quote => return Err(format!("{} before value of \"{}\" parameter in \"{}\" SSI command", symbol(), self.key, self.name)),
            Step::Value { quote, quoted: false } if c == quote => {
                let value = self.word();
                self.params.push((std::mem::take(&mut self.key), value));
                self.step = Step::After { spaced: false };
            }
            Step::Value { quote, quoted } => {
                let full = self.word.len() == value_len;
                self.word.push(c);
                if full { return Err(format!("too long \"{}...\" value of \"{}\" parameter in \"{}\" SSI command", text(&self.word), self.key, self.name)) }
                self.step = Step::Value { quote, quoted: c == b'\\' && !quoted };
            }
            Step::Broken(_) => {}
        }
        Ok(false)
    }
}

pub struct Parser { value_len: usize, held: Vec<u8>, from: usize, at: usize, command: Option<Command> }

impl Parser {
    pub fn new(value_len: usize) -> Parser {
        Parser { value_len, held: Vec::new(), from: 0, at: 0, command: None }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Piece> {
        let mut pieces = Vec::new();
        self.held.extend_from_slice(bytes);
        self.scan(&mut pieces);
        self.held.drain(..self.from);
        self.at -= self.from;
        self.from = 0;
        pieces
    }

    pub fn finish(mut self) -> Vec<Piece> {
        let mut pieces = Vec::new();
        while let Some(close) = self.command.as_ref().and_then(|c| c.close) {
            pieces.push(Piece::Invalid(None));
            self.resume(close);
            self.scan(&mut pieces);
        }
        add_text(&mut pieces, &self.held[self.from..]);
        pieces
    }

    fn resume(&mut self, used: usize) {
        self.from += used;
        self.at = self.from;
        self.command = None;
    }

    fn scan(&mut self, pieces: &mut Vec<Piece>) {
        while self.at < self.held.len() {
            let Some(command) = &mut self.command else {
                let rest = &self.held[self.from..];
                let (text, found) = text_of(rest);
                add_text(pieces, &rest[..text]);
                self.from += text;
                self.at = if found { self.from + OPEN.len() } else { self.held.len() };
                self.command = found.then(Command::new);
                continue;
            };
            let taken = command.take(self.held[self.at], self.value_len);
            self.at += 1;
            let used = self.at - self.from;
            if command.close.is_none() && self.held[self.from + OPEN.len()..self.at].ends_with(CLOSE) { command.close = Some(used) }
            match taken {
                Ok(true) => {
                    pieces.push(Piece::Command(std::mem::take(&mut command.name), std::mem::take(&mut command.params)));
                    self.resume(used);
                    continue;
                }
                Ok(false) => {}
                Err(said) => command.step = Step::Broken(said),
            }
            if let (Step::Broken(said), Some(close)) = (&mut command.step, command.close) {
                pieces.push(Piece::Invalid(Some(std::mem::take(said))));
                self.resume(close);
            }
        }
    }
}

fn text_of(rest: &[u8]) -> (usize, bool) {
    let found = find(rest, OPEN);
    let text = found.unwrap_or_else(|| rest.len() - (1..OPEN.len()).rev().find(|n| rest.ends_with(&OPEN[..*n])).unwrap_or(0));
    (text, found.is_some())
}

#[derive(Debug, Default)]
pub struct Leading { begun: Vec<u8>, out: Vec<u8>, held: Vec<u8> }

impl Leading {
    pub fn held(&mut self) -> Vec<u8> { std::mem::take(&mut self.held) }
}

impl crate::http::Through for Leading {
    fn feed(&mut self, data: &[u8]) {
        if !self.held.is_empty() { return self.held.extend_from_slice(data) }
        self.begun.extend_from_slice(data);
        let (text, found) = text_of(&self.begun);
        self.out.extend(self.begun.drain(..text));
        if found { self.held = std::mem::take(&mut self.begun); }
    }

    fn end(&mut self) { self.out.append(&mut self.begun) }

    fn next(&mut self) -> crate::http::Next<'_> {
        let out = std::mem::take(&mut self.out);
        Box::pin(std::future::ready((!out.is_empty()).then_some(out)))
    }
}

fn add_text(pieces: &mut Vec<Piece>, text: &[u8]) {
    match pieces.last_mut() {
        _ if text.is_empty() => {}
        Some(Piece::Text(last)) => last.extend_from_slice(text),
        _ => pieces.push(Piece::Text(text.to_vec())),
    }
}

#[cfg(test)]
pub fn parse(body: &[u8], value_len: usize) -> Vec<Piece> {
    let mut parser = Parser::new(value_len);
    let mut pieces = parser.feed(body);
    for piece in parser.finish() {
        match piece {
            Piece::Text(text) => add_text(&mut pieces, &text),
            piece => pieces.push(piece),
        }
    }
    pieces
}

pub fn written(command: &str, params: &[(String, String)]) -> Vec<u8> {
    use crate::vars::raw;
    let mut text = [b"<!--#", &*raw(command)].concat();
    for (key, value) in params { text.extend([b" ", &*raw(key), b"=\"", &*raw(value), b"\""].concat()) }
    text.extend(b" -->");
    text
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn evaluate(s: &str, lookup: impl Fn(&str) -> Option<Vec<u8>>) -> Result<Vec<u8>, String> {
    expand(s, &lookup, true)
}

fn expand(s: &str, lookup: &impl Fn(&str) -> Option<Vec<u8>>, strict: bool) -> Result<Vec<u8>, String> {
    let (mut b, mut out, mut i) = (crate::vars::raw(s).to_vec(), Vec::new(), 0);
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
                if braced && from < b.len() && b.get(to) != Some(&b'}') { return Err(format!("the closing bracket in \"{}\" variable is missing", crate::vars::text(&b[from..to]))) }
                if to == from || braced && from == b.len() { return Err(format!("invalid variable name in \"{}\"", crate::vars::text(&b))) }
                b[from..to].make_ascii_lowercase();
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
    let format = std::ffi::CString::new(crate::vars::bytes(format)).ok()?;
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
pub enum Fault { Expression(String), Said(String), Other }

impl From<String> for Fault {
    fn from(said: String) -> Fault { Fault::Said(said) }
}

pub fn test(given: &str, steps: &twinx_engine::backtrack::Steps, lookup: impl Fn(&str) -> Option<Vec<u8>>) -> Result<(bool, Option<Captures>), Fault> {
    let expr = given.trim_start_matches([' ', '\t']);
    let end = expr.find([' ', '\t', '=', '!']).unwrap_or(expr.len());
    if end == 0 { return Err(Fault::Other) }
    let invalid = || Fault::Expression(format!("{}{}{}", &given[..given.len() - expr.len()], expr[..end].to_ascii_lowercase(), &expr[end..]));
    let left = expand(&expr[..end], &lookup, true)?;
    let rest = expr[end..].trim_start_matches([' ', '\t']);
    if rest.is_empty() { return Ok((!left.is_empty(), None)) }
    let (negative, right) = match rest.strip_prefix("!=") { Some(r) => (true, r), None => (false, rest.strip_prefix('=').ok_or_else(invalid)?) };
    let right = right.trim_start_matches([' ', '\t']);
    if right.len() > 1 && right.starts_with('/') && !right.ends_with('/') { return Err(invalid()) }
    let (matched, captures) = match right.strip_prefix('/').and_then(|r| r.strip_suffix('/')) {
        Some(pattern) => {
            let pattern = crate::vars::text(&expand(pattern, &lookup, false)?);
            use twinx_engine::pattern::{BytesCaptures, BytesRegex};
            let re = BytesRegex::as_written(&pattern).map_err(Fault::Said)?;
            let captures = re.captures(&left, steps).map_err(|_| Fault::Other)?.map(|c| {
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
    use crate::http::Through;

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
        assert_eq!(parse(b"<!--#echo var=v -->z", 256), [Piece::Invalid(Some("unexpected \"v\" symbol before value of \"var\" parameter in \"echo\" SSI command".into())), Piece::Text(b"z".to_vec())]);
        assert_eq!(parse(b"<!--#echo var=\"a", 256), [Piece::Text(b"<!--#echo var=\"a".to_vec())]);
        assert_eq!(parse(b"<!--# \techo var=\"a\" -->", 256), [Piece::Command("echo".into(), vec![("var".into(), "a".into())])]);
        assert_eq!(parse(b"<!--#  -->", 256), [Piece::Invalid(Some("unexpected \">\" symbol in \"-\" SSI command".into()))]);
        assert_eq!(parse(b"<!--#echo var=\"a\\\"b\" -->", 256), [Piece::Command("echo".into(), vec![("var".into(), "a\\\"b".into())])]);
    }

    #[test]
    fn values_longer_than_the_limit_are_invalid() {
        assert_eq!(parse(b"<!--#set var=\"v\" value=\"abcd\" -->", 4), [Piece::Command("set".into(), vec![("var".into(), "v".into()), ("value".into(), "abcd".into())])]);
        assert_eq!(parse(b"<!--#set var=\"v\" value=\"abcde\" -->x", 4), [Piece::Invalid(Some("too long \"abcde...\" value of \"value\" parameter in \"set\" SSI command".into())), Piece::Text(b"x".to_vec())]);
    }

    fn in_pieces<'a>(chunks: impl IntoIterator<Item = &'a [u8]>, value_len: usize) -> Vec<Piece> {
        let (mut parser, mut fed) = (Parser::new(value_len), Vec::new());
        for chunk in chunks { fed.extend(parser.feed(chunk)) }
        fed.extend(parser.finish());
        let mut joined = Vec::new();
        for piece in fed {
            match piece { Piece::Text(t) => add_text(&mut joined, &t), piece => joined.push(piece) }
        }
        joined
    }

    #[test]
    fn a_page_cut_anywhere_gives_the_same_pieces() {
        let long = "x".repeat(40);
        let mut pages: Vec<String> = [
            "a<!--#include virtual=\"/x$y\" set='v' -->b<!--#echo var=\"v\"-->",
            "<!--#echo var=v -->z",
            "<!--#echo var=\"a",
            "<!--# \techo var=\"a\" -->",
            "<!--#  -->",
            "<!--#echo var=\"a\\\"b\" -->",
            "<!--#set var=\"v\" value=\"abcd\" -->",
            "<!--#set var=\"v\" value=\"abcde\" -->x",
            "X<!--#if expr=\"$a = /(r)(?P<n>e+)/\" -->1<!--#elif expr='$b' -->2<!--#else -->3<!--#endif -->X",
            "<!--#block name=\"one\" -->a<b<!--#endblock --><!--#include virtual=\"/n\" stub=\"one\" -->",
            "", "<", "a<!--", "a<!-- b --><<!--#echo var='a'--><!<!-<!--", "<!--#", "<!--#-->", "<!--#a--b-->c", "<!--#a -b-->c", "<!--#a -",
            "<!--#a b-->c", "<!--#a b = c-->d", "<!--#a b\r\n=\t'c'd-->e", "<!--#a =='c'-->e", "<!--#a b='c' d='e'",
            "<!--#a b='-->' c -->d<!--#e -->", "<!--#a b='--><!--#c d=\"-->\" e -->f", "x<!--#a b='-->y<!--#c d='", "x<!--#a b c<!--#d -->e", "x<!--#a b c<!--#d --",
        ].map(String::from).to_vec();
        pages.extend([
            format!("a<!--#{long}-->b"), format!("a<!--#{long}"), format!("a<!--#a {long}='b' -->c"), format!("a<!--#a {long}"),
            format!("a<!--#a b='{long}' -->c"), format!("a<!--#a b='{long}"), format!("a<!--#a{} -->b", " b='c'".repeat(20)),
        ]);
        for page in pages.iter().map(String::as_bytes) {
            for value_len in [0, 4, 256] {
                let whole = parse(page, value_len);
                for cut in 0..=page.len() {
                    let (a, b) = page.split_at(cut);
                    assert_eq!(in_pieces([a, b], value_len), whole, "{} cut at {cut}", page.escape_ascii());
                }
                assert_eq!(in_pieces(page.chunks(1), value_len), whole, "{} in single bytes", page.escape_ascii());
            }
        }
    }

    #[test]
    fn text_without_a_command_is_given_out_at_once() {
        let mut parser = Parser::new(256);
        let (mut fed, mut given) = (0, 0);
        for chunk in b"a < b <!-- c --> <<!--".chunks(1).cycle().take(5000) {
            fed += chunk.len();
            given += parser.feed(chunk).iter().map(|p| match p { Piece::Text(t) => t.len(), _ => panic!("{p:?}") }).sum::<usize>();
            assert!(fed - given < OPEN.len());
        }
        assert_eq!(Parser::new(256).feed(b"abc<!--#echo var"), [Piece::Text(b"abc".to_vec())]);
    }

    #[test]
    fn the_text_before_the_first_command_goes_out_and_the_rest_is_held() {
        for page in ["a<b<!--c<!-", "a<!<!--#echo var=\"x\" -->b<!--#if", "<!--#x -->", ""] {
            for size in 1..=page.len().max(1) {
                let (mut leading, mut out) = (Leading::default(), Vec::new());
                for c in page.as_bytes().chunks(size) {
                    leading.feed(c);
                    sent(&mut leading, &mut out);
                }
                leading.end();
                sent(&mut leading, &mut out);
                let at = page.find("<!--#").unwrap_or(page.len());
                assert_eq!((&out[..], &leading.held()[..]), (&page.as_bytes()[..at], &page.as_bytes()[at..]), "{page} by {size}");
            }
        }
    }

    fn sent(through: &mut impl Through, out: &mut Vec<u8>) {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        while let std::task::Poll::Ready(Some(piece)) = through.next().as_mut().poll(&mut cx) { out.extend(piece); }
    }

    #[test]
    fn the_time_of_single_bytes_grows_with_the_length_only() {
        const SIZE: usize = 1 << 20;
        let filled = |start: &str, with: &str| [start.as_bytes(), &with.as_bytes().repeat(SIZE / with.len())].concat();
        for page in [filled("", "text"), filled("", "a<!--#echo var=\"a\" -->"), filled("<!--#", " "), filled("<!--#echo var=\"", "a"), filled("<!--#a b c", "<!--#")] {
            for value_len in [256, 2 * SIZE] {
                let start = std::time::Instant::now();
                assert!(!in_pieces(page.chunks(1), value_len).is_empty());
                assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
            }
        }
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
        assert_eq!(test("$A != /X", &Default::default(), lookup), Err(Fault::Expression("$a != /X".into())));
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
