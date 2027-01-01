const DEEPEST: usize = 250;
const LARGEST: usize = 1 << 16;
const UNSET: u32 = u32::MAX;
pub const STEPS: usize = 1_000_000;
pub const LEAST: usize = 20_000;
const LEAST_PER_BYTE: usize = 16;
const REMEMBER_AFTER: usize = 4096;
const STEPS_PER_OP: usize = 4;
const REMEMBERED: usize = 1 << 19;
const ENDS: usize = 1 << 20;
const LONGEST_VARYING_BEHIND: usize = 255;
const UNSUPPORTED_ESCAPE: &str = "PCRE2 does not support \\F, \\L, \\l, \\N{name}, \\U, or \\u";

#[derive(Debug)]
pub struct Steps(std::cell::Cell<usize>);

impl Default for Steps {
    fn default() -> Steps { Steps(STEPS.into()) }
}

impl Steps {
    pub fn left(&self) -> usize { self.0.get() }

    pub fn set(&self, left: usize) { self.0.set(left) }
}

type Set = [u64; 4];

const DOT: Set = [!(1 << b'\n'), u64::MAX, u64::MAX, u64::MAX];
const ANY: Set = [u64::MAX; 4];

fn has(set: &Set, c: u8) -> bool { set[usize::from(c >> 6)] & 1 << (c & 63) != 0 }

fn add(set: &mut Set, c: u8) { set[usize::from(c >> 6)] |= 1 << (c & 63) }

fn set_of(f: impl Fn(u8) -> bool) -> Set {
    let mut set = [0; 4];
    (0..=255).filter(|&c| f(c)).for_each(|c| add(&mut set, c));
    set
}

fn fold(set: &Set) -> Set { set_of(|c| has(set, c.to_ascii_lowercase()) || has(set, c.to_ascii_uppercase())) }

fn not(set: &Set) -> Set { set.map(|w| !w) }

fn word(c: u8) -> bool { c.is_ascii_alphanumeric() || c == b'_' }

fn space(c: u8) -> bool { matches!(c, b' ' | 9..=13) }

fn unspaced(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = s { s = rest }
    s
}

fn property(rest: &[u8]) -> Option<usize> {
    if rest.first()? == &b'{' { rest.iter().position(|&c| c == b'}').map(|end| end + 1) } else { Some(1) }
}

pub(crate) fn braces(rest: &[u8]) -> Option<(&[u8], Option<&[u8]>, usize)> {
    let end = rest.iter().position(|&c| c == b'}')?;
    let loose = crate::nginx_version::since("1.28");
    let part = |s| if loose { unspaced(s) } else { s };
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    let (low, high) = match rest[..end].iter().position(|&c| c == b',') { Some(i) => (part(&rest[..i]), Some(part(&rest[i + 1..end]))), None => (part(&rest[..end]), None) };
    let counted = if low.is_empty() { loose && high.is_some_and(digits) } else { digits(low) && high.is_none_or(|h| h.is_empty() || digits(h)) };
    counted.then_some((low, high, end))
}

#[derive(Debug)]
pub struct Invalid { reason: String, at: usize }

impl Invalid {
    pub fn of_twinx(&self) -> bool { self.reason.ends_with("is not supported by twinx") || self.reason == "regular expression is too large" }

    pub fn shown(&self, pattern: &str) -> String {
        let (library, reason, at) = if crate::nginx_version::since("1.21") { ("pcre2", self.reason.as_str(), self.at) } else { ("pcre", self.pcre(), self.pcre_at()) };
        let rest = pattern.get(at..).filter(|r| !r.is_empty()).map(|r| format!(" at \"{r}\"")).unwrap_or_default();
        format!("{library}_compile() failed: {reason} in \"{pattern}\"{rest}")
    }

    fn pcre(&self) -> &str {
        match self.reason.as_str() {
            "missing closing parenthesis" => "missing )",
            "unmatched closing parenthesis" => "unmatched parentheses",
            "quantifier does not follow a repeatable item" => "nothing to repeat",
            "two named subpatterns have the same name (PCRE2_DUPNAMES not set)" => "two named subpatterns have the same name",
            UNSUPPORTED_ESCAPE => "PCRE does not support \\L, \\l, \\N{name}, \\U, or \\u",
            reason => reason,
        }
    }

    fn pcre_at(&self) -> usize {
        if self.reason.starts_with("two named subpatterns") { self.at.saturating_sub(1) } else { self.at }
    }
}

#[derive(Debug, PartialEq)]
pub struct Exhausted;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Assert { Start, LineStart, End, LastEnd, LineEnd, Word, NotWord }

#[derive(Debug, Clone, Copy, PartialEq)]
enum Greed { Greedy, Lazy, Possessive }

#[derive(Debug)]
enum To { Number(usize), Name(String) }

#[derive(Debug)]
enum Node {
    Set(Set),
    Assert(Assert),
    Keep,
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Capture(usize, Box<Node>),
    Atomic { body: Box<Node>, plain: bool },
    Look { ahead: bool, negative: bool, body: Box<Node>, plain: bool },
    Repeat { body: Box<Node>, min: usize, max: Option<usize>, greed: Greed, empty: bool, plain: bool },
    Same { to: To, caseless: bool, at: usize },
}

#[derive(Clone, Copy, Default)]
struct Flags { caseless: bool, lines: bool, dotall: bool, spaced: bool, class_spaced: bool }

struct Parser<'a> {
    p: &'a [u8],
    at: usize,
    flags: Flags,
    groups: usize,
    names: Vec<(String, usize)>,
    depth: usize,
    possessive: bool,
    line_starts: bool,
    same: bool,
    quoted: bool,
    looks: usize,
    keeps: usize,
    references: Vec<Reference>,
    unsupported: Option<Invalid>,
    ungreedy: bool,
}

type Reference = (Option<usize>, Option<String>, usize);
type Parsed<T> = Result<T, Invalid>;

impl Parser<'_> {
    fn err<T>(&self, reason: impl Into<String>) -> Parsed<T> { Err(Invalid { reason: reason.into(), at: self.at.min(self.p.len()) }) }

    fn peek(&self) -> Option<u8> { self.p.get(self.at).copied() }

    fn eat(&mut self, s: &str) -> bool {
        let found = self.p[self.at..].starts_with(s.as_bytes());
        if found { self.at += s.len() }
        found
    }

    fn until(&mut self, end: u8) -> Parsed<String> {
        let rest = &self.p[self.at..];
        let Some(n) = rest.iter().position(|&c| c == end) else {
            self.at = self.p.len();
            return self.err("syntax error in subpattern name (missing terminator?)");
        };
        let name = String::from_utf8_lossy(&rest[..n]).into_owned();
        self.at += n + 1;
        Ok(name)
    }

    fn name(&mut self, end: u8) -> Parsed<String> {
        let from = self.at;
        let name = self.until(end)?;
        let reason = if name.is_empty() { "subpattern name expected" }
            else if name.as_bytes()[0].is_ascii_digit() { "subpattern name must start with a non-digit" }
            else if !word(name.as_bytes()[0]) { "subpattern name expected" }
            else if let Some(n) = name.bytes().position(|c| !word(c)) { self.at = from + n; return self.err("syntax error in subpattern name (missing terminator?)") }
            else { return Ok(name) };
        self.at = from;
        self.err(reason)
    }

    fn skip(&mut self) -> Parsed<()> {
        loop {
            if self.quoted { return Ok(()) }
            if self.eat("\\E") || self.eat("\\Q\\E") { continue }
            if self.eat("(?#") {
                let Some(n) = self.p[self.at..].iter().position(|&c| c == b')') else { self.at = self.p.len(); return self.err("missing ) after (?# comment") };
                self.at += n + 1;
                continue
            }
            if !self.flags.spaced { return Ok(()) }
            match self.peek() {
                Some(c) if space(c) => self.at += 1,
                Some(b'#') => self.at += self.p[self.at..].iter().position(|&c| c == b'\n').map_or(self.p.len() - self.at, |n| n + 1),
                _ => return Ok(()),
            }
        }
    }

    fn alternatives(&mut self, reset: bool) -> Parsed<Node> {
        self.depth += 1;
        if self.depth > DEEPEST { return self.err("parentheses are too deeply nested") }
        let (first, mut most, mut all) = (self.groups, self.groups, Vec::new());
        loop {
            all.push(self.sequence()?);
            most = most.max(self.groups);
            if !self.eat("|") { break }
            if reset { self.groups = first }
        }
        self.groups = most;
        self.depth -= 1;
        Ok(if all.len() == 1 { all.remove(0) } else { Node::Alt(all) })
    }

    fn sequence(&mut self) -> Parsed<Node> {
        let mut all = Vec::new();
        loop {
            self.skip()?;
            if !self.quoted && matches!(self.peek(), Some(b'|' | b')')) { break }
            if self.at >= self.p.len() { break }
            let before = (self.groups, self.keeps);
            let Some(item) = self.item()? else { continue };
            self.skip()?;
            let item = self.repeated(item, before)?;
            all.push(item);
        }
        Ok(if all.len() == 1 { all.remove(0) } else { Node::Concat(all) })
    }

    fn counts(&mut self) -> Parsed<Option<(usize, Option<usize>)>> {
        let found = match self.peek() {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            Some(b'?') => (0, Some(1)),
            Some(b'{') => {
                let rest = &self.p[self.at + 1..];
                let Some((low, high, end)) = braces(rest) else { return Ok(None) };
                let number = |s: &[u8]| s.iter().try_fold(0usize, |n, c| Some(n * 10 + usize::from(c - b'0')).filter(|n| *n <= 65535));
                let (min, max) = (number(low), match high { None => number(low).map(Some), Some([]) => Some(None), Some(h) => number(h).map(Some) });
                let (Some(min), Some(max)) = (min, max) else {
                    let big = if min.is_none() { low } else { high.unwrap_or_default() };
                    self.at += 1 + big.as_ptr() as usize - rest.as_ptr() as usize + big.len();
                    return self.err("number too big in {} quantifier");
                };
                self.at += end + 1;
                if max.is_some_and(|m| m < min) { return self.err("numbers out of order in {} quantifier") }
                (min, max)
            }
            _ => return Ok(None),
        };
        self.at += 1;
        Ok(Some(found))
    }

    fn repeated(&mut self, mut item: Node, before: (usize, usize)) -> Parsed<Node> {
        if self.quoted { return Ok(item) }
        if let Some((min, max)) = self.counts()? {
            if matches!(item, Node::Assert(_) | Node::Keep) { self.at -= 1; return self.err("quantifier does not follow a repeatable item") }
            self.skip()?;
            let greed = if self.eat("+") { Greed::Possessive } else if self.eat("?") != self.ungreedy { Greed::Lazy } else { Greed::Greedy };
            self.possessive |= greed == Greed::Possessive;
            let empty = first(&item).1;
            item = Node::Repeat { body: Box::new(item), min, max, greed, empty, plain: before == (self.groups, self.keeps) };
        }
        Ok(item)
    }

    fn literal(&self, c: u8) -> Node {
        let set = set_of(|d| d == c);
        Node::Set(if self.flags.caseless { fold(&set) } else { set })
    }

    fn item(&mut self) -> Parsed<Option<Node>> {
        if self.quoted {
            if self.eat("\\E") { self.quoted = false; return Ok(None) }
            let c = self.p[self.at];
            self.at += 1;
            if self.eat("\\E") { self.quoted = false }
            return Ok(Some(self.literal(c)));
        }
        if self.counts()?.is_some() { self.at -= 1; return self.err("quantifier does not follow a repeatable item") }
        let c = self.p[self.at];
        self.at += 1;
        Ok(Some(match c {
            b'^' if self.flags.lines => { self.line_starts = true; Node::Assert(Assert::LineStart) }
            b'^' => Node::Assert(Assert::Start),
            b'$' => Node::Assert(if self.flags.lines { Assert::LineEnd } else { Assert::LastEnd }),
            b'.' => Node::Set(if self.flags.dotall { ANY } else { DOT }),
            b'[' => {
                if crate::pattern::posix_end(&self.p[self.at..]).is_some() {
                    let reason = if self.p[self.at] == b':' { "POSIX named classes are supported only within a class" } else { "POSIX collating elements are not supported" };
                    self.at -= 1;
                    return self.err(reason);
                }
                self.class()?
            }
            b'(' => return self.group(),
            b'\\' => return self.escape(),
            c => self.literal(c),
        }))
    }

    fn group(&mut self) -> Parsed<Option<Node>> {
        if self.peek() == Some(b'*') && self.p.get(self.at + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b':') { return self.err("(*VERB) is not supported by twinx") }
        let outer = (self.flags, self.ungreedy);
        let node = if !self.eat("?") { self.capture(None)? }
            else if self.eat(":") { self.alternatives(false)? }
            else if self.eat("|") { self.alternatives(true)? }
            else if self.eat(">") {
                let before = (self.groups, self.keeps);
                let body = Box::new(self.alternatives(false)?);
                Node::Atomic { body, plain: before == (self.groups, self.keeps) }
            }
            else if self.eat("=") { self.look(true, false)? }
            else if self.eat("!") { self.look(true, true)? }
            else if self.eat("<=") { self.look(false, false)? }
            else if self.eat("<!") { self.look(false, true)? }
            else if self.eat("P=") { let name = self.name(b')')?; return Ok(Some(self.reference(To::Name(name)))) }
            else if self.eat("<") || self.eat("P<") { let name = self.name(b'>')?; self.capture(Some(name))? }
            else if self.eat("'") { let name = self.name(b'\'')?; self.capture(Some(name))? }
            else if matches!(self.peek(), Some(b'(')) { return self.err("a conditional group is not supported by twinx") }
            else if matches!(self.peek(), Some(b'R' | b'&' | b'+' | b'0'..=b'9' | b'P')) || self.peek() == Some(b'-') && self.p.get(self.at + 1).is_some_and(u8::is_ascii_digit) { return self.err("a subpattern call is not supported by twinx") }
            else if self.set_flags()? { return Ok(None) }
            else { self.alternatives(false)? };
        if !self.eat(")") { return self.err("missing closing parenthesis") }
        (self.flags, self.ungreedy) = outer;
        Ok(Some(if matches!(node, Node::Assert(_) | Node::Keep) { Node::Concat(vec![node]) } else { node }))
    }

    fn set_flags(&mut self) -> Parsed<bool> {
        let (mut on, reset) = (true, self.eat("^"));
        if reset { self.flags = Flags::default() }
        loop {
            let Some(c) = self.peek() else { return self.err("missing closing parenthesis") };
            self.at += 1;
            match c {
                b'i' => self.flags.caseless = on,
                b'm' => self.flags.lines = on,
                b's' => self.flags.dotall = on,
                b'x' => (self.flags.spaced, self.flags.class_spaced) = (on, self.eat("x") && on && crate::nginx_version::since("1.21")),
                b'-' if on && !reset => on = false,
                b')' => return Ok(true),
                b':' => return Ok(false),
                b'U' => { self.ungreedy = on; self.unsupported.get_or_insert(Invalid { reason: "(?U is not supported by twinx".into(), at: self.at - 1 }); }
                b'J' | b'n' | b'C' => { self.at -= 1; return self.err(format!("(?{} is not supported by twinx", c as char)) }
                b'-' => { self.at -= 1; return self.err("invalid hyphen in option setting") }
                _ => { self.at -= 1; return self.err("unrecognized character after (? or (?-") }
            }
        }
    }

    fn capture(&mut self, name: Option<String>) -> Parsed<Node> {
        self.groups += 1;
        let group = self.groups;
        if let Some(name) = name {
            match self.names.iter().find(|n| n.0 == name) {
                Some(n) if n.1 != group => return self.err("two named subpatterns have the same name (PCRE2_DUPNAMES not set)"),
                Some(_) => {}
                None => self.names.push((name, group)),
            }
        }
        Ok(Node::Capture(group, Box::new(self.alternatives(false)?)))
    }

    fn look(&mut self, ahead: bool, negative: bool) -> Parsed<Node> {
        let start = self.at.saturating_sub(4);
        self.looks += 1;
        let before = self.groups;
        let body = self.alternatives(false)?;
        self.looks -= 1;
        if !ahead {
            let all = match &body { Node::Alt(all) => &all[..], one => std::slice::from_ref(one) };
            let varying = all.iter().filter(|n| width(n).is_none());
            let reason = if !crate::nginx_version::since("1.28") { varying.clone().next().map(|_| "lookbehind assertion is not fixed length") }
                else if varying.clone().any(|n| longest(n).is_none()) { Some("length of lookbehind assertion is not limited") }
                else if varying.clone().any(|n| longest(n).is_some_and(|n| n > LONGEST_VARYING_BEHIND)) { Some("branch too long in variable-length lookbehind assertion") }
                else { None };
            if let Some(reason) = reason {
                let at = if crate::nginx_version::since("1.21") { start } else { self.at.min(self.p.len()) };
                return Err(Invalid { reason: reason.into(), at });
            }
            if varying.clone().next().is_some() { self.same = true }
        }
        Ok(Node::Look { ahead, negative, body: Box::new(body), plain: before == self.groups })
    }

    fn reference(&mut self, to: To) -> Node {
        self.same = true;
        self.references.push(match &to { To::Number(n) => (Some(*n), None, self.at), To::Name(n) => (None, Some(n.clone()), self.at) });
        Node::Same { to, caseless: self.flags.caseless, at: self.at }
    }

    fn escape(&mut self) -> Parsed<Option<Node>> {
        let Some(c) = self.peek() else { return self.err("\\ at end of pattern") };
        let from = self.at;
        self.at += 1;
        Ok(Some(match c {
            b'Q' => { self.quoted = true; return Ok(None) }
            b'A' | b'G' => Node::Assert(Assert::Start),
            b'z' => Node::Assert(Assert::End),
            b'Z' => Node::Assert(Assert::LastEnd),
            b'b' => Node::Assert(Assert::Word),
            b'B' => Node::Assert(Assert::NotWord),
            b'K' if self.looks > 0 => return self.err("\\K is not allowed in lookarounds"),
            b'K' => { self.keeps += 1; Node::Keep }
            b'N' => {
                let after = self.at;
                if self.peek() == Some(b'{') && self.counts()?.is_none() { return self.err(UNSUPPORTED_ESCAPE) }
                self.at = after;
                Node::Set(DOT)
            }
            b'R' => Node::Atomic { plain: true, body: Box::new(Node::Alt(vec![
                Node::Concat(vec![Node::Set(set_of(|c| c == b'\r')), Node::Set(set_of(|c| c == b'\n'))]),
                Node::Set(set_of(|c| matches!(c, 10..=13 | 0x85))),
            ])) },
            b'k' => {
                let end = match self.peek() { Some(b'{') => b'}', Some(b'<') => b'>', Some(b'\'') => b'\'', _ => return self.err("\\k is not followed by a braced, angle-bracketed, or quoted name") };
                self.at += 1;
                let name = self.name(end)?;
                self.reference(To::Name(name))
            }
            b'g' => {
                if matches!(self.peek(), Some(b'<' | b'\'')) { return self.err("a subpattern call is not supported by twinx") }
                let text = if self.eat("{") { self.until(b'}')? } else {
                    let sign = usize::from(matches!(self.peek(), Some(b'-' | b'+')));
                    let n = sign + self.p[(self.at + sign).min(self.p.len())..].iter().take_while(|c| c.is_ascii_digit()).count();
                    self.at += n;
                    String::from_utf8_lossy(&self.p[self.at - n..self.at]).into_owned()
                };
                let number = |s: &str| s.parse::<usize>().ok().filter(|n| *n > 0);
                let to = match text.as_bytes().first() {
                    Some(b'-') => number(&text[1..]).and_then(|n| (self.groups + 1).checked_sub(n)).filter(|n| *n > 0).map(To::Number),
                    Some(b'+') => number(&text[1..]).and_then(|n| self.groups.checked_add(n)).map(To::Number),
                    Some(c) if c.is_ascii_digit() => number(&text).map(To::Number),
                    Some(_) if text.bytes().all(word) => Some(To::Name(text)),
                    _ => None,
                };
                let Some(to) = to else { return self.err("a numbered reference must not be zero, and \\g needs a number or a name") };
                self.reference(to)
            }
            b'1'..=b'9' => {
                let n = self.p[from..].iter().take_while(|c| c.is_ascii_digit()).count();
                let number = std::str::from_utf8(&self.p[from..from + n]).ok().and_then(|s| s.parse::<usize>().ok());
                if let Some(number) = number.filter(|&number| number < 10 || c >= b'8' || number <= self.groups) {
                    self.at = from + n;
                    return Ok(Some(self.reference(To::Number(number))));
                }
                self.at = from;
                let code = self.octal()?;
                self.literal(code)
            }
            _ => {
                self.at = from;
                match self.shared()? { Ok(set) => Node::Set(set), Err(code) => self.literal(code) }
            }
        }))
    }

    fn octal(&mut self) -> Parsed<u8> {
        let mut code = 0u32;
        for _ in 0..3 {
            let Some(d @ b'0'..=b'7') = self.peek() else { break };
            code = code * 8 + u32::from(d - b'0');
            self.at += 1;
        }
        u8::try_from(code).or_else(|_| self.err("octal value is greater than \\377 in 8-bit non-UTF-8 mode"))
    }

    fn braced(&mut self, radix: u32) -> Parsed<u8> {
        let text = self.until(b'}')?;
        match u32::from_str_radix(&text, radix) {
            Ok(n) if !text.starts_with('+') => u8::try_from(n).or_else(|_| { self.at -= 1; self.err("character code point value in \\x{} or \\o{} is too large") }),
            _ => self.err("non-octal or non-hex character in \\x{} or \\o{}"),
        }
    }

    fn shared(&mut self) -> Parsed<Result<Set, u8>> {
        let c = self.p[self.at];
        self.at += 1;
        let digit = |c: u8| c.is_ascii_digit();
        let blank = |c: u8| matches!(c, b'\t' | b' ' | 0xa0);
        let vertical = |c: u8| matches!(c, 10..=13 | 0x85);
        Ok(match c {
            b'd' => Ok(set_of(digit)),
            b'D' => Ok(not(&set_of(digit))),
            b'w' => Ok(set_of(word)),
            b'W' => Ok(not(&set_of(word))),
            b's' => Ok(set_of(space)),
            b'S' => Ok(not(&set_of(space))),
            b'h' => Ok(set_of(blank)),
            b'H' => Ok(not(&set_of(blank))),
            b'v' => Ok(set_of(vertical)),
            b'V' => Ok(not(&set_of(vertical))),
            b'a' => Err(7),
            b'e' => Err(27),
            b'f' => Err(12),
            b'n' => Err(10),
            b'r' => Err(13),
            b't' => Err(9),
            b'0' => { self.at -= 1; Err(self.octal()?) }
            b'o' if self.eat("{") => Err(self.braced(8)?),
            b'x' if self.eat("{") => Err(self.braced(16)?),
            b'x' => {
                let mut code = 0;
                for _ in 0..2 {
                    let Some(d) = self.peek().and_then(|c| (c as char).to_digit(16)) else { break };
                    code = code * 16 + d as u8;
                    self.at += 1;
                }
                Err(code)
            }
            b'c' => {
                let Some(c @ 32..=126) = self.peek() else { return self.err("\\c must be followed by a printable ASCII character") };
                self.at += 1;
                Err(c.to_ascii_uppercase() ^ 64)
            }
            b'p' | b'P' if let Some(len) = property(&self.p[self.at..]) => {
                self.unsupported.get_or_insert(Invalid { reason: format!("\\{} is not supported by twinx", c as char), at: self.at - 1 });
                let token = String::from_utf8_lossy(&self.p[self.at - 2..self.at + len]).into_owned();
                let Some(set) = crate::pattern::property_bytes(&token, self.flags.caseless) else { self.at -= 1; return self.err(format!("\\{} is not supported by twinx", c as char)) };
                self.at += len;
                Ok(set_of(|c| set.contains(&c)))
            }
            b'p' | b'P' | b'X' | b'C' => { self.at -= 1; return self.err(format!("\\{} is not supported by twinx", c as char)) }
            c if c.is_ascii_alphabetic() && !crate::nginx_version::since("1.21") && !b"LlUu".contains(&c) => Err(c),
            b'L' | b'l' | b'U' | b'u' => return self.err(UNSUPPORTED_ESCAPE),
            c if c.is_ascii_alphanumeric() => { self.at -= 1; return self.err("unrecognized character follows \\") }
            c => Err(c),
        })
    }

    fn class_item(&mut self) -> Parsed<Option<Result<Set, u8>>> {
        let Some(c) = self.peek() else { return self.err("missing terminating ] for character class") };
        if self.quoted {
            if self.eat("\\E") { self.quoted = false; return Ok(None) }
            self.at += 1;
            return Ok(Some(Err(c)));
        }
        if self.eat("\\E") { return Ok(None) }
        if self.eat("\\Q") { self.quoted = true; return Ok(None) }
        if self.eat("\\b") { return Ok(Some(Err(8))) }
        if c == b'[' && let Some(end) = crate::pattern::posix_end(&self.p[self.at + 1..]) {
            if self.p[self.at + 1] != b':' { self.at += end + 3; return self.err("POSIX collating elements are not supported") }
            self.at += 2;
            let (rest, end) = (&self.p[self.at..], end - 1);
            let (negative, name) = rest[..end].strip_prefix(b"^").map_or((false, &rest[..end]), |n| (true, n));
            let set = match name {
                b"alpha" => set_of(|c| c.is_ascii_alphabetic()),
                b"lower" => set_of(|c| c.is_ascii_lowercase()),
                b"upper" => set_of(|c| c.is_ascii_uppercase()),
                b"alnum" => set_of(|c| c.is_ascii_alphanumeric()),
                b"ascii" => set_of(|c| c.is_ascii()),
                b"blank" => set_of(|c| matches!(c, b' ' | b'\t')),
                b"cntrl" => set_of(|c| c.is_ascii_control()),
                b"digit" => set_of(|c| c.is_ascii_digit()),
                b"graph" => set_of(|c| c.is_ascii_graphic()),
                b"print" => set_of(|c| c.is_ascii_graphic() || c == b' '),
                b"punct" => set_of(|c| c.is_ascii_punctuation()),
                b"space" => set_of(space),
                b"word" => set_of(word),
                b"xdigit" => set_of(|c| c.is_ascii_hexdigit()),
                _ => return self.err("unknown POSIX class name"),
            };
            self.at += end + 2;
            let set = if self.flags.caseless && matches!(name, b"lower" | b"upper") { fold(&set) } else { set };
            return Ok(Some(Ok(if negative { not(&set) } else { set })));
        }
        self.at += 1;
        if c != b'\\' { return Ok(Some(Err(c))) }
        match self.peek() {
            None => self.err("\\ at end of pattern"),
            Some(b'1'..=b'7') => Ok(Some(Err(self.octal()?))),
            Some(b'N' | b'R' | b'B') => self.err("escape sequence is invalid in character class"),
            Some(_) => self.shared().map(Some),
        }
    }

    fn class_blanks(&self, from: usize) -> usize {
        if self.quoted || !self.flags.class_spaced { return from }
        from + self.p[from..].iter().take_while(|c| matches!(c, b' ' | b'\t')).count()
    }

    fn class(&mut self) -> Parsed<Node> {
        self.at = self.class_blanks(self.at);
        let negative = self.eat("^");
        let (mut singles, mut sets, mut first) = ([0; 4], [0u64; 4], true);
        loop {
            self.at = self.class_blanks(self.at);
            if !self.quoted && self.peek() == Some(b']') && !first { self.at += 1; break }
            let Some(item) = self.class_item()? else { continue };
            first = false;
            let low = match item {
                Ok(set) => {
                    if !self.quoted && self.peek() == Some(b'-') && self.p.get(self.at + 1).is_some_and(|c| *c != b']') { return self.err("invalid range in character class") }
                    (0..4).for_each(|i| sets[i] |= set[i]);
                    continue
                }
                Err(c) => c,
            };
            self.at = self.class_blanks(self.at);
            if self.quoted || self.peek() != Some(b'-') || matches!(self.p.get(self.class_blanks(self.at + 1)), None | Some(b']')) { add(&mut singles, low); continue }
            self.at += 1;
            let high = loop { self.at = self.class_blanks(self.at); if let Some(item) = self.class_item()? { break item } };
            match high {
                Ok(_) => return self.err("invalid range in character class"),
                Err(high) if high < low => return self.err("range out of order in character class"),
                Err(high) => (low..=high).for_each(|c| add(&mut singles, c)),
            }
        }
        if self.flags.caseless { singles = fold(&singles) }
        (0..4).for_each(|i| singles[i] |= sets[i]);
        Ok(Node::Set(if negative { not(&singles) } else { singles }))
    }
}

fn width(node: &Node) -> Option<usize> {
    let found = match node {
        Node::Set(_) => Some(1),
        Node::Assert(_) | Node::Keep | Node::Look { .. } => Some(0),
        Node::Concat(all) => all.iter().try_fold(0usize, |n, one| n.checked_add(width(one)?)),
        Node::Alt(all) => { let first = width(&all[0])?; all[1..].iter().all(|n| width(n) == Some(first)).then_some(first) }
        Node::Capture(_, body) | Node::Atomic { body, .. } => width(body),
        Node::Repeat { body, min, max, .. } if *max == Some(*min) => width(body)?.checked_mul(*min),
        Node::Repeat { .. } | Node::Same { .. } => None,
    };
    found.filter(|n| *n <= 65535)
}

fn shortest(node: &Node) -> usize {
    match node {
        Node::Set(_) => 1,
        Node::Assert(_) | Node::Keep | Node::Look { .. } | Node::Same { .. } => 0,
        Node::Concat(all) => all.iter().map(shortest).fold(0, usize::saturating_add),
        Node::Alt(all) => all.iter().map(shortest).min().unwrap_or_default(),
        Node::Capture(_, body) | Node::Atomic { body, .. } => shortest(body),
        Node::Repeat { body, min, .. } => shortest(body).saturating_mul(*min),
    }
}

fn longest(node: &Node) -> Option<usize> {
    match node {
        Node::Set(_) => Some(1),
        Node::Assert(_) | Node::Keep | Node::Look { .. } => Some(0),
        Node::Concat(all) => all.iter().try_fold(0usize, |n, one| n.checked_add(longest(one)?)),
        Node::Alt(all) => all.iter().try_fold(0usize, |n, one| Some(n.max(longest(one)?))),
        Node::Capture(_, body) | Node::Atomic { body, .. } => longest(body),
        Node::Repeat { body, max: Some(max), .. } => longest(body)?.checked_mul(*max),
        Node::Repeat { .. } | Node::Same { .. } => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Begin { Anywhere, Line, Text }

fn begins(node: &Node, same: bool) -> Begin {
    match node {
        Node::Assert(Assert::Start) => Begin::Text,
        Node::Assert(Assert::LineStart) => Begin::Line,
        Node::Repeat { body, min: 0, max: None, greed, .. } if !same && *greed != Greed::Possessive => match **body {
            Node::Set(ANY) => Begin::Text,
            Node::Set(DOT) => Begin::Line,
            _ => Begin::Anywhere,
        },
        Node::Concat(all) => all.first().map_or(Begin::Anywhere, |n| begins(n, same)),
        Node::Alt(all) => {
            let each = || all.iter().map(|n| begins(n, same));
            if each().all(|b| b == Begin::Text) { Begin::Text } else if each().any(|b| b == Begin::Anywhere) { Begin::Anywhere } else { Begin::Line }
        }
        Node::Capture(_, body) => begins(body, same),
        _ => Begin::Anywhere,
    }
}

fn first(node: &Node) -> (Set, bool) {
    let join = |a: Set, b: Set| std::array::from_fn(|i| a[i] | b[i]);
    match node {
        Node::Set(set) => (*set, false),
        Node::Assert(_) | Node::Keep | Node::Look { .. } => ([0; 4], true),
        Node::Same { .. } => (ANY, true),
        Node::Capture(_, body) | Node::Atomic { body, .. } => first(body),
        Node::Repeat { body, min, .. } => { let (set, empty) = first(body); (set, empty || *min == 0) }
        Node::Alt(all) => all.iter().map(first).fold(([0; 4], false), |a, b| (join(a.0, b.0), a.1 || b.1)),
        Node::Concat(all) => {
            let mut set = [0; 4];
            for one in all {
                let (more, empty) = first(one);
                set = join(set, more);
                if !empty { return (set, false) }
            }
            (set, true)
        }
    }
}

fn letter(node: &Node) -> Option<(u8, u8)> {
    let Node::Set(set) = node else { return None };
    let i = set.iter().position(|w| *w != 0)?;
    let c = (i as u32 * 64 + set[i].trailing_zeros()) as u8;
    match set.iter().map(|w| w.count_ones()).sum::<u32>() {
        1 => Some((c, 0)),
        2 if c.is_ascii_uppercase() && has(set, c | 0x20) => Some((c | 0x20, 0x20)),
        _ => None,
    }
}

#[derive(Debug)]
struct Mark { row: usize, rounds: Vec<u32> }

#[derive(Debug)]
enum Op {
    Byte(u8),
    Word(Box<[(u8, u8)]>),
    Set(Box<Set>),
    Run { set: Box<Set>, min: u32, max: u32, lazy: bool },
    Split { first: u32, second: u32 },
    Jump(u32),
    Save(u32),
    Close { group: u32, opened: u32 },
    Again { slot: u32, to: u32 },
    Assert(Assert),
    Same { group: u32, caseless: bool },
    Behind(u32),
    Back { least: u32, most: u32, slot: u32 },
    Here(u32),
    Look { negative: bool, end: u32, plain: bool },
    Atomic { end: u32, plain: bool },
    Done,
}

struct Compiler<'a> { ops: Vec<Op>, groups: usize, slots: usize, names: &'a [(String, usize)], work: usize, rounds: Vec<u32>, marks: Vec<(usize, Vec<u32>, bool)>, inside: usize, words: usize }

impl Compiler<'_> {
    fn push(&mut self, op: Op) -> Parsed<usize> {
        if self.ops.len() + self.words >= LARGEST { return Err(Invalid { reason: "regular expression is too large".into(), at: usize::MAX }) }
        self.ops.push(op);
        Ok(self.ops.len() - 1)
    }

    fn mark(&mut self) { if self.marks.last().is_none_or(|m| m.0 != self.ops.len()) { self.marks.push((self.ops.len(), self.rounds.clone(), self.inside > 0)) } }

    fn here(&self) -> u32 { self.ops.len() as u32 }

    fn emit(&mut self, node: &Node) -> Parsed<()> {
        self.work += 1;
        if self.work > LARGEST * 4 { return Err(Invalid { reason: "regular expression is too large".into(), at: usize::MAX }) }
        match node {
            Node::Set(set) => {
                let one = (set.iter().map(|w| w.count_ones()).sum::<u32>() == 1).then(|| (0..=255).find(|&c| has(set, c))).flatten();
                self.push(one.map_or_else(|| Op::Set(Box::new(*set)), Op::Byte))?;
            }
            Node::Assert(a) => { self.push(Op::Assert(*a))?; }
            Node::Keep => { self.push(Op::Save(0))?; }
            Node::Concat(all) => {
                let mut rest = &all[..];
                while let Some(one) = rest.first() {
                    let word: Box<[_]> = rest.iter().map_while(letter).collect();
                    rest = &rest[word.len().max(1)..];
                    if word.len() < 2 { self.emit(one)?; continue }
                    self.words += word.len();
                    self.work += word.len();
                    self.push(Op::Word(word))?;
                }
            }
            Node::Alt(all) => self.either(all, |c, one| c.emit(one))?,
            Node::Capture(group, body) => {
                let opened = ((self.groups + 1) * 2 + group) as u32;
                self.push(Op::Save(opened))?;
                self.emit(body)?;
                self.push(Op::Close { group: *group as u32, opened })?;
            }
            Node::Atomic { body, plain } => self.apart(|c| c.inside(body, |end| Op::Atomic { end, plain: *plain }, false))?,
            Node::Look { ahead, negative, body, plain } => self.apart(|c| c.inside(body, |end| Op::Look { negative: *negative, end, plain: *plain }, !ahead))?,
            Node::Repeat { body, min, max, greed: Greed::Possessive, empty, plain } => {
                let begin = self.push(Op::Done)?;
                self.apart(|c| c.repeat((body, *empty), *min, *max, false))?;
                self.push(Op::Done)?;
                self.ops[begin] = Op::Atomic { end: self.here(), plain: *plain };
            }
            Node::Repeat { body, min, max, greed, empty, .. } => self.repeat((body, *empty), *min, *max, *greed == Greed::Lazy)?,
            Node::Same { to, caseless, at } => {
                let group = match to { To::Number(n) => Some(*n).filter(|n| *n <= self.groups), To::Name(name) => self.names.iter().find(|n| n.0 == *name).map(|n| n.1) };
                let group = group.ok_or_else(|| Invalid { reason: "reference to non-existent subpattern".into(), at: *at })?;
                self.push(Op::Same { group: group as u32, caseless: *caseless })?;
            }
        }
        Ok(())
    }

    fn apart(&mut self, f: impl FnOnce(&mut Self) -> Parsed<()>) -> Parsed<()> {
        let outer = std::mem::take(&mut self.rounds);
        self.inside += 1;
        f(self)?;
        self.inside -= 1;
        self.rounds = outer;
        Ok(())
    }

    fn either(&mut self, all: &[Node], each: impl Fn(&mut Self, &Node) -> Parsed<()>) -> Parsed<()> {
        let mut jumps = Vec::new();
        for (i, one) in all.iter().enumerate() {
            let split = if i + 1 < all.len() { self.mark(); Some(self.push(Op::Done)?) } else { None };
            each(self, one)?;
            if let Some(split) = split {
                jumps.push(self.push(Op::Done)?);
                self.ops[split] = Op::Split { first: split as u32 + 1, second: self.here() };
            }
        }
        for j in jumps { self.ops[j] = Op::Jump(self.here()) }
        self.mark();
        Ok(())
    }

    fn inside(&mut self, body: &Node, op: impl Fn(u32) -> Op, behind: bool) -> Parsed<()> {
        let begin = self.push(Op::Done)?;
        if behind {
            let all = match body { Node::Alt(all) => &all[..], one => std::slice::from_ref(one) };
            let slot = self.slots as u32;
            self.slots += 1;
            self.either(all, |c, one| match width(one) {
                Some(n) => { c.push(Op::Behind(n as u32))?; c.emit(one) }
                None => {
                    c.push(Op::Back { least: shortest(one) as u32, most: longest(one).unwrap_or_default() as u32, slot })?;
                    c.emit(one)?;
                    c.push(Op::Here(slot)).map(drop)
                }
            })?;
        } else { self.emit(body)? }
        self.push(Op::Done)?;
        self.ops[begin] = op(self.here());
        Ok(())
    }

    fn repeat(&mut self, (body, empty): (&Node, bool), min: usize, max: Option<usize>, lazy: bool) -> Parsed<()> {
        if let Node::Set(set) = body {
            self.push(Op::Run { set: Box::new(*set), min: min as u32, max: max.map_or(UNSET, |m| m as u32), lazy })?;
            self.mark();
            return Ok(());
        }
        let split = |body: u32, out: u32| if lazy { Op::Split { first: out, second: body } } else { Op::Split { first: body, second: out } };
        let Some(max) = max else {
            for _ in 1..min { self.emit(body)? }
            let slot = self.slots as u32;
            self.slots += 1;
            let before = if min == 0 { self.mark(); Some(self.push(Op::Done)?) } else { None };
            let begin = self.push(Op::Save(slot))? as u32;
            if empty { self.rounds.push(slot) }
            self.emit(body)?;
            if empty { self.rounds.pop(); }
            let again = self.push(Op::Done)?;
            let leave = self.push(Op::Done)?;
            self.mark();
            let after = self.push(Op::Done)?;
            let out = self.here();
            self.ops[again] = Op::Again { slot, to: after as u32 };
            self.ops[leave] = Op::Jump(out);
            self.ops[after] = split(begin, out);
            if let Some(before) = before { self.ops[before] = split(begin, out) }
            self.mark();
            return Ok(());
        };
        for _ in 0..min { self.emit(body)? }
        let mut splits = Vec::new();
        for _ in min..max {
            self.mark();
            splits.push(self.push(Op::Done)?);
            self.emit(body)?;
        }
        for at in splits { self.ops[at] = split(at as u32 + 1, self.here()) }
        self.mark();
        Ok(())
    }
}

#[derive(Debug)]
pub struct Backtrack {
    pattern: String,
    ops: Vec<Op>,
    slots: usize,
    names: std::sync::Arc<[Option<String>]>,
    from: Begin,
    first: Option<Box<Set>>,
    marks: Vec<Mark>,
    marked: Vec<u32>,
    rows: usize,
    inner: usize,
    same: bool,
    pub remember_after: usize,
    pub possessive: bool,
    pub line_starts: bool,
}

pub type Spans = Vec<Option<std::ops::Range<usize>>>;

impl Backtrack {
    pub fn new(pattern: &str, caseless: bool) -> Result<Backtrack, Invalid> {
        let bytes = crate::vars::bytes(pattern);
        let mut parser = Parser { p: &bytes, at: 0, flags: Flags { caseless, ..Flags::default() }, groups: 0, names: Vec::new(), depth: 0, possessive: false, line_starts: false, same: false, quoted: false, looks: 0, keeps: 0, references: Vec::new(), unsupported: None, ungreedy: false };
        let node = parser.alternatives(false)?;
        if parser.at < bytes.len() { return parser.err("unmatched closing parenthesis") }
        let Parser { groups, names: named, possessive, line_starts, same, references, unsupported, .. } = parser;
        if let Some((_, _, at)) = references.into_iter().find(|(n, name, _)| n.is_some_and(|n| n > groups) || name.as_ref().is_some_and(|name| !named.iter().any(|n| n.0 == *name))) {
            return Err(Invalid { reason: "reference to non-existent subpattern".into(), at });
        }
        if let Some(unsupported) = unsupported.filter(|_| !possessive) { return Err(unsupported) }
        let mut c = Compiler { ops: Vec::new(), groups, slots: (groups + 1) * 3, names: &named, work: 0, rounds: Vec::new(), marks: Vec::new(), inside: 0, words: 0 };
        c.emit(&node)?;
        c.push(Op::Done)?;
        let (ops, slots, found) = (c.ops, c.slots, c.marks);
        let (mut marks, mut marked, mut rows, mut inner) = (Vec::new(), vec![UNSET; ops.len()], 0, 0);
        let (within, outside): (Vec<_>, Vec<_>) = if same { Default::default() } else { found.into_iter().partition(|m| m.2) };
        for (pc, rounds, within) in within.into_iter().chain(outside) {
            marked[pc] = marks.len() as u32;
            let row = rows;
            rows += rounds.len() + 1;
            if within { inner = rows }
            marks.push(Mark { row, rounds });
        }
        let start = first(&node);
        let mut names = vec![None; groups + 1];
        for (name, group) in &named { names[*group] = Some(name.as_str()) }
        let names = crate::pattern::variable_names(names.into_iter());
        Ok(Backtrack { pattern: pattern.to_string(), ops, slots, names, from: begins(&node, same), first: (!start.1).then(|| Box::new(start.0)), marks, marked, rows, inner, same, remember_after: REMEMBER_AFTER, possessive, line_starts })
    }

    pub fn as_str(&self) -> &str { &self.pattern }

    pub fn names(&self) -> &[Option<String>] { &self.names }

    pub fn find(&self, text: &[u8], steps: &Steps) -> Result<Option<Spans>, Exhausted> {
        if text.len() >= UNSET as usize { return Err(Exhausted) }
        let left = steps.left();
        let remembers = !self.same && self.rows * (text.len() / 64 + 1) <= REMEMBERED;
        let per_byte = LEAST_PER_BYTE + if remembers { STEPS_PER_OP * self.ops.len() } else { 0 };
        let given = left.max(STEPS.min(LEAST.saturating_add(per_byte.saturating_mul(text.len()))));
        let remember_at = if remembers && self.rows > 0 { given.saturating_sub(self.remember_after) } else { 0 };
        let mut m = Matcher { re: self, ops: &self.ops, text, slots: vec![UNSET; self.slots], stack: Vec::new(), steps: given, remember_at, memory: None };
        let found = self.search(&mut m);
        steps.set(if found.is_err() { 0 } else { left.saturating_sub(given - m.steps) });
        found
    }

    fn search(&self, m: &mut Matcher) -> Result<Option<Spans>, Exhausted> {
        let text = m.text;
        let mut next = 0;
        while next <= text.len() {
            if let (Some(set), Begin::Anywhere) = (&self.first, self.from) {
                let skipped = text[next..].iter().take_while(|c| !has(set, **c)).count();
                m.spend(skipped / 4)?;
                next += skipped;
                if next == text.len() { break }
            }
            let start = next;
            next += 1;
            match self.from {
                Begin::Text if start > 0 => break,
                Begin::Line if start > 0 && text[start - 1] != b'\n' => { m.spend(1)?; continue }
                _ => {}
            }
            m.slots[0] = start as u32;
            let Some(end) = m.run(0, start, false)? else { continue };
            let span = |g: usize| (m.slots[g * 2 + 1] != UNSET).then(|| m.slots[g * 2] as usize..m.slots[g * 2 + 1] as usize);
            let whole = (m.slots[0] as usize).min(end)..end;
            return Ok(Some(std::iter::once(Some(whole)).chain((1..self.names.len()).map(span)).collect()));
        }
        Ok(None)
    }
}

enum Frame {
    Branch { pc: u32, pos: u32 },
    Restore { slot: u32, old: u32 },
    Shorter { pc: u32, least: u32, pos: u32 },
    Longer { pc: u32, pos: u32, left: u32 },
    Failed { row: u32, pos: u32 },
}

enum State { New, Failed, Ends(usize) }

struct Memory { failed: Vec<u64>, stride: usize, runs: Vec<(u32, u32)>, holes: Vec<(u32, u32)>, ends: Vec<u32> }

impl Memory {
    fn holds(&self, row: usize, pos: usize) -> bool { self.failed[row * self.stride + pos / 64] & 1 << (pos % 64) != 0 }

    fn fail(&mut self, row: usize, pos: usize) { self.failed[row * self.stride + pos / 64] |= 1 << (pos % 64) }

    fn below(&mut self, (mark, row): (usize, usize), pos: usize, least: usize) -> (usize, usize) {
        let (low, high) = (self.holes[mark].0 as usize, self.holes[mark].1 as usize);
        let inside = (low..=high).contains(&pos);
        let from = if inside { low.saturating_sub(1) } else { pos };
        let open = self.lower(row, from, least);
        let (low, high) = if inside { (low.min(open + 1), high) } else { (open + 1, pos) };
        if low <= high { self.holes[mark] = (low as u32, high as u32) }
        (open, from.saturating_sub(open))
    }

    fn above(&mut self, (mark, row): (usize, usize), pos: usize, most: usize) -> (Option<usize>, usize) {
        let (low, high) = (self.holes[mark].0 as usize, self.holes[mark].1 as usize);
        let inside = (low..=high).contains(&pos);
        let from = if inside { high + 1 } else { pos };
        let open = self.higher(row, from, most);
        let to = open.unwrap_or(most + 1);
        let (low, high) = if inside { (low, high.max(to - 1)) } else { (pos, to.max(1) - 1) };
        if low <= high { self.holes[mark] = (low as u32, high as u32) }
        (open, to.saturating_sub(from))
    }

    fn lower(&self, row: usize, mut pos: usize, least: usize) -> usize {
        while pos > least {
            let open = !self.failed[row * self.stride + pos / 64] & u64::MAX >> (63 - pos % 64);
            if open != 0 { return (pos / 64 * 64 + 63 - open.leading_zeros() as usize).max(least) }
            if pos < 64 { return least }
            pos = pos / 64 * 64 - 1;
        }
        least
    }

    fn higher(&self, row: usize, mut pos: usize, most: usize) -> Option<usize> {
        while pos <= most {
            let open = !self.failed[row * self.stride + pos / 64] & u64::MAX << (pos % 64);
            if open != 0 { return Some(pos / 64 * 64 + open.trailing_zeros() as usize).filter(|p| *p <= most) }
            pos = (pos / 64 + 1) * 64;
        }
        None
    }
}

struct Matcher<'a> { re: &'a Backtrack, ops: &'a [Op], text: &'a [u8], slots: Vec<u32>, stack: Vec<Frame>, steps: usize, remember_at: usize, memory: Option<Memory> }

impl Matcher<'_> {
    fn spend(&mut self, n: usize) -> Result<(), Exhausted> {
        self.steps = self.steps.checked_sub(n).ok_or(Exhausted)?;
        Ok(())
    }

    #[cold]
    fn remember(&mut self) {
        self.remember_at = 0;
        let stride = self.text.len() / 64 + 1;
        let ends = self.re.inner * (self.text.len() + 1);
        self.memory = Some(Memory { failed: vec![0; self.re.rows * stride], stride, runs: vec![(1, 0); self.re.marks.len()], holes: vec![(1, 0); self.re.marks.len()], ends: vec![0; if ends <= ENDS { ends } else { 0 }] });
    }

    fn enter(&mut self, pc: usize, pos: usize, loose: bool) -> State {
        let (Some(memory), Some(mark)) = (&self.memory, self.re.marks.get(self.re.marked[pc] as usize)) else { return State::New };
        let row = mark.row + mark.rounds.iter().filter(|s| self.slots[**s as usize] == pos as u32).count();
        if memory.holds(row, pos) { return State::Failed }
        if loose {
            let end = memory.ends.get(row * (self.text.len() + 1) + pos).copied().unwrap_or_default();
            if end > 0 { return State::Ends(end as usize - 1) }
        }
        self.stack.push(Frame::Failed { row: row as u32, pos: pos as u32 });
        State::New
    }

    fn done(&mut self, base: usize, end: usize, loose: bool) {
        let (mut kept, width) = (base, self.text.len() + 1);
        for i in base..self.stack.len() {
            match self.stack[i] {
                Frame::Restore { .. } => { self.stack.swap(kept, i); kept += 1; }
                Frame::Failed { row, pos } if loose => if let Some(to) = self.memory.as_mut().and_then(|m| m.ends.get_mut(row as usize * width + pos as usize)) { *to = end as u32 + 1 },
                _ => {}
            }
        }
        self.stack.truncate(kept);
    }

    fn starts(&self, mut pc: usize, pos: usize) -> bool {
        let next = self.text.get(pos);
        for _ in 0..8 {
            match &self.ops[pc] {
                Op::Save(_) => pc += 1,
                Op::Byte(b) => return next == Some(b),
                Op::Word(word) => return word.iter().take(8).zip(pos..).all(|((c, fold), i)| self.text.get(i).is_some_and(|t| t | fold == *c)),
                Op::Set(set) => return next.is_some_and(|c| has(set, *c)),
                Op::Run { set, min, .. } if *min > 0 => return next.is_some_and(|c| has(set, *c)),
                Op::Assert(a) => return self.holds(*a, pos),
                _ => return true,
            }
        }
        true
    }

    fn reach(&mut self, after: usize, set: &Set, pos: usize, most: usize) -> Result<usize, Exhausted> {
        let text = self.text;
        let scan = |most: usize| text[pos..pos + most].iter().take_while(|c| has(set, **c)).count();
        if let (Some(memory), true) = (&mut self.memory, most > 64) {
            let run = &mut memory.runs[self.re.marked[after] as usize];
            if (run.0 as usize..=run.1 as usize).contains(&pos) { return Ok(most.min(run.1 as usize - pos)) }
            let known = (run.0 as usize).clamp(pos, text.len());
            let (from, to) = if run.0 <= run.1 && known > pos { (known - pos, run.1 as usize - pos) } else { (text.len() - pos, text.len() - pos) };
            let n = scan(from);
            let reached = if n == from { to } else { n };
            *run = (pos as u32, (pos + reached) as u32);
            self.spend(n / 4)?;
            return Ok(most.min(reached));
        }
        let n = scan(most);
        self.spend(n / 4)?;
        Ok(n)
    }

    fn save(&mut self, slot: u32, value: u32) {
        let old = std::mem::replace(&mut self.slots[slot as usize], value);
        self.stack.push(Frame::Restore { slot, old });
    }

    fn holds(&self, a: Assert, pos: usize) -> bool {
        let t = self.text;
        let edge = || (pos > 0 && word(t[pos - 1])) != t.get(pos).is_some_and(|c| word(*c));
        match a {
            Assert::Start => pos == 0,
            Assert::LineStart => pos == 0 || t[pos - 1] == b'\n' && pos < t.len(),
            Assert::End => pos == t.len(),
            Assert::LastEnd => pos == t.len() || pos + 1 == t.len() && t[pos] == b'\n',
            Assert::LineEnd => pos == t.len() || t[pos] == b'\n',
            Assert::Word => edge(),
            Assert::NotWord => !edge(),
        }
    }

    fn same(&mut self, group: u32, caseless: bool, pos: usize) -> Result<Option<usize>, Exhausted> {
        let (from, to) = (self.slots[group as usize * 2], self.slots[group as usize * 2 + 1]);
        if to == UNSET { return Ok(None) }
        let was = &self.text[from as usize..to as usize];
        let Some(now) = self.text.get(pos..pos + was.len()) else { return Ok(None) };
        let equal = if caseless { was.eq_ignore_ascii_case(now) } else { was == now };
        let len = was.len();
        self.spend(len / 4)?;
        Ok(equal.then_some(pos + len))
    }

    fn back(&mut self, base: usize) -> Option<(usize, usize)> {
        let ops = self.ops;
        while self.stack.len() > base {
            match self.stack.pop()? {
                Frame::Restore { slot, old } => self.slots[slot as usize] = old,
                Frame::Branch { pc, pos } => return Some((pc as usize, pos as usize)),
                Frame::Failed { row, pos } => if let Some(memory) = &mut self.memory { memory.fail(row as usize, pos as usize) },
                Frame::Shorter { pc, least, mut pos } => {
                    if let Some(memory) = &mut self.memory {
                        let mark = self.re.marked[pc as usize] as usize;
                        let (open, walked) = memory.below((mark, self.re.marks[mark].row), pos as usize, least as usize);
                        self.steps = self.steps.saturating_sub(walked / 256);
                        pos = open as u32;
                    }
                    if pos > least { self.stack.push(Frame::Shorter { pc, least, pos: pos - 1 }) }
                    return Some((pc as usize, pos as usize));
                }
                Frame::Longer { pc, pos, left } => {
                    let Op::Run { set, .. } = &ops[pc as usize - 1] else { continue };
                    if left == 0 || !self.text.get(pos as usize).is_some_and(|c| has(set, *c)) { continue }
                    let mut to = pos + 1;
                    let mark = self.re.marked[pc as usize] as usize;
                    if self.memory.as_ref().is_some_and(|m| m.holds(self.re.marks[mark].row, to as usize)) {
                        let most = (self.text.len() - pos as usize).min(left as usize);
                        let Ok(n) = self.reach(pc as usize, set, pos as usize, most) else { self.steps = 0; return None };
                        let Some(memory) = &mut self.memory else { continue };
                        let (open, walked) = memory.above((mark, self.re.marks[mark].row), to as usize, pos as usize + n);
                        self.steps = self.steps.saturating_sub(walked / 256);
                        let Some(open) = open else { continue };
                        to = open as u32;
                    }
                    self.stack.push(Frame::Longer { pc, pos: to, left: left - (to - pos) });
                    return Some((pc as usize, to as usize));
                }
            }
        }
        None
    }

    fn run(&mut self, mut pc: usize, mut pos: usize, loose: bool) -> Result<Option<usize>, Exhausted> {
        let (base, ops, text) = (self.stack.len(), self.ops, self.text);
        loop {
            self.spend(1)?;
            if self.steps < self.remember_at { self.remember() }
            if self.memory.is_some() {
                match self.enter(pc, pos, loose) {
                    State::New => {}
                    State::Ends(end) => { self.done(base, end, loose); return Ok(Some(end)) }
                    State::Failed => {
                        let Some(next) = self.back(base) else { return self.spend(1).map(|()| None) };
                        (pc, pos) = next;
                        continue;
                    }
                }
            }
            let next = match &ops[pc] {
                Op::Byte(b) => (text.get(pos) == Some(b)).then_some((pc + 1, pos + 1)),
                Op::Word(word) => {
                    let n = word.iter().zip(&text[pos..]).take_while(|((c, fold), t)| **t | fold == *c).count();
                    self.spend(n / 4)?;
                    (n == word.len()).then_some((pc + 1, pos + n))
                }
                Op::Set(set) => text.get(pos).is_some_and(|c| has(set, *c)).then_some((pc + 1, pos + 1)),
                Op::Run { set, min, max, lazy } => {
                    let wanted = if *lazy { *min } else { *max };
                    let most = (text.len() - pos).min(wanted as usize);
                    let n = self.reach(pc + 1, set, pos, most)?;
                    let (after, least) = (pc as u32 + 1, pos + *min as usize);
                    if n < *min as usize { None } else {
                        if *lazy { self.stack.push(Frame::Longer { pc: after, pos: least as u32, left: max - min }) }
                        else if pos + n > least { self.stack.push(Frame::Shorter { pc: after, least: least as u32, pos: (pos + n - 1) as u32 }) }
                        Some((pc + 1, pos + n))
                    }
                }
                Op::Split { first, second } => {
                    let (mut first, mut second, mut skipped) = (*first as usize, Some(*second), 0);
                    while let Some(other) = second && !self.starts(first, pos) {
                        skipped += 1;
                        (first, second) = match &ops[other as usize] {
                            Op::Split { first, second } => (*first as usize, Some(*second)),
                            _ => (other as usize, None),
                        };
                    }
                    self.spend(skipped / 4)?;
                    if let Some(pc) = second && self.starts(pc as usize, pos) { self.stack.push(Frame::Branch { pc, pos: pos as u32 }) }
                    Some((first, pos))
                }
                Op::Jump(to) => Some((*to as usize, pos)),
                Op::Save(slot) => { self.save(*slot, pos as u32); Some((pc + 1, pos)) }
                Op::Close { group, opened } => {
                    let opened = self.slots[*opened as usize];
                    self.save(group * 2, opened);
                    self.save(group * 2 + 1, pos as u32);
                    Some((pc + 1, pos))
                }
                Op::Again { slot, to } => Some((if self.slots[*slot as usize] == pos as u32 { pc + 1 } else { *to as usize }, pos)),
                Op::Assert(a) => self.holds(*a, pos).then_some((pc + 1, pos)),
                Op::Same { group, caseless } => self.same(*group, *caseless, pos)?.map(|pos| (pc + 1, pos)),
                Op::Behind(n) => pos.checked_sub(*n as usize).map(|pos| (pc + 1, pos)),
                Op::Back { least, most, slot } => pos.checked_sub(*least as usize).map(|last| {
                    let first = pos.saturating_sub(*most as usize);
                    self.save(*slot, pos as u32);
                    for from in (first + 1..=last).rev() { self.stack.push(Frame::Branch { pc: pc as u32 + 1, pos: from as u32 }) }
                    (pc + 1, first)
                }),
                Op::Here(slot) => (self.slots[*slot as usize] == pos as u32).then_some((pc + 1, pos)),
                Op::Look { negative, end, plain } => {
                    let before = self.stack.len();
                    let found = self.run(pc + 1, pos, loose || *negative || *plain)?.is_some();
                    if *negative { self.back(before); }
                    (found != *negative).then_some((*end as usize, pos))
                }
                Op::Atomic { end, plain } => self.run(pc + 1, pos, loose || *plain)?.map(|pos| (*end as usize, pos)),
                Op::Done => {
                    self.done(base, pos, loose);
                    return Ok(Some(pos));
                }
            };
            let Some(next) = next.or_else(|| self.back(base)) else { return self.spend(1).map(|()| None) };
            (pc, pos) = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(pattern: &str, text: &str) -> Option<Vec<String>> {
        let (caseless, pattern) = pattern.strip_prefix('*').map_or((false, pattern), |p| (true, p));
        let re = Backtrack::new(pattern, caseless).unwrap_or_else(|e| panic!("{}", e.shown(pattern)));
        let spans = re.find(text.as_bytes(), &Steps::default()).unwrap_or_else(|_| panic!("{pattern} on {text}"))?;
        Some(spans.into_iter().map(|s| s.map_or("-".to_string(), |s| String::from_utf8_lossy(&text.as_bytes()[s]).into_owned())).collect())
    }

    fn refused(pattern: &str) -> String { Backtrack::new(pattern, false).map(drop).unwrap_err().shown(pattern) }

    #[test]
    fn finds_what_pcre2_finds() {
        for (pattern, text, expected) in [
            ("/\\.(?!well-known)", "/.git", Some(&["/."][..])),
            ("/\\.(?!well-known)", "/.well-known/x", None),
            ("^/(?=.*\\.php$)(\\w+)/", "/app/a.php", Some(&["/app/", "app"])),
            ("(?<=/a/|/bcd/)(x+)$", "/bcd/xx", Some(&["xx", "xx"])),
            ("(?<!/a)/x", "/a/x", None),
            ("^/(a|b)\\1$", "/bb", Some(&["/bb", "b"])),
            ("^/(a|b)\\1$", "/ab", None),
            ("*^/(a+)-\\1$", "/aA-Aa", Some(&["/aA-Aa", "aA"])),
            ("^(?<n>a)\\k<n>$", "aa", Some(&["aa", "a"])),
            ("^(?P<n>a)(?P=n)\\g{n}\\g{-1}\\g1$", "aaaaa", Some(&["aaaaa", "a"])),
            ("^a${X}$", "a{X}", None),
            ("a{X}$", "a{X}", Some(&["a{X}"])),
            ("^(?>a+)ab", "aaab", None),
            ("^a++ab", "aaab", None),
            ("^a*+b", "aaab", Some(&["aaab"])),
            ("^(?:(a)|b)*$", "ab", Some(&["ab", "a"])),
            ("^(a*)*$", "aa", Some(&["aa", ""])),
            ("^(a|ab)(c|bcd)(d*)$", "abcd", Some(&["abcd", "a", "bcd", ""])),
            ("(a+?)(a*)", "aaa", Some(&["aaa", "a", "aa"])),
            ("^(?:a|ab){2,3}?c", "aababc", Some(&["aababc"])),
            ("(?|(a)x|(b)y)\\1", "byb", Some(&["byb", "b"])),
            ("x\\Ky", "xy", Some(&["y"])),
            ("^\\Qa.b\\E+$", "a.bb", Some(&["a.bb"])),
            ("(?x) ^ a  b # c\n $", "ab", Some(&["ab"])),
            ("^a(?i)b|C$", "c", Some(&["c"])),
            ("^a(?i:b)c", "aBC", None),
            ("^[]a-c[:digit:]\\-]+$", "]b7-", Some(&["]b7-"])),
            ("*^[^a]$", "A", None),
            ("^.$", "\n", None),
            ("^a$", "a\n", Some(&["a"])),
            ("^a\\z", "a\n", None),
            ("\\bfoo\\b(?!-)", "foo-foo", Some(&["foo"])),
            ("^(?!.*(.).*\\1)", "abcb", None),
            ("(?=(a+))a*b\\1", "baaabac", Some(&["aba", "a"])),
            ("^(?:(?=(\\w))a|b)+$", "ab", Some(&["ab", "a"])),
            ("^..$", "\u{e9}", Some(&["\u{e9}"])),
            ("^\\x41\\101\\x{42}\\t$", "AAB\t", Some(&["AAB\t"])),
            ("(?m)^b$", "a\nb\nc", Some(&["b"])),
            ("(?s)^a.b", "a\nb", Some(&["a\nb"])),
            ("(\\d{2,3}){2}(?=x)", "12345x", Some(&["12345", "45"])),
            ("^(?:a?){3}a{3}(?!a)", "aaa", Some(&["aaa"])),
            ("^(?:(a)b|a)c", "ac", Some(&["ac", "-"])),
            ("(?!(a)c)a(b)?", "ab", Some(&["ab", "-", "b"])),
            ("((?>a(b)?))+(?!x)c", "abac", Some(&["abac", "a", "b"])),
            ("([[:upper:]]\\g{-1}|)+", "AabB", Some(&["", ""])),
            ("(?:()|(?|(a)|(b)|){1,2}?)+?c", "bc", Some(&["bc", "-", "b"])),
            ("(?:a|())+b(?!c)", "ab", Some(&["ab", ""])),
            ("^a\\h\\H\\R\\R$", "a\tb\r\n\n", Some(&["a\tb\r\n\n"])),
            ("^\\R\\n", "\r\n", None),
            ("^[[:^digit:]x]+(?!.)", "a1", None),
            ("^[[:^digit:]1]+(?!.)", "a1", Some(&["a1"])),
            ("^(?i)a(?-i)b(?!c)", "Ab", Some(&["Ab"])),
            ("^(?i)a(?-i)b(?!c)", "AB", None),
            ("*^(?:ab[|]|aB@)(?!c)", "Ab@", Some(&["Ab@"])),
            ("*^a`\\{(?!c)", "A`[", None),
        ] {
            assert_eq!(found(pattern, text), expected.map(|e| e.iter().map(|s| s.to_string()).collect()), "{pattern} on {text:?}");
        }
    }

    #[test]
    fn finds_what_the_regex_crate_finds() {
        let patterns = ["^/(a|ab)(c|bcd)?", "(a*)(b+)?", "([ab]+?)c", "a{2,3}", "(?:ab|a)+b", "^(.*)/(.*)$", "(b|c)*a", "[^a/]+", "/?(a?b?)*c", "(a)|(b)|c", "b*?c", "\\w+/", "(?i)AB+", "(a+)(a+)b"];
        let mut texts = vec![String::new()];
        for _ in 0..5 { texts = texts.iter().flat_map(|t| ["a", "b", "c", "/", ""].map(|c| format!("{t}{c}"))).collect(); texts.sort(); texts.dedup(); }
        for p in patterns {
            let (ours, theirs) = (Backtrack::new(p, false).unwrap(), regex::bytes::Regex::new(p).unwrap());
            for t in &texts {
                let expected = theirs.captures(t.as_bytes()).map(|c| c.iter().map(|m| m.map(|m| m.range())).collect::<Vec<_>>());
                let groups = if p.contains(")*") { 1 } else { theirs.captures_len() };
                let cut = |all: Option<Spans>| all.map(|mut all| { all.truncate(groups); all });
                assert_eq!(cut(ours.find(t.as_bytes(), &Steps::default()).unwrap()), cut(expected), "{p} on {t}");
            }
        }
    }

    #[test]
    fn refuses_with_the_words_of_pcre_before_nginx_1_21() {
        let at = |minor| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || ["a(", "a)b", "*a", "[a", "(?<n>a)(?<n>b)"].map(refused));
        assert_eq!(at("1.20"), [
            "pcre_compile() failed: missing ) in \"a(\"",
            "pcre_compile() failed: unmatched parentheses in \"a)b\" at \")b\"",
            "pcre_compile() failed: nothing to repeat in \"*a\" at \"*a\"",
            "pcre_compile() failed: missing terminating ] for character class in \"[a\"",
            "pcre_compile() failed: two named subpatterns have the same name in \"(?<n>a)(?<n>b)\" at \">b)\"",
        ]);
        assert_eq!(at("1.21"), [
            "pcre2_compile() failed: missing closing parenthesis in \"a(\"",
            "pcre2_compile() failed: unmatched closing parenthesis in \"a)b\" at \")b\"",
            "pcre2_compile() failed: quantifier does not follow a repeatable item in \"*a\" at \"*a\"",
            "pcre2_compile() failed: missing terminating ] for character class in \"[a\"",
            "pcre2_compile() failed: two named subpatterns have the same name (PCRE2_DUPNAMES not set) in \"(?<n>a)(?<n>b)\" at \"b)\"",
        ]);
    }

    #[test]
    fn lookbehind_and_unknown_escape_follow_the_nginx_minor() {
        let at = |minor| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || {
            let escape = Backtrack::new("\\i", false).map(drop).map_err(|e| e.shown("\\i"));
            (escape, ["(?<=a+)b", "(?<=a(b|cd))e"].map(refused))
        });
        assert_eq!(at("1.20"), (Ok(()), [
            "pcre_compile() failed: lookbehind assertion is not fixed length in \"(?<=a+)b\" at \")b\"".to_string(),
            "pcre_compile() failed: lookbehind assertion is not fixed length in \"(?<=a(b|cd))e\" at \")e\"".to_string(),
        ]));
        for minor in ["1.21", "1.27"] {
            assert_eq!(at(minor), (Err("pcre2_compile() failed: unrecognized character follows \\ in \"\\i\" at \"i\"".to_string()), [
                "pcre2_compile() failed: lookbehind assertion is not fixed length in \"(?<=a+)b\" at \"(?<=a+)b\"".to_string(),
                "pcre2_compile() failed: lookbehind assertion is not fixed length in \"(?<=a(b|cd))e\" at \"(?<=a(b|cd))e\"".to_string(),
            ]), "{minor}");
        }
        let (escape, unbounded) = crate::nginx_version::with(crate::nginx_version::NginxVersion::find("1.28").ok(), || (Backtrack::new("\\i", false).map(drop).map_err(|e| e.shown("\\i")), refused("(?<=a+)b")));
        assert_eq!(escape, Err("pcre2_compile() failed: unrecognized character follows \\ in \"\\i\" at \"i\"".to_string()));
        assert_eq!(unbounded, "pcre2_compile() failed: length of lookbehind assertion is not limited in \"(?<=a+)b\" at \"(?<=a+)b\"");
    }

    #[test]
    fn braces_without_a_minimum_or_with_blanks_count_from_1_28() {
        let at = |minor, pattern: &str, text: &str| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || {
            Backtrack::new(pattern, false).unwrap().find(text.as_bytes(), &Steps::default()).unwrap().is_some()
        });
        for (braces, repeats) in [("{,3}", 0..=3), ("{ ,3 }", 0..=3), ("{ 1, 3 }", 1..=3), ("{\t2 , }", 2..=5), ("{ 2 }", 2..=2)] {
            let pattern = format!("^a{braces}$(?!b)");
            for n in 0..=5 { assert_eq!(at("1.28", &pattern, &"a".repeat(n)), repeats.contains(&n), "{pattern} on {n}"); }
            assert!(!at("1.28", &pattern, &format!("a{braces}")), "{pattern}");
            for minor in ["1.18", "1.21", "1.27"] {
                assert!(at(minor, &pattern, &format!("a{braces}")) && !at(minor, &pattern, "aa"), "{pattern} at {minor}");
            }
        }
        for braces in ["{,}", "{ }", "{}", "{ , }", "{1 2}", "{1,2 3}", "{\n1}", "{,3"] {
            for minor in ["1.27", "1.28"] { assert!(at(minor, &format!("^a{braces}$(?!b)"), &format!("a{braces}")), "{braces:?} at {minor}"); }
        }
        assert_eq!(refused("{,3}"), "pcre2_compile() failed: quantifier does not follow a repeatable item in \"{,3}\" at \"}\"");
    }

    #[test]
    fn matches_a_bounded_varying_lookbehind_from_1_28() {
        let at = |minor, pattern: &str, text: &str| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || {
            Backtrack::new(pattern, false).map_err(|e| e.shown(pattern)).map(|re| re.find(text.as_bytes(), &Steps::default()).unwrap().map(|spans| spans.into_iter().map(|s| s.map_or("-".to_string(), |s| text[s].to_string())).collect::<Vec<_>>()))
        });
        for (pattern, text, expected) in [
            ("(?<=a(b|cd))e", "abe", Some(&["e", "b"][..])),
            ("(?<=a(b|cd))e", "acde", Some(&["e", "cd"])),
            ("(?<=a(b|cd))e", "ace", None),
            ("(?<=a(b|cd))e", "be", None),
            ("(?<=a(b|cd))e", "e", None),
            ("^/x(?<=/a?x)y", "/xy", Some(&["/xy"])),
            ("(?<=\\d{1,3})x", "1234x", Some(&["x"])),
            ("(?<=(\\d{1,3}))x", "1234x", Some(&["x", "234"])),
            ("(?<=^\\d{1,3})x", "1234x", None),
            ("(?<=^\\d{1,3})x", "123x", Some(&["x"])),
            ("(?<!a(b|cd))e", "acde", None),
            ("(?<!a(b|cd))e", "xcde", Some(&["e", "-"])),
            ("(?<=ab|c?d)e", "de", Some(&["e"])),
            ("(?<=ab|c?d)e", "abe", Some(&["e"])),
            ("(?<=ab|c?d)e", "bde", Some(&["e"])),
            ("(?<=ab|c?d)e", "be", None),
            ("(?<=x(ab|c))d$", "/xabd", Some(&["d", "ab"])),
            ("(?<=x(ab|c))d$", "/xcd", Some(&["d", "c"])),
            ("(?<=x(ab|c))d$", "/xbd", None),
            ("(?<=x(ab|c))d$", "/xabcd", None),
            ("(?<=x[a-z]{1,3})y$", "/xay", Some(&["y"])),
            ("(?<=x[a-z]{1,3})y$", "/xabcy", Some(&["y"])),
            ("(?<=x[a-z]{1,3})y$", "/xabcdy", None),
        ] {
            let found = at("1.28", pattern, text);
            assert_eq!(found, Ok(expected.map(|e| e.iter().map(|s| s.to_string()).collect())), "{pattern} on {text}");
            assert!(at("1.27", pattern, text).is_err_and(|e| e.contains("lookbehind assertion is not fixed length")), "{pattern} at 1.27");
        }
        let long = format!("(?<=a{{0,{}}})b", LONGEST_VARYING_BEHIND);
        assert!(at("1.28", &long, "ab").is_ok());
        let longer = format!("(?<=a{{0,{}}})b", LONGEST_VARYING_BEHIND + 1);
        assert_eq!(at("1.28", &longer, "ab"), Err(format!("pcre2_compile() failed: branch too long in variable-length lookbehind assertion in \"{longer}\" at \"{longer}\"")));
        assert!(at("1.28", "(?<=a{256}|b)c", "bc").is_ok());
        assert!(at("1.28", "(?<=a{1,255})b", "ab").is_ok());
        assert_eq!(at("1.28", "(?<=a{1,256})b", "ab"), Err("pcre2_compile() failed: branch too long in variable-length lookbehind assertion in \"(?<=a{1,256})b\" at \"(?<=a{1,256})b\"".to_string()));
        assert_eq!(at("1.28", "(?<=a+)b", "ab"), Err("pcre2_compile() failed: length of lookbehind assertion is not limited in \"(?<=a+)b\" at \"(?<=a+)b\"".to_string()));
    }

    #[test]
    fn refuses_with_the_words_of_pcre2() {
        assert_eq!(refused("a("), "pcre2_compile() failed: missing closing parenthesis in \"a(\"");
        assert_eq!(refused("a)b"), "pcre2_compile() failed: unmatched closing parenthesis in \"a)b\" at \")b\"");
        assert_eq!(refused("*a"), "pcre2_compile() failed: quantifier does not follow a repeatable item in \"*a\" at \"*a\"");
        for (pattern, reason, rest) in [
            ("^*.example.com$", "quantifier does not follow a repeatable item", "*.example.com$"),
            ("a**", "quantifier does not follow a repeatable item", "*"),
            ("a{2}{3}", "quantifier does not follow a repeatable item", "}"),
            ("a+*b", "quantifier does not follow a repeatable item", "*b"),
            ("(?x)a+ + +", "quantifier does not follow a repeatable item", "+"),
            ("\\p{L}**", "quantifier does not follow a repeatable item", "*"),
            ("(?U)a**", "quantifier does not follow a repeatable item", "*"),
            ("(?u)a", "unrecognized character after (? or (?-", "u)a"),
            ("(?^-i)a", "invalid hyphen in option setting", "-i)a"),
            ("\\u0041", UNSUPPORTED_ESCAPE, "0041"),
            ("\\x{100}", "character code point value in \\x{} or \\o{} is too large", "}"),
            ("[:alpha:]+", "POSIX named classes are supported only within a class", "[:alpha:]+"),
            ("[.a.]", "POSIX collating elements are not supported", "[.a.]"),
            ("a{123456789,}", "number too big in {} quantifier", ",}"),
            ("a{0,99999}", "number too big in {} quantifier", "}"),
            ("a{3,2}", "numbers out of order in {} quantifier", "}"),
            ("(?<n.m>a)", "syntax error in subpattern name (missing terminator?)", ".m>a)"),
        ] {
            assert_eq!(refused(pattern), format!("pcre2_compile() failed: {reason} in \"{pattern}\" at \"{rest}\""));
        }
        assert_eq!(refused("[a"), "pcre2_compile() failed: missing terminating ] for character class in \"[a\"");
        assert_eq!(refused("(a)\\2"), "pcre2_compile() failed: reference to non-existent subpattern in \"(a)\\2\"");
        assert!(refused("(?<=a+)b").contains("length of lookbehind assertion is not limited"));
        assert!(refused("(?:(?:(?:ab){999}){999}){999}").contains("regular expression is too large"));
        assert!(refused("(?:(?:(?:){9999}){9999}){9999}").contains("regular expression is too large"));
        assert!(refused(&"(".repeat(9999)).contains("parentheses are too deeply nested"));
        assert!(refused("\\p{L}(?!a)").contains("\\p is not supported by twinx"));
        for p in ["\\", "(?", "(?<", "(?<n", "[", "[[:", "[a-", "[\\", "\\x{", "\\g", "\\g{", "\\k", "\\c", "(?P", "(?i", "(?#", "a{2,1}", "a{99999}", "(*UTF8)a", "(?R)", "(?(1)a)", "\\g+", "\\g{-9}", "\\g0", "[\\w-.]", "[[:digit:]-a]", "[a-\\d]", "\\b+a", "^*a", "\\K*", "(?=\\Ka)a", "(?<!a\\K)", "\\N{x}", "(a)\\2{0}"] { assert!(Backtrack::new(p, false).is_err(), "{p}"); }
        for p in ["", "|", "()", "(?i)", "\\Q", "\\E", "a{", "a{,", "a{,}", "a{,2}", "(?#x)", "(?=a)*", "(?:^)*", "(?i:\\b){2}", "[\\w-]", "\\N{2}", "[]]", "[\\Q]\\E]"] { assert!(Backtrack::new(p, false).is_ok(), "{p}"); }
    }

    #[test]
    fn the_steps_are_limited() {
        let mut slowest = std::time::Duration::ZERO;
        let long = "a".repeat(8000);
        let cases = [
            ("^(a+)+(?!b)$", format!("{long}!")), ("^(a+)+(?!b)$", format!("/{long}c")), ("^(a|aa)+(?!b)$", format!("{long}!")), ("^(a*)*(?!b)c", long.clone()),
            ("/(?!.*x)y", "/".repeat(8000)), ("(a+)\\1\\1b", long.clone()), ("(?:(?=(a*))a)*b", long.clone()), ("(?:.*)(?:.*)(?:.*)(?!b)c", long.clone()),
            ("(?>a*)b", long.clone()), ("(?:(?>(a)*)b|a)*c", long.clone()), ("(?<=a{4000})b", long.clone()),
        ];
        for (pattern, text) in cases {
            let re = Backtrack::new(pattern, false).unwrap();
            let before = std::time::Instant::now();
            let got = re.find(text.as_bytes(), &Steps::default());
            let took = before.elapsed();
            println!("backtrack {pattern} on {} bytes: {took:?} {}", text.len(), if got.is_err() { "limit" } else { "ended" });
            assert!(got.as_ref().is_ok_and(Option::is_none) || got.is_err(), "{pattern}");
            slowest = slowest.max(took);
        }
        assert!(slowest < std::time::Duration::from_secs(2), "{slowest:?}");
        assert_eq!(Backtrack::new("^(a+)+\\1$", false).unwrap().find(format!("{long}!").as_bytes(), &Steps::default()), Err(Exhausted));
        assert!(Backtrack::new("/\\.(?!well-known)", false).unwrap().find("/a".repeat(16000).as_bytes(), &Steps::default()).unwrap().is_none());
    }

    #[test]
    fn long_subjects_match_as_short_ones_do() {
        let a = |n: usize| "a".repeat(n);
        for (pattern, text, expected) in [
            ("\\w+\\.php(?!x)", format!("/{}/x.php", a(1500)), true), ("\\w+\\.php(?!x)", format!("/{}/x.php", a(16000)), true), ("\\w+\\.php(?!x)", format!("/{}/x.phpx", a(16000)), false),
            ("(?=.*bot)(?!.*google)", a(16000), false), ("(?=.*bot)(?!.*google)", format!("{}bot", a(16000)), true), ("(?=.*bot)(?!.*google)", format!("google{}bot{}", a(8000), a(8000)), true),
            ("(?=.*?bot)(?!.*?google)", a(16000), false), ("\\w+?\\.php(?!x)", format!("/{}/x.php", a(8000)), true), ("\\w++\\.php", format!("/{}/x.php", a(8000)), true),
            ("^(a+)+(?!b)$", format!("{}!", a(8000)), false), ("^(a|aa)+(?!b)$", format!("{}!", a(8000)), false), ("^(?:a*|b)*(?!b)c", a(8000), false), (".*.*.*(?!b)c", a(8000), false),
            ("(?:a|b)*+z", a(8000), false), ("(?:a|b)*+z", format!("{}/z", a(8000)), true), ("(?>(?:ab|a)+)z", a(8000), false), ("a(?=(?:a|b)*)z", a(8000), false), ("a(?!(?:(a)|b)*z)b", a(8000), false), ("(?:(?>(?:a|b)*)b|a)*c", a(8000), false),
        ] {
            let got = Backtrack::new(pattern, false).unwrap().find(text.as_bytes(), &Steps::default());
            assert_eq!(got.map(|m| m.is_some()), Ok(expected), "{pattern} on {} bytes", text.len());
        }
        let words = |from: usize| (from..from + 64).map(|n| format!("w{n}")).collect::<Vec<_>>().join("|");
        let (one, two) = (Backtrack::new(&format!("(?:{})(?!=ok)", words(101)), false).unwrap(), Backtrack::new(&format!("({})(?!=ok)", words(201)), true).unwrap());
        for pad in ["w".repeat(8000), "w1".repeat(4000), "w2".repeat(4000)] {
            let (text, steps) = (format!("{pad}w164w264"), Steps::default());
            for left in [STEPS, 0] {
                steps.set(left);
                assert!(one.find(text.as_bytes(), &steps).unwrap().is_some() && two.find(text.as_bytes(), &steps).unwrap().is_some());
                assert!(one.find(pad.as_bytes(), &steps).unwrap().is_none() && two.find(pad.as_bytes(), &steps).unwrap().is_none());
            }
        }
        for nested in ["(?>", "(?=", "(?:", "("] {
            let re = Backtrack::new(&format!("{}a{}(?!b)", nested.repeat(248), ")".repeat(248)), false).unwrap();
            assert!(re.find(b"xa", &Steps::default()).unwrap().is_some() && re.find(b"xb", &Steps::default()).unwrap().is_none());
        }
    }

    #[test]
    fn remembered_failures_change_no_match() {
        let parts = &["a", "b", "a*", "a+?", "(a|ab)", "(a*)*", "(?:a|())+", "(?:(a)|b)*?", "(?=(a+))", "(?!ab)", "(?>a*|b)", "(?:a|b)*+", "(?>(?:ab|a)+)", "(?!(?:(a)|b)*c)", "(?:ab|abc|b)", "(?:a?b?){1,3}", "(?:(?:a|b?)+c?)*", "$", "c"];
        let texts: Vec<String> = ["", "ab", "aabb", "abcab", "bbaac", "cabab"].iter().map(|t| t.to_string()).chain([format!("{}b{}c", "a".repeat(70), "ab".repeat(40))]).collect();
        for (x, y, z) in parts.iter().flat_map(|x| parts.iter().flat_map(move |y| parts.iter().map(move |z| (x, y, z)))) {
            let mut re = Backtrack::new(&format!("{x}{y}{z}"), false).unwrap();
            for t in &texts {
                let steps = || { let s = Steps::default(); s.set(20_000); s };
                re.remember_after = usize::MAX;
                let without = re.find(t.as_bytes(), &steps());
                re.remember_after = 0;
                let with = re.find(t.as_bytes(), &steps());
                if without.is_ok() { assert_eq!(with, without, "{x}{y}{z} on {t}") }
            }
        }
    }

    #[test]
    fn the_matches_of_a_request_share_the_steps() {
        let (steps, plain, bad) = (Steps::default(), Backtrack::new("/\\.(?!well-known)", false).unwrap(), Backtrack::new("^(a+)+\\1$", false).unwrap());
        assert!(plain.find(&b"/a".repeat(4000), &steps).unwrap().is_none());
        assert!((STEPS - 20_000..STEPS - 4000).contains(&steps.left()), "{}", steps.left());
        assert_eq!(bad.find(format!("{}!", "a".repeat(60)).as_bytes(), &steps), Err(Exhausted));
        assert_eq!(steps.left(), 0);
        assert!(plain.find(&b"/a".repeat(4000), &steps).unwrap().is_none() && plain.find(b"/.git", &steps).unwrap().is_some());
        assert!(plain.find(&b"/a".repeat(16000), &steps).unwrap().is_none());
        assert_eq!(bad.find(format!("{}!", "a".repeat(60)).as_bytes(), &steps), Err(Exhausted));
    }
}
