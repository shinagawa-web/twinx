const DEEPEST: usize = 250;
const LARGEST: usize = 1 << 16;
const UNSET: u32 = u32::MAX;
pub const STEPS: usize = 1_000_000;
pub const LEAST: usize = 20_000;

#[derive(Debug)]
pub struct Steps(std::sync::atomic::AtomicUsize);

impl Default for Steps {
    fn default() -> Steps { Steps(STEPS.into()) }
}

impl Steps {
    pub fn left(&self) -> usize { self.0.load(std::sync::atomic::Ordering::Relaxed) }

    pub fn set(&self, left: usize) { self.0.store(left, std::sync::atomic::Ordering::Relaxed) }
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

#[derive(Debug)]
pub struct Invalid { reason: String, at: usize }

impl Invalid {
    pub fn shown(&self, pattern: &str) -> String {
        let rest = pattern.get(self.at..).filter(|r| !r.is_empty()).map(|r| format!(" at \"{r}\"")).unwrap_or_default();
        format!("pcre2_compile() failed: {} in \"{pattern}\"{rest}", self.reason)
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
    Atomic(Box<Node>),
    Look { ahead: bool, negative: bool, body: Box<Node> },
    Repeat { body: Box<Node>, min: usize, max: Option<usize>, greed: Greed },
    Same { to: To, caseless: bool, at: usize },
}

#[derive(Clone, Copy, Default)]
struct Flags { caseless: bool, lines: bool, dotall: bool, spaced: bool }

struct Parser<'a> {
    p: &'a [u8],
    at: usize,
    flags: Flags,
    groups: usize,
    names: Vec<(String, usize)>,
    depth: usize,
    possessive: bool,
    same: bool,
    quoted: bool,
}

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
            else if !name.bytes().all(word) { "syntax error in subpattern name (missing terminator?)" }
            else { return Ok(name) };
        self.at = from;
        self.err(reason)
    }

    fn skip(&mut self) -> Parsed<()> {
        loop {
            if self.quoted { return Ok(()) }
            if self.eat("\\E") { continue }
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
            let Some(item) = self.item()? else { continue };
            self.skip()?;
            let item = self.repeated(item)?;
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
                let Some(end) = rest.iter().position(|&c| c == b'}') else { return Ok(None) };
                let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
                let number = |s: &[u8]| s.iter().try_fold(0usize, |n, c| Some(n * 10 + usize::from(c - b'0')).filter(|n| *n <= 65535));
                let (low, high) = match rest[..end].iter().position(|&c| c == b',') { Some(i) => (&rest[..i], Some(&rest[i + 1..end])), None => (&rest[..end], None) };
                if !digits(low) || high.is_some_and(|h| !h.is_empty() && !digits(h)) { return Ok(None) }
                let (min, max) = (number(low), match high { None => number(low).map(Some), Some([]) => Some(None), Some(h) => number(h).map(Some) });
                let (Some(min), Some(max)) = (min, max) else { self.at += 1; return self.err("number too big in {} quantifier") };
                self.at += end + 1;
                if max.is_some_and(|m| m < min) { self.at += 1; return self.err("numbers out of order in {} quantifier") }
                (min, max)
            }
            _ => return Ok(None),
        };
        self.at += 1;
        Ok(Some(found))
    }

    fn repeated(&mut self, mut item: Node) -> Parsed<Node> {
        if self.quoted { return Ok(item) }
        if let Some((min, max)) = self.counts()? {
            let greed = if self.eat("?") { Greed::Lazy } else if self.eat("+") { Greed::Possessive } else { Greed::Greedy };
            self.possessive |= greed == Greed::Possessive;
            item = Node::Repeat { body: Box::new(item), min, max, greed };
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
            b'^' => Node::Assert(if self.flags.lines { Assert::LineStart } else { Assert::Start }),
            b'$' => Node::Assert(if self.flags.lines { Assert::LineEnd } else { Assert::LastEnd }),
            b'.' => Node::Set(if self.flags.dotall { ANY } else { DOT }),
            b'[' => self.class()?,
            b'(' => return self.group(),
            b'\\' => return self.escape(),
            c => self.literal(c),
        }))
    }

    fn group(&mut self) -> Parsed<Option<Node>> {
        if self.peek() == Some(b'*') && self.p.get(self.at + 1).is_some_and(|c| c.is_ascii_alphabetic() || *c == b':') { return self.err("(*VERB) is not supported by twinx") }
        let outer = self.flags;
        let node = if !self.eat("?") { self.capture(None)? }
            else if self.eat(":") { self.alternatives(false)? }
            else if self.eat("|") { self.alternatives(true)? }
            else if self.eat(">") { Node::Atomic(Box::new(self.alternatives(false)?)) }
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
        self.flags = outer;
        Ok(Some(node))
    }

    fn set_flags(&mut self) -> Parsed<bool> {
        let mut on = true;
        if self.eat("^") { self.flags = Flags::default() }
        loop {
            let Some(c) = self.peek() else { return self.err("missing closing parenthesis") };
            self.at += 1;
            match c {
                b'i' => self.flags.caseless = on,
                b'm' => self.flags.lines = on,
                b's' => self.flags.dotall = on,
                b'x' => self.flags.spaced = on,
                b'-' if on => on = false,
                b')' => return Ok(true),
                b':' => return Ok(false),
                b'J' | b'U' | b'n' | b'C' => { self.at -= 1; return self.err(format!("(?{} is not supported by twinx", c as char)) }
                _ => return self.err("unrecognized character after (? or (?-"),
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
        let body = self.alternatives(false)?;
        if !ahead {
            let all = match &body { Node::Alt(all) => &all[..], one => std::slice::from_ref(one) };
            if all.iter().any(|n| width(n).is_none()) { return self.err("lookbehind assertion is not fixed length") }
        }
        Ok(Node::Look { ahead, negative, body: Box::new(body) })
    }

    fn reference(&mut self, to: To) -> Node {
        self.same = true;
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
            b'K' => Node::Keep,
            b'N' => Node::Set(DOT),
            b'R' => Node::Atomic(Box::new(Node::Alt(vec![
                Node::Concat(vec![Node::Set(set_of(|c| c == b'\r')), Node::Set(set_of(|c| c == b'\n'))]),
                Node::Set(set_of(|c| matches!(c, 10..=13 | 0x85))),
            ]))),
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
            Ok(n) if !text.starts_with('+') => u8::try_from(n).or_else(|_| self.err("character code point value in \\x{} or \\o{} is too large")),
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
            b'p' | b'P' | b'X' | b'C' => { self.at -= 1; return self.err(format!("\\{} is not supported by twinx", c as char)) }
            c if c.is_ascii_alphanumeric() => return self.err("unrecognized character follows \\"),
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
        if self.eat("[:") {
            let rest = &self.p[self.at..];
            let end = rest.windows(2).position(|w| w == b":]").filter(|&n| rest[..n].iter().all(|c| c.is_ascii_alphabetic() || *c == b'^'));
            let Some(end) = end else { self.at -= 1; return Ok(Some(Err(b'['))) };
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

    fn class(&mut self) -> Parsed<Node> {
        let negative = self.eat("^");
        let (mut singles, mut sets, mut first) = ([0; 4], [0u64; 4], true);
        loop {
            if !self.quoted && self.peek() == Some(b']') && !first { self.at += 1; break }
            let Some(item) = self.class_item()? else { continue };
            first = false;
            let low = match item {
                Ok(set) => { (0..4).for_each(|i| sets[i] |= set[i]); continue }
                Err(c) => c,
            };
            if self.quoted || self.peek() != Some(b'-') || matches!(self.p.get(self.at + 1), None | Some(b']')) { add(&mut singles, low); continue }
            self.at += 1;
            let high = loop { if let Some(item) = self.class_item()? { break item } };
            match high {
                Ok(set) => {
                    add(&mut singles, low);
                    add(&mut singles, b'-');
                    (0..4).for_each(|i| sets[i] |= set[i]);
                }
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
        Node::Capture(_, body) | Node::Atomic(body) => width(body),
        Node::Repeat { body, min, max, .. } if *max == Some(*min) => width(body)?.checked_mul(*min),
        Node::Repeat { .. } | Node::Same { .. } => None,
    };
    found.filter(|n| *n <= 65535)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Begin { Anywhere, Line, Text }

fn begins(node: &Node, same: bool) -> Begin {
    match node {
        Node::Assert(Assert::Start) => Begin::Text,
        Node::Assert(Assert::LineStart) => Begin::Line,
        Node::Repeat { body, min: 0, max: None, greed } if !same && *greed != Greed::Possessive => match **body {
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

#[derive(Debug)]
enum Op {
    Byte(u8),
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
    Look { negative: bool, end: u32 },
    Atomic(u32),
    Done,
}

struct Compiler<'a> { ops: Vec<Op>, groups: usize, slots: usize, names: &'a [(String, usize)], work: usize }

impl Compiler<'_> {
    fn push(&mut self, op: Op) -> Parsed<usize> {
        if self.ops.len() >= LARGEST { return Err(Invalid { reason: "regular expression is too large".into(), at: usize::MAX }) }
        self.ops.push(op);
        Ok(self.ops.len() - 1)
    }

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
            Node::Concat(all) => for one in all { self.emit(one)? },
            Node::Alt(all) => self.either(all, |_, _| Ok(()))?,
            Node::Capture(group, body) => {
                let opened = ((self.groups + 1) * 2 + group) as u32;
                self.push(Op::Save(opened))?;
                self.emit(body)?;
                self.push(Op::Close { group: *group as u32, opened })?;
            }
            Node::Atomic(body) => self.inside(body, Op::Atomic, false)?,
            Node::Look { ahead, negative, body } => self.inside(body, |end| Op::Look { negative: *negative, end }, !ahead)?,
            Node::Repeat { body, min, max, greed: Greed::Possessive } => {
                let begin = self.push(Op::Done)?;
                self.repeat(body, *min, *max, false)?;
                self.push(Op::Done)?;
                self.ops[begin] = Op::Atomic(self.here());
            }
            Node::Repeat { body, min, max, greed } => self.repeat(body, *min, *max, *greed == Greed::Lazy)?,
            Node::Same { to, caseless, at } => {
                let group = match to { To::Number(n) => Some(*n).filter(|n| *n <= self.groups), To::Name(name) => self.names.iter().find(|n| n.0 == *name).map(|n| n.1) };
                let group = group.ok_or_else(|| Invalid { reason: "reference to non-existent subpattern".into(), at: *at })?;
                self.push(Op::Same { group: group as u32, caseless: *caseless })?;
            }
        }
        Ok(())
    }

    fn either(&mut self, all: &[Node], before: impl Fn(&mut Self, &Node) -> Parsed<()>) -> Parsed<()> {
        let mut jumps = Vec::new();
        for (i, one) in all.iter().enumerate() {
            let split = if i + 1 < all.len() { Some(self.push(Op::Done)?) } else { None };
            before(self, one)?;
            self.emit(one)?;
            if let Some(split) = split {
                jumps.push(self.push(Op::Done)?);
                self.ops[split] = Op::Split { first: split as u32 + 1, second: self.here() };
            }
        }
        for j in jumps { self.ops[j] = Op::Jump(self.here()) }
        Ok(())
    }

    fn inside(&mut self, body: &Node, op: impl Fn(u32) -> Op, behind: bool) -> Parsed<()> {
        let begin = self.push(Op::Done)?;
        if behind {
            let all = match body { Node::Alt(all) => &all[..], one => std::slice::from_ref(one) };
            self.either(all, |c, one| c.push(Op::Behind(width(one).unwrap_or_default() as u32)).map(drop))?;
        } else { self.emit(body)? }
        self.push(Op::Done)?;
        self.ops[begin] = op(self.here());
        Ok(())
    }

    fn repeat(&mut self, body: &Node, min: usize, max: Option<usize>, lazy: bool) -> Parsed<()> {
        if let Node::Set(set) = body {
            self.push(Op::Run { set: Box::new(*set), min: min as u32, max: max.map_or(UNSET, |m| m as u32), lazy })?;
            return Ok(());
        }
        for _ in 0..min { self.emit(body)? }
        let split = |at: usize, out: u32| if lazy { Op::Split { first: out, second: at as u32 + 1 } } else { Op::Split { first: at as u32 + 1, second: out } };
        let Some(max) = max else {
            let (begin, slot) = (self.push(Op::Done)?, self.slots as u32);
            self.slots += 1;
            self.push(Op::Save(slot))?;
            self.emit(body)?;
            self.push(Op::Again { slot, to: begin as u32 })?;
            self.ops[begin] = split(begin, self.here());
            return Ok(());
        };
        let mut splits = Vec::new();
        for _ in min..max {
            splits.push(self.push(Op::Done)?);
            self.emit(body)?;
        }
        for at in splits { self.ops[at] = split(at, self.here()) }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Backtrack {
    pattern: String,
    ops: Vec<Op>,
    slots: usize,
    names: Vec<Option<String>>,
    from: Begin,
    pub possessive: bool,
}

pub type Spans = Vec<Option<std::ops::Range<usize>>>;

impl Backtrack {
    pub fn new(pattern: &str, caseless: bool) -> Result<Backtrack, Invalid> {
        let bytes = crate::vars::bytes(pattern);
        let mut parser = Parser { p: &bytes, at: 0, flags: Flags { caseless, ..Flags::default() }, groups: 0, names: Vec::new(), depth: 0, possessive: false, same: false, quoted: false };
        let node = parser.alternatives(false)?;
        if parser.at < bytes.len() { return parser.err("unmatched closing parenthesis") }
        let Parser { groups, names: named, possessive, same, .. } = parser;
        let mut c = Compiler { ops: Vec::new(), groups, slots: (groups + 1) * 3, names: &named, work: 0 };
        c.emit(&node)?;
        c.push(Op::Done)?;
        let (ops, slots) = (c.ops, c.slots);
        let mut names = vec![None; groups + 1];
        for (name, group) in named { names[group] = Some(name) }
        Ok(Backtrack { pattern: pattern.to_string(), ops, slots, names, from: begins(&node, same), possessive })
    }

    pub fn as_str(&self) -> &str { &self.pattern }

    pub fn names(&self) -> &[Option<String>] { &self.names }

    pub fn find(&self, text: &[u8], steps: &Steps) -> Result<Option<Spans>, Exhausted> {
        if text.len() >= UNSET as usize { return Err(Exhausted) }
        let left = steps.left();
        let given = left.max(LEAST);
        let mut m = Matcher { ops: &self.ops, text, slots: vec![UNSET; self.slots], stack: Vec::new(), steps: given };
        let found = self.search(&mut m);
        steps.set(if found.is_err() { 0 } else { left.saturating_sub(given - m.steps) });
        found
    }

    fn search(&self, m: &mut Matcher) -> Result<Option<Spans>, Exhausted> {
        let text = m.text;
        for start in 0..=text.len() {
            match self.from {
                Begin::Text if start > 0 => break,
                Begin::Line if start > 0 && text[start - 1] != b'\n' => { m.spend(1)?; continue }
                _ => {}
            }
            m.slots[0] = start as u32;
            let Some(end) = m.run(0, start)? else { continue };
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
}

struct Matcher<'a> { ops: &'a [Op], text: &'a [u8], slots: Vec<u32>, stack: Vec<Frame>, steps: usize }

impl Matcher<'_> {
    fn spend(&mut self, n: usize) -> Result<(), Exhausted> {
        self.steps = self.steps.checked_sub(n).ok_or(Exhausted)?;
        Ok(())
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
        while self.stack.len() > base {
            match self.stack.pop()? {
                Frame::Restore { slot, old } => self.slots[slot as usize] = old,
                Frame::Branch { pc, pos } => return Some((pc as usize, pos as usize)),
                Frame::Shorter { pc, least, pos } => {
                    if pos > least { self.stack.push(Frame::Shorter { pc, least, pos: pos - 1 }) }
                    return Some((pc as usize, pos as usize));
                }
                Frame::Longer { pc, pos, left } => {
                    let Op::Run { set, .. } = &self.ops[pc as usize - 1] else { continue };
                    if left == 0 || !self.text.get(pos as usize).is_some_and(|c| has(set, *c)) { continue }
                    self.stack.push(Frame::Longer { pc, pos: pos + 1, left: left - 1 });
                    return Some((pc as usize, pos as usize + 1));
                }
            }
        }
        None
    }

    fn run(&mut self, mut pc: usize, mut pos: usize) -> Result<Option<usize>, Exhausted> {
        let (base, ops, text) = (self.stack.len(), self.ops, self.text);
        loop {
            self.spend(1)?;
            let next = match &ops[pc] {
                Op::Byte(b) => (text.get(pos) == Some(b)).then_some((pc + 1, pos + 1)),
                Op::Set(set) => text.get(pos).is_some_and(|c| has(set, *c)).then_some((pc + 1, pos + 1)),
                Op::Run { set, min, max, lazy } => {
                    let wanted = if *lazy { *min } else { *max };
                    let most = (text.len() - pos).min(wanted as usize);
                    let n = text[pos..pos + most].iter().take_while(|c| has(set, **c)).count();
                    self.spend(n / 4)?;
                    let (after, least) = (pc as u32 + 1, pos + *min as usize);
                    if n < *min as usize { None } else {
                        if *lazy { self.stack.push(Frame::Longer { pc: after, pos: least as u32, left: max - min }) }
                        else if pos + n > least { self.stack.push(Frame::Shorter { pc: after, least: least as u32, pos: (pos + n - 1) as u32 }) }
                        Some((pc + 1, pos + n))
                    }
                }
                Op::Split { first, second } => {
                    self.stack.push(Frame::Branch { pc: *second, pos: pos as u32 });
                    Some((*first as usize, pos))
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
                Op::Look { negative, end } => {
                    let before = self.stack.len();
                    let found = self.run(pc + 1, pos)?.is_some();
                    if *negative { self.back(before); }
                    (found != *negative).then_some((*end as usize, pos))
                }
                Op::Atomic(end) => self.run(pc + 1, pos)?.map(|pos| (*end as usize, pos)),
                Op::Done => {
                    let mut kept = base;
                    for i in base..self.stack.len() {
                        if matches!(self.stack[i], Frame::Restore { .. }) { self.stack.swap(kept, i); kept += 1; }
                    }
                    self.stack.truncate(kept);
                    return Ok(Some(pos));
                }
            };
            let Some(next) = next.or_else(|| self.back(base)) else { return Ok(None) };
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
                let expected = theirs.find(t.as_bytes()).map(|m| m.range());
                assert_eq!(ours.find(t.as_bytes(), &Steps::default()).unwrap().and_then(|s| s[0].clone()), expected, "{p} on {t}");
            }
        }
    }

    #[test]
    fn refuses_with_the_words_of_pcre2() {
        assert_eq!(refused("a("), "pcre2_compile() failed: missing closing parenthesis in \"a(\"");
        assert_eq!(refused("a)b"), "pcre2_compile() failed: unmatched closing parenthesis in \"a)b\" at \")b\"");
        assert_eq!(refused("*a"), "pcre2_compile() failed: quantifier does not follow a repeatable item in \"*a\" at \"*a\"");
        assert_eq!(refused("[a"), "pcre2_compile() failed: missing terminating ] for character class in \"[a\"");
        assert_eq!(refused("(a)\\2"), "pcre2_compile() failed: reference to non-existent subpattern in \"(a)\\2\"");
        assert!(refused("(?<=a+)b").contains("lookbehind assertion is not fixed length"));
        assert!(refused("(?:(?:(?:ab){999}){999}){999}").contains("regular expression is too large"));
        assert!(refused("(?:(?:(?:){9999}){9999}){9999}").contains("regular expression is too large"));
        assert!(refused(&"(".repeat(9999)).contains("parentheses are too deeply nested"));
        assert!(refused("\\p{L}(?!a)").contains("\\p is not supported by twinx"));
        for p in ["\\", "(?", "(?<", "(?<n", "[", "[[:", "[a-", "[\\", "\\x{", "\\g", "\\g{", "\\k", "\\c", "(?P", "(?i", "(?#", "a{2,1}", "a{99999}", "(*UTF8)a", "(?R)", "(?(1)a)", "\\g+", "\\g{-9}", "\\g0"] { assert!(Backtrack::new(p, false).is_err(), "{p}"); }
        for p in ["", "|", "()", "(?i)", "\\Q", "\\E", "a{", "a{,", "a{,2}", "(?#x)", "^*", "(?=a)*", "[]]", "[\\Q]\\E]"] { assert!(Backtrack::new(p, false).is_ok(), "{p}"); }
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
        assert_eq!(Backtrack::new("^(a+)+(?!b)$", false).unwrap().find(format!("{long}!").as_bytes(), &Steps::default()), Err(Exhausted));
        assert!(Backtrack::new("/\\.(?!well-known)", false).unwrap().find("/a".repeat(16000).as_bytes(), &Steps::default()).unwrap().is_none());
    }

    #[test]
    fn the_matches_of_a_request_share_the_steps() {
        let (steps, plain, bad) = (Steps::default(), Backtrack::new("/\\.(?!well-known)", false).unwrap(), Backtrack::new("^(a+)+(?!b)$", false).unwrap());
        assert!(plain.find(&b"/a".repeat(4000), &steps).unwrap().is_none());
        assert!((STEPS - 20_000..STEPS - 8000).contains(&steps.left()), "{}", steps.left());
        assert_eq!(bad.find(format!("{}!", "a".repeat(60)).as_bytes(), &steps), Err(Exhausted));
        assert_eq!(steps.left(), 0);
        assert!(plain.find(&b"/a".repeat(4000), &steps).unwrap().is_none() && plain.find(b"/.git", &steps).unwrap().is_some());
        assert_eq!(plain.find(&b"/a".repeat(16000), &steps), Err(Exhausted));
    }
}
