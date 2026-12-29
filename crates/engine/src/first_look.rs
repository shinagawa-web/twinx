use regex_syntax::ParserBuilder;
use regex_syntax::hir::literal::{ExtractKind, Extractor, Seq};
use regex_syntax::hir::{Class, Hir, HirKind, Look};

#[derive(Debug, Default)]
struct Node {
    ends: u64,
    next: Vec<(u8, u32)>,
}

#[derive(Debug, Default)]
struct Trie(Vec<Node>);

impl Trie {
    fn add(&mut self, literal: impl Iterator<Item = u8>, mark: u64) {
        if self.0.is_empty() { self.0.push(Node::default()) }
        let mut at = 0;
        for c in literal.map(|c| c.to_ascii_lowercase()) {
            at = match self.0[at].next.iter().find(|n| n.0 == c) {
                Some(&(_, next)) => next as usize,
                None => {
                    let next = self.0.len();
                    self.0[at].next.push((c, next as u32));
                    self.0.push(Node::default());
                    next
                }
            };
        }
        self.0[at].ends |= mark;
    }

    fn walk(&self, subject: impl Iterator<Item = u8>) -> u64 {
        let Some(mut node) = self.0.first() else { return 0 };
        let mut found = node.ends;
        for c in subject {
            let c = c.to_ascii_lowercase();
            let Some(&(_, next)) = node.next.iter().find(|n| n.0 == c) else { break };
            node = &self.0[next as usize];
            found |= node.ends;
        }
        found
    }
}

#[derive(Debug, Default)]
struct Group {
    unjudged: u64,
    starts: Trie,
    ends: Trie,
}

#[derive(Debug, Default)]
pub struct FirstLook(Vec<Group>);

enum Needed { Start(Seq), End(Seq) }

fn letter(class: &Class) -> Option<u8> {
    let Class::Bytes(class) = class else { return None };
    let [upper, lower] = class.ranges() else { return None };
    let one = upper.start() == upper.end() && lower.start() == lower.end();
    (one && upper.start().is_ascii_uppercase() && upper.start().to_ascii_lowercase() == lower.start()).then_some(lower.start())
}

fn folded(hir: &Hir) -> Hir {
    match hir.kind() {
        HirKind::Class(class) => letter(class).map_or_else(|| hir.clone(), |c| Hir::literal([c])),
        HirKind::Repetition(r) => Hir::repetition(r.with(folded(&r.sub))),
        HirKind::Capture(c) => folded(&c.sub),
        HirKind::Concat(parts) => Hir::concat(parts.iter().map(folded).collect()),
        HirKind::Alternation(parts) => Hir::alternation(parts.iter().map(folded).collect()),
        HirKind::Empty | HirKind::Literal(_) | HirKind::Look(_) => hir.clone(),
    }
}

fn needed(pattern: &str) -> Option<Needed> {
    let hir = folded(&ParserBuilder::new().utf8(false).build().parse(pattern).ok()?);
    let literals = |kind, anchored: bool| {
        let seq = anchored.then(|| Extractor::new().kind(kind).extract(&hir))?;
        let shortest = seq.min_literal_len().filter(|&n| n > 0)?;
        Some((shortest, seq))
    };
    let start = literals(ExtractKind::Prefix, hir.properties().look_set_prefix().contains(Look::Start));
    let end = literals(ExtractKind::Suffix, hir.properties().look_set_suffix().contains(Look::End));
    match (start, end) {
        (Some(start), Some(end)) if end.0 > start.0 => Some(Needed::End(end.1)),
        (Some(start), _) => Some(Needed::Start(start.1)),
        (None, end) => end.map(|end| Needed::End(end.1)),
    }
}

impl FirstLook {
    pub fn new<'p>(patterns: impl Iterator<Item = Option<&'p str>>) -> FirstLook {
        let mut groups: Vec<Group> = Vec::new();
        for (i, pattern) in patterns.enumerate() {
            if i % 64 == 0 { groups.push(Group::default()) }
            let (group, mark) = (&mut groups[i / 64], 1 << (i % 64));
            match pattern.and_then(needed) {
                Some(Needed::Start(seq)) => seq.literals().unwrap_or_default().iter().for_each(|l| group.starts.add(l.as_bytes().iter().copied(), mark)),
                Some(Needed::End(seq)) => seq.literals().unwrap_or_default().iter().for_each(|l| group.ends.add(l.as_bytes().iter().rev().copied(), mark)),
                None => group.unjudged |= mark,
            }
        }
        FirstLook(groups)
    }

    pub fn left<'s>(&'s self, subject: &'s [u8]) -> impl Iterator<Item = usize> + 's {
        self.0.iter().enumerate().flat_map(move |(at, group)| {
            let mut left = group.unjudged | group.starts.walk(subject.iter().copied()) | group.ends.walk(subject.iter().rev().copied());
            std::iter::from_fn(move || {
                let i = left.trailing_zeros() as usize;
                left &= left.wrapping_sub(1);
                (i < 64).then_some(at * 64 + i)
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern::{BytesRegex, bytes_regex};

    const PATTERNS: [&str; 34] = [
        "^/a/", "^/a", "\\.php$", "\\.(gif|jpe?g)$", "^/(b|a)/.*\\.php$", "/x/", "^/A/b$", "^$", "$", "^", "a|^/b", "(^/a|^/b)c", "^/a?b", "^/[a-c]/", "^/(?i)a/", "(?m)^/a", "(?m)a$",
        "/(?!a)", "^/(a+)\\1", "^/a++b", "^(?:/a|b)$", "x*$", "^\\Q/a.\\E", "\\Ab", "a\\z", "a\\Z", "^/\\xe9", "^/\u{e9}", "[^a]$", "^[^/]", "\\bb$", "^/a{2,3}$", "(?:a$|^/b)", "^(?=/a)/a",
    ];

    fn subjects() -> Vec<Vec<u8>> {
        let parts: [&[u8]; 16] = [b"", b"/", b"a", b"A", b"b", b"/a/", b"/b/", b"/x/", b".php", b".PHP", b".gif", b".jpg", b"\n", b"\xe9", "\u{e9}".as_bytes(), b"c"];
        let mut out = Vec::new();
        for a in parts { for b in parts { for c in parts { out.push([a, b, c].concat()) } } }
        out
    }

    fn look(all: &[BytesRegex]) -> FirstLook {
        FirstLook::new(all.iter().map(BytesRegex::plain_pattern))
    }

    #[test]
    fn no_pattern_that_matches_is_ruled_out_and_the_order_is_kept() {
        for caseless in [false, true] {
            let all: Vec<BytesRegex> = PATTERNS.iter().cycle().take(150).map(|p| bytes_regex(p, caseless).unwrap()).collect();
            let look = look(&all);
            for s in subjects() {
                let left: Vec<usize> = look.left(&s).collect();
                assert!(left.is_sorted_by(|a, b| a < b), "{left:?}");
                for (i, re) in all.iter().enumerate() {
                    assert!(left.contains(&i) || !re.is_match(&s, &Default::default()).unwrap(), "{} on {:?}", PATTERNS[i % PATTERNS.len()], s.escape_ascii().to_string());
                }
            }
        }
    }

    #[test]
    fn most_patterns_are_ruled_out_at_once() {
        let left = |patterns: &[String], caseless: bool, s: &str| {
            let all: Vec<BytesRegex> = patterns.iter().map(|p| bytes_regex(p, caseless).unwrap()).collect();
            look(&all).left(s.as_bytes()).collect::<Vec<_>>()
        };
        let locations: Vec<String> = (0..200).map(|i| format!("^/r{i}/")).collect();
        assert_eq!(left(&locations, false, "/r149/x"), [149]);
        assert_eq!(left(&locations, false, "/x"), [0; 0]);
        let names: Vec<String> = (0..50).map(|i| format!("^a{i}\\.r\\.test$")).collect();
        assert_eq!(left(&names, true, "A49.r.test"), [49]);
        let names: Vec<String> = (0..99).map(|i| format!("^(www\\.)?customer-of-ours-{i}\\.example$")).collect();
        assert_eq!(left(&names, true, "WWW.customer-OF-ours-7.example"), [7]);
        let ends = ["\\.php$", "\\.(gif|jpg)$", "/(?!a)", "x"].map(String::from);
        assert_eq!(left(&ends, true, "/a.JPG"), [1, 2, 3]);
        assert_eq!(left(&ends, false, "/a.php\n"), [0, 2, 3]);
    }
}
