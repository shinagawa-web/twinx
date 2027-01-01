use memchr::memmem::Finder;

const WINDOW: usize = 16384;

#[derive(Debug)]
pub struct Matches {
    pairs: Vec<(Vec<u8>, usize)>,
    finder: Option<Finder<'static>>,
    min: usize,
    max: usize,
    shift: [u8; 256],
    index: [usize; 257],
}

impl Matches {
    pub fn new(mut pairs: Vec<(Vec<u8>, usize)>) -> Option<Matches> {
        let min = pairs.iter().map(|p| p.0.len()).min()?;
        let max = pairs.iter().map(|p| p.0.len()).max()?;
        let finder = (pairs.len() == 1).then(|| Finder::new(&pairs[0].0).into_owned());
        pairs.sort_by_key(|p| p.0[min - 1]);
        let mut shift = [min.min(255) as u8; 256];
        let mut index = [pairs.len(); 257];
        let mut ch = 0;
        for (i, (p, _)) in pairs.iter().enumerate() {
            for j in 0..min.min(255) {
                let c = p[min - 1 - j] as usize;
                shift[c] = shift[c].min(j as u8);
            }
            while ch <= p[min - 1] as usize {
                index[ch] = i;
                ch += 1;
            }
        }
        Some(Matches { pairs, finder, min, max, shift, index })
    }

    pub fn replace(&self, body: &[u8], once: bool, mut value: impl FnMut(usize) -> Vec<u8>) -> Vec<u8> {
        let (mut out, mut state) = (Vec::with_capacity(body.len()), State::new(self, once));
        let mut values = vec![None; self.pairs.iter().map(|p| p.1 + 1).max().unwrap_or(0)];
        let copied = self.scan(body, body.len(), &mut state, &mut out, |at, out| out.extend_from_slice(values[at].get_or_insert_with(|| value(at))));
        out.extend_from_slice(&body[copied..]);
        out
    }

    fn scan(&self, body: &[u8], limit: usize, state: &mut State, out: &mut Vec<u8>, value: impl FnMut(usize, &mut Vec<u8>)) -> usize {
        match &self.finder {
            Some(finder) => self.scan_one(finder, body, limit, state, out, value),
            None => self.scan_table(body, limit, state, out, value),
        }
    }

    fn scan_one(&self, finder: &Finder<'static>, body: &[u8], limit: usize, state: &mut State, out: &mut Vec<u8>, mut value: impl FnMut(usize, &mut Vec<u8>)) -> usize {
        let (len, at) = (self.min, self.pairs[0].1);
        let (mut from, mut copied) = (0, 0);
        while from < limit && from + len <= body.len() && !state.done() {
            let end = (from + WINDOW + len - 1).min(body.len());
            state.lower.clear();
            state.lower.extend(body[from..end].iter().map(u8::to_ascii_lowercase));
            for found in finder.find_iter(&state.lower) {
                let start = from + found;
                if start >= limit { break; }
                out.extend_from_slice(&body[copied..start]);
                value(at, out);
                copied = start + len;
                state.used[0] = true;
                if state.once { break; }
            }
            from = copied.max(end + 1 - len);
        }
        copied
    }

    fn scan_table(&self, body: &[u8], limit: usize, state: &mut State, out: &mut Vec<u8>, mut value: impl FnMut(usize, &mut Vec<u8>)) -> usize {
        let (mut copied, mut offset) = (0, self.min - 1);
        'scan: while offset < body.len() && offset + 1 - self.min < limit && !state.done() {
            let c = body[offset].to_ascii_lowercase() as usize;
            if self.shift[c] > 0 {
                offset += self.shift[c] as usize;
                continue;
            }
            let start = offset + 1 - self.min;
            for (i, (p, at)) in self.pairs.iter().enumerate().take(self.index[c + 1]).skip(self.index[c]) {
                if state.once && state.used[i] { continue; }
                let end = (start + p.len()).min(body.len());
                if !body[start..end].iter().zip(p).all(|(b, p)| b.to_ascii_lowercase() == *p) { continue; }
                if end - start < p.len() { break 'scan; }
                out.extend_from_slice(&body[copied..start]);
                value(*at, out);
                (copied, offset, state.used[i]) = (end, offset + p.len(), true);
                continue 'scan;
            }
            offset += 1;
        }
        copied
    }

    fn kept(&self, body: &[u8], copied: usize, state: &State) -> usize {
        let begins = |at: usize| self.pairs.iter().zip(&state.used).any(|((p, _), used)| !(state.once && *used) && p.len() > body.len() - at && body[at..].iter().zip(p).all(|(b, p)| b.to_ascii_lowercase() == *p));
        (copied.max((body.len() + 1).saturating_sub(self.max))..body.len()).find(|&at| begins(at)).unwrap_or(body.len())
    }
}

#[derive(Debug)]
struct State { once: bool, used: Vec<bool>, lower: Vec<u8> }

impl State {
    fn new(matches: &Matches, once: bool) -> State {
        State { once, used: vec![false; matches.pairs.len()], lower: Vec::new() }
    }

    fn done(&self) -> bool {
        self.once && self.used.iter().all(|used| *used)
    }
}

#[derive(Debug)]
pub struct Streaming { matches: Box<Matches>, values: Vec<Vec<u8>>, state: State, held: Vec<u8> }

impl Streaming {
    pub fn new(matches: Box<Matches>, values: Vec<Vec<u8>>, once: bool) -> Streaming {
        let state = State::new(&matches, once);
        Streaming { matches, values, state, held: Vec::new() }
    }

    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) {
        let Streaming { matches, values, state, held } = self;
        let value = |at: usize, out: &mut Vec<u8>| out.extend_from_slice(&values[at]);
        out.reserve(held.len() + data.len());
        let mut from = 0;
        if !held.is_empty() {
            let (before, joined) = (held.len(), data.len().min(matches.max - 1));
            held.extend_from_slice(&data[..joined]);
            if joined == data.len() {
                let copied = matches.scan(held, held.len(), state, out, value);
                let kept = matches.kept(held, copied, state);
                out.extend_from_slice(&held[copied..kept]);
                held.drain(..kept);
                return;
            }
            let copied = matches.scan(held, before, state, out, value);
            out.extend_from_slice(&held[copied.min(before)..before]);
            from = copied.saturating_sub(before);
            held.clear();
        }
        let data = &data[from..];
        let copied = matches.scan(data, data.len(), state, out, value);
        let kept = matches.kept(data, copied, state);
        out.extend_from_slice(&data[copied..kept]);
        held.extend_from_slice(&data[kept..]);
    }

    pub fn end(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.held);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replaced(patterns: &[&str], body: &str, once: bool) -> String {
        let m = Matches::new(patterns.iter().enumerate().map(|(i, p)| (p.as_bytes().to_vec(), i)).collect()).unwrap();
        String::from_utf8(m.replace(body.as_bytes(), once, |i| format!("<{i}>").into_bytes())).unwrap()
    }

    #[test]
    fn replaces_without_regard_to_case() {
        assert_eq!(replaced(&["foo"], "xFoOyfoo", false), "x<0>y<0>");
        assert_eq!(replaced(&["foo"], "xFoOyfoo", true), "x<0>yfoo");
        assert_eq!(replaced(&["aa"], "aaa", false), "<0>a");
    }

    #[test]
    fn takes_the_first_pattern_that_matches_by_the_table_order() {
        assert_eq!(replaced(&["ab", "abc"], "abcab", false), "<0>c<0>");
        assert_eq!(replaced(&["abc", "b"], "abcb", false), "<0><1>");
        assert_eq!(replaced(&["bc", "xb"], "abcxb", false), "a<0><1>");
        assert_eq!(replaced(&["foo", "bar"], "barfoobar", true), "<1><0>bar");
    }

    #[test]
    fn leaves_a_match_cut_by_the_end() {
        assert_eq!(replaced(&["xy", "abcd"], "abcxyab", false), "abc<0>ab");
        assert_eq!(replaced(&["abcd"], "zabc", false), "zabc");
    }

    #[test]
    fn streaming_holds_back_only_what_may_begin_a_match() {
        let m = Matches::new(vec![(b"za".to_vec(), 0), (b"abc".to_vec(), 1)]).unwrap();
        let mut s = Streaming::new(Box::new(m), vec![b"<0>".to_vec(), b"<1>".to_vec()], false);
        let mut out = Vec::new();
        s.push(b"xyz", &mut out);
        assert_eq!(out, b"xy");
        s.push(b"aXab", &mut out);
        assert_eq!(out, b"xy<0>X");
        s.push(b"cab", &mut out);
        assert_eq!(out, b"xy<0>X<1>");
        s.end(&mut out);
        assert_eq!(out, b"xy<0>X<1>ab");
        let m = Matches::new(vec![(b"ab".to_vec(), 0)]).unwrap();
        let mut s = Streaming::new(Box::new(m), vec![b"!".to_vec()], true);
        let mut out = Vec::new();
        s.push(b"xyz", &mut out);
        s.push(b"aba", &mut out);
        assert_eq!(out, b"xyz!a");
    }

    fn plain(pairs: &[(Vec<u8>, usize)], body: &[u8], once: bool) -> Vec<u8> {
        let (mut out, mut at, mut used) = (Vec::new(), 0, vec![false; pairs.len()]);
        'scan: while at < body.len() {
            for (p, i) in pairs {
                if once && used[*i] { continue; }
                let rest = body[at..].to_ascii_lowercase();
                if rest.len() < p.len() && p.starts_with(&rest) { break 'scan; }
                if rest.starts_with(p) {
                    out.extend(format!("<{i}>").into_bytes());
                    (at, used[*i]) = (at + p.len(), true);
                    continue 'scan;
                }
            }
            out.push(body[at]);
            at += 1;
        }
        out.extend_from_slice(&body[at..]);
        out
    }

    #[test]
    fn gives_the_same_as_a_plain_scan_for_every_way_to_cut_the_body() {
        let mut seed = 1u32;
        let mut next = |n: usize| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 16) as usize % n
        };
        for round in 0..4000 {
            let pairs: Vec<_> = (0..1 + next(3)).map(|i| ((0..1 + next(4)).map(|_| b"ab"[next(2)]).collect::<Vec<u8>>(), i)).collect();
            let body: Vec<u8> = (0..next(24)).map(|_| b"aAbBc"[next(5)]).collect();
            let once = round % 2 == 0;
            let want = plain(&pairs, &body, once);
            let new = || Matches::new(pairs.clone()).unwrap();
            assert_eq!(new().replace(&body, once, |i| format!("<{i}>").into_bytes()), want, "{pairs:?} {body:?} {once}");
            let values = (0..pairs.len()).map(|i| format!("<{i}>").into_bytes()).collect();
            let (mut s, mut out, mut rest) = (Streaming::new(Box::new(new()), values, once), Vec::new(), &body[..]);
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(next(rest.len() + 1));
                s.push(piece, &mut out);
                rest = after;
            }
            s.end(&mut out);
            assert_eq!(out, want, "{pairs:?} {body:?} {once}");
        }
    }

    #[test]
    fn finds_a_match_on_the_edge_of_a_window() {
        for start in WINDOW - 8..WINDOW + 3 {
            let mut body = vec![b'n'; 2 * WINDOW + 9];
            body[start..start + 6].copy_from_slice(b"NeedlE");
            let m = Matches::new(vec![(b"needle".to_vec(), 0)]).unwrap();
            let want = [&body[..start], b"!", &body[start + 6..]].concat();
            assert!(m.replace(&body, false, |_| b"!".to_vec()) == want, "{start}");
        }
    }

    #[test]
    fn asks_for_a_value_once() {
        let m = Matches::new(vec![(b"a".to_vec(), 0), (b"b".to_vec(), 1)]).unwrap();
        let mut asked = Vec::new();
        assert_eq!(m.replace(b"abab", false, |i| { asked.push(i); vec![b'0' + i as u8] }), b"0101");
        assert_eq!(asked, [0, 1]);
    }

    #[test]
    fn streams_the_same_as_a_plain_scan_over_windows() {
        let long = [vec![b'l'; 299], b"m".to_vec()].concat();
        let (mut body, mut at) = (vec![b'.'; 3 * WINDOW], 0);
        for gap in (1..).take_while(|gap| gap * 300 < 2 * WINDOW) {
            at += gap;
            if at + 300 > body.len() { break; }
            let word: &[u8] = if gap % 3 == 0 { &long } else { b"NeedlE" };
            body[at..at + word.len()].copy_from_slice(word);
            at += word.len();
        }
        for start in [WINDOW - 6, WINDOW, 2 * WINDOW - 3] { body[start..start + 12].copy_from_slice(b"needleNEEDLE"); }
        std::thread::scope(|scope| for patterns in [vec![b"needle".to_vec()], vec![long.clone()], vec![b"needle".to_vec(), long.clone()], vec![b"needle".to_vec(), b"lm".to_vec()]] {
            let pairs: Vec<_> = patterns.into_iter().enumerate().map(|(i, p)| (p, i)).collect();
            for once in [false, true] {
                let (pairs, body) = (pairs.clone(), &body);
                scope.spawn(move || {
                    let want = plain(&pairs, body, once);
                    for size in [1, 5, 299, 300, 4096, WINDOW + 1, body.len()] {
                        let values = (0..pairs.len()).map(|i| format!("<{i}>").into_bytes()).collect();
                        let (mut s, mut out) = (Streaming::new(Box::new(Matches::new(pairs.clone()).unwrap()), values, once), Vec::new());
                        for piece in body.chunks(size) { s.push(piece, &mut out); }
                        s.end(&mut out);
                        assert!(out == want, "{} patterns, once {once}, pieces of {size}", pairs.len());
                    }
                });
            }
        });
    }

    #[test]
    fn an_empty_value_takes_the_match_away() {
        for patterns in [&[b"ab".to_vec()][..], &[b"ab".to_vec(), b"xyz".to_vec()]] {
            let new = || Matches::new(patterns.iter().cloned().zip(0..).collect()).unwrap();
            assert_eq!(new().replace(b"1aB2Ab3", false, |_| Vec::new()), b"123");
            let (mut s, mut out) = (Streaming::new(Box::new(new()), vec![Vec::new(); 2], false), Vec::new());
            for piece in [&b"1a"[..], b"B2", b"A", b"b3"] { s.push(piece, &mut out); }
            s.end(&mut out);
            assert_eq!(out, b"123");
        }
    }
}
