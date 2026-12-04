#[derive(Debug)]
pub struct Matches {
    pairs: Vec<(Vec<u8>, usize)>,
    min: usize,
    shift: [u8; 256],
    index: [usize; 257],
}

impl Matches {
    /// Patterns, lowercase and not empty, each with the number `replace` gives its value by.
    pub fn new(mut pairs: Vec<(Vec<u8>, usize)>) -> Option<Matches> {
        let min = pairs.iter().map(|p| p.0.len()).min()?;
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
        Some(Matches { pairs, min, shift, index })
    }

    /// The body with each match replaced by `value` of its pattern's position, each pattern
    /// only once when `once`. A match the body ends in the middle of leaves the rest as it is.
    pub fn replace(&self, body: &[u8], once: bool, value: impl FnMut(usize) -> Vec<u8>) -> Vec<u8> {
        let (mut out, kept) = self.replace_in(body, once, &mut vec![false; self.pairs.len()], value);
        out.extend_from_slice(&body[kept..]);
        out
    }

    fn replace_in(&self, body: &[u8], once: bool, used: &mut [bool], mut value: impl FnMut(usize) -> Vec<u8>) -> (Vec<u8>, usize) {
        let (mut out, mut copied, mut offset) = (Vec::with_capacity(body.len()), 0, self.min - 1);
        let mut applied = used.iter().filter(|u| **u).count();
        'scan: while offset < body.len() && !(once && applied == self.pairs.len()) {
            let c = body[offset].to_ascii_lowercase() as usize;
            if self.shift[c] > 0 {
                offset += self.shift[c] as usize;
                continue;
            }
            let start = offset + 1 - self.min;
            for (i, (p, at)) in self.pairs.iter().enumerate().take(self.index[c + 1]).skip(self.index[c]) {
                if once && used[i] { continue; }
                let end = (start + p.len()).min(body.len());
                if !body[start..end].iter().zip(p).all(|(b, p)| b.to_ascii_lowercase() == *p) { continue; }
                if end - start < p.len() { break 'scan; }
                out.extend_from_slice(&body[copied..start]);
                out.extend(value(*at));
                (copied, offset, used[i]) = (end, offset + p.len(), true);
                applied += 1;
                continue 'scan;
            }
            offset += 1;
        }
        let begins = |at: usize| self.pairs.iter().zip(used.iter()).any(|((p, _), u)| !(once && *u) && p.len() > body.len() - at && body[at..].iter().zip(p).all(|(b, p)| b.to_ascii_lowercase() == *p));
        let kept = (copied..body.len()).find(|&at| begins(at)).unwrap_or(body.len());
        out.extend_from_slice(&body[copied..kept]);
        (out, kept)
    }
}

#[derive(Debug)]
pub struct Streaming { matches: Box<Matches>, values: Vec<Vec<u8>>, once: bool, used: Vec<bool>, held: Vec<u8> }

impl Streaming {
    pub fn new(matches: Box<Matches>, values: Vec<Vec<u8>>, once: bool) -> Streaming {
        let used = vec![false; matches.pairs.len()];
        Streaming { matches, values, once, used, held: Vec::new() }
    }

    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) {
        self.held.extend_from_slice(data);
        let (replaced, kept) = self.matches.replace_in(&self.held, self.once, &mut self.used, |i| self.values[i].clone());
        out.extend(replaced);
        self.held.drain(..kept);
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
}
