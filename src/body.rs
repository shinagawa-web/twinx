use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Came { More, Whole { followed: bool }, Malformed }

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Length, Connection,
    Start, Size, Extension, ExtensionLf, Data, AfterData, AfterDataLf,
    LastExtension, LastExtensionLf, Trailer, TrailerLf, TrailerHeader, TrailerHeaderLf,
    Fields, Whole, Malformed,
}

#[derive(Debug)]
pub struct Body { state: State, left: u64, followed: bool, fields: Option<Box<Fields>> }

const MAX: u64 = i64::MAX as u64;

impl Body {
    pub fn new(length: Option<u64>, chunked: bool) -> Body {
        let state = match length {
            _ if chunked => State::Start,
            Some(0) => State::Whole,
            Some(_) => State::Length,
            None => State::Connection,
        };
        Body { state, left: length.filter(|_| !chunked).unwrap_or(0), followed: false, fields: None }
    }

    pub fn keep_trailers(self, most: Option<usize>) -> Body {
        Body { fields: most.map(|most| Box::new(Fields { most, ..Fields::default() })), ..self }
    }

    pub fn trailers(&self) -> Vec<(String, String)> {
        let Some(fields) = self.fields.as_ref().filter(|_| self.state == State::Whole) else { return Vec::new() };
        let lines = crate::vars::text(&fields.kept);
        lines.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty() && !l.starts_with("HTTP/")).map(|l| l.split_once(':').unwrap_or((l, ""))).map(|(n, v)| (n.to_string(), v.trim_matches(' ').to_string())).collect()
    }

    pub fn malformed(&self) -> String {
        match self.fields.as_ref().and_then(|f| f.wrong) {
            Some((start, end, c)) => format!("upstream sent invalid trailer: \"{}\\x{c:02x}...\"", crate::vars::text(&self.fields.as_ref().unwrap().kept[start..end])),
            None if self.big_trailers() => "upstream sent too big trailers".to_string(),
            None => "upstream sent invalid chunked response".to_string(),
        }
    }

    fn big_trailers(&self) -> bool {
        self.state == State::Malformed && self.fields.as_ref().is_some_and(|f| f.wrong.is_none() && !f.kept.is_empty())
    }

    pub fn take(&mut self, piece: &[u8], data: &mut Vec<u8>) -> Came {
        let mut at = 0;
        while let Some(&c) = piece.get(at) {
            match self.state {
                State::Length | State::Data => {
                    let n = usize::try_from(self.left).unwrap_or(usize::MAX).min(piece.len() - at);
                    data.extend_from_slice(&piece[at..at + n]);
                    at += n;
                    self.left -= n as u64;
                    if self.left == 0 { self.state = if self.state == State::Length { State::Whole } else { State::AfterData }; }
                    continue;
                }
                State::Connection => { data.extend_from_slice(piece); break }
                State::Whole => { self.followed = true; break }
                State::Malformed => break,
                _ => {
                    self.state = self.next(c);
                }
            }
            at += 1;
        }
        match self.state {
            State::Whole => Came::Whole { followed: self.followed },
            State::Malformed => Came::Malformed,
            _ => Came::More,
        }
    }

    fn need(&self) -> Option<u64> {
        use State::*;
        Some(match self.state {
            Length => self.left,
            Connection | Malformed => return None,
            Start => 5,
            Size if self.left == 0 => 4,
            Size | Extension => 2 + self.left + 7,
            ExtensionLf => 1 + self.left + 7,
            Data => self.left + 7,
            AfterData => 7,
            AfterDataLf => 6,
            LastExtension | TrailerHeader => 4,
            LastExtensionLf | TrailerHeaderLf => 3,
            Trailer => 2,
            TrailerLf | Fields => 1,
            Whole => 0,
        })
    }

    fn due(&self) -> u64 {
        if self.state == State::Length { self.left } else { 0 }
    }

    fn passed(&mut self, n: u64) {
        self.left -= n;
        if self.left == 0 { self.state = State::Whole; }
    }

    pub fn cut(&self, failed: bool) -> bool {
        match self.state { State::Whole => false, State::Connection => failed, _ => true }
    }

    fn next(&mut self, c: u8) -> State {
        use State::*;
        let digit = (c as char).to_digit(16).map(u64::from);
        match (self.state, c) {
            (Start, _) => match digit { Some(n) => { self.left = n; Size } None => Malformed },
            (Size, _) if self.left > MAX / 16 => Malformed,
            (Size, _) if digit.is_some() => {
                self.left = self.left * 16 + digit.unwrap_or(0);
                if self.left > MAX - 9 { Malformed } else { Size }
            }
            (Size, b'\r') => if self.left == 0 { LastExtensionLf } else { ExtensionLf },
            (Size, b';' | b' ' | b'\t') => if self.left == 0 { LastExtension } else { Extension },
            (Extension, b'\r') => ExtensionLf,
            (ExtensionLf, b'\n') => Data,
            (AfterData, b'\r') => AfterDataLf,
            (AfterDataLf, b'\n') => Start,
            (LastExtension, b'\r') => LastExtensionLf,
            (LastExtensionLf, b'\n') if self.fields.is_some() => Fields,
            (Fields, _) => self.fields.as_mut().map_or(Malformed, |f| f.take(c)),
            (LastExtensionLf | TrailerHeaderLf, b'\n') => Trailer,
            (Trailer, b'\r') => TrailerLf,
            (TrailerLf, b'\n') => Whole,
            (TrailerHeader, b'\r') => TrailerHeaderLf,
            (Trailer | TrailerHeader, c) if c != b'\n' => TrailerHeader,
            (Extension | LastExtension, c) if c != b'\n' => self.state,
            _ => Malformed,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Field { #[default] Start, Name, Before, Value, After, Ignored, Lf, LastLf }

#[derive(Debug, Default)]
struct Fields { state: Field, most: usize, kept: Vec<u8>, start: usize, end: usize, wrong: Option<(usize, usize, u8)> }

impl Fields {
    fn take(&mut self, c: u8) -> State {
        use Field::*;
        let at = self.kept.len();
        self.kept.push(c);
        if self.state == Start { self.start = at; }
        let ends = match self.state { Start | Name | Before | Value => matches!(c, b'\r' | b'\n'), _ => false };
        if ends || self.state == Value && c == b' ' { self.end = at; }
        self.state = match (self.state, c) {
            (Start | LastLf, b'\n') => return State::Whole,
            (Start, b'\r') => LastLf,
            (Name | Before | Value | After | Ignored | Lf, b'\n') => Start,
            (Name | Before | Value | After | Lf, b'\r') => Lf,
            (Name, b':') => Before,
            (Name, b'/') if self.kept[self.start..at] == *b"HTTP" => Ignored,
            (Start, b':') | (Start | Name, ..=b' ' | 0x7f) | (Before | Value | After, 0) => {
                self.end = at;
                return self.refuse();
            }
            (Lf | LastLf, _) => return self.refuse(),
            (Start | Name, _) => Name,
            (Before, b' ') => Before,
            (Value | After, b' ') => After,
            (Before | Value | After, _) => Value,
            (Ignored, _) => Ignored,
        };
        if self.kept.len() >= self.most { State::Malformed } else { State::Fields }
    }

    fn refuse(&mut self) -> State {
        self.wrong = Some((self.start, self.end, self.kept[self.end]));
        State::Malformed
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Sizes { pub first: usize, pub count: usize, pub size: usize, pub busy: usize }

#[derive(Debug)]
pub struct Buffers {
    body: Body,
    pub data: Vec<u8>,
    pub ready: usize,
    any: bool,
    sizes: Option<Sizes>,
    free: VecDeque<usize>,
    room: usize,
    held: usize,
    more: usize,
    need: Option<u64>,
    full: VecDeque<(usize, usize)>,
    lent: Vec<usize>,
    came: Came,
    pub late: bool,
    window: Option<(usize, usize)>,
    sure: usize,
    bounded: bool,
}

impl Buffers {
    pub fn new(body: Body, any: bool, sizes: Option<Sizes>, head: usize, data: Vec<u8>) -> Buffers {
        let s = sizes.unwrap_or(Sizes { first: 0, count: 0, size: 0, busy: 0 });
        let came = if body.need() == Some(0) { Came::Whole { followed: false } } else { Came::More };
        let need = if any { Some(1) } else { body.need() };
        let mut buffers = Buffers { body, data, ready: 0, any, sizes, free: VecDeque::from([s.first]), room: s.first.saturating_sub(head), held: 0, more: s.count, need, full: VecDeque::new(), lent: Vec::new(), came, late: false, window: None, sure: 0, bounded: true };
        if sizes.is_some() && buffers.room == 0 { buffers.pass(); }
        buffers
    }

    pub fn only(&mut self, skip: usize, most: usize) {
        self.window = Some((skip, most));
    }

    fn cut_from(&mut self, at: usize) {
        let Some((skip, most)) = &mut self.window else { return };
        let skipped = (*skip).min(self.data.len() - at);
        self.data.drain(at..at + skipped);
        let passed = (*most).min(self.data.len() - at);
        self.data.truncate(at + passed);
        (*skip, *most) = (*skip - skipped, *most - passed);
    }

    pub fn came(&self) -> Came {
        self.came
    }

    pub fn trailers(&self) -> Vec<(String, String)> {
        self.body.trailers()
    }

    pub fn malformed(&self) -> String {
        self.body.malformed()
    }

    pub fn bad_trailer(&self) -> bool {
        self.big_trailers() || self.body.fields.as_ref().is_some_and(|f| f.wrong.is_some())
    }

    pub fn big_trailers(&self) -> bool {
        self.body.big_trailers()
    }

    pub fn cut(&self, failed: bool) -> bool {
        self.body.cut(failed)
    }

    pub fn room(&self) -> usize {
        let Some(s) = self.sizes else { return usize::MAX };
        self.free() + self.more.saturating_mul(s.size)
    }

    fn free(&self) -> usize {
        self.room + self.free.iter().skip(1).sum::<usize>()
    }

    pub fn at_once(&self) -> usize {
        match (self.sizes, self.free()) { (Some(s), 0) if self.more > 0 => s.size, (_, free) => free }
    }

    pub fn take(&mut self, mut piece: &[u8]) {
        while !piece.is_empty() {
            if self.came != Came::More {
                if let Came::Whole { .. } = self.came { self.came = self.body.take(piece, &mut self.data); }
                return;
            }
            if let Some(s) = self.sizes.filter(|_| self.room == 0) {
                self.more = self.more.saturating_sub(1);
                self.free.push_back(s.size);
                self.room = s.size.max(1);
            }
            let (part, rest) = piece.split_at(if self.sizes.is_some() { self.room.min(piece.len()) } else { piece.len() });
            let at = self.data.len();
            let came = self.body.take(part, &mut self.data);
            self.cut_from(at);
            piece = rest;
            self.held += part.len();
            self.room = self.room.saturating_sub(part.len());
            if let Came::Whole { .. } = came { self.came = came; self.let_go(); } else if self.room == 0 { self.pass(); }
        }
    }

    pub fn due(&self) -> u64 {
        self.body.due()
    }

    pub fn passed(&mut self, n: u64) {
        if n == 0 { return }
        self.body.passed(n);
        if self.body.state == State::Whole { self.came = Came::Whole { followed: false }; }
        self.look();
        let whole: usize = self.free.iter().sum();
        if self.sizes.is_none() || whole == 0 { return }
        let n = n as usize;
        if n < self.room {
            (self.held, self.room) = (self.held + n, self.room - n);
        } else {
            let mut left = (n - self.room) % whole;
            self.free.rotate_left(1);
            while left >= self.free[0] {
                left -= self.free[0];
                self.free.rotate_left(1);
            }
            (self.held, self.room) = (left, self.free[0] - left);
        }
        self.need = self.need.map(|need| need + self.held as u64);
    }

    pub fn lay_out(&mut self) {
        let Some(s) = self.sizes else { return };
        self.free.extend(std::iter::repeat_n(s.size, std::mem::take(&mut self.more)));
        if self.room == 0 { self.fill(); }
    }

    pub fn edge(&self, n: u64) -> u64 {
        let whole = self.free.iter().sum::<usize>() as u64;
        if self.sizes.is_none() || whole == 0 || n >= self.due() { return n }
        let Some(after) = n.checked_sub(self.room as u64) else { return 0 };
        let mut left = after % whole;
        for &size in self.free.iter().skip(1).chain(self.free.front()) {
            if left < size as u64 { break }
            left -= size as u64;
        }
        n - left
    }

    pub fn part_filled(&self) -> Option<usize> {
        (self.sizes.is_some() && self.held > 0).then_some(self.room)
    }

    pub fn hand_on(&mut self) {
        if self.held > 0 { self.pass(); }
    }

    pub fn pause(&mut self) {
        if self.held > 0 && self.need.is_some_and(|n| self.held as u64 >= n) { self.pass(); }
    }

    pub fn let_go(&mut self) {
        if self.came == Came::More { self.look(); }
        self.ready = self.data.len();
        self.full.clear();
    }

    pub fn stand(&mut self, (left, got): (usize, usize)) {
        let held = self.data.len() - self.ready;
        let fresh = held - self.sure;
        if fresh > 0 && (left == 0 || fresh > got || self.bounded && fresh == got) { (self.sure, self.bounded) = (held, left == 0); }
    }

    pub fn drop_held(&mut self, sure: bool) {
        self.ready = if sure && self.ready == 0 { self.sure } else { 0 };
        self.data.truncate(self.ready);
        self.full.clear();
    }

    pub fn part(&self, at_once: bool) -> usize {
        if at_once { self.ready } else { self.part_of(0) }
    }

    pub fn part_of(&self, at: usize) -> usize {
        let Some(s) = self.sizes.filter(|_| !self.full.is_empty()) else { return self.ready };
        let (mut busy, mut end) = (0, 0);
        for &(size, data) in &self.full {
            if busy > 0 && busy + size > s.busy {
                if end > at { break }
                busy = 0;
            }
            busy += size;
            end += data;
        }
        end
    }

    pub fn whole(&self, upto: usize) -> usize {
        self.full.iter().scan(0, |end, b| { *end += b.1; Some(*end) }).take_while(|&end| end <= upto).last().unwrap_or(0)
    }

    pub fn parts(&self, ends: &mut [usize]) -> usize {
        let Some(s) = self.sizes else { return 0 };
        let (mut busy, mut end, mut n) = (0, 0, 0);
        for &(size, data) in &self.full {
            if busy > 0 && busy + size > s.busy {
                n += 1;
                busy = 0;
            }
            if n == ends.len() { return n }
            busy += size;
            end += data;
            ends[n] = end;
        }
        n + usize::from(busy > 0)
    }

    pub fn written(&mut self, end: usize) {
        self.written_parts(&[end]);
    }

    pub fn written_parts(&mut self, ends: &[usize]) {
        let mut from = 0;
        for &end in ends {
            let n = self.leave(end - from);
            for (i, b) in self.full.drain(..n).enumerate() { self.free.insert(i + usize::from(self.held > 0), b.0); }
            from = end;
        }
        self.data.drain(..from);
        self.fill();
    }

    pub fn lend(&mut self, end: usize, to: &mut Vec<u8>) {
        let n = self.leave(end);
        self.lent.extend(self.full.drain(..n).map(|b| b.0));
        to.extend_from_slice(&self.data[end..]);
        std::mem::swap(&mut self.data, to);
        to.truncate(end);
    }

    pub fn returned(&mut self) {
        for (i, size) in self.lent.drain(..).enumerate() { self.free.insert(i + usize::from(self.held > 0), size); }
        self.fill();
    }

    pub fn for_file(&self, most: u64) -> (usize, usize) {
        let mut end = 0;
        let n = self.full.iter().take_while(|b| { end += b.1; end as u64 <= most }).count();
        (self.full.iter().take(n).map(|b| b.1).sum(), n)
    }

    pub fn in_file(&mut self, end: usize) {
        let n = self.leave(end);
        self.data.drain(..end);
        self.free.extend(self.full.drain(..n).map(|b| b.0));
        self.fill();
    }

    fn leave(&mut self, end: usize) -> usize {
        self.ready -= end;
        let mut left = end;
        self.full.iter().take_while(|b| { let is = b.1 <= left; left = left.saturating_sub(b.1); is }).count()
    }

    fn fill(&mut self) {
        if self.held == 0 { self.room = self.free.front().copied().unwrap_or(0); }
    }

    fn look(&mut self) {
        if self.body.state == State::Malformed { self.came = Came::Malformed; }
        if !self.any { self.need = self.body.need(); }
    }

    fn pass(&mut self) {
        self.look();
        (self.sure, self.bounded) = (0, false);
        let Some(s) = self.sizes else { self.ready = self.data.len(); return };
        let size = self.free.pop_front().unwrap_or(s.size);
        if self.data.len() > self.ready {
            self.full.push_back((size, self.data.len() - self.ready));
            self.ready = self.data.len();
        } else {
            self.free.push_back(size);
        }
        if self.free.is_empty() && self.more > 0 && !self.late {
            self.more -= 1;
            self.free.push_back(s.size);
        }
        (self.held, self.room) = (0, self.free.front().copied().unwrap_or(0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MORE: Came = Came::More;
    const WHOLE: Came = Came::Whole { followed: false };
    const FOLLOWED: Came = Came::Whole { followed: true };
    const MALFORMED: Came = Came::Malformed;

    fn taken<'a>(body: &mut Body, pieces: impl IntoIterator<Item = &'a [u8]>) -> (Vec<u8>, Came, [bool; 2]) {
        let mut data = Vec::new();
        let mut came = body.take(b"", &mut data);
        for piece in pieces { came = body.take(piece, &mut data); }
        (data, came, [body.cut(false), body.cut(true)])
    }

    fn same(after: &[u8], length: Option<u64>, chunked: bool) -> (Vec<u8>, Came, [bool; 2]) {
        let new = || Body::new(length, chunked);
        let one = taken(&mut new(), [after]);
        assert_eq!(taken(&mut new(), after.chunks(1)), one, "{}", after.escape_ascii());
        for at in 0..=after.len() { assert_eq!(taken(&mut new(), [&after[..at], &after[at..]]), one, "{} {at}", after.escape_ascii()); }
        one
    }

    fn chunked(after: &[u8]) -> (Vec<u8>, Came) {
        let (data, came, cut) = same(after, None, true);
        assert_eq!(cut, [!matches!(came, Came::Whole { .. }); 2], "{}", after.escape_ascii());
        (data, came)
    }

    #[test]
    fn data_of_chunks() {
        assert_eq!(chunked(b"3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n3\r\nzzz\r\n"), (b"abcde".to_vec(), FOLLOWED));
        assert_eq!(chunked(b"3\r\nabc\r\n2;x=y\nde\n0\r\n\r\n3\r\nzzz\r\n"), (b"abc".to_vec(), MALFORMED));
        assert_eq!(chunked(b"3\r\nabc\r\n2\r\nd"), (b"abcd".to_vec(), MORE));
        assert_eq!(chunked(b"3\r\nabc"), (b"abc".to_vec(), MORE));
        assert_eq!(chunked(b"3\r\nabcd\r\n"), (b"abc".to_vec(), MALFORMED));
        assert_eq!(chunked(b"x\r\n"), (Vec::new(), MALFORMED));
        assert_eq!(chunked(b"2\r\nab\r\n7ffffffffffffff\r\ncd\r\n"), (b"abcd\r\n".to_vec(), MORE));
        for size in ["800000000000000", "7fffffffffffffff", "8000000000000000", "fffffffffffffff0", "ffffffffffffffef", "ffffffffffffffff", "10000000000000000"] {
            for end in ["\n", "\r\n", ";x\r\n"] {
                assert_eq!(chunked(format!("{size}{end}ab\n0\n\n").as_bytes()), (Vec::new(), MALFORMED));
                assert_eq!(chunked(format!("2\r\nab\r\n{size}{end}cd\r\n0\r\n\r\n").as_bytes()), (b"ab".to_vec(), MALFORMED));
            }
        }
        for (size, came) in [("800000000000000", MORE), ("7ffffffffffffff6", MORE), ("7ffffffffffffff7", MALFORMED), ("7fffffffffffffff", MALFORMED), ("8000000000000000", MALFORMED)] {
            assert_eq!(chunked(size.as_bytes()), (Vec::new(), came), "{size}");
        }
        assert_eq!(chunked(b"00000000000000000000000002\r\nab\r\n00000000000000000000\r\n\r\n"), (b"ab".to_vec(), WHOLE));
    }

    #[test]
    fn no_chunked_body_panics() {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        let mut upto = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        const PARTS: [&[u8]; 28] = [
            b"0", b"1", b"2", b"A", b"f", b"10", b"ab", b"\r", b"\n", b"\r\n", b";", b";x=y", b" ", b"\t", b"+", b"-", b"zz", b"\0", b"\xff", "\u{e9}".as_bytes(),
            b"0\r\n\r\n", b"2\r\nab\r\n", b"X: 1\r\n", b"ffffffffffffffff", b"fffffffffffffff0", b"7fffffffffffffff", b"7ffffffffffffff", b"10000000000000000",
        ];
        const BODIES: [&[u8]; 4] = [b"2\r\nab\r\n0\r\n\r\n", b"A;x=y\r\n0123456789\r\n2\r\nab\r\n0\r\nX: 1\r\n\r\n", b"3\nabc\n0\n\n", b"2\r\nab\r\nffffffffffffffff\r\ncd\r\n0\r\n\r\n"];
        for i in 0..400_000 {
            let mut body = Vec::new();
            if i % 2 == 0 {
                for _ in 0..upto(12) { body.extend_from_slice(PARTS[upto(PARTS.len())]); }
            } else {
                body.extend_from_slice(BODIES[upto(BODIES.len())]);
                for _ in 0..upto(4) {
                    let from = upto(body.len() + 1);
                    let to = (from + upto(4)).min(body.len());
                    body.splice(from..to, PARTS[upto(PARTS.len())].iter().copied());
                }
                if upto(3) == 0 { body.truncate(upto(body.len() + 1)); }
            }
            let one = taken(&mut Body::new(None, true), [body.as_slice()]);
            assert!(one.0.len() <= body.len(), "{}", body.escape_ascii());
            let (mut pieces, mut rest) = (Vec::new(), body.as_slice());
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(upto(rest.len() + 1));
                pieces.push(piece);
                rest = after;
            }
            assert_eq!(taken(&mut Body::new(None, true), pieces.iter().copied()), one, "{pieces:?}");
        }
    }

    #[test]
    fn ends_of_answers() {
        let length: [(&[u8], u64, bool); 5] = [(b"ab", 2, true), (b"", 0, true), (b"a", 2, false), (b"abc", 2, false), (b"a", 0, false)];
        for (after, n, is) in length { assert_eq!(same(after, Some(n), false).1 == WHOLE, is, "{after:?} {n}"); }
        let cases: [(&[u8], bool); 25] = [
            (b"3\r\nabc\r\n0\r\n\r\n", true),
            (b"0\r\n\r\n", true),
            (b"A\r\n0123456789\r\n000\r\n\r\n", true),
            (b"3\r\nabc\r\n0\r\nX: 1\r\nY: 2\r\n\r\n", true),
            (b"3;x=y\r\nabc\r\n0;z\r\n\r\n", true),
            (b"0\r\n :\0 \x7f\r\n\r\n", true),
            (b"", false),
            (b"3\r\nab", false),
            (b"3\r\nabc", false),
            (b"3\r\nabc\r\n", false),
            (b"3\r\nabc\r\n0\r\n", false),
            (b"3\r\nabc\r\n0\r\n\r", false),
            (b"3\r\nabc\r\n0\r\nX: 1\r\n", false),
            (b"3\r\nabc\r\n0\r\n\r\nH", false),
            (b"0\r\n\r\n\r\n", false),
            (b"3\nabc\n0\nX: 1\n\n", false),
            (b"x\r\n\r\n", false),
            (b"\r\n\r\n", false),
            (b"3\r\nabcd\r\n0\r\n\r\n", false),
            (b"+1\r\na\r\n0\r\n\r\n", false),
            (b"-0\r\n\r\n", false),
            (b" 0\r\n\r\n", false),
            (b"0;\rx\r\n\r\n", false),
            (b"ffffffffffffffff\r\na\r\n0\r\n\r\n", false),
            (b"10000000000000000\r\na\r\n0\r\n\r\n", false),
        ];
        for (after, is) in cases { assert_eq!(chunked(after).1 == WHOLE, is, "{}", after.escape_ascii()); }
        for after in [&b""[..], b"ab", b"0\r\n\r\n"] { assert_eq!(same(after, None, false), (after.to_vec(), MORE, [false, true])); }
    }

    #[test]
    fn bodies_of_a_length() {
        for (after, data, came) in [(&b""[..], &b""[..], MORE), (b"a", b"a", MORE), (b"ab", b"ab", WHOLE), (b"abc", b"ab", FOLLOWED), (b"0\r\n", b"0\r", FOLLOWED)] {
            assert_eq!(same(after, Some(2), false), (data.to_vec(), came, [came == MORE; 2]), "{after:?}");
        }
        assert_eq!(same(b"", Some(0), false), (Vec::new(), WHOLE, [false; 2]));
        assert_eq!(same(b"a", Some(0), false), (Vec::new(), FOLLOWED, [false; 2]));
    }

    #[test]
    fn bodies_cut_off() {
        let cases: [(&[u8], &[u8], Came); 48] = [
            (b"", b"", MORE), (b"0", b"", MORE), (b"2", b"", MORE), (b"2\r", b"", MORE), (b"2;x=y", b"", MORE), (b"2 ", b"", MORE), (b"2 x\r\nab", b"ab", MORE), (b"2\tx\r\nab\r\n0 x\r\n\r\n", b"ab", WHOLE),
            (b"2\r\n", b"", MORE), (b"2\r\na", b"a", MORE), (b"2\r\nab", b"ab", MORE), (b"2\r\nab\r", b"ab", MORE),
            (b"2\r\nab\r\n", b"ab", MORE), (b"2\r\nab\r\n3", b"ab", MORE), (b"2\r\nab\r\n3;x\r\ncd", b"abcd", MORE), (b"A \r\n0123456789\r\n0", b"0123456789", MORE),
            (b"0\r\n", b"", MORE), (b"0\r\n\r", b"", MORE), (b"2\r\nab\r\n0\r\n", b"ab", MORE), (b"0\r\nX: 1", b"", MORE), (b"0\r\nX: 1\r\n", b"", MORE),
            (b"0\r\n\r\n", b"", WHOLE), (b"2\r\nab\r\n0\r\nX: 1\r\n\r\n", b"ab", WHOLE), (b"0\r\n\r\nab", b"", FOLLOWED),
            (b"zz", b"", MALFORMED), (b"\r", b"", MALFORMED), (b"2\r\nab\r\nzz\r\n", b"ab", MALFORMED), (b"2\r\nabc", b"ab", MALFORMED), (b"2\r\nab\rc", b"ab", MALFORMED), (b"2\rx", b"", MALFORMED), (b"+2\r\nab", b"", MALFORMED), (b" 2\r\nab", b"", MALFORMED), (b"2x\r\nab", b"", MALFORMED),
            (b"0\r\nX\r: 1", b"", MALFORMED), (b"7fffffffffffffff\r\nab", b"", MALFORMED), (b"10000000000000002\r\nab", b"", MALFORMED),
            (b"2\na", b"", MALFORMED), (b"2;x\na", b"", MALFORMED), (b"2\nab\n", b"", MALFORMED), (b"2\r\nab\n", b"ab", MALFORMED), (b"0\n\n", b"", MALFORMED), (b"0\n\r\n", b"", MALFORMED), (b"0;x\n\r\n", b"", MALFORMED),
            (b"0\r\nX: 1\n\r\n", b"", MALFORMED), (b"0\r\n\n", b"", MALFORMED), (b"0\r\nX: 1\r\n\n", b"", MALFORMED),
            (b"7ffffffffffffff\r\nab", b"ab", MORE), (b"800000000000000\r\nab", b"", MALFORMED),
        ];
        for (after, data, came) in cases { assert_eq!(chunked(after), (data.to_vec(), came), "{}", after.escape_ascii()); }
    }

    #[test]
    fn long_bodies_take_linear_time() {
        let chunk = [b"3e8\r\n".as_slice(), &[b'x'; 1000], b"\r\n"].concat();
        let mut sent = chunk.repeat((64 << 20) / chunk.len());
        sent.extend_from_slice(b"0\r\n\r\n");
        let started = std::time::Instant::now();
        let (data, came, _) = taken(&mut Body::new(None, true), sent.chunks(4096));
        assert_eq!((data.len(), came), (sent.len() / chunk.len() * 1000, WHOLE));
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert!(size_of::<Body>() <= 40);
    }

    #[test]
    fn what_bodies_need() {
        assert_eq!([Body::new(Some(9), false).need(), Body::new(Some(0), false).need(), Body::new(None, false).need()], [Some(9), Some(0), None]);
        let cases: [(&[u8], u64); 21] = [
            (b"", 5), (b"0", 4), (b"0\r", 3), (b"0\r\n", 2), (b"0\r\n\r", 1), (b"0\r\nX", 4), (b"0\r\nX\r", 3), (b"0\r\nX\r\n", 2), (b"0;x", 4), (b"0\r\n\r\n", 0),
            (b"a", 2 + 10 + 7), (b"a;x", 2 + 10 + 7), (b"a\r", 1 + 10 + 7), (b"a\r\n", 10 + 7), (b"a\r\n01234", 5 + 7), (b"a\r\n0123456789", 7), (b"a\r\n0123456789\r", 6), (b"a\r\n0123456789\r\n", 5),
            (b"a\r\n0123456789\r\n0", 4), (b"a\r\n0123456789\r\n1", 2 + 1 + 7), (b"64\r\n0123456789", 90 + 7),
        ];
        for (after, need) in cases {
            let mut body = Body::new(None, true);
            body.take(after, &mut Vec::new());
            assert_eq!(body.need(), Some(need), "{}", after.escape_ascii());
        }
    }

    const SIZES: Sizes = Sizes { first: 4096, count: 8, size: 4096, busy: 8192 };

    fn buffers(body: Body, sizes: Option<Sizes>, head: usize) -> Buffers {
        Buffers::new(body, false, sizes, head, Vec::new())
    }

    fn parts(b: &mut Buffers, piece: &[u8]) -> Vec<usize> {
        b.take(piece);
        b.pause();
        let mut parts = Vec::new();
        while b.ready > 0 {
            let end = b.part(false);
            parts.push(end);
            b.written(end);
        }
        parts
    }

    #[test]
    fn full_buffers_go_on() {
        let x = [b'x'; 60000];
        for length in [None, Some(60000)] {
            let mut b = buffers(Body::new(length, false), Some(SIZES), 96);
            assert_eq!((b.room(), parts(&mut b, &x[..3999]), b.room()), (4000 + 8 * 4096, vec![], 1 + 8 * 4096));
            assert_eq!((parts(&mut b, &x[..1]), b.room()), (vec![4000], 9 * 4096));
            assert_eq!((parts(&mut b, &x[..4095]), parts(&mut b, &x[..2])), (vec![], vec![4096]));
            assert_eq!(parts(&mut b, &x[..5 * 4096]), [8192, 8192, 4096]);
            b.take(&x[..4094]);
            assert_eq!((b.ready, b.data.len(), b.room()), (0, 4095, 8 * 4096 + 1));
            b.drop_held(false);
            assert!(b.data.is_empty());
        }
        let mut b = buffers(Body::new(Some(30000), false), Some(SIZES), 96);
        b.take(&x[..30000]);
        assert_eq!((b.came(), b.part(true)), (Came::Whole { followed: false }, 30000));
        let mut b = buffers(Body::new(None, false), Some(SIZES), 96);
        b.take(&x[..30000]);
        assert_eq!((b.came(), b.part(false), b.part(true)), (Came::More, 4000 + 4096, 4000 + 6 * 4096));
        b.let_go();
        assert_eq!((b.came(), b.part(false), b.cut(false), b.cut(true)), (Came::More, 30000, false, true));
        let mut b = buffers(Body::new(Some(10), false), Some(SIZES), 96);
        assert_eq!((parts(&mut b, &x[..5]), parts(&mut b, &x[..6]), b.came()), (vec![], vec![10], Came::Whole { followed: true }));
    }

    #[test]
    fn spliced_bytes_end_where_the_buffers_do() {
        let x = [b'x'; 60000];
        for sizes in [SIZES, Sizes { first: 4096, count: 3, size: 1000, busy: 8192 }] {
            for head in [96, 4000] {
                let mut taken = buffers(Body::new(Some(200_000), false), Some(sizes), head);
                taken.take(&x[..taken.room()]);
                let all = taken.ready;
                for n in [1, 95, 96, 3999, 4000, 4001, 5000, 6900, all - 1].into_iter().filter(|n| *n < all) {
                    let mut b = buffers(Body::new(Some(200_000), false), Some(sizes), head);
                    b.lay_out();
                    assert_eq!(b.edge(n as u64), taken.whole(n) as u64, "{head} {n}");
                    b.passed(n as u64);
                    assert_eq!((b.due(), b.edge((all - n) as u64)), (200_000 - n as u64, (all - n) as u64), "{head} {n}");
                    b.take(&x[..all - n]);
                    assert_eq!((b.ready, b.part_filled()), (all - n, None), "{head} {n}");
                }
            }
        }
        let mut b = buffers(Body::new(Some(5000), false), Some(SIZES), 96);
        b.lay_out();
        assert_eq!([3999, 4000, 4999, 5000].map(|n| b.edge(n)), [0, 4000, 4000, 5000]);
        b.passed(4500);
        b.take(&x[..400]);
        b.pause();
        assert_eq!((b.ready, b.came(), b.part_filled()), (0, Came::More, Some(4096 - 900)));
    }

    #[test]
    fn buffers_are_lent_and_written_to_files() {
        let x: Vec<u8> = (0..60000).map(|i| (i % 251) as u8).collect();
        let mut b = buffers(Body::new(None, false), Some(SIZES), 96);
        b.take(&x[..4000 + 8 * 4096]);
        assert_eq!((b.ready, b.room()), (4000 + 8 * 4096, 0));
        assert_eq!([0, 4000, 8095, 8096, 36767, 36768].map(|at| b.part_of(at)), [8096, 8096, 8096, 8096 + 8192, 36768, 36768]);
        assert_eq!([0, 3999, 4000, 8095, 8096, 40000].map(|at| b.whole(at)), [0, 0, 4000, 4000, 8096, 36768]);
        b.written(4000);
        assert_eq!((b.ready, b.room()), (8 * 4096, 4096));
        let mut lent = Vec::new();
        b.lend(4096, &mut lent);
        assert!(lent == x[4000..8096] && b.data == x[8096..36768] && b.room() == 4096);
        assert_eq!([0, 4095, 4096, 8192, 1 << 40].map(|most| b.for_file(most)), [(0, 0), (0, 0), (4096, 1), (8192, 2), (7 * 4096, 7)]);
        b.in_file(8192);
        assert!(b.data == x[16288..36768] && (b.ready, b.room()) == (5 * 4096, 3 * 4096));
        lent.clear();
        b.returned();
        assert_eq!(b.room(), 4 * 4096);
        b.take(&x[36768..36778]);
        assert_eq!((b.ready, b.room()), (5 * 4096, 4 * 4096 - 10));
        b.lend(b.ready, &mut lent);
        assert!(lent == x[16288..36768] && b.data == x[36768..36778] && b.ready == 0);
        b.returned();
        assert_eq!((b.room(), b.for_file(1 << 40)), (9 * 4096 - 10, (0, 0)));
        b.let_go();
        assert_eq!((b.ready, b.part(true), b.part(false)), (10, 10, 10));
        let mut b = buffers(Body::new(Some(60000), false), Some(SIZES), 96);
        b.take(&x[..9000]);
        lent.clear();
        b.lend(4000, &mut lent);
        b.drop_held(false);
        assert!(lent == x[..4000] && b.data.is_empty() && b.ready == 0 && b.cut(true));
        let mut b = buffers(Body::new(Some(60000), false), None, 96);
        b.take(&x[..9000]);
        lent.clear();
        assert_eq!((b.part_of(0), b.whole(9000), b.for_file(1 << 40)), (9000, 0, (0, 0)));
        b.lend(9000, &mut lent);
        assert!(lent == x[..9000] && b.ready == 0);
        b.returned();
        assert_eq!(b.room(), usize::MAX);
    }

    #[test]
    fn parts_written_together_are_those_written_one_by_one() {
        let x: Vec<u8> = (0..60000).map(|i| (i % 251) as u8).collect();
        for sizes in [SIZES, Sizes { first: 1000, count: 5, size: 300, busy: 700 }, Sizes { first: 200, count: 9, size: 1000, busy: 1000 }] {
            for came in [1, 103, 104, 105, 904, 1204, 1205, 2104, 5000, 9200] {
                for most in [1, 2, 3, 16] {
                    let [mut one, mut all] = [(); 2].map(|()| buffers(Body::new(None, false), Some(sizes), 96));
                    for from in [0, came, 2 * came] {
                        for b in [&mut one, &mut all] {
                            let n = b.room().min(came);
                            b.take(&x[from..from + n]);
                        }
                        let mut ends = [0; 16];
                        let n = all.parts(&mut ends[..most]);
                        let mut at = 0;
                        for &end in &ends[..n] {
                            assert_eq!(one.part(false), end - at);
                            one.written(end - at);
                            at = end;
                        }
                        assert!(n == most || one.ready == 0);
                        all.written_parts(&ends[..n]);
                        assert!(one.data == all.data);
                        assert_eq!((one.ready, one.held, one.room, &one.free, &one.full), (all.ready, all.held, all.room, &all.free, &all.full));
                    }
                }
            }
        }
    }

    #[test]
    fn new_buffers_are_taken_late_when_reading_is_paced() {
        for late in [false, true] {
            let mut b = buffers(Body::new(None, false), Some(Sizes { first: 100, count: 2, size: 200, busy: 8192 }), 40);
            b.late = late;
            assert_eq!((b.at_once(), b.room()), (60, 460));
            b.take(&[b'x'; 60]);
            assert_eq!((b.at_once(), b.room()), (200, 400));
            b.written(60);
            assert_eq!((b.at_once(), b.room()), if late { (100, 500) } else { (300, 500) });
            b.take(&[b'x'; 100]);
            b.take(&[b'x'; 200]);
            assert_eq!(b.at_once(), 200);
            b.take(&[b'x'; 200]);
            assert_eq!((b.at_once(), b.room(), b.ready), (0, 0, 500));
        }
    }

    #[test]
    fn buffers_are_used_again() {
        let x = [b'x'; 2000];
        for (first, count, size, piece, want) in [
            (2048, 4, 8192, 2000, [(0, 1980), (5, 8192), (6, 2048), (10, 8192), (11, 2048), (15, 8192), (16, 2048)].as_slice()),
            (8192, 9, 2048, 1000, &[(8, 8124), (10, 2048), (18, 8192)]),
        ] {
            let mut b = buffers(Body::new(None, false), Some(Sizes { first, count, size, busy: 8192 }), 68);
            let got: Vec<_> = (0..19).flat_map(|i| parts(&mut b, &x[..piece]).into_iter().map(move |n| (i, n))).collect();
            assert_eq!(got, want, "{first} {size}");
        }
        let mut b = buffers(Body::new(None, false), Some(Sizes { first: 100, count: 2, size: 100, busy: 200 }), 100);
        assert_eq!(parts(&mut b, &x[..950]), [200, 200, 200, 200, 100]);
        assert_eq!(b.data.len(), 50);
    }

    #[test]
    fn chunks_go_on_if_the_body_may_end_there() {
        let mut b = buffers(Body::new(None, true), Some(SIZES), 96);
        for (piece, want) in [
            (&b"5\r\nabcde\r\n"[..], &[5][..]), (b"3\r\n", &[]), (b"abc", &[3]), (b"\r\n", &[]), (b"2\r\nab", &[2]), (b"\r\n5\r\nab", &[2]),
            (b"cde\r\n", &[]), (b"5\r\nab", &[5]), (b"cde\r\n0\r\n", &[]),
        ] {
            assert_eq!(parts(&mut b, piece), want, "{}", piece.escape_ascii());
        }
        assert_eq!((parts(&mut b, b"\r\n"), b.came()), (vec![3], Came::Whole { followed: false }));
        let mut b = buffers(Body::new(None, true), Some(SIZES), 4090);
        assert_eq!((parts(&mut b, b"2000;x\r\n"), b.room()), (vec![], 4094 + 8 * 4096));
        assert_eq!(parts(&mut b, &[b'x'; 8190]), [8190]);
        for (piece, came) in [(&b"zz\r\n"[..], Came::More), (b"zz\r\nz", Came::Malformed), (b"2\r\nab\r\nzz", Came::Malformed)] {
            let mut b = buffers(Body::new(None, true), Some(SIZES), 96);
            b.take(piece);
            b.pause();
            assert_eq!(b.came(), came, "{}", piece.escape_ascii());
            b.let_go();
            assert_eq!(b.came(), Came::Malformed);
        }
        let mut b = Buffers::new(Body::new(Some(100), false), true, Some(SIZES), 96, Vec::new());
        assert_eq!((parts(&mut b, b"a"), parts(&mut b, b"bc")), (vec![1], vec![2]));
    }

    #[test]
    fn without_buffering_all_goes_on() {
        let mut b = buffers(Body::new(Some(20000), false), None, 96);
        assert_eq!((parts(&mut b, b"a"), parts(&mut b, &[b'x'; 10000]), b.came()), (vec![1], vec![10000], Came::More));
        assert_eq!((parts(&mut b, &[b'x'; 10000]), b.came()), (vec![9999], Came::Whole { followed: true }));
        let mut b = buffers(Body::new(None, true), None, 96);
        assert_eq!((parts(&mut b, b"5\r\na"), parts(&mut b, b"b"), b.came()), (vec![1], vec![1], Came::More));
        b.take(b"cde\r\nzz");
        assert_eq!(b.came(), Came::Malformed);
    }

    #[test]
    fn trailers_are_kept() {
        let mut body = Body::new(None, true).keep_trailers(Some(4096));
        assert_eq!(body.take(b"2\r\nab\r\n0\r\nX-A: b \r\nX-B:c", &mut Vec::new()), MORE);
        assert_eq!(body.trailers(), Vec::new());
        assert_eq!(body.take(b"\r\nbad\r\n\r\n", &mut Vec::new()), WHOLE);
        assert_eq!(body.trailers(), [("X-A", "b"), ("X-B", "c"), ("bad", "")].map(|(n, v)| (n.to_string(), v.to_string())));
        let mut body = Body::new(None, true);
        body.take(b"0\r\nX-A: b\r\n\r\n", &mut Vec::new());
        assert_eq!(body.trailers(), Vec::new());
        let mut body = Body::new(None, true).keep_trailers(Some(4096));
        let sized = |size: usize| [b"0\r\nX-A: ".as_slice(), &vec![b'a'; size - 9], b"\r\n\r\n"].concat();
        assert_eq!(body.take(&sized(4096), &mut Vec::new()), WHOLE);
        assert_eq!(body.trailers()[0].1.len(), 4096 - 9);
        let mut body = Body::new(None, true).keep_trailers(Some(4096));
        assert_eq!(body.take(&sized(4097), &mut Vec::new()), Came::Malformed);
        assert_eq!((body.malformed(), body.trailers()), ("upstream sent too big trailers".to_string(), Vec::new()));
    }

    #[test]
    fn trailers_are_refused_and_taken_as_nginx_does() {
        for (sent, wrong) in [
            ("X A: v", r"X\x20"), (" X: v", r"\x20"), ("X\x01A: v", r"X\x01"), ("X\x7fA: v", r"X\x7f"), ("X\0A: v", r"X\x00"), (": v", r"\x3a"),
            ("X-A:\0", r"X-A:\x00"), ("X-A: v\0", r"X-A: v\x00"), ("X-A: v \0", r"X-A: v \x00"), ("X-A: v\rw", r"X-A: v\x0d"), ("X-A: v  \rw", r"X-A: v\x20"), ("X-A\rw", r"X-A\x0d"), ("\rw", r"\x0d"),
        ] {
            let mut body = Body::new(None, true).keep_trailers(Some(4096));
            let sent = format!("0\r\nX-B: w\r\n{sent}\r\n\r\n");
            assert_eq!(sent.bytes().map(|c| body.take(&[c], &mut Vec::new())).last(), Some(Came::Malformed), "{sent:?}");
            assert_eq!((body.malformed(), body.trailers()), (format!("upstream sent invalid trailer: \"{wrong}...\""), Vec::new()));
        }
        let mut body = Body::new(None, true).keep_trailers(Some(4096));
        assert_eq!(body.take(b"0\r\nHTTP/1.1 200: OK\r\nX-A: \tv\x01 w \r\r\nHTTP: a\nX-B:\n\n", &mut Vec::new()), WHOLE);
        assert_eq!(body.trailers(), [("X-A", "\tv\x01 w"), ("HTTP", "a"), ("X-B", "")].map(|(n, v)| (n.to_string(), v.to_string())));
        let mut body = Body::new(None, true).keep_trailers(Some(4096));
        assert_eq!(body.take(b"zz", &mut Vec::new()), Came::Malformed);
        assert_eq!(body.malformed(), "upstream sent invalid chunked response");
        let mut body = Body::new(None, true).keep_trailers(Some(4096));
        body.take(&[b"0\r\nX-A: ".as_slice(), &vec![b'a'; 4096 - 6], b"\0"].concat(), &mut Vec::new());
        assert!(body.malformed().ends_with(r#"a\x00...""#));
    }
}
