#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Broken;

const TABLE_SIZE: usize = 4096;

static STATIC: [(&str, &str); 61] = [
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
    (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""), ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""),
    ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""),
    ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
    ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
    ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
];
static HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];
struct Longer { len: u8, first: u32, limit: u32, at: usize }

static SHORT: [(u8, u8); 256] = short();
static LONG: ([Longer; 17], [u8; 256]) = long();

const fn short() -> [(u8, u8); 256] {
    let (mut table, mut c) = ([(0, u8::MAX); 256], 0);
    while c < 256 {
        let (code, len) = HUFFMAN[c];
        if len <= 8 {
            let (mut at, end) = ((code as usize) << (8 - len), (code as usize + 1) << (8 - len));
            while at < end { table[at] = (c as u8, len); at += 1; }
        }
        c += 1;
    }
    table
}

const fn long() -> ([Longer; 17], [u8; 256]) {
    let (mut lengths, mut octets) = ([const { Longer { len: 0, first: 0, limit: 0, at: 0 } }; 17], [0; 256]);
    let (mut len, mut i, mut at) = (9, 0, 0);
    while len <= 30 {
        let (mut first, mut count, mut c) = (u32::MAX, 0, 0);
        while c < 256 {
            if HUFFMAN[c].1 == len { count += 1; if HUFFMAN[c].0 < first { first = HUFFMAN[c].0; } }
            c += 1;
        }
        if count > 0 {
            c = 0;
            while c < 256 { if HUFFMAN[c].1 == len { octets[at + (HUFFMAN[c].0 - first) as usize] = c as u8; } c += 1; }
            lengths[i] = Longer { len, first, limit: (first + count) << (32 - len), at };
            (i, at) = (i + 1, at + count as usize);
        }
        len += 1;
    }
    assert!(i == lengths.len());
    (lengths, octets)
}

fn write_prefixed(out: &mut Vec<u8>, s: &[u8], lower: bool, (first, huffman, bits): (u8, u8, u8)) {
    let octet = |c: u8| if lower { c.to_ascii_lowercase() } else { c };
    let len = s.iter().map(|&c| usize::from(HUFFMAN[usize::from(octet(c))].1)).sum::<usize>().div_ceil(8);
    if len >= s.len() {
        write_integer(out, first, bits, s.len());
        return out.extend(s.iter().map(|&c| octet(c)));
    }
    write_integer(out, first | huffman, bits, len);
    out.reserve(len);
    let (mut acc, mut bits) = (0u64, 0);
    for &c in s {
        let (code, len) = HUFFMAN[usize::from(octet(c))];
        (acc, bits) = (acc << len | u64::from(code), bits + len);
        if bits >= 32 { bits -= 32; out.extend_from_slice(&((acc >> bits) as u32).to_be_bytes()); }
    }
    while bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    if bits > 0 { out.push((acc << (8 - bits)) as u8 | 0xff >> bits); }
}
fn unhuffman(mut src: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    out.resize(start + src.len() * 8 / 5, 0);
    let (room, mut n, mut acc, mut bits) = (&mut out[start..], 0, 0u64, 0u32);
    let whole = loop {
        if let Some(word) = src.first_chunk::<8>() {
            let taken = (63 - bits) / 8;
            acc |= u64::from_be_bytes(*word) >> bits;
            (bits, src) = (bits + 8 * taken, &src[taken as usize..]);
        } else {
            while bits <= 56 && let Some((&b, rest)) = src.split_first() { (acc, bits, src) = (acc | u64::from(b) << (56 - bits), bits + 8, rest); }
        }
        loop {
            let (octet, len) = SHORT[(acc >> 56) as usize];
            if u32::from(len) > bits { break }
            room[n] = octet;
            (n, acc, bits) = (n + 1, acc << len, bits - u32::from(len));
        }
        if bits < 30 && !src.is_empty() { continue }
        let next = (acc >> 32) as u32 | u32::MAX.checked_shr(bits).unwrap_or(0);
        let Some(of) = LONG.0.iter().find(|of| next < of.limit && u32::from(of.len) <= bits) else { break bits < 30 && next == u32::MAX };
        room[n] = LONG.1[of.at + ((next >> (32 - of.len)) - of.first) as usize];
        (n, acc, bits) = (n + 1, acc << of.len, bits - u32::from(of.len));
    };
    out.truncate(start + n);
    whole
}
fn write_integer(out: &mut Vec<u8>, first: u8, bits: u8, mut value: usize) {
    let prefix = (1 << bits) - 1;
    if value < prefix { out.push(first | value as u8); return }
    out.push(first | prefix as u8);
    value -= prefix;
    while value >= 128 { out.push(value as u8 | 0x80); value >>= 7; }
    out.push(value as u8);
}

pub fn write_string(out: &mut Vec<u8>, s: &[u8]) {
    write_prefixed(out, s, false, (0, 0x80, 7));
}

pub fn write_plain(out: &mut Vec<u8>, s: &[u8]) {
    write_integer(out, 0, 7, s.len());
    out.extend_from_slice(s);
}

fn integer(block: &mut &[u8], bits: u8) -> Result<usize, Broken> {
    let (&first, rest) = block.split_first().ok_or(Broken)?;
    let prefix = (1usize << bits) - 1;
    let mut value = usize::from(first) & prefix;
    *block = rest;
    if value < prefix {
        return Ok(value);
    }
    for shift in [0, 7, 14, 21] {
        let (&octet, rest) = block.split_first().ok_or(Broken)?;
        *block = rest;
        value += usize::from(octet & 0x7f) << shift;
        if octet < 128 {
            return Ok(value);
        }
    }
    Err(Broken)
}

fn string(block: &mut &[u8], out: &mut Vec<u8>) -> Result<(), Broken> {
    let huffman = block.first().ok_or(Broken)? & 0x80 != 0;
    let len = integer(block, 7)?;
    let (value, rest) = block.split_at_checked(len).ok_or(Broken)?;
    *block = rest;
    if huffman {
        return if unhuffman(value, out) { Ok(()) } else { Err(Broken) };
    }
    out.extend_from_slice(value);
    Ok(())
}

struct Entry {
    text: Box<[u8]>,
    name: usize,
}

pub struct Table {
    entries: std::collections::VecDeque<Entry>,
    used: usize,
    limit: usize,
    text: Vec<u8>,
}

impl Table {
    pub fn new() -> Self {
        Table { entries: std::collections::VecDeque::new(), used: 0, limit: TABLE_SIZE, text: Vec::new() }
    }

    fn get(&self, index: usize) -> Result<(&[u8], &[u8]), Broken> {
        if let Some((name, value)) = STATIC.get(index.wrapping_sub(1)) {
            return Ok((name.as_bytes(), value.as_bytes()));
        }
        let entry = self.entries.get(index.checked_sub(STATIC.len() + 1).ok_or(Broken)?).ok_or(Broken)?;
        Ok(entry.text.split_at(entry.name))
    }

    fn evict(&mut self, limit: usize) {
        while self.used > limit {
            let Some(entry) = self.entries.pop_back() else { return };
            self.used -= entry.text.len() + 32;
        }
    }

    pub fn decode(&mut self, mut block: &[u8], mut field: impl FnMut(&[u8], &[u8])) -> Result<(), Broken> {
        while let Some(&first) = block.first() {
            if first & 0x80 != 0 {
                let (name, value) = self.get(integer(&mut block, 7)?)?;
                field(name, value);
                continue;
            }
            if first & 0xe0 == 0x20 {
                let size = integer(&mut block, 5)?;
                if size > TABLE_SIZE {
                    return Err(Broken);
                }
                self.limit = size;
                self.evict(size);
                continue;
            }
            let kept = first & 0x40 != 0;
            let index = integer(&mut block, if kept { 6 } else { 4 })?;
            let mut text = std::mem::take(&mut self.text);
            text.clear();
            if index == 0 {
                string(&mut block, &mut text)?;
            } else {
                text.extend_from_slice(self.get(index)?.0);
            }
            let name = text.len();
            string(&mut block, &mut text)?;
            field(&text[..name], &text[name..]);
            if kept {
                let size = text.len() + 32;
                self.evict(self.limit.saturating_sub(size));
                if size <= self.limit {
                    self.used += size;
                    self.entries.push_front(Entry { text: text.as_slice().into(), name });
                }
            }
            self.text = text;
        }
        Ok(())
    }
}
