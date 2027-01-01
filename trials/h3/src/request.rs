use crate::answer::What;
use crate::huffman::unhuffman;

const HEADERS: u64 = 1;
const PATH: u64 = 1;
const METHODS: std::ops::RangeInclusive<u64> = 15..=21;
const HEAD: u64 = 18;

pub struct Request {
    pub what: What,
    pub head_only: bool,
}

pub enum Parsed {
    Short,
    Bad,
    Request(Request),
}

fn varint(buf: &mut &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    let bytes = buf.split_off(..len)?;
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |v, &b| v << 8 | u64::from(b)))
}

fn integer(buf: &mut &[u8], bits: u32) -> Option<u64> {
    let mask = (1u64 << bits) - 1;
    let mut value = u64::from(*buf.split_off_first()?) & mask;
    if value < mask {
        return Some(value);
    }
    for shift in (0..56).step_by(7) {
        let b = *buf.split_off_first()?;
        value += u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn string(buf: &mut &[u8], bits: u32, out: &mut Vec<u8>) -> Option<()> {
    let coded = buf.first()? & 1 << bits != 0;
    let len = usize::try_from(integer(buf, bits)?).ok()?;
    let raw = buf.split_off(..len)?;
    out.clear();
    if coded {
        return unhuffman(raw, out).then_some(());
    }
    out.extend_from_slice(raw);
    Some(())
}

fn fields(mut buf: &[u8], name: &mut Vec<u8>, value: &mut Vec<u8>) -> Option<Request> {
    if integer(&mut buf, 8)? != 0 {
        return None;
    }
    integer(&mut buf, 7)?;
    let mut request = Request { what: What::Missing, head_only: false };
    while let Some(&first) = buf.first() {
        let (path, method);
        if first & 0x80 != 0 {
            if first & 0x40 == 0 {
                return None;
            }
            request.head_only |= integer(&mut buf, 6)? == HEAD;
            continue;
        } else if first & 0x40 != 0 {
            if first & 0x10 == 0 {
                return None;
            }
            let index = integer(&mut buf, 4)?;
            path = index == PATH;
            method = METHODS.contains(&index);
        } else if first & 0x20 != 0 {
            string(&mut buf, 3, name)?;
            path = name == b":path";
            method = name == b":method";
        } else {
            return None;
        }
        string(&mut buf, 7, value)?;
        if path {
            request.what = What::of(value.split(|&b| b == b'?').next().unwrap_or_default());
        } else if method {
            request.head_only = value == b"HEAD";
        }
    }
    Some(request)
}

pub fn parse(mut buf: &[u8], name: &mut Vec<u8>, value: &mut Vec<u8>) -> Parsed {
    loop {
        let (Some(kind), Some(len)) = (varint(&mut buf), varint(&mut buf)) else { return Parsed::Short };
        let Some(payload) = usize::try_from(len).ok().and_then(|len| buf.split_off(..len)) else { return Parsed::Short };
        if kind == HEADERS {
            return fields(payload, name, value).map_or(Parsed::Bad, Parsed::Request);
        }
    }
}
