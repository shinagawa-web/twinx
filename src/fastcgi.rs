const BEGIN_REQUEST: u8 = 1;
pub const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
pub const STDOUT: u8 = 6;
pub const STDERR: u8 = 7;
const RESPONDER: u8 = 1;

pub(crate) fn record(kind: u8, content: &[u8], out: &mut Vec<u8>) {
    let pad = (8 - content.len() % 8) % 8;
    out.extend_from_slice(&[1, kind, 0, 1, (content.len() >> 8) as u8, content.len() as u8, pad as u8, 0]);
    out.extend_from_slice(content);
    out.resize(out.len() + pad, 0);
}

fn length(n: usize, out: &mut Vec<u8>) {
    if n < 128 { out.push(n as u8) } else { out.extend_from_slice(&(n as u32 | 0x8000_0000).to_be_bytes()) }
}

pub fn request(params: &[(String, Vec<u8>)], body: &[u8], (keep, ended): (bool, bool)) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 256);
    record(BEGIN_REQUEST, &[0, RESPONDER, u8::from(keep), 0, 0, 0, 0, 0], &mut out);
    let mut pairs = Vec::new();
    for (name, value) in params {
        length(name.len(), &mut pairs);
        length(value.len(), &mut pairs);
        pairs.extend_from_slice(name.as_bytes());
        pairs.extend_from_slice(value);
    }
    pairs.chunks(32768).for_each(|c| record(PARAMS, c, &mut out));
    record(PARAMS, &[], &mut out);
    stdin(body, ended, &mut out);
    out
}

pub fn stdin(body: &[u8], ended: bool, out: &mut Vec<u8>) {
    body.chunks(32768).for_each(|c| record(STDIN, c, out));
    if ended { record(STDIN, &[], out) }
}

pub type Record = (u8, std::ops::Range<usize>, usize);

#[derive(Debug, Clone, PartialEq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(&self.0) }
}

impl std::error::Error for Invalid {}

impl Invalid {
    pub fn is(e: &std::io::Error) -> bool { e.get_ref().is_some_and(|e| e.is::<Invalid>()) }
}

pub fn next(buf: &[u8]) -> Result<Option<Record>, Invalid> {
    let why = match *buf {
        [version, ..] if version != 1 => format!("unsupported FastCGI protocol version: {version}"),
        [_, kind, ..] if !matches!(kind, STDOUT | STDERR | END_REQUEST) => format!("invalid FastCGI record type: {kind}"),
        [_, _, high, ..] if high != 0 => format!("unexpected FastCGI request id high byte: {high}"),
        [_, _, _, low, ..] if low != 1 => format!("unexpected FastCGI request id low byte: {low}"),
        _ => return Ok(whole(buf)),
    };
    Err(Invalid(format!("upstream sent {why}")))
}

pub fn filled(at: usize, (first, size): (usize, usize)) -> usize {
    if at < first { first } else { at + size - (at - first) % size }
}

pub(crate) fn whole(buf: &[u8]) -> Option<Record> {
    let len = usize::from(u16::from_be_bytes([*buf.get(4)?, *buf.get(5)?]));
    let total = 8 + len + usize::from(*buf.get(6)?);
    (buf.len() >= total).then_some((buf[1], 8..8 + len, total))
}

pub type Head = (Vec<(String, String)>, usize, u16);

pub fn head(out: &[u8]) -> Result<Option<Head>, String> {
    let mut headers = Vec::new();
    let mut at = 0;
    loop {
        let end = out[at..].iter().position(|&c| c == b'\n').map(|n| at + n);
        let line = &out[at..end.unwrap_or(out.len())];
        if matches!(line, b"" | b"\r") { return end.map(|end| status(&headers).map(|status| (headers, end + 1, status))).transpose() }
        if let Some(n) = invalid(line, end.is_some()) {
            return Err(format!("upstream sent invalid header: \"{}\\x{:02x}...\"", String::from_utf8_lossy(&line[..n]), line.get(n).unwrap_or(&b'\n')))
        }
        let Some(end) = end else { return Ok(None) };
        let line = String::from_utf8_lossy(line);
        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
        headers.push((name.to_string(), value.trim().to_string()));
        at = end + 1;
    }
}

fn invalid(line: &[u8], ended: bool) -> Option<usize> {
    let name = line.iter().position(|&c| c == b':' || c <= 0x20 || c == 0x7f);
    let Some(colon) = name.filter(|&n| n > 0 && line[n] == b':') else { return name.or(ended.then_some(line.len())) };
    let text = line.iter().rposition(|&c| c != b'\r').map_or(0, |n| n + 1);
    line[colon..text].iter().position(|&c| matches!(c, 0 | b'\r')).map(|n| colon + n)
}

fn status(headers: &[(String, String)]) -> Result<u16, String> {
    let named = |n: &str| headers.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str());
    let Some(given) = named("status") else { return Ok(if named("location").is_some() { 302 } else { 200 }) };
    given.get(..3).filter(|s| s.bytes().all(|c| c.is_ascii_digit())).and_then(|s| s.parse().ok()).ok_or_else(|| format!("upstream sent invalid status \"{given}\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_padded_to_eight() {
        let req = request(&[("HTTP_HOST".into(), b"localhost".to_vec())], b"abc", (false, true));
        let (kind, content, total) = whole(&req).unwrap();
        assert_eq!((kind, &req[content], total), (BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0][..], 16));
        let (kind, content, total) = whole(&req[16..]).unwrap();
        assert_eq!((kind, &req[16..][content]), (PARAMS, &b"\x09\x09HTTP_HOSTlocalhost"[..]));
        assert_eq!(total, 8 + 20 + 4);
        assert_eq!(req.len() % 8, 0);
        assert_eq!(&req[req.len() - 8..], &[1, STDIN, 0, 1, 0, 0, 0, 0]);
        assert!(whole(&req[..10]).is_none());
        assert!(whole(&req[..3]).is_none());
    }

    #[test]
    fn invalid_record_headers_are_refused_at_their_first_wrong_byte() {
        let refused = |buf: &[u8], why: &str| assert_eq!(next(buf), Err(Invalid(format!("upstream sent {why}"))), "{buf:?}");
        refused(b"H", "unsupported FastCGI protocol version: 72");
        refused(b"HTTP/1.1 200 OK\r\n", "unsupported FastCGI protocol version: 72");
        refused(&[2, STDOUT, 0, 1, 0, 0, 0, 0], "unsupported FastCGI protocol version: 2");
        refused(&[1, 9], "invalid FastCGI record type: 9");
        refused(&[1, BEGIN_REQUEST, 0, 1, 0, 0, 0, 0], "invalid FastCGI record type: 1");
        refused(&[1, STDOUT, 1], "unexpected FastCGI request id high byte: 1");
        refused(&[1, STDOUT, 2, 1], "unexpected FastCGI request id high byte: 2");
        refused(&[1, STDOUT, 0, 2], "unexpected FastCGI request id low byte: 2");
        refused(&[1, STDOUT, 0, 0], "unexpected FastCGI request id low byte: 0");
        for kind in [STDOUT, STDERR, END_REQUEST] {
            let mut good = Vec::new();
            record(kind, b"abc", &mut good);
            assert_eq!(next(&good), Ok(Some((kind, 8..11, 16))));
            for n in 0..good.len() { assert_eq!(next(&good[..n]), Ok(None), "{n}"); }
        }
    }

    #[test]
    fn the_buffer_that_holds_a_byte_is_full_at_its_end() {
        assert_eq!([0, 99, 100, 129, 130, 131].map(|at| filled(at, (100, 30))), [100, 100, 130, 130, 160, 160]);
    }

    #[test]
    fn keep_conn_sets_the_flag() {
        let req = request(&[], b"", (true, true));
        assert_eq!(&req[8..16], &[0, RESPONDER, 1, 0, 0, 0, 0, 0]);
        assert_eq!(request(&[], b"ab", (false, false)).len(), 16 + 8 + 16);
    }

    #[test]
    fn long_lengths_take_four_bytes() {
        let mut out = Vec::new();
        length(127, &mut out);
        length(300, &mut out);
        assert_eq!(out, [127, 0x80, 0, 1, 44]);
    }

    #[test]
    fn head_and_status() {
        let answer = |out: &[u8]| head(out).unwrap().map(|h| (h.0.len(), h.1, h.2));
        assert_eq!(answer(b"Status: 404 Not Found\r\nX-A: b\n\nbody"), Some((2, 31, 404)));
        assert_eq!(answer(b"Location: /x\r\n\r\n"), Some((1, 16, 302)));
        assert_eq!(answer(b"Content-Type: text/html\n\n"), Some((1, 25, 200)));
        assert_eq!(answer(b"Status: 200\nStatus: abc\n\n"), Some((2, 25, 200)));
        assert_eq!(answer(b"X: a\r\r\n\r\n"), Some((1, 9, 200)));
        for part in ["", "\r", "Content-Type: text/html\n", "X-Par", "X-A: b\r", "Status: abc\r\n"] { assert_eq!(answer(part.as_bytes()), None, "{part:?}"); }
    }

    #[test]
    fn invalid_header_lines_are_refused_as_soon_as_they_come() {
        for (line, shown) in [
            ("PHP Warning something\r\n", "PHP\\x20"), ("PHP Warning: something\r\n", "PHP\\x20"), ("PHP ", "PHP\\x20"), ("nocolon\r\n", "nocolon\\x0d"), ("nocolon\n", "nocolon\\x0a"),
            (": v\r\n", "\\x3a"), (" X: b\r\n", "\\x20"), ("B\x01d: x\r\n", "B\\x01"), ("X: a\0b\r\n", "X: a\\x00"), ("X: a\rb\r\n", "X: a\\x0d"), ("X\r\r\n", "X\\x0d"),
        ] {
            let want = Err(format!("upstream sent invalid header: \"{shown}...\""));
            assert_eq!(head(line.as_bytes()), want, "{line:?}");
            assert_eq!(head(format!("Status: abc\r\n{line}\r\nbody").as_bytes()), if line.ends_with('\n') { want } else { head(b"PHP Warning") }, "{line:?}");
        }
    }

    #[test]
    fn invalid_statuses_are_refused() {
        for (lines, shown) in [("Status: abc\r\n", "abc"), ("Status: abc\r\nLocation: /x\r\n", "abc"), ("Status: 40\r\n", "40"), ("Status: +40\r\n", "+40"), ("Status: 4x4\n", "4x4"), ("Status:\r\n", "")] {
            assert_eq!(head(format!("{lines}\r\nbody").as_bytes()), Err(format!("upstream sent invalid status \"{shown}\"")), "{lines:?}");
        }
    }
}
