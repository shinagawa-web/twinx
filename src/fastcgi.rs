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

pub fn next(buf: &[u8]) -> Option<(u8, std::ops::Range<usize>, usize)> {
    let len = usize::from(u16::from_be_bytes([*buf.get(4)?, *buf.get(5)?]));
    let total = 8 + len + usize::from(*buf.get(6)?);
    (buf.len() >= total).then_some((buf[1], 8..8 + len, total))
}

pub fn head(out: &[u8]) -> Option<(Vec<(String, String)>, usize)> {
    let mut headers = Vec::new();
    let mut at = 0;
    loop {
        let end = at + out[at..].iter().position(|&c| c == b'\n')?;
        let line = String::from_utf8_lossy(&out[at..end]);
        let line = line.strip_suffix('\r').unwrap_or(&line);
        at = end + 1;
        if line.is_empty() { return Some((headers, at)) }
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
}

pub fn status(headers: &[(String, String)]) -> u16 {
    let named = |n: &str| headers.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str());
    named("status").and_then(|s| s.get(..3)?.parse().ok()).unwrap_or(if named("location").is_some() { 302 } else { 200 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_padded_to_eight() {
        let req = request(&[("HTTP_HOST".into(), b"localhost".to_vec())], b"abc", (false, true));
        let (kind, content, total) = next(&req).unwrap();
        assert_eq!((kind, &req[content], total), (BEGIN_REQUEST, &[0, 1, 0, 0, 0, 0, 0, 0][..], 16));
        let (kind, content, total) = next(&req[16..]).unwrap();
        assert_eq!((kind, &req[16..][content]), (PARAMS, &b"\x09\x09HTTP_HOSTlocalhost"[..]));
        assert_eq!(total, 8 + 20 + 4);
        assert_eq!(req.len() % 8, 0);
        assert_eq!(&req[req.len() - 8..], &[1, STDIN, 0, 1, 0, 0, 0, 0]);
        assert!(next(&req[..10]).is_none());
        assert!(next(&req[..3]).is_none());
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
        let (h, at) = head(b"Status: 404 Not Found\r\nX-A: b\n\nbody").unwrap();
        assert_eq!((h.len(), at, status(&h)), (2, 31, 404));
        assert_eq!(status(&head(b"Location: /x\r\n\r\n").unwrap().0), 302);
        assert_eq!(status(&head(b"Content-Type: text/html\n\n").unwrap().0), 200);
        assert!(head(b"Content-Type: text/html\n").is_none());
    }
}
