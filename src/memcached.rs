pub const TRAILER: &[u8] = b"\r\nEND\r\n";
const MAX_LENGTH: usize = i64::MAX as usize - TRAILER.len();

pub fn escape(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len());
    for &b in key {
        if b <= b' ' || b == b'%' || b == 0x7f {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

pub fn request(key: &[u8]) -> Vec<u8> {
    [&b"get "[..], key, b"\r\n"].concat()
}

#[derive(Debug, PartialEq)]
pub enum Head {
    Value { flags: u32, length: usize, at: usize },
    NotFound { at: usize },
    Invalid(String),
}

pub fn head(buf: &[u8], key: &[u8]) -> Option<Head> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    let line = &buf[..end];
    let shown = || crate::vars::as_text(line.strip_suffix(b"\r").unwrap_or(line)).into_owned();
    if line == b"END\r" { return Some(Head::NotFound { at: end + 1 }) }
    let Some(rest) = line.strip_prefix(b"VALUE ") else { return Some(Head::Invalid(format!("memcached sent invalid response: \"{}\"", shown()))) };
    let Some(rest) = rest.strip_prefix(key).and_then(|r| r.strip_prefix(b" ")) else {
        return Some(Head::Invalid(format!("memcached sent invalid key in response \"{}\" for key \"{}\"", shown(), crate::vars::as_text(key))));
    };
    let Some(space) = rest.iter().position(|&b| b == b' ') else { return Some(Head::Invalid(format!("memcached sent invalid response: \"{}\"", shown()))) };
    let Some(flags) = std::str::from_utf8(&rest[..space]).ok().and_then(|f| f.parse().ok()) else {
        return Some(Head::Invalid(format!("memcached sent invalid flags in response \"{}\" for key \"{}\"", shown(), crate::vars::as_text(key))));
    };
    let rest = &rest[space + 1..];
    let digits = rest.iter().position(|&b| b == b'\r' || b == b' ').unwrap_or(rest.len());
    let Some(length) = std::str::from_utf8(&rest[..digits]).ok().filter(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())).and_then(|d| d.parse().ok()).filter(|&l| l <= MAX_LENGTH) else {
        return Some(Head::Invalid(format!("memcached sent invalid length in response \"{}\" for key \"{}\"", shown(), crate::vars::as_text(key))));
    };
    Some(Head::Value { flags, length, at: end + 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_escaped_for_the_get_line() {
        assert_eq!(escape(b"/a b%c\x01\x7f\xff"), b"/a%20b%25c%01%7F\xff");
        assert_eq!(request(b"/k"), b"get /k\r\n");
    }

    #[test]
    fn heads() {
        assert_eq!(head(b"VALUE / 0 8\r\nSEE-THIS\r\nEND\r\n", b"/"), Some(Head::Value { flags: 0, length: 8, at: 13 }));
        assert_eq!(head(b"VALUE /k 2 3 77\r\nabc", b"/k"), Some(Head::Value { flags: 2, length: 3, at: 17 }));
        assert_eq!(head(b"END\r\n", b"/"), Some(Head::NotFound { at: 5 }));
        assert_eq!(head(b"VALUE / 0", b"/"), None);
        assert_eq!(head(b"SERVER_ERROR x\r\n", b"/"), Some(Head::Invalid("memcached sent invalid response: \"SERVER_ERROR x\"".into())));
        assert!(matches!(head(b"VALUE /x 0 1\r\n", b"/"), Some(Head::Invalid(e)) if e.contains("invalid key")));
        assert!(matches!(head(b"VALUE / z 1\r\n", b"/"), Some(Head::Invalid(e)) if e.contains("invalid flags")));
        assert!(matches!(head(b"VALUE / 0 -1\r\n", b"/"), Some(Head::Invalid(e)) if e.contains("invalid length")));
    }

    #[test]
    fn lengths() {
        for (length, value) in [("0", 0), ("9223372036854775800", 9223372036854775800)] {
            let line = format!("VALUE / 0 {length}\r\n");
            assert_eq!(head(line.as_bytes(), b"/"), Some(Head::Value { flags: 0, length: value, at: line.len() }));
            assert!(line.len().checked_add(value).and_then(|n| n.checked_add(TRAILER.len())).is_some());
        }
        for length in ["9223372036854775801", "9223372036854775807", "9223372036854775808", "18446744073709551608", "18446744073709551615", "99999999999999999999", "", "5x"] {
            let error = format!("memcached sent invalid length in response \"VALUE / 0 {length}\" for key \"/\"");
            assert_eq!(head(format!("VALUE / 0 {length}\r\n").as_bytes(), b"/"), Some(Head::Invalid(error)));
        }
    }
}
