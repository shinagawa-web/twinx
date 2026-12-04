use md5::{Digest, Md5};

use crate::vars::{Request, Sent, Template};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SecureLink {
    pub variable: Option<Template>,
    pub md5: Option<Template>,
    pub secret: Option<Vec<u8>>,
}

impl SecureLink {
    pub fn value(&self, r: &Request, s: &Sent) -> Option<Vec<u8>> {
        if let Some(secret) = &self.secret { return old_style(r.request_uri().as_bytes(), secret).map(<[u8]>::to_vec) }
        let (variable, md5) = (self.variable.as_ref()?, self.md5.as_ref()?);
        let value = crate::vars::bytes(&variable.render(r, s));
        let (hash, expires) = match value.iter().position(|&c| c == b',') {
            Some(at) => {
                let text = &value[at + 1..];
                let expires = seconds(text).filter(|&t| t > 0)?;
                *r.shared.secure_link_expires.lock().unwrap() = Some(text.to_vec());
                (&value[..at], expires)
            }
            None => (&value[..], 0),
        };
        if hash.len() > 24 { return None }
        let hash = decode_base64url(hash).filter(|h| h.len() == 16)?;
        if hash[..] != Md5::digest(crate::vars::bytes(&md5.render(r, s)))[..] { return None }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        Some(if expires != 0 && expires < now { b"0".to_vec() } else { b"1".to_vec() })
    }
}

fn old_style<'a>(uri: &'a [u8], secret: &[u8]) -> Option<&'a [u8]> {
    let rest = uri.get(1..)?;
    let start = rest.iter().position(|&c| c == b'/')? + 1;
    let end = start + rest[start..].iter().position(|&c| c == b'/')?;
    let (hex, url) = (&rest[start..end], &rest[end + 1..]);
    if hex.len() != 32 || url.is_empty() { return None }
    let mut md5 = Md5::new();
    md5.update(url);
    md5.update(secret);
    let digest = md5.finalize();
    let nibble = |c: u8| (c as char).to_digit(16);
    (0..16).all(|i| nibble(hex[2 * i]).zip(nibble(hex[2 * i + 1])).is_some_and(|(h, l)| h * 16 + l == u32::from(digest[i]))).then_some(url)
}

fn seconds(text: &[u8]) -> Option<i64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) { return None }
    std::str::from_utf8(text).ok()?.parse().ok()
}

fn decode_base64url(text: &[u8]) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digits: Option<Vec<u32>> = text.iter().take_while(|&&c| c != b'=').map(|c| ALPHABET.iter().position(|a| a == c).map(|p| p as u32)).collect();
    let digits = digits.filter(|d| d.len() % 4 != 1)?;
    let mut out = Vec::new();
    for group in digits.chunks(4) {
        let n = group.iter().enumerate().fold(0u32, |n, (i, d)| n | d << (18 - 6 * i));
        out.extend_from_slice(&n.to_be_bytes()[1..group.len()]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64url_with_or_without_padding() {
        assert_eq!(decode_base64url(b"q-5vpkjBkRXXtkUMXiJVHA==").unwrap().len(), 16);
        assert_eq!(decode_base64url(b"q-5vpkjBkRXXtkUMXiJVHA"), decode_base64url(b"q-5vpkjBkRXXtkUMXiJVHA=="));
        assert_eq!(decode_base64url(b"q-5vpkjBkRXXtkUMXiJVHAQQ").unwrap().len(), 18);
        assert!(decode_base64url(b"BADHASHLENGTH").is_none() && decode_base64url(b"a+b=").is_none());
    }

    #[test]
    fn reads_expiry_times_of_digits_only() {
        assert_eq!(seconds(b"12345"), Some(12345));
        assert!(seconds(b"").is_none() && seconds(b"-1").is_none() && seconds(b"1x").is_none() && seconds(b"99999999999999999999").is_none());
    }

    #[test]
    fn old_style_takes_the_hash_of_the_rest_of_the_uri_and_the_secret() {
        let hash: String = Md5::digest(b"test.htmlsecret").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(old_style(format!("/p/{hash}/test.html").as_bytes(), b"secret"), Some(&b"test.html"[..]));
        assert_eq!(old_style(format!("/p/{}/test.html", hash.to_uppercase()).as_bytes(), b"secret"), Some(&b"test.html"[..]));
        assert!(old_style(format!("/p/{hash}/test.html").as_bytes(), b"other").is_none());
        assert!(old_style(format!("/p/{hash}/").as_bytes(), b"secret").is_none());
        assert!(old_style(b"/p/foo/test.html", b"secret").is_none() && old_style(b"/p%2f", b"secret").is_none() && old_style(b"/", b"secret").is_none());
        assert!(old_style(format!("/p/{}/test.html", "x".repeat(32)).as_bytes(), b"secret").is_none());
    }
}
