use base64ct::{Base64ShaCrypt, Encoding};
use md5::{Digest, Md5};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

use crate::tls::base64;
use crate::vars::decode_base64;

pub fn password<'a>(file: &'a [u8], user: &[u8]) -> Option<&'a [u8]> {
    let mut lines = file.split(|&c| c == b'\n').filter(|l| !l.starts_with(b"#") && !l.starts_with(b"\r"));
    let rest = lines.find_map(|l| l.strip_prefix(user)?.strip_prefix(b":"))?;
    rest.split(|c| b"\r:".contains(c)).next()
}

pub fn verify(key: &[u8], stored: &[u8]) -> bool {
    let (key, stored) = (until_nul(key), until_nul(stored));
    crypt(key, stored).is_some_and(|e| e == stored)
}

fn until_nul(s: &[u8]) -> &[u8] {
    s.split(|&c| c == 0).next().unwrap_or_default()
}

fn crypt(key: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    let sha1 = |data: &[u8]| digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec();
    if let Some(setting) = salt.strip_prefix(b"$apr1$") {
        return Some(md5_crypt(key, setting, b"$apr1$"));
    }
    if salt.starts_with(b"{PLAIN}") {
        return Some([b"{PLAIN}", key].concat());
    }
    if let Some(encoded) = salt.strip_prefix(b"{SSHA}") {
        let decoded = std::str::from_utf8(encoded).ok().and_then(decode_base64).filter(|d| d.len() >= 20).unwrap_or(vec![0; 20]);
        let salt = &decoded[20..];
        let hashed = [sha1(&[key, salt].concat()), salt.to_vec()].concat();
        return Some(format!("{{SSHA}}{}", base64(&hashed)).into_bytes());
    }
    if salt.starts_with(b"{SHA}") {
        return Some(format!("{{SHA}}{}", base64(&sha1(key))).into_bytes());
    }
    if let Some(setting) = salt.strip_prefix(b"$y$") {
        return yescrypt(key, std::str::from_utf8(setting).ok()?);
    }
    pwhash::unix::crypt(key, std::str::from_utf8(salt).ok()?).ok().map(String::into_bytes)
}

fn yescrypt(key: &[u8], setting: &str) -> Option<Vec<u8>> {
    const MAX_SALT: usize = 64;
    let (params, rest) = setting.split_once('$')?;
    let (salt, _) = rest.rsplit_once('$')?;
    let params: yescrypt::Params = params.parse().ok()?;
    let mut buf = [0; MAX_SALT];
    let salt = Base64ShaCrypt::decode(salt, &mut buf).ok()?;
    if !allocatable(&params) {
        return None;
    }
    let mut hash = [0; 32];
    yescrypt::yescrypt(key, salt, &params, &mut hash).ok()?;
    Some(format!("$y${params}${}${}", Base64ShaCrypt::encode_string(salt), Base64ShaCrypt::encode_string(&hash)).into_bytes())
}

fn allocatable(params: &yescrypt::Params) -> bool {
    const SBOXES: u64 = 12 * 1024 + 64;
    let (n, r, p) = (params.n(), u64::from(params.r()), u64::from(params.p()));
    let blocks = n.checked_add(p).and_then(|b| b.checked_add(2)).and_then(|b| b.checked_mul(128 * r));
    let size = blocks.and_then(|b| b.checked_add(p * SBOXES)).and_then(|b| usize::try_from(b).ok());
    let mut probe = Vec::<u8>::new();
    let fits = size.is_some_and(|s| probe.try_reserve_exact(s).is_ok());
    std::hint::black_box(&probe);
    fits
}

fn md5_crypt(key: &[u8], setting: &[u8], magic: &[u8]) -> Vec<u8> {
    let end = setting.iter().take(8).position(|&c| c == b'$').unwrap_or(setting.len().min(8));
    let salt = &setting[..end];
    let alt = Md5::new().chain_update(key).chain_update(salt).chain_update(key).finalize();
    let mut ctx = Md5::new().chain_update(key).chain_update(magic).chain_update(salt);
    for chunk in key.chunks(16) {
        ctx.update(&alt[..chunk.len()]);
    }
    let mut n = key.len();
    while n > 0 {
        ctx.update(if n & 1 == 1 { &[0u8][..] } else { &key[..1] });
        n >>= 1;
    }
    let mut last = ctx.finalize();
    for i in 0..1000 {
        let mut c = Md5::new();
        if i & 1 == 1 { c.update(key) } else { c.update(last) }
        if i % 3 != 0 { c.update(salt) }
        if i % 7 != 0 { c.update(key) }
        if i & 1 == 1 { c.update(last) } else { c.update(key) }
        last = c.finalize();
    }
    const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = [magic, salt, b"$"].concat();
    let groups = [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)];
    let words = groups.iter().map(|&(a, b, c)| ((u32::from(last[a]) << 16 | u32::from(last[b]) << 8 | u32::from(last[c])), 4));
    for (mut v, n) in words.chain([(u32::from(last[11]), 2)]) {
        for _ in 0..n {
            out.push(ITOA64[(v & 0x3f) as usize]);
            v >>= 6;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_password_of_a_user() {
        let file = b"# a:x\n\r\nab:no\na:one:more\nb:two\r\nc:three";
        assert_eq!(password(file, b"a"), Some(&b"one"[..]));
        assert_eq!(password(file, b"b"), Some(&b"two"[..]));
        assert_eq!(password(file, b"c"), Some(&b"three"[..]));
        assert_eq!(password(file, b"d"), None);
        assert_eq!(password(b"#a:x", b"#a"), None);
    }

    #[test]
    fn verifies_each_scheme() {
        assert!(verify(b"password", b"$apr1$salt$Xxd1irWT9ycqoYxGFn4cb."));
        assert!(!verify(b"123", b"$apr1$salt$Xxd1irWT9ycqoYxGFn4cb."));
        assert!(verify(b"password", b"$1$salt$qJH7.N4xYta3aEG/dfqo/0"));
        assert!(verify(b"password", b"sa3tHJ3/KuYvI"));
        assert!(verify(b"password", b"{PLAIN}password"));
        assert!(verify(b"password\0x", b"{PLAIN}password"));
        assert!(verify(b"password", b"{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0"));
        assert!(verify(b"password", b"{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="));
        assert!(!verify(b"password", b"{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g"));
        for broken in ["$1$", "$apr1$", "{SSHA}_____wQadOA1e+/f+T+H3eCQQhRzYWx0", "{SSHA}Zm9vCg==", "$9$x"] {
            assert!(!verify(b"1", broken.as_bytes()), "{broken}");
        }
    }

    #[test]
    fn verifies_yescrypt() {
        let stored = "$y$j75$abcdefgh$uMUXG79B2cFpoAYyDccUnsaH/aGTyBYMlnQidzyag01";
        assert!(verify(b"secret", stored.as_bytes()));
        assert!(!verify(b"wrong", stored.as_bytes()));
        for end in 0..stored.len() {
            assert!(!verify(b"secret", &stored.as_bytes()[..end]), "{end}");
        }
        for params in ["jg5", "jzzzzz", "jxzzzzz", "j7", "j751", "jv5", "zzzzzz"] {
            assert!(!verify(b"secret", stored.replace("j75", params).as_bytes()), "{params}");
        }
    }

    #[test]
    fn hashes_an_empty_salt_as_libc_does() {
        assert_eq!(md5_crypt(b"1", b"", b"$1$"), pwhash::unix::crypt("1", "$1$$").unwrap().into_bytes());
        assert_eq!(md5_crypt(b"a long password, over 16 bytes", b"saltsaltsalt", b"$1$"), pwhash::unix::crypt("a long password, over 16 bytes", "$1$saltsalt$").unwrap().into_bytes());
    }
}
