use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use base64ct::{Base64ShaCrypt, Encoding};
use md5::{Digest, Md5};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use ring::hmac;

use crate::tls::base64;
use crate::vars::decode_base64;

const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn password<'a>(file: &'a [u8], user: &[u8]) -> Option<&'a [u8]> {
    let mut lines = file.split(|&c| c == b'\n').filter(|l| !l.starts_with(b"#") && !l.starts_with(b"\r"));
    let rest = lines.find_map(|l| l.strip_prefix(user)?.strip_prefix(b":"))?;
    rest.split(|c| b"\r:".contains(c)).next()
}

const KEPT_FOR: Duration = Duration::from_secs(5);
const MOST_KEPT: usize = 1024;

thread_local! { static CHECKED: RefCell<Option<Checked>> = const { RefCell::new(None) } }

struct Checked {
    key: hmac::Key,
    known: HashSet<[u8; 32]>,
    order: VecDeque<(Instant, [u8; 32])>,
}

pub fn start_worker() {
    CHECKED.set(Checked::new());
}

pub fn check(user: &[u8], key: &[u8], stored: &[u8]) -> bool {
    CHECKED.with_borrow_mut(|checked| match checked {
        Some(checked) => checked.check(user, key, stored, Instant::now()),
        None => verify(key, stored),
    })
}

impl Checked {
    fn new() -> Option<Checked> {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new()).ok()?;
        Some(Checked { key, known: HashSet::new(), order: VecDeque::new() })
    }

    fn check(&mut self, user: &[u8], key: &[u8], stored: &[u8], now: Instant) -> bool {
        while self.order.front().is_some_and(|(at, _)| now.duration_since(*at) >= KEPT_FOR) {
            self.drop_oldest();
        }
        let name = self.name(user, key, stored);
        if self.known.contains(&name) {
            return true;
        }
        if !verify(key, stored) {
            return false;
        }
        if self.order.len() >= MOST_KEPT {
            self.drop_oldest();
        }
        self.known.insert(name);
        self.order.push_back((now, name));
        true
    }

    fn drop_oldest(&mut self) {
        if let Some((_, name)) = self.order.pop_front() {
            self.known.remove(&name);
        }
    }

    fn name(&self, user: &[u8], key: &[u8], stored: &[u8]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.key);
        for part in [user, key, stored] {
            ctx.update(&(part.len() as u64).to_le_bytes());
            ctx.update(part);
        }
        let mut name = [0; 32];
        name.copy_from_slice(ctx.sign().as_ref());
        name
    }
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
    if let Some(setting) = salt.strip_prefix(b"$7$") {
        return scrypt(key, setting);
    }
    pwhash::unix::crypt(key, std::str::from_utf8(salt).ok()?).ok().map(String::into_bytes)
}

fn yescrypt(key: &[u8], setting: &str) -> Option<Vec<u8>> {
    const MAX_SALT: usize = 64;
    const SBOXES: u64 = 12 * 1024 + 64;
    let (params, rest) = setting.split_once('$')?;
    let (salt, _) = rest.rsplit_once('$')?;
    let params: yescrypt::Params = params.parse().ok()?;
    let mut buf = [0; MAX_SALT];
    let salt = Base64ShaCrypt::decode(salt, &mut buf).ok()?;
    if !allocatable(&params, SBOXES) {
        return None;
    }
    let mut hash = [0; 32];
    yescrypt::yescrypt(key, salt, &params, &mut hash).ok()?;
    Some(format!("$y${params}${}${}", Base64ShaCrypt::encode_string(salt), Base64ShaCrypt::encode_string(&hash)).into_bytes())
}

fn scrypt(key: &[u8], setting: &[u8]) -> Option<Vec<u8>> {
    const MAX_KEY: usize = 511;
    const MAX_SETTING: usize = 336;
    const PARAMS: usize = 11;
    if key.len() > MAX_KEY || setting.len() > MAX_SETTING || !scrypt_salt(setting.get(PARAMS..)?) {
        return None;
    }
    let end = setting.iter().rposition(|&c| c == b'$').filter(|&end| end >= PARAMS)?;
    let log_n = decode64(&setting[..1])?;
    let (r, p) = (decode64(&setting[1..6])?, decode64(&setting[6..PARAMS])?);
    if !(2..32).contains(&log_n) || r == 0 || p == 0 || u64::from(r) * u64::from(p) >= 1 << 30 {
        return None;
    }
    let params = yescrypt::Params::new(yescrypt::Mode::Classic, 1 << log_n, r, p).ok()?;
    if !allocatable(&params, 0) {
        return None;
    }
    let mut hash = [0; 32];
    yescrypt::yescrypt(key, &setting[PARAMS..end], &params, &mut hash).ok()?;
    Some([b"$7$", &setting[..end], b"$", Base64ShaCrypt::encode_string(&hash).as_bytes()].concat())
}

fn scrypt_salt(salt: &[u8]) -> bool {
    let bad = salt.iter().position(|c| *c != b'$' && !ITOA64.contains(c));
    let printable = salt.iter().all(|c| c.is_ascii_graphic() && !b"!*:;\\".contains(c));
    printable && bad.is_none_or(|at| at > 0 && salt[at - 1] == b'$')
}

fn decode64(digits: &[u8]) -> Option<u32> {
    digits.iter().rev().try_fold(0, |n, c| Some(n << 6 | ITOA64.iter().position(|d| d == c)? as u32))
}

fn allocatable(params: &yescrypt::Params, sboxes: u64) -> bool {
    let (n, r, p) = (params.n(), u64::from(params.r()), u64::from(params.p()));
    let blocks = n.checked_add(p).and_then(|b| b.checked_add(2)).and_then(|b| b.checked_mul(128 * r));
    let size = blocks.and_then(|b| b.checked_add(p * sboxes)).and_then(|b| usize::try_from(b).ok());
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
    fn remembers_only_a_right_password_for_five_seconds() {
        let stored = b"$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.";
        let (mut checked, start) = (Checked::new().unwrap(), Instant::now());
        assert!(!checked.check(b"a", b"123", stored, start));
        assert!(checked.order.is_empty());
        assert!(checked.check(b"a", b"password", stored, start));
        assert!(checked.check(b"a", b"password", stored, start + Duration::from_secs(4)));
        assert!(!checked.check(b"a", b"123", stored, start));
        assert!(!checked.check(b"a", b"password", b"{PLAIN}other", start));
        assert_eq!((checked.order.len(), checked.known.len()), (1, 1));
        assert!(!checked.check(b"a", b"123", stored, start + KEPT_FOR));
        assert_eq!((checked.order.len(), checked.known.len()), (0, 0));
    }

    #[test]
    fn drops_the_oldest_check() {
        let (mut checked, now) = (Checked::new().unwrap(), Instant::now());
        for i in 0..=MOST_KEPT {
            assert!(checked.check(i.to_string().as_bytes(), b"x", b"{PLAIN}x", now));
        }
        assert_eq!((checked.order.len(), checked.known.len()), (MOST_KEPT, MOST_KEPT));
        assert!(!checked.known.contains(&checked.name(b"0", b"x", b"{PLAIN}x")));
        assert!(checked.known.contains(&checked.name(b"1", b"x", b"{PLAIN}x")));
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
    fn verifies_scrypt() {
        let long = format!("$7$2/..../....{}$9jOlmzdo4OvLShK0UKUUznfRdGbBE81n/WyqiDZxys5", "a".repeat(281));
        for stored in [
            "$7$2/..../....salt$c154XPiYo2Pup3EEQnqz/Azn6EGFwgemwSnyO/5I50B",
            "$7$2/..../....$VXzTVliVayqczdTy7BL3OEuPHwTvaosBym5DTdZuy45",
            "$7$260..../....abcdefgh$kUWLx9HCck6hA2iMW9ElPFugCgxCUBpLPVKEM6FEnTD",
            "$7$46..../....SodiumChloride$nfLaW22izNxzxJQcf4WKNqBs/kek/ob.EmXOVoHAwgB",
            "$7$C6..../....abcdefghijklmnopqrstu.$cNgEla5gJ5BnSdG66kqNs.LJX4TZlsVWaDXYyZ5WK01",
            "$7$26....2....a$2AJzvlKvzZ5mZA8nPrk7GTSbl.f2lfFMmrVkPERZ2O4",
            "$7$0/..../....a$n4T7BkH3Apmp9hoN9XWJ.8SE.JUyi00Mg8oi0PstfX3",
            &long,
        ] {
            assert!(verify(b"secret", stored.as_bytes()), "{stored}");
            assert!(!verify(b"wrong", stored.as_bytes()), "{stored}");
        }
        let longer = format!("$7$2/..../....{}$wY7e8cmGUjJiqn02DY7Th0YoDjECFdWJz.vx0OXjop5", "a".repeat(282));
        assert!(!verify(b"secret", longer.as_bytes()));
    }

    #[test]
    fn refuses_a_broken_scrypt() {
        let stored = "$7$2/..../....salt$c154XPiYo2Pup3EEQnqz/Azn6EGFwgemwSnyO/5I50B";
        for end in 0..stored.len() {
            assert!(!verify(b"secret", &stored.as_bytes()[..end]), "{end}");
        }
        for params in ["./..../....", "//..../....", "U/..../....", "z/..../....", "2...../....", "2/.........", "2zzzzz/....", "2/....zzzzz", "Tzzzz//....", ",/..../....", "2/,.../....", "2/..../...,"] {
            assert!(!verify(b"secret", stored.replace("2/..../....", params).as_bytes()), "{params}");
        }
        for salt in ["sa,t", "sa t", "sa!t", "$!alt", "s\u{e9}lt"] {
            assert!(!verify(b"secret", stored.replace("salt", salt).as_bytes()), "{salt}");
        }
        let limit = "$7$2/..../....salt$zLC0bDhDipY7DpH39nh0aKpu.bmk6UWTbV6aLPMUF80";
        assert!(verify(&[b'x'; 511], limit.as_bytes()));
        assert!(crypt(&[b'x'; 512], limit.as_bytes()).is_none());
    }

    #[test]
    fn hashes_an_empty_salt_as_libc_does() {
        assert_eq!(md5_crypt(b"1", b"", b"$1$"), pwhash::unix::crypt("1", "$1$$").unwrap().into_bytes());
        assert_eq!(md5_crypt(b"a long password, over 16 bytes", b"saltsaltsalt", b"$1$"), pwhash::unix::crypt("a long password, over 16 bytes", "$1$saltsalt$").unwrap().into_bytes());
    }
}
