use crate::nginx_version::since;

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const ED448: &[u8] = &[0x2b, 0x65, 0x71];

#[derive(Debug, PartialEq, Eq)]
enum Public<'a> {
    Rsa(&'a [u8], &'a [u8]),
    Point(&'static [u8], std::borrow::Cow<'a, [u8]>),
}

pub fn no_password(key: &[u8]) -> Option<&'static str> {
    if block(key, |name| name == "ENCRYPTED PRIVATE KEY").is_some_and(|(name, _)| name == "ENCRYPTED PRIVATE KEY") {
        return Some(if since("1.25") {
            "error:1400006B:UI routines::processing error:while reading strings error:0480006D:PEM routines::problems getting password error:07880109:common libcrypto routines::interrupted or cancelled error:07880109:common libcrypto routines::interrupted or cancelled error:1C80009F:Provider routines::unable to get passphrase error:1400006B:UI routines::processing error:while reading strings error:0480006D:PEM routines::problems getting password error:07880109:common libcrypto routines::interrupted or cancelled error:04800068:PEM routines::bad password read"
        } else {
            "error:2807106B:UI routines:UI_process:processing error:while reading strings error:0906406D:PEM routines:PEM_def_callback:problems getting password error:0907B068:PEM routines:PEM_read_bio_PrivateKey:bad password read"
        })
    }
    legacy_encrypted(key).then(|| if since("1.25") {
        "error:1400006B:UI routines::processing error:while reading strings error:0480006D:PEM routines::problems getting password error:07880109:common libcrypto routines::interrupted or cancelled error:07880109:common libcrypto routines::interrupted or cancelled error:04800068:PEM routines::bad password read"
    } else {
        "error:2807106B:UI routines:UI_process:processing error:while reading strings error:0906406D:PEM routines:PEM_def_callback:problems getting password error:0906A068:PEM routines:PEM_do_header:bad password read"
    })
}

fn legacy_encrypted(key: &[u8]) -> bool {
    let text = String::from_utf8_lossy(key);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    lines.find(|l| l.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")).is_some_and(|n| n.ends_with(" PRIVATE KEY"))).is_some() && lines.next() == Some("Proc-Type: 4,ENCRYPTED")
}

pub fn password_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = bytes.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec()).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() { lines.push(Vec::new()) }
    lines
}

pub fn wrong_password(key: &[u8], passwords: &[Vec<u8>]) -> Option<&'static str> {
    if let Some((_, der)) = block(key, |name| name == "ENCRYPTED PRIVATE KEY") {
        let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der.as_slice()).ok()?;
        let refused = |password: &Vec<u8>| matches!(info.decrypt(password), Err(pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::DecryptFailed)));
        return passwords.iter().all(refused).then(bad_decrypt)
    }
    let (size, iv, body) = legacy(key)?;
    passwords.iter().all(|password| !unpadded(size, &bytes_to_key(password, &iv[..8], size), &iv, &body)).then(legacy_bad_decrypt)
}

fn legacy(key: &[u8]) -> Option<(usize, Vec<u8>, Vec<u8>)> {
    let text = String::from_utf8_lossy(key);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let name = lines.find_map(|l| l.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")).filter(|n| n.ends_with(" PRIVATE KEY")))?.to_string();
    if lines.next()? != "Proc-Type: 4,ENCRYPTED" { return None }
    let (cipher, iv) = lines.next()?.strip_prefix("DEK-Info: ")?.split_once(',')?;
    let size = match cipher { "AES-128-CBC" => 16, "AES-192-CBC" => 24, "AES-256-CBC" => 32, _ => return None };
    let iv = (0..iv.len()).step_by(2).map(|i| iv.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<Vec<u8>>>()?;
    if iv.len() != 16 { return None }
    let end = format!("-----END {name}-----");
    let body: Vec<u8> = lines.take_while(|l| *l != end).flat_map(|l| l.bytes().filter(|b| !b.is_ascii_whitespace())).collect();
    let body = crate::tls_files::base64(&body)?;
    (!body.is_empty() && body.len() % 16 == 0).then_some((size, iv, body))
}

fn bytes_to_key(password: &[u8], salt: &[u8], size: usize) -> Vec<u8> {
    use md5::Digest;
    let mut key = Vec::new();
    let mut last = Vec::new();
    while key.len() < size {
        last = md5::Md5::new().chain_update(&last).chain_update(password).chain_update(salt).finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(size);
    key
}

fn unpadded(size: usize, key: &[u8], iv: &[u8], body: &[u8]) -> bool {
    use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
    let mut buf = body.to_vec();
    match size {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).is_ok_and(|d| d.decrypt_padded::<Pkcs7>(&mut buf).is_ok()),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).is_ok_and(|d| d.decrypt_padded::<Pkcs7>(&mut buf).is_ok()),
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).is_ok_and(|d| d.decrypt_padded::<Pkcs7>(&mut buf).is_ok()),
    }
}

fn legacy_bad_decrypt() -> &'static str {
    if since("1.25") {
        "error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"
    } else {
        "error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt error:0906A065:PEM routines:PEM_do_header:bad decrypt"
    }
}

fn bad_decrypt() -> &'static str {
    if since("1.25") {
        "error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:maybe wrong password error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:maybe wrong password"
    } else {
        "error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt error:23077074:PKCS12 routines:PKCS12_pbe_crypt:pkcs12 cipherfinal error error:2306A075:PKCS12 routines:PKCS12_item_decrypt_d2i:pkcs12 pbe crypt error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"
    }
}

pub fn mismatch(cert: &[u8], key: &[u8]) -> Option<&'static str> {
    let (_, cert) = block(cert, |name| ["TRUSTED CERTIFICATE", "CERTIFICATE", "X509 CERTIFICATE"].contains(&name))?;
    let (name, key) = block(key, |name| name == "PRIVATE KEY" || name.ends_with(" PRIVATE KEY"))?;
    let theirs = certificate_key(&cert)?;
    let ours = match name.as_str() {
        "PRIVATE KEY" => pkcs8_key(&key)?,
        "RSA PRIVATE KEY" => rsa_key(&key)?,
        "EC PRIVATE KEY" => Public::Point(EC, ec_point(&key)?.into()),
        _ => return None,
    };
    let differs = match (&theirs, &ours) {
        (Public::Rsa(n, e), Public::Rsa(m, f)) => n != m || e != f,
        (Public::Point(a, p), Public::Point(b, q)) if a == b && p.len() == q.len() && (*a != EC || p.first() == q.first()) => p != q,
        _ => return None,
    };
    differs.then(|| if since("1.25") { "error:05800074:x509 certificate routines::key values mismatch" } else { "error:0B080074:x509 certificate routines:X509_check_private_key:key values mismatch" })
}

fn block(bytes: &[u8], wanted: impl Fn(&str) -> bool) -> Option<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let name = loop {
        let line = lines.next()?;
        let Some(name) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) else { continue };
        if wanted(name) { break name.to_string() }
    };
    let end = format!("-----END {name}-----");
    let mut body = Vec::new();
    for line in lines {
        if line == end { break }
        if line.contains(':') { return None }
        body.extend(line.bytes().filter(|b| !b.is_ascii_whitespace()));
    }
    Some((name, crate::tls_files::base64(&body)?))
}

fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = d.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n { return None }
        (rest[..n].iter().fold(0usize, |a, &b| a << 8 | usize::from(b)), &rest[n..])
    };
    if rest.len() < len { return None }
    Some((tag, &rest[..len], &rest[len..]))
}

fn items(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !d.is_empty() {
        let (tag, content, rest) = tlv(d)?;
        out.push((tag, content));
        d = rest;
    }
    Some(out)
}

fn sequence(d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    match tlv(d)? {
        (0x30, content, _) => items(content),
        _ => None,
    }
}

fn integer(d: &[u8]) -> &[u8] {
    let start = d.iter().position(|&b| b != 0).unwrap_or(d.len());
    &d[start..]
}

fn algorithm(d: &[u8]) -> Option<&'static [u8]> {
    let (tag, oid) = *items(d)?.first()?;
    if tag != 0x06 { return None }
    [RSA, EC, ED25519, ED448].into_iter().find(|known| *known == oid)
}

fn bits(d: &[u8]) -> Option<&[u8]> {
    match d.split_first()? {
        (0, rest) => Some(rest),
        _ => None,
    }
}

fn rsa_public(d: &[u8]) -> Option<Public<'_>> {
    let fields = sequence(d)?;
    match fields.as_slice() {
        [(0x02, n), (0x02, e), ..] => Some(Public::Rsa(integer(n), integer(e))),
        _ => None,
    }
}

fn certificate_key(der: &[u8]) -> Option<Public<'_>> {
    let cert = sequence(der)?;
    let (0x30, tbs) = *cert.first()? else { return None };
    let tbs = items(tbs)?;
    let skip = usize::from(tbs.first()?.0 == 0xa0);
    let (0x30, spki) = *tbs.get(skip + 5)? else { return None };
    let spki = items(spki)?;
    let [(0x30, alg), (0x03, key)] = spki.as_slice() else { return None };
    let key = bits(key)?;
    match algorithm(alg)? {
        RSA => rsa_public(key),
        other => Some(Public::Point(other, key.into())),
    }
}

fn rsa_key(der: &[u8]) -> Option<Public<'_>> {
    let fields = sequence(der)?;
    match fields.as_slice() {
        [(0x02, _), (0x02, n), (0x02, e), ..] => Some(Public::Rsa(integer(n), integer(e))),
        _ => None,
    }
}

fn ec_point(der: &[u8]) -> Option<&[u8]> {
    let fields = sequence(der)?;
    let (_, public) = fields.iter().find(|(tag, _)| *tag == 0xa1)?;
    match tlv(public)? {
        (0x03, key, _) => bits(key),
        _ => None,
    }
}

fn pkcs8_key(der: &[u8]) -> Option<Public<'_>> {
    let fields = sequence(der)?;
    let [(0x02, _), (0x30, alg), (0x04, private), rest @ ..] = fields.as_slice() else { return None };
    match algorithm(alg)? {
        RSA => rsa_key(private),
        EC => Some(Public::Point(EC, ec_point(private)?.into())),
        other => match rest.iter().find(|(tag, _)| *tag == 0x81) {
            Some((_, public)) => Some(Public::Point(other, bits(public)?.into())),
            None if other == ED25519 => Some(Public::Point(ED25519, ed25519_public(private)?.into())),
            None => None,
        },
    }
}

fn ed25519_public(private: &[u8]) -> Option<Vec<u8>> {
    let (0x04, seed, _) = tlv(private)? else { return None };
    let seed: &[u8; 32] = seed.try_into().ok()?;
    Some(ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{NginxVersion, with};

    fn at_nginx<R>(minor: &str, f: impl FnOnce() -> R) -> R {
        with(Some(NginxVersion::find(minor).unwrap()), f)
    }

    fn compared(minor: &str, cert: &str, key: &str) -> Option<&'static str> {
        at_nginx(minor, || mismatch(cert.as_bytes(), key.as_bytes()))
    }

    const RSA_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIB4zCCAUygAwIBAgIUA2Csrh++OUAYCC2Znhumw29INJAwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODA4NDg0N1oXDTM2MTIx
NTA4NDg0N1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIGfMA0GCSqGSIb3DQEBAQUA
A4GNADCBiQKBgQDu9bocQ4hu3IP2PMTvfU1hsEFTLic0PULmffEKEJ4ptDegGlDa
fyE5xOLbwnUHGDKcUvc7g5EP4YQ4atV/m+yo+0Gx46vnArj1+O1HKQV/Nw0x31mO
SdJOGtIdED2VBBUTwaLXuUaLNXr1nORKx3zpFUaegBkqiKE2IybFDBgZRQIDAQAB
ozIwMDAdBgNVHQ4EFgQUsBXJd0q0ZNV6HEAI5ebgetDNja0wDwYDVR0TAQH/BAUw
AwEB/zANBgkqhkiG9w0BAQsFAAOBgQCii81cy1Ic4DTQJg032A/uV5hdZCNoj+M3
hi+ALIOqbjNTz9Q4bPg4Vkng7kwM5cnXMyOam8dXqkSGe+BtAguObB1Oi3f0FgZ7
VcfAhILQl64Bzv0+rJPbONiDORFWpKk2P8v/abMVxTrBu72naymdOBasXnsQFX5K
Ha0iDeHrTA==
-----END CERTIFICATE-----
";
    const RSA_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBAO71uhxDiG7cg/Y8
xO99TWGwQVMuJzQ9QuZ98QoQnim0N6AaUNp/ITnE4tvCdQcYMpxS9zuDkQ/hhDhq
1X+b7Kj7QbHjq+cCuPX47UcpBX83DTHfWY5J0k4a0h0QPZUEFRPBote5Ros1evWc
5ErHfOkVRp6AGSqIoTYjJsUMGBlFAgMBAAECgYEAjmbTXOqF0IMLBN+cAJgsWA3g
MACuDjx/tLnSvcu/ZVznVTq5eiwOkc2Z35pXgT3TU0NB4C58cPlUgQZxapVyBu66
dfS6cgZNTujbKlZIeF6hKUJofqs7eppbsM83RlacpUBfkOmy3Spnyll8o3Bf8vI6
geN/RrhjtH7sBYe7DaECQQD7CeGDXPFcjFT/D8K5Ds+Ykts7DePxKpym6BEPOwsx
aNfojTxbMkOxqd/yetMY3sTZV+tzUMEtS7enOGoTwE/pAkEA8667+es9+8+2WbC2
rxg/yTSdefWX0vYQa6+b9l1BBNSm5S+U+YrRfIIjt6wrlIHXlJcolBmrs2BDs9w8
GSwg/QJBANT8jiO40GK4AUkh4xDFWyZUusIAx/sOLziAvjCQ5K84B68bXTD2lW5/
9SwyPzXjk1nfeTkuM6etjRTIDV/SkzkCQQCKJNfZ8Zt9Ap8Mr5qRHr0icpqHxkvg
w7BBbBeNjgZLF8bZjKT25tSlsh1PheJa2VT+nsbZVsg482zOLR9A4fx9AkB5D1mH
EmPwzT6HyNqVuAlmlQ9EhC2ECcUY66om0bqDxwVL/FRjhPCvmbG5TeXTLyZYT3Pz
D6ahHttWWHtqo8Ga
-----END PRIVATE KEY-----
";
    const RSA_PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----
MIICXgIBAAKBgQDu9bocQ4hu3IP2PMTvfU1hsEFTLic0PULmffEKEJ4ptDegGlDa
fyE5xOLbwnUHGDKcUvc7g5EP4YQ4atV/m+yo+0Gx46vnArj1+O1HKQV/Nw0x31mO
SdJOGtIdED2VBBUTwaLXuUaLNXr1nORKx3zpFUaegBkqiKE2IybFDBgZRQIDAQAB
AoGBAI5m01zqhdCDCwTfnACYLFgN4DAArg48f7S50r3Lv2Vc51U6uXosDpHNmd+a
V4E901NDQeAufHD5VIEGcWqVcgbuunX0unIGTU7o2ypWSHheoSlCaH6rO3qaW7DP
N0ZWnKVAX5Dpst0qZ8pZfKNwX/LyOoHjf0a4Y7R+7AWHuw2hAkEA+wnhg1zxXIxU
/w/CuQ7PmJLbOw3j8SqcpugRDzsLMWjX6I08WzJDsanf8nrTGN7E2Vfrc1DBLUu3
pzhqE8BP6QJBAPOuu/nrPfvPtlmwtq8YP8k0nXn1l9L2EGuvm/ZdQQTUpuUvlPmK
0XyCI7esK5SB15SXKJQZq7NgQ7PcPBksIP0CQQDU/I4juNBiuAFJIeMQxVsmVLrC
AMf7Di84gL4wkOSvOAevG10w9pVuf/UsMj8145NZ33k5LjOnrY0UyA1f0pM5AkEA
iiTX2fGbfQKfDK+akR69InKah8ZL4MOwQWwXjY4GSxfG2Yyk9ubUpbIdT4XiWtlU
/p7G2VbIOPNszi0fQOH8fQJAeQ9ZhxJj8M0+h8jalbgJZpUPRIQthAnFGOuqJtG6
g8cFS/xUY4Twr5mxuU3l0y8mWE9z8w+moR7bVlh7aqPBmg==
-----END RSA PRIVATE KEY-----
";
    const RSA_OTHER: &str = "-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAPOsdBE6MjEX3JIn
vZL8ZxkgcDbx+x+dSp25fjqY1VH8cnRf+TyKIuOkmkEeqyAqfR6bqEadqxshjJFz
0AczKj43NovMA+xdwtf19dEm7Yy2EwmvrnABBgzPnOUPOTLIy+q+5CNGAKJoBY3W
q/578vmQnLY5OXsB6Xar/0qWufYhAgMBAAECgYAxLuHOiFyRJCvVJEhTXrbAj5eW
v4jcfLcO1t3vneGQxs+jRavc2FTqddLcyf/oYisW/nwcpL5gn4jr4uBeU6l2uHxc
9r4ENSuitx9NgluPj/4NP+n/YB4GDkL5gucSZsDGE0QwMdSeGDmAA87Xa3U32am4
JpUUjj3Sb6lQHAdUQQJBAP+AFn3OEqpebQ5c5ehKiolQ1YeAo+YcMXpqhwGBBJEz
MIpKcdlxLQRTM9CJfQvPldFJj9O9RPS5GVZl9Vsvip0CQQD0JnHW3ImsRf8/zrUt
5SiAkGdxWO3knvUux9p+uqHpgRnO1ni4QM9TSxR7qutyhpE1qBzedKQ4pfCK3Orr
qbBVAkAzfwSJfLRkZD3EzFKGXCfJ/2HaOsJOCdarHrdxRSi/fzrEVLbXpaj2GzLx
UBTFAaTnltUHTzmLvZbuxAQMyes9AkAJII7M632yFQPPzNh1GMYE2GElmZ97Fn4v
+4StjCiVZCAk3Vux96pIgNwJK4CVzXYMPXam0lF5VKrDZjLaEIPpAkEArqCMyE/Q
ljDwNmnb/hD3xX+EcYwQ+WN4bO8GqYwsszdNlVY71ACkNICd6JmbI4pP8DUdxDmW
LkPPWcZ3lyBWzg==
-----END PRIVATE KEY-----
";
    const EC_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBXTCCAQKgAwIBAgIUS7t/ZCWFU+y/6HuX5SNrhfrz4qowCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODA4NDg0N1oXDTM2MTIxNTA4
NDg0N1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEARer9AacBkSqiFsZ0OLGTPKLkn5xk94Rwib8KkD0a0Heo9c3LwrANb+v
A8hnBrReKllsCsq9FspkQ2ISme+KFqMyMDAwHQYDVR0OBBYEFGZcB0KmII7gad1o
gQtE95gjhfIWMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAIz2
vNrLmepyoqtw6gvIca7szpC9k7zXnipCAnmuEGMGAiEAnf2B2dYRFbzPzr8l+pO+
sWgskBj14BRu1PBBGTmarPM=
-----END CERTIFICATE-----
";
    const EC_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI5KtIbowy8BcD3WX
Moim6PVRjO7G7W/+R5TNeEI9RAyhRANCAAQBF6v0BpwGRKqIWxnQ4sZM8ouSfnGT
3hHCJvwqQPRrQd6j1zcvCsA1v68DyGcGtF4qWWwKyr0WymRDYhKZ74oW
-----END PRIVATE KEY-----
";
    const EC_OTHER: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIP2DHq3hMJUcxTxU7fPErAgLh3uzyFSyxFUYEYpnDOWmoAoGCCqGSM49
AwEHoUQDQgAEFwETZSWid3XGJ+HMFcmyq0BV2qHla5Dosf41ghT0p1TfYDF+Ozfj
C0vLFBtMcESEh3WQFK/Im3JLug4TmZI7EA==
-----END EC PRIVATE KEY-----
";
    const ED_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBGzCBzqADAgECAhQNXZWefLrGxAuF4TowK5j/qsxvrjAFBgMrZXAwFDESMBAG
A1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODA4NDg0N1oXDTM2MTIxNTA4NDg0N1ow
FDESMBAGA1UEAwwJbG9jYWxob3N0MCowBQYDK2VwAyEAXhK0lO5+/6hqOvcIRCBT
vYeSZv4sPK2n1Trbz0ao5nOjMjAwMB0GA1UdDgQWBBQU1bEehPahTTMe5ysl72Gf
65q77DAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBADt2YzALLSAtn3OQM+r/Z/me
QW+wC2QBkgpCQz0tiQp6WcjKm7XKOF5IomVXodudYbYpDZmut5/t5DtG+/C5DQo=
-----END CERTIFICATE-----
";
    const ED_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHIUh9l5qb28I852+3Dp6OUK3Z9dmDuTy3WogwIriSJQ
-----END PRIVATE KEY-----
";

    const ED_SEEDED_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBGzCBzqADAgECAhQJl9ZuWkkkHsRIQnUQRWmwGNB1HTAFBgMrZXAwFDESMBAG
A1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODA5MDM1NFoXDTM2MTIxNTA5MDM1NFow
FDESMBAGA1UEAwwJbG9jYWxob3N0MCowBQYDK2VwAyEAFsdWzozKHtGIUyDQiKV+
V7LKNS1pPdDHTigS0L4ggkOjMjAwMB0GA1UdDgQWBBSzjAjk66CMdEJkRL05qSpj
Qd7HJjAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAPiQVEesqAtBmIYYULIOzCFK
CaxymVz383aPXKbKWiGv42nhmlQMUb8PDdExipi3j0IzQteeoFeTjN6TE/TOmA8=
-----END CERTIFICATE-----
";
    const ED_SEED: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIN7DIa1RcX//73Co4jCD8JXYrCVvK/oAslATR4TMr0cF
-----END PRIVATE KEY-----
";
    const ED_OTHER_SEED: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICKwfP/pusuLxsI79QFycsqsoRqx33egqimt/zTISC48
-----END PRIVATE KEY-----
";
    const OLD: Option<&str> = Some("error:0B080074:x509 certificate routines:X509_check_private_key:key values mismatch");
    const NEW: Option<&str> = Some("error:05800074:x509 certificate routines::key values mismatch");

    #[test]
    fn rsa_keys_are_compared_with_the_certificate_per_minor() {
        assert_eq!(compared("1.24", RSA_CERT, RSA_KEY), None);
        assert_eq!(compared("1.28", RSA_CERT, RSA_PKCS1), None);
        assert_eq!(compared("1.24", RSA_CERT, RSA_OTHER), OLD);
        assert_eq!(compared("1.25", RSA_CERT, RSA_OTHER), NEW);
        assert_eq!(compared("1.31", RSA_CERT, RSA_OTHER), NEW);
    }

    #[test]
    fn ec_keys_are_compared_by_their_public_point() {
        assert_eq!(compared("1.24", EC_CERT, EC_KEY), None);
        assert_eq!(compared("1.24", EC_CERT, EC_OTHER), OLD);
        assert_eq!(compared("1.27", EC_CERT, EC_OTHER), NEW);
    }

    #[test]
    fn ed25519_keys_without_the_public_key_are_derived_from_the_seed() {
        assert_eq!(compared("1.24", ED_SEEDED_CERT, ED_SEED), None);
        assert_eq!(compared("1.24", ED_SEEDED_CERT, ED_OTHER_SEED), OLD);
        assert_eq!(compared("1.28", ED_SEEDED_CERT, ED_OTHER_SEED), NEW);
        assert_eq!(compared("1.28", RSA_CERT, ED_SEED), None);
    }

    #[test]
    fn keys_of_another_type_or_without_a_public_part_are_not_decided() {
        assert_eq!(compared("1.28", RSA_CERT, EC_KEY), None);
        assert_eq!(compared("1.28", EC_CERT, RSA_KEY), None);
        assert_eq!(compared("1.28", ED_CERT, ED_KEY), None);
        assert_eq!(compared("1.28", RSA_CERT, ED_KEY), None);
    }

    struct Given(Vec<(&'static str, &'static str)>);

    impl crate::config::Files for Given {
        fn read(&self, path: &std::path::Path) -> Result<(Vec<u8>, impl Sized), String> {
            self.bytes(path, None).map(|d| (d, ())).map_err(|_| "missing".to_string())
        }

        fn bytes(&self, path: &std::path::Path, _: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> {
            self.0.iter().find(|(p, _)| std::path::Path::new(p) == path).map(|(_, d)| d.as_bytes().to_vec()).ok_or(crate::config::Unread::Open(2, "No such file or directory".into()))
        }

        fn glob(&self, _: &std::path::Path) -> Option<Vec<std::path::PathBuf>> {
            None
        }
    }

    fn loaded(pairs: &[(&str, &str)], passwords: bool) -> Result<(), String> {
        use crate::tls_files::{Kind, Load};
        let files = Given(vec![("/c/rsa.crt", RSA_CERT), ("/c/rsa.key", RSA_KEY), ("/c/ec.crt", EC_CERT), ("/c/ec.key", EC_KEY), ("/c/other.key", RSA_OTHER), ("/c/enc.key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n")]);
        let files_given = pairs.iter().flat_map(|(c, k)| [(Kind::Certificate, c.into(), "t.conf:3".to_string()), (Kind::Key, k.into(), "t.conf:4".to_string())]).collect();
        at_nginx("1.28", || Load { prefix: "/p".into(), files: files_given, passwords: passwords.then(|| "/c/passwords".into()) }.check(&files).map(|_| ()))
    }

    #[test]
    fn the_nth_key_is_compared_with_the_nth_certificate() {
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/rsa.key"), ("/c/ec.crt", "/c/ec.key")], false), Ok(()));
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/ec.key"), ("/c/ec.crt", "/c/rsa.key")], false), Ok(()));
        assert_eq!(loaded(&[("/c/ec.crt", "/c/ec.key"), ("/c/rsa.crt", "/c/rsa.key"), ("/c/ec.crt", "/c/ec.key")], false), Ok(()));
        assert_eq!(loaded(&[("/c/ec.crt", "/c/ec.key"), ("/c/rsa.crt", "/c/other.key")], false), Err("SSL_CTX_use_PrivateKey(\"/c/other.key\") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)".into()));
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/enc.key")], false).unwrap_err().split(" failed").next(), Some("cannot load certificate key \"/c/enc.key\": PEM_read_bio_PrivateKey()"));
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/enc.key")], true), Ok(()));
    }

    #[test]
    fn an_encrypted_key_without_passwords_is_worded_per_minor() {
        let pkcs8 = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert_eq!(no_password(RSA_KEY.as_bytes()), None);
        assert!(at_nginx("1.24", || no_password(pkcs8)).unwrap().ends_with("PEM_read_bio_PrivateKey:bad password read"));
        assert!(at_nginx("1.25", || no_password(pkcs8)).unwrap().ends_with("error:04800068:PEM routines::bad password read"));
        assert!(at_nginx("1.24", || no_password(LEGACY_SECRET.as_bytes())).unwrap().ends_with("PEM_do_header:bad password read"));
        assert!(at_nginx("1.25", || no_password(LEGACY_SECRET.as_bytes())).unwrap().ends_with("interrupted or cancelled error:04800068:PEM routines::bad password read"));
    }

    const PKCS8_SECRET: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAii1oWvlqPxXQICCAAw
DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEFCXKT9A2mrf18XpJhZ2zyQEgZAk
6s33HXalGVYSsy1ugjoKwKPjAJD/VlKrLThfnIhs9eh4maK54UjfN2OdonLDPeBZ
Ke8RlwscrqoqbVaLCA6Bbn7DiQHvVH92FmgIyZfx8B8eUwDarZb2BmheCtIXzvra
nhDsEq0uMASo1D9IrTzsuP2Kr2BEznMFDbQWVi7d+lQXzApZsMP0NcmIES32/+Q=
-----END ENCRYPTED PRIVATE KEY-----
";

    const LEGACY_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,65FAF78BC4AA68C763C19BFB82807583

kbJaM495e+AkOQYvc3PfWYZvgtmRF2isdEk+X35hQU/BlrUsKlls6GvCM7wpOPqM
Li/QTEeUHY8HChFNDicB+XZU4WXD0qCe8suLdhHh4jsbWOVm5GglBqelYRDNzQ7C
W1AyTGfKg9f/Qkd0VER+ufH1wb9cvl7hLxU2Y8yMoKc=
-----END EC PRIVATE KEY-----
";

    fn tried(minor: &str, key: &str, file: &str) -> Option<&'static str> {
        at_nginx(minor, || wrong_password(key.as_bytes(), &password_lines(file.as_bytes())))
    }

    #[test]
    fn password_lines_skip_empty_lines_and_carriage_returns() {
        assert_eq!(password_lines(b"one\r\n\ntwo"), vec![b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(password_lines(b"\n\n"), vec![Vec::<u8>::new()]);
    }

    #[test]
    fn a_pkcs8_key_is_accepted_when_any_line_decrypts_it() {
        assert_eq!(tried("1.31", PKCS8_SECRET, "secret\n"), None);
        assert_eq!(tried("1.31", PKCS8_SECRET, "wrong-secret\nsecret\n"), None);
    }

    #[test]
    fn a_pkcs8_key_no_line_decrypts_is_refused_per_minor() {
        assert!(tried("1.24", PKCS8_SECRET, "wrong-secret\nanother\n").unwrap().starts_with("error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt"));
        assert!(tried("1.25", PKCS8_SECRET, "wrong-secret\n").unwrap().ends_with("pkcs12 cipherfinal error:maybe wrong password"));
    }

    #[test]
    fn a_legacy_pem_key_is_decrypted_with_each_line() {
        assert_eq!(tried("1.31", LEGACY_SECRET, "wrong-secret\nsecret\n"), None);
        assert_eq!(tried("1.31", LEGACY_SECRET, "wrong-secret\n"), Some("error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"));
        assert!(tried("1.18", LEGACY_SECRET, "wrong-secret\n").unwrap().ends_with("PEM_do_header:bad decrypt"));
    }

    #[test]
    fn a_plain_key_is_not_tried() {
        assert_eq!(tried("1.31", "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n", "secret\n"), None);
    }
}
