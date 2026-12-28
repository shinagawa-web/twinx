use core::net::{IpAddr, SocketAddr};
use crate::nginx_version::{before, since};
use crate::tls_files::{begin_line, end_line, typed_key};

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const ED448: &[u8] = &[0x2b, 0x65, 0x71];
const DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const X448: &[u8] = &[0x2b, 0x65, 0x6f];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

const SCRYPT_MAX_MEM: u64 = 32 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum Public<'a> {
    Rsa(&'a [u8], &'a [u8]),
    Point(&'static [u8], std::borrow::Cow<'a, [u8]>),
    Scalar(Option<&'a [u8]>, &'a [u8]),
    Dsa(std::borrow::Cow<'a, [u8]>, usize),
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
    lines.find(|l| begin_line(l).is_some_and(typed_key)).is_some() && lines.next() == Some("Proc-Type: 4,ENCRYPTED")
}

pub fn password_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = bytes.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec()).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() { lines.push(Vec::new()) }
    lines
}

pub fn decrypted(key: &[u8], passwords: &[Vec<u8>]) -> Result<Option<(String, Vec<u8>)>, std::borrow::Cow<'static, str>> {
    if let Some((_, der)) = block(key, |name| name == "ENCRYPTED PRIVATE KEY") {
        if let Some(e) = illegal_scrypt(&der) { return Err(e.into()) }
        let Ok(info) = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der.as_slice()) else { return Ok(None) };
        let mut last = Err(bad_decrypt(false).into());
        for password in passwords {
            last = match info.encryption_algorithm.decrypt(password, info.encrypted_data.as_bytes()) {
                Ok(plain) if crate::tls_files::der_too_long(&plain) => Err(broken_pkcs8().into()),
                Ok(plain) => {
                    let found = key_content(&plain);
                    let read = pkcs8::SecretDocument::try_from(plain.as_slice()).is_ok().then(|| ("PRIVATE KEY".to_string(), plain));
                    if found { return Ok(read) }
                    Ok(read)
                }
                Err(pkcs8::pkcs5::Error::DecryptFailed) => Err(bad_decrypt(password.is_empty()).into()),
                Err(_) => Ok(None),
            };
        }
        return last;
    }
    match legacy_cipher(key).as_deref() {
        Some("IDEA-CBC") => return Err(unsupported_encryption().into()),
        Some(name) if !openssl_cipher(name) => return Err(unsupported_encryption().into()),
        Some("DES-CBC" | "SEED-CBC") if since("1.25") => return Err("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into()),
        _ => {}
    }
    let Some((name, cipher, iv, body)) = legacy(key) else { return Ok(None) };
    let mut last = None;
    for password in passwords {
        last = unpadded(cipher, &bytes_to_key(password, &iv[..8], cipher.size), &iv, &body);
        if last.as_deref().is_some_and(key_content) { break }
    }
    let plain = last.ok_or(legacy_bad_decrypt())?;
    if let Some(e) = crate::tls_files::key_der_error(&name, &plain) { return Err(e.into()) }
    Ok(Some((name, plain)))
}

fn key_content(der: &[u8]) -> bool {
    sequence(der).is_some_and(|fields| matches!(fields.first(), Some((0x02, _))))
}

pub fn illegal_scrypt(der: &[u8]) -> Option<&'static str> {
    let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der).ok()?;
    let scrypt = info.encryption_algorithm.pbes2()?.kdf.scrypt()?;
    let (n, r, p) = (scrypt.cost_parameter, u64::from(scrypt.block_size), u64::from(scrypt.parallelization));
    let odd = n < 2 || !n.is_power_of_two() || r == 0 || p == 0;
    if !odd && scrypt_memory(n, r, p).is_some_and(|bytes| bytes <= SCRYPT_MAX_MEM) { return None }
    Some(match (since("1.25"), odd) {
        (true, true) => "error:030000AB:digital envelope routines::illegal scrypt parameters error:030000AB:digital envelope routines::illegal scrypt parameters",
        (true, false) => "error:030000AC:digital envelope routines::memory limit exceeded error:030000AB:digital envelope routines::illegal scrypt parameters error:030000AC:digital envelope routines::memory limit exceeded error:030000AB:digital envelope routines::illegal scrypt parameters",
        (false, true) => "error:060B40AB:digital envelope routines:PKCS5_v2_scrypt_keyivgen:illegal scrypt parameters error:06074078:digital envelope routines:EVP_PBE_CipherInit:keygen failure error:23077073:PKCS12 routines:PKCS12_pbe_crypt:pkcs12 algor cipherinit error error:2306A075:PKCS12 routines:PKCS12_item_decrypt_d2i:pkcs12 pbe crypt error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib",
        (false, false) => "error:060B50AC:digital envelope routines:EVP_PBE_scrypt:memory limit exceeded error:060B40AB:digital envelope routines:PKCS5_v2_scrypt_keyivgen:illegal scrypt parameters error:06074078:digital envelope routines:EVP_PBE_CipherInit:keygen failure error:23077073:PKCS12 routines:PKCS12_pbe_crypt:pkcs12 algor cipherinit error error:2306A075:PKCS12 routines:PKCS12_item_decrypt_d2i:pkcs12 pbe crypt error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib",
    })
}

fn scrypt_memory(n: u64, r: u64, p: u64) -> Option<u64> {
    if 16 * r < 64 && n >= 1 << (16 * r) { return None }
    let blocks = p.checked_mul(128 * r)?;
    n.checked_add(2)?.checked_mul(128 * r)?.checked_add(blocks)
}

fn unsupported_encryption() -> &'static str {
    if since("1.25") { "error:04800072:PEM routines::unsupported encryption" } else { "error:0906B072:PEM routines:PEM_get_EVP_CIPHER_INFO:unsupported encryption" }
}

fn broken_pkcs8() -> &'static str {
    if since("1.25") {
        "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=PKCS8_PRIV_KEY_INFO error:11800065:PKCS12 routines::decode error"
    } else {
        "error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=PKCS8_PRIV_KEY_INFO error:2306A065:PKCS12 routines:PKCS12_item_decrypt_d2i:decode error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"
    }
}

fn openssl_cipher(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let mode = ["-CBC", "-CFB", "-CFB1", "-CFB8", "-OFB", "-ECB", "-CTR"].iter().find_map(|m| name.strip_suffix(m));
    let base = mode.unwrap_or(&name);
    matches!(base, "AES-128" | "AES-192" | "AES-256" | "AES128" | "AES192" | "AES256" | "CAMELLIA-128" | "CAMELLIA-192" | "CAMELLIA-256" | "CAMELLIA128" | "CAMELLIA192" | "CAMELLIA256" | "ARIA-128" | "ARIA-192" | "ARIA-256" | "ARIA128" | "ARIA192" | "ARIA256"
        | "DES" | "DES-EDE" | "DES-EDE3" | "DES3" | "DESX" | "IDEA" | "SEED" | "BF" | "BLOWFISH" | "CAST5" | "CAST" | "RC2" | "RC2-40" | "RC2-64" | "RC4" | "RC4-40" | "SM4" | "CHACHA20")
        || matches!(name.as_str(), "RC4-HMAC-MD5" | "ID-AES128-WRAP" | "ID-AES192-WRAP" | "ID-AES256-WRAP")
}

pub fn unknown_certificate(cert: &[u8]) -> Option<&'static str> {
    let (_, der) = block(cert, |name| ["TRUSTED CERTIFICATE", "CERTIFICATE", "X509 CERTIFICATE"].contains(&name))?;
    let cert = sequence(&der)?;
    let (0x30, tbs) = *cert.first()? else { return None };
    let tbs = items(tbs)?;
    let skip = usize::from(tbs.first()?.0 == 0xa0);
    let (0x30, spki) = *tbs.get(skip + 5)? else { return None };
    let (0x30, alg) = *items(spki)?.first()? else { return None };
    key_exchange_only(alg).then(|| if since("1.25") { "error:0A0000F7:SSL routines::unknown certificate type" } else { "error:140BF0F7:SSL routines:ssl_set_cert:unknown certificate type" })
}

pub fn plain_key(key: &[u8]) -> Option<(String, Vec<u8>)> {
    block(key, |name| name == "PRIVATE KEY")
}

pub fn unknown_key(name: &str, der: &[u8]) -> Option<&'static str> {
    if name != "PRIVATE KEY" { return None }
    let fields = sequence(der)?;
    let [(0x02, _), (0x30, alg), ..] = fields.as_slice() else { return None };
    key_exchange_only(alg).then(|| if since("1.25") { "error:0A0000F7:SSL routines::unknown certificate type" } else { "error:140C10F7:SSL routines:ssl_set_pkey:unknown certificate type" })
}

fn key_exchange_only(alg: &[u8]) -> bool {
    items(alg).and_then(|i| i.first().copied()).is_some_and(|(tag, oid)| tag == 0x06 && [X25519, X448].contains(&oid))
}

fn legacy_cipher(key: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(key);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    lines.find(|l| begin_line(l).is_some_and(typed_key))?;
    if lines.next()? != "Proc-Type: 4,ENCRYPTED" { return None }
    Some(lines.next()?.strip_prefix("DEK-Info: ")?.split_once(',')?.0.to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum Family { Aes, Des, Tdes, Camellia, Aria, Seed }

#[derive(Clone, Copy)]
struct Cipher { family: Family, size: usize, block: usize }

fn cipher(name: &str) -> Option<Cipher> {
    let (family, size) = match name {
        "AES-128-CBC" => (Family::Aes, 16), "AES-192-CBC" => (Family::Aes, 24), "AES-256-CBC" => (Family::Aes, 32),
        "DES-EDE3-CBC" => (Family::Tdes, 24), "DES-CBC" => (Family::Des, 8),
        "CAMELLIA-128-CBC" => (Family::Camellia, 16), "CAMELLIA-192-CBC" => (Family::Camellia, 24), "CAMELLIA-256-CBC" => (Family::Camellia, 32),
        "ARIA-128-CBC" => (Family::Aria, 16), "ARIA-192-CBC" => (Family::Aria, 24), "ARIA-256-CBC" => (Family::Aria, 32),
        "SEED-CBC" => (Family::Seed, 16),
        _ => return None,
    };
    Some(Cipher { family, size, block: if matches!(family, Family::Des | Family::Tdes) { 8 } else { 16 } })
}

fn legacy(key: &[u8]) -> Option<(String, Cipher, Vec<u8>, Vec<u8>)> {
    let text = String::from_utf8_lossy(key);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let name = lines.find_map(|l| begin_line(l).filter(|n| typed_key(n)))?.to_string();
    if lines.next()? != "Proc-Type: 4,ENCRYPTED" { return None }
    let (name_of_cipher, iv) = lines.next()?.strip_prefix("DEK-Info: ")?.split_once(',')?;
    let cipher = cipher(name_of_cipher)?;
    let block = cipher.block;
    let iv = (0..iv.len()).step_by(2).map(|i| iv.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<Vec<u8>>>()?;
    if iv.len() != block { return None }
    let end = format!("-----END {name}-----");
    let body: Vec<u8> = lines.take_while(|l| end_line(l) != Some(&end)).flat_map(|l| l.bytes().filter(|b| !b.is_ascii_whitespace())).collect();
    let body = crate::tls_files::base64(&body)?;
    (!body.is_empty() && body.len() % block == 0).then_some((name, cipher, iv, body))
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

fn unpadded(cipher: Cipher, key: &[u8], iv: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    match (cipher.family, cipher.size) {
        (Family::Des, _) => cbc_decrypted::<des::Des>(key, iv, body),
        (Family::Tdes, _) => cbc_decrypted::<des::TdesEde3>(key, iv, body),
        (Family::Aes, 16) => cbc_decrypted::<aes::Aes128>(key, iv, body),
        (Family::Aes, 24) => cbc_decrypted::<aes::Aes192>(key, iv, body),
        (Family::Aes, _) => cbc_decrypted::<aes::Aes256>(key, iv, body),
        (Family::Camellia, 16) => cbc_decrypted::<camellia::Camellia128>(key, iv, body),
        (Family::Camellia, 24) => cbc_decrypted::<camellia::Camellia192>(key, iv, body),
        (Family::Camellia, _) => cbc_decrypted::<camellia::Camellia256>(key, iv, body),
        (Family::Aria, 16) => cbc_decrypted::<aria::Aria128>(key, iv, body),
        (Family::Aria, 24) => cbc_decrypted::<aria::Aria192>(key, iv, body),
        (Family::Aria, _) => cbc_decrypted::<aria::Aria256>(key, iv, body),
        (Family::Seed, _) => crate::seed::cbc_decrypted(key, iv, body),
    }
}

fn cbc_decrypted<C>(key: &[u8], iv: &[u8], body: &[u8]) -> Option<Vec<u8>>
where
    C: cbc::cipher::BlockCipherDecrypt + cbc::cipher::KeyInit,
{
    use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
    let mut buf = body.to_vec();
    cbc::Decryptor::<C>::new_from_slices(key, iv).ok()?.decrypt_padded::<Pkcs7>(&mut buf).ok().map(<[u8]>::to_vec)
}

fn legacy_bad_decrypt() -> &'static str {
    if since("1.25") {
        "error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"
    } else {
        "error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt error:0906A065:PEM routines:PEM_do_header:bad decrypt"
    }
}

fn bad_decrypt(empty: bool) -> &'static str {
    if since("1.25") && empty {
        "error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:empty password error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:empty password"
    } else if since("1.25") {
        "error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:maybe wrong password error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:maybe wrong password"
    } else {
        "error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt error:23077074:PKCS12 routines:PKCS12_pbe_crypt:pkcs12 cipherfinal error error:2306A075:PKCS12 routines:PKCS12_item_decrypt_d2i:pkcs12 pbe crypt error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"
    }
}

pub fn mismatch(cert: &[u8], key: &[u8]) -> Option<&'static str> {
    let (name, key) = block(key, |name| name == "PRIVATE KEY" || typed_key(name))?;
    mismatched(cert, &name, &key)
}

pub fn mismatched(cert: &[u8], name: &str, key: &[u8]) -> Option<&'static str> {
    let (_, cert) = block(cert, |name| ["TRUSTED CERTIFICATE", "CERTIFICATE", "X509 CERTIFICATE"].contains(&name))?;
    let (theirs, curve) = certificate_key(&cert)?;
    let ours = match name {
        "PRIVATE KEY" => pkcs8_key(key)?,
        "RSA PRIVATE KEY" => rsa_key(key)?,
        "EC PRIVATE KEY" => ec_key(key, None)?,
        "DSA PRIVATE KEY" => dsa_key(key)?,
        _ => return None,
    };
    let differs = match (&theirs, &ours) {
        (Public::Rsa(n, e), Public::Rsa(m, f)) => n != m || e != f,
        (Public::Dsa(y, _), Public::Dsa(z, _)) => y != z,
        (Public::Point(EC, p), Public::Scalar(named, d)) if named.is_none_or(|named| Some(named) == curve) => {
            *p != ec_public(curve?, d, matches!(p.first(), Some(2 | 3)))?
        }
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
        let Some(name) = begin_line(line) else { continue };
        if wanted(name) { break name.to_string() }
    };
    let end = format!("-----END {name}-----");
    let mut body = Vec::new();
    for line in lines {
        if end_line(line) == Some(&end) { break }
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
    [RSA, EC, ED25519, ED448, DSA].into_iter().find(|known| *known == oid)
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

fn certificate_key(der: &[u8]) -> Option<(Public<'_>, Option<&[u8]>)> {
    let cert = sequence(der)?;
    let (0x30, tbs) = *cert.first()? else { return None };
    let tbs = items(tbs)?;
    let skip = usize::from(tbs.first()?.0 == 0xa0);
    let (0x30, spki) = *tbs.get(skip + 5)? else { return None };
    let spki = items(spki)?;
    let [(0x30, alg), (0x03, key)] = spki.as_slice() else { return None };
    let key = bits(key)?;
    let curve = match items(alg)?.get(1) {
        Some((0x06, oid)) => Some(*oid),
        _ => None,
    };
    let public = match algorithm(alg)? {
        RSA => rsa_public(key)?,
        DSA => {
            let [(0x02, p), ..] = dsa_params(alg)?[..] else { return None };
            let (0x02, y, _) = tlv(key)? else { return None };
            Public::Dsa(integer(y).into(), modulus_bits(integer(p)))
        }
        other => Public::Point(other, key.into()),
    };
    Some((public, curve))
}

fn rsa_key(der: &[u8]) -> Option<Public<'_>> {
    let fields = sequence(der)?;
    match fields.as_slice() {
        [(0x02, _), (0x02, n), (0x02, e), ..] => Some(Public::Rsa(integer(n), integer(e))),
        _ => None,
    }
}

fn dsa_params(alg: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let (0x30, params) = *items(alg)?.get(1)? else { return None };
    items(params)
}

fn dsa_key(der: &[u8]) -> Option<Public<'_>> {
    let fields = sequence(der)?;
    match fields.as_slice() {
        [(0x02, _), (0x02, p), (0x02, _), (0x02, _), (0x02, y), (0x02, _), ..] => Some(Public::Dsa(integer(y).into(), modulus_bits(integer(p)))),
        _ => None,
    }
}

fn dsa_pkcs8_key<'a>(alg: &'a [u8], private: &'a [u8]) -> Option<Public<'a>> {
    use crypto_bigint::{BoxedUint, Odd, modular::{BoxedMontyForm, BoxedMontyParams}};
    let [(0x02, p), (0x02, _), (0x02, g)] = dsa_params(alg)?[..] else { return None };
    let (0x02, x, _) = tlv(private)? else { return None };
    let (p, g, x) = (integer(p), integer(g), integer(x));
    let precision = u32::try_from(p.len().max(g.len()) * 8).ok()?.next_multiple_of(64);
    let modulus = Option::<Odd<BoxedUint>>::from(Odd::new(BoxedUint::from_be_slice(p, precision).ok()?))?;
    let params = BoxedMontyParams::new(modulus);
    let base = BoxedMontyForm::new(BoxedUint::from_be_slice(g, precision).ok()?, &params);
    let exponent = BoxedUint::from_be_slice_vartime(x);
    let y = base.pow(&exponent).retrieve().to_be_bytes();
    Some(Public::Dsa(integer(&y).to_vec().into(), modulus_bits(p)))
}

pub fn dsa_pkcs8_broken(der: &[u8]) -> bool {
    let Some(fields) = sequence(der) else { return false };
    let [(0x02, _), (0x30, alg), (0x04, private), ..] = fields.as_slice() else { return false };
    algorithm(alg) == Some(DSA) && !matches!(tlv(private), Some((0x02, _, [])))
}

fn ec_key<'a>(der: &'a [u8], named: Option<&'a [u8]>) -> Option<Public<'a>> {
    let fields = sequence(der)?;
    let [(0x02, _), (0x04, private), rest @ ..] = fields.as_slice() else { return None };
    if let Some((_, public)) = rest.iter().find(|(tag, _)| *tag == 0xa1) {
        let (0x03, key, _) = tlv(public)? else { return None };
        return Some(Public::Point(EC, bits(key)?.into()));
    }
    let curve = match rest.iter().find(|(tag, _)| *tag == 0xa0) {
        Some((_, params)) => match tlv(params)? {
            (0x06, oid, _) => Some(oid),
            _ => named,
        },
        None => named,
    };
    Some(Public::Scalar(curve, private))
}

fn ec_public(curve: &[u8], private: &[u8], compress: bool) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    Some(match curve {
        P256 => p256::SecretKey::from_slice(private).ok()?.public_key().to_sec1_point(compress).as_bytes().to_vec(),
        P384 => p384::SecretKey::from_slice(private).ok()?.public_key().to_sec1_point(compress).as_bytes().to_vec(),
        P521 => p521::SecretKey::from_slice(private).ok()?.public_key().to_sec1_point(compress).as_bytes().to_vec(),
        _ => return None,
    })
}

fn pkcs8_key(der: &[u8]) -> Option<Public<'_>> {
    let fields = sequence(der)?;
    let [(0x02, _), (0x30, alg), (0x04, private), rest @ ..] = fields.as_slice() else { return None };
    match algorithm(alg)? {
        RSA => rsa_key(private),
        DSA => dsa_pkcs8_key(alg, private),
        EC => {
            let named = match items(alg)?.get(1) {
                Some((0x06, oid)) => Some(*oid),
                _ => None,
            };
            ec_key(private, named)
        }
        other => match rest.iter().find(|(tag, _)| *tag == 0x81) {
            Some((_, public)) => Some(Public::Point(other, bits(public)?.into())),
            None if other == ED25519 => Some(Public::Point(ED25519, ed25519_public(private)?.into())),
            None if other == ED448 => Some(Public::Point(ED448, ed448_public(private)?.into())),
            None => None,
        },
    }
}

fn ed25519_public(private: &[u8]) -> Option<Vec<u8>> {
    let (0x04, seed, _) = tlv(private)? else { return None };
    let seed: &[u8; 32] = seed.try_into().ok()?;
    Some(ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes().to_vec())
}

const SECURITY_BITS: usize = 112;
pub const OPENSSL_3_RSA_BITS: usize = 1963;
const WEAK_SIGNATURES: [&[u8]; 7] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x02],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x03],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
    &[0x2b, 0x0e, 0x03, 0x02, 0x1d],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01],
    &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03],
];

fn modulus_bits(n: &[u8]) -> usize {
    n.first().map_or(0, |&top| n.len() * 8 - top.leading_zeros() as usize)
}

fn modulus_strong(bits: usize) -> bool {
    bits >= 2048
}

fn rsa_strong(bits: usize) -> bool {
    if since("1.25") { bits >= OPENSSL_3_RSA_BITS } else { modulus_strong(bits) }
}

fn key_strong(der: &[u8]) -> Option<bool> {
    Some(match certificate_key(der)?.0 {
        Public::Rsa(n, _) => rsa_strong(modulus_bits(n)),
        Public::Dsa(_, bits) => modulus_strong(bits),
        Public::Point(EC, point) => {
            let field = match point.first()? { 0x04 => (point.len() - 1) / 2, _ => point.len() - 1 };
            field * 8 >= 2 * SECURITY_BITS
        }
        Public::Point(..) | Public::Scalar(..) => true,
    })
}

fn digest_strong(der: &[u8]) -> Option<bool> {
    let cert = sequence(der)?;
    let [(0x30, tbs), (0x30, alg), ..] = cert.as_slice() else { return None };
    let tbs = items(tbs)?;
    let skip = usize::from(tbs.first()?.0 == 0xa0);
    let (issuer, subject) = (tbs.get(skip + 2)?, tbs.get(skip + 4)?);
    if issuer == subject { return Some(true) }
    let (0x06, oid) = *items(alg)?.first()? else { return None };
    Some(!WEAK_SIGNATURES.contains(&oid))
}

const AUTHORITY_INFO_ACCESS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

const OCSP_ACCESS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

fn tbs_fields(der: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let cert = sequence(der)?;
    let (0x30, tbs) = *cert.first()? else { return None };
    items(tbs)
}

fn names(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let tbs = tbs_fields(der)?;
    let skip = usize::from(tbs.first()?.0 == 0xa0);
    Some((tbs.get(skip + 2)?.1, tbs.get(skip + 4)?.1))
}

fn ocsp_responder(der: &[u8]) -> Option<Option<String>> {
    let tbs = tbs_fields(der)?;
    let Some((_, wrapped)) = tbs.iter().find(|(tag, _)| *tag == 0xa3) else { return Some(None) };
    let extensions = sequence(wrapped)?;
    Some(extensions.iter().filter_map(|(_, e)| items(e)).find_map(|e| {
        let (Some((0x06, AUTHORITY_INFO_ACCESS)), Some((0x04, value))) = (e.first().copied(), e.last().copied()) else { return None };
        sequence(value)?.iter().filter_map(|(_, a)| items(a)).find_map(|a| match a.as_slice() {
            [(0x06, OCSP_ACCESS), (0x86, url)] if !url.is_empty() => Some(String::from_utf8_lossy(url).into_owned()),
            _ => None,
        })
    }))
}

pub fn responder_error(url: &str, host: &dyn crate::host::Host) -> Option<String> {
    responder_fault(url, host).map(|e| format!("{e} in the certificate"))
}

pub fn responder_fault(url: &str, host: &dyn crate::host::Host) -> Option<String> {
    responder_addrs(url, host).err()
}

pub fn responder_addrs(url: &str, host: &dyn crate::host::Host) -> Result<Vec<SocketAddr>, String> {
    let rest = url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &url[7..]).filter(|r| !r.is_empty());
    let Some(rest) = rest else { return Err(format!("invalid URL prefix in OCSP responder \"{url}\"")) };
    let refused = |e: &str| format!("{e} in OCSP responder \"{rest}\"");
    if let Some(e) = crate::addr::unix_error(rest, true).or_else(|| crate::addr::url_error(rest, true, false)) { return Err(refused(&e)) }
    if crate::addr::unix_url(rest).is_some() { return Ok(Vec::new()) }
    let (name, port) = name_and_port(rest);
    if let Some(ip) = literal(name) { return Ok(vec![SocketAddr::new(ip, port)]) }
    let found = if host.asks_system() { crate::addr::addresses(host, name, port) } else { Vec::new() };
    let missing = if host.asks_system() { found.is_empty() } else { crate::addr::not_found(host, name) };
    if missing { Err(refused("host not found")) } else { Ok(found) }
}

pub fn responder_literal(url: &str) -> Option<SocketAddr> {
    let rest = url.get(7..).filter(|r| crate::addr::url_error(r, true, false).is_none())?;
    let (name, port) = name_and_port(rest);
    literal(name).map(|ip| SocketAddr::new(ip, port))
}

pub fn name_and_port(rest: &str) -> (&str, u16) {
    let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    let port = authority.rsplit_once(':').filter(|(name, _)| !name.starts_with('[') || name.ends_with(']'));
    port.map_or((authority, 80), |(name, port)| (name, port.parse().unwrap_or(80)))
}

fn literal(name: &str) -> Option<IpAddr> {
    match name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) { Some(ip) => ip.parse().ok(), None => crate::addr::ip_literal(name) }
}

pub fn stapling_ignored(chain: &[Vec<u8>], store: &[Vec<u8>], responder: Option<&str>, host: &dyn crate::host::Host) -> Option<String> {
    let leaf = chain.first()?;
    let (issuer, _) = names(leaf)?;
    if !chain[1..].iter().chain(store).any(|c| names(c).is_some_and(|(_, subject)| subject == issuer)) { return Some("issuer certificate not found for certificate".into()) }
    let url = match responder.filter(|r| !r.is_empty()) { Some(url) => Some(url.to_string()), None => ocsp_responder(leaf)? };
    url.map_or_else(|| Some("no OCSP responder URL in the certificate".into()), |url| responder_error(&url, host))
}

fn digest_checked() -> bool {
    before("1.31")
}

pub fn weak_certificate(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    let mut certs = crate::tls_files::certificates(bytes).into_iter();
    let leaf = certs.next()?;
    if key_strong(&leaf) == Some(false) {
        return Some(("SSL_CTX_use_certificate", if since("1.25") { "error:0A00018F:SSL routines::ee key too small" } else { "error:140AB18F:SSL routines:SSL_CTX_use_certificate:ee key too small" }));
    }
    if digest_checked() && digest_strong(&leaf) == Some(false) {
        return Some(("SSL_CTX_use_certificate", if since("1.25") { "error:0A00018E:SSL routines::ca md too weak" } else { "error:140AB18E:SSL routines:SSL_CTX_use_certificate:ca md too weak" }));
    }
    for ca in certs {
        if key_strong(&ca) == Some(false) {
            return Some(("SSL_CTX_set0_chain", if since("1.25") { "error:0A00018D:SSL routines::ca key too small" } else { "error:1415418D:SSL routines:ssl_cert_set0_chain:ca key too small" }));
        }
        if digest_checked() && digest_strong(&ca) == Some(false) {
            return Some(("SSL_CTX_set0_chain", if since("1.25") { "error:0A00018E:SSL routines::ca md too weak" } else { "error:1415418E:SSL routines:ssl_cert_set0_chain:ca md too weak" }));
        }
    }
    None
}

pub fn weak_dhparam(bytes: &[u8]) -> Option<&'static str> {
    if before("1.20") { return None }
    let (_, der) = block(bytes, |name| name == "DH PARAMETERS" || name == "X9.42 DH PARAMETERS")?;
    let fields = sequence(&der)?;
    let [(0x02, p), ..] = fields.as_slice() else { return None };
    (!modulus_strong(modulus_bits(integer(p)))).then(|| if since("1.25") { "error:0A00018A:SSL routines::dh key too small" } else { "error:1408518A:SSL routines:ssl3_ctx_ctrl:dh key too small" })
}

fn ed448_public(private: &[u8]) -> Option<Vec<u8>> {
    let (0x04, seed, _) = tlv(private)? else { return None };
    let seed = ed448_goldilocks::SecretKey::try_from(seed).ok()?;
    Some(ed448_goldilocks::SigningKey::from(&seed).verifying_key().to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{NginxVersion, with};

    fn at_nginx<R>(minor: &str, f: impl FnOnce() -> R) -> R {
        with(Some(NginxVersion::find(minor).unwrap()), f)
    }

    const AIA_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBpzCCAU2gAwIBAgIUerS6KTv8Bgq+Mqnh2qsdGoHKQ90wCgYIKoZIzj0EAwIw\nDjEMMAoGA1UEAwwDYWlhMB4XDTI2MTIyMTA2NDQzN1oXDTM2MTIxODA2NDQzN1ow\nDjEMMAoGA1UEAwwDYWlhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHBdEBYMV\n+H7b7R15ahLqnouHVT06zX9jvcj4XFyLCgxdmPyUrZfzGlMP3pwcVCMII+1XpKMd\nzMH2+tynrSNSa6OBiDCBhTAdBgNVHQ4EFgQU2jdwcs+/DIbzqprEJem4zrd0JTEw\nHwYDVR0jBBgwFoAU2jdwcs+/DIbzqprEJem4zrd0JTEwDwYDVR0TAQH/BAUwAwEB\n/zAyBggrBgEFBQcBAQQmMCQwIgYIKwYBBQUHMAGGFmh0dHA6Ly8xMjcuMC4wLjE6\nODA4MS8wCgYIKoZIzj0EAwIDSAAwRQIhAOKIa5mD6TavML/flHZFE+uI6PqbaYY7\nqNxmWQY9RnTPAiBpwBW0B18VJqWMA/P0m/C4iK5AoaIbpmHtdo1Mosh1ew==\n-----END CERTIFICATE-----\n";

    use crate::report::tests::unresolved;

    #[test]
    fn a_responder_is_split_into_its_name_and_port() {
        for (url, addr) in [("http://127.0.0.1", Some("127.0.0.1:80")), ("http://127.0.0.1:81?a:b", Some("127.0.0.1:81")), ("http://[::1]/x", Some("[::1]:80")), ("http://[::1]:82/", Some("[::1]:82")), ("http://127.0.0.1:99999/", None), ("http://localhost/", None)] {
            assert_eq!(responder_literal(url), addr.map(|a| a.parse().unwrap()), "{url}");
        }
        assert_eq!(name_and_port("ocsp.example:8081/a"), ("ocsp.example", 8081));
        assert_eq!(name_and_port("[::1]/a"), ("[::1]", 80));
    }

    #[test]
    fn stapling_is_ignored_when_the_responder_does_not_resolve() {
        let aia = crate::tls_files::certificates(AIA_CERT.as_bytes());
        let names = ["nosuch.invalid".to_string(), "a.invalid".to_string(), "127.0.0.1".to_string()];
        let ignored = |url: &str| stapling_ignored(&aia, &aia, Some(url), &unresolved(&names));
        for rest in ["nosuch.invalid", "nosuch.invalid/", "NoSuch.invalid:81/a:b", "nosuch.invalid?a"] {
            assert_eq!(ignored(&format!("http://{rest}")), Some(format!("host not found in OCSP responder \"{rest}\" in the certificate")), "{rest}");
        }
        assert_eq!(ignored("http://nosuch.invalid:0/").as_deref(), Some("invalid port in OCSP responder \"nosuch.invalid:0/\" in the certificate"));
        for url in ["http://other.invalid/", "http://127.0.0.1/", "http://[::1]/", "http://unix:/nosuch.invalid", "http://a.nosuch.invalid/"] {
            assert_eq!(ignored(url), None, "{url}");
        }
        assert_eq!(stapling_ignored(&aia, &[], Some("http://nosuch.invalid/"), &unresolved(&names)).as_deref(), Some("issuer certificate not found for certificate"));
        let mut own = aia[0].clone();
        let at = own.windows(9).position(|w| w == b"127.0.0.1").unwrap();
        own[at..at + 9].copy_from_slice(b"a.invalid");
        assert_eq!(stapling_ignored(&[own], &aia, None, &unresolved(&names)).as_deref(), Some("host not found in OCSP responder \"a.invalid:8081/\" in the certificate"));
        let asking = crate::conf::tests::Literals;
        assert_eq!(stapling_ignored(&aia, &aia, Some("http://nosuch.invalid/"), &asking).as_deref(), Some("host not found in OCSP responder \"nosuch.invalid/\" in the certificate"));
        assert_eq!(stapling_ignored(&aia, &aia, Some("http://127.0.0.1/"), &asking), None);
    }

    #[test]
    fn a_responder_that_does_not_resolve_is_a_warning_in_http_and_stream() {
        let names = ["nosuch.invalid".to_string()];
        let warnings = |block: &str, names: &[String]| {
            let text = format!("events {{ }}\n{block} {{\nserver {{\nlisten 443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\nssl_stapling on;\nssl_trusted_certificate a.crt;\nssl_stapling_responder http://nosuch.invalid/;\nreturn 200;\n}}\n}}\n");
            let report = crate::report::tests::checked_unresolved(&text, vec![("/c/a.crt", RSA_2048), ("/c/a.key", RSA_2048_KEY)], names);
            (report.error.map(|e| e.message), report.warnings.into_iter().map(|w| (w.message, w.at)).collect::<Vec<_>>())
        };
        for v in crate::nginx_version::VERSIONS {
            with(Some(v), || for block in ["http", "stream"] {
                if block == "stream" && before("1.27") {
                    assert_eq!(warnings(block, &names), (Some("\"ssl_stapling\" directive is not allowed here".into()), Vec::new()), "{}", v.minor);
                    continue
                }
                let ignored = "\"ssl_stapling\" ignored, host not found in OCSP responder \"nosuch.invalid/\" in the certificate \"/c/a.crt\"";
                assert_eq!(warnings(block, &names), (None, vec![(ignored.into(), None)]), "{} {block}", v.minor);
                assert_eq!(warnings(block, &[]), (None, Vec::new()), "{} {block}", v.minor);
            });
        }
    }

    #[test]
    fn stapling_is_ignored_without_an_issuer_or_a_responder() {
        let der = |pem: &str| crate::tls_files::certificates(pem.as_bytes());
        let (plain, aia) = (der(RSA_CERT), der(AIA_CERT));
        assert_eq!(stapling_ignored(&plain, &[], None, &unresolved(&[])).as_deref(), Some("issuer certificate not found for certificate"));
        assert_eq!(stapling_ignored(&plain, &[], Some("http://127.0.0.1:8081/"), &unresolved(&[])).as_deref(), Some("issuer certificate not found for certificate"));
        assert_eq!(stapling_ignored(&aia, &plain, None, &unresolved(&[])).as_deref(), Some("issuer certificate not found for certificate"));
        assert_eq!(stapling_ignored(&plain, &plain, None, &unresolved(&[])).as_deref(), Some("no OCSP responder URL in the certificate"));
        assert_eq!(stapling_ignored(&plain, &plain, Some(""), &unresolved(&[])).as_deref(), Some("no OCSP responder URL in the certificate"));
        assert_eq!(stapling_ignored(&plain, &plain, Some("http://127.0.0.1:8081/"), &unresolved(&[])), None);
        assert_eq!(stapling_ignored(&[aia[0].clone(), aia[0].clone()], &[], None, &unresolved(&[])), None);
        assert_eq!(stapling_ignored(&aia, &aia, None, &unresolved(&[])), None);
    }

    #[test]
    fn stapling_in_stream_gives_the_warnings_of_http_from_1_27() {
        let at = |minor: &str, block: &str, body: &str| {
            let text = format!("events {{ }}\n{block} {{\nserver {{\nlisten 443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n{body}\nreturn 200;\n}}\n}}\n");
            let report = with(NginxVersion::find(minor).ok(), || crate::report::tests::checked_uploaded(&text, vec![("/c/a.crt", RSA_2048), ("/c/a.key", RSA_2048_KEY)]));
            (report.error.map(|e| e.message), report.warnings.into_iter().map(|w| w.message).collect::<Vec<_>>())
        };
        for (body, why) in [
            ("ssl_stapling on;", Some("issuer certificate not found for certificate")),
            ("ssl_stapling on; ssl_trusted_certificate a.crt;", Some("no OCSP responder URL in the certificate")),
            ("ssl_stapling on; ssl_trusted_certificate a.crt; ssl_stapling_responder http://127.0.0.1:0/;", Some("invalid port in OCSP responder \"127.0.0.1:0/\" in the certificate")),
            ("ssl_stapling on; ssl_trusted_certificate a.crt; ssl_stapling_responder http://127.0.0.1:81/;", None),
            ("ssl_stapling off; ssl_stapling_responder http://127.0.0.1:0/;", None),
        ] {
            let want = (None, why.map(|w| format!("\"ssl_stapling\" ignored, {w} \"/c/a.crt\"")).into_iter().collect());
            for v in crate::nginx_version::VERSIONS {
                assert_eq!(at(v.minor, "http", body), want, "{} {body}", v.minor);
                if with(Some(v), || crate::nginx_version::since("1.27")) {
                    assert_eq!(at(v.minor, "stream", body), want, "{} {body}", v.minor);
                } else {
                    assert_eq!(at(v.minor, "stream", body), (Some("\"ssl_stapling\" directive is not allowed here".into()), Vec::new()), "{} {body}", v.minor);
                }
            }
        }
        let conflict = "\"ssl_stapling\" is incompatible with \"ssl_certificate_compression\"";
        assert_eq!(at("1.31", "stream", "ssl_stapling on; ssl_certificate_compression on;"), (Some(conflict.into()), Vec::new()));
    }

    #[test]
    fn stapling_is_ignored_with_an_invalid_responder_url() {
        let aia = crate::tls_files::certificates(AIA_CERT.as_bytes());
        let ignored = |url: &str| stapling_ignored(&aia, &aia, Some(url), &unresolved(&[]));
        for (url, want) in [
            ("https://127.0.0.1/", "invalid URL prefix in OCSP responder \"https://127.0.0.1/\" in the certificate"),
            ("http://", "invalid URL prefix in OCSP responder \"http://\" in the certificate"),
            ("http://127.0.0.1:0/", "invalid port in OCSP responder \"127.0.0.1:0/\" in the certificate"),
            ("http:///ocsp", "no host in OCSP responder \"/ocsp\" in the certificate"),
            ("http://[::1/", "invalid host in OCSP responder \"[::1/\" in the certificate"),
            ("http://[x]/", "invalid IPv6 address in OCSP responder \"[x]/\" in the certificate"),
            ("http://unix:", "no path in the unix domain socket in OCSP responder \"unix:\" in the certificate"),
        ] {
            assert_eq!(ignored(url).as_deref(), Some(want), "{url}");
        }
        assert!(ignored(&format!("http://unix:/{}", "a".repeat(107))).unwrap().starts_with("too long path in the unix domain socket in OCSP responder \"unix:/a"));
        for url in ["HTTP://127.0.0.1:8081/", "http://ocsp.example/", "http://[::1]:81/", "http://unix:/a:/b"] {
            assert_eq!(ignored(url), None, "{url}");
        }
        let mut own = aia[0].clone();
        let at = own.windows(7).position(|w| w == b"http://").unwrap();
        own[at..at + 7].copy_from_slice(b"ftpx://");
        assert_eq!(stapling_ignored(&[own.clone()], &aia, None, &unresolved(&[])).as_deref(), Some("invalid URL prefix in OCSP responder \"ftpx://127.0.0.1:8081/\" in the certificate"));
        assert_eq!(stapling_ignored(&[own], &aia, Some("http://127.0.0.1/"), &unresolved(&[])), None);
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

    const ED448_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBZjCB56ADAgECAhQM9x8h5wABJmG6OgjM3FcRnKxZfTAFBgMrZXEwFDESMBAG
A1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODExMDM0NloXDTM2MTIxNTExMDM0Nlow
FDESMBAGA1UEAwwJbG9jYWxob3N0MEMwBQYDK2VxAzoAvpTZQ3mGVZsb97mTxFwW
HGsGSo8ATAAXYV6jzKNIp0ZK7FcWAofkuSTi0H9LWNPQjKgJYEaSU4kAozIwMDAd
BgNVHQ4EFgQUzU275knG0F5dBAFyImnWsmiKOdcwDwYDVR0TAQH/BAUwAwEB/zAF
BgMrZXEDcwCtXsWEAPkFqEB6vwcYzA/vGlyAmss9QcIKn6qIa8JHJZeB6GPqqjOH
8sntP3g5GqaNjA49LXAuOABnMrW/kKzSSRQSxuLPlqPBFA7yjOQfRbTwJl8Xi2og
+lpOfo0p+cmMc77Jiob0nSe485c3Qft4DgA=
-----END CERTIFICATE-----
";
    const ED448_KEY: &str = "-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOSsYnimM224o4SWh6fJ1B7kSPtaXbKlxoErod4OBxQlz
3lbIYCic5gylkg+KFhsye0HTEuiyQhN1rw==
-----END PRIVATE KEY-----
";
    const ED448_OTHER_KEY: &str = "-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOeA3vGGae4qp681bU530cRwG5S4XvuLfbnQ8dPKK7uB0
lGw+DqrIZ9Kj5jSagXEKKOfPw4P/fHIhVA==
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
    const EC_NO_PUBLIC: &str = "-----BEGIN EC PRIVATE KEY-----
MDECAQEEICOSrSG6MMvAXA91lzKIpuj1UYzuxu1v/keUzXhCPUQMoAoGCCqGSM49
AwEH
-----END EC PRIVATE KEY-----
";
    const EC_OTHER_NO_PUBLIC: &str = "-----BEGIN EC PRIVATE KEY-----
MDECAQEEIP2DHq3hMJUcxTxU7fPErAgLh3uzyFSyxFUYEYpnDOWmoAoGCCqGSM49
AwEH
-----END EC PRIVATE KEY-----
";
    const P384_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBmTCCAR+gAwIBAgIUEl+EanZMKySYHchuXk9V10EmFIgwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODEwNDIxMFoXDTM2MTIxNTEw
NDIxMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MHYwEAYHKoZIzj0CAQYFK4EEACID
YgAEcSgTIQi/oDx0MSpL9nQ8hSV17j7tUvbcWU2VbxH+X+xo5yULjcOtrCe/How8
9gAOBhmeTOs+0CI2TxEjzd/ENIUcSbEVD1GEn4ArjTYdw6SLW2L70FpSqkwEWTLJ
kjaNozIwMDAdBgNVHQ4EFgQUfwUAvLuWi92qrRv6Xv0vxcwrEMYwDwYDVR0TAQH/
BAUwAwEB/zAKBggqhkjOPQQDAgNoADBlAjEAkBK4ohw9iawPuQXCY+nNBpf9UXb0
hwedybYC7a7VnZSDqsv0h4zrHd0NhcLEBkHbAjBwOnWTO+799LMC9WC9hltaDJgR
GgU17VBD6nEolA+tOflBfLefbGHMuZxNUuIU16w=
-----END CERTIFICATE-----
";
    const P384_NO_PUBLIC: &str = "-----BEGIN EC PRIVATE KEY-----
MD4CAQEEMLyjflzYXC5y0k8/83rqAR1FP+qr0xinJHVcQzUsP3LkmrTWMya5ePUc
LC83Ymydr6AHBgUrgQQAIg==
-----END EC PRIVATE KEY-----
";
    const P521_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIB4zCCAUWgAwIBAgIUJYLhDBnjEwllLqMQkovRNst9xX4wCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODEwNDIxMFoXDTM2MTIxNTEw
NDIxMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIGbMBAGByqGSM49AgEGBSuBBAAj
A4GGAAQA/e3YPWeeLJ6wjEi+ZYPHRRfu323Xp/BiozLX0IsUyAjTjZgbhvn1OzUm
jTCmps94Y64tHZripz/d9/MRe9FUhyEB9lnuVkTCh2Nv57UYNVwbjL8CVlN629BG
Ze0+xETpcfjk0JMxfikTcOg0WlWBwVDfmTwAO6EkwrUcpUbmspzLzVijMjAwMB0G
A1UdDgQWBBTiJ3UCxWaJbe9IUiXFCjRTC6+/ljAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA4GLADCBhwJCAP6qNIFvcpCVKpPPjGBSBwwAmSWSMJaDw0ELIcmT
BunUoxKVkES6mEV9H6ulkl3rzcgqjwZazxuuLeuy7nuIz/pTAkEJBFu+5Y49ettZ
4I3HIAOpaRqNZZ5JszOv8cqQD0bvB+JcW0epRt3jwzTLnZEHHRG65YO3D8/maB/k
5r+NsM/0JQ==
-----END CERTIFICATE-----
";
    const P521_NO_PUBLIC: &str = "-----BEGIN EC PRIVATE KEY-----
MFACAQEEQgH2eop2esgElphGU3MAh/wSOurKZYK2v5AVoxsAlyAgmyogEUq7ucXQ
Swr27b85sUvzBYEzuOfYRysbIYJnsYGWeKAHBgUrgQQAIw==
-----END EC PRIVATE KEY-----
";
    const EC_DES_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-CBC,297EF0155992A214

hwhcaVmsm0XT4ntgMouZ1Mzz/m+RS2MPvT/Q2CTfVgguPCsgAHdCfImRFXEBBrLp
isUxkBmlX7VIh/iN8nzUfHcNMan0CIqtbnLMvbi4g/FqDuJzsJ3sqcTkmzB7iB88
4Y552bPHit+KgwnYrnVmUolV8mkHfSUApkLrhhp3gPE=
-----END EC PRIVATE KEY-----
";
    const EC_IDEA_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: IDEA-CBC,5C329CEF75568DB0

A1baSyfgU+cMLOGQ3oE6mmfeUceJHhtPC1AbmxE4AefAqSrQ7wwduOXGfJQkMbR6
xof1pMEEpHaFM1kbG1bSqubuuBBeRGwtlgT1cyixAv6yb5cUfDH8cegTBTNbrvft
QLemF5RMel56qd6z4+PcHxNHvXgAqm6eXMKbYLS7wzQ=
-----END EC PRIVATE KEY-----
";
    const EC_SEED_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: SEED-CBC,3F22791F5610826455999834198140C2

CAdGOrgDTjljVEryncUJl1z1JZDkVjQM5yQzTz2FghwysCGjr6zhh6zxZ/gETueL
PuW5av4VshAf2s9SsuMcia5GyQiSIam+jtcNmg7Xxu5VBIroXUdBMOa3gLWR4sQi
OfAYpYz4EPd/tye6KhptveyRzV3hvozxjH3+R9QHlA8=
-----END EC PRIVATE KEY-----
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
    fn ec_keys_without_the_public_point_are_derived_from_the_scalar() {
        assert_eq!(compared("1.24", EC_CERT, EC_NO_PUBLIC), None);
        assert_eq!(compared("1.24", EC_CERT, EC_OTHER_NO_PUBLIC), OLD);
        assert_eq!(compared("1.27", EC_CERT, EC_OTHER_NO_PUBLIC), NEW);
        assert_eq!(compared("1.28", P384_CERT, P384_NO_PUBLIC), None);
        assert_eq!(compared("1.28", P521_CERT, P521_NO_PUBLIC), None);
        assert_eq!(compared("1.28", P521_CERT, EC_NO_PUBLIC), None);
        assert_eq!(compared("1.28", RSA_CERT, EC_NO_PUBLIC), None);
    }

    #[test]
    fn ed25519_keys_without_the_public_key_are_derived_from_the_seed() {
        assert_eq!(compared("1.24", ED_SEEDED_CERT, ED_SEED), None);
        assert_eq!(compared("1.24", ED_SEEDED_CERT, ED_OTHER_SEED), OLD);
        assert_eq!(compared("1.28", ED_SEEDED_CERT, ED_OTHER_SEED), NEW);
        assert_eq!(compared("1.28", RSA_CERT, ED_SEED), None);
    }

    #[test]
    fn ed448_keys_without_the_public_key_are_derived_from_the_seed() {
        assert_eq!(compared("1.24", ED448_CERT, ED448_KEY), None);
        assert_eq!(compared("1.24", ED448_CERT, ED448_OTHER_KEY), OLD);
        assert_eq!(compared("1.28", ED448_CERT, ED448_OTHER_KEY), NEW);
        assert_eq!(compared("1.28", RSA_CERT, ED448_KEY), None);
    }

    #[test]
    fn keys_of_another_type_or_without_a_public_part_are_not_decided() {
        assert_eq!(compared("1.28", RSA_CERT, EC_KEY), None);
        assert_eq!(compared("1.28", EC_CERT, RSA_KEY), None);
        assert_eq!(compared("1.28", ED_CERT, ED_KEY), None);
        assert_eq!(compared("1.28", RSA_CERT, ED_KEY), None);
    }

    struct Given<'a>(Vec<(&'static str, &'a str)>);

    impl crate::config::Files for Given<'_> {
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
        loaded_at("1.28", pairs, passwords)
    }

    fn loaded_at(minor: &str, pairs: &[(&str, &str)], passwords: bool) -> Result<(), String> {
        use crate::tls_files::{Kind, Load};
        let files = Given(vec![("/c/rsa.crt", RSA_2048), ("/c/rsa.key", RSA_2048_KEY), ("/c/ec.crt", EC_CERT), ("/c/ec.key", EC_KEY), ("/c/other.key", RSA_2048_OTHER), ("/c/enc.key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n")]);
        let files_given = pairs.iter().flat_map(|(c, k)| [(Kind::Certificate, c.into(), "t.conf:3".to_string()), (Kind::Key, k.into(), "t.conf:4".to_string())]).collect();
        at_nginx(minor, || Load { prefix: "/p".into(), module: "", files: files_given, passwords: passwords.then(|| "/c/passwords".into()), stapling: None }.check(&files, &crate::conf::tests::Literals, &mut Vec::new()).map(|_| ()))
    }

    #[test]
    fn the_nth_key_is_compared_with_the_nth_certificate() {
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/rsa.key"), ("/c/ec.crt", "/c/ec.key")], false), Ok(()));
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/ec.key"), ("/c/ec.crt", "/c/rsa.key")], false), Ok(()));
        assert_eq!(loaded(&[("/c/ec.crt", "/c/ec.key"), ("/c/rsa.crt", "/c/rsa.key"), ("/c/ec.crt", "/c/ec.key")], false), Ok(()));
        assert_eq!(loaded(&[("/c/ec.crt", "/c/ec.key"), ("/c/rsa.crt", "/c/other.key")], false), Err("SSL_CTX_use_PrivateKey(\"/c/other.key\") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)".into()));
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/enc.key")], false).unwrap_err().split(" failed").next(), Some("cannot load certificate key \"/c/enc.key\": PEM_read_bio_PrivateKey()"));
        assert_eq!(loaded(&[("/c/rsa.crt", "/c/enc.key")], true), Ok(()));
        let (cert, key, other) = (format!("data:{RSA_2048}"), format!("data:{RSA_2048_KEY}"), format!("data:{RSA_2048_OTHER}"));
        assert_eq!(loaded(&[(&cert, &key)], false), Ok(()));
        assert_eq!(loaded(&[(&cert, &other)], false), Err("SSL_CTX_use_PrivateKey(\"data:\") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)".into()));
        assert_eq!(loaded(&[(&cert, "data:broken")], false).unwrap_err().split(" failed").next(), Some("cannot load certificate key \"data:\": PEM_read_bio_PrivateKey()"));
    }

    fn spaced(pem: &str) -> Vec<String> {
        let end = pem.rfind("-----END ").unwrap();
        let (head, tail) = pem.split_at(end);
        [" ", "\t", " \t \r"].iter().flat_map(|space| {
            let ends = format!("-----{space}\n");
            [head.replacen("-----\n", &ends, 1) + tail, head.to_string() + &tail.replace("-----\n", &ends), pem.replace("-----\n", &ends)]
        }).collect()
    }

    #[test]
    fn a_space_after_a_begin_or_end_line_is_taken_in_certificates_and_plain_keys() {
        let mismatch = |minor| loaded_at(minor, &[(&format!("data:{RSA_2048}"), &format!("data:{RSA_2048_OTHER}"))], false);
        for minor in ["1.24", "1.25", "1.30"] {
            for cert in spaced(RSA_2048) {
                assert_eq!(loaded_at(minor, &[(&format!("data:{cert}"), "/c/rsa.key")], false), Ok(()), "{minor} {cert:?}");
                assert_eq!(loaded_at(minor, &[(&format!("data:{cert}"), &format!("data:{RSA_2048_OTHER}"))], false), mismatch(minor), "{minor} {cert:?}");
            }
            for key in spaced(RSA_2048_KEY) {
                assert_eq!(loaded_at(minor, &[("/c/rsa.crt", &format!("data:{key}"))], false), Ok(()), "{minor} {key:?}");
            }
            for key in spaced(RSA_2048_OTHER) {
                assert_eq!(loaded_at(minor, &[(&format!("data:{RSA_2048}"), &format!("data:{key}"))], false), mismatch(minor), "{minor} {key:?}");
            }
        }
        assert!(mismatch("1.30").unwrap_err().contains("key values mismatch"));
    }

    #[test]
    fn a_space_elsewhere_in_a_begin_line_is_refused() {
        for minor in ["1.24", "1.25", "1.30"] {
            for (from, to) in [("-----BEGIN", " -----BEGIN"), ("-----\n", " -----\n"), ("-----\n", "----- x\n"), ("-----\n", "---- -\n")] {
                let (cert, key) = (RSA_2048.replacen(from, to, 1), RSA_2048_KEY.replacen(from, to, 1));
                assert!(loaded_at(minor, &[(&format!("data:{cert}"), "/c/rsa.key")], false).is_err(), "{minor} {to:?}");
                assert!(loaded_at(minor, &[("/c/rsa.crt", &format!("data:{key}"))], false).is_err(), "{minor} {to:?}");
            }
        }
    }

    #[test]
    fn a_space_after_a_begin_or_end_line_is_taken_in_encrypted_keys() {
        for minor in ["1.24", "1.25", "1.30"] {
            for secret in [PKCS8_SECRET, LEGACY_SECRET] {
                let read = |key: &str, password: &str| at_nginx(minor, || decrypted(key.as_bytes(), &password_lines(password.as_bytes())));
                let plain = read(secret, "secret\n");
                assert!(matches!(plain, Ok(Some(_))));
                for key in spaced(secret) {
                    assert_eq!(read(&key, "secret\n"), plain, "{minor} {key:?}");
                    assert_eq!(read(&key, "wrong\n"), read(secret, "wrong\n"), "{minor} {key:?}");
                    assert_eq!(at_nginx(minor, || no_password(key.as_bytes())), at_nginx(minor, || no_password(secret.as_bytes())), "{minor} {key:?}");
                }
            }
        }
    }

    const OPENSSH_ED25519: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBQaDoO8uitzyLIk+7AWdtVF4UmmJpCBkefzF9/3avBlAAAAIh2yBzVdsgc
1QAAAAtzc2gtZWQyNTUxOQAAACBQaDoO8uitzyLIk+7AWdtVF4UmmJpCBkefzF9/3avBlA
AAAEBQlbYLbNfqBjPKFXXBtvP/mFWcMFL+Rp1JF66e7p0H5FBoOg7y6K3PIsiT7sBZ21UX
hSaYmkIGR5/MX3/dq8GUAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";

    const OPENSSH_RSA: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAIEAsDkJQqvniVXqJnC6bDaVW7mH/XZed6zef6ET0FfrB1cOMw5wa4et
TZb5Ue0JbVEfv3JB/Zp5t1AoUDbn1peTD3GWQ8vUXxFQHvYhCTVoG7Qcn3ijVjKmWm7kpc
RKxAKbQoJpTi0Z0PGuXKQOKRtYLtZiaBD+5MPYcFiOsxhMsY0AAAH40Nc569DXOesAAAAH
c3NoLXJzYQAAAIEAsDkJQqvniVXqJnC6bDaVW7mH/XZed6zef6ET0FfrB1cOMw5wa4etTZ
b5Ue0JbVEfv3JB/Zp5t1AoUDbn1peTD3GWQ8vUXxFQHvYhCTVoG7Qcn3ijVjKmWm7kpcRK
xAKbQoJpTi0Z0PGuXKQOKRtYLtZiaBD+5MPYcFiOsxhMsY0AAAADAQABAAAAgH5kWjT8kP
OasHdjsQH+YD/KoTP02yqgzXDi+hAbjtHT6bZK6+zkAjO9ThMpnPJQFiI89AHN8vC8yD1I
NB5g1rMybbpTzJc4ysbGMJ2aqNNeL5GUjLZo6GBDSa6mzp83A/CH5uuHbx4wFTZAVB58Q8
bQHCpevNBpmUZMSfIY9j6tAAAAQQCwW7PhnjDuWIthWBSZuhCTEOrNxMYazgMrPds8PL36
+fc3lzJhqd3HeLXkfPMfckB7dZLwMZ2wzU2jIUlU5CbFAAAAQQDk9KlxHo1G6V9rUjfhwc
8K4kl2KeJbAedM/fgbJQk7ynGT8lGon5dhuUCWreghna6HIqQjJzJp5wDjZzf8mYiTAAAA
QQDFCcvMO1xlI77gwhXkritKvHP+9yg6niy8fhsLqw2cPHlmi9Zw46evGi4kRRmUsbBUX8
UtQeiBow3GxSREwdFfAAAAAAEC
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn an_openssh_key_is_refused_as_by_each_openssl() {
        let old = "error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY";
        let new = "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM";
        for (minor, e) in [("1.18", old), ("1.24", old), ("1.25", new), ("1.30", new), ("1.31", new)] {
            for key in [OPENSSH_ED25519, OPENSSH_RSA] {
                for text in [key.to_string(), format!("{RSA_2048}{key}")] {
                    for passwords in [false, true] {
                        assert_eq!(loaded_at(minor, &[("/c/rsa.crt", &format!("data:{text}"))], passwords), Err(format!("cannot load certificate key \"data:\": PEM_read_bio_PrivateKey() failed (SSL: {e})")), "{minor} {passwords} {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn an_openssh_key_beside_another_key_is_passed_over() {
        for minor in ["1.24", "1.25", "1.30"] {
            for ssh in [OPENSSH_ED25519, OPENSSH_RSA] {
                for text in [format!("{ssh}{RSA_2048_KEY}"), format!("{RSA_2048_KEY}{ssh}")] {
                    assert_eq!(loaded_at(minor, &[("/c/rsa.crt", &format!("data:{text}"))], false), Ok(()), "{minor} {text}");
                }
                let other = |key: &str| loaded_at(minor, &[("/c/rsa.crt", &format!("data:{key}"))], false);
                assert!(other(RSA_2048_OTHER).unwrap_err().contains("key values mismatch"));
                assert_eq!(other(&format!("{ssh}{RSA_2048_OTHER}")), other(RSA_2048_OTHER), "{minor}");
                for secret in [PKCS8_SECRET, LEGACY_SECRET] {
                    let text = format!("{ssh}{secret}");
                    let read = |key: &str, password: &str| at_nginx(minor, || decrypted(key.as_bytes(), &password_lines(password.as_bytes())));
                    assert!(matches!(read(&text, "secret\n"), Ok(Some(_))), "{minor}");
                    assert_eq!(read(&text, "wrong\n"), read(secret, "wrong\n"), "{minor}");
                    assert!(other(secret).is_err());
                    assert_eq!(other(&text), other(secret), "{minor}");
                }
            }
        }
    }

    fn cut(pem: &str) -> &str {
        &pem[..pem.rfind("-----END ").unwrap()]
    }

    fn other_end(pem: &str) -> String {
        format!("{}-----END OTHER-----\n", cut(pem))
    }

    fn loaded_with(minor: &str, cert: &str, key: &str, password: Option<&str>) -> Result<(), String> {
        use crate::tls_files::{Kind, Load};
        let files = Given(vec![("/c/f.crt", cert), ("/c/f.key", key), ("/c/pw", password.unwrap_or_default())]);
        let given = vec![(Kind::Certificate, "/c/f.crt".into(), "t.conf:3".to_string()), (Kind::Key, "/c/f.key".into(), "t.conf:4".to_string())];
        at_nginx(minor, || Load { prefix: "/p".into(), module: "", files: given, passwords: password.map(|_| "/c/pw".into()), stapling: None }.check(&files, &crate::conf::tests::Literals, &mut Vec::new()).map(|_| ()))
    }

    const SHORT_HEADER: &str = "error:0908F070:PEM routines:get_header_and_data:short header";
    const BAD_END_OLD: &str = "error:0908F066:PEM routines:get_header_and_data:bad end line";
    const BAD_END_NEW: &str = "error:04800066:PEM routines::bad end line";
    const UNSUPPORTED: &str = "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM";

    #[test]
    fn a_certificate_without_its_end_line_is_refused_as_by_each_openssl() {
        let begin = "-----BEGIN CERTIFICATE-----";
        let half = format!("{}-----END CERTIFICATE\n", cut(RSA_2048));
        for (minor, missing, bad) in [("1.18", SHORT_HEADER, BAD_END_OLD), ("1.20", BAD_END_OLD, BAD_END_OLD), ("1.24", BAD_END_OLD, BAD_END_OLD), ("1.25", BAD_END_NEW, BAD_END_NEW), ("1.30", BAD_END_NEW, BAD_END_NEW)] {
            for (text, e) in [(cut(RSA_2048), missing), (cut(RSA_2048).trim_end(), missing), (begin, missing), (cut(RSA_2048_KEY), missing), (&other_end(RSA_2048), bad), (&half, bad), (&format!("{}\n\n", cut(RSA_2048)), bad)] {
                for (before, call) in [("", "PEM_read_bio_X509_AUX()"), (RSA_2048, "PEM_read_bio_X509()")] {
                    for password in [None, Some("secret\n")] {
                        assert_eq!(loaded_with(minor, &format!("{before}{text}"), RSA_2048_KEY, password), Err(format!("cannot load certificate \"/c/f.crt\": {call} failed (SSL: {e})")), "{minor} {before} {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_key_without_its_end_line_is_refused_as_by_each_openssl() {
        for (minor, missing, bad) in [("1.18", SHORT_HEADER, BAD_END_OLD), ("1.20", BAD_END_OLD, BAD_END_OLD), ("1.24", BAD_END_OLD, BAD_END_OLD), ("1.25", UNSUPPORTED, UNSUPPORTED), ("1.30", UNSUPPORTED, UNSUPPORTED)] {
            for key in [RSA_2048_KEY, RSA_KEY_SECRET, RSA_KEY_DES3_SECRET] {
                for (text, e) in [(cut(key).to_string(), missing), (cut(key).trim_end().to_string(), missing), (format!("{RSA_2048}{}", cut(key)), missing), (other_end(key), bad), (format!("{}{RSA_2048}", cut(key)), bad)] {
                    for password in [None, Some("secret\n")] {
                        assert_eq!(loaded_with(minor, RSA_2048, &text, password), Err(format!("cannot load certificate key \"/c/f.key\": PEM_read_bio_PrivateKey() failed (SSL: {e})")), "{minor} {password:?} {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_block_without_its_end_line_beside_a_whole_key_is_passed_over_where_nginx_does() {
        for minor in ["1.18", "1.24", "1.25", "1.30"] {
            for password in [None, Some("secret\n")] {
                for later in [cut(RSA_2048), cut(RSA_KEY_DES3_SECRET), &other_end(RSA_2048)] {
                    assert_eq!(loaded_with(minor, RSA_2048, &format!("{RSA_2048_KEY}{later}"), password), Ok(()), "{minor} {later}");
                }
                for first in [cut(RSA_KEY_SECRET), cut(RSA_KEY_DES3_SECRET), cut(LEGACY_SECRET)] {
                    let read = |key: &str| loaded_with(minor, RSA_2048, &format!("{first}{RSA_2048}{key}"), password);
                    if minor < "1.25" {
                        assert!(read(RSA_2048_KEY).unwrap_err().contains(BAD_END_OLD), "{minor} {first}");
                    } else {
                        assert_eq!(read(RSA_2048_KEY), Ok(()), "{minor} {first}");
                        assert!(read(RSA_2048_OTHER).unwrap_err().contains("key values mismatch"), "{minor} {first}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_byte_order_mark_before_a_certificate_or_key_is_taken_from_nginx_1_25() {
        let (cert, key) = (format!("data:\u{feff}{RSA_2048}"), format!("data:\u{feff}{RSA_2048_KEY}"));
        for (minor, taken) in [("1.24", false), ("1.25", true), ("1.30", true)] {
            assert_eq!(loaded_at(minor, &[(&cert, "/c/rsa.key")], false).is_ok(), taken, "{minor}");
            assert_eq!(loaded_at(minor, &[("/c/rsa.crt", &key)], false).is_ok(), taken, "{minor}");
        }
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
        at_nginx(minor, || decrypted(key.as_bytes(), &password_lines(file.as_bytes())).err().map(|e| &*Box::leak(e.into_owned().into_boxed_str())))
    }

    const PKCS8_BROKEN_CONTENT: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGrMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAi0+A01KxxA5wICCAAw
DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEJnSbPChSdtED6qpoVFunT0EUBS1
S31zy9wJlzXvpkEryjQMa3YG4LnNE+38yu6ksseTo802tbq/yxLwMo9GEpcLlng0
WjZ9DfsAbE0dIYzyUFOsQKmjXLjWJsB+ufuBL61i
-----END ENCRYPTED PRIVATE KEY-----
";

    const LEGACY_BROKEN_CONTENT: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,4883FE6085847D170C0FD113816739BA

Ww6w4W1cRCRKaZxoVDjYXaNeTW8FxXJhXNSfh6xdA65xqCHd6WrdICMCpJm89Rih
Rhgy14IsbZC/sok7aAeBllgZpaTtT78QQQGSaTOqIks=
-----END RSA PRIVATE KEY-----
";

    #[test]
    fn broken_content_behind_the_right_password_is_refused_per_minor() {
        assert_eq!(tried("1.24", PKCS8_BROKEN_CONTENT, "correct horse\n"), Some("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=PKCS8_PRIV_KEY_INFO error:2306A065:PKCS12 routines:PKCS12_item_decrypt_d2i:decode error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"));
        assert_eq!(tried("1.25", PKCS8_BROKEN_CONTENT, "correct horse\n"), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=PKCS8_PRIV_KEY_INFO error:11800065:PKCS12 routines::decode error"));
        assert_eq!(tried("1.24", LEGACY_BROKEN_CONTENT, "correct horse\n"), Some("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=RSAPrivateKey error:04093004:rsa routines:old_rsa_priv_decode:RSA lib error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=PKCS8_PRIV_KEY_INFO error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"));
        assert_eq!(tried("1.25", LEGACY_BROKEN_CONTENT, "correct horse\n"), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=RSAPrivateKey error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=PKCS8_PRIV_KEY_INFO"));
    }

    #[test]
    fn an_unknown_dek_info_cipher_is_unsupported_per_minor() {
        let unknown = LEGACY_BROKEN_CONTENT.replace("AES-128-CBC", "FOO-128-CBC");
        assert_eq!(tried("1.24", &unknown, "correct horse\n"), Some("error:0906B072:PEM routines:PEM_get_EVP_CIPHER_INFO:unsupported encryption"));
        assert_eq!(tried("1.25", &unknown, "correct horse\n"), Some("error:04800072:PEM routines::unsupported encryption"));
        assert_eq!(tried("1.25", &LEGACY_BROKEN_CONTENT.replace("AES-128-CBC", "BF-CBC"), "correct horse\n"), None);
    }

    const X25519_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIB/TCB5qADAgECAhQWPVw7r3qxvYa/tI70dzVX9BuXBDANBgkqhkiG9w0BAQsF
ADAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwHhcNMjYxMjE4MTEyNDE1WhcNMzYxMjE1
MTEyNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZW4DIQCfls0Dy+94
xHxIvmBrLBATzMuTsjh7dIdLDpvQSC6dPKNCMEAwHQYDVR0OBBYEFM5QlE6JVgmC
hUVrA6D0KL+6NHzPMB8GA1UdIwQYMBaAFKsyLuZUW1Sh4A7GFNB4zTImB4SpMA0G
CSqGSIb3DQEBCwUAA4IBAQAqSOICvF2x0JYIGgPgxANqeBr1XNWMJCPu+QXqVHUd
spQYWxVwIk2wpmHP2F3A52SbHwT30+X5AyoUOGJNjBONVpEAEx7XjReII7alMi3n
pJmoGC5RiYVeq1d7aUFbeNFYkAY86TsVlNW9ABwfKasxY/xNa5JtR4fZObX5VNFZ
8CJrQ7E7zb0HQeqwAdpDaNoSdoFiZO/KuUPSa5cGf5RMX2cKeCNwHIJ7u6KhQcec
T60aSKM6qe/g+hRUBSUPBRr82p7EpJD9cuwo2zpZ2O1ayS7mI/WY+ZrOP++dW7jx
Rlk8SAwB05WL15/IFAQtiYSORtKZDATI0xKf4awKH9sg
-----END CERTIFICATE-----
";

    const X25519_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIACDvELmYyZ44MZ0i56v76ZWsarRo0X6JwVzDOlZjNBU
-----END PRIVATE KEY-----
";

    #[test]
    fn x25519_certificates_and_keys_are_of_an_unknown_type_per_minor() {
        assert_eq!(at_nginx("1.24", || unknown_certificate(X25519_CERT.as_bytes())), Some("error:140BF0F7:SSL routines:ssl_set_cert:unknown certificate type"));
        assert_eq!(at_nginx("1.25", || unknown_certificate(X25519_CERT.as_bytes())), Some("error:0A0000F7:SSL routines::unknown certificate type"));
        assert_eq!(unknown_certificate(RSA_2048.as_bytes()), None);
        let (name, der) = plain_key(X25519_KEY.as_bytes()).unwrap();
        assert_eq!(at_nginx("1.24", || unknown_key(&name, &der)), Some("error:140C10F7:SSL routines:ssl_set_pkey:unknown certificate type"));
        assert_eq!(at_nginx("1.25", || unknown_key(&name, &der)), Some("error:0A0000F7:SSL routines::unknown certificate type"));
        let (name, der) = plain_key(RSA_2048_KEY.as_bytes()).unwrap();
        assert_eq!(unknown_key(&name, &der), None);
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

    const SCRYPT_SECRET: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHjME4GCSqGSIb3DQEFDTBBMCAGCSsGAQQB2kcECzATBAgZpGEy+lJyBwIBEAIB
CAIBATAdBglghkgBZQMEASoEELkdySknU8HTRXS+jBpvaisEgZAVh97ZQTcYxdR8
3yDXMhSNZ72Ou+TY0G8iLiu3iIZLN6GaFGfIMONNiGjHNj6VnDbHBZTBIgh6AxYU
UL3Vsie7L1Fijb2ATIQ8EijTA5KSlOGLyP1iDUF/7I3No744U3sD9BPEcoKygNsg
6Xcpm1biSIPIyEHOUMg1X4V//v6bffvJdPa7UCzsQ1mYfI94bRk=
-----END ENCRYPTED PRIVATE KEY-----
";

    fn scrypt_key(n: u8, r: u8, p: u8) -> String {
        changed(SCRYPT_SECRET, &[2, 1, 16, 2, 1, 8, 2, 1, 1], &[2, 1, n, 2, 1, r, 2, 1, p])
    }

    fn changed(key: &str, from: &[u8], to: &[u8]) -> String {
        let (_, mut der) = block(key.as_bytes(), |name| name == "ENCRYPTED PRIVATE KEY").unwrap();
        let at = der.windows(from.len()).position(|w| w == from).unwrap();
        der[at..at + from.len()].copy_from_slice(to);
        let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let body: String = der.chunks(3).flat_map(|c| {
            let bits = c.iter().chain([&0; 2]).take(3).fold(0, |v, &b| v << 8 | usize::from(b));
            (0..4).map(move |i| if i > c.len() { '=' } else { char::from(digits[bits >> (18 - 6 * i) & 63]) })
        }).collect();
        format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n")
    }

    const SCRYPT_65536_3_1: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGUMFAGCSqGSIb3DQEFDTBDMCIGCSsGAQQB2kcECzAVBAh85waf0/rrvwIDAQAA
AgEDAgEBMB0GCWCGSAFlAwQBKgQQL5kcBtFMNuMbR2H1KiFarwRAjYHJ/mwe98JW
hQtpjY1LsIiIC6q8o54FTLtxqObGXi6qZqc5GpNOq3OqTlfhyj1kZyNGoiB4RWsK
iOpF7jy/wA==
-----END ENCRYPTED PRIVATE KEY-----
";

    const SCRYPT_32768_7_1: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGUMFAGCSqGSIb3DQEFDTBDMCIGCSsGAQQB2kcECzAVBAhfn2kU5kiIIQIDAIAA
AgEHAgEBMB0GCWCGSAFlAwQBKgQQ6c6OVgB4Q8sMnK0uY+ZfTARAsdgKIyRi6NJK
rUyy5vaIvG4vzMVibuHZ5vMROkJ+lsZdeTHttru58JQzMnjQgSJAiyIS5g8mStTi
DyPLCCKVqA==
-----END ENCRYPTED PRIVATE KEY-----
";

    const SCRYPT_16384_15_1: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGTME8GCSqGSIb3DQEFDTBCMCEGCSsGAQQB2kcECzAUBAi3WPyNpPH8JQICQAAC
AQ8CAQEwHQYJYIZIAWUDBAEqBBAT4NziACjUgIKpSOG+p33DBEAcNqlK3Nj9E3LC
V03pLalpaGSIxCxD9201V+BYgdLhNbRu86zyAmjBPXlEQvE/QHY1xXeBWif5Fry0
LyOXtjmY
-----END ENCRYPTED PRIVATE KEY-----
";

    const SCRYPT_2_52428_1: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGUMFAGCSqGSIb3DQEFDTBDMCIGCSsGAQQB2kcECzAVBAg+51W0OW1djQIBAgID
AMzMAgEBMB0GCWCGSAFlAwQBKgQQZ634GB9CASR5xCHkOkjDjgRATwiAofvMpM8m
Ny1d+qJblXqFWChgYWnAgmE9ZmxJ0AdaWz3PXabJS7oI9g/T7CC3NE+APX7k45vl
3XVuTAgNNg==
-----END ENCRYPTED PRIVATE KEY-----
";

    const SCRYPT_2_8_32764: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGTME8GCSqGSIb3DQEFDTBCMCEGCSsGAQQB2kcECzAUBAiBg4ktuJmLDAIBAgIB
CAICf/wwHQYJYIZIAWUDBAEqBBCoQ86fnjWF8w7Srfq6U8QsBEB7kbaKD/561UOH
5r8oRk4ctsufmmMFKUO1Wt/Gfv30kmTxZsL/fYhUX+p6lZ+n5bdvSpSotc8zNPVa
ir8FcvqS
-----END ENCRYPTED PRIVATE KEY-----
";

    const SCRYPT_32768_1_1: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGUMFAGCSqGSIb3DQEFDTBDMCIGCSsGAQQB2kcECzAVBAhnCQpdXMRNkwIDAIAA
AgEBAgEBMB0GCWCGSAFlAwQBKgQQx1OA436/rD9FeY5rpeNShgRACoRGrlyEda7j
tes9TrAs3pHQri5+HEBhP3wh5Aw6usjcFLaXSn36SyCtigBCtoJUyX9fRF1eL5pM
tLw4Ue1fmw==
-----END ENCRYPTED PRIVATE KEY-----
";

    #[test]
    fn a_scrypt_key_past_the_memory_of_openssl_is_refused_per_minor() {
        let cases: [(&str, &[u8], &[u8]); 6] = [
            (SCRYPT_65536_3_1, &[2, 3, 1, 0, 0, 2, 1, 3, 2, 1, 1], &[2, 3, 2, 0, 0, 2, 1, 3, 2, 1, 1]),
            (SCRYPT_32768_7_1, &[2, 3, 0, 128, 0, 2, 1, 7, 2, 1, 1], &[2, 3, 0, 128, 0, 2, 1, 8, 2, 1, 1]),
            (SCRYPT_16384_15_1, &[2, 2, 64, 0, 2, 1, 15, 2, 1, 1], &[2, 2, 64, 0, 2, 1, 16, 2, 1, 1]),
            (SCRYPT_2_52428_1, &[2, 1, 2, 2, 3, 0, 204, 204, 2, 1, 1], &[2, 1, 2, 2, 3, 0, 204, 205, 2, 1, 1]),
            (SCRYPT_2_8_32764, &[2, 1, 2, 2, 1, 8, 2, 2, 127, 252], &[2, 1, 2, 2, 1, 8, 2, 2, 127, 253]),
            (SCRYPT_32768_1_1, &[2, 3, 0, 128, 0, 2, 1, 1, 2, 1, 1], &[2, 3, 1, 0, 0, 2, 1, 1, 2, 1, 1]),
        ];
        std::thread::scope(|scope| for (key, below, above) in cases {
            scope.spawn(move || {
                assert_eq!(tried("1.31", key, "secret\n"), None, "{below:?}");
                let key = changed(key, below, above);
                for file in ["secret\n", "wrong-secret\n", ""] {
                    assert_eq!(tried("1.25", &key, file), Some("error:030000AC:digital envelope routines::memory limit exceeded error:030000AB:digital envelope routines::illegal scrypt parameters error:030000AC:digital envelope routines::memory limit exceeded error:030000AB:digital envelope routines::illegal scrypt parameters"), "{above:?}");
                    assert_eq!(tried("1.24", &key, file), Some("error:060B50AC:digital envelope routines:EVP_PBE_scrypt:memory limit exceeded error:060B40AB:digital envelope routines:PKCS5_v2_scrypt_keyivgen:illegal scrypt parameters error:06074078:digital envelope routines:EVP_PBE_CipherInit:keygen failure error:23077073:PKCS12 routines:PKCS12_pbe_crypt:pkcs12 algor cipherinit error error:2306A075:PKCS12 routines:PKCS12_item_decrypt_d2i:pkcs12 pbe crypt error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"), "{above:?}");
                }
            });
        });
    }

    #[test]
    fn the_memory_of_scrypt_does_not_overflow() {
        assert_eq!(scrypt_memory(16384, 8, 1), Some(16_780_288));
        assert_eq!(scrypt_memory(1 << 63, 65535, 65535), None);
        assert_eq!(scrypt_memory(1 << 63, 4, 1), None);
    }

    #[test]
    fn a_scrypt_key_with_odd_numbers_is_refused_per_minor() {
        assert_eq!(tried("1.31", &scrypt_key(16, 8, 1), "secret\n"), None);
        for (n, r, p) in [(0, 8, 1), (1, 8, 1), (3, 8, 1), (16, 0, 1), (16, 8, 0)] {
            let key = scrypt_key(n, r, p);
            for file in ["secret\n", "wrong-secret\n", ""] {
                assert_eq!(tried("1.25", &key, file), Some("error:030000AB:digital envelope routines::illegal scrypt parameters error:030000AB:digital envelope routines::illegal scrypt parameters"), "{n} {r} {p}");
                assert!(tried("1.24", &key, file).unwrap().starts_with("error:060B40AB:digital envelope routines:PKCS5_v2_scrypt_keyivgen:illegal scrypt parameters error:06074078:"), "{n} {r} {p}");
            }
        }
    }

    #[test]
    fn a_pkcs8_key_no_line_decrypts_is_refused_per_minor() {
        assert!(tried("1.24", PKCS8_SECRET, "wrong-secret\nanother\n").unwrap().starts_with("error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt"));
        assert!(tried("1.25", PKCS8_SECRET, "wrong-secret\n").unwrap().ends_with("pkcs12 cipherfinal error:maybe wrong password"));
    }

    #[test]
    fn an_empty_password_file_tries_one_empty_password() {
        for file in ["", "\n", "\r\n\n"] {
            assert!(tried("1.18", PKCS8_SECRET, file).unwrap().starts_with("error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt"));
            assert!(tried("1.24", PKCS8_SECRET, file).unwrap().ends_with("PEM_read_bio_PrivateKey:ASN1 lib"));
            assert_eq!(tried("1.25", PKCS8_SECRET, file), Some("error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:empty password error:1C800064:Provider routines::bad decrypt error:11800074:PKCS12 routines::pkcs12 cipherfinal error:empty password"));
            assert!(tried("1.31", PKCS8_SECRET, file).unwrap().ends_with("pkcs12 cipherfinal error:empty password"));
            assert_eq!(tried("1.31", LEGACY_SECRET, file), Some("error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"));
            assert!(tried("1.18", LEGACY_SECRET, file).unwrap().ends_with("PEM_do_header:bad decrypt"));
        }
    }

    #[test]
    fn a_legacy_pem_key_is_decrypted_with_each_line() {
        assert_eq!(tried("1.31", LEGACY_SECRET, "wrong-secret\nsecret\n"), None);
        assert_eq!(tried("1.31", LEGACY_SECRET, "wrong-secret\n"), Some("error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"));
        assert!(tried("1.18", LEGACY_SECRET, "wrong-secret\n").unwrap().ends_with("PEM_do_header:bad decrypt"));
    }

    #[test]
    fn a_wrong_password_with_a_valid_padding_does_not_end_the_search_in_a_pkcs8_key() {
        for minor in ["1.18", "1.24", "1.25", "1.31"] {
            for wrong in ["wrong-167", "wrong-222"] {
                let found = at_nginx(minor, || decrypted(PKCS8_SECRET.as_bytes(), &password_lines(format!("{wrong}\nsecret\n").as_bytes())));
                assert_eq!(found, decrypted(PKCS8_SECRET.as_bytes(), &[b"secret".to_vec()]), "{minor} {wrong}");
                assert_eq!(tried(minor, PKCS8_SECRET, &format!("{wrong}\nanother\n")), tried(minor, PKCS8_SECRET, "another\n"), "{minor} {wrong}");
            }
            assert_eq!(tried(minor, PKCS8_SECRET, "another\nwrong-167\n"), Some(at_nginx(minor, broken_pkcs8)), "{minor}");
        }
    }

    #[test]
    fn a_wrong_password_with_a_valid_padding_does_not_end_the_search_in_a_legacy_key() {
        for minor in ["1.18", "1.24", "1.25", "1.31"] {
            for wrong in ["wrong-24", "wrong-447"] {
                let found = at_nginx(minor, || decrypted(LEGACY_SECRET.as_bytes(), &password_lines(format!("{wrong}\nsecret\n").as_bytes())));
                assert_eq!(found, decrypted(LEGACY_SECRET.as_bytes(), &[b"secret".to_vec()]), "{minor} {wrong}");
                assert_eq!(tried(minor, LEGACY_SECRET, &format!("{wrong}\nanother\n")), tried(minor, LEGACY_SECRET, "another\n"), "{minor} {wrong}");
            }
            assert_eq!(tried(minor, LEGACY_SECRET, "another\nwrong-447\n"), tried(minor, LEGACY_SECRET, "wrong-447\n"), "{minor}");
        }
    }

    const RSA_OTHER_SECRET: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIC5TBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQU0a6afAorzAb/lXF
YJbheQICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEGcWclAjelcobsnO
26/VHugEggKAUBQQMBY5B1nxYzZRly6yXV0n6beu+b3kkcMK8LLp/QAbPAAmoDX7
6LKzjt4Q9tBT7kgtITaNgjn3xegeSjWdvwORnBWXDFL3AD7Dkpy5pjZt1goL1ybN
LdtbeOcqUPeeookyVBohD4MC7zCo+OREaOMRxKtHEV2J/nJsgZQHYN1ANE8xrnIO
4JPfA246xs45apr1LaIBTfhlm0dBaHF9NO9/pjFWNZw9GvGjv/NMIA9KoH9EwMSz
sXi8R2efrsGxUqceA/VfqVSxH3897/4eAEUP2u3IY+TruscrFKG0NCAqhSww/9ZK
+PZofqLxXDUj49jAWWM71SgedV7OYDpPjIcNzebYH4qNYM6pN9DDNSArr25eZUuy
EiyGvDmis1AhPN6o62Al+8j1i7mXzVgyw3h3j+x+++Wgd0IhDDAJsnRxK+5ge1DW
y/FO/FvTImj/wVc92mG36/MLdQ9fFQbx1EML1wGgBpH4bYOeXqB3CUxf1+nt9bwg
Qrqq3UshPnzLQNubwoOhWkKIW9+/L5aBii0enzs++R9c+AundtZBUMAkTMOZmxSG
/FxYuNljdTeMW4/n5Pd2tn4EBkW3/JyfDTMFiqI6q1ndwQ508RUC2xqXytz9WjQE
nu7E5qkV4CH13K2cL4FDQh5UrkSG1iev3TRe/Wy7DgkBkTR7RR04FYdeUHc+C36V
D20vRTQNyTbCKv1kRLWHoaWnxhJq8i81gDtcrDqXPQWYSLMXsgMmark0Wxxc8wqv
uXN/+0fNyVyGLy2i1b7EU2LUNkC9f8tjA8AgpsF9uPJvBv+yfamIrTosoYk9a4Xp
MbQYNLWtUUGLxd+eWCSviMaO/fJmlmNSiA==
-----END ENCRYPTED PRIVATE KEY-----
";
    const RSA_KEY_SECRET: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIC5TBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQRC8FmIeq8rNfRYgA
Mim8EwICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEPIF3CKaCle98YDO
IG1/92YEggKAf/ibrupNPhvZKt7M6d+qWgojNoMYgxIbMc4hUc4hln49f0Hq8Se8
Lp+tLtDwRsTyu7fn4GWhhezV6agFe5aT6af05AN7CoYPP9KYFDB6VND09sk868b2
fu5Hkxh2IB2yRgNqJWnNwbxNWYHLO/5peHTClm4YjEFwbof3P0F5fZOC0Fr04aVP
W4z1ZMlfazkyNG7G9tbcML0CGxkPMxq2Yl5Whnmvza4StzEiAW9foSsZv0v6m0Gf
wtQBVTx3lm6AxfUB2X62EhBg+K2/Iek2uA8zrIT/+i6bsTRnBdPVRSi3RGqIMJOX
in8MyDehyMQ4gIhRoVUH4S//4a/2nWdURDscfqhtJvRiKU/gfYTRzf65hHeaqimu
Ve3apiOMIhsmKsSNGNBapNvU2qFfq5cS3WKKKp8ze14IAoQQnk/p4Zybb3W5HERr
Ix9TetTiPPAb4hlJI8DXvo9mgDPTSgITBas0YENVg/Z9vEaLfrgeelsGxbIrreNd
g6rPuxdpHjlQpHGo0VsUFsy4Fg1GoNcoKEV71lHI+cQ2pNQlrnKccFvE80QQ3zqe
frMvAd7c7zIJN8xki6acv0MQ9Sk3D8LwVJf9xzYSirKj1VUIAZMUTq+RXyyARmB9
Cu5/AP9Fidubc2XuA0QOAgPnEahGkQ5Zqo8y2vUlqZWG++3qoJCuvL8G+ZhMdHML
ZWbsArhQx+tJO9691dZL4I+wVFEsfeJyp/rUhh1QyXtnTJHrXRjHpFCJAMQUrRPf
FuOZ20A8RozV15CrIKW5H9EczzrK+4Xzk4fBzKd++0DF86iqoVjN9R/S0eLDmW6H
2RA31t0IDKa9PcvwVhO4aLlH1/aQevSQGQ==
-----END ENCRYPTED PRIVATE KEY-----
";
    const RSA_OTHER_LEGACY_SECRET: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,A07FB0EB745EE6864E481F745CD72409

7aTkvdrhKbLimBPEZcMOSB9wRwer4sv9cmbyaqfAIdDOc0TrTWxEgELgkm/9Enr7
ltJicjDIn3agI/iKgydVTWO1eG7jnN35hVa20fkbUpz6rrknNFQYGMxSfPD43LSO
tgtlEia4GGOD/gvyj7Wa5tW9qbv2vF723beydCniAwmfH2QMYO9Uawwsvcu6zO4G
seKixe1QIXfZ54xfbYJLX7ZfDcQUbYMqwgH/Xhz7WSWqdQ9w7F0JJjhL8pS6ffuF
sw4A+Q1nJxdni+TDwE/AoGim45DyLIfxad27zIl0jqWnZMpqUVmA0QqLKMIR6Ldo
vIpMbtEvJ1C9SGcFYBzjtV2+MgdkIEjNeDvyKsxUPcFBEE+sET7M2ETcG+/VQM97
mPhJLe48Ptx8EouoyGZWAWALSVLs5WvuqdlOKVzbudfE6M9QIxvzdPEGmqOLOgXF
mXj7akBdlN99FVnpTUddv5PtglZU862L2coEjcKh2uRUvu3d9YIjgUrS0uiI0L/E
Y/6+w+TF6SXKDhpEad+qaEzA6pmMe0Qk+7oyg7x66qsyap83ZOVGb62vSST0VNaC
IZ8Mr+/TH8V36CehNRO3hkEFdWf/9AomtLGi41hUAVtOFZhW9cux3MmyUxebclMg
C+xS5akF/lcJNwtp8G4yy9bNYsGBdO7bNRUowwDOsPvd8K66ldfqg1VIDPHk1H2Y
DYixKiFCsSOAXMsCuq6MlRc714UPIZo6FMDWo3dJpMYp+6O36aJ7ltKut2a5ddem
f0geqh59IjqcUxvabB/FgjSS/OlSDawuAWK5RrB3wP+VbYt+YgGZ53FZO6/ylBVx
-----END RSA PRIVATE KEY-----
";

    const RSA_KEY_DES3_SECRET: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,714C67FA8CC571E7

qnskOV4yFQrX9Udq+VJh4RP0J/bZsmXllsLjlTjEz7/+Z2EwlcH0IDQxKu5VFEaX
VWkz+gW9eD3PB2rozwzgrLdgxyyTDnKyD5r4H2oGk3KAJgNTQQDrC1QI+8yry5Lo
yhaPcMNxeS8uyyWQaZHXH6jERo1BVpibRV4OjD2HE+7Oh2XWFobpBDa3ELWm0s55
1f/+OzvSPb4XHj4dYlfzmIIifEldyYvryZRKd6cWM1/YdhFr4ukK9AJd7Ko1bZWh
NYLMDhewUqB8vvh1bEgzYZdyeWD6sV6pNfPT8gNR6hpLT05aLgjLqdGS5vhDe930
nY8OxYoprVNRgGW/COV7PZYlzMs67oz6wZcSK2/KHC0K+8zEZ3KMH5XXz3mHENAN
6bRAtEzTrvCw4OxUCdcjVGypWEpnnRPst+TFawv53x94oQ3/oJsGKExfcn+UPLjR
IL6vlX0SiZr0gf8pyOwOc1kfyrbGqd1mK/LSIjtcdpKuerNDCggFBZsvkn9AlArT
6bY1Yqf3cLRFBU7i6OETxkkhSbFoyPFwKKB7MjVf/UdzsvKdi7xmWkyZizQQzzT/
ReY+R9WwDTUbYxBLmnEylLrYGsS0KML2nwXzcWpovC4KBQMrADEbOcFgy1Nki+Li
VIT+RQvEoIlQ1oRdhbYvXpR+5dSBgIaRC31PavH3X+QbyfDHBF3FpA7c3CWGpMuZ
wslB74myYQj5dQTcIfOs9qEr2Ubup7GyvfC39xFVgjGHJVguvDq6gCopcA4m/z3G
Rh2lEQYgYzFizkapA2ZlPswlvIoh1UiDzQiYVNqdSmPOnzf/rb5yLw==
-----END RSA PRIVATE KEY-----
";
    const RSA_OTHER_DES3_SECRET: &str = "-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,46E2B902046FFA50

DNCae5q+RmLWm6Y+EZMzkozwotzRZeQWmdrUWQY7CQy8O80RX7F6ydL8YtGYpCkY
3ldbPqFmciD+ZprYdaWdsyHX8LNPFRBJyOXAGs1HXkQbaC8cKv6uE1ZZqAge23rX
MFmkXh/sLlrsDe/UXFlR8Q0EyyFj/IDU2P9wVfdp8w1dYCIcYE85LTHp+PKZfDlb
imQk72iHr2uSbqGHi/REfK70a0HGqXmBiiLuEn1QRscFwpjYvg8ns5S1MfPdbVIf
XVvW0aQ3n+kfyMUhLSEusRKaLOAEQMxWLIt3v8SqwYdDAWMoLa9uJLhXD2kCnc7B
/Gb4pU+hoPBIym0T9dOsUtgmCeQ5BcAFCgdaJqi1CJsrSq+aeKJEgX2S3UT5kt2k
SFyJmRYrYFPo+XDUnOgL8GDjpP/yDdg2KQDsQ4H4A4f8MaABzPsFEoStEUEVaI8j
T53iNomcicM00Op512A2PqXw24NRhlsIG4J+hl663j+BZbCmvFi3R2Gt7F3WBZjF
RTUzX7mcXcIrFog5QC9oz9VOxwlq00o/DxRKU96MYfiKMPyBuhdDAfP9XFV9tbif
dC2em8lVHykYzywiHtpHKk6ofMo3o3UiHzMHNAtb8w1RdszTXKbZ+VQ47ANagEvx
PN7GimX2cEg3wsQJGV90bMM8CeZ+UBmFelMMErAy/sTE3nxJQsQwrWdKWx/9gzrv
T9LMFJpKjZQaq6w/lwJcjCqb9HNn0ohmH2B6W64wTkY+eHqYQul1M6PampewDKpg
58B+yb3KKTAPsS4BPYa8u9s10cLORf5LJBePSSExWrQv02dWEIrzdA==
-----END RSA PRIVATE KEY-----
";

    #[test]
    fn a_des3_legacy_key_is_decrypted_with_each_line() {
        assert_eq!(tried("1.31", RSA_KEY_DES3_SECRET, "wrong-secret\nsecret\n"), None);
        assert_eq!(tried("1.31", RSA_KEY_DES3_SECRET, "wrong-secret\nanother\n"), Some("error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"));
        assert_eq!(compared_after_decrypting("1.31", RSA_CERT, RSA_KEY_DES3_SECRET), None);
        assert_eq!(compared_after_decrypting("1.24", RSA_CERT, RSA_OTHER_DES3_SECRET), OLD);
    }

    fn compared_after_decrypting(minor: &str, cert: &str, key: &str) -> Option<&'static str> {
        at_nginx(minor, || {
            let (name, plain) = decrypted(key.as_bytes(), &password_lines(b"wrong-secret\nsecret\n")).unwrap().unwrap();
            mismatched(cert.as_bytes(), &name, &plain)
        })
    }

    #[test]
    fn a_decrypted_key_is_compared_with_the_certificate() {
        assert_eq!(compared_after_decrypting("1.31", RSA_CERT, RSA_KEY_SECRET), None);
        assert_eq!(compared_after_decrypting("1.31", RSA_CERT, RSA_OTHER_SECRET), NEW);
        assert_eq!(compared_after_decrypting("1.24", RSA_CERT, RSA_OTHER_LEGACY_SECRET), OLD);
    }

    #[test]
    fn legacy_des_seed_and_idea_keys_are_read_as_each_minor_reads_them() {
        let decoder = Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM");
        assert_eq!(tried("1.24", EC_DES_SECRET, "secret"), None);
        assert_eq!(tried("1.24", EC_DES_SECRET, "wrong-secret"), Some("error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt error:0906A065:PEM routines:PEM_do_header:bad decrypt"));
        assert_eq!(tried("1.25", EC_DES_SECRET, "secret"), decoder);
        assert_eq!(tried("1.31", EC_SEED_SECRET, "secret"), decoder);
        assert_eq!(tried("1.24", EC_SEED_SECRET, "secret"), None);
        assert_eq!(tried("1.24", EC_SEED_SECRET, "wrong-secret"), Some("error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt error:0906A065:PEM routines:PEM_do_header:bad decrypt"));
        assert_eq!(compared_after_decrypting("1.24", EC_LEGACY_CERT, EC_SEED_SECRET), None);
        assert_eq!(tried("1.18", EC_IDEA_SECRET, "secret"), Some("error:0906B072:PEM routines:PEM_get_EVP_CIPHER_INFO:unsupported encryption"));
        assert_eq!(tried("1.28", EC_IDEA_SECRET, "secret"), Some("error:04800072:PEM routines::unsupported encryption"));
    }

    const EC_LEGACY_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBXDCCAQKgAwIBAgIUXgTFvIR8df8yn0YlG3xyybFB5KQwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxODEwNDQxOVoXDTM2MTIxNTEw
NDQxOVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEARer9AacBkSqiFsZ0OLGTPKLkn5xk94Rwib8KkD0a0Heo9c3LwrANb+v
A8hnBrReKllsCsq9FspkQ2ISme+KFqMyMDAwHQYDVR0OBBYEFGZcB0KmII7gad1o
gQtE95gjhfIWMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAJxG
j0rxc5GaMw3vUCaxP46+W+7VTp/plHSdeqiWxflVAiBIleLe6Nd8Tt8m7OfsDBMn
+5I2oMZumlNkjnYzV/tg6A==
-----END CERTIFICATE-----
";
    const EC_CAMELLIA_128_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: CAMELLIA-128-CBC,257A0DDC48312E203829A865608664A6

ggBGVFpagF9x6Wi19Q0/iGL4ZmkIGYWJjPQywLhLgaResbvt2E1E7jzEv2AYhtEE
ggnMYuz3nYuh5gMsF036c6VjepiCSR1LJk7dvl+Coq9LnH6SnZJur15mQ9Opiz/Y
IfRMMdHJfSQV2EATEWKIdF/ucnEEbEI8/Be5uT7Du68=
-----END EC PRIVATE KEY-----
";
    const EC_CAMELLIA_192_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: CAMELLIA-192-CBC,A3709DE12EB2EF54210D4E179A6D3AB4

c/7hZXiH0i7TRI3J7lY+Eehjz8n7AnB6CQvsAJYc3yPnc9LKDQBIPOlQ5tsnj+B9
0pRC7vr/E6rHEFeIexf7LhCK7EqFu1k6rVcLq0buc/WoDvIj8ccMvK5H6DlrOHrt
u1Awn1XrnSwmXq1ZeOGZoLKh+CTkHPZ/w5iFl5wQhP4=
-----END EC PRIVATE KEY-----
";
    const EC_CAMELLIA_256_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: CAMELLIA-256-CBC,D10297E53198FABD8C97C5BC0455E01E

arKkxd73hgoVg83HhJ5HEwDTooZ6eQmeSfO1r41Bh4wiOp2MsqAoD5cvfnXUne04
iJCmjcD36C6L31kCtaKRZmHsxET0mT2sJCZvk23r3SGH2AVHeavQp6PxTUv2QhqE
dErCMGh9JU5GaNe9xXMDyjfoAT/2WFoHjghEGchmNNE=
-----END EC PRIVATE KEY-----
";
    const EC_ARIA_128_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: ARIA-128-CBC,0AD20FF00656B8C46BC3871784BDFF2C

N4HpiwhEag+W3KgJNhXyrYZ9GKptHP78PoCuANv168e9+raVz4TR+bVaCBN5Eeil
MZ8Ex5vO4/wbRbuhcCqsImM9304B1c2x5n53ulHGVxiVadaBa+4SLFaS+eYTU/xF
2QOVcM/O10m9tJGw/3Z4saqyodFucmpOwXJGwbuDH1M=
-----END EC PRIVATE KEY-----
";
    const EC_ARIA_192_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: ARIA-192-CBC,4AF6AA5189B6307E6CB083FA653F3B9E

2R/hPhJq0iyr6EsxQHCHLM8UBhmIrLrLSXkHsLBUnuaZZ1OQulRu4dehSkH0MK3n
u36091GkeWo4r7A/K+palR/2WJJus75wcBbCoXcTTNXvclHVRsrrLBIsZH3vGeGL
4HWScbHuhUYiBeW7q6f/81GQ5OXmEk+7JLF2cXWrzvQ=
-----END EC PRIVATE KEY-----
";
    const EC_ARIA_256_SECRET: &str = "-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: ARIA-256-CBC,D94832C6F44261A322089A980C8CA244

JKyEjJydaS+A70yFdS9qCIJYE833ZNp+1U5E5AO40IIajGxKz6/yeY7cDXpNpPcK
P4DMxgsrtjd6OTI8YH8Y2ZtVeswC0euPlY0P1AAX5C6NHyssTACTy4khY4TLTzoL
WqqItTTxGh2JdiknB5Be6LuQ0OBErMhfpI1GwTa3KnI=
-----END EC PRIVATE KEY-----
";

    #[test]
    fn legacy_camellia_and_aria_keys_are_decrypted_and_compared() {
        for key in [EC_CAMELLIA_128_SECRET, EC_CAMELLIA_192_SECRET, EC_CAMELLIA_256_SECRET, EC_ARIA_128_SECRET, EC_ARIA_192_SECRET, EC_ARIA_256_SECRET] {
            assert_eq!(tried("1.31", key, "wrong-secret\nsecret\n"), None);
            assert_eq!(tried("1.31", key, "wrong-secret\n"), Some("error:1C800064:Provider routines::bad decrypt error:04800065:PEM routines::bad decrypt"));
            assert!(tried("1.18", key, "wrong-secret\n").unwrap().ends_with("PEM_do_header:bad decrypt"));
            assert_eq!(compared_after_decrypting("1.31", EC_LEGACY_CERT, key), None);
            assert_eq!(compared_after_decrypting("1.24", RSA_CERT, key), None);
        }
    }

    const EC_PKCS8_NO_PUBLIC: &str = "-----BEGIN PRIVATE KEY-----
MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCAjkq0hujDLwFwPdZcy
iKbo9VGM7sbtb/5HlM14Qj1EDA==
-----END PRIVATE KEY-----
";
    const EC_OTHER_PKCS8_NO_PUBLIC: &str = "-----BEGIN PRIVATE KEY-----
MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCD9gx6t4TCVHMU8VO3z
xKwIC4d7s8hUssRVGBGKZwzlpg==
-----END PRIVATE KEY-----
";

    #[test]
    fn pkcs8_ec_keys_without_the_public_point_are_derived_from_the_scalar() {
        assert_eq!(compared("1.31", EC_LEGACY_CERT, EC_PKCS8_NO_PUBLIC), None);
        assert_eq!(compared("1.31", EC_LEGACY_CERT, EC_OTHER_PKCS8_NO_PUBLIC), NEW);
        assert_eq!(compared("1.24", EC_LEGACY_CERT, EC_OTHER_PKCS8_NO_PUBLIC), OLD);
    }

    #[test]
    fn a_plain_key_is_not_tried() {
        assert_eq!(tried("1.31", "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n", "secret\n"), None);
    }

    const RSA_2048: &str = "-----BEGIN CERTIFICATE-----
MIIC6jCCAdKgAwIBAgIUJps/aX5weG57GHJcIqg+7Z8WjhUwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxODEwNTA1NFoYDzIxMjYx
MTI0MTA1MDU0WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQC9yHY8iRb0BL+VKdD7C9cJJSzPv8P8VXrZJCzGhONU
BxzwsJyRlbHxi/6yFZSrkpW/sbr5qeszMtiUK5Bsl4hJuwGS2MyrgTDr4EQapwgs
m/bwQzaR4j3nCzGQ4jMFViWuZwfXBoxPSNoi+LoL9IDuJ1mteclzH3IZJS78Najc
uQLMRXbieRNzU5GAYRlL6/GSJqzJ5181jvMgvgCtE2IBns/4ZRe8mW5/oKmxlR9/
8LdXlr/rsz1cq1Ob/D2pFyseL+Pwm1dVSi9xJ09G3EypBN7HnLMxdW+JePaKf7i9
AjDzfojp4GClJwgwVh/q8nWkufglsDr4wztMvskMCD8zAgMBAAGjMjAwMB0GA1Ud
DgQWBBQJkdfMZrq/lN7FNCFtdi+j+LT7QDAPBgNVHRMBAf8EBTADAQH/MA0GCSqG
SIb3DQEBCwUAA4IBAQCL3nGB25fyXPPxT4NL51xqL92NZKFQYSEgdVWoMrJrHyCp
mFZeBgNgKh4ivua4T+XuxYTGajDg+CNFx8dlLgNslfh8baTtDpOF/e7e5RdDEu11
6r2vuuI2xmlLpZqBat4VSD9mrXPjb1RbLusUKAIlz7L237NmbAC24auMHwQ+naAF
Az2/5fJZ02kFllqWp783D+l72tTl/XaKAAS5DH0QjLWlTbB21fk3EuWXVBeEwYUW
7vV8yGDXlmEXYTU60I+OtRoK2pskl8+R8T6K76JhxP7XkFaYO9QcOsZA9n9bgTYS
smFJjStxaoIa6gzgWUf0u1yWyayRyh5c5zqHXbdi
-----END CERTIFICATE-----
";
    const RSA_2048_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9yHY8iRb0BL+V
KdD7C9cJJSzPv8P8VXrZJCzGhONUBxzwsJyRlbHxi/6yFZSrkpW/sbr5qeszMtiU
K5Bsl4hJuwGS2MyrgTDr4EQapwgsm/bwQzaR4j3nCzGQ4jMFViWuZwfXBoxPSNoi
+LoL9IDuJ1mteclzH3IZJS78NajcuQLMRXbieRNzU5GAYRlL6/GSJqzJ5181jvMg
vgCtE2IBns/4ZRe8mW5/oKmxlR9/8LdXlr/rsz1cq1Ob/D2pFyseL+Pwm1dVSi9x
J09G3EypBN7HnLMxdW+JePaKf7i9AjDzfojp4GClJwgwVh/q8nWkufglsDr4wztM
vskMCD8zAgMBAAECggEAOSMoTdNsQK1JTMxZKawH4q35jtaKV+cYZFWa0W3iz0KQ
+PoDOWWbPEDMvqr2pq0sPplw1IfO0wxE3l87TSZWFvShZae1/xCXPPy5JFkTgfK2
5uElhchaoLvjAV7Iw5uLHrXQS3GiPqCNZCgEQ2Mqigj429ylxO47uMxUGATDwSfB
r4G6y4xor3J42vdal3+0p5gY+7e1G57/kALJXX38d4HL/MxBseaoSM10b3tOxS6f
3HcAaVLu3gYZJ8M9Azfzhh9wfr8PDxeoxSMZfjYR9MlQmaawkYQCDYyA1Q9oocOo
rgiKx/XXEfw/1W8vgruay5PlzueSZeS24pXGmN18oQKBgQDe7BGjHH3qWzJRZEXy
siMvQwa9LAs0pc/DPqL6xhUkSz8/TKy88wETDzmN+w/dmxKZpkMCULFS+8bL/Vhd
LznyfL47MZl9BvZ8jvBylApxjvmnRxvgoiTrmmi7WDvYiYDqMcbV2no3kDJluSBm
ln4rKPoS/H92PDrHsfDfV3JBcQKBgQDZ8ZHmxwQzYolhQQQMhhxqqZLAvf0ppicF
Bz8+NUOGhNifs1U/u8x13LejT3RSiLEOEfna2IczPm7PSuxrlTBdfYFMZCO7UiUl
5G9EX69Ndf2Z/eyMBxnEv0wJ7MHwqeFwC6tc9G4TFFDSI1r5dsU0wv8gvg4YwNoh
BKD61h+44wKBgDIHYN3uYwPZe61wh5I0EFlm/XgvDkS+gaYbxI/rLIt8p7EZEBtH
nhIc9Jm8oo7lYoNBIQDAA0vQXYkiTlZ7ZtHY1QiL1RqOGXtSyPut5boekEDOYJ9F
RGvrt110K9oo4dmtWiZcZdlabzUNGwxq8d3V0Gm6aRCr67UtZhV5lpbBAoGAMGfz
G+rACBmuoacrGwz+asJXEfAgtotsxzUg2tRBtzLyWiYenRU9CECJmQAgueQaTyG2
+OB2xu7q9aeScyKjp2Akw67KMOTB03S1Md5+tRmrxfQcAc3h70z9uoaXXLielaBB
41d2y04L1WB86EN08Y8N01vjDaRnzkWU66F7UjkCgYEAlgmVoOIag3WaXNPp8zn7
cWk8f9MxauAeRhD4VAbemdikiFakPP67bzap8HsvtpxNH0gwb03kc1IYFLD7I46F
bo+PUIzNH2HkmTVEc8vVFGRWepPDyBgc3zwavVAKtQ/Lmk49cSK78xzbnqpRlXiV
2EDj1Sru333qkliEHFZKt/o=
-----END PRIVATE KEY-----
";
    const RSA_2048_OTHER: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCl9lA8G1wuoe2Y
hYROPjmzGaVcPLCnLK5cXr7GOpU1+SXs5SGQBHUR3xeHvQ4y/w895qq+45iGrsnI
w2sbVayh8uGAH8gHpk1MS+Yd6Bx+Gu++DEc4m4vIHaA4At3kXFlg9aniTkN5lFpQ
m3y1WvTm+eE2i4EfKeJdHXnWhGYoB8wOBNNq56HlDx3U1Z5skHlXpyOR4W/aIbEB
Bd2bEM22mL9z6qFrZEhgRgI13jEC1RzOz4TGO/EWPiiGrkCb2V32I8wv5jxmo9zd
vVUXRGWeueQkFuwE1CKnWbBl8UxPig+zeJ3Jh3gIZazNLEDEcJp0j2kCEmZIApTI
+He0EN8xAgMBAAECggEAEN+7Pu9Dt0CSyyMJJZjtTizVe6w2hFrWRBFEiZxfeyhA
v0Y5PD69xfJGPtB9svjsrG0pb2Tt50S6grl+yH3Uoncyzw98K63wlkkxxZjp27cC
qPKv450qEE/V0FgXRj6O/l0f96DgOqp3J9K1Um2j8J+Xss9qkpf0OmYysvlNdzSQ
kgCxJpHW1LV3QOZssT/gQHTuWETXFCvBrzo2IX9UbdZj6H0V6FOmtdqKO9nNAtib
PrVB7LUL6QXiENGxrWrJXdR3d37Qk5NozRiZNDk/f0wGebf75mU24NTYAysCVV7y
jwbWbOPk7WHNp3cW+yOqpcj2hCu9OP5v4TgXck4OeQKBgQDmUBO/AYQ7JrrWtmlZ
M+oWzQpdW+YnwM/wotcTtYuxRqF8FVGtpB/2GCzxYhm+q23+rAHdBg21niUA5YfS
V7tthBROrSRuRiqvTLEtPMzF1ZwCSCfI9F5r5HSjwv/NrJfHlumttnztFcuh/nBQ
scMnRCUTHTO4s72MS+iy36/m6QKBgQC4eONQpvR/y6xXICAwC7YmrAK7PoIebaVM
jfX0B4M9sTGd7/I/KiGLx714t1/aFNZhXxjWCsgf5CjYdZ3CmxlQMg+YGSCwC1CM
w4dwsqIqKM7TI9xdX+CFxUNsBU86MCiwwZdM8YhJE8vk7P1C/w3e3DJd4Ul8o4yq
VjsQw40ZCQKBgAhbW3wQyAWFcD4ePFBaS+Ir6nZcwUsr+d+XaQp0Ce+SyoVAGMie
LfK2CdtwXdLHUaRuBVtJvvGaHWmc6oK9YDWnFz2LlsjRjvbxZ3Rmwl9jUtfaWmc2
Rr7PeVP/3VxPKOq7FRuShZHsuojUPKsQ6C3ikR3Sb3ACRZxznKvw5ecRAoGBAKZD
br32fE/ihoZQUjJ7m8TnK98Py78ZG+8P1CoJy2QDHLE43qHHm0yczkzLGf044rAI
Qh5IwW7c+WN/Pp1zpTD+rcdsfmWtDQCSCrSsjDRra14p6CfQjlCDJu1pK6tKVKJb
Gb8jwq36xb6jSvDjaOEAnfS3ZMCNt+6eocXOOpHhAoGBAIR+Z43zT3zwQODE7gQt
N/fTst1bpNyyc+xKOzeXQime2y08cZlesL5hSf279iVNmtvTNpKTYHwazYuxW1Rw
wGFv0KPt4S7bxRHYTV4sLshrL1ePQembBzidedI2VoC/xDgOF3lANlaXM4C6c6tP
o9AHjK8f/ktSMxHDQkCqXjMh
-----END PRIVATE KEY-----
";
    const RSA_1536: &str = "-----BEGIN CERTIFICATE-----
MIICZTCCAY6gAwIBAgIUMTRm0IyWxwPbIH5y1DpN/S3QEP8wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxODEwNDkyN1oYDzIxMjYx
MTI0MTA0OTI3WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3Qwgd8wDQYJKoZIhvcNAQEB
BQADgc0AMIHJAoHBAMNORiOANWpIwvRZ3ribvGevoCrSlyKykmUupshWRu0BxL0b
6gb3FXBD/1xtmPXMZnaGvWFeE7yd5saVTOT1qaCz0x2Cx4dFUbMzmfFkoRlRmVJ6
WcUpKfRwKv0bjPmwMWjfwfplHynQElKGAel+1LE5iC8WSxWdfPAcY5iiuVQfUUj9
THTNsgif2+hE5MGj5SzcdpqfY+eZy7Fp9FMJx7McxDkqwEhPnbyaHe+TwqK3uBHp
kem45h1D68tM0Yj+HQIDAQABozIwMDAdBgNVHQ4EFgQUJHHS/jSoLA9aXshWWvgC
JHDia0AwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOBwQBih9euBpNi
Ho4syTzdMopkWOlgASrFxQiKtkvfgQpTUazoI9hjRdN/7hYRGYC9ClApDedHUTrA
IlzDTP8Cmzn2Bg9zSbWH10umKsl0mS8Ud+noNEuPeyWG1gbOewv8SFXDD4GW4lbh
8RhW/Lbmn3CXL6c5SeGoi+4YCgkCWfZhfySaFSRB6OVGEfspCOxSCk+VY3ow+nF1
AMqglse1FXFlbQJMwE4A7WqeDKUKd8crRxjbH/Qamkb6wfOdKnJnBro=
-----END CERTIFICATE-----
";
    const P224: &str = "-----BEGIN CERTIFICATE-----
MIIBSTCB+aADAgECAhQeHwJ1VmrdoNZpW1ClM3VLp77FaTAKBggqhkjOPQQDAjAU
MRIwEAYDVQQDDAlsb2NhbGhvc3QwIBcNMjYxMjE4MTA0OTI3WhgPMjEyNjExMjQx
MDQ5MjdaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBOMBAGByqGSM49AgEGBSuBBAAh
AzoABNj2r3/l5bT8crtnCALqsNgIF49VwGbbo5UgfD9hUNyhzGTV8VL/UNTLcFuS
/6m/wnxCzh8V8N2PozIwMDAdBgNVHQ4EFgQUGxkLsvNxtUvCEMJJMKld5QAzwdgw
DwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgM/ADA8Ahxd3tn3e/RtkR0krdkj
YpdBJaf26SKQChM96ptDAhxkx2hgPVOq8WT+VD4ivyjDKGHufjncfq5atYWK
-----END CERTIFICATE-----
";
    const CA_SHA1_SELF: &str = "-----BEGIN CERTIFICATE-----
MIIBTTCB9aADAgECAhQN/tbDi582ZN1S83lI9MjlnchwJDAJBgcqhkjOPQQBMA0x
CzAJBgNVBAMMAmNhMCAXDTI2MTIxODEwNDkyN1oYDzIxMjYxMTI0MTA0OTI3WjAN
MQswCQYDVQQDDAJjYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDsd1/l2jFYe
gDb41bUXEyQQeb7NyI6oNCk3iC+X96rhBhkgqx37C0x0z1gbQSi0yau3SE/F+MCQ
hM9DgNGuv3ejMjAwMB0GA1UdDgQWBBSmDFgxb+fYMTn0yarzAXCkNnx95TAPBgNV
HRMBAf8EBTADAQH/MAkGByqGSM49BAEDSAAwRQIhAKa5fIqaOtzFQ9x7OvQBnSD8
nfnJX0n3ndV7spIh0VcJAiAshm5kHyaMhOLRmAewYHCoYouOuoQ52DcAAtVGPdiY
Zw==
-----END CERTIFICATE-----
";
    const LEAF_SHA1: &str = "-----BEGIN CERTIFICATE-----
MIIBZTCCAQygAwIBAgIUfprOWftVqP3bZKYapedrXW3dGFMwCQYHKoZIzj0EATAN
MQswCQYDVQQDDAJjYTAgFw0yNjEyMTgxMDQ5MjdaGA8yMTI2MTEyNDEwNDkyN1ow
FDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
AKY2rh9BSoFdI1bkK/1/ecaWq5kcArnCf2mqQqYqRRqVzB0HH62azlqdOuqD4kQV
cHNzlCFY0NUgYwDfuEdBDKNCMEAwHQYDVR0OBBYEFITPkLf7AhfPl8Miw86NF+sU
OR7hMB8GA1UdIwQYMBaAFKYMWDFv59gxOfTJqvMBcKQ2fH3lMAkGByqGSM49BAED
SAAwRQIgOYvJXukLgvDbQOsF19drbEXJ3Cd1MnaoyjJRmx72/bwCIQCUMkuBwYrv
inAI5QTQ6cb9xGlqGxzV1ZIxp2wZU0ZX0g==
-----END CERTIFICATE-----
";
    const LEAF_SHA224: &str = "-----BEGIN CERTIFICATE-----
MIIBZjCCAQ2gAwIBAgIUfprOWftVqP3bZKYapedrXW3dGFQwCgYIKoZIzj0EAwEw
DTELMAkGA1UEAwwCY2EwIBcNMjYxMjE4MTA0OTI3WhgPMjEyNjExMjQxMDQ5Mjda
MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BACmNq4fQUqBXSNW5Cv9f3nGlquZHAK5wn9pqkKmKkUalcwdBx+tms5anTrqg+JE
FXBzc5QhWNDVIGMA37hHQQyjQjBAMB0GA1UdDgQWBBSEz5C3+wIXz5fDIsPOjRfr
FDke4TAfBgNVHSMEGDAWgBSmDFgxb+fYMTn0yarzAXCkNnx95TAKBggqhkjOPQQD
AQNHADBEAiA1eHz2b8HHi26MpReSPaA8ELxnGw3L3Ne+8ZJRNmr1PgIgOPivdThl
+MI+MlFCDkX32Mp+SfbFoCy9cH0NBHuQubg=
-----END CERTIFICATE-----
";
    const DH_1024: &str = "-----BEGIN DH PARAMETERS-----
MIGLAoGBANkD3Et9FlFaMeT0j8Rx3mfz7RtJ5Aq/lRBCe3fn8Ja8S8Clw5AEz+22
uHqeIr/LVbXLqPnBq4D5mq3zO8Wb3IB4xfsoBxb3uZmowm6XRVnE98z60Ib8eWQd
NU3rLZ9cuP6WPNZHSePm5JEGNOHzibnezt8rbQZolR6maKXujitXAgECAgIArw==
-----END DH PARAMETERS-----
";
    const DH_2048: &str = "-----BEGIN X9.42 DH PARAMETERS-----
MIICKAKCAQEAgEmeQ0Eg3TcsjLK/hqxhQVvYeUZYYk9Su3iTuVxt+dNWIzJcR8BL
8oDPjJpp2H8LLi6jdGnKE2EsDI2iNLDwcFVveUqtD0AwzdZl97mb6FF2EbGbmXYH
zpnIcb/D5dLkIgPIyqfr/UarNgOxEQqieMyM6W+cQfsEWdSb8G3iajXewIO9HatG
gpEFUBvmwzM21ObjUwmgHLQz4/c66pjwJJ041DvhWziuTWF6uGpBR+l0/ASQGj1C
1Tw2A9LIYGHLzvhb/T8PvQl33mMwVFMD13ZNhNpIxzCgRia3bYbIS18LqX3iXp9x
7DPM83qmSwaCznSEi/E8K2ofOaQzNTqZ2QKCAQBEFZFslXkURe+rD3l2RbyK+fa3
AYQc/2ekNhyyEqTUGEYQaFvSFw9LCKWznBtZ+VCByOVISxryl2N+u2RGY77cBTJs
Fx+e5Mhb7OF062/u9FNobjD4cgY+pKJDgzVuRjqxn6jpq+bniYhRm82ayVDq/27z
8fqQlqLUiC2T3Kk6hCr+fdpBInsdZ4i7aCvC/qyftGrv527fEYYOoy1i3Z4QNSP+
dI8e5r/INbaue38TQIhEBpfRQLrni3EbZpLVtmRlMGVKjISkVXfAtxPcfbzUYIst
TXQM37ceFF9MoBMcfNbSc7Q/PW42zaQyX+yV2nK4m/S47PhFQes2BM2JGNiFAh0A
uTVqgpAt/O/jPUfy/iaQEUKslkZtougwbttp+w==
-----END X9.42 DH PARAMETERS-----
";

    fn weak(minor: &str, pem: &str) -> Option<(&'static str, &'static str)> {
        at_nginx(minor, || weak_certificate(pem.as_bytes()))
    }

    #[test]
    fn a_leaf_key_under_112_bits_is_too_small() {
        assert_eq!(weak("1.19", RSA_1536), Some(("SSL_CTX_use_certificate", "error:140AB18F:SSL routines:SSL_CTX_use_certificate:ee key too small")));
        assert_eq!(weak("1.31", RSA_1536), Some(("SSL_CTX_use_certificate", "error:0A00018F:SSL routines::ee key too small")));
        assert_eq!(weak("1.24", RSA_CERT), Some(("SSL_CTX_use_certificate", "error:140AB18F:SSL routines:SSL_CTX_use_certificate:ee key too small")));
        assert_eq!(weak("1.25", P224), None);
        assert_eq!(weak("1.25", ED448_CERT), None);
    }

    const RSA_1962: &str = "-----BEGIN CERTIFICATE-----
MIIC8TCCAeSgAwIBAgIUB0C3lBpbOG3dJOCNgJPVCmykYwAwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyODAxMTUxNloXDTM2MTIy
NTAxMTUxNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBFTANBgkqhkiG9w0BAQEF
AAOCAQIAMIH+AoH2AvZDu/Sp42zRfW1crKEWTa540HSEXx/ysZdcQ4YhjS60q3S9
T2BCvTqLnhMJ158QgEfcfrk1HA9xqxlvBEWptTn89020OYLB7tCeLxdoEFLYAKQe
GWiBYruFMqdCulTyfHXLakWaPLANEQkTuA+Zdx3WBdSwFfQ+C6NvaExPq3YgWd+y
E5QUnq3vJhosavFHzIuhqtu5HZn/GciVGcNNjAWFSHPrvL1O/ohnh1YTXnsYllU4
enMFH+Q59Q5LCmIIGLM0ItvSnD7U6MxCm7w3bp+qZ5i4l1NXw8BhHF4DvlQK8qB+
RPBHLQFId+IpC3k01F2UyeORAgMBAAGjUzBRMB0GA1UdDgQWBBQmleH2+K/ihQtv
ziM+ovXY4OhfbDAfBgNVHSMEGDAWgBQmleH2+K/ihQtvziM+ovXY4OhfbDAPBgNV
HRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4H3AACkvKKplqL75c+lnjECOcG5
ejw6MJM1D/eZPtEbt10mJhf0noOm/NRoKgYwEMvG9tdlt+c4XQucEkhhUgE+xLPd
hH28BMj6oysSOfH6G3nvFtObOljSfG78IDLFg5ztaOdNfQnztE6Jkh90u490zeVy
mdXV7G7aRbGrdyFff7qnc0HpS3FAJtrC1p7ovDJgdzReBkNQA93rB6skD22jCLLd
UNDkKOtcz7r+M65OZoGA4rA7x+4vSzfQEYhHqeW9h4KhJDuKW8uQW0/fBdUfU37c
+bP+JdaoK3VuDe2OC2l7kNs01Rs7LufRLEDRUuD7A2gItEgQkw==
-----END CERTIFICATE-----
";

    const RSA_1963: &str = "-----BEGIN CERTIFICATE-----
MIIC8TCCAeSgAwIBAgIUZQxxmqfoqNtKAG6iiGeBvnwrzSAwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyODAxMTUxNloXDTM2MTIy
NTAxMTUxNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBFTANBgkqhkiG9w0BAQEF
AAOCAQIAMIH+AoH2BiIK1hKDW/qwiqjOTseqiZkQjwlzutMZ/Tgn9me401rRPFrz
iP2nfzIOvwIuIlagsq+FhljnupXEYSi1SVY64yGch/KsBRHjlD9IEXjF0N24hx+z
vwqhEd3+MTb1+UMaZAdZB373erjgnD/ykZXSbJKZIPe2S48KQqk9XqkUPFz4Occo
ZuIH+cKoNvOlplYzG22SjevwzQRlHPq4usbZbIjCeN7IA4FxiU8jev3sUn/DRXx6
2vdYSPAGxf44WMmulWLJ4cTIIeBbtU8p1OC7MONeLNif0DAzXFfptBgYg9Z1FzqS
MfvykTHyGmymwp9YbLUWmq4RAgMBAAGjUzBRMB0GA1UdDgQWBBS23Wq3du/Cr19l
fgVffFVA5AsVbDAfBgNVHSMEGDAWgBS23Wq3du/Cr19lfgVffFVA5AsVbDAPBgNV
HRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4H3AAGZuPUN4dEssni6xL11Vw21
3XNBgirKMt9Uj0DuIilOMCtoSG3FcpRa5nvJRo6sEYIpSRBbmAPkEaoIDjXj3LeP
MLxBdP5bA0ht/JNrPD3sUQvlLCZa36jzbyyrIXKk8svto5z4dDlU3Xb7a6gVCf1S
BRY9marwGI1BHlzC6+N0kEp7nKph54qHnxuDD0eUgd195Jj+fCPjIl1PiHbqY4hT
MyNimkx4CWSUFh/oAAGw8lW15scyVFTcnBf0k7LlhWIW05KNJX13Ym8eww+Z1ro/
5HZxgRtODtCjzUsJd3uKdn+ecX1IiL61YjK+SnjhZqCujcg8+g==
-----END CERTIFICATE-----
";

    const RSA_2047: &str = "-----BEGIN CERTIFICATE-----
MIIDCDCCAfCgAwIBAgIUOF3CndsfnrqqCOZ+pCQwoR7sQM0wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyODAxMTUxNloXDTM2MTIy
NTAxMTUxNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBITANBgkqhkiG9w0BAQEF
AAOCAQ4AMIIBCQKCAQBTgN5MNfp6C7AOR0m1f+i44TPlIBbW9w8z5aWyYaVxIXva
k4AHdgI0b4X3cVCXEn38LWilcikHptynSA4m9xHm2I8v9DinJOy90UN75UK0S7Fs
spoFmDLdfUYW5Xv5hv6BPNP0fDYAiBQkVd8c1YDFwTn9hecYdGH5bYIBj19oHrx5
h6JM8fhhMguUqNKdILe77Sf6GgcAIN/bhtM3MouPkqh7BxAaUmu1QrE2i75KWuI9
UI9GOKL74vH3cvte1IKhqBSVMw+DGzeb2L5un+3UJi/jqf1aNqo+XCooLNq/teCu
tijxfplfGA+QZ9+F1urD7PcrN7VUfEm/omV5uujnAgMBAAGjUzBRMB0GA1UdDgQW
BBQr7Ohb/kFLeK0b1OoVP/k3wsqSczAfBgNVHSMEGDAWgBQr7Ohb/kFLeK0b1OoV
P/k3wsqSczAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAOsl4i
uC+VtLmfs/tPeWI4zHV5IzORiHiFApBMyYLYsNS0nh208zbaIz68rtUIWSEpufO6
BcyRSUmjoyt4XNt3hdMM+fKau/c9+AY24q2OFFdjtsjim4cCM9I8+q2NW+zKUO33
65yFBw6u2Wjl6AMWBHW46XBe7hskkTamNMSCrl/gLBRRh6YDUN/CxDhbMwPmDcRx
HrMYBcw7yI4/O7q1k0kROsG10XmpVqtAsxV7zTxz7OEM3o/WHk7FEtf6rZ7HZ56f
Be+/fl8wXzJtrIlKp4vceZVWvtkrEHO6PThTsaJqAahZDM4+/7wxlRvPRRU/atCf
Z1JW3SLDPK6dIZgC
-----END CERTIFICATE-----
";

    const RSA_1963_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEhQIBADANBgkqhkiG9w0BAQEFAASCBG8wggRrAgEAAoH2BiIK1hKDW/qwiqjO
TseqiZkQjwlzutMZ/Tgn9me401rRPFrziP2nfzIOvwIuIlagsq+FhljnupXEYSi1
SVY64yGch/KsBRHjlD9IEXjF0N24hx+zvwqhEd3+MTb1+UMaZAdZB373erjgnD/y
kZXSbJKZIPe2S48KQqk9XqkUPFz4OccoZuIH+cKoNvOlplYzG22SjevwzQRlHPq4
usbZbIjCeN7IA4FxiU8jev3sUn/DRXx62vdYSPAGxf44WMmulWLJ4cTIIeBbtU8p
1OC7MONeLNif0DAzXFfptBgYg9Z1FzqSMfvykTHyGmymwp9YbLUWmq4RAgMBAAEC
gfYC0C7ET62tzWqZ0CEChhg2Ed5EnoNVmWv8eXvrTVy8ppX/54B6wE/Kyr105J0g
5zfDfzvyimmRbw2ru66cu087zLkuqyQ5FyGbaQO37/xdeLciVGpxIYEM3xWwoZNn
CV7br3spMxZ2VsPBKJwuJ9lkMELJmpcmRbDhLxxvxV4XYeGJJpEwOWR+F/XaGNDo
yXme2g1zS2v28VV6YKSk/FwaUQJcAVZiciG/sHtTEz60MviSXJ1wk16lIEI/VeN9
ytw9d+HKKDSfKXp1/z1RkT0PIR6CC0aZOoyVQAICPqZaA7rGmw73jSGOVyQPqIMV
S3zCEcsPvFkCezQ/LKcjlSa2nbru9NDQheAfqQ/zqM9+TytWoPJWQm4S41la6Ptb
4LUfkUEOEDRx4bdykiXJs7zfDNWh3Xxe4TspjRjS0Idp1iWjgBTW/B3z7zVn6S+6
a8T0F2vOUfpe/BmLVK/1a9zp5ovCtk1X2r44QaakIv0OVF108wJ7HgzuVogU5Ci5
NkHSfu8RpdkwkiQMXPgIJ7tq6gO3C/tGVh8IaqjqlAtbuD6Uu+cXqnO/nmqApTNg
YrGKmZ4/yo+zlLoZTeP5w4EyMBqCoSKN2U5bBQHuTvGFtsD3/DROX9Y3ctme4WUu
Fo/zQXHN3NJJkjEc5cbnjyHrAnsD7Yfu3Nb2vR3oktRm6nZWHis4nsnfJ5DOIkoh
Tejam6Lp8dK4KvUeyMvDx0nil3kvsHZaTuqrVV2CphOfqQZnyzznU9oHhCZsV/lm
F6+GlPMz4ab/RpWZjfxAx5cUKpXrWbU5MUs1pYQGl9HayLMSP+p3m7lhqvUevY8C
ewhfD9JZTICW+6mqwooL7X2nOImtsyf/DL6MzmbsrASRdnGtaXnVHqwpUd7MyEBk
S0p3vkzSXI4o9tPno7XRyPGUALIQ+dWiCcU165ZM/FEJQDzmQCLv+8RQMjDMJwlC
RQcbtQywpTsjJaixZ1G282NtzYMFXYiBVaahCwJ7Dl5Ycsgvm+RhNLpXogtEkRe2
IgKO3YQlYpMScIvQdBOcuLp3sSZ8I7C6qnicSJw7lD8jSFNpmhr75ljY6q+kdlbw
msRcdjFybIqXZGQism+XEmomZEeG4a/sih8Hs9NwtsjbFzra5GF8Tzqf6honYIkd
j5Y8Kb2T1o3P
-----END PRIVATE KEY-----
";

    #[test]
    fn an_rsa_key_of_1963_bits_is_strong_from_1_25() {
        let old = Some(("SSL_CTX_use_certificate", "error:140AB18F:SSL routines:SSL_CTX_use_certificate:ee key too small"));
        let new = Some(("SSL_CTX_use_certificate", "error:0A00018F:SSL routines::ee key too small"));
        for (cert, before, from) in [(RSA_1962, old, new), (RSA_1963, old, None), (RSA_2047, old, None), (RSA_2048, None, None)] {
            assert_eq!(["1.18", "1.24"].map(|minor| weak(minor, cert)), [before; 2]);
            assert_eq!(["1.25", "1.31"].map(|minor| weak(minor, cert)), [from; 2]);
        }
        let chain = format!("{RSA_2048}{RSA_1963}");
        assert_eq!(weak("1.24", &chain), Some(("SSL_CTX_set0_chain", "error:1415418D:SSL routines:ssl_cert_set0_chain:ca key too small")));
        assert_eq!(weak("1.25", &chain), None);
        let pair = (&*format!("data:{RSA_1963}"), &*format!("data:{RSA_1963_KEY}"));
        assert!(loaded_at("1.24", &[pair], false).is_err());
        assert_eq!(loaded_at("1.25", &[pair], false), Ok(()));
    }

    #[test]
    fn a_sha1_signature_by_a_ca_is_too_weak_before_1_31() {
        assert_eq!(weak("1.24", LEAF_SHA1), Some(("SSL_CTX_use_certificate", "error:140AB18E:SSL routines:SSL_CTX_use_certificate:ca md too weak")));
        assert_eq!(weak("1.30", LEAF_SHA1), Some(("SSL_CTX_use_certificate", "error:0A00018E:SSL routines::ca md too weak")));
        assert_eq!(weak("1.31", LEAF_SHA1), None);
        assert_eq!(weak("1.30", LEAF_SHA224), None);
        assert_eq!(weak("1.30", CA_SHA1_SELF), None);
    }

    #[test]
    fn chain_certificates_are_checked_as_cas() {
        let chain = format!("{LEAF_SHA224}{LEAF_SHA1}");
        assert_eq!(weak("1.20", &chain), Some(("SSL_CTX_set0_chain", "error:1415418E:SSL routines:ssl_cert_set0_chain:ca md too weak")));
        assert_eq!(weak("1.31", &chain), None);
        let chain = format!("{LEAF_SHA224}{RSA_1536}");
        assert_eq!(weak("1.25", &chain), Some(("SSL_CTX_set0_chain", "error:0A00018D:SSL routines::ca key too small")));
        assert_eq!(weak("1.30", &format!("{LEAF_SHA224}{CA_SHA1_SELF}")), None);
    }

    #[test]
    fn a_dhparam_under_2048_bits_is_too_small_from_1_20() {
        let dh = |minor, pem: &str| at_nginx(minor, || weak_dhparam(pem.as_bytes()));
        assert_eq!(dh("1.19", DH_1024), None);
        assert_eq!(dh("1.20", DH_1024), Some("error:1408518A:SSL routines:ssl3_ctx_ctrl:dh key too small"));
        assert_eq!(dh("1.24", DH_1024), Some("error:1408518A:SSL routines:ssl3_ctx_ctrl:dh key too small"));
        assert_eq!(dh("1.25", DH_1024), Some("error:0A00018A:SSL routines::dh key too small"));
        assert_eq!(dh("1.31", DH_2048), None);
    }

    const DSA_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIEQTCCA++gAwIBAgIUKCOqxjuE7H6g77lRXOyZibIF4/4wCwYJYIZIAWUDBAMC
MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEyMTgxMTI0MTVaFw0zNjEyMTUx
MTI0MTVaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDCCA0MwggI2BgcqhkjOOAQBMIIC
KQKCAQEA4bwjyAPtpX4Sw28Sn5ueuGh7lHaFucWyDeBnifa4xAAA94rlK7o89PPP
ab0MR5W+rhzb4I9fACnOX8oUysrd1U/BbxTsZ1TFvgw1GvHTt2qgCX4z9hYLVZXf
1s5joi/1GikQPoToHAs3qldK+zvlI5/yUY3ffT/o+BhiJoh+zHCpBsgezfK1wnSQ
ZmyDxaJoTjHDU2p7cf6mc905Pp2KdytPWm8c1rKTJzBbLiuFFTEB4//50+jQfKzw
PprAMvH4EEFqnPlNuYqTFctolfC+tBrQ2Fh0pCUx9PcihueOOaSU0tcZQiY/CS4j
iU4ddYB3KHx1OJ9gOgmX+QerzyKepQIdAPl65vcRZKa+d+fAS/TUhxMx8H83kIPa
Ku/yqF8CggEBAIpolVC0YdnpcnUMiLg44wTVddU068Y6lELz1hrN8rh002PuxZIJ
ccijxejTJZSdqJxO34IC6U6bJESNWcDjzBtOTbjkihvXvbpTcSyEw2qs6HJ27PLU
5f5xrny62MPh4AzaX4fCtS+NPeClvit8VvQ4zZdsffzXf1LpoREDPZvijBg6XBBB
2f1vjMSOXZsGM6DvPgUFvQozk655L7V2xZlCAa/w3KuDHJ92ukmQFwoAO16FQlNs
haRnz8AmPHLvtGJLA1UEJfdwx5IFdttChs+UwXy0tpzfPSUyP04fTX6DXBG7c3CU
bpxdHZ2m4m0zv0dupsTx6kcFkF1u3D9KhqQDggEFAAKCAQBbCvwRSZ5yyIsNLEko
jHDNMi8zwQnrhikKkQDH3jVhHVCglmTBKGucWZNBXySszOa0PtyEnd75vQ6hnNxw
+zDqdUDaRLGG9/habokycSvx0xBU2RIw3gVdEAWP9ZRyBUsSIoZO3+qQ3ESYRqwi
f8vTEmyWNxkkvhAy2HgfXUlpsTkesPOYQTmVN+/CwkEDSintv3IC3qy53gU5kpxU
IKzhk5PjqZ9nUPtFg2MBTAJhPFQwu76KW4nBmKAYlifrsozHYLwvdDGNLYENE8ID
uHkwF13+gWoMh/2qCqq9CNHZxfRq9P5sTLV85l4Mi6Xod0plkB+bw5VhEyZSLLyf
YJLAozIwMDAdBgNVHQ4EFgQUeud1VK7GJ+LOGJl71pI6hy2tZ/cwDwYDVR0TAQH/
BAUwAwEB/zALBglghkgBZQMEAwIDPwAwPAIcATGhP918PY07t7MIHENvUMeLjIBk
hqVddrvp8AIcL4q0u5wH1zESmXTKo6n9CCRrJaHGtZq7xkYx5Q==
-----END CERTIFICATE-----
";

    const DSA_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIICXQIBADCCAjYGByqGSM44BAEwggIpAoIBAQDhvCPIA+2lfhLDbxKfm564aHuU
doW5xbIN4GeJ9rjEAAD3iuUrujz0889pvQxHlb6uHNvgj18AKc5fyhTKyt3VT8Fv
FOxnVMW+DDUa8dO3aqAJfjP2FgtVld/WzmOiL/UaKRA+hOgcCzeqV0r7O+Ujn/JR
jd99P+j4GGImiH7McKkGyB7N8rXCdJBmbIPFomhOMcNTantx/qZz3Tk+nYp3K09a
bxzWspMnMFsuK4UVMQHj//nT6NB8rPA+msAy8fgQQWqc+U25ipMVy2iV8L60GtDY
WHSkJTH09yKG5445pJTS1xlCJj8JLiOJTh11gHcofHU4n2A6CZf5B6vPIp6lAh0A
+Xrm9xFkpr5358BL9NSHEzHwfzeQg9oq7/KoXwKCAQEAimiVULRh2elydQyIuDjj
BNV11TTrxjqUQvPWGs3yuHTTY+7FkglxyKPF6NMllJ2onE7fggLpTpskRI1ZwOPM
G05NuOSKG9e9ulNxLITDaqzocnbs8tTl/nGufLrYw+HgDNpfh8K1L4094KW+K3xW
9DjNl2x9/Nd/UumhEQM9m+KMGDpcEEHZ/W+MxI5dmwYzoO8+BQW9CjOTrnkvtXbF
mUIBr/Dcq4Mcn3a6SZAXCgA7XoVCU2yFpGfPwCY8cu+0YksDVQQl93DHkgV220KG
z5TBfLS2nN89JTI/Th9NfoNcEbtzcJRunF0dnabibTO/R26mxPHqRwWQXW7cP0qG
pAQeAhx1uRWWZdmD43mWIEL2M00IGEuEUJUGoPzsSAsE
-----END PRIVATE KEY-----
";

    const DSA_TRADITIONAL_KEY: &str = "-----BEGIN DSA PRIVATE KEY-----
MIIDTgIBAAKCAQEA4bwjyAPtpX4Sw28Sn5ueuGh7lHaFucWyDeBnifa4xAAA94rl
K7o89PPPab0MR5W+rhzb4I9fACnOX8oUysrd1U/BbxTsZ1TFvgw1GvHTt2qgCX4z
9hYLVZXf1s5joi/1GikQPoToHAs3qldK+zvlI5/yUY3ffT/o+BhiJoh+zHCpBsge
zfK1wnSQZmyDxaJoTjHDU2p7cf6mc905Pp2KdytPWm8c1rKTJzBbLiuFFTEB4//5
0+jQfKzwPprAMvH4EEFqnPlNuYqTFctolfC+tBrQ2Fh0pCUx9PcihueOOaSU0tcZ
QiY/CS4jiU4ddYB3KHx1OJ9gOgmX+QerzyKepQIdAPl65vcRZKa+d+fAS/TUhxMx
8H83kIPaKu/yqF8CggEBAIpolVC0YdnpcnUMiLg44wTVddU068Y6lELz1hrN8rh0
02PuxZIJccijxejTJZSdqJxO34IC6U6bJESNWcDjzBtOTbjkihvXvbpTcSyEw2qs
6HJ27PLU5f5xrny62MPh4AzaX4fCtS+NPeClvit8VvQ4zZdsffzXf1LpoREDPZvi
jBg6XBBB2f1vjMSOXZsGM6DvPgUFvQozk655L7V2xZlCAa/w3KuDHJ92ukmQFwoA
O16FQlNshaRnz8AmPHLvtGJLA1UEJfdwx5IFdttChs+UwXy0tpzfPSUyP04fTX6D
XBG7c3CUbpxdHZ2m4m0zv0dupsTx6kcFkF1u3D9KhqQCggEAWwr8EUmecsiLDSxJ
KIxwzTIvM8EJ64YpCpEAx941YR1QoJZkwShrnFmTQV8krMzmtD7chJ3e+b0OoZzc
cPsw6nVA2kSxhvf4Wm6JMnEr8dMQVNkSMN4FXRAFj/WUcgVLEiKGTt/qkNxEmEas
In/L0xJsljcZJL4QMth4H11JabE5HrDzmEE5lTfvwsJBA0op7b9yAt6sud4FOZKc
VCCs4ZOT46mfZ1D7RYNjAUwCYTxUMLu+iluJwZigGJYn67KMx2C8L3QxjS2BDRPC
A7h5MBdd/oFqDIf9qgqqvQjR2cX0avT+bEy1fOZeDIul6HdKZZAfm8OVYRMmUiy8
n2CSwAIcdbkVlmXZg+N5liBC9jNNCBhLhFCVBqD87EgLBA==
-----END DSA PRIVATE KEY-----
";

    const DSA_OTHER_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIEQjCCA++gAwIBAgIURZN6e0efglM1mjIEDmwZM0UNl9swCwYJYIZIAWUDBAMC
MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEyMTgxMTI0MTVaFw0zNjEyMTUx
MTI0MTVaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDCCA0MwggI2BgcqhkjOOAQBMIIC
KQKCAQEA4bwjyAPtpX4Sw28Sn5ueuGh7lHaFucWyDeBnifa4xAAA94rlK7o89PPP
ab0MR5W+rhzb4I9fACnOX8oUysrd1U/BbxTsZ1TFvgw1GvHTt2qgCX4z9hYLVZXf
1s5joi/1GikQPoToHAs3qldK+zvlI5/yUY3ffT/o+BhiJoh+zHCpBsgezfK1wnSQ
ZmyDxaJoTjHDU2p7cf6mc905Pp2KdytPWm8c1rKTJzBbLiuFFTEB4//50+jQfKzw
PprAMvH4EEFqnPlNuYqTFctolfC+tBrQ2Fh0pCUx9PcihueOOaSU0tcZQiY/CS4j
iU4ddYB3KHx1OJ9gOgmX+QerzyKepQIdAPl65vcRZKa+d+fAS/TUhxMx8H83kIPa
Ku/yqF8CggEBAIpolVC0YdnpcnUMiLg44wTVddU068Y6lELz1hrN8rh002PuxZIJ
ccijxejTJZSdqJxO34IC6U6bJESNWcDjzBtOTbjkihvXvbpTcSyEw2qs6HJ27PLU
5f5xrny62MPh4AzaX4fCtS+NPeClvit8VvQ4zZdsffzXf1LpoREDPZvijBg6XBBB
2f1vjMSOXZsGM6DvPgUFvQozk655L7V2xZlCAa/w3KuDHJ92ukmQFwoAO16FQlNs
haRnz8AmPHLvtGJLA1UEJfdwx5IFdttChs+UwXy0tpzfPSUyP04fTX6DXBG7c3CU
bpxdHZ2m4m0zv0dupsTx6kcFkF1u3D9KhqQDggEFAAKCAQAFVA3BJBvV2mNqxh2L
uNRc7NnsZuaZs/IRq48K9Rt0dP9duea2XUBCecFhLzwgE/bAmjtJqCkKBzn1CSq5
UUHSwSzJcuQ9VzlQtjGWKt2WA4anzpF2KzweqHT+/ybhgpaquIhgD7EvjPiaU76H
SRevxz6CvI4yTUF1+oXdKCTOaVAoHpQ9HehN/K1d2Kw4XCJH0cE2a+a2z1wFosVq
YKRg5xZVFJKL4hDRm4r4RpbzugOKM3pgEbOtQM2oGhLay0dFVd9qfNo2NzKM6pWa
P63/aXKxW/ZD3ni/jPB8/SVjJnHc5AJIjsK0kCzcSUXyUVLjUbymZw0cORY7gnKm
mk9zozIwMDAdBgNVHQ4EFgQUJ33HFwSIb4md5n9f247r/WdoMEYwDwYDVR0TAQH/
BAUwAwEB/zALBglghkgBZQMEAwIDQAAwPQIcN2fBXIBndSq85rlNiNSDuW0+qYa1
iTgpZgZIggIdAJimI4p5Zb4q5rR9ZPqB2/u/rxf5VLXkv+SpBoM=
-----END CERTIFICATE-----
";

    const DSA_1024_CERT: &str = "-----BEGIN CERTIFICATE-----
MIICvjCCAmugAwIBAgIUbMB98CBG4DZ5yBJ3akrnnGZqcUAwCwYJYIZIAWUDBAMC
MBQxEjAQBgNVBAMMCWxvY2FsaG9zdDAeFw0yNjEyMTgxMTI0MTVaFw0zNjEyMTUx
MTI0MTVaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDCCAb8wggEzBgcqhkjOOAQBMIIB
JgKBgQC+cMRlxBsY1e/ZNX0tWB8lyE14kB55Np95sgbUjUtRG+vl8cmhItLMkNd/
lTWqFjPbYMXpmCIX6UWv31SngiMUrxY0uu5/LdR4CLGt3PAb2WiEfeFOBkF0vtiy
2gTNVzNormv4H04Eg7hIbce9LWV+1SRgxlwaA9SDNEHgzX59aQIdAI4spDzY/Yro
7JCCAfzRU93yv8JJG4etv380h9kCgYBAINlYo3lTYx+mUmWOIxbXVYBakGOvwm4m
VFYMzdsfMVmtW8Oa++WVoFJmaP1mqoJw79d8dnBvU4TmIi9hJ5ctCvybx+T6UOzX
qUpQ1UaQFreaKC10QhIsHpxVznZfDPsCi7XDLMEx3ZEp1DZa7tyrarTMyJinRnBZ
JvoJIS1sggOBhQACgYEAi5Pp/Mb5K6Q9k4Cq8z+VI7FVAKCU2KJHTS/pNJHQDdKB
X2If3Nji4MGXJEc2J7Ec/w51+csqRoIZgaECk9skRnsFu2aeH/kBipSOgW7fbsLW
5vTyEfv3lRo2uOs18AjxzuKySs7UMwoK6LKg4zoc06CEZtXB+dtbaZG3ea9gMnqj
MjAwMB0GA1UdDgQWBBR7NNHxqTxwrNcZeg5Yf3X6aEn3wTAPBgNVHRMBAf8EBTAD
AQH/MAsGCWCGSAFlAwQDAgNAADA9AhxzG7oJXzT2WdHkzOZMLc24o5lPdcoOU19Q
YG9wAh0Ahx6VdEbF7HExeh9VFdnyxi3G+6RW2MWEqQcxEg==
-----END CERTIFICATE-----
";

    #[test]
    fn dsa_keys_are_compared_by_their_public_value() {
        for minor in ["1.24", "1.25"] {
            assert_eq!(compared(minor, DSA_CERT, DSA_KEY), None);
            assert_eq!(compared(minor, DSA_CERT, DSA_TRADITIONAL_KEY), None);
            assert_eq!(compared(minor, RSA_CERT, DSA_KEY), None);
        }
        assert_eq!(compared("1.24", DSA_OTHER_CERT, DSA_KEY), Some("error:0B080074:x509 certificate routines:X509_check_private_key:key values mismatch"));
        assert_eq!(compared("1.25", DSA_OTHER_CERT, DSA_KEY), Some("error:05800074:x509 certificate routines::key values mismatch"));
    }

    #[test]
    fn a_dsa_leaf_key_under_2048_bits_is_too_small() {
        assert_eq!(weak("1.24", DSA_1024_CERT), Some(("SSL_CTX_use_certificate", "error:140AB18F:SSL routines:SSL_CTX_use_certificate:ee key too small")));
        assert_eq!(weak("1.25", DSA_1024_CERT), Some(("SSL_CTX_use_certificate", "error:0A00018F:SSL routines::ee key too small")));
        assert_eq!(weak("1.25", DSA_CERT), None);
    }
}
