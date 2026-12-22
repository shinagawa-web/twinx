use std::path::PathBuf;

use crate::conf::bitmask::bitmask_at;
use crate::config::Directive;
use crate::openssl_ciphers::known;

pub const SUITES: &[u16] = &[0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8];

const TLS12: &[u16] = &[0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f];

pub const GROUPS: &[(u16, &str, Option<&str>)] = &[(0x001d, "X25519", None), (0x0017, "secp256r1", Some("P-256")), (0x0018, "secp384r1", Some("P-384"))];

const CIPHERS: &[(u16, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"), (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"), (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    (0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256"), (0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384"), (0xc02f, "ECDHE-RSA-AES128-GCM-SHA256"),
    (0xc030, "ECDHE-RSA-AES256-GCM-SHA384"), (0xcca8, "ECDHE-RSA-CHACHA20-POLY1305"), (0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305"),
    (0xccaa, "DHE-RSA-CHACHA20-POLY1305"), (0x009e, "DHE-RSA-AES128-GCM-SHA256"), (0x009f, "DHE-RSA-AES256-GCM-SHA384"),
    (0xc023, "ECDHE-ECDSA-AES128-SHA256"), (0xc024, "ECDHE-ECDSA-AES256-SHA384"), (0xc027, "ECDHE-RSA-AES128-SHA256"),
    (0xc028, "ECDHE-RSA-AES256-SHA384"), (0x0067, "DHE-RSA-AES128-SHA256"), (0x006b, "DHE-RSA-AES256-SHA256"),
    (0xc009, "ECDHE-ECDSA-AES128-SHA"), (0xc00a, "ECDHE-ECDSA-AES256-SHA"), (0xc013, "ECDHE-RSA-AES128-SHA"),
    (0xc014, "ECDHE-RSA-AES256-SHA"), (0x0033, "DHE-RSA-AES128-SHA"), (0x0039, "DHE-RSA-AES256-SHA"),
    (0x009c, "AES128-GCM-SHA256"), (0x009d, "AES256-GCM-SHA384"), (0x003c, "AES128-SHA256"), (0x003d, "AES256-SHA256"),
    (0x002f, "AES128-SHA"), (0x0035, "AES256-SHA"), (0xc0ad, "ECDHE-ECDSA-AES256-CCM"), (0xc0ac, "ECDHE-ECDSA-AES128-CCM"),
    (0xc09f, "DHE-RSA-AES256-CCM"), (0xc09e, "DHE-RSA-AES128-CCM"), (0xc09d, "AES256-CCM"), (0xc09c, "AES128-CCM"),
    (0x00ff, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"), (0x5600, "TLS_FALLBACK_SCSV"),
];

const CURVES: &[(u16, &str)] = &[
    (0x0017, "prime256v1"), (0x0018, "secp384r1"), (0x0019, "secp521r1"), (0x001d, "X25519"), (0x001e, "X448"),
    (0x0100, "ffdhe2048"), (0x0101, "ffdhe3072"), (0x0102, "ffdhe4096"), (0x0103, "ffdhe6144"), (0x0104, "ffdhe8192"),
];

const CIPHER_ALIASES: &[(&str, u8)] = &[
    ("ALL", 0x3f), ("HIGH", 0x3f), ("ECDH", 0x3f), ("ECDHE", 0x3f), ("EECDH", 0x3f), ("kECDHE", 0x3f), ("kEECDH", 0x3f), ("TLSv1.2", 0x3f),
    ("aRSA", 0x2a), ("aECDSA", 0x15), ("ECDSA", 0x15), ("AES", 0x33), ("AESGCM", 0x33), ("AES256", 0x03), ("AES128", 0x30), ("CHACHA20", 0x0c), ("FIPS", 0x33),
];

pub fn cipher(id: u16) -> String {
    CIPHERS.iter().find(|c| c.0 == id).map_or_else(|| format!("0x{id:04x}"), |c| c.1.to_string())
}

pub fn curve(id: u16) -> String {
    CURVES.iter().find(|c| c.0 == id).map_or_else(|| format!("0x{id:04x}"), |c| c.1.to_string())
}

pub fn tls13(id: u16) -> bool {
    id >> 8 == 0x13
}

fn tls13_suites() -> impl Iterator<Item = u16> {
    SUITES.iter().copied().filter(|&id| tls13(id))
}

pub fn ciphers(list: &str) -> Result<Vec<u16>, String> {
    tls12_ciphers(list)?.map(|tls12| tls13_suites().chain(tls12).collect())
}

fn tls12_ciphers(list: &str) -> Result<Result<Vec<u16>, String>, String> {
    if let Some(queue) = crate::openssl_ciphers::refused(list) { return Err(format!("SSL_CTX_set_cipher_list(\"{list}\") failed (SSL: {queue})")) }
    let refuse = || format!("\"ssl_ciphers\" value \"{list}\" is not implemented by twinx");
    let mut order: Vec<(usize, bool)> = (0..TLS12.len()).map(|i| (i, false)).collect();
    let dhe = |part: &str| ["DH", "DHE", "EDH", "kDHE", "kEDH"].contains(&part) || (part.starts_with("DHE-") && known(part));
    let mut only_dhe: Option<bool> = None;
    let rest = match list.strip_prefix("DEFAULT") {
        Some(rest) => { order.iter_mut().for_each(|e| e.1 = true); rest }
        None => list,
    };
    for word in rest.split([':', ' ', ';', ',']).filter(|w| !w.is_empty()) {
        let (op, body) = match word.as_bytes()[0] { b @ (b'!' | b'-' | b'+') => (b, &word[1..]), _ => (b'=', word) };
        let set = if word == "@STRENGTH" {
            Some(0x3f)
        } else if body.starts_with('@') || body == "DEFAULT" || body.starts_with("SUITEB") {
            return Err(refuse());
        } else {
            body.split('+').map(|part| match TLS12.iter().position(|&id| cipher(id) == part) {
                Some(i) => Some(1u8 << i),
                None => CIPHER_ALIASES.iter().find(|a| a.0 == part).map(|a| a.1).or_else(|| known(part).then_some(0)),
            }).try_fold(0x3fu8, |set, part| Some(set & part?))
        };
        let Some(set) = set else { continue };
        if op == b'=' && set == 0 && word != "@STRENGTH" {
            if body.split('+').any(dhe) { only_dhe = Some(only_dhe.unwrap_or(true)) } else { only_dhe = Some(false) }
        }
        let has = |e: &(usize, bool)| set & (1 << e.0) != 0;
        let (picked, others): (Vec<(usize, bool)>, Vec<_>) = match (word, op) {
            ("@STRENGTH", _) => order.iter().copied().partition(|e| e.1),
            (_, b'!') => { order.retain(|e| !has(e)); continue }
            (_, b'=') => order.iter().copied().partition(|e| has(e) && !e.1),
            _ => order.iter().copied().partition(|e| has(e) && e.1),
        };
        order = match (word, op) {
            ("@STRENGTH", _) => { let mut picked = picked; picked.sort_by_key(|e| std::cmp::Reverse(!cipher(TLS12[e.0]).contains("AES128"))); others.into_iter().chain(picked).collect() }
            (_, b'-') => picked.into_iter().map(|e| (e.0, false)).chain(others).collect(),
            (_, b'+') => others.into_iter().chain(picked).collect(),
            _ => others.into_iter().chain(picked.into_iter().map(|e| (e.0, true))).collect(),
        };
    }
    let tls12: Vec<u16> = order.iter().filter(|e| e.1).map(|e| TLS12[e.0]).collect();
    if tls12.is_empty() { return Ok(Err(if only_dhe == Some(true) { DHE_ONLY.to_string() } else { refuse() })) }
    Ok(Ok(tls12))
}

pub const DHE_ONLY: &str = "\"ssl_ciphers\" allowing only DHE cipher suites is not implemented by twinx";

pub fn server_ciphers(list: &str, protocols: [bool; 2]) -> Result<Vec<u16>, String> {
    match tls12_ciphers(list)? {
        Ok(tls12) => Ok(tls13_suites().chain(tls12).collect()),
        Err(_) if protocols[1] => Ok(tls13_suites().collect()),
        Err(e) => Err(e),
    }
}

pub fn unimplemented_ciphers(list: &str, protocols: [bool; 2]) -> Option<String> {
    server_ciphers(list, protocols).err().filter(|e| e.ends_with("is not implemented by twinx"))
}

pub fn unimplemented_client_ciphers(directive: &str, list: &str) -> Option<String> {
    ciphers(list).err().filter(|e| e.ends_with("is not implemented by twinx")).map(|e| e.replace("\"ssl_ciphers\"", &format!("\"{directive}\"")))
}

pub fn ciphersuites(list: &str) -> Result<Vec<u16>, String> {
    let none = || format!("no TLS 1.3 suite in \"{list}\"");
    let named = |n: &str| CIPHERS.iter().any(|c| c.1 == n && tls13(c.0));
    if crate::nginx_version::before("1.25") && !list.is_empty() && !list.split(':').all(|n| named(n.trim())) { return Err(none()) }
    let mut suites = Vec::new();
    for name in list.split(':').map(str::trim) {
        let Some(id) = CIPHERS.iter().find(|c| c.1 == name && tls13(c.0)).map(|c| c.0) else { continue };
        if !SUITES.contains(&id) { return Err(format!("the TLS 1.3 suite \"{name}\" is not implemented by twinx")) }
        if !suites.contains(&id) { suites.push(id) }
    }
    if suites.is_empty() && !list.is_empty() { return Err(none()) }
    Ok(suites)
}

pub fn with_tls13(suites: Vec<u16>, commanded: Option<&[u16]>) -> Vec<u16> {
    let Some(commanded) = commanded else { return suites };
    commanded.iter().copied().chain(suites.into_iter().filter(|&id| !tls13(id))).collect()
}

pub fn curves(list: &str) -> Result<Vec<u16>, String> {
    if list == "auto" { return Ok(GROUPS.iter().map(|g| g.0).collect()) }
    let named = |n: &str| GROUPS.iter().find(|g| curve(g.0).eq_ignore_ascii_case(n) || g.1.eq_ignore_ascii_case(n) || g.2 == Some(n)).map(|g| g.0);
    list.split(':').map(named).collect::<Option<Vec<_>>>().ok_or_else(|| server_curves(list).err().unwrap_or_else(|| curves_failed(list, "")))
}

fn curves_failed(list: &str, queue: &str) -> String {
    let queue = if queue.is_empty() { String::new() } else { format!(" (SSL: {queue})") };
    format!("SSL_CTX_set1_curves_list(\"{list}\") failed{queue}")
}

const OPENSSL_GROUPS: &[&str] = &[
    "sect163k1", "sect163r1", "sect163r2", "sect193r1", "sect193r2", "sect233k1", "sect233r1", "sect239k1", "sect283k1", "sect283r1",
    "sect409k1", "sect409r1", "sect571k1", "sect571r1", "secp160k1", "secp160r1", "secp160r2", "secp192k1", "secp224k1", "secp224r1",
    "secp256k1", "secp256r1", "prime192v1", "prime256v1", "secp384r1", "secp521r1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1",
    "brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13", "X25519", "X448", "ffdhe2048", "ffdhe3072", "ffdhe4096",
    "ffdhe6144", "ffdhe8192", "P-192", "P-224", "P-256", "P-384", "P-521", "K-163", "K-233", "K-283", "K-409", "K-571", "B-163", "B-233",
    "B-283", "B-409", "B-571", "MLKEM512", "MLKEM768", "MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "X448MLKEM1024", "SM2", "curveSM2", "curveSM2MLKEM768",
];

const GROUP_ALIASES: &[(&str, &str)] = &[
    ("secp192r1", "prime192v1"), ("secp256r1", "prime256v1"), ("P-192", "prime192v1"), ("P-224", "secp224r1"), ("P-256", "prime256v1"),
    ("P-384", "secp384r1"), ("P-521", "secp521r1"), ("K-163", "sect163k1"), ("K-233", "sect233k1"), ("K-283", "sect283k1"),
    ("K-409", "sect409k1"), ("K-571", "sect571k1"), ("B-163", "sect163r2"), ("B-233", "sect233r1"), ("B-283", "sect283r1"),
    ("B-409", "sect409r1"), ("B-571", "sect571r1"),
];

const ABSENT_GROUPS: [&str; 4] = ["X448MLKEM1024", "SM2", "curveSM2", "curveSM2MLKEM768"];

const DEFAULT_GROUPS: &[(&str, bool)] = &[
    ("X25519MLKEM768", true), ("X25519", true), ("prime256v1", false), ("X448", false), ("secp384r1", false), ("secp521r1", false),
    ("ffdhe2048", false), ("ffdhe3072", false),
];

const LONGEST_GROUP: usize = 63;

const MOST_KEY_SHARES: usize = 4;

fn openssl_group(name: &str) -> Option<&'static str> {
    use crate::nginx_version::since;
    let known = OPENSSL_GROUPS.iter().copied().filter(|g| !ABSENT_GROUPS.contains(g)).chain(["secp192r1"]);
    let found = known.into_iter().find(|g| {
        let same = g.eq_ignore_ascii_case(name);
        if since("1.28") { return same }
        if g.contains("MLKEM") || g.ends_with("tls13") { return false }
        if since("1.25") { return *g == name || same && ["X25519", "X448"].contains(g) }
        *g == name && !g.starts_with("ffdhe") && !["secp192r1", "secp256r1"].contains(g)
    })?;
    Some(GROUP_ALIASES.iter().find(|a| a.0 == found).map_or(found, |a| a.1))
}

fn openssl_groups(list: &str) -> Result<(), String> {
    if crate::nginx_version::since("1.28") { return openssl_3_5_groups(list) }
    let mut taken = Vec::new();
    for name in list.split(':').map(str::trim) {
        if name.is_empty() || name.len() > LONGEST_GROUP { return Err(String::new()) }
        match openssl_group(name) {
            Some(group) if !taken.contains(&group) => taken.push(group),
            None if crate::nginx_version::since("1.25") => return Err(format!("error:0A080106:SSL routines::passed invalid argument:group '{name}' cannot be set")),
            _ => return Err(String::new()),
        }
    }
    Ok(())
}

fn openssl_3_5_groups(list: &str) -> Result<(), String> {
    if list.trim().is_empty() { return Ok(()) }
    let syntax = || format!("error:0A080106:SSL routines::passed invalid argument:Syntax error in '{list}'");
    let mut taken: Vec<(&str, bool)> = Vec::new();
    for word in list.split(':').flat_map(|tuple| tuple.trim().split('/')).map(str::trim) {
        if word.is_empty() { return Err("error:0A00019E:SSL routines::unsupported config value".into()) }
        let name = word.trim_start_matches(['?', '*', '-']);
        let marks = &word[..word.len() - name.len()];
        let marked = |mark: char| marks.contains(mark);
        let default = name.eq_ignore_ascii_case("DEFAULT");
        if name.is_empty() || name.len() > LONGEST_GROUP || ['?', '*', '-'].iter().any(|m| marks.matches(*m).count() > 1) || default && !marks.is_empty() { return Err(syntax()) }
        let added = if default {
            DEFAULT_GROUPS.to_vec()
        } else {
            match openssl_group(name) {
                Some(group) if marked('-') => { taken.retain(|t| t.0 != group); continue }
                Some(group) => vec![(group, marked('*'))],
                None if marked('?') => continue,
                None => return Err(String::new()),
            }
        };
        for (group, share) in added {
            if taken.iter().any(|t| t.0 == group) { continue }
            if share && taken.iter().filter(|t| t.1).count() == MOST_KEY_SHARES {
                return Err(format!("error:0A080106:SSL routines::passed invalid argument:To many keyshares requested in '{list}' (max = {MOST_KEY_SHARES})"));
            }
            taken.push((group, share));
        }
    }
    Ok(())
}

pub fn server_curves(list: &str) -> Result<(), String> {
    if list == "auto" { return Ok(()) }
    openssl_groups(list).map_err(|queue| curves_failed(list, &queue))
}

pub fn unimplemented_curves(list: &str) -> Option<String> {
    (server_curves(list).is_ok() && curves(list).is_err()).then(|| format!("\"ssl_ecdh_curve\" value \"{list}\" is not implemented by twinx"))
}

const PROTOCOLS: [&str; 6] = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

pub fn default_protocols() -> [bool; 2] {
    [true, crate::nginx_version::since("1.23")]
}

pub fn usable(protocols: [bool; 2]) -> Result<(), String> {
    if protocols == [false, false] { Err("unexpected error: no usable cipher suites configured".into()) } else { Ok(()) }
}

pub fn protocols(args: &[String]) -> Result<[bool; 2], String> {
    if let Some(a) = args.iter().find(|a| !PROTOCOLS.iter().any(|p| p.eq_ignore_ascii_case(a))) { return Err(format!("invalid value \"{a}\"")) }
    Ok(["TLSv1.2", "TLSv1.3"].map(|p| args.iter().any(|a| a.eq_ignore_ascii_case(p))))
}

pub fn protocols_at(before: &[Directive], d: &Directive, warnings: &mut Vec<String>) -> Result<[bool; 2], String> {
    let masks: [(&str, u32); 6] = std::array::from_fn(|k| (PROTOCOLS[k], 1 << k));
    let set = bitmask_at(before, d, &masks, warnings)?;
    Ok([set & (1 << 4) != 0, set & (1 << 5) != 0])
}

#[derive(Debug, Default)]
pub struct Commanded {
    pub files: [Vec<PathBuf>; 3],
    pub tickets: Option<bool>,
    pub prefer: Option<bool>,
    pub ciphers: Option<String>,
    pub tls13: Option<Vec<u16>>,
    pub groups: Option<String>,
    pub ktls: Option<bool>,
    pub unimplemented: Option<String>,
}

const SSL_CONF_COMMANDS: &[&str] = &[
    "SignatureAlgorithms", "ClientSignatureAlgorithms", "Curves", "Groups", "ECDHParameters", "CipherString", "Ciphersuites",
    "Protocol", "MinProtocol", "MaxProtocol", "Options", "VerifyMode", "Certificate", "PrivateKey", "ServerInfoFile",
    "ChainCAPath", "ChainCAFile", "ChainCAStore", "VerifyCAPath", "VerifyCAFile", "VerifyCAStore", "RequestCAFile", "ClientCAFile",
    "RequestCAPath", "ClientCAPath", "RequestCAStore", "ClientCAStore", "DHParameters", "RecordPadding", "NumTickets",
];

const SSL_OPTIONS: &[&str] = &[
    "SessionTicket", "EmptyFragments", "Bugs", "Compression", "ServerPreference", "NoResumptionOnRenegotiation", "DHSingle", "ECDHSingle",
    "UnsafeLegacyRenegotiation", "NoRenegotiation", "AllowNoDHEKEX", "PrioritizeChaCha",
    "MiddleboxCompat", "AntiReplay", "EncryptThenMac",
];

const SSL_OPTIONS_SINCE: &[(&str, &[&str])] = &[
    ("1.25", &["UnsafeLegacyServerConnect", "ExtendedMasterSecret", "CANames", "KTLS"]),
    ("1.28", &["PreferNoDHEKEX", "KTLSTxZerocopySendfile", "IgnoreUnexpectedEOF", "TxCertificateCompression", "RxCertificateCompression"]),
];

fn ssl_options() -> Vec<&'static str> {
    let later = SSL_OPTIONS_SINCE.iter().filter(|s| crate::nginx_version::since(s.0)).flat_map(|s| s.1);
    SSL_OPTIONS.iter().chain(later).copied().collect()
}

const SIGNATURE_ALGORITHMS: &[(&str, &str)] = &[
    ("ecdsa_secp256r1_sha256", "ECDSA+SHA256"), ("ecdsa_secp384r1_sha384", "ECDSA+SHA384"), ("ecdsa_secp521r1_sha512", "ECDSA+SHA512"),
    ("ed25519", ""), ("ed448", ""),
    ("rsa_pss_rsae_sha256", "PSS+SHA256"), ("rsa_pss_rsae_sha384", "PSS+SHA384"), ("rsa_pss_rsae_sha512", "PSS+SHA512"),
    ("rsa_pss_pss_sha256", ""), ("rsa_pss_pss_sha384", ""), ("rsa_pss_pss_sha512", ""),
    ("rsa_pkcs1_sha256", "RSA+SHA256"), ("rsa_pkcs1_sha384", "RSA+SHA384"), ("rsa_pkcs1_sha512", "RSA+SHA512"),
    ("rsa_pkcs1_sha224", "RSA+SHA224"), ("rsa_pkcs1_sha1", "RSA+SHA1"),
];

const SIGNATURE_ALGORITHMS_NAMED_SINCE_1_28: &[(&str, &str)] = &[
    ("ecdsa_sha224", "ECDSA+SHA224"), ("ecdsa_sha1", "ECDSA+SHA1"),
    ("dsa_sha224", "DSA+SHA224"), ("dsa_sha1", "DSA+SHA1"), ("dsa_sha256", "DSA+SHA256"), ("dsa_sha384", "DSA+SHA384"), ("dsa_sha512", "DSA+SHA512"),
    ("ecdsa_brainpoolP256r1_sha256", ""), ("ecdsa_brainpoolP384r1_sha384", ""), ("ecdsa_brainpoolP512r1_sha512", ""),
    ("ecdsa_brainpoolP256r1tls13_sha256", ""), ("ecdsa_brainpoolP384r1tls13_sha384", ""), ("ecdsa_brainpoolP512r1tls13_sha512", ""),
    ("mldsa44", ""), ("mldsa65", ""), ("mldsa87", ""),
];

fn signature_algorithm(word: &str) -> Option<&'static str> {
    let later = crate::nginx_version::since("1.28");
    let same = |a: &str, b: &str| if later { a.eq_ignore_ascii_case(b) } else { a == b };
    let mut all = SIGNATURE_ALGORITHMS.iter().map(|a| (true, a)).chain(SIGNATURE_ALGORITHMS_NAMED_SINCE_1_28.iter().map(|a| (later, a)));
    match word.split_once('+') {
        Some((key, hash)) => {
            let key = if same(key, "RSA-PSS") { "PSS" } else { key };
            all.find(|(_, a)| a.1.split_once('+').is_some_and(|(k, h)| same(key, k) && (hash == h || hash == h.to_ascii_lowercase())))
        }
        None => all.find(|(named, a)| *named && same(word, a.0)),
    }.map(|(_, a)| a.0)
}

fn signature_algorithms(list: &str) -> Result<(), String> {
    let later = crate::nginx_version::since("1.28");
    let mut taken = Vec::new();
    for word in list.split(':').map(str::trim) {
        let (optional, word) = word.strip_prefix('?').filter(|_| later).map_or((false, word), |w| (true, w));
        match signature_algorithm(word) {
            Some(name) if later || !taken.contains(&name) => taken.push(name),
            None if optional => {}
            _ => return Err(String::new()),
        }
    }
    if taken.is_empty() { Err(format!("error:0A080106:SSL routines::passed invalid argument:No valid signature algorithms in '{list}' ")) } else { Ok(()) }
}

fn ecdh_parameters(value: &str) -> Result<(), String> {
    use crate::nginx_version::since;
    if ["automatic", "+automatic"].iter().any(|a| a.eq_ignore_ascii_case(value)) { return Ok(()) }
    if value.contains(':') { return Err(String::new()) }
    let known = || OPENSSL_GROUPS.iter().filter(|g| !ABSENT_GROUPS.contains(g));
    let of_3_5 = |g: &str| g.contains("MLKEM") || g.ends_with("tls13");
    let not_ec = |g: &str| g.starts_with('X') || g.starts_with("ffdhe");
    if since("1.28") {
        let taken = |g: &str| {
            let name = g.trim_start_matches(['?', '*', '-']);
            g[..g.len() - name.len()].contains('?') || name == "DEFAULT" || known().any(|k| k.eq_ignore_ascii_case(name))
        };
        return if value.is_empty() || value.split('/').all(taken) { Ok(()) } else { Err(String::new()) };
    }
    if since("1.25") {
        let taken = |g: &&&str| **g == value || g.eq_ignore_ascii_case(value) && not_ec(g);
        if known().filter(|g| !of_3_5(g)).any(|g| taken(&g)) { return Ok(()) }
        return Err(if value.is_empty() { String::new() } else { format!("error:0A080106:SSL routines::passed invalid argument:group '{value}' cannot be set ") });
    }
    match known().find(|g| **g == value && !of_3_5(g) && value != "secp256r1") {
        Some(g) if not_ec(g) => Err("error:100AE081:elliptic curve routines:EC_GROUP_new_by_curve_name:unknown group ".into()),
        Some(_) => Ok(()),
        None => Err(String::new()),
    }
}

fn atoi(value: &str) -> i32 {
    let value = value.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 { return 0 }
    let negative = value.starts_with('-');
    let number = digits[..end].parse::<i64>().unwrap_or(i64::MAX);
    (if negative { -number } else { number }) as i32
}

fn padding(value: &str) -> bool {
    let value = value.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let value = value.strip_prefix('+').unwrap_or(value);
    let hex = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")).filter(|h| h.starts_with(|c: char| c.is_ascii_hexdigit()));
    let (radix, digits) = match hex { Some(h) => (16, h), None if value.starts_with('0') => (8, value), None => (10, value) };
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    u64::from_str_radix(&digits[..end], radix).is_ok_and(|n| n <= 16384)
}

fn record_padding(value: &str) -> bool {
    if crate::nginx_version::before("1.28") { return (0..=16384).contains(&atoi(value)) }
    value.split_once(',').map_or_else(|| padding(value), |(block, handshake)| padding(block) && padding(handshake))
}

const SSL_VERSIONS: &[&str] = &["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

fn conf_command_failed(name: &str, value: &str, reason: &str, code: &str) -> String {
    let queue = if crate::nginx_version::since("1.25") { format!("error:0A000{code}:SSL routines::{reason}") } else { format!("error:1414E{code}:SSL routines:SSL_CONF_cmd:{reason}") };
    format!("SSL_CONF_cmd(\"{name}\", \"{value}\") failed (SSL: {queue})")
}

pub fn chain_ca_file_refused(directive: &str) -> String {
    format!("\"ChainCAFile\" in \"{directive}\" is not implemented by twinx")
}

impl Commanded {
    pub fn loadable(self, directive: &str) -> Result<Self, String> {
        if self.files[2].is_empty() { Ok(self) } else { Err(chain_ca_file_refused(directive)) }
    }
}

pub fn conf_command_file(name: &str) -> bool {
    ["Certificate", "PrivateKey"].iter().any(|n| n.eq_ignore_ascii_case(name)) || conf_ca_file(name).is_some()
}

pub fn conf_ca_file(name: &str) -> Option<&'static str> {
    ["ChainCAFile", "VerifyCAFile", "RequestCAFile", "ClientCAFile"].into_iter().find(|n| n.eq_ignore_ascii_case(name))
}

pub fn conf_commands(directive: &str, commands: &[(String, String)], protocols: &mut [bool; 2]) -> Result<Commanded, String> {
    let done = checked_conf_commands(directive, commands, protocols)?;
    match done.unimplemented { Some(refused) => Err(refused), None => Ok(done) }
}

pub fn unimplemented_option(directive: &str, name: &str, value: &str) -> Option<String> {
    let done = checked_conf_commands(directive, &[(name.to_string(), value.to_string())], &mut [true, true]).ok()?;
    done.unimplemented.or_else(|| (!done.files[2].is_empty()).then(|| chain_ca_file_refused(directive)))
}

pub fn checked_conf_commands(directive: &str, commands: &[(String, String)], protocols: &mut [bool; 2]) -> Result<Commanded, String> {
    let mut done = Commanded::default();
    let (mut mask, mut bounds) = (*protocols, [0, SSL_VERSIONS.len() - 1]);
    for (name, value) in commands {
        let failed = || conf_command_failed(name, value, &format!("bad value:cmd={name}, value={value}"), "180");
        let refused = |what: String| format!("{what} in \"{directive}\" is not implemented by twinx");
        let Some(command) = SSL_CONF_COMMANDS.iter().copied().find(|c| c.eq_ignore_ascii_case(name) && (crate::nginx_version::since("1.25") || !c.ends_with("CAStore"))) else { return Err(conf_command_failed(name, value, &format!("unknown cmd name:cmd={name}"), "182")) };
        let list = |names: &[&'static str]| value.split(',').map(str::trim).map(|o| {
            let (on, word) = o.strip_prefix('-').map_or((true, o.strip_prefix('+').unwrap_or(o)), |o| (false, o));
            names.iter().copied().find(|n| n.eq_ignore_ascii_case(word)).map(|n| (on, n)).ok_or_else(failed)
        }).collect::<Result<Vec<_>, _>>();
        match command {
            "Certificate" | "PrivateKey" => done.files[usize::from(command == "PrivateKey")].push(PathBuf::from(value)),
            "ChainCAFile" => done.files[2].push(PathBuf::from(value)),
            "Options" => for (on, option) in list(&ssl_options())? {
                match (option, on) {
                    ("SessionTicket", _) => done.tickets = Some(on),
                    ("ServerPreference", _) => done.prefer = Some(on),
                    ("KTLS", _) => done.ktls = Some(on),
                    ("Compression", false) => {}
                    _ => { done.unimplemented.get_or_insert_with(|| refused(format!("\"{command} {}{option}\"", if on { "" } else { "-" }))); }
                }
            },
            "Protocol" => for (on, protocol) in list(&["ALL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "DTLSv1", "DTLSv1.2"])? {
                match protocol {
                    "ALL" if !on => mask = [false, false],
                    "TLSv1.2" => mask[0] = on,
                    "TLSv1.3" => mask[1] = on,
                    _ if !on || protocol == "SSLv2" => {}
                    _ => return Err(refused(format!("\"{command} {protocol}\""))),
                }
            },
            "MinProtocol" | "MaxProtocol" => {
                let max = command == "MaxProtocol";
                bounds[usize::from(max)] = match SSL_VERSIONS.iter().position(|v| v == value) {
                    Some(i) => i,
                    None if value == "None" => if max { SSL_VERSIONS.len() - 1 } else { 0 },
                    None => return Err(failed()),
                };
            }
            "CipherString" => match ciphers(value) {
                Ok(_) => done.ciphers = Some(value.clone()),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(refused(format!("\"{command} {value}\""))),
                Err(_) => return Err(failed()),
            },
            "Ciphersuites" => match ciphersuites(value) {
                Ok(suites) => done.tls13 = Some(suites),
                Err(e) if e.ends_with("is not implemented by twinx") => return Err(refused(format!("\"{command} {value}\""))),
                Err(_) => {
                    let queue = if crate::nginx_version::since("1.25") { "error:0A0000B9:SSL routines::no cipher match" } else { "error:1426E0B9:SSL routines:ciphersuite_cb:no cipher match" };
                    return Err(failed().replacen("(SSL: ", &format!("(SSL: {queue} "), 1))
                }
            },
            "Groups" | "Curves" => {
                openssl_groups(value).map_err(|queue| if queue.is_empty() { failed() } else { failed().replacen("(SSL: ", &format!("(SSL: {queue} "), 1) })?;
                match curves(value) {
                    Ok(_) => done.groups = Some(value.clone()),
                    Err(_) => { done.unimplemented.get_or_insert_with(|| refused(format!("\"{command} {value}\""))); }
                }
            }
            "SignatureAlgorithms" | "ClientSignatureAlgorithms" | "ECDHParameters" | "VerifyMode" | "RecordPadding" | "NumTickets" | "ChainCAPath" | "VerifyCAPath" | "VerifyCAFile" | "RequestCAFile" | "ClientCAFile" => {
                let queued = |before: String| failed().replacen("(SSL: ", &format!("(SSL: {before}"), 1);
                match command {
                    "SignatureAlgorithms" | "ClientSignatureAlgorithms" => signature_algorithms(value).map_err(queued)?,
                    "ECDHParameters" => ecdh_parameters(value).map_err(queued)?,
                    "VerifyMode" => { list(&["Peer", "Request", "Require", "Once", "RequestPostHandshake", "RequirePostHandshake"])?; }
                    "RecordPadding" if !record_padding(value) => return Err(failed()),
                    "NumTickets" if atoi(value) < 0 => return Err(failed()),
                    _ => {}
                }
                done.unimplemented.get_or_insert_with(|| refused(format!("\"{command}\"")));
            }
            _ => return Err(refused(format!("\"{command}\""))),
        }
    }
    if done.tls13.as_ref().is_some_and(Vec::is_empty) { (mask[1], done.tls13) = (false, None); }
    let within = |v: &str| SSL_VERSIONS.iter().position(|s| *s == v).is_some_and(|i| bounds[0] <= i && i <= bounds[1]);
    *protocols = [mask[0] && within("TLSv1.2"), mask[1] && within("TLSv1.3")];
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_cipher_suites_of_ssl_ciphers() {
        let names = |list: &str| ciphers(list).map(|s| s.iter().map(|&id| cipher(id)).collect::<Vec<_>>());
        assert_eq!(names("DEFAULT:ECCdraft").unwrap().len(), SUITES.len());
        let one = names("ECDHE-RSA-AES128-GCM-SHA256 unknown").unwrap();
        assert_eq!(one.iter().filter(|n| !n.starts_with("TLS_")).collect::<Vec<_>>(), ["ECDHE-RSA-AES128-GCM-SHA256"]);
        assert!(one.iter().any(|n| n.starts_with("TLS_")));
        assert_eq!(names("ECCdraft").unwrap_err(), "SSL_CTX_set_cipher_list(\"ECCdraft\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)");
    }

    #[test]
    fn default_protocols_follow_the_chosen_minor() {
        let at = |minor: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), default_protocols);
        assert_eq!(at("1.22"), [true, false]);
        assert_eq!(at("1.23"), [true, true]);
        assert_eq!(at("1.27"), [true, true]);
        assert_eq!(default_protocols(), [true, true]);
    }

    #[test]
    fn carries_out_the_openssl_cipher_list() {
        let tls12 = |list: &str| ciphers(list).map(|s| s.iter().filter(|&&id| !tls13(id)).map(|&id| cipher(id).replace("ECDHE-", "")).collect::<Vec<_>>().join(":"));
        let all = "ECDSA-AES256-GCM-SHA384:RSA-AES256-GCM-SHA384:ECDSA-CHACHA20-POLY1305:RSA-CHACHA20-POLY1305:ECDSA-AES128-GCM-SHA256:RSA-AES128-GCM-SHA256";
        for list in ["HIGH:!aNULL:!MD5", "DEFAULT", "DEFAULT:ECCdraft", "ALL", "EECDH+AESGCM:EECDH+CHACHA20:EECDH"] {
            assert_eq!(tls12(list).unwrap().split(':').count(), 6, "{list}");
        }
        assert_eq!(tls12("HIGH:!aNULL:!MD5").unwrap(), all);
        assert_eq!(tls12("HIGH:!ECDHE-RSA-AES128-GCM-SHA256").unwrap(), all.replace(":RSA-AES128-GCM-SHA256", ""));
        assert_eq!(tls12("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384").unwrap(), "RSA-AES128-GCM-SHA256:RSA-AES256-GCM-SHA384");
        assert_eq!(tls12("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:@STRENGTH").unwrap(), "RSA-AES256-GCM-SHA384:RSA-AES128-GCM-SHA256");
        assert_eq!(tls12("aRSA:+AES256").unwrap(), "RSA-CHACHA20-POLY1305:RSA-AES128-GCM-SHA256:RSA-AES256-GCM-SHA384");
        assert_eq!(tls12("aRSA:-AES128:AES128").unwrap(), "RSA-AES256-GCM-SHA384:RSA-CHACHA20-POLY1305:RSA-AES128-GCM-SHA256:ECDSA-AES128-GCM-SHA256");
        assert_eq!(tls12("aRSA:!AES128:AES128").unwrap(), "RSA-AES256-GCM-SHA384:RSA-CHACHA20-POLY1305");
        assert_eq!(tls12("ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:AES128-SHA").unwrap(), "RSA-AES128-GCM-SHA256");
        for list in ["DHE", "kDHE:EDH", "DHE-RSA-AES128-GCM-SHA256", "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-CHACHA20-POLY1305", "DHE+AESGCM", "EDH:unknown"] {
            assert_eq!(ciphers(list).unwrap_err(), DHE_ONLY, "{list}");
            assert_eq!(server_ciphers(list, [true, false]).unwrap_err(), DHE_ONLY, "{list}");
            assert!(server_ciphers(list, [true, true]).unwrap().iter().all(|&id| tls13(id)), "{list}");
        }
        assert_eq!(tls12("DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256").unwrap(), "RSA-AES128-GCM-SHA256");
        let refused = |list: &str| format!("\"ssl_ciphers\" value \"{list}\" is not implemented by twinx");
        for list in ["DHE:RSA", "HIGH:!ECDH", "HIGH:!ECDHE", "aNULL", "AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA", "AES128-SHA:CAMELLIA128-SHA", "ECDHE-RSA-AES128-SHA256+aRSA", "DHE-RSA-AES128-GCM-SHA256:AES128-SHA", "ARIA128-GCM-SHA256", "ECDHE-ECDSA-AES128-CCM8"] {
            assert_eq!(tls12(list).unwrap_err(), refused(list));
            assert_eq!(server_ciphers(list, [true, false]).unwrap_err(), refused(list));
            let left = server_ciphers(list, [true, true]).unwrap();
            assert!(!left.is_empty() && left.iter().all(|&id| tls13(id)), "{list}");
        }
        for list in ["HIGH:@SECLEVEL=0", "HIGH:DEFAULT", "SUITEB128"] {
            assert_eq!(tls12(list).unwrap_err(), refused(list));
            assert_eq!(server_ciphers(list, [true, true]).unwrap_err(), refused(list));
        }
        assert_eq!(tls12("EECDH+AESGCM:EECDH+CHACHA20:EECDH").unwrap(), "ECDSA-AES256-GCM-SHA384:RSA-AES256-GCM-SHA384:ECDSA-AES128-GCM-SHA256:RSA-AES128-GCM-SHA256:ECDSA-CHACHA20-POLY1305:RSA-CHACHA20-POLY1305");
        assert_eq!(tls12("AES128:AES256").unwrap(), "ECDSA-AES128-GCM-SHA256:RSA-AES128-GCM-SHA256:ECDSA-AES256-GCM-SHA384:RSA-AES256-GCM-SHA384");
        assert_eq!(tls12("CHACHA20:AES:@STRENGTH").unwrap(), "ECDSA-CHACHA20-POLY1305:RSA-CHACHA20-POLY1305:ECDSA-AES256-GCM-SHA384:RSA-AES256-GCM-SHA384:ECDSA-AES128-GCM-SHA256:RSA-AES128-GCM-SHA256");
        assert_eq!(tls12("ECDHE-RSA-AES128-GCM-SHA256:HIGH").unwrap(), "RSA-AES128-GCM-SHA256:ECDSA-AES256-GCM-SHA384:RSA-AES256-GCM-SHA384:ECDSA-CHACHA20-POLY1305:RSA-CHACHA20-POLY1305:ECDSA-AES128-GCM-SHA256");
        assert_eq!(tls12("DEFAULT:+AES256:-ECDSA").unwrap(), "RSA-CHACHA20-POLY1305:RSA-AES128-GCM-SHA256:RSA-AES256-GCM-SHA384");
        assert_eq!(tls12("AES128+aRSA:ECDHE-ECDSA-AES256-GCM-SHA384").unwrap(), "RSA-AES128-GCM-SHA256:ECDSA-AES256-GCM-SHA384");
        assert_eq!(tls12("ECDH:!AES").unwrap(), "ECDSA-CHACHA20-POLY1305:RSA-CHACHA20-POLY1305");
        assert_eq!(tls12("FIPS").unwrap(), "ECDSA-AES256-GCM-SHA384:RSA-AES256-GCM-SHA384:ECDSA-AES128-GCM-SHA256:RSA-AES128-GCM-SHA256");
        for list in ["RC4", "AEAD", "NOSUCH-CIPHER", "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", "AES128-GCM-SHA257"] {
            assert_eq!(tls12(list).unwrap_err(), format!("SSL_CTX_set_cipher_list(\"{list}\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)"));
            assert_eq!(server_ciphers(list, [true, true]).unwrap_err(), format!("SSL_CTX_set_cipher_list(\"{list}\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)"));
        }
        assert_eq!(tls12("1").unwrap_err(), "SSL_CTX_set_cipher_list(\"1\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)");
        assert_eq!(tls12("@STRENGTH").unwrap_err(), "SSL_CTX_set_cipher_list(\"@STRENGTH\") failed (SSL: error:0A0000B9:SSL routines::no cipher match)");
    }

    #[test]
    fn ciphers_twinx_does_not_have_are_noted_only_where_openssl_has_them() {
        use crate::nginx_version::{with, since, VERSIONS};
        for v in VERSIONS {
            with(Some(v), || {
                let note = |list: &str| Some(format!("\"ssl_ciphers\" value \"{list}\" is not implemented by twinx"));
                let seed = if since("1.25") { None } else { note("SEED") };
                assert_eq!([unimplemented_ciphers("NULL-SHA", [true, false]), unimplemented_ciphers("SEED", [true, false])], [note("NULL-SHA"), seed.clone()], "{}", v.minor);
                assert_eq!(unimplemented_client_ciphers("proxy_ssl_ciphers", "SEED"), seed.map(|s| s.replace("ssl_c", "proxy_ssl_c")), "{}", v.minor);
                assert_eq!([server_ciphers("NULL-SHA", [true, true]).is_ok(), server_ciphers("SEED", [true, true]).is_ok()], [true, !since("1.25")], "{}", v.minor);
                assert!(server_ciphers("ALL:!ALL", [true, true]).unwrap_err().ends_with("no cipher match)"), "{}", v.minor);
            });
        }
    }

    #[test]
    fn an_unknown_ciphersuite_is_refused_until_1_25() {
        use crate::nginx_version::{with, NginxVersion};
        let at = |minor: &str, value: &str| with(Some(NginxVersion::find(minor).unwrap()), || conf_commands("ssl_conf_command", &[("Ciphersuites".to_string(), value.to_string())], &mut [true, true]).map(|c| c.tls13));
        let refused = |value: &str| Err(format!("SSL_CONF_cmd(\"Ciphersuites\", \"{value}\") failed (SSL: error:1426E0B9:SSL routines:ciphersuite_cb:no cipher match error:1414E180:SSL routines:SSL_CONF_cmd:bad value:cmd=Ciphersuites, value={value})"));
        for value in ["TLS_AES_128_GCM_SHA256:foo", "foo:TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256:", "TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256"] {
            for minor in ["1.19", "1.24"] { assert_eq!(at(minor, value), refused(value), "{minor}"); }
            for minor in ["1.25", "1.31"] { assert_eq!(at(minor, value), Ok(Some(vec![0x1301])), "{value} at {minor}"); }
        }
        for minor in ["1.19", "1.24", "1.25", "1.31"] {
            assert_eq!(at(minor, "TLS_AES_128_GCM_SHA256: TLS_AES_256_GCM_SHA384"), Ok(Some(vec![0x1301, 0x1302])), "{minor}");
            assert_eq!(at(minor, ""), Ok(None), "{minor}");
        }
        assert_eq!(at("1.25", "foo"), Err("SSL_CONF_cmd(\"Ciphersuites\", \"foo\") failed (SSL: error:0A0000B9:SSL routines::no cipher match error:0A000180:SSL routines::bad value:cmd=Ciphersuites, value=foo)".to_string()));
    }

    #[test]
    fn names_and_takes_curves_as_openssl() {
        assert_eq!((curve(0x0017), curve(0x001d), curve(0x11ec)), ("prime256v1".into(), "X25519".into(), "0x11ec".into()));
        let names = |l: &str| curves(l).map(|g| g.iter().map(|&id| curve(id)).collect::<Vec<_>>().join(":"));
        assert_eq!(names("prime256v1").unwrap(), "prime256v1");
        assert_eq!(names("x25519:P-384:secp256r1").unwrap(), "X25519:secp384r1:prime256v1");
        assert_eq!(names("auto").unwrap(), "X25519:prime256v1:secp384r1");
        assert_eq!(names("prime256v1:nope").unwrap_err(), "SSL_CTX_set1_curves_list(\"prime256v1:nope\") failed");
    }

    #[test]
    fn refuses_unknown_curves_with_the_queue_of_openssl_3_0_to_3_4() {
        use crate::nginx_version::{with, NginxVersion};
        let at = |minor: &str, list: &str| with(Some(NginxVersion::find(minor).unwrap()), || server_curves(list));
        assert_eq!(at("1.24", "brainpoolP512r1x"), Err("SSL_CTX_set1_curves_list(\"brainpoolP512r1x\") failed".to_string()));
        assert_eq!(at("1.25", "prime256v1:brainpoolP512r1x"), Err("SSL_CTX_set1_curves_list(\"prime256v1:brainpoolP512r1x\") failed (SSL: error:0A080106:SSL routines::passed invalid argument:group 'brainpoolP512r1x' cannot be set)".to_string()));
        assert_eq!(at("1.27", "nope"), Err("SSL_CTX_set1_curves_list(\"nope\") failed (SSL: error:0A080106:SSL routines::passed invalid argument:group 'nope' cannot be set)".to_string()));
        assert_eq!(at("1.28", "nope"), Err("SSL_CTX_set1_curves_list(\"nope\") failed".to_string()));
        assert_eq!(at("1.31", "secp521r1:X448:brainpoolP512r1"), Ok(()));
    }

    #[test]
    fn takes_the_group_lists_of_the_openssl_of_each_minor() {
        use crate::nginx_version::{with, NginxVersion};
        for (list, taken) in [
            ("X25519:prime256v1", [true; 3]), ("secp521r1:P-384:X448", [true; 3]), ("brainpoolP256r1", [true; 3]), ("secp256k1", [true; 3]), ("X25519 : P-256", [true; 3]),
            ("secp256r1", [false, true, true]), ("secp192r1", [false, true, true]), ("x25519", [false, true, true]), ("ffdhe2048", [false, true, true]),
            ("FFDHE2048", [false, false, true]), ("p-256", [false, false, true]), ("X25519MLKEM768:X25519:prime256v1", [false, false, true]), ("brainpoolP256r1tls13", [false, false, true]),
            ("X25519:X25519", [false, false, true]), ("P-256:prime256v1", [false, false, true]), ("B-163:sect163r1", [true; 3]), ("", [false, false, true]),
            ("?X25519MLKEM768:X25519", [false, false, true]), ("*X25519:P-256", [false, false, true]), ("?nope:X25519/P-256", [false, false, true]), ("X25519:-P-256", [false, false, true]),
            ("DEFAULT:*P-256:*P-384:*P-521", [false, false, true]), ("*X25519:*P-256:*P-384:*P-521:-*X25519:*X448", [false, false, true]),
            ("X448MLKEM1024", [false; 3]), ("SM2", [false; 3]), ("AUTO", [false; 3]), ("X25519:auto", [false; 3]), ("*nope", [false; 3]), ("X25519:-nope", [false; 3]), ("X25519:", [false; 3]),
            ("??X25519", [false; 3]), ("?DEFAULT", [false; 3]), ("X25519//P-256", [false; 3]), ("*X25519:*P-256:*P-384:*P-521:*X448", [false; 3]),
        ] {
            for (minor, taken) in ["1.24", "1.27", "1.31"].into_iter().zip(taken) {
                let (curves, commands) = with(Some(NginxVersion::find(minor).unwrap()), || (server_curves(list), ["Groups", "Curves"].map(|name| checked_conf_commands("ssl_conf_command", &[(name.to_string(), list.to_string())], &mut [true, true]).map(drop).is_ok())));
                assert_eq!((curves.is_ok(), commands), (taken, [taken; 2]), "{minor} {list}");
            }
        }
    }

    #[test]
    fn refused_group_lists_carry_the_queue_of_openssl_3_5() {
        for (list, queue) in [
            ("X25519:?", " (SSL: error:0A080106:SSL routines::passed invalid argument:Syntax error in 'X25519:?')"),
            ("X25519:", " (SSL: error:0A00019E:SSL routines::unsupported config value)"),
            ("*X25519:*P-256:*P-384:*P-521:*X448", " (SSL: error:0A080106:SSL routines::passed invalid argument:To many keyshares requested in '*X25519:*P-256:*P-384:*P-521:*X448' (max = 4))"),
            ("X25519:-nope", ""),
        ] {
            assert_eq!(server_curves(list), Err(format!("SSL_CTX_set1_curves_list(\"{list}\") failed{queue}")));
        }
        let groups = |value: &str| checked_conf_commands("ssl_conf_command", &[("Groups".to_string(), value.to_string())], &mut [true, true]).map(|c| (c.groups, c.unimplemented));
        assert_eq!(groups("?"), Err("SSL_CONF_cmd(\"Groups\", \"?\") failed (SSL: error:0A080106:SSL routines::passed invalid argument:Syntax error in '?' error:0A000180:SSL routines::bad value:cmd=Groups, value=?)".to_string()));
        assert_eq!(groups("auto"), Err("SSL_CONF_cmd(\"Groups\", \"auto\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=Groups, value=auto)".to_string()));
    }

    #[test]
    fn notes_the_groups_twinx_does_not_implement() {
        let what = |list: &str| format!("\"Groups {list}\" in \"ssl_conf_command\" is not implemented by twinx");
        for list in ["X25519MLKEM768:X25519", "secp521r1", "?X25519MLKEM768:X25519"] {
            assert_eq!(unimplemented_option("ssl_conf_command", "Groups", list), Some(what(list)));
            assert_eq!(conf_commands("ssl_conf_command", &[("Groups".to_string(), list.to_string())], &mut [true, true]).map(drop), Err(what(list)));
            assert_eq!(unimplemented_curves(list), Some(format!("\"ssl_ecdh_curve\" value \"{list}\" is not implemented by twinx")));
        }
        for list in ["X25519:P-256", "auto", "nope"] { assert_eq!(unimplemented_curves(list), None, "{list}") }
        assert_eq!(unimplemented_option("ssl_conf_command", "Groups", "X25519:P-256"), None);
    }

    #[test]
    fn conf_command_failures_carry_the_openssl_queue() {
        use crate::nginx_version::{with, NginxVersion};
        let at = |minor: &str, name: &str, value: &str| with(Some(NginxVersion::find(minor).unwrap()), || conf_commands("ssl_conf_command", &[(name.to_string(), value.to_string())], &mut [true, true]).map(drop));
        assert_eq!(at("1.19", "NoSuchCommand", "on"), Err("SSL_CONF_cmd(\"NoSuchCommand\", \"on\") failed (SSL: error:1414E182:SSL routines:SSL_CONF_cmd:unknown cmd name:cmd=NoSuchCommand)".to_string()));
        assert_eq!(at("1.24", "Options", "NoSuchOption"), Err("SSL_CONF_cmd(\"Options\", \"NoSuchOption\") failed (SSL: error:1414E180:SSL routines:SSL_CONF_cmd:bad value:cmd=Options, value=NoSuchOption)".to_string()));
        assert_eq!(at("1.25", "NoSuchCommand", "on"), Err("SSL_CONF_cmd(\"NoSuchCommand\", \"on\") failed (SSL: error:0A000182:SSL routines::unknown cmd name:cmd=NoSuchCommand)".to_string()));
        assert_eq!(at("1.31", "MinProtocol", "TLSv9"), Err("SSL_CONF_cmd(\"MinProtocol\", \"TLSv9\") failed (SSL: error:0A000180:SSL routines::bad value:cmd=MinProtocol, value=TLSv9)".to_string()));
    }

    #[test]
    fn takes_the_options_of_the_openssl_of_each_minor() {
        use crate::nginx_version::{with, NginxVersion};
        let at = |minor: &str, value: &str| with(Some(NginxVersion::find(minor).unwrap()), || checked_conf_commands("ssl_conf_command", &[("Options".to_string(), value.to_string())], &mut [true, true]).map(|c| c.unimplemented));
        let refused = |option: &str| format!("\"Options {option}\" in \"ssl_conf_command\" is not implemented by twinx");
        for (since, before, option) in [("1.19", None, "PrioritizeChaCha"), ("1.19", None, "-NoRenegotiation"), ("1.25", Some("1.24"), "CANames"), ("1.28", Some("1.27"), "IgnoreUnexpectedEOF"), ("1.28", Some("1.27"), "-TxCertificateCompression")] {
            assert_eq!(at(since, option), Ok(Some(refused(option))), "{option}");
            if let Some(before) = before { assert!(at(before, option).unwrap_err().starts_with(&format!("SSL_CONF_cmd(\"Options\", \"{option}\") failed")), "{option}") }
        }
        assert!(at("1.24", "KTLS").is_err());
        assert_eq!(at("1.25", "KTLS"), Ok(None));
        assert!(at("1.31", "NoTxCertificateCompression").is_err());
        assert!(at("1.31", "PrioritizeChaCha,Nope").unwrap_err().contains("bad value"));
        let run = |value: &str| conf_commands("ssl_conf_command", &[("Options".to_string(), value.to_string())], &mut [true, true]).map(drop);
        assert_eq!(run("Bugs,PrioritizeChaCha"), Err(refused("Bugs")));
        assert_eq!(run("-SessionTicket"), Ok(()));
    }

    #[test]
    fn takes_the_values_of_unimplemented_commands_as_the_openssl_of_each_minor() {
        use crate::nginx_version::{with, NginxVersion};
        let at = |minor: &str, name: &str, value: &str| with(Some(NginxVersion::find(minor).unwrap()), || checked_conf_commands("ssl_conf_command", &[(name.to_string(), value.to_string())], &mut [true, true]).map(|c| c.unimplemented));
        for (name, value, taken) in [
            ("SignatureAlgorithms", "RSA+SHA256: PSS+sha384", [true; 3]), ("ClientSignatureAlgorithms", "DSA+SHA1:ed25519", [true; 3]),
            ("SignatureAlgorithms", "nope", [false; 3]), ("SignatureAlgorithms", "RSA+SHA256:", [false; 3]), ("SignatureAlgorithms", "RSA-PSS+SHA1", [false; 3]),
            ("SignatureAlgorithms", "RSA+SHA256:rsa_pkcs1_sha256", [false, false, true]), ("SignatureAlgorithms", "?nope:mldsa65", [false, false, true]),
            ("ClientSignatureAlgorithms", "rsa+sha256", [false, false, true]), ("SignatureAlgorithms", "dsa_sha256", [false, false, true]),
            ("ECDHParameters", "Automatic", [true; 3]), ("ECDHParameters", "P-256", [true; 3]), ("ECDHParameters", "P-256:P-384", [false; 3]),
            ("ECDHParameters", "x448", [false, true, true]), ("ECDHParameters", "MLKEM768", [false, false, true]), ("ECDHParameters", "", [false, false, true]),
            ("VerifyMode", "Peer, -once", [true; 3]), ("VerifyMode", "Peer,nope", [false; 3]),
            ("RecordPadding", "16384", [true; 3]), ("RecordPadding", "16385", [false; 3]), ("RecordPadding", "abc", [true, true, false]), ("RecordPadding", "16,0x4001", [true, true, false]),
            ("NumTickets", "0", [true; 3]), ("NumTickets", "abc", [true; 3]), ("NumTickets", "-1", [false; 3]), ("NumTickets", "2147483648", [false; 3]),
            ("ChainCAPath", "/none", [true; 3]), ("VerifyCAPath", "/none", [true; 3]),
        ] {
            for (minor, taken) in ["1.24", "1.27", "1.31"].into_iter().zip(taken) {
                let got = at(minor, name, value);
                if taken {
                    assert_eq!(got, Ok(Some(format!("\"{name}\" in \"ssl_conf_command\" is not implemented by twinx"))), "{minor} {name} {value}");
                } else {
                    assert!(got.unwrap_err().ends_with(&format!("bad value:cmd={name}, value={value})")), "{minor} {name} {value}");
                }
            }
        }
        assert_eq!(at("1.24", "ECDHParameters", "X25519"), Err("SSL_CONF_cmd(\"ECDHParameters\", \"X25519\") failed (SSL: error:100AE081:elliptic curve routines:EC_GROUP_new_by_curve_name:unknown group error:1414E180:SSL routines:SSL_CONF_cmd:bad value:cmd=ECDHParameters, value=X25519)".to_string()));
        assert_eq!(at("1.28", "SignatureAlgorithms", "?nope"), Err("SSL_CONF_cmd(\"SignatureAlgorithms\", \"?nope\") failed (SSL: error:0A080106:SSL routines::passed invalid argument:No valid signature algorithms in '?nope' error:0A000180:SSL routines::bad value:cmd=SignatureAlgorithms, value=?nope)".to_string()));
        assert!(at("1.24", "VerifyCAStore", "/none").unwrap_err().contains("unknown cmd name:cmd=VerifyCAStore"));
        assert!(at("1.25", "VerifyCAStore", "/none").unwrap_err().ends_with("is not implemented by twinx"));
        for (name, value) in [("NumTickets", "2"), ("VerifyCAPath", "/none"), ("VerifyCAFile", "/none"), ("ClientCAFile", "/none")] {
            let run = conf_commands("ssl_conf_command", &[(name.to_string(), value.to_string())], &mut [true, true]).map(drop);
            assert_eq!(run, Err(format!("\"{name}\" in \"ssl_conf_command\" is not implemented by twinx")));
        }
    }

    #[test]
    fn the_ca_files_are_noted_as_not_implemented() {
        for name in ["ChainCAFile", "verifycafile", "RequestCAFile", "ClientCAFile"] {
            let shown = conf_ca_file(name).unwrap();
            assert!(conf_command_file(name));
            assert_eq!(unimplemented_option("proxy_ssl_conf_command", name, "/c/ca.pem"), Some(format!("\"{shown}\" in \"proxy_ssl_conf_command\" is not implemented by twinx")));
        }
        assert_eq!(unimplemented_option("ssl_conf_command", "Certificate", "/c/c.pem"), None);
        assert_eq!(conf_ca_file("ChainCAPath"), None);
    }
}
