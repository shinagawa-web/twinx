use crate::nginx_version::{before, since};

const CIPHERS: &[(&str, &str, &[&str])] = &[
    ("ECDH", "ECDSA", &[
        "ECDHE-ECDSA-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "ECDHE-ECDSA-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2",
        "ECDHE-ECDSA-AES256-CCM8 AES256CCM8 AEAD TLSv1.2", "ECDHE-ECDSA-AES256-CCM AES256CCM AEAD TLSv1.2",
        "ECDHE-ECDSA-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2",
        "ECDHE-ECDSA-AES128-CCM8 AES128CCM8 AEAD TLSv1.2", "ECDHE-ECDSA-AES128-CCM AES128CCM AEAD TLSv1.2",
        "ECDHE-ECDSA-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2", "ECDHE-ECDSA-AES256-SHA384 AES256 SHA384 TLSv1.2",
        "ECDHE-ECDSA-CAMELLIA256-SHA384 CAMELLIA256 SHA384 TLSv1.2", "ECDHE-ECDSA-AES128-SHA256 AES128 SHA256 TLSv1.2",
        "ECDHE-ECDSA-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1.2", "ECDHE-ECDSA-AES256-SHA AES256 SHA1 TLSv1", "ECDHE-ECDSA-AES128-SHA AES128 SHA1 TLSv1",
        "ECDHE-ECDSA-NULL-SHA NULL SHA1 TLSv1",
    ]),
    ("ECDH", "RSA", &[
        "ECDHE-RSA-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "ECDHE-RSA-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2",
        "ECDHE-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2",
        "ECDHE-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2", "ECDHE-RSA-AES256-SHA384 AES256 SHA384 TLSv1.2",
        "ECDHE-RSA-CAMELLIA256-SHA384 CAMELLIA256 SHA384 TLSv1.2", "ECDHE-RSA-AES128-SHA256 AES128 SHA256 TLSv1.2",
        "ECDHE-RSA-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1.2", "ECDHE-RSA-AES256-SHA AES256 SHA1 TLSv1", "ECDHE-RSA-AES128-SHA AES128 SHA1 TLSv1",
        "ECDHE-RSA-NULL-SHA NULL SHA1 TLSv1",
    ]),
    ("DH", "DSS", &[
        "DHE-DSS-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "DHE-DSS-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2",
        "DHE-DSS-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2", "DHE-DSS-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2", "DHE-DSS-AES256-SHA256 AES256 SHA256 TLSv1.2",
        "DHE-DSS-CAMELLIA256-SHA256 CAMELLIA256 SHA256 TLSv1.2", "DHE-DSS-AES128-SHA256 AES128 SHA256 TLSv1.2",
        "DHE-DSS-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1.2", "DHE-DSS-AES256-SHA AES256 SHA1 SSLv3", "DHE-DSS-CAMELLIA256-SHA CAMELLIA256 SHA1 SSLv3",
        "DHE-DSS-AES128-SHA AES128 SHA1 SSLv3", "DHE-DSS-SEED-SHA SEED SHA1 SSLv3", "DHE-DSS-CAMELLIA128-SHA CAMELLIA128 SHA1 SSLv3",
    ]),
    ("DH", "RSA", &[
        "DHE-RSA-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "DHE-RSA-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2", "DHE-RSA-AES256-CCM8 AES256CCM8 AEAD TLSv1.2",
        "DHE-RSA-AES256-CCM AES256CCM AEAD TLSv1.2", "DHE-RSA-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "DHE-RSA-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2",
        "DHE-RSA-AES128-CCM8 AES128CCM8 AEAD TLSv1.2", "DHE-RSA-AES128-CCM AES128CCM AEAD TLSv1.2", "DHE-RSA-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2",
        "DHE-RSA-AES256-SHA256 AES256 SHA256 TLSv1.2", "DHE-RSA-CAMELLIA256-SHA256 CAMELLIA256 SHA256 TLSv1.2",
        "DHE-RSA-AES128-SHA256 AES128 SHA256 TLSv1.2", "DHE-RSA-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1.2", "DHE-RSA-AES256-SHA AES256 SHA1 SSLv3",
        "DHE-RSA-CAMELLIA256-SHA CAMELLIA256 SHA1 SSLv3", "DHE-RSA-AES128-SHA AES128 SHA1 SSLv3", "DHE-RSA-SEED-SHA SEED SHA1 SSLv3",
        "DHE-RSA-CAMELLIA128-SHA CAMELLIA128 SHA1 SSLv3",
    ]),
    ("DH", "NULL", &[
        "ADH-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "ADH-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2", "ADH-AES256-SHA256 AES256 SHA256 TLSv1.2",
        "ADH-CAMELLIA256-SHA256 CAMELLIA256 SHA256 TLSv1.2", "ADH-AES128-SHA256 AES128 SHA256 TLSv1.2", "ADH-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1.2",
        "ADH-AES256-SHA AES256 SHA1 SSLv3", "ADH-CAMELLIA256-SHA CAMELLIA256 SHA1 SSLv3", "ADH-AES128-SHA AES128 SHA1 SSLv3", "ADH-SEED-SHA SEED SHA1 SSLv3",
        "ADH-CAMELLIA128-SHA CAMELLIA128 SHA1 SSLv3",
    ]),
    ("ECDH", "NULL", &[
        "AECDH-AES256-SHA AES256 SHA1 TLSv1", "AECDH-AES128-SHA AES128 SHA1 TLSv1", "AECDH-NULL-SHA NULL SHA1 TLSv1",
    ]),
    ("RSAPSK", "RSA", &[
        "RSA-PSK-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "RSA-PSK-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2",
        "RSA-PSK-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "RSA-PSK-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2",
        "RSA-PSK-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2", "RSA-PSK-AES256-CBC-SHA384 AES256 SHA384 TLSv1", "RSA-PSK-AES256-CBC-SHA AES256 SHA1 SSLv3",
        "RSA-PSK-CAMELLIA256-SHA384 CAMELLIA256 SHA384 TLSv1", "RSA-PSK-AES128-CBC-SHA256 AES128 SHA256 TLSv1", "RSA-PSK-AES128-CBC-SHA AES128 SHA1 SSLv3",
        "RSA-PSK-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1", "RSA-PSK-NULL-SHA384 NULL SHA384 TLSv1", "RSA-PSK-NULL-SHA256 NULL SHA256 TLSv1",
        "RSA-PSK-NULL-SHA NULL SHA1 SSLv3",
    ]),
    ("DHEPSK", "PSK", &[
        "DHE-PSK-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "DHE-PSK-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2", "DHE-PSK-AES256-CCM8 AES256CCM8 AEAD TLSv1.2",
        "DHE-PSK-AES256-CCM AES256CCM AEAD TLSv1.2", "DHE-PSK-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "DHE-PSK-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2",
        "DHE-PSK-AES128-CCM8 AES128CCM8 AEAD TLSv1.2", "DHE-PSK-AES128-CCM AES128CCM AEAD TLSv1.2", "DHE-PSK-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2",
        "DHE-PSK-AES256-CBC-SHA384 AES256 SHA384 TLSv1", "DHE-PSK-AES256-CBC-SHA AES256 SHA1 SSLv3", "DHE-PSK-CAMELLIA256-SHA384 CAMELLIA256 SHA384 TLSv1",
        "DHE-PSK-AES128-CBC-SHA256 AES128 SHA256 TLSv1", "DHE-PSK-AES128-CBC-SHA AES128 SHA1 SSLv3", "DHE-PSK-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1",
        "DHE-PSK-NULL-SHA384 NULL SHA384 TLSv1", "DHE-PSK-NULL-SHA256 NULL SHA256 TLSv1", "DHE-PSK-NULL-SHA NULL SHA1 SSLv3",
    ]),
    ("ECDHEPSK", "PSK", &[
        "ECDHE-PSK-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2", "ECDHE-PSK-AES256-CBC-SHA384 AES256 SHA384 TLSv1", "ECDHE-PSK-AES256-CBC-SHA AES256 SHA1 TLSv1",
        "ECDHE-PSK-CAMELLIA256-SHA384 CAMELLIA256 SHA384 TLSv1", "ECDHE-PSK-AES128-CBC-SHA256 AES128 SHA256 TLSv1",
        "ECDHE-PSK-AES128-CBC-SHA AES128 SHA1 TLSv1", "ECDHE-PSK-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1", "ECDHE-PSK-NULL-SHA384 NULL SHA384 TLSv1",
        "ECDHE-PSK-NULL-SHA256 NULL SHA256 TLSv1", "ECDHE-PSK-NULL-SHA NULL SHA1 TLSv1",
    ]),
    ("RSA", "RSA", &[
        "AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "AES256-CCM8 AES256CCM8 AEAD TLSv1.2", "AES256-CCM AES256CCM AEAD TLSv1.2",
        "ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2", "AES128-CCM8 AES128CCM8 AEAD TLSv1.2",
        "AES128-CCM AES128CCM AEAD TLSv1.2", "ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2", "AES256-SHA256 AES256 SHA256 TLSv1.2",
        "CAMELLIA256-SHA256 CAMELLIA256 SHA256 TLSv1.2", "AES128-SHA256 AES128 SHA256 TLSv1.2", "CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1.2",
        "AES256-SHA AES256 SHA1 SSLv3", "CAMELLIA256-SHA CAMELLIA256 SHA1 SSLv3", "AES128-SHA AES128 SHA1 SSLv3", "SEED-SHA SEED SHA1 SSLv3",
        "CAMELLIA128-SHA CAMELLIA128 SHA1 SSLv3", "NULL-SHA256 NULL SHA256 TLSv1.2", "NULL-SHA NULL SHA1 SSLv3", "NULL-MD5 NULL MD5 SSLv3",
    ]),
    ("PSK", "PSK", &[
        "PSK-AES256-GCM-SHA384 AES256GCM AEAD TLSv1.2", "PSK-CHACHA20-POLY1305 CHACHA20 AEAD TLSv1.2", "PSK-AES256-CCM8 AES256CCM8 AEAD TLSv1.2",
        "PSK-AES256-CCM AES256CCM AEAD TLSv1.2", "PSK-ARIA256-GCM-SHA384 ARIA256 AEAD TLSv1.2", "PSK-AES128-GCM-SHA256 AES128GCM AEAD TLSv1.2",
        "PSK-AES128-CCM8 AES128CCM8 AEAD TLSv1.2", "PSK-AES128-CCM AES128CCM AEAD TLSv1.2", "PSK-ARIA128-GCM-SHA256 ARIA128 AEAD TLSv1.2",
        "PSK-AES256-CBC-SHA384 AES256 SHA384 TLSv1", "PSK-AES256-CBC-SHA AES256 SHA1 SSLv3", "PSK-CAMELLIA256-SHA384 CAMELLIA256 SHA384 TLSv1",
        "PSK-AES128-CBC-SHA256 AES128 SHA256 TLSv1", "PSK-AES128-CBC-SHA AES128 SHA1 SSLv3", "PSK-CAMELLIA128-SHA256 CAMELLIA128 SHA256 TLSv1",
        "PSK-NULL-SHA384 NULL SHA384 TLSv1", "PSK-NULL-SHA256 NULL SHA256 TLSv1", "PSK-NULL-SHA NULL SHA1 SSLv3",
    ]),
    ("SRP", "DSS", &[
        "SRP-DSS-AES-256-CBC-SHA AES256 SHA1 SSLv3", "SRP-DSS-AES-128-CBC-SHA AES128 SHA1 SSLv3",
    ]),
    ("SRP", "RSA", &[
        "SRP-RSA-AES-256-CBC-SHA AES256 SHA1 SSLv3", "SRP-RSA-AES-128-CBC-SHA AES128 SHA1 SSLv3",
    ]),
    ("SRP", "SRP", &[
        "SRP-AES-256-CBC-SHA AES256 SHA1 SSLv3", "SRP-AES-128-CBC-SHA AES128 SHA1 SSLv3",
    ]),
];

struct Cipher {
    name: &'static str,
    exchange: &'static str,
    auth: &'static str,
    encryption: &'static str,
    mac: &'static str,
    version: &'static str,
}

fn ciphers() -> impl Iterator<Item = Cipher> {
    CIPHERS.iter().flat_map(|&(exchange, auth, group)| group.iter().filter_map(move |row| {
        let mut words = row.split(' ');
        Some(Cipher { name: words.next()?, exchange, auth, encryption: words.next()?, mac: words.next()?, version: words.next()? })
    })).filter(|c| c.encryption != "SEED" || before("1.25"))
}

impl Cipher {
    fn is(&self, word: &str) -> bool {
        let (exchange, auth, encryption) = (self.exchange, self.auth, self.encryption);
        let null = encryption == "NULL";
        let medium = encryption == "SEED" || since("1.28") && encryption.ends_with("CCM8");
        match word {
            "ALL" => !null,
            "HIGH" => !null && !medium,
            "MEDIUM" => medium,
            "eNULL" | "NULL" | "COMPLEMENTOFALL" => null,
            "COMPLEMENTOFDEFAULT" => !null && (["DSS", "NULL"].contains(&auth) || ["CCM", "ARIA", "CAMELLIA", "SEED"].iter().any(|e| encryption.contains(e))),
            "FIPS" => encryption.starts_with("AES") && !encryption.contains("CCM") && exchange != "SRP",
            "RSA" | "kRSA" => exchange == "RSA",
            "DH" | "kDHE" | "kEDH" => exchange == "DH",
            "DHE" | "EDH" => exchange == "DH" && auth != "NULL",
            "ECDH" | "kECDHE" | "kEECDH" => exchange == "ECDH",
            "ECDHE" | "EECDH" => exchange == "ECDH" && auth != "NULL",
            "ADH" => exchange == "DH" && auth == "NULL",
            "AECDH" => exchange == "ECDH" && auth == "NULL",
            "PSK" => exchange.ends_with("PSK"),
            "kPSK" => exchange == "PSK",
            "kRSAPSK" | "kDHEPSK" | "kECDHEPSK" => exchange == &word[1..],
            "SRP" | "kSRP" => exchange == "SRP",
            "aNULL" => auth == "NULL",
            "aRSA" | "aECDSA" | "aDSS" | "aPSK" | "aSRP" => auth == &word[1..],
            "ECDSA" | "DSS" => auth == word,
            "AES" | "AES128" | "AES256" | "ARIA" | "ARIA128" | "ARIA256" | "CAMELLIA" | "CAMELLIA128" | "CAMELLIA256" | "CHACHA20" | "SEED" => encryption.starts_with(word),
            "ARIAGCM" => encryption.starts_with("ARIA"),
            "AESGCM" => encryption.ends_with("GCM"),
            "AESCCM" => encryption.contains("CCM"),
            "AESCCM8" => encryption.ends_with("CCM8"),
            "CBC" => since("1.25") && ["AES128", "AES256", "CAMELLIA128", "CAMELLIA256"].contains(&encryption),
            "SHA" => self.mac == "SHA1",
            "MD5" | "SHA1" | "SHA256" | "SHA384" => self.mac == word,
            "TLSv1.0" => self.version == "TLSv1",
            "SSLv3" | "TLSv1" | "TLSv1.2" => self.version == word,
            _ => self.name == word,
        }
    }
}

pub fn known(word: &str) -> bool {
    ciphers().any(|c| c.is(word))
}

fn command(word: &str) -> Option<bool> {
    let given = word.strip_prefix(['!', '-', '+']).unwrap_or(word);
    given.starts_with('@').then(|| word == "@STRENGTH" || word.strip_prefix("@SECLEVEL=").is_some_and(|n| ["0", "1", "2", "3", "4", "5"].contains(&n)))
}

pub fn refused(list: &str) -> Option<&'static str> {
    if list.starts_with("SUITEB128") || list.starts_with("SUITEB192") { return None }
    let queue = |old, new| Some(if since("1.25") { new } else { old });
    let default = list.strip_prefix("DEFAULT").map(|rest| format!("ALL:!COMPLEMENTOFDEFAULT:!eNULL:{rest}"));
    let mut left: Vec<(Cipher, bool)> = ciphers().map(|c| (c, false)).collect();
    for word in default.as_deref().unwrap_or(list).split([':', ' ', ';', ',']).filter(|w| !w.is_empty()) {
        match command(word) {
            Some(true) => continue,
            Some(false) => return queue("error:140E6118:SSL routines:ssl_cipher_process_rulestr:invalid command", "error:0A000118:SSL routines::invalid command"),
            None => {}
        }
        let body = word.strip_prefix(['!', '-', '+']).unwrap_or(word);
        let has = |c: &Cipher| body.split('+').all(|part| c.is(part));
        match word.as_bytes()[0] {
            b'!' => left.retain(|(c, _)| !has(c)),
            b'+' => {}
            op => left.iter_mut().filter(|(c, _)| has(c)).for_each(|(_, on)| *on = op != b'-'),
        }
    }
    if left.iter().any(|(_, on)| *on) { return None }
    queue("error:1410D0B9:SSL routines:SSL_CTX_set_cipher_list:no cipher match", "error:0A0000B9:SSL routines::no cipher match")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{with, NginxVersion, VERSIONS};

    #[test]
    fn a_word_takes_as_many_ciphers_as_the_openssl_of_each_minor() {
        let counts = |minor: &str| with(Some(NginxVersion::find(minor).unwrap()), || {
            COUNTED.iter().map(|w| ciphers().filter(|c| c.is(w)).count()).collect::<Vec<_>>()
        });
        for minor in ["1.18", "1.24"] {
            assert_eq!(counts(minor), [141, 137, 4, 31, 28, 28, 31, 31, 86, 66, 16, 16, 86, 18, 43, 43, 7, 60, 14, 18, 18, 18, 84, 11, 3, 1, 48, 48, 33, 16, 28, 14, 14, 16, 16, 8, 8, 20, 10, 37, 36, 36, 20, 20, 42, 31, 31, 42, 42, 15, 15, 60, 18, 46, 14, 10, 18, 6, 6, 2, 4, 0], "{minor}");
        }
        for minor in ["1.25", "1.27"] {
            assert_eq!(counts(minor), [137, 137, 0, 31, 28, 28, 31, 31, 86, 64, 16, 16, 86, 18, 43, 43, 7, 60, 13, 18, 18, 18, 80, 10, 3, 1, 44, 44, 33, 16, 28, 14, 14, 16, 16, 8, 8, 20, 10, 33, 36, 36, 19, 19, 39, 29, 29, 39, 39, 14, 14, 60, 18, 46, 14, 10, 18, 6, 6, 2, 0, 76], "{minor}");
        }
        for minor in ["1.28", "1.31"] {
            assert_eq!(counts(minor), [137, 127, 10, 31, 28, 28, 31, 31, 86, 64, 16, 16, 86, 18, 43, 43, 7, 60, 13, 18, 18, 18, 80, 10, 3, 1, 44, 44, 33, 16, 28, 14, 14, 16, 16, 8, 8, 20, 10, 33, 36, 36, 19, 19, 39, 29, 29, 39, 39, 14, 14, 60, 18, 46, 14, 10, 18, 6, 6, 2, 0, 76], "{minor}");
        }
    }

    const COUNTED: &[&str] = &[
        "ALL", "HIGH", "MEDIUM", "ECDH", "ECDHE", "EECDH", "kECDHE", "kEECDH", "TLSv1.2", "aRSA", "aECDSA", "ECDSA", "AES", "AESGCM",
        "AES256", "AES128", "CHACHA20", "FIPS", "aNULL", "eNULL", "NULL", "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT", "ADH", "AECDH",
        "MD5", "SHA1", "SHA", "SHA256", "SHA384", "CAMELLIA", "CAMELLIA128", "CAMELLIA256", "ARIA", "ARIAGCM", "ARIA128", "ARIA256",
        "AESCCM", "AESCCM8", "SSLv3", "TLSv1", "TLSv1.0", "RSA", "kRSA", "DH", "DHE", "EDH", "kDHE", "kEDH", "DSS", "aDSS", "PSK",
        "kPSK", "aPSK", "kRSAPSK", "kECDHEPSK", "kDHEPSK", "SRP", "kSRP", "aSRP", "SEED", "CBC",
    ];

    #[test]
    fn lists_are_refused_as_the_openssl_of_each_minor_refuses_them() {
        for v in VERSIONS {
            with(Some(v), || {
                for list in ["ALL:!ALL", "ALL:!ALL:DEFAULT", "ALL:!ALL:@SECLEVEL=0", "HIGH:-ALL:+AES", "DEFAULT:!ALL", "!ALL", "eNULL:!eNULL", "AES128-SHA:-RSA", "AES128-SHA+aECDSA", "HIGH:!aNULL:!ECDHE:!DHE:!RSA:!PSK:!SRP:!DSS", "IDEA", "RC4", "3DES", "SEED:!SEED"] {
                    assert!(refused(list).is_some_and(|e| e.ends_with("no cipher match")), "{list} at {}", v.minor);
                }
                for list in ["NULL-SHA", "NULL-SHA:@SECLEVEL=0", "NULL", "kRSA+eNULL", "HIGH:!ECDHE", "DEFAULT:!DEFAULT", "PSK-AES128-CBC-SHA", "AES128-SHA AES128-SHA256", "SUITEB128"] {
                    assert_eq!(refused(list), None, "{list} at {}", v.minor);
                }
                for list in ["SEED", "SEED-SHA", "SEED+DSS"] {
                    assert_eq!(refused(list).is_some(), since("1.25"), "{list} at {}", v.minor);
                }
                for list in ["@FOO:HIGH", "HIGH:@FOO", "ALL:!ALL:@FOO", "HIGH:!@FOO", "!@STRENGTH", "HIGH:@SECLEVEL=9", "HIGH:@SECLEVEL=x", "HIGH:@SECLEVEL"] {
                    assert!(refused(list).is_some_and(|e| e.ends_with("invalid command")), "{list} at {}", v.minor);
                }
            });
        }
    }
}
