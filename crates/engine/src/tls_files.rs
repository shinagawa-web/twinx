use std::path::{Path, PathBuf};

use crate::config::{Files, Unread};
use crate::nginx_version::since;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Certificate,
    Key,
}

impl Kind {
    fn directive(self) -> &'static str {
        match self {
            Kind::Certificate => "ssl_certificate",
            Kind::Key => "ssl_certificate_key",
        }
    }

    fn what(self) -> &'static str {
        match self {
            Kind::Certificate => "certificate",
            Kind::Key => "certificate key",
        }
    }

    fn reader(self) -> &'static str {
        match self {
            Kind::Certificate => "PEM_read_bio_X509_AUX()",
            Kind::Key => "PEM_read_bio_PrivateKey()",
        }
    }

    fn named(self, name: &str) -> bool {
        match self {
            Kind::Certificate => ["TRUSTED CERTIFICATE", "CERTIFICATE", "X509 CERTIFICATE"].contains(&name),
            Kind::Key => name == "PRIVATE KEY" || name.ends_with(" PRIVATE KEY"),
        }
    }
}

pub struct Load {
    pub prefix: PathBuf,
    pub pairs: Vec<(PathBuf, PathBuf)>,
    pub at: [String; 2],
}

impl Load {
    pub fn check(&self, files: &dyn Files) -> Result<Vec<(&'static str, PathBuf, String)>, String> {
        let mut unread = Vec::new();
        for (cert, key) in &self.pairs {
            for (kind, path, at) in [(Kind::Certificate, cert, &self.at[0]), (Kind::Key, key, &self.at[1])] {
                let given = path.strip_prefix(&self.prefix).ok().and_then(Path::to_str).and_then(|p| p.strip_prefix("data:"));
                let shown = match given { Some(data) => format!("data:{data}"), None => path.display().to_string() };
                if given.is_none() && path.to_str().is_some_and(|p| p.starts_with("engine:") || p.starts_with("store:")) { continue }
                let bytes = match given {
                    Some(data) => data.as_bytes().to_vec(),
                    None => match files.bytes(path, None) {
                        Ok(bytes) => bytes,
                        Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => return Err(format!("cannot load {} \"{shown}\": BIO_new_file() failed (SSL: {})", kind.what(), no_such_file(&shown))),
                        Err(_) => { unread.push((kind.directive(), path.clone(), at.clone())); continue }
                    },
                };
                if let Some(e) = pem(kind, &bytes) { return Err(format!("cannot load {} \"{shown}\": {} failed (SSL: {e})", kind.what(), kind.reader())) }
            }
        }
        Ok(unread)
    }
}

fn no_such_file(path: &str) -> String {
    if since("1.25") {
        format!("error:80000002:system library::No such file or directory:calling fopen({path}, r) error:10000080:BIO routines::no such file")
    } else {
        format!("error:02001002:system library:fopen:No such file or directory:fopen('{path}','r') error:2006D080:BIO routines:BIO_new_file:no such file")
    }
}

fn no_start_line(kind: Kind) -> String {
    match (kind, since("1.25")) {
        (Kind::Certificate, false) => "error:0909006C:PEM routines:get_name:no start line:Expecting: TRUSTED CERTIFICATE".into(),
        (Kind::Certificate, true) => "error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE".into(),
        (Kind::Key, false) => "error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY".into(),
        (Kind::Key, true) => "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into(),
    }
}

fn bad_base64() -> String {
    if since("1.25") { "error:04800064:PEM routines::bad base64 decode".into() } else { "error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode".into() }
}

fn too_long() -> String {
    if since("1.25") {
        "error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509 error:0488000D:PEM routines::ASN1 lib".into()
    } else {
        "error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509 error:0906700D:PEM routines:PEM_ASN1_read_bio:ASN1 lib".into()
    }
}

fn pem(kind: Kind, bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let name = loop {
        let Some(line) = lines.next() else { return Some(no_start_line(kind)) };
        let Some(name) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) else { continue };
        if kind.named(name) { break name.to_string() }
    };
    if kind == Kind::Key { return None }
    let end = format!("-----END {name}-----");
    let mut body = Vec::new();
    for line in lines.by_ref() {
        if line == end { break }
        if line.contains(':') { continue }
        body.extend(line.bytes().filter(|b| !b.is_ascii_whitespace()));
    }
    let Some(der) = base64(&body) else { return Some(bad_base64()) };
    if der_too_long(&der) { return Some(too_long()) }
    None
}

fn base64(body: &[u8]) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let data = body.strip_suffix(b"==").or_else(|| body.strip_suffix(b"=")).unwrap_or(body);
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in data {
        acc = (acc << 6) | u32::from(value(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn der_too_long(der: &[u8]) -> bool {
    let Some(&first) = der.get(1) else { return false };
    let (len, header) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        let Some(bytes) = der.get(2..2 + n) else { return true };
        (bytes.iter().fold(0usize, |a, &b| a.saturating_mul(256).saturating_add(usize::from(b))), 2 + n)
    };
    len > der.len() - header
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{NginxVersion, with};

    fn at_nginx<R>(minor: &str, f: impl FnOnce() -> R) -> R {
        with(Some(NginxVersion::find(minor).unwrap()), f)
    }

    fn said(minor: &str, kind: Kind, text: &str) -> Option<String> {
        at_nginx(minor, || pem(kind, text.as_bytes()))
    }

    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n";
    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";

    #[test]
    fn certificates_read_as_openssl_words_them_per_minor() {
        assert_eq!(said("1.24", Kind::Certificate, ""), Some("error:0909006C:PEM routines:get_name:no start line:Expecting: TRUSTED CERTIFICATE".into()));
        assert_eq!(said("1.25", Kind::Certificate, "not a certificate\n"), Some("error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE".into()));
        assert_eq!(said("1.28", Kind::Certificate, KEY), Some("error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE".into()));
        assert_eq!(said("1.24", Kind::Certificate, "-----BEGIN CERTIFICATE-----\nMIIC!!!!not*base64\n-----END CERTIFICATE-----\n"), Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode".into()));
        assert_eq!(said("1.28", Kind::Certificate, "-----BEGIN CERTIFICATE-----\nMIIC!!!!not*base64\n-----END CERTIFICATE-----\n"), Some("error:04800064:PEM routines::bad base64 decode".into()));
        let short = "-----BEGIN CERTIFICATE-----\nMIIBszCBnAIBATANBgkqhkiG9w0BAQsFADA=\n-----END CERTIFICATE-----\n";
        assert!(said("1.24", Kind::Certificate, short).is_some_and(|e| e.starts_with("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long")));
        assert!(said("1.25", Kind::Certificate, short).is_some_and(|e| e.starts_with("error:0680009B:asn1 encoding routines::too long")));
        assert_eq!(said("1.28", Kind::Certificate, CERT), None);
    }

    #[test]
    fn keys_read_as_openssl_words_them_per_minor() {
        assert_eq!(said("1.24", Kind::Key, CERT), Some("error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY".into()));
        assert_eq!(said("1.25", Kind::Key, "not a private key\n"), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into()));
        assert_eq!(said("1.28", Kind::Key, CERT), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into()));
        assert_eq!(said("1.28", Kind::Key, KEY), None);
        assert_eq!(said("1.24", Kind::Key, "-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----\n"), None);
    }

    #[test]
    fn missing_files_word_fopen_per_minor() {
        assert!(at_nginx("1.24", || no_such_file("/c/k.pem")).contains("fopen('/c/k.pem','r')"));
        assert!(at_nginx("1.28", || no_such_file("/c/k.pem")).contains("calling fopen(/c/k.pem, r)"));
    }
}
