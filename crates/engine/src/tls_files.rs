use std::path::{Path, PathBuf};

use crate::config::{Files, Unread};
use crate::nginx_version::since;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Certificate,
    Key,
    Password,
    TicketKey,
    Dhparam,
    Stapling,
}

impl Kind {
    fn directive(self) -> &'static str {
        match self {
            Kind::Certificate => "ssl_certificate",
            Kind::Key => "ssl_certificate_key",
            Kind::Password => "ssl_password_file",
            Kind::TicketKey => "ssl_session_ticket_key",
            Kind::Dhparam => "ssl_dhparam",
            Kind::Stapling => "ssl_stapling_file",
        }
    }

    fn what(self) -> &'static str {
        match self {
            Kind::Certificate => "certificate",
            _ => "certificate key",
        }
    }

    fn reader(self) -> &'static str {
        match self {
            Kind::Certificate => "PEM_read_bio_X509_AUX()",
            _ => "PEM_read_bio_PrivateKey()",
        }
    }

    fn named(self, name: &str) -> bool {
        match self {
            Kind::Certificate => ["TRUSTED CERTIFICATE", "CERTIFICATE", "X509 CERTIFICATE"].contains(&name),
            _ => name == "PRIVATE KEY" || name.ends_with(" PRIVATE KEY"),
        }
    }
}

const PASSWORD_BUFFER: usize = 4096;

pub struct Load {
    pub prefix: PathBuf,
    pub files: Vec<(Kind, PathBuf, String)>,
}

impl Load {
    pub fn check(&self, files: &dyn Files) -> Result<Vec<(&'static str, PathBuf, String)>, String> {
        let mut unread = Vec::new();
        for (kind, path, at) in &self.files {
            let given = match kind {
                Kind::Certificate | Kind::Key => self.pem_file(*kind, path, files)?,
                _ => read(*kind, path, at, files)?,
            };
            if !given { unread.push((kind.directive(), path.clone(), at.clone())) }
        }
        Ok(unread)
    }

    fn pem_file(&self, kind: Kind, path: &Path, files: &dyn Files) -> Result<bool, String> {
        let given = path.strip_prefix(&self.prefix).ok().and_then(Path::to_str).and_then(|p| p.strip_prefix("data:"));
        let shown = match given { Some(data) => format!("data:{data}"), None => path.display().to_string() };
        if given.is_none() && path.to_str().is_some_and(|p| p.starts_with("engine:") || p.starts_with("store:")) { return Ok(true) }
        let bytes = match given {
            Some(data) => data.as_bytes().to_vec(),
            None => match files.bytes(path, None) {
                Ok(bytes) => bytes,
                Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => return Err(format!("cannot load {} \"{shown}\": BIO_new_file() failed (SSL: {})", kind.what(), no_such_file(&shown))),
                Err(_) => return Ok(false),
            },
        };
        match pem(kind, &bytes) {
            Some(e) => Err(format!("cannot load {} \"{shown}\": {} failed (SSL: {e})", kind.what(), kind.reader())),
            None => Ok(true),
        }
    }
}

fn read(kind: Kind, path: &Path, at: &str, files: &dyn Files) -> Result<bool, String> {
    let p = path.display();
    let data = match files.bytes(path, None).map_err(|e| if e == Unread::NotGiven && files.whole() { Unread::Open(2, "No such file or directory".into()) } else { e }) {
        Ok(data) => data,
        Err(Unread::NotGiven) => return Ok(false),
        Err(Unread::Open(code, text)) => return Err(match kind {
            Kind::Stapling => format!("BIO_new_file(\"{p}\") failed{} in {at}", fopen(path, "rb", code)),
            Kind::Dhparam => format!("BIO_new_file(\"{p}\") failed{} in {at}", fopen(path, "r", code)),
            _ => format!("open() \"{p}\" failed ({code}: {text}) in {at}"),
        }),
        Err(Unread::Read(code, text)) => return Err(format!("read() \"{p}\" failed ({code}: {text}) in {at}")),
    };
    match kind {
        Kind::Password if data.split(|&b| b == b'\n').any(|line| line.len() >= PASSWORD_BUFFER) => Err(format!("too long line in \"{p}\" in {at}")),
        Kind::TicketKey if data.len() != 48 && data.len() != 80 => Err(format!("\"{p}\" must be 48 or 80 bytes in {at}")),
        Kind::Dhparam if !dh_block(&data) => Err(format!("PEM_read_bio_DHparams(\"{p}\") failed (SSL: {}) in {at}", if since("1.25") { "error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS" } else { "error:0909006C:PEM routines:get_name:no start line:Expecting: DH PARAMETERS" })),
        _ => Ok(true),
    }
}

fn fopen(path: &Path, mode: &str, code: i32) -> String {
    let p = path.display();
    match (code, since("1.25")) {
        (2, false) => format!(" (SSL: error:02001002:system library:fopen:No such file or directory:fopen('{p}','{mode}') error:2006D080:BIO routines:BIO_new_file:no such file)"),
        (2, true) => format!(" (SSL: error:80000002:system library::No such file or directory:calling fopen({p}, {mode}) error:10000080:BIO routines::no such file)"),
        _ => String::new(),
    }
}

fn dh_block(data: &[u8]) -> bool {
    String::from_utf8_lossy(data).split("-----BEGIN ").skip(1).any(|b| b.split_once("-----").is_some_and(|(label, _)| label == "DH PARAMETERS" || label == "X9.42 DH PARAMETERS"))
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
        (_, false) => "error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY".into(),
        (_, true) => "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into(),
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
    use std::collections::HashMap;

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

    struct Given(HashMap<PathBuf, Vec<u8>>);

    impl Files for Given {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
            self.0.get(path).map(|d| (d.clone(), ())).ok_or_else(|| "missing".to_string())
        }

        fn bytes(&self, path: &Path, _: Option<u64>) -> Result<Vec<u8>, Unread> {
            self.0.get(path).cloned().ok_or(Unread::Open(2, "No such file or directory".into()))
        }

        fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> {
            None
        }
    }

    fn read_at(minor: &str, kind: Kind, data: Option<&[u8]>) -> Result<bool, String> {
        let files = Given(data.map(|d| (PathBuf::from("/c/f"), d.to_vec())).into_iter().collect());
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || super::read(kind, Path::new("/c/f"), "t.conf:3", &files))
    }

    #[test]
    fn a_missing_file_is_refused_with_the_words_of_each_openssl() {
        for minor in ["1.18", "1.31"] {
            assert_eq!(read_at(minor, Kind::Password, None).unwrap_err(), "open() \"/c/f\" failed (2: No such file or directory) in t.conf:3");
            assert_eq!(read_at(minor, Kind::TicketKey, None).unwrap_err(), "open() \"/c/f\" failed (2: No such file or directory) in t.conf:3");
        }
        assert_eq!(read_at("1.24", Kind::Dhparam, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/f','r') error:2006D080:BIO routines:BIO_new_file:no such file) in t.conf:3");
        assert_eq!(read_at("1.25", Kind::Dhparam, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/f, r) error:10000080:BIO routines::no such file) in t.conf:3");
        assert_eq!(read_at("1.18", Kind::Stapling, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/f','rb') error:2006D080:BIO routines:BIO_new_file:no such file) in t.conf:3");
        assert_eq!(read_at("1.31", Kind::Stapling, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/f, rb) error:10000080:BIO routines::no such file) in t.conf:3");
    }

    #[test]
    fn a_ticket_key_must_be_48_or_80_bytes() {
        assert_eq!(read_at("1.18", Kind::TicketKey, Some(&[0; 10])).unwrap_err(), "\"/c/f\" must be 48 or 80 bytes in t.conf:3");
        assert!(read_at("1.31", Kind::TicketKey, Some(&[0; 48])).unwrap());
        assert!(read_at("1.31", Kind::TicketKey, Some(&[0; 80])).unwrap());
    }

    #[test]
    fn a_password_file_line_must_be_shorter_than_the_buffer() {
        assert!(read_at("1.18", Kind::Password, Some(b"")).unwrap());
        assert!(read_at("1.31", Kind::Password, Some(&[b'a'; 4095])).unwrap());
        assert_eq!(read_at("1.31", Kind::Password, Some(&[b'a'; 4096])).unwrap_err(), "too long line in \"/c/f\" in t.conf:3");
    }

    #[test]
    fn a_dhparam_file_needs_dh_parameters() {
        assert_eq!(read_at("1.24", Kind::Dhparam, Some(b"-----BEGIN CERTIFICATE-----\n")).unwrap_err(), "PEM_read_bio_DHparams(\"/c/f\") failed (SSL: error:0909006C:PEM routines:get_name:no start line:Expecting: DH PARAMETERS) in t.conf:3");
        assert_eq!(read_at("1.25", Kind::Dhparam, Some(b"")).unwrap_err(), "PEM_read_bio_DHparams(\"/c/f\") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS) in t.conf:3");
        assert!(read_at("1.31", Kind::Dhparam, Some(b"-----BEGIN DH PARAMETERS-----\nMAA=\n-----END DH PARAMETERS-----\n")).unwrap());
    }
}
