use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::config::{Files, Unread};
use crate::nginx_version::{before, since};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Certificate,
    Key,
    Password,
    TicketKey,
    Dhparam,
    Stapling,
    Client,
    Trusted,
    Crl,
    ConfCertificate,
    ConfPrivateKey,
    ConfCaFile(&'static str),
}

impl Kind {
    pub fn directive(self) -> &'static str {
        match self {
            Kind::Certificate => "ssl_certificate",
            Kind::Key => "ssl_certificate_key",
            Kind::Password => "ssl_password_file",
            Kind::TicketKey => "ssl_session_ticket_key",
            Kind::Dhparam => "ssl_dhparam",
            Kind::Stapling => "ssl_stapling_file",
            Kind::Client => "ssl_client_certificate",
            Kind::Trusted => "ssl_trusted_certificate",
            Kind::Crl => "ssl_crl",
            Kind::ConfCertificate | Kind::ConfPrivateKey | Kind::ConfCaFile(_) => "ssl_conf_command",
        }
    }

    fn lookup(self, shown: &str) -> String {
        match self {
            Kind::Crl => format!("X509_LOOKUP_load_file(\"{shown}\") failed"),
            _ => format!("SSL_CTX_load_verify_locations(\"{shown}\") failed"),
        }
    }

    fn ca_missing(self, shown: &str) -> String {
        if since("1.27") {
            let what = if self == Kind::Crl { "CRL" } else { "certificate" };
            return format!("cannot load {what} \"{shown}\": BIO_new_file() failed (SSL: {})", no_such_file(shown));
        }
        let lib = if since("1.25") { "error:05880002:x509 certificate routines::system lib" } else { "error:0B084002:x509 certificate routines:X509_load_cert_crl_file:system lib" };
        format!("{} (SSL: {} {lib})", self.lookup(shown), no_such_file(shown))
    }

    fn ca_read(self, shown: &str, bytes: &[u8]) -> Option<String> {
        if !since("1.27") { return cert_crl_file(bytes).map(|e| format!("{}{e}", self.lookup(shown))) }
        if self != Kind::Crl { return pem(Kind::Certificate, bytes).or_else(|| chain(bytes, true)).map(|e| format!("cannot load certificate \"{shown}\": PEM_read_bio_X509_AUX() failed{}", queued(&e))) }
        let bad = bad_end(self, bytes).map(|e| format!("cannot load CRL \"{shown}\": {e}"));
        let e = match blocks(ended(bytes)).into_iter().find(|(name, _)| name == "X509 CRL") {
            None if bad.is_some() => return bad,
            None => "error:0480006C:PEM routines::no start line:Expecting: X509 CRL".to_string(),
            Some((_, body)) => match base64(&body) {
                None => bad_base64(),
                Some(der) if der_too_long(&der) => format!("{} error:0488000D:PEM routines::ASN1 lib", too_long_head("X509_CRL")),
                Some(_) => later_crls(bytes)?,
            },
        };
        Some(format!("cannot load CRL \"{shown}\": PEM_read_bio_X509_CRL() failed{}", queued(&e)))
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
            _ => name == "PRIVATE KEY" || typed_key(name),
        }
    }
}

pub(crate) fn typed_key(name: &str) -> bool {
    name.ends_with(" PRIVATE KEY") && name != "OPENSSH PRIVATE KEY"
}

const PASSWORD_BUFFER: usize = 4096;

pub struct Load {
    pub prefix: PathBuf,
    pub module: &'static str,
    pub files: Vec<(Kind, PathBuf, String)>,
    pub passwords: Option<PathBuf>,
    pub stapling: Option<Option<String>>,
}

impl Load {
    pub fn check(&self, files: &dyn Files, host: &dyn crate::host::Host, warnings: &mut Vec<String>) -> Result<Vec<(String, PathBuf, String)>, String> {
        let mut unread = Vec::new();
        let mut cert = None;
        let lines = self.passwords.as_ref().and_then(|p| files.bytes(p, None).ok()).map(|b| crate::tls_keys::password_lines(&b));
        for (kind, path, at) in &self.files {
            let given = match kind {
                Kind::Certificate | Kind::Key => self.pem_file(*kind, path, files, &mut cert, lines.as_deref())?,
                Kind::Client | Kind::Trusted | Kind::Crl => ca_file(*kind, path, files)?,
                Kind::ConfCertificate => conf_file("Certificate", path, files)?,
                Kind::ConfPrivateKey => conf_file("PrivateKey", path, files)?,
                Kind::ConfCaFile(command) => conf_ca_file(command, path, files)?,
                _ => read(*kind, path, at, files)?,
            };
            if !given { unread.push((format!("{}{}", self.module, kind.directive()), path.clone(), at.clone())) }
        }
        if let Some(responder) = self.stapling.as_ref().filter(|_| unread.is_empty()) { warnings.extend(self.staples(files, host, responder.as_deref())) }
        Ok(unread)
    }

    fn staples(&self, files: &dyn Files, host: &dyn crate::host::Host, responder: Option<&str>) -> Vec<String> {
        let read = |path: &PathBuf| files.bytes(path, None).map(|b| certificates(&unmarked(&b))).unwrap_or_default();
        let store: Vec<Vec<u8>> = self.files.iter().filter(|(kind, ..)| matches!(kind, Kind::Client | Kind::Trusted)).flat_map(|(_, path, _)| read(path)).collect();
        let certs = self.files.iter().filter(|(kind, ..)| *kind == Kind::Certificate);
        certs.filter_map(|(_, path, _)| crate::tls_keys::stapling_ignored(&read(path), &store, responder, host).map(|why| format!("\"ssl_stapling\" ignored, {why} \"{}\"", crate::tls::shown(path)))).collect()
    }

    fn pem_file(&self, kind: Kind, path: &Path, files: &dyn Files, cert: &mut Option<Vec<u8>>, lines: Option<&[Vec<u8>]>) -> Result<bool, String> {
        let (given, shown) = (crate::tls::data(path), crate::tls::shown(path));
        if kind == Kind::Certificate { *cert = None }
        if given.is_none() && let Some(name) = path.to_str().filter(|p| p.starts_with("engine:")) { return engine_key(name, files) }
        if given.is_none() && let Some(name) = path.to_str().filter(|p| p.starts_with("store:") && since("1.29")) { return store_key(name, files) }
        let bytes = match given {
            Some(data) => data.to_vec(),
            None => match files.bytes(path, None) {
                Ok(bytes) => bytes,
                Err(Unread::Read(21, _)) => Vec::new(),
                Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => return Err(format!("cannot load {} \"{shown}\": BIO_new_file() failed (SSL: {})", kind.what(), no_such_file(&shown))),
                Err(_) => return Ok(false),
            },
        };
        let bytes = unmarked(&bytes);
        if let Some(e) = pem(kind, &bytes) { return Err(format!("cannot load {} \"{shown}\": {} failed (SSL: {e})", kind.what(), kind.reader())) }
        if kind == Kind::Certificate {
            if let Some(e) = chain(&bytes, false) { return Err(format!("cannot load {} \"{shown}\": PEM_read_bio_X509() failed{}", kind.what(), queued(&e))) }
            if let Some(e) = crate::tls_keys::unknown_certificate(&bytes) { return Err(format!("SSL_CTX_use_certificate(\"{shown}\") failed (SSL: {e})")) }
            if let Some((call, e)) = crate::tls_keys::weak_certificate(&bytes) { return Err(format!("{call}(\"{shown}\") failed (SSL: {e})")) }
            *cert = Some(bytes.into_owned());
            return Ok(true);
        }
        let bytes = whole(&bytes);
        if self.passwords.is_none() && let Some(e) = crate::tls_keys::no_password(&bytes) { return Err(format!("cannot load {} \"{shown}\": {} failed (SSL: {e})", kind.what(), kind.reader())) }
        let plain = match lines {
            Some(lines) => crate::tls_keys::decrypted(&bytes, lines).map_err(|e| format!("cannot load {} \"{shown}\": {} failed (SSL: {e})", kind.what(), kind.reader()))?,
            None => None,
        };
        if let Some(e) = plain.clone().or_else(|| crate::tls_keys::plain_key(&bytes)).and_then(|(name, key)| crate::tls_keys::unknown_key(&name, &key)) { return Err(format!("SSL_CTX_use_PrivateKey(\"{shown}\") failed (SSL: {e})")) }
        if let Some(e) = cert.take().and_then(|c| match &plain { Some((name, key)) => crate::tls_keys::mismatched(&c, name, key), None => crate::tls_keys::mismatch(&c, &bytes) }) { return Err(format!("SSL_CTX_use_PrivateKey(\"{shown}\") failed (SSL: {e})")) }
        Ok(true)
    }
}

fn engine_key(name: &str, files: &dyn Files) -> Result<bool, String> {
    let Some((id, _)) = name["engine:".len()..].split_once(':') else { return Err(format!("cannot load certificate key \"{name}\": invalid syntax")) };
    let dir = format!("/usr/lib/{}-linux-gnu/engines-{}", files.arch(), if since("1.25") { "3" } else { "1.1" });
    if !id.is_empty() {
        match files.bytes(Path::new(&format!("{dir}/{id}.so")), Some(0)) {
            Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => {}
            _ => return Ok(true),
        }
    }
    let shown = if since("1.27") { name.to_string() } else { format!("engine:{id}") };
    let e = match (id.is_empty(), since("1.25")) {
        (true, false) => "error:2606A074:engine routines:ENGINE_by_id:no such engine:id=".to_string(),
        (true, true) => "error:13000074:engine routines::no such engine:id=".to_string(),
        (false, false) => format!("error:25066067:DSO support routines:dlfcn_load:could not load the shared library:filename({dir}/{id}.so): {dir}/{id}.so: cannot open shared object file: No such file or directory error:25070067:DSO support routines:DSO_load:could not load the shared library error:260B6084:engine routines:dynamic_load:dso not found error:2606A074:engine routines:ENGINE_by_id:no such engine:id={id}"),
        (false, true) => format!("error:12800067:DSO support routines::could not load the shared library:filename({dir}/{id}.so): {dir}/{id}.so: cannot open shared object file: No such file or directory error:12800067:DSO support routines::could not load the shared library error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id={id}"),
    };
    Err(format!("cannot load certificate key \"{shown}\": ENGINE_by_id() failed (SSL: {e})"))
}

fn store_key(name: &str, files: &dyn Files) -> Result<bool, String> {
    let uri = &name["store:".len()..];
    if let Some((scheme, rest)) = uri.split_once(':') && !scheme.is_empty() && !scheme.eq_ignore_ascii_case("file") {
        match files.bytes(Path::new(&format!("/usr/lib/{}-linux-gnu/ossl-modules/{scheme}.so", files.arch())), Some(0)) {
            Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => {}
            _ => return Ok(true),
        }
        let stat = if rest.starts_with("//") { String::new() } else { format!("error:80000002:system library::No such file or directory:calling stat({uri}) ") };
        return Err(format!("cannot load certificate key \"{name}\": OSSL_STORE_open() failed (SSL: {stat}error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme ({scheme} : 0), Properties (<null>))"));
    }
    let Some(file) = name.strip_prefix("store:file:") else { return Ok(true) };
    match files.bytes(Path::new(file), None) {
        Ok(bytes) if blocks(&bytes).iter().any(|(label, _)| Kind::Key.named(label)) => Ok(true),
        Ok(_) => Err(format!("cannot load certificate key \"{name}\": OSSL_STORE_load() failed")),
        Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => Err(format!("cannot load certificate key \"{name}\": OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(file:{file}) error:80000002:system library::No such file or directory:calling stat({file}))")),
        Err(_) => Ok(false),
    }
}

fn ca_file(kind: Kind, path: &Path, files: &dyn Files) -> Result<bool, String> {
    let shown = path.display().to_string();
    let bytes = match files.bytes(path, None) {
        Ok(bytes) => bytes,
        Err(Unread::Read(21, _)) => Vec::new(),
        Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => return Err(kind.ca_missing(&shown)),
        Err(_) => return Ok(false),
    };
    let bytes = if kind == Kind::Crl { Cow::Borrowed(bytes.as_slice()) } else { unmarked(&bytes) };
    match kind.ca_read(&shown, &bytes) {
        Some(e) => Err(e),
        None => Ok(true),
    }
}

fn conf_file(command: &str, path: &Path, files: &dyn Files) -> Result<bool, String> {
    match files.bytes(path, None) {
        Ok(_) => Ok(true),
        Err(e) if matches!(e, Unread::Open(2, _)) || e == Unread::NotGiven && files.whole() => Err(conf_command_missing(command, path)),
        Err(_) => Ok(false),
    }
}

pub fn conf_ca_files(commands: &[(String, String)], at: &str) -> Vec<(Kind, PathBuf, String)> {
    commands.iter().filter_map(|(name, value)| Some((Kind::ConfCaFile(crate::tls_names::conf_ca_file(name)?), PathBuf::from(value), at.to_string()))).collect()
}

fn conf_ca_file(command: &str, path: &Path, files: &dyn Files) -> Result<bool, String> {
    let bytes = match files.bytes(path, None) {
        Ok(bytes) => bytes,
        Err(Unread::Read(21, _)) => Vec::new(),
        Err(_) => return conf_file(command, path, files),
    };
    if command == "RequestCAFile" || command == "ClientCAFile" { return Ok(true) }
    let text = String::from_utf8_lossy(&bytes);
    let cut = text.rfind("-----BEGIN ").filter(|&at| !text[at..].contains("\n-----END "));
    let Some(e) = cert_crl_file(&text.as_bytes()[..cut.unwrap_or(text.len())]).filter(|e| cut.is_none() || !e.contains("no certificate or crl found")).or_else(|| cut.map(|_| cut_short())) else { return Ok(true) };
    let queue = e.trim_start_matches(" (SSL: ").trim_end_matches(')');
    let bad = if since("1.25") { "error:0A000180:SSL routines::bad value" } else { "error:1414E180:SSL routines:SSL_CONF_cmd:bad value" };
    let p = path.display();
    Err(format!("SSL_CONF_cmd(\"{command}\", \"{p}\") failed (SSL: {queue} {bad}:cmd={command}, value={p})"))
}

fn cut_short() -> String {
    format!("{} {}", bad_end_line(true), lookup_lib())
}

pub fn conf_command_missing(command: &str, path: &Path) -> String {
    let p = path.display();
    let queue = if command == "RequestCAFile" || command == "ClientCAFile" {
        if since("1.25") {
            format!("error:80000002:system library::No such file or directory:calling fopen({p}, r) error:10080002:BIO routines::system lib error:0A000180:SSL routines::bad value")
        } else {
            format!("error:02001002:system library:fopen:No such file or directory:fopen('{p}','r') error:20074002:BIO routines:file_ctrl:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value")
        }
    } else if command == "ChainCAFile" || command == "VerifyCAFile" {
        if since("1.25") {
            let lib = if since("1.28") { "05880020:x509 certificate routines::BIO lib" } else { "05880002:x509 certificate routines::system lib" };
            format!("error:80000002:system library::No such file or directory:calling fopen({p}, r) error:10000080:BIO routines::no such file error:{lib} error:0A000180:SSL routines::bad value")
        } else {
            format!("error:02001002:system library:fopen:No such file or directory:fopen('{p}','r') error:2006D080:BIO routines:BIO_new_file:no such file error:0B084002:x509 certificate routines:X509_load_cert_crl_file:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value")
        }
    } else if since("1.25") {
        format!("error:80000002:system library::No such file or directory:calling fopen({p}, r) error:10080002:BIO routines::system lib error:0A080002:SSL routines::system lib error:0A000180:SSL routines::bad value")
    } else {
        let routine = if command == "PrivateKey" { "140B0002:SSL routines:SSL_CTX_use_PrivateKey_file" } else { "140DC002:SSL routines:use_certificate_chain_file" };
        format!("error:02001002:system library:fopen:No such file or directory:fopen('{p}','r') error:20074002:BIO routines:file_ctrl:system lib error:{routine}:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value")
    };
    format!("SSL_CONF_cmd(\"{command}\", \"{p}\") failed (SSL: {queue}:cmd={command}, value={p})")
}

fn read(kind: Kind, path: &Path, at: &str, files: &dyn Files) -> Result<bool, String> {
    let p = path.display();
    let data = match files.bytes(path, None).map_err(|e| if e == Unread::NotGiven && files.whole() { Unread::Open(2, "No such file or directory".into()) } else { e }) {
        Ok(data) => data,
        Err(Unread::Read(21, _)) if kind == Kind::Dhparam => Vec::new(),
        Err(Unread::Read(21, _)) if kind == Kind::TicketKey => return Err(format!("\"{p}\" must be 48 or 80 bytes in {at}")),
        Err(Unread::Read(21, _)) if kind == Kind::Stapling => return Err(format!("d2i_OCSP_RESPONSE_bio(\"{p}\") failed (SSL: {})", fread_directory())),
        Err(Unread::NotGiven) => return Ok(false),
        Err(Unread::Open(code, text)) => return Err(match kind {
            Kind::Stapling => format!("BIO_new_file(\"{p}\") failed{}", fopen(path, "rb", code)),
            Kind::Dhparam => format!("BIO_new_file(\"{p}\") failed{}", fopen(path, "r", code)),
            _ => format!("open() \"{p}\" failed ({code}: {text}) in {at}"),
        }),
        Err(Unread::Read(code, text)) => return Err(format!("read() \"{p}\" failed ({code}: {text}) in {at}")),
    };
    match kind {
        Kind::Password if data.split(|&b| b == b'\n').any(|line| line.len() >= PASSWORD_BUFFER) => Err(format!("too long line in \"{p}\" in {at}")),
        Kind::TicketKey if data.len() != 48 && data.len() != 80 => Err(format!("\"{p}\" must be 48 or 80 bytes in {at}")),
        Kind::Dhparam if let Some(e) = bad_end(kind, &data) => Err(format!("PEM_read_bio_DHparams(\"{p}\") failed (SSL: {e})")),
        Kind::Dhparam if !dh_block(&data) => Err(format!("PEM_read_bio_DHparams(\"{p}\") failed (SSL: {})", no_start_line(kind))),
        Kind::Dhparam if let Some(e) = dh_der(&data) => Err(format!("PEM_read_bio_DHparams(\"{p}\") failed (SSL: {e})")),
        Kind::Stapling => match ocsp_der(&data) {
            Some(e) => Err(format!("d2i_OCSP_RESPONSE_bio(\"{p}\") failed{e}")),
            None => Ok(true),
        },
        Kind::Dhparam => match crate::tls_keys::weak_dhparam(&data) {
            Some(e) => Err(format!("SSL_CTX_set_tmp_dh(\"{p}\") failed (SSL: {e})")),
            None => Ok(true),
        },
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

fn fread_directory() -> &'static str {
    if since("1.25") {
        "error:80000015:system library::Is a directory:calling fread() error:10080002:BIO routines::system lib error:0680008E:asn1 encoding routines::not enough data"
    } else {
        "error:0200B015:system library:fread:Is a directory error:20082002:BIO routines:file_read:system lib error:0D06B08E:asn1 encoding routines:asn1_d2i_read_bio:not enough data"
    }
}

fn ocsp_der(data: &[u8]) -> Option<String> {
    let new = since("1.25");
    let queue = |e: &str| Some(format!(" (SSL: {e})"));
    if data.is_empty() && since("1.30") && before("1.31") { return queue("error:0680008E:asn1 encoding routines::not enough data") }
    if data.is_empty() { return if new { Some(String::new()) } else { queue("error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long") } }
    let short = || queue(if new { "error:0680008E:asn1 encoding routines::not enough data" } else { "error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long" });
    let Some(&first) = data.get(1) else { return short() };
    let (len, head) = match first {
        0..=0x7f => (first as usize, 2),
        0x81..=0x84 => {
            let n = (first & 0x7f) as usize;
            let Some(bytes) = data.get(2..2 + n) else { return short() };
            (bytes.iter().fold(0usize, |a, &b| a << 8 | b as usize), 2 + n)
        }
        _ => return None,
    };
    if data[0] & 0x1f == 0x1f { return None }
    if data.len() - head < len { return queue(if new { "error:0680008E:asn1 encoding routines::not enough data" } else { "error:0D06B08E:asn1 encoding routines:asn1_d2i_read_bio:not enough data" }) }
    if data[0] != 0x30 { return queue(if new { "error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error:Type=OCSP_RESPONSE" } else { "error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=OCSP_RESPONSE" }) }
    match data.get(head) {
        _ if len == 0 => queue(if new { "error:06800079:asn1 encoding routines::field missing:Field=responseStatus, Type=OCSP_RESPONSE" } else { "error:0D078079:asn1 encoding routines:asn1_item_embed_d2i:field missing:Field=responseStatus, Type=OCSP_RESPONSE" }),
        Some(&tag) if tag != 0x0a => queue(if new { "error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error error:0688010A:asn1 encoding routines::nested asn1 error:Field=responseStatus, Type=OCSP_RESPONSE" } else { "error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D06C03A:asn1 encoding routines:asn1_d2i_ex_primitive:nested asn1 error error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=responseStatus, Type=OCSP_RESPONSE" }),
        _ => None,
    }
}

fn dh_block(data: &[u8]) -> bool {
    String::from_utf8_lossy(data).split("-----BEGIN ").skip(1).any(|b| b.split_once("-----").is_some_and(|(label, _)| label == "DH PARAMETERS" || label == "X9.42 DH PARAMETERS"))
}

fn dh_der(data: &[u8]) -> Option<String> {
    let (_, body) = blocks(data).into_iter().find(|(name, _)| name == "DH PARAMETERS")?;
    let der = base64(&body)?;
    if !der_too_long(&der) { return None }
    let tail = if since("1.25") { "error:0488000D:PEM routines::ASN1 lib" } else { "error:0908D00D:PEM routines:PEM_read_bio_DHparams:ASN1 lib" };
    Some(format!("{} {tail}", too_long_head("DHparams")))
}

fn key_der(name: &str, body: &[u8], headers: bool) -> Option<String> {
    if !["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"].contains(&name) { return None }
    if headers { return None }
    let Some(der) = base64(body) else { return Some(if since("1.25") { no_start_line(Kind::Key) } else { bad_base64() }) };
    if name == "ENCRYPTED PRIVATE KEY" {
        if !der_too_long(&der) { return None }
        let sig = too_long_head("X509_SIG");
        return Some(if since("1.25") { format!("{} {sig}", no_start_line(Kind::Key)) } else { format!("{sig} error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib") });
    }
    if name == "PRIVATE KEY" && crate::tls_keys::dsa_pkcs8_broken(&der) { return Some(dsa_decode_error()) }
    key_der_error(name, &der)
}

pub(crate) fn key_der_error(name: &str, der: &[u8]) -> Option<String> {
    let inner = match name {
        "PRIVATE KEY" => None,
        "RSA PRIVATE KEY" => Some(("RSAPrivateKey", "error:04093004:rsa routines:old_rsa_priv_decode:RSA lib", "")),
        "EC PRIVATE KEY" => Some(("EC_PRIVATEKEY", "error:10092010:elliptic curve routines:d2i_ECPrivateKey:EC lib error:100DE08E:elliptic curve routines:old_ec_priv_decode:decode error", "")),
        "DSA PRIVATE KEY" => Some(("DSA", "error:0A07A00A:dsa routines:old_dsa_priv_decode:DSA lib", "error:0508000A:dsa routines::DSA lib ")),
        _ => return None,
    };
    if !der_too_long(der) { return None }
    let pkcs8 = too_long_head("PKCS8_PRIV_KEY_INFO");
    if since("1.25") {
        let inner = inner.map(|(t, _, lib)| format!("{} {lib}", too_long_head(t))).unwrap_or_default();
        return Some(format!("{} {inner}{pkcs8}", no_start_line(Kind::Key)));
    }
    let inner = inner.map(|(t, lib, _)| format!("{} {lib} ", too_long_head(t))).unwrap_or_default();
    Some(format!("{inner}{pkcs8} error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib"))
}

fn dsa_decode_error() -> String {
    if since("1.25") {
        return format!("{} error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error error:05000068:dsa routines::decode error error:03000091:digital envelope routines::private key decode error", no_start_line(Kind::Key));
    }
    "error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D06C03A:asn1 encoding routines:asn1_d2i_ex_primitive:nested asn1 error error:0A073068:dsa routines:dsa_priv_decode:decode error error:0606F091:digital envelope routines:EVP_PKCS82PKEY:private key decode error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib".into()
}

fn no_such_file(path: &str) -> String {
    if since("1.25") {
        format!("error:80000002:system library::No such file or directory:calling fopen({path}, r) error:10000080:BIO routines::no such file")
    } else {
        format!("error:02001002:system library:fopen:No such file or directory:fopen('{path}','r') error:2006D080:BIO routines:BIO_new_file:no such file")
    }
}

pub fn no_start_line(kind: Kind) -> String {
    match (kind, since("1.25")) {
        (Kind::Certificate, false) => "error:0909006C:PEM routines:get_name:no start line:Expecting: TRUSTED CERTIFICATE".into(),
        (Kind::Certificate, true) => "error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE".into(),
        (Kind::Dhparam, false) => "error:0909006C:PEM routines:get_name:no start line:Expecting: DH PARAMETERS".into(),
        (Kind::Dhparam, true) => "error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS".into(),
        (_, false) => "error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY".into(),
        (_, true) => "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into(),
    }
}

fn bad_end_line(cut: bool) -> String {
    match (since("1.25"), cut && before("1.20")) {
        (true, _) => "error:04800066:PEM routines::bad end line".into(),
        (false, false) => "error:0908F066:PEM routines:get_header_and_data:bad end line".into(),
        (false, true) => "error:0908F070:PEM routines:get_header_and_data:short header".into(),
    }
}

pub fn bad_end(kind: Kind, bytes: &[u8]) -> Option<String> {
    let Unended { begin: at, cut, .. } = unended(bytes)?;
    let read = |bytes: &[u8]| blocks(bytes).iter().any(|(name, _)| kind.named(name));
    let call = match kind {
        Kind::Key if since("1.25") => return (!read(bytes)).then(|| no_start_line(kind)),
        Kind::Key => return (!read(&bytes[..at])).then(|| bad_end_line(cut)),
        Kind::Dhparam => return (!dh_block(&bytes[..at])).then(|| bad_end_line(cut)),
        Kind::Crl | Kind::Client | Kind::Trusted if before("1.27") => return Some(lookup_bad_end(cut)),
        Kind::Crl => "PEM_read_bio_X509_CRL()",
        Kind::Certificate if read(&bytes[..at]) => "PEM_read_bio_X509()",
        _ => "PEM_read_bio_X509_AUX()",
    };
    Some(format!("{call} failed (SSL: {})", bad_end_line(cut)))
}

struct Unended {
    begin: usize,
    end: usize,
    cut: bool,
}

fn unended(bytes: &[u8]) -> Option<Unended> {
    let mut at = 0;
    let mut blank = 0;
    let mut open: Option<(usize, &[u8])> = None;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let start = at;
        at += line.len();
        let line = &line[..line.iter().rposition(|b| (0x21..0x80).contains(b)).map_or(0, |i| i + 1)];
        let Some((begin, name)) = open else {
            open = line.strip_prefix(b"-----BEGIN ").and_then(|l| l.strip_suffix(b"-----")).map(|name| (start, name));
            blank = 0;
            continue;
        };
        blank += usize::from(line.is_empty());
        let Some(end) = line.strip_prefix(b"-----END ") else { continue };
        if end.strip_suffix(b"-----") != Some(name) { return Some(Unended { begin, end: at, cut: false }) }
        open = None;
    }
    open.map(|(begin, _)| Unended { begin, end: at, cut: blank < 2 })
}

fn whole(bytes: &[u8]) -> Cow<'_, [u8]> {
    let Some(mut found) = unended(bytes) else { return Cow::Borrowed(bytes) };
    let (mut kept, mut rest) = (Vec::new(), bytes);
    loop {
        kept.extend_from_slice(&rest[..found.begin]);
        rest = &rest[found.end..];
        let Some(next) = unended(rest) else { break };
        found = next;
    }
    kept.extend_from_slice(rest);
    Cow::Owned(kept)
}

fn ended(bytes: &[u8]) -> &[u8] {
    &bytes[..unended(bytes).map_or(bytes.len(), |u| u.begin)]
}

fn trimmed(line: &str) -> &str {
    line.trim_end_matches(|c: char| c <= ' ' || !c.is_ascii())
}

pub(crate) fn begin_line(line: &str) -> Option<&str> {
    trimmed(line).strip_prefix("-----BEGIN ")?.strip_suffix("-----")
}

pub(crate) fn end_line(line: &str) -> Option<&str> {
    line.starts_with("-----END ").then(|| trimmed(line))
}

fn bad_base64() -> String {
    if since("1.25") { "error:04800064:PEM routines::bad base64 decode".into() } else { "error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode".into() }
}

fn too_long_head(kind: &str) -> String {
    if since("1.25") {
        format!("error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type={kind}")
    } else {
        format!("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type={kind}")
    }
}

fn x509_lib() -> &'static str {
    if since("1.25") { "error:0488000D:PEM routines::ASN1 lib" } else { "error:0906700D:PEM routines:PEM_ASN1_read_bio:ASN1 lib" }
}

fn too_long() -> String {
    format!("{} {}", too_long_head("X509"), x509_lib())
}

fn lookup_lib() -> &'static str {
    if since("1.25") { "error:05880009:x509 certificate routines::PEM lib" } else { "error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib" }
}

fn lookup_bad_end(cut: bool) -> String {
    format!(" (SSL: {} {})", bad_end_line(cut), lookup_lib())
}

fn cert_crl_file(bytes: &[u8]) -> Option<String> {
    let mut found = false;
    let lib = lookup_lib();
    for (name, body) in blocks(ended(bytes)) {
        let certificate = Kind::Certificate.named(&name);
        let known = certificate || name == "X509 CRL";
        if !known && !found { continue }
        let der = match if found { decoded(&body) } else { base64(&body).ok_or_else(bad_base64) } {
            Ok(der) => der,
            Err(e) if e.is_empty() => return Some(queued(lib)),
            Err(e) => return Some(queued(&format!("{e} {lib}"))),
        };
        if !known { continue }
        let bad = match (found, certificate) {
            (true, true) => x509_error(&der, name == "TRUSTED CERTIFICATE"),
            (true, false) => crl_error(&der),
            (false, _) => der_too_long(&der).then(|| too_long_head(if certificate { "X509" } else { "X509_CRL" })),
        };
        if let Some(e) = bad {
            let tail = if since("1.25") { "error:0488000D:PEM routines::ASN1 lib" } else { "error:0907400D:PEM routines:PEM_X509_INFO_read_bio:ASN1 lib" };
            return Some(queued(&format!("{e} {tail} {lib}")));
        }
        found = true;
    }
    if let Some(u) = unended(bytes) { return Some(lookup_bad_end(u.cut)) }
    if found { return None }
    Some(if since("1.25") { " (SSL: error:05800088:x509 certificate routines::no certificate or crl found)".into() } else { " (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)".into() })
}

pub(crate) fn certificates(bytes: &[u8]) -> Vec<Vec<u8>> {
    blocks(bytes).into_iter().filter(|(name, _)| ["TRUSTED CERTIFICATE", "CERTIFICATE", "X509 CERTIFICATE"].contains(&name.as_str())).filter_map(|(_, body)| base64(&body)).collect()
}

const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

pub fn unmarked(bytes: &[u8]) -> Cow<'_, [u8]> {
    if before("1.25") || !bytes.windows(BYTE_ORDER_MARK.len()).any(|w| w == BYTE_ORDER_MARK) { return Cow::Borrowed(bytes) }
    let mut kept = Vec::with_capacity(bytes.len());
    let (mut first, mut inside) = (true, false);
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let line = line.strip_prefix(BYTE_ORDER_MARK).filter(|_| first).unwrap_or(line);
        first = inside && line.starts_with(b"-----END ");
        inside = !first && (inside || line.starts_with(b"-----BEGIN "));
        kept.extend_from_slice(line);
    }
    Cow::Owned(kept)
}

fn blocks(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let bytes = whole(bytes);
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let mut found = Vec::new();
    'blocks: while let Some(line) = lines.next() {
        let Some(name) = begin_line(line) else { continue };
        let end = format!("-----END {name}-----");
        let mut body = Vec::new();
        for line in lines.by_ref() {
            if let Some(line) = end_line(line) { if line == end { break } else { continue 'blocks } }
            if line.contains(':') { continue }
            body.extend(line.bytes().filter(|b| !b.is_ascii_whitespace()));
        }
        found.push((name.to_string(), body));
    }
    found
}

fn pem(kind: Kind, bytes: &[u8]) -> Option<String> {
    let skips = kind == Kind::Key && since("1.25");
    let kept = if skips { whole(bytes) } else { Cow::Borrowed(ended(bytes)) };
    let text = String::from_utf8_lossy(&kept);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    let (name, body, headers) = 'blocks: loop {
        let Some(line) = lines.next() else { return Some(unended(bytes).filter(|_| !skips).map_or_else(|| no_start_line(kind), |u| bad_end_line(u.cut))) };
        let Some(name) = begin_line(line) else { continue };
        if !kind.named(name) { continue }
        let end = format!("-----END {name}-----");
        let mut body = Vec::new();
        let mut headers = false;
        for line in lines.by_ref() {
            if let Some(line) = end_line(line) { if line == end { break } else { continue 'blocks } }
            if line.contains(':') { headers = true; continue }
            body.extend(line.bytes().filter(|b| !b.is_ascii_whitespace()));
        }
        break (name.to_string(), body, headers);
    };
    if kind == Kind::Key { return key_der(&name, &body, headers) }
    let Some(der) = base64(&body) else { return Some(bad_base64()) };
    if der_too_long(&der) { return Some(too_long()) }
    None
}

fn chain(bytes: &[u8], aux: bool) -> Option<String> {
    let certificate = |name: &str| Kind::Certificate.named(name);
    for (name, body) in blocks(ended(bytes)).into_iter().skip_while(|(name, _)| !certificate(name)).skip(1) {
        let der = match decoded(&body) {
            Ok(der) => der,
            Err(e) => return Some(e),
        };
        if !certificate(&name) || name == "TRUSTED CERTIFICATE" && !aux { continue }
        if let Some(e) = x509_error(&der, aux) { return Some(format!("{e} {}", x509_lib())) }
    }
    unended(bytes).map(|u| bad_end_line(u.cut))
}

fn later_crls(bytes: &[u8]) -> Option<String> {
    for (name, body) in blocks(ended(bytes)).into_iter().skip_while(|(name, _)| name != "X509 CRL").skip(1) {
        let der = match decoded(&body) {
            Ok(der) => der,
            Err(e) => return Some(e),
        };
        if name != "X509 CRL" { continue }
        if let Some(e) = crl_error(&der) { return Some(format!("{e} {}", x509_lib())) }
    }
    unended(bytes).map(|u| bad_end_line(u.cut))
}

fn queued(e: &str) -> String {
    if e.is_empty() { String::new() } else { format!(" (SSL: {e})") }
}

fn decoded(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.is_empty() { return Err(String::new()) }
    base64(body).filter(|_| body.len().is_multiple_of(4)).ok_or_else(bad_base64)
}

fn sequence<'a>(der: &'a [u8], kind: &str) -> Result<(&'a [u8], &'a [u8]), String> {
    let short = || too_long_head(kind).replacen("9B:", "7B:", 1).replacen(":too long", ":header too long", 1);
    let (&tag, &first) = der.first().zip(der.get(1)).ok_or_else(short)?;
    let n = if first & 0x80 == 0 { 0 } else { usize::from(first & 0x7f) };
    let header = 2 + n;
    let bytes = der.get(2..header).ok_or_else(short)?;
    let left = &der[header..];
    let len = match first {
        0..=0x7f => usize::from(first),
        0x80 => left.len(),
        _ => bytes.iter().fold(0usize, |a, &b| a.saturating_mul(256).saturating_add(usize::from(b))),
    };
    if len > left.len() { return Err(too_long_head(kind)) }
    if tag != 0x30 {
        let wrong = if since("1.25") { "error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error" } else { "error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error" };
        return Err(format!("{wrong}:Type={kind}"));
    }
    let (inner, rest) = left.split_at(len);
    Ok((if first == 0x80 && inner.starts_with(&[0, 0]) { &[] } else { inner }, rest))
}

struct Signed {
    kind: &'static str,
    field: &'static str,
    info: &'static str,
    first: &'static str,
}

fn signed<'a>(der: &'a [u8], Signed { kind, field, info, first }: Signed) -> Result<&'a [u8], String> {
    let missing = |field: &str| format!("{}:Field={field}", if since("1.25") { "error:06800079:asn1 encoding routines::field missing" } else { "error:0D078079:asn1 encoding routines:asn1_item_embed_d2i:field missing" });
    let nested = if since("1.25") { "error:0688010A:asn1 encoding routines::nested asn1 error" } else { "error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error" };
    let (inner, rest) = sequence(der, kind)?;
    if inner.is_empty() { return Err(format!("{}, Type={kind}", missing(field))) }
    let e = match sequence(inner, info) {
        Ok(([], _)) => format!("{}, Type={info}", missing(first)),
        Ok(_) => return Ok(rest),
        Err(e) => e,
    };
    Err(format!("{e} {nested}:Field={field}, Type={kind}"))
}

fn x509_error(der: &[u8], aux: bool) -> Option<String> {
    match signed(der, Signed { kind: "X509", field: "cert_info", info: "X509_CINF", first: "serialNumber" }) {
        Ok(rest) if aux && !rest.is_empty() => sequence(rest, "X509_CERT_AUX").err(),
        read => read.err(),
    }
}

fn crl_error(der: &[u8]) -> Option<String> {
    signed(der, Signed { kind: "X509_CRL", field: "crl", info: "X509_CRL_INFO", first: "sig_alg" }).err()
}

pub(crate) fn base64(body: &[u8]) -> Option<Vec<u8>> {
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

pub(crate) fn der_too_long(der: &[u8]) -> bool {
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
    use crate::conf::tests::Literals;
    use crate::nginx_version::{NginxVersion, with};
    use std::collections::HashMap;

    fn at_nginx<R>(minor: &str, f: impl FnOnce() -> R) -> R {
        with(Some(NginxVersion::find(minor).unwrap()), f)
    }

    fn said(minor: &str, kind: Kind, text: &str) -> Option<String> {
        at_nginx(minor, || pem(kind, text.as_bytes()))
    }

    const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIOmISslSmDgyD0kbQPv/fvEM/0TDsalj7YHlTgstZ97S\n-----END PRIVATE KEY-----\n";
    const CERT: &str = "-----BEGIN CERTIFICATE-----\nMAUwAwIBAQ==\n-----END CERTIFICATE-----\n";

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
    fn blocks_joined_without_a_line_break_are_refused_as_by_openssl() {
        let join = |parts: &[&str]| parts.iter().map(|p| p.trim_end()).collect::<String>() + "\n";
        let (new, old) = ("error:04800066:PEM routines::bad end line", "error:0908F066:PEM routines:get_header_and_data:bad end line");
        let joined = join(&[CERT, CERT]);
        for (minor, e) in [("1.24", old), ("1.26", new), ("1.30", new)] {
            for text in [joined.clone(), join(&[KEY, CERT]), format!("{}x\n{CERT}", CERT.trim_end()), CERT.replace("END CERT", "END X CERT")] {
                assert_eq!(said(minor, Kind::Certificate, &text), Some(e.into()));
                assert_eq!(at_nginx(minor, || bad_end(Kind::Certificate, text.as_bytes())), Some(format!("PEM_read_bio_X509_AUX() failed (SSL: {e})")));
            }
            let later = format!("{CERT}{joined}");
            assert_eq!(said(minor, Kind::Certificate, &later), None);
            assert_eq!(at_nginx(minor, || chain(later.as_bytes(), false)), Some(e.into()));
            assert_eq!(at_nginx(minor, || bad_end(Kind::Certificate, later.as_bytes())), Some(format!("PEM_read_bio_X509() failed (SSL: {e})")));
            for text in [format!("{} \t\r\n{CERT}", CERT.trim_end()), format!("{KEY}{CERT}"), CERT.trim_end().to_string()] {
                assert_eq!(said(minor, Kind::Certificate, &text), None);
                assert_eq!(at_nginx(minor, || chain(text.as_bytes(), false).or_else(|| bad_end(Kind::Certificate, text.as_bytes()))), None);
            }
            let dh = CERT.replace("CERTIFICATE", "DH PARAMETERS");
            assert_eq!(read_at(minor, Kind::Dhparam, Some(join(&[&dh, CERT]).as_bytes())), Err(format!("PEM_read_bio_DHparams(\"/c/f\") failed (SSL: {e})")));
            assert_eq!(at_nginx(minor, || bad_end(Kind::Dhparam, format!("{dh}{joined}").as_bytes())), None);
        }
        for text in [joined.clone(), format!("{CERT}{joined}")] {
            assert_eq!(ca("1.24", Kind::Trusted, &text), Some(format!("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: {old} error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib)")));
            assert_eq!(ca("1.26", Kind::Client, &text), Some(format!("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: {new} error:05880009:x509 certificate routines::PEM lib)")));
            assert_eq!(ca("1.30", Kind::Client, &text), Some(format!("cannot load certificate \"/c/ca.pem\": PEM_read_bio_X509_AUX() failed (SSL: {new})")));
        }
        for text in [join(&[CRL, CRL]), format!("{CRL}{joined}"), join(&[CERT, CRL])] {
            assert_eq!(ca("1.24", Kind::Crl, &text), Some(format!("X509_LOOKUP_load_file(\"/c/ca.pem\") failed (SSL: {old} error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib)")));
            assert_eq!(ca("1.30", Kind::Crl, &text), Some(format!("cannot load CRL \"/c/ca.pem\": PEM_read_bio_X509_CRL() failed (SSL: {new})")));
        }
        let unsupported = "error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM";
        for (text, before, after) in [(join(&[KEY, CERT]), Some(old), Some(unsupported)), (join(&[CERT, KEY]), Some(old), Some(unsupported)), (format!("{joined}{KEY}"), Some(old), None), (format!("{KEY}{joined}"), None, None)] {
            for (minor, e) in [("1.24", before), ("1.26", after), ("1.30", after)] {
                assert_eq!(said(minor, Kind::Key, &text).as_deref(), e);
                assert_eq!(at_nginx(minor, || bad_end(Kind::Key, text.as_bytes())).as_deref(), e);
            }
        }
    }

    #[test]
    fn ca_files_and_dhparams_without_an_end_line_are_refused_as_by_each_openssl() {
        let cut = |pem: &str| pem[..pem.rfind("-----END ").unwrap()].to_string();
        let old = "error:0908F066:PEM routines:get_header_and_data:bad end line";
        let new = "error:04800066:PEM routines::bad end line";
        for (minor, e) in [("1.18", "error:0908F070:PEM routines:get_header_and_data:short header"), ("1.20", old), ("1.24", old), ("1.25", new), ("1.30", new)] {
            for text in [cut(CERT), format!("{CERT}{}", cut(CERT))] {
                let said = match minor {
                    "1.30" => format!("cannot load certificate \"/c/ca.pem\": PEM_read_bio_X509_AUX() failed (SSL: {e})"),
                    "1.25" => format!("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: {e} error:05880009:x509 certificate routines::PEM lib)"),
                    _ => format!("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: {e} error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib)"),
                };
                assert_eq!(ca(minor, Kind::Client, &text), Some(said), "{minor} {text}");
            }
            let dh = CERT.replace("CERTIFICATE", "DH PARAMETERS");
            assert_eq!(read_at(minor, Kind::Dhparam, Some(cut(&dh).as_bytes())), Err(format!("PEM_read_bio_DHparams(\"/c/f\") failed (SSL: {e})")));
        }
    }

    #[test]
    fn a_byte_order_mark_is_dropped_where_openssl_starts_to_read() {
        let mark = "\u{feff}";
        let count = |minor, text: String| at_nginx(minor, || certificates(&unmarked(text.as_bytes())).len());
        for (minor, start, joined) in [("1.18", 0, 1), ("1.24", 0, 1), ("1.25", 1, 2), ("1.30", 1, 2)] {
            assert_eq!(count(minor, format!("{mark}{CERT}")), start);
            assert_eq!(count(minor, format!("{CERT}{mark}{CERT}")), joined);
            assert_eq!(count(minor, format!("{CERT}\n{mark}{CERT}")), 1);
            assert_eq!(count(minor, format!("{mark}{mark}{CERT}")), 0);
            assert_eq!(count(minor, format!("text\n{mark}{CERT}")), 0);
        }
    }

    #[test]
    fn keys_read_as_openssl_words_them_per_minor() {
        assert_eq!(said("1.24", Kind::Key, CERT), Some("error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY".into()));
        assert_eq!(said("1.25", Kind::Key, "not a private key\n"), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into()));
        assert_eq!(said("1.28", Kind::Key, CERT), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into()));
        assert_eq!(said("1.28", Kind::Key, KEY), None);
        assert_eq!(said("1.24", Kind::Key, "-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----\n"), None);
        let broken = "-----BEGIN PRIVATE KEY-----\nMIIBszCBnAIBATANBgkqhkiG9w0BAQsFADA=\n-----END PRIVATE KEY-----\n";
        assert_eq!(said("1.24", Kind::Key, broken), Some(format!("{} error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib", at_nginx("1.24", || too_long_head("PKCS8_PRIV_KEY_INFO")))));
        assert_eq!(said("1.25", Kind::Key, &broken.replace("PRIVATE KEY", "EC PRIVATE KEY")), Some(at_nginx("1.25", || format!("{} {} {}", no_start_line(Kind::Key), too_long_head("EC_PRIVATEKEY"), too_long_head("PKCS8_PRIV_KEY_INFO")))));
    }

    const DSA_PKCS8_BROKEN: &str = "-----BEGIN PRIVATE KEY-----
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
pAQeBBx1uRWWZdmD43mWIEL2M00IGEuEUJUGoPzsSAsE
-----END PRIVATE KEY-----
";

    #[test]
    fn dsa_keys_with_broken_der_are_worded_per_minor() {
        let broken = "-----BEGIN DSA PRIVATE KEY-----\nMIIBszCBnAIBATANBgkqhkiG9w0BAQsFADA=\n-----END DSA PRIVATE KEY-----\n";
        assert_eq!(said("1.24", Kind::Key, broken), Some(at_nginx("1.24", || format!("{} error:0A07A00A:dsa routines:old_dsa_priv_decode:DSA lib {} error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib", too_long_head("DSA"), too_long_head("PKCS8_PRIV_KEY_INFO")))));
        assert_eq!(said("1.25", Kind::Key, broken), Some(at_nginx("1.25", || format!("{} {} error:0508000A:dsa routines::DSA lib {}", no_start_line(Kind::Key), too_long_head("DSA"), too_long_head("PKCS8_PRIV_KEY_INFO")))));
        assert_eq!(said("1.24", Kind::Key, DSA_PKCS8_BROKEN), Some("error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D06C03A:asn1 encoding routines:asn1_d2i_ex_primitive:nested asn1 error error:0A073068:dsa routines:dsa_priv_decode:decode error error:0606F091:digital envelope routines:EVP_PKCS82PKEY:private key decode error error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib".into()));
        assert_eq!(said("1.25", Kind::Key, DSA_PKCS8_BROKEN), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error error:05000068:dsa routines::decode error error:03000091:digital envelope routines::private key decode error".into()));
        assert_eq!(said("1.25", Kind::Key, &DSA_PKCS8_BROKEN.replace("pAQeBBx", "pAQeAhx")), None);
    }

    #[test]
    fn an_encrypted_key_with_broken_der_is_refused_per_minor() {
        let broken = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBszCBnAIBATANBgkqhkiG9w0BAQsFADA=\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert_eq!(said("1.24", Kind::Key, broken), Some(format!("{} error:0907B00D:PEM routines:PEM_read_bio_PrivateKey:ASN1 lib", at_nginx("1.24", || too_long_head("X509_SIG")))));
        assert_eq!(said("1.25", Kind::Key, broken), Some(at_nginx("1.25", || format!("{} {}", no_start_line(Kind::Key), too_long_head("X509_SIG")))));
    }

    #[test]
    fn chains_and_dhparams_refuse_broken_der() {
        let broken = "-----BEGIN CERTIFICATE-----\nMIIBszCBnAIBATANBgkqhkiG9w0BAQsFADA=\n-----END CERTIFICATE-----\n";
        assert_eq!(chain(format!("{CERT}{CERT}").as_bytes(), false), None);
        assert_eq!(at_nginx("1.25", || chain(format!("{CERT}{broken}").as_bytes(), false)), Some(at_nginx("1.25", too_long)));
        assert_eq!(at_nginx("1.24", || chain(format!("{CERT}junk\n-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n").as_bytes(), false)), Some(at_nginx("1.24", bad_base64)));
        assert_eq!(at_nginx("1.25", || dh_der(broken.replace("CERTIFICATE", "DH PARAMETERS").as_bytes())), Some(at_nginx("1.25", || format!("{} error:0488000D:PEM routines::ASN1 lib", too_long_head("DHparams")))));
    }

    const CRL: &str = "-----BEGIN X509 CRL-----\nMAMCAQE=\n-----END X509 CRL-----\n";
    const BROKEN_CRL: &str = "-----BEGIN X509 CRL-----\nMIIBszCBnAIBATANBgkqhkiG9w0BAQsFADA=\n-----END X509 CRL-----\n";

    fn ca(minor: &str, ca: Kind, text: &str) -> Option<String> {
        at_nginx(minor, || ca.ca_read("/c/ca.pem", text.as_bytes()))
    }

    #[test]
    fn ca_files_read_as_nginx_words_them_per_minor() {
        assert_eq!(ca("1.24", Kind::Trusted, "not a certificate\n"), Some("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)".into()));
        assert_eq!(ca("1.25", Kind::Client, KEY), Some("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: error:05800088:x509 certificate routines::no certificate or crl found)".into()));
        assert_eq!(ca("1.26", Kind::Trusted, CERT), None);
        let broken = "-----BEGIN CERTIFICATE-----\nMIIC!!!!not*base64\n-----END CERTIFICATE-----\n";
        assert_eq!(ca("1.24", Kind::Trusted, broken), Some("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib)".into()));
        assert_eq!(ca("1.25", Kind::Trusted, broken), Some("SSL_CTX_load_verify_locations(\"/c/ca.pem\") failed (SSL: error:04800064:PEM routines::bad base64 decode error:05880009:x509 certificate routines::PEM lib)".into()));
        assert_eq!(ca("1.27", Kind::Trusted, "not a certificate\n"), Some("cannot load certificate \"/c/ca.pem\": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE)".into()));
        assert_eq!(ca("1.28", Kind::Client, ""), Some("cannot load certificate \"/c/ca.pem\": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE)".into()));
        assert_eq!(ca("1.28", Kind::Client, CERT), None);
    }

    #[test]
    fn crls_read_as_nginx_words_them_per_minor() {
        assert_eq!(ca("1.24", Kind::Crl, "not a certificate revocation list\n"), Some("X509_LOOKUP_load_file(\"/c/ca.pem\") failed (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)".into()));
        assert_eq!(ca("1.25", Kind::Crl, ""), Some("X509_LOOKUP_load_file(\"/c/ca.pem\") failed (SSL: error:05800088:x509 certificate routines::no certificate or crl found)".into()));
        assert_eq!(ca("1.26", Kind::Crl, CERT), None);
        assert_eq!(ca("1.27", Kind::Crl, CERT), Some("cannot load CRL \"/c/ca.pem\": PEM_read_bio_X509_CRL() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: X509 CRL)".into()));
        assert_eq!(ca("1.28", Kind::Crl, CRL), None);
        assert_eq!(ca("1.24", Kind::Crl, BROKEN_CRL), Some("X509_LOOKUP_load_file(\"/c/ca.pem\") failed (SSL: error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509_CRL error:0907400D:PEM routines:PEM_X509_INFO_read_bio:ASN1 lib error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib)".into()));
        assert_eq!(ca("1.26", Kind::Crl, BROKEN_CRL), Some("X509_LOOKUP_load_file(\"/c/ca.pem\") failed (SSL: error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CRL error:0488000D:PEM routines::ASN1 lib error:05880009:x509 certificate routines::PEM lib)".into()));
        assert_eq!(ca("1.28", Kind::Crl, BROKEN_CRL), Some("cannot load CRL \"/c/ca.pem\": PEM_read_bio_X509_CRL() failed (SSL: error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CRL error:0488000D:PEM routines::ASN1 lib)".into()));
    }

    #[test]
    fn missing_ca_files_word_the_loader_per_minor() {
        assert_eq!(at_nginx("1.24", || Kind::Crl.ca_missing("/c/m.pem")), "X509_LOOKUP_load_file(\"/c/m.pem\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/m.pem','r') error:2006D080:BIO routines:BIO_new_file:no such file error:0B084002:x509 certificate routines:X509_load_cert_crl_file:system lib)");
        assert_eq!(at_nginx("1.25", || Kind::Client.ca_missing("/c/m.pem")), "SSL_CTX_load_verify_locations(\"/c/m.pem\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/m.pem, r) error:10000080:BIO routines::no such file error:05880002:x509 certificate routines::system lib)");
        assert_eq!(at_nginx("1.27", || Kind::Trusted.ca_missing("/c/m.pem")), "cannot load certificate \"/c/m.pem\": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/m.pem, r) error:10000080:BIO routines::no such file)");
        assert_eq!(at_nginx("1.28", || Kind::Crl.ca_missing("/c/m.pem")), "cannot load CRL \"/c/m.pem\": BIO_new_file() failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/m.pem, r) error:10000080:BIO routines::no such file)");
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

    #[test]
    fn keys_with_broken_base64_are_refused_per_openssl() {
        let broken = "-----BEGIN PRIVATE KEY-----\nMIGH!!!!not*base64\n-----END PRIVATE KEY-----\n";
        assert_eq!(said("1.24", Kind::Key, broken), Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode".into()));
        assert_eq!(said("1.25", Kind::Key, broken), Some("error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM".into()));
    }

    #[test]
    fn engine_keys_need_an_engine_id_and_a_key_id() {
        for minor in ["1.18", "1.31"] {
            assert_eq!(at_nginx(minor, || engine_key("engine:pkcs11", &Given(HashMap::new()))).unwrap_err(), "cannot load certificate key \"engine:pkcs11\": invalid syntax");
        }
        let present = Given(HashMap::from([(PathBuf::from(format!("/usr/lib/{}-linux-gnu/engines-3/pkcs11.so", std::env::consts::ARCH)), Vec::new())]));
        assert_eq!(at_nginx("1.31", || engine_key("engine:pkcs11:id_00", &present)), Ok(true));
        assert_eq!(at_nginx("1.24", || engine_key("engine:nosuchengine:key0", &Given(HashMap::new()))).unwrap_err().replace(std::env::consts::ARCH, "x86_64"), "cannot load certificate key \"engine:nosuchengine\": ENGINE_by_id() failed (SSL: error:25066067:DSO support routines:dlfcn_load:could not load the shared library:filename(/usr/lib/x86_64-linux-gnu/engines-1.1/nosuchengine.so): /usr/lib/x86_64-linux-gnu/engines-1.1/nosuchengine.so: cannot open shared object file: No such file or directory error:25070067:DSO support routines:DSO_load:could not load the shared library error:260B6084:engine routines:dynamic_load:dso not found error:2606A074:engine routines:ENGINE_by_id:no such engine:id=nosuchengine)");
        assert_eq!(at_nginx("1.26", || engine_key("engine:nosuchengine:key0", &Given(HashMap::new()))).unwrap_err().replace(std::env::consts::ARCH, "x86_64"), "cannot load certificate key \"engine:nosuchengine\": ENGINE_by_id() failed (SSL: error:12800067:DSO support routines::could not load the shared library:filename(/usr/lib/x86_64-linux-gnu/engines-3/nosuchengine.so): /usr/lib/x86_64-linux-gnu/engines-3/nosuchengine.so: cannot open shared object file: No such file or directory error:12800067:DSO support routines::could not load the shared library error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id=nosuchengine)");
        assert_eq!(at_nginx("1.27", || engine_key("engine:nosuchengine:key0", &Given(HashMap::new()))).unwrap_err().replace(std::env::consts::ARCH, "x86_64"), "cannot load certificate key \"engine:nosuchengine:key0\": ENGINE_by_id() failed (SSL: error:12800067:DSO support routines::could not load the shared library:filename(/usr/lib/x86_64-linux-gnu/engines-3/nosuchengine.so): /usr/lib/x86_64-linux-gnu/engines-3/nosuchengine.so: cannot open shared object file: No such file or directory error:12800067:DSO support routines::could not load the shared library error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id=nosuchengine)");
        assert_eq!(at_nginx("1.24", || engine_key("engine::k", &Given(HashMap::new()))).unwrap_err(), "cannot load certificate key \"engine:\": ENGINE_by_id() failed (SSL: error:2606A074:engine routines:ENGINE_by_id:no such engine:id=)");
        assert_eq!(at_nginx("1.26", || engine_key("engine::k", &Given(HashMap::new()))).unwrap_err(), "cannot load certificate key \"engine:\": ENGINE_by_id() failed (SSL: error:13000074:engine routines::no such engine:id=)");
        assert_eq!(at_nginx("1.27", || engine_key("engine::k", &Given(HashMap::new()))).unwrap_err(), "cannot load certificate key \"engine::k\": ENGINE_by_id() failed (SSL: error:13000074:engine routines::no such engine:id=)");
    }

    #[test]
    fn store_keys_with_a_scheme_but_file_have_no_loader() {
        let files = Given(HashMap::new());
        let pkcs11 = Given(HashMap::from([(PathBuf::from(format!("/usr/lib/{}-linux-gnu/ossl-modules/pkcs11.so", std::env::consts::ARCH)), Vec::new())]));
        assert_eq!(store_key("store:pkcs11:object=k", &pkcs11), Ok(true));
        assert_eq!(store_key("store:nosuch:key0", &files).unwrap_err(), "cannot load certificate key \"store:nosuch:key0\": OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(nosuch:key0) error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme (nosuch : 0), Properties (<null>))");
        assert_eq!(store_key("store:pkcs11://k", &files).unwrap_err(), "cannot load certificate key \"store:pkcs11://k\": OSSL_STORE_open() failed (SSL: error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme (pkcs11 : 0), Properties (<null>))");
        assert_eq!(store_key("store:FILE:/c/k.pem", &files), Ok(true));
    }

    #[test]
    fn store_file_keys_need_the_file_and_a_key_in_it() {
        let files = Given([(PathBuf::from("/c/k.pem"), KEY.as_bytes().to_vec()), (PathBuf::from("/c/c.pem"), CERT.as_bytes().to_vec())].into_iter().collect());
        assert_eq!(store_key("store:file:/c/k.pem", &files), Ok(true));
        assert_eq!(store_key("store:/c/k.pem", &files), Ok(true));
        assert_eq!(store_key("store:file:/c/c.pem", &files).unwrap_err(), "cannot load certificate key \"store:file:/c/c.pem\": OSSL_STORE_load() failed");
        let ssh = Given([(PathBuf::from("/c/s.pem"), KEY.replace("PRIVATE KEY", "OPENSSH PRIVATE KEY").into_bytes())].into_iter().collect());
        assert!(store_key("store:file:/c/s.pem", &ssh).unwrap_err().starts_with("cannot load certificate key \"store:file:/c/s.pem\": OSSL_STORE_load() failed"));
        assert_eq!(store_key("store:file:/c/none.pem", &files).unwrap_err(), "cannot load certificate key \"store:file:/c/none.pem\": OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(file:/c/none.pem) error:80000002:system library::No such file or directory:calling stat(/c/none.pem))");
    }

    #[test]
    fn store_names_before_1_29_are_plain_files() {
        let files = Given([(PathBuf::from("/c/k.pem"), KEY.as_bytes().to_vec())].into_iter().collect());
        let load = Load { prefix: PathBuf::new(), module: "", files: vec![(Kind::Key, PathBuf::from("store:file:/c/k.pem"), "t.conf:3".into())], passwords: None, stapling: None };
        assert_eq!(at_nginx("1.29", || load.check(&files, &Literals, &mut Vec::new())), Ok(Vec::new()));
        assert!(at_nginx("1.28", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err().starts_with("cannot load certificate key \"store:file:/c/k.pem\": BIO_new_file() failed"));
    }

    fn read_at(minor: &str, kind: Kind, data: Option<&[u8]>) -> Result<bool, String> {
        let files = Given(data.map(|d| (PathBuf::from("/c/f"), d.to_vec())).into_iter().collect());
        crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || super::read(kind, Path::new("/c/f"), "t.conf:3", &files))
    }

    #[test]
    fn a_stapling_file_that_is_not_an_ocsp_response_is_refused() {
        let at = |minor, data: &[u8]| read_at(minor, Kind::Stapling, Some(data)).unwrap_err();
        assert_eq!(at("1.18", b""), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long)");
        assert_eq!(at("1.31", b""), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed");
        assert_eq!(at("1.30", b""), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:0680008E:asn1 encoding routines::not enough data)");
        assert_eq!(at("1.18", b"not an OCSP response\n"), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:0D06B08E:asn1 encoding routines:asn1_d2i_read_bio:not enough data)");
        assert_eq!(at("1.31", b"not an OCSP response\n"), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:0680008E:asn1 encoding routines::not enough data)");
        assert_eq!(at("1.24", &[0x04, 0x00]), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=OCSP_RESPONSE)");
        assert_eq!(at("1.25", &[0x04, 0x00]), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error:Type=OCSP_RESPONSE)");
        assert_eq!(at("1.31", &[0x30, 0x00]), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:06800079:asn1 encoding routines::field missing:Field=responseStatus, Type=OCSP_RESPONSE)");
        assert_eq!(at("1.18", &[0x30, 0x03, 0x02, 0x01, 0x01]), "d2i_OCSP_RESPONSE_bio(\"/c/f\") failed (SSL: error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D06C03A:asn1 encoding routines:asn1_d2i_ex_primitive:nested asn1 error error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=responseStatus, Type=OCSP_RESPONSE)");
        assert_eq!(read_at("1.31", Kind::Stapling, Some(&[0x30, 0x03, 0x0a, 0x01, 0x01])), Ok(true));
    }

    #[test]
    fn a_missing_file_is_refused_with_the_words_of_each_openssl() {
        for minor in ["1.18", "1.31"] {
            assert_eq!(read_at(minor, Kind::Password, None).unwrap_err(), "open() \"/c/f\" failed (2: No such file or directory) in t.conf:3");
            assert_eq!(read_at(minor, Kind::TicketKey, None).unwrap_err(), "open() \"/c/f\" failed (2: No such file or directory) in t.conf:3");
        }
        assert_eq!(read_at("1.24", Kind::Dhparam, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/f','r') error:2006D080:BIO routines:BIO_new_file:no such file)");
        assert_eq!(read_at("1.25", Kind::Dhparam, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/f, r) error:10000080:BIO routines::no such file)");
        assert_eq!(read_at("1.18", Kind::Stapling, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/f','rb') error:2006D080:BIO routines:BIO_new_file:no such file)");
        assert_eq!(read_at("1.31", Kind::Stapling, None).unwrap_err(), "BIO_new_file(\"/c/f\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/f, rb) error:10000080:BIO routines::no such file)");
    }

    #[test]
    fn a_missing_conf_command_certificate_words_ssl_conf_cmd_per_minor() {
        let files = Given(HashMap::new());
        let load = Load { prefix: PathBuf::new(), module: "", files: vec![(Kind::ConfCertificate, PathBuf::from("/c/c.pem"), "t.conf:3".into())], passwords: None, stapling: None };
        assert_eq!(at_nginx("1.24", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), "SSL_CONF_cmd(\"Certificate\", \"/c/c.pem\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/c.pem','r') error:20074002:BIO routines:file_ctrl:system lib error:140DC002:SSL routines:use_certificate_chain_file:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value:cmd=Certificate, value=/c/c.pem)");
        assert_eq!(at_nginx("1.25", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), "SSL_CONF_cmd(\"Certificate\", \"/c/c.pem\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/c.pem, r) error:10080002:BIO routines::system lib error:0A080002:SSL routines::system lib error:0A000180:SSL routines::bad value:cmd=Certificate, value=/c/c.pem)");
    }

    #[test]
    fn a_missing_conf_command_private_key_words_ssl_conf_cmd_per_minor() {
        let files = Given(HashMap::new());
        let load = Load { prefix: PathBuf::new(), module: "", files: vec![(Kind::ConfPrivateKey, PathBuf::from("/c/k.pem"), "t.conf:3".into())], passwords: None, stapling: None };
        assert_eq!(at_nginx("1.24", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), "SSL_CONF_cmd(\"PrivateKey\", \"/c/k.pem\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/k.pem','r') error:20074002:BIO routines:file_ctrl:system lib error:140B0002:SSL routines:SSL_CTX_use_PrivateKey_file:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value:cmd=PrivateKey, value=/c/k.pem)");
        assert_eq!(at_nginx("1.25", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), "SSL_CONF_cmd(\"PrivateKey\", \"/c/k.pem\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/k.pem, r) error:10080002:BIO routines::system lib error:0A080002:SSL routines::system lib error:0A000180:SSL routines::bad value:cmd=PrivateKey, value=/c/k.pem)");
    }

    #[test]
    fn a_missing_conf_command_chain_ca_file_words_ssl_conf_cmd_per_minor() {
        let files = Given(HashMap::new());
        let load = Load { prefix: PathBuf::new(), module: "", files: vec![(Kind::ConfCaFile("ChainCAFile"), PathBuf::from("/c/ca.pem"), "t.conf:3".into())], passwords: None, stapling: None };
        let tail = ":cmd=ChainCAFile, value=/c/ca.pem)";
        assert_eq!(at_nginx("1.24", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), format!("SSL_CONF_cmd(\"ChainCAFile\", \"/c/ca.pem\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/ca.pem','r') error:2006D080:BIO routines:BIO_new_file:no such file error:0B084002:x509 certificate routines:X509_load_cert_crl_file:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value{tail}"));
        assert_eq!(at_nginx("1.27", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), format!("SSL_CONF_cmd(\"ChainCAFile\", \"/c/ca.pem\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/ca.pem, r) error:10000080:BIO routines::no such file error:05880002:x509 certificate routines::system lib error:0A000180:SSL routines::bad value{tail}"));
        assert_eq!(at_nginx("1.28", || load.check(&files, &Literals, &mut Vec::new())).unwrap_err(), format!("SSL_CONF_cmd(\"ChainCAFile\", \"/c/ca.pem\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/ca.pem, r) error:10000080:BIO routines::no such file error:05880020:x509 certificate routines::BIO lib error:0A000180:SSL routines::bad value{tail}"));
        let given = Given(HashMap::from([(PathBuf::from("/c/ca.pem"), b"x".to_vec())]));
        assert!(load.check(&given, &Literals, &mut Vec::new()).unwrap_err().contains("no certificate or crl found error:0A000180:SSL routines::bad value:cmd=ChainCAFile, value=/c/ca.pem)"));
    }

    #[test]
    fn conf_command_ca_files_are_read_as_nginx_reads_them() {
        let at = |minor: &str, command: &'static str, bytes: Option<&str>| {
            let files = Given(bytes.map(|b| (PathBuf::from("/c/ca.pem"), b.as_bytes().to_vec())).into_iter().collect());
            let load = Load { prefix: PathBuf::new(), module: "", files: vec![(Kind::ConfCaFile(command), PathBuf::from("/c/ca.pem"), "t.conf:3".into())], passwords: None, stapling: None };
            at_nginx(minor, || load.check(&files, &Literals, &mut Vec::new())).map(|unread| unread.len())
        };
        let cut = format!("{CERT}-----BEGIN CERTIFICATE-----\nMAMC\n");
        for minor in ["1.19", "1.24", "1.27", "1.31"] {
            for command in ["ChainCAFile", "VerifyCAFile", "RequestCAFile", "ClientCAFile"] {
                assert_eq!(at(minor, command, Some(CERT)), Ok(0), "{minor} {command}");
                assert!(at(minor, command, None).unwrap_err().ends_with(&format!("bad value:cmd={command}, value=/c/ca.pem)")), "{minor} {command}");
                for bad in ["", KEY, &cut] { assert_eq!(at(minor, command, Some(bad)).is_ok(), command.starts_with("Request") || command.starts_with("Client"), "{minor} {command} {bad}") }
            }
        }
        assert_eq!(at("1.24", "RequestCAFile", None).unwrap_err(), "SSL_CONF_cmd(\"RequestCAFile\", \"/c/ca.pem\") failed (SSL: error:02001002:system library:fopen:No such file or directory:fopen('/c/ca.pem','r') error:20074002:BIO routines:file_ctrl:system lib error:1414E180:SSL routines:SSL_CONF_cmd:bad value:cmd=RequestCAFile, value=/c/ca.pem)");
        assert_eq!(at("1.31", "ClientCAFile", None).unwrap_err(), "SSL_CONF_cmd(\"ClientCAFile\", \"/c/ca.pem\") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(/c/ca.pem, r) error:10080002:BIO routines::system lib error:0A000180:SSL routines::bad value:cmd=ClientCAFile, value=/c/ca.pem)");
        assert_eq!(at("1.31", "VerifyCAFile", Some(&cut)).unwrap_err(), "SSL_CONF_cmd(\"VerifyCAFile\", \"/c/ca.pem\") failed (SSL: error:04800066:PEM routines::bad end line error:05880009:x509 certificate routines::PEM lib error:0A000180:SSL routines::bad value:cmd=VerifyCAFile, value=/c/ca.pem)");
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
        assert_eq!(read_at("1.24", Kind::Dhparam, Some(b"-----BEGIN CERTIFICATE-----\n")).unwrap_err(), "PEM_read_bio_DHparams(\"/c/f\") failed (SSL: error:0908F066:PEM routines:get_header_and_data:bad end line)");
        assert_eq!(read_at("1.25", Kind::Dhparam, Some(b"")).unwrap_err(), "PEM_read_bio_DHparams(\"/c/f\") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)");
        assert!(read_at("1.31", Kind::Dhparam, Some(b"-----BEGIN DH PARAMETERS-----\nMAA=\n-----END DH PARAMETERS-----\n")).unwrap());
    }

    struct Directories;

    impl Files for Directories {
        fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> {
            Err::<(Vec<u8>, ()), _>("directory".to_string())
        }

        fn bytes(&self, _: &Path, _: Option<u64>) -> Result<Vec<u8>, Unread> {
            Err(Unread::Read(21, "Is a directory".into()))
        }

        fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> {
            None
        }
    }

    fn directory_at(minor: &str, kind: Kind) -> String {
        let load = Load { prefix: PathBuf::new(), module: "", files: vec![(kind, PathBuf::from("/c/d"), "t.conf:3".into())], passwords: None, stapling: None };
        at_nginx(minor, || load.check(&Directories, &Literals, &mut Vec::new())).unwrap_err()
    }

    #[test]
    fn a_directory_is_refused_with_the_words_of_each_minor() {
        let old = [
            (Kind::Certificate, "cannot load certificate \"/c/d\": PEM_read_bio_X509_AUX() failed (SSL: error:0909006C:PEM routines:get_name:no start line:Expecting: TRUSTED CERTIFICATE)"),
            (Kind::Key, "cannot load certificate key \"/c/d\": PEM_read_bio_PrivateKey() failed (SSL: error:0909006C:PEM routines:get_name:no start line:Expecting: ANY PRIVATE KEY)"),
            (Kind::Password, "read() \"/c/d\" failed (21: Is a directory) in t.conf:3"),
            (Kind::Dhparam, "PEM_read_bio_DHparams(\"/c/d\") failed (SSL: error:0909006C:PEM routines:get_name:no start line:Expecting: DH PARAMETERS)"),
            (Kind::Trusted, "SSL_CTX_load_verify_locations(\"/c/d\") failed (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)"),
            (Kind::Client, "SSL_CTX_load_verify_locations(\"/c/d\") failed (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)"),
            (Kind::Crl, "X509_LOOKUP_load_file(\"/c/d\") failed (SSL: error:0B084088:x509 certificate routines:X509_load_cert_crl_file:no certificate or crl found)"),
            (Kind::TicketKey, "\"/c/d\" must be 48 or 80 bytes in t.conf:3"),
            (Kind::Stapling, "d2i_OCSP_RESPONSE_bio(\"/c/d\") failed (SSL: error:0200B015:system library:fread:Is a directory error:20082002:BIO routines:file_read:system lib error:0D06B08E:asn1 encoding routines:asn1_d2i_read_bio:not enough data)"),
        ];
        let new = [
            (Kind::Certificate, "cannot load certificate \"/c/d\": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE)"),
            (Kind::Key, "cannot load certificate key \"/c/d\": PEM_read_bio_PrivateKey() failed (SSL: error:1E08010C:DECODER routines::unsupported:No supported data to decode. Input type: PEM)"),
            (Kind::Password, "read() \"/c/d\" failed (21: Is a directory) in t.conf:3"),
            (Kind::Dhparam, "PEM_read_bio_DHparams(\"/c/d\") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)"),
            (Kind::Trusted, "cannot load certificate \"/c/d\": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE)"),
            (Kind::Client, "cannot load certificate \"/c/d\": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE)"),
            (Kind::Crl, "cannot load CRL \"/c/d\": PEM_read_bio_X509_CRL() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: X509 CRL)"),
            (Kind::TicketKey, "\"/c/d\" must be 48 or 80 bytes in t.conf:3"),
            (Kind::Stapling, "d2i_OCSP_RESPONSE_bio(\"/c/d\") failed (SSL: error:80000015:system library::Is a directory:calling fread() error:10080002:BIO routines::system lib error:0680008E:asn1 encoding routines::not enough data)"),
        ];
        for minor in ["1.18", "1.24"] {
            for (kind, said) in old { assert_eq!(directory_at(minor, kind), said, "{minor} {kind:?}") }
        }
        for minor in ["1.27", "1.31"] {
            for (kind, said) in new { assert_eq!(directory_at(minor, kind), said, "{minor} {kind:?}") }
        }
        assert_eq!(directory_at("1.25", Kind::Crl), "X509_LOOKUP_load_file(\"/c/d\") failed (SSL: error:05800088:x509 certificate routines::no certificate or crl found)");
        assert_eq!(directory_at("1.25", Kind::Stapling), new[8].1);
    }

    #[test]
    fn an_empty_dhparam_file_has_no_start_line_at_every_minor() {
        for minor in ["1.18", "1.19", "1.20", "1.21", "1.22", "1.23", "1.24"] {
            assert_eq!(read_at(minor, Kind::Dhparam, Some(b"")).unwrap_err(), "PEM_read_bio_DHparams(\"/c/f\") failed (SSL: error:0909006C:PEM routines:get_name:no start line:Expecting: DH PARAMETERS)");
        }
        for minor in ["1.25", "1.26", "1.27", "1.28", "1.29", "1.30", "1.31"] {
            assert_eq!(read_at(minor, Kind::Dhparam, Some(b"")).unwrap_err(), "PEM_read_bio_DHparams(\"/c/f\") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)");
        }
    }

    const LATER: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        ("CERTIFICATE", "MIIC!!!!not*base64", Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode"), Some("error:04800064:PEM routines::bad base64 decode")),
        ("CERTIFICATE", "MAMCAQE", Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode"), Some("error:04800064:PEM routines::bad base64 decode")),
        ("CERTIFICATE", "MIIDCTCCAfGgAwIBAgIUZZ0DpG0iuYysS+aQI4xcLNXgZ8kwDQYJKoZIhvcNAQELAA==BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyODAxNTI1MFoXDTM1MDMxNjAxNTI1MFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv2HqdF4TiYJSpW778pIS6gr/EkvYjy8aUTPJUwSyUciPD4rSDiRV8D82xd+xukYrDXjMrlXs3b8hbfLYXOZXNk9GHZTYbNoWub3BLKei6weIkqvnI/kLMPDSPO4nZscysxRX33mHSMrOkgh9WYolq2+Q8TT3x9BI82mDXj+sylDbigHKLHBcnUvQuX4BWJZec8sDOQQ+P9VzkBrjRIISzAz/QZL55/Gz/YG8dF1eEF7OtB3xVT335EOQafI5P3UIePqrC3N6fP+ULZpOMYzKtkJBtYyT5+wxeW5XvZ9gyat4neLQblXU1FpfICk4+vWiaBfzqQe62HZyTW3VjFw6LQIDAQABo1MwUTAdBgNVHQ4EFgQU1oimO4RCO3/LK95lE0IA/KZ0fGswHwYDVR0jBBgwFoAU1oimO4RCO3/LK95lE0IA/KZ0fGswDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAKHykhKGsBCzWE/0Tp2HBYOii0RNWCOAo9nrrJasJozXqzTVtbyMywkZuoPAisnIEZooqXYFzK1SgvPrKesJym0fQBS04n2nYFMCptijqawC1RRk3l0eeoS55u3AJCV6VNLcituvP1NCkNJHpq7jFhMP6MfVuSpF+snlZx1WPl2fyB85qC/08D74RHHkh/dT2WGjUrtK4z9rKS59lmQOO2itfPtuGoUNb/U1OcUQSfTGis4j7EmT8HrjZPGNmZp5lFplV5uJB7NpxQCXeqfC506mrylCIeijttEmZa0F1uslnkGn27aubjOSafdXt2FkzHhNDazB0qvMr+hqgeuWoww==", Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode"), Some("error:04800064:PEM routines::bad base64 decode")),
        ("CERTIFICATE", "MAMCAQE==", Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode"), Some("error:04800064:PEM routines::bad base64 decode")),
        ("CERTIFICATE", "", Some(""), Some("")),
        ("CERTIFICATE", "dGhpcyBpcyBub3QgYSBjZXJ0aWZpY2F0ZSBhdCBhbGw=", Some("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509"), Some("error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509")),
        ("CERTIFICATE", "MA==", Some("error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509"), Some("error:0680007B:asn1 encoding routines::header too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509")),
        ("CERTIFICATE", "MIIB", Some("error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509"), Some("error:0680007B:asn1 encoding routines::header too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509")),
        ("CERTIFICATE", "AgEB", Some("error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509"), Some("error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509")),
        ("CERTIFICATE", "MAA=", Some("error:0D078079:asn1 encoding routines:asn1_item_embed_d2i:field missing:Field=cert_info, Type=X509"), Some("error:06800079:asn1 encoding routines::field missing:Field=cert_info, Type=X509")),
        ("CERTIFICATE", "MIAAAA==", Some("error:0D078079:asn1 encoding routines:asn1_item_embed_d2i:field missing:Field=cert_info, Type=X509"), Some("error:06800079:asn1 encoding routines::field missing:Field=cert_info, Type=X509")),
        ("CERTIFICATE", "MAMCAQE=", Some("error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509_CINF error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=cert_info, Type=X509"), Some("error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CINF error:0688010A:asn1 encoding routines::nested asn1 error:Field=cert_info, Type=X509")),
        ("CERTIFICATE", "MAEw", Some("error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509_CINF error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=cert_info, Type=X509"), Some("error:0680007B:asn1 encoding routines::header too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CINF error:0688010A:asn1 encoding routines::nested asn1 error:Field=cert_info, Type=X509")),
        ("CERTIFICATE", "MAIwBQ==", Some("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509_CINF error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=cert_info, Type=X509"), Some("error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CINF error:0688010A:asn1 encoding routines::nested asn1 error:Field=cert_info, Type=X509")),
        ("CERTIFICATE", "MAIwAA==", Some("error:0D078079:asn1 encoding routines:asn1_item_embed_d2i:field missing:Field=serialNumber, Type=X509_CINF error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=cert_info, Type=X509"), Some("error:06800079:asn1 encoding routines::field missing:Field=serialNumber, Type=X509_CINF error:0688010A:asn1 encoding routines::nested asn1 error:Field=cert_info, Type=X509")),
        ("X509 CERTIFICATE", "aGVsbG8gd29ybGQ=", Some("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509"), Some("error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509")),
        ("TRUSTED CERTIFICATE", "MIIC!!!!", Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode"), Some("error:04800064:PEM routines::bad base64 decode")),
        ("TRUSTED CERTIFICATE", "aGVsbG8gd29ybGQ=", Some("error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=X509"), Some("error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509")),
        ("PRIVATE KEY", "MIIC!!!!", Some("error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode"), Some("error:04800064:PEM routines::bad base64 decode")),
        ("PRIVATE KEY", "", Some(""), Some("")),
        ("OTHER", "aGVsbG8gd29ybGQ=", None, None),
    ];

    fn loaded(minor: &str, kind: Kind, text: &str) -> Result<(), String> {
        let files = Given(HashMap::from([(PathBuf::from("/c/f"), text.as_bytes().to_vec())]));
        let load = Load { prefix: "/p".into(), module: "", files: vec![(kind, "/c/f".into(), "t.conf:3".into())], passwords: None, stapling: None };
        at_nginx(minor, || load.check(&files, &Literals, &mut Vec::new())).map(|_| ())
    }

    fn refusal(minor: &str, kind: Kind, queue: &str) -> String {
        let der = queue.contains("asn1 encoding");
        let new = !matches!(minor, "1.18" | "1.24");
        let lookup = kind != Kind::Certificate && matches!(minor, "1.18" | "1.24" | "1.25" | "1.26");
        let tail = match (new, lookup) {
            (true, _) => "error:0488000D:PEM routines::ASN1 lib",
            (false, true) => "error:0907400D:PEM routines:PEM_X509_INFO_read_bio:ASN1 lib",
            (false, false) => "error:0906700D:PEM routines:PEM_ASN1_read_bio:ASN1 lib",
        };
        let lib = if new { "error:05880009:x509 certificate routines::PEM lib" } else { "error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib" };
        let said: Vec<&str> = [(queue, !queue.is_empty()), (tail, der), (lib, lookup)].into_iter().filter(|(_, given)| *given).map(|(e, _)| e).collect();
        let said = if said.is_empty() { String::new() } else { format!(" (SSL: {})", said.join(" ")) };
        match kind {
            _ if lookup => format!("SSL_CTX_load_verify_locations(\"/c/f\") failed{said}"),
            Kind::Certificate => format!("cannot load certificate \"/c/f\": PEM_read_bio_X509() failed{said}"),
            _ => format!("cannot load certificate \"/c/f\": PEM_read_bio_X509_AUX() failed{said}"),
        }
    }

    #[test]
    fn a_broken_later_certificate_is_refused_as_by_each_nginx() {
        for (name, body, old, new) in LATER {
            let block = format!("-----BEGIN {name}-----\n{body}\n-----END {name}-----\n");
            for minor in ["1.18", "1.24", "1.25", "1.26", "1.27", "1.30", "1.31"] {
                for kind in [Kind::Certificate, Kind::Client, Kind::Trusted] {
                    let queue = if matches!(minor, "1.18" | "1.24") { old } else { new };
                    let passed = kind == Kind::Certificate && *name == "TRUSTED CERTIFICATE" && body.ends_with('=');
                    let expected = queue.filter(|_| !passed).map_or(Ok(()), |e| Err(refusal(minor, kind, e)));
                    for text in [format!("{CERT}{block}"), format!("{CERT}{CERT}{block}"), format!("{CERT}{block}{CERT}")] {
                        assert_eq!(loaded(minor, kind, &text), expected, "{minor} {kind:?} {name} {body}");
                    }
                }
            }
        }
    }

    #[test]
    fn bytes_after_a_later_certificate_are_read_as_trust_settings_where_nginx_does() {
        let too_long = "error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CERT_AUX";
        let header = "error:0680007B:asn1 encoding routines::header too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CERT_AUX";
        let tag = "error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error:Type=X509_CERT_AUX";
        for (body, e) in [("MAUwAwIBAXh4", Some(too_long)), ("MAUwAwIBAQo=", Some(header)), ("MAUwAwIBAQIBAQ==", Some(tag)), ("MAUwAwIBATAA", None)] {
            let text = format!("{CERT}-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
            for minor in ["1.18", "1.24", "1.25", "1.26", "1.27", "1.30", "1.31"] {
                assert_eq!(loaded(minor, Kind::Certificate, &text), Ok(()), "{minor} {body}");
                let read = matches!(minor, "1.27" | "1.30" | "1.31");
                for kind in [Kind::Client, Kind::Trusted] {
                    assert_eq!(loaded(minor, kind, &text), e.filter(|_| read).map_or(Ok(()), |e| Err(refusal(minor, kind, e))), "{minor} {body}");
                }
            }
        }
    }

    const LATER_CRL: &[(&str, &str, &str, Option<&str>)] = &[
        ("X509 CRL", "MIIC!!!!not*base64", "base64", Some("base64")),
        ("X509 CRL", "MAMCAQE", "base64", Some("base64")),
        ("X509 CRL", "", "", Some("")),
        ("X509 CRL", "dGhpcyBpcyBub3QgYSBjZXJ0aWZpY2F0ZSBhdCBhbGw=", "long X509_CRL", Some("long X509_CRL")),
        ("X509 CRL", "MA==", "header X509_CRL", Some("header X509_CRL")),
        ("X509 CRL", "MIIB", "header X509_CRL", Some("header X509_CRL")),
        ("X509 CRL", "AgEB", "tag X509_CRL", Some("tag X509_CRL")),
        ("X509 CRL", "MAA=", "missing crl, Type=X509_CRL", Some("missing crl, Type=X509_CRL")),
        ("X509 CRL", "MIAAAA==", "missing crl, Type=X509_CRL", Some("missing crl, Type=X509_CRL")),
        ("X509 CRL", "MAMCAQE=", "tag X509_CRL_INFO", Some("tag X509_CRL_INFO")),
        ("X509 CRL", "MAEw", "header X509_CRL_INFO", Some("header X509_CRL_INFO")),
        ("X509 CRL", "MAIwBQ==", "long X509_CRL_INFO", Some("long X509_CRL_INFO")),
        ("X509 CRL", "MAIwAA==", "missing sig_alg, Type=X509_CRL_INFO", Some("missing sig_alg, Type=X509_CRL_INFO")),
        ("CERTIFICATE", "MIIC!!!!", "base64", Some("base64")),
        ("CERTIFICATE", "", "", Some("")),
        ("CERTIFICATE", "aGVsbG8gd29ybGQ=", "long X509", None),
        ("CERTIFICATE", "MAA=", "missing cert_info, Type=X509", None),
        ("PRIVATE KEY", "MIIC!!!!", "base64", Some("base64")),
        ("PRIVATE KEY", "", "", Some("")),
    ];

    fn crl_refusal(minor: &str, said: &str) -> String {
        let new = !matches!(minor, "1.18" | "1.24");
        let lookup = matches!(minor, "1.18" | "1.24" | "1.25" | "1.26");
        let (what, of) = said.split_once(' ').unwrap_or((said, ""));
        let head = match (what, new) {
            ("base64", false) => "error:09091064:PEM routines:PEM_read_bio_ex:bad base64 decode",
            ("base64", true) => "error:04800064:PEM routines::bad base64 decode",
            ("long", false) => "error:0D07209B:asn1 encoding routines:ASN1_get_object:too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=",
            ("long", true) => "error:0680009B:asn1 encoding routines::too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=",
            ("header", false) => "error:0D07207B:asn1 encoding routines:ASN1_get_object:header too long error:0D068066:asn1 encoding routines:asn1_check_tlen:bad object header error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=",
            ("header", true) => "error:0680007B:asn1 encoding routines::header too long error:06800066:asn1 encoding routines::bad object header error:0688010A:asn1 encoding routines::nested asn1 error:Type=",
            ("tag", false) => "error:0D0680A8:asn1 encoding routines:asn1_check_tlen:wrong tag error:0D07803A:asn1 encoding routines:asn1_item_embed_d2i:nested asn1 error:Type=",
            ("tag", true) => "error:068000A8:asn1 encoding routines::wrong tag error:0688010A:asn1 encoding routines::nested asn1 error:Type=",
            ("missing", false) => "error:0D078079:asn1 encoding routines:asn1_item_embed_d2i:field missing:Field=",
            ("missing", true) => "error:06800079:asn1 encoding routines::field missing:Field=",
            _ => "",
        };
        let mut queue = Vec::new();
        if !head.is_empty() { queue.push(format!("{head}{of}")) }
        if of.ends_with("X509_CRL_INFO") { queue.push(if new { "error:0688010A:asn1 encoding routines::nested asn1 error:Field=crl, Type=X509_CRL" } else { "error:0D08303A:asn1 encoding routines:asn1_template_noexp_d2i:nested asn1 error:Field=crl, Type=X509_CRL" }.into()) }
        if !of.is_empty() { queue.push(if new { "error:0488000D:PEM routines::ASN1 lib" } else { "error:0907400D:PEM routines:PEM_X509_INFO_read_bio:ASN1 lib" }.into()) }
        if lookup { queue.push(if new { "error:05880009:x509 certificate routines::PEM lib" } else { "error:0B084009:x509 certificate routines:X509_load_cert_crl_file:PEM lib" }.into()) }
        let queue = if queue.is_empty() { String::new() } else { format!(" (SSL: {})", queue.join(" ")) };
        if lookup { format!("X509_LOOKUP_load_file(\"/c/f\") failed{queue}") } else { format!("cannot load CRL \"/c/f\": PEM_read_bio_X509_CRL() failed{queue}") }
    }

    #[test]
    fn a_broken_later_crl_is_refused_as_by_each_nginx() {
        let good = "-----BEGIN X509 CRL-----\nMAUwAwIBAQ==\n-----END X509 CRL-----\n";
        for minor in ["1.18", "1.24", "1.25", "1.26", "1.27", "1.30", "1.31"] {
            for text in [format!("{good}{good}"), format!("{good}{CERT}"), format!("{good}{CERT}{good}")] {
                assert_eq!(loaded(minor, Kind::Crl, &text), Ok(()), "{minor}");
            }
            for (name, body, lookup, own) in LATER_CRL {
                let block = format!("-----BEGIN {name}-----\n{body}\n-----END {name}-----\n");
                let said = if matches!(minor, "1.27" | "1.30" | "1.31") { *own } else { Some(*lookup) };
                let expected = said.map_or(Ok(()), |e| Err(crl_refusal(minor, e)));
                for text in [format!("{good}{block}"), format!("{good}{CERT}{block}"), format!("{good}{block}{good}")] {
                    assert_eq!(loaded(minor, Kind::Crl, &text), expected, "{minor} {name} {body}");
                }
            }
        }
    }
}
