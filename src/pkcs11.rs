use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::{AuthPin, Ulong};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::{SignatureAlgorithm, SignatureScheme};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TokenDesc {
    pub slot: u64,
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub initialized: bool,
    pub user_pin_set: bool,
    pub login_required: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TokenMatch {
    pub slot: Option<u64>,
    pub label: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
}

impl TokenMatch {
    fn has_token_fields(&self) -> bool {
        self.label.is_some() || self.manufacturer.is_some() || self.model.is_some() || self.serial.is_some()
    }

    fn token_fields_match(&self, t: &TokenDesc) -> bool {
        let eq = |want: &Option<String>, have: &str| want.as_deref().is_none_or(|w| w == have);
        eq(&self.label, &t.label) && eq(&self.manufacturer, &t.manufacturer) && eq(&self.serial, &t.serial) && eq(&self.model, &t.model)
    }
}

pub fn find_token(tokens: &[TokenDesc]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (i, t) in tokens.iter().enumerate() {
        match best {
            None => best = Some(i),
            Some(b) => {
                let b = &tokens[b];
                if t.initialized && !b.initialized && t.user_pin_set && !b.user_pin_set && t.login_required && !b.login_required {
                    best = Some(i);
                }
            }
        }
    }
    best
}

pub fn match_slots(tokens: &[TokenDesc], m: &TokenMatch) -> Vec<usize> {
    let fields = m.has_token_fields();
    let matched: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| m.slot == Some(t.slot) || (fields && m.token_fields_match(t)))
        .map(|(i, _)| i)
        .collect();
    if !matched.is_empty() || fields || m.slot.is_some() {
        return matched;
    }
    find_token(tokens).into_iter().collect()
}

pub fn object_matches(want_id: Option<&[u8]>, want_label: Option<&[u8]>, id: &[u8], label: &[u8]) -> bool {
    want_id.is_none_or(|w| w == id) && want_label.is_none_or(|w| w == label)
}

#[derive(Clone, Debug, PartialEq)]
pub enum PublicParts {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec { params: Vec<u8>, point: Vec<u8> },
}

#[derive(Debug)]
pub struct PrivateKey {
    pub handle: ObjectHandle,
    pub id: Vec<u8>,
    pub label: Vec<u8>,
    pub public: PublicParts,
}

fn modules() -> &'static Mutex<Vec<(PathBuf, Pkcs11)>> {
    static MODULES: OnceLock<Mutex<Vec<(PathBuf, Pkcs11)>>> = OnceLock::new();
    MODULES.get_or_init(|| Mutex::new(Vec::new()))
}

fn already(e: &Error, rv: RvError) -> bool {
    matches!(e, Error::Pkcs11(r, _) if *r == rv)
}

pub fn open_module(path: &Path) -> Result<Pkcs11, String> {
    let mut list = modules().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, ctx)) = list.iter().find(|(p, _)| p == path) {
        return Ok(ctx.clone());
    }
    let ctx = Pkcs11::new(path).map_err(|e| format!("cannot load PKCS#11 module \"{}\": {e}", path.display()))?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) => {}
        Err(e) if already(&e, RvError::CryptokiAlreadyInitialized) => {}
        Err(e) => return Err(format!("cannot initialize PKCS#11 module \"{}\": {e}", path.display())),
    }
    list.push((path.to_path_buf(), ctx.clone()));
    Ok(ctx)
}

pub fn list_tokens(ctx: &Pkcs11) -> Result<Vec<(Slot, TokenDesc)>, String> {
    let slots = ctx.get_slots_with_token().map_err(|e| format!("cannot list PKCS#11 slots: {e}"))?;
    let mut out = Vec::with_capacity(slots.len());
    for slot in slots {
        let Ok(info) = ctx.get_token_info(slot) else { continue };
        out.push((
            slot,
            TokenDesc {
                slot: slot.id(),
                label: info.label().to_string(),
                manufacturer: info.manufacturer_id().to_string(),
                model: info.model().to_string(),
                serial: info.serial_number().to_string(),
                initialized: info.token_initialized(),
                user_pin_set: info.user_pin_initialized(),
                login_required: info.login_required(),
            },
        ));
    }
    Ok(out)
}

pub struct Token {
    ctx: Pkcs11,
    slot: Slot,
    login_required: bool,
    pin: Option<AuthPin>,
    pid: u32,
    session: Option<Session>,
}

impl Token {
    pub fn open(module: &Path, m: &TokenMatch, pin: Option<&str>) -> Result<Token, String> {
        let ctx = open_module(module)?;
        let tokens = list_tokens(&ctx)?;
        let descs: Vec<TokenDesc> = tokens.iter().map(|(_, d)| d.clone()).collect();
        let picked = match_slots(&descs, m);
        let &[i] = picked.as_slice() else {
            return Err(if picked.is_empty() { "no matching PKCS#11 token found".to_string() } else { "more than one PKCS#11 token matched".to_string() });
        };
        let mut token = Token {
            ctx,
            slot: tokens[i].0,
            login_required: descs[i].login_required,
            pin: pin.map(|p| AuthPin::from(p.to_string())),
            pid: 0,
            session: None,
        };
        token.session()?;
        Ok(token)
    }

    pub fn session(&mut self) -> Result<&Session, String> {
        let pid = std::process::id();
        if self.pid != pid {
            if let Some(stale) = self.session.take() {
                std::mem::forget(stale);
            }
            self.pid = pid;
        }
        if self.session.is_none() {
            let session = self.ctx.open_ro_session(self.slot).map_err(|e| format!("cannot open PKCS#11 session: {e}"))?;
            if self.login_required {
                match session.login(UserType::User, self.pin.as_ref()) {
                    Ok(()) => {}
                    Err(e) if already(&e, RvError::UserAlreadyLoggedIn) => {}
                    Err(e) => return Err(format!("PKCS#11 login failed: {e}")),
                }
            }
            self.session = Some(session);
        }
        Ok(self.session.as_ref().expect("session opened"))
    }

    pub fn find_private_key(&mut self, id: Option<&[u8]>, label: Option<&[u8]>) -> Result<PrivateKey, String> {
        let session = self.session()?;
        let handles = session
            .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
            .map_err(|e| format!("cannot list PKCS#11 private keys: {e}"))?;
        for handle in handles {
            let (obj_id, obj_label) = id_label(session, handle);
            if !object_matches(id, label, &obj_id, &obj_label) {
                continue;
            }
            let public = public_parts(session, handle, &obj_id, &obj_label)?;
            return Ok(PrivateKey { handle, id: obj_id, label: obj_label, public });
        }
        Err("PKCS#11 private key not found".to_string())
    }
}

fn id_label(session: &Session, handle: ObjectHandle) -> (Vec<u8>, Vec<u8>) {
    let mut id = Vec::new();
    let mut label = Vec::new();
    if let Ok(attrs) = session.get_attributes(handle, &[AttributeType::Id, AttributeType::Label]) {
        for a in attrs {
            match a {
                Attribute::Id(v) => id = v,
                Attribute::Label(v) => label = v,
                _ => {}
            }
        }
    }
    (id, label)
}

fn public_parts(session: &Session, handle: ObjectHandle, id: &[u8], label: &[u8]) -> Result<PublicParts, String> {
    let attrs = session
        .get_attributes(handle, &[AttributeType::KeyType, AttributeType::Modulus, AttributeType::PublicExponent, AttributeType::EcParams])
        .map_err(|e| format!("cannot read PKCS#11 key attributes: {e}"))?;
    let mut key_type = None;
    let mut modulus = None;
    let mut exponent = None;
    let mut params = None;
    for a in attrs {
        match a {
            Attribute::KeyType(t) => key_type = Some(t),
            Attribute::Modulus(v) => modulus = Some(v),
            Attribute::PublicExponent(v) => exponent = Some(v),
            Attribute::EcParams(v) => params = Some(v),
            _ => {}
        }
    }
    match key_type {
        Some(t) if t == KeyType::RSA => match (modulus, exponent) {
            (Some(modulus), Some(exponent)) => Ok(PublicParts::Rsa { modulus, exponent }),
            _ => Err("PKCS#11 RSA key has no public parts".to_string()),
        },
        Some(t) if t == KeyType::EC => {
            let (pub_params, point) = ec_public(session, id, label)?;
            Ok(PublicParts::Ec { params: params.unwrap_or(pub_params), point })
        }
        _ => Err("unsupported PKCS#11 key type".to_string()),
    }
}

fn ec_public(session: &Session, id: &[u8], label: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut template = vec![Attribute::Class(ObjectClass::PUBLIC_KEY), Attribute::KeyType(KeyType::EC)];
    if !id.is_empty() {
        template.push(Attribute::Id(id.to_vec()));
    } else {
        template.push(Attribute::Label(label.to_vec()));
    }
    let handles = session.find_objects(&template).map_err(|e| format!("cannot list PKCS#11 public keys: {e}"))?;
    let Some(&handle) = handles.first() else {
        return Err("PKCS#11 EC public key not found".to_string());
    };
    let attrs = session
        .get_attributes(handle, &[AttributeType::EcParams, AttributeType::EcPoint])
        .map_err(|e| format!("cannot read PKCS#11 public key attributes: {e}"))?;
    let mut params = Vec::new();
    let mut point = None;
    for a in attrs {
        match a {
            Attribute::EcParams(v) => params = v,
            Attribute::EcPoint(v) => point = Some(v),
            _ => {}
        }
    }
    point.map(|p| (params, p)).ok_or_else(|| "PKCS#11 EC public key has no point".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Curve {
    P256,
    P384,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KeyKind {
    Rsa,
    Ec(Curve),
}

const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const RSA_ENCRYPTION_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA256_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const DER_NULL: &[u8] = &[0x05, 0x00];

const RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn der_uint(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    let value = &value[start..];
    let mut content = Vec::with_capacity(value.len() + 1);
    if value.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(value);
    der(0x02, &content)
}

fn bit_string(content: &[u8]) -> Vec<u8> {
    der(0x03, &[&[0u8][..], content].concat())
}

pub fn rs_to_der(rs: &[u8]) -> Option<Vec<u8>> {
    if rs.is_empty() || !rs.len().is_multiple_of(2) {
        return None;
    }
    let (r, s) = rs.split_at(rs.len() / 2);
    Some(der(0x30, &[der_uint(r), der_uint(s)].concat()))
}

pub fn curve_of(params: &[u8]) -> Option<Curve> {
    match params {
        P256_OID => Some(Curve::P256),
        P384_OID => Some(Curve::P384),
        _ => None,
    }
}

fn curve_oid(curve: Curve) -> &'static [u8] {
    match curve {
        Curve::P256 => P256_OID,
        Curve::P384 => P384_OID,
    }
}

pub fn ec_point(raw: &[u8], curve: Curve) -> Option<Vec<u8>> {
    let len = match curve {
        Curve::P256 => 65,
        Curve::P384 => 97,
    };
    if raw.len() == len && raw[0] == 0x04 {
        return Some(raw.to_vec());
    }
    if raw.len() == len + 2 && raw[0] == 0x04 && raw[1] as usize == len && raw[2] == 0x04 {
        return Some(raw[2..].to_vec());
    }
    None
}

pub fn key_kind(public: &PublicParts) -> Result<KeyKind, String> {
    match public {
        PublicParts::Rsa { .. } => Ok(KeyKind::Rsa),
        PublicParts::Ec { params, .. } => curve_of(params).map(KeyKind::Ec).ok_or_else(|| "unsupported PKCS#11 EC curve".to_string()),
    }
}

pub fn spki(public: &PublicParts) -> Result<Vec<u8>, String> {
    let (alg, key) = match public {
        PublicParts::Rsa { modulus, exponent } => {
            (der(0x30, &[RSA_ENCRYPTION_OID, DER_NULL].concat()), der(0x30, &[der_uint(modulus), der_uint(exponent)].concat()))
        }
        PublicParts::Ec { params, point } => {
            let curve = curve_of(params).ok_or_else(|| "unsupported PKCS#11 EC curve".to_string())?;
            let point = ec_point(point, curve).ok_or_else(|| "invalid PKCS#11 EC point".to_string())?;
            (der(0x30, &[EC_PUBLIC_KEY_OID, curve_oid(curve)].concat()), point)
        }
    };
    Ok(der(0x30, &[alg, bit_string(&key)].concat()))
}

pub fn choose_scheme(kind: KeyKind, offered: &[SignatureScheme]) -> Option<SignatureScheme> {
    let own: &[SignatureScheme] = match kind {
        KeyKind::Rsa => RSA_SCHEMES,
        KeyKind::Ec(Curve::P256) => &[SignatureScheme::ECDSA_NISTP256_SHA256],
        KeyKind::Ec(Curve::P384) => &[SignatureScheme::ECDSA_NISTP384_SHA384],
    };
    own.iter().find(|s| offered.contains(*s)).copied()
}

fn hash_of(scheme: SignatureScheme) -> Option<(&'static ring::digest::Algorithm, MechanismType, PkcsMgfType, &'static [u8])> {
    use ring::digest::{SHA256, SHA384, SHA512};
    match scheme {
        SignatureScheme::RSA_PSS_SHA256 | SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::ECDSA_NISTP256_SHA256 => {
            Some((&SHA256, MechanismType::SHA256, PkcsMgfType::MGF1_SHA256, SHA256_OID))
        }
        SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::ECDSA_NISTP384_SHA384 => {
            Some((&SHA384, MechanismType::SHA384, PkcsMgfType::MGF1_SHA384, SHA384_OID))
        }
        SignatureScheme::RSA_PSS_SHA512 | SignatureScheme::RSA_PKCS1_SHA512 => Some((&SHA512, MechanismType::SHA512, PkcsMgfType::MGF1_SHA512, SHA512_OID)),
        _ => None,
    }
}

pub fn digest_info(hash_oid: &[u8], digest: &[u8]) -> Vec<u8> {
    der(0x30, &[der(0x30, &[hash_oid, DER_NULL].concat()), der(0x04, digest)].concat())
}

pub fn sign_input(scheme: SignatureScheme, message: &[u8]) -> Option<(Mechanism<'static>, Vec<u8>)> {
    let (alg, hash_alg, mgf, oid) = hash_of(scheme)?;
    let digest = ring::digest::digest(alg, message);
    let digest = digest.as_ref();
    match scheme {
        SignatureScheme::RSA_PSS_SHA256 | SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::RSA_PSS_SHA512 => {
            Some((Mechanism::RsaPkcsPss(PkcsPssParams { hash_alg, mgf, s_len: Ulong::new(digest.len() as _) }), digest.to_vec()))
        }
        SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PKCS1_SHA512 => {
            Some((Mechanism::RsaPkcs, digest_info(oid, digest)))
        }
        _ => Some((Mechanism::Ecdsa, digest.to_vec())),
    }
}

pub struct Pkcs11Key {
    token: Arc<Mutex<Token>>,
    handle: ObjectHandle,
    kind: KeyKind,
    spki: Vec<u8>,
}

impl Pkcs11Key {
    pub fn new(token: Arc<Mutex<Token>>, key: &PrivateKey) -> Result<Pkcs11Key, String> {
        Ok(Pkcs11Key { token, handle: key.handle, kind: key_kind(&key.public)?, spki: spki(&key.public)? })
    }
}

impl std::fmt::Debug for Pkcs11Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Key").field("handle", &self.handle).field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl rustls::sign::SigningKey for Pkcs11Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        let scheme = choose_scheme(self.kind, offered)?;
        Some(Box::new(Pkcs11Signer { token: self.token.clone(), handle: self.handle, scheme }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.kind {
            KeyKind::Rsa => SignatureAlgorithm::RSA,
            KeyKind::Ec(_) => SignatureAlgorithm::ECDSA,
        }
    }
}

struct Pkcs11Signer {
    token: Arc<Mutex<Token>>,
    handle: ObjectHandle,
    scheme: SignatureScheme,
}

impl std::fmt::Debug for Pkcs11Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Signer").field("handle", &self.handle).field("scheme", &self.scheme).finish_non_exhaustive()
    }
}

impl rustls::sign::Signer for Pkcs11Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let (mechanism, input) = sign_input(self.scheme, message).ok_or_else(|| rustls::Error::General("unsupported signature scheme".to_string()))?;
        let mut token = self.token.lock().unwrap_or_else(|e| e.into_inner());
        let session = token.session().map_err(rustls::Error::General)?;
        let signature = session.sign(&mechanism, self.handle, &input).map_err(|e| rustls::Error::General(format!("PKCS#11 sign failed: {e}")))?;
        match self.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 | SignatureScheme::ECDSA_NISTP384_SHA384 => {
                rs_to_der(&signature).ok_or_else(|| rustls::Error::General("invalid PKCS#11 ECDSA signature".to_string()))
            }
            _ => Ok(signature),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UriClass {
    Data,
    Cert,
    Public,
    Private,
    SecretKey,
}

#[derive(Debug, Default, PartialEq)]
pub struct Uri {
    pub token: TokenMatch,
    pub id: Option<Vec<u8>>,
    pub object: Option<Vec<u8>>,
    pub class: Option<UriClass>,
    pub pin: Option<String>,
}

fn p11_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@?/".contains(&c)
}

fn decode(value: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'%' {
            let hex = std::str::from_utf8(value.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok().filter(|_| hex.bytes().all(|b| b.is_ascii_hexdigit()))?);
            i += 3;
        } else if p11_char(value[i]) {
            out.push(value[i]);
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

fn utf8(value: &[u8]) -> Option<String> {
    let bytes = decode(value)?;
    if bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn ulong(value: &[u8]) -> Option<u64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

fn version(value: &[u8]) -> Option<()> {
    if value.is_empty() || value.len() > 7 {
        return None;
    }
    let mut parts = value.splitn(2, |&b| b == b'.');
    let major = ulong(parts.next()?)?;
    let minor = parts.next().map_or(Some(0), ulong)?;
    (major <= 255 && minor <= 255).then_some(())
}

fn class(value: &[u8]) -> Option<UriClass> {
    match utf8(value)?.as_str() {
        "data" => Some(UriClass::Data),
        "cert" => Some(UriClass::Cert),
        "public" => Some(UriClass::Public),
        "private" => Some(UriClass::Private),
        "secret-key" => Some(UriClass::SecretKey),
        _ => None,
    }
}

pub fn pin_file(path: &Path) -> Option<String> {
    let text = std::fs::read(path).ok().filter(|t| !t.is_empty() && t.len() <= MAX_PIN + 1)?;
    let end = text.iter().rposition(|&b| b != b'\n' && b != b'\r').map_or(0, |i| i + 1);
    let pin = &text[..end];
    let pin = &pin[..pin.iter().position(|&b| b == 0).unwrap_or(pin.len())];
    (end <= MAX_PIN).then(|| String::from_utf8(pin.to_vec()).ok()).flatten()
}

const MAX_PIN: usize = 256;

fn pin_source(value: &[u8], env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let source = String::from_utf8(decode(value)?).ok()?;
    if let Some(path) = source.strip_prefix("file:") {
        pin_file(Path::new(path))
    } else if let Some(name) = source.strip_prefix("env:") {
        env(name).filter(|p| p.len() <= MAX_PIN)
    } else if source.starts_with('|') {
        None
    } else {
        pin_file(Path::new(&source))
    }
}

pub fn parse_uri(uri: &str, env: &dyn Fn(&str) -> Option<String>) -> Option<Uri> {
    let rest = uri.get(..7).filter(|s| s.eq_ignore_ascii_case("pkcs11:")).map(|_| &uri.as_bytes()[7..])?;
    decode(rest)?;
    let mut u = Uri::default();
    let mut seen: Vec<&str> = Vec::new();
    for part in rest.split(|b| b";?&".contains(b)) {
        let Some(eq) = part.iter().position(|&b| b == b'=') else { continue };
        let (name, value) = (std::str::from_utf8(&part[..eq]).ok(), &part[eq + 1..]);
        let slot = match name {
            Some("pin-value" | "pin-source") => "pin",
            Some("type" | "object-type") => "type",
            Some(
                n @ ("library-description" | "library-manufacturer" | "library-version" | "token" | "manufacturer" | "model" | "serial"
                | "slot-description" | "slot-id" | "slot-manufacturer" | "id" | "object"),
            ) => n,
            _ => continue,
        };
        if seen.contains(&slot) {
            return None;
        }
        seen.push(slot);
        match name? {
            "library-description" | "library-manufacturer" | "slot-description" | "slot-manufacturer" => drop(utf8(value)?),
            "library-version" => version(value)?,
            "token" => u.token.label = Some(utf8(value)?),
            "manufacturer" => u.token.manufacturer = Some(utf8(value)?),
            "model" => u.token.model = Some(utf8(value)?),
            "serial" => u.token.serial = Some(utf8(value)?),
            "slot-id" => u.token.slot = Some(ulong(value)?),
            "id" => u.id = Some(decode(value)?),
            "object" => u.object = Some(utf8(value)?.into_bytes()),
            "pin-value" => u.pin = Some(utf8(value)?),
            "pin-source" => u.pin = Some(pin_source(value, env)?),
            _ => u.class = Some(class(value)?),
        }
    }
    Some(u)
}

pub fn store_slots(tokens: &[TokenDesc], m: &TokenMatch) -> Vec<usize> {
    (0..tokens.len()).filter(|&i| m.slot.is_none_or(|s| s == tokens[i].slot) && m.token_fields_match(&tokens[i])).collect()
}

pub fn conf_pin(conf: &crate::openssl_conf::Provider) -> Option<String> {
    match conf.token_pin.as_ref()? {
        crate::openssl_conf::TokenPin::Value(pin) => Some(pin.clone()),
        crate::openssl_conf::TokenPin::File(path) => pin_file(path),
    }
}

pub fn store_pin(uri: Option<String>, conf: Option<String>, password: Option<&str>) -> (Option<String>, bool) {
    match uri.or(conf) {
        Some(pin) => (Some(pin), false),
        None => (password.map(str::to_string), password.is_some()),
    }
}

pub fn store_module(conf: &crate::openssl_conf::Provider, env: Option<String>) -> PathBuf {
    PathBuf::from(env.filter(|e| !e.is_empty()).or_else(|| conf.module_path.clone()).unwrap_or_else(|| crate::openssl_conf::DEBIAN_P11_KIT_PROXY.to_string()))
}

pub fn store_key(key: &str, conf: &crate::openssl_conf::OpensslConf, password: Option<&str>) -> Result<(Pkcs11Key, bool), String> {
    let fail = |what: &str| format!("cannot load certificate key \"{key}\": {what}");
    let env = |name: &str| std::env::var(name).ok();
    let provider = conf.provider.as_ref().filter(|p| p.activate);
    let uri = key.strip_prefix("store:").and_then(|u| parse_uri(u, &env));
    let (Some(provider), Some(uri)) = (provider, uri) else { return Err(fail("OSSL_STORE_open() failed")) };
    if uri.class.is_some_and(|c| c != UriClass::Private) {
        return Err(fail("OSSL_STORE_load() failed"));
    }
    let (pin, asked) = store_pin(uri.pin.clone(), conf_pin(provider), password);
    let module = store_module(provider, env("PKCS11_PROVIDER_MODULE"));
    let tokens = open_module(&module).and_then(|ctx| list_tokens(&ctx)).map_err(|_| fail("OSSL_STORE_load() failed"))?;
    let descs: Vec<TokenDesc> = tokens.into_iter().map(|(_, d)| d).collect();
    for i in store_slots(&descs, &uri.token) {
        let only = TokenMatch { slot: Some(descs[i].slot), ..TokenMatch::default() };
        let Ok(mut token) = Token::open(&module, &only, pin.as_deref()) else { continue };
        let Ok(found) = token.find_private_key(uri.id.as_deref(), uri.object.as_deref()) else { continue };
        if let Ok(signing) = Pkcs11Key::new(Arc::new(Mutex::new(token)), &found) {
            return Ok((signing, asked));
        }
    }
    Err(fail("OSSL_STORE_load() failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tok(slot: u64, label: &str, initialized: bool, user_pin_set: bool, login_required: bool) -> TokenDesc {
        TokenDesc {
            slot,
            label: label.to_string(),
            manufacturer: "SoftHSM project".to_string(),
            model: "SoftHSM v2".to_string(),
            serial: format!("serial{slot}"),
            initialized,
            user_pin_set,
            login_required,
        }
    }

    #[test]
    fn find_token_takes_first_unless_strictly_better_on_all_flags() {
        let ts = [tok(1, "a", false, false, false), tok(2, "b", true, true, true)];
        assert_eq!(find_token(&ts), Some(1));
        let ts = [tok(1, "a", false, true, false), tok(2, "b", true, true, true)];
        assert_eq!(find_token(&ts), Some(0));
        let ts = [tok(1, "a", true, true, true), tok(2, "b", true, true, true)];
        assert_eq!(find_token(&ts), Some(0));
        assert_eq!(find_token(&[]), None);
    }

    #[test]
    fn match_by_slot_number() {
        let ts = [tok(10, "a", true, true, true), tok(20, "b", true, true, true)];
        let m = TokenMatch { slot: Some(20), ..Default::default() };
        assert_eq!(match_slots(&ts, &m), vec![1]);
        let m = TokenMatch { slot: Some(30), ..Default::default() };
        assert!(match_slots(&ts, &m).is_empty());
    }

    #[test]
    fn match_by_token_fields() {
        let ts = [tok(10, "a", true, true, true), tok(20, "b", true, true, true)];
        let m = TokenMatch { label: Some("b".to_string()), ..Default::default() };
        assert_eq!(match_slots(&ts, &m), vec![1]);
        let m = TokenMatch { label: Some("b".to_string()), serial: Some("serial10".to_string()), ..Default::default() };
        assert!(match_slots(&ts, &m).is_empty());
        let m = TokenMatch { manufacturer: Some("SoftHSM project".to_string()), ..Default::default() };
        assert_eq!(match_slots(&ts, &m), vec![0, 1]);
        let m = TokenMatch { model: Some("SoftHSM v2".to_string()), serial: Some("serial20".to_string()), ..Default::default() };
        assert_eq!(match_slots(&ts, &m), vec![1]);
    }

    #[test]
    fn slot_or_fields_either_match() {
        let ts = [tok(10, "a", true, true, true), tok(20, "b", true, true, true)];
        let m = TokenMatch { slot: Some(10), label: Some("b".to_string()), ..Default::default() };
        assert_eq!(match_slots(&ts, &m), vec![0, 1]);
    }

    #[test]
    fn no_criteria_falls_back_to_find_token() {
        let ts = [tok(10, "a", false, false, false), tok(20, "b", true, true, true)];
        assert_eq!(match_slots(&ts, &TokenMatch::default()), vec![1]);
        assert!(match_slots(&[], &TokenMatch::default()).is_empty());
    }

    #[test]
    fn object_matching_by_id_and_label() {
        assert!(object_matches(None, None, &b"\x01"[..], &b"k"[..]));
        assert!(object_matches(Some(&b"\x01"[..]), None, &b"\x01"[..], &b"k"[..]));
        assert!(!object_matches(Some(&b"\x02"[..]), None, &b"\x01"[..], &b"k"[..]));
        assert!(object_matches(None, Some(&b"k"[..]), &b"\x01"[..], &b"k"[..]));
        assert!(!object_matches(None, Some(&b"x"[..]), &b"\x01"[..], &b"k"[..]));
        assert!(object_matches(Some(&b"\x01"[..]), Some(&b"k"[..]), &b"\x01"[..], &b"k"[..]));
        assert!(!object_matches(Some(&b"\x01"[..]), Some(&b"x"[..]), &b"\x01"[..], &b"k"[..]));
        assert!(!object_matches(Some(&b""[..]), None, &b"\x01"[..], &b"k"[..]));
    }


    fn ring_ec(curve: Curve) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING};
        let rng = ring::rand::SystemRandom::new();
        let alg = match curve {
            Curve::P256 => &ECDSA_P256_SHA256_FIXED_SIGNING,
            Curve::P384 => &ECDSA_P384_SHA384_FIXED_SIGNING,
        };
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
        let rs = pair.sign(&rng, b"hello").unwrap();
        (pkcs8.as_ref().to_vec(), pair.public_key().as_ref().to_vec(), rs.as_ref().to_vec())
    }

    #[test]
    fn raw_ecdsa_signature_to_der() {
        assert_eq!(rs_to_der(&[0x00, 0x00, 0x12, 0x34, 0x80, 0x00, 0x00, 0x01]).unwrap(), [0x30, 0x0b, 0x02, 0x02, 0x12, 0x34, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x01]);
        assert_eq!(rs_to_der(&[0, 0, 0, 0, 0, 0, 0, 1]).unwrap(), [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]);
        assert!(rs_to_der(&[]).is_none());
        assert!(rs_to_der(&[1, 2, 3]).is_none());
        for (curve, verify) in [(Curve::P256, &ring::signature::ECDSA_P256_SHA256_ASN1), (Curve::P384, &ring::signature::ECDSA_P384_SHA384_ASN1)] {
            let (_, point, rs) = ring_ec(curve);
            let der = rs_to_der(&rs).unwrap();
            ring::signature::UnparsedPublicKey::new(verify, &point).verify(b"hello", &der).unwrap();
        }
    }

    #[test]
    fn spki_from_ec_point_matches_rustls() {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        for (curve, oid) in [(Curve::P256, P256_OID), (Curve::P384, P384_OID)] {
            let (pkcs8, point, _) = ring_ec(curve);
            let loaded = rustls::crypto::ring::default_provider().key_provider.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8))).unwrap();
            let want = loaded.public_key().unwrap().as_ref().to_vec();
            let raw = PublicParts::Ec { params: oid.to_vec(), point: point.clone() };
            assert_eq!(spki(&raw).unwrap(), want);
            let wrapped = PublicParts::Ec { params: oid.to_vec(), point: der(0x04, &point) };
            assert_eq!(spki(&wrapped).unwrap(), want);
            assert_eq!(key_kind(&wrapped).unwrap(), KeyKind::Ec(curve));
        }
        let (_, point, _) = ring_ec(Curve::P256);
        assert!(spki(&PublicParts::Ec { params: P384_OID.to_vec(), point: point.clone() }).is_err());
        let secp256k1 = vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
        assert_eq!(spki(&PublicParts::Ec { params: secp256k1.clone(), point }).unwrap_err(), "unsupported PKCS#11 EC curve");
        assert!(key_kind(&PublicParts::Ec { params: secp256k1, point: Vec::new() }).is_err());
    }

    #[test]
    fn spki_from_rsa_modulus_and_exponent() {
        let small = PublicParts::Rsa { modulus: vec![0x00, 0x80, 0x01], exponent: vec![0x01, 0x00, 0x01] };
        assert_eq!(
            spki(&small).unwrap(),
            [
                0x30, 0x1e, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x0d, 0x00, 0x30, 0x0a, 0x02,
                0x03, 0x00, 0x80, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01
            ]
        );
        let big = PublicParts::Rsa { modulus: vec![0xc0; 256], exponent: vec![0x01, 0x00, 0x01] };
        let got = spki(&big).unwrap();
        assert_eq!(got.len(), 294);
        assert_eq!(
            got[..33],
            [
                0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f,
                0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00
            ]
        );
        assert_eq!(got[289..], [0x02, 0x03, 0x01, 0x00, 0x01]);
        assert_eq!(key_kind(&big).unwrap(), KeyKind::Rsa);
    }

    #[test]
    fn scheme_choice_by_key_type_and_offer() {
        use SignatureScheme as S;
        let all = [S::ECDSA_NISTP256_SHA256, S::ECDSA_NISTP384_SHA384, S::ED25519, S::RSA_PKCS1_SHA256, S::RSA_PSS_SHA256, S::RSA_PSS_SHA384];
        assert_eq!(choose_scheme(KeyKind::Rsa, &all), Some(S::RSA_PSS_SHA384));
        assert_eq!(choose_scheme(KeyKind::Rsa, &[S::RSA_PKCS1_SHA256, S::RSA_PKCS1_SHA384]), Some(S::RSA_PKCS1_SHA384));
        assert_eq!(choose_scheme(KeyKind::Rsa, &[S::RSA_PSS_SHA256]), Some(S::RSA_PSS_SHA256));
        assert_eq!(choose_scheme(KeyKind::Rsa, &[S::ECDSA_NISTP256_SHA256, S::ED25519]), None);
        assert_eq!(choose_scheme(KeyKind::Ec(Curve::P256), &all), Some(S::ECDSA_NISTP256_SHA256));
        assert_eq!(choose_scheme(KeyKind::Ec(Curve::P384), &all), Some(S::ECDSA_NISTP384_SHA384));
        assert_eq!(choose_scheme(KeyKind::Ec(Curve::P384), &[S::ECDSA_NISTP256_SHA256, S::RSA_PSS_SHA384]), None);
        assert_eq!(choose_scheme(KeyKind::Ec(Curve::P256), &[S::RSA_PSS_SHA256]), None);
    }

    #[test]
    fn mechanism_and_input_per_scheme() {
        use SignatureScheme as S;
        let (mechanism, input) = sign_input(S::RSA_PSS_SHA384, b"m").unwrap();
        let Mechanism::RsaPkcsPss(params) = mechanism else { panic!("not PSS") };
        assert_eq!(params.hash_alg, MechanismType::SHA384);
        assert_eq!(params.mgf, PkcsMgfType::MGF1_SHA384);
        assert_eq!(*params.s_len, 48);
        assert_eq!(input, ring::digest::digest(&ring::digest::SHA384, b"m").as_ref());
        let (mechanism, input) = sign_input(S::RSA_PKCS1_SHA256, b"m").unwrap();
        assert_eq!(mechanism.mechanism_type(), MechanismType::RSA_PKCS);
        let digest = ring::digest::digest(&ring::digest::SHA256, b"m");
        let prefix = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
        assert_eq!(input, [&prefix[..], digest.as_ref()].concat());
        let (_, input) = sign_input(S::RSA_PKCS1_SHA512, b"m").unwrap();
        assert_eq!(input[..19], [0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]);
        let (mechanism, input) = sign_input(S::ECDSA_NISTP384_SHA384, b"m").unwrap();
        assert_eq!(mechanism.mechanism_type(), MechanismType::ECDSA);
        assert_eq!(input.len(), 48);
        assert!(sign_input(S::ED25519, b"m").is_none());
    }

    #[test]
    fn store_uri_of_ssl_provider_keys_t() {
        let none = |_: &str| None;
        let u = parse_uri("pkcs11:token=NginxZero;object=nx_key_0", &none).unwrap();
        assert_eq!(u.token, TokenMatch { label: Some("NginxZero".to_string()), ..TokenMatch::default() });
        assert_eq!(u.object.as_deref(), Some(&b"nx_key_0"[..]));
        assert_eq!((u.id, u.class, u.pin), (None, None, None));
        assert!(parse_uri("PKCS11:token=NginxZero", &none).is_some());
        assert!(parse_uri("file:/a.key", &none).is_none());
    }

    #[test]
    fn store_uri_percent_encoding_id_type_and_pin() {
        let none = |_: &str| None;
        let u = parse_uri("pkcs11:id=%00%ff%2F;type=private;object=a%20b?pin-value=12%3b4", &none).unwrap();
        assert_eq!(u.id.as_deref(), Some(&[0u8, 0xff, b'/'][..]));
        assert_eq!(u.class, Some(UriClass::Private));
        assert_eq!(u.object.as_deref(), Some(&b"a b"[..]));
        assert_eq!(u.pin.as_deref(), Some("12;4"));
        assert_eq!(parse_uri("pkcs11:object-type=cert", &none).unwrap().class, Some(UriClass::Cert));
        assert_eq!(parse_uri("pkcs11:slot-id=7;serial=X;model=M;manufacturer=Q", &none).unwrap().token, TokenMatch { slot: Some(7), label: None, manufacturer: Some("Q".to_string()), model: Some("M".to_string()), serial: Some("X".to_string()) });
        for bad in ["pkcs11:object=%00", "pkcs11:id=%0", "pkcs11:id=%zz", "pkcs11:object=a b", "pkcs11:type=key", "pkcs11:slot-id=x", "pkcs11:slot-id=", "pkcs11:object=a;object=b", "pkcs11:type=cert;object-type=cert", "pkcs11:pin-value=1?pin-source=/p", "pkcs11:library-version=1.256", "pkcs11:library-version=1."] {
            assert!(parse_uri(bad, &none).is_none(), "{bad}");
        }
        assert!(parse_uri("pkcs11:library-version=3.1;library-manufacturer=OpenSC;slot-description=s;slot-manufacturer=m;library-description=d", &none).is_some());
    }

    #[test]
    fn store_uri_ignores_unknown_attributes() {
        let none = |_: &str| None;
        let u = parse_uri("pkcs11:vendor-x=1;object=k;foo;tokens=z?module-path=/m&pin-valu=3", &none).unwrap();
        assert_eq!(u, Uri { object: Some(b"k".to_vec()), ..Uri::default() });
    }

    #[test]
    fn store_uri_pin_source() {
        let dir = std::env::temp_dir().join(format!("twinx-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pin"), "1234\r\n").unwrap();
        std::fs::write(dir.join("long"), "1".repeat(258)).unwrap();
        let env = |name: &str| (name == "P").then(|| "5678".to_string());
        let pin = |source: String| parse_uri(&format!("pkcs11:object=k?pin-source={source}"), &env).map(|u| u.pin);
        let path = dir.join("pin").display().to_string();
        assert_eq!(pin(format!("file:{path}")), Some(Some("1234".to_string())));
        assert_eq!(pin(path), Some(Some("1234".to_string())));
        assert_eq!(pin("env:P".to_string()), Some(Some("5678".to_string())));
        assert_eq!(pin("env:Q".to_string()), None);
        assert_eq!(pin("%7Ccat".to_string()), None);
        assert_eq!(pin(format!("file:{}", dir.join("long").display())), None);
        assert_eq!(pin(format!("file:{}", dir.join("none").display())), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn store_pin_order() {
        let s = |p: &str| Some(p.to_string());
        assert_eq!(store_pin(s("uri"), s("conf"), Some("file")), (s("uri"), false));
        assert_eq!(store_pin(None, s("conf"), Some("file")), (s("conf"), false));
        assert_eq!(store_pin(None, None, Some("file")), (s("file"), true));
        assert_eq!(store_pin(None, None, None), (None, false));
        let conf = crate::openssl_conf::Provider { token_pin: Some(crate::openssl_conf::TokenPin::Value("9".to_string())), ..Default::default() };
        assert_eq!(conf_pin(&conf), s("9"));
    }

    #[test]
    fn store_slots_need_every_given_field() {
        let tokens = [tok(1, "NginxZero", true, true, true), tok(2, "Other", true, true, true)];
        assert_eq!(store_slots(&tokens, &TokenMatch::default()), vec![0, 1]);
        assert_eq!(store_slots(&tokens, &TokenMatch { label: Some("Other".to_string()), ..TokenMatch::default() }), vec![1]);
        assert_eq!(store_slots(&tokens, &TokenMatch { slot: Some(1), label: Some("Other".to_string()), ..TokenMatch::default() }), Vec::<usize>::new());
    }

    #[test]
    fn store_module_env_before_conf() {
        let conf = crate::openssl_conf::Provider { module_path: Some("/c.so".to_string()), ..Default::default() };
        assert_eq!(store_module(&conf, Some("/e.so".to_string())), PathBuf::from("/e.so"));
        assert_eq!(store_module(&conf, Some(String::new())), PathBuf::from("/c.so"));
        assert_eq!(store_module(&crate::openssl_conf::Provider::default(), None), PathBuf::from(crate::openssl_conf::DEBIAN_P11_KIT_PROXY));
    }

    #[test]
    fn store_key_errors_as_nginx_words_them() {
        let err = |key: &str, conf: &crate::openssl_conf::OpensslConf| store_key(key, conf, None).err().unwrap();
        let off = crate::openssl_conf::OpensslConf::default();
        assert_eq!(err("store:pkcs11:object=k", &off), "cannot load certificate key \"store:pkcs11:object=k\": OSSL_STORE_open() failed");
        let on = crate::openssl_conf::OpensslConf { provider: Some(crate::openssl_conf::Provider { activate: true, module_path: Some("/nonexistent/p11.so".to_string()), ..Default::default() }), ..Default::default() };
        assert_eq!(err("store:http:x", &on), "cannot load certificate key \"store:http:x\": OSSL_STORE_open() failed");
        assert_eq!(err("store:pkcs11:object=a b", &on), "cannot load certificate key \"store:pkcs11:object=a b\": OSSL_STORE_open() failed");
        assert_eq!(err("store:pkcs11:type=cert", &on), "cannot load certificate key \"store:pkcs11:type=cert\": OSSL_STORE_load() failed");
        assert_eq!(err("store:pkcs11:object=k", &on), "cannot load certificate key \"store:pkcs11:object=k\": OSSL_STORE_load() failed");
    }
}
