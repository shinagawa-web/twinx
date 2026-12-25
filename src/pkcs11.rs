use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, Rv, RvError};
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

struct Module {
    path: PathBuf,
    ctx: Pkcs11,
    pid: u32,
    engine_logins: Vec<(Slot, Option<AuthPin>)>,
}

fn modules() -> &'static Mutex<Vec<Module>> {
    static MODULES: OnceLock<Mutex<Vec<Module>>> = OnceLock::new();
    MODULES.get_or_init(|| Mutex::new(Vec::new()))
}

fn already(e: &Error, rv: RvError) -> bool {
    matches!(e, Error::Pkcs11(r, _) if *r == rv)
}

fn initialize(ctx: &Pkcs11) -> Result<(), Error> {
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Err(e) if already(&e, RvError::CryptokiAlreadyInitialized) => Ok(()),
        done => done,
    }
}

pub fn open_module(path: &Path) -> Result<Pkcs11, String> {
    let failed = |e: Error| format!("cannot initialize PKCS#11 module \"{}\": {e}", path.display());
    let pid = std::process::id();
    let mut list = modules().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(module) = list.iter_mut().find(|m| m.path == path) {
        if module.pid != pid {
            initialize(&module.ctx).map_err(failed)?;
            module.pid = pid;
        }
        return Ok(module.ctx.clone());
    }
    let ctx = Pkcs11::new(path).map_err(|e| format!("cannot load PKCS#11 module \"{}\": {e}", path.display()))?;
    initialize(&ctx).map_err(failed)?;
    list.push(Module { path: path.to_path_buf(), ctx: ctx.clone(), pid, engine_logins: Vec::new() });
    Ok(ctx)
}

fn engine_login(path: &Path, slot: Slot) -> Option<Option<AuthPin>> {
    let list = modules().lock().unwrap_or_else(|e| e.into_inner());
    let module = list.iter().find(|m| m.path == path)?;
    module.engine_logins.iter().find(|(s, _)| *s == slot).map(|(_, pin)| pin.clone())
}

fn keep_engine_login(path: &Path, slot: Slot, pin: Option<AuthPin>) {
    let mut list = modules().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(module) = list.iter_mut().find(|m| m.path == path) {
        module.engine_logins.retain(|(s, _)| *s != slot);
        module.engine_logins.push((slot, pin));
    }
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
    failed: Option<RvError>,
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
            failed: None,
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
            if self.pid != 0 {
                initialize(&self.ctx).map_err(|e| format!("cannot initialize PKCS#11 module: {e}"))?;
            }
            self.pid = pid;
        }
        if self.session.is_none() {
            let session = self.ctx.open_ro_session(self.slot).map_err(|e| format!("cannot open PKCS#11 session: {e}"))?;
            if self.login_required {
                match session.login(UserType::User, self.pin.as_ref()) {
                    Ok(()) => {}
                    Err(e) if already(&e, RvError::UserAlreadyLoggedIn) => {}
                    Err(e) => {
                        if let Error::Pkcs11(rv, _) = &e {
                            self.failed = Some(*rv);
                        }
                        return Err(format!("PKCS#11 login failed: {e}"));
                    }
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

pub fn hash_of(scheme: SignatureScheme) -> Option<(&'static ring::digest::Algorithm, MechanismType, PkcsMgfType, &'static [u8])> {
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
    found: Arc<Found>,
    kind: KeyKind,
    spki: Vec<u8>,
}

impl Pkcs11Key {
    pub fn new(token: Arc<Mutex<Token>>, key: &PrivateKey) -> Result<Pkcs11Key, String> {
        let found = Found { id: key.id.clone(), label: key.label.clone(), handle: Mutex::new((std::process::id(), key.handle)) };
        Ok(Pkcs11Key { token, found: Arc::new(found), kind: key_kind(&key.public)?, spki: spki(&key.public)? })
    }
}

#[derive(Debug)]
struct Found {
    id: Vec<u8>,
    label: Vec<u8>,
    handle: Mutex<(u32, ObjectHandle)>,
}

impl Found {
    fn handle(&self, token: &mut Token) -> Result<ObjectHandle, String> {
        let mut handle = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        let pid = std::process::id();
        if handle.0 != pid {
            let key = token.find_private_key(Some(&self.id), Some(&self.label)).inspect_err(|_| token.session = None)?;
            *handle = (pid, key.handle);
        }
        Ok(handle.1)
    }

    fn forget(&self) {
        self.handle.lock().unwrap_or_else(|e| e.into_inner()).0 = 0;
    }
}

fn session_lost(e: &Error) -> bool {
    already(e, RvError::SessionHandleInvalid) || already(e, RvError::SessionClosed)
}

fn key_lost(e: &Error) -> bool {
    already(e, RvError::ObjectHandleInvalid) || already(e, RvError::KeyHandleInvalid) || already(e, RvError::UserNotLoggedIn)
}

impl std::fmt::Debug for Pkcs11Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Key").field("found", &self.found).field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl rustls::sign::SigningKey for Pkcs11Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        let scheme = choose_scheme(self.kind, offered)?;
        Some(Box::new(Pkcs11Signer { token: self.token.clone(), found: self.found.clone(), scheme }))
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
    found: Arc<Found>,
    scheme: SignatureScheme,
}

impl std::fmt::Debug for Pkcs11Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Signer").field("found", &self.found).field("scheme", &self.scheme).finish_non_exhaustive()
    }
}

impl Pkcs11Signer {
    fn sign_once(&self, token: &mut Token, mechanism: &Mechanism<'_>, input: &[u8]) -> Result<Result<Vec<u8>, Error>, rustls::Error> {
        let handle = self.found.handle(token).map_err(rustls::Error::General)?;
        let session = token.session().map_err(rustls::Error::General)?;
        Ok(session.sign(mechanism, handle, input))
    }
}

impl rustls::sign::Signer for Pkcs11Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let (mechanism, input) = sign_input(self.scheme, message).ok_or_else(|| rustls::Error::General("unsupported signature scheme".to_string()))?;
        let mut token = self.token.lock().unwrap_or_else(|e| e.into_inner());
        let mut signed = self.sign_once(&mut token, &mechanism, &input)?;
        if let Err(e) = &signed {
            let lost = session_lost(e);
            if lost || key_lost(e) {
                let session = token.session.take();
                if lost {
                    std::mem::forget(session);
                }
                self.found.forget();
                signed = self.sign_once(&mut token, &mechanism, &input)?;
            }
        }
        let signature = signed.map_err(|e| rustls::Error::General(format!("PKCS#11 sign failed: {e}")))?;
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

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EngineId {
    pub uri: bool,
    pub token: TokenMatch,
    pub slot: Option<i32>,
    pub id: Vec<u8>,
    pub label: Option<Vec<u8>>,
    pub pin: Option<Vec<u8>>,
}

pub const ENGINE_SYNTAX: &str = "invalid syntax";
pub const ENGINE_BY_ID: &str = "ENGINE_by_id() failed";
pub const ENGINE_LOAD: &str = "ENGINE_load_private_key() failed";
pub const ENGINE_INVALID_ID: &str = "error:40000064:pkcs11 engine::invalid id";
pub const ENGINE_NOT_FOUND: &str = "error:40000065:pkcs11 engine::object not found";

const CKR_REASONS: &[(u64, &str)] = &[
    (0x1, "Cancel"),
    (0x2, "Host memory error"),
    (0x3, "Invalid slot ID"),
    (0x5, "General Error"),
    (0x6, "Function failed"),
    (0x7, "Invalid arguments"),
    (0x8, "No event"),
    (0x9, "Need to create threads"),
    (0xa, "Cannot lock"),
    (0x10, "Attribute read only"),
    (0x11, "Attribute sensitive"),
    (0x12, "Attribute type invalid"),
    (0x13, "Attribute value invalid"),
    (0x20, "Data invalid"),
    (0x21, "Data len range"),
    (0x30, "Device error"),
    (0x31, "Device memory"),
    (0x32, "Device removed"),
    (0x40, "Encrypted data invalid"),
    (0x41, "Encrypted data len range"),
    (0x50, "Function canceled"),
    (0x51, "Function not parallel"),
    (0x54, "Function not supported"),
    (0x60, "Key handle invalid"),
    (0x62, "Key size range"),
    (0x63, "Key type inconsistent"),
    (0x64, "Key not needed"),
    (0x65, "Key changed"),
    (0x66, "Key needed"),
    (0x67, "Key indigestible"),
    (0x68, "Key function not permitted"),
    (0x69, "Key not wrappable"),
    (0x6a, "Key unextractable"),
    (0x70, "Mechanism invalid"),
    (0x71, "Mechanism param invalid"),
    (0x82, "Object handle invalid"),
    (0x90, "Operation active"),
    (0x91, "Operation not initialized"),
    (0xa0, "PIN incorrect"),
    (0xa1, "PIN invalid"),
    (0xa2, "Invalid PIN length"),
    (0xa3, "PIN expired"),
    (0xa4, "PIN locked"),
    (0xb0, "Session closed"),
    (0xb1, "Session count"),
    (0xb3, "Session handle invalid"),
    (0xb4, "Session parallel not supported"),
    (0xb5, "Session read only"),
    (0xb6, "Session exists"),
    (0xb7, "Read-only session exists"),
    (0xb8, "Read/write SO session exists"),
    (0xc0, "Signature invalid"),
    (0xc1, "Signature len range"),
    (0xd0, "Incomplete template"),
    (0xd1, "Inconsistent template"),
    (0xe0, "No PKCS#11 token present"),
    (0xe1, "PKCS#11 token not recognized"),
    (0xe2, "Token write protected"),
    (0xf0, "Unwrapping key handle invalid"),
    (0xf1, "Unwrapping key size range"),
    (0xf2, "Unwrapping key type inconsistent"),
    (0x100, "User already logged in"),
    (0x101, "User not logged in"),
    (0x102, "User pin not initialized"),
    (0x103, "User type invalid"),
    (0x104, "User another is already logged in"),
    (0x105, "User too many types"),
    (0x110, "Wrapped key invalid"),
    (0x112, "Wrapped key len range"),
    (0x113, "Wrapping key handle invalid"),
    (0x114, "Wrapping key size range"),
    (0x115, "Wrapping key type inconsistent"),
    (0x120, "Random seed not supported"),
    (0x121, "Random no rng"),
    (0x130, "Domain params invalid"),
    (0x150, "Buffer too small"),
    (0x160, "Saved state invalid"),
    (0x170, "Information sensitive"),
    (0x180, "State unsaveable"),
    (0x190, "Cryptoki not initialized"),
    (0x191, "Cryptoki already initialized"),
    (0x1a0, "Mutex bad"),
    (0x1a1, "Mutex not locked"),
    (0x80000000, "Vendor defined"),
];

const CKR_CODES: &[u64] = &[0x1, 0x2, 0x3, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0x10, 0x11, 0x12, 0x13, 0x1b, 0x20, 0x21, 0x30, 0x31, 0x32, 0x40, 0x41, 0x42, 0x50, 0x51, 0x54, 0x60, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x70, 0x71, 0x82, 0x90, 0x91, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xb0, 0xb1, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xc0, 0xc1, 0xd0, 0xd1, 0xe0, 0xe1, 0xe2, 0xf0, 0xf1, 0xf2, 0x100, 0x101, 0x102, 0x103, 0x104, 0x105, 0x110, 0x112, 0x113, 0x114, 0x115, 0x120, 0x121, 0x130, 0x140, 0x150, 0x160, 0x170, 0x180, 0x190, 0x191, 0x1a0, 0x1a1, 0x1b0, 0x1b1, 0x1b5, 0x1b6, 0x1b7, 0x1b8, 0x1b9, 0x200, 0x201, 0x202, 0x203, 0x204, 0x205, 0x206, 0x207, 0x208, 0x209, 0x80000000];

pub fn ckr_error(rv: RvError) -> String {
    let listed = CKR_CODES.iter().copied().find(|&c| Rv::from(c as std::ffi::c_ulong) == Rv::Error(rv));
    let code = listed.or(match rv {
        RvError::VendorDefined(n) | RvError::UnknownErrorCode(n) => Some(n as u64),
        _ => None,
    });
    let reason = code.unwrap_or(0) & 0x7f_ffff;
    let text = CKR_REASONS.iter().find(|c| c.0 & 0x7f_ffff == reason).map_or_else(|| format!("reason({reason})"), |c| c.1.to_string());
    format!("error:{:08X}:PKCS#11 module::{text}", 0x4180_0000 | reason)
}

pub fn engine_load_failed(first: &str) -> String {
    format!("{ENGINE_LOAD} (SSL: {first} error:13000080:engine routines::failed loading private key)")
}

pub fn engine_by_id_failed(key: &str) -> String {
    let name = key.strip_prefix("engine:").unwrap_or(key).split_once(':').map_or("", |s| s.0);
    let dir = std::env::var("OPENSSL_ENGINES").unwrap_or_else(|_| format!("/usr/lib/{}-linux-gnu/engines-3", std::env::consts::ARCH));
    let file = format!("{dir}/{name}.so");
    format!("{ENGINE_BY_ID} (SSL: error:12800067:DSO support routines::could not load the shared library:filename({file}): {file}: cannot open shared object file: No such file or directory error:12800067:DSO support routines::could not load the shared library error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id={name})")
}

pub fn store_scheme(uri: &str) -> Option<&str> {
    uri.split_once(':').map(|s| s.0).filter(|s| !s.eq_ignore_ascii_case("file"))
}

pub fn store_open_failed(uri: &str) -> String {
    let scheme = store_scheme(uri).unwrap_or_default();
    format!("OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat({uri}) error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme ({scheme} : 0), Properties (<null>))")
}

pub fn engine_split(key: &str) -> Result<(&str, &str), &'static str> {
    let rest = key.strip_prefix("engine:").unwrap_or(key);
    let (name, id) = rest.split_once(':').ok_or(ENGINE_SYNTAX)?;
    if name != "pkcs11" {
        return Err(ENGINE_BY_ID);
    }
    Ok((name, id))
}

fn hex_to_bin(s: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let mut byte: u8 = 0;
        let mut nybbles = 2;
        while nybbles > 0 && i < s.len() && s[i] != b':' {
            nybbles -= 1;
            let v = (s[i] as char).to_digit(16)?;
            byte = (byte << 4) | v as u8;
            i += 1;
        }
        if i < s.len() && s[i] == b':' {
            i += 1;
        }
        if out.len() == cap {
            return None;
        }
        out.push(byte);
    }
    Some(out)
}

const HEXDIGITS: &[u8] = b"0123456789ABCDEFabcdef";

fn all_hex(s: &[u8]) -> bool {
    s.iter().all(|c| HEXDIGITS.contains(c))
}

fn leading_digits(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_digit()).count()
}

fn slot_number(s: &[u8]) -> Option<i32> {
    let n = leading_digits(s);
    std::str::from_utf8(&s[..n]).ok()?.parse().ok()
}

pub fn parse_slot_id(s: &str) -> Option<EngineId> {
    let b = s.as_bytes();
    if all_hex(b) {
        return Some(EngineId { id: hex_to_bin(b, b.len() + 1)?, ..EngineId::default() });
    }
    if let Some(n) = slot_number(b) {
        let i = leading_digits(b);
        if b[i] != b':' || !all_hex(&b[i + 1..]) {
            return None;
        }
        return Some(EngineId { slot: Some(n), id: hex_to_bin(&b[i + 1..], b.len() + 1)?, ..EngineId::default() });
    }
    if let Some(hex) = s.strip_prefix("id_") {
        if !all_hex(hex.as_bytes()) {
            return None;
        }
        return Some(EngineId { id: hex_to_bin(hex.as_bytes(), b.len() + 1)?, ..EngineId::default() });
    }
    if let Some(label) = s.strip_prefix("label_") {
        return Some(EngineId { label: Some(label.as_bytes().to_vec()), ..EngineId::default() });
    }
    let rest = s.strip_prefix("slot_")?.as_bytes();
    let n = slot_number(rest)?;
    let i = leading_digits(rest);
    if i == rest.len() {
        return Some(EngineId { slot: Some(n), ..EngineId::default() });
    }
    if rest[i] != b'-' {
        return None;
    }
    let tail = std::str::from_utf8(&rest[i + 1..]).ok()?;
    if let Some(hex) = tail.strip_prefix("id_") {
        if !all_hex(hex.as_bytes()) {
            return None;
        }
        return Some(EngineId { slot: Some(n), id: hex_to_bin(hex.as_bytes(), b.len() + 1)?, ..EngineId::default() });
    }
    let label = tail.strip_prefix("label_")?;
    Some(EngineId { slot: Some(n), label: Some(label.as_bytes().to_vec()), ..EngineId::default() })
}

fn uri_attr(a: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < a.len() {
        if a[i] == b'%' {
            if a.len() - i < 3 {
                return None;
            }
            out.extend(hex_to_bin(&a[i + 1..i + 3], 1)?);
            i += 3;
        } else {
            out.push(a[i]);
            i += 1;
        }
    }
    Some(out)
}

fn uri_bytes(a: &[u8]) -> Option<Vec<u8>> {
    let mut v = uri_attr(a)?;
    v.truncate(v.iter().position(|c| *c == 0).unwrap_or(v.len()));
    Some(v)
}

fn uri_text(a: &[u8]) -> Option<String> {
    Some(String::from_utf8_lossy(&uri_bytes(a)?).into_owned())
}

fn pin_source(a: &[u8]) -> Option<Vec<u8>> {
    let v = uri_text(a)?;
    if v.starts_with('|') {
        return None;
    }
    let path = if v.len() >= 5 && v.as_bytes()[..5].eq_ignore_ascii_case(b"file:") { &v[5..] } else { &v[..] };
    let data = std::fs::read(path).ok()?;
    let end = data.iter().position(|c| *c == b'\n').map_or(data.len(), |n| n + 1);
    Some(data[..end].to_vec())
}

pub fn parse_engine_uri(s: &str) -> Option<EngineId> {
    let b = s.as_bytes();
    let mut e = EngineId { uri: true, ..EngineId::default() };
    let mut end = 6;
    while end + 1 < b.len() {
        let p = end + 1;
        end = b[p..].iter().position(|c| matches!(c, b';' | b'?' | b'&')).map_or(b.len(), |n| p + n);
        let attr = &b[p..end];
        let value = |name: &'static [u8]| attr.strip_prefix(name);
        if let Some(v) = value(b"model=".as_slice()) {
            e.token.model = Some(uri_text(v)?);
        } else if let Some(v) = value(b"manufacturer=".as_slice()) {
            e.token.manufacturer = Some(uri_text(v)?);
        } else if let Some(v) = value(b"token=".as_slice()) {
            e.token.label = Some(uri_text(v)?);
        } else if let Some(v) = value(b"serial=".as_slice()) {
            e.token.serial = Some(uri_text(v)?);
        } else if let Some(v) = value(b"object=".as_slice()) {
            e.label = Some(uri_bytes(v)?);
        } else if let Some(v) = value(b"id=".as_slice()) {
            e.id = uri_attr(v)?;
        } else if let Some(v) = value(b"pin-value=".as_slice()) {
            if e.pin.is_some() {
                return None;
            }
            e.pin = Some(uri_attr(v)?);
        } else if let Some(v) = value(b"pin-source=".as_slice()) {
            if e.pin.is_some() {
                return None;
            }
            e.pin = Some(pin_source(v)?);
        } else if let Some(v) = value(b"type=".as_slice()).or_else(|| value(b"object-type=".as_slice())) {
            if !matches!(v, b"cert" | b"public" | b"private") {
                return None;
            }
        } else {
            return None;
        }
    }
    Some(e)
}

pub fn parse_engine_id(s: &str) -> Option<EngineId> {
    if s.is_empty() {
        return Some(EngineId::default());
    }
    if s.len() >= 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"pkcs11:") {
        return parse_engine_uri(s);
    }
    parse_slot_id(s)
}

pub fn engine_slots(tokens: &[TokenDesc], e: &EngineId) -> Vec<usize> {
    let matched: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| e.slot.is_some_and(|n| n == t.slot as i32) || (e.uri && e.token.token_fields_match(t)))
        .map(|(i, _)| i)
        .collect();
    if !matched.is_empty() || e.uri || e.slot.is_some() {
        return matched;
    }
    find_token(tokens).into_iter().collect()
}

pub fn engine_login_slots(tokens: &[TokenDesc], matched: &[usize]) -> (Vec<usize>, bool) {
    if matched.len() == 1 {
        return (matched.to_vec(), true);
    }
    let init: Vec<usize> = matched.iter().copied().filter(|&i| tokens[i].initialized).collect();
    if init.len() == 1 {
        return (init, true);
    }
    (matched.iter().copied().filter(|&i| !tokens[i].initialized).collect(), false)
}

impl Token {
    fn find_engine_key(&mut self, id: &[u8], label: Option<&[u8]>) -> Result<PrivateKey, Option<RvError>> {
        let session = match self.session() {
            Ok(s) => s,
            Err(_) => return Err(self.failed.take()),
        };
        let handles = match session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)]) {
            Ok(h) => h,
            Err(Error::Pkcs11(rv, _)) => return Err(Some(rv)),
            Err(_) => return Err(None),
        };
        let want_id = (!id.is_empty()).then_some(id);
        let any = want_id.is_some() || label.is_some();
        let mut picked = None;
        for handle in handles {
            let (obj_id, obj_label) = id_label(session, handle);
            if any && !object_matches(want_id, label, &obj_id, &obj_label) {
                continue;
            }
            picked = Some((handle, obj_id, obj_label));
            if !any {
                break;
            }
        }
        let (handle, id, label) = picked.ok_or(None)?;
        let public = public_parts(session, handle, &id, &label).map_err(|_| None)?;
        Ok(PrivateKey { handle, id, label, public })
    }
}

fn engine_try(module: &Path, tokens: &[(Slot, TokenDesc)], slots: &[usize], e: &EngineId, pin: Option<&str>, login: bool, failed: &mut Option<RvError>) -> Option<Arc<dyn rustls::sign::SigningKey>> {
    let ctx = open_module(module).ok()?;
    for &i in slots {
        let (slot, desc) = &tokens[i];
        let mut token = Token {
            ctx: ctx.clone(),
            slot: *slot,
            login_required: login && desc.login_required,
            pin: pin.map(|p| AuthPin::from(p.to_string())),
            pid: 0,
            session: None,
            failed: None,
        };
        let key = match token.find_engine_key(&e.id, e.label.as_deref()) {
            Ok(key) => key,
            Err(rv) => {
                if rv.is_some() {
                    *failed = rv;
                }
                continue;
            }
        };
        if token.login_required {
            keep_engine_login(module, *slot, token.pin.clone());
        } else if let Some(pin) = engine_login(module, *slot) {
            token.login_required = true;
            token.pin = pin;
        }
        let Ok(key) = Pkcs11Key::new(Arc::new(Mutex::new(token)), &key) else { continue };
        return Some(Arc::new(key));
    }
    None
}

pub fn engine_key(key: &str) -> Result<Arc<dyn rustls::sign::SigningKey>, String> {
    let (_, id) = engine_split(key).map_err(String::from)?;
    let e = parse_engine_id(id).ok_or_else(|| engine_load_failed(ENGINE_INVALID_ID))?;
    let loaded = crate::openssl_conf::load();
    let conf = loaded.engine.clone().unwrap_or_default();
    let module = conf.module(loaded.module_env[0].clone());
    let module = Path::new(&module);
    let pin = e.pin.as_ref().filter(|p| p.first().is_some_and(|c| *c != 0)).map(|p| String::from_utf8_lossy(p).into_owned()).or(conf.pin.clone());
    let ctx = open_module(module).map_err(|_| ENGINE_LOAD.to_string())?;
    let tokens = list_tokens(&ctx).map_err(|_| ENGINE_LOAD.to_string())?;
    let descs: Vec<TokenDesc> = tokens.iter().map(|(_, d)| d.clone()).collect();
    let matched = engine_slots(&descs, &e);
    let mut failed = None;
    if let Some(key) = engine_try(module, &tokens, &matched, &e, None, false, &mut failed) {
        return Ok(key);
    }
    let (slots, login) = engine_login_slots(&descs, &matched);
    engine_try(module, &tokens, &slots, &e, pin.as_deref(), login, &mut failed).ok_or_else(|| engine_load_failed(&failed.map_or_else(|| ENGINE_NOT_FOUND.to_string(), ckr_error)))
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

fn store_pin_source(value: &[u8], env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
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
            "pin-source" => u.pin = Some(store_pin_source(value, env)?),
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
    let text = key.strip_prefix("store:").unwrap_or(key);
    let (Some(provider), true) = (provider, store_scheme(text).is_some_and(|s| s.eq_ignore_ascii_case("pkcs11"))) else { return Err(fail(&store_open_failed(text))) };
    let Some(uri) = parse_uri(text, &env) else { return Err(fail("OSSL_STORE_open() failed")) };
    if uri.class.is_some_and(|c| c != UriClass::Private) {
        return Err(fail("OSSL_STORE_load() failed"));
    }
    let (pin, asked) = store_pin(uri.pin.clone(), conf_pin(provider), password);
    let module = store_module(provider, conf.module_env[1].clone());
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
    fn engine_names() {
        assert_eq!(engine_split("engine:pkcs11:01"), Ok(("pkcs11", "01")));
        assert_eq!(engine_split("engine:pkcs11:"), Ok(("pkcs11", "")));
        assert_eq!(engine_split("engine:pkcs11:pkcs11:token=t;object=k"), Ok(("pkcs11", "pkcs11:token=t;object=k")));
        assert_eq!(engine_split("engine:pkcs11"), Err(ENGINE_SYNTAX));
        assert_eq!(engine_split("engine:"), Err(ENGINE_SYNTAX));
        assert_eq!(engine_split("engine:dynamic:01"), Err(ENGINE_BY_ID));
        assert_eq!(engine_split("engine::01"), Err(ENGINE_BY_ID));
        assert_eq!(engine_key("engine:pkcs11").err().as_deref(), Some(ENGINE_SYNTAX));
        assert_eq!(engine_key("engine:nosuch:01").err().as_deref(), Some(ENGINE_BY_ID));
        assert_eq!(engine_key("engine:pkcs11:slot_x").err(), Some(engine_load_failed(ENGINE_INVALID_ID)));
    }

    #[test]
    fn engine_error_texts() {
        assert_eq!(ENGINE_SYNTAX, "invalid syntax");
        assert_eq!(ENGINE_BY_ID, "ENGINE_by_id() failed");
        assert_eq!(ENGINE_LOAD, "ENGINE_load_private_key() failed");
        let failed = |e: &str| format!("ENGINE_load_private_key() failed (SSL: {e} error:13000080:engine routines::failed loading private key)");
        assert_eq!(engine_load_failed(ENGINE_NOT_FOUND), failed("error:40000065:pkcs11 engine::object not found"));
        assert_eq!(engine_load_failed(ENGINE_INVALID_ID), failed("error:40000064:pkcs11 engine::invalid id"));
        assert_eq!(engine_load_failed(&ckr_error(RvError::PinIncorrect)), failed("error:418000A0:PKCS#11 module::PIN incorrect"));
        assert_eq!(ckr_error(RvError::PinLocked), "error:418000A4:PKCS#11 module::PIN locked");
        assert_eq!(ckr_error(RvError::TokenNotPresent), "error:418000E0:PKCS#11 module::No PKCS#11 token present");
        assert_eq!(ckr_error(RvError::GeneralError), "error:41800005:PKCS#11 module::General Error");
        assert_eq!(ckr_error(RvError::UserPinNotInitialized), "error:41800102:PKCS#11 module::User pin not initialized");
        assert_eq!(ckr_error(RvError::CurveNotSupported), "error:41800140:PKCS#11 module::reason(320)");
    }

    fn eid(slot: Option<i32>, id: &[u8], label: Option<&str>) -> Option<EngineId> {
        Some(EngineId { slot, id: id.to_vec(), label: label.map(|l| l.as_bytes().to_vec()), ..EngineId::default() })
    }

    #[test]
    fn engine_legacy_ids() {
        assert_eq!(parse_engine_id(""), eid(None, b"", None));
        assert_eq!(parse_engine_id("0102aB"), eid(None, &[1, 2, 0xab], None));
        assert_eq!(parse_engine_id("abc"), eid(None, &[0xab, 0x0c], None));
        assert_eq!(parse_engine_id("3:0a0b"), eid(Some(3), &[0x0a, 0x0b], None));
        assert_eq!(parse_engine_id("3:"), eid(Some(3), b"", None));
        assert_eq!(parse_engine_id("01:02"), eid(Some(1), &[2], None));
        assert_eq!(parse_engine_id("3:xy"), None);
        assert_eq!(parse_engine_id("3x:01"), None);
        assert_eq!(parse_engine_id("id_0a0b"), eid(None, &[0x0a, 0x0b], None));
        assert_eq!(parse_engine_id("id_0g"), None);
        assert_eq!(parse_engine_id("label_my key"), eid(None, b"", Some("my key")));
        assert_eq!(parse_engine_id("label_"), eid(None, b"", Some("")));
        assert_eq!(parse_engine_id("slot_7"), eid(Some(7), b"", None));
        assert_eq!(parse_engine_id("slot_7-id_ff"), eid(Some(7), &[0xff], None));
        assert_eq!(parse_engine_id("slot_7-label_k"), eid(Some(7), b"", Some("k")));
        assert_eq!(parse_engine_id("slot_7-name_k"), None);
        assert_eq!(parse_engine_id("slot_7_id_ff"), None);
        assert_eq!(parse_engine_id("slot_x"), None);
        assert_eq!(parse_engine_id("slot_-1"), None);
        assert_eq!(parse_engine_id("-1:01"), None);
        assert_eq!(parse_engine_id("key"), None);
    }

    #[test]
    fn engine_uris() {
        let e = parse_engine_id("pkcs11:token=My%20Token;manufacturer=m;model=x;serial=s;object=k;id=%01%02;type=private").unwrap();
        assert!(e.uri);
        assert_eq!(e.token.label.as_deref(), Some("My Token"));
        assert_eq!(e.token.manufacturer.as_deref(), Some("m"));
        assert_eq!(e.token.model.as_deref(), Some("x"));
        assert_eq!(e.token.serial.as_deref(), Some("s"));
        assert_eq!(e.label.as_deref(), Some(b"k".as_slice()));
        assert_eq!(e.id, vec![1, 2]);
        assert_eq!(e.slot, None);
        let e = parse_engine_id("PKCS11:object=k?pin-value=1234").unwrap();
        assert_eq!(e.pin.as_deref(), Some(b"1234".as_slice()));
        assert_eq!(parse_engine_id("pkcs11:").map(|e| e.uri), Some(true));
        assert_eq!(parse_engine_id("pkcs11:id=01;").map(|e| e.id), Some(b"01".to_vec()));
        assert_eq!(parse_engine_id("pkcs11:object-type=cert").map(|e| e.uri), Some(true));
        assert_eq!(parse_engine_id("pkcs11:type=secret-key"), None);
        assert_eq!(parse_engine_id("pkcs11:slot-id=1"), None);
        assert_eq!(parse_engine_id("pkcs11:;id=01"), None);
        assert_eq!(parse_engine_id("pkcs11:id=%0"), None);
        assert_eq!(parse_engine_id("pkcs11:id=%zz"), None);
        assert_eq!(parse_engine_id("pkcs11:pin-value=1;pin-value=2"), None);
        assert_eq!(parse_engine_id("pkcs11:pin-source=|cmd"), None);
    }

    #[test]
    fn engine_uri_pin_source() {
        let dir = std::env::temp_dir().join(format!("twinx-engine-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pin");
        std::fs::write(&file, "5678\nrest\n").unwrap();
        let e = parse_engine_id(&format!("pkcs11:object=k;pin-source=file:{}", file.display())).unwrap();
        assert_eq!(e.pin.as_deref(), Some(b"5678\n".as_slice()));
        let e = parse_engine_id(&format!("pkcs11:pin-source={}", file.display())).unwrap();
        assert_eq!(e.pin.as_deref(), Some(b"5678\n".as_slice()));
        assert_eq!(parse_engine_id(&format!("pkcs11:pin-source={}", dir.join("none").display())), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn engine_slot_search() {
        let tokens = vec![tok(5, "a", true, true, true), tok(9, "b", true, true, true), tok(11, "c", false, false, false)];
        assert_eq!(engine_slots(&tokens, &parse_engine_id("slot_9").unwrap()), vec![1]);
        assert_eq!(engine_slots(&tokens, &parse_engine_id("4:01").unwrap()), Vec::<usize>::new());
        assert_eq!(engine_slots(&tokens, &parse_engine_id("01").unwrap()), vec![0]);
        assert_eq!(engine_slots(&tokens, &parse_engine_id("label_k").unwrap()), vec![0]);
        assert_eq!(engine_slots(&tokens, &parse_engine_id("pkcs11:token=b").unwrap()), vec![1]);
        assert_eq!(engine_slots(&tokens, &parse_engine_id("pkcs11:token=z").unwrap()), Vec::<usize>::new());
        assert_eq!(engine_slots(&tokens, &parse_engine_id("pkcs11:object=k").unwrap()), vec![0, 1, 2]);
        assert_eq!(engine_login_slots(&tokens, &[1]), (vec![1], true));
        assert_eq!(engine_login_slots(&tokens, &[1, 2]), (vec![1], true));
        assert_eq!(engine_login_slots(&tokens, &[0, 1, 2]), (vec![2], false));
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
        assert_eq!(err("store:pkcs11:object=k", &off), format!("cannot load certificate key \"store:pkcs11:object=k\": {}", store_open_failed("pkcs11:object=k")));
        assert!(store_open_failed("pkcs11:object=k").ends_with("calling stat(pkcs11:object=k) error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme (pkcs11 : 0), Properties (<null>))"));
        let on = crate::openssl_conf::OpensslConf { provider: Some(crate::openssl_conf::Provider { activate: true, module_path: Some("/nonexistent/p11.so".to_string()), ..Default::default() }), ..Default::default() };
        assert_eq!(err("store:http:x", &on), "cannot load certificate key \"store:http:x\": OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(http:x) error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme (http : 0), Properties (<null>))");
        assert_eq!(err("store:pkcs11:object=a b", &on), "cannot load certificate key \"store:pkcs11:object=a b\": OSSL_STORE_open() failed");
        assert_eq!(err("store:pkcs11:type=cert", &on), "cannot load certificate key \"store:pkcs11:type=cert\": OSSL_STORE_load() failed");
        assert_eq!(err("store:pkcs11:object=k", &on), "cannot load certificate key \"store:pkcs11:object=k\": OSSL_STORE_load() failed");
    }
}
