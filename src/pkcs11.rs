use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;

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
}
