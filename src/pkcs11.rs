use rustls::SignatureScheme;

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

pub fn spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let alg = der(0x30, &[RSA_ENCRYPTION_OID, DER_NULL].concat());
    let key = der(0x30, &[der_uint(modulus), der_uint(exponent)].concat());
    der(0x30, &[alg, bit_string(&key)].concat())
}

pub fn choose_scheme(offered: &[SignatureScheme]) -> Option<SignatureScheme> {
    RSA_SCHEMES.iter().find(|s| offered.contains(*s)).copied()
}

pub fn hash_of(scheme: SignatureScheme) -> Option<(&'static ring::digest::Algorithm, &'static [u8])> {
    use ring::digest::{SHA256, SHA384, SHA512};
    match scheme {
        SignatureScheme::RSA_PSS_SHA256 | SignatureScheme::RSA_PKCS1_SHA256 => Some((&SHA256, SHA256_OID)),
        SignatureScheme::RSA_PSS_SHA384 | SignatureScheme::RSA_PKCS1_SHA384 => Some((&SHA384, SHA384_OID)),
        SignatureScheme::RSA_PSS_SHA512 | SignatureScheme::RSA_PKCS1_SHA512 => Some((&SHA512, SHA512_OID)),
        _ => None,
    }
}

pub fn digest_info(hash_oid: &[u8], digest: &[u8]) -> Vec<u8> {
    der(0x30, &[der(0x30, &[hash_oid, DER_NULL].concat()), der(0x04, digest)].concat())
}

pub const ENGINE_SYNTAX: &str = "invalid syntax";
pub const ENGINE_BY_ID: &str = "ENGINE_by_id() failed";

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

pub fn engine_refusal(key: &str) -> &'static str {
    let rest = key.strip_prefix("engine:").unwrap_or(key);
    if rest.contains(':') { ENGINE_BY_ID } else { ENGINE_SYNTAX }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_from_rsa_modulus_and_exponent() {
        assert_eq!(
            spki(&[0x00, 0x80, 0x01], &[0x01, 0x00, 0x01]),
            [
                0x30, 0x1e, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x0d, 0x00, 0x30, 0x0a, 0x02,
                0x03, 0x00, 0x80, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01
            ]
        );
        let got = spki(&[0xc0; 256], &[0x01, 0x00, 0x01]);
        assert_eq!(got.len(), 294);
        assert_eq!(
            got[..33],
            [
                0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f,
                0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00
            ]
        );
        assert_eq!(got[289..], [0x02, 0x03, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn scheme_choice_by_offer() {
        use SignatureScheme as S;
        let all = [S::ECDSA_NISTP256_SHA256, S::ECDSA_NISTP384_SHA384, S::ED25519, S::RSA_PKCS1_SHA256, S::RSA_PSS_SHA256, S::RSA_PSS_SHA384];
        assert_eq!(choose_scheme(&all), Some(S::RSA_PSS_SHA384));
        assert_eq!(choose_scheme(&[S::RSA_PKCS1_SHA256, S::RSA_PKCS1_SHA384]), Some(S::RSA_PKCS1_SHA384));
        assert_eq!(choose_scheme(&[S::RSA_PSS_SHA256]), Some(S::RSA_PSS_SHA256));
        assert_eq!(choose_scheme(&[S::ECDSA_NISTP256_SHA256, S::ED25519]), None);
    }

    #[test]
    fn digest_info_per_scheme() {
        use SignatureScheme as S;
        let info = |scheme| hash_of(scheme).map(|(alg, oid)| digest_info(oid, ring::digest::digest(alg, b"m").as_ref()));
        let digest = ring::digest::digest(&ring::digest::SHA256, b"m");
        let prefix = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
        assert_eq!(info(S::RSA_PKCS1_SHA256).unwrap(), [&prefix[..], digest.as_ref()].concat());
        assert_eq!(info(S::RSA_PKCS1_SHA512).unwrap()[..19], [0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]);
        assert!(info(S::ED25519).is_none());
    }

    #[test]
    fn engine_names() {
        assert_eq!(engine_refusal("engine:pkcs11"), ENGINE_SYNTAX);
        assert_eq!(engine_refusal("engine:"), ENGINE_SYNTAX);
        assert_eq!(engine_refusal("engine:dynamic:01"), ENGINE_BY_ID);
        assert_eq!(engine_refusal("engine::01"), ENGINE_BY_ID);
    }
}
