use std::sync::Arc;

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use pkcs8::der::{asn1::UintRef, Decode};
use ring::rand::SecureRandom;
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::pkcs11::{choose_scheme, digest_info, hash_of, spki, KeyKind, PublicParts};

const PRECISION: u32 = 2048;
const RSA_ENCRYPTION: pkcs8::ObjectIdentifier = pkcs8::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

struct Numbers {
    modulus: BoxedMontyParams,
    bits: usize,
    private: BoxedUint,
}

impl Numbers {
    fn power(&self, base: BoxedUint, exponent: &BoxedUint) -> BoxedUint {
        BoxedMontyForm::new(base, &self.modulus).pow(exponent).retrieve()
    }
}

pub struct RsaKey {
    numbers: Arc<Numbers>,
    spki: Vec<u8>,
}

impl RsaKey {
    pub fn load(key: &PrivateKeyDer<'_>) -> Option<RsaKey> {
        match key {
            PrivateKeyDer::Pkcs1(der) => RsaKey::parse(der.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(der) => {
                let info = pkcs8::PrivateKeyInfoRef::try_from(der.secret_pkcs8_der()).ok()?;
                (info.algorithm.oid == RSA_ENCRYPTION).then(|| RsaKey::parse(info.private_key.as_bytes()))?
            }
            _ => None,
        }
    }

    fn parse(der: &[u8]) -> Option<RsaKey> {
        let parts = Vec::<UintRef>::from_der(der).ok()?;
        let [_, modulus, exponent, private, ..] = parts.as_slice() else { return None };
        let number = |n: &UintRef| BoxedUint::from_be_slice(n.as_bytes(), PRECISION).ok();
        let n = number(modulus)?;
        let bits = n.bit_width_vartime() as usize;
        if !(twinx_engine::tls_keys::OPENSSL_3_RSA_BITS..2048).contains(&bits) {
            return None;
        }
        let numbers = Numbers { modulus: BoxedMontyParams::new_vartime(Odd::new(n).into_option()?), bits, private: number(private)? };
        let two = BoxedUint::from_be_slice(&[2], PRECISION).ok()?;
        if numbers.power(numbers.power(two.clone(), &numbers.private), &number(exponent)?) != two {
            return None;
        }
        let public = PublicParts::Rsa { modulus: modulus.as_bytes().to_vec(), exponent: exponent.as_bytes().to_vec() };
        Some(RsaKey { numbers: Arc::new(numbers), spki: spki(&public).ok()? })
    }
}

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaKey").field("bits", &self.numbers.bits).finish_non_exhaustive()
    }
}

impl rustls::sign::SigningKey for RsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        let scheme = choose_scheme(KeyKind::Rsa, offered)?;
        Some(Box::new(RsaSigner { numbers: self.numbers.clone(), scheme }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

struct RsaSigner {
    numbers: Arc<Numbers>,
    scheme: SignatureScheme,
}

impl std::fmt::Debug for RsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaSigner").field("scheme", &self.scheme).finish_non_exhaustive()
    }
}

fn pkcs1_padded(info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0xff; len - info.len()];
    out[0] = 0;
    out[1] = 1;
    *out.last_mut().unwrap() = 0;
    out.extend_from_slice(info);
    out
}

fn pss_padded(alg: &'static ring::digest::Algorithm, digest: &[u8], salt: &[u8], bits: usize) -> Vec<u8> {
    let hash = ring::digest::digest(alg, &[&[0; 8], digest, salt].concat());
    let len = bits.div_ceil(8);
    let mut out = vec![0; len - hash.as_ref().len() - 1];
    let start = out.len() - salt.len();
    out[start - 1] = 1;
    out[start..].copy_from_slice(salt);
    for (i, block) in out.chunks_mut(alg.output_len()).enumerate() {
        let mask = ring::digest::digest(alg, &[hash.as_ref(), &(i as u32).to_be_bytes()].concat());
        block.iter_mut().zip(mask.as_ref()).for_each(|(b, m)| *b ^= m);
    }
    out[0] &= 0xff >> (8 * len - bits);
    out.extend_from_slice(hash.as_ref());
    out.push(0xbc);
    out
}

impl rustls::sign::Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let failed = |what: &str| rustls::Error::General(what.to_string());
        let (alg, _, _, oid) = hash_of(self.scheme).ok_or_else(|| failed("unsupported signature scheme"))?;
        let digest = ring::digest::digest(alg, message);
        let len = self.numbers.bits.div_ceil(8);
        let padded = match self.scheme {
            SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PKCS1_SHA512 => pkcs1_padded(&digest_info(oid, digest.as_ref()), len),
            _ => {
                let mut salt = vec![0; alg.output_len()];
                ring::rand::SystemRandom::new().fill(&mut salt).map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
                pss_padded(alg, digest.as_ref(), &salt, self.numbers.bits - 1)
            }
        };
        let base = BoxedUint::from_be_slice(&padded, PRECISION).map_err(|_| failed("RSA sign failed"))?;
        let signature = self.numbers.power(base, &self.numbers.private).to_be_bytes();
        Ok(signature[signature.len() - len..].to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
