use std::io;
use std::os::fd::RawFd;

use rustls::{CipherSuite, ConnectionTrafficSecrets, ExtractedSecrets, ProtocolVersion};

const TLS_1_2_VERSION: u16 = 0x0303;
const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;
const NONCE_LEN: usize = 12;

#[cfg(target_os = "linux")]
const TCP_ULP: libc::c_int = 31;
#[cfg(target_os = "linux")]
const SOL_TLS: libc::c_int = 282;
#[cfg(target_os = "linux")]
const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_RX: libc::c_int = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Cipher {
    fn kind(self) -> u16 {
        match self {
            Cipher::Aes128Gcm => TLS_CIPHER_AES_GCM_128,
            Cipher::Aes256Gcm => TLS_CIPHER_AES_GCM_256,
            Cipher::Chacha20Poly1305 => TLS_CIPHER_CHACHA20_POLY1305,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            Cipher::Aes256Gcm | Cipher::Chacha20Poly1305 => 32,
        }
    }

    fn salt_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes256Gcm => 4,
            Cipher::Chacha20Poly1305 => 0,
        }
    }
}

pub fn cipher(suite: CipherSuite) -> Option<Cipher> {
    match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => Some(Cipher::Aes128Gcm),
        CipherSuite::TLS13_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Some(Cipher::Aes256Gcm),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            Some(Cipher::Chacha20Poly1305)
        }
        _ => None,
    }
}

pub fn tls_version(version: ProtocolVersion) -> Option<u16> {
    match version {
        ProtocolVersion::TLSv1_2 => Some(TLS_1_2_VERSION),
        ProtocolVersion::TLSv1_3 => Some(TLS_1_3_VERSION),
        _ => None,
    }
}

pub fn supported(version: ProtocolVersion, suite: CipherSuite) -> bool {
    tls_version(version).is_some() && cipher(suite).is_some()
}

pub fn crypto_info(version: u16, cipher: Cipher, key: &[u8], iv: &[u8], seq: u64) -> Option<Vec<u8>> {
    if key.len() != cipher.key_len() || iv.len() != NONCE_LEN {
        return None;
    }
    let (salt, iv) = iv.split_at(cipher.salt_len());
    let mut out = Vec::with_capacity(4 + iv.len() + key.len() + salt.len() + 8);
    out.extend_from_slice(&version.to_ne_bytes());
    out.extend_from_slice(&cipher.kind().to_ne_bytes());
    out.extend_from_slice(iv);
    out.extend_from_slice(key);
    out.extend_from_slice(salt);
    out.extend_from_slice(&seq.to_be_bytes());
    Some(out)
}

pub fn secret_info(version: u16, secret: &(u64, ConnectionTrafficSecrets)) -> Option<Vec<u8>> {
    let (seq, secrets) = secret;
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            crypto_info(version, Cipher::Aes128Gcm, key.as_ref(), iv.as_ref(), *seq)
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            crypto_info(version, Cipher::Aes256Gcm, key.as_ref(), iv.as_ref(), *seq)
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            crypto_info(version, Cipher::Chacha20Poly1305, key.as_ref(), iv.as_ref(), *seq)
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn setsockopt(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &[u8]) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value.as_ptr() as *const libc::c_void,
            value.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub fn ulp(fd: RawFd) -> io::Result<()> {
    setsockopt(fd, libc::IPPROTO_TCP, TCP_ULP, b"tls")
}

#[cfg(not(target_os = "linux"))]
pub fn ulp(_fd: RawFd) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn unsupported() -> io::Error {
    io::Error::from(io::ErrorKind::Unsupported)
}

pub fn start(fd: RawFd, version: ProtocolVersion, secrets: &ExtractedSecrets) -> io::Result<()> {
    let version = tls_version(version).ok_or_else(unsupported)?;
    let tx = secret_info(version, &secrets.tx).ok_or_else(unsupported)?;
    let rx = secret_info(version, &secrets.rx).ok_or_else(unsupported)?;
    set_crypto(fd, &tx, &rx)
}

#[cfg(target_os = "linux")]
fn set_crypto(fd: RawFd, tx: &[u8], rx: &[u8]) -> io::Result<()> {
    setsockopt(fd, SOL_TLS, TLS_TX, tx)?;
    setsockopt(fd, SOL_TLS, TLS_RX, rx)
}

#[cfg(not(target_os = "linux"))]
fn set_crypto(_fd: RawFd, _tx: &[u8], _rx: &[u8]) -> io::Result<()> {
    Err(unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::cipher::{AeadKey, Iv};

    #[repr(C)]
    struct TlsCryptoInfo {
        version: u16,
        cipher_type: u16,
    }

    #[repr(C)]
    struct AesGcm128 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 16],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct AesGcm256 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 32],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct Chacha20Poly1305 {
        info: TlsCryptoInfo,
        iv: [u8; 12],
        key: [u8; 32],
        salt: [u8; 0],
        rec_seq: [u8; 8],
    }

    fn bytes<T>(value: &T) -> Vec<u8> {
        let ptr = value as *const T as *const u8;
        unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<T>()) }.to_vec()
    }

    fn fill<const N: usize>(start: u8) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = start.wrapping_add(i as u8);
        }
        out
    }

    fn split_iv(iv: &[u8; 12]) -> ([u8; 4], [u8; 8]) {
        let mut salt = [0u8; 4];
        let mut rest = [0u8; 8];
        salt.copy_from_slice(&iv[..4]);
        rest.copy_from_slice(&iv[4..]);
        (salt, rest)
    }

    #[test]
    fn aes_gcm_128_matches_kernel_layout_both_versions() {
        let key: [u8; 16] = fill(0x10);
        let iv: [u8; 12] = fill(0xa0);
        let seq = 0x0102_0304_0506_0708u64;
        let (salt, explicit) = split_iv(&iv);
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let expected = AesGcm128 {
                info: TlsCryptoInfo { version, cipher_type: 51 },
                iv: explicit,
                key,
                salt,
                rec_seq: [1, 2, 3, 4, 5, 6, 7, 8],
            };
            let got = crypto_info(version, Cipher::Aes128Gcm, &key, &iv, seq).unwrap();
            assert_eq!(got.len(), 40);
            assert_eq!(got.len(), std::mem::size_of::<AesGcm128>());
            assert_eq!(got, bytes(&expected));
            assert_eq!(&got[4..12], &iv[4..]);
            assert_eq!(&got[28..32], &iv[..4]);
        }
    }

    #[test]
    fn aes_gcm_256_matches_kernel_layout_both_versions() {
        let key: [u8; 32] = fill(0x40);
        let iv: [u8; 12] = fill(0xc0);
        let (salt, explicit) = split_iv(&iv);
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let expected = AesGcm256 {
                info: TlsCryptoInfo { version, cipher_type: 52 },
                iv: explicit,
                key,
                salt,
                rec_seq: [0, 0, 0, 0, 0, 0, 0, 7],
            };
            let got = crypto_info(version, Cipher::Aes256Gcm, &key, &iv, 7).unwrap();
            assert_eq!(got.len(), 56);
            assert_eq!(got.len(), std::mem::size_of::<AesGcm256>());
            assert_eq!(got, bytes(&expected));
        }
    }

    #[test]
    fn chacha20_poly1305_matches_kernel_layout_both_versions() {
        let key: [u8; 32] = fill(0x70);
        let iv: [u8; 12] = fill(0xe0);
        for version in [TLS_1_2_VERSION, TLS_1_3_VERSION] {
            let expected = Chacha20Poly1305 {
                info: TlsCryptoInfo { version, cipher_type: 54 },
                iv,
                key,
                salt: [],
                rec_seq: [0xff; 8],
            };
            let got = crypto_info(version, Cipher::Chacha20Poly1305, &key, &iv, u64::MAX).unwrap();
            assert_eq!(got.len(), 56);
            assert_eq!(got.len(), std::mem::size_of::<Chacha20Poly1305>());
            assert_eq!(got, bytes(&expected));
        }
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        assert!(crypto_info(TLS_1_3_VERSION, Cipher::Aes128Gcm, &[0; 32], &[0; 12], 0).is_none());
        assert!(crypto_info(TLS_1_3_VERSION, Cipher::Aes256Gcm, &[0; 16], &[0; 12], 0).is_none());
        assert!(crypto_info(TLS_1_3_VERSION, Cipher::Chacha20Poly1305, &[0; 32], &[0; 8], 0).is_none());
    }

    #[test]
    fn extracted_secrets_become_crypto_info() {
        let key: [u8; 32] = fill(0x01);
        let iv: [u8; 12] = fill(0x81);
        let aes = (
            3u64,
            ConnectionTrafficSecrets::Aes256Gcm { key: AeadKey::from(key), iv: Iv::new(iv) },
        );
        assert_eq!(
            secret_info(TLS_1_3_VERSION, &aes).unwrap(),
            crypto_info(TLS_1_3_VERSION, Cipher::Aes256Gcm, &key, &iv, 3).unwrap()
        );
        let chacha = (
            9u64,
            ConnectionTrafficSecrets::Chacha20Poly1305 { key: AeadKey::from(key), iv: Iv::new(iv) },
        );
        assert_eq!(
            secret_info(TLS_1_2_VERSION, &chacha).unwrap(),
            crypto_info(TLS_1_2_VERSION, Cipher::Chacha20Poly1305, &key, &iv, 9).unwrap()
        );
    }

    #[test]
    fn suites_and_versions() {
        assert_eq!(cipher(CipherSuite::TLS13_AES_128_GCM_SHA256), Some(Cipher::Aes128Gcm));
        assert_eq!(
            cipher(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384),
            Some(Cipher::Aes256Gcm)
        );
        assert_eq!(
            cipher(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
            Some(Cipher::Chacha20Poly1305)
        );
        assert_eq!(cipher(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA), None);
        assert!(supported(ProtocolVersion::TLSv1_3, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
        assert!(!supported(ProtocolVersion::TLSv1_1, CipherSuite::TLS13_AES_128_GCM_SHA256));
        assert_eq!(tls_version(ProtocolVersion::TLSv1_2), Some(0x0303));
        assert_eq!(tls_version(ProtocolVersion::TLSv1_3), Some(0x0304));
    }
}
