use std::path::{Path, PathBuf};

pub const BUILTIN: u64 = 20480;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Stapling {
    pub verify: bool,
    pub responder: Option<String>,
    pub file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ocsp {
    pub leaf: bool,
    pub responder: Option<String>,
    pub cache: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionOptions {
    pub tickets: bool,
    pub cache: bool,
    pub builtin: u64,
    pub zone: Option<String>,
    pub timeout: u64,
    pub early_data: bool,
}

impl Default for SessionOptions {
    fn default() -> SessionOptions {
        SessionOptions { tickets: true, cache: false, builtin: BUILTIN, zone: None, timeout: 300, early_data: false }
    }
}

pub fn key_path(prefix: &Path, key: &str) -> PathBuf {
    if key.starts_with("engine:") || key.starts_with("store:") && crate::nginx_version::since("1.29") { PathBuf::from(key) } else { prefix.join(crate::try_files::os_path(key)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_keys_are_not_joined_with_the_prefix() {
        let joined = |k: &str| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.29").unwrap()), || key_path(Path::new("/p"), k));
        let old = crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find("1.28").unwrap()), || key_path(Path::new("/p"), "store:file:/d/a.key"));
        assert_eq!(old, PathBuf::from("/p/store:file:/d/a.key"));
        assert_eq!(joined("engine:pkcs11:id_00"), PathBuf::from("engine:pkcs11:id_00"));
        assert_eq!(joined("store:pkcs11:token=NginxZero;object=nx_key_0"), PathBuf::from("store:pkcs11:token=NginxZero;object=nx_key_0"));
        assert_eq!(joined("store:file:/d/a.key"), PathBuf::from("store:file:/d/a.key"));
        assert_eq!(joined("localhost.key"), PathBuf::from("/p/localhost.key"));
        assert_eq!(joined("keys/engine:a.key"), PathBuf::from("/p/keys/engine:a.key"));
        assert_eq!(joined("/k/a.key"), PathBuf::from("/k/a.key"));
    }
}
