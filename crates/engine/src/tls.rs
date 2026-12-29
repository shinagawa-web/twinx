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
    pub addrs: Vec<core::net::SocketAddr>,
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

pub const DATA: &str = "data:";

pub fn data(path: &Path) -> Option<&[u8]> {
    path.as_os_str().as_encoded_bytes().strip_prefix(DATA.as_bytes())
}

pub fn shown(path: &Path) -> String {
    if data(path).is_some() { DATA.to_string() } else { path.display().to_string() }
}

pub fn shown_in(prefix: &Path, path: &Path) -> String {
    shown(path.strip_prefix(prefix).unwrap_or(path))
}

pub fn certificate_path(prefix: &Path, certificate: &str) -> PathBuf {
    let path = crate::try_files::os_path(certificate);
    if data(&path).is_some() { path } else { prefix.join(path) }
}

pub fn on_token(key: &str) -> bool {
    let store = key.strip_prefix("store:").filter(|_| crate::nginx_version::since("1.29"));
    key.starts_with("engine:pkcs11:") || store.and_then(|uri| uri.get(..7)).is_some_and(|s| s.eq_ignore_ascii_case("pkcs11:"))
}

pub fn key_path(prefix: &Path, key: &str) -> PathBuf {
    if key.starts_with("engine:") || key.starts_with("store:") && crate::nginx_version::since("1.29") { PathBuf::from(key) } else { certificate_path(prefix, key) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_neither_joined_with_the_prefix_nor_shown() {
        let prefix = Path::new("/p");
        for path in [certificate_path(prefix, "data:a//b/"), key_path(prefix, "data:a//b/")] {
            assert_eq!(data(&path), Some(&b"a//b/"[..]));
            assert_eq!((shown(&path), shown_in(prefix, &path)), ("data:".to_string(), "data:".to_string()));
        }
        let file = certificate_path(prefix, "a.crt");
        assert_eq!((data(&file), shown(&file), shown_in(prefix, &file)), (None, "/p/a.crt".to_string(), "a.crt".to_string()));
    }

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
