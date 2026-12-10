use std::path::{Path, PathBuf};

pub fn key_path(prefix: &Path, key: &str) -> PathBuf {
    if ["engine:", "store:"].iter().any(|s| key.starts_with(s)) { PathBuf::from(key) } else { prefix.join(key) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_keys_are_not_joined_with_the_prefix() {
        let joined = |k: &str| key_path(Path::new("/p"), k);
        assert_eq!(joined("engine:pkcs11:id_00"), PathBuf::from("engine:pkcs11:id_00"));
        assert_eq!(joined("store:pkcs11:token=NginxZero;object=nx_key_0"), PathBuf::from("store:pkcs11:token=NginxZero;object=nx_key_0"));
        assert_eq!(joined("store:file:/d/a.key"), PathBuf::from("store:file:/d/a.key"));
        assert_eq!(joined("localhost.key"), PathBuf::from("/p/localhost.key"));
        assert_eq!(joined("keys/engine:a.key"), PathBuf::from("/p/keys/engine:a.key"));
        assert_eq!(joined("/k/a.key"), PathBuf::from("/k/a.key"));
    }
}
