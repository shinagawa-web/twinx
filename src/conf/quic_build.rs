use super::*;
use super::quic::Load;

pub(super) type HostKey = std::sync::Arc<std::sync::OnceLock<Box<[u8]>>>;

pub(super) type BuiltKeys = HashMap<usize, HostKey>;

pub(super) fn host_key(key: Option<Box<[u8]>>) -> HostKey {
    let built = HostKey::default();
    if let Some(key) = key { let _ = built.set(key); }
    built
}

pub(super) fn run(load: Load, files: &dyn crate::config::Files, keys: &BuiltKeys) -> Result<(), String> {
    let key = load.read(files)?;
    if let Some((built, key)) = keys.get(&load.id).zip(key) { let _ = built.set(key); }
    Ok(())
}
