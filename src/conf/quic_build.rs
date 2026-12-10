use super::*;
use super::quic::Load;

pub(super) type HostKey = std::sync::Arc<std::sync::OnceLock<Box<[u8]>>>;

pub(super) type BuiltKeys = HashMap<usize, HostKey>;

pub(super) fn host_key(key: Option<Box<[u8]>>) -> HostKey {
    let built = HostKey::default();
    if let Some(key) = key { let _ = built.set(key); }
    built
}

impl Load {
    pub(super) fn run_into(self, files: &dyn crate::config::Files, keys: &BuiltKeys) -> Result<(), String> {
        let key = self.read(files)?;
        if let Some(built) = keys.get(&self.id) { let _ = built.set(key); }
        Ok(())
    }
}
