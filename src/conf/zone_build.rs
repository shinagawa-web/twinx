use super::*;
use super::zone::{CacheLoad, SessionLoad};

impl CacheLoad {
    pub(super) fn run(self, zones: &cache_build::BuiltCacheZones) -> Result<(), String> {
        zones.get(&self.name).map_or(Ok(()), |zone| zone.share(&self.name, self.size))
    }
}

impl SessionLoad {
    pub(super) fn run(self, zones: &plain_build::BuiltSessionZones) -> Result<(), String> {
        let memory = crate::shm::zone(&self.name, self.size).map_err(|m| format!("{m} in {}", self.at))?;
        if let Some(slot) = zones.get(&self.name) { let _ = slot.set(memory); }
        Ok(())
    }
}
