use super::*;
use super::zone::{CacheLoad, SessionLoad};

pub(super) fn run_cache(load: CacheLoad, zones: &cache_build::BuiltCacheZones) -> Result<(), String> {
    zones.get(&load.name).map_or(Ok(()), |zone| zone.share(&load.name, load.size))
}

pub(super) fn run_session(load: SessionLoad, zones: &plain_build::BuiltSessionZones) -> Result<(), String> {
    let memory = crate::shm::zone(&load.name, load.size).map_err(|m| format!("{m} in {}", load.at))?;
    if let Some(slot) = zones.get(&load.name) { let _ = slot.set(memory); }
    Ok(())
}
