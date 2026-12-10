use super::*;

pub(super) struct CacheLoad {
    pub(super) name: String,
    pub(super) size: u64,
}

impl CacheLoad {
    pub(super) fn run(self, zones: &cache::BuiltCacheZones) -> Result<(), String> {
        zones.get(&self.name).map_or(Ok(()), |zone| zone.share(&self.name, self.size))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SessionLoad {
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) at: String,
}

impl SessionLoad {
    pub(super) fn run(self, zones: &plain::BuiltSessionZones) -> Result<(), String> {
        let memory = crate::shm::zone(&self.name, self.size).map_err(|m| format!("{m} in {}", self.at))?;
        if let Some(slot) = zones.get(&self.name) { let _ = slot.set(memory); }
        Ok(())
    }
}

impl Builder<'_> {
    pub(super) fn record_cache_zone(&mut self, name: String, size: u64) {
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Cache(CacheLoad { name, size })));
    }

    pub(super) fn record_session_zone(&mut self, name: String, size: u64, at: String) {
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Session(SessionLoad { name, size, at })));
    }

    pub(super) fn record_limit_zone(&mut self) -> impl FnMut(crate::limit::ZoneLoad) + '_ {
        move |load| self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Limit(load)))
    }
}
