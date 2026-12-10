use super::*;

pub(super) struct Trials<'a> {
    host: &'a dyn Host,
    held: Vec<(&'static str, String, u64, Box<dyn std::any::Any>)>,
}

impl Trials<'_> {
    pub(super) fn new(host: &dyn Host) -> Trials<'_> {
        Trials { host, held: Vec::new() }
    }

    pub(super) fn files(&self) -> &dyn crate::config::Files {
        self.host.files()
    }

    fn hold(&mut self, kind: &'static str, name: String, size: u64, memory: usize) -> Result<(), String> {
        if self.held.iter().any(|h| h.0 == kind && h.1 == name && h.2 == size) { return Ok(()) }
        self.held.push((kind, name, size, self.host.trial_map(memory)?));
        Ok(())
    }

    pub(super) fn cache(&mut self, load: CacheLoad) -> Result<(), String> {
        let memory = crate::cache::memory(load.size, self.host.page_size());
        self.hold("cache", load.name, load.size, memory)
    }

    pub(super) fn session(&mut self, load: SessionLoad) -> Result<(), String> {
        self.hold("shm", load.name, load.size, load.size as usize).map_err(|e| format!("{e} in {}", load.at))
    }

    pub(super) fn limit(&mut self, load: crate::limit::ZoneLoad) -> Result<(), String> {
        self.hold("shm", load.name(), load.size, load.size as usize).map_err(|e| format!("{e} in {}", load.at))
    }

    pub(super) fn ocsp(&mut self, name: String, size: u64, at: &str) -> Result<(), String> {
        self.hold("ocsp", name, size, crate::ocsp::memory(size)).map_err(|e| format!("{e} in {at}"))
    }
}

pub(super) struct CacheLoad {
    pub(super) name: String,
    pub(super) size: u64,
}

impl CacheLoad {
    pub(super) fn run(self, zones: &cache_build::BuiltCacheZones) -> Result<(), String> {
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
