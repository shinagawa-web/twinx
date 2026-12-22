use super::*;

pub struct Trials<'a> {
    host: &'a dyn Host,
    held: HashMap<(&'static str, String, u64), Box<dyn std::any::Any>>,
}

impl Trials<'_> {
    pub fn new(host: &dyn Host) -> Trials<'_> {
        Trials { host, held: HashMap::new() }
    }

    pub fn host(&self) -> &dyn Host {
        self.host
    }

    pub fn files(&self) -> &dyn crate::config::Files {
        self.host.files()
    }

    fn hold(&mut self, kind: &'static str, name: String, size: u64, memory: u64) -> Result<(), String> {
        if let std::collections::hash_map::Entry::Vacant(free) = self.held.entry((kind, name, size)) { free.insert(self.host.trial_map(memory)?); }
        Ok(())
    }

    pub fn cache(&mut self, load: CacheLoad) -> Result<(), String> {
        let memory = crate::cache::memory(load.size, self.host.page_size());
        self.hold("cache", load.name, load.size, memory)
    }

    pub fn session(&mut self, load: SessionLoad) -> Result<(), String> {
        self.hold("shm", load.name, load.size, load.size).map_err(|e| format!("{e} in {}", load.at))
    }

    pub fn limit(&mut self, load: crate::limit::ZoneLoad) -> Result<(), String> {
        self.hold("shm", load.name(), load.size, load.size).map_err(|e| format!("{e} in {}", load.at))
    }

    pub fn ocsp(&mut self, name: String, size: u64, at: &str) -> Result<(), String> {
        self.hold("ocsp", name, size, crate::ocsp::memory(size)).map_err(|e| format!("{e} in {at}"))
    }
}

pub struct CacheLoad {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SessionLoad {
    pub name: String,
    pub size: u64,
    pub at: String,
}

impl Builder<'_> {
    pub fn record_cache_zone(&mut self, name: String, size: u64) {
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Cache(CacheLoad { name, size })));
    }

    pub fn record_session_zone(&mut self, name: String, size: u64, at: String) {
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Session(SessionLoad { name, size, at })));
    }

    pub fn record_limit_zone(&mut self) -> impl FnMut(crate::limit::ZoneLoad) + '_ {
        move |load| self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Limit(load)))
    }
}
