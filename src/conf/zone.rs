use super::*;

#[allow(dead_code)]
pub(super) struct Load(pub(super) crate::limit::Load);

impl Load {
    pub(super) fn run(self) -> Result<(), String> {
        (self.0)()
    }
}

pub(super) struct CacheLoad {
    pub(super) name: String,
    pub(super) size: u64,
}

impl CacheLoad {
    pub(super) fn run(self, zones: &cache::BuiltCacheZones) -> Result<(), String> {
        zones.get(&self.name).map_or(Ok(()), |zone| zone.share(&self.name, self.size))
    }
}

impl Builder<'_> {
    pub(super) fn record_cache_zone(&mut self, name: String, size: u64) {
        self.journal.push(super::journal::Event::Load(super::journal::Phase::CycleEnd, super::journal::Load::Cache(CacheLoad { name, size })));
    }
}
