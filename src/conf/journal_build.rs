use super::*;
use super::journal::{Event, Load, walk};

type Groups<'a> = (&'a upstream_build::BuiltUpstreams, &'a [Arc<crate::stream_proxy::Group>]);

impl Load {
    fn run(self, names: &crate::vars::Names, built: &mut ssl_build::Built, zones: &cache_build::BuiltCacheZones, groups: Groups<'_>) -> Result<(), String> {
        match self {
            Load::Log(l) => l.run(built.logs()),
            Load::Tls(l) => l.run_into(names, built),
            Load::Cache(l) => l.run(zones),
            Load::Limit(l) => l.run(built.limit_zones()),
            Load::Session(l) => l.run(built.session_zones()),
            Load::Upstream(l) => l.run(groups.0),
            Load::StreamGroup(l) => l.run(groups.1),
            Load::File(l) => l.run_into(&crate::disk::Disk, built.quic_keys()),
            Load::Module(l) => l.run(&crate::disk::Disk),
        }
    }
}

pub(super) fn replay(journal: Vec<Event>, read: Result<(), String>) -> Result<(), String> {
    replay_in(journal, read, &crate::vars::Names::default(), &mut ssl_build::Built::default(), &HashMap::new(), (&HashMap::new(), &[]))
}

fn replay_in(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names, built: &mut ssl_build::Built, zones: &cache_build::BuiltCacheZones, groups: Groups<'_>) -> Result<(), String> {
    walk(journal, read, |load| load.run(names, built, zones, groups))
}

pub(super) fn replay_names(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names, mut built: ssl_build::Built, zones: &cache_build::BuiltCacheZones, groups: Groups<'_>) -> (Result<(), String>, ssl_build::Built) {
    let result = replay_in(journal, read, names, &mut built, zones, groups);
    (result, built)
}
