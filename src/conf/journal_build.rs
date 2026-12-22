use super::*;
use crate::limit::Fill;
use super::journal::{Event, Load, walk};

type Groups<'a> = (&'a upstream_build::BuiltUpstreams, &'a [Arc<crate::stream_proxy::Group>]);

pub(super) fn pipe(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_fifo())
}

fn run(load: Load, end: &str, names: &crate::vars::Names, built: &mut ssl_build::Built, zones: &cache_build::BuiltCacheZones, groups: Groups<'_>) -> Result<(), String> {
    match load {
        Load::Log(l) => log_build::run(l, built.logs()),
        Load::Tls(l) => ssl_build::run(l, end, names, built),
        Load::Cache(l) => zone_build::run_cache(l, zones),
        Load::Limit(l) => l.run(built.limit_zones()),
        Load::Session(l) => zone_build::run_session(l, built.session_zones()),
        Load::Upstream(l) => upstream_build::run(l, groups.0),
        Load::StreamGroup(l) => stream_build::run(l, groups.1),
        Load::File(l) => quic_build::run(l, &crate::disk::Disk, built.quic_keys()),
        Load::Module(l) => l.check(&crate::disk::Disk).map(drop),
        Load::Opens(_) => Ok(()),
        Load::Directory(l) => l.run(&crate::disk::Disk).map(drop),
        Load::TlsFiles(l) if l.files.iter().any(|(_, path, _)| pipe(path)) => Ok(()),
        Load::TlsFiles(l) => l.check(&crate::disk::Disk, &crate::host::Os, &mut Vec::new()).map(drop),
    }
}

pub(super) fn replay(journal: Vec<Event>, read: Result<(), String>) -> Result<(), String> {
    replay_in(journal, read, &crate::vars::Names::default(), &mut ssl_build::Built::default(), &HashMap::new(), (&HashMap::new(), &[]))
}

fn replay_in(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names, built: &mut ssl_build::Built, zones: &cache_build::BuiltCacheZones, groups: Groups<'_>) -> Result<(), String> {
    walk(journal, read, |load, end| run(load, end, names, built, zones, groups))
}

pub(super) fn replay_names(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names, mut built: ssl_build::Built, zones: &cache_build::BuiltCacheZones, groups: Groups<'_>) -> (Result<(), String>, ssl_build::Built) {
    let result = replay_in(journal, read, names, &mut built, zones, groups);
    (result, built)
}
