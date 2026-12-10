use super::*;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Block {
    Http,
    Stream,
    Mail,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Directive,
    BlockEnd(Block),
    CycleEnd,
}

#[allow(dead_code)]
pub(super) enum Load {
    Log(log::Load),
    Tls(ssl::Load),
    Cache(zone::CacheLoad),
    Limit(crate::limit::ZoneLoad),
    Session(zone::SessionLoad),
    Upstream(upstream::Load),
    StreamGroup(stream::GroupLoad),
    File(quic::Load),
    Module(main::Load),
}

#[allow(dead_code)]
pub(super) enum Event {
    Load(Phase, Load),
    End(Block),
    Refused { at: String, message: String },
}

type Groups<'a> = (&'a upstream::BuiltUpstreams, &'a [Arc<crate::stream_proxy::Group>]);

impl Load {
    fn run(self, names: &crate::vars::Names, built: &mut ssl::Built, zones: &cache::BuiltCacheZones, groups: Groups<'_>) -> Result<(), String> {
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
    replay_in(journal, read, &crate::vars::Names::default(), &mut ssl::Built::default(), &HashMap::new(), (&HashMap::new(), &[]))
}

fn replay_in(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names, built: &mut ssl::Built, zones: &cache::BuiltCacheZones, groups: Groups<'_>) -> Result<(), String> {
    let mut last = Vec::new();
    let mut open: Vec<(Block, Load)> = Vec::new();
    for event in journal {
        match event {
            Event::Load(Phase::CycleEnd, load) => last.push(load),
            Event::Load(Phase::BlockEnd(block), load) => open.push((block, load)),
            Event::Load(Phase::Directive, load) => load.run(names, built, zones, groups)?,
            Event::End(block) => {
                let (mut ended, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|(b, _)| *b == block);
                open = rest;
                ended.sort_by_key(|(_, load)| merged(load));
                ended.into_iter().try_for_each(|(_, load)| load.run(names, built, zones, groups))?;
            }
            Event::Refused { at, message } => return Err(format!("{message} in {at}")),
        }
    }
    read?;
    last.sort_by_key(|load| !matches!(load, Load::Log(_)));
    last.into_iter().try_for_each(|load| load.run(names, built, zones, groups))
}

fn merged(load: &Load) -> u8 {
    match load {
        Load::Tls(ssl::Load::StreamClient { .. }) => 0,
        Load::Tls(ssl::Load::Client { load, .. }) => match load.module.as_str() {
            "uwsgi" => 3,
            "grpc" => 4,
            _ => 2,
        },
        _ => 1,
    }
}

pub(super) fn replay_names(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names, mut built: ssl::Built, zones: &cache::BuiltCacheZones, groups: Groups<'_>) -> (Result<(), String>, ssl::Built) {
    let result = replay_in(journal, read, names, &mut built, zones, groups);
    (result, built)
}
