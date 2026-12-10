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

impl Load {
    fn check(self, trials: &mut zone::Trials<'_>) -> Result<(), String> {
        match self {
            Load::Tls(ssl::Load::OcspZone { name, size, at }) => trials.ocsp(name, size, &at),
            Load::Tls(l) => l.check(),
            Load::Cache(l) => trials.cache(l),
            Load::Limit(l) => trials.limit(l),
            Load::Session(l) => trials.session(l),
            Load::File(l) => l.read(trials.files()).map(drop),
            Load::Module(l) => l.run(trials.files()),
            Load::Log(_) | Load::Upstream(_) | Load::StreamGroup(_) => Ok(()),
        }
    }
}

pub(super) fn check(journal: Vec<Event>, read: Result<(), String>, host: &dyn Host) -> Result<(), String> {
    let mut trials = zone::Trials::new(host);
    walk(journal, read, |load| load.check(&mut trials))
}

pub(super) fn walk(journal: Vec<Event>, read: Result<(), String>, mut run: impl FnMut(Load) -> Result<(), String>) -> Result<(), String> {
    let mut last = Vec::new();
    let mut open: Vec<(Block, Load)> = Vec::new();
    for event in journal {
        match event {
            Event::Load(Phase::CycleEnd, load) => last.push(load),
            Event::Load(Phase::BlockEnd(block), load) => open.push((block, load)),
            Event::Load(Phase::Directive, load) => run(load)?,
            Event::End(block) => {
                let (mut ended, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|(b, _)| *b == block);
                open = rest;
                ended.sort_by_key(|(_, load)| merged(load));
                ended.into_iter().try_for_each(|(_, load)| run(load))?;
            }
            Event::Refused { at, message } => return Err(format!("{message} in {at}")),
        }
    }
    read?;
    last.sort_by_key(|load| !matches!(load, Load::Log(_)));
    last.into_iter().try_for_each(run)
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
