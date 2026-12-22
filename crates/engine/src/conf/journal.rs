use super::*;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    Http,
    Stream,
    Mail,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Directive,
    BlockEnd(Block),
    CycleEnd,
}

#[allow(dead_code)]
pub enum Load {
    Log(log::Load),
    Tls(ssl::Load),
    Cache(zone::CacheLoad),
    Limit(crate::limit::ZoneLoad),
    Session(zone::SessionLoad),
    Upstream(upstream::Load),
    StreamGroup(stream::GroupLoad),
    File(quic::Load),
    TlsFiles(crate::tls_files::Load),
    Module(main::Load),
    Directory(main::Directory),
    Opens(log::Opens),
}

pub type TlsLoader<'a> = &'a mut dyn FnMut(ssl::Load, &str) -> Result<(), String>;

#[allow(dead_code)]
pub enum Event {
    Load(Phase, Load),
    End(Block, String),
    Refused { at: String, message: String },
}

impl Load {
    fn check(self, trials: &mut zone::Trials<'_>, notes: &mut Vec<crate::config::Note>, warnings: &mut Vec<String>, tls: &mut Option<TlsLoader<'_>>, end: &str) -> Result<(), String> {
        let mut missing = |directive: &str, path: &Path, at: String| notes.push(crate::config::Note::new(at, crate::config::not_given(directive, path)));
        match self {
            Load::Tls(ssl::Load::OcspZone { name, size, at }) => trials.ocsp(name, size, &at),
            Load::Tls(l) => match tls {
                Some(load) => load(l, end),
                None => l.check(),
            },
            Load::Cache(l) => trials.cache(l),
            Load::Limit(l) => trials.limit(l),
            Load::Session(l) => trials.session(l),
            Load::File(l) => l.read(trials.files()).map(|key| if key.is_none() { missing("quic_host_key", &l.path, l.at) }),
            Load::TlsFiles(l) => l.check(trials.files(), trials.host(), warnings).map(|unread| for (directive, path, at) in unread { missing(&directive, &path, at) }),
            Load::Module(l) => l.check(trials.files()).map(|given| if !given { missing("load_module", &l.path, l.at) }),
            Load::Directory(l) => l.run(trials.files()).map(|given| if !given { missing("working_directory", &l.path, l.at) }),
            Load::Opens(l) => l.check(trials.host()),
            Load::Log(_) | Load::Upstream(_) | Load::StreamGroup(_) => Ok(()),
        }
    }
}

pub fn check(journal: Vec<Event>, read: Result<(), String>, host: &dyn Host, notes: &mut Vec<crate::config::Note>, warnings: &mut Vec<String>, mut tls: Option<TlsLoader<'_>>) -> Result<(), String> {
    let mut trials = zone::Trials::new(host);
    walk(journal, read, |load, end| load.check(&mut trials, notes, warnings, &mut tls, end))
}

pub fn walk(journal: Vec<Event>, read: Result<(), String>, mut run: impl FnMut(Load, &str) -> Result<(), String>) -> Result<(), String> {
    let mut last = Vec::new();
    let mut open: Vec<(Block, Load)> = Vec::new();
    for event in journal {
        match event {
            Event::Load(Phase::CycleEnd, load) => last.push(load),
            Event::Load(Phase::BlockEnd(block), load) => open.push((block, load)),
            Event::Load(Phase::Directive, load) => run(load, "")?,
            Event::End(block, end) => {
                let (mut ended, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|(b, _)| *b == block);
                open = rest;
                ended.sort_by_key(|(b, load)| merged(b, load));
                ended.into_iter().try_for_each(|(_, load)| run(load, &end))?;
            }
            Event::Refused { at, message } => return Err(format!("{message} in {at}")),
        }
    }
    read?;
    last.sort_by_key(|load| match load { Load::Directory(_) => 0, Load::Log(_) | Load::Opens(_) => 1, _ => 2 });
    last.into_iter().try_for_each(|load| run(load, ""))
}

fn merged(block: &Block, load: &Load) -> u8 {
    let module = |name: &str| match name {
        "uwsgi" => 3,
        "grpc" => 4,
        _ => 2,
    };
    match load {
        Load::Tls(ssl::Load::StreamClient { .. }) => 0,
        Load::TlsFiles(l) if *block == Block::Stream && l.module == "proxy_" => 0,
        Load::Tls(ssl::Load::Client { load, .. }) => module(&load.module),
        Load::TlsFiles(l) if *block == Block::Http && !l.module.is_empty() => module(l.module.trim_end_matches('_')),
        _ => 1,
    }
}
