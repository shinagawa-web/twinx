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
    Shm(shm::Load),
    Zone(zone::Load),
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
    fn run(self, names: &crate::vars::Names) -> Result<(), String> {
        match self {
            Load::Log(l) => l.run(),
            Load::Tls(l) => l.run(names),
            Load::Shm(l) => l.run(),
            Load::Zone(l) => l.run(),
            Load::File(l) => l.run(),
            Load::Module(l) => l.run(),
        }
    }
}

pub(super) fn replay(journal: Vec<Event>, read: Result<(), String>) -> Result<(), String> {
    replay_in(journal, read, &crate::vars::Names::default())
}

fn replay_in(journal: Vec<Event>, read: Result<(), String>, names: &crate::vars::Names) -> Result<(), String> {
    let mut last = Vec::new();
    let mut open: Vec<(Block, Load)> = Vec::new();
    for event in journal {
        match event {
            Event::Load(Phase::CycleEnd, load) => last.push(load),
            Event::Load(Phase::BlockEnd(block), load) => open.push((block, load)),
            Event::Load(Phase::Directive, load) => load.run(names)?,
            Event::End(block) => {
                let (mut ended, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|(b, _)| *b == block);
                open = rest;
                ended.sort_by_key(|(_, load)| merged(load));
                ended.into_iter().try_for_each(|(_, load)| load.run(names))?;
            }
            Event::Refused { at, message } => return Err(format!("{message} in {at}")),
        }
    }
    read?;
    last.sort_by_key(|load| !matches!(load, Load::Log(_)));
    last.into_iter().try_for_each(|load| load.run(names))
}

fn merged(load: &Load) -> u8 {
    match load {
        Load::Tls(ssl::Load::StreamClient(..)) => 0,
        Load::Tls(ssl::Load::Client { .. }) => 2,
        _ => 1,
    }
}

impl Builder<'_> {
    pub(super) fn replay(&mut self, read: Result<(), String>) -> Result<(), String> {
        replay_in(std::mem::take(&mut self.journal), read, &self.names)
    }
}
