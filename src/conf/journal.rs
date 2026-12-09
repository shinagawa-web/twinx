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
    Refused { at: String, message: String },
}

impl Load {
    fn run(self) -> Result<(), String> {
        match self {
            Load::Log(l) => l.run(),
            Load::Tls(l) => l.run(),
            Load::Shm(l) => l.run(),
            Load::Zone(l) => l.run(),
            Load::File(l) => l.run(),
            Load::Module(l) => l.run(),
        }
    }
}

pub(super) fn replay(journal: Vec<Event>, read: Result<(), String>) -> Result<(), String> {
    let mut last = Vec::new();
    for event in journal {
        match event {
            Event::Load(Phase::CycleEnd, load) => last.push(load),
            Event::Load(_, load) => load.run()?,
            Event::Refused { at, message } => return Err(format!("{message} in {at}")),
        }
    }
    read?;
    last.sort_by_key(|load| !matches!(load, Load::Log(_)));
    last.into_iter().try_for_each(Load::run)
}

impl Builder<'_> {
    pub(super) fn replay(&mut self, read: Result<(), String>) -> Result<(), String> {
        replay(std::mem::take(&mut self.journal), read)
    }
}
