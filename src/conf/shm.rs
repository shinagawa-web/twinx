use super::*;

pub(super) struct Load(pub(super) crate::limit::Load);

impl Load {
    pub(super) fn run(self) -> Result<(), String> {
        (self.0)()
    }
}

impl Builder<'_> {
    pub(super) fn record_shm(&mut self) -> impl FnMut(crate::limit::Load) + '_ {
        move |load| self.journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::Shm(Load(load))))
    }
}
