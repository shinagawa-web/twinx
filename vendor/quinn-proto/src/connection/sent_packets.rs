use std::{
    collections::VecDeque,
    ops::{Bound, RangeBounds},
};

use super::spaces::SentPacket;

/// Packets in flight by number, in a ring: numbers are given out in order with few gaps
// twinx patch
#[derive(Default)]
pub(super) struct SentPackets {
    first: u64,
    slots: VecDeque<Option<SentPacket>>,
}

impl SentPackets {
    const KEPT: usize = 64;

    fn index(&self, number: u64) -> Option<usize> {
        usize::try_from(number.checked_sub(self.first)?).ok()
    }

    pub(super) fn get(&self, number: u64) -> Option<&SentPacket> {
        self.slots.get(self.index(number)?)?.as_ref()
    }

    pub(super) fn insert(&mut self, number: u64, packet: SentPacket) {
        if self.slots.is_empty() {
            self.first = number;
        }
        let index = self
            .index(number)
            .filter(|i| *i >= self.slots.len())
            .expect("packet numbers only grow");
        self.slots.resize_with(index, || None);
        self.slots.push_back(Some(packet));
    }

    pub(super) fn remove(&mut self, number: u64) -> Option<SentPacket> {
        let index = self.index(number)?;
        let packet = self.slots.get_mut(index)?.take()?;
        while let Some(None) = self.slots.front() {
            self.slots.pop_front();
            self.first += 1;
        }
        while let Some(None) = self.slots.back() {
            self.slots.pop_back();
        }
        if self.slots.is_empty() && self.slots.capacity() > Self::KEPT {
            self.slots.shrink_to(Self::KEPT);
        }
        Some(packet)
    }

    pub(super) fn range(
        &self,
        range: impl RangeBounds<u64>,
    ) -> impl Iterator<Item = (u64, &SentPacket)> {
        let place = |number: u64| {
            usize::try_from(number.saturating_sub(self.first))
                .unwrap_or(usize::MAX)
                .min(self.slots.len())
        };
        let start = match range.start_bound() {
            Bound::Included(n) => place(*n),
            Bound::Excluded(n) => place(n.saturating_add(1)),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(n) => place(n.saturating_add(1)),
            Bound::Excluded(n) => place(*n),
            Bound::Unbounded => self.slots.len(),
        };
        let first = self.first + start as u64;
        self.slots
            .range(start..end.max(start))
            .zip(first..)
            .filter_map(|(slot, number)| Some((number, slot.as_ref()?)))
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &SentPacket> {
        self.slots.iter().flatten()
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut SentPacket> {
        self.slots.iter_mut().flatten()
    }

    pub(super) fn into_values(self) -> impl Iterator<Item = SentPacket> {
        self.slots.into_iter().flatten()
    }
}
