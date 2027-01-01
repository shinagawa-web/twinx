use std::{
    collections::{BTreeMap, VecDeque},
    ops::{Bound, RangeBounds},
};

use super::spaces::SentPacket;

// twinx patch (#3630): packets in flight by number, in a ring, those far behind in `old`
#[derive(Default)]
pub(super) struct SentPackets {
    old: BTreeMap<u64, SentPacket>,
    first: u64,
    slots: VecDeque<Option<SentPacket>>,
    live: usize,
}

impl SentPackets {
    const KEPT: usize = 64;
    const SLOTS_PER_PACKET: usize = 4;

    fn index(&self, number: u64) -> Option<usize> {
        usize::try_from(number.checked_sub(self.first)?).ok()
    }

    pub(super) fn get(&self, number: u64) -> Option<&SentPacket> {
        match self.index(number) {
            Some(index) => self.slots.get(index)?.as_ref(),
            None => self.old.get(&number),
        }
    }

    pub(super) fn insert(&mut self, number: u64, packet: SentPacket) {
        while !self.slots.is_empty() && self.is_sparse(number) {
            if let Some(Some(packet)) = self.slots.pop_front() {
                self.old.insert(self.first, packet);
                self.live -= 1;
            }
            self.first += 1;
        }
        if self.slots.is_empty() {
            self.first = number;
        }
        let index = self
            .index(number)
            .filter(|i| *i >= self.slots.len())
            .expect("packet numbers only grow");
        self.slots.resize_with(index, || None);
        self.slots.push_back(Some(packet));
        self.live += 1;
    }

    fn is_sparse(&self, number: u64) -> bool {
        let limit = Self::KEPT.max((self.live + 1) * Self::SLOTS_PER_PACKET);
        number.saturating_sub(self.first) >= limit as u64
    }

    pub(super) fn remove(&mut self, number: u64) -> Option<SentPacket> {
        let Some(index) = self.index(number) else {
            return self.old.remove(&number);
        };
        let packet = self.slots.get_mut(index)?.take()?;
        self.live -= 1;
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
        let start = match range.start_bound() {
            Bound::Included(n) => *n,
            Bound::Excluded(n) => n.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(n) => n.saturating_add(1),
            Bound::Excluded(n) => *n,
            Bound::Unbounded => u64::MAX,
        }
        .max(start);
        let place = |number: u64| {
            usize::try_from(number.saturating_sub(self.first))
                .unwrap_or(usize::MAX)
                .min(self.slots.len())
        };
        let (from, to) = (place(start), place(end));
        self.old.range(start..end).map(|(n, p)| (*n, p)).chain(
            self.slots
                .range(from..to)
                .zip(self.first + from as u64..)
                .filter_map(|(slot, number)| Some((number, slot.as_ref()?))),
        )
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &SentPacket> {
        self.old.values().chain(self.slots.iter().flatten())
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut SentPacket> {
        self.old.values_mut().chain(self.slots.iter_mut().flatten())
    }

    pub(super) fn into_values(self) -> impl Iterator<Item = SentPacket> {
        self.old
            .into_values()
            .chain(self.slots.into_iter().flatten())
    }
}

#[cfg(test)]
mod tests {
    use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::{Instant, connection::spaces::ThinRetransmits, frame::StreamMetaVec};

    fn packet(now: Instant, size: u16) -> SentPacket {
        SentPacket {
            path_generation: 0,
            time_sent: now,
            size,
            ack_eliciting: true,
            largest_acked: None,
            retransmits: ThinRetransmits::default(),
            stream_frames: StreamMetaVec::default(),
        }
    }

    fn numbers(sent: &SentPackets) -> Vec<u64> {
        sent.range(..).map(|(n, _)| n).collect()
    }

    fn assert_bounded(sent: &SentPackets) {
        let limit = SentPackets::KEPT.max(sent.live * SentPackets::SLOTS_PER_PACKET);
        assert!(sent.slots.len() <= limit, "{} > {limit}", sent.slots.len());
    }

    #[test]
    fn acked_out_of_order_with_gaps_and_the_oldest_last() {
        let now = Instant::now();
        let mut sent = SentPackets::default();
        for n in [3, 4, 6, 7, 10] {
            sent.insert(n, packet(now, n as u16));
        }
        assert_eq!(numbers(&sent), [3, 4, 6, 7, 10]);
        assert!(sent.get(5).is_none() && sent.remove(5).is_none());
        for n in [7, 10, 4, 6, 3] {
            assert_eq!(sent.remove(n).unwrap().size, n as u16);
            assert!(sent.remove(n).is_none());
        }
        assert!(numbers(&sent).is_empty());
        sent.insert(12, packet(now, 12));
        assert_eq!(numbers(&sent), [12]);
    }

    #[test]
    fn one_old_packet_does_not_hold_the_ring() {
        let now = Instant::now();
        let mut sent = SentPackets::default();
        sent.insert(0, packet(now, 1));
        for n in 1..100_000 {
            sent.insert(n, packet(now, 2));
            if n > 10 {
                assert!(sent.remove(n - 10).is_some());
            }
            assert!(sent.slots.len() <= SentPackets::KEPT);
        }
        assert_eq!(sent.range(..).next().unwrap().0, 0);
        assert_eq!(sent.remove(0).unwrap().size, 1);
        assert!(sent.old.is_empty());
    }

    #[test]
    fn a_large_gap_takes_no_slots() {
        let now = Instant::now();
        let mut sent = SentPackets::default();
        sent.insert(1, packet(now, 1));
        sent.insert(1 << 40, packet(now, 2));
        assert_eq!(sent.slots.len(), 1);
        assert_eq!(numbers(&sent), [1, 1 << 40]);
    }

    #[test]
    fn very_many_in_flight() {
        let now = Instant::now();
        let mut sent = SentPackets::default();
        for n in 0..50_000 {
            sent.insert(n, packet(now, 1));
        }
        assert!(sent.old.is_empty());
        for n in (0..50_000).rev() {
            assert!(sent.remove(n).is_some());
        }
        assert!(sent.slots.capacity() <= 2 * SentPackets::KEPT);
        assert_eq!(sent.values().count(), 0);
    }

    #[test]
    fn same_as_a_map() {
        let now = Instant::now();
        for seed in 0..300 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut sent = SentPackets::default();
            let mut map = BTreeMap::new();
            let mut next = 0u64;
            let sends = rng.random_range(2..9);
            for _ in 0..1500 {
                if rng.random_range(0..10) < sends {
                    next += match rng.random_range(0..200) {
                        0 => rng.random_range(1..500),
                        1..10 => 1,
                        _ => 0,
                    };
                    let size = rng.next_u32() as u16;
                    sent.insert(next, packet(now, size));
                    map.insert(next, size);
                    next += 1;
                } else {
                    let a = rng.random_range(0..=next);
                    let b = (a + rng.random_range(0..12)).min(next);
                    let found: Vec<_> = sent.range(a..=b).map(|(n, p)| (n, p.size)).collect();
                    let expected: Vec<_> = map.range(a..=b).map(|(n, s)| (*n, *s)).collect();
                    assert_eq!(found, expected);
                    if map.len() < 40 || rng.random_bool(0.9) {
                        for (n, _) in found {
                            assert_eq!(sent.remove(n).map(|p| p.size), map.remove(&n));
                        }
                    }
                }
                let n = rng.random_range(0..=next);
                assert_eq!(sent.get(n).map(|p| p.size), map.get(&n).copied());
                let after = (Bound::Excluded(n), Bound::Unbounded);
                assert_eq!(
                    sent.range(after).next().map(|(n, _)| n),
                    map.range(after).next().map(|(n, _)| *n)
                );
                assert_eq!(sent.live, sent.slots.iter().flatten().count());
            }
            let all: Vec<_> = map.values().copied().collect();
            assert!(sent.values().map(|p| p.size).eq(all.iter().copied()));
            assert!(sent.values_mut().map(|p| p.size).eq(all.iter().copied()));
            assert!(sent.into_values().map(|p| p.size).eq(all));
        }
    }

    #[test]
    fn slots_stay_in_proportion_when_most_are_acked_in_order() {
        let now = Instant::now();
        let mut rng = StdRng::seed_from_u64(1);
        let mut sent = SentPackets::default();
        for n in 0..50_000 {
            sent.insert(n, packet(now, 1));
            assert_bounded(&sent);
            if n >= 20 && rng.random_range(0..100) != 0 {
                sent.remove(n - 20);
            }
        }
    }
}
