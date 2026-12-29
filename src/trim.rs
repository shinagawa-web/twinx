use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub(crate) const HELPS: bool = cfg!(all(target_os = "linux", target_env = "gnu"));

const CROWD: usize = 32;
const SETTLE: Duration = Duration::from_secs(2);
const APART: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(crate) struct Crowd {
    highest: usize,
    pending: bool,
    trimmed: Option<Instant>,
    pub(crate) fell: Rc<Notify>,
}

impl Crowd {
    pub(crate) fn opened(&mut self, open: usize) {
        self.highest = self.highest.max(open);
    }

    pub(crate) fn closed(&mut self, open: usize) {
        if !self.pending && self.gone(open) {
            self.pending = true;
            self.fell.notify_one();
        }
    }

    fn gone(&self, open: usize) -> bool {
        self.highest >= CROWD && open <= self.highest / 4
    }

    pub(crate) fn wait(&self, now: Instant) -> Duration {
        self.trimmed.map_or(SETTLE, |at| SETTLE.max((at + APART).saturating_duration_since(now)))
    }

    pub(crate) fn due(&mut self, open: usize, now: Instant) -> bool {
        self.pending = false;
        if !self.gone(open) { return false }
        (self.highest, self.trimmed) = (open, Some(now));
        true
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) fn trim() {
    unsafe { libc::malloc_trim(0) };
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(crate) fn trim() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(most: usize) -> Crowd {
        let mut c = Crowd::default();
        (1..=most).for_each(|n| c.opened(n));
        c
    }

    #[test]
    fn fewer_than_32_connections_are_no_crowd() {
        let mut c = after(31);
        c.closed(0);
        assert!(!c.pending);
        assert!(!c.due(0, Instant::now()));
    }

    #[test]
    fn a_fall_to_a_quarter_sets_the_timer_and_trims_once() {
        let (mut c, now) = (after(100), Instant::now());
        c.closed(26);
        assert!(!c.pending);
        c.closed(25);
        assert!(c.pending);
        assert_eq!(c.wait(now), Duration::from_secs(2));
        assert!(c.due(20, now));
        assert_eq!(c.highest, 20);
        c.closed(0);
        assert!(!c.pending);
        assert!(!c.due(0, now));
    }

    #[test]
    fn a_rise_before_the_timer_waits_for_the_next_fall() {
        let (mut c, now) = (after(40), Instant::now());
        c.closed(10);
        c.opened(11);
        assert!(!c.due(11, now));
        assert!(!c.pending);
        assert_eq!((c.highest, c.trimmed), (40, None));
        c.closed(10);
        assert!(c.pending);
        assert!(c.due(10, now));
    }

    #[test]
    fn trims_are_10_seconds_apart() {
        let (mut c, now) = (after(32), Instant::now());
        c.closed(8);
        assert!(c.due(8, now));
        c.opened(32);
        c.closed(8);
        assert!(c.pending);
        assert_eq!(c.wait(now + Duration::from_secs(1)), Duration::from_secs(9));
        assert_eq!(c.wait(now + Duration::from_secs(9)), Duration::from_secs(2));
        assert_eq!(c.wait(now + Duration::from_secs(60)), Duration::from_secs(2));
    }
}
