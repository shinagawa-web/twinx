use std::time::{Duration, Instant};

const SAMPLING_INTERVAL: u16 = 256;

pub(crate) struct WorkLimiter {
    bound: Duration,
    cycle: u16,
    started: Option<Instant>,
    completed: usize,
    allowed: usize,
    nanos_per_item: f64,
}

impl WorkLimiter {
    pub(crate) fn new(bound: Duration) -> Self {
        WorkLimiter { bound, cycle: 0, started: None, completed: 0, allowed: 0, nanos_per_item: 0.0 }
    }

    pub(crate) fn start(&mut self, now: impl Fn() -> Instant) {
        self.completed = 0;
        self.started = self.cycle.is_multiple_of(SAMPLING_INTERVAL).then(now);
    }

    pub(crate) fn record(&mut self, items: usize) {
        self.completed += items;
    }

    pub(crate) fn allows(&self, now: impl Fn() -> Instant) -> bool {
        match self.started {
            Some(started) => now().saturating_duration_since(started) < self.bound,
            None => self.completed < self.allowed,
        }
    }

    pub(crate) fn finish(&mut self, now: impl Fn() -> Instant) {
        if self.completed == 0 {
            return;
        }
        if let Some(started) = self.started.take() {
            let sample = now().saturating_duration_since(started).as_nanos() as f64 / self.completed as f64;
            let smoothed = if self.allowed == 0 { sample } else { (7.0 * self.nanos_per_item + sample) / 8.0 };
            self.nanos_per_item = smoothed.max(1.0);
            self.allowed = ((self.bound.as_nanos() as f64 / self.nanos_per_item) as usize).max(1);
        }
        self.cycle = self.cycle.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_measured_cycle_sets_how_much_the_next_ones_may_do() {
        let time = Cell::new(Instant::now());
        let now = || time.get();
        let mut limiter = WorkLimiter::new(Duration::from_micros(50));
        limiter.start(now);
        let mut batches = 0;
        while limiter.allows(now) {
            limiter.record(8);
            time.set(time.get() + Duration::from_micros(10));
            batches += 1;
        }
        limiter.finish(now);
        assert_eq!(batches, 5);
        for _ in 1..SAMPLING_INTERVAL {
            limiter.start(now);
            let mut items = 0;
            while limiter.allows(now) {
                limiter.record(1);
                items += 1;
            }
            limiter.finish(now);
            assert_eq!(items, 40);
        }
        limiter.start(now);
        assert!(limiter.started.is_some());
    }
}
