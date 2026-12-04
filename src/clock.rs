use std::cell::RefCell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static RESOLUTION: AtomicU64 = AtomicU64::new(0);
static KEPT: AtomicU64 = AtomicU64::new(0);

fn read(clock: libc::clockid_t) -> Duration {
    // SAFETY: an all-zero timespec is valid, and clock_gettime() only writes to it.
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(clock, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

pub fn keep_for(interval: Duration) {
    static TICKING: OnceLock<()> = OnceLock::new();
    let ms = interval.as_millis().clamp(0, u64::MAX as u128) as u64;
    if ms == 0 { RESOLUTION.store(0, Ordering::Relaxed); return }
    KEPT.store(fresh().as_millis() as u64, Ordering::Relaxed);
    RESOLUTION.store(ms, Ordering::Relaxed);
    TICKING.get_or_init(|| {
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_millis(RESOLUTION.load(Ordering::Relaxed).max(1)));
            KEPT.store(fresh().as_millis() as u64, Ordering::Relaxed);
        });
    });
}

fn fresh() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

pub fn now() -> Duration {
    match RESOLUTION.load(Ordering::Relaxed) {
        0 => fresh(),
        _ => Duration::from_millis(KEPT.load(Ordering::Relaxed)),
    }
}

pub fn seconds() -> i64 {
    match RESOLUTION.load(Ordering::Relaxed) {
        0 => read(libc::CLOCK_REALTIME_COARSE).as_secs() as i64,
        _ => now().as_secs() as i64,
    }
}

pub fn msec() -> u64 {
    read(libc::CLOCK_MONOTONIC).as_millis() as u64
}

pub fn coarse() -> Instant {
    // An Instant can only be made from another, and Instant reads CLOCK_MONOTONIC.
    static BASE: OnceLock<(Duration, Instant)> = OnceLock::new();
    let (read_at, base) = BASE.get_or_init(|| (read(libc::CLOCK_MONOTONIC), Instant::now()));
    *base + read(libc::CLOCK_MONOTONIC_COARSE).saturating_sub(*read_at)
}

pub fn date(give: impl FnOnce(&str)) {
    thread_local! { static DATE: RefCell<(i64, String)> = const { RefCell::new((i64::MIN, String::new())) } }
    let now = seconds();
    DATE.with_borrow_mut(|(at, date)| {
        if *at != now { (*at, *date) = (now, crate::expires::http_date(now)); }
        give(date);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coarse_clocks_follow_the_precise_ones() {
        let before = chrono::Utc::now().timestamp();
        let now = seconds();
        assert!((before - 1..=before + 1).contains(&now));
        let first = coarse();
        std::thread::sleep(Duration::from_millis(50));
        let second = coarse();
        assert!(second <= Instant::now() + Duration::from_millis(1) && second - first >= Duration::from_millis(30));
    }

    #[test]
    fn date_is_the_time_of_day() {
        let get = || { let mut text = String::new(); date(|d| text += d); text };
        let time = crate::expires::http_time(&get()).unwrap();
        assert!((seconds() - time).abs() <= 1);
        let (a, b) = (get(), get());
        assert!(a.len() == 29 && (a == b || seconds() > time));
    }

    #[test]
    fn a_kept_time_stays_until_the_interval_ends() {
        keep_for(Duration::from_millis(300));
        let kept = now();
        std::thread::sleep(Duration::from_millis(100));
        let same = now();
        std::thread::sleep(Duration::from_millis(400));
        let moved = now();
        keep_for(Duration::ZERO);
        assert_eq!(kept, same);
        assert!(moved > kept && moved <= fresh());
    }
}
