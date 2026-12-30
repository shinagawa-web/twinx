use std::cell::{Cell, RefCell};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static RESOLUTION: AtomicU64 = AtomicU64::new(0);
static KEPT: AtomicU64 = AtomicU64::new(0);

fn read(clock: libc::clockid_t) -> Duration {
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

fn kept() -> Duration {
    match RESOLUTION.load(Ordering::Relaxed) {
        0 => fresh(),
        _ => Duration::from_millis(KEPT.load(Ordering::Relaxed)),
    }
}

pub fn now() -> Duration {
    TICK.get().map_or_else(kept, |t| Duration::from_millis(t.wall_ms))
}

pub fn seconds() -> i64 {
    now().as_secs() as i64
}

pub fn local() -> chrono::DateTime<chrono::Local> {
    chrono::DateTime::from_timestamp_millis(now().as_millis() as i64).map_or_else(chrono::Local::now, |t| t.with_timezone(&chrono::Local))
}

pub fn msec() -> u64 {
    read(libc::CLOCK_MONOTONIC).as_millis() as u64
}

#[derive(Clone, Copy)]
struct Tick { wall_ms: u64, mono_ms: u64 }

thread_local! { static TICK: Cell<Option<Tick>> = const { Cell::new(None) } }

pub struct Held(Tick);

impl Held {
    pub fn now() -> Held {
        Held(Tick { wall_ms: now().as_millis() as u64, mono_ms: tick_msec() })
    }

    pub fn during(&self, f: impl FnOnce()) {
        let before = TICK.replace(Some(self.0));
        f();
        TICK.set(before);
    }
}

fn refresh() {
    TICK.set(Some(Tick { wall_ms: kept().as_millis() as u64, mono_ms: msec() }));
}

pub fn tick_msec() -> u64 {
    TICK.get().map_or_else(msec, |t| t.mono_ms)
}

pub fn tick_instant() -> Instant {
    instant_at(tick_msec())
}

fn instant_at(tick_ms: u64) -> Instant {
    static BASE: OnceLock<(Instant, u64)> = OnceLock::new();
    let (at, ms) = *BASE.get_or_init(|| { let at = Instant::now(); (at, msec()) });
    at + Duration::from_millis(tick_ms.saturating_sub(ms))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp { pub tick_ms: u64, pub sec: i64 }

impl Stamp {
    pub fn now() -> Stamp {
        Stamp { tick_ms: tick_msec(), sec: seconds() }
    }

    pub fn instant(self) -> Instant {
        instant_at(self.tick_ms)
    }
}

pub fn since(at: Instant) -> Duration {
    tick_instant().saturating_duration_since(at)
}

#[allow(clippy::disallowed_methods)]
pub fn spawn_local<F>(fut: F) -> tokio::task::JoinHandle<F::Output> where F: Future + 'static, F::Output: 'static {
    if const { size_of::<F>() <= 64 } { tokio::task::spawn_local(fut) } else { tokio::task::spawn_local(Box::pin(fut)) }
}

async fn ends_at_once<F: Future<Output = ()>>(fut: &mut std::pin::Pin<Box<F>>) -> bool {
    std::future::poll_fn(|cx| {
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.as_mut().poll(cx).is_ready()));
        std::task::Poll::Ready(polled.unwrap_or(true))
    }).await
}

pub async fn begin<F: Future<Output = ()> + 'static>(mut fut: std::pin::Pin<Box<F>>) {
    if !tokio::task::coop::unconstrained(ends_at_once(&mut fut)).await { crate::clock::spawn_local(fut); }
}

pub async fn begin_in_turn<F: Future<Output = ()> + 'static>(mut fut: std::pin::Pin<Box<F>>) {
    if ends_at_once(&mut fut).await { drop(fut) } else { crate::clock::spawn_local(fut); }
    tokio::task::coop::consume_budget().await
}

pub fn block_on<F: Future>(runtime: &tokio::runtime::Runtime, fut: F) -> F::Output {
    let set = tokio::task::LocalSet::new();
    runtime.block_on(Ticking::new(set.run_until(fut)))
}

struct Ticking<F>(std::pin::Pin<Box<F>>);

impl<F: Future> Ticking<F> {
    fn new(fut: F) -> Self { Ticking(Box::pin(fut)) }
}

impl<F: Future> Future for Ticking<F> {
    type Output = F::Output;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<F::Output> {
        refresh();
        self.0.as_mut().poll(cx)
    }
}

pub fn date(give: impl FnOnce(&str)) {
    date_line(|line| give(&line["Date: ".len()..line.len() - 2]))
}

pub fn date_line(give: impl FnOnce(&str)) {
    thread_local! { static DATE: RefCell<(i64, String)> = const { RefCell::new((i64::MIN, String::new())) } }
    let now = seconds();
    DATE.with_borrow_mut(|(at, date)| {
        if *at != now { (*at, *date) = (now, format!("Date: {}\r\n", crate::expires::http_date(now))); }
        give(date);
    })
}

pub fn log_time(out: &mut String) {
    thread_local! { static TIME: RefCell<(i64, String)> = const { RefCell::new((i64::MIN, String::new())) } }
    TIME.with_borrow_mut(|(at, text)| {
        if *at != seconds() {
            let now = local();
            (*at, *text) = (now.timestamp(), now.format("%Y/%m/%d %H:%M:%S").to_string());
        }
        out.push_str(text);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_follow_the_precise_clock() {
        let before = chrono::Utc::now().timestamp();
        let now = seconds();
        assert!((before - 1..=before + 1).contains(&now));
    }

    #[test]
    fn what_begins_runs_at_once_and_goes_on_alone_if_it_waits() {
        crate::stream::block_on(async {
            let (seen, bell) = (std::rc::Rc::new(RefCell::new(Vec::new())), std::rc::Rc::new(crate::stream::Bell::default()));
            let (first, second, rung) = (seen.clone(), seen.clone(), bell.clone());
            begin(Box::pin(async move { first.borrow_mut().push("at once"); })).await;
            begin(Box::pin(async move {
                second.borrow_mut().push("begun");
                rung.until(|| second.borrow().contains(&"rung")).await;
                second.borrow_mut().push("ended");
            })).await;
            begin(Box::pin(async { panic!("only this one ends") })).await;
            assert_eq!(*seen.borrow(), ["at once", "begun"]);
            tokio::task::yield_now().await;
            seen.borrow_mut().push("rung");
            bell.ring();
            while seen.borrow().len() < 4 { tokio::task::yield_now().await; }
            assert_eq!(*seen.borrow(), ["at once", "begun", "rung", "ended"]);
        });
    }

    #[test]
    fn what_begins_in_turn_lets_others_run_and_ends_alone_when_it_panics() {
        crate::stream::block_on(async {
            let (other, ended) = (std::rc::Rc::new(Cell::new(false)), std::rc::Rc::new(Cell::new(0)));
            let (seen, began) = (other.clone(), ended.clone());
            crate::clock::spawn_local(async move {
                let sets = seen.clone();
                crate::clock::spawn_local(async move { sets.set(true) });
                begin_in_turn(Box::pin(async { panic!("only this one ends") })).await;
                for _ in 0..1000 {
                    let began = began.clone();
                    begin_in_turn(Box::pin(async move { tokio::task::coop::consume_budget().await; began.set(began.get() + 1); })).await;
                }
                assert!(seen.get());
            }).await.unwrap();
            while ended.get() < 1000 { tokio::task::yield_now().await; }
            assert!(other.get());
        });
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
    fn the_time_of_a_log_line_follows_the_clock() {
        for _ in 0..2 {
            let (before, mut text) = (super::local().timestamp(), "a ".to_string());
            log_time(&mut text);
            let shown = |at| chrono::DateTime::from_timestamp(at, 0).unwrap().with_timezone(&chrono::Local).format("a %Y/%m/%d %H:%M:%S").to_string();
            assert!((before..=super::local().timestamp()).any(|at| shown(at) == text), "{text}");
            std::thread::sleep(Duration::from_millis(1100));
        }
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

    fn local(test: impl Future<Output = ()> + 'static) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        block_on(&runtime, async { crate::clock::spawn_local(test).await.unwrap() });
    }

    #[test]
    fn every_local_task_is_spawned_through_the_wrapper() {
        let raw = concat!("tokio::task::", "spawn_local");
        let wrapper = format!("    if const {{ size_of::<F>() <= 64 }} {{ {raw}(fut) }} else {{ {raw}(Box::pin(fut)) }}");
        let mut found = Vec::new();
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { dirs.push(path); continue }
                if path.extension().is_none_or(|e| e != "rs") { continue }
                let ours = path.ends_with("src/clock.rs");
                for (n, line) in std::fs::read_to_string(&path).unwrap().lines().enumerate() {
                    if ours && line == wrapper { continue }
                    let bare = line.match_indices(concat!("spawn_local", "(")).any(|(at, _)| !line[..at].ends_with("clock::"));
                    if line.contains(raw) || bare { found.push(format!("{}:{}", path.display(), n + 1)) }
                }
            }
        }
        assert!(found.is_empty(), "spawn through crate::clock::spawn_local: {found:?}");
    }

    fn busy(ms: u64) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(ms) { std::hint::spin_loop() }
    }

    #[test]
    fn two_reads_in_one_poll_are_equal_after_a_busy_wait() {
        local(async {
            let (wall, mono) = (now(), tick_msec());
            busy(20);
            assert_eq!((now(), tick_msec()), (wall, mono));
            assert!(fresh() >= wall + Duration::from_millis(20) && msec() >= mono + 20);
        });
    }

    #[test]
    fn tasks_of_one_turn_read_one_time() {
        local(async {
            let read = || async { let at = (now(), tick_msec()); busy(5); at };
            let (a, b) = (crate::clock::spawn_local(read()), crate::clock::spawn_local(read()));
            let (a, b) = (a.await.unwrap(), b.await.unwrap());
            assert_eq!(a, b);
            tokio::task::yield_now().await;
            assert!(tick_msec() >= b.1 + 10);
        });
    }

    #[test]
    fn a_read_after_an_awaited_sleep_has_moved() {
        local(async {
            let (wall, mono) = (now(), tick_msec());
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(tick_msec() >= mono + 19 && tick_msec() <= msec());
            assert!(now() >= wall && now() <= fresh());
        });
    }

    #[test]
    fn a_stamp_keeps_the_second_and_the_instant_of_its_tick() {
        local(async {
            let stamp = Stamp::now();
            assert_eq!((stamp.sec, stamp.instant()), (seconds(), tick_instant()));
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(stamp.instant() + Duration::from_millis(19) <= tick_instant() && stamp.sec <= seconds());
        });
    }

    #[test]
    fn a_plain_thread_reads_the_real_clock() {
        std::thread::spawn(|| {
            let (before, before_mono) = (fresh(), msec());
            busy(20);
            let (wall, mono) = (now(), tick_msec());
            assert!(mono >= before_mono + 20 && mono <= msec());
            assert!(wall + Duration::from_secs(1) >= before && wall <= fresh());
        }).join().unwrap();
    }
}
