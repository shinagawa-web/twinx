pub mod event_loop;

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use nix::sys::resource::{UsageWho, getrusage};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const IDLE: Duration = Duration::from_secs(60);

thread_local! {
    static NOW: Cell<Option<Instant>> = const { Cell::new(None) };
    static COMMANDS: Cell<u64> = const { Cell::new(0) };
    static POLLS: Cell<u64> = const { Cell::new(0) };
}
static WAKES: AtomicU64 = AtomicU64::new(0);

pub fn refresh() -> Instant {
    let now = Instant::now();
    NOW.set(Some(now));
    now
}

pub fn now() -> Instant {
    NOW.get().unwrap_or_else(refresh)
}

pub fn idle_deadline() -> Instant {
    now() + IDLE
}

pub trait Deadline: Future<Output = ()> {
    fn move_to(self: Pin<&mut Self>, at: Instant);
}

impl Deadline for tokio::time::Sleep {
    fn move_to(self: Pin<&mut Self>, at: Instant) {
        self.reset(at.into());
    }
}

impl Deadline for event_loop::Timer {
    fn move_to(mut self: Pin<&mut Self>, at: Instant) {
        self.reset(at);
    }
}

fn line(buf: &[u8]) -> Option<(&[u8], usize)> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    Some((buf[..end].strip_suffix(b"\r").unwrap_or(&buf[..end]), end + 1))
}

fn number(digits: &[u8]) -> Option<usize> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn command(buf: &[u8]) -> Result<Option<usize>, ()> {
    let Some((first, mut at)) = line(buf) else { return Ok(None) };
    let Some(count) = first.strip_prefix(b"*") else { return Ok(Some(at)) };
    for _ in 0..number(count).ok_or(())? {
        let Some((head, used)) = line(&buf[at..]) else { return Ok(None) };
        let size = head.strip_prefix(b"$").and_then(number).ok_or(())?;
        at = at.checked_add(used).and_then(|n| n.checked_add(size)).and_then(|n| n.checked_add(2)).ok_or(())?;
        if at > buf.len() { return Ok(None); }
    }
    Ok(Some(at))
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin, D: Deadline>(mut stream: S, timer: D) {
    let mut timer = pin!(timer);
    let mut input = vec![0; 16384];
    let mut held = 0;
    let mut output = Vec::with_capacity(4096);
    loop {
        let read = poll_fn(|cx| {
            let mut buf = ReadBuf::new(&mut input[held..]);
            match Pin::new(&mut stream).poll_read(cx, &mut buf) {
                Poll::Ready(done) => Poll::Ready(done.map_or(0, |()| buf.filled().len())),
                Poll::Pending => timer.as_mut().poll(cx).map(|()| 0),
            }
        }).await;
        if read == 0 { return; }
        timer.as_mut().move_to(idle_deadline());
        held += read;
        let mut done = 0;
        let mut commands = 0;
        loop {
            match command(&input[done..held]) {
                Ok(Some(used)) => done += used,
                Ok(None) => break,
                Err(()) => return,
            }
            commands += 1;
            output.extend_from_slice(b"+PONG\r\n");
        }
        input.copy_within(done..held, 0);
        held -= done;
        COMMANDS.set(COMMANDS.get() + commands);
        if !output.is_empty() && stream.write_all(&output).await.is_err() { return; }
        output.clear();
    }
}

pub async fn report<S: AsyncWrite + Unpin>(mut stream: S) {
    let usage = getrusage(UsageWho::RUSAGE_SELF).expect("getrusage");
    let micros = |t: nix::sys::time::TimeVal| t.tv_sec() * 1_000_000 + t.tv_usec();
    let text = format!(
        "{} {} {} {} {}\n",
        COMMANDS.get(), micros(usage.user_time()), micros(usage.system_time()), POLLS.get(), WAKES.load(Relaxed),
    );
    let _ = stream.write_all(text.as_bytes()).await;
}

struct CountingWaker(Mutex<Option<Waker>>);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        WAKES.fetch_add(1, Relaxed);
        if let Some(waker) = &*self.0.lock().unwrap() { waker.wake_by_ref(); }
    }
}

pub async fn counted(task: impl Future<Output = ()>) {
    let mut task = pin!(task);
    let shared = Arc::new(CountingWaker(Mutex::new(None)));
    let waker = Waker::from(shared.clone());
    poll_fn(|cx| {
        POLLS.set(POLLS.get() + 1);
        *shared.0.lock().unwrap() = Some(cx.waker().clone());
        task.as_mut().poll(&mut Context::from_waker(&waker))
    }).await
}

pub struct Setup {
    pub port: u16,
    pub count: bool,
}

pub fn setup() -> Setup {
    let port = std::env::args().nth(1).and_then(|p| p.parse().ok()).expect("usage: PORT [count]");
    Setup { port, count: std::env::args().nth(2).is_some_and(|a| a == "count") }
}
