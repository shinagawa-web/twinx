use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::io::{self, ErrorKind, IoSlice};
use std::net::SocketAddrV4;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::OnceLock;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::time::{ClockId, clock_gettime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::answer::Answers;
use crate::request::parse;
use crate::server::{MAX_HEAD, REQUESTS_PER_CONNECTION, bound, now};

const TRY: u8 = 2;
const TIMER: u8 = 4;
const CLOCK: u8 = 5;
const READ_SIZE: usize = 4096;
const KEEPALIVE: Duration = Duration::from_secs(75);
const SEND: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Tick {
    wall_ms: u64,
    mono_ms: u64,
}

thread_local! {
    static TICK: Cell<Option<Tick>> = const { Cell::new(None) };
    static SPARE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn msec() -> u64 {
    let t = clock_gettime(ClockId::Monotonic);
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

fn refresh() {
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    TICK.set(Some(Tick { wall_ms: wall.as_millis() as u64, mono_ms: msec() }));
}

fn tick_instant() -> Instant {
    static BASE: OnceLock<(Instant, u64)> = OnceLock::new();
    let (at, ms) = *BASE.get_or_init(|| (Instant::now(), msec()));
    at + Duration::from_millis(TICK.get().map_or_else(msec, |t| t.mono_ms).saturating_sub(ms))
}

struct Ticking<F>(Pin<Box<F>>);

impl<F: Future> Future for Ticking<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        refresh();
        self.0.as_mut().poll(cx)
    }
}

#[derive(Default)]
struct Timer {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    wakes: Option<Waker>,
}

impl Timer {
    fn poll_at(&mut self, at: tokio::time::Instant, cx: &mut Context) -> Poll<()> {
        let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        let (set, elapsed) = (sleep.deadline(), sleep.is_elapsed());
        let wakes = self.wakes.as_ref().is_some_and(|w| w.will_wake(cx.waker()));
        if wakes && elapsed && set >= at {
            return Poll::Ready(());
        }
        if wakes && !elapsed && set <= at {
            return Poll::Pending;
        }
        if set != at {
            sleep.as_mut().reset(at);
        }
        if !tokio::task::coop::has_budget_remaining() {
            self.wakes = None;
        } else if !wakes {
            self.wakes = Some(cx.waker().clone());
        }
        sleep.as_mut().poll(cx)
    }
}

fn recycle(mut buf: Vec<u8>) {
    buf.clear();
    SPARE.with_borrow_mut(|spare| {
        if (1..=16384).contains(&buf.capacity()) && spare.len() < 16 {
            spare.push(buf);
        }
    });
}

fn borrow(buf: &mut Vec<u8>) {
    if buf.capacity() == 0 {
        *buf = SPARE.with_borrow_mut(Vec::pop).unwrap_or_default();
    }
    buf.reserve(READ_SIZE);
}

fn give_back(buf: &mut Vec<u8>) {
    if buf.is_empty() {
        recycle(std::mem::take(buf));
    }
}

async fn read<const STEP: u8>(stream: &mut TcpStream, buf: &mut Vec<u8>, timer: &mut Timer) -> io::Result<usize> {
    if STEP < TRY {
        buf.reserve(READ_SIZE);
        return stream.read_buf(buf).await;
    }
    if STEP == TRY {
        loop {
            borrow(buf);
            match stream.try_read_buf(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                read => return read,
            }
            give_back(buf);
            stream.readable().await?;
        }
    }
    let mut at = None;
    poll_fn(|cx| {
        borrow(buf);
        if let Poll::Ready(read) = pin!(stream.read_buf(buf)).poll(cx) {
            return Poll::Ready(read);
        }
        give_back(buf);
        if STEP < TIMER {
            return Poll::Pending;
        }
        let now = || if STEP < CLOCK { Instant::now() } else { tick_instant() };
        let at = *at.get_or_insert_with(|| (now() + KEEPALIVE).into());
        timer.poll_at(at, cx).map(|()| Err(ErrorKind::TimedOut.into()))
    })
    .await
}

async fn write_once(stream: &mut TcpStream, bytes: &[u8]) -> io::Result<usize> {
    let slices = [IoSlice::new(bytes)];
    let (mut write, mut sleep) = (pin!(stream.write_vectored(&slices)), pin!(None));
    poll_fn(|cx| {
        if let Poll::Ready(written) = write.as_mut().poll(cx) {
            return Poll::Ready(written);
        }
        if sleep.is_none() {
            sleep.set(Some(tokio::time::sleep(SEND)));
        }
        sleep.as_mut().as_pin_mut().map_or(Poll::Pending, |s| s.poll(cx).map(|()| Err(ErrorKind::TimedOut.into())))
    })
    .await
}

async fn write<const STEP: u8>(stream: &mut TcpStream, mut bytes: &[u8]) -> io::Result<()> {
    if STEP < TRY {
        return stream.write_all(bytes).await;
    }
    while !bytes.is_empty() {
        let written = if STEP == TRY {
            match stream.try_write(bytes) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    stream.writable().await?;
                    continue;
                }
                written => written?,
            }
        } else {
            write_once(stream, bytes).await?
        };
        if written == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

type Shared = Rc<RefCell<Rc<Answers>>>;

fn current<const STEP: u8>(shared: &Shared) -> Rc<Answers> {
    let second = if STEP < CLOCK { now() } else { TICK.get().map_or_else(now, |t| (t.wall_ms / 1000) as i64) };
    let mut kept = shared.borrow_mut();
    if !kept.is_of(second) {
        *kept = Rc::new(Answers::new(second));
    }
    kept.clone()
}

async fn connection<const STEP: u8>(mut stream: TcpStream, shared: Shared) -> io::Result<()> {
    let (mut input, mut timer) = (Vec::new(), Timer::default());
    let (mut requests, mut nodelay) = (0, false);
    loop {
        let mut at = 0;
        while let Some((request, used)) = parse(&input[at..]) {
            at += used;
            requests += 1;
            let close = request.close || requests >= REQUESTS_PER_CONNECTION;
            let answers = current::<STEP>(&shared);
            write::<STEP>(&mut stream, answers.get(request.reply, close, request.head_only)).await?;
            if close {
                return Ok(());
            }
            if !nodelay {
                nodelay = true;
                stream.set_nodelay(true)?;
            }
        }
        input.drain(..at);
        if input.len() > MAX_HEAD || read::<STEP>(&mut stream, &mut input, &mut timer).await? == 0 {
            return Ok(());
        }
    }
}

async fn accept<const STEP: u8>(listener: std::net::TcpListener) -> io::Result<()> {
    let listener = TcpListener::from_std(listener)?;
    let shared = Rc::new(RefCell::new(Rc::new(Answers::new(now()))));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let serving = connection::<STEP>(stream, shared.clone());
                if STEP < CLOCK {
                    tokio::task::spawn_local(serving);
                } else {
                    tokio::task::spawn_local(Box::pin(serving));
                }
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

pub fn serve<const STEP: u8>(addr: SocketAddrV4) -> io::Result<()> {
    let listener = bound(addr)?.into();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let set = tokio::task::LocalSet::new();
    if STEP < CLOCK {
        set.block_on(&runtime, accept::<STEP>(listener))
    } else {
        runtime.block_on(Ticking(Box::pin(set.run_until(accept::<STEP>(listener)))))
    }
}
