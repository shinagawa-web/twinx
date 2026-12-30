use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Instant;

use rustix::buffer::spare_capacity;
use rustix::event::{EventfdFlags, Timespec, epoll, eventfd};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const EVENTS: usize = 1024;
const POLLS_PER_PASS: usize = 61;
const BUDGET: u32 = 128;
const MAIN: u64 = u64::MAX;
const REMOTE: u64 = u64::MAX;

struct Table<T> {
    slots: Vec<(u32, Option<T>)>,
    free: Vec<u32>,
}

impl<T> Table<T> {
    const fn new() -> Self {
        Table { slots: Vec::new(), free: Vec::new() }
    }

    fn insert(&mut self, value: T) -> u64 {
        let index = self.free.pop().unwrap_or_else(|| {
            self.slots.push((0, None));
            (self.slots.len() - 1) as u32
        });
        let slot = &mut self.slots[index as usize];
        slot.1 = Some(value);
        u64::from(slot.0) << 32 | u64::from(index)
    }

    fn slot(&mut self, key: u64) -> Option<&mut Option<T>> {
        let slot = self.slots.get_mut(key as u32 as usize)?;
        (slot.0 == (key >> 32) as u32).then_some(&mut slot.1)
    }

    fn get(&mut self, key: u64) -> Option<&mut T> {
        self.slot(key)?.as_mut()
    }

    fn remove(&mut self, key: u64) -> Option<T> {
        let value = self.slot(key)?.take();
        self.slots[key as u32 as usize].0 = ((key >> 32) as u32).wrapping_add(1) & 0x7fff_ffff;
        self.free.push(key as u32);
        value
    }
}

struct Shared {
    woken: Mutex<Vec<u64>>,
    bell: OwnedFd,
}

struct TaskWaker {
    key: u64,
    home: u64,
    queued: AtomicBool,
    shared: Arc<Shared>,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.queued.swap(true, Ordering::AcqRel) { return; }
        let here = CORE.try_with(|core| {
            let here = core.id == self.home;
            if here { core.run.borrow_mut().push_back(self.key); }
            here
        });
        if here.unwrap_or(false) { return; }
        self.shared.woken.lock().unwrap().push(self.key);
        let _ = rustix::io::write(&self.shared.bell, &1u64.to_ne_bytes());
    }
}

struct Entry {
    future: Pin<Box<dyn Future<Output = ()>>>,
    state: Arc<TaskWaker>,
    waker: Waker,
}

#[derive(Default)]
struct Side {
    ready: bool,
    closed: bool,
    waiting: bool,
    waker: Option<Waker>,
}

impl Side {
    fn poll(&mut self, cx: &mut Context) -> Poll<()> {
        if self.ready || self.closed { return Poll::Ready(()); }
        self.waiting = true;
        if !self.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            self.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }

    fn set(&mut self, closed: bool) {
        self.ready = true;
        self.closed |= closed;
        if std::mem::take(&mut self.waiting) && let Some(waker) = &self.waker { waker.wake_by_ref(); }
    }
}

struct Alarm {
    deadline: Instant,
    armed: Option<Instant>,
    waker: Option<Waker>,
}

struct Core {
    id: u64,
    epoll: OwnedFd,
    shared: Arc<Shared>,
    sources: RefCell<Table<[Side; 2]>>,
    tasks: RefCell<Table<Option<Entry>>>,
    run: RefCell<VecDeque<u64>>,
    alarms: RefCell<Table<Alarm>>,
    order: RefCell<BTreeSet<(Instant, u64)>>,
    budget: Cell<u32>,
}

thread_local! {
    static CORE: Core = Core::new().expect("epoll and eventfd");
}

impl Core {
    fn new() -> io::Result<Core> {
        static IDS: AtomicU64 = AtomicU64::new(0);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        let bell = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        epoll::add(&epoll, &bell, epoll::EventData::new_u64(REMOTE), epoll::EventFlags::IN | epoll::EventFlags::ET)?;
        Ok(Core {
            id: IDS.fetch_add(1, Ordering::Relaxed),
            epoll,
            shared: Arc::new(Shared { woken: Mutex::new(Vec::new()), bell }),
            sources: RefCell::new(Table::new()),
            tasks: RefCell::new(Table::new()),
            run: RefCell::new(VecDeque::new()),
            alarms: RefCell::new(Table::new()),
            order: RefCell::new(BTreeSet::new()),
            budget: Cell::new(BUDGET),
        })
    }

    fn waker(&self, key: u64) -> Arc<TaskWaker> {
        Arc::new(TaskWaker { key, home: self.id, queued: AtomicBool::new(true), shared: self.shared.clone() })
    }

    fn poll_task(&self, key: u64) {
        let Some(mut entry) = self.tasks.borrow_mut().get(key).and_then(Option::take) else { return };
        entry.state.queued.store(false, Ordering::Release);
        self.budget.set(BUDGET);
        let polled = catch_unwind(AssertUnwindSafe(|| {
            entry.future.as_mut().poll(&mut Context::from_waker(&entry.waker))
        }));
        if matches!(polled, Ok(Poll::Pending)) {
            if let Some(slot) = self.tasks.borrow_mut().get(key) { *slot = Some(entry); }
        } else {
            self.tasks.borrow_mut().remove(key);
        }
    }

    fn wait(&self, events: &mut Vec<epoll::Event>) -> io::Result<()> {
        let timeout = if self.run.borrow().is_empty() {
            self.order.borrow().first().map(|(at, _)| at.saturating_duration_since(crate::now()))
        } else {
            Some(std::time::Duration::ZERO)
        };
        let timeout = timeout.map(|t| Timespec { tv_sec: t.as_secs() as i64, tv_nsec: t.subsec_nanos().into() });
        events.clear();
        match epoll::wait(&self.epoll, spare_capacity(events), timeout.as_ref()) {
            Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn deliver(&self, events: &[epoll::Event]) {
        use epoll::EventFlags as F;
        for event in events {
            let (key, flags) = (event.data.u64(), event.flags);
            if key == REMOTE {
                let _ = rustix::io::read(&self.shared.bell, &mut [0u8; 8]);
                let woken = std::mem::take(&mut *self.shared.woken.lock().unwrap());
                self.run.borrow_mut().extend(woken);
                continue;
            }
            let mut sources = self.sources.borrow_mut();
            let Some([read, write]) = sources.get(key) else { continue };
            let gone = flags.intersects(F::HUP | F::ERR);
            if gone || flags.intersects(F::IN | F::RDHUP) { read.set(gone || flags.contains(F::RDHUP)); }
            if gone || flags.contains(F::OUT) { write.set(gone); }
        }
    }

    fn ring(&self, now: Instant) {
        let mut order = self.order.borrow_mut();
        while let Some(&(at, key)) = order.first() && at <= now {
            order.pop_first();
            let mut alarms = self.alarms.borrow_mut();
            let Some(alarm) = alarms.get(key) else { continue };
            alarm.armed = None;
            if alarm.deadline > now {
                alarm.armed = Some(alarm.deadline);
                order.insert((alarm.deadline, key));
            } else if let Some(waker) = alarm.waker.take() {
                waker.wake();
            }
        }
    }
}

pub fn block_on<F: Future>(main: F) -> io::Result<F::Output> {
    let mut main = pin!(main);
    CORE.with(|core| {
        let state = core.waker(MAIN);
        let waker = Waker::from(state.clone());
        let mut events = Vec::with_capacity(EVENTS);
        core.run.borrow_mut().push_back(MAIN);
        loop {
            core.ring(crate::refresh());
            for _ in 0..POLLS_PER_PASS {
                let Some(key) = core.run.borrow_mut().pop_front() else { break };
                if key != MAIN {
                    core.poll_task(key);
                    continue;
                }
                state.queued.store(false, Ordering::Release);
                core.budget.set(BUDGET);
                if let Poll::Ready(output) = main.as_mut().poll(&mut Context::from_waker(&waker)) {
                    return Ok(output);
                }
            }
            core.wait(&mut events)?;
            core.deliver(&events);
        }
    })
}

pub fn spawn(future: impl Future<Output = ()> + 'static) {
    CORE.with(|core| {
        let key = core.tasks.borrow_mut().insert(None);
        let state = core.waker(key);
        let entry = Entry { future: Box::pin(future), waker: Waker::from(state.clone()), state };
        if let Some(slot) = core.tasks.borrow_mut().get(key) { *slot = Some(entry); }
        core.run.borrow_mut().push_back(key);
    })
}

pub struct Source<S: AsFd> {
    io: S,
    key: u64,
    home: u64,
}

impl<S: AsFd> Source<S> {
    pub fn new(io: S) -> io::Result<Self> {
        use epoll::EventFlags as F;
        CORE.with(|core| {
            let key = core.sources.borrow_mut().insert(Default::default());
            let flags = F::IN | F::OUT | F::RDHUP | F::ET;
            if let Err(e) = epoll::add(&core.epoll, &io, epoll::EventData::new_u64(key), flags) {
                core.sources.borrow_mut().remove(key);
                return Err(e.into());
            }
            Ok(Source { io, key, home: core.id })
        })
    }

    fn poll_io<R>(
        &self, cx: &mut Context, side: usize, mut call: impl FnMut(&S) -> io::Result<R>, drained: impl Fn(&R) -> bool,
    ) -> Poll<io::Result<R>> {
        CORE.with(|core| {
            if core.id != self.home { return Poll::Ready(Err(io::Error::other("source of another loop"))); }
            let with = |act: &mut dyn FnMut(&mut Side)| {
                if let Some(sides) = core.sources.borrow_mut().get(self.key) { act(&mut sides[side]); }
            };
            loop {
                let mut state = Poll::Pending;
                with(&mut |s| state = s.poll(cx));
                ready!(state);
                let Some(left) = core.budget.get().checked_sub(1) else {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                };
                match call(&self.io) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => with(&mut |s| (s.ready, s.closed) = (false, false)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    done => {
                        core.budget.set(left);
                        if done.as_ref().is_ok_and(&drained) { with(&mut |s| s.ready = false); }
                        return Poll::Ready(done);
                    }
                }
            }
        })
    }
}

impl Source<std::net::TcpListener> {
    pub async fn accept(&self) -> io::Result<std::net::TcpStream> {
        poll_fn(|cx| self.poll_io(cx, 0, |l| l.accept(), |_| false)).await.map(|(stream, _)| stream)
    }
}

impl<S: AsFd> Drop for Source<S> {
    fn drop(&mut self) {
        let _ = CORE.try_with(|core| {
            if core.id != self.home { return; }
            let _ = epoll::delete(&core.epoll, &self.io);
            core.sources.borrow_mut().remove(self.key);
        });
    }
}

impl<S: AsFd + Unpin> AsyncRead for Source<S> where for<'a> &'a S: Read {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context, buf: &mut ReadBuf) -> Poll<io::Result<()>> {
        let space = buf.initialize_unfilled();
        let size = space.len();
        let read = ready!(self.poll_io(cx, 0, |mut io| io.read(space), |&n| n > 0 && n < size))?;
        buf.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsFd + Unpin> AsyncWrite for Source<S> where for<'a> &'a S: Write {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, data: &[u8]) -> Poll<io::Result<usize>> {
        self.poll_io(cx, 1, |mut io| io.write(data), |&n| n > 0 && n < data.len())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct Timer {
    key: u64,
    home: u64,
}

impl Timer {
    pub fn new(at: Instant) -> Timer {
        CORE.with(|core| {
            let key = core.alarms.borrow_mut().insert(Alarm { deadline: at, armed: None, waker: None });
            Timer { key, home: core.id }
        })
    }

    pub fn reset(&mut self, at: Instant) {
        CORE.with(|core| {
            if core.id != self.home { return; }
            let mut alarms = core.alarms.borrow_mut();
            let Some(alarm) = alarms.get(self.key) else { return };
            alarm.deadline = at;
            if let Some(armed) = alarm.armed && at < armed {
                let mut order = core.order.borrow_mut();
                order.remove(&(armed, self.key));
                order.insert((at, self.key));
                alarm.armed = Some(at);
            }
        })
    }
}

impl Future for Timer {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        CORE.with(|core| {
            assert_eq!(core.id, self.home, "timer of another loop");
            let mut alarms = core.alarms.borrow_mut();
            let Some(alarm) = alarms.get(self.key) else { return Poll::Ready(()) };
            if alarm.deadline <= crate::now() { return Poll::Ready(()); }
            if !alarm.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                alarm.waker = Some(cx.waker().clone());
            }
            if alarm.armed.is_none() {
                alarm.armed = Some(alarm.deadline);
                core.order.borrow_mut().insert((alarm.deadline, self.key));
            }
            Poll::Pending
        })
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let _ = CORE.try_with(|core| {
            if core.id != self.home { return; }
            if let Some(Alarm { armed: Some(at), .. }) = core.alarms.borrow_mut().remove(self.key) {
                core.order.borrow_mut().remove(&(at, self.key));
            }
        });
    }
}
