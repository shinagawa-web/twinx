use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use loop_trial::{Deadline, Ticking, add_commands, add_first, command, idle_deadline, now, report, setup};
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, recv, send};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, LocalSet, spawn_local};

struct Buffers {
    input: Vec<u8>,
    output: Vec<u8>,
}

impl Buffers {
    fn new() -> Buffers {
        Buffers { input: vec![0; 16384], output: Vec::with_capacity(4096) }
    }
}

type Shared = &'static RefCell<Buffers>;
type Slots = &'static RefCell<Registry>;

#[derive(Default)]
struct Registry {
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
}

struct Slot {
    deadline: Instant,
    task: Option<AbortHandle>,
}

struct Swept {
    slots: Slots,
    key: usize,
}

impl Swept {
    fn new(slots: Slots) -> Swept {
        let mut all = slots.borrow_mut();
        let key = all.free.pop().unwrap_or_else(|| {
            all.slots.push(None);
            all.slots.len() - 1
        });
        all.slots[key] = Some(Slot { deadline: idle_deadline(), task: None });
        Swept { slots, key }
    }
}

impl Future for Swept {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        Poll::Pending
    }
}

impl Deadline for Swept {
    fn move_to(self: Pin<&mut Self>, at: Instant) {
        if let Some(slot) = &mut self.slots.borrow_mut().slots[self.key] { slot.deadline = at; }
    }
}

impl Drop for Swept {
    fn drop(&mut self) {
        let mut all = self.slots.borrow_mut();
        all.slots[self.key] = None;
        all.free.push(self.key);
    }
}

async fn sweep(slots: Slots) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let late: Vec<AbortHandle> =
            slots.borrow().slots.iter().flatten().filter(|s| s.deadline <= now()).filter_map(|s| s.task.clone()).collect();
        for task in late { task.abort(); }
    }
}

fn answer(input: &[u8], output: &mut Vec<u8>) -> Result<usize, ()> {
    let mut done = 0;
    let mut commands = 0;
    while let Some(used) = command(&input[done..])? {
        done += used;
        commands += 1;
        output.extend_from_slice(b"+PONG\r\n");
    }
    add_commands(commands);
    Ok(done)
}

fn first(stream: &TcpStream, buffers: &mut Buffers) -> Result<usize, ()> {
    let Buffers { input, output } = buffers;
    let read = match recv(stream, &mut input[..], RecvFlags::empty()) {
        Ok((0, _)) => return Err(()),
        Ok((read, _)) => read,
        Err(Errno::AGAIN | Errno::INTR) => return Ok(0),
        Err(_) => return Err(()),
    };
    add_first();
    let done = answer(&input[..read], output)?;
    input.copy_within(done..read, 0);
    if !output.is_empty() {
        match send(stream, output, SendFlags::NOSIGNAL) {
            Ok(sent) => drop(output.drain(..sent)),
            Err(Errno::AGAIN | Errno::INTR) => {}
            Err(_) => return Err(()),
        }
    }
    Ok(read - done)
}

async fn serve_own<D: Deadline>(mut stream: TcpStream, timer: D, buffers: Buffers, mut held: usize) {
    let mut timer = pin!(timer);
    let Buffers { mut input, mut output } = buffers;
    loop {
        if !output.is_empty() && stream.write_all(&output).await.is_err() { return; }
        output.clear();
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
        let Ok(done) = answer(&input[..held], &mut output) else { return };
        input.copy_within(done..held, 0);
        held -= done;
    }
}

async fn serve_shared<D: Deadline>(mut stream: TcpStream, timer: D, shared: Shared, mut held: Vec<u8>, mut unsent: Vec<u8>) {
    let mut timer = pin!(timer);
    loop {
        if !unsent.is_empty() {
            if stream.write_all(&unsent).await.is_err() { return; }
            unsent = Vec::new();
        }
        let open = poll_fn(|cx| {
            let Buffers { input, output } = &mut *shared.borrow_mut();
            let kept = held.len();
            input[..kept].copy_from_slice(&held);
            let mut buf = ReadBuf::new(&mut input[kept..]);
            let read = match Pin::new(&mut stream).poll_read(cx, &mut buf) {
                Poll::Ready(done) => done.map_or(0, |()| buf.filled().len()),
                Poll::Pending => return timer.as_mut().poll(cx).map(|()| false),
            };
            if read == 0 { return Poll::Ready(false); }
            timer.as_mut().move_to(idle_deadline());
            let input = &input[..kept + read];
            output.clear();
            let Ok(done) = answer(input, output) else { return Poll::Ready(false) };
            held.clear();
            held.extend_from_slice(&input[done..]);
            if output.is_empty() { return Poll::Ready(true); }
            match Pin::new(&mut stream).poll_write(cx, output) {
                Poll::Ready(Ok(sent)) => unsent.extend_from_slice(&output[sent..]),
                Poll::Ready(Err(_)) => return Poll::Ready(false),
                Poll::Pending => unsent.extend_from_slice(output),
            }
            Poll::Ready(true)
        }).await;
        if !open { return; }
    }
}

fn begin<const A: bool, const C: bool, D: Deadline + 'static>(
    stream: TcpStream, shared: Shared, timer: impl FnOnce() -> D,
) -> Option<AbortHandle> {
    let task = if A {
        let (mut held, mut unsent) = (Vec::new(), Vec::new());
        if C {
            let buffers = &mut *shared.borrow_mut();
            buffers.output.clear();
            let kept = first(&stream, buffers).ok()?;
            held.extend_from_slice(&buffers.input[..kept]);
            unsent.extend_from_slice(&buffers.output);
        }
        spawn_local(Box::pin(serve_shared(stream, timer(), shared, held, unsent)))
    } else {
        let mut buffers = Buffers::new();
        let held = if C { first(&stream, &mut buffers).ok()? } else { 0 };
        spawn_local(Box::pin(serve_own(stream, timer(), buffers, held)))
    };
    Some(task.abort_handle())
}

async fn run<const A: bool, const B: bool, const C: bool>(port: u16) -> std::io::Result<()> {
    let shared: Shared = Box::leak(Box::new(RefCell::new(Buffers::new())));
    let slots: Slots = Box::leak(Box::new(RefCell::new(Registry::default())));
    if B { spawn_local(sweep(slots)); }
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        if B {
            let mut key = 0;
            let task = begin::<A, C, _>(stream, shared, || {
                let timer = Swept::new(slots);
                key = timer.key;
                timer
            });
            if let Some(task) = task && let Some(slot) = &mut slots.borrow_mut().slots[key] { slot.task = Some(task); }
        } else {
            begin::<A, C, _>(stream, shared, || tokio::time::sleep_until(idle_deadline().into()));
        }
    }
}

fn main() -> std::io::Result<()> {
    let port = setup().port;
    let parts = std::env::args().nth(2).unwrap_or_default();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let set = LocalSet::new();
    runtime.block_on(Ticking(Box::pin(set.run_until(async move {
        let reports = TcpListener::bind(("127.0.0.1", port + 1)).await?;
        spawn_local(async move {
            while let Ok((stream, _)) = reports.accept().await { report(stream).await; }
        });
        match parts.as_str() {
            "none" => run::<false, false, false>(port).await,
            "a" => run::<true, false, false>(port).await,
            "b" => run::<false, true, false>(port).await,
            "c" => run::<false, false, true>(port).await,
            "ab" => run::<true, true, false>(port).await,
            "abc" => run::<true, true, true>(port).await,
            _ => panic!("usage: PORT none|a|b|c|ab|abc"),
        }
    }))))
}
