use std::cell::RefCell;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use loop_trial::{Ticking, add_commands, command, idle_deadline, lateness, now, report, serve_from, setup};
use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::net::{SocketFlags, accept_with};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpListener;
use tokio::task::{LocalSet, spawn_local, yield_now};

const EVENTS: usize = 1024;
const LISTENER: u64 = u64::MAX;
const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";

struct Conn {
    stream: TcpStream,
    held: Vec<u8>,
    deadline: Instant,
}

enum Next {
    Stay,
    Close,
    Leave { unparsed: Vec<u8>, unsent: Vec<u8> },
}

struct Short {
    listener: std::net::TcpListener,
    epoll: Rc<AsyncFd<OwnedFd>>,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    input: Vec<u8>,
    output: Vec<u8>,
}

impl Conn {
    fn run(&mut self, ended: bool, input: &mut [u8], output: &mut Vec<u8>) -> Next {
        loop {
            let kept = self.held.len();
            input[..kept].copy_from_slice(&self.held);
            let size = input.len() - kept;
            let read = match (&self.stream).read(&mut input[kept..]) {
                Ok(0) => return Next::Close,
                Ok(read) => read,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Next::Stay,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Next::Close,
            };
            self.held.clear();
            self.deadline = idle_deadline();
            let input = &input[..kept + read];
            let mut done = 0;
            let mut commands = 0;
            let mut other = false;
            output.clear();
            loop {
                match command(&input[done..]) {
                    Ok(Some(used)) if input[done..done + used].eq_ignore_ascii_case(PING) => done += used,
                    Ok(Some(_)) => {
                        other = true;
                        break;
                    }
                    Ok(None) => break,
                    Err(()) => return Next::Close,
                }
                commands += 1;
                output.extend_from_slice(b"+PONG\r\n");
            }
            add_commands(commands);
            let mut sent = 0;
            while sent < output.len() {
                match (&self.stream).write(&output[sent..]) {
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        other = true;
                        break;
                    }
                    Err(_) => return Next::Close,
                }
            }
            if other || input.len() - done > 4096 {
                return Next::Leave { unparsed: input[done..].to_vec(), unsent: output[sent..].to_vec() };
            }
            self.held.extend_from_slice(&input[done..]);
            if read < size && !ended { return Next::Stay; }
        }
    }
}

impl Short {
    fn add(&mut self, stream: TcpStream) -> io::Result<()> {
        use epoll::EventFlags as F;
        let key = self.free.pop().unwrap_or_else(|| {
            self.conns.push(None);
            self.conns.len() - 1
        });
        epoll::add(self.epoll.get_ref(), &stream, epoll::EventData::new_u64(key as u64), F::IN | F::RDHUP | F::ET)?;
        self.conns[key] = Some(Conn { stream, held: Vec::new(), deadline: idle_deadline() });
        Ok(())
    }

    fn accept(&mut self) -> io::Result<()> {
        loop {
            match accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                Ok(stream) => {
                    let stream = TcpStream::from(stream);
                    stream.set_nodelay(true)?;
                    self.add(stream)?;
                }
                Err(rustix::io::Errno::AGAIN) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn remove(&mut self, key: usize) -> Option<Conn> {
        let conn = self.conns[key].take()?;
        let _ = epoll::delete(self.epoll.get_ref(), &conn.stream);
        self.free.push(key);
        Some(conn)
    }

    fn event(&mut self, event: &epoll::Event) {
        use epoll::EventFlags as F;
        let (key, flags) = (event.data.u64() as usize, event.flags);
        let Some(conn) = &mut self.conns[key] else { return };
        match conn.run(flags.intersects(F::RDHUP | F::HUP | F::ERR), &mut self.input, &mut self.output) {
            Next::Stay => {}
            Next::Close => drop(self.remove(key)),
            Next::Leave { unparsed, unsent } => {
                let Some(conn) = self.remove(key) else { return };
                let Ok(stream) = tokio::net::TcpStream::from_std(conn.stream) else { return };
                let timer = tokio::time::sleep_until(conn.deadline.into());
                spawn_local(Box::pin(async move { serve_from(stream, timer, &unparsed, &unsent).await }));
            }
        }
    }

    fn sweep(&mut self) {
        for key in 0..self.conns.len() {
            if self.conns[key].as_ref().is_some_and(|c| c.deadline <= now()) { self.remove(key); }
        }
    }
}

async fn run(short: Rc<RefCell<Short>>, epoll: Rc<AsyncFd<OwnedFd>>) -> io::Result<()> {
    let mut events = Vec::with_capacity(EVENTS);
    loop {
        let mut ready = epoll.readable().await?;
        events.clear();
        match epoll::wait(epoll.get_ref(), spare_capacity(&mut events), Some(&Timespec { tv_sec: 0, tv_nsec: 0 })) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
        if events.len() < EVENTS { ready.clear_ready(); }
        let mut short = short.borrow_mut();
        for event in &events {
            if event.data.u64() == LISTENER { short.accept()?; } else { short.event(event); }
        }
        drop(short);
        if events.len() == EVENTS { yield_now().await; }
    }
}

#[expect(deprecated)]
fn main() -> io::Result<()> {
    let setup = setup();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let set = LocalSet::new();
    runtime.block_on(Ticking(Box::pin(set.run_until(async move {
        let reports = TcpListener::bind(("127.0.0.1", setup.port + 1)).await?;
        spawn_local(async move {
            while let Ok((stream, _)) = reports.accept().await { report(stream).await; }
        });
        if setup.timer { spawn_local(lateness()); }
        let own = epoll::create(epoll::CreateFlags::CLOEXEC)?;
        let own = Rc::new(AsyncFd::with_interest(own, Interest::READABLE)?);
        let listener = std::net::TcpListener::bind(("127.0.0.1", setup.port))?;
        listener.set_nonblocking(true)?;
        let flags = epoll::EventFlags::IN | epoll::EventFlags::ET;
        epoll::add(own.get_ref(), &listener, epoll::EventData::new_u64(LISTENER), flags)?;
        let short = Rc::new(RefCell::new(Short {
            listener,
            epoll: own.clone(),
            conns: Vec::new(),
            free: Vec::new(),
            input: vec![0; 16384],
            output: Vec::with_capacity(4096),
        }));
        let swept = short.clone();
        spawn_local(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                swept.borrow_mut().sweep();
            }
        });
        run(short, own).await
    }))))
}
