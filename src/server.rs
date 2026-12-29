use std::io;
use std::net::SocketAddrV4;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, sockopt};
use rustix::time::{ClockId, clock_gettime};

use crate::answer::Answers;
use crate::request::parse;

const LISTENER: u64 = u64::MAX;
const BACKLOG: i32 = 511;
const EVENTS: usize = 512;
const READ_SIZE: usize = 16 << 10;
const MAX_HEAD: usize = 32 << 10;
const REQUESTS_PER_CONNECTION: u32 = 1000;
const ACCEPT_PAUSE: Timespec = Timespec { tv_sec: 0, tv_nsec: 500_000_000 };

const NO_WAIT: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };

#[derive(Clone, Copy)]
struct Ways {
    register_first: bool,
    delete_at_close: bool,
    accept_one: bool,
    spin: bool,
    nodelay_off: bool,
    nodelay_at_accept: bool,
    quickack_off: bool,
    linger0: bool,
    level: bool,
    inherited_listener: bool,
    inherited_epoll: bool,
    events: usize,
}

impl Ways {
    fn from_env() -> Self {
        let on = |name: &str| std::env::var_os(name).is_some();
        Ways {
            register_first: on("TRIAL_REGISTER_FIRST"),
            delete_at_close: on("TRIAL_DELETE_AT_CLOSE"),
            accept_one: on("TRIAL_ACCEPT_ONE"),
            spin: on("TRIAL_SPIN"),
            nodelay_off: on("TRIAL_NODELAY_OFF"),
            nodelay_at_accept: on("TRIAL_NODELAY_AT_ACCEPT"),
            quickack_off: on("TRIAL_QUICKACK_OFF"),
            linger0: on("TRIAL_LINGER0"),
            level: on("TRIAL_LEVEL"),
            inherited_listener: on("TRIAL_LISTENER_STDIN"),
            inherited_epoll: on("TRIAL_EPOLL_STDOUT"),
            events: std::env::var("TRIAL_EVENTS").ok().and_then(|v| v.parse().ok()).unwrap_or(EVENTS),
        }
    }
}

struct Conn {
    fd: OwnedFd,
    input: Vec<u8>,
    output: Vec<u8>,
    requests: u32,
    nodelay: bool,
    peer_done: bool,
    closing: bool,
    waits_to_write: bool,
}

enum Next {
    Read,
    Write,
    Close,
}

enum Sent {
    All,
    Part,
    Failed,
}

impl Conn {
    fn new(fd: OwnedFd) -> Self {
        Conn {
            fd,
            input: Vec::new(),
            output: Vec::new(),
            requests: 0,
            nodelay: false,
            peer_done: false,
            closing: false,
            waits_to_write: false,
        }
    }

    fn send(&mut self, mut bytes: &[u8]) -> Sent {
        while !bytes.is_empty() {
            match net::send(&self.fd, bytes, SendFlags::NOSIGNAL) {
                Ok(n) => bytes = &bytes[n..],
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    self.output = bytes.to_vec();
                    return Sent::Part;
                }
                Err(_) => return Sent::Failed,
            }
        }
        Sent::All
    }

    fn answer(&mut self, data: &[u8], answers: &Answers) -> Option<Next> {
        let mut at = 0;
        while let Some((request, used)) = parse(&data[at..]) {
            at += used;
            self.requests += 1;
            let close = request.close || self.requests >= REQUESTS_PER_CONNECTION;
            let sent = self.send(answers.get(request.reply, close, request.head_only));
            self.closing = close;
            match sent {
                Sent::All if close => return Some(Next::Close),
                Sent::All => {}
                Sent::Part => {
                    self.input = data[at..].to_vec();
                    return Some(Next::Write);
                }
                Sent::Failed => return Some(Next::Close),
            }
            if !self.nodelay {
                self.nodelay = true;
                if sockopt::set_tcp_nodelay(&self.fd, true).is_err() {
                    return Some(Next::Close);
                }
            }
        }
        if data.len() - at > MAX_HEAD {
            return Some(Next::Close);
        }
        self.input = data[at..].to_vec();
        None
    }

    fn drive(&mut self, buf: &mut Vec<u8>, answers: &Answers) -> Next {
        if !self.output.is_empty() {
            let output = std::mem::take(&mut self.output);
            match self.send(&output) {
                Sent::All if self.closing => return Next::Close,
                Sent::All => {}
                Sent::Part => return Next::Write,
                Sent::Failed => return Next::Close,
            }
            let input = std::mem::take(&mut self.input);
            if let Some(next) = self.answer(&input, answers) {
                return next;
            }
        }
        loop {
            buf.clear();
            let read = match net::recv(&self.fd, spare_capacity(buf), RecvFlags::empty()) {
                Ok((_, 0)) => return Next::Close,
                Ok((_, n)) => n,
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => return Next::Read,
                Err(_) => return Next::Close,
            };
            let next = if self.input.is_empty() {
                self.answer(buf, answers)
            } else {
                let mut input = std::mem::take(&mut self.input);
                input.extend_from_slice(buf);
                self.answer(&input, answers)
            };
            if let Some(next) = next {
                return next;
            }
            if read < buf.capacity() && !self.peer_done {
                return Next::Read;
            }
        }
    }
}

struct Server {
    epoll: OwnedFd,
    listener: OwnedFd,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    buf: Vec<u8>,
    answers: Answers,
    accept_paused: bool,
    ways: Ways,
}

fn now() -> i64 {
    clock_gettime(ClockId::RealtimeCoarse).tv_sec
}

fn interest(write: bool, level: bool) -> epoll::EventFlags {
    let flags = epoll::EventFlags::IN | epoll::EventFlags::RDHUP;
    let flags = if level { flags } else { flags | epoll::EventFlags::ET };
    if write { flags | epoll::EventFlags::OUT } else { flags }
}

impl Server {
    fn listen(&self) -> io::Result<()> {
        epoll::add(&self.epoll, &self.listener, epoll::EventData::new_u64(LISTENER), epoll::EventFlags::IN)?;
        Ok(())
    }

    fn accept(&mut self) -> io::Result<()> {
        for _ in 0..if self.ways.accept_one { 1 } else { EVENTS } {
            match net::accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                Ok(fd) => {
                    if self.ways.nodelay_at_accept {
                        sockopt::set_tcp_nodelay(&fd, true)?;
                    }
                    if self.ways.quickack_off {
                        sockopt::set_tcp_quickack(&fd, false)?;
                    }
                    let mut conn = Conn::new(fd);
                    conn.nodelay = self.ways.nodelay_off || self.ways.nodelay_at_accept;
                    self.open(conn);
                }
                Err(Errno::AGAIN) => break,
                Err(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM) => {
                    epoll::delete(&self.epoll, &self.listener)?;
                    self.accept_paused = true;
                    break;
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn open(&mut self, mut conn: Conn) {
        let write = if self.ways.register_first {
            false
        } else {
            match conn.drive(&mut self.buf, &self.answers) {
                Next::Close => return self.before_close(&conn),
                Next::Read => false,
                Next::Write => true,
            }
        };
        conn.waits_to_write = write;
        let slot = self.free.pop().unwrap_or_else(|| {
            self.conns.push(None);
            self.conns.len() - 1
        });
        if epoll::add(&self.epoll, &conn.fd, epoll::EventData::new_u64(slot as u64), interest(write, self.ways.level)).is_ok() {
            self.conns[slot] = Some(conn);
        } else {
            self.free.push(slot);
        }
    }

    fn ready(&mut self, slot: usize, flags: epoll::EventFlags) -> io::Result<()> {
        let Some(conn) = &mut self.conns[slot] else { return Ok(()) };
        conn.peer_done |= flags.intersects(epoll::EventFlags::RDHUP | epoll::EventFlags::HUP | epoll::EventFlags::ERR);
        let write = match conn.drive(&mut self.buf, &self.answers) {
            Next::Close => return self.close(slot),
            Next::Read => false,
            Next::Write => true,
        };
        if write != conn.waits_to_write {
            conn.waits_to_write = write;
            if epoll::modify(&self.epoll, &conn.fd, epoll::EventData::new_u64(slot as u64), interest(write, self.ways.level)).is_err() {
                self.close(slot)?;
            }
        }
        Ok(())
    }

    fn close(&mut self, slot: usize) -> io::Result<()> {
        if let Some(conn) = self.conns[slot].take() {
            if self.ways.delete_at_close {
                epoll::delete(&self.epoll, &conn.fd)?;
            }
            self.before_close(&conn);
        }
        self.free.push(slot);
        self.resume()
    }

    fn before_close(&self, conn: &Conn) {
        if self.ways.linger0 {
            let _ = sockopt::set_socket_linger(&conn.fd, Some(Duration::ZERO));
        }
    }

    fn resume(&mut self) -> io::Result<()> {
        if self.accept_paused {
            self.accept_paused = false;
            self.listen()?;
        }
        Ok(())
    }

    fn run(&mut self) -> io::Result<()> {
        let mut events = Vec::with_capacity(self.ways.events);
        loop {
            events.clear();
            let timeout = if self.ways.spin { Some(&NO_WAIT) } else { self.accept_paused.then_some(&ACCEPT_PAUSE) };
            match epoll::wait(&self.epoll, spare_capacity(&mut events), timeout) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            self.answers.renew(now());
            for event in &events {
                let event: &epoll::Event = event;
                match event.data.u64() {
                    LISTENER => self.accept()?,
                    slot => self.ready(slot as usize, event.flags)?,
                }
            }
            if events.is_empty() {
                self.resume()?;
            }
        }
    }
}

fn bind(addr: SocketAddrV4) -> io::Result<OwnedFd> {
    let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
    let listener = net::socket_with(AddressFamily::INET, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_reuseaddr(&listener, true)?;
    net::bind(&listener, &addr)?;
    net::listen(&listener, BACKLOG)?;
    Ok(listener)
}

pub fn serve(addr: SocketAddrV4) -> io::Result<()> {
    let ways = Ways::from_env();
    let listener = if ways.inherited_listener { io::stdin().as_fd().try_clone_to_owned()? } else { bind(addr)? };
    let mut server = Server {
        epoll: if ways.inherited_epoll {
            io::stdout().as_fd().try_clone_to_owned()?
        } else {
            epoll::create(epoll::CreateFlags::CLOEXEC)?
        },
        listener,
        conns: Vec::new(),
        free: Vec::new(),
        buf: Vec::with_capacity(READ_SIZE),
        answers: Answers::new(now()),
        accept_paused: false,
        ways,
    };
    server.listen()?;
    server.run()
}
