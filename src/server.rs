use std::io;
use std::net::SocketAddrV4;
use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;

use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, RecvAncillaryBuffer, RecvFlags, SendFlags, SocketFlags, SocketType, sockopt};
use rustix::time::{ClockId, clock_gettime};

use crate::answer::Answers;
use crate::file::{FileAnswer, Files, Way};
use crate::request::{Reply, Request, parse};

const LISTENER: u64 = u64::MAX;
const BACKLOG: i32 = 511;
const EVENTS: usize = 512;
const READ_SIZE: usize = 16 << 10;
const MAX_HEAD: usize = 32 << 10;
const REQUESTS_PER_CONNECTION: u32 = 1000;
const ACCEPT_PAUSE: Timespec = Timespec { tv_sec: 0, tv_nsec: 500_000_000 };

struct Conn {
    fd: OwnedFd,
    input: Vec<u8>,
    output: Vec<u8>,
    file: Option<FileAnswer>,
    pinned: Option<Rc<Vec<u8>>>,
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
            file: None,
            pinned: None,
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

    fn send_file(&mut self, mut file: FileAnswer, scratch: &mut Vec<u8>) -> Sent {
        self.pinned = file.pinned();
        match file.send(&self.fd, scratch) {
            Ok(()) => Sent::All,
            Err(Errno::AGAIN) => {
                self.file = Some(file);
                Sent::Part
            }
            Err(_) => Sent::Failed,
        }
    }

    fn drain_notices(&mut self) {
        let flags = RecvFlags::ERRQUEUE | RecvFlags::DONTWAIT;
        while net::recvmsg(&self.fd, &mut [], &mut RecvAncillaryBuffer::default(), flags).is_ok() {}
    }

    fn answer(&mut self, data: &[u8], site: &mut Site) -> Option<Next> {
        let mut at = 0;
        while let Some((request, used)) = parse(&data[at..]) {
            at += used;
            self.requests += 1;
            let close = request.close || self.requests >= REQUESTS_PER_CONNECTION;
            let sent = match site.file(&request, close) {
                Some(file) => self.send_file(file, &mut site.scratch),
                None => self.send(site.answers.get(request.reply, close, request.head_only)),
            };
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

    fn drive(&mut self, buf: &mut Vec<u8>, site: &mut Site) -> Next {
        if !self.output.is_empty() || self.file.is_some() {
            let output = std::mem::take(&mut self.output);
            let sent = match self.file.take() {
                Some(file) => self.send_file(file, &mut site.scratch),
                None => self.send(&output),
            };
            match sent {
                Sent::All if self.closing => return Next::Close,
                Sent::All => {}
                Sent::Part => return Next::Write,
                Sent::Failed => return Next::Close,
            }
            let input = std::mem::take(&mut self.input);
            if let Some(next) = self.answer(&input, site) {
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
                self.answer(buf, site)
            } else {
                let mut input = std::mem::take(&mut self.input);
                input.extend_from_slice(buf);
                self.answer(&input, site)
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

struct Site {
    answers: Answers,
    files: Files,
    scratch: Vec<u8>,
}

impl Site {
    fn renew(&mut self, second: i64) {
        self.answers.renew(second);
        self.files.renew(second);
    }

    fn file(&mut self, request: &Request, close: bool) -> Option<FileAnswer> {
        if request.reply != Reply::File {
            return None;
        }
        self.files.get(request.path, close, request.head_only)
    }
}

struct Server {
    epoll: OwnedFd,
    listener: OwnedFd,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    buf: Vec<u8>,
    site: Site,
    accept_paused: bool,
}

fn now() -> i64 {
    clock_gettime(ClockId::RealtimeCoarse).tv_sec
}

fn interest(write: bool) -> epoll::EventFlags {
    let flags = epoll::EventFlags::IN | epoll::EventFlags::RDHUP | epoll::EventFlags::ET;
    if write { flags | epoll::EventFlags::OUT } else { flags }
}

impl Server {
    fn listen(&self) -> io::Result<()> {
        epoll::add(&self.epoll, &self.listener, epoll::EventData::new_u64(LISTENER), epoll::EventFlags::IN)?;
        Ok(())
    }

    fn accept(&mut self) -> io::Result<()> {
        for _ in 0..EVENTS {
            match net::accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
                Ok(fd) => self.open(Conn::new(fd)),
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
        let write = match conn.drive(&mut self.buf, &mut self.site) {
            Next::Close => return,
            Next::Read => false,
            Next::Write => true,
        };
        conn.waits_to_write = write;
        let slot = self.free.pop().unwrap_or_else(|| {
            self.conns.push(None);
            self.conns.len() - 1
        });
        if epoll::add(&self.epoll, &conn.fd, epoll::EventData::new_u64(slot as u64), interest(write)).is_ok() {
            self.conns[slot] = Some(conn);
        } else {
            self.free.push(slot);
        }
    }

    fn ready(&mut self, slot: usize, flags: epoll::EventFlags) -> io::Result<()> {
        let Some(conn) = &mut self.conns[slot] else { return Ok(()) };
        let mut flags = flags;
        if conn.pinned.is_some() && flags.contains(epoll::EventFlags::ERR) {
            conn.drain_notices();
            flags -= epoll::EventFlags::ERR;
        }
        conn.peer_done |= flags.intersects(epoll::EventFlags::RDHUP | epoll::EventFlags::HUP | epoll::EventFlags::ERR);
        let write = match conn.drive(&mut self.buf, &mut self.site) {
            Next::Close => return self.close(slot),
            Next::Read => false,
            Next::Write => true,
        };
        if write != conn.waits_to_write {
            conn.waits_to_write = write;
            if epoll::modify(&self.epoll, &conn.fd, epoll::EventData::new_u64(slot as u64), interest(write)).is_err() {
                self.close(slot)?;
            }
        }
        Ok(())
    }

    fn close(&mut self, slot: usize) -> io::Result<()> {
        self.conns[slot] = None;
        self.free.push(slot);
        self.resume()
    }

    fn resume(&mut self) -> io::Result<()> {
        if self.accept_paused {
            self.accept_paused = false;
            self.listen()?;
        }
        Ok(())
    }

    fn run(&mut self) -> io::Result<()> {
        let mut events = Vec::with_capacity(EVENTS);
        loop {
            events.clear();
            let timeout = self.accept_paused.then_some(&ACCEPT_PAUSE);
            match epoll::wait(&self.epoll, spare_capacity(&mut events), timeout) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            self.site.renew(now());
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

fn listener(addr: SocketAddrV4) -> io::Result<OwnedFd> {
    let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
    let listener = net::socket_with(AddressFamily::INET, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_reuseaddr(&listener, true)?;
    net::bind(&listener, &addr)?;
    net::listen(&listener, BACKLOG)?;
    Ok(listener)
}

pub fn serve(addr: SocketAddrV4, root: Vec<u8>, way: Way) -> io::Result<()> {
    let listener = match way {
        Way::Zerocopy => io::stdin().as_fd().try_clone_to_owned()?,
        _ => listener(addr)?,
    };
    let mut server = Server {
        epoll: epoll::create(epoll::CreateFlags::CLOEXEC)?,
        listener,
        conns: Vec::new(),
        free: Vec::new(),
        buf: Vec::with_capacity(READ_SIZE),
        site: Site { answers: Answers::new(now()), files: Files::new(way, root, now()), scratch: Vec::new() },
        accept_paused: false,
    };
    server.listen()?;
    server.run()
}
