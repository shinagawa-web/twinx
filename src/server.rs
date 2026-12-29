use std::io::{self, IoSlice, Read, Write};
use std::net::SocketAddrV4;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, sockopt};
use rustix::time::{ClockId, clock_gettime};

use rustls::{ServerConfig, ServerConnection};

use crate::answer::Answers;
use crate::h2::Session;

const LISTENER: u64 = u64::MAX;
const BACKLOG: i32 = 511;
const EVENTS: usize = 512;
const ACCEPT_PAUSE: Timespec = Timespec { tv_sec: 0, tv_nsec: 500_000_000 };

struct Sock<'a> {
    fd: &'a OwnedFd,
    filled: bool,
}

impl Read for Sock<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = net::recv(self.fd, &mut *buf, RecvFlags::empty())?;
        self.filled = n == buf.len();
        Ok(n)
    }
}

impl Write for Sock<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(net::send(self.fd, buf, SendFlags::NOSIGNAL)?)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if let [buf] = bufs { self.write(buf) } else { Ok(rustix::io::writev(self.fd, bufs)?) }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Conn {
    fd: OwnedFd,
    tls: ServerConnection,
    h2: Session,
    peer_done: bool,
    closing: bool,
    waits_to_write: bool,
}

enum Next {
    Read,
    Write,
    Close,
}

impl Conn {
    fn new(fd: OwnedFd, config: Arc<ServerConfig>) -> Option<Self> {
        let mut tls = ServerConnection::new(config).ok()?;
        tls.set_buffer_limit(None);
        sockopt::set_tcp_nodelay(&fd, true).ok()?;
        Some(Conn { fd, tls, h2: Session::new(), peer_done: false, closing: false, waits_to_write: false })
    }

    fn flush(&mut self) -> Option<Next> {
        let mut sock = Sock { fd: &self.fd, filled: false };
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut sock) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Some(Next::Write),
                Err(_) => return Some(Next::Close),
            }
        }
        self.closing.then_some(Next::Close)
    }

    fn drive(&mut self, buf: &mut Buffers, answers: &Answers) -> Next {
        if let Some(next) = self.flush() {
            return next;
        }
        loop {
            let mut sock = Sock { fd: &self.fd, filled: false };
            match self.tls.read_tls(&mut sock) {
                Ok(0) => return Next::Close,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Next::Read,
                Err(_) => return Next::Close,
            }
            let filled = sock.filled;
            match self.tls.process_new_packets() {
                Ok(state) => {
                    let n = state.plaintext_bytes_to_read();
                    if n > 0 {
                        buf.input.resize(n, 0);
                        if self.tls.reader().read_exact(&mut buf.input).is_err() {
                            return Next::Close;
                        }
                        buf.output.clear();
                        self.closing |= !self.h2.read(&buf.input, &mut buf.output, answers);
                        if self.tls.writer().write_all(&buf.output).is_err() {
                            return Next::Close;
                        }
                    }
                }
                Err(_) => self.closing = true,
            }
            if let Some(next) = self.flush() {
                return next;
            }
            if !filled && !self.peer_done {
                return Next::Read;
            }
        }
    }
}

#[derive(Default)]
struct Buffers {
    input: Vec<u8>,
    output: Vec<u8>,
}

struct Server {
    epoll: OwnedFd,
    listener: OwnedFd,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    buf: Buffers,
    config: Arc<ServerConfig>,
    answers: Answers,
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
                Ok(fd) => {
                    if let Some(conn) = Conn::new(fd, self.config.clone()) {
                        self.open(conn);
                    }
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
        let write = match conn.drive(&mut self.buf, &self.answers) {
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
        conn.peer_done |= flags.intersects(epoll::EventFlags::RDHUP | epoll::EventFlags::HUP | epoll::EventFlags::ERR);
        let write = match conn.drive(&mut self.buf, &self.answers) {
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

pub fn serve(config: Arc<ServerConfig>, addr: SocketAddrV4) -> io::Result<()> {
    let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
    let listener = net::socket_with(AddressFamily::INET, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_reuseaddr(&listener, true)?;
    net::bind(&listener, &addr)?;
    net::listen(&listener, BACKLOG)?;
    let mut server = Server {
        epoll: epoll::create(epoll::CreateFlags::CLOEXEC)?,
        listener,
        conns: Vec::new(),
        free: Vec::new(),
        buf: Buffers::default(),
        config,
        answers: Answers::new(now()),
        accept_paused: false,
    };
    server.listen()?;
    server.run()
}
