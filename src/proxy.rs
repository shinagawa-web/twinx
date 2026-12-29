use std::io;
use std::net::SocketAddrV4;
use std::os::fd::OwnedFd;

use rustix::buffer::spare_capacity;
use rustix::event::epoll;
use rustix::io::Errno;
use rustix::net::{self, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, sockopt};
use rustix::time::{ClockId, clock_gettime};

use crate::date::http_date;

const LISTENER: u64 = u64::MAX;
const BACKLOG: i32 = 511;
const EVENTS: usize = 512;
const READ_SIZE: usize = 16 << 10;
const MAX_HEAD: usize = 32 << 10;
const REQUESTS_PER_CONNECTION: u32 = 1000;
const NONE: usize = usize::MAX;
const DROPPED: [&[u8]; 8] = [
    b"host",
    b"connection",
    b"content-length",
    b"transfer-encoding",
    b"keep-alive",
    b"te",
    b"expect",
    b"upgrade",
];
const REPLACED: [&[u8]; 4] = [b"server", b"date", b"connection", b"keep-alive"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Upstream,
}

struct Conn {
    fd: OwnedFd,
    side: Side,
    peer: usize,
    input: Vec<u8>,
    output: Vec<u8>,
    requests: u32,
    close: bool,
    head_only: bool,
    body_left: Option<usize>,
    nodelay: bool,
}

struct Proxy {
    epoll: OwnedFd,
    listener: OwnedFd,
    upstream: SocketAddrV4,
    kept: usize,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    idle: Vec<usize>,
    read: Vec<u8>,
    made: Vec<u8>,
    second: i64,
    date: String,
}

fn now() -> i64 {
    clock_gettime(ClockId::RealtimeCoarse).tv_sec
}

fn head_end(data: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        at += data[at..].iter().position(|&b| b == b'\n')? + 1;
        if data[at..].starts_with(b"\r\n") {
            return Some(at + 2);
        }
    }
}

fn is_any(name: &[u8], names: &[&[u8]]) -> bool {
    names.iter().any(|n| n.len() == name.len() && n.eq_ignore_ascii_case(name))
}

fn has(value: &[u8], word: &[u8]) -> bool {
    value.windows(word.len()).any(|w| w.eq_ignore_ascii_case(word))
}

fn lines(head: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], &[u8])> {
    head.split_inclusive(|&b| b == b'\n').skip(1).filter_map(|line| {
        let colon = line.iter().position(|&b| b == b':')?;
        Some((line, &line[..colon], line[colon + 1..].trim_ascii()))
    })
}

impl Conn {
    fn new(fd: OwnedFd, side: Side) -> Self {
        Conn {
            fd,
            side,
            peer: NONE,
            input: Vec::new(),
            output: Vec::new(),
            requests: 0,
            close: false,
            head_only: false,
            body_left: None,
            nodelay: false,
        }
    }

    fn send(&mut self, mut bytes: &[u8]) -> bool {
        if !self.output.is_empty() {
            self.output.extend_from_slice(bytes);
            return true;
        }
        while !bytes.is_empty() {
            match net::send(&self.fd, bytes, SendFlags::NOSIGNAL) {
                Ok(n) => bytes = &bytes[n..],
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    self.output.extend_from_slice(bytes);
                    return true;
                }
                Err(_) => return false,
            }
        }
        true
    }

    fn flush(&mut self) -> bool {
        let waiting = std::mem::take(&mut self.output);
        self.send(&waiting)
    }
}

impl Proxy {
    fn open(&mut self, fd: OwnedFd, side: Side) -> Option<usize> {
        let slot = self.free.pop().unwrap_or_else(|| {
            self.conns.push(None);
            self.conns.len() - 1
        });
        let flags = epoll::EventFlags::IN | epoll::EventFlags::OUT | epoll::EventFlags::RDHUP | epoll::EventFlags::ET;
        if epoll::add(&self.epoll, &fd, epoll::EventData::new_u64(slot as u64), flags).is_err() {
            self.free.push(slot);
            return None;
        }
        self.conns[slot] = Some(Conn::new(fd, side));
        Some(slot)
    }

    fn connect(&mut self) -> Option<usize> {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        let fd = net::socket_with(AddressFamily::INET, SocketType::STREAM, flags, None).ok()?;
        match net::connect(&fd, &self.upstream) {
            Ok(()) | Err(Errno::INPROGRESS) => self.open(fd, Side::Upstream),
            Err(_) => None,
        }
    }

    fn close(&mut self, slot: usize) {
        let Some(conn) = self.conns[slot].take() else { return };
        self.free.push(slot);
        if conn.peer != NONE {
            self.close(conn.peer);
        } else if conn.side == Side::Upstream {
            self.idle.retain(|&i| i != slot);
        }
    }

    fn accept(&mut self) {
        while let Ok(fd) = net::accept_with(&self.listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
            self.open(fd, Side::Client);
        }
    }

    fn request(&mut self, slot: usize, data: &[u8]) -> bool {
        let Some(end) = head_end(data) else {
            if let Some(conn) = &mut self.conns[slot] {
                conn.input = data.to_vec();
            }
            return data.len() <= MAX_HEAD;
        };
        let head = &data[..end];
        let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(0) + 1;
        let line = &head[..line_end];
        let mut close = !line.ends_with(b" HTTP/1.1\r\n");
        self.made.clear();
        self.made.extend_from_slice(line);
        self.made.extend_from_slice(b"Host: backend\r\n");
        for (whole, name, value) in lines(head) {
            if !is_any(name, &DROPPED) {
                self.made.extend_from_slice(whole);
            } else if name.eq_ignore_ascii_case(b"connection") {
                close |= has(value, b"close");
            } else if name.eq_ignore_ascii_case(b"content-length") || name.eq_ignore_ascii_case(b"transfer-encoding") {
                return false;
            }
        }
        self.made.extend_from_slice(b"\r\n");
        let Some(up) = self.idle.pop().or_else(|| self.connect()) else { return false };
        let Some(client) = &mut self.conns[slot] else { return false };
        client.requests += 1;
        client.close = close || client.requests >= REQUESTS_PER_CONNECTION;
        client.head_only = line.starts_with(b"HEAD ");
        client.peer = up;
        client.input = data[end..].to_vec();
        let Some(upstream) = &mut self.conns[up] else { return false };
        upstream.peer = slot;
        upstream.close = false;
        upstream.body_left = None;
        upstream.send(&self.made)
    }

    fn answer(&mut self, slot: usize, data: &[u8]) -> bool {
        let peer = self.conns[slot].as_ref().map_or(NONE, |c| c.peer);
        let Ok([Some(upstream), Some(client)]) = self.conns.get_disjoint_mut([slot, peer]) else { return false };
        self.made.clear();
        let (left, body) = match upstream.body_left {
            Some(left) => (left, data),
            None => {
                let Some(end) = head_end(data) else {
                    upstream.input = data.to_vec();
                    return data.len() <= MAX_HEAD;
                };
                let head = &data[..end];
                let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(0) + 1;
                self.made.extend_from_slice(&head[..line_end]);
                self.made.extend_from_slice(b"Server: nginx/1.30.6\r\nDate: ");
                self.made.extend_from_slice(self.date.as_bytes());
                self.made.extend_from_slice(b"\r\n");
                let mut length = None;
                for (whole, name, value) in lines(head) {
                    if !is_any(name, &REPLACED) {
                        self.made.extend_from_slice(whole);
                        if name.eq_ignore_ascii_case(b"content-length") {
                            length = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                        }
                    } else if name.eq_ignore_ascii_case(b"connection") {
                        upstream.close = has(value, b"close");
                    }
                }
                let connection: &[u8] =
                    if client.close { b"Connection: close\r\n\r\n" } else { b"Connection: keep-alive\r\n\r\n" };
                self.made.extend_from_slice(connection);
                let Some(length) = length else { return false };
                (if client.head_only { 0 } else { length }, &data[end..])
            }
        };
        if body.len() > left {
            return false;
        }
        self.made.extend_from_slice(body);
        if !client.send(&self.made) {
            return false;
        }
        if !client.nodelay {
            client.nodelay = true;
            if sockopt::set_tcp_nodelay(&client.fd, true).is_err() {
                return false;
            }
        }
        upstream.body_left = Some(left - body.len());
        if left > body.len() {
            return true;
        }
        upstream.peer = NONE;
        client.peer = NONE;
        let done = client.close && client.output.is_empty();
        let next = std::mem::take(&mut client.input);
        if upstream.close || self.idle.len() >= self.kept {
            self.close(slot);
        } else {
            self.idle.push(slot);
        }
        if done {
            self.close(peer);
        } else if !next.is_empty() && !self.request(peer, &next) {
            self.close(peer);
        }
        true
    }

    fn ready(&mut self, slot: usize, flags: epoll::EventFlags, read: &mut Vec<u8>) {
        let ended = flags.intersects(epoll::EventFlags::RDHUP | epoll::EventFlags::HUP | epoll::EventFlags::ERR);
        if flags.contains(epoll::EventFlags::OUT)
            && let Some(conn) = &mut self.conns[slot]
            && !conn.output.is_empty()
            && (!conn.flush() || (conn.side == Side::Client && conn.close && conn.peer == NONE && conn.output.is_empty()))
        {
            return self.close(slot);
        }
        if !ended && !flags.contains(epoll::EventFlags::IN) {
            return;
        }
        loop {
            let Some(conn) = &mut self.conns[slot] else { return };
            read.clear();
            read.append(&mut conn.input);
            read.reserve(READ_SIZE);
            let before = read.len();
            let got = match net::recv(&conn.fd, spare_capacity(read), RecvFlags::empty()) {
                Ok((_, 0)) => return self.close(slot),
                Ok((_, n)) => n,
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    conn.input.extend_from_slice(read);
                    return;
                }
                Err(_) => return self.close(slot),
            };
            let full = before + got == read.capacity();
            let good = match conn.side {
                Side::Client if conn.peer != NONE => {
                    conn.input.extend_from_slice(read);
                    conn.input.len() <= MAX_HEAD
                }
                Side::Client => self.request(slot, read),
                Side::Upstream => self.answer(slot, read),
            };
            if !good {
                return self.close(slot);
            }
            if !full && !ended {
                return;
            }
        }
    }

    fn run(&mut self) -> io::Result<()> {
        let mut events = Vec::with_capacity(EVENTS);
        let mut read = std::mem::take(&mut self.read);
        loop {
            events.clear();
            match epoll::wait(&self.epoll, spare_capacity(&mut events), None) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            let second = now();
            if second != self.second {
                self.second = second;
                self.date = http_date(second);
            }
            for event in &events {
                let event: &epoll::Event = event;
                match event.data.u64() {
                    LISTENER => self.accept(),
                    slot => self.ready(slot as usize, event.flags, &mut read),
                }
            }
        }
    }
}

pub fn serve(addr: SocketAddrV4, upstream: SocketAddrV4, kept: usize) -> io::Result<()> {
    let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
    let listener = net::socket_with(AddressFamily::INET, SocketType::STREAM, flags, None)?;
    sockopt::set_socket_reuseaddr(&listener, true)?;
    net::bind(&listener, &addr)?;
    net::listen(&listener, BACKLOG)?;
    let epoll = epoll::create(epoll::CreateFlags::CLOEXEC)?;
    epoll::add(&epoll, &listener, epoll::EventData::new_u64(LISTENER), epoll::EventFlags::IN)?;
    let mut proxy = Proxy {
        epoll,
        listener,
        upstream,
        kept,
        conns: Vec::new(),
        free: Vec::new(),
        idle: Vec::new(),
        read: Vec::with_capacity(READ_SIZE),
        made: Vec::with_capacity(READ_SIZE),
        second: now(),
        date: http_date(now()),
    };
    proxy.run()
}
