use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{self, Read};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use quiche::h3::{self, NameValue};
use quiche::{ConnectionId, RecvInfo};

use crate::answer::Answers;
use crate::udp::{self, Receiver, Sender};

const ID: usize = 8;
const DATAGRAM: usize = 1452;
const STREAM_WINDOW: u64 = 64 << 10;
const NO_LIMIT: u64 = (1 << 62) - 1;
const BIDI_STREAMS: u64 = 128;
const UNI_STREAMS: u64 = 3;
const IDLE_MS: u64 = 75_000;

struct Pending {
    stream: u64,
    found: bool,
    head_only: bool,
    head_sent: bool,
    body_sent: usize,
}

struct Conn {
    quic: quiche::Connection,
    h3: Option<h3::Connection>,
    pending: Vec<Pending>,
    first_id: Vec<u8>,
    id: [u8; ID],
    dirty: bool,
    armed: Option<Instant>,
}

impl Conn {
    fn answer(&mut self, mut p: Pending, answers: &Answers) -> Option<Pending> {
        let h3 = self.h3.as_mut()?;
        let answer = answers.get(p.found);
        if !p.head_sent {
            match h3.send_response(&mut self.quic, p.stream, &answer.head, p.head_only) {
                Ok(()) => p.head_sent = true,
                Err(h3::Error::StreamBlocked | h3::Error::Done) => return Some(p),
                Err(_) => return None,
            }
        }
        if p.head_only {
            return None;
        }
        match h3.send_body(&mut self.quic, p.stream, &answer.body[p.body_sent..], true) {
            Ok(n) => p.body_sent += n,
            Err(h3::Error::Done) => {}
            Err(_) => return None,
        }
        (p.body_sent < answer.body.len()).then_some(p)
    }

    fn drive(&mut self, h3_config: &h3::Config, answers: &Answers, buf: &mut [u8]) {
        if self.h3.is_none() {
            if !self.quic.is_established() {
                return;
            }
            self.h3 = h3::Connection::with_transport(&mut self.quic, h3_config).ok();
        }
        if !self.pending.is_empty() {
            for p in std::mem::take(&mut self.pending) {
                let left = self.answer(p, answers);
                self.pending.extend(left);
            }
        }
        while let Some(h3) = &mut self.h3 {
            match h3.poll(&mut self.quic) {
                Ok((stream, h3::Event::Headers { list, .. })) => {
                    let (mut found, mut head_only) = (false, false);
                    for h in &list {
                        match h.name() {
                            b":path" => found = h.value().split(|&b| b == b'?').next() == Some(b"/return"),
                            b":method" => head_only = h.value() == b"HEAD",
                            _ => {}
                        }
                    }
                    let p = Pending { stream, found, head_only, head_sent: false, body_sent: 0 };
                    let left = self.answer(p, answers);
                    self.pending.extend(left);
                }
                Ok((stream, h3::Event::Data)) => while h3.recv_body(&mut self.quic, stream, buf).is_ok() {},
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }
}

struct Server {
    udp: UdpSocket,
    local: SocketAddrV4,
    config: quiche::Config,
    h3_config: h3::Config,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    by_id: HashMap<[u8; ID], usize>,
    by_first_id: HashMap<Vec<u8>, usize>,
    timers: BinaryHeap<Reverse<(Instant, usize)>>,
    dirty: Vec<usize>,
    answers: Answers,
    sender: Sender,
    random: std::fs::File,
    scratch: Vec<u8>,
}

fn second() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl Server {
    fn slot(&mut self, packet: &mut [u8], from: SocketAddrV4) -> Option<usize> {
        if packet.first()? & 0x80 == 0 {
            return self.by_id.get(packet.get(1..=ID)?).copied();
        }
        let header = quiche::Header::from_slice(packet, ID).ok()?;
        if let Some(slot) = self.by_id.get(&header.dcid[..]).or_else(|| self.by_first_id.get(&header.dcid[..])) {
            return Some(*slot);
        }
        if header.ty == quiche::Type::VersionNegotiation {
            return None;
        }
        if !quiche::version_is_supported(header.version) {
            let out = self.sender.space(&self.udp, DATAGRAM);
            let len = quiche::negotiate_version(&header.scid, &header.dcid, out).ok()?;
            self.sender.push(from, len);
            return None;
        }
        if header.ty != quiche::Type::Initial || packet.len() < 1200 {
            return None;
        }
        let mut id = [0; ID];
        self.random.read_exact(&mut id).ok()?;
        let quic = quiche::accept(&ConnectionId::from_ref(&id), None, self.local.into(), from.into(), &mut self.config).ok()?;
        let first_id = header.dcid.to_vec();
        let slot = self.free.pop().unwrap_or_else(|| {
            self.conns.push(None);
            self.conns.len() - 1
        });
        self.by_id.insert(id, slot);
        self.by_first_id.insert(first_id.clone(), slot);
        self.conns[slot] = Some(Conn { quic, h3: None, pending: Vec::new(), first_id, id, dirty: false, armed: None });
        Some(slot)
    }

    fn packet(&mut self, packet: &mut [u8], from: SocketAddrV4) {
        let Some(slot) = self.slot(packet, from) else { return };
        let Some(conn) = &mut self.conns[slot] else { return };
        let _ = conn.quic.recv(packet, RecvInfo { from: from.into(), to: self.local.into() });
        if !conn.dirty {
            conn.dirty = true;
            self.dirty.push(slot);
        }
    }

    fn drive(&mut self, slot: usize) {
        let Some(conn) = &mut self.conns[slot] else { return };
        conn.dirty = false;
        conn.drive(&self.h3_config, &self.answers, &mut self.scratch);
        loop {
            let out = self.sender.space(&self.udp, DATAGRAM);
            match conn.quic.send(out) {
                Ok((len, info)) => {
                    if let SocketAddr::V4(to) = info.to {
                        self.sender.push(to, len);
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(_) => {
                    let _ = conn.quic.close(false, 1, b"");
                    break;
                }
            }
        }
        if conn.quic.is_closed() {
            self.by_id.remove(&conn.id);
            self.by_first_id.remove(&conn.first_id);
            self.conns[slot] = None;
            self.free.push(slot);
            return;
        }
        if let Some(at) = conn.quic.timeout_instant()
            && conn.armed.is_none_or(|armed| at < armed)
        {
            conn.armed = Some(at);
            self.timers.push(Reverse((at, slot)));
        }
    }

    fn expire(&mut self) {
        if self.timers.is_empty() {
            return;
        }
        let now = Instant::now();
        while let Some(&Reverse((at, slot))) = self.timers.peek() {
            if at > now {
                break;
            }
            self.timers.pop();
            let Some(conn) = &mut self.conns[slot] else { continue };
            if conn.armed != Some(at) {
                continue;
            }
            conn.armed = None;
            match conn.quic.timeout_instant() {
                Some(due) if due > now => {
                    conn.armed = Some(due);
                    self.timers.push(Reverse((due, slot)));
                }
                Some(_) => {
                    conn.quic.on_timeout();
                    self.drive(slot);
                }
                None => {}
            }
        }
    }

    fn run(&mut self, tcp: &TcpListener) -> io::Result<()> {
        let mut receiver = Receiver::new();
        loop {
            let timeout = self.timers.peek().map(|t| t.0.0.saturating_duration_since(Instant::now()));
            let (readable, connected) = udp::wait(&self.udp, tcp, timeout)?;
            self.answers.renew(second());
            if connected {
                while tcp.accept().is_ok() {}
            }
            while readable {
                let n = receiver.receive(&self.udp).unwrap_or(0);
                for i in 0..n {
                    let (from, segment, data) = receiver.message(i);
                    for packet in data.chunks_mut(segment) {
                        self.packet(packet, from);
                    }
                }
                let mut dirty = std::mem::take(&mut self.dirty);
                for slot in dirty.drain(..) {
                    self.drive(slot);
                }
                self.dirty = dirty;
                self.sender.flush(&self.udp);
                if !Receiver::full(n) {
                    break;
                }
            }
            self.expire();
            self.sender.flush(&self.udp);
        }
    }
}

fn config(cert: &str, key: &str) -> quiche::Result<quiche::Config> {
    let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    c.load_cert_chain_from_pem_file(cert)?;
    c.load_priv_key_from_pem_file(key)?;
    c.set_application_protos(h3::APPLICATION_PROTOCOL)?;
    c.set_max_idle_timeout(IDLE_MS);
    c.set_max_recv_udp_payload_size(65527);
    c.set_max_send_udp_payload_size(DATAGRAM);
    c.discover_pmtu(true);
    c.set_initial_max_data(NO_LIMIT);
    c.set_initial_max_stream_data_bidi_local(STREAM_WINDOW);
    c.set_initial_max_stream_data_bidi_remote(STREAM_WINDOW);
    c.set_initial_max_stream_data_uni(STREAM_WINDOW);
    c.set_max_stream_window(STREAM_WINDOW);
    c.set_initial_max_streams_bidi(BIDI_STREAMS);
    c.set_initial_max_streams_uni(UNI_STREAMS);
    c.enable_pacing(false);
    Ok(c)
}

pub fn serve(addr: SocketAddrV4, cert: &str, key: &str) -> io::Result<()> {
    let udp = UdpSocket::bind(addr)?;
    udp::prepare(&udp)?;
    let tcp = TcpListener::bind(addr)?;
    tcp.set_nonblocking(true)?;
    let mut server = Server {
        udp,
        local: addr,
        config: config(cert, key).map_err(io::Error::other)?,
        h3_config: h3::Config::new().map_err(io::Error::other)?,
        conns: Vec::new(),
        free: Vec::new(),
        by_id: HashMap::new(),
        by_first_id: HashMap::new(),
        timers: BinaryHeap::new(),
        dirty: Vec::new(),
        answers: Answers::new(second()),
        sender: Sender::new(),
        random: std::fs::File::open("/dev/urandom")?,
        scratch: vec![0; STREAM_WINDOW as usize],
    };
    server.run(&tcp)
}
