use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use quinn_proto::crypto::rustls::QuicServerConfig;
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, RandomConnectionIdGenerator, ReadError, ServerConfig,
    StreamEvent, StreamId, Transmit, TransportConfig, VarInt, WriteError,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::answer::{Answers, Source};
use crate::request::{self, Parsed, Request};
use crate::udp::{self, MAX_RUN, Receiver, Sender};

const ID: usize = 8;
const DATAGRAM: usize = 1452;
const SEGMENTS: usize = if cfg!(feature = "gso") { MAX_RUN / DATAGRAM } else { 1 };
const STREAM_WINDOW: u32 = 64 << 10;
const BIDI_STREAMS: u32 = 128;
const UNI_STREAMS: u32 = 3;
const IDLE_MS: u32 = 75_000;

struct Pending {
    left: Bytes,
    source: Source,
}

struct Open {
    read: Vec<u8>,
    answered: bool,
}

struct Conn {
    quic: Connection,
    open: HashMap<StreamId, Open>,
    pending: HashMap<StreamId, Pending>,
    dirty: bool,
    armed: Option<Instant>,
}

fn send(quic: &mut Connection, stream: StreamId, mut left: Bytes, mut source: Source) -> Option<Pending> {
    let mut out = quic.send_stream(stream);
    loop {
        if left.is_empty() {
            match source.next() {
                Some(more) => left = more,
                None => break,
            }
        }
        match out.write_chunks(std::slice::from_mut(&mut left)) {
            Ok(_) => {}
            Err(WriteError::Blocked) => return Some(Pending { left, source }),
            Err(_) => return None,
        }
    }
    let _ = out.finish();
    None
}

impl Conn {
    fn begin(&mut self) {
        if let Some(control) = self.quic.streams().open(Dir::Uni) {
            let _ = self.quic.send_stream(control).write(&[0, 4, 4, 1, 0, 7, 0]);
        }
    }

    fn answer(&mut self, stream: StreamId, request: &Request, answers: &Answers) {
        let (head, source) = answers.source(request.what, request.head_only);
        if let Some(p) = send(&mut self.quic, stream, head, source) {
            self.pending.insert(stream, p);
        }
    }

    fn read(&mut self, stream: StreamId, mut open: Open, answers: &Answers, scratch: &mut Scratch) {
        let mut request = None;
        let mut over = false;
        let mut bad = false;
        {
            let mut incoming = self.quic.recv_stream(stream);
            let Ok(mut chunks) = incoming.read(true) else { return };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => {
                        if open.answered {
                            continue;
                        }
                        let parsed = if open.read.is_empty() {
                            request::parse(&chunk.bytes, &mut scratch.name, &mut scratch.value)
                        } else {
                            open.read.extend_from_slice(&chunk.bytes);
                            request::parse(&open.read, &mut scratch.name, &mut scratch.value)
                        };
                        match parsed {
                            Parsed::Short if open.read.is_empty() => open.read.extend_from_slice(&chunk.bytes),
                            Parsed::Short => {}
                            Parsed::Bad => {
                                open.answered = true;
                                bad = true;
                            }
                            Parsed::Request(r) => {
                                open.answered = true;
                                request = Some(r);
                            }
                        }
                    }
                    Ok(None) | Err(ReadError::Reset(_)) => {
                        over = true;
                        break;
                    }
                    Err(ReadError::Blocked) => break,
                }
            }
            let _ = chunks.finalize();
        }
        if let Some(request) = request {
            self.answer(stream, &request, answers);
        } else if bad || over && !open.answered && stream.dir() == Dir::Bi {
            let _ = self.quic.send_stream(stream).reset(VarInt::from_u32(0x10e));
        }
        if !over {
            self.open.insert(stream, open);
        }
    }

    fn drive(&mut self, answers: &Answers, scratch: &mut Scratch) {
        while let Some(event) = self.quic.poll() {
            match event {
                Event::Connected => self.begin(),
                Event::Stream(StreamEvent::Opened { dir }) => {
                    while let Some(stream) = self.quic.streams().accept(dir) {
                        let open = Open { read: Vec::new(), answered: dir == Dir::Uni };
                        self.read(stream, open, answers, scratch);
                    }
                }
                Event::Stream(StreamEvent::Readable { id }) => {
                    if let Some(open) = self.open.remove(&id) {
                        self.read(id, open, answers, scratch);
                    }
                }
                Event::Stream(StreamEvent::Writable { id }) => {
                    if let Some(p) = self.pending.remove(&id)
                        && let Some(p) = send(&mut self.quic, id, p.left, p.source)
                    {
                        self.pending.insert(id, p);
                    }
                }
                Event::Stream(StreamEvent::Stopped { id, .. }) => {
                    self.pending.remove(&id);
                }
                _ => {}
            }
        }
    }
}

#[derive(Default)]
struct Scratch {
    name: Vec<u8>,
    value: Vec<u8>,
}

struct Server {
    udp: UdpSocket,
    endpoint: Endpoint,
    conns: Vec<Option<Conn>>,
    timers: BinaryHeap<Reverse<(Instant, usize)>>,
    dirty: Vec<usize>,
    answers: Answers,
    sender: Sender,
    scratch: Scratch,
}

fn second() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl Server {
    fn transmit(&mut self, t: &Transmit, data: Vec<u8>) {
        if let SocketAddr::V4(to) = t.destination {
            self.sender.push(to, data, t.segment_size);
        }
    }

    fn packet(&mut self, now: Instant, packet: BytesMut, from: SocketAddrV4, out: &mut Vec<u8>) {
        let slot = match self.endpoint.handle(now, from.into(), None, None, packet, out) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                if let Some(Some(conn)) = self.conns.get_mut(handle.0) {
                    conn.quic.handle_event(event);
                }
                handle.0
            }
            Some(DatagramEvent::NewConnection(incoming)) => match self.endpoint.accept(incoming, now, out, None) {
                Ok((handle, quic)) => {
                    if self.conns.len() <= handle.0 {
                        self.conns.resize_with(handle.0 + 1, || None);
                    }
                    self.conns[handle.0] = Some(Conn { quic, open: HashMap::new(), pending: HashMap::new(), dirty: false, armed: None });
                    handle.0
                }
                Err(e) => {
                    if let Some(t) = e.response {
                        self.transmit(&t, std::mem::take(out));
                    }
                    return;
                }
            },
            Some(DatagramEvent::Response(t)) => {
                self.transmit(&t, std::mem::take(out));
                return;
            }
            None => return,
        };
        if let Some(Some(conn)) = self.conns.get_mut(slot)
            && !conn.dirty
        {
            conn.dirty = true;
            self.dirty.push(slot);
        }
    }

    fn drive(&mut self, now: Instant, slot: usize) {
        let Some(conn) = &mut self.conns[slot] else { return };
        conn.dirty = false;
        conn.drive(&self.answers, &mut self.scratch);
        loop {
            let mut out = self.sender.buffer(&self.udp);
            match conn.quic.poll_transmit(now, SEGMENTS, &mut out) {
                Some(t) => {
                    if let SocketAddr::V4(to) = t.destination {
                        self.sender.push(to, out, t.segment_size);
                    }
                }
                None => {
                    self.sender.give_back(out);
                    break;
                }
            }
        }
        while let Some(event) = conn.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(ConnectionHandle(slot), event) {
                conn.quic.handle_event(event);
                if !conn.dirty {
                    conn.dirty = true;
                    self.dirty.push(slot);
                }
            }
        }
        if conn.quic.is_drained() {
            self.conns[slot] = None;
            return;
        }
        if let Some(at) = conn.quic.poll_timeout()
            && conn.armed.is_none_or(|armed| at < armed)
        {
            conn.armed = Some(at);
            self.timers.push(Reverse((at, slot)));
        }
    }

    fn drive_dirty(&mut self) {
        while !self.dirty.is_empty() {
            let now = Instant::now();
            let mut dirty = std::mem::take(&mut self.dirty);
            for slot in dirty.drain(..) {
                self.drive(now, slot);
            }
            if self.dirty.is_empty() {
                self.dirty = dirty;
            }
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
            match conn.quic.poll_timeout() {
                Some(due) if due > now => {
                    conn.armed = Some(due);
                    self.timers.push(Reverse((due, slot)));
                }
                Some(_) => {
                    conn.quic.handle_timeout(now);
                    self.drive(now, slot);
                }
                None => {}
            }
        }
        self.drive_dirty();
    }

    fn run(&mut self, tcp: &TcpListener) -> io::Result<()> {
        let mut receiver = Receiver::new();
        let mut out = Vec::new();
        loop {
            let timeout = self.timers.peek().map(|t| t.0.0.saturating_duration_since(Instant::now()));
            let (readable, connected) = udp::wait(&self.udp, tcp, timeout)?;
            self.answers.renew(second());
            if connected {
                while tcp.accept().is_ok() {}
            }
            while readable {
                let n = receiver.receive(&self.udp).unwrap_or(0);
                let now = Instant::now();
                for i in 0..n {
                    let (from, segment, data) = receiver.message(i);
                    let mut data = BytesMut::from(data);
                    while !data.is_empty() {
                        let packet = data.split_to(segment.min(data.len()));
                        out.clear();
                        self.packet(now, packet, from, &mut out);
                    }
                }
                self.drive_dirty();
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

type Failure = Box<dyn std::error::Error + Send + Sync>;

fn config(cert: &str, key: &str) -> Result<ServerConfig, Failure> {
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(VarInt::from_u32(IDLE_MS).into()));
    transport.receive_window(VarInt::MAX);
    transport.stream_receive_window(VarInt::from_u32(STREAM_WINDOW));
    transport.stream_send_window(STREAM_WINDOW.into());
    transport.max_concurrent_bidi_streams(VarInt::from_u32(BIDI_STREAMS));
    transport.max_concurrent_uni_streams(VarInt::from_u32(UNI_STREAMS));
    let mut server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(Arc::new(transport));
    Ok(server)
}

pub fn serve(addr: SocketAddrV4, cert: &str, key: &str, root: String) -> io::Result<()> {
    let udp = UdpSocket::bind(addr)?;
    udp::prepare(&udp)?;
    let tcp = TcpListener::bind(addr)?;
    tcp.set_nonblocking(true)?;
    let mut ends = EndpointConfig::default();
    ends.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(ID)));
    ends.max_udp_payload_size(65527).map_err(io::Error::other)?;
    let server = config(cert, key).map_err(io::Error::other)?;
    let mut server = Server {
        udp,
        endpoint: Endpoint::new(Arc::new(ends), Some(Arc::new(server)), true, None),
        conns: Vec::new(),
        timers: BinaryHeap::new(),
        dirty: Vec::new(),
        answers: Answers::new(second(), &root)?,
        sender: Sender::new(),
        scratch: Scratch::default(),
    };
    server.run(&tcp)
}
